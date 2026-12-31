/*
 * Copyright (c) 2026 Llucs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Drives the compressed flash loop against a fake bootloader: it records the command sequence,
// rebuilds the image from the data parts and compares it with what was flashed. No USB involved.

#include "test_framework.h"
#include "../src/usb/usb_device.h"
#include "../src/firmware/firmware_package.h"

#include <lz4.h>
#include <lz4frame.h>
#include <xxhash.h>
#include <fstream>
#include <filesystem>

#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kOneMiB = 1024 * 1024;

auto make_payload(std::size_t size) -> std::string {
    static const char* phrases[] = {
        "the quick brown fox jumps over the lazy dog ",
        "system partition image built for validation ",
        "lz4 frame block independent content size present ",
        "samsung bootloader decompresses blocks one at a time ",
    };
    std::string payload;
    payload.reserve(size);
    std::size_t index = 0;
    while (payload.size() < size) {
        payload += phrases[index++ % 4];
        // A little noise so the blocks do not all compress to the same size.
        for (int i = 0; i < 32 && payload.size() < size; ++i) {
            payload.push_back(static_cast<char>((index * 37 + i * 11) & 0xFF));
        }
    }
    payload.resize(size);
    return payload;
}

auto make_frame(const std::string& payload) -> std::string {
    LZ4F_preferences_t prefs{};
    prefs.frameInfo.blockSizeID = LZ4F_max1MB;
    prefs.frameInfo.blockMode = LZ4F_blockIndependent;
    prefs.frameInfo.blockChecksumFlag = LZ4F_noBlockChecksum;
    prefs.frameInfo.contentChecksumFlag = LZ4F_noContentChecksum;
    prefs.frameInfo.contentSize = payload.size();

    std::string frame;
    frame.resize(LZ4F_compressFrameBound(payload.size(), &prefs));
    const std::size_t written = LZ4F_compressFrame(frame.data(), frame.size(), payload.data(),
                                                   payload.size(), &prefs);
    if (LZ4F_isError(written)) throw std::runtime_error("LZ4F_compressFrame failed");
    frame.resize(written);
    return frame;
}

auto tar_entry(const std::string& name, const std::string& data) -> std::string {
    std::array<char, 512> header{};
    std::memcpy(header.data(), name.data(), name.size());
    char octal[16];
    std::snprintf(octal, sizeof(octal), "%011llo", static_cast<unsigned long long>(data.size()));
    std::memcpy(header.data() + 124, octal, 11);
    header[156] = '0';
    std::memcpy(header.data() + 257, "ustar", 5);
    std::memset(header.data() + 148, ' ', 8);
    unsigned sum = 0;
    for (char c : header) sum += static_cast<unsigned char>(c);
    char checksum[8];
    std::snprintf(checksum, sizeof(checksum), "%06o", sum);
    std::memcpy(header.data() + 148, checksum, 6);
    header[154] = '\0';
    header[155] = ' ';
    std::string out(header.data(), header.size());
    out += data;
    out.append((512 - (data.size() % 512)) % 512, '\0');
    return out + std::string(1024, '\0');
}

// A bootloader that answers like a device in Download Mode and keeps everything it receives.
class FakeBootloader : public UsbDevice {
  public:
    std::vector<unsigned> commands;              // (cmd << 8) | subcmd, in order
    std::vector<std::pair<uint32_t, uint32_t>> sequences; // {compressed, decompressed} from 0x66/0x06
    std::vector<uint32_t> end_sizes;             // decompressed size from 0x66/0x07
    std::vector<bool> end_last;
    std::string image;                           // everything the device would have written
    std::string error;
    int empty_transfers = 0;
    int uncompressed_flashes = 0;

    // The compressed path is opt-in in production; the tests switch it on by answering here.
    [[nodiscard]] auto supports_compressed() const -> bool override { return true; }

    auto flash_partition_stream(std::istream& stream, uint64_t size, const PitEntry&, bool, bool, bool)
        -> bool override {
        ++uncompressed_flashes;
        std::string data(size, '\0');
        stream.read(data.data(), static_cast<std::streamsize>(size));
        if (static_cast<uint64_t>(stream.gcount()) != size) return false;
        image += data;
        return true;
    }

  protected:
    auto odin_command(uint32_t cmd, uint32_t subcmd, const void* payload, size_t payload_size,
                      std::vector<unsigned char>& rsp, int, int) -> bool override {
        commands.push_back((cmd << 8) | subcmd);

        if (cmd == 0x66 && subcmd == 0x06) {
            if (payload == nullptr || payload_size != 8) {
                error = "0x66/0x06 without the two sizes";
                return false;
            }
            uint32_t sizes[2]{};
            std::memcpy(sizes, payload, sizeof(sizes));
            sequences.emplace_back(sizes[0], sizes[1]);
            pending.clear();
            part_index = 0;
        } else if (cmd == 0x66 && subcmd == 0x07) {
            if (payload == nullptr || payload_size != 32) {
                error = "0x66/0x07 with an unexpected payload size";
                return false;
            }
            uint32_t fields[8]{};
            std::memcpy(fields, payload, sizeof(fields));
            if (sequences.empty()) {
                error = "0x66/0x07 without a sequence";
                return false;
            }
            const uint32_t decompressed = fields[1];
            const uint32_t is_last = fields[5];
            end_sizes.push_back(decompressed);
            end_last.push_back(is_last != 0);

            if (!append_sequence(decompressed)) return false;
        }

        // Every request is answered with the echoed id and a zero ack.
        rsp.assign(8, 0);
        const auto id = static_cast<int32_t>(cmd);
        std::memcpy(rsp.data(), &id, sizeof(id));
        return true;
    }

    auto bulk_write_all(const void* data, size_t size, int, bool) -> bool override {
        pending.append(static_cast<const char*>(data), size);
        return true;
    }

    auto bulk_read_once(void* data, size_t size, int* actual_length, int, int, bool) -> bool override {
        if (data == nullptr || size < 8) return false;
        std::memset(data, 0, size);
        const auto index = static_cast<int32_t>(part_index++);
        std::memcpy(static_cast<char*>(data) + 4, &index, sizeof(index));
        if (actual_length != nullptr) *actual_length = 8;
        return true;
    }

    auto send_empty_transfer() -> bool override {
        ++empty_transfers;
        return true;
    }

  private:
    auto append_sequence(uint32_t decompressed) -> bool {
        if (sequences.empty()) return false;
        const uint32_t compressed = sequences.back().first;
        if (pending.size() < compressed) {
            error = "sequence shorter than announced";
            return false;
        }
        // The device stops reading at the announced compressed size; the rest is packet padding.
        std::string data = pending.substr(0, compressed);
        pending.clear();

        uint64_t produced = 0;
        std::size_t offset = 0;
        std::vector<char> plain(kOneMiB);
        while (offset + 4 <= data.size()) {
            uint32_t raw = 0;
            std::memcpy(&raw, data.data() + offset, sizeof(raw));
            const std::size_t size = raw & 0x7FFFFFFFU;
            const bool stored = (raw & 0x80000000U) != 0;
            if (offset + 4 + size > data.size()) {
                error = "block runs past the sequence";
                return false;
            }
            const char* payload = data.data() + offset + 4;
            if (stored) {
                image.append(payload, size);
                produced += size;
            } else {
                const int written = LZ4_decompress_safe(payload, plain.data(), static_cast<int>(size),
                                                        static_cast<int>(plain.size()));
                if (written < 0) {
                    error = "block does not decompress";
                    return false;
                }
                image.append(plain.data(), static_cast<std::size_t>(written));
                produced += static_cast<uint64_t>(written);
            }
            offset += 4 + size;
        }

        if (offset != data.size()) {
            error = "sequence does not end on a block boundary";
            return false;
        }
        if (produced != decompressed) {
            error = "decompressed size does not match the announced size";
            return false;
        }
        return true;
    }

    std::string pending;
    uint32_t part_index = 0;
};

// A valid frame whose blocks are not the shape the sequence plan derives: 1 MiB, 512 KiB, 1 MiB and
// 512 KiB for a 3 MiB content size.
auto off_formula_frame() -> std::string {
    const std::string chunks[4] = {std::string(kOneMiB, 'A'), std::string(kOneMiB / 2, 'B'),
                                   std::string(kOneMiB, 'C'), std::string(kOneMiB / 2, 'D')};
    const uint64_t content = 3 * kOneMiB;

    std::string frame;
    frame.push_back(0x04);
    frame.push_back(0x22);
    frame.push_back(0x4D);
    frame.push_back(0x18);
    const char flg = static_cast<char>(0x40 | 0x20 | 0x08);
    const char bd = 0x60;
    frame.push_back(flg);
    frame.push_back(bd);
    unsigned char descriptor[10];
    descriptor[0] = static_cast<unsigned char>(flg);
    descriptor[1] = static_cast<unsigned char>(bd);
    for (int i = 0; i < 8; ++i) {
        const auto byte = static_cast<unsigned char>((content >> (8 * i)) & 0xFF);
        descriptor[2 + i] = byte;
        frame.push_back(static_cast<char>(byte));
    }
    frame.push_back(static_cast<char>((XXH32(descriptor, sizeof(descriptor), 0) >> 8) & 0xFF));

    for (const std::string& chunk : chunks) {
        std::string compressed;
        compressed.resize(LZ4_compressBound(static_cast<int>(chunk.size())));
        const int written = LZ4_compress_default(chunk.data(), compressed.data(), static_cast<int>(chunk.size()),
                                                 static_cast<int>(compressed.size()));
        compressed.resize(static_cast<std::size_t>(written));
        const uint32_t prefix = static_cast<uint32_t>(compressed.size());
        for (int i = 0; i < 4; ++i) frame.push_back(static_cast<char>((prefix >> (8 * i)) & 0xFF));
        frame += compressed;
    }
    frame.append(4, '\0');
    return frame;
}

auto flash(FakeBootloader& device, const std::string& frame, uint32_t device_type, bool* touched) -> bool {
    PitEntry entry{};
    entry.device_type = device_type;
    entry.identifier = 7;
    std::istringstream stream(frame, std::ios::binary);
    return device.flash_partition_stream_compressed(stream, frame.size(), entry, false, false, false, touched);
}

void check_round_trip(uint32_t device_type, std::size_t payload_size, std::size_t expected_sequences) {
    const std::string payload = make_payload(payload_size);
    const std::string frame = make_frame(payload);

    FakeBootloader device;
    bool touched = false;
    const bool flashed = flash(device, frame, device_type, &touched);
    if (!flashed || !device.error.empty()) {
        std::cout << "  fake bootloader error: " << device.error << " commands=" << device.commands.size()
                  << " sequences=" << device.sequences.size() << " image=" << device.image.size() << "\n";
    }
    EXPECT_TRUE(flashed);
    EXPECT_TRUE(device.error.empty());
    EXPECT_TRUE(touched);

    // The image the device rebuilt has to be the image that was flashed.
    EXPECT_EQ(device.image.size(), payload.size());
    EXPECT_TRUE(device.image == payload);

    EXPECT_EQ(device.sequences.size(), expected_sequences);
    EXPECT_EQ(device.end_sizes.size(), expected_sequences);

    // Every sequence starts with the request that enters compressed mode, then announces itself.
    std::size_t command_index = 0;
    uint64_t decompressed_total = 0;
    for (std::size_t i = 0; i < device.sequences.size(); ++i) {
        EXPECT_EQ(device.commands[command_index++], 0x6605u);
        EXPECT_EQ(device.commands[command_index++], 0x6606u);
        EXPECT_EQ(device.commands[command_index++], 0x6607u);
        decompressed_total += device.end_sizes[i];
        EXPECT_EQ(device.end_sizes[i], device.sequences[i].second);
        EXPECT_EQ(device.end_last[i], i + 1 == device.sequences.size());
    }
    EXPECT_EQ(decompressed_total, payload.size());
    EXPECT_EQ(device.commands.size(), command_index);
}

} // namespace

void test_FakeBootloader_ThirtyMiBWindow() {
    // device_type 1 uses a 30 MiB window: 31 MiB needs two sequences, the second one short.
    check_round_trip(1, 31 * kOneMiB, 2);
}
REGISTER_TEST(FakeBootloader, ThirtyMiBWindow);

void test_FakeBootloader_FourMiBWindow() {
    // device_type 6 uses a 4 MiB window: 10 MiB needs three sequences (4 + 4 + 2).
    check_round_trip(6, 10 * kOneMiB, 3);
}
REGISTER_TEST(FakeBootloader, FourMiBWindow);

void test_FakeBootloader_OneMiBWindow() {
    // device_type 7 uses a 1 MiB window: 2.5 MiB needs three sequences, the last one with a short block.
    check_round_trip(7, 2 * kOneMiB + kOneMiB / 2, 3);
}
REGISTER_TEST(FakeBootloader, OneMiBWindow);

void test_FakeBootloader_ShortSingleBlock() {
    // An image smaller than one block travels as a single short block.
    check_round_trip(7, 700 * 1024, 1);
}
REGISTER_TEST(FakeBootloader, ShortSingleBlock);

void test_FakeBootloader_UnknownDeviceTypeFallsBack() {
    const std::string payload = make_payload(2 * kOneMiB);
    const std::string frame = make_frame(payload);

    FakeBootloader device;
    bool touched = false;
    EXPECT_FALSE(flash(device, frame, 0, &touched));
    EXPECT_FALSE(touched);
    EXPECT_EQ(device.commands.size(), 0u);
    EXPECT_TRUE(device.image.empty());
}
REGISTER_TEST(FakeBootloader, UnknownDeviceTypeFallsBack);

void test_FakeBootloader_RejectsCorruptFrameBeforeTouchingTheDevice() {
    std::string frame = make_frame(make_payload(3 * kOneMiB));
    frame.resize(frame.size() / 2);

    FakeBootloader device;
    bool touched = false;
    EXPECT_FALSE(flash(device, frame, 1, &touched));
    EXPECT_FALSE(touched);
    EXPECT_EQ(device.commands.size(), 0u);
}
REGISTER_TEST(FakeBootloader, RejectsCorruptFrameBeforeTouchingTheDevice);

void test_FakeBootloader_OffFormulaFrameSendsNothing() {
    // With compressed transfer on, the flash loop itself has to refuse a frame whose blocks do not
    // match the sequence plan: it verifies before the first 0x66/0x05, so the session stays clean and
    // the caller falls back to the uncompressed path.
    const std::string frame = off_formula_frame();

    FakeBootloader device;
    bool touched = false;
    EXPECT_FALSE(flash(device, frame, 1, &touched));
    EXPECT_FALSE(touched);
    EXPECT_EQ(device.commands.size(), 0u);
    EXPECT_TRUE(device.image.empty());
}
REGISTER_TEST(FakeBootloader, OffFormulaFrameSendsNothing);

void test_FakeBootloader_OffFormulaFrameFallsBackAndWritesTheImage() {
    // Full flow with compressed transfer on: the compressed path refuses the frame, the uncompressed
    // path decompresses it to a temporary file and the device receives exactly the original image.
    const std::string payload = make_payload(3 * kOneMiB);
    std::string frame = off_formula_frame();
    (void) payload;

    const std::string tar = tar_entry("boot.img.lz4", frame);
    const std::string path = "/tmp/odin4_fake_bootloader.tar";
    {
        std::ofstream out(path, std::ios::binary);
        out << tar;
    }

    PitEntry entry{};
    entry.identifier = 5;
    entry.device_type = 1; // a supported type, so the frame check is what refuses the transfer
    std::memcpy(entry.partition_name, "BOOT", 4);
    PitTable table;
    table.entries = {entry};
    table.entry_count = 1;

    FakeBootloader device;
    const ExitCode rc = process_tar_file(path, device, table, true, false, false, false, nullptr,
                                         TarValidation::PitOnly);
    std::filesystem::remove(path);

    if (rc != ExitCode::Success || device.image.size() != 3 * kOneMiB) {
        std::cout << "  rc=" << static_cast<int>(rc) << " uncompressed_flashes=" << device.uncompressed_flashes
                  << " image=" << device.image.size() << " commands=" << device.commands.size() << "\n";
    }
    EXPECT_TRUE(rc == ExitCode::Success);
    EXPECT_EQ(device.commands.size(), 0u);
    EXPECT_EQ(device.uncompressed_flashes, 1);
    EXPECT_EQ(device.image.size(), 3 * kOneMiB);
    const std::string expected = std::string(kOneMiB, 'A') + std::string(kOneMiB / 2, 'B') +
                                 std::string(kOneMiB, 'C') + std::string(kOneMiB / 2, 'D');
    EXPECT_TRUE(device.image == expected);
}
REGISTER_TEST(FakeBootloader, OffFormulaFrameFallsBackAndWritesTheImage);
