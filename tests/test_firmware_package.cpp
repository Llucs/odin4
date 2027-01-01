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

// Validation-pass tests for process_tar_file (do_flash=false): the pass
// that now runs over every archive before anything is written to the
// device. No USB device is involved.

#include "test_framework.h"
#include "../src/firmware/firmware_package.h"
#include "lz4frame.h"
#include "lz4.h"
#include "xxhash.h"
#include <cstdlib>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

auto make_entry(uint32_t identifier, const std::string& partition, const std::string& file) -> PitEntry {
    PitEntry entry{};
    entry.identifier = identifier;
    std::memcpy(entry.partition_name, partition.data(),
                std::min(partition.size(), sizeof(entry.partition_name) - 1));
    std::memcpy(entry.file_name, file.data(), std::min(file.size(), sizeof(entry.file_name) - 1));
    return entry;
}

auto make_table() -> PitTable {
    PitTable table;
    table.entries = {make_entry(5, "BOOT", "boot.img"), make_entry(6, "RECOVERY", "recovery.img")};
    table.entry_count = static_cast<uint32_t>(table.entries.size());
    return table;
}

auto tar_header(const std::string& name, uint64_t size) -> std::array<char, 512> {
    std::array<char, 512> h{};
    std::memcpy(h.data(), name.data(), name.size());
    char octal[16];
    std::snprintf(octal, sizeof(octal), "%011llo", static_cast<unsigned long long>(size));
    std::memcpy(h.data() + 124, octal, 11);
    h[156] = '0';
    std::memcpy(h.data() + 257, "ustar", 5);
    std::memset(h.data() + 148, ' ', 8);
    unsigned sum = 0;
    for (char c : h) {
        sum += static_cast<unsigned char>(c);
    }
    char checksum[8];
    std::snprintf(checksum, sizeof(checksum), "%06o", sum);
    std::memcpy(h.data() + 148, checksum, 6);
    h[154] = '\0';
    h[155] = ' ';
    return h;
}

auto tar_entry(const std::string& name, const std::string& data) -> std::string {
    const auto header = tar_header(name, data.size());
    std::string out(header.data(), header.size());
    out += data;
    out.append((512 - (data.size() % 512)) % 512, '\0');
    return out;
}

auto tar_end() -> std::string { return std::string(1024, '\0'); }

auto write_temp(const std::string& bytes, const std::string& suffix = ".tar") -> std::string {
    static int counter = 0;
    const auto path = std::filesystem::temp_directory_path() /
                      ("odin4_test_" + std::to_string(++counter) + suffix);
    std::ofstream out(path, std::ios::binary);
    out << bytes;
    out.close();
    return path.string();
}

auto validate_file_only(const std::string& bytes) -> ExitCode {
    const std::string path = write_temp(bytes);
    UsbDevice usb;
    const PitTable table = make_table();
    const ExitCode rc = process_tar_file(path, usb, table, false, false, false, false, nullptr,
                                         TarValidation::FileOnly);
    std::filesystem::remove(path);
    return rc;
}

// Builds an LZ4 frame by hand with a short block in the middle. A whole-frame decode accepts it; the
// per-block check must not, because the compressed path would derive wrong per-block sizes from it.
auto short_middle_block_frame() -> std::string {
    // 1 MiB, 512 KiB, 1 MiB, 512 KiB: every block fits the frame's block size and the total equals
    // the content size, so a whole-frame decode accepts it. The block layout still does not match what
    // the compressed path derives per block (three full blocks), which is the case that matters.
    const std::string chunks[4] = {std::string(1024 * 1024, 'A'), std::string(512 * 1024, 'B'),
                                   std::string(1024 * 1024, 'C'), std::string(512 * 1024, 'D')};
    const uint64_t content_size = 3 * 1024 * 1024;

    std::string frame;
    frame.push_back(0x04);
    frame.push_back(0x22);
    frame.push_back(0x4D);
    frame.push_back(0x18);
    const char flg = static_cast<char>(0x40 | 0x20 | 0x08); // version 1, independent blocks, content size
    const char bd = 0x60;                                    // 1 MiB blocks
    frame.push_back(flg);
    frame.push_back(bd);
    unsigned char descriptor[10];
    descriptor[0] = static_cast<unsigned char>(flg);
    descriptor[1] = static_cast<unsigned char>(bd);
    for (int i = 0; i < 8; ++i) {
        const auto byte = static_cast<unsigned char>((content_size >> (8 * i)) & 0xFF);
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

auto validate(const std::string& bytes, std::unordered_set<uint32_t>* shared = nullptr) -> ExitCode {
    const std::string path = write_temp(bytes);
    UsbDevice usb;
    const PitTable table = make_table();
    const ExitCode rc = process_tar_file(path, usb, table, false, false, false, false, shared);
    std::filesystem::remove(path);
    return rc;
}

auto lz4_frame_checksummed(const std::string& payload) -> std::string {
    LZ4F_preferences_t prefs{};
    prefs.frameInfo.contentChecksumFlag = LZ4F_contentChecksumEnabled;
    prefs.frameInfo.contentSize = payload.size();
    std::vector<char> dst(LZ4F_compressFrameBound(payload.size(), &prefs));
    const size_t written = LZ4F_compressFrame(dst.data(), dst.size(), payload.data(), payload.size(), &prefs);
    return {dst.data(), written};
}

auto lz4_frame(const std::string& payload) -> std::string {
    std::vector<char> dst(LZ4F_compressFrameBound(payload.size(), nullptr));
    const size_t written = LZ4F_compressFrame(dst.data(), dst.size(), payload.data(), payload.size(), nullptr);
    return {dst.data(), written};
}

} // namespace

void test_FirmwarePackage_ValidArchivePasses() {
    const std::string tar = tar_entry("boot.img", "BOOTDATA") + tar_entry("recovery.img", "REC") + tar_end();
    EXPECT_TRUE(validate(tar) == ExitCode::Success);
}

void test_FirmwarePackage_TruncatedArchiveRejected() {
    // Cut between entries, mid-header: used to be accepted as success
    // after flashing only the first partition.
    std::string tar = tar_entry("boot.img", "BOOTDATA") + tar_entry("recovery.img", "REC") + tar_end();
    tar.resize(1024 + 200);
    EXPECT_TRUE(validate(tar) != ExitCode::Success);
}

void test_FirmwarePackage_DataAfterEndMarkerRejected() {
    const std::string tar = tar_entry("boot.img", "BOOTDATA") + tar_end() + tar_entry("recovery.img", "REC");
    EXPECT_TRUE(validate(tar) != ExitCode::Success);
}

void test_FirmwarePackage_UnknownEntryRejected() {
    const std::string tar = tar_entry("boot.img", "BOOTDATA") + tar_entry("mystery.img", "???") + tar_end();
    EXPECT_TRUE(validate(tar) != ExitCode::Success);
}

void test_FirmwarePackage_DuplicateAcrossArchivesWarnsOnly() {
    // A real firmware set may repeat a partition across archives; the
    // later archive wins, so this warns instead of failing.
    std::unordered_set<uint32_t> shared;
    EXPECT_TRUE(validate(tar_entry("boot.img", "A") + tar_end(), &shared) == ExitCode::Success);
    EXPECT_TRUE(validate(tar_entry("boot.img", "B") + tar_end(), &shared) == ExitCode::Success);
}

void test_FirmwarePackage_DuplicateInsideArchiveRejected() {
    const std::string tar = tar_entry("boot.img", "A") + tar_entry("boot.img", "B") + tar_end();
    EXPECT_TRUE(validate(tar) != ExitCode::Success);
}

void test_FirmwarePackage_NoFlashableEntriesRejected() {
    EXPECT_TRUE(validate(tar_end()) != ExitCode::Success);
}

void test_FirmwarePackage_ValidLz4Passes() {
    const std::string tar = tar_entry("boot.img.lz4", lz4_frame(std::string(4096, 'B'))) + tar_end();
    EXPECT_TRUE(validate(tar) == ExitCode::Success);
}

void test_FirmwarePackage_CorruptLz4RejectedInValidation() {
    std::string frame = lz4_frame(std::string(4096, 'B'));
    frame[frame.size() / 2] = static_cast<char>(frame[frame.size() / 2] ^ 0xFF);
    const std::string tar = tar_entry("boot.img.lz4", frame) + tar_end();
    EXPECT_TRUE(validate(tar) != ExitCode::Success);
}

void test_FirmwarePackage_TruncatedAtEntryBoundaryRejected() {
    // Complete first entry, then EOF with no end-of-archive marker.
    EXPECT_TRUE(validate(tar_entry("boot.img", "BOOTDATA")) != ExitCode::Success);
}

void test_FirmwarePackage_EmptyRawImageRejected() {
    EXPECT_TRUE(validate(tar_entry("boot.img", "") + tar_end()) != ExitCode::Success);
}

void test_FirmwarePackage_EmptyLz4ImageRejected() {
    EXPECT_TRUE(validate(tar_entry("boot.img.lz4", lz4_frame("")) + tar_end()) != ExitCode::Success);
}

void test_FirmwarePackage_Lz4TrailingBytesRejected() {
    const std::string tar = tar_entry("boot.img.lz4", lz4_frame(std::string(4096, 'B')) + "GARBAGE") + tar_end();
    EXPECT_TRUE(validate(tar) != ExitCode::Success);
}

void test_FirmwarePackage_Lz4MissingEndMarkerRejected() {
    std::string frame = lz4_frame(std::string(4096, 'B'));
    frame.resize(frame.size() - 4);
    EXPECT_TRUE(validate(tar_entry("boot.img.lz4", frame) + tar_end()) != ExitCode::Success);
}

void test_FirmwarePackage_TarMd5ValidPasses() {
    // MD5 of tar_entry("boot.img", "BOOTDATA") + tar_end(), computed offline.
    const std::string tar = tar_entry("boot.img", "BOOTDATA") + tar_end();
    const std::string path = write_temp(tar + "dc94b996a9611ce238209e06d14e8a38  firmware.tar\n", ".tar.md5");
    UsbDevice usb;
    const PitTable table = make_table();
    const ExitCode rc = process_tar_file(path, usb, table, false);
    std::filesystem::remove(path);
    EXPECT_TRUE(rc == ExitCode::Success);
}

void test_FirmwarePackage_TarMd5MismatchRejected() {
    const std::string tar = tar_entry("boot.img", "BOOTDATA") + tar_end();
    const std::string path = write_temp(tar + "00000000000000000000000000000000  firmware.tar\n", ".tar.md5");
    UsbDevice usb;
    const PitTable table = make_table();
    const ExitCode rc = process_tar_file(path, usb, table, false);
    std::filesystem::remove(path);
    EXPECT_TRUE(rc != ExitCode::Success);
}

void test_FirmwarePackage_FileOnlySkipsPitMatch() {
    // The pre-handshake pass cannot know the PIT yet: an unknown entry
    // passes file validation and is caught by the PIT pass instead.
    const std::string path = write_temp(tar_entry("mystery.img", "???") + tar_end());
    UsbDevice usb;
    const PitTable table = make_table();
    const ExitCode file_rc =
        process_tar_file(path, usb, table, false, false, false, false, nullptr, TarValidation::FileOnly);
    const ExitCode pit_rc =
        process_tar_file(path, usb, table, false, false, false, false, nullptr, TarValidation::PitOnly);
    std::filesystem::remove(path);
    EXPECT_TRUE(file_rc == ExitCode::Success);
    EXPECT_TRUE(pit_rc != ExitCode::Success);
}

void test_FirmwarePackage_TransferBytesAreTheDecompressedSizes() {
    // The device is told how many bytes it will receive. LZ4 entries travel decompressed, so the
    // total has to count the image, not the frame: counting the .tar files made the on-device
    // progress run past 100% (#315).
    const std::string payload(100000, 'L');
    const std::string tar = tar_entry("boot.img", std::string(4096, 'R')) +
                            tar_entry("recovery.img.lz4", lz4_frame(payload)) + tar_end();
    const std::string path = write_temp(tar);
    UsbDevice usb;
    const PitTable table = make_table();
    uint64_t transferred = 0;
    const ExitCode rc = process_tar_file(path, usb, table, false, false, false, false, nullptr,
                                         TarValidation::FileOnly, &transferred);
    std::filesystem::remove(path);
    EXPECT_TRUE(rc == ExitCode::Success);
    EXPECT_EQ(transferred, static_cast<uint64_t>(4096 + payload.size()));
}

void test_FirmwarePackage_TransferBytesSkipPackageMetadata() {
    const std::string tar = tar_entry("meta-data/fota.zip", std::string(1000, 'F')) +
                            tar_entry("boot.img", std::string(4096, 'R')) + tar_end();
    const std::string path = write_temp(tar);
    UsbDevice usb;
    const PitTable table = make_table();
    uint64_t transferred = 0;
    const ExitCode rc = process_tar_file(path, usb, table, false, false, false, false, nullptr,
                                         TarValidation::FileOnly, &transferred);
    std::filesystem::remove(path);
    EXPECT_TRUE(rc == ExitCode::Success);
    EXPECT_EQ(transferred, static_cast<uint64_t>(4096));
}

void test_FirmwarePackage_TransferBytesCountWholeFrameWithShortBlocks() {
    // A frame with a short block in the middle is flashed through the uncompressed path, so its
    // contribution is the whole decompressed size the frame declares.
    const std::string tar = tar_entry("boot.img.lz4", short_middle_block_frame()) + tar_end();
    const std::string path = write_temp(tar);
    UsbDevice usb;
    const PitTable table = make_table();
    uint64_t transferred = 0;
    const ExitCode rc = process_tar_file(path, usb, table, false, false, false, false, nullptr,
                                         TarValidation::FileOnly, &transferred);
    std::filesystem::remove(path);
    EXPECT_TRUE(rc == ExitCode::Success);
    EXPECT_EQ(transferred, static_cast<uint64_t>(3 * 1024 * 1024));
}

REGISTER_TEST(FirmwarePackage, ValidArchivePasses);
REGISTER_TEST(FirmwarePackage, TruncatedArchiveRejected);
REGISTER_TEST(FirmwarePackage, DataAfterEndMarkerRejected);
REGISTER_TEST(FirmwarePackage, UnknownEntryRejected);
REGISTER_TEST(FirmwarePackage, DuplicateAcrossArchivesWarnsOnly);
REGISTER_TEST(FirmwarePackage, DuplicateInsideArchiveRejected);
REGISTER_TEST(FirmwarePackage, NoFlashableEntriesRejected);
REGISTER_TEST(FirmwarePackage, ValidLz4Passes);
REGISTER_TEST(FirmwarePackage, CorruptLz4RejectedInValidation);
REGISTER_TEST(FirmwarePackage, TruncatedAtEntryBoundaryRejected);
REGISTER_TEST(FirmwarePackage, EmptyRawImageRejected);
REGISTER_TEST(FirmwarePackage, EmptyLz4ImageRejected);
REGISTER_TEST(FirmwarePackage, Lz4TrailingBytesRejected);
REGISTER_TEST(FirmwarePackage, TransferBytesAreTheDecompressedSizes);
REGISTER_TEST(FirmwarePackage, TransferBytesSkipPackageMetadata);
REGISTER_TEST(FirmwarePackage, TransferBytesCountWholeFrameWithShortBlocks);
REGISTER_TEST(FirmwarePackage, Lz4MissingEndMarkerRejected);
REGISTER_TEST(FirmwarePackage, TarMd5ValidPasses);
REGISTER_TEST(FirmwarePackage, TarMd5MismatchRejected);
REGISTER_TEST(FirmwarePackage, FileOnlySkipsPitMatch);

void test_FirmwarePackage_FileOnlyAcceptsValidFrameWithShortBlock() {
    // The pass odin4.cpp actually runs before the handshake is FileOnly. A frame with a short block in
    // the middle is valid and decodes fine, so it must pass; the compressed path refuses it later and
    // the uncompressed path writes it.
    const std::string tar = tar_entry("boot.img.lz4", short_middle_block_frame()) + tar_end();
    EXPECT_TRUE(validate_file_only(tar) == ExitCode::Success);
}
REGISTER_TEST(FirmwarePackage, FileOnlyAcceptsValidFrameWithShortBlock);

void test_FirmwarePackage_FileOnlyRejectsBadFrameChecksums() {
    // Header checksum and content checksum are what tell a damaged frame from a valid one now that a
    // valid frame is no longer rejected for its block layout.
    // lz4_frame() writes no content size, so its descriptor is FLG + BD and the header checksum is
    // the last of the seven header bytes.
    std::string bad_header = lz4_frame(std::string(4096, 'B'));
    bad_header[6] = static_cast<char>(bad_header[6] ^ 0x5A);
    EXPECT_TRUE(validate_file_only(tar_entry("boot.img.lz4", bad_header) + tar_end()) == ExitCode::Firmware);

    std::string bad_content = lz4_frame_checksummed(std::string(4096, 'B'));
    bad_content.back() = static_cast<char>(bad_content.back() ^ 0xFF);
    EXPECT_TRUE(validate_file_only(tar_entry("boot.img.lz4", bad_content) + tar_end()) == ExitCode::Firmware);
}
REGISTER_TEST(FirmwarePackage, FileOnlyRejectsBadFrameChecksums);

void test_FirmwarePackage_TempSpaceNeedsRoomToSpare() {
    // The fallback writes a whole decompressed image into the temporary directory, so "it fits
    // exactly" is not enough: the check keeps a margin. Exercised directly because a full filesystem
    // cannot be produced as an unprivileged user, and because the C++ runtime caches the temporary
    // directory path for the life of the process, so a test cannot point TMPDIR somewhere else.
    const uint64_t needed = 100ull * 1024 * 1024;
    const uint64_t margin = 64ull * 1024 * 1024;
    EXPECT_FALSE(temp_space_is_enough(needed, needed));
    EXPECT_FALSE(temp_space_is_enough(needed + margin, needed));
    EXPECT_TRUE(temp_space_is_enough(needed + margin + 1, needed));
    EXPECT_TRUE(temp_space_is_enough(needed + margin + 1024, needed));
}
REGISTER_TEST(FirmwarePackage, TempSpaceNeedsRoomToSpare);
