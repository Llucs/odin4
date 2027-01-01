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

// Drives the real uncompressed flash loop (UsbDevice::flash_partition_stream) against a fake
// bootloader that speaks the wire format, so a failure at any step can be injected and the log line
// it produces checked. Issue #315: a device that stopped answering used to surface only as
// "Sequence N of M failed", with no reason and no byte count.

#include "test_framework.h"
#include "../src/usb/usb_device.h"
#include "../src/core/logger.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr std::size_t kOneMiB = 1024 * 1024;
// Two sequences: one full 30 MiB slice and a short last one.
constexpr std::uint64_t kImageSize = 31ULL * kOneMiB + 512;

// Collects the log lines the code under test emits.
class LogCapture {
  public:
    LogCapture() {
        set_log_callback([this](LogLevel level, const std::string& message) {
            lines.emplace_back(level, message);
        });
    }

    ~LogCapture() { set_log_callback(nullptr); }

    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;

    [[nodiscard]] auto contains(LogLevel level, const std::string& needle) const -> bool {
        return std::any_of(lines.begin(), lines.end(), [&](const auto& line) {
            return line.first == level && line.second.find(needle) != std::string::npos;
        });
    }

    [[nodiscard]] auto dump() const -> std::string {
        std::string out;
        for (const auto& line : lines) {
            out += line.second;
            out += '\n';
        }
        return out;
    }

  private:
    std::vector<std::pair<LogLevel, std::string>> lines;
};

// A bootloader that answers like a device in Download Mode and can fail at one chosen step.
class WireBootloader : public UsbDevice {
  public:
    enum class Failure {
        None,
        PartWrite,        // the data write of a file part fails
        PartNoReply,      // the file part is written but the ack never arrives
        PartReplyShort,   // the file part ack is 4 bytes instead of 8
        CommitWrite,      // the end-of-sequence request cannot be written
        CommitNoReply,    // the end-of-sequence request is written but never answered
        CommitAck,        // the end-of-sequence request is answered with a negative ack
        CommitFail,       // the end-of-sequence request is answered with BOOTLOADER_FAIL
    };

    Failure failure = Failure::None;
    int failure_sequence = 0;
    std::int32_t failure_ack = -4;

    std::vector<std::uint32_t> begin_sizes;
    std::vector<std::uint32_t> end_sizes;
    std::vector<bool> end_last;
    std::uint64_t parts_written = 0;

  protected:
    auto bulk_write_all(const void* data, size_t size, int, bool) -> bool override {
        const auto* bytes = static_cast<const unsigned char*>(data);
        if (size == 1024) {
            // A control request: command, subcommand, then the payload.
            std::uint32_t cmd = 0;
            std::uint32_t sub = 0;
            std::memcpy(&cmd, bytes, sizeof(cmd));
            std::memcpy(&sub, bytes + 4, sizeof(sub));
            pending_cmd = static_cast<int>(cmd);
            pending_sub = static_cast<int>(sub);
            if (cmd == 0x66 && sub == 0x02) {
                std::uint32_t announced = 0;
                std::memcpy(&announced, bytes + 8, sizeof(announced));
                begin_sizes.push_back(announced);
                sequence_index = static_cast<int>(begin_sizes.size()) - 1;
                parts_in_sequence = 0;
            } else if (cmd == 0x66 && sub == 0x03) {
                if (failing(Failure::CommitWrite)) return false;
                std::uint32_t fields[8]{};
                std::memcpy(fields, bytes + 8, sizeof(fields));
                end_sizes.push_back(fields[1]);
                end_last.push_back(fields[5] != 0);
            }
            return true;
        }
        if (failing(Failure::PartWrite)) return false;
        ++parts_written;
        ++parts_in_sequence;
        return true;
    }

    auto bulk_read_once(void* data, size_t size, int* actual_length, int, int, bool) -> bool override {
        if (data == nullptr || size < 8) return false;
        auto* bytes = static_cast<unsigned char*>(data);
        std::memset(bytes, 0, size);

        const int cmd = pending_cmd;
        const int sub = pending_sub;
        pending_cmd = 0;
        pending_sub = 0;

        if (cmd == 0x66 && sub == 0x03) {
            if (failing(Failure::CommitNoReply)) return false;
            // A rejection can arrive as a negative ack on the echoed id, or as BOOTLOADER_FAIL with
            // the code in the ack word; both are covered.
            std::int32_t id = 0x66;
            std::int32_t ack = 0;
            if (failing(Failure::CommitAck)) {
                ack = failure_ack;
            } else if (failing(Failure::CommitFail)) {
                id = -1;
                ack = failure_ack;
            }
            std::memcpy(bytes, &id, sizeof(id));
            std::memcpy(bytes + 4, &ack, sizeof(ack));
            if (actual_length != nullptr) *actual_length = 8;
            return true;
        }
        if (cmd != 0) {
            // Every other control request is acknowledged with the echoed id and a zero ack.
            const std::int32_t id = cmd;
            std::memcpy(bytes, &id, sizeof(id));
            if (actual_length != nullptr) *actual_length = 8;
            return true;
        }

        // A file part ack: id 0 with the part index in the ack word.
        if (failing(Failure::PartNoReply)) return false;
        const std::int32_t id = 0;
        const auto index = static_cast<std::int32_t>(parts_in_sequence - 1);
        std::memcpy(bytes, &id, sizeof(id));
        std::memcpy(bytes + 4, &index, sizeof(index));
        if (actual_length != nullptr) *actual_length = failing(Failure::PartReplyShort) ? 4 : 8;
        return true;
    }

    auto send_empty_transfer() -> bool override { return true; }

  private:
    [[nodiscard]] auto failing(Failure which) const -> bool {
        return failure == which && sequence_index == failure_sequence;
    }

    int pending_cmd = 0;
    int pending_sub = 0;
    int sequence_index = -1;
    std::uint32_t parts_in_sequence = 0;
};

auto make_stream() -> std::istringstream {
    std::string image(kImageSize, '\0');
    for (std::size_t i = 0; i < image.size(); ++i) {
        image[i] = static_cast<char>((i * 31 + 7) & 0xFF);
    }
    return std::istringstream(image, std::ios::binary);
}

auto flash(WireBootloader& bootloader, std::istringstream& stream) -> bool {
    PitEntry pit{};
    return bootloader.flash_partition_stream(stream, kImageSize, pit, /*large_partition=*/false);
}

void test_FlashLogging_SuccessStaysQuiet() {
    WireBootloader bootloader;
    auto stream = make_stream();
    LogCapture log;

    EXPECT_TRUE(flash(bootloader, stream));
    EXPECT_EQ(bootloader.begin_sizes.size(), static_cast<std::size_t>(2));
    EXPECT_EQ(bootloader.end_sizes.size(), static_cast<std::size_t>(2));
    EXPECT_EQ(bootloader.end_sizes.at(0), static_cast<std::uint32_t>(30 * kOneMiB));
    EXPECT_EQ(bootloader.end_sizes.at(1), static_cast<std::uint32_t>(kImageSize - 30 * kOneMiB));
    EXPECT_FALSE(bootloader.end_last.at(0));
    EXPECT_TRUE(bootloader.end_last.at(1));
    EXPECT_FALSE(log.contains(LogLevel::Error, ""));
}

void test_FlashLogging_NegativeAckNamesTheCode() {
    WireBootloader bootloader;
    bootloader.failure = WireBootloader::Failure::CommitAck;
    bootloader.failure_sequence = 1;
    auto stream = make_stream();
    LogCapture log;

    EXPECT_FALSE(flash(bootloader, stream));
    EXPECT_TRUE(log.contains(LogLevel::Error, "EndSequenceFlash failed with code -4 (Write)"));
    // The sequence message keeps its old prefix and now says how far the flash got: every byte of
    // the image was sent, the commit is what failed.
    EXPECT_TRUE(log.contains(LogLevel::Error, "Sequence 2 of 2 failed after 32506368 of 32506368 bytes"));
}

void test_FlashLogging_BootloaderFailNamesTheCode() {
    WireBootloader bootloader;
    bootloader.failure = WireBootloader::Failure::CommitFail;
    bootloader.failure_sequence = 0;
    bootloader.failure_ack = -6;
    auto stream = make_stream();
    LogCapture log;

    EXPECT_FALSE(flash(bootloader, stream));
    EXPECT_TRUE(log.contains(LogLevel::Error, "EndSequenceFlash failed with BOOTLOADER_FAIL (code=-6"));
}

void test_FlashLogging_CommitWriteFailureIsNotSilent() {
    WireBootloader bootloader;
    bootloader.failure = WireBootloader::Failure::CommitWrite;
    bootloader.failure_sequence = 1;
    auto stream = make_stream();
    LogCapture log;

    EXPECT_FALSE(flash(bootloader, stream));
    EXPECT_TRUE(log.contains(LogLevel::Error, "Command 0x66/0x03 could not be sent"));
    EXPECT_TRUE(log.contains(LogLevel::Error, "Sequence 2 of 2 failed after 32506368 of 32506368 bytes"));
}

void test_FlashLogging_CommitWithoutReplyIsNamed() {
    WireBootloader bootloader;
    bootloader.failure = WireBootloader::Failure::CommitNoReply;
    bootloader.failure_sequence = 0;
    auto stream = make_stream();
    LogCapture log;

    EXPECT_FALSE(flash(bootloader, stream));
    EXPECT_TRUE(log.contains(LogLevel::Error, "No reply to command 0x66/0x03"));
    EXPECT_TRUE(log.contains(LogLevel::Error, "Sequence 1 of 2 failed after 31457280 of 32506368 bytes"));
}

void test_FlashLogging_ShortPartReplyIsNamed() {
    WireBootloader bootloader;
    bootloader.failure = WireBootloader::Failure::PartReplyShort;
    bootloader.failure_sequence = 0;
    auto stream = make_stream();
    LogCapture log;

    EXPECT_FALSE(flash(bootloader, stream));
    EXPECT_TRUE(log.contains(LogLevel::Error, "File part 0 reply is 4 bytes, expected 8"));
    EXPECT_TRUE(log.contains(LogLevel::Error, "Sequence 1 of 2, file part 1 of 30 failed (0 of 32506368 bytes acknowledged)"));
}

void test_FlashLogging_MissingPartReplyIsNamed() {
    WireBootloader bootloader;
    bootloader.failure = WireBootloader::Failure::PartNoReply;
    bootloader.failure_sequence = 0;
    auto stream = make_stream();
    LogCapture log;

    EXPECT_FALSE(flash(bootloader, stream));
    EXPECT_TRUE(log.contains(LogLevel::Error, "No reply to file part 0"));
    EXPECT_TRUE(log.contains(LogLevel::Error, "Sequence 1 of 2, file part 1 of 30 failed"));
}

void test_FlashLogging_PartWriteFailureIsNamed() {
    WireBootloader bootloader;
    bootloader.failure = WireBootloader::Failure::PartWrite;
    bootloader.failure_sequence = 1;
    auto stream = make_stream();
    LogCapture log;

    EXPECT_FALSE(flash(bootloader, stream));
    EXPECT_TRUE(log.contains(LogLevel::Error, "File part 0 of the sequence could not be written"));
    EXPECT_TRUE(log.contains(LogLevel::Error, "Sequence 2 of 2, file part 1 of 2 failed (31457280 of 32506368 bytes acknowledged)"));
}

} // namespace

REGISTER_TEST(FlashLogging, SuccessStaysQuiet);
REGISTER_TEST(FlashLogging, NegativeAckNamesTheCode);
REGISTER_TEST(FlashLogging, BootloaderFailNamesTheCode);
REGISTER_TEST(FlashLogging, CommitWriteFailureIsNotSilent);
REGISTER_TEST(FlashLogging, CommitWithoutReplyIsNamed);
REGISTER_TEST(FlashLogging, ShortPartReplyIsNamed);
REGISTER_TEST(FlashLogging, MissingPartReplyIsNamed);
REGISTER_TEST(FlashLogging, PartWriteFailureIsNamed);
