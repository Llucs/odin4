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

auto validate(const std::string& bytes, std::unordered_set<uint32_t>* shared = nullptr) -> ExitCode {
    const std::string path = write_temp(bytes);
    UsbDevice usb;
    const PitTable table = make_table();
    const ExitCode rc = process_tar_file(path, usb, table, false, false, false, false, shared);
    std::filesystem::remove(path);
    return rc;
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
REGISTER_TEST(FirmwarePackage, Lz4MissingEndMarkerRejected);
REGISTER_TEST(FirmwarePackage, TarMd5ValidPasses);
REGISTER_TEST(FirmwarePackage, TarMd5MismatchRejected);
REGISTER_TEST(FirmwarePackage, FileOnlySkipsPitMatch);
