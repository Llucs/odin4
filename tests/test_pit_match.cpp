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

#include "test_framework.h"
#include "../src/firmware/name_utils.h"
#include "../src/firmware/pit_match.h"

#include <algorithm>
#include <cstring>
#include <initializer_list>
#include <string>

namespace {

auto make_entry(uint32_t identifier, const std::string& partition, const std::string& file) -> PitEntry {
    PitEntry entry{};
    entry.identifier = identifier;
    const size_t part_len = std::min<size_t>(partition.size(), sizeof(entry.partition_name) - 1);
    const size_t file_len = std::min<size_t>(file.size(), sizeof(entry.file_name) - 1);
    std::memcpy(entry.partition_name, partition.data(), part_len);
    std::memcpy(entry.file_name, file.data(), file_len);
    return entry;
}

auto make_table(std::initializer_list<PitEntry> entries) -> PitTable {
    PitTable table;
    table.entries.assign(entries.begin(), entries.end());
    table.entry_count = static_cast<uint32_t>(table.entries.size());
    return table;
}

/// The three values process_tar_file derives for one archive member.
struct ArchiveMember {
    std::string basename;
    std::string sanitized;
    std::string path_lower;
};

auto member(const std::string& path) -> ArchiveMember {
    const size_t pos = path.find_last_of('/');
    const std::string base = pos == std::string::npos ? path : path.substr(pos + 1);
    return {base, to_lower_copy(sanitize_filename(base)), to_lower_copy(path)};
}

auto select(const PitTable& table, const ArchiveMember& m) -> const PitEntry* {
    return odin4::pit_match::select_entry(table, m.basename, m.sanitized, m.path_lower);
}

} // namespace

void test_PitMatch_MatchesByFileName() {
    const PitTable table = make_table({make_entry(5, "BOOT", "boot.img")});
    const PitEntry* entry = select(table, member("boot.img"));
    EXPECT_TRUE(entry != nullptr);
    EXPECT_EQ(entry->identifier, 5u);
}

void test_PitMatch_MatchesByFileNameWithImageExtension() {
    const PitTable table = make_table({make_entry(5, "BOOT", "boot.img")});
    const PitEntry* entry = select(table, member("boot.img.lz4"));
    EXPECT_TRUE(entry != nullptr);
    EXPECT_EQ(entry->identifier, 5u);
}

void test_PitMatch_MatchesByPartitionName() {
    const PitTable table = make_table({make_entry(37, "RECOVERY", "")});
    const PitEntry* entry = select(table, member("recovery.img"));
    EXPECT_TRUE(entry != nullptr);
    EXPECT_EQ(entry->identifier, 37u);
}

void test_PitMatch_MatchesByFullArchivePath() {
    const PitTable table = make_table({make_entry(3, "X", "firmware/boot.img")});
    const PitEntry* entry = select(table, member("firmware/boot.img"));
    EXPECT_TRUE(entry != nullptr);
    EXPECT_EQ(entry->identifier, 3u);
}

void test_PitMatch_MatchesCaseInsensitively() {
    const PitTable table = make_table({make_entry(5, "boot", "BOOT.IMG")});
    const PitEntry* entry = select(table, member("Boot.Img"));
    EXPECT_TRUE(entry != nullptr);
    EXPECT_EQ(entry->identifier, 5u);
}

void test_PitMatch_SkipsUnnamedEntryBeforeNamedOne() {
    // The unnamed entry comes first and its file name matches the archive member. It must not win:
    // an entry without a partition name cannot be flashed.
    const PitTable table = make_table({make_entry(0, "", "boot.img"), make_entry(5, "BOOT", "boot.img")});
    const PitEntry* entry = select(table, member("boot.img"));
    EXPECT_TRUE(entry != nullptr);
    EXPECT_EQ(entry->identifier, 5u);
    EXPECT_STREQ(odin4::pit_match::field_to_string(entry->partition_name, 32), "BOOT");
}

void test_PitMatch_UnnamedEntryNeverMatches() {
    const PitTable table = make_table({make_entry(0, "", "boot.img")});
    EXPECT_TRUE(select(table, member("boot.img")) == nullptr);
}

void test_PitMatch_UnnamedEntryWithMatchingPathNeverMatches() {
    // Same rule for the full-path alternative.
    const PitTable table = make_table({make_entry(0, "", "firmware/boot.img")});
    EXPECT_TRUE(select(table, member("firmware/boot.img")) == nullptr);
}

void test_PitMatch_PartitionNameOnlySpacesIsUnnamed() {
    const PitTable table = make_table({make_entry(0, "   ", "boot.img")});
    EXPECT_TRUE(select(table, member("boot.img")) == nullptr);
}

void test_PitMatch_NoMatchReturnsNull() {
    const PitTable table = make_table({make_entry(5, "BOOT", "boot.img")});
    EXPECT_TRUE(select(table, member("system.img")) == nullptr);
}

void test_PitMatch_EmptyTableReturnsNull() {
    const PitTable table;
    EXPECT_TRUE(select(table, member("boot.img")) == nullptr);
}

void test_PitMatch_FieldToStringTrimsBlanks() {
    const PitEntry entry = make_entry(1, "BOOT   ", "boot.img\t");
    EXPECT_STREQ(odin4::pit_match::field_to_string(entry.partition_name, 32), "BOOT");
    EXPECT_STREQ(odin4::pit_match::field_to_string(entry.file_name, 32), "boot.img");
}

void test_PitMatch_SanitizeFilenameStripsImageExtensions() {
    EXPECT_STREQ(sanitize_filename("boot.img.lz4"), "boot");
    EXPECT_STREQ(sanitize_filename("SUPER.IMG"), "SUPER");
    EXPECT_STREQ(sanitize_filename("modem.bin"), "modem");
    EXPECT_STREQ(sanitize_filename("cache.ext4"), "cache");
    EXPECT_STREQ(sanitize_filename("odin4"), "odin4");
}

REGISTER_TEST(PitMatch, MatchesByFileName);
REGISTER_TEST(PitMatch, MatchesByFileNameWithImageExtension);
REGISTER_TEST(PitMatch, MatchesByPartitionName);
REGISTER_TEST(PitMatch, MatchesByFullArchivePath);
REGISTER_TEST(PitMatch, MatchesCaseInsensitively);
REGISTER_TEST(PitMatch, SkipsUnnamedEntryBeforeNamedOne);
REGISTER_TEST(PitMatch, UnnamedEntryNeverMatches);
REGISTER_TEST(PitMatch, UnnamedEntryWithMatchingPathNeverMatches);
REGISTER_TEST(PitMatch, PartitionNameOnlySpacesIsUnnamed);
REGISTER_TEST(PitMatch, NoMatchReturnsNull);
REGISTER_TEST(PitMatch, EmptyTableReturnsNull);
REGISTER_TEST(PitMatch, FieldToStringTrimsBlanks);
REGISTER_TEST(PitMatch, SanitizeFilenameStripsImageExtensions);
