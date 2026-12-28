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
#include "../src/core/logger.h"
#include "../src/protocol/pit_parse.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

auto make_pit(uint32_t identifier, const std::string& partition,
              const std::string& file) -> std::vector<unsigned char> {
    std::vector<unsigned char> pit(28 + 132, 0);
    auto put32 = [&pit](std::size_t off, uint32_t v) { std::memcpy(pit.data() + off, &v, sizeof(v)); };
    put32(0, 0x12349876);
    put32(4, 1);
    put32(28 + 8, identifier);
    put32(28 + 24, 1024);
    std::memcpy(pit.data() + 28 + 36, partition.data(), partition.size());
    std::memcpy(pit.data() + 28 + 68, file.data(), file.size());
    return pit;
}

struct SilenceLog {
    LogLevel previous = get_log_level();
    SilenceLog() {
        set_log_level(LogLevel::Off);
    }
    ~SilenceLog() {
        set_log_level(previous);
    }
};

void test_PitParse_Valid() {
    SilenceLog silence;
    PitTable table;
    EXPECT_TRUE(odin4::pit::parse_pit_bytes(table, make_pit(7, "BOOT", "boot.img")));
    EXPECT_EQ(table.entry_count, 1U);
    EXPECT_EQ(table.entries.size(), std::size_t{1});
    EXPECT_EQ(table.entries[0].identifier, 7U);
    EXPECT_STREQ(std::string(table.entries[0].partition_name), "BOOT");
}

void test_PitParse_Rejects() {
    SilenceLog silence;
    PitTable table;
    EXPECT_FALSE(odin4::pit::parse_pit_bytes(table, {}));
    EXPECT_FALSE(odin4::pit::parse_pit_bytes(table, std::vector<unsigned char>(27, 0)));

    auto bad_magic = make_pit(1, "BOOT", "boot.img");
    bad_magic[0] = 0;
    EXPECT_FALSE(odin4::pit::parse_pit_bytes(table, bad_magic));

    auto truncated = make_pit(1, "BOOT", "boot.img");
    truncated.resize(28 + 100);
    EXPECT_FALSE(odin4::pit::parse_pit_bytes(table, truncated));

    // A slash in a partition name is rejected by the real parser; the old
    // fuzz-only copy accepted it.
    EXPECT_FALSE(odin4::pit::parse_pit_bytes(table, make_pit(1, "BO/OT", "boot.img")));
}

} // namespace

REGISTER_TEST(PitParse, Valid);
REGISTER_TEST(PitParse, Rejects);
