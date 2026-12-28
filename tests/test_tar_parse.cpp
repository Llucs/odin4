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
#include "../src/firmware/tar_parse.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <string>

namespace {

using namespace odin4::tar;

auto make_header(const std::string& name, uint64_t size, const std::string& prefix = "") -> std::array<char, 512> {
    std::array<char, 512> h{};
    std::memcpy(h.data(), name.data(), name.size());
    const std::string octal = [&size] {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%011llo", static_cast<unsigned long long>(size));
        return std::string(buf);
    }();
    std::memcpy(h.data() + 124, octal.data(), octal.size());
    h[156] = '0';
    std::memcpy(h.data() + 257, "ustar", 5);
    std::memcpy(h.data() + 345, prefix.data(), prefix.size());
    uint64_t sum = 0;
    for (int i = 0; i < 512; ++i) {
        sum += (i >= 148 && i < 156) ? ' ' : static_cast<unsigned char>(h[static_cast<std::size_t>(i)]);
    }
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%06llo", static_cast<unsigned long long>(sum));
    std::memcpy(h.data() + 148, buf, 6);
    return h;
}

void test_TarParse_OctalAndBase256() {
    uint64_t out = 0;
    EXPECT_TRUE(parse_tar_size("00000000144", 11, out));
    EXPECT_EQ(out, uint64_t{100});
    EXPECT_FALSE(parse_octal_u64("9999999999999999999999", 22, out));

    // Base-256: 0x80 marker, then a big-endian value (sizes >= 8 GiB).
    char field[12] = {};
    field[0] = static_cast<char>(0x80);
    const uint64_t big = 9ULL * 1024 * 1024 * 1024;
    for (int i = 0; i < 8; ++i) {
        field[11 - i] = static_cast<char>((big >> (8 * i)) & 0xFF);
    }
    EXPECT_TRUE(parse_tar_size(field, 12, out));
    EXPECT_EQ(out, big);
    field[0] = static_cast<char>(0xFF);
    EXPECT_FALSE(parse_tar_size(field, 12, out));
}

void test_TarParse_HeaderAndFilename() {
    const auto header = make_header("boot.img", 4);
    EXPECT_TRUE(tar_header_checksum_valid(header.data()));
    auto broken = header;
    broken[0] = 'X';
    EXPECT_FALSE(tar_header_checksum_valid(broken.data()));

    std::string gnu;
    std::string pax;
    EXPECT_STREQ(resolve_tar_filename(header.data(), gnu, pax), "boot.img");

    const auto prefixed = make_header("system.img", 4, "meta-data");
    EXPECT_STREQ(resolve_tar_filename(prefixed.data(), gnu, pax), "meta-data/system.img");

    gnu = "long/name.img";
    EXPECT_STREQ(resolve_tar_filename(header.data(), gnu, pax), "long/name.img");
    EXPECT_TRUE(gnu.empty());
}

void test_TarParse_PaxRecords() {
    PaxPending pending;
    const std::string records = "21 path=recovery.img\n"
                                "13 size=4096\n";
    EXPECT_TRUE(parse_pax_records(records.data(), records.size(), true, pending));
    EXPECT_STREQ(pending.path, "recovery.img");
    EXPECT_TRUE(pending.has_size);
    EXPECT_EQ(pending.size, uint64_t{4096});

    // A global ('g') header may not override the size.
    PaxPending global;
    EXPECT_TRUE(parse_pax_records(records.data(), records.size(), false, global));
    EXPECT_FALSE(global.has_size);

    PaxPending bad;
    const std::string invalid = "32 size=99999999999999999999999\n";
    EXPECT_FALSE(parse_pax_records(invalid.data(), invalid.size(), true, bad));
}

} // namespace

REGISTER_TEST(TarParse, OctalAndBase256);
REGISTER_TEST(TarParse, HeaderAndFilename);
REGISTER_TEST(TarParse, PaxRecords);
