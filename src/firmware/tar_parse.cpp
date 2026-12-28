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

#include "firmware/tar_parse.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <ranges>
#include <span>
#include <string>

namespace odin4::tar {

auto tar_field_string(const char* field, size_t max_len) -> std::string {
    size_t n = 0;
    while (n < max_len && field[n] != '\0') {
        ++n;
    }
    std::string s(field, n);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    return s;
}

auto parse_octal_u64(const char* field, size_t len, uint64_t& out) -> bool {
    out = 0;
    if ((field == nullptr) || len == 0) {
        return true;
    }

    size_t i = 0;
    while (i < len && (field[i] == ' ' || field[i] == '\t')) {
        ++i;
    }
    if (i < len && field[i] == '\0') {
        return true;
    }

    bool any = false;
    for (; i < len; ++i) {
        const auto c = static_cast<unsigned char>(field[i]);
        if (c == '\0' || c == ' ' || c == '\t') {
            break;
        }
        if (c < '0' || c > '7') {
            return false;
        }
        const uint64_t prev = out;
        out = (out << 3) + static_cast<uint64_t>(c - '0');
        if ((out >> 3) != prev) {
            return false;
        }
        any = true;
    }

    if (!any) {
        out = 0;
    }
    return true;
}

// Sizes of 8 GiB and above do not fit the 11 octal digits of a ustar size field. GNU tar (and Samsung's
// packaging tools) then store them in base-256: first byte 0x80, followed by a big-endian value.
auto parse_tar_size(const char* field, size_t len, uint64_t& out) -> bool {
    if ((field == nullptr) || len == 0) {
        out = 0;
        return true;
    }
    const auto marker = static_cast<unsigned char>(field[0]);
    if ((marker & 0x80U) == 0) {
        return parse_octal_u64(field, len, out);
    }
    if (marker != 0x80U) {
        return false; // 0xFF marks a negative number, which is never a valid size.
    }

    out = 0;
    for (size_t i = 1; i < len; ++i) {
        const auto b = static_cast<unsigned char>(field[i]);
        if ((out >> 56) != 0) {
            return false; // would overflow 64 bits
        }
        out = (out << 8) | b;
    }
    return true;
}

auto is_all_zeros_block(const char* header) -> bool {
    return std::ranges::all_of(std::span(header, 512), [](char c) { return c == 0; });
}

auto tar_header_checksum_valid(const char* header) -> bool {
    uint64_t expected = 0;
    if (!parse_octal_u64(header + 148, 8, expected)) {
        return false;
    }

    uint64_t sum_unsigned = 0;
    int64_t sum_signed = 0;
    for (int i = 0; i < 512; ++i) {
        unsigned char u = 0;
        if (i >= 148 && i < 156) {
            u = static_cast<unsigned char>(' ');
        } else {
            u = static_cast<unsigned char>(header[i]);
        }
        sum_unsigned += static_cast<uint64_t>(u);
        sum_signed += static_cast<int64_t>(static_cast<int8_t>(u));
    }

    if (expected == sum_unsigned) {
        return true;
    }
    if (sum_signed >= 0 && expected == static_cast<uint64_t>(sum_signed)) {
        return true;
    }
    return false;
}

auto sanitize_tar_name(const std::string& s) -> std::string {
    std::string out = s;
    while (!out.empty() && (out.back() == '\0' || out.back() == '\n' || out.back() == '\r')) {
        out.pop_back();
    }
    return out;
}

auto base_name_from_path(const std::string& p) -> std::string {
    const size_t pos = p.find_last_of("/\\");
    if (pos == std::string::npos) {
        return p;
    }
    return p.substr(pos + 1);
}

auto parse_pax_records(const char* data, std::size_t size, bool allow_size, PaxPending& pending) -> bool {
    const std::string pax(data, size);
    std::size_t off = 0;
    while (off < pax.size()) {
        const std::size_t nl = pax.find('\n', off);
        const std::size_t line_end = (nl == std::string::npos) ? pax.size() : nl;
        const std::string line = pax.substr(off, line_end - off);
        const std::size_t space = line.find(' ');
        if (space != std::string::npos) {
            const std::string kv = line.substr(space + 1);
            const std::size_t eq = kv.find('=');
            if (eq != std::string::npos) {
                const std::string key = kv.substr(0, eq);
                const std::string val = kv.substr(eq + 1);
                if (key == "path") {
                    pending.path = sanitize_tar_name(val);
                } else if (key == "size" && allow_size) {
                    uint64_t v = 0;
                    bool ok = !val.empty();
                    for (const char c : val) {
                        if (c < '0' || c > '9' || (v > (UINT64_MAX - 9) / 10)) {
                            ok = false;
                            break;
                        }
                        v = v * 10 + static_cast<uint64_t>(c - '0');
                    }
                    if (!ok) {
                        return false;
                    }
                    pending.size = v;
                    pending.has_size = true;
                }
            }
        }
        if (nl == std::string::npos) {
            break;
        }
        off = nl + 1;
    }
    return true;
}

auto resolve_tar_filename(const char* header, std::string& pending_gnu_long_name,
                          std::string& pending_pax_path) -> std::string {
    std::string filename;
    if (!pending_gnu_long_name.empty()) {
        filename = pending_gnu_long_name;
        pending_gnu_long_name.clear();
    } else if (!pending_pax_path.empty()) {
        filename = pending_pax_path;
        pending_pax_path.clear();
    } else {
        const std::string name = tar_field_string(header, 100);
        if (std::memcmp(header + 257, "ustar", 5) == 0) {
            const std::string prefix = tar_field_string(header + 345, 155);
            if (!prefix.empty()) {
                filename = prefix + "/" + name;
            } else {
                filename = name;
            }
        } else {
            filename = name;
        }
    }
    return sanitize_tar_name(filename);
}

} // namespace odin4::tar
