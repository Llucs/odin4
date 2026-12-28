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

#include "protocol/pit_parse.h"

#include <cstdint>
#include <cstring>
#include <format>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#include "core/logger.h"
#include "protocol/thor_protocol.h"

namespace odin4::pit {

auto parse_pit_bytes(PitTable& pit_table, const std::vector<unsigned char>& pit_data) -> bool {
    // Checked once so a silenced logger (fuzzing) does not pay for std::format
    // on every rejected input.
    const bool logging = get_log_level() != LogLevel::Off;
    if (pit_data.size() < 28) {
        if (logging)
            log_error(std::format("PIT data too small: {}", pit_data.size()));
        return false;
    }

    auto read_u32 = [&](size_t off) -> uint32_t {
        uint32_t v = 0;
        std::memcpy(&v, pit_data.data() + off, sizeof(v));
        return le32_to_h(v);
    };
    auto read_u16 = [&](size_t off) -> uint16_t {
        uint16_t v = 0;
        std::memcpy(&v, pit_data.data() + off, sizeof(v));
        return static_cast<uint16_t>(le16toh(v));
    };

    const uint32_t file_id = read_u32(0);
    if (file_id != 0x12349876) {
        std::ostringstream oss;
        oss << std::hex << file_id;
        if (logging)
            log_error("PIT file identifier mismatch: 0x" + oss.str());
        return false;
    }

    pit_table.entry_count = read_u32(4);
    if (pit_table.entry_count == 0 || pit_table.entry_count > 8192) {
        if (logging)
            log_error(std::format("Invalid PIT entry count: {}", pit_table.entry_count));
        return false;
    }

    std::memcpy(pit_table.com_tar2, pit_data.data() + 8, 8);
    std::memcpy(pit_table.cpu_bl_id, pit_data.data() + 16, 8);
    pit_table.lu_count = read_u16(24);
    pit_table.reserved = read_u16(26);

    pit_table.header_size = 28;
    const size_t entry_size = 132;
    const size_t required = pit_table.header_size + static_cast<size_t>(pit_table.entry_count) * entry_size;
    if (pit_data.size() < required) {
        if (logging)
            log_error(std::format("PIT truncated: expected at least {} bytes", required));
        return false;
    }

    pit_table.entries.clear();
    pit_table.entries.reserve(pit_table.entry_count);

    auto extract_field = [](const char* field, size_t max_len) -> std::string {
        size_t n = 0;
        while (n < max_len && field[n] != '\0')
            ++n;
        std::string s(field, n);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t'))
            s.pop_back();
        return s;
    };

    auto is_valid_pit_string = [](const std::string& s) -> bool {
        for (unsigned char c : s) {
            if (c < 0x20 || c > 0x7E)
                return false;
            if (c == '/' || c == '\\')
                return false;
        }
        return true;
    };

    std::unordered_set<uint32_t> seen_identifiers;

    for (uint32_t i = 0; i < pit_table.entry_count; ++i) {
        const size_t off = pit_table.header_size + static_cast<size_t>(i) * entry_size;
        PitEntry e = {};
        e.binary_type = read_u32(off + 0);
        e.device_type = read_u32(off + 4);
        e.identifier = read_u32(off + 8);
        e.attributes = read_u32(off + 12);
        e.update_attributes = read_u32(off + 16);
        e.block_size_or_offset = read_u32(off + 20);
        e.block_count = read_u32(off + 24);
        e.file_offset = read_u32(off + 28);
        e.file_size = read_u32(off + 32);
        std::memcpy(e.partition_name, pit_data.data() + off + 36, 32);
        std::memcpy(e.file_name, pit_data.data() + off + 68, 32);
        std::memcpy(e.fota_name, pit_data.data() + off + 100, 32);

        const std::string part_name = extract_field(e.partition_name, 32);
        const std::string file_name = extract_field(e.file_name, 32);

        // Heimdall's PitData::Unpack accepts any entry; empty names and identifier 0 (primary bootloader
        // on older devices) occur in real PITs, so they are not errors. Unnamed entries are simply never
        // matched to a firmware file (see process_tar_file).
        if (!is_valid_pit_string(part_name)) {
            if (logging)
                log_error(std::format("PIT entry {} has an invalid partition name: '{}'", i, part_name));
            return false;
        }
        if (!file_name.empty() && !is_valid_pit_string(file_name)) {
            if (logging)
                log_error(std::format("PIT entry {} has an invalid file name: '{}'", i, file_name));
            return false;
        }

        if (!seen_identifiers.insert(e.identifier).second) {
            if (logging)
                log_warn(std::format("PIT contains duplicate partition identifier: {}", e.identifier));
        }

        if (e.block_count != 0) {
            const auto a = static_cast<uint64_t>(e.block_size_or_offset);
            const auto b = static_cast<uint64_t>(e.block_count);
            const uint64_t prod = a * b;
            if (a != 0 && prod / a != b) {
                if (logging)
                    log_error(std::format("PIT entry {} has an overflow in block size/count", i));
                return false;
            }
        }

        pit_table.entries.push_back(e);
    }

    if (logging)
        log_info(std::format("Received PIT entries: {}", pit_table.entry_count));
    return true;
}

} // namespace odin4::pit
