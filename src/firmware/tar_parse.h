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

#ifndef ODIN4_TAR_PARSE_H
#define ODIN4_TAR_PARSE_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace odin4::tar {

// TAR header parsing shared by process_tar_file and the fuzz target: one
// implementation, so what is fuzzed is what runs. Headers are 512-byte blocks.

auto tar_field_string(const char* field, std::size_t max_len) -> std::string;
auto parse_octal_u64(const char* field, std::size_t len, uint64_t& out) -> bool;
// Octal, or base-256 for sizes that do not fit the ustar size field.
auto parse_tar_size(const char* field, std::size_t len, uint64_t& out) -> bool;
auto is_all_zeros_block(const char* header) -> bool;
auto tar_header_checksum_valid(const char* header) -> bool;
auto sanitize_tar_name(const std::string& s) -> std::string;
auto base_name_from_path(const std::string& p) -> std::string;

// State a PAX extended header ('x'/'g') leaves for the next entry.
struct PaxPending {
    std::string path;
    bool has_size = false;
    uint64_t size = 0;
};

// Parses PAX records into `pending`. `allow_size` is set for 'x' headers only,
// matching process_tar_file. Returns false on an invalid size record.
auto parse_pax_records(const char* data, std::size_t size, bool allow_size, PaxPending& pending) -> bool;

// The entry name process_tar_file acts on: a pending GNU long name wins over a
// pending PAX path, which wins over the ustar prefix + name. Consumes the
// pending name it uses and sanitizes the result.
auto resolve_tar_filename(const char* header, std::string& pending_gnu_long_name,
                          std::string& pending_pax_path) -> std::string;

} // namespace odin4::tar

#endif // ODIN4_TAR_PARSE_H
