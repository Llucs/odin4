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

// Walks an in-memory archive the way process_tar_file walks the file: same
// header checksum, size (octal and base-256), GNU long name, PAX records and
// filename resolution, all from odin4::tar. Entry payloads are skipped by
// offset instead of streamed to a device; the .tar.md5 trailer locator runs
// over the whole input as well.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include "firmware/tar_md5_trailer.h"
#include "firmware/tar_parse.h"

namespace {

using namespace odin4::tar;

void walk_archive(const char* data, std::size_t size) {
    std::string pending_gnu_long_name;
    PaxPending pax_pending;
    std::size_t pos = 0;

    while (pos + 512 <= size) {
        const char* header = data + pos;
        if (is_all_zeros_block(header)) {
            break;
        }
        if (!tar_header_checksum_valid(header)) {
            break;
        }

        uint64_t data_size = 0;
        if (!parse_tar_size(header + 124, 12, data_size)) {
            break;
        }
        const char typeflag = header[156];

        if (pax_pending.has_size && typeflag != 'x' && typeflag != 'g' && typeflag != 'L') {
            data_size = pax_pending.size;
            pax_pending.has_size = false;
        }

        const std::string filename = resolve_tar_filename(header, pending_gnu_long_name, pax_pending.path);
        (void) base_name_from_path(filename);

        const std::size_t data_start = pos + 512;
        if (data_size > size - data_start) {
            break;
        }
        const char* payload = data + data_start;

        if (typeflag == 'L') {
            if (data_size > 1024 * 1024) {
                break;
            }
            std::string long_name(payload, static_cast<std::size_t>(data_size));
            const std::size_t nul = long_name.find('\0');
            if (nul != std::string::npos) {
                long_name = long_name.substr(0, nul);
            }
            pending_gnu_long_name = sanitize_tar_name(long_name);
        } else if (typeflag == 'x' || typeflag == 'g') {
            if (data_size > 1024 * 1024) {
                break;
            }
            if (!parse_pax_records(payload, static_cast<std::size_t>(data_size), typeflag == 'x', pax_pending)) {
                break;
            }
        }

        const uint64_t padded = data_size + ((512 - (data_size % 512)) % 512);
        if (padded > size - data_start) {
            break;
        }
        pos = data_start + static_cast<std::size_t>(padded);
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    const char* bytes = reinterpret_cast<const char*>(data);
    walk_archive(bytes, size);
    if (size >= 32) {
        const tar_md5::TrailerPos trailer = tar_md5::locate_trailer(bytes, size, 0);
        // Volatile sink, same reason as fuzz_thor: a discarded result lets
        // the optimizer delete the trailer scan.
        static volatile int64_t sink = 0;
        sink = sink ^ trailer.md5_pos ^ trailer.trailer_start;
    }
    return 0;
}
