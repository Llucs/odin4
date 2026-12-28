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

#include "odin4/fuzz_utils.h"
#include "protocol/thor_protocol.h"
#include "firmware/tar_md5_trailer.h"
#include "lz4/lz4frame.h"
#include <vector>
#include <string>
#include <cstring>

// PIT parsing - extracted from usb_device.cpp for fuzzing
// This duplicates the core logic to make it accessible without modifications
auto fuzz_parse_pit_bytes(PitTable& pit_table, const std::vector<unsigned char>& pit_data) -> bool {
    if (pit_data.size() < 28) {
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
        return false;
    }

    pit_table.entry_count = read_u32(4);
    if (pit_table.entry_count == 0 || pit_table.entry_count > 8192) {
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
        return false;
    }

    pit_table.entries.clear();
    pit_table.entries.reserve(pit_table.entry_count);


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

        // Mirrors parse_pit_bytes(): empty names, identifier 0 and duplicate identifiers are accepted
        // (as Heimdall's PitData::Unpack does), so nothing is rejected here.
        pit_table.entries.push_back(e);
    }

    return true;
}
// LZ4 frame decompression, mirroring decompress_lz4_to_file(): same LZ4F calls, same
// error handling, but from a memory buffer with a bounded output so a fuzz input cannot
// balloon the process.
void fuzz_lz4_decompress(const uint8_t* data, std::size_t size) {
    if (data == nullptr || size == 0) {
        return;
    }

    LZ4F_decompressionContext_t dctx;
    if (LZ4F_isError(LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION)) != 0U) {
        return;
    }
    struct DctxCleanup {
        LZ4F_decompressionContext_t ctx;
        ~DctxCleanup() { LZ4F_freeDecompressionContext(ctx); }
    } cleanup{dctx};

    constexpr std::size_t kMaxOutput = 4U * 1024U * 1024U;
    std::vector<unsigned char> out(64U * 1024U);

    std::size_t consumed = 0;
    std::size_t produced = 0;
    while (consumed < size && produced < kMaxOutput) {
        std::size_t dst_size = out.size();
        std::size_t src_size = size - consumed;
        const std::size_t ret =
            LZ4F_decompress(dctx, out.data(), &dst_size, data + consumed, &src_size, nullptr);
        if (LZ4F_isError(ret) != 0U) {
            return;
        }
        consumed += src_size;
        produced += dst_size;
        if (ret == 0) {
            break; // frame complete
        }
        if (src_size == 0 && dst_size == 0) {
            break; // no progress, stop instead of spinning
        }
    }
}

namespace {

// Mirrors parse_octal_u64() in firmware_package.cpp.
auto fuzz_parse_octal(const char* field, std::size_t len, uint64_t& out) -> bool {
    out = 0;
    if (field == nullptr || len == 0) {
        return true;
    }
    std::size_t i = 0;
    while (i < len && (field[i] == ' ' || field[i] == '\t')) {
        ++i;
    }
    if (i < len && field[i] == '\0') {
        return true;
    }
    uint64_t value = 0;
    bool saw_digit = false;
    for (; i < len; ++i) {
        const char c = field[i];
        if (c == '\0' || c == ' ') {
            break;
        }
        if (c < '0' || c > '7') {
            return false;
        }
        value = (value << 3U) + static_cast<uint64_t>(c - '0');
        saw_digit = true;
    }
    if (!saw_digit) {
        return false;
    }
    out = value;
    return true;
}

// Mirrors tar_header_checksum_valid() in firmware_package.cpp, including the signed-sum variant.
auto fuzz_tar_checksum_valid(const char* header) -> bool {
    uint64_t expected = 0;
    if (!fuzz_parse_octal(header + 148, 8, expected)) {
        return false;
    }
    uint64_t sum_unsigned = 0;
    int64_t sum_signed = 0;
    for (int i = 0; i < 512; ++i) {
        const auto u = (i >= 148 && i < 156) ? static_cast<unsigned char>(' ')
                                             : static_cast<unsigned char>(header[i]);
        sum_unsigned += static_cast<uint64_t>(u);
        sum_signed += static_cast<int64_t>(static_cast<int8_t>(u));
    }
    if (expected == sum_unsigned) {
        return true;
    }
    return sum_signed >= 0 && expected == static_cast<uint64_t>(sum_signed);
}

} // namespace

// One 512-byte TAR header: validate it the way process_tar_file does, then read the two
// fields it acts on, the entry name and the entry size.
void fuzz_parse_tar_header(const uint8_t* data, std::size_t size) {
    if (data == nullptr || size < 512) {
        return;
    }
    const char* header = reinterpret_cast<const char*>(data);
    if (!fuzz_tar_checksum_valid(header)) {
        return;
    }

    std::size_t name_len = 0;
    while (name_len < 100 && header[name_len] != '\0') {
        ++name_len;
    }
    const std::string name(header, name_len);

    uint64_t entry_size = 0;
    const bool size_ok = fuzz_parse_octal(header + 124, 12, entry_size);
    (void) name;
    (void) entry_size;
    (void) size_ok;
}

// The real .tar.md5 trailer locator, over the whole input.
void fuzz_detect_md5_trailer(const uint8_t* data, std::size_t size) {
    if (data == nullptr || size < 32) {
        return;
    }
    const tar_md5::TrailerPos pos =
        tar_md5::locate_trailer(reinterpret_cast<const char*>(data), size, 0);
    (void) pos;
}
