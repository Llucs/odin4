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

#include "usb/lz4_sequences.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <vector>

#include <lz4.h>
#include <xxhash.h>

namespace odin4::lz4 {

namespace {

constexpr std::array<unsigned char, 4> kMagic{{0x04, 0x22, 0x4D, 0x18}};
constexpr uint64_t kMaxBlockSize = 1048576;
constexpr uint64_t kOneMiB = 1048576;

auto read_exact(std::istream& stream, void* buffer, std::size_t size) -> bool {
    stream.read(static_cast<char*>(buffer), static_cast<std::streamsize>(size));
    return static_cast<std::size_t>(stream.gcount()) == size;
}

auto block_size_from_bd(unsigned char bd) -> std::size_t {
    static constexpr std::size_t sizes[] = {0, 0, 0, 0, 65536, 262144, 1048576, 4194304};
    const unsigned id = (bd >> 4) & 0x07U;
    return id < 8 ? sizes[id] : 0;
}

// Reads the frame descriptor. Unsupported when the frame is not one this module can reason about,
// Invalid when it is one of those but its own header checksum disagrees.
auto parse_header(std::istream& stream, uint64_t compressed_size, Frame& frame) -> FrameResult {
    const std::streampos saved = stream.tellg();
    if (saved < 0) return FrameResult::Invalid;

    frame = Frame();
    auto restore = [&]() {
        stream.clear();
        stream.seekg(saved);
    };

    std::array<unsigned char, 4> magic{};
    if (!read_exact(stream, magic.data(), magic.size()) || magic != kMagic) {
        restore();
        return FrameResult::Unsupported;
    }

    unsigned char flg_bd[2]{};
    if (!read_exact(stream, flg_bd, sizeof(flg_bd))) {
        restore();
        return FrameResult::Unsupported;
    }
    const unsigned char flg = flg_bd[0];
    const unsigned char bd = flg_bd[1];

    const unsigned version = (flg >> 6) & 0x03U;
    const bool block_independence = (flg & 0x20U) != 0;
    const bool block_checksum = (flg & 0x10U) != 0;
    const bool content_checksum = (flg & 0x04U) != 0;
    const bool has_content_size = (flg & 0x08U) != 0;
    const bool has_dict_id = (flg & 0x01U) != 0;
    const std::size_t max_block_size = block_size_from_bd(bd);

    // FLG bit 1 and BD bits 0 and 4-7 are reserved and must be zero; the frame decoder rejects them.
    const bool reserved_bits = (flg & 0x02U) != 0 || (bd & 0x8FU) != 0;

    if (version != 1 || !block_independence || block_checksum || !has_content_size || has_dict_id ||
        reserved_bits || max_block_size == 0 || max_block_size > kMaxBlockSize) {
        restore();
        return FrameResult::Unsupported;
    }

    unsigned char content_size_bytes[8]{};
    unsigned char header_checksum = 0;
    if (!read_exact(stream, content_size_bytes, sizeof(content_size_bytes)) ||
        !read_exact(stream, &header_checksum, 1)) {
        restore();
        return FrameResult::Unsupported;
    }

    uint64_t content_size = 0;
    std::memcpy(&content_size, content_size_bytes, sizeof(content_size));
    if (content_size == 0) {
        restore();
        return FrameResult::Unsupported;
    }

    // The descriptor checksum is XXH32 of the descriptor bytes, high byte dropped.
    unsigned char descriptor[10];
    descriptor[0] = flg;
    descriptor[1] = bd;
    std::memcpy(descriptor + 2, content_size_bytes, sizeof(content_size_bytes));
    const auto expected_header_checksum =
        static_cast<unsigned char>((XXH32(descriptor, sizeof(descriptor), 0) >> 8) & 0xFFU);
    if (header_checksum != expected_header_checksum) {
        restore();
        return FrameResult::Invalid;
    }

    // The bootloader is never told the block size, so a multi-block frame has to use 1 MiB blocks,
    // the shape the reference implementation requires. A frame that fits in a single block is fine
    // whatever its block size.
    if (max_block_size != kOneMiB && content_size > max_block_size) {
        restore();
        return FrameResult::Unsupported;
    }

    frame.content_size = content_size;
    frame.header_bytes = 4 + 2 + 8 + 1;
    frame.max_block_size = max_block_size;
    frame.content_checksum = content_checksum;

    if (compressed_size < frame.header_bytes) {
        restore();
        return FrameResult::Invalid;
    }

    restore();
    return FrameResult::Ok;
}

struct Xxh32Deleter {
    void operator()(XXH32_state_t* state) const { XXH32_freeState(state); }
};

} // namespace

auto window_bytes(uint32_t device_type) -> uint64_t {
    switch (device_type) {
    case 1:
    case 2:
    case 8:
        return 30 * kOneMiB;
    case 6:
        return 4 * kOneMiB;
    case 7:
        return kOneMiB;
    default:
        return 0;
    }
}

auto read_frame(std::istream& stream, uint64_t compressed_size, Frame& frame,
                std::vector<Block>& blocks) -> FrameResult {
    blocks.clear();
    const FrameResult header = parse_header(stream, compressed_size, frame);
    if (header != FrameResult::Ok) return header;

    const std::streampos saved = stream.tellg();
    if (saved < 0) return FrameResult::Invalid;
    auto restore = [&]() {
        stream.clear();
        stream.seekg(saved);
    };

    stream.clear();
    stream.seekg(saved + static_cast<std::streamoff>(frame.header_bytes));

    uint64_t position = frame.header_bytes;
    uint64_t produced = 0;
    bool saw_end_mark = false;

    while (position + 4 <= compressed_size) {
        unsigned char size_bytes[4]{};
        if (!read_exact(stream, size_bytes, sizeof(size_bytes))) break;

        uint32_t raw = 0;
        std::memcpy(&raw, size_bytes, sizeof(raw));
        if (raw == 0) {
            saw_end_mark = true;
            position += 4;
            break;
        }

        const uint32_t payload = raw & 0x7FFFFFFFU;
        if (payload > frame.max_block_size || position + 4 + payload > compressed_size) break;
        if (produced >= frame.content_size) break;

        Block block;
        block.start = position;
        block.end = position + 4 + payload;
        block.decompressed = std::min<uint64_t>(frame.max_block_size, frame.content_size - produced);
        block.stored = (raw & 0x80000000U) != 0;
        blocks.push_back(block);

        produced += block.decompressed;
        position = block.end;

        stream.clear();
        stream.seekg(saved + static_cast<std::streamoff>(position));
    }

    const uint64_t trailer = frame.content_checksum ? 4 : 0;
    const bool complete = saw_end_mark && produced == frame.content_size &&
                          position + trailer == compressed_size;

    restore();

    if (!complete || blocks.empty()) {
        blocks.clear();
        return FrameResult::Invalid;
    }
    return FrameResult::Ok;
}

auto plan_sequences(const std::vector<Block>& blocks, uint64_t max_decompressed_bytes,
                    std::vector<Sequence>& sequences) -> bool {
    sequences.clear();
    if (blocks.empty() || max_decompressed_bytes == 0) return false;

    std::size_t index = 0;
    while (index < blocks.size()) {
        Sequence sequence;
        const std::size_t first = index;
        while (index < blocks.size()) {
            const Block& block = blocks[index];
            if (block.end <= block.start || block.decompressed == 0) return false;
            if (block.decompressed > max_decompressed_bytes) return false;
            if (index > first && sequence.decompressed + block.decompressed > max_decompressed_bytes) break;
            sequence.compressed += block.end - block.start;
            sequence.decompressed += block.decompressed;
            ++index;
        }
        if (index == first) return false;
        if (sequence.decompressed > std::numeric_limits<uint32_t>::max()) return false;
        sequences.push_back(sequence);
    }
    return !sequences.empty();
}

auto check_blocks(std::istream& stream, uint64_t compressed_size, uint64_t* content_size) -> BlockCheck {
    Frame frame;
    const FrameResult header = parse_header(stream, compressed_size, frame);
    if (header == FrameResult::Unsupported) return BlockCheck::NotApplicable;
    if (header != FrameResult::Ok) return BlockCheck::Failed;

    const std::streampos saved = stream.tellg();
    if (saved < 0) return BlockCheck::Failed;
    auto restore = [&]() {
        stream.clear();
        stream.seekg(saved);
    };

    std::unique_ptr<XXH32_state_t, Xxh32Deleter> digest(XXH32_createState());
    if (!digest) return BlockCheck::Failed;
    XXH32_reset(digest.get(), 0);

    std::vector<char> plain(frame.max_block_size);
    std::vector<unsigned char> payload(frame.max_block_size);

    uint64_t position = frame.header_bytes;
    uint64_t produced = 0;
    bool saw_end_mark = false;
    bool shaped = true;

    while (position + 4 <= compressed_size) {
        unsigned char size_bytes[4]{};
        stream.clear();
        stream.seekg(saved + static_cast<std::streamoff>(position));
        if (!stream || !read_exact(stream, size_bytes, sizeof(size_bytes))) {
            restore();
            return BlockCheck::Failed;
        }

        uint32_t raw = 0;
        std::memcpy(&raw, size_bytes, sizeof(raw));
        if (raw == 0) {
            saw_end_mark = true;
            position += 4;
            break;
        }

        const uint32_t size = raw & 0x7FFFFFFFU;
        const bool stored = (raw & 0x80000000U) != 0;
        if (size > frame.max_block_size || position + 4 + size > compressed_size) {
            restore();
            return BlockCheck::Failed;
        }

        if (!read_exact(stream, payload.data(), size)) {
            restore();
            return BlockCheck::Failed;
        }

        // A frame may carry a block that produces nothing once the content is complete; the decoder
        // accepts it, so it must not be treated as corruption.
        const uint64_t remaining = produced < frame.content_size ? frame.content_size - produced : 0;
        const uint64_t expected = std::min<uint64_t>(frame.max_block_size, remaining);
        uint64_t decoded = 0;
        if (stored) {
            decoded = size;
            XXH32_update(digest.get(), payload.data(), size);
        } else {
            const int written = LZ4_decompress_safe(reinterpret_cast<const char*>(payload.data()), plain.data(),
                                                    static_cast<int>(size), static_cast<int>(plain.size()));
            if (written < 0) {
                restore();
                return BlockCheck::Failed;
            }
            decoded = static_cast<uint64_t>(written);
            XXH32_update(digest.get(), plain.data(), decoded);
        }

        // A block that decodes to another size is legal: the block size is an upper bound. Such a
        // frame cannot be split into whole blocks of the planned size, so the caller must use the
        // plain decoder rather than the compressed path.
        if (produced + decoded > frame.content_size) {
            restore();
            return BlockCheck::Failed;
        }
        if (decoded != expected) shaped = false;

        produced += decoded;
        position += 4 + size;
    }

    if (!saw_end_mark || produced != frame.content_size) {
        restore();
        return BlockCheck::Failed;
    }

    if (frame.content_checksum) {
        unsigned char trailer[4]{};
        stream.clear();
        stream.seekg(saved + static_cast<std::streamoff>(position));
        if (!stream || !read_exact(stream, trailer, sizeof(trailer))) {
            restore();
            return BlockCheck::Failed;
        }
        uint32_t stored_checksum = 0;
        std::memcpy(&stored_checksum, trailer, sizeof(stored_checksum));
        if (stored_checksum != XXH32_digest(digest.get())) {
            restore();
            return BlockCheck::Failed;
        }
        position += 4;
    }

    if (position != compressed_size) {
        restore();
        return BlockCheck::Failed;
    }

    restore();
    if (content_size != nullptr) *content_size = frame.content_size;
    return shaped ? BlockCheck::Passed : BlockCheck::NotApplicable;
}

} // namespace odin4::lz4
