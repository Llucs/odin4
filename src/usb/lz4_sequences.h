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

#ifndef ODIN4_LZ4_SEQUENCES_H
#define ODIN4_LZ4_SEQUENCES_H

#include <cstddef>
#include <cstdint>
#include <istream>
#include <vector>

namespace odin4::lz4 {

// A whole block of an LZ4 frame. [start, end) covers the 4-byte size prefix and the payload, which
// is what the bootloader decodes; the decompressed size follows from the frame's content size and
// block size, because the frame is required to use independent blocks.
struct Block {
    uint64_t start = 0;
    uint64_t end = 0;
    uint64_t decompressed = 0;
    bool stored = false;
};

// One compressed transfer sequence: a run of whole blocks.
struct Sequence {
    uint64_t compressed = 0;
    uint64_t decompressed = 0;
};

struct Frame {
    uint64_t content_size = 0;
    uint64_t header_bytes = 0;
    std::size_t max_block_size = 0;
    bool content_checksum = false;
};

enum class FrameResult {
    Ok,
    Unsupported, // not a frame the compressed path can use; the caller falls back to a plain decode
    Invalid,     // a frame of the supported shape whose blocks do not add up
};

enum class BlockCheck {
    Passed,        // every block decodes and produces the size the sequence plan derives for it
    NotApplicable, // a valid frame whose blocks do not have that shape: use the plain decoder
    Failed,        // corrupt: a block does not decode, the checksums disagree, or the sizes do not add up
};

// Decompressed bytes per transfer window, by PIT device type. Zero means the type is unknown, and
// the caller must use the uncompressed path instead of guessing a window.
auto window_bytes(uint32_t device_type) -> uint64_t;

// Reads the frame header and walks the block headers, without decompressing anything. The stream
// must be positioned at the frame start and is left there. Only frames that can be split safely are
// accepted: independent blocks, no block checksum, no dictionary, content size present, blocks of at
// most 1 MiB.
auto read_frame(std::istream& stream, uint64_t compressed_size, Frame& frame,
                std::vector<Block>& blocks) -> FrameResult;

// Groups whole blocks into sequences of at most max_decompressed_bytes of decompressed data. A block
// bigger than the budget is an error: blocks cannot be split.
auto plan_sequences(const std::vector<Block>& blocks, uint64_t max_decompressed_bytes,
                    std::vector<Sequence>& sequences) -> bool;

// Decompresses every block, verifies the frame checksums, and reports whether the frame is shaped for
// block-aligned sequences: every block producing the block size, the last one the remainder. A valid
// frame with a short block in the middle passes a whole-frame decode but is not shaped for the
// sequence plan, so it is NotApplicable and the caller uses the plain decoder. Anything that does not
// decode, or whose checksums disagree, is Failed.
auto check_blocks(std::istream& stream, uint64_t compressed_size, uint64_t* content_size) -> BlockCheck;

} // namespace odin4::lz4

#endif // ODIN4_LZ4_SEQUENCES_H
