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

// Fuzzes the vendored LZ4 decompressors odin4 links: the frame API production
// uses (LZ4F_getFrameInfo, LZ4F_decompress) plus the raw block entry point
// from the same vendored code. Output is bounded so a fuzz input cannot balloon the
// process the way a crafted .lz4 entry could balloon a temp file.

#include <cstddef>
#include <cstdint>
#include <vector>

#include <lz4frame.h>

#include "lz4/lz4.h"

namespace {

void fuzz_frame(const uint8_t* data, std::size_t size) {
    LZ4F_decompressionContext_t dctx = nullptr;
    if (LZ4F_isError(LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION)) != 0U) {
        return;
    }
    struct DctxCleanup {
        LZ4F_decompressionContext_t ctx;
        ~DctxCleanup() {
            LZ4F_freeDecompressionContext(ctx);
        }
    } cleanup{dctx};

    LZ4F_frameInfo_t frame_info{};
    std::size_t consumed = size;
    const std::size_t info_ret = LZ4F_getFrameInfo(dctx, &frame_info, data, &consumed);
    if (LZ4F_isError(info_ret) != 0U) {
        return;
    }
    LZ4F_resetDecompressionContext(dctx);

    constexpr std::size_t kMaxOutput = 4U * 1024U * 1024U;
    std::vector<unsigned char> out(64U * 1024U);
    std::size_t offset = 0;
    std::size_t produced = 0;
    while (offset < size && produced < kMaxOutput) {
        std::size_t dst_size = out.size();
        std::size_t src_size = size - offset;
        const std::size_t ret = LZ4F_decompress(dctx, out.data(), &dst_size, data + offset, &src_size, nullptr);
        if (LZ4F_isError(ret) != 0U) {
            return;
        }
        offset += src_size;
        produced += dst_size;
        if (ret == 0) {
            break; // frame complete
        }
        if (src_size == 0 && dst_size == 0) {
            break; // no progress, stop instead of spinning
        }
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    fuzz_frame(data, size);

    if (size < (1U << 20)) {
        char decompressed[4096];
        const int decompressed_size =
            LZ4_decompress_safe(reinterpret_cast<const char*>(data), decompressed, static_cast<int>(size), 4096);
        (void) decompressed_size;
    }
    return 0;
}
