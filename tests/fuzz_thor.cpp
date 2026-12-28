/*
 * Copyright (c) 2026 Llucs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may not use this file except in compliance with the License.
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

// Fuzzes the Thor wire-format helpers in thor_protocol.h: response decoding
// and validation, compressed-reply classification, the INIT ack word decode
// and request construction from fuzzed fields.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

#include "protocol/thor_protocol.h"

namespace {
// Results are accumulated into a volatile sink: discarding them lets the
// optimizer delete the header-only protocol logic at -O1, and the target
// would fuzz nothing but vector allocation.
volatile uint64_t g_sink = 0;

void consume(uint64_t value) {
    g_sink = g_sink ^ value;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (size >= sizeof(OdinResponseBox)) {
        OdinResponseBox rsp{};
        std::memcpy(&rsp, data, sizeof(rsp));
        response_from_le(rsp);
        consume(static_cast<uint32_t>(rsp.id));
        consume(static_cast<uint32_t>(rsp.ack));
        consume(is_valid_response(rsp, rsp.id) ? 1 : 0);
        consume(static_cast<uint64_t>(classify_compressed_reply(rsp.id, rsp.ack, rsp.id)));
    }

    const std::vector<unsigned char> box(data, data + size);
    consume(static_cast<uint64_t>(classify_compressed_reply(box, 0x66)));

    if (size >= 4) {
        uint32_t ack_word = 0;
        std::memcpy(&ack_word, data, sizeof(ack_word));
        const InitTargetInfo info{le32_to_h(ack_word)};
        consume(static_cast<uint64_t>(info.protocol()));
        consume(info.supports_compressed_download() ? 1 : 0);
    }

    if (size >= 8) {
        int32_t type = 0;
        int32_t param = 0;
        std::memcpy(&type, data, sizeof(type));
        std::memcpy(&param, data + 4, sizeof(param));
        const std::size_t ints_available = (size - 8) / sizeof(int32_t);
        std::vector<int32_t> ints(ints_available);
        if (ints_available > 0) {
            std::memcpy(ints.data(), data + 8, ints_available * sizeof(int32_t));
        }
        const OdinRequestBox request = make_request(
            static_cast<OdinCommandType>(type), static_cast<OdinCommandParam>(param), std::span<const int32_t>(ints),
            std::span<const int8_t>(reinterpret_cast<const int8_t*>(data), size));
        consume(static_cast<uint32_t>(request.id));
        consume(static_cast<uint32_t>(request.data));
        for (const int32_t value : request.intData) {
            consume(static_cast<uint32_t>(value));
        }
        for (const int8_t value : request.charData) {
            consume(static_cast<uint8_t>(value));
        }
        for (const int8_t value : request.md5) {
            consume(static_cast<uint8_t>(value));
        }
    }
    return 0;
}
