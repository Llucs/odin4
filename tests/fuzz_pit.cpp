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

// Fuzzes the real PIT parser the USB path uses (odin4::pit::parse_pit_bytes).

#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/logger.h"
#include "core/odin_types.h"
#include "protocol/pit_parse.h"

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
    set_log_level(LogLevel::Off);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    const std::vector<unsigned char> pit_data(data, data + size);
    PitTable pit_table;
    odin4::pit::parse_pit_bytes(pit_table, pit_data);
    return 0;
}
