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

#ifndef ODIN4_PIT_PARSE_H
#define ODIN4_PIT_PARSE_H

#include <vector>

#include "core/odin_types.h"

namespace odin4::pit {

// Parses a raw PIT (28-byte header, then 132-byte entries) as received from the
// device. This is the single implementation: the USB path and the fuzz target
// both call it, so what is fuzzed is what runs.
auto parse_pit_bytes(PitTable& pit_table, const std::vector<unsigned char>& pit_data) -> bool;

} // namespace odin4::pit

#endif // ODIN4_PIT_PARSE_H
