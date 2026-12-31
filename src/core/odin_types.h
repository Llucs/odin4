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

#ifndef ODIN_TYPES_H
#define ODIN_TYPES_H

#include <string>
#include <vector>
#include <cstdint>

// Internal exit codes. The CLI and the public API report OdinExitCode from odin4.h instead
// (0 success, 1 usage, 2 USB, 3 protocol, 4 PIT, 5 firmware, 99 unknown); to_public_exit_code()
// maps one to the other, so the numbers here are not the ones a caller sees.
// 0: success
// 2: argument/usage error
// 3: USB/device error
// 4: firmware/archive/MD5 error
// 5: PIT/compatibility error
// 6: flashing/protocol error
enum class ExitCode : int { Success = 0, Usage = 2, Usb = 3, Firmware = 4, Pit = 5, Protocol = 6 };

// ============================================================================
// PARTITION INFORMATION TABLE (PIT)
// ============================================================================

#pragma pack(push, 1)
struct PitEntry {
    // Layout matches the 132-byte PIT entry used by Samsung download mode.
    uint32_t binary_type;
    uint32_t device_type;
    uint32_t identifier;
    uint32_t attributes;
    uint32_t update_attributes;
    uint32_t block_size_or_offset;
    uint32_t block_count;
    uint32_t file_offset;
    uint32_t file_size;
    char partition_name[32];
    char file_name[32];
    char fota_name[32];
};
#pragma pack(pop)

struct PitTable {
    uint32_t entry_count = 0;
    uint32_t header_size = 0;
    char com_tar2[8] = {};
    char cpu_bl_id[8] = {};
    uint16_t lu_count = 0;
    uint16_t reserved = 0;
    std::vector<PitEntry> entries;
};

#endif // ODIN_TYPES_H
