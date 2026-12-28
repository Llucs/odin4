/*
 * Copyright (c) 2026 Llucs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

#ifndef ODIN4_FUZZ_UTILS_H
#define ODIN4_FUZZ_UTILS_H

#include <cstddef>
#include <vector>
#include <cstdint>
#include "core/odin_types.h"

// PIT parsing for fuzzing
auto fuzz_parse_pit_bytes(PitTable& pit_table, const std::vector<unsigned char>& pit_data) -> bool;

// LZ4 frame decompression for fuzzing: the same LZ4F path decompress_lz4_to_file uses, from memory.
void fuzz_lz4_decompress(const uint8_t* data, std::size_t size);

// TAR header parsing for fuzzing: the checksum, name and size handling process_tar_file relies on.
void fuzz_parse_tar_header(const uint8_t* data, std::size_t size);

// .tar.md5 trailer detection for fuzzing: the real tar_md5::locate_trailer.
void fuzz_detect_md5_trailer(const uint8_t* data, std::size_t size);

#endif