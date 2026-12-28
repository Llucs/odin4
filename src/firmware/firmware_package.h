#ifndef FIRMWARE_PACKAGE_H
#define FIRMWARE_PACKAGE_H

#include <string>
#include <fstream>
#include <unordered_set>
#include "core/odin_types.h"
#include "usb/usb_device.h"

auto check_md5_signature(const std::string& file_path) -> bool;

auto decompress_lz4_to_file(std::ifstream& file, uint64_t compressed_size, const std::string& out_path,
                            uint64_t* decompressed_size = nullptr) -> bool;

// With do_flash=false this is a pure validation pass: MD5, TAR structure
// (including a proper end-of-archive), PIT match for every entry and LZ4
// integrity. shared_partition_ids, when given, is carried across archives
// so the same partition appearing in two archives is rejected up front.
auto process_tar_file(const std::string& tar_path, UsbDevice& usb_device, const PitTable& pit_table,
                      bool do_flash = true, bool allow_unknown = false,
                      bool efs_clear = false, bool boot_update = false,
                      std::unordered_set<uint32_t>* shared_partition_ids = nullptr) -> ExitCode;

#endif // FIRMWARE_PACKAGE_H
