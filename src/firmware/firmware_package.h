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

// Whether the free space a filesystem reports covers one decompressed entry plus the margin the
// fallback needs while it writes. Kept separate from the filesystem call so it can be tested.
auto temp_space_is_enough(uint64_t available, uint64_t needed) -> bool;

// Which checks a validation pass (do_flash=false) performs. FileOnly is
// everything that does not need the device (MD5, TAR structure including
// a proper end-of-archive, LZ4 integrity) and runs before the handshake,
// so a multi-GB firmware does not hold a bootloader session open while
// it is hashed and decompressed. PitOnly is the fast entry-to-PIT match
// after request_pit. Full does both, for --check-only and tests.
enum class TarValidation { Full, FileOnly, PitOnly };

// shared_partition_ids, when given, is carried across archives: the same
// partition appearing in two archives warns (the later archive wins, as
// before) instead of failing, while a duplicate inside one archive is an
// error.
// transfer_bytes, when given, receives the bytes a flash of this archive will actually send: the
// decompressed size of every LZ4 entry and the data size of every raw entry, with the package
// metadata left out. The FileOnly pass (what a flash runs before the handshake) fills it, which is
// where the session total comes from.
auto process_tar_file(const std::string& tar_path, UsbDevice& usb_device, const PitTable& pit_table,
                      bool do_flash = true, bool allow_unknown = false,
                      bool efs_clear = false, bool boot_update = false,
                      std::unordered_set<uint32_t>* shared_partition_ids = nullptr,
                      TarValidation validation = TarValidation::Full,
                      uint64_t* transfer_bytes = nullptr) -> ExitCode;

#endif // FIRMWARE_PACKAGE_H
