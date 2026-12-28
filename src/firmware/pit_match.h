#ifndef ODIN4_PIT_MATCH_H
#define ODIN4_PIT_MATCH_H

#include "core/odin_types.h"
#include "firmware/name_utils.h"

#include <cstddef>
#include <string>

namespace odin4::pit_match {

// Reads a fixed-size PIT name field: stops at the first NUL and trims trailing blanks.
inline auto field_to_string(const char* field, size_t max_len) -> std::string {
    size_t n = 0;
    while (n < max_len && field[n] != '\0') {
        ++n;
    }
    std::string s(field, n);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    return s;
}

// Selects the PIT entry for one archive member.
//
//   basename            file name of the archive member, without any directory
//   sanitized_basename  basename lowercased and without an image extension
//   path_lower          the full archive member name, lowercased
//
// Entries without a partition name are never matched. The PIT parser accepts them for Heimdall
// parity (empty names occur in real tables), but a partition without a name cannot be flashed, and
// matching one by its file name would send the flash request to its identifier, which can be 0.
inline auto select_entry(const PitTable& table, const std::string& basename, const std::string& sanitized_basename,
                         const std::string& path_lower) -> const PitEntry* {
    const std::string basename_lower = to_lower_copy(basename);

    for (const auto& entry : table.entries) {
        const std::string pit_part = field_to_string(entry.partition_name, 32);
        if (pit_part.empty()) {
            continue;
        }
        const std::string pit_file = field_to_string(entry.file_name, 32);
        const std::string pit_file_lower = to_lower_copy(pit_file);
        const std::string pit_file_s = to_lower_copy(sanitize_filename(pit_file));
        const std::string pit_part_s = to_lower_copy(sanitize_filename(pit_part));

        if (!pit_file.empty() && (pit_file_s == sanitized_basename || pit_file_lower == basename_lower)) {
            return &entry;
        }
        if (pit_part_s == sanitized_basename) {
            return &entry;
        }
        if (!pit_file.empty() && pit_file_lower == path_lower) {
            return &entry;
        }
    }
    return nullptr;
}

} // namespace odin4::pit_match

#endif // ODIN4_PIT_MATCH_H
