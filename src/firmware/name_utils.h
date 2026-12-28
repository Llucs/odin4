#ifndef ODIN4_NAME_UTILS_H
#define ODIN4_NAME_UTILS_H

#include <algorithm>
#include <cctype>
#include <string>

// String helpers shared by archive entry handling and PIT name matching.

inline auto to_lower_copy(std::string s) -> std::string {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

// Strips the image extensions Samsung archives use (.lz4, .ext4, .img, .bin), case-insensitively, so
// "boot.img.lz4" and "BOOT.IMG" compare equal to "boot".
inline auto sanitize_filename(const std::string& filename) -> std::string {
    std::string sanitized = filename;
    size_t last_dot = sanitized.find_last_of('.');
    while (last_dot != std::string::npos) {
        std::string ext = sanitized.substr(last_dot);
        std::string ext_lower = to_lower_copy(ext);
        if (ext_lower == ".lz4" || ext_lower == ".ext4" || ext_lower == ".img" || ext_lower == ".bin") {
            sanitized = sanitized.substr(0, last_dot);
            last_dot = sanitized.find_last_of('.');
        } else {
            break;
        }
    }
    return sanitized;
}

#endif // ODIN4_NAME_UTILS_H
