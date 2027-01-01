#include "usb/usb_device.h"
#include <iostream>
#include <iomanip>
#include <sstream>
#include <cstring>
#include <vector>
#include <algorithm>
#include <unordered_set>
#include <limits>
#include <cstdlib>
#include <string_view>
#include <format>
#include <libusb.h>
#include "core/odin_types.h"
#include "protocol/pit_parse.h"
#include "protocol/thor_protocol.h"
#include "usb/lz4_sequences.h"
#include "core/logger.h"

#include <lz4frame.h>

namespace {

// Builds the 32-byte argument block of the end-of-sequence request (0x66/3 and 0x66/7). Layout is
// byte-for-byte what Heimdall packs in EndPhoneFileTransferPacket / EndModemFileTransferPacket:
//   [0] destination (0 = phone/AP, 1 = modem/CP)   [1] sequence byte count
//   [2] "unknown1", always 0 in Heimdall            [3] device type from the PIT
//   AP: [4] partition identifier, [5] end-of-file;  CP: [4] end-of-file
// The EFS-clear / bootloader-update words ([6], [7]) are only set for AP and stay 0 unless requested.
auto build_end_sequence_payload(const PitEntry& pit_entry, uint32_t size, uint32_t is_last, bool efs_clear,
                                bool boot_update) -> std::vector<unsigned char> {
    std::vector<unsigned char> payload(32, 0);
    auto w32 = [&](size_t off, uint32_t v) {
        uint32_t le = h_to_le32(v);
        std::memcpy(payload.data() + off, &le, sizeof(le));
    };
    const uint32_t end_of_file = (is_last != 0U) ? 1U : 0U;
    if (pit_entry.binary_type == 1) {
        w32(0, 0x01);
        w32(4, size);
        w32(8, 0U);
        w32(12, pit_entry.device_type);
        w32(16, end_of_file);
    } else {
        w32(0, 0x00);
        w32(4, size);
        w32(8, 0U);
        w32(12, pit_entry.device_type);
        w32(16, pit_entry.identifier);
        w32(20, end_of_file);
        w32(24, efs_clear ? 1U : 0U);
        w32(28, boot_update ? 1U : 0U);
    }
    return payload;
}

// A short hex preview of a device reply, so a failure line says what the device actually sent
// without needing --debug.
auto reply_preview(const std::vector<unsigned char>& rsp, size_t max_bytes = 16) -> std::string {
    const size_t count = std::min(rsp.size(), max_bytes);
    std::string out;
    out.reserve(count * 3);
    for (size_t i = 0; i < count; ++i) {
        if (i != 0) out += ' ';
        out += std::format("{:02X}", rsp[i]);
    }
    if (rsp.size() > count) out += " ...";
    return out;
}

} // anonymous namespace

auto UsbDevice::begin_session() -> bool {
    return odin_begin_session();
}

auto UsbDevice::end_session() -> bool {
    return odin_end_session();
}

auto UsbDevice::request_pit(PitTable& pit_table) -> bool {
    std::vector<unsigned char> pit;
    if (!odin_dump_pit(pit)) return false;
    return odin4::pit::parse_pit_bytes(pit_table, pit);
}

auto UsbDevice::receive_pit_table(PitTable& pit_table) -> bool {
    return request_pit(pit_table);
}

auto UsbDevice::send_pit(const std::vector<unsigned char>& pit_data) -> bool {
    return odin_send_pit(pit_data);
}

auto UsbDevice::notify_total_bytes(uint64_t total) -> bool {
    return odin_set_total_bytes(total);
}

auto UsbDevice::end_file_transfer(uint32_t partition_id) -> bool {
    PitEntry dummy{};
    dummy.identifier = partition_id;
    dummy.binary_type = 0;
    dummy.device_type = 0;
    return odin_end_sequence_flash(dummy, 0, 1);
}

auto UsbDevice::send_control(uint32_t control_type) -> bool {
    if (control_type == ODIN_CONTROL_REBOOT) {
        return odin_reboot();
    }
    if (control_type == ODIN_CONTROL_REDOWNLOAD) {
        return odin_reboot_to_odin();
    }
    return true;
}

auto UsbDevice::odin_handshake() -> bool {
    // Same sequence as Heimdall (BridgeManager::InitialiseProtocol): send "ODIN", expect "LOKE".
    // Heimdall waits one second for the reply; waiting minutes here only delays the error.
    const char preamble[4] = {'O', 'D', 'I', 'N'};
    if (!bulk_write_all(preamble, sizeof(preamble), USB_TIMEOUT_HANDSHAKE)) return false;

    unsigned char reply[512] = {0};
    int actual = 0;
    if (!bulk_read_once(reply, sizeof(reply), &actual, USB_TIMEOUT_HANDSHAKE, 2, /*log_failures=*/false)) return false;
    if (actual < 4) return false;
    if (reply[0] != 'L' || reply[1] != 'O' || reply[2] != 'K' || reply[3] != 'E') return false;
    return true;
}

auto UsbDevice::odin_send_request(uint32_t cmd, uint32_t subcmd, const void* payload, size_t payload_size) -> bool {
    std::vector<unsigned char> buf(1024, 0);
    uint32_t le_cmd = h_to_le32(cmd);
    uint32_t le_sub = h_to_le32(subcmd);
    std::memcpy(buf.data() + 0, &le_cmd, sizeof(le_cmd));
    std::memcpy(buf.data() + 4, &le_sub, sizeof(le_sub));
    if (payload_size > 0) {
        if (8 + payload_size > buf.size()) {
            log_error("Odin command payload too large");
            return false;
        }
        std::memcpy(buf.data() + 8, payload, payload_size);
    }
    return bulk_write_all(buf.data(), buf.size(), USB_TIMEOUT_CONTROL);
}

auto UsbDevice::odin_command(uint32_t cmd, uint32_t subcmd, const void* payload, size_t payload_size,
                             std::vector<unsigned char>& rsp, int timeout_ms, int read_attempts) -> bool {
    if (!odin_send_request(cmd, subcmd, payload, payload_size)) {
        log_error(std::format("Command 0x{:02X}/0x{:02X} could not be sent", cmd, subcmd));
        return false;
    }

    rsp.assign(512, 0);
    int read_len = 0;
    if (!bulk_read_once(rsp.data(), rsp.size(), &read_len, timeout_ms, read_attempts)) {
        // bulk_read_once logs the libusb error; naming the request that went unanswered is what says
        // which step of the flash stopped, since a stalled endpoint otherwise surfaces only as a
        // generic failure from the caller.
        log_error(std::format("No reply to command 0x{:02X}/0x{:02X} (waited {} ms)", cmd, subcmd, timeout_ms));
        return false;
    }
    if (read_len < 8) {
        log_error(std::format("Odin response size mismatch for command 0x{:02X}/0x{:02X}: {} bytes", cmd, subcmd,
                              read_len));
        log_hexdump("Response", rsp.data(), static_cast<size_t>(read_len));
        return false;
    }
    rsp.resize(read_len);
    return true;
}

auto UsbDevice::send_empty_transfer() -> bool {
    int actual = 0;
    int err = libusb_bulk_transfer(handle, endpoint_out, nullptr, 0, &actual, 100);
    if (err != 0) {
        log_verbose("Empty bulk transfer failed (non-fatal): " + std::to_string(err));
        return false;
    }
    return true;
}

auto UsbDevice::receive_empty_transfer() -> bool {
    unsigned char dummy{};
    int actual = 0;
    int err = libusb_bulk_transfer(handle, endpoint_in, &dummy, 1, &actual, 100);
    if (err != 0 && err != LIBUSB_ERROR_TIMEOUT) {
        log_warn(std::format("Empty bulk receive error: {}", err));
        return false;
    }
    if (actual != 0) {
        log_warn(std::format("Empty bulk receive got {} bytes (unusual, draining)", actual));
        int drained = 0;
        while (actual > 0 && drained < 64) {
            err = libusb_bulk_transfer(handle, endpoint_in, &dummy, 1, &actual, 50);
            if (err != 0 || actual == 0) break;
            ++drained;
        }
        if (drained > 0) {
            log_warn(std::format("Drained {} unexpected bytes after empty bulk receive", drained));
        }
        return false;
    }
    return true;
}

auto UsbDevice::odin_fail_check(const std::vector<unsigned char>& rsp, const std::string& context,
                                int32_t expected_id, bool require_zero_ack) -> bool {
    if (rsp.size() < 8) {
        log_error(std::format("{} failed: reply is {} bytes, expected at least 8 (reply {})", context, rsp.size(),
                              reply_preview(rsp)));
        return false;
    }

    int32_t id = 0;
    int32_t code = 0;
    std::memcpy(&id, rsp.data(), sizeof(id));
    std::memcpy(&code, rsp.data() + 4, sizeof(code));
    id = static_cast<int32_t>(le32toh(static_cast<uint32_t>(id)));
    code = static_cast<int32_t>(le32toh(static_cast<uint32_t>(code)));

    if (id == BOOTLOADER_FAIL) {
        log_error(std::format("{} failed with BOOTLOADER_FAIL (code={}, reply {})", context, code, reply_preview(rsp)));
        return false;
    }

    // Heimdall rejects any reply whose id is not the one it expects. Without this a stale or
    // out-of-order reply would be taken for the answer to the current request.
    if (id != expected_id) {
        log_error(std::format("{} failed: unexpected id 0x{:08X}, expected 0x{:08X} (reply {})", context,
                              static_cast<uint32_t>(id), static_cast<uint32_t>(expected_id), reply_preview(rsp)));
        return false;
    }

    if (code < 0) {
        const char* suffix = "";
        switch (code) {
        case -7: suffix = " (Ext4)"; break;
        case -6: suffix = " (Size)"; break;
        case -5: suffix = " (Auth)"; break;
        case -4: suffix = " (Write)"; break;
        case -3: suffix = " (Erase)"; break;
        case -2: suffix = " (WP)"; break;
        default: break;
        }
        log_error(std::format("{} failed with code {}{} (reply {})", context, code, suffix, reply_preview(rsp)));
        return false;
    }

    if (require_zero_ack && code != 0) {
        log_error(std::format("{} failed: unexpected ack {}, expected 0 (reply {})", context, code, reply_preview(rsp)));
        return false;
    }

    return true;
}

auto UsbDevice::odin_begin_session() -> bool {
    std::vector<unsigned char> rsp;
    int32_t max_proto = 0x7FFFFFFF;
    uint32_t le_max = h_to_le32(static_cast<uint32_t>(max_proto));
    if (!odin_command(0x64, 0x00, &le_max, sizeof(le_max), rsp, USB_TIMEOUT_CONTROL)) return false;

    if (rsp.size() < 8) return false;

    int32_t id = 0;
    std::memcpy(&id, rsp.data(), sizeof(id));
    id = static_cast<int32_t>(le32toh(static_cast<uint32_t>(id)));
    if (id == BOOTLOADER_FAIL) {
        log_error("BeginSession failed with BOOTLOADER_FAIL");
        return false;
    }
    if (id != 0x64) {
        log_error(std::format("BeginSession failed: unexpected id 0x{:08X}, expected 0x64", static_cast<uint32_t>(id)));
        return false;
    }

    // The ack word carries flags (bit 31 may be set), so it must not go through the "negative ack
    // is an error" check; it is decoded by InitTargetInfo only.
    InitTargetInfo info;
    std::memcpy(&info.ack_word, rsp.data() + 4, sizeof(info.ack_word));
    info.ack_word = le32toh(info.ack_word);
    // Compressed transfer is opt-in: the block-aligned sequence builder still needs a run on a real
    // device before it becomes the default, so the bootloader's capability alone is not enough.
    // ODIN4_COMPRESSED=1 enables it for that validation (issue #311).
    const char* compressed_opt_in = std::getenv("ODIN4_COMPRESSED");
    odin_supports_compressed = info.supports_compressed_download() && compressed_opt_in != nullptr &&
                               std::string_view(compressed_opt_in) == "1";
    if (odin_supports_compressed) {
        log_warn("Experimental compressed transfer enabled (ODIN4_COMPRESSED=1).");
    }

    const int version = static_cast<int>(info.protocol());

    if (version <= 1) {
        odin_flash_timeout_ms = 30000;
        odin_flash_packet_size = 131072;
        odin_flash_sequence_count = 800; // Heimdall: kFileTransferSequenceMaxLengthDefault
    } else {
        odin_flash_timeout_ms = 120000;
        odin_flash_packet_size = 1048576;
        odin_flash_sequence_count = 30;

        uint32_t packet_size = h_to_le32(static_cast<uint32_t>(odin_flash_packet_size));
        if (!odin_command(0x64, 0x05, &packet_size, sizeof(packet_size), rsp, USB_TIMEOUT_CONTROL)) return false;
        if (!odin_fail_check(rsp, "SendFilePartSize", 0x64, /*require_zero_ack=*/true)) return false;
    }
    return true;
}

auto UsbDevice::odin_end_session() -> bool {
    std::vector<unsigned char> rsp;
    if (!odin_command(0x67, 0x00, nullptr, 0, rsp, USB_TIMEOUT_CONTROL)) return false;
    return odin_fail_check(rsp, "EndSession", 0x67);
}

auto UsbDevice::odin_reboot() -> bool {
    std::vector<unsigned char> rsp;
    if (!odin_command(0x67, 0x01, nullptr, 0, rsp, USB_TIMEOUT_CONTROL)) return false;
    return odin_fail_check(rsp, "Reboot", 0x67);
}

auto UsbDevice::odin_reboot_to_odin() -> bool {
    std::vector<unsigned char> rsp;
    if (!odin_command(0x67, 0x02, nullptr, 0, rsp, USB_TIMEOUT_CONTROL)) return false;
    return odin_fail_check(rsp, "RebootToOdin", 0x67);
}

auto UsbDevice::odin_request_device_type(std::string& out_type) -> bool {
    std::vector<unsigned char> rsp;
    // Older bootloaders do not implement this query; do not stall for a minute waiting for it.
    if (!odin_command(0x64, 0x01, nullptr, 0, rsp, USB_TIMEOUT_QUERY, 1)) return false;
    // The reply is a plain 8-byte response box (id, ack); the value is the ack word at offset 4,
    // exactly like Heimdall's SessionSetupResponse::GetResult().
    if (rsp.size() < 8) return false;

    int32_t id = 0;
    std::memcpy(&id, rsp.data(), sizeof(id));
    id = static_cast<int32_t>(le32toh(static_cast<uint32_t>(id)));
    if (id == BOOTLOADER_FAIL) {
        log_error("DeviceType query failed with BOOTLOADER_FAIL");
        return false;
    }
    if (id != 0x64) {
        log_error(std::format("DeviceType query failed: unexpected id 0x{:08X}, expected 0x64", static_cast<uint32_t>(id)));
        return false;
    }

    uint32_t type_raw = 0;
    std::memcpy(&type_raw, rsp.data() + 4, sizeof(type_raw));
    type_raw = le32toh(type_raw);

    // The bootloader returns a numeric code, not a model name; keep it numeric so it is never
    // mistaken for a model string (e.g. when matching firmware file names).
    out_type = std::to_string(type_raw);
    return true;
}

auto UsbDevice::odin_set_total_bytes(uint64_t total_bytes) -> bool {
    std::vector<unsigned char> rsp;
    uint64_t le_total = h_to_le64(total_bytes);
    if (!odin_command(0x64, 0x02, &le_total, sizeof(le_total), rsp, USB_TIMEOUT_CONTROL)) return false;
    return odin_fail_check(rsp, "SetTotalBytes", 0x64, /*require_zero_ack=*/true);
}

auto UsbDevice::odin_request_file_flash() -> bool {
    std::vector<unsigned char> rsp;
    if (!odin_command(0x66, 0x00, nullptr, 0, rsp, USB_TIMEOUT_CONTROL)) return false;
    return odin_fail_check(rsp, "RequestFileFlash", 0x66);
}

auto UsbDevice::odin_request_sequence_flash(uint32_t aligned_size) -> bool {
    std::vector<unsigned char> rsp;
    uint32_t le_sz = h_to_le32(aligned_size);
    if (!odin_command(0x66, 0x02, &le_sz, sizeof(le_sz), rsp, USB_TIMEOUT_CONTROL)) return false;
    return odin_fail_check(rsp, "RequestSequenceFlash", 0x66);
}

auto UsbDevice::odin_request_sequence_flash_compressed(uint32_t compressed_size, uint32_t decompressed_size) -> bool {
    std::vector<unsigned char> rsp;
    // The compressed start request carries both sizes: how many bytes of the stream follow and how
    // many bytes they decompress to.
    const std::array<uint32_t, 2> sizes{{h_to_le32(compressed_size), h_to_le32(decompressed_size)}};
    if (!odin_command(0x66, 0x06, sizes.data(), sizeof(sizes), rsp, USB_TIMEOUT_CONTROL)) return false;
    return odin_fail_check(rsp, "RequestSequenceFlashCompressed", 0x66);
}

auto UsbDevice::odin_end_sequence_flash_compressed(const PitEntry& pit_entry, uint32_t compressed_size, uint32_t is_last,
                                                   bool efs_clear, bool boot_update) -> bool {
    std::vector<unsigned char> rsp;
    const std::vector<unsigned char> payload =
        build_end_sequence_payload(pit_entry, compressed_size, is_last, efs_clear, boot_update);

    if (!send_empty_transfer()) {
        log_warn("Empty transfer before the end-of-compressed-sequence request failed; continuing");
    }

    if (!odin_command(0x66, 0x07, payload.data(), payload.size(), rsp, odin_flash_timeout_ms)) return false;

    return odin_fail_check(rsp, "EndSequenceFlashCompressed", 0x66);
}

auto UsbDevice::odin_send_file_part_and_ack(const unsigned char* data, size_t size, uint32_t expected_index,
                                            bool zlp_before) -> bool {
    // Heimdall (SendFile) puts the empty transfer *before* every part except the first of a sequence and
    // none after it; the end-of-sequence request then carries its own before/after pair.
    if (zlp_before) send_empty_transfer();
    if (!bulk_write_all(data, size, odin_flash_timeout_ms, /*terminate_with_zlp=*/false)) {
        log_error(std::format("File part {} of the sequence could not be written", expected_index));
        return false;
    }

    std::vector<unsigned char> rsp(8, 0);
    int actual = 0;
    if (!bulk_read_once(rsp.data(), rsp.size(), &actual, odin_flash_timeout_ms)) {
        log_error(std::format("No reply to file part {}", expected_index));
        return false;
    }
    if (actual != 8) {
        log_error(std::format("File part {} reply is {} bytes, expected 8", expected_index, actual));
        log_hexdump("File part reply", rsp.data(), static_cast<size_t>(std::clamp(actual, 0, 8)));
        return false;
    }
    // The part reply echoes id 0 (Heimdall: kResponseTypeSendFilePart) with the part index in the ack.
    if (!odin_fail_check(rsp, "SendFilePart", 0x00)) return false;

    int32_t idx = 0;
    std::memcpy(&idx, rsp.data() + 4, sizeof(idx));
    idx = static_cast<int32_t>(le32toh(static_cast<uint32_t>(idx)));
    if (static_cast<uint32_t>(idx) != expected_index) {
        log_error("Bootloader file part index mismatch: expected " + std::to_string(expected_index) + " got " +
                  std::to_string(idx));
        return false;
    }
    return true;
}

auto UsbDevice::odin_end_sequence_flash(const PitEntry& pit_entry, uint32_t real_size, uint32_t is_last,
                                        bool efs_clear, bool boot_update) -> bool {
    std::vector<unsigned char> rsp;
    const std::vector<unsigned char> payload =
        build_end_sequence_payload(pit_entry, real_size, is_last, efs_clear, boot_update);

    if (!send_empty_transfer()) {
        log_warn("Empty transfer before the end-of-sequence request failed; continuing");
    }

    if (!odin_command(0x66, 0x03, payload.data(), payload.size(), rsp, odin_flash_timeout_ms)) return false;

    // Negative acks (-2 WP, -3 Erase, -4 Write, -5 Auth, -6 Size, -7 Ext4) are real failures.
    return odin_fail_check(rsp, "EndSequenceFlash", 0x66);
}

auto UsbDevice::odin_send_pit(const std::vector<unsigned char>& pit_data) -> bool {
    if (pit_data.empty()) {
        log_error("PIT data is empty");
        return false;
    }
    if (pit_data.size() > 0x7FFFFFFFL) {
        log_error("PIT data too large");
        return false;
    }

    // Heimdall (SendPitData) pads the PIT with zeros to a multiple of 4096 bytes and uses the padded
    // size in both the "part" and the "end" request.
    constexpr size_t kPitPadding = 4096;
    std::vector<unsigned char> padded(pit_data);
    padded.resize(((pit_data.size() + kPitPadding - 1) / kPitPadding) * kPitPadding, 0);
    if (padded.size() > 0x7FFFFFFFUL) {
        log_error("PIT data too large");
        return false;
    }

    std::vector<unsigned char> rsp;

    // 0x65/0: begin PIT flash
    if (!odin_command(0x65, 0x00, nullptr, 0, rsp, USB_TIMEOUT_CONTROL)) return false;
    if (!odin_fail_check(rsp, "PitSendBegin", 0x65)) return false;

    // 0x65/2: PIT part (size). 0x65/1 is the *dump* request, not part of the flash sequence.
    uint32_t pit_size_le = h_to_le32(static_cast<uint32_t>(padded.size()));
    if (!odin_command(0x65, 0x02, &pit_size_le, sizeof(pit_size_le), rsp, USB_TIMEOUT_CONTROL)) return false;
    if (!odin_fail_check(rsp, "PitSendPart", 0x65)) return false;

    if (!bulk_write_all(padded.data(), padded.size(), USB_TIMEOUT_CONTROL)) return false;

    rsp.assign(512, 0);
    int got = 0;
    if (!bulk_read_once(rsp.data(), rsp.size(), &got, USB_TIMEOUT_CONTROL)) return false;
    rsp.resize(static_cast<size_t>(got));
    if (!odin_fail_check(rsp, "PitSendAck", 0x65)) return false;

    // 0x65/3: end PIT transfer (size)
    if (!odin_command(0x65, 0x03, &pit_size_le, sizeof(pit_size_le), rsp, USB_TIMEOUT_CONTROL)) return false;
    return odin_fail_check(rsp, "PitSendComplete", 0x65);
}

auto UsbDevice::odin_dump_pit(std::vector<unsigned char>& pit_out) -> bool {
    std::vector<unsigned char> rsp;
    if (!odin_command(0x65, 0x01, nullptr, 0, rsp, 5000)) return false;
    if (!odin_fail_check(rsp, "RequestPitDump", 0x65)) return false;

    uint32_t size = 0;
    std::memcpy(&size, rsp.data() + 4, sizeof(size));
    size = le32toh(size);
    if (size == 0 || size > 1048576) {
        log_error("Invalid PIT size reported: " + std::to_string(size));
        return false;
    }

    pit_out.assign(size, 0);
    const uint32_t block = 500;
    uint32_t blocks = (size + block - 1) / block;

    for (uint32_t i = 0; i < blocks; ++i) {
        uint32_t le_i = h_to_le32(i);
        if (!odin_send_request(0x65, 0x02, &le_i, sizeof(le_i))) return false;

        // A PIT part is raw data, not a response box (Heimdall's ReceiveFilePartPacket has a variable
        // size), so a short final block must be accepted instead of demanding at least 8 bytes.
        const size_t off = static_cast<size_t>(i) * block;
        const size_t want = std::min<size_t>(block, pit_out.size() - off);
        rsp.assign(512, 0);
        int got = 0;
        if (!bulk_read_once(rsp.data(), rsp.size(), &got, 5000)) return false;
        if (got <= 0 || static_cast<size_t>(got) < want) {
            log_error(std::format("PIT part {} too short: expected {} bytes, got {}", i, want, got));
            return false;
        }
        std::memcpy(pit_out.data() + off, rsp.data(), want);
    }

    // Heimdall reads the trailing empty transfer after the last part (with a 1-byte buffer: WinUSB
    // ignores zero-length reads).
    (void) receive_empty_transfer();

    if (!odin_command(0x65, 0x03, nullptr, 0, rsp, 5000)) return false;
    return odin_fail_check(rsp, "EndPitDump", 0x65);
}

auto UsbDevice::flash_partition_stream(std::istream& stream, uint64_t size, const PitEntry& pit_entry,
                                       bool /*large_partition*/, bool efs_clear, bool boot_update) -> bool {
    if (!odin_request_file_flash()) return false;

    const uint64_t sequence_bytes =
        static_cast<uint64_t>(odin_flash_packet_size) * static_cast<uint64_t>(odin_flash_sequence_count);
    if (sequence_bytes == 0) return false;

    if (size == 0) {
        log_error("Image is empty (0 bytes); nothing to flash");
        return false;
    }

    const uint64_t sequences64 = (size + sequence_bytes - 1) / sequence_bytes;
    if (sequences64 > 0xFFFFFFFFULL) {
        log_error("Too many legacy sequences for size: " + std::to_string(size));
        return false;
    }
    const auto sequences = static_cast<uint32_t>(sequences64);

    uint64_t last_sequence64 = size - static_cast<uint64_t>(sequences - 1) * sequence_bytes;
    if (last_sequence64 == 0) last_sequence64 = sequence_bytes;
    if (last_sequence64 > 0xFFFFFFFFULL) {
        log_error("Legacy last sequence too large: " + std::to_string(last_sequence64));
        return false;
    }
    const auto last_sequence = static_cast<uint32_t>(last_sequence64);

    uint64_t total_sent = 0;
    std::vector<unsigned char> part(static_cast<size_t>(odin_flash_packet_size), 0);

    for (uint32_t i = 0; i < sequences; ++i) {
        const bool last = (i + 1 == sequences);
        // Report the exact byte count, like Heimdall (sequenceEffectiveByteCount). Padding it to 512 bytes
        // makes some bootloaders fail on sparse images (Write, code -4). Compressed transfers keep padding.
        uint32_t real_size = last ? last_sequence : static_cast<uint32_t>(sequence_bytes);
        uint32_t aligned_size = real_size;
        if (aligned_size % static_cast<uint32_t>(odin_flash_packet_size) != 0) {
            aligned_size += static_cast<uint32_t>(odin_flash_packet_size) -
                            (aligned_size % static_cast<uint32_t>(odin_flash_packet_size));
        }

        if (!odin_request_sequence_flash(aligned_size)) {
            log_error(std::format("Sequence {} of {} could not start ({} bytes, {} of {} bytes sent so far)", i + 1,
                                  sequences, aligned_size, total_sent, size));
            return false;
        }

        const uint32_t parts = aligned_size / static_cast<uint32_t>(odin_flash_packet_size);
        uint32_t expected_index = 0;
        for (uint32_t j = 0; j < parts; ++j) {
            std::fill(part.begin(), part.end(), 0);

            uint64_t remaining_file_bytes = 0;
            if (total_sent < size) remaining_file_bytes = size - total_sent;
            const size_t to_read = static_cast<size_t>(std::min<uint64_t>(remaining_file_bytes, part.size()));

            if (to_read > 0) {
                stream.read(reinterpret_cast<char*>(part.data()), static_cast<std::streamsize>(to_read));
                if (static_cast<size_t>(stream.gcount()) != to_read) {
                    log_error(std::format("Sequence {} of {}, file part {}: image stream ended after {} of {} bytes",
                                          i + 1, sequences, j + 1, static_cast<size_t>(stream.gcount()), to_read));
                    return false;
                }
            }

            if (!odin_send_file_part_and_ack(part.data(), part.size(), expected_index, /*zlp_before=*/j > 0)) {
                // The data of this part may already have been written; only the parts before it are
                // known to be acknowledged, so say that instead of claiming a sent byte count.
                log_error(std::format("Sequence {} of {}, file part {} of {} failed ({} of {} bytes acknowledged)", i + 1,
                                      sequences, j + 1, parts, total_sent, size));
                return false;
            }
            ++expected_index;
            total_sent += static_cast<uint64_t>(to_read);
        }

        if (!odin_end_sequence_flash(pit_entry, real_size, last ? 1U : 0U, efs_clear, boot_update)) {
            log_error(std::format("Sequence {} of {} failed after {} of {} bytes (this sequence {} bytes)", i + 1,
                                  sequences, total_sent, size, real_size));
            return false;
        }
    }

    return true;
}

auto UsbDevice::flash_partition_stream_compressed(std::istream& stream, uint64_t compressed_size,
                                                    const PitEntry& pit_entry, bool large_partition,
                                                    bool efs_clear, bool boot_update, bool* device_touched) -> bool {
    if (device_touched != nullptr) *device_touched = false;
    const std::streampos start = stream.tellg();
    if (start < 0) return false;

    // Nothing up to the first 0x66/0x05 changes the session, so returning false here lets the caller
    // fall back to the uncompressed path.
    const uint64_t window = odin4::lz4::window_bytes(pit_entry.device_type);
    if (window == 0) {
        log_verbose("No compressed transfer window for this device type; using the uncompressed path.");
        return false;
    }

    // The sequence plan derives each block's decompressed size from the frame header, so the blocks
    // have to match that shape. Checking costs one decompression, and only when the compressed path is
    // actually taken; a frame that does not match falls back to the uncompressed path with the device
    // still untouched.
    if (odin4::lz4::check_blocks(stream, compressed_size, nullptr) != odin4::lz4::BlockCheck::Passed) {
        log_verbose("LZ4 frame is not shaped for block-aligned sequences; using the uncompressed path.");
        return false;
    }

    odin4::lz4::Frame frame;
    std::vector<odin4::lz4::Block> blocks;
    const odin4::lz4::FrameResult read = odin4::lz4::read_frame(stream, compressed_size, frame, blocks);
    if (read == odin4::lz4::FrameResult::Unsupported) {
        log_verbose("LZ4 frame is not usable for compressed transfer; using the uncompressed path.");
        return false;
    }
    if (read != odin4::lz4::FrameResult::Ok) {
        log_error("LZ4 frame does not match its own block table");
        return false;
    }

    std::vector<odin4::lz4::Sequence> sequences;
    if (!odin4::lz4::plan_sequences(blocks, window, sequences)) {
        log_error("Cannot split the LZ4 frame into transfer sequences of whole blocks");
        return false;
    }

    // Whole blocks only: the bootloader decodes the stream block by block, so a sequence may not start
    // or end in the middle of one. The decompressed size of a sequence is the sum of its blocks, which
    // is exact, so no rounding applies.
    (void) large_partition;
    log_verbose(std::format("LZ4 frame valid: compressed {} -> decompressed {} bytes, {} blocks, "
                             "{} sequences of at most {} decompressed bytes",
                             compressed_size, frame.content_size, blocks.size(), sequences.size(), window));

    stream.clear();
    stream.seekg(start + static_cast<std::streamoff>(frame.header_bytes));
    if (!stream) return false;

    std::vector<unsigned char> buf(static_cast<size_t>(odin_flash_packet_size), 0);
    bool first_sequence = true;

    for (size_t i = 0; i < sequences.size(); ++i) {
        const bool last = (i + 1 == sequences.size());
        const uint64_t seq_size = sequences[i].compressed;
        const auto seq_decomp = static_cast<uint32_t>(sequences[i].decompressed);

        // The request that switches the bootloader into compressed mode is sent before every sequence,
        // the way the reference implementation does it. A clean rejection of the first one leaves the
        // session in sync, so the caller may fall back; after that, a failure ends the run.
        {
            std::vector<unsigned char> rsp;
            if (!odin_command(0x66, 0x05, nullptr, 0, rsp, USB_TIMEOUT_CONTROL)) {
                if (device_touched != nullptr) *device_touched = true;
                return false;
            }
            if (!odin_fail_check(rsp, "RequestFileFlashCompressed", 0x66)) {
                // A reply with an unexpected id may be stale or garbled, so the bootloader can be in
                // compressed mode anyway. Only a clean rejection of the first request allows a fallback.
                if (first_sequence && device_touched != nullptr &&
                    classify_compressed_reply(rsp, 0x66) == CompressedReplyOutcome::Garbled) {
                    *device_touched = true;
                }
                return false;
            }
            first_sequence = false;
            if (device_touched != nullptr) *device_touched = true;
        }

        if (!odin_request_sequence_flash_compressed(static_cast<uint32_t>(seq_size), seq_decomp)) {
            log_error(std::format("Compressed sequence {} of {} could not start ({} compressed, {} decompressed bytes)",
                                  i + 1, sequences.size(), seq_size, seq_decomp));
            return false;
        }

        uint64_t remaining = seq_size;
        uint32_t expected_index = 0;
        while (remaining > 0) {
            const size_t to_read = static_cast<size_t>(std::min<uint64_t>(remaining, buf.size()));
            stream.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(to_read));
            if (static_cast<size_t>(stream.gcount()) != to_read) {
                log_error(std::format("Compressed sequence {} of {}, file part {}: image stream ended after {} of {} bytes",
                                      i + 1, sequences.size(), expected_index + 1,
                                      static_cast<size_t>(stream.gcount()), to_read));
                return false;
            }

            std::fill(buf.begin() + static_cast<ptrdiff_t>(to_read), buf.end(), 0);

            if (!odin_send_file_part_and_ack(buf.data(), buf.size(), expected_index, /*zlp_before=*/expected_index > 0)) {
                log_error(std::format("Compressed sequence {} of {}, file part {} failed ({} of {} compressed bytes acknowledged)",
                                      i + 1, sequences.size(), expected_index + 1, seq_size - remaining, seq_size));
                return false;
            }
            ++expected_index;
            remaining -= to_read;
        }

        if (!odin_end_sequence_flash_compressed(pit_entry, seq_decomp, last ? 1U : 0U, efs_clear, boot_update)) {
            log_error(std::format("Compressed sequence {} of {} failed ({} compressed, {} decompressed bytes)", i + 1,
                                  sequences.size(), seq_size, seq_decomp));
            return false;
        }
    }

    // Leave the stream at the end of the archive entry: the caller continues with the entry padding
    // relative to the current position, and the LZ4 end mark is not part of what was sent.
    stream.clear();
    stream.seekg(start + static_cast<std::streamoff>(compressed_size));
    return static_cast<bool>(stream);
}
