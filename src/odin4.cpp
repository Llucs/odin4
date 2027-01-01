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

#include "odin4/odin4.h"
#include "core/logger.h"
#include "core/odin_types.h"
#include "protocol/thor_protocol.h"
#include "usb/usb_device.h"
#include "firmware/firmware_package.h"

#include <iostream>
#include <algorithm>
#include <cctype>
#include <ranges>
#include <format>
#include <filesystem>
#include <unordered_set>

// Version number only. The short git SHA of the commit being built is supplied by CMake as the
// ODIN4_GIT_SHA compile definition, so a git checkout reports "<version>-<sha>" and a source
// tarball reports "<version>". Keep the composition in sync with cmake/odin4_version.cmake.
#define ODIN4_VERSION "7.9.2"

#if defined(ODIN4_GIT_SHA)
#define ODIN4_VERSION_STRING ODIN4_VERSION "-" ODIN4_GIT_SHA
#else
#define ODIN4_VERSION_STRING ODIN4_VERSION
#endif

auto odin4_get_version() -> const char* {
    return ODIN4_VERSION_STRING;
}

void odin4_set_log_callback(OdinLogCallback callback) {
    if (callback) {
        set_log_callback([callback](LogLevel level, const std::string& message) {
            callback(static_cast<int>(level), message.c_str());
        });
    } else {
        set_log_callback(nullptr);
    }
}

static auto criteria_from_config(const OdinConfig& cfg) -> UsbSelectionCriteria {
    UsbSelectionCriteria c;
    if (cfg.has_vid) {
        c.has_vid = true;
        c.vid = cfg.vid;
    }
    if (cfg.has_pid) {
        c.has_pid = true;
        c.pid = cfg.pid;
    }
    if (cfg.has_usb_interface) {
        c.has_interface = true;
        c.interface_number = cfg.usb_interface;
    }
    return c;
}

void odin4_init(const OdinConfig& cfg) {
    if (cfg.debug) {
        set_log_level(LogLevel::Debug);
    } else if (cfg.verbose) {
        set_log_level(LogLevel::Verbose);
    } else if (cfg.quiet) {
        set_log_level(LogLevel::Error);
    } else {
        set_log_level(LogLevel::Info);
    }

    set_log_file("odin4.log");
}

auto odin4_list_devices(const OdinConfig& cfg) -> std::vector<std::string> {
    return UsbDevice::list_download_devices(criteria_from_config(cfg));
}

static auto has_any_firmware_files(const OdinConfig& cfg) -> bool {
    return !cfg.bootloader.empty() || !cfg.ap.empty() || !cfg.cp.empty() || !cfg.csc.empty() || !cfg.ums.empty();
}

static auto verify_firmware_compatibility(const OdinConfig& cfg, const std::string& device_type) -> bool {
    if (device_type.empty()) {
        log_warn("Device model not verified; make sure this firmware is for this device.");
        return true;
    }
    // The bootloader reports a numeric code, not a model name, so there is nothing to compare
    // against firmware file names unless the value actually looks like a model string.
    if (std::ranges::none_of(device_type, [](unsigned char c) { return std::isalpha(c) != 0; })) {
        log_warn("Device model not verified; make sure this firmware is for this device.");
        return true;
    }

    std::string dt = device_type;
    std::erase_if(dt, [](unsigned char c) { return (std::isspace(c) != 0) || c == '\\' || c == '/' || c == '-'; });

    std::ranges::transform(dt, dt.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });

    if (dt.starts_with("SM")) {
        dt = dt.substr(2);
    }

    auto file_matches = [&](const std::string& path) -> bool {
        if (path.empty()) {
            return true;
        }
        std::string fname = std::filesystem::path(path).filename().string();
        std::string f;
        f.reserve(fname.size());
        for (unsigned char c : fname) {
            if (std::isalnum(c) != 0) {
                f.push_back(static_cast<char>(std::toupper(c)));
            }
        }
        return f.find(dt) != std::string::npos;
    };

    for (const std::string& p : {cfg.bootloader, cfg.ap, cfg.cp, cfg.csc, cfg.ums}) {
        if (p.empty()) {
            continue;
        }
        if (!file_matches(p)) {
            log_error(std::format("Firmware file name does not appear to match device type: {} vs {}",
                                  std::filesystem::path(p).filename().string(), device_type));
            return false;
        }
    }

    return true;
}

static void print_access_hint() {
    log_error("Permission denied while opening the USB device. This usually means udev rules are missing.");
    log_info("Install the udev rule shipped with odin4: udev/60-odin4.rules");
    log_info("Then reload udev rules and reconnect the device.");
}

// ExitCode (internal, odin_types.h) and OdinExitCode (public, odin4.h) have different numeric values,
// so a plain static_cast reported e.g. a firmware error as a PIT error. Map by meaning instead.
static auto to_public_exit_code(ExitCode rc) -> OdinExitCode {
    switch (rc) {
    case ExitCode::Success: return OdinExitCode::Success;
    case ExitCode::Usage: return OdinExitCode::Usage;
    case ExitCode::Usb: return OdinExitCode::Usb;
    case ExitCode::Firmware: return OdinExitCode::Firmware;
    case ExitCode::Pit: return OdinExitCode::Pit;
    case ExitCode::Protocol: return OdinExitCode::Protocol;
    }
    return OdinExitCode::Unknown;
}

static auto run_for_device(const OdinConfig& cfg) -> OdinExitCode {
    /*
     * Execute one complete flashing session for a single target device.
     *
     * Flow:
     *  1) Select and open a compatible USB device (or report actionable open failures).
     *  2) Establish protocol readiness (USB handshake and device-type query).
     *  3) Continue with firmware validation/transfer steps and return a mapped exit code.
     *
     * This function intentionally centralizes user-facing diagnostics so callers only need
     * to handle the returned OdinExitCode.
     */
    UsbDevice usb;
    const UsbSelectionCriteria criteria = criteria_from_config(cfg);

    const std::vector<std::pair<std::string, std::string>> archives = {
        {"BL", cfg.bootloader}, {"AP", cfg.ap}, {"CP", cfg.cp}, {"CSC", cfg.csc}, {"UMS", cfg.ums}};

    // Bytes each archive will actually send, filled by the validation pass below. The total the
    // device shows as progress has to be the transferred size: LZ4 entries are sent decompressed, so
    // the size of the .tar files undercounts what the device receives and its progress runs past
    // 100% before the flash ends.
    std::vector<uint64_t> archive_transfer_bytes(archives.size(), 0);

    // File validation first, before the device is even opened: MD5, TAR
    // structure and LZ4 integrity on multi-GB firmware can take minutes,
    // and the bootloader should not sit in an open session (or a
    // handshake) while that happens. Only the PIT match needs the device.
    if (has_any_firmware_files(cfg)) {
        log_info("Validating firmware files...");
        const PitTable no_pit;
        for (std::size_t archive_index = 0; archive_index < archives.size(); ++archive_index) {
            const auto& item = archives[archive_index];
            if (item.second.empty()) {
                continue;
            }
            ExitCode rc = process_tar_file(item.second, usb, no_pit, false, cfg.allow_unknown, cfg.efs_clear,
                                           cfg.boot_update, nullptr, TarValidation::FileOnly,
                                           &archive_transfer_bytes[archive_index]);
            if (rc != ExitCode::Success) {
                log_error("Firmware validation failed; nothing was flashed.");
                return to_public_exit_code(rc);
            }
        }
    }

    // Phase 1: locate and open a Download Mode target using explicit selection criteria.
    if (!usb.open_device(cfg.device_path, criteria)) {
        // Keep open failures user-actionable by specializing common causes.
        if (usb.get_last_open_error() == UsbOpenError::AccessDenied) {
            print_access_hint();
        } else if (usb.get_last_open_error() == UsbOpenError::NotDownloadMode) {
            log_error("Device detected, but it does not appear to be in Download Mode.");
        } else {
            log_error("No compatible device could be opened. Ensure the device is in Download Mode and try again.");
        }
        return OdinExitCode::Usb;
    }

    // Phase 2: establish transport/protocol baseline before any device operations.
    if (!usb.handshake()) {
        log_error("USB handshake failed.");
        return OdinExitCode::Protocol;
    }
    log_info("Handshake successful.");

    // Phase 3: begin the session first (same order as Heimdall). Bootloaders that do not implement
    // the device-type query used to stall here for about a minute, before the session even started.
    if (has_any_firmware_files(cfg)) {
        if (!usb.begin_session()) {
            log_error("Failed to begin session.");
            return OdinExitCode::Protocol;
        }

        // Phase 4: informational identity query. Heimdall never sends it, and an unanswered request can
        // leave an older bootloader out of sync, so only ask when the user wants verbose output
        // (short timeout, never fatal).
        if (cfg.verbose || cfg.debug) {
            (void) usb.request_device_type();
        }
        const std::string device_type = usb.get_device_type();
        if (!device_type.empty()) {
            log_info(std::format("Device type: {}", device_type));
        }
        if (!verify_firmware_compatibility(cfg, device_type)) {
            usb.end_session();
            return OdinExitCode::Pit;
        }

        // Same order as Heimdall (FlashAction::Execute): total transfer size first, then the PIT.
        {
            uint64_t total_bytes = 0;
            for (const auto& archive_bytes : archive_transfer_bytes) {
                total_bytes += archive_bytes;
            }
            if (total_bytes == 0) {
                // Nothing to send (every archive held only package metadata); keep the old behaviour
                // of skipping the notification rather than telling the device the total is zero.
                log_verbose("No flashable entry found in the archives; not sending a session total.");
            } else if (!usb.notify_total_bytes(total_bytes)) {
                log_error("Failed to send total bytes to device.");
                usb.end_session();
                return OdinExitCode::Protocol;
            }
        }

        PitTable pit;
        if (!usb.request_pit(pit)) {
            log_error("Failed to retrieve or parse PIT from device.");
            usb.end_session();
            return OdinExitCode::Pit;
        }
        log_info(std::format("PIT received with {} entries.", pit.entries.size()));

        // PIT preflight: every entry of every archive must match the PIT
        // before the first byte is written. Without this, a bad AP/CP/CSC
        // was only discovered after earlier archives had already been
        // flashed, leaving a half-written firmware. The slow file checks
        // already ran before the handshake; this pass is fast.
        if (!cfg.dry_run) {
            std::unordered_set<uint32_t> preflight_partition_ids;
            for (const auto& item : archives) {
                if (item.second.empty()) {
                    continue;
                }
                ExitCode rc = process_tar_file(item.second, usb, pit, false, cfg.allow_unknown, cfg.efs_clear,
                                               cfg.boot_update, &preflight_partition_ids, TarValidation::PitOnly);
                if (rc != ExitCode::Success) {
                    log_error("Validation failed; nothing was flashed.");
                    usb.end_session();
                    return to_public_exit_code(rc);
                }
            }
            log_info("All archives validated. Starting flash.");
        }

        std::unordered_set<uint32_t> flashed_partition_ids;
        for (const auto& item : archives) {
            if (item.second.empty()) {
                continue;
            }
            ExitCode rc = process_tar_file(item.second, usb, pit, !cfg.dry_run, cfg.allow_unknown, cfg.efs_clear,
                                           cfg.boot_update, &flashed_partition_ids, TarValidation::PitOnly);
            if (rc != ExitCode::Success) {
                if (!cfg.dry_run && rc == ExitCode::Protocol) {
                    log_error("Flash stopped. Restart the device into Download Mode before trying again.");
                }
                usb.end_session();
                return to_public_exit_code(rc);
            }
        }

        if (!usb.end_session()) {
            log_error("Failed to end session.");
            return OdinExitCode::Protocol;
        }

        // The device stays in Download Mode after a check; reset the link so the next run can talk to it.
        if (cfg.dry_run) {
            (void) usb.reset_link();
        }
    }

    // --reboot / --redownload on their own: Heimdall always runs begin session -> end session -> reboot,
    // so open and close a session instead of sending the control word to a device that never began one.
    if (!cfg.dry_run && !has_any_firmware_files(cfg) && (cfg.reboot || cfg.redownload)) {
        if (!usb.begin_session()) {
            log_error("Failed to begin session.");
            return OdinExitCode::Protocol;
        }
        if (!usb.end_session()) {
            log_error("Failed to end session.");
            return OdinExitCode::Protocol;
        }
    }

    if (!cfg.dry_run) {
        if (cfg.reboot) {
            if (!usb.send_control(ODIN_CONTROL_REBOOT)) {
                log_error("Failed to send reboot command.");
                usb.end_session();
                return OdinExitCode::Protocol;
            }
        }
        if (cfg.redownload) {
            if (!usb.send_control(ODIN_CONTROL_REDOWNLOAD)) {
                log_error("Failed to send redownload command.");
                usb.end_session();
                return OdinExitCode::Protocol;
            }
        }
    } else {
        if (cfg.reboot || cfg.redownload) {
            log_verbose("Check-only mode: reboot/redownload commands skipped.");
        }
    }

    if (cfg.dry_run) {
        log_info("Validation completed successfully (check-only).");
    } else if (has_any_firmware_files(cfg)) {
        log_info("Flashing completed successfully.");
    }

    return OdinExitCode::Success;
}

auto odin4_run(const OdinConfig& cfg) -> OdinExitCode {
    if (cfg.device_path.empty()) {
        const std::vector<std::string> devices = UsbDevice::list_download_devices(criteria_from_config(cfg));
        if (devices.empty()) {
            log_error("No compatible devices detected in Download Mode.");
            return OdinExitCode::Usb;
        }
        if (devices.size() > 1) {
            log_error("Multiple compatible devices detected in Download Mode. Use -d to select one device.");
            for (const auto& dev_path : devices) {
                log_info(std::format("Detected device: {}", dev_path));
            }
            return OdinExitCode::Usb;
        }
        OdinConfig one = cfg;
        one.device_path = devices.front();
        log_info(std::format("Using device: {}", one.device_path));
        return run_for_device(one);
    }

    return run_for_device(cfg);
}
