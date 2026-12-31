<p align="center">
  <img src="docs/assets/banner.png" width="800" alt="odin4 — Samsung firmware flashing tool for Linux">
</p>

[![Latest release](https://img.shields.io/github/v/release/Llucs/odin4?display_name=tag&sort=semver)](https://github.com/Llucs/odin4/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CodeQL](https://github.com/Llucs/odin4/actions/workflows/sast.yml/badge.svg)](https://github.com/Llucs/odin4/actions/workflows/sast.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Llucs/odin4/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Llucs/odin4)

**odin4 flashes Samsung firmware from Linux** — a native implementation of the
Thor (Odin) USB protocol for devices in Download Mode, with a command-line
tool, an optional Qt6 GUI, and a C++ library. No Wine, no Windows.

> [!WARNING]
> Flashing firmware can brick a device. Use firmware built for your exact
> model, keep the device charged and connected, and run `--check-only` first
> to validate the archives against the device before writing anything.

## Contents

- [What it does](#what-it-does)
- [Limitations](#limitations)
- [Install](#install)
- [Usage](#usage)
- [Graphical interface](#graphical-interface)
- [Library](#library)
- [USB permissions](#usb-permissions)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

## What it does

odin4 talks to a Samsung device in Download Mode over USB (libusb) and writes
the standard firmware packages — **BL**, **AP**, **CP**, **CSC** and **UMS** —
from `.tar` or `.tar.md5` archives. Before writing, it downloads the device's
PIT (Partition Information Table) and checks every archive entry against it.

- Detects Download Mode devices and lists them with `-l`
- Verifies the MD5 trailer of `.tar.md5` archives before parsing them
- Matches each archive entry to a named PIT partition; unknown entries abort
  the run unless `--allow-unknown` skips them with a warning
- Handles raw and LZ4-compressed partition images, including entries of
  8 GiB and larger
- Compressed transfer is experimental and off by default (`ODIN4_COMPRESSED=1` enables
  it, block-aligned as of #311); otherwise LZ4 images are decompressed to `TMPDIR`
  before being sent, and the free space there is checked during validation, before
  anything is flashed
- Validates every archive end to end (MD5, TAR structure, PIT match, LZ4
  integrity) before the first byte is written; `--check-only` runs that
  same validation and writes nothing
- Logs to the console and appends to `odin4.log` in the working directory

## Limitations

- **Linux only.** There is no Windows or macOS build.
- **One device at a time.** If several Download Mode devices are connected,
  odin4 refuses to guess: select one with `-d`.
- **No repartitioning.** odin4 never sends a PIT or erases NAND; it writes
  only the partitions already described by the device's own PIT.
- **Compatibility is by USB ID and protocol, not by model list.** The udev
  rule covers Samsung vendor `04e8` with Download Mode product IDs `6601`,
  `685d`, `68c3`, `68ef`, `4eee` and `4eef`. Whether a given bootloader
  behaves is something only that device can prove.
- `--check-only` still needs the device connected: it performs the handshake
  and reads the real PIT.
- `--efs-clear` clears the EFS partition (IMEI/calibration data). It is off
  by default; do not enable it unless you know exactly why.

## Install

odin4 is built from source. You need CMake 3.22 or newer, a C++23 compiler
(GCC 13 or newer for `std::format`), libusb and Crypto++. Qt6 is only needed
for the GUI, which is built by default.

**Ubuntu/Debian**

```bash
sudo apt-get update
sudo apt-get install -y cmake ninja-build pkg-config g++ git \
  libusb-1.0-0-dev libcrypto++-dev \
  qt6-base-dev libgl1-mesa-dev libxkbcommon-dev libxkbcommon-x11-dev libx11-dev libvulkan-dev
```

**Fedora/RHEL**

```bash
sudo dnf install -y cmake ninja-build pkg-config gcc-c++ git libstdc++-static \
  libusb1-devel cryptopp-devel cryptopp-static qt6-qtbase-devel
```

Ubuntu 22.04 and Debian 12 ship GCC 11 and 12, which are too old. Use a release that ships GCC 13 or newer (Ubuntu 24.04, Debian 13), or install one: on Ubuntu `sudo apt install software-properties-common`, `sudo add-apt-repository ppa:ubuntu-toolchain-r/test` and `sudo apt install gcc-13 g++-13`, then pass `-DCMAKE_C_COMPILER=gcc-13 -DCMAKE_CXX_COMPILER=g++-13` to the configure step.

On RHEL 9 the system compiler is GCC 11, which is too old: install
`gcc-toolset-13` (or newer) and point the build at it with
`-DCMAKE_C_COMPILER` and `-DCMAKE_CXX_COMPILER`.

Then build and install:

```bash
git clone https://github.com/Llucs/odin4.git
cd odin4
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
sudo cmake --install build --prefix /usr/local
```

To build only the CLI and the library, without Qt6, add
`-DODIN4_BUILD_GUI=OFF` to the configure step.

`cmake --install` writes, under the chosen prefix: `bin/odin4` (and
`bin/odin4-gui` when the GUI is built), the shared and static libraries
(`libodin4.so`, `libodin4.a`), the public header `include/odin4/odin4.h`, a
pkg-config file at `lib/pkgconfig/odin4.pc`, the USB permission rule in
`lib/udev/rules.d/`, and the README, LICENSE and NOTICE under
`share/doc/odin4/`. Packagers can move the
library directory with `-DCMAKE_INSTALL_LIBDIR` and the udev directory with
`-DODIN4_UDEV_RULES_DIR`.

Verify the install:

```bash
odin4 -v
odin4 -l
```

## Usage

Put the device in Download Mode, connect it, and list what odin4 sees:

```bash
odin4 -l
```

Validate firmware against the connected device without writing anything:

```bash
odin4 --check-only -b BL_FILE.tar.md5 -a AP_FILE.tar.md5 -c CP_FILE.tar.md5 -s CSC_FILE.tar.md5
```

Flash it, rebooting when done:

```bash
odin4 --reboot -b BL_FILE.tar.md5 -a AP_FILE.tar.md5 -c CP_FILE.tar.md5 -s CSC_FILE.tar.md5
```

Any subset of `-b/-a/-c/-s/-u` can be given. With more than one device
connected, select the target by its USB path:

```bash
odin4 -d /dev/bus/usb/001/002 -a AP_FILE.tar.md5
```

`--reboot` and `--redownload` also work on their own, without firmware.

### Options

Run `odin4 -h` for the canonical list. In short:

| Option | Meaning |
| --- | --- |
| `-h`, `-v`, `-w` | Help, version, license |
| `-l` | List Download Mode devices |
| `-d <path>` | Select a device, e.g. `/dev/bus/usb/001/002` |
| `-b`, `-a`, `-c`, `-s`, `-u <file>` | BL, AP, CP, CSC, UMS archive (`.tar` or `.tar.md5`) |
| `--check-only` | Validate PIT and archives, write nothing |
| `--allow-unknown` | Skip archive entries with no PIT match instead of aborting |
| `--reboot` | Reboot the device after flashing |
| `--redownload` | Reboot back into Download Mode, if supported |
| `--bl-update` | Signal a bootloader update to the device |
| `--efs-clear` | Clear the EFS partition during flashing (see [Limitations](#limitations)) |
| `--quiet`, `--verbose`, `--debug` | Log level; `--debug` includes USB packet hexdumps |
| `--vid <hex>`, `--pid <hex>`, `--usb-interface <n>` | Override USB device selection |

Exit codes: `0` success, `1` usage error, `2` USB, `3` protocol, `4` PIT,
`5` firmware, `99` unknown.

## Graphical interface

`odin4-gui` is a small Qt6 front end over the same library: pick the BL, AP,
CP, CSC and UMS archives, choose the device, and start the flash while
watching the log. It exposes no extra options — for `--check-only`, reboot
control or verbose logging, use the CLI.

## Library

The same engine is available as a C++ library (`libodin4`), with the public
API in [`include/odin4/odin4.h`](include/odin4/odin4.h). After installing,
`pkg-config` finds it:

```bash
pkg-config --cflags --libs odin4
```

```cpp
#include <odin4/odin4.h>
#include <cstdio>

int main() {
    OdinConfig cfg;
    cfg.ap = "AP_FILE.tar.md5";
    cfg.dry_run = true;  // validate only; set false to flash
    odin4_init(cfg);
    std::printf("odin4 %s\n", odin4_get_version());
    return static_cast<int>(odin4_run(cfg));
}
```

`-lodin4` picks the shared library. To link the static archive instead, name
it explicitly (`-l:libodin4.a`, or wrap it in
`-Wl,-Bstatic -lodin4 -Wl,-Bdynamic`) and add `-lusb-1.0 -lcrypto++`, which
the archive does not carry. If the archive ends up inside another shared
library, build odin4 with `-DODIN4_STATIC_PIC=ON`.

## USB permissions

If odin4 reports `LIBUSB_ERROR_ACCESS`, the udev rule is missing. Installing
as above already places it where udev reads it for a `/usr` or `/usr/local`
prefix. If you only built without installing, copy it by hand and reconnect
the device:

```bash
sudo cp udev/60-odin4.rules /etc/udev/rules.d/60-odin4.rules
sudo udevadm control --reload-rules
sudo udevadm trigger
```

## Development

Build with tests (the default) and run the suite:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

The suite covers the Thor protocol helpers, PIT parsing and matching, the TAR
and `.tar.md5` trailer parsers, types and logging. Four ClusterFuzzLite
targets (`tests/fuzz_*.cpp`) fuzz the same PIT, Thor, LZ4 and TAR parsers
production uses — code-change fuzzing on pull requests, batch fuzzing on a
schedule, with AddressSanitizer and UndefinedBehaviorSanitizer. There is
no automated test for real USB hardware — protocol changes need a device.

## Contributing

Bug reports, feature ideas and pull requests are welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md); when reporting a flashing problem, include
your odin4 version (`odin4 -v`), your distribution, the device model, and the
relevant part of `odin4.log`. Security issues go through
[SECURITY.md](SECURITY.md), not public issues. Updates are posted on
[Telegram](https://t.me/odin4updates).

## License

odin4 is licensed under the [Apache License 2.0](LICENSE) and provided as-is,
without warranty. Third-party components are credited in [NOTICE](NOTICE).
