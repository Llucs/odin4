#!/usr/bin/env python3
"""Generate valid seed inputs for the ClusterFuzzLite targets.

Seeds are generated instead of committed as binaries so they stay reviewable:
a PIT with two entries, TAR archives (plain, ustar prefix, GNU long name, PAX
path/size, base-256 size, .tar.md5 trailer), an LZ4 frame and Thor boxes.
Without a seed whose TAR checksum already validates, random mutation almost
never reaches the entry parsing behind the checksum.

Usage: make_seeds.py <output-dir>   (writes <output-dir>/<target>/*)
"""

import hashlib
import os
import shutil
import struct
import sys


def pit(entries):
    out = struct.pack("<II8s8sHH", 0x12349876, len(entries), b"COM_TAR2", b"CPU_BL_ID"[:8], 1, 0)
    for identifier, partition, filename in entries:
        out += struct.pack(
            "<9I32s32s32s",
            0, 2, identifier, 0, 0, 0, 1024, 0, 0,
            partition.encode(), filename.encode(), b"",
        )
    return out


def tar_header(name, size, typeflag=b"0", prefix=b"", base256=False):
    h = bytearray(512)
    h[0:len(name)] = name
    h[100:108] = b"0000644\0"
    h[108:116] = b"0000000\0"
    h[116:124] = b"0000000\0"
    if base256:
        h[124] = 0x80
        h[125:136] = size.to_bytes(11, "big")
    else:
        h[124:136] = ("%011o\0" % size).encode()
    h[136:148] = b"00000000000\0"
    h[156:157] = typeflag
    h[257:263] = b"ustar\0"
    h[263:265] = b"00"
    h[345:345 + len(prefix)] = prefix
    checksum = sum(h[:148]) + 8 * 0x20 + sum(h[156:])
    h[148:156] = ("%06o\0 " % checksum).encode()
    return bytes(h)


def tar_entry(name, payload, typeflag=b"0", prefix=b"", base256=False):
    pad = (512 - len(payload) % 512) % 512
    return tar_header(name, len(payload), typeflag, prefix, base256) + payload + b"\0" * pad


def pax_record(key, value):
    body = " %s=%s\n" % (key, value)
    length = len(body) + 2
    while len(str(length)) + len(body) != length:
        length = len(str(length)) + len(body)
    return ("%d%s" % (length, body)).encode()


def lz4_frame(payload):
    # Minimal valid LZ4 frame: magic, FLG (version 1, block independence,
    # content size present), BD, content size, HC, one uncompressed block
    # (high bit set), end mark. The header checksum byte is the xxhash32 of
    # FLG..content-size, bits 15..8; computed here so the seed is accepted.
    flg_bd = bytes([0x68, 0x70])
    content_size = struct.pack("<Q", len(payload))

    def xxh32(data, seed=0):
        prime32_1, prime32_2, prime32_3, prime32_4, prime32_5 = (
            0x9E3779B1, 0x85EBCA77, 0xC2B2AE3D, 0x27D4EB2F, 0x165667B1)
        mask = 0xFFFFFFFF

        def rotl(x, r):
            return ((x << r) | (x >> (32 - r))) & mask

        n = len(data)
        if n >= 16:
            raise ValueError("seed header only")
        h = (seed + prime32_5 + n) & mask
        i = 0
        while i + 4 <= n:
            h = (h + struct.unpack_from("<I", data, i)[0] * prime32_3) & mask
            h = rotl(h, 17) * prime32_4 & mask
            i += 4
        while i < n:
            h = (h + data[i] * prime32_5) & mask
            h = rotl(h, 11) * prime32_1 & mask
            i += 1
        h ^= h >> 15
        h = h * prime32_2 & mask
        h ^= h >> 13
        h = h * prime32_3 & mask
        h ^= h >> 16
        return h

    hc = bytes([(xxh32(flg_bd + content_size) >> 8) & 0xFF])
    block = struct.pack("<I", len(payload) | 0x80000000) + payload
    return b"\x04\x22\x4d\x18" + flg_bd + content_size + hc + block + b"\0\0\0\0"


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: make_seeds.py <output-dir>")
    out_root = sys.argv[1]
    seeds = {
        "fuzz_pit": {
            "two_entries.pit": pit([(1, "BOOT", "boot.img"), (2, "SYSTEM", "system.img.lz4")]),
            "one_entry.pit": pit([(0, "", "")]),
        },
        "fuzz_tar": {
            "plain.tar": tar_entry(b"boot.img", b"\x7fELF" + b"\0" * 100) + b"\0" * 1024,
            "ustar_prefix.tar": tar_entry(b"system.img.lz4", b"payload", prefix=b"meta-data"),
            "gnu_long_name.tar": (
                tar_entry(b"././@LongLink", b"very/long/path/to/partition.img\0", typeflag=b"L")
                + tar_entry(b"short.img", b"data")
            ),
            "pax.tar": (
                tar_entry(b"pax_header", pax_record("path", "recovery.img") + pax_record("size", "4"),
                          typeflag=b"x")
                + tar_entry(b"ignored.img", b"data")
            ),
            "base256.tar": tar_entry(b"super.img", b"data", base256=True),
            "trailer.tar.md5": b"",
        },
        "fuzz_lz4": {
            "frame.lz4": lz4_frame(b"odin4 fuzz seed payload " * 8),
            "empty_frame.lz4": lz4_frame(b""),
        },
        "fuzz_thor": {
            "response.bin": struct.pack("<ii", 0x66, 0),
            "response_fail.bin": struct.pack("<ii", -1, -1),
            "request.bin": struct.pack("<ii", 0x64, 0) + b"\0" * 1016,
        },
    }
    tar = seeds["fuzz_tar"]["plain.tar"]
    seeds["fuzz_tar"]["trailer.tar.md5"] = (
        tar + hashlib.md5(tar).hexdigest().encode() + b"  firmware.tar\n"
    )
    for target, files in seeds.items():
        directory = os.path.join(out_root, target)
        shutil.rmtree(directory, ignore_errors=True)
        os.makedirs(directory)
        for name, content in files.items():
            with open(os.path.join(directory, name), "wb") as f:
                f.write(content)


if __name__ == "__main__":
    main()
