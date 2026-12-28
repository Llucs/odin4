#!/bin/bash
set -euxo pipefail

export CC=clang
export CXX=clang++

export CXXFLAGS="-O1 -g -std=c++23 -stdlib=libc++ -pthread"
export CFLAGS="-O1 -g -pthread"

apt-get update || true
apt-get install -y --no-install-recommends \
    cmake \
    ninja-build \
    clang \
    libc++-dev \
    libc++abi-dev \
    pkg-config \
    libusb-1.0-0-dev \
    libcrypto++-dev \
    libarchive-dev \
    zlib1g-dev || true

mkdir -p build
cd build

cmake .. -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DODIN4_BUILD_GUI=OFF \
    -DODIN4_BUILD_TESTS=OFF \
    -DCMAKE_C_FLAGS="-O1 -g" \
    -DCMAKE_CXX_FLAGS="-O1 -g -std=c++23 -stdlib=libc++" \
    -DCMAKE_EXE_LINKER_FLAGS="-pthread"

cmake --build . --parallel

mkdir -p "$OUT"

# libusb.h lives in a versioned directory, and the vendored LZ4 headers sit in lib/lz4, so
# the include paths come from pkg-config plus the vendored tree instead of the defaults.
INCLUDES="-I../include -I../src -I../lib -I../lib/lz4 $(pkg-config --cflags libusb-1.0)"

# The vendored LZ4, the same sources the library builds, so the fuzz target links
# LZ4F_decompress and LZ4_decompress_safe without a system liblz4.
LZ4_SOURCES="../lib/lz4/lz4.c ../lib/lz4/lz4hc.c ../lib/lz4/lz4frame.c ../lib/lz4/xxhash.c"

FUZZ_UTILS="../src/fuzz_utils.cpp"

# ASan only: ClusterFuzzLite's bad_build_check rejects a target that mixes ASan with UBSan
# ("seems to be compiled with UBSan"), and the fuzzers are run under ASan here.

$CXX $CXXFLAGS -fsanitize=fuzzer,address \
    $INCLUDES ../tests/fuzz_pit.cpp $FUZZ_UTILS $LZ4_SOURCES \
    -o $OUT/fuzz_pit

$CXX $CXXFLAGS -fsanitize=fuzzer,address \
    $INCLUDES ../tests/fuzz_thor.cpp $FUZZ_UTILS $LZ4_SOURCES \
    -o $OUT/fuzz_thor

$CXX $CXXFLAGS -fsanitize=fuzzer,address \
    $INCLUDES ../tests/fuzz_lz4.cpp $FUZZ_UTILS $LZ4_SOURCES \
    -o $OUT/fuzz_lz4

$CXX $CXXFLAGS -fsanitize=fuzzer,address \
    $INCLUDES ../tests/fuzz_tar.cpp $FUZZ_UTILS $LZ4_SOURCES \
    -o $OUT/fuzz_tar