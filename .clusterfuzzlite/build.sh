#!/bin/bash -eu
# ClusterFuzzLite build: compile the fuzz targets with the compiler and flags
# ClusterFuzzLite provides ($CC/$CXX/$CFLAGS/$CXXFLAGS/$LIB_FUZZING_ENGINE), so
# the sanitizer chosen in the workflow (address, undefined, coverage) is the
# one that actually gets built. The targets link the real PIT/TAR parsers
# production uses, not copies.

cd "$SRC/odin4"

INCLUDES="-Isrc -Ilib -Ilib/lz4 $(pkg-config --cflags libusb-1.0)"

# Vendored LZ4, the same sources the library builds, compiled as C.
LZ4_OBJECTS=""
for source in lib/lz4/lz4.c lib/lz4/lz4hc.c lib/lz4/lz4frame.c lib/lz4/xxhash.c; do
    object="$WORK/$(basename "$source" .c).o"
    # shellcheck disable=SC2086
    $CC $CFLAGS -Ilib/lz4 -c "$source" -o "$object"
    LZ4_OBJECTS="$LZ4_OBJECTS $object"
done

# Real parsers shared with production, plus the logger pit_parse reports through.
PARSER_SOURCES="src/protocol/pit_parse.cpp src/firmware/tar_parse.cpp src/core/logger.cpp"

for target in fuzz_pit fuzz_thor fuzz_lz4 fuzz_tar; do
    # shellcheck disable=SC2086
    $CXX $CXXFLAGS -std=c++23 $INCLUDES \
        "tests/$target.cpp" $PARSER_SOURCES $LZ4_OBJECTS \
        $LIB_FUZZING_ENGINE -lusb-1.0 -o "$OUT/$target"
done

# Seed corpora are generated from a reviewable script instead of committed as
# binaries; dictionaries and options sit next to the binaries, where
# ClusterFuzzLite picks them up by name.
python3 tests/fuzz_corpus/make_seeds.py "$WORK/seeds"
for target in fuzz_pit fuzz_thor fuzz_lz4 fuzz_tar; do
    (cd "$WORK/seeds/$target" && zip -q "$OUT/${target}_seed_corpus.zip" *)
    cp "tests/fuzz_corpus/$target.options" "$OUT/$target.options"
    if [ -f "tests/fuzz_corpus/$target.dict" ]; then
        cp "tests/fuzz_corpus/$target.dict" "$OUT/$target.dict"
    fi
done
