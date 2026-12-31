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

#include "test_framework.h"
#include "../src/usb/lz4_sequences.h"

#include <lz4.h>
#include <lz4frame.h>
#include <xxhash.h>

#include <algorithm>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kOneMiB = 1024 * 1024;

auto make_payload(std::size_t size) -> std::string {
    static const char* phrases[] = {
        "the quick brown fox jumps over the lazy dog ",
        "system partition image built for validation ",
        "lz4 frame block independent content size present ",
    };
    std::string payload;
    payload.reserve(size);
    std::size_t index = 0;
    while (payload.size() < size) {
        payload += phrases[index++ % 3];
    }
    payload.resize(size);
    return payload;
}

auto make_frame(const std::string& payload, LZ4F_blockSizeID_t block_size, bool content_size,
                LZ4F_contentChecksum_t content_checksum = LZ4F_noContentChecksum) -> std::string {
    LZ4F_preferences_t prefs{};
    prefs.frameInfo.blockSizeID = block_size;
    prefs.frameInfo.blockMode = LZ4F_blockIndependent;
    prefs.frameInfo.blockChecksumFlag = LZ4F_noBlockChecksum;
    prefs.frameInfo.contentChecksumFlag = content_checksum;
    if (content_size) prefs.frameInfo.contentSize = payload.size();

    std::string frame;
    frame.resize(LZ4F_compressFrameBound(payload.size(), &prefs));
    const std::size_t written = LZ4F_compressFrame(frame.data(), frame.size(), payload.data(),
                                                   payload.size(), &prefs);
    if (LZ4F_isError(written)) throw std::runtime_error("LZ4F_compressFrame failed");
    frame.resize(written);
    return frame;
}

// Builds a frame by hand so a test can make a block shorter than the frame's content size promises.
auto hand_built_frame(const std::vector<std::string>& chunks, std::size_t max_block, uint64_t content_size)
    -> std::string {
    std::string frame;
    frame.push_back(0x04);
    frame.push_back(0x22);
    frame.push_back(0x4D);
    frame.push_back(0x18);
    const char flg = static_cast<char>(0x40 | 0x20 | 0x08); // version 1, independent blocks, content size
    char bd = 0x60;                                          // 1 MiB blocks (id 6)
    if (max_block == 65536) bd = 0x40;
    else if (max_block == 262144) bd = 0x50;
    frame.push_back(flg);
    frame.push_back(bd);
    unsigned char descriptor[10];
    descriptor[0] = static_cast<unsigned char>(flg);
    descriptor[1] = static_cast<unsigned char>(bd);
    for (int i = 0; i < 8; ++i) {
        const auto byte = static_cast<unsigned char>((content_size >> (8 * i)) & 0xFF);
        descriptor[2 + i] = byte;
        frame.push_back(static_cast<char>(byte));
    }
    // A real frame carries XXH32 of the descriptor, high byte dropped. A wrong value makes the frame
    // invalid before any block check runs, which is not the case this test is about.
    frame.push_back(static_cast<char>((XXH32(descriptor, sizeof(descriptor), 0) >> 8) & 0xFF));

    for (const std::string& chunk : chunks) {
        std::string compressed;
        compressed.resize(LZ4_compressBound(static_cast<int>(chunk.size())));
        const int written = LZ4_compress_default(chunk.data(), compressed.data(), static_cast<int>(chunk.size()),
                                                 static_cast<int>(compressed.size()));
        if (written <= 0) throw std::runtime_error("LZ4_compress_default failed");
        compressed.resize(static_cast<std::size_t>(written));
        const uint32_t prefix = static_cast<uint32_t>(compressed.size());
        for (int i = 0; i < 4; ++i) frame.push_back(static_cast<char>((prefix >> (8 * i)) & 0xFF));
        frame += compressed;
    }
    frame.append(4, '\0'); // end mark
    return frame;
}

auto walk(const std::string& frame, odin4::lz4::Frame& info, std::vector<odin4::lz4::Block>& blocks)
    -> odin4::lz4::FrameResult {
    std::istringstream stream(frame, std::ios::binary);
    return odin4::lz4::read_frame(stream, frame.size(), info, blocks);
}

auto check(const std::string& frame) -> odin4::lz4::BlockCheck {
    std::istringstream stream(frame, std::ios::binary);
    return odin4::lz4::check_blocks(stream, frame.size(), nullptr);
}

} // namespace

void test_Lz4Sequences_WalkRealFrame() {
    const std::string payload = make_payload(3 * kOneMiB + kOneMiB / 2);
    const std::string frame = make_frame(payload, LZ4F_max1MB, true);

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Ok);

    EXPECT_EQ(info.content_size, payload.size());
    EXPECT_EQ(info.header_bytes, 15u);
    EXPECT_EQ(info.max_block_size, kOneMiB);
    EXPECT_EQ(blocks.size(), 4u);

    uint64_t decompressed = 0;
    uint64_t previous_end = info.header_bytes;
    for (const auto& block : blocks) {
        EXPECT_EQ(block.start, previous_end);
        EXPECT_TRUE(block.end > block.start + 4);
        EXPECT_TRUE(block.decompressed <= kOneMiB);
        previous_end = block.end;
        decompressed += block.decompressed;
    }
    EXPECT_EQ(decompressed, payload.size());
    EXPECT_EQ(previous_end + 4, frame.size());
}
REGISTER_TEST(Lz4Sequences, WalkRealFrame);

void test_Lz4Sequences_SequencesHoldWholeBlocks() {
    const std::string payload = make_payload(6 * kOneMiB);
    const std::string frame = make_frame(payload, LZ4F_max1MB, true);

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Ok);
    EXPECT_EQ(blocks.size(), 6u);

    // Two blocks of 1 MiB per sequence.
    const uint64_t budget = 2 * kOneMiB;
    std::vector<odin4::lz4::Sequence> sequences;
    EXPECT_TRUE(odin4::lz4::plan_sequences(blocks, budget, sequences));
    EXPECT_EQ(sequences.size(), 3u);

    for (const auto& sequence : sequences) {
        EXPECT_TRUE(sequence.decompressed <= budget);
        EXPECT_EQ(sequence.decompressed % kOneMiB, 0u);
    }

    uint64_t compressed_sum = 0;
    uint64_t decompressed_sum = 0;
    for (const auto& sequence : sequences) {
        compressed_sum += sequence.compressed;
        decompressed_sum += sequence.decompressed;
    }
    EXPECT_EQ(compressed_sum, blocks.back().end - blocks.front().start);
    EXPECT_EQ(decompressed_sum, info.content_size);
}
REGISTER_TEST(Lz4Sequences, SequencesHoldWholeBlocks);

void test_Lz4Sequences_SequenceBoundariesAreBlockBoundaries() {
    const std::string payload = make_payload(5 * kOneMiB);
    const std::string frame = make_frame(payload, LZ4F_max1MB, true);

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Ok);

    // A 1 MiB window holds exactly one block, which is what a type 7 partition gets.
    std::vector<odin4::lz4::Sequence> sequences;
    EXPECT_TRUE(odin4::lz4::plan_sequences(blocks, kOneMiB, sequences));
    EXPECT_EQ(sequences.size(), blocks.size());

    uint64_t offset = blocks.front().start;
    for (const auto& sequence : sequences) {
        bool starts_on_block = false;
        for (const auto& block : blocks) {
            if (block.start == offset) starts_on_block = true;
        }
        EXPECT_TRUE(starts_on_block);
        offset += sequence.compressed;
    }
    EXPECT_EQ(offset, blocks.back().end);
}
REGISTER_TEST(Lz4Sequences, SequenceBoundariesAreBlockBoundaries);

void test_Lz4Sequences_LastBlockCarriesTheRemainder() {
    const std::string payload = make_payload(kOneMiB + 1234);
    const std::string frame = make_frame(payload, LZ4F_max1MB, true);

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Ok);
    EXPECT_EQ(blocks.size(), 2u);
    EXPECT_EQ(blocks[0].decompressed, kOneMiB);
    EXPECT_EQ(blocks[1].decompressed, 1234u);

    std::vector<odin4::lz4::Sequence> sequences;
    EXPECT_TRUE(odin4::lz4::plan_sequences(blocks, kOneMiB, sequences));
    EXPECT_EQ(sequences.size(), 2u);
    EXPECT_EQ(sequences[1].decompressed, 1234u);
}
REGISTER_TEST(Lz4Sequences, LastBlockCarriesTheRemainder);

void test_Lz4Sequences_WindowPerDeviceType() {
    EXPECT_EQ(odin4::lz4::window_bytes(1), 30 * kOneMiB);
    EXPECT_EQ(odin4::lz4::window_bytes(2), 30 * kOneMiB);
    EXPECT_EQ(odin4::lz4::window_bytes(8), 30 * kOneMiB);
    EXPECT_EQ(odin4::lz4::window_bytes(6), 4 * kOneMiB);
    EXPECT_EQ(odin4::lz4::window_bytes(7), kOneMiB);
    EXPECT_EQ(odin4::lz4::window_bytes(0), 0u);
    EXPECT_EQ(odin4::lz4::window_bytes(99), 0u);
}
REGISTER_TEST(Lz4Sequences, WindowPerDeviceType);

void test_Lz4Sequences_CheckBlocksAcceptsGoodFrame() {
    const std::string payload = make_payload(3 * kOneMiB + 4096);
    const std::string frame = make_frame(payload, LZ4F_max1MB, true);
    uint64_t content = 0;
    std::istringstream stream(frame, std::ios::binary);
    EXPECT_TRUE(odin4::lz4::check_blocks(stream, frame.size(), &content) == odin4::lz4::BlockCheck::Passed);
    EXPECT_EQ(content, payload.size());
}
REGISTER_TEST(Lz4Sequences, CheckBlocksAcceptsGoodFrame);

void test_Lz4Sequences_OffFormulaFrameIsNotApplicable() {
    // 1 MiB, 512 KiB, 1 MiB, 512 KiB: every block fits the frame's block size and the total equals
    // the content size, so the frame is valid and decodes fine. Its blocks are not the shape the
    // sequence plan derives, so it must be reported as not applicable rather than corrupt.
    const std::string first(kOneMiB, 'A');
    const std::string short_block(kOneMiB / 2, 'B');
    const std::string third(kOneMiB, 'C');
    const std::string short_last(kOneMiB / 2, 'D');
    const std::string frame = hand_built_frame({first, short_block, third, short_last}, kOneMiB, 3 * kOneMiB);

    uint64_t content = 0;
    std::istringstream stream(frame, std::ios::binary);
    EXPECT_TRUE(odin4::lz4::check_blocks(stream, frame.size(), &content) ==
                odin4::lz4::BlockCheck::NotApplicable);
    EXPECT_EQ(content, 3 * kOneMiB);
}
REGISTER_TEST(Lz4Sequences, OffFormulaFrameIsNotApplicable);

void test_Lz4Sequences_CheckBlocksRejectsBadHeaderChecksum() {
    const std::string payload = make_payload(2 * kOneMiB);
    std::string frame = make_frame(payload, LZ4F_max1MB, true);
    frame[14] = static_cast<char>(frame[14] ^ 0x5A); // descriptor checksum

    EXPECT_TRUE(check(frame) == odin4::lz4::BlockCheck::Failed);
    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Invalid);
}
REGISTER_TEST(Lz4Sequences, CheckBlocksRejectsBadHeaderChecksum);

void test_Lz4Sequences_CheckBlocksRejectsBadContentChecksum() {
    const std::string payload = make_payload(2 * kOneMiB);
    std::string frame = make_frame(payload, LZ4F_max1MB, true, LZ4F_contentChecksumEnabled);
    EXPECT_TRUE(check(frame) == odin4::lz4::BlockCheck::Passed);

    frame.back() = static_cast<char>(frame.back() ^ 0xFF);
    EXPECT_TRUE(check(frame) == odin4::lz4::BlockCheck::Failed);
}
REGISTER_TEST(Lz4Sequences, CheckBlocksRejectsBadContentChecksum);

void test_Lz4Sequences_CheckBlocksRejectsTruncatedFrame() {
    const std::string payload = make_payload(3 * kOneMiB);
    std::string frame = make_frame(payload, LZ4F_max1MB, true);
    frame.resize(frame.size() / 2);
    EXPECT_TRUE(check(frame) == odin4::lz4::BlockCheck::Failed);
}
REGISTER_TEST(Lz4Sequences, CheckBlocksRejectsTruncatedFrame);

void test_Lz4Sequences_RejectsFrameWithoutContentSize() {
    const std::string payload = make_payload(2 * kOneMiB);
    const std::string frame = make_frame(payload, LZ4F_max1MB, false);

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Unsupported);
    EXPECT_TRUE(check(frame) == odin4::lz4::BlockCheck::NotApplicable);
}
REGISTER_TEST(Lz4Sequences, RejectsFrameWithoutContentSize);

void test_Lz4Sequences_RejectsBlockSizeAboveOneMiB() {
    const std::string payload = make_payload(5 * kOneMiB);
    const std::string frame = make_frame(payload, LZ4F_max4MB, true);

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Unsupported);
}
REGISTER_TEST(Lz4Sequences, RejectsBlockSizeAboveOneMiB);

void test_Lz4Sequences_RejectsTruncatedFrame() {
    const std::string payload = make_payload(3 * kOneMiB);
    std::string frame = make_frame(payload, LZ4F_max1MB, true);
    frame.resize(frame.size() / 2);

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Invalid);
}
REGISTER_TEST(Lz4Sequences, RejectsTruncatedFrame);

void test_Lz4Sequences_RejectsTrailingGarbage() {
    const std::string payload = make_payload(2 * kOneMiB);
    std::string frame = make_frame(payload, LZ4F_max1MB, true);
    frame += "GARBAGE";

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Invalid);
}
REGISTER_TEST(Lz4Sequences, RejectsTrailingGarbage);

void test_Lz4Sequences_RejectsBadMagic() {
    std::string frame(64, '\0');
    std::memcpy(frame.data(), "\x04\x22\x4d\x19", 4);

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Unsupported);
}
REGISTER_TEST(Lz4Sequences, RejectsBadMagic);

void test_Lz4Sequences_MultiBlockFrameNeedsOneMiBBlocks() {
    // The bootloader is never told the block size, so a multi-block frame has to use 1 MiB blocks.
    // 64 KiB blocks over a larger image are valid LZ4 but not a shape this path can send.
    const std::string payload = make_payload(512 * 1024);
    const std::string frame = make_frame(payload, LZ4F_max64KB, true);

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Unsupported);
    EXPECT_TRUE(check(frame) == odin4::lz4::BlockCheck::NotApplicable);
}
REGISTER_TEST(Lz4Sequences, MultiBlockFrameNeedsOneMiBBlocks);

void test_Lz4Sequences_SingleBlockFrameAnyBlockSize() {
    // An image that fits in one block is fine whatever the block size: there is only one block, so
    // the size never has to be assumed.
    const std::string payload = make_payload(40 * 1024);
    const std::string frame = make_frame(payload, LZ4F_max64KB, true);

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Ok);
    EXPECT_EQ(blocks.size(), 1u);
    EXPECT_TRUE(check(frame) == odin4::lz4::BlockCheck::Passed);
}
REGISTER_TEST(Lz4Sequences, SingleBlockFrameAnyBlockSize);

void test_Lz4Sequences_RejectsReservedDescriptorBits() {
    const std::string payload = make_payload(2 * kOneMiB);
    std::string frame = make_frame(payload, LZ4F_max1MB, true);
    frame[4] = static_cast<char>(frame[4] | 0x02); // reserved FLG bit

    odin4::lz4::Frame info;
    std::vector<odin4::lz4::Block> blocks;
    EXPECT_TRUE(walk(frame, info, blocks) == odin4::lz4::FrameResult::Unsupported);
    EXPECT_TRUE(check(frame) == odin4::lz4::BlockCheck::NotApplicable);
}
REGISTER_TEST(Lz4Sequences, RejectsReservedDescriptorBits);

void test_Lz4Sequences_AllowsZeroOutputBlockAfterContent() {
    // A frame may carry a block that produces nothing once the content is complete. The frame
    // decoder accepts it, so it must not be treated as corruption.
    const std::string block(kOneMiB, 'A');
    std::string frame = hand_built_frame({block}, kOneMiB, kOneMiB);
    // Replace the end mark with a stored block of zero bytes, then the end mark again.
    frame.resize(frame.size() - 4);
    frame.push_back(0);
    frame.push_back(0);
    frame.push_back(0);
    frame.push_back(static_cast<char>(0x80)); // 0x80000000 little-endian: a stored block of zero bytes
    frame.append(4, '\0');

    uint64_t content = 0;
    std::istringstream stream(frame, std::ios::binary);
    EXPECT_TRUE(odin4::lz4::check_blocks(stream, frame.size(), &content) == odin4::lz4::BlockCheck::Passed);
    EXPECT_EQ(content, kOneMiB);
}
REGISTER_TEST(Lz4Sequences, AllowsZeroOutputBlockAfterContent);
