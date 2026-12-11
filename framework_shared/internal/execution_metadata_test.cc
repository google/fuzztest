// Copyright 2023 The Centipede Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "./framework_shared/internal/execution_metadata.h"

#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "./common/defs.h"

namespace fuzztest::internal {
namespace {

using ::testing::IsEmpty;
using ::testing::UnorderedElementsAreArray;

TEST(ExecutionMetadata, ForEachCmpEntryEnumeratesEntriesInRawBytes) {
  ExecutionMetadata metadata;
  metadata.SetCmpData({
      2,  // size
      1,
      2,  // a
      3,
      4,  // b
      0,  // zero-sized entry
      3,  // size
      5,
      6,
      7,  // a
      8,
      9,
      10,  // b
  });
  std::vector<std::pair<ByteSpan, ByteSpan>> enumeration_result;
  EXPECT_TRUE(metadata.ForEachCmpEntry(
      [&](ByteSpan a, ByteSpan b) { enumeration_result.emplace_back(a, b); }));

  EXPECT_THAT(
      enumeration_result,
      UnorderedElementsAreArray(std::vector<std::pair<ByteSpan, ByteSpan>>{
          {{1, 2}, {3, 4}},
          {{}, {}},
          {{5, 6, 7}, {8, 9, 10}},
      }));
}

TEST(ExecutionMetadata, ForEachCmpEntryHandlesEmptyCmpData) {
  auto noop_callback = [](ByteSpan, ByteSpan) {};
  EXPECT_TRUE(ExecutionMetadata{}.ForEachCmpEntry(noop_callback));
}

TEST(ExecutionMetadata,
     ForEachCmpEntryReturnsFalseOnCmpDataWithNotEnoughBytes) {
  auto noop_callback = [](ByteSpan, ByteSpan) {};
  auto bad_metadata_1 = ExecutionMetadata{};
  bad_metadata_1.SetCmpData({3, 1, 2, 3});
  EXPECT_FALSE(bad_metadata_1.ForEachCmpEntry(noop_callback));
  auto bad_metadata_2 = ExecutionMetadata{};
  bad_metadata_2.SetCmpData({3, 1, 2, 3, 4, 5});
  EXPECT_FALSE(bad_metadata_2.ForEachCmpEntry(noop_callback));
}

TEST(ExecutionMetadata, ForEachCmpEntryEnumeratesEntriesFromAppendCmpEntry) {
  ExecutionMetadata metadata;
  ASSERT_TRUE(metadata.AppendCmpEntry({1, 2}, {3, 4}));
  std::vector<std::pair<ByteSpan, ByteSpan>> enumeration_result;
  EXPECT_TRUE(metadata.ForEachCmpEntry(
      [&](ByteSpan a, ByteSpan b) { enumeration_result.emplace_back(a, b); }));
  EXPECT_THAT(
      enumeration_result,
      UnorderedElementsAreArray(std::vector<std::pair<ByteSpan, ByteSpan>>{
          {{1, 2}, {3, 4}},
      }));
}

TEST(ExecutionMetadata, AppendCmpEntryReturnsFalseAndSkipsOnBadArgs) {
  ExecutionMetadata metadata;
  // Sizes don't match.
  EXPECT_FALSE(metadata.AppendCmpEntry({}, {1}));
  ByteArray long_byte_array;
  long_byte_array.resize(256);
  // Args too long.
  EXPECT_FALSE(metadata.AppendCmpEntry(long_byte_array, long_byte_array));
  // Should leave no entries and keep metadata well-formed.
  EXPECT_THAT(metadata.raw_bytes, IsEmpty());
  std::vector<std::pair<ByteSpan, ByteSpan>> enumeration_result;
  EXPECT_TRUE(metadata.ForEachCmpEntry(
      [&](ByteSpan a, ByteSpan b) { enumeration_result.emplace_back(a, b); }));
  EXPECT_THAT(enumeration_result, IsEmpty());
}

TEST(ExecutionMetadata, EmptyWhenBothSectionsEmpty) {
  ExecutionMetadata metadata;
  EXPECT_THAT(metadata.raw_bytes, IsEmpty());
  EXPECT_THAT(metadata.GetCmpData(), IsEmpty());
  EXPECT_THAT(metadata.GetCustomData(), IsEmpty());

  metadata.SetCustomData({1, 2, 3});
  EXPECT_FALSE(metadata.raw_bytes.empty());
  metadata.SetCustomData({});
  EXPECT_THAT(metadata.raw_bytes, IsEmpty());

  metadata.SetCmpData({1, 2, 3});
  EXPECT_FALSE(metadata.raw_bytes.empty());
  metadata.SetCmpData({});
  EXPECT_THAT(metadata.raw_bytes, IsEmpty());
}

TEST(ExecutionMetadata, StoresBothCmpAndCustomDataInRawBytes) {
  ExecutionMetadata metadata;
  ASSERT_TRUE(metadata.AppendCmpEntry({1, 2}, {3, 4}));
  metadata.SetCustomData({'a', 0, 'b', 'c'});

  EXPECT_EQ(
      ByteArray(metadata.GetCmpData().begin(), metadata.GetCmpData().end()),
      (ByteArray{2, 1, 2, 3, 4}));
  EXPECT_EQ(ByteArray(metadata.GetCustomData().begin(),
                      metadata.GetCustomData().end()),
            (ByteArray{'a', 0, 'b', 'c'}));

  // Appending another CMP entry preserves existing custom data.
  ASSERT_TRUE(metadata.AppendCmpEntry({5}, {6}));
  EXPECT_EQ(ByteArray(metadata.GetCustomData().begin(),
                      metadata.GetCustomData().end()),
            (ByteArray{'a', 0, 'b', 'c'}));
  std::vector<std::pair<ByteSpan, ByteSpan>> entries;
  ASSERT_TRUE(ExecutionMetadata::ForEachCmpEntry(
      metadata.raw_bytes,
      [&](ByteSpan a, ByteSpan b) { entries.emplace_back(a, b); }));
  EXPECT_THAT(entries, UnorderedElementsAreArray(
                           std::vector<std::pair<ByteSpan, ByteSpan>>{
                               {{1, 2}, {3, 4}},
                               {{5}, {6}},
                           }));

  // Replacing custom data preserves CMP data.
  metadata.SetCustomData({9, 8});
  EXPECT_EQ(ByteArray(metadata.GetCustomData().begin(),
                      metadata.GetCustomData().end()),
            (ByteArray{9, 8}));
  EXPECT_EQ(
      ByteArray(metadata.GetCmpData().begin(), metadata.GetCmpData().end()),
      (ByteArray{2, 1, 2, 3, 4, 1, 5, 6}));

  // Clearing custom data preserves CMP data.
  metadata.SetCustomData({});
  EXPECT_THAT(metadata.GetCustomData(), IsEmpty());
  EXPECT_EQ(
      ByteArray(metadata.GetCmpData().begin(), metadata.GetCmpData().end()),
      (ByteArray{2, 1, 2, 3, 4, 1, 5, 6}));
}

TEST(ExecutionMetadata, CustomDataOnly) {
  ExecutionMetadata metadata;
  metadata.SetCustomData({9, 8, 7});
  EXPECT_THAT(metadata.GetCmpData(), IsEmpty());
  EXPECT_EQ(ByteArray(metadata.GetCustomData().begin(),
                      metadata.GetCustomData().end()),
            (ByteArray{9, 8, 7}));
  EXPECT_TRUE(metadata.ForEachCmpEntry([](ByteSpan, ByteSpan) {}));
}

TEST(ExecutionMetadata, SetUpdatesBothSectionsAndReusesCapacity) {
  ExecutionMetadata metadata;
  metadata.raw_bytes.reserve(64);
  const size_t initial_capacity = metadata.raw_bytes.capacity();

  metadata.Set({1, 2, 3}, {'x', 'y'});
  EXPECT_EQ(
      ByteArray(metadata.GetCmpData().begin(), metadata.GetCmpData().end()),
      (ByteArray{1, 2, 3}));
  EXPECT_EQ(ByteArray(metadata.GetCustomData().begin(),
                      metadata.GetCustomData().end()),
            (ByteArray{'x', 'y'}));
  EXPECT_EQ(metadata.raw_bytes.capacity(), initial_capacity);

  // Self-aliasing slices from `raw_bytes` are handled safely.
  metadata.Set(metadata.GetCustomData(), metadata.GetCmpData());
  EXPECT_EQ(
      ByteArray(metadata.GetCmpData().begin(), metadata.GetCmpData().end()),
      (ByteArray{'x', 'y'}));
  EXPECT_EQ(ByteArray(metadata.GetCustomData().begin(),
                      metadata.GetCustomData().end()),
            (ByteArray{1, 2, 3}));

  // Setting both sections to empty clears `raw_bytes` while keeping capacity.
  metadata.Set({}, {});
  EXPECT_THAT(metadata.raw_bytes, IsEmpty());
  EXPECT_GE(metadata.raw_bytes.capacity(), initial_capacity);
}

TEST(ExecutionMetadata, HandlesMalformedRawBytesSafely) {
  auto noop_callback = [](ByteSpan, ByteSpan) {};
  // Too short for header.
  ExecutionMetadata short_meta{{1, 2, 3}};
  EXPECT_FALSE(short_meta.ForEachCmpEntry(noop_callback));
  EXPECT_THAT(short_meta.GetCmpData(), IsEmpty());
  EXPECT_THAT(short_meta.GetCustomData(), IsEmpty());
  EXPECT_FALSE(short_meta.AppendCmpEntry({1}, {2}));

  // cmp_data_size larger than remaining bytes.
  ExecutionMetadata overflow_meta;
  const uint32_t oversized_cmp_size = 5;
  overflow_meta.raw_bytes.resize(sizeof(oversized_cmp_size) + 2, 0);
  std::memcpy(overflow_meta.raw_bytes.data(), &oversized_cmp_size,
              sizeof(oversized_cmp_size));
  EXPECT_FALSE(overflow_meta.ForEachCmpEntry(noop_callback));
  EXPECT_THAT(overflow_meta.GetCmpData(), IsEmpty());
  EXPECT_THAT(overflow_meta.GetCustomData(), IsEmpty());
}

}  // namespace
}  // namespace fuzztest::internal
