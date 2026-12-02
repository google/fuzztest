// Copyright 2022 The Centipede Authors.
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

#include "./centipede/shared_memory_blob_sequence.h"

#ifndef _WIN32
#include <unistd.h>
#else
#include "./common/windows_includes.h"
#endif

#include <cstdint>
#include <cstdlib>
#include <limits>
#include <sstream>
#include <string>
#include <thread>  // NOLINT: For thread::get_id() only.
#include <vector>

#include "gtest/gtest.h"

namespace fuzztest::internal {

std::string ShmemName() {
  std::ostringstream oss;
#ifdef _WIN32
  oss << "/shm_test-" << GetCurrentProcessId() << "-"
      << std::this_thread::get_id();
#else
  oss << "/shm_test-" << getpid() << "-" << std::this_thread::get_id();
#endif
  return oss.str();
}

// Helper: Blob to std::vector.
static std::vector<uint8_t> Vec(Blob blob) {
  return {blob.data, blob.data + blob.size};
}

// Helper: std::vector to Blob.
static Blob BlobFromVec(const std::vector<uint8_t> &vec, uint64_t tag = 1) {
  return {tag, vec.size(), vec.data()};
}

TEST(BlobSequence, WriteAndReadAnEmptyBlob) {
  std::vector<uint8_t> buffer(1000);
  BlobSequence blobseq1(buffer.data(), buffer.size());
  ASSERT_TRUE(blobseq1.Write(BlobFromVec({}, /*tag=*/1)));
  ASSERT_TRUE(blobseq1.Write({/*tag=*/2, /*size=*/0, /*data=*/nullptr}));
  BlobSequence blobseq2(buffer.data(), blobseq1.offset());
  auto blob1 = blobseq2.Read();
  EXPECT_EQ(Vec(blob1).size(), 0);
  EXPECT_EQ(blob1.tag, 1);
  auto blob2 = blobseq2.Read();
  EXPECT_EQ(Vec(blob2).size(), 0);
  EXPECT_EQ(blob2.tag, 2);
}

TEST(BlobSequence, WriteReturnErrorOnOverflow) {
  std::vector<uint8_t> buffer(1000);
  BlobSequence blobseq(buffer.data(), buffer.size());
  const std::vector<uint8_t> should_not_be_accessed = {1, 2, 3};
  ASSERT_FALSE(
      blobseq.Write(Blob{/*tag=*/1, /*size=*/std::numeric_limits<size_t>::max(),
                         should_not_be_accessed.data()}));
}

TEST(BlobSequence, ReadReturnErrorOnNotEnoughBytes) {
  std::vector<uint8_t> buffer(100);
  {
    BlobSequence blobseq(buffer.data(), buffer.size());
    ASSERT_TRUE(blobseq.Write(
        BlobFromVec(std::vector<uint8_t>(/*count=*/50, /*value=*/123))));
  }
  BlobSequence truncated_blobseq(buffer.data(), 40);
  ASSERT_FALSE(truncated_blobseq.Read().IsValid());
}

TEST(BlobSequence, ReadReturnErrorOnSizeOverflow) {
  // It should work on all supported platforms, but this is hacky becuase there
  // is no API to inject fake metadata. But it seems not worthy to add a method
  // just for this.
  std::vector<uint8_t> buffer(/*count=*/100, /*value=*/0xff);
  BlobSequence blobseq(buffer.data(), buffer.size());
  ASSERT_FALSE(blobseq.Read().IsValid());
}

// A blob sequence where `CommitMemory()` fails above `commit_limit` bytes.
class LimitedCommitBlobSequence : public BlobSequence {
 public:
  LimitedCommitBlobSequence(uint8_t* data, size_t size, size_t commit_limit)
      : BlobSequence(data, size), commit_limit_(commit_limit) {}

 protected:
  bool CommitMemory(size_t size) override { return size <= commit_limit_; }

 private:
  const size_t commit_limit_;
};

TEST(BlobSequence, WriteFailsWithoutChangingStateOnCommitFailure) {
  std::vector<uint8_t> buffer(1000);
  LimitedCommitBlobSequence blobseq(buffer.data(), buffer.size(),
                                    /*commit_limit=*/100);
  const std::vector<uint8_t> kData = {1, 2, 3};
  ASSERT_TRUE(blobseq.Write(BlobFromVec(kData)));
  const size_t offset_after_first_write = blobseq.offset();
  // Fits into the buffer, but needs more memory than can be committed.
  EXPECT_FALSE(blobseq.Write(BlobFromVec(std::vector<uint8_t>(/*count=*/200))));
  EXPECT_EQ(blobseq.offset(), offset_after_first_write);
  blobseq.Reset();
  EXPECT_EQ(Vec(blobseq.Read()), kData);
  EXPECT_FALSE(blobseq.Read().IsValid());
}

class SharedMemoryBlobSequenceTest
    : public testing::TestWithParam</* use_shm */ bool> {};

// Defined outside of `INSTANTIATE_TEST_SUITE_P` because preprocessor directives
// within macro arguments are undefined behavior.
constexpr bool kUsePosixShmemValues[] = {
#ifndef _WIN32
    true,
#endif
#ifndef __APPLE__
    false,
#endif
};

INSTANTIATE_TEST_SUITE_P(SharedMemoryBlobSequenceParametrizedTest,
                         SharedMemoryBlobSequenceTest,
                         testing::ValuesIn(kUsePosixShmemValues));

TEST_P(SharedMemoryBlobSequenceTest, ParentChild) {
  std::vector<uint8_t> kTestData1 = {1, 2, 3};
  std::vector<uint8_t> kTestData2 = {4, 5, 6, 7};
  std::vector<uint8_t> kTestData3 = {8, 9};
  std::vector<uint8_t> kTestData4 = {'a', 'b', 'c', 'd', 'e'};

  auto parent =
      CreateSharedMemoryBlobSequence(ShmemName().c_str(), 1000, GetParam());
  // Parent writes data.
  EXPECT_TRUE(parent->Write(BlobFromVec(kTestData1, 123)));
  EXPECT_TRUE(parent->Write(BlobFromVec(kTestData2, 456)));

  // Child created.
  auto child = OpenSharedMemoryBlobSequence(parent->path(), 1000);
  // Child reads data.
  auto blob1 = child->Read();
  EXPECT_EQ(kTestData1, Vec(blob1));
  EXPECT_EQ(blob1.tag, 123);
  auto blob2 = child->Read();
  EXPECT_EQ(kTestData2, Vec(blob2));
  EXPECT_EQ(blob2.tag, 456);
  EXPECT_FALSE(child->Read().IsValid());

  // Child writes data.
  child->Reset();
  EXPECT_TRUE(child->Write(BlobFromVec(kTestData3)));
  EXPECT_TRUE(child->Write(BlobFromVec(kTestData4)));

  // Parent reads data.
  parent->Reset();
  EXPECT_EQ(kTestData3, Vec(parent->Read()));
  EXPECT_EQ(kTestData4, Vec(parent->Read()));
  EXPECT_FALSE(parent->Read().IsValid());
}

TEST_P(SharedMemoryBlobSequenceTest, CheckForResourceLeaks) {
  const int kNumIters = 1 << 17;  // Some large number of iterations.
  const int kBlobSize = 1 << 30;  // Some large blob size.
  // Create and destroy lots of parent/child blob pairs.
  for (int iter = 0; iter < kNumIters; iter++) {
    auto parent = CreateSharedMemoryBlobSequence(ShmemName().c_str(), kBlobSize,
                                                 GetParam());
    parent->Write(BlobFromVec({1, 2, 3}));
    auto child = OpenSharedMemoryBlobSequence(parent->path(), kBlobSize);
    EXPECT_EQ(child->Read().size, 3);
  }
  // Create a parent blob, then create and destroy lots of child blobs.
  auto parent = CreateSharedMemoryBlobSequence(ShmemName().c_str(), kBlobSize,
                                               GetParam());
  parent->Write(BlobFromVec({1, 2, 3, 4}));
  for (int iter = 0; iter < kNumIters; iter++) {
    auto child = OpenSharedMemoryBlobSequence(parent->path(), kBlobSize);
    EXPECT_EQ(child->Read().size, 4);
  }
}

// Tests that Read-after-Write or Write-after-Read w/o Reset crashes.
TEST_P(SharedMemoryBlobSequenceTest, ReadVsWriteWithoutReset) {
  auto blobseq =
      CreateSharedMemoryBlobSequence(ShmemName().c_str(), 1000, GetParam());
  blobseq->Write(BlobFromVec({1, 2, 3}));
  EXPECT_DEATH(blobseq->Read(), "Had writes after reset");
  blobseq->Reset();
  EXPECT_EQ(blobseq->Read().size, 3);
  EXPECT_DEATH(blobseq->Write(BlobFromVec({1, 2, 3, 4})),
               "Had reads after reset");
  blobseq->Reset();
  blobseq->Write(BlobFromVec({1, 2, 3, 4}));
}

// Check cases when SharedMemoryBlobSequence is nearly full.
TEST_P(SharedMemoryBlobSequenceTest, WriteToFullSequence) {
  // Can't create SharedMemoryBlobSequence with sizes < 8.
  EXPECT_DEATH(
      CreateSharedMemoryBlobSequence(ShmemName().c_str(), 7, GetParam()),
      "Size too small");

  // Allocate a blob sequence with 28 bytes of storage.
  auto blobseq =
      CreateSharedMemoryBlobSequence(ShmemName().c_str(), 28, GetParam());

  // 17 bytes: 8 bytes size, 8 bytes tag, 1 byte payload.
  EXPECT_TRUE(blobseq->Write(BlobFromVec({1})));
  blobseq->Reset();
  EXPECT_EQ(blobseq->Read().size, 1);
  EXPECT_FALSE(blobseq->Read().IsValid());

  // 20 bytes: 4-byte payload.
  blobseq->Reset();
  EXPECT_TRUE(blobseq->Write(BlobFromVec({1, 2, 3, 4})));
  blobseq->Reset();
  EXPECT_EQ(blobseq->Read().size, 4);
  EXPECT_FALSE(blobseq->Read().IsValid());

  // 23 bytes: 7-byte payload.
  blobseq->Reset();
  EXPECT_TRUE(blobseq->Write(BlobFromVec({1, 2, 3, 4, 5, 6, 7})));
  blobseq->Reset();
  EXPECT_EQ(blobseq->Read().size, 7);
  EXPECT_FALSE(blobseq->Read().IsValid());

  // 28 bytes: 12-byte payload.
  blobseq->Reset();
  EXPECT_TRUE(
      blobseq->Write(BlobFromVec({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})));
  blobseq->Reset();
  EXPECT_EQ(blobseq->Read().size, 12);
  EXPECT_FALSE(blobseq->Read().IsValid());

  // 13-byte payload - there is not enough space (for 13+8 bytes).
  blobseq->Reset();
  EXPECT_FALSE(
      blobseq->Write(BlobFromVec({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13})));
  blobseq->Reset();
  EXPECT_EQ(blobseq->Read().size, 12);  // State remained the same.

  // 1-, and 2- byte payloads. The last one fails.
  blobseq->Reset();
  EXPECT_TRUE(blobseq->Write(BlobFromVec({1})));
  EXPECT_FALSE(blobseq->Write(BlobFromVec({1, 2})));
  blobseq->Reset();
  EXPECT_EQ(blobseq->Read().size, 1);
  EXPECT_FALSE(blobseq->Read().IsValid());
}

// Test Write-Reset-Write-Read scenario.
TEST_P(SharedMemoryBlobSequenceTest, WriteAfterReset) {
  // Allocate a blob sequence with 28 bytes of storage.
  auto blobseq =
      CreateSharedMemoryBlobSequence(ShmemName().c_str(), 100, GetParam());
  const std::vector<uint8_t> kFirstWriteData(/*count=*/64, /*value=*/255);
  EXPECT_TRUE(blobseq->Write(BlobFromVec(kFirstWriteData)));
  blobseq->Reset();  // The data in shmem is unchanged.
  const std::vector<uint8_t> kSecondWriteData{42, 43};
  EXPECT_TRUE(blobseq->Write(BlobFromVec(kSecondWriteData)));
  blobseq->Reset();  // The data in shmem is unchanged.
  auto blob1 = blobseq->Read();
  EXPECT_TRUE(blob1.IsValid());
  EXPECT_EQ(Vec(blob1), kSecondWriteData);
  auto blob2 = blobseq->Read();  // must be invalid.
  EXPECT_FALSE(blob2.IsValid());
}

// Test that reading a freshly created blob sequence returns an invalid blob.
TEST_P(SharedMemoryBlobSequenceTest, ReadBeforeWrite) {
  auto parent =
      CreateSharedMemoryBlobSequence(ShmemName().c_str(), 1000, GetParam());
  EXPECT_FALSE(parent->Read().IsValid());
  auto child = OpenSharedMemoryBlobSequence(parent->path(), 1000);
  EXPECT_FALSE(child->Read().IsValid());
}

// Test writing and reading blobs that span multiple pages and fill the whole
// blob sequence, with the size not being a multiple of the page size.
TEST_P(SharedMemoryBlobSequenceTest, MultiPageWrites) {
  constexpr size_t kSize = (1 << 16) + 100;
  constexpr size_t kBlobHeaderSize = sizeof(Blob::tag) + sizeof(Blob::size);
  constexpr size_t kBlobSize = 3000;
  auto parent =
      CreateSharedMemoryBlobSequence(ShmemName().c_str(), kSize, GetParam());
#ifdef _WIN32
  const size_t initial_bytes_used = parent->NumBytesUsed();
#endif

  // Write fixed-size blobs, and then a blob taking exactly the remaining space.
  std::vector<std::vector<uint8_t>> blobs;
  while (kSize - parent->offset() >= 2 * (kBlobHeaderSize + kBlobSize)) {
    blobs.emplace_back(kBlobSize, static_cast<uint8_t>(blobs.size() + 1));
    ASSERT_TRUE(parent->Write(BlobFromVec(blobs.back(), blobs.size())));
  }
  blobs.emplace_back(kSize - parent->offset() - kBlobHeaderSize,
                     static_cast<uint8_t>(blobs.size() + 1));
  ASSERT_TRUE(parent->Write(BlobFromVec(blobs.back(), blobs.size())));
  EXPECT_EQ(parent->offset(), kSize);
  EXPECT_GT(blobs.size(), 2);
#ifdef _WIN32
  const size_t bytes_used = parent->NumBytesUsed();
  EXPECT_GT(bytes_used, initial_bytes_used);
#endif

  auto child = OpenSharedMemoryBlobSequence(parent->path(), kSize);
  for (size_t i = 0; i < blobs.size(); ++i) {
    const auto blob = child->Read();
    EXPECT_EQ(blob.tag, i + 1);
    EXPECT_EQ(Vec(blob), blobs[i]);
  }
  EXPECT_FALSE(child->Read().IsValid());

#ifdef _WIN32
  // The committed memory cannot be released on Windows.
  parent->ReleaseSharedMemory();
  EXPECT_EQ(parent->NumBytesUsed(), bytes_used);
#endif
}

// Test that no stale data can be read after ReleaseSharedMemory.
TEST_P(SharedMemoryBlobSequenceTest, NoStaleReadsAfterReleaseSharedMemory) {
  auto blobseq =
      CreateSharedMemoryBlobSequence(ShmemName().c_str(), 1000, GetParam());
  EXPECT_TRUE(blobseq->Write(BlobFromVec({1, 2, 3, 4})));
  blobseq->ReleaseSharedMemory();
  blobseq->Reset();
  EXPECT_FALSE(blobseq->Read().IsValid());
}

// MacOS and Windows do not support releasing the shm memory.
#if !defined(__APPLE__) && !defined(_WIN32)
// Test ReleaseSharedMemory and NumBytesUsed.
TEST_P(SharedMemoryBlobSequenceTest, ReleaseSharedMemory) {
  // Allocate a blob sequence with 1M bytes of storage.
  auto blobseq =
      CreateSharedMemoryBlobSequence(ShmemName().c_str(), 1 << 20, GetParam());
  EXPECT_EQ(blobseq->NumBytesUsed(), 0);
  EXPECT_TRUE(blobseq->Write(BlobFromVec({1, 2, 3, 4})));
  EXPECT_GT(blobseq->NumBytesUsed(), 5);
  blobseq->ReleaseSharedMemory();
  EXPECT_EQ(blobseq->NumBytesUsed(), 0);
  EXPECT_TRUE(blobseq->Write(BlobFromVec({1, 2, 3, 4})));
  EXPECT_GT(blobseq->NumBytesUsed(), 5);
}
#endif

}  // namespace fuzztest::internal
