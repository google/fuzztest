// Copyright 2025 Google LLC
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

#include "./framework_shared/crash_reporting.h"

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <thread>  // NOLINT
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/base/attributes.h"
#include "absl/base/config.h"  // IWYU pragma: keep
#include "absl/base/optimization.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "./framework_shared/internal/crash_reporting_internal.h"

#if defined(ABSL_HAVE_THREAD_SANITIZER)
#include <cstdio>
#include <cstdlib>

#include "absl/strings/str_format.h"
#endif

extern "C" void __sanitizer_report_error_summary(const char* error_summary);

namespace fuzztest::internal {

void InvokeSanitizerReportErrorSummary(const char* error_summary) {
  __sanitizer_report_error_summary(error_summary);
}

std::vector<std::string> CollectTopAppFunctions(int max_frames) {
  if (max_frames <= 0) {
    char symbol_storage[1024];
    const absl::Span<const absl::string_view> frames =
        GetTopAppFunctions({}, symbol_storage);
    return std::vector<std::string>(frames.begin(), frames.end());
  }
  std::vector<absl::string_view> frame_storage(max_frames);
  char symbol_storage[10 * 1024];
  const absl::Span<const absl::string_view> frames =
      GetTopAppFunctions(absl::MakeSpan(frame_storage), symbol_storage);
  return std::vector<std::string>(frames.begin(), frames.end());
}

// `FuzzTestComputeStackCrashSignature()` without a `ucontext`. Its frame is
// filtered out as an internal frame.
size_t ComputeStackCrashSignature(const char* crash_type_data,
                                  size_t crash_type_size, char* out,
                                  size_t out_size) {
  return FuzzTestComputeStackCrashSignature(crash_type_data, crash_type_size,
                                            /*ucontext=*/nullptr, out,
                                            out_size);
}

}  // namespace fuzztest::internal

namespace test_app {

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> Helper4(int max_frames) {
  auto frames = fuzztest::internal::CollectTopAppFunctions(max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> Helper3(int max_frames) {
  auto frames = Helper4(max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> Helper2(int max_frames) {
  auto frames = Helper3(max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> Helper1(int max_frames) {
  auto frames = Helper2(max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

struct Functor {
  ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> operator()(
      int max_frames) const {
    auto frames = fuzztest::internal::CollectTopAppFunctions(max_frames);
    ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
    return frames;
  }
};

struct Buffer {
  ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> operator[](
      int max_frames) const {
    Functor functor;
    auto frames = functor(max_frames);
    ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
    return frames;
  }
};

// Calls `compute_signature` (one of the `FuzzTestCompute*CrashSignature()`
// functions) with `crash_type` and an output buffer of size `out_size`.
ABSL_ATTRIBUTE_NOINLINE std::string LeafComputeCrashSignature(
    size_t (*compute_signature)(const char*, size_t, char*, size_t),
    absl::string_view crash_type, size_t out_size) {
  std::string out(out_size, '\0');
  out.resize(compute_signature(crash_type.data(), crash_type.size(), out.data(),
                               out.size()));
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return out;
}

ABSL_ATTRIBUTE_NOINLINE std::string CallerComputeCrashSignature(
    size_t (*compute_signature)(const char*, size_t, char*, size_t),
    absl::string_view crash_type, size_t out_size = 1024) {
  auto out = LeafComputeCrashSignature(compute_signature, crash_type, out_size);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return out;
}

ABSL_ATTRIBUTE_NOINLINE bool LeafRecordStackCrash(
    absl::string_view crash_type) {
  const bool recorded =
      FuzzTestRecordStackCrash(crash_type.data(), crash_type.size());
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return recorded;
}

ABSL_ATTRIBUTE_NOINLINE bool CallerRecordStackCrash(
    absl::string_view crash_type) {
  const bool recorded = LeafRecordStackCrash(crash_type);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return recorded;
}

ABSL_ATTRIBUTE_NOINLINE void LeafSanitizerCrash(absl::string_view crash_type) {
  const std::string error_summary =
      "SUMMARY: AddressSanitizer: " + std::string(crash_type);
  fuzztest::internal::InvokeSanitizerReportErrorSummary(error_summary.c_str());
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
}

ABSL_ATTRIBUTE_NOINLINE void CallerSanitizerCrash(
    absl::string_view crash_type) {
  LeafSanitizerCrash(crash_type);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
}

}  // namespace test_app

// A user function with an `LLVMFuzzer` prefix, like the
// `LLVMFuzzerTestOneInput` harness of LLVM fuzzer targets, which must not be
// filtered out.
ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> LLVMFuzzerUserHarness(
    int max_frames) {
  auto frames = fuzztest::internal::CollectTopAppFunctions(max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

namespace {

#if defined(__GNUC__) || defined(__clang__)
__attribute__((__abi_tag__("cxx11")))
#endif
ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> AnonAppHelper(int max_frames) {
  test_app::Buffer buffer;
  auto frames = buffer[max_frames];
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

}  // namespace

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> FuzzTestUserFunction(
    int max_frames) {
  auto frames = AnonAppHelper(max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

// Functions and namespaces matching internal frame prefixes in
// `IsInternalFrame` to verify they are skipped during stack unwinding.
ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> __fake_double_underscore_frame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = next(max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> sanitizer_fake_frame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = __fake_double_underscore_frame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> asan_fake_frame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = sanitizer_fake_frame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> msan_fake_frame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = asan_fake_frame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> tsan_fake_frame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = msan_fake_frame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> ubsan_fake_frame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = tsan_fake_frame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> lsan_fake_frame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = ubsan_fake_frame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> hwasan_fake_frame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = lsan_fake_frame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> SignalAction(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = hwasan_fake_frame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> SignalHandler(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = SignalAction(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> FuzzTestWorkerFakeFrame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = SignalHandler(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> CentipedeFakeFrame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = FuzzTestWorkerFakeFrame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

namespace centipede {
ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> FakeCentipedeNamespaceFrame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = CentipedeFakeFrame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}
}  // namespace centipede

namespace tcmalloc {
ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> FakeTcmallocFrame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = centipede::FakeCentipedeNamespaceFrame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}
}  // namespace tcmalloc

namespace absl {
ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> FakeAbslFrame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = tcmalloc::FakeTcmallocFrame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}
}  // namespace absl

namespace testing {
namespace internal {
ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> FakeGTestInternalFrame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = absl::FakeAbslFrame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}
}  // namespace internal

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> FakeGTestFrame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = internal::FakeGTestInternalFrame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}
}  // namespace testing

namespace fuzztest {
ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> FakeFuzzTestFrame(
    const std::function<std::vector<std::string>(int)>& next, int max_frames) {
  auto frames = testing::FakeGTestFrame(next, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

#if defined(ABSL_HAVE_THREAD_SANITIZER)
ABSL_ATTRIBUTE_NOINLINE void InternalRaceWrite(volatile int* shared) {
  *shared = *shared + 1;
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
}

ABSL_ATTRIBUTE_NOINLINE void InternalOnlyRaceThread(volatile int* shared) {
  while (*shared < 100) {
    if (*shared % 2 == 1) {
      InternalRaceWrite(shared);
    }
  }
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
}
#endif  // defined(ABSL_HAVE_THREAD_SANITIZER)
}  // namespace fuzztest

namespace test_app {

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> InnerAppFunc(int max_frames) {
  auto frames = fuzztest::FakeFuzzTestFrame(
      &fuzztest::internal::CollectTopAppFunctions, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

ABSL_ATTRIBUTE_NOINLINE std::vector<std::string> OuterAppFunc(int max_frames) {
  auto frames = fuzztest::FakeFuzzTestFrame(&InnerAppFunc, max_frames);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return frames;
}

#if defined(ABSL_HAVE_THREAD_SANITIZER)
ABSL_ATTRIBUTE_NOINLINE void RaceThreadA(volatile int* shared) {
  while (*shared < 100) {
    if (*shared % 2 == 0) {
      fuzztest::InternalRaceWrite(shared);
    }
  }
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
}

ABSL_ATTRIBUTE_NOINLINE void RaceThreadB(volatile int* shared) {
  while (*shared < 100) {
    if (*shared % 2 == 1) {
      fuzztest::InternalRaceWrite(shared);
    }
  }
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
}
#endif  // defined(ABSL_HAVE_THREAD_SANITIZER)

}  // namespace test_app

namespace fuzztest::internal {
namespace {

using ::testing::ElementsAre;
using ::testing::HasSubstr;
using ::testing::IsEmpty;
using ::testing::StartsWith;

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeWhenItIsTheOnlyToken) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: SomeSanitizer: some-crash-type");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "some-crash-type");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeWhenFilePathIsPresent) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: AddressSanitizer: heap-use-after-free some/file.cc:1234:5");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "heap-use-after-free");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest, ParsesMemoryLeak) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: AddressSanitizer: 10 byte(s) leaked in 10 allocation(s)");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "memory-leak");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest, ExtractsCrashTypeForUBSan) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: UndefinedBehaviorSanitizer: null-pointer-use "
          "some/file.h:32:7");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "null-pointer-use");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest, ExtractsCrashTypeForMSan) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: MemorySanitizer: use-of-uninitialized-value "
          "some/file.cc:570:11 in SomeFunction");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "use-of-uninitialized-value");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanDataRaceOnVptr) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: data race on vptr (ctor/dtor vs virtual "
          "call) some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "data-race");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest, ExtractsCrashTypeForTSanDataRace) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: data race "
          "some/file.cc:33:37 in operator()");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "data-race");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanDestroyLocked) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: destroy of a locked mutex "
          "some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "destroy-locked-mutex");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanDoubleLock) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: double lock of a mutex some/file.cc:12:34 "
          "in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "double-lock-of-mutex");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest, ExtractsCrashTypeForTSanDeadlock) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: lock-order-inversion (potential "
          "deadlock) some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "lock-order-inversion");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanMutexHeldWrongContext) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: mutex held in the wrong context "
          "some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "mutex-held-in-wrong-context");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanExternalRace) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: race on external object "
          "some/file.cc:12:34 "
          "in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "data-race");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanBadReadLock) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: read lock of a write locked mutex "
          "some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "read-lock-of-write-locked-mutex");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanBadReadUnlock) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: read unlock of a write locked mutex "
          "some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "read-unlock-of-write-locked-mutex");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanErrnoInSignal) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: signal handler spoils errno "
          "some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "signal-handler-spoils-errno");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanSignalUnsafe) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: signal-unsafe call inside of a signal "
          "some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "signal-unsafe-call-inside-of-a-signal");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanSwiftAccessRace) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: Swift access race some/file.cc:12:34 in "
          "Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "data-race");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanThreadLeak) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: thread leak some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "thread-leak");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanBadUnlock) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: unlock of an unlocked mutex (or by a "
          "wrong thread) some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "unlock-unlocked-mutex");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanInvalidMutex) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: use of an invalid mutex (e.g. "
          "uninitialized or destroyed) some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "use-invalid-mutex");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanHeapUseAfterFree) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: heap-use-after-free some/file.cc:12:34 "
          "in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "heap-use-after-free");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest,
     ExtractsCrashTypeForTSanFallbackSingleToken) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: ThreadSanitizer: unknown-crash-type some/file.cc:12:34 "
          "in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "unknown-crash-type");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest, IgnoresTsanCrashTypeForNonTSan) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary(
          "SUMMARY: AddressSanitizer: data race some/file.cc:12:34 in Foo");
  ASSERT_TRUE(crash_type.ok());
  EXPECT_EQ(*crash_type, "data");
}

TEST(ParseCrashTypeFromSanitizerSummaryTest, FailsOnMissingSummaryPrefix) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary("Missing SUMMARY prefix");
  ASSERT_FALSE(crash_type.ok());
  EXPECT_THAT(crash_type.status().message(),
              HasSubstr("Missing SUMMARY prefix"));
}

TEST(ParseCrashTypeFromSanitizerSummaryTest, FailsOnMissingSanitizerName) {
  const absl::StatusOr<absl::string_view> crash_type =
      ParseCrashTypeFromSanitizerSummary("SUMMARY: No sanitizer name");
  ASSERT_FALSE(crash_type.ok());
  EXPECT_THAT(crash_type.status().message(), HasSubstr("No sanitizer name"));
}

TEST(FuzzTestSanitizerErrorSummaryCallbackTest,
     InvokesCallbackWithParsedOrFallbackCrashType) {
  static absl::string_view recorded_crash_type;
  recorded_crash_type = "unset";

  FuzzTestSetSanitizerErrorSummaryCallback(nullptr);
  InvokeSanitizerReportErrorSummary(
      "SUMMARY: AddressSanitizer: heap-use-after-free some/file.cc:12:3");
  EXPECT_EQ(recorded_crash_type, "unset");

  FuzzTestResetCrashState();
  FuzzTestSetSanitizerErrorSummaryCallback([](const char* crash_type_data,
                                              size_t crash_type_size) {
    recorded_crash_type = absl::string_view(crash_type_data, crash_type_size);
  });

  InvokeSanitizerReportErrorSummary(
      "SUMMARY: AddressSanitizer: heap-use-after-free some/file.cc:12:3");
  EXPECT_EQ(recorded_crash_type, "heap-use-after-free");

  InvokeSanitizerReportErrorSummary(nullptr);
  EXPECT_EQ(recorded_crash_type, "Sanitizer crash");

  InvokeSanitizerReportErrorSummary("Invalid summary");
  EXPECT_EQ(recorded_crash_type, "Sanitizer crash");

  // A registered custom callback overrides default shared crash metadata
  // recording.
  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  EXPECT_EQ(meta.crash_type, nullptr);
  EXPECT_EQ(meta.crash_signature, nullptr);

  FuzzTestSetSanitizerErrorSummaryCallback(nullptr);
  FuzzTestResetCrashState();
}

absl::string_view FormatCrashDescription(absl::string_view prefix,
                                         absl::string_view crash_type,
                                         absl::string_view signature,
                                         absl::Span<char> out) {
  const size_t size = FuzzTestFormatCrashDescription(
      prefix.data(), prefix.size(), crash_type.data(), crash_type.size(),
      signature.data(), signature.size(), out.data(), out.size());
  return absl::string_view(out.data(), size);
}

TEST(FuzzTestFormatCrashDescriptionTest, AppendsSignatureLine) {
  char buffer[128];
  EXPECT_EQ(FormatCrashDescription("", "heap-use-after-free",
                                   "heap-use-after-free:Foo/Bar", buffer),
            "heap-use-after-free\nCRASH_SIGNATURE=heap-use-after-free:Foo/Bar");
}

TEST(FuzzTestFormatCrashDescriptionTest, PrependsPrefix) {
  char buffer[128];
  EXPECT_EQ(FormatCrashDescription("SETUP FAILURE: ", "SIGSEGV", "SIGSEGV:Foo",
                                   buffer),
            "SETUP FAILURE: SIGSEGV\nCRASH_SIGNATURE=SIGSEGV:Foo");
}

TEST(FuzzTestFormatCrashDescriptionTest, OmitsSignatureLineIfEmpty) {
  char buffer[128];
  EXPECT_EQ(
      FormatCrashDescription("SETUP FAILURE: ", "Generic crash", "", buffer),
      "SETUP FAILURE: Generic crash");
}

TEST(FuzzTestFormatCrashDescriptionTest, TruncatesToOutputSize) {
  char buffer[20];
  EXPECT_EQ(FormatCrashDescription("", "SIGSEGV", "SIGSEGV:Foo", buffer),
            "SIGSEGV\nCRASH_SIGNAT");
  EXPECT_EQ(FormatCrashDescription("", "SIGSEGV", "SIGSEGV:Foo",
                                   absl::Span<char>(buffer, 0)),
            "");
}

TEST(GetTopAppFunctionsTest, CapturesTopApplicationFunctionsFromCallStack) {
  EXPECT_THAT(test_app::Helper1(3),
              ElementsAre("test_app::Helper4", "test_app::Helper3",
                          "test_app::Helper2"));
  EXPECT_THAT(test_app::Helper1(2),
              ElementsAre("test_app::Helper4", "test_app::Helper3"));
  // Requesting more frames than exist in `test_app` walks the rest of the
  // stack (`fuzztest::internal`, `testing::internal`, `testing::Test::Run`,
  // `main`, `__libc_start_main`, `_start`) and filters all of them out.
  EXPECT_THAT(test_app::Helper1(10),
              ElementsAre("test_app::Helper4", "test_app::Helper3",
                          "test_app::Helper2", "test_app::Helper1"));
  EXPECT_THAT(test_app::Helper1(0), IsEmpty());
  EXPECT_THAT(test_app::Helper1(-1), IsEmpty());
}

TEST(GetTopAppFunctionsTest,
     FiltersOutSanitizerFuzzTestGTestAbseilAndStlFrames) {
  EXPECT_THAT(test_app::OuterAppFunc(10),
              ElementsAre("test_app::InnerAppFunc", "test_app::OuterAppFunc"));
}

TEST(GetTopAppFunctionsTest, PreservesLLVMFuzzerPrefixedUserFunctions) {
  EXPECT_THAT(LLVMFuzzerUserHarness(1), ElementsAre("LLVMFuzzerUserHarness"));
}

TEST(GetTopAppFunctionsTest,
     PreservesUserOperatorsAnonNamespacesAndFuzzTestPrefixedUserNames) {
  EXPECT_THAT(FuzzTestUserFunction(10),
              ElementsAre("test_app::Functor::operator()",
                          "test_app::Buffer::operator[]",
                          "(anonymous namespace)::AnonAppHelper",
                          "FuzzTestUserFunction"));
}

TEST(FormatStackCrashSignatureTest, FormatsCrashTypeAndFrames) {
  char out_buffer[256];
  EXPECT_EQ(FormatStackCrashSignature("heap-buffer-overflow", {}, out_buffer),
            "heap-buffer-overflow");
  EXPECT_EQ(FormatStackCrashSignature("heap-buffer-overflow",
                                      {"MyApp::ParseHeader"}, out_buffer),
            "heap-buffer-overflow:MyApp::ParseHeader");
  EXPECT_EQ(FormatStackCrashSignature(
                "heap-buffer-overflow",
                {"Buffer::operator[]", "MyApp::ParseHeader", "ProcessPacket"},
                out_buffer),
            "heap-buffer-overflow:Buffer::operator[]/MyApp::ParseHeader/"
            "ProcessPacket");
}

TEST(FuzzTestComputeStackCrashSignatureTest, FormatsTopAppFunctions) {
  // The `FuzzTestCompute*CrashSignature()` frames themselves are filtered out.
  EXPECT_EQ(test_app::CallerComputeCrashSignature(&ComputeStackCrashSignature,
                                                  "heap-use-after-free"),
            "heap-use-after-free:test_app::LeafComputeCrashSignature/"
            "test_app::CallerComputeCrashSignature");
  EXPECT_EQ(test_app::CallerComputeCrashSignature(
                &FuzzTestComputeSanitizerCrashSignature, "heap-use-after-free"),
            "heap-use-after-free:test_app::LeafComputeCrashSignature/"
            "test_app::CallerComputeCrashSignature");
}

TEST(FuzzTestComputeStackCrashSignatureTest,
     WritesCrashTypeIfThereAreNoAppFrames) {
  char out[1024];
  const absl::string_view crash_type = "heap-use-after-free";
  const size_t size = FuzzTestComputeStackCrashSignature(
      crash_type.data(), crash_type.size(), /*ucontext=*/nullptr, out,
      sizeof(out));
  EXPECT_EQ(absl::string_view(out, size), crash_type);
}

TEST(FuzzTestComputeStackCrashSignatureTest, TruncatesToOutputSize) {
  EXPECT_EQ(test_app::CallerComputeCrashSignature(&ComputeStackCrashSignature,
                                                  "heap-use-after-free", 30),
            "heap-use-after-free:test_app::");
  EXPECT_EQ(test_app::CallerComputeCrashSignature(&ComputeStackCrashSignature,
                                                  "heap-use-after-free", 0),
            "");
}

TEST(FormatTwoThreadCrashSignatureTest,
     FormatsCommutativeSignatureFromTwoThreadFrames) {
  char out_buffer[256];
  EXPECT_EQ(FormatTwoThreadCrashSignature("data-race", "", "", out_buffer),
            "data-race");
  EXPECT_EQ(FormatTwoThreadCrashSignature("data-race", "ThreadA", "ThreadB",
                                          out_buffer),
            "data-race:ThreadA <-> ThreadB");
  EXPECT_EQ(FormatTwoThreadCrashSignature("data-race", "ThreadB", "ThreadA",
                                          out_buffer),
            "data-race:ThreadA <-> ThreadB");
  EXPECT_EQ(FormatTwoThreadCrashSignature("data-race", "Worker", "Worker",
                                          out_buffer),
            "data-race:Worker <-> Worker");
  EXPECT_EQ(
      FormatTwoThreadCrashSignature("data-race", "Worker", "", out_buffer),
      "data-race:<unknown> <-> Worker");
  EXPECT_EQ(
      FormatTwoThreadCrashSignature("data-race", "", "Worker", out_buffer),
      "data-race:<unknown> <-> Worker");
}

#if defined(ABSL_HAVE_THREAD_SANITIZER)
TEST(FuzzTestComputeSanitizerCrashSignatureDeathTest,
     FormatsBothRacingThreadFunctionsOnDataRace) {
  EXPECT_DEATH(
      {
        FuzzTestSetSanitizerErrorSummaryCallback(
            [](const char* crash_type_data, size_t crash_type_size) {
              char sig_buf[256];
              const size_t sig_size = FuzzTestComputeSanitizerCrashSignature(
                  crash_type_data, crash_type_size, sig_buf, sizeof(sig_buf));
              absl::FPrintF(stderr, "SANITIZER_CRASH_SIGNATURE=%s\n",
                            absl::string_view(sig_buf, sig_size));
              std::fflush(stderr);
              std::_Exit(1);
            });
        volatile int shared = 0;
        std::thread t1(test_app::RaceThreadA, &shared);
        std::thread t2(test_app::RaceThreadB, &shared);
        t1.join();
        t2.join();
        std::_Exit(0);
      },
      HasSubstr("SANITIZER_CRASH_SIGNATURE=data-race:test_app::RaceThreadA <-> "
                "test_app::RaceThreadB"));
}

TEST(FuzzTestComputeSanitizerCrashSignatureDeathTest,
     SubstitutesUnknownWhenRacingThreadHasOnlyInternalFrames) {
  EXPECT_DEATH(
      {
        FuzzTestSetSanitizerErrorSummaryCallback(
            [](const char* crash_type_data, size_t crash_type_size) {
              char sig_buf[256];
              const size_t sig_size = FuzzTestComputeSanitizerCrashSignature(
                  crash_type_data, crash_type_size, sig_buf, sizeof(sig_buf));
              absl::FPrintF(stderr, "SANITIZER_CRASH_SIGNATURE=%s\n",
                            absl::string_view(sig_buf, sig_size));
              std::fflush(stderr);
              std::_Exit(1);
            });
        volatile int shared = 0;
        std::thread t1(test_app::RaceThreadA, &shared);
        std::thread t2(fuzztest::InternalOnlyRaceThread, &shared);
        t1.join();
        t2.join();
        std::_Exit(0);
      },
      HasSubstr("SANITIZER_CRASH_SIGNATURE=data-race:<unknown> <-> "
                "test_app::RaceThreadA"));
}
#endif  // defined(ABSL_HAVE_THREAD_SANITIZER)

std::optional<absl::string_view> GetPendingAssertionFailureKey() {
  size_t size = 0;
  const char* data = FuzzTestGetPendingAssertionFailureKey(&size);
  if (data == nullptr) {
    EXPECT_EQ(size, 0);
    return std::nullopt;
  }
  EXPECT_GT(size, 0);
  return absl::string_view(data, size);
}

TEST(AssertionFailureKeyInterfaceTest,
     PendingAssertionFailureKeySetGetAndClear) {
  FuzzTestClearPendingAssertionFailureKey();
  EXPECT_EQ(GetPendingAssertionFailureKey(), std::nullopt);
  EXPECT_EQ(FuzzTestGetPendingAssertionFailureKey(nullptr), nullptr);

  // Null or empty inputs to Set are no-ops.
  FuzzTestSetPendingAssertionFailureKey(nullptr, 5);
  FuzzTestSetPendingAssertionFailureKey("", 0);
  EXPECT_EQ(GetPendingAssertionFailureKey(), std::nullopt);

  const absl::string_view key = "key_1";
  FuzzTestSetPendingAssertionFailureKey(key.data(), key.size());
  EXPECT_EQ(GetPendingAssertionFailureKey(), "key_1");
  EXPECT_EQ(FuzzTestGetPendingAssertionFailureKey(nullptr), nullptr);
  // Getting does not clear the pending slot, and null/empty Set does not
  // overwrite it.
  FuzzTestSetPendingAssertionFailureKey(nullptr, 5);
  FuzzTestSetPendingAssertionFailureKey("", 0);
  EXPECT_EQ(GetPendingAssertionFailureKey(), "key_1");

  // Setting another non-empty key in the same epoch logs a warning to stderr,
  // preserves `errno`, and replaces the previously pending key.
  testing::internal::CaptureStderr();
  errno = ENOENT;
  const absl::string_view key2 = "key_2";
  FuzzTestSetPendingAssertionFailureKey(key2.data(), key2.size());
  const int errno_after = errno;
  const std::string overwrite_stderr = testing::internal::GetCapturedStderr();
  EXPECT_EQ(errno_after, ENOENT);
  EXPECT_THAT(overwrite_stderr,
              HasSubstr("Overwriting unconsumed pending assertion failure key "
                        "'key_1' with 'key_2'"));
  EXPECT_EQ(GetPendingAssertionFailureKey(), "key_2");

  FuzzTestClearPendingAssertionFailureKey();
  EXPECT_EQ(GetPendingAssertionFailureKey(), std::nullopt);
}

TEST(AssertionFailureKeyInterfaceTest,
     SanitizesControlCharsAndPreservesUtf8Boundaries) {
  const std::string raw("line1\nline2\r\t\0\x7fok", 17);
  FuzzTestSetPendingAssertionFailureKey(raw.data(), raw.size());
  EXPECT_EQ(GetPendingAssertionFailureKey(), "line1_line2____ok");
  FuzzTestClearPendingAssertionFailureKey();

  // Long ASCII key is truncated to 256 bytes.
  const std::string long_ascii(300, 'x');
  FuzzTestSetPendingAssertionFailureKey(long_ascii.data(), long_ascii.size());
  EXPECT_EQ(GetPendingAssertionFailureKey(), std::string(256, 'x'));
  FuzzTestClearPendingAssertionFailureKey();

  // Multi-byte UTF-8 character straddling byte 256 (e.g., 4-byte emoji U+1F600
  // `\xF0\x9F\x98\x80` starting at byte 254) must not be split mid-codepoint.
  const std::string prefix(254, 'a');
  const std::string utf8_straddling = prefix + "\xF0\x9F\x98\x80" + "tail";
  FuzzTestSetPendingAssertionFailureKey(utf8_straddling.data(),
                                        utf8_straddling.size());
  EXPECT_EQ(GetPendingAssertionFailureKey(), prefix);
  FuzzTestClearPendingAssertionFailureKey();

  // When a 4-byte UTF-8 character ends right at byte 256, it is kept intact.
  const std::string prefix_exact(252, 'b');
  const std::string utf8_exact = prefix_exact + "\xF0\x9F\x98\x80" + "tail";
  FuzzTestSetPendingAssertionFailureKey(utf8_exact.data(), utf8_exact.size());
  EXPECT_EQ(GetPendingAssertionFailureKey(), prefix_exact + "\xF0\x9F\x98\x80");
  FuzzTestClearPendingAssertionFailureKey();
}

TEST(AssertionFailureKeyInterfaceTest,
     PendingAssertionFailureKeyIsThreadLocal) {
  FuzzTestSetPendingAssertionFailureKey("main_thread_key", 15);
  std::optional<std::string> worker_initial;
  std::optional<std::string> worker_after_set;
  std::thread worker([&] {
    if (auto k = GetPendingAssertionFailureKey()) {
      worker_initial = std::string(*k);
    }
    FuzzTestSetPendingAssertionFailureKey("worker_key", 10);
    if (auto k = GetPendingAssertionFailureKey()) {
      worker_after_set = std::string(*k);
    }
    FuzzTestClearPendingAssertionFailureKey();
  });
  worker.join();

  EXPECT_EQ(worker_initial, std::nullopt);
  EXPECT_EQ(worker_after_set, "worker_key");
  EXPECT_EQ(GetPendingAssertionFailureKey(), "main_thread_key");
  FuzzTestClearPendingAssertionFailureKey();
}

TEST(AssertionFailureKeyInterfaceTest,
     ClearAllInvalidatesPendingKeysAcrossPersistentThreads) {
  std::atomic<int> phase{0};
  auto advance_to = [&](int next_phase) {
    phase.store(next_phase, std::memory_order_release);
  };
  auto wait_for = [&](int target_phase) {
    while (phase.load(std::memory_order_acquire) < target_phase) {
      std::this_thread::yield();
    }
  };

  std::optional<std::string> worker_before_clear_all;
  std::optional<std::string> worker_after_clear_all;
  std::optional<std::string> worker_second_epoch;
  std::string worker_stderr_on_reuse;

  std::thread persistent_worker([&] {
    FuzzTestSetPendingAssertionFailureKey("worker_stale_key", 16);
    if (auto k = GetPendingAssertionFailureKey()) {
      worker_before_clear_all = std::string(*k);
    }
    advance_to(1);

    wait_for(2);
    if (auto k = GetPendingAssertionFailureKey()) {
      worker_after_clear_all = std::string(*k);
    }
    // Setting a new key in the new epoch should not emit an overwrite warning
    // for the invalidated key from the previous epoch.
    testing::internal::CaptureStderr();
    FuzzTestSetPendingAssertionFailureKey("worker_fresh_key", 16);
    worker_stderr_on_reuse = testing::internal::GetCapturedStderr();
    if (auto k = GetPendingAssertionFailureKey()) {
      worker_second_epoch = std::string(*k);
    }
    FuzzTestClearPendingAssertionFailureKey();
  });

  wait_for(1);
  FuzzTestSetPendingAssertionFailureKey("main_stale_key", 14);
  EXPECT_EQ(GetPendingAssertionFailureKey(), "main_stale_key");

  FuzzTestClearAllPendingAssertionFailureKeys();
  EXPECT_EQ(GetPendingAssertionFailureKey(), std::nullopt);
  advance_to(2);

  persistent_worker.join();

  EXPECT_EQ(worker_before_clear_all, "worker_stale_key");
  EXPECT_EQ(worker_after_clear_all, std::nullopt);
  EXPECT_EQ(worker_stderr_on_reuse, "");
  EXPECT_EQ(worker_second_epoch, "worker_fresh_key");
}

class CrashStateTest : public ::testing::Test {
 protected:
  void SetUp() override {
    FuzzTestSetSanitizerErrorSummaryCallback(nullptr);
    FuzzTestResetCrashState();
  }

  void TearDown() override {
    FuzzTestSetSanitizerErrorSummaryCallback(nullptr);
    FuzzTestResetCrashState();
  }
};

TEST_F(CrashStateTest, IgnoresNullAndEmptyInputs) {
  FuzzTestGetCrashMetadata(nullptr);
  EXPECT_FALSE(FuzzTestRecordCrash(nullptr, 5, nullptr, 0));
  EXPECT_FALSE(FuzzTestRecordCrash("", 0, "sig", 3));
  EXPECT_FALSE(FuzzTestRecordStackCrash(nullptr, 5));
  EXPECT_FALSE(FuzzTestRecordStackCrash("", 0));
  EXPECT_FALSE(FuzzTestRecordAssertionFailure(nullptr, 5, "key", 3));
  EXPECT_FALSE(FuzzTestRecordAssertionFailure("", 0, "key", 3));

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  EXPECT_EQ(meta.crash_type, nullptr);
  EXPECT_EQ(meta.crash_type_size, 0);
  EXPECT_EQ(meta.crash_signature, nullptr);
  EXPECT_EQ(meta.crash_signature_size, 0);
  EXPECT_EQ(meta.assertion_failure_key, nullptr);
  EXPECT_EQ(meta.assertion_failure_key_size, 0);
}

TEST_F(CrashStateTest, FirstWriterWinsUntilReset) {
  ASSERT_TRUE(FuzzTestRecordCrash("unexpected-exit", 15, nullptr, 0));
  EXPECT_FALSE(FuzzTestRecordCrash("SIGABRT", 7, "SIGABRT:Foo", 11));
  EXPECT_FALSE(test_app::CallerRecordStackCrash("CHECK"));
  EXPECT_FALSE(FuzzTestRecordAssertionFailure("CHECK", 5, "key", 3));

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  EXPECT_EQ(absl::string_view(meta.crash_type, meta.crash_type_size),
            "unexpected-exit");
  EXPECT_EQ(meta.crash_signature, nullptr);
  EXPECT_EQ(meta.assertion_failure_key, nullptr);

  FuzzTestResetCrashState();
  FuzzTestGetCrashMetadata(&meta);
  EXPECT_EQ(meta.crash_type, nullptr);
  EXPECT_EQ(meta.crash_signature, nullptr);
  EXPECT_EQ(meta.assertion_failure_key, nullptr);

  ASSERT_TRUE(FuzzTestRecordCrash("SIGSEGV", 7, "SIGSEGV:Foo/Bar", 15));
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  ASSERT_NE(meta.crash_signature, nullptr);
  EXPECT_EQ(absl::string_view(meta.crash_type, meta.crash_type_size),
            "SIGSEGV");
  EXPECT_EQ(absl::string_view(meta.crash_signature, meta.crash_signature_size),
            "SIGSEGV:Foo/Bar");
}

TEST_F(CrashStateTest, RecordCrashSetsTypeWithoutSignature) {
  ASSERT_TRUE(FuzzTestRecordCrash("unexpected-exit", 15, nullptr, 0));

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  EXPECT_EQ(absl::string_view(meta.crash_type, meta.crash_type_size),
            "unexpected-exit");
  EXPECT_EQ(meta.crash_signature, nullptr);
  EXPECT_EQ(meta.crash_signature_size, 0);
  EXPECT_EQ(meta.assertion_failure_key, nullptr);
  EXPECT_EQ(meta.assertion_failure_key_size, 0);
}

TEST_F(CrashStateTest, RecordCrashSetsTypeAndSignature) {
  ASSERT_TRUE(FuzzTestRecordCrash("SIGSEGV", 7, "SIGSEGV:Foo/Bar", 15));

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  ASSERT_NE(meta.crash_signature, nullptr);
  EXPECT_EQ(absl::string_view(meta.crash_type, meta.crash_type_size),
            "SIGSEGV");
  EXPECT_EQ(absl::string_view(meta.crash_signature, meta.crash_signature_size),
            "SIGSEGV:Foo/Bar");
  EXPECT_EQ(meta.assertion_failure_key, nullptr);
  EXPECT_EQ(meta.assertion_failure_key_size, 0);
}

TEST_F(CrashStateTest, RecordCrashTruncatesOversizedTypeAndSignature) {
  const std::string long_type(300, 't');
  const std::string long_sig(1200, 's');
  ASSERT_TRUE(FuzzTestRecordCrash(long_type.data(), long_type.size(),
                                  long_sig.data(), long_sig.size()));

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  ASSERT_NE(meta.crash_signature, nullptr);
  EXPECT_EQ(absl::string_view(meta.crash_type, meta.crash_type_size),
            std::string(256, 't'));
  EXPECT_EQ(absl::string_view(meta.crash_signature, meta.crash_signature_size),
            std::string(1024, 's'));
}

TEST_F(CrashStateTest,
       RecordStackCrashComputesAppFrameSignatureAndFiltersItself) {
  ASSERT_TRUE(test_app::CallerRecordStackCrash("CHECK"));

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  ASSERT_NE(meta.crash_signature, nullptr);
  EXPECT_EQ(absl::string_view(meta.crash_type, meta.crash_type_size), "CHECK");
  EXPECT_THAT(
      absl::string_view(meta.crash_signature, meta.crash_signature_size),
      StartsWith("CHECK:test_app::LeafRecordStackCrash/"
                 "test_app::CallerRecordStackCrash"));
}

TEST_F(CrashStateTest, RecordAssertionFailureSanitizesKeyAndFormatsSignature) {
  constexpr absl::string_view kCrashType = "GoogleTest assertion failure";
  constexpr absl::string_view kRawKey = "key\nwith_ctrl";
  ASSERT_TRUE(FuzzTestRecordAssertionFailure(
      kCrashType.data(), kCrashType.size(), kRawKey.data(), kRawKey.size()));

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  ASSERT_NE(meta.crash_signature, nullptr);
  ASSERT_NE(meta.assertion_failure_key, nullptr);
  EXPECT_EQ(absl::string_view(meta.crash_type, meta.crash_type_size),
            kCrashType);
  EXPECT_EQ(absl::string_view(meta.assertion_failure_key,
                              meta.assertion_failure_key_size),
            "key_with_ctrl");
  EXPECT_EQ(absl::string_view(meta.crash_signature, meta.crash_signature_size),
            "GoogleTest assertion failure:key_with_ctrl");
}

TEST_F(CrashStateTest,
       RecordAssertionFailureWithEmptyKeyUsesCrashTypeAsSignature) {
  constexpr absl::string_view kCrashType = "GoogleTest assertion failure";
  ASSERT_TRUE(FuzzTestRecordAssertionFailure(kCrashType.data(),
                                             kCrashType.size(), nullptr, 0));

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  ASSERT_NE(meta.crash_signature, nullptr);
  EXPECT_EQ(meta.assertion_failure_key, nullptr);
  EXPECT_EQ(meta.assertion_failure_key_size, 0);
  EXPECT_EQ(absl::string_view(meta.crash_signature, meta.crash_signature_size),
            kCrashType);
}

TEST_F(CrashStateTest, ConcurrentRecordCrashKeepsTypeAndSignatureConsistent) {
  std::vector<std::thread> threads;
  threads.reserve(8);
  for (int i = 0; i < 8; ++i) {
    threads.emplace_back([i] {
      const std::string type = "type_" + std::to_string(i);
      const std::string sig = type + ":sig_" + std::to_string(i);
      FuzzTestRecordCrash(type.data(), type.size(), sig.data(), sig.size());
    });
  }
  for (std::thread& t : threads) t.join();

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  ASSERT_NE(meta.crash_signature, nullptr);
  const absl::string_view type(meta.crash_type, meta.crash_type_size);
  const absl::string_view sig(meta.crash_signature, meta.crash_signature_size);
  const absl::string_view idx = type.substr(5);
  EXPECT_EQ(sig, std::string(type) + ":sig_" + std::string(idx));
}

TEST_F(CrashStateTest, SanitizerErrorSummaryRecordsCrashStateByDefault) {
  InvokeSanitizerReportErrorSummary(
      "SUMMARY: AddressSanitizer: heap-use-after-free some/file.cc:12:3");
  InvokeSanitizerReportErrorSummary(
      "SUMMARY: AddressSanitizer: stack-buffer-overflow other.cc:1:1");

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  ASSERT_NE(meta.crash_signature, nullptr);
  EXPECT_EQ(absl::string_view(meta.crash_type, meta.crash_type_size),
            "heap-use-after-free");
  EXPECT_THAT(
      absl::string_view(meta.crash_signature, meta.crash_signature_size),
      StartsWith("heap-use-after-free"));
}

TEST_F(CrashStateTest, ConcurrentSanitizerErrorsKeepOneCrashSignature) {
  std::vector<std::thread> threads;
  threads.reserve(8);
  for (int i = 0; i < 8; ++i) {
    threads.emplace_back(
        [] { test_app::CallerSanitizerCrash("heap-use-after-free"); });
  }
  for (std::thread& t : threads) t.join();

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_signature, nullptr);
  EXPECT_THAT(
      absl::string_view(meta.crash_signature, meta.crash_signature_size),
      StartsWith("heap-use-after-free:test_app::LeafSanitizerCrash/"
                 "test_app::CallerSanitizerCrash"));
}

TEST_F(CrashStateTest,
       ConcurrentSanitizerErrorsKeepTypeAndSignatureConsistent) {
  std::vector<std::string> crash_types;
  crash_types.reserve(8);
  for (int i = 0; i < 8; ++i) {
    crash_types.push_back("crash-type-" + std::to_string(i));
  }
  std::vector<std::thread> threads;
  threads.reserve(8);
  for (const std::string& crash_type : crash_types) {
    threads.emplace_back(
        [&crash_type] { test_app::CallerSanitizerCrash(crash_type); });
  }
  for (std::thread& t : threads) t.join();

  // The signature must be computed by the thread that set the crash type.
  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  ASSERT_NE(meta.crash_signature, nullptr);
  const absl::string_view type(meta.crash_type, meta.crash_type_size);
  const absl::string_view sig(meta.crash_signature, meta.crash_signature_size);
  EXPECT_THAT(sig, StartsWith(std::string(type) + ":test_app::"));
}

TEST_F(CrashStateTest,
       ConcurrentAssertionFailureKeysKeepTypeAndSignatureConsistent) {
  std::vector<std::thread> threads;
  threads.reserve(8);
  for (int i = 0; i < 8; ++i) {
    threads.emplace_back([i] {
      const std::string crash_type = "type_" + std::to_string(i);
      const std::string key = "key_" + std::to_string(i);
      FuzzTestSetPendingAssertionFailureKey(key.data(), key.size());
      size_t consumed_size = 0;
      const char* consumed_data =
          FuzzTestGetPendingAssertionFailureKey(&consumed_size);
      ASSERT_NE(consumed_data, nullptr);
      const absl::string_view consumed(consumed_data, consumed_size);
      EXPECT_EQ(consumed, key);
      FuzzTestRecordAssertionFailure(crash_type.data(), crash_type.size(),
                                     consumed.data(), consumed.size());
      FuzzTestClearPendingAssertionFailureKey();
    });
  }
  for (std::thread& t : threads) t.join();

  FuzzTestCrashMetadata meta = {};
  FuzzTestGetCrashMetadata(&meta);
  ASSERT_NE(meta.crash_type, nullptr);
  ASSERT_NE(meta.assertion_failure_key, nullptr);
  ASSERT_NE(meta.crash_signature, nullptr);
  const absl::string_view crash_type(meta.crash_type, meta.crash_type_size);
  const absl::string_view key(meta.assertion_failure_key,
                              meta.assertion_failure_key_size);
  const absl::string_view sig(meta.crash_signature, meta.crash_signature_size);
  const std::string suffix(crash_type.substr(5));
  EXPECT_EQ(key, "key_" + suffix);
  EXPECT_EQ(sig, std::string(crash_type) + ":key_" + suffix);
}

TEST_F(CrashStateTest, ResetCrashStateClearsPendingAssertionFailureKey) {
  constexpr absl::string_view kPendingKey = "pending_key";
  FuzzTestSetPendingAssertionFailureKey(kPendingKey.data(), kPendingKey.size());
  EXPECT_EQ(GetPendingAssertionFailureKey(), kPendingKey);

  FuzzTestResetCrashState();
  EXPECT_EQ(GetPendingAssertionFailureKey(), std::nullopt);
}

TEST_F(CrashStateTest, ConcurrentRecordGetAndResetIsDataRaceFree) {
  std::atomic<bool> stop{false};
  std::vector<std::thread> threads;
  threads.reserve(4);
  for (int i = 0; i < 2; ++i) {
    threads.emplace_back([&stop, i] {
      const std::string type = "type_" + std::to_string(i);
      const std::string key = "key_" + std::to_string(i);
      for (int iter = 0; iter < 500 && !stop.load(std::memory_order_relaxed);
           ++iter) {
        FuzzTestRecordAssertionFailure(type.data(), type.size(), key.data(),
                                       key.size());
      }
    });
  }
  threads.emplace_back([&stop] {
    for (int iter = 0; iter < 500 && !stop.load(std::memory_order_relaxed);
         ++iter) {
      FuzzTestResetCrashState();
    }
  });
  threads.emplace_back([&stop] {
    for (int iter = 0; iter < 500; ++iter) {
      FuzzTestCrashMetadata meta = {};
      FuzzTestGetCrashMetadata(&meta);
      // Either all fields are unset or all are populated together (no
      // cross-field torn state).
      if (meta.crash_type == nullptr) {
        EXPECT_EQ(meta.crash_signature, nullptr);
        EXPECT_EQ(meta.assertion_failure_key, nullptr);
      } else {
        EXPECT_NE(meta.crash_signature, nullptr);
        EXPECT_NE(meta.assertion_failure_key, nullptr);
      }
    }
    stop.store(true, std::memory_order_relaxed);
  });
  for (std::thread& t : threads) t.join();
}

}  // namespace
}  // namespace fuzztest::internal
