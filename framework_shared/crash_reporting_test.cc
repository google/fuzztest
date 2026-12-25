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

#if defined(__linux__) || defined(__APPLE__)
#include <signal.h>
#include <time.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <sys/syscall.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <optional>
#include <string>
#include <thread>  // NOLINT
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/base/attributes.h"
#include "absl/base/config.h"  // IWYU pragma: keep
#include "absl/base/const_init.h"
#include "absl/base/optimization.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/synchronization/mutex.h"
#include "absl/types/span.h"
#include "./framework_shared/internal/crash_reporting_internal.h"

#if defined(ABSL_HAVE_ADDRESS_SANITIZER) || defined(ABSL_HAVE_THREAD_SANITIZER)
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

ABSL_ATTRIBUTE_NOINLINE bool LeafReportCrashWithStackSignature(
    absl::string_view crash_type) {
  const bool reported = FuzzTestReportCrashWithStackSignature(
      crash_type.data(), crash_type.size());
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return reported;
}

ABSL_ATTRIBUTE_NOINLINE bool CallerReportCrashWithStackSignature(
    absl::string_view crash_type) {
  const bool reported = LeafReportCrashWithStackSignature(crash_type);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
  return reported;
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

#if defined(ABSL_HAVE_ADDRESS_SANITIZER)
ABSL_ATTRIBUTE_NOINLINE void LeafAsanHeapUseAfterFree() {
  int* p = new int(42);
  delete p;
  volatile int x = *p;
  (void)x;
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
}

ABSL_ATTRIBUTE_NOINLINE void CallerAsanHeapUseAfterFree() {
  LeafAsanHeapUseAfterFree();
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
}
#endif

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

  FuzzTestSetSanitizerErrorSummaryCallback(nullptr);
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

struct RecordedCrash {
  std::string crash_type;
  std::optional<std::string> crash_signature;
};

class CrashReportTest : public ::testing::Test {
 protected:
  static void RecordCrashCallback(const char* crash_type,
                                  size_t crash_type_size,
                                  const char* crash_signature,
                                  size_t crash_signature_size) {
    absl::MutexLock lock(mu_);
    RecordedCrash crash;
    crash.crash_type.assign(crash_type, crash_type_size);
    if (crash_signature != nullptr) {
      crash.crash_signature.emplace(crash_signature, crash_signature_size);
    }
    recorded().push_back(std::move(crash));
  }

  void SetUp() override {
    static const bool installed = [] {
      FuzzTestSignalHandlerConfig config = {};
      config.on_crash = &RecordCrashCallback;
#if defined(__linux__) || defined(__APPLE__)
      // Skip POSIX signal installation in the parent test process so
      // in-process CrashReportTest cases don't alter process signal handlers.
      static constexpr int kAllCrashSignals[] = {
          SIGILL, SIGFPE, SIGSEGV, SIGBUS, SIGTRAP, SIGABRT,
      };
      config.skip_signals = kAllCrashSignals;
      config.num_skip_signals =
          sizeof(kAllCrashSignals) / sizeof(kAllCrashSignals[0]);
#endif
      FuzzTestInstallSignalHandlers(&config);
      return true;
    }();
    (void)installed;
    FuzzTestSetSanitizerErrorSummaryCallback(nullptr);
    FuzzTestResetCrashState();
    ClearRecorded();
  }

  void TearDown() override {
    FuzzTestSetSanitizerErrorSummaryCallback(nullptr);
    FuzzTestResetCrashState();
    ClearRecorded();
  }

  static void ClearRecorded() {
    absl::MutexLock lock(mu_);
    recorded().clear();
  }

  static std::vector<RecordedCrash> GetRecorded() {
    absl::MutexLock lock(mu_);
    return recorded();
  }

 private:
  static std::vector<RecordedCrash>& recorded() {
    static auto* v = new std::vector<RecordedCrash>();
    return *v;
  }

  static absl::Mutex mu_;
};

ABSL_CONST_INIT absl::Mutex CrashReportTest::mu_{absl::kConstInit};

TEST_F(CrashReportTest, IgnoresNullAndEmptyCrashType) {
  EXPECT_FALSE(FuzzTestReportCrashWithStackSignature(nullptr, 5));
  EXPECT_FALSE(FuzzTestReportCrashWithStackSignature("", 0));
  EXPECT_FALSE(FuzzTestReportCrash(nullptr, 5, "sig", 3));
  EXPECT_FALSE(FuzzTestReportCrash("", 0, "sig", 3));
  EXPECT_THAT(GetRecorded(), IsEmpty());
}

TEST_F(CrashReportTest, FirstWriterWinsUntilReset) {
  ASSERT_TRUE(FuzzTestReportCrash("unexpected-exit", 15, nullptr, 0));
  EXPECT_FALSE(FuzzTestReportCrash("SIGABRT", 7, "SIGABRT:Foo", 11));
  EXPECT_FALSE(test_app::CallerReportCrashWithStackSignature("CHECK"));

  std::vector<RecordedCrash> recorded = GetRecorded();
  ASSERT_EQ(recorded.size(), 1);
  EXPECT_EQ(recorded[0].crash_type, "unexpected-exit");
  EXPECT_EQ(recorded[0].crash_signature, std::nullopt);

  FuzzTestResetCrashState();
  ASSERT_TRUE(FuzzTestReportCrash("SIGSEGV", 7, "SIGSEGV:Foo/Bar", 15));
  recorded = GetRecorded();
  ASSERT_EQ(recorded.size(), 2);
  EXPECT_EQ(recorded[1].crash_type, "SIGSEGV");
  EXPECT_EQ(recorded[1].crash_signature, "SIGSEGV:Foo/Bar");
}

TEST_F(CrashReportTest, ReportCrashPassesExplicitOrNullSignature) {
  ASSERT_TRUE(FuzzTestReportCrash("SIGSEGV", 7, "SIGSEGV:Foo/Bar", 15));
  FuzzTestResetCrashState();
  ASSERT_TRUE(FuzzTestReportCrash("unexpected-exit", 15, nullptr, 0));
  FuzzTestResetCrashState();
  ASSERT_TRUE(FuzzTestReportCrash("empty-sig", 9, "", 0));

  const std::vector<RecordedCrash> recorded = GetRecorded();
  ASSERT_EQ(recorded.size(), 3);
  EXPECT_EQ(recorded[0].crash_type, "SIGSEGV");
  EXPECT_EQ(recorded[0].crash_signature, "SIGSEGV:Foo/Bar");
  EXPECT_EQ(recorded[1].crash_type, "unexpected-exit");
  EXPECT_EQ(recorded[1].crash_signature, std::nullopt);
  EXPECT_EQ(recorded[2].crash_type, "empty-sig");
  EXPECT_EQ(recorded[2].crash_signature, std::nullopt);
}

TEST_F(
    CrashReportTest,
    ReportCrashWithStackSignatureComputesAppFrameSignatureAndFiltersInternalFrames) {
  ASSERT_TRUE(test_app::CallerReportCrashWithStackSignature("CHECK"));

  const std::vector<RecordedCrash> recorded = GetRecorded();
  ASSERT_EQ(recorded.size(), 1);
  EXPECT_EQ(recorded[0].crash_type, "CHECK");
  ASSERT_TRUE(recorded[0].crash_signature.has_value());
  EXPECT_THAT(*recorded[0].crash_signature,
              StartsWith("CHECK:test_app::LeafReportCrashWithStackSignature/"
                         "test_app::CallerReportCrashWithStackSignature"));
}

TEST_F(CrashReportTest, SanitizerErrorSummaryPushesToOnCrashByDefault) {
  InvokeSanitizerReportErrorSummary(
      "SUMMARY: AddressSanitizer: heap-use-after-free some/file.cc:12:3");
  InvokeSanitizerReportErrorSummary(
      "SUMMARY: AddressSanitizer: stack-buffer-overflow other.cc:1:1");

  const std::vector<RecordedCrash> recorded = GetRecorded();
  ASSERT_EQ(recorded.size(), 1);
  EXPECT_EQ(recorded[0].crash_type, "heap-use-after-free");
  ASSERT_TRUE(recorded[0].crash_signature.has_value());
  EXPECT_THAT(*recorded[0].crash_signature, StartsWith("heap-use-after-free"));
}

TEST_F(CrashReportTest, CustomSanitizerCallbackOverridesDefaultOnCrash) {
  static std::string custom_seen;
  custom_seen.clear();
  FuzzTestSetSanitizerErrorSummaryCallback(
      [](const char* crash_type_data, size_t crash_type_size) {
        custom_seen.assign(crash_type_data, crash_type_size);
      });

  InvokeSanitizerReportErrorSummary(
      "SUMMARY: AddressSanitizer: heap-use-after-free some/file.cc:12:3");
  EXPECT_EQ(custom_seen, "heap-use-after-free");
  EXPECT_THAT(GetRecorded(), IsEmpty());
}

TEST_F(CrashReportTest,
       ConcurrentReportCrashInvokesOnCrashOnceWithConsistentSignature) {
  std::vector<std::thread> threads;
  threads.reserve(8);
  for (int i = 0; i < 8; ++i) {
    threads.emplace_back([i] {
      const std::string type = "type_" + std::to_string(i);
      const std::string sig = type + ":sig_" + std::to_string(i);
      FuzzTestReportCrash(type.data(), type.size(), sig.data(), sig.size());
    });
  }
  for (std::thread& t : threads) t.join();

  const std::vector<RecordedCrash> recorded = GetRecorded();
  ASSERT_EQ(recorded.size(), 1);
  ASSERT_TRUE(recorded[0].crash_signature.has_value());
  const absl::string_view type = recorded[0].crash_type;
  const std::string idx(type.substr(5));
  EXPECT_EQ(*recorded[0].crash_signature,
            recorded[0].crash_type + ":sig_" + idx);
}

TEST_F(CrashReportTest,
       ConcurrentSanitizerErrorsInvokeOnCrashOnceWithConsistentSignature) {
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

  const std::vector<RecordedCrash> recorded = GetRecorded();
  ASSERT_EQ(recorded.size(), 1);
  ASSERT_TRUE(recorded[0].crash_signature.has_value());
  EXPECT_THAT(
      *recorded[0].crash_signature,
      StartsWith(recorded[0].crash_type + ":test_app::LeafSanitizerCrash/"
                                          "test_app::CallerSanitizerCrash"));
}

TEST_F(CrashReportTest, ResetCrashStateClearsPendingAssertionFailureKey) {
  constexpr absl::string_view kPendingKey = "pending_key";
  FuzzTestSetPendingAssertionFailureKey(kPendingKey.data(), kPendingKey.size());
  EXPECT_EQ(GetPendingAssertionFailureKey(), kPendingKey);

  FuzzTestResetCrashState();
  EXPECT_EQ(GetPendingAssertionFailureKey(), std::nullopt);
}

TEST_F(CrashReportTest, ConcurrentReportAndResetIsDataRaceFree) {
  std::atomic<bool> stop{false};
  std::vector<std::thread> threads;
  threads.reserve(3);
  for (int i = 0; i < 2; ++i) {
    threads.emplace_back([&stop, i] {
      const std::string type = "type_" + std::to_string(i);
      const std::string sig = type + ":sig_" + std::to_string(i);
      for (int iter = 0; iter < 500 && !stop.load(std::memory_order_relaxed);
           ++iter) {
        FuzzTestReportCrash(type.data(), type.size(), sig.data(), sig.size());
      }
    });
  }
  threads.emplace_back([&stop] {
    for (int iter = 0; iter < 500; ++iter) {
      FuzzTestResetCrashState();
    }
    stop.store(true, std::memory_order_relaxed);
  });
  for (std::thread& t : threads) t.join();

  for (const RecordedCrash& crash : GetRecorded()) {
    ASSERT_TRUE(crash.crash_signature.has_value());
    const std::string idx = crash.crash_type.substr(5);
    EXPECT_EQ(*crash.crash_signature, crash.crash_type + ":sig_" + idx);
  }
}

#if defined(__linux__) || defined(__APPLE__)

using ::testing::_;
#if defined(ABSL_HAVE_ADDRESS_SANITIZER)
using ::testing::AllOf;
using ::testing::Not;
#endif
using ::testing::ExitedWithCode;
using ::testing::KilledBySignal;
using ::testing::Matcher;

template <typename ExitPredicate = ExitedWithCode>
void RunInThreadsafeDeathTest(
    const std::function<void()>& body,
    ExitPredicate exit_predicate = ExitedWithCode(0),
    const Matcher<const std::string&>& stderr_matcher = _) {
  const std::string previous_death_test_style =
      GTEST_FLAG_GET(death_test_style);
  GTEST_FLAG_SET(death_test_style, "threadsafe");
  EXPECT_EXIT(
      {
        testing::UnitTest::GetInstance()->listeners().SuppressEventForwarding(
            false);
        body();
        std::_Exit(testing::Test::HasFailure() ? 1 : 0);
      },
      exit_predicate, stderr_matcher);
  GTEST_FLAG_SET(death_test_style, previous_death_test_style);
}

TEST(SignalHandlerTest,
     InvokesOnCrashThenCrashReportAndChainsToPreviousHandler) {
  RunInThreadsafeDeathTest([] {
    unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
    FuzzTestResetCrashState();

    static int call_order = 0;
    static int on_crash_order = 0;
    static int report_order = 0;
    static int old_handler_order = 0;
    static int report_signum = 0;
    static char emitted_type[32] = {};
    static char emitted_sig[256] = {};

    struct sigaction old_action = {};
    old_action.sa_flags = SA_SIGINFO;
    old_action.sa_sigaction = [](int, siginfo_t*, void*) {
      old_handler_order = ++call_order;
    };
    ASSERT_EQ(sigaction(SIGABRT, &old_action, nullptr), 0);

    FuzzTestSignalHandlerConfig config = {};
    config.on_crash = [](const char* crash_type, size_t crash_type_size,
                         const char* crash_sig, size_t crash_sig_size) {
      on_crash_order = ++call_order;
      if (crash_type != nullptr) {
        const size_t n = std::min(crash_type_size, sizeof(emitted_type) - 1);
        std::memcpy(emitted_type, crash_type, n);
        emitted_type[n] = '\0';
      }
      if (crash_sig != nullptr) {
        const size_t n = std::min(crash_sig_size, sizeof(emitted_sig) - 1);
        std::memcpy(emitted_sig, crash_sig, n);
        emitted_sig[n] = '\0';
      }
    };
    config.on_crash_report = [](int signum) {
      report_order = ++call_order;
      report_signum = signum;
    };
    FuzzTestInstallSignalHandlers(&config);

    ASSERT_EQ(raise(SIGABRT), 0);
    EXPECT_EQ(on_crash_order, 1);
    EXPECT_EQ(report_order, 2);
    EXPECT_EQ(old_handler_order, 3);
    EXPECT_EQ(report_signum, SIGABRT);
    EXPECT_STREQ(emitted_type, "SIGABRT");
    EXPECT_THAT(emitted_sig, StartsWith("SIGABRT"));
  });
}

TEST(SignalHandlerTest, PreReportedCrashSuppressesSignalOnCrash) {
  RunInThreadsafeDeathTest([] {
    unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
    FuzzTestResetCrashState();

    struct sigaction old_action = {};
    old_action.sa_flags = SA_SIGINFO;
    old_action.sa_sigaction = [](int, siginfo_t*, void*) {};
    ASSERT_EQ(sigaction(SIGABRT, &old_action, nullptr), 0);

    static int crash_count = 0;
    static int report_count = 0;
    static char seen_type[64] = {};
    static char seen_sig[128] = {};
    FuzzTestSignalHandlerConfig config = {};
    config.on_crash = [](const char* crash_type, size_t crash_type_size,
                         const char* crash_sig, size_t crash_sig_size) {
      ++crash_count;
      if (crash_type != nullptr) {
        const size_t n = std::min(crash_type_size, sizeof(seen_type) - 1);
        std::memcpy(seen_type, crash_type, n);
        seen_type[n] = '\0';
      }
      if (crash_sig != nullptr) {
        const size_t n = std::min(crash_sig_size, sizeof(seen_sig) - 1);
        std::memcpy(seen_sig, crash_sig, n);
        seen_sig[n] = '\0';
      }
    };
    config.on_crash_report = [](int) { ++report_count; };
    FuzzTestInstallSignalHandlers(&config);

    constexpr absl::string_view kCrashType = "GoogleTest assertion failure";
    constexpr absl::string_view kCrashSig =
        "GoogleTest assertion failure:custom_key";
    ASSERT_TRUE(FuzzTestReportCrash(kCrashType.data(), kCrashType.size(),
                                    kCrashSig.data(), kCrashSig.size()));
    EXPECT_EQ(crash_count, 1);

    // Subsequent SIGABRT must not re-invoke on_crash, and must still invoke
    // on_crash_report.
    ASSERT_EQ(raise(SIGABRT), 0);
    EXPECT_EQ(crash_count, 1);
    EXPECT_EQ(report_count, 1);
    EXPECT_STREQ(seen_type, "GoogleTest assertion failure");
    EXPECT_STREQ(seen_sig, "GoogleTest assertion failure:custom_key");
  });
}

TEST(SignalHandlerTest, OnCrashFiresOnceAcrossSanitizerSummaryAndSignal) {
  RunInThreadsafeDeathTest([] {
    unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
    FuzzTestResetCrashState();

    struct sigaction old_action = {};
    old_action.sa_flags = SA_SIGINFO;
    old_action.sa_sigaction = [](int, siginfo_t*, void*) {};
    ASSERT_EQ(sigaction(SIGABRT, &old_action, nullptr), 0);

    static int crash_count = 0;
    static int report_count = 0;
    static char emitted_type[64] = {};
    FuzzTestSignalHandlerConfig config = {};
    config.on_crash = [](const char* crash_type, size_t crash_type_size,
                         const char*, size_t) {
      ++crash_count;
      if (crash_type != nullptr) {
        const size_t n = std::min(crash_type_size, sizeof(emitted_type) - 1);
        std::memcpy(emitted_type, crash_type, n);
        emitted_type[n] = '\0';
      }
    };
    config.on_crash_report = [](int) { ++report_count; };
    FuzzTestInstallSignalHandlers(&config);

    // Sanitizer summary pushes crash once.
    InvokeSanitizerReportErrorSummary(
        "SUMMARY: AddressSanitizer: heap-use-after-free foo.cc:10:1");
    EXPECT_EQ(crash_count, 1);
    EXPECT_EQ(report_count, 0);
    EXPECT_STREQ(emitted_type, "heap-use-after-free");

    // Subsequent SIGABRT must not double-fire on_crash, and still invokes
    // on_crash_report.
    ASSERT_EQ(raise(SIGABRT), 0);
    EXPECT_EQ(crash_count, 1);
    EXPECT_EQ(report_count, 1);
    EXPECT_STREQ(emitted_type, "heap-use-after-free");

    // Resetting crash state re-arms on_crash for the next input.
    FuzzTestResetCrashState();
    ASSERT_EQ(raise(SIGABRT), 0);
    EXPECT_EQ(crash_count, 2);
    EXPECT_EQ(report_count, 2);
    EXPECT_STREQ(emitted_type, "SIGABRT");
  });
}

#if defined(ABSL_HAVE_ADDRESS_SANITIZER)
TEST(SignalHandlerTest, SanitizerDeathInvokesOnCrashAndReportWithZeroSignum) {
  RunInThreadsafeDeathTest(
      [] {
        unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
        FuzzTestResetCrashState();
        FuzzTestSignalHandlerConfig config = {};
        config.on_crash = [](const char* crash_type, size_t crash_type_size,
                             const char* crash_sig, size_t crash_sig_size) {
          absl::FPrintF(stderr, "ON_CRASH:%s|%s\n",
                        absl::string_view(crash_type, crash_type_size),
                        absl::string_view(crash_sig, crash_sig_size));
          std::fflush(stderr);
        };
        config.on_crash_report = [](int signum) {
          absl::FPrintF(stderr, "CRASH_REPORT:signum=%d\n", signum);
          std::fflush(stderr);
        };
        FuzzTestInstallSignalHandlers(&config);
        test_app::CallerAsanHeapUseAfterFree();
      },
      [](int exit_status) { return !ExitedWithCode(0)(exit_status); },
      AllOf(HasSubstr("ON_CRASH:heap-use-after-free|"
                      "heap-use-after-free:test_app::LeafAsanHeapUseAfterFree/"
                      "test_app::CallerAsanHeapUseAfterFree"),
            HasSubstr("CRASH_REPORT:signum=0")));
}

TEST(SignalHandlerTest,
     CustomSanitizerCallbackOverridesOnCrashThroughSanitizerDeath) {
  RunInThreadsafeDeathTest(
      [] {
        unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
        FuzzTestResetCrashState();
        FuzzTestSignalHandlerConfig config = {};
        config.on_crash = [](const char*, size_t, const char*, size_t) {
          absl::FPrintF(stderr, "UNEXPECTED_ON_CRASH\n");
          std::fflush(stderr);
        };
        config.on_crash_report = [](int signum) {
          absl::FPrintF(stderr, "CRASH_REPORT:signum=%d\n", signum);
          std::fflush(stderr);
        };
        FuzzTestInstallSignalHandlers(&config);
        FuzzTestSetSanitizerErrorSummaryCallback(
            [](const char* crash_type, size_t crash_type_size) {
              absl::FPrintF(stderr, "CUSTOM_SANITIZER:%s\n",
                            absl::string_view(crash_type, crash_type_size));
              std::fflush(stderr);
            });
        test_app::CallerAsanHeapUseAfterFree();
      },
      [](int exit_status) { return !ExitedWithCode(0)(exit_status); },
      AllOf(HasSubstr("CUSTOM_SANITIZER:heap-use-after-free"),
            HasSubstr("CRASH_REPORT:signum=0"),
            Not(HasSubstr("UNEXPECTED_ON_CRASH"))));
}
#endif  // defined(ABSL_HAVE_ADDRESS_SANITIZER)

TEST(SignalHandlerTest, SkipSignalsAndNullTerminationCallbackDoNotInstall) {
  RunInThreadsafeDeathTest([] {
    unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");

    struct sigaction custom_fpe = {};
    custom_fpe.sa_flags = SA_SIGINFO;
    custom_fpe.sa_sigaction = [](int, siginfo_t*, void*) {};
    ASSERT_EQ(sigaction(SIGFPE, &custom_fpe, nullptr), 0);

    struct sigaction custom_term = {};
    custom_term.sa_flags = SA_SIGINFO;
    custom_term.sa_sigaction = [](int, siginfo_t*, void*) {};
    ASSERT_EQ(sigaction(SIGTERM, &custom_term, nullptr), 0);

    const int skipped[] = {SIGFPE};
    FuzzTestSignalHandlerConfig config = {};
    config.on_crash_report = [](int) {};
    config.on_termination_signal = nullptr;
    config.skip_signals = skipped;
    config.num_skip_signals = 1;
    FuzzTestInstallSignalHandlers(&config);

    struct sigaction after_fpe = {};
    ASSERT_EQ(sigaction(SIGFPE, nullptr, &after_fpe), 0);
    EXPECT_EQ(after_fpe.sa_sigaction, custom_fpe.sa_sigaction);

    struct sigaction after_term = {};
    ASSERT_EQ(sigaction(SIGTERM, nullptr, &after_term), 0);
    EXPECT_EQ(after_term.sa_sigaction, custom_term.sa_sigaction);
  });
}

TEST(SignalHandlerTest, RespectsDisableSignalHandlersEnvVar) {
  RunInThreadsafeDeathTest([] {
    setenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS", "SIGABRT,SIGTERM",
           /*overwrite=*/1);

    EXPECT_FALSE(FuzzTestIsSignalHandlerDisabled(nullptr, 7));
    EXPECT_FALSE(FuzzTestIsSignalHandlerDisabled("", 0));
    EXPECT_TRUE(FuzzTestIsSignalHandlerDisabled("SIGABRT", 7));
    EXPECT_TRUE(FuzzTestIsSignalHandlerDisabled("SIGTERM", 7));
    EXPECT_FALSE(FuzzTestIsSignalHandlerDisabled("SIGSEGV", 7));

    static int callback_count = 0;
    static int old_handler_count = 0;
    struct sigaction old_action = {};
    old_action.sa_flags = SA_SIGINFO;
    old_action.sa_sigaction = [](int, siginfo_t*, void*) {
      ++old_handler_count;
    };
    ASSERT_EQ(sigaction(SIGABRT, &old_action, nullptr), 0);
    ASSERT_EQ(sigaction(SIGTERM, &old_action, nullptr), 0);

    FuzzTestSignalHandlerConfig config = {};
    config.on_crash_report = [](int) { ++callback_count; };
    config.on_termination_signal = [](int) { ++callback_count; };
    FuzzTestInstallSignalHandlers(&config);

    ASSERT_EQ(raise(SIGABRT), 0);
    ASSERT_EQ(raise(SIGTERM), 0);
    EXPECT_EQ(callback_count, 0);
    EXPECT_EQ(old_handler_count, 2);
  });
}

TEST(SignalHandlerTest, InvokesTerminationCallbackWhenProvided) {
  RunInThreadsafeDeathTest([] {
    unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");

    static int received_signum = 0;
    FuzzTestSignalHandlerConfig config = {};
    config.on_termination_signal = [](int signum) {
      received_signum = signum;
      errno = EAGAIN;
    };
    FuzzTestInstallSignalHandlers(&config);

    errno = ENOENT;
    ASSERT_EQ(raise(SIGTERM), 0);
    EXPECT_EQ(errno, ENOENT);
    EXPECT_EQ(received_signum, SIGTERM);
  });
}

TEST(SignalHandlerTest, NullConfigDoesNotPreventSubsequentInstallation) {
  RunInThreadsafeDeathTest([] {
    unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");

    FuzzTestInstallSignalHandlers(nullptr);

    static int received_signum = 0;
    FuzzTestSignalHandlerConfig config = {};
    config.on_termination_signal = [](int signum) { received_signum = signum; };
    FuzzTestInstallSignalHandlers(&config);

    ASSERT_EQ(raise(SIGTERM), 0);
    EXPECT_EQ(received_signum, SIGTERM);
  });
}

TEST(SignalHandlerTest,
     TerminationInstallDoesNotBlockCrashHandlersAndUpdatesCallback) {
  RunInThreadsafeDeathTest([] {
    unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
    FuzzTestResetCrashState();

    struct sigaction old_action = {};
    old_action.sa_flags = SA_SIGINFO;
    old_action.sa_sigaction = [](int, siginfo_t*, void*) {};
    ASSERT_EQ(sigaction(SIGABRT, &old_action, nullptr), 0);

    static int term_v1_count = 0;
    static int term_v2_count = 0;
    static int crash_count = 0;

    // First install only termination handlers.
    FuzzTestSignalHandlerConfig term_config1 = {};
    term_config1.on_termination_signal = [](int) { ++term_v1_count; };
    FuzzTestInstallSignalHandlers(&term_config1);
    ASSERT_EQ(raise(SIGTERM), 0);
    EXPECT_EQ(term_v1_count, 1);

    // Subsequent call installing crash handlers + updated termination callback
    // must install crash handlers and supersede the termination callback.
    FuzzTestSignalHandlerConfig full_config = {};
    full_config.on_crash = [](const char*, size_t, const char*, size_t) {
      ++crash_count;
    };
    full_config.on_termination_signal = [](int) { ++term_v2_count; };
    FuzzTestInstallSignalHandlers(&full_config);

    ASSERT_EQ(raise(SIGABRT), 0);
    EXPECT_EQ(crash_count, 1);
    ASSERT_EQ(raise(SIGTERM), 0);
    EXPECT_EQ(term_v1_count, 1);
    EXPECT_EQ(term_v2_count, 1);
  });
}

TEST(SignalHandlerTest,
     CrashCallbacksAreInstalledOnceWhileTerminationCallbackUpdates) {
  RunInThreadsafeDeathTest([] {
    unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
    FuzzTestResetCrashState();

    struct sigaction old_action = {};
    old_action.sa_flags = SA_SIGINFO;
    old_action.sa_sigaction = [](int, siginfo_t*, void*) {};
    ASSERT_EQ(sigaction(SIGABRT, &old_action, nullptr), 0);

    static int crash_v1 = 0;
    static int crash_v2 = 0;
    static int report_v1 = 0;
    static int report_v2 = 0;
    static int term_v1 = 0;
    static int term_v2 = 0;

    // Install crash and termination handlers first (as `Runtime` does).
    FuzzTestSignalHandlerConfig config1 = {};
    config1.on_crash = [](const char*, size_t, const char*, size_t) {
      ++crash_v1;
    };
    config1.on_crash_report = [](int) { ++report_v1; };
    config1.on_termination_signal = [](int) { ++term_v1; };
    FuzzTestInstallSignalHandlers(&config1);

    // A subsequent call with different callbacks must keep the original crash
    // and crash-report callbacks while superseding the termination callback.
    FuzzTestSignalHandlerConfig config2 = {};
    config2.on_crash = [](const char*, size_t, const char*, size_t) {
      ++crash_v2;
    };
    config2.on_crash_report = [](int) { ++report_v2; };
    config2.on_termination_signal = [](int) { ++term_v2; };
    FuzzTestInstallSignalHandlers(&config2);

    ASSERT_EQ(raise(SIGABRT), 0);
    EXPECT_EQ(crash_v1, 1);
    EXPECT_EQ(crash_v2, 0);
    EXPECT_EQ(report_v1, 1);
    EXPECT_EQ(report_v2, 0);

    ASSERT_EQ(raise(SIGTERM), 0);
    EXPECT_EQ(term_v1, 0);
    EXPECT_EQ(term_v2, 1);
  });
}

TEST(SignalHandlerTest,
     CrashingSignalWaitsForInFlightOnCrashBeforeCrashReport) {
  RunInThreadsafeDeathTest([] {
    unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
    FuzzTestResetCrashState();

    struct sigaction old_action = {};
    old_action.sa_flags = SA_SIGINFO;
    old_action.sa_sigaction = [](int, siginfo_t*, void*) {};
    ASSERT_EQ(sigaction(SIGABRT, &old_action, nullptr), 0);

    static std::atomic<bool> entered_on_crash{false};
    static std::atomic<bool> finished_on_crash{false};
    static std::atomic<bool> saw_finished_in_report{false};
    static std::atomic<int> on_crash_count{0};
    static std::atomic<int> on_report_count{0};

    FuzzTestSignalHandlerConfig config = {};
    config.on_crash = [](const char*, size_t, const char*, size_t) {
      on_crash_count.fetch_add(1, std::memory_order_relaxed);
      entered_on_crash.store(true, std::memory_order_release);
      struct timespec req = {0, 50 * 1000 * 1000};
      while (nanosleep(&req, &req) == -1 && errno == EINTR) {
      }
      finished_on_crash.store(true, std::memory_order_release);
    };
    config.on_crash_report = [](int) {
      saw_finished_in_report.store(
          finished_on_crash.load(std::memory_order_acquire),
          std::memory_order_release);
      on_report_count.fetch_add(1, std::memory_order_relaxed);
    };
    FuzzTestInstallSignalHandlers(&config);

    std::thread signal_thread([] {
      while (!entered_on_crash.load(std::memory_order_acquire)) {
        std::this_thread::yield();
      }
      ASSERT_EQ(raise(SIGABRT), 0);
    });
    ASSERT_TRUE(FuzzTestReportCrash("CHECK", 5, "CHECK:foo", 9));
    signal_thread.join();

    EXPECT_EQ(on_crash_count.load(std::memory_order_relaxed), 1);
    EXPECT_EQ(on_report_count.load(std::memory_order_relaxed), 1);
    EXPECT_TRUE(saw_finished_in_report.load(std::memory_order_acquire));
  });
}

TEST(SignalHandlerTest, ReRaisesWithDefaultActionWhenNoPreviousHandler) {
  RunInThreadsafeDeathTest(
      [] {
        unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
        FuzzTestResetCrashState();

        struct sigaction dfl = {};
        dfl.sa_handler = SIG_DFL;
        ASSERT_EQ(sigaction(SIGABRT, &dfl, nullptr), 0);

        FuzzTestSignalHandlerConfig config = {};
        config.on_crash = [](const char* crash_type, size_t crash_type_size,
                             const char*, size_t) {
          constexpr char kPrefix[] = "on_crash:";
          (void)write(STDERR_FILENO, kPrefix, sizeof(kPrefix) - 1);
          if (crash_type != nullptr) {
            (void)write(STDERR_FILENO, crash_type, crash_type_size);
          }
          (void)write(STDERR_FILENO, "\n", 1);
        };
        FuzzTestInstallSignalHandlers(&config);

        raise(SIGABRT);
      },
      KilledBySignal(SIGABRT), HasSubstr("on_crash:SIGABRT"));
}

#if defined(__linux__)
TEST(SignalHandlerTest, NonCrashingSigtrapChainsWithoutInvokingCrashCallbacks) {
  RunInThreadsafeDeathTest([] {
    unsetenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
    FuzzTestResetCrashState();

    static int callback_count = 0;
    static int old_sigtrap_count = 0;
    struct sigaction old_sigtrap = {};
    old_sigtrap.sa_flags = SA_SIGINFO;
    old_sigtrap.sa_sigaction = [](int, siginfo_t*, void*) {
      ++old_sigtrap_count;
    };
    ASSERT_EQ(sigaction(SIGTRAP, &old_sigtrap, nullptr), 0);

    FuzzTestSignalHandlerConfig config = {};
    config.on_crash = [](const char*, size_t, const char*, size_t) {
      ++callback_count;
    };
    config.on_crash_report = [](int) { ++callback_count; };
    FuzzTestInstallSignalHandlers(&config);

    constexpr int kTrapPerf = 6;
    siginfo_t sigtrap_info = {};
    sigtrap_info.si_signo = SIGTRAP;
    sigtrap_info.si_code = kTrapPerf;
    ASSERT_EQ(syscall(SYS_rt_tgsigqueueinfo, getpid(), syscall(SYS_gettid),
                      SIGTRAP, &sigtrap_info),
              0);
    EXPECT_EQ(callback_count, 0);
    EXPECT_EQ(old_sigtrap_count, 1);
  });
}
#endif  // defined(__linux__)

#endif  // defined(__linux__) || defined(__APPLE__)

}  // namespace
}  // namespace fuzztest::internal
