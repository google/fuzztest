// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "./fuzztest/internal/runtime.h"

#if defined(__linux__)
#include <signal.h>
#include <sys/syscall.h>
#endif
#if defined(__linux__) || defined(__APPLE__)
#include <unistd.h>

#include <cerrno>
#endif

#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <thread>  // NOLINT(build/c++11)
#include <tuple>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/base/attributes.h"
#include "absl/base/optimization.h"
#include "absl/cleanup/cleanup.h"
#include "absl/status/statusor.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/time/time.h"
#include "absl/types/span.h"
#include "./common/temp_dir.h"
#include "./fuzztest/domain_core.h"
#include "./framework_shared/crash_reporting.h"
#include "./fuzztest/internal/configuration.h"
#include "./fuzztest/internal/flag_name.h"
#include "./fuzztest/internal/io.h"
#include "./fuzztest/internal/logging.h"
#include "./fuzztest/internal/test_protobuf.pb.h"

extern "C" void __sanitizer_report_error_summary(const char* error_summary);

namespace test_app {

// Reports a sanitizer error with `crash_type` to the sanitizer error summary
// hook, which pushes the crash to `Runtime` via `on_crash`.
ABSL_ATTRIBUTE_NOINLINE void LeafSanitizerCrash(absl::string_view crash_type) {
  const std::string error_summary =
      absl::StrCat("SUMMARY: AddressSanitizer: ", crash_type);
  __sanitizer_report_error_summary(error_summary.c_str());
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
}

ABSL_ATTRIBUTE_NOINLINE void CallerSanitizerCrash(
    absl::string_view crash_type) {
  LeafSanitizerCrash(crash_type);
  ABSL_BLOCK_TAIL_CALL_OPTIMIZATION();
}

}  // namespace test_app

namespace fuzztest::internal {
namespace {

#if defined(__linux__) || defined(__APPLE__)
using ::testing::AllOf;
using ::testing::HasSubstr;
using ::testing::Not;
#endif
using ::testing::IsEmpty;
using ::testing::SizeIs;

#if defined(__linux__)
TEST(HandleCrashTest, NonCrashingSigtrapDoesNotSetCrashType) {
  if (FuzzTestIsSignalHandlerDisabled("SIGTRAP", sizeof("SIGTRAP") - 1)) {
    GTEST_SKIP() << "SIGTRAP handler is disabled";
  }
  const auto test_body = [] {
    static int old_sigtrap_count = 0;
    old_sigtrap_count = 0;
    struct sigaction old_sigtrap = {};
    old_sigtrap.sa_sigaction = [](int, siginfo_t*, void*) {
      ++old_sigtrap_count;
    };
    old_sigtrap.sa_flags = SA_SIGINFO;
    struct sigaction previous_sigtrap = {};
    ASSERT_EQ(sigaction(SIGTRAP, &old_sigtrap, &previous_sigtrap), 0);

    auto& runtime = Runtime::instance();
    FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
    Configuration configuration;
    std::tuple args(17, std::string("ABC"));
    const RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
    UntypedDomain domain = TupleOf(Arbitrary<int>(), Arbitrary<std::string>());
    GenericDomainCorpusType generic_args(
        std::in_place_type<std::tuple<int, std::string>>, args);
    Runtime::Args debug_args{generic_args, domain};
    runtime.SetRunMode(RunMode::kFuzz);
    runtime.SetCurrentTest(&test, &configuration);
    runtime.SetCurrentArgs(&debug_args);
    runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });

    struct sigaction current_sigtrap = {};
    ASSERT_EQ(sigaction(SIGTRAP, nullptr, &current_sigtrap), 0);
    ASSERT_NE(current_sigtrap.sa_sigaction, old_sigtrap.sa_sigaction);

    siginfo_t sigtrap_info = {};
    sigtrap_info.si_signo = SIGTRAP;
    sigtrap_info.si_code = SI_TIMER;
    ASSERT_EQ(syscall(SYS_rt_tgsigqueueinfo, getpid(), syscall(SYS_gettid),
                      SIGTRAP, &sigtrap_info),
              0);
    EXPECT_EQ(old_sigtrap_count, 1);

    runtime.SetCrashTypeIfUnset("Custom crash type");
    auto seen_crash_type = std::make_shared<std::string>();
    runtime.RegisterCrashMetadataListener(
        [seen_crash_type](absl::string_view crash_type,
                          absl::Span<const std::string>) {
          *seen_crash_type = std::string(crash_type);
        });
    std::string report;
    runtime.PrintReport(&report, /*is_fatal=*/true);
    EXPECT_EQ(*seen_crash_type, "Custom crash type");

    runtime.DisableReporter();
    runtime.ResetCrashType();
    runtime.UnsetCurrentArgs();
    runtime.SetCurrentTest(nullptr, nullptr);
    runtime.SetRunMode(RunMode::kUnitTest);
    ASSERT_EQ(sigaction(SIGTRAP, &previous_sigtrap, nullptr), 0);
  };

  const std::string previous_death_test_style =
      GTEST_FLAG_GET(death_test_style);
  GTEST_FLAG_SET(death_test_style, "threadsafe");
  EXPECT_EXIT(
      {
        testing::UnitTest::GetInstance()->listeners().SuppressEventForwarding(
            false);
        test_body();
        std::_Exit(testing::Test::HasFailure() ? 1 : 0);
      },
      ::testing::ExitedWithCode(0), "");
  GTEST_FLAG_SET(death_test_style, previous_death_test_style);
}
#endif

#if defined(__linux__) || defined(__APPLE__)
TEST(HandleCrashTest, PrintReportOnDefaultSinkAfterRestoreTargetStderr) {
  const auto test_body = [] {
    SilenceTargetStdoutAndStderr();

    auto& runtime = Runtime::instance();
    FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
    Configuration configuration;
    std::tuple args(17, std::string("ABC"));
    const RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
    UntypedDomain domain = TupleOf(Arbitrary<int>(), Arbitrary<std::string>());
    GenericDomainCorpusType generic_args(
        std::in_place_type<std::tuple<int, std::string>>, args);
    Runtime::Args debug_args{generic_args, domain};
    runtime.SetRunMode(RunMode::kFuzz);
    runtime.SetCurrentTest(&test, &configuration);
    runtime.SetCurrentArgs(&debug_args);
    runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });

    RestoreTargetStdoutAndStderr();
    runtime.PrintReportOnDefaultSink(/*is_fatal=*/true);
    std::_Exit(0);
  };

  const std::string previous_death_test_style =
      GTEST_FLAG_GET(death_test_style);
  GTEST_FLAG_SET(death_test_style, "threadsafe");
  EXPECT_EXIT(test_body(), ::testing::ExitedWithCode(0), "=== BUG FOUND!");
  GTEST_FLAG_SET(death_test_style, previous_death_test_style);
}

TEST(HandleCrashTest, RestoreTargetStderrKeepsDupFdAndPriorFileValid) {
  const auto test_body = [] {
    // Restoring before silencing is a no-op.
    RestoreTargetStdoutAndStderr();
    EXPECT_EQ(GetStderr(), stderr);
    EXPECT_EQ(GetStderrFd(), STDERR_FILENO);

    SilenceTargetStdoutAndStderr();
    FILE* const prior_silenced_stderr = GetStderr();
    const int dup_fd = GetStderrFdDup();
    ASSERT_NE(prior_silenced_stderr, nullptr);
    ASSERT_NE(prior_silenced_stderr, stderr);
    ASSERT_NE(dup_fd, -1);
    EXPECT_EQ(GetStderrFd(), dup_fd);

    RestoreTargetStdoutAndStderr();
    EXPECT_EQ(GetStderr(), stderr);
    EXPECT_EQ(GetStderrFd(), STDERR_FILENO);

    // Writing to a previously fetched GetStderr() FILE* and to GetStderrFdDup()
    // must remain valid after RestoreTargetStdoutAndStderr().
    EXPECT_GT(fprintf(prior_silenced_stderr, "from_prior_file\n"), 0);
    constexpr absl::string_view kDupMsg = "from_dup_fd\n";
    EXPECT_EQ(write(dup_fd, kDupMsg.data(), kDupMsg.size()),
              static_cast<ssize_t>(kDupMsg.size()));

    // Repeated silence/restore cycles must continue working without closed fds,
    // actually suppressing and restoring STDERR_FILENO while preserving errno.
    SilenceTargetStdoutAndStderr();
    EXPECT_EQ(GetStderr(), prior_silenced_stderr);
    EXPECT_EQ(GetStderrFd(), dup_fd);
    EXPECT_GT(fprintf(stderr, "suppressed_while_silenced\n"), 0);
    errno = ENOENT;
    RestoreTargetStdoutAndStderr();
    EXPECT_EQ(errno, ENOENT);
    // Redundant restore is also a no-op and preserves errno.
    errno = EAGAIN;
    RestoreTargetStdoutAndStderr();
    EXPECT_EQ(errno, EAGAIN);
    EXPECT_EQ(GetStderr(), stderr);
    EXPECT_EQ(GetStderrFd(), STDERR_FILENO);
    EXPECT_GT(fprintf(stderr, "from_restored_stderr\n"), 0);
  };

  const std::string previous_death_test_style =
      GTEST_FLAG_GET(death_test_style);
  GTEST_FLAG_SET(death_test_style, "threadsafe");
  EXPECT_EXIT(
      {
        testing::UnitTest::GetInstance()->listeners().SuppressEventForwarding(
            false);
        test_body();
        std::_Exit(testing::Test::HasFailure() ? 1 : 0);
      },
      ::testing::ExitedWithCode(0),
      AllOf(HasSubstr("from_prior_file"), HasSubstr("from_dup_fd"),
            HasSubstr("from_restored_stderr"),
            Not(HasSubstr("suppressed_while_silenced"))));
  GTEST_FLAG_SET(death_test_style, previous_death_test_style);
}

#endif

TEST(OnFailureTest, Output) {
  auto& runtime = Runtime::instance();
  const auto get_failure = [&] {
    std::string s;
    runtime.PrintReport(&s, /*is_fatal=*/true);
    return s;
  };
  // Disabled by default.
  EXPECT_EQ(get_failure(), "");

  FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
  Configuration configuration;
  std::tuple args(17, std::string("ABC"));
  const RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  runtime.SetRunMode(RunMode::kFuzz);
  UntypedDomain domain = TupleOf(Arbitrary<int>(), Arbitrary<std::string>());
  GenericDomainCorpusType generic_args(
      std::in_place_type<std::tuple<int, std::string>>, args);
  Runtime::Args debug_args{generic_args, domain};
  runtime.SetCurrentTest(&test, &configuration);
  runtime.SetCurrentArgs(&debug_args);
  const std::string report = get_failure();

  EXPECT_TRUE(absl::StartsWith(report, R"(
=================================================================
=== Fuzzing stats

Elapsed time: 1.979us
Total runs: 1
Edges covered: 2
Total edges: 3
Corpus size: 4
Max stack used: 5

=================================================================
=== BUG FOUND!

FILE:123: Counterexample found for SUITE_NAME.TEST_NAME.
The test fails with input:
argument 0: 17
argument 1: "ABC"
)"));

  EXPECT_TRUE(absl::StrContains(report, R"(
=================================================================
=== Regression test draft

TEST(SUITE_NAME, TEST_NAMERegression) {
  TEST_NAME(
    17,
    "ABC"
  );
}

Please note that the code generated above is best effort and is intended
to be used as a draft regression test.
For reproducing findings please rely on file based reproduction.

=================================================================
)"));

  runtime.DisableReporter();
  EXPECT_EQ(get_failure(), "");
}

TEST(OnFailureTest, DisablesReporterAfterPrintingReportOnce) {
  auto& runtime = Runtime::instance();
  const auto get_failure = [&] {
    std::string s;
    runtime.PrintReport(&s, /*is_fatal=*/true);
    return s;
  };

  FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
  Configuration configuration;
  std::tuple args(17, std::string("ABC"));
  const RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
  UntypedDomain domain = TupleOf(Arbitrary<int>(), Arbitrary<std::string>());
  GenericDomainCorpusType generic_args(
      std::in_place_type<std::tuple<int, std::string>>, args);
  Runtime::Args debug_args{generic_args, domain};
  runtime.SetRunMode(RunMode::kFuzz);
  runtime.SetCurrentTest(&test, &configuration);
  runtime.SetCurrentArgs(&debug_args);
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });

  auto crash_metadata_listener_calls = std::make_shared<int>(0);
  runtime.RegisterCrashMetadataListener(
      [crash_metadata_listener_calls](absl::string_view,
                                      absl::Span<const std::string>) {
        ++*crash_metadata_listener_calls;
      });

  EXPECT_NE(get_failure(), "");
  EXPECT_EQ(*crash_metadata_listener_calls, 1);

  // Once a report is printed, subsequent PrintReport calls in the same
  // EnableReporter session must not emit a duplicate report.
  EXPECT_EQ(get_failure(), "");
  EXPECT_EQ(*crash_metadata_listener_calls, 1);

  // Re-enabling the reporter allows printing again, once.
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  EXPECT_NE(get_failure(), "");
  EXPECT_EQ(*crash_metadata_listener_calls, 2);
  EXPECT_EQ(get_failure(), "");
  EXPECT_EQ(*crash_metadata_listener_calls, 2);

  runtime.UnsetCurrentArgs();
  runtime.SetCurrentTest(nullptr, nullptr);
  runtime.SetRunMode(RunMode::kUnitTest);
}

TEST(OnFailureTest, CrashMetadataListenerReceivesDescriptionAndSignature) {
  auto& runtime = Runtime::instance();
  auto received = std::make_shared<std::pair<std::string, std::string>>();
  runtime.RegisterCrashMetadataListener(
      [received](absl::string_view description, absl::string_view signature) {
        *received = {std::string(description), std::string(signature)};
      });
  // Legacy listeners only receive the first line of the description.
  auto legacy_received = std::make_shared<std::string>();
  runtime.RegisterCrashMetadataListener(
      [legacy_received](absl::string_view crash_type,
                        absl::Span<const std::string> /*stack_frames*/) {
        *legacy_received = std::string(crash_type);
      });

  FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
  Configuration configuration;
  std::tuple args(17);
  const RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
  const auto enable_reporter = [&] {
    runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  };
  enable_reporter();
  runtime.SetRunMode(RunMode::kFuzz);
  UntypedDomain domain = TupleOf(Arbitrary<int>());
  GenericDomainCorpusType generic_args(std::in_place_type<std::tuple<int>>,
                                       args);
  Runtime::Args debug_args{generic_args, domain};
  runtime.SetCurrentTest(&test, &configuration);
  runtime.SetCurrentArgs(&debug_args);

  const auto trigger_report = [&] {
    std::string unused;
    runtime.PrintReport(&unused, /*is_fatal=*/true);
  };

  // Both crash_type_ and crash_signature_ are unset.
  EXPECT_EQ(runtime.crash_type(), std::nullopt);
  trigger_report();
  EXPECT_EQ(received->first, "Generic crash");
  EXPECT_EQ(received->second, "Generic crash");

  // crash_type_ is set, crash_signature_ is unset (defaults to crash_type_).
  enable_reporter();
  runtime.SetCrashTypeIfUnset("SIGSEGV");
  runtime.SetCrashTypeIfUnset("ignored");
  EXPECT_EQ(runtime.crash_type(), "SIGSEGV");
  trigger_report();
  EXPECT_EQ(received->first, "SIGSEGV\nCRASH_SIGNATURE=SIGSEGV");
  EXPECT_EQ(received->second, "SIGSEGV");
  EXPECT_EQ(*legacy_received, "SIGSEGV");

  // crash_signature_ is explicitly set.
  enable_reporter();
  EXPECT_TRUE(
      runtime.SetCrashMetadataIfUnset("SIGSEGV", "SIGSEGV Foo bar.cc:10:5"));
  EXPECT_FALSE(runtime.SetCrashMetadataIfUnset("ignored", "ignored"));
  trigger_report();
  EXPECT_EQ(received->first,
            "SIGSEGV\n"
            "CRASH_SIGNATURE=SIGSEGV Foo bar.cc:10:5");
  EXPECT_EQ(received->second, "SIGSEGV Foo bar.cc:10:5");

  // Setup failure (current_args_ == nullptr) prefixes both description and
  // signature.
  enable_reporter();
  EXPECT_TRUE(
      runtime.SetCrashMetadataIfUnset("SIGSEGV", "SIGSEGV Foo bar.cc:10:5"));
  runtime.UnsetCurrentArgs();
  trigger_report();
  EXPECT_EQ(received->first,
            "SETUP FAILURE: SIGSEGV\n"
            "CRASH_SIGNATURE=SIGSEGV Foo bar.cc:10:5");
  EXPECT_EQ(received->second, "SETUP FAILURE: SIGSEGV Foo bar.cc:10:5");
  EXPECT_EQ(*legacy_received, "SETUP FAILURE: SIGSEGV");

  // ResetCrashType() resets both crash_type_ and crash_signature_.
  runtime.SetCurrentArgs(&debug_args);
  runtime.ResetCrashType();
  EXPECT_EQ(runtime.crash_type(), std::nullopt);
  EXPECT_EQ(runtime.crash_signature(), std::nullopt);
  enable_reporter();
  trigger_report();
  EXPECT_EQ(received->first, "Generic crash");
  EXPECT_EQ(received->second, "Generic crash");
  enable_reporter();

  // The sanitizer error summary callback formats crash_signature_ with the top
  // application stack frames.
  test_app::CallerSanitizerCrash("heap-use-after-free");
  test_app::CallerSanitizerCrash("ignored");
  EXPECT_EQ(runtime.crash_type(), "heap-use-after-free");
  trigger_report();
  EXPECT_TRUE(
      absl::StartsWith(received->second,
                       "heap-use-after-free:test_app::LeafSanitizerCrash/"
                       "test_app::CallerSanitizerCrash"))
      << "Actual signature: " << received->second;
  EXPECT_EQ(received->first, absl::StrCat("heap-use-after-free\n"
                                          "CRASH_SIGNATURE=",
                                          received->second));

  runtime.UnsetCurrentArgs();
  runtime.DisableReporter();
}

TEST(CrashMetadataTest, AssertionFailureKeyFormatsSignatureAndPrintsInReport) {
  auto& runtime = Runtime::instance();
  runtime.ResetCrashType();

  auto received = std::make_shared<std::pair<std::string, std::string>>();
  runtime.RegisterCrashMetadataListener(
      [received](absl::string_view description, absl::string_view signature) {
        *received = {std::string(description), std::string(signature)};
      });

  FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
  Configuration configuration;
  std::tuple args(17);
  const RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
  UntypedDomain domain = TupleOf(Arbitrary<int>());
  GenericDomainCorpusType generic_args(std::in_place_type<std::tuple<int>>,
                                       args);
  Runtime::Args debug_args{generic_args, domain};
  runtime.SetRunMode(RunMode::kFuzz);
  runtime.SetCurrentTest(&test, &configuration);
  runtime.SetCurrentArgs(&debug_args);

  // Non-empty assertion failure key (with control char sanitized via
  // `FuzzTestSetPendingAssertionFailureKey`) sets both `crash_signature` and
  // `Assertion failure key:` in the report.
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  constexpr absl::string_view kRawKey = "key\nwith_newline";
  FuzzTestSetPendingAssertionFailureKey(kRawKey.data(), kRawKey.size());
  size_t key_size = 0;
  const char* key_data = FuzzTestGetPendingAssertionFailureKey(&key_size);
  ASSERT_NE(key_data, nullptr);
  ASSERT_TRUE(runtime.RecordAssertionFailure(
      "GoogleTest assertion failure", absl::string_view(key_data, key_size)));
  FuzzTestClearPendingAssertionFailureKey();
  EXPECT_EQ(runtime.assertion_failure_key(), "key_with_newline");
  std::string report;
  runtime.PrintReport(&report, /*is_fatal=*/true);
  EXPECT_EQ(received->first,
            "GoogleTest assertion failure\n"
            "CRASH_SIGNATURE=GoogleTest assertion failure:key_with_newline");
  EXPECT_EQ(received->second, "GoogleTest assertion failure:key_with_newline");
  EXPECT_TRUE(absl::StrContains(report,
                                "FILE:123: Counterexample found for "
                                "SUITE_NAME.TEST_NAME.\n"
                                "Assertion failure key: key_with_newline\n"))
      << report;

  // Empty assertion failure key leaves `assertion_failure_key()` unset and uses
  // `<crash_type>`.
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  ASSERT_TRUE(
      runtime.RecordAssertionFailure("GoogleTest assertion failure", ""));
  EXPECT_EQ(runtime.assertion_failure_key(), std::nullopt);
  report.clear();
  runtime.PrintReport(&report, /*is_fatal=*/true);
  EXPECT_EQ(received->first,
            "GoogleTest assertion failure\n"
            "CRASH_SIGNATURE=GoogleTest assertion failure");
  EXPECT_EQ(received->second, "GoogleTest assertion failure");
  EXPECT_FALSE(absl::StrContains(report, "Assertion failure key:")) << report;

  // Setup failure (`current_args_ == nullptr`) prints `Assertion failure key:`
  // as well.
  runtime.UnsetCurrentArgs();
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  ASSERT_TRUE(runtime.RecordAssertionFailure("GoogleTest assertion failure",
                                             "setup_key"));
  report.clear();
  runtime.PrintReport(&report, /*is_fatal=*/true);
  EXPECT_EQ(received->first,
            "SETUP FAILURE: GoogleTest assertion failure\n"
            "CRASH_SIGNATURE=GoogleTest assertion failure:setup_key");
  EXPECT_EQ(received->second,
            "SETUP FAILURE: GoogleTest assertion failure:setup_key");
  EXPECT_TRUE(absl::StrContains(report, "Assertion failure key: setup_key"))
      << report;

  runtime.ResetCrashType();
  EXPECT_EQ(runtime.assertion_failure_key(), std::nullopt);
  runtime.SetCurrentTest(nullptr, nullptr);
  runtime.SetRunMode(RunMode::kUnitTest);
  runtime.DisableReporter();
}

TEST(CrashMetadataTest,
     ConcurrentAssertionFailureKeysKeepCrashTypeAndSignatureConsistent) {
  auto& runtime = Runtime::instance();
  runtime.ResetCrashType();
  std::vector<std::thread> threads;
  threads.reserve(8);
  for (int i = 0; i < 8; ++i) {
    threads.emplace_back([&runtime, i] {
      const std::string crash_type = absl::StrCat("type_", i);
      const std::string key = absl::StrCat("key_", i);
      FuzzTestSetPendingAssertionFailureKey(key.data(), key.size());
      size_t consumed_size = 0;
      const char* consumed_data =
          FuzzTestGetPendingAssertionFailureKey(&consumed_size);
      ASSERT_NE(consumed_data, nullptr);
      const absl::string_view consumed(consumed_data, consumed_size);
      EXPECT_EQ(consumed, key);
      runtime.RecordAssertionFailure(crash_type, consumed);
      FuzzTestClearPendingAssertionFailureKey();
    });
  }
  for (std::thread& thread : threads) thread.join();

  const std::optional<absl::string_view> crash_type = runtime.crash_type();
  const std::optional<absl::string_view> assertion_failure_key =
      runtime.assertion_failure_key();
  const std::optional<absl::string_view> crash_signature =
      runtime.crash_signature();
  ASSERT_TRUE(crash_type.has_value());
  ASSERT_TRUE(assertion_failure_key.has_value());
  ASSERT_TRUE(crash_signature.has_value());
  // Extract the winning thread index `i` from `type_<i>` and verify both
  // `assertion_failure_key` and `crash_signature` came from the same thread.
  const absl::string_view suffix = crash_type->substr(5);
  EXPECT_EQ(*assertion_failure_key, absl::StrCat("key_", suffix));
  EXPECT_EQ(*crash_signature, absl::StrCat(*crash_type, ":key_", suffix));
  runtime.ResetCrashType();
}

TEST(OnFailureTest, RecordOrDiffReproductionOutput) {
  auto& runtime = Runtime::instance();
  FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
  Configuration configuration;
  configuration.corpus_database = "/path/to/corpus_db";
  configuration.workdir_root = "/path/to/workdir";
  std::tuple args(17, std::string("ABC"));
  const RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
  UntypedDomain domain = TupleOf(Arbitrary<int>(), Arbitrary<std::string>());
  GenericDomainCorpusType generic_args(
      std::in_place_type<std::tuple<int, std::string>>, args);
  Runtime::Args debug_args{generic_args, domain};

  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  runtime.SetRunMode(RunMode::kFuzz);
  runtime.SetCurrentTest(&test, &configuration);
  runtime.SetCurrentArgs(&debug_args);

  // Validate-mode mismatch report.
  runtime.EnableDiffMode(DiffMode::kValidate);
  runtime.BeginDiffInput(/*expected_container=*/std::nullopt,
                         /*unparsable=*/false);
  ::testing::internal::CaptureStderr();
  runtime.ReportDiffFailure("RecordOrDiff mismatch", /*is_mismatch=*/true);
  const std::string validate_report = ::testing::internal::GetCapturedStderr();
  EXPECT_TRUE(
      absl::StrContains(validate_report, "=== RecordOrDiff reproduction"))
      << validate_report;
  EXPECT_TRUE(absl::StrContains(
      validate_report,
      absl::StrCat("This finding is a RecordOrDiff mismatch. It reproduces "
                   "only with\n--",
                   FUZZTEST_FLAG_PREFIX, "diff against the same baseline.")))
      << validate_report;
  EXPECT_TRUE(absl::StrContains(
      validate_report,
      absl::StrCat("Re-run with: --", FUZZTEST_FLAG_PREFIX,
                   "diff=SUITE_NAME.TEST_NAME --", FUZZTEST_FLAG_PREFIX,
                   "corpus_database=/path/to/corpus_db --",
                   FUZZTEST_FLAG_PREFIX, "workdir_root=/path/to/workdir\n")))
      << validate_report;
  EXPECT_FALSE(absl::StrContains(validate_report, "=== Regression test draft"))
      << validate_report;

  // Record-mode usage error report (re-enable reporter since DisableDiffMode
  // clears per-session diff state).
  runtime.DisableDiffMode();
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  runtime.EnableDiffMode(DiffMode::kRecord);
  runtime.BeginDiffInput(/*expected_container=*/std::nullopt,
                         /*unparsable=*/false);
  ::testing::internal::CaptureStderr();
  runtime.ReportDiffFailure("RecordOrDiff usage error", /*is_mismatch=*/false);
  const std::string record_report = ::testing::internal::GetCapturedStderr();
  EXPECT_TRUE(absl::StrContains(
      record_report,
      absl::StrCat("This finding is a RecordOrDiff error. It reproduces only "
                   "with\n--",
                   FUZZTEST_FLAG_PREFIX, "record.")))
      << record_report;
  EXPECT_TRUE(absl::StrContains(
      record_report,
      absl::StrCat("Re-run with: --", FUZZTEST_FLAG_PREFIX,
                   "record=SUITE_NAME.TEST_NAME --", FUZZTEST_FLAG_PREFIX,
                   "corpus_database=/path/to/corpus_db --",
                   FUZZTEST_FLAG_PREFIX, "workdir_root=/path/to/workdir\n")))
      << record_report;

  // Empty workdir_root omits --workdir_root=.
  configuration.workdir_root.clear();
  runtime.DisableDiffMode();
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  runtime.EnableDiffMode(DiffMode::kValidate);
  runtime.BeginDiffInput(/*expected_container=*/std::nullopt,
                         /*unparsable=*/false);
  ::testing::internal::CaptureStderr();
  runtime.ReportDiffFailure("RecordOrDiff mismatch", /*is_mismatch=*/true);
  const std::string no_workdir_report =
      ::testing::internal::GetCapturedStderr();
  EXPECT_TRUE(absl::StrContains(
      no_workdir_report,
      absl::StrCat("Re-run with: --", FUZZTEST_FLAG_PREFIX,
                   "diff=SUITE_NAME.TEST_NAME --", FUZZTEST_FLAG_PREFIX,
                   "corpus_database=/path/to/corpus_db\n")))
      << no_workdir_report;
  EXPECT_FALSE(absl::StrContains(no_workdir_report, "workdir_root="))
      << no_workdir_report;

  // First-writer-wins: a second ReportDiffUsageError call in the same input is
  // ignored without printing a second message.
  runtime.DisableDiffMode();
  runtime.ResetCrashType();
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  runtime.EnableDiffMode(DiffMode::kRecord);
  runtime.BeginDiffInput(/*expected_container=*/std::nullopt,
                         /*unparsable=*/false);
  ::testing::internal::CaptureStderr();
  runtime.ReportDiffUsageError("first usage error", "first crash type");
  runtime.ReportDiffUsageError("second usage error", "second crash type");
  const std::string usage_report = ::testing::internal::GetCapturedStderr();
  EXPECT_TRUE(absl::StrContains(usage_report, "first usage error"))
      << usage_report;
  EXPECT_FALSE(absl::StrContains(usage_report, "second usage error"))
      << usage_report;
  EXPECT_EQ(runtime.crash_type(), "first crash type");

  runtime.DisableDiffMode();
  runtime.DisableReporter();
  runtime.ResetCrashType();
  runtime.SetExternalFailureDetected(false);
  runtime.UnsetCurrentArgs();
  runtime.SetCurrentTest(nullptr, nullptr);
  runtime.SetRunMode(RunMode::kUnitTest);
}

TEST(CrashMetadataTest, FormatCrashMetadataMatchesPrintReport) {
  auto& runtime = Runtime::instance();
  auto received = std::make_shared<std::pair<std::string, std::string>>();
  runtime.RegisterCrashMetadataListener(
      [received](absl::string_view description, absl::string_view signature) {
        *received = {std::string(description), std::string(signature)};
      });

  FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
  Configuration configuration;
  std::tuple args(17);
  const RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
  UntypedDomain domain = TupleOf(Arbitrary<int>());
  GenericDomainCorpusType generic_args(std::in_place_type<std::tuple<int>>,
                                       args);
  Runtime::Args debug_args{generic_args, domain};
  runtime.SetRunMode(RunMode::kFuzz);
  runtime.SetCurrentTest(&test, &configuration);
  absl::Cleanup restore_runtime = [&runtime] {
    runtime.UnsetCurrentArgs();
    runtime.DisableReporter();
    runtime.ResetCrashType();
    runtime.SetCurrentTest(nullptr, nullptr);
    runtime.SetRunMode(RunMode::kUnitTest);
  };

  auto check_matches_print_report =
      [&](bool is_setup_failure, std::optional<absl::string_view> crash_type,
          std::optional<absl::string_view> crash_signature,
          absl::string_view expected_description,
          absl::string_view expected_signature) {
        if (is_setup_failure) {
          runtime.UnsetCurrentArgs();
        } else {
          runtime.SetCurrentArgs(&debug_args);
        }
        runtime.EnableReporter(&stats,
                               [] { return absl::FromUnixNanos(1979); });
        if (crash_type.has_value()) {
          ASSERT_TRUE(runtime.SetCrashMetadataIfUnset(
              *crash_type, crash_signature.value_or("")));
        } else {
          ASSERT_FALSE(crash_signature.has_value());
        }
        std::pair<std::string, std::string> formatted;
        runtime.FormatCrashMetadata(
            is_setup_failure, [&formatted](absl::string_view description,
                                           absl::string_view signature) {
              formatted = {std::string(description), std::string(signature)};
            });
        received->first.clear();
        received->second.clear();
        std::string report;
        runtime.PrintReport(&report, /*is_fatal=*/false);
        EXPECT_EQ(formatted, *received);
        EXPECT_EQ(formatted.first, expected_description);
        EXPECT_EQ(formatted.second, expected_signature);
      };

  check_matches_print_report(/*is_setup_failure=*/false, std::nullopt,
                             std::nullopt, "Generic crash", "Generic crash");
  check_matches_print_report(/*is_setup_failure=*/true, std::nullopt,
                             std::nullopt, "SETUP FAILURE: Generic crash",
                             "SETUP FAILURE: Generic crash");
  check_matches_print_report(
      /*is_setup_failure=*/false, "Remote crash", std::nullopt,
      "Remote crash\nCRASH_SIGNATURE=Remote crash", "Remote crash");
  check_matches_print_report(
      /*is_setup_failure=*/false, "Remote crash", "Remote crash:foo",
      "Remote crash\nCRASH_SIGNATURE=Remote crash:foo", "Remote crash:foo");
  check_matches_print_report(
      /*is_setup_failure=*/true, "Remote crash", "Remote crash:foo",
      "SETUP FAILURE: Remote crash\nCRASH_SIGNATURE=Remote crash:foo",
      "SETUP FAILURE: Remote crash:foo");
}

TEST(CrashMetadataTest,
     ConcurrentSetCrashMetadataAndSanitizerCrashKeepMetadataConsistent) {
  auto& runtime = Runtime::instance();
  FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
  Configuration configuration;
  const RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
  runtime.SetRunMode(RunMode::kFuzz);
  runtime.SetCurrentTest(&test, &configuration);
  absl::Cleanup restore_runtime = [&runtime] {
    runtime.DisableReporter();
    runtime.ResetCrashType();
    runtime.SetCurrentTest(nullptr, nullptr);
    runtime.SetRunMode(RunMode::kUnitTest);
  };
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });

  for (int iter = 0; iter < 50; ++iter) {
    runtime.ResetCrashType();
    std::atomic<int> manual_wins{0};
    std::atomic<bool> observed_mismatch{false};
    std::atomic<bool> writers_done{false};

    std::vector<std::thread> writers;
    std::vector<std::thread> readers;
    writers.reserve(4);
    readers.reserve(2);
    for (int i = 0; i < 2; ++i) {
      writers.emplace_back([&runtime, &manual_wins] {
        if (runtime.SetCrashMetadataIfUnset("Manual crash",
                                            "Manual crash:custom", "custom")) {
          manual_wins.fetch_add(1, std::memory_order_relaxed);
        }
      });
      writers.emplace_back(
          [] { test_app::CallerSanitizerCrash("heap-use-after-free"); });
      readers.emplace_back([&runtime, &observed_mismatch, &writers_done] {
        while (!writers_done.load(std::memory_order_acquire)) {
          const std::optional<absl::string_view> type = runtime.crash_type();
          if (!type.has_value()) {
            std::this_thread::yield();
            continue;
          }
          const std::optional<absl::string_view> sig =
              runtime.crash_signature();
          const bool valid_manual =
              *type == "Manual crash" && sig == "Manual crash:custom";
          const bool valid_sanitizer =
              *type == "heap-use-after-free" && sig.has_value() &&
              absl::StartsWith(*sig,
                               "heap-use-after-free:test_app::"
                               "LeafSanitizerCrash/"
                               "test_app::CallerSanitizerCrash");
          if (!valid_manual && !valid_sanitizer) {
            observed_mismatch.store(true, std::memory_order_relaxed);
          }
          break;
        }
      });
    }
    for (std::thread& t : writers) t.join();
    writers_done.store(true, std::memory_order_release);
    for (std::thread& t : readers) t.join();

    EXPECT_FALSE(observed_mismatch.load(std::memory_order_relaxed));
    const std::optional<absl::string_view> final_type = runtime.crash_type();
    const std::optional<absl::string_view> final_sig =
        runtime.crash_signature();
    ASSERT_TRUE(final_type.has_value());
    ASSERT_TRUE(final_sig.has_value());
    if (*final_type == "Manual crash") {
      EXPECT_EQ(manual_wins.load(std::memory_order_relaxed), 1);
      EXPECT_EQ(*final_sig, "Manual crash:custom");
      EXPECT_EQ(runtime.assertion_failure_key(), "custom");
    } else {
      EXPECT_EQ(manual_wins.load(std::memory_order_relaxed), 0);
      EXPECT_EQ(*final_type, "heap-use-after-free");
      EXPECT_TRUE(
          absl::StartsWith(*final_sig,
                           "heap-use-after-free:test_app::LeafSanitizerCrash/"
                           "test_app::CallerSanitizerCrash"))
          << *final_sig;
      EXPECT_EQ(runtime.assertion_failure_key(), std::nullopt);
    }
  }
}

#if defined(__linux__) || defined(__APPLE__)
TEST(OnFailureTest,
     FatalReportDumpsDeferredReproducerAfterNonFatalInProcessReport) {
  auto& runtime = Runtime::instance();
  FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
  Configuration configuration;
  std::tuple args(17);
  const RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
  UntypedDomain domain = TupleOf(Arbitrary<int>());
  GenericDomainCorpusType generic_args(std::in_place_type<std::tuple<int>>,
                                       args);
  Runtime::Args debug_args{generic_args, domain};

  TempDir repro_dir("fatal_report_repro");
  const char* prev_repro_dir = std::getenv("FUZZTEST_REPRODUCERS_OUT_DIR");
  const std::optional<std::string> saved_repro_dir =
      prev_repro_dir != nullptr ? std::optional<std::string>(prev_repro_dir)
                                : std::nullopt;
  absl::Cleanup restore_state = [&runtime, saved_repro_dir] {
    runtime.UnsetCurrentArgs();
    runtime.SetRunningInProcessWorker(false);
    runtime.DisableReporter();
    runtime.SetCurrentTest(nullptr, nullptr);
    if (saved_repro_dir.has_value()) {
      setenv("FUZZTEST_REPRODUCERS_OUT_DIR", saved_repro_dir->c_str(),
             /*overwrite=*/1);
    } else {
      unsetenv("FUZZTEST_REPRODUCERS_OUT_DIR");
    }
  };
  ASSERT_EQ(setenv("FUZZTEST_REPRODUCERS_OUT_DIR", repro_dir.path().c_str(),
                   /*overwrite=*/1),
            0);

  runtime.SetRunMode(RunMode::kUnitTest);
  runtime.SetRunningInProcessWorker(true);
  runtime.SetCurrentTest(&test, &configuration);
  runtime.SetCurrentArgs(&debug_args);
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });

  std::string non_fatal_report;
  runtime.PrintReport(&non_fatal_report, /*is_fatal=*/false);
  EXPECT_TRUE(absl::StrContains(non_fatal_report, "=== BUG FOUND!"))
      << non_fatal_report;
  EXPECT_FALSE(
      absl::StrContains(non_fatal_report, "Reproducer file was dumped at:"))
      << non_fatal_report;
  EXPECT_THAT(ReadFileOrDirectory(repro_dir.path().c_str()), IsEmpty());

  std::string fatal_report;
  runtime.PrintReport(&fatal_report, /*is_fatal=*/true);
  EXPECT_FALSE(absl::StrContains(fatal_report, "=== BUG FOUND!"))
      << fatal_report;
  EXPECT_TRUE(absl::StrContains(fatal_report, "Reproducer file was dumped at:"))
      << fatal_report;
  EXPECT_THAT(ReadFileOrDirectory(repro_dir.path().c_str()), SizeIs(1));

  // A subsequent fatal report on the same input does not dump a second time.
  std::string second_fatal_report;
  runtime.PrintReport(&second_fatal_report, /*is_fatal=*/true);
  EXPECT_TRUE(second_fatal_report.empty()) << second_fatal_report;
  EXPECT_THAT(ReadFileOrDirectory(repro_dir.path().c_str()), SizeIs(1));

  // Without a configured reproducer output directory, a deferred fatal report
  // does not print a stray separator.
  const char* prev_undeclared_dir = std::getenv("TEST_UNDECLARED_OUTPUTS_DIR");
  const std::optional<std::string> saved_undeclared_dir =
      prev_undeclared_dir != nullptr
          ? std::optional<std::string>(prev_undeclared_dir)
          : std::nullopt;
  absl::Cleanup restore_undeclared = [saved_undeclared_dir] {
    if (saved_undeclared_dir.has_value()) {
      setenv("TEST_UNDECLARED_OUTPUTS_DIR", saved_undeclared_dir->c_str(),
             /*overwrite=*/1);
    } else {
      unsetenv("TEST_UNDECLARED_OUTPUTS_DIR");
    }
  };
  unsetenv("FUZZTEST_REPRODUCERS_OUT_DIR");
  unsetenv("TEST_UNDECLARED_OUTPUTS_DIR");
  runtime.EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  std::string no_dir_non_fatal_report;
  runtime.PrintReport(&no_dir_non_fatal_report, /*is_fatal=*/false);
  std::string no_dir_fatal_report;
  runtime.PrintReport(&no_dir_fatal_report, /*is_fatal=*/true);
  EXPECT_TRUE(no_dir_fatal_report.empty()) << no_dir_fatal_report;
}
#endif  // defined(__linux__) || defined(__APPLE__)

TEST(RegressionTestNameForCrashingInputTest,
     ReturnsRegressionTestNameForValidInputFilename) {
  const absl::StatusOr<std::string> regression_test_name =
      RegressionTestNameForCrashingInput("MySuite.MyTest",
                                         "/path/to/bug_id-crash_sig-input_sig");
  ASSERT_TRUE(regression_test_name.ok());
  EXPECT_EQ(*regression_test_name, "MySuite.MyTest/Regression/bug_id");
}

TEST(RegressionTestNameForCrashingInputTest,
     ReturnsErrorForInvalidInputFilename) {
  const absl::StatusOr<std::string> regression_test_name =
      RegressionTestNameForCrashingInput("MySuite.MyTest",
                                         "single_dash-is_invalid");
  EXPECT_FALSE(regression_test_name.ok());
}

}  // namespace
}  // namespace fuzztest::internal
