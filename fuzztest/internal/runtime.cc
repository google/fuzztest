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

#if !defined(_WIN32) && !defined(__Fuchsia__)
#define FUZZTEST_HAS_RUSAGE
#include <sys/resource.h>
#endif

#include <signal.h>

#if defined(__linux__) || defined(__APPLE__)
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <sys/syscall.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>  // NOLINT
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <thread>  // NOLINT
#include <utility>
#include <vector>

#include "absl/base/log_severity.h"
#include "absl/base/no_destructor.h"
#include "absl/container/flat_hash_set.h"
#include "absl/functional/bind_front.h"
#include "absl/functional/function_ref.h"
#include "absl/log/log_entry.h"
#include "absl/log/log_sink.h"
#include "absl/log/log_sink_registry.h"
#include "absl/random/bit_gen_ref.h"
#include "absl/random/discrete_distribution.h"
#include "absl/random/random.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/match.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_format.h"
#include "absl/strings/str_join.h"
#include "absl/strings/str_replace.h"
#include "absl/strings/str_split.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "absl/types/span.h"
#include "./common/bazel.h"
#include "./common/crashing_input_filename.h"
#include "./common/hash.h"
#include "./common/logging.h"
#include "./framework_shared/crash_reporting.h"
#include "./fuzztest/internal/configuration.h"
#include "./fuzztest/internal/corpus_database.h"
#include "./fuzztest/internal/coverage.h"
#include "./fuzztest/internal/domains/mutation_metadata.h"
#include "./fuzztest/internal/fixture_driver.h"
#include "./fuzztest/internal/flag_name.h"
#include "./fuzztest/internal/io.h"
#include "./fuzztest/internal/logging.h"
#include "./fuzztest/internal/printer.h"
#include "./fuzztest/internal/serialization.h"
#include "./fuzztest/internal/status.h"

#if defined(ADDRESS_SANITIZER) || defined(MEMORY_SANITIZER) || \
    defined(THREAD_SANITIZER)
#define FUZZTEST_HAS_SANITIZER
#include <sanitizer/common_interface_defs.h>
#endif

#ifndef TRAP_PERF
inline constexpr int TRAP_PERF = 6;
#endif

namespace fuzztest::internal {
namespace {

using ::fuzztest::domain_implementor::MutationMetadata;
using ::fuzztest::domain_implementor::PrintMode;
using ::fuzztest::domain_implementor::RawSink;

constexpr size_t kValueMaxPrintLength = 2048;
constexpr absl::string_view kTrimIndicator = " ...<value too long>";
constexpr absl::string_view kReproducerDirName = "fuzztest_repro";

// Returns a reproduction command for replaying
// `configuration.crashing_input_to_reproduce` or `reproducer_path` from a
// command line, using the `configuration.reproduction_command_template`.
std::string GetReproductionCommand(const Configuration* configuration,
                                   absl::string_view reproducer_path,
                                   absl::string_view test_name) {
  const bool is_reproducer_in_corpus_db =
      configuration && configuration->crashing_input_to_reproduce;
  FUZZTEST_CHECK(!reproducer_path.empty() || is_reproducer_in_corpus_db);
  if (!configuration || !configuration->reproduction_command_template) {
    absl::string_view reproducer =
        is_reproducer_in_corpus_db ? *configuration->crashing_input_to_reproduce
                                   : reproducer_path;
    return absl::StrFormat(
        "Replay by adding:\n\n"
        "--test_filter=%s "
        "--test_env=FUZZTEST_REPLAY=%s\n\n"
        "after `bazel test` in your original invocation.\n",
        test_name, reproducer);
  }
  const std::string command_template =
      *configuration->reproduction_command_template;
  FUZZTEST_CHECK(absl::StrContains(command_template, kTestFilterPlaceholder));
  FUZZTEST_CHECK(absl::StrContains(command_template, kExtraArgsPlaceholder));
  if (is_reproducer_in_corpus_db) {
    absl::string_view corpus_db = configuration->corpus_database;
    auto test_srcdir = absl::NullSafeStringView(getenv("TEST_SRCDIR"));
    if (!test_srcdir.empty()) {
      const std::string prefix = absl::StrCat(test_srcdir, "/");
      absl::ConsumePrefix(&corpus_db, prefix);
    }
    std::vector<std::string> extra_args = {absl::StrCat(
        "--test_arg=--", FUZZTEST_FLAG_PREFIX, "corpus_database=", corpus_db)};
    const absl::StatusOr<std::string> test_filter =
        RegressionTestNameForCrashingInput(
            test_name, *configuration->crashing_input_to_reproduce);
    FUZZTEST_CHECK(test_filter.ok());
    return absl::StrReplaceAll(
        command_template,
        {{kTestFilterPlaceholder, *test_filter},
         {kExtraArgsPlaceholder, absl::StrJoin(extra_args, " ")}});
  } else {
    return absl::StrReplaceAll(
        command_template,
        {{kTestFilterPlaceholder, test_name},
         {kExtraArgsPlaceholder,
          absl::StrCat("--test_env=FUZZTEST_REPLAY=", reproducer_path,
                       " --test_strategy=local --test_output=streamed")}});
  }
}

void PrintReproductionInstructionsForUndeclaredOutputs(
    RawSink out, absl::string_view test_name,
    absl::string_view reproducer_path) {
  absl::string_view file_name = Basename(reproducer_path);
  absl::Format(out,
               "Reproducer file was dumped under "
               "TEST_UNDECLARED_OUTPUTS_DIR.\n");
  absl::Format(out,
               "Make a copy of it with:\n\n"
               "mkdir -p /tmp/%s && \\\ncp -f %s /tmp/%s/%s\n\n",
               kReproducerDirName, reproducer_path, kReproducerDirName,
               file_name);
}

absl::string_view GetSeparator() {
  return "\n================================================================="
         "\n";
}

class SignalSafeBufferWriter {
 public:
  explicit SignalSafeBufferWriter(absl::Span<char> buffer) : buffer_(buffer) {}

  void Append(absl::string_view str) {
    if (size_ >= buffer_.size() || str.empty()) return;
    const size_t to_copy = std::min(str.size(), buffer_.size() - size_);
    std::memcpy(buffer_.data() + size_, str.data(), to_copy);
    size_ += to_copy;
  }

  absl::string_view GetView() const {
    return absl::string_view(buffer_.data(), size_);
  }

 private:
  absl::Span<char> buffer_;
  size_t size_ = 0;
};

class FuzzTestFatalLogSink : public absl::LogSink {
 public:
  void Send(const absl::LogEntry& entry) override {
    if (entry.log_severity() != absl::LogSeverity::kFatal) return;
    Runtime& runtime = Runtime::instance();
    if (runtime.reporter_enabled()) {
      const bool is_check =
          absl::StartsWith(entry.text_message(), "Check failed: ");
      const absl::string_view crash_type = is_check ? "CHECK" : "LOG(FATAL)";
      // Only compute the signature if this call set the crash type, so that
      // both describe the same crash.
      if (runtime.SetCrashTypeIfUnset(crash_type)) {
        size_t key_size = 0;
        if (const char* key_data =
                FuzzTestGetPendingAssertionFailureKey(&key_size);
            key_data != nullptr) {
          runtime.SetAssertionCrashSignatureIfUnset(
              crash_type, absl::string_view(key_data, key_size));
        } else {
          runtime.SetStackCrashSignatureIfUnset(crash_type);
        }
      }
    }
    FuzzTestClearPendingAssertionFailureKey();
  }
};

}  // namespace

ReproducerOutputLocation GetReproducerOutputLocation(bool is_fatal) {
#ifdef FUZZTEST_USE_CENTIPEDE
  if (std::getenv("CENTIPEDE_RUNNER_FLAGS") != nullptr) {
    return ReproducerOutputLocation{
        "", ReproducerOutputLocation::Type::kReportToController};
  }
#endif
  if (!is_fatal && Runtime::instance().running_in_process_worker()) {
    return ReproducerOutputLocation{
        "", ReproducerOutputLocation::Type::kReportToController};
  }
  auto env = absl::NullSafeStringView(getenv("FUZZTEST_REPRODUCERS_OUT_DIR"));
  if (!env.empty()) {
    return ReproducerOutputLocation{
        std::string(env), ReproducerOutputLocation::Type::kUserSpecified};
  }
  env = absl::NullSafeStringView(getenv("TEST_UNDECLARED_OUTPUTS_DIR"));
  if (!env.empty()) {
    auto path = std::filesystem::path(std::string(env)) /
                std::string(kReproducerDirName);
    return ReproducerOutputLocation{
        path.string(), ReproducerOutputLocation::Type::kTestUndeclaredOutputs};
  }
  return ReproducerOutputLocation{"",
                                  ReproducerOutputLocation::Type::kUnspecified};
}

void PrintReproducerIfRequested(RawSink out, const FuzzTest& test,
                                const Configuration* configuration,
                                std::string reproducer_path) {
  const bool is_reproducer_in_corpus_db =
      configuration && configuration->crashing_input_to_reproduce;
  if (!is_reproducer_in_corpus_db) {
    if (reproducer_path.empty()) {
      return;
    }
  }
  if (configuration && configuration->reproduction_command_template) {
    absl::Format(out, "%s=== Reproduction command\n\n", GetSeparator());
  } else {
    absl::Format(out, "%s=== Reproducer\n\n", GetSeparator());
  }
  const std::string test_name =
      absl::StrCat(test.suite_name(), ".", test.test_name());
  if (!is_reproducer_in_corpus_db) {
    const auto out_location = GetReproducerOutputLocation(/*is_fatal=*/true);
    switch (out_location.type) {
      case ReproducerOutputLocation::Type::kUserSpecified:
        absl::Format(out, "Reproducer file was dumped at:\n%s\n",
                     reproducer_path);
        break;
      case ReproducerOutputLocation::Type::kTestUndeclaredOutputs:
        PrintReproductionInstructionsForUndeclaredOutputs(out, test_name,
                                                          reproducer_path);
        reproducer_path = absl::StrCat("/tmp/", kReproducerDirName, "/",
                                       Basename(reproducer_path));
        break;
      default:
        FUZZTEST_LOG(FATAL) << "unsupported reproducer output location type "
                               "to print reproduction command for";
    }
  }
  absl::Format(
      out, "%s\n\n",
      GetReproductionCommand(configuration, reproducer_path, test_name));
}

void (*crash_handler_hook)();

Runtime::Runtime() {
  static absl::NoDestructor<FuzzTestFatalLogSink> fatal_log_sink;
  absl::AddLogSink(fatal_log_sink.get());
  FuzzTestSetSanitizerErrorSummaryCallback([](const char* crash_type_data,
                                              size_t crash_type_size) {
    const absl::string_view crash_type(crash_type_data, crash_type_size);
    Runtime& runtime = Runtime::instance();
    // Only compute the signature if this call set the crash type, so that
    // both describe the same crash.
    if (runtime.SetCrashTypeIfUnset(crash_type)) {
      runtime.crash_signature_.SetIfUnsetWith(
          [crash_type](absl::Span<char> out) {
            return FuzzTestComputeSanitizerCrashSignature(
                crash_type.data(), crash_type.size(), out.data(), out.size());
          });
    }
  });
  if (const char* crash_metadata_path =
          std::getenv("FUZZTEST_CRASH_METADATA_PATH");
      crash_metadata_path != nullptr) {
    RegisterCrashMetadataListener(
        [=](absl::string_view description, absl::string_view /*signature*/) {
          WriteFile(crash_metadata_path, description);
        });
  }
}

#if defined(__linux__) || defined(__APPLE__)
uintptr_t GetCurrentThreadIdForCrashHandling() {
#if defined(__linux__)
  return static_cast<uintptr_t>(syscall(SYS_gettid));
#else
  return reinterpret_cast<uintptr_t>(pthread_self());
#endif
}

// Sleeps for `duration`, resuming if interrupted by a signal.
// Async-signal-safe.
static void SleepForCrashHandling(absl::Duration duration) {
  struct timespec remaining = absl::ToTimespec(duration);
  while (nanosleep(&remaining, &remaining) == -1 && errno == EINTR) {
  }
}
#else
uintptr_t GetCurrentThreadIdForCrashHandling() { return 0; }
#endif  // __linux__ || __APPLE__

void Runtime::SetAssertionCrashSignatureIfUnset(
    absl::string_view crash_type, absl::string_view assertion_failure_key) {
  crash_signature_.SetIfUnsetWith([&](absl::Span<char> out) {
    SignalSafeBufferWriter writer(out);
    writer.Append(crash_type);
    if (!assertion_failure_key.empty()) {
      writer.Append(":");
      writer.Append(assertion_failure_key);
      assertion_failure_key_.SetIfUnset(assertion_failure_key);
    }
    return writer.GetView().size();
  });
}

void Runtime::ResetCrashType() {
  FuzzTestClearAllPendingAssertionFailureKeys();
  // If a thread (e.g., one that failed non-fatally during a previous input) is
  // still computing the crash signature, keep the crash type as well, so that
  // the type and signature stay consistent.
  if (crash_signature_.is_being_written()) return;
  crash_type_.Reset();
  crash_signature_.Reset();
  assertion_failure_key_.Reset();
}

void Runtime::SetStackCrashSignatureIfUnset(absl::string_view crash_type,
                                            const void* ucontext) {
  crash_signature_.SetIfUnsetWith([&](absl::Span<char> out) {
    return FuzzTestComputeStackCrashSignature(
        crash_type.data(), crash_type.size(), ucontext, out.data(), out.size());
  });
}

void Runtime::WaitWhileCrashSignatureIsWrittenByAnotherThread() const {
#if defined(__linux__) || defined(__APPLE__)
  constexpr absl::Duration kPollInterval = absl::Milliseconds(1);
  constexpr int kMaxPolls = 3000;  // 3 seconds.
  for (int i = 0; i < kMaxPolls && crash_signature_.is_being_written(); ++i) {
    if (crash_signature_.is_being_written_by_current_thread()) return;
    SleepForCrashHandling(kPollInterval);
  }
#endif
}

// TODO(lszekeres): Return absl::StatusOr when WriteDataToDir returns StatusOr.
std::string Runtime::DumpReproducer(bool is_fatal) const {
  const auto out_location = GetReproducerOutputLocation(is_fatal);
  if (out_location.type == ReproducerOutputLocation::Type::kUnspecified) {
    absl::FPrintF(GetStderr(),
                  "[.] No reproducer output location specified - not writing "
                  "the reproducer file.\n");
    return "";
  }
  if (out_location.type ==
      ReproducerOutputLocation::Type::kReportToController) {
    absl::FPrintF(GetStderr(),
                  "[.] Reproducer will be reported to the FuzzTest controller "
                  "- not writing the reproducer file.\n");
    return "";
  }
  FUZZTEST_CHECK(!out_location.dir_path.empty())
      << "Reproducer output directory must not be empty if "
         "not reporting to controller.";
  const std::string content = SerializeIRObject(
      current_args_->domain.SerializeCorpus(current_args_->corpus_value));
  std::string path = WriteDataToDir(content, out_location.dir_path);
  if (path.empty()) {
    absl::FPrintF(GetStderr(), "[!] Failed to write reproducer file!\n");
  }
  return path;
}

void Runtime::PrintFinalStats(RawSink out) const {
  absl::Format(out, "%s=== Fuzzing stats\n\n", GetSeparator());

  const absl::Duration fuzzing_time = clock_fn_() - stats_->start_time;
  absl::Format(out, "Elapsed time: %s\n", absl::FormatDuration(fuzzing_time));
  absl::Format(out, "Total runs: %d\n", stats_->runs);
#ifndef FUZZTEST_USE_CENTIPEDE
  absl::Format(out, "Edges covered: %d\n", stats_->edges_covered);
  absl::Format(out, "Total edges: %d\n", stats_->total_edges);
  absl::Format(out, "Corpus size: %d\n", stats_->useful_inputs);
  absl::Format(out, "Max stack used: %d\n", stats_->max_stack_used);
#endif
}

void Runtime::FormatCrashMetadata(bool is_setup_failure,
                                  CrashMetadataListenerRef callback) const {
  const std::optional<absl::string_view> crash_type = this->crash_type();
  const absl::string_view resolved_crash_type =
      crash_type.value_or("Generic crash");
  const absl::string_view raw_signature =
      crash_signature().value_or(resolved_crash_type);
  const absl::string_view prefix = is_setup_failure ? "SETUP FAILURE: " : "";

  char description_buffer[2048];
  const size_t description_size = FuzzTestFormatCrashDescription(
      prefix.data(), prefix.size(), resolved_crash_type.data(),
      resolved_crash_type.size(), raw_signature.data(),
      crash_type.has_value() ? raw_signature.size() : 0, description_buffer,
      sizeof(description_buffer));

  char signature_buffer[1024];
  SignalSafeBufferWriter signature_writer(signature_buffer);
  signature_writer.Append(prefix);
  signature_writer.Append(raw_signature);

  callback(absl::string_view(description_buffer, description_size),
           signature_writer.GetView());
}

void Runtime::PrintReport(RawSink out, bool is_fatal) {
  // We don't want to try and print a fuzz report when we are not running a fuzz
  // test, even if we got a crash.
  if (!reporter_enabled_.exchange(false)) {
    // If a non-fatal report earlier in this input deferred dumping the
    // reproducer to the in-process controller, a subsequent fatal crash will
    // terminate the process before the controller can export it, so dump it
    // now.
    if (is_fatal && current_args_ != nullptr &&
        deferred_in_process_reproducer_dump_.exchange(
            false, std::memory_order_acq_rel)) {
      const std::string reproducer_path = DumpReproducer(/*is_fatal=*/true);
      if (!reproducer_path.empty() &&
          !(current_configuration_ &&
            current_configuration_->crashing_input_to_reproduce)) {
        PrintReproducerIfRequested(out, *current_test_, current_configuration_,
                                   reproducer_path);
        absl::Format(out, "%s", GetSeparator());
      }
    }
    return;
  }
  if (!is_fatal && running_in_process_worker_ && current_args_ != nullptr) {
    deferred_in_process_reproducer_dump_.store(true, std::memory_order_release);
  }

  if (auto* coverage = GetExecutionCoverage()) {
    // Turn off tracing to avoid having the report trigger more problems during
    // tracing, potentially leading to stack overflow.
    coverage->SetIsTracing(false);
  }

  if (crash_handler_hook) crash_handler_hook();

  if (!crash_metadata_listeners_.empty()) {
    FormatCrashMetadata(
        /*is_setup_failure=*/current_args_ == nullptr ||
            diff_failure_report_.load(std::memory_order_acquire) ==
                DiffReportKind::kError,
        [this](absl::string_view description, absl::string_view signature) {
          for (CrashMetadataListenerRef listener : crash_metadata_listeners_) {
            listener(description, signature);
          }
        });
  }

  if (run_mode() != RunMode::kUnitTest) {
    PrintFinalStats(out);
  }

  if (current_args_ != nullptr) {
    absl::Format(out, "%s=== BUG FOUND!\n\n", GetSeparator());
    absl::Format(out, "%s:%d: Counterexample found for %s.%s.\n",
                 current_test_->file(), current_test_->line(),
                 current_test_->suite_name(), current_test_->test_name());
    if (const std::optional<absl::string_view> key = assertion_failure_key();
        key.has_value()) {
      absl::Format(out, "Assertion failure key: %s\n", *key);
    }
    auto printer = current_args_->domain.GetPrinter();
    printer.PrintFormattedAggregateValue(
        current_args_->corpus_value, out, PrintMode::kHumanReadable,
        /*prefix=*/"The test fails with input:", /*suffix=*/"\n",
        /*element_formatter=*/
        [](RawSink out, size_t idx, absl::string_view element) {
          bool trim = element.size() > kValueMaxPrintLength;
          absl::Format(out, "\nargument %d: %s%s", idx,
                       trim ? element.substr(0, kValueMaxPrintLength) : element,
                       trim ? kTrimIndicator : "");
        });

    const DiffReportKind diff_report_kind =
        diff_failure_report_.load(std::memory_order_acquire);
    if (diff_report_kind != DiffReportKind::kNone) {
      const DiffMode active_diff_mode = diff_mode();
      const absl::string_view mode_flag =
          active_diff_mode == DiffMode::kRecord ? "record" : "diff";
      // A RecordOrDiff finding reproduces only in corpus replay with
      // --record/--diff, so the regression test draft and the reproducer would
      // mislead.
      absl::Format(out, "%s=== RecordOrDiff reproduction\n\n", GetSeparator());
      absl::Format(
          out,
          "This finding is a RecordOrDiff %s. It reproduces only with\n"
          "--%s%s%s. A regression test or a\n"
          "FUZZTEST_REPLAY reproducer does not reproduce it, because "
          "RecordOrDiff is a no-op there.\n",
          diff_report_kind == DiffReportKind::kMismatch ? "mismatch" : "error",
          FUZZTEST_FLAG_PREFIX, mode_flag,
          active_diff_mode == DiffMode::kValidate ? " against the same baseline"
                                                  : "");
      const absl::string_view corpus_database =
          current_configuration_ != nullptr
              ? absl::string_view(current_configuration_->corpus_database)
              : "";
      const absl::string_view workdir_root =
          current_configuration_ != nullptr
              ? absl::string_view(current_configuration_->workdir_root)
              : "";
      absl::Format(out, "Re-run with: --%s%s=%s.%s --%scorpus_database=%s",
                   FUZZTEST_FLAG_PREFIX, mode_flag, current_test_->suite_name(),
                   current_test_->test_name(), FUZZTEST_FLAG_PREFIX,
                   corpus_database);
      if (!workdir_root.empty()) {
        absl::Format(out, " --%sworkdir_root=%s", FUZZTEST_FLAG_PREFIX,
                     workdir_root);
      }
      absl::Format(out, "\n%s", GetSeparator());
      return;
    }
    // A failure other than a RecordOrDiff finding in the diff mode: say how it
    // relates to the baseline, since recording stores a baseline exactly for
    // the inputs that complete.
    switch (diff_input_baseline_.load(std::memory_order_relaxed)) {
      case DiffInputBaseline::kPresent:
        absl::Format(out,
                     "%s=== RecordOrDiff divergence\n\n"
                     "This input completed when the baseline was recorded and "
                     "fails now.\n",
                     GetSeparator());
        break;
      case DiffInputBaseline::kMissing:
        absl::Format(out,
                     "%s=== RecordOrDiff note\n\n"
                     "This input has no baseline: it failed or was not "
                     "executed when the baseline\nwas recorded, so this "
                     "failure is likely not a divergence.\n",
                     GetSeparator());
        break;
      case DiffInputBaseline::kNotApplicable:
        break;
    }
    // There doesn't seem to be a good way to generate a reproducer test when
    // the test uses a fixture (see b/241271658).
    if (!current_test_->uses_fixture()) {
      absl::Format(out, "%s=== Regression test draft\n\n", GetSeparator());

      absl::Format(out, "TEST(%1$s, %2$sRegression) {\n  %2$s(\n",
                   current_test_->suite_name(), current_test_->test_name());
      printer.PrintFormattedAggregateValue(
          current_args_->corpus_value, out, PrintMode::kSourceCode,
          /*prefix=*/"", /*suffix=*/"",
          /*element_formatter=*/
          [](RawSink out, size_t idx, absl::string_view element) {
            if (idx != 0) absl::Format(out, ",\n");
            bool trim = element.size() > kValueMaxPrintLength;
            absl::Format(
                out, "    %s%s",
                trim ? element.substr(0, kValueMaxPrintLength) : element,
                trim ? kTrimIndicator : "");
          });
      absl::Format(out, "\n  );\n");
      absl::Format(out, "}\n");

      absl::Format(out,
                   "\nPlease note that the code generated above is best effort "
                   "and is intended\n"
                   "to be used as a draft regression test.\n"
                   "For reproducing findings please rely on file based "
                   "reproduction.\n");
    }
    const std::string reproducer_path = DumpReproducer(is_fatal);
    PrintReproducerIfRequested(out, *current_test_, current_configuration_,
                               reproducer_path);
  } else {
    absl::Format(out, "%s=== SETUP FAILURE!\n\n", GetSeparator());
    absl::Format(out, "%s:%d: There was a problem with %s.%s.",
                 current_test_->file(), current_test_->line(),
                 current_test_->suite_name(), current_test_->test_name());
    if (const std::optional<absl::string_view> key = assertion_failure_key();
        key.has_value()) {
      absl::Format(out, "\nAssertion failure key: %s", *key);
    }
    if (test_abort_message != nullptr) {
      absl::Format(out, "%s", *test_abort_message);
    }
  }
  absl::Format(out, "%s", GetSeparator());
}

#ifndef FUZZTEST_USE_CENTIPEDE

class Runtime::Watchdog {
 public:
  explicit Watchdog(Runtime& runtime) : runtime_{runtime} {
    watchdog_thread_ =
        std::thread(absl::bind_front(&Runtime::Watchdog::WatchdogLoop, this));
    while (!watchdog_thread_started_) std::this_thread::yield();
  }

  ~Watchdog() {
    stop_requested_ = true;
    watchdog_thread_.join();
  }

 private:
  void WatchdogLoop() {
    watchdog_thread_started_ = true;
    while (!stop_requested_) {
      runtime_.CheckWatchdogLimits();
      runtime_.watchdog_spinlock_.Lock();
      if (runtime_.watchdog_limit_exceeded_) {
        runtime_.watchdog_spinlock_.Unlock();
        break;
      }
      runtime_.watchdog_spinlock_.Unlock();
      absl::SleepFor(absl::Seconds(1));
    }
  }

  std::atomic<bool> watchdog_thread_started_ = false;
  std::atomic<bool> stop_requested_ = false;
  std::thread watchdog_thread_;
  Runtime& runtime_;
};

#else  // FUZZTEST_USE_CENTIPEDE

// Centipede runner has its own watchdog.
class Runtime::Watchdog {
 public:
  explicit Watchdog(Runtime&) {}
};

#endif  // FUZZTEST_USE_CENTIPEDE

Runtime::Watchdog Runtime::CreateWatchdog() { return Watchdog{*this}; }

void Runtime::Spinlock::Lock() {
  while (locked_.test_and_set(std::memory_order_acq_rel)) {
    std::this_thread::yield();
  }
}

void Runtime::Spinlock::Unlock() { locked_.clear(std::memory_order_release); }

static size_t GetPeakRSSBytes() {
#ifndef FUZZTEST_HAS_RUSAGE
  return 0;
#else
  struct rusage usage = {};
  if (getrusage(RUSAGE_SELF, &usage) != 0) return 0;
#ifdef __APPLE__
  // On MacOS, ru_maxrss is in bytes.
  return usage.ru_maxrss;
#else
  // On Linux, ru_maxrss is in KiB.
  return usage.ru_maxrss * 1024;
#endif
#endif
}

void Runtime::CheckWatchdogLimits() {
  // Centipede runner has its own watchdog.
#ifndef FUZZTEST_USE_CENTIPEDE
  watchdog_spinlock_.Lock();
  if (current_configuration_ == nullptr || !test_iteration_started_ ||
      watchdog_limit_exceeded_) {
    watchdog_spinlock_.Unlock();
    return;
  }
  const absl::Duration run_duration =
      clock_fn_() - current_iteration_start_time_;
  if (current_configuration_->time_limit_per_input > absl::ZeroDuration() &&
      run_duration > current_configuration_->time_limit_per_input) {
    absl::FPrintF(
        GetStderr(), "[!] Per-input timeout exceeded: %s > %s - aborting\n",
        absl::FormatDuration(run_duration),
        absl::FormatDuration(current_configuration_->time_limit_per_input));
    watchdog_limit_exceeded_ = true;
    watchdog_spinlock_.Unlock();
    std::abort();
  }
  const size_t rss_usage = GetPeakRSSBytes();
  if (current_configuration_->rss_limit > 0 &&
      rss_usage > current_configuration_->rss_limit) {
    absl::FPrintF(GetStderr(),
                  "[!] RSS limit exceeded: %zu > %zu (bytes) - aborting\n",
                  rss_usage, current_configuration_->rss_limit);
    watchdog_limit_exceeded_ = true;
    watchdog_spinlock_.Unlock();
    std::abort();
  }
  watchdog_spinlock_.Unlock();
#endif  // FUZZTEST_USE_CENTIPEDE
}

void Runtime::SetCurrentTest(const FuzzTest* test,
                             const Configuration* configuration) {
  FUZZTEST_CHECK((test != nullptr) == (configuration != nullptr));
  current_test_ = test;
  current_configuration_ = configuration;
  if (configuration == nullptr) return;
  if (const auto test_time_limit = configuration->GetTimeLimitPerTest();
      test_time_limit < absl::InfiniteDuration()) {
    const absl::Status has_enough_time =
        fuzztest::internal::VerifyBazelHasEnoughTimeToRunTest(
            creation_time_, test_time_limit, test_counter_,
            configuration->fuzz_tests.size());
    FUZZTEST_PRECONDITION(has_enough_time.ok())
        << "Not enough time for running the fuzz test " << test->full_name()
        << " for " << test_time_limit << ": " << has_enough_time;
  }
  ++test_counter_;
}

void Runtime::OnTestIterationStart(const absl::Time& start_time) {
  watchdog_spinlock_.Lock();
  current_iteration_start_time_ = start_time;
  test_iteration_started_ = true;
  watchdog_spinlock_.Unlock();
}

void Runtime::OnTestIterationEnd() {
  CheckWatchdogLimits();
  watchdog_spinlock_.Lock();
  test_iteration_started_ = false;
  watchdog_spinlock_.Unlock();
}

bool IsSignalHandlerDisabled(absl::string_view signame) {
  const char* disabled = std::getenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
  if (disabled == nullptr) {
    return false;
  }
  for (absl::string_view name : absl::StrSplit(disabled, ',')) {
    if (name == signame) {
      return true;
    }
  }
  return false;
}

#if defined(__linux__) || defined(__APPLE__)

struct OldSignalHandler {
  int signum;
  absl::string_view signame;
  struct sigaction action;
};

struct StderrSink {
  friend void AbslFormatFlush(StderrSink*, absl::string_view v) {
    const int saved_errno = errno;
    const int fd = GetStderrFd();
    if (fd >= 0) {
      while (!v.empty()) {
        const ssize_t r = write(fd, v.data(), v.size());
        if (r > 0) {
          v.remove_prefix(static_cast<size_t>(r));
          continue;
        }
        if (r == -1 && errno == EINTR) continue;
        break;
      }
    }
    errno = saved_errno;
  }
};
static StderrSink stderr_sink;

static OldSignalHandler crash_handlers[] = {
    {SIGILL, "SIGILL"}, {SIGFPE, "SIGFPE"},   {SIGSEGV, "SIGSEGV"},
    {SIGBUS, "SIGBUS"}, {SIGTRAP, "SIGTRAP"}, {SIGABRT, "SIGABRT"}};

static OldSignalHandler termination_handlers[] = {
    {SIGHUP, "SIGHUP"}, {SIGINT, "SIGINT"}, {SIGTERM, "SIGTERM"}};

static bool HasCustomHandler(const struct sigaction& sigaction) {
  return (sigaction.sa_flags & SA_SIGINFO) ? sigaction.sa_sigaction != nullptr
                                           : (sigaction.sa_handler != nullptr &&
                                              sigaction.sa_handler != SIG_DFL &&
                                              sigaction.sa_handler != SIG_IGN);
}

// The thread currently handling a crash in `HandleCrash`, or 0 if none.
static std::atomic<uintptr_t> crash_handling_thread = 0;

// How long a thread that crashes while another thread is already handling a
// crash waits for that thread to terminate the process.
constexpr absl::Duration kMaxWaitForOtherCrashHandler = absl::Seconds(3);

static void HandleCrash(int signum, siginfo_t* info, void* ucontext) {
  // Find the old signal handler.
  auto it =
      std::find_if(std::begin(crash_handlers), std::end(crash_handlers),
                   [signum](const auto& h) { return h.signum == signum; });
  if (it == std::end(crash_handlers)) {
    // signum should never be SIGABRT at this point, but branching on it for
    // sanity.
    absl::Format(&stderr_sink,
                 "[!] HandleCrash called for non-crashing signal %d. This "
                 "indicates an internal bug! %s",
                 signum, signum == SIGABRT ? "Exiting" : "Aborting");
    if (signum == SIGABRT)
      std::_Exit(1);
    else
      std::abort();
  }
  Runtime& runtime = Runtime::instance();
  const bool has_old_handler = HasCustomHandler(it->action);
  bool is_first_crash_handler = false;
  // SIGTRAP generated by perf_event_open(sigtrap=1) may be used by
  // debugging/analysis tools, so don't consider these as a crash.
  if (!has_old_handler || signum != SIGTRAP ||
      (info->si_code != TRAP_PERF && info->si_code != SI_TIMER)) {
    const uintptr_t this_thread = GetCurrentThreadIdForCrashHandling();
    uintptr_t handling_thread = 0;
    is_first_crash_handler = crash_handling_thread.compare_exchange_strong(
        handling_thread, this_thread, std::memory_order_acq_rel);
    if (!is_first_crash_handler && handling_thread != this_thread) {
      // Another thread is already handling a crash, and will terminate the
      // process after reporting it. Racing it could report an incomplete crash
      // (e.g., without the stack signature it is still computing), so give it
      // time to finish, like absl's failure signal handler does. If it doesn't
      // terminate the process in time, report this crash ourselves.
      SleepForCrashHandling(kMaxWaitForOtherCrashHandler);
    }
    // Only compute the signature if this call set the crash type, so that both
    // describe the same crash. This also preserves crash types set before the
    // signal (e.g., `GoogleTest assertion failure`).
    if (runtime.SetCrashTypeIfUnset(it->signame)) {
      runtime.SetStackCrashSignatureIfUnset(it->signame, ucontext);
    } else {
      // The crash type was set elsewhere, e.g., by a CHECK failure on another
      // thread that is still computing its stack signature before aborting.
      // Wait for it, so that we report the complete signature.
      runtime.WaitWhileCrashSignatureIsWrittenByAnotherThread();
    }
    // Dump our info first.
    runtime.PrintReport(&stderr_sink, /*is_fatal=*/true);
    // The old signal handler might print important messages (e.g., strack
    // trace) to the original file descriptors, therefore we restore them before
    // calling them.
    RestoreTargetStdoutAndStderr();
  }
  if (!has_old_handler) {
    // Unblock the signal and invoke the default action if there is no old
    // handler.
    //
    // Note that we treat SIG_IGN as same as SIG_DFL at this point since we
    // already reported the crash - if we wanted to ignore the signal we should
    // return without reporting.
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, signum);
    signal(signum, SIG_DFL);
    pthread_sigmask(SIG_UNBLOCK, &set, nullptr);
    raise(signum);
    absl::Format(&stderr_sink,
                 "[!] The default action of crashing signal %d did not crash - "
                 "aborting",
                 signum);
    // At this point abort should be fine even if signum == SIGABRT.
    std::abort();
  }
  if (it->action.sa_flags & SA_SIGINFO) {
    it->action.sa_sigaction(signum, info, ucontext);
  } else {
    it->action.sa_handler(signum);
  }
  // The old handler returned, so the process continues. Allow other threads to
  // handle future crashes without waiting for this one.
  if (is_first_crash_handler) {
    crash_handling_thread.store(0, std::memory_order_release);
  }
}

static void HandleTermination(int, siginfo_t*, void*) {
  Runtime::instance().SetTerminationRequested();
}

static void SetNewSigAction(int signum, void (*handler)(int, siginfo_t*, void*),
                            struct sigaction* old_sigact) {
  struct sigaction new_sigact = {};
  sigemptyset(&new_sigact.sa_mask);
  new_sigact.sa_sigaction = handler;

  // We make use of the SA_ONSTACK flag so that signal handlers are executed on
  // a separate stack. This is needed to properly handle cases where stack space
  // is limited and the delivery of a signal needs to be properly handled.
  new_sigact.sa_flags = SA_SIGINFO | SA_ONSTACK;

  if (sigaction(signum, &new_sigact, old_sigact) == -1) {
    fprintf(GetStderr(), "Error installing signal handler: %s\n",
            strerror(errno));
    exit(1);
  }
}

void InstallSignalHandlers() {
  [[maybe_unused]] static const bool installed = [] {
#if defined(FUZZTEST_HAS_SANITIZER)
    // An ASan failure might come without a signal.
    // Eg a divide by zero is intercepted by ASan and it terminates the process
    // after printing its output. This handler helps us print our output
    // afterwards.
    __sanitizer_set_death_callback([](auto...) {
      Runtime::instance().PrintReport(&stderr_sink, /*is_fatal=*/true);
    });
#endif

    if (const char* disabled = std::getenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
        disabled != nullptr) {
      absl::FPrintF(GetStderr(), "[*] FUZZTEST_DISABLE_SIGNAL_HANDLERS=%s\n",
                    disabled);
    }

    for (OldSignalHandler& h : crash_handlers) {
      if (IsSignalHandlerDisabled(h.signame)) {
        absl::FPrintF(GetStderr(), "[*] Not installing handlers for: %s\n",
                      h.signame);
        continue;
      }
      SetNewSigAction(h.signum, &HandleCrash, &h.action);
    }

    for (OldSignalHandler& h : termination_handlers) {
      if (IsSignalHandlerDisabled(h.signame)) {
        absl::FPrintF(GetStderr(), "[*] Not installing handlers for: %s\n",
                      h.signame);
        continue;
      }
      SetNewSigAction(h.signum, &HandleTermination, nullptr);
    }
    return true;
  }();
}

void Runtime::PrintFinalStatsOnDefaultSink() const {
  PrintFinalStats(&stderr_sink);
}

void Runtime::PrintReportOnDefaultSink(bool is_fatal) {
  PrintReport(&stderr_sink, is_fatal);
}

#else   // __linux__ || __APPLE__
// TODO(sbenzaquen): We should still install signal handlers in other systems.
void InstallSignalHandlers() {}

void Runtime::PrintFinalStatsOnDefaultSink() const {}

void Runtime::PrintReportOnDefaultSink(bool /*is_fatal*/) {}
#endif  // __linux__ || __APPLE__

void InstallUnexpectedExitHandler() {
#ifndef FUZZTEST_COMPATIBILITY_MODE
  // In compatibility mode we don't install the handler because libFuzzer
  // always explicitly exits, so every run would finish with an unexpected
  // exit.
  // https://github.com/llvm/llvm-project/blob/fa511cde48ea218dadfa8b35658ac06368f34607/compiler-rt/lib/fuzzer/FuzzerDriver.cpp#L930
  [[maybe_unused]] const bool installed = [] {
    std::atexit([] { Runtime::instance().HandleUnexpectedExit(); });
    return true;
  }();
#endif
}

void Runtime::HandleUnexpectedExit() {
  if (!reporter_enabled_) return;
  SetCrashTypeIfUnset("unexpected-exit");
  std::abort();
}

namespace {

constexpr uint64_t kDiffRecordContainerVersion = 1;

std::string TrimDiffValue(absl::string_view value) {
  if (value.size() <= kValueMaxPrintLength) return std::string(value);
  return absl::StrCat(value.substr(0, kValueMaxPrintLength), kTrimIndicator);
}

}  // namespace

std::string EncodeDiffRecordContainer(std::vector<DiffRecord> records) {
  std::sort(records.begin(), records.end(),
            [](const DiffRecord& a, const DiffRecord& b) {
              return a.label < b.label;
            });
  IRObject container;
  auto& subs = container.MutableSubs();
  subs.reserve(2);
  subs.emplace_back(kDiffRecordContainerVersion);
  IRObject list;
  auto& list_subs = list.MutableSubs();
  list_subs.reserve(records.size());
  for (DiffRecord& record : records) {
    IRObject entry;
    auto& entry_subs = entry.MutableSubs();
    entry_subs.reserve(2);
    entry_subs.emplace_back(IRObject::Value(std::move(record.label)));
    entry_subs.emplace_back(IRObject::Value(std::move(record.payload)));
    list_subs.push_back(std::move(entry));
  }
  subs.push_back(std::move(list));
  return SerializeIRObject(container, /*binary_format=*/true);
}

std::optional<std::vector<DiffRecord>> DecodeDiffRecordContainer(
    absl::string_view container) {
  const std::optional<IRObject> obj = ParseIRObject(container);
  if (!obj.has_value()) return std::nullopt;
  const auto subs = obj->Subs();
  if (!subs.has_value() || subs->size() != 2) return std::nullopt;
  const auto version = (*subs)[0].GetScalar<uint64_t>();
  if (!version.has_value() || *version != kDiffRecordContainerVersion) {
    return std::nullopt;
  }
  const auto entries = (*subs)[1].Subs();
  if (!entries.has_value()) return std::nullopt;
  std::vector<DiffRecord> records;
  records.reserve(entries->size());
  for (const IRObject& entry : *entries) {
    const auto entry_subs = entry.Subs();
    if (!entry_subs.has_value() || entry_subs->size() != 2) {
      return std::nullopt;
    }
    const std::optional<absl::string_view> label =
        (*entry_subs)[0].GetScalar<std::string>();
    const std::optional<absl::string_view> payload =
        (*entry_subs)[1].GetScalar<std::string>();
    if (!label.has_value() || !payload.has_value()) return std::nullopt;
    records.push_back({std::string(*label), std::string(*payload)});
  }
  std::sort(records.begin(), records.end(),
            [](const DiffRecord& a, const DiffRecord& b) {
              return a.label < b.label;
            });
  for (size_t i = 1; i < records.size(); ++i) {
    if (records[i - 1].label == records[i].label) return std::nullopt;
  }
  return records;
}

void Runtime::ResetDiffInputState() {
  diff_input_begun_ = false;
  diff_input_baseline_.store(DiffInputBaseline::kNotApplicable,
                             std::memory_order_relaxed);
  diff_input_unparsable_ = false;
  diff_actual_records_.clear();
  diff_expected_records_.reset();
  diff_undecodable_container_size_.reset();
  diff_mismatches_.clear();
  diff_failure_reported_ = false;
}

void Runtime::EnableDiffMode(DiffMode mode) {
  FUZZTEST_CHECK(mode != DiffMode::kNone) << "Invalid diff mode to enable.";
  diff_spinlock_.Lock();
  ResetDiffInputState();
  diff_mode_.store(mode, std::memory_order_release);
  diff_spinlock_.Unlock();
}

void Runtime::DisableDiffMode() {
  diff_mode_.store(DiffMode::kNone, std::memory_order_release);
  diff_failure_report_.store(DiffReportKind::kNone, std::memory_order_relaxed);
  diff_spinlock_.Lock();
  ResetDiffInputState();
  diff_spinlock_.Unlock();
}

void Runtime::BeginDiffInput(std::optional<std::string> expected_container,
                             bool unparsable) {
  std::optional<std::map<std::string, std::string>> expected_records;
  std::optional<size_t> undecodable_container_size;
  if (diff_mode() == DiffMode::kValidate && expected_container.has_value()) {
    std::optional<std::vector<DiffRecord>> records =
        DecodeDiffRecordContainer(*expected_container);
    if (records.has_value()) {
      expected_records.emplace();
      for (DiffRecord& record : *records) {
        expected_records->emplace(std::move(record.label),
                                  std::move(record.payload));
      }
    } else {
      undecodable_container_size = expected_container->size();
    }
  }
  diff_spinlock_.Lock();
  ResetDiffInputState();
  diff_input_begun_ = true;
  const DiffMode mode = diff_mode();
  diff_input_baseline_.store(mode != DiffMode::kValidate || unparsable
                                 ? DiffInputBaseline::kNotApplicable
                             : expected_container.has_value()
                                 ? DiffInputBaseline::kPresent
                                 : DiffInputBaseline::kMissing,
                             std::memory_order_relaxed);
  diff_input_unparsable_ = unparsable;
  if (mode == DiffMode::kValidate) {
    diff_expected_records_ = std::move(expected_records);
    diff_undecodable_container_size_ = undecodable_container_size;
  }
  diff_spinlock_.Unlock();
}

bool Runtime::ShouldSkipDiffCall() const {
  diff_spinlock_.Lock();
  const bool skip =
      !diff_input_begun_ || diff_input_unparsable_ || diff_failure_reported_;
  diff_spinlock_.Unlock();
  return skip;
}

Runtime::DiffCallDisposition Runtime::BeginDiffCall(const std::string& label) {
  DiffCallDisposition disposition;
  diff_spinlock_.Lock();
  if (!diff_input_begun_ || diff_input_unparsable_ || diff_failure_reported_) {
    diff_spinlock_.Unlock();
    return disposition;
  }
  if (!diff_actual_records_.emplace(label, "").second) {
    disposition.kind = DiffCallDisposition::Kind::kDuplicateLabel;
    diff_spinlock_.Unlock();
    return disposition;
  }
  if (diff_mode() == DiffMode::kRecord) {
    disposition.kind = DiffCallDisposition::Kind::kRecord;
    diff_spinlock_.Unlock();
    return disposition;
  }
  if (!diff_expected_records_.has_value()) {
    disposition.kind = DiffCallDisposition::Kind::kValidateNoBaseline;
    diff_spinlock_.Unlock();
    return disposition;
  }
  disposition.kind = DiffCallDisposition::Kind::kValidateWithBaseline;
  if (auto it = diff_expected_records_->find(label);
      it != diff_expected_records_->end()) {
    disposition.expected_payload = it->second;
  }
  diff_spinlock_.Unlock();
  return disposition;
}

void Runtime::AppendDiffRecord(std::string label, std::string payload) {
  diff_spinlock_.Lock();
  if (diff_input_begun_ && !diff_failure_reported_) {
    diff_actual_records_[std::move(label)] = std::move(payload);
  }
  diff_spinlock_.Unlock();
}

void Runtime::AddDiffMismatch(std::string label, std::string reason,
                              std::string expected_text,
                              std::string actual_text) {
  diff_spinlock_.Lock();
  if (diff_input_begun_ && !diff_failure_reported_) {
    diff_mismatches_.push_back({std::move(label), std::move(reason),
                                std::move(expected_text),
                                std::move(actual_text)});
  }
  diff_spinlock_.Unlock();
}

namespace {

absl::string_view DiffMismatchSignatureKind(absl::string_view reason) {
  if (reason == "value differs") return "value_differs";
  if (absl::StartsWith(reason, "new output ")) return "new_output";
  if (absl::StartsWith(reason, "baseline output ")) return "missing_output";
  if (reason == "cannot decode baseline value") return "undecodable_value";
  if (reason == "the input has no baseline but completes now") {
    return "missing_baseline";
  }
  if (reason == "cannot decode baseline container") {
    return "undecodable_container";
  }
  return reason;
}

std::string SanitizeDiffSignatureLabel(absl::string_view label) {
  std::string out;
  out.reserve(label.size());
  for (const unsigned char ch : label) {
    switch (ch) {
      case '\\':
        out.append("\\\\");
        break;
      case ',':
        out.append("\\,");
        break;
      case '=':
        out.append("\\=");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      default:
        if (ch < 0x20 || ch >= 0x7f) {
          absl::StrAppendFormat(&out, "\\x%02x", ch);
        } else {
          out.push_back(static_cast<char>(ch));
        }
        break;
    }
  }
  return out;
}

}  // namespace

void Runtime::FinishDiffFailureReport(std::string crash_type,
                                      std::string crash_signature,
                                      bool is_mismatch) {
  if (!SetCrashTypeIfUnset(std::move(crash_type))) return;
  if (!crash_signature.empty()) {
    SetCrashSignatureIfUnset(crash_signature);
  }
  diff_failure_report_.store(
      is_mismatch ? DiffReportKind::kMismatch : DiffReportKind::kError,
      std::memory_order_release);
  PrintReportOnDefaultSink(/*is_fatal=*/false);
  diff_failure_report_.store(DiffReportKind::kNone, std::memory_order_release);
}

void Runtime::ReportDiffUsageError(absl::string_view message,
                                   std::string crash_type) {
  diff_spinlock_.Lock();
  if (diff_failure_reported_) {
    diff_spinlock_.Unlock();
    return;
  }
  diff_failure_reported_ = true;
  diff_spinlock_.Unlock();
  absl::FPrintF(GetStderr(), "%s%s\n", GetSeparator(), message);
  FinishDiffFailureReport(std::move(crash_type), /*crash_signature=*/"",
                          /*is_mismatch=*/false);
}

void Runtime::ReportDiffFailure(std::string crash_type, bool is_mismatch,
                                std::string crash_signature) {
  diff_spinlock_.Lock();
  if (diff_failure_reported_) {
    diff_spinlock_.Unlock();
    return;
  }
  diff_failure_reported_ = true;
  diff_spinlock_.Unlock();
  FinishDiffFailureReport(std::move(crash_type), std::move(crash_signature),
                          is_mismatch);
}

void Runtime::CheckDiffRecordsAtInputEnd() {
  if (!diff_active() || external_failure_detected() || skipping_requested()) {
    return;
  }
  std::vector<DiffMismatch> mismatches;
  diff_spinlock_.Lock();
  if (!diff_input_begun_ || diff_failure_reported_ ||
      diff_mode() != DiffMode::kValidate) {
    diff_spinlock_.Unlock();
    return;
  }
  const bool has_baseline = diff_expected_records_.has_value() ||
                            diff_undecodable_container_size_.has_value();
  if (diff_input_unparsable_) {
    diff_spinlock_.Unlock();
    // Unparsable inputs cannot be compared against the baseline of the original
    // input (and are not executed in diff mode). Without a baseline, the input
    // was unparsable when recording too, and is skipped.
    if (has_baseline) {
      ReportDiffUsageError(
          "RecordOrDiff: the input has a baseline but could not be parsed by "
          "the current FUZZ_TEST domains. Did the signature or the domains of "
          "the test change since the baseline was recorded?",
          "RecordOrDiff unparsable input with baseline");
    }
    return;
  }
  mismatches = std::move(diff_mismatches_);
  diff_mismatches_.clear();
  if (!has_baseline) {
    // Recording stores a baseline for every input that completes, so the input
    // did not complete when the baseline was recorded, and completes now.
    mismatches.push_back(
        {"<baseline>", "the input has no baseline but completes now",
         "<no baseline: the input failed or was not executed when the "
         "baseline was recorded>",
         "<completed>"});
  }
  if (diff_expected_records_.has_value()) {
    for (const auto& [label, payload] : *diff_expected_records_) {
      if (diff_actual_records_.find(label) != diff_actual_records_.end()) {
        continue;
      }
      mismatches.push_back(
          {label,
           absl::StrCat("baseline output \"", label, "\" was not produced"),
           absl::StrCat("<recorded value: ", payload.size(), " bytes>"),
           "<no output>"});
    }
  }
  const std::optional<size_t> undecodable_size =
      diff_undecodable_container_size_;
  diff_spinlock_.Unlock();
  if (undecodable_size.has_value()) {
    mismatches.push_back(
        {"<baseline container>", "cannot decode baseline container",
         absl::StrCat("<undecodable: ", *undecodable_size, " bytes>"),
         "<not compared>"});
  }
  if (mismatches.empty()) return;
  std::stable_sort(mismatches.begin(), mismatches.end(),
                   [](const DiffMismatch& a, const DiffMismatch& b) {
                     return a.label < b.label;
                   });
  std::string block = absl::StrFormat(
      "%s=== RecordOrDiff MISMATCH\nTest: %s\nMismatched outputs: %d\n",
      GetSeparator(),
      current_test_ != nullptr ? current_test_->full_name() : "<unknown>",
      mismatches.size());
  for (const DiffMismatch& mismatch : mismatches) {
    absl::StrAppendFormat(
        &block,
        "--- RecordOrDiff label: %s\n"
        "Reason: %s\n"
        "Expected (baseline): %s\n"
        "Actual (current): %s\n",
        mismatch.label.empty() ? "<unlabeled>" : mismatch.label,
        mismatch.reason, TrimDiffValue(mismatch.expected_text),
        TrimDiffValue(mismatch.actual_text));
  }
  absl::FPrintF(GetStderr(), "%s", block);
  std::string crash_signature = "RecordOrDiff mismatch:";
  for (size_t i = 0; i < mismatches.size(); ++i) {
    if (i > 0) crash_signature.push_back(',');
    absl::StrAppend(&crash_signature,
                    mismatches[i].label.empty()
                        ? "<unlabeled>"
                        : SanitizeDiffSignatureLabel(mismatches[i].label),
                    "=", DiffMismatchSignatureKind(mismatches[i].reason));
  }
  ReportDiffFailure("RecordOrDiff mismatch", /*is_mismatch=*/true,
                    std::move(crash_signature));
}

std::optional<std::string> Runtime::TakeRecordedDiffContainer() {
  if (!diff_active()) return std::nullopt;
  const bool failed_or_skipped =
      external_failure_detected() || skipping_requested();
  std::optional<std::map<std::string, std::string>> recorded;
  diff_spinlock_.Lock();
  if (diff_input_begun_ && !diff_input_unparsable_ && !diff_failure_reported_ &&
      !failed_or_skipped && diff_mode() == DiffMode::kRecord) {
    recorded = std::move(diff_actual_records_);
  }
  ResetDiffInputState();
  diff_spinlock_.Unlock();
  if (!recorded.has_value()) return std::nullopt;
  std::vector<DiffRecord> records;
  records.reserve(recorded->size());
  for (auto& [label, payload] : *recorded) {
    records.push_back({label, std::move(payload)});
  }
  return EncodeDiffRecordContainer(std::move(records));
}

using corpus_type = GenericDomainCorpusType;

FuzzTestFuzzerImpl::FuzzTestFuzzerImpl(
    const FuzzTest& test, std::unique_ptr<UntypedFixtureDriver> fixture_driver)
    : test_(test),
      fixture_driver_(std::move(fixture_driver)),
      params_domain_(fixture_driver_->GetDomains()),
      execution_coverage_(internal::GetExecutionCoverage()),
      corpus_coverage_(execution_coverage_ != nullptr
                           ? execution_coverage_->GetCounterMap().size()
                           : 0) {
  FUZZTEST_PRECONDITION(fixture_driver_ != nullptr)
      << "Invalid fixture driver!";
  stats_.start_time = absl::Now();
  const char* corpus_out_dir_chars = getenv("FUZZTEST_TESTSUITE_OUT_DIR");
  if (corpus_out_dir_chars) corpus_out_dir_ = corpus_out_dir_chars;

  std::vector<double> weights = {100.};
  corpus_distribution_ =
      absl::discrete_distribution<>(weights.begin(), weights.end());
}

FuzzTestFuzzerImpl::~FuzzTestFuzzerImpl() {
  Runtime::instance().DisableReporter();
}

absl::StatusOr<corpus_type> FuzzTestFuzzerImpl::TryParse(
    absl::string_view data) {
  auto ir_value = ParseIRObject(data);
  if (!ir_value) {
    return absl::InvalidArgumentError("Unexpected file format");
  }
  auto corpus_value = params_domain_.ParseCorpus(*ir_value);
  if (!corpus_value) {
    return absl::InvalidArgumentError("Unexpected intermediate representation");
  }
  absl::Status is_valid = params_domain_.ValidateCorpusValue(*corpus_value);
  if (!is_valid.ok()) {
    return Prefix(is_valid, "Invalid corpus value");
  }
  return *corpus_value;
}

absl::StatusOr<std::string> FuzzTestFuzzerImpl::FormatCorpusInput(
    const corpus_type& args, CorpusFormat format) const {
  switch (format) {
    case CorpusFormat::kText:
      return SerializeIRObject(params_domain_.SerializeCorpus(args),
                               /*binary_format=*/false);
    case CorpusFormat::kBinary:
      return SerializeIRObject(params_domain_.SerializeCorpus(args),
                               /*binary_format=*/true);
    case CorpusFormat::kRaw:
      return fixture_driver_->ToRawBytes(args);
  }
  return absl::InvalidArgumentError("Unknown corpus format");
}

void FuzzTestFuzzerImpl::ValidateCorpusFormatAndSeedDirs(
    const Configuration& configuration) const {
  if (configuration.corpus_format == CorpusFormat::kRaw) {
    FUZZTEST_CHECK(SupportsRawCorpusFormat())
        << "--" FUZZTEST_FLAG_PREFIX
        << "corpus_format=raw is only supported for FUZZ_TESTs with a single "
           "string, string_view, or byte-vector parameter.";
  }
  for (const std::string& seed_dir : configuration.seed_corpus_dirs) {
    if (seed_dir.empty()) continue;
    FUZZTEST_CHECK(IsDirectory(seed_dir))
        << "Seed corpus directory does not exist or is not a directory: "
        << seed_dir;
  }
}

void FuzzTestFuzzerImpl::ForEachInputInDir(
    absl::string_view dir, CorpusFormat format,
    absl::FunctionRef<void(absl::string_view file_path,
                           std::optional<int> blob_idx, Input input)>
        consume,
    absl::Duration timeout) {
  if (dir.empty() || !IsDirectory(dir)) return;
  std::vector<std::string> files = ListFilesRecursivelySorted(dir);
  if (format != CorpusFormat::kRaw) {
    ForEachInput(files, consume, timeout);
    return;
  }
  const absl::Time start_time = absl::Now();
  int loaded = 0;
  int invalid = 0;
  for (const std::string& path : files) {
    if (absl::Now() - start_time > timeout) {
      absl::FPrintF(GetStderr(),
                    "[!] Timeout reached while processing input %s.\n", path);
      break;
    }
    std::optional<std::string> contents = ReadFile(path);
    if (!contents.has_value()) {
      ++invalid;
      continue;
    }
    absl::StatusOr<corpus_type> parsed =
        fixture_driver_->ParseRawBytes(*contents);
    if (!parsed.ok()) {
      ++invalid;
      absl::FPrintF(GetStderr(), "[!] Invalid raw input file %s: %s\n", path,
                    parsed.status().message());
      continue;
    }
    ++loaded;
    consume(path, std::nullopt, Input{*std::move(parsed)});
  }
  if (loaded != 0 || invalid != 0) {
    absl::FPrintF(
        GetStderr(),
        "[*] Loaded %d raw inputs and ignored %d invalid inputs from %s.\n",
        loaded, invalid, dir);
  }
}

bool FuzzTestFuzzerImpl::MinimizeCorpusForConfig(
    const Configuration& configuration) {
  ValidateCorpusFormatAndSeedDirs(configuration);
  FUZZTEST_CHECK(!configuration.corpus_dir.empty())
      << "MinimizeCorpusForConfig requires --" FUZZTEST_FLAG_PREFIX
      << "corpus_dir.";
  FUZZTEST_CHECK(CreateDirectory(configuration.corpus_dir))
      << "Failed to create corpus output directory: "
      << configuration.corpus_dir;

  struct MinimizationItem {
    Input input;
    std::string output_bytes;
    std::string hash;
  };
  std::vector<MinimizationItem> existing_items;
  std::vector<MinimizationItem> candidate_items;
  absl::flat_hash_set<std::string> seen_existing_hashes;
  absl::flat_hash_set<std::string> seen_candidate_hashes;

  auto add_item = [&](Input input, bool is_existing) {
    absl::StatusOr<std::string> formatted =
        FormatCorpusInput(input.args, configuration.corpus_format);
    if (!formatted.ok()) {
      absl::FPrintF(GetStderr(),
                    "[!] Skipping input that cannot be formatted: %s\n",
                    formatted.status().message());
      return;
    }
    std::string hash = Hash(*formatted);
    if (is_existing) {
      if (seen_existing_hashes.insert(hash).second) {
        existing_items.push_back(MinimizationItem{
            std::move(input), *std::move(formatted), std::move(hash)});
      }
    } else if (!seen_existing_hashes.contains(hash) &&
               seen_candidate_hashes.insert(hash).second) {
      candidate_items.push_back(MinimizationItem{
          std::move(input), *std::move(formatted), std::move(hash)});
    }
  };

  ForEachInputInDir(configuration.corpus_dir, configuration.corpus_format,
                    [&](absl::string_view, std::optional<int>, Input input) {
                      add_item(std::move(input), /*is_existing=*/true);
                    });
  for (const std::string& seed_dir : configuration.seed_corpus_dirs) {
    if (seed_dir.empty()) continue;
    ForEachInputInDir(seed_dir, configuration.corpus_format,
                      [&](absl::string_view, std::optional<int>, Input input) {
                        add_item(std::move(input), /*is_existing=*/false);
                      });
  }
  for (corpus_type& seed : fixture_driver_->GetSeeds()) {
    add_item(Input{std::move(seed)}, /*is_existing=*/false);
  }

  auto sort_by_size_then_hash = [](const MinimizationItem& a,
                                   const MinimizationItem& b) {
    if (a.output_bytes.size() != b.output_bytes.size()) {
      return a.output_bytes.size() < b.output_bytes.size();
    }
    return a.hash < b.hash;
  };
  std::sort(existing_items.begin(), existing_items.end(),
            sort_by_size_then_hash);
  std::sort(candidate_items.begin(), candidate_items.end(),
            sort_by_size_then_hash);

  const absl::Duration time_limit_per_test =
      configuration.GetTimeLimitPerTest();
  if (time_limit_per_test != absl::InfiniteDuration()) {
    time_limit_ = absl::Now() + time_limit_per_test;
  }

  // Minimize for code coverage rather than CMP/stack hill-climbing stepping
  // stones, matching libFuzzer `-merge=1` and Centipede minimization.
  struct ScopedMinimizationState {
    bool& ignore_cmp;
    bool prev_ignore_cmp;
    Runtime& runtime;
    bool prev_terminate_on_non_fatal;
    ~ScopedMinimizationState() {
      ignore_cmp = prev_ignore_cmp;
      runtime.SetShouldTerminateOnNonFatalFailure(prev_terminate_on_non_fatal);
      // Skipping could be requested inside an input iteration, but it should
      // not leak out of minimization and skip the GTest.
      runtime.SetSkippingRequested(false);
    }
  } scoped_state{ignore_cmp_and_stack_coverage_, ignore_cmp_and_stack_coverage_,
                 runtime_, runtime_.should_terminate_on_non_fatal_failure()};
  ignore_cmp_and_stack_coverage_ = true;
  runtime_.SetShouldTerminateOnNonFatalFailure(
      !configuration.continue_after_crash);

  // Pass 1: Establish baseline coverage from existing files in `corpus_dir`
  // without rewriting or deleting them.
  size_t num_existing_evaluated = 0;
  for (const MinimizationItem& item : existing_items) {
    if (ShouldStop()) {
      absl::FPrintF(
          GetStderr(),
          "[!] Corpus minimization stopped early before evaluating all "
          "baseline inputs; leaving %s unchanged.\n",
          configuration.corpus_dir);
      return false;
    }
    RunOneInput(item.input);
    ++num_existing_evaluated;
    if (runtime_.external_failure_detected() &&
        !configuration.continue_after_crash) {
      return false;
    }
  }

  // Pass 2: Evaluate candidates in ascending `(size, hash)` order and write
  // only those that add new coverage.
  std::vector<const MinimizationItem*> selected_candidates;
  size_t num_candidates_evaluated = 0;
  size_t bytes_written = 0;
  for (const MinimizationItem& item : candidate_items) {
    if (ShouldStop()) {
      absl::FPrintF(
          GetStderr(),
          "[!] Corpus minimization stopped early before evaluating all "
          "candidate inputs; leaving %s unchanged.\n",
          configuration.corpus_dir);
      return false;
    }
    RunResult run_result = RunOneInput(item.input);
    ++num_candidates_evaluated;
    if (runtime_.external_failure_detected()) {
      if (!configuration.continue_after_crash) return false;
      continue;
    }
    if (run_result.new_coverage) {
      selected_candidates.push_back(&item);
    }
  }
  if (ShouldStop()) {
    absl::FPrintF(
        GetStderr(),
        "[!] Corpus minimization stopped early before writing minimized "
        "inputs; leaving %s unchanged.\n",
        configuration.corpus_dir);
    return false;
  }

  size_t num_written = 0;
  bool write_failed = false;
  for (const MinimizationItem* item : selected_candidates) {
    std::string out_path =
        (std::filesystem::path(configuration.corpus_dir) / item->hash).string();
    if (!WriteFile(out_path, item->output_bytes)) {
      absl::FPrintF(GetStderr(),
                    "[!] Failed to write minimized corpus file %s\n", out_path);
      write_failed = true;
    } else {
      ++num_written;
      bytes_written += item->output_bytes.size();
    }
  }
  absl::FPrintF(
      GetStderr(),
      "[*] Corpus minimization complete: evaluated %zu existing and %zu "
      "candidate inputs, wrote %zu new inputs (%zu bytes) to %s (edges "
      "covered: %zu).\n",
      num_existing_evaluated, num_candidates_evaluated, num_written,
      bytes_written, configuration.corpus_dir,
      corpus_coverage_.GetNumberOfCoveredEdges());
  return !write_failed;
}

void FuzzTestFuzzerImpl::ReplayInput(absl::string_view file_path,
                                     std::optional<int> blob_idx,
                                     const Input& input) {
  if (blob_idx.has_value()) {
    absl::FPrintF(GetStderr(), "[.] Replaying input at index %d in %s\n",
                  *blob_idx, file_path);
  } else {
    absl::FPrintF(GetStderr(), "[.] Replaying %s\n", file_path);
  }
  RunOneInput(input);
}

bool FuzzTestFuzzerImpl::ReplayInputsIfAvailable(
    const Configuration& configuration) {
  // Crashing inputs are discovered in fuzzing mode. To increase the chance of
  // reproducing the crash, fuzzing mode should be used.
  runtime_.SetRunMode(RunMode::kFuzz);

  auto replay_input = absl::bind_front(&FuzzTestFuzzerImpl::ReplayInput, this);
  if (const auto file_paths = GetFilesToReplay()) {
    ForEachInput(*file_paths, replay_input);
    return true;
  }
  if (configuration.crashing_input_to_reproduce.has_value()) {
    configuration.preprocess_crash_reproducing();
    ForEachInput({*configuration.crashing_input_to_reproduce}, replay_input);
    return true;
  }

  if (const auto to_minimize = ReadReproducerToMinimize()) {
    absl::FPrintF(GetStderr(),
                  "[!] Looking for smaller mutations indefinitely: please "
                  "terminate the process manually (Ctrl-C) after some time.\n");

    PRNG prng(seed_sequence_);

    const auto original_serialized =
        SerializeIRObject(params_domain_.SerializeCorpus(*to_minimize));

    // In minimize mode we keep mutating the given reproducer value with
    // `only_shrink=true` until we crash. We drop mutations that don't
    // actually change the value.
    // That way any crash is a smaller reproduction case.
    // We start with a lot of mutations which can speed up minimization.
    // We reduce the number of mutations if we can't find a crash, similar to
    // simulated annealing.
    int num_mutations = 20;
    int counter = 0;
    while (!ShouldStop()) {
      auto copy = *to_minimize;
      for (int i = 0; i < num_mutations; ++i) {
        params_domain_.Mutate(copy, prng, {}, true);
      }
      num_mutations = std::max(1, num_mutations - 1);
      // We compare the serialized version. Not very efficient but works for
      // now.
      if (SerializeIRObject(params_domain_.SerializeCorpus(copy)) ==
          original_serialized) {
        continue;
      }

      RunOneInput({std::move(copy)});

      counter++;
      if (counter == 100000) {
        absl::FPrintF(GetStderr(), ".");
        counter = 0;
      }
    }
    runtime_.DisableReporter();
    std::exit(130);  // Exit code termination.
  }

  return false;
}

std::optional<std::vector<std::string>> FuzzTestFuzzerImpl::GetFilesToReplay() {
  auto file_or_dir = absl::NullSafeStringView(getenv("FUZZTEST_REPLAY"));
  if (file_or_dir.empty()) return std::nullopt;
  // Try as a directory path first.
  std::vector<std::string> files = ListDirectory(std::string(file_or_dir));
  // If not, consider it a file path.
  if (files.empty()) {
    files.push_back(std::string(file_or_dir));
  }
  std::sort(files.begin(), files.end());
  return files;
}

std::optional<corpus_type> FuzzTestFuzzerImpl::ReadReproducerToMinimize() {
  auto file = absl::NullSafeStringView(getenv("FUZZTEST_MINIMIZE_REPRODUCER"));
  if (file.empty()) return std::nullopt;

  absl::FPrintF(GetStderr(), "[*] Minimizing reproducer: %s\n", file);

  std::optional<corpus_type> reproducer;
  ForEachInput({std::string(file)},
               [&](absl::string_view, std::optional<int>, Input input) {
                 FUZZTEST_CHECK(!reproducer.has_value())
                     << "Multiple inputs found in " << file;
                 reproducer = std::move(input.args);
               });
  FUZZTEST_CHECK(reproducer.has_value()) << "Failed to read minimizer file!";
  return *reproducer;
}

void FuzzTestFuzzerImpl::MutateValue(Input& input, absl::BitGenRef prng,
                                     const MutationMetadata& metadata) {
  // Do a random number of mutations on the value at once, skewed
  // towards 1 and decreasing probability as we go up.
  // Doing multiple smaller mutations at once allows reaching states that
  // require larger mutations.
  // The current implementation with a Poisson distribution has
  // probabilities:
  // - 1 mutation:  0.368
  // - 2 mutations: 0.368
  // - 3 mutations: 0.184
  // - 4 mutations: 0.061
  // - 5 mutations: 0.015
  // - 6 mutations: 0.003
  // ...
  // The distribution and parameters have not been benchmarked or
  // optimized in any significant way.
  for (int mutations_at_once = absl::Poisson<int>(prng) + 1;
       mutations_at_once > 0; --mutations_at_once) {
    params_domain_.Mutate(input.args, prng, metadata, /*only_shrink=*/false);
  }
}

void FuzzTestFuzzerImpl::UpdateCorpusDistribution() {
  std::vector<double> weights(corpus_.size());
  absl::Duration average_time = absl::ZeroDuration();
  for (const Input& i : corpus_) {
    average_time += i.run_time;
  }
  average_time /= corpus_.size();
  // Prefer faster inputs than slower inputs, the maximum bias
  // is 30x. These weights are dynamic and won't make slow-but-interesting
  // inputs neglected: As more and more "slow but touched new coverage"
  // inputs come in, the average execution time will be larger and slow input
  // will get higher weights.
  for (size_t i = 0; i < corpus_.size(); ++i) {
    weights[i] = 100;
    if (corpus_[i].run_time > average_time * 10)
      weights[i] = 10;
    else if (corpus_[i].run_time > average_time * 4)
      weights[i] = 25;
    else if (corpus_[i].run_time > average_time * 2)
      weights[i] = 50;
    else if (corpus_[i].run_time * 3 > average_time * 4)
      weights[i] = 75;
    else if (corpus_[i].run_time * 4 < average_time)
      weights[i] = 300;
    else if (corpus_[i].run_time * 3 < average_time)
      weights[i] = 200;
    else if (corpus_[i].run_time * 2 < average_time)
      weights[i] = 150;
  }
  corpus_distribution_ =
      absl::discrete_distribution<>(weights.begin(), weights.end());
}

FuzzTestFuzzerImpl::RunResult FuzzTestFuzzerImpl::TrySample(
    const Input& sample, bool write_to_file) {
  RunResult run_result = RunOneInput(sample);
  if (runtime_.external_failure_detected()) {
    // We detected a non fatal failure. Record it separately to minimize it
    // locally.
    minimal_non_fatal_counterexample_ = sample;
  }
  if (!run_result.new_coverage) return run_result;

  if (write_to_file) TryWriteCorpusFile(sample);
  ++stats_.useful_inputs;
  stats_.edges_covered = corpus_coverage_.GetNumberOfCoveredEdges();
  const absl::Duration fuzzing_time = absl::Now() - stats_.start_time;
  const int runs_per_sec =
      static_cast<int>(stats_.runs / absl::ToDoubleSeconds(fuzzing_time));
  absl::FPrintF(GetStderr(),
                "[*] Corpus size: %5d | Edges covered: %6d | "
                "Fuzzing time: %16s | Total runs:  %1.2e | Runs/secs: %5d | "
                "Max stack usage: %8d\n",
                stats_.useful_inputs, stats_.edges_covered,
                absl::FormatDuration(fuzzing_time), stats_.runs, runs_per_sec,
                stats_.max_stack_used);
  return run_result;
}

void FuzzTestFuzzerImpl::TrySampleAndUpdateInMemoryCorpus(Input sample,
                                                          bool write_to_file) {
  auto [new_coverage, run_time] = TrySample(sample, write_to_file);
  if (execution_coverage_ != nullptr &&
      (stats_.runs % 4096 == 0 || new_coverage)) {
    auto* coverage = GetExecutionCoverage();
    params_domain_.UpdateMemoryDictionary(
        sample.args,
        coverage == nullptr ? nullptr : &coverage->GetTablesOfRecentCompares());
  }
  if (!new_coverage) return;
  // New coverage, update corpus and weights.
  sample.run_time = run_time;
  corpus_.push_back(std::move(sample));
  UpdateCorpusDistribution();
}

void FuzzTestFuzzerImpl::ForEachInput(
    absl::Span<const std::string> files,
    absl::FunctionRef<void(absl::string_view, std::optional<int>, Input)>
        consume,
    absl::Duration timeout) {
  ForEachSerializedInput(
      files,
      [this, consume](absl::string_view file_path, std::optional<int> blob_idx,
                      std::string data) {
        absl::StatusOr<corpus_type> corpus_value = TryParse(data);
        if (!corpus_value.ok()) return corpus_value.status();
        consume(file_path, blob_idx, Input{*std::move(corpus_value)});
        return absl::OkStatus();
      },
      timeout);
}

bool FuzzTestFuzzerImpl::MinimizeCorpusIfInMinimizationMode(
    absl::BitGenRef prng) {
  auto inputdir =
      absl::NullSafeStringView(getenv("FUZZTEST_MINIMIZE_TESTSUITE_DIR"));
  if (inputdir.empty()) return false;
  std::vector<std::string> files = ListDirectory(std::string(inputdir));
  // Shuffle to potentially improve previously minimized corpus.
  std::shuffle(files.begin(), files.end(), prng);
  ForEachInput(files, [this](absl::string_view /*file_path*/,
                             std::optional<int> /*blob_idx*/, Input input) {
    TrySample(input, /*write_to_file=*/true);
  });
  return true;
}

std::vector<FuzzTestFuzzerImpl::Input>
FuzzTestFuzzerImpl::TryReadCorpusFromFiles() {
  std::vector<Input> inputs;
  auto inputdir = absl::NullSafeStringView(getenv("FUZZTEST_TESTSUITE_IN_DIR"));
  if (inputdir.empty()) return inputs;
  std::vector<std::string> files = ListDirectory(std::string(inputdir));
  ForEachInput(files, [&inputs](absl::string_view /*file_path*/,
                                std::optional<int> /*blob_idx*/, Input input) {
    inputs.push_back(std::move(input));
  });
  return inputs;
}

void FuzzTestFuzzerImpl::TryWriteCorpusFile(const Input& input) {
  if (corpus_out_dir_.empty()) return;
  if (use_sha1_corpus_filenames_) {
    absl::StatusOr<std::string> formatted =
        FormatCorpusInput(input.args, corpus_out_format_);
    if (!formatted.ok()) {
      absl::FPrintF(GetStderr(), "[!] Failed to format corpus input: %s\n",
                    formatted.status().message());
      return;
    }
    std::string filename =
        (std::filesystem::path(corpus_out_dir_) / Hash(*formatted)).string();
    if (!WriteFile(filename, *formatted)) {
      absl::FPrintF(GetStderr(), "[!] Failed to write corpus file %s.\n",
                    filename);
    }
    return;
  }
  if (WriteDataToDir(
          SerializeIRObject(params_domain_.SerializeCorpus(input.args)),
          corpus_out_dir_)
          .empty()) {
    absl::FPrintF(GetStderr(), "[!] Failed to write corpus file.\n");
  }
}

void FuzzTestFuzzerImpl::InitializeCorpus(absl::BitGenRef prng) {
  std::vector<Input> inputs = TryReadCorpusFromFiles();
  // Since inputs processed earlier have the adventage of increasing coverage
  // and being kept in corpus, shuffle the input order to make it fair.
  std::shuffle(inputs.begin(), inputs.end(), prng);
  for (auto& input : inputs) {
    TrySampleAndUpdateInMemoryCorpus(std::move(input),
                                     /*write_to_file=*/false);
  }
  if (corpus_.empty()) {
    TrySampleAndUpdateInMemoryCorpus(Input{params_domain_.Init(prng)});
  }
}

bool FuzzTestFuzzerImpl::ShouldStop() {
  if (runs_limit_.has_value() && stats_.runs >= *runs_limit_) return true;
  if (time_limit_ != absl::InfiniteFuture() && absl::Now() > time_limit_)
    return true;
  return runtime_.termination_requested();
}

void FuzzTestFuzzerImpl::PopulateFromSeeds(
    const std::vector<std::string>& corpus_files) {
  for (const auto& seed : fixture_driver_->GetSeeds()) {
    TrySampleAndUpdateInMemoryCorpus(
        Input{seed},
        // Dump the seed to the corpus so that it is present when the corpus is
        // used in minimization or coverage replay.
        /*write_to_file=*/true);
  }
  ForEachInput(corpus_files,
               [this](absl::string_view /*file_path*/,
                      std::optional<int> /*blob_idx*/, Input input) {
                 TrySampleAndUpdateInMemoryCorpus(
                     std::move(input),
                     // Dump the seed to the corpus so that it is present when
                     // the corpus is used in minimization or coverage replay.
                     /*write_to_file=*/true);
               });
}

void PopulateLimits(const Configuration& configuration,
                    ExecutionCoverage* execution_coverage) {
  // centipede_adaptor would populate the limits to Centipede.
#ifndef FUZZTEST_USE_CENTIPEDE
  if (execution_coverage)
    execution_coverage->SetStackLimit(configuration.stack_limit);
#endif
}

bool FuzzTestFuzzerImpl::RunInUnitTestMode(const Configuration& configuration) {
  runtime_.SetCurrentTest(&test_, &configuration);
  runtime_.EnableReporter(&stats_, [] { return absl::Now(); });
  runtime_.SetSkippingRequested(false);
  fixture_driver_->RunFuzzTest([&] {
    if (runtime_.skipping_requested()) {
      absl::FPrintF(GetStderr(),
                    "[.] Skipping %s per request from the test setup.\n",
                    test_.full_name());
      return;
    }
    [[maybe_unused]] auto watchdog = runtime_.CreateWatchdog();
    PopulateLimits(configuration, execution_coverage_);

    // TODO(sbenzaquen): Currently, some infrastructure code assumes that replay
    // works in unit test mode, so we support it. However, we would like to
    // limit replaying to fuzzing mode only, where we can guarantee that only
    // a single FUZZ_TEST is selected to run. Once we make sure that no
    // existing infra tries to replay in unit test mode, we can remove this.
    if (ReplayInputsIfAvailable(configuration)) {
      // If ReplayInputs returns, it means the replay didn't crash.
      // In replay mode, we only replay.
      return;
    }

    auto replay_input =
        absl::bind_front(&FuzzTestFuzzerImpl::ReplayInput, this);
    if (configuration.only_replay && !configuration.corpus_dir.empty()) {
      ValidateCorpusFormatAndSeedDirs(configuration);
      FUZZTEST_CHECK(IsDirectory(configuration.corpus_dir))
          << "Corpus directory does not exist or is not a directory: "
          << configuration.corpus_dir;
      const absl::Duration replay_timeout = configuration.GetTimeLimitPerTest();
      const absl::Time start = absl::Now();
      ForEachInputInDir(configuration.corpus_dir, configuration.corpus_format,
                        replay_input, replay_timeout);
      for (const std::string& seed_dir : configuration.seed_corpus_dirs) {
        if (seed_dir.empty()) continue;
        const absl::Duration elapsed = absl::Now() - start;
        const absl::Duration remaining =
            replay_timeout == absl::InfiniteDuration()
                ? absl::InfiniteDuration()
                : std::max(absl::ZeroDuration(), replay_timeout - elapsed);
        if (remaining == absl::ZeroDuration()) break;
        ForEachInputInDir(seed_dir, configuration.corpus_format, replay_input,
                          remaining);
      }
      runtime_.SetSkippingRequested(false);
      runtime_.SetRunMode(RunMode::kUnitTest);
      return;
    }

    CorpusDatabase corpus_database(configuration);
    ForEachInput(corpus_database.GetRegressionInputs(test_.full_name()),
                 replay_input);
    std::vector<std::string> coverage_inputs =
        corpus_database.GetCoverageInputsIfAny(test_.full_name());
    // Replay a random subset of the coverage input until reach the timeout.
    PRNG prng(seed_sequence_);
    std::shuffle(coverage_inputs.begin(), coverage_inputs.end(), prng);
    ForEachInput(coverage_inputs, replay_input,
                 configuration.GetTimeLimitPerTest());
    runtime_.SetRunMode(RunMode::kUnitTest);

    // If crashing inputs are reported, there's no need for a smoke test.
    if (corpus_database.use_crashing_inputs()) return;

    PopulateFromSeeds(/*corpus_files=*/{});

    const absl::Duration configured_time_limit =
        configuration.only_replay ? absl::ZeroDuration()
                                  : configuration.GetTimeLimitPerTest();
    const bool has_configured_time_limit =
        configured_time_limit > absl::ZeroDuration();
    absl::Duration duration = absl::Seconds(1);
    if (has_configured_time_limit) {
      duration = configured_time_limit;
      if (duration != absl::InfiniteDuration()) {
        absl::FPrintF(GetStderr(), "[.] Fuzzing timeout set to: %s\n",
                      absl::FormatDuration(duration));
      }
    } else if (const auto fuzz_for =
                   absl::NullSafeStringView(getenv("FUZZTEST_FUZZ_FOR"));
               !fuzz_for.empty()) {
      FUZZTEST_CHECK(absl::ParseDuration(fuzz_for, &duration))
          << "Could not parse duration in FUZZTEST_FUZZ_FOR=" << fuzz_for;
    }
    const auto time_limit = stats_.start_time + duration;
    Input mutation{params_domain_.Init(prng)};
    const std::optional<size_t> max_iterations =
        has_configured_time_limit
            ? std::nullopt
            : std::make_optional<size_t>(
                  duration == absl::ZeroDuration() ? 0 : 10000);
    for (size_t i = 0; !max_iterations.has_value() || i < *max_iterations;
         ++i) {
      if (runtime_.termination_requested()) {
        break;
      }
      RunOneInput(mutation);
      if (runtime_.external_failure_detected() ||
          runtime_.termination_requested()) {
        break;
      }
      // We mutate the value, except that every num_mutations_per_value we
      // generate a new one through Init.
      constexpr size_t num_mutations_per_value = 100;
      if (i % num_mutations_per_value < num_mutations_per_value - 1) {
        MutateValue(mutation, prng, {});
      } else {
        mutation.args = params_domain_.Init(prng);
      }

      if (absl::Now() > time_limit) {
        // Break the test after the time limit to avoid time outs on unittests
        // when the fuzz test is doing a lot of work in a single iteration.
        break;
      }
    }
  });
  runtime_.DisableReporter();
  runtime_.SetCurrentTest(nullptr, nullptr);
  return true;
}

FuzzTestFuzzerImpl::RunResult FuzzTestFuzzerImpl::RunOneInput(
    const Input& input) {
  ++stats_.runs;
  // Crash metadata is first-writer-wins, so clear any metadata left over from
  // a non-terminating failure on a previous input (e.g., during local
  // minimization of non-fatal failures or in unit-test mode).
  runtime_.ResetCrashType();
  runtime_.SetExternalFailureDetected(false);
  const bool reporter_enabled_before_input = runtime_.reporter_enabled();
  auto untyped_args = params_domain_.GetValue(input.args);
  Runtime::Args debug_args{input.args, params_domain_};
  runtime_.SetCurrentArgs(&debug_args);

  // Reset and observe the coverage map and start tracing in
  // the tightest scope possible. In particular, we can't include the call
  // to GetValue or absl::Now() in the scope as they can dirty inline 8-bit
  // counters or cmp coverage (which makes minimization flaky).
  absl::Time start = absl::Now();
  runtime_.OnTestIterationStart(start);
  if (execution_coverage_ != nullptr) {
    execution_coverage_->ResetState();
    if (!ignore_cmp_and_stack_coverage_) {
      execution_coverage_->SetIsTracing(true);
    }
  }

  runtime_.SetSkippingRequested(false);
  fixture_driver_->RunFuzzTestIteration([&] {
    if (!runtime_.skipping_requested()) {
      fixture_driver_->Test(std::move(untyped_args));
    }
  });
  if (execution_coverage_ != nullptr) {
    execution_coverage_->SetIsTracing(false);
  }
  absl::Duration run_time = ignore_cmp_and_stack_coverage_
                                ? absl::ZeroDuration()
                                : absl::Now() - start;

  bool new_coverage = false;
  if (execution_coverage_ != nullptr && !runtime_.skipping_requested() &&
      !(ignore_cmp_and_stack_coverage_ &&
        runtime_.external_failure_detected())) {
    new_coverage = corpus_coverage_.Update(
        execution_coverage_, /*edges_only=*/ignore_cmp_and_stack_coverage_);
    stats_.max_stack_used =
        std::max(stats_.max_stack_used, execution_coverage_->MaxStackUsed());
  }

  // Detects "fewer RecordOrDiff calls than recorded" while the current args are
  // still set, so that the counterexample can be printed.
  runtime_.CheckDiffRecordsAtInputEnd();
  runtime_.OnTestIterationEnd();
  runtime_.UnsetCurrentArgs();
  // Reporting a failure disables the reporter for the rest of the input, so
  // that the input reports at most one failure. A non-fatal failure doesn't
  // terminate the process, which may run more inputs (e.g., in the next batch
  // of a persistent-mode Centipede runner), so re-enable the reporter, which
  // also resets the crash type and signature, to report their failures.
  if (reporter_enabled_before_input && !runtime_.reporter_enabled()) {
    runtime_.EnableReporter(&stats_, [] { return absl::Now(); });
  }
  return {new_coverage, run_time};
}

void FuzzTestFuzzerImpl::MinimizeNonFatalFailureLocally(absl::BitGenRef prng) {
  // We try to minimize the counterexample until we reach a point where no new
  // failures are found.
  // We stop when run kMaxTriedWithoutFailure consecutive runs without finding a
  // smaller failure, but also add a time limit in case each iteration takes too
  // long.
  const absl::Time deadline =
      std::min(absl::Now() + absl::Minutes(1), time_limit_);
  int tries_without_failure = 0;
  constexpr int kMaxTriedWithoutFailure = 10000;
  while (tries_without_failure < kMaxTriedWithoutFailure &&
         absl::Now() < deadline) {
    FUZZTEST_CHECK(minimal_non_fatal_counterexample_.has_value())
        << "Caller didn't populate minimal_non_fatal_counterexample_";
    auto copy = *minimal_non_fatal_counterexample_;
    // Mutate a random number of times, in case one is not enough to
    // reach another failure, but prefer a low number of mutations (thus Zipf).
    for (int num_mutations = absl::Zipf(prng, 10); num_mutations >= 0;
         --num_mutations) {
      params_domain_.Mutate(copy.args, prng, {}, true);
    }
    // Only run it if it actually is different. Random mutations might
    // not actually change the value, or we have reached a minimum that can't be
    // minimized anymore.
    if (SerializeIRObject(params_domain_.SerializeCorpus(
            minimal_non_fatal_counterexample_->args)) !=
        SerializeIRObject(params_domain_.SerializeCorpus(copy.args))) {
      RunOneInput(copy);
      if (runtime_.external_failure_detected()) {
        // Found a smaller one, record it and reset the counter.
        minimal_non_fatal_counterexample_ = std::move(copy);
        tries_without_failure = 0;
        continue;
      }
    }
    ++tries_without_failure;
  }
}

bool FuzzTestFuzzerImpl::RunInFuzzingMode(int* /*argc*/, char*** /*argv*/,
                                          const Configuration& configuration) {
  if (IsSilenceTargetEnabled()) SilenceTargetStdoutAndStderr();
  runtime_.SetCurrentTest(&test_, &configuration);
  runtime_.EnableReporter(&stats_, [] { return absl::Now(); });
  runtime_.SetSkippingRequested(false);
  bool success = false;
  fixture_driver_->RunFuzzTest([&] {
    if (runtime_.skipping_requested()) {
      absl::FPrintF(GetStderr(),
                    "[.] Skipping %s per request from the test setup.\n",
                    test_.full_name());
      success = true;
      return;
    }
    [[maybe_unused]] auto watchdog = runtime_.CreateWatchdog();
    PopulateLimits(configuration, execution_coverage_);
    runtime_.SetRunMode(RunMode::kFuzz);

    if (ReplayInputsIfAvailable(configuration)) {
      // If ReplayInputs returns, it means the replay didn't crash.
      // We don't want to actually run the fuzzer so exit now.
      success = true;
      return;
    }

    if (execution_coverage_ == nullptr) {
      absl::FPrintF(
          GetStderr(),
          "\n\n[!] To fuzz, please build with --config=fuzztest.\n\n\n");
      return;
    }

    stats_.total_edges = execution_coverage_->GetCounterMap().size();

    PRNG prng(seed_sequence_);

    if (!configuration.corpus_dir.empty()) {
      for (const char* var :
           {"FUZZTEST_TESTSUITE_OUT_DIR", "FUZZTEST_TESTSUITE_IN_DIR",
            "FUZZTEST_MINIMIZE_TESTSUITE_DIR"}) {
        if (std::getenv(var) != nullptr) {
          absl::FPrintF(GetStderr(),
                        "[!] Ignoring %s when --" FUZZTEST_FLAG_PREFIX
                        "corpus_dir is set.\n",
                        var);
        }
      }
    }

    if (configuration.minimize_corpus) {
      success = MinimizeCorpusForConfig(configuration);
      return;
    }

    if (configuration.corpus_dir.empty() &&
        MinimizeCorpusIfInMinimizationMode(prng)) {
      absl::FPrintF(
          GetStderr(),
          "[*] Selected %d corpus inputs in minimization mode - exiting.\n",
          stats_.useful_inputs);
      success = true;
      return;
    }

    if (!configuration.corpus_dir.empty()) {
      ValidateCorpusFormatAndSeedDirs(configuration);
      FUZZTEST_CHECK(CreateDirectory(configuration.corpus_dir))
          << "Failed to create corpus directory: " << configuration.corpus_dir;
      corpus_out_dir_ = configuration.corpus_dir;
      corpus_out_format_ = configuration.corpus_format;
      use_sha1_corpus_filenames_ = true;
      ForEachInputInDir(
          configuration.corpus_dir, configuration.corpus_format,
          [this](absl::string_view, std::optional<int>, Input input) {
            TrySampleAndUpdateInMemoryCorpus(std::move(input),
                                             /*write_to_file=*/false);
          });
      for (const std::string& seed_dir : configuration.seed_corpus_dirs) {
        if (seed_dir.empty()) continue;
        ForEachInputInDir(
            seed_dir, configuration.corpus_format,
            [this](absl::string_view, std::optional<int>, Input input) {
              TrySampleAndUpdateInMemoryCorpus(std::move(input),
                                               /*write_to_file=*/true);
            });
      }
      PopulateFromSeeds(/*corpus_files=*/{});
      if (corpus_.empty()) {
        TrySampleAndUpdateInMemoryCorpus(Input{params_domain_.Init(prng)});
      }
    } else {
      CorpusDatabase corpus_database(configuration);
      PopulateFromSeeds(
          corpus_database.GetCoverageInputsIfAny(test_.full_name()));
      InitializeCorpus(prng);
    }

    FUZZTEST_CHECK(!corpus_.empty())
        << "No seed input coverage registered. Test function "
           "might be uninstrumented?";

    constexpr size_t kRunsPerInit = 32000;
    size_t next_init = kRunsPerInit;
    if (const char* max_fuzzing_runs_env =
            getenv("FUZZTEST_MAX_FUZZING_RUNS")) {
      if (size_t max_fuzzing_runs;
          absl::SimpleAtoi(max_fuzzing_runs_env, &max_fuzzing_runs)) {
        absl::FPrintF(GetStderr(), "[.] Limiting to %d fuzzing runs.\n",
                      max_fuzzing_runs);
        runs_limit_ = stats_.runs + max_fuzzing_runs;
      } else {
        absl::FPrintF(GetStderr(),
                      "[!] Failed to parse FUZZTEST_MAX_FUZZING_RUNS as "
                      "non-negative integer - will not limit fuzzing runs.\n");
      }
    }

    const auto time_limit_per_test = configuration.GetTimeLimitPerTest();
    if (time_limit_per_test != absl::InfiniteDuration()) {
      absl::FPrintF(GetStderr(), "[.] Fuzzing timeout set to: %s\n",
                    absl::FormatDuration(time_limit_per_test));
      time_limit_ = stats_.start_time + time_limit_per_test;
    }

    runtime_.SetShouldTerminateOnNonFatalFailure(false);

    auto try_input_and_process_counterexample = [&](Input input) -> void {
      TrySampleAndUpdateInMemoryCorpus(std::move(input));

      if (minimal_non_fatal_counterexample_.has_value()) {
        // We found a failure, let's minimize it here.
        MinimizeNonFatalFailureLocally(prng);
        // Once we have minimized enough, let it crash with the best sample we
        // got.
        // TODO(sbenzaquen): Consider a different approach where we don't retry
        // the failing sample to force a crash. Instead, we could store the
        // information from the first failure and generate a report manually.
        runtime_.SetShouldTerminateOnNonFatalFailure(true);
        RunOneInput(*minimal_non_fatal_counterexample_);
      }
    };

    // First briefly try the initial values to account for seeded domains and
    // possible special values.
    constexpr int kInitialValuesToTry = 32;
    for (int i = 0; i < kInitialValuesToTry && !ShouldStop(); ++i) {
      try_input_and_process_counterexample({params_domain_.Init(prng)});
    }

    MutationMetadata mutation_metadata;
    if (auto* coverage = GetExecutionCoverage(); coverage != nullptr) {
      mutation_metadata.cmp_tables = &coverage->GetTablesOfRecentCompares();
    }
    // Fuzz corpus elements in round robin fashion.
    while (!ShouldStop()) {
      Input input_to_mutate = [&]() -> Input {
        // Try a brand new random element every now and then.
        // Otherwise, go to next corpus element in queue.
        if (stats_.runs > next_init) {
          next_init = stats_.runs + kRunsPerInit;
          return {params_domain_.Init(prng)};
        } else {
          size_t idx = static_cast<size_t>(corpus_distribution_(prng));
          FUZZTEST_CHECK(0 <= idx && idx < corpus_.size())
              << "Corpus input weights are outdated!\n";
          return corpus_[idx];
        }
      }();
      constexpr int kMutationsPerInput = 32;
      for (int i = 0; i < kMutationsPerInput; ++i) {
        if (ShouldStop()) break;
        Input mutation = input_to_mutate;
        MutateValue(mutation, prng, mutation_metadata);
        try_input_and_process_counterexample(std::move(mutation));
      }
    }

    absl::FPrintF(GetStderr(), "\n[.] Fuzzing was terminated.\n");
    runtime_.PrintFinalStatsOnDefaultSink();
    absl::FPrintF(GetStderr(), "\n");
    success = true;
  });
  runtime_.DisableReporter();
  runtime_.SetCurrentTest(nullptr, nullptr);
  return success;
}

absl::StatusOr<std::string> RegressionTestNameForCrashingInput(
    absl::string_view test_name, absl::string_view crashing_input_path) {
  absl::StatusOr<InputFileComponents> components = ParseCrashingInputFilename(
      std::string_view{crashing_input_path.data(), crashing_input_path.size()});
  if (!components.ok()) return std::move(components).status();
  return absl::StrCat(test_name, "/Regression/", components->bug_id);
}

}  // namespace fuzztest::internal
