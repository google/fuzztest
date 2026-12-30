// Copyright 2023 Google LLC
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

#include "./fuzztest/internal/centipede_adaptor.h"

#ifdef __APPLE__
#include <sys/sysctl.h>
#else                      // __APPLE__
#include <linux/limits.h>  // ARG_MAX
#endif                     // __APPLE__
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cinttypes>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>  // NOLINT
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <system_error>  // NOLINT
#include <thread>        // NOLINT: For thread::get_id() only.
#include <utility>
#include <vector>

#include "absl/algorithm/container.h"
#include "absl/base/no_destructor.h"
#include "absl/cleanup/cleanup.h"
#include "absl/container/flat_hash_map.h"
#include "absl/container/flat_hash_set.h"
#include "absl/functional/any_invocable.h"
#include "absl/functional/function_ref.h"
#include "absl/memory/memory.h"
#include "absl/random/distributions.h"
#include "absl/random/random.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/escaping.h"
#include "absl/strings/match.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_format.h"
#include "absl/strings/str_split.h"
#include "absl/strings/string_view.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "absl/types/span.h"
#include "./centipede/centipede_callbacks.h"
#include "./centipede/centipede_default_callbacks.h"
#include "./centipede/centipede_interface.h"
#include "./centipede/corpus_io.h"
#include "./centipede/engine_abi.h"
#include "./centipede/environment.h"
#include "./centipede/feature.h"
#include "./centipede/feature_set.h"
#include "./centipede/fuzztest_mutator.h"
#include "./centipede/in_process_centipede_callbacks.h"
#include "./centipede/mutation_data.h"
#include "./centipede/runner_interface.h"
#include "./centipede/runner_result.h"
#include "./centipede/stop.h"
#include "./centipede/workdir.h"
#include "./common/blob_file.h"
#include "./common/defs.h"
#include "./common/escaping.h"
#include "./common/hash.h"
#include "./common/logging.h"
#include "./common/remote_file.h"
#include "./common/temp_dir.h"
#include "./framework_shared/internal/execution_metadata.h"
#include "./framework_shared/sancov_runtime.h"
#include "./fuzztest/internal/any.h"
#include "./fuzztest/internal/configuration.h"
#include "./fuzztest/internal/domains/domain.h"
#include "./fuzztest/internal/fixture_driver.h"
#include "./fuzztest/internal/flag_name.h"
#include "./fuzztest/internal/io.h"
#include "./fuzztest/internal/logging.h"
#include "./fuzztest/internal/runtime.h"
#include "./fuzztest/internal/serialization.h"
#include "./fuzztest/internal/subprocess.h"
#include "./fuzztest/internal/table_of_recent_compares.h"

namespace fuzztest::internal {
namespace {

absl::StatusOr<std::vector<std::string>> GetProcessArgs() {
  std::vector<std::string> results;
#if defined(__APPLE__)
  // Reference:
  // https://chromium.googlesource.com/crashpad/crashpad/+/360e441c53ab4191a6fd2472cc57c3343a2f6944/util/posix/process_util_mac.cc
  char procargs[ARG_MAX];
  size_t procargs_size = sizeof(procargs);
  int mib[] = {CTL_KERN, KERN_PROCARGS2, getpid()};
  const int rv = sysctl(mib, sizeof(mib) / sizeof(mib[0]), procargs,
                        &procargs_size, nullptr, 0);
  if (rv != 0) {
    return absl::InternalError(
        "GetEnv: sysctl({CTK_KERN, KERN_PROCARGS2, ...}) failed");
  }
  if (procargs_size < sizeof(int)) {
    return absl::InternalError("GetEnv: procargs_size too small");
  }
  int argc = 0;
  std::memcpy(&argc, &procargs[0], sizeof(argc));
  size_t start_pos = sizeof(argc);
  // Find the end of the executable path.
  while (start_pos < procargs_size && procargs[start_pos] != 0) ++start_pos;
  if (start_pos == procargs_size) {
    return absl::NotFoundError("nothing after executable path");
  }
  // Find the beginning of the string area.
  while (start_pos < procargs_size && procargs[start_pos] == 0) ++start_pos;
  if (start_pos == procargs_size) {
    return absl::NotFoundError("nothing after executable path");
  }
  // Get the first argc c-strings without exceeding the boundary.
  for (int i = 0; i < argc; ++i) {
    const size_t current_argv_pos = start_pos;
    while (start_pos < procargs_size && procargs[start_pos] != 0) ++start_pos;
    if (start_pos == procargs_size) {
      return absl::InternalError("incomplete argv list in the procargs");
    }
    results.emplace_back(&procargs[current_argv_pos],
                         start_pos - current_argv_pos);
    ++start_pos;
  }
  return results;
#elif defined(__linux__)
  const int fd = open("/proc/self/cmdline", O_RDONLY);
  if (fd < 0) {
    return absl::InternalError(
        absl::StrCat("failed opening /proc/self/cmdline: ", strerror(errno)));
  }
  std::string args;
  while (true) {
    char buf[4096];
    const ssize_t read_size = read(fd, buf, sizeof(buf));
    if (read_size == 0) break;
    if (read_size < 0) {
      return absl::InternalError(
          absl::StrCat("failed reading /proc/self/cmdline: ", strerror(errno)));
    }
    args.append(buf, read_size);
  }
  if (close(fd) != 0) {
    return absl::InternalError(
        absl::StrCat("failed closing /proc/self/cmdline: ", strerror(errno)));
  }
  size_t start_pos = 0;
  while (start_pos < args.size()) {
    const size_t current_argv_pos = start_pos;
    while (start_pos < args.size() && args[start_pos] != 0) ++start_pos;
    results.emplace_back(&args[current_argv_pos], start_pos - current_argv_pos);
    ++start_pos;
  }
  return results;
#else  // !defined(__APPLE__) && !defined(__linux)
  return absl::UnimplementedError(
      absl::StrCat(__func__, "() not implemented on the platform"));
#endif
}

// TODO(xinhaoyuan): Consider passing rng seeds from the engine.
std::seed_seq GetRandomSeed() {
  const size_t seed = time(nullptr) + getpid() +
                      std::hash<std::thread::id>{}(std::this_thread::get_id());
  return std::seed_seq({seed, seed >> 32});
}

fuzztest::internal::Environment CreateDefaultCentipedeEnvironment() {
  fuzztest::internal::Environment env;
  // Will be set later using the test configuration.
  env.timeout_per_input = 0;
  // Will be set later using the test configuration.
  env.rss_limit_mb = 0;
  // Do not limit the address space as the fuzzing engine needs a
  // lot of address space. rss_limit_mb will be used for OOM
  // detection.
  env.address_space_limit_mb = 0;
  return env;
}

std::vector<std::string> GetEnvDiffForBinaries() {
  // When running a test binary in a subprocess, we don't want these environment
  // variables to be inherited and affect the execution of the tests.
  //
  // See list of environment variables here:
  // https://bazel.build/reference/test-encyclopedia#initial-conditions
  std::vector<std::string> env_diff = {
      "-TEST_DIAGNOSTICS_OUTPUT_DIR",              //
      "-TEST_INFRASTRUCTURE_FAILURE_FILE",         //
      "-TEST_LOGSPLITTER_OUTPUT_FILE",             //
      "-TEST_PREMATURE_EXIT_FILE",                 //
      "-TEST_RANDOM_SEED",                         //
      "-TEST_RUN_NUMBER",                          //
      "-TEST_SHARD_INDEX",                         //
      "-TEST_SHARD_STATUS_FILE",                   //
      "-TEST_TOTAL_SHARDS",                        //
      "-TEST_UNDECLARED_OUTPUTS_ANNOTATIONS_DIR",  //
      "-TEST_UNDECLARED_OUTPUTS_DIR",              //
      "-TEST_WARNINGS_OUTPUT_FILE",                //
      "-GTEST_OUTPUT",                             //
      "-XML_OUTPUT_FILE"};
  return env_diff;
}

fuzztest::internal::Environment CreateCentipedeEnvironmentFromConfiguration(
    const Configuration& configuration, absl::string_view workdir,
    absl::string_view test_name, RunMode run_mode) {
  fuzztest::internal::Environment env = CreateDefaultCentipedeEnvironment();
  constexpr absl::Duration kUnitTestDefaultDuration = absl::Seconds(1);
  env.fuzztest_multi_test_mode_soon_to_be_removed = false;
  if (configuration.time_limit_per_input < absl::InfiniteDuration()) {
    const int64_t time_limit_seconds =
        absl::ToInt64Seconds(configuration.time_limit_per_input);
    if (time_limit_seconds < 1) {
      absl::FPrintF(
          GetStderr(),
          "[!] Input time limit %s is too small - rounding up to one second\n",
          absl::StrCat(configuration.time_limit_per_input));
    }
    env.timeout_per_input = std::clamp<decltype(env.timeout_per_input)>(
        time_limit_seconds, 1,
        std::numeric_limits<decltype(env.timeout_per_input)>::max());
  }
  constexpr size_t kMiB = 1024 * 1024;
  FUZZTEST_CHECK(configuration.rss_limit % kMiB == 0)
      << "configuration.rss_limit is not a multiple of MiB.";
  env.rss_limit_mb = configuration.rss_limit / kMiB;
  constexpr size_t kKiB = 1024;
  FUZZTEST_CHECK(configuration.stack_limit % kKiB == 0)
      << "configuration.stack_limit is not a multiple of KiB.";
  env.stack_limit_kb = configuration.stack_limit / kKiB;
  env.populate_binary_info = false;
  const auto args = GetProcessArgs();
  FUZZTEST_CHECK(args.ok()) << absl::StrCat(
      "failed to get the original process args: ", args.status());
  env.binary.clear();
  for (const auto& arg : *args) {
    // We need shell escaping, because env.binary will be passed to system(),
    // which uses the default shell.
    absl::StrAppend(&env.binary, env.binary.empty() ? "" : " ",
                    ShellEscape(arg));
  }
  absl::StrAppend(
      &env.binary,
      " --" FUZZTEST_FLAG_PREFIX "internal_override_fuzz_test=", test_name);
  absl::Duration total_time_limit = configuration.GetTimeLimitPerTest();
  // TODO(xinhaoyuan): Consider using unset optional duration instead of zero
  // duration as the special value.
  if (total_time_limit == absl::ZeroDuration() &&
      run_mode == RunMode::kUnitTest) {
    total_time_limit = kUnitTestDefaultDuration;
    // When smoke testing (unguided fuzzing with the hardcoded unit-size
    // duration), skip triaging to allow crash to be reported even when the
    // crash handling (stack trace dumping) took longer than the set duration.
    // This is an intended trade-off: reporting the crash within the short
    // duration matters more than confirming the reproducer.
    env.skip_batch_triage = true;
    FUZZTEST_LOG_FIRST_N(INFO, 1)
        << "Crash triage is skipped when running with the default unit test "
           "duration: the suspect input of a crashing batch is saved as the "
           "reproducer without being re-executed for confirmation, and the "
           "crashing batch is not saved for crashes that need multiple inputs "
           "to reproduce. To enable triage, set the duration explicitly with "
           "--" FUZZTEST_FLAG_PREFIX "fuzz_for.";
  }
  {
    Configuration single_test_configuration = configuration;
    single_test_configuration.fuzz_tests_in_current_shard = {
        std::string{test_name}};
    single_test_configuration.time_limit = total_time_limit;
    single_test_configuration.time_budget_type = TimeBudgetType::kTotal;
    env.UpdateWithTargetConfig(single_test_configuration);
    env.fuzztest_configuration = "(null)";
  }

  absl::StrAppend(&env.binary,
                  " --" FUZZTEST_FLAG_PREFIX
                  "internal_override_total_time_limit=",
                  total_time_limit);
  if (configuration.crashing_input_to_reproduce.has_value()) {
    absl::StrAppend(&env.binary,
                    " --" FUZZTEST_FLAG_PREFIX
                    "internal_crashing_input_to_reproduce=",
                    *configuration.crashing_input_to_reproduce);
    env.crash_id = *configuration.crashing_input_to_reproduce;
    env.replay_crash = true;
  }
  env.coverage_binary = (*args)[0];
  env.binary_name = std::filesystem::path{(*args)[0]}.filename();
  env.binary_hash = "DUMMY_HASH";
  env.env_diff_for_binaries = GetEnvDiffForBinaries();
  env.exit_on_crash = !configuration.continue_after_crash ||
                      // Always fail on crash for reproducer tests.
                      configuration.crashing_input_to_reproduce.has_value();
  env.print_runner_log = configuration.print_subprocess_log;
  env.runner_cleanup_timeout = configuration.subprocess_cleanup_timeout;
  env.workdir = workdir;
  auto warn_ignored_testsuite_env_vars = [](absl::string_view reason) {
    for (const char* var :
         {"FUZZTEST_TESTSUITE_OUT_DIR", "FUZZTEST_TESTSUITE_IN_DIR",
          "FUZZTEST_MINIMIZE_TESTSUITE_DIR"}) {
      if (std::getenv(var) != nullptr) {
        absl::FPrintF(GetStderr(), "[!] Ignoring %s when %s.\n", var, reason);
      }
    }
  };
  if (configuration.corpus_database.empty()) {
    if (total_time_limit != absl::InfiniteDuration()) {
      absl::FPrintF(GetStderr(), "[.] Fuzzing timeout set to: %s\n",
                    absl::FormatDuration(total_time_limit));
      env.stop_at = absl::Now() + total_time_limit;
    }
    if (configuration.corpus_dir.empty()) {
      env.first_corpus_dir_output_only = true;
      if (const char* corpus_out_dir_chars =
              std::getenv("FUZZTEST_TESTSUITE_OUT_DIR")) {
        env.corpus_dir.push_back(corpus_out_dir_chars);
      } else {
        env.corpus_dir.push_back("");
      }
      if (const char* corpus_in_dir_chars =
              std::getenv("FUZZTEST_TESTSUITE_IN_DIR")) {
        env.corpus_dir.push_back(corpus_in_dir_chars);
      }
    } else {
      warn_ignored_testsuite_env_vars("--" FUZZTEST_FLAG_PREFIX
                                      "corpus_dir is set");
    }
    if (const char* max_fuzzing_runs =
            std::getenv("FUZZTEST_MAX_FUZZING_RUNS")) {
      if (!absl::SimpleAtoi(max_fuzzing_runs, &env.num_runs)) {
        absl::FPrintF(
            GetStderr(),
            "[!] Cannot parse env FUZZTEST_MAX_FUZZING_RUNS=%s - will "
            "not limit fuzzing runs.\n",
            max_fuzzing_runs);
        env.num_runs = std::numeric_limits<size_t>::max();
      }
    }
  } else {
    // Not setting env.stop_at since current update_corpus logic in Centipede
    // would propagate that.
    warn_ignored_testsuite_env_vars("the corpus database is set");
    if (const char* max_fuzzing_runs =
            std::getenv("FUZZTEST_MAX_FUZZING_RUNS")) {
      absl::FPrintF(GetStderr(),
                    "[!] Ignoring FUZZTEST_MAX_FUZZING_RUNS when the "
                    "corpus database is set.\n");
    }
  }
  return env;
}

StopCondition global_stop_condition;

void InstallCentipedeTerminationHandler() {
  [[maybe_unused]] static bool install_once = [] {
    if (const char* disabled = std::getenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
        disabled != nullptr) {
      absl::FPrintF(GetStderr(), "[*] FUZZTEST_DISABLE_SIGNAL_HANDLERS=%s\n",
                    disabled);
    }

    constexpr std::pair<int, absl::string_view> kTerminationSignals[] = {
        {SIGTERM, "SIGTERM"}, {SIGHUP, "SIGHUP"}, {SIGINT, "SIGINT"}};
    for (const auto& [signum, signame] : kTerminationSignals) {
      if (IsSignalHandlerDisabled(signame)) {
        absl::FPrintF(GetStderr(), "[*] Not installing handlers for: %s\n",
                      signame);
        continue;
      }
      struct sigaction new_sigact = {};
      sigemptyset(&new_sigact.sa_mask);
      new_sigact.sa_handler = [](int signum) {
        Runtime::instance().SetTerminationRequested();
        const int fd =
            GetStderrFdDup() != -1 ? GetStderrFdDup() : STDERR_FILENO;
        if (signum == SIGTERM) {
          global_stop_condition.RequestStop(EXIT_SUCCESS, "SIGTERM received");
          constexpr char kMsg[] =
              "\n[!] SIGTERM received - stopping fuzzing.\n";
          write(fd, kMsg, sizeof(kMsg) - 1);
          return;
        } else if (signum == SIGHUP) {
          global_stop_condition.RequestStop(EXIT_SUCCESS, "SIGHUP received");
          constexpr char kMsg[] = "\n[!] SIGHUP received - stopping fuzzing.\n";
          write(fd, kMsg, sizeof(kMsg) - 1);
          return;
        } else if (signum == SIGINT) {
          global_stop_condition.RequestStop(EXIT_SUCCESS, "SIGINT received");
          constexpr char kMsg[] = "\n[!] SIGINT received - stopping fuzzing.\n";
          write(fd, kMsg, sizeof(kMsg) - 1);
          return;
        }
        constexpr char kMsg[] =
            "\n[!] Unexpected signal received - aborting.\n";
        write(fd, kMsg, sizeof(kMsg) - 1);
        std::abort();
      };

      // We make use of the SA_ONSTACK flag so that signal handlers are
      // executed on a separate stack. This is needed to properly handle
      // cases where stack space is limited and the delivery of a signal
      // needs to be properly handled.
      new_sigact.sa_flags = SA_ONSTACK;

      FUZZTEST_PCHECK(sigaction(signum, &new_sigact, nullptr) == 0)
          << "Error installing signal handler";
    }
    return true;
  }();
}

int RunCentipede(const Environment& env,
                 const std::optional<std::string>& centipede_command,
                 RunnerCallbacks* runner_callbacks = nullptr) {
  FUZZTEST_CHECK(!IsCentipedeRunner())
      << "Unexpected RunCentipede() in runner mode.";
  if (Runtime::instance().termination_requested()) {
    absl::FPrintF(GetStderr(),
                  "Not running Centipede due to termination requested - "
                  "returning with success\n");
    return EXIT_SUCCESS;
  }
  if (centipede_command.has_value()) {
    std::string cmdline = "exec 2>&1 ";
    absl::StrAppend(&cmdline, *centipede_command);
    for (const auto& flag : env.CreateFlags()) {
      absl::StrAppend(&cmdline, " ");
      absl::StrAppend(&cmdline, ShellEscape(flag));
    }
    absl::FPrintF(GetStderr(), "[.] Running Centipede command %s\n", cmdline);
    const std::vector<std::string> shell_cmd = {"/bin/sh", "-c",
                                                std::move(cmdline)};
    const TerminationStatus status = RunCommandWithCallbacks(
        shell_cmd,
        [](absl::string_view stdout_output) {
          std::fwrite(stdout_output.data(), 1, stdout_output.size(),
                      GetStderr());
        },
        [](absl::string_view stderr_output) {
          std::fwrite(stderr_output.data(), 1, stderr_output.size(),
                      GetStderr());
        },
        [] { return Runtime::instance().termination_requested(); },
        /*environment=*/std::nullopt);
    if (status.Signaled()) {
      // Encoding signaled exit similarly as Bash.
      return 128 + static_cast<int>(std::get<SignalT>(status.Status()));
    }
    FUZZTEST_CHECK(status.Exited())
        << "Termination status must be Exited if not Signaled";
    return static_cast<int>(std::get<ExitCodeT>(status.Status()));
  }
  global_stop_condition.ClearStopRequest();
  global_stop_condition.SetStopTime(absl::InfiniteFuture());
  if (runner_callbacks != nullptr) {
    FuzzTestAdapterManager adapter_manager =
        CreateFuzzTestAdapterManager(runner_callbacks);
    InProcessCentipedeCallbacksFactory factory(&adapter_manager);
    // Disable tracing outside of the input executions, which enable tracing by
    // themselves.
    const bool old_traced =
        SanCovRuntimeSetCurrentThreadTraced(/*traced=*/false);
    const int result = CentipedeMain(env, factory, &global_stop_condition);
    SanCovRuntimeSetCurrentThreadTraced(old_traced);
    return result;
  }
  static absl::NoDestructor<DefaultCallbacksFactory<CentipedeDefaultCallbacks>>
      factory;
  return CentipedeMain(env, *factory, &global_stop_condition);
}

// Single-process fuzzing, opted into with FUZZTEST_SINGLE_PROCESS=1.
//
// The Centipede engine runs in the test process and executes the inputs in
// this process (`InProcessCentipedeCallbacks`), instead of in runner
// subprocesses that re-run the test binary. This is meant for tests whose code
// under test runs in other processes (e.g. servers of an integration test,
// whose coverage the test passes on with `CentipedeSetExecutionResult()`), and
// whose environment must be set up only once. A crash of the test process
// itself ends fuzzing (there is no runner to isolate it).
bool IsSingleProcessFuzzingRequested() {
  return absl::NullSafeStringView(std::getenv("FUZZTEST_SINGLE_PROCESS")) ==
         "1";
}

}  // namespace

bool IsCentipedeRunner() {
  return std::getenv("CENTIPEDE_RUNNER_FLAGS") != nullptr;
}

std::vector<std::string> ListCrashIdsUsingCentipede(
    const Configuration& configuration, absl::string_view test_name) {
  // Do not invoke Centipede to list crashes as a runner, which is also
  // unnecessary.
  if (IsCentipedeRunner()) return {};
  std::vector<std::string> results;
  TempDir workspace("/tmp/fuzztest-");
  auto env = CreateCentipedeEnvironmentFromConfiguration(
      configuration, /*workdir=*/"", test_name, Runtime::instance().run_mode());
  env.list_crash_ids = true;
  env.list_crash_ids_file =
      std::filesystem::path{workspace.path()} / "crash_ids";

  const int centipede_ret = RunCentipede(env, configuration.centipede_command);
  if (centipede_ret != EXIT_SUCCESS) {
    absl::FPrintF(GetStderr(),
                  "[!] Cannot list crash IDs using Centipede - returning "
                  "empty results.\n");
    return {};
  }
  const auto contents = ReadFile(env.list_crash_ids_file);
  if (!contents.has_value()) {
    absl::FPrintF(GetStderr(),
                  "[!] Cannot read the result file from listing crash IDs "
                  "with Centipede - returning empty results.\n");
    return {};
  }
  if (contents->empty()) {
    return {};
  }
  return absl::StrSplit(*contents, '\n');
}

class CentipedeAdaptorRunnerCallbacks
    : public fuzztest::internal::RunnerCallbacks {
 public:
  CentipedeAdaptorRunnerCallbacks(Runtime* runtime,
                                  FuzzTestFuzzerImpl* fuzzer_impl,
                                  const Configuration* configuration)
      : runtime_(*runtime),
        fuzzer_impl_(*fuzzer_impl),
        configuration_(*configuration),
        prng_(GetRandomSeed()) {
    if (configuration_.diff_mode != DiffMode::kNone &&
        configuration_.only_replay &&
        !configuration_.crashing_input_to_reproduce.has_value()) {
      runtime_.EnableDiffMode(configuration_.diff_mode);
    }
  }

  bool Execute(void* input) override {
    const auto* input_object =
        reinterpret_cast<const FuzzTestFuzzerImpl::Input*>(input);
    // Always consume the pending diff expectations and clear any previously
    // recorded metadata, even if the input is not executed below, so that state
    // never leaks into another input.
    std::optional<std::string> expectations;
    if (pending_expectations_input_ == input) {
      expectations = std::move(pending_expectations_);
    }
    pending_expectations_.reset();
    pending_expectations_input_ = nullptr;
    recorded_metadata_.clear();
    recorded_metadata_input_ = nullptr;

    // Disable tracing until running the property function in
    // `CentipedeFxitureDriver::RunFuzzTestIteration()`
    const bool old_traced =
        SanCovRuntimeSetCurrentThreadTraced(/*traced=*/false);
    absl::Cleanup tracing_restorer = [old_traced] {
      SanCovRuntimeSetCurrentThreadTraced(old_traced);
    };
    if (runtime_.termination_requested()) {
      absl::FPrintF(GetStderr(),
                    "[.] Termination requested - not executing input.\n");
      return false;
    }
    if (runtime_.diff_active()) {
      const bool unparsable = unparsable_inputs_.contains(input);
      // The runtime reports, at the end of the input, an input without a
      // baseline that completes, and an unparsable input with a baseline.
      runtime_.BeginDiffInput(std::move(expectations), unparsable);
      if (unparsable) {
        // Do not execute the random substitute in diff mode: a crash,
        // EXPECT_* failure, or GTEST_SKIP() on the substitute would mask an
        // unparsable-input-with-baseline error (or log spurious crashes during
        // --fuzztest_record).
        runtime_.ResetCrashType();
        runtime_.SetExternalFailureDetected(false);
        runtime_.SetSkippingRequested(false);
        const bool reporter_enabled_before_input = runtime_.reporter_enabled();
        runtime_.CheckDiffRecordsAtInputEnd();
        if (reporter_enabled_before_input && !runtime_.reporter_enabled()) {
          runtime_.EnableReporter(&fuzzer_impl_.stats_,
                                  [] { return absl::Now(); });
        }
        (void)runtime_.TakeRecordedDiffContainer();
        return true;
      }
    }
    // We should avoid doing anything other than executing the input here so
    // that we don't affect the execution time.
    fuzzer_impl_.RunOneInput(*input_object);
    if (runtime_.external_failure_detected()) {
      // If `PrintReport()` ran during the input, its crash metadata listener
      // has already called `CentipedeSetFailure()` (first call wins), and
      // `RunOneInput()` has since re-enabled the reporter and reset
      // `crash_type()`, so the call below is a no-op formatting `"Generic
      // crash"`. When `PrintReport()` was skipped (e.g., `continue_after_crash`
      // or batch-triage re-execution), `crash_type()` and `crash_signature()`
      // are still set and this emits the same formatted failure to Centipede.
      runtime_.FormatCrashMetadata(
          /*is_setup_failure=*/false,
          [](absl::string_view description, absl::string_view signature) {
            CentipedeSetFailure(description.data(), description.size(),
                                signature.data(), signature.size());
          });
    }
    if (runtime_.diff_active()) {
      if (const std::optional<std::string> container =
              runtime_.TakeRecordedDiffContainer();
          container.has_value()) {
        recorded_metadata_input_ = input;
        recorded_metadata_.assign(container->begin(), container->end());
      }
    }
    return true;
  }

  void GetPresetSeedInputs(
      const std::function<void(void*)>& seed_callback) override {
    std::vector<GenericDomainCorpusType> seeds =
        fuzzer_impl_.fixture_driver_->GetSeeds();
    for (const auto& seed : seeds) {
      auto* input = new FuzzTestFuzzerImpl::Input{std::move(seed)};
      seed_callback(reinterpret_cast<void*>(input));
    }
  }

  void* GetRandomSeedInput() override {
    auto seed = fuzzer_impl_.params_domain_.Init(prng_);
    return reinterpret_cast<void*>(
        new FuzzTestFuzzerImpl::Input{std::move(seed)});
  }

  std::string GetSerializedTargetConfig() override {
    return configuration_.Serialize();
  }

  bool HasCustomMutator() const override { return true; }

  void SerializeInput(
      void* input, const std::function<void(ByteSpan)>& bytes_sink) override {
    auto* input_object = reinterpret_cast<FuzzTestFuzzerImpl::Input*>(input);
    std::string serialized_input = SerializeIRObject(
        fuzzer_impl_.params_domain_.SerializeCorpus(input_object->args));
    bytes_sink({reinterpret_cast<const uint8_t*>(serialized_input.data()),
                serialized_input.size()});
  }

  void* DeserializeInput(ByteSpan input_bytes) override {
    auto parse_result = fuzzer_impl_.TryParse(
        {(const char*)input_bytes.data(), input_bytes.size()});
    if (parse_result.ok()) {
      return reinterpret_cast<void*>(
          new FuzzTestFuzzerImpl::Input{*std::move(parse_result)});
    }
    void* substitute = reinterpret_cast<void*>(
        new FuzzTestFuzzerImpl::Input{fuzzer_impl_.params_domain_.Init(prng_)});
    // In the diff mode, the random substitute must not be recorded or
    // compared, so remember that the input was unparsable.
    if (runtime_.diff_active()) unparsable_inputs_.insert(substitute);
    return substitute;
  }

  // Incremental differential fuzzing: the baseline of an input is exchanged
  // with the engine as custom input metadata. The engine persists what
  // `GetCustomMetadata` returns and passes it back via `SetCustomMetadata`
  // before a later execution of the same input.
  void SetCustomMetadata(void* input, ByteSpan metadata) override {
    if (!runtime_.diff_active()) return;
    pending_expectations_input_ = input;
    if (metadata.empty()) {
      pending_expectations_.emplace();
    } else {
      pending_expectations_.emplace(
          reinterpret_cast<const char*>(metadata.data()), metadata.size());
    }
  }

  ByteArray GetCustomMetadata(void* input) override {
    if (recorded_metadata_input_ != input) return {};
    return recorded_metadata_;
  }

  void FreeInput(void* input) override {
    unparsable_inputs_.erase(input);
    if (pending_expectations_input_ == input) {
      pending_expectations_.reset();
      pending_expectations_input_ = nullptr;
    }
    if (recorded_metadata_input_ == input) {
      recorded_metadata_.clear();
      recorded_metadata_input_ = nullptr;
    }
    auto it = cmp_tables_.find(input);
    if (it != cmp_tables_.end()) {
      delete it->second;
      cmp_tables_.erase(it);
    }
    delete reinterpret_cast<FuzzTestFuzzerImpl::Input*>(input);
  }

  void* Mutate(void* origin,
               const ExecutionMetadata& origin_metadata) override {
    const auto* origin_object =
        reinterpret_cast<const FuzzTestFuzzerImpl::Input*>(origin);
    auto* mutant = new FuzzTestFuzzerImpl::Input{*origin_object};
    auto& cmp_table = cmp_tables_[origin];
    if (cmp_table == nullptr) {
      cmp_table =
          new fuzztest::internal::TablesOfRecentCompares{/*compact=*/true};
      PopulateCmpEntries(origin_metadata, *cmp_table);
    }
    fuzzer_impl_.MutateValue(*mutant, prng_, {cmp_table});
    return mutant;
  }

  ~CentipedeAdaptorRunnerCallbacks() override {
    runtime_.UnsetCurrentArgs();
    runtime_.DisableDiffMode();
  }

 private:
  Runtime& runtime_;
  FuzzTestFuzzerImpl& fuzzer_impl_;
  const Configuration& configuration_;
  absl::BitGen prng_;
  absl::flat_hash_map<void*, fuzztest::internal::TablesOfRecentCompares*>
      cmp_tables_;
  // Incremental differential fuzzing: inputs that could not be parsed by the
  // current domains, the expectations set for the next input to execute, and
  // the custom metadata recorded by the most recent `Execute` call.
  absl::flat_hash_set<void*> unparsable_inputs_;
  void* pending_expectations_input_ = nullptr;
  std::optional<std::string> pending_expectations_;
  void* recorded_metadata_input_ = nullptr;
  ByteArray recorded_metadata_;
};

namespace {

// Whether the crash metadata from the runtime should be forwarded to Centipede.
// It must be set only while Centipede is able to receive failures, since
// `CentipedeSetFailure()` terminates the process otherwise.
//
// Note that it can be set while Centipede is unable to receive failures: in
// the runner mode it stays set once the test starts running, and with the
// in-process worker it is set for the whole `RunCentipede()` call, while
// Centipede can receive failures only while its runner adapter is alive. A
// failure outside of that makes `CentipedeSetFailure()` exit the process
// immediately without the complete failure report. This is not ideal, but the
// failure description is still written to stderr and the process still exits
// with a failure code, which can be detected by the controller or by whatever
// runs the test binary.
//
// TODO: b/587390979 - Let the framework finish the reporting instead of
// exiting early from `CentipedeSetFailure()`.
std::atomic<bool> forward_crash_metadata_to_centipede = false;

// Registers the listener that forwards the crash metadata to Centipede. The
// registration happens at most once in the process, since the runtime is
// process-wide and its listeners cannot be unregistered.
void RegisterCrashMetadataForwarderOnce(Runtime& runtime) {
  static const bool registered = [&runtime] {
    runtime.RegisterCrashMetadataListener(
        [](absl::string_view description, absl::string_view signature) {
          if (!forward_crash_metadata_to_centipede.load(
                  std::memory_order_relaxed)) {
            return;
          }
          CentipedeSetFailure(description.data(), description.size(),
                              signature.data(), signature.size());
        });
    return true;
  }();
  (void)registered;
}

void PopulateTestLimitsToCentipedeRunner(const Configuration& configuration) {
  if (const size_t stack_limit = configuration.stack_limit; stack_limit > 0) {
    absl::FPrintF(GetStderr(), "[.] Stack limit set to: %zu\n", stack_limit);
    CentipedeSetStackLimit(/*stack_limit_kb=*/stack_limit >> 10);
  }
  if (configuration.rss_limit > 0) {
    absl::FPrintF(GetStderr(), "[.] RSS limit set to: %zu\n",
                  configuration.rss_limit);
    CentipedeSetRssLimit(/*rss_limit_mb=*/configuration.rss_limit >> 20);
  }
  if (configuration.time_limit_per_input < absl::InfiniteDuration()) {
    int64_t time_limit_seconds =
        absl::ToInt64Seconds(configuration.time_limit_per_input);
    if (time_limit_seconds < 1) {
      absl::FPrintF(
          GetStderr(),
          "[!] Input time limit %s is too small - rounding up to one second\n",
          absl::StrCat(configuration.time_limit_per_input));
      time_limit_seconds = 1;
    }
    absl::FPrintF(GetStderr(),
                  "[.] Per-input time limit set to: %" PRId64 "s\n",
                  time_limit_seconds);
    CentipedeSetTimeoutPerInput(time_limit_seconds);
  }
}

}  // namespace

class CentipedeFixtureDriver : public UntypedFixtureDriver {
 public:
  CentipedeFixtureDriver(
      Runtime& runtime, const FuzzTest& test,
      std::unique_ptr<UntypedFixtureDriver> orig_fixture_driver)
      : runtime_(runtime),
        test_(test),
        orig_fixture_driver_(std::move(orig_fixture_driver)) {}

  void RunFuzzTest(absl::AnyInvocable<void() &&> run_fuzz_test_once) override {
    printed_report_in_process_ = false;
    orig_fixture_driver_->RunFuzzTest([&, this] {
      if (runtime_.skipping_requested()) {
        absl::FPrintF(GetStderr(),
                      "[.] Skipping %s per request from the test setup.\n",
                      test_.full_name());
        if (!runner_mode) return;
        if (const char* indicator =
                std::getenv("FUZZTEST_SKIPPED_TEST_INDICATOR_FILE");
            indicator != nullptr) {
          absl::FPrintF(GetStderr(), "[.] Touching the indicator file %s\n",
                        indicator);
          WriteFile(indicator, "");
        }
        CentipedeSetFailureDescription("SETUP FAILURE: Test is skipped");
        return;
      }
      FUZZTEST_CHECK(configuration_ != nullptr)
          << "Setting up a fuzz test without configuration!";
      PopulateTestLimitsToCentipedeRunner(*configuration_);
      std::move(run_fuzz_test_once)();
      // Skipping could be requested inside iterations, but it should not be
      // exposed outside.
      runtime_.SetSkippingRequested(false);
    });
  }

  void RunFuzzTestIteration(
      absl::AnyInvocable<void() &&> run_iteration_once) override {
    if (configuration_ != nullptr && configuration_->minimize_corpus) {
      // Clear any inline 8-bit counters dirtied by deserialization or domain
      // value construction before executing the property function, so
      // minimization sees deterministic coverage of the test body itself.
      SanCovRuntimeClearCoverage(/*full_clear=*/true);
    }
    // Enable tracing for the property function.
    const bool old_traced =
        SanCovRuntimeSetCurrentThreadTraced(/*traced=*/true);
    absl::Cleanup tracing_restorer = [old_traced] {
      SanCovRuntimeSetCurrentThreadTraced(old_traced);
    };
    orig_fixture_driver_->RunFuzzTestIteration([&, this] {
      if (use_legacy_runtime_) CentipedePrepareProcessing();
      std::move(run_iteration_once)();
    });
    // Print the counterexample report while `Runtime::current_args_` is still
    // set (`GTest_EventListener` already printed it if it came from GoogleTest
    // in unit-test mode, and `PrintReport()` only prints once per input).
    // Guard with `!printed_report_in_process_` so Centipede batch triage
    // re-executions do not print duplicate reports or overwrite crash metadata.
    if (print_report_on_external_failure_ && !printed_report_in_process_ &&
        runtime_.external_failure_detected()) {
      runtime_.PrintReportOnDefaultSink(/*is_fatal=*/false);
    }
    if (!runtime_.reporter_enabled()) {
      printed_report_in_process_ = true;
    }
    if (runtime_.skipping_requested() ||
        runtime_.run_mode() == RunMode::kUnitTest) {
      CentipedeSetExecutionResult(nullptr, 0);
    }
    CentipedeFinalizeProcessing();
  }

  void Test(MoveOnlyAny&& args_untyped) const override {
    orig_fixture_driver_->Test(std::move(args_untyped));
  }

  std::vector<GenericDomainCorpusType> GetSeeds() const override {
    return orig_fixture_driver_->GetSeeds();
  }

  UntypedDomain GetDomains() const override {
    return orig_fixture_driver_->GetDomains();
  }

  bool SupportsRawCorpusFormat() const override {
    return orig_fixture_driver_->SupportsRawCorpusFormat();
  }

  absl::StatusOr<GenericDomainCorpusType> ParseRawBytes(
      absl::string_view data) const override {
    return orig_fixture_driver_->ParseRawBytes(data);
  }

  absl::StatusOr<std::string> ToRawBytes(
      const GenericDomainCorpusType& corpus_value) const override {
    return orig_fixture_driver_->ToRawBytes(corpus_value);
  }

  void set_configuration(const Configuration* configuration) {
    configuration_ = configuration;
  }

  // Sets whether the iterations are driven by the legacy FuzzTest runtime
  // (e.g. `ReplayInputsIfAvailable`) instead of the Centipede runner or
  // adapter, in which case this driver needs to prepare the processing for
  // each iteration by itself.
  void set_use_legacy_runtime(bool use_legacy_runtime) {
    use_legacy_runtime_ = use_legacy_runtime;
  }

  void set_print_report_on_external_failure(bool v) {
    print_report_on_external_failure_ = v;
  }

 private:
  const Configuration* configuration_ = nullptr;
  bool use_legacy_runtime_ = false;
  bool print_report_on_external_failure_ = false;
  bool printed_report_in_process_ = false;
  Runtime& runtime_;
  const FuzzTest& test_;
  const bool runner_mode = IsCentipedeRunner();
  std::unique_ptr<UntypedFixtureDriver> orig_fixture_driver_;
};

CentipedeFuzzerAdaptor::CentipedeFuzzerAdaptor(
    const FuzzTest& test, std::unique_ptr<UntypedFixtureDriver> fixture_driver)
    : test_(test),
      centipede_fixture_driver_(new CentipedeFixtureDriver(
          runtime_, test, std::move(fixture_driver))),
      fuzzer_impl_(test_, absl::WrapUnique(centipede_fixture_driver_)) {
  FUZZTEST_CHECK(centipede_fixture_driver_ != nullptr)
      << "Invalid fixture driver!";
}

bool CentipedeFuzzerAdaptor::RunInUnitTestMode(
    const Configuration& configuration) {
  return Run(/*argc=*/nullptr, /*argv=*/nullptr, RunMode::kUnitTest,
             configuration);
}

bool CentipedeFuzzerAdaptor::RunInFuzzingMode(
    int* argc, char*** argv, const Configuration& configuration) {
  return Run(argc, argv, RunMode::kFuzz, configuration);
}

bool CentipedeFuzzerAdaptor::ReplayCrashInSingleProcess(
    const Configuration& configuration) {
  // Follow the legacy engine behavior to force fuzzing mode.
  runtime_.SetRunMode(RunMode::kFuzz);
  TempDir crash_export_dir("fuzztest_crash");
  auto export_crash_env = CreateCentipedeEnvironmentFromConfiguration(
      configuration, /*workdir=*/"", test_.full_name(), runtime_.run_mode());
  std::string crash_file =
      (std::filesystem::path(crash_export_dir.path()) / "crash").string();
  export_crash_env.export_crash_file = crash_file;
  export_crash_env.replay_crash = false;
  export_crash_env.export_crash = true;
  if (RunCentipede(export_crash_env, configuration.centipede_command) !=
      EXIT_SUCCESS) {
    absl::FPrintF(
        GetStderr(),
        "[!] Encountered error when using Centipede to export the crash "
        "input.\n");
    return false;
  }
  CentipedeAdaptorRunnerCallbacks runner_callbacks(&runtime_, &fuzzer_impl_,
                                                   &configuration);
  static char replay_argv0[] = "replay_argv";
  char* replay_argv[] = {replay_argv0, crash_file.data()};

  int result = 0;
  centipede_fixture_driver_->RunFuzzTest([&] {
    result = fuzztest::internal::RunnerMain(/*argc=*/2, replay_argv,
                                            runner_callbacks);
  });
  return result == 0;
}

struct ReportSink {
  friend void AbslFormatFlush(ReportSink*, absl::string_view v) {
    absl::FPrintF(GetStderr(), "%s", v);
  }
};

absl::Status ExportReproducersFromCentipede(
    const Environment& env, const FuzzTest& test,
    const Configuration& configuration) {
  FUZZTEST_CHECK(!Runtime::instance().running_in_process_worker())
      << "ExportReproducersFromCentipede must run outside the in-process "
         "worker scope.";
  const auto output = GetReproducerOutputLocation(/*is_fatal=*/false);
  if (output.type == ReproducerOutputLocation::Type::kUnspecified)
    return absl::OkStatus();

  TempDir exported_crash_dir("fuzztest_crashes");
  auto export_crash_env = env;
  export_crash_env.crashes_to_files = exported_crash_dir.path();
  if (const int export_exit_code =
          RunCentipede(export_crash_env, configuration.centipede_command);
      export_exit_code != 0) {
    return absl::InternalError(absl::StrCat(
        "got error while exporting reproducers from Centipede. Exit code: ",
        export_exit_code));
  }
  const absl::StatusOr<std::vector<std::string>> exported_crash_files =
      RemoteListFiles(exported_crash_dir.path().c_str(),
                      /*recursively=*/false);
  if (!exported_crash_files.ok()) {
    return absl::InternalError(
        absl::StrCat("got error status while listing exported crash dir: ",
                     exported_crash_files.status()));
  }
  if (exported_crash_files->empty()) return absl::OkStatus();
  absl::FPrintF(GetStderr(), "\n==== Saving reproducers\n");

  switch (output.type) {
    case ReproducerOutputLocation::Type::kUserSpecified:
      absl::FPrintF(GetStderr(),
                    "[.] Saving reproducers to user specified dir %s\n",
                    output.dir_path);
      break;
    case ReproducerOutputLocation::Type::kTestUndeclaredOutputs:
      absl::FPrintF(GetStderr(),
                    "[.] Saving reproducers using "
                    "TEST_UNDECLARED_OUTPUTS_DIR to %s\n",
                    output.dir_path);
      break;
    default:
      FUZZTEST_LOG(FATAL) << "unsupported reproducer output location type "
                             "to report reproducers from Centipede";
  }

  // Will be set when there is only one reproducer - nullopt otherwise.
  std::optional<std::string> single_reproducer_path;
  for (const auto& exported_crash_file : *exported_crash_files) {
    if (!absl::EndsWith(exported_crash_file, ".data")) {
      continue;
    }
    const std::string crash_id =
        std::filesystem::path{exported_crash_file}.stem().string();
    std::string reproducer;
    const absl::Status read_reproducer_status =
        RemoteFileGetContents(exported_crash_file, reproducer);
    if (!read_reproducer_status.ok()) {
      absl::FPrintF(GetStderr(),
                    "[!] Got error while reading the reproducer contents: %s\n",
                    absl::StrCat(read_reproducer_status));
      continue;
    }
    const std::string description_file =
        std::filesystem::path{exported_crash_file}
            .replace_extension("desc")
            .string();
    std::string description;
    const absl::Status read_description_status =
        RemoteFileGetContents(description_file, description);
    if (!read_description_status.ok()) {
      absl::FPrintF(
          GetStderr(),
          "[!] Got error while reading the description for crash id %s: %s\n",
          crash_id, absl::StrCat(read_description_status));
      continue;
    }
    std::string reproducer_path = WriteDataToDir(reproducer, output.dir_path);
    if (reproducer_path.empty()) {
      absl::FPrintF(GetStderr(),
                    "[!] Got error while saving the reproducer file for "
                    "crash ID %s.\n",
                    crash_id);
      continue;
    }
    absl::FPrintF(GetStderr(),
                  "[.] Saved reproducer with ID %s and crash description %s\n",
                  Basename(reproducer_path), description);
    if (!single_reproducer_path.has_value()) {
      single_reproducer_path = reproducer_path;
    } else {
      // More than one reproducers are exported - use the placeholder for
      // the instruction.
      single_reproducer_path = std::nullopt;
    }
  }

  ReportSink report_sink;
  if (single_reproducer_path.has_value()) {
    PrintReproducerIfRequested(&report_sink, test, &configuration,
                               *single_reproducer_path);
  } else {
    // TODO: b/385113025 - Test this branch when we no longer need to emulate
    // the legacy exit-on-crash behavior.
    absl::FPrintF(GetStderr(),
                  "[.] Please follow the guide below for fetching and/or "
                  "replaying each reproducer files. You would need to replace "
                  "REPRODUCER_ID with the actual reproducer ID to be used.\n");
    PrintReproducerIfRequested(&report_sink, test, &configuration,
                               std::filesystem::path{output.dir_path}
                                   .append("REPRODUCER_ID")
                                   .string());
  }

  return absl::OkStatus();
}

void WriteCanonicalInputsToWorkdirShards(
    const Environment& env, absl::Span<const std::string> canonical_inputs) {
  if (canonical_inputs.empty()) return;
  const WorkDir wd{env};
  FUZZTEST_CHECK_OK(RemoteMkdir(wd.CoverageDirPath()));
  const size_t num_shards = std::max<size_t>(1, env.total_shards);
  std::vector<std::unique_ptr<BlobFileWriter>> writers;
  writers.reserve(num_shards);
  for (size_t shard = 0; shard < num_shards; ++shard) {
    auto writer = DefaultBlobFileWriterFactory(env.riegeli);
    FUZZTEST_CHECK_OK(writer->Open(wd.CorpusFilePaths().Shard(shard), "w"));
    writers.push_back(std::move(writer));
  }
  for (size_t i = 0; i < canonical_inputs.size(); ++i) {
    const std::string& input = canonical_inputs[i];
    FUZZTEST_CHECK_OK(writers[i % num_shards]->Write(ByteSpan(
        reinterpret_cast<const uint8_t*>(input.data()), input.size())));
  }
}

bool ExportCoveredInputsToCorpusDir(
    const Environment& env, const Configuration& configuration,
    absl::FunctionRef<absl::StatusOr<std::string>(absl::string_view)>
        format_canonical_input,
    const absl::flat_hash_set<std::string>& existing_canonical_hashes) {
  FUZZTEST_CHECK(CreateDirectory(configuration.corpus_dir))
      << "Failed to create corpus directory: " << configuration.corpus_dir;
  struct CoveredItem {
    std::string output_bytes;
    std::string output_hash;
    FeatureVec features;
  };
  std::vector<CoveredItem> existing_items;
  std::vector<CoveredItem> candidate_items;
  const WorkDir wd{env};
  const size_t num_shards = std::max<size_t>(1, env.total_shards);
  for (size_t shard = 0; shard < num_shards; ++shard) {
    const std::string corpus_path = wd.CorpusFilePaths().Shard(shard);
    const std::string features_path = wd.FeaturesFilePaths().Shard(shard);
    if (!RemotePathExists(corpus_path)) continue;
    ReadShard(corpus_path, features_path,
              [&](ByteArray input, FeatureVec features) {
                if (features.empty() ||
                    (features.size() == 1 &&
                     features[0] == feature_domains::kNoFeature)) {
                  return;
                }
                absl::string_view input_sv(
                    reinterpret_cast<const char*>(input.data()), input.size());
                absl::StatusOr<std::string> formatted =
                    format_canonical_input(input_sv);
                if (!formatted.ok()) {
                  absl::FPrintF(
                      GetStderr(),
                      "[!] Skipping unformattable input during export: %s\n",
                      formatted.status().message());
                  return;
                }
                const bool is_existing =
                    existing_canonical_hashes.contains(Hash(input));
                std::string output_hash = Hash(*formatted);
                CoveredItem item{*std::move(formatted), std::move(output_hash),
                                 std::move(features)};
                if (is_existing) {
                  existing_items.push_back(std::move(item));
                } else {
                  candidate_items.push_back(std::move(item));
                }
              });
  }

  auto sort_by_size_then_hash = [](const CoveredItem& a, const CoveredItem& b) {
    if (a.output_bytes.size() != b.output_bytes.size()) {
      return a.output_bytes.size() < b.output_bytes.size();
    }
    return a.output_hash < b.output_hash;
  };
  std::sort(existing_items.begin(), existing_items.end(),
            sort_by_size_then_hash);
  std::sort(candidate_items.begin(), candidate_items.end(),
            sort_by_size_then_hash);

  auto discard_mask = env.MakeDomainDiscardMask();
  discard_mask.set(feature_domains::kUnknown.domain_id());
  FeatureSet seen_features(/*frequency_threshold=*/1, discard_mask);
  absl::flat_hash_set<std::string> seen_output_hashes;
  size_t num_existing_evaluated = 0;
  for (CoveredItem& item : existing_items) {
    if (!seen_output_hashes.insert(item.output_hash).second) continue;
    ++num_existing_evaluated;
    seen_features.PruneDiscardedDomains(item.features);
    seen_features.MergeFeatures(item.features);
  }

  size_t num_candidates_evaluated = 0;
  size_t num_written = 0;
  size_t bytes_written = 0;
  bool write_failed = false;
  for (CoveredItem& item : candidate_items) {
    if (!seen_output_hashes.insert(item.output_hash).second) continue;
    ++num_candidates_evaluated;
    seen_features.PruneDiscardedDomains(item.features);
    if (!seen_features.HasUnseenFeatures(item.features)) continue;
    seen_features.MergeFeatures(item.features);
    std::string out_path =
        (std::filesystem::path(configuration.corpus_dir) / item.output_hash)
            .string();
    if (!WriteFile(out_path, item.output_bytes)) {
      absl::FPrintF(GetStderr(), "[!] Failed to write corpus file %s\n",
                    out_path);
      write_failed = true;
    } else {
      ++num_written;
      bytes_written += item.output_bytes.size();
    }
  }

  std::stringstream features_ss;
  features_ss << seen_features;
  absl::FPrintF(
      GetStderr(),
      "[*] Corpus %s complete: evaluated %zu existing and %zu candidate "
      "inputs, wrote %zu new inputs (%zu bytes) to %s (%s).\n",
      configuration.minimize_corpus ? "minimization" : "export",
      num_existing_evaluated, num_candidates_evaluated, num_written,
      bytes_written, configuration.corpus_dir, features_ss.str());
  return !write_failed;
}

// TODO(xinhaoyuan): Consider merging `mode` into `configuration`.
bool CentipedeFuzzerAdaptor::Run(int* argc, char*** argv, RunMode mode,
                                 const Configuration& configuration) {
  centipede_fixture_driver_->set_configuration(&configuration);
  // When the CENTIPEDE_RUNNER_FLAGS env var exists, the current process is
  // considered a child process spawned by the Centipede binary as the runner,
  // and we should not run CentipedeMain in this process.
  const bool runner_mode = IsCentipedeRunner();
  const bool replay_crash_in_single_process =
      !configuration.corpus_database.empty() &&
      configuration.crashing_input_to_reproduce.has_value() &&
      configuration.replay_in_single_process;
  const bool use_legacy_replay =
      std::getenv("FUZZTEST_REPLAY") != nullptr ||
      std::getenv("FUZZTEST_MINIMIZE_REPRODUCER") != nullptr;
  const bool single_process_requested = IsSingleProcessFuzzingRequested();
  if (!runner_mode && !replay_crash_in_single_process && !use_legacy_replay &&
      single_process_requested && configuration.centipede_command.has_value()) {
    absl::FPrintF(
        GetStderr(),
        "[!] Ignoring FUZZTEST_SINGLE_PROCESS=1 because --" FUZZTEST_FLAG_PREFIX
        "internal_centipede_command is set.\n");
  }
  // Whether to run the worker in the same process as the controller, instead
  // of spawning subprocesses. Enabled via FUZZTEST_SINGLE_PROCESS=1 (when
  // running the engine in this process), or by default in unit-test mode when
  // crash isolation and multi-job execution are not needed.
  const bool use_in_process_worker =
      !runner_mode && !configuration.centipede_command.has_value() &&
      !replay_crash_in_single_process && !use_legacy_replay &&
      (single_process_requested ||
       (mode == RunMode::kUnitTest && configuration.jobs <= 1 &&
        !configuration.continue_after_crash &&
        !configuration.crashing_input_to_reproduce.has_value() &&
        (configuration.corpus_database.empty() ||
         !configuration.update_corpus_database)));
  const bool is_running_property_function_in_this_process =
      runner_mode || use_in_process_worker || replay_crash_in_single_process ||
      use_legacy_replay;
  if (!is_running_property_function_in_this_process &&
      runtime_.termination_requested()) {
    absl::FPrintF(GetStderr(),
                  "[.] Skipping %s since termination was requested.\n",
                  test_.full_name());
    runtime_.SetSkippingRequested(true);
    return true;
  }
  runtime_.SetShouldTerminateOnNonFatalFailure(
      is_running_property_function_in_this_process);
  runtime_.SetRunMode(mode);
  runtime_.SetSkippingRequested(false);
  runtime_.SetCurrentTest(&test_, &configuration);
  // We don't always enable reporter, but always disable it at the end for
  // simplicity.
  absl::Cleanup always_disable_reporter = [this]() {
    centipede_fixture_driver_->set_print_report_on_external_failure(false);
    runtime_.DisableReporter();
  };
  if (is_running_property_function_in_this_process) {
    // Only silence in the fuzzing mode to match the legacy behavior.
    // When running the worker in-process alongside the Centipede controller,
    // keep stdout/stderr open so engine logs are not silenced.
    if (mode == RunMode::kFuzz && !use_in_process_worker &&
        IsSilenceTargetEnabled()) {
      SilenceTargetStdoutAndStderr();
    }
    // TODO(b/393582695): Consider whether we need some kind of reporting
    // enabled in the controller mode to handle test setup failures.
    runtime_.EnableReporter(&fuzzer_impl_.stats_, [] { return absl::Now(); });
  }
  if (!runner_mode) {
    // When invoking the controller in-process these handlers may supercede with
    // the what `EnableReporter` installs. But it's fine because the handlers
    // here subsume the logic of the previous handles.
    InstallCentipedeTerminationHandler();
  }
  RegisterCrashMetadataForwarderOnce(runtime_);
  if (runner_mode) {
    forward_crash_metadata_to_centipede.store(true, std::memory_order_relaxed);
    std::optional<int> result;
    centipede_fixture_driver_->RunFuzzTest([&, this]() {
      CentipedeAdaptorRunnerCallbacks runner_callbacks(&runtime_, &fuzzer_impl_,
                                                       &configuration);
      static char fake_argv0[] = "fake_argv";
      static char* fake_argv[] = {fake_argv0, nullptr};
      result = fuzztest::internal::RunnerMain(
          argc != nullptr ? *argc : 1, argv != nullptr ? *argv : fake_argv,
          runner_callbacks);
      return;
    });
    FUZZTEST_CHECK(result.has_value())
        << "No result is set for running fuzz test";
    return *result == EXIT_SUCCESS;
  }
  if (replay_crash_in_single_process) {
    return ReplayCrashInSingleProcess(configuration);
  }
  if (use_legacy_replay) {
    // Handle `FUZZTEST_REPLAY` and `FUZZTEST_MINIMIZE_REPRODUCER`, which
    // Centipede does not support. This is fine because it does not require
    // coverage instrumentation.
    centipede_fixture_driver_->set_use_legacy_runtime(true);
    centipede_fixture_driver_->RunFuzzTest([&, this]() {
      FUZZTEST_PRECONDITION(fuzzer_impl_.ReplayInputsIfAvailable(configuration))
          << "ReplayInputsIfAvailable failed to handle env vars "
             "`FUZZTEST_REPLAY` "
             "or `FUZZTEST_MINIMIZE_REPRODUCER`. Please check if they are set "
             "properly.";
      return;
    });
    return true;
  }
  FUZZTEST_CHECK(!is_running_property_function_in_this_process ||
                 use_in_process_worker)
      << "`is_running_property_function_in_this_process` is unexpectedly set "
         " - this is a FuzzTest bug!";
  // Run as the fuzzing engine.
  int result = EXIT_FAILURE;
  TempDir temp_dir("fuzztest_temp");
  const std::string skipped_test_indicator_file =
      temp_dir.path() / "skipped_test_indicator";
  std::error_code ec;
  runtime_.SetShouldTerminateOnNonFatalFailure(false);
  centipede_fixture_driver_->set_print_report_on_external_failure(
      use_in_process_worker &&
      (!configuration.continue_after_crash ||
       configuration.crashing_input_to_reproduce.has_value()));
  // In-process fuzzing runs one engine thread in this process, so it supports
  // only a single job.
  std::optional<Configuration> single_process_configuration;
  if (use_in_process_worker && configuration.jobs > 1) {
    absl::FPrintF(
        GetStderr(),
        "[!] In-process fuzzing runs one job: ignoring --" FUZZTEST_FLAG_PREFIX
        "jobs=%zu.\n",
        configuration.jobs);
    single_process_configuration = configuration;
    single_process_configuration->jobs = 1;
  }
  const Configuration& engine_configuration =
      single_process_configuration.has_value() ? *single_process_configuration
                                               : configuration;

  [&] {
    const auto env = [&] {
      std::string workdir_path;
      if (configuration.corpus_database.empty() ||
          (!configuration.update_corpus_database &&
           configuration.workdir_root.empty()) ||
          configuration.diff_mode == DiffMode::kValidate) {
        workdir_path = temp_dir.path() / "workdir";
      }
      auto env = CreateCentipedeEnvironmentFromConfiguration(
          engine_configuration, workdir_path, test_.full_name(), mode);
      env.env_diff_for_binaries.push_back(
          absl::StrCat("FUZZTEST_SKIPPED_TEST_INDICATOR_FILE=",
                       skipped_test_indicator_file));
      if (use_in_process_worker) {
        // Inputs run in this thread (the property function must run in the main
        // thread).
        env.num_threads = 1;
      }
      return env;
    }();
    const auto run_centipede_in_process = [&](const Environment& run_env) {
      absl::FPrintF(GetStderr(), "[.] Using in-process fuzzing execution.\n");
      runtime_.SetRunningInProcessWorker(true);
      absl::Cleanup clear_in_process_worker = [this] {
        runtime_.SetRunningInProcessWorker(false);
      };
      centipede_fixture_driver_->RunFuzzTest([&, this] {
        CentipedeAdaptorRunnerCallbacks runner_callbacks(
            &runtime_, &fuzzer_impl_, &engine_configuration);
        // Forward the crash metadata only while Centipede is running in this
        // process to receive it.
        forward_crash_metadata_to_centipede.store(true,
                                                  std::memory_order_relaxed);
        absl::Cleanup stop_forwarding = [] {
          forward_crash_metadata_to_centipede.store(false,
                                                    std::memory_order_relaxed);
        };
        result = RunCentipede(run_env, configuration.centipede_command,
                              &runner_callbacks);
      });
      if (runtime_.skipping_requested()) {
        // The test setup requested skipping, so the engine did not run.
        result = EXIT_SUCCESS;
      }
    };

    if (!configuration.corpus_dir.empty()) {
      fuzzer_impl_.ValidateCorpusFormatAndSeedDirs(configuration);
#ifdef FUZZTEST_REPLAY
      if (configuration.minimize_corpus) {
        absl::FPrintF(
            GetStderr(),
            "\n\n[!] --" FUZZTEST_FLAG_PREFIX
            "minimize_corpus requires coverage instrumentation; please build "
            "with --config=fuzztest instead of a replay-only config.\n\n\n");
        result = EXIT_FAILURE;
        return;
      }
#endif
      if (configuration.only_replay) {
        FUZZTEST_CHECK(IsDirectory(configuration.corpus_dir))
            << "Corpus directory does not exist or is not a directory: "
            << configuration.corpus_dir;
      } else {
        FUZZTEST_CHECK(CreateDirectory(configuration.corpus_dir))
            << "Failed to create corpus directory: "
            << configuration.corpus_dir;
      }

      absl::flat_hash_set<std::string> seen_canonical_hashes;
      absl::flat_hash_set<std::string> existing_canonical_hashes;
      std::vector<std::string> canonical_inputs;

      auto collect_dir = [&](absl::string_view dir, bool is_existing) {
        fuzzer_impl_.ForEachInputInDir(
            dir, configuration.corpus_format,
            [&](absl::string_view, std::optional<int>,
                FuzzTestFuzzerImpl::Input input) {
              absl::StatusOr<std::string> canonical =
                  fuzzer_impl_.FormatCorpusInput(input.args,
                                                 CorpusFormat::kBinary);
              FUZZTEST_CHECK_OK(canonical.status());
              std::string hash = Hash(*canonical);
              if (is_existing) {
                existing_canonical_hashes.insert(hash);
              }
              if (seen_canonical_hashes.insert(std::move(hash)).second) {
                canonical_inputs.push_back(*std::move(canonical));
              }
            });
      };

      collect_dir(configuration.corpus_dir, /*is_existing=*/true);
      const size_t num_existing_inputs = canonical_inputs.size();
      for (const std::string& seed_dir : configuration.seed_corpus_dirs) {
        if (seed_dir.empty()) continue;
        collect_dir(seed_dir, /*is_existing=*/false);
      }

      auto run_env = env;
      if (configuration.minimize_corpus) {
        // Evaluate existing baseline inputs first and smaller inputs before
        // larger ones so any one-time target initialization coverage is
        // attributed to the baseline or smallest input rather than pinning a
        // larger redundant candidate.
        auto by_size_then_bytes = [](const std::string& a,
                                     const std::string& b) {
          if (a.size() != b.size()) return a.size() < b.size();
          return a < b;
        };
        std::sort(canonical_inputs.begin(),
                  canonical_inputs.begin() + num_existing_inputs,
                  by_size_then_bytes);
        std::sort(canonical_inputs.begin() + num_existing_inputs,
                  canonical_inputs.end(), by_size_then_bytes);
        run_env.load_shards_only = true;
        run_env.fuzztest_only_minimize = true;
        run_env.min_seed_inputs = 0;
        run_env.max_seed_inputs = std::numeric_limits<size_t>::max();
        run_env.use_cmp_features = false;
        run_env.use_dataflow_features = false;
        run_env.use_auto_dictionary = false;
        run_env.report_crash_summary = false;
      } else if (configuration.only_replay) {
        run_env.load_shards_only = true;
      } else {
        run_env.fuzztest_save_unpruned_features = true;
        run_env.max_seed_inputs = std::numeric_limits<size_t>::max();
      }
      WriteCanonicalInputsToWorkdirShards(run_env, canonical_inputs);

      if (is_running_property_function_in_this_process) {
        run_centipede_in_process(run_env);
        if (runtime_.skipping_requested()) return;
      } else {
        result = RunCentipede(run_env, configuration.centipede_command);
      }
      if (std::filesystem::exists(skipped_test_indicator_file, ec)) {
        return;
      }

      if (configuration.minimize_corpus && result == EXIT_SUCCESS &&
          runtime_.termination_requested()) {
        absl::FPrintF(
            GetStderr(),
            "[!] Corpus minimization stopped early before evaluating all "
            "inputs; leaving %s unchanged.\n",
            configuration.corpus_dir);
        result = EXIT_FAILURE;
        return;
      }

      if (!configuration.only_replay &&
          (!configuration.minimize_corpus || result == EXIT_SUCCESS)) {
        if (!ExportCoveredInputsToCorpusDir(
                run_env, configuration,
                [&](absl::string_view canonical_bytes)
                    -> absl::StatusOr<std::string> {
                  auto parsed = fuzzer_impl_.TryParse(canonical_bytes);
                  if (!parsed.ok()) return parsed.status();
                  if (configuration.corpus_format == CorpusFormat::kBinary) {
                    return std::string(canonical_bytes);
                  }
                  return fuzzer_impl_.FormatCorpusInput(
                      *parsed, configuration.corpus_format);
                },
                existing_canonical_hashes)) {
          result = EXIT_FAILURE;
        }
      }

      if (!run_env.workdir.empty() && !configuration.minimize_corpus &&
          !runtime_.termination_requested()) {
        const auto status =
            ExportReproducersFromCentipede(run_env, test_, configuration);
        if (!status.ok()) {
          absl::FPrintF(GetStderr(),
                        "[!] Failed to export reproducers from Centipede: %s\n",
                        absl::StrCat(status));
          result = EXIT_FAILURE;
        }
      }
      return;
    }

    if (configuration.corpus_database.empty() &&
        configuration.corpus_dir.empty() && !configuration.minimize_corpus &&
        std::getenv("FUZZTEST_MINIMIZE_TESTSUITE_DIR") != nullptr) {
      const char* minimize_dir_chars =
          std::getenv("FUZZTEST_MINIMIZE_TESTSUITE_DIR");
      const std::string minimize_dir = minimize_dir_chars;
      const char* corpus_out_dir_chars =
          std::getenv("FUZZTEST_TESTSUITE_OUT_DIR");
      FUZZTEST_CHECK(corpus_out_dir_chars != nullptr)
          << "FUZZTEST_TESTSUITE_OUT_DIR must be specified "
             "when minimizing testsuite";
      const std::string corpus_out_dir = corpus_out_dir_chars;
      absl::FPrintF(
          GetStderr(),
          "[!] WARNING: Minimization via FUZZTEST_MINIMIZE_TESTSUITE_DIR is "
          "intended for compatibility with certain fuzzing infrastructures. "
          "End users are strongly advised against using it directly.\n");
      // Minimization with Centipede takes multiple steps:
      // 1. Load the corpus into the Centipede shard.
      auto replay_env = env;
      // The first empty path means no output dir.
      replay_env.corpus_dir = {"", minimize_dir};
      replay_env.load_shards_only = true;
      replay_env.report_crash_summary = false;
      if (is_running_property_function_in_this_process) {
        run_centipede_in_process(replay_env);
        if (runtime_.skipping_requested()) return;
      } else {
        result = RunCentipede(replay_env, configuration.centipede_command);
      }
      if (std::filesystem::exists(skipped_test_indicator_file, ec)) {
        return;
      }
      if (result != 0) {
        absl::FPrintF(GetStderr(),
                      "[!] Failed to replay the corpus for minimization");
        return;
      }
      absl::FPrintF(GetStderr(), "[.] Imported the corpus from %s.\n",
                    minimize_dir);
      // 2. Run Centipede distillation on the shard.
      auto distill_env = env;
      distill_env.distill = true;
      result = RunCentipede(distill_env, configuration.centipede_command);
      if (result != 0) {
        absl::FPrintF(GetStderr(), "[!] Failed to minimize the testsuite");
        return;
      }
      absl::FPrintF(GetStderr(),
                    "[.] Minimized the corpus using Centipede distillation.\n");
      // 3. Replace the shard corpus data with the distillation result.
      auto distill_workdir = fuzztest::internal::WorkDir(distill_env);
      FUZZTEST_CHECK(
          std::rename(
              distill_workdir.DistilledCorpusFilePaths().MyShard().c_str(),
              distill_workdir.CorpusFilePaths().MyShard().c_str()) == 0)
          << "Failed to replace the corpus data with the minimized result";
      // 4. Export the corpus of the shard.
      auto export_env = env;
      export_env.corpus_to_files = corpus_out_dir;
      result = RunCentipede(export_env, configuration.centipede_command);
      if (result != 0) {
        absl::FPrintF(
            GetStderr(),
            "Failed to export the corpus to FUZZTEST_MINIMIZE_TESTSUITE_DIR");
        return;
      }
      absl::FPrintF(GetStderr(),
                    "[.] Exported the minimized the corpus to %s.\n",
                    corpus_out_dir);
      result = 0;
      return;
    }
    if (is_running_property_function_in_this_process) {
      run_centipede_in_process(env);
      if (runtime_.skipping_requested()) return;
    } else {
      result = RunCentipede(env, configuration.centipede_command);
    }
    if (std::filesystem::exists(skipped_test_indicator_file, ec)) {
      return;
    }
    if (!env.workdir.empty() &&
        configuration.diff_mode != DiffMode::kValidate) {
      if (runtime_.termination_requested()) {
        absl::FPrintF(
            GetStderr(),
            "[.] Not exporting reproducers due to termination requested.\n");
        return;
      }
      const auto status =
          ExportReproducersFromCentipede(env, test_, configuration);
      if (!status.ok()) {
        absl::FPrintF(GetStderr(),
                      "[!] Failed to export reproducers from Centipede: %s\n",
                      absl::StrCat(status));
        result = EXIT_FAILURE;
        return;
      }
    }
  }();
  if (std::filesystem::exists(skipped_test_indicator_file, ec)) {
    absl::FPrintF(
        GetStderr(),
        "[.] Indicator file for skipped test found - ignoring any failures.\n");
    runtime_.SetSkippingRequested(true);
    return true;
  }
  return result == 0;
}

}  // namespace fuzztest::internal

// The code below is used at very early stage of the process. Cannot use
// GetStderr().
namespace {

class CentipedeCallbacksForRunnerFlagsExtraction
    : public fuzztest::internal::CentipedeCallbacks {
 public:
  using fuzztest::internal::CentipedeCallbacks::CentipedeCallbacks;

  bool Execute(std::string_view binary,
               absl::Span<const fuzztest::internal::ByteSpan> inputs,
               absl::Span<const fuzztest::internal::ByteSpan> metadata,
               fuzztest::internal::BatchResult& batch_result) override {
    return false;
  }

  std::string GetRunnerFlagsContent() {
    constexpr absl::string_view kRunnerFlagPrefix = "CENTIPEDE_RUNNER_FLAGS=";
    const std::string runner_flags = ConstructRunnerFlags();
    if (!absl::StartsWith(runner_flags, kRunnerFlagPrefix)) {
      absl::FPrintF(
          stderr,
          "[!] Unexpected prefix in Centipede runner flags - returning "
          "without stripping the prefix.\n");
      return runner_flags;
    }
    return runner_flags.substr(kRunnerFlagPrefix.size());
  }
};

}  // namespace

extern "C" const char* CentipedeGetRunnerFlags() {
  static const char* flags = []() -> const char* {
    if (const char* runner_flags_env = std::getenv("CENTIPEDE_RUNNER_FLAGS")) {
      // Runner mode. Use the existing flags.
      return strdup(runner_flags_env);
    }

    // Set the runner flags according to the FuzzTest default environment.
    const auto env = fuzztest::internal::CreateDefaultCentipedeEnvironment();
    CentipedeCallbacksForRunnerFlagsExtraction callbacks(
        env, fuzztest::internal::global_stop_condition);
    const char* flags = strdup(callbacks.GetRunnerFlagsContent().c_str());
    FUZZTEST_VLOG(1) << "[.] Centipede runner flags: " << flags;
    return flags;
  }();
  return flags;
}
