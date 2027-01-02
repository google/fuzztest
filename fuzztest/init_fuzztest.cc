#include "./fuzztest/init_fuzztest.h"

#if defined(__linux__)
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "gtest/gtest.h"
#include "absl/algorithm/container.h"
#include "absl/base/no_destructor.h"
#include "absl/container/flat_hash_set.h"
#include "absl/flags/flag.h"
#include "absl/flags/parse.h"
#include "absl/flags/reflection.h"
#include "absl/strings/match.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_format.h"
#include "absl/strings/str_join.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "absl/time/time.h"
#include "./common/logging.h"
#include "./fuzztest/internal/configuration.h"
#include "./fuzztest/internal/flag_name.h"
#include "./fuzztest/internal/googletest_adaptor.h"
#include "./fuzztest/internal/io.h"
#include "./fuzztest/internal/registry.h"
#include "./fuzztest/internal/runtime.h"

#define FUZZTEST_DEFINE_FLAG(type, name, default_value, description) \
  ABSL_FLAG(type, FUZZTEST_FLAG_NAME(name), default_value, description)

FUZZTEST_DEFINE_FLAG(
    bool, list_fuzz_tests, false,
    "Prints (to stdout) the list of all available FUZZ_TEST-s in the "
    "binary and exits. I.e., prints the test names that can be run with "
    "the flag `--" FUZZTEST_FLAG_PREFIX "fuzz=<test name>`.")
    .OnUpdate([]() {
      fuzztest::internal::SetFuzzTestListingModeValidatorForGoogleTest(
          absl::GetFlag(FUZZTEST_FLAG(list_fuzz_tests)));
    });

static constexpr absl::string_view kUnspecified = "<unspecified>";

namespace {
// `ABSL_FLAG(...).OnUpdate()` invokes the callback once on initial
// registration, so a flag was explicitly updated iff its count exceeds 1.
std::atomic<int> fuzz_for_update_count{0};
std::atomic<int> replay_corpus_for_update_count{0};
std::atomic<int> corpus_database_update_count{0};
std::atomic<int> corpus_format_update_count{0};
}  // namespace

FUZZTEST_DEFINE_FLAG(
    std::string, fuzz, std::string(kUnspecified),
    "Runs a single FUZZ_TEST, or all FUZZ_TESTs when set to `*`, in continuous "
    "fuzzing mode. E.g., `--" FUZZTEST_FLAG_PREFIX
    "fuzz=MySuite.MyFuzzTest` runs the given FUZZ_TEST in fuzzing mode. You "
    "can also provide just a part of the name, e.g., "
    "`--" FUZZTEST_FLAG_PREFIX
    "fuzz=MyFuzz`, if it matches only a single FUZZ_TEST. If you have only one "
    "fuzz test in your binary, you can also use `--" FUZZTEST_FLAG_PREFIX
    "fuzz=` to run it in fuzzing mode (i.e., by setting the flag to empty "
    "string). Setting `--" FUZZTEST_FLAG_PREFIX
    "fuzz=*` runs all FUZZ_TESTs in the binary (or those matching "
    "`--" GTEST_FLAG_PREFIX_
    "filter`). Can be combined with "
    "`--" FUZZTEST_FLAG_PREFIX
    "duration=<duration>` to bound the fuzzing time; without a finite duration "
    "(via `--" FUZZTEST_FLAG_PREFIX "duration` or `--" FUZZTEST_FLAG_PREFIX
    "fuzz_for`), the first selected FUZZ_TEST runs until a bug is found or "
    "until manually stopped, so remaining FUZZ_TESTs will not run. Fuzzing "
    "mode uses coverage feedback to iteratively build up a corpus of inputs "
    "that maximize coverage and to reach deep bugs. Note that the binary must "
    "be compiled with `--config=fuzztest` for this to work, as it needs "
    "coverage instrumentation.");

FUZZTEST_DEFINE_FLAG(
    absl::Duration, fuzz_for, absl::InfiniteDuration(),
    "Runs all fuzz tests in fuzzing mode up to the specified duration. Can "
    "be combined with --" FUZZTEST_FLAG_PREFIX
    "fuzz to select a single fuzz test, or with --" GTEST_FLAG_PREFIX_
    "filter to select a subset of fuzz tests. It's recommended to run the "
    "tests in the binary in parallel (e.g., "
    "https://bazel.build/reference/test-encyclopedia#test-sharding). This flag "
    "can be useful for setting up periodic fuzzing in CI. The specified "
    "duration is the maximum time used for fuzzing a single FUZZ_TEST or all "
    "FUZZ_TESTs in the binary, based on the value of --" FUZZTEST_FLAG_PREFIX
    "time_budget_type.")
    .OnUpdate([] {
      fuzz_for_update_count.fetch_add(1, std::memory_order_relaxed);
    });

FUZZTEST_DEFINE_FLAG(
    std::string, corpus_database,
    "~/.cache/fuzztest",
    "The directory containing all corpora for all fuzz tests in the project. "
    "For each test binary, there's a corresponding <binary_name> "
    "subdirectory in `corpus_database`, and  the <binary_name> directory has "
    "the following structure: (1) For each fuzz test `SuiteName.TestName` in "
    "the binary, there's a sub-directory with the name of that test "
    "('<binary_name>/SuiteName.TestName'). (2) For each fuzz test, there are "
    "three directories containing `regression`, `crashing`, and `coverage` "
    "directories. Files in the `regression` directory will always be used. "
    "Files in `crashing` directory will be used when "
    "--reproduce_findings_as_separate_tests flag is true. And finally, all "
    "files in `coverage` directory will be used when --replay_corpus flag is "
    "specified.")
    .OnUpdate([] {
      corpus_database_update_count.fetch_add(1, std::memory_order_relaxed);
    });

FUZZTEST_DEFINE_FLAG(
    std::string, corpus_dir, "",
    "Flat directory of individual SHA1-named corpus files for a single "
    "FUZZ_TEST (similar to libFuzzer's working corpus directory). Requires one "
    "of `--" FUZZTEST_FLAG_PREFIX "fuzz` / `--" FUZZTEST_FLAG_PREFIX
    "fuzz_for`, `--" FUZZTEST_FLAG_PREFIX
    "replay_corpus` / `--" FUZZTEST_FLAG_PREFIX
    "replay_corpus_for`, or `--" FUZZTEST_FLAG_PREFIX
    "minimize_corpus`. In `--" FUZZTEST_FLAG_PREFIX
    "fuzz` mode, loads existing files as initial inputs and writes newly "
    "discovered coverage-increasing inputs to this directory. In "
    "`--" FUZZTEST_FLAG_PREFIX
    "minimize_corpus` mode, preserves existing files in this directory as the "
    "coverage baseline and writes only the smallest inputs from "
    "`--" FUZZTEST_FLAG_PREFIX
    "seed_corpus_dirs` and `.WithSeeds()` / `.WithSeedCorpus()` that add new "
    "coverage (start with an empty directory for full re-minimization). In "
    "`--" FUZZTEST_FLAG_PREFIX
    "replay_corpus` mode, replays inputs from this directory. Cannot be "
    "combined with an explicit `--" FUZZTEST_FLAG_PREFIX
    "corpus_database`; overrides the default corpus database when set.");

FUZZTEST_DEFINE_FLAG(
    std::vector<std::string>, seed_corpus_dirs, {},
    "A comma-separated list of read-only directories (scanned recursively) "
    "containing additional seed inputs. Requires `--" FUZZTEST_FLAG_PREFIX
    "corpus_dir` and works with `--" FUZZTEST_FLAG_PREFIX
    "fuzz`, `--" FUZZTEST_FLAG_PREFIX
    "minimize_corpus`, and `--" FUZZTEST_FLAG_PREFIX
    "replay_corpus`. These directories are never modified.");

FUZZTEST_DEFINE_FLAG(
    fuzztest::internal::CorpusFormat, corpus_format,
    fuzztest::internal::CorpusFormat::kText,
    "Serialization format for individual files used with "
    "`--" FUZZTEST_FLAG_PREFIX "corpus_dir` and `--" FUZZTEST_FLAG_PREFIX
    "seed_corpus_dirs`. Valid values: `text` (writes human-readable "
    "`FUZZTESTv1`, auto-detects `FUZZTESTv1`/`FUZZTESTv1b` on read; default), "
    "`binary` (writes compact `FUZZTESTv1b`, auto-detects "
    "`FUZZTESTv1`/`FUZZTESTv1b` on read), or `raw` (reads and writes raw file "
    "bytes; only valid for FUZZ_TESTs with a single string, string_view, or "
    "byte-vector parameter).")
    .OnUpdate([] {
      corpus_format_update_count.fetch_add(1, std::memory_order_relaxed);
    });

FUZZTEST_DEFINE_FLAG(
    std::string, minimize_corpus, std::string(kUnspecified),
    "Runs a single FUZZ_TEST in corpus minimization mode (similar to "
    "libFuzzer `-merge=1`). Evaluates inputs under coverage instrumentation "
    "without fuzzing new mutations, preserving existing files in "
    "`--" FUZZTEST_FLAG_PREFIX
    "corpus_dir` as the baseline and writing a minimal set-cover of new "
    "inputs preferring smaller inputs. Target selection follows "
    "`--" FUZZTEST_FLAG_PREFIX
    "fuzz` (full `Suite.Test`, unique substring, empty string when there is a "
    "single FUZZ_TEST, or `*` when filtered to a single test). Requires "
    "`--" FUZZTEST_FLAG_PREFIX
    "corpus_dir`. Can be combined with `--" FUZZTEST_FLAG_PREFIX
    "seed_corpus_dirs`, `--" FUZZTEST_FLAG_PREFIX
    "corpus_format`, `--" FUZZTEST_FLAG_PREFIX
    "duration`, `--" FUZZTEST_FLAG_PREFIX "jobs`, and `--" FUZZTEST_FLAG_PREFIX
    "continue_after_crash`.");

FUZZTEST_DEFINE_FLAG(bool, reproduce_findings_as_separate_tests, false,
                     "When true, the selected tests replay all crashing inputs "
                     "in the corpus database as separate TEST-s.");

FUZZTEST_DEFINE_FLAG(
    std::string, replay_corpus, std::string(kUnspecified),
    "Runs a single FUZZ_TEST, or all FUZZ_TESTs when set to `*`, in corpus "
    "replay mode. E.g., `--" FUZZTEST_FLAG_PREFIX
    "replay_corpus=MySuite.MyFuzzTest` replays the corpus from the corpus "
    "database for the given FUZZ_TEST. You can also provide just a part of the "
    "name, e.g., `--" FUZZTEST_FLAG_PREFIX
    "replay_corpus=MyFuzz`, if it matches only a single FUZZ_TEST. If you have "
    "only one fuzz test in your binary, you can also use "
    "`--" FUZZTEST_FLAG_PREFIX
    "replay_corpus=` to run it in the corpus replay mode (i.e., by setting the "
    "flag to empty string). Setting `--" FUZZTEST_FLAG_PREFIX
    "replay_corpus=*` replays all FUZZ_TESTs in the binary (or those matching "
    "`--" GTEST_FLAG_PREFIX_
    "filter`). Can be combined with "
    "`--" FUZZTEST_FLAG_PREFIX
    "duration=<duration>` to bound the replay time; otherwise the entire "
    "corpus is replayed. In corpus replay mode the selected FUZZ_TEST(s) "
    "replay the inputs that exercise unique coverage (corpus) from the corpus "
    "database. Note that "
    "this does not include crashing inputs (counterexample findings). "
    "Replaying coverage (non-crashing) inputs is useful for measuring the "
    "coverage of the corpus built up during previously ran fuzzing sessions, "
    "or to catch newly introduced regressions at presubmit time in CI.");

FUZZTEST_DEFINE_FLAG(
    absl::Duration, replay_corpus_for, absl::ZeroDuration(),
    "Runs all fuzz tests in corpus replay mode up to the specified duration. "
    "Can be combined with --" FUZZTEST_FLAG_PREFIX
    "replay_corpus to select a single fuzz test, or with --" GTEST_FLAG_PREFIX_
    "filter to select a subset of fuzz tests. To replay the entire corpus for "
    "each FUZZ_TEST in the binary, set this flag to `inf` (infinite time "
    "budget). It's recommended to run the tests in the binary in parallel "
    "(e.g., https://bazel.build/reference/test-encyclopedia#test-sharding). "
    "The specified duration is the maximum time used for replaying the corpus "
    "for a single FUZZ_TEST or all FUZZ_TESTs in the binary, based on the "
    "value of --" FUZZTEST_FLAG_PREFIX "time_budget_type.")
    .OnUpdate([] {
      replay_corpus_for_update_count.fetch_add(1, std::memory_order_relaxed);
    });

FUZZTEST_DEFINE_FLAG(
    std::optional<absl::Duration>, duration, std::nullopt,
    "The maximum duration for `--" FUZZTEST_FLAG_PREFIX
    "fuzz`, `--" FUZZTEST_FLAG_PREFIX "replay_corpus`, `--" FUZZTEST_FLAG_PREFIX
    "minimize_corpus`, `--" FUZZTEST_FLAG_PREFIX
    "record`, or `--" FUZZTEST_FLAG_PREFIX
    "diff`. Defaults to `inf` (infinite time budget) when omitted. Whether the "
    "time budget applies per FUZZ_TEST or across all running FUZZ_TESTs is "
    "controlled by `--" FUZZTEST_FLAG_PREFIX "time_budget_type`.");

FUZZTEST_DEFINE_FLAG(
    fuzztest::internal::TimeBudgetType, time_budget_type,
    fuzztest::internal::TimeBudgetType::kPerTest,
    "Determines whether the time budget specified by --" FUZZTEST_FLAG_PREFIX
    "duration, --" FUZZTEST_FLAG_PREFIX "fuzz_for, or --" FUZZTEST_FLAG_PREFIX
    "replay_corpus_for is for each FUZZ_TEST or for all 'N' running "
    "FUZZ_TESTs. In the latter case, each FUZZ_TEST will run for at most "
    "(1/N)th of the time budget.");

FUZZTEST_DEFINE_FLAG(
    std::optional<bool>, update_corpus_database, std::nullopt,
    "If true, update the corpus database. If false, do not update it. "
    "If unspecified, it defaults to true in fuzzing mode and false "
    "in replay mode. Note that in replay mode the coverage inputs are not "
    "updated regardless of this flag's value.");

FUZZTEST_DEFINE_FLAG(
    std::optional<std::string>, execution_id, std::nullopt,
    "If set, will resume or skip running on the corpus database for tests that "
    "are previously run with the same execution ID.");

FUZZTEST_DEFINE_FLAG(
    size_t, stack_limit_kb, 128,
    "The soft limit of the stack size in kibibytes to abort when "
    "the limit is exceeded. 0 indicates no limit.");

FUZZTEST_DEFINE_FLAG(size_t, rss_limit_mb, 0,
                     "The soft limit of the RSS size in mebibytes to abort "
                     "when the limit is exceeded. 0 indicates no limit.");

FUZZTEST_DEFINE_FLAG(
    absl::Duration, time_limit_per_input, absl::InfiniteDuration(),
    "The time limit of the property-function: A timeout bug will be reported "
    "for an input if the execution of the property-function with the input "
    "takes longer than this time limit.");

FUZZTEST_DEFINE_FLAG(
    std::optional<size_t>, jobs, std::nullopt,
    "The number of fuzzing jobs to run in parallel. If "
    "unspecified, the number of jobs is 1. "
    // TODO: b/385113025 - Simplify this once the configurations are unified.
    "Temporarily, it is effective only when FuzzTest/Centipede configuration ("
    "--config=fuzztest-experimental"
    ") is used and --" FUZZTEST_FLAG_PREFIX "corpus_database is non-empty.");

FUZZTEST_DEFINE_FLAG(
    bool, print_subprocess_log, false,
    "If set, print the log of the subprocesses spawned by FuzzTest.");

FUZZTEST_DEFINE_FLAG(
    absl::Duration, subprocess_cleanup_timeout, absl::Seconds(60),
    "The timeout for the subprocesses spanwed by FuzzTest to exit cleanly. "
    "After the timeout, the subprocesses will be forcefully terminated.");

FUZZTEST_DEFINE_FLAG(
    bool, continue_after_crash, false,
    "Controls the fuzzing and corpus replaying behavior when a crashing input "
    "is found. If set to false (default), the test execution will stop upon "
    "finding the first crashing input, and the test fails. If set to true, "
    "the execution will log any crash inputs found and continue until reaching "
    "the time limit or manually stopped. The fuzz test will pass at the end, "
    "regardless of the crashing inputs found, unless there is a setup failure. "
    "Note that reproducer tests are not affected - they always fail on crash.");

// NOLINTNEXTLINE(clang-diagnostic-pre-c++20-compat)
FUZZTEST_DEFINE_FLAG(
    size_t, replay_crash_attempts, 1,
    "The number of attempts to replay a crash before giving up.");

FUZZTEST_DEFINE_FLAG(bool, unguided, false,
                     "If used together with --" FUZZTEST_FLAG_PREFIX
                     "fuzz or --" FUZZTEST_FLAG_PREFIX
                     "fuzz_for, carries out fuzzing without coverage guidance. "
                     "When used with --" FUZZTEST_FLAG_PREFIX
                     "fuzz_for, regular tests also run by default.");

FUZZTEST_DEFINE_FLAG(
    std::string, record, std::string(kUnspecified),
    "Not yet supported in OSS builds."
);

FUZZTEST_DEFINE_FLAG(
    std::string, diff, std::string(kUnspecified),
    "Not yet supported in OSS builds."
);

// Internal flags - not part of the user interface.
//
// These flags are meant to be set only by the parent controller process for its
// child processes.
//
// TODO(b/406001082): Remove these flags once they are no longer needed.

FUZZTEST_DEFINE_FLAG(
    std::optional<std::string>, internal_centipede_command, std::nullopt,
    "If set, run the Centipede command in separate processes as the fuzzing "
    "engine. This flag is for internal use only.");

FUZZTEST_DEFINE_FLAG(
    std::optional<std::string>, internal_override_fuzz_test, std::nullopt,
    "Internal-only flag - do not use directly. If set, only perform operations "
    "for the exact fuzz test regardless of other flags.")
    .OnUpdate([] {
      FUZZTEST_PRECONDITION(
          !absl::GetFlag(FUZZTEST_FLAG(internal_override_fuzz_test))
               .has_value() ||
          std::getenv("CENTIPEDE_RUNNER_FLAGS") != nullptr)
          << "must not set --" FUZZTEST_FLAG_PREFIX
             "internal_override_fuzz_test directly";
    });

FUZZTEST_DEFINE_FLAG(
    absl::Duration, internal_override_total_time_limit,
    absl::InfiniteDuration(),
    "Internal-only flag - do not use directly. If --" FUZZTEST_FLAG_PREFIX
    "internal_override_fuzz_test is set, override the time limit set by "
    "--" FUZZTEST_FLAG_PREFIX "duration / --" FUZZTEST_FLAG_PREFIX
    "fuzz_for / --" FUZZTEST_FLAG_PREFIX
    "replay_corpus_for with --time_budget_type set to total.")
    .OnUpdate([] {
      FUZZTEST_PRECONDITION(
          absl::GetFlag(FUZZTEST_FLAG(internal_override_total_time_limit)) ==
              absl::InfiniteDuration() ||
          std::getenv("CENTIPEDE_RUNNER_FLAGS") != nullptr)
          << "must not set --" FUZZTEST_FLAG_PREFIX
             "internal_override_total_time_limit directly";
    });

FUZZTEST_DEFINE_FLAG(std::optional<std::string>,
                     internal_crashing_input_to_reproduce, std::nullopt,
                     "Internal-only flag - do not use directly. If both this "
                     "and --" FUZZTEST_FLAG_PREFIX
                     "internal_override_fuzz_test are set, replay "
                     "the input in the corpus database with the specified ID.")
    .OnUpdate([] {
      FUZZTEST_PRECONDITION(
          !absl::GetFlag(FUZZTEST_FLAG(internal_crashing_input_to_reproduce))
               .has_value() ||
          std::getenv("CENTIPEDE_RUNNER_FLAGS") != nullptr)
          << "must not set --" FUZZTEST_FLAG_PREFIX
             "internal_crashing_input_to_reproduce directly";
    });

namespace fuzztest {

std::vector<std::string> ListRegisteredTests() {
  std::vector<std::string> result;
  internal::ForEachTest(
      [&](const auto& test) { result.push_back(test.full_name()); });
  return result;
}

std::string GetMatchingFuzzTestOrExit(std::string_view name) {
  const std::string partial_name(name);
  const std::vector<std::string> full_names = ListRegisteredTests();
  std::vector<const std::string*> matches;
  for (const std::string& full_name : full_names) {
    if (absl::StrContains(full_name, partial_name)) {
      if (full_name == partial_name) {
        // In case of an exact match, we end the search and use it. This is to
        // handle the case when we want to select `MySuite.MyTest`, but the
        // binary has both `MySuite.MyTest` and `MySuite.MyTestX`.
        return full_name;
      } else {
        matches.push_back(&full_name);
      }
    }
  }

  if (matches.empty()) {
    absl::FPrintF(stderr, "\n\nNo FUZZ_TEST matches the name: %s\n\n",
                  partial_name);
    absl::FPrintF(stderr, "Valid tests:\n");
    for (const std::string& full_name : full_names) {
      absl::FPrintF(stderr, " %s\n", full_name);
    }
    exit(1);
  } else if (matches.size() > 1) {
    absl::FPrintF(stderr, "\n\nMultiple FUZZ_TESTs match the name: %s\n\n",
                  partial_name);
    absl::FPrintF(stderr, "Please select one. Matching tests:\n");
    for (const std::string* full_name : matches) {
      absl::FPrintF(stderr, " %s\n", *full_name);
    }
    exit(1);
  }
  return *matches[0];
}

namespace {

std::optional<absl::Duration> GetFuzzingTime() {
  const bool has_fuzz_target =
      absl::GetFlag(FUZZTEST_FLAG(fuzz)) != kUnspecified;
  if (const std::optional<absl::Duration> duration =
          absl::GetFlag(FUZZTEST_FLAG(duration));
      duration.has_value()) {
    return has_fuzz_target ? duration : std::nullopt;
  }
  absl::Duration fuzz_time_limit = absl::GetFlag(FUZZTEST_FLAG(fuzz_for));
  if (fuzz_time_limit <= absl::ZeroDuration()) {
    fuzz_time_limit = absl::InfiniteDuration();
  }
  if (!has_fuzz_target && fuzz_time_limit == absl::InfiniteDuration()) {
    return std::nullopt;
  }
  return fuzz_time_limit;
}

std::optional<absl::Duration> GetReplayCorpusTime() {
  const bool has_replay_target =
      absl::GetFlag(FUZZTEST_FLAG(replay_corpus)) != kUnspecified;
  if (const std::optional<absl::Duration> duration =
          absl::GetFlag(FUZZTEST_FLAG(duration));
      duration.has_value()) {
    return has_replay_target ? duration : std::nullopt;
  }
  const absl::Duration replay_corpus_time_limit =
      absl::GetFlag(FUZZTEST_FLAG(replay_corpus_for));
  if (replay_corpus_time_limit <= absl::ZeroDuration()) {
    return has_replay_target
               ? std::optional<absl::Duration>(absl::InfiniteDuration())
               : std::nullopt;
  }
  return replay_corpus_time_limit;
}

void ValidateModeAndDurationFlags() {
  const bool has_fuzz_target =
      absl::GetFlag(FUZZTEST_FLAG(fuzz)) != kUnspecified;
  const bool has_replay_target =
      absl::GetFlag(FUZZTEST_FLAG(replay_corpus)) != kUnspecified;
  const bool has_minimize_target =
      absl::GetFlag(FUZZTEST_FLAG(minimize_corpus)) != kUnspecified;
  const bool has_record_target =
      absl::GetFlag(FUZZTEST_FLAG(record)) != kUnspecified;
  const bool has_diff_target =
      absl::GetFlag(FUZZTEST_FLAG(diff)) != kUnspecified;
  const bool legacy_fuzz_for_specified =
      fuzz_for_update_count.load(std::memory_order_relaxed) > 1;
  const bool legacy_replay_for_specified =
      replay_corpus_for_update_count.load(std::memory_order_relaxed) > 1;
  const bool has_corpus_dir = !absl::GetFlag(FUZZTEST_FLAG(corpus_dir)).empty();
  const bool has_seed_corpus_dirs =
      !absl::GetFlag(FUZZTEST_FLAG(seed_corpus_dirs)).empty();
  const bool explicit_corpus_format =
      corpus_format_update_count.load(std::memory_order_relaxed) > 1;
  const bool explicit_corpus_database =
      corpus_database_update_count.load(std::memory_order_relaxed) > 1 &&
      !absl::GetFlag(FUZZTEST_FLAG(corpus_database)).empty();

  FUZZTEST_CHECK(!(has_corpus_dir && explicit_corpus_database))
      << "--" FUZZTEST_FLAG_PREFIX "corpus_dir cannot be combined with --"
      << FUZZTEST_FLAG_PREFIX "corpus_database.";

  FUZZTEST_CHECK(!has_minimize_target || has_corpus_dir)
      << "--" FUZZTEST_FLAG_PREFIX "minimize_corpus requires --"
      << FUZZTEST_FLAG_PREFIX "corpus_dir.";

  FUZZTEST_CHECK(!has_seed_corpus_dirs || has_corpus_dir)
      << "--" FUZZTEST_FLAG_PREFIX "seed_corpus_dirs requires --"
      << FUZZTEST_FLAG_PREFIX "corpus_dir.";

  FUZZTEST_CHECK(!explicit_corpus_format || has_corpus_dir)
      << "--" FUZZTEST_FLAG_PREFIX "corpus_format requires --"
      << FUZZTEST_FLAG_PREFIX "corpus_dir.";

  if (has_corpus_dir) {
    FUZZTEST_CHECK(GetFuzzingTime().has_value() ||
                   GetReplayCorpusTime().has_value() || has_minimize_target)
        << "--" FUZZTEST_FLAG_PREFIX "corpus_dir requires one of --"
        << FUZZTEST_FLAG_PREFIX "fuzz / --" FUZZTEST_FLAG_PREFIX "fuzz_for, --"
        << FUZZTEST_FLAG_PREFIX "replay_corpus / --" FUZZTEST_FLAG_PREFIX
        << "replay_corpus_for, or --" FUZZTEST_FLAG_PREFIX "minimize_corpus.";
    FUZZTEST_CHECK(!absl::GetFlag(FUZZTEST_FLAG(unguided)))
        << "--" FUZZTEST_FLAG_PREFIX "corpus_dir cannot be combined with --"
        << FUZZTEST_FLAG_PREFIX "unguided.";
    FUZZTEST_CHECK(!has_record_target && !has_diff_target)
        << "--" FUZZTEST_FLAG_PREFIX "corpus_dir cannot be combined with --"
        << FUZZTEST_FLAG_PREFIX "record or --" FUZZTEST_FLAG_PREFIX "diff.";
    FUZZTEST_CHECK(
        !absl::GetFlag(FUZZTEST_FLAG(reproduce_findings_as_separate_tests)))
        << "--" FUZZTEST_FLAG_PREFIX "corpus_dir cannot be combined with --"
        << FUZZTEST_FLAG_PREFIX "reproduce_findings_as_separate_tests.";
    FUZZTEST_CHECK(absl::GetFlag(FUZZTEST_FLAG(update_corpus_database)) != true)
        << "--" FUZZTEST_FLAG_PREFIX "corpus_dir cannot be combined with --"
        << FUZZTEST_FLAG_PREFIX "update_corpus_database=true.";
    FUZZTEST_CHECK(!absl::GetFlag(FUZZTEST_FLAG(execution_id)).has_value())
        << "--" FUZZTEST_FLAG_PREFIX "corpus_dir cannot be combined with --"
        << FUZZTEST_FLAG_PREFIX "execution_id.";
  }

  if (const std::optional<absl::Duration> duration =
          absl::GetFlag(FUZZTEST_FLAG(duration));
      duration.has_value()) {
    FUZZTEST_CHECK(has_fuzz_target || has_replay_target ||
                   has_minimize_target || has_record_target || has_diff_target)
        << "--" FUZZTEST_FLAG_PREFIX "duration requires one of --"
        << FUZZTEST_FLAG_PREFIX "fuzz, --" FUZZTEST_FLAG_PREFIX
        << "replay_corpus, --" FUZZTEST_FLAG_PREFIX "minimize_corpus, --"
        << FUZZTEST_FLAG_PREFIX "record, or --" FUZZTEST_FLAG_PREFIX "diff.";
    FUZZTEST_CHECK(*duration > absl::ZeroDuration())
        << "--" FUZZTEST_FLAG_PREFIX "duration must be positive (got "
        << absl::FormatDuration(*duration) << ").";
    FUZZTEST_CHECK(!legacy_fuzz_for_specified && !legacy_replay_for_specified)
        << "--" FUZZTEST_FLAG_PREFIX "duration cannot be combined with --"
        << FUZZTEST_FLAG_PREFIX "fuzz_for or --" FUZZTEST_FLAG_PREFIX
        << "replay_corpus_for.";
  }

  const int active_mode_families =
      static_cast<int>(GetFuzzingTime().has_value()) +
      static_cast<int>(GetReplayCorpusTime().has_value()) +
      static_cast<int>(has_minimize_target) +
      static_cast<int>(has_record_target) + static_cast<int>(has_diff_target);
  FUZZTEST_CHECK(active_mode_families <= 1)
      << "At most one of --" FUZZTEST_FLAG_PREFIX "fuzz / --"
      << FUZZTEST_FLAG_PREFIX "fuzz_for, --" FUZZTEST_FLAG_PREFIX
      << "replay_corpus / --" FUZZTEST_FLAG_PREFIX "replay_corpus_for, --"
      << FUZZTEST_FLAG_PREFIX "minimize_corpus, --" FUZZTEST_FLAG_PREFIX
      << "record, and --" FUZZTEST_FLAG_PREFIX
      << "diff may be specified at the same time.";

  FUZZTEST_CHECK(
      !(has_minimize_target || has_record_target || has_diff_target) ||
      (!legacy_fuzz_for_specified && !legacy_replay_for_specified))
      << "--" FUZZTEST_FLAG_PREFIX "minimize_corpus, --" FUZZTEST_FLAG_PREFIX
      << "record, and --" FUZZTEST_FLAG_PREFIX
      << "diff cannot be combined with --" FUZZTEST_FLAG_PREFIX
      << "fuzz_for or --" FUZZTEST_FLAG_PREFIX "replay_corpus_for; use --"
      << FUZZTEST_FLAG_PREFIX "duration instead.";
}

// Expands a leading `~/` to $HOME and, when running under a test, makes a
// relative path relative to $TEST_SRCDIR.
std::string NormalizeCorpusDatabasePath(std::string path) {
  if (absl::StartsWith(path, "~/")) {
    if (const char* home = std::getenv("HOME");
        home != nullptr && home[0] != '\0') {
      path.replace(0, 1, home);
    }
  }
  if (!path.empty() && path[0] != '/' && std::getenv("TEST_SRCDIR")) {
    path = absl::StrCat(std::getenv("TEST_SRCDIR"), "/", path);
  }
  return path;
}

internal::Configuration CreateConfigurationsFromFlags(
    absl::string_view binary_identifier) {
  const bool reproduce_findings_as_separate_tests =
      absl::GetFlag(FUZZTEST_FLAG(reproduce_findings_as_separate_tests));
  const std::optional<absl::Duration> fuzzing_time_limit = GetFuzzingTime();
  const std::optional<absl::Duration> replay_corpus_time_limit =
      GetReplayCorpusTime();
  const bool is_minimize =
      absl::GetFlag(FUZZTEST_FLAG(minimize_corpus)) != kUnspecified;
  std::optional<absl::Duration> minimize_time_limit;
  if (is_minimize) {
    minimize_time_limit = absl::GetFlag(FUZZTEST_FLAG(duration))
                              .value_or(absl::InfiniteDuration());
  }
  const bool is_record = absl::GetFlag(FUZZTEST_FLAG(record)) != kUnspecified;
  const bool is_diff = absl::GetFlag(FUZZTEST_FLAG(diff)) != kUnspecified;
  std::optional<absl::Duration> diff_or_record_time_limit;
  if (is_record || is_diff) {
    diff_or_record_time_limit = absl::GetFlag(FUZZTEST_FLAG(duration))
                                    .value_or(absl::InfiniteDuration());
  }
  const std::optional<absl::Duration> replay_like_time_limit =
      replay_corpus_time_limit.has_value() ? replay_corpus_time_limit
                                           : diff_or_record_time_limit;
  const std::optional<std::string> override_fuzz_test =
      absl::GetFlag(FUZZTEST_FLAG(internal_override_fuzz_test));
  const bool replay_coverage_inputs =
      fuzzing_time_limit.has_value() || replay_like_time_limit.has_value();
  const bool update_corpus_database =
      absl::GetFlag(FUZZTEST_FLAG(update_corpus_database))
          .value_or(fuzzing_time_limit.has_value() &&
                    !replay_corpus_time_limit.has_value());

  const absl::Duration time_limit =
      override_fuzz_test.has_value()
          ? absl::GetFlag(FUZZTEST_FLAG(internal_override_total_time_limit))
      : fuzzing_time_limit.has_value()     ? *fuzzing_time_limit
      : minimize_time_limit.has_value()    ? *minimize_time_limit
      : replay_like_time_limit.has_value() ? *replay_like_time_limit
                                           : absl::ZeroDuration();
  const internal::TimeBudgetType time_budget_type =
      override_fuzz_test.has_value()
          ? internal::TimeBudgetType::kTotal
          : absl::GetFlag(FUZZTEST_FLAG(time_budget_type));
  const std::optional<size_t> jobs = absl::GetFlag(FUZZTEST_FLAG(jobs));
  FUZZTEST_CHECK(!jobs.has_value() || *jobs > 0)
      << "If specified, --" << FUZZTEST_FLAG(jobs).Name()
      << " must be positive.";
  size_t num_jobs = jobs.value_or(0);
  if (const char* max_jobs_env = std::getenv("FUZZTEST_MAX_JOBS")) {
    if (size_t max_jobs;
        absl::SimpleAtoi(max_jobs_env, &max_jobs) && max_jobs > 0) {
      if (num_jobs > max_jobs) {
        num_jobs = max_jobs;
      }
    } else {
      absl::FPrintF(stderr,
                    "[!] Failed to parse FUZZTEST_MAX_JOBS as a positive "
                    "integer - will not limit jobs.\n");
    }
  }
  std::string corpus_dir =
      internal::ResolveDirectoryPath(absl::GetFlag(FUZZTEST_FLAG(corpus_dir)));
  std::vector<std::string> seed_corpus_dirs =
      absl::GetFlag(FUZZTEST_FLAG(seed_corpus_dirs));
  for (std::string& seed_corpus_dir : seed_corpus_dirs) {
    seed_corpus_dir = internal::ResolveDirectoryPath(seed_corpus_dir);
  }
  std::string corpus_database = absl::GetFlag(FUZZTEST_FLAG(corpus_database));
  if (!corpus_dir.empty()) {
    // `--corpus_dir` overrides the default `--corpus_database` (e.g.
    // `~/.cache/fuzztest` in OSS builds). Explicit conflict is rejected in
    // `ValidateModeAndDurationFlags()`.
    corpus_database.clear();
  }
  corpus_database = NormalizeCorpusDatabasePath(std::move(corpus_database));
  internal::Configuration configuration{
      corpus_database,
      /*stats_root=*/"",
      /*workdir_root=*/"",
      /*seed_corpus_databases=*/{},
      std::string(binary_identifier),
      /*fuzz_tests=*/ListRegisteredTests(),
      /*fuzz_tests_in_current_shard=*/ListRegisteredTests(),
      /*continue_after_crash=*/
      absl::GetFlag(FUZZTEST_FLAG(continue_after_crash)),
      reproduce_findings_as_separate_tests,
      replay_coverage_inputs,
      /*only_replay=*/
      replay_like_time_limit.has_value(),
      update_corpus_database,
      /*replay_in_single_process=*/false,
      absl::GetFlag(FUZZTEST_FLAG(execution_id)),
      absl::GetFlag(FUZZTEST_FLAG(print_subprocess_log)),
      absl::GetFlag(FUZZTEST_FLAG(subprocess_cleanup_timeout)),
      /*stack_limit=*/absl::GetFlag(FUZZTEST_FLAG(stack_limit_kb)) * 1024,
      /*rss_limit=*/absl::GetFlag(FUZZTEST_FLAG(rss_limit_mb)) * 1024 * 1024,
      absl::GetFlag(FUZZTEST_FLAG(time_limit_per_input)),
      time_limit,
      time_budget_type,
      num_jobs,
      absl::GetFlag(FUZZTEST_FLAG(internal_centipede_command)),
      absl::GetFlag(FUZZTEST_FLAG(internal_crashing_input_to_reproduce)),
      absl::GetFlag(FUZZTEST_FLAG(replay_crash_attempts)),
  };
  configuration.diff_mode = is_record ? internal::DiffMode::kRecord
                            : is_diff ? internal::DiffMode::kValidate
                                      : internal::DiffMode::kNone;
  // The baseline is stored by the engine as sharded input metadata. The engine
  // is not aware of the record and diff modes: saving moves the workdir's
  // `input-metadata.*` shards to `<workdir_root>/<binary_id>/input-metadata/`,
  // and loading reads them back strictly read-only.
  configuration.save_input_metadata = is_record;
  configuration.load_input_metadata = is_diff;
  configuration.corpus_dir = std::move(corpus_dir);
  configuration.seed_corpus_dirs = std::move(seed_corpus_dirs);
  configuration.corpus_format = absl::GetFlag(FUZZTEST_FLAG(corpus_format));
  configuration.minimize_corpus = is_minimize;
  if (is_record && !configuration.continue_after_crash) {
    // Keep recording after a crashing input so that every other input gets a
    // baseline. As with `--continue_after_crash` in a plain replay, the crashes
    // are logged and do not fail the run. A crashing input gets no baseline,
    // which the diff mode reports if the input completes there.
    configuration.continue_after_crash = true;
  }
  return configuration;
}

// Validates the flags and the configuration for incremental differential
// fuzzing (`--[fuzztest_]record` / `--[fuzztest_]diff`). Must be called after
// the configuration is created from the flags, since some checks need the
// resolved corpus database and the binary identifier. No-op when the diff mode
// is not set.
void ValidateDiffModeConfiguration(
    const internal::Configuration& configuration) {
  if (configuration.diff_mode == internal::DiffMode::kNone) return;
  const absl::string_view mode_flag =
      configuration.diff_mode == internal::DiffMode::kRecord ? "record"
                                                             : "diff";
  FUZZTEST_CHECK(configuration.only_replay)
      << "--" FUZZTEST_FLAG_PREFIX << mode_flag
      << " requires corpus replay mode.";
  FUZZTEST_CHECK(!configuration.corpus_database.empty())
      << "--" FUZZTEST_FLAG_PREFIX << mode_flag << " requires --"
      << FUZZTEST_FLAG_PREFIX "corpus_database.";
  FUZZTEST_CHECK(false) << "--" FUZZTEST_FLAG_PREFIX << mode_flag
                        << " is not supported in this build.";
}
}  // namespace

void RunSpecifiedFuzzTest(std::string_view name, std::string_view binary_id) {
  ValidateModeAndDurationFlags();
  const std::string matching_fuzz_test = GetMatchingFuzzTestOrExit(name);
  internal::Configuration configuration =
      CreateConfigurationsFromFlags({binary_id.data(), binary_id.size()});
  ValidateDiffModeConfiguration(configuration);
  internal::ForEachTest([&](auto& test) {
    // TODO(b/301965259): Properly initialize the configuration.
    if (test.full_name() == matching_fuzz_test) {
      std::exit(test.make()->RunInFuzzingMode(/*argc=*/nullptr,
                                              /*argv=*/nullptr, configuration));
    }
  });
}

void InitFuzzTest(int* argc, char*** argv, std::string_view binary_id) {
  auto& runtime = internal::Runtime::instance();
  runtime.SetInitFuzzTestCalled();
  runtime.SetArgs(argc, argv);
  const bool is_listing = absl::GetFlag(FUZZTEST_FLAG(list_fuzz_tests));
  if (is_listing) {
    for (const auto& name : ListRegisteredTests()) {
      std::cout << "[*] Fuzz test: " << name << '\n';
    }
    std::cout << std::flush;
    std::exit(0);
  }
  ValidateModeAndDurationFlags();
  std::optional<absl::Duration> fuzzing_time_limit = GetFuzzingTime();
  std::optional<absl::Duration> replay_corpus_time_limit =
      GetReplayCorpusTime();
  const bool is_minimize =
      absl::GetFlag(FUZZTEST_FLAG(minimize_corpus)) != kUnspecified;
  const bool is_record = absl::GetFlag(FUZZTEST_FLAG(record)) != kUnspecified;
  const bool is_diff = absl::GetFlag(FUZZTEST_FLAG(diff)) != kUnspecified;
  std::optional<std::string> specified_test =
      absl::GetFlag(FUZZTEST_FLAG(internal_override_fuzz_test));
  if (!specified_test.has_value()) {
    for (const std::string& target : {
             absl::GetFlag(FUZZTEST_FLAG(fuzz)),
             absl::GetFlag(FUZZTEST_FLAG(replay_corpus)),
             absl::GetFlag(FUZZTEST_FLAG(minimize_corpus)),
             absl::GetFlag(FUZZTEST_FLAG(record)),
             absl::GetFlag(FUZZTEST_FLAG(diff)),
         }) {
      if (target != kUnspecified) {
        if (target != "*") {
          specified_test = target;
        }
        break;
      }
    }
  }
  if (specified_test.has_value()) {
    const std::string matching_fuzz_test =
        GetMatchingFuzzTestOrExit(*specified_test);
    // Delegate the test to GoogleTest.
    GTEST_FLAG_SET(filter, matching_fuzz_test);
  }

  std::string derived_binary_id =
      binary_id.empty() ? std::string(internal::Basename(*argv[0]))
                        : std::string(binary_id);
  std::optional<std::string> reproduction_command_template;
  internal::Configuration configuration =
      CreateConfigurationsFromFlags(derived_binary_id);
  ValidateDiffModeConfiguration(configuration);
  if (!configuration.corpus_dir.empty() && !specified_test.has_value() &&
      configuration.fuzz_tests.size() > 1) {
    int total_shards = 1;
    if (const char* shards_env = std::getenv("TEST_TOTAL_SHARDS")) {
      (void)absl::SimpleAtoi(shards_env, &total_shards);
    }
    FUZZTEST_CHECK(total_shards <= 1 && GTEST_FLAG_GET(filter) != "*")
        << "--" FUZZTEST_FLAG_PREFIX
        << "corpus_dir can only be used with a single FUZZ_TEST (found "
        << configuration.fuzz_tests.size()
        << " registered FUZZ_TESTs). Select a single test explicitly.";
  }
  configuration.reproduction_command_template = reproduction_command_template;
  runtime.SetInitConfiguration(configuration);
  internal::RegisterSeparateRegressionTestsForEachCrashingInput(configuration);
  internal::RegisterGoogleTestEventListener();

  const bool is_guided_fuzzing = (!absl::GetFlag(FUZZTEST_FLAG(unguided)) &&
                                  fuzzing_time_limit.has_value()) ||
                                 is_minimize;
  const bool is_guided_fuzzing_or_replaying =
      is_guided_fuzzing || replay_corpus_time_limit.has_value() || is_record ||
      is_diff;
  if (is_guided_fuzzing_or_replaying && !specified_test.has_value()) {
    absl::flat_hash_set<std::string> fuzz_tests = {
        configuration.fuzz_tests.begin(), configuration.fuzz_tests.end()};
    std::vector<std::string> non_fuzz_tests;
    for (const auto* test : internal::GetRegisteredTests()) {
      const std::string test_name =
          absl::StrCat(test->test_suite_name(), ".", test->name());
      if (!fuzz_tests.contains(test_name)) {
        non_fuzz_tests.push_back(test_name);
      }
    }
    if (!non_fuzz_tests.empty()) {
      // Run only the fuzz tests, and not the unit tests.
      // TODO: b/340232436 -- This is needed because we currently rely on a fuzz
      // test being the first test to run so that Centipede can get the
      // serialized configuration from the binary.
      std::string filter = absl::StrCat(
          GTEST_FLAG_GET(filter),
          // When the filter already includes the negative patterns, append to
          // the negative patterns.
          absl::StrContains(GTEST_FLAG_GET(filter), '-') ? ":" : "-",
          absl::StrJoin(non_fuzz_tests, ":"));
      GTEST_FLAG_SET(filter, filter);
    }
  }
  // TODO(b/307513669): Use the Configuration class instead of Runtime.
  if (is_guided_fuzzing) {
    runtime.SetRunMode(RunMode::kFuzz);
  } else {
    runtime.SetRunMode(RunMode::kUnitTest);
  }
}

void ParseAbslFlags(int argc, char** argv) {
  std::vector<char*> positional_args;
  std::vector<absl::UnrecognizedFlag> unrecognized_flags;
  absl::ParseAbseilFlagsOnly(argc, argv, positional_args, unrecognized_flags);
}

}  // namespace fuzztest
