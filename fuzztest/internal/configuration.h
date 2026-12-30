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

#ifndef FUZZTEST_FUZZTEST_INTERNAL_CONFIGURATION_H_
#define FUZZTEST_FUZZTEST_INTERNAL_CONFIGURATION_H_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/time/time.h"

namespace fuzztest::internal {

enum class TimeBudgetType { kPerTest, kTotal };

// To be used by ABSL_FLAG for parsing TimeBudgetType.
bool AbslParseFlag(absl::string_view text, TimeBudgetType* mode,
                   std::string* error);

// To be used by ABSL_FLAG for stringifying TimeBudgetType.
std::string AbslUnparseFlag(TimeBudgetType mode);

// Returns the TimeBudgetType from flag string values. Returns an error if the
// string is not representing a valid TimeBudgetType.
absl::StatusOr<TimeBudgetType> ParseTimeBudgetType(absl::string_view text);

// Serialization format for individual files stored in `--corpus_dir` and read
// from `--seed_corpus_dirs`.
enum class CorpusFormat : uint8_t {
  // Human-readable `FUZZTESTv1` text format (works for all domains).
  kText = 0,
  // Compact `FUZZTESTv1b` binary format (works for all domains).
  kBinary = 1,
  // Raw file bytes (only supported for FUZZ_TESTs with a single string,
  // string_view, or byte-vector parameter).
  kRaw = 2,
};

// To be used by ABSL_FLAG for parsing CorpusFormat.
bool AbslParseFlag(absl::string_view text, CorpusFormat* format,
                   std::string* error);

// To be used by ABSL_FLAG for stringifying CorpusFormat.
std::string AbslUnparseFlag(CorpusFormat format);

// Incremental differential fuzzing mode (see `fuzztest::RecordOrDiff`).
enum class DiffMode : uint8_t {
  // `RecordOrDiff` is a no-op.
  kNone = 0,
  // `RecordOrDiff` records the values passed to it as the baseline.
  kRecord = 1,
  // `RecordOrDiff` compares the values passed to it against the baseline.
  kValidate = 2,
};

// The configuration of a fuzz test.
struct Configuration {
  // The location of the database that contains coverage, regression, and
  // crashing inputs for each test binary and fuzz test in the project (eg.,
  // ~/.cache/fuzztest).
  std::string corpus_database;
  // The directory path to export stats with a layout similar to
  // `corpus_database`.
  std::string stats_root;
  // The root directory for Centipede workdirs, with a layout similar to
  // `corpus_database`.
  std::string workdir_root;
  // Read-only corpus databases with the same layout as `corpus_database`. When
  // fuzzing with Centipede, the coverage inputs of each fuzz test in these
  // databases are used as additional seeds. These databases are never updated.
  std::vector<std::string> seed_corpus_databases;
  // The identifier of the test binary in the corpus database (eg.,
  // relative/path/to/binary).
  std::string binary_identifier;
  // The fuzz tests in the test binary.
  std::vector<std::string> fuzz_tests;
  // The fuzz tests in the current shard.
  std::vector<std::string> fuzz_tests_in_current_shard;
  // If set, continue after a crashing input is found.
  bool continue_after_crash = false;
  // Generate separate TESTs that replay crashing inputs for the selected fuzz
  // tests.
  bool reproduce_findings_as_separate_tests = false;
  // When working on a corpus database, a few steps can be performed for each
  // test:
  //   1. Replaying inputs from the database, by default the regression inputs
  //      will be used.
  //   2. Fuzzing with generated inputs, some of which trigger crashes.
  //   3. Updating the database with the coverage-increasing and crashing
  //      inputs.
  //
  // If set, coverage inputs are included for replaying.
  bool replay_coverage_inputs = false;
  // If set, further steps are skipped after replaying.
  bool only_replay = false;
  // If set, update the corpus database. In replay mode, the coverage inputs are
  // not updated regardless of this value.
  bool update_corpus_database = false;
  // If set, replay without spawning subprocesses.
  bool replay_in_single_process = false;
  // If set, will be used when working on a corpus database to resume
  // the progress in case the execution got interrupted.
  std::optional<std::string> execution_id;
  // If set, print log from subprocesses spawned by FuzzTest.
  bool print_subprocess_log = false;
  // The timeout for cleaning up subprocesses spawned by FuzzTest.
  absl::Duration subprocess_cleanup_timeout = absl::Seconds(60);

  // Stack limit in bytes.
  size_t stack_limit = 128 * 1024;
  // RSS limit in bytes. Zero indicates no limit.
  size_t rss_limit = 0;
  // Time limit per test input.
  absl::Duration time_limit_per_input = absl::InfiniteDuration();
  // Fuzzing or corpus replay time limit.
  absl::Duration time_limit = absl::InfiniteDuration();
  // Whether the time limit is for each test or for all tests in the binary.
  TimeBudgetType time_budget_type = TimeBudgetType::kPerTest;
  // The number of fuzzing jobs to run in parallel. Zero indicates that the
  // number of jobs is unspecified by the test binary.
  size_t jobs = 0;

  // If set, the Centipede command to run in separate processes as the fuzzing
  // engine.
  std::optional<std::string> centipede_command;

  // When set, `FuzzTestFuzzer` replays only one input (no fuzzing is done).
  std::optional<std::string> crashing_input_to_reproduce;

  // Number of attempts to replay a crash input.
  size_t replay_crash_attempts = 1;

  // A command template that could be used to replay a crashing input.
  // The reproduction command template must have the following place holders:
  // - $TEST_FILTER: for replaying only a subset of the tests in a binary.
  std::optional<std::string> reproduction_command_template;

  // If set, save sharded input metadata produced during execution under
  // `<workdir_root>/<binary_id>/input-metadata/<test_name>/` (where
  // `<workdir_root>` falls back to `<corpus_database>` when empty).
  bool save_input_metadata = false;

  // If set, load previously saved sharded input metadata (read-only) from
  // `<workdir_root>/<binary_id>/input-metadata/<test_name>/` (where
  // `<workdir_root>` falls back to `<corpus_database>` when empty) and pass it
  // back before executing matching inputs.
  bool load_input_metadata = false;

  // Incremental differential fuzzing mode for corpus replay. Only read by the
  // test framework in the process that executes the inputs; the engine is not
  // aware of it. Only takes effect together with `only_replay`.
  // Note: This field is not serialized and deserialized.
  DiffMode diff_mode = DiffMode::kNone;

  // Flat directory of individual SHA1-named corpus files for a single
  // FUZZ_TEST (libFuzzer-style working corpus directory). When non-empty,
  // takes precedence over the default `corpus_database`.
  // Note: This field is not serialized and deserialized.
  std::string corpus_dir;

  // Read-only directories of additional seed inputs (scanned recursively).
  // Never written to.
  // Note: This field is not serialized and deserialized.
  std::vector<std::string> seed_corpus_dirs;

  // File format for individual files in `corpus_dir` and `seed_corpus_dirs`.
  // Note: This field is not serialized and deserialized.
  CorpusFormat corpus_format = CorpusFormat::kText;

  // If set, run corpus minimization (set-cover distillation preferring smaller
  // inputs) without fuzzing new mutations.
  // Note: This field is not serialized and deserialized.
  bool minimize_corpus = false;

  // Preprocessing step for reproducing crashing input.
  // Note: This field is not serialized and deserialized.
  // TODO(b/329709054): Consider eliminating the field.
  std::function<void()> preprocess_crash_reproducing = [] {};

  std::string Serialize() const;

  absl::Duration GetTimeLimitPerTest() const;

  static absl::StatusOr<Configuration> Deserialize(
      absl::string_view serialized);
};

}  // namespace fuzztest::internal

#endif  // FUZZTEST_FUZZTEST_INTERNAL_CONFIGURATION_H_
