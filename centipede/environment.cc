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

#include "./centipede/environment.h"

#include <algorithm>
#include <bitset>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <filesystem>  // NOLINT
#include <string>
#include <system_error>  // NOLINT
#include <utility>
#include <vector>

#include "absl/base/no_destructor.h"
#include "absl/container/flat_hash_map.h"
#include "absl/flags/marshalling.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_join.h"
#include "absl/strings/str_split.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "absl/time/time.h"
#include "absl/types/span.h"
#include "./centipede/feature.h"
#include "./centipede/knobs.h"
#include "./common/defs.h"
#include "./common/hash.h"
#include "./common/logging.h"
#include "./common/remote_file.h"
#include "./common/status_macros.h"
#include "./fuzztest/internal/configuration.h"

namespace fuzztest::internal {
namespace {

size_t ComputeTimeoutPerBatch(size_t timeout_per_input, size_t batch_size) {
  FUZZTEST_CHECK_GT(batch_size, 0);
  // NOTE: If `timeout_per_input` == 0, leave `timeout_per_batch` at 0 too:
  // the implementation interprets both as "no limit".
  if (timeout_per_input == 0) return 0;
  // TODO(ussuri): The formula here is an unscientific heuristic conjured
  //  up for CPU instruction fuzzing. `timeout_per_input` is interpreted as
  //  the long tail of the input runtime distribution of yet-unknown nature.
  //  It might be the exponential, log-normal distribution or similar, and
  //  the distribution of the total time per batch could be modeled by the
  //  gamma distribution. Work out the math later. Right now, this naive
  //  formula gives ~18 min per batch with the input flags' defaults (this
  //  has worked in test runs so far).
  constexpr double kScale = 12;
  const double estimated_mean_time_per_input =
      std::max(timeout_per_input / kScale, 1.0);
  return std::ceil(std::log(estimated_mean_time_per_input + 1.0) * batch_size);
}

absl::Status ReadBinaryHash(absl::string_view coverage_binary,
                            absl::string_view flag_name,
                            std::string& binary_hash) {
  std::string file_contents;
  if (absl::Status status =
          RemoteFileGetContents(coverage_binary, file_contents);
      !status.ok()) {
    return absl::Status(status.code(),
                        absl::StrCat("Failed to read ", flag_name, " '",
                                     coverage_binary, "': ", status.message()));
  }
  binary_hash = Hash(file_contents);
  return absl::OkStatus();
}

absl::Status ReadKnobsFile(absl::string_view knobs_file_path,
                           ByteArray& knob_bytes) {
  if (absl::Status status = RemoteFileGetContents(knobs_file_path, knob_bytes);
      !status.ok()) {
    return absl::Status(status.code(),
                        absl::StrCat("Failed to read --knobs_file '",
                                     knobs_file_path, "': ", status.message()));
  }
  return absl::OkStatus();
}

}  // namespace

const Environment &Environment::Default() {
  static absl::NoDestructor<Environment> default_env;
  return *default_env;
}

bool Environment::DumpCorpusTelemetryInThisShard() const {
  // Corpus stats are global across all shards on all machines.
  return my_shard_index == 0;
}

bool Environment::DumpRUsageTelemetryInThisShard() const {
  // Unlike the corpus stats, we want to measure/dump rusage stats for each
  // Centipede process running on a separate machine: assign that to the first
  // shard (i.e. thread) on the machine.
  return my_shard_index % num_threads == 0;
}

bool Environment::DumpTelemetryForThisBatch(size_t batch_index) const {
  // Always dump for batch 0 (i.e. at the beginning of execution).
  if (telemetry_frequency != 0 && batch_index == 0) {
    return true;
  }
  // Special mode for negative --telemetry_frequency: dump when batch_index
  // is a power-of-two and is >= than 2^abs(--telemetry_frequency).
  if (telemetry_frequency < 0 && batch_index >= (1 << -telemetry_frequency) &&
      ((batch_index - 1) & batch_index) == 0) {
    return true;
  }
  // Normal mode: dump when requested number of batches get processed.
  if (((telemetry_frequency > 0) && (batch_index % telemetry_frequency == 0))) {
    return true;
  }
  return false;
}

std::bitset<feature_domains::kNumDomains> Environment::MakeDomainDiscardMask()
    const {
  constexpr size_t kNumUserDomains = std::size(feature_domains::kUserDomains);
  std::bitset<kNumUserDomains> user_feature_domain_enabled(
      user_feature_domain_mask);
  std::bitset<feature_domains::kNumDomains> discard;
  for (size_t i = 0; i < kNumUserDomains; ++i) {
    if (!user_feature_domain_enabled.test(i)) {
      discard.set(feature_domains::kUserDomains[i].domain_id());
    }
  }
  return discard;
}

// Returns true if `value` is one of "1", "true".
// Returns true if `value` is one of "0", "false".
// FUZZTEST_CHECK-fails otherwise.
static bool GetBoolFlag(std::string_view value) {
  if (value == "0" || value == "false") return false;
  FUZZTEST_CHECK(value == "1" || value == "true") << value;
  return true;
}

// Returns `value` as a size_t, FUZZTEST_CHECK-fails on parse error.
static size_t GetIntFlag(std::string_view value) {
  size_t result{};
  FUZZTEST_CHECK(
      std::from_chars(value.data(), value.data() + value.size(), result).ec ==
      std::errc())
      << value;
  return result;
}

void Environment::SetFlagForExperiment(std::string_view name,
                                       std::string_view value) {
  // TODO(kcc): support more flags, as needed.

  // Handle bool flags.
  absl::flat_hash_map<std::string, bool *> bool_flags{
      {"use_cmp_features", &use_cmp_features},
      {"use_auto_dictionary", &use_auto_dictionary},
      {"use_dataflow_features", &use_dataflow_features},
      {"use_counter_features", &use_counter_features},
      {"use_pcpair_features", &use_pcpair_features},
      {"use_coverage_frontier", &use_coverage_frontier},
      {"use_legacy_default_mutator", &use_legacy_default_mutator},
  };
  auto bool_iter = bool_flags.find(name);
  if (bool_iter != bool_flags.end()) {
    *bool_iter->second = GetBoolFlag(value);
    return;
  }

  // Handle int flags.
  absl::flat_hash_map<std::string, size_t *> int_flags{
      {"path_level", &path_level},
      {"callstack_level", &callstack_level},
      {"max_corpus_size", &max_corpus_size},
      {"max_len", &max_len},
      {"crossover_level", &crossover_level},
      {"mutate_batch_size", &mutate_batch_size},
      {"feature_frequency_threshold", &feature_frequency_threshold},
  };
  auto int_iter = int_flags.find(name);
  if (int_iter != int_flags.end()) {
    *int_iter->second = GetIntFlag(value);
    return;
  }

  FUZZTEST_LOG(FATAL) << "Unknown flag for experiment: " << name << "="
                      << value;
}

void Environment::UpdateForExperiment() {
  if (experiment.empty()) return;

  // Parse the --experiments flag.
  struct Experiment {
    std::string flag_name;
    std::vector<std::string> flag_values;
  };
  std::vector<Experiment> experiments;
  for (auto flag : absl::StrSplit(this->experiment, ':', absl::SkipEmpty())) {
    std::vector<std::string> flag_and_value = absl::StrSplit(flag, '=');
    FUZZTEST_CHECK_EQ(flag_and_value.size(), 2) << flag;
    experiments.emplace_back(
        Experiment{flag_and_value[0], absl::StrSplit(flag_and_value[1], ',')});
  }

  // Count the number of flag combinations.
  size_t num_combinations = 1;
  for (const auto &exp : experiments) {
    FUZZTEST_CHECK_NE(exp.flag_values.size(), 0) << exp.flag_name;
    num_combinations *= exp.flag_values.size();
  }
  FUZZTEST_CHECK_GT(num_combinations, 0);
  FUZZTEST_CHECK_EQ(num_threads % num_combinations, 0)
      << VV(num_threads) << VV(num_combinations);

  // Update the flags for the current shard and compute experiment_name.
  FUZZTEST_CHECK_LT(my_shard_index, num_threads);
  size_t my_combination_num = my_shard_index % num_combinations;
  experiment_name.clear();
  experiment_flags.clear();
  // Reverse the flags.
  // This way, the flag combinations will go in natural order.
  // E.g. for --experiment='foo=1,2,3:bar=10,20' the order of combinations is
  //   foo=1 bar=10
  //   foo=1 bar=20
  //   foo=2 bar=10 ...
  // Alternative would be to iterate in reverse order with rbegin()/rend().
  std::reverse(experiments.begin(), experiments.end());
  for (const auto &exp : experiments) {
    size_t idx = my_combination_num % exp.flag_values.size();
    SetFlagForExperiment(exp.flag_name, exp.flag_values[idx]);
    my_combination_num /= exp.flag_values.size();
    experiment_name = std::to_string(idx) + experiment_name;
    experiment_flags =
        exp.flag_name + "=" + exp.flag_values[idx] + ":" + experiment_flags;
  }
  experiment_name = "E" + experiment_name;
  load_other_shard_frequency = 0;  // The experiments should be independent.
}

absl::Status Environment::PostProcessFromFlags() {
  size_t resolved_total_shards = total_shards;
  size_t resolved_num_threads = num_threads;
  size_t resolved_my_shard_index = my_shard_index;
  if (j != 0) {
    resolved_total_shards = j;
    resolved_num_threads = j;
    resolved_my_shard_index = 0;
  }
  if (resolved_total_shards < 1) {
    return absl::InvalidArgumentError("total_shards must be at least 1");
  }
  if (batch_size < 1) {
    return absl::InvalidArgumentError("batch_size must be at least 1");
  }
  if (resolved_num_threads < 1) {
    return absl::InvalidArgumentError("num_threads must be at least 1");
  }
  if (resolved_num_threads > resolved_total_shards) {
    return absl::InvalidArgumentError(absl::StrCat(
        "num_threads (", resolved_num_threads,
        ") must not exceed total_shards (", resolved_total_shards, ")"));
  }
  if (resolved_my_shard_index > resolved_total_shards - resolved_num_threads) {
    return absl::InvalidArgumentError(absl::StrCat(
        "my_shard_index (", resolved_my_shard_index, ") + num_threads (",
        resolved_num_threads, ") must not exceed total_shards (",
        resolved_total_shards, ")"));
  }

  const bool derived_coverage_binary = coverage_binary.empty();
  std::string resolved_coverage_binary =
      derived_coverage_binary
          ? std::string(*absl::StrSplit(binary, ' ').begin())
          : coverage_binary;
  std::string resolved_binary_hash = binary_hash;
  if (resolved_binary_hash.empty() && !resolved_coverage_binary.empty()) {
    RETURN_IF_NOT_OK(ReadBinaryHash(
        resolved_coverage_binary,
        derived_coverage_binary ? "--binary" : "--coverage_binary",
        resolved_binary_hash));
  }

  ByteArray knob_bytes;
  if (!knobs_file.empty()) {
    RETURN_IF_NOT_OK(ReadKnobsFile(knobs_file, knob_bytes));
  }

  // All fallible checks and file reads have succeeded; commit updates.
  total_shards = resolved_total_shards;
  num_threads = resolved_num_threads;
  my_shard_index = resolved_my_shard_index;
  coverage_binary = std::move(resolved_coverage_binary);
  binary_name = std::filesystem::path(coverage_binary).filename().string();
  binary_hash = std::move(resolved_binary_hash);
  if (!knobs_file.empty()) {
    FUZZTEST_VLOG(1) << "Knobs: " << knob_bytes.size() << " knobs read from "
                     << knobs_file;
    knobs.Set(knob_bytes);
    knobs.ForEachKnob([](absl::string_view name, Knobs::value_type value) {
      FUZZTEST_VLOG(1) << "knob " << name << ": "
                       << static_cast<uint32_t>(value);
    });
  }

  UpdateTimeoutPerBatchIfEqualTo(Default().timeout_per_batch);

  if (!clang_coverage_binary.empty() &&
      std::find(extra_binaries.begin(), extra_binaries.end(),
                clang_coverage_binary) == extra_binaries.end()) {
    extra_binaries.push_back(clang_coverage_binary);
  }

  if (absl::StrContains(binary, "@@")) {
    FUZZTEST_LOG(INFO)
        << "@@ detected; running in standalone mode with batch_size=1";
    has_input_wildcards = true;
    batch_size = 1;
    // TODO(kcc): do we need to check if extra_binaries have @@?
  }

  return absl::OkStatus();
}

void Environment::UpdateWithTargetConfig(
    const fuzztest::internal::Configuration &config) {
  fuzztest_corpus_database = config.corpus_database;
  fuzztest_binary_identifier = config.binary_identifier;
  fuzztest_stats_root = config.stats_root;
  fuzztest_workdir_root = config.workdir_root;
  fuzztest_save_input_metadata = config.save_input_metadata;
  fuzztest_load_input_metadata = config.load_input_metadata;
  fuzztest_seed_corpus_databases = config.seed_corpus_databases;
  fuzztest_only_replay = config.only_replay;
  fuzztest_update_corpus_database = config.update_corpus_database;
  fuzztest_execution_id = config.execution_id.value_or("");
  fuzztest_replay_coverage_inputs = config.replay_coverage_inputs;
  fuzztest_time_limit_per_test = config.GetTimeLimitPerTest();
  if (replay_crash_attempts == Default().replay_crash_attempts) {
    replay_crash_attempts = config.replay_crash_attempts;
  }

  // Allow more crashes to be reported when running with FuzzTest. This allows
  // more unique crashes to collected after deduplication. But we don't want to
  // make the limit too large to stress the filesystem, so this is not a perfect
  // solution. Currently we just increase the default to be seemingly large
  // enough.
  if (max_num_crash_reports == Default().max_num_crash_reports) {
    max_num_crash_reports = 20;
    FUZZTEST_LOG(INFO) << "Overriding the default max_num_crash_reports to "
                       << max_num_crash_reports << " for FuzzTest.";
  }
  if (config.jobs != 0) {
    FUZZTEST_CHECK(j == Default().j || j == config.jobs)
        << "Value for --j is inconsistent with the value for jobs in the "
           "target binary:"
        << VV(j) << VV(config.jobs);
    j = config.jobs;
    total_shards = config.jobs;
    num_threads = config.jobs;
    my_shard_index = 0;
  }

  const auto convert_to_seconds =
      [&](absl::Duration duration, absl::string_view duration_name) -> size_t {
    if (duration == absl::InfiniteDuration()) return 0;
    // Centipede's time-related fields are in seconds, so we need at least 1s.
    FUZZTEST_CHECK_GE(duration, absl::Seconds(1))
        << duration_name << " must not be less than one second";
    return static_cast<size_t>(absl::ToInt64Seconds(duration));
  };

  // Update `timeout_per_input` and consequently `timeout_per_batch`.
  const size_t time_limit_per_input_sec =
      convert_to_seconds(config.time_limit_per_input, "Time limit per input");
  FUZZTEST_CHECK(timeout_per_input == 0 ||
                 timeout_per_input == Default().timeout_per_input ||
                 timeout_per_input == time_limit_per_input_sec)
      << "Value for --timeout_per_input is inconsistent with the value for "
         "time_limit_per_input in the target binary:"
      << VV(timeout_per_input) << VV(config.time_limit_per_input);
  const size_t autocomputed_timeout_per_batch =
      ComputeTimeoutPerBatch(timeout_per_input, batch_size);
  timeout_per_input = time_limit_per_input_sec;
  UpdateTimeoutPerBatchIfEqualTo(autocomputed_timeout_per_batch);

  // Convert bytes to MB by rounding up.
  constexpr auto bytes_to_mb = [](size_t bytes) {
    return bytes == 0 ? 0 : (bytes - 1) / 1024 / 1024 + 1;
  };
  FUZZTEST_CHECK(rss_limit_mb == Default().rss_limit_mb ||
                 rss_limit_mb == bytes_to_mb(config.rss_limit))
      << "Value for --rss_limit_mb is inconsistent with the value for "
         "rss_limit in the target binary:"
      << VV(rss_limit_mb) << VV(config.rss_limit);
  rss_limit_mb = bytes_to_mb(config.rss_limit);

  // Convert bytes to KB by rounding up.
  constexpr auto bytes_to_kb = [](size_t bytes) {
    return bytes == 0 ? 0 : (bytes - 1) / 1024 + 1;
  };
  FUZZTEST_CHECK(stack_limit_kb == Default().stack_limit_kb ||
                 stack_limit_kb == bytes_to_kb(config.stack_limit))
      << "Value for --stack_limit_kb is inconsistent with the value for "
         "stack_limit in the target binary:"
      << VV(stack_limit_kb) << VV(config.stack_limit);
  stack_limit_kb = bytes_to_kb(config.stack_limit);

  if (fuzztest_only_replay) {
    load_shards_only = true;
    populate_binary_info = false;
  }

  if (test_name.empty() && config.fuzz_tests_in_current_shard.size() == 1) {
    test_name = config.fuzz_tests_in_current_shard[0];
  }
}

void Environment::UpdateTimeoutPerBatchIfEqualTo(size_t val) {
  if (timeout_per_batch != val) return;
  timeout_per_batch = ComputeTimeoutPerBatch(timeout_per_input, batch_size);
  FUZZTEST_VLOG(1) << "--timeout_per_batch auto-computed: " << timeout_per_batch
                   << " sec (see --help for details)";
}

std::vector<std::string> Environment::CreateFlags() const {
  std::vector<std::string> flags;
#define CENTIPEDE_FLAG(_TYPE, NAME, _DEFAULT, _DESC)                        \
  if (NAME != Default().NAME) {                                             \
    flags.push_back(absl::StrCat("--" #NAME "=", absl::UnparseFlag(NAME))); \
  }
#include "./centipede/centipede_flags.inc"
#undef CENTIPEDE_FLAG
  return flags;
}

absl::StatusOr<Environment> Environment::CreateFromFlags(
    absl::Span<const absl::string_view> flags) {
  using FlagParser = absl::Status (*)(absl::string_view, Environment&);
  static const absl::NoDestructor<
      absl::flat_hash_map<absl::string_view, FlagParser>>
      kParsers({
#define CENTIPEDE_FLAG(_TYPE, NAME, _DEFAULT, _DESC)                       \
  {#NAME, +[](absl::string_view value, Environment& env) -> absl::Status { \
     std::string error;                                                    \
     if (!absl::ParseFlag(value, &env.NAME, &error)) {                     \
       return absl::InvalidArgumentError(absl::StrCat(                     \
           "Failed to parse value '", value, "' for flag --" #NAME,        \
           error.empty() ? "" : absl::StrCat(": ", error)));               \
     }                                                                     \
     return absl::OkStatus();                                              \
   }},
#include "./centipede/centipede_flags.inc"
#undef CENTIPEDE_FLAG
      });

  Environment env;
  absl::flat_hash_map<absl::string_view, absl::string_view> unknown_flags;
  for (const absl::string_view arg : flags) {
    absl::string_view stripped = arg;
    if (!absl::ConsumePrefix(&stripped, "--")) {
      return absl::InvalidArgumentError(
          absl::StrCat("Expected flag in --flag=value format, got: ", arg));
    }
    const size_t eq_pos = stripped.find('=');
    if (eq_pos == absl::string_view::npos || eq_pos == 0) {
      return absl::InvalidArgumentError(
          absl::StrCat("Expected flag in --flag=value format, got: ", arg));
    }
    const absl::string_view name = stripped.substr(0, eq_pos);
    const absl::string_view value = stripped.substr(eq_pos + 1);
    const auto it = kParsers->find(name);
    if (it == kParsers->end()) {
      unknown_flags[name] = value;
      continue;
    }
    RETURN_IF_NOT_OK(it->second(value, env));
  }

  if (!unknown_flags.empty()) {
    std::vector<std::string> unknown;
    unknown.reserve(unknown_flags.size());
    for (const auto& [flag_name, value_str] : unknown_flags) {
      unknown.push_back(absl::StrCat("--", flag_name, "=", value_str));
    }
    std::sort(unknown.begin(), unknown.end());
    return absl::InvalidArgumentError(
        absl::StrCat("Unknown Centipede flag: ", absl::StrJoin(unknown, ", ")));
  }

  RETURN_IF_NOT_OK(env.PostProcessFromFlags());
  return env;
}

}  // namespace fuzztest::internal
