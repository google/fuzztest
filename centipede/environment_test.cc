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

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/commandlineflag.h"
#include "absl/flags/reflection.h"
#include "absl/status/status.h"
#include "absl/time/time.h"
#include "./centipede/environment_flags.h"
#include "./centipede/knobs.h"
#include "./centipede/util.h"
#include "./common/test_util.h"
#include "./fuzztest/internal/configuration.h"

namespace fuzztest::internal {
namespace {

using ::testing::ElementsAre;
using ::testing::HasSubstr;

const KnobId kTestKnob = Knobs::NewId("test_knob");

TEST(Environment, UpdateForExperiment) {
  Environment env;
  env.num_threads = 12;
  env.experiment = "use_cmp_features=false,true:path_level=10,20,30";

  auto Experiment = [&](size_t shard_index, bool val1, size_t val2,
                        std::string_view experiment_name,
                        std::string_view experiment_flags) {
    env.my_shard_index = shard_index;
    env.UpdateForExperiment();
    EXPECT_EQ(env.load_other_shard_frequency, 0);
    EXPECT_EQ(env.use_cmp_features, val1);
    EXPECT_EQ(env.path_level, val2);
    EXPECT_EQ(env.experiment_name, experiment_name);
    EXPECT_EQ(env.experiment_flags, experiment_flags);
  };

  Experiment(0, false, 10, "E00", "use_cmp_features=false:path_level=10:");
  Experiment(1, false, 20, "E01", "use_cmp_features=false:path_level=20:");
  Experiment(2, false, 30, "E02", "use_cmp_features=false:path_level=30:");
  Experiment(3, true, 10, "E10", "use_cmp_features=true:path_level=10:");
  Experiment(4, true, 20, "E11", "use_cmp_features=true:path_level=20:");
  Experiment(5, true, 30, "E12", "use_cmp_features=true:path_level=30:");
  Experiment(6, false, 10, "E00", "use_cmp_features=false:path_level=10:");
  Experiment(7, false, 20, "E01", "use_cmp_features=false:path_level=20:");
  Experiment(8, false, 30, "E02", "use_cmp_features=false:path_level=30:");
  Experiment(9, true, 10, "E10", "use_cmp_features=true:path_level=10:");
  Experiment(10, true, 20, "E11", "use_cmp_features=true:path_level=20:");
  Experiment(11, true, 30, "E12", "use_cmp_features=true:path_level=30:");
}

TEST(Environment, UpdatesNumberOfShardsAndThreadsFromTargetConfigJobs) {
  Environment env;
  env.total_shards = 20;
  env.my_shard_index = 10;
  env.num_threads = 5;
  fuzztest::internal::Configuration config;
  config.jobs = 10;
  env.UpdateWithTargetConfig(config);
  EXPECT_EQ(env.j, 10);
  EXPECT_EQ(env.total_shards, 10);
  EXPECT_EQ(env.my_shard_index, 0);
  EXPECT_EQ(env.num_threads, 10);
}

TEST(Environment, DiesOnInconsistentJAndTargetConfigJobs) {
  Environment env;
  env.j = 10;
  fuzztest::internal::Configuration config;
  config.jobs = 20;
  EXPECT_DEATH(env.UpdateWithTargetConfig(config),
               "Value for --j is inconsistent with the value for jobs in the "
               "target binary");
}

TEST(Environment, UpdatesTimeoutPerBatchFromTimeoutPerInputAndBatchSize) {
  Environment env;
  env.batch_size = 1000;
  env.timeout_per_input = 100;
  env.timeout_per_batch = 0;
  env.UpdateTimeoutPerBatchIfEqualTo(0);
  EXPECT_GT(env.timeout_per_batch, 0);

  env.timeout_per_batch = 123;
  env.UpdateTimeoutPerBatchIfEqualTo(0);
  EXPECT_EQ(env.timeout_per_batch, 123);
}

TEST(Environment,
     UpdatesTimeoutPerInputFromFiniteTargetConfigTimeLimitPerInput) {
  Environment env;
  env.timeout_per_input = Environment::Default().timeout_per_input;
  fuzztest::internal::Configuration config;
  config.time_limit_per_input = absl::Seconds(456);
  env.UpdateWithTargetConfig(config);
  EXPECT_EQ(env.timeout_per_input, 456);
}

TEST(Environment,
     UpdatesTimeoutPerInputFromInfiniteTargetConfigTimeLimitPerInput) {
  Environment env;
  env.timeout_per_input = Environment::Default().timeout_per_input;
  fuzztest::internal::Configuration config;
  config.time_limit_per_input = absl::InfiniteDuration();
  env.UpdateWithTargetConfig(config);
  EXPECT_EQ(env.timeout_per_input, 0);
}

TEST(Environment,
     DiesOnInconsistentTimeoutPerInputAndTargetConfigTimeLimitPerInput) {
  Environment env;
  env.timeout_per_input = 123;
  fuzztest::internal::Configuration config;
  config.time_limit_per_input = absl::Seconds(456);
  EXPECT_DEATH(
      env.UpdateWithTargetConfig(config),
      "Value for --timeout_per_input is inconsistent with the value for "
      "time_limit_per_input in the target binary");
}

TEST(Environment,
     UpdatesTimeoutPerBatchFromFiniteTargetConfigTimeLimitPerInput) {
  Environment env;
  env.timeout_per_input = Environment::Default().timeout_per_input;
  env.UpdateTimeoutPerBatchIfEqualTo(Environment::Default().timeout_per_batch);
  const size_t autocomputed_timeout_per_batch = env.timeout_per_batch;
  fuzztest::internal::Configuration config;
  config.time_limit_per_input = absl::Seconds(456);
  env.UpdateWithTargetConfig(config);
  EXPECT_NE(env.timeout_per_batch, autocomputed_timeout_per_batch);
}

TEST(Environment,
     UpdatesTimeoutPerBatchFromInfiniteTargetConfigTimeLimitPerInput) {
  Environment env;
  env.timeout_per_input = Environment::Default().timeout_per_input;
  env.UpdateTimeoutPerBatchIfEqualTo(Environment::Default().timeout_per_batch);
  fuzztest::internal::Configuration config;
  config.time_limit_per_input = absl::InfiniteDuration();
  env.UpdateWithTargetConfig(config);
  EXPECT_EQ(env.timeout_per_batch, 0);
}

TEST(Environment, UpdatesRssLimitMbFromTargetConfigRssLimit) {
  Environment env;
  env.rss_limit_mb = Environment::Default().rss_limit_mb;
  fuzztest::internal::Configuration config;
  config.rss_limit = 5UL * 1024 * 1024 * 1024;
  env.UpdateWithTargetConfig(config);
  EXPECT_EQ(env.rss_limit_mb, 5 * 1024);
}

TEST(Environment, DiesOnInconsistentRssLimitMbAndTargetConfigRssLimit) {
  Environment env;
  env.rss_limit_mb = 123;
  fuzztest::internal::Configuration config;
  config.rss_limit = 5UL * 1024 * 1024 * 1024;
  EXPECT_DEATH(
      env.UpdateWithTargetConfig(config),
      "Value for --rss_limit_mb is inconsistent with the value for rss_limit "
      "in the target binary");
}

TEST(Environment, UpdatesStackLimitKbFromTargetConfigStackLimit) {
  Environment env;
  env.stack_limit_kb = Environment::Default().stack_limit_kb;
  fuzztest::internal::Configuration config;
  config.stack_limit = 5UL * 1024;
  env.UpdateWithTargetConfig(config);
  EXPECT_EQ(env.stack_limit_kb, 5);
}

TEST(Environment, DiesOnInconsistentStackLimitKbAndTargetConfigStackLimit) {
  Environment env;
  env.stack_limit_kb = 123;
  fuzztest::internal::Configuration config;
  config.stack_limit = 5UL * 1024;
  EXPECT_DEATH(env.UpdateWithTargetConfig(config),
               "Value for --stack_limit_kb is inconsistent with the value for "
               "stack_limit in the target binary");
}

TEST(Environment, UpdatesFuzzTestFieldsFromTargetConfig) {
  Environment env;
  fuzztest::internal::Configuration config;
  config.corpus_database = "db";
  config.binary_identifier = "bin";
  config.stats_root = "stats";
  config.workdir_root = "workdir";
  config.save_input_metadata = true;
  config.load_input_metadata = true;
  config.seed_corpus_databases = {"seed_db1", "seed_db2"};
  config.only_replay = true;
  config.execution_id = "exec";
  config.replay_coverage_inputs = true;
  config.time_limit = absl::Seconds(10);
  config.time_budget_type = TimeBudgetType::kPerTest;

  env.UpdateWithTargetConfig(config);

  EXPECT_EQ(env.fuzztest_corpus_database, "db");
  EXPECT_EQ(env.fuzztest_binary_identifier, "bin");
  EXPECT_EQ(env.fuzztest_stats_root, "stats");
  EXPECT_EQ(env.fuzztest_workdir_root, "workdir");
  EXPECT_TRUE(env.fuzztest_save_input_metadata);
  EXPECT_TRUE(env.fuzztest_load_input_metadata);
  EXPECT_EQ(env.fuzztest_seed_corpus_databases,
            (std::vector<std::string>{"seed_db1", "seed_db2"}));
  EXPECT_TRUE(env.fuzztest_only_replay);
  EXPECT_EQ(env.fuzztest_execution_id, "exec");
  EXPECT_TRUE(env.fuzztest_replay_coverage_inputs);
  EXPECT_EQ(env.fuzztest_time_limit_per_test, absl::Seconds(10));
}

TEST(Environment, UpdatesReplayOnlyConfiguration) {
  Environment env;
  fuzztest::internal::Configuration config;
  config.only_replay = true;
  env.UpdateWithTargetConfig(config);
  EXPECT_TRUE(env.load_shards_only);
  EXPECT_FALSE(env.populate_binary_info);
}

TEST(Environment, UpdatesReplayAttemptsFromTargetConfigWhenDefault) {
  Environment env;
  fuzztest::internal::Configuration config;
  config.replay_crash_attempts = 5;
  env.UpdateWithTargetConfig(config);
  EXPECT_EQ(env.replay_crash_attempts, 5);
}

TEST(Environment, PreservesReplayAttemptsWhenExplicitlySet) {
  Environment env;
  env.replay_crash_attempts = 10;
  fuzztest::internal::Configuration config;
  config.replay_crash_attempts = 5;
  env.UpdateWithTargetConfig(config);
  EXPECT_EQ(env.replay_crash_attempts, 10);
}

TEST(Environment, PostProcessFromFlagsAppliesJOverride) {
  Environment env;
  env.j = 4;
  env.total_shards = 10;
  env.num_threads = 2;
  env.my_shard_index = 5;

  EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
  EXPECT_EQ(env.total_shards, 4);
  EXPECT_EQ(env.num_threads, 4);
  EXPECT_EQ(env.my_shard_index, 0);
}

TEST(Environment,
     PostProcessFromFlagsRejectsInvalidShardAndBatchConfigurations) {
  {
    Environment env;
    env.total_shards = 0;
    const absl::Status status = env.PostProcessFromFlags();
    EXPECT_EQ(status.code(), absl::StatusCode::kInvalidArgument);
    EXPECT_THAT(status.message(), HasSubstr("total_shards must be at least 1"));
  }
  {
    Environment env;
    env.batch_size = 0;
    const absl::Status status = env.PostProcessFromFlags();
    EXPECT_EQ(status.code(), absl::StatusCode::kInvalidArgument);
    EXPECT_THAT(status.message(), HasSubstr("batch_size must be at least 1"));
  }
  {
    Environment env;
    env.num_threads = 0;
    const absl::Status status = env.PostProcessFromFlags();
    EXPECT_EQ(status.code(), absl::StatusCode::kInvalidArgument);
    EXPECT_THAT(status.message(), HasSubstr("num_threads must be at least 1"));
  }
  {
    Environment env;
    env.total_shards = 2;
    env.num_threads = 3;
    const absl::Status status = env.PostProcessFromFlags();
    EXPECT_EQ(status.code(), absl::StatusCode::kInvalidArgument);
    EXPECT_THAT(status.message(),
                HasSubstr("num_threads (3) must not exceed total_shards (2)"));
  }
  {
    Environment env;
    env.total_shards = 3;
    env.num_threads = 2;
    env.my_shard_index = 2;
    const absl::Status status = env.PostProcessFromFlags();
    EXPECT_EQ(status.code(), absl::StatusCode::kInvalidArgument);
    EXPECT_THAT(
        status.message(),
        HasSubstr(
            "my_shard_index (2) + num_threads (2) must not exceed total_shards "
            "(3)"));
  }
}

TEST(Environment, PostProcessFromFlagsDerivesCoverageBinaryAndHashFromBinary) {
  TempDir tmp_dir("environment_post_process_binary");
  const std::string bin_path = tmp_dir.GetFilePath("my_target");
  WriteToLocalFile(bin_path, "fake_binary_contents");

  Environment env;
  env.binary = bin_path + " --some_flag=1";

  EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
  EXPECT_EQ(env.coverage_binary, bin_path);
  EXPECT_EQ(env.binary_name, "my_target");
  EXPECT_EQ(env.binary_hash, HashOfFileContents(bin_path));
}

TEST(Environment, PostProcessFromFlagsFailsOnUnreadableCoverageBinary) {
  TempDir tmp_dir("environment_post_process_unreadable_binary");

  {
    Environment env;
    env.binary = tmp_dir.GetFilePath("does_not_exist") + " --some_flag=1";

    const absl::Status status = env.PostProcessFromFlags();
    EXPECT_FALSE(status.ok());
    EXPECT_THAT(status.message(), HasSubstr("--binary"));
    EXPECT_EQ(env.coverage_binary, "");
    EXPECT_EQ(env.binary_name, "");
    EXPECT_EQ(env.binary_hash, "");
  }
  {
    Environment env;
    env.coverage_binary = tmp_dir.GetFilePath("does_not_exist");

    const absl::Status status = env.PostProcessFromFlags();
    EXPECT_FALSE(status.ok());
    EXPECT_THAT(status.message(), HasSubstr("--coverage_binary"));
    EXPECT_EQ(env.binary_name, "");
    EXPECT_EQ(env.binary_hash, "");
  }
}

TEST(Environment, PostProcessFromFlagsPreservesExplicitCoverageBinaryAndHash) {
  Environment env;
  env.binary = "/dir/main_bin --flag";
  env.coverage_binary = "/other/dir/cov_bin";
  env.binary_hash = "EXPLICIT_HASH";

  EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
  EXPECT_EQ(env.coverage_binary, "/other/dir/cov_bin");
  EXPECT_EQ(env.binary_name, "cov_bin");
  EXPECT_EQ(env.binary_hash, "EXPLICIT_HASH");
}

TEST(Environment, PostProcessFromFlagsComputesDefaultTimeoutPerBatch) {
  Environment env;
  env.timeout_per_input = 60;
  env.batch_size = 1000;

  EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
  EXPECT_GT(env.timeout_per_batch, 0);
}

TEST(Environment,
     PostProcessFromFlagsAppendsClangCoverageBinaryToExtraBinaries) {
  Environment env;
  env.extra_binaries = {"/dir/extra1"};
  env.clang_coverage_binary = "/dir/clang_cov_bin";

  EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
  EXPECT_THAT(env.extra_binaries,
              ElementsAre("/dir/extra1", "/dir/clang_cov_bin"));
}

TEST(Environment,
     PostProcessFromFlagsDetectsInputWildcardsAndForcesSingleBatchSize) {
  Environment env;
  env.binary = "/dir/standalone_target @@";
  env.binary_hash = "EXPLICIT_HASH";
  env.batch_size = 500;

  EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
  EXPECT_TRUE(env.has_input_wildcards);
  EXPECT_EQ(env.batch_size, 1);
}

TEST(Environment, PostProcessFromFlagsReadsKnobsFileWhenSpecified) {
  TempDir tmp_dir("environment_post_process_knobs");
  const std::string knobs_path = tmp_dir.GetFilePath("knobs.bin");
  WriteToLocalFile(knobs_path, std::string(Knobs::kNumKnobs, '\x2a'));

  Environment env;
  env.knobs_file = knobs_path;

  EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
  EXPECT_EQ(env.knobs.Value(kTestKnob), 0x2a);
}

TEST(Environment, PostProcessFromFlagsFailsOnUnreadableKnobsFile) {
  TempDir tmp_dir("environment_post_process_unreadable_knobs");

  Environment env;
  env.knobs_file = tmp_dir.GetFilePath("does_not_exist");

  const absl::Status status = env.PostProcessFromFlags();
  EXPECT_FALSE(status.ok());
  EXPECT_THAT(status.message(), HasSubstr("--knobs_file"));
}

TEST(Environment,
     PostProcessFromFlagsDoesNotDuplicateExistingClangCoverageBinary) {
  Environment env;
  env.extra_binaries = {"/dir/extra1", "/dir/clang_cov_bin"};
  env.clang_coverage_binary = "/dir/clang_cov_bin";

  EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
  EXPECT_THAT(env.extra_binaries,
              ElementsAre("/dir/extra1", "/dir/clang_cov_bin"));
}

TEST(Environment, PostProcessFromFlagsIsRepeatableAndRevalidates) {
  Environment env;
  env.extra_binaries = {"/dir/extra1"};
  env.clang_coverage_binary = "/dir/clang_cov_bin";

  EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
  EXPECT_THAT(env.extra_binaries,
              ElementsAre("/dir/extra1", "/dir/clang_cov_bin"));

  // Calling again without modifications is idempotent.
  EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
  EXPECT_THAT(env.extra_binaries,
              ElementsAre("/dir/extra1", "/dir/clang_cov_bin"));

  // Subsequent calls re-validate modified fields.
  env.total_shards = 0;
  EXPECT_EQ(env.PostProcessFromFlags().code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_THAT(env.extra_binaries,
              ElementsAre("/dir/extra1", "/dir/clang_cov_bin"));
}

TEST(Environment, PostProcessFromFlagsFailureLeavesFieldsUnchangedForRetry) {
  TempDir tmp_dir("environment_post_process_retry");
  const std::string valid_bin = tmp_dir.GetFilePath("valid_bin");
  WriteToLocalFile(valid_bin, "fake_binary_contents");

  // Unreadable derived binary does not leave stale coverage_binary.
  {
    Environment env;
    env.binary = tmp_dir.GetFilePath("does_not_exist");
    EXPECT_FALSE(env.PostProcessFromFlags().ok());
    EXPECT_EQ(env.coverage_binary, "");
    EXPECT_EQ(env.binary_name, "");

    env.binary = valid_bin;
    EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
    EXPECT_EQ(env.coverage_binary, valid_bin);
    EXPECT_EQ(env.binary_name, "valid_bin");
    EXPECT_EQ(env.binary_hash, HashOfFileContents(valid_bin));
  }

  // Unreadable knobs file does not commit j override, binary_hash, or
  // extra_binaries.
  {
    Environment env;
    env.j = 4;
    env.total_shards = 10;
    env.num_threads = 2;
    env.my_shard_index = 5;
    env.binary = valid_bin;
    env.clang_coverage_binary = "/dir/clang_cov_bin";
    env.knobs_file = tmp_dir.GetFilePath("does_not_exist");

    EXPECT_FALSE(env.PostProcessFromFlags().ok());
    EXPECT_EQ(env.total_shards, 10);
    EXPECT_EQ(env.num_threads, 2);
    EXPECT_EQ(env.my_shard_index, 5);
    EXPECT_EQ(env.coverage_binary, "");
    EXPECT_EQ(env.binary_name, "");
    EXPECT_EQ(env.binary_hash, "");
    EXPECT_THAT(env.extra_binaries, ElementsAre());

    env.j = 0;
    env.knobs_file.clear();
    EXPECT_EQ(env.PostProcessFromFlags(), absl::OkStatus());
    EXPECT_EQ(env.total_shards, 10);
    EXPECT_EQ(env.num_threads, 2);
    EXPECT_EQ(env.my_shard_index, 5);
    EXPECT_THAT(env.extra_binaries, ElementsAre("/dir/clang_cov_bin"));
  }
}

TEST(Environment, CreateEnvironmentFromFlagsAbortsOnInvalidSetting) {
  EXPECT_DEATH(
      {
        absl::CommandLineFlag* flag = absl::FindCommandLineFlag("total_shards");
        ASSERT_NE(flag, nullptr);
        std::string error;
        ASSERT_TRUE(flag->ParseFrom("0", &error)) << error;
        (void)CreateEnvironmentFromFlags();
      },
      "total_shards must be at least 1");
}

}  // namespace
}  // namespace fuzztest::internal
