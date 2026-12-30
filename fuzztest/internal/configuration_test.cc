#include "./fuzztest/internal/configuration.h"

#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/statusor.h"
#include "absl/time/time.h"

namespace fuzztest::internal {
namespace {

// Compares the fields of `Configuration` that are relevant for serialization.
MATCHER_P(IsOkAndEquals, config, "") {
  const absl::StatusOr<Configuration>& other = arg;
  return other.ok() && config.corpus_database == other->corpus_database &&
         config.stats_root == other->stats_root &&
         config.workdir_root == other->workdir_root &&
         config.seed_corpus_databases == other->seed_corpus_databases &&
         config.binary_identifier == other->binary_identifier &&
         config.fuzz_tests == other->fuzz_tests &&
         config.fuzz_tests_in_current_shard ==
             other->fuzz_tests_in_current_shard &&
         config.continue_after_crash == other->continue_after_crash &&
         config.reproduce_findings_as_separate_tests ==
             other->reproduce_findings_as_separate_tests &&
         config.replay_coverage_inputs == other->replay_coverage_inputs &&
         config.only_replay == other->only_replay &&
         config.update_corpus_database == other->update_corpus_database &&
         config.replay_in_single_process == other->replay_in_single_process &&
         config.execution_id == other->execution_id &&
         config.print_subprocess_log == other->print_subprocess_log &&
         config.subprocess_cleanup_timeout ==
             other->subprocess_cleanup_timeout &&
         config.stack_limit == other->stack_limit &&
         config.rss_limit == other->rss_limit &&
         config.time_limit_per_input == other->time_limit_per_input &&
         config.time_limit == other->time_limit &&
         config.time_budget_type == other->time_budget_type &&
         config.jobs == other->jobs &&
         config.centipede_command == other->centipede_command &&
         config.crashing_input_to_reproduce ==
             other->crashing_input_to_reproduce &&
         config.replay_crash_attempts == other->replay_crash_attempts &&
         config.reproduction_command_template ==
             other->reproduction_command_template &&
         config.save_input_metadata == other->save_input_metadata &&
         config.load_input_metadata == other->load_input_metadata;
}

TEST(ConfigurationTest,
     DeserializeYieldsSerializedConfigurationWithoutOptionalValues) {
  Configuration configuration{"corpus_database",
                              "stats_root",
                              "workdir_root",
                              /*seed_corpus_databases=*/{},
                              "binary_identifier",
                              /*fuzz_tests=*/{},
                              /*fuzz_tests_in_current_shard=*/{},
                              /*continue_after_crash=*/true,
                              /*reproduce_findings_as_separate_tests=*/true,
                              /*replay_coverage_inputs=*/true,
                              /*only_replay=*/true,
                              /*update_corpus_database=*/true,
                              /*replay_in_single_process=*/true,
                              "execution_id",
                              /*print_subprocess_log=*/true,
                              /*subprocess_cleanup_time=*/absl::Seconds(42),
                              /*stack_limit=*/100,
                              /*rss_limit=*/200,
                              /*time_limit_per_input=*/absl::Seconds(42),
                              /*time_limit=*/absl::Minutes(42),
                              /*time_budget_type=*/TimeBudgetType::kPerTest,
                              /*jobs=*/1,
                              /*centipede_command=*/std::nullopt,
                              /*crashing_input_to_reproduce=*/std::nullopt,
                              /*replay_crash_attempts=*/5,
                              /*reproduction_command_template=*/std::nullopt};

  EXPECT_THAT(Configuration::Deserialize(configuration.Serialize()),
              IsOkAndEquals(configuration));
}

TEST(ConfigurationTest,
     DeserializeYieldsSerializedConfigurationWithOptionalValues) {
  Configuration configuration{"corpus_database",
                              "stats_root",
                              "workdir_root",
                              {"seed_db1", "seed_db2"},
                              "binary_identifier",
                              {"FuzzTest1", "FuzzTest2"},
                              {"FuzzTest1"},
                              /*continue_after_crash=*/true,
                              /*reproduce_findings_as_separate_tests=*/true,
                              /*replay_coverage_inputs=*/true,
                              /*only_replay=*/true,
                              /*update_corpus_database=*/true,
                              /*replay_in_single_process=*/true,
                              "execution_id",
                              /*print_subprocess_log=*/true,
                              /*subprocess_cleanup_time=*/absl::Seconds(42),
                              /*stack_limit=*/100,
                              /*rss_limit=*/200,
                              /*time_limit_per_input=*/absl::Seconds(42),
                              /*time_limit=*/absl::Minutes(42),
                              /*time_budget_type=*/TimeBudgetType::kPerTest,
                              /*jobs=*/1,
                              "centipede_command",
                              "crashing_input_to_reproduce",
                              /*replay_crash_attempts=*/20,
                              "reproduction_command_template",
                              /*save_input_metadata=*/true,
                              /*load_input_metadata=*/true};

  EXPECT_THAT(Configuration::Deserialize(configuration.Serialize()),
              IsOkAndEquals(configuration));
}

TEST(ConfigurationTest, CorpusFormatFlagParsingAndUnparsing) {
  CorpusFormat format;
  std::string error;
  EXPECT_TRUE(AbslParseFlag("text", &format, &error));
  EXPECT_EQ(format, CorpusFormat::kText);
  EXPECT_EQ(AbslUnparseFlag(format), "text");

  EXPECT_TRUE(AbslParseFlag("binary", &format, &error));
  EXPECT_EQ(format, CorpusFormat::kBinary);
  EXPECT_EQ(AbslUnparseFlag(format), "binary");

  EXPECT_TRUE(AbslParseFlag("raw", &format, &error));
  EXPECT_EQ(format, CorpusFormat::kRaw);
  EXPECT_EQ(AbslUnparseFlag(format), "raw");

  EXPECT_FALSE(AbslParseFlag("invalid", &format, &error));
  EXPECT_FALSE(error.empty());
}

TEST(ConfigurationTest, DeserializeFailsOnNonsenseInput) {
  EXPECT_FALSE(
      Configuration::Deserialize("Not a serialized configuration").ok());
}

TEST(ConfigurationTest, DiffModeIsNotSerialized) {
  Configuration configuration;
  configuration.diff_mode = DiffMode::kValidate;
  const absl::StatusOr<Configuration> deserialized =
      Configuration::Deserialize(configuration.Serialize());
  ASSERT_TRUE(deserialized.ok());
  EXPECT_EQ(deserialized->diff_mode, DiffMode::kNone);
}

TEST(ConfigurationTest, CorpusCurationFieldsAreNotSerialized) {
  Configuration configuration;
  configuration.corpus_dir = "/tmp/corpus";
  configuration.seed_corpus_dirs = {"/tmp/seeds"};
  configuration.corpus_format = CorpusFormat::kRaw;
  configuration.minimize_corpus = true;
  const absl::StatusOr<Configuration> deserialized =
      Configuration::Deserialize(configuration.Serialize());
  ASSERT_TRUE(deserialized.ok());
  EXPECT_TRUE(deserialized->corpus_dir.empty());
  EXPECT_TRUE(deserialized->seed_corpus_dirs.empty());
  EXPECT_EQ(deserialized->corpus_format, CorpusFormat::kText);
  EXPECT_FALSE(deserialized->minimize_corpus);
}

}  // namespace
}  // namespace fuzztest::internal
