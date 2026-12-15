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

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>  // NOLINT
#include <iterator>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>  // NOLINT: For thread::get_id() only.
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/container/flat_hash_map.h"
#include "absl/container/flat_hash_set.h"
#include "absl/strings/str_cat.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "absl/types/span.h"
#include "./centipede/centipede_callbacks.h"
#include "./centipede/centipede_default_callbacks.h"
#include "./centipede/centipede_interface.h"
#include "./centipede/corpus_io.h"
#include "./centipede/environment.h"
#include "./centipede/feature.h"
#include "./centipede/mutation_data.h"
#include "./centipede/runner_result.h"
#include "./centipede/stop.h"
#include "./centipede/util.h"
#include "./centipede/workdir.h"
#include "./common/blob_file.h"
#include "./common/defs.h"
#include "./common/hash.h"
#include "./common/logging.h"
#include "./common/test_util.h"
#include "./framework_shared/internal/execution_metadata.h"

namespace fuzztest::internal {
namespace {

using ::testing::AllOf;
using ::testing::Contains;
using ::testing::ContainsRegex;
using ::testing::Each;
using ::testing::ElementsAre;
using ::testing::ExitedWithCode;
using ::testing::HasSubstr;
using ::testing::IsEmpty;
using ::testing::IsSupersetOf;
using ::testing::Le;
using ::testing::Not;
using ::testing::Pair;
using ::testing::SizeIs;
using ::testing::UnorderedElementsAre;
using ::testing::UnorderedElementsAreArray;

inline std::vector<ByteSpan> AsByteSpans(const std::vector<ByteArray>& inputs) {
  std::vector<ByteSpan> results;
  results.reserve(inputs.size());
  for (const auto& input : inputs) results.push_back(input);
  return results;
}

// A mock for CentipedeCallbacks.
class CentipedeMock : public CentipedeCallbacks {
 public:
  CentipedeMock(const Environment& env)
      : CentipedeCallbacks(env, internal_stop_condition_) {}
  // Doesn't execute anything
  // Sets `batch_result.results()` based on the values of `inputs`:
  // Collects various stats about the inputs, to be checked in tests.
  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    batch_result.results().clear();
    // For every input, we create a 256-element array `counters`, where
    // i-th element is the number of bytes with the value 'i' in the input.
    // `counters` is converted to FeatureVec and added to
    // `batch_result.results()`.
    for (auto& input : inputs) {
      ByteArray counters(256);
      for (uint8_t byte : input) {
        counters[byte]++;
      }
      FeatureVec features;
      for (size_t i = 0; i < counters.size(); ++i) {
        if (counters[i] == 0) continue;
        features.push_back(feature_domains::k8bitCounters.ConvertToMe(
            Convert8bitCounterToNumber(i, counters[i])));
      }
      batch_result.results().emplace_back(ExecutionResult{features});
      if (input.size() == 1) {
        observed_1byte_inputs_.insert(input[0]);
      } else {
        EXPECT_EQ(input.size(), 2);
        uint16_t input2bytes = (input[0] << 8) | input[1];
        observed_2byte_inputs_.insert(input2bytes);
      }
      num_inputs_++;
    }
    batch_result.num_outputs_read() = inputs.size();
    num_executions_++;
    max_batch_size_ = std::max(max_batch_size_, inputs.size());
    min_batch_size_ = std::min(min_batch_size_, inputs.size());
    return true;
  }
  // Makes predictable mutants:
  // first 255 mutations are 1-byte sequences {1} ... {255}.
  // (the value {0} is produced by the default GetSeeds()).
  // Next 65536 mutations are 2-byte sequences {0,0} ... {255, 255}.
  // Then repeat 2-byte sequences.
  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    std::vector<Mutant> mutants;
    mutants.reserve(num_mutants);
    for (size_t i = 0; i < num_mutants; ++i) {
      num_mutations_++;
      if (num_mutations_ < 256) {
        mutants.push_back({/*data=*/{static_cast<uint8_t>(num_mutations_)},
                           Mutant::kOriginNone});
        continue;
      }
      uint8_t byte0 = (num_mutations_ - 256) / 256;
      uint8_t byte1 = (num_mutations_ - 256) % 256;
      mutants.push_back({/*data=*/{byte0, byte1}, Mutant::kOriginNone});
    }
    return mutants;
  }

  absl::flat_hash_set<uint8_t> observed_1byte_inputs_;
  absl::flat_hash_set<uint16_t> observed_2byte_inputs_;

  size_t num_executions_ = 0;
  size_t num_inputs_ = 0;
  size_t num_mutations_ = 0;
  size_t max_batch_size_ = 0;
  size_t min_batch_size_ = -1;

 private:
  StopCondition internal_stop_condition_;
};

TEST(Centipede, MockTest) {
  TempCorpusDir tmp_dir{test_info_->name()};
  Environment env;
  env.log_level = 0;  // Disable most of the logging in the test.
  env.workdir = tmp_dir.path().string();
  env.num_runs = 100000;  // Enough to run through all 1- and 2-byte inputs.
  env.batch_size = 7;     // Just some small number.
  env.require_pc_table = false;  // No PC table here.
  CentipedeMock mock(env);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory);  // Run fuzzing with num_runs inputs.
  EXPECT_EQ(mock.num_inputs_, env.num_runs + 1);  // num_runs and one dummy.
  EXPECT_EQ(mock.num_mutations_, env.num_runs);
  EXPECT_EQ(mock.max_batch_size_, env.batch_size);
  EXPECT_EQ(mock.min_batch_size_, 1);  // 1 for dummy.
  EXPECT_EQ(tmp_dir.CountElementsInCorpusFile(0), 512);
  EXPECT_EQ(mock.observed_1byte_inputs_.size(), 256);    // all 1-byte seqs.
  EXPECT_EQ(mock.observed_2byte_inputs_.size(), 65536);  // all 2-byte seqs.
}

static size_t CountFilesInDir(std::string_view dir_path) {
  const std::filesystem::directory_iterator dir_iter{dir_path};
  return std::distance(std::filesystem::begin(dir_iter),
                       std::filesystem::end(dir_iter));
}

TEST(Centipede, ReadFirstCorpusDir) {
  TempDir workdir_1{test_info_->name(), "workdir_1"};
  TempDir workdir_2{test_info_->name(), "workdir_2"};
  TempDir corpus_dir{test_info_->name(), "corpus"};
  Environment env;
  env.log_level = 0;  // Disable most of the logging in the test.
  env.workdir = workdir_1.path().string();
  env.num_runs = 100000;  // Enough to run through all 1- and 2-byte inputs.
  env.batch_size = 7;     // Just some small number.
  env.require_pc_table = false;  // No PC table here.
  env.corpus_dir.push_back(corpus_dir.path().string());

  // Need to wrap each CentipedeMain in a scope to make sure the shmem is
  // released before the next call. Otherwise it may fail in MacOS.
  {
    // First, generate corpus files in corpus_dir.
    CentipedeMock mock_1(env);
    NonOwningCallbacksFactory factory_1(mock_1);
    CentipedeMain(env, factory_1);
    ASSERT_EQ(mock_1.observed_1byte_inputs_.size(), 256);    // all 1-byte seqs.
    ASSERT_EQ(mock_1.observed_2byte_inputs_.size(), 65536);  // all 2-byte seqs.
    ASSERT_EQ(CountFilesInDir(env.corpus_dir[0]),
              512);  // All 1-byte and 2-byte inputs.
  }

  {
    // Second, run without fuzzing using the same corpus_dir.
    env.workdir = workdir_2.path().string();
    env.num_runs = 0;
    CentipedeMock mock_2(env);
    NonOwningCallbacksFactory factory_2(mock_2);
    CentipedeMain(env, factory_2);
    // Should observe all inputs in corpus_dir, plus the dummy seed input {0}.
    EXPECT_EQ(mock_2.num_inputs_, 513);
  }
}

TEST(Centipede, DoesNotReadFirstCorpusDirIfOutputOnly) {
  TempDir workdir_1{test_info_->name(), "workdir_1"};
  TempDir workdir_2{test_info_->name(), "workdir_2"};
  TempDir corpus_dir{test_info_->name(), "corpus"};
  Environment env;
  env.log_level = 0;  // Disable most of the logging in the test.
  env.workdir = workdir_1.path().string();
  env.num_runs = 100000;  // Enough to run through all 1- and 2-byte inputs.
  env.batch_size = 7;     // Just some small number.
  env.require_pc_table = false;  // No PC table here.
  env.corpus_dir.push_back(corpus_dir.path().string());

  {
    // First, generate corpus files in corpus_dir.
    CentipedeMock mock_1(env);
    NonOwningCallbacksFactory factory_1(mock_1);
    CentipedeMain(env, factory_1);
    ASSERT_EQ(mock_1.observed_1byte_inputs_.size(), 256);    // all 1-byte seqs.
    ASSERT_EQ(mock_1.observed_2byte_inputs_.size(), 65536);  // all 2-byte seqs.
    ASSERT_EQ(CountFilesInDir(env.corpus_dir[0]),
              512);  // All 1-byte and 2-byte inputs.
  }

  {
    // Second, run without fuzzing using the same corpus_dir, but as
    // output-only.
    env.workdir = workdir_2.path().string();
    env.num_runs = 0;
    env.first_corpus_dir_output_only = true;
    CentipedeMock mock_2(env);
    NonOwningCallbacksFactory factory_2(mock_2);
    CentipedeMain(env, factory_2);
    // Should observe no inputs other than the seed input {0}.
    EXPECT_EQ(mock_2.num_inputs_, 1);
  }
}

TEST(Centipede, SkipsOutputIfFirstCorpusDirIsEmptyPath) {
  TempCorpusDir tmp_dir{test_info_->name()};
  Environment env;
  env.log_level = 0;  // Disable most of the logging in the test.
  env.workdir = tmp_dir.path().string();
  env.num_runs = 100000;  // Enough to run through all 1- and 2-byte inputs.
  env.batch_size = 7;     // Just some small number.
  env.require_pc_table = false;  // No PC table here.
  // Set the first corpus_dir entry to empty path to skip output.
  env.corpus_dir.push_back("");
  env.corpus_dir.push_back(tmp_dir.CreateSubdir("cd"));

  CentipedeMock mock(env);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory);  // Run fuzzing with num_runs inputs.
  EXPECT_EQ(mock.observed_1byte_inputs_.size(), 256);    // all 1-byte seqs.
  EXPECT_EQ(mock.observed_2byte_inputs_.size(), 65536);  // all 2-byte seqs.
  // No output should be in other entires of corpus_dir.
  EXPECT_EQ(CountFilesInDir(env.corpus_dir[1]), 0);
}

// Tests fuzzing and distilling in multiple shards.
TEST(Centipede, ShardsAndDistillTest) {
  TempCorpusDir tmp_dir{test_info_->name()};
  Environment env;
  env.workdir = tmp_dir.path().string();
  env.log_level = 0;  // Disable most of the logging in the test.
  size_t combined_num_runs = 100000;  // Enough to run through all inputs.
  env.total_shards = 20;
  env.num_runs = combined_num_runs / env.total_shards;
  env.require_pc_table = false;  // No PC table here.

  // Create two empty dirs and add them to corpus_dir.
  env.corpus_dir.push_back(tmp_dir.CreateSubdir("cd1"));
  env.corpus_dir.push_back(tmp_dir.CreateSubdir("cd2"));

  CentipedeMock mock(env);
  // First round of runs: do the actual fuzzing, compute the features.
  size_t max_shard_size = 0;
  for (size_t shard_index = 0; shard_index < env.total_shards; shard_index++) {
    env.my_shard_index = shard_index;
    NonOwningCallbacksFactory factory(mock);
    CentipedeMain(env, factory);  // Run fuzzing in shard `shard_index`.
    auto corpus_size = tmp_dir.CountElementsInCorpusFile(shard_index);
    // Every byte should be present at least once.
    // With 2-byte inputs, we get at least 128 inputs covering 256 features.
    EXPECT_GT(corpus_size, 128);
    max_shard_size = std::max(max_shard_size, corpus_size);
  }
  EXPECT_EQ(mock.observed_1byte_inputs_.size(), 256);    // all 1-byte seqs.
  EXPECT_EQ(mock.observed_2byte_inputs_.size(), 65536);  // all 2-byte seqs.

  EXPECT_GT(CountFilesInDir(env.corpus_dir[0]), 128);
  EXPECT_EQ(CountFilesInDir(env.corpus_dir[1]), 0);

  // Second round of runs. Don't fuzz, only distill.
  // Don't distill in the last one to test the flag behaviour.
  env.distill = true;
  env.num_threads = env.total_shards - 1;
  env.my_shard_index = 0;
  // Empty the corpus_dir[0]
  std::filesystem::remove_all(env.corpus_dir[0]);
  std::filesystem::create_directory(env.corpus_dir[0]);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory);  // Run distilling in shard `shard_index`.
  EXPECT_EQ(CountFilesInDir(env.corpus_dir[0]), 0);
  size_t distilled_size = 0;
  for (size_t shard_index = 0; shard_index < env.total_shards; shard_index++) {
    SCOPED_TRACE(absl::StrCat("Shard ", shard_index));
    const auto shard_distilled_size =
        tmp_dir.CountElementsInCorpusFile(shard_index, "distilled-.");
    if (shard_index == env.total_shards - 1) {
      // Didn't distill in the last shard.
      EXPECT_EQ(shard_distilled_size, 0);
    }
    distilled_size += shard_distilled_size;
  }
  // Distillation is expected to find more inputs than any individual shard.
  EXPECT_GT(distilled_size, max_shard_size);
  // And since we are expecting 512 features, with 2-byte inputs,
  // we get at least 512/2 corpus elements after distillation.
  EXPECT_GT(distilled_size, 256);
}

// Tests --input_filter. test_input_filter filters out inputs with 'b' in them.
TEST(Centipede, InputFilter) {
  TempCorpusDir tmp_dir{test_info_->name()};
  Environment env;
  env.workdir = tmp_dir.path().string();
  env.num_runs = 256;            // Enough to run through all 1- byte inputs.
  env.log_level = 0;             // Disable most of the logging in the test.
  env.require_pc_table = false;  // No PC table here.
  // Add %f so that test_input_filter doesn't need to be linked with forkserver.
  env.input_filter =
      "%f" +
      GetDataDependencyFilepath("centipede/testing/test_input_filter").string();
  CentipedeMock mock(env);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory);  // Run fuzzing.
  auto corpus = tmp_dir.GetCorpus(0);
  std::set<ByteArray> corpus_set(corpus.begin(), corpus.end());
  EXPECT_FALSE(corpus_set.count({'b'}));
  EXPECT_TRUE(corpus_set.count({'a'}));
  EXPECT_TRUE(corpus_set.count({'c'}));
}

// Callbacks for MutateViaExternalBinary test.
class MutateCallbacks : public CentipedeCallbacks {
 public:
  explicit MutateCallbacks(const Environment& env)
      : CentipedeCallbacks(env, internal_stop_condition_) {}
  // Will not be called.
  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    FUZZTEST_LOG(FATAL);
    return false;
  }

  // Will not be called.
  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    FUZZTEST_LOG(FATAL);
  }

  // Redeclare a protected member function as public so the tests can call it.
  using CentipedeCallbacks::MutateViaExternalBinary;

 private:
  StopCondition internal_stop_condition_;
};

// Maintains `TemporaryLocalDirPath()` during the lifetime.
//
// Some parts of Centipede rely on `TemporaryLocalDirPath()` being set up as a
// global resource. Tests that exercise such parts of Centipede should use this
// fixture.
//
// TODO(b/391433873): Get rid of this once the design of
// `TemporaryLocalDirPath()` is revisited.
class CentipedeWithTemporaryLocalDir : public testing::Test {
 public:
  CentipedeWithTemporaryLocalDir() {
    std::filesystem::path tmp_dir = TemporaryLocalDirPath();
    std::filesystem::remove_all(tmp_dir);
    std::filesystem::create_directory(tmp_dir);
  }

  ~CentipedeWithTemporaryLocalDir() override {
    std::filesystem::remove_all(TemporaryLocalDirPath());
  }

  StopCondition stop_condition;
};

TEST_F(CentipedeWithTemporaryLocalDir, MutateViaExternalBinary) {
  // This binary contains a test-friendly custom mutator.
  const std::string binary_with_custom_mutator =
      GetDataDependencyFilepath("centipede/testing/test_fuzz_target").string();
  // This binary does not contain a custom mutator.
  const std::string binary_without_custom_mutator =
      GetDataDependencyFilepath("centipede/testing/abort_fuzz_target").string();
  // Mutate a couple of different inputs.
  std::vector<ByteArray> inputs = {{0, 1, 2}, {3, 4}};
  // The custom mutator in the test binary will revert the order of bytes
  // and sometimes add a number in [100-107) at the end.
  // Periodically, the custom mutator will fall back to LLVMFuzzerMutate,
  // which in turn will sometimes shrink the inputs.
  std::vector<ByteArray> some_of_expected_mutants = {
      // Reverted inputs, sometimes with an extra byte at the end.
      {2, 1, 0},
      {2, 1, 0, 100},
      {2, 1, 0, 101},
      {2, 1, 0, 102},
      {4, 3},
      {4, 3, 103},
      {4, 3, 104},
      {4, 3, 105},
      // Shrunk inputs.
      {0, 1},
      {4}};

  std::vector<ByteArray> expected_crossover_mutants = {
      // Crossed-over mutants.
      {0, 1, 2, 42, 3, 4},
      {3, 4, 42, 0, 1, 2},
  };

  auto all_expected_mutants = some_of_expected_mutants;
  all_expected_mutants.insert(all_expected_mutants.end(),
                              expected_crossover_mutants.begin(),
                              expected_crossover_mutants.end());

  // Test with crossover enabled (default).
  {
    Environment env;
    MutateCallbacks callbacks(env);
    {
      const MutationResult result = callbacks.MutateViaExternalBinary(
          binary_without_custom_mutator,
          GetMutationInputRefsFromDataInputs(inputs), 1);
      EXPECT_EQ(result.exit_code(), EXIT_SUCCESS);
      EXPECT_FALSE(result.has_custom_mutator());
    }

    {
      const MutationResult result = callbacks.MutateViaExternalBinary(
          binary_with_custom_mutator,
          GetMutationInputRefsFromDataInputs(inputs), 10000);
      EXPECT_EQ(result.exit_code(), EXIT_SUCCESS);
      EXPECT_TRUE(result.has_custom_mutator());
      EXPECT_THAT(
          GetDataFromMutants(result.mutants()),
          AllOf(IsSupersetOf(all_expected_mutants), Each(Not(IsEmpty()))));
    }
  }

  // Test with a max_len of 10
  {
    Environment env;
    env.max_len = 10;
    MutateCallbacks callbacks(env);
    const MutationResult result = callbacks.MutateViaExternalBinary(
        binary_with_custom_mutator, GetMutationInputRefsFromDataInputs(inputs),
        10000);
    EXPECT_EQ(result.exit_code(), EXIT_SUCCESS);
    EXPECT_TRUE(result.has_custom_mutator());
    const auto mutant_data = GetDataFromMutants(result.mutants());
    EXPECT_THAT(mutant_data, AllOf(IsSupersetOf(all_expected_mutants),
                                   Each(Not(IsEmpty()))));
    EXPECT_THAT(mutant_data,
                AllOf(IsSupersetOf(all_expected_mutants), Each(Not(IsEmpty())),
                      // The byte_array_mutator may insert up to 20 bytes to an
                      // input, which may push the size over the max_len.
                      Each(SizeIs(Le(30)))));
  }

  // Test with crossover disabled.
  {
    Environment env_no_crossover;
    env_no_crossover.crossover_level = 0;
    MutateCallbacks callbacks_no_crossover(env_no_crossover);

    const MutationResult result =
        callbacks_no_crossover.MutateViaExternalBinary(
            binary_with_custom_mutator,
            GetMutationInputRefsFromDataInputs(inputs), 10000);
    // Must contain normal mutants, but not the ones from crossover.
    const auto mutant_data = GetDataFromMutants(result.mutants());
    EXPECT_THAT(mutant_data, IsSupersetOf(some_of_expected_mutants));
    for (const auto& crossover_mutant : expected_crossover_mutants) {
      EXPECT_THAT(mutant_data, Not(Contains(crossover_mutant)));
    }
  }
}

// A mock for MergeFromOtherCorpus test.
class MergeMock : public CentipedeCallbacks {
 public:
  explicit MergeMock(const Environment& env)
      : CentipedeCallbacks(env, internal_stop_condition_) {}

  // Doesn't execute anything.
  // All inputs are 1-byte long.
  // For an input {X}, the feature output is {X}.
  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    batch_result.results().resize(inputs.size());
    for (size_t i = 0, n = inputs.size(); i < n; ++i) {
      FUZZTEST_CHECK_EQ(inputs[i].size(), 1);
      batch_result.results()[i].mutable_features() = {inputs[i][0]};
    }
    batch_result.num_outputs_read() = inputs.size();
    return true;
  }

  // Every consecutive mutation is {number_of_mutations_} (starting from 1).
  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    std::vector<Mutant> mutants(num_mutants);
    for (auto& mutant : mutants) {
      mutant.data.resize(1);
      mutant.data[0] = ++number_of_mutations_;
      mutant.origin = Mutant::kOriginNone;
    }
    return mutants;
  }

  void Reset() { number_of_mutations_ = 0; }

 private:
  size_t number_of_mutations_ = 0;
  StopCondition internal_stop_condition_;
};

TEST(Centipede, MergeFromOtherCorpus) {
  using Corpus = std::vector<ByteArray>;

  // Set up the workdir, create a 2-shard corpus with 3 inputs plus the seed {0}
  // each.
  TempCorpusDir work_tmp_dir{test_info_->name(), "workdir"};
  Environment env;
  env.workdir = work_tmp_dir.path().string();
  env.num_runs = 3;              // Just a few runs.
  env.require_pc_table = false;  // No PC table here.
  MergeMock mock(env);
  NonOwningCallbacksFactory factory(mock);
  for (env.my_shard_index = 0; env.my_shard_index < 2; ++env.my_shard_index) {
    CentipedeMain(env, factory);
  }
  CentipedeMain(env, factory);
  EXPECT_EQ(work_tmp_dir.GetCorpus(0), Corpus({{0}, {1}, {2}, {3}}));
  EXPECT_EQ(work_tmp_dir.GetCorpus(1), Corpus({{0}, {4}, {5}, {6}}));

  // Set up another workdir, create a 2-shard corpus there, with 4 inputs plus
  // the seed {0} each.
  TempCorpusDir merge_tmp_dir(test_info_->name(), "merge_from");
  Environment merge_env;
  merge_env.workdir = merge_tmp_dir.path().string();
  merge_env.num_runs = 4;
  merge_env.require_pc_table = false;  // No PC table here.
  mock.Reset();
  for (merge_env.my_shard_index = 0; merge_env.my_shard_index < 2;

       ++merge_env.my_shard_index) {
    CentipedeMain(merge_env, factory);
  }
  EXPECT_EQ(merge_tmp_dir.GetCorpus(0), Corpus({{0}, {1}, {2}, {3}, {4}}));
  EXPECT_EQ(merge_tmp_dir.GetCorpus(1), Corpus({{0}, {5}, {6}, {7}, {8}}));

  // Merge shards of `merge_env` into shards of `env`.
  // Shard 0 will receive one extra input: {4}
  // Shard 1 will receive two extra inputs: {7}, {8}
  env.merge_from = merge_tmp_dir.path().string();
  env.num_runs = 0;
  for (env.my_shard_index = 0; env.my_shard_index < 2; ++env.my_shard_index) {
    CentipedeMain(env, factory);
  }
  EXPECT_EQ(work_tmp_dir.GetCorpus(0), Corpus({{0}, {1}, {2}, {3}, {4}}));
  EXPECT_EQ(work_tmp_dir.GetCorpus(1), Corpus({{0}, {4}, {5}, {6}, {7}, {8}}));
}

// A mock for FunctionFilter test.
class FunctionFilterMock : public CentipedeCallbacks {
 public:
  explicit FunctionFilterMock(const Environment& env)
      : CentipedeCallbacks(env, internal_stop_condition_) {
    std::vector<ByteArray> seed_inputs;
    const size_t num_seeds_available = GetSeeds(/*num_seeds=*/1, seed_inputs);
    FUZZTEST_CHECK_EQ(num_seeds_available, 1)
        << "Default seeds must have size one.";
    FUZZTEST_CHECK_EQ(seed_inputs.size(), 1)
        << "Default seeds must have size one.";
    seed_inputs_.insert(seed_inputs.begin(), seed_inputs.end());
  }

  // Executes the target in the normal way.
  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    return ExecuteCentipedeSancovBinaryWithShmem(env_.binary, inputs,
                                                 batch_result) == EXIT_SUCCESS;
  }

  // Sets the inputs to one of 3 pre-defined values.
  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    for (auto& input : inputs) {
      if (!seed_inputs_.contains(input.data)) {
        observed_inputs_.insert(input.data);
      }
    }
    std::vector<Mutant> mutants;
    mutants.reserve(num_mutants);
    for (size_t i = 0; i < num_mutants; ++i) {
      mutants.push_back(
          {/*data=*/GetMutant(++number_of_mutations_), Mutant::kOriginNone});
    }
    return mutants;
  }

  // Returns one of 3 pre-defined values, that trigger different code paths in
  // the test target.
  static ByteArray GetMutant(size_t idx) {
    const char* mutants[3] = {"func1", "func2-A", "foo"};
    const char* mutant = mutants[idx % 3];
    return {mutant, mutant + strlen(mutant)};
  }

  // Seed inputs generated from GetSeeds().
  absl::flat_hash_set<ByteArray> seed_inputs_;
  // Set of inputs observed by Mutate(), except for seed inputs.
  absl::flat_hash_set<ByteArray> observed_inputs_;

 private:
  size_t number_of_mutations_ = 0;
  StopCondition internal_stop_condition_;
};

// Runs a short fuzzing session with the provided `function_filter`.
// Returns a sorted array of observed inputs.
static std::vector<ByteArray> RunWithFunctionFilter(
    std::string_view function_filter, const TempDir& tmp_dir) {
  Environment env;
  env.workdir = tmp_dir.path().string();
  env.seed = 1;  // make the runs predictable.
  env.exec_time_weight_scaling = false;
  env.num_runs = 100;
  env.batch_size = 10;
  env.binary =
      GetDataDependencyFilepath("centipede/testing/test_fuzz_target").string();
  env.coverage_binary = env.binary;
  // Must symbolize in order for the filter to work.
  env.symbolizer_path = GetLLVMSymbolizerPath();
  env.objdump_path = GetObjDumpPath();
  env.log_level = 0;
  env.function_filter = function_filter;
  FunctionFilterMock mock(env);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory);
  FUZZTEST_LOG(INFO) << mock.observed_inputs_.size();
  std::vector<ByteArray> res(mock.observed_inputs_.begin(),
                             mock.observed_inputs_.end());
  std::sort(res.begin(), res.end());
  return res;
}

// Tests --function_filter.
TEST(Centipede, FunctionFilter) {
  // Run with empty function filter.
  {
    TempDir tmp_dir{test_info_->name(), "none"};
    auto observed_empty = RunWithFunctionFilter("", tmp_dir);
    ASSERT_EQ(observed_empty.size(), 3);
  }

  // Run with a one-function filter
  {
    TempDir tmp_dir{test_info_->name(), "single"};
    auto observed_single = RunWithFunctionFilter("SingleEdgeFunc", tmp_dir);
    ASSERT_EQ(observed_single.size(), 1);
    EXPECT_EQ(observed_single[0], FunctionFilterMock::GetMutant(0));
  }

  // Run with a two-function filter.
  {
    TempDir tmp_dir{test_info_->name(), "single_multi"};
    auto observed_both =
        RunWithFunctionFilter("SingleEdgeFunc,MultiEdgeFunc", tmp_dir);
    ASSERT_EQ(observed_both.size(), 2);
    EXPECT_EQ(observed_both[0], FunctionFilterMock::GetMutant(0));
    EXPECT_EQ(observed_both[1], FunctionFilterMock::GetMutant(1));
  }
}

struct Crash {
  std::string binary;
  unsigned char input = 0;
  std::string description;
  std::string signature;
};

// A mock for ExtraBinaries test.
class ExtraBinariesMock : public CentipedeCallbacks {
 public:
  explicit ExtraBinariesMock(const Environment& env, std::vector<Crash> crashes)
      : CentipedeCallbacks(env, internal_stop_condition_),
        crashes_(std::move(crashes)) {}

  // Doesn't execute anything.
  // On certain combinations of {binary,input} returns false.
  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    bool res = true;
    for (const auto& input : inputs) {
      if (input.size() != 1) continue;
      for (const Crash& crash : crashes_) {
        if (binary == crash.binary && input[0] == crash.input) {
          batch_result.exit_code() = EXIT_FAILURE;
          batch_result.failure_description() = crash.description;
          batch_result.failure_signature() = crash.signature;
          res = false;
        }
      }
    }
    batch_result.results().resize(inputs.size());
    batch_result.num_outputs_read() = inputs.size();
    return res;
  }

  // Sets the mutants to different 1-byte values.
  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    std::vector<Mutant> mutants(num_mutants);
    for (auto& mutant : mutants) {
      mutant.data.resize(1);
      mutant.data[0] = ++number_of_mutations_;
      mutant.origin = Mutant::kOriginNone;
    }
    return mutants;
  }

 private:
  size_t number_of_mutations_ = 0;
  std::vector<Crash> crashes_;
  StopCondition internal_stop_condition_;
};

struct FileAndContents {
  std::string file;
  std::string contents;

  bool operator==(const FileAndContents& other) const {
    return file == other.file && contents == other.contents;
  }

  template <typename Sink>
  friend void AbslStringify(Sink& sink, const FileAndContents& f) {
    absl::Format(&sink, "FileAndContents{%s, \"%s\"}", f.file, f.contents);
  }
};

MATCHER_P(HasFilesWithContents, expected_files_and_contents, "") {
  const std::string& dir_path = arg;
  std::vector<FileAndContents> files_and_contents;
  for (const auto& dir_ent : std::filesystem::directory_iterator(dir_path)) {
    auto file_and_contents =
        FileAndContents{dir_ent.path().filename().string()};
    ReadFromLocalFile(dir_ent.path().string(), file_and_contents.contents);
    files_and_contents.push_back(std::move(file_and_contents));
  }
  return ExplainMatchResult(expected_files_and_contents, files_and_contents,
                            result_listener);
}

// Tests --extra_binaries.
// Executes one main binary (--binary) and 3 extra ones (--extra_binaries).
// Expects the main binary and two extra ones to generate one crash each.
TEST(Centipede, ExtraBinaries) {
  TempDir tmp_dir{test_info_->name()};
  Environment env;
  env.workdir = tmp_dir.path().string();
  env.num_runs = 100;
  env.batch_size = 10;
  env.log_level = 1;
  env.binary = "b1";
  env.extra_binaries = {"b2", "b3", "b4"};
  env.require_pc_table = false;  // No PC table here.
  ExtraBinariesMock mock(env, {Crash{"b1", 10, "b1-crash", "b1-sig"},
                               Crash{"b2", 30, "b2-crash", "b2-sig"},
                               Crash{"b3", 50, "b3-crash", "b3-sig"}});
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory);

  // Verify that we see the expected crashes.
  // The "crashes" dir must contain 3 crashy inputs, one for each binary.
  auto crashes_dir_path = WorkDir{env}.CrashReproducerDirPaths().MyShard();
  ASSERT_TRUE(std::filesystem::exists(crashes_dir_path))
      << VV(crashes_dir_path);
  EXPECT_THAT(crashes_dir_path,
              HasFilesWithContents(testing::UnorderedElementsAre(
                  FileAndContents{Hash({10}), AsString({10})},
                  FileAndContents{Hash({30}), AsString({30})},
                  FileAndContents{Hash({50}), AsString({50})})));

  // Verify that we see the expected crash metadata.
  // The "crash-metadata" dir must contain 3 crash metadata files, one for each
  // crashy input.
  auto crash_metadata_dir_path = WorkDir{env}.CrashMetadataDirPaths().MyShard();
  ASSERT_TRUE(std::filesystem::exists(crash_metadata_dir_path))
      << VV(crash_metadata_dir_path);
  EXPECT_THAT(
      crash_metadata_dir_path,
      HasFilesWithContents(testing::UnorderedElementsAre(
          FileAndContents{absl::StrCat(Hash({10}), ".desc"), "b1-crash"},
          FileAndContents{absl::StrCat(Hash({10}), ".sig"), "b1-sig"},
          FileAndContents{absl::StrCat(Hash({30}), ".desc"), "b2-crash"},
          FileAndContents{absl::StrCat(Hash({30}), ".sig"), "b2-sig"},
          FileAndContents{absl::StrCat(Hash({50}), ".desc"), "b3-crash"},
          FileAndContents{absl::StrCat(Hash({50}), ".sig"), "b3-sig"})));
}

// A mock for UndetectedCrashingInput test.
class UndetectedCrashingInputMock : public CentipedeCallbacks {
 public:
  explicit UndetectedCrashingInputMock(const Environment& env,
                                       size_t crashing_input_idx)
      : CentipedeCallbacks{env, internal_stop_condition_},
        crashing_input_idx_{crashing_input_idx} {
    FUZZTEST_CHECK_LE(crashing_input_idx_, std::numeric_limits<uint8_t>::max());
  }

  // Doesn't execute anything.
  // Crash when 0th char of input to binary b1 equals `crashing_input_idx_`, but
  // only on 1st exec.
  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    batch_result.ClearAndResize(inputs.size());
    bool res = true;
    if (!first_pass_) {
      num_inputs_triaged_ += inputs.size();
    }
    for (const auto& input : inputs) {
      FUZZTEST_CHECK_EQ(input.size(), 1);  // By construction in `Mutate()`.
      // The contents of each mutant is its sequential number.
      if (input[0] == crashing_input_idx_) {
        if (first_pass_) {
          first_pass_ = false;
          crashing_input_ = {input.begin(), input.end()};
          // TODO(b/274705740): `num_outputs_read()` is the number of outputs
          //  that Centipede engine *expects* to have been read from *the
          //  current BatchResult* by the *particular* implementation of
          //  `CentipedeCallbacks` (and `DefaultCentipedeCallbacks` fits the
          //  bill). `fuzztest::internal::ReportCrash()` then uses this value as
          //  a hint for the crashing input's index, and in our case saves the
          //  batch's inputs from 0 up to and including the crasher to a subdir.
          //  See the bug for details. All of this is horribly convoluted and
          //  misplaced here. Implement a cleaner solution.
          batch_result.num_outputs_read() =
              crashing_input_idx_ % env_.batch_size;
          res = false;
        }
      }
    }
    if (res) {
      batch_result.num_outputs_read() = inputs.size();
    }
    return res;
  }

  // Sets the mutants to different 1-byte values.
  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    std::vector<Mutant> mutants;
    mutants.reserve(num_mutants);
    for (size_t i = 0; i < num_mutants; ++i) {
      // The contents of each mutant is simply its sequential number.
      mutants.push_back({/*data=*/{static_cast<uint8_t>(curr_input_idx_++)},
                         Mutant::kOriginNone});
    }
    return mutants;
  }

  // Gets the input that triggered the crash.
  ByteArray crashing_input() const { return crashing_input_; }

  size_t num_inputs_triaged() const { return num_inputs_triaged_; }

 private:
  const size_t crashing_input_idx_;
  size_t curr_input_idx_ = 0;
  size_t num_inputs_triaged_ = 0;
  ByteArray crashing_input_ = {};
  bool first_pass_ = true;
  StopCondition internal_stop_condition_;
};

// Test for preserving a crashing batch when 1-by-1 exec fails to reproduce.
// Executes one main binary (--binary).
// Expects the binary to crash once and 1-by-1 reproduction to fail.
TEST(Centipede, UndetectedCrashingInput) {
  constexpr size_t kNumBatches = 7;
  constexpr size_t kBatchSize = 11;
  constexpr size_t kCrashingInputIdxInBatch = kBatchSize / 2;
  constexpr size_t kCrashingInputIdx =
      (kNumBatches / 2) * kBatchSize + kCrashingInputIdxInBatch;

  FUZZTEST_LOG(INFO) << VV(kNumBatches) << VV(kBatchSize)
                     << VV(kCrashingInputIdxInBatch) VV(kCrashingInputIdx);

  TempDir temp_dir{test_info_->name()};
  Environment env;
  env.workdir = temp_dir.path().string();
  env.num_runs = kBatchSize * kNumBatches;
  env.batch_size = kBatchSize;
  // No real binary: prevent attempts by Centipede to read a PCtable from it.
  env.require_pc_table = false;
  env.exit_on_crash = true;

  {
    UndetectedCrashingInputMock mock(env, kCrashingInputIdx);
    NonOwningCallbacksFactory factory(mock);
    CentipedeMain(env, factory);

    // Verify that we see the expected inputs from the batch.
    // The "crashes/unreliable_batch-<HASH>" dir must contain all inputs from
    // the batch that were executing during the session. We simply verify the
    // number of saved inputs matches the number of executed inputs.
    const auto crashing_input_hash = Hash(mock.crashing_input());
    const auto crashes_dir_path =
        std::filesystem::path{
            WorkDir{env}.CrashReproducerDirPaths().MyShard()} /
        absl::StrCat("crashing_batch-", crashing_input_hash);
    EXPECT_TRUE(std::filesystem::exists(crashes_dir_path)) << crashes_dir_path;
    std::vector<std::string> found_crash_file_names;
    for (auto const& dir_ent :
         std::filesystem::directory_iterator(crashes_dir_path)) {
      found_crash_file_names.push_back(dir_ent.path().filename().string());
    }
    // TODO(ussuri): Verify exact names/contents of the files, not just count.
    EXPECT_EQ(found_crash_file_names.size(), kCrashingInputIdxInBatch + 1);
    // Suspected input first, then every input in the batch (including the
    // suspected input again).
    EXPECT_EQ(mock.num_inputs_triaged(), kBatchSize + 1);
  }

  // Verify that when `env.batch_triage_suspect_only` is set, only triage the
  // suspect.
  TempDir suspect_only_temp_dir{test_info_->name()};
  env.workdir = suspect_only_temp_dir.path().string();
  env.batch_triage_suspect_only = true;
  UndetectedCrashingInputMock suspect_only_mock(env, kCrashingInputIdx);
  NonOwningCallbacksFactory suspect_only_factory(suspect_only_mock);
  CentipedeMain(env, suspect_only_factory);

  EXPECT_EQ(suspect_only_mock.num_inputs_triaged(), 1);
}

// Mock callback that fails on a specific attempt of an input during triage.
class FlakyCrashingInputMock : public CentipedeCallbacks {
 public:
  FlakyCrashingInputMock(const Environment& env, size_t crashing_input_idx,
                         size_t fail_on_triage_attempt)
      : CentipedeCallbacks{env, internal_stop_condition_},
        crashing_input_idx_(crashing_input_idx),
        fail_on_triage_attempt_(fail_on_triage_attempt) {}

  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    batch_result.ClearAndResize(inputs.size());
    if (first_pass_) {
      for (const auto& input : inputs) {
        if (input[0] == crashing_input_idx_) {
          first_pass_ = false;
          crashing_input_ = {input.begin(), input.end()};
          batch_result.num_outputs_read() =
              crashing_input_idx_ % env_.batch_size;
          batch_result.exit_code() = 1;
          return false;
        }
      }
      batch_result.num_outputs_read() = inputs.size();
      return true;
    }
    // In triage
    for (const auto& input : inputs) {
      if (input == AsByteSpan(crashing_input_)) {
        ++triage_attempts_;
        if (triage_attempts_ == fail_on_triage_attempt_) {
          batch_result.exit_code() = 1;
          return false;
        }
      }
    }
    batch_result.num_outputs_read() = inputs.size();
    return true;
  }

  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    std::vector<Mutant> mutants;
    mutants.reserve(num_mutants);
    for (size_t i = 0; i < num_mutants; ++i) {
      mutants.push_back({/*data=*/{static_cast<uint8_t>(curr_input_idx_++)},
                         Mutant::kOriginNone});
    }
    return mutants;
  }

  ByteArray crashing_input() const { return crashing_input_; }
  size_t triage_attempts() const { return triage_attempts_; }

 private:
  const size_t crashing_input_idx_;
  const size_t fail_on_triage_attempt_;
  size_t curr_input_idx_ = 0;
  size_t triage_attempts_ = 0;
  ByteArray crashing_input_ = {};
  bool first_pass_ = true;
  StopCondition internal_stop_condition_;
};

TEST(Centipede, ReportCrashRetriesWithReplayCrashAttempts) {
  constexpr size_t kNumBatches = 5;
  constexpr size_t kBatchSize = 10;
  constexpr size_t kCrashingInputIdx = 15;

  TempDir temp_dir{test_info_->name()};
  Environment env;
  env.workdir = temp_dir.path();
  env.num_runs = kBatchSize * kNumBatches;
  env.batch_size = kBatchSize;
  env.require_pc_table = false;
  env.exit_on_crash = true;
  env.batch_triage_suspect_only = true;
  env.replay_crash_attempts = 3;

  FlakyCrashingInputMock mock(env, kCrashingInputIdx,
                              /*fail_on_triage_attempt=*/2);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory);

  EXPECT_EQ(mock.triage_attempts(), 2);
  const auto crashing_input_hash = Hash(mock.crashing_input());
  const auto crasher_path =
      std::filesystem::path{WorkDir{env}.CrashReproducerDirPaths().MyShard()} /
      crashing_input_hash;
  EXPECT_TRUE(std::filesystem::exists(crasher_path)) << crasher_path;
}

TEST(Centipede, SingleInputNonPersistentSkipsTriageReplay) {
  TempDir temp_dir{test_info_->name()};
  Environment env;
  env.workdir = temp_dir.path();
  env.num_runs = 5;
  env.batch_size = 1;
  env.persistent_mode = false;
  env.require_pc_table = false;
  env.exit_on_crash = true;

  // Fail on first pass for input 2, and never fail in triage
  // (`fail_on_triage_attempt = 99`).
  FlakyCrashingInputMock mock(env, /*crashing_input_idx=*/2,
                              /*fail_on_triage_attempt=*/99);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory);

  // Triage re-execution must be skipped (`triage_attempts() == 0`) and the
  // reproducer + metadata files must still be written.
  EXPECT_EQ(mock.triage_attempts(), 0);
  const auto crashing_input_hash = Hash(mock.crashing_input());
  const auto crasher_path =
      std::filesystem::path{WorkDir{env}.CrashReproducerDirPaths().MyShard()} /
      crashing_input_hash;
  EXPECT_TRUE(std::filesystem::exists(crasher_path)) << crasher_path;
  const auto metadata_dir =
      std::filesystem::path{WorkDir{env}.CrashMetadataDirPaths().MyShard()};
  EXPECT_TRUE(
      std::filesystem::exists(metadata_dir / (crashing_input_hash + ".desc")));
  EXPECT_TRUE(
      std::filesystem::exists(metadata_dir / (crashing_input_hash + ".sig")));
}

TEST(Centipede, SkipBatchTriageSavesSuspectInputWithoutReexecution) {
  constexpr size_t kNumBatches = 5;
  constexpr size_t kBatchSize = 10;
  // Not the first input of its batch, so that saving the suspect input can be
  // told apart from saving the first input.
  constexpr size_t kCrashingInputIdx = 15;

  TempDir temp_dir{test_info_->name()};
  Environment env;
  env.workdir = temp_dir.path();
  env.num_runs = kBatchSize * kNumBatches;
  env.batch_size = kBatchSize;
  env.require_pc_table = false;
  env.exit_on_crash = true;
  env.skip_batch_triage = true;

  // Would fail on the first triage attempt, if triage was not skipped.
  FlakyCrashingInputMock mock(env, kCrashingInputIdx,
                              /*fail_on_triage_attempt=*/1);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory);

  EXPECT_EQ(mock.triage_attempts(), 0);
  const auto crash_dir =
      std::filesystem::path{WorkDir{env}.CrashReproducerDirPaths().MyShard()};
  const auto crashing_input_hash = Hash(mock.crashing_input());
  // The suspect input must be the only thing saved: no other reproducer and no
  // `crashing_batch-*` directory.
  std::vector<std::string> saved_names;
  for (const auto& dir_ent : std::filesystem::directory_iterator(crash_dir)) {
    saved_names.push_back(dir_ent.path().filename());
  }
  EXPECT_THAT(saved_names, ElementsAre(crashing_input_hash));
  const auto metadata_dir =
      std::filesystem::path{WorkDir{env}.CrashMetadataDirPaths().MyShard()};
  EXPECT_TRUE(
      std::filesystem::exists(metadata_dir / (crashing_input_hash + ".desc")));
  EXPECT_TRUE(
      std::filesystem::exists(metadata_dir / (crashing_input_hash + ".sig")));
}

// Mock callback that fails a specific batch, and requests a stop on
// `stop_condition` while executing that batch.
class CrashWithStopRequestMock : public CentipedeCallbacks {
 public:
  CrashWithStopRequestMock(const Environment& env,
                           StopCondition& stop_condition,
                           size_t crashing_batch_num)
      : CentipedeCallbacks(env, stop_condition),
        crashing_batch_num_(crashing_batch_num) {}

  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    batch_result.ClearAndResize(inputs.size());
    ++num_executed_batches_;
    if (num_executed_batches_ != crashing_batch_num_) {
      batch_result.num_outputs_read() = inputs.size();
      return true;
    }
    stop_condition_.RequestStop(EXIT_SUCCESS, "Requested by the test");
    batch_result.exit_code() = 1;
    return false;
  }

  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    std::vector<Mutant> mutants;
    mutants.reserve(num_mutants);
    for (size_t i = 0; i < num_mutants; ++i) {
      mutants.push_back({/*data=*/{static_cast<uint8_t>(curr_input_idx_++)},
                         Mutant::kOriginNone});
    }
    return mutants;
  }

  size_t num_executed_batches() const { return num_executed_batches_; }

 private:
  const size_t crashing_batch_num_;
  size_t curr_input_idx_ = 0;
  size_t num_executed_batches_ = 0;
};

TEST(Centipede, SkipBatchTriageDoesNotReportCrashWhenStopIsRequested) {
  constexpr size_t kNumBatches = 5;
  constexpr size_t kBatchSize = 10;
  constexpr size_t kCrashingBatchNum = 3;

  TempDir temp_dir{test_info_->name()};
  Environment env;
  env.workdir = temp_dir.path();
  env.num_runs = kBatchSize * kNumBatches;
  env.batch_size = kBatchSize;
  env.require_pc_table = false;
  env.skip_batch_triage = true;

  StopCondition stop_condition;
  CrashWithStopRequestMock mock(env, stop_condition, kCrashingBatchNum);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory, &stop_condition);

  // Nothing must be executed after the crashing batch, and no reproducer must
  // be saved.
  EXPECT_EQ(mock.num_executed_batches(), kCrashingBatchNum);
  const auto crash_dir =
      std::filesystem::path{WorkDir{env}.CrashReproducerDirPaths().MyShard()};
  EXPECT_TRUE(!std::filesystem::exists(crash_dir) ||
              std::filesystem::is_empty(crash_dir))
      << crash_dir;
}

TEST_F(CentipedeWithTemporaryLocalDir, GetsSeedInputs) {
  Environment env;
  env.binary = GetDataDependencyFilepath("centipede/testing/seeded_fuzz_target")
                   .string();
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  std::vector<ByteArray> seeds;
  callbacks.GetSeeds(10, seeds);
  EXPECT_THAT(seeds, IsSupersetOf(std::vector<ByteArray>{
                         {0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}}));
}

TEST_F(CentipedeWithTemporaryLocalDir, GetsSeedInputsPaddedToMinSeedInputs) {
  Environment env;
  env.binary =
      GetDataDependencyFilepath("centipede/testing/seeded_fuzz_target");
  env.min_seed_inputs = 50;
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  std::vector<ByteArray> seeds;
  EXPECT_EQ(callbacks.GetSeeds(100, seeds), 50);
  EXPECT_THAT(seeds, SizeIs(50));
  EXPECT_THAT(seeds, IsSupersetOf(std::vector<ByteArray>{
                         {0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}}));
}

// A mock that provides a fixed number of seed inputs and records the sizes of
// the executed batches. If `stop_after_num_batches` is non-zero, requests a
// stop on `stop_condition` after executing that many batches.
class SeedBatchingMock : public CentipedeCallbacks {
 public:
  SeedBatchingMock(const Environment& env, StopCondition& stop_condition,
                   size_t num_avail_seeds, size_t stop_after_num_batches = 0)
      : CentipedeCallbacks(env, stop_condition),
        num_avail_seeds_(num_avail_seeds),
        stop_after_num_batches_(stop_after_num_batches) {}

  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    batch_sizes_.push_back(inputs.size());
    batch_result.results().clear();
    for (size_t i = 0; i < inputs.size(); ++i) {
      batch_result.results().emplace_back(ExecutionResult{FeatureVec{}});
    }
    batch_result.num_outputs_read() = inputs.size();
    if (stop_after_num_batches_ != 0 &&
        batch_sizes_.size() == stop_after_num_batches_) {
      stop_condition_.RequestStop(EXIT_SUCCESS, "Requested by the test");
    }
    return true;
  }

  size_t GetSeeds(size_t num_seeds, std::vector<ByteArray>& seeds) override {
    seeds.clear();
    for (size_t i = 0; i < std::min(num_seeds, num_avail_seeds_); ++i) {
      seeds.push_back({static_cast<uint8_t>(i)});
    }
    return num_avail_seeds_;
  }

  const std::vector<size_t>& batch_sizes() const { return batch_sizes_; }

 private:
  size_t num_avail_seeds_;
  size_t stop_after_num_batches_;
  std::vector<size_t> batch_sizes_;
};

TEST(Centipede, LoadsAtMostMaxSeedInputsInBatches) {
  TempCorpusDir tmp_dir{test_info_->name()};
  Environment env;
  env.workdir = tmp_dir.path();
  env.num_runs = 0;
  env.batch_size = 7;
  env.max_seed_inputs = 20;
  env.require_pc_table = false;
  StopCondition stop_condition;
  SeedBatchingMock mock(env, stop_condition, /*num_avail_seeds=*/25);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory, &stop_condition);
  EXPECT_THAT(mock.batch_sizes(), ElementsAre(7, 7, 6));
}

TEST(Centipede, StopsLoadingSeedInputsOnStopCondition) {
  TempCorpusDir tmp_dir{test_info_->name()};
  Environment env;
  env.workdir = tmp_dir.path();
  env.num_runs = 0;
  env.batch_size = 7;
  env.max_seed_inputs = 20;
  env.require_pc_table = false;
  StopCondition stop_condition;
  SeedBatchingMock mock(env, stop_condition, /*num_avail_seeds=*/25,
                        /*stop_after_num_batches=*/1);
  NonOwningCallbacksFactory factory(mock);
  CentipedeMain(env, factory, &stop_condition);
  EXPECT_THAT(mock.batch_sizes(), ElementsAre(7));
}

TEST_F(CentipedeWithTemporaryLocalDir, GetsSerializedTargetConfig) {
  Environment env;
  env.binary =
      GetDataDependencyFilepath("centipede/testing/fuzz_target_with_config")
          .string();
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  const auto serialized_config = callbacks.GetSerializedTargetConfig();
  ASSERT_TRUE(serialized_config.ok());
  EXPECT_EQ(*serialized_config, "fake serialized config");
}

TEST_F(CentipedeWithTemporaryLocalDir,
       GetSerializedTargetConfigProducesFailure) {
  Environment env;
  env.binary = absl::StrCat(
      GetDataDependencyFilepath("centipede/testing/fuzz_target_with_config")
          .string(),
      " --simulate_failure");
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  const auto serialized_config = callbacks.GetSerializedTargetConfig();
  EXPECT_FALSE(serialized_config.ok());
}

TEST_F(CentipedeWithTemporaryLocalDir, CleansUpMetadataAfterStartup) {
  Environment env;
  env.binary = GetDataDependencyFilepath(
                   "centipede/testing/expensive_startup_fuzz_target")
                   .string();
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  BatchResult batch_result;
  const std::vector<ByteArray> inputs = {{0}};
  ASSERT_TRUE(callbacks.Execute(env.binary, AsByteSpans(inputs), batch_result));
  ASSERT_EQ(batch_result.results().size(), 1);
  bool found_startup_cmp_entry = false;
  ASSERT_TRUE(ExecutionMetadata::ForEachCmpEntry(
      batch_result.results()[0].metadata(), [&](ByteSpan a, ByteSpan b) {
        if (a == ByteArray{'F', 'u', 'z', 'z'}) found_startup_cmp_entry = true;
        if (b == ByteArray{'F', 'u', 'z', 'z'}) found_startup_cmp_entry = true;
      }));
  EXPECT_FALSE(found_startup_cmp_entry);
}

TEST_F(CentipedeWithTemporaryLocalDir,
       ExecutesOutOfProcessWithMixedInboundMetadata) {
  Environment env;
  env.binary = GetDataDependencyFilepath(
      "centipede/testing/fuzz_target_with_custom_metadata");
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  auto to_bytes = [](std::string_view sv) {
    return ByteArray(sv.begin(), sv.end());
  };
  auto to_string = [](ByteSpan span) {
    return std::string(reinterpret_cast<const char*>(span.data()), span.size());
  };

  const std::vector<ByteArray> inputs = {
      to_bytes("in0"),
      to_bytes("in1"),
      to_bytes("in2"),
      to_bytes("in3"),
  };
  ExecutionMetadata meta1;
  meta1.SetCustomData(to_bytes("meta1"));
  ExecutionMetadata meta3;
  ASSERT_TRUE(meta3.AppendCmpEntry({0xaa}, {0xbb}));
  meta3.SetCustomData(to_bytes("meta3"));

  // Mixed empty and non-empty inbound metadata across shared memory:
  // empty -> non-empty -> empty (verifies no cross-input leak) -> cmp+custom.
  const std::vector<ByteSpan> inbound_metadata = {
      {},
      meta1.raw_bytes,
      {},
      meta3.raw_bytes,
  };

  BatchResult batch_result;
  ASSERT_TRUE(callbacks.Execute(env.binary, AsByteSpans(inputs),
                                inbound_metadata, batch_result));
  ASSERT_EQ(batch_result.num_outputs_read(), 4);
  ASSERT_EQ(batch_result.results().size(), 4);
  EXPECT_EQ(to_string(ExecutionMetadata::GetCustomData(
                batch_result.results()[0].metadata())),
            "none:in0");
  EXPECT_EQ(to_string(ExecutionMetadata::GetCustomData(
                batch_result.results()[1].metadata())),
            "echo:meta1:in1");
  EXPECT_EQ(to_string(ExecutionMetadata::GetCustomData(
                batch_result.results()[2].metadata())),
            "none:in2");
  EXPECT_EQ(to_string(ExecutionMetadata::GetCustomData(
                batch_result.results()[3].metadata())),
            "echo:meta3:in3");

  // Also verify the 3-argument Execute overload sends no inbound metadata.
  BatchResult no_metadata_result;
  ASSERT_TRUE(
      callbacks.Execute(env.binary, AsByteSpans(inputs), no_metadata_result));
  ASSERT_EQ(no_metadata_result.num_outputs_read(), 4);
  EXPECT_EQ(to_string(ExecutionMetadata::GetCustomData(
                no_metadata_result.results()[0].metadata())),
            "none:in0");
  EXPECT_EQ(to_string(ExecutionMetadata::GetCustomData(
                no_metadata_result.results()[1].metadata())),
            "none:in1");
}

class FakeCentipedeCallbacksForThreadChecking : public CentipedeCallbacks {
 public:
  FakeCentipedeCallbacksForThreadChecking(const Environment& env,
                                          std::thread::id execute_thread_id)
      : CentipedeCallbacks(env, internal_stop_condition_),
        execute_thread_id_(execute_thread_id) {}

  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    batch_result.ClearAndResize(inputs.size());
    batch_result.num_outputs_read() = inputs.size();
    thread_check_passed_ = thread_check_passed_ &&
                           std::this_thread::get_id() == execute_thread_id_;
    return true;
  }

  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    return {num_mutants, {/*data=*/{0}, Mutant::kOriginNone}};
  }

  bool thread_check_passed() { return thread_check_passed_; }

 private:
  std::thread::id execute_thread_id_;
  bool thread_check_passed_ = true;
  StopCondition internal_stop_condition_;
};

TEST(Centipede, RunsExecuteCallbackInTheCurrentThreadWhenFuzzingWithOneThread) {
  TempDir temp_dir{test_info_->name()};
  Environment env;
  env.workdir = temp_dir.path().string();
  env.require_pc_table = false;
  ASSERT_EQ(env.num_threads, 1);
  FakeCentipedeCallbacksForThreadChecking callbacks(env,
                                                    std::this_thread::get_id());
  BatchResult batch_result;
  const std::vector<ByteArray> inputs = {{0}};
  env.num_runs = 100;
  NonOwningCallbacksFactory factory(callbacks);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  EXPECT_TRUE(callbacks.thread_check_passed());
}

TEST_F(CentipedeWithTemporaryLocalDir, DetectsStackOverflow) {
  Environment env;
  env.binary =
      GetDataDependencyFilepath("centipede/testing/test_fuzz_target").string();
  env.stack_limit_kb = 64;
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  BatchResult batch_result;
  const std::vector<ByteArray> inputs = {ByteArray{'s', 't', 'k'}};

  ASSERT_FALSE(
      callbacks.Execute(env.binary, AsByteSpans(inputs), batch_result));
  EXPECT_THAT(batch_result.log(), HasSubstr("Stack limit exceeded"));
  EXPECT_EQ(batch_result.failure_description(), "stack-limit-exceeded");
}

// Fails the batch at every input whose only byte is in `crashing_values` (or
// truncates cleanly after `max_inputs_per_call` inputs when > 0), and counts
// the successful executions of every input value.
class FakeTailRerunCallbacks : public CentipedeCallbacks {
 public:
  FakeTailRerunCallbacks(
      const Environment& env, absl::flat_hash_set<uint8_t> crashing,
      size_t max_inputs_per_call = 0, std::string failure_description = "crash",
      std::optional<size_t> crash_first_batch_at = std::nullopt,
      bool zero_outputs_first_call = false)
      : CentipedeCallbacks(env, internal_stop_condition_),
        crashing_values_(std::move(crashing)),
        max_inputs_per_call_(max_inputs_per_call),
        failure_description_(std::move(failure_description)),
        crash_first_batch_at_(crash_first_batch_at),
        zero_outputs_first_call_(zero_outputs_first_call) {}

  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    if (binary != env_.binary) {
      batch_result.ClearAndResize(inputs.size());
      std::vector<uint8_t> batch;
      batch.reserve(inputs.size());
      for (const ByteSpan input : inputs) {
        FUZZTEST_CHECK_EQ(input.size(), 1);
        batch.push_back(input[0]);
      }
      extra_binary_batches_[std::string(binary)].push_back(std::move(batch));
      batch_result.num_outputs_read() = inputs.size();
      return true;
    }
    ++execute_calls_;
    std::vector<uint8_t> call_inputs;
    call_inputs.reserve(inputs.size());
    for (const ByteSpan input : inputs) {
      FUZZTEST_CHECK_EQ(input.size(), 1);
      call_inputs.push_back(input[0]);
    }
    execute_batches_.push_back(std::move(call_inputs));
    if (execute_calls_ == 1 && !inputs.empty()) {
      first_batch_first_input_ = inputs[0][0];
    }
    if (execute_calls_ == 1 && crash_first_batch_at_.has_value() &&
        *crash_first_batch_at_ < inputs.size()) {
      crashing_values_.insert(inputs[*crash_first_batch_at_][0]);
    }
    batch_result.ClearAndResize(inputs.size());
    if (execute_calls_ == 1 && zero_outputs_first_call_) {
      batch_result.num_outputs_read() = 0;
      return true;
    }
    const size_t limit = max_inputs_per_call_ > 0
                             ? std::min(inputs.size(), max_inputs_per_call_)
                             : inputs.size();
    for (size_t i = 0; i < limit; ++i) {
      FUZZTEST_CHECK_EQ(inputs[i].size(), 1);
      ++num_attempts_[inputs[i][0]];
      if (crashing_values_.contains(inputs[i][0])) {
        batch_result.num_outputs_read() = i;
        batch_result.exit_code() = EXIT_FAILURE;
        batch_result.failure_description() = failure_description_;
        return false;
      }
      batch_result.results()[i].mutable_features() = {
          feature_domains::kPCs.ConvertToMe(inputs[i][0])};
      ++num_executions_[inputs[i][0]];
    }
    batch_result.num_outputs_read() = limit;
    return true;
  }

  // Generates the 1-byte mutants 100, 101, ... (distinct from the seed {0}).
  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    std::vector<Mutant> mutants;
    mutants.reserve(num_mutants);
    for (size_t i = 0; i < num_mutants; ++i) {
      mutants.push_back({/*data=*/{static_cast<uint8_t>(next_value_++)},
                         Mutant::kOriginNone});
    }
    return mutants;
  }

  const absl::flat_hash_map<uint8_t, int>& num_executions() const {
    return num_executions_;
  }
  const absl::flat_hash_map<uint8_t, int>& num_attempts() const {
    return num_attempts_;
  }
  int execute_calls() const { return execute_calls_; }
  const std::vector<std::vector<uint8_t>>& execute_batches() const {
    return execute_batches_;
  }
  std::optional<uint8_t> first_batch_first_input() const {
    return first_batch_first_input_;
  }
  const absl::flat_hash_map<std::string, std::vector<std::vector<uint8_t>>>&
  extra_binary_batches() const {
    return extra_binary_batches_;
  }

 private:
  absl::flat_hash_set<uint8_t> crashing_values_;
  size_t max_inputs_per_call_;
  std::string failure_description_;
  std::optional<size_t> crash_first_batch_at_;
  bool zero_outputs_first_call_;
  absl::flat_hash_map<uint8_t, int> num_executions_;
  absl::flat_hash_map<uint8_t, int> num_attempts_;
  std::vector<std::vector<uint8_t>> execute_batches_;
  std::optional<uint8_t> first_batch_first_input_;
  absl::flat_hash_map<std::string, std::vector<std::vector<uint8_t>>>
      extra_binary_batches_;
  int execute_calls_ = 0;
  size_t next_value_ = 100;
  StopCondition internal_stop_condition_;
};

// Reads all raw (hash, features) records from `features_path` without
// deduplicating, so tests can assert that every input is persisted once.
std::vector<std::pair<std::string, FeatureVec>> ReadAllFeatureRecords(
    std::string_view features_path) {
  std::vector<std::pair<std::string, FeatureVec>> records;
  auto reader = DefaultBlobFileReaderFactory();
  FUZZTEST_CHECK_OK(reader->Open(features_path));
  ByteSpan blob;
  while (reader->Read(blob).ok()) {
    FeatureVec features;
    std::string hash = UnpackFeaturesAndHash(blob, &features);
    records.emplace_back(std::move(hash), std::move(features));
  }
  return records;
}

Environment ReplayTailEnv(std::string_view workdir, size_t num_inputs = 10,
                          size_t batch_size = 10) {
  Environment env;
  env.log_level = 0;
  env.workdir = workdir;
  env.batch_size = batch_size;
  env.require_pc_table = false;
  env.exit_on_crash = false;
  env.fuzztest_only_replay = true;
  env.load_shards_only = true;
  // Only re-execute the suspect when reporting a crash, so that the counts
  // below reflect the batch executions.
  env.batch_triage_suspect_only = true;
  auto corpus_writer = DefaultBlobFileWriterFactory(env.riegeli);
  FUZZTEST_CHECK_OK(
      corpus_writer->Open(WorkDir(env).CorpusFilePaths().Shard(0), "w"));
  for (size_t i = 0; i < num_inputs; ++i) {
    FUZZTEST_CHECK_OK(
        corpus_writer->Write(ByteArray{static_cast<uint8_t>(100 + i)}));
  }
  FUZZTEST_CHECK_OK(corpus_writer->Close());
  return env;
}

TEST(Centipede, ReplayReRunsTheTailOfAFailedBatch) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  FakeTailRerunCallbacks fake(env, /*crashing=*/{103, 106});
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  // All 8 non-crashing inputs of the replayed shard (100..109 \ {103, 106}).
  EXPECT_THAT(fake.num_executions(),
              UnorderedElementsAre(Pair(100, 1), Pair(101, 1), Pair(102, 1),
                                   Pair(104, 1), Pair(105, 1), Pair(107, 1),
                                   Pair(108, 1), Pair(109, 1)));
  // Verify the processed-prefix feature-persistence loop records every input
  // exactly once (with real features for non-crashing inputs, including the
  // re-run tail, and empty features for crashing inputs).
  std::vector<std::pair<std::string, FeatureVec>> expected_features;
  for (uint8_t v = 100; v < 110; ++v) {
    FeatureVec fv;
    if (v != 103 && v != 106) {
      fv.push_back(feature_domains::kPCs.ConvertToMe(v));
    }
    expected_features.emplace_back(Hash(ByteArray{v}), std::move(fv));
  }
  EXPECT_THAT(ReadAllFeatureRecords(WorkDir(env).FeaturesFilePaths().Shard(0)),
              UnorderedElementsAreArray(expected_features));
  // Verify both crash reproducers are saved on disk.
  const std::filesystem::path crashes_dir =
      WorkDir(env).CrashReproducerDirPaths().Shard(0);
  for (uint8_t crashing_value : {uint8_t{103}, uint8_t{106}}) {
    const std::filesystem::path reproducer_path =
        crashes_dir / Hash(ByteArray{crashing_value});
    ASSERT_TRUE(std::filesystem::exists(reproducer_path)) << reproducer_path;
    ByteArray reproducer_bytes;
    ReadFromLocalFile(reproducer_path.string(), reproducer_bytes);
    EXPECT_EQ(reproducer_bytes, (ByteArray{crashing_value}));
  }
}

TEST(Centipede,
     ReplaySlidingWindowRefillsAcrossBatchBoundariesAndConsecutiveCrashes) {
  TempDir temp_dir{test_info_->name()};
  constexpr size_t kNumInputs = 12;
  constexpr size_t kBatchSize = 5;
  Environment env =
      ReplayTailEnv(temp_dir.path().string(), kNumInputs, kBatchSize);
  // ReadShard iterates inputs in lexicographical Hash() order. Sort 100..111
  // by Hash() so we can place two consecutive crashes at indices 2 and 3.
  std::vector<uint8_t> ordered_inputs;
  ordered_inputs.reserve(kNumInputs);
  for (size_t i = 0; i < kNumInputs; ++i) {
    ordered_inputs.push_back(static_cast<uint8_t>(100 + i));
  }
  std::sort(ordered_inputs.begin(), ordered_inputs.end(),
            [](uint8_t a, uint8_t b) {
              return Hash(ByteArray{a}) < Hash(ByteArray{b});
            });
  const uint8_t crash_a = ordered_inputs[2];
  const uint8_t crash_b = ordered_inputs[3];

  FakeTailRerunCallbacks fake(env, /*crashing=*/{crash_a, crash_b});
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);

  // Batch 1: [0..4] crashes at 2 (processed = 3) -> triage [2].
  // Batch 2: refilled sliding window [3..7] across the initial batch boundary
  //          immediately crashes at 3 (processed = 1) -> triage [3].
  // Batch 3: refilled sliding window [4..8] succeeds (processed = 5).
  // Batch 4: remaining [9..11] succeeds (processed = 3).
  EXPECT_THAT(
      fake.execute_batches(),
      ElementsAre(
          ElementsAre(ordered_inputs[0], ordered_inputs[1], ordered_inputs[2],
                      ordered_inputs[3], ordered_inputs[4]),
          ElementsAre(crash_a),
          ElementsAre(ordered_inputs[3], ordered_inputs[4], ordered_inputs[5],
                      ordered_inputs[6], ordered_inputs[7]),
          ElementsAre(crash_b),
          ElementsAre(ordered_inputs[4], ordered_inputs[5], ordered_inputs[6],
                      ordered_inputs[7], ordered_inputs[8]),
          ElementsAre(ordered_inputs[9], ordered_inputs[10],
                      ordered_inputs[11])));

  std::vector<std::pair<uint8_t, int>> expected_executions;
  std::vector<std::pair<std::string, FeatureVec>> expected_features;
  for (uint8_t v : ordered_inputs) {
    FeatureVec fv;
    if (v != crash_a && v != crash_b) {
      expected_executions.emplace_back(v, 1);
      fv.push_back(feature_domains::kPCs.ConvertToMe(v));
    }
    expected_features.emplace_back(Hash(ByteArray{v}), std::move(fv));
  }
  EXPECT_THAT(fake.num_executions(),
              UnorderedElementsAreArray(expected_executions));
  EXPECT_THAT(ReadAllFeatureRecords(WorkDir(env).FeaturesFilePaths().Shard(0)),
              UnorderedElementsAreArray(expected_features));
  const std::filesystem::path crashes_dir =
      WorkDir(env).CrashReproducerDirPaths().Shard(0);
  for (uint8_t crashing_value : {crash_a, crash_b}) {
    const std::filesystem::path reproducer_path =
        crashes_dir / Hash(ByteArray{crashing_value});
    ASSERT_TRUE(std::filesystem::exists(reproducer_path)) << reproducer_path;
    ByteArray reproducer_bytes;
    ReadFromLocalFile(reproducer_path.string(), reproducer_bytes);
    EXPECT_EQ(reproducer_bytes, (ByteArray{crashing_value}));
  }
}

TEST(Centipede, ReplayCrashOnFinalElementDoesNotIssueEmptyTailBatch) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  FakeTailRerunCallbacks fake(env, /*crashing=*/{}, /*max_inputs_per_call=*/0,
                              "crash", /*crash_first_batch_at=*/9);
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  // 1 replay batch (10 inputs) + 1 suspect triage = 2 Execute calls
  // (no empty tail batch after the final element).
  EXPECT_EQ(fake.execute_calls(), 2);
  EXPECT_EQ(fake.num_executions().size(), 9);
}

TEST(Centipede, ReplayReRunsTruncatedSubBatches) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  FakeTailRerunCallbacks fake(env, /*crashing=*/{},
                              /*max_inputs_per_call=*/4);
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  // 3 batches (4 + 4 + 2) for 100..109 = 3 calls.
  EXPECT_EQ(fake.execute_calls(), 3);
  EXPECT_THAT(fake.num_executions(),
              UnorderedElementsAre(Pair(100, 1), Pair(101, 1), Pair(102, 1),
                                   Pair(103, 1), Pair(104, 1), Pair(105, 1),
                                   Pair(106, 1), Pair(107, 1), Pair(108, 1),
                                   Pair(109, 1)));
}

TEST(Centipede, ReplayReRunsTailOnPerBatchTimeout) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  FakeTailRerunCallbacks fake(env, /*crashing=*/{},
                              /*max_inputs_per_call=*/0,
                              std::string(kExecutionFailurePerBatchTimeout),
                              /*crash_first_batch_at=*/2);
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  // 1 initial batch (fails at index 2, no suspect triage for per-batch timeout)
  // + 1 tail batch for the remaining 7 inputs = 2 Execute calls.
  EXPECT_EQ(fake.execute_calls(), 2);
  // The 2 inputs before the per-batch timeout and the 7 inputs after the
  // skipped in-flight input all ran.
  EXPECT_EQ(fake.num_executions().size(), 9);
}

TEST(Centipede, ReplayZeroOutputsOnFailureAdvancesAndReRunsTail) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  FakeTailRerunCallbacks fake(env, /*crashing=*/{}, /*max_inputs_per_call=*/0,
                              "crash", /*crash_first_batch_at=*/0);
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  // 1 initial batch (fails at index 0, num_outputs_read == 0) + 1 suspect
  // triage + 1 tail batch (9 inputs) = 3 Execute calls.
  EXPECT_EQ(fake.execute_calls(), 3);
  EXPECT_EQ(fake.num_executions().size(), 9);
}

TEST(Centipede, ReplayZeroOutputsOnSuccessAdvancesAndReRunsTail) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  FakeTailRerunCallbacks fake(env, /*crashing=*/{}, /*max_inputs_per_call=*/0,
                              "crash", /*crash_first_batch_at=*/std::nullopt,
                              /*zero_outputs_first_call=*/true);
  NonOwningCallbacksFactory factory(fake);
  testing::internal::CaptureStderr();
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  const std::string stderr_output = testing::internal::GetCapturedStderr();
  // 1 initial batch (0 outputs, advances by 1) + 1 tail batch (9 inputs) = 2
  // Execute calls.
  EXPECT_EQ(fake.execute_calls(), 2);
  EXPECT_EQ(fake.num_executions().size(), 9);
  ASSERT_TRUE(fake.first_batch_first_input().has_value());
  EXPECT_THAT(stderr_output,
              AllOf(HasSubstr("Skipping input " +
                              Hash(ByteArray{*fake.first_batch_first_input()})),
                    HasSubstr("shmem_size_mb")));
}

TEST(Centipede, ReplayReRunsTailOnIgnoredFailureWithoutDoubleExecution) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  FakeTailRerunCallbacks fake(env, /*crashing=*/{103},
                              /*max_inputs_per_call=*/0,
                              "IGNORED FAILURE: ignored on purpose");
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  // 1 initial batch (fails at index 3 with an ignored failure, no suspect
  // triage) + 1 tail batch for the remaining 6 inputs = 2 Execute calls.
  EXPECT_EQ(fake.execute_calls(), 2);
  // Input 103 is attempted once (skipped on the tail rerun), and all 9 other
  // inputs succeed once.
  EXPECT_THAT(fake.num_attempts(),
              UnorderedElementsAre(Pair(100, 1), Pair(101, 1), Pair(102, 1),
                                   Pair(103, 1), Pair(104, 1), Pair(105, 1),
                                   Pair(106, 1), Pair(107, 1), Pair(108, 1),
                                   Pair(109, 1)));
  EXPECT_THAT(fake.num_executions(),
              UnorderedElementsAre(Pair(100, 1), Pair(101, 1), Pair(102, 1),
                                   Pair(104, 1), Pair(105, 1), Pair(106, 1),
                                   Pair(107, 1), Pair(108, 1), Pair(109, 1)));
}

TEST(Centipede, ReplayDoesNotReRunTailWithExitOnCrash) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  env.exit_on_crash = true;
  FakeTailRerunCallbacks fake(env, /*crashing=*/{}, /*max_inputs_per_call=*/0,
                              "crash", /*crash_first_batch_at=*/3);
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_FAILURE);
  EXPECT_EQ(fake.execute_calls(), 2);
  EXPECT_EQ(fake.num_executions().size(), 3);
}

TEST(Centipede, ReplayExtraBinariesRunOnlyProcessedPrefixOnFailure) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  env.binary = "main";
  env.extra_binaries = {"extra"};
  FakeTailRerunCallbacks fake(env, /*crashing=*/{}, /*max_inputs_per_call=*/0,
                              "crash", /*crash_first_batch_at=*/3);
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  EXPECT_EQ(fake.num_executions().size(), 9);
  // Batch 1 crashes at index 3 (4 processed inputs); batch 2 runs the remaining
  // 6 inputs. `extra` receives only the processed prefix of each batch, so
  // every input runs once on `extra` without duplicating the tail.
  ASSERT_TRUE(fake.extra_binary_batches().contains("extra"));
  const auto& extra_batches = fake.extra_binary_batches().at("extra");
  EXPECT_THAT(extra_batches, ElementsAre(SizeIs(4), SizeIs(6)));
  std::vector<uint8_t> flattened;
  for (const auto& batch : extra_batches) {
    flattened.insert(flattened.end(), batch.begin(), batch.end());
  }
  EXPECT_THAT(flattened, UnorderedElementsAre(100, 101, 102, 103, 104, 105, 106,
                                              107, 108, 109));
}

TEST(Centipede, ReplayExtraBinariesRunOnlyProcessedPrefixOnTruncation) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  env.binary = "main";
  env.extra_binaries = {"extra"};
  FakeTailRerunCallbacks fake(env, /*crashing=*/{},
                              /*max_inputs_per_call=*/4);
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  ASSERT_TRUE(fake.extra_binary_batches().contains("extra"));
  const auto& extra_batches = fake.extra_binary_batches().at("extra");
  EXPECT_THAT(extra_batches, ElementsAre(SizeIs(4), SizeIs(4), SizeIs(2)));
  std::vector<uint8_t> flattened;
  for (const auto& batch : extra_batches) {
    flattened.insert(flattened.end(), batch.begin(), batch.end());
  }
  EXPECT_THAT(flattened, UnorderedElementsAre(100, 101, 102, 103, 104, 105, 106,
                                              107, 108, 109));
}

TEST(Centipede, FuzzingCorpusRerunReRunsTheTailOfAFailedBatch) {
  TempDir temp_dir{test_info_->name()};
  Environment env = ReplayTailEnv(temp_dir.path().string());
  env.fuzztest_only_replay = false;
  env.load_shards_only = false;
  env.num_runs = 0;
  FakeTailRerunCallbacks fake(env, /*crashing=*/{103, 106});
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  // All 8 non-crashing inputs of the existing corpus shard plus default seed 0.
  EXPECT_THAT(fake.num_executions(),
              UnorderedElementsAre(Pair(0, 1), Pair(100, 1), Pair(101, 1),
                                   Pair(102, 1), Pair(104, 1), Pair(105, 1),
                                   Pair(107, 1), Pair(108, 1), Pair(109, 1)));
}

TEST(Centipede, FuzzingDoesNotReRunTheTailOfAFailedBatch) {
  TempDir temp_dir{test_info_->name()};
  Environment env;
  env.log_level = 0;
  env.workdir = temp_dir.path().string();
  env.batch_size = 10;
  env.num_runs = 10;
  env.require_pc_table = false;
  env.exit_on_crash = false;
  env.fuzztest_only_replay = false;
  env.batch_triage_suspect_only = true;
  FakeTailRerunCallbacks fake(env, /*crashing=*/{103, 106});
  NonOwningCallbacksFactory factory(fake);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  EXPECT_THAT(fake.num_executions(),
              UnorderedElementsAre(Pair(0, 1), Pair(100, 1), Pair(101, 1),
                                   Pair(102, 1)));
}

class SetupFailureCallbacks : public CentipedeCallbacks {
 public:
  explicit SetupFailureCallbacks(const Environment& env)
      : CentipedeCallbacks(env, internal_stop_condition_) {}

  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    ++execute_count_;
    batch_result.ClearAndResize(inputs.size());
    batch_result.num_outputs_read() = inputs.size();
    batch_result.exit_code() = EXIT_FAILURE;
    batch_result.failure_description() = "SETUP FAILURE: something went wrong";
    return false;
  }

  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    return {num_mutants, {/*data=*/{0}, Mutant::kOriginNone}};
  }

  int execute_count() const { return execute_count_; }

 private:
  int execute_count_ = 0;
  StopCondition internal_stop_condition_;
};

TEST(Centipede, ReturnsFailureOnSetupFailure) {
  TempDir temp_dir{test_info_->name()};
  Environment env;
  env.log_level = 0;  // Disable most of the logging in the test.
  env.workdir = temp_dir.path().string();
  env.batch_size = 7;            // Just some small number.
  env.require_pc_table = false;  // No PC table here.
  SetupFailureCallbacks mock(env);
  NonOwningCallbacksFactory factory(mock);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_FAILURE);
  EXPECT_EQ(mock.execute_count(), 1);
}

class SkippedTestCallbacks : public CentipedeCallbacks {
 public:
  explicit SkippedTestCallbacks(const Environment& env)
      : CentipedeCallbacks(env, internal_stop_condition_) {}

  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    ++execute_count_;
    batch_result.ClearAndResize(inputs.size());
    batch_result.num_outputs_read() = inputs.size();
    batch_result.exit_code() = EXIT_FAILURE;
    batch_result.failure_description() =
        "SKIPPED TEST: test skipped on purpose";
    return false;
  }

  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    return {num_mutants, {/*data=*/{0}, Mutant::kOriginNone}};
  }

  int execute_count() const { return execute_count_; }

 private:
  int execute_count_ = 0;
  StopCondition internal_stop_condition_;
};

TEST(Centipede, ReturnsSuccessOnSkippedTest) {
  TempDir temp_dir{test_info_->name()};
  Environment env;
  env.log_level = 0;  // Disable most of the logging in the test.
  env.workdir = temp_dir.path().string();
  env.batch_size = 7;            // Just some small number.
  env.require_pc_table = false;  // No PC table here.
  SkippedTestCallbacks mock(env);
  NonOwningCallbacksFactory factory(mock);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  EXPECT_EQ(mock.execute_count(), 1);
}

class IgnoredFailureCallbacks : public CentipedeCallbacks {
 public:
  explicit IgnoredFailureCallbacks(const Environment& env)
      : CentipedeCallbacks(env, internal_stop_condition_) {}

  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    ++execute_count_;
    batch_result.ClearAndResize(inputs.size());
    batch_result.num_outputs_read() = inputs.size();
    batch_result.exit_code() = EXIT_FAILURE;
    batch_result.failure_description() =
        "IGNORED FAILURE: failure ignored on purpose";
    return false;
  }

  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    return {num_mutants, {/*data=*/{0}, Mutant::kOriginNone}};
  }

  int execute_count() const { return execute_count_; }

 private:
  int execute_count_ = 0;
  StopCondition internal_stop_condition_;
};

TEST(Centipede, KeepsRunningAndReturnsSuccessWithIgnoredFailures) {
  TempDir temp_dir{test_info_->name()};
  Environment env;
  env.log_level = 0;  // Disable most of the logging in the test.
  env.workdir = temp_dir.path().string();
  env.batch_size = 7;  // Just some small number.
  env.num_runs = 100;
  env.require_pc_table = false;  // No PC table here.
  env.exit_on_crash = true;
  IgnoredFailureCallbacks mock(env);
  NonOwningCallbacksFactory factory(mock);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  EXPECT_GE(mock.execute_count(), 2);
}

// A mock for CentipedeCallbacks to test input reduction.
class CentipedeMockForInputReduction : public CentipedeCallbacks {
 public:
  CentipedeMockForInputReduction(const Environment& env)
      : CentipedeCallbacks(env, internal_stop_condition_) {}
  // Doesn't execute anything
  // Sets `batch_result.results()` based on the first 4 bits of `inputs`:
  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    batch_result.results().clear();
    for (auto& input : inputs) {
      FeatureVec features;
      FUZZTEST_CHECK(!input.empty());
      features.push_back(feature_domains::kPCs.ConvertToMe(input[0] % 16));
      batch_result.results().emplace_back(ExecutionResult{features});
    }
    batch_result.num_outputs_read() = inputs.size();
    return true;
  }

  // Use unminimized inputs as seeds.
  size_t GetSeeds(size_t num_seeds, std::vector<ByteArray>& seeds) override {
    seeds.resize(num_seeds);
    for (size_t i = 0; i < num_seeds; ++i) {
      seeds[i] = {static_cast<uint8_t>(i), static_cast<uint8_t>(i)};
    }
    return num_seeds;
  }

 private:
  StopCondition internal_stop_condition_;
};

TEST(Centipede, DoesNotReduceInputWhenTheOptionIsUnset) {
  TempCorpusDir tmp_dir{test_info_->name()};
  Environment env;
  env.workdir = tmp_dir.path().string();
  env.num_runs = 1000000;  // Should be enough
  env.batch_size = 7;      // Just some small number.
  env.require_pc_table = false;
  env.reduce_inputs = false;
  CentipedeMockForInputReduction mock(env);
  NonOwningCallbacksFactory factory(mock);
  // Match the corpus size logging.
  EXPECT_EXIT(
      [&] {
        CentipedeMain(env, factory);
        std::exit(0);
      }(),
      ExitedWithCode(0),
      ContainsRegex("end-fuzz: ft: 16 cov: 16 corp: 16/16 max/avg: "
                    "([2-9]|1[0-9])[0-9]*/"));
}

TEST(Centipede, ReducesInputWhenTheOptionIsSet) {
  TempCorpusDir tmp_dir{test_info_->name()};
  Environment env;
  env.workdir = tmp_dir.path().string();
  env.num_runs = 1000000;  // Should be enough
  env.batch_size = 7;      // Just some small number.
  env.require_pc_table = false;
  env.reduce_inputs = true;
  CentipedeMockForInputReduction mock(env);
  NonOwningCallbacksFactory factory(mock);
  // Match the corpus size logging at the end to see the max size of corpus
  // inputs is 1.
  EXPECT_EXIT(
      [&] {
        CentipedeMain(env, factory);
        std::exit(0);
      }(),
      ExitedWithCode(0),
      HasSubstr("end-fuzz: ft: 16 cov: 16 corp: 16/16 max/avg: 1/1"));
}

TEST_F(CentipedeWithTemporaryLocalDir, UsesProvidedCustomMutator) {
  Environment env;
  env.binary = GetDataDependencyFilepath(
                   "centipede/testing/fuzz_target_with_custom_mutator")
                   .string();
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  const std::vector<ByteArray> inputs = {{99}};
  const std::vector<Mutant> mutants =
      callbacks.Mutate(GetMutationInputRefsFromDataInputs(inputs), 5);

  // The custom mutator just duplicates the original inputs as mutants.
  EXPECT_EQ(GetDataFromMutants(mutants),
            (std::vector<ByteArray>{{99}, {99}, {99}, {99}, {99}}));
}

TEST_F(CentipedeWithTemporaryLocalDir, FailsOnMisbehavingCustomMutator) {
  Environment env;
  env.binary =
      absl::StrCat(GetDataDependencyFilepath(
                       "centipede/testing/fuzz_target_with_custom_mutator")
                       .string(),
                   " --simulate_failure");
  StopCondition stop_condition;
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  const std::vector<ByteArray> inputs = {{1}, {2}, {3}, {4}, {5}, {6}};
  EXPECT_THAT(callbacks.Mutate(GetMutationInputRefsFromDataInputs(inputs),
                               inputs.size()),
              IsEmpty());
  StopCondition::StopRequest stop_request;
  EXPECT_TRUE(stop_condition.StopRequested(&stop_request));
  EXPECT_EQ(stop_request.exit_code, EXIT_FAILURE);
}

TEST_F(CentipedeWithTemporaryLocalDir,
       FallsBackToBuiltInMutatorWhenCustomMutatorNotProvided) {
  Environment env;
  env.binary =
      GetDataDependencyFilepath("centipede/testing/abort_fuzz_target").string();
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  const std::vector<ByteArray> inputs = {{1}, {2}, {3}, {4}, {5}, {6}};
  const std::vector<Mutant> mutants = callbacks.Mutate(
      GetMutationInputRefsFromDataInputs(inputs), inputs.size());

  // The built-in mutator performs non-trivial mutations.
  EXPECT_EQ(inputs.size(), mutants.size());
  EXPECT_NE(inputs, GetDataFromMutants(mutants));
}

TEST_F(CentipedeWithTemporaryLocalDir,
       GetsSeedViaExternalBinaryStopsAfterStopTime) {
  Environment env;
  env.binary = "sleep 100";
  StopCondition stop_condition;
  CentipedeDefaultCallbacks callbacks(env, stop_condition);
  const auto start = absl::Now();
  stop_condition.SetStopTime(start + absl::Seconds(3));
  std::vector<ByteArray> seeds;
  callbacks.GetSeeds(/*num_seeds=*/1, seeds);
  // Give it some slack to stop in 5s.
  EXPECT_LE(absl::Now() - start, absl::Seconds(5));
}

TEST_F(CentipedeWithTemporaryLocalDir, HangingFuzzTargetExitsAfterTimeout) {
  Environment env;
  env.binary =
      GetDataDependencyFilepath("centipede/testing/hanging_fuzz_target")
          .string();
  BatchResult batch_result;
  const std::vector<ByteArray> inputs = {{0}};
  CentipedeDefaultCallbacks callbacks(env, stop_condition);

  env.timeout_per_batch = 1;
  env.fork_server = false;

  // Test that the process does not get stuck and exits promptly.
  const ByteArray input = {0};
  EXPECT_FALSE(callbacks.Execute(env.binary, {input}, batch_result));
}

TEST_F(CentipedeWithTemporaryLocalDir, ExecuteEndsAfterCustomFailure) {
  Environment env;
  env.binary =
      GetDataDependencyFilepath("centipede/testing/test_fuzz_target").string();
  CentipedeDefaultCallbacks callbacks(env, stop_condition);
  BatchResult result;
  std::vector<ByteArray> inputs = {
      {'c', 'u', 's', 't', 'o', 'm'},
      {'c', 'u', 's', 't', 'o', 'm'},
  };
  EXPECT_FALSE(callbacks.Execute(env.binary, AsByteSpans(inputs), result));
  EXPECT_THAT(result.failure_description(), HasSubstr("custom 0"));
  EXPECT_THAT(result.log(), AllOf(HasSubstr("custom failure 0"),
                                  Not(HasSubstr("custom failure 1"))));
  EXPECT_FALSE(callbacks.Execute(env.binary, AsByteSpans(inputs), result));
  EXPECT_THAT(result.failure_description(), HasSubstr("custom 1"));
  EXPECT_THAT(result.log(), AllOf(HasSubstr("custom failure 1"),
                                  Not(HasSubstr("custom failure 2"))));
}

TEST_F(CentipedeWithTemporaryLocalDir, ToleratesAsyncFailureInMutation) {
  Environment env;
  env.binary =
      GetDataDependencyFilepath("centipede/testing/async_failing_target")
          .string();
  StopCondition stop_condition;
  CentipedeDefaultCallbacks callbacks(env, stop_condition);
  BatchResult result;
  std::vector<ByteArray> inputs = {
      {'s', 'o', 'm', 'e'},
  };
  EXPECT_TRUE(callbacks.Execute(env.binary, AsByteSpans(inputs), result));
  // Match the error log to check for retrying mutation.
  EXPECT_DEATH(
      [&] {
        callbacks.Mutate(GetMutationInputRefsFromDataInputs(inputs),
                         inputs.size());
        FUZZTEST_LOG(INFO) << "Mutate() succeeded";
        std::_Exit(EXIT_FAILURE);
      }(),
      AllOf(HasSubstr("Test binary failed to mutate inputs - cleaning up and "
                      "trying again."),
            HasSubstr("Mutate() succeeded")));
}

TEST_F(CentipedeWithTemporaryLocalDir, CentipedeMainWritesStopReason) {
  TempCorpusDir tmp_dir{test_info_->name()};
  Environment env;
  env.workdir = tmp_dir.path() / "workdir";
  env.binary =
      absl::StrCat(GetDataDependencyFilepath(
                       "centipede/testing/fuzz_target_with_custom_mutator")
                       .c_str(),
                   " --simulate_failure");
  env.stop_reason_file = tmp_dir.path() / "stop_reason";
  env.populate_binary_info = false;
  fuzztest::internal::DefaultCallbacksFactory<
      fuzztest::internal::CentipedeDefaultCallbacks>
      callbacks;
  const int ret = CentipedeMain(env, callbacks);
  EXPECT_EQ(ret, EXIT_FAILURE);
  std::string stop_reason_file_content;
  ReadFromLocalFile(env.stop_reason_file, stop_reason_file_content);
  EXPECT_THAT(stop_reason_file_content, HasSubstr("failed to mutate"));
}

TEST_F(CentipedeWithTemporaryLocalDir, EngineWorksInWorkerMode) {
  TempCorpusDir tmp_dir{test_info_->name()};
  Environment env;
  env.workdir = tmp_dir.path().string();
  env.binary = GetDataDependencyFilepath(
                   "centipede/testing/test_binary_for_engine_testing")
                   .string();
  env.test_name = "some_test";
  env.populate_binary_info = false;
  env.fork_server = true;
  env.persistent_mode = true;
  env.exit_on_crash = true;
  env.stop_at = absl::Now() + absl::Seconds(10);
  fuzztest::internal::DefaultCallbacksFactory<
      fuzztest::internal::CentipedeDefaultCallbacks>
      callbacks;
  EXPECT_DEATH([&] { std::exit(CentipedeMain(env, callbacks)); }(),
               ContainsRegex("Failure *: some_failure_description"));
}

TEST_F(CentipedeWithTemporaryLocalDir, EngineWorksInStandaloneMode) {
  const std::string test_binary_path = GetDataDependencyFilepath(
      "centipede/testing/test_binary_for_engine_testing");
  // Create a temporary dir and enter it for running the test binary, because
  // the test binary uses CWD as the engine workdir.
  TempCorpusDir tmp_dir{test_info_->name()};
  const auto test_command =
      absl::StrCat("cd ", tmp_dir.path().string(), " && ", test_binary_path);
  EXPECT_DEATH(
      [&] {
        const int status = std::system(test_command.c_str());
        std::exit(WEXITSTATUS(status));
      }(),
      ContainsRegex("Failure *: some_failure_description"));
}

// Callbacks that attach per-input metadata during Execute and record the
// metadata passed to Mutate and Execute.
class InputMetadataCallbacks : public CentipedeCallbacks {
 public:
  explicit InputMetadataCallbacks(const Environment& env)
      : CentipedeCallbacks(env, internal_stop_condition_) {}

  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    batch_result.ClearAndResize(inputs.size());
    for (size_t i = 0; i < inputs.size(); ++i) {
      const ByteArray input(inputs[i].begin(), inputs[i].end());
      const ByteArray in_meta =
          i < metadata.size()
              ? ByteArray(metadata[i].begin(), metadata[i].end())
              : ByteArray{};
      received_metadata_.emplace_back(input, in_meta);

      if (crash_input_.has_value() && input == *crash_input_ &&
          (!crash_requires_metadata_.has_value() ||
           in_meta == *crash_requires_metadata_)) {
        batch_result.exit_code() = EXIT_FAILURE;
        batch_result.failure_description() = "metadata-triggered crash";
        batch_result.failure_signature() = "meta_crash_sig";
        return false;
      }

      auto& res = batch_result.results()[i];
      if (!input.empty()) {
        res.mutable_features().push_back(feature_domains::kPCs.ConvertToMe(
            constant_feature_ ? 1 : input[0]));
      }
      if (emit_metadata_) {
        res.metadata() = ByteArray{'m', input.empty() ? uint8_t{0} : input[0]};
      }
      batch_result.num_outputs_read() = i + 1;
    }
    return true;
  }

  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    for (const auto& input : inputs) {
      const ByteArray data(input.data.begin(), input.data.end());
      if (input.metadata != nullptr && !input.metadata->empty()) {
        mutated_metadata_[data] = *input.metadata;
      } else {
        mutated_empty_metadata_.insert(data);
      }
    }
    std::vector<Mutant> mutants;
    mutants.reserve(num_mutants);
    for (size_t i = 0; i < num_mutants; ++i) {
      ++next_mutant_;
      mutants.push_back({{next_mutant_}, Mutant::kOriginNone});
    }
    return mutants;
  }

  bool emit_metadata_ = true;
  bool constant_feature_ = false;
  std::optional<ByteArray> crash_input_;
  std::optional<ByteArray> crash_requires_metadata_;
  std::vector<std::pair<ByteArray, ByteArray>> received_metadata_;
  absl::flat_hash_map<ByteArray, ByteArray> mutated_metadata_;
  absl::flat_hash_set<ByteArray> mutated_empty_metadata_;

 private:
  uint8_t next_mutant_ = 0;
  StopCondition internal_stop_condition_;
};

TEST(Centipede, PersistsAndReloadsInputMetadataAcrossRuns) {
  TempDir tmp_dir{test_info_->name()};
  Environment env;
  env.log_level = 0;
  env.workdir = tmp_dir.path();
  env.num_runs = 4;
  env.batch_size = 2;
  env.require_pc_table = false;

  {
    InputMetadataCallbacks callbacks(env);
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  }

  // Verify input-metadata.000000 was persisted in workdir.
  const auto persisted = ReadInputMetadataFromDir(env.workdir);
  EXPECT_THAT(persisted,
              IsSupersetOf({Pair(Hash(ByteArray{0}), ByteArray{'m', 0}),
                            Pair(Hash(ByteArray{1}), ByteArray{'m', 1}),
                            Pair(Hash(ByteArray{2}), ByteArray{'m', 2})}));

  // Resume from the same workdir and verify reloaded metadata reaches Mutate().
  {
    env.num_runs = 2;
    InputMetadataCallbacks callbacks(env);
    callbacks.emit_metadata_ = false;
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
    EXPECT_FALSE(callbacks.mutated_metadata_.empty());
    for (const auto& [input, meta] : callbacks.mutated_metadata_) {
      ASSERT_EQ(input.size(), 1);
      EXPECT_EQ(meta, (ByteArray{'m', input[0]}));
    }
  }
}

TEST(Centipede, RerunPersistsMetadataAndForwardsReadOnlyMetadata) {
  TempDir record_dir{test_info_->name(), "record"};
  TempDir replay_dir{test_info_->name(), "replay"};

  auto write_corpus_shard = [](std::string_view workdir_path) {
    const WorkDir wd{workdir_path, "", "", 0};
    auto writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(writer->Open(wd.CorpusFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(writer->Write(ByteArray{1}));
    FUZZTEST_CHECK_OK(writer->Write(ByteArray{2}));
    FUZZTEST_CHECK_OK(writer->Write(ByteArray{3}));
    FUZZTEST_CHECK_OK(writer->Close());
  };

  // Phase 1: Rerun with {2} crashing mid-batch. Verify metadata is persisted
  // for completing inputs {1} and {3}, and NOT for crashing input {2}.
  write_corpus_shard(record_dir.path().c_str());
  {
    Environment env;
    env.log_level = 0;
    env.workdir = record_dir.path();
    env.load_shards_only = true;
    env.fuzztest_only_replay = true;
    env.batch_size = 3;
    env.require_pc_table = false;
    InputMetadataCallbacks callbacks(env);
    callbacks.crash_input_ = ByteArray{2};
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  }
  const auto recorded = ReadInputMetadataFromDir(record_dir.path().c_str());
  EXPECT_THAT(recorded, UnorderedElementsAre(
                            Pair(Hash(ByteArray{1}), ByteArray{'m', 1}),
                            Pair(Hash(ByteArray{3}), ByteArray{'m', 3})));

  // Phase 2: Replay from a separate workdir with read_only_input_metadata_dir
  // pointing to record_dir. Input {3} crashes ONLY when it receives its
  // recorded metadata {'m', 3} (testing both batch execution and 1-by-1 crash
  // triage in ReportCrash).
  write_corpus_shard(replay_dir.path().c_str());
  {
    Environment env;
    env.log_level = 0;
    env.workdir = replay_dir.path();
    env.read_only_input_metadata_dir = record_dir.path();
    env.load_shards_only = true;
    env.fuzztest_only_replay = true;
    env.batch_size = 3;
    env.require_pc_table = false;
    InputMetadataCallbacks callbacks(env);
    callbacks.emit_metadata_ = false;
    callbacks.crash_input_ = ByteArray{3};
    callbacks.crash_requires_metadata_ = ByteArray{'m', 3};
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);

    // Batch run saw {1}->m1, {2}->empty, {3}->m3 (crashed), and 1-by-1 triage
    // re-ran {3} with m3.
    EXPECT_THAT(callbacks.received_metadata_,
                Contains(Pair(ByteArray{1}, ByteArray{'m', 1})));
    EXPECT_THAT(callbacks.received_metadata_,
                Contains(Pair(ByteArray{2}, ByteArray{})));
    EXPECT_GE(std::count(callbacks.received_metadata_.begin(),
                         callbacks.received_metadata_.end(),
                         std::make_pair(ByteArray{3}, ByteArray{'m', 3})),
              2);
  }

  // Verify the crash was saved (proving 1-by-1 triage reproduced the crash
  // with inbound metadata).
  const WorkDir replay_wd{replay_dir.path().c_str(), "", "", 0};
  EXPECT_TRUE(
      std::filesystem::exists(replay_wd.CrashReproducerDirPaths().Shard(0)));
  EXPECT_EQ(CountFilesInDir(replay_wd.CrashReproducerDirPaths().Shard(0)), 1);

  // Verify read_only_input_metadata_dir was not modified.
  EXPECT_EQ(ReadInputMetadataFromDir(record_dir.path().c_str()), recorded);
}

TEST(Centipede, LoadShardPreservesMetadataForDuplicateCorpusInputs) {
  TempDir tmp_dir{test_info_->name()};
  Environment env;
  env.log_level = 0;
  env.workdir = tmp_dir.path();
  env.num_runs = 20;
  env.batch_size = 2;
  env.mutate_batch_size = 10;
  env.seed = 1;
  env.require_pc_table = false;

  const WorkDir wd{env};
  const ByteArray dup_input = {42};
  const ByteArray expected_meta = {'m', 42};
  {
    auto corpus_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(corpus_writer->Open(wd.CorpusFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(corpus_writer->Write(dup_input));
    FUZZTEST_CHECK_OK(corpus_writer->Write(dup_input));
    FUZZTEST_CHECK_OK(corpus_writer->Close());

    std::filesystem::create_directories(
        std::filesystem::path(wd.FeaturesFilePaths().Shard(0)).parent_path());
    auto features_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        features_writer->Open(wd.FeaturesFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(features_writer->Write(PackFeaturesAndHash(
        dup_input, {feature_domains::kPCs.ConvertToMe(1)})));
    FUZZTEST_CHECK_OK(features_writer->Write(PackFeaturesAndHash(
        dup_input, {feature_domains::kPCs.ConvertToMe(2)})));
    FUZZTEST_CHECK_OK(features_writer->Close());

    auto metadata_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        metadata_writer->Open(wd.InputMetadataFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(metadata_writer->Write(
        PackInputMetadataAndHash(dup_input, expected_meta)));
    FUZZTEST_CHECK_OK(metadata_writer->Close());
  }

  InputMetadataCallbacks callbacks(env);
  callbacks.emit_metadata_ = false;
  NonOwningCallbacksFactory factory(callbacks);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  EXPECT_THAT(callbacks.mutated_metadata_,
              Contains(Pair(dup_input, expected_meta)));
  EXPECT_FALSE(callbacks.mutated_empty_metadata_.contains(dup_input));
}

TEST(Centipede, InputWildcardsWithReadOnlyInputMetadataFailsFast) {
  TempDir tmp_dir{test_info_->name()};
  Environment env;
  env.workdir = tmp_dir.path();
  env.has_input_wildcards = true;
  env.read_only_input_metadata_dir = tmp_dir.path();
  InputMetadataCallbacks callbacks(env);
  NonOwningCallbacksFactory factory(callbacks);
  EXPECT_DEATH(CentipedeMain(env, factory),
               "read_only_input_metadata_dir is not supported");
}

TEST(Centipede, RerunPersistsMetadataForInputsWithIdenticalFeatures) {
  TempDir tmp_dir{test_info_->name()};
  const WorkDir wd{tmp_dir.path().c_str(), "", "", 0};
  {
    auto writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(writer->Open(wd.CorpusFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(writer->Write(ByteArray{1}));
    FUZZTEST_CHECK_OK(writer->Write(ByteArray{2}));
    FUZZTEST_CHECK_OK(writer->Close());
  }

  Environment env;
  env.log_level = 0;
  env.workdir = tmp_dir.path();
  env.load_shards_only = true;
  env.fuzztest_only_replay = true;
  env.batch_size = 2;
  env.require_pc_table = false;
  InputMetadataCallbacks callbacks(env);
  callbacks.constant_feature_ = true;
  NonOwningCallbacksFactory factory(callbacks);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);

  // Both inputs share the exact same feature, so the second input does not gain
  // new coverage, yet Rerun must still persist metadata for both inputs.
  EXPECT_THAT(
      ReadInputMetadataFromDir(tmp_dir.path().c_str()),
      UnorderedElementsAre(Pair(Hash(ByteArray{1}), ByteArray{'m', 1}),
                           Pair(Hash(ByteArray{2}), ByteArray{'m', 2})));
}

TEST(Centipede,
     RerunPrefersWorkdirMetadataAndFuzzingDoesNotUseInitialMetadata) {
  TempDir readonly_dir{test_info_->name(), "readonly"};
  TempDir rerun_dir{test_info_->name(), "rerun"};
  TempDir fuzz_dir{test_info_->name(), "fuzz"};

  const ByteArray workdir_meta1 = {'w', '1'};
  const ByteArray readonly_meta1 = {'r', '1'};
  const ByteArray readonly_meta2 = {'r', '2'};

  {
    const WorkDir readonly_wd{readonly_dir.path().c_str(), "", "", 0};
    auto writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        writer->Open(readonly_wd.InputMetadataFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(
        writer->Write(PackInputMetadataAndHash(ByteArray{1}, readonly_meta1)));
    FUZZTEST_CHECK_OK(
        writer->Write(PackInputMetadataAndHash(ByteArray{2}, readonly_meta2)));
    FUZZTEST_CHECK_OK(writer->Close());
  }

  // Phase 1: Rerun with both workdir metadata (for {1}) and read-only metadata
  // (for {1} and {2}). Workdir metadata must take precedence for {1}, while {2}
  // falls back to read-only metadata.
  {
    const WorkDir rerun_wd{rerun_dir.path().c_str(), "", "", 0};
    auto corpus_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        corpus_writer->Open(rerun_wd.CorpusFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(corpus_writer->Write(ByteArray{1}));
    FUZZTEST_CHECK_OK(corpus_writer->Write(ByteArray{2}));
    FUZZTEST_CHECK_OK(corpus_writer->Close());

    auto meta_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        meta_writer->Open(rerun_wd.InputMetadataFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(meta_writer->Write(
        PackInputMetadataAndHash(ByteArray{1}, workdir_meta1)));
    FUZZTEST_CHECK_OK(meta_writer->Close());

    Environment env;
    env.log_level = 0;
    env.workdir = rerun_dir.path();
    env.read_only_input_metadata_dir = readonly_dir.path();
    env.load_shards_only = true;
    env.fuzztest_only_replay = true;
    env.batch_size = 2;
    env.require_pc_table = false;
    InputMetadataCallbacks callbacks(env);
    callbacks.emit_metadata_ = false;
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);

    EXPECT_THAT(callbacks.received_metadata_,
                UnorderedElementsAre(Pair(ByteArray{1}, workdir_meta1),
                                     Pair(ByteArray{2}, readonly_meta2)));
  }

  // Phase 2: Fresh fuzzing run with read_only_input_metadata_dir set. Newly
  // generated mutants ({1}, {2}) must NOT receive initial_input_metadata during
  // fuzzing execution.
  {
    Environment env;
    env.log_level = 0;
    env.workdir = fuzz_dir.path();
    env.read_only_input_metadata_dir = readonly_dir.path();
    env.num_runs = 2;
    env.batch_size = 2;
    env.require_pc_table = false;
    InputMetadataCallbacks callbacks(env);
    callbacks.emit_metadata_ = false;
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);

    EXPECT_THAT(callbacks.received_metadata_,
                Contains(Pair(ByteArray{1}, ByteArray{})));
    EXPECT_THAT(callbacks.received_metadata_,
                Contains(Pair(ByteArray{2}, ByteArray{})));
  }
}

TEST(Centipede, RerunDropsWorkdirMetadataWhenInputWildcardsSet) {
  TempDir tmp_dir{test_info_->name()};
  const WorkDir wd{tmp_dir.path().c_str(), "", "", 0};
  {
    auto corpus_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(corpus_writer->Open(wd.CorpusFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(corpus_writer->Write(ByteArray{1}));
    FUZZTEST_CHECK_OK(corpus_writer->Close());

    auto meta_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        meta_writer->Open(wd.InputMetadataFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(meta_writer->Write(
        PackInputMetadataAndHash(ByteArray{1}, ByteArray{'w', '1'})));
    FUZZTEST_CHECK_OK(meta_writer->Close());
  }

  Environment env;
  env.log_level = 0;
  env.workdir = tmp_dir.path();
  env.has_input_wildcards = true;
  env.load_shards_only = true;
  env.fuzztest_only_replay = true;
  env.batch_size = 1;
  env.require_pc_table = false;
  InputMetadataCallbacks callbacks(env);
  callbacks.emit_metadata_ = false;
  NonOwningCallbacksFactory factory(callbacks);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  EXPECT_THAT(callbacks.received_metadata_,
              UnorderedElementsAre(Pair(ByteArray{1}, ByteArray{})));
}

TEST(Centipede, MergeFromOtherCorpusPersistsInputMetadata) {
  TempDir source_dir{test_info_->name(), "source"};
  TempDir target_dir{test_info_->name(), "target"};
  const ByteArray source_input = {9};
  const ByteArray source_meta = {'s', '9'};

  // Populate source_dir with corpus, features, and input-metadata shards.
  {
    const WorkDir source_wd{source_dir.path().c_str(), "", "", 0};
    auto corpus_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        corpus_writer->Open(source_wd.CorpusFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(corpus_writer->Write(source_input));
    FUZZTEST_CHECK_OK(corpus_writer->Close());

    std::filesystem::create_directories(
        std::filesystem::path(source_wd.FeaturesFilePaths().Shard(0))
            .parent_path());
    auto features_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        features_writer->Open(source_wd.FeaturesFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(features_writer->Write(PackFeaturesAndHash(
        source_input, {feature_domains::kPCs.ConvertToMe(9)})));
    FUZZTEST_CHECK_OK(features_writer->Close());

    auto meta_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        meta_writer->Open(source_wd.InputMetadataFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(meta_writer->Write(
        PackInputMetadataAndHash(source_input, source_meta)));
    FUZZTEST_CHECK_OK(meta_writer->Close());
  }

  Environment env;
  env.log_level = 0;
  env.workdir = target_dir.path();
  env.merge_from = source_dir.path();
  env.num_runs = 0;
  env.require_pc_table = false;
  InputMetadataCallbacks callbacks(env);
  callbacks.emit_metadata_ = false;
  NonOwningCallbacksFactory factory(callbacks);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);

  EXPECT_THAT(ReadInputMetadataFromDir(target_dir.path().c_str()),
              Contains(Pair(Hash(source_input), source_meta)));
}

TEST(Centipede, RerunFallsBackToInboundMetadataInCorpus) {
  TempDir readonly_dir{test_info_->name(), "readonly"};
  TempDir work_dir{test_info_->name(), "work"};
  const ByteArray input = {5};
  const ByteArray inbound_meta = {'i', '5'};

  {
    const WorkDir readonly_wd{readonly_dir.path().c_str(), "", "", 0};
    auto writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        writer->Open(readonly_wd.InputMetadataFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(
        writer->Write(PackInputMetadataAndHash(input, inbound_meta)));
    FUZZTEST_CHECK_OK(writer->Close());
  }
  {
    const WorkDir work_wd{work_dir.path().c_str(), "", "", 0};
    auto writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(writer->Open(work_wd.CorpusFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(writer->Write(input));
    FUZZTEST_CHECK_OK(writer->Close());
  }

  Environment env;
  env.log_level = 0;
  env.workdir = work_dir.path();
  env.read_only_input_metadata_dir = readonly_dir.path();
  env.num_runs = 20;
  env.batch_size = 2;
  env.mutate_batch_size = 10;
  env.seed = 1;
  env.require_pc_table = false;
  InputMetadataCallbacks callbacks(env);
  callbacks.emit_metadata_ = false;
  NonOwningCallbacksFactory factory(callbacks);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);

  EXPECT_THAT(callbacks.mutated_metadata_, Contains(Pair(input, inbound_meta)));
  EXPECT_FALSE(callbacks.mutated_empty_metadata_.contains(input));
}

TEST(Centipede, SaveInputMetadataCopiesFromCallerWorkdirAndPreservesOnTimeout) {
  TempDir db_dir{test_info_->name(), "db"};
  TempDir caller_workdir{test_info_->name(), "workdir"};

  const std::filesystem::path test_db_dir =
      db_dir.path() / "bin_id" / "Suite.Test";
  const std::filesystem::path regression_dir = test_db_dir / "regression";
  std::filesystem::create_directories(regression_dir);
  const ByteArray seed_input1 = {7};
  const ByteArray seed_input2 = {8};
  WriteToLocalFile((regression_dir / "seed1").string(), seed_input1);
  WriteToLocalFile((regression_dir / "seed2").string(), seed_input2);

  Environment env;
  env.log_level = 0;
  env.binary = "fake_binary";
  // Include non-normalized path segments to verify shard matching uses
  // basenames rather than a raw prefix match against `env.workdir`.
  env.workdir = caller_workdir.path().string() + "/./";
  env.fuzztest_corpus_database = db_dir.path().string();
  env.fuzztest_binary_identifier = "bin_id";
  env.test_name = "Suite.Test";
  env.fuzztest_configuration = "(null)";
  env.fuzztest_time_limit_per_test = absl::Seconds(10);
  env.fuzztest_only_replay = true;
  env.fuzztest_save_input_metadata = true;
  env.load_shards_only = true;
  env.batch_size = 1;
  env.populate_binary_info = false;
  env.require_pc_table = false;

  {
    InputMetadataCallbacks callbacks(env);
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  }

  const std::filesystem::path saved_dir =
      db_dir.path() / "bin_id" / "input-metadata" / "Suite.Test";
  const auto expected_metadata =
      UnorderedElementsAre(Pair(Hash(seed_input1), ByteArray{'m', 7}),
                           Pair(Hash(seed_input2), ByteArray{'m', 8}));
  EXPECT_THAT(ReadInputMetadataFromDir(saved_dir.string()), expected_metadata);
  // Caller-supplied --workdir must keep its input-metadata shards (copied, not
  // renamed away).
  EXPECT_THAT(ReadInputMetadataFromDir(caller_workdir.path().string()),
              expected_metadata);

  // If a subsequent replay times out mid-way (after 1 of 2 inputs with
  // batch_size=1), Centipede must fail and preserve the prior complete baseline
  // in `saved_dir`.
  class TimeoutCallbacks : public InputMetadataCallbacks {
   public:
    TimeoutCallbacks(const Environment& env, StopCondition& stop_condition)
        : InputMetadataCallbacks(env),
          external_stop_condition_(stop_condition) {}

    bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
                 absl::Span<const ByteSpan> metadata,
                 BatchResult& batch_result) override {
      external_stop_condition_.SetStopTime(absl::InfinitePast());
      return InputMetadataCallbacks::Execute(binary, inputs, metadata,
                                             batch_result);
    }

   private:
    StopCondition& external_stop_condition_;
  };

  TempDir timeout_workdir{test_info_->name(), "timeout_workdir"};
  env.workdir = timeout_workdir.path().string();
  StopCondition stop_condition;
  TimeoutCallbacks timeout_callbacks(env, stop_condition);
  timeout_callbacks.emit_metadata_ = false;
  NonOwningCallbacksFactory timeout_factory(timeout_callbacks);
  EXPECT_EQ(CentipedeMain(env, timeout_factory, &stop_condition), EXIT_FAILURE);
  EXPECT_EQ(timeout_callbacks.received_metadata_.size(), 1);
  EXPECT_THAT(ReadInputMetadataFromDir(saved_dir.string()), expected_metadata);
}

TEST(Centipede,
     LoadInputMetadataResolvesWorkdirRootAndPreservesExplicitOverride) {
  TempDir db_dir{test_info_->name(), "db"};
  TempDir workdir_root{test_info_->name(), "workdir_root"};
  TempDir override_dir{test_info_->name(), "override"};

  const ByteArray seed_input = {7};
  const ByteArray workdir_root_meta = {'w', 'r'};
  const ByteArray override_meta = {'o', 'v'};

  const std::filesystem::path test_db_dir =
      db_dir.path() / "bin_id" / "Suite.Test";
  std::filesystem::create_directories(test_db_dir / "regression");
  std::filesystem::create_directories(test_db_dir / "crashing");
  WriteToLocalFile((test_db_dir / "regression" / "seed").string(), seed_input);
  WriteToLocalFile((test_db_dir / "crashing" / "crash_id").string(),
                   seed_input);

  // Populate default input-metadata dir under non-empty `fuzztest_workdir_root`
  // and a distinct explicit `read_only_input_metadata_dir`.
  const std::filesystem::path default_meta_dir =
      workdir_root.path() / "bin_id" / "input-metadata" / "Suite.Test";
  std::filesystem::create_directories(default_meta_dir);
  {
    const WorkDir wd{default_meta_dir.string(), "", "", 0};
    auto writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(writer->Open(wd.InputMetadataFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(
        writer->Write(PackInputMetadataAndHash(seed_input, workdir_root_meta)));
    FUZZTEST_CHECK_OK(writer->Close());
  }
  {
    const WorkDir wd{override_dir.path().string(), "", "", 0};
    auto writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(writer->Open(wd.InputMetadataFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(
        writer->Write(PackInputMetadataAndHash(seed_input, override_meta)));
    FUZZTEST_CHECK_OK(writer->Close());
  }

  auto make_base_env = [&](std::string workdir) {
    Environment env;
    env.log_level = 0;
    env.binary = "fake_binary";
    env.workdir = std::move(workdir);
    env.fuzztest_corpus_database = db_dir.path().string();
    env.fuzztest_workdir_root = workdir_root.path().string();
    env.fuzztest_binary_identifier = "bin_id";
    env.test_name = "Suite.Test";
    env.fuzztest_configuration = "(null)";
    env.fuzztest_time_limit_per_test = absl::Seconds(10);
    env.fuzztest_only_replay = true;
    env.fuzztest_load_input_metadata = true;
    env.load_shards_only = true;
    env.populate_binary_info = false;
    env.require_pc_table = false;
    return env;
  };

  // UpdateCorpusDatabase(): default resolution uses `fuzztest_workdir_root`.
  {
    TempDir run_workdir{test_info_->name(), "update_default"};
    Environment env = make_base_env(run_workdir.path().string());
    InputMetadataCallbacks callbacks(env);
    callbacks.emit_metadata_ = false;
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
    EXPECT_THAT(callbacks.received_metadata_,
                UnorderedElementsAre(Pair(seed_input, workdir_root_meta)));
  }

  // UpdateCorpusDatabase(): explicit `read_only_input_metadata_dir` wins.
  {
    TempDir run_workdir{test_info_->name(), "update_override"};
    Environment env = make_base_env(run_workdir.path().string());
    env.read_only_input_metadata_dir = override_dir.path().string();
    InputMetadataCallbacks callbacks(env);
    callbacks.emit_metadata_ = false;
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
    EXPECT_THAT(callbacks.received_metadata_,
                UnorderedElementsAre(Pair(seed_input, override_meta)));
  }

  // ReplayCrash(): default resolution uses `fuzztest_workdir_root`.
  {
    TempDir run_workdir{test_info_->name(), "replay_default"};
    Environment env = make_base_env(run_workdir.path().string());
    env.replay_crash = true;
    env.crash_id = "crash_id";
    InputMetadataCallbacks callbacks(env);
    callbacks.emit_metadata_ = false;
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
    EXPECT_THAT(callbacks.received_metadata_,
                UnorderedElementsAre(Pair(seed_input, workdir_root_meta)));
  }

  // ReplayCrash(): explicit `read_only_input_metadata_dir` wins.
  {
    TempDir run_workdir{test_info_->name(), "replay_override"};
    Environment env = make_base_env(run_workdir.path().string());
    env.replay_crash = true;
    env.crash_id = "crash_id";
    env.read_only_input_metadata_dir = override_dir.path().string();
    InputMetadataCallbacks callbacks(env);
    callbacks.emit_metadata_ = false;
    NonOwningCallbacksFactory factory(callbacks);
    EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
    EXPECT_THAT(callbacks.received_metadata_,
                UnorderedElementsAre(Pair(seed_input, override_meta)));
  }
}

TEST(Centipede, SaveInputMetadataRestartsFromScratchOnMatchingExecutionId) {
  TempDir db_dir{test_info_->name(), "db"};
  TempDir workdir_root{test_info_->name(), "workdir_root"};

  const ByteArray seed_input = {7};
  const std::filesystem::path regression_dir =
      db_dir.path() / "bin_id" / "Suite.Test" / "regression";
  std::filesystem::create_directories(regression_dir);
  WriteToLocalFile((regression_dir / "seed").string(), seed_input);

  Environment env;
  env.log_level = 0;
  env.binary = "fake_binary";
  env.binary_name = "fake_binary";
  env.binary_hash = "fake_hash";
  env.fuzztest_corpus_database = db_dir.path().string();
  env.fuzztest_workdir_root = workdir_root.path().string();
  env.fuzztest_binary_identifier = "bin_id";
  env.test_name = "Suite.Test";
  env.fuzztest_configuration = "(null)";
  env.fuzztest_execution_id = "exec-1";
  env.fuzztest_time_limit_per_test = absl::Seconds(10);
  env.fuzztest_only_replay = true;
  env.fuzztest_save_input_metadata = true;
  env.load_shards_only = true;
  env.populate_binary_info = false;
  env.require_pc_table = false;

  // Simulate an interrupted run with matching execution_id and pre-existing
  // corpus + features (without input-metadata.*). If Centipede resumed instead
  // of restarting from scratch, `LoadShard()` would skip `Rerun()` and save no
  // metadata.
  const std::filesystem::path base_workdir =
      workdir_root.path() / "bin_id" / "workdir-replay.000";
  const std::filesystem::path test_workdir = base_workdir / "Suite.Test";
  const WorkDir stale_wd{test_workdir.string(), env.binary_name,
                         env.binary_hash, 0};
  std::filesystem::create_directories(stale_wd.CoverageDirPath());
  WriteToLocalFile((base_workdir / "Suite.Test.execution_id").string(),
                   env.fuzztest_execution_id);
  {
    auto corpus_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        corpus_writer->Open(stale_wd.CorpusFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(corpus_writer->Write(seed_input));
    FUZZTEST_CHECK_OK(corpus_writer->Close());

    auto features_writer = DefaultBlobFileWriterFactory();
    FUZZTEST_CHECK_OK(
        features_writer->Open(stale_wd.FeaturesFilePaths().Shard(0), "w"));
    FUZZTEST_CHECK_OK(features_writer->Write(PackFeaturesAndHash(
        seed_input, {feature_domains::kPCs.ConvertToMe(7)})));
    FUZZTEST_CHECK_OK(features_writer->Close());
  }

  InputMetadataCallbacks callbacks(env);
  NonOwningCallbacksFactory factory(callbacks);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);

  const std::filesystem::path saved_dir =
      workdir_root.path() / "bin_id" / "input-metadata" / "Suite.Test";
  EXPECT_THAT(ReadInputMetadataFromDir(saved_dir.string()),
              UnorderedElementsAre(Pair(Hash(seed_input), ByteArray{'m', 7})));
  EXPECT_FALSE(std::filesystem::exists(test_workdir));
  EXPECT_TRUE(
      std::filesystem::exists(base_workdir / "Suite.Test.execution_id"));
}

TEST(Centipede, LoadInputMetadataSkipsUnrecordedSlashNamedTest) {
  TempDir db_dir{test_info_->name(), "db"};
  TempDir workdir_root{test_info_->name(), "workdir_root"};

  // Simulate an existing baseline for another slash-named test in the binary.
  std::filesystem::create_directories(workdir_root.path() / "bin_id" /
                                      "input-metadata" / "Suite.Existing/1");
  const std::filesystem::path new_test_regression_dir =
      db_dir.path() / "bin_id" / "Suite.NewTest/2" / "regression";
  std::filesystem::create_directories(new_test_regression_dir);
  WriteToLocalFile((new_test_regression_dir / "seed").string(), ByteArray{1});

  Environment env;
  env.log_level = 0;
  env.binary = "fake_binary";
  env.fuzztest_corpus_database = db_dir.path().string();
  env.fuzztest_workdir_root = workdir_root.path().string();
  env.fuzztest_binary_identifier = "bin_id";
  env.test_name = "Suite.NewTest/2";
  env.fuzztest_configuration = "(null)";
  env.fuzztest_time_limit_per_test = absl::Seconds(10);
  env.fuzztest_only_replay = true;
  env.fuzztest_load_input_metadata = true;
  env.load_shards_only = true;
  env.populate_binary_info = false;
  env.require_pc_table = false;

  InputMetadataCallbacks callbacks(env);
  NonOwningCallbacksFactory factory(callbacks);
  EXPECT_EQ(CentipedeMain(env, factory), EXIT_SUCCESS);
  EXPECT_THAT(callbacks.received_metadata_, IsEmpty());
}

}  // namespace
}  // namespace fuzztest::internal
