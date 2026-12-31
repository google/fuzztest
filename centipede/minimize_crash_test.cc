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

#include "./centipede/minimize_crash.h"

#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/base/nullability.h"
#include "absl/container/flat_hash_set.h"
#include "absl/random/random.h"
#include "absl/types/span.h"
#include "./centipede/centipede_callbacks.h"
#include "./centipede/environment.h"
#include "./centipede/mutation_data.h"
#include "./centipede/runner_result.h"
#include "./centipede/stop.h"
#include "./common/defs.h"
#include "./common/test_util.h"

namespace fuzztest::internal {
namespace {

using ::testing::UnorderedElementsAre;

// A mock for CentipedeCallbacks.
class MinimizerMock : public CentipedeCallbacks {
 public:
  MinimizerMock(const Environment& env, StopCondition& stop_condition,
                size_t crash_on_attempt = 1,
                std::atomic<size_t>* num_executed_inputs = nullptr)
      : CentipedeCallbacks(env, stop_condition),
        crash_on_attempt_(crash_on_attempt),
        num_executed_inputs_(num_executed_inputs) {}

  // Runs FuzzMe() on every input, imitates failure if FuzzMe() returns true
  // `crash_on_attempt_` consecutive times on the same input.
  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    EXPECT_LE(inputs.size(), env_.batch_size);
    batch_result.ClearAndResize(inputs.size());
    for (size_t i = 0; i < inputs.size(); ++i) {
      const auto& input = inputs[i];
      if (input.data() == last_input_.data() &&
          input.size() == last_input_.size()) {
        ++current_attempts_;
      } else {
        last_input_ = input;
        current_attempts_ = 1;
      }
      if (FuzzMe(input) && current_attempts_ >= crash_on_attempt_) {
        batch_result.exit_code() = EXIT_FAILURE;
        // Set signature differently to test signature matching behavior.
        batch_result.failure_signature() =
            input[0] == 'f' ? "signature one" : "signature two";
        batch_result.failure_description() =
            input[0] == 'f' ? "description one" : "description two";
        if (num_executed_inputs_ != nullptr) *num_executed_inputs_ += i + 1;
        return false;
      }
      ++batch_result.num_outputs_read();
    }
    if (num_executed_inputs_ != nullptr) *num_executed_inputs_ += inputs.size();
    return true;
  }

  // Resets the tracking of the consecutive attempts before mutating, since the
  // inputs of the previous `Execute()` calls may no longer be alive afterwards.
  std::vector<Mutant> Mutate(absl::Span<const MutationInputRef> inputs,
                             size_t num_mutants) override {
    last_input_ = {};
    current_attempts_ = 0;
    return CentipedeCallbacks::Mutate(inputs, num_mutants);
  }

 private:
  // Returns true on inputs that look like '[fz]+', false otherwise.
  // The minimal input on which this function returns true is 'f' or 'z', with
  // different crash signatures.
  bool FuzzMe(ByteSpan data) {
    if (data.empty()) return false;
    for (const auto c : data) {
      if (c != 'f' && c != 'z') return false;
    }
    return true;
  }

  size_t crash_on_attempt_ = 1;
  // If not null, counts the inputs executed by `Execute()`.
  std::atomic<size_t>* num_executed_inputs_ = nullptr;
  ByteSpan last_input_;
  size_t current_attempts_ = 0;
};

// Factory that creates/destroys MinimizerMock.
class MinimizerMockFactory : public CentipedeCallbacksFactory {
 public:
  explicit MinimizerMockFactory(size_t crash_on_attempt = 1)
      : crash_on_attempt_(crash_on_attempt) {}

  CentipedeCallbacks* absl_nonnull create(
      const Environment& env, StopCondition& stop_condition) override {
    return new MinimizerMock(env, stop_condition, crash_on_attempt_,
                             &num_executed_inputs_);
  }
  void destroy(CentipedeCallbacks *cb) override { delete cb; }

  // Returns the number of inputs executed by the created mocks so far.
  size_t num_executed_inputs() const { return num_executed_inputs_; }

 private:
  size_t crash_on_attempt_ = 1;
  std::atomic<size_t> num_executed_inputs_ = 0;
};

TEST(MinimizeTest, FailsWhenCrasherCannotBeMinimized) {
  Environment env;
  env.num_runs = 100000;
  MinimizerMockFactory factory;
  StopCondition stop_condition;
  StopCondition::StopRequest stop_request;

  const ByteArray expected_minimized = {'f'};
  stop_request = {};
  EXPECT_FALSE(MinimizeCrash(expected_minimized, env, factory, "signature one",
                             stop_condition)
                   .has_value());
  EXPECT_FALSE(stop_condition.StopRequested());
}

TEST(MinimizeTest, FailsWhenSignatureDoesNotMatch) {
  Environment env;
  env.num_runs = 100000;
  MinimizerMockFactory factory;
  StopCondition stop_condition;
  StopCondition::StopRequest stop_request;

  ByteArray original_crasher = {'f', 'f', 'f', 'f', 'f', 'f',
                                'z', 'z', 'z', 'z', 'z', 'z'};
  stop_request = {};
  EXPECT_FALSE(MinimizeCrash(original_crasher, env, factory, "bad signature",
                             stop_condition)
                   .has_value());
  EXPECT_FALSE(stop_condition.StopRequested());
}

TEST(MinimizeTest, MinimizesWithSignature) {
  TempDir tmp_dir{test_info_->name()};
  Environment env;
  env.num_runs = 100000;
  MinimizerMockFactory factory;

  ByteArray original_crasher = {'f', 'f', 'f', 'f', 'f', 'f',
                                'z', 'z', 'z', 'z', 'z', 'z'};
  constexpr size_t kNumTrials = 30;
  absl::BitGen rng;
  absl::flat_hash_set<ByteArray> minimized_crashers;
  StopCondition stop_condition;
  for (size_t i = 0; i < kNumTrials; ++i) {
    env.seed = rng();
    auto result = MinimizeCrash(original_crasher, env, factory, "signature one",
                                stop_condition);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->description, "description one");
    EXPECT_FALSE(stop_condition.StopRequested());
    minimized_crashers.insert(std::move(result->input));
  }
  EXPECT_THAT(minimized_crashers, UnorderedElementsAre(ByteArray{'f'}));

  minimized_crashers.clear();
  ByteArray original_crasher_alt = {'z', 'z', 'z', 'z', 'z', 'z',
                                    'f', 'f', 'f', 'f', 'f', 'f'};
  for (size_t i = 0; i < kNumTrials; ++i) {
    env.seed = rng();
    auto result = MinimizeCrash(original_crasher_alt, env, factory,
                                "signature two", stop_condition);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->description, "description two");
    EXPECT_FALSE(stop_condition.StopRequested());
    minimized_crashers.insert(std::move(result->input));
  }
  EXPECT_THAT(minimized_crashers, UnorderedElementsAre(ByteArray{'z'}));
}

TEST(MinimizeTest, MinimizesWithReplayCrashAttempts) {
  Environment env;
  env.num_runs = 100000;
  MinimizerMockFactory factory(/*crash_on_attempt=*/3);
  StopCondition stop_condition;

  ByteArray original_crasher = {'f', 'f', 'f', 'f', 'f', 'f',
                                'z', 'z', 'z', 'z', 'z', 'z'};
  env.replay_crash_attempts = 2;
  EXPECT_FALSE(MinimizeCrash(original_crasher, env, factory, "signature one",
                             stop_condition)
                   .has_value());

  env.replay_crash_attempts = 3;
  auto result = MinimizeCrash(original_crasher, env, factory, "signature one",
                              stop_condition);
  ASSERT_TRUE(result.has_value());
  EXPECT_EQ(result->input, ByteArray{'f'});
  EXPECT_EQ(result->description, "description one");
  EXPECT_FALSE(stop_condition.StopRequested());
}

TEST(MinimizeTest, ExecutesInputsWithinNumRuns) {
  Environment env;
  // The mutants never crash, since they need one more attempt than allowed.
  env.replay_crash_attempts = 2;
  StopCondition stop_condition;
  const ByteArray original_crasher = {'f', 'f', 'f', 'f', 'f', 'f',
                                      'z', 'z', 'z', 'z', 'z', 'z'};

  // Budgets that are smaller than a batch, and that are neither a multiple of
  // the batch size nor of the attempts.
  for (const size_t num_runs :
       {size_t{1}, env.batch_size / 2, env.batch_size * 5 / 2 + 1}) {
    env.num_runs = num_runs;
    MinimizerMockFactory factory(/*crash_on_attempt=*/3);
    EXPECT_FALSE(MinimizeCrash(original_crasher, env, factory, "signature one",
                               stop_condition)
                     .has_value());
    EXPECT_GT(factory.num_executed_inputs(), 0u) << "num_runs: " << num_runs;
    EXPECT_LE(factory.num_executed_inputs(), num_runs)
        << "num_runs: " << num_runs;
  }

  env.num_runs = 0;
  MinimizerMockFactory factory(/*crash_on_attempt=*/3);
  EXPECT_FALSE(MinimizeCrash(original_crasher, env, factory, "signature one",
                             stop_condition)
                   .has_value());
  EXPECT_EQ(factory.num_executed_inputs(), 0u);
}

TEST(MinimizeTest, ExecutesInputsWithinNumRunsWithHugeReplayCrashAttempts) {
  Environment env;
  env.replay_crash_attempts = std::numeric_limits<size_t>::max();
  env.num_runs = env.batch_size * 5 / 2 + 1;
  // The mutants never crash within the budget.
  MinimizerMockFactory factory(/*crash_on_attempt=*/env.num_runs + 1);
  StopCondition stop_condition;

  const ByteArray original_crasher = {'f', 'f', 'f', 'f', 'f', 'f',
                                      'z', 'z', 'z', 'z', 'z', 'z'};
  EXPECT_FALSE(MinimizeCrash(original_crasher, env, factory, "signature one",
                             stop_condition)
                   .has_value());
  EXPECT_GT(factory.num_executed_inputs(), 0u);
  EXPECT_LE(factory.num_executed_inputs(), env.num_runs);
}

}  // namespace
}  // namespace fuzztest::internal
