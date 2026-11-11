// Copyright 2025 The Centipede Authors.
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

#include "./centipede/centipede_callbacks.h"

#include <string_view>

#include "gtest/gtest.h"
#include "absl/types/span.h"
#include "./centipede/environment.h"
#include "./centipede/runner_result.h"
#include "./centipede/stop.h"
#include "./common/defs.h"

namespace fuzztest::internal {
namespace {

class FakeCallbacks : public CentipedeCallbacks {
 public:
  explicit FakeCallbacks(const Environment& env)
      : CentipedeCallbacks(env, internal_stop_condition_) {}
  bool Execute(std::string_view binary, absl::Span<const ByteSpan> inputs,
               absl::Span<const ByteSpan> metadata,
               BatchResult& batch_result) override {
    return true;
  }

 private:
  StopCondition internal_stop_condition_;
};

TEST(NonOwningCallbacksFactoryTest, CreateReturnsUnderlyingCallbacks) {
  Environment env;
  FakeCallbacks callbacks(env);
  NonOwningCallbacksFactory factory(callbacks);
  StopCondition stop_condition;
  EXPECT_EQ(factory.create(env, stop_condition), &callbacks);
}

TEST(NonOwningCallbacksFactoryTest, CannotCreateTwice) {
  Environment env;
  FakeCallbacks callbacks(env);
  NonOwningCallbacksFactory factory(callbacks);
  StopCondition stop_condition;
  factory.create(env, stop_condition);
  EXPECT_DEATH(factory.create(env, stop_condition),
               "create\\(\\) called before destroy\\(\\)");
}

TEST(NonOwningCallbacksFactoryTest, CannotDestroyBeforeCreate) {
  Environment env;
  FakeCallbacks callbacks(env);
  NonOwningCallbacksFactory factory(callbacks);
  EXPECT_DEATH(factory.destroy(&callbacks),
               "destroy\\(\\) called before the matching create\\(\\)");
}

TEST(NonOwningCallbacksFactoryTest, CannotDestroyTwice) {
  Environment env;
  FakeCallbacks callbacks(env);
  NonOwningCallbacksFactory factory(callbacks);
  StopCondition stop_condition;
  factory.create(env, stop_condition);
  factory.destroy(&callbacks);
  EXPECT_DEATH(factory.destroy(&callbacks),
               "destroy\\(\\) called before the matching create\\(\\)");
}

}  // namespace
}  // namespace fuzztest::internal
