// Copyright 2024 Google LLC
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

#include <cstdlib>

#include "gtest/gtest.h"
#include "./fuzztest/fuzztest.h"
#include "./fuzztest/record_or_diff.h"

namespace {

TEST(UnitTest, AlwaysPasses) {}

void AlwaysPasses(int x) {
  if (std::getenv("FUZZTEST_TEST_DIFF_DUPLICATE_LABEL") != nullptr) {
    fuzztest::RecordOrDiff(x, "dup");
    fuzztest::RecordOrDiff(x + 1, "dup");
    return;
  }
  // Lets a test make the same binary behave like a version that crashes on
  // some inputs.
  if (x % 2 != 0 && std::getenv("FUZZTEST_TEST_DIFF_CRASH_ON_ODD") != nullptr) {
    std::abort();
  }
  const int mask =
      std::getenv("FUZZTEST_TEST_DIFF_PERTURB_FIRST") != nullptr ? 1 : 0;
  fuzztest::RecordOrDiff(x ^ mask, "first_value");
}
FUZZ_TEST(FuzzTest, AlwaysPasses);

void AlsoAlwaysPasses(int x) {
  const int mask =
      std::getenv("FUZZTEST_TEST_DIFF_PERTURB_SECOND") != nullptr ? 1 : 0;
  fuzztest::RecordOrDiff(x ^ mask, "second_value");
}
FUZZ_TEST(FuzzTest, AlsoAlwaysPasses);

}  // namespace
