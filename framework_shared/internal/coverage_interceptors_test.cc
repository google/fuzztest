// Copyright 2026 Google LLC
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

#include <strings.h>

#include <cstddef>
#include <string_view>
#include <vector>

#include "gtest/gtest.h"
#include "./centipede/engine_abi.h"
#include "./centipede/feature.h"
#include "./framework_shared/sancov_runtime.h"

namespace fuzztest::internal {
namespace {

struct RestoreTracedOnExit {
  explicit RestoreTracedOnExit(bool old_traced) : old_traced(old_traced) {}
  ~RestoreTracedOnExit() { SanCovRuntimeSetCurrentThreadTraced(old_traced); }
  bool old_traced;
};

// Calls bcmp through a volatile function pointer so the compiler does not
// inline or constant-fold the call in opt builds, and prevents tail-call
// optimization so every call shares one return address.
__attribute__((noinline)) int CallBcmp(const void* s1, const void* s2,
                                       size_t n) {
  int (*volatile bcmp_fn)(const void*, const void*, size_t) = &bcmp;
  volatile int result = bcmp_fn(s1, s2, n);
  return result;
}

std::vector<feature_t> CollectRawFeatures() {
  const SanCovRuntimeRawFeatureParts raw = SanCovRuntimeGetRawFeatures();
  return std::vector<feature_t>(raw.features, raw.features + raw.num_features);
}

void ExpectCmpData(std::string_view expected) {
  const FuzzTestBytesView cmp_data = SanCovRuntimeGetCmpData();
  const std::string_view actual(reinterpret_cast<const char*>(cmp_data.data),
                                cmp_data.size);
#if defined(THREAD_SANITIZER)
  // CmpTrace::Capture is disabled under TSan in runner_cmp_trace.h.
  (void)expected;
  EXPECT_TRUE(actual.empty());
#else
  EXPECT_EQ(actual, expected);
#endif
}

TEST(CoverageInterceptorsTest, BcmpEqualRecordsCmpEqFeatureAndNoCmpData) {
  RestoreTracedOnExit restore_traced(
      SanCovRuntimeSetCurrentThreadTraced(false));

  SanCovRuntimeBeginExecution(/*full_clear=*/true);
  const int result = CallBcmp("ABCD", "ABCD", 4);
  SanCovRuntimeEndExecution(/*reject_input=*/false);

  EXPECT_EQ(result, 0);
  const std::vector<feature_t> features = CollectRawFeatures();
  ASSERT_EQ(features.size(), 1);
  EXPECT_TRUE(feature_domains::kCMPEq.Contains(features[0]));
  EXPECT_EQ(SanCovRuntimeGetCmpData().size, 0);
}

TEST(CoverageInterceptorsTest,
     BcmpUnequalNormalizesReturnAndRecordsCmpFeedback) {
  RestoreTracedOnExit restore_traced(
      SanCovRuntimeSetCurrentThreadTraced(false));

  // First byte differs with s1 < s2 (common prefix length 0).
  SanCovRuntimeBeginExecution(/*full_clear=*/true);
  const int lt_result = CallBcmp("AAAA", "BBBB", 4);
  SanCovRuntimeEndExecution(/*reject_input=*/false);

  EXPECT_EQ(lt_result, 1);
  const std::vector<feature_t> lt_features = CollectRawFeatures();
  ASSERT_EQ(lt_features.size(), 1);
  EXPECT_TRUE(feature_domains::kCMPModDiff.Contains(lt_features[0]));
  ExpectCmpData(
      std::string_view("\x04"
                       "AAAABBBB",
                       9));

  // Reversed operands with s1 > s2 (common prefix length 0): return value still
  // normalizes to 1 and produces the same CMP feature at the same call site.
  SanCovRuntimeBeginExecution(/*full_clear=*/true);
  const int gt_result = CallBcmp("BBBB", "AAAA", 4);
  SanCovRuntimeEndExecution(/*reject_input=*/false);

  EXPECT_EQ(gt_result, 1);
  EXPECT_EQ(CollectRawFeatures(), lt_features);
  ExpectCmpData(
      std::string_view("\x04"
                       "BBBBAAAA",
                       9));

  // Longer common prefix (3 bytes): produces a distinct kCMPModDiff feature and
  // records both compared values for the auto-dictionary.
  SanCovRuntimeBeginExecution(/*full_clear=*/true);
  const int prefix_result = CallBcmp("AAAB", "AAAC", 4);
  SanCovRuntimeEndExecution(/*reject_input=*/false);

  EXPECT_EQ(prefix_result, 1);
  const std::vector<feature_t> prefix_features = CollectRawFeatures();
  ASSERT_EQ(prefix_features.size(), 1);
  EXPECT_TRUE(feature_domains::kCMPModDiff.Contains(prefix_features[0]));
  EXPECT_NE(prefix_features[0], lt_features[0]);
  ExpectCmpData(
      std::string_view("\x04"
                       "AAABAAAC",
                       9));
}

TEST(CoverageInterceptorsTest, BcmpUntracedDoesNotRecordFeedback) {
  RestoreTracedOnExit restore_traced(
      SanCovRuntimeSetCurrentThreadTraced(false));

  SanCovRuntimeBeginExecution(/*full_clear=*/true);
  SanCovRuntimeSetCurrentThreadTraced(/*traced=*/false);
  const int eq_result = CallBcmp("ABCD", "ABCD", 4);
  const int ne_result = CallBcmp("AAAA", "BBBB", 4);
  SanCovRuntimeEndExecution(/*reject_input=*/false);

  EXPECT_EQ(eq_result, 0);
  EXPECT_NE(ne_result, 0);
  EXPECT_EQ(SanCovRuntimeGetRawFeatures().num_features, 0);
  EXPECT_EQ(SanCovRuntimeGetCmpData().size, 0);
}

}  // namespace
}  // namespace fuzztest::internal
