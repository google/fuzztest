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

// TODO(b/376038338): Remove this file once legacy coverage is retired.

#include "./fuzztest/internal/coverage.h"

#include <array>
#include <cstdint>
#include <memory>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/types/span.h"
#include "./fuzztest/internal/table_of_recent_compares.h"

#if !defined(FUZZTEST_COMPATIBILITY_MODE) && \
    !defined(FUZZTEST_USE_CENTIPEDE) && !defined(FUZZTEST_NO_LEGACY_COVERAGE)
extern "C" void __sanitizer_cov_trace_switch(uint64_t Val, uint64_t* Cases);
#endif

namespace fuzztest::internal {
namespace {

#if !defined(FUZZTEST_COMPATIBILITY_MODE) && \
    !defined(FUZZTEST_USE_CENTIPEDE) && !defined(FUZZTEST_NO_LEGACY_COVERAGE)

using ::testing::IsEmpty;
using ::testing::UnorderedElementsAre;

class TraceSwitchTest : public testing::Test {
 protected:
  void SetUp() override {
    previous_coverage_ = GetExecutionCoverage();
    coverage_ =
        std::make_unique<ExecutionCoverage>(absl::MakeSpan(counter_map_));
    coverage_->ResetState();
    SetExecutionCoverage(coverage_.get());
  }

  void TearDown() override {
    coverage_->SetIsTracing(false);
    SetExecutionCoverage(previous_coverage_);
  }

  void TraceSwitch(uint64_t val, absl::Span<uint64_t> cases) {
    coverage_->SetIsTracing(true);
    __sanitizer_cov_trace_switch(val, cases.data());
    coverage_->SetIsTracing(false);
  }

  std::array<uint8_t, 16> counter_map_ = {};
  ExecutionCoverage* previous_coverage_ = nullptr;
  std::unique_ptr<ExecutionCoverage> coverage_;
};

TEST_F(TraceSwitchTest, Dispatches8BitSwitchRegardlessOfCaseCount) {
  std::array<uint64_t, 5> cases = {3, 8, 0x22, 0x33, 0x44};
  TraceSwitch(0x11, absl::MakeSpan(cases));

  EXPECT_TRUE(coverage_->NewCoverageFound());
  const TablesOfRecentCompares& torc = coverage_->GetTablesOfRecentCompares();
  EXPECT_THAT(torc.Get<1>().GetMatchingIntegerDictionaryEntries<uint8_t>(0x11),
              UnorderedElementsAre(0x22, 0x33, 0x44));
  EXPECT_THAT(torc.Get<2>().GetMatchingIntegerDictionaryEntries<uint16_t>(0x11),
              IsEmpty());
  EXPECT_THAT(torc.Get<4>().GetMatchingIntegerDictionaryEntries<uint32_t>(0x11),
              IsEmpty());
  EXPECT_THAT(torc.Get<8>().GetMatchingIntegerDictionaryEntries<uint64_t>(0x11),
              IsEmpty());
}

TEST_F(TraceSwitchTest, Dispatches16BitSwitchRegardlessOfCaseCount) {
  std::array<uint64_t, 5> cases = {3, 16, 0x2233, 0x3344, 0x4455};
  TraceSwitch(0x1122, absl::MakeSpan(cases));

  EXPECT_TRUE(coverage_->NewCoverageFound());
  const TablesOfRecentCompares& torc = coverage_->GetTablesOfRecentCompares();
  EXPECT_THAT(torc.Get<1>().GetMatchingIntegerDictionaryEntries<uint8_t>(0x22),
              IsEmpty());
  EXPECT_THAT(
      torc.Get<2>().GetMatchingIntegerDictionaryEntries<uint16_t>(0x1122),
      UnorderedElementsAre(0x2233, 0x3344, 0x4455));
  EXPECT_THAT(
      torc.Get<4>().GetMatchingIntegerDictionaryEntries<uint32_t>(0x1122),
      IsEmpty());
  EXPECT_THAT(
      torc.Get<8>().GetMatchingIntegerDictionaryEntries<uint64_t>(0x1122),
      IsEmpty());
}

TEST_F(TraceSwitchTest, Dispatches32BitSwitchRegardlessOfCaseCount) {
  std::array<uint64_t, 5> cases = {3, 32, 0x22334455u, 0x33445566u,
                                   0x44556677u};
  TraceSwitch(0x11223344u, absl::MakeSpan(cases));

  EXPECT_TRUE(coverage_->NewCoverageFound());
  const TablesOfRecentCompares& torc = coverage_->GetTablesOfRecentCompares();
  EXPECT_THAT(torc.Get<1>().GetMatchingIntegerDictionaryEntries<uint8_t>(0x44),
              IsEmpty());
  EXPECT_THAT(
      torc.Get<2>().GetMatchingIntegerDictionaryEntries<uint16_t>(0x3344),
      IsEmpty());
  EXPECT_THAT(
      torc.Get<4>().GetMatchingIntegerDictionaryEntries<uint32_t>(0x11223344u),
      UnorderedElementsAre(0x22334455u, 0x33445566u, 0x44556677u));
  EXPECT_THAT(
      torc.Get<8>().GetMatchingIntegerDictionaryEntries<uint64_t>(0x11223344u),
      IsEmpty());
}

TEST_F(TraceSwitchTest, Dispatches64BitSwitchEvenWhenCaseCountIs8) {
  constexpr uint64_t kVal = 0x0102030405060708ULL;
  std::array<uint64_t, 10> cases = {
      8,
      64,
      0x1100000000000001ULL,
      0x2200000000000002ULL,
      0x3300000000000003ULL,
      0x4400000000000004ULL,
      0x5500000000000005ULL,
      0x6600000000000006ULL,
      0x7700000000000007ULL,
      0x8800000000000008ULL,
  };
  TraceSwitch(kVal, absl::MakeSpan(cases));

  EXPECT_TRUE(coverage_->NewCoverageFound());
  const TablesOfRecentCompares& torc = coverage_->GetTablesOfRecentCompares();
  EXPECT_THAT(torc.Get<1>().GetMatchingIntegerDictionaryEntries<uint8_t>(0x08),
              IsEmpty());
  EXPECT_THAT(
      torc.Get<2>().GetMatchingIntegerDictionaryEntries<uint16_t>(0x0708),
      IsEmpty());
  EXPECT_THAT(
      torc.Get<4>().GetMatchingIntegerDictionaryEntries<uint32_t>(0x05060708u),
      IsEmpty());
  EXPECT_THAT(
      torc.Get<8>().GetMatchingIntegerDictionaryEntries<uint64_t>(kVal),
      UnorderedElementsAre(0x1100000000000001ULL, 0x2200000000000002ULL,
                           0x3300000000000003ULL, 0x4400000000000004ULL,
                           0x5500000000000005ULL, 0x6600000000000006ULL,
                           0x7700000000000007ULL, 0x8800000000000008ULL));
}

TEST_F(TraceSwitchTest, HandlesZeroCasesAndUnsupportedBitWidth) {
  std::array<uint64_t, 2> zero_cases = {0, 32};
  TraceSwitch(0x11223344u, absl::MakeSpan(zero_cases));
  EXPECT_FALSE(coverage_->NewCoverageFound());

  std::array<uint64_t, 10> unsupported_width = {8, 24, 1, 2, 3, 4, 5, 6, 7, 8};
  TraceSwitch(0x42, absl::MakeSpan(unsupported_width));
  EXPECT_FALSE(coverage_->NewCoverageFound());
  EXPECT_THAT(coverage_->GetTablesOfRecentCompares()
                  .Get<1>()
                  .GetMatchingIntegerDictionaryEntries<uint8_t>(0x42),
              IsEmpty());
}

TEST_F(TraceSwitchTest, ReturnsEarlyWhenNotTracingOrCoverageIsNull) {
  std::array<uint64_t, 5> cases = {3, 8, 0x22, 0x33, 0x44};
  __sanitizer_cov_trace_switch(0x11, cases.data());
  EXPECT_FALSE(coverage_->NewCoverageFound());
  EXPECT_THAT(coverage_->GetTablesOfRecentCompares()
                  .Get<1>()
                  .GetMatchingIntegerDictionaryEntries<uint8_t>(0x11),
              IsEmpty());

  __sanitizer_cov_trace_switch(0x11, nullptr);
  EXPECT_FALSE(coverage_->NewCoverageFound());

  SetExecutionCoverage(nullptr);
  __sanitizer_cov_trace_switch(0x11, nullptr);
}

#else

TEST(TraceSwitchTest, LegacySanCovTraceSwitchDisabled) {
  GTEST_SKIP() << "Legacy SanitizerCoverage hooks are disabled in this build.";
}

#endif

TEST(CorpusCoverageTest, EdgesOnlyIgnoresHitCountBucketsAndCmpCoverage) {
#ifndef FUZZTEST_COVERAGE_IS_AVAILABLE
  GTEST_SKIP()
      << "Legacy CorpusCoverage is disabled on this compiler/platform.";
#endif
  std::array<uint8_t, 128> counter_map = {};
  ExecutionCoverage execution_coverage(absl::MakeSpan(counter_map));
  CorpusCoverage corpus_coverage(counter_map.size());

  execution_coverage.ResetState();
  counter_map[5] = 1;
  counter_map[70] = 1;
  EXPECT_TRUE(corpus_coverage.Update(&execution_coverage, /*edges_only=*/true));
  EXPECT_EQ(corpus_coverage.GetNumberOfCoveredEdges(), 2);

  // Higher hit count and CMP coverage on already-covered edges are ignored.
  execution_coverage.ResetState();
  counter_map[5] = 16;
  counter_map[70] = 64;
  execution_coverage.SetNewCoverage(true);
  EXPECT_FALSE(
      corpus_coverage.Update(&execution_coverage, /*edges_only=*/true));
  EXPECT_EQ(corpus_coverage.GetNumberOfCoveredEdges(), 2);

  // A new edge is still detected and aligns with vectorized updates.
  execution_coverage.ResetState();
  counter_map[5] = 1;
  counter_map[99] = 1;
  EXPECT_TRUE(corpus_coverage.Update(&execution_coverage, /*edges_only=*/true));
  EXPECT_EQ(corpus_coverage.GetNumberOfCoveredEdges(), 3);

  // Vectorized (non-edges-only) update sees the already-covered edge at the
  // same aligned index, so a counter of 1 on edge 99 adds no new coverage.
  execution_coverage.ResetState();
  counter_map[99] = 1;
  EXPECT_FALSE(
      corpus_coverage.Update(&execution_coverage, /*edges_only=*/false));
}

}  // namespace
}  // namespace fuzztest::internal
