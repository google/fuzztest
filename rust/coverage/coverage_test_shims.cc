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

#include <stddef.h>
#include <stdint.h>

#include <type_traits>

#include "./centipede/engine_abi.h"

namespace {
// Matches `static_assert(kNumDomains <= 100)` in `sancov_state.cc`.
constexpr size_t kMaxTestCoverageDomains = 100;
}  // namespace

extern "C" {

struct FuzzTestTestRecordedDomain {
  uint8_t domain_id;
  uint8_t feature_id_bit_size;
  uint8_t counter_bit_size;
};

struct FuzzTestTestDomainProbe {
  size_t domain_count;
  FuzzTestTestRecordedDomain domains[kMaxTestCoverageDomains];
};

// Clang-compiled callback for `coverage_test` carrying a valid kCFI type hash
// (b/586036867).
void FuzzTestCoverageTestRecordDomain(FuzzTestCoverageDomainRegistryCtx* ctx,
                                      const FuzzTestCoverageDomain* domain) {
  auto* probe = reinterpret_cast<FuzzTestTestDomainProbe*>(ctx);
  if (probe->domain_count < kMaxTestCoverageDomains) {
    probe->domains[probe->domain_count] = {
        domain->domain_id,
        domain->feature_id_bit_size,
        domain->counter_bit_size,
    };
  }
  ++probe->domain_count;
}

struct FuzzTestTestFeedbackProbe {
  size_t feature_count;
};

// Clang-compiled callback for `coverage_test` carrying a valid kCFI type hash
// (b/586036867).
void FuzzTestCoverageTestRecordFeedback(FuzzTestFeedbackSinkCtx* ctx,
                                        const FuzzTestUint64sView* features) {
  auto* probe = reinterpret_cast<FuzzTestTestFeedbackProbe*>(ctx);
  probe->feature_count += features->size;
}

void FuzzTestCoverageTestInitDomainRegistry(
    FuzzTestTestDomainProbe* probe, FuzzTestCoverageDomainRegistry* out) {
  *out = FuzzTestCoverageDomainRegistry{
      /*ctx=*/reinterpret_cast<FuzzTestCoverageDomainRegistryCtx*>(probe),
      /*Register=*/&FuzzTestCoverageTestRecordDomain,
  };
}

void FuzzTestCoverageTestInitFeedbackSink(FuzzTestTestFeedbackProbe* probe,
                                          FuzzTestFeedbackSink* out) {
  *out = FuzzTestFeedbackSink{
      /*ctx=*/reinterpret_cast<FuzzTestFeedbackSinkCtx*>(probe),
      /*EmitCoverageFeatures=*/&FuzzTestCoverageTestRecordFeedback,
  };
}

}  // extern "C"

static_assert(
    std::is_same_v<decltype(&FuzzTestCoverageTestRecordDomain),
                   decltype(FuzzTestCoverageDomainRegistry::Register)>);
static_assert(
    std::is_same_v<decltype(&FuzzTestCoverageTestRecordFeedback),
                   decltype(FuzzTestFeedbackSink::EmitCoverageFeatures)>);
