// Copyright 2022 Google LLC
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

#include "./fuzztest/internal/fixture_driver.h"

#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/functional/any_invocable.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "./common/logging.h"
#include "./fuzztest/internal/domains/domain.h"
#include "./fuzztest/internal/io.h"
#include "./fuzztest/internal/serialization.h"

namespace fuzztest::internal {

UntypedFixtureDriver::~UntypedFixtureDriver() = default;
void UntypedFixtureDriver::RunFuzzTest(absl::AnyInvocable<void() &&> run_test) {
  std::move(run_test)();
}
void UntypedFixtureDriver::RunFuzzTestIteration(
    absl::AnyInvocable<void() &&> run_iteration) {
  std::move(run_iteration)();
}

absl::StatusOr<GenericDomainCorpusType> UntypedFixtureDriver::ParseRawBytes(
    absl::string_view /*data*/) const {
  return absl::InvalidArgumentError(
      "Raw corpus format is only supported for FUZZ_TESTs with a single "
      "string, string_view, or byte-vector parameter.");
}

absl::StatusOr<std::string> UntypedFixtureDriver::ToRawBytes(
    const GenericDomainCorpusType& /*corpus_value*/) const {
  return absl::InvalidArgumentError(
      "Raw corpus format is only supported for FUZZ_TESTs with a single "
      "string, string_view, or byte-vector parameter.");
}

std::vector<GenericDomainCorpusType> LoadSeedCorpusFromDirProviders(
    const SeedCorpusDirProviderList& dir_providers,
    const UntypedDomain& domain) {
  std::vector<GenericDomainCorpusType> seeds;
  if (dir_providers == nullptr) return seeds;
  for (const auto& provider : *dir_providers) {
    if (provider == nullptr) continue;
    std::string dir = ResolveDirectoryPath(provider());
    FUZZTEST_PRECONDITION(IsDirectory(dir))
        << "WithSeedCorpus() path is not a directory: " << dir;
    std::vector<std::string> files = ListFilesRecursivelySorted(dir);
    ForEachSerializedInput(
        files,
        [&](absl::string_view /*file_path*/, std::optional<int> /*blob_idx*/,
            std::string data) -> absl::Status {
          std::optional<IRObject> ir = ParseIRObject(data);
          if (!ir.has_value()) {
            return absl::InvalidArgumentError("Unexpected file format");
          }
          std::optional<GenericDomainCorpusType> corpus_value =
              domain.ParseCorpus(*ir);
          if (!corpus_value.has_value()) {
            return absl::InvalidArgumentError(
                "Unexpected intermediate representation");
          }
          absl::Status valid = domain.ValidateCorpusValue(*corpus_value);
          if (!valid.ok()) {
            return valid;
          }
          seeds.push_back(*std::move(corpus_value));
          return absl::OkStatus();
        });
  }
  return seeds;
}

}  // namespace fuzztest::internal
