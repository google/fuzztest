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

#include <cstddef>
#include <cstdlib>
#include <vector>

#include "absl/status/statusor.h"
#include "absl/strings/match.h"
#include "absl/strings/string_view.h"
#include "./centipede/centipede_callbacks.h"
#include "./centipede/centipede_default_callbacks.h"
#include "./centipede/centipede_interface.h"
#include "./centipede/engine_abi.h"
#include "./centipede/engine_controller_abi.h"
#include "./centipede/environment.h"
#include "./centipede/in_process_centipede_callbacks.h"
#include "./common/logging.h"

namespace fuzztest::internal {
namespace {

absl::string_view ToStringView(FuzzTestBytesView view) {
  if (view.size == 0) return {};
  return {reinterpret_cast<const char*>(view.data), view.size};
}

// Returns true iff `flags` has at least one flag and can be read safely: every
// non-empty view must have a non-null pointer, and no flag may contain an
// embedded NUL byte. Logs the reason otherwise.
bool ValidateControllerFlags(const FuzzTestBytesViews* flags) {
  if (flags == nullptr || flags->count == 0) {
    FUZZTEST_LOG(ERROR) << "No controller flags are given";
    return false;
  }
  if (flags->views == nullptr) {
    FUZZTEST_LOG(ERROR) << "Flags views pointer is null with non-zero count";
    return false;
  }
  for (size_t i = 0; i < flags->count; ++i) {
    if (flags->views[i].size > 0 && flags->views[i].data == nullptr) {
      FUZZTEST_LOG(ERROR) << "Flag " << i
                          << " has a null data pointer with non-zero size";
      return false;
    }
    if (absl::StrContains(ToStringView(flags->views[i]), '\0')) {
      FUZZTEST_LOG(ERROR) << "Flag " << i << " contains a NUL byte";
      return false;
    }
  }
  return true;
}

absl::StatusOr<Environment> CreateEnvironmentFromControllerFlags(
    const FuzzTestBytesViews* flags) {
  std::vector<absl::string_view> flag_views;
  flag_views.reserve(flags->count);
  for (size_t i = 0; i < flags->count; ++i) {
    flag_views.push_back(ToStringView(flags->views[i]));
  }
  return Environment::CreateFromFlags(flag_views);
}

}  // namespace
}  // namespace fuzztest::internal

extern "C" FuzzTestControllerStatus FuzzTestControllerRun(
    const FuzzTestAdapterManager* manager, const FuzzTestBytesViews* flags) {
  if (!fuzztest::internal::ValidateControllerFlags(flags)) {
    return kFuzzTestControllerFailure;
  }

  const absl::StatusOr<fuzztest::internal::Environment> env =
      fuzztest::internal::CreateEnvironmentFromControllerFlags(flags);
  if (!env.ok()) {
    FUZZTEST_LOG(ERROR) << env.status();
    return kFuzzTestControllerFailure;
  }

  int ret = EXIT_FAILURE;
  if (manager != nullptr) {
    // With several threads or with crash minimization, the engine would invoke
    // the callbacks of `manager` and of its adapters on threads other than this
    // one, which `engine_abi.h` does not allow.
    if (env->num_threads != 1) {
      FUZZTEST_LOG(ERROR)
          << "Running the adapter manager in the calling process requires "
             "num_threads to be 1, got "
          << env->num_threads;
      return kFuzzTestControllerFailure;
    }
    if (!env->minimize_crash_file_path.empty()) {
      FUZZTEST_LOG(ERROR)
          << "Running the adapter manager in the calling process does not "
             "support minimize_crash_file_path";
      return kFuzzTestControllerFailure;
    }
    fuzztest::internal::InProcessCentipedeCallbacksFactory factory(manager);
    ret = fuzztest::internal::CentipedeMain(*env, factory);
  } else {
    fuzztest::internal::DefaultCallbacksFactory<
        fuzztest::internal::CentipedeDefaultCallbacks>
        factory;
    ret = fuzztest::internal::CentipedeMain(*env, factory);
  }
  return ret == EXIT_SUCCESS ? kFuzzTestControllerSuccess
                             : kFuzzTestControllerFailure;
}
