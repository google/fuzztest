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
#include <optional>
#include <string>
#include <utility>

#include "absl/container/flat_hash_map.h"
#include "absl/flags/marshalling.h"
#include "absl/status/status.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "./centipede/centipede_callbacks.h"
#include "./centipede/centipede_default_callbacks.h"
#include "./centipede/centipede_interface.h"
#include "./centipede/command.h"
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

// Returns true iff `flags` has at least one flag and can be read safely and
// passed on as C strings: every non-empty view must have a non-null pointer,
// and no flag may contain a NUL byte. Logs the reason otherwise.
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

std::optional<Environment> CreateEnvironmentFromControllerFlags(
    const FuzzTestBytesViews* flags) {
  if (!ValidateControllerFlags(flags)) return std::nullopt;

  absl::flat_hash_map<absl::string_view, absl::string_view> flag_values;
  flag_values.reserve(flags->count);
  for (size_t i = 0; i < flags->count; ++i) {
    const absl::string_view arg = ToStringView(flags->views[i]);
    absl::string_view stripped = arg;
    if (!absl::ConsumePrefix(&stripped, "--")) {
      FUZZTEST_LOG(ERROR) << "Expected flag in --flag=value format, got: "
                          << arg;
      return std::nullopt;
    }

    const size_t eq_pos = stripped.find('=');
    if (eq_pos == absl::string_view::npos || eq_pos == 0) {
      FUZZTEST_LOG(ERROR) << "Expected flag in --flag=value format, got: "
                          << arg;
      return std::nullopt;
    }
    const absl::string_view flag_name = stripped.substr(0, eq_pos);
    const absl::string_view value_str = stripped.substr(eq_pos + 1);
    flag_values[flag_name] = value_str;
  }

  Environment env;
#define CENTIPEDE_FLAG(_TYPE, NAME, _DEFAULT, _DESC)                           \
  if (const auto it = flag_values.find(#NAME); it != flag_values.end()) {      \
    std::string error;                                                         \
    if (!absl::ParseFlag(it->second, &env.NAME, &error)) {                     \
      FUZZTEST_LOG(ERROR) << "Failed to parse value '" << it->second           \
                          << "' for flag --" #NAME                             \
                          << (error.empty() ? "" : absl::StrCat(": ", error)); \
      return std::nullopt;                                                     \
    }                                                                          \
    flag_values.erase(it);                                                     \
  }
#include "./centipede/centipede_flags.inc"
#undef CENTIPEDE_FLAG

  if (!flag_values.empty()) {
    for (const auto& [flag_name, value_str] : flag_values) {
      FUZZTEST_LOG(ERROR) << "Unknown Centipede flag: --" << flag_name << "="
                          << value_str;
    }
    return std::nullopt;
  }

  if (const absl::Status status = env.PostProcess(); !status.ok()) {
    FUZZTEST_LOG(ERROR) << status;
    return std::nullopt;
  }
  return env;
}

FuzzTestControllerStatus RunControllerBinary(absl::string_view binary_path,
                                             const FuzzTestBytesViews* flags) {
  if (binary_path.empty()) {
    FUZZTEST_LOG(ERROR) << "FUZZTEST_CENTIPEDE_BINARY_PATH is empty";
    return kFuzzTestControllerFailure;
  }
  if (!ValidateControllerFlags(flags)) return kFuzzTestControllerFailure;

  Command::Options cmd_options;
  // Run `binary_path` as is: it is a plain path from the environment, not a
  // Centipede command line.
  cmd_options.path_is_literal_binary = true;
  cmd_options.args.reserve(flags->count);
  for (size_t i = 0; i < flags->count; ++i) {
    // `Command` escapes the arguments, so pass them verbatim.
    cmd_options.args.emplace_back(ToStringView(flags->views[i]));
  }

  Command cmd{binary_path, std::move(cmd_options)};
  return cmd.Execute() == EXIT_SUCCESS ? kFuzzTestControllerSuccess
                                       : kFuzzTestControllerFailure;
}

}  // namespace
}  // namespace fuzztest::internal

extern "C" FuzzTestControllerStatus FuzzTestControllerRun(
    const FuzzTestAdapterManager* manager, const FuzzTestBytesViews* flags) {
  if (const char* centipede_binary_path =
          std::getenv("FUZZTEST_CENTIPEDE_BINARY_PATH");
      centipede_binary_path != nullptr) {
    return fuzztest::internal::RunControllerBinary(centipede_binary_path,
                                                   flags);
  }

  const std::optional<fuzztest::internal::Environment> env =
      fuzztest::internal::CreateEnvironmentFromControllerFlags(flags);
  if (!env.has_value()) {
    return kFuzzTestControllerFailure;
  }

  int ret = EXIT_FAILURE;
  if (env->binary.empty() && manager != nullptr) {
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
