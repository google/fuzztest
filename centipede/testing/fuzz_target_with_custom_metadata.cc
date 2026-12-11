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

#include <functional>
#include <string>

#include "absl/base/nullability.h"
#include "./centipede/runner_interface.h"
#include "./common/defs.h"

namespace {

using fuzztest::internal::ByteArray;
using fuzztest::internal::ByteSpan;

// Test target that echoes inbound custom metadata (or "none" when
// SetCustomMetadata was not invoked for the input) together with the input
// bytes via GetCustomMetadata.
class CustomMetadataRunnerCallbacks
    : public fuzztest::internal::RunnerCallbacks {
 public:
  void SetCustomMetadata(void* input, ByteSpan metadata) override {
    pending_input_ = input;
    pending_metadata_.assign(reinterpret_cast<const char*>(metadata.data()),
                             metadata.size());
  }

  bool Execute(void* input) override {
    const auto* bytes = reinterpret_cast<const ByteArray*>(input);
    const std::string input_str(reinterpret_cast<const char*>(bytes->data()),
                                bytes->size());
    std::string response;
    if (pending_input_ == input) {
      response = "echo:" + pending_metadata_ + ":" + input_str;
    } else {
      response = "none:" + input_str;
    }
    pending_input_ = nullptr;
    pending_metadata_.clear();
    response_metadata_.assign(response.begin(), response.end());
    return true;
  }

  ByteArray GetCustomMetadata(void* input) override {
    return response_metadata_;
  }

  bool HasCustomMutator() const override { return false; }

  void* DeserializeInput(ByteSpan input) override {
    return reinterpret_cast<void*>(new ByteArray(input.begin(), input.end()));
  }

  void SerializeInput(
      void* input, const std::function<void(ByteSpan)>& bytes_sink) override {
    const auto* bytes = reinterpret_cast<const ByteArray*>(input);
    bytes_sink(*bytes);
  }

  void FreeInput(void* input) override {
    delete reinterpret_cast<const ByteArray*>(input);
  }

 private:
  void* pending_input_ = nullptr;
  std::string pending_metadata_;
  ByteArray response_metadata_;
};

}  // namespace

int main(int argc, char** absl_nonnull argv) {
  CustomMetadataRunnerCallbacks runner_callbacks;
  return fuzztest::internal::RunnerMain(argc, argv, runner_callbacks);
}
