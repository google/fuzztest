// Copyright 2026 The FuzzTest Authors.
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
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "absl/base/attributes.h"
#include "absl/base/no_destructor.h"
#include "absl/base/nullability.h"
#include "./centipede/engine_abi.h"
#include "./centipede/engine_flag_helper.h"
#include "./centipede/engine_worker_abi.h"
#include "./centipede/feature.h"
#include "./centipede/runner_request.h"
#include "./centipede/runner_result.h"
#include "./centipede/shared_memory_blob_sequence.h"
#include "./common/defs.h"
#include "./framework_shared/internal/execution_metadata.h"

namespace fuzztest::internal {

namespace {

// Logging needs to be signal-safe and thread-safe.

struct LogErrNo {
  int saved_errno = errno;
};
struct LogLnSync {};

void WorkerLog() {}

template <typename T, typename... Rest>
void WorkerLog(const T& first, const Rest&... rest) {
  if constexpr (std::is_same_v<LogErrNo, T>) {
    char err_buf[80];
    const auto err_str = [&]() -> std::string_view {
      static constexpr std::string_view kFallbackMsg = "[strerror_r failed]";
      auto result = strerror_r(first.saved_errno, err_buf, sizeof(err_buf));
      constexpr bool xsi_strerror_r = std::is_same_v<decltype(result), int>;
      constexpr bool gnu_strerror_r = std::is_same_v<decltype(result), char*>;
      static_assert(xsi_strerror_r || gnu_strerror_r,
                    "unsupported strerror_r return type");
      if constexpr (xsi_strerror_r) {
        if (result != 0) return kFallbackMsg;
        return err_buf;
      } else if constexpr (gnu_strerror_r) {
        if (result == nullptr) return kFallbackMsg;
        return result;
      }
    }();
    WorkerLog(err_str);
  } else if constexpr (std::is_same_v<LogLnSync, T>) {
    write(STDERR_FILENO, "\n", 1);
    fsync(STDERR_FILENO);
  } else {
    std::string_view sv = first;
    while (!sv.empty()) {
      const int r = write(STDERR_FILENO, sv.data(), sv.size());
      if (r <= 0) break;
      sv = sv.substr(r);
    }
  }
  WorkerLog(rest...);
}

void WorkerEmitError(std::string_view message);

inline void WorkerCheck(bool condition, std::string_view error) {
  if (!condition) {
    WorkerEmitError(error);
    std::_Exit(1);
  }
}
const char* absl_nullable GetWorkerFlagsEnv() {
  static const char* flags = []() -> const char* {
    // TODO(xinhaoyuan): Rename the env name to FUZZTEST_WORKER_FLAGS.
    if (const char* env = std::getenv("CENTIPEDE_RUNNER_FLAGS")) {
      WorkerLog("Worker flags: ", env);
      char* env_copy = strdup(env);
      if (env_copy == nullptr) {
        // This should rarely happen.
        WorkerLog("Failed to copy the flags env due to allocation failure");
        std::_Exit(1);
      }
      return env_copy;
    }
    return nullptr;
  }();
  return flags;
}

// The first call of this function must be outside of signal handlers since it
// allocates memory (enforced by `WorkerInitEarly`). After that it would be
// signal-safe.
const EngineFlagHelper& GetWorkerFlags() {
  static const absl::NoDestructor<EngineFlagHelper> worker_flags(
      GetWorkerFlagsEnv());
  return *worker_flags;
}

template <typename... C>
void TrySetFileContents(const char* absl_nonnull path, bool append,
                        C... contents) {
  // Needs to be signal-safe.
  int f = open(path, O_CREAT | O_WRONLY | (append ? O_APPEND : O_TRUNC),
               /*mode=*/0660);
  if (f == -1) {
    WorkerLog("cannot open path ", path, ": ", LogErrNo{}, LogLnSync{});
    return;
  }
  ([&] {
    std::string_view sv = contents;
    while (!sv.empty()) {
      const int r = write(f, sv.data(), sv.size());
      if (r < 0) {
        WorkerLog("write() failed on ", path, ": ", LogErrNo{}, LogLnSync{});
        return false;
      }
      if (r == 0) {
        WorkerLog("write() on ", path,
                  " returns 0 unexpectedly. Stopping writing the file.");
        return false;
      }
      sv = sv.substr(r);
    }
    return true;
  }() &&
   ...);  // NOLINT - stop fighting with auto-fomatting.
  if (fsync(f) != 0) {
    WorkerLog("fsync() failed on ", path, ": ", LogErrNo{}, LogLnSync{});
  }
  if (close(f) != 0) {
    WorkerLog("close() failed on ", path, ": ", LogErrNo{}, LogLnSync{});
  }
}

enum class WorkerAction {
  kGetBinaryId,
  kListTests,
  kTestGetSeeds,
  kTestMutate,
  kTestExecute,
  kNoOp,
};

constexpr std::string_view kWorkerBinaryIdOutputFlagHeader =
    "binary_id_output=";
constexpr std::string_view kWorkerTestNameFlagHeader = "test=";
constexpr std::string_view kWorkerTestListingOutputFlagHeader =
    "test_listing_output=";
constexpr std::string_view kWorkerTestGetSeedsOutputDirFlagHeader =
    "arg1=";  // TODO: Use better flag names when standardizing the protocol.
constexpr std::string_view kWorkerFailureDescriptionPathFlagHeader =
    "failure_description_path=";
constexpr std::string_view kWorkerFailureSignaturePathFlagHeader =
    "failure_signature_path=";
constexpr std::string_view kWorkerInputsBlobSequencePathFlagHeader =
    "arg1=";  // TODO: Use better flag names when standardizing the protocol.
constexpr std::string_view kWorkerOutputsBlobSequencePathFlagHeader =
    "arg2=";  // TODO: Use better flag names when standardizing the protocol.
constexpr std::string_view kWorkerPersistentModeSocketPathFlagHeader =
    "persistent_mode_socket=";  // TODO: Use better flag names when
                                // standardizing the protocol.
constexpr std::string_view kWorkerCrossOverLevel = "crossover_level=";
constexpr std::string_view kWorkerMinSeeds = "min_seeds=";
constexpr std::string_view kWorkerShmemSizeMbFlagHeader = "shmem_size_mb=";

struct WorkerState {
  std::atomic<bool> has_failure_output = false;
  std::atomic<bool> has_error = false;
  std::atomic<bool> in_adapter_execute = false;
  std::atomic<bool> has_finding = false;
  std::atomic<bool> saved_binary_id = false;

  void ResetForPersistentMode() {
    has_failure_output.store(false, std::memory_order_relaxed);
    has_finding.store(false, std::memory_order_relaxed);
  }
};

WorkerState& GetWorkerState() {
  static WorkerState worker_state;
  return worker_state;
}

#define WORKER_STRINGIFY_EXPANDED(o) #o
#define WORKER_STRINGIFY(o) WORKER_STRINGIFY_EXPANDED(o)
#define WORKER_CHECK_FOR_ERROR()                                             \
  do {                                                                       \
    WorkerCheck(!GetWorkerState().has_error.load(std::memory_order_relaxed), \
                "Worker must not have error on " __FILE__                    \
                ":" WORKER_STRINGIFY(__LINE__));                             \
  } while (0)

bool WorkerEmitFailureOutput(std::string_view prefix,
                             std::string_view message) {
  bool ignored = GetWorkerState().has_failure_output.exchange(true);
  if (!ignored) {
    if (const char* failure_description_path = GetWorkerFlags().GetStringFlag(
            kWorkerFailureDescriptionPathFlagHeader);
        failure_description_path != nullptr) {
      TrySetFileContents(failure_description_path,
                         /*append=*/false, prefix, message);
    } else {
      ignored = true;
    }
  }
  if (ignored) {
    WorkerLog("Ignored emitting failure output: ", message, LogLnSync{});
  } else {
    WorkerLog("Emitted failure output: ", message, LogLnSync{});
  }
  return !ignored;
}

void WorkerEmitError(std::string_view message) {
  GetWorkerState().has_error = true;
  WorkerEmitFailureOutput("SETUP FAILURE: ", message);
}

// TODO(xinhaoyuan): Some of them are planned to be removed.
static constexpr std::array<std::string_view, 3> kNonFindingPrefixes = {
    "SETUP FAILURE:",
    "IGNORED FAILURE:",
    "SKIPPED TEST:",
};

void WorkerEmitFinding(std::string_view description,
                       std::string_view signature) {
  WorkerCheck(
      GetWorkerState().in_adapter_execute.load(std::memory_order_relaxed),
      "Must emit finding in adapter execute");
  for (auto bad_prefix : kNonFindingPrefixes) {
    if (description.substr(0, bad_prefix.size()) == bad_prefix) {
      WorkerLog("Got bad prefix in the finding description: ", description);
      WorkerEmitError("Bad prefix in the finding description");
      return;
    }
  }
  const bool ignored = GetWorkerState().has_finding.exchange(true);
  if (!ignored) {
    WorkerCheck(WorkerEmitFailureOutput(/*prefix=*/"", description),
                "Failed to emit failure output for the finding");
    if (const char* finding_signature_path = GetWorkerFlags().GetStringFlag(
            kWorkerFailureSignaturePathFlagHeader);
        finding_signature_path != nullptr) {
      TrySetFileContents(finding_signature_path,
                         /*append=*/false, signature);
    }
  }

  if (ignored) {
    WorkerLog("Ignored emitting finding ", description, LogLnSync{});
  } else {
    WorkerLog("Emitted finding ", description, LogLnSync{});
  }
}

inline std::string_view ToStringView(
    const FuzzTestBytesView* absl_nonnull bytes_view) {
  return {reinterpret_cast<const char*>(bytes_view->data), bytes_view->size};
}

inline std::string_view ToStringView(const std::vector<uint8_t>& bytes) {
  return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

// Zero initialized.
int persistent_mode_socket;

size_t GetShmemSize() {
  static auto result = []() -> size_t {
    const uint64_t shmem_size_mb =
        GetWorkerFlags().GetIntFlag(kWorkerShmemSizeMbFlagHeader, 0);
    return static_cast<size_t>(shmem_size_mb) << 20;
  }();
  return result;
}

BlobSequence* GetInputsBlobSequence() {
  static auto result = []() -> BlobSequence* {
    const size_t shmem_size = GetShmemSize();
    if (shmem_size == 0) {
      return nullptr;
    }
    const char* input_path =
        GetWorkerFlags().GetStringFlag(kWorkerInputsBlobSequencePathFlagHeader);
    WorkerCheck(input_path != nullptr, "inputs blob sequence is missing");
    return new SharedMemoryBlobSequence(input_path, shmem_size);
  }();
  return result;
}

BlobSequence* GetOutputsBlobSequence() {
  static auto result = []() -> BlobSequence* {
    const size_t shmem_size = GetShmemSize();
    if (shmem_size == 0) {
      return nullptr;
    }
    const char* output_path = GetWorkerFlags().GetStringFlag(
        kWorkerOutputsBlobSequencePathFlagHeader);
    WorkerCheck(output_path != nullptr, "outputs blob sequence is missing");
    return new SharedMemoryBlobSequence(output_path, shmem_size);
  }();
  return result;
}

int GetCrossOverLevel() {
  static int result = []() {
    const uint64_t cross_over_level =
        GetWorkerFlags().GetIntFlag(kWorkerCrossOverLevel, 50);
    if (cross_over_level <= 100) return static_cast<int>(cross_over_level);
    // Default
    return 50;
  }();
  return result;
}

std::optional<WorkerAction> GetWorkerAction() {
  static auto worker_action = []() -> std::optional<WorkerAction> {
    if (GetWorkerFlags().HasSwitchFlag("dump_configuration")) {
      return WorkerAction::kNoOp;
    }
    if (GetWorkerFlags().HasSwitchFlag("dump_binary_id")) {
      return WorkerAction::kGetBinaryId;
    }
    if (GetWorkerFlags().HasSwitchFlag("list_tests")) {
      return WorkerAction::kListTests;
    }
    if (GetWorkerFlags().HasSwitchFlag("dump_seed_inputs")) {
      return WorkerAction::kTestGetSeeds;
    }
    auto* inputs_blobseq = GetInputsBlobSequence();
    if (inputs_blobseq == nullptr) {
      return std::nullopt;
    }
    auto request_type_blob = inputs_blobseq->Read();
    if (IsMutationRequest(request_type_blob)) {
      inputs_blobseq->Reset();
      return WorkerAction::kTestMutate;
    }
    if (IsExecutionRequest(request_type_blob)) {
      inputs_blobseq->Reset();
      return WorkerAction::kTestExecute;
    }
    return std::nullopt;
  }();
  return worker_action;
}

FuzzTestBytesSink GetBytesSinkTo(std::vector<uint8_t>& bytes) {
  return {
      /*ctx=*/reinterpret_cast<FuzzTestBytesSinkCtx*>(&bytes),
      /*Emit=*/[](FuzzTestBytesSinkCtx* ctx, const FuzzTestBytesView* view) {
        auto* output = reinterpret_cast<decltype(&bytes)>(ctx);
        output->insert(output->end(), view->data, view->data + view->size);
      }};
}

// The serialized input metadata collected from an adapter, by type.
struct SerializedInputMetadata {
  std::vector<uint8_t> mutation_hints;
  std::vector<uint8_t> persistent;

  void clear() {
    mutation_hints.clear();
    persistent.clear();
  }
};

FuzzTestInputMetadataSink GetInputMetadataSinkTo(
    SerializedInputMetadata& metadata) {
  return {/*ctx=*/reinterpret_cast<FuzzTestInputMetadataSinkCtx*>(&metadata),
          /*Emit=*/[](FuzzTestInputMetadataSinkCtx* ctx,
                      const FuzzTestInputMetadataView* view) {
            auto* output = reinterpret_cast<SerializedInputMetadata*>(ctx);
            std::vector<uint8_t>* bytes = nullptr;
            switch (view->type) {
              case kFuzzTestInputMetadataMutationHints:
                bytes = &output->mutation_hints;
                break;
              case kFuzzTestInputMetadataPersistent:
                bytes = &output->persistent;
                break;
            }
            // Ignore metadata of unknown types.
            if (bytes == nullptr) return;
            bytes->insert(bytes->end(), view->bytes.data,
                          view->bytes.data + view->bytes.size);
          }};
}

FuzzTestInputSink GetInputSinkTo(std::vector<FuzzTestInputHandle>& inputs) {
  return {/*ctx=*/reinterpret_cast<FuzzTestInputSinkCtx*>(&inputs),
          /*Emit=*/[](FuzzTestInputSinkCtx* ctx, FuzzTestInputHandle input) {
            auto* output = reinterpret_cast<decltype(&inputs)>(ctx);
            output->push_back(input);
          }};
}

ABSL_ATTRIBUTE_NO_SANITIZE_CFI void WorkerDoGetBinaryId(
    const FuzzTestAdapterManager& manager) {
  if (GetWorkerState().saved_binary_id.exchange(true)) return;
  const char* binary_id_output_path =
      GetWorkerFlags().GetStringFlag(kWorkerBinaryIdOutputFlagHeader);
  WorkerCheck(binary_id_output_path != nullptr,
              "binary ID output path is not set");
  std::vector<uint8_t> binary_id;
  const auto sink = GetBytesSinkTo(binary_id);
  manager.GetBinaryId(manager.ctx, &sink);
  WORKER_CHECK_FOR_ERROR();
  TrySetFileContents(binary_id_output_path,
                     /*append=*/false, ToStringView(binary_id));
}

void WorkerDoListCurrentTest(std::string_view test_name) {
  const char* test_listing_output_path =
      GetWorkerFlags().GetStringFlag(kWorkerTestListingOutputFlagHeader);
  WorkerCheck(test_listing_output_path != nullptr,
              "binary ID output path is not set");
  TrySetFileContents(test_listing_output_path,
                     /*append=*/true, test_name, "\n");
}

ABSL_ATTRIBUTE_NO_SANITIZE_CFI void WorkerDoGetSeeds(
    const FuzzTestAdapter& adapter) {
  std::vector<FuzzTestInputHandle> seed_handles;
  const auto sink = GetInputSinkTo(seed_handles);
  if (adapter.GetPresetSeedInputs != nullptr) {
    adapter.GetPresetSeedInputs(adapter.ctx, &sink);
    WORKER_CHECK_FOR_ERROR();
  }

  const size_t min_seeds = GetWorkerFlags().GetIntFlag(kWorkerMinSeeds, 32);
  while (seed_handles.size() < min_seeds) {
    const size_t prev_size = seed_handles.size();
    adapter.GetRandomSeedInput(adapter.ctx, &sink);
    WorkerCheck(seed_handles.size() == prev_size + 1,
                "GetRandomSeedInput must emit exactly one input");
  }

  static const char* output_dir =
      GetWorkerFlags().GetStringFlag(kWorkerTestGetSeedsOutputDirFlagHeader);
  WorkerCheck(output_dir != nullptr, "seeds output path must be specified");

  for (size_t i = 0; i < seed_handles.size(); ++i) {
    char seed_path_buf[PATH_MAX];
    const size_t num_path_chars =
        snprintf(seed_path_buf, PATH_MAX, "%s/%09lu", output_dir, i);
    WorkerCheck(num_path_chars < PATH_MAX, "seed path reaches PATH_MAX");
    std::vector<uint8_t> serialized_input;
    const auto sink = GetBytesSinkTo(serialized_input);
    adapter.SerializeInputContent(adapter.ctx, seed_handles[i], &sink);
    FILE* output_file = fopen(seed_path_buf, "w");
    WorkerCheck(output_file != nullptr, "failed to open the seed file");
    const size_t num_bytes_written = fwrite(
        serialized_input.data(), 1, serialized_input.size(), output_file);
    WorkerCheck(num_bytes_written == serialized_input.size(),
                "wrong number of bytes written for seed");
    fclose(output_file);
    adapter.FreeInput(adapter.ctx, seed_handles[i]);
  }
}

// Returns the current time in microseconds.
uint64_t TimeInUsec() {
  struct timeval tv = {};
  constexpr size_t kUsecInSec = 1000000;
  gettimeofday(&tv, nullptr);
  return tv.tv_sec * kUsecInSec + tv.tv_usec;
}

ABSL_ATTRIBUTE_NO_SANITIZE_CFI void WorkerDoMutate(
    const FuzzTestAdapter& adapter) {
  auto* inputs_blobseq = GetInputsBlobSequence();
  auto* outputs_blobseq = GetOutputsBlobSequence();
  WorkerCheck(inputs_blobseq != nullptr && outputs_blobseq != nullptr,
              "inputs/outputs blob sequences must be specified");

  WorkerCheck(MutationResult::WriteHasCustomMutator(true, *outputs_blobseq),
              "Failed to write custom mutator indicator!");

  // Read max_num_mutants.
  size_t num_mutants = 0;
  size_t num_inputs = 0;
  WorkerCheck(IsMutationRequest(inputs_blobseq->Read()),
              "Not mutation request!");
  WorkerCheck(IsNumMutants(inputs_blobseq->Read(), num_mutants),
              "No num mutants");
  WorkerCheck(IsNumInputs(inputs_blobseq->Read(), num_inputs), "No num inputs");

  std::vector<FuzzTestInputHandle> origin_inputs;
  std::vector<FuzzTestInputHandle> emitted_inputs;
  const auto input_sink = GetInputSinkTo(emitted_inputs);
  origin_inputs.reserve(num_inputs);
  for (size_t i = 0; i < num_inputs; ++i) {
    // If inputs_blobseq have overflown in the engine, we still want to
    // handle the first few inputs.
    ExecutionMetadata metadata;
    if (!IsExecutionMetadata(inputs_blobseq->Read(), metadata)) {
      break;
    }
    auto blob = inputs_blobseq->Read();
    if (!IsDataInput(blob)) break;
    emitted_inputs.clear();
    auto input_content = FuzzTestBytesView{blob.data, blob.size};
    const auto input_metadata = FuzzTestInputMetadataView{
        kFuzzTestInputMetadataMutationHints,
        {metadata.cmp_data.data(), metadata.cmp_data.size()}};
    adapter.DeserializeInputContent(adapter.ctx, &input_content, &input_sink);
    WORKER_CHECK_FOR_ERROR();
    WorkerCheck(emitted_inputs.size() == 1,
                "DeserializeInputContent must emit exactly one input");
    if (adapter.UpdateInputMetadata != nullptr) {
      adapter.UpdateInputMetadata(adapter.ctx, &input_metadata,
                                  emitted_inputs[0]);
    }
    WORKER_CHECK_FOR_ERROR();
    origin_inputs.push_back(emitted_inputs[0]);
  }

  if (origin_inputs.empty()) return;

  std::vector<uint8_t> mutant_bytes;
  const auto mutant_bytes_sink = GetBytesSinkTo(mutant_bytes);
  auto seed = static_cast<unsigned int>(TimeInUsec());
  for (size_t i = 0; i < num_mutants; ++i) {
    // Assume RAND_MAX is large enough and not worry about fairness for now.
    const auto origin = rand_r(&seed) % origin_inputs.size();
    emitted_inputs.clear();
    const bool do_cross_over = adapter.CrossOver != nullptr &&
                               rand_r(&seed) % 100 < GetCrossOverLevel();
    if (do_cross_over) {
      const auto other = rand_r(&seed) % origin_inputs.size();
      adapter.CrossOver(adapter.ctx, origin_inputs[origin],
                        origin_inputs[other], &input_sink);
    } else {
      adapter.Mutate(adapter.ctx, origin_inputs[origin], /*shrink=*/0,
                     &input_sink);
    }
    WORKER_CHECK_FOR_ERROR();
    WorkerCheck(emitted_inputs.size() == 1,
                do_cross_over ? "CrossOver must emit exactly one input"
                              : "Mutate must emit exactly one input");
    mutant_bytes.clear();
    adapter.SerializeInputContent(adapter.ctx, emitted_inputs[0],
                                  &mutant_bytes_sink);
    adapter.FreeInput(adapter.ctx, emitted_inputs[0]);
    WORKER_CHECK_FOR_ERROR();
    (void)MutationResult::WriteMutant(MutantRef{mutant_bytes, origin},
                                      *outputs_blobseq);
  }

  for (auto input : origin_inputs) {
    adapter.FreeInput(adapter.ctx, input);
    WORKER_CHECK_FOR_ERROR();
  }
}

template <typename T>
constexpr T Bits(T v, size_t begin, size_t size) {
  return (v >> begin) & ((T{1} << size) - 1);
}

struct CoverageDomainConfiguration {
  bool registered = false;
  std::string name;
  uint8_t feature_id_bit_size;
  uint8_t counter_bit_size;
};
std::array<CoverageDomainConfiguration, 1 << kFuzzTestCoverageDomainIdBitSize>
    coverage_domains;

ABSL_ATTRIBUTE_NO_SANITIZE_CFI void SetUpCoverageDomains(
    const FuzzTestAdapter& adapter,
    const FuzzTestCoverageDomainRegistry* registry) {
  adapter.SetUpCoverageDomains(adapter.ctx, registry);
}

ABSL_ATTRIBUTE_NO_SANITIZE_CFI void WorkerDoExecute(
    const FuzzTestAdapter& adapter) {
  auto* inputs_blobseq = GetInputsBlobSequence();
  auto* outputs_blobseq = GetOutputsBlobSequence();
  WorkerCheck(inputs_blobseq != nullptr && outputs_blobseq != nullptr,
              "inputs/ouptuts blob sequence must exist");

  size_t num_inputs = 0;
  WorkerCheck(IsExecutionRequest(inputs_blobseq->Read()),
              "not an execution request");
  WorkerCheck(IsNumInputs(inputs_blobseq->Read(), num_inputs),
              "failed to read num_inputs");

  [[maybe_unused]] static bool get_coverage_domain = [&] {
    FuzzTestCoverageDomainRegistry registry = {
        /*ctx=*/nullptr,
        /*Register=*/[](FuzzTestCoverageDomainRegistryCtx* ctx,
                        const FuzzTestCoverageDomain* domain) {
          WorkerCheck(
              domain->domain_id < (1 << kFuzzTestCoverageDomainIdBitSize),
              "domain ID is too large");
          WorkerCheck(
              domain->feature_id_bit_size <= kFuzzTestCoverageFeatureIdBitSize,
              "domain feature id bit size is too large");
          WorkerCheck(
              domain->counter_bit_size <= kFuzzTestCoverageCounterBitSize,
              "domain counter bit size is too large");
          WorkerCheck(!coverage_domains[domain->domain_id].registered,
                      "domain ID is already registered");
          coverage_domains[domain->domain_id].registered = true;
          coverage_domains[domain->domain_id].name =
              ToStringView(&domain->name);
          coverage_domains[domain->domain_id].feature_id_bit_size =
              domain->feature_id_bit_size;
          coverage_domains[domain->domain_id].counter_bit_size =
              domain->counter_bit_size;
        }};
    SetUpCoverageDomains(adapter, &registry);
    return true;
  }();

  // Utils to get execution stats.

  class Timer {
   public:
    uint64_t UsecSinceLast() {
      const uint64_t t = TimeInUsec();
      const uint64_t ret = t - last_time_usec_;
      last_time_usec_ = t;
      return ret;
    };

   private:
    uint64_t last_time_usec_ = TimeInUsec();
  } timer;

  auto GetPeakRSSMb = []() -> size_t {
    struct rusage usage = {};
    if (getrusage(RUSAGE_SELF, &usage) != 0) return 0;
#ifdef __APPLE__
    // On MacOS, the unit seems to be byte according to experiment, while some
    // documents mentioned KiB. This could depend on OS variants.
    return usage.ru_maxrss >> 20;
#else   // __APPLE__
    // On Linux, ru_maxrss is in KiB
    return usage.ru_maxrss >> 10;
#endif  // __APPLE__
  };

  // In-loop variables declared outside to save allocations.
  std::vector<uint64_t> features;
  SerializedInputMetadata serialized_metadata;
  const auto metadata_sink = GetInputMetadataSinkTo(serialized_metadata);
  std::vector<FuzzTestInputHandle> emitted_inputs;
  const auto input_sink = GetInputSinkTo(emitted_inputs);

  for (size_t i = 0; i < num_inputs; i++) {
    // The stats gathered here are slightly different than
    // the original definition: Here the exec_time_usec will cover the time used
    // to process coverage feedback, which is usually fine for the purpose of
    // corpus scheduling, but coverage processing can be non-deterministic due
    // to optimization. E.g. Execute() may perform deep and slow cleanup on
    // the beginning of consecutive Execute() calls to reduce noise.
    //
    // TODO(xinhaoyuan): Consider improving it. E.g. let user override stats.
    ExecutionResult::Stats stats = {};
    (void)timer.UsecSinceLast();
    const auto first_blob = inputs_blobseq->Read();
    if (!first_blob.IsValid()) return;  // no more blobs to read.
    // The data input may be preceded by its persistent metadata, which is
    // passed to the adapter before `Execute`.
    const bool has_persistent_metadata = IsPersistentMetadata(first_blob);
    const auto persistent_metadata = FuzzTestInputMetadataView{
        kFuzzTestInputMetadataPersistent,
        {has_persistent_metadata ? first_blob.data : nullptr,
         has_persistent_metadata ? first_blob.size : 0}};
    const auto blob =
        has_persistent_metadata ? inputs_blobseq->Read() : first_blob;
    // The inputs blob sequence may have overflown between the two blobs.
    if (!blob.IsValid()) return;
    WorkerCheck(IsDataInput(blob), "Must read data input");

    if (!BatchResult::WriteInputBegin(*outputs_blobseq)) {
      WorkerLog("failed to write input begin");
      break;
    }

    emitted_inputs.clear();
    const auto input_content = FuzzTestBytesView{blob.data, blob.size};
    adapter.DeserializeInputContent(adapter.ctx, &input_content, &input_sink);
    WORKER_CHECK_FOR_ERROR();
    WorkerCheck(emitted_inputs.size() == 1,
                "Deserialize must emit exactly one input");
    auto input = emitted_inputs[0];
    if (has_persistent_metadata && adapter.UpdateInputMetadata != nullptr) {
      adapter.UpdateInputMetadata(adapter.ctx, &persistent_metadata, input);
      WORKER_CHECK_FOR_ERROR();
    }

    features.clear();
    FuzzTestFeedbackSink feedback_sink = {
        /*ctx=*/reinterpret_cast<FuzzTestFeedbackSinkCtx*>(&features),
        /*EmitFeatures=*/[](FuzzTestFeedbackSinkCtx* ctx,
                            const FuzzTestUint64sView* features) {
          auto* output = reinterpret_cast<std::vector<uint64_t>*>(ctx);
          output->insert(output->end(), features->data,
                         features->data + features->size);
        }};

    GetWorkerState().in_adapter_execute = true;
    stats.prep_time_usec = timer.UsecSinceLast();
    adapter.Execute(adapter.ctx, input, &feedback_sink);
    stats.exec_time_usec = timer.UsecSinceLast();
    GetWorkerState().in_adapter_execute = false;
    WORKER_CHECK_FOR_ERROR();

    serialized_metadata.clear();
    if (adapter.SerializeInputMetadata != nullptr) {
      adapter.SerializeInputMetadata(adapter.ctx, input, &metadata_sink);
    }
    adapter.FreeInput(adapter.ctx, input);
    WORKER_CHECK_FOR_ERROR();

    if (GetWorkerState().has_finding.load(std::memory_order_relaxed)) return;

    // Convert to the Centipede feature layout with possible loss.
    for (auto& feature : features) {
      const uint64_t domain_id =
          Bits(feature, kFuzzTestCoverageDomainIdStartBit,
               kFuzzTestCoverageDomainIdBitSize);
      WorkerCheck(coverage_domains[domain_id].registered,
                  "Emitted features in unregistered domain");
      const auto& domain = coverage_domains[domain_id];
      uint64_t feature_id = Bits(feature, kFuzzTestCoverageFeatureIdStartBit,
                                 domain.feature_id_bit_size);
      uint64_t counter = Bits(feature, kFuzzTestCoverageCounterStartBit,
                              domain.counter_bit_size);
      if (coverage_domains[domain_id].counter_bit_size > 0) {
        // Assume that `domain_id` is one of the scoring domains in Centipede,
        // which uses the lower 6 bits for the counter value. The conversion is
        // done by shifting the 6 highest bits of `counter` into the lower bits
        // of `feature_id`. The higher bits of `feature_id` can possibly be
        // truncated. These should not be concerns for sancov features. For
        // other feedback sources, the loss can cause lower effectiveness but it
        // should not break the fuzzing.
        counter =
            Bits(counter, std::max<size_t>(6, domain.counter_bit_size) - 6, 6);
        feature_id = (feature_id << 6) | counter;
      }
      feature = feature_domains::Domain{domain_id}.ConvertToMe(feature_id);
    }

    if (!BatchResult::WriteOneFeatureVec(features.data(), features.size(),
                                         *outputs_blobseq)) {
      WorkerLog("failed to write feedback");
      break;
    }
    if (!BatchResult::WriteMetadata(serialized_metadata.mutation_hints,
                                    *outputs_blobseq) ||
        !BatchResult::WritePersistentMetadata(serialized_metadata.persistent,
                                              *outputs_blobseq)) {
      WorkerLog("failed to write input metadata");
      break;
    }
    stats.post_time_usec = timer.UsecSinceLast();
    stats.peak_rss_mb = GetPeakRSSMb();
    if (!BatchResult::WriteStats(stats, *outputs_blobseq)) {
      WorkerLog("failed to write stats");
      break;
    }
    if (!BatchResult::WriteInputEnd(*outputs_blobseq)) {
      WorkerLog("failed to write input end");
      break;
    }
  }
}

const char* FuzzTestWorkerGetTestName() {
  static auto test_name = []() -> const char* {
    return GetWorkerFlags().GetStringFlag(kWorkerTestNameFlagHeader);
  }();
  return test_name;
}

// Reads `size` bytes to `data` from `fd` with retries (assuming `fd` is
// blocking so there is no busy-spinning). Returns true if all bytes are
// read, false otherwise due to errors.
bool ReadAll(int fd, char* data, size_t size) {
  while (size > 0) {
    ssize_t r = read(fd, data, size);
    if (r > 0) {
      // read() guarantees r <= size
      data += r;
      size -= r;
      continue;
    }
    if (r == -1 && errno == EINTR) continue;
    return false;
  }
  return true;
}

// Writes `size` bytes from `data` to `fd` with retries (assuming `fd` is
// blocking so there is no busy-spinning). Returns true if all bytes are
// written, false otherwise due to errors.
bool WriteAll(int fd, const char* data, size_t size) {
  while (size > 0) {
    ssize_t r = write(fd, data, size);
    if (r > 0) {
      // write() guarantees r <= size
      data += r;
      size -= r;
      continue;
    }
    if (r == -1 && errno == EINTR) continue;
    return false;
  }
  return true;
}

void HandlePersistentMode(const FuzzTestAdapter& adapter) {
  auto* inputs_blobseq = GetInputsBlobSequence();
  auto* outputs_blobseq = GetOutputsBlobSequence();
  bool first = true;
  while (true) {
    PersistentModeRequest req;
    if (!ReadAll(persistent_mode_socket, reinterpret_cast<char*>(&req), 1)) {
      WorkerLog("Failed to read request from persistent mode socket: ",
                LogErrNo{}, LogLnSync{});
      return;
    }
    if (first) {
      first = false;
      WorkerLog("FuzzTest engine worker enter persistent mode", LogLnSync{});
    } else {
      // Reset stdout/stderr.
      for (int fd = 1; fd <= 2; fd++) {
        lseek(fd, 0, SEEK_SET);
        // NOTE: Allow ftruncate() to fail by ignoring its return; that's okay
        // to happen when the stdout/stderr are not redirected to a file.
        (void)ftruncate(fd, 0);
      }
      WorkerLog(
          "FuzzTest engine worker (",
          req == PersistentModeRequest::kExit ? "exiting persistent mode"
                                              : "persistent mode batch",
          "); flags: ", GetWorkerFlagsEnv() ? GetWorkerFlagsEnv() : "(unset)",
          LogLnSync{});
    }
    if (req == PersistentModeRequest::kExit) break;
    WorkerCheck(req == PersistentModeRequest::kRunBatch,
                "Unknown persistent mode request");

    inputs_blobseq->Reset();
    outputs_blobseq->Reset();

    GetWorkerState().ResetForPersistentMode();

    // Read the first blob. It indicates what further actions to take.
    auto request_type_blob = inputs_blobseq->Read();
    if (IsMutationRequest(request_type_blob)) {
      inputs_blobseq->Reset();
      WorkerDoMutate(adapter);
    } else if (IsExecutionRequest(request_type_blob)) {
      inputs_blobseq->Reset();
      WorkerDoExecute(adapter);
    } else {
      WorkerCheck(false, "Unknown shmem request");
    }

    const int result =
        GetWorkerState().has_finding.load(std::memory_order_relaxed)
            ? EXIT_FAILURE
            : EXIT_SUCCESS;
    if (!WriteAll(persistent_mode_socket,
                  reinterpret_cast<const char*>(&result), sizeof(result))) {
      WorkerLog("Failed to write response to the persistent mode socket: ",
                LogErrNo{}, LogLnSync{});
      return;
    }
  }
}

ABSL_ATTRIBUTE_NO_SANITIZE_CFI FuzzTestWorkerStatus
WorkerRun(const FuzzTestAdapterManager& manager) {
  WorkerCheck(GetWorkerFlagsEnv() != nullptr, "worker flags must present");

  if (GetWorkerFlags().HasSwitchFlag("dump_configuration")) {
    return kFuzzTestWorkerSuccess;
  }

  const auto action = GetWorkerAction();
  WorkerCheck(action.has_value(), "No worker action to run");

  if (action == WorkerAction::kNoOp) {
    return kFuzzTestWorkerSuccess;
  }

  if (action == WorkerAction::kGetBinaryId) {
    WorkerDoGetBinaryId(manager);
    return kFuzzTestWorkerSuccess;
  }

  WorkerCheck(manager.GetTestName != nullptr, "GetTestName is not defined");

  std::vector<uint8_t> test_name;
  const auto sink = GetBytesSinkTo(test_name);
  manager.GetTestName(manager.ctx, &sink);
  WORKER_CHECK_FOR_ERROR();

  if (action == WorkerAction::kListTests) {
    WorkerDoListCurrentTest(ToStringView(test_name));
    return kFuzzTestWorkerSuccess;
  }

  const char* worker_test_name = FuzzTestWorkerGetTestName();
  WorkerCheck(worker_test_name != nullptr,
              "Worker requested test name must not be empty");
  if (ToStringView(test_name) != worker_test_name) {
    return kFuzzTestWorkerSuccess;
  }

  static const FuzzTestDiagnosticSink diagnostic_sink = {
      /*ctx=*/nullptr,
      /*EmitError=*/
      [](FuzzTestDiagnosticSinkCtx* ctx, const FuzzTestBytesView* message) {
        WorkerEmitError(ToStringView(message));
      },
      /*EmitWarning=*/
      [](FuzzTestDiagnosticSinkCtx* ctx, const FuzzTestBytesView* message) {
        // TODO(xinhaoyuan): Emit the warning to the engine.
        WorkerLog("Got warning ", ToStringView(message));
      },
      /*EmitFinding=*/
      [](FuzzTestDiagnosticSinkCtx* ctx, const FuzzTestBytesView* description,
         const FuzzTestBytesView* signature) {
        WorkerEmitFinding(ToStringView(description), ToStringView(signature));
      },
  };
  WorkerCheck(manager.ConstructAdapter != nullptr,
              "ConstructAdapter is not defined");
  FuzzTestAdapter adapter = {};
  manager.ConstructAdapter(manager.ctx,
                           /*diagnostic_sink=*/&diagnostic_sink, &adapter);
  WORKER_CHECK_FOR_ERROR();
  WorkerCheck(adapter.SetUpCoverageDomains != nullptr,
              "SetUpCoverageDomains must be defined");
  WorkerCheck(adapter.GetRandomSeedInput != nullptr,
              "GetRandomSeedInput must be defined");
  WorkerCheck(adapter.Execute != nullptr, "Execute must be defined");
  WorkerCheck(adapter.Mutate != nullptr, "Mutate must be defined");
  WorkerCheck(adapter.SerializeInputContent != nullptr,
              "SerializeInputContent must be defined");
  WorkerCheck(adapter.DeserializeInputContent != nullptr,
              "DeserializeInputContent must be defined");
  WorkerCheck(adapter.FreeInput != nullptr, "FreeInput must be defined");
  WorkerCheck(adapter.FreeCtx != nullptr, "FreeCtx must be defined");

  if (persistent_mode_socket > 0) {
    HandlePersistentMode(adapter);
  } else if (action == WorkerAction::kTestGetSeeds) {
    WorkerDoGetSeeds(adapter);
  } else if (action == WorkerAction::kTestMutate) {
    WorkerDoMutate(adapter);
  } else if (action == WorkerAction::kTestExecute) {
    WorkerDoExecute(adapter);
  } else {
    WorkerCheck(false, "unknown worker action to take");
  }

  adapter.FreeCtx(adapter.ctx);  // NOLINT
  WORKER_CHECK_FOR_ERROR();

  return GetWorkerState().has_finding.load(std::memory_order_relaxed)
             ? kFuzzTestWorkerFailure
             : kFuzzTestWorkerSuccess;
}

}  // namespace

// Defined in the fork server library.
extern void ForkServerCallMeVeryEarly();

__attribute__((constructor(200))) void WorkerInitEarly() {
  static bool inited = false;
  if (inited) return;
  inited = true;

  ForkServerCallMeVeryEarly();

  const char* persistent_mode_socket_path =
      GetWorkerFlags().GetStringFlag(kWorkerPersistentModeSocketPathFlagHeader);
  if (persistent_mode_socket_path == nullptr) return;
  persistent_mode_socket = socket(AF_UNIX, SOCK_STREAM, 0);
  if (persistent_mode_socket < 0) {
    WorkerLog(
        "Failed to create persistent mode socket - not running persistent "
        "mode.",
        LogLnSync{});
    return;
  }

  struct sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  const size_t socket_path_len = strlen(persistent_mode_socket_path);
  WorkerCheck(
      socket_path_len < sizeof(addr.sun_path),
      "persistent mode socket path string must be fit in sockaddr_un.sun_path");
  std::memcpy(addr.sun_path, persistent_mode_socket_path, socket_path_len);

  int connect_ret = 0;
  do {
    connect_ret =
        connect(persistent_mode_socket, (struct sockaddr*)&addr, sizeof(addr));
  } while (connect_ret == -1 && errno == EINTR);
  if (connect_ret == -1) {
    WorkerLog("Failed to connect the persistent mode socket to ",
              persistent_mode_socket_path, LogLnSync{});
    (void)close(persistent_mode_socket);
    persistent_mode_socket = -1;
    return;
  }

  int flags = fcntl(persistent_mode_socket, F_GETFD);
  if (flags == -1) {
    WorkerLog(
        "fcntl(F_GETFD) failed on the persistent mode socket - exiting "
        "persistent mode",
        LogLnSync{});
    (void)close(persistent_mode_socket);
    persistent_mode_socket = -1;
    return;
  }
  flags |= FD_CLOEXEC;
  if (fcntl(persistent_mode_socket, F_SETFD, flags) == -1) {
    WorkerLog(
        "fcntl(F_SETFD) failed on the persistent mode socket - exiting "
        "persistent mode",
        LogLnSync{});
    (void)close(persistent_mode_socket);
    persistent_mode_socket = -1;
    return;
  }
  WorkerLog("Persistent mode: connected to ", persistent_mode_socket_path,
            LogLnSync{});
}

}  // namespace fuzztest::internal

namespace {

using ::fuzztest::internal::GetWorkerFlags;
using ::fuzztest::internal::GetWorkerFlagsEnv;
using ::fuzztest::internal::WorkerCheck;
using ::fuzztest::internal::WorkerInitEarly;
using ::fuzztest::internal::WorkerRun;

}  // namespace

void FuzzTestWorkerInitEarly() { WorkerInitEarly(); }

int FuzzTestWorkerIsRequired() {
  static int result = GetWorkerFlagsEnv() != nullptr &&
                      fuzztest::internal::GetWorkerAction().has_value();
  return result;
}

FuzzTestWorkerStatus FuzzTestWorkerMaybeRun(
    const FuzzTestAdapterManager* manager) {
  WorkerCheck(manager != nullptr, "manager must not be nullptr");
  if (!FuzzTestWorkerIsRequired()) {
    return kFuzzTestWorkerNotRequired;
  }
  return WorkerRun(*manager);
}
