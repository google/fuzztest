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

#ifndef FUZZTEST_FRAMEWORK_SHARED_SANCOV_RUNTIME_H_
#define FUZZTEST_FRAMEWORK_SHARED_SANCOV_RUNTIME_H_

// Sancov runtime interface.
//
// This header needs to be C compatible.

#include <stdbool.h>  // NOLINT
#include <stddef.h>
#include <stdint.h>

#include "./centipede/engine_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

// DEPRECATED: only returned by deprecated raw-feature APIs
// (`SanCovRuntimeGetCoverage` and `SanCovRuntimeGetRawFeatures`).
// TODO(b/591357451): Remove once `SanCovRuntimeGetCoverage` and
// `SanCovRuntimeGetRawFeatures` are removed.
struct SanCovRuntimeRawFeatureParts {
  const uint64_t* features;
  size_t num_features;
};

// Callback invoked when the observed stack usage of a thread increases or
// during coverage post-processing. `is_current_stack` is true when called
// synchronously on the thread whose stack grew, and false when called during
// post-processing for a thread's recorded stack usage.
typedef void (*SanCovRuntimeStackLimitCallback)(size_t stack_usage,
                                                bool is_current_stack);

// An overridable hook to get the SanCov runtime flags during initialization.
// The default weak implementation reads the `CENTIPEDE_RUNNER_FLAGS`
// environment variable.
//
// Should return either NULL or a constant string valid for the lifetime of the
// process. Multiple calls should always return the same value.
const char* GetSancovFlags(void);

// Initializes the SanCov runtime. Can be called multiple times; only the first
// call takes effect. Call this before using the runtime during static
// initialization (when initialization order across translation units is
// unspecified).
void SanCovRuntimeInitialize(void);

// Registers a callback for checking stack usage limits, or clears it when
// `callback` is NULL.
void SanCovRuntimeSetStackLimitCallback(
    SanCovRuntimeStackLimitCallback callback);

// Enables (if `traced` is true) or disables (if `traced` is false) SanCov
// feedback tracing on the current thread. Returns the previous `traced` value.
bool SanCovRuntimeSetCurrentThreadTraced(bool traced);

// Sets whether the current thread is ignored when iterating thread-local
// SanCov states (e.g., for internal helper threads that do not execute user
// code).
void SanCovRuntimeSetCurrentThreadIgnored(bool ignored);

// Clears coverage data accumulated so far from sancov callbacks and/or
// interceptors.
//
// Will always clear the thread-local data updated during execution, and if
// `full_clear==true` will clear all accumulated coverage data.
//
// REQUIRES: Must not be called concurrently from multiple threads, nor
// concurrently with `SanCovRuntimeBeginExecution`,
// `SanCovRuntimeEndExecution`, `SanCovRuntimeGetCoverage`,
// `SanCovRuntimePostProcessCoverage`, or `SanCovRuntimeEmitFeatures`
// (accesses unsynchronized process-wide coverage state: counters, bitsets,
// and TLS).
void SanCovRuntimeClearCoverage(bool full_clear);

// Disables SanCov feedback tracing on the current thread while clearing
// coverage data accumulated so far (always clearing thread-local data, and all
// accumulated coverage data if `full_clear` is true), then enables SanCov
// feedback tracing on the current thread.
//
// REQUIRES: Must be called on the same thread as the matching
// `SanCovRuntimeEndExecution` call and any prior `SanCovRuntimeEndExecution`
// call: tracing is toggled only on the calling thread, so a thread where
// `SanCovRuntimeEndExecution` disabled tracing stays untraced until
// `SanCovRuntimeBeginExecution` (or `SanCovRuntimeSetCurrentThreadTraced`) is
// called on that same thread.
// REQUIRES: Must not be called concurrently from multiple threads, nor
// concurrently with `SanCovRuntimeClearCoverage`,
// `SanCovRuntimeEndExecution`, `SanCovRuntimeGetCoverage`,
// `SanCovRuntimePostProcessCoverage`, or `SanCovRuntimeEmitFeatures`
// (accesses unsynchronized process-wide coverage state: counters, bitsets,
// and TLS).
void SanCovRuntimeBeginExecution(bool full_clear);

// Disables SanCov feedback tracing on the current thread and post-processes
// all coverage data, saving it internally for later emission or retrieval.
//
// If `reject_input` is true, no coverage is saved (collected counters and
// bitsets are still cleared).
//
// REQUIRES: Must be called on the same thread as the matching
// `SanCovRuntimeBeginExecution` call, and subsequent
// `SanCovRuntimeBeginExecution` calls must run on that same thread: tracing is
// disabled only on the calling thread and remains off until re-enabled on that
// thread (so callers without thread affinity across executions, such as
// RPC-driven remote coverage, should manage tracing explicitly or use
// `SanCovRuntimeClearCoverage` and `SanCovRuntimePostProcessCoverage`).
// REQUIRES: Must not be called concurrently from multiple threads, nor
// concurrently with `SanCovRuntimeBeginExecution`,
// `SanCovRuntimeClearCoverage`, `SanCovRuntimeGetCoverage`,
// `SanCovRuntimePostProcessCoverage`, or `SanCovRuntimeEmitFeatures`
// (accesses unsynchronized process-wide coverage state: `g_features` and
// counters).
void SanCovRuntimeEndExecution(bool reject_input);

// Post-processes all coverage data, putting it all into an array of features,
// and returning a ptr and the length of this array.
//
// Will return a valid `features` pointer to a 64-bit element array of length
// `num_features`: This feature array is initialized at process startup, and
// its data (belonging to a global state) will remain valid for the duration of
// the process.
//
// If `reject_input==true`, then it will simply empty the feature array.
//
// REQUIRES: Must not be called concurrently from multiple threads, nor
// concurrently with `SanCovRuntimeBeginExecution`,
// `SanCovRuntimeEndExecution`, `SanCovRuntimeClearCoverage`,
// `SanCovRuntimePostProcessCoverage`, or `SanCovRuntimeEmitFeatures`
// (accesses unsynchronized process-wide coverage state: `g_features` and
// counters).
//
// DEPRECATED: the features here are in the raw Centipede layout instead of
// the standard engine layout. Use `SanCovRuntimePostProcessCoverage` +
// `SanCovRuntimeEmitFeatures` to work with the engine.
// TODO(b/591357451): Migrate the remaining `rust/coverage` unit tests to
// `SanCovRuntimeEmitFeatures` (with a `FuzzTestFeedbackSink`) and remove this
// function.
struct SanCovRuntimeRawFeatureParts SanCovRuntimeGetCoverage(bool reject_input);

// Returns the post-processed features in the raw Centipede layout from the
// most recent `SanCovRuntimePostProcessCoverage` call.
//
// DEPRECATED: the features here are in the raw Centipede layout instead of
// the standard engine layout. Use `SanCovRuntimePostProcessCoverage` +
// `SanCovRuntimeEmitFeatures` to work with the engine.
// TODO(b/591357451): Remove once `SanCovRuntimeGetCoverage` is removed,
// `sancov_runtime_test.cc` migrates to `SanCovRuntimeEmitFeatures`, and the
// legacy Centipede runner (`centipede/runner.cc`) is decoupled from this
// runtime (or removed).
struct SanCovRuntimeRawFeatureParts SanCovRuntimeGetRawFeatures(void);

// Converts raw Centipede features in `[features, features + num_features)`
// in-place to the engine feature layout defined in `engine_abi.h`.
//
// DEPRECATED: only needed for legacy `CentipedeSetExecutionResult` support.
// TODO(b/591357451): Remove from this header once the legacy Centipede runner
// (`centipede/runner.cc`) and `CentipedeSetExecutionResult` are decoupled from
// this runtime (or removed), keeping any remaining conversion internal to
// `sancov_runtime.cc`.
void SanCovRuntimeConvertToEngineFeatures(uint64_t* features,
                                          size_t num_features);

// Returns the serialized CMP metadata gathered by the most recent
// `SanCovRuntimePostProcessCoverage` or `SanCovRuntimeEndExecution` call, as
// packed entries of the form `[size: uint8_t][value0: size bytes][value1: size
// bytes]...`. The returned view remains valid until the next
// `SanCovRuntimePostProcessCoverage` or `SanCovRuntimeEndExecution` call.
FuzzTestBytesView SanCovRuntimeGetCmpData(void);

// Registers the SanCov coverage domains. Returns next available domain ID.
//
// REQUIRES: `registry` and `registry->Register` are non-null.
// ENSURES: Calls `registry->Register` on the calling thread, before returning,
// with `registry->ctx` and a domain that is valid for that call and satisfies
// the limits documented on `FuzzTestCoverageDomain`.
// ENSURES: Does not retain or use `registry` after returning.
size_t SanCovRuntimeSetUpCoverageDomains(
    const FuzzTestCoverageDomainRegistry* registry);

// Post-processes all coverage data, and saves it internally for later emission
// and retrieval.
//
// If `reject_input==true`, no coverage would be saved.
//
// REQUIRES: Must not be called concurrently from multiple threads, nor
// concurrently with `SanCovRuntimeBeginExecution`,
// `SanCovRuntimeEndExecution`, `SanCovRuntimeClearCoverage`,
// `SanCovRuntimeGetCoverage`, or `SanCovRuntimeEmitFeatures` (accesses
// unsynchronized process-wide coverage state: `g_features` and counters).
void SanCovRuntimePostProcessCoverage(bool reject_input);

// Emits post-processed SanCov coverage features into the engine `sink`.
//
// Should be called at most once after `SanCovRuntimePostProcessCoverage` or
// `SanCovRuntimeEndExecution` - later calls will emit empty coverage.
//
// REQUIRES: `sink` and `sink->EmitCoverageFeatures` are non-null.
// REQUIRES: Must not be called concurrently from multiple threads, nor
// concurrently with `SanCovRuntimeBeginExecution`,
// `SanCovRuntimeEndExecution`, `SanCovRuntimeClearCoverage`,
// `SanCovRuntimeGetCoverage`, or `SanCovRuntimePostProcessCoverage`, nor
// reentrantly on the calling thread from within `sink->EmitCoverageFeatures`
// (which would mutate unsynchronized `g_features` and invalidate the view
// passed to the callback).
// ENSURES: Calls `sink->EmitCoverageFeatures` once on the calling thread,
// before returning, with `sink->ctx` and a view that is valid for that call.
// ENSURES: Does not retain or use `sink` after returning.
void SanCovRuntimeEmitFeatures(const FuzzTestFeedbackSink* sink);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // FUZZTEST_FRAMEWORK_SHARED_SANCOV_RUNTIME_H_
