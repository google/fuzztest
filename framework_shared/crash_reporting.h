// Copyright 2025 Google LLC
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

#ifndef FUZZTEST_FRAMEWORK_SHARED_CRASH_REPORTING_H_
#define FUZZTEST_FRAMEWORK_SHARED_CRASH_REPORTING_H_

// Crash reporting interface.
//
// This header needs to be C-compatible.

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*FuzzTestSanitizerErrorSummaryCallback)(
    const char* crash_type_data, size_t crash_type_size);

// Registers a legacy/custom callback to be invoked with the parsed crash type
// whenever the sanitizer runtime reports an error summary.
//
// When a non-NULL callback is registered, it overrides the default behavior of
// recording sanitizer errors into FuzzTest's shared crash state.
//
// The `(crash_type_data, crash_type_size)` slice passed to `callback` is
// non-null and non-empty (`crash_type_size > 0`), points either to a static
// string literal or into the `error_summary` buffer passed by the sanitizer
// runtime, and is valid for reads for the duration of the callback invocation
// (or longer if the input `error_summary` outlives the call).
void FuzzTestSetSanitizerErrorSummaryCallback(
    FuzzTestSanitizerErrorSummaryCallback callback);

// Formats a crash description into `(out, out_size)`: writes
// `<prefix><crash_type>` and, only if `signature_size > 0`, the metadata line
// `\nCRASH_SIGNATURE=<signature>`. The output is truncated to `out_size` bytes
// and is not null-terminated. Returns the number of bytes written.
//
// Pure and async-signal-safe (does not allocate).
size_t FuzzTestFormatCrashDescription(const char* prefix, size_t prefix_size,
                                      const char* crash_type,
                                      size_t crash_type_size,
                                      const char* signature,
                                      size_t signature_size, char* out,
                                      size_t out_size);

// Computes a stack-based crash signature `<crash_type>:<f0>/<f1>/<f2>` from
// `crash_type` and the top (up to three) application functions on the current
// stack, and writes it into `(out, out_size)`. Writes just `crash_type` if
// there are no application frames, or if another thread is concurrently
// computing a crash signature (see below). The output is truncated to
// `out_size` bytes and is not null-terminated. Returns the number of bytes
// written.
//
// If called from a signal handler, `ucontext` should be the `ucontext_t*`
// passed to the handler (or null otherwise), so that the signature includes the
// interrupted function.
//
// Async-signal-safe. To avoid using a lot of stack space (e.g., when running on
// an alternate signal stack), the frames are symbolized into process-wide
// static storage, which is guarded by a lock-free flag. Never blocks.
size_t FuzzTestComputeStackCrashSignature(const char* crash_type_data,
                                          size_t crash_type_size,
                                          const void* ucontext, char* out,
                                          size_t out_size);

// Like `FuzzTestComputeStackCrashSignature()` (with a null `ucontext`), but
// for sanitizer errors: must be called from the sanitizer error summary
// callback (see `FuzzTestSetSanitizerErrorSummaryCallback()`), with the crash
// type passed to the callback.
//
// For a ThreadSanitizer race report (`data-race`, `data-race-vptr`, or
// `external-race`, per the report type of `__tsan_get_current_report()`),
// writes the commutative two-thread signature
// `<crash_type>:<min(f0, f1)> <-> <max(f0, f1)>` instead, where `f0` and `f1`
// are the top application functions of the two racing memory operations.
size_t FuzzTestComputeSanitizerCrashSignature(const char* crash_type_data,
                                              size_t crash_type_size, char* out,
                                              size_t out_size);

// Sanitizes `(assertion_failure_key, assertion_failure_key_size)` (replacing
// ASCII control characters `< 0x20` or `0x7F` with `'_'` and truncating to at
// most 256 bytes without splitting multi-byte UTF-8 code points when
// `assertion_failure_key` is valid UTF-8) and stores it as the calling thread's
// pending assertion failure key (logging a signal-safe warning and replacing
// any previous unconsumed pending key on this thread).
//
// If `assertion_failure_key == nullptr` or `assertion_failure_key_size == 0`,
// this is a no-op. Async-signal-safe (does not allocate). Shared across C++ and
// Rust via FFI.
void FuzzTestSetPendingAssertionFailureKey(const char* assertion_failure_key,
                                           size_t assertion_failure_key_size);

// Returns a pointer to the calling thread's pending assertion failure key and
// sets `*out_size` to its byte length (or returns `nullptr` with
// `*out_size = 0` if none is pending, or returns `nullptr` if
// `out_size == nullptr`). Does not copy or clear the key; the returned slice is
// not null-terminated and remains valid on the calling thread until the next
// `FuzzTestSetPendingAssertionFailureKey()`,
// `FuzzTestClearPendingAssertionFailureKey()`, or
// `FuzzTestClearAllPendingAssertionFailureKeys()` call.
//
// Async-signal-safe (does not allocate).
const char* FuzzTestGetPendingAssertionFailureKey(size_t* out_size);

// Clears the calling thread's pending assertion failure key, if any.
// Async-signal-safe (does not allocate).
void FuzzTestClearPendingAssertionFailureKey(void);

// Invalidates pending assertion failure keys across all threads by advancing a
// global 64-bit epoch counter (aborting on epoch overflow).
// Async-signal-safe (does not allocate).
void FuzzTestClearAllPendingAssertionFailureKeys(void);

// Snapshot of the process-wide crash metadata currently recorded by FuzzTest.
//
// Each `(ptr, size)` pair represents an optional byte slice:
// - `ptr == NULL` (with `size == 0`) means the field is unset.
// - `ptr != NULL` means the field is set; the slice is NOT null-terminated and
//   points into process-wide static storage valid until the next
//   `FuzzTestResetCrashState()` call.
typedef struct {
  const char* crash_type;
  size_t crash_type_size;
  const char* crash_signature;
  size_t crash_signature_size;
  const char* assertion_failure_key;
  size_t assertion_failure_key_size;
} FuzzTestCrashMetadata;

// Records `crash_type` (and optional `crash_signature`, when non-NULL and
// non-empty) if no crash has been recorded yet. Returns true iff this call
// claimed the crash state.
//
// If `crash_type == NULL` or `crash_type_size == 0`, this is a no-op and
// returns false. If `crash_signature == NULL` or `crash_signature_size == 0`,
// the crash signature is left unset (consumers typically fall back to
// `crash_type`).
//
// Async-signal-safe (does not allocate).
bool FuzzTestRecordCrash(const char* crash_type, size_t crash_type_size,
                         const char* crash_signature,
                         size_t crash_signature_size);

// Records `crash_type` and computes a stack-based crash signature
// `<crash_type>:<f0>/<f1>/<f2>` from the current call stack if no crash has
// been recorded yet. Returns true iff this call claimed the crash state.
//
// If `crash_type == NULL` or `crash_type_size == 0`, this is a no-op and
// returns false. Async-signal-safe (does not allocate).
bool FuzzTestRecordStackCrash(const char* crash_type, size_t crash_type_size);

// Records `crash_type` and an optional `assertion_failure_key` (when non-NULL
// and non-empty) if no crash has been recorded yet. Sanitizes
// `assertion_failure_key` (as in `FuzzTestSetPendingAssertionFailureKey()`) and
// sets the crash signature to `<crash_type>:<sanitized_key>` when the key is
// non-empty, or to `<crash_type>` when empty. Returns true iff this call
// claimed the crash state.
//
// If `crash_type == NULL` or `crash_type_size == 0`, this is a no-op and
// returns false. Async-signal-safe (does not allocate).
bool FuzzTestRecordAssertionFailure(const char* crash_type,
                                    size_t crash_type_size,
                                    const char* assertion_failure_key,
                                    size_t assertion_failure_key_size);

// Writes a snapshot of the currently recorded crash metadata into `*out`.
// If `out == NULL`, this is a no-op. Async-signal-safe (does not allocate).
void FuzzTestGetCrashMetadata(FuzzTestCrashMetadata* out);

// Resets the process-wide crash state (pending assertion failure keys across
// all threads and recorded crash metadata). If another thread is currently
// recording crash metadata, the recorded metadata is preserved so crash type
// and signature stay consistent.
//
// Callers must not invoke `FuzzTestResetCrashState()` concurrently with
// threads that are still reading byte slices previously returned by
// `FuzzTestGetCrashMetadata()`.
//
// Async-signal-safe (does not allocate).
void FuzzTestResetCrashState(void);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // FUZZTEST_FRAMEWORK_SHARED_CRASH_REPORTING_H_
