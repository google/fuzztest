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
// reporting sanitizer errors through `FuzzTestSignalHandlerConfig::on_crash`.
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

// Invoked at most once per `FuzzTestResetCrashState()` for the first crash:
// - inside the sanitizer error summary hook (for sanitizer errors, including
//   non-fatal `halt_on_error=0` reports, when no custom
//   `FuzzTestSetSanitizerErrorSummaryCallback()` is registered),
// - inside the crashing signal handler (for POSIX crashing signals), and
// - inside `FuzzTestReportCrash()` /
//   `FuzzTestReportCrashWithStackSignature()` (for language-level failures such
//   as `CHECK`, `LOG(FATAL)`, panics, or assertions).
//
// `crash_type` is always non-NULL and non-empty. `crash_signature` may be NULL
// (with `crash_signature_size == 0`) if no signature was computed or provided;
// otherwise it holds `<crash_type>:<frames>` (or the caller-provided
// signature). Both slices are NOT null-terminated and are valid ONLY for the
// duration of this callback invocation.
//
// May run in a signal handler context; implementations must be
// async-signal-safe.
typedef void (*FuzzTestCrashCallback)(const char* crash_type,
                                      size_t crash_type_size,
                                      const char* crash_signature,
                                      size_t crash_signature_size);

// Callback invoked when it is time to print the fatal crash report:
// - inside the crashing signal handler (after `on_crash` / any concurrent crash
//   reporter completes, right before chaining to the previous handler or
//   re-raising with `SIG_DFL`), with `signum` set to the POSIX signal number,
// - inside `__sanitizer_set_death_callback` (after the sanitizer finishes
//   printing its report), with `signum == 0`.
//
// May run in a signal handler context; implementations must be
// async-signal-safe.
typedef void (*FuzzTestCrashReportCallback)(int signum);

// Callback invoked on a termination signal (SIGHUP, SIGINT, SIGTERM).
// Runs in a signal handler context; implementations must be async-signal-safe.
typedef void (*FuzzTestTerminationSignalCallback)(int signum);

// Configuration for `FuzzTestInstallSignalHandlers()`.
typedef struct {
  // Invoked at most once per `FuzzTestResetCrashState()` for the first crash.
  // Optional.
  FuzzTestCrashCallback on_crash;
  // Invoked to print the fatal crash report on crashing signals (`signum > 0`)
  // and sanitizer deaths (`signum == 0`). Optional.
  FuzzTestCrashReportCallback on_crash_report;
  // Invoked on SIGHUP, SIGINT, and SIGTERM. When NULL, termination signal
  // handlers are not installed.
  FuzzTestTerminationSignalCallback on_termination_signal;
  // Optional list of signal numbers to skip installing handlers for, in
  // addition to `FUZZTEST_DISABLE_SIGNAL_HANDLERS`.
  const int* skip_signals;
  size_t num_skip_signals;
} FuzzTestSignalHandlerConfig;

// Installs FuzzTest's signal handlers and sanitizer death callback according to
// `config`. Calling with `config == NULL` is a no-op. `config` and
// `config->skip_signals` are only read during this call and do not need to
// outlive it.
//
// Crashing signal handlers and the sanitizer death callback are installed at
// most once per process, on the first call with `on_crash != NULL` or
// `on_crash_report != NULL`. Termination signal handlers (SIGHUP, SIGINT,
// SIGTERM) are installed at most once per process, on the first call with
// `on_termination_signal != NULL`; subsequent calls with a non-NULL
// `on_termination_signal` update the active termination callback. Signal
// handler installation is supported on Linux and macOS; on other platforms only
// sanitizer hooks (when built with a sanitizer) are active.
void FuzzTestInstallSignalHandlers(const FuzzTestSignalHandlerConfig* config);

// Returns true if FuzzTest should not install its handler for the signal named
// `(signame, signame_size)` (e.g., `"SIGSEGV"`), as requested by the
// comma-separated list of signal names in the
// `FUZZTEST_DISABLE_SIGNAL_HANDLERS` environment variable.
//
// If `signame == NULL` or `signame_size == 0`, returns false.
bool FuzzTestIsSignalHandlerDisabled(const char* signame, size_t signame_size);

// Reports a language-level crash with an optional explicit signature: if no
// crash has been reported since the last `FuzzTestResetCrashState()`, invokes
// `on_crash` with `(crash_type, crash_signature)` without unwinding the stack.
// If `crash_signature == NULL` or `crash_signature_size == 0`, `on_crash`
// receives `(NULL, 0)` for the signature. Returns true iff this call claimed
// the first crash.
//
// If `crash_type == NULL` or `crash_type_size == 0`, this is a no-op and
// returns false. Async-signal-safe (does not allocate).
bool FuzzTestReportCrash(const char* crash_type, size_t crash_type_size,
                         const char* crash_signature,
                         size_t crash_signature_size);

// Reports a language-level crash (`CHECK`, `LOG(FATAL)`, panic, etc.) by
// unwinding the current call stack: if no crash has been reported since the
// last `FuzzTestResetCrashState()`, computes a stack-based signature
// `<crash_type>:<f0>/<f1>/<f2>` from the current call stack and invokes
// `on_crash`. Returns true iff this call claimed the first crash.
//
// If `crash_type == NULL` or `crash_type_size == 0`, this is a no-op and
// returns false. Async-signal-safe (does not allocate).
bool FuzzTestReportCrashWithStackSignature(const char* crash_type,
                                           size_t crash_type_size);

// Resets the per-execution first-crash-wins state and invalidates pending
// assertion failure keys across all threads. If another thread is currently
// reporting a crash, the in-progress report is left untouched.
//
// Async-signal-safe (does not allocate).
void FuzzTestResetCrashState(void);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // FUZZTEST_FRAMEWORK_SHARED_CRASH_REPORTING_H_
