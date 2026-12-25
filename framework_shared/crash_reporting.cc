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

#include "./framework_shared/crash_reporting.h"

#if (defined(__linux__) || defined(__APPLE__)) && defined(__has_include)
#if __has_include(<unwind.h>)
#include <unwind.h>
#define FUZZTEST_HAS_UNWIND_H 1
#endif
#endif

#if defined(__linux__) || defined(__APPLE__)
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#endif

#if defined(__linux__)
#include <sys/syscall.h>
#include <ucontext.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <limits>
#include <optional>

#include "absl/base/attributes.h"
#include "absl/base/config.h"  // IWYU pragma: keep
#include "absl/debugging/stacktrace.h"
#include "absl/debugging/symbolize.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/ascii.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_split.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "absl/types/span.h"
#include "./common/logging.h"
#include "./framework_shared/internal/crash_reporting_internal.h"
#include "./framework_shared/internal/symbol_name_utils.h"

#if defined(ADDRESS_SANITIZER) || defined(MEMORY_SANITIZER) || \
    defined(THREAD_SANITIZER)
#define FUZZTEST_HAS_SANITIZER 1
#include <sanitizer/common_interface_defs.h>
#endif

#if defined(ABSL_HAVE_THREAD_SANITIZER)
#include <sanitizer/tsan_interface.h>
#endif

namespace fuzztest::internal {

std::atomic<FuzzTestSanitizerErrorSummaryCallback>
    sanitizer_error_summary_callback{nullptr};

namespace {

constexpr int kMaxStackFrames = 64;

constexpr absl::string_view kInternalPrefixes[] = {
    "Centipede",
    "FuzzTestSetSanitizerErrorSummaryCallback",
    "FuzzTestWorker",
    "__",
    "_start",
    "absl::",
    "asan_",
    "centipede::",
    "fuzztest::",
    "hwasan_",
    "lsan_",
    "msan_",
    "sanitizer_",
    "std::",
    "tcmalloc::",
    "testing::",
    "tsan_",
    "ubsan_",
};

// Exact function names. Names covered by `kInternalPrefixes` (e.g., `__clone`)
// are omitted.
constexpr absl::string_view kInternalFunctions[] = {
    "FuzzTestComputeSanitizerCrashSignature",
    "FuzzTestComputeStackCrashSignature",
    "FuzzTestReportCrashWithStackSignature",
    "RUN_ALL_TESTS",
    "SignalAction",
    "SignalHandler",
    "abort",
    "aligned_alloc",
    "calloc",
    "cfree",
    "clone",
    "free",
    "gsignal",
    "killpg",
    "main",
    "malloc",
    "operator delete",
    "operator delete[]",
    "operator new",
    "operator new[]",
    "posix_memalign",
    "pthread_kill",
    "pvalloc",
    "raise",
    "realloc",
    "ssignal",
    "start_thread",
    "syscall",
    "valloc",
};

std::optional<absl::string_view> MaybeExtractTsanCrashType(
    absl::string_view sanitizer_name, absl::string_view error_summary) {
  if (sanitizer_name != "ThreadSanitizer") return std::nullopt;

  if (absl::StartsWith(error_summary, "data race") ||
      absl::StartsWith(error_summary, "race on") ||
      absl::StartsWith(error_summary, "Swift access race")) {
    return "data-race";
  }
  if (absl::StartsWith(error_summary, "destroy of a locked mutex")) {
    return "destroy-locked-mutex";
  }
  if (absl::StartsWith(error_summary, "double lock of a mutex")) {
    return "double-lock-of-mutex";
  }
  if (absl::StartsWith(error_summary, "lock-order-inversion")) {
    return "lock-order-inversion";
  }
  if (absl::StartsWith(error_summary, "mutex held in the wrong context")) {
    return "mutex-held-in-wrong-context";
  }
  if (absl::StartsWith(error_summary, "read lock of a write locked mutex")) {
    return "read-lock-of-write-locked-mutex";
  }
  if (absl::StartsWith(error_summary, "read unlock of a write locked mutex")) {
    return "read-unlock-of-write-locked-mutex";
  }
  if (absl::StartsWith(error_summary, "signal handler spoils errno")) {
    return "signal-handler-spoils-errno";
  }
  if (absl::StartsWith(error_summary, "signal-unsafe call")) {
    return "signal-unsafe-call-inside-of-a-signal";
  }
  if (absl::StartsWith(error_summary, "thread leak")) {
    return "thread-leak";
  }
  if (absl::StartsWith(error_summary, "unlock of an unlocked mutex")) {
    return "unlock-unlocked-mutex";
  }
  if (absl::StartsWith(error_summary, "use of an invalid mutex")) {
    return "use-invalid-mutex";
  }
  return std::nullopt;
}

absl::string_view NormalizeSymbol(absl::string_view symbol) {
  symbol = absl::StripAsciiWhitespace(symbol);
  ConsumeFileAndLineNumber(symbol);
  absl::ConsumeSuffix(&symbol, "()");
  while (absl::EndsWith(symbol, "]")) {
    const size_t abi_pos = symbol.rfind("[abi:");
    if (abi_pos == absl::string_view::npos) break;
    symbol.remove_suffix(symbol.size() - abi_pos);
  }
  return absl::StripAsciiWhitespace(symbol);
}

bool IsInternalFrame(absl::string_view func) {
  if (func.empty() || func == "<unknown>" || func == "(unknown)") {
    return true;
  }
  if (absl::StrContains(func, "fuzztest::internal") ||
      absl::StrContains(func, "testing::internal")) {
    return true;
  }

  for (const absl::string_view prefix : kInternalPrefixes) {
    if (absl::StartsWith(func, prefix)) {
      return true;
    }
  }

  for (const absl::string_view internal_func : kInternalFunctions) {
    if (func == internal_func) {
      return true;
    }
  }

  return false;
}

std::optional<absl::string_view> SymbolizeAppFunction(void* pc,
                                                      char* symbol_buf,
                                                      size_t symbol_buf_size) {
  if (symbol_buf_size == 0 ||
      !absl::Symbolize(pc, symbol_buf, symbol_buf_size)) {
    return std::nullopt;
  }
  const absl::string_view func_name = NormalizeSymbol(symbol_buf);
  if (IsInternalFrame(func_name)) {
    return std::nullopt;
  }
  return func_name;
}

void AppendToBuffer(absl::Span<char> out_buffer, size_t& offset,
                    absl::string_view piece) {
  if (offset >= out_buffer.size() || piece.empty()) return;
  const size_t to_copy = std::min(piece.size(), out_buffer.size() - offset);
  std::memcpy(out_buffer.data() + offset, piece.data(), to_copy);
  offset += to_copy;
}

// Copies `value` into `out_buffer` (unless it already starts there), truncating
// it to `out_buffer.size()`. Returns the number of bytes copied.
size_t CopyToBuffer(absl::string_view value, absl::Span<char> out_buffer) {
  const size_t size = std::min(value.size(), out_buffer.size());
  if (value.data() != out_buffer.data() && size > 0) {
    std::memmove(out_buffer.data(), value.data(), size);
  }
  return size;
}

// Process-wide scratch storage for computing crash signatures in the
// `FuzzTestCompute*CrashSignature()` functions, kept off the stack to avoid
// using a lot of stack space (e.g., on an alternate signal stack). Only used by
// the thread that sets `crash_signature_scratch_busy`.
std::atomic_flag crash_signature_scratch_busy = ATOMIC_FLAG_INIT;
absl::string_view crash_signature_frame_storage[3];
char crash_signature_symbol_storage[3 * 1024];

constexpr size_t kMaxAssertionFailureKeySize = 256;

// Starts at 1 so zero-initialized `PendingAssertionFailureKeyStorage`
// (`epoch == 0`) is treated as unset without dynamic TLS initialization.
ABSL_CONST_INIT std::atomic<uint64_t> assertion_failure_key_epoch{1};

struct PendingAssertionFailureKeyStorage {
  char data[kMaxAssertionFailureKeySize];
  size_t size;
  uint64_t epoch;
};

ABSL_CONST_INIT thread_local PendingAssertionFailureKeyStorage
    pending_assertion_failure_key = {{}, 0, 0};

size_t TruncateAssertionFailureKeySize(absl::string_view key, size_t max_size) {
  if (key.size() <= max_size) return key.size();
  // If `key[max_size]` is a UTF-8 continuation byte (`10xxxxxx`), step back up
  // to 3 bytes to avoid splitting a valid multi-byte UTF-8 code point (so Rust
  // `&str` consumers continue to observe valid UTF-8).
  if ((static_cast<uint8_t>(key[max_size]) & 0xC0) == 0x80) {
    for (size_t back = 1; back <= 3 && max_size >= back; ++back) {
      const uint8_t b = static_cast<uint8_t>(key[max_size - back]);
      if ((b & 0xC0) != 0x80) {
        if ((back == 1 && b >= 0xC2) || (back == 2 && b >= 0xE0) ||
            (back == 3 && b >= 0xF0)) {
          return max_size - back;
        }
        break;
      }
    }
  }
  return max_size;
}

size_t SanitizeAssertionFailureKey(absl::string_view key,
                                   absl::Span<char> out_buffer) {
  const size_t max_size =
      std::min(kMaxAssertionFailureKeySize, out_buffer.size());
  const size_t size = TruncateAssertionFailureKeySize(key, max_size);
  for (size_t i = 0; i < size; ++i) {
    const uint8_t ch = static_cast<uint8_t>(key[i]);
    out_buffer[i] = (ch < 0x20 || ch == 0x7F) ? '_' : key[i];
  }
  return size;
}

// Returns the PC of the code interrupted by a signal, given the `ucontext`
// passed to the signal handler, or null if unknown. Async-signal-safe.
void* GetInterruptedPc(const void* ucontext) {
  if (ucontext == nullptr) return nullptr;
#if defined(__linux__) && defined(__x86_64__)
  return reinterpret_cast<void*>(
      static_cast<const ucontext_t*>(ucontext)->uc_mcontext.gregs[REG_RIP]);
#elif defined(__linux__) && defined(__aarch64__)
  return reinterpret_cast<void*>(
      static_cast<const ucontext_t*>(ucontext)->uc_mcontext.pc);
#else
  return nullptr;
#endif
}

#if defined(FUZZTEST_HAS_UNWIND_H)
struct UnwindState {
  void** stack;
  int count;
  int max_frames;
  int skip_count;
};

ABSL_ATTRIBUTE_NO_SANITIZE_ADDRESS
ABSL_ATTRIBUTE_NO_SANITIZE_MEMORY
ABSL_ATTRIBUTE_NO_SANITIZE_THREAD
_Unwind_Reason_Code UnwindCallback(_Unwind_Context* context, void* arg) {
  auto* state = static_cast<UnwindState*>(arg);
  int ip_before_insn = 0;
#if defined(__arm__) && !defined(__USING_SJLJ_EXCEPTIONS__) && \
    !defined(__ARM_DWARF_EH__) && !defined(__SEH__)
  // The ARM EHABI unwinder (e.g., libgcc_s on 32-bit ARM) doesn't export
  // `_Unwind_GetIPInfo`. Like libgcc's ARM `unwind.h`, use the inline
  // `_Unwind_GetIP`, which never points before the instruction.
  uintptr_t ip = _Unwind_GetIP(context);
#else
  uintptr_t ip = _Unwind_GetIPInfo(context, &ip_before_insn);
#endif
  if (ip == 0) {
    return _URC_END_OF_STACK;
  }
  if (!ip_before_insn) {
    --ip;
  }
  if (state->skip_count > 0) {
    --state->skip_count;
    return _URC_NO_REASON;
  }
  if (state->count >= state->max_frames) {
    return _URC_END_OF_STACK;
  }
  state->stack[state->count++] = reinterpret_cast<void*>(ip);
  return _URC_NO_REASON;
}
#endif  // defined(FUZZTEST_HAS_UNWIND_H)

#if defined(ABSL_HAVE_THREAD_SANITIZER)
constexpr size_t kSleepTraceSize = 16;

absl::string_view ExtractAppFunctionFromTsanMop(void* report, size_t mop_idx,
                                                absl::Span<char> symbol_buf) {
  int tid = 0;
  void* addr = nullptr;
  int size = 0;
  int write = 0;
  int atomic = 0;
  void* trace[kMaxStackFrames] = {nullptr};
  if (!__tsan_get_report_mop(report, mop_idx, &tid, &addr, &size, &write,
                             &atomic, trace, kMaxStackFrames)) {
    return "";
  }
  for (void* pc : trace) {
    if (pc == nullptr) {
      break;
    }
    if (std::optional<absl::string_view> func_name =
            SymbolizeAppFunction(pc, symbol_buf.data(), symbol_buf.size());
        func_name.has_value()) {
      return *func_name;
    }
  }
  return "";
}

// If `report` is a ThreadSanitizer race report (`data-race`, `data-race-vptr`,
// or `external-race`) with two memory operations, sets `f0` and `f1` to the top
// application functions of the two racing memory operations (symbolized into
// `symbol_storage`, or empty if there are none) and returns true. Otherwise,
// returns false.
bool GetTsanRaceAppFunctions(void* report, absl::Span<char> symbol_storage,
                             absl::string_view& f0, absl::string_view& f1) {
  const char* description = nullptr;
  int count = 0;
  int stack_count = 0;
  int mop_count = 0;
  int loc_count = 0;
  int mutex_count = 0;
  int thread_count = 0;
  int unique_tid_count = 0;
  void* sleep_trace[kSleepTraceSize] = {nullptr};
  if (!__tsan_get_report_data(report, &description, &count, &stack_count,
                              &mop_count, &loc_count, &mutex_count,
                              &thread_count, &unique_tid_count, sleep_trace,
                              kSleepTraceSize)) {
    return false;
  }
  // Other reports with two memory operations (e.g., `heap-use-after-free`) are
  // always detected by the same (accessing) thread, so their single-thread
  // stack signature is already deterministic.
  const absl::string_view desc = description == nullptr ? "" : description;
  const bool is_race = desc == "data-race" || desc == "data-race-vptr" ||
                       desc == "external-race";
  if (!is_race || mop_count < 2) return false;
  const size_t half = symbol_storage.size() / 2;
  f0 = ExtractAppFunctionFromTsanMop(report, 0, symbol_storage.first(half));
  f1 = ExtractAppFunctionFromTsanMop(report, 1, symbol_storage.subspan(half));
  return true;
}
#endif  // defined(ABSL_HAVE_THREAD_SANITIZER)

}  // namespace

absl::StatusOr<absl::string_view> ParseCrashTypeFromSanitizerSummary(
    absl::string_view error_summary) {
  if (!absl::ConsumePrefix(&error_summary, "SUMMARY: ")) {
    return absl::InvalidArgumentError(absl::StrCat(
        "No `SUMMARY: ` prefix in sanitizer error summary: ", error_summary));
  }
  const size_t colon_pos = error_summary.find(": ");
  if (colon_pos == error_summary.npos) {
    return absl::InvalidArgumentError(absl::StrCat(
        "No `: ` following the sanitizer name in sanitizer error summary: ",
        error_summary));
  }
  const absl::string_view sanitizer_name = error_summary.substr(0, colon_pos);
  error_summary.remove_prefix(colon_pos + 2);
  // Explicitly handle summaries like:
  // SUMMARY: AddressSanitizer: 1000 byte(s) leaked in 1000 allocation(s).
  if (error_summary.find("byte(s) leaked") != error_summary.npos) {
    return "memory-leak";
  }
  if (std::optional<absl::string_view> tsan_crash_type =
          MaybeExtractTsanCrashType(sanitizer_name, error_summary);
      tsan_crash_type.has_value()) {
    return *tsan_crash_type;
  }
  const size_t space_pos = error_summary.find(' ');
  return error_summary.substr(0, space_pos);
}

absl::Span<const absl::string_view> GetTopAppFunctions(
    absl::Span<absl::string_view> out_frames, absl::Span<char> symbol_storage,
    const void* ucontext) {
  if (out_frames.empty() || symbol_storage.empty()) {
    return {};
  }

  // Leave room in front of the unwound frames for the interrupted PC.
  void* stack[kMaxStackFrames + 1] = {};
  void** const unwound = stack + 1;
  int depth = 0;
#if defined(FUZZTEST_HAS_UNWIND_H)
  // In a signal handler (`ucontext != nullptr`), don't use `_Unwind_Backtrace`:
  // it isn't async-signal-safe (e.g., it may take the dynamic linker's lock or
  // allocate), so it may deadlock if the crash happened while holding such a
  // lock (e.g., in `malloc`). Use Abseil's signal-safe unwinder instead.
  if (ucontext == nullptr) {
    UnwindState state = {unwound, /*count=*/0, kMaxStackFrames,
                         /*skip_count=*/1};
    _Unwind_Backtrace(&UnwindCallback, &state);
    depth = state.count;
  }
#endif
  if (depth == 0) {
    // With `ucontext`, Abseil's unwinder can unwind through the signal frame
    // (e.g., from an alternate signal stack).
    depth = absl::GetStackTraceWithContext(unwound, kMaxStackFrames,
                                           /*skip_count=*/1, ucontext,
                                           /*min_dropped_frames=*/nullptr);
    for (int i = 0; i < depth; ++i) {
      const uintptr_t ip = reinterpret_cast<uintptr_t>(unwound[i]);
      if (ip > 0) {
        unwound[i] = reinterpret_cast<void*>(ip - 1);
      }
    }
  }

  void** frames = unwound;
  int num_pcs = depth;
  if (void* const interrupted_pc = GetInterruptedPc(ucontext);
      interrupted_pc != nullptr) {
    // Unwinding from within a signal handler may skip the frame of the
    // interrupted function (e.g., frame-pointer unwinding goes from the handler
    // directly to the interrupted function's caller). If the unwound stack
    // contains the interrupted PC, start from there. Otherwise, prepend it.
    const uintptr_t pc = reinterpret_cast<uintptr_t>(interrupted_pc);
    int i = 0;
    while (i < depth && reinterpret_cast<uintptr_t>(unwound[i]) != pc &&
           reinterpret_cast<uintptr_t>(unwound[i]) != pc - 1) {
      ++i;
    }
    if (i < depth) {
      frames = unwound + i;
      num_pcs = depth - i;
    } else {
      stack[0] = interrupted_pc;
      frames = stack;
      num_pcs = depth + 1;
    }
  }

  size_t num_frames = 0;
  size_t storage_offset = 0;
  for (int i = 0; i < num_pcs && num_frames < out_frames.size() &&
                  storage_offset < symbol_storage.size();
       ++i) {
    char* current_buf = symbol_storage.data() + storage_offset;
    const size_t remaining_storage = symbol_storage.size() - storage_offset;
    if (std::optional<absl::string_view> func_name =
            SymbolizeAppFunction(frames[i], current_buf, remaining_storage);
        func_name.has_value()) {
      // Compact `func_name` to the start of `current_buf` so `symbol_storage`
      // only advances by `func_name->size()`.
      if (func_name->data() != current_buf) {
        std::memmove(current_buf, func_name->data(), func_name->size());
      }
      out_frames[num_frames++] =
          absl::string_view(current_buf, func_name->size());
      storage_offset += func_name->size();
    }
  }
  return out_frames.first(num_frames);
}

absl::string_view FormatStackCrashSignature(
    absl::string_view crash_type, absl::Span<const absl::string_view> frames,
    absl::Span<char> out_buffer) {
  if (frames.empty()) {
    return crash_type;
  }
  size_t offset = 0;
  AppendToBuffer(out_buffer, offset, crash_type);
  AppendToBuffer(out_buffer, offset, ":");
  for (size_t i = 0; i < frames.size(); ++i) {
    if (i > 0) {
      AppendToBuffer(out_buffer, offset, "/");
    }
    AppendToBuffer(out_buffer, offset, frames[i]);
  }
  return absl::string_view(out_buffer.data(), offset);
}

absl::string_view FormatTwoThreadCrashSignature(absl::string_view crash_type,
                                                absl::string_view f0,
                                                absl::string_view f1,
                                                absl::Span<char> out_buffer) {
  if (f0.empty() && f1.empty()) {
    return crash_type;
  }
  const absl::string_view resolved_f0 = f0.empty() ? "<unknown>" : f0;
  const absl::string_view resolved_f1 = f1.empty() ? "<unknown>" : f1;
  size_t offset = 0;
  AppendToBuffer(out_buffer, offset, crash_type);
  AppendToBuffer(out_buffer, offset, ":");
  AppendToBuffer(out_buffer, offset, std::min(resolved_f0, resolved_f1));
  AppendToBuffer(out_buffer, offset, " <-> ");
  AppendToBuffer(out_buffer, offset, std::max(resolved_f0, resolved_f1));
  return absl::string_view(out_buffer.data(), offset);
}

ABSL_ATTRIBUTE_NO_SANITIZE_CFI void InvokeSanitizerErrorSummaryCallback(
    FuzzTestSanitizerErrorSummaryCallback callback,
    absl::string_view crash_type) {
  callback(crash_type.data(), crash_type.size());
}

namespace {

ABSL_ATTRIBUTE_NO_SANITIZE_CFI void InvokeCrashCallback(
    FuzzTestCrashCallback callback, absl::string_view crash_type,
    absl::string_view crash_signature) {
  callback(crash_type.data(), crash_type.size(),
           crash_signature.empty() ? nullptr : crash_signature.data(),
           crash_signature.size());
}

#if defined(__linux__) || defined(__APPLE__) || defined(FUZZTEST_HAS_SANITIZER)
ABSL_ATTRIBUTE_NO_SANITIZE_CFI void InvokeCrashReportCallback(
    FuzzTestCrashReportCallback callback, int signum) {
  callback(signum);
}
#endif  // defined(__linux__) || defined(__APPLE__) ||
        // defined(FUZZTEST_HAS_SANITIZER)

uintptr_t GetCurrentThreadId() {
#if defined(__linux__)
  return static_cast<uintptr_t>(syscall(SYS_gettid));
#elif defined(__APPLE__)
  return reinterpret_cast<uintptr_t>(pthread_self());
#else
  return 0;
#endif
}

#if defined(__linux__) || defined(__APPLE__)
// Sleeps for `milliseconds`, resuming if interrupted by a signal, without
// modifying `errno`. Async-signal-safe.
void SleepMilliseconds(int milliseconds) {
  const int saved_errno = errno;
  struct timespec remaining = {
      milliseconds / 1000, static_cast<long>(milliseconds % 1000) * 1000000L};
  while (nanosleep(&remaining, &remaining) == -1 && errno == EINTR) {
  }
  errno = saved_errno;
}
#endif  // defined(__linux__) || defined(__APPLE__)

ABSL_CONST_INIT std::atomic<FuzzTestCrashCallback> crash_callback{nullptr};
ABSL_CONST_INIT std::atomic<FuzzTestCrashReportCallback> crash_report_callback{
    nullptr};

void InvokeOnCrash(absl::string_view crash_type,
                   absl::string_view crash_signature) {
  const FuzzTestCrashCallback callback =
      crash_callback.load(std::memory_order_acquire);
  if (callback != nullptr) {
    InvokeCrashCallback(callback, crash_type, crash_signature);
  }
}

// Lock-free per-execution first-crash-wins gate coordinating sanitizer error
// summaries, POSIX signal handlers, and `FuzzTestReportCrash*()` calls.
//
// State machine:
// - `kIdle` -> `kComputingSignature`: first reporter claims ownership, saves
//   `crash_type` for mid-symbolization reentry fallback, and computes a
//   signature into a static buffer.
// - `kComputingSignature` -> `kInvokingCallback`: pushes `(crash_type,
//   signature)` into `on_crash` once.
// - `kIdle` -> `kInvokingCallback`: fast path for `ClaimAndReportImmediate()`
//   (no stack unwinding or buffer copy needed).
// - `kInvokingCallback` -> `kReported`: report complete; waiting threads may
//   proceed to `on_crash_report` / process termination.
// - `kReported` -> `kIdle`: `Reset()` re-arms the gate for the next execution
//   without disturbing an in-progress report.
class CrashGate {
 public:
  constexpr CrashGate() = default;

  template <typename WriteSignature>
  bool ClaimAndReport(absl::string_view crash_type,
                      WriteSignature write_signature) {
    if (crash_type.empty()) return false;
    State expected = State::kIdle;
    if (!state_.compare_exchange_strong(expected, State::kComputingSignature,
                                        std::memory_order_acq_rel,
                                        std::memory_order_acquire)) {
      return false;
    }
    if (crash_callback.load(std::memory_order_acquire) == nullptr) {
      state_.store(State::kReported, std::memory_order_release);
      return true;
    }
    crash_type_size_.store(0, std::memory_order_relaxed);
    reporter_thread_.store(GetCurrentThreadId(), std::memory_order_release);
    const size_t type_size =
        CopyToBuffer(crash_type, absl::Span<char>(crash_type_buf_));
    crash_type_size_.store(type_size, std::memory_order_release);

    const size_t sig_size =
        std::min(write_signature(absl::Span<char>(crash_signature_buf_)),
                 sizeof(crash_signature_buf_));

    State sig_state = State::kComputingSignature;
    if (state_.compare_exchange_strong(sig_state, State::kInvokingCallback,
                                       std::memory_order_acq_rel,
                                       std::memory_order_acquire)) {
      InvokeOnCrash(absl::string_view(crash_type_buf_, type_size),
                    sig_size > 0
                        ? absl::string_view(crash_signature_buf_, sig_size)
                        : absl::string_view());
      reporter_thread_.store(0, std::memory_order_relaxed);
      state_.store(State::kReported, std::memory_order_release);
    }
    return true;
  }

  bool ClaimAndReportImmediate(absl::string_view crash_type,
                               absl::string_view crash_signature) {
    if (crash_type.empty()) return false;
    State expected = State::kIdle;
    if (!state_.compare_exchange_strong(expected, State::kInvokingCallback,
                                        std::memory_order_acq_rel,
                                        std::memory_order_acquire)) {
      return false;
    }
    reporter_thread_.store(GetCurrentThreadId(), std::memory_order_release);
    InvokeOnCrash(crash_type, crash_signature);
    reporter_thread_.store(0, std::memory_order_relaxed);
    state_.store(State::kReported, std::memory_order_release);
    return true;
  }

  // If the calling thread itself re-entered mid-symbolization
  // (`kComputingSignature`), invokes `on_crash` with the already-saved
  // `crash_type` and no signature so the original cause isn't lost, then
  // publishes `kReported`. Otherwise, if another thread is currently reporting,
  // waits (up to a few seconds) for it to finish. Async-signal-safe.
  void WaitOrFallbackOnReentry() {
    if (IsCurrentThreadReporter()) {
      State expected = State::kComputingSignature;
      if (state_.compare_exchange_strong(expected, State::kInvokingCallback,
                                         std::memory_order_acq_rel,
                                         std::memory_order_acquire)) {
        const size_t type_size =
            crash_type_size_.load(std::memory_order_acquire);
        if (type_size > 0) {
          InvokeOnCrash(absl::string_view(crash_type_buf_, type_size),
                        absl::string_view());
        }
        reporter_thread_.store(0, std::memory_order_relaxed);
        state_.store(State::kReported, std::memory_order_release);
      }
      return;
    }
#if defined(__linux__) || defined(__APPLE__)
    constexpr int kPollIntervalMs = 1;
    constexpr int kMaxPolls = 3000;  // 3 seconds.
    for (int i = 0; i < kMaxPolls && IsReporting(); ++i) {
      if (IsCurrentThreadReporter()) return;
      SleepMilliseconds(kPollIntervalMs);
    }
#endif
  }

  void Reset() {
    State expected = State::kReported;
    state_.compare_exchange_strong(expected, State::kIdle,
                                   std::memory_order_acq_rel,
                                   std::memory_order_acquire);
  }

 private:
  enum class State : uint8_t {
    kIdle = 0,
    kComputingSignature = 1,
    kInvokingCallback = 2,
    kReported = 3,
  };

  bool IsReporting() const {
    const State s = state_.load(std::memory_order_acquire);
    return s == State::kComputingSignature || s == State::kInvokingCallback;
  }

  bool IsCurrentThreadReporter() const {
    const uintptr_t this_thread = GetCurrentThreadId();
    return this_thread != 0 && IsReporting() &&
           reporter_thread_.load(std::memory_order_acquire) == this_thread;
  }

  std::atomic<State> state_{State::kIdle};
  std::atomic<uintptr_t> reporter_thread_{0};
  char crash_type_buf_[256] = {};
  std::atomic<size_t> crash_type_size_{0};
  char crash_signature_buf_[1024] = {};
};

ABSL_CONST_INIT CrashGate crash_gate;

bool ReportStackCrash(absl::string_view crash_type, const void* ucontext) {
  return crash_gate.ClaimAndReport(
      crash_type, [crash_type, ucontext](absl::Span<char> sig_out) {
        return FuzzTestComputeStackCrashSignature(
            crash_type.data(), crash_type.size(), ucontext, sig_out.data(),
            sig_out.size());
      });
}

#if defined(__linux__) || defined(__APPLE__)
void ReportStackCrashOrWait(absl::string_view crash_type,
                            const void* ucontext) {
  if (!ReportStackCrash(crash_type, ucontext)) {
    crash_gate.WaitOrFallbackOnReentry();
  }
}
#endif  // defined(__linux__) || defined(__APPLE__)

void ReportSanitizerCrashOrWait(absl::string_view crash_type) {
  if (!crash_gate.ClaimAndReport(
          crash_type, [crash_type](absl::Span<char> sig_out) {
            return FuzzTestComputeSanitizerCrashSignature(
                crash_type.data(), crash_type.size(), sig_out.data(),
                sig_out.size());
          })) {
    crash_gate.WaitOrFallbackOnReentry();
  }
}

#if defined(FUZZTEST_HAS_SANITIZER)
void HandleSanitizerDeath() {
  // Wait for any in-flight `on_crash` report (e.g., from the sanitizer error
  // summary hook on another thread) before invoking `on_crash_report(0)`. Do
  // not synthesize a crash report if the summary hook did not run (e.g., an
  // internal sanitizer CHECK, flag error, or `MmapOrDie`).
  crash_gate.WaitOrFallbackOnReentry();
  const FuzzTestCrashReportCallback callback =
      crash_report_callback.load(std::memory_order_acquire);
  if (callback != nullptr) {
    InvokeCrashReportCallback(callback, /*signum=*/0);
  }
}
#endif  // defined(FUZZTEST_HAS_SANITIZER)

}  // namespace
}  // namespace fuzztest::internal

// clang-format off
extern "C" void __attribute__((visibility("default"), used))
__sanitizer_report_error_summary(const char* error_summary) {
  const FuzzTestSanitizerErrorSummaryCallback callback =
      fuzztest::internal::sanitizer_error_summary_callback.load(
          std::memory_order_relaxed);
  const bool has_crash_callback =
      fuzztest::internal::crash_callback.load(std::memory_order_acquire) !=
      nullptr;
  if (callback == nullptr && !has_crash_callback) return;
  absl::StatusOr<absl::string_view> crash_type =
      fuzztest::internal::ParseCrashTypeFromSanitizerSummary(
          absl::NullSafeStringView(error_summary));
  FUZZTEST_LOG_IF(ERROR, !crash_type.ok())
      << "Failed to extract sanitizer crash type: " << crash_type.status();
  const absl::string_view resolved_crash_type =
      crash_type.value_or("Sanitizer crash");
  if (callback != nullptr) {
    fuzztest::internal::InvokeSanitizerErrorSummaryCallback(
        callback, resolved_crash_type);
    return;
  }
  fuzztest::internal::ReportSanitizerCrashOrWait(resolved_crash_type);
}
// clang-format on

namespace fuzztest::internal {
namespace {

// Ensures the sanitizer error summary hook is retained by the linker (e.g.,
// under -Wl,--gc-sections) whenever crash reporting is used.
void RetainSanitizerErrorSummaryHook() {
  void (*volatile hook)(const char*) = &__sanitizer_report_error_summary;
  (void)hook;
}

}  // namespace
}  // namespace fuzztest::internal

extern "C" void FuzzTestSetSanitizerErrorSummaryCallback(
    FuzzTestSanitizerErrorSummaryCallback callback) {
  fuzztest::internal::RetainSanitizerErrorSummaryHook();
  fuzztest::internal::sanitizer_error_summary_callback.store(
      callback, std::memory_order_relaxed);
}

extern "C" size_t FuzzTestFormatCrashDescription(
    const char* prefix, size_t prefix_size, const char* crash_type,
    size_t crash_type_size, const char* signature, size_t signature_size,
    char* out, size_t out_size) {
  const absl::Span<char> out_buffer(out, out_size);
  size_t offset = 0;
  fuzztest::internal::AppendToBuffer(out_buffer, offset,
                                     absl::string_view(prefix, prefix_size));
  fuzztest::internal::AppendToBuffer(
      out_buffer, offset, absl::string_view(crash_type, crash_type_size));
  if (signature_size > 0) {
    fuzztest::internal::AppendToBuffer(out_buffer, offset,
                                       "\nCRASH_SIGNATURE=");
    fuzztest::internal::AppendToBuffer(
        out_buffer, offset, absl::string_view(signature, signature_size));
  }
  return offset;
}

extern "C" size_t FuzzTestComputeStackCrashSignature(
    const char* crash_type_data, size_t crash_type_size, const void* ucontext,
    char* out, size_t out_size) {
  const absl::string_view crash_type(crash_type_data, crash_type_size);
  const absl::Span<char> out_buffer(out, out_size);
  if (fuzztest::internal::crash_signature_scratch_busy.test_and_set(
          std::memory_order_acquire)) {
    return fuzztest::internal::CopyToBuffer(crash_type, out_buffer);
  }
  const absl::Span<const absl::string_view> frames =
      fuzztest::internal::GetTopAppFunctions(
          fuzztest::internal::crash_signature_frame_storage,
          fuzztest::internal::crash_signature_symbol_storage, ucontext);
  const size_t size = fuzztest::internal::CopyToBuffer(
      fuzztest::internal::FormatStackCrashSignature(crash_type, frames,
                                                    out_buffer),
      out_buffer);
  fuzztest::internal::crash_signature_scratch_busy.clear(
      std::memory_order_release);
  return size;
}

extern "C" size_t FuzzTestComputeSanitizerCrashSignature(
    const char* crash_type_data, size_t crash_type_size, char* out,
    size_t out_size) {
#if defined(ABSL_HAVE_THREAD_SANITIZER)
  // ThreadSanitizer sets the current report of the reporting thread before
  // printing it, which calls the sanitizer error summary hook. For race
  // reports (per TSan's report type, independently of the crash type parsed
  // from the summary), use the commutative two-thread signature of the two
  // racing memory operations, which doesn't depend on which thread detected
  // the race. Otherwise (e.g., no current report, as for deadly signals), fall
  // back to the stack signature.
  if (void* const report = __tsan_get_current_report(); report != nullptr) {
    const absl::string_view crash_type(crash_type_data, crash_type_size);
    const absl::Span<char> out_buffer(out, out_size);
    if (fuzztest::internal::crash_signature_scratch_busy.test_and_set(
            std::memory_order_acquire)) {
      return fuzztest::internal::CopyToBuffer(crash_type, out_buffer);
    }
    absl::string_view f0;
    absl::string_view f1;
    const bool has_race_frames =
        fuzztest::internal::GetTsanRaceAppFunctions(
            report, fuzztest::internal::crash_signature_symbol_storage, f0,
            f1) &&
        !(f0.empty() && f1.empty());
    size_t size = 0;
    if (has_race_frames) {
      size = fuzztest::internal::CopyToBuffer(
          fuzztest::internal::FormatTwoThreadCrashSignature(crash_type, f0, f1,
                                                            out_buffer),
          out_buffer);
    }
    fuzztest::internal::crash_signature_scratch_busy.clear(
        std::memory_order_release);
    if (has_race_frames) return size;
  }
#endif  // defined(ABSL_HAVE_THREAD_SANITIZER)
  return FuzzTestComputeStackCrashSignature(crash_type_data, crash_type_size,
                                            /*ucontext=*/nullptr, out,
                                            out_size);
}

extern "C" void FuzzTestSetPendingAssertionFailureKey(
    const char* assertion_failure_key, size_t assertion_failure_key_size) {
  if (assertion_failure_key == nullptr || assertion_failure_key_size == 0) {
    return;
  }
  const uint64_t current_epoch =
      fuzztest::internal::assertion_failure_key_epoch.load(
          std::memory_order_acquire);
  auto& pending = fuzztest::internal::pending_assertion_failure_key;
  if (pending.size > 0 && pending.epoch == current_epoch) {
    fuzztest::internal::SignalSafeLog(
        "[!] WARNING: Overwriting unconsumed pending assertion failure key '",
        absl::string_view(pending.data, pending.size), "' with '",
        absl::string_view(assertion_failure_key, assertion_failure_key_size),
        "'. FailureKey should only be streamed once into a failing assertion "
        "or fatal check.");
  }
  pending.size = 0;
  const size_t sanitized_size = fuzztest::internal::SanitizeAssertionFailureKey(
      absl::string_view(assertion_failure_key, assertion_failure_key_size),
      absl::Span<char>(pending.data));
  pending.epoch = current_epoch;
  pending.size = sanitized_size;
}

extern "C" const char* FuzzTestGetPendingAssertionFailureKey(size_t* out_size) {
  if (out_size == nullptr) return nullptr;
  const uint64_t current_epoch =
      fuzztest::internal::assertion_failure_key_epoch.load(
          std::memory_order_acquire);
  const auto& pending = fuzztest::internal::pending_assertion_failure_key;
  if (pending.size == 0 || pending.epoch != current_epoch) {
    *out_size = 0;
    return nullptr;
  }
  *out_size = pending.size;
  return pending.data;
}

extern "C" void FuzzTestClearPendingAssertionFailureKey() {
  fuzztest::internal::pending_assertion_failure_key.size = 0;
}

extern "C" void FuzzTestClearAllPendingAssertionFailureKeys() {
  const uint64_t prev =
      fuzztest::internal::assertion_failure_key_epoch.fetch_add(
          1, std::memory_order_acq_rel);
  if (prev >= std::numeric_limits<uint64_t>::max() - 1) {
    fuzztest::internal::SignalSafeLog(
        "[!] Assertion failure key epoch overflowed; aborting.");
    std::abort();
  }
}

extern "C" bool FuzzTestReportCrash(const char* crash_type_data,
                                    size_t crash_type_size,
                                    const char* crash_signature_data,
                                    size_t crash_signature_size) {
  if (crash_type_data == nullptr || crash_type_size == 0) return false;
  const absl::string_view crash_signature =
      (crash_signature_data != nullptr && crash_signature_size > 0)
          ? absl::string_view(crash_signature_data, crash_signature_size)
          : absl::string_view();
  return fuzztest::internal::crash_gate.ClaimAndReportImmediate(
      absl::string_view(crash_type_data, crash_type_size), crash_signature);
}

extern "C" bool FuzzTestReportCrashWithStackSignature(
    const char* crash_type_data, size_t crash_type_size) {
  if (crash_type_data == nullptr || crash_type_size == 0) return false;
  return fuzztest::internal::ReportStackCrash(
      absl::string_view(crash_type_data, crash_type_size),
      /*ucontext=*/nullptr);
}

extern "C" void FuzzTestResetCrashState() {
  FuzzTestClearAllPendingAssertionFailureKeys();
  fuzztest::internal::crash_gate.Reset();
}

extern "C" bool FuzzTestIsSignalHandlerDisabled(const char* signame,
                                                size_t signame_size) {
  if (signame == nullptr || signame_size == 0) return false;
  const char* disabled = std::getenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
  if (disabled == nullptr) return false;
  const absl::string_view target(signame, signame_size);
  for (absl::string_view name : absl::StrSplit(disabled, ',')) {
    if (name == target) return true;
  }
  return false;
}

namespace fuzztest::internal {
namespace {

#if defined(__linux__) || defined(__APPLE__)

#ifndef TRAP_PERF
inline constexpr int TRAP_PERF = 6;
#endif

struct OldSignalHandler {
  int signum;
  absl::string_view signame;
  struct sigaction action;
};

OldSignalHandler crash_handlers[] = {
    {SIGILL, "SIGILL", {}}, {SIGFPE, "SIGFPE", {}},   {SIGSEGV, "SIGSEGV", {}},
    {SIGBUS, "SIGBUS", {}}, {SIGTRAP, "SIGTRAP", {}}, {SIGABRT, "SIGABRT", {}},
};

OldSignalHandler termination_handlers[] = {
    {SIGHUP, "SIGHUP", {}},
    {SIGINT, "SIGINT", {}},
    {SIGTERM, "SIGTERM", {}},
};

ABSL_CONST_INIT std::atomic<FuzzTestTerminationSignalCallback>
    termination_signal_callback{nullptr};

// The thread currently handling a crash in `HandleCrash`, or 0 if none.
ABSL_CONST_INIT std::atomic<uintptr_t> crash_handling_thread{0};

// How long a thread that crashes while another thread is already handling a
// crash waits for that thread to terminate the process.
constexpr int kMaxWaitForOtherCrashHandlerMs = 3000;

// Formats `value` as base-10 into `out` and returns the formatted view.
// Async-signal-safe (does not allocate).
absl::string_view FormatIntToBuffer(int value, absl::Span<char> out) {
  if (out.empty()) return {};
  char* end = out.data() + out.size();
  char* cur = end;
  const bool negative = value < 0;
  uint64_t magnitude =
      negative ? -static_cast<uint64_t>(value) : static_cast<uint64_t>(value);
  do {
    if (cur == out.data()) break;
    *--cur = static_cast<char>('0' + (magnitude % 10));
    magnitude /= 10;
  } while (magnitude > 0);
  if (negative && cur != out.data()) {
    *--cur = '-';
  }
  return absl::string_view(cur, static_cast<size_t>(end - cur));
}

bool HasCustomHandler(const struct sigaction& sa) {
  return (sa.sa_flags & SA_SIGINFO)
             ? sa.sa_sigaction != nullptr
             : (sa.sa_handler != nullptr && sa.sa_handler != SIG_DFL &&
                sa.sa_handler != SIG_IGN);
}

bool IsSkippedSignal(int signum, const int* skip_signals,
                     size_t num_skip_signals) {
  if (skip_signals == nullptr) return false;
  for (size_t i = 0; i < num_skip_signals; ++i) {
    if (skip_signals[i] == signum) return true;
  }
  return false;
}

// Indirect calls to FFI callbacks (e.g. from Rust/Swift) and chained previous
// signal handlers may target functions without Clang CFI/kCFI type metadata.
ABSL_ATTRIBUTE_NO_SANITIZE_CFI void InvokePreviousSignalHandler(
    const struct sigaction& action, int signum, siginfo_t* info,
    void* ucontext) {
  if (action.sa_flags & SA_SIGINFO) {
    action.sa_sigaction(signum, info, ucontext);
  } else {
    action.sa_handler(signum);
  }
}

ABSL_ATTRIBUTE_NO_SANITIZE_CFI void InvokeTerminationSignalCallback(
    FuzzTestTerminationSignalCallback callback, int signum) {
  callback(signum);
}

void HandleCrash(int signum, siginfo_t* info, void* ucontext) {
  const int saved_errno = errno;
  auto it =
      std::find_if(std::begin(crash_handlers), std::end(crash_handlers),
                   [signum](const auto& h) { return h.signum == signum; });
  if (it == std::end(crash_handlers)) {
    char num_buf[24];
    const absl::string_view num_str = FormatIntToBuffer(signum, num_buf);
    SignalSafeLog("[!] HandleCrash called for non-crashing signal ", num_str,
                  ". This indicates an internal bug! ",
                  signum == SIGABRT ? "Exiting" : "Aborting");
    if (signum == SIGABRT) {
      std::_Exit(1);
    }
    std::abort();
  }
  const bool has_old_handler = HasCustomHandler(it->action);
  bool is_first_crash_handler = false;
  // SIGTRAP generated by perf_event_open(sigtrap=1) or POSIX timers may be used
  // by debugging/analysis tools, so don't consider these as a crash when a
  // custom handler is already installed.
  if (!has_old_handler || signum != SIGTRAP || info == nullptr ||
      (info->si_code != TRAP_PERF && info->si_code != SI_TIMER)) {
    const uintptr_t this_thread = GetCurrentThreadId();
    uintptr_t handling_thread = 0;
    is_first_crash_handler = crash_handling_thread.compare_exchange_strong(
        handling_thread, this_thread, std::memory_order_acq_rel);
    if (!is_first_crash_handler && handling_thread != this_thread) {
      // Another thread is already handling a crash and will terminate the
      // process after reporting it. Give it time to finish, like absl's failure
      // signal handler does. If it doesn't terminate the process in time,
      // report this crash ourselves.
      SleepMilliseconds(kMaxWaitForOtherCrashHandlerMs);
    }
    // Report this signal if no earlier crash was reported (e.g., `CHECK`,
    // assertion, or sanitizer error); otherwise wait for any concurrent
    // reporter on another thread to finish before printing the crash report.
    ReportStackCrashOrWait(it->signame, ucontext);
    const FuzzTestCrashReportCallback callback =
        crash_report_callback.load(std::memory_order_acquire);
    if (callback != nullptr) {
      InvokeCrashReportCallback(callback, signum);
    }
  }
  if (!has_old_handler) {
    // Unblock the signal and invoke the default action if there is no old
    // handler.
    //
    // Note that we treat SIG_IGN the same as SIG_DFL at this point since we
    // already reported the crash - if we wanted to ignore the signal we should
    // return without reporting.
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, signum);
    signal(signum, SIG_DFL);
    pthread_sigmask(SIG_UNBLOCK, &set, nullptr);
    raise(signum);
    char num_buf[24];
    const absl::string_view num_str = FormatIntToBuffer(signum, num_buf);
    SignalSafeLog("[!] The default action of crashing signal ", num_str,
                  " did not crash - aborting");
    // At this point abort should be fine even if signum == SIGABRT.
    std::abort();
  }
  errno = saved_errno;
  InvokePreviousSignalHandler(it->action, signum, info, ucontext);
  // The old handler returned, so the process continues. Allow other threads to
  // handle future crashes without waiting for this one.
  if (is_first_crash_handler) {
    crash_handling_thread.store(0, std::memory_order_release);
  }
  errno = saved_errno;
}

void HandleTermination(int signum, siginfo_t*, void*) {
  const int saved_errno = errno;
  const FuzzTestTerminationSignalCallback callback =
      termination_signal_callback.load(std::memory_order_acquire);
  if (callback != nullptr) {
    InvokeTerminationSignalCallback(callback, signum);
  }
  errno = saved_errno;
}

void SetNewSigAction(int signum, void (*handler)(int, siginfo_t*, void*),
                     struct sigaction* old_sigact) {
  struct sigaction new_sigact = {};
  sigemptyset(&new_sigact.sa_mask);
  new_sigact.sa_sigaction = handler;

  // Use SA_ONSTACK so signal handlers execute on an alternate stack when one is
  // configured (important for stack overflow crashes).
  new_sigact.sa_flags = SA_SIGINFO | SA_ONSTACK;

  if (sigaction(signum, &new_sigact, old_sigact) == -1) {
    SignalSafeLog("Error installing signal handler: ", std::strerror(errno));
    std::exit(1);
  }
}

#endif  // defined(__linux__) || defined(__APPLE__)

}  // namespace
}  // namespace fuzztest::internal

extern "C" void FuzzTestInstallSignalHandlers(
    const FuzzTestSignalHandlerConfig* config) {
  fuzztest::internal::RetainSanitizerErrorSummaryHook();
  if (config == nullptr) return;
  const bool install_crash_handlers =
      config->on_crash != nullptr || config->on_crash_report != nullptr;
  const bool install_termination_handlers =
      config->on_termination_signal != nullptr;
  if (!install_crash_handlers && !install_termination_handlers) return;

#if defined(__linux__) || defined(__APPLE__)
  [[maybe_unused]] static const bool logged_disabled_env = [] {
    if (const char* disabled = std::getenv("FUZZTEST_DISABLE_SIGNAL_HANDLERS");
        disabled != nullptr) {
      fuzztest::internal::SignalSafeLog("[*] FUZZTEST_DISABLE_SIGNAL_HANDLERS=",
                                        disabled);
    }
    return true;
  }();
#endif  // defined(__linux__) || defined(__APPLE__)

  if (install_crash_handlers) {
    [[maybe_unused]] static const bool crash_handlers_installed = [&] {
      fuzztest::internal::crash_callback.store(config->on_crash,
                                               std::memory_order_release);
      fuzztest::internal::crash_report_callback.store(
          config->on_crash_report, std::memory_order_release);
#if defined(FUZZTEST_HAS_SANITIZER)
      // A sanitizer failure might terminate without raising a signal (e.g. an
      // ASan error intercepted directly by the sanitizer runtime). Registering
      // a death callback runs after the sanitizer prints its report.
      __sanitizer_set_death_callback(&fuzztest::internal::HandleSanitizerDeath);
#endif
#if defined(__linux__) || defined(__APPLE__)
      for (auto& h : fuzztest::internal::crash_handlers) {
        if (fuzztest::internal::IsSkippedSignal(h.signum, config->skip_signals,
                                                config->num_skip_signals)) {
          continue;
        }
        if (FuzzTestIsSignalHandlerDisabled(h.signame.data(),
                                            h.signame.size())) {
          fuzztest::internal::SignalSafeLog("[*] Not installing handlers for: ",
                                            h.signame);
          continue;
        }
        fuzztest::internal::SetNewSigAction(
            h.signum, &fuzztest::internal::HandleCrash, &h.action);
      }
#endif  // defined(__linux__) || defined(__APPLE__)
      return true;
    }();
  }

  if (install_termination_handlers) {
#if defined(__linux__) || defined(__APPLE__)
    fuzztest::internal::termination_signal_callback.store(
        config->on_termination_signal, std::memory_order_release);
    [[maybe_unused]] static const bool termination_handlers_installed = [&] {
      for (auto& h : fuzztest::internal::termination_handlers) {
        if (fuzztest::internal::IsSkippedSignal(h.signum, config->skip_signals,
                                                config->num_skip_signals)) {
          continue;
        }
        if (FuzzTestIsSignalHandlerDisabled(h.signame.data(),
                                            h.signame.size())) {
          fuzztest::internal::SignalSafeLog("[*] Not installing handlers for: ",
                                            h.signame);
          continue;
        }
        fuzztest::internal::SetNewSigAction(
            h.signum, &fuzztest::internal::HandleTermination, nullptr);
      }
      return true;
    }();
#endif  // defined(__linux__) || defined(__APPLE__)
  }
}
