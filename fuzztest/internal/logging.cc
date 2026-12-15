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

#include "./fuzztest/internal/logging.h"

#if defined(__linux__) || defined(__APPLE__)
#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#endif

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <string>

#include "absl/base/attributes.h"
#include "absl/strings/string_view.h"
#include "./common/logging.h"

namespace fuzztest::internal {

#if defined(__linux__) || defined(__APPLE__)

namespace {

// Returns a duplicate of `fd` with the close-on-exec flag set, or returns -1
// if duplication fails.
//
// This function is signal-safe.
int DupLocally(int fd) {
  int dup_fd = dup(fd);
  // Error conditions below are extremely unlikely, so we don't spend too much
  // effort in handling/logging them.
  if (dup_fd == -1) {
    constexpr char msg[] = "[!] dup() failed in DupLocally(), returning -1\n";
    (void)write(STDERR_FILENO, msg, sizeof(msg) - 1);
    return -1;
  }
  int flags = fcntl(dup_fd, F_GETFD);
  if (flags == -1) {
    constexpr char msg[] =
        "[!] fcntl(F_GETFD) failed in DupLocally(), ignoring the "
        "error..\n";
    (void)write(STDERR_FILENO, msg, sizeof(msg) - 1);
    return dup_fd;
  }
  flags |= FD_CLOEXEC;
  if (fcntl(dup_fd, F_SETFD, flags) == -1) {
    constexpr char msg[] =
        "[!] fcntl(F_SETFD) failed in DupLocally(), ignoring the "
        "error..\n";
    (void)write(STDERR_FILENO, msg, sizeof(msg) - 1);
  }
  return dup_fd;
}

ABSL_CONST_INIT std::atomic<bool> is_stderr_silenced_{false};
static_assert(std::atomic<bool>::is_always_lock_free);

// Opens an immortal, unbuffered FILE* backed by GetStderrFdDup() on first use.
// Never fclose()'d so concurrent GetStderr() callers and signal-safe
// GetStderrFdDup() callers never observe a closed stream or file descriptor.
FILE* GetSilencedStderr() {
  static FILE* file = []() -> FILE* {
    const int fd = GetStderrFdDup();
    FUZZTEST_CHECK(fd != -1) << "GetStderrFdDup() fails.";
    FILE* f = fdopen(fd, "w");
    FUZZTEST_PCHECK(f) << "fdopen(GetStderrFdDup()) error";
    // Match standard stderr's unbuffered behavior so logs written via
    // GetStderr() and write(GetStderrFd(), ...) stay ordered and are not lost
    // on _Exit().
    setvbuf(f, nullptr, _IONBF, 0);
    return f;
  }();
  return file;
}

}  // namespace

int GetStderrFdDup() {
  static int fd = DupLocally(STDERR_FILENO);
  return fd;
}

int GetStderrFd() {
  if (is_stderr_silenced_.load(std::memory_order_acquire)) {
    const int dup_fd = GetStderrFdDup();
    if (dup_fd != -1) return dup_fd;
  }
  return STDERR_FILENO;
}

FILE* GetStderr() {
  if (is_stderr_silenced_.load(std::memory_order_acquire)) {
    return GetSilencedStderr();
  }
  return stderr;
}

namespace {

int GetStdoutFdDup() {
  static int fd = DupLocally(STDOUT_FILENO);
  return fd;
}

[[maybe_unused]] const auto force_get_stderr_fd_dup_early = GetStderrFdDup();
[[maybe_unused]] const auto force_get_stdout_fd_dup_early = GetStdoutFdDup();

void Silence(int fd) {
  FILE* tmp = fopen("/dev/null", "w");
  FUZZTEST_PCHECK(tmp) << "fopen() error";
  FUZZTEST_PCHECK(dup2(fileno(tmp), fd) != -1) << "dup2() error";
  FUZZTEST_PCHECK(fclose(tmp) == 0) << "fclose() error";
}

// Only accepts 1 or 2 (stdout or stderr).
// Silences stdout or stderr while keeping their duplicated fds open so fuzzer
// logging can continue writing to the original stderr and
// RestoreTargetStdoutAndStderr() can restore both descriptors.
void DupAndSilence(int fd) {
  FUZZTEST_CHECK(fd == STDOUT_FILENO || fd == STDERR_FILENO)
      << "DupAndSilence only accepts stderr or stdout.";
  if (fd == STDOUT_FILENO) {
    FUZZTEST_CHECK(GetStdoutFdDup() != -1) << "GetStdoutFdDup() fails.";
  } else {
    // Initialize the immortal FILE* before publishing `is_stderr_silenced_`.
    (void)GetSilencedStderr();
    is_stderr_silenced_.store(true, std::memory_order_release);
  }
  Silence(fd);
}

// Restores `dst_fd` from `src_fd`, retrying `EINTR`, and logs any remaining
// failure to `log_fd` via `write()`. Async-signal-safe.
bool RestoreFd(int src_fd, int dst_fd, int log_fd, absl::string_view err_msg) {
  if (src_fd != -1) {
    int r = -1;
    while ((r = dup2(src_fd, dst_fd)) == -1 && errno == EINTR) {
    }
    if (r != -1) return true;
  }
  if (log_fd >= 0) {
    (void)write(log_fd, err_msg.data(), err_msg.size());
  }
  return false;
}

}  // namespace

void SilenceTargetStdoutAndStderr() {
  DupAndSilence(STDOUT_FILENO);
  DupAndSilence(STDERR_FILENO);
}

void RestoreTargetStdoutAndStderr() {
  if (!is_stderr_silenced_.load(std::memory_order_acquire)) return;
  const int saved_errno = errno;
  const int stderr_dup = GetStderrFdDup();
  const bool stderr_restored =
      RestoreFd(stderr_dup, STDERR_FILENO, stderr_dup,
                "[!] dup2() failed restoring stderr in "
                "RestoreTargetStdoutAndStderr()\n");
  (void)RestoreFd(GetStdoutFdDup(), STDOUT_FILENO, stderr_dup,
                  "[!] dup2() failed restoring stdout in "
                  "RestoreTargetStdoutAndStderr()\n");
  if (stderr_restored) {
    is_stderr_silenced_.store(false, std::memory_order_release);
  }
  errno = saved_errno;
}

bool IsSilenceTargetEnabled() {
  return absl::NullSafeStringView(getenv("FUZZTEST_SILENCE_TARGET")) == "1";
}

#else  // defined(__linux) || defined(__APPLE__)

int GetStderrFdDup() { return -1; }

int GetStderrFd() { return -1; }

FILE* GetStderr() { return stderr; }

void SilenceTargetStdoutAndStderr() { return; }

void RestoreTargetStdoutAndStderr() { return; }

bool IsSilenceTargetEnabled() { return false; }

#endif  // defined(__linux) || defined(__APPLE__)

const std::string* volatile test_abort_message = nullptr;
void AbortInTest(const std::string& message) {
  // When we are within a test, we set the message here and call abort().
  // The signal handler will pickup the message and print it at the right time.
  test_abort_message = &message;
  std::abort();
}

}  // namespace fuzztest::internal
