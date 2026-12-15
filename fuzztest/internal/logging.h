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

#ifndef FUZZTEST_FUZZTEST_INTERNAL_LOGGING_H_
#define FUZZTEST_FUZZTEST_INTERNAL_LOGGING_H_

#include <cstdio>
#include <string>

#include "absl/strings/str_cat.h"

// TODO(b/422182911): Remove this library.
namespace fuzztest::internal {

// Returns a dup-ed file descriptor pointing to the original stderr if possible.
// Otherwise returns -1 (in which case the original stderr may be used, while it
// can be silenced - see below).
//
// This function is signal-safe.
int GetStderrFdDup();

// Returns a file descriptor pointing to the original stderr, or -1 if
// unavailable on the current platform.
//
// Unlike `GetStderrFdDup()`, this returns `STDERR_FILENO` when target output is
// not silenced so post-startup redirections of `STDERR_FILENO` are respected.
//
// This function is thread-safe and async-signal-safe.
int GetStderrFd();

// Returns the current FILE pointing to the original stderr.
//
// This function is thread-safe and async-signal-safe. Prefer `GetStderrFd()`
// with `write()` inside signal handlers since `FILE*` I/O is not
// async-signal-safe.
FILE* GetStderr();

// Silences all output sent to stdout and stderr, except the fuzzer's own log.
// Fuzzer should log to GetStderrFd()/GetStderr().
//
// REQUIRES: Must not be called concurrently with
// `RestoreTargetStdoutAndStderr()` or itself (expected to be called once on the
// main thread during startup, before signal handlers are installed).
void SilenceTargetStdoutAndStderr();

// Revives the silenced stdout and stderr of target, and redirects `GetStderr()`
// and `GetStderrFd()` back to `stderr` / `STDERR_FILENO`. No-op if target
// output is not silenced. Async-signal-safe (does not lock or allocate).
//
// REQUIRES: Must not be called concurrently with
// `SilenceTargetStdoutAndStderr()`.
void RestoreTargetStdoutAndStderr();

// Check if FUZZTEST_SILENCE_TARGET env set.
bool IsSilenceTargetEnabled();

// This Abort function will inject `message` into the signal handler's output
// along with the file, line and test name of the currently running test.
// Meant for failures related to test setup and not the code under test itself.
[[noreturn]] void AbortInTest(const std::string& message);
extern const std::string* volatile test_abort_message;

}  // namespace fuzztest::internal

#endif  // FUZZTEST_FUZZTEST_INTERNAL_LOGGING_H_
