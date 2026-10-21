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

#ifndef FUZZTEST_CENTIPEDE_ENGINE_CONTROLLER_ABI_H_
#define FUZZTEST_CENTIPEDE_ENGINE_CONTROLLER_ABI_H_

// FuzzTest engine ABI.
//
// This header needs to be C-compatible.

#include <stddef.h>

#include "./centipede/engine_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  kFuzzTestControllerSuccess = 0,
  kFuzzTestControllerFailure,
} FuzzTestControllerStatus;

typedef struct {
  const FuzzTestBytesView* views;
  size_t count;
} FuzzTestBytesViews;

// Run the FuzzTest controller with `flags` and `manager`.
//
// When `manager` is non-null, runs the fuzz test in the current process via
// `manager` (requires `:engine_controller_in_process`); if `--binary` is
// provided, it is assumed to point to the current binary and may still be
// spawned as a subprocess (e.g., when `--populate_binary_info=true`, the
// default). When `manager` is null, runs the fuzz test in separate processes
// using `--binary`.
//
// TODO: b/587390979 - When `manager` is non-null,
// `:engine_controller_in_process` currently requires `num_threads == 1` and
// does not support `--minimize_crash_file_path` (returning
// `kFuzzTestControllerFailure`, or aborting if target configuration raises
// `num_threads` above 1).
//
// Linking with `:engine_controller_in_process` runs the controller itself in
// the current process regardless of how the fuzz test is run. Linking with
// `:engine_controller_with_subprocess` runs the controller in a separate
// process as well (and ignores `manager`).
//
// With the in-process controller, only flags in `centipede_flags.inc` are
// accepted, and only in `--flag=value` form. Otherwise, `flags` are forwarded
// to the `centipede` binary, which may accept extra aliases and shorthand; even
// then, sticking to `--flag=value` entries from `centipede_flags.inc` is
// recommended.
//
// When running the controller or fuzz test in the current process, any crash
// (including aborts on fatal errors in the controller) terminates the calling
// process. Use in-process execution only when that is acceptable.
//
// TODO: b/587390979 - Merge `:engine_controller_in_process` and
// `:engine_controller_with_subprocess`.
//
// `flags` must be non-null and non-empty (`count > 0`), with `views` non-null
// when `count > 0`, each entry's `data` non-null when `size > 0`, and no
// embedded NUL bytes. `:engine_controller_in_process` validates these
// preconditions and returns `kFuzzTestControllerFailure` on violation
// (`:engine_controller_with_subprocess` does not currently validate them).
//
// `manager` and `flags` are only used during the call: the engine does not
// retain them after this function returns.
FuzzTestControllerStatus FuzzTestControllerRun(
    const FuzzTestAdapterManager* manager, const FuzzTestBytesViews* flags);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // FUZZTEST_CENTIPEDE_ENGINE_CONTROLLER_ABI_H_
