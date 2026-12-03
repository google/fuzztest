// Copyright 2026 Google LLC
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

//! Rust bindings to the Centipede SanitizerCoverage runtime (`framework_shared/sancov_runtime.h`).
//!
//! This crate serializes all of its calls into the SanitizerCoverage runtime behind an internal
//! mutex. It assumes no other C++ caller in the same process (such as `centipede:runner`)
//! invokes `SanCovRuntime*` functions concurrently.

#![deny(clippy::absolute_paths)]
#![deny(unused_imports)]
#![deny(unsafe_op_in_unsafe_fn)]

mod coverage;

pub use coverage::{
    ClearScope, ExecutionGuard, begin_execution, emit_coverage_features, prepare_coverage,
    set_up_coverage_domains,
};
