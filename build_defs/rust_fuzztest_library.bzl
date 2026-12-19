# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Build rule to create a rust_library without SanitizerCoverage instrumentation."""

load("@rules_rust//rust:defs.bzl", "rust_library")

def rust_fuzztest_library(name, rustc_flags = None, **kwargs):
    """Creates a rust_library with SanitizerCoverage instrumentation disabled.

    Appends `-Cllvm-args=-sanitizer-coverage-level=0` to `rustc_flags`, which
    rules_rust passes after global `extra_rustc_flag` settings so FuzzTest's
    own Rust runtime crates are excluded from coverage instrumentation.

    Args:
      name: The name of the rust_library target.
      rustc_flags: Additional flags to pass to rustc.
      **kwargs: Additional arguments forwarded to rust_library.
    """
    rust_library(
        name = name,
        rustc_flags = (rustc_flags if rustc_flags != None else []) + [
            "-Cllvm-args=-sanitizer-coverage-level=0",
        ],
        **kwargs
    )
