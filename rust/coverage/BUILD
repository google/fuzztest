# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

load("@rules_cc//cc:cc_library.bzl", "cc_library")
load("@rules_rust//rust:defs.bzl", "rust_test")
load("//build_defs:rust_fuzztest_library.bzl", "rust_fuzztest_library")

licenses(["notice"])

rust_fuzztest_library(
    name = "coverage",
    srcs = [
        "src/coverage.rs",
        "src/lib.rs",
    ],
    edition = "2024",
    visibility = ["@com_google_fuzztest//rust:__subpackages__"],
    deps = [
        "@com_google_fuzztest//framework_shared:sancov_runtime",
        "@com_google_fuzztest//rust/engine",
    ],
)

cc_library(
    name = "coverage_test_shims",
    testonly = True,
    srcs = ["coverage_test_shims.cc"],
    deps = [
        "@com_google_fuzztest//centipede:engine_abi",
    ],
    alwayslink = True,
)

rust_test(
    name = "coverage_test",
    srcs = [
        "src/coverage.rs",
        "src/lib.rs",
    ],
    # Avoid interference on coverage collection between threads.
    args = ["--test-threads=1"],
    crate_root = "src/lib.rs",
    edition = "2024",
    env = {
        "CENTIPEDE_RUNNER_FLAGS": ":use_cmp_features:",
    },
    # TODO: b/437896409 - Replace with global config once it's available.
    rustc_flags = [
        "-Cpasses=sancov-module",
        "-Cllvm-args=-sanitizer-coverage-level=1",
        "-Cllvm-args=-sanitizer-coverage-trace-compares",
    ],
    deps = [
        ":coverage_test_shims",
        "@com_google_fuzztest//framework_shared:sancov_runtime",
        "@com_google_fuzztest//rust/engine:engine_for_test",
        "@crate_index//:googletest",
    ],
)
