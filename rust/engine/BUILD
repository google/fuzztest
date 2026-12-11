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

load("@rules_rust//rust:defs.bzl", "rust_test")
load("//build_defs:rust_fuzztest_library.bzl", "rust_fuzztest_library")

licenses(["notice"])

rust_fuzztest_library(
    name = "engine",
    srcs = [
        "src/adapter.rs",
        "src/diagnostics.rs",
        "src/engine_ffi.rs",
        "src/lib.rs",
        "src/worker.rs",
    ],
    edition = "2024",
    visibility = ["@com_google_fuzztest//rust:__subpackages__"],
    deps = [
        "@com_google_fuzztest//centipede:engine_abi",
        "@com_google_fuzztest//centipede:engine_controller_with_subprocess",
        "@com_google_fuzztest//centipede:engine_worker",
        "@crate_index//:safer_cffi",
        "@crate_index//:spin",  # v0_10
    ],
)

rust_fuzztest_library(
    name = "engine_for_test",
    testonly = True,
    srcs = [
        "src/adapter.rs",
        "src/diagnostics.rs",
        "src/engine_ffi.rs",
        "src/lib.rs",
        "src/worker.rs",
    ],
    crate_features = ["testing"],
    crate_name = "engine",
    edition = "2024",
    visibility = ["@com_google_fuzztest//rust:__subpackages__"],
    deps = [
        "@com_google_fuzztest//centipede:engine_abi",
        "@com_google_fuzztest//centipede:engine_controller_with_subprocess",
        "@com_google_fuzztest//centipede:engine_worker",
        "@crate_index//:safer_cffi",
        "@crate_index//:spin",  # v0_10
    ],
)

rust_test(
    name = "engine_test",
    crate = ":engine",
    edition = "2024",
    deps = [
        "@crate_index//:googletest",
    ],
)
