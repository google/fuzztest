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

"""Analysis tests for rust_fuzztest_library."""

load("@bazel_skylib//lib:unittest.bzl", "analysistest", "asserts")
load(":rust_fuzztest_library.bzl", "rust_fuzztest_library")

_ENABLE_SANCOV = "-Cllvm-args=-sanitizer-coverage-level=4"
_DISABLE_SANCOV = "-Cllvm-args=-sanitizer-coverage-level=0"

def _last_index(items, value):
    for i in range(len(items) - 1, -1, -1):
        if items[i] == value:
            return i
    return -1

def _sancov_disabled_test_impl(ctx):
    env = analysistest.begin(ctx)
    rustc_actions = [a for a in analysistest.target_actions(env) if a.mnemonic == "Rustc"]
    asserts.equals(env, 1, len(rustc_actions))
    if len(rustc_actions) != 1:
        return analysistest.end(env)
    argv = rustc_actions[0].argv

    enable_idx = _last_index(argv, _ENABLE_SANCOV)
    disable_idx = _last_index(argv, _DISABLE_SANCOV)
    asserts.true(env, enable_idx >= 0, "Expected %s in rustc argv" % _ENABLE_SANCOV)
    asserts.true(
        env,
        disable_idx > enable_idx,
        "Expected %s after %s in rustc argv" % (_DISABLE_SANCOV, _ENABLE_SANCOV),
    )
    for flag in ctx.attr.expected_caller_flags:
        caller_idx = _last_index(argv, flag)
        asserts.true(env, caller_idx >= 0, "Expected caller flag %s in rustc argv" % flag)
        asserts.true(env, disable_idx > caller_idx)
    return analysistest.end(env)

_sancov_disabled_test = analysistest.make(
    _sancov_disabled_test_impl,
    attrs = {"expected_caller_flags": attr.string_list(default = [])},
    config_settings = {
        # Resolve relative to this repo rather than @bazel_skylib where
        # analysistest.make invokes analysis_test_transition.
        str(Label("@rules_rust//rust/settings:extra_rustc_flag")): [
            "-Cpasses=sancov-module",
            _ENABLE_SANCOV,
        ],
    },
)

def rust_fuzztest_library_test_suite(name):
    """Defines analysis tests for rust_fuzztest_library.

    Args:
      name: Name of the test suite target.
    """
    rust_fuzztest_library(
        name = name + "_default_lib",
        testonly = True,
        srcs = ["rust_fuzztest_library_test_fixture.rs"],
        edition = "2024",
        tags = ["manual"],
    )
    rust_fuzztest_library(
        name = name + "_select_lib",
        testonly = True,
        srcs = ["rust_fuzztest_library_test_fixture.rs"],
        edition = "2024",
        rustc_flags = select({"//conditions:default": ["--allow=dead_code"]}),
        tags = ["manual"],
    )
    _sancov_disabled_test(
        name = name + "_default_test",
        target_under_test = ":" + name + "_default_lib",
    )
    _sancov_disabled_test(
        name = name + "_select_test",
        expected_caller_flags = ["--allow=dead_code"],
        target_under_test = ":" + name + "_select_lib",
    )
    native.test_suite(
        name = name,
        tests = [
            ":" + name + "_default_test",
            ":" + name + "_select_test",
        ],
    )
