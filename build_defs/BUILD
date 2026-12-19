# Copyright 2022 Google LLC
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

# Starlark rules.

#load("//tools/build_defs/testing:bzl_library.bzl", "bzl_library")
load(":rust_fuzztest_library_test.bzl", "rust_fuzztest_library_test_suite")

package(default_visibility = ["//visibility:public"])

licenses(["notice"])

rust_fuzztest_library_test_suite(name = "rust_fuzztest_library_test_suite")
