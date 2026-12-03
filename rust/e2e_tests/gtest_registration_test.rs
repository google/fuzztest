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

use googletest::matchers;
use googletest::prelude::*;
use std::process::Command;
use test_utils::EnvVars;

#[gtest]
fn test_fuzztests_are_registered_as_gtests(fixture: &EnvVars) {
    let target_binary_path = fixture.binary_path("fuzz_tests_as_gtests");

    // Run the test binary with `--list` to list all registered tests.
    let output = Command::new(&target_binary_path)
        .arg("--list")
        .output()
        .expect("Failed to execute test binary");

    assert!(output.status.success(), "Test binary failed to execute with --list");

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Verify that the expected fuzz tests are listed as regular tests.
    expect_that!(stdout, matchers::contains_substring("bool_fuzz_test: test"));
    expect_that!(stdout, matchers::contains_substring("multi_arg_fuzz_test: test"));
}

#[gtest]
fn test_fuzztest_property_function_executes_in_gtest(fixture: &EnvVars) {
    let target_binary_path = fixture.binary_path("fuzz_tests_as_gtests");

    // Run a fuzz test
    let output = Command::new(&target_binary_path)
        .arg("bool_fuzz_test")
        .arg("--nocapture")
        .output()
        .expect("Failed to execute test binary");

    assert!(output.status.success(), "Test binary failed to execute `bool_fuzz_test`");

    let stdout = String::from_utf8_lossy(&output.stdout);

    expect_that!(stdout, matchers::contains_substring("bool_fuzz_test property function ran..."));
}

#[gtest]
fn test_ignored_fuzztest_is_skipped_by_default(fixture: &EnvVars) {
    let target_binary_path = fixture.binary_path("fuzz_tests_as_gtests");

    let output = Command::new(&target_binary_path)
        .arg("ignored")
        .arg("--nocapture")
        .output()
        .expect("Failed to execute test binary");

    expect_true!(output.status.success(), "Default run failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    expect_that!(
        stdout,
        not(matchers::contains_substring("ignored_fuzz_test property function ran..."))
    );
    expect_that!(
        stdout,
        not(matchers::contains_substring("ignored_with_reason_fuzz_test property function ran..."))
    );
    expect_that!(stdout, matchers::contains_substring("ignored_fuzz_test ... ignored"));
    expect_that!(
        stdout,
        matchers::contains_substring(
            "ignored_with_reason_fuzz_test ... ignored, temporarily disabled"
        )
    );
}

#[gtest]
fn test_ignored_fuzztest_runs_with_ignored_flag(fixture: &EnvVars) {
    let target_binary_path = fixture.binary_path("fuzz_tests_as_gtests");

    let output = Command::new(&target_binary_path)
        .arg("ignored")
        .arg("--ignored")
        .arg("--nocapture")
        .output()
        .expect("Failed to execute test binary with --ignored");

    expect_true!(output.status.success(), "--ignored run failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    expect_that!(
        stdout,
        matchers::contains_substring("ignored_fuzz_test property function ran...")
    );
    expect_that!(
        stdout,
        matchers::contains_substring("ignored_with_reason_fuzz_test property function ran...")
    );
}

#[gtest]
fn test_single_fuzztest_filter_isolates_target_in_gtest(fixture: &EnvVars) {
    let target_binary_path = fixture.binary_path("fuzz_tests_with_plain_tests");

    let output = Command::new(&target_binary_path)
        .arg("__fuzztest_mod__bool_fuzz_test::bool_fuzz_test")
        .env(
            "TESTBRIDGE_TEST_ONLY",
            "fuzz_tests_with_plain_tests::__fuzztest_mod__bool_fuzz_test::bool_fuzz_test",
        )
        .env("RUST_TEST_NOCAPTURE", "1")
        .output()
        .expect("Failed to execute test binary");

    expect_true!(output.status.success(), "Single-target filter run failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    expect_that!(
        stdout,
        matchers::contains_substring("root::bool_fuzz_test property function ran...")
    );
    expect_that!(
        stdout,
        not(matchers::contains_substring("sub::bool_fuzz_test property function ran..."))
    );
    expect_that!(stdout, not(matchers::contains_substring("regular_gtest ran...")));
    expect_that!(stdout, not(matchers::contains_substring("plain_test ran...")));
}

#[gtest]
fn test_single_fuzztest_filter_isolates_nested_target_in_gtest(fixture: &EnvVars) {
    let target_binary_path = fixture.binary_path("fuzz_tests_with_plain_tests");

    let output = Command::new(&target_binary_path)
        .arg("sub::__fuzztest_mod__bool_fuzz_test::bool_fuzz_test")
        .env(
            "TESTBRIDGE_TEST_ONLY",
            "fuzz_tests_with_plain_tests::sub::__fuzztest_mod__bool_fuzz_test::bool_fuzz_test",
        )
        .env("RUST_TEST_NOCAPTURE", "1")
        .output()
        .expect("Failed to execute test binary");

    expect_true!(output.status.success(), "Single-target nested filter run failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    expect_that!(
        stdout,
        matchers::contains_substring("sub::bool_fuzz_test property function ran...")
    );
    expect_that!(
        stdout,
        not(matchers::contains_substring("root::bool_fuzz_test property function ran..."))
    );
    expect_that!(stdout, not(matchers::contains_substring("regular_gtest ran...")));
    expect_that!(stdout, not(matchers::contains_substring("plain_test ran...")));
}

#[gtest]
fn test_panicking_fuzztest_prints_finding_report_in_smoke_test(fixture: &EnvVars) {
    let target_binary_path = fixture.binary_path("fuzztest_main");

    let output = Command::new(&target_binary_path)
        .arg("find_bug_fuzz_test")
        .arg("--nocapture")
        .output()
        .expect("Failed to execute test binary");

    expect_false!(output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    expect_that!(stderr, matchers::contains_substring("=== BUG FOUND!"));
    expect_that!(
        stderr,
        matchers::contains_substring(
            "Counterexample found for fuzztest_main::__fuzztest_mod__find_bug_fuzz_test::find_bug_fuzz_test."
        )
    );
    expect_that!(
        stderr,
        matchers::contains_substring("The test fails with input:\nargument 0: ")
    );
}
