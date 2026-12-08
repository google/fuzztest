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
use std::fs;
use std::process::{Command, Stdio};
use test_utils::EnvVars;

#[gtest]
fn replay_by_id_reproduces_panic(fixture: &EnvVars) {
    let test_name = "__fuzztest_mod__find_two_bugs_fuzz_test::find_two_bugs_fuzz_test";

    let target_binary_path = fixture.binary_path("replay_fuzz_tests_bin");

    let db_dir = fixture.tmp_dir_path.join("replay_by_id_reproduces_panic").join("corpus_db");
    fs::create_dir_all(&db_dir).expect("Failed to create db directory");

    let workdir_root_dir =
        fixture.tmp_dir_path.join("replay_by_id_reproduces_panic").join("workdir_root");
    fs::create_dir_all(&workdir_root_dir).expect("Failed to workdir_root directory");

    // 1. Run Centipede to fuzz the target and populate the corpus database.
    Command::new(&target_binary_path)
        .arg(test_name)
        .arg("--exact")
        .env("FUZZTEST_FUZZ_FOR", "15s")
        .env("FUZZTEST_CONTINUE_AFTER_CRASH", "true")
        .env("FUZZTEST_CORPUS_DB", &db_dir)
        .env("FUZZTEST_WORKDIR_ROOT", &workdir_root_dir)
        .status()
        .expect("Failed to spawn binary");

    // 2. Retrieve the crash IDs from the corpus database using FUZZTEST_LIST_CRASH_IDS.
    let crash_ids_file =
        fixture.tmp_dir_path.join("replay_by_id_reproduces_panic").join("crash_ids.txt");
    let status = Command::new(&target_binary_path)
        .arg(test_name)
        .arg("--exact")
        .env("FUZZTEST_LIST_CRASH_IDS", "true")
        .env("FUZZTEST_LIST_CRASH_IDS_FILE", &crash_ids_file)
        .env("FUZZTEST_CORPUS_DB", &db_dir)
        .status()
        .expect("Failed to execute target binary to list crash IDs");
    expect_true!(status.success());

    let crash_ids_contents =
        fs::read_to_string(&crash_ids_file).expect("Failed to read crash IDs file");
    let crash_ids: Vec<&str> =
        crash_ids_contents.lines().filter(|line| !line.trim().is_empty()).collect();

    expect_that!(crash_ids.len(), eq(2));

    // 3. Verify that replaying each crash ID reproduces a panic or segfault.
    let mut reproduced_panic = false;
    let mut reproduced_segfault = false;

    for crash_id in &crash_ids {
        let process = Command::new(&target_binary_path)
            .arg(test_name)
            .arg("--exact")
            .arg("--nocapture")
            .env("FUZZTEST_REPLAY_ID", crash_id)
            .env("FUZZTEST_CORPUS_DB", &db_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("Failed to spawn binary");
        let output = process.wait_with_output().expect("Should terminate");
        let stderr = String::from_utf8_lossy(&output.stderr);

        expect_that!(output.status.success(), eq(false));
        expect_that!(stderr, matchers::contains_substring("FuzzTest controller reported failure"));

        if stderr.contains("Bug 1 found!") {
            reproduced_panic = true;
        } else if stderr.contains("Bug 2 found!") {
            reproduced_segfault = true;
        }
    }

    expect_that!(reproduced_panic, eq(true));
    expect_that!(reproduced_segfault, eq(true));
}

#[gtest]
fn replay_all_reproduces_all_failures(fixture: &EnvVars) {
    let test_name = "__fuzztest_mod__find_two_bugs_fuzz_test::find_two_bugs_fuzz_test";

    let target_binary_path = fixture.binary_path("replay_fuzz_tests_bin");

    let db_dir =
        fixture.tmp_dir_path.join("replay_all_reproduces_all_failures").join("corpus_db_all");
    fs::create_dir_all(&db_dir).expect("Failed to create db directory");

    let workdir_root_dir =
        fixture.tmp_dir_path.join("replay_all_reproduces_all_failures").join("workdir_root_all");
    fs::create_dir_all(&workdir_root_dir).expect("Failed to workdir_root_all directory");

    // 1. Run Centipede to fuzz the target and populate the corpus database.
    Command::new(&target_binary_path)
        .arg(test_name)
        .arg("--exact")
        .env("FUZZTEST_FUZZ_FOR", "15s")
        .env("FUZZTEST_CONTINUE_AFTER_CRASH", "true")
        .env("FUZZTEST_CORPUS_DB", &db_dir)
        .env("FUZZTEST_WORKDIR_ROOT", &workdir_root_dir)
        .status()
        .expect("Failed to spawn binary");

    // 2. Replay all findings using FUZZTEST_REPLAY_FINDINGS=true; all crashes must be replayed
    // and the test must exit non-zero when any finding reproduces.
    let process = Command::new(&target_binary_path)
        .arg(test_name)
        .arg("--exact")
        .arg("--nocapture")
        .env("FUZZTEST_REPLAY_FINDINGS", "true")
        .env("FUZZTEST_CORPUS_DB", &db_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn binary");

    let output = process.wait_with_output().expect("Should terminate");
    let stderr = String::from_utf8_lossy(&output.stderr);

    expect_false!(output.status.success());
    expect_that!(stderr, matchers::contains_substring("Bug 1 found!"));
    expect_that!(stderr, matchers::contains_substring("Bug 2 found!"));
    expect_that!(
        stderr,
        matchers::contains_substring("FuzzTest replay findings completed with failure")
    );
}

#[gtest]
fn replay_all_succeeds_when_crash_is_fixed(fixture: &EnvVars) {
    let test_name = "__fuzztest_mod__fixable_bug_fuzz_test::fixable_bug_fuzz_test";
    let target_binary_path = fixture.binary_path("replay_fuzz_tests_bin");

    let db_dir =
        fixture.tmp_dir_path.join("replay_all_succeeds_when_crash_is_fixed").join("corpus_db");
    fs::create_dir_all(&db_dir).expect("Failed to create db directory");

    let workdir_root_dir =
        fixture.tmp_dir_path.join("replay_all_succeeds_when_crash_is_fixed").join("workdir_root");
    fs::create_dir_all(&workdir_root_dir).expect("Failed to create workdir_root directory");

    // 1. Fuzz with SIMULATE_BUG=1 so the crashing input (`true`) is recorded in the corpus db.
    let fuzz_status = Command::new(&target_binary_path)
        .arg(test_name)
        .arg("--exact")
        .env("SIMULATE_BUG", "1")
        .env("FUZZTEST_FUZZ_FOR", "5s")
        .env("FUZZTEST_CONTINUE_AFTER_CRASH", "true")
        .env("FUZZTEST_CORPUS_DB", &db_dir)
        .env("FUZZTEST_WORKDIR_ROOT", &workdir_root_dir)
        .status()
        .expect("Failed to execute target binary in fuzzing mode");
    expect_true!(fuzz_status.success());

    // 2. Replay all findings while SIMULATE_BUG=1 is still set: the crash must reproduce and fail.
    let failing_replay = Command::new(&target_binary_path)
        .arg(test_name)
        .arg("--exact")
        .arg("--nocapture")
        .env("SIMULATE_BUG", "1")
        .env("FUZZTEST_REPLAY_FINDINGS", "true")
        .env("FUZZTEST_CORPUS_DB", &db_dir)
        .output()
        .expect("Failed to execute target binary in failing replay_findings mode");

    let failing_stderr = String::from_utf8_lossy(&failing_replay.stderr);
    expect_false!(failing_replay.status.success());
    expect_that!(failing_stderr, matchers::contains_substring("Simulated bug triggered!"));
    expect_that!(
        failing_stderr,
        matchers::contains_substring("FuzzTest replay findings completed with failure")
    );

    // 3. Replay all findings without SIMULATE_BUG ("after fixing the bug"): the stored crashing
    // input (`true`) must execute the property function and succeed.
    let fixed_replay = Command::new(&target_binary_path)
        .arg(test_name)
        .arg("--exact")
        .arg("--nocapture")
        .env_remove("SIMULATE_BUG")
        .env("FUZZTEST_REPLAY_FINDINGS", "true")
        .env("FUZZTEST_PRINT_SUBPROCESS_LOG", "true")
        .env("FUZZTEST_CORPUS_DB", &db_dir)
        .output()
        .expect("Failed to execute target binary in fixed replay_findings mode");

    let fixed_stderr = String::from_utf8_lossy(&fixed_replay.stderr);
    expect_true!(fixed_replay.status.success());
    expect_that!(fixed_stderr, matchers::contains_substring("LOG: FIXABLE_BUG_EXECUTED: true"));
}
