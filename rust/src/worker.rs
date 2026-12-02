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

//! Runs a fuzz test: as a worker of the FuzzTest engine, as its controller, or as a smoke test.
//!
//! The FFI with the engine lives in the `engine` crate. This module implements the traits of
//! that crate for a fuzz test, and needs no `unsafe` code.

#![forbid(unsafe_code)]

use super::domains::{GenericCorpusValue, GenericDomain};
use super::internal::{BoxedFuzzTest, FuzzTest};
use super::options::{self, CentipedeArgs, ExecutionAction};
use ::engine::{
    Adapter, AdapterManager, CoverageDomainRegistry, ExecuteContext, FeedbackSink, RunOutcome,
};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write as _};
use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::time::Instant;

/// Drives one [`FuzzTest`] instance for the fuzzing engine.
pub struct RustFuzzTestAdapter {
    fuzz_test: BoxedFuzzTest,
}

impl RustFuzzTestAdapter {
    /// Runs `f` with the domains of the fuzz test locked.
    ///
    /// The lock is released before this returns, so callers never hold it while they call back
    /// into the engine.
    fn with_domains<R>(&self, f: impl FnOnce(&mut dyn GenericDomain) -> R) -> R {
        let domains = self.fuzz_test.domains();
        // The lock is only poisoned if a `Domain` method panicked while holding it. In worker
        // mode that panic already aborted the process, because it unwound into an `extern "C"`
        // callback.
        let mut guard = domains.lock().expect("a Domain method panicked while holding the lock");
        f(&mut *guard)
    }
}

impl Adapter for RustFuzzTestAdapter {
    type Input = GenericCorpusValue;
    // Reported to the engine in its `Debug` format, which for `anyhow::Error` is the message
    // followed by the chain of causes.
    type Error = anyhow::Error;

    fn set_up_coverage_domains(&self, registry: &CoverageDomainRegistry) {
        coverage::set_up_coverage_domains(registry);
    }

    fn random_seed_input(&self) -> anyhow::Result<GenericCorpusValue> {
        self.with_domains(|domains| domains.init(&mut rand::rng()))
    }

    fn mutate(
        &self,
        origin: &GenericCorpusValue,
        shrink: bool,
    ) -> anyhow::Result<GenericCorpusValue> {
        let mut mutant = origin.clone();
        self.with_domains(|domains| domains.mutate(&mut mutant, &mut rand::rng(), shrink))?;
        Ok(mutant)
    }

    fn execute(
        &self,
        cx: &ExecuteContext<'_>,
        input: &GenericCorpusValue,
        feedback: &FeedbackSink,
    ) {
        // TODO(the-shank): modify this in order to support persistent mode and batch execution.
        static CLEAR_STARTUP_COVERAGE: AtomicBool = AtomicBool::new(true);
        // Called even in unguided mode: besides clearing coverage, this frees the SanCov state of
        // threads that exited during the previous execution, which would otherwise accumulate.
        coverage::prepare_coverage(CLEAR_STARTUP_COVERAGE.swap(false, Ordering::AcqRel));

        let result = self.fuzz_test.execute(input);

        if !options::get_fuzztest_options().unguided {
            coverage::post_process_coverage(false);
            coverage::emit_coverage_features(feedback);
        }

        if !result {
            // TODO(the-shank): the signature should be different for different panics. Currently,
            // all test failures due to panics are reported with the same signature.
            cx.emit_finding("Property function ran but crashed.", "Unwinding panic");
        }
    }

    fn serialize_input(&self, input: &GenericCorpusValue) -> anyhow::Result<Vec<u8>> {
        self.with_domains(|domains| domains.serialize_corpus(input))
    }

    fn deserialize_input(&self, content: &[u8]) -> anyhow::Result<GenericCorpusValue> {
        self.with_domains(|domains| domains.parse_corpus(content))
    }
}

/// Identifies a registered fuzz test and constructs its [`FuzzTest`] instances.
pub struct RustFuzzTestAdapterManager {
    /// Rust module-qualified name of the fuzz test.
    pub test_name: &'static str,
    /// Factory that constructs a fresh [`BoxedFuzzTest`] for the test.
    pub fuzz_test_factory: fn() -> BoxedFuzzTest,
}

fn binary_id_from_argv0(argv0: Option<&OsStr>) -> &[u8] {
    argv0.and_then(|arg| Path::new(arg).file_name()).unwrap_or_default().as_encoded_bytes()
}

impl RustFuzzTestAdapterManager {
    /// Constructs a new [`BoxedFuzzTest`] instance for this test.
    pub fn construct_fuzz_test(&self) -> BoxedFuzzTest {
        (self.fuzz_test_factory)()
    }
}

impl AdapterManager for RustFuzzTestAdapterManager {
    type Adapter = RustFuzzTestAdapter;

    fn binary_id(&self) -> Vec<u8> {
        // The engine asks for the binary ID at most once per process, so nothing is cached. A
        // missing `argv[0]` yields an empty ID and a non-UTF-8 one is emitted as is: this runs
        // inside an `extern "C"` callback and must not panic.
        binary_id_from_argv0(env::args_os().next().as_deref()).to_vec()
    }

    // Replaces "::" with "." to avoid parsing issues in Centipede. Centipede uses ":" as a
    // separator in CENTIPEDE_RUNNER_FLAGS and its parser replaces all ":" with "\0", which would
    // truncate Rust paths.
    fn test_name(&self) -> String {
        self.test_name.replace("::", ".")
    }

    fn construct_adapter(&self) -> RustFuzzTestAdapter {
        RustFuzzTestAdapter { fuzz_test: self.construct_fuzz_test() }
    }
}

/// Runs `fuzztest` locally with random mutations for a short fixed duration.
///
/// # Panics
///
/// Panics if locking, initializing, or mutating the test domains fails, or if the property
/// function fails on a generated input.
pub fn run_smoke_test(fuzztest: &dyn FuzzTest) {
    // TODO(the-shank): these should be configurable externally.
    const SMOKE_TEST_DURATION: Duration = Duration::from_secs(1);
    run_smoke_test_for(fuzztest, SMOKE_TEST_DURATION);
}

fn run_smoke_test_for(fuzztest: &dyn FuzzTest, duration: Duration) {
    const ONLY_SHRINK: bool = false;

    let deadline = Instant::now() + duration;
    let domains = fuzztest.domains();
    // TODO(the-shank): the rng seed should be configurable
    let mut rng = rand::rng();

    let mut corpus_value = domains
        .lock()
        .expect("Failed to lock domains")
        .init(&mut rng)
        .expect("domain initialization should succeed to provide an initial corpus value");
    loop {
        // DISCUSS: probably need a more "googletest" approach to handling the result here?
        assert!(
            fuzztest.execute(&corpus_value),
            "the property function failed; see the counterexample reported above"
        );
        if Instant::now() >= deadline {
            break;
        }
        domains
            .lock()
            .expect("Failed to lock domains")
            .mutate(&mut corpus_value, &mut rng, ONLY_SHRINK)
            .expect("domain mutation should succeed");
    }
}

/// Processes and executes a fuzz test using the provided [`RustFuzzTestAdapterManager`].
///
/// This function serves as the primary entry point for running a fuzz test:
///
/// 1. Worker mode: registers the sanitizer crash handler and offers the test to the fuzzing engine
///    via [`engine::run_worker_if_requested`].
///    - If the binary was spawned as a worker process by the fuzzing engine, control remains in the
///      engine loop until it completes.
///    - Returns cleanly on [`RunOutcome::Success`], so that the harness continues with the next
///      test, and exits the process with status 1 on [`RunOutcome::Failure`].
/// 2. Otherwise, runs the action selected by the FuzzTest options: runs the fuzzing controller
///    (standalone fuzzing or crash replay), or falls back to a short local smoke test, as in
///    standard `blaze test` or `cargo test` runs.
///
/// # Panics
///
/// Panics if the FuzzTest options cannot be turned into an execution action, if the controller
/// reports a failure (when fuzzing or listing crashes), or if the smoke test panics (see
/// [`run_smoke_test`]).
pub fn process(manager: RustFuzzTestAdapterManager) {
    super::crash_handler::register_crash_handler();

    match ::engine::run_worker_if_requested(&manager) {
        // The harness continues with the next test.
        Some(RunOutcome::Success) => return,
        Some(RunOutcome::Failure) => process::exit(1),
        // Worker mode was not requested.
        None => {}
    }

    match options::determine_execution_action(manager.test_name) {
        ExecutionAction::Standalone(args) => run_controller(&manager, args),
        ExecutionAction::ReplayAllCrashes { args, list_file } => {
            run_controller(&manager, args);
            replay_listed_crashes(&manager, list_file.path());
        }
        ExecutionAction::SmokeTest => {
            let fuzz_test = manager.construct_fuzz_test();
            run_smoke_test(fuzz_test.as_ref());
        }
    }
}

/// Runs the controller and panics if it reports a failure, which fails the test in the harness.
fn run_controller(manager: &RustFuzzTestAdapterManager, args: CentipedeArgs) {
    if ::engine::run_controller(manager, &args.to_byte_slices()) == RunOutcome::Failure {
        panic!("FuzzTest controller reported failure");
    }
}

/// Replays every crash listed in `list_file`, with one controller run per crash ID.
///
/// A list that cannot be read and a replay that cannot be prepared are reported as warnings.
/// They do not fail the test, in the same way that a crash that reproduces does not: this mode
/// replays as much as it can.
fn replay_listed_crashes(manager: &RustFuzzTestAdapterManager, list_file: &Path) {
    let crash_ids = match fs::read_to_string(list_file) {
        Ok(crash_ids) => crash_ids,
        Err(e) => {
            let _ = writeln!(
                io::stderr(),
                "warning: no crash was replayed, cannot read the crash list {}: {e}",
                list_file.display()
            );
            return;
        }
    };
    let options = options::get_fuzztest_options();
    for crash_id in crash_ids.lines().map(str::trim).filter(|crash_id| !crash_id.is_empty()) {
        let replay_mode = options::ExecutionMode::ReplayCrash(options::ReplayCrashOptions {
            replay_id: crash_id.to_string(),
        });
        match CentipedeArgs::from_execution_mode(&replay_mode, options, manager.test_name, None) {
            Ok(Some(replay_args)) => {
                // The outcome is ignored: replaying a crash is expected to report a failure, and
                // the remaining crashes should still be replayed.
                let _ = ::engine::run_controller(manager, &replay_args.to_byte_slices());
            }
            Ok(None) => unreachable!("replaying a crash always runs Centipede"),
            Err(e) => {
                let _ = writeln!(io::stderr(), "warning: crash {crash_id} was not replayed: {e:#}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use googletest::prelude::*;
    use rand::Rng;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    struct FakeDomain;

    impl GenericDomain for FakeDomain {
        fn init(&mut self, _rng: &mut dyn Rng) -> anyhow::Result<GenericCorpusValue> {
            Ok(Box::new(42u32))
        }

        fn mutate(
            &mut self,
            corpus_value: &mut GenericCorpusValue,
            _rng: &mut dyn Rng,
            _only_shrink: bool,
        ) -> anyhow::Result<()> {
            let value =
                corpus_value.downcast_mut::<u32>().expect("FakeDomain corpus value should be u32");
            *value += 1;
            Ok(())
        }

        fn parse_corpus(&self, data: &[u8]) -> anyhow::Result<GenericCorpusValue> {
            let value = u32::try_from(data.len()).unwrap_or(0);
            Ok(Box::new(value))
        }

        fn serialize_corpus(&self, val: &GenericCorpusValue) -> anyhow::Result<Vec<u8>> {
            let value = val.downcast_ref::<u32>().expect("FakeDomain corpus value should be u32");
            Ok(value.to_le_bytes().to_vec())
        }
    }

    struct FakeFuzzTest {
        succeeds: bool,
        executions: AtomicUsize,
        domains: Arc<Mutex<FakeDomain>>,
    }

    impl FakeFuzzTest {
        fn new(succeeds: bool) -> Self {
            Self {
                succeeds,
                executions: AtomicUsize::new(0),
                domains: Arc::new(Mutex::new(FakeDomain)),
            }
        }

        fn executions(&self) -> usize {
            self.executions.load(Ordering::Relaxed)
        }
    }

    impl FuzzTest for FakeFuzzTest {
        fn name(&self) -> &'static str {
            "fake_test"
        }

        fn activate(&mut self) {}

        fn mutate(&mut self) {}

        fn execute(&self, _args: &GenericCorpusValue) -> bool {
            self.executions.fetch_add(1, Ordering::Relaxed);
            self.succeeds
        }

        fn domains(&self) -> Arc<Mutex<dyn GenericDomain>> {
            Arc::clone(&self.domains) as Arc<Mutex<dyn GenericDomain>>
        }
    }

    fn make_succeeding_test() -> BoxedFuzzTest {
        Box::new(FakeFuzzTest::new(true))
    }

    fn make_fake_adapter() -> (RustFuzzTestAdapter, Arc<Mutex<dyn GenericDomain>>) {
        let fuzz_test = FakeFuzzTest::new(true);
        let domains = fuzz_test.domains();
        (RustFuzzTestAdapter { fuzz_test: Box::new(fuzz_test) }, domains)
    }

    #[gtest]
    fn binary_id_from_argv0_strips_directory_and_handles_edge_cases() {
        expect_eq!(
            binary_id_from_argv0(Some(OsStr::new("/usr/local/bin/my_fuzzer"))),
            b"my_fuzzer"
        );
        expect_eq!(binary_id_from_argv0(None), b"");
        expect_eq!(binary_id_from_argv0(Some(OsStr::new(""))), b"");
        expect_eq!(binary_id_from_argv0(Some(OsStr::new("/"))), b"");
    }

    #[cfg(unix)]
    #[gtest]
    fn binary_id_from_argv0_preserves_non_utf8_bytes() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let arg = OsString::from_vec(b"/tmp/fuzz_\xff_bin".to_vec());
        expect_eq!(binary_id_from_argv0(Some(arg.as_os_str())), b"fuzz_\xff_bin");
    }

    #[gtest]
    fn adapter_manager_replaces_double_colons_in_test_name() {
        let manager = RustFuzzTestAdapterManager {
            test_name: "crate::sub::prop",
            fuzz_test_factory: make_succeeding_test,
        };
        expect_eq!(manager.test_name(), "crate.sub.prop");
    }

    #[gtest]
    fn adapter_methods_release_domains_lock_on_return() {
        let (adapter, domains) = make_fake_adapter();

        let seed = adapter.random_seed_input().expect("random_seed_input should succeed");
        expect_true!(domains.try_lock().is_ok());

        let mutant = adapter.mutate(&seed, false).expect("mutate should succeed");
        expect_true!(domains.try_lock().is_ok());

        let bytes = adapter.serialize_input(&mutant).expect("serialize_input should succeed");
        expect_true!(domains.try_lock().is_ok());
        expect_eq!(bytes, 43u32.to_le_bytes());

        let parsed = adapter.deserialize_input(&bytes).expect("deserialize_input should succeed");
        expect_true!(domains.try_lock().is_ok());
        expect_eq!(parsed.downcast_ref::<u32>(), Some(&4u32));
    }

    #[gtest]
    fn replay_listed_crashes_ignores_missing_list_file() -> Result<()> {
        let dir = TempDir::new()?;
        let missing = dir.path().join("missing_crashes.txt");
        let manager = RustFuzzTestAdapterManager {
            test_name: "crate::sub::prop",
            fuzz_test_factory: make_succeeding_test,
        };

        replay_listed_crashes(&manager, &missing);
        Ok(())
    }

    #[gtest]
    fn run_smoke_test_succeeds_when_property_holds() {
        let fuzztest = FakeFuzzTest::new(true);
        run_smoke_test_for(&fuzztest, Duration::from_millis(1));
        expect_gt!(fuzztest.executions(), 0);
    }

    #[gtest]
    #[should_panic(expected = "the property function failed")]
    fn run_smoke_test_panics_when_property_fails() {
        run_smoke_test_for(&FakeFuzzTest::new(false), Duration::from_millis(1));
    }
}
