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
use coverage::ClearScope;
use rand::{Rng, RngExt};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write as _};
use std::path::Path;
use std::process;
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
        let mut rng = rand::rng();
        self.with_domains(|domains| {
            if shrink {
                // A single shrinking mutation per call; `mutate_value` batches non-shrinking
                // mutations only.
                domains.mutate(&mut mutant, &mut rng, /* only_shrink= */ true)
            } else {
                mutate_value(domains, &mut mutant, &mut rng)
            }
        })?;
        Ok(mutant)
    }

    fn execute(
        &self,
        cx: &ExecuteContext<'_>,
        input: &GenericCorpusValue,
        feedback: &FeedbackSink,
    ) {
        let unguided = options::get_fuzztest_options().unguided;
        let result = if unguided {
            // Called even in unguided mode: frees the SanCov state of threads that exited
            // during the previous execution, which would otherwise accumulate.
            coverage::prepare_coverage(ClearScope::ThreadLocalOnly);
            self.fuzz_test.execute(input)
        } else {
            self.fuzz_test.execute_with(input, &mut |call_property| {
                // Perform a full clear right before running the property function (after
                // `deserialize_input`, `mutate`, and `corpus_to_user_value`) so inline 8-bit
                // counters dirtied by instrumented framework code, generic deserializers
                // (`postcard`/`serde`), and domain conversions do not leak into this execution's
                // features.
                // TODO(b/595280455): Once framework crates are uninstrumented, switch to a dirty
                // flag (`need_full_cleanup`, as in `centipede/runner.cc`) instead of full-clearing
                // on every execution. Per-execution `full_clear` does a `memset` of
                // `__sancov_cntrs` (and scans feature bitsets, including 2-4 MiB if
                // `callstack_level`/`path_level` are enabled): this is cheap for <1 MiB counter
                // tables (current Rust targets), but becomes a significant overhead once
                // `__sancov_cntrs` grows past ~1-2 MiB (up to ~2x at 8+ MiB).
                coverage::trace_execution(ClearScope::Full, call_property);
            })
        };

        if !unguided {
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

/// Samples the Poisson distribution with mean 1, with Knuth's multiplication method.
#[must_use]
fn sample_unit_poisson(rng: &mut (impl Rng + ?Sized)) -> u32 {
    // exp(-mean), the probability of 0.
    let threshold = (-1.0f64).exp();
    let mut count = 0;
    let mut product: f64 = rng.random();
    while product > threshold {
        count += 1;
        product *= rng.random::<f64>();
    }
    count
}

/// Mutates `corpus_value` in place with `1 + Poisson(1)` non-shrinking domain mutations.
///
/// Several mutations at once reach inputs that a single one cannot, for example when two
/// arguments of the property function have to change together. The count is 1 with probability
/// 0.368, 2 with 0.368, 3 with 0.184, and so on, as in `FuzzTestFuzzerImpl::MutateValue` in the
/// C++ framework.
///
/// Stops at the first domain error and returns it; `corpus_value` may then be partly mutated.
fn mutate_value(
    domains: &mut dyn GenericDomain,
    corpus_value: &mut GenericCorpusValue,
    rng: &mut impl Rng,
) -> anyhow::Result<()> {
    let mutations_at_once = 1 + sample_unit_poisson(rng);
    for _ in 0..mutations_at_once {
        domains.mutate(corpus_value, rng, /* only_shrink= */ false)?;
    }
    Ok(())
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
    let deadline = Instant::now() + duration;
    run_smoke_test_until(fuzztest, || Instant::now() >= deadline);
}

fn run_smoke_test_until(fuzztest: &dyn FuzzTest, mut should_stop: impl FnMut() -> bool) {
    // Match C++ `RunInUnitTestMode` (`internal/runtime.cc`): re-initialize every 100 iterations
    // so smoke tests do not drift indefinitely from `init()` and sample fresh seeds.
    const NUM_MUTATIONS_PER_VALUE: usize = 100;

    let domains = fuzztest.domains();
    // TODO(the-shank): the rng seed should be configurable
    let mut rng = rand::rng();

    let mut corpus_value = domains
        .lock()
        .expect("Failed to lock domains")
        .init(&mut rng)
        .expect("domain initialization should succeed to provide an initial corpus value");
    for iteration in 0usize.. {
        // DISCUSS: probably need a more "googletest" approach to handling the result here?
        assert!(
            fuzztest.execute(&corpus_value),
            "the property function failed; see the counterexample reported above"
        );
        if should_stop() {
            break;
        }
        let mut domains = domains.lock().expect("Failed to lock domains");
        if iteration % NUM_MUTATIONS_PER_VALUE < NUM_MUTATIONS_PER_VALUE - 1 {
            mutate_value(&mut *domains, &mut corpus_value, &mut rng)
                .expect("domain mutation should succeed");
        } else {
            corpus_value = domains
                .init(&mut rng)
                .expect("domain initialization should succeed to provide a corpus value");
        }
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
/// reports a failure (when fuzzing, listing crashes, or replaying findings), if the crash list
/// cannot be read or a crash replay cannot be prepared during `ReplayAllCrashes`, or if the
/// smoke test panics (see [`run_smoke_test`]).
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
/// Panics immediately if `list_file` cannot be read. Otherwise replays all listed crashes so every
/// reproducing finding is logged, then panics if any crash replay cannot be prepared or the
/// controller reports a failure (for example, when a crash reproduces or the controller fails to
/// run).
fn replay_listed_crashes(manager: &RustFuzzTestAdapterManager, list_file: &Path) {
    let options = options::get_fuzztest_options();
    if let Err(err) = replay_listed_crashes_with(manager.test_name, list_file, |crash_id| {
        let replay_mode = options::ExecutionMode::ReplayCrash(options::ReplayCrashOptions {
            replay_id: crash_id.to_string(),
        });
        let replay_args =
            CentipedeArgs::from_execution_mode(&replay_mode, options, manager.test_name, None)?
                .expect("replaying a crash always runs Centipede");
        Ok(::engine::run_controller(manager, &replay_args.to_byte_slices()))
    }) {
        panic!("{err}");
    }
}

fn replay_listed_crashes_with(
    test_name: &str,
    list_file: &Path,
    mut run_crash: impl FnMut(&str) -> anyhow::Result<RunOutcome>,
) -> Result<(), String> {
    let crash_ids = fs::read_to_string(list_file).map_err(|e| {
        format!("failed to read the crash list {} for {test_name}: {e}", list_file.display())
    })?;
    let mut failed_replays = Vec::new();
    let mut failed_to_prepare = Vec::new();
    for crash_id in crash_ids.lines().map(str::trim).filter(|crash_id| !crash_id.is_empty()) {
        match run_crash(crash_id) {
            Ok(RunOutcome::Success) => {}
            // `RunOutcome` only distinguishes `Success` from `Failure`, so the engine returns
            // `Failure` both when the crash reproduces and when the controller itself fails (e.g.,
            // Centipede cannot be located, fails to start, or hits an I/O error). Use a neutral
            // label in the failure summary rather than claiming the crash reproduced.
            Ok(RunOutcome::Failure) => {
                failed_replays.push(crash_id);
            }
            Err(e) => {
                let _ = writeln!(io::stderr(), "error: crash {crash_id} was not replayed: {e:#}");
                failed_to_prepare.push(crash_id);
            }
        }
    }
    let mut failure_reasons = Vec::new();
    if !failed_replays.is_empty() {
        failure_reasons.push(format!("failed replay [{}]", failed_replays.join(", ")));
    }
    if !failed_to_prepare.is_empty() {
        failure_reasons.push(format!("failed to prepare [{}]", failed_to_prepare.join(", ")));
    }
    if !failure_reasons.is_empty() {
        return Err(format!(
            "FuzzTest replay findings completed with failure for {test_name}: {}",
            failure_reasons.join("; ")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::utility::iterations_to_hit_all;
    use googletest::prelude::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tempfile::{NamedTempFile, TempDir};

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

        fn execute_with(
            &self,
            _args: &GenericCorpusValue,
            around_property: &mut dyn FnMut(&mut dyn FnMut()),
        ) -> bool {
            around_property(&mut || {
                self.executions.fetch_add(1, Ordering::Relaxed);
            });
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

        // Shrinking applies exactly one mutation, so the serialized result is deterministic.
        let mutant = adapter.mutate(&seed, /* shrink= */ true).expect("mutate should succeed");
        expect_true!(domains.try_lock().is_ok());

        let bytes = adapter.serialize_input(&mutant).expect("serialize_input should succeed");
        expect_true!(domains.try_lock().is_ok());
        expect_eq!(bytes, 43u32.to_le_bytes());

        let parsed = adapter.deserialize_input(&bytes).expect("deserialize_input should succeed");
        expect_true!(domains.try_lock().is_ok());
        expect_eq!(parsed.downcast_ref::<u32>(), Some(&4u32));
    }

    #[gtest]
    #[should_panic(expected = "failed to read the crash list")]
    fn replay_listed_crashes_panics_on_missing_list_file() {
        let dir = TempDir::new().expect("temp dir");
        let missing = dir.path().join("missing_crashes.txt");
        let manager = RustFuzzTestAdapterManager {
            test_name: "crate::sub::prop",
            fuzz_test_factory: make_succeeding_test,
        };

        replay_listed_crashes(&manager, &missing);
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

    #[gtest]
    fn replay_listed_crashes_succeeds_when_empty_or_all_crashes_no_longer_reproduce() {
        let empty_file = NamedTempFile::new().expect("temp file");
        let empty_result =
            replay_listed_crashes_with("my_crate::my_test", empty_file.path(), |_| {
                panic!("empty crash list should not invoke runner")
            });
        expect_eq!(empty_result, Ok(()));

        let mut list_file = NamedTempFile::new().expect("temp file");
        writeln!(list_file, "crash_1\n\n  crash_2  ").expect("write crash IDs");
        let mut seen = Vec::new();
        let result =
            replay_listed_crashes_with("my_crate::my_test", list_file.path(), |crash_id| {
                seen.push(crash_id.to_string());
                Ok(RunOutcome::Success)
            });
        expect_eq!(result, Ok(()));
        expect_eq!(seen, vec!["crash_1".to_string(), "crash_2".to_string()]);
    }

    #[gtest]
    fn replay_listed_crashes_runs_all_crashes_before_reporting_failed_replays() {
        let mut list_file = NamedTempFile::new().expect("temp file");
        writeln!(list_file, "crash_a\ncrash_b\ncrash_c").expect("write crash IDs");

        let mut attempted = Vec::new();
        let result =
            replay_listed_crashes_with("my_crate::my_test", list_file.path(), |crash_id| {
                attempted.push(crash_id.to_string());
                if crash_id == "crash_b" {
                    Ok(RunOutcome::Success)
                } else {
                    Ok(RunOutcome::Failure)
                }
            });

        expect_eq!(
            attempted,
            vec!["crash_a".to_string(), "crash_b".to_string(), "crash_c".to_string()]
        );
        expect_that!(
            result,
            err(contains_substring(
                "FuzzTest replay findings completed with failure for my_crate::my_test: failed replay [crash_a, crash_c]"
            ))
        );
    }

    #[gtest]
    fn replay_listed_crashes_reports_setup_error_after_running_remaining_crashes() {
        let mut list_file = NamedTempFile::new().expect("temp file");
        writeln!(list_file, "bad_crash\ngood_crash").expect("write crash IDs");

        let mut attempted = Vec::new();
        let result =
            replay_listed_crashes_with("my_crate::my_test", list_file.path(), |crash_id| {
                attempted.push(crash_id.to_string());
                if crash_id == "bad_crash" {
                    anyhow::bail!("simulated invalid arg")
                } else {
                    Ok(RunOutcome::Success)
                }
            });

        expect_eq!(attempted, vec!["bad_crash".to_string(), "good_crash".to_string()]);
        expect_that!(result, err(contains_substring("failed to prepare [bad_crash]")));
    }

    #[gtest]
    fn replay_listed_crashes_reports_both_replay_and_setup_failures() {
        let mut list_file = NamedTempFile::new().expect("temp file");
        writeln!(list_file, "bad_crash\nrepro_crash").expect("write crash IDs");

        let result =
            replay_listed_crashes_with("my_crate::my_test", list_file.path(), |crash_id| {
                if crash_id == "bad_crash" {
                    anyhow::bail!("simulated invalid arg")
                } else {
                    Ok(RunOutcome::Failure)
                }
            });

        expect_that!(
            result,
            err(contains_substring(
                "FuzzTest replay findings completed with failure for my_crate::my_test: failed replay [repro_crash]; failed to prepare [bad_crash]"
            ))
        );
    }

    /// Returns how many domain mutations `adapter.mutate` applied to `seed`.
    fn mutation_count(
        adapter: &RustFuzzTestAdapter,
        seed: &GenericCorpusValue,
        shrink: bool,
    ) -> u32 {
        let value = |corpus_value: &GenericCorpusValue| {
            *corpus_value.downcast_ref::<u32>().expect("FakeDomain corpus value should be u32")
        };
        let mutant = adapter.mutate(seed, shrink).expect("mutate should succeed");
        // `FakeDomain` adds 1 per mutation.
        value(&mutant) - value(seed)
    }

    #[gtest]
    fn adapter_mutate_applies_one_or_more_mutations() {
        let (adapter, _domains) = make_fake_adapter();
        let seed = adapter.random_seed_input().expect("random_seed_input should succeed");
        let mut saw_single = false;
        let mut saw_multiple = false;

        // One mutation has probability 0.368 and more than one has probability 0.632.
        for _ in 0..iterations_to_hit_all(2, 0.36) {
            let count = mutation_count(&adapter, &seed, /* shrink= */ false);
            expect_ge!(count, 1);
            saw_single |= count == 1;
            saw_multiple |= count > 1;
        }

        expect_true!(saw_single);
        expect_true!(saw_multiple);
    }

    #[gtest]
    fn adapter_mutate_applies_exactly_one_mutation_when_shrinking() {
        let (adapter, _domains) = make_fake_adapter();
        let seed = adapter.random_seed_input().expect("random_seed_input should succeed");

        for _ in 0..100 {
            expect_eq!(mutation_count(&adapter, &seed, /* shrink= */ true), 1);
        }
    }

    #[gtest]
    fn sample_unit_poisson_matches_mean_and_zero_probability() {
        const SAMPLES: u32 = 100_000;
        let mut rng = rand::rng();
        let mut sum = 0.0f64;
        let mut zeros = 0u32;
        for _ in 0..SAMPLES {
            let sample = sample_unit_poisson(&mut rng);
            sum += f64::from(sample);
            zeros += u32::from(sample == 0);
        }

        // The standard errors are 0.0032 and 0.0015, so both tolerances are beyond 13 sigma.
        expect_that!(sum / f64::from(SAMPLES), near(1.0, 0.05));
        expect_that!(f64::from(zeros) / f64::from(SAMPLES), near((-1.0f64).exp(), 0.02));
    }

    #[gtest]
    fn run_smoke_test_reinitializes_periodically() {
        struct RecordingFuzzTest {
            observed_values: Mutex<Vec<u32>>,
            domains: Arc<Mutex<FakeDomain>>,
        }

        impl FuzzTest for RecordingFuzzTest {
            fn name(&self) -> &'static str {
                "recording_test"
            }

            fn activate(&mut self) {}

            fn mutate(&mut self) {}

            fn execute_with(
                &self,
                args: &GenericCorpusValue,
                around_property: &mut dyn FnMut(&mut dyn FnMut()),
            ) -> bool {
                let value =
                    *args.downcast_ref::<u32>().expect("FakeDomain corpus value should be u32");
                around_property(&mut || {
                    self.observed_values.lock().expect("lock").push(value);
                });
                true
            }

            fn domains(&self) -> Arc<Mutex<dyn GenericDomain>> {
                Arc::clone(&self.domains) as Arc<Mutex<dyn GenericDomain>>
            }
        }

        let fuzztest = RecordingFuzzTest {
            observed_values: Mutex::new(Vec::new()),
            domains: Arc::new(Mutex::new(FakeDomain)),
        };
        let mut executions = 0usize;
        run_smoke_test_until(&fuzztest, || {
            executions += 1;
            executions >= 201
        });

        let values = fuzztest.observed_values.lock().expect("lock");
        expect_eq!(values.len(), 201);
        // `FakeDomain::init` returns 42 and each domain mutation adds 1, so fresh values from
        // `init` appear at iterations 0, 100, and 200. Every intermediate step advances from the
        // previous value, and at least one of the 198 mutated steps applies multiple mutations
        // (1 + Poisson(1), so single-step-only across 198 steps has probability e^-198).
        let mut saw_multiple_mutations = false;
        for (iteration, &value) in values.iter().enumerate() {
            if iteration % 100 == 0 {
                expect_eq!(value, 42, "iteration {iteration} should start from a fresh init()");
            } else {
                let prev = values[iteration - 1];
                expect_gt!(value, prev, "iteration {iteration} should advance from {prev}");
                saw_multiple_mutations |= value.saturating_sub(prev) > 1;
            }
        }
        expect_true!(
            saw_multiple_mutations,
            "at least one mutated step should apply multiple mutations"
        );
    }
}
