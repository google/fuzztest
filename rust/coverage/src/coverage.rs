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

use engine::{CoverageDomainRegistry, FeedbackSink};
use std::sync::{Mutex, MutexGuard};

#[cfg(test)]
#[repr(C)]
struct SanCovRuntimeRawFeatureParts {
    ptr: *const u64,
    size: usize,
}

/// Serializes the calls of this crate into the SanitizerCoverage runtime. The runtime keeps the
/// coverage that it collects in process-wide state, and expects one call at a time to process it.
///
/// The lock does not cover the SanitizerCoverage hooks: instrumented code calls them on any
/// thread, also while the coverage is processed, as it does in a C++ fuzz test. In a build that
/// instruments this crate too, taking and releasing the lock is itself instrumented code, and
/// adds the same few features to every execution.
// Safety invariant: this crate calls `SanCovRuntimeClearCoverage`,
// `SanCovRuntimePostProcessCoverage`, `SanCovRuntimeEmitFeatures`, and (in tests)
// `SanCovRuntimeGetCoverage` only while it holds this lock. Their declarations are private to this
// module.
static RUNTIME: Mutex<()> = Mutex::new(());

/// Waits until no other thread is inside a call of this crate into the runtime.
///
/// # Safety-usable invariant
///
/// While the returned guard is alive, neither another thread nor a reentrant call on the current
/// thread can acquire `RUNTIME`: per `std::sync::Mutex::lock`, re-locking `RUNTIME` on the
/// current thread while the guard is held either deadlocks or panics without acquiring the lock.
fn lock_runtime() -> MutexGuard<'static, ()> {
    // Outside the unit tests only foreign code runs while the lock is held, and it does not
    // panic, so the lock is not poisoned.
    RUNTIME.lock().expect("no code panics while it holds the SanCov runtime lock")
}

/// Clears the thread-local coverage data of the last execution, and all the coverage data
/// collected so far if `full_clear` is set.
pub fn prepare_coverage(full_clear: bool) {
    let _runtime = lock_runtime();
    // SAFETY: `_runtime` is alive until the call returns, so by the safety-usable invariant of
    // `lock_runtime` neither another thread nor a reentrant call holds `RUNTIME`, and by the
    // invariant of `RUNTIME` no concurrent call runs `SanCovRuntimeClearCoverage`,
    // `SanCovRuntimePostProcessCoverage`, `SanCovRuntimeEmitFeatures`, or (in tests)
    // `SanCovRuntimeGetCoverage` through this crate. Nothing else in a Rust FuzzTest binary calls
    // these functions: the engine does not know about the SanitizerCoverage runtime, and the
    // runtime starts no thread.
    unsafe { SanCovRuntimeClearCoverage(full_clear) }
}

/// Post-processes the collected coverage, for `emit_coverage_features`.
pub fn post_process_coverage(reject_input: bool) {
    let _runtime = lock_runtime();
    // SAFETY: as in `prepare_coverage`.
    unsafe { SanCovRuntimePostProcessCoverage(reject_input) }
}

/// Registers the SanitizerCoverage domains with `registry`.
pub fn set_up_coverage_domains(registry: &CoverageDomainRegistry) {
    // The runtime calls `Register` without checking it.
    assert!(registry.has_register(), "Register is required by ABI");
    // SAFETY: `has_register` returned `true` on this thread, and `registry` stays borrowed
    // (`&CoverageDomainRegistry`) until the call returns. By
    // `CoverageDomainRegistry::has_register`'s safety-usable invariant, foreign code given
    // `&CoverageDomainRegistry` as a `const FuzzTestCoverageDomainRegistry*` may call `Register` on
    // this thread, one call at a time, with the `ctx` of `registry` and a pointer to a valid
    // `FuzzTestCoverageDomain` (non-reentrant under `engine_abi.h`).
    unsafe { SanCovRuntimeSetUpCoverageDomains(registry) };
}

/// Emits the post-processed SanitizerCoverage features into `feedback`.
pub fn emit_coverage_features(feedback: &FeedbackSink) {
    // The runtime calls `EmitCoverageFeatures` without checking it.
    assert!(feedback.has_emit_coverage_features(), "EmitCoverageFeatures is required by ABI");
    let _runtime = lock_runtime();
    // SAFETY:
    // 1. `has_emit_coverage_features` returned `true` on this thread, and `feedback` stays borrowed
    //    (`&FeedbackSink`) until the call returns. By `FeedbackSink::has_emit_coverage_features`'s
    //    safety-usable invariant, foreign code given `&FeedbackSink` as a `const
    //    FuzzTestFeedbackSink*` may call `EmitCoverageFeatures` on this thread, one call at a time,
    //    with the `ctx` of `feedback` and a pointer to a valid `FuzzTestUint64sView` (non-reentrant
    //    under `engine_abi.h`).
    // 2. `_runtime` is alive until the call returns. By the safety-usable invariant of
    //    `lock_runtime`, neither another thread nor a reentrant call on the current thread (e.g.
    //    from within `EmitCoverageFeatures`) can acquire `RUNTIME` while `_runtime` is held
    //    (re-locking `std::sync::Mutex::lock` deadlocks or panics without acquiring the lock, and
    //    panicking across an `extern "C"` boundary aborts). Combined with the invariant of
    //    `RUNTIME`, the private FFI declarations, and the fact that nothing else in a Rust FuzzTest
    //    binary calls `SanCovRuntime*` functions, no concurrent or reentrant call runs
    //    `SanCovRuntimeEmitFeatures`, `SanCovRuntimePostProcessCoverage`,
    //    `SanCovRuntimeClearCoverage`, or (in tests) `SanCovRuntimeGetCoverage` until this call
    //    returns.
    unsafe { SanCovRuntimeEmitFeatures(feedback) };
}

// SAFETY: `:sancov_runtime` in `cc_deps` defines these functions with C linkage:
// `SanCovRuntimeClearCoverage`, `SanCovRuntimePostProcessCoverage`, and (in tests)
// `SanCovRuntimeGetCoverage` with the signatures of `framework_shared/sancov_runtime.h` (where
// `SanCovRuntimeRawFeatureParts` has the `#[repr(C)]` layout of the C struct of the same name),
// and `__sanitizer_cov_trace_const_cmp1` with the signature of the SanitizerCoverage interface.
// `__sanitizer_cov_trace_const_cmp1` is a SanitizerCoverage hook: instrumented code calls it at
// comparisons on any thread, so calling it in tests does nothing that safe instrumented code does
// not already do.
unsafe extern "C" {
    /// # Safety
    ///
    /// The caller must ensure that, until this function returns, no concurrent call runs
    /// `SanCovRuntimeClearCoverage`, `SanCovRuntimePostProcessCoverage`,
    /// `SanCovRuntimeEmitFeatures`, or (in tests) `SanCovRuntimeGetCoverage`: they access
    /// unsynchronized process-wide coverage state (counters, bitsets, and TLS).
    fn SanCovRuntimeClearCoverage(full_clear: bool);

    /// # Safety
    ///
    /// The caller must ensure that, until this function returns, no concurrent call runs
    /// `SanCovRuntimePostProcessCoverage`, `SanCovRuntimeClearCoverage`,
    /// `SanCovRuntimeEmitFeatures`, or (in tests) `SanCovRuntimeGetCoverage`: they access
    /// unsynchronized process-wide coverage state (`g_features` and counters).
    fn SanCovRuntimePostProcessCoverage(reject_input: bool);

    /// # Safety
    ///
    /// The same as for `SanCovRuntimePostProcessCoverage`.
    #[cfg(test)]
    fn SanCovRuntimeGetCoverage(reject_input: bool) -> SanCovRuntimeRawFeatureParts;

    // Exposed only for testing purposes.
    #[cfg(test)]
    safe fn __sanitizer_cov_trace_const_cmp1(Arg1: u8, Arg2: u8);
}

// SAFETY: `:sancov_runtime` in `cc_deps` defines these functions with C linkage and the signatures
// of `framework_shared/sancov_runtime.h`. `CoverageDomainRegistry` and `FeedbackSink` have the same
// ABI layout as the `#[repr(C)]` types `FuzzTestCoverageDomainRegistry` and `FuzzTestFeedbackSink`
// of `centipede/engine_abi.h` (as guaranteed by `CoverageDomainRegistry::has_register` and
// `FeedbackSink::has_emit_coverage_features`), so a shared reference `&CoverageDomainRegistry` or
// `&FeedbackSink` has the ABI of the non-null `const` pointer that the C signature takes.
unsafe extern "C" {
    /// Registers the SanitizerCoverage domains with `registry`. Returns the next free domain ID.
    ///
    /// # Safety
    ///
    /// The caller must ensure that `registry` remains borrowed (`&CoverageDomainRegistry`) until
    /// this function returns, that its `Register` callback is set, and that foreign code given
    /// `&CoverageDomainRegistry` as a `const FuzzTestCoverageDomainRegistry*` may call `Register`
    /// on the calling thread, one call at a time, with the `ctx` of `registry` and a pointer to a
    /// valid `FuzzTestCoverageDomain`, as defined on `CoverageDomainRegistry::has_register`.
    ///
    /// The runtime does nothing else with `registry`: it only reads `registry` through `const*`,
    /// calls `Register` that way, and does not keep `registry` (see
    /// `framework_shared/sancov_runtime.h`).
    // The lint cannot tell that the opaque context type of `engine` is only used behind a pointer.
    #[allow(improper_ctypes)]
    fn SanCovRuntimeSetUpCoverageDomains(registry: &CoverageDomainRegistry) -> usize;

    /// Emits the post-processed features into `sink`, then clears them.
    ///
    /// # Safety
    ///
    /// The caller must ensure that:
    ///
    /// * `sink` remains borrowed (`&FeedbackSink`) until this function returns, its
    ///   `EmitCoverageFeatures` callback is set, and foreign code given `&FeedbackSink` as a `const
    ///   FuzzTestFeedbackSink*` may call `EmitCoverageFeatures` on the calling thread, one call at
    ///   a time, with the `ctx` of `sink` and a pointer to a valid `FuzzTestUint64sView`, as
    ///   defined on `FeedbackSink::has_emit_coverage_features`;
    /// * until this function returns, neither another thread nor a reentrant call on the calling
    ///   thread (from within `sink`'s `EmitCoverageFeatures` callback) runs
    ///   `SanCovRuntimeEmitFeatures`, `SanCovRuntimePostProcessCoverage`,
    ///   `SanCovRuntimeClearCoverage`, or (in tests) `SanCovRuntimeGetCoverage`: they rewrite the
    ///   unsynchronized `sancov_state->g_features` array, which would race with or invalidate the
    ///   view passed to `EmitCoverageFeatures`.
    ///
    /// The runtime does nothing else with `sink`: it only reads `sink` through `const*`, calls
    /// `EmitCoverageFeatures` once on the calling thread with `ctx` and a valid view, clears
    /// `g_features`, and does not keep `sink` (see `framework_shared/sancov_runtime.h`).
    // The lint cannot tell that the opaque context type of `engine` is only used behind a pointer.
    #[allow(improper_ctypes)]
    fn SanCovRuntimeEmitFeatures(sink: &FeedbackSink);
}

#[cfg(test)]
mod test {
    use super::*;
    use googletest::prelude::*;
    use std::mem::MaybeUninit;

    // Serializes all tests in this module across `libtest` worker threads so coverage hooks on one
    // test thread cannot pollute `SanCovRuntimeClearCoverage` / `SanCovRuntimeGetCoverage` or
    // `prepare_coverage` / `post_process_coverage` on another. Acquired before `lock_runtime()`.
    static TEST_SERIAL: Mutex<()> = Mutex::new(());

    // These tests call the runtime directly, and hold `RUNTIME` from before the coverage is
    // cleared until it has been processed. The test binary is instrumented, so the lock code of
    // the locked functions would add features of its own between the two calls.

    #[gtest]
    fn should_collect_features_from_sancov_callback() {
        let _serial =
            TEST_SERIAL.lock().expect("a previous test panicked while holding TEST_SERIAL");
        let _runtime = lock_runtime();
        // SAFETY: `_runtime` is alive until the end of the test, as in `prepare_coverage`.
        unsafe { SanCovRuntimeClearCoverage(true) };

        __sanitizer_cov_trace_const_cmp1(1, 1);

        // SAFETY: `_runtime` is alive until the end of the test, as in `prepare_coverage`.
        let features = unsafe { SanCovRuntimeGetCoverage(false) };
        expect_false!(features.ptr.is_null());
        expect_gt!(features.size, 0);
    }

    #[gtest]
    fn should_not_collect_features_from_empty_user_code() {
        let _serial =
            TEST_SERIAL.lock().expect("a previous test panicked while holding TEST_SERIAL");
        let _runtime = lock_runtime();
        // SAFETY: `_runtime` is alive until the end of the test, as in `prepare_coverage`.
        unsafe { SanCovRuntimeClearCoverage(true) };

        // An execution where sancov hooks such as
        // `__sanitizer_cov_trace_const_cmp1` are not called.

        // SAFETY: `_runtime` is alive until the end of the test, as in `prepare_coverage`.
        let features = unsafe { SanCovRuntimeGetCoverage(false) };
        expect_false!(features.ptr.is_null());
        expect_eq!(features.size, 0);
    }

    #[gtest]
    fn should_collect_features_from_user_code() {
        let _serial =
            TEST_SERIAL.lock().expect("a previous test panicked while holding TEST_SERIAL");
        let x = std::env::args().count();

        let _runtime = lock_runtime();
        // SAFETY: `_runtime` is alive until the end of the test, as in `prepare_coverage`.
        unsafe { SanCovRuntimeClearCoverage(true) };

        {
            // An LLVM trace cmp callback is expected to be instrumented here.
            if x == 2 {
                std::hint::black_box(2); // To prevent dead code elimination.
            }
        }

        // SAFETY: `_runtime` is alive until the end of the test, as in `prepare_coverage`.
        let features = unsafe { SanCovRuntimeGetCoverage(false) };
        expect_false!(features.ptr.is_null());
        expect_gt!(features.size, 0);
    }

    const MAX_TEST_COVERAGE_DOMAINS: usize = 100;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct TestRecordedDomain {
        domain_id: u8,
        feature_id_bit_size: u8,
        counter_bit_size: u8,
    }

    #[repr(C)]
    struct TestDomainProbe {
        domain_count: usize,
        domains: [TestRecordedDomain; MAX_TEST_COVERAGE_DOMAINS],
    }

    #[repr(C)]
    struct TestFeedbackProbe {
        feature_count: usize,
    }

    // SAFETY: `:coverage_test_shims` in `cc_deps` defines these Clang-compiled C functions with C
    // linkage and matching signatures (`FuzzTestTestDomainProbe` and `FuzzTestTestFeedbackProbe`
    // match the `#[repr(C)]` structs of the same names in `coverage_test_shims.cc`, and
    // `CoverageDomainRegistry` and `FeedbackSink` have the `#[repr(C)]` ABI layout of
    // `FuzzTestCoverageDomainRegistry` and `FuzzTestFeedbackSink`).
    unsafe extern "C" {
        /// Initializes `out` with a registry whose `Register` callback records into `probe`.
        ///
        /// # Safety
        ///
        /// The caller must ensure that:
        /// * `probe` is a non-null, properly aligned pointer to an initialized `TestDomainProbe`;
        /// * `out` is a non-null, properly aligned pointer valid for writes of
        ///   `size_of::<CoverageDomainRegistry>()` bytes.
        #[allow(improper_ctypes)]
        fn FuzzTestCoverageTestInitDomainRegistry(
            probe: *mut TestDomainProbe,
            out: *mut CoverageDomainRegistry,
        );

        /// Initializes `out` with a feedback sink whose `EmitCoverageFeatures` callback records
        /// into `probe`.
        ///
        /// # Safety
        ///
        /// The caller must ensure that:
        /// * `probe` is a non-null, properly aligned pointer to an initialized `TestFeedbackProbe`;
        /// * `out` is a non-null, properly aligned pointer valid for writes of
        ///   `size_of::<FeedbackSink>()` bytes.
        #[allow(improper_ctypes)]
        fn FuzzTestCoverageTestInitFeedbackSink(
            probe: *mut TestFeedbackProbe,
            out: *mut FeedbackSink,
        );
    }

    #[gtest]
    fn set_up_coverage_domains_registers_domains() {
        let _serial =
            TEST_SERIAL.lock().expect("a previous test panicked while holding TEST_SERIAL");
        let mut probe = TestDomainProbe {
            domain_count: 0,
            domains: [TestRecordedDomain {
                domain_id: 0,
                feature_id_bit_size: 0,
                counter_bit_size: 0,
            }; MAX_TEST_COVERAGE_DOMAINS],
        };
        let mut raw = MaybeUninit::<CoverageDomainRegistry>::uninit();
        // SAFETY: `probe` is an initialized `TestDomainProbe` and `raw` is a properly aligned
        // `MaybeUninit<CoverageDomainRegistry>` valid for writes.
        unsafe { FuzzTestCoverageTestInitDomainRegistry(&raw mut probe, raw.as_mut_ptr()) };
        {
            // SAFETY: `raw` was initialized by `FuzzTestCoverageTestInitDomainRegistry` with
            // `&raw mut probe` and `FuzzTestCoverageTestRecordDomain`, which only writes into
            // `probe` without re-entering Rust (or overlapping with any other caller) and is safe
            // to invoke sequentially on this thread with any valid `const FuzzTestCoverageDomain*`
            // while `probe` remains alive and exclusively accessed through `registry` until this
            // block ends.
            let registry = unsafe { CoverageDomainRegistry::from_raw_for_test(raw.as_ptr()) };
            expect_true!(registry.has_register());
            crate::set_up_coverage_domains(&registry);
        }

        expect_gt!(probe.domain_count, 0);
        expect_le!(probe.domain_count, MAX_TEST_COVERAGE_DOMAINS);
        for domain in &probe.domains[..probe.domain_count.min(MAX_TEST_COVERAGE_DOMAINS)] {
            expect_that!(domain.domain_id, lt(32));
            expect_that!(domain.feature_id_bit_size, le(27));
            expect_that!(domain.counter_bit_size, le(32));
        }
    }

    #[gtest]
    fn emit_coverage_features_emits_collected_features() {
        let _serial =
            TEST_SERIAL.lock().expect("a previous test panicked while holding TEST_SERIAL");
        crate::prepare_coverage(true);
        __sanitizer_cov_trace_const_cmp1(1, 1);
        crate::post_process_coverage(false);

        let mut probe = TestFeedbackProbe { feature_count: 0 };
        let mut raw = MaybeUninit::<FeedbackSink>::uninit();
        // SAFETY: `probe` is an initialized `TestFeedbackProbe` and `raw` is a properly aligned
        // `MaybeUninit<FeedbackSink>` valid for writes.
        unsafe { FuzzTestCoverageTestInitFeedbackSink(&raw mut probe, raw.as_mut_ptr()) };
        {
            // SAFETY: `raw` was initialized by `FuzzTestCoverageTestInitFeedbackSink` with
            // `&raw mut probe` and `FuzzTestCoverageTestRecordFeedback`, which only updates `probe`
            // without re-entering Rust (or overlapping with any other caller) and is safe to invoke
            // sequentially on this thread with any valid `const FuzzTestUint64sView*` while
            // `probe` remains alive and exclusively accessed through `feedback` until this block
            // ends.
            let feedback = unsafe { FeedbackSink::from_raw_for_test(raw.as_ptr()) };
            expect_true!(feedback.has_emit_coverage_features());
            crate::emit_coverage_features(&feedback);
        }

        expect_gt!(probe.feature_count, 0);
    }

    // Both panic tests below abort at `assert!` before touching `RUNTIME` or C++ coverage state,
    // and `BUILD` runs `coverage_test` with `--test-threads=1`.
    #[gtest]
    #[should_panic(expected = "Register is required by ABI")]
    fn set_up_coverage_domains_panics_when_register_is_null() {
        let registry = CoverageDomainRegistry::null_for_test();
        assert!(!registry.has_register());
        crate::set_up_coverage_domains(&registry);
    }

    #[gtest]
    #[should_panic(expected = "EmitCoverageFeatures is required by ABI")]
    fn emit_coverage_features_panics_when_callback_is_null() {
        let feedback = FeedbackSink::null_for_test();
        assert!(!feedback.has_emit_coverage_features());
        crate::emit_coverage_features(&feedback);
    }
}
