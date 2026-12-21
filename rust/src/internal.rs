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

use super::domains::GenericCorpusValue;
use super::domains::GenericDomain;
pub use fuzztest_registry::FuzzTestInfo;
pub use fuzztest_registry::FuzzTestRegistration;
use std::fmt::Write;
use std::sync::Arc;
use std::sync::Mutex;

const REPORT_SEPARATOR: &str = "=================================================================";
const VALUE_MAX_PRINT_LENGTH: usize = 2048;

/// A trait implemented by types used to Fuzz a given property function.
///
/// When a test is annotated with the `fuzztest` macro attribute, that test will be wrapped in a
/// FuzzTestObject that implements this trait. The FuzzTestObject is created by the macro and holds,
/// among others, the property function and the domains of its arguments.
/// The FuzzTestObject is then manipulated by Fuzzing Test Engine through the APIs of this trait.
pub trait FuzzTest {
    // TODO(tinmar): refine arguments as we get a clearer picture of
    // what the dispatcher interface looks like
    fn name(&self) -> &'static str;
    fn activate(&mut self);
    fn mutate(&mut self);
    /// Executes the property function with the given arguments, passing a closure that invokes the
    /// property function to `around_property` once user values have been materialized from `args`.
    ///
    /// Callers can use `around_property` to scope coverage preparation and tracing tightly around
    /// the property call so domain locking, `corpus_to_user_value`, and finding-report formatting
    /// are excluded from coverage feedback. `around_property` must invoke its callback exactly
    /// once.
    ///
    /// Returns `true` if the property function holds, `false` if it crashes.
    ///
    /// # Panics
    ///
    /// Implementations may panic if `around_property` invokes its callback 0 times or more than
    /// once.
    #[must_use]
    fn execute_with(
        &self,
        args: &GenericCorpusValue,
        around_property: &mut dyn FnMut(&mut dyn FnMut()),
    ) -> bool;

    /// Executes the property function with the given arguments
    /// (will attempt to downcast to actual user values).
    ///
    /// Returns `true` if the property function holds, `false` if it crashes.
    #[must_use]
    fn execute(&self, args: &GenericCorpusValue) -> bool {
        self.execute_with(args, &mut |call_property| call_property())
    }
    fn domains(&self) -> Arc<Mutex<dyn GenericDomain>>;

    /// Formats and prints the counterexample finding report for `formatted_args` to `stderr`.
    fn print_finding_report(&self, info: &FuzzTestInfo, formatted_args: &[String]) {
        print_finding_report(info, formatted_args);
    }
}

/// Formats the `=== BUG FOUND!` finding report block for the given fuzz test and formatted
/// arguments, truncating any argument that exceeds `VALUE_MAX_PRINT_LENGTH` bytes.
fn format_finding_report(info: &FuzzTestInfo, formatted_args: &[String]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "\n{REPORT_SEPARATOR}");
    let _ = writeln!(out, "=== BUG FOUND!\n");
    let _ = writeln!(
        out,
        "{}:{}: Counterexample found for {}.",
        info.file,
        info.line,
        info.full_test_name()
    );
    let _ = writeln!(out, "The test fails with input:");
    for (idx, arg) in formatted_args.iter().enumerate() {
        if arg.len() > VALUE_MAX_PRINT_LENGTH {
            let mut end = VALUE_MAX_PRINT_LENGTH;
            while !arg.is_char_boundary(end) {
                end -= 1;
            }
            let _ = writeln!(out, "argument {idx}: {} ...<value too long>", &arg[..end]);
        } else {
            let _ = writeln!(out, "argument {idx}: {arg}");
        }
    }
    let _ = writeln!(out, "\n{REPORT_SEPARATOR}");
    out
}

/// Prints the `=== BUG FOUND!` finding report block to `stderr`.
fn print_finding_report(info: &FuzzTestInfo, formatted_args: &[String]) {
    eprint!("{}", format_finding_report(info, formatted_args));
}

pub type BoxedFuzzTest = Box<dyn FuzzTest + Send + Sync>;

pub struct InputStateAndDomain<I, D> {
    pub input_state: Option<I>,
    pub domain: D,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::utility::iterations_to_hit_all;
    use crate::domains::Domain;
    use crate::fuzztest;
    use googletest::prelude::*;
    use std::cell::RefCell;
    use std::mem;

    thread_local! {
        static EXECUTE_WITH_EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    }

    fn record_event(event: &'static str) {
        EXECUTE_WITH_EVENTS.with(|events| events.borrow_mut().push(event));
    }

    fn take_events() -> Vec<&'static str> {
        EXECUTE_WITH_EVENTS.with(|events| mem::take(&mut *events.borrow_mut()))
    }

    struct RecordingBoolDomain(bool);

    impl Domain for RecordingBoolDomain {
        type UserValue<'user> = bool;
        type CorpusValue = bool;

        fn init(&mut self, _rng: &mut dyn rand::Rng) -> anyhow::Result<Self::CorpusValue> {
            Ok(self.0)
        }

        fn mutate(
            &mut self,
            _corpus_value: &mut Self::CorpusValue,
            _rng: &mut dyn rand::Rng,
            _only_shrink: bool,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        fn corpus_to_user_value<'a>(
            &self,
            val: &'a Self::CorpusValue,
        ) -> anyhow::Result<Self::UserValue<'a>> {
            record_event("convert");
            Ok(*val)
        }

        fn validate_corpus_value(&self, _corpus_value: &Self::CorpusValue) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[ignore]
    #[fuzztest(should_panic = RecordingBoolDomain(false))]
    fn execute_with_passing_property(should_panic: bool) {
        record_event("property");
        assert!(!should_panic, "intentional property panic");
    }

    #[ignore]
    #[fuzztest(should_panic = RecordingBoolDomain(true))]
    fn execute_with_panicking_property(should_panic: bool) {
        record_event("property");
        assert!(!should_panic, "intentional property panic");
    }

    fn init_corpus(fuzz_test: &dyn FuzzTest) -> GenericCorpusValue {
        let mut rng = rand::rng();
        fuzz_test.domains().lock().unwrap().init(&mut rng).unwrap()
    }

    #[googletest::test]
    fn execute_with_brackets_passing_property() {
        take_events();
        let fuzz_test = __fuzztest_mod__execute_with_passing_property::__FuzzTestExecuteWithPassingProperty_factory();
        let input = init_corpus(&*fuzz_test);

        let passed = fuzz_test.execute_with(&input, &mut |call_property| {
            record_event("before");
            call_property();
            record_event("after");
        });

        expect_true!(passed);
        expect_eq!(take_events(), vec!["convert", "before", "property", "after"]);
    }

    #[googletest::test]
    fn execute_with_brackets_panicking_property() {
        take_events();
        let fuzz_test = __fuzztest_mod__execute_with_panicking_property::__FuzzTestExecuteWithPanickingProperty_factory();
        let input = init_corpus(&*fuzz_test);

        let passed = fuzz_test.execute_with(&input, &mut |call_property| {
            record_event("before");
            call_property();
            record_event("after");
        });

        expect_false!(passed);
        // The second `convert` happens after `around_property` returns, while formatting the
        // counterexample finding report.
        expect_eq!(take_events(), vec!["convert", "before", "property", "after", "convert"]);
    }

    #[googletest::test]
    #[should_panic(expected = "property closure should be invoked once")]
    fn execute_with_panics_when_callback_not_invoked() {
        let fuzz_test = __fuzztest_mod__execute_with_passing_property::__FuzzTestExecuteWithPassingProperty_factory();
        let input = init_corpus(&*fuzz_test);

        let _ = fuzz_test.execute_with(&input, &mut |_call_property| {});
    }

    #[googletest::test]
    #[should_panic(expected = "property closure should be invoked at most once")]
    fn execute_with_panics_when_callback_invoked_twice() {
        let fuzz_test = __fuzztest_mod__execute_with_passing_property::__FuzzTestExecuteWithPassingProperty_factory();
        let input = init_corpus(&*fuzz_test);

        let _ = fuzz_test.execute_with(&input, &mut |call_property| {
            call_property();
            call_property();
        });
    }

    #[googletest::test]
    fn test_format_finding_report_matches_expected_format() {
        let info = FuzzTestInfo {
            name: "test_name",
            module_path: "crate_name::module_name",
            file: "FILE",
            line: 123,
        };
        let args = vec![format!("{:?}", 17), format!("{:?}", "ABC")];
        let report = format_finding_report(&info, &args);
        expect_that!(
            report,
            eq(concat!(
                "\n=================================================================\n",
                "=== BUG FOUND!\n\n",
                "FILE:123: Counterexample found for crate_name::module_name::test_name.\n",
                "The test fails with input:\n",
                "argument 0: 17\n",
                "argument 1: \"ABC\"\n\n",
                "=================================================================\n",
            ))
        );
    }

    #[googletest::test]
    fn test_format_finding_report_truncates_long_values_at_char_boundary() {
        let info = FuzzTestInfo {
            name: "test_name",
            module_path: "crate_name::module_name",
            file: "FILE",
            line: 123,
        };
        let long_str = "é".repeat(1500);
        let report = format_finding_report(&info, &[long_str]);
        expect_that!(report, contains_substring(" ...<value too long>\n"));
    }

    thread_local! {
        static MUTATED_ARGUMENTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    }

    /// Records its index in `MUTATED_ARGUMENTS` each time it is mutated.
    struct MutationRecordingDomain(usize);

    impl Domain for MutationRecordingDomain {
        type UserValue<'user> = u8;
        type CorpusValue = u8;

        fn init(&mut self, _rng: &mut dyn rand::Rng) -> anyhow::Result<Self::CorpusValue> {
            Ok(0)
        }

        fn mutate(
            &mut self,
            _corpus_value: &mut Self::CorpusValue,
            _rng: &mut dyn rand::Rng,
            _only_shrink: bool,
        ) -> anyhow::Result<()> {
            MUTATED_ARGUMENTS.with(|arguments| arguments.borrow_mut().push(self.0));
            Ok(())
        }

        fn corpus_to_user_value<'a>(
            &self,
            val: &'a Self::CorpusValue,
        ) -> anyhow::Result<Self::UserValue<'a>> {
            Ok(*val)
        }

        fn validate_corpus_value(&self, _corpus_value: &Self::CorpusValue) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[ignore]
    #[fuzztest(
        _a = MutationRecordingDomain(0),
        _b = MutationRecordingDomain(1),
        _c = MutationRecordingDomain(2)
    )]
    fn mutate_one_argument_property(_a: u8, _b: u8, _c: u8) {}

    #[googletest::test]
    fn generated_domain_mutates_one_random_argument_per_call() {
        let fuzz_test = __fuzztest_mod__mutate_one_argument_property::__FuzzTestMutateOneArgumentProperty_factory();
        let mut rng = rand::rng();
        let domains = fuzz_test.domains();
        let mut domains = domains.lock().unwrap();
        let mut corpus_value = domains.init(&mut rng).unwrap();

        for only_shrink in [false, true] {
            let mut was_mutated = [false; 3];
            for _ in 0..iterations_to_hit_all(3, 1.0 / 3.0) {
                MUTATED_ARGUMENTS.with(|arguments| arguments.borrow_mut().clear());
                domains.mutate(&mut corpus_value, &mut rng, only_shrink).unwrap();
                let mutated =
                    MUTATED_ARGUMENTS.with(|arguments| mem::take(&mut *arguments.borrow_mut()));
                assert_eq!(mutated.len(), 1, "each call should mutate exactly one argument");
                was_mutated[mutated[0]] = true;
            }
            expect_eq!(was_mutated, [true; 3], "only_shrink = {only_shrink}");
        }
    }
}
