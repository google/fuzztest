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

use super::utility::map_char_to_int;
use super::utility::map_int_to_char;
use super::utility::max_char_for_utf8_width;
use super::utility::mutate_float;
use super::utility::mutate_integer;
use super::utility::shrink_towards;
use super::utility::SpecialValues;
use super::CharDomain;
use super::Domain;
use super::ReversibleDomain;
use std::fmt::Display;

use anyhow;
use rand::Rng;
use rand::RngExt;

/// Generates values of type `T` in a given range.
///
/// For example, `InRange::new(0, 100)` generates integer
/// values from the inclusive range `[0, 100]`.
///
/// Example usage:
/// ```
/// # use fuzztest::domains::Domain;
/// # use fuzztest::domains::range::InRange;
/// # use rand::prelude::*;
///
/// let mut range_i32 = InRange::new(21i32, 73);
/// let sample = range_i32.init(&mut rand::rng());
///
/// assert!(sample.is_ok());
/// let sample = sample.unwrap();
/// assert!(sample >= 21);
/// assert!(sample <= 73);
/// ```
#[derive(Debug, Clone, Copy)]
pub struct InRange<T> {
    lower: T,
    upper: T,
}

pub(crate) trait DomainRangeBounds {
    fn validate(lower: &Self, upper: &Self);
    fn shrinking_target(lower: &Self, upper: &Self) -> Self
    where
        Self: Sized;
}

macro_rules! impl_domain_range_bounds_for_integer {
    ($($ty:ty),*) => {
        $(
            impl DomainRangeBounds for $ty {
                fn validate(lower: &Self, upper: &Self) {
                    assert!(lower <= upper, "InRange: lower bound {} must be <= upper bound {}", lower, upper);
                }
                fn shrinking_target(lower: &Self, upper: &Self) -> Self {
                    #[allow(unused_comparisons)]
                    if *lower <= 0 && *upper >= 0 {
                        0
                    } else if *lower > 0 {
                        *lower
                    } else {
                        *upper
                    }
                }
            }
        )*
    };
}

impl_domain_range_bounds_for_integer!(
    i8, u8, i16, u16, i32, u32, i64, u64, i128, u128, isize, usize
);

macro_rules! impl_domain_range_bounds_for_float {
    ($($ty:ty),*) => {
        $(
            impl DomainRangeBounds for $ty {
                fn validate(lower: &Self, upper: &Self) {
                    assert!(lower <= upper, "InRange: lower bound {} must be <= upper bound {}", lower, upper);
                    // Rejects both overflowing finite ranges and infinite bounds (including
                    // `lower == upper == ±INFINITY`, where `upper - lower` is `NaN`), matching
                    // C++ `InRangeImpl` and `rand`'s `UniformFloat` finite-bound requirement.
                    assert!((*upper - *lower).is_finite(), "Range is too large!");
                }
                fn shrinking_target(lower: &Self, upper: &Self) -> Self {
                    if *lower <= 0.0 && *upper >= 0.0 {
                        0.0
                    } else if *lower > 0.0 {
                        *lower
                    } else {
                        *upper
                    }
                }
            }
        )*
    };
}

impl_domain_range_bounds_for_float!(f32, f64);

impl DomainRangeBounds for char {
    fn validate(lower: &Self, upper: &Self) {
        assert!(lower <= upper, "InRange: lower bound {} must be <= upper bound {}", lower, upper);
    }
    fn shrinking_target(lower: &Self, _upper: &Self) -> Self {
        *lower
    }
}

#[allow(private_bounds)]
impl<T> InRange<T>
where
    T: DomainRangeBounds + PartialOrd + Display,
{
    pub fn new(lower: T, upper: T) -> Self {
        T::validate(&lower, &upper);
        Self { lower, upper }
    }
}

macro_rules! impl_domain_for_in_range_integer {
    // `rand` does not implement `SampleUniform` for `isize` (required by
    // `rng.random_range`, `shrink_towards`, and `mutate_integer`), and `usize` is mapped
    // through `u64` for symmetry. Casting the result back `as $ty` cannot truncate even on
    // 32-bit targets because all outputs are bounded by `[lower, upper]`.
    ($ty:ty, $int_ty:ty) => {
        impl Domain for InRange<$ty> {
            type UserValue<'user> = $ty;
            type CorpusValue = $ty;

            fn init(&mut self, rng: &mut dyn rand::Rng) -> anyhow::Result<Self::CorpusValue> {
                let lower = self.lower as $int_ty;
                let upper = self.upper as $int_ty;

                if rng.random_bool(0.2) {
                    let mut specials = Vec::new();
                    specials.push(self.lower);
                    specials.push(self.upper);

                    let default_specials = <$ty as SpecialValues>::get();
                    for &v in default_specials {
                        if v > self.lower && v < self.upper {
                            specials.push(v);
                        }
                    }
                    let idx = rng.random_range(0..specials.len());
                    return Ok(specials[idx]);
                }

                Ok(rng.random_range(lower..=upper) as $ty)
            }

            fn mutate(
                &mut self,
                val: &mut Self::CorpusValue,
                rng: &mut dyn rand::Rng,
                only_shrink: bool,
            ) -> anyhow::Result<()> {
                if self.lower == self.upper {
                    *val = self.lower;
                    return Ok(());
                }
                let lower = self.lower as $int_ty;
                let upper = self.upper as $int_ty;
                if only_shrink {
                    let target = <$ty>::shrinking_target(&self.lower, &self.upper) as $int_ty;
                    *val = shrink_towards(rng, *val as $int_ty, target) as $ty;
                } else {
                    let range = 5;
                    *val = mutate_integer(rng, *val as $int_ty, range, Some(lower), Some(upper))
                        as $ty;
                }
                Ok(())
            }

            fn corpus_to_user_value<'a>(
                &self,
                corpus_value: &'a Self::CorpusValue,
            ) -> anyhow::Result<Self::UserValue<'a>> {
                Ok(*corpus_value)
            }

            fn validate_corpus_value(
                &self,
                corpus_value: &Self::CorpusValue,
            ) -> anyhow::Result<()> {
                if *corpus_value < self.lower || *corpus_value > self.upper {
                    anyhow::bail!(
                        "Value {} is out of range [{}, {}]",
                        corpus_value,
                        self.lower,
                        self.upper
                    );
                }
                Ok(())
            }
        }

        impl ReversibleDomain<$ty> for InRange<$ty> {
            fn to_unvalidated_corpus_value(&self, value: $ty) -> anyhow::Result<Self::CorpusValue> {
                Ok(value)
            }
        }

        impl<'a> ReversibleDomain<&'a $ty> for InRange<$ty> {
            fn to_unvalidated_corpus_value(
                &self,
                value: &'a $ty,
            ) -> anyhow::Result<Self::CorpusValue> {
                Ok(*value)
            }
        }
    };
}

impl_domain_for_in_range_integer!(i8, i8);
impl_domain_for_in_range_integer!(u8, u8);
impl_domain_for_in_range_integer!(i16, i16);
impl_domain_for_in_range_integer!(u16, u16);
impl_domain_for_in_range_integer!(i32, i32);
impl_domain_for_in_range_integer!(u32, u32);
impl_domain_for_in_range_integer!(i64, i64);
impl_domain_for_in_range_integer!(u64, u64);
impl_domain_for_in_range_integer!(i128, i128);
impl_domain_for_in_range_integer!(u128, u128);
impl_domain_for_in_range_integer!(isize, i64);
impl_domain_for_in_range_integer!(usize, u64);

macro_rules! impl_domain_for_in_range_float {
    ($ty:ty) => {
        impl Domain for InRange<$ty> {
            type UserValue<'user> = $ty;
            type CorpusValue = $ty;

            fn init(&mut self, rng: &mut dyn rand::Rng) -> anyhow::Result<Self::CorpusValue> {
                if rng.random_bool(0.2) {
                    let mut specials = Vec::new();
                    specials.push(self.lower);
                    specials.push(self.upper);

                    let default_specials = <$ty as SpecialValues>::get();
                    for &v in default_specials {
                        if v > self.lower && v < self.upper {
                            specials.push(v);
                        }
                    }
                    let idx = rng.random_range(0..specials.len());
                    return Ok(specials[idx]);
                }

                Ok(rng.random_range(self.lower..=self.upper))
            }

            fn mutate(
                &mut self,
                val: &mut Self::CorpusValue,
                rng: &mut dyn rand::Rng,
                only_shrink: bool,
            ) -> anyhow::Result<()> {
                mutate_float(rng, val, only_shrink, Some((self.lower, self.upper)))
            }

            fn corpus_to_user_value<'a>(
                &self,
                corpus_value: &'a Self::CorpusValue,
            ) -> anyhow::Result<Self::UserValue<'a>> {
                Ok(*corpus_value)
            }

            fn validate_corpus_value(
                &self,
                corpus_value: &Self::CorpusValue,
            ) -> anyhow::Result<()> {
                if corpus_value.is_nan() || *corpus_value < self.lower || *corpus_value > self.upper
                {
                    anyhow::bail!(
                        "Value {} is out of range [{}, {}]",
                        corpus_value,
                        self.lower,
                        self.upper
                    );
                }
                Ok(())
            }
        }

        impl ReversibleDomain<$ty> for InRange<$ty> {
            fn to_unvalidated_corpus_value(&self, value: $ty) -> anyhow::Result<Self::CorpusValue> {
                Ok(value)
            }
        }

        impl<'a> ReversibleDomain<&'a $ty> for InRange<$ty> {
            fn to_unvalidated_corpus_value(
                &self,
                value: &'a $ty,
            ) -> anyhow::Result<Self::CorpusValue> {
                Ok(*value)
            }
        }
    };
}

impl_domain_for_in_range_float!(f32);
impl_domain_for_in_range_float!(f64);

impl Domain for InRange<char> {
    type UserValue<'user> = char;
    type CorpusValue = char;

    fn init(&mut self, rng: &mut dyn rand::Rng) -> anyhow::Result<Self::CorpusValue> {
        if rng.random_bool(0.2) {
            let mut specials = Vec::new();
            specials.push(self.lower);
            specials.push(self.upper);

            let default_specials = <char as SpecialValues>::get();
            for &v in default_specials {
                if v > self.lower && v < self.upper {
                    specials.push(v);
                }
            }
            let idx = rng.random_range(0..specials.len());
            return Ok(specials[idx]);
        }

        Ok(rng.random_range(self.lower..=self.upper))
    }

    fn mutate(
        &mut self,
        val: &mut Self::CorpusValue,
        rng: &mut dyn rand::Rng,
        only_shrink: bool,
    ) -> anyhow::Result<()> {
        if self.lower == self.upper {
            *val = self.lower;
            return Ok(());
        }
        if only_shrink {
            let target = <char>::shrinking_target(&self.lower, &self.upper);
            // Pass `char` directly rather than casting to `u32` so `SampleUniform`
            // compacts the UTF-16 surrogate gap (0xD800..=0xDFFF) during sampling.
            *val = shrink_towards(rng, *val, target);
        } else {
            // Mutate in compacted codepoint space so random walks and bit flips never land
            // in the UTF-16 surrogate gap (0xD800..=0xDFFF).
            let lower = map_char_to_int(self.lower);
            let upper = map_char_to_int(self.upper);
            let val_int = map_char_to_int((*val).clamp(self.lower, self.upper));
            let mutated_int = mutate_integer(rng, val_int, 5, Some(lower), Some(upper));
            *val = map_int_to_char(mutated_int);
        }
        Ok(())
    }

    fn corpus_to_user_value<'a>(
        &self,
        corpus_value: &'a Self::CorpusValue,
    ) -> anyhow::Result<Self::UserValue<'a>> {
        Ok(*corpus_value)
    }

    fn validate_corpus_value(&self, corpus_value: &Self::CorpusValue) -> anyhow::Result<()> {
        if *corpus_value < self.lower || *corpus_value > self.upper {
            anyhow::bail!(
                "Value {} is out of range [{}, {}]",
                corpus_value,
                self.lower,
                self.upper
            );
        }
        Ok(())
    }
}

impl CharDomain for InRange<char> {
    fn init_with_max_width(
        &mut self,
        rng: &mut dyn Rng,
        max_width: usize,
    ) -> anyhow::Result<Option<char>> {
        let Some(max_width_char) = max_char_for_utf8_width(max_width) else {
            return Ok(None);
        };
        if self.lower > max_width_char {
            return Ok(None);
        }
        if max_width >= 4 || self.upper <= max_width_char {
            return self.init(rng).map(Some);
        }

        // Here `max_width` is in `1..=3` and `self.lower <= max_width_char < self.upper`, so
        // `effective_upper = max_width_char` strictly satisfies `self.lower <= effective_upper < self.upper`.
        let effective_upper = max_width_char;

        let default_specials = <char as SpecialValues>::get();
        let all_specials_count =
            2usize + default_specials.iter().filter(|&&v| v > self.lower && v < self.upper).count();
        // `self.lower` always fits (`<= effective_upper`) and `self.upper` never fits.
        let fitting_specials_count = 1usize
            + default_specials.iter().filter(|&&v| v > self.lower && v <= effective_upper).count();

        let total_range_size =
            u64::from(map_char_to_int(self.upper) - map_char_to_int(self.lower)) + 1;
        let fitting_range_size =
            u64::from(map_char_to_int(effective_upper) - map_char_to_int(self.lower)) + 1;

        // Exact conditional of InRange<char>::init (1/5 specials, 4/5 uniform) scaled by
        // `5 * all_specials_count * total_range_size`.
        let weight_specials = (fitting_specials_count as u64) * total_range_size;
        let weight_uniform = 4 * (all_specials_count as u64) * fitting_range_size;
        let draw = rng.random_range(0..(weight_specials + weight_uniform));
        if draw < weight_specials {
            let idx = (draw / total_range_size) as usize;
            let ch = if idx == 0 {
                self.lower
            } else {
                default_specials
                    .iter()
                    .copied()
                    .filter(|&v| v > self.lower && v <= effective_upper)
                    .nth(idx - 1)
                    .expect("idx < fitting_specials_count guarantees a matching special")
            };
            Ok(Some(ch))
        } else {
            Ok(Some(rng.random_range(self.lower..=effective_upper)))
        }
    }
}

impl ReversibleDomain<char> for InRange<char> {
    fn to_unvalidated_corpus_value(&self, value: char) -> anyhow::Result<Self::CorpusValue> {
        Ok(value)
    }
}

impl<'a> ReversibleDomain<&'a char> for InRange<char> {
    fn to_unvalidated_corpus_value(&self, value: &'a char) -> anyhow::Result<Self::CorpusValue> {
        Ok(*value)
    }
}

#[cfg(test)]
mod tests {
    use std::any::type_name;
    use std::collections::HashSet;
    use std::fmt::Debug;

    use crate::domains::utility::iterations_to_hit_all;
    use crate::domains::SeedableDomainExt;
    use googletest::prelude::*;
    use rand::rngs::{SmallRng, SysRng};
    use rand::SeedableRng;

    use super::*;

    fn get_rng() -> SmallRng {
        SmallRng::try_from_rng(&mut SysRng).unwrap()
    }

    fn test_in_range_init_property<T>(lower: T, upper: T)
    where
        T: DomainRangeBounds + PartialOrd + Debug + Copy + PartialEq + Display + 'static,
        InRange<T>: Domain<CorpusValue = T>,
    {
        let mut range = InRange::new(lower, upper);
        let mut rng = get_rng();
        for _ in 0..100 {
            let val = range.init(&mut rng).unwrap();
            assert!(
                val >= lower && val <= upper,
                "Init value {:?} out of range [{:?}, {:?}]",
                val,
                lower,
                upper
            );
        }
    }

    fn test_in_range_mutate_property<T>(lower: T, upper: T)
    where
        T: DomainRangeBounds + PartialOrd + Debug + Copy + PartialEq + Display + 'static,
        InRange<T>: Domain<CorpusValue = T>,
    {
        let mut range = InRange::new(lower, upper);
        let mut rng = get_rng();
        let val = range.init(&mut rng).unwrap();
        let mut mutated_val = val;
        let mut changed = false;
        for _ in 0..100 {
            let prev = mutated_val;
            range.mutate(&mut mutated_val, &mut rng, false).unwrap();
            assert!(
                mutated_val >= lower && mutated_val <= upper,
                "Mutated value {:?} out of range [{:?}, {:?}]",
                mutated_val,
                lower,
                upper
            );
            if mutated_val != prev {
                changed = true;
            }
        }
        assert!(
            changed,
            "Value did not change after 100 mutations for type {:?}",
            type_name::<T>()
        );
    }

    fn test_in_range_shrink_property<T>(lower: T, upper: T)
    where
        T: DomainRangeBounds + PartialOrd + Debug + Copy + PartialEq + Display + 'static,
        InRange<T>: Domain<CorpusValue = T>,
    {
        let mut range = InRange::new(lower, upper);
        let mut rng = get_rng();
        let target = T::shrinking_target(&lower, &upper);

        // Test shrinking from upper bound
        let mut shrunk_val = upper;
        for _ in 0..100 {
            let prev = shrunk_val;
            range.mutate(&mut shrunk_val, &mut rng, true).unwrap();
            assert!(
                shrunk_val >= lower && shrunk_val <= upper,
                "Shrunk value {:?} out of range [{:?}, {:?}]",
                shrunk_val,
                lower,
                upper
            );
            if prev > target {
                assert!(shrunk_val <= prev, "Value {:?} should be <= prev {:?}", shrunk_val, prev);
                assert!(
                    shrunk_val >= target,
                    "Value {:?} should be >= target {:?}",
                    shrunk_val,
                    target
                );
            }
        }

        // Test shrinking from lower bound
        let mut shrunk_val = lower;
        for _ in 0..100 {
            let prev = shrunk_val;
            range.mutate(&mut shrunk_val, &mut rng, true).unwrap();
            assert!(
                shrunk_val >= lower && shrunk_val <= upper,
                "Shrunk value {:?} out of range [{:?}, {:?}]",
                shrunk_val,
                lower,
                upper
            );
            if prev < target {
                assert!(shrunk_val >= prev, "Value {:?} should be >= prev {:?}", shrunk_val, prev);
                assert!(
                    shrunk_val <= target,
                    "Value {:?} should be <= target {:?}",
                    shrunk_val,
                    target
                );
            }
        }
    }

    fn test_in_range_properties<T>(lower: T, upper: T)
    where
        T: DomainRangeBounds + PartialOrd + Debug + Copy + PartialEq + Display + 'static,
        InRange<T>: Domain<CorpusValue = T>,
    {
        test_in_range_init_property(lower, upper);
        test_in_range_mutate_property(lower, upper);
        test_in_range_shrink_property(lower, upper);
    }

    #[test]
    fn test_in_range_i8() {
        test_in_range_properties::<i8>(-10, 10);
        test_in_range_properties::<i8>(0, 100);
        test_in_range_properties::<i8>(-100, -10);
    }
    #[test]
    fn test_in_range_u8() {
        test_in_range_properties::<u8>(10, 50);
    }
    #[test]
    fn test_in_range_i16() {
        test_in_range_properties::<i16>(-100, 100);
        test_in_range_properties::<i16>(0, 1000);
        test_in_range_properties::<i16>(-1000, -100);
    }
    #[test]
    fn test_in_range_u16() {
        test_in_range_properties::<u16>(100, 500);
    }
    #[test]
    fn test_in_range_i32() {
        test_in_range_properties::<i32>(-1000, 1000);
        test_in_range_properties::<i32>(0, 10000);
        test_in_range_properties::<i32>(-10000, -1000);
    }
    #[test]
    fn test_in_range_u32() {
        test_in_range_properties::<u32>(1000, 5000);
    }
    #[test]
    fn test_in_range_i64() {
        test_in_range_properties::<i64>(-10000, 10000);
        test_in_range_properties::<i64>(0, 100000);
        test_in_range_properties::<i64>(-100000, -10000);
    }
    #[test]
    fn test_in_range_u64() {
        test_in_range_properties::<u64>(10000, 50000);
    }
    #[test]
    fn test_in_range_i128() {
        test_in_range_properties::<i128>(-100000, 100000);
        test_in_range_properties::<i128>(0, 1000000);
        test_in_range_properties::<i128>(-1000000, -100000);
    }
    #[test]
    fn test_in_range_u128() {
        test_in_range_properties::<u128>(0, 200000);
        test_in_range_properties::<u128>(100000, 500000);
        test_in_range_properties::<u128>(1000000, 2000000);
    }
    #[test]
    fn test_in_range_isize() {
        test_in_range_properties::<isize>(-1000, 1000);
        test_in_range_properties::<isize>(0, 10000);
        test_in_range_properties::<isize>(-10000, -1000);
    }
    #[test]
    fn test_in_range_usize() {
        test_in_range_properties::<usize>(0, 2000);
        test_in_range_properties::<usize>(1000, 5000);
        test_in_range_properties::<usize>(10000, 20000);
    }
    #[test]
    fn test_in_range_f32() {
        test_in_range_properties::<f32>(-1.0, 1.0);
        test_in_range_properties::<f32>(0.0, 100.0);
        test_in_range_properties::<f32>(-100.0, -10.0);
        test_in_range_properties::<f32>(1.0, f32::from_bits(1.0f32.to_bits() + 1));
    }
    #[test]
    fn test_in_range_f64() {
        test_in_range_properties::<f64>(-1.0, 1.0);
        test_in_range_properties::<f64>(0.0, 1.0e10);
        test_in_range_properties::<f64>(-1.0e10, -1.0);
    }
    #[test]
    fn test_in_range_char() {
        test_in_range_properties::<char>('a', 'z');
        test_in_range_properties::<char>('A', 'Z');
        test_in_range_properties::<char>('0', '9');
        test_in_range_properties::<char>('\u{D700}', '\u{E100}');
    }

    #[test]
    #[should_panic(expected = "InRange: lower bound")]
    fn test_invalid_range_panic_integer() {
        InRange::<i32>::new(10, 0);
    }

    #[test]
    #[should_panic(expected = "InRange: lower bound")]
    fn test_invalid_range_panic_float() {
        InRange::<f32>::new(1.0, 0.0);
    }

    #[test]
    #[should_panic(expected = "Range is too large!")]
    fn test_invalid_range_panic_float_large() {
        InRange::<f32>::new(-3.0e38f32, 3.0e38f32);
    }

    #[test]
    fn test_in_range_singleton() {
        let mut rng = get_rng();

        let mut int_range = InRange::<i32>::new(5, 5);
        let mut int_val = int_range.init(&mut rng).unwrap();
        assert_eq!(int_val, 5);
        int_range.mutate(&mut int_val, &mut rng, false).unwrap();
        assert_eq!(int_val, 5);
        int_range.mutate(&mut int_val, &mut rng, true).unwrap();
        assert_eq!(int_val, 5);

        let mut float_range = InRange::<f64>::new(2.5, 2.5);
        let mut float_val = float_range.init(&mut rng).unwrap();
        assert_eq!(float_val, 2.5);
        float_range.mutate(&mut float_val, &mut rng, false).unwrap();
        assert_eq!(float_val, 2.5);
        float_range.mutate(&mut float_val, &mut rng, true).unwrap();
        assert_eq!(float_val, 2.5);

        let mut char_range = InRange::<char>::new('a', 'a');
        let mut char_val = char_range.init(&mut rng).unwrap();
        assert_eq!(char_val, 'a');
        char_range.mutate(&mut char_val, &mut rng, false).unwrap();
        assert_eq!(char_val, 'a');
        char_range.mutate(&mut char_val, &mut rng, true).unwrap();
        assert_eq!(char_val, 'a');
    }

    fn test_in_range_seeding_property<T>(
        lower: T,
        eager_seed: T,
        ref_seed: T,
        provider_seed: T,
        upper: T,
    ) where
        T: DomainRangeBounds + PartialOrd + Debug + Copy + PartialEq + Display + Send + 'static,
        for<'u> InRange<T>: Domain<UserValue<'u> = T, CorpusValue = T>,
        InRange<T>: ReversibleDomain<T> + for<'a> ReversibleDomain<&'a T>,
    {
        let base_domain = InRange::new(lower, upper);
        expect_that!(base_domain.into_corpus_value(eager_seed), ok(eq(&eager_seed)));
        expect_that!(base_domain.into_corpus_value(&ref_seed), ok(eq(&ref_seed)));

        let mut domain = base_domain
            .with_seeds([eager_seed])
            .with_seeds(&[ref_seed])
            .with_seed_provider(move || vec![provider_seed]);
        let mut rng = get_rng();
        let mut observed = HashSet::new();
        for _ in 0..iterations_to_hit_all(3, 0.5 / 3.0) {
            let val = domain.init(&mut rng).unwrap();
            expect_that!(val, ge(lower));
            expect_that!(val, le(upper));
            if val == eager_seed {
                observed.insert("eager_seed");
            }
            if val == ref_seed {
                observed.insert("ref_seed");
            }
            if val == provider_seed {
                observed.insert("provider_seed");
            }
        }
        expect_that!(observed, contains(eq(&"eager_seed")));
        expect_that!(observed, contains(eq(&"ref_seed")));
        expect_that!(observed, contains(eq(&"provider_seed")));
    }

    #[gtest]
    fn test_in_range_seeding_all_types() {
        test_in_range_seeding_property::<i8>(-100, -42, 17, 73, 100);
        test_in_range_seeding_property::<u8>(10, 42, 99, 173, 240);
        test_in_range_seeding_property::<i16>(-10_000, -2345, 1234, 6789, 10_000);
        test_in_range_seeding_property::<u16>(1000, 2345, 12_345, 34_567, 50_000);
        test_in_range_seeding_property::<i32>(-100_000, -23_456, 12_345, 67_890, 100_000);
        test_in_range_seeding_property::<u32>(10_000, 23_456, 123_456, 345_678, 500_000);
        test_in_range_seeding_property::<i64>(-1_000_000, -234_567, 123_456, 678_901, 1_000_000);
        test_in_range_seeding_property::<u64>(100_000, 234_567, 1_234_567, 3_456_789, 5_000_000);
        test_in_range_seeding_property::<i128>(-1_000_000, -234_567, 123_456, 678_901, 1_000_000);
        test_in_range_seeding_property::<u128>(100_000, 234_567, 1_234_567, 3_456_789, 5_000_000);
        test_in_range_seeding_property::<isize>(-100_000, -23_456, 12_345, 67_890, 100_000);
        test_in_range_seeding_property::<usize>(10_000, 23_456, 123_456, 345_678, 500_000);
        test_in_range_seeding_property::<f32>(-100.0, -37.25, 2.5, 42.75, 100.0);
        test_in_range_seeding_property::<f64>(-1000.0, -372.5, 42.5, 678.25, 1000.0);
        test_in_range_seeding_property::<char>('b', 'f', 'm', 't', 'z');
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_in_range_integer_seed_below_lower_panics() {
        let _ = InRange::<i32>::new(10, 20).with_seeds([9]);
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_in_range_integer_seed_above_upper_panics() {
        let _ = InRange::<i32>::new(10, 20).with_seeds([21]);
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_in_range_float_seed_below_lower_panics() {
        let _ = InRange::<f64>::new(0.0, 1.0).with_seeds([-0.1]);
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_in_range_float_seed_above_upper_panics() {
        let _ = InRange::<f64>::new(0.0, 1.0).with_seeds([1.1]);
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_in_range_float_seed_nan_panics() {
        let _ = InRange::<f64>::new(0.0, 1.0).with_seeds([f64::NAN]);
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_in_range_float_seed_infinity_panics() {
        let _ = InRange::<f32>::new(0.0, 1.0).with_seeds([f32::INFINITY]);
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_in_range_char_seed_below_lower_panics() {
        let _ = InRange::<char>::new('b', 'y').with_seeds(['a']);
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_in_range_char_seed_above_upper_panics() {
        let _ = InRange::<char>::new('b', 'y').with_seeds(['z']);
    }

    #[gtest]
    #[should_panic(expected = "Failed to retrieve seeds from seed provider")]
    fn test_in_range_seed_provider_out_of_bounds_panics_on_init() {
        let mut domain = InRange::<i32>::new(10, 20).with_seed_provider(|| vec![25]);
        let _ = domain.init(&mut get_rng());
    }

    #[gtest]
    fn test_in_range_char_init_with_max_width() {
        let mut rng = get_rng();

        // Singleton ASCII and singleton emoji edge cases across widths 0..=4.
        let mut singleton_ascii = InRange::new('a', 'a');
        expect_that!(singleton_ascii.init_with_max_width(&mut rng, 0), ok(eq(&None)));
        for width in 1..=4 {
            expect_that!(singleton_ascii.init_with_max_width(&mut rng, width), ok(eq(&Some('a'))));
        }

        let mut singleton_emoji = InRange::new('🦀', '🦀');
        for width in 0..=3 {
            expect_that!(singleton_emoji.init_with_max_width(&mut rng, width), ok(eq(&None)));
        }
        expect_that!(singleton_emoji.init_with_max_width(&mut rng, 4), ok(eq(&Some('🦀'))));

        // Fast path when upper already fits (['a', 'z'] with max_width = 2).
        let mut ascii_fast = InRange::new('a', 'z');
        for _ in 0..50 {
            let ch = ascii_fast
                .init_with_max_width(&mut rng, 2)
                .expect("init_with_max_width should succeed")
                .expect("ASCII range should yield a char for max_width=2");
            expect_that!(ch, all!(ge('a'), le('z')));
        }

        // Single 1-byte endpoint '\u{007F}' inside ['\u{007F}', '\u{10FFFF}']: must always
        // succeed in one O(1) call and return Some('\u{007F}').
        let mut single_ascii = InRange::new('\u{007F}', '\u{10FFFF}');
        expect_that!(single_ascii.init_with_max_width(&mut rng, 0), ok(eq(&None)));
        for _ in 0..100 {
            expect_that!(single_ascii.init_with_max_width(&mut rng, 1), ok(eq(&Some('\u{007F}'))));
        }

        // 4-byte emoji range returns None immediately for max_width <= 3 and Some for >= 4.
        let mut emojis = InRange::new('\u{1F600}', '\u{1F64F}');
        for width in 0..=3 {
            expect_that!(emojis.init_with_max_width(&mut rng, width), ok(eq(&None)));
        }
        for _ in 0..20 {
            let ch = emojis
                .init_with_max_width(&mut rng, 4)
                .expect("init_with_max_width should succeed")
                .expect("emoji range should yield a char for max_width=4");
            expect_that!(ch, all!(ge('\u{1F600}'), le('\u{1F64F}')));
        }

        // Cross-width range ['a', '\u{07FF}'] with max_width = 1 hits both specials ('a', '~')
        // and non-special ASCII, never returning 2-byte chars.
        let mut cross = InRange::new('a', '\u{07FF}');
        let mut saw_a = false;
        let mut saw_tilde = false;
        let mut saw_other = false;
        for _ in 0..iterations_to_hit_all(3, 0.1) {
            let ch = cross
                .init_with_max_width(&mut rng, 1)
                .expect("init_with_max_width should succeed")
                .expect("cross range should yield a char for max_width=1");
            expect_that!(ch.len_utf8(), eq(1));
            expect_that!(ch, all!(ge('a'), le('\u{007F}')));
            if ch == 'a' {
                saw_a = true;
            } else if ch == '~' {
                saw_tilde = true;
            } else {
                saw_other = true;
            }
        }
        expect_true!(saw_a, "cross range should hit lower special 'a'");
        expect_true!(saw_tilde, "cross range should hit fitting default special '~'");
        expect_true!(saw_other, "cross range should hit non-special ASCII chars");

        // Surrogate-gap straddling range ['\u{D700}', '\u{10FFFF}'] at max_width = 3 exercises
        // surrogate compaction (`0xD800..=0xDFFF`) and `effective_upper = '\u{FFFF}'`.
        let mut surrogate_cross = InRange::new('\u{D700}', '\u{10FFFF}');
        let mut saw_lower = false;
        let mut saw_non_lower = false;
        for _ in 0..iterations_to_hit_all(2, 0.1) {
            let ch = surrogate_cross
                .init_with_max_width(&mut rng, 3)
                .expect("init_with_max_width should succeed")
                .expect("surrogate-crossing range should yield a char for max_width=3");
            expect_that!(ch.len_utf8(), le(3));
            expect_that!(ch, all!(ge('\u{D700}'), le('\u{FFFF}')));
            if ch == '\u{D700}' {
                saw_lower = true;
            } else {
                saw_non_lower = true;
            }
        }
        expect_true!(saw_lower, "surrogate-crossing range should hit lower special U+D700");
        expect_true!(saw_non_lower, "surrogate-crossing range should hit chars above U+D700");
    }
}
