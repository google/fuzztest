use super::CharDomain;
use super::Domain;
use super::ReversibleDomain;

use anyhow::Context;
use rand::Rng;
use rand::RngExt;
use std::fmt;

const DEFAULT_MAX_LEN: usize = 5000;
const MAX_INIT_BACKTRACKS: usize = 512;
const MAX_RESPAN_BACKTRACKS: usize = 16;
const MAX_ERASE_TRIES: usize = 8;

macro_rules! choose_one {
    (@default $default:expr, ) => { $default };
    (@default $default:expr, $val:expr) => { $val };
    ($rng:expr, $( $cond:expr $(; w = $weight:expr)? => $action:expr ),* $(,)? ) => {{
        struct Branch {
            cond: bool,
            weight: usize,
        }

        let branches = [
            $( Branch { cond: $cond, weight: choose_one!(@default 1usize, $($weight)?) } ),*
        ];
        let total_weight: usize = branches.iter()
            .map(|&Branch { cond, weight }| if cond { weight } else { 0 })
            .sum();

        if total_weight > 0 {
            let choice = ::rand::RngExt::random_range($rng, 0..total_weight);
            let mut current = 0usize;
            let mut i = 0usize;
            'choose_one_loop: {
                $(
                    if branches[i].cond {
                        let w = branches[i].weight;
                        if choice >= current && choice < current + w {
                            let _ = { $action };
                            break 'choose_one_loop;
                        }
                        #[allow(unused_assignments)]
                        { current += w; }
                    }
                    i += 1;
                )*
            }
        }
    }};
}

/// A trait for configuring the length constraints of container domains.
///
/// This trait provides a fluent interface to specify the length requirements
/// for domains that generate collections, such as [`VecOf`], [`StrOf`], and [`StringOf`].
pub trait ContainerDomain: Sized {
    /// Sets the length of the container to be exactly `len`.
    fn with_len(self, len: usize) -> Self;

    /// Sets the minimum length of the container.
    ///
    /// # Panics
    ///
    /// Panics if the specified `min_len` is greater than the current maximum length (if set).
    fn with_min_len(self, min_len: usize) -> Self;

    /// Sets the maximum length of the container.
    ///
    /// Using this API will override any previous `with_soft_max_len` call.
    ///
    /// # Panics
    ///
    /// Panics if the specified `max_len` is less than the current minimum length.
    fn with_max_len(self, max_len: usize) -> Self;

    /// Sets a "soft" maximum length of the container.
    ///
    /// Using this API will override any previous `with_max_len` call.
    ///
    /// With this constraint, the domain will consider containers longer than
    /// `soft_max_len` as valid. When mutating the containers, the domain will
    /// not increase their size further if it is already greater or equal to
    /// `soft_max_len`.
    ///
    /// # Panics
    ///
    /// Panics if the specified `soft_max_len` is less than the current minimum length.
    fn with_soft_max_len(self, soft_max_len: usize) -> Self;
}

pub struct VecOf<T> {
    inner: T,
    min_len: usize,
    max_len: Option<usize>,
    max_len_is_soft: bool,
}

impl<T: Clone> Clone for VecOf<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            min_len: self.min_len,
            max_len: self.max_len,
            max_len_is_soft: self.max_len_is_soft,
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for VecOf<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VecOf")
            .field("inner", &self.inner)
            .field("min_len", &self.min_len)
            .field("max_len", &self.max_len)
            .field("max_len_is_soft", &self.max_len_is_soft)
            .finish()
    }
}

impl<T> VecOf<T> {
    pub fn new(inner: T) -> Self {
        Self { inner, min_len: 0, max_len: None, max_len_is_soft: false }
    }

    fn max_len(&self) -> usize {
        self.max_len.unwrap_or(self.min_len.max(DEFAULT_MAX_LEN))
    }
}

impl<T> Domain for VecOf<T>
where
    T: Domain,
{
    type CorpusValue = Vec<T::CorpusValue>;
    type UserValue<'user> = Vec<T::UserValue<'user>>;

    fn init(&mut self, rng: &mut dyn rand::Rng) -> anyhow::Result<Self::CorpusValue> {
        if self.max_len() == 0 {
            return Ok(Vec::new());
        }

        let initial_size = if self.min_len == 0 { rng.random_range(0..=1) } else { self.min_len };

        let mut val = Vec::with_capacity(initial_size);
        for _ in 0..initial_size {
            val.push(self.inner.init(rng)?);
        }
        Ok(val)
    }

    fn mutate(
        &mut self,
        val: &mut Self::CorpusValue,
        rng: &mut dyn rand::Rng,
        only_shrink: bool,
    ) -> anyhow::Result<()> {
        if self.max_len_is_soft {
            anyhow::ensure!(
                self.min_len <= val.len(),
                "Length {} is less than the minimum length {}",
                val.len(),
                self.min_len
            );
        } else {
            anyhow::ensure!(
                self.min_len <= val.len() && val.len() <= self.max_len(),
                "Length {} is not between the minimum length {} and maximum length {}",
                val.len(),
                self.min_len,
                self.max_len()
            );
        }

        choose_one!(rng,
            val.len() > self.min_len => {
                let idx = rng.random_range(0..val.len());
                val.remove(idx);
            },
            !only_shrink && val.len() < self.max_len() => {
                let idx = rng.random_range(0..=val.len());
                val.insert(idx, self.inner.init(rng)?);
            },
            !val.is_empty() => {
                let idx = rng.random_range(0..val.len());
                self.inner.mutate(&mut val[idx], rng, only_shrink)?;
            },
        );

        Ok(())
    }

    fn corpus_to_user_value<'a>(
        &self,
        corpus_value: &'a Self::CorpusValue,
    ) -> anyhow::Result<Self::UserValue<'a>> {
        let mut user_values = Vec::with_capacity(corpus_value.len());
        for item in corpus_value {
            user_values.push(self.inner.corpus_to_user_value(item)?);
        }
        Ok(user_values)
    }

    fn validate_corpus_value(&self, corpus_value: &Self::CorpusValue) -> anyhow::Result<()> {
        if self.max_len_is_soft {
            anyhow::ensure!(
                self.min_len <= corpus_value.len(),
                "Length {} is less than the minimum length {}",
                corpus_value.len(),
                self.min_len
            );
        } else {
            anyhow::ensure!(
                self.min_len <= corpus_value.len() && corpus_value.len() <= self.max_len(),
                "Length {} is not between the minimum length {} and maximum length {}",
                corpus_value.len(),
                self.min_len,
                self.max_len()
            );
        }
        for item in corpus_value {
            self.inner.validate_corpus_value(item)?;
        }
        Ok(())
    }
}

impl<T: Domain> ContainerDomain for VecOf<T> {
    fn with_len(self, len: usize) -> Self {
        Self { min_len: len, max_len: Some(len), ..self }
    }

    fn with_min_len(self, min_len: usize) -> Self {
        assert!(
            self.max_len.is_none_or(|max| min_len <= max),
            "Minimum length {} cannot be greater than the maximum length {}",
            min_len,
            self.max_len.unwrap()
        );
        Self { min_len, ..self }
    }

    fn with_max_len(self, max_len: usize) -> Self {
        assert!(
            max_len >= self.min_len,
            "Maximum length {} cannot be less than the minimum length {}",
            max_len,
            self.min_len
        );
        Self { max_len_is_soft: false, max_len: Some(max_len), ..self }
    }

    fn with_soft_max_len(self, soft_max_len: usize) -> Self {
        assert!(
            soft_max_len >= self.min_len,
            "Soft maximum length {} cannot be less than the minimum length {}",
            soft_max_len,
            self.min_len
        );
        Self { max_len_is_soft: true, max_len: Some(soft_max_len), ..self }
    }
}

/// Controls whether [`get_random_index_and_maybe_char`] can select `s.len()` as an insertion
/// boundary at the end of a string.
#[derive(Clone, Copy)]
enum EndBound {
    Exclusive,
    Inclusive,
}

/// Helper function to get a random character and its byte index from a string.
///
/// This function uses rejection sampling to ensure that the randomly selected
/// index is a valid character boundary in the string. In the worst-case
/// scenario (e.g., a string of all 4-byte emojis), we have a 25% chance to hit
/// a valid char boundary and we would need to retry up to 4 times on average to
/// get a valid character boundary.
/// While for small strings this approach may be less efficient than iterating
/// over the char boundaries, for larger strings it allows us to get a random
/// character in O(1) time instead of O(n) time, at the cost of potentially
/// having to retry a few times due to invalid char boundaries.
///
/// When `end_bound` is [`EndBound::Inclusive`], the function may also return an index equal to
/// `s.len()`, which indicates an insertion point at the end of the string (with no character).
fn get_random_index_and_maybe_char<R: Rng + ?Sized>(
    s: &str,
    rng: &mut R,
    end_bound: EndBound,
) -> (usize, Option<char>) {
    if s.is_empty() {
        (0, None)
    } else {
        loop {
            let idx = match end_bound {
                EndBound::Inclusive => rng.random_range(0..=s.len()),
                EndBound::Exclusive => rng.random_range(0..s.len()),
            };
            if idx == s.len() {
                // This can only happen in the inclusive case, and means we want to insert at the
                // end of the string.
                return (idx, None);
            }
            if s.is_char_boundary(idx) {
                return (idx, s[idx..].chars().next());
            }
        }
    }
}

/// Selects a contiguous slice `(start, end)` of 1 to 4 characters in `val`.
///
/// If starting at a random character near the end of `val` yields fewer than `span_chars`
/// characters, the start boundary is extended backward so multi-byte respans are not truncated
/// to 1 character at the tail of short strings.
fn select_respan_range<R: Rng + ?Sized>(val: &str, rng: &mut R) -> (usize, usize) {
    let (mut start, _) = get_random_index_and_maybe_char(val, rng, EndBound::Exclusive);
    let span_chars = rng.random_range(1..=4usize);
    let mut taken = 0usize;
    let mut end = val.len();
    for (off, ch) in val[start..].char_indices() {
        taken += 1;
        if taken == span_chars {
            end = start + off + ch.len_utf8();
            break;
        }
    }
    while taken < span_chars && start > 0 {
        if let Some((prev_off, _)) = val[..start].char_indices().next_back() {
            start = prev_off;
            taken += 1;
        } else {
            break;
        }
    }
    (start, end)
}

/// A domain that generates borrowed `&str` values constrained by UTF-8 byte length.
///
/// `StrOf<D>` stores an owned `String` as its [`Domain::CorpusValue`] and yields a zero-copy
/// `&'user str` slice from [`Domain::corpus_to_user_value`]. Length constraints configured via
/// [`ContainerDomain`] apply to the UTF-8 **byte length** (`val.len()`), matching `str::len()`,
/// `String::len()`, and C++ `fuzztest::StringOf`.
///
/// Because `StrOf<D>` stores `String` rather than `Vec<D::CorpusValue>`, the inner character domain
/// `D` must implement [`CharDomain`] and [`ReversibleDomain<char>`] so characters can be
/// width-sampled, reconstructed for mutation, and validated (for example,
/// [`Arbitrary<char>`](super::arbitrary::Arbitrary), [`InRange<char>`](super::range::InRange),
/// [`Filter`](super::Filter), or [`Seeded`](super::Seeded); one-way [`Map`](super::Map) domains
/// are not supported).
///
/// Use [`StringOf`] instead if your property function takes an owned `String`.
#[derive(Clone, Debug, Default)]
#[must_use]
pub struct StrOf<D> {
    inner: D,
    min_len: usize,
    max_len: Option<usize>,
    max_len_is_soft: bool,
}

impl<D> StrOf<D> {
    /// Creates a new [`StrOf`] domain whose characters are drawn from `inner`.
    pub fn new(inner: D) -> Self {
        Self { inner, min_len: 0, max_len: None, max_len_is_soft: false }
    }

    fn max_len(&self) -> usize {
        self.max_len.unwrap_or_else(|| self.min_len.saturating_add(DEFAULT_MAX_LEN))
    }

    fn validate_byte_len(&self, len: usize) -> anyhow::Result<()> {
        if self.max_len_is_soft {
            anyhow::ensure!(
                self.min_len <= len,
                "Byte length {} is less than the minimum length {}",
                len,
                self.min_len
            );
        } else {
            anyhow::ensure!(
                self.min_len <= len && len <= self.max_len(),
                "Byte length {} is not between the minimum length {} and maximum length {}",
                len,
                self.min_len,
                self.max_len()
            );
        }
        Ok(())
    }

    fn init_char_with_max_width(
        &mut self,
        rng: &mut dyn Rng,
        max_width: usize,
    ) -> anyhow::Result<Option<char>>
    where
        D: CharDomain,
    {
        let maybe_ch = self.inner.init_with_max_width(rng, max_width)?;
        if let Some(ch) = maybe_ch {
            anyhow::ensure!(
                ch.len_utf8() <= max_width,
                "CharDomain::init_with_max_width returned a {}-byte char exceeding max_width {max_width}",
                ch.len_utf8()
            );
        }
        Ok(maybe_ch)
    }
    /// Appends characters from `self.inner` toward `target_bytes` while keeping
    /// `buf.len() <= max_ceiling`, using 1-2 character tail-pop backtracking to escape
    /// multi-byte Frobenius dead ends until `buf.len() >= min_floor`.
    fn fill_byte_range(
        &mut self,
        buf: &mut String,
        min_floor: usize,
        target_bytes: usize,
        max_ceiling: usize,
        max_backtracks: usize,
        rng: &mut dyn Rng,
    ) -> anyhow::Result<bool>
    where
        D: CharDomain,
    {
        let mut backtracks = 0usize;
        let mut narrow_cap = 0usize;
        let mut narrow_draws = 0usize;
        while buf.len() < target_bytes {
            let remaining = max_ceiling - buf.len();
            let maybe_ch = if narrow_draws > 0 {
                if let Some(ch) = self.init_char_with_max_width(rng, remaining.min(narrow_cap))? {
                    narrow_draws -= 1;
                    Some(ch)
                } else {
                    narrow_draws = 0;
                    self.init_char_with_max_width(rng, remaining)?
                }
            } else {
                self.init_char_with_max_width(rng, remaining)?
            };
            if let Some(ch) = maybe_ch {
                buf.push(ch);
            } else {
                if buf.len() >= min_floor {
                    return Ok(true);
                }
                backtracks += 1;
                if backtracks > max_backtracks {
                    return Ok(false);
                }
                // Maximum Frobenius gap across all UTF-8 width subsets is g({3, 4}) = 5 bytes
                // (at most 2 characters), so popping 1-2 tail characters escapes dead ends.
                let pop_count = if rng.random_bool(0.5) { 1 } else { 2 };
                let mut max_popped = 0usize;
                for _ in 0..pop_count {
                    if let Some(popped) = buf.pop() {
                        max_popped = max_popped.max(popped.len_utf8());
                    }
                }
                // After a dead end, bias half of retries toward strictly narrower characters
                // than those just popped so heavy 4-byte InRange domains escape Frobenius traps
                // quickly without biasing the first greedy pass.
                if max_popped > 1 && rng.random_bool(0.5) {
                    narrow_cap = max_popped - 1;
                    narrow_draws = pop_count;
                } else {
                    narrow_draws = 0;
                }
            }
        }
        Ok(buf.len() >= min_floor)
    }
}

impl<D> Domain for StrOf<D>
where
    D: CharDomain + ReversibleDomain<char>,
{
    type CorpusValue = String;
    type UserValue<'user> = &'user str;

    fn init(&mut self, rng: &mut dyn Rng) -> anyhow::Result<Self::CorpusValue> {
        let max_len = self.max_len();
        if max_len == 0 {
            return Ok(String::new());
        }

        // Match VecOf and C++ FuzzTest: start compact near min_len to avoid recursive blow-up.
        if self.min_len == 0 {
            if rng.random_bool(0.5) {
                return Ok(String::new());
            }
            let mut val = String::new();
            if let Some(ch) = self.init_char_with_max_width(rng, max_len)? {
                val.push(ch);
            }
            return Ok(val);
        }

        let mut val = String::with_capacity(self.min_len.min(DEFAULT_MAX_LEN));
        if self.fill_byte_range(
            &mut val,
            self.min_len,
            self.min_len,
            max_len,
            MAX_INIT_BACKTRACKS,
            rng,
        )? {
            Ok(val)
        } else {
            anyhow::bail!(
                "Inner domain could not satisfy byte length bounds [{}..={}]",
                self.min_len,
                max_len
            )
        }
    }

    fn mutate(
        &mut self,
        val: &mut Self::CorpusValue,
        rng: &mut dyn Rng,
        only_shrink: bool,
    ) -> anyhow::Result<()> {
        let cur_len = val.len();
        let max_len = self.max_len();
        self.validate_byte_len(cur_len)?;

        // Never expand past `cur_len` when shrinking or when already above `soft_max_len`.
        let effective_max = if only_shrink {
            cur_len
        } else if self.max_len_is_soft {
            max_len.max(cur_len)
        } else {
            max_len
        };

        let can_erase = cur_len > self.min_len && !val.is_empty();
        let can_insert = !only_shrink && cur_len < max_len;
        let can_change = !val.is_empty();
        let can_respan = (!only_shrink && cur_len >= 2) || (only_shrink && cur_len > self.min_len);

        choose_one!(rng,
            can_erase; w = 4 => {
                for _ in 0..MAX_ERASE_TRIES {
                    let (idx, maybe_ch) =
                        get_random_index_and_maybe_char(val, rng, EndBound::Exclusive);
                    if let Some(ch) = maybe_ch
                        && cur_len - ch.len_utf8() >= self.min_len
                    {
                        val.remove(idx);
                        break;
                    }
                }
            },
            can_insert; w = 4 => {
                let remaining = max_len - cur_len;
                let (idx, _) = get_random_index_and_maybe_char(val, rng, EndBound::Inclusive);
                if let Some(ch) = self.init_char_with_max_width(rng, remaining)? {
                    val.insert(idx, ch);
                }
            },
            can_change; w = 4 => {
                let (idx, maybe_ch) =
                    get_random_index_and_maybe_char(val, rng, EndBound::Exclusive);
                let old_ch = maybe_ch.expect("non-empty string yields valid char");
                let old_width = old_ch.len_utf8();
                let mut inner_cv = self.inner.to_unvalidated_corpus_value(old_ch)?;
                self.inner.mutate(&mut inner_cv, rng, only_shrink)?;
                let new_ch = self.inner.corpus_to_user_value(&inner_cv)?;
                let new_total = cur_len - old_width + new_ch.len_utf8();
                if self.min_len <= new_total && new_total <= effective_max {
                    let mut tmp = [0u8; 4];
                    val.replace_range(idx..idx + old_width, new_ch.encode_utf8(&mut tmp));
                }
            },
            can_respan; w = 1 => {
                let (start, end) = select_respan_range(val, rng);
                let freed = end - start;
                let rest_len = cur_len - freed;
                let min_replacement = self.min_len.saturating_sub(rest_len);
                let max_replacement = effective_max - rest_len;
                let (target_replacement, replacement_ceiling) = if only_shrink {
                    debug_assert!(min_replacement < freed);
                    (rng.random_range(min_replacement..freed), freed - 1)
                } else {
                    let high_target =
                        max_replacement.min(freed.saturating_add(4).max(min_replacement));
                    (rng.random_range(min_replacement..=high_target), max_replacement)
                };
                let mut replacement = String::with_capacity(
                    target_replacement.saturating_add(3).min(replacement_ceiling),
                );
                if self.fill_byte_range(
                    &mut replacement,
                    min_replacement,
                    target_replacement,
                    replacement_ceiling,
                    MAX_RESPAN_BACKTRACKS,
                    rng,
                )? && replacement != val[start..end]
                {
                    val.replace_range(start..end, &replacement);
                }
            },
        );

        Ok(())
    }

    fn corpus_to_user_value<'a>(
        &self,
        corpus_value: &'a Self::CorpusValue,
    ) -> anyhow::Result<Self::UserValue<'a>> {
        Ok(corpus_value.as_str())
    }

    fn validate_corpus_value(&self, corpus_value: &Self::CorpusValue) -> anyhow::Result<()> {
        self.validate_byte_len(corpus_value.len())?;
        for (idx, ch) in corpus_value.char_indices() {
            let inner_cv = self
                .inner
                .to_unvalidated_corpus_value(ch)
                .with_context(|| format!("Invalid character at byte index {idx}"))?;
            self.inner
                .validate_corpus_value(&inner_cv)
                .with_context(|| format!("Invalid character at byte index {idx}"))?;
        }
        Ok(())
    }
}

impl<D> ContainerDomain for StrOf<D> {
    fn with_len(self, len: usize) -> Self {
        Self { max_len_is_soft: false, min_len: len, max_len: Some(len), ..self }
    }

    fn with_min_len(self, min_len: usize) -> Self {
        if let Some(max_len) = self.max_len {
            assert!(
                min_len <= max_len,
                "Minimum length {} cannot be greater than the maximum length {}",
                min_len,
                max_len
            );
        }
        Self { min_len, ..self }
    }

    fn with_max_len(self, max_len: usize) -> Self {
        assert!(
            max_len >= self.min_len,
            "Maximum length {} cannot be less than the minimum length {}",
            max_len,
            self.min_len
        );
        Self { max_len_is_soft: false, max_len: Some(max_len), ..self }
    }

    fn with_soft_max_len(self, soft_max_len: usize) -> Self {
        assert!(
            soft_max_len >= self.min_len,
            "Soft maximum length {} cannot be less than the minimum length {}",
            soft_max_len,
            self.min_len
        );
        Self { max_len_is_soft: true, max_len: Some(soft_max_len), ..self }
    }
}

impl<D, S> ReversibleDomain<S> for StrOf<D>
where
    D: CharDomain + ReversibleDomain<char>,
    S: AsRef<str>,
{
    fn to_unvalidated_corpus_value(&self, value: S) -> anyhow::Result<Self::CorpusValue> {
        let s = value.as_ref();
        for ch in s.chars() {
            self.inner.to_unvalidated_corpus_value(ch)?;
        }
        Ok(s.to_owned())
    }
}

/// A domain that generates owned `String` values constrained by UTF-8 byte length.
///
/// `StringOf<D>` delegates all generation, mutation, validation, and seeding behavior to
/// [`StrOf<D>`], cloning the underlying `String` only inside [`Domain::corpus_to_user_value`].
/// Because [`StrOf<D>`] stores `String` as its corpus value, the inner domain `D` must implement
/// [`CharDomain`] and [`ReversibleDomain<char>`]. Prefer [`StrOf<D>`] when your property function
/// can accept `&str`.
#[derive(Clone, Debug, Default)]
#[must_use]
pub struct StringOf<D> {
    inner: StrOf<D>,
}

impl<D> StringOf<D> {
    /// Creates a new [`StringOf`] domain whose characters are drawn from `inner`.
    pub fn new(inner: D) -> Self {
        Self { inner: StrOf::new(inner) }
    }
}

impl<D> Domain for StringOf<D>
where
    D: CharDomain + ReversibleDomain<char>,
{
    type CorpusValue = String;
    type UserValue<'user> = String;

    fn init(&mut self, rng: &mut dyn Rng) -> anyhow::Result<Self::CorpusValue> {
        self.inner.init(rng)
    }

    fn mutate(
        &mut self,
        val: &mut Self::CorpusValue,
        rng: &mut dyn Rng,
        only_shrink: bool,
    ) -> anyhow::Result<()> {
        self.inner.mutate(val, rng, only_shrink)
    }

    fn corpus_to_user_value<'a>(
        &self,
        corpus_value: &'a Self::CorpusValue,
    ) -> anyhow::Result<Self::UserValue<'a>> {
        Ok(corpus_value.clone())
    }

    fn parse_corpus(&self, data: &[u8]) -> anyhow::Result<Self::CorpusValue> {
        self.inner.parse_corpus(data)
    }

    fn serialize_corpus(&self, corpus_value: &Self::CorpusValue) -> anyhow::Result<Vec<u8>> {
        self.inner.serialize_corpus(corpus_value)
    }

    fn validate_corpus_value(&self, corpus_value: &Self::CorpusValue) -> anyhow::Result<()> {
        self.inner.validate_corpus_value(corpus_value)
    }
}

impl<D> ContainerDomain for StringOf<D> {
    fn with_len(self, len: usize) -> Self {
        Self { inner: self.inner.with_len(len) }
    }

    fn with_min_len(self, min_len: usize) -> Self {
        Self { inner: self.inner.with_min_len(min_len) }
    }

    fn with_max_len(self, max_len: usize) -> Self {
        Self { inner: self.inner.with_max_len(max_len) }
    }

    fn with_soft_max_len(self, soft_max_len: usize) -> Self {
        Self { inner: self.inner.with_soft_max_len(soft_max_len) }
    }
}

impl<D, S> ReversibleDomain<S> for StringOf<D>
where
    D: CharDomain + ReversibleDomain<char>,
    S: AsRef<str>,
{
    fn to_unvalidated_corpus_value(&self, value: S) -> anyhow::Result<Self::CorpusValue> {
        self.inner.to_unvalidated_corpus_value(value)
    }
}

impl<D, I> ReversibleDomain<I> for VecOf<D>
where
    I: IntoIterator,
    D: ReversibleDomain<I::Item>,
{
    fn to_unvalidated_corpus_value(&self, value: I) -> anyhow::Result<Self::CorpusValue> {
        value.into_iter().map(|item| self.inner.to_unvalidated_corpus_value(item)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::arbitrary::Arbitrary;
    use crate::domains::range::InRange;
    use crate::domains::utility::iterations_to_hit_all;
    use crate::domains::SeedableDomainExt;
    use googletest::prelude::*;
    use rand::rngs::{SmallRng, SysRng};
    use rand::SeedableRng;
    use std::collections::HashSet;

    fn get_rng() -> SmallRng {
        SmallRng::try_from_rng(&mut SysRng).expect("Failed to create RNG")
    }

    /// A domain whose conversion from `i32` seeds is fallible, unlike `Arbitrary` and `InRange`
    /// which only reject values during validation.
    #[derive(Clone, Debug)]
    struct NonNegativeOnly;

    impl Domain for NonNegativeOnly {
        type UserValue<'user> = u32;
        type CorpusValue = u32;

        fn init(&mut self, _rng: &mut dyn rand::Rng) -> anyhow::Result<Self::CorpusValue> {
            Ok(0)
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
            corpus_value: &'a Self::CorpusValue,
        ) -> anyhow::Result<Self::UserValue<'a>> {
            Ok(*corpus_value)
        }

        fn validate_corpus_value(&self, _corpus_value: &Self::CorpusValue) -> anyhow::Result<()> {
            Ok(())
        }
    }

    impl ReversibleDomain<i32> for NonNegativeOnly {
        fn to_unvalidated_corpus_value(&self, value: i32) -> anyhow::Result<Self::CorpusValue> {
            u32::try_from(value)
                .map_err(|e| anyhow::anyhow!("Failed to convert {value} to u32: {e}"))
        }
    }

    #[gtest]
    fn test_vec_of_mutate_shrink() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default()).with_max_len(10);

        let mut rng = get_rng();

        let mut val = vec![1, 2, 3, 4, 5];

        // Test shrinking length
        for _ in 0..100 {
            let orig_len = val.len();
            if orig_len == 0 {
                break;
            }
            domain.mutate(&mut val, &mut rng, true).unwrap();
            expect_that!(val.len(), le(orig_len));
        }
    }

    #[gtest]
    fn test_vec_of_mutate_grow_and_change() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default()).with_max_len(10);

        let mut rng = get_rng();

        let mut val = vec![1];
        let mut grew = false;

        for _ in 0..100 {
            let orig_len = val.len();
            domain.mutate(&mut val, &mut rng, false).unwrap();
            expect_that!(val.len(), le(10));
            if val.len() > orig_len {
                grew = true;
            }
        }
        expect_that!(grew, eq(true), "VecOf should be able to grow during normal mutation");
    }

    /// Custom char domain yielding characters from a fixed slice (for deterministic width tests).
    #[derive(Clone, Debug)]
    struct FixedChars(&'static [char]);

    impl Domain for FixedChars {
        type CorpusValue = char;
        type UserValue<'user> = char;

        fn init(&mut self, rng: &mut dyn rand::Rng) -> anyhow::Result<Self::CorpusValue> {
            let idx = rng.random_range(0..self.0.len());
            Ok(self.0[idx])
        }

        fn mutate(
            &mut self,
            val: &mut Self::CorpusValue,
            rng: &mut dyn rand::Rng,
            _only_shrink: bool,
        ) -> anyhow::Result<()> {
            *val = self.init(rng)?;
            Ok(())
        }

        fn corpus_to_user_value<'a>(
            &self,
            corpus_value: &'a Self::CorpusValue,
        ) -> anyhow::Result<Self::UserValue<'a>> {
            Ok(*corpus_value)
        }

        fn validate_corpus_value(&self, corpus_value: &Self::CorpusValue) -> anyhow::Result<()> {
            anyhow::ensure!(
                self.0.contains(corpus_value),
                "Character {:?} is not in allowed set {:?}",
                corpus_value,
                self.0
            );
            Ok(())
        }
    }

    impl ReversibleDomain<char> for FixedChars {
        fn to_unvalidated_corpus_value(&self, value: char) -> anyhow::Result<Self::CorpusValue> {
            Ok(value)
        }
    }

    impl CharDomain for FixedChars {}

    /// Custom char domain with fallible seed conversion for testing error propagation.
    #[derive(Clone, Debug)]
    struct AsciiOnlyChar;

    impl Domain for AsciiOnlyChar {
        type CorpusValue = char;
        type UserValue<'user> = char;

        fn init(&mut self, rng: &mut dyn rand::Rng) -> anyhow::Result<Self::CorpusValue> {
            Ok(rng.random_range(0u8..=127u8) as char)
        }

        fn mutate(
            &mut self,
            val: &mut Self::CorpusValue,
            rng: &mut dyn rand::Rng,
            _only_shrink: bool,
        ) -> anyhow::Result<()> {
            *val = self.init(rng)?;
            Ok(())
        }

        fn corpus_to_user_value<'a>(
            &self,
            corpus_value: &'a Self::CorpusValue,
        ) -> anyhow::Result<Self::UserValue<'a>> {
            Ok(*corpus_value)
        }

        fn validate_corpus_value(&self, corpus_value: &Self::CorpusValue) -> anyhow::Result<()> {
            anyhow::ensure!(corpus_value.is_ascii(), "Non-ASCII char {:?}", corpus_value);
            Ok(())
        }
    }

    impl ReversibleDomain<char> for AsciiOnlyChar {
        fn to_unvalidated_corpus_value(&self, value: char) -> anyhow::Result<Self::CorpusValue> {
            anyhow::ensure!(value.is_ascii(), "Failed to convert non-ASCII char {:?}", value);
            Ok(value)
        }
    }

    impl CharDomain for AsciiOnlyChar {}

    #[gtest]
    fn test_str_of_with_custom_default_char_domain_and_tight_in_range() {
        // Custom CharDomain using only the default `init_with_max_width` implementation.
        let mut custom = StrOf::new(FixedChars(&['a', '🦀'])).with_len(3);
        let mut rng = get_rng();
        expect_that!(custom.init(&mut rng), ok(eq(&String::from("aaa"))));

        // Boundary InRange where only '\u{007F}' fits in 1 byte: with CharDomain, every init
        // with_len(1) deterministically returns "\u{007F}" in 1 draw instead of 25-draw average
        // rejection.
        let mut sparse = StrOf::new(InRange::new('\u{007F}', '\u{10FFFF}')).with_len(1);
        for _ in 0..50 {
            expect_that!(sparse.init(&mut rng), ok(eq(&"\u{007F}")));
        }

        // Mutation insert near max_len (1 byte remaining) also respects width bounds deterministically.
        let mut grow_sparse =
            StrOf::new(InRange::new('\u{007F}', '\u{10FFFF}')).with_min_len(1).with_max_len(2);
        let mut val = String::from("\u{007F}");
        for _ in 0..20 {
            expect_that!(grow_sparse.mutate(&mut val, &mut rng, false), ok(anything()));
            expect_that!(val.len(), all!(ge(1), le(2)));
        }
    }

    #[gtest]
    fn test_str_of_rejects_buggy_char_domain_exceeding_max_width() {
        #[derive(Clone, Debug)]
        struct TooWideChar;

        impl Domain for TooWideChar {
            type CorpusValue = char;
            type UserValue<'user> = char;

            fn init(&mut self, _rng: &mut dyn Rng) -> anyhow::Result<char> {
                Ok('🦀')
            }

            fn mutate(
                &mut self,
                _val: &mut char,
                _rng: &mut dyn Rng,
                _only_shrink: bool,
            ) -> anyhow::Result<()> {
                Ok(())
            }

            fn corpus_to_user_value(&self, cv: &char) -> anyhow::Result<char> {
                Ok(*cv)
            }

            fn validate_corpus_value(&self, _cv: &char) -> anyhow::Result<()> {
                Ok(())
            }
        }

        impl ReversibleDomain<char> for TooWideChar {
            fn to_unvalidated_corpus_value(&self, value: char) -> anyhow::Result<char> {
                Ok(value)
            }
        }

        impl CharDomain for TooWideChar {
            fn init_with_max_width(
                &mut self,
                _rng: &mut dyn Rng,
                _max_width: usize,
            ) -> anyhow::Result<Option<char>> {
                Ok(Some('🦀'))
            }
        }

        let mut domain = StrOf::new(TooWideChar).with_len(1);
        let mut rng = get_rng();
        let res = domain.init(&mut rng);
        expect_that!(res, err(displays_as(contains_substring("exceeding max_width 1"))));
    }

    #[gtest]
    fn test_str_of_init_respects_byte_bounds() {
        let mut domain = StrOf::new(Arbitrary::<char>::default()).with_min_len(5).with_max_len(10);
        let mut rng = get_rng();

        for _ in 0..200 {
            let val = domain.init(&mut rng).unwrap();
            expect_that!(val.len(), all!(ge(5), le(10)));
            expect_that!(domain.validate_corpus_value(&val), ok(anything()));
        }
    }

    #[gtest]
    fn test_str_of_init_fixed_and_zero_byte_len() {
        let mut fixed = StrOf::new(Arbitrary::<char>::default()).with_len(7);
        let mut rng = get_rng();
        for _ in 0..200 {
            let val = fixed.init(&mut rng).unwrap();
            expect_that!(val.len(), eq(7));
        }

        let mut zero = StrOf::new(Arbitrary::<char>::default()).with_len(0);
        let mut val = zero.init(&mut rng).unwrap();
        expect_that!(val, eq(""));
        zero.mutate(&mut val, &mut rng, false).unwrap();
        expect_that!(val, eq(""));
    }

    #[gtest]
    fn test_str_of_init_default_max_len() {
        let mut domain = StrOf::new(Arbitrary::<char>::default());
        let mut rng = get_rng();
        for _ in 0..100 {
            let val = domain.init(&mut rng).unwrap();
            expect_that!(val.len(), le(DEFAULT_MAX_LEN));
        }
    }

    #[gtest]
    fn test_str_of_exact_length_ergodicity_all_8_compositions() {
        let mut domain = StrOf::new(Arbitrary::<char>::default()).with_len(4);
        let mut rng = get_rng();
        let mut val = String::from("aaaa");
        let mut seen: HashSet<Vec<usize>> = HashSet::new();

        // Each step hits Respan (w=1/5) with span=4 (1/4) -> fresh draw of any composition;
        // rarest composition (2, 2) has p >= 0.2 * 0.25 * 0.10^2 = 0.0005.
        for _ in 0..iterations_to_hit_all(8, 0.0005) {
            domain.mutate(&mut val, &mut rng, false).unwrap();
            expect_that!(val.len(), eq(4));
            let widths: Vec<usize> = val.chars().map(char::len_utf8).collect();
            seen.insert(widths);
            if seen.len() == 8 {
                break;
            }
        }

        let expected: HashSet<Vec<usize>> = [
            vec![1, 1, 1, 1],
            vec![1, 1, 2],
            vec![1, 2, 1],
            vec![2, 1, 1],
            vec![2, 2],
            vec![1, 3],
            vec![3, 1],
            vec![4],
        ]
        .into_iter()
        .collect();
        expect_that!(seen, eq(&expected));
    }

    #[gtest]
    fn test_str_of_gapped_width_ergodicity() {
        // Inner widths {1, 4} on byte bounds [4, 5]: single-char ops cannot leave {(4), (1,4), (4,1)},
        // so reaching "aaaa" from "🦀" (and back) exercises Respan across gapped widths.
        let mut domain = StrOf::new(FixedChars(&['a', '🦀'])).with_min_len(4).with_max_len(5);
        let mut rng = get_rng();

        let mut from_emoji = String::from("🦀");
        let mut reached_ascii = false;
        for _ in 0..iterations_to_hit_all(1, 0.002) {
            domain.mutate(&mut from_emoji, &mut rng, false).unwrap();
            expect_that!(from_emoji.len(), all!(ge(4), le(5)));
            if from_emoji == "aaaa" {
                reached_ascii = true;
                break;
            }
        }
        expect_true!(reached_ascii, "Should escape 4-byte component to reach \"aaaa\"");

        let mut from_ascii = String::from("aaaa");
        let mut reached_emoji = false;
        for _ in 0..iterations_to_hit_all(1, 0.002) {
            domain.mutate(&mut from_ascii, &mut rng, false).unwrap();
            expect_that!(from_ascii.len(), all!(ge(4), le(5)));
            if from_ascii.contains('🦀') {
                reached_emoji = true;
                break;
            }
        }
        expect_true!(reached_emoji, "Should reach 4-byte emoji from \"aaaa\"");
    }

    #[gtest]
    fn test_str_of_frobenius_dead_end_recovery() {
        let mut rng = get_rng();

        // Widths {2, 3} with exact length 4 (only 2+2 works; drawing 3 first traps greedy init).
        let mut d23 = StrOf::new(FixedChars(&['é', '€'])).with_len(4);
        for _ in 0..50 {
            let val = d23.init(&mut rng).unwrap();
            expect_that!(val.len(), eq(4));
            expect_that!(val, eq("éé"));
        }

        // Widths {3, 4} with exact length 9 (only 3+3+3 works; Frobenius number g({3,4}) = 5).
        let mut d34 = StrOf::new(FixedChars(&['€', '🦀'])).with_len(9);
        for _ in 0..50 {
            let val = d34.init(&mut rng).expect("d34 init should recover from dead ends");
            expect_that!(val.len(), eq(9));
            expect_that!(val, eq("€€€"));
        }

        // Heavy 4-byte InRange domains near tight/exact byte bounds recover reliably via
        // MAX_INIT_BACKTRACKS = 512 and the backtrack narrow-cap hint.
        let mut heavy_34 = StrOf::new(InRange::new('\u{20AC}', '\u{10FFFF}')).with_len(9);
        for _ in 0..50 {
            let val =
                heavy_34.init(&mut rng).expect("InRange U+20AC..=U+10FFFF len=9 should succeed");
            expect_that!(val.len(), eq(9));
        }

        let mut sparse_width_5 = StrOf::new(InRange::new('\u{0080}', '\u{10FFFF}')).with_len(5);
        for _ in 0..50 {
            let val = sparse_width_5
                .init(&mut rng)
                .expect("InRange U+0080..=U+10FFFF len=5 should succeed");
            expect_that!(val.len(), eq(5));
        }

        let mut extreme_34 = StrOf::new(InRange::new('\u{FFFF}', '\u{10FFFF}')).with_len(9);
        for _ in 0..20 {
            let val =
                extreme_34.init(&mut rng).expect("InRange U+FFFF..=U+10FFFF len=9 should succeed");
            expect_that!(val, eq("\u{FFFF}\u{FFFF}\u{FFFF}"));
        }
    }

    #[gtest]
    fn test_str_of_unsatisfiable_bounds_return_err_without_hanging() {
        let mut domain = StrOf::new(FixedChars(&['🦀'])).with_len(5);
        let mut rng = get_rng();
        expect_that!(
            domain.init(&mut rng),
            err(displays_as(contains_substring("could not satisfy byte length bounds")))
        );

        let mut emoji_range = StrOf::new(InRange::new('\u{1F600}', '\u{1F64F}')).with_len(5);
        expect_that!(
            emoji_range.init(&mut rng),
            err(displays_as(contains_substring("could not satisfy byte length bounds")))
        );
    }

    #[gtest]
    fn test_str_of_mutate_shrink_growth_and_respan_shrink() {
        let mut domain = StrOf::new(Arbitrary::<char>::default()).with_min_len(2).with_max_len(12);
        let mut rng = get_rng();

        let mut shrink_val = String::from("aé€🦀");
        for _ in 0..100 {
            let prev_len = shrink_val.len();
            domain.mutate(&mut shrink_val, &mut rng, true).unwrap();
            expect_that!(shrink_val.len(), all!(ge(2), le(prev_len)));
        }

        let mut grow_val = String::from("ab");
        let mut grew = false;
        for _ in 0..100 {
            let prev_len = grow_val.len();
            domain.mutate(&mut grow_val, &mut rng, false).unwrap();
            expect_that!(grow_val.len(), all!(ge(2), le(12)));
            if grow_val.len() > prev_len {
                grew = true;
            }
        }
        expect_true!(grew, "StrOf should be able to grow during normal mutation");

        // Shrinking a 4-byte emoji with min_len = 3 and widths {1, 4} requires Respan.
        let mut gapped = StrOf::new(FixedChars(&['a', '🦀'])).with_min_len(3).with_max_len(8);
        let mut val = String::from("🦀");
        let mut shrank_to_three = false;
        for _ in 0..iterations_to_hit_all(1, 0.01) {
            let prev_len = val.len();
            gapped.mutate(&mut val, &mut rng, true).unwrap();
            expect_that!(val.len(), all!(ge(3), le(prev_len)));
            if val.len() == 3 {
                shrank_to_three = true;
                break;
            }
        }
        expect_true!(shrank_to_three, "Respan under only_shrink should shrink 4B emoji to 3B");
    }

    #[gtest]
    fn test_str_of_soft_max_len_behavior() {
        let mut domain =
            StrOf::new(Arbitrary::<char>::default()).with_min_len(2).with_soft_max_len(16);
        let mut rng = get_rng();

        // A 60-byte multi-byte string is valid under soft_max_len(16) and must not grow.
        let mut over_val = "🦀".repeat(15);
        expect_that!(over_val.len(), eq(60));
        expect_that!(domain.validate_corpus_value(&over_val), ok(anything()));

        for _ in 0..100 {
            let prev_len = over_val.len();
            domain.mutate(&mut over_val, &mut rng, false).unwrap();
            expect_that!(over_val.len(), all!(ge(2), le(prev_len.max(16))));
        }

        // Below min_len still errors on mutate and validate.
        let mut under_val = String::from("a");
        expect_that!(
            domain.mutate(&mut under_val, &mut rng, false),
            err(displays_as(contains_substring("Byte length 1 is less than the minimum length 2")))
        );
    }

    #[gtest]
    fn test_str_of_zero_copy_and_string_of_owned() {
        let str_domain = StrOf::new(Arbitrary::<char>::default());
        let corpus = String::from("hello_🦀");
        let user_str = str_domain.corpus_to_user_value(&corpus).unwrap();
        expect_that!(user_str, eq("hello_🦀"));
        expect_that!(user_str.as_ptr(), eq(corpus.as_ptr()));

        let mut string_domain = StringOf::new(Arbitrary::<char>::default()).with_len(6);
        let mut rng = get_rng();
        let mut corpus_val = string_domain.init(&mut rng).unwrap();
        expect_that!(corpus_val.len(), eq(6));
        string_domain.mutate(&mut corpus_val, &mut rng, false).unwrap();
        expect_that!(corpus_val.len(), eq(6));
        let user_string: String = string_domain.corpus_to_user_value(&corpus_val).unwrap();
        expect_that!(user_string, eq(&corpus_val));
    }

    #[gtest]
    fn test_str_of_validate_and_serde_roundtrip() {
        let domain = StrOf::new(InRange::new('a', 'z')).with_min_len(2).with_max_len(5);

        let valid = String::from("abc");
        let bytes = domain.serialize_corpus(&valid).unwrap();
        expect_that!(domain.parse_corpus(&bytes), ok(eq(&valid)));

        let too_short = domain.serialize_corpus(&String::from("a")).unwrap();
        expect_that!(domain.parse_corpus(&too_short), err(anything()));

        let too_long = domain.serialize_corpus(&String::from("abcdef")).unwrap();
        expect_that!(domain.parse_corpus(&too_long), err(anything()));

        let invalid_char = domain.serialize_corpus(&String::from("aBc")).unwrap();
        let invalid_char_err = domain.parse_corpus(&invalid_char).unwrap_err();
        let invalid_char_err_chain = format!("{invalid_char_err:#}");
        expect_that!(invalid_char_err_chain, contains_substring("out of range"));
        expect_that!(invalid_char_err_chain, contains_substring("byte index 1"));

        let multi_byte = domain.serialize_corpus(&String::from("a🦀")).unwrap();
        expect_that!(domain.parse_corpus(&multi_byte), err(anything()));

        // Invalid UTF-8 payload in Postcard string format (length=4, bytes="abc\x80").
        expect_that!(domain.parse_corpus(&[0x04, b'a', b'b', b'c', 0x80]), err(anything()));

        // Exceeding DEFAULT_MAX_LEN without explicit max_len must fail validation.
        let default_domain = StrOf::new(Arbitrary::<char>::default());
        let too_long_default = "a".repeat(DEFAULT_MAX_LEN + 1);
        expect_that!(default_domain.validate_corpus_value(&too_long_default), err(anything()));

        // StringOf delegates parse_corpus / serialize_corpus / validate_corpus_value.
        let string_domain = StringOf::new(InRange::new('a', 'z')).with_min_len(2).with_max_len(4);
        let valid_string = String::from("ab");
        let string_bytes = string_domain.serialize_corpus(&valid_string).unwrap();
        expect_that!(string_domain.parse_corpus(&string_bytes), ok(eq(&valid_string)));
        expect_that!(string_domain.validate_corpus_value(&String::from("abcde")), err(anything()));
    }

    #[gtest]
    fn test_str_of_constraint_overrides_and_large_min_len() {
        // with_soft_max_len overridden by with_len restores hard-max validation.
        let hard_len = StrOf::new(Arbitrary::<char>::default()).with_soft_max_len(10).with_len(5);
        expect_that!(hard_len.validate_corpus_value(&String::from("abcdef")), err(anything()));
        expect_that!(hard_len.validate_corpus_value(&String::from("abcde")), ok(anything()));

        // with_soft_max_len overridden by with_max_len restores hard-max validation.
        let hard_max =
            StrOf::new(Arbitrary::<char>::default()).with_soft_max_len(10).with_max_len(5);
        expect_that!(hard_max.validate_corpus_value(&String::from("abcdef")), err(anything()));

        // with_max_len overridden by with_soft_max_len relaxes validation.
        let soft_max =
            StrOf::new(Arbitrary::<char>::default()).with_max_len(5).with_soft_max_len(5);
        expect_that!(soft_max.validate_corpus_value(&String::from("abcdef")), ok(anything()));

        // Hard max rejects out-of-bounds strings on mutate.
        let mut hard_mut = StrOf::new(Arbitrary::<char>::default()).with_max_len(4);
        let mut rng = get_rng();
        let mut over = String::from("abcde");
        expect_that!(
            hard_mut.mutate(&mut over, &mut rng, false),
            err(displays_as(contains_substring(
                "not between the minimum length 0 and maximum length 4"
            )))
        );

        // min_len > DEFAULT_MAX_LEN works in init and mutate.
        let mut large_min = StrOf::new(AsciiOnlyChar).with_min_len(DEFAULT_MAX_LEN + 1);
        let mut large_val =
            large_min.init(&mut rng).expect("large ASCII min_len init should succeed");
        expect_that!(large_val.len(), ge(DEFAULT_MAX_LEN + 1));
        large_min
            .mutate(&mut large_val, &mut rng, false)
            .expect("large ASCII mutate should succeed");
        expect_that!(large_val.len(), ge(DEFAULT_MAX_LEN + 1));

        // Open-ended with_min_len(n) preserves headroom for non-dividing multi-byte widths, both
        // above DEFAULT_MAX_LEN and at boundaries like DEFAULT_MAX_LEN - 1.
        let cyrillic_seed = "\u{0400}".repeat(2510);
        let mut cyrillic_domain = StrOf::new(InRange::new('\u{0400}', '\u{04FF}'))
            .with_min_len(DEFAULT_MAX_LEN + 1)
            .with_seeds([cyrillic_seed.as_str()]);
        expect_that!(cyrillic_domain.validate_corpus_value(&cyrillic_seed), ok(anything()));
        for _ in 0..10 {
            let mut val = cyrillic_domain
                .init(&mut rng)
                .expect("2-byte Cyrillic with_min_len(5001) init should succeed");
            expect_that!(val.len(), ge(DEFAULT_MAX_LEN + 1));
            expect_that!(val.len() % 2, eq(0));
            cyrillic_domain
                .mutate(&mut val, &mut rng, false)
                .expect("2-byte Cyrillic with_min_len(5001) mutate should succeed");
            expect_that!(val.len(), ge(DEFAULT_MAX_LEN + 1));
        }

        let emoji_seed = "\u{1F600}".repeat(1255);
        for min_len in [DEFAULT_MAX_LEN - 1, DEFAULT_MAX_LEN + 1] {
            let mut emoji_domain = StrOf::new(InRange::new('\u{1F600}', '\u{1F64F}'))
                .with_min_len(min_len)
                .with_seeds([emoji_seed.as_str()]);
            expect_that!(emoji_domain.validate_corpus_value(&emoji_seed), ok(anything()));
            let mut val =
                emoji_domain.init(&mut rng).expect("4-byte emoji open-ended min_len should init");
            expect_that!(val.len(), ge(min_len));
            expect_that!(val.len() % 4, eq(0));
            emoji_domain
                .mutate(&mut val, &mut rng, false)
                .expect("4-byte emoji open-ended min_len should mutate");
            expect_that!(val.len(), ge(min_len));
        }
    }

    #[gtest]
    fn test_str_of_shrink_completeness_and_filtered_inner() {
        let mut rng = get_rng();
        let mut domain = StrOf::new(Arbitrary::<char>::default()).with_max_len(16);
        let mut val = String::from("aé€🦀xy");
        for _ in 0..200 {
            let prev = val.len();
            domain.mutate(&mut val, &mut rng, true).unwrap();
            expect_that!(val.len(), le(prev));
            if val.is_empty() {
                break;
            }
        }
        expect_that!(val, eq(""));

        // Shrinking from above soft_max_len never grows and strictly respects min_len.
        let mut soft_domain =
            StrOf::new(Arbitrary::<char>::default()).with_min_len(2).with_soft_max_len(4);
        let mut over_val = String::from("abcdefghij");
        for _ in 0..100 {
            let prev = over_val.len();
            soft_domain.mutate(&mut over_val, &mut rng, true).unwrap();
            expect_that!(over_val.len(), all!(ge(2), le(prev)));
        }

        // Filtered inner domain composes cleanly with init, mutate, validate, and seeding.
        let mut filtered = StrOf::new(InRange::new('a', 'z').filter(|c| *c != 'e'))
            .with_len(4)
            .with_seeds(["abcd"]);
        let mut fval = filtered.init(&mut rng).unwrap();
        expect_that!(fval.len(), eq(4));
        expect_true!(!fval.contains('e'));
        for _ in 0..50 {
            filtered.mutate(&mut fval, &mut rng, false).unwrap();
            expect_that!(fval.len(), eq(4));
            expect_true!(!fval.contains('e'));
        }
        expect_that!(filtered.validate_corpus_value(&String::from("abed")), err(anything()));
    }

    #[gtest]
    fn test_str_of_and_string_of_default_clone_debug_and_borrowed_slice_seeds() {
        let str_default: StrOf<Arbitrary<char>> = StrOf::default();
        let str_cloned = str_default.clone();
        expect_that!(format!("{str_cloned:?}"), contains_substring("StrOf"));

        let string_default: StringOf<Arbitrary<char>> = StringOf::default();
        let string_cloned = string_default.clone();
        expect_that!(format!("{string_cloned:?}"), contains_substring("StringOf"));

        // Borrowed slices of &str and String work seamlessly via S: AsRef<str>.
        let str_seeds = ["alpha", "beta"];
        let owned_seeds = vec![String::from("gamma")];
        let mut d_str = StrOf::new(Arbitrary::<char>::default())
            .with_seeds(&str_seeds[..])
            .with_seeds(&owned_seeds);
        let mut d_string = StringOf::new(Arbitrary::<char>::default())
            .with_seeds(&str_seeds[..])
            .with_seeds(&owned_seeds);
        let mut vec_nested = VecOf::new(StrOf::new(Arbitrary::<char>::default()))
            .with_seeds(&[vec![String::from("hi")]]);
        let mut rng = get_rng();
        expect_that!(d_str.init(&mut rng), ok(anything()));
        expect_that!(d_string.init(&mut rng), ok(anything()));
        expect_that!(vec_nested.init(&mut rng), ok(anything()));
    }

    #[gtest]
    fn test_str_of_and_string_of_seeding() {
        let str_domain = StrOf::new(Arbitrary::<char>::default()).with_max_len(8);
        expect_that!(str_domain.into_corpus_value("ascii"), ok(eq(&String::from("ascii"))));
        expect_that!(str_domain.into_corpus_value(String::from("🦀")), ok(eq(&String::from("🦀"))));
        expect_that!(str_domain.into_corpus_value("🦀🦀🦀"), err(anything()));

        let mut seeded_str = StrOf::new(Arbitrary::<char>::default())
            .with_max_len(12)
            .with_seeds(["", "ascii", "é", "🦀"])
            .with_seed_provider(|| vec![String::from("seed_str")]);
        let mut rng = get_rng();
        let mut observed = HashSet::new();
        for _ in 0..iterations_to_hit_all(5, 0.5 / 5.0) {
            observed.insert(seeded_str.init(&mut rng).unwrap());
        }
        for expected in ["", "ascii", "é", "🦀", "seed_str"] {
            expect_that!(observed, contains(eq(expected)));
        }

        let mut seeded_string =
            StringOf::new(InRange::new('a', 'z').with_seeds(['x'])).with_len(1).with_seeds(["q"]);
        let mut observed_string = HashSet::new();
        for _ in 0..iterations_to_hit_all(2, 0.25) {
            observed_string.insert(seeded_string.init(&mut rng).unwrap());
        }
        expect_that!(observed_string, contains(eq("q")));
        expect_that!(observed_string, contains(eq("x")));

        let fallible = StrOf::new(AsciiOnlyChar);
        expect_that!(
            fallible.to_unvalidated_corpus_value("a🦀b"),
            err(displays_as(contains_substring("Failed to convert non-ASCII char")))
        );
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_str_of_invalid_seed_len_panics() {
        let _ = StrOf::new(Arbitrary::<char>::default()).with_max_len(3).with_seeds(["🦀"]);
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_string_of_invalid_inner_char_seed_panics() {
        let _ = StringOf::new(InRange::new('a', 'z')).with_seeds(["aB"]);
    }

    #[gtest]
    #[should_panic(expected = "Minimum length 6 cannot be greater than the maximum length 5")]
    fn test_str_of_with_invalid_min_len() {
        let _ = StrOf::new(Arbitrary::<char>::default()).with_max_len(5).with_min_len(6);
    }

    #[gtest]
    #[should_panic(expected = "Maximum length 4 cannot be less than the minimum length 5")]
    fn test_string_of_with_invalid_max_len() {
        let _ = StringOf::new(Arbitrary::<char>::default()).with_min_len(5).with_max_len(4);
    }

    #[gtest]
    #[should_panic(expected = "Soft maximum length 4 cannot be less than the minimum length 5")]
    fn test_str_of_with_invalid_soft_max_len() {
        let _ = StrOf::new(Arbitrary::<char>::default()).with_min_len(5).with_soft_max_len(4);
    }

    #[gtest]
    fn test_vec_of_init_respects_min_len() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default()).with_min_len(5);
        let mut rng = get_rng();

        for _ in 0..100 {
            let val = domain.init(&mut rng).unwrap();
            expect_that!(val.len(), ge(5));
        }
    }

    #[gtest]
    fn test_vec_of_init_fixed_len() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default()).with_len(7);
        let mut rng = get_rng();

        for _ in 0..100 {
            let val = domain.init(&mut rng).unwrap();
            expect_that!(val.len(), eq(7));
        }
    }

    #[gtest]
    fn test_vec_of_init_default_max_len() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default());
        let mut rng = get_rng();

        for _ in 0..100 {
            let val = domain.init(&mut rng).unwrap();
            expect_that!(val.len(), le(DEFAULT_MAX_LEN));
        }
    }

    #[gtest]
    fn test_vec_of_mutate_respects_min_len() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default()).with_min_len(3);
        let mut rng = get_rng();

        let mut val = vec![1, 2, 3];
        for _ in 0..100 {
            domain.mutate(&mut val, &mut rng, true).unwrap();
            expect_that!(val.len(), ge(3));
        }
    }

    #[gtest]
    fn test_vec_of_mutate_respects_max_len() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default()).with_max_len(3);
        let mut rng = get_rng();

        let mut val = vec![1, 2, 3];
        for _ in 0..100 {
            domain.mutate(&mut val, &mut rng, false).unwrap();
            expect_that!(val.len(), le(3));
        }
    }

    #[gtest]
    fn test_vec_of_mutate_min_len_validation() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default()).with_min_len(5);
        let mut rng = get_rng();

        let mut val = vec![1, 2, 3]; // Length 3, which is < 5
        let result = domain.mutate(&mut val, &mut rng, false);
        expect_that!(result.is_err(), eq(true));
        let err_msg = format!("{}", result.unwrap_err());
        expect_that!(
            err_msg,
            contains_substring(
                "Length 3 is not between the minimum length 5 and maximum length 5000"
            )
        );
    }

    #[gtest]
    fn test_vec_of_mutate_soft_max_len_behavior() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default()).with_soft_max_len(5);
        let mut rng = get_rng();

        // Valid mutation within bounds
        let mut valid_val = vec![1, 2, 3, 4, 5];
        let valid_result = domain.mutate(&mut valid_val, &mut rng, false);
        expect_that!(valid_result.is_ok(), eq(true));

        // In soft max mode, we DON'T error if we are already over the limit on entry
        let mut over_val = vec![1, 2, 3, 4, 5, 6];
        let result = domain.mutate(&mut over_val, &mut rng, false);
        expect_that!(result.is_ok(), eq(true));
        // But it should not have grown further
        expect_that!(over_val.len(), le(6));
    }

    #[gtest]
    #[should_panic(expected = "Minimum length 6 cannot be greater than the maximum length 5")]
    fn test_vec_of_with_invalid_min_len() {
        VecOf::new(Arbitrary::<u32>::default()).with_max_len(5).with_min_len(6);
    }

    #[gtest]
    #[should_panic(expected = "Maximum length 4 cannot be less than the minimum length 5")]
    fn test_vec_of_with_invalid_max_len() {
        VecOf::new(Arbitrary::<u32>::default()).with_min_len(5).with_max_len(4);
    }

    #[gtest]
    #[should_panic(expected = "Soft maximum length 4 cannot be less than the minimum length 5")]
    fn test_vec_of_with_invalid_soft_max_len() {
        VecOf::new(Arbitrary::<u32>::default()).with_min_len(5).with_soft_max_len(4);
    }

    #[gtest]
    fn test_vec_of_mutate_no_action_at_bounds() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default()).with_len(1);
        let mut rng = get_rng();

        let mut val = vec![100u32];
        for _ in 0..100 {
            // with_len(1) means min=1, max=1.
            // insert/remove should be disabled.
            // mutate inner should still be possible.
            let orig_val = val[0];
            domain.mutate(&mut val, &mut rng, false).unwrap();
            expect_that!(val.len(), eq(1));
            // In this case, since action_count will be 1 (can_change), it MUST call inner.mutate
            // Arbitrary::<u32> mutate should eventually change the value.
            if val[0] != orig_val {
                return;
            }
        }
    }

    #[gtest]
    fn test_vec_of_zero_len() {
        let mut domain = VecOf::new(Arbitrary::<u32>::default()).with_len(0);
        let mut rng = get_rng();

        let val = domain.init(&mut rng).unwrap();
        expect_that!(val, is_empty());

        let mut val = Vec::new();
        domain.mutate(&mut val, &mut rng, false).unwrap();
        expect_that!(val, is_empty());
    }

    #[gtest]
    fn test_vec_of_corpus_to_user_value() {
        let domain = VecOf::new(Arbitrary::<u32>::default());
        let corpus_val = vec![1u32, 2u32, 3u32];
        let user_val = domain.corpus_to_user_value(&corpus_val).unwrap();
        expect_that!(user_val, container_eq(vec![1u32, 2u32, 3u32]));
    }

    #[gtest]
    fn test_vec_of_to_unvalidated_corpus_value_converts_all_elements() {
        let domain = VecOf::new(NonNegativeOnly);
        expect_that!(
            domain.to_unvalidated_corpus_value(vec![1i32, 2, 3]),
            ok(eq(&vec![1u32, 2, 3]))
        );
        expect_that!(domain.to_unvalidated_corpus_value(Vec::<i32>::new()), ok(is_empty()));
    }

    #[gtest]
    fn test_vec_of_to_unvalidated_corpus_value_short_circuits_on_inner_error() {
        let domain = VecOf::new(NonNegativeOnly);
        let mut seed = [1i32, -1, 2].into_iter();
        expect_that!(
            domain.to_unvalidated_corpus_value(seed.by_ref()),
            err(displays_as(contains_substring("Failed to convert -1 to u32")))
        );
        // The element following the failing one must not have been consumed.
        expect_that!(seed.next(), some(eq(2)));
    }

    #[gtest]
    fn test_vec_of_seeding_samples_seeds() {
        let base_domain = VecOf::new(Arbitrary::<i32>::default());
        expect_that!(base_domain.into_corpus_value(vec![10, 20]), ok(eq(&vec![10, 20])));
        expect_that!(base_domain.into_corpus_value(&vec![10, 20]), ok(eq(&vec![10, 20])));
        expect_that!(base_domain.into_corpus_value(&[10, 20][..]), ok(eq(&vec![10, 20])));

        let mut domain = base_domain
            .with_seeds([vec![10, 20]])
            .with_seeds(&[vec![30]])
            .with_seeds([&[35][..]])
            .with_seed_provider(|| vec![vec![40, 50, 60]]);
        let mut rng = get_rng();
        let mut observed = HashSet::new();
        for _ in 0..iterations_to_hit_all(4, 0.5 / 4.0) {
            observed.insert(domain.init(&mut rng).unwrap());
        }
        expect_that!(observed, contains(eq(&vec![10, 20])));
        expect_that!(observed, contains(eq(&vec![30])));
        expect_that!(observed, contains(eq(&vec![35])));
        expect_that!(observed, contains(eq(&vec![40, 50, 60])));
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_vec_of_seed_shorter_than_min_len_panics() {
        let _ = VecOf::new(Arbitrary::<i32>::default()).with_min_len(3).with_seeds([vec![1, 2]]);
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_vec_of_seed_longer_than_max_len_panics() {
        let _ = VecOf::new(Arbitrary::<i32>::default()).with_max_len(2).with_seeds([vec![1, 2, 3]]);
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_vec_of_seed_shorter_than_min_len_with_soft_max_len_panics() {
        let _ = VecOf::new(Arbitrary::<i32>::default())
            .with_min_len(2)
            .with_soft_max_len(4)
            .with_seeds([vec![1]]);
    }

    #[gtest]
    fn test_vec_of_seed_longer_than_soft_max_len_succeeds() {
        let mut domain = VecOf::new(Arbitrary::<i32>::default())
            .with_soft_max_len(2)
            .with_seeds([vec![1, 2, 3, 4]]);
        let mut rng = get_rng();
        let mut observed = HashSet::new();
        for _ in 0..100 {
            observed.insert(domain.init(&mut rng).unwrap());
        }
        expect_that!(observed, contains(eq(&vec![1, 2, 3, 4])));
    }

    #[gtest]
    #[should_panic(expected = "Failed to add seeds")]
    fn test_vec_of_seed_with_invalid_inner_element_panics() {
        let _ = VecOf::new(InRange::new(0i32, 10)).with_seeds([vec![5, 20]]);
    }

    #[gtest]
    #[should_panic(expected = "Failed to retrieve seeds from seed provider")]
    fn test_vec_of_seed_provider_with_invalid_inner_element_panics_on_init() {
        let mut domain =
            VecOf::new(InRange::new(0i32, 10)).with_seed_provider(|| vec![vec![5, 20]]);
        let _ = domain.init(&mut get_rng());
    }

    #[gtest]
    fn test_vec_of_nested_seeding() {
        let mut domain = VecOf::new(VecOf::new(InRange::new(1i32, 5)).with_max_len(2))
            .with_seeds([vec![vec![1, 5], vec![3]]]);
        let mut rng = get_rng();
        let mut observed = HashSet::new();
        for _ in 0..100 {
            observed.insert(domain.init(&mut rng).unwrap());
        }
        expect_that!(observed, contains(eq(&vec![vec![1, 5], vec![3]])));
    }

    #[gtest]
    fn test_vec_of_with_seeded_inner_domain() {
        let mut domain = VecOf::new(InRange::new(1i32, 1_000_000).with_seeds([123_456]))
            .with_len(1)
            .with_seeds([vec![654_321]]);
        let mut rng = get_rng();
        let mut observed = HashSet::new();
        for _ in 0..200 {
            observed.insert(domain.init(&mut rng).unwrap());
        }
        expect_that!(observed, contains(eq(&vec![654_321])));
        expect_that!(observed, contains(eq(&vec![123_456])));
    }
}
