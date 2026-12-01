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

#![deny(clippy::absolute_paths)]
#![deny(unused_imports)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod engine_ffi;

use std::marker::PhantomData;

/// A zero-sized witness token proving that a test is currently executing.
///
/// Some of the methods on FuzzTestDiagnosticSink require that they are called only if the engine is
/// calling `Execute` callback of FuzzTestAdapter, which includes:
///
/// * `emit_finding`
///
/// The methods receiving this type can safely assume that the `Execute` callback is active because
/// the caller ensures this by creating this type.
pub struct ExecuteContext {
    _private: PhantomData<()>,
}

impl ExecuteContext {
    /// Creates a new execution context.
    ///
    /// # Safety
    ///
    /// * The caller must ensure that it is in the `Execute` callback of FuzzTestAdapter.
    pub unsafe fn new() -> Self {
        Self { _private: PhantomData }
    }
}

#[derive(Clone)]
pub struct DiagnosticSink {
    raw: engine_ffi::FuzzTestDiagnosticSink,
}

impl DiagnosticSink {
    /// Creates a safe wrapper from a pointer to `FuzzTestDiagnosticSink`.
    ///
    /// # Safety
    ///
    /// The caller must ensure that:
    /// * `raw` is a non-null, properly aligned pointer to a valid `FuzzTestDiagnosticSink`.
    /// * `(*raw).ctx` is a valid context pointer.
    /// * The sink and its context remain valid for the duration of `DiagnosticSink`'s usage
    ///   (guaranteed by the engine until `FreeCtx` is called on the adapter).
    pub unsafe fn from_raw(raw: *const engine_ffi::FuzzTestDiagnosticSink) -> Self {
        // SAFETY: Caller guarantees `raw` is a valid pointer to `FuzzTestDiagnosticSink`.
        let raw_sink = unsafe { *raw };
        Self { raw: raw_sink }
    }

    /// Emits an unrecoverable error message to the underlying diagnostic sink.
    pub fn emit_error(&self, message: &str) {
        let emit = self.raw.emit_error.expect("EmitError is required by ABI");
        let view = engine_ffi::FuzzTestBytesView::from_bytes(message.as_bytes());
        // SAFETY: The presence of `self` guarantees that the context of the underlying
        // `FuzzTestDiagnosticSink` remains live for the duration of this sink.
        unsafe {
            emit(self.raw.ctx, &view);
        }
    }

    /// Emits a warning message to the underlying diagnostic sink.
    pub fn emit_warning(&self, message: &str) {
        let emit = self.raw.emit_warning.expect("EmitWarning is required by ABI");
        let view = engine_ffi::FuzzTestBytesView::from_bytes(message.as_bytes());
        // SAFETY: The presence of `self` guarantees that the context of the underlying
        // `FuzzTestDiagnosticSink` remains live for the duration of this sink.
        unsafe {
            emit(self.raw.ctx, &view);
        }
    }

    /// Emits a test finding (e.g., a crash or bug) to the underlying diagnostic sink.
    ///
    /// This must only be called during test execution, which is guaranteed by the
    /// [`ExecuteContext`] token.
    pub fn emit_finding(&self, _token: &ExecuteContext, description: &str, signature: &str) {
        let emit = self.raw.emit_finding.expect("EmitFinding is required by ABI");
        let desc_view = engine_ffi::FuzzTestBytesView::from_bytes(description.as_bytes());
        let sig_view = engine_ffi::FuzzTestBytesView::from_bytes(signature.as_bytes());
        // SAFETY: The presence of `self` guarantees that the context of the underlying
        // `FuzzTestDiagnosticSink` remains live for the duration of this sink.
        // The witness `_token` further proves execution is currently within the `Execute` callback.
        unsafe {
            emit(self.raw.ctx, &desc_view, &sig_view);
        }
    }
}

pub struct BytesSink {
    // Safety invariant: `raw.emit` is null, or it may be called on the current thread, one call at
    // a time, with `raw.ctx` and a pointer to a valid `FuzzTestBytesView` for as long as this
    // value is alive, and while this `BytesSink` value is alive, no other caller or handle (for
    // example, another `BytesSink` created from `raw`, or an external/reentrant path) invokes
    // `emit` with `raw.ctx` while a call through this value is in flight. Here a pointer to a
    // valid `FuzzTestBytesView` means that, for the duration of the callback call, the
    // `*const FuzzTestBytesView` pointer is non-null, properly aligned, and valid for reads of an
    // initialized `FuzzTestBytesView`, and either `size == 0` or `data` is non-null, points within
    // a single allocated object to `size <= isize::MAX as usize` initialized bytes, and is valid
    // for reads without concurrent or reentrant mutation during the call. (`BytesSink` is `!Send`
    // and `!Sync` via `*mut FuzzTestBytesSinkCtx`.)
    raw: engine_ffi::FuzzTestBytesSink,
}

impl BytesSink {
    /// Creates a safe wrapper from a pointer to `FuzzTestBytesSink`.
    ///
    /// # Safety
    ///
    /// The caller must ensure that:
    /// * `raw` is non-null, properly aligned, valid for reads of
    ///   `size_of::<engine_ffi::FuzzTestBytesSink>()` bytes, and points to an initialized
    ///   `FuzzTestBytesSink`.
    /// * `(*raw).emit` is null, or it is safe to invoke on the current thread, one call at a time,
    ///   with `(*raw).ctx` and a pointer to a valid `FuzzTestBytesView` for as long as the returned
    ///   `BytesSink` is alive (guaranteed by the engine until the enclosing adapter or
    ///   adapter-manager callback returns, per `centipede/engine_abi.h`), and while the returned
    ///   `BytesSink` value is alive, no other caller or handle (for example, another `BytesSink`
    ///   created from `raw`, or an external/reentrant path) invokes `emit` with `(*raw).ctx` while
    ///   a call through this value is in flight. Here "a pointer to a valid `FuzzTestBytesView`"
    ///   means that, for the duration of the callback call:
    ///   * the `*const FuzzTestBytesView` pointer is non-null, properly aligned, and valid for
    ///     reads of an initialized `FuzzTestBytesView`; and
    ///   * either `size == 0`, or `data` is non-null, points within a single allocated object to
    ///     `size <= isize::MAX as usize` initialized bytes, and is valid for reads without
    ///     concurrent or reentrant mutation during the call.
    pub unsafe fn from_raw(raw: *const engine_ffi::FuzzTestBytesSink) -> Self {
        // SAFETY: By the `# Safety` preconditions, `raw` is non-null, properly aligned, valid for
        // reads of `size_of::<engine_ffi::FuzzTestBytesSink>()` bytes, and points to an
        // initialized `FuzzTestBytesSink` whose `emit` satisfies `BytesSink`'s safety invariant
        // for the lifetime of the returned value.
        let raw_sink = unsafe { *raw };
        Self { raw: raw_sink }
    }

    /// Emits a byte slice to the underlying bytes sink.
    ///
    /// Multiple calls to this function will concatenate the emitted bytes.
    ///
    /// # Safety-usable invariant
    ///
    /// This method does not move out of or replace `*self`.
    pub fn emit(&mut self, bytes: &[u8]) {
        let emit = self.raw.emit.expect("Emit is required by ABI");
        let view = engine_ffi::FuzzTestBytesView::from_bytes(bytes);
        // SAFETY: `emit` is non-null (checked by `.expect(...)`), `self` is borrowed exclusively on
        // the calling thread (`&mut self`, `!Sync`), and `&view` borrows `bytes` as a valid
        // `FuzzTestBytesView` for the duration of the call; by `BytesSink`'s safety invariant,
        // `emit` may be invoked this way with `self.raw.ctx` and `&view`.
        unsafe {
            emit(self.raw.ctx, &view);
        }
    }
}

pub struct InputSink {
    // Safety invariant: `raw.emit` is null, or it may be called on the current thread, one call at
    // a time, with `raw.ctx` and a `FuzzTestInputHandle` for as long as this value is alive, and
    // while this `InputSink` value is alive, no other caller or handle (for example, another
    // `InputSink` created from `raw`, or an external/reentrant path) invokes `emit` with
    // `raw.ctx` while a call through this value is in flight. (`InputSink` is `!Send` and
    // `!Sync` via `*mut FuzzTestInputSinkCtx`.)
    raw: engine_ffi::FuzzTestInputSink,
}

impl InputSink {
    /// Creates a safe wrapper from a pointer to `FuzzTestInputSink`.
    ///
    /// # Safety
    ///
    /// The caller must ensure that:
    /// * `raw` is non-null, properly aligned, valid for reads of
    ///   `size_of::<engine_ffi::FuzzTestInputSink>()` bytes, and points to an initialized
    ///   `FuzzTestInputSink`.
    /// * `(*raw).emit` is null, or it is safe to invoke on the current thread, one call at a time,
    ///   with `(*raw).ctx` and a `FuzzTestInputHandle` for as long as the returned `InputSink` is
    ///   alive (guaranteed by the engine until the enclosing adapter callback returns, per
    ///   `centipede/engine_abi.h`), and while the returned `InputSink` value is alive, no other
    ///   caller or handle (for example, another `InputSink` created from `raw`, or an
    ///   external/reentrant path) invokes `emit` with `(*raw).ctx` while a call through this value
    ///   is in flight.
    pub unsafe fn from_raw(raw: *const engine_ffi::FuzzTestInputSink) -> Self {
        // SAFETY: By the `# Safety` preconditions, `raw` is non-null, properly aligned, valid for
        // reads of `size_of::<engine_ffi::FuzzTestInputSink>()` bytes, and points to an
        // initialized `FuzzTestInputSink` whose `emit` satisfies `InputSink`'s safety invariant
        // for the lifetime of the returned value.
        let raw_sink = unsafe { *raw };
        Self { raw: raw_sink }
    }

    /// Emits a test input handle to the underlying input sink.
    ///
    /// This function transfers ownership of the input represented by the handle
    /// to the engine. The engine is responsible for freeing it.
    ///
    /// # Safety-usable invariant
    ///
    /// This method does not move out of or replace `*self`.
    pub fn emit(&mut self, input: engine_ffi::FuzzTestInputHandle) {
        let emit = self.raw.emit.expect("Emit is required by ABI");
        // SAFETY: `emit` is non-null (checked by `.expect(...)`), and `self` is borrowed
        // exclusively on the calling thread (`&mut self`, `!Sync`); by `InputSink`'s safety
        // invariant, `emit` may be invoked this way with `self.raw.ctx` and `input`.
        unsafe {
            emit(self.raw.ctx, input);
        }
    }
}

#[repr(transparent)]
pub struct FeedbackSink {
    // Safety invariant: `raw.emit_coverage_features` is null, or it may be called on the current
    // thread, one call at a time, with `raw.ctx` and a pointer to a valid `FuzzTestUint64sView`
    // for as long as this value is alive, and while this `FeedbackSink` value is alive, no other
    // caller or handle (for example, another `FeedbackSink` created from `raw`, or an
    // external/reentrant path) invokes `emit_coverage_features` with `raw.ctx` while a call
    // through this value is in flight. Here a pointer to a valid `FuzzTestUint64sView` means
    // that, for the duration of the callback call, the `*const FuzzTestUint64sView` pointer is
    // non-null, properly aligned, and valid for reads of an initialized `FuzzTestUint64sView`, and
    // either `size == 0` or `data` is non-null, aligned for `u64`, points within a single
    // allocated object to `size` initialized `u64` elements with `size * size_of::<u64>() <=
    // isize::MAX as usize`, and is valid for reads without concurrent or reentrant mutation during
    // the call. (`FeedbackSink` is `!Send` and `!Sync` via `*mut FuzzTestFeedbackSinkCtx`.)
    raw: engine_ffi::FuzzTestFeedbackSink,
}

impl FeedbackSink {
    /// Creates a safe wrapper from a pointer to `FuzzTestFeedbackSink`.
    ///
    /// # Safety
    ///
    /// The caller must ensure that:
    /// * `raw` is non-null, properly aligned, valid for reads of
    ///   `size_of::<engine_ffi::FuzzTestFeedbackSink>()` bytes, and points to an initialized
    ///   `FuzzTestFeedbackSink`.
    /// * `(*raw).emit_coverage_features` is null, or it is safe to invoke on the current thread,
    ///   one call at a time, with `(*raw).ctx` and a pointer to a valid `FuzzTestUint64sView` for
    ///   as long as the returned `FeedbackSink` is alive (guaranteed by the engine until the
    ///   `Execute` callback returns), and while the returned `FeedbackSink` value is alive, no
    ///   other caller or handle (for example, another `FeedbackSink` created from `raw`, or an
    ///   external/reentrant path) invokes `emit_coverage_features` with `(*raw).ctx` while a call
    ///   through this value is in flight. Here "a pointer to a valid `FuzzTestUint64sView`" means
    ///   that, for the duration of the callback call:
    ///   * the `*const FuzzTestUint64sView` pointer is non-null, properly aligned, and valid for
    ///     reads of an initialized `FuzzTestUint64sView`; and
    ///   * either `size == 0`, or `data` is non-null, aligned for `u64`, points within a single
    ///     allocated object to `size` initialized `u64` elements with `size * size_of::<u64>() <=
    ///     isize::MAX as usize`, and is valid for reads without concurrent or reentrant mutation
    ///     during the call.
    pub unsafe fn from_raw(raw: *const engine_ffi::FuzzTestFeedbackSink) -> Self {
        // SAFETY: By the `# Safety` preconditions, `raw` is non-null, properly aligned, valid for
        // reads of `size_of::<engine_ffi::FuzzTestFeedbackSink>()` bytes, and points to an
        // initialized `FuzzTestFeedbackSink` whose `emit_coverage_features` satisfies
        // `FeedbackSink`'s safety invariant for the lifetime of the returned value.
        let raw_sink = unsafe { *raw };
        Self { raw: raw_sink }
    }

    /// Returns whether the underlying sink provides an `EmitCoverageFeatures` callback.
    ///
    /// # Safety-usable invariant
    ///
    /// If this returns `true`, then `self`'s `EmitCoverageFeatures` callback remains set for the
    /// rest of `self`'s lifetime, and while `self` remains exclusively borrowed (`&mut
    /// FeedbackSink`), foreign code given `&FeedbackSink` as a `const FuzzTestFeedbackSink*`
    /// (layout-compatible by `#[repr(transparent)]`, and only read through `const*` by foreign
    /// code) may call `EmitCoverageFeatures` on the calling thread, one call at a time, with its
    /// `ctx` and a pointer to a valid `FuzzTestUint64sView` (as defined on
    /// [`FeedbackSink::from_raw`]).
    pub fn has_emit_coverage_features(&self) -> bool {
        self.raw.emit_coverage_features.is_some()
    }

    /// Emits execution coverage features to the underlying feedback sink.
    ///
    /// # Safety-usable invariant
    ///
    /// This method does not move out of or replace `*self`.
    pub fn emit_coverage_features(&mut self, features: &[u64]) {
        let emit =
            self.raw.emit_coverage_features.expect("EmitCoverageFeatures is required by ABI");
        let view = engine_ffi::FuzzTestUint64sView::from_slice(features);
        // SAFETY: `emit` is non-null (checked by `.expect(...)`), `self` is borrowed exclusively on
        // the calling thread (`&mut self`, `!Sync`), and `&view` borrows `features` as a valid
        // `FuzzTestUint64sView` for the duration of the call; by `FeedbackSink`'s safety
        // invariant, `emit` may be invoked this way with `self.raw.ctx` and `&view`.
        unsafe {
            emit(self.raw.ctx, &view);
        }
    }
}

/// Information describing a coverage feature domain.
///
/// This is a high-level  wrapper for [`engine_ffi::FuzzTestCoverageDomain`],
/// which is the Rust representation of the C struct `FuzzTestCoverageDomain`
/// defined in `engine_abi.h` (the source of truth for the ABI).
///
/// Unlike the FFI representation which uses [`engine_ffi::FuzzTestBytesView`],
/// this type uses Rust slices (`&[u8]`) for safety and convenience. It can be
/// converted to the FFI representation using `From`/`Into`.
///
/// A coverage domain represents a logically independent feature namespace registered in
/// `CoverageDomainRegistry`. FuzzTest packs 64-bit coverage features into three parts:
/// * Bits 63..59 (5 bits): 5-bit domain ID (`domain_id`, up to 32 domains).
/// * Bits 58..32 (27 bits): Feature ID within the domain (`feature_id_bit_size` <= 27).
/// * Bits 31..0 (32 bits): Feature counter value (`counter_bit_size` <= 32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoverageDomain<'a> {
    /// 5-bit unique domain identifier (must be < 32).
    pub domain_id: u8,
    /// Human-readable name of the domain for logging and debugging.
    pub name: &'a str,
    /// Number of bits used for feature IDs in this domain (must be <= 27).
    pub feature_id_bit_size: u8,
    /// Number of bits used for feature counter values in this domain (must be <= 32).
    pub counter_bit_size: u8,
}

impl<'a> From<CoverageDomain<'a>> for engine_ffi::FuzzTestCoverageDomain {
    fn from(domain: CoverageDomain<'a>) -> Self {
        Self {
            domain_id: domain.domain_id,
            name: engine_ffi::FuzzTestBytesView::from_bytes(domain.name.as_bytes()),
            feature_id_bit_size: domain.feature_id_bit_size,
            counter_bit_size: domain.counter_bit_size,
        }
    }
}

#[repr(transparent)]
pub struct CoverageDomainRegistry {
    // Safety invariant: `raw.register` is null, or it may be called on the current thread, one
    // call at a time, with `raw.ctx` and a pointer to a valid `FuzzTestCoverageDomain` for as long
    // as this value is alive, and while this `CoverageDomainRegistry` value is alive, no other
    // caller or handle (for example, another `CoverageDomainRegistry` created from `raw`, or an
    // external/reentrant path) invokes `register` with `raw.ctx` while a call through this value
    // is in flight. Here a pointer to a valid `FuzzTestCoverageDomain` means that, for the
    // duration of the callback call:
    // * the `*const FuzzTestCoverageDomain` pointer is non-null, properly aligned, and valid for
    //   reads of an initialized `FuzzTestCoverageDomain`;
    // * its `name: FuzzTestBytesView` has either `size == 0`, or `data` non-null and pointing
    //   within a single allocated object to `size <= isize::MAX as usize` initialized bytes valid
    //   for reads without concurrent or reentrant mutation during the call; and
    // * `domain_id < 32`, `feature_id_bit_size <= 27`, and `counter_bit_size <= 32`.
    // (`CoverageDomainRegistry` is `!Send` and `!Sync` via `*mut FuzzTestDomainRegistryCtx`.)
    raw: engine_ffi::FuzzTestCoverageDomainRegistry,
}

impl CoverageDomainRegistry {
    /// Creates a safe wrapper from a pointer to `FuzzTestCoverageDomainRegistry`.
    ///
    /// # Safety
    ///
    /// The caller must ensure that:
    /// * `raw` is non-null, properly aligned, valid for reads of
    ///   `size_of::<engine_ffi::FuzzTestCoverageDomainRegistry>()` bytes, and points to an
    ///   initialized `FuzzTestCoverageDomainRegistry`.
    /// * `(*raw).register` is null, or it is safe to invoke on the current thread, one call at a
    ///   time, with `(*raw).ctx` and a pointer to a valid `FuzzTestCoverageDomain` for as long as
    ///   the returned `CoverageDomainRegistry` is alive (guaranteed by the engine until the
    ///   `SetUpCoverageDomains` callback returns), and while the returned `CoverageDomainRegistry`
    ///   value is alive, no other caller or handle (for example, another `CoverageDomainRegistry`
    ///   created from `raw`, or an external/reentrant path) invokes `register` with `(*raw).ctx`
    ///   while a call through this value is in flight. Here "a pointer to a valid
    ///   `FuzzTestCoverageDomain`" means that, for the duration of the callback call:
    ///   * the `*const FuzzTestCoverageDomain` pointer is non-null, properly aligned, and valid for
    ///     reads of an initialized `FuzzTestCoverageDomain`;
    ///   * its `name: FuzzTestBytesView` has either `size == 0`, or `data` non-null and pointing
    ///     within a single allocated object to `size <= isize::MAX as usize` initialized bytes
    ///     valid for reads without concurrent or reentrant mutation during the call; and
    ///   * `domain_id < 32`, `feature_id_bit_size <= 27`, and `counter_bit_size <= 32`.
    pub unsafe fn from_raw(raw: *const engine_ffi::FuzzTestCoverageDomainRegistry) -> Self {
        // SAFETY: By the `# Safety` preconditions, `raw` is non-null, properly aligned, valid for
        // reads of `size_of::<engine_ffi::FuzzTestCoverageDomainRegistry>()` bytes, and points to
        // an initialized `FuzzTestCoverageDomainRegistry` whose `register` satisfies
        // `CoverageDomainRegistry`'s safety invariant for the lifetime of the returned value.
        let raw_registry = unsafe { *raw };
        Self { raw: raw_registry }
    }

    /// Returns whether the underlying registry provides a `Register` callback.
    ///
    /// # Safety-usable invariant
    ///
    /// If this returns `true`, then `self`'s `Register` callback remains set for the rest of
    /// `self`'s lifetime, and while `self` remains exclusively borrowed (`&mut
    /// CoverageDomainRegistry`), foreign code given `&CoverageDomainRegistry` as a `const
    /// FuzzTestCoverageDomainRegistry*` (layout-compatible by `#[repr(transparent)]`, and only
    /// read through `const*` by foreign code) may call `Register` on the calling thread, one call
    /// at a time, with its `ctx` and a pointer to a valid `FuzzTestCoverageDomain` (as defined on
    /// [`CoverageDomainRegistry::from_raw`]).
    pub fn has_register(&self) -> bool {
        self.raw.register.is_some()
    }
}
