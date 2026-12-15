// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Incremental differential fuzzing: `fuzztest::RecordOrDiff()`.
//
// Call `RecordOrDiff(value, label)` in a FUZZ_TEST body to record observable
// outputs of the code under test. Replaying the corpus with
//
//   --fuzztest_record=<test|*> --fuzztest_corpus_database=<db>
//   --fuzztest_workdir_root=<abs dir>
//
// stores a baseline under <workdir_root>/<binary_id>/input-metadata/<test>/.
// Replaying a changed version with `--fuzztest_diff=<test|*>` (and optional
// `--fuzztest_duration=<duration>`) compares every recorded value with the
// baseline and fails with a diff and the input counterexample if any differs.
//
// Labels are the keys: they must be unique within one input execution (a
// duplicate label is a test failure), and calls are matched by label, so the
// call order does not matter. An unlabeled call uses the label "".
//
// Outside `--fuzztest_record` / `--fuzztest_diff` (normal fuzzing, unit-test
// runs, plain replay), `RecordOrDiff` is a no-op: it returns after one relaxed
// atomic load.

#ifndef FUZZTEST_FUZZTEST_RECORD_OR_DIFF_H_
#define FUZZTEST_FUZZTEST_RECORD_OR_DIFF_H_

#include <array>
#include <cmath>
#include <cstddef>
#include <functional>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>

#include "absl/base/optimization.h"
#include "absl/cleanup/cleanup.h"
#include "absl/functional/function_ref.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "./fuzztest/domain_core.h"
#include "./fuzztest/internal/domains/container_of_impl.h"
#include "./fuzztest/internal/meta.h"
#include "./fuzztest/internal/printer.h"
#include "./fuzztest/internal/runtime.h"
#include "./fuzztest/internal/serialization.h"
#include "./fuzztest/internal/type_support.h"

namespace fuzztest {

// Options common to all overloads.
template <typename T>
struct RecordOrDiffOptions {
  // The key of the recorded value. Must be unique within one input execution
  // (a duplicate label is reported as a test failure). Unlabeled calls use "".
  // Build unique labels in loops, e.g. absl::StrCat("item/", i).
  std::string label = "";
  // Optional equality. Returns true iff `expected` and `actual` are equivalent.
  // If unset, operator== is used (NaN==NaN for top-level floating point).
  // REQUIRED when T has no value-based operator== (e.g. protos, raw/smart
  // pointers, or containers of them); otherwise the first call in record or
  // diff mode reports an error.
  std::function<bool(const T& expected, const T& actual)> comparator = nullptr;
  // Optional printer used in mismatch reports. If unset, ProtobufPrinter (for
  // protobufs), absl::Status::ToString with payloads (for absl::Status), the
  // Arbitrary<T>() domain printer, or (for the codec overload) an escaped byte
  // dump is used.
  std::function<std::string(const T&)> printer = nullptr;
};

// Serialization adapter for types without Arbitrary<T>() support or for
// cross-language byte compatibility. Both closures are required.
template <typename T>
struct DiffCodec {
  std::function<std::string(const T&)> serializer;
  std::function<std::optional<T>(std::string_view)> deserializer;
};

namespace internal {

// Non-template helpers, defined in record_or_diff.cc. None of them does any
// file I/O; the baseline is stored by the engine as opaque input metadata.

// Reports the duplicate `label` usage error.
void ReportRecordOrDiffDuplicateLabel(absl::string_view label);
// Reports that `type_name` has no operator== and no comparator was given.
void ReportRecordOrDiffMissingComparator(absl::string_view type_name,
                                         bool is_proto);
// Reports that the value of `label` could not be serialized.
void ReportRecordOrDiffSerializationFailure(absl::string_view label);
// Reports a DiffCodec without serializer or deserializer.
void ReportRecordOrDiffInvalidCodec(absl::string_view label);
// Returns `bytes` C-escaped, for printing serialized values.
std::string EscapeRecordOrDiffBytes(absl::string_view bytes);
// Deterministic serialization/deserialization/printing of `absl::Status`
// preserving code, message, and payloads.
std::string SerializeStatusForDiff(const absl::Status& status);
std::optional<absl::Status> DeserializeStatusForDiff(absl::string_view bytes);
std::string PrintStatusForDiff(const absl::Status& status);

template <typename T, typename = void>
struct HasRawEqualityOperator : std::false_type {};
template <typename T>
struct HasRawEqualityOperator<
    T, std::void_t<decltype(static_cast<bool>(std::declval<const T&>() ==
                                              std::declval<const T&>()))>>
    : std::true_type {};

template <typename T, typename = void>
struct HasTupleSize : std::false_type {};
template <typename T>
struct HasTupleSize<T, std::void_t<decltype(std::tuple_size<T>::value)>>
    : std::true_type {};

template <typename T, typename = void>
struct HasContainerValueType : std::false_type {};
template <typename T>
struct HasContainerValueType<
    T, std::void_t<typename T::value_type,
                   decltype(std::begin(std::declval<const T&>())),
                   decltype(std::end(std::declval<const T&>()))>>
    : std::bool_constant<
          !std::is_same_v<std::remove_cv_t<typename T::value_type>, T>> {};

template <typename T>
struct IsDiffEqualityComparable;

template <typename T, size_t... Is>
constexpr bool TupleElementsDiffEqualityComparable(std::index_sequence<Is...>) {
  return (IsDiffEqualityComparable<std::tuple_element_t<Is, T>>::value && ...);
}

// Standard containers and wrappers (e.g. `std::vector`, `std::optional`,
// `std::pair`, `std::array`, `absl::StatusOr`) often declare an unconstrained
// `operator==` whose body only fails to compile when instantiated on
// non-equality-comparable element types. Smart and raw pointers declare
// address-based `operator==`, which would always mismatch freshly deserialized
// non-null objects. Recurse into element types and exclude pointer-like types
// so `DefaultDiffEquals` is never instantiated on them and a custom
// `options.comparator` is required and compiles cleanly.
template <typename T>
struct IsDiffEqualityComparableImpl {
  static constexpr bool value = []() {
    if constexpr (std::is_pointer_v<T> || is_smart_pointer_v<T>) {
      return false;
    } else if constexpr (!HasRawEqualityOperator<T>::value) {
      return false;
    } else if constexpr (HasTupleSize<T>::value) {
      return TupleElementsDiffEqualityComparable<T>(
          std::make_index_sequence<std::tuple_size<T>::value>{});
    } else if constexpr (HasContainerValueType<T>::value) {
      return IsDiffEqualityComparable<typename T::value_type>::value;
    } else {
      return true;
    }
  }();
};

template <typename T, size_t N>
struct IsDiffEqualityComparableImpl<std::array<T, N>>
    : IsDiffEqualityComparable<T> {};

template <typename T>
struct IsDiffEqualityComparableImpl<std::optional<T>>
    : IsDiffEqualityComparable<T> {};

template <typename T>
struct IsDiffEqualityComparableImpl<absl::StatusOr<T>>
    : IsDiffEqualityComparable<T> {};

template <typename... Ts>
struct IsDiffEqualityComparableImpl<std::variant<Ts...>>
    : std::conjunction<IsDiffEqualityComparable<Ts>...> {};

template <typename T>
struct IsDiffEqualityComparable
    : std::bool_constant<IsDiffEqualityComparableImpl<
          std::remove_cv_t<std::remove_reference_t<T>>>::value> {};

template <typename T>
bool DefaultDiffEquals(const T& expected, const T& actual) {
  if constexpr (std::is_floating_point_v<T>) {
    return expected == actual || (std::isnan(expected) && std::isnan(actual));
  } else if constexpr (IsDiffEqualityComparable<T>::value) {
    return expected == actual;
  } else {
    return false;  // Unreachable: a comparator is required.
  }
}

template <typename T>
std::optional<std::string> DefaultDiffSerializeProtobuf(const T& value) {
  std::string out;
  if (!value.SerializePartialToString(&out)) return std::nullopt;
  return out;
}

// Default serialization:
// - Top-level C++ enums by underlying integer value.
// - Protobufs by deterministic partial wire serialization (preserving unknown
//   fields, non-UTF-8 proto2 strings, unrecognized open proto3 enums, and
//   missing required fields).
// - `absl::Status` by code, message, and payloads.
// - Everything else via `Arbitrary<T>()`.
// Note: nested C++ enums (inside structs/containers) go through
// `Arbitrary<T>()`
// (`ElementOfImpl`), which only discovers enumerators in `[-128, 127]` and
// serializes by enumerator index, so adding or reordering enumerators can shift
// decoded baseline values.
template <typename T>
std::optional<std::string> DefaultDiffSerialize(const T& value) {
  if constexpr (std::is_enum_v<T>) {
    return SerializeIRObject(IRObject(value));
  } else if constexpr (is_protocol_buffer_v<T>) {
    return DefaultDiffSerializeProtobuf(value);
  } else if constexpr (std::is_same_v<T, absl::Status>) {
    return SerializeStatusForDiff(value);
  } else {
    auto domain = Arbitrary<T>();
    auto corpus = domain.FromValue(value);
    if (!corpus.has_value()) return std::nullopt;
    return SerializeIRObject(domain.SerializeCorpus(*corpus));
  }
}

// Decodes `bytes` and invokes `consume(expected)` while keeping the backing
// `corpus_type` alive on the stack. This avoids dangling views when `T` borrows
// from its domain corpus (e.g. `std::string_view` or `absl::string_view`).
template <typename T>
bool DefaultDiffWithDeserialized(absl::string_view bytes,
                                 absl::FunctionRef<void(const T&)> consume) {
  if constexpr (is_protocol_buffer_v<T>) {
    T expected;
    if (!expected.ParsePartialFromString(bytes)) return false;
    consume(expected);
    return true;
  } else if constexpr (std::is_same_v<T, absl::Status>) {
    const std::optional<absl::Status> expected =
        DeserializeStatusForDiff(bytes);
    if (!expected.has_value()) return false;
    consume(*expected);
    return true;
  } else {
    const std::optional<IRObject> obj = ParseIRObject(bytes);
    if (!obj.has_value()) return false;
    if constexpr (std::is_enum_v<T>) {
      const std::optional<T> expected = obj->GetScalar<T>();
      if (!expected.has_value()) return false;
      consume(*expected);
      return true;
    } else {
      auto domain = Arbitrary<T>();
      const auto corpus = domain.ParseCorpus(*obj);
      if (!corpus.has_value()) {
        return false;
      }
      // Validate domain constraints (e.g., `ElementOfImpl`, `InRangeImpl`,
      // `absl::Duration` tick bounds) while bypassing
      // `kDefaultContainerMaxSize` so recorded containers/strings > 5000
      // elements still round-trip.
      bool& skip_max_size =
          internal::SkipContainerMaxSizeValidationForCurrentThread();
      const bool prev_skip_max_size = skip_max_size;
      skip_max_size = true;
      const absl::Cleanup restore_skip_max_size = [&skip_max_size,
                                                   prev_skip_max_size] {
        skip_max_size = prev_skip_max_size;
      };
      if (!domain.ValidateCorpusValue(*corpus).ok()) {
        return false;
      }
      const T expected = domain.GetValue(*corpus);
      consume(expected);
      return true;
    }
  }
}

template <typename T>
std::string DefaultDiffPrint(const T& value) {
  if constexpr (std::is_enum_v<T>) {
    return absl::StrCat(GetTypeName<T>(), "(",
                        +static_cast<std::underlying_type_t<T>>(value), ")");
  } else if constexpr (is_protocol_buffer_v<T>) {
    std::string out;
    ProtobufPrinter{}.PrintUserValue(
        value, &out, domain_implementor::PrintMode::kHumanReadable);
    return out;
  } else if constexpr (std::is_same_v<T, absl::Status>) {
    return PrintStatusForDiff(value);
  } else {
    auto domain = Arbitrary<T>();
    auto corpus = domain.FromValue(value);
    if (!corpus.has_value()) return "<unprintable value>";
    std::string out;
    domain_implementor::PrintValue(
        domain, *corpus, &out, domain_implementor::PrintMode::kHumanReadable);
    return out;
  }
}

// The shared implementation of the overloads. REQUIRES: diff mode is active.
template <typename T>
void RecordOrDiffImpl(
    const T& value, const RecordOrDiffOptions<T>& options,
    absl::FunctionRef<std::optional<std::string>(const T&)> serialize,
    absl::FunctionRef<bool(absl::string_view,
                           absl::FunctionRef<void(const T&)>)>
        with_deserialized,
    absl::FunctionRef<std::string(const T&)> default_print) {
  Runtime& runtime = Runtime::instance();
  const std::string& label = options.label;
  const Runtime::DiffCallDisposition disposition = runtime.BeginDiffCall(label);
  if (disposition.kind == Runtime::DiffCallDisposition::Kind::kSkip) {
    return;
  }
  if (disposition.kind == Runtime::DiffCallDisposition::Kind::kDuplicateLabel) {
    ReportRecordOrDiffDuplicateLabel(label);
    return;
  }
  if constexpr (!IsDiffEqualityComparable<T>::value) {
    if (!options.comparator) {
      ReportRecordOrDiffMissingComparator(GetTypeName<T>(),
                                          is_protocol_buffer_v<T>);
      return;
    }
  }
  const auto print = [&](const T& v) {
    return options.printer ? options.printer(v) : default_print(v);
  };
  if (disposition.kind == Runtime::DiffCallDisposition::Kind::kRecord) {
    std::optional<std::string> payload = serialize(value);
    if (!payload.has_value()) {
      ReportRecordOrDiffSerializationFailure(label);
      return;
    }
    runtime.AppendDiffRecord(label, *std::move(payload));
    return;
  }
  if (disposition.kind ==
      Runtime::DiffCallDisposition::Kind::kValidateNoBaseline) {
    return;
  }
  if (!disposition.expected_payload.has_value()) {
    runtime.AddDiffMismatch(
        label, absl::StrCat("new output \"", label, "\" not in baseline"),
        "<no output>", print(value));
    return;
  }
  const bool decoded =
      with_deserialized(*disposition.expected_payload, [&](const T& expected) {
        const bool equal = options.comparator
                               ? options.comparator(expected, value)
                               : DefaultDiffEquals(expected, value);
        if (!equal) {
          runtime.AddDiffMismatch(label, "value differs", print(expected),
                                  print(value));
        }
      });
  if (!decoded) {
    runtime.AddDiffMismatch(
        label, "cannot decode baseline value",
        absl::StrCat("<undecodable: ", disposition.expected_payload->size(),
                     " bytes>"),
        print(value));
  }
}

}  // namespace internal

// Records `value` (record mode) or compares it with the baseline (validate
// mode), keyed by `options.label`. Serializes top-level C++ enums by underlying
// value, protobufs via deterministic partial wire format, `absl::Status` with
// payloads, and everything else via `Arbitrary<T>()`.
//
// Note: nested C++ enums (e.g. inside structs or containers) go through
// `Arbitrary<T>()` (`ElementOfImpl`), which only discovers enumerators in
// `[-128, 127]` and serializes by enumerator index (adding or reordering
// enumerators can shift decoded baseline values).
//
// Note: omit the second argument instead of passing `{}`; `RecordOrDiff(v, {})`
// is ambiguous between the overloads. Pass `RecordOrDiff(v, "x")`, construct
// `RecordOrDiffOptions<T>`, or (in C++20+) use `RecordOrDiff(v, {.label =
// "x"})`.
template <typename T>
void RecordOrDiff(const T& value, const RecordOrDiffOptions<T>& options = {}) {
  if (ABSL_PREDICT_TRUE(!internal::Runtime::instance().diff_active())) return;
  internal::RecordOrDiffImpl<T>(
      value, options,
      [](const T& v) { return internal::DefaultDiffSerialize<T>(v); },
      [](absl::string_view bytes, absl::FunctionRef<void(const T&)> consume) {
        return internal::DefaultDiffWithDeserialized<T>(bytes, consume);
      },
      [](const T& v) { return internal::DefaultDiffPrint<T>(v); });
}

// Convenience: label only.
template <typename T>
void RecordOrDiff(const T& value, absl::string_view label) {
  if (ABSL_PREDICT_TRUE(!internal::Runtime::instance().diff_active())) return;
  RecordOrDiffOptions<T> options;
  options.label = std::string(label);
  RecordOrDiff(value, options);
}

// Custom codec: never instantiates Arbitrary<T>().
// Note: omit the third argument instead of passing `{}`; `RecordOrDiff(v, c,
// {})` is ambiguous between the options and label overloads.
template <typename T>
void RecordOrDiff(const T& value, const DiffCodec<T>& codec,
                  const RecordOrDiffOptions<T>& options = {}) {
  if (ABSL_PREDICT_TRUE(!internal::Runtime::instance().diff_active())) return;
  if (!codec.serializer || !codec.deserializer) {
    if (!internal::Runtime::instance().ShouldSkipDiffCall()) {
      internal::ReportRecordOrDiffInvalidCodec(options.label);
    }
    return;
  }
  internal::RecordOrDiffImpl<T>(
      value, options,
      [&codec](const T& v) -> std::optional<std::string> {
        return codec.serializer(v);
      },
      [&codec](absl::string_view bytes,
               absl::FunctionRef<void(const T&)> consume) {
        const std::optional<T> expected =
            codec.deserializer(std::string_view(bytes.data(), bytes.size()));
        if (!expected.has_value()) return false;
        consume(*expected);
        return true;
      },
      [&codec](const T& v) {
        return internal::EscapeRecordOrDiffBytes(codec.serializer(v));
      });
}

// Custom codec convenience: label only (C++17-friendly without designated
// initializers).
template <typename T>
void RecordOrDiff(const T& value, const DiffCodec<T>& codec,
                  absl::string_view label) {
  if (ABSL_PREDICT_TRUE(!internal::Runtime::instance().diff_active())) return;
  RecordOrDiffOptions<T> options;
  options.label = std::string(label);
  RecordOrDiff(value, codec, options);
}

}  // namespace fuzztest

#endif  // FUZZTEST_FUZZTEST_RECORD_OR_DIFF_H_
