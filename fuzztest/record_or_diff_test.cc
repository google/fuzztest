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

#include "./fuzztest/record_or_diff.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/cleanup/cleanup.h"
#include "absl/functional/function_ref.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/time/time.h"
#include "./fuzztest/domain_core.h"
#include "./fuzztest/internal/configuration.h"
#include "./fuzztest/internal/meta.h"
#include "./fuzztest/internal/runtime.h"
#include "./fuzztest/internal/serialization.h"
#include "./fuzztest/internal/test_protobuf.pb.h"
#include "google/protobuf/unknown_field_set.h"
#include "google/protobuf/util/message_differencer.h"

namespace fuzztest {
namespace {

using ::fuzztest::internal::DecodeDiffRecordContainer;
using ::fuzztest::internal::DiffMode;
using ::fuzztest::internal::DiffRecord;
using ::fuzztest::internal::EncodeDiffRecordContainer;
using ::fuzztest::internal::Runtime;
using ::testing::ElementsAre;
using ::testing::HasSubstr;
using ::testing::Not;
using ::testing::Optional;
using ::testing::StartsWith;

struct Quote {
  int64_t total_cents;
  int discount_pct;
  friend bool operator==(const Quote& a, const Quote& b) {
    return a.total_cents == b.total_cents && a.discount_pct == b.discount_pct;
  }
};

// An aggregate without operator==.
struct NoEq {
  int x;
};

// Minimal fake satisfying `internal::is_protocol_buffer_v<FakeProto>` without
// pulling in full protobuf runtime dependencies.
struct FakeProto {
  struct Field {};
  struct Descriptor {
    const Field* field(int) const { return nullptr; }
  };
  struct Reflection {
    bool HasField(const FakeProto&, const Field*) const { return false; }
  };
  using Message = FakeProto;
  const Descriptor* GetDescriptor() const { return nullptr; }
  const Reflection* GetReflection() const { return nullptr; }
};

// A non-aggregate class that `Arbitrary<T>()` cannot handle.
class Opaque {
 public:
  explicit Opaque(int v) : v_(v) {}
  int v() const { return v_; }
  friend bool operator==(const Opaque& a, const Opaque& b) {
    return a.v_ == b.v_;
  }

 private:
  int v_;
};

enum class Color : int16_t { kRed = 7, kBlue = -3 };

DiffCodec<Opaque> OpaqueCodec() {
  DiffCodec<Opaque> codec;
  codec.serializer = [](const Opaque& o) { return absl::StrCat("v=", o.v()); };
  codec.deserializer = [](std::string_view s) -> std::optional<Opaque> {
    int v;
    if (s.size() < 2 || s.substr(0, 2) != "v=" ||
        !absl::SimpleAtoi(s.substr(2), &v)) {
      return std::nullopt;
    }
    return Opaque(v);
  };
  return codec;
}

template <typename T>
std::optional<T> RoundTripDefaultDeserialize(absl::string_view bytes) {
  std::optional<T> decoded;
  if (!internal::DefaultDiffWithDeserialized<T>(
          bytes, [&](const T& v) { decoded = v; })) {
    return std::nullopt;
  }
  return decoded;
}

class RecordOrDiffTest : public ::testing::Test {
 protected:
  struct DiffRun {
    std::optional<std::string> container;
    std::optional<std::string> crash_type;
    std::optional<std::string> crash_signature;
    std::string stderr_output;
  };

  void TearDown() override {
    runtime().DisableDiffMode();
    runtime().ResetCrashType();
    runtime().SetExternalFailureDetected(false);
    runtime().SetSkippingRequested(false);
  }

  static Runtime& runtime() { return Runtime::instance(); }

  DiffRun RunDiffInput(DiffMode mode,
                       std::optional<std::string> expected_container,
                       absl::FunctionRef<void()> body, bool unparsable) {
    DiffRun run;
    runtime().ResetCrashType();
    runtime().SetExternalFailureDetected(false);
    runtime().SetSkippingRequested(false);
    runtime().EnableDiffMode(mode);
    runtime().BeginDiffInput(std::move(expected_container), unparsable);
    ::testing::internal::CaptureStderr();
    body();
    runtime().CheckDiffRecordsAtInputEnd();
    run.stderr_output = ::testing::internal::GetCapturedStderr();
    run.crash_type = runtime().crash_type();
    run.crash_signature = runtime().crash_signature();
    run.container = runtime().TakeRecordedDiffContainer();
    runtime().DisableDiffMode();
    runtime().ResetCrashType();
    runtime().SetExternalFailureDetected(false);
    runtime().SetSkippingRequested(false);
    return run;
  }

  // Runs `body` as one input in record mode and returns the run outcome.
  DiffRun RecordOutcome(absl::FunctionRef<void()> body,
                        bool unparsable = false) {
    return RunDiffInput(DiffMode::kRecord, std::nullopt, body, unparsable);
  }

  std::string Record(absl::FunctionRef<void()> body, bool unparsable = false) {
    DiffRun run = RecordOutcome(body, unparsable);
    EXPECT_EQ(run.crash_type, std::nullopt);
    EXPECT_TRUE(run.container.has_value());
    return run.container.value_or("");
  }

  // Runs `body` as one input in validate mode against `container` and returns
  // the run outcome.
  DiffRun ValidateOutcome(std::optional<std::string> container,
                          absl::FunctionRef<void()> body,
                          bool unparsable = false) {
    return RunDiffInput(DiffMode::kValidate, std::move(container), body,
                        unparsable);
  }

  static int CountOccurrences(std::string_view haystack,
                              std::string_view needle) {
    int count = 0;
    for (size_t pos = haystack.find(needle); pos != haystack.npos;
         pos = haystack.find(needle, pos + needle.size())) {
      ++count;
    }
    return count;
  }
};

TEST(DiffRecordContainerTest, RoundTripsSortedAndDeterministic) {
  const std::string a = EncodeDiffRecordContainer(
      {{"b", "2"}, {"a", std::string("\0x", 2)}, {"", ""}});
  const std::string b = EncodeDiffRecordContainer(
      {{"", ""}, {"a", std::string("\0x", 2)}, {"b", "2"}});
  EXPECT_EQ(a, b);
  EXPECT_THAT(DecodeDiffRecordContainer(a),
              Optional(ElementsAre(DiffRecord{"", ""},
                                   DiffRecord{"a", std::string("\0x", 2)},
                                   DiffRecord{"b", "2"})));
}

TEST(DiffRecordContainerTest, EmptyContainerIsValid) {
  EXPECT_THAT(DecodeDiffRecordContainer(EncodeDiffRecordContainer({})),
              Optional(ElementsAre()));
}

TEST(DiffRecordContainerTest, RejectsMalformedContainers) {
  EXPECT_EQ(DecodeDiffRecordContainer("garbage"), std::nullopt);
  EXPECT_EQ(DecodeDiffRecordContainer(""), std::nullopt);
  // Duplicate labels.
  internal::IRObject obj;
  auto& subs = obj.MutableSubs();
  subs.emplace_back(uint64_t{1});
  internal::IRObject list;
  for (int i = 0; i < 2; ++i) {
    internal::IRObject entry;
    entry.MutableSubs().emplace_back(internal::IRObject::Value("x"));
    entry.MutableSubs().emplace_back(internal::IRObject::Value("p"));
    list.MutableSubs().push_back(entry);
  }
  subs.push_back(list);
  EXPECT_EQ(DecodeDiffRecordContainer(internal::SerializeIRObject(obj)),
            std::nullopt);
  // Unsupported version.
  subs[0] = internal::IRObject(uint64_t{2});
  subs[1] = internal::IRObject();
  EXPECT_EQ(DecodeDiffRecordContainer(internal::SerializeIRObject(obj)),
            std::nullopt);
  // Non-string (monostate) label/payload.
  subs[0] = internal::IRObject(uint64_t{1});
  internal::IRObject empty_entry_list;
  internal::IRObject empty_entry;
  empty_entry.MutableSubs().resize(2);
  empty_entry_list.MutableSubs().push_back(std::move(empty_entry));
  subs[1] = std::move(empty_entry_list);
  EXPECT_EQ(DecodeDiffRecordContainer(internal::SerializeIRObject(obj)),
            std::nullopt);
}

TEST_F(RecordOrDiffTest, InactiveIsNoOp) {
  ASSERT_FALSE(runtime().diff_active());
  RecordOrDiff(42, "x");
  RecordOrDiff(42, "x");  // A duplicate label is not detected when inactive.
  EXPECT_EQ(runtime().crash_type(), std::nullopt);
  EXPECT_EQ(runtime().TakeRecordedDiffContainer(), std::nullopt);
}

TEST_F(RecordOrDiffTest,
       TakeRecordedDiffContainerIsNulloptWithoutBeginDiffInput) {
  runtime().EnableDiffMode(DiffMode::kRecord);
  EXPECT_EQ(runtime().TakeRecordedDiffContainer(), std::nullopt);
  runtime().BeginDiffInput(std::nullopt, /*unparsable=*/false);
  EXPECT_NE(runtime().TakeRecordedDiffContainer(), std::nullopt);
  // Consumed: a second take (e.g. for an input that was not executed) yields
  // nothing.
  EXPECT_EQ(runtime().TakeRecordedDiffContainer(), std::nullopt);
}

TEST_F(RecordOrDiffTest, CallsBeforeBeginDiffInputAreIgnoredWithoutPoisoning) {
  runtime().EnableDiffMode(DiffMode::kRecord);
  EXPECT_TRUE(runtime().ShouldSkipDiffCall());
  RecordOrDiff(10, "setup");
  RecordOrDiff(10, "setup");  // Duplicate before BeginDiffInput is ignored.
  DiffCodec<Opaque> bad_codec;
  RecordOrDiffOptions<Opaque> bad_options;
  bad_options.label = "setup_codec";
  RecordOrDiff(Opaque(1), bad_codec, bad_options);
  EXPECT_EQ(runtime().crash_type(), std::nullopt);

  // Subsequent input execution can still claim "setup" cleanly.
  runtime().BeginDiffInput(std::nullopt, /*unparsable=*/false);
  RecordOrDiff(99, "setup");
  runtime().CheckDiffRecordsAtInputEnd();
  EXPECT_EQ(runtime().crash_type(), std::nullopt);
  std::optional<std::string> container = runtime().TakeRecordedDiffContainer();
  ASSERT_TRUE(container.has_value());
  auto records = DecodeDiffRecordContainer(*container);
  ASSERT_TRUE(records.has_value());
  ASSERT_EQ(records->size(), 1);
  EXPECT_EQ((*records)[0].label, "setup");
  EXPECT_THAT(RoundTripDefaultDeserialize<int>((*records)[0].payload),
              Optional(99));
}

TEST_F(RecordOrDiffTest, SingleUnlabeledCallIsRecordedUnderEmptyLabel) {
  const DiffRun rec = RecordOutcome([] { RecordOrDiff(42); });
  ASSERT_TRUE(rec.container.has_value());
  EXPECT_EQ(rec.crash_type, std::nullopt);
  auto records = DecodeDiffRecordContainer(*rec.container);
  ASSERT_TRUE(records.has_value());
  ASSERT_EQ(records->size(), 1);
  EXPECT_EQ((*records)[0].label, "");
  EXPECT_THAT(RoundTripDefaultDeserialize<int>((*records)[0].payload),
              Optional(42));
  // And it validates.
  const DiffRun val = ValidateOutcome(*rec.container, [] { RecordOrDiff(42); });
  EXPECT_EQ(val.crash_type, std::nullopt);
  EXPECT_THAT(val.stderr_output, Not(HasSubstr("RecordOrDiff MISMATCH")));
  EXPECT_EQ(val.container, std::nullopt);
}

TEST_F(RecordOrDiffTest, DuplicateLabelFailsInRecord) {
  const DiffRun rec = RecordOutcome([] {
    RecordOrDiff(1, "x");
    RecordOrDiff(2, "x");
    RecordOrDiff(3, "y");
  });
  EXPECT_THAT(
      rec.crash_type,
      Optional(std::string("RecordOrDiff usage error: duplicate label")));
  EXPECT_THAT(rec.stderr_output,
              HasSubstr("RecordOrDiff label \"x\" used twice in one "
                        "input; give each call a distinct label"));
}

TEST_F(RecordOrDiffTest, TwoUnlabeledCallsAreADuplicate) {
  const DiffRun rec = RecordOutcome([] {
    RecordOrDiff(1);
    RecordOrDiff(2);
  });
  EXPECT_THAT(
      rec.crash_type,
      Optional(std::string("RecordOrDiff usage error: duplicate label")));
  EXPECT_THAT(rec.stderr_output,
              HasSubstr("RecordOrDiff label \"\" used twice"));
}

TEST_F(RecordOrDiffTest, DuplicateLabelFailsInValidate) {
  const std::string container = Record([] { RecordOrDiff(1, "x"); });
  const DiffRun val = ValidateOutcome(container, [] {
    RecordOrDiff(1, "x");
    RecordOrDiff(1, "x");
  });
  EXPECT_THAT(
      val.crash_type,
      Optional(std::string("RecordOrDiff usage error: duplicate label")));
  EXPECT_THAT(val.stderr_output,
              HasSubstr("RecordOrDiff label \"x\" used twice"));
  // The usage error is the only finding of the input.
  EXPECT_THAT(val.stderr_output, Not(HasSubstr("=== RecordOrDiff MISMATCH")));
}

TEST_F(RecordOrDiffTest, DuplicateLabelFailsInValidateWithoutBaseline) {
  const DiffRun val = ValidateOutcome(std::nullopt, [] {
    RecordOrDiff(1, "x");
    RecordOrDiff(2, "x");
  });
  EXPECT_THAT(
      val.crash_type,
      Optional(std::string("RecordOrDiff usage error: duplicate label")));
}

TEST_F(RecordOrDiffTest, LabelsInLoopsAreUnique) {
  const std::string container = Record([] {
    for (int i = 0; i < 3; ++i) RecordOrDiff(i * 10, absl::StrCat("item/", i));
  });
  auto records = DecodeDiffRecordContainer(container);
  ASSERT_TRUE(records.has_value());
  EXPECT_EQ(records->size(), 3);
}

TEST_F(RecordOrDiffTest, ReorderedCallsPass) {
  const std::string container = Record([] {
    RecordOrDiff(1, "a");
    RecordOrDiff(std::string("two"), "b");
    RecordOrDiff(Quote{300, 10}, "c");
  });
  const DiffRun val = ValidateOutcome(container, [] {
    RecordOrDiff(Quote{300, 10}, "c");
    RecordOrDiff(1, "a");
    RecordOrDiff(std::string("two"), "b");
  });
  EXPECT_EQ(val.crash_type, std::nullopt);
  EXPECT_THAT(val.stderr_output, Not(HasSubstr("RecordOrDiff MISMATCH")));
}

TEST_F(RecordOrDiffTest, ValueDiffersIsReportedWithLabelAndValues) {
  const std::string container = Record([] {
    RecordOrDiff(Quote{1000, 10}, "quote");
    RecordOrDiff(std::string("same"), "s");
  });
  const DiffRun val = ValidateOutcome(container, [] {
    RecordOrDiff(Quote{1100, 11}, "quote");
    RecordOrDiff(std::string("same"), "s");
  });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(val.stderr_output, HasSubstr("=== RecordOrDiff MISMATCH"));
  EXPECT_THAT(val.stderr_output, HasSubstr("Mismatched outputs: 1\n"));
  EXPECT_THAT(val.stderr_output, HasSubstr("--- RecordOrDiff label: quote\n"
                                           "Reason: value differs\n"
                                           "Expected (baseline): "));
  EXPECT_THAT(val.stderr_output, HasSubstr("1000"));
  EXPECT_THAT(val.stderr_output, HasSubstr("1100"));
  EXPECT_THAT(val.stderr_output, Not(HasSubstr("--- RecordOrDiff label: s\n")));
}

TEST_F(RecordOrDiffTest, NewLabelIsReported) {
  const std::string container = Record([] { RecordOrDiff(1, "a"); });
  const DiffRun val = ValidateOutcome(container, [] {
    RecordOrDiff(1, "a");
    RecordOrDiff(5, "extra");
  });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(val.stderr_output,
              HasSubstr("--- RecordOrDiff label: extra\n"
                        "Reason: new output \"extra\" not in baseline\n"
                        "Expected (baseline): <no output>\n"
                        "Actual (current): 5\n"));
}

TEST_F(RecordOrDiffTest, MissingLabelIsReportedAtInputEnd) {
  const std::string container = Record([] {
    RecordOrDiff(1, "a");
    RecordOrDiff(2, "gone");
  });
  const DiffRun val = ValidateOutcome(container, [] { RecordOrDiff(1, "a"); });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(val.stderr_output,
              HasSubstr("--- RecordOrDiff label: gone\n"
                        "Reason: baseline output \"gone\" was not "
                        "produced\n"));
  EXPECT_THAT(val.stderr_output, HasSubstr("Actual (current): <no output>\n"));
}

TEST_F(RecordOrDiffTest, UnlabeledMismatchIsShownAsUnlabeled) {
  const std::string container = Record([] { RecordOrDiff(1); });
  const DiffRun val = ValidateOutcome(container, [] { RecordOrDiff(2); });
  EXPECT_THAT(val.stderr_output,
              HasSubstr("--- RecordOrDiff label: <unlabeled>\n"
                        "Reason: value differs\n"
                        "Expected (baseline): 1\n"
                        "Actual (current): 2\n"));
}

TEST_F(RecordOrDiffTest, AllMismatchesAreReportedOnceSortedByLabel) {
  const std::string container = Record([] {
    RecordOrDiff(1, "b");
    RecordOrDiff(2, "a");
    RecordOrDiff(3, "c");
  });
  const DiffRun val = ValidateOutcome(container, [] {
    RecordOrDiff(20, "a");
    RecordOrDiff(10, "b");
    RecordOrDiff(4, "d");
  });
  EXPECT_EQ(CountOccurrences(val.stderr_output, "=== RecordOrDiff MISMATCH"),
            1);
  EXPECT_THAT(val.stderr_output, HasSubstr("Mismatched outputs: 4\n"));
  const size_t a = val.stderr_output.find("--- RecordOrDiff label: a\n");
  const size_t b = val.stderr_output.find("--- RecordOrDiff label: b\n");
  const size_t c = val.stderr_output.find("--- RecordOrDiff label: c\n");
  const size_t d = val.stderr_output.find("--- RecordOrDiff label: d\n");
  ASSERT_NE(a, std::string::npos);
  ASSERT_NE(b, std::string::npos);
  ASSERT_NE(c, std::string::npos);
  ASSERT_NE(d, std::string::npos);
  EXPECT_LT(a, b);
  EXPECT_LT(b, c);
  EXPECT_LT(c, d);
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
}

TEST_F(RecordOrDiffTest, MissingBaselineIsReportedWhenTheInputCompletes) {
  const DiffRun val =
      ValidateOutcome(std::nullopt, [] { RecordOrDiff(1, "a"); });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(val.stderr_output,
              HasSubstr("--- RecordOrDiff label: <baseline>\n"
                        "Reason: the input has no baseline but completes "
                        "now\n"));
  EXPECT_EQ(val.container, std::nullopt);
}

TEST_F(RecordOrDiffTest, MissingBaselineIsReportedWithoutRecordOrDiffCalls) {
  const DiffRun val = ValidateOutcome(std::nullopt, [] {});
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
}

TEST_F(RecordOrDiffTest, EmptyBaselineIsNotAMissingBaseline) {
  // Recording an input without `RecordOrDiff` calls still stores a baseline.
  const std::string container = Record([] {});
  const DiffRun val = ValidateOutcome(container, [] {});
  EXPECT_EQ(val.crash_type, std::nullopt);
}

TEST_F(RecordOrDiffTest, UndecodableContainerIsReported) {
  const DiffRun val = ValidateOutcome(std::string("not a container"),
                                      [] { RecordOrDiff(1, "a"); });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(val.stderr_output,
              HasSubstr("--- RecordOrDiff label: <baseline container>\n"
                        "Reason: cannot decode baseline container\n"
                        "Expected (baseline): <undecodable: 15 bytes>\n"));
}

TEST_F(RecordOrDiffTest, UndecodableValueIsReported) {
  const std::string container = EncodeDiffRecordContainer({{"a", "garbage"}});
  const DiffRun val = ValidateOutcome(container, [] { RecordOrDiff(1, "a"); });
  EXPECT_THAT(val.stderr_output,
              HasSubstr("Reason: cannot decode baseline value\n"
                        "Expected (baseline): <undecodable: 7 bytes>\n"
                        "Actual (current): 1\n"));
}

TEST_F(RecordOrDiffTest, UnparsableInputIsSkippedInBothModes) {
  const DiffRun rec = RecordOutcome(
      [] {
        RecordOrDiff(1, "a");
        RecordOrDiff(1, "a");  // Not even a duplicate: the input is skipped.
      },
      /*unparsable=*/true);
  EXPECT_EQ(rec.container, std::nullopt);
  EXPECT_EQ(rec.crash_type, std::nullopt);

  // Unparsable when recording too: there is no baseline, and nothing to do.
  const DiffRun val = ValidateOutcome(
      std::nullopt, [] { RecordOrDiff(2, "b"); }, /*unparsable=*/true);
  EXPECT_EQ(val.container, std::nullopt);
  EXPECT_EQ(val.crash_type, std::nullopt);
  EXPECT_THAT(val.stderr_output, Not(HasSubstr("RecordOrDiff MISMATCH")));
}

TEST_F(RecordOrDiffTest, UnparsableInputWithBaselineIsReported) {
  const std::string baseline = EncodeDiffRecordContainer({{"a", "x"}});
  const DiffRun val = ValidateOutcome(
      baseline, [] { RecordOrDiff(2, "b"); }, /*unparsable=*/true);
  EXPECT_EQ(val.container, std::nullopt);
  EXPECT_THAT(val.crash_type,
              Optional(std::string("RecordOrDiff unparsable input with "
                                   "baseline")));
  EXPECT_THAT(val.stderr_output,
              HasSubstr("the input has a baseline but could not be parsed"));
}

TEST_F(RecordOrDiffTest, TopLevelEnumIsEncodedByValue) {
  const std::string container =
      Record([] { RecordOrDiff(Color::kBlue, "color"); });
  auto records = DecodeDiffRecordContainer(container);
  ASSERT_TRUE(records.has_value());
  ASSERT_EQ(records->size(), 1);
  auto obj = internal::ParseIRObject((*records)[0].payload);
  ASSERT_TRUE(obj.has_value());
  EXPECT_THAT(obj->GetScalar<Color>(), Optional(Color::kBlue));
  EXPECT_THAT(RoundTripDefaultDeserialize<Color>((*records)[0].payload),
              Optional(Color::kBlue));
  const DiffRun val =
      ValidateOutcome(container, [] { RecordOrDiff(Color::kRed, "color"); });
  EXPECT_THAT(val.stderr_output, HasSubstr("(-3)"));
  EXPECT_THAT(val.stderr_output, HasSubstr("(7)"));
}

TEST_F(RecordOrDiffTest, NanEqualsNanForFloatingPoint) {
  const std::string container = Record(
      [] { RecordOrDiff(std::numeric_limits<double>::quiet_NaN(), "nan"); });
  const DiffRun val = ValidateOutcome(container, [] {
    RecordOrDiff(std::numeric_limits<double>::quiet_NaN(), "nan");
  });
  EXPECT_EQ(val.crash_type, std::nullopt);
}

TEST_F(RecordOrDiffTest, NanVersusFiniteFloatingPointIsMismatch) {
  const std::string container = Record(
      [] { RecordOrDiff(std::numeric_limits<double>::quiet_NaN(), "nan"); });
  const DiffRun val =
      ValidateOutcome(container, [] { RecordOrDiff(0.0, "nan"); });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(val.stderr_output, HasSubstr("--- RecordOrDiff label: nan\n"
                                           "Reason: value differs\n"));
}

TEST_F(RecordOrDiffTest, MissingComparatorIsAUsageError) {
  const DiffRun rec = RecordOutcome([] { RecordOrDiff(NoEq{1}, "noeq"); });
  EXPECT_THAT(
      rec.crash_type,
      Optional(std::string("RecordOrDiff usage error: missing comparator")));
  EXPECT_THAT(rec.stderr_output,
              HasSubstr("has no value-based operator==; pass "
                        "RecordOrDiffOptions::comparator"));
  EXPECT_THAT(rec.stderr_output, Not(HasSubstr("MessageDifferencer::Equals")));
}

TEST_F(RecordOrDiffTest,
       MissingComparatorOnProtoTypeSuggestsMessageDifferencer) {
  static_assert(internal::is_protocol_buffer_v<FakeProto>);
  DiffCodec<FakeProto> codec;
  codec.serializer = [](const FakeProto&) { return std::string(); };
  codec.deserializer = [](std::string_view) -> std::optional<FakeProto> {
    return FakeProto{};
  };
  RecordOrDiffOptions<FakeProto> options;
  options.label = "proto";
  const DiffRun rec =
      RecordOutcome([&] { RecordOrDiff(FakeProto{}, codec, options); });
  EXPECT_THAT(
      rec.crash_type,
      Optional(std::string("RecordOrDiff usage error: missing comparator")));
  EXPECT_THAT(rec.stderr_output, HasSubstr("MessageDifferencer::Equals"));
}

TEST_F(RecordOrDiffTest, CustomComparatorAcceptsEquivalentValues) {
  RecordOrDiffOptions<NoEq> options;
  options.label = "noeq";
  options.comparator = [](const NoEq& a, const NoEq& b) {
    return a.x % 2 == b.x % 2;
  };
  const std::string container = Record([&] { RecordOrDiff(NoEq{1}, options); });
  const DiffRun val =
      ValidateOutcome(container, [&] { RecordOrDiff(NoEq{3}, options); });
  EXPECT_EQ(val.crash_type, std::nullopt);
}

TEST_F(RecordOrDiffTest, CustomComparatorReportsNonEquivalentValues) {
  RecordOrDiffOptions<NoEq> options;
  options.label = "noeq";
  options.comparator = [](const NoEq& a, const NoEq& b) {
    return a.x % 2 == b.x % 2;
  };
  const std::string container = Record([&] { RecordOrDiff(NoEq{1}, options); });
  const DiffRun val =
      ValidateOutcome(container, [&] { RecordOrDiff(NoEq{2}, options); });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
}

TEST_F(RecordOrDiffTest, CustomPrinterIsUsed) {
  RecordOrDiffOptions<int> options;
  options.label = "p";
  options.printer = [](const int& v) { return absl::StrCat("<<", v, ">>"); };
  const std::string container = Record([&] { RecordOrDiff(1, options); });
  const DiffRun val =
      ValidateOutcome(container, [&] { RecordOrDiff(2, options); });
  EXPECT_THAT(val.stderr_output, HasSubstr("Expected (baseline): <<1>>\n"
                                           "Actual (current): <<2>>\n"));
}

TEST_F(RecordOrDiffTest, CodecPathRecordsAndValidatesMatchingBytes) {
  RecordOrDiffOptions<Opaque> options;
  options.label = "o";
  const std::string container =
      Record([&] { RecordOrDiff(Opaque(5), OpaqueCodec(), options); });
  EXPECT_THAT(DecodeDiffRecordContainer(container),
              Optional(ElementsAre(DiffRecord{"o", "v=5"})));
  const DiffRun val = ValidateOutcome(
      container, [&] { RecordOrDiff(Opaque(5), OpaqueCodec(), options); });
  EXPECT_EQ(val.crash_type, std::nullopt);
}

TEST_F(RecordOrDiffTest, CodecPathReportsEscapedBytesOnMismatch) {
  RecordOrDiffOptions<Opaque> options;
  options.label = "o";
  const std::string container =
      Record([&] { RecordOrDiff(Opaque(5), OpaqueCodec(), options); });
  const DiffRun val = ValidateOutcome(
      container, [&] { RecordOrDiff(Opaque(6), OpaqueCodec(), options); });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(val.stderr_output, HasSubstr("Expected (baseline): \"v=5\"\n"
                                           "Actual (current): \"v=6\"\n"));
}

TEST_F(RecordOrDiffTest, CodecWithNullSerializerReportsInvalidCodec) {
  DiffCodec<Opaque> codec = OpaqueCodec();
  codec.serializer = nullptr;
  RecordOrDiffOptions<Opaque> options;
  options.label = "bad_ser";
  const DiffRun rec =
      RecordOutcome([&] { RecordOrDiff(Opaque(1), codec, options); });
  EXPECT_THAT(rec.crash_type,
              Optional(std::string("RecordOrDiff usage error: invalid codec")));
  EXPECT_THAT(rec.stderr_output,
              HasSubstr("for label \"bad_ser\" must have both a serializer and "
                        "a deserializer"));
}

TEST_F(RecordOrDiffTest, CodecWithNullDeserializerReportsInvalidCodec) {
  DiffCodec<Opaque> codec = OpaqueCodec();
  codec.deserializer = nullptr;
  RecordOrDiffOptions<Opaque> options;
  options.label = "bad_deser";
  const DiffRun rec =
      RecordOutcome([&] { RecordOrDiff(Opaque(1), codec, options); });
  EXPECT_THAT(rec.crash_type,
              Optional(std::string("RecordOrDiff usage error: invalid codec")));
  EXPECT_THAT(rec.stderr_output,
              HasSubstr("for label \"bad_deser\" must have both a serializer "
                        "and a deserializer"));
}

TEST_F(RecordOrDiffTest, CodecDeserializerNulloptReportsUndecodableValue) {
  RecordOrDiffOptions<Opaque> options;
  options.label = "o";
  const std::string container =
      EncodeDiffRecordContainer({{"o", "corrupted_payload"}});
  const DiffRun val = ValidateOutcome(
      container, [&] { RecordOrDiff(Opaque(5), OpaqueCodec(), options); });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(val.stderr_output,
              HasSubstr("Reason: cannot decode baseline value\n"
                        "Expected (baseline): <undecodable: 17 bytes>\n"
                        "Actual (current): \"v=5\"\n"));
}

TEST_F(RecordOrDiffTest, StringViewAndBorrowingTupleValidateMatchingValues) {
  const std::string baseline_str(64, 'a');
  const std::string container = Record([&] {
    RecordOrDiff(std::string_view(baseline_str), "sv");
    RecordOrDiff(absl::string_view(baseline_str), "asv");
    RecordOrDiff(std::make_tuple(std::string_view(baseline_str), 7), "tup");
  });
  const DiffRun val = ValidateOutcome(container, [&] {
    RecordOrDiff(std::string_view(baseline_str), "sv");
    RecordOrDiff(absl::string_view(baseline_str), "asv");
    RecordOrDiff(std::make_tuple(std::string_view(baseline_str), 7), "tup");
  });
  EXPECT_EQ(val.stderr_output, "");
  EXPECT_EQ(val.crash_type, std::nullopt);
}

TEST_F(RecordOrDiffTest, StringViewAndBorrowingTupleReportMismatchesCleanly) {
  const std::string baseline_str(64, 'a');
  const std::string changed_str(64, 'b');
  const std::string container = Record([&] {
    RecordOrDiff(std::string_view(baseline_str), "sv");
    RecordOrDiff(absl::string_view(baseline_str), "asv");
    RecordOrDiff(std::make_tuple(std::string_view(baseline_str), 7), "tup");
  });
  const DiffRun val = ValidateOutcome(container, [&] {
    RecordOrDiff(std::string_view(changed_str), "sv");
    RecordOrDiff(absl::string_view(baseline_str), "asv");
    RecordOrDiff(std::make_tuple(std::string_view(changed_str), 7), "tup");
  });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(val.stderr_output, HasSubstr("Mismatched outputs: 2"));
  EXPECT_THAT(val.stderr_output, HasSubstr("--- RecordOrDiff label: sv"));
  EXPECT_THAT(val.stderr_output, HasSubstr("--- RecordOrDiff label: tup"));
}

TEST_F(RecordOrDiffTest, StringViewLabelsWork) {
  const std::string container = Record([] {
    RecordOrDiff(11, std::string_view("std_sv"));
    RecordOrDiff(22, absl::string_view("absl_sv"));
  });
  const DiffRun val = ValidateOutcome(container, [] {
    RecordOrDiff(11, std::string_view("std_sv"));
    RecordOrDiff(22, absl::string_view("absl_sv"));
  });
  EXPECT_EQ(val.crash_type, std::nullopt);
  EXPECT_EQ(val.stderr_output, "");
}

TEST_F(RecordOrDiffTest, EmptyStringAndEmbeddedNulPayloadsRoundTrip) {
  const std::string nul_str("\0\1\0x", 4);
  const std::string container = Record([&] {
    RecordOrDiff(std::string(""), "empty");
    RecordOrDiff(nul_str, "nul");
  });
  const DiffRun ok = ValidateOutcome(container, [&] {
    RecordOrDiff(std::string(""), "empty");
    RecordOrDiff(nul_str, "nul");
  });
  EXPECT_EQ(ok.crash_type, std::nullopt);

  const DiffRun diff = ValidateOutcome(container, [&] {
    RecordOrDiff(std::string(""), "empty");
    RecordOrDiff(std::string("\0\2\0x", 4), "nul");
  });
  EXPECT_THAT(diff.crash_type, Optional(std::string("RecordOrDiff mismatch")));
}

TEST_F(RecordOrDiffTest, LargeContainersAndStringsRoundTrip) {
  const std::string large_str(6000, 'a');
  const std::vector<int> large_vec(6000, 42);
  const std::string container = Record([&] {
    RecordOrDiff(large_str, "large_str");
    RecordOrDiff(large_vec, "large_vec");
  });
  const DiffRun ok = ValidateOutcome(container, [&] {
    RecordOrDiff(large_str, "large_str");
    RecordOrDiff(large_vec, "large_vec");
  });
  EXPECT_EQ(ok.crash_type, std::nullopt);
  EXPECT_EQ(ok.stderr_output, "");

  std::string modified_str = large_str;
  modified_str[5500] = 'b';
  std::vector<int> modified_vec = large_vec;
  modified_vec[5500] = 99;
  const DiffRun diff = ValidateOutcome(container, [&] {
    RecordOrDiff(modified_str, "large_str");
    RecordOrDiff(modified_vec, "large_vec");
  });
  EXPECT_THAT(diff.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(diff.stderr_output, HasSubstr("Mismatched outputs: 2"));
}

TEST_F(RecordOrDiffTest, CorruptedDurationBaselineReportsDecodeError) {
  // Valid `absl::Duration` corpus is `(seconds, ticks)` with `ticks <=
  // 3999999999`. A corrupted tick count must fail validation cleanly instead of
  // aborting inside `MakeDuration`.
  const internal::IRObject invalid_duration_ir = internal::IRObject::FromCorpus(
      std::make_tuple(int64_t{0}, uint32_t{4000000000u}));
  const std::string container =
      internal::EncodeDiffRecordContainer({internal::DiffRecord{
          "dur", internal::SerializeIRObject(invalid_duration_ir)}});
  const DiffRun val = ValidateOutcome(
      container, [&] { RecordOrDiff(absl::Seconds(1), "dur"); });
  EXPECT_THAT(val.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(val.stderr_output, HasSubstr("cannot decode baseline value"));
}

TEST_F(RecordOrDiffTest, BeginDiffInputResetsPerInputDiffState) {
  const std::string container = Record([] { RecordOrDiff(1, "a"); });
  runtime().EnableDiffMode(DiffMode::kValidate);
  runtime().BeginDiffInput(container, /*unparsable=*/false);
  ::testing::internal::CaptureStderr();
  RecordOrDiff(2, "a");
  runtime().CheckDiffRecordsAtInputEnd();
  (void)::testing::internal::GetCapturedStderr();
  ASSERT_TRUE(runtime().crash_type().has_value());
  EXPECT_TRUE(runtime().ShouldSkipDiffCall());

  // The next input starts with fresh diff state.
  runtime().ResetCrashType();
  runtime().BeginDiffInput(container, /*unparsable=*/false);
  EXPECT_FALSE(runtime().ShouldSkipDiffCall());
  RecordOrDiff(1, "a");
  runtime().CheckDiffRecordsAtInputEnd();
  EXPECT_EQ(runtime().crash_type(), std::nullopt);
}

TEST_F(RecordOrDiffTest,
       ExternalFailureSuppressesEndOfInputDiffCheckAndRecording) {
  const DiffRun rec = RecordOutcome([&] {
    RecordOrDiff(1, "a");
    runtime().SetExternalFailureDetected(true);
  });
  EXPECT_EQ(rec.container, std::nullopt);
  EXPECT_EQ(rec.crash_type, std::nullopt);

  // In validate mode, an external failure (e.g. GTest EXPECT_* failure) must
  // not also emit a RecordOrDiff mismatch for missing baseline labels.
  const std::string baseline = Record([] { RecordOrDiff(1, "a"); });
  const DiffRun val = ValidateOutcome(
      baseline, [&] { runtime().SetExternalFailureDetected(true); });
  EXPECT_EQ(val.crash_type, std::nullopt);
  EXPECT_EQ(val.stderr_output, "");
}

TEST_F(RecordOrDiffTest,
       SkippingRequestedSuppressesEndOfInputDiffCheckAndRecording) {
  const DiffRun rec = RecordOutcome([&] {
    RecordOrDiff(1, "a");
    runtime().SetSkippingRequested(true);
  });
  EXPECT_EQ(rec.container, std::nullopt);
  EXPECT_EQ(rec.crash_type, std::nullopt);

  const std::string baseline = Record([] { RecordOrDiff(1, "a"); });
  const DiffRun val =
      ValidateOutcome(baseline, [&] { runtime().SetSkippingRequested(true); });
  EXPECT_EQ(val.crash_type, std::nullopt);
  EXPECT_EQ(val.stderr_output, "");
}

TEST_F(RecordOrDiffTest, UsageErrorInRecordModeReturnsNulloptContainer) {
  const DiffRun rec = RecordOutcome([] {
    RecordOrDiff(1, "dup");
    RecordOrDiff(2, "dup");
  });
  EXPECT_THAT(
      rec.crash_type,
      Optional(std::string("RecordOrDiff usage error: duplicate label")));
  EXPECT_EQ(rec.container, std::nullopt);
}

TEST_F(RecordOrDiffTest,
       ContainersAndWrappersOfNonComparableTypesWithCustomComparator) {
  RecordOrDiffOptions<std::vector<NoEq>> vec_options;
  vec_options.label = "vec";
  vec_options.comparator = [](const std::vector<NoEq>& a,
                              const std::vector<NoEq>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
      if (a[i].x != b[i].x) return false;
    }
    return true;
  };
  RecordOrDiffOptions<std::optional<NoEq>> opt_options;
  opt_options.label = "opt";
  opt_options.comparator = [](const std::optional<NoEq>& a,
                              const std::optional<NoEq>& b) {
    if (a.has_value() != b.has_value()) return false;
    return !a.has_value() || a->x == b->x;
  };

  const std::string container = Record([&] {
    RecordOrDiff(std::vector<NoEq>{{1}, {2}}, vec_options);
    RecordOrDiff(std::optional<NoEq>(NoEq{7}), opt_options);
  });
  const DiffRun ok = ValidateOutcome(container, [&] {
    RecordOrDiff(std::vector<NoEq>{{1}, {2}}, vec_options);
    RecordOrDiff(std::optional<NoEq>(NoEq{7}), opt_options);
  });
  EXPECT_EQ(ok.crash_type, std::nullopt);

  const DiffRun diff = ValidateOutcome(container, [&] {
    RecordOrDiff(std::vector<NoEq>{{1}, {9}}, vec_options);
    RecordOrDiff(std::optional<NoEq>(std::nullopt), opt_options);
  });
  EXPECT_THAT(diff.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(diff.stderr_output, HasSubstr("Mismatched outputs: 2"));

  // Without a comparator, containers/wrappers of NoEq report a missing
  // comparator usage error rather than failing to compile.
  const DiffRun missing_vec =
      RecordOutcome([] { RecordOrDiff(std::vector<NoEq>{{1}}, "vec"); });
  EXPECT_THAT(
      missing_vec.crash_type,
      Optional(std::string("RecordOrDiff usage error: missing comparator")));
  const DiffRun missing_opt =
      RecordOutcome([] { RecordOrDiff(std::optional<NoEq>(NoEq{1}), "opt"); });
  EXPECT_THAT(
      missing_opt.crash_type,
      Optional(std::string("RecordOrDiff usage error: missing comparator")));
}

TEST_F(RecordOrDiffTest,
       UsageErrorEmitsSetupFailurePrefixWhileMismatchDoesNot) {
  static std::string* active_description = nullptr;
  static const bool registered = [] {
    Runtime::instance().RegisterCrashMetadataListener(
        [](absl::string_view description, absl::string_view /*signature*/) {
          if (active_description != nullptr) {
            *active_description = std::string(description);
          }
        });
    return true;
  }();
  (void)registered;

  internal::FuzzTest test({"SUITE_NAME", "TEST_NAME", "FILE", 123}, nullptr);
  internal::Configuration configuration;
  std::tuple args(17);
  const internal::RuntimeStats stats = {absl::FromUnixNanos(0), 1, 2, 3, 4, 5};
  UntypedDomain domain = TupleOf(Arbitrary<int>());
  GenericDomainCorpusType generic_args(std::in_place_type<std::tuple<int>>,
                                       args);
  Runtime::Args debug_args{generic_args, domain};

  std::string captured_description;
  active_description = &captured_description;
  const absl::Cleanup cleanup = [&] {
    active_description = nullptr;
    runtime().DisableDiffMode();
    runtime().DisableReporter();
    runtime().ResetCrashType();
    runtime().UnsetCurrentArgs();
    runtime().SetCurrentTest(nullptr, nullptr);
  };

  runtime().SetCurrentTest(&test, &configuration);
  runtime().SetCurrentArgs(&debug_args);

  // Usage error must carry "SETUP FAILURE: " so Centipede aborts even when
  // continue_after_crash is true (as in --fuzztest_record).
  runtime().EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  runtime().EnableDiffMode(DiffMode::kRecord);
  runtime().BeginDiffInput(std::nullopt, /*unparsable=*/false);
  ::testing::internal::CaptureStderr();
  RecordOrDiff(1, "dup");
  RecordOrDiff(2, "dup");
  (void)::testing::internal::GetCapturedStderr();
  EXPECT_THAT(captured_description,
              StartsWith("SETUP FAILURE: RecordOrDiff usage error: duplicate "
                         "label"));

  // Mismatch must NOT carry "SETUP FAILURE: ".
  captured_description.clear();
  runtime().DisableDiffMode();
  const std::string baseline = Record([] { RecordOrDiff(1, "val"); });
  runtime().EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  runtime().EnableDiffMode(DiffMode::kValidate);
  runtime().BeginDiffInput(baseline, /*unparsable=*/false);
  ::testing::internal::CaptureStderr();
  RecordOrDiff(2, "val");
  runtime().CheckDiffRecordsAtInputEnd();
  (void)::testing::internal::GetCapturedStderr();
  EXPECT_THAT(captured_description, StartsWith("RecordOrDiff mismatch"));
  EXPECT_THAT(captured_description, Not(StartsWith("SETUP FAILURE:")));

  // If another failure already set crash_type, RecordOrDiff must not hijack
  // PrintReport or attach "SETUP FAILURE: " to the earlier failure.
  captured_description.clear();
  runtime().DisableDiffMode();
  runtime().ResetCrashType();
  runtime().EnableReporter(&stats, [] { return absl::FromUnixNanos(1979); });
  ASSERT_TRUE(runtime().SetCrashTypeIfUnset("GoogleTest assertion"));
  runtime().EnableDiffMode(DiffMode::kRecord);
  runtime().BeginDiffInput(std::nullopt, /*unparsable=*/false);
  ::testing::internal::CaptureStderr();
  RecordOrDiff(1, "dup");
  RecordOrDiff(2, "dup");
  (void)::testing::internal::GetCapturedStderr();
  EXPECT_TRUE(captured_description.empty());
  EXPECT_THAT(runtime().crash_type(),
              Optional(std::string("GoogleTest assertion")));

  std::string report;
  runtime().PrintReport(&report, /*is_fatal=*/false);
  EXPECT_THAT(captured_description, StartsWith("GoogleTest assertion"));
  EXPECT_THAT(captured_description, Not(StartsWith("SETUP FAILURE:")));
  EXPECT_THAT(report, HasSubstr("=== Regression test draft"));
  EXPECT_THAT(report, Not(HasSubstr("=== RecordOrDiff reproduction")));
}

TEST_F(RecordOrDiffTest,
       SmartPointersRawPointersZeroSizedArrayAndStatusOrRequireComparator) {
  static_assert(
      !internal::IsDiffEqualityComparable<std::unique_ptr<int>>::value);
  static_assert(
      !internal::IsDiffEqualityComparable<std::shared_ptr<int>>::value);
  static_assert(!internal::IsDiffEqualityComparable<int*>::value);
  static_assert(!internal::IsDiffEqualityComparable<
                std::vector<std::unique_ptr<int>>>::value);
  static_assert(!internal::IsDiffEqualityComparable<
                std::optional<std::shared_ptr<int>>>::value);
  static_assert(
      !internal::IsDiffEqualityComparable<std::array<NoEq, 0>>::value);
  static_assert(internal::IsDiffEqualityComparable<std::array<int, 0>>::value);
  static_assert(!internal::IsDiffEqualityComparable<
                absl::StatusOr<std::vector<NoEq>>>::value);
  static_assert(internal::IsDiffEqualityComparable<absl::StatusOr<int>>::value);

  // Without a comparator, smart pointers report a missing-comparator error
  // instead of comparing raw heap addresses after deserialization.
  const DiffRun missing_ptr =
      RecordOutcome([] { RecordOrDiff(std::make_unique<int>(42), "uptr"); });
  EXPECT_THAT(
      missing_ptr.crash_type,
      Optional(std::string("RecordOrDiff usage error: missing comparator")));

  // With a value-based comparator, non-null smart pointers round-trip cleanly.
  RecordOrDiffOptions<std::unique_ptr<int>> ptr_options;
  ptr_options.label = "uptr";
  ptr_options.comparator = [](const std::unique_ptr<int>& a,
                              const std::unique_ptr<int>& b) {
    if ((a == nullptr) != (b == nullptr)) return false;
    return a == nullptr || *a == *b;
  };
  const std::string ptr_baseline =
      Record([&] { RecordOrDiff(std::make_unique<int>(42), ptr_options); });
  const DiffRun ptr_ok = ValidateOutcome(ptr_baseline, [&] {
    RecordOrDiff(std::make_unique<int>(42), ptr_options);
  });
  EXPECT_EQ(ptr_ok.crash_type, std::nullopt);
  const DiffRun ptr_diff = ValidateOutcome(ptr_baseline, [&] {
    RecordOrDiff(std::make_unique<int>(99), ptr_options);
  });
  EXPECT_THAT(ptr_diff.crash_type,
              Optional(std::string("RecordOrDiff mismatch")));

  // `std::array<NoEq, 0>` and `absl::StatusOr<std::vector<NoEq>>` compile with
  // a custom comparator and report missing comparator without one.
  const DiffRun missing_arr =
      RecordOutcome([] { RecordOrDiff(std::array<NoEq, 0>{}, "arr0"); });
  EXPECT_THAT(
      missing_arr.crash_type,
      Optional(std::string("RecordOrDiff usage error: missing comparator")));

  using StatusOrNoEqVec = absl::StatusOr<std::vector<NoEq>>;
  DiffCodec<StatusOrNoEqVec> sor_codec;
  sor_codec.serializer = [](const StatusOrNoEqVec& v) {
    return v.ok() ? absl::StrCat("ok:", v->size()) : "err";
  };
  sor_codec.deserializer =
      [](std::string_view s) -> std::optional<StatusOrNoEqVec> {
    if (s == "err") return StatusOrNoEqVec(absl::InternalError("e"));
    return StatusOrNoEqVec(std::vector<NoEq>{{1}});
  };
  const DiffRun missing_status_or = RecordOutcome([&] {
    RecordOrDiff(StatusOrNoEqVec(std::vector<NoEq>{{1}}), sor_codec, "sor");
  });
  EXPECT_THAT(
      missing_status_or.crash_type,
      Optional(std::string("RecordOrDiff usage error: missing comparator")));
  RecordOrDiffOptions<StatusOrNoEqVec> sor_options;
  sor_options.label = "sor";
  sor_options.comparator = [](const StatusOrNoEqVec& a,
                              const StatusOrNoEqVec& b) {
    if (a.ok() != b.ok()) return false;
    if (!a.ok()) return a.status() == b.status();
    if (a->size() != b->size()) return false;
    for (size_t i = 0; i < a->size(); ++i) {
      if ((*a)[i].x != (*b)[i].x) return false;
    }
    return true;
  };
  const std::string sor_baseline = Record([&] {
    RecordOrDiff(StatusOrNoEqVec(std::vector<NoEq>{{1}}), sor_codec,
                 sor_options);
  });
  EXPECT_EQ(ValidateOutcome(sor_baseline,
                            [&] {
                              RecordOrDiff(
                                  StatusOrNoEqVec(std::vector<NoEq>{{1}}),
                                  sor_codec, sor_options);
                            })
                .crash_type,
            std::nullopt);
}

TEST_F(RecordOrDiffTest, ProtobufDeterministicWireSerializationAndPrinting) {
  static_assert(internal::is_protocol_buffer_v<internal::TestProtobuf>);

  // Missing comparator on a real proto suggests MessageDifferencer::Equals.
  const DiffRun missing_cmp =
      RecordOutcome([] { RecordOrDiff(internal::TestProtobuf{}, "proto"); });
  EXPECT_THAT(
      missing_cmp.crash_type,
      Optional(std::string("RecordOrDiff usage error: missing comparator")));
  EXPECT_THAT(missing_cmp.stderr_output,
              HasSubstr("MessageDifferencer::Equals"));

  RecordOrDiffOptions<internal::TestProtobuf> options;
  options.label = "proto";
  options.comparator = [](const internal::TestProtobuf& a,
                          const internal::TestProtobuf& b) {
    return google::protobuf::util::MessageDifferencer::Equals(a, b);
  };

  internal::TestProtobuf msg;
  msg.set_i32(42);
  // Non-UTF-8 bytes in a proto2 string field.
  msg.set_str("\xff\xfe\x00raw", 6);
  // Map entries inserted in different order should serialize deterministically.
  (*msg.mutable_map_field())[2] = 20;
  (*msg.mutable_map_field())[1] = 10;
  // Unknown field must be preserved on wire round-trip.
  msg.GetReflection()->MutableUnknownFields(&msg)->AddVarint(9999, 12345);

  const std::string baseline = Record([&] { RecordOrDiff(msg, options); });
  // Equal proto with map entries inserted in reverse order matches.
  internal::TestProtobuf reordered;
  reordered.set_i32(42);
  reordered.set_str("\xff\xfe\x00raw", 6);
  (*reordered.mutable_map_field())[1] = 10;
  (*reordered.mutable_map_field())[2] = 20;
  reordered.GetReflection()
      ->MutableUnknownFields(&reordered)
      ->AddVarint(9999, 12345);
  const DiffRun ok =
      ValidateOutcome(baseline, [&] { RecordOrDiff(reordered, options); });
  EXPECT_EQ(ok.crash_type, std::nullopt);

  // Dropping the unknown field is detected as a mismatch and printed via
  // ProtobufPrinter.
  internal::TestProtobuf changed = reordered;
  changed.set_i32(99);
  changed.GetReflection()->MutableUnknownFields(&changed)->Clear();
  const DiffRun diff =
      ValidateOutcome(baseline, [&] { RecordOrDiff(changed, options); });
  EXPECT_THAT(diff.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(diff.stderr_output, HasSubstr("i32: 42"));
  EXPECT_THAT(diff.stderr_output, HasSubstr("i32: 99"));

  // Partial proto (missing required fields) round-trips cleanly.
  RecordOrDiffOptions<internal::TestProtobufWithRequired> req_options;
  req_options.label = "req";
  req_options.comparator = [](const internal::TestProtobufWithRequired& a,
                              const internal::TestProtobufWithRequired& b) {
    return google::protobuf::util::MessageDifferencer::Equals(a, b);
  };
  internal::TestProtobufWithRequired partial;
  partial.set_i32(7);
  ASSERT_FALSE(partial.IsInitialized());
  const std::string partial_baseline =
      Record([&] { RecordOrDiff(partial, req_options); });
  const DiffRun partial_ok = ValidateOutcome(
      partial_baseline, [&] { RecordOrDiff(partial, req_options); });
  EXPECT_EQ(partial_ok.crash_type, std::nullopt);
}

TEST_F(RecordOrDiffTest, AbslStatusRoundTripsPayloadsDeterministically) {
  const std::string ok_baseline =
      Record([] { RecordOrDiff(absl::OkStatus(), "st"); });
  EXPECT_EQ(
      ValidateOutcome(ok_baseline, [] { RecordOrDiff(absl::OkStatus(), "st"); })
          .crash_type,
      std::nullopt);

  absl::Status with_payloads_a = absl::InvalidArgumentError("bad input");
  with_payloads_a.SetPayload("type.googleapis.com/b", absl::Cord("val_b"));
  with_payloads_a.SetPayload("type.googleapis.com/a", absl::Cord("val_a"));

  absl::Status with_payloads_b = absl::InvalidArgumentError("bad input");
  with_payloads_b.SetPayload("type.googleapis.com/a", absl::Cord("val_a"));
  with_payloads_b.SetPayload("type.googleapis.com/b", absl::Cord("val_b"));

  const std::string baseline =
      Record([&] { RecordOrDiff(with_payloads_a, "st"); });
  EXPECT_EQ(Record([&] { RecordOrDiff(with_payloads_b, "st"); }), baseline);
  const DiffRun ok =
      ValidateOutcome(baseline, [&] { RecordOrDiff(with_payloads_b, "st"); });
  EXPECT_EQ(ok.crash_type, std::nullopt);

  // Differing payload triggers a mismatch whose printed output shows payloads.
  absl::Status different_payload = absl::InvalidArgumentError("bad input");
  different_payload.SetPayload("type.googleapis.com/a", absl::Cord("other"));
  different_payload.SetPayload("type.googleapis.com/b", absl::Cord("val_b"));
  const DiffRun diff =
      ValidateOutcome(baseline, [&] { RecordOrDiff(different_payload, "st"); });
  EXPECT_THAT(diff.crash_type, Optional(std::string("RecordOrDiff mismatch")));
  EXPECT_THAT(diff.stderr_output, HasSubstr("val_a"));
  EXPECT_THAT(diff.stderr_output, HasSubstr("other"));

  // Corrupted status baseline with a uint64_t code above INT_MAX (which would
  // truncate to 0 / kOk if read via GetScalar<int>()) must be rejected.
  internal::IRObject corrupted;
  auto& corrupted_subs = corrupted.MutableSubs();
  corrupted_subs.emplace_back(uint64_t{1} << 32);
  corrupted_subs.emplace_back(std::string{});
  corrupted_subs.emplace_back(internal::IRObject{});
  corrupted_subs.back().MutableSubs();
  EXPECT_EQ(internal::DeserializeStatusForDiff(
                internal::SerializeIRObject(corrupted)),
            std::nullopt);
}

TEST_F(RecordOrDiffTest, CodecLabelOnlyOverloadWorks) {
  const std::string container =
      Record([] { RecordOrDiff(Opaque(5), OpaqueCodec(), "o"); });
  EXPECT_THAT(DecodeDiffRecordContainer(container),
              Optional(ElementsAre(DiffRecord{"o", "v=5"})));
  const DiffRun ok = ValidateOutcome(
      container, [] { RecordOrDiff(Opaque(5), OpaqueCodec(), "o"); });
  EXPECT_EQ(ok.crash_type, std::nullopt);
  const DiffRun diff = ValidateOutcome(
      container, [] { RecordOrDiff(Opaque(6), OpaqueCodec(), "o"); });
  EXPECT_THAT(diff.crash_type, Optional(std::string("RecordOrDiff mismatch")));
}

TEST_F(RecordOrDiffTest, MismatchCrashSignatureDiscriminatesLabelsAndKinds) {
  const std::string baseline = Record([] {
    RecordOrDiff(1, "a");
    RecordOrDiff(2, "b");
  });

  const DiffRun diff_a = ValidateOutcome(baseline, [] {
    RecordOrDiff(10, "a");
    RecordOrDiff(2, "b");
  });
  const DiffRun diff_b = ValidateOutcome(baseline, [] {
    RecordOrDiff(1, "a");
    RecordOrDiff(20, "b");
  });
  const DiffRun missing_b_new_c = ValidateOutcome(baseline, [] {
    RecordOrDiff(1, "a");
    RecordOrDiff(3, "c");
  });

  EXPECT_THAT(diff_a.crash_signature,
              Optional(std::string("RecordOrDiff mismatch:a=value_differs")));
  EXPECT_THAT(diff_b.crash_signature,
              Optional(std::string("RecordOrDiff mismatch:b=value_differs")));
  EXPECT_THAT(missing_b_new_c.crash_signature,
              Optional(std::string(
                  "RecordOrDiff mismatch:b=missing_output,c=new_output")));

  // Labels containing delimiters or control characters are escaped in
  // crash_signature.
  const std::string tricky_label("a,b=c\n\\d\x01", 9);
  const std::string tricky_baseline =
      Record([&] { RecordOrDiff(1, tricky_label); });
  const DiffRun tricky_diff =
      ValidateOutcome(tricky_baseline, [&] { RecordOrDiff(2, tricky_label); });
  EXPECT_THAT(
      tricky_diff.crash_signature,
      Optional(std::string(
          "RecordOrDiff mismatch:a\\,b\\=c\\n\\\\d\\x01=value_differs")));
}

}  // namespace
}  // namespace fuzztest
