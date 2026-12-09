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

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/cord.h"
#include "absl/strings/escaping.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "./fuzztest/internal/runtime.h"
#include "./fuzztest/internal/serialization.h"

namespace fuzztest::internal {

void ReportRecordOrDiffDuplicateLabel(absl::string_view label) {
  Runtime::instance().ReportDiffUsageError(
      absl::StrCat("RecordOrDiff label \"", label,
                   "\" used twice in one input; give each call a distinct "
                   "label"),
      "RecordOrDiff usage error: duplicate label");
}

void ReportRecordOrDiffMissingComparator(absl::string_view type_name,
                                         bool is_proto) {
  Runtime::instance().ReportDiffUsageError(
      absl::StrCat(
          "RecordOrDiff: ", type_name,
          " has no value-based operator==; pass "
          "RecordOrDiffOptions::comparator",
          is_proto ? " (e.g. google::protobuf::util::MessageDifferencer::Equals)" : ""),
      "RecordOrDiff usage error: missing comparator");
}

void ReportRecordOrDiffSerializationFailure(absl::string_view label) {
  Runtime::instance().ReportDiffUsageError(
      absl::StrCat("RecordOrDiff: cannot serialize the value for label \"",
                   label, "\"; provide a fuzztest::DiffCodec<T>."),
      "RecordOrDiff serialization failure");
}

void ReportRecordOrDiffInvalidCodec(absl::string_view label) {
  Runtime::instance().ReportDiffUsageError(
      absl::StrCat("RecordOrDiff: the fuzztest::DiffCodec<T> for label \"",
                   label, "\" must have both a serializer and a deserializer"),
      "RecordOrDiff usage error: invalid codec");
}

std::string EscapeRecordOrDiffBytes(absl::string_view bytes) {
  return absl::StrCat("\"", absl::CEscape(bytes), "\"");
}

std::string SerializeStatusForDiff(const absl::Status& status) {
  std::vector<std::pair<std::string, std::string>> payloads;
  status.ForEachPayload(
      [&](absl::string_view type_url, const absl::Cord& payload) {
        payloads.emplace_back(std::string(type_url), std::string(payload));
      });
  std::sort(payloads.begin(), payloads.end());

  IRObject obj;
  auto& subs = obj.MutableSubs();
  subs.reserve(3);
  subs.emplace_back(static_cast<int>(status.code()));
  subs.emplace_back(std::string(status.message()));
  IRObject payloads_obj;
  auto& payload_subs = payloads_obj.MutableSubs();
  payload_subs.reserve(payloads.size());
  for (auto& [type_url, payload] : payloads) {
    IRObject entry;
    auto& entry_subs = entry.MutableSubs();
    entry_subs.reserve(2);
    entry_subs.emplace_back(std::move(type_url));
    entry_subs.emplace_back(std::move(payload));
    payload_subs.push_back(std::move(entry));
  }
  subs.push_back(std::move(payloads_obj));
  return SerializeIRObject(obj);
}

std::optional<absl::Status> DeserializeStatusForDiff(absl::string_view bytes) {
  const std::optional<IRObject> obj = ParseIRObject(bytes);
  if (!obj.has_value()) return std::nullopt;
  const auto subs = obj->Subs();
  if (!subs.has_value() || subs->size() != 3) return std::nullopt;
  const std::optional<uint64_t> code_u64 = (*subs)[0].GetScalar<uint64_t>();
  const std::optional<absl::string_view> message =
      (*subs)[1].GetScalar<std::string>();
  const auto payload_subs = (*subs)[2].Subs();
  if (!code_u64.has_value() || !message.has_value() ||
      !payload_subs.has_value()) {
    return std::nullopt;
  }
  if (*code_u64 > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
    return std::nullopt;
  }
  const auto code = static_cast<absl::StatusCode>(static_cast<int>(*code_u64));
  if (code == absl::StatusCode::kOk) {
    if (!message->empty() || !payload_subs->empty()) return std::nullopt;
    return absl::OkStatus();
  }
  absl::Status status(code, *message);
  for (const IRObject& entry : *payload_subs) {
    const auto entry_subs = entry.Subs();
    if (!entry_subs.has_value() || entry_subs->size() != 2) return std::nullopt;
    const std::optional<absl::string_view> type_url =
        (*entry_subs)[0].GetScalar<std::string>();
    const std::optional<absl::string_view> payload =
        (*entry_subs)[1].GetScalar<std::string>();
    if (!type_url.has_value() || !payload.has_value()) return std::nullopt;
    status.SetPayload(*type_url, absl::Cord(*payload));
  }
  return status;
}

std::string PrintStatusForDiff(const absl::Status& status) {
  return status.ToString(absl::StatusToStringMode::kWithPayload);
}

}  // namespace fuzztest::internal
