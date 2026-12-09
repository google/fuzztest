// Copyright 2023 The Centipede Authors.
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

#include "./framework_shared/internal/execution_metadata.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <limits>

#include "./common/defs.h"

namespace fuzztest::internal {

namespace {

constexpr size_t kHeaderSize = sizeof(uint32_t);

bool ReadCmpDataSize(ByteSpan raw_bytes, size_t& cmp_data_size) {
  if (raw_bytes.empty()) {
    cmp_data_size = 0;
    return true;
  }
  if (raw_bytes.size() < kHeaderSize) return false;
  uint32_t size = 0;
  std::memcpy(&size, raw_bytes.data(), sizeof(size));
  if (size > raw_bytes.size() - kHeaderSize) return false;
  cmp_data_size = size;
  return true;
}

void WriteCmpDataSize(ByteArray& raw_bytes, uint32_t size) {
  std::memcpy(raw_bytes.data(), &size, sizeof(size));
}

bool Overlaps(const ByteArray& buf, ByteSpan span) {
  if (buf.empty() || span.empty()) return false;
  const uint8_t* buf_begin = buf.data();
  const uint8_t* buf_end = buf_begin + buf.size();
  const uint8_t* span_begin = span.data();
  const uint8_t* span_end = span_begin + span.size();
  constexpr std::less<const uint8_t*> less;
  return less(span_begin, buf_end) && less(buf_begin, span_end);
}

}  // namespace

bool ExecutionMetadata::AppendCmpEntry(ByteSpan a, ByteSpan b) {
  if (a.size() != b.size()) return false;
  // Size must fit in a byte.
  if (a.size() >= 256) return false;
  size_t cmp_size = 0;
  if (!ReadCmpDataSize(raw_bytes, cmp_size)) return false;
  const size_t entry_size = 1 + 2 * a.size();
  if (cmp_size > std::numeric_limits<uint32_t>::max() - entry_size) {
    return false;
  }
  if (raw_bytes.empty()) {
    raw_bytes.resize(kHeaderSize, 0);
  }
  const size_t insert_pos = kHeaderSize + cmp_size;
  if (insert_pos == raw_bytes.size()) {
    raw_bytes.push_back(static_cast<uint8_t>(a.size()));
    raw_bytes.insert(raw_bytes.end(), a.begin(), a.end());
    raw_bytes.insert(raw_bytes.end(), b.begin(), b.end());
  } else {
    raw_bytes.insert(raw_bytes.begin() + insert_pos, entry_size, 0);
    raw_bytes[insert_pos] = static_cast<uint8_t>(a.size());
    std::copy(a.begin(), a.end(), raw_bytes.begin() + insert_pos + 1);
    std::copy(b.begin(), b.end(),
              raw_bytes.begin() + insert_pos + 1 + a.size());
  }
  WriteCmpDataSize(raw_bytes, static_cast<uint32_t>(cmp_size + entry_size));
  return true;
}

bool ExecutionMetadata::ForEachCmpEntry(
    ByteSpan raw_bytes, std::function<void(ByteSpan, ByteSpan)> callback) {
  size_t cmp_size = 0;
  if (!ReadCmpDataSize(raw_bytes, cmp_size)) return false;
  if (cmp_size == 0) return true;
  const ByteSpan cmp_data = raw_bytes.subspan(kHeaderSize, cmp_size);
  size_t i = 0;
  while (i < cmp_data.size()) {
    const size_t size = cmp_data[i];
    if (cmp_data.size() - i < 1 + 2 * size) return false;
    ByteSpan a(cmp_data.data() + i + 1, size);
    ByteSpan b(cmp_data.data() + i + size + 1, size);
    i += 1 + 2 * size;
    callback(a, b);
  }
  return true;
}

ByteSpan ExecutionMetadata::GetCmpData(ByteSpan raw_bytes) {
  size_t cmp_size = 0;
  if (!ReadCmpDataSize(raw_bytes, cmp_size) || cmp_size == 0) return {};
  return raw_bytes.subspan(kHeaderSize, cmp_size);
}

void ExecutionMetadata::Set(ByteSpan cmp_data, ByteSpan custom_data) {
  if (cmp_data.size() > std::numeric_limits<uint32_t>::max()) std::abort();
  if (cmp_data.empty() && custom_data.empty()) {
    raw_bytes.clear();
    return;
  }
  ByteArray cmp_copy;
  if (Overlaps(raw_bytes, cmp_data)) {
    cmp_copy.assign(cmp_data.begin(), cmp_data.end());
    cmp_data = cmp_copy;
  }
  ByteArray custom_copy;
  if (Overlaps(raw_bytes, custom_data)) {
    custom_copy.assign(custom_data.begin(), custom_data.end());
    custom_data = custom_copy;
  }
  raw_bytes.resize(kHeaderSize + cmp_data.size() + custom_data.size());
  WriteCmpDataSize(raw_bytes, static_cast<uint32_t>(cmp_data.size()));
  std::copy(cmp_data.begin(), cmp_data.end(), raw_bytes.begin() + kHeaderSize);
  std::copy(custom_data.begin(), custom_data.end(),
            raw_bytes.begin() + kHeaderSize + cmp_data.size());
}

void ExecutionMetadata::SetCmpData(ByteSpan cmp_data) {
  Set(cmp_data, GetCustomData());
}

ByteSpan ExecutionMetadata::GetCustomData(ByteSpan raw_bytes) {
  size_t cmp_size = 0;
  if (!ReadCmpDataSize(raw_bytes, cmp_size) || raw_bytes.empty()) return {};
  return raw_bytes.subspan(kHeaderSize + cmp_size);
}

void ExecutionMetadata::SetCustomData(ByteSpan custom_data) {
  ByteArray custom_copy;
  if (Overlaps(raw_bytes, custom_data)) {
    custom_copy.assign(custom_data.begin(), custom_data.end());
    custom_data = custom_copy;
  }
  size_t cmp_size = 0;
  if (!ReadCmpDataSize(raw_bytes, cmp_size)) {
    raw_bytes.clear();
    cmp_size = 0;
  }
  if (custom_data.empty()) {
    if (cmp_size == 0) {
      raw_bytes.clear();
    } else {
      raw_bytes.resize(kHeaderSize + cmp_size);
    }
    return;
  }
  if (raw_bytes.empty()) {
    raw_bytes.assign(kHeaderSize, 0);
  } else {
    raw_bytes.resize(kHeaderSize + cmp_size);
  }
  raw_bytes.insert(raw_bytes.end(), custom_data.begin(), custom_data.end());
}

}  // namespace fuzztest::internal
