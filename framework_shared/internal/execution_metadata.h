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

// Abstraction of metadata collected from executions that does not
// contribute to coverage: CMP hints for mutation, and opaque custom data
// attached by the test framework (e.g., for differential testing).
//
// This library is for both engine and runner.

#ifndef FUZZTEST_FRAMEWORK_SHARED_INTERNAL_EXECUTION_METADATA_H_
#define FUZZTEST_FRAMEWORK_SHARED_INTERNAL_EXECUTION_METADATA_H_

#include <functional>
#include <utility>

#include "./common/defs.h"

namespace fuzztest::internal {

struct ExecutionMetadata {
  // Appends a CMP entry comparing `a` and `b` to the metadata. Returns false if
  // the entry cannot be appended or if `raw_bytes` is malformed. Returns true
  // otherwise.
  bool AppendCmpEntry(ByteSpan a, ByteSpan b);

  // Enumerates through all CMP entries in `raw_bytes` by calling `callback` on
  // each of them. Returns false if `raw_bytes` is malformed or has invalid CMP
  // entries. Returns true otherwise.
  static bool ForEachCmpEntry(ByteSpan raw_bytes,
                              std::function<void(ByteSpan, ByteSpan)> callback);
  bool ForEachCmpEntry(std::function<void(ByteSpan, ByteSpan)> callback) const {
    return ForEachCmpEntry(raw_bytes, std::move(callback));
  }

  // Returns a view of the raw CMP entries (`[size][value0][value1]...`), or
  // empty if none or if `raw_bytes` is malformed.
  static ByteSpan GetCmpData(ByteSpan raw_bytes);
  ByteSpan GetCmpData() const { return GetCmpData(raw_bytes); }

  // Replaces both the CMP data and custom data sections in a single pass,
  // reusing `raw_bytes` capacity when possible. Clears `raw_bytes` if both
  // sections are empty.
  void Set(ByteSpan cmp_data, ByteSpan custom_data);

  // Replaces the CMP data section with `cmp_data`, preserving any custom data.
  // Clears `raw_bytes` if both sections become empty.
  void SetCmpData(ByteSpan cmp_data);

  // Returns a view of the opaque custom data attached by the test framework
  // (e.g., differential testing records), or empty if none or if `raw_bytes` is
  // malformed.
  static ByteSpan GetCustomData(ByteSpan raw_bytes);
  ByteSpan GetCustomData() const { return GetCustomData(raw_bytes); }

  // Replaces the custom data section with `custom_data`, preserving any CMP
  // data. Clears `raw_bytes` if both sections become empty.
  void SetCustomData(ByteSpan custom_data);

  // Clears all metadata.
  void Clear() { raw_bytes.clear(); }

  // Metadata is stored in one ByteArray to minimize RAM consumption and avoid
  // extra serialization copies.
  //
  // Empty when both CMP data and custom data are empty. Otherwise:
  //  * `cmp_data_size` (`uint32_t`)
  //  * `cmp_data` (`cmp_data_size` bytes), where each CMP arg pair is stored as
  //    * `size` (1-byte value)
  //    * `value0` (`size` bytes)
  //    * `value1` (`size` bytes)
  //  * `custom_data` (remaining bytes, opaque to the engine)
  ByteArray raw_bytes;
};

}  // namespace fuzztest::internal

#endif  // FUZZTEST_FRAMEWORK_SHARED_INTERNAL_EXECUTION_METADATA_H_
