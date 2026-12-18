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

#include <stddef.h>

#include "./framework_shared/crash_reporting.h"

int main(void) {
  FuzzTestCrashMetadata metadata = {0};
  FuzzTestResetCrashState();
  FuzzTestGetCrashMetadata(&metadata);
  if (metadata.crash_type != NULL) return 1;
  if (!FuzzTestRecordCrash("SIGSEGV", 7, "SIGSEGV:Foo", 11)) return 1;
  FuzzTestGetCrashMetadata(&metadata);
  if (metadata.crash_type == NULL || metadata.crash_type_size != 7) return 1;
  if (metadata.crash_signature == NULL || metadata.crash_signature_size != 11) {
    return 1;
  }
  FuzzTestResetCrashState();
  if (!FuzzTestRecordStackCrash("CHECK", 5)) return 1;
  FuzzTestResetCrashState();
  if (!FuzzTestRecordAssertionFailure("CHECK", 5, "my_key", 6)) return 1;
  FuzzTestGetCrashMetadata(&metadata);
  if (metadata.assertion_failure_key == NULL ||
      metadata.assertion_failure_key_size != 6) {
    return 1;
  }
  FuzzTestResetCrashState();
  return 0;
}
