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
  FuzzTestSignalHandlerConfig config = {0};
  FuzzTestInstallSignalHandlers(NULL);
  FuzzTestResetCrashState();
  if (!FuzzTestReportCrashWithStackSignature("CHECK", 5)) return 1;
  if (FuzzTestReportCrashWithStackSignature("SIGABRT", 7)) return 1;
  FuzzTestResetCrashState();
  if (!FuzzTestReportCrash("SIGSEGV", 7, "SIGSEGV:Foo", 11)) {
    return 1;
  }
  FuzzTestResetCrashState();
  (void)FuzzTestIsSignalHandlerDisabled("SIGSEGV", 7);
  (void)config;
  return 0;
}
