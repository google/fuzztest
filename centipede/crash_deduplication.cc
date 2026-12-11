// Copyright 2025 The Centipede Authors.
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

#include "./centipede/crash_deduplication.h"

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <filesystem>  // NOLINT
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "absl/container/flat_hash_map.h"
#include "absl/container/flat_hash_set.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/time/clock.h"
#include "absl/time/clock_interface.h"
#include "absl/time/time.h"
#include "absl/types/span.h"
#include "./centipede/centipede_callbacks.h"
#include "./centipede/corpus_io.h"
#include "./centipede/crash_summary.h"
#include "./centipede/environment.h"
#include "./centipede/runner_result.h"
#include "./centipede/stop.h"
#include "./centipede/workdir.h"
#include "./common/crashing_input_filename.h"
#include "./common/defs.h"
#include "./common/hash.h"
#include "./common/logging.h"
#include "./common/remote_file.h"
#include "./common/status_macros.h"

namespace fuzztest::internal {
namespace {

constexpr size_t kMaxCrashInputCount = 10;

std::string GetInputFileName(std::string_view bug_id,
                             std::string_view crash_signature,
                             std::string_view input_signature) {
  return absl::StrCat(bug_id, "-", crash_signature, "-", input_signature);
}

// Returns true iff `sig` is a legacy crash signature for a crash in
// `category`. Legacy crash signatures were the hash of the (single-line) crash
// description, which is now the crash category (see `GetCrashCategory`).
bool IsLegacyCategorySignature(std::string_view sig,
                               std::string_view category) {
  if (sig == Hash(category)) return true;
  // Prior to dedicated fatal log sink handling, Abseil CHECK and LOG(FATAL)
  // failures terminated via abort() and were classified as SIGABRT.
  if ((category == "CHECK" || category == "LOG(FATAL)") &&
      sig == Hash("SIGABRT")) {
    return true;
  }
  return false;
}

struct CrashReport {
  CrashDetails details;
  std::string signature;
  std::string bug_id;
};

enum class ActionType {
  kTouch,
  kKeep,
  // Update the crash signature in-place while keeping the bug and input.
  kMigrateSignature,
  // Replace the input but keep the bug and signature.
  kReplaceInput,
  // Incubate the input and then replace it.
  kIncubateAndReplaceInput,
  kDelete
};

std::string_view ActionTypeToString(ActionType action_type) {
  switch (action_type) {
    case ActionType::kTouch:
      return "Touch";
    case ActionType::kKeep:
      return "Keep";
    case ActionType::kMigrateSignature:
      return "MigrateSignature";
    case ActionType::kReplaceInput:
      return "ReplaceInput";
    case ActionType::kIncubateAndReplaceInput:
      return "IncubateAndReplaceInput";
    case ActionType::kDelete:
      return "Delete";
  }
  return "Unknown";
}

struct ExistingCrash {
  CrashReport crash_report;
  std::string new_signature;
  bool was_attempted = false;
};

struct IncubatingCrash {
  CrashDetails details;
  std::string new_signature;
  bool was_attempted = false;
};

struct ExistingCrashAction {
  const ExistingCrash& existing_crash;
  ActionType action_type;
  std::optional<CrashDetails> new_details;
  std::string reason;
};

absl::StatusOr<std::vector<std::string>> ListFilesSortedByMTime(
    const std::filesystem::path& dir) {
  ASSIGN_OR_RETURN_IF_NOT_OK(
      std::vector<std::string> files,
      RemoteListFiles(dir.string(), /*recursively=*/false));

  struct FileWithMTime {
    std::string path;
    absl::Time mtime;
  };
  std::vector<FileWithMTime> files_with_mtime;
  files_with_mtime.reserve(files.size());
  for (std::string& file : files) {
    ASSIGN_OR_RETURN_IF_NOT_OK(absl::Time mtime, RemoteFileGetMTime(file));
    files_with_mtime.push_back({std::move(file), mtime});
  }

  // Sort ascending by mtime (oldest first) so crashes starved from previous
  // runs or closest to TTL expiry are replayed first. Use path as a
  // deterministic tie-breaker.
  std::sort(files_with_mtime.begin(), files_with_mtime.end(),
            [](const FileWithMTime& a, const FileWithMTime& b) {
              return std::tie(a.mtime, a.path) < std::tie(b.mtime, b.path);
            });

  std::vector<std::string> sorted_files;
  sorted_files.reserve(files_with_mtime.size());
  for (auto& item : files_with_mtime) {
    sorted_files.push_back(std::move(item.path));
  }
  return sorted_files;
}

absl::StatusOr<std::vector<ExistingCrash>> ReadExistingCrashes(
    const std::filesystem::path& crashing_dir) {
  std::vector<ExistingCrash> existing_crashes;
  ASSIGN_OR_RETURN_IF_NOT_OK(const std::vector<std::string> input_files,
                             ListFilesSortedByMTime(crashing_dir));

  existing_crashes.reserve(input_files.size());
  for (const std::string& input_file : input_files) {
    auto input_file_components = ParseCrashingInputFilename(input_file);
    ExistingCrash existing;
    existing.crash_report.details.input_path = input_file;

    if (input_file_components.ok()) {
      existing.crash_report.bug_id = input_file_components->bug_id;
      existing.crash_report.signature = input_file_components->crash_signature;
      existing.crash_report.details.input_signature =
          input_file_components->input_signature;
    } else {
      existing.crash_report.signature = "";
      existing.crash_report.bug_id = "";
    }
    existing_crashes.push_back(std::move(existing));
  }
  return existing_crashes;
}

absl::StatusOr<std::vector<IncubatingCrash>> ReadIncubatingCrashes(
    const std::filesystem::path& incubating_dir) {
  std::vector<IncubatingCrash> incubating_crashes;
  ASSIGN_OR_RETURN_IF_NOT_OK(const std::vector<std::string> input_files,
                             ListFilesSortedByMTime(incubating_dir));

  incubating_crashes.reserve(input_files.size());
  for (const std::string& input_file : input_files) {
    IncubatingCrash incubating;
    incubating.details.input_path = input_file;
    incubating.details.input_signature =
        std::filesystem::path(input_file).filename().string();
    incubating_crashes.push_back(std::move(incubating));
  }
  return incubating_crashes;
}

struct CrashReplayTask {
  CrashDetails& details;
  std::string& new_signature;
  bool& was_attempted;
  ByteArray input_bytes;
};

std::optional<CrashReplayTask> ToCrashReplayTask(ExistingCrash& existing) {
  if (existing.crash_report.signature.empty()) return std::nullopt;
  return CrashReplayTask{existing.crash_report.details, existing.new_signature,
                         existing.was_attempted};
}

std::optional<CrashReplayTask> ToCrashReplayTask(IncubatingCrash& incubating) {
  return CrashReplayTask{incubating.details, incubating.new_signature,
                         incubating.was_attempted};
}

template <typename CrashT>
absl::StatusOr<std::vector<CrashReplayTask>> ToCrashReplayTasks(
    absl::Span<CrashT> raw_crashes) {
  std::vector<CrashReplayTask> crashes;
  crashes.reserve(raw_crashes.size());
  for (CrashT& raw_crash : raw_crashes) {
    std::optional<CrashReplayTask> crash = ToCrashReplayTask(raw_crash);
    if (!crash.has_value()) continue;
    RETURN_IF_NOT_OK(
        RemoteFileGetContents(crash->details.input_path, crash->input_bytes));
    crashes.push_back(*std::move(crash));
  }
  return crashes;
}

// Returns a human-readable reason why a crash replay batch did not complete.
// The returned view may refer to `batch_result`, so it must not outlive it.
std::string_view IncompleteReplayReason(bool stopped,
                                        const BatchResult& batch_result) {
  if (stopped) return "replay was stopped";
  if (batch_result.failure_description() == kExecutionFailurePerBatchTimeout) {
    return "per-batch timeout exceeded";
  }
  return batch_result.failure_description();
}

// Attempts to replay `crash` up to `max_attempts` times in a single batch.
// Marks `crash` as attempted only if the crash reproduced or all
// `max_attempts` inputs ran without it reproducing.
// Returns false if execution was stopped by `stop_condition`.
bool ReplayCrash(
    CentipedeCallbacks& callbacks, const Environment& env,
    const StopCondition& stop_condition, size_t max_attempts,
    const absl::flat_hash_map<std::string, ByteArray>& input_metadata,
    CrashReplayTask& crash) {
  if (stop_condition.ShouldStop()) return false;

  const std::vector<ByteSpan> inputs(max_attempts, crash.input_bytes);
  std::vector<ByteSpan> metadata;
  if (const auto it = input_metadata.find(Hash(crash.input_bytes));
      it != input_metadata.end()) {
    metadata.assign(max_attempts, it->second);
  }
  BatchResult batch_result;
  const bool success =
      callbacks.Execute(env.binary, inputs, metadata, batch_result);
  const bool stopped = stop_condition.ShouldStop();

  // The batch hit the global deadline or the per-batch timeout.
  const bool timed_out = stopped || batch_result.failure_description() ==
                                        kExecutionFailurePerBatchTimeout;
  // The batch found an input failure and did not time out.
  const bool reproduced =
      !success && batch_result.IsInputFailure() && !timed_out;
  // Every attempt ran without the crash reproducing.
  const bool completed_all_attempts =
      success && batch_result.num_outputs_read() >= max_attempts;

  if (reproduced) {
    crash.was_attempted = true;
    crash.new_signature = batch_result.failure_signature();
    crash.details.description = batch_result.failure_description();
    if (batch_result.num_outputs_read() > 0) {
      FUZZTEST_LOG(INFO) << "Crash reproduced on attempt "
                         << (batch_result.num_outputs_read() + 1) << " of "
                         << max_attempts << " for " << crash.details.input_path;
    }
  } else if (completed_all_attempts) {
    crash.was_attempted = true;
    if (max_attempts > 1) {
      FUZZTEST_LOG(INFO) << "Crash failed to reproduce after " << max_attempts
                         << " attempts for " << crash.details.input_path;
    }
  } else {
    FUZZTEST_LOG(WARNING) << "Crash replay incomplete after "
                          << batch_result.num_outputs_read() << " of "
                          << max_attempts << " attempts ("
                          << IncompleteReplayReason(stopped, batch_result)
                          << ") for " << crash.details.input_path;
  }

  return !stopped;
}

absl::Status ReplayCrashes(
    CentipedeCallbacks& callbacks, const Environment& env,
    const StopCondition& stop_condition,
    const absl::flat_hash_map<std::string, ByteArray>& input_metadata,
    absl::Span<CrashReplayTask> crashes) {
  for (CrashReplayTask& crash : crashes) {
    crash.new_signature.clear();
    crash.details.description.clear();
    crash.was_attempted = false;
  }

  const size_t max_attempts = std::max<size_t>(1, env.replay_crash_attempts);
  size_t num_attempted = 0;
  for (CrashReplayTask& crash : crashes) {
    const bool stopped = !ReplayCrash(callbacks, env, stop_condition,
                                      max_attempts, input_metadata, crash);
    if (crash.was_attempted) ++num_attempted;
    if (stopped) break;
  }

  if (num_attempted < crashes.size()) {
    FUZZTEST_LOG(WARNING) << "Crash replay completed for " << num_attempted
                          << " of " << crashes.size() << " crashes";
  }

  return absl::OkStatus();
}

absl::flat_hash_map<std::string, CrashDetails> FindNewCrashes(
    const absl::flat_hash_map<std::string, CrashDetails>&
        new_crashes_by_signature,
    absl::Span<const IncubatingCrash> incubating_crashes,
    absl::Span<const ExistingCrash> existing_crashes) {
  absl::flat_hash_map<std::string, CrashDetails> new_crashes;

  // Add new crashes from the current run.
  for (const auto& [signature, details] : new_crashes_by_signature) {
    new_crashes[signature] = details;
  }

  // Add reproducing incubating crashes.
  for (const auto& incubating : incubating_crashes) {
    if (!incubating.new_signature.empty()) {
      new_crashes[incubating.new_signature] = incubating.details;
    }
  }

  // Add reproducing existing crashes (highest priority)
  for (const auto& existing : existing_crashes) {
    if (!existing.new_signature.empty()) {
      new_crashes[existing.new_signature] = existing.crash_report.details;
    }
  }

  return new_crashes;
}

ExistingCrashAction ComputeExistingCrashAction(
    const ExistingCrash& existing,
    const absl::flat_hash_map<std::string, CrashDetails>& new_crashes,
    absl::flat_hash_set<std::string>& claimed_signatures) {
  const std::string& sig = existing.crash_report.signature;
  const std::string& sig_new = existing.new_signature;

  // If the crash was malformed (no signature), we delete it immediately.
  if (sig.empty()) {
    return {existing, ActionType::kDelete, std::nullopt,
            "Crash was malformed (empty signature)"};
  }

  if (sig == sig_new) {
    return {existing, ActionType::kTouch, std::nullopt,
            absl::StrCat("Crash reproduced with the same signature: ", sig)};
  }

  if (!sig_new.empty()) {
    if (IsLegacyCategorySignature(
            sig, GetCrashCategory(existing.crash_report.details.description)) &&
        claimed_signatures.insert(sig_new).second) {
      return {existing, ActionType::kMigrateSignature, std::nullopt,
              absl::StrCat("Crash reproduced with fine-grained signature '",
                           sig_new, "', migrating from crash-type signature '",
                           sig, "'")};
    }
  }

  // The signature changed, it no longer reproduces, or it was not attempted.
  auto it = new_crashes.find(sig);
  if (!existing.was_attempted) {
    if (it != new_crashes.end()) {
      return {existing, ActionType::kTouch, it->second,
              absl::StrCat("Crash replay was incomplete, but "
                           "active input reproduces signature '",
                           sig, "'")};
    }
    return {existing, ActionType::kKeep, std::nullopt,
            "Crash replay was incomplete; keeping on disk"};
  }
  if (it == new_crashes.end()) {
    // No input reproduces this signature anymore. Keep it on disk (subject to
    // TTL).
    std::string reason =
        sig_new.empty()
            ? absl::StrCat(
                  "Crash did not reproduce during replay, and no "
                  "active input reproduces signature '",
                  sig, "'; keeping on disk subject to TTL")
            : absl::StrCat("Crash reproduced with a different signature ('",
                           sig_new, "' != '", sig,
                           "'), and no active input reproduces signature '",
                           sig, "'; keeping on disk subject to TTL");
    return {existing, ActionType::kKeep, std::nullopt, std::move(reason)};
  }

  // We have an input for this crash signature.
  if (it->second.input_signature ==
      existing.crash_report.details.input_signature) {
    // The crashing input is the same which means that this input is flaky.
    // Just touch it.
    std::string reason =
        sig_new.empty()
            ? absl::StrCat(
                  "Crash did not reproduce during replay, but active "
                  "input for signature '",
                  sig, "' is identical, indicating a flaky crash")
            : absl::StrCat("Crash reproduced with a different signature ('",
                           sig_new, "' != '", sig,
                           "'), but active input for signature '", sig,
                           "' is identical, indicating a flaky crash");
    return {existing, ActionType::kTouch, it->second, std::move(reason)};
  }

  if (sig_new.empty()) {
    // The old crash did not reproduce at all. Move it to incubating and
    // replace.
    return {existing, ActionType::kIncubateAndReplaceInput, it->second,
            absl::StrCat("Crash did not reproduce during replay; moving old "
                         "input to incubating and replacing with new input for "
                         "signature '",
                         sig, "'")};
  }

  // The old crash reproduced with a different signature. Replace it.
  return {
      existing, ActionType::kReplaceInput, it->second,
      absl::StrCat("Crash reproduced with a different signature ('", sig_new,
                   "' != '", sig,
                   "'); replacing with new input for signature '", sig, "'")};
}

void LogExistingCrashAction(const ExistingCrashAction& action) {
  FUZZTEST_LOG(INFO) << "Action: " << ActionTypeToString(action.action_type)
                     << " for existing crash '"
                     << action.existing_crash.crash_report.details.input_path
                     << "'. Reason: " << action.reason << ".";
}

std::vector<ExistingCrashAction> ComputeExistingCrashActions(
    absl::Span<const ExistingCrash> existing_crashes,
    const absl::flat_hash_map<std::string, CrashDetails>& new_crashes) {
  absl::flat_hash_set<std::string> claimed_signatures;
  for (const auto& existing : existing_crashes) {
    if (!existing.crash_report.signature.empty()) {
      claimed_signatures.insert(existing.crash_report.signature);
    }
  }

  std::vector<ExistingCrashAction> actions;
  actions.reserve(existing_crashes.size());
  for (const auto& existing : existing_crashes) {
    actions.push_back(
        ComputeExistingCrashAction(existing, new_crashes, claimed_signatures));
    LogExistingCrashAction(actions.back());
  }
  return actions;
}

std::string GenerateBugId(std::string_view input_signature) {
  return Hash(absl::StrCat(absl::FormatTime(absl::Now()), input_signature));
}

absl::Status WriteCrashToFile(const std::filesystem::path& crashing_dir,
                              std::string_view bug_id,
                              std::string_view crash_signature,
                              const CrashDetails& details,
                              CrashSummary& crash_summary) {
  std::string new_input_file_name =
      GetInputFileName(bug_id, crash_signature, details.input_signature);
  std::filesystem::path new_input_path = crashing_dir / new_input_file_name;

  if (details.input_path != new_input_path.string()) {
    RETURN_IF_NOT_OK(
        RemoteFileCopy(details.input_path, new_input_path.string()));
  }

  crash_summary.AddCrash(
      {/*id=*/new_input_file_name,
       /*category=*/std::string(GetCrashCategory(details.description)),
       std::string(crash_signature), details.description});
  return absl::OkStatus();
}

absl::flat_hash_map<std::string, CrashReport> GenerateNewCrashReports(
    const absl::flat_hash_map<std::string, CrashDetails>& new_crashes,
    absl::Span<const ExistingCrashAction> actions) {
  absl::flat_hash_set<std::string> existing_sigs;
  for (const auto& action : actions) {
    if (action.action_type == ActionType::kDelete) continue;
    const std::string& sig = action.action_type == ActionType::kMigrateSignature
                                 ? action.existing_crash.new_signature
                                 : action.existing_crash.crash_report.signature;
    if (!sig.empty()) {
      existing_sigs.insert(sig);
    }
  }

  absl::flat_hash_map<std::string, CrashReport> new_crash_reports;
  for (const auto& [signature, details] : new_crashes) {
    if (existing_sigs.contains(signature)) {
      continue;
    }
    std::string bug_id = GenerateBugId(details.input_signature);
    new_crash_reports[signature] = CrashReport{details, signature, bug_id};
  }
  return new_crash_reports;
}

absl::Status TouchCrash(const ExistingCrash& existing,
                        const std::optional<CrashDetails>& new_details,
                        CrashSummary& crash_summary) {
  RETURN_IF_NOT_OK(
      RemotePathTouchExistingFile(existing.crash_report.details.input_path));

  const std::string& description =
      new_details.has_value() ? new_details->description
                              : existing.crash_report.details.description;

  crash_summary.AddCrash({
      /*id=*/std::filesystem::path(existing.crash_report.details.input_path)
          .filename()
          .string(),
      /*category=*/std::string(GetCrashCategory(description)),
      existing.crash_report.signature,
      description,
  });
  return absl::OkStatus();
}

absl::Status ExecuteExistingCrashPreservationActions(
    const std::filesystem::path& crashing_dir,
    absl::Span<const ExistingCrashAction> actions,
    CrashSummary& crash_summary) {
  for (const auto& action : actions) {
    const auto& existing = action.existing_crash;

    switch (action.action_type) {
      case ActionType::kTouch:
        RETURN_IF_NOT_OK(
            TouchCrash(existing, action.new_details, crash_summary));
        break;

      case ActionType::kMigrateSignature:
        RETURN_IF_NOT_OK(WriteCrashToFile(
            crashing_dir, existing.crash_report.bug_id, existing.new_signature,
            existing.crash_report.details, crash_summary));
        break;

      case ActionType::kReplaceInput:
      case ActionType::kIncubateAndReplaceInput:
        RETURN_IF_NOT_OK(WriteCrashToFile(crashing_dir,
                                          existing.crash_report.bug_id,
                                          existing.crash_report.signature,
                                          *action.new_details, crash_summary));
        break;

      case ActionType::kKeep:
      case ActionType::kDelete:
        break;
    }
  }
  return absl::OkStatus();
}

absl::Status ExecuteExistingCrashDestructiveActions(
    const std::filesystem::path& incubating_dir,
    absl::Span<const ExistingCrashAction> actions) {
  for (const auto& action : actions) {
    const auto& existing = action.existing_crash;

    switch (action.action_type) {
      case ActionType::kDelete:
      case ActionType::kMigrateSignature:
      case ActionType::kReplaceInput:
        RETURN_IF_NOT_OK(RemotePathDelete(
            existing.crash_report.details.input_path, /*recursively=*/false));
        break;

      case ActionType::kIncubateAndReplaceInput: {
        std::filesystem::path dest_path =
            incubating_dir / existing.crash_report.details.input_signature;
        RETURN_IF_NOT_OK(RemoteFileRename(
            existing.crash_report.details.input_path, dest_path.string()));
        break;
      }

      case ActionType::kKeep:
      case ActionType::kTouch:
        break;
    }
  }
  return absl::OkStatus();
}

absl::Status WriteNewCrashes(
    const std::filesystem::path& crashing_dir,
    const absl::flat_hash_map<std::string, CrashReport>& new_crash_reports,
    size_t num_new_allowed, CrashSummary& crash_summary) {
  size_t new_signatures_written = 0;
  for (const auto& [signature, report] : new_crash_reports) {
    if (new_signatures_written < num_new_allowed) {
      FUZZTEST_LOG(INFO) << "Action: StoreNewCrash for signature '" << signature
                         << "' (input: " << report.details.input_signature
                         << ", bug_id: " << report.bug_id << ") to '"
                         << crashing_dir.string()
                         << "'. Reason: New crash signature discovered.";
      RETURN_IF_NOT_OK(WriteCrashToFile(crashing_dir, report.bug_id,
                                        report.signature, report.details,
                                        crash_summary));
      ++new_signatures_written;
    } else {
      FUZZTEST_LOG(WARNING)
          << "Reached the maximum number of crash inputs: "
          << kMaxCrashInputCount
          << ". Not storing new crash with signature: " << signature;
    }
  }
  return absl::OkStatus();
}

absl::Status CleanUpIncubating(
    const std::filesystem::path& incubating_dir,
    absl::Span<const IncubatingCrash> incubating_crashes) {
  for (const auto& incubating : incubating_crashes) {
    if (!incubating.new_signature.empty()) {
      FUZZTEST_LOG(INFO) << "Action: CleanUpIncubating for '"
                         << incubating.details.input_path
                         << "'. Reason: Input reproduced with signature '"
                         << incubating.new_signature
                         << "' and graduated from incubation.";
      RETURN_IF_NOT_OK(RemotePathDelete(incubating.details.input_path,
                                        /*recursively=*/false));
    }
  }
  return absl::OkStatus();
}

absl::Status MoveExpiredCrashesToRegression(
    const std::filesystem::path& source_dir,
    const std::filesystem::path& regression_dir, absl::Duration ttl,
    absl::Clock& clock) {
  if (!RemotePathExists(source_dir.string())) {
    return absl::OkStatus();
  }
  ASSIGN_OR_RETURN_IF_NOT_OK(
      const std::vector<std::string> active_crash_files,
      RemoteListFiles(source_dir.string(), /*recursively=*/false));

  absl::Time now = clock.TimeNow();

  for (const std::string& file_path : active_crash_files) {
    ASSIGN_OR_RETURN_IF_NOT_OK(absl::Time mtime, RemoteFileGetMTime(file_path));

    if (now - mtime > ttl) {
      auto input_file_components = ParseCrashingInputFilename(file_path);
      std::string dest_filename;
      if (input_file_components.ok()) {
        dest_filename = input_file_components->input_signature;
      } else {
        dest_filename = std::filesystem::path(file_path).filename().string();
      }

      std::filesystem::path dest_path = regression_dir / dest_filename;
      FUZZTEST_LOG(INFO) << "Action: MoveToRegression for '" << file_path
                         << "' -> '" << dest_path.string()
                         << "'. Reason: Crash expired (not reproduced for "
                         << (now - mtime) << " > TTL " << ttl << ").";
      RETURN_IF_NOT_OK(RemoteFileRename(file_path, dest_path.string()));
    }
  }
  return absl::OkStatus();
}

}  // namespace

absl::flat_hash_map<std::string, CrashDetails> GetCrashesFromWorkdir(
    const WorkDir& workdir, size_t total_shards) {
  const bool fail_on_empty_crash_metadata =
      std::getenv("FUZZTEST_FAIL_ON_EMPTY_CRASH_METADATA") != nullptr;
  absl::flat_hash_map<std::string, CrashDetails> crashes;
  for (size_t shard_idx = 0; shard_idx < total_shards; ++shard_idx) {
    std::vector<std::string> crashing_input_paths =
        // The crash reproducer directory may contain subdirectories with
        // input files that don't individually cause a crash. We ignore those
        // for now and don't list the files recursively.
        ValueOrDie(
            RemoteListFiles(workdir.CrashReproducerDirPaths().Shard(shard_idx),
                            /*recursively=*/false));
    const std::filesystem::path crash_metadata_dir =
        workdir.CrashMetadataDirPaths().Shard(shard_idx);

    for (std::string& crashing_input_path : crashing_input_paths) {
      std::string crashing_input_file_name =
          std::filesystem::path(crashing_input_path).filename().string();
      const std::string crash_signature_path =
          (crash_metadata_dir / absl::StrCat(crashing_input_file_name, ".sig"))
              .string();
      std::string crash_signature;
      const absl::Status status =
          RemoteFileGetContents(crash_signature_path, crash_signature);
      if (!status.ok()) {
        FUZZTEST_LOG(WARNING)
            << "Ignoring crashing input " << crashing_input_file_name
            << " due to failure to read the crash signature: " << status;
        continue;
      }
      if (crash_signature.empty()) {
        FUZZTEST_LOG_IF(FATAL, fail_on_empty_crash_metadata)
            << "Empty crash signature for " << crashing_input_file_name;
        FUZZTEST_LOG(ERROR)
            << "Ignoring crashing input " << crashing_input_file_name
            << " due to empty crash signature. This is an internal error; "
               "please report it to the FuzzTest team!";
        continue;
      }
      if (crashes.contains(crash_signature)) continue;

      const std::string crash_description_path =
          (crash_metadata_dir / absl::StrCat(crashing_input_file_name, ".desc"))
              .string();
      std::string crash_description;
      const absl::Status description_status =
          RemoteFileGetContents(crash_description_path, crash_description);
      if (!description_status.ok()) {
        FUZZTEST_LOG(WARNING)
            << "Ignoring crashing input " << crashing_input_file_name
            << " due to failure to read the crash description: "
            << description_status;
        continue;
      }
      if (crash_description.empty()) {
        FUZZTEST_LOG_IF(FATAL, fail_on_empty_crash_metadata)
            << "Empty crash description for " << crashing_input_file_name;
        FUZZTEST_LOG(ERROR)
            << "Ignoring crashing input " << crashing_input_file_name
            << " due to empty crash description. This is an internal error; "
               "please report it to the FuzzTest team!";
        continue;
      }
      crashes.insert(
          {std::move(crash_signature),
           // Centipede uses the input signature (i.e., the hash of the input)
           // for the crashing input's file name in the workdir.
           CrashDetails{/*input_signature=*/std::move(crashing_input_file_name),
                        /*description=*/std::move(crash_description),
                        /*input_path=*/std::move(crashing_input_path)}});
    }
  }
  return crashes;
}

absl::Status OrganizeCrashingInputs(
    const std::filesystem::path& regression_dir,
    const std::filesystem::path& crashing_dir,
    const std::filesystem::path& incubating_dir, const Environment& env,
    CentipedeCallbacksFactory& callbacks_factory,
    const absl::flat_hash_map<std::string, CrashDetails>&
        new_crashes_by_signature,
    CrashSummary& crash_summary, StopCondition& stop_condition,
    absl::Duration regression_ttl, absl::Clock& clock) {
  RETURN_IF_NOT_OK(RemoteMkdir(crashing_dir.string()));
  RETURN_IF_NOT_OK(RemoteMkdir(regression_dir.string()));
  RETURN_IF_NOT_OK(RemoteMkdir(incubating_dir.string()));

  ASSIGN_OR_RETURN_IF_NOT_OK(auto existing_crashes,
                             ReadExistingCrashes(crashing_dir));
  ASSIGN_OR_RETURN_IF_NOT_OK(auto incubating_crashes,
                             ReadIncubatingCrashes(incubating_dir));

  absl::flat_hash_map<std::string, ByteArray> input_metadata;
  if (!env.read_only_input_metadata_dir.empty() &&
      (!existing_crashes.empty() || !incubating_crashes.empty())) {
    input_metadata = ReadInputMetadataFromDir(env.read_only_input_metadata_dir);
  }

  ScopedCentipedeCallbacks scoped_callbacks(callbacks_factory, env,
                                            stop_condition);
  ASSIGN_OR_RETURN_IF_NOT_OK(
      std::vector<CrashReplayTask> existing_to_replay,
      ToCrashReplayTasks(absl::MakeSpan(existing_crashes)));
  RETURN_IF_NOT_OK(ReplayCrashes(*scoped_callbacks.callbacks(), env,
                                 stop_condition, input_metadata,
                                 absl::MakeSpan(existing_to_replay)));
  ASSIGN_OR_RETURN_IF_NOT_OK(
      std::vector<CrashReplayTask> incubating_to_replay,
      ToCrashReplayTasks(absl::MakeSpan(incubating_crashes)));
  RETURN_IF_NOT_OK(ReplayCrashes(*scoped_callbacks.callbacks(), env,
                                 stop_condition, input_metadata,
                                 absl::MakeSpan(incubating_to_replay)));

  absl::flat_hash_map<std::string, CrashDetails> new_crashes = FindNewCrashes(
      new_crashes_by_signature, incubating_crashes, existing_crashes);

  std::vector<ExistingCrashAction> actions =
      ComputeExistingCrashActions(existing_crashes, new_crashes);

  absl::flat_hash_map<std::string, CrashReport> new_crash_reports =
      GenerateNewCrashReports(new_crashes, actions);

  RETURN_IF_NOT_OK(ExecuteExistingCrashPreservationActions(
      crashing_dir, actions, crash_summary));

  size_t num_new_allowed = kMaxCrashInputCount > existing_crashes.size()
                               ? kMaxCrashInputCount - existing_crashes.size()
                               : 0;

  RETURN_IF_NOT_OK(WriteNewCrashes(crashing_dir, new_crash_reports,
                                   num_new_allowed, crash_summary));

  RETURN_IF_NOT_OK(
      ExecuteExistingCrashDestructiveActions(incubating_dir, actions));

  RETURN_IF_NOT_OK(CleanUpIncubating(incubating_dir, incubating_crashes));

  RETURN_IF_NOT_OK(MoveExpiredCrashesToRegression(crashing_dir, regression_dir,
                                                  regression_ttl, clock));
  RETURN_IF_NOT_OK(MoveExpiredCrashesToRegression(
      incubating_dir, regression_dir, regression_ttl, clock));

  return absl::OkStatus();
}

}  // namespace fuzztest::internal
