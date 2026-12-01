// Copyright 2022 The Centipede Authors.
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

#ifndef THIRD_PARTY_CENTIPEDE_SEED_CORPUS_MAKER_LIB_H_
#define THIRD_PARTY_CENTIPEDE_SEED_CORPUS_MAKER_LIB_H_

#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "./centipede/feature.h"
#include "./common/defs.h"

namespace fuzztest::internal {

// Native struct used by the seed corpus library for seed corpus source.
//
// TODO(b/362576261): Currently this is mirroring the `proto::SeedCorpusSource`
// proto. But in the future it may change with the core seeding API - any
// difference is commented below.
struct SeedCorpusSource {
  std::string dir_glob;
  // Source directories to use in addition to the ones matching `dir_glob`.
  // Unlike the `dir_glob` matches, these are always used and are not limited by
  // `num_recent_dirs`.
  std::vector<std::string> src_dirs;
  // The max number of the most recent (i.e. lexicographically last) dirs
  // matching `dir_glob` to use. Does not apply to `src_dirs`.
  uint32_t num_recent_dirs = 0;
  std::string shard_rel_glob;
  // A path prefix relative to the source dirs used to find corpus shards.
  std::optional<std::string> shard_rel_prefix;
  // If non-empty, will be used to glob the individual input files (with one
  // input in each file) in the source dirs. Any files matching `shard_rel_glob`
  // will be skipped.
  std::string individual_input_rel_glob;
  // A path relative to the source dirs used to find individual input files
  // (with one input in each file). By default it must be non-empty and names
  // exactly one file in each source dir. Must not be specified together with
  // `individual_input_rel_glob`. Any files matching the corpus shards will be
  // skipped.
  std::optional<std::string> individual_input_rel_path;
  // If true, `individual_input_rel_path` is used as a path prefix instead: all
  // the files in the same dir whose names start with the last component of the
  // path are used. In particular, the empty path matches all the files directly
  // under the source dirs.
  bool individual_input_rel_path_is_prefix = false;
  std::variant<float, uint32_t> sampled_fraction_or_count;

  std::string features_start_point;

  // Not in the proto: if true, errors reading this source are logged and the
  // source is skipped instead of failing the seed corpus generation. Useful for
  // optional sources that must not break fuzzing, e.g., read-only seed corpus
  // databases.
  bool ignore_errors = false;
};

// Native struct used by the seed corpus library for seed corpus destination.
//
// TODO(b/362576261): Currently this is mirroring the
// `proto::SeedCorpusDestination` proto. But in the future it may change with
// the core seeding API.
struct SeedCorpusDestination {
  std::string dir_path;
  std::string shard_rel_glob;
  // A path prefix relative to `dir_path` to generate output shards.
  std::optional<std::string> shard_rel_prefix;
  uint32_t shard_index_digits;
  uint32_t num_shards;
};

// Native struct used by the seed corpus library for seed corpus configuration.
//
// TODO(b/362576261): Currently this is mirroring the `proto::SeedCorpusConfig`
// proto. But in the future it may change with the core seeding API.
struct SeedCorpusConfig {
  std::vector<SeedCorpusSource> sources;
  SeedCorpusDestination destination;
};

using InputAndFeatures = std::pair<ByteArray, FeatureVec>;
using InputAndFeaturesVec = std::vector<InputAndFeatures>;

// Extracts a sample of corpus elements from `source` and appends the results to
// `elements`. `source` defines the locations of the corpus shards and the size
// of the sample.
//
// `coverage_binary_name` should be the basename of the coverage binary for
// which the seed corpus is to be created, and the `coverage_binary_hash` should
// be the hash of that binary. If a corpus shard file found in the source
// directory contains a matching features shard file in the
// <coverage_binary_name>-<coverage_binary_hash> subdir, the matching features
// will be copied over to `elements`; otherwise, and empty `FeatureVec` will be
// used instead.
absl::Status SampleSeedCorpusElementsFromSource(  //
    const SeedCorpusSource& source,               //
    std::string_view coverage_binary_name,        //
    std::string_view coverage_binary_hash,        //
    InputAndFeaturesVec& elements);

// Writes seed corpus `elements` to `destination`. Any previously existing
// corpus shard files matching `destination.shard_glob()` will be deleted
// before writing (even if writing subsequently fails).
//
// `coverage_binary_name` should be the basename of the coverage binary for
// which the seed corpus is to be created, and the `coverage_binary_hash` should
// be the hash of that binary. The features in each `FeatureVec` of the
// `elements` will be saved to a features shard file under
// <coverage_binary_name>-<coverage_binary_hash> subdir of the destination.
absl::Status WriteSeedCorpusElementsToDestination(  //
    const InputAndFeaturesVec& elements,            //
    std::string_view coverage_binary_name,          //
    std::string_view coverage_binary_hash,          //
    const SeedCorpusDestination& destination);

// Reads and samples seed corpus elements from all the sources and writes the
// results to the destination, as defined in `config`. The paths and globs in
// `config` can be relative paths: in that case, they are resolved to absolute
// using as the base dir.
//
// `coverage_binary_name` should be the basename of the coverage binary for
// which the seed corpus is to be created, and the `coverage_binary_hash` should
// be the hash of that binary. The features matching each sampled source corpus
// element will be copied over from the
// <coverage_binary_name>-<coverage_binary_hash> subdir of the source to the
// same subdir of the destination.
absl::Status GenerateSeedCorpusFromConfig(  //
    const SeedCorpusConfig& config,         //
    std::string_view coverage_binary_name,  //
    std::string_view coverage_binary_hash);

}  // namespace fuzztest::internal

#endif  // THIRD_PARTY_CENTIPEDE_SEED_CORPUS_MAKER_LIB_H_
