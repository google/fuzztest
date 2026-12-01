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

#include "./centipede/seed_corpus_maker_lib.h"

#include <cmath>
#include <cstddef>
#include <filesystem>  // NOLINT
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/strings/str_cat.h"
#include "./centipede/feature.h"
#include "./centipede/workdir.h"
#include "./common/defs.h"
#include "./common/logging.h"  // IWYU pragma: keep
#include "./common/remote_file.h"
#include "./common/test_util.h"

namespace fuzztest::internal {
namespace {

namespace fs = std::filesystem;

using ::testing::IsSubsetOf;
using ::testing::IsSupersetOf;
using ::testing::UnitTest;
using ::testing::UnorderedElementsAre;

inline constexpr auto kIdxDigits = WorkDir::kDigitsInShardIndex;

enum ShardType { kNormal, kDistilled };

void VerifyShardsExist(            //
    std::string_view workdir,      //
    std::string_view binary_name,  //
    std::string_view binary_hash,  //
    size_t num_shards,             //
    ShardType shard_type) {
  const WorkDir wd{
      std::string{workdir},
      std::string{binary_name},
      std::string{binary_hash},
      /*my_shard_index=*/0,
  };
  const WorkDir::PathShards corpus_file_paths =
      shard_type == kNormal ? wd.CorpusFilePaths()
                            : wd.DistilledCorpusFilePaths();
  const WorkDir::PathShards features_file_paths =
      shard_type == kNormal ? wd.FeaturesFilePaths()
                            : wd.DistilledFeaturesFilePaths();
  for (int shard = 0; shard < num_shards + 2; ++shard) {
    if (shard < num_shards) {
      ASSERT_TRUE(fs::exists(corpus_file_paths.Shard(shard)))
          << VV(shard) << VV(corpus_file_paths.Shard(shard));
      ASSERT_TRUE(fs::exists(features_file_paths.Shard(shard)))
          << VV(shard) << VV(features_file_paths.Shard(shard));
    } else {
      ASSERT_FALSE(fs::exists(corpus_file_paths.Shard(shard)))
          << VV(shard) << VV(corpus_file_paths.Shard(shard));
      ASSERT_FALSE(fs::exists(features_file_paths.Shard(shard)))
          << VV(shard) << VV(features_file_paths.Shard(shard));
    }
  }
}

void VerifyDumpedConfig(           //
    std::string_view workdir,      //
    std::string_view binary_name,  //
    std::string_view binary_hash) {
  const WorkDir wd{
      std::string{workdir},
      std::string{binary_name},
      std::string{binary_hash},
      /*my_shard_index=*/0,
  };
  // TODO(ussuri): Verify the contents is as expected as well.
  ASSERT_TRUE(fs::exists(fs::path{wd.DebugInfoDirPath()} / "seeding.cfg"))
      << VV(workdir);
}

struct SeedCorpusMakerLibTestParam {
  bool use_globs;
};

class SeedCorpusMakerLibTest
    : public testing::TestWithParam<SeedCorpusMakerLibTestParam> {};

TEST_P(SeedCorpusMakerLibTest, RoundTripWriteReadWrite) {
  const fs::path test_dir =
      GetTestTempDir(UnitTest::GetInstance()->current_test_info()->name());
  fs::current_path(test_dir);

  const InputAndFeaturesVec kElements = {
      {{0}, {}},
      {{1}, {feature_domains::kNoFeature}},
      {{0, 1}, {0x11, 0x23}},
      {{1, 2, 3}, {0x11, 0x23, 0xfe}},
      {{3, 4, 5, 6}, {0x111, 0x234, 0x345, 0x56}},
      {{5, 6, 7, 9}, {0x1111, 0x2345, 0x3456, 0x5678}},
      {{7, 8, 9, 10, 111}, {0x11111, 0x23456, 0x34567, 0x56789, 0xffaf}},
  };
  constexpr std::string_view kCovBin = "bin";
  constexpr std::string_view kCovHash = "hash";
  constexpr std::string_view kRelDir1 = "dir/foo";
  constexpr std::string_view kRelDir2 = "dir/bar";

  // Test `WriteSeedCorpusElementsToDestination()`. This also creates a seed
  // source for the subsequent tests.
  {
    constexpr size_t kNumShards = 2;
    const SeedCorpusDestination destination = {
        /*dir_path=*/std::string(kRelDir1),
        /*shard_rel_glob=*/GetParam().use_globs
            ? absl::StrCat("distilled-", kCovBin, ".*")
            : "",
        /*shard_rel_prefix=*/GetParam().use_globs
            ? std::nullopt
            : std::make_optional(absl::StrCat("distilled-", kCovBin, ".")),
        /*shard_index_digits=*/kIdxDigits,
        /*num_shards=*/kNumShards,
    };
    ASSERT_OK(WriteSeedCorpusElementsToDestination(  //
        kElements, kCovBin, kCovHash, destination));
    const std::string workdir = (test_dir / kRelDir1).string();
    ASSERT_NO_FATAL_FAILURE(VerifyShardsExist(  //
        workdir, kCovBin, kCovHash, kNumShards, ShardType::kDistilled));
  }

  // Test that `SampleSeedCorpusElementsFromSource()` correctly reads a
  // subsample of elements from the seed source created by the previous step.
  {
    for (const float fraction : {1.0, 0.5, 0.2}) {
      SeedCorpusSource source;
      source.num_recent_dirs = 2;
      if (GetParam().use_globs) {
        source.dir_glob = std::string(kRelDir1);
        source.shard_rel_glob = absl::StrCat("distilled-", kCovBin, ".*");
      } else {
        source.src_dirs = {std::string(kRelDir1)};
        source.shard_rel_prefix = absl::StrCat("distilled-", kCovBin, ".");
      }
      source.sampled_fraction_or_count = fraction;

      InputAndFeaturesVec elements;
      ASSERT_OK(SampleSeedCorpusElementsFromSource(  //
          source, kCovBin, kCovHash, elements));
      // NOTE: 1.0 has a precise double representation, so `==` is fine.
      ASSERT_EQ(elements.size(), std::llrint(kElements.size() * fraction))
          << VV(fraction);
      ASSERT_THAT(elements, IsSubsetOf(kElements)) << VV(fraction);
    }
  }

  // Test that `GenerateSeedCorpusFromConfig()` correctly samples seed elements
  // from the source and writes expected shards to the destination.
  {
    constexpr size_t kNumShards = 3;

    SeedCorpusSource source;
    source.num_recent_dirs = 1;
    if (GetParam().use_globs) {
      source.dir_glob = std::string(kRelDir1);
      source.shard_rel_glob = absl::StrCat("distilled-", kCovBin, ".*");
    } else {
      source.src_dirs = {std::string(kRelDir1)};
      source.shard_rel_prefix = absl::StrCat("distilled-", kCovBin, ".");
    }
    source.sampled_fraction_or_count = 1.0f;
    const SeedCorpusConfig config = {
        /*sources=*/{{source}},
        /*destination=*/
        {
            /*dir_path=*/std::string(kRelDir2),
            /*shard_rel_glob=*/GetParam().use_globs ? "corpus.*" : "",
            /*shard_rel_prefix=*/GetParam().use_globs
                ? std::nullopt
                : std::optional<std::string>("corpus."),
            /*shard_index_digits=*/kIdxDigits,
            /*num_shards=*/kNumShards,
        },
    };

    {
      ASSERT_OK(GenerateSeedCorpusFromConfig(  //
          config, kCovBin, kCovHash));
      const std::string workdir = (test_dir / kRelDir2).string();
      ASSERT_NO_FATAL_FAILURE(VerifyShardsExist(  //
          workdir, kCovBin, kCovHash, kNumShards, ShardType::kNormal));
    }
  }
}

TEST_P(SeedCorpusMakerLibTest, LoadsBothIndividualInputsAndShardsFromSource) {
  const fs::path test_dir =
      GetTestTempDir(UnitTest::GetInstance()->current_test_info()->name());
  fs::current_path(test_dir);

  const InputAndFeaturesVec kShardedInputs = {
      {{0}, {}},
      {{1}, {feature_domains::kNoFeature}},
      {{0, 1}, {0x11, 0x23}},
  };
  constexpr std::string_view kCovBin = "bin";
  constexpr std::string_view kCovHash = "hash";
  constexpr std::string_view kRelDir = "dir/foo";

  const std::vector<ByteArray> kIndividualInputs = {
      {0, 1, 2},
      {0, 1, 2, 3},
      // Empty input expected to be not in the sample result.
      {}};
  // Write sharded inputs.
  {
    constexpr size_t kNumShards = 2;
    const SeedCorpusDestination destination = {
        /*dir_path=*/std::string(kRelDir),
        /*shard_rel_glob=*/GetParam().use_globs
            ? absl::StrCat("distilled-", kCovBin, ".*")
            : "",
        /*shard_rel_prefix=*/GetParam().use_globs
            ? std::nullopt
            : std::make_optional(absl::StrCat("distilled-", kCovBin, ".")),
        /*shard_index_digits=*/kIdxDigits,
        /*num_shards=*/kNumShards,
    };
    FUZZTEST_CHECK_OK(WriteSeedCorpusElementsToDestination(  //
        kShardedInputs, kCovBin, kCovHash, destination));
    const std::string workdir = (test_dir / kRelDir).string();
    ASSERT_NO_FATAL_FAILURE(VerifyShardsExist(  //
        workdir, kCovBin, kCovHash, kNumShards, ShardType::kDistilled));
  }

  // Write individual inputs
  for (int i = 0; i < kIndividualInputs.size(); ++i) {
    const auto path = std::filesystem::path(test_dir) / kRelDir /
                      absl::StrCat("individual_input_", i);
    FUZZTEST_CHECK_OK(
        RemoteFileSetContents(path.string(), kIndividualInputs[i]));
  }

  // Test that sharded and individual inputs matches what we wrote.
  {
    InputAndFeaturesVec elements;
    ASSERT_OK(SampleSeedCorpusElementsFromSource(  //
        SeedCorpusSource{
            /*dir_glob=*/GetParam().use_globs ? std::string(kRelDir) : "",
            /*src_dirs=*/GetParam().use_globs
                ? std::vector<std::string>{}
                : std::vector<std::string>{std::string{kRelDir}},
            /*num_recent_dirs=*/1,
            /*shard_rel_glob=*/GetParam().use_globs
                ? absl::StrCat("distilled-", kCovBin, ".*")
                : "",
            /*shard_rel_prefix=*/GetParam().use_globs
                ? std::nullopt
                : std::make_optional(absl::StrCat("distilled-", kCovBin, ".")),
            // Intentionally try to match the shard files and test if they will
            // be read as individual inputs.
            /*individual_input_rel_glob=*/GetParam().use_globs ? "*" : "",
            /*individual_input_rel_path=*/GetParam().use_globs
                ? std::nullopt
                : std::optional<std::string>{""},
            /*individual_input_rel_path_is_prefix=*/!GetParam().use_globs,
            /*sampled_fraction_or_count=*/1.0f,
        },
        kCovBin, kCovHash, elements));
    EXPECT_EQ(elements.size(), 5);  // Non-empty inputs
    EXPECT_THAT(elements, IsSupersetOf(kShardedInputs));
    EXPECT_THAT(elements, IsSupersetOf(InputAndFeaturesVec{
                              {{0, 1, 2}, {}},
                              {{0, 1, 2, 3}, {}},
                          }));
  }
}

TEST_P(SeedCorpusMakerLibTest, FeaturesStartPointCanDropFeatures) {
  const fs::path test_dir =
      GetTestTempDir(UnitTest::GetInstance()->current_test_info()->name());
  fs::current_path(test_dir);

  const InputAndFeaturesVec kElementsSrc1 = {
      {{0}, {}},
      {{1}, {feature_domains::kNoFeature}},
      {{0, 1}, {0x11, 0x23}},
      {{1, 2, 3}, {0x11, 0x23, 0xfe}},
  };
  const InputAndFeaturesVec kElementsSrc2 = {
      {{3, 4, 5, 6}, {0x111, 0x234, 0x345, 0x56}},
      {{5, 6, 7, 9}, {0x1111, 0x2345, 0x3456, 0x5678}},
      {{7, 8, 9, 10, 111}, {0x11111, 0x23456, 0x34567, 0x56789, 0xffaf}},
  };
  constexpr std::string_view kCovBin = "bin";
  constexpr std::string_view kCovHash = "hash";
  constexpr std::string_view kSrcDir1 = "dir/src/bar";
  constexpr std::string_view kSrcDir2 = "dir/src/foo";

  // Create initial corpus from which to seed.
  {
    constexpr size_t kNumShards = 2;
    const SeedCorpusDestination destination_src1 = {
        /*dir_path=*/std::string(kSrcDir1),
        /*shard_rel_glob=*/GetParam().use_globs
            ? absl::StrCat("distilled-", kCovBin, ".*")
            : "",
        /*shard_rel_prefix=*/GetParam().use_globs
            ? std::nullopt
            : std::make_optional(absl::StrCat("distilled-", kCovBin, ".")),
        /*shard_index_digits=*/kIdxDigits,
        /*num_shards=*/kNumShards,
    };
    ASSERT_OK(WriteSeedCorpusElementsToDestination(  //
        kElementsSrc1, kCovBin, kCovHash, destination_src1));

    const SeedCorpusDestination destination_src2 = {
        /*dir_path=*/std::string(kSrcDir2),
        /*shard_rel_glob=*/GetParam().use_globs
            ? absl::StrCat("distilled-", kCovBin, ".*")
            : "",
        /*shard_rel_prefix=*/GetParam().use_globs
            ? std::nullopt
            : std::make_optional(absl::StrCat("distilled-", kCovBin, ".")),
        /*shard_index_digits=*/kIdxDigits,
        /*num_shards=*/kNumShards,
    };
    ASSERT_OK(WriteSeedCorpusElementsToDestination(  //
        kElementsSrc2, kCovBin, kCovHash, destination_src2));
  }

  SeedCorpusSource source;
  if (GetParam().use_globs) {
    source.dir_glob = std::string("dir/src/*");
  } else {
    source.src_dirs = {std::string{kSrcDir1}, std::string{kSrcDir2}};
  }
  source.num_recent_dirs = 2;
  if (GetParam().use_globs) {
    source.shard_rel_glob = absl::StrCat("distilled-", kCovBin, ".*");
  } else {
    source.shard_rel_prefix = absl::StrCat("distilled-", kCovBin, ".");
  }
  source.sampled_fraction_or_count = 1.0f;

  InputAndFeaturesVec elements;
  ASSERT_OK(
      SampleSeedCorpusElementsFromSource(source, kCovBin, kCovHash, elements));

  auto get_num_features = [](InputAndFeaturesVec i_and_f_vec) {
    int num_features = 0;
    for (auto [i, f] : i_and_f_vec) {
      num_features += f.size();
    }
    return num_features;
  };
  // Verify that initially all features are kept
  ASSERT_EQ(get_num_features(elements),
            get_num_features(kElementsSrc1) + get_num_features(kElementsSrc2));

  elements.clear();
  source.features_start_point = kSrcDir2;
  ASSERT_OK(
      SampleSeedCorpusElementsFromSource(source, kCovBin, kCovHash, elements));

  // Verify that only the features from Src2 are kept
  ASSERT_EQ(get_num_features(elements), get_num_features(kElementsSrc2));
}

TEST_P(SeedCorpusMakerLibTest, SkipsFailingSourcesThatIgnoreErrors) {
  const fs::path test_dir =
      GetTestTempDir(UnitTest::GetInstance()->current_test_info()->name());
  fs::current_path(test_dir);

  constexpr std::string_view kCovBin = "bin";
  constexpr std::string_view kCovHash = "hash";
  const ByteArray kBadInput = {1, 2, 3};
  const ByteArray kGoodInput = {4, 5, 6};
  ASSERT_OK(RemoteMkdir("dir/bad"));
  ASSERT_OK(RemoteFileSetContents("dir/bad/input", kBadInput));
  ASSERT_OK(RemoteMkdir("dir/good"));
  ASSERT_OK(RemoteFileSetContents("dir/good/input", kGoodInput));

  const auto make_input_source = [](std::string_view dir) {
    SeedCorpusSource source;
    if (GetParam().use_globs) {
      source.dir_glob = std::string(dir);
      source.individual_input_rel_glob = "*";
    } else {
      source.src_dirs = {std::string(dir)};
      source.individual_input_rel_path = "";
      source.individual_input_rel_path_is_prefix = true;
    }
    source.num_recent_dirs = 1;
    return source;
  };
  SeedCorpusSource bad_source = make_input_source("dir/bad");
  // An invalid fraction makes reading the source fail.
  bad_source.sampled_fraction_or_count = 2.0f;
  SeedCorpusSource good_source = make_input_source("dir/good");
  good_source.sampled_fraction_or_count = 1.0f;
  SeedCorpusConfig config = {
      /*sources=*/{bad_source, good_source},
      /*destination=*/
      {
          /*dir_path=*/"dir/out",
          /*shard_rel_glob=*/GetParam().use_globs ? "corpus.*" : "",
          /*shard_rel_prefix=*/GetParam().use_globs
              ? std::nullopt
              : std::optional<std::string>("corpus."),
          /*shard_index_digits=*/kIdxDigits,
          /*num_shards=*/1,
      },
  };

  EXPECT_FALSE(GenerateSeedCorpusFromConfig(config, kCovBin, kCovHash).ok());

  config.sources[0].ignore_errors = true;
  ASSERT_OK(GenerateSeedCorpusFromConfig(config, kCovBin, kCovHash));
  SeedCorpusSource out_source;
  if (GetParam().use_globs) {
    out_source.dir_glob = "dir/out";
    out_source.shard_rel_glob = "corpus.*";
  } else {
    out_source.src_dirs = {"dir/out"};
    out_source.shard_rel_prefix = "corpus.";
  }
  out_source.num_recent_dirs = 1;
  out_source.sampled_fraction_or_count = 1.0f;
  InputAndFeaturesVec elements;
  ASSERT_OK(SampleSeedCorpusElementsFromSource(out_source, kCovBin, kCovHash,
                                               elements));
  ASSERT_EQ(elements.size(), 1);
  EXPECT_EQ(std::get<0>(elements[0]), kGoodInput);
}

INSTANTIATE_TEST_SUITE_P(
    SeedCorpusMakerLibTestWithConfigurations, SeedCorpusMakerLibTest,
    testing::Values(SeedCorpusMakerLibTestParam{/*use_globs=*/false},
                    SeedCorpusMakerLibTestParam{/*use_globs=*/true}));

TEST(SeedCorpusMakerLibNonGlobTest,
     IndividualInputRelPathMatchesExactlyUnlessUsedAsPrefix) {
  const fs::path test_dir =
      GetTestTempDir(UnitTest::GetInstance()->current_test_info()->name());
  fs::current_path(test_dir);

  const ByteArray kInput = {1, 2, 3};
  const ByteArray kInputWithSamePrefix = {4, 5, 6};
  ASSERT_OK(RemoteMkdir("dir"));
  ASSERT_OK(RemoteFileSetContents("dir/input", kInput));
  ASSERT_OK(RemoteFileSetContents("dir/input_2", kInputWithSamePrefix));

  SeedCorpusSource source;
  source.src_dirs = {"dir"};
  source.num_recent_dirs = 1;
  source.individual_input_rel_path = "input";
  source.sampled_fraction_or_count = 1.0f;

  {
    InputAndFeaturesVec elements;
    ASSERT_OK(SampleSeedCorpusElementsFromSource(source, "", "", elements));
    ASSERT_EQ(elements.size(), 1);
    EXPECT_EQ(std::get<0>(elements[0]), kInput);
  }

  // A non-existent path matches nothing, even if it is a prefix of some files.
  {
    source.individual_input_rel_path = "inp";
    InputAndFeaturesVec elements;
    ASSERT_OK(SampleSeedCorpusElementsFromSource(source, "", "", elements));
    EXPECT_TRUE(elements.empty());
  }

  {
    source.individual_input_rel_path = "input";
    source.individual_input_rel_path_is_prefix = true;
    InputAndFeaturesVec elements;
    ASSERT_OK(SampleSeedCorpusElementsFromSource(source, "", "", elements));
    EXPECT_THAT(elements, UnorderedElementsAre(
                              InputAndFeatures{kInput, {}},
                              InputAndFeatures{kInputWithSamePrefix, {}}));
  }
}

TEST(SeedCorpusMakerLibNonGlobTest, ExplicitSrcDirsAreNotLimitedByRecentDirs) {
  const fs::path test_dir =
      GetTestTempDir(UnitTest::GetInstance()->current_test_info()->name());
  fs::current_path(test_dir);

  const ByteArray kInput1 = {1, 2, 3};
  const ByteArray kInput2 = {4, 5, 6};
  ASSERT_OK(RemoteMkdir("dir/1"));
  ASSERT_OK(RemoteFileSetContents("dir/1/input", kInput1));
  ASSERT_OK(RemoteMkdir("dir/2"));
  ASSERT_OK(RemoteFileSetContents("dir/2/input", kInput2));

  SeedCorpusSource source;
  source.src_dirs = {"dir/1", "dir/2"};
  source.num_recent_dirs = 1;
  source.individual_input_rel_path = "input";
  source.sampled_fraction_or_count = 1.0f;

  InputAndFeaturesVec elements;
  ASSERT_OK(SampleSeedCorpusElementsFromSource(source, "", "", elements));
  EXPECT_THAT(elements, UnorderedElementsAre(InputAndFeatures{kInput1, {}},
                                             InputAndFeatures{kInput2, {}}));
}

TEST(SeedCorpusMakerLibNonGlobTest,
     RejectsInvalidSourceEvenWithoutMatchingDirs) {
  const fs::path test_dir =
      GetTestTempDir(UnitTest::GetInstance()->current_test_info()->name());
  fs::current_path(test_dir);

  const auto make_source = [] {
    SeedCorpusSource source;
    source.src_dirs = {"non_existent_dir"};
    source.num_recent_dirs = 1;
    source.sampled_fraction_or_count = 1.0f;
    return source;
  };
  InputAndFeaturesVec elements;

  {
    SeedCorpusSource source = make_source();
    source.shard_rel_prefix = "corpus.";
    source.shard_rel_glob = "corpus.*";
    EXPECT_TRUE(absl::IsInvalidArgument(
        SampleSeedCorpusElementsFromSource(source, "", "", elements)));
  }
  {
    SeedCorpusSource source = make_source();
    source.individual_input_rel_path = "input";
    source.individual_input_rel_glob = "*";
    EXPECT_TRUE(absl::IsInvalidArgument(
        SampleSeedCorpusElementsFromSource(source, "", "", elements)));
  }
  {
    SeedCorpusSource source = make_source();
    source.individual_input_rel_path = "";
    EXPECT_TRUE(absl::IsInvalidArgument(
        SampleSeedCorpusElementsFromSource(source, "", "", elements)));
  }
  {
    SeedCorpusSource source = make_source();
    source.individual_input_rel_path_is_prefix = true;
    EXPECT_TRUE(absl::IsInvalidArgument(
        SampleSeedCorpusElementsFromSource(source, "", "", elements)));
  }
  EXPECT_TRUE(elements.empty());
}

}  // namespace
}  // namespace fuzztest::internal
