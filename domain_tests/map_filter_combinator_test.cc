// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Tests of domains Map, ReversibleMap, FlatMap, and Filter.

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/algorithm/container.h"
#include "absl/random/random.h"
#include "absl/status/status.h"
#include "./fuzztest/domain_core.h"
#include "./domain_tests/domain_testing.h"
#include "./fuzztest/internal/domains/traversal_context.h"

namespace fuzztest {
namespace {

using ::testing::Contains;
using ::testing::Each;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::IsEmpty;
using ::testing::SizeIs;
using ::testing::UnorderedElementsAre;

template <typename Domain>
void VerifyMutatesOneInnerDomainPerCall(Domain& domain,
                                        const Value<Domain>& initial) {
  absl::BitGen bitgen;
  for (bool only_shrink : {false, true}) {
    Set<size_t> mutated_fields;
    for (int i = 0;
         i < IterationsToHitAll(/*num_cases=*/4, /*hit_probability=*/1.0 / 4);
         ++i) {
      Value value = initial;
      value.Mutate(domain, bitgen, {}, only_shrink);
      std::vector<size_t> changed;
      for (size_t j = 0; j < 4; ++j) {
        if (value.user_value[j] != initial.user_value[j]) {
          changed.push_back(j);
        }
      }
      ASSERT_THAT(changed, SizeIs(1))
          << "only_shrink=" << only_shrink
          << " prev=" << testing::PrintToString(initial.user_value)
          << " next=" << testing::PrintToString(value.user_value);
      if (only_shrink) {
        ASSERT_LT(value.user_value[changed[0]], initial.user_value[changed[0]]);
      }
      mutated_fields.insert(changed[0]);
    }
    EXPECT_THAT(mutated_fields, UnorderedElementsAre(0, 1, 2, 3))
        << "only_shrink=" << only_shrink;
  }
}

TEST(Map, WorksWhenMapFunctionHasSameDomainAndRange) {
  auto domain = Map([](int a) { return ~a; }, Arbitrary<int>());
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  EXPECT_EQ(value.user_value, ~std::get<0>(value.corpus_value));
}

enum class Color : int { Red, Green, Blue, Yellow };

TEST(Map, WorksWhenMapFunctionHasDifferentDomainAndRange) {
  auto colors = ElementOf({Color::Blue});
  auto domain = Map(
      [](Color a) -> std::string { return a == Color::Blue ? "Blue" : "None"; },
      colors);
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  // `0` is the index in the ElementOf
  EXPECT_EQ(typename decltype(colors)::corpus_type{0},
            std::get<0>(value.corpus_value));
  EXPECT_EQ("Blue", value.user_value);
}

TEST(Map, AcceptsMultipleInnerDomains) {
  auto domain = Map(
      [](int a, std::string_view b) {
        std::string s;
        for (; a > 0; --a) s += b;
        return s;
      },
      InRange(2, 4), ElementOf<std::string_view>({"A", "B"}));
  absl::BitGen bitgen;
  Set<std::string> values;
  while (values.size() < 6) {
    values.insert(Value(domain, bitgen).user_value);
  }
  EXPECT_THAT(values,
              UnorderedElementsAre("AA", "AAA", "AAAA", "BB", "BBB", "BBBB"));
}

TEST(Map, ValidationRejectsInvalidValue) {
  absl::BitGen bitgen;

  auto domain_a = Map([](int a) { return ~a; }, InRange(0, 9));
  auto domain_b = Map([](int a) { return ~a; }, InRange(10, 19));

  Value value_a(domain_a, bitgen);
  Value value_b(domain_b, bitgen);

  ASSERT_OK(domain_a.ValidateCorpusValue(value_a.corpus_value));
  ASSERT_OK(domain_b.ValidateCorpusValue(value_b.corpus_value));

  EXPECT_THAT(
      domain_a.ValidateCorpusValue(value_b.corpus_value),
      IsInvalid(testing::MatchesRegex(
          R"(Invalid value for Map\(\)-ed domain >> The value .+ is not InRange\(0, 9\))")));
  EXPECT_THAT(
      domain_b.ValidateCorpusValue(value_a.corpus_value),
      IsInvalid(testing::MatchesRegex(
          R"(Invalid value for Map\(\)-ed domain >> The value .+ is not InRange\(10, 19\))")));
}

TEST(Map, MapperWorksWithMoveOnlyTypes) {
  auto domain =
      Map([](std::unique_ptr<int> n) -> int { return n == nullptr ? 0 : *n; },
          UniquePtrOf(Just(1)));
  EXPECT_THAT(MutateUntilFoundN(domain, /*n=*/2), UnorderedElementsAre(0, 1));
}

TEST(Map, MutatesOneInnerDomainPerCall) {
  auto domain = Map(
      [](int a, int b, int c, int d) { return std::array{a, b, c, d}; },
      InRange(0, 1000), InRange(0, 1000), InRange(0, 1000), InRange(0, 1000));
  absl::BitGen bitgen;
  Value initial(domain, bitgen);
  while (absl::c_linear_search(initial.user_value, 0)) {
    initial = Value(domain, bitgen);
  }
  ASSERT_NO_FATAL_FAILURE(VerifyMutatesOneInnerDomainPerCall(domain, initial));
}

TEST(Map, MutateWorksWithZeroAndSingleInnerDomain) {
  absl::BitGen bitgen;

  auto zero_arg = Map([]() { return 42; });
  Value zero_val(zero_arg, bitgen);
  for (bool only_shrink : {false, true}) {
    zero_val.Mutate(zero_arg, bitgen, {}, only_shrink);
    EXPECT_EQ(zero_val.user_value, 42);
  }

  auto one_arg = Map([](int x) { return x + 1; }, InRange(0, 100));
  Value one_val(one_arg, bitgen);
  const int prev = one_val.user_value;
  one_val.Mutate(one_arg, bitgen, {}, /*only_shrink=*/false);
  EXPECT_NE(one_val.user_value, prev);
}

TEST(ReversibleMap, WorksWhenMapFunctionHasSameDomainAndRange) {
  auto domain = ReversibleMap(
      [](int a) { return ~a; },
      [](int a) { return std::optional(std::tuple(~a)); }, Arbitrary<int>());
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  EXPECT_EQ(value.user_value, ~std::get<0>(value.corpus_value));
}

TEST(ReversibleMap, ValidationRejectsInvalidValue) {
  absl::BitGen bitgen;

  auto domain_a = ReversibleMap(
      [](int a) { return ~a; },
      [](int a) { return std::optional(std::tuple(~a)); }, InRange(0, 9));
  auto domain_b = ReversibleMap(
      [](int a) { return ~a; },
      [](int a) { return std::optional(std::tuple(~a)); }, InRange(10, 19));

  Value value_a(domain_a, bitgen);
  Value value_b(domain_b, bitgen);

  ASSERT_OK(domain_a.ValidateCorpusValue(value_a.corpus_value));
  ASSERT_OK(domain_b.ValidateCorpusValue(value_b.corpus_value));

  EXPECT_THAT(
      domain_a.ValidateCorpusValue(value_b.corpus_value),
      IsInvalid(testing::MatchesRegex(
          R"(Invalid value for ReversibleMap\(\)-ed domain >> The value .+ is not InRange\(0, 9\))")));
  EXPECT_THAT(
      domain_b.ValidateCorpusValue(value_a.corpus_value),
      IsInvalid(testing::MatchesRegex(
          R"(Invalid value for ReversibleMap\(\)-ed domain >> The value .+ is not InRange\(10, 19\))")));
}

TEST(ReversibleMap, AcceptsMultipleInnerDomains) {
  auto domain = ReversibleMap(
      [](int a, char b) {
        std::string s;
        for (; a > 0; --a) s += b;
        return s;
      },
      [](const std::string& s) {
        return std::optional(std::tuple<int, char>(s.length(), s[0]));
      },
      InRange(2, 4), ElementOf<char>({'A', 'B'}));
  auto all_values = {"AA", "AAA", "AAAA", "BB", "BBB", "BBBB"};
  for (const std::string& s : all_values) {
    ASSERT_TRUE(domain.FromValue(s).has_value());
    EXPECT_EQ(domain.GetValue(domain.FromValue(s).value()), s);
  }
}

TEST(ReversibleMap, WorksWithSeeds) {
  absl::BitGen bitgen;

  auto domain = ReversibleMap([](int a) { return a * 2; },
                              [](int a) -> std::optional<std::tuple<int>> {
                                if (a % 2 == 1) return std::nullopt;
                                return std::optional(std::tuple(a / 2));
                              },
                              InRange(0, 1000000))
                    .WithSeeds({8});

  EXPECT_THAT(GenerateInitialValues(domain, 1000), Contains(8));
  EXPECT_THAT(domain.FromValue(7), Eq(std::nullopt));
}

TEST(ReversibleMap, MapperWorksWithMoveOnlyTypes) {
  auto domain = ReversibleMap(
      [](std::unique_ptr<int> n) -> int { return n == nullptr ? 0 : *n; },
      [](int n) -> std::optional<std::tuple<std::unique_ptr<int>>> {
        return {{std::make_unique<int>(n)}};
      },
      UniquePtrOf(Just(1)));
  EXPECT_THAT(MutateUntilFoundN(domain, /*n=*/2), UnorderedElementsAre(0, 1));
}

TEST(ReversibleMap, MutatesOneInnerDomainPerCall) {
  auto domain = ReversibleMap(
      [](int a, int b, int c, int d) { return std::array{a, b, c, d}; },
      [](const std::array<int, 4>& a) {
        return std::optional{std::tuple{a[0], a[1], a[2], a[3]}};
      },
      InRange(0, 1000), InRange(0, 1000), InRange(0, 1000), InRange(0, 1000));
  Value initial(domain, std::array{100, 200, 300, 400});
  ASSERT_NO_FATAL_FAILURE(VerifyMutatesOneInnerDomainPerCall(domain, initial));
}

TEST(ReversibleMap, MutateWorksWithZeroAndSingleInnerDomain) {
  absl::BitGen bitgen;

  auto zero_arg = ReversibleMap([]() { return 42; },
                                [](int v) -> std::optional<std::tuple<>> {
                                  if (v != 42) return std::nullopt;
                                  return std::tuple<>{};
                                });
  Value zero_val(zero_arg, 42);
  for (bool only_shrink : {false, true}) {
    zero_val.Mutate(zero_arg, bitgen, {}, only_shrink);
    EXPECT_EQ(zero_val.user_value, 42);
  }

  auto one_arg = ReversibleMap(
      [](int x) { return x + 1; },
      [](int y) { return std::optional{std::tuple{y - 1}}; }, InRange(0, 100));
  Value one_val(one_arg, 51);
  one_val.Mutate(one_arg, bitgen, {}, /*only_shrink=*/true);
  EXPECT_LT(one_val.user_value, 51);
  EXPECT_GE(one_val.user_value, 1);
}

TEST(ReversibleMap,
     ShrinksMonotonicallyToMinimumWhenSomeInnerDomainsAreMinimal) {
  auto domain = ReversibleMap(
      [](int a, int b, int c) { return std::tuple{a, b, c}; },
      [](const std::tuple<int, int, int>& t) { return std::optional{t}; },
      InRange(0, 1000), InRange(0, 1000), InRange(0, 1000));
  ASSERT_OK(TestShrink(
      domain, {Value(domain, std::tuple{0, 500, 0})},
      [](const std::tuple<int, int, int>& v) {
        return v == std::tuple{0, 0, 0};
      },
      [](const std::tuple<int, int, int>& prev,
         const std::tuple<int, int, int>& next) {
        return std::get<0>(next) == 0 && std::get<2>(next) == 0 &&
               std::get<1>(next) >= 0 && std::get<1>(next) < std::get<1>(prev);
      },
      /*metadata=*/{}, /*max_consecutive_no_ops=*/1000));
}

TEST(ReversibleMap, ShrinksUnconstrainedFieldsWhilePreservingPinnedField) {
  auto domain = ReversibleMap(
      [](int a, int b, int c) { return std::tuple{a, b, c}; },
      [](const std::tuple<int, int, int>& t) { return std::optional{t}; },
      InRange(0, 1000), InRange(0, 1000), InRange(0, 1000));
  ASSERT_OK(TestShrinkWithInvariant(
      domain, Value(domain, std::tuple{100, 500, 500}),
      [](const std::tuple<int, int, int>& v) {
        return v == std::tuple{100, 0, 0};
      },
      [](const std::tuple<int, int, int>& v) { return std::get<0>(v) >= 100; },
      [](const std::tuple<int, int, int>& prev,
         const std::tuple<int, int, int>& next) {
        return std::get<0>(next) <= std::get<0>(prev) &&
               std::get<1>(next) <= std::get<1>(prev) &&
               std::get<2>(next) <= std::get<2>(prev);
      }));
}

TEST(FlatMap, WorksWithSameCorpusType) {
  auto domain = FlatMap([](int a) { return Just(~a); }, Arbitrary<int>());
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  EXPECT_EQ(
      value.user_value,
      ~std::get<decltype(domain)::kInputCorpusValsOffset>(value.corpus_value));
}

TEST(FlatMap, WorksWithDifferentCorpusType) {
  auto colors = Just(Color::Blue);
  auto domain = FlatMap(
      [](Color a) {
        std::string s = a == Color::Blue ? "Blue" : "None";
        return Just(s);
      },
      colors);
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  // `0` is the index in the ElementOf
  EXPECT_EQ(
      typename decltype(colors)::corpus_type{0},
      std::get<decltype(domain)::kInputCorpusValsOffset>(value.corpus_value));
  EXPECT_EQ("Blue", value.user_value);
}

TEST(FlatMap, AcceptsMultipleInnerDomains) {
  auto domain =
      FlatMap([](int len, char c) { return StringOf(Just(c)).WithSize(len); },
              InRange(2, 4), ElementOf({'A', 'B'}));
  absl::BitGen bitgen;
  Set<std::string> values;
  while (values.size() < 6) {
    values.insert(Value(domain, bitgen).user_value);
  }
  EXPECT_THAT(values,
              UnorderedElementsAre("AA", "AAA", "AAAA", "BB", "BBB", "BBBB"));
}

TEST(FlatMap, SerializationRoundTrip) {
  auto domain = FlatMap([](int len) { return AsciiString().WithSize(len); },
                        InRange(0, 10));
  using FlatMapDomain = decltype(domain);
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  auto serialized = domain.SerializeCorpus(value.corpus_value);
  auto parsed = domain.ParseCorpus(serialized);
  ASSERT_TRUE(parsed.has_value());
  // Corpus value is a tuple:
  //   (output_domain, output_corpus_val, input_corpus_val...)
  // We ignore the output domain itself since it doesn't have equality defined.
  EXPECT_EQ(std::get<FlatMapDomain::kOutputCorpusValIdx>(*parsed),
            std::get<FlatMapDomain::kOutputCorpusValIdx>(value.corpus_value));
  EXPECT_EQ(
      std::get<FlatMapDomain::kInputCorpusValsOffset>(*parsed),
      std::get<FlatMapDomain::kInputCorpusValsOffset>(value.corpus_value));
}

TEST(FlatMap, ValidationRejectsInvalidValue) {
  absl::BitGen bitgen;

  auto domain_a = FlatMap([](int a) { return Just(~a); }, InRange(0, 9));
  auto domain_b = FlatMap([](int a) { return Just(~a); }, InRange(10, 19));

  Value value_a(domain_a, bitgen);
  Value value_b(domain_b, bitgen);

  ASSERT_OK(domain_a.ValidateCorpusValue(value_a.corpus_value));
  ASSERT_OK(domain_b.ValidateCorpusValue(value_b.corpus_value));

  EXPECT_THAT(
      domain_a.ValidateCorpusValue(value_b.corpus_value),
      IsInvalid(testing::MatchesRegex(
          R"(Invalid value for FlatMap\(\)-ed domain >> The value .+ is not InRange\(0, 9\))")));
  EXPECT_THAT(
      domain_b.ValidateCorpusValue(value_a.corpus_value),
      IsInvalid(testing::MatchesRegex(
          R"(Invalid value for FlatMap\(\)-ed domain >> The value .+ is not InRange\(10, 19\))")));
}

TEST(FlatMap, MutationAcceptsChangingDomains) {
  auto domain = FlatMap([](int len) { return AsciiString().WithSize(len); },
                        InRange(0, 10));
  using FlatMapDomain = decltype(domain);
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  auto mutated = value.corpus_value;
  while (std::get<FlatMapDomain::kInputCorpusValsOffset>(value.corpus_value) ==
         std::get<FlatMapDomain::kInputCorpusValsOffset>(mutated)) {
    // We demand that our output domain has size `len` above. This will check
    // fail in ContainerOfImpl if we try to generate a string of the wrong
    // length.
    domain.Mutate(mutated, bitgen, {}, false);
  }
  EXPECT_EQ(domain.GetValue(mutated).size(),
            static_cast<size_t>(
                std::get<FlatMapDomain::kInputCorpusValsOffset>(mutated)));
}

TEST(FlatMap, MutationAcceptsShrinkingOutputDomains) {
  auto domain = FlatMap([](int len) { return AsciiString().WithMaxSize(len); },
                        InRange(0, 10));
  absl::BitGen bitgen;
  std::optional<Value<decltype(domain)>> value;
  // Generate something shrinkable
  while (!value.has_value() || value->user_value.empty()) {
    value = Value(domain, bitgen);
  }
  auto mutated = value->corpus_value;
  while (!domain.GetValue(mutated).empty()) {
    domain.Mutate(mutated, bitgen, {}, true);
  }
  EXPECT_THAT(domain.GetValue(mutated), IsEmpty());
}

TEST(FlatMap, MutationDoesNotAlterInputDomains) {
  auto domain =
      FlatMap([](int len) { return VectorOf(Arbitrary<int>()).WithSize(len); },
              InRange(5, 10));
  absl::BitGen bitgen;
  std::optional<Value<decltype(domain)>> value;
  // Generate something shrinkable
  auto all_zeros = [](const std::vector<int>& v) {
    return absl::c_all_of(v, [](int x) { return x == 0; });
  };
  while (!value.has_value() || all_zeros(value->user_value)) {
    value = Value(domain, bitgen);
  }
  auto mutated = value->corpus_value;
  const size_t original_size = value->user_value.size();
  while (!all_zeros(domain.GetValue(mutated))) {
    domain.Mutate(mutated, bitgen, {}, true);
    EXPECT_THAT(domain.GetValue(mutated).size(), Eq(original_size));
  }
  EXPECT_THAT(domain.GetValue(mutated), Each(Eq(0)));
}

TEST(FlatMap, FlatMapperWorksWithMoveOnlyTypes) {
  auto domain = FlatMap(
      [](std::unique_ptr<int> n) -> Domain<int> {
        return n == nullptr ? Just(0) : Just(*n);
      },
      UniquePtrOf(Just(1)));
  EXPECT_THAT(MutateUntilFoundN(domain, /*n=*/2), UnorderedElementsAre(0, 1));
}

TEST(FlatMap, ParseCorpusRejectsInvalidInputValues) {
  absl::BitGen bitgen;

  auto domain_a = FlatMap([](int a) { return Just(a); }, InRange(0, 9));
  auto domain_b = FlatMap([](int a) { return Just(a); }, InRange(10, 19));

  Value value(domain_a, bitgen);
  auto serialized = domain_a.SerializeCorpus(value.corpus_value);

  EXPECT_EQ(domain_b.ParseCorpus(serialized), std::nullopt);
}

TEST(Filter, CanFilterInitCalls) {
  Domain<int> domain = Filter([](int i) { return i % 2 == 0; }, InRange(1, 10));
  absl::BitGen bitgen;
  Set<int> seen;
  while (seen.size() < 5) {
    seen.insert(Value(domain, bitgen).user_value);
  }
  EXPECT_THAT(seen, UnorderedElementsAre(2, 4, 6, 8, 10));
}

TEST(Filter, CanFilterMutateCalls) {
  Domain<int> domain = Filter([](int i) { return i % 2 == 0; }, InRange(1, 10));
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  Set<int> seen;
  while (seen.size() < 5) {
    value.Mutate(domain, bitgen, {}, false);
    seen.insert(value.user_value);
  }
  EXPECT_THAT(seen, UnorderedElementsAre(2, 4, 6, 8, 10));
}

TEST(Filter, CanRoundTripConversions) {
  Domain<int> domain =
      Filter([](int i) { return i % 2 == 0; }, ElementOf({1, 2, 3, 4}));
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  VerifyRoundTripThroughConversion(value, domain);
}

TEST(Filter, InitGeneratesSeeds) {
  auto domain = Filter([](int i) { return i % 2 == 0; }, Arbitrary<int>())
                    .WithSeeds({42});

  EXPECT_THAT(GenerateInitialValues(domain, 1000), Contains(Value(domain, 42)));
}

TEST(Filter, WithSeedsFailsWhenConversionFromUserValueFails) {
  EXPECT_DEATH_IF_SUPPORTED(
      Filter([](int i) { return i % 2 == 0; }, Arbitrary<int>())
          .WithSeeds({41}),
      "Invalid seed value");
}

TEST(Filter, ValidationRejectsInvalidValue) {
  absl::BitGen bitgen;

  Domain<int> domain_a =
      Filter([](int i) { return i % 2 == 0; }, InRange(1, 10));
  Domain<int> domain_b =
      Filter([](int i) { return i % 2 != 0; }, InRange(1, 10));

  Value value_a(domain_a, bitgen);
  Value value_b(domain_b, bitgen);

  ASSERT_OK(domain_a.ValidateCorpusValue(value_a.corpus_value));
  ASSERT_OK(domain_b.ValidateCorpusValue(value_b.corpus_value));

  EXPECT_THAT(domain_a.ValidateCorpusValue(value_b.corpus_value),
              IsInvalid("Value does not match Filter() predicate."));
  EXPECT_THAT(domain_b.ValidateCorpusValue(value_a.corpus_value),
              IsInvalid("Value does not match Filter() predicate."));

  Domain<int> wrapped_domain_a = Filter([](int i) { return true; }, domain_a);
  Domain<int> wrapped_domain_b = Filter([](int i) { return true; }, domain_b);

  Value wrapped_value_a(wrapped_domain_a, bitgen);
  Value wrapped_value_b(wrapped_domain_b, bitgen);

  ASSERT_OK(wrapped_domain_a.ValidateCorpusValue(wrapped_value_a.corpus_value));
  ASSERT_OK(wrapped_domain_b.ValidateCorpusValue(wrapped_value_b.corpus_value));

  EXPECT_THAT(
      wrapped_domain_a.ValidateCorpusValue(wrapped_value_b.corpus_value),
      IsInvalid(
          HasSubstr("Invalid corpus value for the inner domain in Filter()")));
  EXPECT_THAT(
      wrapped_domain_b.ValidateCorpusValue(wrapped_value_a.corpus_value),
      IsInvalid(
          HasSubstr("Invalid corpus value for the inner domain in Filter()")));
}

TEST(Filter, InitWithTraversalCtxConsumesBudgetOnPredicateFailure) {
  int attempts = 0;
  // Fails 5 times, then succeeds.
  auto domain =
      Filter([&attempts](int i) { return ++attempts > 5; }, Arbitrary<int>());

  absl::BitGen prng;
  domain_implementor::TraversalState state;
  state.depth_budget = 100;
  state.init_budget = 10;

  const auto val =
      Value<decltype(domain)>::BuildWithTraversalCtx(domain, prng, state);

  ASSERT_OK(val.status());
  EXPECT_TRUE(state.status.ok());
  // Start: 10
  // Filter wrapper enter: -1 (9)
  // 5 failed attempts of Arbitrary: 5 * -1 (4)
  // 1 successful attempt of Arbitrary: -1 (3)
  EXPECT_EQ(state.init_budget, 3);
  EXPECT_EQ(state.depth_budget, 100);
}

TEST(Filter, InitWithTraversalCtxReturnsEarlyOnPreExistingFailure) {
  auto domain = Filter(
      [](int i) {
        ADD_FAILURE() << "Predicate should not be called";
        return false;
      },
      Arbitrary<int>());

  absl::BitGen prng;
  domain_implementor::TraversalState state;
  state.status = absl::CancelledError("Pre-existing failure");

  const auto val =
      Value<decltype(domain)>::BuildWithTraversalCtx(domain, prng, state);

  EXPECT_FALSE(val.ok());
  EXPECT_FALSE(state.status.ok());
  EXPECT_EQ(state.status.message(), "Pre-existing failure");
}

TEST(Filter, InitWithTraversalCtxPropagatesFailureFromInnerDomain) {
  auto domain = Filter(
      [](const std::vector<int>& v) {
        ADD_FAILURE() << "Predicate should not be called";
        return false;
      },
      VectorOf(Arbitrary<int>()).WithMinSize(3));

  absl::BitGen prng;
  domain_implementor::TraversalState state;
  // This causes the inner VectorOf initialization to fail due to budget
  // exhaustion.
  state.init_budget = 0;

  const auto val =
      Value<decltype(domain)>::BuildWithTraversalCtx(domain, prng, state);

  EXPECT_FALSE(val.ok());
  EXPECT_FALSE(state.status.ok());
  EXPECT_THAT(state.status.message(),
              testing::HasSubstr("Traversal budget exceeded"));
}

TEST(ReversibleFlatMap, WorksWithSameCorpusType) {
  auto domain = ReversibleFlatMap(
      [](int a) { return Just(~a); },
      [](int a) { return std::optional(std::tuple(~a)); }, Arbitrary<int>());
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  // Corpus value is a tuple: (output_corpus, input_corpus...)
  EXPECT_EQ(
      value.user_value,
      ~std::get<decltype(domain)::kInputCorpusValsOffset>(value.corpus_value));
}

TEST(ReversibleFlatMap, AcceptsMultipleInnerDomains) {
  auto domain = ReversibleFlatMap(
      [](int len, char c) { return StringOf(Just(c)).WithSize(len); },
      [](const std::string& s) -> std::optional<std::tuple<int, char>> {
        if (s.empty()) return std::nullopt;
        return std::tuple(s.size(), s[0]);
      },
      InRange(2, 4), ElementOf({'A', 'B'}));

  absl::BitGen bitgen;
  Set<std::string> values;
  while (values.size() < 6) {
    values.insert(Value(domain, bitgen).user_value);
  }
  EXPECT_THAT(values,
              UnorderedElementsAre("AA", "AAA", "AAAA", "BB", "BBB", "BBBB"));
}

TEST(ReversibleFlatMap, WorksWithSeeds) {
  // This is the core feature that standard FlatMap lacks.
  auto domain =
      ReversibleFlatMap([](int len) { return AsciiString().WithSize(len); },
                        [](const std::string& s) {
                          return std::optional(std::tuple<int>(s.size()));
                        },
                        InRange(2, 5))
          .WithSeeds({"ABC", "WXYZ"});

  EXPECT_THAT(GenerateInitialValues(domain, 1000), Contains("ABC"));
  EXPECT_THAT(GenerateInitialValues(domain, 1000), Contains("WXYZ"));
}

TEST(ReversibleFlatMap, FromValueReturnsNulloptWhenInverseOrConstraintsFail) {
  auto domain = ReversibleFlatMap(
      [](int len) { return StringOf(ElementOf({'A', 'B'})).WithSize(len); },
      [](const std::string& s) -> std::optional<std::tuple<int>> {
        if (s.empty()) return std::nullopt;
        return std::tuple(s.size());
      },
      InRange(2, 4));

  // inv_mapper itself returns nullopt
  EXPECT_EQ(domain.FromValue(""), std::nullopt);
  // inv_mapper succeeds, but `int` 1 is rejected by `InRange(2, 4)`
  EXPECT_EQ(domain.FromValue("A"), std::nullopt);
  // inv_mapper succeeds, length is valid, but 'C' is rejected by
  // `ElementOf({'A', 'B'})`
  EXPECT_EQ(domain.FromValue("CCC"), std::nullopt);
}

TEST(ReversibleFlatMap, SerializationRoundTrip) {
  auto domain =
      ReversibleFlatMap([](int len) { return AsciiString().WithSize(len); },
                        [](const std::string& s) {
                          return std::optional(std::tuple<int>(s.size()));
                        },
                        InRange(0, 10));
  using ReversibleFlatMapDomain = decltype(domain);
  absl::BitGen bitgen;
  Value value(domain, bitgen);
  auto serialized = domain.SerializeCorpus(value.corpus_value);
  auto parsed = domain.ParseCorpus(serialized);
  ASSERT_TRUE(parsed.has_value());
  // Corpus value is a tuple:
  //   (output_domain, output_corpus_val, input_corpus_val...)
  // We ignore the output domain itself since it doesn't have equality defined.
  EXPECT_EQ(std::get<ReversibleFlatMapDomain::kOutputCorpusValIdx>(*parsed),
            std::get<ReversibleFlatMapDomain::kOutputCorpusValIdx>(
                value.corpus_value));
  EXPECT_EQ(std::get<ReversibleFlatMapDomain::kInputCorpusValsOffset>(*parsed),
            std::get<ReversibleFlatMapDomain::kInputCorpusValsOffset>(
                value.corpus_value));
}

TEST(ReversibleFlatMap, ParseCorpusRejectsInvalidInputValues) {
  absl::BitGen bitgen;

  auto domain_a = ReversibleFlatMap(
      [](int a) { return Just(a); },
      [](int a) { return std::optional(std::tuple(a)); }, InRange(0, 9));
  auto domain_b = ReversibleFlatMap(
      [](int a) { return Just(a); },
      [](int a) { return std::optional(std::tuple(a)); }, InRange(10, 19));

  Value value(domain_a, bitgen);
  auto serialized = domain_a.SerializeCorpus(value.corpus_value);

  // domain_b should fail to parse domain_a's serialized corpus because the
  // input corpus value (0-9) is out of bounds for domain_b (10-19).
  EXPECT_EQ(domain_b.ParseCorpus(serialized), std::nullopt);
}

TEST(ReversibleFlatMap, ValidationRejectsInvalidValue) {
  absl::BitGen bitgen;

  auto domain_a = ReversibleFlatMap(
      [](int a) { return Just(~a); },
      [](int a) { return std::optional(std::tuple(~a)); }, InRange(0, 9));
  auto domain_b = ReversibleFlatMap(
      [](int a) { return Just(~a); },
      [](int a) { return std::optional(std::tuple(~a)); }, InRange(10, 19));

  Value value_a(domain_a, bitgen);
  Value value_b(domain_b, bitgen);

  ASSERT_OK(domain_a.ValidateCorpusValue(value_a.corpus_value));
  ASSERT_OK(domain_b.ValidateCorpusValue(value_b.corpus_value));

  EXPECT_THAT(
      domain_a.ValidateCorpusValue(value_b.corpus_value),
      IsInvalid(testing::MatchesRegex(
          R"(Invalid value for ReversibleFlatMap\(\)-ed domain >> The value .+ is not InRange\(0, 9\))")));
  EXPECT_THAT(
      domain_b.ValidateCorpusValue(value_a.corpus_value),
      IsInvalid(testing::MatchesRegex(
          R"(Invalid value for ReversibleFlatMap\(\)-ed domain >> The value .+ is not InRange\(10, 19\))")));
}

TEST(ReversibleFlatMap, FlatMapperWorksWithMoveOnlyTypes) {
  auto domain = ReversibleFlatMap(
      [](std::unique_ptr<int> n) -> Domain<int> {
        return n == nullptr ? Just(0) : Just(*n);
      },
      [](int n) -> std::optional<std::tuple<std::unique_ptr<int>>> {
        return std::tuple(std::make_unique<int>(n));
      },
      UniquePtrOf(Just(1)));
  EXPECT_THAT(MutateUntilFoundN(domain, /*n=*/2), UnorderedElementsAre(0, 1));
}

TEST(ReversibleFlatMap, MutationAcceptsShrinkingOutputDomains) {
  auto domain =
      ReversibleFlatMap([](int len) { return AsciiString().WithMaxSize(len); },
                        [](const std::string& s) {
                          return std::optional(std::tuple<int>(s.size()));
                        },
                        InRange(0, 10));
  absl::BitGen bitgen;
  std::optional<Value<decltype(domain)>> value;
  // Generate something shrinkable
  while (!value.has_value() || value->user_value.empty()) {
    value = Value(domain, bitgen);
  }
  auto mutated = value->corpus_value;
  while (!domain.GetValue(mutated).empty()) {
    domain.Mutate(mutated, bitgen, {}, /*only_shrink=*/true);
  }
  EXPECT_THAT(domain.GetValue(mutated), IsEmpty());
}

}  // namespace
}  // namespace fuzztest
