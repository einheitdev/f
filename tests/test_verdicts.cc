/// @file test_verdicts.cc
/// @brief The verdict counters' rows and answer (f/verdicts.h), against
/// `fwl/fwl/verdict_abi.py`'s layout.

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/verdicts.h"

namespace f {
namespace {

/// One slot's per-CPU value: a row of `packets`, `bytes` per CPU, as
/// verdict_abi.ROW_FORMAT says ("<QQ").
auto PerCpu(const std::vector<VerdictRow>& rows) -> std::vector<uint8_t> {
  std::vector<uint8_t> out(rows.size() * kVerdictRowSize);
  for (size_t i = 0; i < rows.size(); ++i) {
    std::memcpy(out.data() + i * kVerdictRowSize, &rows[i].packets, 8);
    std::memcpy(out.data() + i * kVerdictRowSize + 8, &rows[i].bytes, 8);
  }
  return out;
}

TEST(SumVerdictRows, AddsEveryCpusRow) {
  const auto raw = PerCpu({{3, 300}, {0, 0}, {4, 6000}});
  const auto total = SumVerdictRows(raw);
  EXPECT_EQ(total.packets, 7u);
  EXPECT_EQ(total.bytes, 6300u);
}

TEST(SumVerdictRows, IgnoresATrailingPartialRow) {
  auto raw = PerCpu({{1, 60}});
  raw.resize(raw.size() + 9, 0xFF);
  const auto total = SumVerdictRows(raw);
  EXPECT_EQ(total.packets, 1u);
  EXPECT_EQ(total.bytes, 60u);
  EXPECT_EQ(SumVerdictRows({}).packets, 0u);
}

TEST(ReadVerdictRows, NoMapIsNoRows) {
  EXPECT_TRUE(ReadVerdictRows(-1).empty());
}

TEST(VerdictsToJson, NamesTheRowsAndSumsWhatWasLetThrough) {
  // pass, drop, redirect, other: the slot order of the map.
  const std::vector<VerdictRow> rows = {
      {10, 1000}, {4, 240}, {6, 9000}, {1, 60}};
  const auto j = VerdictsToJson(rows);
  EXPECT_TRUE(j["enabled"].get<bool>());
  EXPECT_EQ(j["pass"]["packets"], 10);
  EXPECT_EQ(j["pass"]["bytes"], 1000);
  EXPECT_EQ(j["drop"]["packets"], 4);
  EXPECT_EQ(j["redirect"]["bytes"], 9000);
  EXPECT_EQ(j["other"]["packets"], 1);
  // Allowed is what went on, to the stack or to another interface.
  EXPECT_EQ(j["allowed"]["packets"], 16);
  EXPECT_EQ(j["allowed"]["bytes"], 10000);
  EXPECT_EQ(j["dropped"]["packets"], 4);
  EXPECT_EQ(j["dropped"]["bytes"], 240);
}

TEST(VerdictsToJson, AZoneThatDoesNotCountSaysSo) {
  const auto j = VerdictsToJson({});
  EXPECT_FALSE(j["enabled"].get<bool>());
  // Not zeros: a zone that counts nothing is not a zone that saw
  // nothing.
  EXPECT_FALSE(j.contains("allowed"));
  EXPECT_FALSE(j.contains("drop"));
}

TEST(VerdictsToJson, AShorterOrLongerMapIsReadByName) {
  // An older compiler's two rows: the rest read zero.
  const std::vector<VerdictRow> two = {{5, 500}, {2, 120}};
  auto j = VerdictsToJson(two);
  EXPECT_EQ(j["redirect"]["packets"], 0);
  EXPECT_EQ(j["allowed"]["packets"], 5);
  // A newer compiler's fifth row has no name here and is left out.
  const std::vector<VerdictRow> five = {
      {1, 1}, {1, 1}, {1, 1}, {1, 1}, {9, 9}};
  j = VerdictsToJson(five);
  EXPECT_EQ(j.size(), 7u);
}

}  // namespace
}  // namespace f
