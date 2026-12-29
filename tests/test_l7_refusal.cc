/// @file test_l7_refusal.cc
/// @brief What f-l7 refused, while it stands (f/l7/refusal.h): a
/// handoff until one is taken, a table update until one at or past it
/// is, and the "FL7T" field fwd reads back.

#include "f/l7/refusal.h"

#include <gtest/gtest.h>

#include "f/l7/eval.h"

namespace f::l7 {
namespace {

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

TEST(L7RefusalsTest, NothingStandsAtFirst) {
  Refusals r;
  EXPECT_FALSE(r.Standing().has_value());
  EXPECT_TRUE(r.Json().is_null());
}

TEST(L7RefusalsTest, ARefusedHandoffStandsUntilOneIsTaken) {
  Refusals r;
  r.HandoffRefused(7, 5, "l7.json: schema 2 only");
  ASSERT_TRUE(r.Standing().has_value());
  auto j = r.Json();
  EXPECT_EQ(j["what"], "handoff");
  EXPECT_EQ(j["generation"], 7);
  EXPECT_EQ(j["held"], 5);
  EXPECT_EQ(j["reason"], "l7.json: schema 2 only");
  // The tables move on with the ruleset before: still refused, up to
  // them, and what f-l7 held with the ruleset it has stays said.
  r.TablesTaken(9);
  EXPECT_EQ(r.Json()["what"], "handoff");
  EXPECT_EQ(r.Json()["generation"], 9);
  EXPECT_EQ(r.Json()["held"], 5);
  // A table update refused meanwhile: the handoff is still what stands.
  r.TablesRefused(11, 9, "too many");
  EXPECT_EQ(r.Json()["what"], "handoff");
  EXPECT_EQ(r.Json()["generation"], 11);
  EXPECT_EQ(r.Json()["reason"], "l7.json: schema 2 only");
  r.HandoffTaken();
  EXPECT_TRUE(r.Json().is_null());
}

TEST(L7RefusalsTest, ARefusedTableUpdateStandsUntilOnePastItIsTaken) {
  Refusals r;
  r.TablesRefused(6, 5, "its tables hold 9 entries");
  EXPECT_EQ(r.Json()["what"], "tables");
  EXPECT_EQ(r.Json()["generation"], 6);
  EXPECT_EQ(r.Json()["held"], 5);
  // One before it (a delta that was on its way) does not answer it.
  r.TablesTaken(5);
  EXPECT_EQ(r.Json()["what"], "tables");
  // A later one refused is what stands now.
  r.TablesRefused(8, 5, "its tables hold 10 entries");
  EXPECT_EQ(r.Json()["generation"], 8);
  EXPECT_EQ(r.Json()["reason"], "its tables hold 10 entries");
  r.TablesTaken(8);
  EXPECT_TRUE(r.Json().is_null());
  // A handoff refused after it, or taken, says so.
  r.TablesRefused(9, 8, "x");
  r.HandoffRefused(10, 8, "y");
  EXPECT_EQ(r.Json()["what"], "handoff");
  r.HandoffTaken();
  r.TablesRefused(12, 10, "z");
  r.HandoffTaken();
  EXPECT_TRUE(r.Json().is_null());
}

TEST(L7RefusalsTest, FwdReadsTheFieldBackWhole) {
  Refusals r;
  r.HandoffRefused(3, 0, "why");
  nlohmann::json doc = nlohmann::json::parse(
      nlohmann::json({{"v", 1}, {"refused", r.Json()}}).dump());
  auto back = RefusalOf(doc);
  ASSERT_TRUE(back.is_object());
  EXPECT_EQ(back, r.Json());
  // None, null, or a field missing or of another type: nothing.
  EXPECT_TRUE(RefusalOf({{"v", 1}}).is_null());
  EXPECT_TRUE(RefusalOf({{"refused", nullptr}}).is_null());
  for (const char* key : {"what", "generation", "held", "reason"}) {
    auto d = doc;
    d["refused"].erase(key);
    EXPECT_TRUE(RefusalOf(d).is_null()) << key;
  }
  auto d = doc;
  d["refused"]["generation"] = -1;
  EXPECT_TRUE(RefusalOf(d).is_null());
  d = doc;
  d["refused"]["reason"] = 4;
  EXPECT_TRUE(RefusalOf(d).is_null());
}

// What the bound counts: every entry of every kind of table.
TEST(L7RefusalsTest, TheTablesCountEveryEntry) {
  MemoryTables t;
  EXPECT_EQ(t.Entries(), 0U);
  t.Fqdn(0).Add("a.test", 1);
  t.Fqdn(0).Add("*.b.test", 1);
  t.Fqdn(0).Add("*", 2);
  t.Fqdn(0).Add("a.test", 3);
  t.Ports(1).insert(443);
  t.Ports(1).insert(80);
  Prefix p;
  p.family = kFamilyIpv4;
  p.len = 32;
  p.addr[0] = 10;
  t.Prefixes(2).Add(p);
  EXPECT_EQ(t.Fqdn(0).Size(), 3U);
  EXPECT_EQ(t.Entries(), 6U);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
