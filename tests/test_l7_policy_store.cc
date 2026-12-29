/// @file test_l7_policy_store.cc
/// @brief f-l7's policy by table deltas (f/l7/policy_store.h): applied
/// in place on the standby and published whole, gaps and refusals that
/// change nothing, the standby copied only when it must be, and no
/// reader ever seeing a delta half applied.

#include "f/l7/policy_store.h"

#include <gtest/gtest.h>

#include <atomic>
#include <format>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "f/l7/handoff.h"

namespace f::l7 {
namespace {

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using nlohmann::json;

constexpr char kA[] = "/t/a.txt";
constexpr char kB[] = "/t/b.txt";

/// Two address tables, `a` (0) and `b` (1).
auto Ruleset() -> std::string {
  return std::format(R"({{
    "schema": "f-l7-ruleset/1", "abi": 1, "policy_id": 1,
    "source_sha256": "",
    "tables": {{"0": {{"name": "a", "kind": "cidr4", "source": "{}",
                     "writable": true}},
               "1": {{"name": "b", "kind": "cidr4", "source": "{}",
                     "writable": true}}}},
    "zones": {{"lan": {{
      "zone_id": 9, "fail": "closed", "names": "drops", "first_rule": 0,
      "bypass": null,
      "held": [{{"rule": 0, "proto": "tcp", "ports": [[443, 443]]}}],
      "rules": [
        {{"rule": 0, "line": 3,
         "text": "drop if pkt.dst_ip in a and tls.sni == \"x\"",
         "action": "drop", "verdict": "deny",
         "when": {{"all": [
           {{"field": "pkt.dst_ip", "op": "in_table", "table": 0}},
           {{"field": "tls.sni", "op": "eq", "value": "x"}}]}}}},
        {{"rule": null, "line": 0, "text": "default allow",
         "action": "allow", "verdict": "allow", "when": {{"all": []}}}}]}}}}}})",
                     kA, kB);
}

auto Whole(const std::string& a, const std::string& b) -> Policy {
  auto p = PolicyOf({{"ruleset", Ruleset()}, {"tables", {{kA, a}, {kB, b}}}});
  EXPECT_TRUE(p.has_value()) << p.error();
  return p ? std::move(*p) : Policy{};
}

auto Delta(uint64_t base, json tables) -> json {
  return {{"update", "table_delta"}, {"v", 1}, {"base", base},
          {"generation", base + 1},  {"tables", std::move(tables)}};
}

auto A4(uint8_t c, uint8_t d) -> decltype(Tuple::saddr) {
  decltype(Tuple::saddr) out{};
  out[0] = 10;
  out[2] = c;
  out[3] = d;
  return out;
}

/// What `Shared` would hand the workers: the last policy published.
struct Published {
  std::mutex mu;
  std::shared_ptr<const Policy> policy;
  int count = 0;

  auto Publisher() -> PolicyStore::Publish {
    return [this](std::shared_ptr<const Policy> p) {
      std::lock_guard lock(mu);
      policy = std::move(p);
      ++count;
    };
  }
  auto Get() -> std::shared_ptr<const Policy> {
    std::lock_guard lock(mu);
    return policy;
  }
};

TEST(L7PolicyStoreTest, ADeltaIsPublishedAndTheGenerationMoves) {
  Published pub;
  PolicyStore store(pub.Publisher());
  store.SetWhole(Whole("10.0.0.1/32\n", ""), 4);
  EXPECT_EQ(pub.count, 1);
  EXPECT_EQ(store.Generation(), 4U);
  auto first = pub.Get();
  auto r = store.ApplyDelta(Delta(4, {{kA, {{"del", {"10.0.0.1/32"}},
                                            {"add", {"10.0.0.2/32"}}}}}));
  ASSERT_EQ(r.outcome, PolicyStore::Outcome::kApplied) << r.error;
  EXPECT_EQ(r.entries, 2U);
  EXPECT_EQ(store.Generation(), 5U);
  EXPECT_EQ(pub.count, 2);
  auto now = pub.Get();
  EXPECT_NE(now, first);
  EXPECT_TRUE(now->tables.AddrIn(0, kFamilyIpv4, A4(0, 2)));
  EXPECT_FALSE(now->tables.AddrIn(0, kFamilyIpv4, A4(0, 1)));
  // The instance a worker held before is untouched while it holds it.
  EXPECT_TRUE(first->tables.AddrIn(0, kFamilyIpv4, A4(0, 1)));
  EXPECT_FALSE(first->tables.AddrIn(0, kFamilyIpv4, A4(0, 2)));
  EXPECT_EQ(now->ruleset.zones.size(), 1U);
}

TEST(L7PolicyStoreTest, AGapOrARefusalChangesNothing) {
  Published pub;
  PolicyStore store(pub.Publisher());
  // Before any policy: refused.
  EXPECT_EQ(store.ApplyDelta(Delta(0, {{kA, {{"add", {"10.0.0.9/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kRefused);
  store.SetWhole(Whole("10.0.0.1/32\n", ""), 4);
  auto before = pub.Get();
  // From a generation f-l7 does not hold, ahead or behind.
  for (uint64_t base : {3U, 5U, 0U}) {
    auto r = store.ApplyDelta(Delta(base, {{kA, {{"add", {"10.0.0.9/32"}}}}}));
    EXPECT_EQ(r.outcome, PolicyStore::Outcome::kGap) << base;
    EXPECT_NE(r.error.find("f-l7 holds 4"), std::string::npos) << r.error;
  }
  // One that does not read: a good table beside a bad one.
  auto r = store.ApplyDelta(Delta(4, {{kA, {{"add", {"10.0.0.9/32"}}}},
                                      {kB, {{"add", {"nonsense"}}}}}));
  EXPECT_EQ(r.outcome, PolicyStore::Outcome::kRefused);
  EXPECT_FALSE(r.error.empty());
  EXPECT_EQ(pub.count, 1);
  EXPECT_EQ(pub.Get(), before);
  EXPECT_EQ(store.Generation(), 4U);
  EXPECT_FALSE(pub.Get()->tables.AddrIn(0, kFamilyIpv4, A4(0, 9)));
  // The next delta on the generation held is taken.
  EXPECT_EQ(store.ApplyDelta(Delta(4, {{kA, {{"add", {"10.0.0.9/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
}

// The standby is copied whole once after a whole policy; after that
// each delta is applied twice in place, once to each instance.
TEST(L7PolicyStoreTest, TheStandbyIsCopiedOnceThenKeptInStep) {
  Published pub;
  PolicyStore store(pub.Publisher());
  store.SetWhole(Whole("", ""), 1);
  for (uint64_t g = 1; g <= 50; ++g) {
    auto r = store.ApplyDelta(
        Delta(g, {{kA, {{"add", {std::format("10.0.{}.{}/32", g / 250,
                                             g % 250)}}}}}));
    ASSERT_EQ(r.outcome, PolicyStore::Outcome::kApplied) << r.error;
  }
  EXPECT_EQ(store.StandbyCopies(), 1U);
  // Both instances, in turn live, hold every delta.
  auto live = pub.Get();
  for (uint64_t g = 1; g <= 50; ++g) {
    EXPECT_TRUE(live->tables.AddrIn(0, kFamilyIpv4, A4(0, g))) << g;
  }
  live.reset();
  ASSERT_EQ(store.ApplyDelta(Delta(51, {{kA, {{"del", {"10.0.0.1/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
  live = pub.Get();
  EXPECT_FALSE(live->tables.AddrIn(0, kFamilyIpv4, A4(0, 1)));
  for (uint64_t g = 2; g <= 50; ++g) {
    EXPECT_TRUE(live->tables.AddrIn(0, kFamilyIpv4, A4(0, g))) << g;
  }
  EXPECT_EQ(store.StandbyCopies(), 1U);
  // A whole policy starts again.
  live.reset();
  store.SetWhole(Whole("10.0.0.7/32\n", ""), 60);
  EXPECT_EQ(store.ApplyDelta(Delta(60, {{kB, {{"add", {"10.1.0.0/16"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
  EXPECT_EQ(store.StandbyCopies(), 2U);
  EXPECT_TRUE(pub.Get()->tables.AddrIn(0, kFamilyIpv4, A4(0, 7)));
}

// A worker that holds the old instance past the drain: the store never
// writes it, and copies the live one instead.
TEST(L7PolicyStoreTest, AnInstanceAWorkerHoldsIsNeverWritten) {
  Published pub;
  PolicyStore store(pub.Publisher(), std::chrono::milliseconds(1));
  store.SetWhole(Whole("10.0.0.1/32\n", ""), 1);
  ASSERT_EQ(store.ApplyDelta(Delta(1, {{kA, {{"add", {"10.0.0.2/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
  // Held: the instance of generation 2 is live now; take it, and let a
  // delta make it the standby.
  auto held = pub.Get();
  ASSERT_EQ(store.ApplyDelta(Delta(2, {{kA, {{"add", {"10.0.0.3/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
  EXPECT_EQ(store.StandbyCopies(), 1U);
  ASSERT_EQ(store.ApplyDelta(Delta(3, {{kA, {{"add", {"10.0.0.4/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
  // The held one is as it was published, and a fresh copy was made.
  EXPECT_EQ(store.StandbyCopies(), 2U);
  EXPECT_TRUE(held->tables.AddrIn(0, kFamilyIpv4, A4(0, 2)));
  EXPECT_FALSE(held->tables.AddrIn(0, kFamilyIpv4, A4(0, 3)));
  EXPECT_FALSE(held->tables.AddrIn(0, kFamilyIpv4, A4(0, 4)));
  auto live = pub.Get();
  for (uint8_t d = 1; d <= 4; ++d) {
    EXPECT_TRUE(live->tables.AddrIn(0, kFamilyIpv4, A4(0, d))) << +d;
  }
  // Let go, the next deltas apply in place again.
  held.reset();
  live.reset();
  ASSERT_EQ(store.ApplyDelta(Delta(4, {{kA, {{"add", {"10.0.0.5/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
  ASSERT_EQ(store.ApplyDelta(Delta(5, {{kA, {{"add", {"10.0.0.6/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
  EXPECT_EQ(store.StandbyCopies(), 2U);
  live = pub.Get();
  for (uint8_t d = 1; d <= 6; ++d) {
    EXPECT_TRUE(live->tables.AddrIn(0, kFamilyIpv4, A4(0, d))) << +d;
  }
}

// The guarantee: every policy a reader is handed is some generation
// whole. Each delta moves a "pod" from one address to another in both
// tables at once; readers, decide after decide, must find each pod in
// exactly one place, and the same place in both tables.
TEST(L7PolicyStoreTest, NoReaderSeesADeltaHalfApplied) {
  Published pub;
  PolicyStore store(pub.Publisher());
  constexpr int kPods = 32;
  std::string text;
  for (int i = 0; i < kPods; ++i) {
    text += std::format("10.0.0.{}/32\n", i);
  }
  store.SetWhole(Whole(text, text), 1);
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> reads{0};
  std::atomic<uint64_t> torn{0};
  std::vector<std::thread> readers;
  for (int r = 0; r < 3; ++r) {
    readers.emplace_back([&] {
      while (!stop.load()) {
        auto p = pub.Get();
        for (int i = 0; i < kPods; ++i) {
          int found = 0;
          for (uint8_t c = 0; c < 8; ++c) {
            auto addr = A4(c, static_cast<uint8_t>(i));
            bool a = p->tables.AddrIn(0, kFamilyIpv4, addr);
            bool b = p->tables.AddrIn(1, kFamilyIpv4, addr);
            if (a != b) {
              torn.fetch_add(1);
            }
            found += a ? 1 : 0;
          }
          if (found != 1) {
            torn.fetch_add(1);
          }
        }
        reads.fetch_add(1);
      }
    });
  }
  std::vector<uint8_t> at(kPods, 0);
  for (uint64_t g = 1; g <= 3000; ++g) {
    int pod = static_cast<int>(g % kPods);
    auto from = std::format("10.0.{}.{}/32", at[pod], pod);
    at[pod] = static_cast<uint8_t>((at[pod] + 1) % 8);
    auto to = std::format("10.0.{}.{}/32", at[pod], pod);
    json part = {{"del", {from}}, {"add", {to}}};
    auto r = store.ApplyDelta(Delta(g, {{kA, part}, {kB, part}}));
    ASSERT_EQ(r.outcome, PolicyStore::Outcome::kApplied) << r.error;
  }
  stop.store(true);
  for (auto& t : readers) {
    t.join();
  }
  EXPECT_GT(reads.load(), 0U);
  EXPECT_EQ(torn.load(), 0U);
  auto last = pub.Get();
  for (int i = 0; i < kPods; ++i) {
    EXPECT_TRUE(last->tables.AddrIn(0, kFamilyIpv4,
                                    A4(at[i], static_cast<uint8_t>(i))));
  }
}

TEST(L7PolicyStoreTest, AWholeUpdateReplacesTheTablesItNames) {
  Published pub;
  PolicyStore store(pub.Publisher());
  EXPECT_FALSE(store.ApplyWhole({{"update", "tables"}}).has_value());
  store.SetWhole(Whole("10.0.0.1/32\n", "10.0.0.1/32\n"), 3);
  ASSERT_EQ(store.ApplyDelta(Delta(3, {{kA, {{"add", {"10.0.0.2/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
  auto r = store.ApplyWhole({{"update", "tables"},
                             {"generation", 9},
                             {"tables", {{kA, "10.0.0.5/32\n"}}}});
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(store.Generation(), 9U);
  auto p = pub.Get();
  EXPECT_TRUE(p->tables.AddrIn(0, kFamilyIpv4, A4(0, 5)));
  EXPECT_FALSE(p->tables.AddrIn(0, kFamilyIpv4, A4(0, 2)));
  EXPECT_TRUE(p->tables.AddrIn(1, kFamilyIpv4, A4(0, 1)));
  // Deltas go on from it, and a refused whole update changes nothing.
  EXPECT_EQ(store.ApplyDelta(Delta(9, {{kB, {{"del", {"10.0.0.1/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
  EXPECT_FALSE(store.ApplyWhole({{"update", "tables"},
                                 {"generation", 20},
                                 {"tables", {{kA, "nonsense\n"}}}})
                   .has_value());
  EXPECT_EQ(store.Generation(), 10U);
}

// f-l7's --max-table-entries: every table's entries together, past
// which a whole update or a delta is refused and nothing changes.
TEST(L7PolicyStoreTest, TheTablesAreHeldToTheirBound) {
  Published pub;
  PolicyStore store(pub.Publisher());
  auto whole = Whole("10.0.0.1/32\n10.0.0.2/32\n", "10.0.0.1/32\n");
  EXPECT_EQ(whole.tables.Entries(), 3U);
  EXPECT_EQ(BudgetError(whole.tables, 0), "");
  EXPECT_EQ(BudgetError(whole.tables, 3), "");
  EXPECT_EQ(BudgetError(whole.tables, 2),
            "its tables hold 3 entries, more than f-l7's "
            "--max-table-entries 2");
  store.SetMaxEntries(4);
  EXPECT_EQ(store.MaxEntries(), 4U);
  store.SetWhole(std::move(whole), 3);
  // Up to the bound: taken.
  ASSERT_EQ(store.ApplyDelta(Delta(3, {{kA, {{"add", {"10.0.0.3/32"}}}}}))
                .outcome,
            PolicyStore::Outcome::kApplied);
  auto before = pub.Get();
  // Past it, a delta: refused, nothing published, the generation kept.
  auto r = store.ApplyDelta(Delta(4, {{kA, {{"add", {"10.0.0.4/32"}}}}}));
  EXPECT_EQ(r.outcome, PolicyStore::Outcome::kOverBudget);
  EXPECT_NE(r.error.find("hold 5 entries"), std::string::npos) << r.error;
  EXPECT_EQ(pub.Get(), before);
  EXPECT_EQ(store.Generation(), 4U);
  EXPECT_FALSE(pub.Get()->tables.AddrIn(0, kFamilyIpv4, A4(0, 4)));
  // The standby was let go: the next delta in bounds is applied whole
  // and right, from the live instance.
  r = store.ApplyDelta(Delta(4, {{kA, {{"del", {"10.0.0.1/32"}},
                                       {"add", {"10.0.0.4/32"}}}}}));
  ASSERT_EQ(r.outcome, PolicyStore::Outcome::kApplied) << r.error;
  EXPECT_TRUE(pub.Get()->tables.AddrIn(0, kFamilyIpv4, A4(0, 4)));
  EXPECT_FALSE(pub.Get()->tables.AddrIn(0, kFamilyIpv4, A4(0, 1)));
  EXPECT_EQ(pub.Get()->tables.Entries(), 4U);
  // Past it, a whole update: refused, nothing changed.
  auto w = store.ApplyWhole(
      {{"update", "tables"},
       {"generation", 9},
       {"tables", {{kA, "10.0.1.1/32\n10.0.1.2/32\n10.0.1.3/32\n"
                        "10.0.1.4/32\n"}}}});
  ASSERT_FALSE(w.has_value());
  EXPECT_NE(w.error().find("--max-table-entries 4"), std::string::npos);
  EXPECT_EQ(store.Generation(), 5U);
  // Within it: taken.
  w = store.ApplyWhole({{"update", "tables"},
                        {"generation", 9},
                        {"tables", {{kA, "10.0.1.1/32\n"}}}});
  ASSERT_TRUE(w.has_value()) << w.error();
  EXPECT_EQ(store.Generation(), 9U);
  EXPECT_EQ(pub.Get()->tables.Entries(), 2U);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
