/// @file test_l7_tables.cc
/// @brief fwd's half of table deltas (f/l7_tables.h): the keys a write
/// changed, taken as they stand, and the sender's coalescing,
/// generations and whole sends.

#include "f/l7_tables.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "f/l7/report.h"
#include "f/l7/table_delta.h"

namespace f {
namespace {

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using nlohmann::json;

constexpr uint64_t kMs = 1'000'000;

/// A store with one table f-l7 reads, `ipcache`, its identities as
/// values, and `other`, which f-l7 does not read; no file is written.
auto Store() -> TableStore {
  TableStore store;
  store.now = [] { return int64_t{1700000000}; };
  store.persist = [](const std::string&, const std::string&,
                     const std::vector<std::string>&) {
    return std::optional<std::string>();
  };
  for (const char* name : {"ipcache", "other"}) {
    LiveTable t;
    t.spec.name = name;
    t.spec.valued = std::string(name) == "ipcache";
    t.spec.max_entries = 1000;
    t.spec.source = std::string("/t/") + name + ".txt";
    t.spec.writable = true;
    t.map = MakeMemoryTableMap();
    t.l7 = std::string(name) == "ipcache";
    store.tables.emplace(name, std::move(t));
  }
  return store;
}

auto Op(const std::string& op, const std::string& table,
        std::vector<std::string> entries) -> TableBatchOp {
  TableBatchOp o;
  o.op = op;
  o.req.table = table;
  o.req.entries = std::move(entries);
  return o;
}

TEST(L7TableChangesTest, TheKeysAWriteChangedAsTheyNowStand) {
  auto store = Store();
  auto r = TableBatch(store, {Op("add", "ipcache",
                                 {"10.0.0.1/32=1000", "10.0.0.2/32=1001"}),
                              Op("add", "other", {"10.9.9.9/32"})});
  ASSERT_FALSE(r.contains("error")) << r.dump();
  auto& ip = store.tables.at("ipcache");
  EXPECT_EQ(ip.l7_touched.size(), 2U);
  // f-l7 does not read `other`: nothing is kept for it.
  EXPECT_TRUE(store.tables.at("other").l7_touched.empty());
  // A key added and then removed before f-l7 is told goes as removed;
  // one relabelled goes with its new identity.
  r = TableBatch(store, {Op("del", "ipcache", {"10.0.0.1/32"}),
                         Op("add", "ipcache", {"10.0.0.2/32=7",
                                               "10.0.0.3/32=8"})});
  ASSERT_FALSE(r.contains("error")) << r.dump();
  auto changes = TakeL7Changes(&ip);
  EXPECT_TRUE(ip.l7_touched.empty());
  ASSERT_EQ(changes.size(), 3U);
  EXPECT_EQ(changes[0].key, "10.0.0.1/32");
  EXPECT_FALSE(changes[0].line.has_value());
  EXPECT_EQ(changes[1].key, "10.0.0.2/32");
  EXPECT_EQ(changes[1].line, "10.0.0.2/32 7");
  EXPECT_EQ(changes[2].line, "10.0.0.3/32 8");
  // A write that changes nothing marks nothing.
  r = TableAdd(store, {.table = "ipcache", .entries = {"10.0.0.3/32=8"}});
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_TRUE(TakeL7Changes(&ip).empty());
}

auto Ruleset() -> json {
  return {{"tables",
           {{"0", {{"name", "ipcache"}, {"source", "/t/ipcache.txt"}}},
            {"1", {{"name", "names"}, {"source", "/t/names.txt"}}}}}};
}

auto Changes(std::vector<std::pair<std::string, std::string>> kv)
    -> std::vector<L7Change> {
  std::vector<L7Change> out;
  for (auto& [k, line] : kv) {
    L7Change c;
    c.key = k;
    if (!line.empty()) {
      c.line = line;
    }
    out.push_back(std::move(c));
  }
  return out;
}

/// The whole update fwd's files would give, counting the reads.
struct Wholes {
  int calls = 0;
  auto Fn() -> L7TableSender::Whole {
    return [this] {
      ++calls;
      return json{{"update", "tables"},
                  {"tables", {{"/t/ipcache.txt", "10.0.0.1/32 4\n"}}}};
    };
  }
};

TEST(L7TableSenderTest, NothingIsSentWithoutAPeer) {
  L7TableSender s;
  Wholes w;
  s.Offered(Ruleset());
  s.Note("ipcache", 10, Changes({{"10.0.0.1/32", "10.0.0.1/32 4"}}));
  EXPECT_FALSE(s.DueIn(0).has_value());
  EXPECT_TRUE(s.Next(10 * kMs, w.Fn()).is_null());
  EXPECT_EQ(w.calls, 0);
  // A handoff numbers the state it carries.
  EXPECT_EQ(s.Handoff(0), 1U);
  EXPECT_EQ(s.Handoff(0), 2U);
  s.Disconnected();
  s.Note("ipcache", 10, Changes({{"10.0.0.1/32", "10.0.0.1/32 4"}}));
  EXPECT_FALSE(s.DueIn(0).has_value());
}

// Until f-l7 says it reads deltas, changes go whole, from the files.
TEST(L7TableSenderTest, WholeUntilFl7SaysItReadsDeltas) {
  L7TableSender s;
  Wholes w;
  s.Offered(Ruleset());
  EXPECT_EQ(s.Handoff(0), 1U);
  s.Note("ipcache", 10, Changes({{"10.0.0.1/32", "10.0.0.1/32 4"}}));
  // The handoff counts as a send: the interval runs from it.
  EXPECT_EQ(s.DueIn(30 * kMs), 70 * kMs);
  EXPECT_TRUE(s.Next(30 * kMs, w.Fn()).is_null());
  auto m = s.Next(100 * kMs, w.Fn());
  ASSERT_TRUE(m.is_object());
  EXPECT_EQ(w.calls, 1);
  EXPECT_EQ(m["update"], "tables");
  EXPECT_EQ(m["generation"], 2);
  EXPECT_FALSE(s.DueIn(100 * kMs).has_value());
  // A newer format than this fwd writes is no delta either.
  s.Told({{"v", 1}, {"delta", 2}, {"generation", 2}, {"resync", false}});
  EXPECT_FALSE(s.DeltaOk());
  s.Told({{"v", 1}, {"delta", 1}, {"generation", 2}, {"resync", false}});
  EXPECT_TRUE(s.DeltaOk());
}

TEST(L7TableSenderTest, ChangesWithinTheIntervalGoTogether) {
  L7TableSender s;
  Wholes w;
  s.Offered(Ruleset());
  s.Handoff(0);
  s.Told({{"v", 1}, {"delta", 1}, {"generation", 1}, {"resync", false}});
  // After a quiet interval the first change goes at once.
  s.Note("ipcache", 50, Changes({{"10.0.0.1/32", "10.0.0.1/32 4"}}));
  EXPECT_EQ(s.DueIn(500 * kMs), 0U);
  auto m = s.Next(500 * kMs, w.Fn());
  ASSERT_TRUE(m.is_object());
  EXPECT_TRUE(l7::IsTableDelta(m));
  EXPECT_EQ(m["v"], l7::kTableDeltaVersion);
  EXPECT_EQ(m["base"], 1);
  EXPECT_EQ(m["generation"], 2);
  EXPECT_EQ(m["tables"]["/t/ipcache.txt"]["add"],
            json::array({"10.0.0.1/32 4"}));
  EXPECT_EQ(m["tables"]["/t/ipcache.txt"]["del"], json::array());
  // The next within 100 ms waits, and what comes meanwhile joins it,
  // the last word on each key kept.
  s.Note("ipcache", 50, Changes({{"10.0.0.2/32", "10.0.0.2/32 5"}}));
  s.Note("names", 3, Changes({{"*.x.example", ""}}));
  s.Note("ipcache", 50, Changes({{"10.0.0.2/32", ""},
                                 {"10.0.0.3/32", "10.0.0.3/32 6"}}));
  // Not a table the ruleset reads: ignored.
  s.Note("elsewhere", 1, Changes({{"1", "1"}}));
  EXPECT_EQ(s.DueIn(550 * kMs), 50 * kMs);
  EXPECT_TRUE(s.Next(550 * kMs, w.Fn()).is_null());
  m = s.Next(600 * kMs, w.Fn());
  ASSERT_TRUE(m.is_object());
  EXPECT_EQ(m["base"], 2);
  EXPECT_EQ(m["generation"], 3);
  EXPECT_EQ(m["tables"].size(), 2U);
  EXPECT_EQ(m["tables"]["/t/ipcache.txt"]["add"],
            json::array({"10.0.0.3/32 6"}));
  EXPECT_EQ(m["tables"]["/t/ipcache.txt"]["del"],
            json::array({"10.0.0.2/32"}));
  EXPECT_EQ(m["tables"]["/t/names.txt"]["del"],
            json::array({"*.x.example"}));
  EXPECT_EQ(w.calls, 0);
  EXPECT_EQ(s.Status()["deltas"], 2);
  EXPECT_EQ(s.Status()["merged"], 2);
  EXPECT_TRUE(s.Next(700 * kMs, w.Fn()).is_null());
}

// A delta of more than a quarter of a table goes whole; so do the
// tables when f-l7 asks.
TEST(L7TableSenderTest, TooBigOrAskedForGoesWhole) {
  L7TableSender s;
  Wholes w;
  s.Offered(Ruleset());
  s.Handoff(0);
  s.Told({{"v", 1}, {"delta", 1}, {"generation", 1}, {"resync", false}});
  std::vector<std::pair<std::string, std::string>> kv;
  for (int i = 0; i < 70; ++i) {
    kv.emplace_back(std::format("10.0.0.{}/32", i), "");
  }
  // 70 of 1,000: a delta.
  s.Note("ipcache", 1000, Changes(kv));
  auto m = s.Next(kMs * 1000, w.Fn());
  EXPECT_TRUE(l7::IsTableDelta(m));
  // 70 of 200: whole.
  s.Note("ipcache", 200, Changes(kv));
  m = s.Next(kMs * 2000, w.Fn());
  EXPECT_EQ(m["update"], "tables");
  EXPECT_EQ(m["generation"], 3);
  EXPECT_EQ(w.calls, 1);
  EXPECT_EQ(s.Status()["too_big"], 1);
  // A small table's few changes are a delta, whatever the fraction.
  s.Note("names", 2, Changes({{"a.example", ""}, {"b.example", "b 1"}}));
  EXPECT_TRUE(l7::IsTableDelta(s.Next(kMs * 3000, w.Fn())));
  // Asked for: whole, with nothing pending.
  s.Told({{"v", 1}, {"delta", 1}, {"generation", 2}, {"resync", true}});
  EXPECT_EQ(s.DueIn(kMs * 3050), 50 * kMs);
  m = s.Next(kMs * 3100, w.Fn());
  EXPECT_EQ(m["update"], "tables");
  EXPECT_EQ(m["generation"], 5);
  EXPECT_EQ(w.calls, 2);
  EXPECT_EQ(s.Status()["resyncs"], 1);
  // Deltas go on from the whole state's generation.
  s.Note("names", 2, Changes({{"a.example", ""}}));
  m = s.Next(kMs * 4000, w.Fn());
  EXPECT_EQ(m["base"], 5);
}

// A handoff (a policy load, f-l7 connecting) carries every file: what
// was pending goes with it.
TEST(L7TableSenderTest, AHandoffTakesWhatWasPending) {
  L7TableSender s;
  Wholes w;
  s.Offered(Ruleset());
  s.Handoff(0);
  s.Told({{"v", 1}, {"delta", 1}, {"generation", 1}, {"resync", false}});
  s.Note("ipcache", 10, Changes({{"10.0.0.1/32", ""}}));
  EXPECT_EQ(s.Handoff(kMs), 2U);
  EXPECT_FALSE(s.DueIn(kMs).has_value());
  // And deltas wait for f-l7 to say it read the handoff.
  EXPECT_FALSE(s.DeltaOk());
  // No ruleset: nothing to send, nothing kept.
  s.Offered(nullptr);
  s.Note("ipcache", 10, Changes({{"10.0.0.1/32", ""}}));
  EXPECT_FALSE(s.DueIn(kMs).has_value());
  // A whole update with no ruleset behind it sends nothing.
  s.Offered(Ruleset());
  s.Note("ipcache", 10, Changes({{"10.0.0.1/32", ""}}));
  EXPECT_TRUE(s.Next(kMs * 500, [] { return json(); }).is_null());
  EXPECT_FALSE(s.DueIn(kMs * 500).has_value());
}

// The generation f-l7 holds, as it says it after every update: what
// the agent's /status waits for before it says a version with rules by
// name in force.
TEST(L7TableSenderTest, TheGenerationFl7HoldsIsSaidOnceItAcks) {
  L7TableSender s;
  Wholes w;
  s.Offered(Ruleset());
  EXPECT_EQ(s.Handoff(0), 1U);
  // An f-l7 before the acks says its generation at a handoff alone:
  // not one fwd can say it holds after an update.
  s.Told({{"v", 1}, {"delta", 1}, {"generation", 1}, {"resync", false}});
  EXPECT_FALSE(s.Held().has_value());
  EXPECT_TRUE(s.Status()["held"].is_null());
  s.Told({{"v", 1},
          {"delta", 1},
          {"generation", 1},
          {"resync", false},
          {"acks", l7::kTablesAckVersion}});
  ASSERT_TRUE(s.Held().has_value());
  EXPECT_EQ(*s.Held(), 1U);
  // A write noted is pending until the send that carries it, which is
  // the generation after.
  s.Note("ipcache", 50, Changes({{"10.0.0.1/32", "10.0.0.1/32 4"}}));
  EXPECT_TRUE(s.HasPending());
  EXPECT_EQ(s.Status()["pending"], true);
  auto m = s.Next(500 * kMs, w.Fn());
  ASSERT_TRUE(m.is_object());
  EXPECT_EQ(m["generation"], 2);
  EXPECT_FALSE(s.HasPending());
  EXPECT_EQ(s.Status()["generation"], 2);
  EXPECT_EQ(s.Status()["held"], 1);
  s.Told({{"v", 1},
          {"delta", 1},
          {"generation", 2},
          {"resync", false},
          {"acks", l7::kTablesAckVersion}});
  EXPECT_EQ(s.Status()["held"], 2);
  // A reload's handoff: f-l7 holds the generation before until it says
  // it took the new one.
  EXPECT_EQ(s.Handoff(kMs * 600), 3U);
  EXPECT_EQ(*s.Held(), 2U);
  // Gone: nothing said until the next f-l7 says.
  s.Disconnected();
  EXPECT_FALSE(s.Held().has_value());
}

// What f-l7 refused (f/l7/refusal.h), said with every "FL7T" while it
// stands: fwd's status says it as said, and nothing once f-l7 says
// none, or is gone.
TEST(L7TableSenderTest, WhatFl7RefusedIsSaidWhileItStands) {
  L7TableSender s;
  s.Offered(Ruleset());
  EXPECT_EQ(s.Handoff(0), 1U);
  EXPECT_TRUE(s.Status()["refused"].is_null());
  nlohmann::json told = {{"v", 1},
                         {"delta", 1},
                         {"generation", 0},
                         {"resync", false},
                         {"acks", l7::kTablesAckVersion},
                         {"refused",
                          {{"what", "handoff"},
                           {"generation", 1},
                           {"held", 0},
                           {"reason", "its tables hold 9 entries, more "
                                      "than f-l7's --max-table-entries 4"}}}};
  s.Told(told);
  auto st = s.Status();
  ASSERT_TRUE(st["refused"].is_object());
  EXPECT_EQ(st["refused"]["what"], "handoff");
  EXPECT_EQ(st["refused"]["generation"], 1);
  EXPECT_EQ(st["refused"]["held"], 0);
  EXPECT_EQ(st["held"], 0);
  // One with a field missing or of another type is not a refusal.
  auto bad = told;
  bad["refused"].erase("held");
  s.Told(bad);
  EXPECT_TRUE(s.Status()["refused"].is_null());
  s.Told(told);
  EXPECT_TRUE(s.Refused().is_object());
  // Taken: the next "FL7T" says none.
  told.erase("refused");
  told["generation"] = 2;
  s.Told(told);
  EXPECT_TRUE(s.Status()["refused"].is_null());
  // Said again, then f-l7 gone: nothing stands.
  told["refused"] = {{"what", "tables"},
                     {"generation", 3},
                     {"held", 2},
                     {"reason", "x"}};
  s.Told(told);
  EXPECT_EQ(s.Status()["refused"]["what"], "tables");
  s.Disconnected();
  EXPECT_TRUE(s.Status()["refused"].is_null());
}

// The generations count from 1 in each fwd: the status says the epoch
// they are numbered in, the same for one sender whatever f-l7 does,
// another for a sender made again (fwd started again).
TEST(L7TableSenderTest, TheEpochSaysWhichFwdNumberedTheGenerations) {
  L7TableSender s;
  auto epoch = s.Status()["epoch"];
  ASSERT_TRUE(epoch.is_string());
  EXPECT_EQ(epoch.get<std::string>().size(), 16U);
  EXPECT_EQ(epoch.get<std::string>().find_first_not_of("0123456789abcdef"),
            std::string::npos);
  s.Offered(Ruleset());
  EXPECT_EQ(s.Handoff(0), 1U);
  s.Disconnected();
  EXPECT_EQ(s.Handoff(kMs), 2U);
  EXPECT_EQ(s.Status()["epoch"], epoch);
  L7TableSender again;
  EXPECT_NE(again.Status()["epoch"], epoch);
  EXPECT_EQ(again.Handoff(0), 1U);
}

// Until f-l7 says anything on its connection, what it holds of the
// handoff it was sent is not known: `told` false, after a connection
// as at the start.
TEST(L7TableSenderTest, ToldSaysWhetherFl7SaidAnythingSinceItConnected) {
  L7TableSender s;
  s.Offered(Ruleset());
  EXPECT_EQ(s.Status()["told"], false);
  s.Handoff(0);
  EXPECT_FALSE(s.ToldSince());
  s.Told({{"v", 1}, {"delta", 1}, {"generation", 1}, {"resync", false},
          {"acks", l7::kTablesAckVersion}});
  EXPECT_TRUE(s.ToldSince());
  EXPECT_EQ(s.Status()["told"], true);
  // A reload's handoff on the same connection: still said.
  s.Handoff(kMs);
  EXPECT_TRUE(s.ToldSince());
  // f-l7 gone and back: not until it says again.
  s.Disconnected();
  s.Handoff(2 * kMs);
  EXPECT_EQ(s.Status()["told"], false);
  EXPECT_TRUE(s.Status()["held"].is_null());
  // An f-l7 that says no `acks` has said: held stays unknown.
  s.Told({{"v", 1}, {"delta", 1}, {"generation", 3}, {"resync", false}});
  EXPECT_EQ(s.Status()["told"], true);
  EXPECT_TRUE(s.Status()["held"].is_null());
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f
