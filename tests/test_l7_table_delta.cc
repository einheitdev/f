/// @file test_l7_table_delta.cc
/// @brief Table deltas (f/l7/table_delta.h): the message read against a
/// ruleset, its refusals, and the change applied in place to every
/// kind of table, `PrefixTable`'s removals included.

#include "f/l7/table_delta.h"

#include <gtest/gtest.h>

#include <format>
#include <string>
#include <vector>

#include "f/l7/ruleset.h"

namespace f::l7 {
namespace {

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using nlohmann::json;

constexpr char kNames[] = "/t/names.txt";
constexpr char kAddrs[] = "/t/ipcache.txt";
constexpr char kAddrs6[] = "/t/ipcache6.txt";
constexpr char kPorts[] = "/t/ports.txt";
constexpr char kHosts[] = "/t/hosts.txt";

/// A ruleset reading a table of every kind but `ipv6`.
auto Rules() -> Ruleset {
  Ruleset rs;
  auto add = [&rs](uint32_t id, const char* name, TableKind kind,
                   const char* source) {
    rs.tables[id] = TableInfo{.id = id, .name = name, .kind = kind,
                              .source = source, .writable = true};
  };
  add(0, "names", TableKind::kFqdn, kNames);
  add(1, "ipcache", TableKind::kCidr4, kAddrs);
  add(2, "ipcache6", TableKind::kCidr6, kAddrs6);
  add(3, "ports", TableKind::kPort, kPorts);
  add(4, "hosts", TableKind::kIpv4, kHosts);
  return rs;
}

auto Delta(uint64_t base, json tables) -> json {
  return {{"update", "table_delta"}, {"v", 1}, {"base", base},
          {"generation", base + 1},  {"tables", std::move(tables)}};
}

auto A4(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
    -> decltype(Tuple::saddr) {
  decltype(Tuple::saddr) out{};
  out[0] = a;
  out[1] = b;
  out[2] = c;
  out[3] = d;
  return out;
}

auto A6(uint8_t last) -> decltype(Tuple::saddr) {
  decltype(Tuple::saddr) out{};
  out[0] = 0xfd;
  out[15] = last;
  return out;
}

/// The tables as a file of each would load them.
auto Loaded(const Ruleset& rs, const std::string& names,
            const std::string& addrs) -> MemoryTables {
  MemoryTables t;
  EXPECT_TRUE(ParseTable(rs.tables.at(0), names, &t).has_value());
  EXPECT_TRUE(ParseTable(rs.tables.at(1), addrs, &t).has_value());
  return t;
}

TEST(L7TableDeltaTest, ADeltaReadsAndApplies) {
  auto rs = Rules();
  auto t = Loaded(rs, "a.example 1\n*.b.example 2\n",
                  "10.64.0.0/10 4\n10.0.0.1/32 1000\n10.0.0.2/32 1001\n");
  ASSERT_TRUE(t.AddrIn(1, kFamilyIpv4, A4(10, 0, 0, 1)));
  auto d = ParseTableDelta(
      rs, Delta(7, {{kAddrs, {{"del", {"10.0.0.1/32"}},
                              {"add", {"10.200.0.1/32 1000"}}}},
                    {kNames, {{"del", {"a.example", "*.b.example"}},
                              {"add", {"*.c.example 3"}}}},
                    {kPorts, {{"add", {"8443"}}}},
                    {kAddrs6, {{"add", {"fd00::/120 5"}}}},
                    {kHosts, {{"add", {"192.0.2.7"}}}}}));
  ASSERT_TRUE(d.has_value()) << d.error();
  EXPECT_EQ(d->base, 7U);
  EXPECT_EQ(d->generation, 8U);
  EXPECT_EQ(d->Entries(), 8U);
  ApplyTableDelta(*d, &t);
  EXPECT_FALSE(t.AddrIn(1, kFamilyIpv4, A4(10, 0, 0, 1)));
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4, A4(10, 200, 0, 1)));
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4, A4(10, 0, 0, 2)));
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4, A4(10, 64, 0, 1)));
  EXPECT_FALSE(t.NameIn(0, "a.example"));
  EXPECT_FALSE(t.NameIn(0, "x.b.example"));
  EXPECT_TRUE(t.NameIn(0, "x.c.example"));
  EXPECT_FALSE(t.NameIn(0, "anything.at.all"));
  // `*` covers every name, until it is removed.
  d = ParseTableDelta(rs, Delta(8, {{kNames, {{"add", {"*=9"}}}}}));
  ASSERT_TRUE(d.has_value()) << d.error();
  ApplyTableDelta(*d, &t);
  EXPECT_TRUE(t.NameIn(0, "anything.at.all"));
  d = ParseTableDelta(rs, Delta(9, {{kNames, {{"del", {"*"}}}}}));
  ASSERT_TRUE(d.has_value()) << d.error();
  ApplyTableDelta(*d, &t);
  EXPECT_FALSE(t.NameIn(0, "anything.at.all"));
  EXPECT_TRUE(t.NameIn(0, "x.c.example"));
  EXPECT_TRUE(t.PortIn(3, 8443));
  EXPECT_TRUE(t.AddrIn(2, kFamilyIpv6, A6(0x42)));
  EXPECT_TRUE(t.AddrIn(4, kFamilyIpv4, A4(192, 0, 2, 7)));
}

// A removal takes the entry of its key alone; the lengths a lookup
// tries follow what is left.
TEST(L7TableDeltaTest, PrefixRemovalsKeepTheOtherLengths) {
  PrefixTable p;
  Prefix wide{.family = kFamilyIpv4, .addr = A4(10, 0, 0, 0), .len = 8};
  Prefix one{.family = kFamilyIpv4, .addr = A4(10, 1, 2, 3), .len = 32};
  Prefix two{.family = kFamilyIpv4, .addr = A4(10, 1, 2, 4), .len = 32};
  p.Add(wide);
  p.Add(one);
  p.Add(one);
  p.Add(two);
  EXPECT_EQ(p.Size(), 3U);
  p.Remove(one);
  EXPECT_EQ(p.Size(), 2U);
  // Still covered by the /8.
  EXPECT_TRUE(p.Covers(kFamilyIpv4, A4(10, 1, 2, 3)));
  p.Remove(wide);
  EXPECT_FALSE(p.Covers(kFamilyIpv4, A4(10, 1, 2, 3)));
  EXPECT_TRUE(p.Covers(kFamilyIpv4, A4(10, 1, 2, 4)));
  EXPECT_FALSE(p.Covers(kFamilyIpv4, A4(10, 9, 9, 9)));
  // Host bits past the length do not matter to a removal either.
  p.Add(wide);
  p.Remove(Prefix{.family = kFamilyIpv4, .addr = A4(10, 7, 7, 7), .len = 8});
  EXPECT_FALSE(p.Covers(kFamilyIpv4, A4(10, 9, 9, 9)));
  // Removing what is not there changes nothing.
  p.Remove(wide);
  p.Remove(two);
  p.Remove(two);
  EXPECT_EQ(p.Size(), 0U);
  EXPECT_FALSE(p.Covers(kFamilyIpv4, A4(10, 1, 2, 4)));
  // An IPv6 length is counted apart from IPv4's.
  p.Add(Prefix{.family = kFamilyIpv6, .addr = A6(1), .len = 128});
  p.Add(Prefix{.family = kFamilyIpv4, .addr = A4(1, 2, 3, 4), .len = 128});
  EXPECT_TRUE(p.Covers(kFamilyIpv6, A6(1)));
  EXPECT_TRUE(p.Covers(kFamilyIpv4, A4(1, 2, 3, 4)));
}

// A delta brings the tables to what loading the file it came from
// gives, entry for entry.
TEST(L7TableDeltaTest, ADeltaMakesWhatTheNewFileWould) {
  auto rs = Rules();
  std::string before;
  std::string after;
  json del = json::array();
  json add = json::array();
  for (int i = 0; i < 200; ++i) {
    auto line = std::format("10.0.{}.{}/32 {}", i / 250, i % 250, 1000 + i);
    before += line + "\n";
    if (i % 3 == 0) {
      del.push_back(std::format("10.0.{}.{}/32", i / 250, i % 250));
    } else if (i % 3 == 1) {
      // Another identity: the same key, replaced.
      auto moved = std::format("10.0.{}.{}/32 {}", i / 250, i % 250, 7);
      after += moved + "\n";
      add.push_back(moved);
    } else {
      after += line + "\n";
    }
  }
  for (int i = 0; i < 50; ++i) {
    auto line = std::format("10.9.0.{}/32 {}", i, 2000 + i);
    after += line + "\n";
    add.push_back(line);
  }
  auto t = Loaded(rs, "", before);
  auto want = Loaded(rs, "", after);
  auto d = ParseTableDelta(rs, Delta(1, {{kAddrs, {{"del", del},
                                                   {"add", add}}}}));
  ASSERT_TRUE(d.has_value()) << d.error();
  ApplyTableDelta(*d, &t);
  for (int a = 0; a < 16; ++a) {
    for (int b = 0; b < 256; ++b) {
      auto addr = A4(10, static_cast<uint8_t>(a), 0, static_cast<uint8_t>(b));
      EXPECT_EQ(t.AddrIn(1, kFamilyIpv4, addr),
                want.AddrIn(1, kFamilyIpv4, addr))
          << a << "." << b;
    }
  }
}

TEST(L7TableDeltaTest, ARefusedDeltaSaysWhy) {
  auto rs = Rules();
  auto refused = [&rs](const json& doc) {
    auto d = ParseTableDelta(rs, doc);
    EXPECT_FALSE(d.has_value()) << doc.dump();
    return d ? std::string() : d.error();
  };
  // Not a delta at all.
  EXPECT_NE(refused({{"update", "tables"}}).find("not a table delta"),
            std::string::npos);
  // Another version.
  auto v2 = Delta(1, {{kPorts, {{"add", {"1"}}}}});
  v2["v"] = 2;
  EXPECT_NE(refused(v2).find("version 2"), std::string::npos);
  auto nov = v2;
  nov.erase("v");
  EXPECT_NE(refused(nov).find("version none"), std::string::npos);
  // A generation that does not follow its base.
  auto back = Delta(5, {{kPorts, {{"add", {"1"}}}}});
  back["generation"] = 5;
  refused(back);
  auto neg = Delta(5, {{kPorts, {{"add", {"1"}}}}});
  neg["base"] = -1;
  refused(neg);
  // No tables, or a table that is not an object.
  auto none = Delta(1, json::object());
  none.erase("tables");
  refused(none);
  refused(Delta(1, {{kPorts, json::array()}}));
  // A key other than add and del.
  EXPECT_NE(refused(Delta(1, {{kPorts, {{"put", {"1"}}}}})).find("'put'"),
            std::string::npos);
  // A source the ruleset does not read.
  EXPECT_NE(refused(Delta(1, {{"/elsewhere", {{"add", {"1"}}}}}))
                .find("no table the ruleset reads"),
            std::string::npos);
  // Entries that are not of their table's kind, or not strings.
  EXPECT_NE(refused(Delta(1, {{kPorts, {{"add", {"70000"}}}}}))
                .find("'70000'"),
            std::string::npos);
  refused(Delta(1, {{kPorts, {{"add", {443}}}}}));
  refused(Delta(1, {{kPorts, {{"add", "443"}}}}));
  refused(Delta(1, {{kAddrs, {{"add", {"fd00::1/128 4"}}}}}));
  refused(Delta(1, {{kHosts, {{"add", {"192.0.2.0/24"}}}}}));
  // An fqdn table's add needs its class; its removal does not.
  refused(Delta(1, {{kNames, {{"add", {"a.example"}}}}}));
  refused(Delta(1, {{kNames, {{"add", {"a.example 0"}}}}}));
  EXPECT_TRUE(
      ParseTableDelta(rs, Delta(1, {{kNames, {{"del", {"a.example"}}}}}))
          .has_value());
  refused(Delta(1, {{kNames, {{"del", {"not_a_name!"}}}}}));
  // A removal names the key alone.
  refused(Delta(1, {{kNames, {{"del", {"a.example 1"}}}}}));
  // An entry past the line bound.
  refused(Delta(1, {{kNames, {{"add", {std::string(600, 'a') + " 1"}}}}}));
  // Every entry is read before any is applied: one bad line among good
  // ones refuses them all.
  refused(Delta(1, {{kPorts, {{"add", {"1", "2", "x"}}}}}));
}

TEST(L7TableDeltaTest, ADeltaPastItsBoundIsRefused) {
  auto rs = Rules();
  json many = json::array();
  for (size_t i = 0; i <= kTableDeltaEntriesMax; ++i) {
    many.push_back("1");
  }
  auto d = ParseTableDelta(rs, Delta(1, {{kPorts, {{"add", many}}}}));
  ASSERT_FALSE(d.has_value());
  EXPECT_NE(d.error().find("at most"), std::string::npos);
}

TEST(L7TableDeltaTest, TheGenerationADocumentBrings) {
  EXPECT_EQ(TableGenerationOf({{"table_generation", 4}}), 4U);
  EXPECT_EQ(TableGenerationOf({{"generation", 9}}), 9U);
  EXPECT_EQ(TableGenerationOf({{"generation", -1}}), 0U);
  EXPECT_EQ(TableGenerationOf(json::object()), 0U);
  EXPECT_EQ(TableGenerationOf(nullptr), 0U);
  EXPECT_TRUE(IsTableDelta(Delta(1, json::object())));
  EXPECT_FALSE(IsTableDelta({{"update", "tables"}}));
  EXPECT_FALSE(IsTableDelta(json::array()));
}

// Two tables of one source each take the change, each as its kind.
TEST(L7TableDeltaTest, EveryTableOfTheSourceTakesTheChange) {
  auto rs = Rules();
  rs.tables[5] = TableInfo{.id = 5, .name = "again", .kind = TableKind::kCidr4,
                           .source = kAddrs, .writable = true};
  auto d =
      ParseTableDelta(rs, Delta(1, {{kAddrs, {{"add", {"10.1.0.0/16"}}}}}));
  ASSERT_TRUE(d.has_value()) << d.error();
  MemoryTables t;
  ApplyTableDelta(*d, &t);
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4, A4(10, 1, 2, 3)));
  EXPECT_TRUE(t.AddrIn(5, kFamilyIpv4, A4(10, 1, 2, 3)));
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
