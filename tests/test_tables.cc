/// @file test_tables.cc
/// @brief The runtime table write path (TABLES.md, f/tables.h).
///
/// Most of this runs against a fake map, because the claims worth
/// testing are about ordering and refusal -- nothing applied when one
/// entry is bad, nothing evicted at capacity, the file written before
/// the map, every change undone when the kernel refuses one -- and a
/// real map cannot be told to fail on its third insert. The last group
/// runs the same verbs against a real LPM trie and skips without
/// CAP_BPF.

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/bpf.h>

#include <algorithm>
#include <climits>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/engine.h"
#include "f/protocol.h"
#include "f/tables.h"

namespace {

using f::GeoipTrieEntry;
using f::LiveTable;
using f::TableKey;
using f::TableRequest;
using f::TableSpec;
using f::TableStore;
using json = nlohmann::json;
namespace fs = std::filesystem;

/// A map that records what was done to it and can be told to fail.
class FakeMap : public f::TableMap {
 public:
  auto Insert(const TableKey& key, uint32_t value)
      -> std::optional<std::string> override {
    // "+" a new key, "~" a present one whose value changes in place.
    ops.push_back((keys.contains(key) ? "~" : "+") + Text(key));
    if (inserts++ == fail_insert_at) return "Argument list too long";
    if (!keys.contains(key) && keys.size() >= capacity) {
      return "No space left on device";
    }
    keys.insert(key);
    values[key] = value;
    peak = std::max(peak, keys.size());
    return std::nullopt;
  }
  auto Erase(const TableKey& key) -> std::optional<std::string> override {
    ops.push_back("-" + Text(key));
    if (keys.erase(key) == 0) return "No such file or directory";
    values.erase(key);
    return std::nullopt;
  }
  auto Read() const
      -> std::expected<std::vector<f::TableRow>, std::string> override {
    std::vector<f::TableRow> out;
    for (const auto& k : keys) {
      out.push_back({k, values.contains(k) ? values.at(k) : 0});
    }
    return out;
  }

  /// A prefix key as `addr/len`; any other width as the u32 or u16 it
  /// holds, which is how the identity and port tables here are keyed.
  static auto Text(const TableKey& key) -> std::string {
    if (key.size() == 8 || key.size() == 20) {
      GeoipTrieEntry e;
      e.v6 = key.size() == 20;
      std::memcpy(&e.prefixlen, key.data(), 4);
      std::memcpy(e.addr, key.data() + 4, e.v6 ? 16 : 4);
      return f::FormatTableEntry(e);
    }
    uint32_t n = 0;
    std::memcpy(&n, key.data(), std::min<size_t>(key.size(), 4));
    return std::to_string(n);
  }

  std::set<TableKey> keys;
  std::map<TableKey, uint32_t> values;
  std::vector<std::string> ops;
  int fail_insert_at = -1;
  int inserts = 0;
  size_t capacity = SIZE_MAX;
  size_t peak = 0;
};

auto Key(const char* text, bool v6 = false) -> TableKey {
  auto e = f::ParseTableEntry(text, v6);
  EXPECT_TRUE(e.has_value()) << text;
  return f::TrieKeyBytes(*e);
}

auto Req(const std::string& table, std::vector<std::string> entries,
         bool force = false) -> TableRequest {
  TableRequest r;
  r.table = table;
  r.entries = std::move(entries);
  r.force = force;
  return r;
}

// --- Parsing an entry ----------------------------------------------

TEST(ParseTableEntry, ABareAddressIsAHost) {
  auto e = f::ParseTableEntry("203.0.113.7", false);
  ASSERT_TRUE(e.has_value());
  EXPECT_EQ(f::FormatTableEntry(*e), "203.0.113.7/32");
  auto e6 = f::ParseTableEntry("2001:db8::1", true);
  ASSERT_TRUE(e6.has_value());
  EXPECT_EQ(f::FormatTableEntry(*e6), "2001:db8::1/128");
}

TEST(ParseTableEntry, HostBitsAreClearedSoOneNodeHasOneSpelling) {
  // The kernel's trie holds 10.0.0.5/24 and 10.0.0.0/24 as one node.
  // Two spellings of one node in the mirror would let a delete of the
  // stale one remove the live one.
  auto e = f::ParseTableEntry("10.0.0.5/24", false);
  ASSERT_TRUE(e.has_value());
  EXPECT_EQ(f::FormatTableEntry(*e), "10.0.0.0/24");
  EXPECT_EQ(Key("10.0.0.5/24"), Key("10.0.0.0/24"));
  auto e6 = f::ParseTableEntry("2001:db8:ffff::1/33", true);
  ASSERT_TRUE(e6.has_value());
  EXPECT_EQ(f::FormatTableEntry(*e6), "2001:db8:8000::/33");
}

TEST(ParseTableEntry, TheWrongFamilyIsNamedAsSuch) {
  auto e = f::ParseTableEntry("2001:db8::1", false);
  ASSERT_FALSE(e.has_value());
  EXPECT_NE(e.error().find("IPv6 address"), std::string::npos) << e.error();
  EXPECT_NE(e.error().find("cidr4"), std::string::npos) << e.error();
  auto e6 = f::ParseTableEntry("10.0.0.1/8", true);
  ASSERT_FALSE(e6.has_value());
  EXPECT_NE(e6.error().find("IPv4 address"), std::string::npos);
}

TEST(ParseTableEntry, RefusesWhatTheMapCannotHold) {
  EXPECT_FALSE(f::ParseTableEntry("10.0.0.0/33", false).has_value());
  EXPECT_FALSE(f::ParseTableEntry("::/129", true).has_value());
  EXPECT_FALSE(f::ParseTableEntry("10.0.0.0/", false).has_value());
  EXPECT_FALSE(f::ParseTableEntry("10.0.0.0/2x", false).has_value());
  EXPECT_FALSE(f::ParseTableEntry("10.0.0.256", false).has_value());
  EXPECT_FALSE(f::ParseTableEntry("", false).has_value());
  EXPECT_FALSE(f::ParseTableEntry("badhosts", false).has_value());
}

TEST(ParseTableEntry, AcceptsTheEdges) {
  EXPECT_EQ(f::FormatTableEntry(*f::ParseTableEntry("0.0.0.0/0", false)),
            "0.0.0.0/0");
  EXPECT_EQ(f::FormatTableEntry(*f::ParseTableEntry(" ::/0 ", true)),
            "::/0");
}

// --- Decoding a request ----------------------------------------------

TEST(ParseTableRequest, DecodesNameEntriesAndForce) {
  auto r = f::ParseTableRequest(
      R"({"table":"badhosts","entries":["10.0.0.1"],"force":true})", true);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->table, "badhosts");
  ASSERT_EQ(r->entries.size(), 1u);
  EXPECT_TRUE(r->force);
}

TEST(ParseTableRequest, RefusesWhatItCannotRead) {
  EXPECT_FALSE(f::ParseTableRequest("badhosts 10.0.0.1", true));
  EXPECT_FALSE(f::ParseTableRequest(R"({"entries":["1.2.3.4"]})", true));
  EXPECT_FALSE(f::ParseTableRequest(R"({"table":""})", false));
  EXPECT_FALSE(f::ParseTableRequest(R"({"table":"t"})", true));
  EXPECT_FALSE(
      f::ParseTableRequest(R"({"table":"t","entries":"1.2.3.4"})", true));
  EXPECT_FALSE(
      f::ParseTableRequest(R"({"table":"t","entries":[1]})", true));
  EXPECT_FALSE(
      f::ParseTableRequest(R"({"table":"t","force":"yes"})", false));
  EXPECT_TRUE(f::ParseTableRequest(R"({"table":"t"})", false));
}

// --- The write path against a fake map ---------------------------------

class TableWriteTest : public ::testing::Test {
 protected:
  void SetUp() override {
    scratch_ = fs::temp_directory_path() /
               ("f_tables_" + std::to_string(::getpid()) + "_" +
                ::testing::UnitTest::GetInstance()
                    ->current_test_info()
                    ->name());
    fs::remove_all(scratch_);
    fs::create_directories(scratch_);
    store_.now = [] { return int64_t{1700000000}; };
    AddTable("badhosts", 4, /*writable=*/true);
  }

  void TearDown() override { fs::remove_all(scratch_); }

  /// A table with its own fake map and a source file in the scratch
  /// dir. Returns the fake.
  auto AddTable(const std::string& name, uint32_t max, bool writable,
                bool v6 = false) -> FakeMap* {
    LiveTable t;
    t.spec.name = name;
    t.spec.map_name = "fwl_tbl_" + std::to_string(store_.tables.size());
    t.spec.id = static_cast<uint32_t>(store_.tables.size());
    t.spec.v6 = v6;
    t.spec.max_entries = max;
    t.spec.source = (scratch_ / (name + ".txt")).string();
    t.spec.writable = writable;
    auto fake = std::make_unique<FakeMap>();
    auto* raw = fake.get();
    t.map = std::move(fake);
    store_.tables.emplace(name, std::move(t));
    fakes_[name] = raw;
    return raw;
  }

  auto Table(const std::string& name) -> LiveTable& {
    return store_.tables.at(name);
  }

  auto File(const std::string& name) -> std::string {
    std::ifstream in(scratch_ / (name + ".txt"));
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
  }

  /// The non-comment lines of a table's file.
  auto FileEntries(const std::string& name) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::istringstream in(File(name));
    std::string line;
    while (std::getline(in, line)) {
      if (!line.empty() && line[0] != '#') out.push_back(line);
    }
    return out;
  }

  /// Seed through the verb, so the map, the mirror and the file agree.
  void Seed(const std::string& name, std::vector<std::string> entries) {
    auto r = f::TableAdd(store_, Req(name, std::move(entries)));
    ASSERT_FALSE(r.contains("error")) << r.dump();
  }

  fs::path scratch_;
  TableStore store_;
  std::map<std::string, FakeMap*> fakes_;
};

TEST_F(TableWriteTest, AddInsertsWritesTheFileAndCountsTheWrite) {
  auto r = f::TableAdd(store_, Req("badhosts", {"203.0.113.7",
                                                "198.51.100.0/24"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["added"], 2);
  EXPECT_EQ(r["count"], 2);
  EXPECT_EQ(r["max"], 4);
  EXPECT_TRUE(fakes_["badhosts"]->keys.contains(Key("203.0.113.7/32")));
  EXPECT_TRUE(fakes_["badhosts"]->keys.contains(Key("198.51.100.0/24")));
  auto lines = FileEntries("badhosts");
  std::sort(lines.begin(), lines.end());
  EXPECT_EQ(lines, (std::vector<std::string>{"198.51.100.0/24",
                                             "203.0.113.7/32"}));
  EXPECT_EQ(Table("badhosts").writes_since_load, 1u);
  EXPECT_EQ(Table("badhosts").last_op, "add");
  EXPECT_EQ(Table("badhosts").last_write_s, 1700000000);
}

TEST_F(TableWriteTest, TheFileIsWhatTheLoaderReadsBack) {
  // Write-through is only worth anything if the next load reads the
  // same set: the loader's own parser, over the daemon's own file.
  Seed("badhosts", {"203.0.113.7", "10.1.0.0/16"});
  auto feed = f::ReadTableFeed(Table("badhosts").spec);
  ASSERT_TRUE(feed.has_value()) << feed.error().message;
  std::set<std::string> got;
  for (const auto& e : *feed) got.insert(f::FormatTableEntry(e));
  EXPECT_EQ(got,
            (std::set<std::string>{"203.0.113.7/32", "10.1.0.0/16"}));
}

TEST_F(TableWriteTest, AnEntryAlreadyPresentIsReportedNotRefused) {
  Seed("badhosts", {"203.0.113.7"});
  auto r = f::TableAdd(store_, Req("badhosts", {"203.0.113.7/32"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["added"], 0);
  EXPECT_EQ(r["unchanged"], 1);
  // Nothing changed, so nothing was written and nothing is audited.
  EXPECT_EQ(Table("badhosts").writes_since_load, 1u);
}

TEST_F(TableWriteTest, OneBadEntryRefusesTheWholeRequest) {
  auto r = f::TableAdd(
      store_, Req("badhosts", {"203.0.113.7", "2001:db8::1", "10.0.0.1"}));
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_TRUE(r["refused"].get<bool>());
  EXPECT_NE(r["error"].get<std::string>().find("entry 2"),
            std::string::npos);
  EXPECT_NE(r["error"].get<std::string>().find("cidr4"), std::string::npos);
  EXPECT_TRUE(fakes_["badhosts"]->ops.empty());
  EXPECT_FALSE(fs::exists(scratch_ / "badhosts.txt"));
}

TEST_F(TableWriteTest, AtCapacityTheAddIsRefusedAndNothingIsEvicted) {
  Seed("badhosts", {"10.0.0.1", "10.0.0.2", "10.0.0.3"});
  const auto before = File("badhosts");
  fakes_["badhosts"]->ops.clear();
  auto r = f::TableAdd(store_, Req("badhosts", {"10.0.0.4", "10.0.0.5"}));
  ASSERT_TRUE(r.contains("error")) << r.dump();
  const auto msg = r["error"].get<std::string>();
  EXPECT_NE(msg.find("holds 3 of its 4"), std::string::npos) << msg;
  EXPECT_NE(msg.find("1 of these 2"), std::string::npos) << msg;
  // Not one entry went in, not one came out, and the file is as it was.
  EXPECT_TRUE(fakes_["badhosts"]->ops.empty());
  EXPECT_EQ(fakes_["badhosts"]->keys.size(), 3u);
  EXPECT_EQ(File("badhosts"), before);
  // Exactly full is not over.
  auto ok = f::TableAdd(store_, Req("badhosts", {"10.0.0.4"}));
  EXPECT_FALSE(ok.contains("error")) << ok.dump();
}

TEST_F(TableWriteTest, ATableTheBundleDoesNotDeclareIsRefusedByName) {
  auto r = f::TableAdd(store_, Req("goodhosts", {"10.0.0.1"}));
  ASSERT_TRUE(r.contains("error"));
  const auto msg = r["error"].get<std::string>();
  EXPECT_NE(msg.find("'goodhosts' is not declared"), std::string::npos);
  EXPECT_NE(msg.find("badhosts"), std::string::npos) << msg;
}

TEST_F(TableWriteTest, AWriteThroughAnAliasWritesTheTable) {
  store_.aliases["blocklist"] = "badhosts";
  auto r = f::TableAdd(store_, Req("blocklist", {"10.0.0.1"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["table"], "badhosts");
  EXPECT_EQ(fakes_["badhosts"]->keys.size(), 1u);
}

TEST_F(TableWriteTest, AFeedThatIsNotWritableIsRefused) {
  AddTable("corp", 10, /*writable=*/false);
  std::ofstream(scratch_ / "corp.txt") << "10.0.0.0/8\n";
  for (auto* verb : {&f::TableAdd, &f::TableDel, &f::TableReplace}) {
    auto r = (*verb)(store_, Req("corp", {"10.0.0.1"}));
    ASSERT_TRUE(r.contains("error")) << r.dump();
    EXPECT_NE(r["error"].get<std::string>().find("not declared writable"),
              std::string::npos);
  }
  EXPECT_TRUE(fakes_["corp"]->ops.empty());
  // The operator's file is untouched.
  EXPECT_EQ(File("corp"), "10.0.0.0/8\n");
}

TEST_F(TableWriteTest, ALearnedTableIsRefused) {
  auto* fake = AddTable("seen", 10, /*writable=*/false);
  Table("seen").spec.learned = true;
  Table("seen").spec.ttl_s = 60;
  auto r = f::TableAdd(store_, Req("seen", {"10.0.0.1"}));
  ASSERT_TRUE(r.contains("error"));
  EXPECT_NE(r["error"].get<std::string>().find("remember"),
            std::string::npos);
  EXPECT_TRUE(fake->ops.empty());
}

/// A learned table's map, as the datapath leaves it: keys in its own
/// layout, each with the monotonic nanoseconds of its `remember`.
class StampedMap : public FakeMap {
 public:
  auto ReadStamped() const
      -> std::expected<std::vector<std::pair<TableKey, uint64_t>>,
                       std::string> override {
    std::vector<std::pair<TableKey, uint64_t>> out;
    for (const auto& k : keys) out.emplace_back(k, stamps.at(k));
    return out;
  }
  void Remember(const TableKey& key, uint64_t at) {
    keys.insert(key);
    stamps[key] = at;
  }
  std::map<TableKey, uint64_t> stamps;
};

class LearnedTableTest : public ::testing::Test {
 protected:
  static constexpr uint64_t kSecond = 1'000'000'000ULL;

  void SetUp() override {
    store_.now = [] { return int64_t{1700000000}; };
    store_.mono_ns = [this] { return now_; };
    for (bool v6 : {false, true}) {
      LiveTable t;
      t.spec.name = v6 ? "banned6" : "banned";
      t.spec.shape = f::TableKeyShape::kAddress;
      t.spec.v6 = v6;
      t.spec.learned = true;
      t.spec.ttl_s = 60;
      t.spec.max_entries = 100;
      auto map = std::make_unique<StampedMap>();
      (v6 ? map6_ : map_) = map.get();
      t.map = std::move(map);
      store_.tables.emplace(t.spec.name, std::move(t));
    }
  }

  auto Spec(bool v6 = false) -> const TableSpec& {
    return store_.tables.at(v6 ? "banned6" : "banned").spec;
  }

  auto LearnedKey(const char* text, bool v6 = false) -> TableKey {
    auto k = f::ParseLearnedKey(text, Spec(v6));
    EXPECT_TRUE(k.has_value()) << text;
    return *k;
  }

  TableStore store_;
  StampedMap* map_ = nullptr;
  StampedMap* map6_ = nullptr;
  uint64_t now_ = 1000 * kSecond;
};

TEST_F(LearnedTableTest, TheKeyIsTheDatapathsHostOrderInteger) {
  // `remember pkt.src_ip` stores bpf_ntohl(saddr): 10.244.1.5 is the
  // integer 0x0af40105 in the machine's own order, not the header's
  // bytes a fed ipv4 table is keyed by.
  auto k = LearnedKey("10.244.1.5");
  uint32_t n = 0;
  ASSERT_EQ(k.size(), 4u);
  std::memcpy(&n, k.data(), 4);
  EXPECT_EQ(n, 0x0af40105u);
  EXPECT_EQ(f::FormatLearnedKey(Spec(), k), "10.244.1.5");
  // IPv6: two host-order halves, hi then lo.
  auto k6 = LearnedKey("2001:db8::7", true);
  ASSERT_EQ(k6.size(), 16u);
  uint64_t hi = 0;
  uint64_t lo = 0;
  std::memcpy(&hi, k6.data(), 8);
  std::memcpy(&lo, k6.data() + 8, 8);
  EXPECT_EQ(hi, 0x20010db800000000ULL);
  EXPECT_EQ(lo, 7ULL);
  EXPECT_EQ(f::FormatLearnedKey(Spec(true), k6), "2001:db8::7");
  EXPECT_FALSE(f::ParseLearnedKey("2001:db8::7", Spec()).has_value());
  EXPECT_FALSE(f::ParseLearnedKey("10.0.0.0/8", Spec()).has_value());
}

TEST_F(LearnedTableTest, ListingGivesTheLiveEntriesWithTheirAges) {
  map_->Remember(LearnedKey("10.244.1.5"), now_ - 12 * kSecond);
  map_->Remember(LearnedKey("10.244.2.9"), now_ - 50 * kSecond);
  // Past the ttl: the datapath reads it as a miss.
  map_->Remember(LearnedKey("10.244.3.1"), now_ - 61 * kSecond);
  auto j = f::TableList(store_, "banned");
  ASSERT_FALSE(j.contains("error")) << j.dump();
  EXPECT_EQ(j["entries"], json::array({"10.244.2.9", "10.244.1.5"}));
  EXPECT_EQ(j["live"], 2);
  EXPECT_EQ(j["expired"], 1);
  ASSERT_EQ(j["remembered"].size(), 2u);
  EXPECT_EQ(j["remembered"][1]["entry"], "10.244.1.5");
  EXPECT_EQ(j["remembered"][1]["age_s"], 12);
  EXPECT_EQ(j["remembered"][1]["expires_in_s"], 48);
  EXPECT_EQ(j["lifetime"], "learned");
}

TEST_F(LearnedTableTest, ForgetDeletesLiveEntriesAndSaysWhatWasNotThere) {
  map_->Remember(LearnedKey("10.244.1.5"), now_ - 12 * kSecond);
  map_->Remember(LearnedKey("10.244.3.1"), now_ - 61 * kSecond);
  auto j = f::TableForget(store_, Req("banned", {"10.244.1.5", "10.244.3.1",
                                                 "192.0.2.1"}));
  ASSERT_FALSE(j.contains("error")) << j.dump();
  EXPECT_EQ(j["removed"], 1);
  EXPECT_EQ(j["removed_entries"], json::array({"10.244.1.5"}));
  EXPECT_EQ(j["not_present"], 2);
  EXPECT_EQ(j["count"], 0);
  // The expired one is gone from the map too; it was no ban any more.
  EXPECT_TRUE(map_->keys.empty());
  auto listed = f::TableList(store_, "banned");
  EXPECT_TRUE(listed["entries"].empty());
}

TEST_F(LearnedTableTest, ForgetIsAllOrNoneOverWhatItParses) {
  map_->Remember(LearnedKey("10.244.1.5"), now_);
  auto j = f::TableForget(store_, Req("banned", {"10.244.1.5", "nope"}));
  ASSERT_TRUE(j.contains("error"));
  EXPECT_NE(j["error"].get<std::string>().find("entry 2 ('nope')"),
            std::string::npos) << j.dump();
  EXPECT_EQ(map_->keys.size(), 1u);
  auto v6 = f::TableForget(store_, Req("banned6", {"2001:db8::7"}));
  EXPECT_EQ(v6["not_present"], 1) << v6.dump();
}

TEST_F(LearnedTableTest, ForgetRefusesAFedTable) {
  LiveTable t;
  t.spec.name = "corp";
  t.spec.shape = f::TableKeyShape::kAddress;
  t.spec.writable = true;
  t.map = std::make_unique<FakeMap>();
  store_.tables.emplace("corp", std::move(t));
  auto j = f::TableForget(store_, Req("corp", {"10.0.0.1"}));
  ASSERT_TRUE(j.contains("error"));
  EXPECT_NE(j["error"].get<std::string>().find("table del corp"),
            std::string::npos);
}

TEST_F(LearnedTableTest, TheControlSocketSpeaksIt) {
  auto r = f::ParseTableRequest(
      R"({"table":"banned","entries":["10.244.1.5"]})", true);
  ASSERT_TRUE(r.has_value());
  map_->Remember(LearnedKey("10.244.1.5"), now_);
  EXPECT_EQ(f::TableForget(store_, *r)["removed"], 1);
}

TEST_F(TableWriteTest, ATableNoRuleReadsHasNothingToWrite) {
  AddTable("unused", 10, /*writable=*/true);
  Table("unused").map.reset();
  auto r = f::TableAdd(store_, Req("unused", {"10.0.0.1"}));
  ASSERT_TRUE(r.contains("error"));
  EXPECT_NE(r["error"].get<std::string>().find("no rule matches"),
            std::string::npos);
}

// A table only f-l7 reads (a name table, `tls.sni in <t>`) has no map,
// and takes runtime writes all the same: a map in memory, filled from
// its file, and the file written through as for any table.
TEST_F(TableWriteTest, ATableOnlyFl7ReadsTakesWritesThroughItsFile) {
  AddTable("names", 10, /*writable=*/true);
  Table("names").map.reset();
  AddTable("unread", 10, /*writable=*/true);
  Table("unread").map.reset();
  int reads = 0;
  auto read = [&reads](const TableSpec& spec)
      -> std::expected<std::vector<f::TableRow>, std::string> {
    ++reads;
    auto key = f::ParseTableKey("192.0.2.1", spec);
    if (!key) return std::unexpected(key.error());
    return std::vector<f::TableRow>{{*key, 0}};
  };
  auto n = f::AdoptL7Tables(store_, {"names", "badhosts"}, read);
  // badhosts has its kernel map already: marked, not given another.
  EXPECT_EQ(n, 1u);
  EXPECT_EQ(reads, 1);
  EXPECT_TRUE(Table("names").l7);
  EXPECT_TRUE(Table("badhosts").l7);
  EXPECT_EQ(Table("badhosts").map.get(), fakes_["badhosts"]);
  EXPECT_FALSE(Table("unread").l7);
  EXPECT_EQ(Table("unread").map, nullptr);
  ASSERT_NE(Table("names").map, nullptr);
  EXPECT_EQ(Table("names").entries.size(), 1u);
  auto r = f::TableAdd(store_, Req("names", {"10.0.0.2"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["count"], 2);
  auto lines = FileEntries("names");
  std::sort(lines.begin(), lines.end());
  EXPECT_EQ(lines, (std::vector<std::string>{"10.0.0.2/32", "192.0.2.1/32"}));
  auto rows = Table("names").map->Read();
  ASSERT_TRUE(rows.has_value());
  EXPECT_EQ(rows->size(), 2u);
  r = f::TableDel(store_, Req("names", {"192.0.2.1"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(FileEntries("names"), (std::vector<std::string>{"10.0.0.2/32"}));
  EXPECT_EQ(f::TableList(store_, "names")["l7"], true);
  // Still refused where no rule of either kind reads it.
  r = f::TableAdd(store_, Req("unread", {"10.0.0.1"}));
  EXPECT_TRUE(r.contains("error"));
}

TEST_F(TableWriteTest, AnL7TableWhoseFileCannotBeReadStaysUnwritable) {
  AddTable("names", 10, /*writable=*/true);
  Table("names").map.reset();
  auto n = f::AdoptL7Tables(
      store_, {"names"},
      [](const TableSpec&)
          -> std::expected<std::vector<f::TableRow>, std::string> {
        return std::unexpected(std::string("unreadable"));
      });
  EXPECT_EQ(n, 0u);
  EXPECT_EQ(Table("names").map, nullptr);
  EXPECT_TRUE(f::TableAdd(store_, Req("names", {"10.0.0.1"}))
                  .contains("error"));
}

TEST_F(TableWriteTest, AFileThatCannotBeWrittenChangesNothing) {
  store_.persist = [](const std::string&, const std::string&,
                      const std::vector<std::string>&) {
    return std::optional<std::string>("Read-only file system");
  };
  auto r = f::TableAdd(store_, Req("badhosts", {"10.0.0.1"}));
  ASSERT_TRUE(r.contains("error"));
  EXPECT_NE(r["error"].get<std::string>().find("Read-only"),
            std::string::npos);
  // The map was never touched: a write the file does not hold would
  // be undone by the next reload, so it must not happen at all.
  EXPECT_TRUE(fakes_["badhosts"]->ops.empty());
  EXPECT_TRUE(Table("badhosts").entries.empty());
}

TEST_F(TableWriteTest, AKernelRefusalUndoesEveryChangeAndTheFile) {
  Seed("badhosts", {"10.0.0.1"});
  const auto before = File("badhosts");
  auto* fake = fakes_["badhosts"];
  fake->fail_insert_at = fake->inserts + 1;
  auto r = f::TableAdd(store_, Req("badhosts", {"10.0.0.2", "10.0.0.3"}));
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_NE(r["error"].get<std::string>().find("undone"),
            std::string::npos);
  EXPECT_EQ(fake->keys, (std::set<TableKey>{Key("10.0.0.1")}));
  EXPECT_EQ(Table("badhosts").entries.size(), 1u);
  EXPECT_EQ(File("badhosts"), before);
  EXPECT_EQ(Table("badhosts").writes_since_load, 1u);
}

TEST_F(TableWriteTest, DelRemovesAndReportsWhatWasNotThere) {
  Seed("badhosts", {"10.0.0.1", "10.0.0.2"});
  auto r = f::TableDel(store_, Req("badhosts", {"10.0.0.1", "10.9.9.9"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["removed"], 1);
  EXPECT_EQ(r["not_present"], 1);
  EXPECT_EQ(r["not_present_entries"][0], "10.9.9.9/32");
  EXPECT_EQ(fakes_["badhosts"]->keys,
            (std::set<TableKey>{Key("10.0.0.2")}));
  EXPECT_EQ(FileEntries("badhosts"),
            (std::vector<std::string>{"10.0.0.2/32"}));
}

TEST_F(TableWriteTest, DelOfTheLastEntryLeavesAnEmptyTableTheLoaderAccepts) {
  // A writable table may be empty: an empty ban list is a state.
  Seed("badhosts", {"10.0.0.1"});
  auto r = f::TableDel(store_, Req("badhosts", {"10.0.0.1"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_TRUE(FileEntries("badhosts").empty());
  auto feed = f::ReadTableFeed(Table("badhosts").spec);
  ASSERT_TRUE(feed.has_value()) << feed.error().message;
  EXPECT_TRUE(feed->empty());
}

TEST_F(TableWriteTest, ReplaceAppliesADiffAddsBeforeDeletes) {
  AddTable("big", 100, /*writable=*/true);
  Seed("big", {"10.0.0.1", "10.0.0.2", "10.0.0.3"});
  auto* fake = fakes_["big"];
  fake->ops.clear();
  auto r = f::TableReplace(store_,
                           Req("big", {"10.0.0.2", "10.0.0.3", "10.0.0.4"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["added"], 1);
  EXPECT_EQ(r["removed"], 1);
  EXPECT_EQ(r["unchanged"], 2);
  // The entries both sets hold were never touched, and the add came
  // first: no packet saw a table missing an entry both sets hold.
  EXPECT_EQ(fake->ops,
            (std::vector<std::string>{"+10.0.0.4/32", "-10.0.0.1/32"}));
}

TEST_F(TableWriteTest, ReplaceThatWouldNotFitTheUnionMakesJustEnoughRoom) {
  // max 4, full; the new set keeps two and brings two. Adding first
  // would need 6 slots, so exactly two leaving entries go first.
  Seed("badhosts", {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"});
  auto* fake = fakes_["badhosts"];
  fake->capacity = 4;
  fake->ops.clear();
  fake->peak = 0;
  auto r = f::TableReplace(
      store_, Req("badhosts", {"10.0.0.1", "10.0.0.2", "10.0.0.5",
                               "10.0.0.6"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_LE(fake->peak, 4u);
  ASSERT_EQ(fake->ops.size(), 4u);
  EXPECT_EQ(fake->ops[0][0], '-');
  EXPECT_EQ(fake->ops[1][0], '-');
  for (const auto& op : fake->ops) {
    EXPECT_EQ(op.find("10.0.0.1/"), std::string::npos) << op;
    EXPECT_EQ(op.find("10.0.0.2/"), std::string::npos) << op;
  }
}

TEST_F(TableWriteTest, ReplaceOverCapacityIsRefused) {
  auto r = f::TableReplace(
      store_, Req("badhosts", {"10.0.0.1", "10.0.0.2", "10.0.0.3",
                               "10.0.0.4", "10.0.0.5"}));
  ASSERT_TRUE(r.contains("error"));
  EXPECT_NE(r["error"].get<std::string>().find("room for 4"),
            std::string::npos);
  EXPECT_TRUE(fakes_["badhosts"]->ops.empty());
}

TEST_F(TableWriteTest, ReplaceWithNothingIsRefusedUnlessForced) {
  Seed("badhosts", {"10.0.0.1"});
  auto r = f::TableReplace(store_, Req("badhosts", {}));
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_NE(r["error"].get<std::string>().find("empty"), std::string::npos);
  EXPECT_EQ(fakes_["badhosts"]->keys.size(), 1u);
  auto forced = f::TableReplace(store_, Req("badhosts", {}, true));
  ASSERT_FALSE(forced.contains("error")) << forced.dump();
  EXPECT_TRUE(fakes_["badhosts"]->keys.empty());
}

TEST_F(TableWriteTest, ReplaceThatDropsMostOfATableIsRefusedUnlessForced) {
  AddTable("big", 100, /*writable=*/true);
  std::vector<std::string> ten;
  for (int i = 1; i <= 10; ++i) ten.push_back(std::format("10.0.0.{}", i));
  Seed("big", ten);
  auto r = f::TableReplace(store_, Req("big", {"10.0.0.1", "10.0.0.2"}));
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_NE(r["error"].get<std::string>().find("8 of the 10"),
            std::string::npos);
  EXPECT_EQ(fakes_["big"]->keys.size(), 10u);
  // Half exactly is not more than half.
  auto half = f::TableReplace(
      store_, Req("big", {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4",
                          "10.0.0.5"}));
  EXPECT_FALSE(half.contains("error")) << half.dump();
}

TEST_F(TableWriteTest, ReloadReadsTheFileAnyFedTableMayDoIt) {
  AddTable("corp", 10, /*writable=*/false);
  std::ofstream(scratch_ / "corp.txt") << "10.0.0.0/8\n192.0.2.0/24\n";
  auto r = f::TableReload(store_, Req("corp", {}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["added"], 2);
  EXPECT_EQ(fakes_["corp"]->keys.size(), 2u);
  // The file is the feeder's, and a reload never writes it.
  EXPECT_EQ(File("corp"), "10.0.0.0/8\n192.0.2.0/24\n");
}

TEST_F(TableWriteTest, ReloadOfABrokenFeedChangesNothing) {
  AddTable("corp", 10, /*writable=*/false);
  std::ofstream(scratch_ / "corp.txt") << "10.0.0.0/8\n";
  ASSERT_FALSE(f::TableReload(store_, Req("corp", {})).contains("error"));
  std::ofstream(scratch_ / "corp.txt") << "";
  auto r = f::TableReload(store_, Req("corp", {}));
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_EQ(fakes_["corp"]->keys.size(), 1u);
}

TEST_F(TableWriteTest, ListSaysWhereTheContentsCameFrom) {
  store_.aliases["blocklist"] = "badhosts";
  auto before = f::TableList(store_, "");
  ASSERT_EQ(before["tables"].size(), 1u);
  EXPECT_EQ(before["tables"][0]["origin"], "source");
  EXPECT_EQ(before["tables"][0]["writable"], true);
  EXPECT_EQ(before["tables"][0]["aliases"][0], "blocklist");
  Seed("badhosts", {"10.0.0.1"});
  auto after = f::TableList(store_, "");
  EXPECT_EQ(after["tables"][0]["origin"], "runtime");
  EXPECT_EQ(after["tables"][0]["count"], 1);
  EXPECT_EQ(after["tables"][0]["writes_since_load"], 1);
  auto one = f::TableList(store_, "blocklist");
  EXPECT_EQ(one["name"], "badhosts");
  EXPECT_EQ(one["entries"][0], "10.0.0.1/32");
  EXPECT_TRUE(f::TableList(store_, "nope").contains("error"));
}

TEST_F(TableWriteTest, StatusNamesTheTablesWrittenSinceLoad) {
  auto s = f::TableStatus(store_);
  EXPECT_EQ(s["declared"], 1);
  EXPECT_EQ(s["writable"], 1);
  EXPECT_TRUE(s["written_since_load"].empty());
  Seed("badhosts", {"10.0.0.1"});
  EXPECT_EQ(f::TableStatus(store_)["written_since_load"][0], "badhosts");
}

TEST_F(TableWriteTest, AV6TableTakesV6Entries) {
  auto* fake = AddTable("bad6", 10, /*writable=*/true, /*v6=*/true);
  auto r = f::TableAdd(store_, Req("bad6", {"2001:db8::/32", "::1"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_TRUE(fake->keys.contains(Key("2001:db8::/32", true)));
  auto bad = f::TableAdd(store_, Req("bad6", {"10.0.0.1"}));
  EXPECT_TRUE(bad.contains("error"));
}

// --- Building the store from a load --------------------------------

TEST(BuildTableStore, TheMirrorIsReadFromTheMap) {
  TableSpec fed;
  fed.name = "badhosts";
  fed.map_name = "fwl_tbl_0";
  fed.max_entries = 10;
  fed.source = "/nope";
  fed.writable = true;
  TableSpec unused;
  unused.name = "unused";
  unused.referenced = false;
  FakeMap* made = nullptr;
  auto store = f::BuildTableStore(
      {fed, unused}, {{"alias", "badhosts"}}, {{"fwl_tbl_0", 7}}, 42,
      [&](int fd) -> std::unique_ptr<f::TableMap> {
        EXPECT_EQ(fd, 7);
        auto m = std::make_unique<FakeMap>();
        // A key with host bits set, as an older loader wrote it.
        GeoipTrieEntry e;
        e.prefixlen = 24;
        inet_pton(AF_INET, "10.0.0.5", e.addr);
        m->keys.insert(f::TrieKeyBytes(e));
        made = m.get();
        return m;
      });
  ASSERT_NE(made, nullptr);
  auto& t = store.tables.at("badhosts");
  ASSERT_EQ(t.entries.size(), 1u);
  EXPECT_EQ(f::FormatTableKey(fed, t.entries.begin()->first),
            "10.0.0.0/24");
  EXPECT_EQ(t.loaded_at_s, 42);
  EXPECT_EQ(store.tables.at("unused").map, nullptr);
  EXPECT_EQ(store.aliases.at("alias"), "badhosts");
}

// --- The file -------------------------------------------------------

class TableFileTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f_tblfile_" + std::to_string(::getpid()));
    fs::remove_all(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }
  fs::path dir_;
};

TEST_F(TableFileTest, WritesHeaderAsCommentsThenOneEntryPerLine) {
  const auto path = (dir_ / "sub" / "t.txt").string();
  ASSERT_FALSE(f::WriteTableFile(path, "line one\nline two",
                                 {"10.0.0.0/8", "192.0.2.1/32"}));
  std::ifstream in(path);
  std::stringstream ss;
  ss << in.rdbuf();
  EXPECT_EQ(ss.str(),
            "# line one\n# line two\n10.0.0.0/8\n192.0.2.1/32\n");
  // No temporary left behind.
  size_t files = 0;
  for (const auto& e : fs::directory_iterator(dir_ / "sub")) {
    (void)e;
    files++;
  }
  EXPECT_EQ(files, 1u);
}

TEST_F(TableFileTest, KeepsTheModeTheOperatorGaveTheFile) {
  fs::create_directories(dir_);
  const auto path = (dir_ / "t.txt").string();
  std::ofstream(path) << "old\n";
  ::chmod(path.c_str(), 0600);
  ASSERT_FALSE(f::WriteTableFile(path, "h", {"10.0.0.0/8"}));
  struct stat st = {};
  ASSERT_EQ(::stat(path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);
}

TEST_F(TableFileTest, AWritableTableWithNoFileYetLoadsEmpty) {
  TableSpec spec;
  spec.name = "t";
  spec.max_entries = 10;
  spec.source = (dir_ / "never-written.txt").string();
  spec.writable = true;
  auto feed = f::ReadTableFeed(spec);
  ASSERT_TRUE(feed.has_value()) << feed.error().message;
  EXPECT_TRUE(feed->empty());
  // ...and a feed nobody declared writable keeps its refusal.
  spec.writable = false;
  EXPECT_FALSE(f::ReadTableFeed(spec).has_value());
}

// --- The control socket ----------------------------------------------

TEST(TableControl, TheOpcodesDispatchToTheWritePath) {
  f::Engine e;
  LiveTable t;
  t.spec.name = "badhosts";
  t.spec.map_name = "fwl_tbl_0";
  t.spec.max_entries = 10;
  t.spec.writable = true;
  t.spec.source = (fs::temp_directory_path() /
                   ("f_tblctl_" + std::to_string(::getpid()) + ".txt"))
                      .string();
  auto fake = std::make_unique<FakeMap>();
  auto* raw = fake.get();
  t.map = std::move(fake);
  e.tables.tables.emplace("badhosts", std::move(t));

  auto ask = [&](f::Cmd cmd, const std::string& payload) {
    std::string req(1, static_cast<char>(cmd));
    req += payload;
    return json::parse(f::HandleControlRequest(e, req));
  };
  auto add = ask(f::Cmd::kTableAdd,
                 R"({"table":"badhosts","entries":["10.0.0.1"]})");
  EXPECT_EQ(add["ok"], true) << add.dump();
  EXPECT_EQ(raw->keys.size(), 1u);
  auto list = ask(f::Cmd::kTableList, "");
  EXPECT_EQ(list["tables"][0]["count"], 1);
  auto one = ask(f::Cmd::kTableList, R"({"table":"badhosts"})");
  EXPECT_EQ(one["entries"][0], "10.0.0.1/32");
  auto rep = ask(f::Cmd::kTableReplace,
                 R"({"table":"badhosts","entries":["10.0.0.2"]})");
  EXPECT_EQ(rep["ok"], true) << rep.dump();
  auto del = ask(f::Cmd::kTableDel,
                 R"({"table":"badhosts","entries":["10.0.0.2"]})");
  EXPECT_EQ(del["ok"], true) << del.dump();
  EXPECT_TRUE(raw->keys.empty());
  EXPECT_TRUE(ask(f::Cmd::kTableAdd, "not json").contains("error"));
  EXPECT_TRUE(ask(f::Cmd::kTableAdd, R"({"table":"badhosts"})")
                  .contains("error"));
  auto status = json::parse(f::HandleControlRequest(
      e, std::string(1, static_cast<char>(f::Cmd::kGetStatus))));
  EXPECT_EQ(status["tables"]["written_since_load"][0], "badhosts");
  fs::remove(e.tables.tables.at("badhosts").spec.source);
}

// --- Against a real learned map (CAP_BPF) ------------------------------

TEST(LearnedBpfTest, ListsAndForgetsWhatTheDatapathRemembered) {
  // The shape fwl's emitter gives `table banned { kind = ipv4 ttl = 60 }`:
  // an LRU hash of host-order u32 to the u64 of bpf_ktime_get_ns.
  const int fd = bpf_map_create(BPF_MAP_TYPE_LRU_HASH, "fwl_lrn_0", 4, 8,
                                16, nullptr);
  if (fd < 0) GTEST_SKIP() << "bpf_map_create failed (needs CAP_BPF)";
  TableSpec spec;
  spec.name = "banned";
  spec.map_name = "fwl_lrn_0";
  spec.shape = f::TableKeyShape::kAddress;
  spec.learned = true;
  spec.ttl_s = 60;
  spec.max_entries = 16;
  auto store = f::BuildTableStore({spec}, {}, {{"fwl_lrn_0", fd}}, 0);
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  const uint64_t now = static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000ULL +
                       static_cast<uint64_t>(ts.tv_nsec);
  // What `remember` wrote for 10.244.1.5, 5 s ago.
  const uint32_t key = 0x0af40105u;
  const uint64_t at = now - 5'000'000'000ULL;
  ASSERT_EQ(bpf_map_update_elem(fd, &key, &at, BPF_ANY), 0);
  auto listed = f::TableList(store, "banned");
  EXPECT_EQ(listed["entries"], json::array({"10.244.1.5"})) << listed.dump();
  EXPECT_GE(listed["remembered"][0]["age_s"].get<int>(), 5);
  auto j = f::TableForget(store, Req("banned", {"10.244.1.5"}));
  EXPECT_EQ(j["removed"], 1) << j.dump();
  uint64_t gone = 0;
  EXPECT_NE(bpf_map_lookup_elem(fd, &key, &gone), 0);
  ::close(fd);
}

// --- Against a real LPM trie (CAP_BPF) ---------------------------------

class TableBpfTest : public ::testing::Test {
 protected:
  void SetUp() override {
    LIBBPF_OPTS(bpf_map_create_opts, opts,
                .map_flags = BPF_F_NO_PREALLOC);
    fd_ = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "fwl_tbl_0", 8, 1, 3,
                         &opts);
    if (fd_ < 0) GTEST_SKIP() << "bpf_map_create failed (needs CAP_BPF)";
    source_ = (fs::temp_directory_path() /
               ("f_tblbpf_" + std::to_string(::getpid()) + ".txt"))
                  .string();
    TableSpec spec;
    spec.name = "badhosts";
    spec.map_name = "fwl_tbl_0";
    spec.max_entries = 3;
    spec.source = source_;
    spec.writable = true;
    store_ = f::BuildTableStore({spec}, {}, {{"fwl_tbl_0", fd_}}, 0);
  }
  void TearDown() override {
    if (fd_ >= 0) ::close(fd_);
    fs::remove(source_);
  }

  /// What the datapath asks: is this ADDRESS covered by any entry.
  auto Covers(const char* addr) -> bool {
    uint8_t key[8] = {};
    uint32_t len = 32;
    std::memcpy(key, &len, 4);
    inet_pton(AF_INET, addr, key + 4);
    uint8_t value = 0;
    return bpf_map_lookup_elem(fd_, key, &value) == 0;
  }

  int fd_ = -1;
  std::string source_;
  TableStore store_;
};

TEST_F(TableBpfTest, AnAddIsVisibleToALookupAndADelTakesItAway) {
  EXPECT_FALSE(Covers("198.51.100.9"));
  auto r = f::TableAdd(store_, Req("badhosts", {"198.51.100.0/24"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_TRUE(Covers("198.51.100.9"));
  EXPECT_FALSE(Covers("198.51.101.9"));
  auto d = f::TableDel(store_, Req("badhosts", {"198.51.100.0/24"}));
  ASSERT_FALSE(d.contains("error")) << d.dump();
  EXPECT_FALSE(Covers("198.51.100.9"));
}

TEST_F(TableBpfTest, TheRefusalAtCapacityIsOursNotTheKernels) {
  ASSERT_FALSE(f::TableAdd(store_, Req("badhosts", {"10.0.0.1", "10.0.0.2",
                                                    "10.0.0.3"}))
                   .contains("error"));
  auto r = f::TableAdd(store_, Req("badhosts", {"10.0.0.4"}));
  ASSERT_TRUE(r.contains("error"));
  EXPECT_NE(r["error"].get<std::string>().find("holds 3 of its 3"),
            std::string::npos);
  EXPECT_TRUE(Covers("10.0.0.1"));
  EXPECT_FALSE(Covers("10.0.0.4"));
}

TEST_F(TableBpfTest, AReplaceOfAFullTableFitsInTheMap) {
  // A real trie refuses the fourth node, so this fails if the diff
  // adds before it has made room.
  ASSERT_FALSE(f::TableAdd(store_, Req("badhosts", {"10.0.0.1", "10.0.0.2",
                                                    "10.0.0.3"}))
                   .contains("error"));
  auto r = f::TableReplace(store_,
                           Req("badhosts", {"10.0.0.1", "10.0.0.7"}, true));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_TRUE(Covers("10.0.0.1"));
  EXPECT_TRUE(Covers("10.0.0.7"));
  EXPECT_FALSE(Covers("10.0.0.2"));
}

auto FqdnSpec() -> TableSpec {
  TableSpec s;
  s.name = "names";
  s.shape = f::TableKeyShape::kFqdn;
  s.valued = true;
  s.max_entries = 64;
  s.writable = true;
  return s;
}

// The trie key fwl writes for a name (table_entries.fqdn_key_bytes):
// the prefix length, then `data` and zeros to 256 bytes.
auto FqdnBytes(uint32_t plen, std::string_view data) -> TableKey {
  TableKey key(260, 0);
  std::memcpy(key.data(), &plen, 4);
  std::memcpy(key.data() + 4, data.data(), data.size());
  return key;
}

TEST(FqdnKind, KeyLayoutMatchesFwl) {
  // fwl/tests/unit/test_dns_observe.py pins the same bytes.
  const auto s = FqdnSpec();
  EXPECT_EQ(f::ParseTableKey("www.example.com", s).value(),
            FqdnBytes(128, std::string_view("moc.elpmaxe.www\0", 16)));
  EXPECT_EQ(f::ParseTableKey("*.example.com", s).value(),
            FqdnBytes(96, "moc.elpmaxe."));
  EXPECT_EQ(f::ParseTableKey("*", s).value(), FqdnBytes(0, ""));
  EXPECT_EQ(f::ParseTableKey("A.B", s).value(),
            FqdnBytes(32, std::string_view("b.a\0", 4)));
  EXPECT_EQ(f::TableKindName(s), "fqdn");
  EXPECT_EQ(f::TableKeySize(s), 260u);
}

TEST(FqdnKind, CanonicalFormsRoundTrip) {
  const auto s = FqdnSpec();
  for (const char* text :
       {"www.example.com=7", "*.example.com=8", "*=9",
        "_sip._tcp.example.com=3", "a-b.c=4294967295"}) {
    auto row = f::ParseTableRow(text, s);
    ASSERT_TRUE(row.has_value()) << text << ": " << row.error();
    EXPECT_EQ(f::FormatTableRow(s, *row), text);
    EXPECT_EQ(f::CanonicalTableKey(s, row->key), row->key) << text;
  }
  // One name, one spelling: case and a trailing dot fold away.
  EXPECT_EQ(f::ParseTableKey("WWW.Example.COM.", s).value(),
            f::ParseTableKey("www.example.com", s).value());
  // Bytes past the prefix are not the node's.
  auto stray = FqdnBytes(96, "moc.elpmaxe.xyz");
  EXPECT_EQ(f::CanonicalTableKey(s, stray), FqdnBytes(96, "moc.elpmaxe."));
  EXPECT_EQ(f::FormatTableKey(s, stray), "*.example.com");
}

TEST(FqdnKind, RefusesWhatIsNoName) {
  const auto s = FqdnSpec();
  for (const char* bad :
       {"www.example.com", "www.example.com=0", "www..example.com=1",
        "ww*w.example.com=1", "*.*.example.com=1", "a b.com=1", ".=1",
        "x.y=z"}) {
    EXPECT_FALSE(f::ParseTableRow(bad, s).has_value()) << bad;
  }
  // A label of 64, a name of 254.
  std::string long_label = "a." + std::string(64, 'b') + ".com=1";
  EXPECT_FALSE(f::ParseTableRow(long_label, s).has_value());
  std::string long_name;
  for (int i = 0; i < 29; ++i) long_name += "abcdefgh.";
  long_name.pop_back();
  EXPECT_FALSE(f::ParseTableRow(long_name + "=1", s).has_value());
}

TEST(DnsKind, IsLearnedAndNamesItsKey) {
  TableSpec s;
  s.name = "resolved";
  s.shape = f::TableKeyShape::kDns;
  s.learned = true;
  s.valued = true;
  EXPECT_EQ(f::TableKindName(s), "dns");
  EXPECT_EQ(f::TableKeySize(s), 24u);
  EXPECT_FALSE(f::ParseTableKey("192.0.2.1", s).has_value());
  TableKey key(24, 0);
  key[0] = 7;
  key[4] = 4;
  key[8] = 192;
  key[10] = 2;
  key[11] = 10;
  EXPECT_EQ(f::FormatTableKey(s, key), "7/192.0.2.10");
}

// A gateway's table (an @xdp block observes into it): keyed by the
// client's address as well as the answer's, {__u32 cfamily; __u8
// client[16]; __u32 family; __u8 addr[16]}.
auto DnsClientKey(const char* client, const char* addr) -> TableKey {
  TableKey key(40, 0);
  const bool c6 = std::string_view(client).find(':') != std::string::npos;
  const bool a6 = std::string_view(addr).find(':') != std::string::npos;
  const uint32_t cf = c6 ? 6 : 4;
  const uint32_t af = a6 ? 6 : 4;
  std::memcpy(key.data(), &cf, 4);
  inet_pton(c6 ? AF_INET6 : AF_INET, client, key.data() + 4);
  std::memcpy(key.data() + 20, &af, 4);
  inet_pton(a6 ? AF_INET6 : AF_INET, addr, key.data() + 24);
  return key;
}

TEST(DnsKind, AClientKeyedTableNamesTheClientAndTheAddress) {
  TableSpec s;
  s.name = "resolved";
  s.shape = f::TableKeyShape::kDns;
  s.learned = true;
  s.valued = true;
  s.dns_client = true;
  EXPECT_EQ(f::TableKindName(s), "dns");
  EXPECT_EQ(f::TableKeySize(s), 40u);
  EXPECT_EQ(f::FormatTableKey(s, DnsClientKey("192.168.1.20",
                                              "203.0.113.10")),
            "192.168.1.20 203.0.113.10");
  EXPECT_EQ(f::FormatTableKey(s, DnsClientKey("fd00:1::20",
                                              "2001:db8::10")),
            "fd00:1::20 2001:db8::10");
  // An AAAA answer asked over IPv4: the client in its own family.
  EXPECT_EQ(f::FormatTableKey(s, DnsClientKey("192.168.1.20",
                                              "2001:db8::10")),
            "192.168.1.20 2001:db8::10");
  // A short key is no entry.
  EXPECT_EQ(f::FormatTableKey(s, TableKey(24, 0)), "?");
}

/// A DNS-observed table's map: keys with their raw values.
class DnsMap : public FakeMap {
 public:
  auto ReadRaw() const
      -> std::expected<
          std::vector<std::pair<TableKey, std::vector<uint8_t>>>,
          std::string> override {
    if (fail) return std::unexpected(std::string("Operation not permitted"));
    std::vector<std::pair<TableKey, std::vector<uint8_t>>> out;
    for (const auto& [k, v] : raw) out.emplace_back(k, v);
    return out;
  }
  void Learn(const TableKey& key, uint32_t name_class, uint64_t expires) {
    std::vector<uint8_t> v(16, 0);
    std::memcpy(v.data(), &expires, 8);
    std::memcpy(v.data() + 8, &name_class, 4);
    raw[key] = v;
    keys.insert(key);
  }
  std::map<TableKey, std::vector<uint8_t>> raw;
  bool fail = false;
};

class DnsTableTest : public ::testing::Test {
 protected:
  static constexpr uint64_t kSecond = 1'000'000'000ULL;

  void SetUp() override {
    store_.now = [] { return int64_t{1700000000}; };
    store_.mono_ns = [this] { return now_; };
    LiveTable t;
    t.spec.name = "resolved";
    t.spec.shape = f::TableKeyShape::kDns;
    t.spec.learned = true;
    t.spec.valued = true;
    t.spec.dns_client = true;
    t.spec.ttl_s = 300;
    t.spec.max_entries = 20;
    auto map = std::make_unique<DnsMap>();
    map_ = map.get();
    t.map = std::move(map);
    store_.tables.emplace(t.spec.name, std::move(t));
  }

  TableStore store_;
  DnsMap* map_ = nullptr;
  uint64_t now_ = 1000 * kSecond;
};

TEST_F(DnsTableTest, ListingGivesTheLiveAnswersWithTheirClassAndTime) {
  map_->Learn(DnsClientKey("192.168.1.20", "203.0.113.10"), 1,
              now_ + 59 * kSecond);
  map_->Learn(DnsClientKey("192.168.1.21", "203.0.113.10"), 2,
              now_ + 5 * kSecond);
  // Past its answer: the datapath reads it as a miss.
  map_->Learn(DnsClientKey("192.168.1.22", "203.0.113.10"), 1,
              now_ - kSecond);
  auto j = f::TableList(store_, "resolved");
  ASSERT_FALSE(j.contains("error")) << j.dump();
  EXPECT_EQ(j["entries"],
            json::array({"192.168.1.21 203.0.113.10=2",
                         "192.168.1.20 203.0.113.10=1"}));
  EXPECT_EQ(j["live"], 2);
  EXPECT_EQ(j["expired"], 1);
  EXPECT_EQ(j["key"], "client");
  ASSERT_EQ(j["remembered"].size(), 2u);
  EXPECT_EQ(j["remembered"][0]["expires_in_s"], 5);
  EXPECT_EQ(j["remembered"][1]["class"], 1);
  EXPECT_EQ(j["remembered"][1]["expires_in_s"], 59);
}

TEST_F(DnsTableTest, AnUnreadableMapIsSaidNotHidden) {
  map_->fail = true;
  auto j = f::TableList(store_, "resolved");
  EXPECT_EQ(j["entries_error"], "Operation not permitted");
}

TEST_F(DnsTableTest, TheFillIsSaidOncePerCrossing) {
  // 17 live answers of 20 is under 90%: nothing.
  for (int i = 0; i < 17; ++i) {
    map_->Learn(DnsClientKey("192.168.1.20",
                             std::format("203.0.113.{}", i).c_str()),
                1, now_ + 60 * kSecond);
  }
  // Expired entries do not count: the LRU reclaims them first.
  for (int i = 0; i < 3; ++i) {
    map_->Learn(DnsClientKey("192.168.1.30",
                             std::format("198.51.100.{}", i).c_str()),
                1, now_ - kSecond);
  }
  EXPECT_TRUE(f::CheckDnsFill(store_, now_).empty());
  map_->Learn(DnsClientKey("192.168.1.21", "203.0.113.99"), 1,
              now_ + 60 * kSecond);
  auto said = f::CheckDnsFill(store_, now_);
  ASSERT_EQ(said.size(), 1u);
  EXPECT_NE(said[0].find("18 DNS answers that still last, of its max 20"),
            std::string::npos) << said[0];
  // Still full: not said again.
  EXPECT_TRUE(f::CheckDnsFill(store_, now_).empty());
  // 70 seconds on, every answer has run out: said once, back under.
  said = f::CheckDnsFill(store_, now_ + 70 * kSecond);
  ASSERT_EQ(said.size(), 1u);
  EXPECT_NE(said[0].find("below three quarters"), std::string::npos);
  EXPECT_TRUE(f::CheckDnsFill(store_, now_ + 70 * kSecond).empty());
}

TEST(DnsFill, CountsByTheDatapathsOwnTest) {
  std::vector<f::DnsEntry> es(3);
  es[0].expires_ns = 10;
  es[1].expires_ns = 11;
  es[2].expires_ns = 9;
  // `now >= expires` reads as a miss.
  const auto fill = f::CountDnsFill(es, 10);
  EXPECT_EQ(fill.live, 1u);
  EXPECT_EQ(fill.expired, 2u);
}

auto PolicySpec() -> TableSpec {
  TableSpec s;
  s.name = "netpol";
  s.shape = f::TableKeyShape::kPolicy;
  s.max_entries = 64;
  s.writable = true;
  return s;
}

auto PolicyKey(const char* text) -> TableKey {
  auto key = f::ParseTableKey(text, PolicySpec());
  EXPECT_TRUE(key.has_value()) << text << ": " << key.error();
  return key.value_or(TableKey{});
}

TEST(PolicyKind, KeyLayoutMatchesFwl) {
  // fwl writes the same bytes: {__u32 prefixlen; __u32 local; __u32
  // peer; __u8 proto; __be16 port; __u8 pad}, x86 host order.
  const std::map<std::string, TableKey> golden = {
      {"5/300/tcp/80",
       {0x58, 0, 0, 0, 5, 0, 0, 0, 0x2c, 1, 0, 0, 6, 0x00, 0x50, 0}},
      {"5/*/udp/8080-8087",
       {0x55, 0, 0, 0, 5, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0x11, 0x1f, 0x90,
        0}},
      {"5/300/tcp", {0x48, 0, 0, 0, 5, 0, 0, 0, 0x2c, 1, 0, 0, 6, 0, 0, 0}},
      {"5/300/any", {0x40, 0, 0, 0, 5, 0, 0, 0, 0x2c, 1, 0, 0, 0, 0, 0, 0}},
  };
  for (const auto& [text, bytes] : golden) {
    EXPECT_EQ(PolicyKey(text.c_str()), bytes) << text;
  }
  EXPECT_EQ(f::TableKindName(PolicySpec()), "policy");
  EXPECT_EQ(f::TableKeySize(PolicySpec()), 16u);
}

TEST(PolicyKind, CanonicalFormsRoundTrip) {
  const auto s = PolicySpec();
  for (const char* text :
       {"5/300/tcp/80", "5/*/udp/8080-8087", "5/300/tcp", "5/300/any",
        "5/300/47", "5/*/any", "0/0/udp/0-1023", "5/300/tcp/65535",
        "5/300/udp/32768-65535", "4294967294/300/tcp/1"}) {
    auto row = f::ParseTableRow(text, s);
    ASSERT_TRUE(row.has_value()) << text << ": " << row.error();
    EXPECT_EQ(row->value, 0u) << text;
    EXPECT_EQ(f::FormatTableRow(s, *row), text);
    EXPECT_EQ(f::FormatTableKey(s, row->key), text);
    EXPECT_EQ(f::CanonicalTableKey(s, row->key), row->key) << text;
  }
}

TEST(PolicyKind, OneNodeHasOneSpelling) {
  const auto s = PolicySpec();
  // The whole port space is the protocol's node.
  EXPECT_EQ(PolicyKey("5/300/tcp/0-65535"), PolicyKey("5/300/tcp"));
  EXPECT_EQ(f::FormatTableKey(s, PolicyKey("5/300/tcp/0-65535")), "5/300/tcp");
  // Protocols 6 and 17 are named; a block of one is the port.
  EXPECT_EQ(f::FormatTableKey(s, PolicyKey("7/9/6/443")), "7/9/tcp/443");
  EXPECT_EQ(f::FormatTableKey(s, PolicyKey("7/9/17/53")), "7/9/udp/53");
  EXPECT_EQ(PolicyKey("7/9/tcp/443-443"), PolicyKey("7/9/tcp/443"));
  // Identities in hex, and the any-peer written as its number.
  EXPECT_EQ(PolicyKey("0x5/0x12c/tcp/80"), PolicyKey("5/300/tcp/80"));
  EXPECT_EQ(PolicyKey("5/4294967295/udp"), PolicyKey("5/*/udp"));
}

TEST(PolicyKind, StrayBitsBeyondThePrefixAreOneNode) {
  // Another writer's key with protocol, port or pad bits beyond its
  // prefix is the same trie node as the canonical spelling.
  const auto s = PolicySpec();
  const TableKey any_raw = {0x40, 0, 0, 0, 5, 0,    0,    0,
                            0x2c, 1, 0, 0, 6, 0x00, 0x50, 0x7f};
  EXPECT_EQ(f::CanonicalTableKey(s, any_raw), PolicyKey("5/300/any"));
  EXPECT_EQ(f::FormatTableKey(s, any_raw), "5/300/any");
  const TableKey proto_raw = {0x48, 0, 0, 0, 5, 0,    0,    0,
                              0x2c, 1, 0, 0, 6, 0x12, 0x34, 1};
  EXPECT_EQ(f::CanonicalTableKey(s, proto_raw), PolicyKey("5/300/tcp"));
  // Port 8083 in an 8-port block is the block starting at 8080.
  const TableKey block_raw = {0x55, 0,    0,    0,    5,    0,    0,    0,
                              0xff, 0xff, 0xff, 0xff, 0x11, 0x1f, 0x93, 0xff};
  EXPECT_EQ(f::CanonicalTableKey(s, block_raw), PolicyKey("5/*/udp/8080-8087"));
  EXPECT_EQ(f::FormatTableKey(s, block_raw), "5/*/udp/8080-8087");
  const TableKey port_raw = {0x58, 0, 0, 0, 5, 0,    0,    0,
                             0x2c, 1, 0, 0, 6, 0x00, 0x50, 0x01};
  EXPECT_EQ(f::CanonicalTableKey(s, port_raw), PolicyKey("5/300/tcp/80"));
}

TEST(PolicyKind, RefusesWhatNoRuleMeans) {
  const auto s = PolicySpec();
  for (const char* bad :
       {// Missing or extra parts.
        "5", "5/300", "5/300/tcp/80/1", "5/300/tcp/",
        // The local identity.
        "*/300/tcp", "x/300/tcp", "4294967296/300/tcp", "/300/tcp",
        // The peer.
        "5/y/tcp", "5/-1/tcp", "5//tcp",
        // The protocol.
        "5/300/0", "5/300/256", "5/300/icmp", "5/300/",
        // Ports where none belong.
        "5/300/any/80", "5/300/47/80", "5/300/1/80",
        // Ports no flow uses, blocks the trie cannot hold.
        "5/300/tcp/0", "5/300/tcp/0-0", "5/300/tcp/65536",
        "5/300/tcp/8080-8088", "5/300/tcp/8081-8088", "5/300/tcp/8087-8080",
        "5/300/tcp/0-65536", "5/300/tcp/-80", "5/300/tcp/80-", "5/300/tcp/x",
        // A set carries no value.
        "5/300/tcp/80=1", "5/300/tcp/80 1"}) {
    auto row = f::ParseTableRow(bad, s);
    ASSERT_FALSE(row.has_value()) << bad;
    // Every refusal names the entry it refuses.
    const std::string entry(std::string_view(bad).substr(
        0, std::string_view(bad).find_first_of("= ")));
    EXPECT_NE(row.error().find(entry), std::string::npos)
        << bad << ": " << row.error();
  }
}

TEST_F(TableWriteTest, APolicyTableWritesCanonicalRulesTheLoaderReads) {
  // A set of policy keys through the verbs: the file holds each rule's
  // canonical text, another spelling of a present rule is the same
  // entry, and the loader's parser reads the file back as the same keys.
  AddTable("netpol", 8, /*writable=*/true);
  Table("netpol").spec.shape = f::TableKeyShape::kPolicy;
  Seed("netpol", {"5/300/6/80", "5/*/udp/8080-8087", "5/300/tcp/0-65535"});
  auto lines = FileEntries("netpol");
  std::sort(lines.begin(), lines.end());
  EXPECT_EQ(lines, (std::vector<std::string>{"5/*/udp/8080-8087", "5/300/tcp",
                                             "5/300/tcp/80"}));
  auto r = f::TableAdd(store_, Req("netpol", {"0x5/300/tcp/80-80"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["unchanged"], 1);
  EXPECT_EQ(fakes_["netpol"]->keys.size(), 3u);
  auto rows = f::ReadTableRows(Table("netpol").spec);
  ASSERT_TRUE(rows.has_value()) << rows.error().message;
  std::set<TableKey> got;
  for (const auto& row : *rows)
    got.insert(row.key);
  EXPECT_EQ(got, fakes_["netpol"]->keys);
}

}  // namespace
