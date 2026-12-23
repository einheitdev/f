/// @file test_identity_tables.cc
/// @brief Tables that carry identities, exact-match keys, and batches.
///
/// RELEASE_GAP_MAP.md IV-A1/IV-A2. An ipcache maps an address to the
/// u32 identity of the pod behind it, a selector is a set of
/// identities, and an agent writes both at the rate pods churn. What
/// these tests hold the daemon to:
///
/// - every kind parses, prints and round-trips through its file;
/// - a changed identity is an in-place update, never a delete and an
///   add, so the address never reads as world in between;
/// - identity 0 is refused as a value, because it is what a miss reads;
/// - a batch is all or nothing, writes each file once, and changes the
///   maps in the order its ops name the tables.
///
/// Most of it runs against a fake map, for the same reason as
/// test_tables.cc: ordering and refusal need a map that can be told to
/// fail. The last group runs against real maps and skips without
/// CAP_BPF.

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/engine.h"
#include "f/protocol.h"
#include "f/tables.h"

namespace {

using f::LiveTable;
using f::TableKey;
using f::TableKeyShape;
using f::TableRequest;
using f::TableRow;
using f::TableSpec;
using f::TableStore;
using json = nlohmann::json;
namespace fs = std::filesystem;

auto Spec(TableKeyShape shape, bool v6 = false, bool valued = false)
    -> TableSpec {
  TableSpec s;
  s.name = "t";
  s.shape = shape;
  s.v6 = v6;
  s.valued = valued;
  s.max_entries = 16;
  return s;
}

/// Every map operation, across every fake, in order: "<table><op><key>".
std::vector<std::string>* g_log = nullptr;

/// A map that records what was done to it and can be told to fail.
class FakeMap : public f::TableMap {
 public:
  FakeMap(std::string name, TableSpec spec)
      : name_(std::move(name)), spec_(std::move(spec)) {}

  auto Insert(const TableKey& key, uint32_t value)
      -> std::optional<std::string> override {
    Log((values.contains(key) ? "~" : "+") + Text(key, value));
    if (writes++ == fail_at) return "Argument list too long";
    values[key] = value;
    return std::nullopt;
  }
  auto Erase(const TableKey& key) -> std::optional<std::string> override {
    Log("-" + f::FormatTableKey(spec_, key));
    if (writes++ == fail_at) return "Device or resource busy";
    if (values.erase(key) == 0) return "No such file or directory";
    return std::nullopt;
  }
  auto Read() const
      -> std::expected<std::vector<TableRow>, std::string> override {
    std::vector<TableRow> out;
    for (const auto& [k, v] : values) out.push_back({k, v});
    return out;
  }

  auto Text(const TableKey& key, uint32_t value) const -> std::string {
    return f::FormatTableRow(spec_, {key, value});
  }

  void Log(const std::string& op) {
    ops.push_back(op);
    if (g_log != nullptr) g_log->push_back(name_ + op);
  }

  std::map<TableKey, uint32_t> values;
  std::vector<std::string> ops;
  int fail_at = -1;
  int writes = 0;

 private:
  std::string name_;
  TableSpec spec_;
};

auto Req(const std::string& table, std::vector<std::string> entries,
         bool force = false) -> TableRequest {
  TableRequest r;
  r.table = table;
  r.entries = std::move(entries);
  r.force = force;
  return r;
}

auto Op(const std::string& op, const std::string& table,
        std::vector<std::string> entries, bool force = false)
    -> f::TableBatchOp {
  return {op, Req(table, std::move(entries), force)};
}

// --- Parsing and printing every kind ---------------------------------

TEST(ParseTableRow, AValueTableTakesBothSpellingsOfAnIdentity) {
  auto spec = Spec(TableKeyShape::kPrefix, false, true);
  auto a = f::ParseTableRow("10.0.1.5/32=1234", spec);
  auto b = f::ParseTableRow("10.0.1.5 1234", spec);
  ASSERT_TRUE(a.has_value()) << a.error();
  ASSERT_TRUE(b.has_value()) << b.error();
  EXPECT_EQ(a->key, b->key);
  EXPECT_EQ(a->value, 1234u);
  EXPECT_EQ(f::FormatTableRow(spec, *a), "10.0.1.5/32=1234");
  auto hex = f::ParseTableRow("10.0.0.0/8=0x10", spec);
  ASSERT_TRUE(hex.has_value());
  EXPECT_EQ(hex->value, 16u);
}

TEST(ParseTableRow, IdentityZeroIsRefusedBecauseItIsWhatAMissReads) {
  auto spec = Spec(TableKeyShape::kPrefix, false, true);
  auto r = f::ParseTableRow("10.0.1.5=0", spec);
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("identity 0"), std::string::npos) << r.error();
  EXPECT_NE(r.error().find("table del"), std::string::npos) << r.error();
}

TEST(ParseTableRow, AValueIsRequiredOnAValueTableAndRefusedOnASet) {
  EXPECT_FALSE(f::ParseTableRow("10.0.1.5",
                                Spec(TableKeyShape::kPrefix, false, true)));
  EXPECT_FALSE(f::ParseTableRow("10.0.1.5=7", Spec(TableKeyShape::kPrefix)));
  EXPECT_FALSE(f::ParseTableRow("10.0.1.5=4294967296",
                                Spec(TableKeyShape::kPrefix, false, true)));
  EXPECT_FALSE(f::ParseTableRow("10.0.1.5=x",
                                Spec(TableKeyShape::kPrefix, false, true)));
}

// The node map of a tunnel zone (FWL_V04_SPEC.md § Encapsulation):
// podCIDR -> the node's address, held as a host-order u32.
TEST(ParseTableRow, AnAddressValueIsAHostOrderU32PrintedDotted) {
  auto spec = Spec(TableKeyShape::kPrefix, false, true);
  spec.addr_value = true;
  auto a = f::ParseTableRow("10.244.1.0/24=172.18.0.3", spec);
  auto b = f::ParseTableRow("10.244.1.0/24 172.18.0.3", spec);
  ASSERT_TRUE(a.has_value()) << a.error();
  ASSERT_TRUE(b.has_value()) << b.error();
  EXPECT_EQ(a->value, 0xAC120003u);
  EXPECT_EQ(a->key, b->key);
  EXPECT_EQ(f::FormatTableRow(spec, *a), "10.244.1.0/24=172.18.0.3");
  EXPECT_EQ(f::TableValueName(spec), "ipv4");
}

TEST(ParseTableRow, AnIpv6KeyCarriesAnIpv4AddressValue) {
  auto spec = Spec(TableKeyShape::kPrefix, true, true);
  spec.addr_value = true;
  auto a = f::ParseTableRow("fd00:10:244:1::/64=172.18.0.3", spec);
  auto b = f::ParseTableRow("fd00:10:244:1::/64 172.18.0.3", spec);
  ASSERT_TRUE(a.has_value()) << a.error();
  ASSERT_TRUE(b.has_value()) << b.error();
  EXPECT_EQ(a->value, 0xAC120003u);
  EXPECT_EQ(a->key.size(), 20u);
  EXPECT_EQ(a->key, b->key);
  EXPECT_EQ(f::FormatTableRow(spec, *a), "fd00:10:244:1::/64=172.18.0.3");
  EXPECT_FALSE(
      f::ParseTableRow("fd00:10:244:1::/64=fc00::3", spec).has_value());
  EXPECT_FALSE(
      f::ParseTableRow("fd00:10:244:1::/64=0.0.0.0", spec).has_value());
  EXPECT_FALSE(f::ParseTableRow("10.244.1.0/24=172.18.0.3", spec)
                   .has_value());
}

TEST(ParseTableRow, AnAddressValueRefusesZeroAndAnIdentity) {
  auto spec = Spec(TableKeyShape::kPrefix, false, true);
  spec.addr_value = true;
  auto zero = f::ParseTableRow("10.244.1.0/24=0.0.0.0", spec);
  ASSERT_FALSE(zero.has_value());
  EXPECT_NE(zero.error().find("table del"), std::string::npos);
  EXPECT_FALSE(f::ParseTableRow("10.244.1.0/24=7", spec).has_value());
  EXPECT_FALSE(f::ParseTableRow("10.244.1.0/24", spec).has_value());
}

TEST(ParseTableKey, AnIdentityIsAU32InHostOrder) {
  auto spec = Spec(TableKeyShape::kIdent);
  auto k = f::ParseTableKey("1234", spec);
  ASSERT_TRUE(k.has_value()) << k.error();
  ASSERT_EQ(k->size(), 4u);
  uint32_t n = 0;
  std::memcpy(&n, k->data(), 4);
  EXPECT_EQ(n, 1234u);
  EXPECT_EQ(f::FormatTableKey(spec, *k), "1234");
  // A selector may hold world: identity 0 is a key, not a value.
  EXPECT_TRUE(f::ParseTableKey("0", spec).has_value());
  EXPECT_TRUE(f::ParseTableKey("4294967295", spec).has_value());
  EXPECT_FALSE(f::ParseTableKey("4294967296", spec).has_value());
  EXPECT_FALSE(f::ParseTableKey("10.0.0.1", spec).has_value());
  EXPECT_FALSE(f::ParseTableKey("-1", spec).has_value());
}

TEST(ParseTableKey, APortIsAU16) {
  auto spec = Spec(TableKeyShape::kPort);
  auto k = f::ParseTableKey("443", spec);
  ASSERT_TRUE(k.has_value());
  EXPECT_EQ(k->size(), 2u);
  EXPECT_EQ(f::FormatTableKey(spec, *k), "443");
  EXPECT_FALSE(f::ParseTableKey("65536", spec).has_value());
}

TEST(ParseTableKey, ACgroupIdIsAU64InHostOrder) {
  auto spec = Spec(TableKeyShape::kCgroup);
  auto k = f::ParseTableKey("18446744073709551615", spec);
  ASSERT_TRUE(k.has_value()) << k.error();
  ASSERT_EQ(k->size(), 8u);
  uint64_t n = 0;
  std::memcpy(&n, k->data(), 8);
  EXPECT_EQ(n, UINT64_MAX);
  EXPECT_EQ(f::FormatTableKey(spec, *k), "18446744073709551615");
  auto small = f::ParseTableKey("8127", spec);
  ASSERT_TRUE(small.has_value());
  EXPECT_EQ(f::FormatTableKey(spec, *small), "8127");
  // 0 is what a packet with no socket reads; no cgroup has it.
  EXPECT_FALSE(f::ParseTableKey("0", spec).has_value());
  EXPECT_FALSE(f::ParseTableKey("18446744073709551616", spec).has_value());
  EXPECT_FALSE(f::ParseTableKey("0x10", spec).has_value());
  EXPECT_FALSE(f::ParseTableKey("-1", spec).has_value());
  EXPECT_EQ(f::TableKindName(spec), "cgroup");
  EXPECT_EQ(f::TableKeySize(spec), 8u);
}

TEST(ParseTableKey, AnAddressKindHoldsOneAddressInNetworkOrder) {
  auto spec = Spec(TableKeyShape::kAddress);
  auto k = f::ParseTableKey("192.0.2.1", spec);
  ASSERT_TRUE(k.has_value());
  EXPECT_EQ(*k, (TableKey{192, 0, 2, 1}));
  EXPECT_EQ(f::FormatTableKey(spec, *k), "192.0.2.1");
  EXPECT_TRUE(f::ParseTableKey("192.0.2.1/32", spec).has_value());
  auto prefix = f::ParseTableKey("192.0.2.0/24", spec);
  ASSERT_FALSE(prefix.has_value());
  EXPECT_NE(prefix.error().find("single addresses"), std::string::npos);
  auto v6 = f::ParseTableKey("2001:db8::1", spec);
  ASSERT_FALSE(v6.has_value());
  EXPECT_NE(v6.error().find("IPv6 address"), std::string::npos);
  auto spec6 = Spec(TableKeyShape::kAddress, true);
  auto k6 = f::ParseTableKey("2001:db8::1", spec6);
  ASSERT_TRUE(k6.has_value());
  EXPECT_EQ(k6->size(), 16u);
  EXPECT_EQ(f::FormatTableKey(spec6, *k6), "2001:db8::1");
}

TEST(TableKindName, IsThePolicysWord) {
  EXPECT_EQ(f::TableKindName(Spec(TableKeyShape::kPrefix)), "cidr4");
  EXPECT_EQ(f::TableKindName(Spec(TableKeyShape::kPrefix, true)), "cidr6");
  EXPECT_EQ(f::TableKindName(Spec(TableKeyShape::kAddress)), "ipv4");
  EXPECT_EQ(f::TableKindName(Spec(TableKeyShape::kAddress, true)), "ipv6");
  EXPECT_EQ(f::TableKindName(Spec(TableKeyShape::kIdent)), "ident");
  EXPECT_EQ(f::TableKindName(Spec(TableKeyShape::kPort)), "port");
  EXPECT_EQ(f::TableKeySize(Spec(TableKeyShape::kIdent)), 4u);
  EXPECT_EQ(f::TableKeySize(Spec(TableKeyShape::kPort)), 2u);
  EXPECT_EQ(f::TableKeySize(Spec(TableKeyShape::kAddress, true)), 16u);
}

// --- The manifest ------------------------------------------------------

class ManifestTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f_idmanifest_" + std::to_string(::getpid()));
    fs::remove_all(dir_);
    fs::create_directories(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }
  void Write(const std::string& body) {
    std::ofstream(dir_ / "manifest.json") << body;
  }
  fs::path dir_;
};

TEST_F(ManifestTest, EveryKindAndTheValueAreRead) {
  Write(R"({"tables": {
    "ipcache": {"id": 0, "map": "fwl_tbl_0", "kind": "cidr4",
                "value": "ident", "max": 64, "source": "/c",
                "ttl": null, "writable": true, "lifetime": "external"},
    "sel": {"id": 1, "map": "fwl_tbl_1", "kind": "ident", "max": 8,
            "source": "/s", "ttl": null, "lifetime": "external"},
    "ports": {"id": 2, "map": "fwl_tbl_2", "kind": "port", "max": 8,
              "source": "/p", "ttl": null, "lifetime": "external"},
    "hosts": {"id": 3, "map": "fwl_tbl_3", "kind": "ipv4", "max": 8,
              "source": "/h", "ttl": null, "lifetime": "external"},
    "seen": {"id": 4, "map": "fwl_lrn_abcdef0", "kind": "ipv4",
             "max": 8, "source": null, "ttl": 60, "lifetime": "learned"},
    "pods": {"id": 5, "map": "fwl_tbl_5", "kind": "cgroup", "max": 8,
             "source": "/g", "ttl": null, "lifetime": "external"}
  }})");
  auto specs = f::ParseTableSpecs(dir_.string());
  ASSERT_TRUE(specs.has_value()) << specs.error().message;
  std::map<std::string, TableSpec> by;
  for (const auto& s : *specs) by[s.name] = s;
  EXPECT_EQ(by["ipcache"].shape, TableKeyShape::kPrefix);
  EXPECT_TRUE(by["ipcache"].valued);
  EXPECT_EQ(by["sel"].shape, TableKeyShape::kIdent);
  EXPECT_FALSE(by["sel"].valued);
  EXPECT_EQ(by["ports"].shape, TableKeyShape::kPort);
  // A fed address hash is fed, not learned: the lifetime says so.
  EXPECT_EQ(by["hosts"].shape, TableKeyShape::kAddress);
  EXPECT_FALSE(by["hosts"].learned);
  EXPECT_EQ(by["hosts"].source, "/h");
  EXPECT_TRUE(by["seen"].learned);
  EXPECT_EQ(by["seen"].ttl_s, 60u);
  EXPECT_EQ(by["pods"].shape, TableKeyShape::kCgroup);
  EXPECT_FALSE(by["pods"].valued);
}

TEST_F(ManifestTest, AnAddressValueIsRead) {
  Write(R"({"tables": {"nodes": {"id": 0, "map": "fwl_tbl_0",
    "kind": "cidr4", "value": "ipv4", "max": 8, "source": "/n",
    "ttl": null, "writable": true, "lifetime": "external"}}})");
  auto specs = f::ParseTableSpecs(dir_.string());
  ASSERT_TRUE(specs.has_value()) << specs.error().message;
  EXPECT_TRUE((*specs)[0].valued);
  EXPECT_TRUE((*specs)[0].addr_value);
}

// The IPv6 node map of a zone's `tunnel6`: IPv6 keys, IPv4 values.
TEST_F(ManifestTest, AnAddressValueOnAnIpv6TableIsRead) {
  Write(R"({"tables": {"nodes6": {"id": 0, "map": "fwl_tbl_0",
    "kind": "cidr6", "value": "ipv4", "max": 8, "source": "/n"}}})");
  auto specs = f::ParseTableSpecs(dir_.string());
  ASSERT_TRUE(specs.has_value()) << specs.error().message;
  EXPECT_TRUE((*specs)[0].v6);
  EXPECT_TRUE((*specs)[0].valued);
  EXPECT_TRUE((*specs)[0].addr_value);
}

TEST_F(ManifestTest, AnIpv6AddressValueIsRefused) {
  // Only an IPv4 endpoint fits the u32 a value is; an IPv6 underlay is
  // designed, not built.
  Write(R"({"tables": {"nodes6": {"id": 0, "map": "fwl_tbl_0",
    "kind": "cidr6", "value": "ipv6", "max": 8, "source": "/n"}}})");
  EXPECT_FALSE(f::ParseTableSpecs(dir_.string()).has_value());
}

TEST_F(ManifestTest, AnOlderBundlesExactTableIsStillLearned) {
  // Before fed exact tables, every ipv4 table was written by rules and
  // the manifest said so only through its kind.
  Write(R"({"tables": {"seen": {"id": 0, "map": "fwl_lrn_abcdef0",
    "kind": "ipv4", "max": 8, "ttl": 60}}})");
  auto specs = f::ParseTableSpecs(dir_.string());
  ASSERT_TRUE(specs.has_value()) << specs.error().message;
  EXPECT_TRUE((*specs)[0].learned);
}

TEST_F(ManifestTest, AValueThisDaemonDoesNotKnowIsRefused) {
  Write(R"({"tables": {"c": {"id": 0, "map": "fwl_tbl_0", "kind": "cidr4",
    "value": "u64", "max": 8, "source": "/c"}}})");
  auto specs = f::ParseTableSpecs(dir_.string());
  ASSERT_FALSE(specs.has_value());
  EXPECT_NE(specs.error().message.find("value = ident"), std::string::npos);
}

TEST_F(ManifestTest, AValueOnASelectorIsRefused) {
  Write(R"({"tables": {"s": {"id": 0, "map": "fwl_tbl_0", "kind": "ident",
    "value": "ident", "max": 8, "source": "/s"}}})");
  EXPECT_FALSE(f::ParseTableSpecs(dir_.string()).has_value());
}

// --- The file ------------------------------------------------------------

class RowFileTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f_idfile_" + std::to_string(::getpid()));
    fs::remove_all(dir_);
    fs::create_directories(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }
  auto WithFile(TableSpec spec, const std::string& body) -> TableSpec {
    spec.source = (dir_ / "t.txt").string();
    std::ofstream(spec.source) << body;
    return spec;
  }
  fs::path dir_;
};

TEST_F(RowFileTest, AValueFileIsAKeyAndAnIdentityPerLine) {
  auto spec = WithFile(Spec(TableKeyShape::kPrefix, false, true),
                       "# ipcache\n10.0.1.5/32 1234\n"
                       "10.0.0.0/16 7   # the namespace\n\n"
                       "10.0.1.5/32 1234\n");
  auto rows = f::ReadTableRows(spec);
  ASSERT_TRUE(rows.has_value()) << rows.error().message;
  ASSERT_EQ(rows->size(), 2u);
  std::set<std::string> got;
  for (const auto& r : *rows) got.insert(f::FormatTableRow(spec, r));
  EXPECT_EQ(got, (std::set<std::string>{"10.0.1.5/32=1234",
                                        "10.0.0.0/16=7"}));
}

TEST_F(RowFileTest, OneKeyGivenTwoIdentitiesIsRefusedNamingBothLines) {
  auto spec = WithFile(Spec(TableKeyShape::kPrefix, false, true),
                       "10.0.1.5/32 1234\n10.0.1.5/32 999\n");
  auto rows = f::ReadTableRows(spec);
  ASSERT_FALSE(rows.has_value());
  EXPECT_EQ(rows.error().code, f::BpfError::kFeedUnavailable);
  EXPECT_NE(rows.error().message.find(":2:"), std::string::npos);
  EXPECT_NE(rows.error().message.find("line 1"), std::string::npos);
}

TEST_F(RowFileTest, ASelectorFileIsOneIdentityPerLine) {
  auto spec = WithFile(Spec(TableKeyShape::kIdent), "0\n1234\n0x10\n");
  auto rows = f::ReadTableRows(spec);
  ASSERT_TRUE(rows.has_value()) << rows.error().message;
  EXPECT_EQ(rows->size(), 3u);
}

TEST_F(RowFileTest, AnIdentityOfZeroInAValueFileIsRefused) {
  auto spec = WithFile(Spec(TableKeyShape::kPrefix, false, true),
                       "10.0.1.5/32 0\n");
  EXPECT_FALSE(f::ReadTableRows(spec).has_value());
}

// --- The write path ------------------------------------------------------

class ValueWriteTest : public ::testing::Test {
 protected:
  void SetUp() override {
    scratch_ = fs::temp_directory_path() /
               ("f_idwrite_" + std::to_string(::getpid()) + "_" +
                ::testing::UnitTest::GetInstance()
                    ->current_test_info()
                    ->name());
    fs::remove_all(scratch_);
    fs::create_directories(scratch_);
    store_.now = [] { return int64_t{1700000000}; };
    store_.persist = [this](const std::string& p, const std::string& h,
                            const std::vector<std::string>& l) {
      persisted_.push_back(fs::path(p).stem().string());
      if (fail_persist_ == fs::path(p).stem().string()) {
        return std::optional<std::string>("Read-only file system");
      }
      return f::WriteTableFile(p, h, l);
    };
    g_log = &log_;
    Add("ipcache", TableKeyShape::kPrefix, true, 4);
    Add("sel", TableKeyShape::kIdent, false, 4);
  }

  void TearDown() override {
    g_log = nullptr;
    fs::remove_all(scratch_);
  }

  auto Add(const std::string& name, TableKeyShape shape, bool valued,
           uint32_t max) -> FakeMap* {
    LiveTable t;
    t.spec = Spec(shape, false, valued);
    t.spec.name = name;
    t.spec.map_name = "fwl_tbl_" + std::to_string(store_.tables.size());
    t.spec.max_entries = max;
    t.spec.source = (scratch_ / (name + ".txt")).string();
    t.spec.writable = true;
    auto fake = std::make_unique<FakeMap>(name, t.spec);
    auto* raw = fake.get();
    t.map = std::move(fake);
    store_.tables.emplace(name, std::move(t));
    fakes_[name] = raw;
    return raw;
  }

  auto Lines(const std::string& name) -> std::vector<std::string> {
    std::ifstream in(scratch_ / (name + ".txt"));
    std::vector<std::string> out;
    std::string line;
    while (std::getline(in, line)) {
      if (!line.empty() && line[0] != '#') out.push_back(line);
    }
    return out;
  }

  auto Seed(const std::string& name, std::vector<std::string> entries)
      -> void {
    auto r = f::TableAdd(store_, Req(name, std::move(entries)));
    ASSERT_FALSE(r.contains("error")) << r.dump();
  }

  auto Value(const std::string& name, const std::string& key)
      -> std::optional<uint32_t> {
    const auto& t = store_.tables.at(name);
    auto k = f::ParseTableKey(key, t.spec);
    if (!k) return std::nullopt;
    auto& v = fakes_[name]->values;
    if (!v.contains(*k)) return std::nullopt;
    return v.at(*k);
  }

  fs::path scratch_;
  TableStore store_;
  std::map<std::string, FakeMap*> fakes_;
  std::vector<std::string> log_;
  std::vector<std::string> persisted_;
  std::string fail_persist_;
};

TEST_F(ValueWriteTest, AnAddWritesTheIdentityToTheMapAndTheFile) {
  auto r = f::TableAdd(store_, Req("ipcache", {"10.0.1.5=1234"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["added"], 1);
  EXPECT_EQ(r["updated"], 0);
  EXPECT_EQ(r["added_entries"][0], "10.0.1.5/32=1234");
  EXPECT_EQ(Value("ipcache", "10.0.1.5"), 1234u);
  EXPECT_EQ(Lines("ipcache"), (std::vector<std::string>{"10.0.1.5/32 1234"}));
  // And the loader reads the daemon's file back as the same table.
  auto rows = f::ReadTableRows(store_.tables.at("ipcache").spec);
  ASSERT_TRUE(rows.has_value()) << rows.error().message;
  ASSERT_EQ(rows->size(), 1u);
  EXPECT_EQ((*rows)[0].value, 1234u);
}

TEST_F(ValueWriteTest, ANewIdentityIsAnUpdateInPlaceNotADeleteAndAnAdd) {
  // The pod-churn case. A delete followed by an add would leave the
  // address reading as world -- identity 0 -- between the two, and a
  // policy that allows the frontend would drop it for that instant.
  Seed("ipcache", {"10.0.1.5=1234"});
  fakes_["ipcache"]->ops.clear();
  auto r = f::TableAdd(store_, Req("ipcache", {"10.0.1.5/32=999"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["added"], 0);
  EXPECT_EQ(r["updated"], 1);
  EXPECT_EQ(r["removed"], 0);
  EXPECT_EQ(r["updated_entries"][0], "10.0.1.5/32=999 (was 1234)");
  EXPECT_EQ(fakes_["ipcache"]->ops,
            (std::vector<std::string>{"~10.0.1.5/32=999"}));
  EXPECT_EQ(Value("ipcache", "10.0.1.5"), 999u);
  EXPECT_EQ(Lines("ipcache"), (std::vector<std::string>{"10.0.1.5/32 999"}));
}

TEST_F(ValueWriteTest, AnUpdateTakesNoRoomSoAFullTableCanStillRelabel) {
  Seed("ipcache", {"10.0.0.1=1", "10.0.0.2=2", "10.0.0.3=3", "10.0.0.4=4"});
  auto r = f::TableAdd(store_, Req("ipcache", {"10.0.0.4=40"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["updated"], 1);
  auto full = f::TableAdd(store_, Req("ipcache", {"10.0.0.5=5"}));
  ASSERT_TRUE(full.contains("error"));
  EXPECT_NE(full["error"].get<std::string>().find("holds 4 of its 4"),
            std::string::npos);
}

TEST_F(ValueWriteTest, TheSameIdentityAgainChangesNothing) {
  Seed("ipcache", {"10.0.1.5=1234"});
  fakes_["ipcache"]->ops.clear();
  auto r = f::TableAdd(store_, Req("ipcache", {"10.0.1.5 1234"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["unchanged"], 1);
  EXPECT_TRUE(fakes_["ipcache"]->ops.empty());
  EXPECT_EQ(store_.tables.at("ipcache").writes_since_load, 1u);
}

TEST_F(ValueWriteTest, OneKeyTwiceWithTwoIdentitiesInOneRequestIsRefused) {
  auto r = f::TableAdd(store_, Req("ipcache", {"10.0.1.5=1", "10.0.1.5=2"}));
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_TRUE(fakes_["ipcache"]->ops.empty());
}

TEST_F(ValueWriteTest, AKernelRefusalOfAnUpdatePutsTheOldIdentityBack) {
  Seed("ipcache", {"10.0.1.5=1234", "10.0.1.6=1235"});
  auto* fake = fakes_["ipcache"];
  fake->fail_at = fake->writes + 1;
  auto r = f::TableAdd(store_, Req("ipcache", {"10.0.1.5=7", "10.0.1.6=8"}));
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_EQ(Value("ipcache", "10.0.1.5"), 1234u);
  EXPECT_EQ(Value("ipcache", "10.0.1.6"), 1235u);
  auto lines = Lines("ipcache");
  std::sort(lines.begin(), lines.end());
  EXPECT_EQ(lines, (std::vector<std::string>{"10.0.1.5/32 1234",
                                             "10.0.1.6/32 1235"}));
}

TEST_F(ValueWriteTest, DelNamesKeysAndRefusesAValue) {
  Seed("ipcache", {"10.0.1.5=1234"});
  auto bad = f::TableDel(store_, Req("ipcache", {"10.0.1.5=1234"}));
  ASSERT_TRUE(bad.contains("error")) << bad.dump();
  EXPECT_NE(bad["error"].get<std::string>().find("names the keys"),
            std::string::npos);
  auto r = f::TableDel(store_, Req("ipcache", {"10.0.1.5/32", "10.9.9.9"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["removed"], 1);
  EXPECT_EQ(r["removed_entries"][0], "10.0.1.5/32=1234");
  EXPECT_EQ(r["not_present"], 1);
  EXPECT_EQ(Value("ipcache", "10.0.1.5"), std::nullopt);
}

TEST_F(ValueWriteTest, ReplaceRelabelsInPlaceAndRemovesWhatLeft) {
  Seed("ipcache", {"10.0.0.1=1", "10.0.0.2=2"});
  fakes_["ipcache"]->ops.clear();
  auto r = f::TableReplace(store_,
                           Req("ipcache", {"10.0.0.1=10", "10.0.0.3=3"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["added"], 1);
  EXPECT_EQ(r["updated"], 1);
  EXPECT_EQ(r["removed"], 1);
  EXPECT_EQ(fakes_["ipcache"]->ops,
            (std::vector<std::string>{"+10.0.0.3/32=3", "~10.0.0.1/32=10",
                                      "-10.0.0.2/32"}));
}

TEST_F(ValueWriteTest, ASelectorTakesIdentitiesAndMayHoldWorld) {
  auto r = f::TableAdd(store_, Req("sel", {"1234", "0"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["added"], 2);
  auto lines = Lines("sel");
  std::sort(lines.begin(), lines.end());
  EXPECT_EQ(lines, (std::vector<std::string>{"0", "1234"}));
  auto bad = f::TableAdd(store_, Req("sel", {"10.0.0.1"}));
  ASSERT_TRUE(bad.contains("error"));
  EXPECT_NE(bad["error"].get<std::string>().find("kind = ident"),
            std::string::npos);
  auto list = f::TableList(store_, "sel");
  EXPECT_EQ(list["kind"], "ident");
  EXPECT_EQ(list["entries"], (json{"0", "1234"}));
  auto cache = f::TableList(store_, "ipcache");
  EXPECT_EQ(cache["value"], "ident");
}

// --- Batches -------------------------------------------------------------

TEST_F(ValueWriteTest, ABatchWritesEachFileOnceAndTheMapsInOpOrder) {
  // A new identity, its selector membership, and the pod relabelled
  // onto it: the selector op comes first, so the datapath never reads
  // an identity no selector knows yet.
  Seed("ipcache", {"10.0.1.5=1234"});
  log_.clear();
  persisted_.clear();
  auto r = f::TableBatch(store_, {Op("add", "sel", {"5000"}),
                                  Op("add", "ipcache", {"10.0.1.5=5000"}),
                                  Op("add", "ipcache", {"10.0.1.6=5000"}),
                                  Op("add", "sel", {"5001"})});
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["ops"], 4);
  EXPECT_EQ(persisted_, (std::vector<std::string>{"sel", "ipcache"}));
  EXPECT_EQ(log_, (std::vector<std::string>{
                      "sel+5000", "sel+5001", "ipcache+10.0.1.6/32=5000",
                      "ipcache~10.0.1.5/32=5000"}));
  ASSERT_EQ(r["tables"].size(), 2u);
  EXPECT_EQ(r["tables"][0]["table"], "sel");
  EXPECT_EQ(r["tables"][1]["updated"], 1);
  EXPECT_EQ(store_.tables.at("ipcache").last_op, "batch");
}

TEST_F(ValueWriteTest, LaterOpsInABatchSeeEarlierOnes) {
  auto r = f::TableBatch(store_, {Op("add", "sel", {"1", "2"}),
                                  Op("del", "sel", {"1"}),
                                  Op("add", "sel", {"3"})});
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(Lines("sel"), (std::vector<std::string>{"2", "3"}));
}

TEST_F(ValueWriteTest, OneBadOpRefusesTheWholeBatch) {
  auto r = f::TableBatch(store_, {Op("add", "sel", {"5000"}),
                                  Op("add", "ipcache", {"10.0.1.5=0"})});
  ASSERT_TRUE(r.contains("error")) << r.dump();
  const auto msg = r["error"].get<std::string>();
  EXPECT_NE(msg.find("op 2"), std::string::npos) << msg;
  EXPECT_NE(msg.find("Nothing in the batch"), std::string::npos) << msg;
  EXPECT_TRUE(fakes_["sel"]->ops.empty());
  EXPECT_TRUE(persisted_.empty());
}

TEST_F(ValueWriteTest, ABatchIsCheckedAgainstCapacityAsItWouldEnd) {
  auto r = f::TableBatch(store_, {Op("add", "sel", {"1", "2", "3", "4"}),
                                  Op("add", "sel", {"5"})});
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_TRUE(fakes_["sel"]->ops.empty());
  // Room made by an earlier op in the same batch counts.
  Seed("sel", {"1", "2", "3", "4"});
  auto ok = f::TableBatch(store_, {Op("del", "sel", {"1"}),
                                   Op("add", "sel", {"5"})});
  EXPECT_FALSE(ok.contains("error")) << ok.dump();
}

TEST_F(ValueWriteTest, AFileThatCannotBeWrittenRestoresTheOnesThatWere) {
  Seed("sel", {"1"});
  Seed("ipcache", {"10.0.0.1=1"});
  fail_persist_ = "ipcache";
  fakes_["sel"]->ops.clear();
  auto r = f::TableBatch(store_, {Op("add", "sel", {"2"}),
                                  Op("add", "ipcache", {"10.0.0.2=2"})});
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_TRUE(fakes_["sel"]->ops.empty());
  EXPECT_EQ(Lines("sel"), (std::vector<std::string>{"1"}));
}

TEST_F(ValueWriteTest, AKernelRefusalUndoesTheTablesAlreadyChanged) {
  Seed("sel", {"1"});
  Seed("ipcache", {"10.0.0.1=1"});
  fakes_["ipcache"]->fail_at = fakes_["ipcache"]->writes;
  auto r = f::TableBatch(store_, {Op("add", "sel", {"2"}),
                                  Op("add", "ipcache", {"10.0.0.1=2"})});
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_NE(r["error"].get<std::string>().find("undone"), std::string::npos);
  EXPECT_EQ(fakes_["sel"]->values.size(), 1u);
  EXPECT_EQ(store_.tables.at("sel").entries.size(), 1u);
  EXPECT_EQ(Value("ipcache", "10.0.0.1"), 1u);
  EXPECT_EQ(Lines("sel"), (std::vector<std::string>{"1"}));
  EXPECT_EQ(Lines("ipcache"), (std::vector<std::string>{"10.0.0.1/32 1"}));
}

TEST_F(ValueWriteTest, ABatchReplaceKeepsTheFloor) {
  Seed("sel", {"1"});
  auto r = f::TableBatch(store_, {Op("replace", "sel", {})});
  ASSERT_TRUE(r.contains("error")) << r.dump();
  auto forced = f::TableBatch(store_, {Op("replace", "sel", {}, true)});
  EXPECT_FALSE(forced.contains("error")) << forced.dump();
}

TEST(ParseTableBatch, DecodesAndRefusesWhatItCannotRead) {
  auto ok = f::ParseTableBatch(
      R"({"ops":[{"op":"add","table":"sel","entries":["1"]},)"
      R"({"op":"replace","table":"sel","force":true}]})");
  ASSERT_TRUE(ok.has_value()) << ok.error();
  ASSERT_EQ(ok->size(), 2u);
  EXPECT_TRUE((*ok)[1].req.force);
  EXPECT_FALSE(f::ParseTableBatch("nope"));
  EXPECT_FALSE(f::ParseTableBatch(R"({"ops":{}})"));
  EXPECT_FALSE(f::ParseTableBatch(R"({"ops":[{"table":"t"}]})"));
  EXPECT_FALSE(
      f::ParseTableBatch(R"({"ops":[{"op":"reload","table":"t"}]})"));
  EXPECT_FALSE(f::ParseTableBatch(R"({"ops":[{"op":"add","table":"t"}]})"));
}

TEST(TableControl, TheBatchOpcodeDispatches) {
  f::Engine e;
  LiveTable t;
  t.spec = Spec(TableKeyShape::kIdent);
  t.spec.name = "sel";
  t.spec.map_name = "fwl_tbl_0";
  t.spec.writable = true;
  t.spec.source = (fs::temp_directory_path() /
                   ("f_idctl_" + std::to_string(::getpid()) + ".txt"))
                      .string();
  auto fake = std::make_unique<FakeMap>("sel", t.spec);
  auto* raw = fake.get();
  t.map = std::move(fake);
  e.tables.tables.emplace("sel", std::move(t));
  auto ask = [&](const std::string& payload) {
    std::string req(1, static_cast<char>(f::Cmd::kTableBatch));
    req += payload;
    return json::parse(f::HandleControlRequest(e, req));
  };
  auto r = ask(R"({"ops":[{"op":"add","table":"sel","entries":["7"]}]})");
  EXPECT_EQ(r["ok"], true) << r.dump();
  EXPECT_EQ(raw->values.size(), 1u);
  EXPECT_TRUE(ask("not json").contains("error"));
  fs::remove(e.tables.tables.at("sel").spec.source);
}

// --- Against real maps (CAP_BPF) -----------------------------------------

class RealMapTest : public ::testing::Test {
 protected:
  void TearDown() override {
    for (int fd : fds_) ::close(fd);
    for (const auto& p : files_) fs::remove(p);
  }

  auto Make(bpf_map_type type, uint32_t key, uint32_t value, uint32_t max)
      -> int {
    LIBBPF_OPTS(bpf_map_create_opts, opts,
                .map_flags = type == BPF_MAP_TYPE_LPM_TRIE
                                 ? static_cast<uint32_t>(BPF_F_NO_PREALLOC)
                                 : 0u);
    int fd = bpf_map_create(type, "fwl_tbl_t", key, value, max, &opts);
    if (fd >= 0) fds_.push_back(fd);
    return fd;
  }

  auto Source() -> std::string {
    auto p = (fs::temp_directory_path() /
              ("f_idreal_" + std::to_string(::getpid()) + "_" +
               std::to_string(files_.size()) + ".txt"))
                 .string();
    files_.push_back(p);
    return p;
  }

  std::vector<int> fds_;
  std::vector<std::string> files_;
};

TEST_F(RealMapTest, AnIpcacheTrieAnswersTheLongestPrefixsIdentity) {
  int fd = Make(BPF_MAP_TYPE_LPM_TRIE, 8, 4, 16);
  if (fd < 0) GTEST_SKIP() << "bpf_map_create failed (needs CAP_BPF)";
  auto spec = Spec(TableKeyShape::kPrefix, false, true);
  spec.name = "ipcache";
  spec.map_name = "fwl_tbl_t";
  spec.source = Source();
  spec.writable = true;
  auto store = f::BuildTableStore({spec}, {}, {{"fwl_tbl_t", fd}}, 0);
  ASSERT_FALSE(f::TableAdd(store, Req("ipcache", {"10.0.0.0/16=100",
                                                  "10.0.5.0/24=200"}))
                   .contains("error"));
  // What the datapath asks: the value under the longest covering
  // prefix of one address.
  auto ident = [&](const char* addr) -> std::optional<uint32_t> {
    uint8_t key[8] = {};
    uint32_t len = 32;
    std::memcpy(key, &len, 4);
    inet_pton(AF_INET, addr, key + 4);
    uint32_t v = 0;
    if (bpf_map_lookup_elem(fd, key, &v) != 0) return std::nullopt;
    return v;
  };
  EXPECT_EQ(ident("10.0.6.7"), 100u);
  EXPECT_EQ(ident("10.0.5.7"), 200u);
  EXPECT_EQ(ident("192.0.2.1"), std::nullopt);
  // Relabel the /24 in place.
  auto r = f::TableAdd(store, Req("ipcache", {"10.0.5.0/24=300"}));
  ASSERT_FALSE(r.contains("error")) << r.dump();
  EXPECT_EQ(r["updated"], 1);
  EXPECT_EQ(ident("10.0.5.7"), 300u);
  // A fresh store over the same map reads the identities back.
  auto again = f::BuildTableStore({spec}, {}, {{"fwl_tbl_t", fd}}, 0);
  auto list = f::TableList(again, "ipcache");
  EXPECT_EQ(list["entries"], (json{"10.0.0.0/16=100", "10.0.5.0/24=300"}));
}

TEST_F(RealMapTest, TheLoadersSyncUpdatesAnIdentityInPlace) {
  int fd = Make(BPF_MAP_TYPE_LPM_TRIE, 8, 4, 16);
  if (fd < 0) GTEST_SKIP() << "bpf_map_create failed (needs CAP_BPF)";
  auto spec = Spec(TableKeyShape::kPrefix, false, true);
  auto row = [&](const char* text) { return *f::ParseTableRow(text, spec); };
  auto first = f::SyncTableMap(fd, spec, {row("10.0.1.5=1"),
                                          row("10.0.1.6=2")});
  ASSERT_TRUE(first.has_value()) << first.error().message;
  EXPECT_EQ(first->added, 2u);
  auto second = f::SyncTableMap(fd, spec, {row("10.0.1.5=1"),
                                           row("10.0.1.6=3")});
  ASSERT_TRUE(second.has_value()) << second.error().message;
  EXPECT_EQ(second->added, 0u);
  EXPECT_EQ(second->updated, 1u);
  EXPECT_EQ(second->removed, 0u);
  EXPECT_EQ(second->unchanged, 1u);
}

TEST_F(RealMapTest, ASelectorHashTakesIdentityKeys) {
  int fd = Make(BPF_MAP_TYPE_HASH, 4, 1, 4);
  if (fd < 0) GTEST_SKIP() << "bpf_map_create failed (needs CAP_BPF)";
  auto spec = Spec(TableKeyShape::kIdent);
  spec.name = "sel";
  spec.map_name = "fwl_tbl_t";
  spec.max_entries = 4;
  spec.source = Source();
  spec.writable = true;
  auto store = f::BuildTableStore({spec}, {}, {{"fwl_tbl_t", fd}}, 0);
  ASSERT_FALSE(f::TableAdd(store, Req("sel", {"1234", "0"}))
                   .contains("error"));
  auto member = [&](uint32_t id) {
    uint8_t v = 0;
    return bpf_map_lookup_elem(fd, &id, &v) == 0 && v == 1;
  };
  EXPECT_TRUE(member(1234));
  EXPECT_TRUE(member(0));
  EXPECT_FALSE(member(1235));
  ASSERT_FALSE(f::TableDel(store, Req("sel", {"1234"})).contains("error"));
  EXPECT_FALSE(member(1234));
}

}  // namespace
