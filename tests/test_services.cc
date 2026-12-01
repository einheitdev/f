/// @file test_services.cc
/// @brief Services: the selection table fd derives (f/services.h), the
/// `service` and `backend` table kinds, and the backend table keeping
/// the selection map in step through the write path.
///
/// The golden vectors are the ones fwl/tests/unit/test_services.py pins
/// against fwl/fwl/service_lb.py: the program is filled by this C++ and
/// read by the oracles through the Python, so the two must agree to the
/// bit. The last group runs a real selection map and skips without
/// CAP_BPF.

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <unistd.h>

#include <bpf/bpf.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <random>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/services.h"
#include "f/tables.h"

namespace {

using f::SvcBackend;
using f::TableKey;
using f::TableSpec;
using json = nlohmann::json;
namespace fs = std::filesystem;

auto Ip(const char* text) -> uint32_t {
  uint32_t n = 0;
  EXPECT_EQ(inet_pton(AF_INET, text, &n), 1) << text;
  return ntohl(n);
}

auto Three() -> std::vector<SvcBackend> {
  return {{Ip("10.244.0.20"), 8080}, {Ip("10.244.0.21"), 8080},
          {Ip("10.244.0.22"), 8080}};
}

// --- The definition, held to the Python's numbers ---------------------

TEST(ServiceSelection, GoldenVectorsMatchServiceLbPy) {
  EXPECT_EQ(f::SvcMix32(0), 0u);
  EXPECT_EQ(f::SvcMix32(1), 0x514E28B7u);
  EXPECT_EQ(f::SvcScore(0, {Ip("10.244.0.20"), 8080}), 0x9439C91Cu);
  EXPECT_EQ(f::SvcFlowHash(Ip("10.244.0.10"), Ip("10.96.0.10"), 40000, 80,
                           6, false),
            0xD58513C6u);
  EXPECT_EQ(
      f::SvcFlowHash(Ip("10.244.0.10"), Ip("10.96.0.10"), 40000, 80, 6,
                     true),
      f::SvcFlowHash(Ip("10.244.0.10"), Ip("10.96.0.10"), 1, 80, 6, true));
  const auto table = f::SvcPopulation(Three(), 7);
  const std::vector<int> want = {21, 21, 20, 22, 21, 21, 21};
  ASSERT_EQ(table.size(), want.size());
  for (size_t i = 0; i < want.size(); ++i) {
    EXPECT_EQ(table[i].ip & 0xFF, static_cast<uint32_t>(want[i])) << i;
  }
}

TEST(ServiceSelection, NoBackendsIsAnEmptyTable) {
  EXPECT_TRUE(f::SvcPopulation({}, 7).empty());
}

TEST(ServiceSelection, TheOrderTheyArriveInDoesNotMatter) {
  auto b = Three();
  auto r = b;
  std::reverse(r.begin(), r.end());
  EXPECT_EQ(f::SvcPopulation(b, 251), f::SvcPopulation(r, 251));
}

TEST(ServiceSelection, RemovingOneMovesOnlyItsSlots) {
  std::mt19937 rng(42);
  for (int round = 0; round < 50; ++round) {
    std::set<SvcBackend> set;
    const size_t n = 2 + rng() % 10;
    while (set.size() < n) {
      set.insert({static_cast<uint32_t>(rng()),
                  static_cast<uint16_t>(1 + rng() % 65535)});
    }
    std::vector<SvcBackend> all(set.begin(), set.end());
    const auto gone = all[rng() % all.size()];
    std::vector<SvcBackend> left;
    for (const auto& b : all) {
      if (b != gone) left.push_back(b);
    }
    const auto before = f::SvcPopulation(all, 251);
    const auto after = f::SvcPopulation(left, 251);
    for (size_t s = 0; s < before.size(); ++s) {
      if (before[s] != gone) {
        EXPECT_EQ(after[s], before[s]) << "round " << round << " slot "
                                       << s;
      } else {
        EXPECT_NE(after[s], gone);
      }
    }
  }
}

TEST(ServiceSelection, TheValueIsTheProgramsLayout) {
  const auto v = f::SvcLbValue({{Ip("10.244.0.20"), 8080}}, 3, 1);
  ASSERT_EQ(v.size(), 8u + 8 * 3);
  EXPECT_EQ(v[0], 1);
  const std::vector<uint8_t> slot = {10, 244, 0, 20, 0x1F, 0x90, 0, 0};
  EXPECT_TRUE(std::equal(slot.begin(), slot.end(), v.begin() + 8));
  // The unfilled slots stay zero, which the program reads as none.
  EXPECT_TRUE(std::all_of(v.begin() + 16, v.end(),
                          [](uint8_t b) { return b == 0; }));
}

// --- The two table kinds ----------------------------------------------

auto Spec(f::TableKeyShape shape, const std::string& name) -> TableSpec {
  TableSpec s;
  s.name = name;
  s.shape = shape;
  s.valued = shape == f::TableKeyShape::kService;
  s.max_entries = 64;
  s.writable = true;
  return s;
}

TEST(ServiceKinds, AFrontendRoundTrips) {
  const auto s = Spec(f::TableKeyShape::kService, "services");
  auto row = f::ParseTableRow("10.96.0.10:53/udp=7", s);
  ASSERT_TRUE(row.has_value()) << row.error();
  const std::vector<uint8_t> key = {10, 96, 0, 10, 0, 53, 17, 0};
  EXPECT_EQ(row->key, key);
  EXPECT_EQ(row->value, 7u);
  EXPECT_EQ(f::FormatTableRow(s, *row), "10.96.0.10:53/udp=7");
  auto line = f::ParseTableRow("10.96.0.10:80/tcp 9+affinity", s);
  ASSERT_TRUE(line.has_value()) << line.error();
  EXPECT_EQ(line->value, 9u | f::kSvcAffinity);
  EXPECT_EQ(f::FormatTableRow(s, *line), "10.96.0.10:80/tcp=9+affinity");
  EXPECT_EQ(f::TableKindName(s), "service");
  EXPECT_EQ(f::TableKeySize(s), 8u);
}

TEST(ServiceKinds, ABackendRoundTrips) {
  const auto s = Spec(f::TableKeyShape::kBackend, "svc_backends");
  auto row = f::ParseTableRow("7/10.244.0.20:8080", s);
  ASSERT_TRUE(row.has_value()) << row.error();
  ASSERT_EQ(row->key.size(), 12u);
  auto [n, b] = f::SvcBackendFromKey(row->key);
  EXPECT_EQ(n, 7u);
  EXPECT_EQ(b, (SvcBackend{Ip("10.244.0.20"), 8080}));
  EXPECT_EQ(f::FormatTableRow(s, *row), "7/10.244.0.20:8080");
  EXPECT_EQ(f::TableKeySize(s), 12u);
}

TEST(ServiceKinds, RefusesWhatTheMapsCannotHold) {
  const auto svc = Spec(f::TableKeyShape::kService, "services");
  const auto be = Spec(f::TableKeyShape::kBackend, "svc_backends");
  for (const char* bad :
       {"10.96.0.10:80/tcp", "10.96.0.10:80/sctp=1", "10.96.0.10/tcp=1",
        "10.96.0.10:0/tcp=1", "10.96.0.10:80/tcp=0",
        "10.96.0.10:80/tcp=16777216", "10.96.0.10:80/tcp=1+sticky",
        "fd00::1:80/tcp=1"}) {
    EXPECT_FALSE(f::ParseTableRow(bad, svc).has_value()) << bad;
  }
  for (const char* bad : {"0/10.244.0.20:80", "7/10.244.0.20:80=1",
                          "7/10.244.0.20", "10.244.0.20:80"}) {
    EXPECT_FALSE(f::ParseTableRow(bad, be).has_value()) << bad;
  }
}

// --- The derivation, through the write path ---------------------------

/// A table map that records what was done to it into a shared log.
class LoggedMap : public f::TableMap {
 public:
  LoggedMap(std::string name, std::vector<std::string>* log)
      : name_(std::move(name)), log_(log) {}
  auto Insert(const TableKey& key, uint32_t value)
      -> std::optional<std::string> override {
    log_->push_back("+" + name_);
    rows_[key] = value;
    return std::nullopt;
  }
  auto Erase(const TableKey& key) -> std::optional<std::string> override {
    log_->push_back("-" + name_);
    rows_.erase(key);
    return std::nullopt;
  }
  auto Read() const
      -> std::expected<std::vector<f::TableRow>, std::string> override {
    std::vector<f::TableRow> out;
    for (const auto& [k, v] : rows_) out.push_back({k, v});
    return out;
  }

 private:
  std::string name_;
  std::vector<std::string>* log_;
  std::map<TableKey, uint32_t> rows_;
};

/// A selection map that keeps each service's backends, decoded.
class FakeLb : public f::SvcLbMap {
 public:
  explicit FakeLb(std::vector<std::string>* log) : log_(log) {}
  auto Write(uint32_t number, const std::vector<uint8_t>& value)
      -> std::optional<std::string> override {
    log_->push_back(std::format("lb={}", number));
    if (fail) return "Cannot allocate memory";
    values[number] = value;
    return std::nullopt;
  }
  auto Erase(uint32_t number) -> std::optional<std::string> override {
    log_->push_back(std::format("lb-{}", number));
    values.erase(number);
    return std::nullopt;
  }
  auto Numbers() const
      -> std::expected<std::set<uint32_t>, std::string> override {
    std::set<uint32_t> out;
    for (const auto& [n, _] : values) out.insert(n);
    return out;
  }
  /// The distinct backends a service's table names.
  auto Backends(uint32_t number) const -> std::set<uint32_t> {
    std::set<uint32_t> out;
    const auto& v = values.at(number);
    for (size_t off = 8; off + 8 <= v.size(); off += 8) {
      uint32_t ip = 0;
      std::memcpy(&ip, v.data() + off, 4);
      if (ip != 0) out.insert(ntohl(ip) & 0xFF);
    }
    return out;
  }
  std::map<uint32_t, std::vector<uint8_t>> values;
  bool fail = false;

 private:
  std::vector<std::string>* log_;
};

class ServiceStoreTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           std::format("f-test-services-{}", ::getpid());
    fs::create_directories(dir_);
    auto svc = Spec(f::TableKeyShape::kService, "services");
    svc.map_name = "fwl_tbl_0";
    svc.source = (dir_ / "services.txt").string();
    svc.backends = "svc_backends";
    svc.slots = 31;
    svc.lb_map = "fwl_svclb_0";
    auto be = Spec(f::TableKeyShape::kBackend, "svc_backends");
    be.map_name = "fwl_tbl_1";
    be.source = (dir_ / "svc_backends.txt").string();
    store_ = f::BuildTableStore(
        {svc, be}, {},
        {{"fwl_tbl_0", 10}, {"fwl_tbl_1", 11}, {"fwl_svclb_0", 12}}, 1000,
        [this](int fd) -> std::unique_ptr<f::TableMap> {
          return std::make_unique<LoggedMap>(fd == 10 ? "svc" : "be",
                                             &log_);
        },
        [this](int) -> std::unique_ptr<f::SvcLbMap> {
          auto lb = std::make_unique<FakeLb>(&log_);
          lb_ = lb.get();
          return lb;
        });
  }
  void TearDown() override { fs::remove_all(dir_); }

  static auto Req(const std::string& table, std::vector<std::string> e)
      -> f::TableRequest {
    f::TableRequest r;
    r.table = table;
    r.entries = std::move(e);
    return r;
  }

  fs::path dir_;
  f::TableStore store_;
  std::vector<std::string> log_;
  FakeLb* lb_ = nullptr;
};

TEST_F(ServiceStoreTest, AddingBackendsWritesTheirServicesSelection) {
  ASSERT_NE(lb_, nullptr);
  auto j = f::TableAdd(store_, Req("svc_backends", {"7/10.244.0.20:8080",
                                                    "7/10.244.0.21:8080",
                                                    "8/10.244.0.30:53"}));
  ASSERT_FALSE(j.contains("error")) << j.dump();
  ASSERT_TRUE(lb_->values.contains(7));
  ASSERT_TRUE(lb_->values.contains(8));
  EXPECT_EQ(lb_->Backends(7), (std::set<uint32_t>{20, 21}));
  EXPECT_EQ(lb_->Backends(8), (std::set<uint32_t>{30}));
  uint32_t count = 0;
  std::memcpy(&count, lb_->values.at(7).data(), 4);
  EXPECT_EQ(count, 2u);
  EXPECT_EQ(lb_->values.at(7).size(), 8u + 8 * 31);
}

TEST_F(ServiceStoreTest, OnlyTheTouchedServiceIsRewritten) {
  f::TableAdd(store_, Req("svc_backends",
                          {"7/10.244.0.20:8080", "8/10.244.0.30:53"}));
  log_.clear();
  f::TableAdd(store_, Req("svc_backends", {"7/10.244.0.21:8080"}));
  EXPECT_EQ(std::count(log_.begin(), log_.end(), "lb=7"), 1);
  EXPECT_EQ(std::count(log_.begin(), log_.end(), "lb=8"), 0);
}

TEST_F(ServiceStoreTest, TheLastBackendLeavingRemovesTheSelection) {
  f::TableAdd(store_, Req("svc_backends", {"7/10.244.0.20:8080"}));
  ASSERT_TRUE(lb_->values.contains(7));
  auto j = f::TableDel(store_, Req("svc_backends", {"7/10.244.0.20:8080"}));
  ASSERT_FALSE(j.contains("error")) << j.dump();
  EXPECT_FALSE(lb_->values.contains(7));
}

TEST_F(ServiceStoreTest, ABatchSelectsBeforeTheFrontendAppears) {
  // The agent's order for a new Service: backends, then the frontend.
  // The selection is written inside the backend table's change, so no
  // packet can find the frontend with no selection behind it.
  auto ops = f::ParseTableBatch(json{
      {"ops",
       {{{"op", "add"},
         {"table", "svc_backends"},
         {"entries", {"7/10.244.0.20:8080"}}},
        {{"op", "add"},
         {"table", "services"},
         {"entries", {"10.96.0.10:80/tcp=7"}}}}}}.dump());
  ASSERT_TRUE(ops.has_value()) << ops.error();
  auto j = f::TableBatch(store_, *ops);
  ASSERT_FALSE(j.contains("error")) << j.dump();
  const std::vector<std::string> want = {"+be", "lb=7", "+svc"};
  EXPECT_EQ(log_, want);
}

TEST_F(ServiceStoreTest, TheFilesHoldTheCanonicalSpelling) {
  f::TableAdd(store_, Req("services", {"10.96.0.10:80/tcp 7+affinity"}));
  std::ifstream in(dir_ / "services.txt");
  std::string body((std::istreambuf_iterator<char>(in)), {});
  EXPECT_NE(body.find("\n10.96.0.10:80/tcp 7+affinity\n"),
            std::string::npos)
      << body;
  auto list = f::TableList(store_, "services");
  EXPECT_EQ(list["value"], "service");
  EXPECT_EQ(list["backends"], "svc_backends");
  EXPECT_EQ(list["entries"][0], "10.96.0.10:80/tcp=7+affinity");
}

TEST_F(ServiceStoreTest, AFailedSelectionWriteDoesNotFailTheTableWrite) {
  // The table write is durable (file first); the selection is derived
  // and is rewritten at the next load whatever happens here.
  lb_->fail = true;
  auto j = f::TableAdd(store_, Req("svc_backends", {"7/10.244.0.20:8080"}));
  EXPECT_FALSE(j.contains("error")) << j.dump();
  EXPECT_FALSE(lb_->values.contains(7));
}

// --- IPv6: `service6` / `backend6`, and the IPv6 selection ------------

auto Ip6(const char* text) -> std::array<uint32_t, 4> {
  uint8_t raw[16] = {};
  EXPECT_EQ(inet_pton(AF_INET6, text, raw), 1) << text;
  std::array<uint32_t, 4> out{};
  for (size_t w = 0; w < 4; ++w) {
    uint32_t be = 0;
    std::memcpy(&be, raw + 4 * w, 4);
    out[w] = ntohl(be);
  }
  return out;
}

auto Spec6(f::TableKeyShape shape, const std::string& name) -> TableSpec {
  auto s = Spec(shape, name);
  s.v6 = true;
  return s;
}

TEST(ServiceKinds, AFrontendMayCarryOrigins) {
  const auto s = Spec(f::TableKeyShape::kService, "services");
  auto row = f::ParseTableRow("192.0.2.80:80/tcp=7+origins", s);
  ASSERT_TRUE(row.has_value()) << row.error();
  EXPECT_EQ(row->value, 7u | f::kSvcOrigins);
  EXPECT_EQ(f::FormatTableRow(s, *row), "192.0.2.80:80/tcp=7+origins");
  // Either order; one canonical spelling.
  auto both = f::ParseTableRow("192.0.2.80:80/tcp=7+origins+affinity", s);
  ASSERT_TRUE(both.has_value()) << both.error();
  EXPECT_EQ(both->value, 7u | f::kSvcOrigins | f::kSvcAffinity);
  EXPECT_EQ(f::FormatTableRow(s, *both),
            "192.0.2.80:80/tcp=7+affinity+origins");
  EXPECT_FALSE(f::ParseTableRow("192.0.2.80:80/tcp=7+origins+origins", s)
                   .has_value());
  EXPECT_FALSE(
      f::ParseTableRow("192.0.2.80:80/tcp=7+local", s).has_value());
}

auto OriginSpec(bool v6) -> TableSpec {
  auto s = Spec(f::TableKeyShape::kOrigin, v6 ? "svc_origins6" :
                                                "svc_origins");
  s.valued = true;
  s.v6 = v6;
  return s;
}

TEST(OriginKinds, OriginKeyLayout) {
  // fwl/tests/unit/test_origins.py pins the same bytes: the prefix
  // length counts the number's 32 bits, the number is host order and
  // the address network order, its host bits cleared.
  const auto s = OriginSpec(false);
  auto row = f::ParseTableRow("7/203.0.113.9/24=9", s);
  ASSERT_TRUE(row.has_value()) << row.error();
  const std::vector<uint8_t> key = {56, 0, 0, 0, 7, 0, 0, 0,
                                    203, 0, 113, 0};
  EXPECT_EQ(row->key, key);
  EXPECT_EQ(row->value, 9u);
  EXPECT_EQ(f::FormatTableRow(s, *row), "7/203.0.113.0/24=9");
  EXPECT_EQ(f::TableKindName(s), "origin");
  EXPECT_EQ(f::TableKeySize(s), 12u);
  // A line of the table's file, and a bare address as one host.
  auto line = f::ParseTableRow("8/10.0.0.1 8", s);
  ASSERT_TRUE(line.has_value()) << line.error();
  EXPECT_EQ(f::FormatTableRow(s, *line), "8/10.0.0.1/32=8");
}

TEST(OriginKinds, HostBitsSetByAnotherWriterAreOneNode) {
  // A key read back with host bits set is the same trie node as its
  // canonical spelling, and keeps its number.
  const auto s = OriginSpec(false);
  const TableKey raw = {56, 0, 0, 0, 7, 0, 0, 0, 203, 0, 113, 9};
  const TableKey canonical = {56, 0, 0, 0, 7, 0, 0, 0, 203, 0, 113, 0};
  EXPECT_EQ(f::CanonicalTableKey(s, raw), canonical);
}

TEST(OriginKinds, AnOrigin6RoundTrips) {
  const auto s = OriginSpec(true);
  auto row = f::ParseTableRow("12/fd00:244::/56=13", s);
  ASSERT_TRUE(row.has_value()) << row.error();
  ASSERT_EQ(row->key.size(), 24u);
  EXPECT_EQ(row->key[0], 32 + 56);
  EXPECT_EQ(row->key[4], 12);
  EXPECT_EQ(row->key[8], 0xfd);
  EXPECT_EQ(row->key[11], 0x44);
  EXPECT_EQ(row->value, 13u);
  EXPECT_EQ(f::FormatTableRow(s, *row), "12/fd00:244::/56=13");
  EXPECT_EQ(f::TableKindName(s), "origin6");
  EXPECT_EQ(f::TableKeySize(s), 24u);
}

TEST(OriginKinds, RefusesWhatTheTrieCannotHold) {
  const auto s = OriginSpec(false);
  for (const char* bad :
       {"7/10.0.0.0/8", "0/10.0.0.0/8=7", "7/10.0.0.0/8=0",
        "7/10.0.0.0/8=16777216", "7/fd00::/8=7", "10.0.0.0/8=7",
        "7/10.0.0.0/33=7"}) {
    EXPECT_FALSE(f::ParseTableRow(bad, s).has_value()) << bad;
  }
  EXPECT_FALSE(f::ParseTableRow("7/10.0.0.0/8=7", OriginSpec(true))
                   .has_value());
}

auto AffinitySpec() -> TableSpec {
  auto s = Spec(f::TableKeyShape::kAffinity, "svc_affinity");
  s.valued = true;
  return s;
}

TEST(AffinityKinds, AffinityKeyLayout) {
  // fwl/tests/unit/test_affinity.py pins the same bytes: the key is the
  // service number and the value the timeout in seconds, both host
  // order.
  const auto s = AffinitySpec();
  auto row = f::ParseTableRow("7=10800", s);
  ASSERT_TRUE(row.has_value()) << row.error();
  const std::vector<uint8_t> key = {7, 0, 0, 0};
  EXPECT_EQ(row->key, key);
  EXPECT_EQ(row->value, 10800u);
  EXPECT_EQ(f::FormatTableRow(s, *row), "7=10800");
  EXPECT_EQ(f::TableKindName(s), "affinity");
  EXPECT_EQ(f::TableValueName(s), "seconds");
  EXPECT_EQ(f::TableKeySize(s), 4u);
  // A line of the table's file.
  auto line = f::ParseTableRow("8 30", s);
  ASSERT_TRUE(line.has_value()) << line.error();
  EXPECT_EQ(f::FormatTableRow(s, *line), "8=30");
  // A key alone, as `table del` names one.
  auto key8 = f::ParseTableKey("8", s);
  ASSERT_TRUE(key8.has_value()) << key8.error();
  EXPECT_EQ(*key8, line->key);
}

TEST(AffinityKinds, RefusesWhatIsNoTimeout) {
  const auto s = AffinitySpec();
  // No value, number 0 or past 24 bits, 0 seconds, more than a day.
  for (const char* bad :
       {"7", "0=30", "16777216=30", "7=0", "7=86401", "7=ten",
        "10.0.0.1=30"}) {
    EXPECT_FALSE(f::ParseTableRow(bad, s).has_value()) << bad;
  }
  auto day = f::ParseTableRow("7=86400", s);
  ASSERT_TRUE(day.has_value()) << day.error();
  EXPECT_EQ(day->value, f::kSvcAffinityMaxSeconds);
}

TEST(ServiceSelection6, GoldenVectorsMatchServiceLbPy) {
  // fwl/tests/unit/test_services6.py pins the same numbers.
  const f::SvcBackend6 b{Ip6("fd00:244::20"), 8080};
  EXPECT_EQ(b.ip[0], 0xFD000244u);
  EXPECT_EQ(b.ip[3], 0x20u);
  EXPECT_EQ(f::SvcScore6(0, b), 0xED8160E5u);
  EXPECT_EQ(f::SvcScore6(7, b), 0xDCFA555Du);
  EXPECT_EQ(f::SvcFlowHash6(Ip6("fd00:244::20"), Ip6("fd00:96::10"), 40000,
                            80, 6, false),
            0x28856A0Fu);
  EXPECT_EQ(f::SvcFlowHash6(Ip6("fd00:244::20"), Ip6("fd00:96::10"), 40000,
                            80, 6, true),
            0xA54A5D1Au);
  const auto table = f::SvcPopulation6(
      {{Ip6("fd00:244::20"), 8080}, {Ip6("fd00:244::21"), 8080},
       {Ip6("fd00:244::22"), 8080}},
      13);
  const std::vector<uint32_t> want = {0x20, 0x21, 0x21, 0x20, 0x22,
                                      0x22, 0x21, 0x20, 0x22, 0x21,
                                      0x21, 0x22, 0x22};
  ASSERT_EQ(table.size(), want.size());
  for (size_t i = 0; i < want.size(); ++i) {
    EXPECT_EQ(table[i].ip[3], want[i]) << i;
  }
}

TEST(ServiceSelection6, RemovingOneMovesOnlyItsSlots) {
  std::mt19937 rng(66);
  for (int round = 0; round < 30; ++round) {
    std::set<f::SvcBackend6> set;
    const size_t n = 2 + rng() % 8;
    while (set.size() < n) {
      set.insert({{static_cast<uint32_t>(rng()), 0, 0,
                   static_cast<uint32_t>(rng())},
                  static_cast<uint16_t>(1 + rng() % 65535)});
    }
    std::vector<f::SvcBackend6> all(set.begin(), set.end());
    const auto gone = all[rng() % all.size()];
    std::vector<f::SvcBackend6> left;
    for (const auto& b : all) {
      if (b != gone) left.push_back(b);
    }
    const auto before = f::SvcPopulation6(all, 251);
    const auto after = f::SvcPopulation6(left, 251);
    for (size_t s = 0; s < before.size(); ++s) {
      if (before[s] != gone) EXPECT_EQ(after[s], before[s]) << s;
    }
  }
}

TEST(ServiceSelection6, TheValueIsTheProgramsLayout) {
  const auto v = f::SvcLb6Value({{Ip6("fd00::1"), 8080}}, 3, 1);
  ASSERT_EQ(v.size(), 8u + 20 * 3);
  EXPECT_EQ(v[0], 1);
  const std::vector<uint8_t> slot = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                     0,    0, 0, 0, 0, 1, 0x1F, 0x90, 0,
                                     0};
  EXPECT_TRUE(std::equal(slot.begin(), slot.end(), v.begin() + 8));
  EXPECT_TRUE(std::all_of(v.begin() + 28, v.end(),
                          [](uint8_t b) { return b == 0; }));
}

TEST(ServiceKinds6, AFrontendRoundTrips) {
  const auto s = Spec6(f::TableKeyShape::kService, "services6");
  auto row = f::ParseTableRow("[fd00:96::a]:53/udp=7+affinity", s);
  ASSERT_TRUE(row.has_value()) << row.error();
  ASSERT_EQ(row->key.size(), 20u);
  EXPECT_EQ(row->key[0], 0xfd);
  EXPECT_EQ(row->key[15], 0x0a);
  EXPECT_EQ(row->key[17], 53);
  EXPECT_EQ(row->key[18], 17);
  EXPECT_EQ(row->value, 7u | f::kSvcAffinity);
  EXPECT_EQ(f::FormatTableRow(s, *row), "[fd00:96::a]:53/udp=7+affinity");
  EXPECT_EQ(f::TableKindName(s), "service6");
  EXPECT_EQ(f::TableKeySize(s), 20u);
}

TEST(ServiceKinds6, ABackendRoundTrips) {
  const auto s = Spec6(f::TableKeyShape::kBackend, "svc_backends6");
  auto row = f::ParseTableRow("7/[fd00:244::20]:8080", s);
  ASSERT_TRUE(row.has_value()) << row.error();
  ASSERT_EQ(row->key.size(), 24u);
  auto [n, b] = f::SvcBackend6FromKey(row->key);
  EXPECT_EQ(n, 7u);
  EXPECT_EQ(b, (f::SvcBackend6{Ip6("fd00:244::20"), 8080}));
  EXPECT_EQ(f::FormatTableRow(s, *row), "7/[fd00:244::20]:8080");
  EXPECT_EQ(f::TableKindName(s), "backend6");
  EXPECT_EQ(f::TableKeySize(s), 24u);
}

TEST(ServiceKinds6, RefusesWhatTheMapsCannotHold) {
  const auto svc = Spec6(f::TableKeyShape::kService, "services6");
  const auto be = Spec6(f::TableKeyShape::kBackend, "svc_backends6");
  for (const char* bad :
       {"fd00::1:80/tcp=1", "[fd00::1]:80/tcp", "[10.96.0.10]:80/tcp=1",
        "10.96.0.10:80/tcp=1", "[fd00::1]:0/tcp=1", "[fd00::1:80/tcp=1"}) {
    EXPECT_FALSE(f::ParseTableRow(bad, svc).has_value()) << bad;
  }
  for (const char* bad : {"0/[fd00::1]:80", "7/fd00::1:80",
                          "7/10.244.0.20:80", "7/[fd00::1]:80=1"}) {
    EXPECT_FALSE(f::ParseTableRow(bad, be).has_value()) << bad;
  }
}

TEST(ServiceKinds6, SyncFillsTheIpv6Map) {
  // The IPv6 derivation through the same SyncSvcLb, by its key layout.
  std::vector<std::string> log;
  FakeLb lb(&log);
  const auto be = Spec6(f::TableKeyShape::kBackend, "b6");
  std::map<TableKey, uint32_t> rows;
  for (const char* t : {"7/[fd00:244::20]:8080", "7/[fd00:244::21]:8080",
                        "9/[fd00:244::30]:53"}) {
    rows[f::ParseTableRow(t, be)->key] = 0;
  }
  auto r = f::SyncSvcLb(lb, 13, rows, nullptr, true);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->written, 2u);
  EXPECT_EQ(lb.values.at(7),
            f::SvcLb6Value(f::SvcPopulation6({{Ip6("fd00:244::20"), 8080},
                                              {Ip6("fd00:244::21"), 8080}},
                                             13),
                           13, 2));
  EXPECT_EQ(lb.values.at(9).size(), 8u + 20 * 13);
  rows.clear();
  r = f::SyncSvcLb(lb, 13, rows, nullptr, true);
  ASSERT_TRUE(r.has_value());
  EXPECT_EQ(r->erased, 2u);
  EXPECT_TRUE(lb.values.empty());
}

// --- A real map -------------------------------------------------------

TEST(ServiceSelectionMap, SyncWritesAndRemovesOnTheKernelsMap) {
  const uint32_t slots = 31;
  LIBBPF_OPTS(bpf_map_create_opts, opts);
  const int fd = bpf_map_create(BPF_MAP_TYPE_HASH, "fwl_svclb_t", 4,
                                8 + 8 * slots, 16, &opts);
  if (fd < 0) GTEST_SKIP() << "needs CAP_BPF to create a map";
  auto lb = f::MakeBpfSvcLbMap(fd);
  const auto be = Spec(f::TableKeyShape::kBackend, "b");
  std::map<TableKey, uint32_t> rows;
  for (const char* t : {"7/10.244.0.20:8080", "9/10.244.0.30:53"}) {
    rows[f::ParseTableRow(t, be)->key] = 0;
  }
  auto r = f::SyncSvcLb(*lb, slots, rows, nullptr);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->written, 2u);
  EXPECT_EQ(*lb->Numbers(), (std::set<uint32_t>{7, 9}));
  rows.erase(f::ParseTableRow("9/10.244.0.30:53", be)->key);
  r = f::SyncSvcLb(*lb, slots, rows, nullptr);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->erased, 1u);
  EXPECT_EQ(*lb->Numbers(), (std::set<uint32_t>{7}));
  std::vector<uint8_t> v(8 + 8 * slots);
  const uint32_t seven = 7;
  ASSERT_EQ(bpf_map_lookup_elem(fd, &seven, v.data()), 0);
  EXPECT_EQ(v, f::SvcLbValue(f::SvcPopulation({{Ip("10.244.0.20"), 8080}},
                                              slots),
                             slots, 1));
  ::close(fd);
}

}  // namespace
