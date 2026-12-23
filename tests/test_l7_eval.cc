/// @file test_l7_eval.cc
/// @brief The evaluator over a zone's decided rules, `l7.json`'s
/// reader, its tables' files, and names.
///
/// `tests/data/l7/l7.json` is what `fwl compile --bundle` wrote for
/// `tests/data/l7/policy.fw` (milestone 2's compiler, f-l7-ruleset/1):
/// the reader is held to a file the compiler made, not to one written
/// by hand to fit the reader.

#include "f/l7/eval.h"

#include <gtest/gtest.h>

#include <format>
#include <map>
#include <string>
#include <string_view>

#include "f/l7/name.h"
#include "f/l7/ruleset.h"
#include "support/l7_builders.h"

namespace f::l7 {
namespace {

// Addresses, ports and indices are the subject here.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

auto CompiledText() -> std::string {
  return ReadFile(std::string(F_SOURCE_DIR) + "/tests/data/l7/l7.json")
      .value_or("");
}

auto SniFacts(std::string_view sni) -> Facts {
  Facts f;
  f.tls_present = true;
  f.sni_status = FieldStatus::kValid;
  f.sni = std::string(sni);
  return f;
}

auto HostFacts(std::string_view host) -> Facts {
  Facts f;
  f.http_present = true;
  f.host_status = FieldStatus::kValid;
  f.host = std::string(host);
  return f;
}

auto Flow(uint16_t dport, uint16_t sport = 51000) -> FlowView {
  FlowView v;
  v.wire.family = kFamilyIpv4;
  v.wire.saddr = testing::V4(192, 168, 1, 20);
  v.wire.daddr = testing::V4(203, 0, 113, 9);
  v.wire.sport = sport;
  v.wire.dport = dport;
  return v;
}

/// The compiled ruleset's tables, as files.
auto Files() -> std::map<std::string, std::string> {
  return {
      {"/var/lib/f/tables/blocked_names.txt",
       "# table blocked_names\n*.tiktok.com 1\ngambling.example=2\n"},
      {"/var/lib/f/tables/web_ports.txt", "8000\n8081 # a comment\n"},
      {"/var/lib/f/tables/nets.txt", "192.168.1.0/24\n"},
  };
}

auto Reader(const std::map<std::string, std::string>& files) -> FileReader {
  return [files](const std::string& path) -> std::optional<std::string> {
    auto it = files.find(path);
    if (it == files.end()) {
      return std::nullopt;
    }
    return it->second;
  };
}

class L7CompiledTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto rs = LoadRuleset(CompiledText());
    ASSERT_TRUE(rs) << rs.error();
    rs_ = std::move(*rs);
    auto tables = LoadTables(rs_, Reader(Files()));
    ASSERT_TRUE(tables) << tables.error();
    tables_ = std::move(*tables);
  }

  auto Lan() -> const ZoneRules& { return rs_.zones.begin()->second; }

  auto Decide(const Facts& f, const FlowView& v) -> Decision {
    return Evaluate(Lan(), f, v, tables_);
  }

  auto Set() -> const Ruleset& { return rs_; }

 private:
  Ruleset rs_;
  MemoryTables tables_;
};

TEST_F(L7CompiledTest, TheFileReads) {
  EXPECT_EQ(Set().abi, kEventVersion);
  EXPECT_EQ(Set().source_sha256.size(), 64U);
  // The number the bundle's parks stamp every copy with.
  EXPECT_GT(Set().stamp, 0U);
  EXPECT_LE(Set().stamp, kStampMax);
  ASSERT_EQ(Set().zones.size(), 1U);
  const ZoneRules& z = Lan();
  EXPECT_EQ(z.name, "lan");
  EXPECT_EQ(z.fail, FailMode::kClosed);
  EXPECT_EQ(z.names, Names::kDrops);
  EXPECT_EQ(z.first_rule, 1U);
  ASSERT_EQ(z.rules.size(), 7U);
  EXPECT_EQ(z.rules[0].block_rule, 1U);
  EXPECT_EQ(z.rules[0].line, 10U);
  EXPECT_EQ(z.rules[3].action, Action::kRedirect);
  EXPECT_EQ(z.rules[3].to, "dmz");
  EXPECT_FALSE(z.rules[6].block_rule.has_value());
  // A rule on tls.* naming no protocol holds TCP and UDP (QUIC): an
  // entry each; one on http.* (rule 4) TCP alone.
  EXPECT_EQ(z.held.size(), 8U);
  EXPECT_EQ(z.held[0].proto, kIpProtoTcp);
  EXPECT_EQ(z.held[1].proto, kIpProtoUdp);
  EXPECT_EQ(z.held[5].rule, 4U);
  EXPECT_EQ(z.held[5].port_table, 1U);
  EXPECT_TRUE(z.held[5].ports.empty());
  EXPECT_FALSE(z.bypass.has_value());
  EXPECT_EQ(Set().tables.at(2).kind, TableKind::kCidr4);
}

// The deciding entry's position is `l7_rule`, not the block's index.
TEST_F(L7CompiledTest, DecidedByTheFirstThatHolds) {
  auto deny = Decide(SniFacts("www.tiktok.com"), Flow(443));
  EXPECT_EQ(deny.state, State::kDeny);
  EXPECT_EQ(deny.rule, 0);
  EXPECT_EQ(deny.block_rule, 1U);
  EXPECT_EQ(deny.name, "www.tiktok.com");
  // `*.tiktok.com` does not cover tiktok.com itself.
  EXPECT_EQ(Decide(SniFacts("tiktok.com"), Flow(443)).rule, 5);
  auto reject = Decide(HostFacts("a.example.com"), Flow(8080));
  EXPECT_EQ(reject.state, State::kDeny);
  EXPECT_EQ(reject.rule, 1);
  EXPECT_EQ(Decide(HostFacts("example.com"), Flow(8080)).rule, 5);
  // ALPN h2, no ECH, from 192.168.1.0/24 (a cidr4 table): allow.
  Facts h2 = SniFacts("ok.example");
  h2.alpn_status = FieldStatus::kValid;
  h2.alpn = {"h2"};
  EXPECT_EQ(Decide(h2, Flow(443)).rule, 2);
  h2.ech = Ech::kPresent;
  EXPECT_EQ(Decide(h2, Flow(443)).rule, 5);
  // A port table, and an address compared: redirect to dmz.
  FlowView dmz = Flow(8081);
  dmz.wire.daddr = testing::V4(10, 0, 0, 1);
  auto red = Decide(HostFacts("any.host"), dmz);
  EXPECT_EQ(red.rule, 3);
  EXPECT_EQ(red.state, State::kAllow);
  dmz.wire.dport = 8082;
  EXPECT_EQ(Decide(HostFacts("any.host"), dmz).rule, 5);
  // A port compared with gt.
  EXPECT_EQ(Decide(SniFacts("bad.example"), Flow(443, 1025)).rule, 4);
  EXPECT_EQ(Decide(SniFacts("bad.example"), Flow(443, 1024)).rule, 5);
}

TEST_F(L7CompiledTest, AbsentFieldsCompareFalse) {
  auto none = Decide(Facts{}, Flow(443));
  EXPECT_EQ(none.rule, 5);
  EXPECT_EQ(none.state, State::kAllow);
  EXPECT_EQ(none.name, "");
  Facts malformed = SniFacts("");
  malformed.sni_status = FieldStatus::kMalformed;
  EXPECT_EQ(Decide(malformed, Flow(443)).rule, 5);
}

// The wire tuple's family decides which address fields are there.
TEST_F(L7CompiledTest, AnIpv6FlowHasNoIpv4Address) {
  FlowView v6 = Flow(443);
  v6.wire.family = kFamilyIpv6;
  v6.wire.saddr = testing::V6(0xfd00, 1);
  Facts h2 = SniFacts("ok.example");
  h2.alpn_status = FieldStatus::kValid;
  h2.alpn = {"h2"};
  EXPECT_EQ(Decide(h2, v6).rule, 5);
}

auto Cmp(Field f, Op op) -> Expr {
  Expr e;
  e.kind = Expr::Kind::kCmp;
  e.field = f;
  e.op = op;
  return e;
}

// `ne` on an absent field is false too; `not` is plain negation.
TEST(L7EvalCmpTest, NotEqualOnAbsentIsFalse) {
  Expr ne = Cmp(Field::kTlsSni, Op::kNe);
  ne.text = "a.example";
  MemoryTables t;
  EXPECT_FALSE(Holds(ne, Facts{}, Flow(443), t));
  EXPECT_TRUE(Holds(ne, SniFacts("b.example"), Flow(443), t));
  EXPECT_FALSE(Holds(ne, SniFacts("a.example"), Flow(443), t));
  Expr eq = ne;
  eq.op = Op::kEq;
  Expr neg;
  neg.kind = Expr::Kind::kNot;
  neg.children.push_back(eq);
  EXPECT_TRUE(Holds(neg, Facts{}, Flow(443), t));
  Expr any;
  any.kind = Expr::Kind::kAny;
  EXPECT_FALSE(Holds(any, Facts{}, Flow(443), t));
  Expr all;
  EXPECT_TRUE(Holds(all, Facts{}, Flow(443), t));
}

TEST(L7EvalCmpTest, EndsWithIsLabelAligned) {
  Expr e = Cmp(Field::kTlsSni, Op::kEndsWith);
  e.text = ".tiktok.com";
  MemoryTables t;
  EXPECT_TRUE(Holds(e, SniFacts("www.tiktok.com"), Flow(443), t));
  EXPECT_TRUE(Holds(e, SniFacts("a.b.tiktok.com"), Flow(443), t));
  EXPECT_FALSE(Holds(e, SniFacts("nottiktok.com"), Flow(443), t));
  EXPECT_FALSE(Holds(e, SniFacts("tiktok.com"), Flow(443), t));
  EXPECT_FALSE(Holds(e, SniFacts("tiktok.com.evil"), Flow(443), t));
}

TEST(L7EvalCmpTest, EchAndPresence) {
  MemoryTables t;
  Expr ech = Cmp(Field::kTlsEch, Op::kEq);
  ech.flag = false;
  EXPECT_TRUE(Holds(ech, SniFacts("x"), Flow(443), t));
  // No ClientHello: `tls.ech` is absent, `none` and `ne` included.
  EXPECT_FALSE(Holds(ech, Facts{}, Flow(443), t));
  ech.op = Op::kNe;
  EXPECT_FALSE(Holds(ech, Facts{}, Flow(443), t));
  Expr present = Cmp(Field::kHttpPresent, Op::kTrue);
  EXPECT_TRUE(Holds(present, HostFacts("h"), Flow(80), t));
  EXPECT_FALSE(Holds(present, SniFacts("h"), Flow(80), t));
  Expr alpn = Cmp(Field::kTlsAlpn, Op::kContains);
  alpn.text = "h2";
  EXPECT_FALSE(Holds(alpn, Facts{}, Flow(443), t));
}

TEST(L7EvalCmpTest, QuicVersion) {
  MemoryTables t;
  Expr other = Cmp(Field::kQuicVersion, Op::kEq);
  other.quic = QuicVersion::kOther;
  Facts v1;
  v1.quic_version = QuicVersion::kV1;
  Facts unknown;
  unknown.quic_version = QuicVersion::kOther;
  EXPECT_TRUE(Holds(other, unknown, Flow(443), t));
  EXPECT_FALSE(Holds(other, v1, Flow(443), t));
  other.op = Op::kNe;
  EXPECT_TRUE(Holds(other, v1, Flow(443), t));
  // A flow with no long header (TCP, a short header): absent, `ne`
  // included.
  EXPECT_FALSE(Holds(other, SniFacts("x"), Flow(443), t));
  EXPECT_FALSE(Holds(other, Facts{}, Flow(443), t));
}

TEST(L7RulesetTest, QuicVersionIsReadAndChecked) {
  const std::string ech =
      "\"field\": \"tls.ech\",\n                  \"op\": \"eq\",\n"
      "                  \"value\": \"present\"";
  std::string text = CompiledText();
  auto at = text.find(ech);
  ASSERT_NE(at, std::string::npos);
  for (const auto* value : {"v1", "v2", "other"}) {
    std::string t = text;
    t.replace(at, ech.size(),
              std::format("\"field\": \"quic.version\", \"op\": \"ne\", "
                          "\"value\": \"{}\"",
                          value));
    EXPECT_TRUE(LoadRuleset(t)) << value;
  }
  std::string bad = text;
  bad.replace(at, ech.size(),
              "\"field\": \"quic.version\", \"op\": \"eq\", "
              "\"value\": \"3\"");
  EXPECT_FALSE(LoadRuleset(bad));
  bad = text;
  bad.replace(at, ech.size(),
              "\"field\": \"quic.version\", \"op\": \"gt\", "
              "\"value\": \"v1\"");
  EXPECT_FALSE(LoadRuleset(bad));
}

TEST(L7EvalCmpTest, CgroupReadsTheCopysBit) {
  MemoryTables t;
  Expr e = Cmp(Field::kCgroup, Op::kIn);
  e.bit = 2;
  FlowView v = Flow(443);
  EXPECT_FALSE(Holds(e, Facts{}, v, t));
  v.cgroups = 0b100;
  EXPECT_TRUE(Holds(e, Facts{}, v, t));
  v.cgroups = 0b011;
  EXPECT_FALSE(Holds(e, Facts{}, v, t));
  // Another op is no comparison of it; a bit past the event's is none.
  v.cgroups = 0xFFFFFF;
  e.op = Op::kEq;
  EXPECT_FALSE(Holds(e, Facts{}, v, t));
  e.op = Op::kIn;
  e.bit = kCgroupBits;
  EXPECT_FALSE(Holds(e, Facts{}, v, t));
  // A packet condition: the park read it, not the opening bytes.
  EXPECT_FALSE(ReadsL7(e));
}

TEST(L7RulesetTest, CgroupIsReadAndChecked) {
  const std::string ech =
      "\"field\": \"tls.ech\",\n                  \"op\": \"eq\",\n"
      "                  \"value\": \"present\"";
  std::string text = CompiledText();
  auto at = text.find(ech);
  ASSERT_NE(at, std::string::npos);
  auto with = [&](std::string_view leaf) {
    std::string t = text;
    t.replace(at, ech.size(), leaf);
    return t;
  };
  auto rs = LoadRuleset(
      with("\"field\": \"pkt.cgroup\", \"op\": \"in\", \"bit\": 23"));
  ASSERT_TRUE(rs) << rs.error();
  EXPECT_FALSE(LoadRuleset(
      with("\"field\": \"pkt.cgroup\", \"op\": \"in\", \"bit\": 24")));
  EXPECT_FALSE(LoadRuleset(
      with("\"field\": \"pkt.cgroup\", \"op\": \"eq\", \"bit\": 0")));
  EXPECT_FALSE(LoadRuleset(with("\"field\": \"pkt.cgroup\", \"op\": \"in\"")));
  EXPECT_FALSE(LoadRuleset(with(
      "\"field\": \"pkt.cgroup\", \"op\": \"in\", \"bit\": 0, \"table\": 0")));
}

TEST(L7EvalCmpTest, PortOperators) {
  MemoryTables t;
  t.Ports(4).insert(8443);

  struct Case {
    Op op;
    bool want;
  };

  for (auto [op, want] :
       {Case{.op = Op::kEq, .want = false}, Case{.op = Op::kNe, .want = true},
        Case{.op = Op::kLt, .want = true}, Case{.op = Op::kLe, .want = true},
        Case{.op = Op::kGt, .want = false},
        Case{.op = Op::kGe, .want = false}}) {
    Expr e = Cmp(Field::kDstPort, op);
    e.port = 1000;
    EXPECT_EQ(Holds(e, Facts{}, Flow(443), t), want) << static_cast<int>(op);
  }
  Expr in = Cmp(Field::kDstPort, Op::kIn);
  in.ports = {{.lo = 400, .hi = 500}};
  EXPECT_TRUE(Holds(in, Facts{}, Flow(443), t));
  Expr table = Cmp(Field::kDstPort, Op::kInTable);
  table.table = 4;
  EXPECT_TRUE(Holds(table, Facts{}, Flow(8443), t));
  EXPECT_FALSE(Holds(table, Facts{}, Flow(443), t));
  table.table = 5;
  EXPECT_FALSE(Holds(table, Facts{}, Flow(8443), t));
}

TEST(L7FqdnTableTest, MostSpecificWins) {
  FqdnTable t;
  ASSERT_TRUE(t.Add("*.example.com", 8));
  ASSERT_TRUE(t.Add("www.example.com", 7));
  ASSERT_TRUE(t.Add("*.b.example.com", 9));
  EXPECT_EQ(t.Lookup("www.example.com"), 7U);
  EXPECT_EQ(t.Lookup("a.b.example.com"), 9U);
  EXPECT_EQ(t.Lookup("x.y.example.com"), 8U);
  EXPECT_EQ(t.Lookup("example.com"), std::nullopt);
  EXPECT_EQ(t.Lookup("badexample.com"), std::nullopt);
  ASSERT_TRUE(t.Add("*", 1));
  EXPECT_EQ(t.Lookup("anything"), 1U);
  EXPECT_FALSE(t.Add("a..b", 1));
  EXPECT_FALSE(t.Add("*.", 1));
  EXPECT_TRUE(t.Add("UPPER.Example.", 3));
  EXPECT_EQ(t.Lookup("upper.example"), 3U);
}

auto Info(uint32_t id, TableKind kind) -> TableInfo {
  TableInfo t;
  t.id = id;
  t.name = "t";
  t.kind = kind;
  t.source = "f";
  return t;
}

TEST(L7TablesTest, FilesInFwdsSyntax) {
  MemoryTables t;
  auto cidr6 = Info(1, TableKind::kCidr6);
  ASSERT_TRUE(ParseTable(cidr6, "2001:db8::/32 7\n\n# c\n", &t));
  auto addr = testing::V6(0x2001, 1);
  addr[2] = 0x0d;
  addr[3] = 0xb8;
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv6, addr));
  addr[3] = 0xb9;
  EXPECT_FALSE(t.AddrIn(1, kFamilyIpv6, addr));
  // A feed spells its prefixes out; an exact table takes an address.
  EXPECT_FALSE(ParseTable(cidr6, "2001:db8::1\n", &t));
  auto v4 = Info(2, TableKind::kIpv4);
  EXPECT_TRUE(ParseTable(v4, "10.0.0.1\n10.0.0.2/32\n", &t));
  EXPECT_FALSE(ParseTable(v4, "10.0.0.0/8\n", &t));
  EXPECT_FALSE(ParseTable(v4, "2001:db8::1\n", &t));
  auto ports = Info(3, TableKind::kPort);
  EXPECT_FALSE(ParseTable(ports, "65536\n", &t));
  EXPECT_FALSE(ParseTable(ports, "http\n", &t));
  auto fqdn = Info(4, TableKind::kFqdn);
  // An fqdn entry has its class, never 0.
  EXPECT_FALSE(ParseTable(fqdn, "a.example\n", &t));
  EXPECT_FALSE(ParseTable(fqdn, "a.example=0\n", &t));
  auto bad = ParseTable(fqdn, "a.example=1\nx y z\n", &t);
  ASSERT_FALSE(bad);
  EXPECT_NE(bad.error().find(":2:"), std::string::npos);
}

TEST(L7TablesTest, AnIdentityTableIsReadByItsKeys) {
  // The ipcache's syntax (`<prefix>=<identity>`), which a `proxy to` by
  // name reads in a cluster: its keys, longest or not, whatever the
  // identity.
  MemoryTables t;
  auto ipcache = Info(1, TableKind::kCidr4);
  ASSERT_TRUE(ParseTable(ipcache,
                         "10.244.1.11/32=300\n10.244.2.0/24=4\n"
                         "10.96.0.0/12=4\n172.18.0.3/32=2\n",
                         &t));
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4, testing::V4(10, 244, 1, 11)));
  EXPECT_FALSE(t.AddrIn(1, kFamilyIpv4, testing::V4(10, 244, 1, 12)));
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4, testing::V4(10, 244, 2, 99)));
  // A length off a byte boundary: 10.96.0.0/12 is 10.96 to 10.111.
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4, testing::V4(10, 111, 255, 1)));
  EXPECT_FALSE(t.AddrIn(1, kFamilyIpv4, testing::V4(10, 112, 0, 1)));
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4, testing::V4(172, 18, 0, 3)));
  EXPECT_FALSE(t.AddrIn(1, kFamilyIpv4, testing::V4(203, 0, 113, 9)));
  // An IPv4 table answers no IPv6 address.
  EXPECT_FALSE(t.AddrIn(1, kFamilyIpv6, testing::V6(0x0a60, 0)));
  auto ipcache6 = Info(2, TableKind::kCidr6);
  ASSERT_TRUE(ParseTable(ipcache6,
                         "fd00:10:244:2::/64=4\nfd00:10:244:1::11/128=300\n",
                         &t));
  // fd00:10:244:2::99, then ...:3::99 and fd00:10:244:1::11.
  auto a = testing::V6(0xfd00, 0x99);
  a[3] = 0x10;
  a[4] = 0x02;
  a[5] = 0x44;
  a[7] = 0x02;
  EXPECT_TRUE(t.AddrIn(2, kFamilyIpv6, a));
  a[7] = 0x03;
  EXPECT_FALSE(t.AddrIn(2, kFamilyIpv6, a));
  a[7] = 0x01;
  a[15] = 0x11;
  EXPECT_TRUE(t.AddrIn(2, kFamilyIpv6, a));
}

TEST(L7TablesTest, ALargeAddressTableAnswersEveryEntry) {
  // A cluster's ipcache: tens of thousands of /32s and a range. Each
  // lookup is a probe a length present, not a scan.
  MemoryTables t;
  auto& p = t.Prefixes(1);
  for (uint32_t i = 0; i < 65536; ++i) {
    Prefix x;
    x.family = kFamilyIpv4;
    x.addr = testing::V4(10, 200, static_cast<uint8_t>(i >> 8),
                         static_cast<uint8_t>(i & 0xff));
    x.len = 32;
    p.Add(x);
  }
  Prefix range;
  range.family = kFamilyIpv4;
  range.addr = testing::V4(10, 96, 0, 0);
  range.len = 12;
  p.Add(range);
  EXPECT_EQ(p.Size(), 65537U);
  for (uint32_t i = 0; i < 65536; i += 257) {
    EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4,
                         testing::V4(10, 200, static_cast<uint8_t>(i >> 8),
                                     static_cast<uint8_t>(i & 0xff))));
  }
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4, testing::V4(10, 100, 1, 1)));
  EXPECT_FALSE(t.AddrIn(1, kFamilyIpv4, testing::V4(10, 201, 0, 0)));
  // Bits past a prefix's length do not count.
  Prefix sloppy;
  sloppy.family = kFamilyIpv4;
  sloppy.addr = testing::V4(192, 168, 7, 99);
  sloppy.len = 24;
  p.Add(sloppy);
  EXPECT_TRUE(t.AddrIn(1, kFamilyIpv4, testing::V4(192, 168, 7, 1)));
  EXPECT_FALSE(t.AddrIn(1, kFamilyIpv4, testing::V4(192, 168, 8, 1)));
}

TEST(L7TablesTest, MissingFiles) {
  auto rs = LoadRuleset(CompiledText());
  ASSERT_TRUE(rs);
  auto files = Files();
  files.erase("/var/lib/f/tables/nets.txt");
  EXPECT_FALSE(LoadTables(*rs, Reader(files)));
  // A writable table's file is fwd's own: missing is empty.
  rs->tables.at(2).writable = true;
  EXPECT_TRUE(LoadTables(*rs, Reader(files)));
}

TEST(L7NameTest, Normalise) {
  EXPECT_EQ(NormaliseName(std::string_view("A.B.")), "a.b");
  EXPECT_FALSE(NormaliseName(std::string_view("a.b..")));
  EXPECT_FALSE(NormaliseName(std::string_view("")));
  EXPECT_FALSE(NormaliseName(std::string_view(".")));
  EXPECT_FALSE(NormaliseName(std::string_view("a b")));
  EXPECT_TRUE(IsCanonicalName("a-b_c.d1"));
  EXPECT_FALSE(IsCanonicalName("A.b"));
  EXPECT_FALSE(IsCanonicalName("a.b."));
  EXPECT_TRUE(EndsWithLabels("x.a.b", ".a.b"));
  EXPECT_FALSE(EndsWithLabels("a.b", ".a.b"));
  EXPECT_FALSE(EndsWithLabels("xa.b", "a.b"));
  EXPECT_FALSE(EndsWithLabels("x.a.b", "."));
}

TEST(L7NameTest, AddressLiteralsAreNotNames) {
  auto host = [](std::string_view s) {
    return NormaliseHostName(testing::Text(s));
  };
  EXPECT_FALSE(host("10.0.0.1"));
  EXPECT_FALSE(host("10.0.0.1."));
  EXPECT_FALSE(host("255.255.255.255"));
  EXPECT_FALSE(host("[::1]"));
  EXPECT_FALSE(host("01.2.3.4"));
  // Not a dotted quad, so names: an octet past 255, three digits from
  // 0, five parts.
  EXPECT_EQ(host("256.1.1.1"), "256.1.1.1");
  EXPECT_EQ(host("010.1.1.1"), "010.1.1.1");
  EXPECT_EQ(host("1.2.3.4.5"), "1.2.3.4.5");
}

/// The compiled file with one change, refused.
auto RefusedWith(std::string_view from, std::string_view to) -> bool {
  std::string text = CompiledText();
  auto at = text.find(from);
  EXPECT_NE(at, std::string::npos) << from;
  if (at == std::string::npos) {
    return false;
  }
  text.replace(at, from.size(), to);
  return !LoadRuleset(text);
}

TEST(L7RulesetTest, Refusals) {
  EXPECT_FALSE(LoadRuleset("not json"));
  EXPECT_FALSE(LoadRuleset("{}"));
  EXPECT_TRUE(RefusedWith("f-l7-ruleset/1", "f-l7-ruleset/2"));
  EXPECT_TRUE(RefusedWith("\"abi\": 1", "\"abi\": 2"));
  EXPECT_TRUE(RefusedWith("\"schema\"", "\"extra\": 1, \"schema\""));
  EXPECT_TRUE(RefusedWith("\"verdict\": \"deny\"", "\"verdict\": \"allow\""));
  EXPECT_TRUE(RefusedWith("\"kind\": \"fqdn\"", "\"kind\": \"dns\""));
  EXPECT_TRUE(RefusedWith("\"kind\": \"cidr4\"", "\"kind\": \"cidr6\""));
  EXPECT_TRUE(RefusedWith("\"table\": 0", "\"table\": 9"));
  EXPECT_TRUE(RefusedWith("\".example.com\"", "\"example.com\""));
  EXPECT_TRUE(RefusedWith("\"bad.example\"", "\"Bad.example\""));
  EXPECT_TRUE(RefusedWith("\"value\": \"10.0.0.1\"", "\"value\": \"::1\""));
  EXPECT_TRUE(RefusedWith("\"op\": \"gt\"", "\"op\": \"contains\""));
  EXPECT_TRUE(RefusedWith("\"to\": \"dmz\"", "\"to\": \"Dmz\""));
  EXPECT_TRUE(RefusedWith("\"first_rule\": 1", "\"first_rule\": 2"));
  EXPECT_TRUE(RefusedWith("\"bypass\": null", "\"bypass\": 0"));
  EXPECT_TRUE(RefusedWith("\"fail\": \"closed\"", "\"fail\": \"open\""));
  EXPECT_TRUE(RefusedWith("\"value\": 6", "\"value\": 256"));
  EXPECT_TRUE(RefusedWith("\"field\": \"tls.sni\"", "\"field\": \"pkt.ttl\""));
  // The default is last and unconditional.
  std::string text = CompiledText();
  auto at = text.rfind("\"rule\": null");
  ASSERT_NE(at, std::string::npos);
  text.replace(at, 12, "\"rule\": 9");
  EXPECT_FALSE(LoadRuleset(text));
}

TEST(L7RulesetTest, Bypass) {
  std::string text = CompiledText();
  auto at = text.find("\"fail\": \"closed\"");
  ASSERT_NE(at, std::string::npos);
  text.replace(at, 16, "\"fail\": \"bypass\"");
  at = text.find("\"bypass\": null");
  ASSERT_NE(at, std::string::npos);
  text.replace(at, 14, "\"bypass\": 5");
  auto rs = LoadRuleset(text);
  ASSERT_TRUE(rs) << rs.error();
  EXPECT_EQ(rs->zones.begin()->second.fail, FailMode::kBypass);
  EXPECT_EQ(rs->zones.begin()->second.bypass, 5U);
}

auto TailText() -> std::string {
  return ReadFile(std::string(F_SOURCE_DIR) + "/tests/data/l7/tail.json")
      .value_or("");
}

// tail.fw: a drop by name, an allow by a table of names, then the
// datapath tail (an allow f-l7 cannot read, a drop) and the default.
TEST(L7TailTest, TheDatapathDecidesFromTheTailOn) {
  auto rs = LoadRuleset(TailText());
  ASSERT_TRUE(rs) << rs.error();
  const ZoneRules& z = rs->zones.begin()->second;
  ASSERT_EQ(z.rules.size(), 5U);
  ASSERT_EQ(z.tail, 2U);
  MemoryTables tables;
  tables.Fqdn(0).Add("good.example", 1);
  FlowView v = Flow(443);
  // A rule before the tail decides as ever, whatever the pick.
  v.tail = 3;
  auto bad = Evaluate(z, SniFacts("bad.example"), v, tables);
  EXPECT_EQ(bad.state, State::kDeny);
  EXPECT_EQ(bad.rule, 0);
  auto good = Evaluate(z, SniFacts("good.example"), v, tables);
  EXPECT_EQ(good.state, State::kAllow);
  EXPECT_EQ(good.rule, 1);
  // Past them, the pick: entry 2 (allow), 3 (drop), 4 (the default).
  auto other = Evaluate(z, SniFacts("other.example"), v, tables);
  EXPECT_EQ(other.state, State::kAllow);
  EXPECT_EQ(other.rule, 2);
  EXPECT_EQ(other.block_rule, 3U);
  v.tail = 4;
  other = Evaluate(z, SniFacts("other.example"), v, tables);
  EXPECT_EQ(other.state, State::kDeny);
  EXPECT_EQ(other.rule, 3);
  v.tail = 5;
  other = Evaluate(z, SniFacts("other.example"), v, tables);
  EXPECT_EQ(other.state, State::kAllow);
  EXPECT_EQ(other.rule, 4);
  EXPECT_FALSE(other.block_rule.has_value());
  // No pick, or one before the tail or past the default: denied by no
  // rule, as a flow f-l7 cannot decide.
  for (uint16_t pick : {0, 1, 2, 6, 255}) {
    v.tail = pick;
    other = Evaluate(z, SniFacts("other.example"), v, tables);
    EXPECT_EQ(other.state, State::kDeny) << pick;
    EXPECT_EQ(other.rule, kRuleNone) << pick;
    EXPECT_FALSE(other.block_rule.has_value()) << pick;
  }
}

TEST(L7TailTest, Refusals) {
  auto refused = [](std::string_view from, std::string_view to) {
    std::string text = TailText();
    auto at = text.find(from);
    EXPECT_NE(at, std::string::npos) << from;
    text.replace(at, from.size(), to);
    return !LoadRuleset(text);
  };
  EXPECT_TRUE(refused("\"tail\": 2", "\"tail\": 0"));
  EXPECT_TRUE(refused("\"tail\": 2", "\"tail\": 5"));
  EXPECT_TRUE(refused("\"tail\": 2", "\"tail\": -1"));
  EXPECT_TRUE(refused("\"tail\": 2", "\"tail\": \"2\""));
  // A zone that fails open has no datapath tail.
  std::string text = TailText();
  auto at = text.find("\"fail\": \"closed\"");
  ASSERT_NE(at, std::string::npos);
  text.replace(at, 16, "\"fail\": \"bypass\"");
  at = text.find("\"bypass\": null");
  ASSERT_NE(at, std::string::npos);
  text.replace(at, 14, "\"bypass\": 1");
  EXPECT_FALSE(LoadRuleset(text));
  // Without the key, the zone has none: the old reader's file.
  text = TailText();
  at = text.find(",\n      \"tail\": 2");
  ASSERT_NE(at, std::string::npos);
  text.erase(at, 17);
  auto rs = LoadRuleset(text);
  ASSERT_TRUE(rs) << rs.error();
  EXPECT_FALSE(rs->zones.begin()->second.tail.has_value());
}

TEST(L7RulesetTest, DepthIsBounded) {
  std::string deep = R"({"field": "tls.present", "op": "true"})";
  for (size_t i = 0; i <= kExprDepthMax + 1; ++i) {
    deep = std::format(R"({{"not": {}}})", deep);
  }
  std::string text = CompiledText();
  auto at = text.find(R"("all": [])");
  ASSERT_NE(at, std::string::npos);
  text.replace(at, 9, std::format(R"("all": [{}])", deep));
  EXPECT_FALSE(LoadRuleset(text));
  // At the bound it is read: the `all`, then 31 `not`s and the
  // comparison, at depth 32.
  deep = R"({"field": "tls.present", "op": "true"})";
  for (size_t i = 0; i + 1 < kExprDepthMax; ++i) {
    deep = std::format(R"({{"not": {}}})", deep);
  }
  text = CompiledText();
  at = text.find(R"("all": [])");
  text.replace(at, 9, std::format(R"("all": [{}])", deep));
  auto rs = LoadRuleset(text);
  EXPECT_TRUE(rs) << rs.error();
}

auto ProxyText() -> std::string {
  return ReadFile(std::string(F_SOURCE_DIR) + "/tests/data/l7/proxy.json")
      .value_or("");
}

/// `tests/data/l7/proxy.json`: what fwl writes for `proxy.fw`.
class L7ProxyRulesetTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto rs = LoadRuleset(ProxyText());
    ASSERT_TRUE(rs) << rs.error();
    ruleset = std::move(*rs);
    ASSERT_EQ(ruleset.zones.size(), 1U);
    zone = &ruleset.zones.begin()->second;
  }
  Ruleset ruleset;
  const ZoneRules* zone = nullptr;
  MemoryTables tables;
};

TEST_F(L7ProxyRulesetTest, UpstreamsAndProxyRulesRead) {
  ASSERT_EQ(ruleset.upstreams.size(), 2U);
  const auto& squid = ruleset.upstreams.at("squid");
  EXPECT_EQ(squid.family, kFamilyIpv4);
  EXPECT_EQ(squid.addr, testing::V4(10, 0, 2, 5));
  EXPECT_EQ(squid.port, 3128);
  const auto& envoy = ruleset.upstreams.at("envoy");
  EXPECT_EQ(envoy.family, kFamilyIpv6);
  std::array<uint8_t, 16> want{0x20, 0x01, 0x0d, 0xb8, 0, 2};
  want[15] = 5;
  EXPECT_EQ(envoy.addr, want);
  EXPECT_EQ(envoy.port, 10000);
  // rules: 1 drop by Host, 2 proxy squid, 3 proxy envoy by SNI, 4 drop
  // by SNI, 5 redirect, the default.
  ASSERT_EQ(zone->rules.size(), 6U);
  EXPECT_EQ(zone->rules[1].action, Action::kProxy);
  EXPECT_EQ(zone->rules[1].upstream, "squid");
  EXPECT_EQ(zone->rules[1].verdict, State::kTerminate);
  EXPECT_EQ(zone->rules[2].upstream, "envoy");
  ASSERT_EQ(zone->terminate.size(), 2U);
  EXPECT_EQ(zone->terminate[0].ports.front().lo, 80);
  EXPECT_EQ(zone->terminate[1].ports.front().lo, 8443);
}

TEST_F(L7ProxyRulesetTest, TheProxyDecidesWhereItsRuleHolds) {
  auto d = Evaluate(*zone, HostFacts("www.example.com"), Flow(80), tables);
  EXPECT_EQ(d.state, State::kTerminate);
  EXPECT_EQ(d.position, 1U);
  d = Evaluate(*zone, HostFacts("blocked.test"), Flow(80), tables);
  EXPECT_EQ(d.state, State::kDeny);
  EXPECT_EQ(d.position, 0U);
  d = Evaluate(*zone, SniFacts("app.internal"), Flow(8443), tables);
  EXPECT_EQ(d.state, State::kTerminate);
  EXPECT_EQ(zone->rules[d.position].upstream, "envoy");
  // Not under .internal: on to the redirect, an allow.
  d = Evaluate(*zone, SniFacts("www.example.com"), Flow(8443), tables);
  EXPECT_EQ(d.state, State::kAllow);
  EXPECT_EQ(zone->rules[d.position].action, Action::kRedirect);
}

TEST_F(L7ProxyRulesetTest, EarlyDecisionsNeedNoRuleByNameBeforeThem) {
  // 80: the drop by Host comes first, and its port matches: the bytes
  // are needed.
  EXPECT_FALSE(DecideEarly(*zone, Flow(80), tables));
  // 8443: the proxy by SNI is the first that may match.
  EXPECT_FALSE(DecideEarly(*zone, Flow(8443), tables));
  // Any other port: every rule by name is false by its port, and the
  // redirect holds by the tuple alone.
  auto d = DecideEarly(*zone, Flow(9999), tables);
  ASSERT_TRUE(d);
  EXPECT_EQ(d->state, State::kAllow);
  EXPECT_EQ(d->position, 4U);
  // Without the drop by Host, 80 goes to squid before a byte is read.
  ZoneRules whole = *zone;
  whole.rules.erase(whole.rules.begin());
  d = DecideEarly(whole, Flow(80), tables);
  ASSERT_TRUE(d);
  EXPECT_EQ(d->state, State::kTerminate);
  EXPECT_EQ(whole.rules[d->position].upstream, "squid");
}

TEST(L7ProxyRulesetRefusals, WhatAProxyRuleMustSay) {
  auto with = [](std::string_view from, std::string_view to) {
    std::string text = ProxyText();
    auto at = text.find(from);
    EXPECT_NE(at, std::string::npos) << from;
    if (at != std::string::npos) {
      text.replace(at, from.size(), to);
    }
    return text;
  };
  EXPECT_TRUE(LoadRuleset(ProxyText()));
  // A proxy's verdict is `proxy`, and only a proxy's.
  EXPECT_FALSE(LoadRuleset(
      with(R"("verdict": "proxy")", R"("verdict": "allow")")));
  // It names a declared upstream.
  EXPECT_FALSE(LoadRuleset(
      with(R"("upstream": "squid")", R"("upstream": "nobody")")));
  EXPECT_FALSE(LoadRuleset(
      with(R"("upstream": "squid")", R"("upstream": "Bad-Name")")));
  // An upstream's address is of its family.
  EXPECT_FALSE(LoadRuleset(
      with(R"("address": "10.0.2.5")", R"("address": "2001:db8::5")")));
  // `transparent` is read as such; another mode is refused.
  auto transparent =
      LoadRuleset(with(R"("mode": "proxy_v2")", R"("mode": "transparent")"));
  ASSERT_TRUE(transparent) << transparent.error();
  bool some = false;
  for (const auto& [name, up] : transparent->upstreams) {
    (void)name;
    some |= up.transparent;
  }
  EXPECT_TRUE(some);
  for (const auto& [name, up] : LoadRuleset(ProxyText())->upstreams) {
    EXPECT_FALSE(up.transparent) << name;
  }
  EXPECT_FALSE(LoadRuleset(
      with(R"("mode": "proxy_v2")", R"("mode": "splice")")));
  // A terminated port is TCP's.
  std::string text = ProxyText();
  auto at = text.find(R"("terminate")");
  ASSERT_NE(at, std::string::npos);
  auto proto = text.find(R"("proto": "tcp")", at);
  ASSERT_NE(proto, std::string::npos);
  text.replace(proto, 14, R"("proto": "udp")");
  EXPECT_FALSE(LoadRuleset(text));
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
