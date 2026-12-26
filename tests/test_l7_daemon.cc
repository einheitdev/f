/// @file test_l7_daemon.cc
/// @brief f-l7's flow state machine with a fake ring, fake conntrack
/// maps and a fake raw socket (LAYER7_REDESIGN.md § 2.4 to § 2.13,
/// § 11): pending, decide, re-inject, late copies, the guard and its
/// resend, the stall release, the deadline, both caps, deny, and a
/// restart's re-decision; and QUIC's (§ 4): Initials held, read and
/// sent on, the guard on Initials, a second connection on a tuple.

#include "f/l7/daemon.h"

#include <gtest/gtest.h>

#include <cstring>
#include <format>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <memory>
#include <string>
#include <vector>

#include "f/l7/handoff.h"
#include "f/l7/ruleset.h"
#include "support/l7_builders.h"
#include "support/quic_seal.h"

namespace f::l7 {
namespace {

// Packets, sequence numbers and times are the subject here, so their
// numbers are literals.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using testing::Bytes;
using testing::PacketSpec;

constexpr uint32_t kZone = 7;
constexpr uint32_t kBase = 1000;
constexpr uint32_t kLanIf = 3;
constexpr uint32_t kWanIf = 5;
constexpr uint64_t kMs = 1'000'000;

class FakeCt : public CtMap {
 public:
  auto Lookup(std::span<const uint8_t> key, ConnValue* out) -> bool override {
    auto it = entries.find(Bytes(key.begin(), key.end()));
    if (it == entries.end()) {
      return false;
    }
    *out = it->second;
    return true;
  }

  auto UpdateExisting(std::span<const uint8_t> key, const ConnValue& value)
      -> int override {
    auto it = entries.find(Bytes(key.begin(), key.end()));
    if (it == entries.end()) {
      return ENOENT;
    }
    it->second = value;
    ++writes;
    return 0;
  }

  auto Take(std::span<const uint8_t> key, ConnValue* out) -> bool override {
    auto it = entries.find(Bytes(key.begin(), key.end()));
    if (it == entries.end()) {
      return false;
    }
    *out = it->second;
    entries.erase(it);
    return true;
  }

  auto PutNew(std::span<const uint8_t> key, const ConnValue& value)
      -> int override {
    if (!entries.emplace(Bytes(key.begin(), key.end()), value).second) {
      return EEXIST;
    }
    ++writes;
    return 0;
  }

  std::map<Bytes, ConnValue> entries;
  int writes = 0;
};

struct Sent {
  Bytes packet;
  uint32_t ifindex = 0;
  std::optional<LinkHop> link;
  bool local = false;
};

class FakeSender : public Sender {
 public:
  auto Send(std::span<const uint8_t> packet, const Hop& hop)
      -> SendResult override {
    sent.push_back({Bytes(packet.begin(), packet.end()), hop.ifindex,
                    hop.link, hop.local});
    if (hop.link && !refuse_link) {
      return SendResult::kLink;
    }
    return SendResult::kRoute;
  }

  std::vector<Sent> sent;
  /// The kernel refusing every send on a link: the raw socket's then.
  bool refuse_link = false;
};

class FakeHops : public HopMap {
 public:
  auto Lookup(const Tuple& key) -> std::optional<LinkHop> override {
    ++lookups;
    auto it = hops.find(KeyBytesOf(key));
    if (it == hops.end()) {
      return std::nullopt;
    }
    return it->second;
  }

  static auto KeyBytesOf(const Tuple& key) -> Bytes {
    RawTuple raw = RawTupleOf(key);
    Bytes b(sizeof(raw));
    std::memcpy(b.data(), &raw, sizeof(raw));
    return b;
  }

  std::map<Bytes, LinkHop> hops;
  int lookups = 0;
};

class FakeDrops : public DropSink {
 public:
  void Dropped(const DropNotice& notice) override { notices.push_back(notice); }
  void Named(const NameNotice& notice) override { named.push_back(notice); }

  std::vector<DropNotice> notices;
  std::vector<NameNotice> named;
};

auto Ruleset() -> std::string {
  return R"({
    "schema": "f-l7-ruleset/1", "abi": 1, "policy_id": 42,
    "source_sha256": "",
    "tables": {},
    "zones": {"lan": {
      "zone_id": 7, "fail": "closed", "names": "drops", "first_rule": 0,
      "bypass": null,
      "held": [{"rule": 0, "proto": "tcp", "ports": [[443, 443], [80, 80]]}],
      "rules": [
        {"rule": 0, "line": 3,
         "text": "drop if pkt.dst_port == 443 and tls.sni ends_with \".bad.example\"",
         "action": "drop", "verdict": "deny",
         "when": {"all": [
           {"field": "pkt.dst_port", "op": "eq", "value": 443},
           {"field": "tls.sni", "op": "ends_with", "value": ".bad.example"}]}},
        {"rule": 1, "line": 4,
         "text": "drop if pkt.dst_port == 80 and http.host == \"bad.example\"",
         "action": "drop", "verdict": "deny",
         "when": {"all": [
           {"field": "pkt.dst_port", "op": "eq", "value": 80},
           {"field": "http.host", "op": "eq", "value": "bad.example"}]}},
        {"rule": 2, "line": 5, "text": "redirect to wan",
         "action": "redirect", "verdict": "allow", "when": {"all": []},
         "to": "wan"},
        {"rule": null, "line": 0, "text": "default drop", "action": "drop",
         "verdict": "deny", "when": {"all": []}}
      ]}}})";
}

auto MakeTuple(std::array<uint8_t, 16> s, std::array<uint8_t, 16> d,
               uint16_t sport, uint16_t dport, uint8_t family = 4) -> Tuple {
  Tuple t;
  t.family = family;
  t.saddr = s;
  t.daddr = d;
  t.sport = sport;
  t.dport = dport;
  return t;
}

/// The routing view (after masquerade) and the client's own.
auto KeyTuple(uint16_t sport = 61000, uint16_t dport = 443) -> Tuple {
  return MakeTuple(testing::V4(203, 0, 113, 1), testing::V4(198, 51, 100, 9),
                   sport, dport);
}

auto WireTuple(uint16_t sport = 40000, uint16_t dport = 443,
               uint8_t host = 2) -> Tuple {
  return MakeTuple(testing::V4(10, 0, 0, host), testing::V4(198, 51, 100, 9),
                   sport, dport);
}

auto KeyOf(const Tuple& t) -> Bytes {
  ConnKey k = ConnKeyOf(t);
  Bytes b(sizeof(k));
  std::memcpy(b.data(), &k, sizeof(k));
  return b;
}

void PutRaw(RawTuple* raw, const Tuple& t) {
  std::memset(raw, 0, sizeof(*raw));
  std::memcpy(&raw->saddr[0], t.saddr.data(), 16);
  std::memcpy(&raw->daddr[0], t.daddr.data(), 16);
  raw->sport = t.sport;
  raw->dport = t.dport;
  raw->family = t.family;
}

struct CopySpec {
  Kind kind = Kind::kPending;
  Tuple key = KeyTuple();
  Tuple wire = WireTuple();
  uint32_t base = kBase;
  uint32_t seq = kBase;
  uint32_t ack = 5555;
  std::string payload;
  uint32_t egress = kWanIf;
  uint16_t id = 0x100;
  uint16_t tail = 0;
  uint8_t flags = 0;
  /// The ruleset the parking program was compiled with.
  uint32_t stamp = 0;
};

/// `stamp` as a copy event's three bytes.
void PutStamp(RawEvent* ev, uint32_t stamp) {
  ev->stamp[0] = static_cast<uint8_t>(stamp);
  ev->stamp[1] = static_cast<uint8_t>(stamp >> 8);
  ev->stamp[2] = static_cast<uint8_t>(stamp >> 16);
}

/// A ring record: the event header, then the packet from its IP header.
auto Record(const CopySpec& c) -> Bytes {
  PacketSpec p;
  p.src = c.key.saddr;
  p.dst = c.key.daddr;
  p.sport = c.key.sport;
  p.dport = c.key.dport;
  p.seq = c.seq;
  p.ack = c.ack;
  p.id = c.id;
  Bytes pkt = testing::Headers(p, c.payload.size());
  testing::Append(&pkt, c.payload);
  RawEvent ev{};
  ev.magic = kEventMagic;
  ev.version = kEventVersion;
  ev.kind = static_cast<uint8_t>(c.kind);
  ev.family = c.key.family;
  ev.zone_id = kZone;
  ev.base_seq = c.base;
  ev.ifindex = kLanIf;
  ev.egress_ifindex = c.egress;
  ev.flags = c.flags;
  ev.l4_off = 20;
  ev.len = static_cast<uint16_t>(pkt.size());
  ev.tail = c.tail;
  PutStamp(&ev, c.stamp);
  ev.pkt_len = static_cast<uint32_t>(pkt.size());
  PutRaw(&ev.key, c.key);
  PutRaw(&ev.wire, c.wire);
  Bytes out(sizeof(ev));
  std::memcpy(out.data(), &ev, sizeof(ev));
  testing::Append(&out, pkt);
  return out;
}

auto PayloadOf(const Bytes& packet) -> std::string {
  auto info = ReadHeader(packet).value();
  return {packet.begin() + static_cast<std::ptrdiff_t>(info.len), packet.end()};
}

auto SeqOfPacket(const Bytes& packet) -> uint32_t {
  return SeqOf(packet).value();
}

auto FlagsOf(const Bytes& packet) -> uint8_t {
  return packet[ReadHeader(packet).value().l3_len + 13];
}

auto Str(const Bytes& b) -> std::string { return {b.begin(), b.end()}; }

class DaemonTest : public ::testing::Test {
 protected:
  void SetUp() override {
    Limits limits;
    limits.per_source = 3;
    limits.global = 5;
    Reset(limits);
  }

  void Reset(Limits limits, const std::string& ruleset = Ruleset()) {
    shared = std::make_unique<Shared>(limits);
    auto rs = LoadRuleset(ruleset);
    ASSERT_TRUE(rs.has_value()) << rs.error();
    auto policy = std::make_shared<Policy>();
    policy->ruleset = std::move(*rs);
    shared->SetPolicy(policy);
    worker = std::make_unique<Worker>(shared.get(), CtMaps{&ct, nullptr},
                                      &sender, &drops);
  }

  /// The datapath's entry for a flow: pending from `base`.
  void Pend(const Tuple& key, uint32_t base = kBase) {
    ConnValue v{};
    v.state = 0x01;
    v.l7_state = static_cast<uint8_t>(State::kPending);
    v.l7_base = base;
    v.l7_rule = kRuleNone;
    ct.entries[KeyOf(key)] = v;
  }

  auto Entry(const Tuple& key) -> ConnValue { return ct.entries[KeyOf(key)]; }

  void Feed(const CopySpec& c, uint64_t now = 0) {
    worker->OnRecord(Record(c), now);
  }

  /// Packets sent, of `ifindex`, and their payloads.
  auto Payloads(uint32_t ifindex) -> std::string {
    std::string out;
    for (const auto& s : sender.sent) {
      if (s.ifindex == ifindex && (FlagsOf(s.packet) & 0x04) == 0) {
        out += PayloadOf(s.packet);
      }
    }
    return out;
  }

  auto Rsts() -> std::vector<Sent> {
    std::vector<Sent> out;
    for (const auto& s : sender.sent) {
      if ((FlagsOf(s.packet) & 0x04) != 0) {
        out.push_back(s);
      }
    }
    return out;
  }

  FakeCt ct;
  FakeSender sender;
  FakeDrops drops;
  std::unique_ptr<Shared> shared;
  std::unique_ptr<Worker> worker;
};

TEST_F(DaemonTest, AllowedHelloIsReinjectedAfterTheVerdict) {
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.payload = hello});
  auto v = Entry(KeyTuple());
  EXPECT_EQ(v.l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(v.l7_guard, hello.size());
  // The redirect's position in the zone's rules.
  EXPECT_EQ(v.l7_rule, 2);
  ASSERT_EQ(sender.sent.size(), 1U);
  EXPECT_EQ(sender.sent[0].ifindex, kWanIf);
  EXPECT_EQ(PayloadOf(sender.sent[0].packet), hello);
  EXPECT_EQ(SeqOfPacket(sender.sent[0].packet), kBase);
  EXPECT_TRUE(ChecksumsOk(sender.sent[0].packet));
  EXPECT_EQ(worker->Retained(), 1U);
  EXPECT_EQ(shared->counters.allowed.load(), 1U);
  EXPECT_TRUE(drops.notices.empty());
}

TEST_F(DaemonTest, HelloInThreeSegmentsOutOfOrder) {
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  const size_t a = 50;
  const size_t b = 120;
  Feed({.seq = kBase + static_cast<uint32_t>(b), .payload = hello.substr(b)});
  Feed({.seq = kBase, .payload = hello.substr(0, a)});
  EXPECT_TRUE(sender.sent.empty());
  EXPECT_EQ(worker->Pending(), 1U);
  Feed({.seq = kBase + static_cast<uint32_t>(a),
        .payload = hello.substr(a, b - a)});
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kAllow));
  // In the client's own segments: three, each from where it began.
  ASSERT_EQ(sender.sent.size(), 3U);
  EXPECT_EQ(Payloads(kWanIf), hello);
}

TEST_F(DaemonTest, DataPastTheHelloInTheSameWrite) {
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.payload = hello + "early data"});
  auto v = Entry(KeyTuple());
  EXPECT_EQ(v.l7_guard, hello.size() + 10);
  EXPECT_EQ(Payloads(kWanIf), hello + "early data");
}

TEST_F(DaemonTest, DeniedSniResetsBothSidesAndNamesIt) {
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("x.bad.example"));
  Feed({.ack = 777, .payload = hello});
  auto v = Entry(KeyTuple());
  EXPECT_EQ(v.l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(v.l7_rule, 0);
  EXPECT_EQ(Payloads(kWanIf), "");
  auto rsts = Rsts();
  ASSERT_EQ(rsts.size(), 2U);
  // To the server, from the routing view, at the first data byte.
  EXPECT_EQ(rsts[0].ifindex, kWanIf);
  EXPECT_EQ(SeqOfPacket(rsts[0].packet), kBase);
  EXPECT_EQ(std::memcmp(rsts[0].packet.data() + 12, KeyTuple().saddr.data(), 4),
            0);
  // To the client, from the tuple it sent to, at its own ACK.
  EXPECT_EQ(rsts[1].ifindex, kLanIf);
  EXPECT_EQ(SeqOfPacket(rsts[1].packet), 777U);
  EXPECT_EQ(
      std::memcmp(rsts[1].packet.data() + 16, WireTuple().saddr.data(), 4),
      0);
  ASSERT_EQ(drops.notices.size(), 1U);
  EXPECT_EQ(drops.notices[0].name, "x.bad.example");
  EXPECT_EQ(drops.notices[0].block_rule, 0U);
  EXPECT_EQ(drops.notices[0].policy_id, 42U);
  EXPECT_EQ(worker->Flows(), 0U);
}

/// The link the datapath recorded for the flow (`fwl_l7_hop`).
auto Link(uint32_t ifindex, uint8_t tag) -> LinkHop {
  LinkHop hop;
  hop.ifindex = ifindex;
  hop.dmac = {0x02, 0, 0, 0, 0, tag};
  hop.smac = {0x02, 0, 0, 0, 1, tag};
  return hop;
}

class LinkTest : public DaemonTest {
 protected:
  void SetUp() override {
    DaemonTest::SetUp();
    worker->Rebind(CtMaps{.ct4 = &ct, .ct6 = nullptr, .hops = &hops}, &sender,
                   &drops);
  }

  FakeHops hops;
};

constexpr uint32_t kUplink2 = 9;

TEST_F(LinkTest, AllowedBytesGoOnTheLinkTheFlowWasForwardedBy) {
  Pend(KeyTuple());
  hops.hops[FakeHops::KeyBytesOf(KeyTuple())] = Link(kUplink2, 1);
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.payload = hello});
  ASSERT_EQ(sender.sent.size(), 1U);
  ASSERT_TRUE(sender.sent[0].link.has_value());
  EXPECT_EQ(sender.sent[0].link->ifindex, kUplink2);
  EXPECT_EQ(sender.sent[0].link->dmac, Link(kUplink2, 1).dmac);
  EXPECT_EQ(sender.sent[0].link->smac, Link(kUplink2, 1).smac);
  // The interface the park's FIB lookup named, should the link refuse.
  EXPECT_EQ(sender.sent[0].ifindex, kWanIf);
  EXPECT_EQ(PayloadOf(sender.sent[0].packet), hello);
  EXPECT_EQ(shared->counters.link_sent.load(), 1U);
  EXPECT_EQ(shared->counters.packets_sent.load(), 1U);
  EXPECT_EQ(shared->counters.link_fallback.load(), 0U);
}

TEST_F(LinkTest, WithNoLinkRecordedTheBytesGoByTheRoute) {
  // The flow's segments went to the stack (or none was forwarded yet):
  // the raw socket, through the output path, as before.
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example"))});
  ASSERT_EQ(sender.sent.size(), 1U);
  EXPECT_FALSE(sender.sent[0].link.has_value());
  EXPECT_EQ(sender.sent[0].ifindex, kWanIf);
  EXPECT_GE(hops.lookups, 1);
  EXPECT_EQ(shared->counters.link_sent.load(), 0U);
}

TEST_F(LinkTest, ALinkTheKernelRefusesIsSentByTheRoute) {
  Pend(KeyTuple());
  hops.hops[FakeHops::KeyBytesOf(KeyTuple())] = Link(kUplink2, 1);
  sender.refuse_link = true;
  Feed({.payload = Str(testing::TypicalHello("www.good.example"))});
  EXPECT_EQ(shared->counters.link_fallback.load(), 1U);
  EXPECT_EQ(shared->counters.link_sent.load(), 0U);
  EXPECT_EQ(shared->counters.packets_sent.load(), 1U);
  EXPECT_EQ(shared->counters.send_errors.load(), 0U);
}

TEST_F(LinkTest, ADenysServerRstsGoOnTheLinkAndTheClientsByTheRoute) {
  Pend(KeyTuple());
  hops.hops[FakeHops::KeyBytesOf(KeyTuple())] = Link(kUplink2, 1);
  Feed({.ack = 777, .payload = Str(testing::TypicalHello("x.bad.example"))});
  auto rsts = Rsts();
  ASSERT_EQ(rsts.size(), 2U);
  // The server's as the held bytes would have gone.
  ASSERT_TRUE(rsts[0].link.has_value());
  EXPECT_EQ(rsts[0].link->ifindex, kUplink2);
  // The client's from the tuple it sent to, out of the port it came by.
  EXPECT_FALSE(rsts[1].link.has_value());
  EXPECT_EQ(rsts[1].ifindex, kLanIf);
  EXPECT_EQ(shared->counters.rsts.load(), 2U);
}

TEST_F(LinkTest, TheBoxsOwnFlowsBytesGoWithTheHopGivenBack) {
  // A copy of a park at an endpoints zone's @tc_egress: the frame was
  // the one leaving, so the link is the uplink with the stack's own
  // MACs, and nothing forwards it.
  Pend(KeyTuple());
  hops.hops[FakeHops::KeyBytesOf(KeyTuple())] = Link(kUplink2, 1);
  Feed({.payload = Str(testing::TypicalHello("www.good.example")),
        .flags = kFlagLocal});
  ASSERT_EQ(sender.sent.size(), 1U);
  ASSERT_TRUE(sender.sent[0].link.has_value());
  EXPECT_TRUE(sender.sent[0].local);
}

TEST_F(LinkTest, AForwardedFlowsBytesAreOneHopDown) {
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example"))});
  ASSERT_EQ(sender.sent.size(), 1U);
  EXPECT_FALSE(sender.sent[0].local);
}

TEST_F(LinkTest, TheBoxsOwnFlowsRstsKeepTheirOwnTtl) {
  Pend(KeyTuple());
  hops.hops[FakeHops::KeyBytesOf(KeyTuple())] = Link(kUplink2, 1);
  Feed({.ack = 777,
        .payload = Str(testing::TypicalHello("x.bad.example")),
        .flags = kFlagLocal});
  auto rsts = Rsts();
  ASSERT_EQ(rsts.size(), 2U);
  EXPECT_FALSE(rsts[0].local);
  EXPECT_FALSE(rsts[1].local);
}

TEST_F(LinkTest, AGuardsResendGoesOnTheLinkRecordedNow) {
  Pend(KeyTuple());
  hops.hops[FakeHops::KeyBytesOf(KeyTuple())] = Link(kUplink2, 1);
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.payload = hello});
  // The next hop's MAC changed since: the resend takes what the
  // datapath recorded last, not what the first send found.
  hops.hops[FakeHops::KeyBytesOf(KeyTuple())] = Link(kUplink2, 2);
  sender.sent.clear();
  Feed({.kind = Kind::kGuard, .payload = hello, .id = 0x200});
  ASSERT_EQ(sender.sent.size(), 1U);
  ASSERT_TRUE(sender.sent[0].link.has_value());
  EXPECT_EQ(sender.sent[0].link->dmac, Link(kUplink2, 2).dmac);
  EXPECT_EQ(PayloadOf(sender.sent[0].packet), hello);
}

TEST_F(LinkTest, ALateCopyGoesOnTheLinkOfItsFlow) {
  Pend(KeyTuple());
  hops.hops[FakeHops::KeyBytesOf(KeyTuple())] = Link(kUplink2, 1);
  ConnValue& v = ct.entries[KeyOf(KeyTuple())];
  v.l7_state = static_cast<uint8_t>(State::kAllow);
  v.l7_guard = 0;
  Feed({.seq = kBase + 500, .payload = "late bytes"});
  ASSERT_EQ(sender.sent.size(), 1U);
  ASSERT_TRUE(sender.sent[0].link.has_value());
  EXPECT_EQ(sender.sent[0].link->ifindex, kUplink2);
}

TEST_F(LinkTest, AnotherFlowsLinkIsNotTaken) {
  Pend(KeyTuple());
  hops.hops[FakeHops::KeyBytesOf(KeyTuple(61001))] = Link(kUplink2, 1);
  Feed({.payload = Str(testing::TypicalHello("www.good.example"))});
  ASSERT_EQ(sender.sent.size(), 1U);
  EXPECT_FALSE(sender.sent[0].link.has_value());
}

// `show l7 flows` names a flow by its conntrack key: a denied flow's
// name is told with both tuples (decision 3: names are kept on drops).
TEST_F(DaemonTest, ADeniedFlowsNameIsToldByItsKey) {
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("x.bad.example"))}, 9 * kMs);
  ASSERT_EQ(drops.named.size(), 1U);
  const auto& n = drops.named[0];
  EXPECT_FALSE(n.allowed);
  EXPECT_EQ(n.name, "x.bad.example");
  EXPECT_EQ(n.rule, 0);
  EXPECT_EQ(n.zone_id, kZone);
  EXPECT_EQ(n.policy_id, 42U);
  EXPECT_EQ(n.ts_ns, 9 * kMs);
  EXPECT_EQ(n.key.sport, KeyTuple().sport);
  EXPECT_EQ(n.wire.sport, WireTuple().sport);
  EXPECT_EQ(n.proto, kIpProtoTcp);
  ASSERT_EQ(drops.notices.size(), 1U);
  EXPECT_EQ(drops.notices[0].proto, kIpProtoTcp);
  auto doc = NameNoticeJson(n);
  EXPECT_EQ(doc["verdict"], "deny");
  EXPECT_EQ(doc["proto"], kIpProtoTcp);
  EXPECT_EQ(doc["key"]["src"], "203.0.113.1");
  EXPECT_EQ(doc["wire"]["src"], "10.0.0.2");
  EXPECT_EQ(doc["key"]["dport"], 443);
}

// An allowed flow's name stays in f-l7 unless the zone asks for it.
TEST_F(DaemonTest, AnAllowedNameIsToldOnlyWhereTheZoneKeepsAllNames) {
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example"))});
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_TRUE(drops.named.empty());

  std::string all = Ruleset();
  const auto at = all.find(R"("names": "drops")");
  ASSERT_NE(at, std::string::npos);
  all.replace(at, 16, R"("names": "all"  )");
  Limits limits;
  Reset(limits, all);
  auto key = KeyTuple(61003);
  Pend(key);
  Feed({.key = key, .wire = WireTuple(40003),
        .payload = Str(testing::TypicalHello("www.good.example"))});
  ASSERT_EQ(drops.named.size(), 1U);
  EXPECT_TRUE(drops.named[0].allowed);
  EXPECT_EQ(drops.named[0].name, "www.good.example");
  EXPECT_EQ(drops.named[0].rule, 2);
  EXPECT_EQ(NameNoticeJson(drops.named[0])["verdict"], "allow");
}

// Allowed names are flow records at fwd: a zone tells at most
// `names_per_s` a second of them, and the rest are counted. Each says
// the rule's index in its block and the interface, as a drop does.
TEST_F(DaemonTest, AllowedNamesAreBoundedPerZone) {
  std::string all = Ruleset();
  const auto at = all.find(R"("names": "drops")");
  ASSERT_NE(at, std::string::npos);
  all.replace(at, 16, R"("names": "all"  )");
  Limits limits;
  limits.names_per_s = 2;
  Reset(limits, all);
  auto open = [&](uint16_t port, uint64_t now) {
    auto key = KeyTuple(port);
    Pend(key);
    Feed({.key = key, .wire = WireTuple(port),
          .payload = Str(testing::TypicalHello("www.good.example"))},
         now);
  };
  for (uint16_t i = 0; i < 5; ++i) {
    open(static_cast<uint16_t>(62000 + i), 10 * kMs);
  }
  ASSERT_EQ(drops.named.size(), 2U);
  EXPECT_EQ(shared->counters.names_recorded.load(), 2U);
  EXPECT_EQ(shared->counters.names_suppressed.load(), 3U);
  EXPECT_EQ(shared->counters.allowed.load(), 5U);
  const auto& n = drops.named[0];
  ASSERT_TRUE(n.block_rule.has_value());
  EXPECT_EQ(*n.block_rule, 2U);
  EXPECT_EQ(n.ifindex, kLanIf);
  auto doc = NameNoticeJson(n);
  EXPECT_EQ(doc["block_rule"], 2);
  EXPECT_EQ(doc["ifindex"], kLanIf);
  // Half a second later, one more fits; a second later, two.
  open(62010, 510 * kMs);
  EXPECT_EQ(drops.named.size(), 3U);
  open(62011, 520 * kMs);
  EXPECT_EQ(drops.named.size(), 3U);
  open(62012, 1600 * kMs);
  open(62013, 1600 * kMs);
  EXPECT_EQ(drops.named.size(), 5U);
}

// Denied names are drops: never held back by the rate.
TEST_F(DaemonTest, DeniedNamesAreNotBounded) {
  Limits limits;
  limits.names_per_s = 0;
  Reset(limits);
  for (uint16_t i = 0; i < 3; ++i) {
    auto key = KeyTuple(static_cast<uint16_t>(63000 + i));
    Pend(key);
    Feed({.key = key, .wire = WireTuple(static_cast<uint16_t>(41000 + i)),
          .payload = Str(testing::TypicalHello("x.bad.example"))});
  }
  EXPECT_EQ(drops.named.size(), 3U);
  EXPECT_EQ(drops.notices.size(), 3U);
  EXPECT_EQ(shared->counters.names_suppressed.load(), 0U);
}

TEST(NameBudgetTest, ABucketPerZone) {
  NameBudget b(1);
  EXPECT_TRUE(b.Take(1, 0));
  EXPECT_FALSE(b.Take(1, 0));
  // Another zone has its own.
  EXPECT_TRUE(b.Take(2, 0));
  EXPECT_TRUE(b.Take(1, 1'000'000'000));
  NameBudget none(0);
  EXPECT_FALSE(none.Take(1, 0));
}

// A rule that allows a name only to the sources of a table: a source
// added to the table at runtime is allowed from its next flow on, and
// denied again once it is taken out (the table update fwd sends).
TEST_F(DaemonTest, ATableWrittenAtRuntimeDecidesTheNextFlow) {
  const std::string ruleset = R"({
    "schema": "f-l7-ruleset/1", "abi": 1, "policy_id": 42,
    "source_sha256": "",
    "tables": {"0": {"name": "trusted", "kind": "cidr4",
                     "source": "/var/lib/f/tables/trusted.txt",
                     "writable": true}},
    "zones": {"lan": {
      "zone_id": 7, "fail": "closed", "names": "drops", "first_rule": 0,
      "bypass": null,
      "held": [{"rule": 0, "proto": "tcp", "ports": [[443, 443]]}],
      "rules": [
        {"rule": 0, "line": 3,
         "text": "redirect to wan if pkt.src_ip in trusted and ...",
         "action": "redirect", "verdict": "allow", "to": "wan",
         "when": {"all": [
           {"field": "pkt.src_ip", "op": "in_table", "table": 0},
           {"field": "tls.sni", "op": "eq", "value": "only.example"}]}},
        {"rule": 1, "line": 4,
         "text": "drop if tls.sni == \"only.example\"",
         "action": "drop", "verdict": "deny",
         "when": {"all": [
           {"field": "tls.sni", "op": "eq", "value": "only.example"}]}},
        {"rule": 2, "line": 5, "text": "redirect to wan",
         "action": "redirect", "verdict": "allow", "when": {"all": []},
         "to": "wan"},
        {"rule": null, "line": 0, "text": "default drop", "action": "drop",
         "verdict": "deny", "when": {"all": []}}
      ]}}})";
  Limits limits;
  Reset(limits, ruleset);
  const std::string path = "/var/lib/f/tables/trusted.txt";
  auto set_table = [&](const std::string& text) {
    auto next = ApplyTableUpdate(
        *shared->GetPolicy(),
        {{"update", "tables"}, {"tables", {{path, text}}}});
    ASSERT_TRUE(next.has_value()) << next.error();
    shared->SetPolicy(std::make_shared<const Policy>(std::move(*next)));
  };
  auto state_of = [&](uint16_t port) {
    auto key = KeyTuple(port);
    Pend(key);
    Feed({.key = key, .wire = WireTuple(port),
          .payload = Str(testing::TypicalHello("only.example"))});
    return static_cast<State>(Entry(key).l7_state);
  };
  EXPECT_EQ(state_of(64000), State::kDeny);
  set_table("10.0.0.2/32\n");
  EXPECT_EQ(state_of(64001), State::kAllow);
  EXPECT_EQ(Entry(KeyTuple(64001)).l7_rule, 0);
  set_table("# emptied\n");
  EXPECT_EQ(state_of(64002), State::kDeny);
}

// A flow decided with no name (not TLS, not HTTP) tells nothing.
TEST_F(DaemonTest, NoNameIsToldForAFlowWithout) {
  Pend(KeyTuple());
  Feed({.payload = "SSH-2.0-OpenSSH_9.9\r\n"});
  EXPECT_TRUE(drops.named.empty());
}

TEST_F(DaemonTest, HttpHostDecides) {
  auto key = KeyTuple(61001, 80);
  Pend(key);
  Feed({.key = key,
        .wire = WireTuple(40001, 80),
        .payload = "GET / HTTP/1.1\r\nHost: bad.example\r\n\r\n"});
  EXPECT_EQ(Entry(key).l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(drops.notices.at(0).name, "bad.example");
  auto key2 = KeyTuple(61002, 80);
  Pend(key2);
  Feed({.key = key2,
        .wire = WireTuple(40002, 80),
        .payload = "GET / HTTP/1.1\r\nHost: ok.example\r\n\r\n"});
  EXPECT_EQ(Entry(key2).l7_state, static_cast<uint8_t>(State::kAllow));
}

TEST_F(DaemonTest, GuardedCopyIsAnsweredWithTheDecidedBytes) {
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.payload = hello});
  sender.sent.clear();
  // The client "retransmits" with other bytes: the server gets the
  // decided ones, in this copy's headers, and the copy's tail.
  std::string other(hello.size(), 'X');
  Feed({.kind = Kind::kGuard, .payload = other + "tail", .id = 0x200});
  ASSERT_EQ(sender.sent.size(), 1U);
  EXPECT_EQ(PayloadOf(sender.sent[0].packet), hello + "tail");
  EXPECT_EQ(sender.sent[0].ifindex, kWanIf);
  EXPECT_EQ(shared->counters.guard_resends.load(), 1U);
}

TEST_F(DaemonTest, RetainedBytesGoOnceTheGuardIsCleared) {
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example"))}, 0);
  worker->Sweep(50 * kMs);
  EXPECT_EQ(worker->Retained(), 0U + 1U);
  // The server's ACK went past the guard: the datapath cleared it.
  ct.entries[KeyOf(KeyTuple())].l7_guard = 0;
  worker->Sweep(200 * kMs);
  EXPECT_EQ(worker->Flows(), 0U);
  EXPECT_EQ(shared->counters.retained.load(), 0);
}

TEST_F(DaemonTest, LateCopyAfterTheGuardIsReinjectedAsItIs) {
  Pend(KeyTuple());
  ConnValue& v = ct.entries[KeyOf(KeyTuple())];
  v.l7_state = static_cast<uint8_t>(State::kAllow);
  v.l7_guard = 0;
  Feed({.seq = kBase + 500, .payload = "late bytes"});
  ASSERT_EQ(sender.sent.size(), 1U);
  EXPECT_EQ(PayloadOf(sender.sent[0].packet), "late bytes");
  EXPECT_EQ(shared->counters.late_reinjected.load(), 1U);
}

TEST_F(DaemonTest, CopiesOfADeniedOrGoneFlowAreDropped) {
  Pend(KeyTuple());
  ct.entries[KeyOf(KeyTuple())].l7_state = static_cast<uint8_t>(State::kDeny);
  Feed({.payload = "x"});
  ct.entries.clear();
  Feed({.payload = "y"});
  EXPECT_TRUE(sender.sent.empty());
  EXPECT_EQ(shared->counters.late_dropped.load(), 2U);
}

TEST_F(DaemonTest, GuardCopyAfterARestartIsDecidedAgain) {
  // An entry the previous f-l7 allowed and guarded; this one has no
  // flow for it.
  Pend(KeyTuple());
  ConnValue& v = ct.entries[KeyOf(KeyTuple())];
  v.l7_state = static_cast<uint8_t>(State::kAllow);
  v.l7_guard = 300;
  std::string hello = Str(testing::TypicalHello("x.bad.example"));
  Feed({.kind = Kind::kGuard, .payload = hello});
  EXPECT_EQ(shared->counters.redecided.load(), 1U);
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kDeny));
}

/// Ruleset() with a datapath tail: a drop by name, then an allow f-l7
/// cannot read (entry 1) and the default (entry 2), which the park
/// picks between.
auto TailRuleset() -> std::string {
  return R"({
    "schema": "f-l7-ruleset/1", "abi": 1, "policy_id": 42,
    "source_sha256": "",
    "tables": {},
    "zones": {"lan": {
      "zone_id": 7, "fail": "closed", "names": "drops", "first_rule": 0,
      "bypass": null, "tail": 1,
      "held": [{"rule": 0, "proto": "tcp", "ports": [[443, 443]]}],
      "rules": [
        {"rule": 0, "line": 3,
         "text": "drop if pkt.dst_port == 443 and tls.sni ends_with \".bad.example\"",
         "action": "drop", "verdict": "deny",
         "when": {"all": [
           {"field": "pkt.dst_port", "op": "eq", "value": 443},
           {"field": "tls.sni", "op": "ends_with", "value": ".bad.example"}]}},
        {"rule": 1, "line": 4, "text": "redirect to wan if pkt.endpoint in ok",
         "action": "redirect", "verdict": "allow", "when": {"any": []},
         "to": "wan"},
        {"rule": null, "line": 0, "text": "default drop", "action": "drop",
         "verdict": "deny", "when": {"all": []}}
      ]}}})";
}

TEST_F(DaemonTest, TheDatapathTailDecidesWhatNoRuleByNameDoes) {
  Reset(Limits{}, TailRuleset());
  // The park picked the allow (entry 1, carried as 2).
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example")),
        .tail = 2});
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(Entry(KeyTuple()).l7_rule, 1);
  // A name by which a rule before the tail drops: dropped, whatever
  // the park picked.
  Tuple bad = KeyTuple(61001);
  Pend(bad);
  Feed({.key = bad,
        .payload = Str(testing::TypicalHello("x.bad.example")),
        .tail = 2});
  EXPECT_EQ(Entry(bad).l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(Entry(bad).l7_rule, 0);
  // The park picked the default: denied by it.
  Tuple other = KeyTuple(61002);
  Pend(other);
  Feed({.key = other,
        .payload = Str(testing::TypicalHello("www.good.example")),
        .tail = 3});
  EXPECT_EQ(Entry(other).l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(Entry(other).l7_rule, 2);
  // No pick (an object without the tail): denied, as f-l7 fails closed.
  Tuple none = KeyTuple(61003);
  Pend(none);
  Feed({.key = none,
        .payload = Str(testing::TypicalHello("www.good.example"))});
  EXPECT_EQ(Entry(none).l7_state, static_cast<uint8_t>(State::kDeny));
}

TEST_F(DaemonTest, TheLatestCopysPickDecides) {
  Reset(Limits{}, TailRuleset());
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  // The hello in two segments, the second with the pick.
  Feed({.payload = hello.substr(0, 40), .tail = 3});
  Feed({.seq = kBase + 40, .payload = hello.substr(40), .tail = 2});
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(Entry(KeyTuple()).l7_rule, 1);
}

TEST_F(DaemonTest, StalledPrefixIsReleasedAndFrozen) {
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.payload = hello.substr(0, 100)}, 0);
  worker->Sweep(10 * kMs);
  EXPECT_TRUE(sender.sent.empty());
  worker->Sweep(31 * kMs);
  EXPECT_EQ(shared->counters.released.load(), 1U);
  EXPECT_EQ(Payloads(kWanIf), hello.substr(0, 100));
  sender.sent.clear();
  // A retransmission reaching into the released prefix with other
  // bytes: the frozen ones go out again, the rest is held.
  std::string changed = std::string(100, 'Z') + hello.substr(100, 20);
  Feed({.payload = changed}, 40 * kMs);
  EXPECT_EQ(Payloads(kWanIf), hello.substr(0, 100));
  EXPECT_EQ(shared->counters.frozen_resends.load(), 1U);
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kPending));
  sender.sent.clear();
  Feed({.seq = kBase + 100, .payload = hello.substr(100)}, 50 * kMs);
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kAllow));
  // Only what had not gone yet.
  EXPECT_EQ(Payloads(kWanIf), hello.substr(100));
}

TEST_F(DaemonTest, ReleasedThenDeniedResetsAtBothSequenceNumbers) {
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("x.bad.example"));
  Feed({.payload = hello.substr(0, 64)}, 0);
  worker->Sweep(40 * kMs);
  Feed({.seq = kBase + 64, .payload = hello.substr(64)}, 50 * kMs);
  auto rsts = Rsts();
  ASSERT_EQ(rsts.size(), 3U);
  EXPECT_EQ(SeqOfPacket(rsts[0].packet), kBase);
  EXPECT_EQ(SeqOfPacket(rsts[1].packet), kBase + 64);
}

TEST_F(DaemonTest, AReleaseIsWrittenIntoTheEntry) {
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.payload = hello.substr(0, 100)}, 0);
  worker->Sweep(40 * kMs);
  auto v = Entry(KeyTuple());
  EXPECT_EQ(v.l7_released, 100);
  EXPECT_EQ(v.l7_state, static_cast<uint8_t>(State::kPending));
  // The verdict clears it.
  Feed({.seq = kBase + 100, .payload = hello.substr(100)}, 50 * kMs);
  v = Entry(KeyTuple());
  EXPECT_EQ(v.l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(v.l7_released, 0);
}

TEST_F(DaemonTest, AReleaseIsNotWrittenIntoAnotherConnection) {
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.payload = hello.substr(0, 100)}, 0);
  // A new SYN on the tuple before the stall: another base.
  ct.entries[KeyOf(KeyTuple())].l7_base = kBase + 5000;
  worker->Sweep(40 * kMs);
  EXPECT_EQ(Entry(KeyTuple()).l7_released, 0);
}

/// An entry a killed f-l7 had released 100 bytes of, and a new worker
/// that never saw them.
class LostHeadTest : public DaemonTest {
 protected:
  void Lost() {
    Pend(KeyTuple());
    ct.entries[KeyOf(KeyTuple())].l7_released = 100;
    hello = Str(testing::TypicalHello("www.good.example"));
  }

  std::string hello;
};

TEST_F(LostHeadTest, ClosedResetsBothEndsAtOnce) {
  Lost();
  // The tail: the client will never send the head again.
  Feed({.seq = kBase + 100, .ack = 4321, .payload = hello.substr(100)}, 0);
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(shared->counters.lost_head_reset.load(), 1U);
  EXPECT_EQ(worker->Flows(), 0U);
  // Not the allowed name, and none of the tail: the server is reset at
  // the byte it expects next, past what was released, and the client
  // at what it acknowledged.
  EXPECT_TRUE(Payloads(kWanIf).empty());
  auto rsts = Rsts();
  ASSERT_EQ(rsts.size(), 3U);
  EXPECT_EQ(SeqOfPacket(rsts[1].packet), kBase + 100);
  EXPECT_EQ(rsts[1].ifindex, kWanIf);
  EXPECT_EQ(SeqOfPacket(rsts[2].packet), 4321U);
  EXPECT_EQ(rsts[2].ifindex, kLanIf);
  ASSERT_EQ(drops.notices.size(), 1U);
  EXPECT_TRUE(drops.notices[0].refused);
}

TEST_F(LostHeadTest, ARetransmittedHeadIsNotDecidedByName) {
  Lost();
  // The whole hello again, naming a denied name or an allowed one: the
  // server has the first 100 bytes as they were, not these.
  Feed({.payload = Str(testing::TypicalHello("x.bad.example"))}, 0);
  EXPECT_EQ(shared->counters.lost_head_reset.load(), 1U);
  EXPECT_EQ(shared->counters.denied.load(), 1U);
  EXPECT_TRUE(drops.named.empty());
}

TEST_F(LostHeadTest, BypassForwardsWhatIsHeldPastTheHead) {
  std::string rs = Ruleset();
  rs.replace(rs.find("\"fail\": \"closed\""), 16, "\"fail\": \"bypass\"");
  rs.replace(rs.find("\"bypass\": null"), 14, "\"bypass\": 2");
  Reset(Limits{}, rs);
  Lost();
  Feed({.seq = kBase + 100, .payload = hello.substr(100)}, 0);
  auto v = Entry(KeyTuple());
  EXPECT_EQ(v.l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(v.l7_rule, kRuleBypass);
  EXPECT_EQ(v.l7_guard, 0);
  EXPECT_EQ(Payloads(kWanIf), hello.substr(100));
  EXPECT_TRUE(Rsts().empty());
  EXPECT_EQ(shared->counters.lost_head_bypass.load(), 1U);
  EXPECT_EQ(worker->Flows(), 0U);
}

TEST_F(LostHeadTest, NoReleaseMeansTheHeadIsAwaited) {
  // A pending entry with nothing released: the new f-l7 waits for the
  // client's retransmission of the head, as before.
  Pend(KeyTuple());
  hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.seq = kBase + 100, .payload = hello.substr(100)}, 0);
  EXPECT_EQ(worker->Pending(), 1U);
  Feed({.payload = hello.substr(0, 100)}, kMs);
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(shared->counters.lost_head_reset.load(), 0U);
}

TEST_F(DaemonTest, DeadlineDecidesWithWhatIsThere) {
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  // A partial hello and nothing more: decided at the deadline with
  // tls.sni absent, so the drop by name is false and the redirect
  // decides; what was held goes on.
  Limits l;
  l.stall_release_ns = 100 * 1'000 * kMs;
  l.hello_timeout_ns = 5'000 * kMs;
  Reset(l);
  Pend(KeyTuple());
  Feed({.payload = hello.substr(0, 30)}, 0);
  worker->Sweep(4'999 * kMs);
  EXPECT_EQ(worker->Pending(), 1U);
  worker->Sweep(5'000 * kMs);
  EXPECT_EQ(shared->counters.deadline.load(), 1U);
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(Payloads(kWanIf), hello.substr(0, 30));
  EXPECT_TRUE(Rsts().empty());
}

TEST_F(DaemonTest, NotTlsIsDecidedAtOnceWithoutFields) {
  Pend(KeyTuple());
  Feed({.payload = "SSH-2.0-OpenSSH_9.9\r\n"});
  // No rule matches on port 443 without an SNI: the redirect does.
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(shared->counters.absent.load(), 1U);
}

TEST_F(DaemonTest, PerSourceCapRefusesWithRsts) {
  for (uint16_t i = 0; i < 4; ++i) {
    auto key = KeyTuple(static_cast<uint16_t>(62000 + i));
    Pend(key);
    Feed({.key = key, .wire = WireTuple(static_cast<uint16_t>(41000 + i)),
          .payload = "\x16\x03\x01"});
  }
  EXPECT_EQ(shared->counters.cap_source.load(), 1U);
  EXPECT_EQ(worker->Pending(), 3U);
  EXPECT_EQ(Entry(KeyTuple(62003)).l7_state,
            static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(Rsts().size(), 2U);
  ASSERT_EQ(drops.notices.size(), 1U);
  EXPECT_TRUE(drops.notices[0].refused);
  // Another client is not refused by the first one's share.
  auto other = KeyTuple(62010);
  Pend(other);
  Feed({.key = other, .wire = WireTuple(41010, 443, 3),
        .payload = "\x16\x03\x01"});
  EXPECT_EQ(worker->Pending(), 4U);
}

TEST_F(DaemonTest, GlobalCapRefuses) {
  for (uint8_t host = 2; host < 9; ++host) {
    auto key = KeyTuple(static_cast<uint16_t>(63000 + host));
    Pend(key);
    Feed({.key = key, .wire = WireTuple(41000, 443, host),
          .payload = "\x16\x03\x01"});
  }
  EXPECT_EQ(worker->Pending(), 5U);
  EXPECT_EQ(shared->counters.cap_global.load(), 2U);
  // A decided flow frees its place.
  auto key = KeyTuple(63002);
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.key = key, .wire = WireTuple(41000, 443, 2), .seq = kBase,
        .payload = hello});
  EXPECT_EQ(worker->Pending(), 4U);
}

TEST_F(DaemonTest, NewConnectionOnTheTupleStartsAgain) {
  Pend(KeyTuple());
  Feed({.payload = "\x16\x03\x01\x00"});
  Pend(KeyTuple(), 9000);
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.base = 9000, .seq = 9000, .payload = hello});
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(SeqOfPacket(sender.sent.at(0).packet), 9000U);
  EXPECT_EQ(shared->counters.pending.load(), 0);
}

TEST_F(DaemonTest, ReapedEntryWritesNothing) {
  Pend(KeyTuple());
  Feed({.payload = "\x16\x03\x01"});
  ct.entries.clear();
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.seq = kBase + 3, .payload = hello.substr(3)});
  EXPECT_EQ(shared->counters.verdict_gone.load(), 1U);
  EXPECT_TRUE(ct.entries.empty());
  EXPECT_TRUE(sender.sent.empty());
}

TEST_F(DaemonTest, UnknownZoneFailsClosed) {
  auto policy = std::make_shared<Policy>();
  shared->SetPolicy(policy);
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example"))});
  EXPECT_EQ(Entry(KeyTuple()).l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(shared->counters.unknown_zone.load(), 1U);
}

// --- Reloads: a copy is decided by the ruleset its program stamped ---
//
// fwd attaches a reload's programs hook by hook, then hands f-l7 their
// ruleset. A copy from either program must meet the rules it was
// parked by: the datapath tail's pick is an entry of its own ruleset,
// and another ruleset's reading of it resets an allowed flow (kind_l7's
// L13, before the stamp).

constexpr uint32_t kOld = 0x0A0A0A;
constexpr uint32_t kNew = 0x0B0B0B;
constexpr uint64_t kS = 1'000 * kMs;

/// `text` as a policy with stamp `stamp` (0: none) and source `sha`.
auto Stamped(std::string text, uint32_t stamp, const std::string& sha = "")
    -> std::shared_ptr<Policy> {
  auto at = text.find("\"policy_id\": 42,");
  if (stamp != 0) {
    text.insert(at + std::string("\"policy_id\": 42,").size(),
                " \"stamp\": " + std::to_string(stamp) + ",");
  }
  auto src = text.find("\"source_sha256\": \"\"");
  text.replace(src, std::string("\"source_sha256\": \"\"").size(),
               "\"source_sha256\": \"" + sha + "\"");
  auto rs = LoadRuleset(text);
  EXPECT_TRUE(rs.has_value()) << (rs ? "" : rs.error());
  auto policy = std::make_shared<Policy>();
  policy->ruleset = std::move(*rs);
  return policy;
}

TEST(L7RulesetStampTest, TheStampIsRead) {
  EXPECT_EQ(Stamped(Ruleset(), kNew)->ruleset.stamp, kNew);
  EXPECT_EQ(Stamped(Ruleset(), 0)->ruleset.stamp, 0U);
  // 0 is no stamp, said by leaving it out; and it is 24 bits.
  for (const char* bad : {"0", "16777216", "-1", "\"1\""}) {
    std::string text = Ruleset();
    text.insert(text.find("\"policy_id\"") , std::string("\"stamp\": ") +
                bad + ", ");
    EXPECT_FALSE(LoadRuleset(text).has_value()) << bad;
  }
}

class ReloadTest : public DaemonTest {
 protected:
  void SetUp() override {
    Limits l;
    l.hello_timeout_ns = 5 * kS;
    l.keep_ns = 15 * kS;
    l.stall_release_ns = 30 * kMs;
    shared = std::make_unique<Shared>(l);
    worker = std::make_unique<Worker>(shared.get(), CtMaps{&ct, nullptr},
                                      &sender, &drops);
    // Before the reload: a datapath tail (entry 1 allows, the default
    // drops); after it, no tail and the redirect allows.
    old_policy = Stamped(TailRuleset(), kOld);
    new_policy = Stamped(Ruleset(), kNew);
    shared->SetPolicy(old_policy, 0);
  }

  auto StateOf(const Tuple& key) -> uint8_t { return Entry(key).l7_state; }

  std::shared_ptr<Policy> old_policy;
  std::shared_ptr<Policy> new_policy;
};

constexpr auto kStPending = static_cast<uint8_t>(State::kPending);
constexpr auto kStAllow = static_cast<uint8_t>(State::kAllow);
constexpr auto kStDeny = static_cast<uint8_t>(State::kDeny);

TEST_F(ReloadTest, ANewProgramsCopyWaitsForItsRulesetThenIsAllowed) {
  // The race of kind_l7's L13: the new programs park a flow, with no
  // pick of the old ruleset's tail, before f-l7 is handed the new
  // ruleset. Read by the old one it would be reset.
  Pend(KeyTuple());
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.payload = hello, .stamp = kNew}, 1 * kS);
  EXPECT_EQ(StateOf(KeyTuple()), kStPending);
  EXPECT_TRUE(sender.sent.empty());
  EXPECT_EQ(shared->counters.ruleset_waits.load(), 1U);
  // Held, not released, however long the prefix stands still.
  worker->Sweep(1 * kS + 500 * kMs);
  EXPECT_TRUE(sender.sent.empty());
  EXPECT_EQ(shared->counters.released.load(), 0U);
  // The handoff after the attach: decided at the next sweep, by it.
  shared->SetPolicy(new_policy, 1 * kS + 600 * kMs);
  worker->Sweep(1 * kS + 605 * kMs);
  EXPECT_EQ(StateOf(KeyTuple()), kStAllow);
  EXPECT_EQ(Entry(KeyTuple()).l7_rule, 2);
  EXPECT_EQ(Payloads(kWanIf), hello);
  EXPECT_TRUE(Rsts().empty());
  EXPECT_TRUE(drops.notices.empty());
  EXPECT_EQ(shared->counters.ruleset_unknown.load(), 0U);
}

TEST_F(ReloadTest, ARulesetOfferedAheadDecidesTheNewProgramsCopiesAtOnce) {
  shared->Prepare(new_policy, 1 * kS);
  // Not in force: the old programs' copies still meet the old one.
  EXPECT_EQ(shared->GetPolicy(), old_policy);
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example")),
        .stamp = kNew},
       1 * kS);
  EXPECT_EQ(StateOf(KeyTuple()), kStAllow);
  EXPECT_EQ(shared->counters.ruleset_waits.load(), 0U);
  Tuple bad = KeyTuple(61001);
  Pend(bad);
  Feed({.key = bad, .payload = Str(testing::TypicalHello("x.bad.example")),
        .stamp = kNew},
       1 * kS);
  EXPECT_EQ(StateOf(bad), kStDeny);
  EXPECT_EQ(Entry(bad).l7_rule, 0);
  EXPECT_EQ(shared->counters.ruleset_not_in_force.load(), 2U);
}

TEST_F(ReloadTest, AnOldProgramsCopyAfterTheHandoffMeetsItsOwnRuleset) {
  // Copies in the rings when the handoff came, or flows the old
  // programs parked: the old ruleset's pick is still read by it.
  shared->SetPolicy(new_policy, 1 * kS);
  EXPECT_EQ(shared->Kept(1 * kS), 1U);
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example")),
        .tail = 2, .stamp = kOld},
       1 * kS);
  EXPECT_EQ(StateOf(KeyTuple()), kStAllow);
  EXPECT_EQ(Entry(KeyTuple()).l7_rule, 1);
  // Its default, picked: denied as the old rules say.
  Tuple other = KeyTuple(61002);
  Pend(other);
  Feed({.key = other, .payload = Str(testing::TypicalHello("www.good.example")),
        .tail = 3, .stamp = kOld},
       1 * kS);
  EXPECT_EQ(StateOf(other), kStDeny);
  EXPECT_EQ(Entry(other).l7_rule, 2);
  // And the new programs' by the new rules, no pick needed.
  Tuple fresh = KeyTuple(61003);
  Pend(fresh);
  Feed({.key = fresh, .payload = Str(testing::TypicalHello("www.good.example")),
        .stamp = kNew},
       1 * kS);
  EXPECT_EQ(StateOf(fresh), kStAllow);
  EXPECT_EQ(Entry(fresh).l7_rule, 2);
  // The two by the old ruleset, which is no longer in force.
  EXPECT_EQ(shared->counters.ruleset_not_in_force.load(), 2U);
}

TEST_F(ReloadTest, AFlowBothProgramsCopiedIsDecidedByTheLatestCopy) {
  // The hello's first segment parked by the old program (its default
  // picked), the rest by the new: the pick and the rules both the new
  // program's, never one of each.
  Pend(KeyTuple());
  shared->Prepare(new_policy, 1 * kS);
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  Feed({.payload = hello.substr(0, 40), .tail = 3, .stamp = kOld}, 1 * kS);
  Feed({.seq = kBase + 40, .payload = hello.substr(40), .stamp = kNew},
       1 * kS);
  EXPECT_EQ(StateOf(KeyTuple()), kStAllow);
  EXPECT_EQ(Entry(KeyTuple()).l7_rule, 2);
}

TEST_F(ReloadTest, AStampNoRulesetHasIsRefusedAtTheDeadline) {
  // fwd never handed it (a reload that failed after the attach, an
  // f-l7 that restarted while the rings held the copies): closed, as a
  // flow with no rules is.
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example")),
        .stamp = 0x0C0C0C},
       0);
  worker->Sweep(5 * kS - 1);
  EXPECT_EQ(StateOf(KeyTuple()), kStPending);
  worker->Sweep(5 * kS);
  EXPECT_EQ(StateOf(KeyTuple()), kStDeny);
  EXPECT_EQ(shared->counters.ruleset_waits.load(), 1U);
  EXPECT_EQ(shared->counters.ruleset_unknown.load(), 1U);
  EXPECT_EQ(shared->counters.unknown_zone.load(), 1U);
  EXPECT_EQ(Rsts().size(), 2U);
  ASSERT_EQ(drops.notices.size(), 1U);
  EXPECT_TRUE(drops.notices[0].refused);
}

TEST_F(ReloadTest, AKeptRulesetIsLetGoAfterItsTime) {
  shared->SetPolicy(new_policy, 1 * kS);
  EXPECT_EQ(shared->PolicyFor(kOld, 16 * kS - 1), old_policy);
  EXPECT_EQ(shared->PolicyFor(kOld, 16 * kS), nullptr);
  EXPECT_EQ(shared->Kept(16 * kS), 0U);
  EXPECT_EQ(shared->PolicyFor(kNew, 100 * kS), new_policy);
  // An offer whose handoff never came goes the same way.
  shared->Prepare(Stamped(Ruleset(), 0x0D0D0D), 100 * kS);
  EXPECT_NE(shared->PolicyFor(0x0D0D0D, 114 * kS), nullptr);
  EXPECT_EQ(shared->PolicyFor(0x0D0D0D, 115 * kS), nullptr);
}

TEST_F(ReloadTest, ABurstOfReloadsKeepsTheLatestRulesets) {
  for (uint32_t s = 1; s <= kRulesetsKept + 2; ++s) {
    shared->SetPolicy(Stamped(Ruleset(), s), 1 * kS);
  }
  EXPECT_EQ(shared->Kept(1 * kS), kRulesetsKept);
  EXPECT_EQ(shared->PolicyFor(kOld, 1 * kS), nullptr);
  EXPECT_EQ(shared->PolicyFor(1, 1 * kS), nullptr);
  EXPECT_NE(shared->PolicyFor(2, 1 * kS), nullptr);
  EXPECT_NE(shared->PolicyFor(kRulesetsKept + 2, 1 * kS), nullptr);
}

TEST_F(ReloadTest, TheRulesetInForceIsNotKeptBesideItself) {
  // Offered ahead, then handed off; and a reload back to a kept one.
  shared->Prepare(new_policy, 1 * kS);
  EXPECT_EQ(shared->Kept(1 * kS), 1U);
  shared->SetPolicy(new_policy, 2 * kS);
  EXPECT_EQ(shared->Kept(2 * kS), 1U);
  EXPECT_EQ(shared->PolicyFor(kOld, 2 * kS), old_policy);
  shared->SetPolicy(old_policy, 3 * kS);
  EXPECT_EQ(shared->Kept(3 * kS), 1U);
  EXPECT_EQ(shared->PolicyFor(kOld, 3 * kS), old_policy);
  EXPECT_EQ(shared->PolicyFor(kNew, 3 * kS), new_policy);
  // An offer of the ruleset in force changes nothing; new tables for
  // it (the same stamp) keep nothing.
  shared->Prepare(old_policy, 4 * kS);
  shared->SetPolicy(Stamped(TailRuleset(), kOld), 4 * kS);
  EXPECT_EQ(shared->Kept(4 * kS), 1U);
}

TEST_F(ReloadTest, TwoSourcesWithOneStampAreCounted) {
  const std::string a(64, 'a');
  const std::string b(64, 'b');
  shared->Prepare(Stamped(Ruleset(), 0x0E0E0E, a), 1 * kS);
  shared->Prepare(Stamped(Ruleset(), 0x0E0E0E, b), 1 * kS);
  EXPECT_EQ(shared->counters.ruleset_stamp_clashes.load(), 1U);
  EXPECT_EQ(shared->PolicyFor(0x0E0E0E, 1 * kS)->ruleset.source_sha256, b);
}

/// `Ruleset()` with each entry's key and tag (`l7.json` since the
/// decided-flow labels): entry i's key is `keys[i]`, its tag the low
/// 16 bits of it.
auto Keyed(std::string text, const std::vector<uint64_t>& keys)
    -> std::string {
  size_t at = text.find("\"rules\": [");
  for (uint64_t key : keys) {
    at = text.find("\"rule\": ", at + 1);
    std::string field = std::format("\"key\": \"{:016x}\", \"tag\": {}, ",
                                    key, key & 0xFFFF);
    text.insert(at, field);
    at += field.size();
  }
  return text;
}

TEST_F(ReloadTest, AnOldRulesetsDecisionIsWrittenWithTheEntryInForce) {
  // The old programs' copy, decided by the old ruleset after the
  // handoff: the new programs forward it now, by their entry of the
  // deciding rule's key (f/l7/decided.h).
  auto before = Stamped(Keyed(Ruleset(), {0xA001, 0xB002, 0xC003, 0xD004}),
                        kOld);
  // A rule added after the first: the redirect one further down.
  std::string text = Ruleset();
  auto renumber = [&text](const std::string& from, const std::string& to) {
    text.replace(text.find(from), from.size(), to);
  };
  renumber(R"({"rule": 2, "line": 5)", R"({"rule": 3, "line": 5)");
  renumber(R"({"rule": 1, "line": 4)", R"({"rule": 2, "line": 4)");
  std::string added =
      R"({"rule": 1, "line": 2, "text": "drop if tls.sni == x.example", )"
      R"("action": "drop", "verdict": "deny", )"
      R"("when": {"all": [{"field": "tls.sni", "op": "eq", )"
      R"("value": "x.example"}]}},)";
  text.insert(text.find(R"({"rule": 2, "line": 4)"), added);
  auto after =
      Stamped(Keyed(text, {0xA001, 0xE005, 0xB002, 0xC003, 0xD004}), kNew);
  shared->SetPolicy(before, 0);
  shared->SetPolicy(after, 1 * kS);
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example")),
        .stamp = kOld},
       1 * kS);
  EXPECT_EQ(StateOf(KeyTuple()), kStAllow);
  // The redirect: entry 2 of the old ruleset, 3 of the new.
  EXPECT_EQ(Entry(KeyTuple()).l7_rule, 3);
  EXPECT_EQ(Entry(KeyTuple()).l7_released, 0xC003);
  EXPECT_EQ(shared->counters.decided_carried.load(), 1U);
  // Decided by the ruleset in force: its own entry, carried nowhere.
  Tuple fresh = KeyTuple(61010);
  Pend(fresh);
  Feed({.key = fresh, .payload = Str(testing::TypicalHello("www.good.example")),
        .stamp = kNew},
       1 * kS);
  EXPECT_EQ(Entry(fresh).l7_rule, 3);
  EXPECT_EQ(Entry(fresh).l7_released, 0xC003);
  EXPECT_EQ(shared->counters.decided_carried.load(), 1U);
}

TEST_F(ReloadTest, AnOldRulesetsDecisionByARuleGoneIsRefused) {
  auto before = Stamped(Keyed(Ruleset(), {0xA001, 0xB002, 0xC003, 0xD004}),
                        kOld);
  // The redirect taken out: nothing in force forwards what it allowed.
  std::string text = Ruleset();
  auto from = text.find("{\"rule\": 2,", text.find("\"rules\""));
  auto to = text.find("{\"rule\": null,", from);
  text.erase(from, to - from);
  auto after = Stamped(Keyed(text, {0xA001, 0xB002, 0xD004}), kNew);
  shared->SetPolicy(before, 0);
  shared->SetPolicy(after, 1 * kS);
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example")),
        .stamp = kOld},
       1 * kS);
  EXPECT_EQ(StateOf(KeyTuple()), kStDeny);
  EXPECT_EQ(Entry(KeyTuple()).l7_released, 0);
  EXPECT_EQ(shared->counters.decided_rule_gone.load(), 1U);
  EXPECT_FALSE(Rsts().empty());
  EXPECT_TRUE(Payloads(kWanIf).empty());
  ASSERT_EQ(drops.notices.size(), 1U);
  EXPECT_TRUE(drops.notices[0].refused);
}

TEST_F(ReloadTest, AnOfferedRulesetsDecisionIsItsOwnEntry) {
  auto before = Stamped(Keyed(Ruleset(), {0xA001, 0xB002, 0xC003, 0xD004}),
                        kOld);
  // The second rule taken out: the redirect one further up.
  std::string text = Ruleset();
  auto from = text.find("{\"rule\": 1,", text.find("\"rules\""));
  auto to = text.find("{\"rule\": 2,", from);
  text.erase(from, to - from);
  auto after = Stamped(Keyed(text, {0xA001, 0xC003, 0xD004}), kNew);
  shared->SetPolicy(before, 0);
  shared->Prepare(after, 1 * kS);
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example")),
        .stamp = kNew},
       1 * kS);
  // The new program parked it, and forwards it by its entry 1.
  EXPECT_EQ(Entry(KeyTuple()).l7_rule, 1);
  EXPECT_EQ(Entry(KeyTuple()).l7_released, 0xC003);
  EXPECT_EQ(shared->counters.decided_carried.load(), 0U);
  // And the kept ones are told apart by age.
  auto kept = shared->KeptByAge(1 * kS);
  EXPECT_TRUE(kept.older.empty());
  ASSERT_EQ(kept.newer.size(), 1U);
  EXPECT_EQ(kept.newer[0], after);
  shared->SetPolicy(after, 2 * kS);
  kept = shared->KeptByAge(2 * kS);
  ASSERT_EQ(kept.older.size(), 1U);
  EXPECT_EQ(kept.older[0], before);
  EXPECT_TRUE(kept.newer.empty());
  EXPECT_TRUE(shared->IsOlder(before.get()));
  EXPECT_FALSE(shared->IsOlder(after.get()));
}

TEST_F(ReloadTest, UnstampedRulesetsAreDecidedByAsBefore) {
  // A bundle compiled before the stamp: its copies say 0, and the
  // ruleset in force with no stamp decides them, as it always did.
  auto a = Stamped(Ruleset(), 0);
  auto b = Stamped(TailRuleset(), 0);
  shared->SetPolicy(a, 1 * kS);
  shared->SetPolicy(b, 2 * kS);
  EXPECT_EQ(shared->PolicyFor(0, 2 * kS), b);
  // The first unstamped one is not kept beside the second: only the
  // stamped one from before them is.
  EXPECT_EQ(shared->Kept(2 * kS), 1U);
  Pend(KeyTuple());
  Feed({.payload = Str(testing::TypicalHello("www.good.example")),
        .tail = 2},
       2 * kS);
  EXPECT_EQ(StateOf(KeyTuple()), kStAllow);
}

// A copy behind IPv6 extension headers (the park parses through them):
// read past them at `l4_off`, held and re-injected as fixed header and
// TCP.
TEST_F(DaemonTest, Ipv6BehindAHopByHopHeader) {
  FakeCt ct6;
  worker = std::make_unique<Worker>(shared.get(), CtMaps{&ct, &ct6},
                                    &sender, &drops);
  Tuple key = MakeTuple(testing::V6(0xfd00, 2), testing::V6(0xfd00, 9),
                        41000, 443, 6);
  ConnKey6 k = ConnKey6Of(key);
  Bytes kb(sizeof(k));
  std::memcpy(kb.data(), &k, sizeof(k));
  ConnValue v{};
  v.l7_state = static_cast<uint8_t>(State::kPending);
  v.l7_base = kBase;
  ct6.entries[kb] = v;
  std::string hello = Str(testing::TypicalHello("www.good.example"));
  PacketSpec p;
  p.family = 6;
  p.src = key.saddr;
  p.dst = key.daddr;
  p.sport = key.sport;
  p.dport = key.dport;
  p.seq = kBase;
  Bytes plain = testing::Headers(p, hello.size());
  // Hop-by-hop (next header TCP, length 0: 8 bytes, a PadN).
  Bytes hbh = {6, 0, 1, 4, 0, 0, 0, 0};
  Bytes pkt(plain.begin(), plain.begin() + 40);
  pkt[6] = 0;
  const size_t plen = plain.size() - 40 + hbh.size() + hello.size();
  pkt[4] = static_cast<uint8_t>(plen >> 8);
  pkt[5] = static_cast<uint8_t>(plen);
  testing::Append(&pkt, hbh);
  pkt.insert(pkt.end(), plain.begin() + 40, plain.end());
  testing::Append(&pkt, hello);
  RawEvent ev{};
  ev.magic = kEventMagic;
  ev.version = kEventVersion;
  ev.kind = 0;
  ev.family = 6;
  ev.zone_id = kZone;
  ev.base_seq = kBase;
  ev.ifindex = kLanIf;
  ev.egress_ifindex = kWanIf;
  ev.l4_off = 48;
  ev.len = static_cast<uint16_t>(pkt.size());
  ev.pkt_len = static_cast<uint32_t>(pkt.size());
  PutRaw(&ev.key, key);
  PutRaw(&ev.wire, key);
  Bytes rec(sizeof(ev));
  std::memcpy(rec.data(), &ev, sizeof(ev));
  testing::Append(&rec, pkt);
  worker->OnRecord(rec, 0);
  EXPECT_EQ(shared->counters.ext_headers.load(), 1U);
  EXPECT_EQ(ct6.entries[kb].l7_state, static_cast<uint8_t>(State::kAllow));
  ASSERT_EQ(sender.sent.size(), 1U);
  const auto& out = sender.sent[0].packet;
  EXPECT_EQ(out[6], 6);
  EXPECT_EQ(PayloadOf(out), hello);
  EXPECT_TRUE(ChecksumsOk(out));
}

TEST_F(DaemonTest, BadRecordsAreCounted) {
  worker->OnRecord(Bytes(10, 0), 0);
  Bytes r = Record({.payload = "x"});
  r[0] ^= 0xFF;
  worker->OnRecord(r, 0);
  EXPECT_EQ(shared->counters.bad_events.load(), 2U);
}

TEST_F(DaemonTest, DropNoticeEncodesAsADropRecordWithItsName) {
  DropNotice n;
  n.ts_ns = 99;
  n.zone_id = kZone;
  n.block_rule = 4;
  n.wire = WireTuple();
  n.ifindex = kLanIf;
  n.name = "x.bad.example";
  n.policy_id = 0xABCD;
  auto b = EncodeDropNotice(n);
  ASSERT_EQ(b.size(), kDropRecordSize + 1 + n.name.size());
  uint32_t rule = 0;
  std::memcpy(&rule, b.data() + 20, 4);
  EXPECT_EQ(rule, 4U);
  EXPECT_EQ(b[28], kDropHookL7);
  // The protocol at offset 30: TCP unless the notice says otherwise.
  EXPECT_EQ(b[30], kIpProtoTcp);
  EXPECT_EQ(b[kDropRecordSize], n.name.size());
  n.block_rule.reset();
  n.refused = true;
  n.name = std::string(300, 'a');
  n.proto = kIpProtoUdp;
  b = EncodeDropNotice(n);
  std::memcpy(&rule, b.data() + 20, 4);
  EXPECT_EQ(rule, kDropRuleRefused);
  EXPECT_EQ(b[30], kIpProtoUdp);
  EXPECT_EQ(b[kDropRecordSize], 253);
}

// QUIC (LAYER7_REDESIGN.md § 4): a UDP flow's Initials held, read,
// decided, and sent on whole; the guard on Initials after the verdict.

/// A UDP datagram from `key`'s source to its destination, IPv4, its
/// checksums right.
auto UdpPacket(const Tuple& key, std::span<const uint8_t> payload,
               uint8_t ttl = 64) -> Bytes {
  Bytes udp;
  testing::Put16(&udp, key.sport);
  testing::Put16(&udp, key.dport);
  testing::Put16(&udp, 8 + payload.size());
  testing::Put16(&udp, 0);
  testing::Append(&udp, payload);
  Bytes ip;
  testing::Put8(&ip, 0x45);
  testing::Put8(&ip, 0);
  testing::Put16(&ip, 20 + udp.size());
  testing::Put16(&ip, 0x1234);
  testing::Put16(&ip, 0x4000);
  testing::Put8(&ip, ttl);
  testing::Put8(&ip, 17);
  testing::Put16(&ip, 0);
  testing::Append(&ip, std::span<const uint8_t>(key.saddr.data(), 4));
  testing::Append(&ip, std::span<const uint8_t>(key.daddr.data(), 4));
  uint16_t ipsum = InternetChecksum(ip);
  ip[10] = static_cast<uint8_t>(ipsum >> 8);
  ip[11] = static_cast<uint8_t>(ipsum);
  // The pseudo-header's sum, then the datagram's.
  Bytes pseudo(ip.begin() + 12, ip.begin() + 20);
  testing::Put8(&pseudo, 0);
  testing::Put8(&pseudo, 17);
  testing::Put16(&pseudo, udp.size());
  testing::Append(&pseudo, udp);
  uint16_t sum = InternetChecksum(pseudo);
  udp[6] = static_cast<uint8_t>(sum >> 8);
  udp[7] = static_cast<uint8_t>(sum);
  testing::Append(&ip, udp);
  return ip;
}

/// A ring record of a UDP copy.
auto UdpRecord(const Bytes& packet, Kind kind = Kind::kPending,
               const Tuple& key = KeyTuple(), uint32_t base = kBase,
               uint32_t stamp = 0) -> Bytes {
  RawEvent ev{};
  ev.magic = kEventMagic;
  ev.version = kEventVersion;
  ev.kind = static_cast<uint8_t>(kind);
  ev.family = key.family;
  ev.zone_id = kZone;
  ev.base_seq = base;
  ev.ifindex = kLanIf;
  ev.egress_ifindex = kWanIf;
  ev.l4_off = 20;
  ev.len = static_cast<uint16_t>(packet.size());
  ev.pkt_len = static_cast<uint32_t>(packet.size());
  ev.proto = kIpProtoUdp;
  PutStamp(&ev, stamp);
  PutRaw(&ev.key, key);
  PutRaw(&ev.wire, WireTuple());
  Bytes out(sizeof(ev));
  std::memcpy(out.data(), &ev, sizeof(ev));
  testing::Append(&out, packet);
  return out;
}

auto UdpKeyOf(const Tuple& t) -> Bytes {
  ConnKey k = ConnKeyOf(t, kIpProtoUdp);
  Bytes b(sizeof(k));
  std::memcpy(b.data(), &k, sizeof(k));
  return b;
}

/// A handshake message: what a QUIC client's CRYPTO stream carries.
auto Message(std::string_view sni) -> Bytes {
  auto records = testing::TypicalHello(sni);
  return {records.begin() + 5, records.end()};
}

/// `msg` cut into `n` Initials of the connection `dcid`.
auto Initials(const Bytes& msg, size_t n,
              testing::QuicBytes dcid = {1, 2, 3, 4, 5, 6, 7, 8},
              uint32_t first_pn = 0) -> std::vector<Bytes> {
  std::vector<Bytes> out;
  testing::InitialSpec spec;
  spec.dcid = std::move(dcid);
  for (size_t k = 0; k < n; ++k) {
    size_t s = msg.size() * k / n;
    size_t e = msg.size() * (k + 1) / n;
    spec.pn = static_cast<uint32_t>(first_pn + k);
    out.push_back(testing::SealInitial(
        spec, testing::CryptoFrameOf(
                  s, std::span<const uint8_t>(msg).subspan(s, e - s))));
  }
  return out;
}

/// Chrome's captured Initials (tests/fuzz/capture_quic.py), as the
/// fuzz corpus keeps them.
auto ReadCapture() -> Bytes {
  std::ifstream in(std::string(F_SOURCE_DIR) +
                       "/tests/fuzz/corpus/quic/chrome-h3-1.bin",
                   std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

class QuicDaemonTest : public DaemonTest {
 protected:
  void PendUdp(const Tuple& key = KeyTuple(), uint32_t base = kBase) {
    ConnValue v{};
    v.state = 0x01;
    v.l7_state = static_cast<uint8_t>(State::kPending);
    v.l7_base = base;
    v.l7_rule = kRuleNone;
    ct.entries[UdpKeyOf(key)] = v;
  }

  auto UdpEntry(const Tuple& key = KeyTuple()) -> ConnValue {
    return ct.entries[UdpKeyOf(key)];
  }

  void FeedDatagram(std::span<const uint8_t> quic, Kind kind = Kind::kPending,
                    uint64_t now = 0) {
    worker->OnRecord(UdpRecord(UdpPacket(KeyTuple(), quic), kind), now);
  }

  auto Payload(const Sent& s) -> Bytes {
    auto info = ReadDatagram(s.packet).value();
    return {s.packet.begin() + static_cast<std::ptrdiff_t>(info.payload_at),
            s.packet.end()};
  }
};

TEST_F(QuicDaemonTest, TwoInitialsAreReadThenSentOnAfterTheVerdict) {
  PendUdp();
  auto ds = Initials(Message("www.good.example"), 2);
  FeedDatagram(ds[0]);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kPending));
  EXPECT_TRUE(sender.sent.empty());
  EXPECT_EQ(worker->Pending(), 1U);
  FeedDatagram(ds[1]);
  auto v = UdpEntry();
  EXPECT_EQ(v.l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(v.l7_rule, 2);
  EXPECT_EQ(v.l7_guard, 0);
  ASSERT_EQ(sender.sent.size(), 2U);
  for (size_t i = 0; i < 2; ++i) {
    const auto& s = sender.sent[i];
    EXPECT_EQ(s.ifindex, kWanIf);
    EXPECT_FALSE(s.link);
    EXPECT_EQ(Payload(s), ds[i]);
    // The TTL one less, every checksum made again.
    EXPECT_EQ(s.packet[8], 63);
    EXPECT_TRUE(DatagramChecksumsOk(s.packet));
  }
  EXPECT_EQ(shared->counters.quic_sent.load(), 2U);
  EXPECT_EQ(shared->counters.allowed.load(), 1U);
  EXPECT_EQ(worker->Pending(), 0U);
  EXPECT_EQ(worker->Retained(), 1U);
}

TEST_F(QuicDaemonTest, ChromesCapturedInitialsInEitherOrder) {
  auto b = testing::Unframe(std::span<const uint8_t>(ReadCapture()).subspan(1));
  ASSERT_GE(b.size(), 2U);
  PendUdp();
  FeedDatagram(b[1]);
  FeedDatagram(b[0]);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kAllow));
  ASSERT_EQ(sender.sent.size(), 2U);
  EXPECT_EQ(Payload(sender.sent[0]), b[1]);
  EXPECT_EQ(Payload(sender.sent[1]), b[0]);
}

TEST_F(QuicDaemonTest, ADeniedNameIsDiscardedAndNamed) {
  PendUdp();
  FeedDatagram(Initials(Message("x.bad.example"), 1)[0]);
  auto v = UdpEntry();
  EXPECT_EQ(v.l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(v.l7_rule, 0);
  // QUIC has no reset a box could send: nothing at all goes out.
  EXPECT_TRUE(sender.sent.empty());
  ASSERT_EQ(drops.notices.size(), 1U);
  EXPECT_EQ(drops.notices[0].name, "x.bad.example");
  EXPECT_EQ(drops.notices[0].block_rule, 0U);
  // A QUIC flow's drop event says UDP, and so does its name.
  EXPECT_EQ(drops.notices[0].proto, kIpProtoUdp);
  ASSERT_EQ(drops.named.size(), 1U);
  EXPECT_EQ(drops.named[0].proto, kIpProtoUdp);
  EXPECT_EQ(NameNoticeJson(drops.named[0])["proto"], kIpProtoUdp);
  EXPECT_EQ(worker->Flows(), 0U);
}

TEST_F(QuicDaemonTest, NotQuicIsDecidedAtOnceWithNoName) {
  PendUdp();
  Bytes dns = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01};
  FeedDatagram(dns);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kAllow));
  ASSERT_EQ(sender.sent.size(), 1U);
  EXPECT_EQ(Payload(sender.sent[0]), dns);
  EXPECT_EQ(shared->counters.absent.load(), 1U);
}

TEST_F(QuicDaemonTest, AnotherVersionIsDecidedByQuicVersion) {
  // `drop if pkt.dst_port == 443 and quic.version == other` before the
  // rules by name: a version f-l7 cannot read is refused, not let
  // through with its name unread.
  std::string rs = Ruleset();
  const std::string first = R"({"rule": 0, "line": 3,)";
  auto at = rs.find(first);
  ASSERT_NE(at, std::string::npos);
  // Rule 0 reads quic.version instead of the name.
  const std::string sni =
      R"({"field": "tls.sni", "op": "ends_with", "value": ".bad.example"})";
  auto s = rs.find(sni, at);
  ASSERT_NE(s, std::string::npos);
  rs.replace(s, sni.size(),
             R"({"field": "quic.version", "op": "eq", "value": "other"})");
  Reset(Limits{}, rs);
  PendUdp();
  auto other = Initials(Message("www.good.example"), 1)[0];
  other[1] = 0xff;
  FeedDatagram(other);
  auto v = UdpEntry();
  EXPECT_EQ(v.l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(v.l7_rule, 0);
  EXPECT_TRUE(sender.sent.empty());
  // A version 1 flow on another tuple is not that rule's: allowed.
  ConnValue p{};
  p.state = 0x01;
  p.l7_state = static_cast<uint8_t>(State::kPending);
  p.l7_base = kBase;
  p.l7_rule = kRuleNone;
  ct.entries[UdpKeyOf(KeyTuple(61001))] = p;
  worker->OnRecord(
      UdpRecord(UdpPacket(KeyTuple(61001),
                          Initials(Message("www.good.example"), 1)[0]),
                Kind::kPending, KeyTuple(61001)),
      0);
  EXPECT_EQ(ct.entries[UdpKeyOf(KeyTuple(61001))].l7_state,
            static_cast<uint8_t>(State::kAllow));
}

TEST_F(QuicDaemonTest, AConflictingInitialIsNeverSent) {
  PendUdp();
  auto good = Initials(Message("www.good.example"), 1);
  auto evil = Initials(Message("x.bad.example"), 1);
  // Both before the verdict reached the datapath: the first decides.
  FeedDatagram(good[0]);
  FeedDatagram(evil[0]);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kAllow));
  ASSERT_EQ(sender.sent.size(), 1U);
  EXPECT_EQ(Payload(sender.sent[0]), good[0]);
  EXPECT_EQ(shared->counters.quic_unsent.load(), 1U);
}

TEST_F(QuicDaemonTest, TheGuardSendsOnARetransmissionAndTheServersDcid) {
  PendUdp();
  auto good = Initials(Message("www.good.example"), 1);
  FeedDatagram(good[0]);
  sender.sent.clear();
  // The client's retransmission: the same bytes, a later number.
  auto again =
      Initials(Message("www.good.example"), 1, {1, 2, 3, 4, 5, 6, 7, 8}, 1);
  FeedDatagram(again[0], Kind::kGuard);
  // An Initial with the server's CID as its DCID and the first DCID's
  // keys, carrying an ACK: the same connection.
  testing::InitialSpec spec;
  spec.dcid = {0xaa, 0xbb, 0xcc, 0xdd};
  spec.keys = quic::DeriveInitialKeys(quic::kVersion1,
                                      Bytes{1, 2, 3, 4, 5, 6, 7, 8});
  spec.pn = 2;
  auto ack = testing::SealInitial(spec, Bytes{0x02, 0x00, 0x00, 0x00, 0x00});
  FeedDatagram(ack, Kind::kGuard);
  ASSERT_EQ(sender.sent.size(), 2U);
  EXPECT_EQ(Payload(sender.sent[0]), again[0]);
  EXPECT_EQ(Payload(sender.sent[1]), ack);
  EXPECT_EQ(shared->counters.quic_guard_sent.load(), 2U);
}

TEST_F(QuicDaemonTest, HeldDatagramsGoOnTheLinkTheRulesSentThemBy) {
  // The datapath records the link before each copy reaches f-l7
  // (`fwl_l7_hold`): the held Initials and a guarded retransmission go
  // as frames on it, as a TCP flow's bytes do.
  FakeHops hops;
  worker->Rebind(CtMaps{.ct4 = &ct, .ct6 = nullptr, .hops = &hops}, &sender,
                 &drops);
  hops.hops[FakeHops::KeyBytesOf(KeyTuple())] = Link(kUplink2, 1);
  PendUdp();
  auto ds = Initials(Message("www.good.example"), 2);
  FeedDatagram(ds[0]);
  FeedDatagram(ds[1]);
  auto again =
      Initials(Message("www.good.example"), 2, {1, 2, 3, 4, 5, 6, 7, 8}, 2);
  FeedDatagram(again[0], Kind::kGuard);
  ASSERT_EQ(sender.sent.size(), 3U);
  for (const auto& s : sender.sent) {
    ASSERT_TRUE(s.link.has_value());
    EXPECT_EQ(s.link->ifindex, kUplink2);
    EXPECT_EQ(s.link->dmac, Link(kUplink2, 1).dmac);
    // The raw socket's interface, should the link refuse.
    EXPECT_EQ(s.ifindex, kWanIf);
  }
  EXPECT_EQ(shared->counters.link_sent.load(), 3U);
  EXPECT_EQ(shared->counters.quic_sent.load(), 2U);
  EXPECT_EQ(shared->counters.quic_guard_sent.load(), 1U);
  // The kernel refusing the link: the raw socket, counted as such.
  sender.refuse_link = true;
  FeedDatagram(again[1], Kind::kGuard);
  ASSERT_EQ(sender.sent.size(), 4U);
  EXPECT_EQ(shared->counters.link_fallback.load(), 1U);
  EXPECT_EQ(shared->counters.send_errors.load(), 0U);
}

TEST_F(QuicDaemonTest, AZeroRttDatagramCopiedBeforeTheVerdictGoesOn) {
  PendUdp();
  auto initial = Initials(Message("www.good.example"), 1)[0];
  FeedDatagram(initial);
  ASSERT_EQ(sender.sent.size(), 1U);
  // A 0-RTT packet (v1 type 0b01) of the same connection, in the ring
  // before the verdict reached the datapath: the allowed connection's.
  Bytes zero_rtt = initial;
  zero_rtt[0] = static_cast<uint8_t>((zero_rtt[0] & 0xcf) | 0x10);
  FeedDatagram(zero_rtt);
  ASSERT_EQ(sender.sent.size(), 2U);
  EXPECT_EQ(Payload(sender.sent[1]), zero_rtt);
  // Another version's long header on the tuple is a connection of its
  // own, decided with no name: the redirect allows it too.
  Bytes other = initial;
  other[1] = 0xff;
  FeedDatagram(other, Kind::kGuard);
  EXPECT_EQ(sender.sent.size(), 3U);
}

TEST_F(QuicDaemonTest, TheGuardDropsOtherBytesOfTheDecidedConnection) {
  PendUdp();
  FeedDatagram(Initials(Message("www.good.example"), 1)[0]);
  sender.sent.clear();
  // A "retransmission" of the decided connection with another name:
  // what the server would take if the first never reached it.
  FeedDatagram(Initials(Message("x.bad.example"), 1)[0], Kind::kGuard);
  EXPECT_TRUE(sender.sent.empty());
  EXPECT_EQ(shared->counters.quic_unsent.load(), 1U);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kAllow));
}

TEST_F(QuicDaemonTest, ASecondConnectionOnTheTupleIsDecidedForItself) {
  PendUdp();
  FeedDatagram(Initials(Message("www.good.example"), 1)[0]);
  sender.sent.clear();
  // A new connection (another DCID) to a denied name on the allowed
  // tuple: a QUIC server would take it as a connection of its own.
  auto bad = Initials(Message("x.bad.example"), 2, {9, 9, 9, 9, 9, 9, 9, 9});
  FeedDatagram(bad[0], Kind::kGuard);
  FeedDatagram(bad[1], Kind::kGuard);
  EXPECT_TRUE(sender.sent.empty());
  ASSERT_EQ(drops.notices.size(), 1U);
  EXPECT_EQ(drops.notices[0].name, "x.bad.example");
  EXPECT_EQ(drops.notices[0].proto, kIpProtoUdp);
  // The tuple's entry is the first connection's, still allowed.
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kAllow));
  // And one to an allowed name goes on.
  auto ok = Initials(Message("www.ok.example"), 1, {7, 7, 7, 7});
  FeedDatagram(ok[0], Kind::kGuard);
  ASSERT_EQ(sender.sent.size(), 1U);
  EXPECT_EQ(Payload(sender.sent[0]), ok[0]);
}

TEST_F(QuicDaemonTest, AfterARestartAGuardedInitialIsDecidedForItself) {
  // The entry was allowed by an f-l7 before this one.
  PendUdp();
  ct.entries[UdpKeyOf(KeyTuple())].l7_state =
      static_cast<uint8_t>(State::kAllow);
  ct.entries[UdpKeyOf(KeyTuple())].l7_rule = 2;
  FeedDatagram(Initials(Message("x.bad.example"), 1)[0], Kind::kGuard);
  EXPECT_TRUE(sender.sent.empty());
  EXPECT_EQ(drops.notices.size(), 1U);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kAllow));
  FeedDatagram(Initials(Message("www.ok.example"), 1, {5, 5, 5, 5})[0],
               Kind::kGuard);
  EXPECT_EQ(sender.sent.size(), 1U);
}

TEST_F(QuicDaemonTest, TheDeadlineDecidesWithWhatCame) {
  PendUdp();
  auto ds = Initials(Message("x.bad.example"), 2);
  // Only the first half, which does not hold the name.
  FeedDatagram(ds[0], Kind::kPending, 0);
  worker->Sweep(4000 * kMs);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kPending));
  worker->Sweep(6000 * kMs);
  // No name: the deny-list rule is false, the redirect allows it.
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(shared->counters.deadline.load(), 1U);
  EXPECT_EQ(sender.sent.size(), 1U);
}

TEST_F(QuicDaemonTest, TheRetainTimeLetsADecidedFlowGo) {
  PendUdp();
  FeedDatagram(Initials(Message("www.good.example"), 1)[0], Kind::kPending, 0);
  EXPECT_EQ(worker->Flows(), 1U);
  worker->Sweep(11'000 * kMs);
  EXPECT_EQ(worker->Flows(), 0U);
  EXPECT_EQ(shared->counters.retained.load(), 0);
}

TEST_F(QuicDaemonTest, TheCapsRefuseAPendingFlow) {
  for (uint16_t port = 1; port <= 4; ++port) {
    Tuple key = KeyTuple(static_cast<uint16_t>(61000 + port));
    PendUdp(key);
    auto half = Initials(Message("www.good.example"), 2)[0];
    worker->OnRecord(UdpRecord(UdpPacket(key, half), Kind::kPending, key), 0);
  }
  // Three per source: the fourth is refused, its entry denied.
  EXPECT_EQ(shared->counters.cap_source.load(), 1U);
  EXPECT_EQ(UdpEntry(KeyTuple(61004)).l7_state,
            static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(worker->Pending(), 3U);
}

TEST_F(QuicDaemonTest, ACopyOfAFlowNeitherPendingNorAllowedIsDropped) {
  FeedDatagram(Initials(Message("www.good.example"), 1)[0]);
  EXPECT_EQ(shared->counters.late_dropped.load(), 1U);
  EXPECT_TRUE(sender.sent.empty());
}

TEST_F(QuicDaemonTest, AConnectionWaitsForTheRulesetItsDatagramsNamed) {
  // As a TCP flow (ReloadTest): parked by a reload's new program before
  // f-l7 was handed its ruleset.
  shared->SetPolicy(Stamped(TailRuleset(), kOld), 0);
  PendUdp();
  auto ds = Initials(Message("www.good.example"), 1);
  worker->OnRecord(UdpRecord(UdpPacket(KeyTuple(), ds[0]), Kind::kPending,
                             KeyTuple(), kBase, kNew),
                   1 * kS);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kPending));
  EXPECT_TRUE(sender.sent.empty());
  EXPECT_EQ(shared->counters.ruleset_waits.load(), 1U);
  shared->SetPolicy(Stamped(Ruleset(), kNew), 1 * kS + 500 * kMs);
  worker->Sweep(1 * kS + 505 * kMs);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(UdpEntry().l7_rule, 2);
  ASSERT_EQ(sender.sent.size(), 1U);
  EXPECT_EQ(shared->counters.ruleset_unknown.load(), 0U);
}

TEST_F(QuicDaemonTest, AConnectionWhoseRulesetNeverComesIsRefused) {
  PendUdp();
  auto ds = Initials(Message("www.good.example"), 1);
  worker->OnRecord(UdpRecord(UdpPacket(KeyTuple(), ds[0]), Kind::kPending,
                             KeyTuple(), kBase, 0x0C0C0C),
                   0);
  worker->Sweep(4 * kS);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kPending));
  worker->Sweep(Limits{}.hello_timeout_ns);
  EXPECT_EQ(UdpEntry().l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(shared->counters.ruleset_unknown.load(), 1U);
  EXPECT_TRUE(sender.sent.empty());
}

TEST(L7DatagramTest, ForwardKeepsANoChecksumDatagramAndFixesAPartialOne) {
  Tuple key = KeyTuple();
  Bytes payload = {1, 2, 3};
  Bytes p = UdpPacket(key, payload);
  // Zero: sent with none, and kept so.
  p[26] = 0;
  p[27] = 0;
  std::array<uint8_t, 64> out{};
  size_t n = ForwardDatagram(p, out);
  ASSERT_EQ(n, p.size());
  EXPECT_EQ(out[26], 0);
  EXPECT_EQ(out[27], 0);
  EXPECT_TRUE(DatagramChecksumsOk(std::span<const uint8_t>(out).first(n)));
  // A checksum offload's partial sum: made whole.
  p[26] = 0x12;
  p[27] = 0x34;
  n = ForwardDatagram(p, out);
  EXPECT_TRUE(DatagramChecksumsOk(std::span<const uint8_t>(out).first(n)));
  // A TTL of 1: forwarding drops it, and so does this.
  Bytes last = UdpPacket(key, payload, 1);
  EXPECT_EQ(ForwardDatagram(last, out), 0U);
  // Not a datagram: a UDP length past the IP payload.
  Bytes bad = UdpPacket(key, payload);
  bad[25] = 50;
  EXPECT_FALSE(ReadDatagram(bad));
  EXPECT_EQ(ForwardDatagram(bad, out), 0U);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
