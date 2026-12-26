/// @file test_l7_abi.cc
/// @brief The Layer 7 park's ABI on the C++ side.
///
/// The event layout against `fwl/fwl/l7_abi.py` (`EVENT_OFFSETS`, which
/// fwl/tests/unit/test_l7_abi.py holds to the C the emitter writes), the
/// decoder's refusals, and the verdict and heartbeat writes against fake
/// maps, which is what f-l7 will write through (LAYER7_PHASE1.md
/// milestones 1 and 4).

#include "f/l7_abi.h"

#include <bpf/bpf.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <functional>
#include <map>
#include <utility>
#include <vector>

namespace f::l7 {
namespace {

// The event header's fields and where `l7_abi.EVENT_OFFSETS` puts them.
// The offsets are the ABI itself, which is why they are literals.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)
TEST(L7AbiTest, EventOffsetsMatchThePythonLayout) {
  EXPECT_EQ(offsetof(RawEvent, magic), 0);
  EXPECT_EQ(offsetof(RawEvent, version), 4);
  EXPECT_EQ(offsetof(RawEvent, kind), 5);
  EXPECT_EQ(offsetof(RawEvent, family), 6);
  EXPECT_EQ(offsetof(RawEvent, flags), 7);
  EXPECT_EQ(offsetof(RawEvent, zone_id), 8);
  EXPECT_EQ(offsetof(RawEvent, base_seq), 12);
  EXPECT_EQ(offsetof(RawEvent, ifindex), 16);
  EXPECT_EQ(offsetof(RawEvent, egress_ifindex), 20);
  EXPECT_EQ(offsetof(RawEvent, l4_off), 24);
  EXPECT_EQ(offsetof(RawEvent, gso_size), 26);
  EXPECT_EQ(offsetof(RawEvent, len), 28);
  EXPECT_EQ(offsetof(RawEvent, tail), 30);
  EXPECT_EQ(offsetof(RawEvent, pkt_len), 32);
  EXPECT_EQ(offsetof(RawEvent, proto), 36);
  EXPECT_EQ(offsetof(RawEvent, stamp), 37);
  EXPECT_EQ(offsetof(RawEvent, ts_ns), 40);
  EXPECT_EQ(offsetof(RawEvent, key), 48);
  EXPECT_EQ(offsetof(RawEvent, wire), 88);
  EXPECT_EQ(offsetof(RawTuple, sport), 32);
  EXPECT_EQ(offsetof(RawTuple, dport), 34);
  EXPECT_EQ(offsetof(RawTuple, family), 36);
  // The key's padding is the event's `cgroups` (l7_abi.py
  // EVENT_CGROUPS_OFFSET).
  EXPECT_EQ(offsetof(RawEvent, key) + offsetof(RawTuple, pad), 85);
}

TEST(L7AbiTest, StatNamesAreTheDatapathSlots) {
  // `l7_abi.STATS`, slot for slot; test_l7_abi.py reads this header.
  EXPECT_EQ(kStatNames.front(), "syn");
  EXPECT_EQ(kStatNames[6], "copy");
  EXPECT_EQ(kStatNames[14], "guard_clear");
  EXPECT_EQ(kStatNames[21], "pending_pass");
  EXPECT_EQ(kStatNames[22], "unreachable");
  // Milestone 7's, after every older slot so their numbers stay.
  EXPECT_EQ(kStatNames[23], "tfo_strip");
  EXPECT_EQ(kStatNames[24], "reset_up");
  EXPECT_EQ(kStatNames[29], "tc_fail");
  // A flow to the box itself, after every older slot.
  EXPECT_EQ(kStatNames[30], "local");
  // The link guard's refusals, after every older slot.
  EXPECT_EQ(kStatNames[kStatLinkRefused], "link_refused");
  // QUIC's (phase 2), after every older slot.
  EXPECT_EQ(kStatNames[32], "udp_new");
  // `proxy to`'s, after every older slot.
  EXPECT_EQ(kStatNames[33], "terminate");
  EXPECT_EQ(kStatNames[39], "lookup_drop");
  // The seal's, after every older slot.
  EXPECT_EQ(kStatNames[40], "sealed");
  // A decided flow's entry naming another way than its index's entry
  // (f/l7/decided.h), after every older slot.
  EXPECT_EQ(kStatNames[41], "rule_moved");
  // A new connection on an allowed flow's tuple, held again, after
  // every older slot.
  EXPECT_EQ(kStatNames[42], "syn_reheld");
  // A new connection's SYN that met its entry taken out for a verdict,
  // after every older slot.
  EXPECT_EQ(kStatNames.back(), "syn_raced");
  EXPECT_EQ(kRefusalReasons.at(7), "no_inject");
  EXPECT_EQ(kCfgLinkMark, 2U);
  EXPECT_EQ(kCfgTerminateMark, 3U);
  EXPECT_EQ(static_cast<int>(State::kTerminate), 4);
  EXPECT_EQ(kRefusalReasons.at(4), "no_link");
}

TEST(L7AbiTest, WorkersFollowTheCpusUpToTheRings) {
  // Asked for: as asked.
  EXPECT_EQ(WorkersFor(3, 64), 3U);
  EXPECT_EQ(WorkersFor(1, 1), 1U);
  // 0, the default: one a CPU f-l7 may run on, at most one a ring.
  EXPECT_EQ(WorkersFor(0, 1), 1U);
  EXPECT_EQ(WorkersFor(0, 2), 2U);
  EXPECT_EQ(WorkersFor(0, 3), 3U);
  EXPECT_EQ(WorkersFor(0, 96), kRings);
  // No count of CPUs to be had: one.
  EXPECT_EQ(WorkersFor(0, 0), 1U);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

constexpr uint32_t kZone = 0x56608010U;
constexpr uint32_t kBase = 1000;
constexpr uint32_t kIfindex = 3;
constexpr uint32_t kEgressIfindex = 4;
constexpr uint16_t kL4Off = 20;
constexpr uint32_t kPktLen = 1500;
constexpr uint64_t kTs = 123456789;
// 10.0.0.2 and 99.51.100.7 as the four bytes on the wire, read as a
// little-endian u32.
constexpr uint32_t kClient = 0x0200000AU;
constexpr uint32_t kServer = 0x07643363U;
constexpr uint16_t kNatPort = 61440;
constexpr uint16_t kClientPort = 40000;
constexpr uint16_t kHttps = 443;
constexpr uint8_t kByte = 0xAA;
constexpr uint16_t kGuard = 517;
constexpr uint8_t kRule = 3;
constexpr uint16_t kTail = 4;

/// A record as the datapath writes one: a header, then `data`.
auto Record(const std::vector<uint8_t>& data, uint8_t family = kFamilyIpv4)
    -> std::vector<uint8_t> {
  RawEvent raw{};
  raw.magic = kEventMagic;
  raw.version = kEventVersion;
  raw.kind = static_cast<uint8_t>(Kind::kGuard);
  raw.family = family;
  raw.flags = kFlagTruncated;
  raw.zone_id = kZone;
  raw.base_seq = kBase;
  raw.ifindex = kIfindex;
  raw.egress_ifindex = kEgressIfindex;
  raw.l4_off = kL4Off;
  raw.len = static_cast<uint16_t>(data.size());
  raw.tail = kTail;
  raw.pkt_len = kPktLen;
  raw.stamp[0] = 0x03;
  raw.stamp[1] = 0x02;
  raw.stamp[2] = 0x01;
  raw.ts_ns = kTs;
  raw.key.saddr[0] = kClient;
  raw.key.daddr[0] = kServer;
  raw.key.sport = kNatPort;
  raw.key.dport = kHttps;
  raw.key.family = family;
  raw.wire = raw.key;
  raw.wire.sport = kClientPort;
  raw.key.pad[0] = 0x06;
  raw.key.pad[2] = 0x80;
  std::vector<uint8_t> out(sizeof(raw));
  std::memcpy(out.data(), &raw, sizeof(raw));
  out.insert(out.end(), data.begin(), data.end());
  return out;
}

TEST(L7AbiTest, DecodesEveryField) {
  auto rec = Record({0, 0, kByte});
  auto ev = DecodeEvent(rec);
  ASSERT_TRUE(ev.has_value());
  EXPECT_EQ(ev->kind, Kind::kGuard);
  EXPECT_EQ(ev->family, kFamilyIpv4);
  EXPECT_EQ(ev->flags, kFlagTruncated);
  EXPECT_EQ(ev->zone_id, kZone);
  EXPECT_EQ(ev->base_seq, kBase);
  EXPECT_EQ(ev->ifindex, kIfindex);
  EXPECT_EQ(ev->egress_ifindex, kEgressIfindex);
  EXPECT_EQ(ev->l4_off, kL4Off);
  EXPECT_EQ(ev->tail, kTail);
  EXPECT_EQ(ev->pkt_len, kPktLen);
  // Three bytes, little-endian.
  EXPECT_EQ(ev->stamp, 0x010203U);
  EXPECT_EQ(ev->ts_ns, kTs);
  EXPECT_EQ(ev->key.family, kFamilyIpv4);
  // The address bytes as on the wire: 10.0.0.2.
  EXPECT_EQ(ev->key.saddr.front(), kClient & 0xFFU);
  EXPECT_EQ(ev->key.saddr[3], kClient >> 24U);
  EXPECT_EQ(ev->key.sport, kNatPort);
  EXPECT_EQ(ev->wire.sport, kClientPort);
  EXPECT_EQ(ev->wire.dport, kHttps);
  // The key's padding: the cgroup tables' bits, little-endian.
  EXPECT_EQ(ev->cgroups, 0x800006U);
  ASSERT_EQ(ev->data.size(), 3U);
  EXPECT_EQ(ev->data.back(), kByte);
}

TEST(L7AbiTest, RefusesWhatIsNotThisLayout) {
  auto rec = Record({1, 2, 3});
  EXPECT_EQ(DecodeEvent(std::span(rec).first(sizeof(RawEvent) - 1)).error(),
            DecodeError::kShort);
  auto bad = rec;
  bad[offsetof(RawEvent, magic)] ^= 1U;
  EXPECT_EQ(DecodeEvent(bad).error(), DecodeError::kMagic);
  bad = rec;
  bad[offsetof(RawEvent, version)] = kEventVersion + 1;
  EXPECT_EQ(DecodeEvent(bad).error(), DecodeError::kVersion);
  bad = rec;
  bad[offsetof(RawEvent, kind)] = static_cast<uint8_t>(Kind::kGuard) + 1;
  EXPECT_EQ(DecodeEvent(bad).error(), DecodeError::kKind);
  bad = Record({1}, kFamilyIpv6 + 1);
  EXPECT_EQ(DecodeEvent(bad).error(), DecodeError::kFamily);
  // A copy longer than the record holds.
  bad = rec;
  bad.pop_back();
  EXPECT_EQ(DecodeEvent(bad).error(), DecodeError::kLength);
  // A copy longer than the bound, however long the record.
  bad = Record(std::vector<uint8_t>(kCopyMax + 1, 0));
  EXPECT_EQ(DecodeEvent(bad).error(), DecodeError::kLength);
  EXPECT_FALSE(DecodeErrorName(DecodeError::kLength).empty());
}

TEST(L7AbiTest, ConntrackKeysFromATuple) {
  auto rec = Record({});
  auto ev = DecodeEvent(rec);
  ASSERT_TRUE(ev.has_value());
  ConnKey k = ConnKeyOf(ev->key);
  EXPECT_EQ(k.src_addr, kClient);
  EXPECT_EQ(k.dst_addr, kServer);
  EXPECT_EQ(k.src_port, kNatPort);
  EXPECT_EQ(k.dst_port, kHttps);
  EXPECT_EQ(k.proto, static_cast<uint8_t>(Proto::kTcp));
  Tuple t6;
  t6.family = kFamilyIpv6;
  t6.saddr.front() = kByte;
  t6.saddr.back() = 1;
  t6.sport = 1;
  t6.dport = kHttps;
  ConnKey6 k6 = ConnKey6Of(t6);
  std::array<uint8_t, sizeof(k6.src_addr)> src{};
  std::memcpy(src.data(), &k6.src_addr[0], src.size());
  EXPECT_EQ(src.front(), kByte);
  EXPECT_EQ(src.back(), 1);
  EXPECT_EQ(k6.dst_port, kHttps);
  EXPECT_EQ(k6.proto, static_cast<uint8_t>(Proto::kTcp));
}

/// A conntrack map in memory, keyed by the key's bytes.
class FakeCtMap : public CtMap {
 public:
  auto Lookup(std::span<const uint8_t> key, ConnValue* out) -> bool override {
    auto it = entries_.find(Bytes(key));
    if (it == entries_.end()) {
      return false;
    }
    *out = it->second;
    // What the datapath may do between f-l7's read and its write.
    if (reap_after_lookup_) {
      entries_.erase(it);
    }
    return true;
  }

  auto UpdateExisting(std::span<const uint8_t> key, const ConnValue& value)
      -> int override {
    if (fail_with_ != 0) {
      return fail_with_;
    }
    auto it = entries_.find(Bytes(key));
    if (it == entries_.end()) {
      return ENOENT;
    }
    it->second = value;
    ++updates;
    return 0;
  }

  auto Take(std::span<const uint8_t> key, ConnValue* out) -> bool override {
    if (after_lookup) {
      // The datapath between f-l7's read and its take.
      std::exchange(after_lookup, nullptr)();
    }
    auto it = entries_.find(Bytes(key));
    if (it == entries_.end()) {
      return false;
    }
    *out = it->second;
    entries_.erase(it);
    ++takes;
    if (while_out) {
      // The datapath while the entry is out of the map.
      std::exchange(while_out, nullptr)();
    }
    return true;
  }

  auto PutNew(std::span<const uint8_t> key, const ConnValue& value)
      -> int override {
    if (fail_with_ != 0) {
      return fail_with_;
    }
    if (!entries_.emplace(Bytes(key), value).second) {
      return EEXIST;
    }
    ++puts;
    return 0;
  }

  static auto Bytes(std::span<const uint8_t> key) -> std::vector<uint8_t> {
    return {key.begin(), key.end()};
  }

  auto Entries() -> std::map<std::vector<uint8_t>, ConnValue>& {
    return entries_;
  }

  void ReapAfterLookup() { reap_after_lookup_ = true; }

  void FailWith(int err) { fail_with_ = err; }

  /// Run once, between the first read and the take (`after_lookup`) or
  /// while the entry is out of the map (`while_out`).
  std::function<void()> after_lookup;
  std::function<void()> while_out;
  int updates = 0;
  int takes = 0;
  int puts = 0;

 private:
  std::map<std::vector<uint8_t>, ConnValue> entries_;
  bool reap_after_lookup_ = false;
  int fail_with_ = 0;
};

auto KeyBytes(const ConnKey& k) -> std::vector<uint8_t> {
  std::vector<uint8_t> out(sizeof(k));
  std::memcpy(out.data(), &k, sizeof(k));
  return out;
}

constexpr uint64_t kSeen = 77;
constexpr uint32_t kPackets = 9;
constexpr uint8_t kCopies = 5;

auto Pending() -> ConnValue {
  ConnValue v{};
  v.last_seen_ns = kSeen;
  v.packets = kPackets;
  v.l7_base = kBase;
  v.state = 1;
  v.l7_state = static_cast<uint8_t>(State::kPending);
  v.l7_copies = kCopies;
  v.l7_rule = kRuleNone;
  return v;
}

TEST(L7AbiTest, AnAllowKeepsTheDatapathHalfAndRestartsTheCopies) {
  ConnValue v = ApplyVerdict(
      Pending(), {.state = State::kAllow, .guard = kGuard, .rule = kRule});
  EXPECT_EQ(v.last_seen_ns, kSeen);
  EXPECT_EQ(v.packets, kPackets);
  EXPECT_EQ(v.l7_base, kBase);
  EXPECT_EQ(v.state, 1);
  EXPECT_EQ(v.l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(v.l7_guard, kGuard);
  EXPECT_EQ(v.l7_copies, 0);
  EXPECT_EQ(v.l7_rule, kRule);
}

TEST(L7AbiTest, ADenyGuardsNothing) {
  ConnValue v = ApplyVerdict(
      Pending(), {.state = State::kDeny, .guard = kGuard, .rule = 1});
  EXPECT_EQ(v.l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(v.l7_guard, 0);
}

TEST(L7AbiTest, WriteVerdictWritesTheEntry) {
  FakeCtMap map;
  ConnKey k{};
  k.src_port = kClientPort;
  auto key = KeyBytes(k);
  map.Entries()[key] = Pending();
  EXPECT_EQ(WriteVerdict(map, key, kBase,
                         {.state = State::kAllow, .guard = kGuard, .rule = 0}),
            WriteResult::kWritten);
  EXPECT_EQ(map.Entries()[key].l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(map.Entries()[key].l7_guard, kGuard);
}

TEST(L7AbiTest, WriteVerdictNeverMakesAnEntry) {
  FakeCtMap map;
  auto key = KeyBytes(ConnKey{});
  EXPECT_EQ(WriteVerdict(map, key, kBase,
                         {.state = State::kAllow, .guard = kGuard, .rule = 0}),
            WriteResult::kGone);
  EXPECT_TRUE(map.Entries().empty());
  // Reaped between the read and the write: BPF_EXIST refuses it.
  map.Entries()[key] = Pending();
  map.ReapAfterLookup();
  EXPECT_EQ(
      WriteVerdict(map, key, kBase,
                   {.state = State::kDeny, .guard = 0, .rule = 0}),
      WriteResult::kGone);
  EXPECT_TRUE(map.Entries().empty());
}

TEST(L7AbiTest, WriteVerdictReportsAFailedWrite) {
  FakeCtMap map;
  auto key = KeyBytes(ConnKey{});
  map.Entries()[key] = Pending();
  map.FailWith(EPERM);
  EXPECT_EQ(
      WriteVerdict(map, key, kBase,
                   {.state = State::kDeny, .guard = 0, .rule = 0}),
      WriteResult::kFailed);
}

TEST(L7AbiTest, WriteVerdictLeavesANewerConnectionAlone) {
  // f-l7 decides the connection it held; the client has since opened
  // another from the same port, and the datapath made the entry
  // PENDING again with that one's base. Through 0.18.1 the older
  // connection's ALLOW was written over it, and the new connection
  // was never read.
  FakeCtMap map;
  auto key = KeyBytes(ConnKey{});
  ConnValue newer = Pending();
  newer.l7_base = kBase + kGuard;
  newer.l7_copies = 0;
  map.Entries()[key] = newer;
  EXPECT_EQ(WriteVerdict(map, key, kBase,
                         {.state = State::kAllow, .guard = kGuard, .rule = 0}),
            WriteResult::kGone);
  EXPECT_EQ(map.Entries()[key].l7_state,
            static_cast<uint8_t>(State::kPending));
  EXPECT_EQ(map.Entries()[key].l7_base, kBase + kGuard);
  EXPECT_EQ(map.Entries()[key].l7_rule, kRuleNone);
}

TEST(L7AbiTest, WriteVerdictLeavesARefusedOrUnheldEntryAlone) {
  FakeCtMap map;
  auto key = KeyBytes(ConnKey{});
  // The datapath denied it: an orphan behind a masquerade, whose
  // anchor has no base of the held connection's. An ALLOW must not
  // open it, whatever its base reads.
  for (uint32_t base : {0U, kBase}) {
    ConnValue denied = Pending();
    denied.l7_base = base;
    denied.l7_state = static_cast<uint8_t>(State::kDeny);
    map.Entries()[key] = denied;
    EXPECT_EQ(
        WriteVerdict(map, key, kBase,
                     {.state = State::kAllow, .guard = kGuard, .rule = 0}),
        WriteResult::kGone);
    EXPECT_EQ(map.Entries()[key].l7_state,
              static_cast<uint8_t>(State::kDeny));
  }
  // No L7 state: an entry the park never held.
  ConnValue none = Pending();
  none.l7_state = static_cast<uint8_t>(State::kNone);
  map.Entries()[key] = none;
  EXPECT_EQ(
      WriteVerdict(map, key, kBase,
                   {.state = State::kDeny, .guard = 0, .rule = 0}),
      WriteResult::kGone);
  EXPECT_EQ(map.Entries()[key].l7_state, static_cast<uint8_t>(State::kNone));
}

TEST(L7AbiTest, WriteVerdictDecidesAnAllowedConnectionAgain) {
  // An f-l7 that started after the verdict, with the guard still on,
  // decides the same connection again from its retransmissions.
  FakeCtMap map;
  auto key = KeyBytes(ConnKey{});
  map.Entries()[key] = ApplyVerdict(
      Pending(), {.state = State::kAllow, .guard = kGuard, .rule = 0});
  EXPECT_EQ(WriteVerdict(map, key, kBase,
                         {.state = State::kDeny, .guard = 0, .rule = 1}),
            WriteResult::kWritten);
  EXPECT_EQ(map.Entries()[key].l7_state, static_cast<uint8_t>(State::kDeny));
}

TEST(L7AbiTest, DecidableIsTheSameConnectionStillOpenToAVerdict) {
  ConnValue v = Pending();
  EXPECT_TRUE(Decidable(v, kBase));
  EXPECT_FALSE(Decidable(v, kBase + 1));
  v.l7_state = static_cast<uint8_t>(State::kAllow);
  EXPECT_TRUE(Decidable(v, kBase));
  for (auto s : {State::kNone, State::kDeny, State::kTerminate}) {
    v.l7_state = static_cast<uint8_t>(s);
    EXPECT_FALSE(Decidable(v, kBase));
  }
}

TEST(L7AbiTest, WriteReleasedRecordsThePrefixOfAPendingFlow) {
  FakeCtMap map;
  auto key = KeyBytes(ConnKey{});
  map.Entries()[key] = Pending();
  EXPECT_EQ(WriteReleased(map, key, kBase, 100), WriteResult::kWritten);
  EXPECT_EQ(map.Entries()[key].l7_released, 100);
  EXPECT_EQ(map.Entries()[key].l7_copies, kCopies);
  // Never shrinks.
  EXPECT_EQ(WriteReleased(map, key, kBase, 50), WriteResult::kWritten);
  EXPECT_EQ(map.Entries()[key].l7_released, 100);
  // A verdict clears it.
  map.Entries()[key] = ApplyVerdict(
      map.Entries()[key], {.state = State::kAllow, .guard = 0, .rule = 0});
  EXPECT_EQ(map.Entries()[key].l7_released, 0);
}

TEST(L7AbiTest, WriteReleasedLeavesAnotherConnectionAlone) {
  FakeCtMap map;
  auto key = KeyBytes(ConnKey{});
  EXPECT_EQ(WriteReleased(map, key, kBase, 100), WriteResult::kGone);
  EXPECT_TRUE(map.Entries().empty());
  // A new SYN on the tuple: another base.
  map.Entries()[key] = Pending();
  EXPECT_EQ(WriteReleased(map, key, kBase + 1, 100), WriteResult::kGone);
  // Decided already.
  map.Entries()[key].l7_state = static_cast<uint8_t>(State::kDeny);
  EXPECT_EQ(WriteReleased(map, key, kBase, 100), WriteResult::kGone);
  EXPECT_EQ(map.Entries()[key].l7_released, 0);
}

auto TcpKey() -> std::vector<uint8_t> {
  ConnKey k{};
  k.src_port = kClientPort;
  k.dst_port = kHttps;
  k.proto = kIpProtoTcp;
  return KeyBytes(k);
}

/// The entry a new connection's SYN on the tuple makes: PENDING from
/// its own base.
auto Newer() -> ConnValue {
  ConnValue v = Pending();
  v.l7_base = kBase + kGuard + 1000;
  v.l7_copies = 0;
  v.state = 0x81;
  return v;
}

constexpr Verdict kAllowIt{.state = State::kAllow, .guard = kGuard, .rule = 0};

TEST(L7AbiTest, ATcpVerdictIsTakenOutDecidedAndPutBack) {
  FakeCtMap map;
  auto key = TcpKey();
  map.Entries()[key] = Pending();
  EXPECT_EQ(WriteVerdict(map, key, kBase, kAllowIt), WriteResult::kWritten);
  EXPECT_EQ(map.takes, 1);
  EXPECT_EQ(map.puts, 1);
  EXPECT_EQ(map.updates, 0);
  EXPECT_EQ(map.Entries()[key].l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(map.Entries()[key].l7_base, kBase);
  EXPECT_EQ(map.Entries()[key].packets, kPackets);
}

TEST(L7AbiTest, ATcpVerdictForAnotherConnectionIsNeverTaken) {
  FakeCtMap map;
  auto key = TcpKey();
  map.Entries()[key] = Newer();
  EXPECT_EQ(WriteVerdict(map, key, kBase, kAllowIt), WriteResult::kGone);
  EXPECT_EQ(map.takes, 0);
  EXPECT_EQ(map.Entries()[key].l7_base, Newer().l7_base);
}

TEST(L7AbiTest, ASynBeforeTheTakeIsWhatIsTakenAndPutBack) {
  // The new connection's SYN after f-l7's read and before its take:
  // what is taken is the new connection's, put back as it was. Through
  // 0.18.2 the read's ALLOW was written over it.
  FakeCtMap map;
  auto key = TcpKey();
  map.Entries()[key] = Pending();
  map.after_lookup = [&] { map.Entries()[key] = Newer(); };
  EXPECT_EQ(WriteVerdict(map, key, kBase, kAllowIt), WriteResult::kGone);
  ASSERT_EQ(map.Entries().count(key), 1U);
  EXPECT_EQ(map.Entries()[key].l7_state,
            static_cast<uint8_t>(State::kPending));
  EXPECT_EQ(map.Entries()[key].l7_base, Newer().l7_base);
  EXPECT_EQ(map.Entries()[key].l7_rule, kRuleNone);
}

TEST(L7AbiTest, ASynWhileTheEntryIsOutIsNeverWrittenOver) {
  // The SYN finds no entry and the park makes one: the verdict is not
  // put over it.
  FakeCtMap map;
  auto key = TcpKey();
  map.Entries()[key] = Pending();
  map.while_out = [&] { map.Entries()[key] = Newer(); };
  EXPECT_EQ(WriteVerdict(map, key, kBase, kAllowIt), WriteResult::kGone);
  EXPECT_EQ(map.Entries()[key].l7_state,
            static_cast<uint8_t>(State::kPending));
  EXPECT_EQ(map.Entries()[key].l7_base, Newer().l7_base);
}

TEST(L7AbiTest, AnEntryTakenWithNoL7StateGoesBackRefused) {
  // A rewrite's anchor for a flow conntrack lost, which the park had
  // yet to refuse as an orphan: put back refused, never as it was.
  FakeCtMap map;
  auto key = TcpKey();
  map.Entries()[key] = Pending();
  map.after_lookup = [&] {
    ConnValue anchor{};
    anchor.packets = 1;
    anchor.state = 1;
    map.Entries()[key] = anchor;
  };
  EXPECT_EQ(WriteVerdict(map, key, kBase, kAllowIt), WriteResult::kGone);
  EXPECT_EQ(map.Entries()[key].l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(map.Entries()[key].l7_rule, kRuleNone);
  EXPECT_EQ(map.Entries()[key].packets, 1U);
}

/// The anchor a masquerade makes for the held flow's own segment while
/// its entry is out, as the park leaves it: refused as an orphan.
auto Orphan() -> ConnValue {
  ConnValue v{};
  v.packets = 1;
  v.state = 1;
  v.l7_state = static_cast<uint8_t>(State::kDeny);
  v.l7_rule = kRuleNone;
  return v;
}

TEST(L7AbiTest, AHeldFlowsSegmentWhileTheEntryIsOutCostsNoConnection) {
  // Its orphan's anchor is taken out again and the verdict put in its
  // place.
  FakeCtMap map;
  auto key = TcpKey();
  map.Entries()[key] = Pending();
  map.while_out = [&] { map.Entries()[key] = Orphan(); };
  EXPECT_EQ(WriteVerdict(map, key, kBase, kAllowIt), WriteResult::kWritten);
  EXPECT_EQ(map.Entries()[key].l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(map.Entries()[key].l7_base, kBase);
  EXPECT_EQ(map.takes, 2);
}

TEST(L7AbiTest, OnlyAnOrphansAnchorIsAGapOrphan) {
  EXPECT_TRUE(GapOrphan(Orphan()));
  ConnValue v = Orphan();
  v.l7_base = kBase;
  // f-l7's own refusal, or the park's of a connection it held.
  EXPECT_FALSE(GapOrphan(v));
  v = Orphan();
  v.l7_rule = 0;
  EXPECT_FALSE(GapOrphan(v));
  v = Orphan();
  v.state |= kConnStateOpening;
  EXPECT_FALSE(GapOrphan(v));
  EXPECT_FALSE(GapOrphan(Newer()));
  EXPECT_FALSE(GapOrphan(Pending()));
}

TEST(L7AbiTest, PutBackRefusesOnlyAnEntryWithNoL7State) {
  for (auto s : {State::kPending, State::kAllow, State::kDeny,
                 State::kTerminate}) {
    ConnValue v = Pending();
    v.l7_state = static_cast<uint8_t>(s);
    v.l7_rule = kRule;
    EXPECT_EQ(PutBack(v).l7_state, v.l7_state);
    EXPECT_EQ(PutBack(v).l7_rule, kRule);
  }
  ConnValue none{};
  EXPECT_EQ(PutBack(none).l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(PutBack(none).l7_rule, kRuleNone);
}

TEST(L7AbiTest, ATcpEntryReapedBeforeTheTakeIsGone) {
  FakeCtMap map;
  auto key = TcpKey();
  map.Entries()[key] = Pending();
  map.after_lookup = [&] { map.Entries().erase(key); };
  EXPECT_EQ(WriteVerdict(map, key, kBase, kAllowIt), WriteResult::kGone);
  EXPECT_TRUE(map.Entries().empty());
}

TEST(L7AbiTest, ATcpVerdictThatCannotBePutBackFails) {
  FakeCtMap map;
  auto key = TcpKey();
  map.Entries()[key] = Pending();
  map.FailWith(E2BIG);
  EXPECT_EQ(WriteVerdict(map, key, kBase, kAllowIt), WriteResult::kFailed);
}

TEST(L7AbiTest, AUdpVerdictIsReadAndWrittenBack) {
  // QUIC: an Initial goes to f-l7 whatever the entry says.
  FakeCtMap map;
  ConnKey k{};
  k.proto = kIpProtoUdp;
  auto key = KeyBytes(k);
  map.Entries()[key] = Pending();
  EXPECT_EQ(WriteVerdict(map, key, kBase, kAllowIt), WriteResult::kWritten);
  EXPECT_EQ(map.takes, 0);
  EXPECT_EQ(map.updates, 1);
}

TEST(L7AbiTest, AReleaseIsWrittenAsAVerdictIs) {
  FakeCtMap map;
  auto key = TcpKey();
  map.Entries()[key] = Pending();
  EXPECT_EQ(WriteReleased(map, key, kBase, 100), WriteResult::kWritten);
  EXPECT_EQ(map.takes, 1);
  EXPECT_EQ(map.Entries()[key].l7_released, 100);
  // Recorded already: nothing taken.
  EXPECT_EQ(WriteReleased(map, key, kBase, 50), WriteResult::kWritten);
  EXPECT_EQ(map.takes, 1);
  // Put back with the held connection's base over a new connection's
  // SYN, the record would make the new connection's bytes the held
  // one's.
  map.after_lookup = [&] { map.Entries()[key] = Newer(); };
  EXPECT_EQ(WriteReleased(map, key, kBase, 200), WriteResult::kGone);
  EXPECT_EQ(map.Entries()[key].l7_base, Newer().l7_base);
  EXPECT_EQ(map.Entries()[key].l7_released, 0);
}

TEST(L7AbiTest, AKernelMapTakesAndPutsNew) {
  // `FdCtMap` over a real hash map: what the take and the put are.
  int fd = bpf_map_create(BPF_MAP_TYPE_HASH, "conntrack", sizeof(ConnKey),
                          sizeof(ConnValue), 16, nullptr);
  if (fd < 0) {
    GTEST_SKIP() << "bpf_map_create failed (needs CAP_BPF)";
  }
  FdCtMap map(fd);
  auto key = TcpKey();
  ConnValue got{};
  EXPECT_FALSE(map.Take(key, &got));
  EXPECT_EQ(map.PutNew(key, Pending()), 0);
  EXPECT_EQ(map.PutNew(key, Newer()), EEXIST);
  ASSERT_TRUE(map.Take(key, &got));
  EXPECT_EQ(got.l7_base, kBase);
  EXPECT_FALSE(map.Lookup(key, &got));
  EXPECT_EQ(map.PutNew(key, Pending()), 0);
  EXPECT_EQ(WriteVerdict(map, key, kBase, kAllowIt), WriteResult::kWritten);
  ASSERT_TRUE(map.Lookup(key, &got));
  EXPECT_EQ(got.l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(got.l7_guard, kGuard);
  ::close(fd);
}

class FakeCfgMap : public CfgMap {
 public:
  auto Update(uint32_t slot, uint64_t value) -> int override {
    if (fail_) {
      return EPERM;
    }
    slots_[slot] = value;
    return 0;
  }

  [[nodiscard]] auto Slots() const -> const std::map<uint32_t, uint64_t>& {
    return slots_;
  }

  void Fail() { fail_ = true; }

 private:
  std::map<uint32_t, uint64_t> slots_;
  bool fail_ = false;
};

TEST(L7AbiTest, HeartbeatGoesInItsSlot) {
  FakeCfgMap map;
  EXPECT_TRUE(WriteHeartbeat(map, kTs));
  EXPECT_EQ(map.Slots().at(kCfgHeartbeat), kTs);
  map.Fail();
  EXPECT_FALSE(WriteHeartbeat(map, kTs + 1));
}

}  // namespace
}  // namespace f::l7
