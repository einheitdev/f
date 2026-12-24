/// @file test_conntrack.cc
/// @brief Unit tests for ConntrackMgr GC logic.

#include "f/conntrack_mgr.h"

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <string>
#include <vector>

#include "f/types.h"

namespace f {

TEST(ConntrackGcTest, DisabledReturnsZero) {
  ConntrackMgr mgr;
  mgr.enabled = false;
  mgr.map_fd = -1;
  EXPECT_EQ(mgr.RunGc(1'000'000'000ULL), 0);
}

TEST(ConntrackGcTest, NoMapReturnsZero) {
  ConntrackMgr mgr;
  mgr.enabled = true;
  mgr.map_fd = -1;
  EXPECT_EQ(mgr.RunGc(1'000'000'000ULL), 0);
}

TEST(ConntrackGcTest, MaybeGcRespectsInterval) {
  ConntrackMgr mgr;
  mgr.enabled = true;
  mgr.map_fd = -1;
  mgr.gc_interval_s = 30;
  uint64_t ns = 1'000'000'000ULL;
  mgr.MaybeRunGc(ns);
  EXPECT_EQ(mgr.last_gc_ns, ns);
  uint64_t ns2 = ns + 10'000'000'000ULL;
  mgr.MaybeRunGc(ns2);
  EXPECT_EQ(mgr.last_gc_ns, ns);
  uint64_t ns3 = ns + 31'000'000'000ULL;
  mgr.MaybeRunGc(ns3);
  EXPECT_EQ(mgr.last_gc_ns, ns3);
}

TEST(ConntrackGcTest, MaybeGcDisabledReturnsZero) {
  ConntrackMgr mgr;
  mgr.enabled = false;
  mgr.gc_interval_s = 30;
  EXPECT_EQ(mgr.MaybeRunGc(1'000'000'000ULL), 0);
}

TEST(ConntrackGcTest, GetStateIncludesGcFields) {
  ConntrackMgr mgr;
  mgr.enabled = true;
  mgr.timeouts.tcp_established = 7200;
  mgr.timeouts.udp = 45;
  mgr.gc_interval_s = 15;
  mgr.total_evicted = 42;
  auto state = mgr.GetState();
  EXPECT_EQ(state["gc_interval_s"], 15);
  EXPECT_EQ(state["total_evicted"], 42);
  // Every kind by name, and for a reader from before the kinds the
  // one number it asked for: what an open TCP session gets.
  EXPECT_EQ(state["timeouts"]["tcp_established"], 7200);
  EXPECT_EQ(state["timeouts"]["udp"], 45);
  EXPECT_EQ(state["timeouts"]["tcp_closed"], 10);
  EXPECT_EQ(state["timeouts"].size(), kConnKinds.size());
  EXPECT_EQ(state["timeout_s"], 7200);
  EXPECT_EQ(state["closed_timeout_s"], 10);
  EXPECT_EQ(state["pressure_scale"], 1000);
}

TEST(ConntrackGcTest, SetStateUpdatesGcInterval) {
  ConntrackMgr mgr;
  nlohmann::json j = {{"gc_interval_s", 60}};
  EXPECT_TRUE(mgr.SetState(j));
  EXPECT_EQ(mgr.gc_interval_s, 60);
}

// ============================================================
// The idle timeout of each kind of flow
// ============================================================

constexpr uint8_t kTcp = 6, kUdp = 17, kIcmp = 1, kIcmp6 = 58, kGre = 47;

TEST(ConnKindTest, TcpByHowFarItGot) {
  EXPECT_EQ(ConnKindOf(kTcp, kConnTracked), ConnKind::kTcpEstablished);
  EXPECT_EQ(ConnKindOf(kTcp, kConnTracked | kConnOpening),
            ConnKind::kTcpOpening);
  EXPECT_EQ(ConnKindOf(kTcp, kConnTracked | kConnFinForward),
            ConnKind::kTcpClosing);
  EXPECT_EQ(ConnKindOf(kTcp, kConnTracked | kConnFinReverse),
            ConnKind::kTcpClosing);
  EXPECT_EQ(ConnKindOf(kTcp, kConnTracked | kConnFinBoth),
            ConnKind::kTcpClosed);
  EXPECT_EQ(ConnKindOf(kTcp, kConnTracked | kConnReset),
            ConnKind::kTcpClosed);
}

TEST(ConnKindTest, AnUnansweredSynIsOpeningWhateverElseIsMarked) {
  // The other side's FIN on a flow whose opener never went on (a
  // server that refuses with FIN) is no reason to keep it longer.
  EXPECT_EQ(ConnKindOf(kTcp, kConnTracked | kConnOpening |
                                 kConnFinReverse),
            ConnKind::kTcpOpening);
  // A reset one is closed: the shorter of the two.
  EXPECT_EQ(ConnKindOf(kTcp, kConnTracked | kConnOpening | kConnReset),
            ConnKind::kTcpClosed);
  // Undelivered is not a kind.
  EXPECT_EQ(ConnKindOf(kTcp, kConnTracked | kConnUndelivered),
            ConnKind::kTcpEstablished);
}

TEST(ConnKindTest, AnOlderDatapathsEntryReadsAsTheLongerKind) {
  // No `opening` and no `unreplied` on anything made before the bits:
  // established and stream, never the shorter kinds.
  EXPECT_EQ(ConnKindOf(kTcp, kConnTracked | kConnRetiredFinReverse),
            ConnKind::kTcpEstablished);
  EXPECT_EQ(ConnKindOf(kUdp, kConnTracked), ConnKind::kUdpStream);
}

TEST(ConnKindTest, UdpByWhetherItWasAnswered) {
  EXPECT_EQ(ConnKindOf(kUdp, kConnTracked | kConnUnreplied),
            ConnKind::kUdp);
  EXPECT_EQ(ConnKindOf(kUdp, kConnTracked), ConnKind::kUdpStream);
  // `opening` is TCP's and means nothing on UDP.
  EXPECT_EQ(ConnKindOf(kUdp, kConnTracked | kConnOpening),
            ConnKind::kUdpStream);
}

TEST(ConnKindTest, IcmpOfBothFamiliesAndEverythingElse) {
  EXPECT_EQ(ConnKindOf(kIcmp, kConnTracked), ConnKind::kIcmp);
  EXPECT_EQ(ConnKindOf(kIcmp6, kConnTracked), ConnKind::kIcmp);
  EXPECT_EQ(ConnKindOf(kGre, kConnTracked), ConnKind::kOther);
  EXPECT_EQ(ConnKindOf(kGre, kConnTracked | kConnUnreplied),
            ConnKind::kOther);
}

TEST(ConnKindTest, NamesRoundTripWithEitherSeparator) {
  for (const auto kind : kConnKinds) {
    const std::string name = ConnKindName(kind);
    ASSERT_TRUE(ConnKindNamed(name).has_value()) << name;
    EXPECT_EQ(*ConnKindNamed(name), kind);
    std::string hyphen = name;
    std::replace(hyphen.begin(), hyphen.end(), '_', '-');
    ASSERT_TRUE(ConnKindNamed(hyphen).has_value()) << hyphen;
    EXPECT_EQ(*ConnKindNamed(hyphen), kind);
  }
  EXPECT_FALSE(ConnKindNamed("timeout").has_value());
  EXPECT_FALSE(ConnKindNamed("tcp").has_value());
  EXPECT_FALSE(ConnKindNamed("").has_value());
}

TEST(ConnTimeoutsTest, TheDefaultsAreTheDocumentedOnes) {
  const ConnTimeouts t;
  EXPECT_EQ(t.tcp_established, 86400u);
  EXPECT_EQ(t.tcp_opening, 60u);
  EXPECT_EQ(t.tcp_closing, 300u);
  EXPECT_EQ(t.tcp_closed, 10u);
  EXPECT_EQ(t.udp, 60u);
  EXPECT_EQ(t.udp_stream, 300u);
  EXPECT_EQ(t.icmp, 30u);
  EXPECT_EQ(t.other, 600u);
  EXPECT_EQ(t.Longest(), 86400u);
}

TEST(ConnTimeoutsTest, SetAndOfAreTheSameField) {
  ConnTimeouts t;
  uint32_t v = 1000;
  for (const auto kind : kConnKinds) t.Set(kind, ++v);
  v = 1000;
  for (const auto kind : kConnKinds) EXPECT_EQ(t.Of(kind), ++v);
  EXPECT_EQ(t.tcp_established, 1001u);
  EXPECT_EQ(t.other, 1008u);
}

TEST(ConnTimeoutsTest, AnEstablishedSessionOutlivesTheOldTimeout) {
  // What 0.18 is for: 300 s ended every quiet SSH session.
  ConntrackMgr mgr;
  EXPECT_EQ(mgr.TimeoutFor(kTcp, kConnTracked), 86400u);
  EXPECT_EQ(mgr.TimeoutFor(kTcp, kConnTracked | kConnOpening), 60u);
  EXPECT_EQ(mgr.TimeoutFor(kUdp, kConnTracked | kConnUnreplied), 60u);
  EXPECT_EQ(mgr.TimeoutFor(kUdp, kConnTracked), 300u);
}

TEST(ConnTimeoutsTest, ABundleWithoutMarksKeepsTheOldTcpTimeout) {
  // Its datapath never says `opening`, so every SYN let through would
  // read established: it does not get the day.
  ConntrackMgr mgr;
  mgr.marks = false;
  EXPECT_EQ(mgr.TimeoutFor(kTcp, kConnTracked), kConnLegacyTcpS);
  EXPECT_EQ(mgr.GetState()["timeout_s"], kConnLegacyTcpS);
  // A shorter setting still applies, and the other kinds are as set.
  mgr.timeouts.tcp_established = 120;
  EXPECT_EQ(mgr.TimeoutFor(kTcp, kConnTracked), 120u);
  EXPECT_EQ(mgr.TimeoutFor(kTcp, kConnTracked | kConnFinBoth), 10u);
  EXPECT_EQ(mgr.TimeoutFor(kUdp, kConnTracked), 300u);
  EXPECT_EQ(mgr.TimeoutFor(kGre, kConnTracked), 600u);
}

TEST(ConnPressureTest, FullTimeoutsUpToSixtyPercent) {
  EXPECT_EQ(ConnPressureScale(0, 65536), 1000u);
  EXPECT_EQ(ConnPressureScale(39321, 65536), 1000u);
  // No capacity read: nothing to scale by.
  EXPECT_EQ(ConnPressureScale(5, 0), 1000u);
}

TEST(ConnPressureTest, ThenAStraightLineToAThirdWhenFull) {
  EXPECT_LT(ConnPressureScale(39400, 65536), 1000u);
  EXPECT_EQ(ConnPressureScale(900, 1000), 500u);
  EXPECT_EQ(ConnPressureScale(1000, 1000), 333u);
  EXPECT_EQ(ConnPressureScale(1200, 1000), 0u);
  // Falling all the way.
  uint32_t last = 1000;
  for (uint64_t n = 600; n <= 1000; n += 50) {
    const uint32_t now = ConnPressureScale(n, 1000);
    EXPECT_LE(now, last) << n;
    last = now;
  }
}

// ============================================================
// The state byte: what the GC and a listing make of each value
// ============================================================

TEST(ConnStateTest, TheBitsAreTheDatapaths) {
  // fwl/fwl/emitter.py CT_* and fwl/fwl/interpreter.py say the same;
  // fwl/tests/unit/test_ct_state.py reads this header to hold them.
  EXPECT_EQ(kConnTracked, 0x01);
  EXPECT_EQ(kConnRetiredFinReverse, 0x02);
  EXPECT_EQ(kConnReset, 0x04);
  EXPECT_EQ(kConnUndelivered, 0x08);
  EXPECT_EQ(kConnFinForward, 0x10);
  EXPECT_EQ(kConnFinReverse, 0x20);
  EXPECT_EQ(kConnUnreplied, 0x40);
  EXPECT_EQ(kConnOpening, 0x80);
  // No two share a bit, and the tracked bit is no FIN.
  EXPECT_EQ(kConnTracked & kConnFinBoth, 0);
  EXPECT_EQ(kConnRetiredFinReverse & kConnFinBoth, 0);
}

TEST(ConnStateTest, ClosedIsBothFinsOrAReset) {
  struct Case {
    uint8_t state;
    bool closed;
  };
  const Case cases[] = {
      // Fresh, as the datapath makes an entry (and a 0 nobody makes).
      {kConnTracked, false},
      {0x00, false},
      // One FIN, either side: half closed, still open.
      {kConnTracked | kConnFinForward, false},
      {kConnTracked | kConnFinReverse, false},
      // Both: closed.
      {kConnTracked | kConnFinBoth, true},
      // A RST, alone or with anything.
      {kConnTracked | kConnReset, true},
      {kConnTracked | kConnReset | kConnFinReverse, true},
      // Undelivered changes nothing.
      {kConnTracked | kConnUndelivered, false},
      {kConnTracked | kConnUndelivered | kConnFinReverse, false},
      {kConnTracked | kConnUndelivered | kConnFinBoth, true},
      // What 0.11 left in the map: 0x01 on every entry, 0x02 on the
      // other side's FIN. Never closed, whatever it meant.
      {0x03, false},
      {0x0b, false},
      {0x02, false},
      // A 0.11 entry the new datapath then saw both FINs on.
      {0x03 | kConnFinBoth, true},
  };
  for (const auto& c : cases) {
    EXPECT_EQ(ConnClosed(c.state), c.closed)
        << "state 0x" << std::hex << static_cast<int>(c.state);
  }
}

TEST(ConnStateTest, TheListingNamesTheConnectionNotAPacket) {
  // Through 0.11 the listing read the byte as a packet's
  // classification: a fresh entry said `established` only because
  // 0x01 happened to be its number, and 0x03 said `invalid`.
  EXPECT_STREQ(ConnStateLabel(kConnTracked), "established");
  EXPECT_STREQ(ConnStateLabel(kConnTracked | kConnUndelivered),
               "established");
  EXPECT_STREQ(ConnStateLabel(kConnTracked | kConnFinForward),
               "half-closed");
  EXPECT_STREQ(ConnStateLabel(kConnTracked | kConnFinReverse),
               "half-closed");
  EXPECT_STREQ(ConnStateLabel(kConnTracked | kConnFinBoth), "closed");
  EXPECT_STREQ(ConnStateLabel(kConnTracked | kConnReset), "reset");
  EXPECT_STREQ(
      ConnStateLabel(kConnTracked | kConnReset | kConnFinBoth), "reset");
  // An older datapath's entries.
  EXPECT_STREQ(ConnStateLabel(0x03), "established");
  EXPECT_STREQ(ConnStateLabel(0x07), "reset");
  EXPECT_STREQ(ConnStateLabel(0x00), "established");
}

// ============================================================
// Session teardown, against a real map
// ============================================================
//
// Before this, an entry created by the first packet of a flow lived
// until the idle timeout no matter what happened to the conversation.
// A connection that had been reset still read ESTABLISHED, and a
// cleanly closed one occupied its slot for the full 300 s — which is
// most of why the table filled and why `set conntrack timeout`
// existed as a workaround.
//
// The datapath sets one `state` bit per direction on a FIN and marks
// the entry on a RST. This half is what the daemon does with that: a
// connection both ends have finished with is reaped in seconds rather
// than minutes.

class ConntrackTeardownTest : public ::testing::Test {
 protected:
  void SetUp() override {
    fd = bpf_map_create(BPF_MAP_TYPE_HASH, "conntrack",
                        sizeof(ConnKey), sizeof(ConnValue), 1024,
                        nullptr);
    if (fd < 0) {
      GTEST_SKIP() << "bpf_map_create failed (needs CAP_BPF)";
    }
    mgr.map_fd = fd;
    mgr.enabled = true;
    // The one timeout these cases were written against, and the
    // short one for a closed flow.
    for (const auto kind : kConnKinds) mgr.timeouts.Set(kind, 300);
    mgr.timeouts.tcp_closed = 10;
  }

  void TearDown() override {
    if (fd >= 0) close(fd);
  }

  auto Insert(uint16_t port, uint8_t state, uint64_t last_seen_ns)
      -> ConnKey {
    ConnKey k{};
    k.src_addr = 0x0a000001;
    k.dst_addr = 0x0a000002;
    k.src_port = port;
    k.dst_port = 80;
    k.proto = 6;
    ConnValue v{};
    v.last_seen_ns = last_seen_ns;
    v.packets = 1;
    v.state = state;
    EXPECT_EQ(bpf_map_update_elem(fd, &k, &v, 0), 0);
    return k;
  }

  auto Exists(const ConnKey& k) -> bool {
    ConnValue v{};
    return bpf_map_lookup_elem(fd, &k, &v) == 0;
  }

  int fd = -1;
  ConntrackMgr mgr;
};

TEST_F(ConntrackTeardownTest, AClosedEntryGoesLongBeforeTheIdleOne) {
  constexpr uint64_t kSec = 1'000'000'000ULL;
  // Both idle for 60 s: past the 10 s closed timeout, nowhere near
  // the 300 s idle one.
  auto open_conn = Insert(1000, kConnTracked, 1 * kSec);
  auto closed = Insert(1001, kConnTracked | kConnFinBoth, 1 * kSec);

  const uint32_t evicted = mgr.RunGc(61 * kSec);
  EXPECT_EQ(evicted, 1u);
  EXPECT_TRUE(Exists(open_conn)) << "a live flow was reaped";
  EXPECT_FALSE(Exists(closed)) << "a closed flow was kept";
}

TEST_F(ConntrackTeardownTest, OneFinIsNotAClose) {
  // Half-close is legal and the connection keeps carrying data the
  // other way. Reaping on a single FIN would cut it.
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto half = Insert(1002, kConnTracked | kConnFinForward, 1 * kSec);
  mgr.RunGc(61 * kSec);
  EXPECT_TRUE(Exists(half));
}

TEST_F(ConntrackTeardownTest, AHalfClosedEntryKeepsTheIdleTimeout) {
  // The other side's FIN alone, on an entry as the datapath makes it.
  // Through 0.11 an entry was made with 0x01, which was also the
  // opening side's FIN, so this one read closed and a half-closed
  // connection quiet for 10 s was reaped.
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto fresh = Insert(1012, kConnTracked, 1 * kSec);
  auto half = Insert(1013, kConnTracked | kConnFinReverse, 1 * kSec);
  auto opener = Insert(1014, kConnTracked | kConnFinForward, 1 * kSec);
  EXPECT_EQ(mgr.RunGc(61 * kSec), 0u);
  EXPECT_TRUE(Exists(fresh)) << "a fresh entry was reaped as closed";
  EXPECT_TRUE(Exists(half)) << "a half-closed flow was reaped";
  EXPECT_TRUE(Exists(opener));
  EXPECT_EQ(mgr.last_closed, 0u);
  // And the idle timeout still reaps it.
  EXPECT_EQ(mgr.RunGc(400 * kSec), 3u);
}

TEST_F(ConntrackTeardownTest, AnOlderDatapathsEntryIsNeverReapedEarly) {
  // `conntrack` outlives a reload and an fd upgrade in its pin. An
  // entry 0.11 made and saw the other side's FIN on reads 0x03; it is
  // indistinguishable from one both sides closed, so it keeps the idle
  // timeout: longer than it might have lived, never shorter.
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto old_half = Insert(1015, kConnTracked | kConnRetiredFinReverse,
                         1 * kSec);
  EXPECT_EQ(mgr.RunGc(61 * kSec), 0u);
  EXPECT_TRUE(Exists(old_half));
  EXPECT_EQ(mgr.RunGc(400 * kSec), 1u);
}

TEST_F(ConntrackTeardownTest, UndeliveredChangesNothing) {
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto open_conn =
      Insert(1016, kConnTracked | kConnUndelivered, 1 * kSec);
  auto closed = Insert(
      1017, kConnTracked | kConnUndelivered | kConnFinBoth, 1 * kSec);
  EXPECT_EQ(mgr.RunGc(61 * kSec), 1u);
  EXPECT_TRUE(Exists(open_conn));
  EXPECT_FALSE(Exists(closed));
}

TEST_F(ConntrackTeardownTest, AClosedEntrySurvivesItsGracePeriod) {
  // Not deleted the moment the second FIN lands: the final ACK is
  // still to come, and an entry gone before it arrives makes that
  // ACK read INVALID -- a firewall dropping the last packet of every
  // clean close.
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto closed = Insert(1003, kConnTracked | kConnFinBoth, 1 * kSec);
  EXPECT_EQ(mgr.RunGc(6 * kSec), 0u);
  EXPECT_TRUE(Exists(closed));
}

TEST_F(ConntrackTeardownTest, ATupleUsedAgainDuringTheSweepKeepsItsEntry) {
  // The sweep walks the whole table before it deletes what it found
  // stale. A client that opens its next connection from a closed
  // one's port in between makes the entry its own (the Layer 7 park
  // holds it PENDING there, with the new connection's base): deleting
  // it by the walk's reading lost that, and behind a `masquerade` the
  // connection's next segment made a fresh anchor the park passed
  // unread (0.18.1). Each entry is read again before it is deleted.
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto reused = Insert(1020, kConnTracked | kConnFinBoth, 1 * kSec);
  auto gone = Insert(1021, kConnTracked | kConnFinBoth, 1 * kSec);
  int calls = 0;
  mgr.before_delete = [&] {
    ++calls;
    // The new connection's SYN, as the park writes it.
    ConnValue v{};
    v.last_seen_ns = 61 * kSec;
    v.packets = 1;
    v.state = kConnTracked | kConnOpening;
    v.l7_state = 1;
    v.l7_base = 70001;
    EXPECT_EQ(bpf_map_update_elem(fd, &reused, &v, BPF_EXIST), 0);
  };
  EXPECT_EQ(mgr.RunGc(61 * kSec), 1u);
  // Once per map; `conntrack6` is not open here.
  EXPECT_EQ(calls, 1);
  ConnValue got{};
  ASSERT_EQ(bpf_map_lookup_elem(fd, &reused, &got), 0)
      << "the new connection's entry was deleted by the old one's age";
  EXPECT_EQ(got.l7_base, 70001u);
  EXPECT_FALSE(Exists(gone));
  // Counted as what it is now: an opening TCP flow.
  EXPECT_EQ(mgr.last_by_kind[static_cast<size_t>(ConnKind::kTcpOpening)],
            1u);
  EXPECT_EQ(mgr.last_by_kind[static_cast<size_t>(ConnKind::kTcpClosed)],
            0u);
}

TEST_F(ConntrackTeardownTest, AnEntryGoneDuringTheSweepIsNotCounted) {
  // Deleted by something else between the walk and the delete (the
  // NAT collector, `clear conntrack`): nothing to evict.
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto k = Insert(1022, kConnTracked | kConnFinBoth, 1 * kSec);
  mgr.before_delete = [&] { bpf_map_delete_elem(fd, &k); };
  EXPECT_EQ(mgr.RunGc(61 * kSec), 0u);
  EXPECT_FALSE(Exists(k));
}

TEST_F(ConntrackTeardownTest, AResetFlowIsReapedEarlyToo) {
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto reset = Insert(1010, kConnTracked | kConnReset, 1 * kSec);
  EXPECT_EQ(mgr.RunGc(61 * kSec), 1u);
  EXPECT_FALSE(Exists(reset));
}

TEST_F(ConntrackTeardownTest, ASpoofedResetCannotKillALiveFlow) {
  // The reason a RST marks rather than deletes. This datapath does
  // no sequence validation, so an off-path attacker who guesses the
  // 4-tuple can put a RST on the wire; evicting on sight would let a
  // blind RST kill any flow through the firewall. Marked entries are
  // reaped only once they are ALSO idle, so traffic that keeps
  // flowing keeps the entry.
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto flow = Insert(1011, kConnTracked | kConnReset, 100 * kSec);
  // Still busy: last seen a second ago, well inside the closed
  // grace period.
  EXPECT_EQ(mgr.RunGc(101 * kSec), 0u);
  EXPECT_TRUE(Exists(flow)) << "a spoofed RST evicted a live flow";
}

TEST_F(ConntrackTeardownTest, TheClosedCountIsReported) {
  // A table that is mostly closed connections is a different problem
  // from one that is mostly live ones, and `show conntrack` could
  // not tell them apart.
  constexpr uint64_t kSec = 1'000'000'000ULL;
  Insert(1004, kConnTracked | kConnFinBoth, 100 * kSec);
  Insert(1005, kConnTracked | kConnFinBoth, 100 * kSec);
  Insert(1006, kConnTracked, 100 * kSec);
  mgr.RunGc(101 * kSec);
  EXPECT_EQ(mgr.last_closed, 2u);
  EXPECT_EQ(mgr.GetState()["closed"].get<uint32_t>(), 2u);
}

TEST_F(ConntrackTeardownTest, KindsAreCountedByTheSweepThatKeepsThem) {
  // What f-metrics exports as f_conntrack_kind_entries: the entries
  // the sweep left, by kind, and nothing before a sweep has run.
  constexpr uint64_t kSec = 1'000'000'000ULL;
  EXPECT_TRUE(mgr.GetState()["by_kind"].is_null());
  Insert(1008, kConnTracked | kConnFinBoth, 100 * kSec);
  Insert(1009, kConnTracked, 100 * kSec);
  Insert(1010, kConnTracked, 1 * kSec);
  mgr.RunGc(101 * kSec + 500 * kSec);
  const auto kinds = mgr.GetState()["by_kind"];
  ASSERT_TRUE(kinds.is_object());
  uint32_t total = 0;
  for (const auto& [_, n] : kinds.items()) total += n.get<uint32_t>();
  // The idle ones went; what is counted is what is left.
  EXPECT_EQ(total, static_cast<uint32_t>(mgr.GetState()["entries"]));
  EXPECT_EQ(kinds.size(), kConnKinds.size());
}

TEST_F(ConntrackTeardownTest, TheIdleTimeoutStillAppliesToOpenFlows) {
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto old_conn = Insert(1007, kConnTracked, 1 * kSec);
  EXPECT_EQ(mgr.RunGc(400 * kSec), 1u);
  EXPECT_FALSE(Exists(old_conn));
}

// ============================================================
// The sweep, kind by kind, on a real map
// ============================================================

class ConntrackKindsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    fd = bpf_map_create(BPF_MAP_TYPE_HASH, "conntrack",
                        sizeof(ConnKey), sizeof(ConnValue), 1000,
                        nullptr);
    if (fd < 0) {
      GTEST_SKIP() << "bpf_map_create failed (needs CAP_BPF)";
    }
    mgr.map_fd = fd;
    mgr.enabled = true;
  }

  void TearDown() override {
    if (fd >= 0) close(fd);
  }

  auto Insert(uint8_t proto, uint16_t port, uint8_t state,
              uint64_t last_seen_ns) -> ConnKey {
    ConnKey k{};
    k.src_addr = htonl(0x0a000001);
    k.dst_addr = htonl(0x0a000002);
    k.src_port = port;
    k.dst_port = 80;
    k.proto = proto;
    ConnValue v{};
    v.last_seen_ns = last_seen_ns;
    v.packets = 1;
    v.state = state;
    EXPECT_EQ(bpf_map_update_elem(fd, &k, &v, 0), 0);
    return k;
  }

  auto Exists(const ConnKey& k) -> bool {
    ConnValue v{};
    return bpf_map_lookup_elem(fd, &k, &v) == 0;
  }

  static constexpr uint64_t kSec = 1'000'000'000ULL;
  int fd = -1;
  ConntrackMgr mgr;
};

TEST_F(ConntrackKindsTest, AnIdleSessionSurvivesWhatEndedItBefore) {
  // Every kind idle for 301 s: one second past the one timeout there
  // was. Only what is still a conversation is left.
  auto session = Insert(kTcp, 1, kConnTracked, 1 * kSec);
  auto syn = Insert(kTcp, 2, kConnTracked | kConnOpening, 1 * kSec);
  auto half = Insert(kTcp, 3, kConnTracked | kConnFinReverse, 1 * kSec);
  auto done = Insert(kTcp, 4, kConnTracked | kConnFinBoth, 1 * kSec);
  auto query = Insert(kUdp, 5, kConnTracked | kConnUnreplied, 1 * kSec);
  auto stream = Insert(kUdp, 6, kConnTracked, 1 * kSec);
  auto ping = Insert(kIcmp, 0, kConnTracked, 1 * kSec);
  auto gre = Insert(kGre, 0, kConnTracked, 1 * kSec);
  EXPECT_EQ(mgr.RunGc(302 * kSec), 6u);
  EXPECT_TRUE(Exists(session)) << "an idle TCP session was reaped";
  EXPECT_TRUE(Exists(gre));
  EXPECT_FALSE(Exists(syn));
  EXPECT_FALSE(Exists(half));
  EXPECT_FALSE(Exists(done));
  EXPECT_FALSE(Exists(query));
  EXPECT_FALSE(Exists(stream));
  EXPECT_FALSE(Exists(ping));
  // The other protocols go at ten minutes, the session at a day.
  EXPECT_EQ(mgr.RunGc(602 * kSec), 1u);
  EXPECT_EQ(mgr.RunGc(86400 * kSec), 0u);
  EXPECT_TRUE(Exists(session));
  EXPECT_EQ(mgr.RunGc(86402 * kSec), 1u);
}

TEST_F(ConntrackKindsTest, EachKindGoesAtItsOwnTimeoutAndNotBefore) {
  struct Case {
    uint8_t proto;
    uint8_t state;
    uint64_t timeout_s;
  };
  const std::vector<Case> cases = {
      {kTcp, kConnTracked | kConnOpening, 60},
      {kTcp, kConnTracked | kConnFinForward, 300},
      {kTcp, kConnTracked | kConnReset, 10},
      {kUdp, kConnTracked | kConnUnreplied, 60},
      {kUdp, kConnTracked, 300},
      {kIcmp, kConnTracked, 30},
      {kGre, kConnTracked, 600},
  };
  uint16_t port = 100;
  for (const auto& c : cases) {
    auto k = Insert(c.proto, ++port, c.state, 1000 * kSec);
    EXPECT_EQ(mgr.RunGc((1000 + c.timeout_s) * kSec), 0u)
        << "proto " << int{c.proto} << " state " << int{c.state};
    EXPECT_TRUE(Exists(k));
    EXPECT_EQ(mgr.RunGc((1001 + c.timeout_s) * kSec), 1u)
        << "proto " << int{c.proto} << " state " << int{c.state};
    EXPECT_FALSE(Exists(k));
  }
}

TEST_F(ConntrackKindsTest, ASetTimeoutIsWhatTheSweepUses) {
  mgr.timeouts.Set(ConnKind::kTcpEstablished, 40);
  mgr.timeouts.Set(ConnKind::kUdp, 500);
  auto session = Insert(kTcp, 1, kConnTracked, 1 * kSec);
  auto query = Insert(kUdp, 2, kConnTracked | kConnUnreplied, 1 * kSec);
  EXPECT_EQ(mgr.RunGc(42 * kSec), 1u);
  EXPECT_FALSE(Exists(session));
  EXPECT_TRUE(Exists(query));
}

TEST_F(ConntrackKindsTest, WithoutMarksAnOpenTcpFlowGoesAtTheOldTimeout) {
  mgr.marks = false;
  auto session = Insert(kTcp, 1, kConnTracked, 1 * kSec);
  EXPECT_EQ(mgr.RunGc(300 * kSec), 0u);
  EXPECT_EQ(mgr.RunGc(302 * kSec), 1u);
  EXPECT_FALSE(Exists(session));
}

TEST_F(ConntrackKindsTest, AFillingTableGivesUpIdleSessionsEarly) {
  // 1000 slots. 900 sessions idle for 13 h: half the day they are
  // allowed, so at 90% full (every timeout halved) they are past it.
  for (uint16_t p = 1; p <= 900; ++p) {
    Insert(kTcp, p, kConnTracked, 1 * kSec);
  }
  auto fresh = Insert(kTcp, 2000, kConnTracked, 13 * 3600 * kSec);
  const uint32_t evicted = mgr.RunGc((13 * 3600 + 1) * kSec);
  EXPECT_EQ(evicted, 900u);
  EXPECT_TRUE(Exists(fresh));
  EXPECT_EQ(mgr.capacity, 1000u);
  EXPECT_LT(mgr.last_scale, 1000u);
  EXPECT_EQ(mgr.GetState()["pressure_scale"], mgr.last_scale);
  // With room again the timeouts are as set.
  mgr.RunGc((13 * 3600 + 2) * kSec);
  EXPECT_EQ(mgr.last_scale, 1000u);
}

TEST_F(ConntrackKindsTest, UnderSixtyPercentNothingIsGivenUpEarly) {
  for (uint16_t p = 1; p <= 500; ++p) {
    Insert(kTcp, p, kConnTracked, 1 * kSec);
  }
  EXPECT_EQ(mgr.RunGc((13 * 3600 + 1) * kSec), 0u);
  EXPECT_EQ(mgr.last_scale, 1000u);
}

TEST_F(ConntrackKindsTest, AFullTableRefusesAndTheSweepMakesRoom) {
  // What the datapath meets when the table is at its cap: a hash map
  // refuses the insert (E2BIG), it does not evict.
  for (uint16_t p = 1; p <= 1000; ++p) {
    Insert(kTcp, p, kConnTracked | kConnOpening, 1 * kSec);
  }
  ConnKey extra{};
  extra.src_addr = htonl(0x0a000009);
  extra.proto = kTcp;
  ConnValue v{};
  EXPECT_NE(bpf_map_update_elem(fd, &extra, &v, BPF_NOEXIST), 0);
  EXPECT_EQ(errno, E2BIG);
  // Full: a third of each timeout. An unanswered SYN goes after 20 s.
  EXPECT_EQ(mgr.RunGc(22 * kSec), 1000u);
  EXPECT_EQ(bpf_map_update_elem(fd, &extra, &v, BPF_NOEXIST), 0);
}

TEST_F(ConntrackKindsTest, DeleteFlowTakesOneFlowByEitherDirection) {
  auto a = Insert(kTcp, 40000, kConnTracked, 1 * kSec);
  auto b = Insert(kTcp, 40001, kConnTracked, 1 * kSec);
  auto gone = mgr.DeleteFlow(kTcp, "10.0.0.1", 40000, "10.0.0.2", 80);
  ASSERT_TRUE(gone.has_value()) << gone.error();
  EXPECT_EQ(*gone, 1u);
  EXPECT_FALSE(Exists(a));
  EXPECT_TRUE(Exists(b));
  // Named from the other end.
  gone = mgr.DeleteFlow(kTcp, "10.0.0.2", 80, "10.0.0.1", 40001);
  ASSERT_TRUE(gone.has_value());
  EXPECT_EQ(*gone, 1u);
  EXPECT_FALSE(Exists(b));
  // Nothing by that tuple is 0, not an error.
  gone = mgr.DeleteFlow(kTcp, "10.0.0.2", 80, "10.0.0.1", 40001);
  ASSERT_TRUE(gone.has_value());
  EXPECT_EQ(*gone, 0u);
}

TEST_F(ConntrackKindsTest, DeleteFlowRefusesWhatIsNotATuple) {
  auto bad = mgr.DeleteFlow(kTcp, "10.0.0", 1, "10.0.0.2", 80);
  ASSERT_FALSE(bad.has_value());
  EXPECT_NE(bad.error().find("'10.0.0' is not an address"),
            std::string::npos);
  auto mixed = mgr.DeleteFlow(kTcp, "10.0.0.1", 1, "fd00::2", 80);
  ASSERT_FALSE(mixed.has_value());
  EXPECT_NE(mixed.error().find("different address families"),
            std::string::npos);
  // An IPv6 tuple with no IPv6 map: nothing to delete.
  auto v6 = mgr.DeleteFlow(kTcp, "fd00::1", 1, "fd00::2", 80);
  ASSERT_TRUE(v6.has_value());
  EXPECT_EQ(*v6, 0u);
}

TEST_F(ConntrackKindsTest, FlushForgetsEverything) {
  for (uint16_t p = 1; p <= 50; ++p) {
    Insert(p % 2 ? kTcp : kUdp, p, kConnTracked, 1 * kSec);
  }
  EXPECT_EQ(mgr.Flush(), 50u);
  EXPECT_EQ(mgr.GetState()["entries"], 0);
  EXPECT_EQ(mgr.Flush(), 0u);
}

// ============================================================
// IPv6 flows: `conntrack6`, swept by the same rule
// ============================================================

class Conntrack6GcTest : public ::testing::Test {
 protected:
  void SetUp() override {
    fd6 = bpf_map_create(BPF_MAP_TYPE_HASH, "conntrack6",
                         sizeof(ConnKey6), sizeof(ConnValue), 1024,
                         nullptr);
    if (fd6 < 0) {
      GTEST_SKIP() << "bpf_map_create failed (needs CAP_BPF)";
    }
    mgr.map6_fd = fd6;
    mgr.enabled = true;
    // The one timeout these cases were written against, and the
    // short one for a closed flow.
    for (const auto kind : kConnKinds) mgr.timeouts.Set(kind, 300);
    mgr.timeouts.tcp_closed = 10;
  }

  void TearDown() override {
    if (fd6 >= 0) close(fd6);
  }

  auto Insert(uint16_t port, uint8_t state, uint64_t last_seen_ns)
      -> ConnKey6 {
    ConnKey6 k{};
    // fd00::1 -> fd00::2, as the 16 bytes on the wire.
    reinterpret_cast<uint8_t*>(k.src_addr)[0] = 0xfd;
    reinterpret_cast<uint8_t*>(k.src_addr)[15] = 1;
    reinterpret_cast<uint8_t*>(k.dst_addr)[0] = 0xfd;
    reinterpret_cast<uint8_t*>(k.dst_addr)[15] = 2;
    k.src_port = port;
    k.dst_port = 80;
    k.proto = 6;
    ConnValue v{};
    v.last_seen_ns = last_seen_ns;
    v.packets = 1;
    v.state = state;
    EXPECT_EQ(bpf_map_update_elem(fd6, &k, &v, 0), 0);
    return k;
  }

  auto Exists(const ConnKey6& k) -> bool {
    ConnValue v{};
    return bpf_map_lookup_elem(fd6, &k, &v) == 0;
  }

  int fd6 = -1;
  ConntrackMgr mgr;
};

TEST_F(Conntrack6GcTest, AnIpv6OnlyMapIsSweptWithNoIpv4Map) {
  // A map6 without a map is still collected: nothing in the GC may
  // hinge on the IPv4 fd alone, or IPv6 entries fill the table.
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto idle = Insert(2000, 0, 1 * kSec);
  auto live = Insert(2001, 0, 390 * kSec);
  EXPECT_EQ(mgr.RunGc(400 * kSec), 1u);
  EXPECT_FALSE(Exists(idle));
  EXPECT_TRUE(Exists(live));
  EXPECT_EQ(mgr.total_evicted, 1u);
}

TEST_F(Conntrack6GcTest, ClosedIpv6FlowsGoEarlyAndAreCounted) {
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto closed = Insert(2002, kConnTracked | kConnFinBoth, 1 * kSec);
  auto reset = Insert(2003, kConnTracked | kConnReset, 1 * kSec);
  auto open_conn = Insert(2004, kConnTracked, 1 * kSec);
  EXPECT_EQ(mgr.RunGc(61 * kSec), 2u);
  EXPECT_FALSE(Exists(closed));
  EXPECT_FALSE(Exists(reset));
  EXPECT_TRUE(Exists(open_conn));
  EXPECT_EQ(mgr.last_closed, 2u);
}

TEST_F(Conntrack6GcTest, BothFamiliesAreSweptInOnePass) {
  constexpr uint64_t kSec = 1'000'000'000ULL;
  int fd4 = bpf_map_create(BPF_MAP_TYPE_HASH, "conntrack", sizeof(ConnKey),
                           sizeof(ConnValue), 1024, nullptr);
  ASSERT_GE(fd4, 0);
  mgr.map_fd = fd4;
  ConnKey k4{};
  k4.src_addr = 0x0a000001;
  k4.dst_addr = 0x0a000002;
  k4.src_port = 3000;
  k4.dst_port = 80;
  k4.proto = 6;
  ConnValue v4{};
  v4.last_seen_ns = 1 * kSec;
  ASSERT_EQ(bpf_map_update_elem(fd4, &k4, &v4, 0), 0);
  auto k6 = Insert(2005, 0, 1 * kSec);
  EXPECT_EQ(mgr.GetState()["entries"].get<uint32_t>(), 1u);
  EXPECT_EQ(mgr.GetState()["entries6"].get<uint32_t>(), 1u);
  EXPECT_EQ(mgr.RunGc(400 * kSec), 2u);
  EXPECT_FALSE(Exists(k6));
  ConnValue out{};
  EXPECT_NE(bpf_map_lookup_elem(fd4, &k4, &out), 0);
  close(fd4);
}

}  // namespace f
