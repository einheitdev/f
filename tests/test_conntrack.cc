/// @file test_conntrack.cc
/// @brief Unit tests for ConntrackMgr GC logic.

#include "f/conntrack_mgr.h"

#include <gtest/gtest.h>

#include <bpf/bpf.h>
#include <unistd.h>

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

TEST(ConntrackGcTest, ZeroTimeoutReturnsZero) {
  ConntrackMgr mgr;
  mgr.enabled = true;
  mgr.map_fd = 42;
  mgr.timeout_s = 0;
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
  mgr.timeout_s = 120;
  mgr.gc_interval_s = 15;
  mgr.total_evicted = 42;
  auto state = mgr.GetState();
  EXPECT_EQ(state["gc_interval_s"], 15);
  EXPECT_EQ(state["total_evicted"], 42);
}

TEST(ConntrackGcTest, SetStateUpdatesGcInterval) {
  ConntrackMgr mgr;
  nlohmann::json j = {{"gc_interval_s", 60}};
  EXPECT_TRUE(mgr.SetState(j));
  EXPECT_EQ(mgr.gc_interval_s, 60);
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
    mgr.timeout_s = 300;
    mgr.closed_timeout_s = 10;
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

TEST_F(ConntrackTeardownTest, TheIdleTimeoutStillAppliesToOpenFlows) {
  constexpr uint64_t kSec = 1'000'000'000ULL;
  auto old_conn = Insert(1007, kConnTracked, 1 * kSec);
  EXPECT_EQ(mgr.RunGc(400 * kSec), 1u);
  EXPECT_FALSE(Exists(old_conn));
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
    mgr.timeout_s = 300;
    mgr.closed_timeout_s = 10;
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
