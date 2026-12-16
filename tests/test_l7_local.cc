/// @file test_l7_local.cc
/// @brief The box's own addresses, kept for the Layer 7 park
///        (f/l7_local.h).

#include <gtest/gtest.h>

#include <arpa/inet.h>

#include <algorithm>
#include <cerrno>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "f/l7_abi.h"
#include "f/l7_local.h"
#include "f/xdp_modes.h"

namespace f {
namespace {

auto V4(const char* text) -> LocalAddress {
  LocalAddress a;
  a.family = 4;
  inet_pton(AF_INET, text, a.bytes.data());
  return a;
}

auto V6(const char* text) -> LocalAddress {
  LocalAddress a;
  a.family = 6;
  inet_pton(AF_INET6, text, a.bytes.data());
  return a;
}

// Two maps by fd (4 and 6) and the kernel's address list, in memory.
struct FakeKernel {
  std::set<LocalAddress> addresses;
  bool readable = true;
  std::map<int, std::set<LocalAddress>> maps;
  int reads = 0;
  int writes = 0;
  int fail_put_errno = 0;

  auto Ops() -> LocalAddressOps {
    return {
        [this](std::set<LocalAddress>* out) {
          if (!readable) return false;
          *out = addresses;
          return true;
        },
        [this](int fd, int /*family*/) {
          ++reads;
          return maps[fd];
        },
        [this](int fd, const LocalAddress& a) {
          if (fail_put_errno != 0) return -fail_put_errno;
          ++writes;
          maps[fd].insert(a);
          return 0;
        },
        [this](int fd, const LocalAddress& a) {
          ++writes;
          maps[fd].erase(a);
          return 0;
        },
    };
  }
};

TEST(L7LocalTest, KeysAreTheAddressBytes) {
  EXPECT_EQ(LocalAddressKey(V4("10.9.8.15")),
            (std::vector<uint8_t>{10, 9, 8, 15}));
  const auto k6 = LocalAddressKey(V6("fd00::15"));
  ASSERT_EQ(k6.size(), 16U);
  EXPECT_EQ(k6.front(), 0xfd);
  EXPECT_EQ(k6.back(), 0x15);
  EXPECT_EQ(LocalAddressText(V6("fd00::15")), "fd00::15");
  EXPECT_EQ(LocalAddressText(V4("10.9.8.15")), "10.9.8.15");
}

TEST(L7LocalTest, TheMapNamesAreTheCompilers) {
  EXPECT_EQ(l7::kLocalMap4, "fwl_l7_local4");
  EXPECT_EQ(l7::kLocalMap6, "fwl_l7_local6");
}

TEST(L7LocalTest, DiffAddsWhatIsMissingAndRemovesWhatIsGone) {
  const auto d = DiffLocalAddresses({V4("10.0.0.1"), V4("10.0.0.2")},
                                    {V4("10.0.0.2"), V6("fd00::1")});
  EXPECT_EQ(d.add, (std::vector<LocalAddress>{V6("fd00::1")}));
  EXPECT_EQ(d.remove, (std::vector<LocalAddress>{V4("10.0.0.1")}));
}

TEST(L7LocalTest, FirstSyncWritesEachFamilyIntoItsMap) {
  FakeKernel k;
  k.addresses = {V4("127.0.0.1"), V4("10.9.8.15"), V6("::1")};
  std::set<LocalAddress> written;
  const auto r = SyncLocalAddresses(4, 6, &written, k.Ops());
  EXPECT_TRUE(r.ok);
  EXPECT_TRUE(r.changed);
  EXPECT_EQ(k.maps[4], (std::set<LocalAddress>{V4("127.0.0.1"),
                                               V4("10.9.8.15")}));
  EXPECT_EQ(k.maps[6], (std::set<LocalAddress>{V6("::1")}));
  EXPECT_EQ(written, k.addresses);
}

TEST(L7LocalTest, AnUnchangedListTouchesNoMap) {
  FakeKernel k;
  k.addresses = {V4("10.9.8.15")};
  std::set<LocalAddress> written;
  SyncLocalAddresses(4, 6, &written, k.Ops());
  const int reads = k.reads;
  const int writes = k.writes;
  const auto r = SyncLocalAddresses(4, 6, &written, k.Ops());
  EXPECT_TRUE(r.ok);
  EXPECT_FALSE(r.changed);
  EXPECT_EQ(k.reads, reads);
  EXPECT_EQ(k.writes, writes);
}

TEST(L7LocalTest, ALostAddressLeavesAndAGainedOneArrives) {
  // A DHCP client on the uplink: the lease changes the address.
  FakeKernel k;
  k.addresses = {V4("10.9.8.15"), V4("192.0.2.10")};
  std::set<LocalAddress> written;
  SyncLocalAddresses(4, 6, &written, k.Ops());
  k.addresses = {V4("10.9.8.15"), V4("192.0.2.77")};
  const auto r = SyncLocalAddresses(4, 6, &written, k.Ops());
  EXPECT_TRUE(r.ok);
  EXPECT_EQ(r.added, (std::vector<LocalAddress>{V4("192.0.2.77")}));
  EXPECT_EQ(r.removed, (std::vector<LocalAddress>{V4("192.0.2.10")}));
  EXPECT_EQ(k.maps[4], k.addresses);
}

TEST(L7LocalTest, AnEarlierFwdsEntryInThePinnedMapIsTakenOut) {
  // A new fwd (nothing written yet) adopts pinned maps that hold an
  // address the box no longer has.
  FakeKernel k;
  k.maps[4] = {V4("10.9.8.15"), V4("198.51.100.1")};
  k.addresses = {V4("10.9.8.15")};
  std::set<LocalAddress> written;
  const auto r = SyncLocalAddresses(4, 6, &written, k.Ops());
  EXPECT_TRUE(r.ok);
  EXPECT_TRUE(r.added.empty());
  EXPECT_EQ(r.removed, (std::vector<LocalAddress>{V4("198.51.100.1")}));
  EXPECT_EQ(k.maps[4], k.addresses);
}

TEST(L7LocalTest, NoMapsNothingToDo) {
  FakeKernel k;
  k.addresses = {V4("10.9.8.15")};
  std::set<LocalAddress> written;
  const auto r = SyncLocalAddresses(-1, -1, &written, k.Ops());
  EXPECT_TRUE(r.ok);
  EXPECT_FALSE(r.changed);
  EXPECT_TRUE(written.empty());
  EXPECT_EQ(k.writes, 0);
}

TEST(L7LocalTest, AFailedWriteIsTriedAgain) {
  FakeKernel k;
  k.addresses = {V4("10.9.8.15")};
  k.fail_put_errno = E2BIG;
  std::set<LocalAddress> written;
  auto r = SyncLocalAddresses(4, 6, &written, k.Ops());
  EXPECT_FALSE(r.ok);
  EXPECT_NE(r.error.find("10.9.8.15"), std::string::npos) << r.error;
  EXPECT_TRUE(written.empty());
  k.fail_put_errno = 0;
  r = SyncLocalAddresses(4, 6, &written, k.Ops());
  EXPECT_TRUE(r.ok);
  EXPECT_EQ(k.maps[4], k.addresses);
}

TEST(L7LocalTest, AnUnreadableAddressListChangesNothing) {
  FakeKernel k;
  k.readable = false;
  k.maps[4] = {V4("10.9.8.15")};
  std::set<LocalAddress> written;
  const auto r = SyncLocalAddresses(4, 6, &written, k.Ops());
  EXPECT_FALSE(r.ok);
  EXPECT_EQ(k.maps[4].size(), 1U);
}

TEST(L7LocalTest, TheKernelsListIsRead) {
  // What it holds depends on the namespace the test runs in (a fresh
  // one's lo is down and has no address); that it can be read does not.
  std::set<LocalAddress> got;
  EXPECT_TRUE(KernelLocalAddressOps().read_addresses(&got));
  for (const auto& a : got) EXPECT_TRUE(a.family == 4 || a.family == 6);
}

// The zone ports' map, in memory.
struct FakeInject {
  std::map<uint32_t, uint8_t> map;
  int fail_put = 0;
  int puts = 0;
  int erases = 0;

  auto Ops() -> InjectPortOps {
    return {.read_map = [this](int) { return map; },
            .put =
                [this](int, uint32_t idx, uint8_t mode) {
                  ++puts;
                  if (fail_put == static_cast<int>(idx)) return -EPERM;
                  map[idx] = mode;
                  return 0;
                },
            .erase =
                [this](int, uint32_t idx) {
                  ++erases;
                  map.erase(idx);
                  return 0;
                }};
  }
};

constexpr uint8_t kN = l7::kInjectNative;
constexpr uint8_t kG = l7::kInjectGeneric;

TEST(L7InjectTest, TheMapIsTheCompilers) {
  EXPECT_EQ(l7::kInjectMap, "fwl_l7_inject");
  EXPECT_EQ(l7::kInjectMax, 1024U);
  EXPECT_EQ(l7::kHopIngress, 0x80000000U);
  EXPECT_EQ(l7::kInjectNative, 1);
  EXPECT_EQ(l7::kInjectGeneric, 2);
  EXPECT_EQ(l7::kSealMap, "fwl_l7_seal");
  EXPECT_EQ(l7::kSealSize, 16U);
}

TEST(L7InjectTest, TheZonePortsAreWrittenWithTheirModesAndNoOther) {
  FakeInject k;
  // An earlier load's port, gone.
  k.map = {{9, kN}};
  EXPECT_EQ(SyncInjectPorts(3, {{2, kN}, {4, kG}}, k.Ops()), "");
  EXPECT_EQ(k.map, (std::map<uint32_t, uint8_t>{{2, kN}, {4, kG}}));
  EXPECT_EQ(k.erases, 1);
  // The same again touches nothing.
  EXPECT_EQ(SyncInjectPorts(3, {{2, kN}, {4, kG}}, k.Ops()), "");
  EXPECT_EQ(k.puts, 2);
  EXPECT_EQ(k.erases, 1);
}

TEST(L7InjectTest, APortThatChangedModeIsWrittenAgain) {
  FakeInject k;
  k.map = {{2, kN}, {4, kG}};
  EXPECT_EQ(SyncInjectPorts(3, {{2, kG}, {4, kN}}, k.Ops()), "");
  EXPECT_EQ(k.map, (std::map<uint32_t, uint8_t>{{2, kG}, {4, kN}}));
  EXPECT_EQ(k.puts, 2);
  EXPECT_EQ(k.erases, 0);
}

TEST(L7InjectTest, NoMapNothingToDo) {
  FakeInject k;
  EXPECT_EQ(SyncInjectPorts(-1, {{2, kN}}, k.Ops()), "");
  EXPECT_EQ(k.puts, 0);
}

TEST(L7InjectTest, AFailedWriteIsSaidAndTheRestWritten) {
  FakeInject k;
  k.fail_put = 2;
  k.map = {{7, kN}};
  auto err = SyncInjectPorts(3, {{2, kN}, {4, kG}}, k.Ops());
  EXPECT_NE(err.find("port 2"), std::string::npos) << err;
  EXPECT_EQ(k.map, (std::map<uint32_t, uint8_t>{{4, kG}}));
}

TEST(L7InjectTest, APortWhoseXdpCameOffIsTakenOut) {
  FakeInject k;
  k.map = {{2, kN}, {4, kG}, {5, kG}};
  EXPECT_EQ(ForgetInjectPorts(3, {4, 5, 9}, k.Ops()), "");
  EXPECT_EQ(k.map, (std::map<uint32_t, uint8_t>{{2, kN}}));
  // No map, or no port: nothing to do.
  EXPECT_EQ(ForgetInjectPorts(-1, {2}, k.Ops()), "");
  EXPECT_EQ(ForgetInjectPorts(3, {}, k.Ops()), "");
  EXPECT_EQ(k.map, (std::map<uint32_t, uint8_t>{{2, kN}}));
}

TEST(L7InjectTest, ADeletedLinkIsTakenOutAndANewOneIsNot) {
  FakeInject k;
  k.map = {{2, kN}, {4, kG}, {5, kG}};
  LinkDrain d;
  d.events = {LinkEvent{4, "lan1", true}, LinkEvent{7, "lan9", false},
              LinkEvent{9, "", true}};
  EXPECT_EQ(ForgetDeletedInjectPorts(3, d, {}, k.Ops()), "");
  EXPECT_EQ(k.map, (std::map<uint32_t, uint8_t>{{2, kN}, {5, kG}}));
  // The kernel gave ifindex 4 to a new link: it is no port of ours
  // until a load writes it.
  d.events = {LinkEvent{4, "veth0", false}};
  EXPECT_EQ(ForgetDeletedInjectPorts(3, d, {}, k.Ops()), "");
  EXPECT_FALSE(k.map.contains(4));
  // No map: nothing to do.
  d.events = {LinkEvent{2, "lan0", true}};
  EXPECT_EQ(ForgetDeletedInjectPorts(-1, d, {}, k.Ops()), "");
  EXPECT_EQ(k.erases, 2);
}

TEST(L7InjectTest, LostEventsTakeOutEveryPortThatIsNoMore) {
  FakeInject k;
  k.map = {{2, kN}, {4, kG}, {5, kG}};
  LinkDrain d;
  d.overflowed = true;
  EXPECT_EQ(ForgetDeletedInjectPorts(3, d, {1, 2, 5, 8}, k.Ops()), "");
  EXPECT_EQ(k.map, (std::map<uint32_t, uint8_t>{{2, kN}, {5, kG}}));
  // Not knowing what is there takes nothing out but what was seen.
  d.events = {LinkEvent{5, "lan2", true}};
  EXPECT_EQ(ForgetDeletedInjectPorts(3, d, {}, k.Ops()), "");
  EXPECT_EQ(k.map, (std::map<uint32_t, uint8_t>{{2, kN}}));
}

TEST(L7InjectTest, EveryZonePortWithItsMode) {
  std::vector<XdpPortReport> ports(4);
  ports[0].ifindex = 2;
  ports[1].ifindex = 3;
  ports[1].generic = true;
  ports[2].ifindex = 5;
  // A report without an interface (it went away).
  ports[3].ifindex = 0;
  EXPECT_EQ(InjectPorts(ports),
            (std::map<uint32_t, uint8_t>{{2, kN}, {3, kG}, {5, kN}}));
}

// The seal's two slots, in memory (`slot` the current one), the order
// they were written in, and the random bytes drawn.
struct FakeSeal {
  std::optional<Seal> slot = Seal{};
  Seal previous{};
  std::vector<Seal> draws;
  std::vector<uint32_t> order;
  int writes = 0;
  int fail_write = 0;

  auto Ops() -> InjectSealOps {
    return {.read =
                [this](int, uint32_t s) -> std::optional<Seal> {
                  if (s == l7::kSealPrevious) return previous;
                  return slot;
                },
            .write =
                [this](int, uint32_t s, const Seal& seal) {
                  ++writes;
                  if (fail_write != 0) return fail_write;
                  order.push_back(s);
                  (s == l7::kSealPrevious ? previous : *slot) = seal;
                  return 0;
                },
            .random =
                [this](Seal* out) {
                  if (draws.empty()) return false;
                  *out = draws.front();
                  draws.erase(draws.begin());
                  return true;
                }};
  }
};

auto Bytes(uint8_t first) -> Seal {
  Seal s{};
  for (size_t i = 0; i < s.size(); ++i) {
    s.at(i) = static_cast<uint8_t>(first + i);
  }
  return s;
}

TEST(L7SealTest, AnEmptySlotGetsRandomBytes) {
  FakeSeal k;
  k.draws = {Bytes(0xA0)};
  EXPECT_EQ(EnsureInjectSeal(3, k.Ops()), "");
  EXPECT_EQ(k.slot, Bytes(0xA0));
  EXPECT_EQ(k.writes, 1);
}

TEST(L7SealTest, ASealThereIsKept) {
  // A frame the guard sealed with it may be on its way.
  FakeSeal k;
  k.slot = Bytes(0x10);
  k.draws = {Bytes(0xA0)};
  EXPECT_EQ(EnsureInjectSeal(3, k.Ops()), "");
  EXPECT_EQ(k.slot, Bytes(0x10));
  EXPECT_EQ(k.writes, 0);
}

TEST(L7SealTest, AllZeroIsNoSealAndIsDrawnAgain) {
  FakeSeal k;
  k.draws = {Seal{}, Bytes(0x30)};
  EXPECT_EQ(EnsureInjectSeal(3, k.Ops()), "");
  EXPECT_EQ(k.slot, Bytes(0x30));
}

TEST(L7SealTest, WhatFailsIsSaidAndNothingWritten) {
  FakeSeal k;
  EXPECT_EQ(EnsureInjectSeal(3, k.Ops()), "no random bytes");
  EXPECT_EQ(k.writes, 0);
  k.slot.reset();
  EXPECT_EQ(EnsureInjectSeal(3, k.Ops()), "the map cannot be read");
  FakeSeal w;
  w.draws = {Bytes(1)};
  w.fail_write = -EPERM;
  EXPECT_NE(EnsureInjectSeal(3, w.Ops()).find("writing it failed"),
            std::string::npos);
  EXPECT_EQ(w.slot, Seal{});
}

TEST(L7SealTest, NoMapNothingToDo) {
  FakeSeal k;
  k.draws = {Bytes(1)};
  EXPECT_EQ(EnsureInjectSeal(-1, k.Ops()), "");
  EXPECT_EQ(k.writes, 0);
}

TEST(L7SealTest, ARotationKeepsTheOneInUseThenWritesTheNew) {
  FakeSeal k;
  k.slot = Bytes(0x10);
  k.draws = {Bytes(0xA0)};
  EXPECT_EQ(RotateInjectSeal(3, k.Ops()), "");
  EXPECT_EQ(k.slot, Bytes(0xA0));
  EXPECT_EQ(k.previous, Bytes(0x10));
  // The previous slot before the current one: a frame the guard seals
  // with the new one meets a zone that takes it, and one it sealed
  // with the old one too.
  EXPECT_EQ(k.order, (std::vector<uint32_t>{l7::kSealPrevious,
                                            l7::kSealCurrent}));
  EXPECT_EQ(ClearPreviousSeal(3, k.Ops()), "");
  EXPECT_EQ(k.previous, Seal{});
  EXPECT_EQ(k.slot, Bytes(0xA0));
}

TEST(L7SealTest, ARotationWithNoSealWritesOnlyTheNew) {
  FakeSeal k;
  k.draws = {Seal{}, Bytes(0x40)};
  EXPECT_EQ(RotateInjectSeal(3, k.Ops()), "");
  EXPECT_EQ(k.slot, Bytes(0x40));
  EXPECT_EQ(k.order, std::vector<uint32_t>{l7::kSealCurrent});
}

TEST(L7SealTest, ARotationThatFailsSaysSo) {
  FakeSeal k;
  k.slot = Bytes(0x10);
  EXPECT_EQ(RotateInjectSeal(3, k.Ops()), "no random bytes");
  EXPECT_EQ(k.writes, 0);
  k.draws = {Bytes(0xA0)};
  k.fail_write = -EPERM;
  EXPECT_NE(RotateInjectSeal(3, k.Ops()).find("keeping the previous"),
            std::string::npos);
  EXPECT_EQ(k.slot, Bytes(0x10));
  EXPECT_NE(ClearPreviousSeal(3, k.Ops()).find("clearing"),
            std::string::npos);
  k.slot.reset();
  EXPECT_EQ(RotateInjectSeal(3, k.Ops()), "the map cannot be read");
  EXPECT_EQ(RotateInjectSeal(-1, k.Ops()), "");
  EXPECT_EQ(ClearPreviousSeal(-1, k.Ops()), "");
}

constexpr uint64_t kSec = 1'000'000'000ULL;

TEST(L7SealTest, ANewSealAtStartAndEveryTenMinutesTheOldOneForTwoSeconds) {
  EXPECT_EQ(SealRotation::kEveryNs, 600 * kSec);
  EXPECT_EQ(SealRotation::kGraceNs, 2 * kSec);
  FakeSeal k;
  k.slot = Bytes(0x10);
  k.draws = {Bytes(0x20), Bytes(0x30)};
  SealRotation r;
  // No map yet (a bundle without a park): nothing, and not yet started.
  EXPECT_EQ(r.Tick(-1, 5 * kSec, k.Ops()), "");
  EXPECT_FALSE(r.DrawnAt().has_value());
  // The first turn with the map draws, whatever fwd found there.
  const uint64_t t0 = 7 * kSec;
  EXPECT_EQ(r.Tick(3, t0, k.Ops()), "");
  EXPECT_EQ(k.slot, Bytes(0x20));
  EXPECT_EQ(k.previous, Bytes(0x10));
  EXPECT_TRUE(r.KeepingPrevious());
  // Within the grace the old one still counts.
  EXPECT_EQ(r.Tick(3, t0 + SealRotation::kGraceNs - 1, k.Ops()), "");
  EXPECT_EQ(k.previous, Bytes(0x10));
  EXPECT_EQ(r.Tick(3, t0 + SealRotation::kGraceNs, k.Ops()), "");
  EXPECT_EQ(k.previous, Seal{});
  EXPECT_FALSE(r.KeepingPrevious());
  // Nothing more until ten minutes from the draw.
  const int writes = k.writes;
  EXPECT_EQ(r.Tick(3, t0 + SealRotation::kEveryNs - 1, k.Ops()), "");
  EXPECT_EQ(k.writes, writes);
  EXPECT_EQ(r.Tick(3, t0 + SealRotation::kEveryNs, k.Ops()), "");
  EXPECT_EQ(k.slot, Bytes(0x30));
  EXPECT_EQ(k.previous, Bytes(0x20));
  EXPECT_EQ(r.DrawnAt(), t0 + SealRotation::kEveryNs);
}

TEST(L7SealTest, AFailedDrawIsNotTriedEveryTurn) {
  FakeSeal k;
  k.slot = Bytes(0x10);
  SealRotation r;
  EXPECT_EQ(r.Tick(3, kSec, k.Ops()), "no random bytes");
  // Its previous slot is cleared in time all the same, and the next
  // draw waits for its time.
  EXPECT_EQ(r.Tick(3, kSec + 1, k.Ops()), "");
  EXPECT_EQ(r.Tick(3, kSec + SealRotation::kGraceNs, k.Ops()), "");
  EXPECT_EQ(k.previous, Seal{});
  k.draws = {Bytes(0x50)};
  EXPECT_EQ(r.Tick(3, 3 * kSec, k.Ops()), "");
  EXPECT_EQ(k.slot, Bytes(0x10));
}

TEST(L7SealTest, TheKernelsRandomBytesAreNotZero) {
  Seal s{};
  ASSERT_TRUE(KernelInjectSealOps().random(&s));
  EXPECT_FALSE(std::ranges::all_of(s, [](uint8_t b) { return b == 0; }));
}

}  // namespace
}  // namespace f
