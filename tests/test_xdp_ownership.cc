/// @file test_xdp_ownership.cc
/// @brief Taking fd's XDP program off a port, and knowing its leftover
///     again (f/xdp_ownership.h).
///
/// The kernel here is a fake that keeps the one rule the stop got
/// wrong: a detach of a slot that does not hold the program succeeds
/// and changes nothing. The real kernel's half is proved on the KVM
/// guest (deploy/image/console_vm_scenarios.py leftover).

#include <gtest/gtest.h>

#include <linux/if_link.h>

#include <cerrno>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "f/xdp_ownership.h"

namespace {

using f::XdpDetachOutcome;

// One port's slots, and the kernel's answer to a detach: a slot that
// runs the expected program is emptied, any other detach is a success
// that does nothing.
class FakePorts : public f::XdpPortKernel {
 public:
  std::map<int, f::XdpPortSlots> ports;
  // Which program each open descriptor is.
  std::map<int, uint32_t> fd_ids;
  // What Detach was asked: (ifindex, mode, expected_fd).
  std::vector<std::tuple<int, uint32_t, int>> detaches;
  // Returned by Detach instead of acting, when set.
  int fail_with = 0;
  // A kernel that takes the detach and does nothing at all.
  bool ignore = false;

  auto Slots(int ifindex) -> f::XdpPortSlots override {
    return ports[ifindex];
  }

  auto Detach(int ifindex, uint32_t mode, int expected_fd) -> int override {
    detaches.emplace_back(ifindex, mode, expected_fd);
    if (fail_with != 0) return fail_with;
    if (ignore) return 0;
    auto& s = ports[ifindex];
    // No mode flag is the native slot, as the kernel has it for a
    // driver with native XDP.
    uint32_t* slot = &s.drv_id;
    if (mode == XDP_FLAGS_SKB_MODE) slot = &s.skb_id;
    if (mode == XDP_FLAGS_HW_MODE) slot = &s.hw_id;
    auto it = fd_ids.find(expected_fd);
    if (it != fd_ids.end() && *slot != it->second) return -EEXIST;
    *slot = 0;
    return 0;
  }
};

// What the stop did before: no mode flag, on a driver with native XDP.
// The kernel answers 0 and the generic program stays.
TEST(DetachOwnXdp, TheOldDetachWithoutAModeLeftAGenericProgram) {
  FakePorts k;
  k.ports[3].skb_id = 42;
  EXPECT_EQ(k.Detach(3, 0, -1), 0);
  EXPECT_EQ(k.ports[3].skb_id, 42u);
}

TEST(DetachOwnXdp, AGenericProgramComesOffTheGenericSlot) {
  FakePorts k;
  k.ports[3].skb_id = 42;
  k.fd_ids[7] = 42;
  const auto r = f::DetachOwnXdp(k, 3, 42, 7);
  EXPECT_EQ(r.outcome, XdpDetachOutcome::kDetached);
  ASSERT_EQ(k.detaches.size(), 1u);
  EXPECT_EQ(std::get<1>(k.detaches[0]),
            static_cast<uint32_t>(XDP_FLAGS_SKB_MODE));
  // Only if it is still fd's program.
  EXPECT_EQ(std::get<2>(k.detaches[0]), 7);
  EXPECT_FALSE(k.ports[3].Any());
  EXPECT_TRUE(f::MayForgetAttachedXdp(r.outcome));
}

TEST(DetachOwnXdp, ANativeProgramComesOffTheNativeSlot) {
  FakePorts k;
  k.ports[2].drv_id = 40;
  k.fd_ids[5] = 40;
  const auto r = f::DetachOwnXdp(k, 2, 40, 5);
  EXPECT_EQ(r.outcome, XdpDetachOutcome::kDetached);
  EXPECT_EQ(std::get<1>(k.detaches.at(0)),
            static_cast<uint32_t>(XDP_FLAGS_DRV_MODE));
}

// The incident: the kernel says yes and the program is still there.
// The record must stay, or the next fd cannot name what it finds.
TEST(DetachOwnXdp, ADetachThatChangedNothingIsAFailureAndKeepsTheRecord) {
  FakePorts k;
  k.ports[3].skb_id = 42;
  k.ignore = true;
  const auto r = f::DetachOwnXdp(k, 3, 42, 7);
  EXPECT_EQ(r.outcome, XdpDetachOutcome::kFailed);
  EXPECT_NE(r.detail.find("still attached"), std::string::npos) << r.detail;
  EXPECT_NE(r.detail.find("generic"), std::string::npos) << r.detail;
  EXPECT_FALSE(f::MayForgetAttachedXdp(r.outcome));
}

TEST(DetachOwnXdp, AnErrorFromTheKernelKeepsTheRecord) {
  FakePorts k;
  k.ports[3].skb_id = 42;
  k.fail_with = -EBUSY;
  const auto r = f::DetachOwnXdp(k, 3, 42, 7);
  EXPECT_EQ(r.outcome, XdpDetachOutcome::kFailed);
  EXPECT_NE(r.detail.find("failed"), std::string::npos) << r.detail;
  EXPECT_FALSE(f::MayForgetAttachedXdp(r.outcome));
}

TEST(DetachOwnXdp, ABarePortHasNothingToDetach) {
  FakePorts k;
  const auto r = f::DetachOwnXdp(k, 3, 42, 7);
  EXPECT_EQ(r.outcome, XdpDetachOutcome::kAlreadyGone);
  EXPECT_TRUE(k.detaches.empty());
  EXPECT_TRUE(f::MayForgetAttachedXdp(r.outcome));
}

TEST(DetachOwnXdp, SomebodyElsesProgramIsNotTouched) {
  FakePorts k;
  k.ports[3].skb_id = 99;
  const auto r = f::DetachOwnXdp(k, 3, 42, 7);
  EXPECT_EQ(r.outcome, XdpDetachOutcome::kNotOurs);
  EXPECT_TRUE(k.detaches.empty());
  EXPECT_NE(r.detail.find("99"), std::string::npos) << r.detail;
  EXPECT_EQ(k.ports[3].skb_id, 99u);
}

// fd could not read its own program's id: the slot in use is tried,
// and the kernel's REPLACE check keeps it from taking anyone else's.
TEST(DetachOwnXdp, WithoutItsOwnIdTheSlotInUseIsTriedWithTheExpectedFd) {
  FakePorts k;
  k.ports[3].skb_id = 42;
  k.fd_ids[7] = 42;
  EXPECT_EQ(f::DetachOwnXdp(k, 3, 0, 7).outcome,
            XdpDetachOutcome::kDetached);
  FakePorts other;
  other.ports[3].skb_id = 99;
  other.fd_ids[7] = 42;
  EXPECT_EQ(f::DetachOwnXdp(other, 3, 0, 7).outcome,
            XdpDetachOutcome::kFailed);
  EXPECT_EQ(other.ports[3].skb_id, 99u);
}

TEST(XdpOffCommand, NamesTheSlotTheProgramRunsIn) {
  EXPECT_EQ(f::XdpOffCommand("enp0s3", XDP_FLAGS_SKB_MODE),
            "ip link set dev enp0s3 xdpgeneric off");
  EXPECT_EQ(f::XdpOffCommand("enp0s2", XDP_FLAGS_DRV_MODE),
            "ip link set dev enp0s2 xdpdrv off");
  EXPECT_EQ(f::XdpOffCommand("eth0", XDP_FLAGS_HW_MODE),
            "ip link set dev eth0 xdpoffload off");
  EXPECT_EQ(f::XdpOffCommand("eth0", 0), "ip link set dev eth0 xdp off");
}

auto Leftover(std::string name, std::vector<uint32_t> maps) -> f::XdpLeftover {
  f::XdpLeftover l;
  l.ifindex = 3;
  l.ifname = "enp0s3";
  l.prog_id = 3118;
  l.name = std::move(name);
  l.map_ids = std::move(maps);
  return l;
}

TEST(LeftoverRefusal, FwlsNameAndFdsPinnedMapsMakeItFds) {
  const std::set<uint32_t> pinned = {10, 11, 12};
  EXPECT_EQ(f::LeftoverRefusal(Leftover("fwl_prog", {5, 11}), pinned), "");
  EXPECT_EQ(f::LeftoverRefusal(Leftover("fwl_stage_0", {12}), pinned), "");
}

TEST(LeftoverRefusal, TheNameAloneIsNotEnough) {
  const std::set<uint32_t> pinned = {10, 11};
  const auto why = f::LeftoverRefusal(Leftover("fwl_prog", {5, 6}), pinned);
  EXPECT_NE(why.find("none of the maps"), std::string::npos) << why;
  EXPECT_NE(f::LeftoverRefusal(Leftover("fwl_prog", {}), pinned), "");
  EXPECT_NE(f::LeftoverRefusal(Leftover("fwl_prog", {10}), {}), "");
}

TEST(LeftoverRefusal, AnotherNameIsSomebodyElses) {
  const auto why =
      f::LeftoverRefusal(Leftover("cil_from_netdev", {10}), {10});
  EXPECT_NE(why.find("cil_from_netdev"), std::string::npos) << why;
}

TEST(LeftoverRefusal, ARecordedProgramNeedsNothing) {
  auto l = Leftover("fwl_prog", {10});
  l.recorded = true;
  EXPECT_NE(f::LeftoverRefusal(l, {10}), "");
  l = Leftover("fwl_prog", {10});
  l.prog_id = 0;
  EXPECT_NE(f::LeftoverRefusal(l, {10}), "");
}

TEST(FdinfoMapId, ReadsTheMapIdOfAMap) {
  EXPECT_EQ(f::FdinfoMapId("pos:\t0\nflags:\t02000002\nmnt_id:\t15\n"
                           "ino:\t1057\nmap_type:\t1\nkey_size:\t4\n"
                           "map_id:\t118\nfrozen:\t0\n"),
            118u);
  EXPECT_EQ(f::FdinfoMapId("map_id: 7"), 7u);
}

TEST(FdinfoMapId, AProgramOrAnythingElseHasNone) {
  EXPECT_EQ(f::FdinfoMapId("pos:\t0\nprog_type:\t6\nprog_id:\t3118\n"), 0u);
  EXPECT_EQ(f::FdinfoMapId(""), 0u);
  EXPECT_EQ(f::FdinfoMapId("map_id:\tnope\n"), 0u);
}

TEST(PinnedMapIds, AMissingPinRootHasNone) {
  EXPECT_TRUE(f::PinnedMapIds("/nonexistent/f/pin/root").empty());
}

}  // namespace
