/// @file test_l7_local.cc
/// @brief The box's own addresses, kept for the Layer 7 park
///        (f/l7_local.h).

#include <gtest/gtest.h>

#include <arpa/inet.h>

#include <cerrno>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "f/l7_abi.h"
#include "f/l7_local.h"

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

}  // namespace
}  // namespace f
