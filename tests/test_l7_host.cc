/// @file test_l7_host.cc
/// @brief fwd's half of f-l7 (f/l7_host.h): what a handoff says for a
/// loaded bundle, and the handoff socket with a client connected.

#include "f/l7_host.h"

#include <gtest/gtest.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include "f/l7/handoff.h"
#include "f/l7/report.h"
#include "f/l7_abi.h"

namespace f {
namespace {

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

auto Reader(std::map<std::string, std::string> files) -> L7FileReader {
  return [files = std::move(files)](
             const std::string& path) -> std::optional<std::string> {
    auto it = files.find(path);
    if (it == files.end()) {
      return std::nullopt;
    }
    return it->second;
  };
}

constexpr char kRuleset[] = R"({"tables": {
  "0": {"name": "a", "kind": "fqdn", "source": "/t/a.txt"},
  "1": {"name": "b", "kind": "port", "source": "/t/b.txt"}}})";

TEST(L7OfferTest, ABundleThatHoldsNothingOffersNothing) {
  ZoneBundleHandles bundle;
  EXPECT_TRUE(L7OfferDocument(bundle, "/b", 1, Reader({})).is_null());
}

TEST(L7OfferTest, TheRulesetTheTablesAndTheMark) {
  ZoneBundleHandles bundle;
  bundle.l7_manifest = {{"abi", 1}, {"zones", {{"lan", {{"zone_id", 7}}}}}};
  auto doc = L7OfferDocument(
      bundle, "/b", 0x10000000,
      Reader({{"/b/l7.json", kRuleset}, {"/t/a.txt", "*.x.example = 1\n"}}));
  ASSERT_TRUE(doc.is_object());
  EXPECT_EQ(doc["ruleset"], kRuleset);
  EXPECT_EQ(doc["mark"], 0x10000000);
  EXPECT_EQ(doc["abi"], l7::kEventVersion);
  EXPECT_EQ(doc["zones"]["lan"]["zone_id"], 7);
  // The table that could be read; the one that could not is left for
  // f-l7 to refuse (or take as empty, if writable).
  EXPECT_EQ(doc["tables"].size(), 1U);
  EXPECT_EQ(doc["tables"]["/t/a.txt"], "*.x.example = 1\n");
}

TEST(L7OfferTest, NoRulesetNoOffer) {
  ZoneBundleHandles bundle;
  bundle.l7_manifest = {{"abi", 1}};
  EXPECT_TRUE(L7OfferDocument(bundle, "/b", 1, Reader({})).is_null());
}

TEST(L7HostTest, OffDoesNothing) {
  L7Host host;
  ASSERT_TRUE(host.Start({}).has_value());
  EXPECT_FALSE(host.Enabled());
  EXPECT_EQ(host.ListenFd(), -1);
  ZoneBundleHandles bundle;
  host.Offer(bundle, "/b");
  EXPECT_FALSE(host.Status()["offering"]);
}

auto Connect(const std::string& path) -> int {
  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

// Root only: the raw sockets need CAP_NET_RAW.
TEST(L7HostTest, AClientIsHandedTheParkAndSendsDropsBack) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("f-l7-host-" + std::to_string(::getpid()));
  std::filesystem::create_directories(dir);
  const auto sock = (dir / "l7.sock").string();
  L7Host host;
  L7Settings s;
  s.enabled = true;
  s.mark = 0x10000000;
  s.socket = sock;
  auto started = host.Start(s);
  if (!started) {
    std::filesystem::remove_all(dir);
    GTEST_SKIP() << started.error();
  }
  // The bundle's maps stand in as pipes: the handoff only passes them.
  std::array<int, 2> p{};
  ASSERT_EQ(::pipe(p.data()), 0);
  ZoneBundleHandles bundle;
  bundle.l7_manifest = {{"abi", 1}, {"zones", nlohmann::json::object()}};
  bundle.l7_ring_fds = {p[0], p[0], p[0], p[0]};
  bundle.conntrack_fd = p[0];
  int client = Connect(sock);
  ASSERT_GE(client, 0);
  host.OnListen();
  ASSERT_GE(host.PeerFd(), 0);
  // No ruleset file: nothing is offered yet.
  host.Offer(bundle, dir.string());
  EXPECT_FALSE(host.Status()["offering"]);
  {
    std::ofstream(dir / "l7.json") << R"({"tables": {}})";
  }
  host.Offer(bundle, dir.string());
  auto h = l7::RecvHandoff(client);
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_EQ(h->doc["mark"], 0x10000000);
  EXPECT_GE(h->Fd("fwl_l7_ring3"), 0);
  EXPECT_GE(h->Fd(l7::kFdConntrack), 0);
  EXPECT_EQ(h->Fd(l7::kFdConntrack6), -1);
  EXPECT_GE(h->Fd(l7::kFdRaw4), 0);
  ASSERT_GE(h->Fd(l7::kFdDrops), 0);
  l7::DropNotice n;
  n.zone_id = 7;
  n.block_rule = 2;
  n.wire.family = 4;
  n.name = "x.bad.example";
  auto bytes = l7::EncodeDropNotice(n);
  ASSERT_EQ(::send(h->Fd(l7::kFdDrops), bytes.data(), bytes.size(), 0),
            static_cast<ssize_t>(bytes.size()));
  // The report and a name come the same way, and are not drops.
  auto report = l7::EncodeTagged(
      l7::kReportTag, {{"v", 1}, {"counters", {{"allowed", 3}}}});
  ASSERT_EQ(::send(h->Fd(l7::kFdDrops), report.data(), report.size(), 0),
            static_cast<ssize_t>(report.size()));
  l7::NameNotice named;
  named.key.family = 4;
  named.name = "x.bad.example";
  auto name = l7::EncodeTagged(l7::kNameTag, l7::NameNoticeJson(named));
  ASSERT_EQ(::send(h->Fd(l7::kFdDrops), name.data(), name.size(), 0),
            static_cast<ssize_t>(name.size()));
  std::vector<DropRecord> drops;
  EXPECT_EQ(host.DrainDrops(&drops, 123), 0U);
  ASSERT_TRUE(host.LastReport().has_value());
  EXPECT_EQ(host.LastReport()->at_ns, 123U);
  EXPECT_EQ(host.Names().size(), 1U);
  ASSERT_EQ(drops.size(), 1U);
  EXPECT_EQ(drops[0].name, "x.bad.example");
  EXPECT_EQ(drops[0].rule_index, 2U);
  // f-l7 goes: the peer is dropped, the next connection is handed the
  // same offer.
  h->CloseAll();
  ::close(client);
  host.OnPeer();
  EXPECT_EQ(host.PeerFd(), -1);
  int again = Connect(sock);
  host.OnListen();
  auto h2 = l7::RecvHandoff(again);
  ASSERT_TRUE(h2.has_value()) << h2.error();
  EXPECT_EQ(host.Status()["handoffs"], 2);
  h2->CloseAll();
  ::close(again);
  host.Stop();
  EXPECT_FALSE(std::filesystem::exists(sock));
  ::close(p[0]);
  ::close(p[1]);
  std::filesystem::remove_all(dir);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f
