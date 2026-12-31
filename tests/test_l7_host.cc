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
#include <set>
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

TEST(L7OfferTest, ARulesetOfferedAheadOfAReload) {
  auto doc = L7RulesetOffer(
      "/b",
      Reader({{"/b/l7.json", kRuleset}, {"/t/b.txt", "443\n"}}));
  ASSERT_TRUE(doc.is_object());
  EXPECT_TRUE(l7::IsRulesetOffer(doc));
  EXPECT_EQ(doc["bundle"], "/b");
  EXPECT_EQ(doc["ruleset"], kRuleset);
  EXPECT_EQ(doc["tables"].size(), 1U);
  EXPECT_EQ(doc["tables"]["/t/b.txt"], "443\n");
  // No descriptors and no mark: it changes nothing but what f-l7 keeps.
  EXPECT_FALSE(doc.contains("mark"));
  EXPECT_TRUE(L7RulesetOffer("/b", Reader({})).is_null());
}

TEST(L7TablesTest, TheTablesARulesetReads) {
  auto names = L7TableNamesOf(nlohmann::json::parse(kRuleset));
  EXPECT_EQ(names, (std::set<std::string>{"a", "b"}));
  EXPECT_TRUE(L7TableNamesOf(nlohmann::json::object()).empty());
  EXPECT_TRUE(L7TableNamesOf(nullptr).empty());
}

// After a runtime write: the tables whose files changed go to f-l7,
// and into the offer the next f-l7 to connect is handed.
TEST(L7TablesTest, AnUpdateCarriesTheTablesThatChanged) {
  ZoneBundleHandles bundle;
  bundle.l7_manifest = {{"abi", 1}};
  std::map<std::string, std::string> files = {
      {"/b/l7.json", kRuleset},
      {"/t/a.txt", "*.x.example = 1\n"},
      {"/t/b.txt", "443\n"}};
  auto offer = L7OfferDocument(bundle, "/b", 1, Reader(files));
  ASSERT_TRUE(offer.is_object());
  // Nothing written: nothing to say.
  EXPECT_TRUE(L7TableUpdate(&offer, Reader(files)).is_null());
  files["/t/b.txt"] = "443\n8443\n";
  auto update = L7TableUpdate(&offer, Reader(files));
  ASSERT_TRUE(update.is_object());
  EXPECT_TRUE(l7::IsTableUpdate(update));
  EXPECT_EQ(update["tables"].size(), 1U);
  EXPECT_EQ(update["tables"]["/t/b.txt"], "443\n8443\n");
  EXPECT_EQ(offer["tables"]["/t/b.txt"], "443\n8443\n");
  // Said once.
  EXPECT_TRUE(L7TableUpdate(&offer, Reader(files)).is_null());
  // A file that cannot be read is left as the offer has it.
  files.erase("/t/a.txt");
  EXPECT_TRUE(L7TableUpdate(&offer, Reader(files)).is_null());
  EXPECT_EQ(offer["tables"]["/t/a.txt"], "*.x.example = 1\n");
  nlohmann::json none;
  EXPECT_TRUE(L7TableUpdate(&none, Reader(files)).is_null());
  EXPECT_TRUE(L7TableUpdate(nullptr, Reader(files)).is_null());
}

// An allowed name is a flow record; a denied one is a drop, not this.
TEST(L7TablesTest, AnAllowedNameIsAFlowRecord) {
  nlohmann::json notice = {
      {"v", 1}, {"ts_ns", 123}, {"verdict", "allow"}, {"zone_id", 7},
      {"rule", 2}, {"block_rule", 3}, {"ifindex", 4}, {"policy_id", 9},
      {"name", "www.good.example"},
      {"key", {{"family", 4}, {"src", "203.0.113.1"},
               {"dst", "198.51.100.9"}, {"sport", 61000}, {"dport", 443}}},
      {"wire", {{"family", 4}, {"src", "10.0.0.2"},
                {"dst", "198.51.100.9"}, {"sport", 40000}, {"dport", 443}}}};
  auto rec = L7FlowRecordOf(notice);
  ASSERT_TRUE(rec.has_value());
  EXPECT_EQ(rec->hook, kFlowHookL7);
  EXPECT_EQ(rec->timestamp_ns, 123U);
  EXPECT_EQ(rec->zone_id, 7U);
  EXPECT_EQ(rec->rule_index, 3U);
  EXPECT_EQ(rec->ifindex, 4U);
  EXPECT_EQ(rec->policy_id, 9U);
  EXPECT_EQ(rec->family, 4);
  EXPECT_EQ(rec->proto, 6);
  EXPECT_EQ(rec->src[0], 10);
  EXPECT_EQ(rec->src[3], 2);
  EXPECT_EQ(rec->src_port, 40000);
  EXPECT_EQ(rec->dst_port, 443);
  EXPECT_EQ(rec->name, "www.good.example");
  notice["block_rule"] = nullptr;
  EXPECT_EQ(L7FlowRecordOf(notice)->rule_index, kFlowRuleDefault);
  notice["wire"] = {{"family", 6}, {"src", "fd00:a::2"},
                    {"dst", "fd00:b::2"}, {"sport", 1}, {"dport", 443}};
  auto six = L7FlowRecordOf(notice);
  ASSERT_TRUE(six.has_value());
  EXPECT_EQ(six->family, 6);
  EXPECT_EQ(six->src[0], 0xfd);
  // A QUIC flow's notice says UDP; one that names no protocol is an
  // older f-l7's, TCP's; another protocol is no flow record of f-l7's.
  EXPECT_EQ(rec->proto, 6);
  notice["proto"] = 17;
  EXPECT_EQ(L7FlowRecordOf(notice)->proto, 17);
  notice["proto"] = 1;
  EXPECT_FALSE(L7FlowRecordOf(notice).has_value());
  notice["proto"] = 6;
  notice["verdict"] = "deny";
  EXPECT_FALSE(L7FlowRecordOf(notice).has_value());
  EXPECT_FALSE(L7FlowRecordOf(nlohmann::json::object()).has_value());
}

// Through the host: a name datagram from f-l7 is kept for `show l7
// flows`, and an allowed one handed on as a flow record.
TEST(L7TablesTest, TheHostHandsOnAllowedNamesAsFlowRecords) {
  L7Host host;
  nlohmann::json notice = {
      {"v", 1}, {"verdict", "allow"}, {"zone_id", 7}, {"name", "a.example"},
      {"key", {{"family", 4}, {"src", "203.0.113.1"},
               {"dst", "198.51.100.9"}, {"sport", 1}, {"dport", 443}}},
      {"wire", {{"family", 4}, {"src", "10.0.0.2"},
                {"dst", "198.51.100.9"}, {"sport", 2}, {"dport", 443}}}};
  ASSERT_TRUE(host.TakeDatagram(l7::EncodeTagged(l7::kNameTag, notice), 0));
  notice["verdict"] = "deny";
  notice["key"]["sport"] = 5;
  ASSERT_TRUE(host.TakeDatagram(l7::EncodeTagged(l7::kNameTag, notice), 0));
  EXPECT_EQ(host.Names().size(), 2U);
  auto recs = host.TakeFlowRecords();
  ASSERT_EQ(recs.size(), 1U);
  EXPECT_EQ(recs[0].name, "a.example");
  EXPECT_TRUE(host.TakeFlowRecords().empty());
  EXPECT_FALSE(host.RecordsNames());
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

/// An attacher that attaches anywhere, and has refused nothing.
class AllAttach : public GuardAttacher {
 public:
  auto Interfaces() -> std::vector<int> override { return {1, 2}; }
  auto Attach(int /*ifindex*/) -> std::expected<void, std::string> override {
    return {};
  }
  void Detach(int /*ifindex*/) override {}
  void Sweep(const std::set<int>& /*keep*/) override {}
  auto Refusals(uint64_t* /*count*/, DropRecord* /*last*/, int* /*reason*/)
      -> bool override {
    return false;
  }
};

TEST(L7HostTest, ALinkDeletedUnderFwdLeavesTheZonePorts) {
  std::map<uint32_t, uint8_t> ports = {{2, l7::kInjectNative},
                                       {4, l7::kInjectGeneric}};
  InjectPortOps ops{
      .read_map = [&ports](int) { return ports; },
      .put = [](int, uint32_t, uint8_t) { return 0; },
      .erase =
          [&ports](int, uint32_t idx) {
            ports.erase(idx);
            return 0;
          }};
  L7Host host;
  LinkDrain d;
  d.events = {LinkEvent{4, "lan1", true}, LinkEvent{6, "lan2", false}};
  host.OnGuardLinkEvents(d, 3, ops);
  EXPECT_EQ(ports, (std::map<uint32_t, uint8_t>{{2, l7::kInjectNative}}));
  // A bundle without the map: nothing to take out.
  d.events = {LinkEvent{2, "lan0", true}};
  host.OnGuardLinkEvents(d, -1, ops);
  EXPECT_EQ(ports.size(), 1U);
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
  // A bundle compiled before `fwl_l7_hop`: no link to send on.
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
  EXPECT_EQ(h->Fd(l7::kFdLink), -1);
  EXPECT_EQ(h->Fd(l7::kFdHop), -1);
  // Nor a relabel program: f-l7 writes a relabelled entry whole.
  EXPECT_EQ(h->Fd(l7::kFdRelabel4), -1);
  EXPECT_TRUE(host.Status()["link"]);
  h->CloseAll();
  // The bundle's relabel programs, loaded on its maps: the IPv4 one is
  // handed, the IPv6 one only with `conntrack6`; one that does not load
  // is not, and the rest of the offer stands.
  bundle.l7_manifest["relabel"] = {
      {"object", "fwl_l7_relabel.bpf.o"},
      {"programs", {{"4", "fwl_l7_relabel4"}, {"6", "fwl_l7_relabel6"}}}};
  std::string relabel_asked;
  host.SetRelabelLoader(
      [&relabel_asked, &p](const std::string& path,
                           const nlohmann::json& programs,
                           const std::string& /*pin_root*/)
          -> std::expected<RelabelPrograms, std::string> {
        relabel_asked = path + " " + programs.value("4", std::string());
        return RelabelPrograms{.fd4 = p[0], .fd6 = p[0], .keep = nullptr};
      });
  host.Offer(bundle, dir.string());
  h = l7::RecvHandoff(client);
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_EQ(relabel_asked,
            (dir / "fwl_l7_relabel.bpf.o").string() + " fwl_l7_relabel4");
  EXPECT_GE(h->Fd(l7::kFdRelabel4), 0);
  EXPECT_EQ(h->Fd(l7::kFdRelabel6), -1);
  EXPECT_GE(h->Fd(l7::kFdConntrack), 0);
  h->CloseAll();
  host.SetRelabelLoader(
      [](const std::string&, const nlohmann::json&, const std::string&)
          -> std::expected<RelabelPrograms, std::string> {
        return std::unexpected("refused");
      });
  host.Offer(bundle, dir.string());
  h = l7::RecvHandoff(client);
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_EQ(h->Fd(l7::kFdRelabel4), -1);
  EXPECT_GE(h->Fd(l7::kFdConntrack), 0);
  h->CloseAll();
  bundle.l7_manifest.erase("relabel");
  // With it but no link guard in the bundle: still none.
  bundle.l7_hop_fd = p[0];
  host.Offer(bundle, dir.string());
  h = l7::RecvHandoff(client);
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_EQ(h->Fd(l7::kFdLink), -1);
  h->CloseAll();
  // With the guard standing at every interface, the packet socket and
  // the map go together.
  bundle.l7_manifest["link_guard"] = {{"object", "fwl_l7_guard.bpf.o"},
                                      {"program", "fwl_l7_link_guard"}};
  std::string asked;
  host.SetGuardAttacherFactory(
      [&asked](const std::string& path, const std::string& program,
               const std::string& /*pin_root*/)
          -> std::expected<std::unique_ptr<GuardAttacher>, std::string> {
        asked = path + " " + program;
        return std::make_unique<AllAttach>();
      });
  host.Offer(bundle, dir.string());
  h = l7::RecvHandoff(client);
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_EQ(asked, (dir / "fwl_l7_guard.bpf.o").string() +
                       " fwl_l7_link_guard");
  EXPECT_TRUE(host.Status()["link_guard"]["active"]);
  EXPECT_GE(h->Fd(l7::kFdLink), 0);
  EXPECT_GE(h->Fd(l7::kFdHop), 0);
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
  // A ruleset offered ahead of a reload goes only to an f-l7 that said
  // it reads one: an older f-l7 would take it for a handoff.
  EXPECT_FALSE(host.OfferAhead(dir.string()));
  auto told = l7::EncodeTagged(
      l7::kTablesTag,
      {{"v", 1}, {"delta", 1}, {"ruleset_offer", l7::kRulesetOfferVersion}});
  ASSERT_EQ(::send(h->Fd(l7::kFdDrops), told.data(), told.size(), 0),
            static_cast<ssize_t>(told.size()));
  EXPECT_EQ(host.DrainDrops(&drops, 124), 0U);
  EXPECT_TRUE(host.OfferAhead(dir.string()));
  auto ahead = l7::RecvHandoff(client);
  ASSERT_TRUE(ahead.has_value()) << ahead.error();
  EXPECT_TRUE(l7::IsRulesetOffer(ahead->doc));
  EXPECT_TRUE(ahead->fds.empty());
  EXPECT_EQ(ahead->doc["ruleset"], R"({"tables": {}})");
  EXPECT_EQ(host.Status()["offers_ahead"], 1);
  // A hello from an f-l7 from before the proxy hold: nothing more is
  // sent it.
  nlohmann::json old_hello = {{"hello", 1},
                              {"gateway", nlohmann::json::array()}};
  ASSERT_TRUE(l7::SendHandoff(client, old_hello, {}));
  host.OnPeer();
  std::array<uint8_t, 16> none{};
  EXPECT_EQ(::recv(client, none.data(), none.size(), MSG_DONTWAIT), -1);
  // One that holds the proxy listeners is sent what keeps them served
  // while fwd is away: with no bundle terminating, no link.
  nlohmann::json hello = old_hello;
  hello["proxy_hold"] = 1;
  ASSERT_TRUE(l7::SendHandoff(client, hello, {}));
  host.OnPeer();
  auto hold = l7::RecvHandoff(client);
  ASSERT_TRUE(hold.has_value()) << hold.error();
  EXPECT_TRUE(l7::IsProxyHoldUpdate(hold->doc));
  EXPECT_EQ(hold->Fd(l7::kFdLookupLink), -1);
  EXPECT_FALSE(host.Status()["proxy"]["held_by_l7"]);
  hold->CloseAll();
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
  EXPECT_EQ(host.Status()["handoffs"], 6);
  h2->CloseAll();
  ::close(again);
  host.Stop();
  EXPECT_FALSE(std::filesystem::exists(sock));
  ::close(p[0]);
  ::close(p[1]);
  std::filesystem::remove_all(dir);
}

// fwd B's handoff to an f-l7 that holds for fwd A, B gone at each point
// (`L7HoldPeer`): whether B's exit leaves to f-l7 what B's listeners
// queued, or resets it. A crash leaves the kernel as it is either way;
// a clean exit with the datapath kept (`kept`) asks.
TEST(L7HoldPeerTest, BeforeTheHelloNothingIsLeft) {
  L7HoldPeer peer;
  EXPECT_FALSE(peer.Due(0)) << "nothing is sent before the hello";
  EXPECT_FALSE(peer.Held());
  EXPECT_FALSE(peer.LeavesQueued(true));
}

TEST(L7HoldPeerTest, AHelloAnsweredWithNoLinkLeavesNothing) {
  L7HoldPeer peer;
  peer.Hello(true);
  EXPECT_TRUE(peer.Due(0));
  peer.Sent(false, 0);
  EXPECT_FALSE(peer.Due(0));
  EXPECT_FALSE(peer.Held());
  EXPECT_FALSE(peer.LeavesQueued(true));
}

TEST(L7HoldPeerTest, AfterTheHandoffBeforeTheLinkNothingIsLeft) {
  // The handoff went as f-l7 connected; the hello is not answered yet.
  // f-l7 holds by A's link, whose program picks A's listeners: what
  // B's queued, which is nothing while A's program picks, is B's.
  L7HoldPeer peer;
  peer.Hello(true);
  EXPECT_TRUE(peer.Due(1));
  EXPECT_FALSE(peer.LeavesQueued(true));
}

TEST(L7HoldPeerTest, AfterTheLinkAKeptExitLeavesWhatQueued) {
  L7HoldPeer peer;
  peer.Hello(true);
  peer.Sent(true, 1);
  EXPECT_TRUE(peer.Held());
  EXPECT_TRUE(peer.LeavesQueued(true));
  EXPECT_FALSE(peer.LeavesQueued(false))
      << "a detaching exit takes the datapath out and resets";
  // The same link again (a reload swapped the program inside it): not
  // sent again; another link: sent.
  EXPECT_FALSE(peer.Due(1));
  EXPECT_TRUE(peer.Due(2));
  peer.Reset();
  EXPECT_FALSE(peer.Held());
  EXPECT_FALSE(peer.Due(2));
}

TEST(L7HoldPeerTest, AnFl7FromBeforeIsToldNothing) {
  L7HoldPeer peer;
  peer.Hello(false);
  EXPECT_FALSE(peer.Due(1));
  EXPECT_FALSE(peer.LeavesQueued(true));
}

// Root only: the raw sockets need CAP_NET_RAW.
TEST(L7HostTest, AFaultPointStopsTheHandoffWhereItIs) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("f-l7-fault-" + std::to_string(::getpid()));
  std::filesystem::create_directories(dir);
  {
    std::ofstream(dir / "l7.json") << R"({"tables": {}})";
  }
  std::array<int, 2> p{};
  ASSERT_EQ(::pipe(p.data()), 0);
  ZoneBundleHandles bundle;
  bundle.l7_manifest = {{"abi", 1}, {"zones", nlohmann::json::object()}};
  bundle.l7_ring_fds = {p[0], p[0], p[0], p[0]};
  bundle.conntrack_fd = p[0];
  nlohmann::json hello = {{"hello", 1},
                          {"gateway", nlohmann::json::array()},
                          {"proxy_hold", 1}};
  // Stopped at `point`: what the client was sent, and the points seen.
  auto run = [&](std::string_view point, std::vector<std::string>* seen)
      -> std::vector<nlohmann::json> {
    const auto sock = (dir / "l7.sock").string();
    std::vector<nlohmann::json> got;
    L7Host host;
    L7Settings s;
    s.enabled = true;
    s.mark = 0x10000000;
    s.socket = sock;
    if (!host.Start(s)) {
      return got;
    }
    host.SetFaultHook([point, seen](std::string_view at) {
      seen->emplace_back(at);
      return at == point;
    });
    host.Offer(bundle, dir.string());
    int client = Connect(sock);
    host.OnListen();
    // The hello, as f-l7 sends it on connecting, and a reload's offer.
    l7::SendHandoff(client, hello, {});
    host.OnPeer();
    host.Offer(bundle, dir.string());
    for (;;) {
      std::array<uint8_t, 4> peek{};
      if (::recv(client, peek.data(), peek.size(),
                 MSG_PEEK | MSG_DONTWAIT) <= 0) {
        break;
      }
      auto h = l7::RecvHandoff(client);
      if (!h) {
        break;
      }
      got.push_back(h->doc);
      h->CloseAll();
    }
    ::close(client);
    host.Stop();
    return got;
  };
  std::vector<std::string> seen;
  auto got = run("none", &seen);
  if (got.empty()) {
    ::close(p[0]);
    ::close(p[1]);
    std::filesystem::remove_all(dir);
    GTEST_SKIP() << "the handoff socket did not start (not root)";
  }
  // Not stopped: the handoff, the answer to the hello (no link: the
  // bundle terminates nothing), the reload's handoff.
  ASSERT_EQ(got.size(), 3U);
  EXPECT_TRUE(l7::IsProxyHoldUpdate(got[1]));
  EXPECT_EQ(seen, (std::vector<std::string>{"accept", "handoff", "handoff"}));
  // At the accept: nothing.
  seen.clear();
  EXPECT_TRUE(run("accept", &seen).empty());
  EXPECT_EQ(seen, std::vector<std::string>{"accept"});
  // After the handoff: that alone, the hello unanswered.
  seen.clear();
  got = run("handoff", &seen);
  ASSERT_EQ(got.size(), 1U);
  EXPECT_FALSE(l7::IsProxyHoldUpdate(got[0]));
  EXPECT_EQ(seen, (std::vector<std::string>{"accept", "handoff"}));
  ::close(p[0]);
  ::close(p[1]);
  std::filesystem::remove_all(dir);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f
