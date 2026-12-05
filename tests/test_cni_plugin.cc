/// @file test_cni_plugin.cc
/// @brief f-cni's verbs against a fake kernel and a fake `fd`: what ADD
/// asks of each and in which order, that a failed ADD leaves nothing
/// behind, that DEL is idempotent, CHECK, STATUS and GC.

#include <gtest/gtest.h>

#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <list>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/cni/plugin.h"

namespace f::cni {
namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;

/// Links and pods as a map; every call recorded.
class FakeDataplane : public Dataplane {
 public:
  std::set<std::string> netns{"/run/netns/pod"};
  std::set<std::string> links;
  std::map<std::string, PodView> pods;
  std::vector<std::string> calls;
  std::string fail_at;

  auto NetnsExists(const std::string& n) -> bool override {
    return netns.contains(n);
  }
  auto LinkExists(const std::string& l) -> bool override {
    return links.contains(l);
  }
  auto CreateVeth(const VethSpec& s)
      -> std::expected<MacText, std::string> override {
    calls.push_back("veth " + s.host_ifname + " " + s.pod_ifname);
    if (fail_at == "veth") return std::unexpected("veth failed");
    links.insert(s.host_ifname);
    pods[s.netns + "/" + s.pod_ifname] = PodView{false, 0, 0};
    return MacText("02:00:00:00:00:01");
  }
  auto ConfigurePod(const std::string& n, const std::string& i,
                    const PodAddressing& a)
      -> std::expected<MacText, std::string> override {
    if (a.address) {
      calls.push_back("pod " + FormatIpv4(*a.address) + " via " +
                      FormatIpv4(a.gateway) + " lladdr " + a.host_mac);
    }
    if (a.address6) {
      calls.push_back("pod6 " + FormatIpv6(*a.address6) + " via " +
                      FormatIpv6(a.gateway6));
    }
    if (fail_at == "pod") return std::unexpected("pod failed");
    PodView view{true, a.address.value_or(0),
                 a.address ? a.gateway : 0, {}, std::nullopt};
    if (a.address6) {
      view.addresses6.push_back(*a.address6);
      view.default_gateway6 = a.gateway6;
    }
    pods[n + "/" + i] = view;
    return MacText("02:00:00:00:00:02");
  }
  auto AddHostRoute(const std::string& h, Ipv4 a)
      -> std::expected<void, std::string> override {
    calls.push_back("route " + FormatIpv4(a) + " dev " + h);
    if (fail_at == "route") return std::unexpected("route failed");
    return {};
  }
  auto AddHostRoute6(const std::string& h, const Ipv6& a, const MacText& m)
      -> std::expected<void, std::string> override {
    calls.push_back("route6 " + FormatIpv6(a) + " dev " + h + " lladdr " +
                    m);
    if (fail_at == "route6") return std::unexpected("route6 failed");
    return {};
  }
  /// "noipv6 <netns> <ifname>", the node's namespace as "node".
  auto DisableIpv6(const std::string& n, const std::string& i)
      -> std::expected<bool, std::string> override {
    calls.push_back("noipv6 " + (n.empty() ? std::string("node") : n) + " " +
                    i);
    if (fail_at == "noipv6") return std::unexpected("no such file");
    if (fail_at == "noipv6-kernel") return false;
    return true;
  }
  auto DeleteLink(const std::string& l)
      -> std::expected<bool, std::string> override {
    calls.push_back("del " + l);
    return links.erase(l) > 0;
  }
  auto InspectPod(const std::string& n, const std::string& i)
      -> std::expected<PodView, std::string> override {
    auto it = pods.find(n + "/" + i);
    if (it == pods.end()) return std::unexpected("no such interface");
    return it->second;
  }
};

/// fd as the plugin sees it: attach / detach / list, or not there.
struct FakeFd {
  bool up = true;
  bool refuse = false;
  bool have_zone = true;
  std::map<std::string, json> endpoints;
  std::vector<std::string> ops;

  auto Call() -> FdCall {
    return [this](const std::string&, uint8_t op,
                  const std::string& payload) -> FdReply {
      if (!up) return FdReply{false, json(), "connect: refused"};
      const auto j = json::parse(payload.empty() ? "{}" : payload);
      switch (op) {
        case kOpEndpointAttach:
          ops.push_back("attach " + j["ifname"].get<std::string>() + " " +
                        std::to_string(j["ident"].get<uint32_t>()));
          if (refuse) return FdReply{true, json{{"error", "no"}}, ""};
          endpoints[j["ifname"]] = json{{"endpoint", j["ifname"]},
                                        {"present", true},
                                        {"ident", j["ident"]},
                                        {"addrs", j["addrs"]}};
          return FdReply{true, json{{"ok", true}}, ""};
        case kOpEndpointDetach:
          ops.push_back("detach " + j["ifname"].get<std::string>());
          endpoints.erase(j["ifname"].get<std::string>());
          return FdReply{true, json{{"ok", true}}, ""};
        case kOpEndpointList: {
          json rows = json::array();
          for (const auto& [_, r] : endpoints) rows.push_back(r);
          return FdReply{
              true,
              json{{"endpoints", rows},
                   {"zones", have_zone ? json::array({"pods"})
                                       : json::array()}},
              ""};
        }
        default:
          return FdReply{true, json{{"error", "unknown command"}}, ""};
      }
    };
  }
};

class PluginTest : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = fs::temp_directory_path() /
            ("f_cni_plugin_" + std::to_string(::getpid()) + "_" +
             ::testing::UnitTest::GetInstance()->current_test_info()->name());
    fs::remove_all(root_);
  }
  void TearDown() override { fs::remove_all(root_); }

  auto Conf(std::string version = "1.0.0", std::string subnet = "10.244.1.0/24")
      -> json {
    return json{
        {"cniVersion", version},
        {"name", "f"},
        {"type", "f-cni"},
        {"recordDir", (root_ / "records").string()},
        {"ipam",
         {{"type", "host-local"},
          {"dataDir", (root_ / "ipam").string()},
          {"ranges",
           json::array({json::array({json{{"subnet", subnet}}})})}}}};
  }

  auto Env(std::string cmd, std::string id = "c1") -> Getenv {
    std::map<std::string, std::string> v{
        {"CNI_COMMAND", cmd},
        {"CNI_CONTAINERID", id},
        {"CNI_NETNS", "/run/netns/pod"},
        {"CNI_IFNAME", "eth0"},
        {"CNI_PATH", "/opt/cni/bin"},
        {"CNI_ARGS", "K8S_POD_NAMESPACE=default;K8S_POD_NAME=web-0"}};
    envs_.push_back(std::move(v));
    const auto* vars = &envs_.back();
    return [vars](const char* n) -> const char* {
      auto it = vars->find(n);
      return it == vars->end() ? nullptr : it->second.c_str();
    };
  }

  auto Run(const std::string& cmd, const json& conf, std::string id = "c1")
      -> Outcome {
    Plugin p(dp_, fd_.Call());
    return p.Run(Env(cmd, id), conf.dump());
  }

  fs::path root_;
  FakeDataplane dp_;
  FakeFd fd_;
  std::list<std::map<std::string, std::string>> envs_;
};

TEST_F(PluginTest, VersionAnswersWithoutAnyConfiguration) {
  Plugin p(dp_, fd_.Call());
  auto out = p.Run(
      [](const char* n) -> const char* {
        return std::string(n) == "CNI_COMMAND" ? "VERSION" : nullptr;
      },
      R"({"cniVersion":"1.0.0"})");
  EXPECT_EQ(out.exit_code, 0);
  const auto j = json::parse(out.stdout_text);
  EXPECT_EQ(j["cniVersion"], "1.1.0");
  EXPECT_EQ(j["supportedVersions"].size(), 5u);
}

TEST_F(PluginTest, AddPlumbsThenAttachesThenRecords) {
  auto out = Run("ADD", Conf());
  ASSERT_EQ(out.exit_code, 0) << out.stdout_text;
  const auto r = json::parse(out.stdout_text);
  EXPECT_EQ(r["cniVersion"], "1.0.0");
  EXPECT_EQ(r["ips"][0]["address"], "10.244.1.1/32");
  EXPECT_EQ(r["ips"][0]["gateway"], "169.254.1.1");
  EXPECT_EQ(r["interfaces"][1]["mac"], "02:00:00:00:00:02");
  const auto host = HostVethName("c1", "eth0");
  // IPv6 off on both ends before the pod's end comes up: an IPv4-only
  // pod's veth sends no link-local IPv6.
  EXPECT_EQ(dp_.calls,
            (std::vector<std::string>{
                "veth " + host + " eth0", "noipv6 /run/netns/pod eth0",
                "noipv6 node " + host,
                "pod 10.244.1.1 via 169.254.1.1 lladdr 02:00:00:00:00:01",
                "route 10.244.1.1 dev " + host}));
  EXPECT_TRUE(out.stderr_text.empty()) << out.stderr_text;
  // Attached under the provisional identity, with the pod's address
  // and MAC so the datapath can deliver to it.
  ASSERT_EQ(fd_.ops.size(), 1u);
  EXPECT_EQ(fd_.ops[0], "attach " + host + " 3");
  EXPECT_EQ(fd_.endpoints[host]["addrs"][0], "10.244.1.1");
  // The record the agent relabels from.
  std::ifstream rec(root_ / "records" / (host + ".json"));
  ASSERT_TRUE(rec.good());
  const auto record = json::parse(rec);
  EXPECT_EQ(record["pod"], "web-0");
  EXPECT_EQ(record["namespace"], "default");
  EXPECT_EQ(record["address"], "10.244.1.1");
  EXPECT_EQ(record["mac"], "02:00:00:00:00:02");
  EXPECT_EQ(record["hostInterface"], host);
}

TEST_F(PluginTest, ARetriedAddKeepsItsAddressAndReplacesTheVeth) {
  ASSERT_EQ(Run("ADD", Conf()).exit_code, 0);
  dp_.calls.clear();
  auto again = Run("ADD", Conf());
  ASSERT_EQ(again.exit_code, 0);
  EXPECT_EQ(json::parse(again.stdout_text)["ips"][0]["address"],
            "10.244.1.1/32");
  EXPECT_EQ(dp_.calls.front(), "del " + HostVethName("c1", "eth0"));
}

TEST_F(PluginTest, AFailedAddLeavesNothingBehind) {
  for (const char* where : {"veth", "pod", "route"}) {
    dp_ = FakeDataplane();
    dp_.fail_at = where;
    auto out = Run("ADD", Conf());
    EXPECT_EQ(out.exit_code, 1) << where;
    EXPECT_EQ(json::parse(out.stdout_text)["code"], 103) << where;
    EXPECT_TRUE(dp_.links.empty()) << where;
    EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "10.244.1.1")) << where;
  }
  EXPECT_TRUE(fd_.ops.empty());
}

TEST_F(PluginTest, IPv6ThatCannotBeTurnedOffIsLoggedNotFatal) {
  dp_.fail_at = "noipv6";
  auto out = Run("ADD", Conf());
  ASSERT_EQ(out.exit_code, 0) << out.stdout_text;
  const auto host = HostVethName("c1", "eth0");
  // Both ends tried, each failure said, and the pod plumbed and
  // attached as ever.
  EXPECT_NE(out.stderr_text.find(
                "could not turn IPv6 off on /run/netns/pod eth0: no such"),
            std::string::npos)
      << out.stderr_text;
  EXPECT_NE(out.stderr_text.find("could not turn IPv6 off on " + host +
                                 ": no such"),
            std::string::npos)
      << out.stderr_text;
  EXPECT_EQ(std::ranges::count_if(dp_.calls,
                                  [](const std::string& c) {
                                    return c.starts_with("noipv6");
                                  }),
            2);
  EXPECT_TRUE(dp_.links.contains(host));
  ASSERT_EQ(fd_.ops.size(), 1u);
  EXPECT_EQ(fd_.ops[0], "attach " + host + " 3");
}

TEST_F(PluginTest, AKernelWithoutIpv6IsSaidOnceAndTheAddGoesOn) {
  dp_.fail_at = "noipv6-kernel";
  auto out = Run("ADD", Conf());
  ASSERT_EQ(out.exit_code, 0) << out.stdout_text;
  const auto host = HostVethName("c1", "eth0");
  // Nothing to turn off on the pod's end means nothing on the node's.
  EXPECT_EQ(dp_.calls,
            (std::vector<std::string>{
                "veth " + host + " eth0", "noipv6 /run/netns/pod eth0",
                "pod 10.244.1.1 via 169.254.1.1 lladdr 02:00:00:00:00:01",
                "route 10.244.1.1 dev " + host}));
  EXPECT_EQ(out.stderr_text,
            "f-cni: IPv6 is disabled on this node; nothing to turn off\n");
  EXPECT_EQ(fd_.ops.size(), 1u);
}

TEST_F(PluginTest, FdDownIsTryAgainLaterAndUndoesThePlumbing) {
  fd_.up = false;
  auto out = Run("ADD", Conf());
  EXPECT_EQ(out.exit_code, 1);
  const auto e = json::parse(out.stdout_text);
  EXPECT_EQ(e["code"], 11);
  EXPECT_EQ(e["cniVersion"], "1.0.0");
  EXPECT_TRUE(dp_.links.empty());
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "10.244.1.1"));
  EXPECT_FALSE(fs::exists(root_ / "records"));
}

TEST_F(PluginTest, FdRefusingIsItsOwnErrorAndUndoes) {
  fd_.refuse = true;
  auto out = Run("ADD", Conf());
  EXPECT_EQ(json::parse(out.stdout_text)["code"], 101);
  EXPECT_TRUE(dp_.links.empty());
}

TEST_F(PluginTest, AMissingNamespaceIsAnUnknownContainer) {
  dp_.netns.clear();
  auto out = Run("ADD", Conf());
  EXPECT_EQ(json::parse(out.stdout_text)["code"], 3);
}

TEST_F(PluginTest, AnExhaustedRangeIsRefusedAndReleasedAddressesReturn) {
  const auto conf = Conf("1.0.0", "10.244.1.0/30");
  ASSERT_EQ(Run("ADD", conf, "a").exit_code, 0);
  ASSERT_EQ(Run("ADD", conf, "b").exit_code, 0);
  auto full = Run("ADD", conf, "c");
  EXPECT_EQ(full.exit_code, 1);
  EXPECT_EQ(json::parse(full.stdout_text)["code"], 100);
  EXPECT_EQ(dp_.links.size(), 2u);
  ASSERT_EQ(Run("DEL", conf, "a").exit_code, 0);
  auto now = Run("ADD", conf, "c");
  ASSERT_EQ(now.exit_code, 0);
  EXPECT_EQ(json::parse(now.stdout_text)["ips"][0]["address"],
            "10.244.1.1/32");
}

TEST_F(PluginTest, DelUndoesAddInReverseAndIsIdempotent) {
  ASSERT_EQ(Run("ADD", Conf()).exit_code, 0);
  const auto host = HostVethName("c1", "eth0");
  dp_.calls.clear();
  fd_.ops.clear();
  auto del = Run("DEL", Conf());
  EXPECT_EQ(del.exit_code, 0);
  EXPECT_EQ(del.stdout_text, "");
  EXPECT_EQ(fd_.ops, std::vector<std::string>{"detach " + host});
  EXPECT_EQ(dp_.calls, std::vector<std::string>{"del " + host});
  EXPECT_TRUE(dp_.links.empty());
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "10.244.1.1"));
  EXPECT_FALSE(fs::exists(root_ / "records" / (host + ".json")));
  // Again, and with fd down, and for a container never added: all fine.
  EXPECT_EQ(Run("DEL", Conf()).exit_code, 0);
  fd_.up = false;
  EXPECT_EQ(Run("DEL", Conf()).exit_code, 0);
  EXPECT_EQ(Run("DEL", Conf(), "never").exit_code, 0);
}

TEST_F(PluginTest, CheckPassesOnWhatAddDidAndFailsOnDrift) {
  auto add = Run("ADD", Conf());
  ASSERT_EQ(add.exit_code, 0);
  auto conf = Conf();
  conf["prevResult"] = json::parse(add.stdout_text);
  auto ok = Run("CHECK", conf);
  EXPECT_EQ(ok.exit_code, 0) << ok.stdout_text;

  // No prevResult.
  EXPECT_EQ(json::parse(Run("CHECK", Conf()).stdout_text)["code"], 7);
  // fd forgot the endpoint.
  fd_.endpoints.clear();
  EXPECT_EQ(json::parse(Run("CHECK", conf).stdout_text)["code"], 102);
  // The pod's default route moved.
  ASSERT_EQ(Run("ADD", Conf()).exit_code, 0);
  dp_.pods["/run/netns/pod/eth0"].default_gateway = *ParseIpv4("10.0.0.1");
  EXPECT_EQ(json::parse(Run("CHECK", conf).stdout_text)["code"], 102);
  // The node's veth is gone.
  dp_.links.clear();
  EXPECT_EQ(json::parse(Run("CHECK", conf).stdout_text)["code"], 102);
}

TEST_F(PluginTest, StatusSaysWhetherAnAddCouldWork) {
  auto conf = Conf("1.1.0");
  EXPECT_EQ(Run("STATUS", conf).exit_code, 0);
  fd_.have_zone = false;
  auto no_zone = Run("STATUS", conf);
  EXPECT_EQ(json::parse(no_zone.stdout_text)["code"], 50);
  fd_.up = false;
  auto down = Run("STATUS", conf);
  EXPECT_EQ(json::parse(down.stdout_text)["code"], 50);
}

TEST_F(PluginTest, GcFreesWhatTheRuntimeNoLongerHas) {
  ASSERT_EQ(Run("ADD", Conf("1.1.0"), "keep").exit_code, 0);
  ASSERT_EQ(Run("ADD", Conf("1.1.0"), "gone").exit_code, 0);
  auto conf = Conf("1.1.0");
  conf["cni.dev/valid-attachments"] =
      json::array({json{{"containerID", "keep"}, {"ifname", "eth0"}}});
  fd_.ops.clear();
  ASSERT_EQ(Run("GC", conf).exit_code, 0);
  const auto gone = HostVethName("gone", "eth0");
  EXPECT_EQ(fd_.ops, std::vector<std::string>{"detach " + gone});
  EXPECT_FALSE(dp_.links.contains(gone));
  EXPECT_TRUE(dp_.links.contains(HostVethName("keep", "eth0")));
  EXPECT_FALSE(fs::exists(root_ / "records" / (gone + ".json")));
}

// ---------------------------------------------------------------------
// Dual stack: a second range set, of IPv6
// ---------------------------------------------------------------------

class DualStackTest : public PluginTest {
 protected:
  auto Conf6(std::string version = "1.0.0",
             std::string subnet6 = "fd00:10:244:1::/64") -> json {
    auto conf = Conf(version);
    conf["ipam"]["ranges"].push_back(
        json::array({json{{"subnet", subnet6}}}));
    return conf;
  }
};

TEST_F(DualStackTest, AddGivesBothFamiliesAndAttachesBoth) {
  auto out = Run("ADD", Conf6());
  ASSERT_EQ(out.exit_code, 0) << out.stdout_text;
  const auto r = json::parse(out.stdout_text);
  ASSERT_EQ(r["ips"].size(), 2u);
  EXPECT_EQ(r["ips"][0]["address"], "10.244.1.1/32");
  EXPECT_EQ(r["ips"][1]["address"], "fd00:10:244:1::1/128");
  EXPECT_EQ(r["ips"][1]["gateway"], "fe80::1");
  EXPECT_EQ(r["ips"][1]["interface"], 1);
  ASSERT_EQ(r["routes"].size(), 2u);
  EXPECT_EQ(r["routes"][1]["dst"], "::/0");
  EXPECT_EQ(r["routes"][1]["gw"], "fe80::1");
  const auto host = HostVethName("c1", "eth0");
  // The IPv4 steps as on a single-stack node, then the pod's IPv6 and
  // the node's /128 with the pod's MAC as a permanent neighbour.
  // A pod with IPv6 keeps it on both ends: nothing turned off.
  ASSERT_EQ(dp_.calls.size(), 5u);
  for (const auto& c : dp_.calls) EXPECT_FALSE(c.starts_with("noipv6")) << c;
  EXPECT_EQ(dp_.calls[2], "pod6 fd00:10:244:1::1 via fe80::1");
  EXPECT_EQ(dp_.calls[3], "route " + std::string("10.244.1.1 dev ") + host);
  EXPECT_EQ(dp_.calls[4], "route6 fd00:10:244:1::1 dev " + host +
                              " lladdr 02:00:00:00:00:02");
  const auto addrs = fd_.endpoints[host]["addrs"];
  ASSERT_EQ(addrs.size(), 2u);
  EXPECT_EQ(addrs[1], "fd00:10:244:1::1");
  std::ifstream rec(root_ / "records" / (host + ".json"));
  const auto record = json::parse(rec);
  EXPECT_EQ(record["address6"], "fd00:10:244:1::1");
  EXPECT_TRUE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::1"));
  EXPECT_TRUE(fs::exists(root_ / "ipam" / "f" / "last_reserved_ip.1"));
}

TEST_F(DualStackTest, OldVersionsLabelEachAddressWithItsFamily) {
  auto out = Run("ADD", Conf6("0.4.0"));
  ASSERT_EQ(out.exit_code, 0);
  const auto r = json::parse(out.stdout_text);
  EXPECT_EQ(r["ips"][0]["version"], "4");
  EXPECT_EQ(r["ips"][1]["version"], "6");
}

TEST_F(DualStackTest, ASingleStackNodeTouchesNoIpv6) {
  auto out = Run("ADD", Conf());
  ASSERT_EQ(out.exit_code, 0);
  EXPECT_EQ(json::parse(out.stdout_text)["ips"].size(), 1u);
  for (const auto& c : dp_.calls) {
    EXPECT_FALSE(c.starts_with("pod6") || c.starts_with("route6")) << c;
  }
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "last_reserved_ip.1"));
}

TEST_F(DualStackTest, AFailedIpv6StepLeavesNeitherAddressBehind) {
  for (const char* where : {"pod", "route6"}) {
    dp_ = FakeDataplane();
    dp_.fail_at = where;
    auto out = Run("ADD", Conf6());
    EXPECT_EQ(out.exit_code, 1) << where;
    EXPECT_TRUE(dp_.links.empty()) << where;
    EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "10.244.1.1")) << where;
    EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::1"))
        << where;
  }
  EXPECT_TRUE(fd_.ops.empty());
}

TEST_F(DualStackTest, AnExhaustedIpv6RangeFreesTheIpv4Address) {
  const auto conf = Conf6("1.0.0", "fd00:10:244:1::/126");
  ASSERT_EQ(Run("ADD", conf, "a").exit_code, 0);
  ASSERT_EQ(Run("ADD", conf, "b").exit_code, 0);
  ASSERT_EQ(Run("ADD", conf, "c").exit_code, 0);
  auto full = Run("ADD", conf, "d");
  EXPECT_EQ(json::parse(full.stdout_text)["code"], 100);
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "10.244.1.4"));
}

TEST_F(DualStackTest, DelFreesBoth) {
  ASSERT_EQ(Run("ADD", Conf6()).exit_code, 0);
  ASSERT_EQ(Run("DEL", Conf6()).exit_code, 0);
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "10.244.1.1"));
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::1"));
  // A DEL whose configuration lost its IPv6 range still frees it.
  ASSERT_EQ(Run("ADD", Conf6(), "c2").exit_code, 0);
  ASSERT_EQ(Run("DEL", Conf(), "c2").exit_code, 0);
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::2"));
}

TEST_F(DualStackTest, CheckReadsTheIpv6SideBack) {
  auto add = Run("ADD", Conf6());
  ASSERT_EQ(add.exit_code, 0);
  auto conf = Conf6();
  conf["prevResult"] = json::parse(add.stdout_text);
  EXPECT_EQ(Run("CHECK", conf).exit_code, 0);
  // The pod lost its IPv6 default route.
  dp_.pods["/run/netns/pod/eth0"].default_gateway6.reset();
  EXPECT_EQ(json::parse(Run("CHECK", conf).stdout_text)["code"], 102);
  // fd has the endpoint with its IPv4 address only.
  ASSERT_EQ(Run("ADD", Conf6()).exit_code, 0);
  const auto host = HostVethName("c1", "eth0");
  fd_.endpoints[host]["addrs"] = json::array({"10.244.1.1"});
  EXPECT_EQ(json::parse(Run("CHECK", conf).stdout_text)["code"], 102);
}

TEST_F(DualStackTest, GcFreesBothFamiliesAndDetachesOnce) {
  ASSERT_EQ(Run("ADD", Conf6("1.1.0"), "keep").exit_code, 0);
  ASSERT_EQ(Run("ADD", Conf6("1.1.0"), "gone").exit_code, 0);
  auto conf = Conf6("1.1.0");
  conf["cni.dev/valid-attachments"] =
      json::array({json{{"containerID", "keep"}, {"ifname", "eth0"}}});
  fd_.ops.clear();
  ASSERT_EQ(Run("GC", conf).exit_code, 0);
  EXPECT_EQ(fd_.ops, std::vector<std::string>{
                         "detach " + HostVethName("gone", "eth0")});
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::2"));
  EXPECT_TRUE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::1"));
}

// ---------------------------------------------------------------------
// IPv6-only: one range set, of IPv6, and no IPv4 at all
// ---------------------------------------------------------------------

class Ipv6OnlyTest : public PluginTest {
 protected:
  auto Conf6Only(std::string version = "1.0.0",
                 std::string subnet6 = "fd00:10:244:1::/64") -> json {
    auto conf = Conf(version);
    conf["ipam"]["ranges"] =
        json::array({json::array({json{{"subnet", subnet6}}})});
    return conf;
  }
};

TEST_F(Ipv6OnlyTest, AddGivesIpv6AloneAndTouchesNoIpv4) {
  auto out = Run("ADD", Conf6Only());
  ASSERT_EQ(out.exit_code, 0) << out.stdout_text;
  const auto r = json::parse(out.stdout_text);
  ASSERT_EQ(r["ips"].size(), 1u);
  EXPECT_EQ(r["ips"][0]["address"], "fd00:10:244:1::1/128");
  EXPECT_EQ(r["ips"][0]["gateway"], "fe80::1");
  ASSERT_EQ(r["routes"].size(), 1u);
  EXPECT_EQ(r["routes"][0]["dst"], "::/0");
  const auto host = HostVethName("c1", "eth0");
  // The veth, the pod's IPv6, the node's /128: no IPv4 address, gateway
  // or /32 anywhere.
  EXPECT_EQ(dp_.calls,
            (std::vector<std::string>{
                "veth " + host + " eth0",
                "pod6 fd00:10:244:1::1 via fe80::1",
                "route6 fd00:10:244:1::1 dev " + host +
                    " lladdr 02:00:00:00:00:02"}));
  const auto addrs = fd_.endpoints[host]["addrs"];
  EXPECT_EQ(addrs, json::array({"fd00:10:244:1::1"}));
  std::ifstream rec(root_ / "records" / (host + ".json"));
  const auto record = json::parse(rec);
  EXPECT_FALSE(record.contains("address"));
  EXPECT_EQ(record["address6"], "fd00:10:244:1::1");
  EXPECT_EQ(record["pod"], "web-0");
  EXPECT_EQ(record["hostInterface"], host);
  // Nothing of IPv4's in the store either.
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "last_reserved_ip.0"));
  EXPECT_TRUE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::1"));
}

TEST_F(Ipv6OnlyTest, OldVersionsLabelTheAddressSix) {
  auto out = Run("ADD", Conf6Only("0.4.0"));
  ASSERT_EQ(out.exit_code, 0);
  const auto r = json::parse(out.stdout_text);
  ASSERT_EQ(r["ips"].size(), 1u);
  EXPECT_EQ(r["ips"][0]["version"], "6");
}

TEST_F(Ipv6OnlyTest, AFailedAddLeavesNothingBehind) {
  for (const char* where : {"veth", "route6"}) {
    dp_ = FakeDataplane();
    dp_.fail_at = where;
    auto out = Run("ADD", Conf6Only());
    EXPECT_EQ(out.exit_code, 1) << where;
    EXPECT_TRUE(dp_.links.empty()) << where;
    EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::1"))
        << where;
  }
  fd_.refuse = true;
  dp_ = FakeDataplane();
  EXPECT_EQ(json::parse(Run("ADD", Conf6Only()).stdout_text)["code"], 101);
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::1"));
}

TEST_F(Ipv6OnlyTest, AnExhaustedRangeIsRefused) {
  const auto conf = Conf6Only("1.0.0", "fd00:10:244:1::/126");
  for (const char* id : {"a", "b", "c"}) {
    ASSERT_EQ(Run("ADD", conf, id).exit_code, 0) << id;
  }
  EXPECT_EQ(json::parse(Run("ADD", conf, "d").stdout_text)["code"], 100);
}

TEST_F(Ipv6OnlyTest, DelFreesItAndAnIpv4AddressFromBefore) {
  ASSERT_EQ(Run("ADD", Conf6Only()).exit_code, 0);
  ASSERT_EQ(Run("DEL", Conf6Only()).exit_code, 0);
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::1"));
  // A pod added while the node was dual-stack, deleted after it lost
  // its IPv4 range: both its addresses are freed.
  auto dual = Conf6Only();
  dual["ipam"]["ranges"].push_back(
      json::array({json{{"subnet", "10.244.1.0/24"}}}));
  ASSERT_EQ(Run("ADD", dual, "c2").exit_code, 0);
  ASSERT_TRUE(fs::exists(root_ / "ipam" / "f" / "10.244.1.1"));
  ASSERT_EQ(Run("DEL", Conf6Only(), "c2").exit_code, 0);
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "10.244.1.1"));
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::2"));
}

TEST_F(Ipv6OnlyTest, CheckReadsTheIpv6SideAlone) {
  auto add = Run("ADD", Conf6Only());
  ASSERT_EQ(add.exit_code, 0);
  auto conf = Conf6Only();
  conf["prevResult"] = json::parse(add.stdout_text);
  auto ok = Run("CHECK", conf);
  EXPECT_EQ(ok.exit_code, 0) << ok.stdout_text;
  // The pod lost its IPv6 default route.
  dp_.pods["/run/netns/pod/eth0"].default_gateway6.reset();
  EXPECT_EQ(json::parse(Run("CHECK", conf).stdout_text)["code"], 102);
  // A prevResult with no address at all.
  auto empty = Conf6Only();
  empty["prevResult"] = json{{"ips", json::array()}};
  EXPECT_EQ(json::parse(Run("CHECK", empty).stdout_text)["code"], 7);
  // An IPv4 configuration still wants an IPv4 address in prevResult.
  auto v4 = Conf();
  v4["prevResult"] = json::parse(add.stdout_text);
  const auto e = json::parse(Run("CHECK", v4).stdout_text);
  EXPECT_EQ(e["code"], 7);
  EXPECT_EQ(e["msg"], "prevResult has no IPv4 address");
}

TEST_F(Ipv6OnlyTest, GcFreesWhatTheRuntimeNoLongerHas) {
  ASSERT_EQ(Run("ADD", Conf6Only("1.1.0"), "keep").exit_code, 0);
  ASSERT_EQ(Run("ADD", Conf6Only("1.1.0"), "gone").exit_code, 0);
  auto conf = Conf6Only("1.1.0");
  conf["cni.dev/valid-attachments"] =
      json::array({json{{"containerID", "keep"}, {"ifname", "eth0"}}});
  fd_.ops.clear();
  ASSERT_EQ(Run("GC", conf).exit_code, 0);
  EXPECT_EQ(fd_.ops, std::vector<std::string>{
                         "detach " + HostVethName("gone", "eth0")});
  EXPECT_FALSE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::2"));
  EXPECT_TRUE(fs::exists(root_ / "ipam" / "f" / "fd00:10:244:1::1"));
}

TEST_F(DualStackTest, TheRecordAndAttachAreAsBefore) {
  ASSERT_EQ(Run("ADD", Conf6()).exit_code, 0);
  const auto host = HostVethName("c1", "eth0");
  EXPECT_EQ(fd_.endpoints[host]["addrs"],
            json::array({"10.244.1.1", "fd00:10:244:1::1"}));
  std::ifstream rec(root_ / "records" / (host + ".json"));
  auto record = json::parse(rec);
  record.erase("netns");
  record.erase("hostInterface");
  EXPECT_EQ(record.dump(),
            R"({"address":"10.244.1.1","address6":"fd00:10:244:1::1",)"
            R"("containerID":"c1","ifname":"eth0",)"
            R"("mac":"02:00:00:00:00:02","namespace":"default",)"
            R"("pod":"web-0","podUID":""})");
}

TEST_F(PluginTest, ErrorsAreInTheConfigurationsVersion) {
  auto out = Run("ADD", json{{"cniVersion", "0.4.0"}, {"name", "f"}});
  EXPECT_EQ(out.exit_code, 1);
  const auto e = json::parse(out.stdout_text);
  EXPECT_EQ(e["cniVersion"], "0.4.0");
  EXPECT_EQ(e["code"], 7);
  // An unsupported version is reported in the plugin's own.
  auto old = Run("ADD", Conf("0.1.0"));
  const auto o = json::parse(old.stdout_text);
  EXPECT_EQ(o["code"], 1);
  EXPECT_EQ(o["cniVersion"], "1.1.0");
}

}  // namespace
}  // namespace f::cni
