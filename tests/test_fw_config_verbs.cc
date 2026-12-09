/// @file test_fw_config_verbs.cc
/// @brief Configuring the box through the CLI, end to end.
///
/// Before these verbs, `firstboot` was the only thing on an appliance
/// that ever *wrote* a zone or a policy, and everything an operator
/// did afterwards was an editor with no safety net. The rehearsal's
/// step 3 — configure interfaces and zones through the CLI — could
/// not be done at all.
///
/// So the assertions here are about the verbs existing *and reaching
/// the documents that matter*: `system.yaml` for zones and ports, the
/// `.fw` source for policy. They run against the real transport with
/// no `fd` and no `f-confd`, which is also the case that has to
/// degrade honestly — a change that was written but not loaded must
/// say which half happened.

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#include <nlohmann/json.hpp>

#include "adapters/fw/adapter.h"
#include "adapters/fw/transport.h"
#include "einheit/cli/protocol/envelope.h"
#include "f/policy/edit.h"
#include "f/sysconfig/parse.h"

namespace {

using json = nlohmann::json;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace fw = einheit::adapters::fw;
namespace sc = f::sysconfig;

constexpr const char* kSystem = R"(# the bench box
zones:
  testnet:

interfaces:
  lo:
    mac: "00:00:00:00:00:00"
    address: 10.10.0.1/24
    zone: testnet
)";

constexpr const char* kPolicy = R"(zone testnet = [lo]

@xdp(testnet)

count testnet_total

allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == tcp and pkt.dst_port == 22

default drop
)";

auto ReadText(const std::filesystem::path& p) -> std::string {
  std::ifstream in(p);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

auto WriteText(const std::filesystem::path& p, const std::string& s)
    -> void {
  std::filesystem::create_directories(p.parent_path());
  std::ofstream out(p);
  out << s;
}

/// A stand-in for the compiler that accepts everything, so the tests
/// exercise the CLI's own pipeline on a machine with no `fwl`
/// installed. The refusal path gets a rejecting one of its own.
auto WriteFakeFwl(const std::filesystem::path& p, int exit_code,
                  const std::string& message) -> void {
  WriteText(p, std::format("#!/bin/sh\necho '{}'\nexit {}\n", message,
                           exit_code));
  std::filesystem::permissions(
      p, std::filesystem::perms::owner_all |
             std::filesystem::perms::group_exec |
             std::filesystem::perms::others_exec);
}

class ConfigVerbs : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           std::format("f-cfgverbs-{}", ::getpid());
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_ / "net");
    std::filesystem::create_directories(dir_ / "gen");
    WriteText(SystemPath(), kSystem);
    WriteText(PolicyPath(), kPolicy);
    WriteFakeFwl(dir_ / "fwl-ok", 0, "ok");
    WriteFakeFwl(dir_ / "fwl-no", 1,
                 "error[E001]: 3:1: no such zone");

    cfg_.system_config = SystemPath().string();
    cfg_.fw_source = PolicyPath().string();
    cfg_.policy_state_dir = (dir_ / "policy-state").string();
    cfg_.networkd_dir = (dir_ / "net").string();
    cfg_.dnsmasq_conf = (dir_ / "gen" / "dnsmasq.conf").string();
    cfg_.sysctl_dir = (dir_ / "gen").string();
    cfg_.sysctl_proc_dir = (dir_ / "gen" / "proc").string();
    cfg_.config_path = (dir_ / "cli.json").string();
    cfg_.fwl_path = (dir_ / "fwl-ok").string();
    // Nothing is listening on these; that is the point.
    cfg_.fd_socket = "ipc://" + (dir_ / "no-fd.sock").string();
    cfg_.confd_socket = "ipc://" + (dir_ / "no-confd.sock").string();

    // With no f-confd, this transport IS the apply, and an apply owns
    // the lifecycle of the units the model implies. The box it acts on
    // is this table: f-dnsmasq installed, disabled and stopped —
    // which is the state a factory box is in before anything binds a
    // service to a zone.
    units_ = dir_ / "units.json";
    WriteText(units_, R"({
  "f-dnsmasq.service": {"active": "inactive", "enabled": "disabled"}
})");
    ::setenv("FAKE_SYSTEMCTL_STATE", units_.c_str(), 1);
    cfg_.systemctl_path = F_FAKE_SYSTEMCTL;
  }

  void TearDown() override {
    ::unsetenv("FAKE_SYSTEMCTL_STATE");
    std::filesystem::remove_all(dir_);
  }

  /// One field of one unit, as the fake systemctl has it now.
  auto Unit(const std::string& unit, const std::string& field) const
      -> std::string {
    auto table = json::parse(ReadText(units_), nullptr, false);
    if (table.is_discarded() || !table.contains(unit)) return "";
    const auto& rec = table[unit];
    if (!rec.contains(field)) return "";
    return rec[field].is_string() ? rec[field].get<std::string>()
                                  : rec[field].dump();
  }

  auto SystemPath() const -> std::filesystem::path {
    return dir_ / "system.yaml";
  }
  auto PolicyPath() const -> std::filesystem::path {
    return dir_ / "rules.fw";
  }

  auto Send(const std::string& command,
            std::vector<std::string> args = {}) -> proto::Response {
    auto tx = fw::NewFLocalTransport(cfg_);
    EXPECT_TRUE(tx.has_value());
    proto::Request req;
    req.id = "t";
    req.command = command;
    req.args = std::move(args);
    auto resp = (*tx)->SendRequest(req, std::chrono::seconds(5));
    EXPECT_TRUE(resp.has_value());
    return *resp;
  }

  /// Several commands in one `configure` session, in order.
  auto SendAllInSession(
      const std::vector<std::pair<std::string, std::vector<std::string>>>&
          commands) -> std::vector<proto::Response> {
    auto tx = fw::NewFLocalTransport(cfg_);
    EXPECT_TRUE(tx.has_value());
    proto::Request open;
    open.id = "c";
    open.command = "configure";
    auto opened = (*tx)->SendRequest(open, std::chrono::seconds(5));
    EXPECT_TRUE(opened.has_value());
    std::vector<proto::Response> out;
    for (const auto& [command, args] : commands) {
      proto::Request req;
      req.id = "t";
      req.command = command;
      req.args = args;
      auto resp = (*tx)->SendRequest(req, std::chrono::seconds(5));
      EXPECT_TRUE(resp.has_value());
      out.push_back(*resp);
    }
    return out;
  }

  /// The same, inside a `configure` session: the verb edits the
  /// candidate, which for this product is the file, and nothing is
  /// loaded. Outside a session a policy verb applies through fd with a
  /// confirm window, and this fixture has no fd.
  auto SendInSession(const std::string& command,
                     std::vector<std::string> args = {})
      -> proto::Response {
    auto tx = fw::NewFLocalTransport(cfg_);
    EXPECT_TRUE(tx.has_value());
    proto::Request open;
    open.id = "c";
    open.command = "configure";
    auto opened = (*tx)->SendRequest(open, std::chrono::seconds(5));
    EXPECT_TRUE(opened.has_value());
    EXPECT_EQ(opened->status, proto::ResponseStatus::Ok)
        << (opened->error ? opened->error->message : "");
    proto::Request req;
    req.id = "t";
    req.command = command;
    req.args = std::move(args);
    auto resp = (*tx)->SendRequest(req, std::chrono::seconds(5));
    EXPECT_TRUE(resp.has_value());
    return *resp;
  }

  static auto Body(const proto::Response& r) -> json {
    if (r.data.empty()) return json::object();
    return json::parse(std::string(r.data.begin(), r.data.end()),
                       nullptr, false);
  }

  auto Model() const -> sc::SystemConfig {
    auto parsed = sc::ParseSystemConfigString(ReadText(SystemPath()));
    EXPECT_TRUE(parsed.has_value());
    return parsed ? *parsed : sc::SystemConfig{};
  }

  std::filesystem::path dir_;
  std::filesystem::path units_;
  fw::FLocalConfig cfg_;
};

// -- zones ------------------------------------------------------------

TEST_F(ConfigVerbs, SetZoneWritesTheSystemConfiguration) {
  auto r = Send("zone_set", {"dmz"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok)
      << (r.error ? r.error->message : "");
  const auto model = Model();
  EXPECT_NE(model.FindZone("dmz"), nullptr);
  // The document, not a second copy of it somewhere else.
  EXPECT_NE(ReadText(SystemPath()).find("dmz"), std::string::npos);
  // And the comment the operator wrote is still at the top.
  EXPECT_NE(ReadText(SystemPath()).find("# the bench box"),
            std::string::npos);
}

// A zone with no ports in it attaches no program. A green reply that
// did not say so would read as "the segment is now filtered".
TEST_F(ConfigVerbs, SetZoneSaysAnEmptyZoneIsEmpty) {
  auto r = Send("zone_set", {"dmz"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok);
  auto j = Body(r);
  ASSERT_TRUE(j.contains("note"));
  EXPECT_NE(j["note"].get<std::string>().find("no interfaces"),
            std::string::npos);
}

TEST_F(ConfigVerbs, SetZoneCarriesAnIpv6Stance) {
  auto r = Send("zone_set", {"dmz", "off"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok)
      << (r.error ? r.error->message : "");
  const auto model = Model();
  const auto* z = model.FindZone("dmz");
  ASSERT_NE(z, nullptr);
  EXPECT_EQ(z->ipv6, sc::Ipv6Stance::kOff);
  EXPECT_NE(ReadText(SystemPath()).find("ipv6: off"),
            std::string::npos);
}

// A stance the model refuses comes back as the *named* diagnostic,
// and the document on disk is untouched. `ra` needs a v6 prefix on an
// interface in the zone (SC031); an empty zone has none.
TEST_F(ConfigVerbs, ARefusedStanceReportsTheDiagnostic) {
  const auto before = ReadText(SystemPath());
  auto r = Send("zone_set", {"dmz", "ra"});
  auto j = Body(r);
  EXPECT_FALSE(j.value("applied", true));
  auto diags = j.value("diagnostics", json::array());
  ASSERT_FALSE(diags.empty());
  bool named = false;
  for (const auto& d : diags) {
    if (d.value("text", "").find("SC031") != std::string::npos) {
      named = true;
    }
  }
  EXPECT_TRUE(named) << diags.dump();
  EXPECT_EQ(ReadText(SystemPath()), before);
}

TEST_F(ConfigVerbs, SetInterfaceZoneMovesThePort) {
  ASSERT_EQ(Send("zone_set", {"dmz"}).status,
            proto::ResponseStatus::Ok);
  auto r = Send("iface_set_zone", {"lo", "dmz"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok)
      << (r.error ? r.error->message : "");
  const auto model = Model();
  const auto* i = model.FindInterface("lo");
  ASSERT_NE(i, nullptr);
  EXPECT_EQ(i->zone, "dmz");
  EXPECT_EQ(i->address, "10.10.0.1/24");
}

TEST_F(ConfigVerbs, SetInterfaceZoneRefusesAnUndeclaredZone) {
  auto r = Send("iface_set_zone", {"lo", "nosuch"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find("not declared"),
            std::string::npos);
  // Nothing was written.
  const auto model = Model();
  EXPECT_EQ(model.FindInterface("lo")->zone, "testnet");
}

TEST_F(ConfigVerbs, NoZoneRefusesWhileAPortIsInIt) {
  auto r = Send("zone_delete", {"testnet"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find("lo"), std::string::npos);
  const auto model = Model();
  EXPECT_NE(model.FindZone("testnet"), nullptr);
}

TEST_F(ConfigVerbs, NoInterfaceZoneLeavesThePortDeclared) {
  auto r = Send("iface_del_zone", {"lo"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok)
      << (r.error ? r.error->message : "");
  const auto model = Model();
  const auto* i = model.FindInterface("lo");
  ASSERT_NE(i, nullptr);
  EXPECT_TRUE(i->zone.empty());
  EXPECT_EQ(i->match.value, "00:00:00:00:00:00");
}

// f-confd is what reloads the derived artifacts. With it down the
// files are written and nothing is running them, and the reply has to
// carry that as its own field rather than as a green `applied`.
TEST_F(ConfigVerbs, WithoutConfdTheReplySaysNothingWasReloaded) {
  auto j = Body(Send("zone_set", {"dmz"}));
  EXPECT_EQ(j.value("via", ""), "direct");
  EXPECT_FALSE(j.value("activated", true));
  EXPECT_NE(j.value("activation_note", "").find("not running"),
            std::string::npos);
}

// -- services ----------------------------------------------------------

// The first hour used to need an editor for this block and only this
// block. Building the whole document from verbs is the claim; these
// are the two statements that were missing from it.
TEST_F(ConfigVerbs, TheWholeDocumentCanBeBuiltFromVerbs) {
  WriteText(SystemPath(), "");
  ASSERT_EQ(Send("zone_set", {"testnet"}).status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Send("iface_set_zone", {"lo", "testnet"}).status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Send("iface_set_address", {"lo", "10.10.0.1/24"}).status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Send("dhcp_set",
                 {"testnet", "10.10.0.100-10.10.0.200", "12h"})
                .status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Send("dns_set", {"testnet", "9.9.9.9"}).status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(
      Send("set_reservation",
           {"aa:bb:cc:dd:ee:01", "10.10.0.50", "bench1"})
          .status,
      proto::ResponseStatus::Ok);

  const auto model = Model();
  ASSERT_NE(model.FindZone("testnet"), nullptr);
  ASSERT_NE(model.FindInterface("lo"), nullptr);
  EXPECT_EQ(model.FindInterface("lo")->address, "10.10.0.1/24");
  EXPECT_TRUE(model.ZoneServesDhcp("testnet"));
  EXPECT_TRUE(model.ZoneServesDns("testnet"));
  ASSERT_EQ(model.dhcp.size(), 1u);
  ASSERT_EQ(model.dhcp[0].reservations.size(), 1u);
  EXPECT_EQ(model.dhcp[0].reservations[0].address, "10.10.0.50");
}

// dnsmasq is derived from the zones, so a change to them has to
// regenerate it. This path used to stop at networkd and sysctl: the
// reservation went into the model, the reply said `applied`, and the
// generated config still held the previous one.
TEST_F(ConfigVerbs, ADnsHostIsSetReplacedAndRemovedByItsVerbs) {
  const auto set =
      Send("dns_host_set", {"nas.lab.example", "10.10.0.7"});
  ASSERT_EQ(set.status, proto::ResponseStatus::Ok)
      << (set.error ? set.error->message : "");
  auto model = Model();
  ASSERT_EQ(model.dns_hosts.size(), 1u);
  EXPECT_EQ(model.dns_hosts[0].name, "nas.lab.example");
  EXPECT_EQ(model.dns_hosts[0].address, "10.10.0.7");
  // Named again with another address of the family: replaced.
  ASSERT_EQ(Send("dns_host_set", {"nas.lab.example", "10.10.0.8"}).status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Send("dns_host_set", {"nas.lab.example", "fd00:10::8"}).status,
            proto::ResponseStatus::Ok);
  model = Model();
  ASSERT_EQ(model.dns_hosts.size(), 2u);
  EXPECT_EQ(model.dns_hosts[0].address, "10.10.0.8");
  EXPECT_EQ(model.dns_hosts[1].address, "fd00:10::8");
  // What is not a record is refused, and nothing is written.
  for (const auto& args :
       {std::vector<std::string>{"nas lab", "10.10.0.7"},
        std::vector<std::string>{"nas", "not-an-address"},
        std::vector<std::string>{"nas"},
        std::vector<std::string>{"nas", "10.10.0.7", "extra"}}) {
    EXPECT_NE(Send("dns_host_set", args).status,
              proto::ResponseStatus::Ok);
  }
  EXPECT_EQ(Model().dns_hosts.size(), 2u);
  // `show dns` lists them, and `show services` counts them and says
  // that nothing answers while no zone forwards DNS.
  const auto shown = Send("show_dns", {});
  ASSERT_EQ(shown.status, proto::ResponseStatus::Ok);
  const auto dns = json::parse(
      std::string(shown.data.begin(), shown.data.end()));
  EXPECT_EQ(dns["hosts"],
            (json::array({{{"name", "nas.lab.example"},
                           {"address", "10.10.0.8"}},
                          {{"name", "nas.lab.example"},
                           {"address", "fd00:10::8"}}})));
  EXPECT_TRUE(dns["forwarders"].empty());
  const auto services = Send("show_services", {});
  ASSERT_EQ(services.status, proto::ResponseStatus::Ok);
  const auto sv = json::parse(
      std::string(services.data.begin(), services.data.end()));
  EXPECT_EQ(sv["dns_hosts"], 2);
  EXPECT_EQ(sv["dns_forwarders"], 0);
  // `no dns host` takes every record of the name.
  ASSERT_EQ(Send("dns_host_delete", {"nas.lab.example"}).status,
            proto::ResponseStatus::Ok);
  EXPECT_TRUE(Model().dns_hosts.empty());
  const auto none = Send("dns_host_delete", {"nas.lab.example"});
  ASSERT_NE(none.status, proto::ResponseStatus::Ok);
  ASSERT_TRUE(none.error.has_value());
  EXPECT_NE(none.error->message.find("no host record names"),
            std::string::npos);
}

TEST_F(ConfigVerbs, AServiceChangeRegeneratesTheDnsmasqConfig) {
  ASSERT_EQ(Send("dhcp_set",
                 {"testnet", "10.10.0.100-10.10.0.200", "12h"})
                .status,
            proto::ResponseStatus::Ok);
  const std::filesystem::path conf = cfg_.dnsmasq_conf;
  ASSERT_TRUE(std::filesystem::exists(conf));
  EXPECT_NE(ReadText(conf).find("10.10.0.100,10.10.0.200"),
            std::string::npos)
      << ReadText(conf);

  ASSERT_EQ(Send("set_reservation",
                 {"aa:bb:cc:dd:ee:02", "10.10.0.51"})
                .status,
            proto::ResponseStatus::Ok);
  EXPECT_NE(ReadText(conf).find("10.10.0.51"), std::string::npos)
      << "the reservation is in the model but not in the artifact "
         "the daemon reads";
}

TEST_F(ConfigVerbs, SetDhcpRefusesAZoneThatIsNotDeclared) {
  const auto before = ReadText(SystemPath());
  auto r = Send("dhcp_set", {"nope", "10.30.0.1-10.30.0.9"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_EQ(ReadText(SystemPath()), before);
}

// -- what a DHCP server hands out, verb by verb -------------------------

TEST_F(ConfigVerbs, SetDhcpTakesSeveralPools) {
  ASSERT_EQ(Send("dhcp_set",
                 {"testnet",
                  "10.10.0.100-10.10.0.120,10.10.0.140-10.10.0.150",
                  "30m"})
                .status,
            proto::ResponseStatus::Ok);
  const auto model = Model();
  ASSERT_EQ(model.dhcp.size(), 1u);
  EXPECT_EQ(model.dhcp[0].Ranges().size(), 2u);
  EXPECT_EQ(model.dhcp[0].lease_seconds, 1800u);
  const auto conf = ReadText(cfg_.dnsmasq_conf);
  EXPECT_NE(conf.find("10.10.0.140,10.10.0.150"), std::string::npos)
      << conf;
}

TEST_F(ConfigVerbs, SetDhcpTakesANetwork) {
  ASSERT_EQ(Send("dhcp_set", {"testnet", "10.10.0.0/24", "12h"}).status,
            proto::ResponseStatus::Ok);
  // The document says what was typed; dnsmasq gets the addresses.
  EXPECT_NE(ReadText(SystemPath()).find("range: 10.10.0.0/24\n"),
            std::string::npos)
      << ReadText(SystemPath());
  EXPECT_EQ(Model().dhcp[0].lease_seconds, 43200u);
  const auto conf = ReadText(cfg_.dnsmasq_conf);
  EXPECT_NE(conf.find("10.10.0.2,10.10.0.254,255.255.255.0"),
            std::string::npos)
      << conf;
  // With a pair beside it, and the lease after both.
  ASSERT_EQ(Send("dhcp_set", {"testnet", "10.10.0.0/25,",
                              "10.10.0.200-10.10.0.210", "30m"})
                .status,
            proto::ResponseStatus::Ok);
  EXPECT_EQ(Model().dhcp[0].Ranges().size(), 2u);
  EXPECT_EQ(Model().dhcp[0].lease_seconds, 1800u);
}

TEST_F(ConfigVerbs, SetDhcpSaysWhyANetworkIsNotAPool) {
  const auto before = ReadText(SystemPath());
  struct Case {
    const char* range;
    const char* says;
  };
  for (const auto& c : std::vector<Case>{
           {"10.10.0.4/31",
            "10.10.0.4/31 is too small to hand addresses out of: a "
            "prefix needs to be /30 or wider"},
           {"10.10.0.9/32",
            "10.10.0.9/32 is too small to hand addresses out of: a "
            "prefix needs to be /30 or wider"},
           {"10.10.0.5/24",
            "10.10.0.5/24 has host bits set: the network is "
            "10.10.0.0/24"},
           {"10.10.0.7",
            "10.10.0.7 is not a range of two IPv4 addresses or a "
            "prefix, like 192.0.2.100-192.0.2.200 or 192.0.2.0/24"},
       }) {
    auto r = Send("dhcp_set", {"testnet", c.range});
    ASSERT_EQ(r.status, proto::ResponseStatus::Error) << c.range;
    ASSERT_TRUE(r.error.has_value());
    EXPECT_EQ(r.error->message, c.says) << c.range;
    EXPECT_EQ(ReadText(SystemPath()), before) << c.range;
  }
  // Wider than the zone's own /24: the validator's diagnostic, which
  // names both.
  const auto j = Body(Send("dhcp_set", {"testnet", "10.10.0.0/23"}));
  EXPECT_FALSE(j.value("applied", true));
  bool named = false;
  for (const auto& d : j.value("diagnostics", json::array())) {
    if (d.value("text", "").find(
            "SC026") != std::string::npos &&
        d.value("text", "").find(
            "dhcp range 10.10.0.0/23 is outside zone 'testnet' subnet "
            "10.10.0.0/24") != std::string::npos) {
      named = true;
    }
  }
  EXPECT_TRUE(named) << j.dump();
  EXPECT_EQ(ReadText(SystemPath()), before);
}

TEST_F(ConfigVerbs, EveryDhcpKeyHasAVerbAndADefaultToGoBackTo) {
  ASSERT_EQ(Send("dhcp_set", {"testnet", "10.10.0.100-10.10.0.200"})
                .status,
            proto::ResponseStatus::Ok);
  struct Case {
    const char* wire;
    std::vector<std::string> args;
  };
  const std::vector<Case> cases = {
      {"dhcp_dns_set", {"testnet", "10.10.0.1", "9.9.9.9"}},
      {"dhcp_ntp_set", {"testnet", "10.10.0.7"}},
      {"dhcp_gateway_set", {"testnet", "10.10.0.254"}},
      {"dhcp_domain_set", {"testnet", "lab.example"}},
      {"dhcp_search_set", {"testnet", "lab.example", "example.com"}},
      {"dhcp_lease_set", {"testnet", "30m"}},
      {"dhcp_static_set", {"testnet", "on"}},
      {"dhcp_option_set", {"testnet", "66", "10.10.0.5"}},
      {"dhcp_option_set",
       {"testnet", "121", "10.20.0.0/16,", "10.10.0.254"}},
  };
  for (const auto& c : cases) {
    auto r = Send(c.wire, c.args);
    ASSERT_EQ(r.status, proto::ResponseStatus::Ok)
        << c.wire << ": " << (r.error ? r.error->message : "");
  }
  auto model = Model();
  const auto& d = model.dhcp[0];
  EXPECT_EQ(d.dns_servers,
            (std::vector<std::string>{"10.10.0.1", "9.9.9.9"}));
  EXPECT_EQ(d.ntp_servers, std::vector<std::string>{"10.10.0.7"});
  EXPECT_EQ(d.gateway, "10.10.0.254");
  EXPECT_EQ(d.domain, "lab.example");
  EXPECT_EQ(d.search.size(), 2u);
  EXPECT_EQ(d.lease_seconds, 1800u);
  EXPECT_TRUE(d.static_only);
  ASSERT_EQ(d.options.size(), 2u);
  // Words typed with spaces after the commas are still one value.
  EXPECT_EQ(d.options[1].value, "10.20.0.0/16,10.10.0.254");
  const auto conf = ReadText(cfg_.dnsmasq_conf);
  EXPECT_NE(conf.find("option:router,10.10.0.254"), std::string::npos);
  EXPECT_NE(conf.find(",121,10.20.0.0/16,10.10.0.254"),
            std::string::npos)
      << conf;
  EXPECT_NE(conf.find("dhcp-ignore=tag:lo,tag:!known"),
            std::string::npos);

  // Naming nothing puts the default back, and says which.
  auto back = Send("dhcp_gateway_set", {"testnet"});
  ASSERT_EQ(back.status, proto::ResponseStatus::Ok);
  EXPECT_EQ(Body(back).value("value", ""), "this box");
  ASSERT_EQ(Send("dhcp_static_set", {"testnet", "off"}).status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Send("dhcp_option_delete", {"testnet", "66"}).status,
            proto::ResponseStatus::Ok);
  model = Model();
  EXPECT_TRUE(model.dhcp[0].gateway.empty());
  EXPECT_FALSE(model.dhcp[0].static_only);
  EXPECT_EQ(model.dhcp[0].options.size(), 1u);
}

TEST_F(ConfigVerbs, ADhcpKeyTheValidatorRefusesChangesNothing) {
  ASSERT_EQ(Send("dhcp_set", {"testnet", "10.10.0.100-10.10.0.200"})
                .status,
            proto::ResponseStatus::Ok);
  const auto before = ReadText(SystemPath());
  // Off the segment: the edit writes it, the validator refuses it,
  // and the file is as it was.
  auto r = Send("dhcp_gateway_set", {"testnet", "10.77.0.1"});
  EXPECT_EQ(ReadText(SystemPath()), before);
  const auto said = r.error ? r.error->message
                            : Body(r).dump();
  EXPECT_NE(said.find("SC033"), std::string::npos) << said;
  // An option the model has a key for.
  r = Send("dhcp_option_set", {"testnet", "6", "9.9.9.9"});
  EXPECT_EQ(ReadText(SystemPath()), before);
  // Not an option number at all.
  r = Send("dhcp_option_set", {"testnet", "boot", "x"});
  EXPECT_EQ(r.status, proto::ResponseStatus::Error);
  r = Send("dhcp_static_set", {"testnet"});
  EXPECT_EQ(r.status, proto::ResponseStatus::Error);
}

TEST_F(ConfigVerbs, ShowDhcpSaysWhatAClientIsHandedDefaultsApplied) {
  auto none = Body(Send("show_dhcp"));
  EXPECT_TRUE(none.value("servers", json::array()).empty());
  ASSERT_EQ(Send("dhcp_set", {"testnet", "10.10.0.100-10.10.0.200"})
                .status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(
      Send("set_reservation", {"aa:bb:cc:dd:ee:01", "10.10.0.50", "b1"})
          .status,
      proto::ResponseStatus::Ok);
  auto j = Body(Send("show_dhcp"));
  ASSERT_EQ(j["servers"].size(), 1u);
  const auto& s = j["servers"][0];
  EXPECT_EQ(s.value("zone", ""), "testnet");
  EXPECT_EQ(s.value("gateway", ""), "10.10.0.1");
  EXPECT_TRUE(s.value("gateway_is_box", false));
  // No forwarder on the zone: no resolver is handed out, and the view
  // does not pretend one is.
  EXPECT_TRUE(s["dns"].empty());
  EXPECT_EQ(s["reservations"].size(), 1u);
  EXPECT_EQ(s.value("lease", ""), "12h");

  ASSERT_EQ(Send("dns_set", {"testnet", "9.9.9.9"}).status,
            proto::ResponseStatus::Ok);
  j = Body(Send("show_dhcp", {"testnet"}));
  EXPECT_EQ(j["servers"][0]["dns"], json::array({"10.10.0.1"}));
  EXPECT_TRUE(j["servers"][0].value("dns_is_box", false));
  EXPECT_EQ(Send("show_dhcp", {"nope"}).status,
            proto::ResponseStatus::Error);
}

// -- who starts what the verbs bind -----------------------------------
//
// The finding these close: `set dhcp` wrote the model, regenerated
// `dnsmasq.conf`, answered `applied: yes` — and nothing on the box
// started the unit that serves it. `systemctl enable --now` occurred
// in `firstboot.py` and nowhere else, so the unit set was a snapshot
// of whatever the model bound at provisioning time.
//
// The apply path owns it now. These run through the real transport,
// the real reconcile and a real subprocess to a fake systemctl that
// keeps a unit table, so the transition is measured rather than
// asserted about a mock.

TEST_F(ConfigVerbs, SetDhcpStartsTheUnitThatServesIt) {
  // The state a factory box is in: installed, disabled, stopped.
  ASSERT_EQ(Unit("f-dnsmasq.service", "active"), "inactive");

  auto r = Send("dhcp_set",
                {"testnet", "10.10.0.100-10.10.0.200", "12h"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok)
      << (r.error ? r.error->message : "");

  // The box, not the reply.
  EXPECT_EQ(Unit("f-dnsmasq.service", "active"), "active");
  EXPECT_EQ(Unit("f-dnsmasq.service", "enabled"), "enabled");

  // And the reply says so, in a state read back out of systemd.
  auto j = Body(r);
  ASSERT_TRUE(j.contains("services")) << j.dump(2);
  json dm;
  for (const auto& row : j["services"]) {
    if (row.value("unit", "") == "f-dnsmasq.service") dm = row;
  }
  ASSERT_FALSE(dm.is_null());
  EXPECT_TRUE(dm.value("wanted", false));
  EXPECT_EQ(dm.value("before", ""), "STOPPED");
  EXPECT_EQ(dm.value("after", ""), "running");
  EXPECT_EQ(dm.value("command", ""),
            "systemctl enable --now f-dnsmasq.service");
  EXPECT_TRUE(dm.value("ok", false));
  EXPECT_TRUE(j.value("services_ok", false));
}

// The other direction, which nothing did before either: a box that
// goes on answering DHCP after `no dhcp` is the same defect.
TEST_F(ConfigVerbs, NoDhcpStopsTheUnitWhenNothingElseNeedsIt) {
  ASSERT_EQ(Send("dhcp_set", {"testnet", "10.10.0.100-10.10.0.200"})
                .status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Unit("f-dnsmasq.service", "active"), "active");

  auto r = Send("dhcp_delete", {"testnet"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok)
      << (r.error ? r.error->message : "");
  EXPECT_EQ(Unit("f-dnsmasq.service", "active"), "inactive");
  EXPECT_EQ(Unit("f-dnsmasq.service", "enabled"), "disabled");
}

// dnsmasq is one daemon for two services. Removing DHCP while DNS is
// still bound must leave it running — and restart it, because the
// configuration it reads has just changed under it.
TEST_F(ConfigVerbs, NoDhcpLeavesTheUnitUpWhenDnsIsStillBound) {
  ASSERT_EQ(Send("dhcp_set", {"testnet", "10.10.0.100-10.10.0.200"})
                .status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Send("dns_set", {"testnet", "9.9.9.9"}).status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Unit("f-dnsmasq.service", "active"), "active");

  auto r = Send("dhcp_delete", {"testnet"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok)
      << (r.error ? r.error->message : "");
  EXPECT_EQ(Unit("f-dnsmasq.service", "active"), "active");
  auto j = Body(r);
  json dm;
  for (const auto& row : j["services"]) {
    if (row.value("unit", "") == "f-dnsmasq.service") dm = row;
  }
  ASSERT_FALSE(dm.is_null());
  EXPECT_EQ(dm.value("action", ""), "restarted");
}

// An apply can now fail in a new way, and it must be visible. The
// configuration is on disk and the service will not run: that is not
// a success with a footnote.
TEST_F(ConfigVerbs, AServiceThatWillNotStartMakesTheReplyAnError) {
  WriteText(units_, R"({
  "f-dnsmasq.service": {"active": "inactive", "on_start": "fail"}
})");
  auto r = Send("dhcp_set", {"testnet", "10.10.0.100-10.10.0.200"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_EQ(r.error->code, "service_not_running");
  EXPECT_NE(r.error->message.find("f-dnsmasq.service"),
            std::string::npos)
      << r.error->message;
  EXPECT_NE(r.error->message.find("FAILED"), std::string::npos)
      << r.error->message;
  // The edit is on disk — the error is about the service, and saying
  // otherwise would send the operator to re-run a command that
  // already worked.
  EXPECT_TRUE(Model().ZoneServesDhcp("testnet"));
}

// `systemctl enable --now` exits 0 for a unit that started, crashed
// and entered auto-restart. The reply must not be built from that.
TEST_F(ConfigVerbs, ACrashLoopingServiceIsNotReportedAsStarted) {
  WriteText(units_, R"({
  "f-dnsmasq.service": {"active": "inactive",
                        "on_start": "crashloop"}
})");
  auto r = Send("dhcp_set", {"testnet", "10.10.0.100-10.10.0.200"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error)
      << "systemctl exited 0; the unit is in auto-restart";
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find("RESTARTING"), std::string::npos)
      << r.error->message;
}

// A unit that is not installed is not a unit that failed. The operator
// is told which, because they are different things to go and fix.
TEST_F(ConfigVerbs, AnUninstalledUnitSaysSoRatherThanFailed) {
  WriteText(units_, "{}");
  auto r = Send("dhcp_set", {"testnet", "10.10.0.100-10.10.0.200"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find("NOT INSTALLED"), std::string::npos)
      << r.error->message;
  // The three bad endings differ. A screen that renders them alike is
  // the blank-row defect wearing a third hat.
  WriteText(units_, R"({
  "f-dnsmasq.service": {"active": "inactive", "on_start": "fail"}
})");
  WriteText(SystemPath(), kSystem);
  auto failed = Send("dhcp_set",
                     {"testnet", "10.10.0.100-10.10.0.200"});
  ASSERT_TRUE(failed.error.has_value());
  EXPECT_NE(failed.error->message, r.error->message);
}

// A verb that binds nothing must not disturb a unit, and a box where
// nothing is bound must stay quiet.
TEST_F(ConfigVerbs, AVerbThatBindsNoServiceStartsNothing) {
  auto r = Send("zone_set", {"dmz"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok);
  EXPECT_EQ(Unit("f-dnsmasq.service", "active"), "inactive");
  auto j = Body(r);
  EXPECT_EQ(j.value("services_note", "x"), "");
  EXPECT_TRUE(j.value("services_ok", false));
}

// -- policy -----------------------------------------------------------

TEST_F(ConfigVerbs, ShowPolicyNumbersTheStatements) {
  auto j = Body(Send("show_policy"));
  auto blocks = j.value("blocks", json::array());
  ASSERT_EQ(blocks.size(), 1u);
  EXPECT_EQ(blocks[0].value("zone", ""), "testnet");
  auto stmts = blocks[0].value("statements", json::array());
  ASSERT_EQ(stmts.size(), 4u);
  EXPECT_EQ(stmts[0].value("index", 0), 1);
  EXPECT_EQ(stmts[3].value("text", ""), "default drop");
  EXPECT_FALSE(stmts[3].value("guarded", true));
  // The reply used to carry a caveat saying the source is not
  // necessarily the running policy and to go and look elsewhere. It
  // makes the comparison now instead: fd's own answer, and a verdict
  // on whether the file on disk is still the policy in the packet
  // path. fd is not running in this fixture, so the verdict is
  // `cannot_tell` — never `match`, which is the answer that would
  // reassure an operator about a comparison nobody made.
  ASSERT_TRUE(j.contains("loaded"));
  EXPECT_FALSE(j["loaded"].value("answered", true));
  EXPECT_EQ(j["loaded"].value("drift", ""), "cannot_tell");
  EXPECT_FALSE(j["loaded"].value("drift_text", "").empty());
}

TEST_F(ConfigVerbs, SetRuleWritesThePolicyFile) {
  auto r = SendInSession("set_rule", {"testnet", "allow", "tcp", "443"});
  // In the candidate, and said to be: saved, not running, and which
  // command loads it.
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok)
      << (r.error ? r.error->message : "");
  const auto body = Body(r);
  EXPECT_TRUE(body.value("saved", false));
  EXPECT_FALSE(body.value("activated", true));
  EXPECT_NE(body.value("note", "").find("commit confirmed"),
            std::string::npos);

  auto view = f::policy::ReadPolicy(ReadText(PolicyPath()));
  bool found = false;
  for (const auto* s : view.InZone("testnet")) {
    if (s->text ==
        "allow if pkt.proto == tcp and pkt.dst_port == 443") {
      found = true;
      // Above `default drop`, or it could never match.
      EXPECT_LT(s->index, 5);
    }
  }
  EXPECT_TRUE(found);
}

// Outside a session a policy verb is a one-edit change applied with a
// confirm window, and the window is fd's. With no fd there is no
// window, so there is no change: the file is not written and left for
// a cold start to disagree with. (It used to be saved and reported as
// "saved, but UNCHANGED".)
TEST_F(ConfigVerbs, OutsideASessionNothingIsWrittenWithoutFd) {
  const auto before = ReadText(PolicyPath());
  for (const auto& [verb, args] :
       std::vector<std::pair<std::string, std::vector<std::string>>>{
           {"set_rule", {"testnet", "allow", "tcp", "443"}},
           {"no_rule", {"testnet", "3"}}}) {
    auto r = Send(verb, args);
    ASSERT_EQ(r.status, proto::ResponseStatus::Error) << verb;
    ASSERT_TRUE(r.error.has_value());
    EXPECT_EQ(r.error->code, "no_daemon") << r.error->message;
    EXPECT_NE(r.error->message.find("fd is not running"),
              std::string::npos)
        << r.error->message;
    EXPECT_EQ(ReadText(PolicyPath()), before) << verb;
  }
}

// The compiler is the authority, and it gets the last word *before*
// the write. A policy that does not compile never reaches the file a
// cold start would load.
TEST_F(ConfigVerbs, ARuleThatWillNotCompileNeverReachesTheFile) {
  cfg_.fwl_path = (dir_ / "fwl-no").string();
  const auto before = ReadText(PolicyPath());
  auto r = Send("set_rule", {"testnet", "allow", "tcp", "443"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find("E001"), std::string::npos);
  EXPECT_EQ(ReadText(PolicyPath()), before);
}

TEST_F(ConfigVerbs, NoRuleRemovesTheStatementItWasGiven) {
  auto before = f::policy::ReadPolicy(ReadText(PolicyPath()))
                    .InZone("testnet")
                    .size();
  SendInSession("no_rule", {"testnet", "3"});
  auto view = f::policy::ReadPolicy(ReadText(PolicyPath()));
  EXPECT_EQ(view.InZone("testnet").size(), before - 1);
  for (const auto* s : view.InZone("testnet")) {
    EXPECT_EQ(s->text.find("dst_port == 22"), std::string::npos);
  }
}

// `insert rule`: FWL as written, at the place asked, with what the
// form cannot hold (a conntrack match, a port range) and a comment.
TEST_F(ConfigVerbs, InsertRulePutsTheFwlGivenWhereItIsAsked) {
  const auto both = SendAllInSession(
      {{"insert_rule",
        {"testnet", "at", "2", "drop", "if", "pkt.proto", "==", "tcp",
         "and", "pkt.dst_port", "in", "6000..6010"}},
       {"insert_rule",
        {"testnet", "replace", "4", "allow", "if", "pkt.proto", "==",
         "tcp", "and", "pkt.dst_port", "==", "2222"}}});
  ASSERT_EQ(both.size(), 2u);
  const auto& r = both[0];
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok)
      << (r.error ? r.error->message : "");
  const auto body = Body(r);
  EXPECT_EQ(body.value("action", ""), "insert rule at 2");
  EXPECT_EQ(body.value("line", 0), 7);
  const auto view = f::policy::ReadPolicy(ReadText(PolicyPath()));
  const auto stmts = view.InZone("testnet");
  ASSERT_EQ(stmts.size(), 5u);
  EXPECT_EQ(stmts[1]->text,
            "drop if pkt.proto == tcp and pkt.dst_port in 6000..6010");
  EXPECT_EQ(stmts[2]->text,
            "allow if conntrack(pkt).state in [established, related]");
  // `replace` puts it in place of a statement.
  const auto& again = both[1];
  ASSERT_EQ(again.status, proto::ResponseStatus::Ok)
      << (again.error ? again.error->message : "");
  EXPECT_NE(ReadText(PolicyPath()).find("pkt.dst_port == 2222\n"),
            std::string::npos);
  EXPECT_EQ(ReadText(PolicyPath()).find("pkt.dst_port == 22\n"),
            std::string::npos);
}

// The compiler's line and column are said on the FWL that was given,
// and nothing is written.
TEST_F(ConfigVerbs, InsertRuleSaysTheProblemOnTheTextGiven) {
  WriteFakeFwl(dir_ / "fwl-paste", 1,
               "error: 7:10: unknown field pkt.prot");
  cfg_.fwl_path = (dir_ / "fwl-paste").string();
  const auto before = ReadText(PolicyPath());
  auto r = SendInSession("insert_rule",
                         {"testnet", "at", "2", "drop", "if", "pkt.prot",
                          "==", "tcp"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find(
                "line 1:10 of the FWL given: unknown field pkt.prot"),
            std::string::npos)
      << r.error->message;
  EXPECT_EQ(ReadText(PolicyPath()), before);
  // A block header is not a statement of the block.
  cfg_.fwl_path = (dir_ / "fwl-ok").string();
  auto header = Send("insert_rule", {"testnet", "@xdp(lan)"});
  ASSERT_EQ(header.status, proto::ResponseStatus::Error);
  EXPECT_NE(header.error->message.find("opens a block"), std::string::npos);
}

TEST_F(ConfigVerbs, SetRuleRefusesAZoneThePolicyDoesNotHave) {
  const auto before = ReadText(PolicyPath());
  auto r = Send("set_rule", {"dmz", "allow", "icmp"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_EQ(ReadText(PolicyPath()), before);
}

// -- port forwards -----------------------------------------------------

// The inside zone is derived from the system configuration, never
// asked for: a `redirect` naming the wrong zone puts frames somewhere
// nothing inspects them, and the model already knows which segment an
// address belongs to.
class Forwards : public ConfigVerbs {
 protected:
  void SetUp() override {
    ConfigVerbs::SetUp();
    WriteText(SystemPath(), R"(zones:
  wan:
  testnet:

interfaces:
  lo:
    mac: "00:00:00:00:00:00"
    address: 10.10.0.1/24
    zone: testnet
  lo1:
    mac: "00:00:00:00:00:01"
    address: 192.0.2.5/24
    zone: wan
)");
    WriteText(PolicyPath(), R"(zone wan = [lo1]
zone testnet = [lo]

@xdp(wan)

allow if conntrack(pkt).state in [established, related]

default drop

@xdp(testnet)

allow if pkt.dst_ip == 10.10.0.1
masquerade
redirect to wan

default drop
)");
  }
};

TEST_F(Forwards, WritesBothHalvesAndDerivesTheInsideZone) {
  auto r = SendInSession("set_forward",
                         {"wan", "tcp", "80", "10.10.0.20:8080"});
  // In a session, so it is in the candidate. The file is what the
  // assertion is about.
  EXPECT_EQ(r.status, proto::ResponseStatus::Ok)
      << (r.error ? r.error->message : "");

  auto view = f::policy::ReadPolicy(ReadText(PolicyPath()));
  std::string dnat;
  std::string redirect;
  for (const auto* s : view.InZone("wan")) {
    if (s->verb == f::policy::Verb::kTranslate) dnat = s->text;
    if (s->verb == f::policy::Verb::kRedirect) redirect = s->text;
  }
  EXPECT_EQ(dnat,
            "dnat to 10.10.0.20:8080 if pkt.proto == tcp and "
            "pkt.dst_port == 80");
  EXPECT_EQ(redirect,
            "redirect to testnet if pkt.proto == tcp and "
            "pkt.dst_port == 80");
}

TEST_F(Forwards, RefusesATargetNoZoneHolds) {
  const auto before = ReadText(PolicyPath());
  auto r = Send("set_forward",
                {"wan", "tcp", "80", "203.0.113.9:8080"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find("not in the subnet"),
            std::string::npos);
  EXPECT_EQ(ReadText(PolicyPath()), before);
}

TEST_F(Forwards, NoForwardRemovesBothHalves) {
  Send("set_forward", {"wan", "tcp", "80", "10.10.0.20:8080"});
  Send("no_forward", {"wan", "tcp", "80"});
  auto view = f::policy::ReadPolicy(ReadText(PolicyPath()));
  for (const auto* s : view.InZone("wan")) {
    EXPECT_EQ(s->text.find("dst_port == 80"), std::string::npos)
        << s->text;
  }
}

// -- the surface that used to lie --------------------------------------

// `set <path> <value>` parsed its arguments, answered `status: set`,
// and wrote nothing anywhere. It is no longer a registered command,
// and the handler refuses by name so anything still sending the wire
// verb is told where the real ones are.
TEST_F(ConfigVerbs, SchemaPathSetIsRefusedRatherThanAcknowledged) {
  auto r = Send("set", {"daemon.log_level", "debug"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find("changed nothing"),
            std::string::npos);
}

TEST_F(ConfigVerbs, SchemaPathDeleteIsRefusedToo) {
  auto r = Send("delete", {"daemon.log_level"});
  EXPECT_EQ(r.status, proto::ResponseStatus::Error);
}

// An empty commit history and no commit history are different facts,
// and only one of them was ever being reported.
TEST_F(ConfigVerbs, ShowCommitsSaysWhenThereIsNoRecorder) {
  auto r = Send("show_commits");
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find("f-confd"), std::string::npos);
}

// A recorded revision you cannot return to is not a way back, and
// with no recorder there is no revision either. Both are said.
TEST_F(ConfigVerbs, RollbackSystemSaysWhenThereIsNothingToRollBackTo) {
  auto r = Send("rollback_system");
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find("f-confd"), std::string::npos);
}

// -- discoverability ---------------------------------------------------

TEST(FwSurface, EveryCommandCarriesHelp) {
  auto adapter = fw::NewFwAdapter();
  for (const auto& c : adapter->Commands()) {
    EXPECT_FALSE(c.help.empty()) << c.path << " has no help";
  }
}

// The verbs the rehearsal could not find, present by name.
TEST(FwSurface, TheConfigurationVerbsExist) {
  auto adapter = fw::NewFwAdapter();
  std::set<std::string> paths;
  for (const auto& c : adapter->Commands()) paths.insert(c.path);
  for (const auto* want :
       {"set zone", "no zone", "set interface zone",
        "no interface zone", "set dhcp", "no dhcp", "set dns",
        "no dns", "show policy", "set rule", "no rule",
        "set forward", "no forward", "rollback system",
        "show commits"}) {
    EXPECT_TRUE(paths.contains(want)) << want;
  }
}

// The framework's candidate family is not registered wholesale any
// more; these are the ones this product never implemented.
TEST(FwSurface, TheVerbsThatDidNothingAreGone) {
  auto adapter = fw::NewFwAdapter();
  std::set<std::string> paths;
  for (const auto& c : adapter->Commands()) paths.insert(c.path);
  for (const auto* gone :
       {"set", "delete", "save", "load factory", "rollback previous",
        "rollback to", "show configs"}) {
    EXPECT_FALSE(paths.contains(gone)) << gone;
  }
}

// `commit confirmed` and `confirm` were on that list: the framework's
// spoke to a daemon this product does not have. They are back as this
// adapter's own, with the rest of the pipeline the console has.
TEST(FwSurface, TheChangePipelineIsRegistered) {
  auto adapter = fw::NewFwAdapter();
  std::map<std::string, einheit::cli::CommandSpec> by_path;
  for (const auto& c : adapter->Commands()) by_path[c.path] = c;
  for (const auto* want :
       {"configure", "show diff", "show diff system", "check", "test",
        "commit", "commit confirmed", "confirm", "rollback now",
        "extend", "rollback candidate", "discard system"}) {
    EXPECT_TRUE(by_path.contains(want)) << want;
  }
  // The wire names the framework's shell keys its session on.
  EXPECT_EQ(by_path["commit confirmed"].wire_command, "commit_confirmed");
  EXPECT_TRUE(by_path["commit confirmed"].requires_session);
  // Confirming and reverting need no session: they are what a second
  // login does after the first one was cut off.
  EXPECT_FALSE(by_path["confirm"].requires_session);
  EXPECT_FALSE(by_path["rollback now"].requires_session);
  // One rule for both clients: an operator may change the box.
  for (const auto* path :
       {"configure", "commit", "commit confirmed", "confirm",
        "rollback now", "extend", "set rule", "no rule", "set forward",
        "apply system", "apply system confirmed", "rollback system"}) {
    EXPECT_EQ(by_path[path].role,
              einheit::cli::RoleGate::OperatorOrAdmin)
        << path;
  }
  // And what the console offers no operator stays an admin's.
  for (const auto* path :
       {"set ui user", "no ui user", "configure force",
        "clear configure lock"}) {
    EXPECT_EQ(by_path[path].role, einheit::cli::RoleGate::AdminOnly)
        << path;
  }
}

// After a split the policy is a directory. Reading it as one file
// throws ("basic_filebuf::underflow ... Is a directory"), which took
// down Settings, Monitoring in the console; the CLI's metrics and SSH
// views read it the same way.
TEST_F(ConfigVerbs, MetricsAndSshReadAPolicyDirectory) {
  const auto dir = dir_ / "policy";
  WriteText(dir / "main.fw",
            "zone testnet = [lo]\nimport \"zones/testnet.fw\"\n");
  WriteText(dir / "zones" / "testnet.fw",
            std::string(kPolicy).substr(std::string(kPolicy).find('@')));
  std::filesystem::remove(PolicyPath());
  cfg_.fw_source = dir.string();

  auto metrics = Send("show_metrics");
  ASSERT_EQ(metrics.status, proto::ResponseStatus::Ok)
      << (metrics.error ? metrics.error->message : "");
  EXPECT_TRUE(Body(metrics).contains("port")) << Body(metrics).dump();

  auto ssh = Send("show_ssh");
  ASSERT_EQ(ssh.status, proto::ResponseStatus::Ok)
      << (ssh.error ? ssh.error->message : "");
  // The zones come from the directory's text, so testnet is there and
  // admits SSH on 22 as its file says.
  const auto zones = Body(ssh).value("zones", json::array());
  ASSERT_EQ(zones.size(), 1U) << zones.dump();
  EXPECT_EQ(zones[0].value("zone", ""), "testnet");
  EXPECT_TRUE(zones[0].value("admits", false));
}

}  // namespace
