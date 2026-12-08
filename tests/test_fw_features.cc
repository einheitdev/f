/// @file test_fw_features.cc
/// @brief The feature switches in the CLI: which commands a box
///     registers, what typing a hidden one answers, `show features`,
///     and the transport's own refusal.
///
/// "Hidden" is asserted where an operator would look: the command
/// list, the `help` overview, completion, `help <command>`. And every
/// "absent on a host" is paired with "present on an appliance", so a
/// command that was simply renamed away cannot pass as hidden.

#include <gtest/gtest.h>

#include <unistd.h>

#include <chrono>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/adapter.h"
#include "adapters/fw/feature_gate.h"
#include "adapters/fw/help_topics.h"
#include "adapters/fw/transport.h"
#include "einheit/cli/command_tree.h"
#include "einheit/cli/help.h"
#include "einheit/cli/protocol/envelope.h"
#include "f/sysconfig/features.h"

namespace {

using std::chrono_literals::operator""s;
using json = nlohmann::json;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace fw = einheit::adapters::fw;
namespace sc = f::sysconfig;
using sc::Feature;

constexpr const char* kSource = "/etc/f/features.yaml";

auto Set(const std::string& text) -> sc::FeatureSet {
  return sc::ParseFeatures(text, kSource);
}

auto Paths(const sc::FeatureSet& features) -> std::set<std::string> {
  std::set<std::string> out;
  for (const auto& c : fw::NewFwAdapter(features)->Commands()) {
    out.insert(c.path);
  }
  return out;
}

auto Tree(const sc::FeatureSet& features) -> cli::CommandTree {
  cli::CommandTree tree;
  for (auto& c : fw::NewFwAdapter(features)->Commands()) {
    (void)cli::Register(tree, std::move(c));
  }
  return tree;
}

/// What only an appliance configures.
const std::vector<std::string> kApplianceOnly = {
    "set address", "no address",   "set mtu",         "set link",
    "set route",   "no route",     "set vlan",        "no vlan",
    "set hostname", "no hostname", "set timezone",    "no timezone",
    "set dhcp",    "no dhcp",      "set dhcp dns",    "set reservation",
    "no reservation", "show leases", "show device",   "set dns",
    "no dns",      "set ntp",      "no ntp",          "show time",
    "show services", "set log remote", "no log remote",
};

// -- the table --------------------------------------------------------

TEST(FeatureGate, EveryGatedWireIsACommandThatExists) {
  // A typing mistake in the table would gate nothing and say nothing.
  std::set<std::string> wires;
  for (const auto& c : fw::NewFwAdapter()->Commands()) {
    wires.insert(c.wire_command);
  }
  for (const auto& wire : fw::GatedWires()) {
    EXPECT_TRUE(wires.contains(wire))
        << "'" << wire << "' is gated in feature_gate.cc and no "
        << "command has that wire name";
  }
}

TEST(FeatureGate, EveryFeatureGatesSomething) {
  std::set<Feature> used;
  for (const auto& wire : fw::GatedWires()) {
    const auto need = fw::NeedOfWire(wire);
    used.insert(need.all.begin(), need.all.end());
    used.insert(need.any.begin(), need.any.end());
  }
  // A switch may hide only something of the console's (web-terminal:
  // its button, its page and its socket).
  for (const auto& surface : fw::ConsoleSurfaces()) {
    used.insert(surface.need.all.begin(), surface.need.all.end());
    used.insert(surface.need.any.begin(), surface.need.any.end());
  }
  for (const auto& row : sc::FeatureTable()) {
    EXPECT_TRUE(used.contains(row.id))
        << row.key << " is a switch that hides no command and no part of "
                      "the console";
  }
}

TEST(FeatureGate, TheLabelSaysBothEitherOrAlways) {
  EXPECT_EQ(fw::FeatureLabel("dhcp_set"), "dhcp");
  EXPECT_EQ(fw::FeatureLabel("set_table"), "policy-edit + tables");
  EXPECT_EQ(fw::FeatureLabel("show_services"), "dhcp / dns / ntp");
  EXPECT_EQ(fw::FeatureLabel("apply_system"), "any system");
  EXPECT_EQ(fw::FeatureLabel("show_status"), "");
}

// -- which commands a box has -----------------------------------------

TEST(FeatureCommands, TheApplianceHasEveryCommand) {
  EXPECT_EQ(Paths(sc::FeatureSet{}), Paths(Set("profile: appliance\n")));
  std::set<std::string> all;
  for (const auto& c : fw::NewFwAdapter()->Commands()) {
    all.insert(c.path);
  }
  EXPECT_EQ(Paths(sc::FeatureSet{}), all);
  for (const auto& path : kApplianceOnly) {
    EXPECT_TRUE(all.contains(path)) << path;
  }
}

TEST(FeatureCommands, AHostHasNoneOfWhatTheApplianceConfigures) {
  const auto paths = Paths(Set("profile: host\n"));
  for (const auto& path : kApplianceOnly) {
    EXPECT_FALSE(paths.contains(path)) << "`" << path << "` is "
                                       << "registered on a host";
  }
  // What a host firewall is for is all still there.
  for (const char* path :
       {"show status", "show features", "show system", "set zone",
        "set interface zone", "apply system confirmed", "configure",
        "set rule", "commit confirmed", "set forward", "ban",
        "show tables", "set ui user", "reload firewall"}) {
    EXPECT_TRUE(paths.contains(path)) << path;
  }
}

TEST(FeatureCommands, OneOverrideHidesOnlyItsOwnCommands) {
  const auto paths = Paths(Set("features:\n  dhcp: off\n"));
  for (const char* path : {"set dhcp", "no dhcp", "set dhcp dns",
                           "set reservation", "show leases"}) {
    EXPECT_FALSE(paths.contains(path)) << path;
  }
  // DNS and NTP are on, so the unit they share is still shown.
  for (const char* path :
       {"set dns", "set ntp", "show services", "set address"}) {
    EXPECT_TRUE(paths.contains(path)) << path;
  }
}

TEST(FeatureCommands, AKubernetesNodeReadsAndKeepsItsTables) {
  const auto paths = Paths(Set("profile: kubernetes\n"));
  for (const char* path :
       {"configure", "commit", "commit confirmed", "set rule", "edit",
        "set forward", "set table", "set zone", "apply system",
        "show system", "check system", "set ui user", "set address"}) {
    EXPECT_FALSE(paths.contains(path)) << path;
  }
  for (const char* path :
       {"show status", "show drops", "show policy", "show tables",
        "table forget", "ban", "show endpoints", "endpoint attach",
        "reload firewall", "show features"}) {
    EXPECT_TRUE(paths.contains(path)) << path;
  }
}

TEST(FeatureCommands, ADeclarationNeedsBothOfItsFeatures) {
  // `set table` writes the policy AND is about tables.
  EXPECT_TRUE(Paths(sc::FeatureSet{}).contains("set table"));
  EXPECT_FALSE(
      Paths(Set("features:\n  tables: off\n")).contains("set table"));
  EXPECT_FALSE(Paths(Set("features:\n  policy-edit: off\n"))
                   .contains("set table"));
  // Entries are not a policy edit.
  EXPECT_TRUE(Paths(Set("features:\n  policy-edit: off\n"))
                  .contains("table add"));
}

TEST(FeatureCommands, ADocumentInErrorLeavesOnlyWhatIsAlwaysThere) {
  const auto paths = Paths(Set("features:\n  dhpc: off\n"));
  for (const char* path : {"set dhcp", "configure", "set rule",
                           "apply system", "ban", "set ui user"}) {
    EXPECT_FALSE(paths.contains(path)) << path;
  }
  // Enough left to see what is wrong.
  EXPECT_TRUE(paths.contains("show features"));
  EXPECT_TRUE(paths.contains("show status"));
}

// -- hidden where an operator looks ------------------------------------

TEST(FeatureHelp, AHiddenCommandIsNotOnTheOverviewOrInCompletion) {
  const auto host = Tree(Set("profile: host\n"));
  const auto appliance = Tree(sc::FeatureSet{});
  const auto groups = fw::FwHelpGroups();

  const auto on = cli::help::PlainText(
      cli::help::Overview(appliance, groups, cli::help::Layout{}));
  const auto off = cli::help::PlainText(
      cli::help::Overview(host, groups, cli::help::Layout{}));
  for (const char* line : {"set address", "set dhcp"}) {
    EXPECT_NE(on.find(line), std::string::npos) << line;
    EXPECT_EQ(off.find(line), std::string::npos) << line << "\n" << off;
  }
  EXPECT_NE(off.find("set zone"), std::string::npos);

  auto completes = [](const cli::CommandTree& tree, const char* word) {
    const auto got = cli::SuggestCompletions(tree, {"set"}, "");
    return std::find(got.begin(), got.end(), word) != got.end();
  };
  EXPECT_TRUE(completes(appliance, "dhcp"));
  EXPECT_FALSE(completes(host, "dhcp"));
  EXPECT_FALSE(completes(host, "address"));
  EXPECT_TRUE(completes(host, "zone"));
}

TEST(FeatureHelp, HelpForAHiddenCommandFindsNothing) {
  const auto host = Tree(Set("profile: host\n"));
  const auto appliance = Tree(sc::FeatureSet{});
  const auto groups = fw::FwHelpGroups();
  EXPECT_EQ(cli::help::Resolve(appliance, groups, {"set", "dhcp"},
                               cli::help::Layout{})
                .kind,
            cli::help::Kind::Command);
  EXPECT_EQ(cli::help::Resolve(host, groups, {"show", "leases"},
                               cli::help::Layout{})
                .kind,
            cli::help::Kind::NoMatch);
  // `help all` and completion both walk the tree, and it is not in
  // it.
  EXPECT_FALSE(host.by_path.contains("set reservation"));
  EXPECT_TRUE(appliance.by_path.contains("set reservation"));
  EXPECT_TRUE(host.by_path.contains("show features"));
}

// -- typing one anyway --------------------------------------------------

TEST(HiddenCommand, IsAnsweredWithTheFeatureAndTheFile) {
  const auto host = Set("profile: host\n");
  EXPECT_EQ(fw::HiddenCommandAnswer(
                host, {"set", "dhcp", "lan", "10.0.0.10-10.0.0.20"}),
            "DHCP is turned off on this box (/etc/f/features.yaml, "
            "profile host)");
  EXPECT_EQ(fw::HiddenCommandAnswer(host, {"show", "leases"}),
            "DHCP is turned off on this box (/etc/f/features.yaml, "
            "profile host)");
  EXPECT_EQ(fw::HiddenCommandAnswer(Set("features:\n  ntp: off\n"),
                                    {"set", "ntp", "lan"}),
            "NTP is turned off on this box (/etc/f/features.yaml)");
  const auto address =
      fw::HiddenCommandAnswer(host, {"set", "address", "eth0", "dhcp"});
  ASSERT_TRUE(address.has_value());
  EXPECT_NE(address->find("interface configuration is turned off"),
            std::string::npos);
}

TEST(HiddenCommand, NothingIsHiddenOnAnAppliance) {
  EXPECT_FALSE(fw::HiddenCommandAnswer(sc::FeatureSet{},
                                       {"set", "dhcp", "lan"})
                   .has_value());
}

TEST(HiddenCommand, ATypingMistakeIsNotAnsweredAsAFeature) {
  const auto k8s = Set("profile: kubernetes\n");
  // Not a command at all.
  EXPECT_FALSE(
      fw::HiddenCommandAnswer(k8s, {"set", "frobnicate"}).has_value());
  // `confirm` is hidden and takes no argument: `confirm firewal` is a
  // mistake for a command this box has, and the shell's own answer
  // ("no matching command, `confirm` takes: ...") is the right one.
  EXPECT_TRUE(fw::HiddenCommandAnswer(k8s, {"confirm"}).has_value());
  EXPECT_FALSE(
      fw::HiddenCommandAnswer(k8s, {"confirm", "firewal"}).has_value());
}

TEST(HiddenCommand, AWholeDocumentCommandNamesWhatItWouldNeed) {
  const auto why = fw::HiddenCommandAnswer(
      Set("profile: kubernetes\n"), {"apply", "system"});
  ASSERT_TRUE(why.has_value());
  EXPECT_NE(why->find("Nothing this command works on is turned on"),
            std::string::npos)
      << *why;
  EXPECT_NE(why->find("zones"), std::string::npos);
}

// -- the console's accessor --------------------------------------------

TEST(ConsoleSurfaces, EveryIdIsListedOnceAndNeedsSomething) {
  std::set<std::string> ids;
  for (const auto& s : fw::ConsoleSurfaces()) {
    EXPECT_TRUE(ids.insert(s.id).second) << s.id << " is listed twice";
    EXPECT_FALSE(s.need.Always()) << s.id << " gates nothing";
    EXPECT_FALSE(s.what.empty()) << s.id;
  }
}

TEST(ConsoleSurfaces, AnApplianceShowsEverything) {
  for (const auto& s : fw::ConsoleSurfaces()) {
    EXPECT_TRUE(fw::ConsoleAllows(s.id, sc::FeatureSet{})) << s.id;
  }
}

TEST(ConsoleSurfaces, AHostKeepsThePolicyAndLosesTheAddressForms) {
  const auto host = Set("profile: host\n");
  for (const char* id : {"policy.rules", "policy.editor",
                         "policy.tables", "/policy/apply",
                         "network.review", "/network/edit#zone",
                         "detail-syszone"}) {
    EXPECT_TRUE(fw::ConsoleAllows(id, host)) << id;
  }
  for (const char* id : {"/network/edit#address", "detail-address",
                         "/network/edit#vlan", "detail-vlan"}) {
    EXPECT_FALSE(fw::ConsoleAllows(id, host)) << id;
  }
  EXPECT_EQ(fw::ConsoleRefusal("detail-vlan", host),
            "VLAN configuration is turned off on this box "
            "(/etc/f/features.yaml, profile host)");
}

TEST(ConsoleSurfaces, AKubernetesNodeHasNoEditorAndNoSystemCandidate) {
  const auto k8s = Set("profile: kubernetes\n");
  for (const char* id :
       {"policy.rules", "policy.editor", "policy.changes",
        "/policy/editor/save", "/policy/apply", "/network/zone",
        "network.review", "/network/apply", "/policy/tables/declare"}) {
    EXPECT_FALSE(fw::ConsoleAllows(id, k8s)) << id;
  }
  // Tables stay: entries are not a policy edit.
  EXPECT_TRUE(fw::ConsoleAllows("policy.tables", k8s));
  EXPECT_TRUE(fw::ConsoleAllows("/policy/tables/entries", k8s));
}

TEST(ConsoleSurfaces, WhatIsNotListedIsAlwaysThere) {
  const auto k8s = Set("profile: kubernetes\n");
  EXPECT_TRUE(fw::ConsoleAllows("traffic.drops", k8s));
  EXPECT_TRUE(fw::ConsoleAllows("/system", k8s));
  EXPECT_FALSE(fw::ConsoleRefusal("/counters", k8s).has_value());
}

TEST(FeaturesJson, IsWhatATemplateCanBranchOn) {
  const auto body = fw::FeaturesJson(Set("profile: host\n"));
  EXPECT_TRUE(body.value("ok", false));
  EXPECT_EQ(body.value("profile", ""), "host");
  EXPECT_FALSE(body["on"].value("dhcp", true));
  EXPECT_TRUE(body["on"].value("policy-edit", false));
  EXPECT_EQ(body["features"].size(), sc::kFeatureCount);
  const auto broken = fw::FeaturesJson(Set("profile: nope\n"));
  EXPECT_FALSE(broken.value("ok", true));
  ASSERT_EQ(broken["errors"].size(), 1u);
  EXPECT_NE(broken["errors"][0].get<std::string>().find("FT003"),
            std::string::npos);
}

// -- the transport -----------------------------------------------------

class Box {
 public:
  Box() {
    root_ = std::filesystem::temp_directory_path() /
            ("f_fw_features_" + std::to_string(::getpid()) + "_" +
             std::to_string(++counter_));
    std::filesystem::remove_all(root_);
    std::filesystem::create_directories(root_);
    Write("system.yaml",
          "zones:\n  lan:\ninterfaces:\n  lo:\n"
          "    mac: \"00:00:00:00:00:01\"\n"
          "    address: 10.10.0.1/24\n    zone: lan\n"
          "services:\n  dhcp:\n    - zone: lan\n"
          "      range: 10.10.0.100-10.10.0.200\n");
  }
  ~Box() {
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }
  auto Write(const std::string& name, const std::string& text) const
      -> void {
    std::ofstream(root_ / name) << text;
  }
  auto Path(const std::string& name) const -> std::string {
    return (root_ / name).string();
  }
  auto Transport() const -> std::unique_ptr<cli::transport::Transport> {
    fw::FLocalConfig cfg;
    cfg.system_config = Path("system.yaml");
    cfg.networkd_dir = Path("network");
    cfg.sysctl_dir = Path("sysctl.d");
    cfg.sysctl_proc_dir = Path("proc-sys");
    cfg.dnsmasq_conf = Path("dnsmasq.conf");
    cfg.confd_socket = "ipc://" + Path("confd.sock");
    cfg.fd_socket = "ipc://" + Path("fd.sock");
    cfg.fw_source = Path("rules");
    cfg.policy_state_dir = Path("state");
    cfg.editor_pref_path = Path("editor.yaml");
    cfg.fwl_path = "/bin/true";
    cfg.features.etc = Path("features.yaml");
    cfg.features.packaged = Path("packaged.yaml");
    auto tx = fw::NewFLocalTransport(cfg);
    EXPECT_TRUE(tx.has_value());
    (*tx)->Connect();
    return std::move(*tx);
  }

 private:
  std::filesystem::path root_;
  static inline int counter_ = 0;
};

auto Req(const std::string& command, std::vector<std::string> args = {})
    -> proto::Request {
  proto::Request r;
  r.id = "t";
  r.user = "operator";
  r.role = "admin";
  r.command = command;
  r.args = std::move(args);
  return r;
}

auto Body(const proto::Response& r) -> json {
  if (r.data.empty()) return json::object();
  return json::parse(std::string(r.data.begin(), r.data.end()), nullptr,
                     false);
}

TEST(FeatureTransport, ShowFeaturesListsEveryFeatureAndItsOrigin) {
  Box box;
  box.Write("features.yaml", "profile: host\nfeatures:\n  dns: on\n");
  auto tx = box.Transport();
  auto resp = tx->SendRequest(Req("show_features"), 10s);
  ASSERT_TRUE(resp.has_value());
  ASSERT_EQ(resp->status, proto::ResponseStatus::Ok);
  const auto body = Body(*resp);

  ASSERT_EQ(body["features"].size(), sc::kFeatureCount);
  std::map<std::string, std::pair<std::string, std::string>> rows;
  for (const auto& row : body["features"]) {
    rows[row.value("feature", "")] = {row.value("state", ""),
                                      row.value("origin", "")};
  }
  EXPECT_EQ(rows["dhcp"], (std::pair<std::string, std::string>{
                              "off", "profile"}));
  EXPECT_EQ(rows["dns"], (std::pair<std::string, std::string>{
                             "on", "override"}));
  EXPECT_EQ(rows["policy-edit"], (std::pair<std::string, std::string>{
                                     "on", "profile"}));
  EXPECT_EQ(body.value("profile", ""), "host");
  EXPECT_EQ(body.value("source", ""), box.Path("features.yaml"));
  EXPECT_FALSE(body["on"].value("dhcp", true));
  // The document on this box was written for an appliance, and the
  // answer says where the two disagree and how they relate.
  ASSERT_FALSE(body["conflicts"].empty());
  EXPECT_NE(body["conflicts"].dump().find("FT010"), std::string::npos);
  EXPECT_NE(body["conflicts"].dump().find("FT011"), std::string::npos);
  EXPECT_NE(body.value("addressing", "").find("gate above"),
            std::string::npos);
}

TEST(FeatureTransport, WithNoFileEveryOriginIsDefault) {
  Box box;
  auto tx = box.Transport();
  auto resp = tx->SendRequest(Req("show_features"), 10s);
  ASSERT_TRUE(resp.has_value());
  const auto body = Body(*resp);
  for (const auto& row : body["features"]) {
    EXPECT_EQ(row.value("state", ""), "on");
    EXPECT_EQ(row.value("origin", ""), "default");
  }
  EXPECT_EQ(body.value("source", "x"), "");
  EXPECT_TRUE(body["conflicts"].empty());
}

TEST(FeatureTransport, StatusAndSystemSayItOnlyWhenThereIsAFile) {
  Box box;
  auto tx = box.Transport();
  for (const char* command : {"show_status", "show_system"}) {
    auto none = tx->SendRequest(Req(command), 10s);
    ASSERT_TRUE(none.has_value()) << command;
    EXPECT_FALSE(Body(*none).contains("features")) << command;
  }
  box.Write("features.yaml", "features:\n  ntp: off\n");
  for (const char* command : {"show_status", "show_system"}) {
    auto with = tx->SendRequest(Req(command), 10s);
    ASSERT_TRUE(with.has_value()) << command;
    const auto body = Body(*with);
    EXPECT_NE(body.value("features", "").find("off: ntp"),
              std::string::npos)
        << command << ": " << body.dump(2);
    EXPECT_TRUE(body.value("features_ok", false));
  }
}

TEST(FeatureTransport, ACommandOfADisabledFeatureIsRefusedByName) {
  Box box;
  auto tx = box.Transport();
  // On: whatever it answers, it is not this refusal.
  auto before = tx->SendRequest(Req("show_leases"), 10s);
  ASSERT_TRUE(before.has_value());
  EXPECT_FALSE(before->error && before->error->code == "feature_off");

  // Root throws the switch while this shell is open. The shell still
  // lists the command; the transport refuses it.
  box.Write("features.yaml", "features:\n  dhcp: off\n");
  auto after = tx->SendRequest(Req("show_leases"), 10s);
  ASSERT_TRUE(after.has_value());
  ASSERT_EQ(after->status, proto::ResponseStatus::Error);
  ASSERT_TRUE(after->error.has_value());
  EXPECT_EQ(after->error->code, "feature_off");
  EXPECT_NE(after->error->message.find("DHCP is turned off on this box"),
            std::string::npos);
  EXPECT_NE(after->error->message.find(box.Path("features.yaml")),
            std::string::npos);
  EXPECT_TRUE(fw::IsRefusal(*after));

  auto write = tx->SendRequest(
      Req("dhcp_set", {"lan", "10.10.0.100-10.10.0.150"}), 10s);
  ASSERT_TRUE(write.has_value());
  ASSERT_TRUE(write->error.has_value());
  EXPECT_EQ(write->error->code, "feature_off");
}

TEST(FeatureTransport, CheckSystemRefusesWhatFConfdWouldRefuse) {
  Box box;
  auto tx = box.Transport();
  auto ok = tx->SendRequest(Req("check_system"), 10s);
  ASSERT_TRUE(ok.has_value());
  EXPECT_EQ(Body(*ok).dump().find("FT010"), std::string::npos);

  box.Write("features.yaml", "features:\n  dhcp: off\n");
  auto refused = tx->SendRequest(Req("check_system"), 10s);
  ASSERT_TRUE(refused.has_value());
  const auto body = Body(*refused);
  EXPECT_FALSE(body.value("ok", true)) << body.dump(2);
  EXPECT_NE(body.dump().find("FT010"), std::string::npos);
  EXPECT_NE(body.dump().find("DHCP is turned off on this box"),
            std::string::npos);
}

TEST(FeatureTransport, ApplySystemWithNoFConfdIsRefusedTheSameWay) {
  // Nothing listens on the confd socket, so the CLI would apply
  // directly. That path is held to the switches too.
  Box box;
  box.Write("features.yaml", "features:\n  dhcp: off\n");
  auto tx = box.Transport();
  auto resp = tx->SendRequest(Req("apply_system"), 10s);
  ASSERT_TRUE(resp.has_value());
  const auto body = Body(*resp);
  EXPECT_FALSE(body.value("applied", false)) << body.dump(2);
  EXPECT_NE(body.dump().find("FT010"), std::string::npos)
      << body.dump(2);
  EXPECT_FALSE(std::filesystem::exists(box.Path("network")));
  EXPECT_FALSE(std::filesystem::exists(box.Path("dnsmasq.conf")));
}

}  // namespace
