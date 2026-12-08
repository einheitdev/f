/// @file test_ui_system_change.cc
/// @brief The system configuration through the pipeline, with f-confd,
/// the clock and the hardware all stand-ins.
///
/// What must hold whatever a page shows: a form's edit is the line
/// the CLI's verb writes, a viewer changes nothing, a candidate the
/// validator refuses is never applied, nothing is applied without the
/// daemon that holds the revert timer, a refused apply leaves the file
/// as it was, and a window that ends with nobody watching is noticed.

#include <unistd.h>

#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/system_change.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"
#include "f/sysconfig/edit.h"
#include "f/confd/system_backend.h"
#include "f/sysconfig/artifact.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace fs = std::filesystem;

constexpr const char* kLive =
    "addressing: f\n"
    "\n"
    "zones:\n"
    "  wan:\n"
    "    ipv6: off\n"
    "  lan:\n"
    "    ipv6: off\n"
    "\n"
    "interfaces:\n"
    "  # the uplink\n"
    "  eth0:\n"
    "    mac: \"02:00:00:00:00:10\"\n"
    "    address: dhcp\n"
    "    zone: wan\n"
    "  lan0:\n"
    "    mac: \"02:00:00:00:00:11\"\n"
    "    address: 10.9.0.1/24\n"
    "    zone: lan\n"
    "\n"
    "services: {}\n";

auto Read(const fs::path& p) -> std::string {
  std::ifstream f(p);
  std::ostringstream o;
  o << f.rdbuf();
  return o.str();
}

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

auto NoMac(const std::string&) -> std::string { return {}; }

TEST(ConfdReply, IsReadWhetherItsValuesAreWordsOrPhrases) {
  const auto one = ParseConfdReply("commit_id=7 confirm_within_s=299");
  EXPECT_EQ(one["commit_id"], "7");
  EXPECT_EQ(one["confirm_within_s"], "299");
  const auto status = ParseConfdReply(
      "confd\ncommits=3\nconfirm_pending=yes\nconfirm_commit=3\n"
      "confirm_seconds_remaining=41\nconfirm_rollback_to=2\n"
      "confirm_check=<none: operator confirms>\n");
  EXPECT_EQ(status["confirm_pending"], "yes");
  EXPECT_EQ(status["confirm_seconds_remaining"], "41");
  // A value that is a phrase is kept whole.
  EXPECT_EQ(status["confirm_check"], "<none: operator confirms>");
  EXPECT_FALSE(status.contains("confd"));
}

TEST(EditSystem, AnAddressIsTheLineTheCliWouldWrite) {
  const auto edit = EditSystem(
      kLive, {{"op", "address"}, {"iface", "lan0"}, {"mode", "static"},
              {"address", "10.9.0.5/24"}},
      NoMac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_TRUE(Has(edit->document, "    address: 10.9.0.5/24\n"));
  EXPECT_FALSE(Has(edit->document, "10.9.0.1/24"));
  // The comment the operator wrote is still there.
  EXPECT_TRUE(Has(edit->document, "  # the uplink\n"));
  EXPECT_EQ(edit->cli,
            std::vector<std::string>{
                "einheit-f set address lan0 10.9.0.5/24"});
  EXPECT_EQ(edit->summary, "lan0: address 10.9.0.5/24");
  EXPECT_EQ(edit->ifaces, std::vector<std::string>{"lan0"});
}

TEST(EditSystem, DhcpAndNoAddressAreModesNotAddresses) {
  const auto dhcp = EditSystem(
      kLive, {{"op", "address"}, {"iface", "lan0"}, {"mode", "dhcp"},
              {"address", "left over from the form"}},
      NoMac);
  ASSERT_TRUE(dhcp.has_value()) << dhcp.error();
  EXPECT_TRUE(Has(dhcp->document, "    mac: \"02:00:00:00:00:11\"\n"
                                  "    address: dhcp\n"));
  const auto none = EditSystem(
      kLive, {{"op", "address"}, {"ifaces", {"eth0", "lan0"}},
              {"mode", "none"}},
      NoMac);
  ASSERT_TRUE(none.has_value()) << none.error();
  EXPECT_FALSE(Has(none->document, "address:"));
  EXPECT_EQ(none->cli.size(), 2u);
  EXPECT_EQ(none->cli[0], "einheit-f no address eth0");
}

// A static uplink, as `set address` and `set gateway` leave it.
auto StaticUplink() -> std::string {
  std::string doc = kLive;
  const std::string dhcp = "    address: dhcp\n";
  doc.replace(doc.find(dhcp), dhcp.size(),
              "    address: 192.0.2.2/24\n    gateway: 192.0.2.1\n");
  return doc;
}

TEST(EditSystem, AStaticPortsGatewayIsSetWithItsAddress) {
  // A DHCP uplink made static, with its gateway, in one save.
  const auto both = EditSystem(
      kLive, {{"op", "address"}, {"iface", "eth0"}, {"mode", "static"},
              {"address", "192.0.2.2/24"}, {"gateway", "192.0.2.1"}},
      NoMac);
  ASSERT_TRUE(both.has_value()) << both.error();
  EXPECT_TRUE(Has(both->document, "    address: 192.0.2.2/24\n"));
  EXPECT_TRUE(Has(both->document, "gateway: 192.0.2.1\n"));
  EXPECT_EQ(both->cli,
            (std::vector<std::string>{
                "einheit-f set address eth0 192.0.2.2/24",
                "einheit-f set gateway eth0 192.0.2.1"}));
  EXPECT_EQ(both->summary,
            "eth0: address 192.0.2.2/24, gateway 192.0.2.1");
  // It is the document `set gateway` writes.
  const auto addressed =
      f::sysconfig::SetInterfaceAddress(kLive, "eth0", "192.0.2.2/24", {});
  ASSERT_TRUE(addressed.has_value());
  const auto cli =
      f::sysconfig::SetInterfaceGateway(*addressed, "eth0", "192.0.2.1");
  ASSERT_TRUE(cli.has_value());
  EXPECT_EQ(both->document, *cli);
}

TEST(EditSystem, OnlyWhatTheFormChangedIsAnEdit) {
  const auto doc = StaticUplink();
  // Another gateway, the address as it was: one edit, one command.
  const auto moved = EditSystem(
      doc, {{"op", "address"}, {"iface", "eth0"}, {"mode", "static"},
            {"address", "192.0.2.2/24"}, {"gateway", "192.0.2.254"}},
      NoMac);
  ASSERT_TRUE(moved.has_value()) << moved.error();
  EXPECT_EQ(moved->cli,
            std::vector<std::string>{
                "einheit-f set gateway eth0 192.0.2.254"});
  EXPECT_EQ(moved->summary, "eth0: gateway 192.0.2.254");
  // The field emptied: the gateway goes, the address stays.
  const auto gone = EditSystem(
      doc, {{"op", "address"}, {"iface", "eth0"}, {"mode", "static"},
            {"address", "192.0.2.2/24"}, {"gateway", ""}},
      NoMac);
  ASSERT_TRUE(gone.has_value()) << gone.error();
  EXPECT_FALSE(Has(gone->document, "gateway:"));
  EXPECT_TRUE(Has(gone->document, "    address: 192.0.2.2/24\n"));
  EXPECT_EQ(gone->cli,
            std::vector<std::string>{"einheit-f no gateway eth0"});
  EXPECT_EQ(gone->summary, "eth0: no gateway");
  // Nothing changed: said, not staged as an edit that edits nothing.
  const auto same = EditSystem(
      doc, {{"op", "address"}, {"iface", "eth0"}, {"mode", "static"},
            {"address", "192.0.2.2/24"}, {"gateway", "192.0.2.1"}},
      NoMac);
  ASSERT_FALSE(same.has_value());
  EXPECT_TRUE(Has(same.error(), "nothing to change"));
  // A caller that does not name the gateway leaves it alone, as
  // `set address` does.
  const auto kept = EditSystem(
      doc, {{"op", "address"}, {"iface", "eth0"}, {"mode", "static"},
            {"address", "192.0.2.3/24"}},
      NoMac);
  ASSERT_TRUE(kept.has_value()) << kept.error();
  EXPECT_TRUE(Has(kept->document, "gateway: 192.0.2.1\n"));
}

TEST(EditSystem, AGatewayGoesWhenThePortIsNoLongerStatic) {
  // The form still carries what its gateway field held.
  const auto dhcp = EditSystem(
      StaticUplink(),
      {{"op", "address"}, {"iface", "eth0"}, {"mode", "dhcp"},
       {"address", "192.0.2.2/24"}, {"gateway", "192.0.2.1"}},
      NoMac);
  ASSERT_TRUE(dhcp.has_value()) << dhcp.error();
  EXPECT_FALSE(Has(dhcp->document, "gateway:"));
  EXPECT_TRUE(Has(dhcp->document, "    address: dhcp\n"));
  EXPECT_EQ(dhcp->cli,
            (std::vector<std::string>{"einheit-f no gateway eth0",
                                      "einheit-f set address eth0 dhcp"}));
}

TEST(EditSystem, AGatewayThatCannotBeOneIsRefusedInTheEditsOwnWords) {
  // Not a neighbour on the port's subnet.
  const auto off = EditSystem(
      kLive, {{"op", "address"}, {"iface", "eth0"}, {"mode", "static"},
              {"address", "192.0.2.2/24"}, {"gateway", "198.51.100.1"}},
      NoMac);
  ASSERT_FALSE(off.has_value());
  EXPECT_TRUE(Has(off.error(), "198.51.100.1")) << off.error();
  // A second default route beside the uplink's.
  const auto second = EditSystem(
      StaticUplink(),
      {{"op", "address"}, {"iface", "lan0"}, {"mode", "static"},
       {"address", "10.9.0.1/24"}, {"gateway", "10.9.0.254"}},
      NoMac);
  ASSERT_FALSE(second.has_value());
  EXPECT_TRUE(Has(second.error(), "eth0")) << second.error();
}

// The CLI refuses `no address <iface>` on a port with an address of
// each family until it is told which. The command the console shows
// for its own edit has to be one the CLI would take.
TEST(EditSystem, NoAddressOnADualStackPortNamesTheAddressItRemoves) {
  const auto dual = EditSystem(
      kLive, {{"op", "address"}, {"iface", "lan0"}, {"mode", "static"},
              {"address", "fd00:9::1/64"}},
      NoMac);
  ASSERT_TRUE(dual.has_value()) << dual.error();
  ASSERT_TRUE(Has(dual->document, "address6: fd00:9::1/64"));
  const auto none = EditSystem(
      dual->document,
      {{"op", "address"}, {"iface", "lan0"}, {"mode", "none"}}, NoMac);
  ASSERT_TRUE(none.has_value()) << none.error();
  ASSERT_EQ(none->cli.size(), 1u);
  EXPECT_EQ(none->cli[0], "einheit-f no address lan0 10.9.0.1/24");
  // And that is the edit that was made: the IPv6 address stays.
  EXPECT_TRUE(Has(none->document, "address6: fd00:9::1/64"));
  EXPECT_FALSE(Has(none->document, "10.9.0.1/24"));
  // The command is one the CLI's own edit accepts, with this result.
  const auto by_cli = f::sysconfig::RemoveInterfaceAddress(
      dual->document, "lan0", "10.9.0.1/24");
  ASSERT_TRUE(by_cli.has_value()) << by_cli.error();
  EXPECT_EQ(*by_cli, none->document);
  EXPECT_FALSE(f::sysconfig::RemoveInterfaceAddress(dual->document,
                                                    "lan0", "")
                   .has_value());
}

TEST(EditSystem, AnIpv6AddressIsAKeyOfItsOwnBesideTheIpv4One) {
  const auto edit = EditSystem(
      kLive, {{"op", "address"}, {"iface", "lan0"}, {"mode", "static"},
              {"address", "2001:db8:9::1/64"}},
      NoMac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_TRUE(Has(edit->document, "address6: 2001:db8:9::1/64"));
  // The IPv4 address the port already had stays.
  EXPECT_TRUE(Has(edit->document, "    address: 10.9.0.1/24\n"));
  EXPECT_EQ(edit->cli[0], "einheit-f set address lan0 2001:db8:9::1/64");
}

TEST(EditSystem, AnAddressThatIsNotOneIsRefusedInPlainWords) {
  auto refusal = [](const json& op) {
    const auto e = EditSystem(kLive, op, NoMac);
    return e.has_value() ? std::string() : e.error();
  };
  EXPECT_TRUE(Has(refusal({{"op", "address"}, {"iface", "lan0"},
                           {"address", "10.9.0.5"}}),
                  "needs its prefix length, like 10.9.0.5/24"));
  EXPECT_TRUE(Has(refusal({{"op", "address"}, {"iface", "lan0"},
                           {"address", "ten.nine/24"}}),
                  "not an IPv4 or IPv6 address"));
  EXPECT_TRUE(Has(refusal({{"op", "address"}, {"iface", "lan0"},
                           {"address", ""}}),
                  "dhcp, or none"));
  EXPECT_TRUE(Has(refusal({{"op", "address"}, {"address", "10.0.0.1/24"}}),
                  "which port"));
  EXPECT_TRUE(Has(refusal({{"op", "address"}, {"ifaces", {"eth0", "lan0"}},
                           {"address", "10.0.0.1/24"}}),
                  "one address goes on one port"));
  EXPECT_FALSE(refusal({{"op", "reboot"}}).empty());
}

TEST(EditSystem, APortNotDeclaredYetIsPinnedToItsHardware) {
  auto mac = [](const std::string& iface) {
    return iface == "eth7" ? std::string("02:00:00:00:00:77")
                           : std::string();
  };
  const auto edit = EditSystem(
      kLive, {{"op", "zone"}, {"ifaces", {"eth7"}}, {"zone", "lan"}}, mac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_TRUE(Has(edit->document, "  eth7:\n"));
  EXPECT_TRUE(Has(edit->document, "02:00:00:00:00:77"));
  EXPECT_EQ(edit->cli[0], "einheit-f set interface zone eth7 lan");
  // A zone that is not declared is the edit function's own refusal.
  EXPECT_FALSE(EditSystem(kLive,
                          {{"op", "zone"}, {"iface", "lan0"},
                           {"zone", "nowhere"}},
                          mac)
                   .has_value());
  const auto out = EditSystem(
      kLive, {{"op", "zone"}, {"iface", "lan0"}, {"zone", ""}}, mac);
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_EQ(out->cli[0], "einheit-f no interface zone lan0");
  EXPECT_EQ(out->summary, "lan0: in no service zone");
}

TEST(EditSystem, AVlanAndAZoneAreDeclaredAsTheCliDeclaresThem) {
  const auto vlan = EditSystem(
      kLive, {{"op", "vlan"}, {"name", "plant120"}, {"parent", "lan0"},
              {"id", "120"}},
      NoMac);
  ASSERT_TRUE(vlan.has_value()) << vlan.error();
  EXPECT_TRUE(Has(vlan->document, "  plant120:\n"));
  EXPECT_TRUE(Has(vlan->document, "vlan: 120"));
  EXPECT_TRUE(Has(vlan->document, "parent: lan0"));
  EXPECT_EQ(vlan->cli[0], "einheit-f set vlan plant120 parent lan0 id 120");
  EXPECT_FALSE(EditSystem(kLive,
                          {{"op", "vlan"}, {"name", "v"}, {"parent", "lan0"},
                           {"id", "twelve"}},
                          NoMac)
                   .has_value());
  EXPECT_FALSE(EditSystem(kLive,
                          {{"op", "vlan"}, {"name", "v"}, {"parent", "eth9"},
                           {"id", "12"}},
                          NoMac)
                   .has_value());
  const auto zone =
      EditSystem(kLive, {{"op", "new_zone"}, {"name", "dmz"}}, NoMac);
  ASSERT_TRUE(zone.has_value()) << zone.error();
  EXPECT_TRUE(Has(zone->document, "  dmz:"));
  EXPECT_EQ(zone->cli[0], "einheit-f set zone dmz");
}

TEST(CheckSystem, OnABoxItIsWhatConfdWillSay) {
  // The document alone is fine; on a box whose features file turns
  // the interfaces off, f-confd refuses what it configures of them
  // (FT010), and the console's review must say so before the apply.
  const auto host = ::f::sysconfig::ParseFeatures("profile: host\n", "t");
  const auto here = CheckSystem(kLive, &host);
  const auto want = ::f::sysconfig::ValidateOnBox(
      *::f::sysconfig::ParseSystemConfigString(std::string(kLive)), host);
  size_t errors = 0;
  for (const auto& d : want.diagnostics) {
    errors += d.severity == ::f::sysconfig::Severity::kError ? 1 : 0;
  }
  EXPECT_EQ(here["errors"].get<size_t>(), errors);
  EXPECT_GT(errors, 0U);
  EXPECT_FALSE(here["ok"].get<bool>());
  // With every feature on it is the document's own check.
  const ::f::sysconfig::FeatureSet all;
  EXPECT_EQ(CheckSystem(kLive, &all), CheckSystem(kLive));
}

TEST(CheckSystem, GivesTheValidatorsVerdictWithItsCodes) {
  EXPECT_TRUE(CheckSystem(kLive)["ok"].get<bool>());
  // An address on a port the host owns is refused (SC081).
  std::string external(kLive);
  external.replace(external.find("addressing: f"), 13,
                   "addressing: external");
  const auto bad = CheckSystem(external);
  EXPECT_FALSE(bad["ok"].get<bool>());
  EXPECT_TRUE(bad["parses"].get<bool>());
  EXPECT_GT(bad["errors"].get<int>(), 0);
  bool found = false;
  for (const auto& d : bad["diagnostics"]) {
    found = found || d.value("code", "") == "SC081";
  }
  EXPECT_TRUE(found) << bad.dump(2);
  const auto broken = CheckSystem("interfaces: [not a map\n");
  EXPECT_FALSE(broken["ok"].get<bool>());
  EXPECT_FALSE(broken["parses"].get<bool>());
}

// A box in a temporary directory, and an f-confd that does what the
// real one does to the file: applies what it is handed, and puts the
// previous text back on a revert.
class Box : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = fs::temp_directory_path() /
            std::format("f-ui-system-{}-{}", ::getpid(), counter_++);
    fs::remove_all(root_);
    fs::create_directories(Config().parent_path());
    std::ofstream(Config()) << kLive;
    now_ = 2'000'000;
  }
  void TearDown() override { fs::remove_all(root_); }

  auto Config() const -> fs::path { return root_ / "etc" / "system.yaml"; }
  auto State() const -> fs::path { return root_ / "state"; }

  auto Make() -> std::unique_ptr<SystemChanges> {
    SystemDeps d;
    d.confd = [this](const Who& who, const std::string& command,
                     const std::vector<std::string>& args,
                     const std::string& session,
                     const std::map<std::string, std::string>& flags) {
      asked_.push_back(command);
      ConfdAnswer a;
      if (!up_) {
        a.error = "f-confd is not running (no socket)";
        return a;
      }
      a.reached = true;
      a.ok = true;
      if (command == "show_status") {
        a.data = std::format("confd\ncommits={}\n", commits_);
        a.data += pending_
                      ? std::format("confirm_pending=yes\nconfirm_commit={}"
                                    "\nconfirm_seconds_remaining={}\n",
                                    commits_, deadline_ - now_)
                      : std::string("confirm_pending=no\n");
      } else if (command == "stage_system") {
        // f-confd keeps the text it is handed under its digest.
        if (refuse_stage_) {
          a.ok = false;
          a.error = "SC010 lan0: not an address";
          return a;
        }
        staged_[::f::sysconfig::BodyDigest(args.at(0))] = args.at(0);
        a.data = "digest=" + ::f::sysconfig::BodyDigest(args.at(0));
      } else if (command == "configure") {
        a.data = "sid-1";
      } else if (command == "set") {
        EXPECT_EQ(session, "sid-1");
        set_[args.at(0)] = args.at(1);
      } else if (command == "commit_confirmed") {
        users_.push_back(who.user);
        if (refuse_commit_) {
          a.ok = false;
          a.error = "networkctl reload failed";
          return a;
        }
        // The digest names a text f-confd was handed, and f-confd is
        // the one that writes the file.
        flags_ = flags;
        EXPECT_TRUE(staged_.contains(set_[::f::confd::kConfigKey]));
        EXPECT_EQ(set_[::f::confd::kForceKey], "false");
        std::ofstream(Config(), std::ios::trunc)
            << staged_[set_[::f::confd::kConfigKey]];
        pending_ = true;
        ++commits_;
        deadline_ = now_ + std::stoi(args.at(0)) * 60;
        a.data = std::format("commit_id={} confirm_within_s={}", commits_,
                             std::stoi(args.at(0)) * 60);
      } else if (command == "confirm") {
        if (!pending_) {
          a.ok = false;
          a.error = "no commit-confirm is pending";
        }
        pending_ = false;
      } else if (command == "rollback_previous") {
        if (commits_ < 2) {
          a.ok = false;
          a.error = "no previous commit to roll back to";
          return a;
        }
        Expire();
      }
      return a;
    };
    d.now_s = [this] { return now_; };
    d.mac_of = NoMac;
    d.log = [this](const std::string& line) { log_.push_back(line); };
    return std::make_unique<SystemChanges>(
        SystemFiles{.config_path = Config().string(),
                    .state_dir = State().string()},
        std::move(d));
  }

  // What f-confd's own timer does when nobody confirms.
  auto Expire() -> void {
    std::ofstream(Config()) << kLive;
    pending_ = false;
  }

  static auto Address(const std::string& a) -> json {
    return {{"op", "address"}, {"iface", "lan0"}, {"mode", "static"},
            {"address", a}};
  }

  const Who admin_{.user = "ada", .role = "admin", .from = "10.0.0.9"};
  const Who viewer_{.user = "vera", .role = "viewer", .from = "10.0.0.8"};
  fs::path root_;
  int64_t now_ = 0;
  bool up_ = true;
  bool pending_ = false;
  bool refuse_commit_ = false;
  bool refuse_stage_ = false;
  /// What f-confd was handed as text, by digest, and the flags of the
  /// last commit it was asked for.
  std::map<std::string, std::string> staged_;
  std::map<std::string, std::string> flags_;
  int commits_ = 1;
  int64_t deadline_ = 0;
  std::map<std::string, std::string> set_;
  std::vector<std::string> asked_;
  std::vector<std::string> users_;
  std::vector<std::string> log_;
  static inline int counter_ = 0;
};

TEST_F(Box, AnEditGoesIntoTheCandidateAndNowhereElse) {
  auto s = Make();
  EXPECT_FALSE(s->Candidate("ada")["exists"].get<bool>());
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
  EXPECT_EQ(Read(Config()), kLive);
  EXPECT_TRUE(asked_.empty());
  const auto cand = s->Candidate("ada");
  EXPECT_TRUE(cand["dirty"].get<bool>());
  EXPECT_EQ(cand["edit_count"], 1);
  EXPECT_EQ(cand["edits"][0]["cli"][0],
            "einheit-f set address lan0 10.9.0.5/24");
  EXPECT_TRUE(Has(s->Text("ada"), "10.9.0.5/24"));
  // Somebody else's view is the configuration as it runs.
  EXPECT_EQ(s->Text("bob"), kLive);
  // The same edit again changes nothing, and says so.
  const auto again = s->Edit(admin_, Address("10.9.0.5/24"));
  ASSERT_FALSE(again.has_value());
  EXPECT_TRUE(Has(again.error(), "already says that"));
  ASSERT_TRUE(s->Discard(admin_).has_value());
  EXPECT_FALSE(s->Candidate("ada")["exists"].get<bool>());
}

TEST_F(Box, AViewerChangesNothing) {
  auto s = Make();
  EXPECT_FALSE(s->Edit(viewer_, Address("10.9.0.5/24")).has_value());
  EXPECT_FALSE(s->Apply(viewer_, 5, "").has_value());
  EXPECT_FALSE(s->Confirm(viewer_).has_value());
  EXPECT_FALSE(s->Revert(viewer_).has_value());
  EXPECT_FALSE(s->Discard(viewer_).has_value());
  EXPECT_FALSE(s->Review(viewer_)["can_apply"].get<bool>());
  EXPECT_TRUE(asked_.empty());
}

TEST_F(Box, TheReviewShowsTheDiffAndTheValidatorsVerdict) {
  auto s = Make();
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
  const auto review = s->Review(admin_);
  EXPECT_TRUE(review["can_apply"].get<bool>()) << review["why_not"];
  EXPECT_EQ(review["diff"]["added"], 1);
  EXPECT_EQ(review["diff"]["removed"], 1);
  EXPECT_EQ(review["ifaces"], json::array({"lan0"}));
  // With no candidate there is nothing to apply, in words.
  ASSERT_TRUE(s->Discard(admin_).has_value());
  const auto none = s->Review(admin_);
  EXPECT_FALSE(none["can_apply"].get<bool>());
  EXPECT_TRUE(Has(none["why_not"], "nothing to apply"));
}

TEST_F(Box, AnApplyHandsFConfdTheCandidateAndArmsItsWindow) {
  auto s = Make();
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
  const auto applied = s->Apply(admin_, 2, "");
  ASSERT_TRUE(applied.has_value()) << applied.error();
  EXPECT_TRUE(Has(Read(Config()), "10.9.0.5/24"));
  // In the caller's name, so f-confd's audit says who.
  EXPECT_EQ(users_, std::vector<std::string>{"ada"});
  EXPECT_FALSE(s->Candidate("ada")["exists"].get<bool>());
  auto pending = s->Pending();
  ASSERT_TRUE(pending.is_object());
  EXPECT_EQ(pending["user"], "ada");
  EXPECT_EQ(pending["summary"], "lan0: address 10.9.0.5/24");
  EXPECT_EQ(pending["left_s"], 120);
  EXPECT_EQ(pending["commit"], "2");
  now_ += 50;
  EXPECT_EQ(s->Pending()["left_s"], 70);
  // Nothing else is applied while it waits.
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.6/24")).has_value());
  const auto second = s->Apply(admin_, 2, "");
  ASSERT_FALSE(second.has_value());
  EXPECT_TRUE(Has(second.error(), "live and unconfirmed"));

  const auto kept = s->Confirm(admin_);
  ASSERT_TRUE(kept.has_value()) << kept.error();
  EXPECT_TRUE(s->Pending().is_null());
  EXPECT_TRUE(Has(Read(Config()), "10.9.0.5/24"));
  EXPECT_EQ(s->Last()["state"], "confirmed");
  EXPECT_EQ(s->Last()["ended_by"], "ada");
}

TEST_F(Box, RevertNowIsFConfdsRollbackAndTheFileIsBack) {
  auto s = Make();
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
  ASSERT_TRUE(s->Apply(admin_, 5, "").has_value());
  const auto back = s->Revert(admin_);
  ASSERT_TRUE(back.has_value()) << back.error();
  EXPECT_EQ(Read(Config()), kLive);
  EXPECT_TRUE(s->Pending().is_null());
  EXPECT_EQ(s->Last()["state"], "reverted");
  // With nothing waiting there is nothing to revert.
  EXPECT_FALSE(s->Revert(admin_).has_value());
}

TEST_F(Box, TheFirstRevisionCannotBeRevertedEarlyAndThePageSaysWhatWill) {
  commits_ = 0;
  auto s = Make();
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
  ASSERT_TRUE(s->Apply(admin_, 5, "").has_value());
  now_ += 20;
  const auto back = s->Revert(admin_);
  ASSERT_FALSE(back.has_value());
  EXPECT_TRUE(Has(back.error(), "no previous commit"));
  EXPECT_TRUE(Has(back.error(), "by itself in 4:40"));
  // It is still waiting, and still f-confd's to end.
  EXPECT_TRUE(s->Pending().is_object());
}

TEST_F(Box, AWindowThatRunsOutIsNoticedAndRecordedAsExpired) {
  auto s = Make();
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
  ASSERT_TRUE(s->Apply(admin_, 1, "").has_value());
  EXPECT_TRUE(s->Tick().is_null());
  now_ += 61;
  Expire();
  const auto ended = s->Tick();
  ASSERT_TRUE(ended.is_object());
  EXPECT_EQ(ended["action"], "network expired");
  EXPECT_TRUE(Has(ended["summary"], "reverted by f-confd"));
  EXPECT_EQ(s->Last()["state"], "expired");
  EXPECT_TRUE(s->Pending().is_null());
  // Once.
  EXPECT_TRUE(s->Tick().is_null());
}

TEST_F(Box, AConfirmFromTheCliIsNoticedToo) {
  auto s = Make();
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
  ASSERT_TRUE(s->Apply(admin_, 1, "").has_value());
  pending_ = false;
  const auto ended = s->Tick();
  ASSERT_TRUE(ended.is_object());
  EXPECT_EQ(ended["action"], "network confirmed");
  EXPECT_EQ(s->Last()["state"], "confirmed");
}

TEST_F(Box, AWindowTheCliOpenedIsShownAndCanBeConfirmedFromHere) {
  auto s = Make();
  pending_ = true;
  deadline_ = now_ + 90;
  const auto pending = s->Pending();
  ASSERT_TRUE(pending.is_object());
  EXPECT_TRUE(pending["foreign"].get<bool>());
  EXPECT_EQ(pending["left_s"], 90);
  EXPECT_TRUE(Has(pending["summary"], "einheit-f apply system confirmed"));
  ASSERT_TRUE(s->Confirm(admin_).has_value());
  EXPECT_TRUE(s->Pending().is_null());
}

TEST_F(Box, NothingIsAppliedWithoutTheDaemonThatHoldsTheTimer) {
  auto s = Make();
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
  up_ = false;
  const auto applied = s->Apply(admin_, 5, "");
  ASSERT_FALSE(applied.has_value());
  EXPECT_TRUE(Has(applied.error(), "f-confd is not answering"));
  EXPECT_TRUE(Has(applied.error(), "nothing is applied"));
  EXPECT_EQ(Read(Config()), kLive);
  EXPECT_FALSE(s->Status()["up"].get<bool>());
  // The candidate is kept for when it is back.
  EXPECT_TRUE(s->Candidate("ada")["dirty"].get<bool>());
}

TEST_F(Box, ARefusedApplyLeavesTheFileAsItWas) {
  auto s = Make();
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
  refuse_commit_ = true;
  const auto applied = s->Apply(admin_, 5, "");
  ASSERT_FALSE(applied.has_value());
  EXPECT_TRUE(Has(applied.error(), "networkctl reload failed"));
  EXPECT_EQ(Read(Config()), kLive);
  // The candidate session it opened is given back.
  EXPECT_EQ(asked_.back(), "rollback");
  EXPECT_TRUE(s->Pending().is_null());
  EXPECT_TRUE(s->Candidate("ada")["dirty"].get<bool>());
}

TEST_F(Box, WhatTheValidatorRefusesIsNeverHandedToFConfd) {
  auto s = Make();
  // 10.9.0.0/24 is the network, not a host on it... the validator's
  // call; here an overlap it certainly refuses: two ports, one subnet.
  ASSERT_TRUE(s->Edit(admin_, {{"op", "address"}, {"iface", "eth0"},
                               {"mode", "static"},
                               {"address", "10.9.0.7/24"}})
                  .has_value());
  const auto review = s->Review(admin_);
  if (!review["check"]["ok"].get<bool>()) {
    const auto applied = s->Apply(admin_, 5, "");
    ASSERT_FALSE(applied.has_value());
    EXPECT_TRUE(Has(applied.error(), "validator refuses"));
    EXPECT_EQ(Read(Config()), kLive);
    for (const auto& c : asked_) EXPECT_NE(c, "commit_confirmed");
  }
}

TEST_F(Box, AChangeElsewhereOrAPolicyChangeWaitingStopsAnApply) {
  auto s = Make();
  ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
  const auto busy = s->Apply(admin_, 5, "a policy change is waiting");
  ASSERT_FALSE(busy.has_value());
  EXPECT_EQ(busy.error(), "a policy change is waiting");
  // The file changed underneath: the candidate is stale.
  std::ofstream(Config()) << kLive << "# edited with vi\n";
  EXPECT_TRUE(s->Candidate("ada")["stale"].get<bool>());
  const auto stale = s->Apply(admin_, 5, "");
  ASSERT_FALSE(stale.has_value());
  EXPECT_TRUE(Has(stale.error(), "changed after you started"));
  EXPECT_FALSE(s->Apply(admin_, 0, "").has_value());
}

TEST_F(Box, AFileThisProcessMayNotWriteIsChangedThroughFConfd) {
  auto s = Make();
  // As on a packaged box: root's file in root's directory.
  fs::permissions(Config(), fs::perms::owner_read);
  fs::permissions(Config().parent_path(),
                  fs::perms::owner_read | fs::perms::owner_exec);
  EXPECT_EQ(s->Unwritable(), "");
  const auto edited = s->Edit(admin_, Address("10.9.0.5/24"));
  fs::permissions(Config().parent_path(), fs::perms::owner_all);
  fs::permissions(Config(), fs::perms::owner_read | fs::perms::owner_write);
  ASSERT_TRUE(edited.has_value()) << edited.error();
  ::f::sysconfig::ChangeFacts facts;
  facts.reviewed = true;
  facts.comment = "ticket 12";
  const auto applied = s->Apply(admin_, 2, "", facts);
  ASSERT_TRUE(applied.has_value()) << applied.error();
  // The text went over the socket, and with it what the change rules
  // ask about and what the candidate was started from.
  ASSERT_EQ(staged_.size(), 1U);
  EXPECT_TRUE(Has(staged_.begin()->second, "10.9.0.5/24"));
  const auto said = json::parse(flags_["evidence"]);
  EXPECT_EQ(said["document"], "system");
  EXPECT_EQ(said["reviewed"], true);
  EXPECT_EQ(flags_["comment"], "ticket 12");
  EXPECT_EQ(flags_["base"], ::f::sysconfig::BodyDigest(kLive));
}

TEST_F(Box, AnApplyFConfdRefusesWritesNothingOutsideTheStateDirectory) {
  for (const bool at_stage : {true, false}) {
    auto s = Make();
    ASSERT_TRUE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
    refuse_stage_ = at_stage;
    refuse_commit_ = !at_stage;
    const auto applied = s->Apply(admin_, 5, "");
    ASSERT_FALSE(applied.has_value());
    EXPECT_TRUE(Has(applied.error(), at_stage ? "did not take" : "refused"));
    EXPECT_EQ(Read(Config()), kLive);
    for (const auto& e : fs::recursive_directory_iterator(root_)) {
      if (!e.is_regular_file()) continue;
      const auto rel = fs::relative(e.path(), root_).string();
      EXPECT_TRUE(rel.starts_with("state/") || rel == "etc/system.yaml")
          << rel << " was written outside the state directory";
    }
    ASSERT_TRUE(s->Discard(admin_).has_value());
  }
}

TEST_F(Box, ABoxWithNoConfigurationOrOneItMayNotWriteSaysSo) {
  fs::remove(Config());
  auto s = Make();
  EXPECT_TRUE(Has(s->Unwritable(), "has no system configuration"));
  EXPECT_FALSE(s->Edit(admin_, Address("10.9.0.5/24")).has_value());
}

}  // namespace
}  // namespace einheit::adapters::fw
