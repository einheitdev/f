/// @file test_sysconfig_backup.cc
/// @brief Getting a configuration off a box, and onto another one.
///
/// The gap this closes is the ordinary disaster: a box dies and its
/// configuration dies with it, and the replacement is provisioned
/// from scratch with every zone, pin, route, VLAN and reservation
/// retyped from memory.
///
/// The load side carries the thought. Interfaces are pinned to MAC
/// addresses on purpose — a name derived from probe order can be
/// reassigned by udev, and a firewall pointing at the wrong port is a
/// bypass rather than an outage. The same decision means a
/// configuration restored onto REPLACEMENT hardware pins names to
/// MACs that are not there, and the box would come up with no
/// interfaces and a policy attached to nothing.

#include <gtest/gtest.h>

#include <string>

#include "f/sysconfig/backup.h"
#include "f/sysconfig/observe.h"

namespace f::sysconfig {
namespace {

constexpr const char* kSystem = R"(hostname: box
zones:
  wan: {}
interfaces:
  wan0:
    mac: 00:11:22:33:44:01
    address: 192.168.1.10/24
    zone: wan
)";

constexpr const char* kRules = "@xdp(wan0)\nallow\n";

auto MakeBackup() -> Backup {
  Backup b;
  b.format = 1;
  b.source_hostname = "box";
  b.source_version = "0.1.0";
  b.taken_at = "2026-08-27T00:00:00.000Z";
  b.system_yaml = kSystem;
  b.rules_fw = kRules;
  b.fd_yaml = "log_level: info\n";
  return b;
}

/// A port table containing exactly the named MACs.
auto PortsWith(const std::vector<std::pair<std::string, std::string>>&
                   ports) -> PortTable {
  PortTable t;
  // Observed, explicitly. The default is kUnreadable, and a table
  // left at the default reports every interface as kUnknown rather
  // than absent -- which is correct, and is why the "could not look"
  // case below is its own test.
  t.availability = PortAvailability::kObserved;
  for (const auto& [name, mac] : ports) {
    Port p;
    p.name = name;
    p.mac = mac;
    t.ports.push_back(p);
  }
  return t;
}

// -- round trip -----------------------------------------------------

TEST(BackupTest, ItSurvivesItsOwnRoundTrip) {
  // This failed the first time it was written: `|-` strips the
  // trailing newline a text file ends with, so every backup failed
  // its own digest check the moment it was read back. Both sides
  // normalise to one trailing newline now.
  auto b = MakeBackup();
  auto parsed = ParseBackup(RenderBackup(b));
  ASSERT_TRUE(parsed.has_value()) << parsed.error();
  EXPECT_EQ(parsed->system_yaml, kSystem);
  EXPECT_EQ(parsed->rules_fw, kRules);
  EXPECT_EQ(parsed->source_hostname, "box");
  EXPECT_EQ(parsed->format, 1);
}

TEST(BackupTest, AFileWithNoTrailingNewlineStillVerifies) {
  auto b = MakeBackup();
  b.rules_fw = "@xdp(wan0)\nallow";  // no final newline
  auto parsed = ParseBackup(RenderBackup(b));
  ASSERT_TRUE(parsed.has_value()) << parsed.error();
  EXPECT_EQ(parsed->rules_fw, "@xdp(wan0)\nallow\n");
}

// A policy directory's backup carries its files beside their text, and
// a file renamed or edited by hand is caught by the digest.
TEST(BackupTest, APolicyDirectoryComesBackAsItsFiles) {
  auto b = MakeBackup();
  b.rules_fw = "zone wan = [wan0]\n\n@xdp(wan)\nallow\n";
  b.policy_files = {{"main.fw", "zone wan = [wan0]\n\n"},
                    {"zones/wan.fw", "@xdp(wan)\nallow\n"}};
  const auto text = RenderBackup(b);
  EXPECT_NE(text.find("policy_files:\n  - name: main.fw\n    text: |\n"
                      "      zone wan = [wan0]\n"),
            std::string::npos)
      << text;
  auto parsed = ParseBackup(text);
  ASSERT_TRUE(parsed.has_value()) << parsed.error();
  ASSERT_EQ(parsed->policy_files.size(), 2u);
  EXPECT_EQ(parsed->policy_files[1].first, "zones/wan.fw");
  EXPECT_EQ(parsed->policy_files[1].second, "@xdp(wan)\nallow\n");
  auto renamed = text;
  renamed.replace(renamed.find("zones/wan.fw"), 12, "zones/lan.fw");
  EXPECT_FALSE(ParseBackup(renamed).has_value());
  // A backup without files keeps the digest it always had.
  auto plain = MakeBackup();
  EXPECT_TRUE(ParseBackup(RenderBackup(plain)).has_value());
  EXPECT_EQ(RenderBackup(plain).find("policy_files"), std::string::npos);
}

TEST(BackupTest, ABoxWithNoPolicyBacksUpAnyway) {
  auto b = MakeBackup();
  b.rules_fw.clear();
  b.fd_yaml.clear();
  auto parsed = ParseBackup(RenderBackup(b));
  ASSERT_TRUE(parsed.has_value()) << parsed.error();
  EXPECT_TRUE(parsed->rules_fw.empty());
}

// -- integrity ------------------------------------------------------

TEST(BackupTest, AnEditedBackupIsRefused) {
  auto text = RenderBackup(MakeBackup());
  const auto at = text.find("192.168.1.10");
  ASSERT_NE(at, std::string::npos);
  text.replace(at, 12, "192.168.1.99");
  auto parsed = ParseBackup(text);
  ASSERT_FALSE(parsed.has_value());
  EXPECT_NE(parsed.error().find("digest"), std::string::npos)
      << parsed.error();
}

TEST(BackupTest, MetadataMayBeCorrectedByHand) {
  // The digest covers the documents and not the metadata on purpose:
  // a backup whose hostname was fixed by hand is still the same
  // configuration, and refusing it would make the check an obstacle.
  auto text = RenderBackup(MakeBackup());
  const auto at = text.find("source_hostname: box");
  ASSERT_NE(at, std::string::npos);
  text.replace(at, 20, "source_hostname: old");
  EXPECT_TRUE(ParseBackup(text).has_value());
}

TEST(BackupTest, ANewerFormatIsRefusedRatherThanGuessedAt) {
  // A newer backup may carry sections this build would silently
  // drop, and a restore that quietly loses half the configuration is
  // worse than one that refuses.
  auto text = RenderBackup(MakeBackup());
  const auto at = text.find("format: 1");
  ASSERT_NE(at, std::string::npos);
  text.replace(at, 9, "format: 2");
  auto parsed = ParseBackup(text);
  ASSERT_FALSE(parsed.has_value());
  EXPECT_NE(parsed.error().find("newer"), std::string::npos)
      << parsed.error();
}

TEST(BackupTest, SomethingThatIsNotABackupIsNamedAsSuch) {
  EXPECT_FALSE(ParseBackup("hostname: box\n").has_value());
  EXPECT_FALSE(ParseBackup("not: [yaml").has_value());
  EXPECT_FALSE(ParseBackup("").has_value());
}

// -- the hardware join ----------------------------------------------

TEST(BackupLoadTest, MatchingHardwareIsClean) {
  auto text = RenderBackup(MakeBackup());
  auto plan = PlanLoad(text, PortsWith({{"wan0", "00:11:22:33:44:01"}}));
  ASSERT_TRUE(plan.has_value()) << plan.error();
  EXPECT_TRUE(plan->missing_pins.empty());
  EXPECT_TRUE(plan->Clean());
}

TEST(BackupLoadTest, ReplacementHardwareIsNamedNotSilentlyAccepted) {
  // The case the feature exists for: the box died, this is the new
  // one, and none of the pinned MACs are here.
  auto text = RenderBackup(MakeBackup());
  auto plan = PlanLoad(text, PortsWith({{"eth0", "aa:bb:cc:dd:ee:ff"}}));
  ASSERT_TRUE(plan.has_value()) << plan.error();
  ASSERT_EQ(plan->missing_pins.size(), 1u);
  EXPECT_EQ(plan->missing_pins[0], "wan0");
  EXPECT_FALSE(plan->Clean());
}

TEST(BackupLoadTest, APortUnderTheWrongNameIsNotAMissingPin) {
  // The port is here, carrying its pinned identity under a name the
  // .link rename has not applied yet. A reboot fixes it; refusing
  // the restore would be wrong.
  auto text = RenderBackup(MakeBackup());
  auto plan = PlanLoad(text, PortsWith({{"enp1s0", "00:11:22:33:44:01"}}));
  ASSERT_TRUE(plan.has_value()) << plan.error();
  EXPECT_TRUE(plan->missing_pins.empty()) << plan->missing_pins.size();
}

TEST(BackupLoadTest, AnUnreadablePortTableIsNotAnAllClear) {
  // The bug this test was written against, found while writing it.
  // A default-constructed PortTable is kUnreadable, so every
  // interface comes back kUnknown -- "could not look", never
  // "absent". `missing_pins` is therefore empty, and the first
  // version of Clean() read that as a clean match and would have
  // restored a configuration onto hardware it had never checked.
  auto text = RenderBackup(MakeBackup());
  auto plan = PlanLoad(text, PortTable{});
  ASSERT_TRUE(plan.has_value()) << plan.error();
  EXPECT_FALSE(plan->hardware_checked);
  EXPECT_TRUE(plan->missing_pins.empty());
  EXPECT_FALSE(plan->Clean());
}

TEST(BackupLoadTest, AnObservedButEmptyBoxHasEveryPinMissing) {
  // Distinct from the above: here the ports WERE read and there are
  // none, so every pin really is absent.
  auto text = RenderBackup(MakeBackup());
  PortTable empty;
  empty.availability = PortAvailability::kObserved;
  auto plan = PlanLoad(text, empty);
  ASSERT_TRUE(plan.has_value()) << plan.error();
  EXPECT_TRUE(plan->hardware_checked);
  EXPECT_EQ(plan->missing_pins.size(), 1u);
  EXPECT_FALSE(plan->Clean());
}

TEST(BackupLoadTest, ABadConfigInsideTheBackupIsCarriedThrough) {
  auto b = MakeBackup();
  // No hardware identity: SC004, which the validator refuses.
  b.system_yaml =
      "hostname: box\nzones:\n  wan: {}\ninterfaces:\n"
      "  wan0:\n    address: none\n    zone: wan\n";
  PortTable observed;
  observed.availability = PortAvailability::kObserved;
  auto plan = PlanLoad(RenderBackup(b), observed);
  ASSERT_TRUE(plan.has_value()) << plan.error();
  EXPECT_FALSE(plan->diagnostics.empty());
  EXPECT_FALSE(plan->Clean());
}

}  // namespace
}  // namespace f::sysconfig
