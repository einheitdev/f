/// @file test_sysconfig_features.cc
/// @brief The feature switches: the document, the profiles, what a
///     system.yaml may not configure, and which units may not run.
///
/// The property under test is that the switch is hard. Three ways it
/// could fail to be: a typing mistake reads as "on"; a system.yaml
/// written before the switch keeps a service running; a file that
/// cannot be read falls back to the appliance. Each has a test that
/// starts from the state in which the soft behaviour would show.

#include <gtest/gtest.h>

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include "f/sysconfig/features.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/service_units.h"

namespace {

namespace sc = f::sysconfig;
using sc::Feature;

constexpr const char* kSource = "/etc/f/features.yaml";

/// An appliance document: f addresses the port and serves on it.
constexpr const char* kAppliance = R"(
hostname: bench
timezone: Europe/Berlin
zones:
  lan:
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:01"
    address: 10.10.0.1/24
    zone: lan
  lan0.20:
    vlan: 20
    parent: lan0
    address: 10.20.0.1/24
    zone: lan
services:
  dhcp:
    - zone: lan
      range: 10.10.0.100-10.10.0.200
  dns:
    - zone: lan
  ntp:
    - zone: lan
      upstream: [pool.ntp.org]
routes:
  - to: 10.99.0.0/16
    via: 10.10.0.254
logging:
  remote:
    - host: 10.10.0.9
)";

/// What a host firewall's document looks like.
constexpr const char* kHost = R"(
addressing: external
zones:
  wan:
interfaces:
  ens5:
    zone: wan
)";

auto Parse(const char* text) -> sc::SystemConfig {
  auto parsed = sc::ParseSystemConfigString(text);
  EXPECT_TRUE(parsed.has_value())
      << (parsed ? "" : parsed.error().diagnostics.front().Format());
  return parsed ? *parsed : sc::SystemConfig{};
}

auto Codes(const std::vector<sc::Diagnostic>& diags)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& d : diags) out.push_back(d.code);
  return out;
}

auto Mentions(const std::vector<sc::Diagnostic>& diags,
              const std::string& text) -> bool {
  for (const auto& d : diags) {
    if (d.message.find(text) != std::string::npos) return true;
  }
  return false;
}

class ScratchDir {
 public:
  ScratchDir() {
    dir_ = std::filesystem::temp_directory_path() /
           ("f-features-" + std::to_string(::getpid()) + "-" +
            std::to_string(counter_++));
    std::filesystem::create_directories(dir_);
  }
  ~ScratchDir() {
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
  }
  auto Write(const std::string& name, const std::string& text) const
      -> std::string {
    const auto path = dir_ / name;
    std::ofstream(path) << text;
    return path.string();
  }
  auto Path(const std::string& name) const -> std::string {
    return (dir_ / name).string();
  }

 private:
  static inline int counter_ = 0;
  std::filesystem::path dir_;
};

// -- the table --------------------------------------------------------

TEST(FeatureTable, HasOneRowPerFeatureInEnumOrder) {
  const auto& table = sc::FeatureTable();
  ASSERT_EQ(table.size(), sc::kFeatureCount);
  for (std::size_t i = 0; i < table.size(); ++i) {
    EXPECT_EQ(static_cast<std::size_t>(table[i].id), i)
        << table[i].key << " is out of place: InfoOf() indexes by "
        << "the enum";
    EXPECT_EQ(sc::FeatureByKey(table[i].key), table[i].id);
  }
  EXPECT_FALSE(sc::FeatureByKey("mdns").has_value());
}

TEST(FeatureTable, TheApplianceProfileIsEverything) {
  for (const auto& row : sc::FeatureTable()) {
    EXPECT_TRUE(sc::ProfileDefault(sc::Profile::kAppliance, row.id))
        << row.key;
  }
}

// -- the document -----------------------------------------------------

TEST(Features, NoFileIsTheApplianceWithEverythingOn) {
  ScratchDir dir;
  const auto set = sc::LoadFeatures(
      {dir.Path("features.yaml"), dir.Path("packaged.yaml")});
  EXPECT_TRUE(set.Ok());
  EXPECT_TRUE(set.source.empty());
  EXPECT_EQ(set.profile, sc::Profile::kAppliance);
  for (const auto& row : sc::FeatureTable()) {
    EXPECT_TRUE(set.Enabled(row.id)) << row.key;
    EXPECT_EQ(set.State(row.id).origin, sc::FeatureOrigin::kDefault);
  }
}

TEST(Features, TheHostProfileGivesUpTheNetworkAndKeepsThePolicy) {
  const auto set = sc::ParseFeatures("profile: host\n", kSource);
  ASSERT_TRUE(set.Ok());
  for (const auto f :
       {Feature::kInterfaces, Feature::kVlans, Feature::kIdentity,
        Feature::kDhcp, Feature::kDns, Feature::kNtp,
        Feature::kLogForwarding}) {
    EXPECT_FALSE(set.Enabled(f)) << sc::InfoOf(f).key;
    EXPECT_EQ(set.State(f).origin, sc::FeatureOrigin::kProfile);
  }
  for (const auto f : {Feature::kZones, Feature::kPolicyEdit,
                       Feature::kForwards, Feature::kTables,
                       Feature::kConsoleUsers}) {
    EXPECT_TRUE(set.Enabled(f)) << sc::InfoOf(f).key;
  }
}

TEST(Features, TheKubernetesProfileLeavesTablesAndEndpoints) {
  const auto set = sc::ParseFeatures("profile: kubernetes\n", kSource);
  ASSERT_TRUE(set.Ok());
  for (const auto& row : sc::FeatureTable()) {
    const bool kept = row.id == Feature::kTables ||
                      row.id == Feature::kEndpoints;
    EXPECT_EQ(set.Enabled(row.id), kept) << row.key;
  }
}

TEST(Features, AnOverrideWinsOverTheProfileAndSaysItIsOne) {
  const auto set = sc::ParseFeatures(
      "profile: host\nfeatures:\n  dhcp: on\n  tables: off\n",
      kSource);
  ASSERT_TRUE(set.Ok());
  EXPECT_TRUE(set.Enabled(Feature::kDhcp));
  EXPECT_EQ(set.State(Feature::kDhcp).origin,
            sc::FeatureOrigin::kOverride);
  EXPECT_FALSE(set.Enabled(Feature::kTables));
  EXPECT_EQ(set.State(Feature::kTables).origin,
            sc::FeatureOrigin::kOverride);
  // Untouched by the override: still the profile's.
  EXPECT_FALSE(set.Enabled(Feature::kDns));
  EXPECT_EQ(set.State(Feature::kDns).origin,
            sc::FeatureOrigin::kProfile);
}

TEST(Features, OverridesWithoutAProfileStartFromTheAppliance) {
  const auto set =
      sc::ParseFeatures("features:\n  dhcp: off\n", kSource);
  ASSERT_TRUE(set.Ok());
  EXPECT_EQ(set.profile, sc::Profile::kAppliance);
  EXPECT_FALSE(set.Enabled(Feature::kDhcp));
  EXPECT_TRUE(set.Enabled(Feature::kDns));
}

TEST(Features, AnUnknownFeatureIsAnErrorAndTurnsNothingOn) {
  // The mistake this exists for: `dhpc: off` read as "no opinion"
  // would leave DHCP on, on a box somebody meant to switch it off on.
  const auto set = sc::ParseFeatures(
      "profile: appliance\nfeatures:\n  dhpc: off\n", kSource);
  ASSERT_FALSE(set.Ok());
  EXPECT_EQ(Codes(set.errors), std::vector<std::string>{"FT002"});
  EXPECT_TRUE(Mentions(set.errors, "unknown feature 'dhpc'"));
  EXPECT_TRUE(Mentions(set.errors, kSource));
  EXPECT_EQ(set.errors.front().span.line, 3);
  for (const auto& row : sc::FeatureTable()) {
    EXPECT_FALSE(set.Enabled(row.id)) << row.key;
    EXPECT_EQ(set.State(row.id).origin, sc::FeatureOrigin::kError);
  }
}

TEST(Features, AFeatureAtTopLevelIsRefusedWithWhereItGoes) {
  const auto set = sc::ParseFeatures("dhcp: off\n", kSource);
  ASSERT_FALSE(set.Ok());
  EXPECT_EQ(set.errors.front().code, "FT002");
  EXPECT_NE(set.errors.front().hint.find("features:"),
            std::string::npos);
}

TEST(Features, AnUnknownProfileIsAnError) {
  const auto set = sc::ParseFeatures("profile: router\n", kSource);
  ASSERT_FALSE(set.Ok());
  EXPECT_EQ(set.errors.front().code, "FT003");
  EXPECT_FALSE(set.Enabled(Feature::kPolicyEdit));
}

TEST(Features, AValueThatIsNotASwitchIsAnError) {
  const auto set =
      sc::ParseFeatures("features:\n  dhcp: maybe\n", kSource);
  ASSERT_FALSE(set.Ok());
  EXPECT_EQ(set.errors.front().code, "FT004");
}

TEST(Features, BrokenYamlIsAnErrorWithItsLine) {
  const auto set =
      sc::ParseFeatures("profile: host\nfeatures: [dhcp\n", kSource);
  ASSERT_FALSE(set.Ok());
  EXPECT_EQ(set.errors.front().code, "FT001");
  EXPECT_FALSE(set.Enabled(Feature::kDhcp));
}

TEST(Features, EtcReplacesThePackagedShapeWhole) {
  ScratchDir dir;
  const auto packaged =
      dir.Write("packaged.yaml", "profile: kubernetes\n");
  const auto etc = dir.Path("features.yaml");

  // Only the packaged file: the image's shape is the answer.
  auto set = sc::LoadFeatures({etc, packaged});
  EXPECT_EQ(set.profile, sc::Profile::kKubernetes);
  EXPECT_EQ(set.source, packaged);
  EXPECT_FALSE(set.Enabled(Feature::kPolicyEdit));

  // /etc exists: nothing of the packaged file is left. Not merged, so
  // one file says what the box does.
  dir.Write("features.yaml", "features:\n  dhcp: off\n");
  set = sc::LoadFeatures({etc, packaged});
  EXPECT_EQ(set.profile, sc::Profile::kAppliance);
  EXPECT_EQ(set.source, etc);
  EXPECT_TRUE(set.Enabled(Feature::kPolicyEdit));
  EXPECT_FALSE(set.Enabled(Feature::kDhcp));
}

TEST(Features, AFileThatCannotBeReadDoesNotFallBack) {
  if (::geteuid() == 0) GTEST_SKIP() << "root reads everything";
  ScratchDir dir;
  const auto etc = dir.Write("features.yaml", "profile: host\n");
  const auto packaged =
      dir.Write("packaged.yaml", "profile: appliance\n");
  std::filesystem::permissions(etc, std::filesystem::perms::none);
  const auto set = sc::LoadFeatures({etc, packaged});
  std::filesystem::permissions(etc, std::filesystem::perms::owner_all);
  ASSERT_FALSE(set.Ok());
  EXPECT_EQ(set.errors.front().code, "FT001");
  EXPECT_FALSE(set.Enabled(Feature::kDhcp));
}

TEST(Features, WhyOffNamesTheFeatureTheFileAndTheProfile) {
  auto set = sc::ParseFeatures("profile: host\n", kSource);
  EXPECT_EQ(set.WhyOff(Feature::kDhcp),
            "DHCP is turned off on this box (/etc/f/features.yaml, "
            "profile host)");
  set = sc::ParseFeatures("features:\n  dhcp: off\n", kSource);
  EXPECT_EQ(set.WhyOff(Feature::kDhcp),
            "DHCP is turned off on this box (/etc/f/features.yaml)");
}

// -- against system.yaml ----------------------------------------------

TEST(CheckFeatures, TheApplianceDocumentAgreesWithNoFile) {
  EXPECT_TRUE(
      sc::CheckFeatures(Parse(kAppliance), sc::FeatureSet{}).empty());
}

TEST(CheckFeatures, TheHostDocumentAgreesWithTheHostProfile) {
  const auto set = sc::ParseFeatures("profile: host\n", kSource);
  const auto diags = sc::CheckFeatures(Parse(kHost), set);
  EXPECT_TRUE(diags.empty())
      << (diags.empty() ? "" : diags.front().Format());
}

TEST(CheckFeatures, EachSwitchRefusesWhatItGates) {
  const auto cfg = Parse(kAppliance);
  const std::map<std::string, std::string> expect = {
      {"vlans", "interface 'lan0.20' is a VLAN"},
      {"identity", "sets `hostname`"},
      {"zones", "declares zone 'lan'"},
      {"dhcp", "serves DHCP in zone 'lan'"},
      {"dns", "forwards DNS in zone 'lan'"},
      {"ntp", "configures time"},
      {"log-forwarding", "forwards the log to 10.10.0.9"},
  };
  for (const auto& [key, text] : expect) {
    // Appliance with exactly one thing off, so a finding can only be
    // that switch's.
    const auto set = sc::ParseFeatures(
        "features:\n  " + key + ": off\n", kSource);
    ASSERT_TRUE(set.Ok()) << key;
    const auto diags = sc::CheckFeatures(cfg, set);
    ASSERT_FALSE(diags.empty()) << key << " refused nothing";
    for (const auto& d : diags) {
      EXPECT_EQ(d.code, "FT010") << key;
      EXPECT_EQ(d.severity, sc::Severity::kError);
      EXPECT_NE(d.message.find(kSource), std::string::npos)
          << "the refusal does not name the file: " << d.message;
    }
    EXPECT_TRUE(Mentions(diags, text)) << key << ": "
                                       << diags.front().message;
  }
}

TEST(CheckFeatures, DhcpOffNamesTheLineOfTheBlock) {
  const auto set =
      sc::ParseFeatures("features:\n  dhcp: off\n", kSource);
  const auto diags = sc::CheckFeatures(Parse(kAppliance), set);
  ASSERT_EQ(diags.size(), 1u);
  EXPECT_GT(diags.front().span.line, 0);
  EXPECT_NE(diags.front().message.find(
                "DHCP is turned off on this box"),
            std::string::npos);
  EXPECT_NE(diags.front().hint.find("dhcp: on"), std::string::npos);
}

TEST(CheckFeatures, InterfacesOffNeedsEveryPortExternal) {
  const auto set =
      sc::ParseFeatures("features:\n  interfaces: off\n", kSource);
  const auto diags = sc::CheckFeatures(Parse(kAppliance), set);
  // Both ports are f's, and there is a route.
  EXPECT_EQ(Codes(diags),
            (std::vector<std::string>{"FT011", "FT011", "FT010"}));
  EXPECT_NE(diags.front().hint.find("addressing: external"),
            std::string::npos);
  // The same switch against a document that says the host owns them.
  EXPECT_TRUE(sc::CheckFeatures(Parse(kHost), set).empty());
}

TEST(CheckFeatures, ADocumentInErrorRefusesEverything) {
  const auto set = sc::ParseFeatures("profile: nope\n", kSource);
  const auto diags = sc::CheckFeatures(Parse(kHost), set);
  ASSERT_EQ(diags.size(), 1u);
  EXPECT_EQ(diags.front().code, "FT003");
}

// -- units ------------------------------------------------------------

TEST(GateUnit, AUnitWithEveryFeatureOffMayNotRun) {
  const auto set = sc::ParseFeatures("profile: host\n", kSource);
  const auto dnsmasq = sc::GateUnit("f-dnsmasq.service", nullptr, set);
  EXPECT_FALSE(dnsmasq.allowed);
  EXPECT_NE(dnsmasq.reason.find("DHCP is turned off"),
            std::string::npos);
  EXPECT_FALSE(sc::GateUnit("f-chrony.service", nullptr, set).allowed);
  // Not a feature's unit: never this function's to refuse.
  EXPECT_TRUE(sc::GateUnit("fd.service", nullptr, set).allowed);
}

TEST(GateUnit, HalfAUnitOffStopsItOnlyWhileTheDocumentStillAsks) {
  const auto set =
      sc::ParseFeatures("features:\n  dhcp: off\n", kSource);
  // DNS is on, nothing known about the document: it may run.
  EXPECT_TRUE(sc::GateUnit("f-dnsmasq.service", nullptr, set).allowed);
  // The running document still serves DHCP: the whole unit stops,
  // because there is no dnsmasq with half its config removed.
  const auto serving = Parse(kAppliance);
  const auto gate = sc::GateUnit("f-dnsmasq.service", &serving, set);
  EXPECT_FALSE(gate.allowed);
  EXPECT_NE(gate.reason.find("still configures"), std::string::npos);
  // Cleaned: DNS alone may run.
  const auto clean = Parse(kHost);
  EXPECT_TRUE(sc::GateUnit("f-dnsmasq.service", &clean, set).allowed);
}

TEST(GateUnit, UpdatesAreTheAppliancesAlone) {
  // The appliance updates itself; a host or a Kubernetes node is
  // updated by its own apt, and f-update.service skips its start.
  const auto appliance = sc::ParseFeatures("profile: appliance\n", kSource);
  EXPECT_TRUE(sc::GateUnit("f-update.service", nullptr, appliance).allowed);
  for (const char* profile : {"host", "kubernetes"}) {
    const auto set = sc::ParseFeatures(
        std::string("profile: ") + profile + "\n", kSource);
    const auto gate = sc::GateUnit("f-update.service", nullptr, set);
    EXPECT_FALSE(gate.allowed) << profile;
    EXPECT_NE(gate.reason.find("updates"), std::string::npos) << profile;
  }
  const auto none = sc::LoadFeatures({"/nonexistent/a", "/nonexistent/b"});
  EXPECT_TRUE(none.Enabled(sc::Feature::kUpdates));
}

TEST(GateUnit, ADocumentInErrorAllowsNoFeatureUnit) {
  const auto set = sc::ParseFeatures("dhcp: off\n", kSource);
  EXPECT_FALSE(sc::GateUnit("f-chrony.service", nullptr, set).allowed);
}

/// The smallest systemd that moves: enough to see a unit go from
/// running to stopped, and to see that nothing was run.
struct TinySystemd {
  struct Unit {
    std::string active = "inactive";
    std::string enabled = "disabled";
    std::string load = "loaded";
    bool refuses_to_stop = false;
  };
  std::map<std::string, Unit> units;
  std::vector<std::string> commands;

  auto Ops() -> sc::SystemdOps {
    sc::SystemdOps ops;
    ops.observe = [this](const std::string& unit) {
      sc::UnitObservation obs;
      const auto it = units.find(unit);
      if (it == units.end()) {
        obs.load_state = "not-found";
        return obs;
      }
      obs.active_state = it->second.active;
      obs.enabled_state = it->second.enabled;
      obs.load_state = it->second.load;
      return obs;
    };
    ops.act = [this](const std::vector<std::string>& verb,
                     const std::string& unit) {
      std::string line;
      for (const auto& v : verb) line += v + " ";
      commands.push_back(line + unit);
      auto& u = units[unit];
      if (u.refuses_to_stop) {
        return std::pair<int, std::string>{1, "Job failed."};
      }
      u.active = "inactive";
      u.enabled = "disabled";
      return std::pair<int, std::string>{0, ""};
    };
    return ops;
  }
};

TEST(EnforceUnitGates, StopsARunningUnitWhoseFeatureWentOff) {
  TinySystemd systemd;
  systemd.units["f-dnsmasq.service"] = {"active", "enabled"};
  systemd.units["f-chrony.service"] = {"active", "enabled"};
  const auto set =
      sc::ParseFeatures("features:\n  dhcp: off\n  dns: off\n",
                        kSource);
  const auto serving = Parse(kAppliance);

  const auto lines =
      sc::EnforceUnitGates(&serving, set, systemd.Ops());

  // Before: running and enabled. After: neither. And chrony, whose
  // feature is on, was not touched.
  EXPECT_EQ(systemd.units["f-dnsmasq.service"].active, "inactive");
  EXPECT_EQ(systemd.units["f-dnsmasq.service"].enabled, "disabled");
  EXPECT_EQ(systemd.units["f-chrony.service"].active, "active");
  EXPECT_EQ(systemd.commands,
            std::vector<std::string>{"disable --now f-dnsmasq.service"});
  ASSERT_EQ(lines.size(), 1u);
  EXPECT_NE(lines.front().find("stopped and disabled"),
            std::string::npos);
  EXPECT_NE(lines.front().find("DHCP is turned off"),
            std::string::npos);
}

TEST(EnforceUnitGates, RunsNothingOnAnAppliance) {
  TinySystemd systemd;
  systemd.units["f-dnsmasq.service"] = {"active", "enabled"};
  systemd.units["f-chrony.service"] = {"active", "enabled"};
  const auto serving = Parse(kAppliance);
  const auto lines = sc::EnforceUnitGates(&serving, sc::FeatureSet{},
                                          systemd.Ops());
  EXPECT_TRUE(lines.empty());
  EXPECT_TRUE(systemd.commands.empty());
}

TEST(EnforceUnitGates, AStoppedDisabledUnitIsLeftAloneAndUnreported) {
  TinySystemd systemd;
  systemd.units["f-dnsmasq.service"] = {};
  const auto set = sc::ParseFeatures("profile: host\n", kSource);
  EXPECT_TRUE(
      sc::EnforceUnitGates(nullptr, set, systemd.Ops()).empty());
  EXPECT_TRUE(systemd.commands.empty());
}

TEST(EnforceUnitGates, AUnitThatWillNotStopIsReportedAsStillRunning) {
  TinySystemd systemd;
  systemd.units["f-chrony.service"] = {"active", "enabled", "loaded",
                                       true};
  const auto set = sc::ParseFeatures("profile: host\n", kSource);
  const auto lines = sc::EnforceUnitGates(nullptr, set, systemd.Ops());
  ASSERT_EQ(lines.size(), 1u);
  EXPECT_NE(lines.front().find("STILL RUNNING"), std::string::npos);
}

TEST(EnforceUnitGates, AProcessThatMayNotActSaysWhatIsDue) {
  TinySystemd systemd;
  systemd.units["f-chrony.service"] = {"active", "enabled"};
  auto ops = systemd.Ops();
  ops.act = nullptr;
  const auto set = sc::ParseFeatures("profile: host\n", kSource);
  const auto lines = sc::EnforceUnitGates(nullptr, set, ops);
  ASSERT_EQ(lines.size(), 1u);
  EXPECT_NE(lines.front().find("should be stopped"),
            std::string::npos);
  EXPECT_EQ(systemd.units["f-chrony.service"].active, "active");
}

}  // namespace
