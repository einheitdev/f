/// @file test_confd_features.cc
/// @brief f-confd holds a candidate, and the running box, to the
///     feature switches.
///
/// Every refusal here is paired with the same candidate being accepted
/// when the switch is on, so that a test cannot pass because the
/// document was refused for some other reason. Every "stopped" starts
/// from a unit that is running.

#include <gtest/gtest.h>

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "einheit/cli/confd/config_backend.h"
#include "f/confd/system_backend.h"

namespace {

namespace cc = einheit::cli::confd;
namespace sc = f::sysconfig;

/// A host firewall's document: nothing a profile turns off.
constexpr const char* kHostDoc = R"(addressing: external
zones:
  wan:
interfaces:
  ens5:
    zone: wan
)";

/// The same, naming the box. `identity` gates the last line and
/// nothing else in the apply path needs a tool this bench lacks.
constexpr const char* kNamedDoc = R"(zones:
  lan:
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:01"
    address: 10.10.0.1/24
    zone: lan
hostname: bench
)";

/// An appliance serving DHCP.
constexpr const char* kDhcpDoc = R"(zones:
  lan:
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:01"
    address: 10.10.0.1/24
    zone: lan
services:
  dhcp:
    - zone: lan
      range: 10.10.0.100-10.10.0.200
)";

auto ReadFile(const std::filesystem::path& p) -> std::string {
  std::ifstream in(p);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

/// A systemd with two units that can be running, and a record of what
/// was run against it.
struct Units {
  std::map<std::string, std::string> active;
  std::vector<std::string> commands;

  auto Ops() -> sc::SystemdOps {
    sc::SystemdOps ops;
    ops.observe = [this](const std::string& unit) {
      sc::UnitObservation obs;
      obs.load_state = "loaded";
      const auto it = active.find(unit);
      const bool up = it != active.end() && it->second == "active";
      obs.active_state = up ? "active" : "inactive";
      obs.enabled_state = up ? "enabled" : "disabled";
      return obs;
    };
    ops.act = [this](const std::vector<std::string>& verb,
                     const std::string& unit) {
      std::string line;
      for (const auto& v : verb) line += v + " ";
      commands.push_back(line + unit);
      active[unit] = "inactive";
      return std::pair<int, std::string>{0, ""};
    };
    return ops;
  }
};

class Box {
 public:
  explicit Box(const std::string& running) {
    root_ = std::filesystem::temp_directory_path() /
            ("f_confd_feat_" + std::to_string(::getpid()) + "_" +
             std::to_string(++counter_));
    std::filesystem::remove_all(root_);
    std::filesystem::create_directories(root_);
    std::ofstream(config()) << running;
  }
  ~Box() {
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  auto config() const -> std::filesystem::path {
    return root_ / "system.yaml";
  }
  auto features() const -> std::filesystem::path {
    return root_ / "features.yaml";
  }
  auto networkd() const -> std::filesystem::path {
    return root_ / "network";
  }
  auto SetFeatures(const std::string& text) const -> void {
    std::ofstream(features()) << text;
  }

  auto Options() -> f::confd::SystemBackendOptions {
    f::confd::SystemBackendOptions o;
    o.config_path = config().string();
    o.snapshot_dir = (root_ / "snapshots").string();
    o.networkd_dir = networkd().string();
    o.sysctl_dir = (root_ / "sysctl.d").string();
    o.sysctl_proc_dir = (root_ / "proc-sys").string();
    o.dnsmasq_conf = (root_ / "dnsmasq.conf").string();
    o.chrony_conf = (root_ / "chrony.conf").string();
    o.rsyslog_conf = (root_ / "rsyslog.conf").string();
    o.features.etc = features().string();
    o.features.packaged = (root_ / "packaged.yaml").string();
    o.activate = [this](const f::confd::Activation&)
        -> std::expected<std::string, std::string> {
      ++activations;
      return "activated (test)";
    };
    o.unit_ops = units.Ops();
    return o;
  }

  Units units;
  int activations = 0;

 private:
  std::filesystem::path root_;
  static inline int counter_ = 0;
};

auto Apply(f::confd::SystemBackend* backend, const std::string& text)
    -> std::expected<cc::CommitId, einheit::cli::Error<cc::ApplyError>> {
  auto digest = backend->Snapshot(text);
  EXPECT_TRUE(digest.has_value());
  cc::Candidate candidate;
  candidate.values[f::confd::kConfigKey] = *digest;
  return backend->Apply(candidate);
}

TEST(ConfdFeatures, ACandidateThatConfiguresADisabledFeatureIsRefused) {
  Box box(kHostDoc);
  box.SetFeatures("features:\n  identity: off\n");
  f::confd::SystemBackend backend(box.Options());

  auto applied = Apply(&backend, kNamedDoc);

  ASSERT_FALSE(applied.has_value());
  EXPECT_EQ(applied.error().code, cc::ApplyError::ValidationFailed);
  const auto& why = applied.error().message;
  EXPECT_NE(why.find("FT010"), std::string::npos) << why;
  EXPECT_NE(why.find("hostname and timezone is turned off on this box"),
            std::string::npos)
      << why;
  EXPECT_NE(why.find(box.features().string()), std::string::npos)
      << "the refusal does not name the file: " << why;
  // Nothing of the candidate reached the box.
  EXPECT_EQ(ReadFile(box.config()), kHostDoc);
  EXPECT_FALSE(std::filesystem::exists(box.networkd()));
  EXPECT_EQ(box.activations, 0);
}

TEST(ConfdFeatures, TheSameCandidateAppliesWhenTheSwitchIsOn) {
  Box box(kHostDoc);
  f::confd::SystemBackend backend(box.Options());

  auto applied = Apply(&backend, kNamedDoc);

  ASSERT_TRUE(applied.has_value()) << applied.error().message;
  EXPECT_EQ(ReadFile(box.config()), kNamedDoc);
  EXPECT_EQ(box.activations, 1);
  // No file, so the report has nothing to say about one.
  EXPECT_EQ(backend.LastReport().find("features:"), std::string::npos);
}

TEST(ConfdFeatures, TheSwitchIsReadOnEveryApply) {
  Box box(kHostDoc);
  f::confd::SystemBackend backend(box.Options());
  ASSERT_TRUE(Apply(&backend, kNamedDoc).has_value());

  // Root throws the switch; f-confd is not restarted.
  box.SetFeatures("features:\n  identity: off\n");
  auto again = Apply(&backend, kNamedDoc);
  ASSERT_FALSE(again.has_value());
  EXPECT_NE(again.error().message.find("FT010"), std::string::npos);

  // And back.
  std::filesystem::remove(box.features());
  EXPECT_TRUE(Apply(&backend, kNamedDoc).has_value());
}

TEST(ConfdFeatures, AFeaturesDocumentInErrorRefusesEveryApply) {
  Box box(kHostDoc);
  box.SetFeatures("profile: host\nfeatures:\n  dhpc: off\n");
  f::confd::SystemBackend backend(box.Options());

  auto applied = Apply(&backend, kHostDoc);

  ASSERT_FALSE(applied.has_value());
  EXPECT_NE(applied.error().message.find("FT002"), std::string::npos)
      << applied.error().message;
  EXPECT_NE(applied.error().message.find("unknown feature 'dhpc'"),
            std::string::npos);
  EXPECT_EQ(box.activations, 0);
}

TEST(ConfdFeatures, InterfacesOffRefusesADocumentThatLetsFOwnAPort) {
  Box box(kHostDoc);
  box.SetFeatures("profile: host\n");
  f::confd::SystemBackend backend(box.Options());

  auto applied = Apply(&backend, kNamedDoc);

  ASSERT_FALSE(applied.has_value());
  EXPECT_NE(applied.error().message.find("FT011"), std::string::npos)
      << applied.error().message;
  EXPECT_NE(applied.error().message.find("addressing: external"),
            std::string::npos);
  // The host document is what that profile is for.
  auto host = Apply(&backend, kHostDoc);
  ASSERT_TRUE(host.has_value()) << host.error().message;
}

TEST(ConfdFeatures, OnToOffStopsTheUnitOnTheNextApplyAndSaysWhy) {
  Box box(kHostDoc);
  box.units.active["f-dnsmasq.service"] = "active";
  box.units.active["f-chrony.service"] = "active";
  box.SetFeatures("profile: host\nfeatures:\n  ntp: on\n");
  f::confd::SystemBackend backend(box.Options());

  auto applied = Apply(&backend, kHostDoc);

  ASSERT_TRUE(applied.has_value()) << applied.error().message;
  EXPECT_EQ(box.units.active["f-dnsmasq.service"], "inactive");
  // NTP was left on: its unit is not this switch's to stop.
  EXPECT_EQ(box.units.active["f-chrony.service"], "active");
  EXPECT_EQ(box.units.commands,
            std::vector<std::string>{"disable --now f-dnsmasq.service"});
  const auto report = backend.LastReport();
  EXPECT_NE(report.find("f-dnsmasq.service: stopped and disabled: DHCP "
                        "is turned off on this box"),
            std::string::npos)
      << report;
  EXPECT_NE(report.find("features: profile host"), std::string::npos)
      << report;
}

TEST(ConfdFeatures, ARefusedApplyStillStopsWhatMayNotRun) {
  // The box is running a document that serves DHCP; then DHCP and
  // DNS were turned off. The operator's next apply still carries the
  // block, so it is refused, and the server stops anyway.
  Box box(kDhcpDoc);
  box.units.active["f-dnsmasq.service"] = "active";
  box.SetFeatures("features:\n  dhcp: off\n  dns: off\n");
  f::confd::SystemBackend backend(box.Options());

  auto applied = Apply(&backend, kDhcpDoc);

  ASSERT_FALSE(applied.has_value());
  EXPECT_NE(applied.error().message.find("FT010"), std::string::npos);
  EXPECT_NE(applied.error().message.find("stopped and disabled"),
            std::string::npos)
      << applied.error().message;
  EXPECT_EQ(box.units.active["f-dnsmasq.service"], "inactive");
}

TEST(ConfdFeatures, AtStartTheRunningBoxIsHeldToTheSwitches) {
  Box box(kDhcpDoc);
  box.units.active["f-dnsmasq.service"] = "active";
  // DNS stays on, DHCP is off, and the running document serves DHCP:
  // the whole unit stops rather than half of it.
  box.SetFeatures("features:\n  dhcp: off\n");
  f::confd::SystemBackend backend(box.Options());

  const auto report = backend.EnforceFeatures();

  ASSERT_EQ(report.conflicts.size(), 1u);
  EXPECT_EQ(report.conflicts.front().code, "FT010");
  ASSERT_EQ(report.units.size(), 1u);
  EXPECT_NE(report.units.front().find("still configures"),
            std::string::npos);
  EXPECT_EQ(box.units.active["f-dnsmasq.service"], "inactive");
  // Only the service failed closed. The document, and with it the
  // address the box is reached on, is exactly as it was.
  EXPECT_EQ(ReadFile(box.config()), kDhcpDoc);
  EXPECT_EQ(box.activations, 0);
}

TEST(ConfdFeatures, AtStartAnApplianceIsLeftAlone) {
  Box box(kDhcpDoc);
  box.units.active["f-dnsmasq.service"] = "active";
  f::confd::SystemBackend backend(box.Options());

  const auto report = backend.EnforceFeatures();

  EXPECT_TRUE(report.conflicts.empty());
  EXPECT_TRUE(report.units.empty());
  EXPECT_TRUE(box.units.commands.empty());
  EXPECT_EQ(box.units.active["f-dnsmasq.service"], "active");
}

}  // namespace
