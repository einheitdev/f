/// @file test_sysconfig_addressing.cc
/// @brief `addressing: external`: f maps ports to zones and writes
/// nothing for them.
///
/// The failure this mode exists to prevent is f installed on a server
/// that already has a network. The generated `10-f-*.network` sorts
/// ahead of netplan's `10-netplan-*` and replaces it; even the
/// "unconfigured" one carries an empty [Network] section, so the port
/// loses its address, its DHCP-supplied MTU and its router
/// advertisements. These tests hold the promise to the files: no unit
/// of any kind for an external port, no host-wide v6 sysctl that
/// reaches it, and a refusal -- not a quiet drop -- for a document
/// that asks f to configure one anyway.

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/ipv6.h"
#include "f/sysconfig/networkd.h"
#include "f/sysconfig/observe.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"

namespace f::sysconfig {
namespace {

namespace fs = std::filesystem;

/// The cloud VM: two NICs addressed by cloud-init, both in zones.
constexpr const char* kCloudVm = R"YAML(
addressing: external
zones:
  wan:
  lan:
interfaces:
  ens5:
    zone: wan
  ens6:
    zone: lan
)YAML";

/// One port the host owns, one f owns.
constexpr const char* kMixed = R"YAML(
addressing: external
zones:
  wan:
  lab:
interfaces:
  ens5:
    zone: wan
  lab0:
    addressing: f
    path: "pci-0000:00:06.0"
    address: 10.10.0.1/24
    zone: lab
)YAML";

auto MustParse(const std::string& yaml) -> SystemConfig {
  auto parsed = ParseSystemConfigString(yaml);
  EXPECT_TRUE(parsed.has_value())
      << (parsed ? "" : parsed.error().diagnostics.front().Format());
  return parsed.value_or(SystemConfig{});
}

auto Codes(const ValidationResult& r, Severity sev = Severity::kError)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& d : r.diagnostics) {
    if (d.severity == sev) out.push_back(d.code);
  }
  return out;
}

auto Has(const std::vector<std::string>& v, const std::string& x)
    -> bool {
  return std::find(v.begin(), v.end(), x) != v.end();
}

auto FindDiag(const ValidationResult& r, const std::string& code)
    -> const Diagnostic* {
  for (const auto& d : r.diagnostics) {
    if (d.code == code) return &d;
  }
  return nullptr;
}

class UnitDir {
 public:
  UnitDir() {
    dir_ = fs::temp_directory_path() /
           std::format("f-addressing-{}-{}", ::getpid(), ++counter_);
    fs::create_directories(dir_);
  }
  ~UnitDir() {
    std::error_code ec;
    fs::remove_all(dir_, ec);
  }
  auto path() const -> std::string { return dir_.string(); }
  auto Files() const -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& e : fs::directory_iterator(dir_)) {
      out.push_back(e.path().filename().string());
    }
    std::sort(out.begin(), out.end());
    return out;
  }
  auto Write(const std::string& name, const std::string& text) const
      -> void {
    std::ofstream(dir_ / name) << text;
  }

 private:
  fs::path dir_;
  static inline int counter_ = 0;
};

// -- the model ---------------------------------------------------------

TEST(AddressingParse, TheDocumentDefaultReachesEveryInterface) {
  auto cfg = MustParse(kCloudVm);
  EXPECT_EQ(cfg.addressing, Addressing::kExternal);
  EXPECT_TRUE(cfg.addressing_stated);
  ASSERT_EQ(cfg.interfaces.size(), 2u);
  for (const auto& i : cfg.interfaces) {
    EXPECT_EQ(i.addressing, Addressing::kExternal) << i.name;
  }
  EXPECT_EQ(cfg.ExternalInterfaceNames(),
            (std::vector<std::string>{"ens5", "ens6"}));
  EXPECT_TRUE(cfg.OwnedInterfaceNames().empty());
}

TEST(AddressingParse, AnInterfaceMayOverrideTheDocument) {
  auto cfg = MustParse(kMixed);
  EXPECT_EQ(cfg.FindInterface("ens5")->addressing,
            Addressing::kExternal);
  EXPECT_EQ(cfg.FindInterface("lab0")->addressing, Addressing::kOwned);
}

// Every document written before the key existed describes an
// appliance, and reading one as external would leave its ports with
// no address after an upgrade.
TEST(AddressingParse, ADocumentThatDoesNotSayIsOwnedAndSaysSo) {
  auto cfg = MustParse(R"YAML(
zones:
  wan:
interfaces:
  wan0:
    mac: "52:54:00:aa:bb:01"
    address: dhcp
    zone: wan
)YAML");
  EXPECT_EQ(cfg.addressing, Addressing::kOwned);
  EXPECT_FALSE(cfg.addressing_stated);
  EXPECT_EQ(cfg.interfaces[0].addressing, Addressing::kOwned);
}

TEST(AddressingParse, AnUnknownValueIsRefusedNotGuessed) {
  for (const char* yaml : {"addressing: netplan\n",
                           "interfaces:\n  ens5:\n    addressing: yes\n"}) {
    auto parsed = ParseSystemConfigString(yaml);
    ASSERT_FALSE(parsed.has_value()) << yaml;
    EXPECT_EQ(parsed.error().diagnostics.front().code, "SC080") << yaml;
  }
}

// -- generation --------------------------------------------------------

TEST(AddressingNetworkd, AnExternalPortGetsNoUnitOfAnyKind) {
  NetworkdOptions opts;
  opts.dir = "/x";
  EXPECT_TRUE(PlanNetworkd(MustParse(kCloudVm), opts).empty());
}

TEST(AddressingNetworkd, AMixedDocumentWritesOnlyTheOwnedPort) {
  NetworkdOptions opts;
  opts.dir = "/x";
  std::vector<std::string> paths;
  for (const auto& u : PlanNetworkd(MustParse(kMixed), opts)) {
    paths.push_back(u.path);
    EXPECT_EQ(u.interface, "lab0");
  }
  EXPECT_EQ(paths, (std::vector<std::string>{"/x/10-f-lab0.link",
                                             "/x/10-f-lab0.network"}));
}

TEST(AddressingNetworkd, ApplyWritesNothingToTheUnitDirectory) {
  UnitDir dir;
  // What cloud-init leaves behind, and what f must not compete with.
  dir.Write("10-netplan-ens5.network", "[Match]\nName=ens5\n");
  NetworkdOptions opts;
  opts.dir = dir.path();
  auto report = ApplyNetworkd(MustParse(kCloudVm), opts);
  ASSERT_TRUE(report.has_value()) << report.error();
  EXPECT_TRUE(report->changed.empty());
  EXPECT_TRUE(report->removed.empty());
  EXPECT_EQ(dir.Files(),
            (std::vector<std::string>{"10-netplan-ens5.network"}));
}

// Switching a port from f to external takes f's own files away: they
// would otherwise go on outranking the host's at the next boot.
TEST(AddressingNetworkd, BecomingExternalRemovesTheUnitsFWroteBefore) {
  UnitDir dir;
  NetworkdOptions opts;
  opts.dir = dir.path();
  auto owned = MustParse(R"YAML(
zones:
  wan:
interfaces:
  ens5:
    mac: "52:54:00:aa:bb:01"
    address: dhcp
    zone: wan
)YAML");
  ASSERT_TRUE(ApplyNetworkd(owned, opts).has_value());
  ASSERT_EQ(dir.Files(), (std::vector<std::string>{
                             "10-f-ens5.link", "10-f-ens5.network"}));

  auto report = ApplyNetworkd(MustParse(R"YAML(
addressing: external
zones:
  wan:
interfaces:
  ens5:
    zone: wan
)YAML"),
                              opts);
  ASSERT_TRUE(report.has_value()) << report.error();
  EXPECT_EQ(report->removed.size(), 2u);
  EXPECT_TRUE(dir.Files().empty());
}

// The host's own `.link` naming an external port is the host doing
// its job, not a competing claim.
TEST(AddressingNetworkd, AHostLinkForAnExternalPortIsNotAClash) {
  UnitDir dir;
  dir.Write("10-netplan-ens5.link",
            "[Match]\nMACAddress=52:54:00:aa:bb:01\n\n[Link]\n"
            "Name=uplink\n");
  NetworkdOptions opts;
  opts.dir = dir.path();
  auto report = ApplyNetworkd(MustParse(R"YAML(
addressing: external
zones:
  wan:
interfaces:
  ens5:
    mac: "52:54:00:aa:bb:01"
    zone: wan
)YAML"),
                              opts);
  ASSERT_TRUE(report.has_value()) << report.error();
  EXPECT_TRUE(report->conflicts.empty());
}

TEST(AddressingNetworkd, AnOwnedDhcpPortTakesTheMtuItIsGiven) {
  NetworkdOptions opts;
  opts.dir = "/x";
  auto units = PlanNetworkd(MustParse(R"YAML(
zones:
  wan:
interfaces:
  wan0:
    path: "pci-0000:00:05.0"
    address: dhcp
    zone: wan
  lan0:
    path: "pci-0000:00:06.0"
    address: 10.10.0.1/24
    zone: wan
)YAML"),
                            opts);
  ASSERT_EQ(units.size(), 4u);
  const auto& wan = units[1].content;
  const auto& lan = units[3].content;
  EXPECT_NE(wan.find("[DHCPv4]\nUseMTU=yes\n"), std::string::npos)
      << wan;
  // Above [Link], so networkd reads it as DHCPv4 and not as a link
  // setting.
  EXPECT_LT(wan.find("[DHCPv4]"), wan.find("[Link]")) << wan;
  EXPECT_EQ(lan.find("[DHCPv4]"), std::string::npos) << lan;
  EXPECT_NE(units[0].content.find("Path=pci-0000:00:05.0"),
            std::string::npos);
}

TEST(AddressingIpv6, AnExternalPortIsNotGivenAStance) {
  auto plan = PlanIpv6(MustParse(kMixed));
  ASSERT_EQ(plan.interfaces.size(), 1u);
  EXPECT_EQ(plan.interfaces[0].interface, "lab0");
  EXPECT_EQ(plan.sysctl_content.find("ens5"), std::string::npos)
      << plan.sysctl_content;
}

// `default` is what the host's next interface inherits, and `all`
// reaches every port; neither is f's to set on a host that addresses
// its own.
TEST(AddressingIpv6, TheHostWideDefaultsAreLeftAlone) {
  auto ext = PlanIpv6(MustParse(kCloudVm));
  EXPECT_FALSE(ext.host_wide_defaults);
  EXPECT_EQ(ext.sysctl_content.find("default.accept_ra"),
            std::string::npos);
  EXPECT_EQ(ext.sysctl_content.find("all.accept_ra"), std::string::npos);
  EXPECT_EQ(ext.sysctl_content.find("default.autoconf"),
            std::string::npos);

  auto owned = PlanIpv6(MustParse(R"YAML(
zones:
  wan:
interfaces:
  wan0:
    mac: "52:54:00:aa:bb:01"
    zone: wan
)YAML"));
  EXPECT_TRUE(owned.host_wide_defaults);
  EXPECT_NE(owned.sysctl_content.find("net.ipv6.conf.default.accept_ra"),
            std::string::npos);
}

// -- validation --------------------------------------------------------

TEST(AddressingValidate, ACloudVmDocumentIsClean) {
  auto r = Validate(MustParse(kCloudVm));
  EXPECT_FALSE(r.HasErrors());
  // No SC004: the host named these ports, so the key is the identity.
  EXPECT_FALSE(Has(Codes(r), "SC004"));
  EXPECT_FALSE(Validate(MustParse(kMixed)).HasErrors());
}

TEST(AddressingValidate, AnOwnedPortStillNeedsAnIdentity) {
  auto r = Validate(MustParse(R"YAML(
addressing: external
zones:
  lab:
interfaces:
  lab0:
    addressing: f
    address: 10.10.0.1/24
    zone: lab
)YAML"));
  EXPECT_TRUE(Has(Codes(r), "SC004"));
}

TEST(AddressingValidate, AnAddressOnAnExternalPortIsRefused) {
  for (const char* key : {"address: 10.0.0.5/24", "address: dhcp",
                          "address6: \"fd00::5/64\"",
                          "gateway: 10.0.0.1"}) {
    auto r = Validate(MustParse(std::format(R"YAML(
addressing: external
zones:
  wan:
interfaces:
  ens5:
    zone: wan
    {}
)YAML",
                                            key)));
    const auto* d = FindDiag(r, "SC081");
    ASSERT_NE(d, nullptr) << key;
    EXPECT_EQ(d->severity, Severity::kError);
    EXPECT_NE(d->message.find("ens5"), std::string::npos) << d->message;
    EXPECT_NE(d->message.find("external"), std::string::npos);
    EXPECT_NE(d->hint.find("addressing: f"), std::string::npos)
        << d->hint;
    // Located, so `check system` points at the line.
    EXPECT_GT(d->span.line, 0);
  }
}

TEST(AddressingValidate, TheRefusalNamesWhatWasSet) {
  auto r = Validate(MustParse(R"YAML(
addressing: external
interfaces:
  ens5:
    address: 10.0.0.5/24
)YAML"));
  const auto* d = FindDiag(r, "SC081");
  ASSERT_NE(d, nullptr);
  EXPECT_NE(d->Format().find("error[SC081]"), std::string::npos);
  EXPECT_NE(d->message.find("address: 10.0.0.5/24"), std::string::npos)
      << d->message;
}

TEST(AddressingValidate, AVlanOnAnExternalPortIsRefused) {
  auto r = Validate(MustParse(R"YAML(
addressing: external
interfaces:
  ens5: {}
  ens5.100:
    vlan: 100
    parent: ens5
)YAML"));
  EXPECT_TRUE(Has(Codes(r), "SC081"));
}

TEST(AddressingValidate, AnOwnedVlanCannotRideOnAnExternalParent) {
  auto r = Validate(MustParse(R"YAML(
addressing: external
interfaces:
  ens5: {}
  ens5.100:
    addressing: f
    vlan: 100
    parent: ens5
    address: 10.100.0.1/24
)YAML"));
  EXPECT_TRUE(Has(Codes(r), "SC085"));
}

TEST(AddressingValidate, ARouteOnAnExternalPortIsRefused) {
  auto r = Validate(MustParse(R"YAML(
addressing: external
interfaces:
  ens5: {}
routes:
  - to: 10.8.0.0/16
    via: 10.0.0.1
    interface: ens5
)YAML"));
  EXPECT_TRUE(Has(Codes(r), "SC082"));
}

TEST(AddressingValidate, TheHostsIdentityIsTheHosts) {
  auto r = Validate(MustParse(R"YAML(
addressing: external
hostname: fw1
timezone: Europe/Berlin
interfaces:
  ens5: {}
)YAML"));
  auto codes = Codes(r);
  EXPECT_EQ(std::count(codes.begin(), codes.end(), "SC083"), 2);

  // Only the document-wide setting decides it: an appliance with one
  // external port still owns its own name.
  auto mixed = Validate(MustParse(R"YAML(
hostname: fw1
zones:
  wan:
interfaces:
  wan0:
    mac: "52:54:00:aa:bb:01"
    zone: wan
  ens9:
    addressing: external
)YAML"));
  EXPECT_FALSE(Has(Codes(mixed), "SC083"));
}

TEST(AddressingValidate, BeingTheV6RouterIsRefusedBesideAnExternalPort) {
  auto r = Validate(MustParse(R"YAML(
addressing: external
zones:
  lab:
    ipv6: ra
interfaces:
  ens5: {}
  lab0:
    addressing: f
    mac: "52:54:00:aa:bb:02"
    address: 10.10.0.1/24
    address6: "fd00:10:10::1/64"
    zone: lab
)YAML"));
  EXPECT_TRUE(Has(Codes(r), "SC084"));
}

TEST(AddressingValidate, DhcpOnAnExternalZoneSaysWhyItCannot) {
  auto r = Validate(MustParse(R"YAML(
addressing: external
zones:
  lan:
interfaces:
  ens6:
    zone: lan
services:
  dhcp:
    - zone: lan
      range: 10.10.0.100-10.10.0.200
)YAML"));
  const auto* d = FindDiag(r, "SC024");
  ASSERT_NE(d, nullptr);
  EXPECT_NE(d->hint.find("externally addressed"), std::string::npos)
      << d->hint;
}

// -- what is said about it ---------------------------------------------

TEST(AddressingStatement, ExternalSaysWhatTheHostOwnsAndWhatFDoes) {
  auto st = DescribeAddressing(MustParse(kCloudVm));
  EXPECT_EQ(st.mode, "external");
  EXPECT_NE(st.host_owns.find("EXTERNAL on ens5, ens6"),
            std::string::npos)
      << st.host_owns;
  EXPECT_NE(st.host_owns.find("no networkd unit"), std::string::npos);
  EXPECT_NE(st.host_owns.find("hostnamectl"), std::string::npos);
  EXPECT_NE(st.f_owns.find("zone"), std::string::npos);
  EXPECT_NE(st.f_owns.find("firewall"), std::string::npos);
}

TEST(AddressingStatement, MixedNamesBothSets) {
  auto st = DescribeAddressing(MustParse(kMixed));
  EXPECT_EQ(st.mode, "mixed");
  EXPECT_NE(st.host_owns.find("ens5"), std::string::npos);
  EXPECT_EQ(st.host_owns.find("lab0"), std::string::npos);
  EXPECT_NE(st.f_owns.find("on lab0"), std::string::npos) << st.f_owns;
}

TEST(AddressingStatement, AnApplianceHasNoHostSentence) {
  auto st = DescribeAddressing(MustParse(R"YAML(
interfaces:
  wan0:
    mac: "52:54:00:aa:bb:01"
)YAML"));
  EXPECT_EQ(st.mode, "f");
  EXPECT_TRUE(st.host_owns.empty());
}

// -- presence ----------------------------------------------------------

TEST(AddressingPresence, AnExternalPortIsFoundByItsName) {
  PortTable table;
  table.availability = PortAvailability::kObserved;
  table.ports.push_back({"ens5", "52:54:00:aa:bb:01", "", {}});
  auto cfg = MustParse(kCloudVm);
  auto got = MatchInterfaces(cfg, table);
  ASSERT_EQ(got.size(), 2u);
  EXPECT_EQ(got[0].presence, PortPresence::kPresentNamed);
  EXPECT_EQ(got[1].presence, PortPresence::kAbsent);
  EXPECT_NE(got[1].detail.find("ens6"), std::string::npos);
}

// Every KVM cloud VM's NIC sits under a virtio bus device, and udev's
// path_id names the PCI function above it.
TEST(AddressingPresence, AVirtioPortHasThePciPathUdevGivesIt) {
  EXPECT_EQ(DevicePathFromLink("../../devices/pci0000:00/0000:00:05.0/"
                               "virtio2/net/ens5"),
            "pci-0000:00:05.0");
  EXPECT_EQ(DevicePathFromLink("../../devices/pci0000:00/0000:01:00.0/"
                               "net/eth0"),
            "pci-0000:01:00.0");
  EXPECT_EQ(DevicePathFromLink("../../devices/virtual/net/veth0"), "");
}

// -- the CLI's edits ---------------------------------------------------

// `set interface zone` on a port the document has not seen pins it to
// the MAC the kernel reports. In an external document the host's name
// is the identity, and a MAC would only come back as "absent" on the
// instance that replaces this one.
TEST(AddressingEdit, AnExternalPortIsDeclaredByNameAlone) {
  InterfaceSeed seed;
  seed.mac = "52:54:00:aa:bb:01";
  auto edited = SetInterfaceZone(
      "addressing: external\nzones:\n  wan:\n", "ens5", "wan", seed);
  ASSERT_TRUE(edited.has_value()) << edited.error();
  EXPECT_EQ(edited->find("mac:"), std::string::npos) << *edited;
  auto cfg = MustParse(*edited);
  ASSERT_NE(cfg.FindInterface("ens5"), nullptr);
  EXPECT_EQ(cfg.FindInterface("ens5")->zone, "wan");
  EXPECT_FALSE(Validate(cfg).HasErrors());

  // A second port, into an existing block, and with no MAC to seed.
  auto again = SetInterfaceZone(*edited, "ens6", "wan", {});
  ASSERT_TRUE(again.has_value()) << again.error();
  EXPECT_EQ(again->find("mac:"), std::string::npos) << *again;
  EXPECT_NE(MustParse(*again).FindInterface("ens6"), nullptr);
}

TEST(AddressingEdit, AnOwnedDocumentStillPinsTheMac) {
  InterfaceSeed seed;
  seed.mac = "52:54:00:aa:bb:01";
  auto edited =
      SetInterfaceZone("zones:\n  wan:\n", "ens5", "wan", seed);
  ASSERT_TRUE(edited.has_value()) << edited.error();
  EXPECT_NE(edited->find("mac: \"52:54:00:aa:bb:01\""),
            std::string::npos)
      << *edited;
}

}  // namespace
}  // namespace f::sysconfig
