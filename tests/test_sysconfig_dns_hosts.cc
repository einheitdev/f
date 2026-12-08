/// @file test_sysconfig_dns_hosts.cc
/// @brief Names the box answers itself: `services.dns_hosts`.
///
/// A forwarder alone repeats what its upstream says, and no upstream
/// knows the NAS in the next room. A host record is a name and an
/// address, written into dnsmasq's configuration as they stand, so the
/// model lets nothing through that is not one of each.

#include <gtest/gtest.h>

#include <string>

#include "f/sysconfig/dnsmasq.h"
#include "f/sysconfig/edit.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"

namespace f::sysconfig {
namespace {

constexpr const char* kBase =
    "zones:\n"
    "  wan:\n"
    "  lan:\n"
    "interfaces:\n"
    "  wan0:\n"
    "    mac: \"52:54:00:aa:bb:01\"\n"
    "    address: dhcp\n"
    "    zone: wan\n"
    "  lan0:\n"
    "    mac: \"52:54:00:aa:bb:02\"\n"
    "    address: 10.10.0.1/24\n"
    "    zone: lan\n"
    "services:\n"
    "  # what the office resolves through\n"
    "  dns:\n"
    "    - zone: lan\n"
    "      upstream: [9.9.9.9]\n";

auto Has(const std::string& hay, const std::string& needle) -> bool {
  return hay.find(needle) != std::string::npos;
}

auto MustParse(const std::string& yaml) -> SystemConfig {
  auto parsed = ParseSystemConfigString(yaml);
  EXPECT_TRUE(parsed.has_value())
      << (parsed ? "" : parsed.error().diagnostics.front().Format());
  return parsed.value_or(SystemConfig{});
}

auto CodeIn(const ValidationResult& r, const std::string& code)
    -> const Diagnostic* {
  for (const auto& d : r.diagnostics) {
    if (d.code == code) return &d;
  }
  return nullptr;
}

auto With(const std::string& hosts) -> std::string {
  return std::string(kBase) + "  dns_hosts:\n" + hosts;
}

TEST(DnsHosts, AreReadInOrderAndWrittenAsHostRecords) {
  const auto cfg = MustParse(With(
      "    - name: nas.lab.example\n      address: 10.10.0.7\n"
      "    - name: nas.lab.example\n      address: fd00:10::7\n"
      "    - name: printer\n      address: 10.10.0.9\n"));
  ASSERT_EQ(cfg.dns_hosts.size(), 3u);
  EXPECT_EQ(cfg.dns_hosts[0].name, "nas.lab.example");
  EXPECT_EQ(cfg.dns_hosts[1].address, "fd00:10::7");
  const auto result = Validate(cfg);
  EXPECT_EQ(CodeIn(result, "SC047"), nullptr);
  EXPECT_EQ(CodeIn(result, "SC048"), nullptr);
  EXPECT_EQ(CodeIn(result, "SC049"), nullptr);
  const auto plan = PlanDnsmasq(cfg);
  EXPECT_TRUE(Has(plan.content,
                  "host-record=nas.lab.example,10.10.0.7\n"
                  "host-record=nas.lab.example,fd00:10::7\n"
                  "host-record=printer,10.10.0.9\n"));
  // The name and not everything under it.
  EXPECT_FALSE(Has(plan.content, "address=/"));
  // A box with none writes none.
  EXPECT_FALSE(Has(PlanDnsmasq(MustParse(kBase)).content, "host-record"));
}

TEST(DnsHosts, WhatIsNotANameAndAnAddressNeverReachesDnsmasq) {
  for (const auto& [name, address] :
       {std::pair{"nas lab", "10.10.0.7"},
        std::pair{"nas,10.0.0.1\nserver=198.51.100.1", "10.10.0.7"},
        std::pair{"-nas", "10.10.0.7"},
        std::pair{"nas.", "10.10.0.7"},
        std::pair{"nas", "10.10.0"},
        std::pair{"nas", "10.10.0.7/24"},
        std::pair{"nas", "fd00::7%eth0"},
        std::pair{"nas", "the NAS"},
        std::pair{"", "10.10.0.7"}}) {
    SystemConfig cfg = MustParse(kBase);
    cfg.dns_hosts.push_back({name, address, {}});
    const auto result = Validate(cfg);
    const auto* refused = CodeIn(result, "SC047");
    ASSERT_NE(refused, nullptr) << name << " -> " << address;
    EXPECT_EQ(refused->severity, Severity::kError);
  }
}

TEST(DnsHosts, ANameHasOneAddressOfEachFamily) {
  const auto twice = Validate(MustParse(With(
      "    - name: nas\n      address: 10.10.0.7\n"
      "    - name: NAS\n      address: 10.10.0.8\n")));
  const auto* dup = CodeIn(twice, "SC048");
  ASSERT_NE(dup, nullptr);
  EXPECT_TRUE(Has(dup->message, "two IPv4 addresses"));
  const auto both = Validate(MustParse(With(
      "    - name: nas\n      address: 10.10.0.7\n"
      "    - name: nas\n      address: fd00:10::7\n")));
  EXPECT_EQ(CodeIn(both, "SC048"), nullptr);
}

TEST(DnsHosts, RecordsWithNoForwarderWarnAndAreNotWritten) {
  std::string doc =
      "zones:\n  lan:\ninterfaces:\n  lan0:\n"
      "    mac: \"52:54:00:aa:bb:02\"\n    address: 10.10.0.1/24\n"
      "    zone: lan\nservices:\n  dns_hosts:\n"
      "    - name: nas\n      address: 10.10.0.7\n";
  const auto cfg = MustParse(doc);
  const auto* idle = CodeIn(Validate(cfg), "SC049");
  ASSERT_NE(idle, nullptr);
  EXPECT_EQ(idle->severity, Severity::kWarning);
  EXPECT_TRUE(Has(idle->message, "no dns forwarder"));
  const auto plan = PlanDnsmasq(cfg);
  EXPECT_FALSE(Has(plan.content, "host-record="));
  EXPECT_TRUE(Has(plan.content, "port=0\n"));
  EXPECT_TRUE(Has(plan.content, "nothing answers DNS"));
}

TEST(DnsHosts, AKeyThatIsNotOneIsRefusedByTheParser) {
  EXPECT_FALSE(ParseSystemConfigString(
                   With("    - name: nas\n      addres: 10.10.0.7\n"))
                   .has_value());
  EXPECT_FALSE(
      ParseSystemConfigString(With("    nas: 10.10.0.7\n")).has_value());
}

TEST(DnsHostEdit, AddsARecordAndKeepsEverythingElse) {
  const auto one = SetDnsHost(kBase, "nas.lab.example", "10.10.0.7");
  ASSERT_TRUE(one.has_value()) << one.error();
  EXPECT_TRUE(Has(*one, "  dns_hosts:\n"
                        "    - name: nas.lab.example\n"
                        "      address: 10.10.0.7\n"));
  // The forwarder and the comment above it are as they were.
  EXPECT_TRUE(Has(*one, "  # what the office resolves through\n  dns:\n"
                        "    - zone: lan\n      upstream: [9.9.9.9]\n"));
  // A second name, and an IPv6 address for the first.
  const auto two = SetDnsHost(*one, "printer", "10.10.0.9");
  ASSERT_TRUE(two.has_value()) << two.error();
  const auto three = SetDnsHost(*two, "nas.lab.example", "fd00:10::7");
  ASSERT_TRUE(three.has_value()) << three.error();
  const auto cfg = MustParse(*three);
  ASSERT_EQ(cfg.dns_hosts.size(), 3u);
  EXPECT_EQ(cfg.dns_hosts[0].address, "10.10.0.7");
  EXPECT_EQ(cfg.dns_hosts[1].name, "printer");
  EXPECT_EQ(cfg.dns_hosts[2].address, "fd00:10::7");
  EXPECT_EQ(CodeIn(Validate(cfg), "SC048"), nullptr);
}

TEST(DnsHostEdit, NamingANameAgainReplacesItsAddressOfThatFamily) {
  auto doc = *SetDnsHost(kBase, "nas", "10.10.0.7");
  doc = *SetDnsHost(doc, "nas", "fd00:10::7");
  const auto moved = SetDnsHost(doc, "NAS", "10.10.0.8");
  ASSERT_TRUE(moved.has_value()) << moved.error();
  const auto cfg = MustParse(*moved);
  ASSERT_EQ(cfg.dns_hosts.size(), 2u);
  EXPECT_EQ(cfg.dns_hosts[0].address, "10.10.0.8");
  EXPECT_EQ(cfg.dns_hosts[1].address, "fd00:10::7");
  // The same record again is said, not written.
  const auto same = SetDnsHost(*moved, "nas", "10.10.0.8");
  ASSERT_FALSE(same.has_value());
  EXPECT_TRUE(Has(same.error(), "already resolves to 10.10.0.8"));
}

TEST(DnsHostEdit, WhatIsNotARecordIsRefusedWithNothingChanged) {
  for (const auto& [name, address, why] :
       {std::tuple{"nas lab", "10.10.0.7", "is not a name"},
        std::tuple{"nas\n  dns: []", "10.10.0.7", "is not a name"},
        std::tuple{"nas", "10.10.0.7/24", "is not an IPv4 or IPv6"},
        std::tuple{"nas", "printer", "is not an IPv4 or IPv6"},
        std::tuple{"nas", "", "is not an IPv4 or IPv6"}}) {
    const auto got = SetDnsHost(kBase, name, address);
    ASSERT_FALSE(got.has_value()) << name << " " << address;
    EXPECT_TRUE(Has(got.error(), why)) << got.error();
  }
}

TEST(DnsHostEdit, ClearingANameTakesEveryRecordOfItAndTheKeyWhenEmpty) {
  auto doc = *SetDnsHost(kBase, "nas", "10.10.0.7");
  doc = *SetDnsHost(doc, "printer", "10.10.0.9");
  doc = *SetDnsHost(doc, "nas", "fd00:10::7");
  const auto gone = ClearDnsHost(doc, "nas");
  ASSERT_TRUE(gone.has_value()) << gone.error();
  const auto cfg = MustParse(*gone);
  ASSERT_EQ(cfg.dns_hosts.size(), 1u);
  EXPECT_EQ(cfg.dns_hosts[0].name, "printer");
  // The last one gone: the document is the one it started as.
  const auto none = ClearDnsHost(*gone, "printer");
  ASSERT_TRUE(none.has_value()) << none.error();
  EXPECT_EQ(*none, kBase);
  const auto missing = ClearDnsHost(kBase, "nas");
  ASSERT_FALSE(missing.has_value());
  EXPECT_TRUE(Has(missing.error(), "no host record names 'nas'"));
}

TEST(DnsHostEdit, ABoxWithNoServicesYetGetsTheSection) {
  const std::string bare =
      "zones:\n  lan:\ninterfaces:\n  lan0:\n"
      "    mac: \"52:54:00:aa:bb:02\"\n    address: 10.10.0.1/24\n"
      "    zone: lan\nservices: {}\n";
  const auto got = SetDnsHost(bare, "nas", "10.10.0.7");
  ASSERT_TRUE(got.has_value()) << got.error();
  EXPECT_EQ(MustParse(*got).dns_hosts.size(), 1u);
}

TEST(DnsHostFeatures, WithDnsOffARecordIsAContradiction) {
  const auto cfg = MustParse(With(
      "    - name: nas\n      address: 10.10.0.7\n"));
  const auto off =
      ParseFeatures("features:\n  dns: off\n", "/etc/f/features.yaml");
  bool named = false;
  for (const auto& d : CheckFeatures(cfg, off)) {
    named = named || Has(d.message, "names the host nas");
  }
  EXPECT_TRUE(named);
  EXPECT_TRUE(CheckFeatures(cfg, FeatureSet{}).empty());
}

}  // namespace
}  // namespace f::sysconfig
