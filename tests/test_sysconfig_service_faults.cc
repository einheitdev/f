/// @file test_sysconfig_service_faults.cc
/// @brief A failing service is reported against that service.
///
/// `show status`, `show services` and the console's overview all take
/// their lines from `ServiceFaults`, so a dnsmasq that is down is named
/// as dnsmasq, and a healthy box says nothing at all. The probe is
/// injected: no init system is asked.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "f/sysconfig/parse.h"
#include "f/sysconfig/service_status.h"

namespace {

namespace sc = f::sysconfig;

constexpr const char* kForwarding = R"(
zones:
  lan:
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:01"
    address: 10.10.0.1/24
    zone: lan
logging:
  remote:
    - host: 192.0.2.9
)";

auto Probe(const std::string& active, const std::string& load)
    -> sc::ServiceProbe {
  sc::ServiceProbe probe;
  probe.is_active_cmd = {"echo", active};
  probe.restarts_cmd = {"echo", "0"};
  probe.result_cmd = {"echo", "exit-code"};
  probe.load_state_cmd = {"echo", load};
  probe.log_cmd = {"printf", "cannot bind port 67\nsecond line"};
  probe.main_pid_cmd = {"echo", "0"};
  return probe;
}

TEST(ServiceFaults, AHealthyBoxSaysNothing) {
  auto cfg = sc::ParseSystemConfigString(kForwarding);
  ASSERT_TRUE(cfg);
  // What this document asks for runs; dnsmasq, chrony, f-metrics and
  // f-events (no drops, flows or leases stream), which it does not ask
  // for, do not.
  auto probe = Probe("active", "loaded");
  probe.is_active_cmd = {
      "sh", "-c",
      "case $0 in f-dnsmasq*|f-chrony*|f-metrics*|f-events*) echo inactive;; "
      "*) echo active;; esac",
      "{}"};
  auto units = sc::QueryServices(*cfg, probe);
  for (auto& u : sc::QueryApplianceUnits(Probe("active", "loaded"))) {
    units.push_back(u);
  }
  EXPECT_TRUE(sc::ServiceFaults(units).empty())
      << ::testing::PrintToString(sc::ServiceFaults(units));
}

TEST(ServiceFaults, AFailedUnitIsNamedWithTheFirstLineOfItsLog) {
  auto cfg = sc::ParseSystemConfigString(kForwarding);
  ASSERT_TRUE(cfg);
  auto units = sc::QueryServices(*cfg, Probe("failed", "loaded"));
  auto faults = sc::ServiceFaults(units);
  ASSERT_FALSE(faults.empty());
  bool forwarding = false;
  for (const auto& line : faults) {
    if (line.find("rsyslog.service") != std::string::npos) {
      forwarding = true;
      EXPECT_NE(line.find("FAILED"), std::string::npos) << line;
      EXPECT_NE(line.find("cannot bind port 67"), std::string::npos)
          << line;
      EXPECT_EQ(line.find("second line"), std::string::npos) << line;
    }
  }
  EXPECT_TRUE(forwarding);
}

// Log forwarding is a row while the document asks for it, and has no
// binding to be wrong about.
TEST(ServiceFaults, ForwardingIsARowThatAnswersNobody) {
  auto cfg = sc::ParseSystemConfigString(kForwarding);
  ASSERT_TRUE(cfg);
  auto units = sc::QueryServices(*cfg, Probe("active", "loaded"));
  const sc::ServiceStatus* rs = nullptr;
  for (const auto& u : units) {
    if (u.unit == "rsyslog.service") rs = &u;
  }
  ASSERT_NE(rs, nullptr);
  EXPECT_FALSE(rs->serves_clients);
  EXPECT_TRUE(rs->Healthy());
}

TEST(ServiceFaults, AnApplianceUnitNotInstalledIsLeftOut) {
  EXPECT_TRUE(sc::QueryApplianceUnits(Probe("inactive", "not-found"))
                  .empty());
  auto units = sc::QueryApplianceUnits(Probe("failed", "loaded"));
  ASSERT_EQ(units.size(), 3u);
  EXPECT_EQ(units[0].unit, "fd.service");
  EXPECT_EQ(units[2].unit, "einheit-f-ui.service");
  EXPECT_EQ(sc::ServiceFaults(units).size(), 3u);
}

}  // namespace
