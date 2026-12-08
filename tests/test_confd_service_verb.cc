/// @file test_confd_service_verb.cc
/// @brief `restart service <name>`: f's services only, operators and
///     admins only, and the answer is what systemd says afterwards.

#include <gtest/gtest.h>

#include <map>
#include <string>
#include <vector>

#include "f/confd/service_verb.h"

namespace {

namespace proto = einheit::cli::protocol;
namespace sc = f::sysconfig;

/// A unit that starts or fails when it is restarted.
struct Fake {
  std::string active = "failed";
  bool start_ok = true;
  std::vector<std::string> ran;

  auto Ops() -> sc::SystemdOps {
    sc::SystemdOps ops;
    ops.observe = [this](const std::string&) {
      sc::UnitObservation o;
      o.active_state = active;
      o.load_state = "loaded";
      o.result = active == "failed" ? "start-limit-hit" : "success";
      return o;
    };
    ops.act = [this](const std::vector<std::string>& verb,
                     const std::string& unit) {
      ran.push_back(verb.front() + " " + unit);
      if (verb.front() == "restart") active = start_ok ? "active" : "failed";
      return std::pair<int, std::string>{0, ""};
    };
    ops.log = [](const std::string&) { return std::string("bind: in use"); };
    return ops;
  }
};

auto Ask(const einheit::cli::confd::ProductVerb& verb,
         const std::string& role, std::vector<std::string> args)
    -> proto::Response {
  proto::Request r;
  r.role = role;
  r.user = "op";
  r.args = std::move(args);
  return verb(r);
}

TEST(ServiceRestartVerb, ClearsRestartsAndSaysItRuns) {
  Fake box;
  auto verb = f::confd::ServiceRestartVerb(box.Ops(),
                                           std::chrono::milliseconds(0));
  auto r = Ask(verb, "operator", {"dnsmasq"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok);
  ASSERT_EQ(box.ran.size(), 2u);
  EXPECT_EQ(box.ran[0], "reset-failed f-dnsmasq.service");
  EXPECT_EQ(box.ran[1], "restart f-dnsmasq.service");
  const std::string body(r.data.begin(), r.data.end());
  EXPECT_NE(body.find("\"running\""), std::string::npos) << body;
}

TEST(ServiceRestartVerb, AServiceThatStillFailsIsAnErrorWithItsLog) {
  Fake box;
  box.start_ok = false;
  auto verb = f::confd::ServiceRestartVerb(box.Ops(),
                                           std::chrono::milliseconds(0));
  auto r = Ask(verb, "admin", {"f-chrony.service"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(r.error.has_value());
  EXPECT_NE(r.error->message.find("f-chrony.service"), std::string::npos);
  EXPECT_NE(r.error->message.find("bind: in use"), std::string::npos);
}

TEST(ServiceRestartVerb, OnlyFsServicesAndOnlyOperatorsAndAdmins) {
  Fake box;
  auto verb = f::confd::ServiceRestartVerb(box.Ops(),
                                           std::chrono::milliseconds(0));
  for (const char* name : {"fd", "f-confd.service", "einheit-f-ui",
                           "sshd; reboot", "../x"}) {
    auto r = Ask(verb, "admin", {name});
    EXPECT_EQ(r.status, proto::ResponseStatus::Error) << name;
  }
  auto viewer = Ask(verb, "viewer", {"dnsmasq"});
  EXPECT_EQ(viewer.status, proto::ResponseStatus::Error);
  EXPECT_TRUE(box.ran.empty());
}

TEST(ServiceRestartVerb, TheNamesAreTheModules) {
  EXPECT_EQ(f::confd::RestartableUnit("ssh"), "ssh.service");
  EXPECT_EQ(f::confd::RestartableUnit("rsyslog.service"),
            "rsyslog.service");
  EXPECT_FALSE(f::confd::RestartableUnit("fd.service").has_value());
}

}  // namespace
