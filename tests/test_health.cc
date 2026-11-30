/// @file test_health.cc
/// @brief The probe's verdict on a status reply.
///
/// RELEASE_GAP_MAP.md I-B7. `fctl status` exited 0 when fd never
/// answered, and nothing judged "up but attached to nothing", which
/// is the state an fd stays in forever when its interfaces are absent.

#include <gtest/gtest.h>

#include <string>

#include "f/health.h"

namespace f {
namespace {

auto Status(const std::string& interfaces) -> std::string {
  return R"({"pid":7,"interfaces":{"count":2,"interfaces":)" +
         interfaces + "}}";
}

TEST(HealthTest, ArmedOnEveryInterfaceIsHealthy) {
  const auto h = JudgeHealth(Status(
      R"([{"name":"eth0","ifindex":2,"xdp_attached":true},)"
      R"({"name":"eth1","ifindex":3,"xdp_attached":true}])"));
  EXPECT_EQ(h.code, HealthCode::kHealthy);
  EXPECT_NE(h.reason.find("2 interface"), std::string::npos);
}

TEST(HealthTest, OneDetachedInterfaceIsUnhealthyAndNamed) {
  // An external detach (another tool, `ip link set xdp off`) leaves
  // fd answering happily while that interface passes everything.
  const auto h = JudgeHealth(Status(
      R"([{"name":"eth0","ifindex":2,"xdp_attached":true},)"
      R"({"name":"eth1","ifindex":3,"xdp_attached":false}])"));
  EXPECT_EQ(h.code, HealthCode::kUnhealthy);
  EXPECT_NE(h.reason.find("eth1"), std::string::npos);
}

TEST(HealthTest, UpButAttachedToNothingIsUnhealthy) {
  const auto h = JudgeHealth(Status("[]"));
  EXPECT_EQ(h.code, HealthCode::kUnhealthy);
}

TEST(HealthTest, AMissingInterfacesSectionIsUnhealthy) {
  EXPECT_EQ(JudgeHealth(R"({"pid":7})").code, HealthCode::kUnhealthy);
}

TEST(HealthTest, FctlsOwnTimeoutReplyIsUnreachable) {
  // The exact strings SendCmd returns when nobody answers.
  EXPECT_EQ(JudgeHealth(R"({"error":"recv timeout — is fd running?"})")
                .code,
            HealthCode::kUnreachable);
  EXPECT_EQ(JudgeHealth(R"({"error":"send failed"})").code,
            HealthCode::kUnreachable);
}

TEST(HealthTest, GarbageIsUnreachableNotHealthy) {
  EXPECT_EQ(JudgeHealth("").code, HealthCode::kUnreachable);
  EXPECT_EQ(JudgeHealth("not json").code, HealthCode::kUnreachable);
  EXPECT_EQ(JudgeHealth("[1,2]").code, HealthCode::kUnreachable);
}

auto EpStatus(const std::string& interfaces, const std::string& endpoints)
    -> std::string {
  return R"({"pid":7,"interfaces":{"count":0,"interfaces":)" + interfaces +
         R"(},"endpoints":)" + endpoints + "}";
}

TEST(HealthTest, AnEndpointsOnlyNodeWithItsProgramsIsHealthy) {
  // A Kubernetes node: no XDP interface, the pods' veths are the hooks.
  // Healthy before its first pod, too -- nothing is unpoliced.
  for (const char* attached : {"0", "3"}) {
    const auto h = JudgeHealth(EpStatus(
        "[]", std::string(R"({"attached":)") + attached +
                  R"(,"programs":2,"unpoliced":[]})"));
    EXPECT_EQ(h.code, HealthCode::kHealthy) << h.reason;
    EXPECT_NE(h.reason.find("2 endpoint program"), std::string::npos);
  }
}

TEST(HealthTest, NoInterfaceAndNoEndpointProgramIsStillUnhealthy) {
  // The appliance's rule: an fd with nothing in the packet path.
  const auto h = JudgeHealth(
      EpStatus("[]", R"({"attached":0,"programs":0,"unpoliced":[]})"));
  EXPECT_EQ(h.code, HealthCode::kUnhealthy);
  // And an older fd, whose endpoints section has no program count.
  EXPECT_EQ(JudgeHealth(EpStatus("[]", R"({"attached":0})")).code,
            HealthCode::kUnhealthy);
}

TEST(HealthTest, AnUnpolicedEndpointIsUnhealthyAndNamed) {
  const auto h = JudgeHealth(EpStatus(
      "[]", R"({"attached":2,"programs":2,)"
            R"("unpoliced":["f0123 tc_ingress","f4567 tc_egress"]})"));
  EXPECT_EQ(h.code, HealthCode::kUnhealthy);
  EXPECT_NE(h.reason.find("f0123 tc_ingress"), std::string::npos);
  EXPECT_NE(h.reason.find("1 more"), std::string::npos);
}

TEST(HealthTest, AMixedBundleNeedsItsInterfacesToo) {
  const auto ok = JudgeHealth(EpStatus(
      R"([{"name":"eth0","ifindex":2,"xdp_attached":true}])",
      R"({"attached":4,"programs":2,"unpoliced":[]})"));
  EXPECT_EQ(ok.code, HealthCode::kHealthy);
  EXPECT_NE(ok.reason.find("1 interface(s) and 4 endpoint"),
            std::string::npos);
  const auto bad = JudgeHealth(EpStatus(
      R"([{"name":"eth0","ifindex":2,"xdp_attached":false}])",
      R"({"attached":4,"programs":2,"unpoliced":[]})"));
  EXPECT_EQ(bad.code, HealthCode::kUnhealthy);
  EXPECT_NE(bad.reason.find("eth0"), std::string::npos);
}

TEST(HealthTest, SocketProgramsOffTheCgroupAreUnhealthy) {
  // Socket-level Services: the endpoints are policed, but a bundle that
  // translates the node's sockets and is not on the cgroup leaves every
  // ClusterIP unreachable from the node and hostNetwork pods.
  const auto st = [](const std::string& sockets) {
    return R"({"pid":7,"interfaces":{"count":0,"interfaces":[]},)"
           R"("endpoints":{"attached":1,"programs":2,"unpoliced":[]},)"
           R"("sockets":)" + sockets + "}";
  };
  EXPECT_EQ(JudgeHealth(st(R"({"declared":false})")).code,
            HealthCode::kHealthy);
  EXPECT_EQ(JudgeHealth(st(R"({"declared":true,"attached":true,)"
                           R"("cgroup":"/sys/fs/cgroup"})")).code,
            HealthCode::kHealthy);
  const auto bad = JudgeHealth(st(R"({"declared":true,"attached":false,)"
                                  R"("cgroup":"/run/f/cgroup"})"));
  EXPECT_EQ(bad.code, HealthCode::kUnhealthy);
  EXPECT_NE(bad.reason.find("/run/f/cgroup"), std::string::npos);
}

TEST(HealthTest, ExitCodesAreDistinct) {
  // Scripts branch on these; "fd said no" and "nobody answered" must
  // not collapse into one number.
  EXPECT_EQ(static_cast<int>(HealthCode::kHealthy), 0);
  EXPECT_EQ(static_cast<int>(HealthCode::kUnhealthy), 1);
  EXPECT_EQ(static_cast<int>(HealthCode::kUnreachable), 2);
}

}  // namespace
}  // namespace f
