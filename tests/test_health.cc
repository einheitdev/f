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

TEST(HealthTest, ExitCodesAreDistinct) {
  // Scripts branch on these; "fd said no" and "nobody answered" must
  // not collapse into one number.
  EXPECT_EQ(static_cast<int>(HealthCode::kHealthy), 0);
  EXPECT_EQ(static_cast<int>(HealthCode::kUnhealthy), 1);
  EXPECT_EQ(static_cast<int>(HealthCode::kUnreachable), 2);
}

}  // namespace
}  // namespace f
