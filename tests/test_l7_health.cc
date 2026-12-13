/// @file test_l7_health.cc
/// @brief f-l7's state for its probes (f/l7/health.h).

#include "f/l7/health.h"

#include <gtest/gtest.h>

namespace f::l7 {
namespace {

constexpr int64_t kNow = 1'800'000'000;

auto Working() -> Health {
  return Health{.connected = true, .taken = true, .workers_live = true};
}

TEST(L7HealthTest, TheStates) {
  EXPECT_EQ(HealthStateOf(Health{}), HealthState::kWaiting);
  EXPECT_EQ(HealthStateOf(Health{.connected = true}),
            HealthState::kConnected);
  EXPECT_EQ(HealthStateOf(Working()), HealthState::kWorking);
  Health stuck = Working();
  stuck.workers_live = false;
  EXPECT_EQ(HealthStateOf(stuck), HealthState::kFailed);
  Health hb = Working();
  hb.heartbeat_failed = true;
  EXPECT_EQ(HealthStateOf(hb), HealthState::kFailed);
  EXPECT_NE(HealthReason(hb).find("heartbeat"), std::string::npos);
}

TEST(L7HealthTest, AFailedHandoffIsFailedAndSaysWhy) {
  // What a runtime seccomp profile refusing bpf(2) looks like: the
  // handoff came, its rings could not be read, nothing was taken.
  Health h{.connected = true,
           .failure = "ring fwl_l7_ring0: Operation not permitted"};
  EXPECT_EQ(HealthStateOf(h), HealthState::kFailed);
  auto j = HealthJson(h, kNow);
  EXPECT_EQ(j["state"], "failed");
  EXPECT_FALSE(j["ready"].get<bool>());
  auto r = Judge(j, kNow + 1, Probe::kReady);
  EXPECT_FALSE(r.pass);
  EXPECT_NE(r.say.find("Operation not permitted"), std::string::npos);
  // Alive all the same: a restart would fail the same way.
  EXPECT_TRUE(Judge(j, kNow + 1, Probe::kAlive).pass);
}

TEST(L7HealthTest, ReadyWhenConnectedOrWorking) {
  EXPECT_TRUE(Judge(HealthJson(Working(), kNow), kNow, Probe::kReady).pass);
  EXPECT_TRUE(Judge(HealthJson(Health{.connected = true}, kNow), kNow,
                    Probe::kReady).pass);
  EXPECT_FALSE(Judge(HealthJson(Health{}, kNow), kNow, Probe::kReady).pass);
}

TEST(L7HealthTest, AStaleFileFailsEachProbeAtItsOwnAge) {
  auto j = HealthJson(Working(), kNow);
  EXPECT_TRUE(Judge(j, kNow + kReadyFreshS, Probe::kReady).pass);
  EXPECT_FALSE(Judge(j, kNow + kReadyFreshS + 1, Probe::kReady).pass);
  EXPECT_TRUE(Judge(j, kNow + kAliveFreshS, Probe::kAlive).pass);
  auto late = Judge(j, kNow + kAliveFreshS + 1, Probe::kAlive);
  EXPECT_FALSE(late.pass);
  EXPECT_NE(late.say.find("not turning"), std::string::npos);
}

TEST(L7HealthTest, NoStateYetFailsBoth) {
  EXPECT_FALSE(Judge(nlohmann::json(), kNow, Probe::kReady).pass);
  EXPECT_FALSE(Judge(nlohmann::json{{"allowed", 3}}, kNow,
                     Probe::kAlive).pass);
}

TEST(L7HealthTest, TheProbeWords) {
  EXPECT_EQ(ProbeOf("ready"), Probe::kReady);
  EXPECT_EQ(ProbeOf("alive"), Probe::kAlive);
  EXPECT_FALSE(ProbeOf("live").has_value());
}

}  // namespace
}  // namespace f::l7
