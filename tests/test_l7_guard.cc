/// @file test_l7_guard.cc
/// @brief The link guard's policy (f/l7_guard.h) with a fake attacher:
/// attached everywhere or not active, a new interface guarded, one that
/// cannot be is a breach, a deleted one let go, refusals drained as drop
/// events. The program itself is held by fwl/tests/unit/test_l7_guard.py
/// and on the wire by tests/system/test_l7_gateway.py (`linkguard`).

#include "f/l7_guard.h"

#include <gtest/gtest.h>

#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "f/l7/handoff.h"

namespace f {
namespace {

// Interface indexes and counts are the subject here.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

/// What the fake saw, kept past the guard's ownership of it.
struct Seen {
  std::set<int> attached;
  std::set<int> refuse;
  std::set<int> swept_keep;
  std::vector<int> interfaces = {1, 2, 3};
  uint64_t refused = 0;
  DropRecord last;
};

class FakeAttacher : public GuardAttacher {
 public:
  explicit FakeAttacher(Seen* seen) : seen_(seen) {}

  auto Interfaces() -> std::vector<int> override { return seen_->interfaces; }
  auto Attach(int ifindex) -> std::expected<void, std::string> override {
    if (seen_->refuse.contains(ifindex)) {
      return std::unexpected("refused");
    }
    seen_->attached.insert(ifindex);
    return {};
  }
  void Detach(int ifindex) override { seen_->attached.erase(ifindex); }
  void Sweep(const std::set<int>& keep) override { seen_->swept_keep = keep; }
  auto Refusals(uint64_t* count, DropRecord* last, int* reason)
      -> bool override {
    *count = seen_->refused;
    *last = seen_->last;
    *reason = 4;
    return true;
  }

 private:
  Seen* seen_;
};

TEST(L7LinkGuard, AttachedToEveryInterfaceIsActive) {
  Seen seen;
  L7LinkGuard guard;
  ASSERT_TRUE(guard.Load(std::make_unique<FakeAttacher>(&seen)).has_value());
  EXPECT_TRUE(guard.Active());
  EXPECT_EQ(seen.attached, (std::set<int>{1, 2, 3}));
  // Earlier guards' attachments elsewhere are swept, these kept.
  EXPECT_EQ(seen.swept_keep, (std::set<int>{1, 2, 3}));
  EXPECT_EQ(guard.Status()["interfaces"], 3);
}

TEST(L7LinkGuard, OneInterfaceRefusingIsNotActiveAndKeepsTheRest) {
  Seen seen;
  seen.refuse = {2};
  L7LinkGuard guard;
  auto loaded = guard.Load(std::make_unique<FakeAttacher>(&seen));
  ASSERT_FALSE(loaded.has_value());
  EXPECT_EQ(loaded.error(), "refused");
  EXPECT_FALSE(guard.Active());
  // What attached stays: guarded is never worse than not.
  EXPECT_TRUE(seen.attached.contains(1));
}

TEST(L7LinkGuard, NoInterfaceIsNotActive) {
  Seen seen;
  seen.interfaces.clear();
  L7LinkGuard guard;
  EXPECT_FALSE(guard.Load(std::make_unique<FakeAttacher>(&seen)).has_value());
  EXPECT_FALSE(guard.Active());
}

TEST(L7LinkGuard, ANewInterfaceIsGuardedAndAGoneOneLetGo) {
  Seen seen;
  L7LinkGuard guard;
  ASSERT_TRUE(guard.Load(std::make_unique<FakeAttacher>(&seen)).has_value());
  guard.OnLink(9, false);
  EXPECT_TRUE(seen.attached.contains(9));
  EXPECT_TRUE(guard.Active());
  guard.OnLink(9, true);
  EXPECT_FALSE(seen.attached.contains(9));
  EXPECT_EQ(guard.Status()["interfaces"], 3);
}

TEST(L7LinkGuard, ANewInterfaceThatCannotBeGuardedIsABreach) {
  Seen seen;
  L7LinkGuard guard;
  ASSERT_TRUE(guard.Load(std::make_unique<FakeAttacher>(&seen)).has_value());
  seen.refuse = {9};
  guard.OnLink(9, false);
  EXPECT_FALSE(guard.Active());
  EXPECT_EQ(guard.Status()["unguarded"], nlohmann::json::array({9}));
  // Gone again: the breach with it.
  guard.OnLink(9, true);
  EXPECT_TRUE(guard.Active());
}

TEST(L7LinkGuard, RefusalsSinceTheLoadAreDrainedAsOneDropEvent) {
  Seen seen;
  seen.refused = 7;
  L7LinkGuard guard;
  ASSERT_TRUE(guard.Load(std::make_unique<FakeAttacher>(&seen)).has_value());
  std::vector<DropRecord> out;
  // What was counted before the load is not this guard's.
  EXPECT_EQ(guard.DrainRefusals(&out), 0U);
  EXPECT_TRUE(out.empty());
  seen.refused = 10;
  seen.last.ifindex = 2;
  seen.last.name = "link guard: no_link";
  seen.last.hook = l7::kDropHookL7;
  EXPECT_EQ(guard.DrainRefusals(&out), 3U);
  ASSERT_EQ(out.size(), 1U);
  EXPECT_EQ(out[0].name, "link guard: no_link");
  EXPECT_EQ(out[0].ifindex, 2U);
  EXPECT_EQ(guard.DrainRefusals(&out), 0U);
  EXPECT_EQ(guard.Status()["refused"], 3);
}

TEST(L7LinkGuard, NothingLoadedDoesNothing) {
  L7LinkGuard guard;
  std::vector<DropRecord> out;
  guard.OnLink(3, false);
  EXPECT_EQ(guard.DrainRefusals(&out), 0U);
  EXPECT_FALSE(guard.Active());
  EXPECT_TRUE(guard.Interfaces().empty());
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f
