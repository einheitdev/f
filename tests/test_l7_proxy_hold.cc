/// @file test_l7_proxy_hold.cc
/// @brief Which sk_lookup link f-l7 keeps across fwd's restarts, and
/// for how long (f/l7/proxy_hold.h), with a clock and a closer of the
/// test's: fwd A hands its link and goes, fwd B starts and goes at each
/// point of its handoff, and fwd C comes, before or after the bound.
///
/// A clean exit of B and a crash are the same to f-l7 (the connection
/// ends either way); what differs is what B resets as it exits, which
/// is fwd's (tests/test_l7_host.cc, `L7HoldPeer`).

#include "f/l7/proxy_hold.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

namespace f::l7 {
namespace {

// Descriptors and times are the subject here.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

constexpr uint64_t kSec = 1'000'000'000;
constexpr uint64_t kHold = 60 * kSec;
constexpr uint64_t kDrain = 5 * kSec;
// The links: A's, B's and C's.
constexpr int kLinkA = 10;
constexpr int kLinkB = 20;
constexpr int kLinkC = 30;

using Step = ProxyHold::Step;

class ProxyHoldTest : public ::testing::Test {
 protected:
  ProxyHold hold_{kHold, kDrain, [this] { return now_; },
                  [this](int fd) { closed_.push_back(fd); }};
  uint64_t now_ = 1000 * kSec;
  std::vector<int> closed_;

  /// A runs, hands its link and goes at `now_`: held.
  void AGoes() {
    hold_.Handed(kLinkA);
    ASSERT_EQ(hold_.Gone(true), Step::kHold);
  }
};

TEST_F(ProxyHoldTest, OneRestartHoldsTheLinkUntilTheNextOnesComes) {
  hold_.Handed(kLinkA);
  EXPECT_TRUE(hold_.Holdable());
  EXPECT_FALSE(hold_.Holding());
  uint64_t gone = now_;
  ASSERT_EQ(hold_.Gone(true), Step::kHold);
  EXPECT_TRUE(hold_.Holding());
  EXPECT_EQ(hold_.HeldLink(), kLinkA);
  EXPECT_EQ(hold_.HeldSince(), gone);
  now_ += 3 * kSec;
  auto held_for = hold_.Installed();
  ASSERT_TRUE(held_for.has_value());
  EXPECT_EQ(*held_for, 3 * kSec);
  // B's handoff is in force, its link not yet come: A's program still
  // picks (A's listeners, being drained), and is not let go.
  EXPECT_FALSE(hold_.Holding());
  EXPECT_EQ(hold_.RetiringLink(), kLinkA);
  EXPECT_EQ(hold_.Picking(), kLinkA);
  EXPECT_TRUE(hold_.Holdable());
  EXPECT_TRUE(closed_.empty());
  hold_.Handed(kLinkB);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
  EXPECT_EQ(hold_.Picking(), kLinkB);
  EXPECT_EQ(hold_.RetiringLink(), -1);
}

TEST_F(ProxyHoldTest, AReloadsNewLinkReplacesTheOneBefore) {
  hold_.Handed(kLinkA);
  hold_.Handed(kLinkB);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
  // The same link again (a reload swaps the program inside it).
  hold_.Handed(kLinkB);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
  EXPECT_EQ(hold_.HandedLink(), kLinkB);
}

TEST_F(ProxyHoldTest, BGoneBeforeItsHelloKeepsAsLinkAndItsTime) {
  AGoes();
  uint64_t a_gone = now_;
  // B connected (or not) and went before it said anything.
  now_ += 20 * kSec;
  EXPECT_EQ(hold_.Gone(true), Step::kNone);
  EXPECT_EQ(hold_.HeldLink(), kLinkA);
  EXPECT_EQ(hold_.HeldSince(), a_gone) << "the time runs on from A's going";
  EXPECT_TRUE(closed_.empty());
  // C's handoff: what A's listeners queued is drained, held 40 s.
  now_ += 20 * kSec;
  auto held_for = hold_.Installed();
  ASSERT_TRUE(held_for.has_value());
  EXPECT_EQ(*held_for, 40 * kSec);
  hold_.Handed(kLinkC);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
}

TEST_F(ProxyHoldTest, BGoneBeforeItsHelloAndCAfterTheBound) {
  AGoes();
  now_ += 30 * kSec;
  EXPECT_EQ(hold_.Gone(true), Step::kNone);
  // The bound counts from A's going, not B's.
  now_ += 29 * kSec;
  EXPECT_EQ(hold_.Check(), Step::kNone);
  now_ += 1 * kSec;
  EXPECT_EQ(hold_.Check(), Step::kUnhold);
  EXPECT_FALSE(hold_.Holding());
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
  EXPECT_EQ(hold_.Check(), Step::kNone);
  // C, late: nothing was held, nothing to drain.
  now_ += 10 * kSec;
  EXPECT_FALSE(hold_.Installed().has_value());
  hold_.Handed(kLinkC);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
}

TEST_F(ProxyHoldTest, BGoneAfterAnsweringTheHelloWithNoLink) {
  // B had no bundle loaded yet: its answer to the hello carries no
  // link, and it went before its handoff.
  AGoes();
  uint64_t a_gone = now_;
  now_ += 2 * kSec;
  hold_.Handed(-1);
  EXPECT_TRUE(hold_.Holding());
  EXPECT_EQ(hold_.HeldLink(), kLinkA);
  EXPECT_EQ(hold_.Gone(true), Step::kNone);
  EXPECT_EQ(hold_.HeldSince(), a_gone);
  EXPECT_TRUE(closed_.empty());
  now_ = a_gone + kHold;
  EXPECT_EQ(hold_.Check(), Step::kUnhold);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
}

TEST_F(ProxyHoldTest, BsLinkBeforeItsHandoffIsLetGoAndAsHeld) {
  // A link before the handoff (one f-l7 refused): A's is the program
  // that picks, attached first, and stays held; B's goes with B.
  AGoes();
  uint64_t a_gone = now_;
  hold_.Handed(kLinkB);
  EXPECT_EQ(hold_.Picking(), kLinkA);
  now_ += 5 * kSec;
  EXPECT_EQ(hold_.Gone(true), Step::kNone);
  EXPECT_EQ(closed_, std::vector<int>{kLinkB});
  EXPECT_EQ(hold_.HeldLink(), kLinkA);
  EXPECT_EQ(hold_.HeldSince(), a_gone);
}

TEST_F(ProxyHoldTest, BGoneAfterItsHandoffBeforeItsLinkIsHeldByAs) {
  AGoes();
  now_ += 4 * kSec;
  ASSERT_TRUE(hold_.Installed().has_value());
  // B went between its handoff and its link: A's program still picks,
  // and is held for B's going, from then.
  now_ += kSec / 10;
  uint64_t b_gone = now_;
  EXPECT_EQ(hold_.Gone(true), Step::kHold);
  EXPECT_TRUE(hold_.Holding());
  EXPECT_EQ(hold_.HeldLink(), kLinkA);
  EXPECT_EQ(hold_.HeldSince(), b_gone);
  EXPECT_TRUE(closed_.empty());
  // C's handoff and link, as A's next.
  now_ += 10 * kSec;
  auto held_for = hold_.Installed();
  ASSERT_TRUE(held_for.has_value());
  EXPECT_EQ(*held_for, 10 * kSec);
  hold_.Handed(kLinkC);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
  EXPECT_EQ(hold_.Picking(), kLinkC);
}

TEST_F(ProxyHoldTest, BGoneAfterItsHandoffAndCAfterTheBound) {
  AGoes();
  now_ += 4 * kSec;
  ASSERT_TRUE(hold_.Installed().has_value());
  uint64_t b_gone = now_;
  ASSERT_EQ(hold_.Gone(true), Step::kHold);
  now_ = b_gone + kHold - 1;
  EXPECT_EQ(hold_.Check(), Step::kNone);
  now_ = b_gone + kHold;
  EXPECT_EQ(hold_.Check(), Step::kUnhold);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
  EXPECT_FALSE(hold_.Installed().has_value());
}

TEST_F(ProxyHoldTest, ALinkRetiringIsLetGoOnceTheDrainIsOver) {
  // An fwd that never sends its link (one from before): A's is let go
  // with A's listeners, and an fwd going after that holds nothing.
  AGoes();
  ASSERT_TRUE(hold_.Installed().has_value());
  now_ += kDrain - 1;
  EXPECT_EQ(hold_.Check(), Step::kNone);
  EXPECT_EQ(hold_.RetiringLink(), kLinkA);
  now_ += 1;
  EXPECT_EQ(hold_.Check(), Step::kNone);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
  EXPECT_FALSE(hold_.Holdable());
  EXPECT_EQ(hold_.Gone(true), Step::kNone);
  EXPECT_FALSE(hold_.Holding());
}

TEST_F(ProxyHoldTest, BGoneAfterItsLinkDuringTheDrainHoldsBsLink) {
  AGoes();
  now_ += 3 * kSec;
  ASSERT_TRUE(hold_.Installed().has_value());
  hold_.Handed(kLinkB);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
  // Within A's listeners' drain.
  now_ += 2 * kSec;
  uint64_t b_gone = now_;
  EXPECT_EQ(hold_.Gone(true), Step::kHold);
  EXPECT_EQ(hold_.HeldLink(), kLinkB);
  EXPECT_EQ(hold_.HeldSince(), b_gone);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
}

TEST_F(ProxyHoldTest, BsLinkSayingNoneLetsTheRetiringOneGo) {
  // B terminates nothing: its answer carries no link, and A's program
  // need pick no more.
  AGoes();
  ASSERT_TRUE(hold_.Installed().has_value());
  hold_.Handed(-1);
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
  EXPECT_FALSE(hold_.Holdable());
  EXPECT_EQ(hold_.Gone(true), Step::kNone);
}

TEST_F(ProxyHoldTest, NoHandoffInForceHoldsNothing) {
  // f-l7 took none of A's handoffs: none of A's listeners is f-l7's.
  hold_.Handed(kLinkA);
  EXPECT_EQ(hold_.Gone(false), Step::kNone);
  EXPECT_FALSE(hold_.Holding());
  EXPECT_EQ(closed_, std::vector<int>{kLinkA});
}

TEST_F(ProxyHoldTest, NoLinkHoldsNothing) {
  EXPECT_FALSE(hold_.Holdable());
  EXPECT_EQ(hold_.Gone(true), Step::kNone);
  EXPECT_EQ(hold_.Check(), Step::kNone);
  EXPECT_FALSE(hold_.Installed().has_value());
}

TEST(ProxyHoldClose, EveryLinkIsClosedOnceAtTheEnd) {
  std::vector<int> closed;
  uint64_t now = 0;
  {
    ProxyHold hold(kHold, kDrain, [&now] { return now; },
                   [&closed](int fd) { closed.push_back(fd); });
    hold.Handed(kLinkA);
    ASSERT_EQ(hold.Gone(true), Step::kHold);
    ASSERT_TRUE(hold.Installed().has_value());
    ASSERT_EQ(hold.Gone(true), Step::kHold);
    ASSERT_TRUE(hold.Installed().has_value());
    hold.Handed(kLinkC);
  }
  EXPECT_EQ(closed, (std::vector<int>{kLinkA, kLinkC}));
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
