/// @file proxy_hold.cc
/// @brief Which sk_lookup link f-l7 keeps across fwd's restarts; see
/// f/l7/proxy_hold.h.

#include "f/l7/proxy_hold.h"

#include <unistd.h>

#include <ctime>
#include <utility>

namespace f::l7 {
namespace {

constexpr uint64_t kNsPerSec = 1'000'000'000;

auto MonotonicNs() -> uint64_t {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (static_cast<uint64_t>(ts.tv_sec) * kNsPerSec) +
         static_cast<uint64_t>(ts.tv_nsec);
}

}  // namespace

ProxyHold::ProxyHold(uint64_t hold_ns, uint64_t drain_ns, Clock clock,
                     Closer closer)
    : hold_ns_(hold_ns),
      drain_ns_(drain_ns),
      clock_(std::move(clock)),
      closer_(std::move(closer)) {}

ProxyHold::~ProxyHold() {
  Drop(&handed_);
  Drop(&held_);
  Drop(&retiring_);
}

auto ProxyHold::Now() const -> uint64_t {
  return clock_ ? clock_() : MonotonicNs();
}

void ProxyHold::Drop(int* fd) {
  if (*fd < 0) {
    return;
  }
  if (closer_) {
    closer_(*fd);
  } else {
    ::close(*fd);
  }
  *fd = -1;
}

void ProxyHold::Handed(int link) {
  if (handed_ != link) {
    Drop(&handed_);
  }
  handed_ = link;
  // The fwd in force said what its program is (or that it has none):
  // the program of the one before need pick no more.
  if (!Holding()) {
    Drop(&retiring_);
  }
}

auto ProxyHold::Installed() -> std::optional<uint64_t> {
  if (!Holding()) {
    return std::nullopt;
  }
  uint64_t now = Now();
  uint64_t held_for = now - since_ns_;
  // Attached until this fwd's own link comes, or the old listeners'
  // drain is over: its program picks them meanwhile, and an fwd that
  // goes before handing its link is held for by it.
  Drop(&retiring_);
  retiring_ = held_;
  held_ = -1;
  retire_at_ns_ = now + drain_ns_;
  since_ns_ = 0;
  return held_for;
}

auto ProxyHold::Gone(bool in_force) -> Step {
  if (Holding()) {
    // Gone before its handoff: the first one's link picks, and the
    // hold's time runs on from that one's going.
    Drop(&handed_);
    return Step::kNone;
  }
  if (!in_force) {
    // No handoff of that fwd's was taken: no listener of its is
    // f-l7's to hold.
    Drop(&handed_);
    Drop(&retiring_);
    return Step::kNone;
  }
  if (handed_ >= 0) {
    Drop(&retiring_);
    held_ = std::exchange(handed_, -1);
  } else if (retiring_ >= 0) {
    // Gone after its handoff and before its link: the one retiring is
    // still the program that picks.
    held_ = std::exchange(retiring_, -1);
  } else {
    return Step::kNone;
  }
  since_ns_ = Now();
  return Step::kHold;
}

auto ProxyHold::Check() -> Step {
  uint64_t now = Now();
  if (retiring_ >= 0 && now >= retire_at_ns_) {
    Drop(&retiring_);
  }
  if (Holding() && now - since_ns_ >= hold_ns_) {
    Drop(&held_);
    since_ns_ = 0;
    return Step::kUnhold;
  }
  return Step::kNone;
}

auto ProxyHold::Picking() const -> int {
  if (held_ >= 0) {
    return held_;
  }
  return retiring_ >= 0 ? retiring_ : handed_;
}

}  // namespace f::l7
