/// @file proxy_hold.h
/// @brief Which sk_lookup link f-l7 keeps for `proxy to` across fwd's
/// restarts, and for how long (f/l7/terminate.h's `Hold`).
///
/// fwd hands f-l7 the sk_lookup link of the fwd in force (f/l7/handoff.h's
/// `kUpdateProxyHold`): `Handed`. When that fwd goes, f-l7's descriptor
/// keeps its program attached, and the program goes on giving terminated
/// SYNs to that fwd's listeners, which f-l7 holds (`Gone`). The next
/// fwd's handoff ends the hold (`Installed`), but the link held is let
/// go only once that fwd's own link has come (`Handed` again), or the
/// old listeners' drain is over: the kernel runs the namespace's
/// programs in the order they were attached and takes the first that
/// picks a socket, so until then the held program is the one that
/// picks, the old listeners being drained, and a second fwd that goes
/// before it handed its link is held for by the link of the first one.
/// Kept until then, it is `retiring`.
///
/// A hold lasts `hold_ns` from the going of the fwd that last handed
/// off: a second one going before its handoff changes nothing, the
/// time running on from the first one's going, and one going after it
/// holds anew (`Check`). Every descriptor here is owned and closed by
/// the `Closer`; nothing is closed twice.

#ifndef INCLUDE_F_L7_PROXY_HOLD_H_
#define INCLUDE_F_L7_PROXY_HOLD_H_

#include <cstdint>
#include <functional>
#include <optional>

namespace f::l7 {

class ProxyHold {
 public:
  /// CLOCK_MONOTONIC nanoseconds unless a test gives another.
  using Clock = std::function<uint64_t()>;
  /// Closes a link descriptor (close(2) unless a test gives another).
  using Closer = std::function<void(int fd)>;

  /// What the terminators are to do after an event.
  enum class Step : uint8_t {
    /// Nothing changes for them.
    kNone,
    /// Hold (`Terminator::Hold`): a new hold began.
    kHold,
    /// Let go (`Terminator::Unhold`): the hold's bound passed.
    kUnhold,
  };

  ProxyHold(uint64_t hold_ns, uint64_t drain_ns, Clock clock = nullptr,
            Closer closer = nullptr);
  ProxyHold(const ProxyHold&) = delete;
  ProxyHold(ProxyHold&&) = delete;
  auto operator=(const ProxyHold&) -> ProxyHold& = delete;
  auto operator=(ProxyHold&&) -> ProxyHold& = delete;
  /// Every link still held closed.
  ~ProxyHold();

  /// A proxy-hold update from the fwd in force: its link (owned from
  /// here), or -1 for none. It replaces the one it handed before; once
  /// its handoff is in force, the link retiring is let go too, its
  /// program no longer the one that picks.
  void Handed(int link);

  /// A handoff put in force. Holding, the hold ends: the link held is
  /// retiring from here, and how long it was held is returned (the old
  /// listeners are the caller's to drain). Nothing otherwise.
  auto Installed() -> std::optional<uint64_t>;

  /// The fwd in force went. `in_force` says whether a handoff is (with
  /// none, no listener of that fwd's is f-l7's, and nothing is held).
  /// Already holding (that fwd went before its handoff): the hold goes
  /// on as it was, with the link it holds, and the time runs on. Else
  /// the link it handed, or failing that the one retiring, is held
  /// from now: `kHold`.
  auto Gone(bool in_force) -> Step;

  /// The clock: the link retiring let go once the drain is over, and
  /// the one held once the hold's bound has passed (`kUnhold`).
  auto Check() -> Step;

  /// Whether the listeners are held for an fwd that went.
  [[nodiscard]] auto Holding() const -> bool { return held_ >= 0; }
  /// Whether an fwd going now would be held for (f/l7/terminate.h's
  /// `SetHoldable`): there is a link to hold.
  [[nodiscard]] auto Holdable() const -> bool {
    return handed_ >= 0 || retiring_ >= 0;
  }
  /// The link whose program picks the listeners (held, else retiring,
  /// else handed; -1 for none of f-l7's).
  [[nodiscard]] auto Picking() const -> int;
  /// The links: handed by the fwd in force, held for one that went,
  /// retiring after a hold.
  [[nodiscard]] auto HandedLink() const -> int { return handed_; }
  [[nodiscard]] auto HeldLink() const -> int { return held_; }
  [[nodiscard]] auto RetiringLink() const -> int { return retiring_; }
  /// When the hold began (0: none), on the clock.
  [[nodiscard]] auto HeldSince() const -> uint64_t { return since_ns_; }

 private:
  [[nodiscard]] auto Now() const -> uint64_t;
  /// `*fd` closed, and -1.
  void Drop(int* fd);

  uint64_t hold_ns_;
  uint64_t drain_ns_;
  Clock clock_;
  Closer closer_;
  int handed_ = -1;
  int held_ = -1;
  int retiring_ = -1;
  uint64_t since_ns_ = 0;
  uint64_t retire_at_ns_ = 0;
};

}  // namespace f::l7

#endif  // INCLUDE_F_L7_PROXY_HOLD_H_
