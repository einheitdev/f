/// @file l7_guard.h
/// @brief The link guard: what may leave by f-l7's packet socket
/// (fwl/fwl/l7_guard.py; LAYER7_REDESIGN.md § 2.6, § 10).
///
/// f-l7's packet socket can send any frame on any interface. Every
/// frame it sends carries both of fwd's marks (`l7.mark` and
/// `l7.link_mark`: f-l7 cannot change a socket's mark), and the bundle's
/// guard program, attached at the tcx egress of every interface of the
/// box, drops such a frame unless it is a held flow's TCP segment on the
/// link the flow was forwarded by, with that link's MACs. So fwd hands
/// the socket only while the guard is attached everywhere: `Load`
/// attaches it to every interface there is, and short of that the
/// socket is not handed; `OnLink` attaches it to an interface that
/// appears later. Each attachment is pinned under
/// `<pin root>/l7_guard/`, so the guard outlives fwd: an f-l7 still
/// holding the socket after fwd went meets it all the same. The next
/// load replaces every one.
///
/// The kernel side is behind `GuardAttacher`, so the policy (all or
/// none, a new interface, a breach) is testable without one.

#ifndef INCLUDE_F_L7_GUARD_H_
#define INCLUDE_F_L7_GUARD_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/drop_events.h"

namespace f {

/// Attaches one loaded guard program, and lists the interfaces.
class GuardAttacher {
 public:
  GuardAttacher() = default;
  GuardAttacher(const GuardAttacher&) = delete;
  GuardAttacher(GuardAttacher&&) = delete;
  auto operator=(const GuardAttacher&) -> GuardAttacher& = delete;
  auto operator=(GuardAttacher&&) -> GuardAttacher& = delete;
  virtual ~GuardAttacher() = default;
  /// Every interface of the network namespace, by index.
  virtual auto Interfaces() -> std::vector<int> = 0;
  /// Attaches the guard at `ifindex`'s egress (replacing an earlier
  /// guard's attachment there); an error says why not.
  virtual auto Attach(int ifindex) -> std::expected<void, std::string> = 0;
  /// Takes this guard's attachment at `ifindex` off.
  virtual void Detach(int ifindex) = 0;
  /// Removes earlier guards' attachments at interfaces not in `keep`.
  virtual void Sweep(const std::set<int>& keep) = 0;
  /// The tally's link_refused total, and the last refusal; false when
  /// they cannot be read.
  virtual auto Refusals(uint64_t* count, DropRecord* last, int* reason)
      -> bool = 0;
};

/// The guard's state over a bundle's life.
class L7LinkGuard {
 public:
  /// Attaches `attacher`'s program to every interface. An error names
  /// the interface that refused; what attached before it stays, and
  /// the guard is not active (the socket is not handed).
  auto Load(std::unique_ptr<GuardAttacher> attacher)
      -> std::expected<void, std::string>;
  /// Drops the guard: its attachments stay pinned and in force.
  void Close();
  /// An interface appeared (RTM_NEWLINK) or went (RTM_DELLINK).
  void OnLink(int ifindex, bool deleted);
  /// Whether the guard is attached everywhere it was asked to be.
  [[nodiscard]] auto Active() const -> bool {
    return attacher_ != nullptr && breaches_.empty();
  }
  /// New refusals since the last call: appended to `out` as drop
  /// records (hook l7, rule `refused`, the name "link guard: <why>"),
  /// one for the last of them, with the count in the log. Returns how
  /// many were refused since.
  auto DrainRefusals(std::vector<DropRecord>* out) -> uint64_t;
  [[nodiscard]] auto Status() const -> nlohmann::json;
  /// Every interface there is now (none without a loaded guard).
  auto Interfaces() -> std::vector<int>;

 private:
  std::unique_ptr<GuardAttacher> attacher_;
  std::set<int> attached_;
  /// Interfaces that appeared and could not be guarded.
  std::set<int> breaches_;
  uint64_t refused_seen_ = 0;
  uint64_t refused_total_ = 0;
};

/// The real attacher: the bundle's guard object loaded onto the pinned
/// maps under `pin_root`, attached with tcx (Linux 6.6) before any
/// other program at each egress, each link pinned at
/// `<pin_root>/l7_guard/<ifindex>`.
auto MakeBpfGuardAttacher(const std::string& object_path,
                          const std::string& program,
                          const std::string& pin_root)
    -> std::expected<std::unique_ptr<GuardAttacher>, std::string>;

}  // namespace f

#endif  // INCLUDE_F_L7_GUARD_H_
