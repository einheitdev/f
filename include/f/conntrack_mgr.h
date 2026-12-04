/// @file conntrack_mgr.h
/// @brief Connection tracking component.

#ifndef INCLUDE_F_CONNTRACK_MGR_H_
#define INCLUDE_F_CONNTRACK_MGR_H_

#include "f/component.h"
#include "f/types.h"

namespace f {

/// One `state` bit per direction, set by the datapath when that end
/// sends a FIN. Both set means the connection is closed.
inline constexpr uint8_t kConnFinForward = 0x01;
inline constexpr uint8_t kConnFinReverse = 0x02;
inline constexpr uint8_t kConnFinBoth =
    kConnFinForward | kConnFinReverse;
/// Set when a RST was seen on the flow.
///
/// A mark and not a deletion. This datapath does no sequence
/// validation, so an off-path attacker who guesses the 4-tuple can
/// put a RST on the wire; evicting on sight would let a blind RST
/// kill any flow through the firewall, which is precisely what
/// Linux conntrack's in-window check exists to prevent. Marked
/// entries are reaped only once they are also idle, so real traffic
/// keeps a wrongly-reset flow alive.
inline constexpr uint8_t kConnReset = 0x04;
/// Set on an entry a `@tc_ingress` program opened, until a `@tc_egress`
/// program admits a packet of the flow: the flow is not yet delivered,
/// and a `@tc_egress` program reads its first packet as new
/// (FWL_V04_SPEC.md § Connection tracking, "Delivery"). The GC ignores
/// it; a listing leaves it out of the state it names.
inline constexpr uint8_t kConnUndelivered = 0x08;

struct ConntrackMgr : Component {
  int map_fd = -1;
  /// The `conntrack6` map (ConnKey6 -> ConnValue), or -1 when no unit
  /// of the bundle tracks IPv6. Swept by the same rule as `map_fd`.
  int map6_fd = -1;
  bool enabled = false;
  uint32_t timeout_s = 300;
  uint32_t gc_interval_s = 30;
  /// Idle timeout for a connection both ends have closed.
  ///
  /// Short, because such an entry is finished rather than quiet. Not
  /// zero: the final ACK of a clean close arrives after the second
  /// FIN, and deleting the entry before it lands makes that ACK read
  /// INVALID -- a firewall that drops the last packet of every
  /// properly closed connection.
  uint32_t closed_timeout_s = 10;
  /// Entries seen in the closed state at the last sweep, for
  /// reporting. A table that is mostly closed connections is a
  /// different problem from one that is mostly live ones.
  uint32_t last_closed = 0;
  uint64_t last_gc_ns = 0;
  uint64_t total_evicted = 0;

  auto GetState() const -> nlohmann::json override;
  auto SetState(const nlohmann::json& j) -> bool override;
  auto RunGc(uint64_t now_ns) -> uint32_t;
  auto MaybeRunGc(uint64_t now_ns) -> uint32_t;
};

}  // namespace f

#endif  // INCLUDE_F_CONNTRACK_MGR_H_
