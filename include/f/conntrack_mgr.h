/// @file conntrack_mgr.h
/// @brief Connection tracking component.

#ifndef INCLUDE_F_CONNTRACK_MGR_H_
#define INCLUDE_F_CONNTRACK_MGR_H_

#include "f/component.h"
#include "f/types.h"

namespace f {

// The bits of a conntrack entry's `state` byte (`ConnValue::state`),
// written by the datapath and read here. The emitter names them too
// (`CT_*` in fwl/fwl/emitter.py), as does the interpreter; the layout
// is FWL_V04_SPEC.md § Conntrack, "The state byte".

/// Set on every entry when it is made, and never cleared: the entry
/// exists. It carries nothing else, so a fresh entry reads 0x01.
///
/// Through 0.11 0x01 was also the FIN of the side that opened the
/// flow, so every entry read half closed from its first packet and the
/// other side's FIN alone (0x02) made it read closed: a half-closed
/// connection that went quiet was reaped after `closed_timeout_s`.
inline constexpr uint8_t kConnTracked = 0x01;
/// Retired: the other side's FIN through 0.11. Nothing sets it now,
/// and nothing here reads it. An entry an older datapath marked (it
/// outlives a reload and an upgrade in its pinned map) therefore lives
/// the full idle timeout -- longer than it would have, never shorter.
inline constexpr uint8_t kConnRetiredFinReverse = 0x02;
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
/// it; a listing reports it apart from the state it names.
inline constexpr uint8_t kConnUndelivered = 0x08;
/// One bit per direction, set by the datapath when that end sends a
/// FIN: forward is the side that opened the flow (a hit on the entry's
/// own key), reverse the other. Both set means the connection is
/// closed.
inline constexpr uint8_t kConnFinForward = 0x10;
inline constexpr uint8_t kConnFinReverse = 0x20;
inline constexpr uint8_t kConnFinBoth =
    kConnFinForward | kConnFinReverse;

/// Whether an entry whose `state` is `state` is over: each end sent a
/// FIN, or a RST was seen. The GC gives such an entry
/// `closed_timeout_s` instead of `timeout_s`.
constexpr auto ConnClosed(uint8_t state) -> bool {
  return (state & kConnFinBoth) == kConnFinBoth ||
         (state & kConnReset) != 0;
}

/// What a listing calls an entry whose `state` is `state`: `reset`,
/// `closed` (a FIN each way), `half-closed` (a FIN one way) or
/// `established`. Bits it does not name (0x02 of an older datapath,
/// `undelivered`) do not change it.
auto ConnStateLabel(uint8_t state) -> const char*;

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
