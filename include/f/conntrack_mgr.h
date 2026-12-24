/// @file conntrack_mgr.h
/// @brief Connection tracking component.

#ifndef INCLUDE_F_CONNTRACK_MGR_H_
#define INCLUDE_F_CONNTRACK_MGR_H_

#include <array>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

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

/// A UDP flow a rule admitted that nothing has answered yet: set when
/// the entry is made, cleared by the first packet the other way. An
/// entry without it has been seen both ways, or was made where no
/// reply is seen (a NAT's anchor, this box's own flows), or by a
/// datapath older than the bit; all three read as a stream.
inline constexpr uint8_t kConnUnreplied = 0x40;
/// A TCP flow whose SYN was seen and nothing more from the side that
/// sent it: set when a SYN makes the entry, cleared by that side's
/// first segment without SYN, which it sends only once its SYN was
/// answered. A SYN to a port nobody answers, and every SYN of a flood
/// from addresses nobody is at, stays `opening` and gets the short
/// timeout. An entry of a datapath older than the bit never has it
/// and reads established: longer than it would have, never shorter.
inline constexpr uint8_t kConnOpening = 0x80;

/// Whether an entry whose `state` is `state` is over: each end sent a
/// FIN, or a RST was seen. The GC gives such an entry the
/// `tcp_closed` timeout.
constexpr auto ConnClosed(uint8_t state) -> bool {
  return (state & kConnFinBoth) == kConnFinBoth ||
         (state & kConnReset) != 0;
}

/// What a listing calls an entry whose `state` is `state`: `reset`,
/// `closed` (a FIN each way), `half-closed` (a FIN one way) or
/// `established`. Bits it does not name (0x02 of an older datapath,
/// `undelivered`) do not change it.
auto ConnStateLabel(uint8_t state) -> const char*;

/// What an idle timeout is chosen by: the protocol, and how far the
/// flow got.
enum class ConnKind {
  /// TCP past its handshake, neither end closed.
  kTcpEstablished,
  /// TCP, a SYN and nothing more from the side that sent it.
  kTcpOpening,
  /// TCP, one end sent a FIN.
  kTcpClosing,
  /// TCP, a FIN from each end or a RST.
  kTcpClosed,
  /// UDP seen one way.
  kUdp,
  /// UDP seen both ways.
  kUdpStream,
  /// ICMP and ICMPv6 (an echo and its replies).
  kIcmp,
  /// Every other protocol.
  kOther,
};

/// The kinds, in the order they are listed and set.
inline constexpr std::array<ConnKind, 8> kConnKinds = {
    ConnKind::kTcpEstablished, ConnKind::kTcpOpening,
    ConnKind::kTcpClosing,     ConnKind::kTcpClosed,
    ConnKind::kUdp,            ConnKind::kUdpStream,
    ConnKind::kIcmp,           ConnKind::kOther,
};

/// The kind of the entry whose key carries `proto` (an IP protocol
/// number) and whose value carries `state`.
constexpr auto ConnKindOf(uint8_t proto, uint8_t state) -> ConnKind {
  constexpr uint8_t kTcp = 6, kUdp = 17, kIcmp = 1, kIcmp6 = 58;
  if (proto == kTcp) {
    if (ConnClosed(state)) return ConnKind::kTcpClosed;
    // Before `closing`: a FIN on a flow that never got past its SYN
    // is no reason to keep it longer.
    if ((state & kConnOpening) != 0) return ConnKind::kTcpOpening;
    if ((state & kConnFinBoth) != 0) return ConnKind::kTcpClosing;
    return ConnKind::kTcpEstablished;
  }
  if (proto == kUdp) {
    return (state & kConnUnreplied) != 0 ? ConnKind::kUdp
                                         : ConnKind::kUdpStream;
  }
  if (proto == kIcmp || proto == kIcmp6) return ConnKind::kIcmp;
  return ConnKind::kOther;
}

/// A kind's name: the key under `conntrack:` in fd.yaml, the field of
/// `set conntrack`, and what a listing calls it (`tcp_established`).
auto ConnKindName(ConnKind kind) -> const char*;

/// The kind named `name`, with `_` or `-` between its words.
auto ConnKindNamed(std::string_view name) -> std::optional<ConnKind>;

/// The longest idle timeout that may be set, seconds: thirty days.
inline constexpr uint32_t kConnTimeoutMaxS = 30 * 86400;

/// What a bundle compiled before `opening` existed gets for an open
/// TCP flow, at most: the one idle timeout every flow had until 0.17.
/// Its datapath does not tell a handshake nobody answered from a
/// session, so the long `tcp_established` cannot be given to it: every
/// SYN let through would hold a slot for a day.
inline constexpr uint32_t kConnLegacyTcpS = 300;

/// The idle timeout of each kind of flow, seconds.
///
/// One timeout for everything (300 s, until 0.17) ended every quiet
/// SSH and database session through the box, and kept a DNS query
/// nobody answered as long as a download.
struct ConnTimeouts {
  /// A day: RFC 5382 REQ-5 asks a NAT for no less than 2 h 4 min, and
  /// pf and pfSense use this value. Linux's five days is not taken
  /// because the table is a fixed 65,536 entries: under pressure the
  /// sweep shortens every timeout (`ConnPressureScale`), and a shorter
  /// starting point leaves it less to do.
  uint32_t tcp_established = 86400;
  /// Linux's `syn_recv`. Long enough for a SYN's retransmissions to
  /// be answered, short enough that a SYN scan or flood through the
  /// box does not hold the table.
  uint32_t tcp_opening = 60;
  /// What a half-closed connection always had here. One end may go on
  /// sending for as long as it likes; this is how long both may then
  /// be silent.
  uint32_t tcp_closing = 300;
  /// A FIN from each end, or a RST: finished, not quiet.
  uint32_t tcp_closed = 10;
  /// pf's `udp.first`: a query nobody answered.
  uint32_t udp = 60;
  /// RFC 4787 REQ-5 recommends five minutes for a NAT's UDP mapping,
  /// and it is what every flow had here until 0.17.
  uint32_t udp_stream = 300;
  /// Linux's `icmp` timeout: an echo and its reply.
  uint32_t icmp = 30;
  /// Linux's `generic` timeout: GRE, ESP, SCTP and the rest.
  uint32_t other = 600;

  /// The timeout of `kind`.
  auto Of(ConnKind kind) const -> uint32_t;
  /// Set the timeout of `kind`.
  auto Set(ConnKind kind, uint32_t seconds) -> void;
  /// The longest of them.
  auto Longest() const -> uint32_t;
};

/// How much of every idle timeout the sweep applies when the table
/// holds `entries` of `capacity`, in thousandths: 1000 up to 60% full,
/// then falling in a straight line that would reach 0 at 120%, so 333
/// when the table is full. pf's adaptive timeouts, with pf's numbers.
///
/// A full table is the failure with no symptom of its own (a flow
/// that cannot be tracked is one whose replies a stateful policy
/// drops), and the long `tcp_established` fills it with sessions
/// nobody closed. This gives them up, oldest first, before the table
/// refuses a flow.
constexpr auto ConnPressureScale(uint64_t entries, uint64_t capacity)
    -> uint32_t {
  if (capacity == 0 || entries * 10 <= capacity * 6) return 1000;
  const uint64_t end = capacity * 12;
  const uint64_t at = entries * 10;
  if (at >= end) return 0;
  return static_cast<uint32_t>((end - at) * 1000 / (capacity * 6));
}

struct ConntrackMgr : Component {
  int map_fd = -1;
  /// The `conntrack6` map (ConnKey6 -> ConnValue), or -1 when no unit
  /// of the bundle tracks IPv6. Swept by the same rule as `map_fd`.
  int map6_fd = -1;
  bool enabled = false;
  /// The idle timeout of each kind of flow. `tcp_closed` is short
  /// because such an entry is finished, not quiet; and not zero,
  /// because the final ACK of a clean close arrives after the second
  /// FIN, and deleting the entry before it lands makes that ACK read
  /// INVALID: a firewall that drops the last packet of every properly
  /// closed connection.
  ConnTimeouts timeouts;
  /// Whether the loaded bundle's datapath marks `opening` (its
  /// manifest says `ct_marks`). When it does not, an open TCP flow
  /// gets `kConnLegacyTcpS` at most.
  bool marks = true;
  uint32_t gc_interval_s = 30;
  /// The table's `max_entries`, read off the map at the last sweep; 0
  /// before one.
  uint32_t capacity = 0;
  uint32_t capacity6 = 0;
  /// `ConnPressureScale` at the last sweep, of the fuller map.
  uint32_t last_scale = 1000;
  /// Entries seen in the closed state at the last sweep, for
  /// reporting. A table that is mostly closed connections is a
  /// different problem from one that is mostly live ones.
  uint32_t last_closed = 0;
  uint64_t last_gc_ns = 0;
  uint64_t total_evicted = 0;
  /// Entries of each kind (`kConnKinds` order) the last sweep left in
  /// the tables, both families: what `f_conntrack_kind_entries` reads.
  /// The sweep already walks every entry, so this costs no second walk.
  std::array<uint32_t, kConnKinds.size()> last_by_kind{};
  /// False until a sweep has run: no count is not a count of zero.
  bool swept = false;
  /// Called by each map's sweep between its walk and its deletes; a
  /// test's stand-in for the datapath using a stale entry's tuple
  /// again at that moment. Unset in fwd.
  std::function<void()> before_delete;

  auto GetState() const -> nlohmann::json override;
  /// `last_by_kind` by kind name, or null before the first sweep.
  auto ByKindJson() const -> nlohmann::json;
  auto SetState(const nlohmann::json& j) -> bool override;
  /// The idle timeout of an entry, seconds, before pressure: its
  /// kind's, capped for an open TCP flow of a datapath without marks.
  auto TimeoutFor(uint8_t proto, uint8_t state) const -> uint32_t;
  auto RunGc(uint64_t now_ns) -> uint32_t;
  /// Forget one flow: the entry whose key is this 5-tuple or its
  /// reverse, in the map of the addresses' family. Addresses as text,
  /// ports in host order, `proto` an IP protocol number.
  /// @returns how many entries went (0 or 1), or why the tuple is not
  ///     one.
  auto DeleteFlow(uint8_t proto, const std::string& src,
                  uint16_t src_port, const std::string& dst,
                  uint16_t dst_port)
      -> std::expected<uint32_t, std::string>;
  /// Forget every flow of both families.
  /// @returns how many entries went.
  auto Flush() -> uint32_t;
  auto MaybeRunGc(uint64_t now_ns) -> uint32_t;
};

}  // namespace f

#endif  // INCLUDE_F_CONNTRACK_MGR_H_
