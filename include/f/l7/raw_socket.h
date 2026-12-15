/// @file raw_socket.h
/// @brief f-l7's raw sockets: made by fwd, sent on by f-l7
/// (LAYER7_REDESIGN.md § 2.5, § 2.6, § 10).
///
/// `fwd` makes one `IPPROTO_RAW` socket per family (which implies
/// `IP_HDRINCL`, and `IPV6_HDRINCL` for IPv6), sets `SO_MARK` to the
/// bit its egress programs read as "already judged by f-l7", and
/// `IPV6_FREEBIND` so an IPv6 packet may name a source the box does
/// not own in its `IPV6_PKTINFO`. f-l7 is handed them and sends each
/// packet with `IP_PKTINFO` / `IPV6_PKTINFO` naming the egress
/// interface the park's FIB lookup chose and the packet's own source,
/// so the output path's route lookup sees what forwarding saw: the
/// interface (a multi-WAN box's policy routes), and the source
/// address (`ip rule from ...`). Neither needs a capability on a
/// socket somebody else made.
///
/// That is the box's output path, not its forwarding path: a policy
/// rule that selects by input interface (`ip rule iif lan0 ...`) does
/// not see it. So where the datapath forwarded a held flow's own
/// segments by an XDP redirect, it records the link they left by
/// (`fwl_l7_hop`: the interface and the frame's MACs), and f-l7 sends
/// the flow's packets as whole frames on that link through an
/// `AF_PACKET` socket fwd makes (protocol 0, so it receives nothing;
/// `SO_MARK` as the raw sockets). The frame then leaves as the
/// forwarded ones did, after the route lookup forwarding made, and
/// meets the interface's tc egress as the raw socket's packets do. A
/// send the kernel refuses on the link goes by the raw socket.
///
/// Where the datapath handed the flow to the kernel's forwarding on a
/// zone port, the record is that port's ingress (`LinkHop::ingress`):
/// f-l7 sends the frame the client sent on that port, and the link
/// guard turns it into the port's ingress (sealed where the port runs
/// generic XDP, f/l7_local.h), so the kernel forwards it as it
/// forwarded the flow's own segments (its input interface, netfilter's
/// conntrack and NAT).

#ifndef INCLUDE_F_L7_RAW_SOCKET_H_
#define INCLUDE_F_L7_RAW_SOCKET_H_

#include <atomic>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <utility>

#include "f/l7/daemon.h"

namespace f::l7 {

/// Makes the two raw sockets with `mark`; needs CAP_NET_RAW (and
/// CAP_NET_ADMIN for the mark). The pair is (IPv4, IPv6); the IPv6 one
/// is -1 on a box without IPv6.
auto MakeRawSockets(uint32_t mark) -> std::expected<std::pair<int, int>,
                                                    std::string>;

/// Makes the packet socket with `mark`: `AF_PACKET`, `SOCK_RAW`,
/// protocol 0 (it sends, and receives nothing). Needs CAP_NET_RAW.
auto MakeLinkSocket(uint32_t mark) -> std::expected<int, std::string>;

/// The frame `packet` leaves as on `hop`'s link: the next hop's and
/// the interface's MACs, the EtherType of the packet's version, then
/// the packet. Where `hop` is a port's ingress (the flow was handed to
/// the kernel's forwarding), the frame is the one the client sent: its
/// MACs, and the TTL or hop limit one more than f-l7 made it (the
/// IPv4 header's checksum made again), since the kernel takes one off
/// as it forwards. Empty for a packet that is neither IPv4 nor IPv6,
/// longer than `out`, or (into a port) at a TTL of 255.
auto BuildFrame(std::span<const uint8_t> packet, const LinkHop& hop,
                std::span<uint8_t> out) -> std::span<const uint8_t>;

/// `packet` with its TTL or hop limit one more than f-l7 built it (the
/// IPv4 header's checksum made again), copied into `out`: a packet of
/// the box's own flow (`Hop::local`), which nothing forwards, leaves
/// with the TTL its socket gave it. Empty for a packet that is neither
/// IPv4 nor IPv6, longer than `out`, or at a TTL of 255.
auto HopGivenBack(std::span<const uint8_t> packet, std::span<uint8_t> out)
    -> std::span<const uint8_t>;

/// A `Sender` over the sockets, which it does not own. `link` is the
/// packet socket, -1 for none: every packet then goes by the raw ones.
class RawSender : public Sender {
 public:
  RawSender(int fd4, int fd6, int link = -1)
      : fd4_(fd4), fd6_(fd6), link_(link) {}

  auto Send(std::span<const uint8_t> packet, const Hop& hop)
      -> SendResult override;

  /// errno of the last failed send, for a log line.
  [[nodiscard]] auto LastError() const -> int {
    return last_error_.load(std::memory_order_relaxed);
  }

 private:
  /// By the raw socket, out of `ifindex` (0: where the route says).
  auto SendRoute(std::span<const uint8_t> packet, uint32_t ifindex) -> bool;
  /// As a frame on `hop`'s link.
  auto SendLink(std::span<const uint8_t> packet, const LinkHop& hop) -> bool;

  int fd4_;
  int fd6_;
  int link_;
  /// Set once the kernel refused a source in IPV6_PKTINFO: from then
  /// on the interface alone is named.
  std::atomic<bool> v6_no_source_{false};
  std::atomic<int> last_error_{0};
};

}  // namespace f::l7

#endif  // INCLUDE_F_L7_RAW_SOCKET_H_
