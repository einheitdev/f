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

/// A `Sender` over the two sockets, which it does not own.
class RawSender : public Sender {
 public:
  RawSender(int fd4, int fd6) : fd4_(fd4), fd6_(fd6) {}

  auto Send(std::span<const uint8_t> packet, uint32_t ifindex)
      -> bool override;

  /// errno of the last failed send, for a log line.
  [[nodiscard]] auto LastError() const -> int {
    return last_error_.load(std::memory_order_relaxed);
  }

 private:
  int fd4_;
  int fd6_;
  /// Set once the kernel refused a source in IPV6_PKTINFO: from then
  /// on the interface alone is named.
  std::atomic<bool> v6_no_source_{false};
  std::atomic<int> last_error_{0};
};

}  // namespace f::l7

#endif  // INCLUDE_F_L7_RAW_SOCKET_H_
