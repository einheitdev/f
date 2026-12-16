/// @file broker.h
/// @brief What f-l7 asks fwd for at run time, for `proxy to`
/// (LAYER7_REDESIGN.md § 12 and § 10): the far legs of the connections
/// it terminates, which f-l7 never opens itself.
///
/// f-l7 runs with no capability, and its seccomp filter refuses
/// connect(2), a socket of an IP family and a send with MSG_FASTOPEN: it
/// cannot open a connection to anywhere. For a flow it terminated, fwd
/// opens the far leg on request, over a `SOCK_SEQPACKET` pair it hands
/// f-l7 (`kFdBroker`), and only for a tuple whose conntrack entry is
/// TERMINATE:
///
/// - `kOnward`, an allowed flow's leg to the destination the client
///   asked for, which fwd connects itself to the tuple's own
///   destination: from the client's own address and port
///   (`IP_TRANSPARENT`, f-l7's mark), or, where the zone's rewrites
///   would have given the flow another source (`masquerade`, `snat`;
///   the entry's onward source), from that address and a port the
///   kernel picks, with a TERMINATE entry of its own for the replies
///   and its reply key held in the NAT's table. Where the connect
///   fails with EADDRNOTAVAIL (an earlier leg on the same 4-tuple in
///   TIME_WAIT, with a server that sends no TCP timestamps), fwd
///   destroys the TIME_WAIT socket (`SOCK_DESTROY`) and connects once
///   more, as `prototypes/l7-timewait/` measured.
/// - `kProxy`, the leg to an upstream the loaded ruleset declares,
///   connected by fwd: from the box's own address (`mode = proxy_v2`),
///   or, for an upstream fwd's own copy of the ruleset says is `mode =
///   transparent`, from the client's own address and port
///   (`IP_TRANSPARENT`, f-l7's mark), with a TERMINATE entry for the
///   leg's own tuple so the proxy's replies go up to the box, and only
///   where they can come back (the upstream on the box, or out of a
///   port with the tc companion other than the client's own).
/// - `kBackend`, a Gateway API passthrough connection's leg to the
///   backend its route picked (f/l7/gateway.h), which fwd connects from
///   the node's own address, no mark, only to an endpoint some route of
///   the listener the connection came in by (its destination port, a
///   node port fwd listens on for that listener) may send it to.
///
/// So a compromised f-l7 can reach no destination but a terminated
/// flow's own, the declared proxies and the Gateways' backends, and binds
/// no address but a
/// terminated flow's client's. A request and a reply are fixed records
/// in host order; a reply carries the socket, connecting, by
/// `SCM_RIGHTS`.
#ifndef INCLUDE_F_L7_BROKER_H_
#define INCLUDE_F_L7_BROKER_H_

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <mutex>
#include <optional>
#include <span>

#include "f/l7_abi.h"

namespace f::l7 {

/// "FL7B".
inline constexpr uint32_t kBrokerMagic = 0x464C3742u;

enum class BrokerOp : uint8_t {
  /// The onward leg of an allowed flow (above).
  kOnward = 1,
  /// The leg to an upstream (above). 2 was the destruction of a
  /// TIME_WAIT socket, which fwd now does on its own.
  kProxy = 3,
  /// A Gateway passthrough connection's leg to its backend (above).
  kBackend = 4,
};

/// An upstream's address, as a request names it.
struct ProxyAddr {
  /// 4 or 6, and the address's bytes (IPv4 in the first four).
  uint8_t family = 0;
  decltype(Tuple::saddr) addr{};
  uint16_t port = 0;
  auto operator==(const ProxyAddr&) const -> bool = default;
};

/// A request: the op, the flow (`saddr`:`sport` the client,
/// `daddr`:`dport` the destination it asked for), and for `kProxy` the
/// upstream, for `kBackend` the backend's endpoint.
struct BrokerRequest {
  BrokerOp op = BrokerOp::kOnward;
  uint32_t id = 0;
  Tuple flow;
  ProxyAddr upstream;
};

/// `BrokerReply::flags`: fwd destroyed a TIME_WAIT socket in the
/// onward leg's way.
inline constexpr uint8_t kBrokerTwDestroyed = 1;

/// `BrokerReply::error` for an endpoints zone's onward leg from the node
/// that fwd refused: for its destination (a range the node's masquerade
/// leaves alone, its own address), and, distinct, for its route (it
/// would leave by another interface than the masquerading zone's: a
/// pod's veth, the tunnel, WireGuard). Neither is an errno a connect
/// returns, so f-l7 counts them apart from a far leg that failed.
inline constexpr int32_t kOnwardRangeRefused = EPERM;
inline constexpr int32_t kOnwardRouteRefused = EXDEV;

/// `BrokerReply::error` for a transparent upstream's leg (`kProxy`) fwd
/// refused: a flow of the other family than the upstream's (a client's
/// address cannot connect to it); a route by which the proxy's replies
/// to the client would not come back (the proxy on the client's own
/// segment, or behind a port with no tc companion to catch them); the
/// leg's 4-tuple taken by another connection (the client reused its
/// source port to another destination the same proxy is handed). None
/// is an errno fwd's connect of a proxy leg returns, so f-l7 counts
/// them apart from a leg whose connect failed.
inline constexpr int32_t kProxyFamilyRefused = EAFNOSUPPORT;
inline constexpr int32_t kProxyRouteRefused = EXDEV;
inline constexpr int32_t kProxyTupleTaken = EADDRINUSE;

/// `BrokerReply::error` for a Gateway backend's leg (`kBackend`) fwd
/// refused: the endpoint is none the listener's routes name.
inline constexpr int32_t kBackendRefused = EPERM;

/// A reply: 0 or an errno, and what fwd did on the way.
struct BrokerReply {
  BrokerOp op = BrokerOp::kOnward;
  uint32_t id = 0;
  int32_t error = 0;
  uint8_t flags = 0;
};

inline constexpr size_t kBrokerRequestSize = 68;
inline constexpr size_t kBrokerReplySize = 16;

auto EncodeBrokerRequest(const BrokerRequest& req)
    -> std::array<uint8_t, kBrokerRequestSize>;
auto DecodeBrokerRequest(std::span<const uint8_t> bytes)
    -> std::optional<BrokerRequest>;
auto EncodeBrokerReply(const BrokerReply& reply)
    -> std::array<uint8_t, kBrokerReplySize>;
auto DecodeBrokerReply(std::span<const uint8_t> bytes)
    -> std::optional<BrokerReply>;

/// A far leg fwd opened: the socket, connecting, which the caller owns,
/// and whether a TIME_WAIT socket was destroyed on the way.
struct OpenedLeg {
  int fd = -1;
  bool tw_destroyed = false;
};

/// What f-l7 asks for. An interface so the relay is testable without
/// fwd.
class SocketBroker {
 public:
  SocketBroker() = default;
  SocketBroker(const SocketBroker&) = delete;
  SocketBroker(SocketBroker&&) = delete;
  auto operator=(const SocketBroker&) -> SocketBroker& = delete;
  auto operator=(SocketBroker&&) -> SocketBroker& = delete;
  virtual ~SocketBroker() = default;
  /// `BrokerOp::kOnward` for `flow`, or an errno.
  virtual auto Onward(const Tuple& flow) -> std::expected<OpenedLeg, int> = 0;
  /// `BrokerOp::kProxy`: `flow`'s leg to `up`, or an errno.
  virtual auto Proxy(const Tuple& flow, const ProxyAddr& up)
      -> std::expected<int, int> = 0;
  /// `BrokerOp::kBackend`: `flow`'s leg to the Gateway backend `to`, or
  /// an errno (ENOTSUP where the broker does not do them).
  virtual auto Backend(const Tuple& flow, const ProxyAddr& to)
      -> std::expected<int, int> {
    (void)flow;
    (void)to;
    return std::unexpected(ENOTSUP);
  }
};

/// The client over the pair fwd handed: one request at a time, each
/// waiting up to `kBrokerWaitMs` for its reply.
class FdBroker : public SocketBroker {
 public:
  static constexpr int kBrokerWaitMs = 1000;

  /// `fd` is borrowed; -1 makes every request fail with ENOTCONN.
  explicit FdBroker(int fd) : fd_(fd) {}
  auto Onward(const Tuple& flow) -> std::expected<OpenedLeg, int> override;
  auto Proxy(const Tuple& flow, const ProxyAddr& up)
      -> std::expected<int, int> override;
  auto Backend(const Tuple& flow, const ProxyAddr& to)
      -> std::expected<int, int> override;

 private:
  /// Sends `req` and waits for its reply, whose socket goes into
  /// `*leg`.
  auto Ask(const BrokerRequest& req, OpenedLeg* leg) -> int;

  std::mutex mu_;
  int fd_;
  uint32_t next_ = 1;
};

/// Receives one request on `sock` (fwd's end); nullopt when nothing
/// that is one came (end of stream, an error, a malformed record: the
/// errno, or 0 at the end, in `*error`).
auto RecvBrokerRequest(int sock, int* error) -> std::optional<BrokerRequest>;

/// Sends `reply` on `sock`, with `fd` when it is not -1.
auto SendBrokerReply(int sock, const BrokerReply& reply, int fd) -> bool;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_BROKER_H_
