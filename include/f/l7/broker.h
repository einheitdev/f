/// @file broker.h
/// @brief What f-l7 asks fwd for at run time, for `proxy to`
/// (LAYER7_REDESIGN.md § 12 and § 10): the two things a terminated
/// flow needs a capability for.
///
/// f-l7 runs with no capability. For a flow it terminated and its rules
/// allow, it connects onward to the original destination from the
/// client's own address, which takes a socket with `IP_TRANSPARENT`
/// (`CAP_NET_ADMIN` or `CAP_NET_RAW` to set) and the mark f-l7's
/// sockets carry (`SO_MARK`, `CAP_NET_ADMIN`). And where that connect
/// fails with EADDRNOTAVAIL (an earlier upstream leg on the same
/// 4-tuple in TIME_WAIT, with a server that sends no TCP timestamps),
/// the TIME_WAIT socket is destroyed (`SOCK_DESTROY`, `CAP_NET_ADMIN`)
/// and the connect tried again, as `prototypes/l7-timewait/` measured.
/// So fwd makes the socket and destroys the TIME_WAIT one, on request,
/// over a `SOCK_SEQPACKET` pair it hands f-l7 (`kFdBroker`), and only
/// for a tuple whose conntrack entry is TERMINATE: a compromised f-l7
/// can bind no address but a terminated flow's client's.
///
/// A request and a reply are fixed records in host order; a reply to a
/// socket request carries the socket by `SCM_RIGHTS`.
#ifndef INCLUDE_F_L7_BROKER_H_
#define INCLUDE_F_L7_BROKER_H_

#include <array>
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
  /// A TCP socket of the flow's family, `IP_TRANSPARENT`, f-l7's mark,
  /// non-blocking, bound to the flow's source (the client's address
  /// and port), not connected.
  kTransparent = 1,
  /// Destroy the TIME_WAIT socket on the flow's 4-tuple, local end the
  /// flow's source: 0 when one was, ENOENT when none was in TIME_WAIT.
  kDestroy = 2,
};

/// A request: the op and the flow (`saddr`:`sport` the client,
/// `daddr`:`dport` the destination it asked for).
struct BrokerRequest {
  BrokerOp op = BrokerOp::kTransparent;
  uint32_t id = 0;
  Tuple flow;
};

/// A reply: 0 or an errno.
struct BrokerReply {
  BrokerOp op = BrokerOp::kTransparent;
  uint32_t id = 0;
  int32_t error = 0;
};

inline constexpr size_t kBrokerRequestSize = 48;
inline constexpr size_t kBrokerReplySize = 16;

auto EncodeBrokerRequest(const BrokerRequest& req)
    -> std::array<uint8_t, kBrokerRequestSize>;
auto DecodeBrokerRequest(std::span<const uint8_t> bytes)
    -> std::optional<BrokerRequest>;
auto EncodeBrokerReply(const BrokerReply& reply)
    -> std::array<uint8_t, kBrokerReplySize>;
auto DecodeBrokerReply(std::span<const uint8_t> bytes)
    -> std::optional<BrokerReply>;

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
  /// A socket for the onward leg of `flow` (`BrokerOp::kTransparent`),
  /// which the caller owns, or an errno.
  virtual auto Transparent(const Tuple& flow) -> std::expected<int, int> = 0;
  /// `BrokerOp::kDestroy`: 0, or an errno (ENOENT: no TIME_WAIT
  /// socket held the tuple).
  virtual auto DestroyTimeWait(const Tuple& flow) -> int = 0;
};

/// The client over the pair fwd handed: one request at a time, each
/// waiting up to `kBrokerWaitMs` for its reply.
class FdBroker : public SocketBroker {
 public:
  static constexpr int kBrokerWaitMs = 1000;

  /// `fd` is borrowed; -1 makes every request fail with ENOTCONN.
  explicit FdBroker(int fd) : fd_(fd) {}
  auto Transparent(const Tuple& flow) -> std::expected<int, int> override;
  auto DestroyTimeWait(const Tuple& flow) -> int override;

 private:
  /// Sends `req` and waits for its reply; the descriptor that came
  /// with it into `*fd` when `fd` is given.
  auto Ask(BrokerOp op, const Tuple& flow, int* fd) -> int;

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
