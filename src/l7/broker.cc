/// @file broker.cc
/// @brief f-l7's requests to fwd for `proxy to` (f/l7/broker.h).

#include "f/l7/broker.h"

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>

namespace f::l7 {

namespace {

// Request: magic u32, op u8, family u8, upstream family u8, pad u8, id
// u32, saddr 16, daddr 16, sport u16, dport u16, upstream address 16,
// upstream port u16, pad u16.
constexpr size_t kOpAt = 4;
constexpr size_t kFamilyAt = 5;
constexpr size_t kUpFamilyAt = 6;
constexpr size_t kIdAt = 8;
constexpr size_t kSaddrAt = 12;
constexpr size_t kDaddrAt = 28;
constexpr size_t kSportAt = 44;
constexpr size_t kDportAt = 46;
constexpr size_t kUpAddrAt = 48;
constexpr size_t kUpPortAt = 64;
// Reply: magic u32, op u8, flags u8, pad 2, id u32, error i32.
constexpr size_t kFlagsAt = 5;
constexpr size_t kErrorAt = 12;

template <typename T>
void Put(std::span<uint8_t> out, size_t at, T v) {
  std::memcpy(out.data() + at, &v, sizeof(v));
}

template <typename T>
auto Get(std::span<const uint8_t> in, size_t at) -> T {
  T v{};
  std::memcpy(&v, in.data() + at, sizeof(v));
  return v;
}

auto OpOf(uint8_t v) -> std::optional<BrokerOp> {
  if (v == static_cast<uint8_t>(BrokerOp::kOnward)) {
    return BrokerOp::kOnward;
  }
  if (v == static_cast<uint8_t>(BrokerOp::kProxy)) {
    return BrokerOp::kProxy;
  }
  if (v == static_cast<uint8_t>(BrokerOp::kBackend)) {
    return BrokerOp::kBackend;
  }
  return std::nullopt;
}

}  // namespace

auto EncodeBrokerRequest(const BrokerRequest& req)
    -> std::array<uint8_t, kBrokerRequestSize> {
  std::array<uint8_t, kBrokerRequestSize> out{};
  Put(out, 0, kBrokerMagic);
  out[kOpAt] = static_cast<uint8_t>(req.op);
  out[kFamilyAt] = req.flow.family;
  Put(out, kIdAt, req.id);
  std::memcpy(out.data() + kSaddrAt, req.flow.saddr.data(), 16);
  std::memcpy(out.data() + kDaddrAt, req.flow.daddr.data(), 16);
  Put(out, kSportAt, req.flow.sport);
  Put(out, kDportAt, req.flow.dport);
  out[kUpFamilyAt] = req.upstream.family;
  std::memcpy(out.data() + kUpAddrAt, req.upstream.addr.data(), 16);
  Put(out, kUpPortAt, req.upstream.port);
  return out;
}

auto DecodeBrokerRequest(std::span<const uint8_t> bytes)
    -> std::optional<BrokerRequest> {
  if (bytes.size() != kBrokerRequestSize ||
      Get<uint32_t>(bytes, 0) != kBrokerMagic) {
    return std::nullopt;
  }
  auto op = OpOf(bytes[kOpAt]);
  uint8_t family = bytes[kFamilyAt];
  uint8_t up_family = bytes[kUpFamilyAt];
  if (!op || (family != kFamilyIpv4 && family != kFamilyIpv6)) {
    return std::nullopt;
  }
  // A proxy or backend request names an upstream (the backend's
  // endpoint) of a family; no other names one.
  bool proxy = *op == BrokerOp::kProxy || *op == BrokerOp::kBackend;
  if (proxy != (up_family == kFamilyIpv4 || up_family == kFamilyIpv6) ||
      (!proxy && up_family != 0)) {
    return std::nullopt;
  }
  BrokerRequest req;
  req.op = *op;
  req.id = Get<uint32_t>(bytes, kIdAt);
  req.flow.family = family;
  std::memcpy(req.flow.saddr.data(), bytes.data() + kSaddrAt, 16);
  std::memcpy(req.flow.daddr.data(), bytes.data() + kDaddrAt, 16);
  req.flow.sport = Get<uint16_t>(bytes, kSportAt);
  req.flow.dport = Get<uint16_t>(bytes, kDportAt);
  req.upstream.family = up_family;
  std::memcpy(req.upstream.addr.data(), bytes.data() + kUpAddrAt, 16);
  req.upstream.port = Get<uint16_t>(bytes, kUpPortAt);
  return req;
}

auto EncodeBrokerReply(const BrokerReply& reply)
    -> std::array<uint8_t, kBrokerReplySize> {
  std::array<uint8_t, kBrokerReplySize> out{};
  Put(out, 0, kBrokerMagic);
  out[kOpAt] = static_cast<uint8_t>(reply.op);
  out[kFlagsAt] = reply.flags;
  Put(out, kIdAt, reply.id);
  Put(out, kErrorAt, reply.error);
  return out;
}

auto DecodeBrokerReply(std::span<const uint8_t> bytes)
    -> std::optional<BrokerReply> {
  if (bytes.size() != kBrokerReplySize ||
      Get<uint32_t>(bytes, 0) != kBrokerMagic) {
    return std::nullopt;
  }
  auto op = OpOf(bytes[kOpAt]);
  if (!op) {
    return std::nullopt;
  }
  BrokerReply r;
  r.op = *op;
  r.id = Get<uint32_t>(bytes, kIdAt);
  r.error = Get<int32_t>(bytes, kErrorAt);
  r.flags = bytes[kFlagsAt];
  return r;
}

auto FdBroker::Ask(const BrokerRequest& request, OpenedLeg* leg) -> int {
  std::lock_guard lock(mu_);
  if (fd_ < 0) {
    return ENOTCONN;
  }
  BrokerRequest req = request;
  req.id = next_++;
  auto bytes = EncodeBrokerRequest(req);
  if (::send(fd_, bytes.data(), bytes.size(), MSG_NOSIGNAL) !=
      static_cast<ssize_t>(bytes.size())) {
    return errno != 0 ? errno : EIO;
  }
  // A reply that is not this request's (one whose request timed out
  // before) is read and thrown away, its descriptor closed.
  for (;;) {
    pollfd pfd{.fd = fd_, .events = POLLIN, .revents = 0};
    int ready = ::poll(&pfd, 1, kBrokerWaitMs);
    if (ready <= 0) {
      return ready == 0 ? ETIMEDOUT : errno;
    }
    std::array<uint8_t, kBrokerReplySize> buf{};
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> ctl{};
    iovec iov{.iov_base = buf.data(), .iov_len = buf.size()};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctl.data();
    msg.msg_controllen = ctl.size();
    ssize_t n = ::recvmsg(fd_, &msg, MSG_CMSG_CLOEXEC);
    if (n <= 0) {
      return n == 0 ? ENOTCONN : errno;
    }
    int got = -1;
    for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr;
         c = CMSG_NXTHDR(&msg, c)) {
      if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
          c->cmsg_len == CMSG_LEN(sizeof(int))) {
        std::memcpy(&got, CMSG_DATA(c), sizeof(int));
      }
    }
    auto reply = DecodeBrokerReply(
        std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)));
    if (!reply || reply->id != req.id) {
      if (got >= 0) {
        ::close(got);
      }
      if (!reply) {
        return EPROTO;
      }
      continue;
    }
    if (reply->error != 0) {
      if (got >= 0) {
        ::close(got);
      }
      return reply->error;
    }
    if (got < 0) {
      return EPROTO;
    }
    leg->fd = got;
    leg->tw_destroyed = (reply->flags & kBrokerTwDestroyed) != 0;
    return 0;
  }
}

auto FdBroker::Onward(const Tuple& flow) -> std::expected<OpenedLeg, int> {
  OpenedLeg leg;
  int err = Ask({.op = BrokerOp::kOnward, .flow = flow}, &leg);
  if (err != 0) {
    return std::unexpected(err);
  }
  return leg;
}

auto FdBroker::Proxy(const Tuple& flow, const ProxyAddr& up)
    -> std::expected<int, int> {
  OpenedLeg leg;
  int err = Ask({.op = BrokerOp::kProxy, .flow = flow, .upstream = up}, &leg);
  if (err != 0) {
    return std::unexpected(err);
  }
  return leg.fd;
}

auto FdBroker::Backend(const Tuple& flow, const ProxyAddr& to)
    -> std::expected<int, int> {
  OpenedLeg leg;
  int err =
      Ask({.op = BrokerOp::kBackend, .flow = flow, .upstream = to}, &leg);
  if (err != 0) {
    return std::unexpected(err);
  }
  return leg.fd;
}

auto RecvBrokerRequest(int sock, int* error) -> std::optional<BrokerRequest> {
  std::array<uint8_t, kBrokerRequestSize + 1> buf{};
  ssize_t n = ::recv(sock, buf.data(), buf.size(), 0);
  if (n <= 0) {
    *error = n == 0 ? 0 : errno;
    return std::nullopt;
  }
  auto req = DecodeBrokerRequest(
      std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)));
  if (!req) {
    *error = EPROTO;
  }
  return req;
}

auto SendBrokerReply(int sock, const BrokerReply& reply, int fd) -> bool {
  auto bytes = EncodeBrokerReply(reply);
  iovec iov{.iov_base = bytes.data(), .iov_len = bytes.size()};
  msghdr msg{};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> ctl{};
  if (fd >= 0) {
    msg.msg_control = ctl.data();
    msg.msg_controllen = ctl.size();
    cmsghdr* c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(c), &fd, sizeof(int));
  }
  return ::sendmsg(sock, &msg, MSG_NOSIGNAL) ==
         static_cast<ssize_t>(bytes.size());
}

}  // namespace f::l7
