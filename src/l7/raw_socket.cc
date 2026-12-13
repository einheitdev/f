/// @file raw_socket.cc
/// @brief f-l7's raw sockets (raw_socket.h).

#include "f/l7/raw_socket.h"

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <format>

namespace f::l7 {

namespace {

constexpr uint8_t kVersionShift = 4;
constexpr size_t kIpv4Min = 20;
constexpr size_t kIpv6Len = 40;
constexpr size_t kIpv4Src = 12;
constexpr size_t kIpv4Dst = 16;
constexpr size_t kIpv6Src = 8;
constexpr size_t kIpv6Dst = 24;
constexpr size_t kIpv4AddrBytes = 4;
constexpr size_t kIpv6AddrBytes = 16;
constexpr uint8_t kVersion4 = 4;
constexpr uint8_t kVersion6 = 6;

auto SetMark(int fd, uint32_t mark) -> int {
  if (::setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) != 0) {
    return errno;
  }
  return 0;
}

}  // namespace

auto MakeRawSockets(uint32_t mark)
    -> std::expected<std::pair<int, int>, std::string> {
  int fd4 = ::socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
  if (fd4 < 0) {
    return std::unexpected(
        std::format("IPv4 raw socket: {}", std::strerror(errno)));
  }
  if (int err = SetMark(fd4, mark)) {
    ::close(fd4);
    return std::unexpected(
        std::format("SO_MARK on the IPv4 raw socket: {}", std::strerror(err)));
  }
  int fd6 = ::socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
  if (fd6 >= 0) {
    int one = 1;
    if (int err = SetMark(fd6, mark)) {
      ::close(fd4);
      ::close(fd6);
      return std::unexpected(std::format("SO_MARK on the IPv6 raw socket: {}",
                                         std::strerror(err)));
    }
    // A source the box does not own, in IPV6_PKTINFO (a routed client's
    // address): what ipv6_can_nonlocal_bind asks for.
    ::setsockopt(fd6, IPPROTO_IPV6, IPV6_FREEBIND, &one, sizeof(one));
  }
  return std::pair{fd4, fd6};
}

auto RawSender::Send(std::span<const uint8_t> packet, uint32_t ifindex)
    -> bool {
  if (packet.empty()) {
    return false;
  }
  uint8_t version = packet[0] >> kVersionShift;
  msghdr msg{};
  // sendmsg takes a mutable iovec for a buffer it only reads.
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
  iovec iov{.iov_base = const_cast<uint8_t*>(packet.data()),
            .iov_len = packet.size()};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  std::array<char, CMSG_SPACE(sizeof(in6_pktinfo))> control{};
  int fd = -1;
  sockaddr_in to4{};
  sockaddr_in6 to6{};
  bool v6_source = false;
  if (version == kVersion4 && packet.size() >= kIpv4Min) {
    fd = fd4_;
    to4.sin_family = AF_INET;
    std::memcpy(&to4.sin_addr, packet.data() + kIpv4Dst, kIpv4AddrBytes);
    msg.msg_name = &to4;
    msg.msg_namelen = sizeof(to4);
    msg.msg_control = control.data();
    msg.msg_controllen = CMSG_SPACE(sizeof(in_pktinfo));
    cmsghdr* cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = IPPROTO_IP;
    cm->cmsg_type = IP_PKTINFO;
    cm->cmsg_len = CMSG_LEN(sizeof(in_pktinfo));
    in_pktinfo pi{};
    pi.ipi_ifindex = static_cast<int>(ifindex);
    // The route lookup's source: the packet's own, which an
    // IP_HDRINCL socket may name without owning it.
    std::memcpy(&pi.ipi_spec_dst, packet.data() + kIpv4Src, kIpv4AddrBytes);
    std::memcpy(CMSG_DATA(cm), &pi, sizeof(pi));
  } else if (version == kVersion6 && packet.size() >= kIpv6Len) {
    fd = fd6_;
    to6.sin6_family = AF_INET6;
    std::memcpy(&to6.sin6_addr, packet.data() + kIpv6Dst, kIpv6AddrBytes);
    msg.msg_name = &to6;
    msg.msg_namelen = sizeof(to6);
    msg.msg_control = control.data();
    msg.msg_controllen = CMSG_SPACE(sizeof(in6_pktinfo));
    cmsghdr* cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = IPPROTO_IPV6;
    cm->cmsg_type = IPV6_PKTINFO;
    cm->cmsg_len = CMSG_LEN(sizeof(in6_pktinfo));
    in6_pktinfo pi{};
    pi.ipi6_ifindex = ifindex;
    v6_source = !v6_no_source_.load(std::memory_order_relaxed);
    if (v6_source) {
      std::memcpy(&pi.ipi6_addr, packet.data() + kIpv6Src, kIpv6AddrBytes);
    }
    std::memcpy(CMSG_DATA(cm), &pi, sizeof(pi));
  }
  if (fd < 0) {
    last_error_.store(EAFNOSUPPORT, std::memory_order_relaxed);
    return false;
  }
  ssize_t w = ::sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
  if (w < 0 && v6_source && errno == EINVAL) {
    // A kernel that will not take the source: the interface alone.
    v6_no_source_.store(true, std::memory_order_relaxed);
    in6_pktinfo pi{};
    pi.ipi6_ifindex = ifindex;
    std::memcpy(CMSG_DATA(CMSG_FIRSTHDR(&msg)), &pi, sizeof(pi));
    w = ::sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
  }
  if (w != static_cast<ssize_t>(packet.size())) {
    last_error_.store(w < 0 ? errno : EMSGSIZE, std::memory_order_relaxed);
    return false;
  }
  return true;
}

}  // namespace f::l7
