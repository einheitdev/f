/// @file raw_socket.cc
/// @brief f-l7's raw sockets (raw_socket.h).

#include "f/l7/raw_socket.h"

#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <format>
#include <vector>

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
constexpr size_t kMacBytes = 6;
constexpr size_t kEtherHeader = 14;
constexpr size_t kEtherTypeAt = 12;
constexpr unsigned kTypeShift = 8;
constexpr unsigned kTypeLow = 0xFF;
// The largest frame f-l7 builds: a segment of at most 64 KiB, as any
// buffer the segment builder fills, and the Ethernet header.
constexpr size_t kFrameMax = kEtherHeader + 0xFFFF;

constexpr size_t kIpv4Ttl = 8;
constexpr size_t kIpv4Check = 10;
constexpr size_t kIpv6HopLimit = 7;
constexpr uint8_t kIhlMask = 0x0F;
constexpr size_t kIhlUnit = 4;
constexpr uint8_t kHopCountMax = 0xFF;
constexpr unsigned kWordShift = 16;
constexpr uint32_t kWordMask = 0xFFFF;

// The checksum of the IPv4 header `header`, its own field read as 0.
auto Ipv4HeaderSum(std::span<const uint8_t> header) -> uint16_t {
  uint32_t sum = 0;
  for (size_t i = 0; i + 1 < header.size(); i += 2) {
    if (i == kIpv4Check) {
      continue;
    }
    sum += (static_cast<uint32_t>(header[i]) << kTypeShift) | header[i + 1];
  }
  while ((sum >> kWordShift) != 0) {
    sum = (sum & kWordMask) + (sum >> kWordShift);
  }
  return static_cast<uint16_t>(~sum & kWordMask);
}

// Raises the TTL or hop limit of the packet `ip` by one (the IPv4
// header's checksum made again), for the kernel's forwarding to take
// off again. False where it is at its largest already.
auto OneHopBack(std::span<uint8_t> ip) -> bool {
  uint8_t version = ip[0] >> kVersionShift;
  if (version == kVersion6) {
    if (ip[kIpv6HopLimit] == kHopCountMax) {
      return false;
    }
    ++ip[kIpv6HopLimit];
    return true;
  }
  size_t ihl = (ip[0] & kIhlMask) * kIhlUnit;
  if (ip[kIpv4Ttl] == kHopCountMax || ihl < kIpv4Min || ihl > ip.size()) {
    return false;
  }
  ++ip[kIpv4Ttl];
  uint16_t check = Ipv4HeaderSum(ip.first(ihl));
  ip[kIpv4Check] = static_cast<uint8_t>(check >> kTypeShift);
  ip[kIpv4Check + 1] = static_cast<uint8_t>(check & kTypeLow);
  return true;
}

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

auto MakeLinkSocket(uint32_t mark) -> std::expected<int, std::string> {
  // Protocol 0: no packet type is registered for it, so the socket is
  // handed nothing the box receives; it only sends.
  int fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return std::unexpected(
        std::format("packet socket: {}", std::strerror(errno)));
  }
  if (int err = SetMark(fd, mark)) {
    ::close(fd);
    return std::unexpected(
        std::format("SO_MARK on the packet socket: {}", std::strerror(err)));
  }
  return fd;
}

auto BuildFrame(std::span<const uint8_t> packet, const LinkHop& hop,
                std::span<uint8_t> out) -> std::span<const uint8_t> {
  if (packet.empty() || packet.size() + kEtherHeader > out.size()) {
    return {};
  }
  uint16_t type = 0;
  uint8_t version = packet[0] >> kVersionShift;
  if (version == kVersion4 && packet.size() >= kIpv4Min) {
    type = ETH_P_IP;
  } else if (version == kVersion6 && packet.size() >= kIpv6Len) {
    type = ETH_P_IPV6;
  } else {
    return {};
  }
  std::memcpy(out.data(), hop.dmac.data(), kMacBytes);
  std::memcpy(out.data() + kMacBytes, hop.smac.data(), kMacBytes);
  out[kEtherTypeAt] = static_cast<uint8_t>(type >> kTypeShift);
  out[kEtherTypeAt + 1] = static_cast<uint8_t>(type & kTypeLow);
  std::memcpy(out.data() + kEtherHeader, packet.data(), packet.size());
  // f-l7 builds what forwarding sends on, its TTL one less; a frame that
  // enters the port is forwarded by the kernel, which takes the one off.
  if (hop.ingress &&
      !OneHopBack(out.subspan(kEtherHeader, packet.size()))) {
    return {};
  }
  return out.first(kEtherHeader + packet.size());
}

auto HopGivenBack(std::span<const uint8_t> packet, std::span<uint8_t> out)
    -> std::span<const uint8_t> {
  if (packet.empty() || packet.size() > out.size()) {
    return {};
  }
  uint8_t version = packet[0] >> kVersionShift;
  if ((version != kVersion4 || packet.size() < kIpv4Min) &&
      (version != kVersion6 || packet.size() < kIpv6Len)) {
    return {};
  }
  std::ranges::copy(packet, out.begin());
  auto own = out.first(packet.size());
  if (!OneHopBack(own)) {
    return {};
  }
  return own;
}

auto RawSender::Send(std::span<const uint8_t> packet, const Hop& hop)
    -> SendResult {
  if (hop.local) {
    // The box's own flow: built one hop down, as forwarding would have
    // taken it, and nothing forwards it. One buffer a thread, as for a
    // frame.
    thread_local std::vector<uint8_t> back(kFrameMax);
    packet = HopGivenBack(packet, back);
    if (packet.empty()) {
      return SendResult::kFailed;
    }
  }
  if (hop.link && link_ >= 0 && SendLink(packet, *hop.link)) {
    return SendResult::kLink;
  }
  return SendRoute(packet, hop.ifindex) ? SendResult::kRoute
                                        : SendResult::kFailed;
}

auto RawSender::SendLink(std::span<const uint8_t> packet, const LinkHop& hop)
    -> bool {
  // One buffer a thread: workers send at once, and a frame is too big
  // for the stack.
  thread_local std::vector<uint8_t> buf(kFrameMax);
  auto frame = BuildFrame(packet, hop, buf);
  if (frame.empty()) {
    return false;
  }
  sockaddr_ll to{};
  to.sll_family = AF_PACKET;
  // In network order, as the frame carries it.
  std::memcpy(&to.sll_protocol, frame.data() + kEtherTypeAt,
              sizeof(to.sll_protocol));
  to.sll_ifindex = static_cast<int>(hop.ifindex);
  to.sll_halen = kMacBytes;
  std::memcpy(&to.sll_addr[0], hop.dmac.data(), kMacBytes);
  // sendto(2) takes the generic address.
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  const auto* addr = reinterpret_cast<const sockaddr*>(&to);
  ssize_t w = ::sendto(link_, frame.data(), frame.size(),
                       MSG_DONTWAIT | MSG_NOSIGNAL, addr, sizeof(to));
  if (w != static_cast<ssize_t>(frame.size())) {
    last_error_.store(w < 0 ? errno : EMSGSIZE, std::memory_order_relaxed);
    return false;
  }
  return true;
}

auto RawSender::SendRoute(std::span<const uint8_t> packet, uint32_t ifindex)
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
