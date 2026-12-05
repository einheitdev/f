/// @file dataplane.cc
/// @brief rtnetlink and setns(2) for f-cni.

#include "f/cni/dataplane.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <net/if.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>
#include <vector>

namespace f::cni {
namespace {

/// One netlink request, built in place.
class NlMsg {
 public:
  NlMsg(uint16_t type, uint16_t flags) : buf_(NLMSG_HDRLEN, 0) {
    Hdr()->nlmsg_type = type;
    Hdr()->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    Hdr()->nlmsg_len = NLMSG_HDRLEN;
  }

  auto Hdr() -> nlmsghdr* { return reinterpret_cast<nlmsghdr*>(buf_.data()); }

  /// Append a fixed header (ifinfomsg, rtmsg, ...).
  template <typename T>
  auto Put(const T& v) -> void {
    Append(&v, sizeof(v));
  }

  auto Attr(uint16_t type, const void* data, size_t len) -> void {
    rtattr rta{};
    rta.rta_type = type;
    rta.rta_len = static_cast<uint16_t>(RTA_LENGTH(len));
    Append(&rta, sizeof(rta), false);
    Append(data, len);
  }

  auto AttrStr(uint16_t type, const std::string& s) -> void {
    Attr(type, s.c_str(), s.size() + 1);
  }

  template <typename T>
  auto AttrVal(uint16_t type, T v) -> void {
    Attr(type, &v, sizeof(v));
  }

  /// Open a nested attribute; EndNest with what this returns.
  auto Nest(uint16_t type) -> size_t {
    const size_t at = buf_.size();
    rtattr rta{};
    rta.rta_type = type;
    Append(&rta, sizeof(rta));
    return at;
  }

  auto EndNest(size_t at) -> void {
    auto* rta = reinterpret_cast<rtattr*>(buf_.data() + at);
    rta->rta_len = static_cast<uint16_t>(buf_.size() - at);
  }

  auto Data() -> std::vector<uint8_t>& { return buf_; }

 private:
  auto Append(const void* data, size_t len, bool align = true) -> void {
    const auto* p = static_cast<const uint8_t*>(data);
    buf_.insert(buf_.end(), p, p + len);
    if (align) buf_.resize(NLMSG_ALIGN(buf_.size()), 0);
    Hdr()->nlmsg_len = static_cast<uint32_t>(buf_.size());
  }

  std::vector<uint8_t> buf_;
};

/// An rtnetlink socket in the namespace current when it was made.
class Rtnl {
 public:
  Rtnl() : fd_(::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)) {
    if (fd_ >= 0) {
      sockaddr_nl local{};
      local.nl_family = AF_NETLINK;
      ::bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local));
    }
  }
  ~Rtnl() {
    if (fd_ >= 0) ::close(fd_);
  }
  Rtnl(const Rtnl&) = delete;
  auto operator=(const Rtnl&) -> Rtnl& = delete;

  /// Send and wait for the kernel's ack: 0, or a negative errno.
  auto Ack(NlMsg& msg) -> int {
    if (fd_ < 0) return -errno;
    msg.Hdr()->nlmsg_seq = ++seq_;
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    auto& data = msg.Data();
    if (::sendto(fd_, data.data(), data.size(), 0,
                 reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) < 0) {
      return -errno;
    }
    std::array<uint8_t, 8192> buf{};
    for (;;) {
      const ssize_t n = ::recv(fd_, buf.data(), buf.size(), 0);
      if (n < 0) {
        if (errno == EINTR) continue;
        return -errno;
      }
      int len = static_cast<int>(n);
      for (auto* h = reinterpret_cast<nlmsghdr*>(buf.data()); NLMSG_OK(h, len);
           h = NLMSG_NEXT(h, len)) {
        if (h->nlmsg_seq != seq_ || h->nlmsg_type != NLMSG_ERROR) continue;
        const auto* err = static_cast<const nlmsgerr*>(NLMSG_DATA(h));
        return err->error;
      }
    }
  }

 private:
  int fd_;
  uint32_t seq_ = 0;
};

auto Errno(int neg) -> std::string { return std::strerror(-neg); }

/// Enter a network namespace for the life of the object.
class NetnsGuard {
 public:
  explicit NetnsGuard(const std::string& path)
      : self_(::open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC)) {
    const int target = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (self_ < 0 || target < 0) {
      error_ = std::format("cannot open {}: {}", path, std::strerror(errno));
      if (target >= 0) ::close(target);
      return;
    }
    if (::setns(target, CLONE_NEWNET) != 0) {
      error_ = std::format("setns {}: {}", path, std::strerror(errno));
    } else {
      entered_ = true;
    }
    ::close(target);
  }
  ~NetnsGuard() {
    // Back to the node's namespace whatever happened inside. A plugin
    // that stayed in the pod's would make its next routes there.
    if (entered_) ::setns(self_, CLONE_NEWNET);
    if (self_ >= 0) ::close(self_);
  }
  NetnsGuard(const NetnsGuard&) = delete;
  auto operator=(const NetnsGuard&) -> NetnsGuard& = delete;
  auto error() const -> const std::string& { return error_; }
  auto ok() const -> bool { return entered_; }

 private:
  int self_;
  bool entered_ = false;
  std::string error_;
};

auto MacOf(const std::string& ifname) -> std::optional<MacText> {
  const int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (s < 0) return std::nullopt;
  ifreq ifr{};
  std::strncpy(ifr.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
  const int rc = ::ioctl(s, SIOCGIFHWADDR, &ifr);
  ::close(s);
  if (rc != 0) return std::nullopt;
  const auto* m = reinterpret_cast<const uint8_t*>(ifr.ifr_hwaddr.sa_data);
  return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1],
                     m[2], m[3], m[4], m[5]);
}

auto ParseMacBytes(const MacText& text)
    -> std::optional<std::array<uint8_t, 6>> {
  std::array<uint8_t, 6> out{};
  unsigned v[6];
  if (std::sscanf(text.c_str(), "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2],
                  &v[3], &v[4], &v[5]) != 6) {
    return std::nullopt;
  }
  for (int i = 0; i < 6; ++i) out[i] = static_cast<uint8_t>(v[i]);
  return out;
}

auto SetUp(Rtnl& nl, int ifindex) -> int {
  NlMsg msg(RTM_NEWLINK, 0);
  ifinfomsg ifi{};
  ifi.ifi_family = AF_UNSPEC;
  ifi.ifi_index = ifindex;
  ifi.ifi_flags = IFF_UP;
  ifi.ifi_change = IFF_UP;
  msg.Put(ifi);
  return nl.Ack(msg);
}

auto AddRoute(Rtnl& nl, Ipv4 dst, int dst_len, Ipv4 gateway, int oif,
              uint8_t scope, bool replace) -> int {
  NlMsg msg(RTM_NEWROUTE,
            NLM_F_CREATE | (replace ? NLM_F_REPLACE : NLM_F_EXCL));
  rtmsg rt{};
  rt.rtm_family = AF_INET;
  rt.rtm_dst_len = static_cast<uint8_t>(dst_len);
  rt.rtm_table = RT_TABLE_MAIN;
  rt.rtm_protocol = RTPROT_STATIC;
  rt.rtm_scope = scope;
  rt.rtm_type = RTN_UNICAST;
  msg.Put(rt);
  if (dst_len > 0) msg.AttrVal<uint32_t>(RTA_DST, htonl(dst));
  if (gateway != 0) msg.AttrVal<uint32_t>(RTA_GATEWAY, htonl(gateway));
  msg.AttrVal<uint32_t>(RTA_OIF, static_cast<uint32_t>(oif));
  return nl.Ack(msg);
}

auto AddRoute6(Rtnl& nl, const Ipv6& dst, int dst_len,
               const std::optional<Ipv6>& gateway, int oif) -> int {
  NlMsg msg(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE);
  rtmsg rt{};
  rt.rtm_family = AF_INET6;
  rt.rtm_dst_len = static_cast<uint8_t>(dst_len);
  rt.rtm_table = RT_TABLE_MAIN;
  rt.rtm_protocol = RTPROT_STATIC;
  rt.rtm_scope = RT_SCOPE_UNIVERSE;
  rt.rtm_type = RTN_UNICAST;
  msg.Put(rt);
  if (dst_len > 0) msg.Attr(RTA_DST, dst.data(), dst.size());
  if (gateway) msg.Attr(RTA_GATEWAY, gateway->data(), gateway->size());
  msg.AttrVal<uint32_t>(RTA_OIF, static_cast<uint32_t>(oif));
  return nl.Ack(msg);
}

/// A permanent neighbour entry: `dst` (4 or 16 bytes) is `mac` on
/// `ifindex`, and nothing is ever solicited for it.
auto AddPermanentNeigh(Rtnl& nl, uint8_t family, const void* dst,
                       size_t dst_len, int ifindex,
                       const std::array<uint8_t, 6>& mac) -> int {
  NlMsg msg(RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE);
  ndmsg nd{};
  nd.ndm_family = family;
  nd.ndm_ifindex = ifindex;
  nd.ndm_state = NUD_PERMANENT;
  nd.ndm_type = RTN_UNICAST;
  msg.Put(nd);
  msg.Attr(NDA_DST, dst, dst_len);
  msg.Attr(NDA_LLADDR, mac.data(), mac.size());
  return nl.Ack(msg);
}

/// IPv6 on `ifname`, in the namespace this thread is in. A container's
/// interfaces can be made with it disabled; an address or route on one
/// is refused until it is not.
auto EnableIpv6(const std::string& ifname) -> std::expected<void, std::string> {
  const auto path =
      std::format("/proc/sys/net/ipv6/conf/{}/disable_ipv6", ifname);
  std::ofstream out(path);
  if (!out) {
    return std::unexpected(std::format(
        "cannot enable IPv6 on {} ({}): is IPv6 disabled on this node?",
        ifname, path));
  }
  out << "0\n";
  out.flush();
  if (!out) return std::unexpected(std::format("cannot write {}", path));
  return {};
}

/// The pod side's IPv6, inside its namespace: the address as a /128
/// without duplicate-address detection, the gateway as a link route,
/// the default via it, and the gateway's permanent neighbour entry.
auto ConfigurePod6(Rtnl& nl, const std::string& ifname, int idx,
                   const PodAddressing& a,
                   const std::array<uint8_t, 6>& host_mac)
    -> std::expected<void, std::string> {
  if (auto en = EnableIpv6(ifname); !en) {
    return en;
  }
  {
    NlMsg msg(RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE);
    ifaddrmsg ifa{};
    ifa.ifa_family = AF_INET6;
    ifa.ifa_prefixlen = 128;
    ifa.ifa_scope = RT_SCOPE_UNIVERSE;
    ifa.ifa_flags = IFA_F_NODAD;
    ifa.ifa_index = static_cast<uint32_t>(idx);
    msg.Put(ifa);
    msg.Attr(IFA_ADDRESS, a.address6->data(), a.address6->size());
    msg.AttrVal<uint32_t>(IFA_FLAGS, IFA_F_NODAD);
    if (int rc = nl.Ack(msg); rc != 0) {
      return std::unexpected(std::format("add {}/128 to {}: {}",
                                         FormatIpv6(*a.address6), ifname,
                                         Errno(rc)));
    }
  }
  if (int rc = AddRoute6(nl, a.gateway6, 128, std::nullopt, idx); rc != 0) {
    return std::unexpected(std::format("route {} dev {}: {}",
                                       FormatIpv6(a.gateway6), ifname,
                                       Errno(rc)));
  }
  if (int rc = AddRoute6(nl, Ipv6{}, 0, a.gateway6, idx); rc != 0) {
    return std::unexpected(std::format("default via {} dev {}: {}",
                                       FormatIpv6(a.gateway6), ifname,
                                       Errno(rc)));
  }
  if (int rc = AddPermanentNeigh(nl, AF_INET6, a.gateway6.data(),
                                 a.gateway6.size(), idx, host_mac);
      rc != 0) {
    return std::unexpected(std::format("neighbour {} on {}: {}",
                                       FormatIpv6(a.gateway6), ifname,
                                       Errno(rc)));
  }
  return {};
}

/// 32 hex digits, as /proc/net/if_inet6 and ipv6_route print an
/// address; nullopt for anything else.
auto ParseHex6(const std::string& hex) -> std::optional<Ipv6> {
  if (hex.size() != 32) return std::nullopt;
  Ipv6 out{};
  for (size_t i = 0; i < 16; ++i) {
    unsigned v = 0;
    if (std::sscanf(hex.c_str() + (i * 2), "%2x", &v) != 1) {
      return std::nullopt;
    }
    out[i] = static_cast<uint8_t>(v);
  }
  return out;
}

class LinuxDataplane : public Dataplane {
 public:
  auto NetnsExists(const std::string& netns) -> bool override {
    const int fd = ::open(netns.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ::close(fd);
    return true;
  }

  auto LinkExists(const std::string& ifname) -> bool override {
    return ::if_nametoindex(ifname.c_str()) != 0;
  }

  auto CreateVeth(const VethSpec& spec)
      -> std::expected<MacText, std::string> override {
    const int ns = ::open(spec.netns.c_str(), O_RDONLY | O_CLOEXEC);
    if (ns < 0) {
      return std::unexpected(
          std::format("cannot open {}: {}", spec.netns, std::strerror(errno)));
    }
    Rtnl nl;
    NlMsg msg(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL);
    ifinfomsg ifi{};
    ifi.ifi_family = AF_UNSPEC;
    msg.Put(ifi);
    msg.AttrStr(IFLA_IFNAME, spec.host_ifname);
    msg.AttrVal<uint32_t>(IFLA_MTU, static_cast<uint32_t>(spec.mtu));
    const size_t linkinfo = msg.Nest(IFLA_LINKINFO);
    msg.AttrStr(IFLA_INFO_KIND, "veth");
    const size_t data = msg.Nest(IFLA_INFO_DATA);
    const size_t peer = msg.Nest(VETH_INFO_PEER);
    ifinfomsg peer_ifi{};
    peer_ifi.ifi_family = AF_UNSPEC;
    msg.Put(peer_ifi);
    msg.AttrStr(IFLA_IFNAME, spec.pod_ifname);
    msg.AttrVal<uint32_t>(IFLA_MTU, static_cast<uint32_t>(spec.mtu));
    msg.AttrVal<uint32_t>(IFLA_NET_NS_FD, static_cast<uint32_t>(ns));
    msg.EndNest(peer);
    msg.EndNest(data);
    msg.EndNest(linkinfo);
    const int rc = nl.Ack(msg);
    ::close(ns);
    if (rc != 0) {
      return std::unexpected(std::format("create veth {} <-> {}: {}",
                                         spec.host_ifname, spec.pod_ifname,
                                         Errno(rc)));
    }
    const int ifindex =
        static_cast<int>(::if_nametoindex(spec.host_ifname.c_str()));
    if (ifindex == 0) {
      return std::unexpected(
          std::format("{} vanished after it was created", spec.host_ifname));
    }
    if (int up = SetUp(nl, ifindex); up != 0) {
      return std::unexpected(
          std::format("set {} up: {}", spec.host_ifname, Errno(up)));
    }
    auto mac = MacOf(spec.host_ifname);
    if (!mac) {
      return std::unexpected(
          std::format("cannot read the MAC of {}", spec.host_ifname));
    }
    return *mac;
  }

  auto ConfigurePod(const std::string& netns, const std::string& ifname,
                    const PodAddressing& a)
      -> std::expected<MacText, std::string> override {
    const auto host_mac = ParseMacBytes(a.host_mac);
    if (!host_mac) {
      return std::unexpected(std::format("{} is not a MAC", a.host_mac));
    }
    NetnsGuard in(netns);
    if (!in.ok()) return std::unexpected(in.error());
    // A socket made inside the namespace talks to the namespace.
    Rtnl nl;
    const int lo = static_cast<int>(::if_nametoindex("lo"));
    if (lo != 0) {
      if (int rc = SetUp(nl, lo); rc != 0) {
        return std::unexpected(std::format("set lo up: {}", Errno(rc)));
      }
    }
    const int idx = static_cast<int>(::if_nametoindex(ifname.c_str()));
    if (idx == 0) {
      return std::unexpected(std::format("{} is not in {}", ifname, netns));
    }
    if (int rc = SetUp(nl, idx); rc != 0) {
      return std::unexpected(std::format("set {} up: {}", ifname, Errno(rc)));
    }
    // An IPv6-only pod has no IPv4 address, gateway or neighbour.
    if (a.address) {
      {
        NlMsg msg(RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE);
        ifaddrmsg ifa{};
        ifa.ifa_family = AF_INET;
        ifa.ifa_prefixlen = 32;
        ifa.ifa_scope = RT_SCOPE_UNIVERSE;
        ifa.ifa_index = static_cast<uint32_t>(idx);
        msg.Put(ifa);
        msg.AttrVal<uint32_t>(IFA_LOCAL, htonl(*a.address));
        msg.AttrVal<uint32_t>(IFA_ADDRESS, htonl(*a.address));
        if (int rc = nl.Ack(msg); rc != 0) {
          return std::unexpected(std::format("add {}/32 to {}: {}",
                                             FormatIpv4(*a.address), ifname,
                                             Errno(rc)));
        }
      }
      if (int rc = AddRoute(nl, a.gateway, 32, 0, idx, RT_SCOPE_LINK, true);
          rc != 0) {
        return std::unexpected(std::format("route {} dev {}: {}",
                                           FormatIpv4(a.gateway), ifname,
                                           Errno(rc)));
      }
      if (int rc = AddRoute(nl, 0, 0, a.gateway, idx, RT_SCOPE_UNIVERSE, true);
          rc != 0) {
        return std::unexpected(std::format("default via {} dev {}: {}",
                                           FormatIpv4(a.gateway), ifname,
                                           Errno(rc)));
      }
      {
        const uint32_t gw = htonl(a.gateway);
        if (int rc = AddPermanentNeigh(nl, AF_INET, &gw, sizeof(gw), idx,
                                       *host_mac);
            rc != 0) {
          return std::unexpected(std::format("neighbour {} on {}: {}",
                                             FormatIpv4(a.gateway), ifname,
                                             Errno(rc)));
        }
      }
    }
    if (a.address6) {
      if (auto r6 = ConfigurePod6(nl, ifname, idx, a, *host_mac); !r6) {
        return std::unexpected(r6.error());
      }
    }
    auto mac = MacOf(ifname);
    if (!mac) {
      return std::unexpected(std::format("cannot read the MAC of {}", ifname));
    }
    return *mac;
  }

  auto AddHostRoute(const std::string& host_ifname, Ipv4 address)
      -> std::expected<void, std::string> override {
    const int idx = static_cast<int>(::if_nametoindex(host_ifname.c_str()));
    if (idx == 0) {
      return std::unexpected(std::format("{} does not exist", host_ifname));
    }
    Rtnl nl;
    if (int rc = AddRoute(nl, address, 32, 0, idx, RT_SCOPE_LINK, true);
        rc != 0) {
      return std::unexpected(std::format("route {}/32 dev {}: {}",
                                         FormatIpv4(address), host_ifname,
                                         Errno(rc)));
    }
    return {};
  }

  auto AddHostRoute6(const std::string& host_ifname, const Ipv6& address,
                     const MacText& pod_mac)
      -> std::expected<void, std::string> override {
    const auto mac = ParseMacBytes(pod_mac);
    if (!mac) return std::unexpected(std::format("{} is not a MAC", pod_mac));
    const int idx = static_cast<int>(::if_nametoindex(host_ifname.c_str()));
    if (idx == 0) {
      return std::unexpected(std::format("{} does not exist", host_ifname));
    }
    if (auto en = EnableIpv6(host_ifname); !en) {
      return en;
    }
    Rtnl nl;
    if (int rc = AddRoute6(nl, address, 128, std::nullopt, idx); rc != 0) {
      return std::unexpected(std::format("route {}/128 dev {}: {}",
                                         FormatIpv6(address), host_ifname,
                                         Errno(rc)));
    }
    if (int rc = AddPermanentNeigh(nl, AF_INET6, address.data(),
                                   address.size(), idx, *mac);
        rc != 0) {
      return std::unexpected(std::format("neighbour {} on {}: {}",
                                         FormatIpv6(address), host_ifname,
                                         Errno(rc)));
    }
    return {};
  }

  auto DisableIpv6(const std::string& netns, const std::string& ifname)
      -> std::expected<bool, std::string> override {
    if (netns.empty()) return WriteDisableIpv6("/proc/sys", ifname);
    // /proc/sys/net is the namespace of the thread that opens it.
    NetnsGuard in(netns);
    if (!in.ok()) return std::unexpected(in.error());
    return WriteDisableIpv6("/proc/sys", ifname);
  }

  auto DeleteLink(const std::string& ifname)
      -> std::expected<bool, std::string> override {
    Rtnl nl;
    NlMsg msg(RTM_DELLINK, 0);
    ifinfomsg ifi{};
    ifi.ifi_family = AF_UNSPEC;
    msg.Put(ifi);
    msg.AttrStr(IFLA_IFNAME, ifname);
    const int rc = nl.Ack(msg);
    if (rc == -ENODEV) return false;
    if (rc != 0) {
      return std::unexpected(std::format("delete {}: {}", ifname, Errno(rc)));
    }
    return true;
  }

  auto InspectPod(const std::string& netns, const std::string& ifname)
      -> std::expected<PodView, std::string> override {
    NetnsGuard in(netns);
    if (!in.ok()) return std::unexpected(in.error());
    PodView view;
    const int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return std::unexpected("socket in the pod's namespace");
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    if (::ioctl(s, SIOCGIFFLAGS, &ifr) != 0) {
      ::close(s);
      return std::unexpected(std::format("{} is not in {}", ifname, netns));
    }
    view.up = (ifr.ifr_flags & IFF_UP) != 0;
    if (::ioctl(s, SIOCGIFADDR, &ifr) == 0) {
      const auto* sin = reinterpret_cast<const sockaddr_in*>(&ifr.ifr_addr);
      view.address = ntohl(sin->sin_addr.s_addr);
    }
    ::close(s);
    // The default route, from the namespace's own view of the table.
    std::ifstream routes("/proc/self/net/route");
    std::string line;
    std::getline(routes, line);
    while (std::getline(routes, line)) {
      std::istringstream in_line(line);
      std::string dev, dst, gw;
      in_line >> dev >> dst >> gw;
      if (dev == ifname && dst == "00000000") {
        // Host byte order of the machine, little-endian hex of the
        // network-order word.
        const auto raw = static_cast<uint32_t>(std::stoul(gw, nullptr, 16));
        view.default_gateway = ntohl(raw);
      }
    }
    // IPv6: the interface's global addresses, and the default route.
    std::ifstream addrs("/proc/self/net/if_inet6");
    while (std::getline(addrs, line)) {
      std::istringstream in_line(line);
      std::string hex, index, plen, scope, flags, dev;
      in_line >> hex >> index >> plen >> scope >> flags >> dev;
      // Scope 00 is global; link-local (20) is the kernel's own.
      if (dev != ifname || scope != "00") continue;
      if (auto a = ParseHex6(hex)) view.addresses6.push_back(*a);
    }
    std::ifstream routes6("/proc/self/net/ipv6_route");
    while (std::getline(routes6, line)) {
      std::istringstream in_line(line);
      std::string dst, dst_len, src, src_len, next_hop, metric, ref, use,
          flags, dev;
      in_line >> dst >> dst_len >> src >> src_len >> next_hop >> metric >>
          ref >> use >> flags >> dev;
      if (dev == ifname && dst_len == "00" &&
          dst == std::string(32, '0')) {
        view.default_gateway6 = ParseHex6(next_hop);
      }
    }
    return view;
  }
};

}  // namespace

auto MakeLinuxDataplane() -> std::unique_ptr<Dataplane> {
  return std::make_unique<LinuxDataplane>();
}

auto WriteDisableIpv6(const std::string& proc_sys, const std::string& ifname)
    -> std::expected<bool, std::string> {
  namespace fs = std::filesystem;
  // A name that could leave conf/ would write some other sysctl.
  if (ifname.empty() || ifname.size() >= IFNAMSIZ || ifname == "." ||
      ifname == ".." || ifname.find('/') != std::string::npos) {
    return std::unexpected(
        std::format("\"{}\" is not an interface name", ifname));
  }
  const fs::path ipv6 = fs::path(proc_sys) / "net" / "ipv6";
  std::error_code ec;
  if (!fs::is_directory(ipv6, ec)) return false;
  const fs::path path = ipv6 / "conf" / ifname / "disable_ipv6";
  if (!fs::exists(path, ec)) {
    return std::unexpected(std::format("{} does not exist", path.string()));
  }
  std::ofstream out(path);
  if (!out) {
    return std::unexpected(std::format("cannot open {}", path.string()));
  }
  out << "1\n";
  out.flush();
  out.close();
  if (out.fail()) {
    return std::unexpected(std::format("cannot write {}", path.string()));
  }
  return true;
}

}  // namespace f::cni
