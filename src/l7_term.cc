/// @file l7_term.cc
/// @brief fwd's half of `proxy to` (f/l7_term.h).

#include "f/l7_term.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <climits>
#include <array>
#include <cerrno>
#include <cstring>
#include <format>
#include <tuple>
#include <utility>

#include "f/l7/daemon.h"
#include "f/l7/terminate.h"
#include "f/nat_mgr.h"
#include "f/types.h"

namespace f {

namespace {

constexpr int kBacklog = 4096;
constexpr int kBrokerPollMs = 200;
// TCP's TIME_WAIT, as inet_diag reports a socket's state.
constexpr uint8_t kTcpTimeWait = 6;
constexpr size_t kNlBuf = 8192;
constexpr uint32_t kAllBits = 0xFFFFFFFFu;

auto Errno(std::string_view what) -> std::string {
  return std::format("{}: {}", what, std::strerror(errno));
}

auto Opt(int fd, int level, int name, int value) -> bool {
  return ::setsockopt(fd, level, name, &value, sizeof(value)) == 0;
}

auto Align(size_t n) -> size_t { return NLMSG_ALIGN(n); }

/// A netlink request under construction: the header, the body, the
/// attributes.
class NlMsg {
 public:
  NlMsg(uint16_t type, uint16_t flags, uint32_t seq)
      : buf_(NLMSG_HDRLEN, 0) {
    nlmsghdr h{};
    h.nlmsg_type = type;
    h.nlmsg_flags = static_cast<uint16_t>(NLM_F_REQUEST | NLM_F_ACK | flags);
    h.nlmsg_seq = seq;
    std::memcpy(buf_.data(), &h, sizeof(h));
  }

  template <typename T>
  void Body(const T& body) {
    Append(&body, sizeof(body));
  }

  void Attr(uint16_t type, const void* data, size_t len) {
    rtattr a{};
    a.rta_type = type;
    a.rta_len = static_cast<uint16_t>(RTA_LENGTH(len));
    Append(&a, sizeof(a));
    Append(data, len);
  }

  template <typename T>
  void AttrVal(uint16_t type, T v) {
    Attr(type, &v, sizeof(v));
  }

  auto Done() -> NetlinkBytes {
    auto len = static_cast<uint32_t>(buf_.size());
    std::memcpy(buf_.data(), &len, sizeof(len));
    return buf_;
  }

 private:
  void Append(const void* data, size_t len) {
    const auto* p = static_cast<const uint8_t*>(data);
    buf_.insert(buf_.end(), p, p + len);
    buf_.resize(Align(buf_.size()), 0);
  }

  NetlinkBytes buf_;
};

auto Talk(int proto, const NetlinkBytes& msg, NetlinkBytes* answer) -> int {
  int nl = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, proto);
  if (nl < 0) {
    return -errno;
  }
  sockaddr_nl to{};
  to.nl_family = AF_NETLINK;
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  if (::sendto(nl, msg.data(), msg.size(), 0, reinterpret_cast<sockaddr*>(&to),
               sizeof(to)) < 0) {
    int err = -errno;
    ::close(nl);
    return err;
  }
  std::array<uint8_t, kNlBuf> buf{};
  ssize_t n = ::recv(nl, buf.data(), buf.size(), 0);
  ::close(nl);
  if (n < static_cast<ssize_t>(sizeof(nlmsghdr))) {
    return n < 0 ? -errno : -EIO;
  }
  if (answer != nullptr) {
    answer->assign(buf.begin(), buf.begin() + n);
  }
  nlmsghdr h{};
  std::memcpy(&h, buf.data(), sizeof(h));
  if (h.nlmsg_type == NLMSG_ERROR) {
    nlmsgerr e{};
    std::memcpy(&e, buf.data() + NLMSG_HDRLEN, sizeof(e));
    return e.error;
  }
  return 0;
}

auto HasIpv6() -> bool {
  int s = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (s < 0) {
    return false;
  }
  ::close(s);
  return true;
}

}  // namespace

void L7Listeners::Close() {
  for (auto* v : {&v4, &v6}) {
    for (int fd : *v) {
      ::close(fd);
    }
    v->clear();
  }
}

auto MakeListenerGroup(int family, uint32_t mark, uint32_t count)
    -> std::expected<std::vector<int>, std::string> {
  std::vector<int> out;
  uint16_t port = 0;
  bool v6 = family == l7::kFamilyIpv6;
  for (uint32_t i = 0; i < count; ++i) {
    int fd = ::socket(v6 ? AF_INET6 : AF_INET,
                      SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      for (int o : out) {
        ::close(o);
      }
      return std::unexpected(Errno("socket"));
    }
    out.push_back(fd);
    // The accepted socket answers from the client's destination; the
    // group spreads connections over f-l7's workers.
    bool ok = Opt(fd, SOL_SOCKET, SO_REUSEADDR, 1) &&
              Opt(fd, SOL_SOCKET, SO_REUSEPORT, 1) &&
              (v6 ? Opt(fd, SOL_IPV6, IPV6_TRANSPARENT, 1) &&
                        Opt(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1)
                  : Opt(fd, SOL_IP, IP_TRANSPARENT, 1)) &&
              (mark == 0 || Opt(fd, SOL_SOCKET, SO_MARK,
                                static_cast<int>(mark)));
    if (!ok) {
      auto e = Errno("listener options");
      for (int o : out) {
        ::close(o);
      }
      return std::unexpected(e);
    }
    sockaddr_storage at{};
    decltype(l7::Tuple::saddr) loop{};
    if (v6) {
      loop[15] = 1;
    } else {
      loop = {127, 0, 0, 1};
    }
    socklen_t len = l7::SockaddrOf(v6 ? l7::kFamilyIpv6 : l7::kFamilyIpv4,
                                   loop, port, &at);
    // NOLINTBEGIN(cppcoreguidelines-pro-type-reinterpret-cast)
    if (::bind(fd, reinterpret_cast<sockaddr*>(&at), len) != 0 ||
        ::listen(fd, kBacklog) != 0) {
      auto e = Errno("listener bind");
      for (int o : out) {
        ::close(o);
      }
      return std::unexpected(e);
    }
    if (port == 0) {
      sockaddr_storage got{};
      socklen_t glen = sizeof(got);
      ::getsockname(fd, reinterpret_cast<sockaddr*>(&got), &glen);
      // NOLINTEND(cppcoreguidelines-pro-type-reinterpret-cast)
      l7::Tuple t;
      l7::TupleOfAccepted(got, got, &t);
      port = t.sport;
    }
  }
  return out;
}

auto DrainListeners(std::span<const int> listeners) -> size_t {
  size_t n = 0;
  for (int l : listeners) {
    for (;;) {
      int fd = ::accept4(l, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
      if (fd < 0) {
        break;
      }
      linger lg{.l_onoff = 1, .l_linger = 0};
      ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
      ::close(fd);
      ++n;
    }
  }
  return n;
}

auto RuleMessage(int af, bool add, uint32_t mark, uint32_t table,
                 uint32_t priority, uint32_t seq) -> NetlinkBytes {
  NlMsg m(add ? RTM_NEWRULE : RTM_DELRULE,
          add ? static_cast<uint16_t>(NLM_F_CREATE | NLM_F_EXCL) : 0, seq);
  fib_rule_hdr h{};
  h.family = static_cast<uint8_t>(af);
  h.action = FR_ACT_TO_TBL;
  h.table = table < RT_TABLE_MAX ? static_cast<uint8_t>(table) : 0;
  m.Body(h);
  m.AttrVal<uint32_t>(FRA_TABLE, table);
  m.AttrVal<uint32_t>(FRA_PRIORITY, priority);
  m.AttrVal<uint32_t>(FRA_FWMARK, mark);
  m.AttrVal<uint32_t>(FRA_FWMASK, mark);
  return m.Done();
}

auto LocalRouteMessage(int af, bool add, uint32_t table, uint32_t seq)
    -> NetlinkBytes {
  NlMsg m(add ? RTM_NEWROUTE : RTM_DELROUTE,
          add ? static_cast<uint16_t>(NLM_F_CREATE | NLM_F_REPLACE) : 0, seq);
  rtmsg r{};
  r.rtm_family = static_cast<uint8_t>(af);
  r.rtm_dst_len = 0;
  r.rtm_table = table < RT_TABLE_MAX ? static_cast<uint8_t>(table) : 0;
  r.rtm_protocol = RTPROT_STATIC;
  r.rtm_scope = RT_SCOPE_HOST;
  r.rtm_type = RTN_LOCAL;
  m.Body(r);
  m.AttrVal<uint32_t>(RTA_TABLE, table);
  // The loopback interface: index 1 in every network namespace.
  m.AttrVal<uint32_t>(RTA_OIF, 1);
  return m.Done();
}

auto ProxyRuleMessage(const l7::ProxyAddr& up, bool add, uint32_t table,
                      uint32_t priority, uint32_t seq) -> NetlinkBytes {
  NlMsg m(add ? RTM_NEWRULE : RTM_DELRULE,
          add ? static_cast<uint16_t>(NLM_F_CREATE | NLM_F_EXCL) : 0, seq);
  bool v6 = up.family == l7::kFamilyIpv6;
  fib_rule_hdr h{};
  h.family = v6 ? AF_INET6 : AF_INET;
  // One host: the whole address.
  size_t len = v6 ? sizeof(in6_addr) : sizeof(in_addr);
  h.src_len = static_cast<uint8_t>(len * CHAR_BIT);
  h.action = FR_ACT_TO_TBL;
  h.table = table < RT_TABLE_MAX ? static_cast<uint8_t>(table) : 0;
  m.Body(h);
  m.AttrVal<uint32_t>(FRA_TABLE, table);
  m.AttrVal<uint32_t>(FRA_PRIORITY, priority);
  m.Attr(FRA_SRC, up.addr.data(), len);
  // Every packet the box makes is looked up as from `lo`.
  static constexpr std::array<char, 3> kLo = {'l', 'o', '\0'};
  m.Attr(FRA_IIFNAME, kLo.data(), kLo.size());
  m.AttrVal<uint8_t>(FRA_IP_PROTO, IPPROTO_TCP);
  fib_rule_port_range sport{.start = up.port, .end = up.port};
  m.Attr(FRA_SPORT_RANGE, &sport, sizeof(sport));
  return m.Done();
}

auto RuleAtMessage(int af, uint32_t table, uint32_t priority, uint32_t seq)
    -> NetlinkBytes {
  NlMsg m(RTM_DELRULE, 0, seq);
  fib_rule_hdr h{};
  h.family = static_cast<uint8_t>(af);
  h.action = FR_ACT_TO_TBL;
  h.table = table < RT_TABLE_MAX ? static_cast<uint8_t>(table) : 0;
  m.Body(h);
  m.AttrVal<uint32_t>(FRA_TABLE, table);
  m.AttrVal<uint32_t>(FRA_PRIORITY, priority);
  return m.Done();
}

auto KernelNetlink() -> NetlinkTalk {
  return [](const NetlinkBytes& msg) {
    return Talk(NETLINK_ROUTE, msg, nullptr);
  };
}

auto L7Routes::Ensure(const L7TermSettings& s)
    -> std::expected<void, std::string> {
  if (installed_ && (at_.terminate_mark != s.terminate_mark ||
                     at_.table != s.table ||
                     at_.rule_priority != s.rule_priority)) {
    Remove();
  }
  for (int af : {AF_INET, AF_INET6}) {
    if (af == AF_INET6 && !HasIpv6()) {
      continue;
    }
    int rc = talk_(LocalRouteMessage(af, true, s.table, seq_++));
    if (rc != 0 && af == AF_INET) {
      return std::unexpected(std::format(
          "local 0.0.0.0/0 dev lo table {}: {}", s.table, std::strerror(-rc)));
    }
    rc = talk_(RuleMessage(af, true, s.terminate_mark, s.table,
                           s.rule_priority, seq_++));
    // A rule this daemon (or the one before it) put in already.
    if (rc != 0 && rc != -EEXIST && af == AF_INET) {
      return std::unexpected(std::format(
          "ip rule fwmark 0x{:x} lookup {}: {}", s.terminate_mark, s.table,
          std::strerror(-rc)));
    }
  }
  installed_ = true;
  at_ = s;
  if (!cleared_) {
    // Reply rules a daemon before this one left, for upstreams the
    // policy may no longer name: SetProxies adds back those it does.
    ClearProxyRules();
    cleared_ = true;
  }
  return {};
}

void L7Routes::ClearProxyRules() {
  for (int af : {AF_INET, AF_INET6}) {
    for (int i = 0; i < kMaxStaleRules; ++i) {
      if (talk_(RuleAtMessage(af, at_.table,
                              at_.rule_priority + kProxyRuleOffset,
                              seq_++)) != 0) {
        break;
      }
    }
  }
  proxies_.clear();
}

auto L7Routes::SetProxies(const std::vector<l7::ProxyAddr>& transparent)
    -> std::vector<std::string> {
  std::vector<std::string> failed;
  if (!installed_) {
    return failed;
  }
  uint32_t prio = at_.rule_priority + kProxyRuleOffset;
  auto has = [](const std::vector<l7::ProxyAddr>& v, const l7::ProxyAddr& a) {
    return std::ranges::find(v, a) != v.end();
  };
  std::vector<l7::ProxyAddr> now;
  for (const auto& up : proxies_) {
    if (has(transparent, up)) {
      now.push_back(up);
    } else {
      talk_(ProxyRuleMessage(up, false, at_.table, prio, seq_++));
    }
  }
  for (const auto& up : transparent) {
    if (has(now, up)) {
      continue;
    }
    int rc = talk_(ProxyRuleMessage(up, true, at_.table, prio, seq_++));
    if (rc != 0 && rc != -EEXIST) {
      std::array<char, INET6_ADDRSTRLEN> text{};
      ::inet_ntop(up.family == l7::kFamilyIpv6 ? AF_INET6 : AF_INET,
                  up.addr.data(), text.data(), text.size());
      failed.push_back(std::format("ip rule iif lo from {} ipproto tcp "
                                   "sport {} lookup {}: {}",
                                   text.data(), up.port, at_.table,
                                   std::strerror(-rc)));
      continue;
    }
    now.push_back(up);
  }
  proxies_ = std::move(now);
  return failed;
}

void L7Routes::Remove() {
  if (!installed_) {
    // Reply rules a daemon before this one left, for upstreams no
    // policy here names.
    if (!cleared_) {
      ClearProxyRules();
      cleared_ = true;
    }
    return;
  }
  uint32_t prio = at_.rule_priority + kProxyRuleOffset;
  for (const auto& up : proxies_) {
    talk_(ProxyRuleMessage(up, false, at_.table, prio, seq_++));
  }
  proxies_.clear();
  for (int af : {AF_INET, AF_INET6}) {
    talk_(RuleMessage(af, false, at_.terminate_mark, at_.table,
                      at_.rule_priority, seq_++));
    talk_(LocalRouteMessage(af, false, at_.table, seq_++));
  }
  installed_ = false;
}

auto L7Lookup::Load(const std::string& object_path, const std::string& program,
                    const std::string& pin_root, int listen4, int listen6)
    -> std::expected<void, std::string> {
  LIBBPF_OPTS(bpf_object_open_opts, open_opts);
  open_opts.pin_root_path = pin_root.c_str();
  bpf_object* obj = bpf_object__open_file(object_path.c_str(), &open_opts);
  if (obj == nullptr) {
    return std::unexpected(Errno(std::format("open {}", object_path)));
  }
  if (int err = bpf_object__load(obj); err != 0) {
    bpf_object__close(obj);
    return std::unexpected(std::format("load {}: {}", object_path,
                                       std::strerror(-err)));
  }
  bpf_program* prog = bpf_object__find_program_by_name(obj, program.c_str());
  bpf_map* map = bpf_object__find_map_by_name(
      obj, std::string(l7::kListenMap).c_str());
  if (prog == nullptr || map == nullptr) {
    bpf_object__close(obj);
    return std::unexpected(std::format("{}: no program {} or map {}",
                                       object_path, program, l7::kListenMap));
  }
  int mfd = bpf_map__fd(map);
  for (auto [slot, fd] : {std::pair{l7::kListenSlot4, listen4},
                          std::pair{l7::kListenSlot6, listen6}}) {
    if (fd < 0) {
      continue;
    }
    uint64_t value = static_cast<uint64_t>(fd);
    if (bpf_map_update_elem(mfd, &slot, &value, BPF_ANY) != 0) {
      auto e = Errno(std::format("{} slot {}", l7::kListenMap, slot));
      bpf_object__close(obj);
      return std::unexpected(e);
    }
  }
  // The program in force swapped in the link that is attached: no
  // moment without one, and a descriptor of the link held elsewhere
  // (f-l7's) names the new program.
  if (link_ != nullptr && bpf_link__update_program(link_, prog) == 0) {
    bpf_object__close(obj_);
    obj_ = obj;
    return {};
  }
  int ns = ::open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
  if (ns < 0) {
    bpf_object__close(obj);
    return std::unexpected(Errno("/proc/self/ns/net"));
  }
  bpf_link* link = bpf_program__attach_netns(prog, ns);
  ::close(ns);
  if (link == nullptr) {
    auto e = Errno("attach sk_lookup to the network namespace");
    bpf_object__close(obj);
    return std::unexpected(e);
  }
  // The new program first, then the old one off: no moment without.
  Close();
  obj_ = obj;
  link_ = link;
  ++generation_;
  return {};
}

auto L7Lookup::LinkFd() const -> int {
  return link_ != nullptr ? bpf_link__fd(link_) : -1;
}

void L7Lookup::Close() {
  if (link_ != nullptr) {
    bpf_link__destroy(link_);
    link_ = nullptr;
    ++generation_;
  }
  if (obj_ != nullptr) {
    bpf_object__close(obj_);
    obj_ = nullptr;
  }
}

auto OnwardSource(const ConnValue& v) -> uint32_t {
  uint32_t src = 0;
  std::memcpy(&src, &v.l7_guard, 2);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
  std::memcpy(reinterpret_cast<uint8_t*>(&src) + 2, &v.l7_released, 2);
  return src;
}

auto ConntrackTerminated(int ct4_fd, int ct6_fd) -> TerminatedLookup {
  return [ct4_fd, ct6_fd](const l7::Tuple& flow) -> std::optional<ConnValue> {
    ConnValue v{};
    std::array<uint8_t, sizeof(ConnKey6)> key{};
    int fd = flow.family == l7::kFamilyIpv4 ? ct4_fd : ct6_fd;
    if (fd < 0) {
      return std::nullopt;
    }
    auto bytes = l7::KeyBytes(flow, &key);
    if (bpf_map_lookup_elem(fd, bytes.data(), &v) != 0 ||
        v.l7_state != static_cast<uint8_t>(l7::State::kTerminate)) {
      return std::nullopt;
    }
    return v;
  };
}

auto MakeTransparentSocket(const l7::Tuple& at, uint32_t mark)
    -> std::expected<int, int> {
  bool v6 = at.family == l7::kFamilyIpv6;
  int fd = ::socket(v6 ? AF_INET6 : AF_INET,
                    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return std::unexpected(errno);
  }
  bool ok = (v6 ? Opt(fd, SOL_IPV6, IPV6_TRANSPARENT, 1)
                : Opt(fd, SOL_IP, IP_TRANSPARENT, 1)) &&
            Opt(fd, SOL_SOCKET, SO_REUSEADDR, 1) &&
            (mark == 0 ||
             Opt(fd, SOL_SOCKET, SO_MARK, static_cast<int>(mark)));
  sockaddr_storage addr{};
  socklen_t len = l7::SockaddrOf(at.family, at.saddr, at.sport, &addr);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  auto* sa = reinterpret_cast<sockaddr*>(&addr);
  if (!ok || len == 0 || ::bind(fd, sa, len) != 0) {
    int err = errno != 0 ? errno : EINVAL;
    ::close(fd);
    return std::unexpected(err);
  }
  return fd;
}

auto StartConnect(int fd, const l7::Tuple& to) -> int {
  sockaddr_storage dst{};
  socklen_t len = l7::SockaddrOf(to.family, to.daddr, to.dport, &dst);
  if (len == 0) {
    return EAFNOSUPPORT;
  }
  int one = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&dst), len) == 0 ||
      errno == EINPROGRESS) {
    return 0;
  }
  return errno;
}

auto LocalPort(int fd) -> uint16_t {
  sockaddr_storage got{};
  socklen_t len = sizeof(got);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&got), &len) != 0) {
    return 0;
  }
  l7::Tuple t;
  return l7::TupleOfAccepted(got, got, &t) ? t.sport : 0;
}

auto OpenProxy(const l7::ProxyAddr& up) -> std::expected<int, int> {
  int fd = ::socket(up.family == l7::kFamilyIpv6 ? AF_INET6 : AF_INET,
                    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return std::unexpected(errno);
  }
  l7::Tuple to;
  to.family = up.family;
  to.daddr = up.addr;
  to.dport = up.port;
  if (int err = StartConnect(fd, to); err != 0) {
    ::close(fd);
    return std::unexpected(err);
  }
  return fd;
}

namespace {

/// Whether the first `bits` bits of `a` are `prefix`'s.
auto InPrefix(const std::array<uint8_t, 16>& a,
              std::initializer_list<uint8_t> prefix, int bits) -> bool {
  int i = 0;
  for (uint8_t b : prefix) {
    int take = std::min(8, bits - (i * 8));
    if (take <= 0) {
      break;
    }
    auto mask = static_cast<uint8_t>(0xFF << (8 - take));
    if ((a[static_cast<size_t>(i)] & mask) != (b & mask)) {
      return false;
    }
    ++i;
  }
  return true;
}

}  // namespace

auto OnwardNeverFromNode(const l7::Tuple& flow) -> bool {
  const auto& d = flow.daddr;
  if (flow.family == l7::kFamilyIpv4) {
    // 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 (multicast,
    // the reserved block and the broadcast address).
    return InPrefix(d, {0}, 8) || InPrefix(d, {127}, 8) ||
           InPrefix(d, {169, 254}, 16) || InPrefix(d, {224}, 3);
  }
  if (flow.family != l7::kFamilyIpv6) {
    return true;
  }
  std::array<uint8_t, 16> any{};
  std::array<uint8_t, 16> loop{};
  loop[15] = 1;
  // ::, ::1, ::ffff:0:0/96, fe80::/10, ff00::/8.
  return d == any || d == loop ||
         InPrefix(d, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF}, 96) ||
         InPrefix(d, {0xFE, 0x80}, 10) || InPrefix(d, {0xFF}, 8);
}

auto KernelOnwardLookups() -> OnwardLookups {
  OnwardLookups lk;
  lk.in_trie = [](int fd, int family, const std::array<uint8_t, 16>& a) {
    // A cidr table's key: {__u32 prefixlen; the address}.
    std::array<uint8_t, 4 + 16> key{};
    uint32_t len = family == l7::kFamilyIpv4 ? 32 : 128;
    std::memcpy(key.data(), &len, sizeof(len));
    std::memcpy(key.data() + 4, a.data(), family == l7::kFamilyIpv4 ? 4 : 16);
    std::array<uint8_t, 64> value{};
    return bpf_map_lookup_elem(fd, key.data(), value.data()) == 0;
  };
  lk.in_local = [](int fd, int family, const std::array<uint8_t, 16>& a) {
    std::array<uint8_t, 16> key{};
    std::memcpy(key.data(), a.data(), family == l7::kFamilyIpv4 ? 4 : 16);
    std::array<uint8_t, 64> value{};
    return bpf_map_lookup_elem(fd, key.data(), value.data()) == 0;
  };
  return lk;
}

auto OnwardAllowed(const l7::Tuple& flow, const OnwardRanges& r,
                   const OnwardLookups& lk) -> bool {
  if (OnwardNeverFromNode(flow)) {
    return false;
  }
  bool v4 = flow.family == l7::kFamilyIpv4;
  if (!(v4 ? r.masq4 : r.masq6) || !lk.in_trie || !lk.in_local) {
    return false;
  }
  const auto& keep = v4 ? r.keep4 : r.keep6;
  for (int fd : keep) {
    if (fd < 0 || lk.in_trie(fd, flow.family, flow.daddr)) {
      return false;
    }
  }
  int local = v4 ? r.local4 : r.local6;
  return local < 0 || !lk.in_local(local, flow.family, flow.daddr);
}

auto OnwardRangesOf(const nlohmann::json& manifest,
                    const std::function<int(const std::string&)>& fd_of,
                    int local4, int local6) -> OnwardRanges {
  OnwardRanges r;
  r.local4 = local4;
  r.local6 = local6;
  if (!manifest.is_object() || !manifest.contains("terminate")) {
    return r;
  }
  const auto& t = manifest["terminate"];
  if (!t.is_object() || !t.contains("onward") || !t["onward"].is_object()) {
    return r;
  }
  const auto& o = t["onward"];
  for (auto [key, masq, keep] :
       {std::tuple{"masquerade", &r.masq4, &r.keep4},
        std::tuple{"masquerade6", &r.masq6, &r.keep6}}) {
    if (!o.contains(key) || !o[key].is_array()) {
      continue;
    }
    for (const auto& name : o[key]) {
      if (!name.is_string()) {
        continue;
      }
      *masq = true;
      keep->push_back(fd_of ? fd_of(name.get<std::string>()) : -1);
    }
  }
  return r;
}

auto OnwardPortsOf(const nlohmann::json& manifest,
                   const std::vector<std::pair<std::string, int>>& endpoints)
    -> OnwardPorts {
  OnwardPorts ports;
  if (!manifest.is_object() || !manifest.contains("terminate")) {
    return ports;
  }
  const auto& t = manifest["terminate"];
  if (!t.is_object() || !t.contains("onward") || !t["onward"].is_object()) {
    return ports;
  }
  const auto& o = t["onward"];
  for (auto [key, out] : {std::pair{"zones", &ports.v4},
                          std::pair{"zones6", &ports.v6}}) {
    if (!o.contains(key) || !o[key].is_array()) {
      continue;
    }
    for (const auto& zone : o[key]) {
      if (!zone.is_string()) {
        continue;
      }
      for (const auto& [ep_zone, ifindex] : endpoints) {
        if (ep_zone == zone.get<std::string>() && ifindex > 0) {
          out->insert(ifindex);
        }
      }
    }
  }
  return ports;
}

auto ParseRouteAnswer(std::span<const uint8_t> answer)
    -> std::optional<OnwardRoute> {
  if (answer.size() < NLMSG_HDRLEN + sizeof(rtmsg)) {
    return std::nullopt;
  }
  nlmsghdr h{};
  std::memcpy(&h, answer.data(), sizeof(h));
  if (h.nlmsg_type != RTM_NEWROUTE || h.nlmsg_len > answer.size() ||
      h.nlmsg_len < NLMSG_HDRLEN + sizeof(rtmsg)) {
    return std::nullopt;
  }
  rtmsg rt{};
  std::memcpy(&rt, answer.data() + NLMSG_HDRLEN, sizeof(rt));
  OnwardRoute route;
  route.type = rt.rtm_type;
  size_t at = NLMSG_HDRLEN + Align(sizeof(rtmsg));
  while (at + sizeof(rtattr) <= h.nlmsg_len) {
    rtattr a{};
    std::memcpy(&a, answer.data() + at, sizeof(a));
    if (a.rta_len < sizeof(rtattr) || at + a.rta_len > h.nlmsg_len) {
      break;
    }
    if (a.rta_type == RTA_OIF && a.rta_len >= RTA_LENGTH(sizeof(uint32_t))) {
      uint32_t oif = 0;
      std::memcpy(&oif, answer.data() + at + RTA_LENGTH(0), sizeof(oif));
      route.oif = static_cast<int>(oif);
    }
    at += RTA_ALIGN(a.rta_len);
  }
  return route;
}

auto RouteRequest(const l7::Tuple& flow, uint32_t seq) -> NetlinkBytes {
  // As `ip route get <destination>` asks: an output lookup, the answer
  // the leg's own unbound, unmarked socket would be routed by.
  NlMsg m(RTM_GETROUTE, 0, seq);
  rtmsg rt{};
  bool v4 = flow.family == l7::kFamilyIpv4;
  rt.rtm_family = v4 ? AF_INET : AF_INET6;
  rt.rtm_dst_len = v4 ? 32 : 128;
  m.Body(rt);
  m.Attr(RTA_DST, flow.daddr.data(), v4 ? 4 : 16);
  return m.Done();
}

auto KernelRouteLookup() -> RouteLookup {
  return [](const l7::Tuple& flow) -> std::optional<OnwardRoute> {
    NetlinkBytes answer;
    if (Talk(NETLINK_ROUTE, RouteRequest(flow, 1), &answer) != 0) {
      return std::nullopt;
    }
    return ParseRouteAnswer(answer);
  };
}

auto OnwardRouteAllowed(const l7::Tuple& flow, const OnwardPorts& ports,
                        const RouteLookup& lk) -> bool {
  if (!lk) {
    return false;
  }
  const auto& allowed =
      flow.family == l7::kFamilyIpv4 ? ports.v4 : ports.v6;
  if (allowed.empty()) {
    return false;
  }
  auto route = lk(flow);
  return route && route->type == RTN_UNICAST && allowed.contains(route->oif);
}

auto ProxyRouteAllowed(const l7::Tuple& flow, const l7::ProxyAddr& up,
                       const std::set<int>& reply_ports,
                       const RouteLookup& lk) -> bool {
  if (!lk || up.family != flow.family) {
    return false;
  }
  l7::Tuple to_up;
  to_up.family = up.family;
  to_up.daddr = up.addr;
  to_up.dport = up.port;
  auto route = lk(to_up);
  if (!route) {
    return false;
  }
  if (route->type == RTN_LOCAL) {
    return true;
  }
  if (route->type != RTN_UNICAST || !reply_ports.contains(route->oif)) {
    return false;
  }
  // The proxy on the client's own segment answers the client directly.
  l7::Tuple to_client;
  to_client.family = flow.family;
  to_client.daddr = flow.saddr;
  auto back = lk(to_client);
  return back && back->oif != route->oif;
}

auto TransparentLeg(const l7::Tuple& flow, const l7::ProxyAddr& up)
    -> l7::Tuple {
  l7::Tuple leg = flow;
  leg.daddr = up.addr;
  leg.dport = up.port;
  return leg;
}

auto MapLegClaim(int ct4_fd, int ct6_fd)
    -> std::pair<std::function<LegClaim(const l7::Tuple&, uint32_t)>,
                 std::function<void(const l7::Tuple&)>> {
  auto fd_of = [ct4_fd, ct6_fd](const l7::Tuple& leg) {
    return leg.family == l7::kFamilyIpv4 ? ct4_fd : ct6_fd;
  };
  auto claim = [fd_of](const l7::Tuple& leg, uint32_t zone) -> LegClaim {
    int fd = fd_of(leg);
    if (fd < 0) {
      return LegClaim::kTaken;
    }
    std::array<uint8_t, sizeof(ConnKey6)> key{};
    auto bytes = l7::KeyBytes(leg, &key);
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    constexpr uint64_t kNsPerS = 1'000'000'000ULL;
    uint64_t now = (static_cast<uint64_t>(ts.tv_sec) * kNsPerS) +
                   static_cast<uint64_t>(ts.tv_nsec);
    ConnValue cv{};
    cv.last_seen_ns = now;
    cv.l7_base = zone;
    // Established: the box's own segments of the leg never pass the
    // datapath to mark it so, and the proxy's replies keep it alive.
    cv.state = 1;
    cv.l7_state = static_cast<uint8_t>(l7::State::kTerminate);
    cv.l7_rule = l7::kRuleNone;
    if (bpf_map_update_elem(fd, bytes.data(), &cv, BPF_NOEXIST) == 0) {
      return LegClaim::kMade;
    }
    // An earlier leg on the tuple (live, its connect then fails, or in
    // TIME_WAIT, which the connect takes over or fwd destroys) keeps its
    // entry, made new: the old leg's close marks in it would let the
    // sweep take it while the new leg is open. Another flow's entry is
    // not ours to take.
    ConnValue was{};
    if (bpf_map_lookup_elem(fd, bytes.data(), &was) != 0 ||
        was.l7_state != static_cast<uint8_t>(l7::State::kTerminate)) {
      return LegClaim::kTaken;
    }
    bpf_map_update_elem(fd, bytes.data(), &cv, BPF_EXIST);
    return LegClaim::kKept;
  };
  auto unclaim = [fd_of](const l7::Tuple& leg) {
    int fd = fd_of(leg);
    if (fd < 0) {
      return;
    }
    std::array<uint8_t, sizeof(ConnKey6)> key{};
    auto bytes = l7::KeyBytes(leg, &key);
    bpf_map_delete_elem(fd, bytes.data());
  };
  return {claim, unclaim};
}

auto OpenFromNode(const l7::Tuple& flow) -> std::expected<int, int> {
  l7::ProxyAddr to;
  to.family = flow.family;
  to.addr = flow.daddr;
  to.port = flow.dport;
  return OpenProxy(to);
}

auto MapClaim(int ct4_fd, int nat_fd)
    -> std::pair<std::function<bool(const l7::Tuple&, uint32_t)>,
                 std::function<void(const l7::Tuple&)>> {
  auto keys = [](const l7::Tuple& leg, ConnKey* ck, FwlNatKey* nk) {
    *ck = ConnKey{};
    std::memcpy(&ck->src_addr, leg.saddr.data(), 4);
    std::memcpy(&ck->dst_addr, leg.daddr.data(), 4);
    ck->src_port = leg.sport;
    ck->dst_port = leg.dport;
    ck->proto = IPPROTO_TCP;
    // The reply direction, as the XDP NAT keys its mappings.
    *nk = FwlNatKey{};
    nk->src_addr = ck->dst_addr;
    nk->dst_addr = ck->src_addr;
    nk->src_port = leg.dport;
    nk->dst_port = leg.sport;
    nk->proto = IPPROTO_TCP;
  };
  auto claim = [ct4_fd, nat_fd, keys](const l7::Tuple& leg,
                                      uint32_t zone) -> bool {
    if (ct4_fd < 0 || leg.family != l7::kFamilyIpv4) {
      return false;
    }
    ConnKey ck{};
    FwlNatKey nk{};
    keys(leg, &ck, &nk);
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now = (static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000ULL) +
                   static_cast<uint64_t>(ts.tv_nsec);
    ConnValue cv{};
    cv.last_seen_ns = now;
    cv.l7_base = zone;
    // Established: the box's own segments of the leg never pass the
    // datapath to mark it so, and its replies keep it alive.
    cv.state = 1;
    cv.l7_state = static_cast<uint8_t>(l7::State::kTerminate);
    cv.l7_rule = l7::kRuleNone;
    if (bpf_map_update_elem(ct4_fd, &ck, &cv, BPF_NOEXIST) != 0) {
      return false;
    }
    if (nat_fd < 0) {
      return true;
    }
    FwlNatValue nv{};
    nv.last_seen_ns = now;
    nv.new_addr = nk.dst_addr;
    nv.new_port = nk.dst_port;
    nv.nat_type = kFwlNatHeld;
    if (bpf_map_update_elem(nat_fd, &nk, &nv, BPF_NOEXIST) != 0) {
      bpf_map_delete_elem(ct4_fd, &ck);
      return false;
    }
    return true;
  };
  auto unclaim = [ct4_fd, nat_fd, keys](const l7::Tuple& leg) {
    ConnKey ck{};
    FwlNatKey nk{};
    keys(leg, &ck, &nk);
    if (ct4_fd >= 0) {
      bpf_map_delete_elem(ct4_fd, &ck);
    }
    if (nat_fd >= 0) {
      bpf_map_delete_elem(nat_fd, &nk);
    }
  };
  return {claim, unclaim};
}

namespace {

/// One `upstreams` entry of a ruleset, or nullopt where malformed.
auto ParseUpstream(const nlohmann::json& u) -> std::optional<l7::ProxyAddr> {
  if (!u.is_object() || !u.contains("address") ||
      !u["address"].is_string() || !u.contains("port") ||
      !u["port"].is_number_unsigned()) {
    return std::nullopt;
  }
  l7::ProxyAddr a;
  auto text = u["address"].get<std::string>();
  if (::inet_pton(AF_INET, text.c_str(), a.addr.data()) == 1) {
    a.family = l7::kFamilyIpv4;
  } else if (::inet_pton(AF_INET6, text.c_str(), a.addr.data()) == 1) {
    a.family = l7::kFamilyIpv6;
  } else {
    return std::nullopt;
  }
  a.port = static_cast<uint16_t>(u["port"].get<uint32_t>());
  return a;
}

/// The upstreams of `ruleset`, those of mode `transparent` alone where
/// `transparent_only`.
auto UpstreamsWhere(const nlohmann::json& ruleset, bool transparent_only)
    -> std::vector<l7::ProxyAddr> {
  std::vector<l7::ProxyAddr> out;
  if (!ruleset.is_object() || !ruleset.contains("upstreams") ||
      !ruleset["upstreams"].is_object()) {
    return out;
  }
  for (const auto& [name, u] : ruleset["upstreams"].items()) {
    (void)name;
    if (transparent_only &&
        (!u.is_object() || u.value("mode", std::string()) != "transparent")) {
      continue;
    }
    auto a = ParseUpstream(u);
    if (a && std::ranges::find(out, *a) == out.end()) {
      out.push_back(*a);
    }
  }
  return out;
}

}  // namespace

auto UpstreamsOf(const nlohmann::json& ruleset)
    -> std::vector<l7::ProxyAddr> {
  return UpstreamsWhere(ruleset, false);
}

auto TransparentUpstreamsOf(const nlohmann::json& ruleset)
    -> std::vector<l7::ProxyAddr> {
  return UpstreamsWhere(ruleset, true);
}

auto FromNodeZones(const nlohmann::json& manifest) -> std::vector<uint32_t> {
  std::vector<uint32_t> out;
  if (!manifest.is_object() || !manifest.contains("zones") ||
      !manifest["zones"].is_object()) {
    return out;
  }
  for (const auto& [name, z] : manifest["zones"].items()) {
    (void)name;
    if (z.is_object() && z.contains("hook") && z.contains("zone_id") &&
        z["zone_id"].is_number_unsigned()) {
      out.push_back(z["zone_id"].get<uint32_t>());
    }
  }
  return out;
}

auto DestroyTimeWait(const l7::Tuple& flow) -> int {
  struct {
    nlmsghdr nh;
    inet_diag_req_v2 r;
  } m{};
  auto ask = [&](uint16_t type) -> int {
    m = {};
    m.nh.nlmsg_len = sizeof(m);
    m.nh.nlmsg_type = type;
    m.nh.nlmsg_flags = NLM_F_REQUEST | (type == SOCK_DESTROY ? NLM_F_ACK : 0);
    m.r.sdiag_family = flow.family == l7::kFamilyIpv6 ? AF_INET6 : AF_INET;
    m.r.sdiag_protocol = IPPROTO_TCP;
    m.r.idiag_states = kAllBits;
    m.r.id.idiag_sport = htons(flow.sport);
    m.r.id.idiag_dport = htons(flow.dport);
    std::memcpy(m.r.id.idiag_src, flow.saddr.data(), 16);
    std::memcpy(m.r.id.idiag_dst, flow.daddr.data(), 16);
    m.r.id.idiag_cookie[0] = INET_DIAG_NOCOOKIE;
    m.r.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;
    NetlinkBytes msg(sizeof(m));
    std::memcpy(msg.data(), &m, sizeof(m));
    NetlinkBytes answer;
    int rc = Talk(NETLINK_SOCK_DIAG, msg, &answer);
    if (rc != 0 || type == SOCK_DESTROY) {
      return rc;
    }
    nlmsghdr h{};
    std::memcpy(&h, answer.data(), sizeof(h));
    if (h.nlmsg_type != SOCK_DIAG_BY_FAMILY ||
        answer.size() < NLMSG_HDRLEN + sizeof(inet_diag_msg)) {
      return -ENOENT;
    }
    inet_diag_msg d{};
    std::memcpy(&d, answer.data() + NLMSG_HDRLEN, sizeof(d));
    return d.idiag_state;
  };
  int state = ask(SOCK_DIAG_BY_FAMILY);
  if (state != kTcpTimeWait) {
    return state < 0 && state != -ENOENT ? -state : ENOENT;
  }
  int rc = ask(SOCK_DESTROY);
  return rc < 0 ? -rc : 0;
}

namespace {

/// `kOnward` from the client's own address: one more connect where a
/// TIME_WAIT socket on the tuple was in the way and was destroyed.
auto OnwardTransparent(const l7::Tuple& flow, const BrokerOps& ops,
                       uint32_t mark, l7::BrokerReply* reply) -> int {
  for (int attempt = 0; attempt < 2; ++attempt) {
    auto s = ops.transparent(flow, mark);
    if (!s) {
      reply->error = s.error();
      return -1;
    }
    int err = ops.connect(*s, flow);
    if (err == 0) {
      return *s;
    }
    ::close(*s);
    // An earlier onward leg on this 4-tuple is in TIME_WAIT, and its
    // server sent no timestamps: connect(2) cannot take it over. The
    // client's new SYN shows it has moved on.
    if (err != EADDRNOTAVAIL || attempt > 0 || ops.destroy(flow) != 0) {
      reply->error = err;
      return -1;
    }
    reply->flags |= l7::kBrokerTwDestroyed;
  }
  reply->error = EADDRNOTAVAIL;
  return -1;
}

/// `kOnward` from the source the zone's rewrites would give the flow:
/// a port the kernel picks, whose 4-tuple the claim takes.
auto OnwardRewritten(const l7::Tuple& flow, uint32_t src, uint32_t zone,
                     const BrokerState& state, const BrokerOps& ops,
                     uint32_t mark, l7::BrokerReply* reply) -> int {
  if (!state.claim) {
    reply->error = EPERM;
    return -1;
  }
  l7::Tuple leg = flow;
  leg.saddr = {};
  std::memcpy(leg.saddr.data(), &src, 4);
  for (int attempt = 0; attempt < kClaimTries; ++attempt) {
    leg.sport = 0;
    auto s = ops.transparent(leg, mark);
    if (!s) {
      reply->error = s.error();
      return -1;
    }
    leg.sport = ops.local_port(*s);
    if (leg.sport == 0 || !state.claim(leg, zone)) {
      ::close(*s);
      continue;
    }
    int err = ops.connect(*s, flow);
    if (err == 0) {
      return *s;
    }
    if (state.unclaim) {
      state.unclaim(leg);
    }
    ::close(*s);
    reply->error = err;
    return -1;
  }
  reply->error = EADDRINUSE;
  return -1;
}

/// `kProxy` to a transparent upstream: the leg from the client's own
/// address and port, its tuple TERMINATE, where the replies can come
/// back.
auto ProxyTransparent(const l7::Tuple& flow, const l7::ProxyAddr& up,
                      uint32_t zone, const BrokerState& state,
                      const BrokerOps& ops, uint32_t mark,
                      l7::BrokerReply* reply) -> int {
  auto refuse = [&state, reply](int32_t why) {
    if (state.refused_proxy) {
      state.refused_proxy();
    }
    reply->error = why;
    return -1;
  };
  // An endpoints zone's connection (the analyzer refuses the policy):
  // a pod's address answered by a proxy is answered to the pod.
  if (state.from_node && state.from_node(zone)) {
    return refuse(l7::kProxyRouteRefused);
  }
  if (up.family != flow.family) {
    return refuse(l7::kProxyFamilyRefused);
  }
  if (!state.proxy_route || !state.proxy_route(flow, up)) {
    return refuse(l7::kProxyRouteRefused);
  }
  if (!state.claim_leg) {
    return refuse(l7::kProxyTupleTaken);
  }
  l7::Tuple leg = TransparentLeg(flow, up);
  LegClaim claim = state.claim_leg(leg, zone);
  if (claim == LegClaim::kTaken) {
    return refuse(l7::kProxyTupleTaken);
  }
  int fd = OnwardTransparent(leg, ops, mark, reply);
  if (fd < 0 && claim == LegClaim::kMade && state.unclaim_leg) {
    state.unclaim_leg(leg);
  }
  return fd;
}

}  // namespace

auto AnswerBroker(const l7::BrokerRequest& req, const BrokerState& state,
                  const BrokerOps& ops, uint32_t mark, int* fd)
    -> l7::BrokerReply {
  *fd = -1;
  l7::BrokerReply reply{.op = req.op, .id = req.id, .error = 0};
  // Only for a flow the datapath terminated: f-l7 may bind no other
  // client's address, and reach nothing for any other connection.
  auto entry = state.terminated ? state.terminated(req.flow) : std::nullopt;
  if (!entry) {
    reply.error = EPERM;
    return reply;
  }
  if (req.op == l7::BrokerOp::kProxy) {
    // Only to a proxy the loaded ruleset names.
    if (!state.upstream || !state.upstream(req.upstream)) {
      reply.error = EPERM;
      return reply;
    }
    if (state.transparent && state.transparent(req.upstream)) {
      *fd = ProxyTransparent(req.flow, req.upstream, entry->l7_base, state,
                             ops, mark, &reply);
      return reply;
    }
    auto s = ops.proxy(req.upstream);
    if (s) {
      *fd = *s;
    } else {
      reply.error = s.error();
    }
    return reply;
  }
  // An endpoints zone's connection (a Kubernetes node's pods): from the
  // node's own address, to the destination the entry is keyed by. From
  // the pod's, the replies would be forwarded to the pod and never
  // reach f-l7; the node's address is what a destination the node
  // masquerades for sees anyway.
  if (state.from_node && state.from_node(entry->l7_base)) {
    // Only where the node's masquerade would have given the destination
    // the node's address anyway: never a pod, a node, the cluster's own
    // ranges or a link-local service, which would see the node where
    // they see the pod.
    if (!state.onward_allowed || !state.onward_allowed(req.flow)) {
      if (state.refused_onward) {
        state.refused_onward();
      }
      reply.error = l7::kOnwardRangeRefused;
      return reply;
    }
    // And only where its route leaves by the masquerading zone's
    // interface: a destination the ranges miss (another node's address
    // the API does not list, reached through the tunnel or WireGuard; a
    // pod's) would otherwise see the node where it should see the pod.
    if (!state.onward_route || !state.onward_route(req.flow)) {
      if (state.refused_onward) {
        state.refused_onward();
      }
      if (state.refused_onward_route) {
        state.refused_onward_route();
      }
      reply.error = l7::kOnwardRouteRefused;
      return reply;
    }
    auto s = ops.from_node(req.flow);
    if (s) {
      *fd = *s;
    } else {
      reply.error = s.error();
    }
    return reply;
  }
  // To the destination the entry is keyed by, and no other: fwd
  // connects, and f-l7 cannot (its seccomp filter).
  uint32_t src = req.flow.family == l7::kFamilyIpv4 ? OnwardSource(*entry)
                                                     : 0;
  uint32_t own = 0;
  std::memcpy(&own, req.flow.saddr.data(), 4);
  *fd = src == 0 || src == own
            ? OnwardTransparent(req.flow, ops, mark, &reply)
            : OnwardRewritten(req.flow, src, entry->l7_base, state, ops,
                              mark, &reply);
  return reply;
}

void L7Broker::Start(int sock, uint32_t mark, BrokerOps ops) {
  Stop();
  sock_ = sock;
  mark_ = mark;
  ops_ = std::move(ops);
  stop_.store(false);
  thread_ = std::thread([this] { Run(); });
}

void L7Broker::Stop() {
  stop_.store(true);
  if (thread_.joinable()) {
    thread_.join();
  }
  if (sock_ >= 0) {
    ::close(sock_);
    sock_ = -1;
  }
}

void L7Broker::SetMaps(int ct4_fd, int ct6_fd, int nat_fd) {
  std::lock_guard lock(mu_);
  for (auto [own, fd] : {std::pair{&ct4_, ct4_fd}, std::pair{&ct6_, ct6_fd},
                         std::pair{&nat_, nat_fd}}) {
    if (*own >= 0) {
      ::close(*own);
    }
    *own = fd >= 0 ? ::fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
  }
}

void L7Broker::SetUpstreams(std::vector<l7::ProxyAddr> upstreams) {
  std::lock_guard lock(mu_);
  upstreams_ = std::move(upstreams);
}

void L7Broker::SetFromNode(std::vector<uint32_t> zones) {
  std::lock_guard lock(mu_);
  from_node_ = std::move(zones);
}

void L7Broker::SetOnward(const OnwardRanges& ranges) {
  std::lock_guard lock(mu_);
  auto close_all = [](OnwardRanges* r) {
    for (auto* v : {&r->keep4, &r->keep6}) {
      for (int fd : *v) {
        if (fd >= 0) {
          ::close(fd);
        }
      }
    }
    for (int fd : {r->local4, r->local6}) {
      if (fd >= 0) {
        ::close(fd);
      }
    }
  };
  close_all(&onward_);
  auto dup = [](int fd) {
    return fd >= 0 ? ::fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
  };
  onward_ = OnwardRanges{};
  onward_.masq4 = ranges.masq4;
  onward_.masq6 = ranges.masq6;
  for (int fd : ranges.keep4) {
    onward_.keep4.push_back(dup(fd));
  }
  for (int fd : ranges.keep6) {
    onward_.keep6.push_back(dup(fd));
  }
  onward_.local4 = dup(ranges.local4);
  onward_.local6 = dup(ranges.local6);
}

void L7Broker::SetOnwardPorts(OnwardPorts ports) {
  std::lock_guard lock(mu_);
  onward_ports_ = std::move(ports);
}

void L7Broker::SetTransparent(std::vector<l7::ProxyAddr> upstreams) {
  std::lock_guard lock(mu_);
  transparent_ = std::move(upstreams);
}

void L7Broker::SetReplyPorts(std::set<int> ports) {
  std::lock_guard lock(mu_);
  reply_ports_ = std::move(ports);
}

void L7Broker::Run() {
  while (!stop_.load()) {
    pollfd p{.fd = sock_, .events = POLLIN, .revents = 0};
    int ready = ::poll(&p, 1, kBrokerPollMs);
    if (ready <= 0) {
      continue;
    }
    int error = 0;
    auto req = l7::RecvBrokerRequest(sock_, &error);
    if (!req) {
      if (error == EPROTO || error == EINTR || error == EAGAIN) {
        refused_.fetch_add(1);
        continue;
      }
      // f-l7's end is gone.
      return;
    }
    int fd = -1;
    l7::BrokerReply reply;
    {
      std::lock_guard lock(mu_);
      BrokerState state;
      state.terminated = ConntrackTerminated(ct4_, ct6_);
      state.upstream = [this](const l7::ProxyAddr& up) {
        return std::find(upstreams_.begin(), upstreams_.end(), up) !=
               upstreams_.end();
      };
      std::tie(state.claim, state.unclaim) = MapClaim(ct4_, nat_);
      state.from_node = [this](uint32_t zone) {
        return std::find(from_node_.begin(), from_node_.end(), zone) !=
               from_node_.end();
      };
      state.onward_allowed = [this](const l7::Tuple& flow) {
        return OnwardAllowed(flow, onward_, KernelOnwardLookups());
      };
      state.onward_route = [this](const l7::Tuple& flow) {
        return OnwardRouteAllowed(flow, onward_ports_, KernelRouteLookup());
      };
      state.refused_onward = [this] { refused_onward_.fetch_add(1); };
      state.refused_onward_route = [this] {
        refused_onward_route_.fetch_add(1);
      };
      state.transparent = [this](const l7::ProxyAddr& up) {
        return std::ranges::find(transparent_, up) != transparent_.end();
      };
      state.proxy_route = [this](const l7::Tuple& flow,
                                 const l7::ProxyAddr& up) {
        return ProxyRouteAllowed(flow, up, reply_ports_, KernelRouteLookup());
      };
      std::tie(state.claim_leg, state.unclaim_leg) = MapLegClaim(ct4_, ct6_);
      state.refused_proxy = [this] { refused_proxy_.fetch_add(1); };
      reply = AnswerBroker(*req, state, ops_, mark_, &fd);
    }
    (reply.error == 0 ? served_ : refused_).fetch_add(1);
    l7::SendBrokerReply(sock_, reply, fd);
    if (fd >= 0) {
      ::close(fd);
    }
  }
}

}  // namespace f
