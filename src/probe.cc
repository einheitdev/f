/// @file probe.cc
/// @brief f-probe's trace: per-hop ICMP echo over unprivileged ICMP
/// sockets, in mtr's raw output format. See probe.h.

#include "f/probe.h"

#include <arpa/inet.h>
#include <linux/errqueue.h>
#include <netdb.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <format>
#include <map>
#include <set>
#include <thread>

namespace f::probe {
namespace {

using Clock = std::chrono::steady_clock;

auto IsAddress(const std::string& s) -> bool {
  unsigned char buf[sizeof(in6_addr)];
  return inet_pton(AF_INET, s.c_str(), buf) == 1 ||
         inet_pton(AF_INET6, s.c_str(), buf) == 1;
}

auto Number(const std::string& flag, const std::string& text, int low,
            int most) -> std::expected<int, std::string> {
  if (text.empty() || text.size() > 6 ||
      text.find_first_not_of("0123456789") != std::string::npos) {
    return std::unexpected(
        std::format("{}: '{}' is not a whole number", flag, text));
  }
  const int v = std::stoi(text);
  if (v < low || v > most) {
    return std::unexpected(
        std::format("{}: {} is not from {} to {}", flag, v, low, most));
  }
  return v;
}

auto Text(const sockaddr_storage& sa) -> std::string {
  char buf[INET6_ADDRSTRLEN] = {};
  if (sa.ss_family == AF_INET) {
    const auto& s4 = reinterpret_cast<const sockaddr_in&>(sa);
    inet_ntop(AF_INET, &s4.sin_addr, buf, sizeof(buf));
  } else if (sa.ss_family == AF_INET6) {
    const auto& s6 = reinterpret_cast<const sockaddr_in6&>(sa);
    inet_ntop(AF_INET6, &s6.sin6_addr, buf, sizeof(buf));
  }
  return buf;
}

auto Text(const sockaddr* sa) -> std::string {
  sockaddr_storage ss{};
  std::memcpy(&ss, sa,
              sa->sa_family == AF_INET6 ? sizeof(sockaddr_in6)
                                        : sizeof(sockaddr_in));
  return Text(ss);
}

// One probe of a round.
struct Probe {
  int fd = -1;
  int hop = 0;
  int seq = 0;
  Clock::time_point sent;
  bool done = false;
  // What came back: the address, an error word, the round trip.
  std::string from;
  std::string what;
  long long usec = -1;
};

// What an error from the queue says.
struct Heard {
  bool ok = false;
  std::string from;
  // Empty: the hop forwarded nothing further (time exceeded).
  std::string what;
};

auto ReadError(int fd, int family) -> Heard {
  char data[512];
  char control[512];
  sockaddr_storage name{};
  iovec iov{data, sizeof(data)};
  msghdr msg{};
  msg.msg_name = &name;
  msg.msg_namelen = sizeof(name);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof(control);
  if (recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT) < 0) return {};
  for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr;
       c = CMSG_NXTHDR(&msg, c)) {
    const bool v4 = c->cmsg_level == SOL_IP && c->cmsg_type == IP_RECVERR;
    const bool v6 =
        c->cmsg_level == SOL_IPV6 && c->cmsg_type == IPV6_RECVERR;
    if (!v4 && !v6) continue;
    const auto* ee =
        reinterpret_cast<const sock_extended_err*>(CMSG_DATA(c));
    Heard h;
    if (ee->ee_origin == SO_EE_ORIGIN_ICMP && family == AF_INET) {
      h.ok = true;
      if (ee->ee_type == ICMP_TIME_EXCEEDED) {
        h.what.clear();
      } else if (ee->ee_type == ICMP_DEST_UNREACH) {
        h.what = ee->ee_code == ICMP_FRAG_NEEDED ? "fragment"
                 : ee->ee_code == ICMP_NET_ANO ||
                         ee->ee_code == ICMP_HOST_ANO ||
                         ee->ee_code == ICMP_PKT_FILTERED
                     ? "prohibited"
                     : "unreachable";
      } else {
        h.what = "unreachable";
      }
    } else if (ee->ee_origin == SO_EE_ORIGIN_ICMP6 && family == AF_INET6) {
      h.ok = true;
      if (ee->ee_type == ICMP6_TIME_EXCEEDED) {
        h.what.clear();
      } else if (ee->ee_type == ICMP6_PACKET_TOO_BIG) {
        h.what = "fragment";
      } else if (ee->ee_type == ICMP6_DST_UNREACH) {
        h.what = ee->ee_code == ICMP6_DST_UNREACH_ADMIN ? "prohibited"
                                                         : "unreachable";
      } else {
        h.what = "unreachable";
      }
    } else {
      // A local error (the message was too long to send): nothing
      // was heard from the path.
      return {};
    }
    const auto* off = SO_EE_OFFENDER(ee);
    if (off->sa_family == AF_INET || off->sa_family == AF_INET6) {
      h.from = Text(off);
    }
    return h;
  }
  return {};
}

// The address `text` as a socket address, or family 0.
auto SockOf(const std::string& text, socklen_t* len) -> sockaddr_storage {
  sockaddr_storage sa{};
  auto& s4 = reinterpret_cast<sockaddr_in&>(sa);
  auto& s6 = reinterpret_cast<sockaddr_in6&>(sa);
  if (inet_pton(AF_INET, text.c_str(), &s4.sin_addr) == 1) {
    sa.ss_family = AF_INET;
    *len = sizeof(sockaddr_in);
  } else if (inet_pton(AF_INET6, text.c_str(), &s6.sin6_addr) == 1) {
    sa.ss_family = AF_INET6;
    *len = sizeof(sockaddr_in6);
  }
  return sa;
}

}  // namespace

auto ParseTraceArgs(const std::vector<std::string>& args)
    -> std::expected<TraceOptions, std::string> {
  TraceOptions o;
  bool seen_target = false;
  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto& a = args[i];
    if (a == "--") {
      if (seen_target || i + 2 != args.size()) {
        return std::unexpected(std::string("one target after --"));
      }
      o.target = args[i + 1];
      seen_target = true;
      break;
    }
    const auto value = [&](const char* flag)
        -> std::expected<std::string, std::string> {
      if (i + 1 >= args.size()) {
        return std::unexpected(std::format("{} needs a value", flag));
      }
      return args[++i];
    };
    if (a == "-4" || a == "-6") {
      o.family = a == "-4" ? 4 : 6;
    } else if (a == "-n") {
      o.names = false;
    } else if (a == "-c" || a == "-m" || a == "-i" || a == "-W") {
      const auto v = value(a.c_str());
      if (!v) return std::unexpected(v.error());
      const auto n = a == "-c"   ? Number(a, *v, 1, 100)
                     : a == "-m" ? Number(a, *v, 1, 64)
                     : a == "-i" ? Number(a, *v, 200, 10000)
                                 : Number(a, *v, 100, 5000);
      if (!n) return std::unexpected(n.error());
      (a == "-c"   ? o.cycles
       : a == "-m" ? o.max_hops
       : a == "-i" ? o.interval_ms
                   : o.wait_ms) = *n;
    } else if (a == "-I") {
      const auto v = value("-I");
      if (!v) return std::unexpected(v.error());
      if (!IsAddress(*v)) {
        return std::unexpected(
            std::format("-I: '{}' is not an address", *v));
      }
      o.source = *v;
    } else if (!a.empty() && a.front() == '-') {
      return std::unexpected(std::format("'{}' is not an option", a));
    } else {
      if (seen_target) return std::unexpected(std::string("one target"));
      o.target = a;
      seen_target = true;
    }
  }
  if (!seen_target || o.target.empty()) {
    return std::unexpected(std::string("which target?"));
  }
  if (o.target.front() == '-' || o.target.size() > 253) {
    return std::unexpected(
        std::format("'{}' is not a target", o.target.substr(0, 80)));
  }
  return o;
}

auto RunTrace(const TraceOptions& opts,
              const std::function<void(const std::string&)>& out)
    -> std::expected<void, std::string> {
  addrinfo hints{};
  hints.ai_family = opts.family == 4   ? AF_INET
                    : opts.family == 6 ? AF_INET6
                                       : AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  addrinfo* res = nullptr;
  if (const int rc =
          getaddrinfo(opts.target.c_str(), nullptr, &hints, &res);
      rc != 0 || res == nullptr) {
    return std::unexpected(
        std::format("{}: {}", opts.target, gai_strerror(rc)));
  }
  sockaddr_storage target{};
  std::memcpy(&target, res->ai_addr, res->ai_addrlen);
  const socklen_t target_len = res->ai_addrlen;
  freeaddrinfo(res);
  const int family = target.ss_family;
  const auto target_text = Text(target);
  socklen_t source_len = 0;
  sockaddr_storage source{};
  if (!opts.source.empty()) {
    source = SockOf(opts.source, &source_len);
    if (source.ss_family != family) {
      return std::unexpected(std::format(
          "{} is not of the target's address family", opts.source));
    }
  }
  const int proto = family == AF_INET
                        ? static_cast<int>(IPPROTO_ICMP)
                        : static_cast<int>(IPPROTO_ICMPV6);
  std::map<int, std::string> hop_addr;
  std::map<std::string, std::string> names;
  std::set<std::string> asked;
  int reached = 0;
  int seq = 0;
  for (int cycle = 0; cycle < opts.cycles; ++cycle) {
    const auto start = Clock::now();
    const int limit = reached > 0 ? reached : opts.max_hops;
    std::vector<Probe> probes;
    for (int hop = 1; hop <= limit; ++hop) {
      const int fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, proto);
      if (fd < 0) {
        const int e = errno;
        for (auto& p : probes) close(p.fd);
        return std::unexpected(std::format(
            "this user may not open an ICMP socket ({}): "
            "net.ipv4.ping_group_range does not include its group",
            std::strerror(e)));
      }
      const int on = 1;
      if (family == AF_INET) {
        setsockopt(fd, SOL_IP, IP_RECVERR, &on, sizeof(on));
        setsockopt(fd, SOL_IP, IP_TTL, &hop, sizeof(hop));
      } else {
        setsockopt(fd, SOL_IPV6, IPV6_RECVERR, &on, sizeof(on));
        setsockopt(fd, SOL_IPV6, IPV6_UNICAST_HOPS, &hop, sizeof(hop));
      }
      if (source_len > 0 &&
          bind(fd, reinterpret_cast<sockaddr*>(&source), source_len) !=
              0) {
        const int e = errno;
        close(fd);
        for (auto& p : probes) close(p.fd);
        return std::unexpected(std::format(
            "cannot send from {}: {}", opts.source, std::strerror(e)));
      }
      unsigned char pkt[24] = {};
      // An echo request; the kernel sets the identifier and the
      // checksum of an ICMP socket's message.
      pkt[0] = family == AF_INET ? ICMP_ECHO : ICMP6_ECHO_REQUEST;
      const int this_seq = seq;
      seq = (seq + 1) & 0xffff;
      pkt[6] = static_cast<unsigned char>(this_seq >> 8);
      pkt[7] = static_cast<unsigned char>(this_seq & 0xff);
      std::memcpy(pkt + 8, "f-probe trace...", 16);
      Probe p;
      p.fd = fd;
      p.hop = hop;
      p.seq = this_seq;
      p.sent = Clock::now();
      if (sendto(fd, pkt, sizeof(pkt), 0,
                 reinterpret_cast<sockaddr*>(&target), target_len) < 0) {
        p.done = true;
      }
      probes.push_back(p);
    }
    const auto deadline = start + std::chrono::milliseconds(opts.wait_ms);
    while (true) {
      std::vector<pollfd> fds;
      std::vector<Probe*> which;
      for (auto& p : probes) {
        if (p.done) continue;
        fds.push_back({p.fd, POLLIN, 0});
        which.push_back(&p);
      }
      if (fds.empty()) break;
      const auto left =
          std::chrono::duration_cast<std::chrono::milliseconds>(
              deadline - Clock::now());
      if (left.count() <= 0) break;
      if (poll(fds.data(), fds.size(), static_cast<int>(left.count())) <=
          0) {
        continue;
      }
      for (std::size_t k = 0; k < fds.size(); ++k) {
        auto& p = *which[k];
        if (fds[k].revents == 0) continue;
        const auto rtt =
            std::chrono::duration_cast<std::chrono::microseconds>(
                Clock::now() - p.sent);
        std::string from;
        std::string what;
        if ((fds[k].revents & POLLERR) != 0) {
          const auto h = ReadError(p.fd, family);
          if (!h.ok) continue;
          from = h.from;
          what = h.what;
        } else {
          unsigned char buf[512];
          sockaddr_storage peer{};
          socklen_t len = sizeof(peer);
          if (recvfrom(p.fd, buf, sizeof(buf), MSG_DONTWAIT,
                       reinterpret_cast<sockaddr*>(&peer), &len) < 0) {
            continue;
          }
          from = Text(peer);
        }
        p.done = true;
        p.from = from;
        p.what = what;
        p.usec = rtt.count();
        if (from == target_text && (reached == 0 || p.hop < reached)) {
          reached = p.hop;
        }
      }
    }
    for (auto& p : probes) close(p.fd);
    // The round, once it is over: a hop past the first that reached
    // the target is the target again, and is not a hop.
    for (const auto& p : probes) {
      if (reached > 0 && p.hop > reached) continue;
      const int h = p.hop - 1;
      out(std::format("x {} {}", h, p.seq));
      if (p.from.empty()) continue;
      if (hop_addr[h] != p.from) {
        hop_addr[h] = p.from;
        out(std::format("h {} {}", h, p.from));
        if (const auto n = names.find(p.from); n != names.end()) {
          out(std::format("d {} {}", h, n->second));
        }
      }
      if (p.what.empty()) {
        out(std::format("p {} {} {}", h, p.usec, p.seq));
      } else {
        out(std::format("e {} {} {}", h, p.seq, p.what));
      }
    }
    if (opts.names) {
      for (const auto& [h, addr] : hop_addr) {
        if (addr.empty() || asked.contains(addr)) continue;
        asked.insert(addr);
        socklen_t len = 0;
        auto sa = SockOf(addr, &len);
        if (len == 0) continue;
        char host[NI_MAXHOST] = {};
        if (getnameinfo(reinterpret_cast<sockaddr*>(&sa), len, host,
                        sizeof(host), nullptr, 0, NI_NAMEREQD) != 0) {
          continue;
        }
        names[addr] = host;
        for (const auto& [h2, a2] : hop_addr) {
          if (a2 == addr) out(std::format("d {} {}", h2, host));
        }
      }
    }
    if (cycle + 1 < opts.cycles) {
      std::this_thread::sleep_until(
          start + std::chrono::milliseconds(opts.interval_ms));
    }
  }
  return {};
}

}  // namespace f::probe
