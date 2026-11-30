/// @file link_watch.cc
/// @brief See f/link_watch.h.

#include "f/link_watch.h"

#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>
#include <vector>

namespace f {

auto ParseLinkMessages(const uint8_t* buf, size_t len)
    -> std::vector<LinkEvent> {
  std::vector<LinkEvent> out;
  size_t off = 0;
  while (off + sizeof(struct nlmsghdr) <= len) {
    struct nlmsghdr nh;
    std::memcpy(&nh, buf + off, sizeof(nh));
    if (nh.nlmsg_len < sizeof(nh) || off + nh.nlmsg_len > len) break;
    const size_t msg_len = nh.nlmsg_len;
    if ((nh.nlmsg_type == RTM_NEWLINK || nh.nlmsg_type == RTM_DELLINK) &&
        msg_len >= NLMSG_LENGTH(sizeof(struct ifinfomsg))) {
      struct ifinfomsg ifi;
      std::memcpy(&ifi, buf + off + NLMSG_HDRLEN, sizeof(ifi));
      LinkEvent ev;
      ev.ifindex = ifi.ifi_index;
      ev.deleted = nh.nlmsg_type == RTM_DELLINK;
      // The attributes follow the ifinfomsg, each 4-byte aligned.
      size_t a = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(struct ifinfomsg));
      while (a + sizeof(struct rtattr) <= msg_len) {
        struct rtattr ra;
        std::memcpy(&ra, buf + off + a, sizeof(ra));
        if (ra.rta_len < sizeof(ra) || a + ra.rta_len > msg_len) break;
        if (ra.rta_type == IFLA_IFNAME) {
          const char* p =
              reinterpret_cast<const char*>(buf + off + a + RTA_LENGTH(0));
          const size_t n = ra.rta_len - RTA_LENGTH(0);
          ev.name.assign(p, strnlen(p, n));
        }
        a += RTA_ALIGN(ra.rta_len);
      }
      if (ev.ifindex > 0) out.push_back(std::move(ev));
    }
    off += NLMSG_ALIGN(msg_len);
  }
  return out;
}

LinkWatch::~LinkWatch() { Close(); }

auto LinkWatch::Open(std::string* error) -> bool {
  Close();
  fd_ = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
               NETLINK_ROUTE);
  if (fd_ < 0) {
    if (error != nullptr) *error = std::strerror(errno);
    return false;
  }
  struct sockaddr_nl sa = {};
  sa.nl_family = AF_NETLINK;
  sa.nl_groups = RTMGRP_LINK;
  if (bind(fd_, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) != 0) {
    if (error != nullptr) *error = std::strerror(errno);
    Close();
    return false;
  }
  return true;
}

auto LinkWatch::Drain() -> LinkDrain {
  LinkDrain d;
  if (fd_ < 0) return d;
  // Large enough for a burst of DELLINKs (a namespace with many links
  // going at once); a message is a few hundred bytes.
  std::vector<uint8_t> buf(64 * 1024);
  while (true) {
    ssize_t n = recv(fd_, buf.data(), buf.size(), 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == ENOBUFS) {
        d.overflowed = true;
        continue;
      }
      break;
    }
    if (n == 0) break;
    auto evs = ParseLinkMessages(buf.data(), static_cast<size_t>(n));
    d.events.insert(d.events.end(), evs.begin(), evs.end());
  }
  return d;
}

auto LinkWatch::Close() -> void {
  if (fd_ >= 0) close(fd_);
  fd_ = -1;
}

}  // namespace f
