/// @file link_watch.h
/// @brief Link deletions from RTNETLINK, for endpoints whose veth went.
///
/// A pod deleted without a CNI DEL -- the runtime crashed, the node was
/// hard-reset under the kubelet, an operator ran `ip netns del` -- takes
/// its veth with it, and the kernel takes the tc programs with the veth.
/// What is left is `fd`'s own state: the endpoint record, its identity
/// in `fwl_endpoints` and its addresses in `fwl_ep_addr4`/`6`. The
/// address entries are the dangerous part. The address belongs to the
/// pod CIDR's allocator again, and the next pod given it would be
/// refused (`fd` still names the dead endpoint as its owner) or, worse,
/// delivered to by an ifindex the kernel may hand to some other veth.
///
/// So `fd` subscribes to RTMGRP_LINK and drops an endpoint the moment
/// its interface is deleted. The kernel's ifindex, not the name, is the
/// match: a veth made again under the same name has a new ifindex, and
/// its DELLINK must not take the new endpoint's record. A full netlink
/// buffer (ENOBUFS) loses events; the answer to that is a rescan of
/// every endpoint against the kernel, which is also run periodically as
/// a backstop.

#ifndef INCLUDE_F_LINK_WATCH_H_
#define INCLUDE_F_LINK_WATCH_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace f {

/// One link message, as much of it as the watcher needs.
struct LinkEvent {
  int ifindex = 0;
  /// IFLA_IFNAME, or empty when the message carries none.
  std::string name;
  /// RTM_DELLINK. RTM_NEWLINK otherwise.
  bool deleted = false;
};

/// Parse a buffer of netlink messages (one recv) into link events.
/// Messages that are not RTM_NEWLINK / RTM_DELLINK, and malformed ones,
/// are skipped. Pure, for the tests.
auto ParseLinkMessages(const uint8_t* buf, size_t len)
    -> std::vector<LinkEvent>;

/// What one Drain() read.
struct LinkDrain {
  std::vector<LinkEvent> events;
  /// The kernel dropped messages (ENOBUFS): the caller must rescan.
  bool overflowed = false;
};

/// A NETLINK_ROUTE socket subscribed to link changes, non-blocking.
class LinkWatch {
 public:
  LinkWatch() = default;
  ~LinkWatch();
  LinkWatch(const LinkWatch&) = delete;
  auto operator=(const LinkWatch&) -> LinkWatch& = delete;

  /// Open and bind the socket. False (and errno-derived text in
  /// `error`) on failure; the caller carries on without it and relies
  /// on the periodic rescan.
  auto Open(std::string* error) -> bool;
  /// The socket, for poll(2); -1 when not open.
  auto Fd() const -> int { return fd_; }
  /// Read everything queued, without blocking.
  auto Drain() -> LinkDrain;
  /// Close the socket.
  auto Close() -> void;

 private:
  int fd_ = -1;
};

}  // namespace f

#endif  // INCLUDE_F_LINK_WATCH_H_
