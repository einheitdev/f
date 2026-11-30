/// @file zmtp.cc
/// @brief One request to `fd`'s control socket, without libzmq.

#include "f/cni/zmtp.h"

#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <format>
#include <vector>

namespace f::cni {
namespace {

constexpr uint8_t kFlagMore = 0x01;
constexpr uint8_t kFlagLong = 0x02;
constexpr uint8_t kFlagCommand = 0x04;

class Socket {
 public:
  explicit Socket(int fd) : fd_(fd) {}
  ~Socket() {
    if (fd_ >= 0) ::close(fd_);
  }
  Socket(const Socket&) = delete;
  auto operator=(const Socket&) -> Socket& = delete;
  auto fd() const -> int { return fd_; }

 private:
  int fd_;
};

auto Unreachable(std::string msg) -> std::unexpected<ZmtpError> {
  return std::unexpected(ZmtpError{true, std::move(msg)});
}

auto Garbled(std::string msg) -> std::unexpected<ZmtpError> {
  return std::unexpected(ZmtpError{false, std::move(msg)});
}

auto WriteAll(int fd, const void* data, size_t len)
    -> std::expected<void, ZmtpError> {
  const auto* p = static_cast<const uint8_t*>(data);
  while (len > 0) {
    const ssize_t n = ::send(fd, p, len, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      return Unreachable(std::format("send: {}", std::strerror(errno)));
    }
    p += n;
    len -= static_cast<size_t>(n);
  }
  return {};
}

auto ReadAll(int fd, void* data, size_t len)
    -> std::expected<void, ZmtpError> {
  auto* p = static_cast<uint8_t*>(data);
  while (len > 0) {
    const ssize_t n = ::recv(fd, p, len, 0);
    if (n == 0) return Unreachable("the peer closed the connection");
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return Unreachable("no answer in time");
      }
      return Unreachable(std::format("recv: {}", std::strerror(errno)));
    }
    p += n;
    len -= static_cast<size_t>(n);
  }
  return {};
}

auto SendFrame(int fd, uint8_t flags, std::string_view body)
    -> std::expected<void, ZmtpError> {
  std::vector<uint8_t> head;
  if (body.size() > 255) {
    head.push_back(flags | kFlagLong);
    uint64_t size = body.size();
    for (int i = 7; i >= 0; --i) {
      head.push_back(static_cast<uint8_t>(size >> (8 * i)));
    }
  } else {
    head.push_back(flags);
    head.push_back(static_cast<uint8_t>(body.size()));
  }
  if (auto w = WriteAll(fd, head.data(), head.size()); !w) {
    return w;
  }
  return WriteAll(fd, body.data(), body.size());
}

struct Frame {
  uint8_t flags = 0;
  std::string body;
};

auto ReadFrame(int fd) -> std::expected<Frame, ZmtpError> {
  Frame f;
  if (auto r = ReadAll(fd, &f.flags, 1); !r) {
    return std::unexpected(r.error());
  }
  if ((f.flags & ~(kFlagMore | kFlagLong | kFlagCommand)) != 0) {
    return Garbled(std::format("frame flags 0x{:02x} are not ZMTP 3",
                               f.flags));
  }
  uint64_t size = 0;
  if ((f.flags & kFlagLong) != 0) {
    std::array<uint8_t, 8> b{};
    if (auto r = ReadAll(fd, b.data(), b.size()); !r) {
      return std::unexpected(r.error());
    }
    for (uint8_t x : b) size = (size << 8) | x;
  } else {
    uint8_t b = 0;
    if (auto r = ReadAll(fd, &b, 1); !r) {
      return std::unexpected(r.error());
    }
    size = b;
  }
  // A reply from fd is a JSON document; one past a gigabyte is a peer
  // that is not fd.
  if (size > (1ULL << 30)) {
    return Garbled(std::format("a frame of {} bytes", size));
  }
  f.body.resize(size);
  if (size > 0) {
    if (auto r = ReadAll(fd, f.body.data(), size); !r) {
      return std::unexpected(r.error());
    }
  }
  return f;
}

/// The 64-byte greeting: signature, version 3.0, mechanism NULL, client.
auto Greeting() -> std::array<uint8_t, 64> {
  std::array<uint8_t, 64> g{};
  g[0] = 0xFF;
  g[9] = 0x7F;
  g[10] = 3;
  g[11] = 0;
  std::memcpy(&g[12], "NULL", 4);
  return g;
}

/// READY with one property, Socket-Type = REQ.
auto ReadyCommand() -> std::string {
  std::string body;
  body.push_back(5);
  body += "READY";
  const std::string name = "Socket-Type";
  const std::string value = "REQ";
  body.push_back(static_cast<char>(name.size()));
  body += name;
  for (int i = 3; i >= 0; --i) {
    body.push_back(static_cast<char>((value.size() >> (8 * i)) & 0xFF));
  }
  body += value;
  return body;
}

}  // namespace

auto ZmtpRequest(const std::string& socket_path, std::string_view request,
                 int timeout_ms) -> std::expected<std::string, ZmtpError> {
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (socket_path.size() >= sizeof(addr.sun_path)) {
    return Garbled(std::format("{} is too long for a socket path",
                               socket_path));
  }
  std::memcpy(addr.sun_path, socket_path.data(), socket_path.size());
  Socket sock(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
  if (sock.fd() < 0) {
    return Unreachable(std::format("socket: {}", std::strerror(errno)));
  }
  timeval tv{};
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  ::setsockopt(sock.fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(sock.fd(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (::connect(sock.fd(), reinterpret_cast<sockaddr*>(&addr),
                sizeof(addr)) != 0) {
    return Unreachable(std::format("connect {}: {}", socket_path,
                                   std::strerror(errno)));
  }

  const auto greeting = Greeting();
  if (auto w = WriteAll(sock.fd(), greeting.data(), greeting.size()); !w) {
    return std::unexpected(w.error());
  }
  std::array<uint8_t, 64> peer{};
  if (auto r = ReadAll(sock.fd(), peer.data(), peer.size()); !r) {
    return std::unexpected(r.error());
  }
  if (peer[0] != 0xFF || (peer[9] & 0x01) == 0 || peer[10] < 3) {
    return Garbled("the peer's greeting is not ZMTP 3");
  }
  if (std::memcmp(&peer[12], "NULL", 4) != 0 || peer[16] != 0) {
    return Garbled("the peer wants a security mechanism other than NULL");
  }

  if (auto w = SendFrame(sock.fd(), kFlagCommand, ReadyCommand()); !w) {
    return std::unexpected(w.error());
  }
  // The peer's READY (or ERROR). Anything else before it is a peer
  // that is not a ZMTP 3 REP socket.
  auto ready = ReadFrame(sock.fd());
  if (!ready) return std::unexpected(ready.error());
  if ((ready->flags & kFlagCommand) == 0) {
    return Garbled("the peer sent a message before its READY");
  }
  if (ready->body.starts_with("\x05" "ERROR")) {
    return Garbled("the peer refused the handshake");
  }
  if (!ready->body.starts_with("\x05" "READY")) {
    return Garbled("the peer's first command is not READY");
  }

  // REQ: an empty delimiter, then the request.
  if (auto w = SendFrame(sock.fd(), kFlagMore, ""); !w) {
    return std::unexpected(w.error());
  }
  if (auto w = SendFrame(sock.fd(), 0, request); !w) {
    return std::unexpected(w.error());
  }

  bool delimited = false;
  std::string reply;
  for (;;) {
    auto f = ReadFrame(sock.fd());
    if (!f) return std::unexpected(f.error());
    // A command mid-conversation (a PING, if the peer was configured
    // with heartbeats) carries no message.
    if ((f->flags & kFlagCommand) != 0) continue;
    const bool more = (f->flags & kFlagMore) != 0;
    if (!delimited) {
      if (!f->body.empty() || !more) {
        return Garbled("the reply has no empty delimiter frame");
      }
      delimited = true;
      continue;
    }
    reply += f->body;
    if (!more) break;
  }
  return reply;
}

}  // namespace f::cni
