/// @file l7_gateway_host.cc
/// @brief fwd's half of Gateway API TLS passthrough (f/l7_gateway_host.h).

#include "f/l7_gateway_host.h"

#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <format>
#include <utility>
#include <vector>

#include <spdlog/spdlog.h>

#include "f/l7_term.h"

namespace f {

namespace {

constexpr int kBrokerPollMs = 200;
constexpr int kBacklog = 1024;

void CloseFd(int* fd) {
  if (*fd >= 0) {
    ::close(*fd);
    *fd = -1;
  }
}

/// A listener of `af` at `port` on every address, non-blocking; for
/// AF_INET6 one that takes IPv4 too.
auto Listen(int af, uint16_t port) -> std::expected<int, int> {
  int fd = ::socket(af, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return std::unexpected(errno);
  }
  int one = 1;
  int zero = 0;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_storage ss{};
  socklen_t len = 0;
  if (af == AF_INET6) {
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
    sockaddr_in6 sin6{};
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(port);
    sin6.sin6_addr = in6addr_any;
    std::memcpy(&ss, &sin6, sizeof(sin6));
    len = sizeof(sin6);
  } else {
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    std::memcpy(&ss, &sin, sizeof(sin));
    len = sizeof(sin);
  }
  // bind(2) takes the generic address.
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  if (::bind(fd, reinterpret_cast<sockaddr*>(&ss), len) != 0 ||
      ::listen(fd, kBacklog) != 0) {
    int err = errno;
    ::close(fd);
    return std::unexpected(err);
  }
  return fd;
}

}  // namespace

auto EndpointOf(const l7::ProxyAddr& to) -> l7::GatewayEndpoint {
  l7::GatewayEndpoint e;
  e.family = to.family;
  e.addr = to.addr;
  e.port = to.port;
  return e;
}

auto AnswerGatewayBroker(
    const l7::BrokerRequest& req, const l7::GatewayConfig* config,
    const std::function<std::expected<int, int>(const l7::ProxyAddr&)>& open,
    int* fd) -> l7::BrokerReply {
  *fd = -1;
  l7::BrokerReply reply{.op = req.op, .id = req.id, .error = 0};
  // A connection came in by the listener at its destination port: only
  // an endpoint that listener's routes name, never anywhere else.
  if (req.op != l7::BrokerOp::kBackend || config == nullptr ||
      !l7::ListenerReaches(*config, req.flow.dport, EndpointOf(req.upstream))) {
    reply.error = l7::kBackendRefused;
    return reply;
  }
  auto s = open(req.upstream);
  if (s) {
    *fd = *s;
  } else {
    reply.error = s.error();
  }
  return reply;
}

void GatewayBroker::Start(int sock, Open open) {
  Stop();
  sock_ = sock;
  open_ = std::move(open);
  stop_.store(false);
  thread_ = std::thread([this] { Run(); });
}

void GatewayBroker::Stop() {
  stop_.store(true);
  if (thread_.joinable()) {
    thread_.join();
  }
  CloseFd(&sock_);
}

void GatewayBroker::SetConfig(
    std::shared_ptr<const l7::GatewayConfig> config) {
  std::lock_guard lock(mu_);
  config_ = std::move(config);
}

void GatewayBroker::Run() {
  while (!stop_.load()) {
    pollfd p{.fd = sock_, .events = POLLIN, .revents = 0};
    if (::poll(&p, 1, kBrokerPollMs) <= 0) {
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
    std::shared_ptr<const l7::GatewayConfig> config;
    {
      std::lock_guard lock(mu_);
      config = config_;
    }
    int fd = -1;
    auto reply = AnswerGatewayBroker(*req, config.get(), open_, &fd);
    (reply.error == 0 ? served_ : refused_).fetch_add(1);
    l7::SendBrokerReply(sock_, reply, fd);
    if (fd >= 0) {
      ::close(fd);
    }
  }
}

auto MakeGatewayListener(uint16_t port) -> std::expected<int, int> {
  auto six = Listen(AF_INET6, port);
  if (six) {
    return six;
  }
  // A node without IPv6 (or with it off) takes IPv4 alone.
  if (six.error() == EAFNOSUPPORT || six.error() == EADDRNOTAVAIL) {
    return Listen(AF_INET, port);
  }
  return six;
}

L7Gateway::L7Gateway()
    : L7Gateway(MakeGatewayListener, l7::SendHandoff, OpenProxy) {}

L7Gateway::L7Gateway(GatewayListen listen, GatewaySend send,
                     GatewayBroker::Open open)
    : listen_(std::move(listen)),
      send_(std::move(send)),
      open_(std::move(open)) {}

L7Gateway::~L7Gateway() { Disconnected(); }

auto L7Gateway::Set(const nlohmann::json& request)
    -> std::expected<void, std::string> {
  if (!request.is_object() || !request.contains("gateway")) {
    return std::unexpected(
        R"(expected {"gateway": <the document>, "digest": "..."})");
  }
  auto parsed = l7::ParseGatewayConfig(request["gateway"]);
  if (!parsed) {
    return std::unexpected(parsed.error());
  }
  doc_ = request["gateway"];
  digest_ = request.value("digest", std::string());
  config_ = std::make_shared<const l7::GatewayConfig>(std::move(*parsed));
  broker_.SetConfig(config_);
  if (peer_ >= 0) {
    Sync();
  }
  return {};
}

void L7Gateway::Connected(int peer) {
  Disconnected();
  if (peer < 0) {
    return;
  }
  peer_ = peer;
  std::array<int, 2> pair{-1, -1};
  if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) ==
      0) {
    peer_broker_ = pair[1];
    broker_.SetConfig(config_);
    broker_.Start(pair[0], open_);
  }
  if (config_) {
    Sync();
  }
}

void L7Gateway::Disconnected() {
  peer_ = -1;
  broker_.Stop();
  CloseFd(&peer_broker_);
  CloseAll();
}

void L7Gateway::CloseAll() {
  for (auto& [port, fd] : listeners_) {
    (void)port;
    int one = fd;
    drained_ += DrainListeners(std::span<const int>(&one, 1));
    ::close(fd);
  }
  listeners_.clear();
}

void L7Gateway::Sync() {
  std::map<uint16_t, int> next;
  errors_.clear();
  for (const auto& l : config_->listeners) {
    if (auto it = listeners_.find(l.port); it != listeners_.end()) {
      next[l.port] = it->second;
      listeners_.erase(it);
      continue;
    }
    auto fd = listen_(l.port);
    if (!fd) {
      errors_[l.port] = std::strerror(fd.error());
      spdlog::warn("gateway: {} cannot listen on node port {}: {}", l.name,
                   l.port, std::strerror(fd.error()));
      continue;
    }
    next[l.port] = *fd;
  }
  std::vector<l7::NamedFd> fds;
  for (const auto& [port, fd] : next) {
    fds.push_back({std::format("{}{}", l7::kFdGateway, port), fd});
  }
  if (peer_broker_ >= 0) {
    fds.push_back({std::string(l7::kFdGatewayBroker), peer_broker_});
  }
  nlohmann::json doc = {{"update", l7::kUpdateGateway}, {"gateway", doc_}};
  // Blocking for the send alone, as a handoff is sent.
  // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg): fcntl(2).
  int flags = ::fcntl(peer_, F_GETFL);
  if (flags >= 0) {
    ::fcntl(peer_, F_SETFL, flags & ~O_NONBLOCK);
  }
  auto sent = send_(peer_, doc, fds);
  if (flags >= 0) {
    ::fcntl(peer_, F_SETFL, flags);
  }
  // NOLINTEND(cppcoreguidelines-pro-type-vararg)
  // The ports no listener of the document has any more: what they
  // queued is reset, and they are closed once f-l7 has the set without
  // them (its copies it closes on taking the update).
  CloseAll();
  listeners_ = std::move(next);
  if (!sent) {
    last_error_ = sent.error();
    spdlog::warn("gateway: the update to f-l7 failed: {}", sent.error());
    return;
  }
  ++updates_;
  spdlog::info("gateway: f-l7 serves {} listener(s) on node ports{}",
               listeners_.size(), [&] {
                 std::string s;
                 for (const auto& [port, fd] : listeners_) {
                   (void)fd;
                   s += std::format(" {}", port);
                 }
                 return s;
               }());
}

auto L7Gateway::Status() const -> nlohmann::json {
  nlohmann::json ls = nlohmann::json::array();
  if (config_) {
    for (const auto& l : config_->listeners) {
      nlohmann::json one = {{"port", l.port},
                            {"name", l.name},
                            {"routes", l.routes.size()},
                            {"listening", listeners_.contains(l.port)}};
      if (auto e = errors_.find(l.port); e != errors_.end()) {
        one["error"] = e->second;
      }
      ls.push_back(one);
    }
  }
  return {{"configured", config_ != nullptr},
          {"digest", digest_},
          {"serving", peer_ >= 0},
          {"listeners", ls},
          {"updates", updates_},
          {"drained", drained_},
          {"broker_served", broker_.Served()},
          {"broker_refused", broker_.Refused()},
          {"last_error", last_error_}};
}

}  // namespace f
