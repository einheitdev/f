/// @file l7_host.cc
/// @brief fwd's half of f-l7; see f/l7_host.h.

#include "f/l7_host.h"

#include <fcntl.h>
#include <grp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <spdlog/spdlog.h>

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>

#include "f/l7/handoff.h"
#include "f/l7/raw_socket.h"
#include "f/l7_abi.h"

namespace f {

namespace {

// The handoff socket: owner-only while it is bound, then the group's.
constexpr mode_t kBindUmask = 0177;
constexpr mode_t kSocketMode = 0660;
constexpr int kBacklog = 4;
constexpr size_t kPeerProbe = 64;

auto ReadWhole(const std::string& path) -> std::optional<std::string> {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return std::nullopt;
  }
  std::ostringstream out;
  out << in.rdbuf();
  return out.str();
}

void CloseFd(int* fd) {
  if (*fd >= 0) {
    ::close(*fd);
    *fd = -1;
  }
}

}  // namespace

auto L7OfferDocument(const ZoneBundleHandles& bundle,
                     const std::string& bundle_dir, uint32_t mark,
                     const L7FileReader& read) -> nlohmann::json {
  if (bundle.l7_manifest.is_null()) {
    return nullptr;
  }
  std::string path =
      (std::filesystem::path(bundle_dir) / "l7.json").string();
  auto text = read(path);
  if (!text) {
    spdlog::error("f-l7: {} cannot be read; f-l7 keeps the ruleset it has",
                  path);
    return nullptr;
  }
  nlohmann::json doc;
  doc["abi"] = l7::kEventVersion;
  doc["mark"] = mark;
  doc["bundle"] = bundle_dir;
  doc["zones"] = bundle.l7_manifest.value("zones", nlohmann::json::object());
  doc["ruleset"] = *text;
  // The tables' entries, by path: f-l7 opens no file of fwd's.
  nlohmann::json tables = nlohmann::json::object();
  auto ruleset = nlohmann::json::parse(*text, nullptr, false);
  if (ruleset.is_object() && ruleset.contains("tables") &&
      ruleset["tables"].is_object()) {
    for (const auto& [id, t] : ruleset["tables"].items()) {
      if (!t.is_object() || !t.contains("source") ||
          !t["source"].is_string()) {
        continue;
      }
      auto source = t["source"].get<std::string>();
      if (auto entries = read(source)) {
        tables[source] = *entries;
      }
    }
  }
  doc["tables"] = std::move(tables);
  return doc;
}

L7Host::~L7Host() { Stop(); }

auto L7Host::Start(const L7Settings& settings)
    -> std::expected<void, std::string> {
  settings_ = settings;
  if (!settings_.enabled) {
    return {};
  }
  auto raw = l7::MakeRawSockets(settings_.mark);
  if (!raw) {
    return std::unexpected(raw.error());
  }
  raw4_ = raw->first;
  raw6_ = raw->second;
  std::filesystem::path path(settings_.socket);
  std::error_code ec;
  std::filesystem::create_directories(path.parent_path(), ec);
  ::unlink(path.c_str());
  listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (listen_fd_ < 0) {
    return std::unexpected(std::format("socket: {}", std::strerror(errno)));
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (settings_.socket.size() >= sizeof(addr.sun_path)) {
    return std::unexpected("l7.socket: the path is too long");
  }
  std::ranges::copy(settings_.socket, std::begin(addr.sun_path));
  // Nobody may connect before the permissions are the ones meant.
  mode_t old = ::umask(kBindUmask);
  // bind(2) takes the generic address.
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  int bound = ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr),
                     sizeof(addr));
  ::umask(old);
  if (bound != 0 || ::listen(listen_fd_, kBacklog) != 0) {
    return std::unexpected(std::format("{}: {}", settings_.socket,
                                       std::strerror(errno)));
  }
  // Whoever connects gets raw sockets and the conntrack maps: the
  // f-l7 unit's group alone, else root alone.
  if (!settings_.group.empty()) {
    if (group* g = ::getgrnam(settings_.group.c_str())) {
      if (::chown(settings_.socket.c_str(), static_cast<uid_t>(-1),
                  g->gr_gid) == 0) {
        ::chmod(settings_.socket.c_str(), kSocketMode);
      }
    } else {
      spdlog::info("f-l7: no group '{}' on this box; {} is root's alone",
                   settings_.group, settings_.socket);
    }
  }
  spdlog::info("f-l7: handing off at {} (mark 0x{:x})", settings_.socket,
               settings_.mark);
  return {};
}

void L7Host::Stop() {
  DropPeer();
  if (listen_fd_ >= 0) {
    CloseFd(&listen_fd_);
    ::unlink(settings_.socket.c_str());
  }
  CloseFd(&raw4_);
  CloseFd(&raw6_);
}

void L7Host::DropPeer() {
  CloseFd(&peer_fd_);
  CloseFd(&drops_fd_);
  CloseFd(&peer_drops_fd_);
}

void L7Host::Offer(const ZoneBundleHandles& bundle,
                   const std::string& bundle_dir) {
  if (!settings_.enabled) {
    return;
  }
  offer_ = L7OfferDocument(bundle, bundle_dir, settings_.mark, ReadWhole);
  offer_fds_.clear();
  if (offer_.is_null()) {
    return;
  }
  // The mark the egress programs skip, beside the heartbeat.
  if (bundle.l7_cfg_fd >= 0) {
    uint32_t slot = l7::kCfgMark;
    uint64_t value = settings_.mark;
    if (bpf_map_update_elem(bundle.l7_cfg_fd, &slot, &value, BPF_ANY) != 0) {
      spdlog::warn("f-l7: writing the mark into {}: {}", l7::kCfgMap,
                   std::strerror(errno));
    }
  }
  for (size_t r = 0; r < l7::kRingMaps.size(); ++r) {
    offer_fds_.emplace_back(std::string(l7::kRingMaps.at(r)),
                            bundle.l7_ring_fds.at(r));
  }
  offer_fds_.emplace_back(std::string(l7::kFdConntrack), bundle.conntrack_fd);
  offer_fds_.emplace_back(std::string(l7::kFdConntrack6),
                          bundle.conntrack6_fd);
  offer_fds_.emplace_back(std::string(l7::kFdCfg), bundle.l7_cfg_fd);
  offer_fds_.emplace_back(std::string(l7::kFdStats), bundle.l7_stats_fd);
  offer_fds_.emplace_back(std::string(l7::kFdRaw4), raw4_);
  offer_fds_.emplace_back(std::string(l7::kFdRaw6), raw6_);
  SendOffer();
}

void L7Host::SendOffer() {
  if (peer_fd_ < 0 || offer_.is_null()) {
    return;
  }
  std::vector<l7::NamedFd> fds;
  for (const auto& [name, fd] : offer_fds_) {
    if (fd >= 0) {
      fds.push_back({name, fd});
    }
  }
  if (peer_drops_fd_ >= 0) {
    fds.push_back({std::string(l7::kFdDrops), peer_drops_fd_});
  }
  // Blocking for the send alone: a handoff is a few descriptors and
  // the ruleset, and f-l7 reads it at once.
  // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg): fcntl(2).
  int flags = ::fcntl(peer_fd_, F_GETFL);
  ::fcntl(peer_fd_, F_SETFL, flags & ~O_NONBLOCK);
  auto sent = l7::SendHandoff(peer_fd_, offer_, fds);
  ::fcntl(peer_fd_, F_SETFL, flags);
  // NOLINTEND(cppcoreguidelines-pro-type-vararg)
  if (!sent) {
    last_error_ = sent.error();
    spdlog::warn("f-l7: handoff failed: {}; waiting for f-l7 to reconnect",
                 sent.error());
    DropPeer();
    return;
  }
  ++handoffs_;
  spdlog::info("f-l7: handed off {} descriptors and the ruleset of {}",
               fds.size(), offer_.value("bundle", std::string{}));
}

void L7Host::OnListen() {
  int fd = ::accept4(listen_fd_, nullptr, nullptr,
                     SOCK_CLOEXEC | SOCK_NONBLOCK);
  if (fd < 0) {
    return;
  }
  ucred cred{};
  socklen_t len = sizeof(cred);
  ::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len);
  if (peer_fd_ >= 0) {
    spdlog::info("f-l7: a new connection replaces the one before");
  }
  DropPeer();
  peer_fd_ = fd;
  ++connections_;
  std::array<int, 2> pair{-1, -1};
  if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair.data()) == 0) {
    drops_fd_ = pair[0];
    peer_drops_fd_ = pair[1];
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): fcntl(2).
    ::fcntl(drops_fd_, F_SETFL, ::fcntl(drops_fd_, F_GETFL) | O_NONBLOCK);
  }
  spdlog::info("f-l7 connected (pid {}, uid {})", cred.pid, cred.uid);
  SendOffer();
}

void L7Host::OnPeer() {
  std::array<char, kPeerProbe> buf{};
  ssize_t r = ::recv(peer_fd_, buf.data(), buf.size(), MSG_DONTWAIT);
  if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
    spdlog::warn("f-l7 disconnected; held flows meet the fail mode once its "
                 "heartbeat is a second old");
    DropPeer();
  }
}

auto L7Host::DrainDrops(std::vector<DropRecord>* out) const -> size_t {
  size_t refused = 0;
  if (drops_fd_ < 0) {
    return 0;
  }
  std::array<uint8_t, kDropEventSize + 1 + kDropNameMax> buf{};
  while (true) {
    ssize_t r = ::recv(drops_fd_, buf.data(), buf.size(), MSG_DONTWAIT);
    if (r <= 0) {
      break;
    }
    auto rec = DecodeDropRecord(
        std::span<const uint8_t>(buf.data(), static_cast<size_t>(r)));
    if (rec && rec->hook == kDropHookL7) {
      out->push_back(std::move(*rec));
    } else {
      ++refused;
    }
  }
  return refused;
}

auto L7Host::Status() const -> nlohmann::json {
  return {{"enabled", settings_.enabled},
          {"connected", peer_fd_ >= 0},
          {"offering", !offer_.is_null()},
          {"connections", connections_},
          {"handoffs", handoffs_},
          {"mark", settings_.mark},
          {"socket", settings_.socket},
          {"last_error", last_error_}};
}

}  // namespace f
