/// @file handoff.cc
/// @brief The handoff from fwd to f-l7, and the drop events back.

#include "f/l7/handoff.h"

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <format>
#include <optional>
#include <utility>

#include "f/l7/ruleset.h"

namespace f::l7 {

namespace {

struct Header {
  uint32_t magic;
  uint32_t version;
  uint32_t length;
};

static_assert(sizeof(Header) == 3 * sizeof(uint32_t));

/// One drop record as `drop_abi.FORMAT` lays it out (version 3).
struct DropWire {
  uint32_t magic;
  uint16_t version;
  uint16_t size;
  uint64_t ts_ns;
  uint32_t zone_id;
  uint32_t rule;
  uint32_t ifindex;
  uint8_t hook;
  uint8_t family;
  uint8_t proto;
  uint8_t tcp_flags;
  uint16_t sport;
  uint16_t dport;
  decltype(Tuple::saddr) src;
  decltype(Tuple::daddr) dst;
  uint32_t policy_id;
};

// drop_abi.FORMAT's offsets, which include/f/drop_events.h reads.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)
static_assert(sizeof(DropWire) == kDropRecordSize);
static_assert(offsetof(DropWire, hook) == 28);
static_assert(offsetof(DropWire, src) == 36);
static_assert(offsetof(DropWire, policy_id) == 68);
// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

auto SendAll(int sock, std::span<const std::byte> data) -> int {
  while (!data.empty()) {
    ssize_t w = ::send(sock, data.data(), data.size(), MSG_NOSIGNAL);
    if (w < 0) {
      if (errno == EINTR) {
        continue;
      }
      return errno;
    }
    data = data.subspan(static_cast<size_t>(w));
  }
  return 0;
}

auto RecvAll(int sock, std::span<std::byte> data) -> int {
  while (!data.empty()) {
    ssize_t r = ::recv(sock, data.data(), data.size(), 0);
    if (r < 0) {
      if (errno == EINTR) {
        continue;
      }
      return errno;
    }
    if (r == 0) {
      return EPIPE;
    }
    data = data.subspan(static_cast<size_t>(r));
  }
  return 0;
}

}  // namespace

auto Handoff::Fd(std::string_view name) const -> int {
  for (const auto& f : fds) {
    if (f.name == name) {
      return f.fd;
    }
  }
  return -1;
}

void Handoff::CloseAll() {
  for (auto& f : fds) {
    if (f.fd >= 0) {
      ::close(f.fd);
      f.fd = -1;
    }
  }
}

auto SendHandoff(int sock, nlohmann::json doc, std::span<const NamedFd> fds)
    -> std::expected<void, std::string> {
  if (fds.size() > kHandoffFdsMax) {
    return std::unexpected(std::format("{} descriptors, at most {}",
                                       fds.size(), kHandoffFdsMax));
  }
  auto names = nlohmann::json::array();
  for (const auto& f : fds) {
    names.push_back(f.name);
  }
  doc["fds"] = std::move(names);
  std::string body = doc.dump();
  if (body.size() > kHandoffMax) {
    return std::unexpected(std::format("a document of {} bytes, at most {}",
                                       body.size(), kHandoffMax));
  }
  Header h{.magic = kHandoffMagic,
           .version = kHandoffVersion,
           .length = static_cast<uint32_t>(body.size())};
  iovec iov{.iov_base = &h, .iov_len = sizeof(h)};
  msghdr msg{};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  std::array<char, CMSG_SPACE(sizeof(int) * kHandoffFdsMax)> control{};
  // The cmsg(3) macros are pointer arithmetic over the control buffer.
  // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
  if (!fds.empty()) {
    msg.msg_control = control.data();
    msg.msg_controllen = CMSG_SPACE(sizeof(int) * fds.size());
    cmsghdr* cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int) * fds.size());
    std::vector<int> raw;
    raw.reserve(fds.size());
    for (const auto& f : fds) {
      raw.push_back(f.fd);
    }
    std::memcpy(CMSG_DATA(cm), raw.data(), sizeof(int) * raw.size());
  }
  // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
  ssize_t w = -1;
  while ((w = ::sendmsg(sock, &msg, MSG_NOSIGNAL)) < 0 && errno == EINTR) {
  }
  if (w < 0) {
    return std::unexpected(std::format("send: {}", std::strerror(errno)));
  }
  // The header's rest, should the socket have taken part of it.
  auto header = std::as_bytes(std::span(&h, 1));
  if (auto err = SendAll(sock, header.subspan(static_cast<size_t>(w)))) {
    return std::unexpected(std::format("send: {}", std::strerror(err)));
  }
  if (auto err = SendAll(sock, std::as_bytes(std::span(body)))) {
    return std::unexpected(std::format("send: {}", std::strerror(err)));
  }
  return {};
}

auto RecvHandoff(int sock) -> std::expected<Handoff, std::string> {
  Handoff out;
  Header h{};
  iovec iov{.iov_base = &h, .iov_len = sizeof(h)};
  msghdr msg{};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  std::array<char, CMSG_SPACE(sizeof(int) * kHandoffFdsMax)> control{};
  msg.msg_control = control.data();
  msg.msg_controllen = control.size();
  ssize_t r = -1;
  while ((r = ::recvmsg(sock, &msg, MSG_CMSG_CLOEXEC | MSG_WAITALL)) < 0 &&
         errno == EINTR) {
  }
  if (r == 0) {
    return std::unexpected("closed");
  }
  if (r < 0) {
    return std::unexpected(std::format("receive: {}", std::strerror(errno)));
  }
  std::vector<int> received;
  // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
  for (cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm != nullptr;
       cm = CMSG_NXTHDR(&msg, cm)) {
    if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
      size_t n = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
      size_t at = received.size();
      received.resize(at + n);
      std::memcpy(received.data() + at, CMSG_DATA(cm), n * sizeof(int));
    }
  }
  // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
  auto fail = [&](std::string why) -> std::expected<Handoff, std::string> {
    for (int fd : received) {
      ::close(fd);
    }
    return std::unexpected(std::move(why));
  };
  if ((msg.msg_flags & MSG_CTRUNC) != 0) {
    return fail("more descriptors than a handoff carries");
  }
  auto header = std::as_writable_bytes(std::span(&h, 1));
  if (auto err = RecvAll(sock, header.subspan(static_cast<size_t>(r)))) {
    return fail(std::format("receive: {}", std::strerror(err)));
  }
  if (h.magic != kHandoffMagic) {
    return fail("not a handoff (magic)");
  }
  if (h.version != kHandoffVersion) {
    return fail(std::format("a handoff of version {}, this f-l7 reads {}",
                            h.version, kHandoffVersion));
  }
  if (h.length > kHandoffMax) {
    return fail(std::format("a document of {} bytes", h.length));
  }
  std::string body(h.length, '\0');
  if (auto err = RecvAll(sock, std::as_writable_bytes(std::span(body)))) {
    return fail(std::format("receive: {}", std::strerror(err)));
  }
  auto doc = nlohmann::json::parse(body, nullptr, false);
  if (doc.is_discarded() || !doc.is_object() || !doc.contains("fds") ||
      !doc["fds"].is_array()) {
    return fail("a document that is not a handoff's");
  }
  const auto& names = doc["fds"];
  if (names.size() != received.size()) {
    return fail(std::format("{} descriptors named, {} came", names.size(),
                            received.size()));
  }
  for (size_t i = 0; i < names.size(); ++i) {
    if (!names[i].is_string()) {
      return fail("a descriptor name that is not a string");
    }
    out.fds.push_back({names[i].get<std::string>(), received[i]});
  }
  out.doc = std::move(doc);
  return out;
}

auto PolicyOf(const nlohmann::json& doc)
    -> std::expected<Policy, std::string> {
  if (!doc.contains("ruleset") || !doc["ruleset"].is_string()) {
    return std::unexpected("the handoff has no ruleset");
  }
  auto ruleset = LoadRuleset(doc["ruleset"].get<std::string>());
  if (!ruleset) {
    return std::unexpected("l7.json: " + ruleset.error());
  }
  nlohmann::json files = doc.contains("tables") &&
                                       doc["tables"].is_object()
                                   ? doc["tables"]
                                   : nlohmann::json::object();
  auto read = [&files](const std::string& path) -> std::optional<std::string> {
    auto it = files.find(path);
    if (it == files.end() || !it->is_string()) {
      return std::nullopt;
    }
    return it->get<std::string>();
  };
  auto tables = LoadTables(*ruleset, read);
  if (!tables) {
    return std::unexpected(tables.error());
  }
  Policy p;
  p.ruleset = std::move(*ruleset);
  p.tables = std::move(*tables);
  return p;
}

auto IsTableUpdate(const nlohmann::json& doc) -> bool {
  return doc.is_object() && doc.contains("update") &&
         doc["update"].is_string() &&
         doc["update"].get<std::string>() == kUpdateTables;
}

auto IsRulesetOffer(const nlohmann::json& doc) -> bool {
  return doc.is_object() && doc.contains("update") &&
         doc["update"].is_string() &&
         doc["update"].get<std::string>() == kUpdateRuleset;
}

auto IsGatewayUpdate(const nlohmann::json& doc) -> bool {
  return doc.is_object() && doc.contains("update") &&
         doc["update"].is_string() &&
         doc["update"].get<std::string>() == kUpdateGateway;
}

auto HelloHoldsProxy(const nlohmann::json& doc) -> bool {
  if (!IsHello(doc) || !doc.contains(kHelloProxyHold)) {
    return false;
  }
  const auto& v = doc[kHelloProxyHold];
  return v.is_number_integer() && v.get<int>() >= kProxyHoldVersion;
}

auto IsProxyHoldUpdate(const nlohmann::json& doc) -> bool {
  return doc.is_object() && doc.contains("update") &&
         doc["update"].is_string() &&
         doc["update"].get<std::string>() == kUpdateProxyHold;
}

auto IsHello(const nlohmann::json& doc) -> bool {
  return doc.is_object() && doc.contains(kHello) &&
         doc[kHello].is_number_integer();
}

auto HandoffWhole(int sock) -> bool {
  Header h{};
  ssize_t r = ::recv(sock, &h, sizeof(h), MSG_PEEK | MSG_DONTWAIT);
  if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                 errno != EINTR)) {
    // The end of the stream, or an error: the read says which.
    return true;
  }
  if (r < static_cast<ssize_t>(sizeof(h))) {
    return false;
  }
  if (h.magic != kHandoffMagic || h.length > kHandoffMax) {
    // None: the read refuses it.
    return true;
  }
  int queued = 0;
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): ioctl(2).
  if (::ioctl(sock, FIONREAD, &queued) != 0) {
    return true;
  }
  return static_cast<size_t>(queued) >= sizeof(h) + h.length;
}

auto ApplyTableUpdate(const Policy& policy, const nlohmann::json& doc)
    -> std::expected<Policy, std::string> {
  if (!IsTableUpdate(doc) || !doc.contains("tables") ||
      !doc["tables"].is_object()) {
    return std::unexpected("not a table update");
  }
  const auto& files = doc["tables"];
  Policy next = policy;
  for (const auto& [id, info] : next.ruleset.tables) {
    auto it = files.find(info.source);
    if (it == files.end() || !it->is_string()) {
      continue;
    }
    next.tables.Clear(id);
    if (auto r = ParseTable(info, it->get<std::string>(), &next.tables);
        !r) {
      return std::unexpected(r.error());
    }
  }
  return next;
}

auto EncodeDropNotice(const DropNotice& notice) -> std::vector<uint8_t> {
  // drop_abi.MAGIC ("FDRP"), VERSION; the name after the record.
  constexpr uint32_t kMagic = 0x46445250U;
  constexpr uint16_t kVersion = 3;
  DropWire w{};
  w.magic = kMagic;
  w.version = kVersion;
  w.size = static_cast<uint16_t>(kDropRecordSize);
  w.ts_ns = notice.ts_ns;
  w.zone_id = notice.zone_id;
  w.rule = notice.refused ? kDropRuleRefused : kDropRuleDefaultL7;
  if (notice.block_rule.has_value()) {
    w.rule = *notice.block_rule;
  }
  w.ifindex = notice.ifindex;
  w.hook = kDropHookL7;
  w.family = notice.wire.family;
  w.proto = notice.proto;
  w.sport = notice.wire.sport;
  w.dport = notice.wire.dport;
  w.src = notice.wire.saddr;
  w.dst = notice.wire.daddr;
  w.policy_id = notice.policy_id;
  size_t name_len = std::min<size_t>(notice.name.size(), kNameMax);
  std::vector<uint8_t> out(kDropRecordSize + 1 + name_len, 0);
  std::memcpy(out.data(), &w, sizeof(w));
  out[kDropRecordSize] = static_cast<uint8_t>(name_len);
  std::copy_n(notice.name.begin(), name_len,
              out.begin() + kDropRecordSize + 1);
  return out;
}

}  // namespace f::l7
