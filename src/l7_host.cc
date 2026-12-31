/// @file l7_host.cc
/// @brief fwd's half of f-l7; see f/l7_host.h.

#include "f/l7_host.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <grp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>
#include <utility>

#include "f/l7/handoff.h"
#include "f/l7/raw_socket.h"
#include "f/l7/report.h"
#include "f/l7/table_delta.h"
#include "f/l7_abi.h"

namespace f {

namespace {

// The handoff socket: owner-only while it is bound, then the group's.
constexpr mode_t kBindUmask = 0177;
constexpr mode_t kSocketMode = 0660;
constexpr int kBacklog = 4;
constexpr size_t kPeerProbe = 64;
// How long the rest of a message f-l7 began is waited for.
constexpr uint64_t kPartialHelloNs = 1'000'000'000;

auto ReadWhole(const std::string& path) -> std::optional<std::string> {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return std::nullopt;
  }
  std::ostringstream out;
  out << in.rdbuf();
  return out.str();
}

auto MonoNs() -> uint64_t {
  timespec ts{};
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return (static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000ULL) +
         static_cast<uint64_t>(ts.tv_nsec);
}

void CloseFd(int* fd) {
  if (*fd >= 0) {
    ::close(*fd);
    *fd = -1;
  }
}

}  // namespace

auto L7TableNamesOf(const nlohmann::json& ruleset) -> std::set<std::string> {
  std::set<std::string> out;
  if (!ruleset.is_object() || !ruleset.contains("tables") ||
      !ruleset["tables"].is_object()) {
    return out;
  }
  for (const auto& [id, t] : ruleset["tables"].items()) {
    (void)id;
    if (t.is_object() && t.contains("name") && t["name"].is_string()) {
      out.insert(t["name"].get<std::string>());
    }
  }
  return out;
}

auto L7TableUpdate(nlohmann::json* offer, const L7FileReader& read,
                   bool all) -> nlohmann::json {
  if (offer == nullptr || offer->is_null()) {
    return nullptr;
  }
  auto ruleset = nlohmann::json::parse(offer->value("ruleset", std::string{}),
                                       nullptr, false);
  if (!ruleset.is_object() || !ruleset.contains("tables") ||
      !ruleset["tables"].is_object()) {
    return nullptr;
  }
  if (!offer->contains("tables") || !(*offer)["tables"].is_object()) {
    (*offer)["tables"] = nlohmann::json::object();
  }
  auto& held = (*offer)["tables"];
  nlohmann::json changed = nlohmann::json::object();
  for (const auto& [id, t] : ruleset["tables"].items()) {
    (void)id;
    if (!t.is_object() || !t.contains("source") || !t["source"].is_string()) {
      continue;
    }
    auto source = t["source"].get<std::string>();
    auto text = read(source);
    if (!text) {
      continue;
    }
    if (held.contains(source) && held[source].is_string() &&
        held[source].get<std::string>() == *text) {
      if (all) {
        changed[source] = *text;
      }
      continue;
    }
    held[source] = *text;
    changed[source] = *text;
  }
  if (changed.empty()) {
    return nullptr;
  }
  return {{"update", std::string(l7::kUpdateTables)},
          {"tables", std::move(changed)}};
}

namespace {

// An address of a name notice's tuple, as the record's 16 bytes.
auto AddressBytes(int family, const nlohmann::json& text, uint8_t* out)
    -> bool {
  if (!text.is_string()) {
    return false;
  }
  auto s = text.get<std::string>();
  return ::inet_pton(family == 6 ? AF_INET6 : AF_INET, s.c_str(), out) == 1;
}

}  // namespace

auto L7FlowRecordOf(const nlohmann::json& notice)
    -> std::optional<FlowRecord> {
  if (!notice.is_object() || notice.value("verdict", std::string{}) !=
                                 "allow") {
    return std::nullopt;
  }
  auto wire = notice.value("wire", nlohmann::json());
  if (!wire.is_object()) {
    wire = notice.value("key", nlohmann::json());
  }
  if (!wire.is_object()) {
    return std::nullopt;
  }
  constexpr uint8_t kTcp = 6;
  constexpr uint8_t kUdp = 17;
  FlowRecord r;
  r.timestamp_ns = notice.value("ts_ns", uint64_t{0});
  r.zone_id = notice.value("zone_id", uint32_t{0});
  r.rule_index = kFlowRuleDefault;
  if (notice.contains("block_rule") &&
      notice["block_rule"].is_number_integer() &&
      notice["block_rule"].get<int64_t>() >= 0) {
    r.rule_index = notice["block_rule"].get<uint32_t>();
  }
  r.ifindex = notice.value("ifindex", uint32_t{0});
  r.hook = kFlowHookL7;
  r.family = wire.value("family", uint8_t{0});
  if (r.family != 4 && r.family != 6) {
    return std::nullopt;
  }
  // QUIC's are UDP; an f-l7 that does not say is TCP's.
  r.proto = notice.value("proto", kTcp);
  if (r.proto != kTcp && r.proto != kUdp) {
    return std::nullopt;
  }
  r.src_port = wire.value("sport", uint16_t{0});
  r.dst_port = wire.value("dport", uint16_t{0});
  if (!AddressBytes(r.family, wire["src"], r.src) ||
      !AddressBytes(r.family, wire["dst"], r.dst)) {
    return std::nullopt;
  }
  r.policy_id = notice.value("policy_id", uint32_t{0});
  r.name = notice.value("name", std::string{});
  return r;
}

auto ReadL7Heartbeat(int cfg_fd) -> std::optional<uint64_t> {
  if (cfg_fd < 0) {
    return std::nullopt;
  }
  uint32_t slot = l7::kCfgHeartbeat;
  uint64_t value = 0;
  if (bpf_map_lookup_elem(cfg_fd, &slot, &value) != 0) {
    return std::nullopt;
  }
  return value;
}

auto ReadL7Datapath(int stats_fd) -> std::vector<uint64_t> {
  if (stats_fd < 0) {
    return {};
  }
  int cpus = libbpf_num_possible_cpus();
  if (cpus <= 0) {
    return {};
  }
  std::vector<uint64_t> per_cpu(static_cast<size_t>(cpus));
  std::vector<uint64_t> out(l7::kStatNames.size(), 0);
  for (uint32_t slot = 0; slot < out.size(); ++slot) {
    if (bpf_map_lookup_elem(stats_fd, &slot, per_cpu.data()) != 0) {
      // A map of an older layout has fewer slots: the rest stay 0.
      continue;
    }
    for (auto v : per_cpu) {
      out[slot] += v;
    }
  }
  return out;
}

namespace {

/// The entries of every table ruleset `text` names, by path, read with
/// `read`: f-l7 opens no file of fwd's. One that cannot be read is left
/// out.
auto L7TablesOf(const std::string& text, const L7FileReader& read)
    -> nlohmann::json {
  nlohmann::json tables = nlohmann::json::object();
  auto ruleset = nlohmann::json::parse(text, nullptr, false);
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
  return tables;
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
  doc["tables"] = L7TablesOf(*text, read);
  return doc;
}

auto L7RulesetOffer(const std::string& bundle_dir, const L7FileReader& read)
    -> nlohmann::json {
  std::string path =
      (std::filesystem::path(bundle_dir) / "l7.json").string();
  auto text = read(path);
  if (!text) {
    return nullptr;
  }
  nlohmann::json doc;
  doc["update"] = l7::kUpdateRuleset;
  doc["bundle"] = bundle_dir;
  doc["ruleset"] = *text;
  doc["tables"] = L7TablesOf(*text, read);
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
  if (settings_.link) {
    // Without it f-l7 sends everything by the raw sockets, as before
    // there was one: a box whose kernel has no AF_PACKET still works.
    if (auto link =
            l7::MakeLinkSocket(settings_.mark | settings_.link_mark)) {
      link_ = *link;
    } else {
      spdlog::warn("f-l7: {}; held flows are sent by the raw sockets alone",
                   link.error());
    }
  }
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
  StopTerminate();
  if (listen_fd_ >= 0) {
    CloseFd(&listen_fd_);
    ::unlink(settings_.socket.c_str());
  }
  CloseFd(&raw4_);
  CloseFd(&raw6_);
  CloseFd(&link_);
  // The guard's attachments stay pinned: an f-l7 may hold the socket.
  guard_.Close();
  links_.Close();
}

void L7Host::Disable() {
  Stop();
  settings_.enabled = false;
  offer_ = nullptr;
  offer_fds_.clear();
  zones_ = nlohmann::json::array();
  table_names_.clear();
  flows_.clear();
  last_.reset();
  before_.reset();
}

void L7Host::DropPeer() {
  tables_.Disconnected();
  offers_ahead_ok_ = false;
  CloseFd(&peer_fd_);
  CloseFd(&drops_fd_);
  CloseFd(&peer_drops_fd_);
  broker_.Stop();
  CloseFd(&peer_broker_fd_);
  // The Gateways' listeners go with f-l7: a SYN to a node port is reset
  // by the kernel until it is back (fail closed).
  gateway_.Disconnected();
  // `proxy to`: a connection the listeners took and f-l7 never
  // accepted would wait for an f-l7 that may not come; reset it now.
  // One that comes later queues for the next f-l7, until the heartbeat
  // goes stale and the datapath drops the SYN (fail closed). Not as fwd
  // exits with an f-l7 that holds them, which accepts what they queued
  // once the next fwd's handoff comes.
  bool left = hold_peer_.LeavesQueued(release_term_);
  hold_peer_.Reset();
  if (left) {
    spdlog::info("f-l7: the proxy listeners left to f-l7, which holds "
                 "them until the next fwd");
    return;
  }
  for (const auto* v : {&listeners_.v4, &listeners_.v6}) {
    drained_ += DrainListeners(*v);
  }
}

auto L7Host::Fault(std::string_view point) -> bool {
  if (!faulted_ && fault_ && fault_(point)) {
    spdlog::warn("f-l7: the handoff stopped at the test's fault point {}",
                 point);
    faulted_ = true;
  }
  return faulted_;
}

void L7Host::SendProxyHold() {
  if (peer_fd_ < 0 || faulted_ || !hold_peer_.Due(lookup_.Generation())) {
    return;
  }
  int link = lookup_.LinkFd();
  std::vector<l7::NamedFd> fds;
  if (link >= 0) {
    fds.push_back({std::string(l7::kFdLookupLink), link});
  }
  nlohmann::json doc = {{"update", std::string(l7::kUpdateProxyHold)},
                        {"v", l7::kProxyHoldVersion}};
  // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg): fcntl(2).
  int flags = ::fcntl(peer_fd_, F_GETFL);
  ::fcntl(peer_fd_, F_SETFL, flags & ~O_NONBLOCK);
  auto sent = l7::SendHandoff(peer_fd_, std::move(doc), fds);
  ::fcntl(peer_fd_, F_SETFL, flags);
  // NOLINTEND(cppcoreguidelines-pro-type-vararg)
  if (!sent) {
    spdlog::warn("f-l7: the proxy hold not sent: {}", sent.error());
    return;
  }
  hold_peer_.Sent(link >= 0, lookup_.Generation());
  spdlog::info("f-l7: {}", link >= 0
                               ? "handed the sk_lookup link, to hold the "
                                 "proxy listeners while fwd is away"
                               : "no sk_lookup link to hold");
  if (link >= 0) {
    (void)Fault("proxy_hold");
  }
}

void L7Host::StopTerminate() {
  lookup_.Close();
  // fwd exiting with its datapath kept: the routes stay, as a SIGKILL
  // leaves them, so a terminated flow's packets stay the box's own.
  if (!release_term_) {
    routes_.Remove();
  }
  listeners_.Close();
  terminating_ = false;
}

auto L7Host::OfferTerminate(const ZoneBundleHandles& bundle,
                            const std::string& bundle_dir) -> bool {
  auto term = bundle.l7_manifest.value("terminate", nlohmann::json());
  uint64_t mark = 0;
  if (!term.is_object()) {
    if (terminating_) {
      spdlog::info("f-l7: the bundle terminates no flow; the proxy "
                   "listeners, routes and sk_lookup program are taken out");
    }
    StopTerminate();
  } else {
    auto lookup = term.value("lookup", nlohmann::json::object());
    auto object = lookup.value("object", nlohmann::json());
    if (!object.is_string()) {
      last_error_ = "the bundle's sk_lookup program for proxy to did not "
                    "compile";
      spdlog::error("f-l7: {}; connections to its proxied ports are not "
                    "taken",
                    last_error_);
      StopTerminate();
      return false;
    }
    const auto& t = settings_.term;
    if (listeners_.v4.empty()) {
      auto v4 = MakeListenerGroup(l7::kFamilyIpv4, settings_.mark, t.workers);
      if (!v4) {
        last_error_ = std::format("proxy listeners: {}", v4.error());
        spdlog::error("f-l7: {}", last_error_);
        return false;
      }
      listeners_.v4 = std::move(*v4);
      if (auto v6 =
              MakeListenerGroup(l7::kFamilyIpv6, settings_.mark, t.workers)) {
        listeners_.v6 = std::move(*v6);
      } else {
        spdlog::warn("f-l7: no IPv6 proxy listeners ({}); IPv6 connections "
                     "to proxied ports are not taken",
                     v6.error());
      }
    }
    if (auto r = routes_.Ensure(t); !r) {
      last_error_ = std::format("proxy routes: {}", r.error());
      spdlog::error("f-l7: {}", last_error_);
      return false;
    }
    // `mode = transparent`: a proxy on the box answers a leg from the
    // client's address to the client's address; its reply rule takes
    // that to the leg's socket. A proxy behind a port is answered by
    // the leg's TERMINATE entry, through the port's companion.
    for (const auto& failed : routes_.SetProxies(transparent_)) {
      last_error_ = std::format("transparent proxy route: {}", failed);
      spdlog::error("f-l7: {}; a proxy on the box at that address is "
                    "not answered",
                    last_error_);
    }
    std::set<int> reply_ports;
    for (const auto& [ifindex, prog] : bundle.l7_companions.attached) {
      (void)prog;
      reply_ports.insert(ifindex);
    }
    broker_.SetReplyPorts(std::move(reply_ports));
    auto path = (std::filesystem::path(bundle_dir) / object.get<std::string>())
                    .string();
    if (auto l = lookup_.Load(
            path, lookup.value("program", std::string(l7::kLookupProgram)),
            settings_.pin_root,
            listeners_.v4.empty() ? -1 : listeners_.v4.front(),
            listeners_.v6.empty() ? -1 : listeners_.v6.front());
        !l) {
      last_error_ = std::format("sk_lookup: {}", l.error());
      spdlog::error("f-l7: {}", last_error_);
      return false;
    }
    if (!terminating_) {
      spdlog::info(
          "f-l7: proxy to: {} IPv4 and {} IPv6 listener(s), mark 0x{:x} "
          "routed to the box by table {}, sk_lookup attached",
          listeners_.v4.size(), listeners_.v6.size(), t.terminate_mark,
          t.table);
    }
    terminating_ = true;
    mark = t.terminate_mark;
    broker_.SetMaps(bundle.conntrack_fd, bundle.conntrack6_fd,
                    bundle.nat_fd);
    broker_.SetFromNode(FromNodeZones(bundle.l7_manifest));
    // What an endpoints zone's onward legs may reach, from this
    // bundle's own tables and the box's own addresses.
    broker_.SetOnward(OnwardRangesOf(
        bundle.l7_manifest,
        [&bundle](const std::string& table) {
          for (const auto& spec : bundle.tables) {
            if (spec.name == table) {
              auto it = bundle.table_fds.find(spec.map_name);
              return it != bundle.table_fds.end() ? it->second : -1;
            }
          }
          return -1;
        },
        bundle.l7_local4_fd, bundle.l7_local6_fd));
    for (size_t i = 0; i < listeners_.v4.size(); ++i) {
      offer_fds_.emplace_back(std::format("{}{}", l7::kFdListen4, i),
                              listeners_.v4[i]);
    }
    for (size_t i = 0; i < listeners_.v6.size(); ++i) {
      offer_fds_.emplace_back(std::format("{}{}", l7::kFdListen6, i),
                              listeners_.v6[i]);
    }
  }
  // The companion marks a terminated flow's segments with this, and
  // drops them where it reads 0.
  if (bundle.l7_cfg_fd >= 0) {
    uint32_t slot = l7::kCfgTerminateMark;
    if (bpf_map_update_elem(bundle.l7_cfg_fd, &slot, &mark, BPF_ANY) != 0) {
      spdlog::warn("f-l7: writing the terminate mark into {}: {}",
                   l7::kCfgMap, std::strerror(errno));
    }
  }
  return true;
}

void L7Host::Offer(const ZoneBundleHandles& bundle,
                   const std::string& bundle_dir) {
  if (!settings_.enabled) {
    return;
  }
  offer_ = L7OfferDocument(bundle, bundle_dir, settings_.mark, ReadWhole);
  offer_fds_.clear();
  zones_ = nlohmann::json::array();
  table_names_.clear();
  if (offer_.is_null()) {
    tables_.Offered(nullptr);
    return;
  }
  auto ruleset = nlohmann::json::parse(offer_.value("ruleset", std::string{}),
                                       nullptr, false);
  zones_ = L7ZonesOf(ruleset);
  table_names_ = L7TableNamesOf(ruleset);
  tables_.Offered(ruleset);
  // `proxy to`: the proxies f-l7 may ask fwd to connect to, and those
  // whose legs leave from the client's own address.
  broker_.SetUpstreams(UpstreamsOf(ruleset));
  transparent_ = TransparentUpstreamsOf(ruleset);
  broker_.SetTransparent(transparent_);
  // The mark the egress programs skip, beside the heartbeat; and the
  // packet socket's second bit, which the link guard checks every frame
  // with both for. Written whenever the socket exists, handed or not:
  // an f-l7 handed it under an earlier bundle may hold it still.
  if (bundle.l7_cfg_fd >= 0) {
    uint32_t slot = l7::kCfgMark;
    uint64_t value = settings_.mark;
    if (bpf_map_update_elem(bundle.l7_cfg_fd, &slot, &value, BPF_ANY) != 0) {
      spdlog::warn("f-l7: writing the mark into {}: {}", l7::kCfgMap,
                   std::strerror(errno));
    }
    slot = l7::kCfgLinkMark;
    value = link_ >= 0 ? settings_.link_mark : 0;
    if (bpf_map_update_elem(bundle.l7_cfg_fd, &slot, &value, BPF_ANY) != 0) {
      spdlog::warn("f-l7: writing the link mark into {}: {}", l7::kCfgMap,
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
  OfferRelabel(bundle, bundle_dir);
  offer_fds_.emplace_back(std::string(l7::kFdCfg), bundle.l7_cfg_fd);
  offer_fds_.emplace_back(std::string(l7::kFdStats), bundle.l7_stats_fd);
  offer_fds_.emplace_back(std::string(l7::kFdRaw4), raw4_);
  offer_fds_.emplace_back(std::string(l7::kFdRaw6), raw6_);
  // The link each held flow's segments left by, and the socket to
  // send on it: both, or neither (an older bundle has no hop map), and
  // only while the link guard stands at every interface's egress.
  bool guarded = link_ >= 0 && bundle.l7_hop_fd >= 0 &&
                 LoadGuard(bundle, bundle_dir);
  if (guarded) {
    offer_fds_.emplace_back(std::string(l7::kFdLink), link_);
    offer_fds_.emplace_back(std::string(l7::kFdHop), bundle.l7_hop_fd);
  }
  // `proxy to`: the guard's terminate pin (fwl/fwl/l7_guard.py) stands
  // wherever the bundle terminates flows, packet socket or not: a leg
  // of a terminated connection leaves only on its own tuple. A bundle
  // whose terminating parks are all endpoints zones' (a Kubernetes
  // node's pods) has no guard: no XDP park records links, and f-l7
  // hands every connection it terminates there to a proxy or resets it
  // (fwl's rule 9 at an endpoints zone), so it is handed no onward leg.
  if (!guarded && bundle.l7_manifest.contains("terminate") &&
      bundle.l7_manifest.contains("link_guard") &&
      !LoadGuard(bundle, bundle_dir)) {
    spdlog::error("f-l7: the link guard did not load; the legs of "
                  "terminated connections are not pinned to their tuples");
  }
  OfferTerminate(bundle, bundle_dir);
  SendOffer();
  SendProxyHold();
}

void L7Host::OfferRelabel(const ZoneBundleHandles& bundle,
                          const std::string& bundle_dir) {
  auto relabel = bundle.l7_manifest.value("relabel", nlohmann::json());
  if (!relabel.is_object() ||
      !relabel.value("object", nlohmann::json()).is_string()) {
    relabel_ = {};
    spdlog::info("f-l7: the bundle has no relabel program; a decided "
                 "flow's entry is written whole after a reload");
    return;
  }
  auto path = (std::filesystem::path(bundle_dir) /
               relabel["object"].get<std::string>())
                  .string();
  auto loaded = relabel_loader_(
      path, relabel.value("programs", nlohmann::json::object()),
      settings_.pin_root);
  if (!loaded) {
    relabel_ = {};
    spdlog::warn("f-l7: the relabel program did not load ({}); a decided "
                 "flow's entry is written whole after a reload",
                 loaded.error());
    return;
  }
  // Kept until the next bundle's: an f-l7 that connects later is handed
  // these descriptors.
  relabel_ = std::move(*loaded);
  if (relabel_.fd4 >= 0) {
    offer_fds_.emplace_back(std::string(l7::kFdRelabel4), relabel_.fd4);
  }
  if (relabel_.fd6 >= 0 && bundle.conntrack6_fd >= 0) {
    offer_fds_.emplace_back(std::string(l7::kFdRelabel6), relabel_.fd6);
  }
}

auto LoadBpfRelabel(const std::string& object_path,
                    const nlohmann::json& programs,
                    const std::string& pin_root)
    -> std::expected<RelabelPrograms, std::string> {
  LIBBPF_OPTS(bpf_object_open_opts, open_opts);
  open_opts.pin_root_path = pin_root.c_str();
  bpf_object* obj = bpf_object__open_file(object_path.c_str(), &open_opts);
  if (obj == nullptr) {
    return std::unexpected(
        std::format("open {}: {}", object_path, std::strerror(errno)));
  }
  std::shared_ptr<void> keep(obj, [](void* o) {
    bpf_object__close(static_cast<bpf_object*>(o));
  });
  if (int err = bpf_object__load(obj); err != 0) {
    return std::unexpected(
        std::format("load {}: {}", object_path, std::strerror(-err)));
  }
  RelabelPrograms out;
  out.keep = keep;
  for (auto [family, fd] :
       {std::pair{"4", &out.fd4}, std::pair{"6", &out.fd6}}) {
    auto name = programs.value(family, std::string());
    bpf_program* prog =
        name.empty() ? nullptr
                     : bpf_object__find_program_by_name(obj, name.c_str());
    if (prog == nullptr) {
      return std::unexpected(std::format("{}: no program for IPv{}",
                                         object_path, family));
    }
    *fd = bpf_program__fd(prog);
  }
  return out;
}

auto L7Host::LoadGuard(const ZoneBundleHandles& bundle,
                       const std::string& bundle_dir) -> bool {
  auto guard = bundle.l7_manifest.value("link_guard", nlohmann::json());
  if (!guard.is_object() ||
      !guard.value("object", nlohmann::json()).is_string()) {
    guard_.Close();
    links_.Close();
    spdlog::info("f-l7: the bundle has no link guard; held flows are sent "
                 "by the raw sockets alone");
    return false;
  }
  auto path = (std::filesystem::path(bundle_dir) /
               guard["object"].get<std::string>())
                  .string();
  auto program = guard.value("program", std::string(l7::kLinkGuardProgram));
  auto attacher = guard_factory_(path, program, settings_.pin_root);
  std::expected<void, std::string> loaded =
      attacher ? guard_.Load(std::move(*attacher))
               : std::unexpected(attacher.error());
  if (!loaded) {
    guard_.Close();
    links_.Close();
    last_error_ = loaded.error();
    spdlog::error("f-l7: the link guard did not load ({}); f-l7 is not "
                  "handed the packet socket and sends by the raw sockets",
                  loaded.error());
    return false;
  }
  if (links_.Fd() < 0) {
    std::string why;
    if (!links_.Open(&why)) {
      guard_.Close();
      spdlog::error("f-l7: cannot watch for new interfaces ({}); f-l7 is "
                    "not handed the packet socket",
                    why);
      return false;
    }
  }
  return guard_.Active();
}

void L7Host::OnGuardLinks(int inject_fd) {
  OnGuardLinkEvents(links_.Drain(), inject_fd, KernelInjectPortOps());
}

void L7Host::OnGuardLinkEvents(const LinkDrain& drain, int inject_fd,
                               const InjectPortOps& ops) {
  for (const auto& ev : drain.events) {
    guard_.OnLink(ev.ifindex, ev.deleted);
  }
  std::vector<int> present;
  if (drain.overflowed) {
    // Events were lost: every interface there is now, again.
    present = guard_.Interfaces();
    for (int ifindex : present) {
      guard_.OnLink(ifindex, false);
    }
  }
  // A deleted port's entry goes with it: its ifindex may be a new
  // link's next.
  if (const auto err = ForgetDeletedInjectPorts(inject_fd, drain, present,
                                                ops);
      !err.empty()) {
    spdlog::warn("Layer 7: the zone ports' XDP modes: {}", err);
  }
}

auto L7Host::OfferAhead(const std::string& bundle_dir) -> bool {
  if (!settings_.enabled || peer_fd_ < 0 || !offers_ahead_ok_ ||
      faulted_) {
    return false;
  }
  auto doc = L7RulesetOffer(bundle_dir, ReadWhole);
  if (doc.is_null()) {
    return false;
  }
  // As a table update goes: no descriptors, blocking for the send.
  // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg): fcntl(2).
  int flags = ::fcntl(peer_fd_, F_GETFL);
  ::fcntl(peer_fd_, F_SETFL, flags & ~O_NONBLOCK);
  auto sent = l7::SendHandoff(peer_fd_, std::move(doc), {});
  ::fcntl(peer_fd_, F_SETFL, flags);
  // NOLINTEND(cppcoreguidelines-pro-type-vararg)
  if (!sent) {
    last_error_ = sent.error();
    spdlog::warn("f-l7: offering the ruleset of {} ahead failed: {}; "
                 "waiting for f-l7 to reconnect",
                 bundle_dir, sent.error());
    DropPeer();
    return false;
  }
  ++offers_ahead_;
  spdlog::info("f-l7: offered the ruleset of {} ahead of its programs",
               bundle_dir);
  return true;
}

void L7Host::SendOffer() {
  if (peer_fd_ < 0 || offer_.is_null() || faulted_) {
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
  if (peer_broker_fd_ >= 0 && terminating_) {
    fds.push_back({std::string(l7::kFdBroker), peer_broker_fd_});
  }
  // The tables as their files hold them now, runtime writes since the
  // load included, at a generation of their own: changes from here on
  // go as deltas from it (f/l7_tables.h).
  L7TableUpdate(&offer_, ReadWhole);
  offer_["table_generation"] = tables_.Handoff(MonoNs());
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
  (void)Fault("handoff");
}

void L7Host::OnListen() {
  int fd = ::accept4(listen_fd_, nullptr, nullptr,
                     SOCK_CLOEXEC | SOCK_NONBLOCK);
  if (fd < 0) {
    return;
  }
  if (faulted_) {
    // Stopped at a fault point: nobody more is served.
    ::close(fd);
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
  // `proxy to`'s broker (f/l7/broker.h): a pair per connection, fwd's
  // end served on a thread of its own.
  std::array<int, 2> broker{-1, -1};
  if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
                   broker.data()) == 0) {
    peer_broker_fd_ = broker[1];
    broker_.Start(broker[0], settings_.mark);
  }
  spdlog::info("f-l7 connected (pid {}, uid {})", cred.pid, cred.uid);
  if (Fault("accept")) {
    return;
  }
  SendOffer();
  // The Gateways it serves, whether or not the policy holds flows,
  // once its hello says which listeners it held across a restart of
  // fwd.
  partial_since_ns_ = 0;
  gateway_.Connected(peer_fd_, MonoNs());
}

void L7Host::OnPeer() {
  if (faulted_) {
    return;
  }
  // f-l7's hello: a handoff's header and document, the listeners it
  // held attached. Read whole or not at all, from a socket that does
  // not block.
  uint32_t magic = 0;
  ssize_t peeked =
      ::recv(peer_fd_, &magic, sizeof(magic), MSG_PEEK | MSG_DONTWAIT);
  if (peeked > 0 && (static_cast<size_t>(peeked) < sizeof(magic) ||
                     magic == l7::kHandoffMagic)) {
    if (static_cast<size_t>(peeked) < sizeof(magic) ||
        !l7::HandoffWhole(peer_fd_)) {
      // The rest is on its way; an f-l7 that never sends it is dropped
      // rather than polled for ever.
      uint64_t now = MonoNs();
      if (partial_since_ns_ == 0) {
        partial_since_ns_ = now;
      } else if (now - partial_since_ns_ > kPartialHelloNs) {
        spdlog::warn("f-l7 sent part of a message and not the rest; "
                     "dropping the connection");
        DropPeer();
      }
      return;
    }
    partial_since_ns_ = 0;
    auto h = l7::RecvHandoff(peer_fd_);
    if (!h) {
      spdlog::warn("f-l7's message did not read ({}); dropping the "
                   "connection", h.error());
      DropPeer();
      return;
    }
    if (l7::IsHello(h->doc)) {
      hold_peer_.Hello(l7::HelloHoldsProxy(h->doc));
      gateway_.Hello(std::move(*h), MonoNs());
      SendProxyHold();
      return;
    }
    h->CloseAll();
    return;
  }
  std::array<char, kPeerProbe> buf{};
  ssize_t r = ::recv(peer_fd_, buf.data(), buf.size(), MSG_DONTWAIT);
  if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
    spdlog::warn("f-l7 disconnected; held flows meet the fail mode once its "
                 "heartbeat is a second old");
    DropPeer();
  }
}

auto L7Host::TakeDatagram(std::span<const uint8_t> bytes, uint64_t now_ns)
    -> bool {
  auto kind = l7::DatagramOf(bytes);
  if (kind != l7::Datagram::kReport && kind != l7::Datagram::kName &&
      kind != l7::Datagram::kTables) {
    return false;
  }
  auto doc = l7::DecodeTagged(bytes);
  if (!doc) {
    return false;
  }
  if (kind == l7::Datagram::kTables) {
    auto before = tables_.Refused();
    tables_.Told(*doc);
    SayRefusal(before, tables_.Refused());
    offers_ahead_ok_ =
        doc->value("ruleset_offer", 0) == l7::kRulesetOfferVersion;
    return true;
  }
  if (kind == l7::Datagram::kReport) {
    before_ = std::move(last_);
    last_ = L7Sample{.at_ns = now_ns, .doc = std::move(*doc)};
    return true;
  }
  // An allowed name is a flow record too, where drop events go for a
  // denied one; f-l7 bounds how many a second.
  if (auto rec = L7FlowRecordOf(*doc)) {
    if (flows_.size() >= kFlowsPending) {
      ++flows_dropped_;
    } else {
      flows_.push_back(std::move(*rec));
    }
  }
  const auto& key = (*doc)["key"];
  if (!key.is_object()) {
    return false;
  }
  auto id = L7FlowKey(key.value("src", std::string{}),
                      key.value("sport", uint16_t{0}),
                      key.value("dst", std::string{}),
                      key.value("dport", uint16_t{0}));
  if (!names_.contains(id)) {
    name_order_.push_back(id);
  }
  names_[id] = std::move(*doc);
  while (name_order_.size() > kNamesKept) {
    names_.erase(name_order_.front());
    name_order_.pop_front();
  }
  return true;
}

void L7Host::SayRefusal(const nlohmann::json& before,
                        const nlohmann::json& now) {
  auto words = [](const nlohmann::json& r) {
    return r.is_object() ? r.value("what", std::string{}) + ": " +
                               r.value("reason", std::string{})
                         : std::string{};
  };
  // Said once a refusal: its generation grows with the tables f-l7
  // takes meanwhile.
  if (words(now) == words(before)) {
    return;
  }
  if (now.is_object()) {
    std::string why = now.value("reason", std::string{});
    last_error_ = std::format("f-l7 refused the {}: {}",
                              now.value("what", std::string{}), why);
    spdlog::error("f-l7 refused the {} of table generation {}: {}; it "
                  "decides by generation {}, with the ruleset before",
                  now.value("what", std::string{}),
                  now.value("generation", uint64_t{0}), why,
                  now.value("held", uint64_t{0}));
    return;
  }
  spdlog::info("f-l7 took what it had refused ({}): nothing refused "
               "stands",
               before.value("what", std::string{}));
}

auto L7Host::DrainDrops(std::vector<DropRecord>* out, uint64_t now_ns)
    -> size_t {
  size_t refused = 0;
  // What the link guard dropped of f-l7's frames, as drop events.
  guard_.DrainRefusals(out);
  if (drops_fd_ < 0) {
    return 0;
  }
  std::array<uint8_t, l7::kDatagramMax> buf{};
  while (true) {
    ssize_t r = ::recv(drops_fd_, buf.data(), buf.size(), MSG_DONTWAIT);
    if (r <= 0) {
      break;
    }
    std::span<const uint8_t> bytes(buf.data(), static_cast<size_t>(r));
    if (l7::DatagramOf(bytes) != l7::Datagram::kDrop) {
      if (!TakeDatagram(bytes, now_ns)) {
        ++unreadable_;
        ++refused;
      }
      continue;
    }
    auto rec = DecodeDropRecord(bytes);
    if (rec && rec->hook == kDropHookL7) {
      out->push_back(std::move(*rec));
    } else {
      ++refused;
    }
  }
  return refused;
}

void L7Host::NoteTables(const std::string& name, size_t size,
                        std::vector<L7Change> changes) {
  tables_.Note(name, size, std::move(changes));
}

auto L7Host::FlushTables(uint64_t now_ns) -> bool {
  auto update = tables_.Next(
      now_ns, [this] { return L7TableUpdate(&offer_, ReadWhole, true); });
  if (update.is_null()) {
    return false;
  }
  if (peer_fd_ < 0) {
    return false;
  }
  const bool delta = l7::IsTableDelta(update);
  const size_t n = update["tables"].size();
  // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg): fcntl(2).
  int flags = ::fcntl(peer_fd_, F_GETFL);
  ::fcntl(peer_fd_, F_SETFL, flags & ~O_NONBLOCK);
  auto sent = l7::SendHandoff(peer_fd_, std::move(update), {});
  ::fcntl(peer_fd_, F_SETFL, flags);
  // NOLINTEND(cppcoreguidelines-pro-type-vararg)
  if (!sent) {
    last_error_ = sent.error();
    spdlog::warn("f-l7: table update failed: {}; waiting for f-l7 to "
                 "reconnect, which hands it the tables",
                 sent.error());
    DropPeer();
    return false;
  }
  ++table_updates_;
  if (delta) {
    spdlog::debug("f-l7: told of runtime writes to {} table(s) as a delta, "
                  "generation {}",
                  n, tables_.Generation());
  } else {
    spdlog::info("f-l7: sent {} table(s) whole, generation {}", n,
                 tables_.Generation());
  }
  return true;
}

auto L7Host::RecordsNames() const -> bool {
  return std::ranges::any_of(zones_, [](const nlohmann::json& z) {
    return z.is_object() && z.value("names", std::string{}) == "all";
  });
}

auto L7Host::TakeFlowRecords() -> std::vector<FlowRecord> {
  return std::exchange(flows_, {});
}

auto L7Host::Status() const -> nlohmann::json {
  return {{"enabled", settings_.enabled},
          {"connected", peer_fd_ >= 0},
          {"offering", !offer_.is_null()},
          {"connections", connections_},
          {"handoffs", handoffs_},
          {"offers_ahead", offers_ahead_},
          {"table_updates", table_updates_},
          {"table_sends", tables_.Status()},
          {"tables", table_names_},
          {"flow_records_dropped", flows_dropped_},
          {"mark", settings_.mark},
          {"link", link_ >= 0},
          {"link_guard", guard_.Status()},
          {"proxy",
           {{"terminating", terminating_},
            {"listeners4", listeners_.v4.size()},
            {"listeners6", listeners_.v6.size()},
            {"routes", routes_.Installed()},
            {"sk_lookup", lookup_.Attached()},
            {"terminate_mark", settings_.term.terminate_mark},
            {"table", settings_.term.table},
            {"broker_served", broker_.Served()},
            {"broker_refused_onward", broker_.RefusedOnward()},
            {"broker_refused_onward_route", broker_.RefusedOnwardRoute()},
            {"broker_refused_transparent", broker_.RefusedProxy()},
            {"transparent_rules", routes_.Proxies().size()},
            {"broker_refused", broker_.Refused()},
            {"drained", drained_},
            {"held_by_l7", hold_peer_.Held()}}},
          {"gateway", gateway_.Status()},
          {"socket", settings_.socket},
          {"last_error", last_error_}};
}

}  // namespace f
