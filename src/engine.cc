/// @file engine.cc
/// @brief BPF engine: load, attach, pin, ZMQ control loop.

#include "f/config.h"
#include "f/control_socket.h"
#include "f/version.h"
#include "f/watcher.h"
#include "f/engine.h"
#include "f/l7_local.h"
#include "f/recompile.h"
#include "f/reload.h"
#include "f/verdicts.h"

#include <arpa/inet.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <grp.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <type_traits>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

namespace f {

auto AcquirePidLock(const char* path, int* holder) -> int {
  if (holder) *holder = -1;
  std::error_code ec;
  const auto dir = std::filesystem::path(path).parent_path();
  if (!dir.empty()) std::filesystem::create_directories(dir, ec);
  // O_NOFOLLOW: refuse a planted symlink rather than write through it.
  int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0644);
  if (fd < 0) return -1;
  if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
    if (holder) *holder = ReadPidFile(path);
    close(fd);
    return -1;
  }
  return fd;
}

auto StampPidLock(int lock_fd) -> bool {
  if (lock_fd < 0) return false;
  if (ftruncate(lock_fd, 0) != 0) return false;
  const std::string pid = std::to_string(getpid()) + "\n";
  return pwrite(lock_fd, pid.data(), pid.size(), 0) ==
         static_cast<ssize_t>(pid.size());
}

auto ReleasePidLock(int lock_fd, const char* path) -> void {
  if (lock_fd < 0) return;
  unlink(path);
  close(lock_fd);
}

auto ReadPidFile(const char* path) -> int {
  std::ifstream f(path);
  int pid = -1;
  f >> pid;
  return pid;
}

auto IsProcessRunning(int pid) -> bool {
  return pid > 0 && kill(pid, 0) == 0;
}

namespace {

using json = nlohmann::json;

auto CurrentTimeS() -> uint64_t {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

auto ProtoName(uint8_t proto) -> std::string {
  switch (proto) {
    case 1: return "icmp";
    case 6: return "tcp";
    case 17: return "udp";
    case 0: return "any";
    default: return std::to_string(proto);
  }
}

auto Ipv4Str(uint32_t netorder) -> std::string {
  char buf[INET_ADDRSTRLEN] = {};
  inet_ntop(AF_INET, &netorder, buf, sizeof(buf));
  return buf;
}

auto Ipv6Str(const uint32_t addr[4]) -> std::string {
  char buf[INET6_ADDRSTRLEN] = {};
  inet_ntop(AF_INET6, addr, buf, sizeof(buf));
  return buf;
}

// Report the masquerade source address of every masquerading zone into
// `out`, read back off the very maps the XDP programs read.
//
// PER ZONE, because there is one per zone: `masquerade` translates to
// the address of the zone THIS one redirects to, and two masquerading
// zones need not name the same uplink — `deploy/firstboot` gives every
// non-uplink zone its own `masquerade` + `redirect to <uplink>`. A
// single `masq_source` cannot express a box with two uplinks, and a
// report that cannot state the truth is part of how the one-slot
// version of this map stayed invisible: everything said healthy while
// half the traffic was translated to the other zone's address.
//
// `masq_source` is kept when every masquerading zone resolved the SAME
// address — the ordinary one-uplink gateway, and what the field always
// meant. A box with two uplinks has no single answer and gets none;
// `masq_sources` is where it is.
auto AddMasqSources(const ZoneBundleHandles& bundle,
                    nlohmann::json* out) -> void {
  json sources = json::array();
  std::set<std::string> distinct;
  for (const auto& zp : bundle.programs) {
    // Zones this loader actually seeded — a zone that does not
    // masquerade has nothing to report. Asked of the MAP instead, a
    // pre-split bundle would list every zone in it, because they all
    // resolve one slot; the whole point of the row is which zone
    // translates to what.
    if (zp.nat_cfg_fd < 0 || zp.masq_addr == 0) continue;
    // The value comes off the map the program reads, not off what the
    // loader remembers writing. On a pre-split bundle those two differ
    // for every zone but the last, and that difference IS the defect —
    // so the report shows what the datapath holds.
    uint32_t k = 0, masq = 0;
    if (bpf_map_lookup_elem(zp.nat_cfg_fd, &k, &masq) != 0 || masq == 0) {
      continue;
    }
    std::string addr = Ipv4Str(masq);
    sources.push_back({{"zone", zp.zone}, {"address", addr}});
    distinct.insert(addr);
  }
  if (!sources.empty()) {
    (*out)["masq_sources"] = sources;
  }
  if (distinct.size() == 1) {
    (*out)["masq_source"] = *distinct.begin();
  }
  // And whether those addresses can be trusted to be per zone at all:
  // on a bundle compiled before the split they are ONE slot read
  // several times, so two zones reading differently is not possible
  // however the policy is written. Recompiling is the fix.
  if (bundle.legacy_nat_cfg) {
    (*out)["masq_source_is_bundle_wide"] = true;
  }
}

// Cap on entries serialized per map dump — an unbounded map (up to 64k
// conntrack/NAT entries) would block the single-threaded control loop
// while it builds the JSON. Beyond this the reply is marked truncated.
constexpr size_t kMaxDumpEntries = 4096;

// How often the DNS-observed tables' fill is checked (CheckDnsFill):
// one read of each table's map.
constexpr uint64_t kDnsFillCheckNs = 30ULL * 1'000'000'000ULL;

// Which XDP mode a program is attached in on `ifindex`: native (driver)
// is line-rate, generic (SKB) is the software fallback for NICs without
// native XDP. Operators need this to know if they are on the slow path.
auto XdpMode(int ifindex) -> std::string {
  LIBBPF_OPTS(bpf_xdp_query_opts, opts);
  if (bpf_xdp_query(ifindex, 0, &opts) != 0) return "unknown";
  switch (opts.attach_mode) {
    case XDP_ATTACHED_DRV:
    case XDP_ATTACHED_HW:
      return "native";
    case XDP_ATTACHED_SKB:
      return "generic";
    case XDP_ATTACHED_NONE:
      return "none";
    default:
      return "multi";
  }
}

/// The directory the policy source is in: the parent of the file, or
/// of the policy directory (`/etc/f` for `/etc/f/rules.fw` and for
/// `/etc/f/policy`). The tests are in its `tests/` either way.
auto SourceRoot(const Engine& e) -> std::string {
  if (e.watcher.source_path.empty()) return {};
  std::string path = e.watcher.source_path;
  while (path.size() > 1 && path.back() == '/') path.pop_back();
  return std::filesystem::path(path).parent_path().lexically_normal()
      .string();
}

/// The name of the policy directory in the root: the source's own
/// when it is one, `policy` when the source is a file (what a split
/// makes).
auto PolicyDirName(const Engine& e) -> std::string {
  std::string path = e.watcher.source_path;
  while (path.size() > 1 && path.back() == '/') path.pop_back();
  std::error_code ec;
  if (!path.empty() && std::filesystem::is_directory(path, ec)) {
    return std::filesystem::path(path).filename().string();
  }
  return "policy";
}

/// Make `path` the policy source: the watcher looks at it (stopped and
/// started again around the change, since its thread reads the path),
/// the reload compiles it, and fd.yaml says it, so a restart does too.
/// Empty on success, or why not, and then nothing changed.
auto SwitchSource(Engine& e, const std::string& path) -> std::string {
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    return std::format("{} does not exist", path);
  }
  const std::string old = e.watcher.source_path;
  const bool running = e.watcher.running.load();
  if (running) WatcherStop(e.watcher);
  auto init = WatcherInit(e.watcher, path, e.watcher.compiled_dir,
                          e.watcher.interval);
  if (!init) {
    e.watcher.source_path = old;
    if (running) WatcherStart(e.watcher);
    return init.error().message;
  }
  if (running) WatcherStart(e.watcher);
  if (!e.config_path.empty()) {
    if (auto err = PersistBlockKey(e.config_path, "watch", "source", path)) {
      // In force but not written: a restart would compile the other
      // source. That is not a switch; take it back.
      if (running) WatcherStop(e.watcher);
      (void)WatcherInit(e.watcher, old, e.watcher.compiled_dir,
                        e.watcher.interval);
      if (running) WatcherStart(e.watcher);
      return std::format("{} could not be recorded in {}: {}", path,
                         e.config_path, *err);
    }
  }
  spdlog::warn("the policy source is now {} (was {})", path, old);
  return {};
}

// CLOCK_MONOTONIC, which the datapath's timestamps are on.
auto MonoNowNs() -> uint64_t {
  struct timespec mono = {};
  clock_gettime(CLOCK_MONOTONIC, &mono);
  return static_cast<uint64_t>(mono.tv_sec) * 1'000'000'000ULL +
         static_cast<uint64_t>(mono.tv_nsec);
}

// f-l7 as `show l7` and `GetStatus` say it (f/l7_status.h).
auto L7StatusOf(const Engine& e) -> json {
  L7StatusInput in;
  in.enabled = e.l7.Enabled();
  in.connected = e.l7.PeerFd() >= 0;
  in.holds = !e.zone_bundle.l7_manifest.is_null();
  in.zones = e.l7.Zones();
  in.heartbeat_ns = ReadL7Heartbeat(e.zone_bundle.l7_cfg_fd);
  in.now_ns = MonoNowNs();
  in.datapath = ReadL7Datapath(e.zone_bundle.l7_stats_fd);
  in.last = e.l7.LastReport();
  in.before = e.l7.ReportBefore();
  in.unreadable = e.l7.Unreadable();
  auto j = L7StatusJson(in);
  j["handoff"] = e.l7.Status();
  return j;
}

// The conntrack entries of one family with an L7 state.
template <typename Key, typename Str>
void CollectL7Flows(int fd, uint64_t now_ns, Str addr,
                    std::vector<L7FlowEntry>* out) {
  if (fd < 0) return;
  Key key{}, next{};
  ConnValue val{};
  bool has = bpf_map_get_next_key(fd, nullptr, &next) == 0;
  while (has && out->size() < kMaxDumpEntries) {
    if (bpf_map_lookup_elem(fd, &next, &val) == 0 && val.l7_state != 0) {
      out->push_back(L7FlowEntry{
          .family = static_cast<uint8_t>(
              std::is_same_v<Key, ConnKey6> ? 6 : 4),
          .proto = next.proto,
          .src = addr(next.src_addr),
          .dst = addr(next.dst_addr),
          .sport = next.src_port,
          .dport = next.dst_port,
          .state = val.l7_state,
          .rule = val.l7_rule,
          .guard = val.l7_guard,
          .idle_s = now_ns > val.last_seen_ns
                        ? (now_ns - val.last_seen_ns) / 1'000'000'000ULL
                        : 0,
      });
    }
    key = next;
    has = bpf_map_get_next_key(fd, &key, &next) == 0;
  }
}

// `kGetL7`: the status, or the flows a payload asks for.
auto GetL7(const Engine& e, const std::string& payload) -> std::string {
  json q = payload.empty() ? json::object()
                           : json::parse(payload, nullptr, false);
  if (!q.is_object()) {
    return R"({"error":"expected nothing, or {\"flows\": true}"})";
  }
  if (!q.value("flows", false)) return L7StatusOf(e).dump();
  std::vector<L7FlowEntry> entries;
  const uint64_t now = MonoNowNs();
  CollectL7Flows<ConnKey>(e.conntrack.map_fd, now,
                          [](uint32_t a) { return Ipv4Str(a); }, &entries);
  CollectL7Flows<ConnKey6>(e.conntrack.map6_fd, now,
                           [](const uint32_t* a) { return Ipv6Str(a); },
                           &entries);
  const auto max = std::clamp<int64_t>(q.value("max", int64_t{200}), 1,
                                       static_cast<int64_t>(kMaxDumpEntries));
  auto j = L7FlowsJson(entries, e.l7.Names(), q.value("name", std::string()),
                       static_cast<size_t>(max));
  // Each flow's rule by where it is in the policy, as the drop events
  // name it: a zone's XDP block, or its pods' @tc_ingress block.
  std::map<std::string, const ZoneRules*> rules;
  for (const auto& p : e.zone_bundle.programs) rules[p.zone] = &p.rules;
  for (const auto& p : e.zone_bundle.endpoint_programs) {
    if (p.hook == L7ParkHook(e.zone_bundle, p.zone)) {
      rules[p.zone] = &p.rules;
    }
  }
  const auto& src = e.zone_bundle.policy_source;
  PlaceL7FlowRules(&j, e.l7.Zones(), rules,
                   src.form == "directory" ? std::string() : src.name);
  j["zones"] = e.l7.Zones();
  j["enabled"] = e.l7.Enabled();
  return j.dump();
}

// `kSetL7`: f-l7's handoff on or off, now and in fd.yaml.
auto SetL7(Engine& e, const std::string& payload) -> std::string {
  const json q = json::parse(payload, nullptr, false);
  if (!q.is_object() || !q.contains("enabled") ||
      !q["enabled"].is_boolean()) {
    return R"({"error":"expected {\"enabled\": true} or false"})";
  }
  const bool want = q["enabled"].get<bool>();
  const auto who = q.value("who", std::string());
  const bool was = e.l7.Enabled();
  if (!want && was && !e.zone_bundle.l7_manifest.is_null()) {
    std::string zones;
    for (const auto& z : e.l7.Zones()) {
      zones += (zones.empty() ? "" : ", ") + z.value("zone", std::string());
    }
    return json{{"error",
                 std::format(
                     "the running policy decides connections by name in "
                     "zone{} {}: with name filtering off, those "
                     "connections would wait for nobody. Take the name "
                     "rules out of the policy and apply it first. "
                     "Nothing was changed",
                     zones.find(',') == std::string::npos ? "" : "s",
                     zones.empty() ? std::string("?") : zones)}}
        .dump();
  }
  if (want && !was) {
    e.l7_settings.enabled = true;
    if (auto started = e.l7.Start(e.l7_settings); !started) {
      e.l7.Disable();
      e.l7_settings.enabled = false;
      return json{{"error", std::format("name filtering could not start: "
                                        "{}. Nothing was changed",
                                        started.error())}}
          .dump();
    }
  } else if (!want && was) {
    e.l7.Disable();
    e.l7_settings.enabled = false;
  }
  spdlog::warn("name filtering (f-l7) is now {}{}", want ? "on" : "off",
               who.empty() ? std::string() : " by " + who);
  json out = {{"ok", true}, {"enabled", want}, {"changed", want != was}};
  if (e.config_path.empty()) {
    out["persisted"] = false;
    out["note"] = "no config file to persist to; this lasts until fd "
                  "restarts";
  } else if (auto err = PersistBlockKey(e.config_path, "l7", "enabled",
                                        want ? "true" : "false")) {
    out["persisted"] = false;
    out["note"] = std::format("applied, but {}: it reverts when fd "
                              "restarts", *err);
  } else {
    out["persisted"] = true;
  }
  out["status"] = L7StatusOf(e);
  return out.dump();
}

// `kSetGateway`: the Gateways' routes f-l7 serves on this node.
auto SetGateway(Engine& e, const std::string& payload) -> std::string {
  const json q = json::parse(payload, nullptr, false);
  if (!e.l7.Enabled()) {
    return json{{"error",
                 "Layer 7 (f-l7's handoff) is off on this node: no "
                 "Gateway is served. Nothing was changed"}}
        .dump();
  }
  if (auto taken = e.l7.SetGateway(q); !taken) {
    return json{{"error", std::format("gateway refused: {}. Nothing was "
                                      "changed",
                                      taken.error())}}
        .dump();
  }
  return json{{"ok", true},
              {"gateway", e.l7.Status().value("gateway", json::object())}}
      .dump();
}

// `kConntrackDelete`: forget every flow, or the one a 5-tuple names.
auto ConntrackDelete(Engine& e, const std::string& payload)
    -> std::string {
  json j = json::parse(payload, nullptr, false);
  if (!j.is_object()) {
    return std::string(
        R"({"error":"expected {\"all\": true} or a flow's tuple"})");
  }
  if (j.value("all", false)) {
    const uint32_t gone = e.conntrack.Flush();
    spdlog::warn("conntrack: flushed, {} flow(s) forgotten at an "
                 "operator's request", gone);
    return json{{"ok", true}, {"all", true}, {"deleted", gone}}
        .dump();
  }
  const std::string proto_name = j.value("proto", std::string{});
  const std::map<std::string, uint8_t> protos = {
      {"tcp", 6}, {"udp", 17}, {"icmp", 1}, {"icmp6", 58}};
  uint8_t proto = 0;
  if (const auto it = protos.find(proto_name); it != protos.end()) {
    proto = it->second;
  } else if (!proto_name.empty() &&
             proto_name.find_first_not_of("0123456789") ==
                 std::string::npos &&
             proto_name.size() <= 3 && std::stoi(proto_name) <= 255) {
    proto = static_cast<uint8_t>(std::stoi(proto_name));
  } else {
    return json{{"error",
                 std::format("'{}' is not a protocol: tcp, udp, "
                             "icmp, icmp6 or a number",
                             proto_name)}}
        .dump();
  }
  auto gone = e.conntrack.DeleteFlow(
      proto, j.value("src", std::string{}),
      j.value("src_port", static_cast<uint16_t>(0)),
      j.value("dst", std::string{}),
      j.value("dst_port", static_cast<uint16_t>(0)));
  if (!gone) return json{{"error", gone.error()}}.dump();
  if (*gone > 0) {
    spdlog::info("conntrack: {} {}:{} -> {}:{} forgotten at an "
                 "operator's request",
                 proto_name, j.value("src", std::string{}),
                 j.value("src_port", 0),
                 j.value("dst", std::string{}),
                 j.value("dst_port", 0));
  }
  return json{{"ok", true}, {"deleted", *gone}}.dump();
}

// `kSetConntrack`: one idle timeout, the old one for all of them, or
// the sweep's interval; applied, and written to fd.yaml.
auto SetConntrack(Engine& e, const std::string& arg) -> std::string {
  const auto colon = arg.find(':');
  if (colon == std::string::npos) {
    return std::string(
        R"({"error":"expected <kind>:<s> or gc_interval:<s>"})");
  }
  const std::string key = arg.substr(0, colon);
  const std::string raw = arg.substr(colon + 1);
  // `timeout` is the one timeout there was before 0.17: every
  // kind of flow but a closed one, as it meant then.
  const auto kind = ConnKindNamed(key);
  const bool every = key == "timeout";
  if (!kind && !every && key != "gc_interval") {
    return json{{"error",
                 std::format(
                     "'{}' is not a kind of flow (tcp_established, "
                     "tcp_opening, tcp_closing, tcp_closed, udp, "
                     "udp_stream, icmp, other), timeout (all of "
                     "them but tcp_closed) or gc_interval",
                     key)}}
        .dump();
  }
  long v = 0;
  try {
    v = std::stol(raw);
  } catch (...) {
    v = 0;
  }
  // A zero timeout expires every flow the moment it is created,
  // which reads as "the firewall dropped all my replies"; a zero
  // sweep never reclaims anything. Neither is a setting, so
  // neither is reachable. The upper bound is thirty days for a
  // timeout and a day for the sweep.
  const long most = key == "gc_interval" ? 86400 : kConnTimeoutMaxS;
  if (v < 1 || v > most) {
    return std::format(
        R"({{"error":"{} must be 1-{} seconds, got '{}'"}})", key,
        most, raw);
  }
  std::vector<std::string> keys;
  if (kind) {
    e.conntrack.timeouts.Set(*kind, static_cast<uint32_t>(v));
    keys.emplace_back(ConnKindName(*kind));
  } else if (every) {
    for (const auto k : kConnKinds) {
      if (k == ConnKind::kTcpClosed) continue;
      e.conntrack.timeouts.Set(k, static_cast<uint32_t>(v));
      keys.emplace_back(ConnKindName(k));
    }
  } else {
    e.conntrack.gc_interval_s = static_cast<uint32_t>(v);
    keys.emplace_back("gc_interval");
  }
  spdlog::info("conntrack {} is now {}s", key, v);
  // Each kind under its own key: the old `timeout:` key is read
  // (a value other than its shipped 300 s) and never written.
  std::optional<std::string> err;
  if (e.config_path.empty()) err = "no config file";
  for (const auto& k : keys) {
    if (err) break;
    err = PersistBlockKey(e.config_path, "conntrack", k,
                          std::format("{}s", v));
  }
  json out = e.conntrack.GetState();
  out["ok"] = true;
  out["set"] = key;
  out["persisted"] = !err.has_value();
  if (err) {
    out["note"] = std::format(
        "applied, but {} — it will revert on restart", *err);
  }
  return out.dump();
}

/// Whether two paths name one file, by their canonical form; an empty
/// path names nothing.
auto SamePath(const std::string& a, const std::string& b) -> bool {
  if (a.empty() || b.empty()) return false;
  std::error_code ea;
  std::error_code eb;
  const auto ca = std::filesystem::weakly_canonical(a, ea);
  const auto cb = std::filesystem::weakly_canonical(b, eb);
  return !ea && !eb ? ca == cb : a == b;
}

/// Now, in wall-clock seconds, as the recompile counts it.
auto RecompileNowS() -> std::int64_t {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

/// The recompile's hands on this engine (f/recompile.h).
auto RecompileDepsFor(Engine& e) -> RecompileDeps {
  RecompileDeps d;
  d.facts = [&e] {
    RecompileFacts f;
    std::error_code ec;
    f.source_configured =
        !e.watcher.source_path.empty() &&
        std::filesystem::exists(e.watcher.source_path, ec);
    const auto& src = e.zone_bundle.policy_source;
    f.bundle_from_source =
        src.known && SamePath(src.path, e.watcher.source_path);
    f.degraded = e.guard_status.degraded;
    f.bundle_compiler = e.zone_bundle.compiler_version;
    f.confirm_armed = e.confirm.armed;
    if (!e.update_state_path.empty()) {
      std::ifstream in(e.update_state_path);
      if (in) {
        std::stringstream ss;
        ss << in.rdbuf();
        f.update = UpdateHoldFrom(ss.str());
      }
    }
    // fwl is asked only where its answer can matter: a Kubernetes node
    // has no business running it here.
    if (f.source_configured && f.bundle_from_source && !f.degraded) {
      f.installed = FwlVersion(e.watcher.fwl_path);
    } else {
      f.installed = std::unexpected(std::string("not asked"));
    }
    return f;
  };
  d.running = [&e] {
    return e.guard_status.running.empty()
               ? CurrentVersion(e.watcher.compiled_dir)
               : e.guard_status.running;
  };
  d.recompile = [&e]() -> std::expected<RecompileDone, RecompileRefused> {
    const std::string from = e.guard_status.running.empty()
                                 ? CurrentVersion(e.watcher.compiled_dir)
                                 : e.guard_status.running;
    auto r = RecompileRunning(e, e.zone_bundle.policy_source.sha256, from);
    if (!r) {
      return std::unexpected(RecompileRefused{
          .source_changed = r.error().code == ReloadError::kSourceChanged,
          .message = r.error().message});
    }
    return RecompileDone{.version = r->version};
  };
  // Wall-clock seconds: `at_s` is a moment `fctl status` reports.
  d.now_s = [] { return RecompileNowS(); };
  return d;
}

/// The confirm window's hands on this engine (f/policy_confirm.h).
auto ConfirmDepsFor(Engine& e) -> ConfirmDeps {
  ConfirmDeps d;
  d.reload = [&e]() -> std::expected<ConfirmReload, std::string> {
    // On trial: the last-known-good moves when it is confirmed.
    auto r = ReloadFromSource(e, Acceptance::kOnTrial);
    if (!r) return std::unexpected(ReloadErrorReply(r.error()));
    return ConfirmReload{.version = r->version,
                         .program_updated = r->program_updated};
  };
  d.revert = [&e](const std::string& version) {
    return RevertPolicy(e, version);
  };
  d.current_version = [&e] {
    return CurrentVersion(e.watcher.compiled_dir);
  };
  d.now_s = [] { return static_cast<std::int64_t>(CurrentTimeS()); };
  d.source_root = SourceRoot(e);
  d.policy_dir = PolicyDirName(e);
  d.source = e.watcher.source_path;
  d.set_source = [&e](const std::string& path) {
    return SwitchSource(e, path);
  };
  d.read_file = ReadSourceFile;
  d.write_file = WriteSourceFile;
  d.remove_file = [root = d.source_root](const std::string& path) {
    return RemoveSourceFile(path, root);
  };
  d.source_changed = [&e] { WatcherRebaseline(e.watcher); };
  d.autoreload = [&e] { return e.watcher.running.load(); };
  d.rules = [&e] { return sysconfig::LoadChangeRules(e.change_rules_path); };
  return d;
}

// Read the change rules, or set one of them and write the file.
auto ChangeRulesAnswer(Engine& e, const std::string& payload) -> json {
  auto out = sysconfig::ChangeRulesRequest(e.change_rules_path, payload);
  if (out.contains("discarded")) {
    spdlog::warn("change rules: {} was in error ({}); rewritten from the "
                 "defaults",
                 e.change_rules_path,
                 out.value("discarded", std::string()));
  }
  if (out.contains("changed")) {
    const auto& c = out["changed"];
    const auto who = c.value("who", std::string());
    spdlog::warn("change rule {} is now {} (was {}){}",
                 c.value("key", std::string()),
                 c.value("to", std::string()),
                 c.value("from", std::string()),
                 who.empty() ? std::string() : " by " + who);
  }
  return out;
}

auto HandleRequest(Engine& e, const std::string& req_str)
    -> std::string {
  if (req_str.empty()) {
    return R"({"error":"empty request"})";
  }
  auto cmd = static_cast<Cmd>(
      static_cast<uint8_t>(req_str[0]));
  switch (cmd) {
    case Cmd::kGetStatus: {
      return GetFullState(e).dump();
    }
    case Cmd::kGetL7:
      return GetL7(e, req_str.substr(1));
    case Cmd::kSetL7:
      return SetL7(e, req_str.substr(1));
    case Cmd::kSetGateway:
      return SetGateway(e, req_str.substr(1));
    case Cmd::kSetLogLevel: {
      const std::string level = req_str.substr(1);
      if (!ApplyLogLevel(level)) {
        return std::format(
            R"({{"error":"'{}' is not a level; use trace, debug, )"
            R"(info, warn or error"}})", level);
      }
      e.log_level = level;
      spdlog::info("log level is now '{}'", level);
      if (e.config_path.empty()) {
        // Started with no config file, so there is nowhere for this
        // to survive to. Said plainly: a level that silently will not
        // outlive the process is the opposite of why it was raised.
        return std::format(
            R"({{"ok":true,"level":"{}","persisted":false,)"
            R"("note":"no config file to persist to; this lasts )"
            R"(until fd restarts"}})", level);
      }
      if (auto err = PersistLogLevel(e.config_path, level)) {
        return std::format(
            R"({{"ok":true,"level":"{}","persisted":false,)"
            R"("note":"applied, but {} — it will revert on restart"}})",
            level, *err);
      }
      return std::format(
          R"({{"ok":true,"level":"{}","persisted":true}})", level);
    }
    case Cmd::kSetAutoreload: {
      const std::string arg = req_str.substr(1);
      const bool running = e.watcher.running.load();

      if (arg.rfind("interval:", 0) == 0) {
        const std::string secs = arg.substr(9);
        long v = 0;
        try {
          v = std::stol(secs);
        } catch (...) {
          v = 0;
        }
        // An interval of zero is a busy loop on the filesystem and
        // an interval of an hour is indistinguishable from off.
        if (v < 1 || v > 3600) {
          return std::format(
              R"({{"error":"interval must be 1-3600 seconds, got )"
              R"('{}'"}})", secs);
        }
        // Stop before writing `interval` and start after. Not
        // cosmetic: the polling thread reads `w.interval` every
        // iteration and it is a plain value, so writing it under a
        // live thread is a data race. Stopping also means the new
        // interval takes effect now rather than after one more
        // sleep at the old one.
        if (running) WatcherStop(e.watcher);
        e.watcher.interval = std::chrono::seconds{v};
        if (running) WatcherStart(e.watcher);
        auto err = e.config_path.empty()
                       ? std::optional<std::string>{"no config file"}
                       : PersistBlockKey(e.config_path, "watch", "interval",
                                         std::format("{}s", v));
        spdlog::info("autoreload interval is now {}s", v);
        json out{{"ok", true},
                 {"interval_s", v},
                 {"enabled", running},
                 {"persisted", !err.has_value()}};
        if (err) {
          out["note"] =
              std::format("applied, but {} — it will revert on "
                          "restart", *err);
        }
        return out.dump();
      }

      if (arg != "on" && arg != "off") {
        return std::format(
            R"({{"error":"expected on, off or interval:<seconds>, )"
            R"(got '{}'"}})", arg);
      }
      const bool want = arg == "on";

      // Refuse rather than start a watcher with nothing to watch.
      // A thread polling the empty string would report "autoreload
      // on" in `show status` and never reload anything.
      if (want && e.watcher.source_path.empty()) {
        return std::string(
            R"({"error":"no watch source is configured; set )"
            R"(watch.source in the config file first"})");
      }

      if (want != running) {
        if (want) {
          // Re-baseline before starting. A box booted with
          // watch.enabled false never ran WatcherInit, so its
          // fingerprint is 0 and the first poll would read the
          // unchanged file as changed and reload a policy nobody
          // touched. Turning autoreload on must not itself be a
          // reload. Re-running it when the watcher *was* configured
          // is harmless and keeps the two paths identical.
          auto init = WatcherInit(e.watcher, e.watcher.source_path,
                                  e.watcher.compiled_dir,
                                  e.watcher.interval);
          if (!init) {
            return json({{"error", init.error().message}}).dump();
          }
          WatcherStart(e.watcher);
        } else {
          WatcherStop(e.watcher);
        }
        spdlog::info("autoreload is now {}", want ? "on" : "off");
      }

      auto err = e.config_path.empty()
                     ? std::optional<std::string>{"no config file"}
                     : PersistBlockKey(e.config_path, "watch", "enabled",
                                       want ? "true" : "false");
      json out{{"ok", true},
               {"enabled", want},
               {"changed", want != running},
               {"interval_s",
                static_cast<int64_t>(e.watcher.interval.count())},
               {"source", e.watcher.source_path},
               {"persisted", !err.has_value()}};
      if (err) {
        out["note"] = std::format(
            "applied, but {} — it will revert on restart", *err);
      }
      return out.dump();
    }
    case Cmd::kSetConntrack:
      return SetConntrack(e, req_str.substr(1));
    case Cmd::kStop: {
      spdlog::info("Received stop command.");
      e.state.store(EngineState::kStopping,
                    std::memory_order_release);
      return R"({"ok":true})";
    }
    case Cmd::kReloadProg: {
      // Recompile the configured source and hot-swap it. On any
      // failure (compile error, invalid bundle) ReloadFromSource
      // leaves the running program untouched — the reload path never
      // installs a broken program.
      //
      // An apply with no confirm window, so the box's change rules are
      // asked first: whoever sends nothing has reviewed nothing.
      //
      // A reload that puts back what ran before is a way out, and is
      // not asked for leave (IsRestoreRequest); it is said in the log.
      const auto plain = req_str.substr(1);
      if (IsRestoreRequest(plain)) {
        spdlog::warn("reload asked for as a restore{}: not held to the "
                     "change rules",
                     ParseWho(plain).empty() ? std::string()
                                             : " by " + ParseWho(plain));
      } else if (auto no = RulesRefusal(ConfirmDepsFor(e),
                                        ParsePlainRequest(plain))) {
        spdlog::warn("reload refused: {}",
                     no->value("error", std::string()));
        return no->dump();
      }
      // The source may be switched with it (a policy directory made
      // from the one file, or the file from it), and is switched back
      // when what it names does not load.
      const auto asked = json::parse(plain, nullptr, false);
      const std::string switch_to =
          asked.is_object() ? asked.value("source", std::string())
                            : std::string();
      std::string old_source;
      if (!switch_to.empty() && switch_to != e.watcher.source_path) {
        if (!IsPolicySourceRoot(SourceRoot(e), switch_to,
                                PolicyDirName(e))) {
          return json({{"error",
                        std::format("{} cannot be this box's policy: it is "
                                    "a .fw file in {} or its policy "
                                    "directory",
                                    switch_to, SourceRoot(e))}})
              .dump();
        }
        old_source = e.watcher.source_path;
        if (const auto why = SwitchSource(e, switch_to); !why.empty()) {
          return json({{"error", why}}).dump();
        }
      }
      auto r = ReloadFromSource(e);
      if (!r) {
        if (!old_source.empty()) (void)SwitchSource(e, old_source);
        return ReloadErrorReply(r.error());
      }
      json done = {
          {"status", "reloaded"},
          {"version", r->version},
          {"language", r->language},
          {"program_updated", r->program_updated},
      };
      if (!old_source.empty()) done["source"] = switch_to;
      return done.dump();
    }
    case Cmd::kLoadBundle: {
      // A bundle compiled by someone else -- the CNI agent -- loaded
      // through the reload path's own stage / apply / commit, so the
      // two cannot disagree about what `current` means.
      const auto j = json::parse(req_str.substr(1), nullptr, false);
      if (j.is_discarded() || !j.is_object() || !j.contains("version") ||
          !j["version"].is_string()) {
        return json({{"error",
                      "payload is {\"version\": \"<bundle directory>\"}"}})
            .dump();
      }
      if (e.confirm.armed) {
        return json({{"error",
                      "a confirmed reload is waiting; confirm it, or let "
                      "it revert, before loading another bundle"}})
            .dump();
      }
      auto r = LoadCompiledBundle(e, j["version"].get<std::string>());
      if (!r) {
        return ReloadErrorReply(r.error());
      }
      return json({
          {"status", "loaded"},
          {"version", r->version},
          {"language", r->language},
          {"program_updated", r->program_updated},
      }).dump();
    }
    case Cmd::kReloadProgConfirmed: {
      auto parsed = ParseConfirmRequest(req_str.substr(1));
      if (!parsed) return json({{"error", parsed.error()}}).dump();
      const auto reply = ApplyConfirmed(&e.confirm, &e.confirm_last,
                                        ConfirmDepsFor(e), *parsed);
      if (!reply.contains("error")) {
        spdlog::warn(
            "policy {} is live but UNCONFIRMED{}; reverting to {} in "
            "{} minute(s) unless confirmed",
            e.confirm.pending,
            e.confirm.who.empty()
                ? std::string()
                : std::format(" (applied by {}{})", e.confirm.who,
                              e.confirm.from.empty()
                                  ? std::string()
                                  : " from " + e.confirm.from),
            e.confirm.revert_to, parsed->minutes);
      }
      return reply.dump();
    }
    case Cmd::kConfirmProg: {
      const std::string who = ParseWho(req_str.substr(1));
      const auto reply = ConfirmPolicy(&e.confirm, &e.confirm_last,
                                       ConfirmDepsFor(e), who);
      if (!reply.contains("error")) {
        spdlog::info("policy {} confirmed{}; revert timer disarmed",
                     reply.value("confirmed", std::string()),
                     who.empty() ? std::string() : " by " + who);
        // Confirmed: nobody can take it back now, so it is the
        // last-known-good. What runs is what `current` names (a reload
        // inside the window may have followed the first).
        NoteLive(e, CurrentVersion(e.watcher.compiled_dir),
                 Acceptance::kAccepted);
      }
      return reply.dump();
    }
    case Cmd::kRevertProg: {
      const std::string who = ParseWho(req_str.substr(1));
      const auto reply = RevertNow(&e.confirm, &e.confirm_last,
                                   ConfirmDepsFor(e), who);
      if (reply.contains("error")) {
        spdlog::error("{}", reply.value("error", std::string()));
      } else {
        spdlog::warn("policy {} reverted to {} on request{}",
                     reply.value("abandoned", std::string()),
                     reply.value("reverted_to", std::string()),
                     who.empty() ? std::string() : " of " + who);
      }
      return reply.dump();
    }
    case Cmd::kExtendConfirm: {
      auto parsed = ParseExtendRequest(req_str.substr(1));
      if (!parsed) return json({{"error", parsed.error()}}).dump();
      const auto reply = ExtendConfirm(&e.confirm, ConfirmDepsFor(e),
                                       parsed->first, parsed->second);
      if (!reply.contains("error")) {
        spdlog::warn("confirm window of policy {} extended to {} "
                     "minute(s) from now{}",
                     e.confirm.pending, parsed->first,
                     parsed->second.empty() ? std::string()
                                            : " by " + parsed->second);
      }
      return reply.dump();
    }
    case Cmd::kChangeRules: {
      return ChangeRulesAnswer(e, req_str.substr(1)).dump();
    }
    case Cmd::kGetZones: {
      return ZonesAnswer(e).dump();
    }
    case Cmd::kGetNat: {
      json j;
      json arr = json::array();
      // The same clock the datapath stamps with (bpf_ktime_get_ns is
      // CLOCK_MONOTONIC), so the difference is a real age and not two
      // unrelated numbers subtracted.
      auto now_ns = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::nanoseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count());
      int fd = e.zone_bundle.nat_fd;
      if (fd >= 0) {
        FwlNatKey key{}, next{};
        FwlNatValue val{};
        bool has =
            bpf_map_get_next_key(fd, nullptr, &next) == 0;
        while (has) {
          if (bpf_map_lookup_elem(fd, &next, &val) == 0) {
            // fwl_nat holds reply mappings, so nat_type is what the
            // RETURN packet rewrites — the inverse of the original
            // action. Report the original direction operators expect:
            // a reply that restores the destination (DNAT) came from an
            // outbound snat/masquerade; one that restores the source
            // (SNAT) came from an inbound dnat/port-forward.
            // A key held for a `proxy to` onward leg (f/l7_term.h
            // kFwlNatHeld) translates nothing: the leg leaves from the
            // box's own socket, already from the address shown.
            const char* dir = val.nat_type == 2                ? "snat"
                              : val.nat_type == kFwlNatHeld ? "proxy"
                                                             : "dnat";
            // How long since the datapath last touched this mapping.
            // A list of translations with no ages cannot answer the
            // question an operator is actually asking — "is any of
            // this still real" — and the reclamation rule is stated in
            // exactly these terms.
            uint64_t idle_ns = now_ns > val.last_seen_ns
                                   ? now_ns - val.last_seen_ns
                                   : 0;
            arr.push_back({
                {"proto", ProtoName(next.proto)},
                {"orig_src", Ipv4Str(next.src_addr)},
                {"orig_dst", Ipv4Str(next.dst_addr)},
                {"orig_src_port", next.src_port},
                {"orig_dst_port", next.dst_port},
                {"new_addr", Ipv4Str(val.new_addr)},
                {"new_port", val.new_port},
                {"type", dir},
                {"idle_s", idle_ns / 1'000'000'000ULL},
            });
          }
          key = next;
          has = bpf_map_get_next_key(fd, &key, &next) == 0;
          if (arr.size() >= kMaxDumpEntries) {
            j["truncated"] = true;
            break;
          }
        }
      }
      // The IPv6 tc NAT's mappings (`fwl_nat6`), in the same list: an
      // IPv6 reply mapping is always the reply of an outbound
      // masquerade or SNAT, so its direction is "snat".
      int fd6 = e.zone_bundle.nat6_fd;
      if (fd6 >= 0 && arr.size() < kMaxDumpEntries) {
        FwlNat6Key key6{}, next6{};
        FwlNat6Value val6{};
        bool has6 = bpf_map_get_next_key(fd6, nullptr, &next6) == 0;
        while (has6) {
          if (bpf_map_lookup_elem(fd6, &next6, &val6) == 0) {
            uint64_t idle_ns = now_ns > val6.last_seen_ns
                                   ? now_ns - val6.last_seen_ns
                                   : 0;
            arr.push_back({
                {"proto", next6.proto == 58 ? std::string("icmp6")
                                            : ProtoName(next6.proto)},
                {"orig_src", Ipv6Str(next6.src_addr)},
                {"orig_dst", Ipv6Str(next6.dst_addr)},
                {"orig_src_port", next6.src_port},
                {"orig_dst_port", next6.dst_port},
                {"new_addr", Ipv6Str(val6.new_addr)},
                {"new_port", val6.new_port},
                {"type", val6.nat_type == 2 ? "snat" : "dnat"},
                {"idle_s", idle_ns / 1'000'000'000ULL},
            });
          }
          key6 = next6;
          has6 = bpf_map_get_next_key(fd6, &key6, &next6) == 0;
          if (arr.size() >= kMaxDumpEntries) {
            j["truncated"] = true;
            break;
          }
        }
      }
      j["translations"] = arr;
      // The masquerade source addresses the datapath is actually
      // holding, read back per zone off the maps the programs read.
      AddMasqSources(e.zone_bundle, &j);
      return j.dump();
    }
    case Cmd::kConntrackDelete:
      return ConntrackDelete(e, req_str.substr(1));
    case Cmd::kGetConntrack: {
      json arr = json::array();
      int fd = e.conntrack.map_fd;
      // `last_seen_ns` is the datapath's bpf_ktime_get_ns, which is
      // this clock.
      struct timespec mono = {};
      clock_gettime(CLOCK_MONOTONIC, &mono);
      const uint64_t mono_ns =
          static_cast<uint64_t>(mono.tv_sec) * 1'000'000'000ULL +
          static_cast<uint64_t>(mono.tv_nsec);
      if (fd >= 0) {
        ConnKey key{}, next{};
        ConnValue val{};
        bool has =
            bpf_map_get_next_key(fd, nullptr, &next) == 0;
        while (has) {
          if (bpf_map_lookup_elem(fd, &next, &val) == 0) {
            arr.push_back({
                {"proto", ProtoName(next.proto)},
                {"src", Ipv4Str(next.src_addr)},
                {"dst", Ipv4Str(next.dst_addr)},
                {"src_port", next.src_port},
                {"dst_port", next.dst_port},
                // What the entry's `state` bits say of the connection
                // (ConnStateLabel), never a packet's classification:
                // every entry listed is one a packet reads established.
                {"state", ConnStateLabel(val.state)},
                // What its idle timeout is chosen by, how long it has
                // been idle, and the timeout the sweep applies to it
                // now (its kind's, shortened while the table is under
                // pressure).
                {"kind", ConnKindName(ConnKindOf(next.proto, val.state))},
                {"idle_s", mono_ns > val.last_seen_ns
                               ? (mono_ns - val.last_seen_ns) /
                                     1'000'000'000ULL
                               : 0},
                {"timeout_s",
                 static_cast<uint64_t>(
                     e.conntrack.TimeoutFor(next.proto, val.state)) *
                     e.conntrack.last_scale / 1000},
                {"delivered", (val.state & kConnUndelivered) == 0},
                {"packets", val.packets},
                {"last_seen_ns", val.last_seen_ns},
            });
          }
          key = next;
          has = bpf_map_get_next_key(fd, &key, &next) == 0;
          // The response is a bare array (the CLI/UI consume it as one),
          // so cap it and log rather than reshape to add a flag — the
          // point is to not block the control loop serializing 64k
          // entries.
          if (arr.size() >= kMaxDumpEntries) {
            spdlog::warn("conntrack dump truncated at {} entries",
                         kMaxDumpEntries);
            break;
          }
        }
      }
      return arr.dump();
    }
    case Cmd::kGetFwlCounters: {
      // The policy's own `count <name>` statements, per zone. Both
      // halves of each answer were captured by the load that put the
      // program in the packet path: the map descriptor from the
      // object, the name->slot table from the generated C beside it.
      // Nothing here re-derives the pairing, and nothing here numbers
      // anything — the name the operator wrote travels with the value.
      std::vector<ZoneCounters> zones;
      zones.reserve(e.zone_bundle.programs.size());
      for (const auto& p : e.zone_bundle.programs) {
        BpfCounterMap map(p.counters_fd);
        zones.push_back(ReadZoneCounters(
            p.zone, p.counters,
            p.counters_fd >= 0 ? &map : nullptr));
      }
      // And the endpoints zones' programs, one per hook, each under the
      // name of the hook it serves (`pods/tc_ingress`): a `count` in a
      // tc block is the policy's as much as one in an @xdp block is.
      // Only those that declare a counter, so a bundle without any
      // answers what it always did.
      for (const auto& p : e.zone_bundle.endpoint_programs) {
        if (p.counters.slots.empty()) continue;
        BpfCounterMap map(p.counters_fd);
        zones.push_back(ReadZoneCounters(
            std::format("{}/{}", p.zone, TcHookName(p.hook)), p.counters,
            p.counters_fd >= 0 ? &map : nullptr));
      }
      return ZoneCountersToJson(zones).dump();
    }
    case Cmd::kGetFwlRules: {
      // What this box is enforcing, zone by zone, in policy order.
      // Every rule below was captured by the load that put the program
      // in the packet path — from the manifest read in that same call,
      // not from the bundle directory as it stands now. A policy
      // recompiled since the load leaves this answer alone, which is
      // the whole point: it describes the packet path, and the source
      // digest beside it is what tells an operator the two have parted
      // company.
      std::vector<ZoneRules> zones;
      zones.reserve(e.zone_bundle.programs.size());
      for (const auto& p : e.zone_bundle.programs) {
        zones.push_back(p.rules);
      }
      return ZoneRulesToJson(zones, e.zone_bundle.policy_source)
          .dump();
    }
    case Cmd::kTableAdd:
    case Cmd::kTableDel:
    case Cmd::kTableReplace:
    case Cmd::kTableReload: {
      const bool need_entries =
          cmd == Cmd::kTableAdd || cmd == Cmd::kTableDel;
      auto table_req = ParseTableRequest(req_str.substr(1), need_entries);
      if (!table_req) {
        return json({{"error", table_req.error()}}).dump();
      }
      json reply;
      switch (cmd) {
        case Cmd::kTableAdd:
          reply = TableAdd(e.tables, *table_req);
          break;
        case Cmd::kTableDel:
          reply = TableDel(e.tables, *table_req);
          break;
        case Cmd::kTableReplace:
          reply = TableReplace(e.tables, *table_req);
          break;
        default:
          reply = TableReload(e.tables, *table_req);
          break;
      }
      TellL7OfTables(e);
      return reply.dump();
    }
    case Cmd::kTableForget: {
      auto table_req = ParseTableRequest(req_str.substr(1), true);
      if (!table_req) {
        return json({{"error", table_req.error()}}).dump();
      }
      return TableForget(e.tables, *table_req).dump();
    }
    case Cmd::kTableBatch: {
      auto ops = ParseTableBatch(req_str.substr(1));
      if (!ops) {
        return json({{"error", ops.error()}, {"refused", true}}).dump();
      }
      auto reply = TableBatch(e.tables, *ops);
      TellL7OfTables(e);
      return reply.dump();
    }
    case Cmd::kEndpointAttach:
    case Cmd::kEndpointDetach: {
      const bool attach = cmd == Cmd::kEndpointAttach;
      auto ep_req = ParseEndpointRequest(req_str.substr(1), attach);
      if (!ep_req) {
        return json({{"error", ep_req.error()}}).dump();
      }
      auto map = MakeBpfEndpointMap(e.zone_bundle.endpoint_map_fd);
      auto addrs = MakeBpfEndpointAddressMap(
          e.zone_bundle.endpoint_addr4_fd, e.zone_bundle.endpoint_addr6_fd);
      auto reply = attach ? AttachEndpoint(e.endpoints, e.zone_bundle,
                                           map.get(), *ep_req, addrs.get())
                          : DetachEndpoint(e.endpoints, map.get(),
                                           ep_req->ifname, addrs.get());
      SyncL7Onward(e);
      return reply.dump();
    }
    case Cmd::kGetFlowEvents: {
      return FlowEventsAnswer(e, req_str.substr(1)).dump();
    }
    case Cmd::kGetDropEvents: {
      return DropEventsAnswer(e, req_str.substr(1)).dump();
    }
    case Cmd::kEndpointList: {
      auto list = ListEndpoints(e.endpoints, e.zone_bundle);
      // Socket-level Services: the node's own sockets, beside the pods.
      list["sockets"] = SocketStatus(e.sockets, e.zone_bundle);
      return list.dump();
    }
    case Cmd::kTableList: {
      const std::string payload = req_str.substr(1);
      if (payload.empty()) {
        return TableList(e.tables, "").dump();
      }
      auto table_req = ParseTableRequest(payload, false);
      if (!table_req) {
        return json({{"error", table_req.error()}}).dump();
      }
      return TableList(e.tables, table_req->table).dump();
    }
    default:
      return R"({"error":"unknown command"})";
  }
}

}  // namespace

auto SyncL7Onward(Engine& e) -> void {
  std::vector<std::pair<std::string, int>> attached;
  attached.reserve(e.endpoints.endpoints.size());
  for (const auto& [name, ep] : e.endpoints.endpoints) {
    attached.emplace_back(ep.zone, ep.ifindex);
  }
  e.l7.SetOnwardPorts(OnwardPortsOf(e.zone_bundle.l7_manifest, attached));
}

auto OfferL7(Engine& e, const std::string& bundle_dir) -> void {
  e.l7.Offer(e.zone_bundle, bundle_dir);
  SyncL7Onward(e);
  if (const auto n = AdoptL7Tables(e.tables, e.l7.TableNames()); n > 0) {
    spdlog::info("f-l7: {} table(s) only f-l7 reads take runtime writes "
                 "through their files",
                 n);
  }
}

auto TellL7OfTables(Engine& e) -> void {
  // The keys each write changed in a table f-l7 reads, as they now
  // stand; sent at once, or merged into the send the interval since
  // the last one allows (f/l7_tables.h). A write that changed nothing
  // f-l7 reads marked no key, and sends nothing.
  if (e.l7.TableNames().empty()) return;
  for (const auto& name : e.l7.TableNames()) {
    auto it = e.tables.tables.find(name);
    if (it == e.tables.tables.end() || it->second.l7_touched.empty()) {
      continue;
    }
    auto& t = it->second;
    e.l7.NoteTables(name, t.entries.size(), TakeL7Changes(&t));
  }
  e.l7.FlushTables(MonoNowNs());
}

auto AttachTables(Engine& e) -> void {
  const auto now_s = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now()
                             .time_since_epoch())
                         .count();
  e.tables = BuildTableStore(e.zone_bundle.tables,
                             e.zone_bundle.table_aliases,
                             e.zone_bundle.table_fds, now_s);
  if (!e.table_pins_path.empty() &&
      !WriteTablePinOwners(e.table_pins_path, e.zone_bundle.tables)) {
    spdlog::warn("cannot record table pin owners in {}; the next load "
                 "adopts table pins by shape alone",
                 e.table_pins_path);
  }
}

auto AttachEndpoints(Engine& e, std::string_view when) -> void {
  if (e.endpoints.endpoints.empty()) {
    return;
  }
  auto map = MakeBpfEndpointMap(e.zone_bundle.endpoint_map_fd);
  auto addrs = MakeBpfEndpointAddressMap(e.zone_bundle.endpoint_addr4_fd,
                                         e.zone_bundle.endpoint_addr6_fd);
  auto report =
      RebindEndpoints(e.endpoints, e.zone_bundle, map.get(), addrs.get());
  spdlog::info("{}: {} endpoint(s) moved onto this bundle's programs, {} "
               "dropped", when, report.moved, report.dropped.size());
  SyncL7Onward(e);
}

auto HandleControlRequest(Engine& e, const std::string& req)
    -> std::string {
  return HandleRequest(e, req);
}

auto AttachRouteMgr(Engine& e) -> void {
  e.route.stats_fd = e.zone_bundle.route_stats_fd;
  e.route.enabled = e.route.stats_fd >= 0;
  // POLICY-lifetime map: the pin is discarded on a reload and the new
  // bundle counts from zero, so the "already reported" watermarks have
  // to reset with it. Otherwise the first drops after a reload sit
  // below the old mark and are never logged — the daemon goes quiet
  // about exactly the event it exists to shout about.
  e.route.reported_no_route = 0;
  e.route.reported_no_neigh = 0;
}

auto AttachNeighMgr(Engine& e) -> void {
  e.neigh.datapath_ifindexes.clear();
  for (uint32_t i = 0; i < e.ifaces.count(); i++) {
    e.neigh.datapath_ifindexes.push_back(e.ifaces.interfaces[i].ifindex);
  }
  // POLICY-lifetime map: the pin is discarded on a reload and the new
  // bundle's queue starts empty, so this daemon's own memory of what it
  // has already asked for and already reported has to start empty with
  // it. Carried over, a next hop the previous policy could not resolve
  // would sit in the throttle table suppressing the first solicitation
  // the NEW policy needs.
  e.neigh.last_solicit_ns.clear();
  e.neigh.reported.clear();
  e.neigh.outstanding.clear();
  e.neigh.wanted.reset();
  int fd = e.zone_bundle.neigh_wanted_fd;
  if (fd >= 0) {
    e.neigh.wanted = MakeBpfNeighWanted(fd);
    if (e.neigh.kernel == nullptr) {
      e.neigh.kernel = MakeNetlinkNeighKernel();
    }
  }
  e.neigh.enabled =
      e.neigh.wanted != nullptr && e.neigh.kernel != nullptr;
  if (!e.neigh.enabled && e.zone_bundle.route_stats_fd >= 0) {
    // A bundle that CAN redirect and carries no queue: compiled before
    // the map existed. Not a load failure — the box works exactly as it
    // did — but it is the box that stays black-holed after a power cut
    // until something it originates happens to go the same way, and
    // "recompile the policy" is a thing an operator can act on only if
    // somebody says it.
    spdlog::warn(
        "next hop: this bundle carries no fwl_neigh_wanted map, so it "
        "was compiled before fd could resolve its own next hops. After "
        "a reboot a masquerading zone forwards nothing until something "
        "on this box talks upstream first. Recompile the policy to fix "
        "it.");
  }
}

auto JudgeArming(size_t xdp_programs, size_t xdp_interfaces,
                 size_t endpoint_programs, size_t endpoints)
    -> DatapathArming {
  if (xdp_programs > 0) {
    if (xdp_interfaces == 0) {
      return {false,
              "NO interface is running an f program, so nothing is being "
              "filtered"};
    }
    if (endpoint_programs == 0) {
      return {true, std::format("datapath armed on {} interface(s)",
                                xdp_interfaces)};
    }
    return {true, std::format("datapath armed on {} interface(s) and {} "
                              "endpoint(s)", xdp_interfaces, endpoints)};
  }
  if (endpoint_programs > 0) {
    return {true, std::format("datapath armed: {} endpoint program(s) "
                              "loaded, {} endpoint(s) attached",
                              endpoint_programs, endpoints)};
  }
  return {false, "NO program is loaded, so nothing is being filtered"};
}

auto DatapathArmed(const Engine& e) -> DatapathArming {
  return JudgeArming(e.zone_bundle.programs.size(), e.ifaces.count(),
                     e.zone_bundle.endpoint_programs.size(),
                     e.endpoints.endpoints.size());
}

auto SetForwardingFromDatapath(Engine& e, std::string_view when)
    -> void {
  // One fact, one knob. Not the zone count, not whether any zone
  // redirects — what the KERNEL accepted: XDP programs on interfaces,
  // or the endpoint programs every pod's veth gets on attach. A policy
  // analysis can be wrong about whether this box routes; this cannot
  // be wrong about whether it filters.
  const auto arming = DatapathArmed(e);
  e.route.SetForwarding(arming.armed,
                        std::format("{}: {}", when, arming.summary));
}

auto ServiceLinkEvents(Engine& e, const LinkDrain& drain,
                       std::int64_t now_s, std::int64_t sweep_s)
    -> std::vector<std::string> {
  std::vector<std::string> dropped;
  if (e.endpoints.endpoints.empty()) {
    e.last_endpoint_sweep_s = now_s;
    return dropped;
  }
  bool any_deleted = false;
  for (const auto& ev : drain.events) any_deleted |= ev.deleted;
  if (!any_deleted && !drain.overflowed &&
      now_s - e.last_endpoint_sweep_s < sweep_s) {
    return dropped;
  }
  auto map = MakeBpfEndpointMap(e.zone_bundle.endpoint_map_fd);
  auto addrs = MakeBpfEndpointAddressMap(e.zone_bundle.endpoint_addr4_fd,
                                         e.zone_bundle.endpoint_addr6_fd);
  for (const auto& ev : drain.events) {
    if (!ev.deleted) continue;
    auto d = DropEndpointsOnIfindex(
        e.endpoints, map.get(), addrs.get(), ev.ifindex,
        std::format("RTNETLINK: {} (ifindex {}) was deleted",
                    ev.name.empty() ? std::string("its interface") : ev.name,
                    ev.ifindex));
    dropped.insert(dropped.end(), d.begin(), d.end());
  }
  if (drain.overflowed) {
    spdlog::warn("endpoints: the link watch overflowed and lost events; "
                 "rescanning every endpoint");
  }
  if (drain.overflowed || now_s - e.last_endpoint_sweep_s >= sweep_s) {
    e.last_endpoint_sweep_s = now_s;
    auto d = PruneVanishedEndpoints(e.endpoints, map.get(), addrs.get());
    dropped.insert(dropped.end(), d.begin(), d.end());
  }
  if (!dropped.empty()) SyncL7Onward(e);
  return dropped;
}

auto ZonesAnswer(const Engine& e) -> json {
  // v0.4 multi-zone bundle topology. Empty on the single-program
  // path (no zones declared).
  json arr = json::array();
  for (const auto& p : e.zone_bundle.programs) {
    json attached = json::array();
    // Aggregate the XDP attach mode across the zone's interfaces:
    // a single value if they agree, "mixed" otherwise.
    std::string mode;
    for (int idx : p.ifindexes) {
      char nm[IF_NAMESIZE] = {};
      if (if_indextoname(static_cast<unsigned int>(idx), nm)) {
        attached.push_back(std::string(nm));
      }
      auto m = XdpMode(idx);
      if (mode.empty()) {
        mode = m;
      } else if (mode != m) {
        mode = "mixed";
      }
    }
    arr.push_back({
        {"zone", p.zone},
        {"interfaces", p.interfaces},
        {"redirects_to", p.redirects_to},
        {"masquerades", p.masquerades},
        {"attached", attached},
        {"attached_count", p.ifindexes.size()},
        {"xdp_mode", mode.empty() ? "none" : mode},
        // Why a port of the zone runs generic XDP, one sentence each
        // (f/xdp_modes.h); empty when all run native.
        {"xdp_generic", XdpGenericReasons(e.zone_bundle.xdp_ports, p.zone)},
        // What the zone's program returned, counted (`stats = on`), or
        // `{"enabled": false}`: an older client reads past the key.
        {"stats", VerdictsToJson(ReadVerdictRows(p.verdicts_fd))},
        // The zone's `drop_events` rate, records a second; 0 for a
        // zone that records none.
        {"drop_events", p.drop_events},
    });
  }
  return arr;
}

auto ServiceDropEvents(Engine& e) -> size_t {
  // f-l7's, which come over its datagram socket rather than the ring.
  e.drop_reader.decode_errors +=
      e.l7.DrainDrops(&e.drop_reader.pending, MonoNowNs());
  if (e.drop_reader.Bind(e.zone_bundle.drop_events_fd)) {
    e.drop_reader.Drain();
  }
  if (e.drop_reader.pending.empty()) return 0;
  // The records' stamps are CLOCK_MONOTONIC; the offset to the wall
  // clock, taken once per drain, puts them on the wall.
  const auto wall = std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
  const auto mono = std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
  const size_t n = e.drop_reader.pending.size();
  for (const auto& rec : e.drop_reader.pending) {
    e.drop_log.Add(NameDropRecord(rec, e.zone_bundle, e.endpoints,
                                  wall - mono));
  }
  e.drop_reader.pending.clear();
  return n;
}

auto DropEventsAnswer(Engine& e, std::string_view payload)
    -> nlohmann::json {
  uint64_t since = 0;
  size_t max = 512;
  if (!payload.empty()) {
    const auto j = json::parse(payload, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
      return json{{"error", "payload is {\"since\": N, \"max\": M}"}};
    }
    if (j.contains("since") && j["since"].is_number_unsigned()) {
      since = j["since"].get<uint64_t>();
    }
    if (j.contains("max") && j["max"].is_number_unsigned()) {
      max = std::min<size_t>(j["max"].get<size_t>(), 4096);
    }
  }
  // What the ring held when asked, so an answer is never a turn late.
  ServiceDropEvents(e);
  const auto stats = ReadPerCpuSlots(e.zone_bundle.drop_stats_fd);
  return DropEventsReply(e.drop_log, since, max,
                         e.zone_bundle.drop_events_fd >= 0, stats,
                         e.drop_reader.decode_errors);
}

namespace {

/// `{"since": N, "max": M}` of `drops` and `flows`; false for a payload
/// that is not one.
auto ParseSince(std::string_view payload, uint64_t* since, size_t* max)
    -> bool {
  if (payload.empty()) return true;
  const auto j = json::parse(payload, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return false;
  if (j.contains("since") && j["since"].is_number_unsigned()) {
    *since = j["since"].get<uint64_t>();
  }
  if (j.contains("max") && j["max"].is_number_unsigned()) {
    *max = std::min<size_t>(j["max"].get<size_t>(), 4096);
  }
  return true;
}

}  // namespace

auto ServiceFlowEvents(Engine& e) -> size_t {
  if (e.flow_reader.Bind(e.zone_bundle.flow_events_fd)) {
    e.flow_reader.Drain();
  }
  // f-l7's records of the names it allowed, which come over its
  // datagram socket (drained with the drop events) and not the ring.
  for (auto& rec : e.l7.TakeFlowRecords()) {
    e.flow_reader.pending.push_back(std::move(rec));
  }
  if (e.flow_reader.pending.empty()) return 0;
  const auto wall = std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
  const auto mono = std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
  const size_t n = e.flow_reader.pending.size();
  for (const auto& rec : e.flow_reader.pending) {
    e.flow_log.Add(NameFlowRecord(rec, e.zone_bundle, e.endpoints,
                                  wall - mono));
  }
  e.flow_reader.pending.clear();
  return n;
}

auto FlowEventsAnswer(Engine& e, std::string_view payload)
    -> nlohmann::json {
  uint64_t since = 0;
  size_t max = 512;
  if (!ParseSince(payload, &since, &max)) {
    return json{{"error", "payload is {\"since\": N, \"max\": M}"}};
  }
  // f-l7's datagrams first, so a name allowed a moment ago is here.
  ServiceDropEvents(e);
  ServiceFlowEvents(e);
  const auto stats = ReadPerCpuSlots(e.zone_bundle.flow_stats_fd);
  return FlowEventsReply(
      e.flow_log, since, max,
      e.zone_bundle.flow_events_fd >= 0 || e.l7.RecordsNames(), stats,
      e.flow_reader.decode_errors);
}

auto AttachEgressMgr(Engine& e, std::string_view bundle_dir) -> void {
  e.egress.stats_fd = e.zone_bundle.egress.stats_fd;
  // Attachment, not loading. The tracker's object can be perfectly
  // loaded and on no interface at all, and that box's DNS is broken —
  // this is the same distinction the datapath's own "1 zone program(s)"
  // line failed to make.
  e.egress.enabled = e.zone_bundle.egress.Attached();
  e.egress.interfaces = e.zone_bundle.egress.interfaces;
  e.egress.ifindexes = e.zone_bundle.egress.ifindexes;
  e.egress.prog_id = e.zone_bundle.egress.prog_id;
  // From the manifest — the compiler's own answer — not from the map's
  // presence. Every NAT bundle carries `conntrack` whether or not its
  // policy ever reads the state, so `conntrack_fd >= 0` said yes for a
  // masquerade-only policy and produced a red status row and an ERROR
  // per load on a box with nothing wrong with it.
  // An endpoints-only bundle has no XDP port for the tracker to go on,
  // and needs none (LoadZoneBundle); it declares one that is not missed.
  e.egress.tracker_declared = BundleDeclaresEgressTracker(bundle_dir) &&
                              !e.zone_bundle.programs.empty();
  e.egress.bundle_predates_tracker =
      !ManifestHasEgressField(bundle_dir);
  // POLICY-lifetime map, so the pin is discarded on a reload and the
  // counters restart from zero; the watermark has to restart with them
  // or the first refusals after a reload sit under the old mark and are
  // never logged.
  e.egress.reported_refusals = 0;
  if (e.egress.tracker_declared && !e.egress.enabled) {
    // Should be unreachable — a declared tracker that will not attach
    // fails the load — so this is a belt against a future path that
    // forgets that, not a routine condition. Nothing else about such a
    // box would look wrong: the firewall filters, every counter climbs,
    // and its own DNS resolves nothing.
    spdlog::error(
        "This bundle declares an egress conntrack tracker and none is "
        "attached, so flows this box ORIGINATES (DNS forwarding, NTP, "
        "updates) create no conntrack entry and their replies read "
        "NEW.");
  }
}

auto AttachNatMgr(Engine& e) -> void {
  e.nat.map_fd = e.zone_bundle.nat_fd;
  e.nat.stats_fd = e.zone_bundle.nat_stats_fd;
  // The IPv6 tc NAT's mappings, anchored in conntrack6 as the IPv4 ones
  // are in conntrack, and taken from the same ConntrackMgr.
  e.nat.map6_fd = e.zone_bundle.nat6_fd;
  e.nat.conntrack6_fd = e.conntrack.map6_fd;
  e.nat.max_entries6 = 0;
  if (e.nat.map6_fd >= 0) {
    struct bpf_map_info info6 = {};
    uint32_t len6 = sizeof(info6);
    if (bpf_obj_get_info_by_fd(e.nat.map6_fd, &info6, &len6) == 0) {
      e.nat.max_entries6 = info6.max_entries;
    }
  }
  // One conntrack fd, held in two places, taken from one source: a
  // mapping is reclaimed on the say-so of the conntrack entry behind
  // it, so the two managers must be looking at the same table.
  e.nat.conntrack_fd = e.conntrack.map_fd;
  e.nat.enabled = e.nat.map_fd >= 0;
  // `fwl_nat_stats` is POLICY-lifetime: its pin is discarded on a
  // reload and the new bundle starts counting from zero. The mirror of
  // "refusals already reported" has to reset with it, or after a
  // reload the first refusals sit below the old high mark and are
  // never logged — the daemon would go quiet about exactly the event
  // it exists to shout about. The table's own numbers (high_water,
  // total_reclaimed) are the daemon's observations of a FLOW-lifetime
  // map that survives the reload, so they carry over.
  e.nat.reported_refusals = 0;
  if (!e.nat.enabled) {
    e.nat.max_entries = 0;
    return;
  }
  // Read the cap from the map rather than assume 65536: occupancy is
  // only meaningful as a fraction of the real limit, and a hard-coded
  // one silently reports the wrong percentage the day the emitter
  // changes it.
  struct bpf_map_info info = {};
  uint32_t len = sizeof(info);
  if (bpf_obj_get_info_by_fd(e.nat.map_fd, &info, &len) == 0) {
    e.nat.max_entries = info.max_entries;
  }
  spdlog::info(
      "NAT mapping GC enabled: {} entries max, reclaimed when the "
      "flow's conntrack entry is gone and the mapping has been idle "
      "{}s; swept every {}s with conntrack.",
      e.nat.max_entries, e.nat.grace_s, e.conntrack.gc_interval_s);
}

auto EngineInit(Engine& e,
                std::string_view sock_addr,
                std::string_view pin_path,
                std::string_view bundle_dir)
    -> std::expected<void, Error<EngineError>> {
  e.socket_addr = std::string(sock_addr);
  e.pin_path = std::string(pin_path);
  e.start_time_s = CurrentTimeS();
  e.state.store(EngineState::kStarting);

  // Close the box before doing anything else, and do not depend on
  // systemd or on the sysctl drop-in to have done it.
  //
  // Every path out of the rest of this function that is not "the
  // datapath is armed" ends with the process exiting, and until the
  // attach succeeds there is no firewall in the packet path. If the
  // previous instance was SIGKILLed it never ran EngineStop, so the
  // knob can be at 1 with the XDP programs from a policy this daemon
  // is about to replace. Lowering here costs a forwarding gap that
  // already exists (EngineStop detaches XDP) and buys the guarantee
  // that fd's own refusal to start is enough, on its own, to stop the
  // box routing.
  //
  // The one exception is a previous fd that stopped with `on_stop:
  // keep`, or was killed, on a box configured to keep: its programs
  // are still in the packet path and still filtering, so lowering the
  // knob under them would be an outage for every pod and protect
  // nothing. The marker a keep stop writes, or an endpoint record a
  // kill left behind, is that evidence.
  bool kept = false;
  if (e.keep_datapath_on_stop) {
    std::error_code ec;
    kept = !e.kept_marker_path.empty() &&
           std::filesystem::exists(e.kept_marker_path, ec);
    if (!kept && !e.endpoints.record_path.empty()) {
      EndpointMgr probe;
      probe.record_path = e.endpoints.record_path;
      kept = ReadEndpointRecord(probe) && !probe.endpoints.empty();
    }
  }
  if (!e.uninstall_marker_path.empty()) {
    // A marker from an uninstall that never reached a stop: this start
    // is a new install, and must not detach at its own stop for it.
    std::error_code ec;
    std::filesystem::remove(e.uninstall_marker_path, ec);
  }
  if (kept) {
    spdlog::info("fd is starting with on_stop: keep and a previous fd's "
                 "datapath still attached: net.ipv4.ip_forward is left "
                 "as it is until this bundle replaces it");
  } else {
    e.route.SetForwarding(
        false, "fd is starting: the datapath is not armed yet");
  }

  // v0.4 § 6.2 cold-boot: load every zone program in the bundle staged
  // at <bundle_dir>/current and attach them per-zone from the
  // manifest's interface lists. The per-zone objects carry their policy
  // compiled in and share the bpffs-pinned conntrack map.
  //
  // There is no other branch. A second one used to sit below this,
  // loading the v0.1 `fw.bpf.o` when no bundle was staged, and what it
  // produced was a running daemon enforcing a policy nobody wrote:
  // `default_action = ALLOW`, attached, READY, and green in every view
  // the operator has. Refusing here is the same rule the zero-attach
  // check applies one level down — the daemon does not come up unless
  // the configured policy is in the packet path.
  if (bundle_dir.empty()) {
    return MakeError(EngineError::kInvalidConfig,
        "no bundle directory configured: fd loads its policy from "
        "<bundle-dir>/current and has nothing else to load. Set "
        "--bundle-dir (default /var/lib/f/compiled).");
  }

  // The anti-lockout guard, and it runs BEFORE anything opens the
  // bundle. `fd.service` restarts on failure, reads whatever `current`
  // points at, and is ordered ahead of sshd, so a bundle that takes
  // the board down while loading takes it down on every boot with
  // nobody able to reach it. The guard's job is to make the second
  // attempt the last one — see bundle_guard.h for why the evidence has
  // to be written to disk before the load rather than reported after
  // it.
  e.guard.bundle_dir = std::string(bundle_dir);
  auto guard = BundleGuardBegin(e.guard);
  e.guard_status.current = CurrentVersion(e.guard.bundle_dir);
  e.guard_status.last_known_good = LastKnownGood(e.guard.bundle_dir);
  e.guard_status.record = guard.record;
  e.guard_status.reason = guard.reason;
  e.guard_status.degraded =
      guard.verdict != GuardVerdict::kProceed || !guard.reason.empty();
  if (guard.verdict == GuardVerdict::kRefuse) {
    spdlog::critical("bundle guard: {}", guard.reason);
    return MakeError(EngineError::kBpfLoadFailed, guard.reason);
  }
  if (guard.verdict == GuardVerdict::kFallback) {
    // Loud, and repeated in `fctl status` for as long as it holds. A
    // fallback the operator cannot see is a box quietly enforcing a
    // policy nobody asked for, which is its own kind of silent
    // failure.
    spdlog::critical("bundle guard: {}", guard.reason);
    // Move `current` too. The attempt record is what is holding the
    // trap shut, and a record can be lost — a wiped /usr/share, a
    // restored image, an operator tidying up. Leaving `current`
    // pointing at the bundle that took the box down means the trap is
    // one deleted file away from being armed again.
    auto moved = PointCurrentAt(e.guard.bundle_dir, guard.version);
    if (!moved) {
      spdlog::error(
          "bundle guard: could not repoint current at '{}' ({}). The "
          "fallback is loaded, but `current` still names the bundle "
          "that failed.",
          guard.version, moved.error());
    } else {
      spdlog::warn("bundle guard: {}/current now points at '{}'.",
                   e.guard.bundle_dir, guard.version);
    }
    e.guard_status.current = guard.version;
  } else if (!guard.reason.empty()) {
    spdlog::warn("bundle guard: {}", guard.reason);
  }
  const std::string guard_version = guard.version;
  std::string current_dir = guard.load_dir;
  e.guard_status.running = guard_version;
  if (!IsMultiZoneBundle(current_dir)) {
    BundleGuardNoteFailure(
        e.guard, guard_version,
        std::format("{} is not a compiled bundle", current_dir));
    return MakeError(EngineError::kBpfLoadFailed,
        std::format(
            "{} is not a compiled bundle: no manifest.json, or one "
            "naming no @xdp programs. Compile the policy with `fwl "
            "compile <src> --bundle <dir>` and point `current` at it. "
            "Refusing to start rather than run a policy nobody wrote.",
            current_dir));
  }
  {
    spdlog::info("Cold-boot: loading multi-zone bundle from {}...",
                 current_dir);
    // A pin outlives the process that made it. bpffs holds a reference,
    // so every map a previous `fd` pinned is still there — with the
    // previous POLICY's shape and the previous policy's numbering. The
    // reload path has always reconciled that; cold boot did not, and
    // the result was a daemon that could not start at all: libbpf
    // refuses to reuse a pin whose definition differs (-EINVAL), the
    // load fails, and systemd's Restart= turns it into a loop with no
    // XDP attached anywhere. A reboot cleared it (bpffs is a fresh
    // mount) and a restart did not, so the fault presented as "works
    // after a reboot, fails after a restart" — measured on the rig,
    // tests/system/hw/l8_09_stale_pins_cold_boot.sh.
    //
    // kColdBoot: there is no running policy to fall back on, so an
    // unusable pin is discarded rather than deferred to the loader.
    // Losing state hurts; not coming up at all is worse.
    const auto table_owners = e.table_pins_path.empty()
                                  ? TablePinOwners{}
                                  : ReadTablePinOwners(e.table_pins_path);
    auto pins = ReconcilePinnedMaps(
        current_dir, e.pin_path, PinPolicy::kColdBoot,
        e.conntrack.timeouts.Longest(),
        e.table_pins_path.empty() ? nullptr : &table_owners);
    for (const auto& name : pins.discarded) {
      spdlog::info("Cold-boot: discarded stale pin '{}' "
                   "(left by a previous policy).", name);
    }
    for (const auto& name : pins.adopted) {
      // Not every adopted pin is flow-keyed. A `fwl_lrn_` map holds
      // what the policy itself remembered, keyed by a field a rule
      // named -- calling that flow-keyed in the log is a small lie in
      // the one place an operator looks to find out what survived.
      const bool learned = name.starts_with("fwl_lrn_") ||
                           name.starts_with("fwl_dnl_") ||
                           name.starts_with("fwl_dnc_");
      spdlog::info("Cold-boot: adopted pinned '{}' ({}, definition "
                   "matches this bundle).", name,
                   learned ? "what the policy remembered"
                           : "flow-keyed state");
    }
    if (pins.conntrack_swept > 0) {
      spdlog::info(
          "Cold-boot: swept {} conntrack entries older than {}s from "
          "the adopted table.",
          pins.conntrack_swept, e.conntrack.timeouts.Longest());
    }
    // f-l7's handoff, before the bundle: one with Layer 7 rules is
    // loaded only where f-l7 can be handed its park. A handoff that
    // cannot start is f-l7 off, said, and such a bundle refused.
    if (e.l7_settings.enabled && !e.l7.Enabled()) {
      if (auto started = e.l7.Start(e.l7_settings); !started) {
        spdlog::error("f-l7: {}; a bundle with Layer 7 rules is refused",
                      started.error());
        e.l7.Stop();
        e.l7_settings.enabled = false;
        (void)e.l7.Start(e.l7_settings);
      }
    }
    auto zb = LoadZoneBundle(current_dir, e.pin_path, nullptr,
                             e.l7.Enabled());
    if (!zb) {
      if (zb.error().code == BpfError::kFeedUnavailable ||
          zb.error().code == BpfError::kL7Off ||
          zb.error().code == BpfError::kForeignXdp) {
        // A table's feed could not be read, the box has filtering by
        // name off for a bundle that holds flows for it, or a port runs
        // an XDP program fd will not replace. That is a
        // fact about the box at this moment, not about the bundle —
        // the same policy loaded yesterday and will load again when
        // the file comes back or `set l7 on` is said. Counting it
        // would let a transient NFS blip, a permissions mistake or a
        // setting quarantine a bundle that has never failed, and
        // quarantine is permanent.
        //
        // Safe because all three are refused before any object is
        // loaded: reaching this branch means nothing was attached and
        // nothing
        // can have wedged the board, which is exactly the property the
        // attempt count exists to detect.
        auto rewound = BundleGuardAbandon(e.guard);
        if (!rewound) {
          spdlog::warn(
              "bundle guard: could not rewind the attempt record after "
              "a feed failure ({}). A repeat will count against '{}'.",
              rewound.error(), guard_version);
        }
        spdlog::error("bundle load refused, attempt not counted: {}",
                      zb.error().message);
        return MakeError(EngineError::kBpfLoadFailed,
            std::format("LoadZoneBundle: {}", zb.error().message));
      }
      // Record WHY, so the operator who reads the attempt record after
      // two failed boots gets the loader's sentence rather than only a
      // count. The count itself was already written before the load —
      // this call is the luxury case, where the daemon survived long
      // enough to explain itself.
      BundleGuardNoteFailure(
          e.guard, guard_version,
          std::format("LoadZoneBundle: {}", zb.error().message));
      return MakeError(EngineError::kBpfLoadFailed,
          std::format("LoadZoneBundle: {}", zb.error().message));
    }
    e.zone_bundle = *zb;
    e.conntrack.map_fd = e.zone_bundle.conntrack_fd;
    e.conntrack.map6_fd = e.zone_bundle.conntrack6_fd;
    e.conntrack.marks = e.zone_bundle.ct_marks;
    if (!e.conntrack.marks && e.conntrack.map_fd >= 0) {
      spdlog::warn(
          "conntrack: this bundle was compiled before 0.17 and does not "
          "tell an established TCP flow from a SYN nobody answered, so "
          "an idle TCP flow keeps the old {}s timeout whatever "
          "tcp_established says. fd compiles the policy again with the "
          "installed fwl once it is up (`recompile` in `fctl status`); "
          "`einheit-f reload firewall` does it too.",
          kConnLegacyTcpS);
    }
    // Garbage collection is gated on `enabled`, which was only ever
    // set by ApplyConfig — the single-program rule path. A bundle
    // deployment (i.e. every v0.4 deployment) therefore never
    // collected: entries accumulated until the map hit its 65536
    // cap, after which new flows stopped being tracked and every
    // established-state rule silently began mismatching, with
    // nothing logged. Measured on hardware —
    // tests/system/hw/l8_02_conntrack_gc.sh saw entries only grow
    // with enabled=false and total_evicted stuck at 0.
    //
    // Enable it whenever the bundle actually carries a conntrack map
    // (a policy that never reads conntrack(pkt).state has none, and
    // there is nothing to collect). The struct defaults — 300 s
    // idle timeout, 30 s sweep — are the documented ones.
    if (e.zone_bundle.conntrack_fd >= 0 ||
        e.zone_bundle.conntrack6_fd >= 0) {
      e.conntrack.enabled = true;
      spdlog::info(
          "Conntrack GC enabled (idle timeouts: tcp established {}s, "
          "opening {}s, closing {}s, closed {}s; udp {}s, stream {}s; "
          "icmp {}s; other {}s; sweep every {}s).",
          e.conntrack.timeouts.tcp_established,
          e.conntrack.timeouts.tcp_opening,
          e.conntrack.timeouts.tcp_closing,
          e.conntrack.timeouts.tcp_closed, e.conntrack.timeouts.udp,
          e.conntrack.timeouts.udp_stream, e.conntrack.timeouts.icmp,
          e.conntrack.timeouts.other, e.conntrack.gc_interval_s);
    }
    AttachNatMgr(e);
    AttachRouteMgr(e);
    AttachEgressMgr(e, current_dir);
    AttachTables(e);
    OfferL7(e, current_dir);
    // Endpoints a previous fd left attached -- it was killed, so it never
    // detached them -- are adopted onto this bundle's programs, or taken
    // off when they cannot be.
    if (ReadEndpointRecord(e.endpoints)) {
      AttachEndpoints(e, "cold boot");
    }
    // Socket-level Services: the node's own sockets, translated from
    // the moment the bundle is in. A bundle that declares them and
    // cannot attach them is a failed load, as one whose egress tracker
    // cannot attach is; one with none takes a previous fd's off.
    if (auto sock = AttachSockets(e.sockets, e.zone_bundle); !sock) {
      spdlog::error("{}", sock.error());
      BundleGuardNoteFailure(e.guard, guard_version, sock.error());
      return MakeError(EngineError::kBpfLoadFailed, sock.error());
    }
    // Record the attached interfaces for status reporting.
    e.ifaces.Record(AttachedIfindexes(e.zone_bundle));
    // Both numbers, because the first one alone was the whole
    // problem: "1 zone program(s)" was true of a bundle attached to
    // no interface at all. The program count comes from the manifest;
    // the interface count comes from what the kernel accepted. Only
    // the second says the firewall is in the path.
    spdlog::info("Multi-zone bundle loaded: {} zone program(s), "
                 "attached to {} interface(s).",
                 e.zone_bundle.programs.size(), e.ifaces.count());
    // The datapath is up, so this bundle has now been OBSERVED to
    // work on this box — which is the only evidence the guard trusts,
    // and the reason the commit is here rather than after a successful
    // open or a successful attach of the first program. A daemon that
    // is merely still running was the state that produced every
    // silent failure in this file's history.
    const auto arming = DatapathArmed(e);
    if (arming.armed && !guard_version.empty()) {
      auto committed = BundleGuardCommit(e.guard, guard_version);
      if (!committed) {
        spdlog::warn(
            "bundle guard: datapath is up on '{}' but the "
            "last-known-good marker could not be written ({}). A "
            "future bad bundle will have nothing to fall back to.",
            guard_version, committed.error());
      } else {
        e.guard_status.last_known_good = guard_version;
        spdlog::info(
            "bundle guard: '{}' is attached and is now the "
            "last-known-good.", guard_version);
      }
    } else if (!arming.armed) {
      BundleGuardNoteFailure(
          e.guard, guard_version,
          "the bundle loaded but attached to no interface");
    }
    // After the interface list, never before it: the list is what
    // bounds the interfaces this daemon may ask the kernel to ARP on.
    AttachNeighMgr(e);
    // ...and only now does this box get to route. The count above is
    // the same number the readiness notification is gated on, taken
    // from the same place, so "systemd says ready" and "the kernel
    // forwards" cannot disagree.
    SetForwardingFromDatapath(e, "cold boot");
    if (!e.kept_marker_path.empty()) {
      std::error_code ec;
      std::filesystem::remove(e.kept_marker_path, ec);
    }
    // After the adoption above, so the endpoints it kept are the ones
    // whose deletion is watched; one deleted in between is caught by
    // the first rescan.
    std::string why;
    if (!e.links.Open(&why)) {
      spdlog::warn("endpoints: cannot watch link deletions ({}); a veth "
                   "that vanishes without a DEL is dropped by the "
                   "periodic rescan instead", why);
    }
    e.last_endpoint_sweep_s = static_cast<std::int64_t>(CurrentTimeS());
  }


  // ZMQ control socket.
  try {
    e.zmq_ctx = std::make_unique<zmq::context_t>(1);
    e.ctrl_socket = std::make_unique<zmq::socket_t>(
        *e.zmq_ctx, zmq::socket_type::rep);
    e.ctrl_socket->set(zmq::sockopt::rcvtimeo, 100);
    e.ctrl_socket->set(zmq::sockopt::linger, 0);

    if (e.socket_addr.starts_with("ipc://")) {
      std::string path = e.socket_addr.substr(6);
      if (std::filesystem::exists(path)) {
        std::filesystem::remove(path);
      }
    }
    // Born 0600: see BindUmask. "Harmless because of an ambient
    // umask we do not control" is not a security property.
    const BindUmask narrow;
    e.ctrl_socket->bind(e.socket_addr);

  } catch (const zmq::error_t& ex) {
    return MakeError(EngineError::kSocketError,
        std::format("ZMQ bind failed: {}", ex.what()));
  }

  // The control socket is the whole access-control boundary, so it
  // is set up here and a failure to set it up refuses the start.
  //
  // It used to be chmod 0777. Every local user could load a policy,
  // stop the daemon, or open the firewall by writing to it, and no
  // amount of gating in the CLI could prevent that, because the CLI
  // is the caller's own process and `fd` checks no role on any
  // command. The mode was the entire control, and it was granting
  // everyone.
  //
  // Which group, if any, is ResolveSocketAccess's decision: the one
  // fd.yaml names, or the packaged `f-control` when the key is absent
  // and the box has that group.
  if (e.socket_addr.starts_with("ipc://")) {
    const std::string path = e.socket_addr.substr(6);
    auto access =
        ResolveSocketAccess(e.control_group, SystemGroupLookup());
    if (access) {
      if (auto applied = ApplySocketAccess(path, &*access); !applied) {
        access = std::unexpected(applied.error());
      }
    }
    if (!access) {
      // Leaving a socket whose mode we could not set is the one
      // outcome this whole block exists to prevent.
      ::unlink(path.c_str());
      return MakeError(EngineError::kSocketError, access.error());
    }
    spdlog::info("Control socket: {} (mode {:04o}, {})", e.socket_addr,
                 access->mode, access->note);
    if (access->gid) {
      spdlog::info(
          "Control socket: members of '{}' have full control of this "
          "firewall; fd checks no role behind the socket",
          access->group);
    }
  } else {
    // A tcp:// control socket has no filesystem mode to set and no
    // authentication in front of it. Said out loud because the
    // reader of this log line is the only control left.
    spdlog::warn(
        "Control socket: {} — NOT a unix socket, so it has no "
        "permissions and no authentication. Anyone who can reach "
        "this address controls the firewall.",
        e.socket_addr);
  }

  return {};
}


namespace {

/// Minimal sd_notify(3): report readiness to the service manager.
///
/// Implemented directly rather than by linking libsystemd — the
/// protocol is one datagram to the socket named in $NOTIFY_SOCKET,
/// and a firewall daemon does not need another shared library on its
/// critical path for it. A leading '@' denotes an abstract socket,
/// encoded as a leading NUL. Silently does nothing when the variable
/// is unset, so running fd by hand is unaffected.
auto NotifySystemd(const std::string& message) -> void {
  const char* path = ::getenv("NOTIFY_SOCKET");
  if (path == nullptr || *path == '\0') {
    return;
  }
  int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return;
  }
  struct sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::string p(path);
  if (p.size() >= sizeof(addr.sun_path)) {
    ::close(fd);
    return;
  }
  std::memcpy(addr.sun_path, p.data(), p.size());
  if (addr.sun_path[0] == '@') {
    addr.sun_path[0] = '\0';  // abstract namespace
  }
  ::sendto(fd, message.data(), message.size(), MSG_NOSIGNAL,
           reinterpret_cast<struct sockaddr*>(&addr),
           static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path)
                                  + p.size()));
  ::close(fd);
}

/// How often to pet the systemd watchdog, in seconds. 0 disables.
///
/// Half the interval systemd asked for, which is the documented
/// convention: it leaves a whole period of slack for a loop that ran
/// late without letting a loop that stopped go unnoticed for long.
auto WatchdogPeriodS() -> std::int64_t {
  const char* usec = ::getenv("WATCHDOG_USEC");
  if (usec == nullptr || *usec == '\0') return 0;
  // Only ours. systemd sets WATCHDOG_PID when the notification is
  // meant for a specific process; a child that inherited the
  // environment must not answer on the parent's behalf.
  if (const char* pid = ::getenv("WATCHDOG_PID");
      pid != nullptr && *pid != '\0') {
    if (std::string(pid) != std::to_string(::getpid())) return 0;
  }
  std::int64_t v = 0;
  try {
    v = std::stoll(usec);
  } catch (...) {
    return 0;
  }
  const std::int64_t half = v / 2'000'000;
  return half > 0 ? half : 1;
}

}  // namespace

auto EngineRun(Engine& e, std::stop_token stop)
    -> std::expected<void, Error<EngineError>> {
  e.state.store(EngineState::kRunning);
  spdlog::info("Engine running. {} interfaces.",
               e.ifaces.count());

  const std::int64_t watchdog_period_s = WatchdogPeriodS();
  std::int64_t last_watchdog_s = 0;
  if (watchdog_period_s > 0) {
    spdlog::info("systemd watchdog: petting every {}s",
                 watchdog_period_s);
  } else {
    // Said out loud. Without it a hung fd runs forever: the datapath
    // keeps filtering, so the only symptom is that conntrack stops
    // being collected and a pending `reload firewall confirmed`
    // never reverts.
    spdlog::info(
        "systemd watchdog: not armed (no WATCHDOG_USEC) — a hung fd "
        "will not be restarted");
  }

  // Readiness means "the datapath is armed", not "the process
  // started". With Type=simple, systemd considers the unit started
  // the moment exec() succeeds, so `Before=network.target` ordered
  // the spawn and nothing more: on the rig, network.target was
  // reached 17 ms BEFORE fd logged its first line, and the only
  // reason no traffic passed unfiltered is that PHY autonegotiation
  // happens to take ~1.4 s longer than loading a BPF program. That
  // margin is physics, not a guarantee — a larger bundle or a faster
  // link could invert it silently.
  //
  // With Type=notify, systemd holds network.target until this
  // datagram arrives, so the ordering is enforced rather than
  // observed.
  const auto arming = DatapathArmed(e);
  if (!arming.armed) {
    // Nothing is attached, so nothing is being filtered. Staying
    // silent here makes systemd fail the unit on TimeoutStartSec
    // instead of reporting a healthy firewall that filters nothing
    // — the failure mode is otherwise invisible: active, green, and
    // forwarding everything.
    spdlog::error(
        "No interfaces attached — the datapath is NOT armed, and this "
        "box is therefore not forwarding either "
        "(net.ipv4.ip_forward=0). Refusing to report readiness; check "
        "the bundle's zone interfaces exist and that XDP attach "
        "succeeded.");
    NotifySystemd(
        "STATUS=datapath NOT armed: 0 interfaces attached, "
        "forwarding off\n");
  } else {
    NotifySystemd(std::format("READY=1\nSTATUS={}\n", arming.summary));
  }

  // The v0.1 ring-buffer slow path started here, gated on
  // `e.bpf.events_fd`, which only the single-program loader ever set —
  // so on every bundle deployment it never started, and `fctl status`
  // reported `slow_path: {events: 0, allowed: 0, denied: 0}` as if it
  // had. It is gone with the datapath that fed it. The bundle's own
  // ring buffer is `fwl_log_events`, a different mechanism with a
  // different ABI, and nothing consumes it yet — which the
  // observability page says rather than implying otherwise with a
  // counter that is structurally zero.

  while (!stop.stop_requested() &&
         e.state.load(std::memory_order_acquire) !=
             EngineState::kStopping) {
    try {
      // The link watch beside the control socket: a deleted veth is
      // handled within one turn of the loop, not on the next sweep.
      // f-l7's handoff socket, its connection and its drop events
      // after them; a descriptor of -1 is polled as nothing.
      zmq::pollitem_t items[] = {
          {static_cast<void*>(*e.ctrl_socket),
           0, ZMQ_POLLIN, 0},
          {nullptr, e.links.Fd(), ZMQ_POLLIN, 0},
          {nullptr, e.l7.ListenFd(), ZMQ_POLLIN, 0},
          {nullptr, e.l7.PeerFd(), ZMQ_POLLIN, 0},
          {nullptr, e.l7.GuardLinkFd(), ZMQ_POLLIN, 0}};
      // A -1 is never ready, and the items keep their places. Table
      // changes merged for f-l7 are sent when their interval is up.
      auto wait = std::chrono::milliseconds(100);
      if (auto due = e.l7.TablesDueIn(MonoNowNs())) {
        wait = std::min(wait, std::chrono::milliseconds(
                                  (*due + 999'999) / 1'000'000));
      }
      zmq::poll(items, 5, wait);
      e.l7.FlushTables(MonoNowNs());
      e.l7.TickGateway(MonoNowNs());
      // The seal: a new one at start and every ten minutes, the one it
      // replaced cleared two seconds later (the loop turns at least
      // every 100 ms).
      if (const auto err =
              e.seal_rotation.Tick(e.zone_bundle.l7_seal_fd, MonoNowNs(),
                                   KernelInjectSealOps());
          !err.empty()) {
        spdlog::warn("Layer 7: the seal: {}", err);
      }
      // A new interface gets the link guard before anything else, and a
      // deleted one leaves the zone ports' map.
      if (e.l7.GuardLinkFd() >= 0 && (items[4].revents & ZMQ_POLLIN)) {
        e.l7.OnGuardLinks(e.zone_bundle.l7_inject_fd);
      }
      LinkDrain drain;
      if (e.links.Fd() >= 0 && (items[1].revents & ZMQ_POLLIN)) {
        drain = e.links.Drain();
      }
      if (e.l7.ListenFd() >= 0 && (items[2].revents & ZMQ_POLLIN)) {
        e.l7.OnListen();
      } else if (e.l7.PeerFd() >= 0 && (items[3].revents & ZMQ_POLLIN)) {
        e.l7.OnPeer();
      }
      ServiceLinkEvents(e, drain,
                        static_cast<std::int64_t>(CurrentTimeS()));
      ServiceDropEvents(e);
      ServiceFlowEvents(e);

      if (items[0].revents & ZMQ_POLLIN) {
        zmq::message_t request;
        auto res = e.ctrl_socket->recv(
            request, zmq::recv_flags::none);
        if (res) {
          std::string req_str(
              static_cast<char*>(request.data()),
              request.size());
          auto response = HandleRequest(e, req_str);
          zmq::message_t reply(response.size());
          std::memcpy(reply.data(), response.data(),
                      response.size());
          e.ctrl_socket->send(
              reply, zmq::send_flags::none);
        }
      }
    } catch (const zmq::error_t& ex) {
      if (ex.num() != ETERM && ex.num() != EINTR) {
        spdlog::error("ZMQ error: {}", ex.what());
      }
    }

    // Hot reload: the watcher thread flags a source change; the
    // compile + apply runs here on the main thread so it can touch
    // engine state without locking.
    if (WatcherConsumeReload(e.watcher)) {
      auto reloaded = ReloadFromSource(e);
      if (!reloaded) {
        spdlog::error("reload failed ({}); previous policy stays "
                      "active",
                      reloaded.error().message);
      }
    }

    // The running bundle compiled again by the installed fwl, when
    // another wrote it (f/recompile.h). Here, after READY, so the box
    // filters on the bundle it has from its first moment and the compile
    // holds up neither the boot nor network.target; on this thread, so
    // it never runs under a control command changing the same bundle.
    if (e.recompile.due_s >= 0 &&
        RecompileNowS() >= e.recompile.due_s &&
        DatapathArmed(e).armed) {
      RecompileTick(&e.recompile, RecompileDepsFor(e));
    }

    auto now_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now()
                .time_since_epoch())
            .count());
    // Pet the watchdog, from the main loop and from nowhere else.
    //
    // The whole value of this is that it stops when the loop stops.
    // A ping on its own thread would keep answering while conntrack
    // GC, NAT GC, the source watcher and the revert timer below had
    // all quietly stopped running — which is to say it would report
    // health precisely when there is none. The datapath keeps
    // filtering through such a hang, so nothing else notices.
    if (watchdog_period_s > 0) {
      const auto now_s = static_cast<std::int64_t>(CurrentTimeS());
      if (now_s - last_watchdog_s >= watchdog_period_s) {
        NotifySystemd("WATCHDOG=1\n");
        last_watchdog_s = now_s;
      }
    }

    // The revert timer. Checked here rather than on a thread of its
    // own so it cannot fire while a control command is halfway
    // through changing the very bundle it would replace.
    if (auto line = ConfirmTick(&e.confirm, &e.confirm_last,
                                ConfirmDepsFor(e))) {
      // An error when the safety net did not catch, or caught the
      // bundle and not the files: the state an operator most needs to
      // know about.
      if (line->first) {
        spdlog::error("{}", line->second);
      } else {
        spdlog::warn("{}", line->second);
      }
    }

    // The masquerade source follows the uplink's address: once a
    // second, on this thread, so it cannot run under a reload that is
    // replacing the maps it writes.
    if (const auto now_s = static_cast<std::int64_t>(CurrentTimeS());
        now_s != e.last_masq_refresh_s) {
      e.last_masq_refresh_s = now_s;
      for (const auto& c : RefreshMasqueradeAddresses(&e.zone_bundle)) {
        spdlog::info(
            "zone '{}' masquerade address {} -> {}: the address of "
            "the zone it redirects to changed",
            c.zone, c.before == 0 ? "none" : Ipv4Str(c.before),
            Ipv4Str(c.after));
      }
      // And the box's own addresses, which the Layer 7 park holds no
      // flow to (f/l7_local.h).
      const auto local = SyncLocalAddresses(
          e.zone_bundle.l7_local4_fd, e.zone_bundle.l7_local6_fd,
          &e.zone_bundle.l7_local_written, KernelLocalAddressOps());
      for (const auto& a : local.added) {
        spdlog::info("Layer 7: {} is the box's: no connection to it is "
                     "held", LocalAddressText(a));
      }
      for (const auto& a : local.removed) {
        spdlog::info("Layer 7: {} is no longer the box's",
                     LocalAddressText(a));
      }
      if (!local.ok && local.error != e.last_l7_local_error) {
        spdlog::warn("Layer 7: the box's own addresses: {}", local.error);
      }
      e.last_l7_local_error = local.error;
    }

    auto evicted = e.conntrack.MaybeRunGc(now_ns);
    if (evicted > 0) {
      spdlog::debug("conntrack gc: evicted {} entries",
                    evicted);
    }
    // NAT mappings are reclaimed AFTER conntrack, never before: a
    // mapping is freed when its flow is over, and the conntrack entry
    // behind it is what says so. Sweeping the other way round would
    // read anchors this tick was about to delete and keep every dead
    // mapping for one extra interval.
    e.nat.MaybeRunGc(now_ns, e.conntrack.gc_interval_s);
    // The DNS-observed tables need no sweep: an answer past its TTL
    // reads as a miss and is the first the LRU reclaims, and a delete
    // from here could race the datapath's renewal of the same entry.
    // What does need saying is a table whose live answers near its
    // max, where the LRU starts evicting answers that still decide.
    if (now_ns - e.last_dns_fill_ns >= kDnsFillCheckNs) {
      e.last_dns_fill_ns = now_ns;
      for (const auto& line : CheckDnsFill(e.tables, now_ns)) {
        spdlog::warn("{}", line);
      }
    }
    // Not a sweep — nothing to collect. Routing failures are
    // counted by the datapath and are invisible everywhere
    // else, so this is where they become a log line.
    e.route.Report();
    // ...and the half that makes the box stop needing the report. The
    // two are next to each other and separate on purpose: Report()
    // counts what was lost, this stops the next one being lost, and
    // neither is conditional on the other. A cure that suppressed its
    // own symptom would leave an operator with a box that heals
    // sometimes and says nothing either way.
    e.neigh.MaybeResolve(now_ns);
    // The one knob this daemon owns, checked against what the kernel
    // actually holds. Corrects an unarmed box that somebody opened;
    // reports, and does not fight, an armed box that somebody closed.
    e.route.MaybeReassertForwarding(now_ns);
    // Same reason, one hook over: an insert the egress tracker
    // could not make is a flow of this box's own whose reply
    // this policy will drop, and it has no other symptom.
    e.egress.Report();
  }

  spdlog::info("Engine stopping.");
  e.state.store(EngineState::kStopping);
  return {};
}

auto EngineStop(Engine& e) -> void {
  WatcherStop(e.watcher);
  e.links.Close();
  bool uninstall = false;
  if (!e.uninstall_marker_path.empty()) {
    std::error_code ec;
    uninstall = std::filesystem::exists(e.uninstall_marker_path, ec);
    std::filesystem::remove(e.uninstall_marker_path, ec);
  }
  // A Gateway connection queued as fwd exits is f-l7's to serve once
  // the next fwd takes the listeners back, not reset here.
  e.l7.ReleaseGateway();
  // `proxy to` with the datapath kept: its routes stay as a SIGKILL
  // leaves them, and a connection queued is f-l7's where it holds.
  if (e.keep_datapath_on_stop && !uninstall) {
    e.l7.ReleaseTerminate();
  }
  e.l7.Stop();
  if (e.keep_datapath_on_stop && !uninstall) {
    // `on_stop: keep`: leave the kernel exactly as a SIGKILL would. The
    // endpoints stay policed by this bundle, forwarding stays as it is,
    // and the record stays for the next start to adopt -- so a
    // DaemonSet update is not an outage for every pod on the node.
    const auto arming = DatapathArmed(e);
    if (!e.kept_marker_path.empty()) {
      std::ofstream(e.kept_marker_path) << arming.summary << "\n";
    }
    spdlog::info("fd is stopping with on_stop: keep: the datapath stays "
                 "attached ({}), {} endpoint(s) recorded for the next "
                 "start to adopt", arming.summary,
                 e.endpoints.endpoints.size());
    e.ctrl_socket.reset();
    e.zmq_ctx.reset();
    if (e.socket_addr.starts_with("ipc://")) {
      std::filesystem::remove(e.socket_addr.substr(6));
    }
    e.state.store(EngineState::kNotRunning);
    spdlog::info("Engine stopped.");
    return;
  }
  if (uninstall) {
    spdlog::warn("fd is stopping because f is being uninstalled: "
                 "everything is detached, whatever on_stop says");
  }
  // Before the detach, not after, and this ordering is the whole
  // point. Between "no XDP program on any port" and "the kernel stops
  // routing" there must be no window in which this box is a plain
  // unfiltered router — and `systemctl stop fd` is the FIRST step in
  // the handbook's own recovery procedure, so that window is a thing
  // an operator is told to open.
  e.route.SetForwarding(
      false, "fd is stopping: XDP is being detached from every port");
  spdlog::info("Detaching XDP.");
  // Detach what is actually attached, not what was attached at
  // startup. `e.ifaces` is populated once in EngineInit; a reload
  // that changes zone membership replaces `e.zone_bundle` without
  // touching it. Walking the stale list left every interface a
  // reload had ADDED still running an XDP program after a clean
  // `systemctl stop` — a firewall with no daemon behind it,
  // surviving until reboot or a manual detach, and liable to
  // collide with the next start. Measured on hardware:
  // tests/system/hw/l8_05_stale_ifaces.sh.
  // Every endpoint attached at runtime comes off with the bundle: a
  // tc program left on a pod's veth with no daemon behind it is the
  // l8_05 defect one hook over.
  {
    auto map = MakeBpfEndpointMap(e.zone_bundle.endpoint_map_fd);
    auto addrs = MakeBpfEndpointAddressMap(e.zone_bundle.endpoint_addr4_fd,
                                           e.zone_bundle.endpoint_addr6_fd);
    DetachAllEndpoints(e.endpoints, map.get(), addrs.get());
  }
  // And the node's sockets go back to the kernel's own routing.
  DetachSockets(e.sockets);
  if (!e.zone_bundle.programs.empty()) {
    DetachZoneBundle(e.zone_bundle);
  }
  if (uninstall) {
    // f is going and nothing of it stays in the packet path: IPv6
    // forwarding goes back to what it was before fd lowered it, the
    // node's own configuration (f/ipv6_forwarding.h). Not before the
    // detach, so no window forwards past programs still attached.
    e.route.ipv6.Restore("f is being uninstalled");
  }
  e.ctrl_socket.reset();
  e.zmq_ctx.reset();
  if (e.socket_addr.starts_with("ipc://")) {
    std::filesystem::remove(
        e.socket_addr.substr(6));
  }
  e.state.store(EngineState::kNotRunning);
  spdlog::info("Engine stopped.");
}

auto GetFullState(const Engine& e) -> nlohmann::json {
  json j;

  // Engine metadata.
  j["pid"] = static_cast<uint32_t>(getpid());
  // What this daemon IS, not just that it is running. `show version`
  // compares it against the CLI's own: f-install can leave an
  // upgrade half-done (it reports a file it could not write and
  // carries on, which is right for an install), and a CLI talking to
  // a daemon from a different build is the state that produces
  // symptoms nobody can reproduce.
  j["fd_version"] = kVersion;
  j["fd_git_sha"] = kGitSha;
  j["fd_build_type"] = kBuildType;
  j["uptime_s"] = CurrentTimeS() - e.start_time_s;
  // What fd costs the node (CPU, memory, descriptors): f-agent exports
  // it as f_fd_process_*, since fd serves no metrics of its own.
  j["process"] = SelfProcessJson();
  // What is running, not what someone believes they set. A level
  // raised to catch a fault is worth nothing if nobody can
  // confirm it is still raised.
  j["log_level"] = e.log_level;
  j["log_level_persisted_to"] = e.config_path;
  // f-l7 beside this fwd: whether it is on, up and deciding, and its
  // counters (f/l7_status.h); `show l7` reads the same.
  j["l7"] = L7StatusOf(e);
  // Whether this box recompiles and hot-swaps the policy when the
  // source file changes. Worth reporting for the same reason the
  // log level is: an operator editing /etc/f/rules.fw needs to
  // know whether that edit is already live or waiting for a
  // `commit`, and until now nothing said which.
  // An unconfirmed policy is the most urgent thing `show status`
  // can say, because it is the state with a clock on it.
  ConfirmStatus(e.confirm, e.confirm_last,
                static_cast<std::int64_t>(CurrentTimeS()), &j);
  j["control_protocol"] = kControlProtocol;
  // TABLES.md: once a table can change at runtime, a policy whose text
  // matches the running bundle can still be enforcing something else.
  // This is where that is said rather than left for `show policy` to
  // get quietly wrong.
  j["tables"] = TableStatus(e.tables);
  j["endpoints"] = EndpointStatus(e.endpoints, e.zone_bundle);
  j["sockets"] = SocketStatus(e.sockets, e.zone_bundle);
  // Every policy load since this daemon started: what a metrics
  // exporter needs to say "the agent's last compile was refused" without
  // reading the journal.
  j["reloads"] = ReloadStatsToJson(e.reloads);
  // Whether the running bundle is the installed fwl's, and if it was
  // compiled again at this start, from what and to what.
  j["recompile"] = RecompileStatusJson(e.recompile);
  j["autoreload"] = e.watcher.running.load();
  j["autoreload_interval_s"] =
      static_cast<int64_t>(e.watcher.interval.count());
  j["autoreload_source"] = e.watcher.source_path;
  // One file or a policy directory (f/policy/files.h): what a client
  // reads and writes, and where a rule's line is.
  {
    std::error_code ec;
    j["policy_form"] =
        !e.watcher.source_path.empty() &&
                std::filesystem::is_directory(e.watcher.source_path, ec)
            ? "directory"
            : "file";
  }

  // Each component reports its own state.
  //
  // There is no `rules` section. It came from `RuleTable::GetState()`,
  // which walked `rules_a`/`rules_b` and reported the total counter —
  // maps that only the v0.1 single-program datapath ever had. On every
  // bundle box it answered `{"active_table":"A","count":0,"rules":[]}`
  // and the CLI rendered `active_table A` / `rule_count 0` beside a
  // policy with dozens of rules in it. A section that is structurally
  // empty is not a smaller truth than the real one; it is a different
  // claim, and it is false. `show zones` and `show policy` are where
  // the loaded policy is reported.
  j["interfaces"] = e.ifaces.GetState();
  j["conntrack"] = e.conntrack.GetState();
  // The NAT table had no section here at all, which is why a map with
  // no collector behind it was also the one an operator could not
  // watch. l11_02 measured the consequence: 65536 mappings, "new
  // connections hang, old ones are fine", and nothing in the CLI to
  // see it in.
  j["nat"] = e.nat.GetState();
  // ...plus what each masquerading zone actually translates to. It
  // belongs here and not only in `show nat` because this is the live
  // view an operator watches, and because the one thing a two-uplink
  // box could not do until the map became per zone was tell you that
  // its two inside zones had ended up on one address.
  AddMasqSources(e.zone_bundle, &j["nat"]);
  // Whether a redirect re-addressed the frame to a next hop or handed
  // it on with the MAC it arrived carrying. Not visible in any capture
  // — a frame addressed to the wrong MAC is still on the cable — so
  // this section is the only place the difference is written down.
  j["route"] = e.route.GetState();
  // Each zone port's XDP mode, and why a generic one is generic. A
  // native port redirecting to a port that cannot take its frames
  // loses every one without a counter moving, so the box says which
  // ports it moved to generic for that, and on which driver's account.
  j["xdp"] = XdpPortsJson(e.zone_bundle.xdp_ports,
                          e.zone_bundle.xdp_features_known);
  // And whether this box has resolved the next hops it needs. The
  // `route` section above can only say that forwards were lost; a box
  // that has never resolved its next hop looks identical, on every
  // other field, to one whose cable is out. This names the address.
  j["neigh"] = e.neigh.GetState();
  // Whether flows the BOX ITSELF starts are tracked. Without the hook
  // this section reports, `conntrack(pkt).state` answers NEW for the
  // reply to the appliance's own DNS query and `default drop` eats it
  // — a box that filters perfectly and cannot resolve a name, with
  // every counter climbing and nothing anywhere saying why (l12_01).
  j["egress"] = e.egress.GetState();
  // Which bundle is actually in the packet path, and whether it is the
  // one `current` named when this daemon started. A box that fell back
  // to its last-known-good is filtering, forwarding and green on every
  // other field here — the only thing that distinguishes it from a box
  // running the operator's policy is this section, so it is never
  // omitted and `degraded` is never inferred from an absence.
  {
    json b;
    b["current"] = e.guard_status.current;
    b["last_known_good"] = e.guard_status.last_known_good;
    b["running"] = e.guard_status.running;
    b["degraded"] = e.guard_status.degraded;
    b["reason"] = e.guard_status.reason;
    b["failure_policy"] = GuardPolicyName(e.guard.policy);
    b["max_attempts"] = e.guard.max_attempts;
    // Read live rather than cached: an operator who has staged a new
    // bundle wants to see the attempt record as it is now, not as it
    // was when this process started.
    auto record = ReadAttemptRecord(e.guard);
    if (record.present) {
      b["pending_attempt"] = {
          {"version", record.version},
          {"attempts", record.attempts},
          {"first_s", record.first_s},
          {"last_s", record.last_s},
          {"last_error", record.last_error},
      };
    } else {
      b["pending_attempt"] = nullptr;
    }
    j["bundle"] = b;
  }

  return j;
}

}  // namespace f
