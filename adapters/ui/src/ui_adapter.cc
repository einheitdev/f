/// @file ui_adapter.cc
/// @brief f firewall UI adapter. Serves the console: Overview, Traffic
/// (drops, connections, NAT), and the policy, counters, zones and
/// interfaces pages inside the same shell.
///
/// The Overview and Traffic pages are rendered from `Console`
/// (console.h), which the sampler feeds once per `--sample-ms` with
/// what fd answered and what the kernel's interface counters read. The
/// browser re-fetches their fragments; nothing is pushed to them. The
/// older pages keep their WebSocket fragments, published only while
/// somebody is connected.
///
/// Everything on these pages comes from the daemon over the control
/// socket. It used to open the pinned BPF maps in-process as well, and
/// that half served the `/firewall` and `/counters` pages: it opened
/// `rules_a`, `rules_b`, `cidr_a`, `cidr_b`, `conntrack`, `counters`
/// and `config` — the v0.1 single-program map names, none of which a
/// v0.4 bundle pins. So on every deployed box `OpenPinnedMaps` failed
/// on its first name, `maps_open_` stayed false, `/firewall` rendered
/// "no rules loaded", `/counters` rendered "no counters active", and
/// the dashboard's maps badge was a red "unavailable" — measured on
/// deb-03 against master `dc0b0fc`, on a box whose real
/// `fwl_counters_testnet` was counting every frame on the wire. Those
/// pages are gone rather than fixed: there was nothing behind them to
/// fix, and an empty table is a claim.
///
/// `/counters` is back, and the difference is where its numbers come
/// from. fd holds the loaded objects AND the name->slot tables read in
/// the same call that opened the maps, and answers both halves over
/// opcode 12; this page is a second consumer of the answer
/// `einheit-f show counters` already reads. It opens nothing itself.
/// `/policy` is the same rule applied to the policy: it reports what
/// fd has LOADED — topology over opcode 9, declared counters over 12,
/// and now the RULES over opcode 13, every one of them captured by the
/// load that put the programs in the packet path. It still opens no
/// file and no map.

#include "adapters/fw/ui_adapter.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#include <nlohmann/json.hpp>
#include <sodium.h>
#include <spdlog/spdlog.h>
#include <zmq.hpp>

#include "einheit/cli/confd/edit_lock.h"
#include "einheit/cli/transport/zmq_local.h"
#include "einheit/ui/auth/gate.h"
#include "einheit/ui/auth/password.h"
#include "einheit/ui/auth/user_store.h"
#include "einheit/ui/route.h"
#include "einheit/ui/static_files.h"
#include "einheit/ui/stream.h"
#include "einheit/ui/auth/routes.h"
#include "einheit/ui/numbers.h"
#include "einheit/ui/widgets/gallery.h"

#include "adapters/fw/account_page.h"
#include "adapters/fw/changes_area.h"
#include "adapters/fw/console.h"
#include "adapters/fw/feature_gate.h"
#include "adapters/fw/conntrack_page.h"
#include "adapters/fw/dhcp_page.h"
#include "adapters/fw/history_store.h"
#include "adapters/fw/lease_watch.h"
#include "adapters/fw/logs_page.h"
#include "f/confd/journal_units.h"
#include "f/sysconfig/retention.h"
#include "adapters/fw/console_listen.h"
#include "adapters/fw/metrics_view.h"
#include "adapters/fw/names_page.h"
#include "adapters/fw/policy_verdict.h"
#include "adapters/fw/leases_page.h"
#include "adapters/fw/diagnostics.h"
#include "adapters/fw/terminal_sessions.h"
#include "adapters/fw/tool_parsers.h"
#include "adapters/fw/tool_plans.h"
#include "adapters/fw/tool_runs.h"
#include "adapters/fw/interfaces_view.h"
#include "adapters/fw/policy_builder.h"
#include "adapters/fw/policy_change.h"
#include "adapters/fw/policy_forwards.h"
#include "adapters/fw/prefs.h"
#include "adapters/fw/services_page.h"
#include "adapters/fw/policy_tables.h"
#include "adapters/fw/policy_zones.h"
#include "adapters/fw/ssh_page.h"
#include "adapters/fw/system_change.h"
#include "adapters/fw/backup_page.h"
#include "adapters/fw/config_history_page.h"
#include "adapters/fw/updates_page.h"
#include "adapters/fw/views.h"
#include "adapters/fw/zone_holding.h"
#include "f/control_socket.h"
#include "f/terminal.h"
#include "f/lease/view.h"
#include "f/protocol.h"
#include "f/ssh/pubkey.h"
#include "f/sysconfig/service_units.h"
#include "f/sysconfig/ssh.h"
#include "f/sysconfig/backup.h"
#include "f/sysconfig/chrony.h"
#include "f/sysconfig/model.h"
#include "f/sysconfig/observe.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/service_module.h"
#include "f/sysconfig/service_status.h"
#include "f/types.h"
#include "f/version.h"

namespace einheit::adapters::fw {
namespace {

// What "Revert now" does, as its dialog says it.
constexpr const char* kSystemRevertEffect =
    "f-confd applies the system configuration that was running before "
    "this change, at once, and /etc/f/system.yaml is put back to match. "
    "The change is recorded as reverted.";

constexpr const char* kRevertEffect =
    "fd loads the policy that was running before this change, at once, "
    "and the policy file is put back to match. The change is recorded "
    "as reverted.";

using json = nlohmann::json;

auto ReadSysfs(const std::string& iface,
               const std::string& attr) -> std::string {
  auto path = std::format(
      "/sys/class/net/{}/{}", iface, attr);
  std::ifstream f(path);
  std::string val;
  if (f) std::getline(f, val);
  return val;
}

auto FormatSpeed(const std::string& raw)
    -> std::string {
  if (raw.empty() || raw == "-1") return "?";
  long mbps = std::strtol(raw.c_str(), nullptr, 10);
  if (mbps >= 1000) return std::format("{}G", mbps / 1000);
  return std::format("{}M", mbps);
}

auto GatherInterfaces() -> json {
  json out = json::array();
  struct ifaddrs* list = nullptr;
  if (getifaddrs(&list) != 0) return out;
  std::map<std::string, json> by_name;
  for (auto* ifa = list; ifa; ifa = ifa->ifa_next) {
    if (!ifa->ifa_name) continue;
    std::string name = ifa->ifa_name;
    if (name == "lo") continue;
    if (by_name.find(name) == by_name.end()) {
      by_name[name] = {
          {"name", name},
          {"state",
           (ifa->ifa_flags & IFF_UP) ? "up" : "down"},
          {"mac", ReadSysfs(name, "address")},
          {"mtu", ReadSysfs(name, "mtu")},
          {"speed",
           FormatSpeed(ReadSysfs(name, "speed"))},
          {"addresses", json::array()},
      };
    }
    if (ifa->ifa_addr) {
      char buf[64] = {};
      if (ifa->ifa_addr->sa_family == AF_INET) {
        auto* sin =
            reinterpret_cast<struct sockaddr_in*>(
                ifa->ifa_addr);
        inet_ntop(AF_INET, &sin->sin_addr, buf,
                  sizeof(buf));
        by_name[name]["addresses"].push_back(
            std::string(buf));
      } else if (ifa->ifa_addr->sa_family == AF_INET6) {
        auto* sin6 =
            reinterpret_cast<struct sockaddr_in6*>(
                ifa->ifa_addr);
        inet_ntop(AF_INET6, &sin6->sin6_addr, buf,
                  sizeof(buf));
        by_name[name]["addresses"].push_back(
            std::string(buf));
      }
    }
  }
  freeifaddrs(list);
  for (auto& [_, v] : by_name) out.push_back(v);
  return out;
}

auto ActionSemantic(const std::string& a)
    -> std::string {
  if (a == "allow") return "good";
  if (a == "drop" || a == "reject") return "bad";
  return "warn";
}

auto StateSemantic(const std::string& s) -> std::string {
  if (s == "up") return "good";
  if (s == "down") return "bad";
  return "info";
}

// What fd said, and whether it is an answer at all, plus every
// decision made about it, live in views.{h,cc} — reachable from a unit
// test, which the inside of a Crow handler is not. A reply arriving is
// not the same thing as fd having the data: every command can come
// back with an `error` payload, and rendering that as an empty table
// tells the operator there are no zones / no counters when the truth
// is that nobody could ask.
//
// `reason` is the machine half of `error` when fd could not be asked
// at all: socket_missing, permission_denied, not_listening or
// no_answer (f::ReachName). Empty when fd answered, even with an
// error of its own.
struct DaemonReply : FdAnswer {
  std::string reason;
};

// Send a single-byte control command to fd and classify the answer.
// The v0.4 zone/NAT/conntrack views read their data from the daemon's
// control surface (same commands the CLI uses) rather than the pinned
// maps.
//
// Why fd last could not be asked, and when. A page asks fd several
// things in a row; once one has timed out, the rest would each wait
// the same second for the same silence. For a short while after a
// failure the answer is given without asking again.
//
// It is also where the journal learns WHY. A dashboard that ran as
// www-data against a 0600 root socket rendered "disconnected" on
// every packaged box and logged nothing, because a ZMQ connect to a
// socket it may not open does not fail: it waits. Each change of
// reason is one line; a steady state is silent.
struct FdReach {
  std::mutex mu;
  std::chrono::steady_clock::time_point silent_since{};
  f::Reach silent_why = f::Reach::kReachable;
  f::ReachChange change;
};
FdReach& Fd() {
  static FdReach r;
  return r;
}
constexpr auto kFdDownMemory = std::chrono::seconds(3);

// Record what was found, log it when it is news, and fill the reply.
auto Unreachable(const std::string& fd_socket, f::Reach why,
                 DaemonReply out) -> DaemonReply {
  out.ok = false;
  out.reason = std::string(f::ReachName(why));
  out.error = f::ReachText(why, fd_socket);
  std::lock_guard<std::mutex> lk(Fd().mu);
  if (Fd().change.Note(why)) {
    spdlog::warn("cannot reach fd [{}]: {}", out.reason, out.error);
  }
  return out;
}

auto Reached(const std::string& fd_socket) -> void {
  std::lock_guard<std::mutex> lk(Fd().mu);
  Fd().silent_since = std::chrono::steady_clock::time_point();
  if (Fd().change.Note(f::Reach::kReachable)) {
    spdlog::info("fd is answering on {}", fd_socket);
  }
}

/// What kind of request it is: a question a page or the sampler asks,
/// or something a person told the box to do.
enum class Ask {
  /// Not asked again for a few seconds after fd was silent: every
  /// page asks, and none should wait out a timeout each.
  kQuestion,
  /// Always sent. fd answers one request at a time, and a reload of a
  /// large policy keeps it busy for longer than a question waits: a
  /// Confirm pressed just then must reach fd, not be refused because
  /// the sampler's question a second earlier went unanswered.
  kCommand,
};

auto AskDaemon(const std::string& fd_socket, f::Cmd cmd,
               std::string_view payload = {}, int timeout_ms = 1000,
               Ask kind = Ask::kQuestion) -> DaemonReply {
  DaemonReply out;
  if (auto why = f::CheckSocketFile(fd_socket);
      why != f::Reach::kReachable) {
    return Unreachable(fd_socket, why, std::move(out));
  }
  if (kind == Ask::kQuestion) {
    std::unique_lock<std::mutex> lk(Fd().mu);
    const auto since = Fd().silent_since;
    if (since != std::chrono::steady_clock::time_point() &&
        std::chrono::steady_clock::now() - since < kFdDownMemory) {
      const auto why = Fd().silent_why;
      lk.unlock();
      return Unreachable(fd_socket, why, std::move(out));
    }
  }
  try {
    zmq::context_t ctx(1);
    zmq::socket_t sock(ctx, zmq::socket_type::req);
    sock.set(zmq::sockopt::linger, 0);
    // A second for a question; a reload compiles and loads before it
    // answers, and its caller says how long that may take.
    sock.set(zmq::sockopt::rcvtimeo, timeout_ms);
    sock.set(zmq::sockopt::sndtimeo, 1000);
    sock.connect(fd_socket);
    // The opcode, then whatever the command takes (drops and flows
    // take `{"since": N, "max": M}`).
    char b = static_cast<char>(static_cast<uint8_t>(cmd));
    zmq::message_t req(1 + payload.size());
    std::memcpy(req.data(), &b, 1);
    if (!payload.empty()) {
      std::memcpy(static_cast<char*>(req.data()) + 1, payload.data(),
                  payload.size());
    }
    zmq::message_t reply;
    if (!sock.send(req, zmq::send_flags::none) ||
        !sock.recv(reply, zmq::recv_flags::none)) {
      // Silence. One plain connect tells a socket fd left behind
      // from an fd that is there and not replying.
      const auto why = f::DiagnoseSilence(fd_socket);
      {
        std::lock_guard<std::mutex> lk(Fd().mu);
        Fd().silent_since = std::chrono::steady_clock::now();
        Fd().silent_why = why;
      }
      return Unreachable(fd_socket, why, std::move(out));
    }
    Reached(fd_socket);
    out.body = json::parse(std::string(
        static_cast<char*>(reply.data()), reply.size()));
    if (out.body.is_object() && out.body.contains("error")) {
      out.error = out.body["error"].is_string()
                      ? out.body["error"].get<std::string>()
                      : out.body["error"].dump();
      return out;
    }
    out.ok = true;
  } catch (const std::exception& e) {
    out.error = e.what();
  }
  return out;
}

// `connected` and, when it is false, `reason` (machine) and `error`
// (the sentence for a person). A template that shows "disconnected"
// has both to show beside it.
auto ReadDaemonStatus(const std::string& fd_socket) -> json {
  auto reply = AskDaemon(fd_socket, f::Cmd::kGetStatus);
  if (!reply.ok) {
    return {{"connected", false},
            {"reason", reply.reason},
            {"error", reply.error}};
  }
  json j = reply.body;
  j["connected"] = true;
  return j;
}

// Body only, for the paths that just want the data.
auto QueryDaemon(const std::string& fd_socket, f::Cmd cmd) -> json {
  auto reply = AskDaemon(fd_socket, cmd);
  return reply.ok ? reply.body : json();
}

auto ReadCounter(const std::string& iface, const char* stat) -> uint64_t {
  const auto raw = ReadSysfs(iface, std::string("statistics/") + stat);
  return raw.empty() ? 0 : std::strtoull(raw.c_str(), nullptr, 10);
}

// One port's kernel counters. `present` is whether the interface
// exists: a port a zone names and the box does not have reads absent,
// not zero.
auto SampleIface(const std::string& name) -> IfaceSample {
  IfaceSample s;
  s.name = name;
  std::error_code ec;
  s.present = std::filesystem::exists("/sys/class/net/" + name, ec);
  if (!s.present) return s;
  s.operstate = ReadSysfs(name, "operstate");
  const auto speed = ReadSysfs(name, "speed");
  s.speed_mbps = speed.empty() ? 0 : std::strtol(speed.c_str(), nullptr, 10);
  if (s.speed_mbps < 0) s.speed_mbps = 0;
  s.rx_packets = ReadCounter(name, "rx_packets");
  s.rx_bytes = ReadCounter(name, "rx_bytes");
  s.tx_packets = ReadCounter(name, "tx_packets");
  s.tx_bytes = ReadCounter(name, "tx_bytes");
  return s;
}

// The ports the loaded policy filters: every zone's interfaces and
// every attached endpoint.
auto PortNames(const FdAnswer& zones, const FdAnswer& endpoints)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  if (zones.ok && zones.body.is_array()) {
    for (const auto& z : zones.body) {
      for (const auto& i : z.value("interfaces", json::array())) {
        if (i.is_string()) out.push_back(i.get<std::string>());
      }
    }
  }
  if (endpoints.ok && endpoints.body.is_object()) {
    for (const auto& e :
         endpoints.body.value("endpoints", json::array())) {
      if (e.is_object() && e.contains("endpoint") &&
          e["endpoint"].is_string()) {
        out.push_back(e["endpoint"].get<std::string>());
      }
    }
  }
  return out;
}

// The policy source as it is on disk now, with its digest: what the
// status bar compares with the digest of what fd loaded, and what the
// inspector quotes when the two agree.
auto ReadPolicySource(const std::string& path) -> PolicySource {
  PolicySource out;
  std::string text;
  if (::f::policy::IsPolicyDir(path)) {
    // A policy directory: its files as the compiler reads them, and
    // where each is, so a rule's file and line can be quoted.
    const auto files = ::f::policy::ReadPolicyDir(path);
    if (!files) return out;
    const auto assembled = ::f::policy::Assemble(*files);
    if (!assembled) return out;
    text = assembled->text;
    out.segments = assembled->segments;
  } else {
    std::ifstream f(path, std::ios::binary);
    if (!f) return out;
    std::ostringstream buf;
    buf << f.rdbuf();
    text = buf.str();
  }
  unsigned char digest[crypto_hash_sha256_BYTES];
  crypto_hash_sha256(digest,
                     reinterpret_cast<const unsigned char*>(text.data()),
                     text.size());
  char hex[sizeof(digest) * 2 + 1];
  sodium_bin2hex(hex, sizeof(hex), digest, sizeof(digest));
  out.readable = true;
  out.sha256 = hex;
  std::istringstream lines(text);
  for (std::string line; std::getline(lines, line);) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    out.lines.push_back(std::move(line));
  }
  return out;
}

auto Hostname() -> std::string {
  char buf[256] = {};
  if (gethostname(buf, sizeof(buf) - 1) != 0 || buf[0] == '\0') {
    return "this box";
  }
  return buf;
}

// Every value of a repeated query parameter (`?zone=a&zone=b`).
auto ParamList(const crow::request& req, const char* key)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto* v : req.url_params.get_list(key, false)) {
    if (v != nullptr && *v != '\0') out.emplace_back(v);
  }
  return out;
}

auto Param(const crow::request& req, const char* key) -> std::string {
  const auto* v = req.url_params.get(key);
  return v != nullptr ? std::string(v) : std::string();
}

auto MonoNs() -> uint64_t {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

extern "C" char** environ;

// Run a program and collect what it wrote, stdout and stderr together.
// No shell: the arguments are the arguments. Killed after a minute; a
// compiler that has not answered by then is not going to.
auto RunTool(const std::vector<std::string>& argv) -> ToolResult {
  ToolResult out;
  if (argv.empty()) return out;
  int fds[2];
  if (pipe(fds) != 0) return out;
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, fds[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&fa, fds[1], STDERR_FILENO);
  posix_spawn_file_actions_addclose(&fa, fds[0]);
  posix_spawn_file_actions_addclose(&fa, fds[1]);
  std::vector<char*> args;
  for (const auto& a : argv) args.push_back(const_cast<char*>(a.c_str()));
  args.push_back(nullptr);
  pid_t pid = 0;
  const int rc =
      posix_spawnp(&pid, argv[0].c_str(), &fa, nullptr, args.data(), environ);
  posix_spawn_file_actions_destroy(&fa);
  close(fds[1]);
  if (rc != 0) {
    close(fds[0]);
    out.rc = 127;
    out.out = std::format("{} could not be started: {}", argv[0],
                          std::strerror(rc));
    return out;
  }
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(60);
  char buf[4096];
  while (true) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now());
    if (left.count() <= 0) {
      kill(pid, SIGKILL);
      out.out += "\n(killed after 60 s)";
      break;
    }
    pollfd p{fds[0], POLLIN, 0};
    if (poll(&p, 1, static_cast<int>(left.count())) <= 0) continue;
    const auto n = read(fds[0], buf, sizeof(buf));
    if (n <= 0) break;
    if (out.out.size() < 1024 * 1024) {
      out.out.append(buf, static_cast<size_t>(n));
    }
  }
  close(fds[0]);
  int status = 0;
  waitpid(pid, &status, 0);
  out.rc = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
  return out;
}

// What a POST carried: a JSON object, or an empty one.
auto BodyJson(const crow::request& req) -> json {
  auto j = json::parse(req.body, nullptr, false);
  return j.is_object() ? j : json::object();
}

auto Field(const json& body, const char* key) -> std::string {
  const auto it = body.find(key);
  if (it == body.end()) return {};
  if (it->is_string()) return it->get<std::string>();
  if (it->is_number_integer()) return std::to_string(it->get<int64_t>());
  return {};
}

auto IntField(const json& body, const char* key) -> int {
  const auto v = Field(body, key);
  if (v.empty() || v.size() > 6 ||
      v.find_first_not_of("0123456789") != std::string::npos) {
    return 0;
  }
  return std::stoi(v);
}

// Words in a row, with commas.
auto JoinWords(const std::vector<std::string>& words) -> std::string {
  std::string out;
  for (const auto& w : words) out += (out.empty() ? "" : ", ") + w;
  return out;
}

// The answer every action gives: `{ok, next}` or `{ok: false, error}`.
auto Done(const std::string& next = "") -> crow::response {
  crow::response r{200, json{{"ok", true}, {"next", next}}.dump()};
  r.set_header("Content-Type", "application/json; charset=utf-8");
  return r;
}

// This box's feature switches. One file, read again when it changes:
// f-confd reads it on every apply, and a console that kept an old
// answer would offer what the box then refuses.
struct FeatureCache {
  std::mutex mu;
  ::f::sysconfig::FeaturePaths paths;
  std::filesystem::file_time_type etc_mtime, packaged_mtime;
  bool read = false;
  ::f::sysconfig::FeatureSet set;
};

auto Features() -> FeatureCache& {
  static FeatureCache cache;
  return cache;
}

auto CurrentFeatures() -> ::f::sysconfig::FeatureSet {
  auto& c = Features();
  std::lock_guard<std::mutex> lk(c.mu);
  std::error_code ec;
  const auto etc = std::filesystem::last_write_time(c.paths.etc, ec);
  const auto etc_m = ec ? std::filesystem::file_time_type{} : etc;
  const auto pk = std::filesystem::last_write_time(c.paths.packaged, ec);
  const auto pk_m = ec ? std::filesystem::file_time_type{} : pk;
  if (!c.read || etc_m != c.etc_mtime || pk_m != c.packaged_mtime) {
    c.set = ::f::sysconfig::LoadFeatures(c.paths);
    c.etc_mtime = etc_m;
    c.packaged_mtime = pk_m;
    c.read = true;
  }
  return c.set;
}

auto Failed(const std::string& why, int code = 400) -> crow::response {
  crow::response r{code, json{{"ok", false}, {"error", why}}.dump()};
  r.set_header("Content-Type", "application/json; charset=utf-8");
  return r;
}

auto JsonReply(const json& j) -> crow::response {
  crow::response r{200, j.dump()};
  r.set_header("Content-Type", "application/json; charset=utf-8");
  return r;
}

// Who is asking, from the session and the connection.
auto WhoOf(const crow::request& req) -> Who {
  Who w;
  if (const auto p = ui::auth::CurrentPrincipal()) {
    w.user = p->user;
    w.role = std::string(ui::auth::RoleName(p->role));
  }
  w.from = req.remote_ip_address;
  return w;
}

auto TimeOfDay(int64_t s) -> std::string {
  const auto t = static_cast<std::time_t>(s);
  std::tm tm{};
  localtime_r(&t, &tm);
  return std::format("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec);
}

/// The dashboard's one connection to f-confd's control socket.
///
/// A ZMQ connect to a dead `ipc://` path succeeds and the first
/// request then waits out its timeout, so the socket file is asked
/// first, and a daemon that did not answer is not asked again for a
/// few seconds: every page reads its status.
class ConfdClient {
 public:
  explicit ConfdClient(std::string endpoint)
      : endpoint_(std::move(endpoint)) {}

  /// One request in `who`'s name. See `SystemDeps::confd`.
  auto Ask(const Who& who, const std::string& command,
           const std::vector<std::string>& args, const std::string& session,
           const std::map<std::string, std::string>& flags = {})
      -> ConfdAnswer {
    namespace cli = einheit::cli;
    std::lock_guard<std::mutex> lk(mu_);
    ConfdAnswer out;
    constexpr std::string_view kIpc = "ipc://";
    if (endpoint_.starts_with(kIpc)) {
      std::error_code ec;
      const auto path = endpoint_.substr(kIpc.size());
      if (!std::filesystem::exists(path, ec)) {
        tx_.reset();
        out.error = std::format("f-confd is not running (no socket at {})",
                                path);
        return out;
      }
    }
    const auto now = std::chrono::steady_clock::now();
    if (now < down_until_) {
      out.error = down_why_;
      return out;
    }
    if (!tx_) {
      cli::transport::ZmqLocalConfig cfg;
      cfg.control_endpoint = endpoint_;
      auto tx = cli::transport::NewZmqLocalTransport(cfg);
      if (!tx || !(*tx)->Connect()) {
        out.error = "f-confd's socket could not be opened";
        return out;
      }
      tx_ = std::move(*tx);
    }
    cli::protocol::Request req;
    req.id = std::format("ui-{}", ++seq_);
    req.user = who.user.empty() ? std::string("dashboard") : who.user;
    req.role = who.role.empty() ? std::string("viewer") : who.role;
    req.command = command;
    req.args = args;
    for (const auto& [name, value] : flags) req.flags[name] = value;
    if (!session.empty()) req.session_id = session;
    // An apply writes units and reloads services before it answers.
    // An apply writes units and reloads services before it answers;
    // f-confd runs f-update for `update`, which asks fd and systemd.
    const bool slow = command.starts_with("commit") ||
                      command.starts_with("rollback") || command == "update" ||
                      command == "backup" || command == "history" ||
                      command == "service_restart";
    auto resp = tx_->SendRequest(
        req, std::chrono::milliseconds(slow ? 30000 : 1500));
    if (!resp) {
      tx_->Disconnect();
      tx_.reset();
      down_why_ = "f-confd is not answering: " + resp.error().message;
      down_until_ = now + std::chrono::seconds(3);
      out.error = down_why_;
      return out;
    }
    out.reached = true;
    out.ok = resp->status == cli::protocol::ResponseStatus::Ok;
    out.data.assign(resp->data.begin(), resp->data.end());
    if (!out.ok) {
      out.error = resp->error ? resp->error->message
                              : std::string("refused, with no reason");
    }
    return out;
  }

 private:
  std::string endpoint_;
  std::mutex mu_;
  std::unique_ptr<einheit::cli::transport::Transport> tx_;
  std::chrono::steady_clock::time_point down_until_{};
  std::string down_why_;
  uint64_t seq_ = 0;
};

auto ReadWhole(const std::string& path) -> std::string {
  std::ifstream f(path, std::ios::binary);
  std::ostringstream ss;
  if (f) ss << f.rdbuf();
  return ss.str();
}

/// `m:ss`.
auto Clock(int64_t seconds) -> std::string {
  if (seconds < 0) seconds = 0;
  return std::format("{}:{:02}", seconds / 60, seconds % 60);
}

// What the history may take: logging.retention.history_mb of the
// running system configuration when it says, else --history-mb.
auto HistoryBudget(const FwUiConfig& cfg) -> uint64_t {
  if (const auto live =
          ::f::sysconfig::ParseSystemConfigFile(cfg.system_config)) {
    if (live->retention.history_mb > 0) {
      return static_cast<uint64_t>(live->retention.history_mb) << 20;
    }
  }
  return cfg.history_bytes;
}

// A series kept on disk while the history's budget lasts, in memory
// past it.
auto MakeSeriesFactory(std::shared_ptr<HistoryStore> store, int sample_ms)
    -> std::function<Series(const std::string&)> {
  const int step = std::max(1, (sample_ms + 500) / 1000);
  if (!store) {
    return [step](const std::string&) { return Series(ShortTiers(step)); };
  }
  return [store, step](const std::string& name) {
    const auto tiers = DefaultTiers(step);
    if (store->Admits(name, tiers)) return store->Open(name, tiers);
    return Series(ShortTiers(step));
  };
}

// "a year on disk, 12.4 MiB of 64.0 MiB", for the status bar.
auto HistorySaid(std::shared_ptr<HistoryStore> store)
    -> std::function<std::string()> {
  if (!store) return {};
  return [store] {
    const auto err = store->Error();
    if (!err.empty()) return "not kept: " + err;
    return std::format("on disk, {} of {}",
                       FormatBytes(store->DiskBytes()),
                       FormatBytes(store->Budget()));
  };
}

class FwUiAdapter final : public ui::ProductUiAdapter {
 public:
  explicit FwUiAdapter(FwUiConfig cfg)
      : cfg_(std::move(cfg)),
        history_(HistoryBudget(cfg_) > 0 && !cfg_.state_dir.empty()
                     ? std::make_shared<HistoryStore>(
                           cfg_.state_dir + "/history", HistoryBudget(cfg_))
                     : nullptr),
        console_(ConsoleConfig{
            .hostname = Hostname(),
            .sample_ms = cfg_.sample_interval_ms,
            .make_series = MakeSeriesFactory(history_,
                                             cfg_.sample_interval_ms),
            .history_said = HistorySaid(history_),
        }),
        changes_(ChangeConfig{.state_dir = cfg_.state_dir,
                              .fwl = cfg_.fwl_path,
                              .change_rules = cfg_.change_rules_path,
                              .log_limits = [this] { return LogLimits(); }},
                 MakeChangeDeps()),
        prefs_(cfg_.state_dir + "/prefs"),
        confd_(cfg_.confd_socket),
        system_(SystemFiles{.config_path = cfg_.system_config,
                            .state_dir = cfg_.state_dir},
                MakeSystemDeps()) {
    auto& features = Features();
    std::lock_guard<std::mutex> lk(features.mu);
    features.paths.etc = cfg_.features_path;
    features.paths.packaged = cfg_.features_packaged;
    features.read = false;
    AreaDeps area;
    area.policy = &changes_;
    area.system = &system_;
    area.policy_on = [] { return ChangesPolicy(); };
    area.system_on = [] { return ChangesSystem(); };
    area.system_pending = [this] { return SystemPending(); };
    area.policy_left = [this] { return console_.RevertInS(); };
    area.baseline = [this] { return console_.Baseline(); };
    area.now_s = [this] { return NowS(); };
    area.log = [](const std::string& line) { spdlog::info("{}", line); };
    area_ = std::make_unique<ChangesArea>(cfg_.state_dir, std::move(area));
  }

  ~FwUiAdapter() override {
    sampler_stop_.store(true);
    if (sampler_.joinable()) sampler_.join();
    logs_stop_.store(true);
    if (logs_watch_.joinable()) logs_watch_.join();
    ui::SetLayoutMetaProvider({});
    ui::numbers::SetProvider({});
  }

  auto Slug() const -> std::string override {
    return "f";
  }
  auto DisplayName() const -> std::string override {
    return "f firewall";
  }
  auto TemplatesDir() const -> std::string override {
    return EINHEIT_UI_ADAPTER_FW_TEMPLATES_DIR;
  }
  // The classic layout's flat list. The console layout draws its own
  // navigation, with sections and live counts, from `Console::Shell`.
  auto Nav() const -> std::vector<ui::NavEntry> override {
    return {
        {"/", "Overview", "overview", "monitor"},
        {"/traffic/drops", "Drops", "traffic.drops", "activity"},
        {"/traffic/connections", "Connections", "traffic.connections",
         "activity"},
        {"/traffic/nat", "NAT", "traffic.nat", "shuffle"},
        {"/traffic/leases", "Leases", "traffic.leases", "activity"},
        {"/policy/rules", "Rules", "policy.rules", "shield"},
        {"/policy/forwards", "Forwards", "policy.forwards", "shield"},
        {"/policy/tables", "Tables", "policy.tables", "shield"},
        {"/policy/names", "Names", "policy.names", "shield"},
        {"/policy/editor", "Editor", "policy.editor", "shield"},
        {"/policy", "Loaded policy", "policy.loaded", "shield"},
        {"/counters", "Counters", "policy.counters", "list"},
        {"/network/interfaces", "Interfaces", "network.interfaces",
         "network"},
        {"/zones", "Zones", "network.zones", "layers"},
        {"/network/dhcp", "DHCP", "network.dhcp", "network"},
        {"/network/dns", "DNS", "network.dns", "network"},
        {"/network/ntp", "NTP", "network.ntp", "network"},
        {"/network/routes", "Routes", "network.routes", "network"},
        {"/network/logging", "Logging", "network.logging", "network"},
        {"/network/diagnostics", "Diagnostics", "network.diagnostics",
         "network"},
        {"/changes/pending", "Pending changes", "changes.pending", "changes"},
        {"/changes/history", "History of changes", "changes.history",
         "changes"},
        {"/account", "My account", "account", "user"},
        {"/settings", "Settings", "system", "monitor"},
        {"/settings/access", "Access", "system.access", "monitor"},
        {"/settings/backup", "Backup", "system.backup", "monitor"},
        {"/settings/updates", "Updates", "system.updates", "monitor"},
        {"/settings/monitoring", "Monitoring", "system.monitoring",
         "monitor"},
        {"/settings/logs", "Logs", "system.logs", "monitor"},
    };
  }

  auto LoginInfo() const -> json { return console_.LoginInfo(); }

  /// The box's first account, made through f-confd
  /// (FwSetupFirstAccount).
  auto FirstAccount(const std::string& code, const std::string& user,
                    const std::string& password, const std::string& from)
      -> FwSetupOutcome {
    return SetupFirstAccount(code, user, password, from);
  }

  /// Where `user`'s console starts. Asked at login, before there is a
  /// session, so the role is not known here: a page the user turns out
  /// not to reach answers for itself.
  auto StartOf(const std::string& user) const -> std::string {
    return prefs_.Get(user).start;
  }

  auto Mount(ui::AdapterContext ctx) -> void override {
    auto* eng = ctx.templates;
    auto& app = *ctx.app;
    auto* events = ctx.events;

    // Every page of this product is in the console shell, the
    // framework's error page included, and every one of them gets the
    // shell's navigation and status bar from here.
    ui::SetDefaultLayout("console");
    ui::SetLayoutMetaProvider([this] {
      const auto who = ui::auth::CurrentPrincipal();
      const auto user = who ? who->user : std::string();
      const auto role = who ? std::string(ui::auth::RoleName(who->role))
                            : std::string();
      auto shell = ShellMeta(user, role);
      // What this user chose, for the layout to draw the page with
      // from its first byte. Nobody signed in: nothing is kept, and
      // the layout falls back to the browser's own theme.
      if (!user.empty()) {
        shell["prefs"] = LayoutPrefs(
            Reachable(prefs_.Get(user), StartPagesOf(shell)),
            "/settings/prefs", !prefs_.Has(user),
            ui::numbers::GroupForLanguages(ui::numbers::RequestLanguages()));
        // The account menu: what is this user's own first, then the
        // box's settings (everybody reads them; an admin changes them).
        shell["account"] = {{"href", "/account"}, {"label", "My account"}};
        shell["settings"] = {{"href", "/settings"}, {"label", "Settings"}};
      }
      return json{{"console", std::move(shell)}};
    });
    // Every number a page shows is written the way its reader chose
    // (Settings, Numbers), with the separator of the browser's language
    // where they chose that. Asked once per request.
    ui::numbers::SetProvider([this] {
      const auto who = ui::auth::CurrentPrincipal();
      const auto prefs =
          who ? prefs_.Get(who->user) : UserPrefs{};
      return NumberFormatOf(prefs, ui::numbers::GroupForLanguages(
                                       ui::numbers::RequestLanguages()));
    });
    ui::MountStatic(app, "/brand",
                    cfg_.assets_dir.empty()
                        ? std::string(EINHEIT_UI_ADAPTER_FW_ASSETS_DIR)
                        : cfg_.assets_dir);

    // One sample before the first page can be asked for, so no page
    // ever renders from nothing.
    events_ = events;
    SampleOnce(events);
    StartSampler(events);
    StartLeases(*eng, app);
    StartLogs(*eng, app);
    StartTools(app);
    StartTerminal(*eng, app);

    // innerHTML, not outerHTML: these three fragments are the CONTENT
    // of the element the page gives the id to. Swapped as outerHTML
    // the first update replaced that element with a table that has no
    // id, and every later update found nothing to swap into: the page
    // showed the second it was loaded in plus one, for ever.
    events->Bind(ui::TopicBinding{
        .topic = "fw.zones",
        .fragment = "fw/zones_table",
        .swap_target = "zones-table",
        .swap_strategy = "innerHTML",
    });
    // Counters move while the operator watches, and a policy changes
    // under him on a reload. Both fragments are republished from the
    // same sampler tick that feeds the rest, so a page left open shows
    // the box as it is now rather than as it was when it loaded.
    events->Bind(ui::TopicBinding{
        .topic = "fw.counters",
        .fragment = "fw/counters_table",
        .swap_target = "counters-table",
        .swap_strategy = "innerHTML",
    });
    events->Bind(ui::TopicBinding{
        .topic = "fw.policy",
        .fragment = "fw/policy_table",
        .swap_target = "policy-table",
        .swap_strategy = "innerHTML",
    });
    // The rules go live with the rest of the page. A reload replaces
    // the policy in the packet path, and a rule table left showing the
    // previous one is the same lie as a counter table that stopped
    // updating.
    events->Bind(ui::TopicBinding{
        .topic = "fw.rules",
        .fragment = "fw/policy_rules",
        .swap_target = "policy-rules",
        .swap_strategy = "outerHTML",
    });

    // -- The shell's live values: rail counts, status bar --
    eng_ = eng;
    CROW_ROUTE(app, "/shell/live")
    ([this](const crow::request& req) {
      return JsonReply(LiveJson(WhoOf(req)));
    });

    // -- Overview --
    CROW_ROUTE(app, "/")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/overview", OverviewData(req), "Overview",
                  "overview", "overview", {"box", "overview"},
                  {"/brand/overview.js"});
    });
    CROW_ROUTE(app, "/overview/part")
    ([eng, this](const crow::request& req) {
      const auto part = Param(req, "part");
      // The services' state is asked of systemd, not of fd, so it is a
      // part of its own, polled less often than the counters.
      if (part == "services") {
        return Fragment(*eng, req, "fw/overview_services",
                        json{{"service_faults", ServiceFaults()},
                             {"role", WhoOf(req).role}});
      }
      const char* fragment = part == "cells"    ? "fw/overview_cells"
                             : part == "byrule" ? "fw/overview_byrule"
                                                : "fw/overview_bottom";
      return Fragment(*eng, req, fragment, OverviewData(req));
    });
    // `restart service <name>` from the overview's banner: f-confd
    // clears the unit's failure, restarts it and reads it back
    // (f/confd/service_verb.h).
    CROW_ROUTE(app, "/services/restart/<string>")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req, const std::string& unit) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (who.role != "admin" && who.role != "operator") {
                return Failed("restarting a service is an operator's or "
                              "an admin's",
                              403);
              }
              if (!::f::sysconfig::ServiceModuleUnit(unit)) {
                return Failed("that is not one of f's services", 404);
              }
              const auto got =
                  confd_.Ask(who, "service_restart", {unit}, "");
              if (!got.reached) {
                return Failed("f-confd, which restarts services, is not "
                              "answering; nothing was done",
                              503);
              }
              if (!got.ok) return Failed(got.error);
              changes_.Record(who, "restart service", unit);
              return JsonReply({{"ok", true}});
            });
    CROW_ROUTE(app, "/api/plot")
    ([this](const crow::request& req) {
      crow::response r{
          200, console_.Plot(Param(req, "which"), Param(req, "range"),
                             Param(req, "of"), Param(req, "from"),
                             Param(req, "to"))
                   .dump()};
      r.set_header("Content-Type", "application/json; charset=utf-8");
      return r;
    });

    // -- Traffic: drops --
    CROW_ROUTE(app, "/traffic/drops")
    ([eng, this](const crow::request& req) {
      auto data = console_.Drops(DropFilterOf(req));
      data["zones_json"] = ZoneOptions().dump();
      return Page(*eng, req, "fw/drops", std::move(data), "Drops",
                  "traffic.drops", "traffic", {"box", "traffic", "drops"},
                  {"/brand/traffic.js"});
    });
    CROW_ROUTE(app, "/traffic/drops/rows")
    ([eng, this](const crow::request& req) {
      return Fragment(*eng, req, "fw/drops_rows",
                      console_.Drops(DropFilterOf(req)));
    });
    CROW_ROUTE(app, "/traffic/drops/inspect")
    ([eng, this](const crow::request& req) {
      const auto id = Param(req, "id");
      auto data = console_.DropInspect(
          std::strtoull(id.c_str(), nullptr, 10));
      DropActions(req, &data);
      // Diagnostics about the source, for whoever may run them.
      data["may_run"] = MayChange(WhoOf(req).role);
      // The highlighted rule is HTML this process built from escaped
      // text; it goes in after the template has escaped the rest.
      const auto code = data.value("code_html", "");
      data.erase("code_html");
      auto r = Fragment(*eng, req, "fw/drop_inspect", data);
      if (r.code == 200 &&
          ui::DetectFormat(req) != ui::ResponseFormat::Json) {
        r.body = SpliceRaw(std::move(r.body), "<!--FWL_CODE-->", code);
      }
      return r;
    });

    // -- Traffic: connections and NAT --
    //
    // Asked of fd when the page asks, not by the sampler: each is a
    // dump of a whole map, and nobody needs it while nobody looks.
    CROW_ROUTE(app, "/traffic/connections")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/connections", ConnectionsData(req),
                  "Connections", "traffic.connections", "traffic",
                  {"box", "traffic", "connections"}, {"/brand/traffic.js"});
    });
    // The idle timeout of each kind of flow: `{<kind>: <seconds>}` for
    // every field of the sheet, of which those that differ from what
    // fd has are set. At once, and written to fd.yaml by fd, as `set
    // conntrack` does; an admin's, as that verb is.
    CROW_ROUTE(app, "/traffic/conntrack/set")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              const auto who = WhoOf(req);
              if (who.role != "admin") {
                return Failed("the idle timeouts are an admin's to set; "
                              "you are signed in as " +
                                  (who.role.empty() ? std::string("nobody")
                                                    : who.role),
                              403);
              }
              const auto status =
                  AskDaemon(cfg_.fd_socket, f::Cmd::kGetStatus);
              if (!status.ok) return Failed(status.error);
              const auto edits = ConntrackEdits(
                  status.body.value("conntrack", json()), BodyJson(req));
              if (!edits) return Failed(edits.error());
              std::vector<std::string> said;
              for (const auto& e : *edits) {
                const auto reply = AskDaemon(
                    cfg_.fd_socket, f::Cmd::kSetConntrack,
                    std::format("{}:{}", e.key, e.seconds), 5000,
                    Ask::kCommand);
                if (!reply.ok) {
                  // What was set before this one stays set, and is
                  // said: fd applies each at once.
                  return Failed(std::format(
                      "{}: {}{}", e.name, reply.error,
                      said.empty() ? std::string()
                                   : " (already set: " +
                                         JoinWords(said) + ")"));
                }
                said.push_back(std::format("{} {}s (was {}s)", e.name,
                                           e.seconds, e.was));
              }
              changes_.Record(who, "conntrack timeout", JoinWords(said));
              SampleOnce(events_);
              return Done("/traffic/connections");
            });
    // Forget tracked flows now: one, as its row names it, or every one
    // behind the typed word. fd does it at once (`clear conntrack`);
    // there is nothing to confirm afterwards and nothing to revert.
    CROW_ROUTE(app, "/traffic/conntrack/forget")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              const auto who = WhoOf(req);
              if (who.role != "admin") {
                return Failed("forgetting a tracked flow cuts a "
                              "connection and is an admin's to do; you "
                              "are signed in as " +
                                  (who.role.empty() ? std::string("nobody")
                                                    : who.role),
                              403);
              }
              const auto ask = ForgetRequest(BodyJson(req));
              if (!ask) return Failed(ask.error());
              const auto reply =
                  AskDaemon(cfg_.fd_socket, f::Cmd::kConntrackDelete,
                            ask->dump(), 5000, Ask::kCommand);
              if (!reply.ok) return Failed(reply.error);
              const auto gone = reply.body.value("deleted", 0);
              if (!ask->contains("all") && gone == 0) {
                return Failed(std::format(
                    "no tracked flow {}, in either direction: it ended "
                    "before it could be forgotten. Nothing was changed",
                    ForgetWords(*ask)));
              }
              changes_.Record(who, "conntrack forget",
                              std::format("{} ({} forgotten)",
                                          ForgetWords(*ask), gone));
              SampleOnce(events_);
              return Done("/traffic/connections");
            });
    CROW_ROUTE(app, "/traffic/connections/rows")
    ([eng, this](const crow::request& req) {
      return Fragment(*eng, req, "fw/connections_rows",
                      ConnectionsData(req));
    });
    CROW_ROUTE(app, "/traffic/nat")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/nat", NatData(req), "NAT", "traffic.nat",
                  "traffic", {"box", "traffic", "nat"});
    });
    CROW_ROUTE(app, "/traffic/nat/rows")
    ([eng, this](const crow::request& req) {
      return Fragment(*eng, req, "fw/nat_rows", NatData(req));
    });
    // Where these two lived before the console.
    CROW_ROUTE(app, "/conntrack")
    ([] { return Moved("/traffic/connections"); });
    CROW_ROUTE(app, "/nat")([] { return Moved("/traffic/nat"); });

    // -- Policy: the builder --
    //
    // Rows are the statements of the caller's candidate (or of the
    // policy as it is, when they have none). Every edit below writes
    // the candidate and nothing else; applying is the pipeline's.
    CROW_ROUTE(app, "/policy/rules")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Page(*eng, req, "fw/rules", RulesData(req), "Rules",
                  "policy.rules", "policy", {"box", "policy", "rules"},
                  {"/assets/cm6/codemirror.js", "/brand/fwl.js",
                   "/brand/fwl-code.js", "/brand/policy.js",
                   "/brand/tables.js"});
    });
    CROW_ROUTE(app, "/policy/rules/preview")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto rule = RuleFromForm(BodyJson(req));
              if (!rule) return Failed(rule.error());
              const auto fwl = RenderRule(*rule);
              if (!fwl) return Failed(fwl.error());
              return JsonReply({{"ok", true}, {"fwl", *fwl}});
            });
    // The sheet's FWL read back into its form, for the switch from FWL
    // to Form: the fields, or why the form cannot hold the text.
    CROW_ROUTE(app, "/policy/rules/parse")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto text = Field(BodyJson(req), "text");
              if (text.size() > 64 * 1024) {
                return Failed("that is more FWL than one rule");
              }
              const auto read = ReadForForm(text);
              // FWL the form cannot hold is an answer, not a bad
              // request: the sheet says it under its switch.
              if (!read) {
                return JsonReply({{"ok", false}, {"error", read.error()}});
              }
              return JsonReply({{"ok", true},
                                {"rule", FormFields(read->rule)},
                                {"comment", read->comment},
                                {"fwl", read->fwl},
                                {"exact", read->exact}});
            });
    CROW_ROUTE(app, "/policy/rules/edit")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              return EditRules(req);
            });

    // -- Policy: port forwards --
    //
    // The `dnat` and `redirect` pairs of the caller's candidate, by
    // the zone they arrive on. A forward is added, changed and removed
    // as `einheit-f set forward` and `no forward` do it, as one edit of
    // the policy candidate; applying is the pipeline's.
    CROW_ROUTE(app, "/policy/forwards")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Page(*eng, req, "fw/forwards", ForwardsData(req), "Forwards",
                  "policy.forwards", "policy",
                  {"box", "policy", "forwards"},
                  {"/brand/fwl.js", "/brand/forwards.js"});
    });
    CROW_ROUTE(app, "/policy/forwards/edit")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              return EditForwards(req);
            });

    // -- Policy: names (filtering by name, f-l7) --
    CROW_ROUTE(app, "/policy/names")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Page(*eng, req, "fw/names", NamesData(req), "Names",
                  "policy.names", "policy", {"box", "policy", "names"});
    });
    // On or off, at once and written to fd.yaml by fd, as `set l7`
    // does; an admin's, as that verb is.
    CROW_ROUTE(app, "/policy/names/set")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              const auto who = WhoOf(req);
              if (who.role != "admin") {
                return Failed("filtering by name is an admin's to turn on "
                              "or off; you are signed in as " +
                                  (who.role.empty() ? std::string("nobody")
                                                    : who.role),
                              403);
              }
              const auto body = BodyJson(req);
              if (!body.contains("enabled") || !body["enabled"].is_boolean()) {
                return Failed("expected {\"enabled\": true} or false");
              }
              const bool on = body["enabled"].get<bool>();
              const auto reply = AskDaemon(
                  cfg_.fd_socket, f::Cmd::kSetL7,
                  json{{"enabled", on}, {"who", who.user}}.dump(), 5000,
                  Ask::kCommand);
              if (!reply.ok) return Failed(reply.error);
              changes_.Record(who, "filtering by name",
                              on ? std::string("on") : std::string("off"));
              SampleOnce(events_);
              return Done();
            });

    // -- Policy: tables --
    CROW_ROUTE(app, "/policy/tables")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Page(*eng, req, "fw/tables", TablesData(req), "Tables",
                  "policy.tables", "policy", {"box", "policy", "tables"},
                  {"/brand/fwl.js", "/brand/policy.js", "/brand/tables.js"});
    });
    // A declaration is policy: an edit of the candidate.
    CROW_ROUTE(app, "/policy/tables/declare")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              return DeclareTable(req);
            });
    // What a typed or pasted list would be, line by line, in the words
    // the write itself would use. It changes nothing.
    CROW_ROUTE(app, "/policy/tables/check")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto body = BodyJson(req);
              const auto table = Field(body, "table");
              const auto row = LoadedTable(table, false);
              auto kind = row.is_object() ? row.value("kind", "")
                                          : std::string();
              if (kind.empty()) {
                for (const auto& d :
                     ReadTables(changes_.Text(WhoOf(req).user))) {
                  if (d.name == table) kind = d.kind;
                }
              }
              if (kind.empty()) {
                return Failed(std::format("there is no table {}", table));
              }
              auto parsed = ParseEntries(kind, Field(body, "text"));
              parsed["ok"] = true;
              parsed["kind"] = kind;
              return JsonReply(parsed);
            });
    // Entries are data on the running policy: fd writes them at once.
    CROW_ROUTE(app, "/policy/tables/entries")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              return WriteEntries(req);
            });

    // -- Policy: the editor --
    CROW_ROUTE(app, "/policy/editor")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Page(*eng, req, "fw/editor", EditorData(req), "Editor",
                  "policy.editor", "policy", {"box", "policy", "editor"},
                  {"/assets/cm6/codemirror.js", "/brand/fwl.js",
                   "/brand/fwl-code.js", "/brand/fwl-editor.js"});
    });
    CROW_ROUTE(app, "/policy/vocab.json")
    ([this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return JsonReply(Vocabulary(changes_.Text(WhoOf(req).user)));
    });
    // The compiler's verdict on what is in the editor now. It changes
    // nothing, so a viewer may ask too; it is a POST because a policy
    // does not fit in a URL.
    CROW_ROUTE(app, "/policy/editor/check")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto body = BodyJson(req);
              // A policy directory's files, as the editor has them.
              if (const auto it = body.find("files");
                  it != body.end() && it->is_object()) {
                ::f::policy::PolicyFiles files;
                for (const auto& [name, text] : it->items()) {
                  if (text.is_string()) {
                    files.push_back({name, text.get<std::string>()});
                  }
                }
                auto r = changes_.CheckFiles(files);
                r["ok"] = true;
                r["compiles"] = r.value("ran", false) &&
                                std::none_of(r["diagnostics"].begin(),
                                             r["diagnostics"].end(),
                                             [](const json& d) {
                                               return d.value("severity",
                                                              "") == "error";
                                             });
                return JsonReply(r);
              }
              auto r = changes_.CheckText(Field(body, "text"));
              r["ok"] = true;
              r["compiles"] = r.value("ran", false) &&
                              r["diagnostics"].empty();
              return JsonReply(r);
            });
    CROW_ROUTE(app, "/policy/editor/save")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              const auto body = BodyJson(req);
              if (body.contains("test_name")) {
                auto saved = changes_.SaveTest(
                    who, Field(body, "test_name"), Field(body, "text"));
                if (!saved) return Failed(saved.error());
              } else if (body.contains("file")) {
                // One file of a policy directory.
                const auto name = Field(body, "file");
                auto text = Field(body, "text");
                if (!text.empty() && text.back() != '\n') text.push_back('\n');
                auto saved = changes_.SaveFile(
                    who, name, text,
                    text.empty() ? "removed " + name : "edited " + name);
                if (!saved) return Failed(saved.error());
              } else {
                auto text = Field(body, "text");
                if (!text.empty() && text.back() != '\n') text.push_back('\n');
                auto saved =
                    changes_.Save(who, text, "edited in the editor");
                if (!saved) return Failed(saved.error());
              }
              return JsonReply(EditorSaved(who));
            });
    // A file of a policy directory made, renamed or taken away, with
    // main.fw's import lines in step: one edit of the candidate.
    CROW_ROUTE(app, "/policy/editor/file")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              if (!ConsoleAllows("/policy/rules/edit", CurrentFeatures())) {
                return Failed("the policy is not changed from this box", 403);
              }
              const auto who = WhoOf(req);
              const auto body = BodyJson(req);
              auto text = Field(body, "text");
              if (!text.empty() && text.back() != '\n') text.push_back('\n');
              const auto done =
                  changes_.FileOp(who, Field(body, "op"), Field(body, "file"),
                                  Field(body, "to"), text);
              if (!done) return Failed(done.error());
              return JsonReply(EditorSaved(who));
            });
    CROW_ROUTE(app, "/policy/editor/test")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              json out = {{"ok", true}};
              out["test"] = changes_.Test(WhoOf(req).user);
              return JsonReply(out);
            });

    // -- Policy: review, apply, confirm --
    // The review of a policy change is the Changes area's Pending now:
    // the policy's files and tests are groups beside the network's.
    CROW_ROUTE(app, "/policy/review")
    ([this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Moved("/changes/pending");
    });
    CROW_ROUTE(app, "/policy/apply")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              const auto ask = AskOf(BodyJson(req));
              // One change waits for its confirmation at a time: two
              // windows could not say which of them cut the session.
              if (SystemPending().is_object()) {
                return Failed("a network change is live and unconfirmed. "
                              "Confirm it or revert it first (Network, "
                              "Change)");
              }
              const auto applied =
                  changes_.Apply(who, ask, console_.Baseline());
              if (!applied) return Failed(applied.error());
              SampleOnce(events_);
              return Done("/policy/changes/" +
                          applied->value("id", std::string()));
            });
    CROW_ROUTE(app, "/policy/confirm")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto r = changes_.Confirm(WhoOf(req));
              if (!r) return Failed(r.error());
              // The next page is about the box as it is now.
              SampleOnce(events_);
              return Done("/policy/changes/" + r->value("id", std::string()));
            });
    CROW_ROUTE(app, "/policy/revert")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto r = changes_.Revert(WhoOf(req));
              if (!r) return Failed(r.error());
              // The next page is about the box as it is now.
              SampleOnce(events_);
              return Done("/policy/changes/" + r->value("id", std::string()));
            });
    CROW_ROUTE(app, "/policy/extend")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              int minutes = IntField(BodyJson(req), "minutes");
              if (minutes == 0) {
                minutes = changes_.Rules().rules.confirm_default;
              }
              const auto r = changes_.Extend(WhoOf(req), minutes);
              if (!r) return Failed(r.error());
              return Done();
            });
    // The policy as one file or as a directory: a change of the
    // candidate, applied and confirmed like any other.
    CROW_ROUTE(app, "/policy/split")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              if (!ConsoleAllows("/policy/rules/edit", CurrentFeatures())) {
                return Failed("the policy is not changed from this box", 403);
              }
              const auto r = changes_.Split(WhoOf(req));
              if (!r) return Failed(r.error());
              return Done("/policy/editor");
            });
    CROW_ROUTE(app, "/policy/join")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              if (!ConsoleAllows("/policy/rules/edit", CurrentFeatures())) {
                return Failed("the policy is not changed from this box", 403);
              }
              const auto r = changes_.Join(WhoOf(req));
              if (!r) return Failed(r.error());
              return Done("/policy/editor");
            });
    CROW_ROUTE(app, "/policy/discard")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto r = changes_.Discard(WhoOf(req));
              if (!r) return Failed(r.error());
              return Done("/policy/rules");
            });
    CROW_ROUTE(app, "/policy/rebase")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto r = changes_.Rebase(WhoOf(req));
              if (!r) return Failed(r.error());
              return Done();
            });
    // Policy, Changes was the change log and a page per change: both
    // are in the Changes area now (History, its Log, a change's page).
    CROW_ROUTE(app, "/policy/changes")
    ([this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Moved("/changes/history");
    });
    CROW_ROUTE(app, "/policy/changes/<string>")
    ([this](const crow::request& req, const std::string& id) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Moved("/changes/record/" + id);
    });

    // -- Changes: every change, whatever it touches, as one ---------------
    //
    // Pending is the caller's candidates (the policy's files and tests,
    // the parts of system.yaml) as groups to read one by one; Live is
    // the change that waits for its confirmation; History is every
    // change that ended. adapters/fw/changes_area.h.
    CROW_ROUTE(app, "/changes")
    ([this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Moved(area_->Live().is_object() ? "/changes/live"
                                             : "/changes/pending");
    });
    CROW_ROUTE(app, "/changes/pending")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return ChangesPage(*eng, req, "pending", Param(req, "g"));
    });
    CROW_ROUTE(app, "/changes/pending/<string>")
    ([eng, this](const crow::request& req, const std::string& g) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return ChangesPage(*eng, req, "pending", g);
    });
    CROW_ROUTE(app, "/changes/live")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return ChangesPage(*eng, req, "live", Param(req, "g"));
    });
    CROW_ROUTE(app, "/changes/live/<string>")
    ([eng, this](const crow::request& req, const std::string& g) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return ChangesPage(*eng, req, "live", g);
    });
    CROW_ROUTE(app, "/changes/history")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return ChangesPage(*eng, req, "history", Param(req, "c"));
    });
    CROW_ROUTE(app, "/changes/history/<string>")
    ([eng, this](const crow::request& req, const std::string& c) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return ChangesPage(*eng, req, "history", c);
    });
    // What the area's pages ask while they are open: whether the live
    // change is still the one they show, and how long it has.
    CROW_ROUTE(app, "/changes/state")
    ([this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      const auto live = area_->Live();
      return JsonReply(
          {{"ok", true},
           {"live", live.is_object() ? live.value("n", 0) : 0},
           {"user", live.is_object() ? live.value("user", "") : ""},
           {"policy_id",
            live.is_object() ? live.value("policy_id", "") : ""},
           {"system", live.is_object() && live.value("system", false)},
           {"left_s", live.is_object() ? live.value("left_s", int64_t{0})
                                       : int64_t{0}}});
    });
    // The change log, as Policy, Changes had it.
    CROW_ROUTE(app, "/changes/log")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      auto data = ChangesData(req);
      data["area"] = true;
      return Page(*eng, req, "fw/changes", std::move(data), "Change log",
                  "changes.history", "changes",
                  {"box", "changes", "log"});
    });
    // The history's remote and its push, as Settings, History had them.
    CROW_ROUTE(app, "/changes/remote")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Page(*eng, req, "fw/config_history", HistoryData(req),
                  "History remote", "changes.history", "changes",
                  {"box", "changes", "remote"});
    });
    // One policy change as the console recorded it, with what the box
    // measured since (the page Policy, Changes opened).
    CROW_ROUTE(app, "/changes/record/<string>")
    ([eng, this](const crow::request& req, const std::string& id) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      auto data = ChangeData(req, id);
      if (data.is_null()) {
        return ui::RenderError(*eng, req, 404, "not_found",
                               "There is no such change on record.");
      }
      if (Param(req, "part") == "live") {
        return Fragment(*eng, req, "fw/change_live", data);
      }
      return Page(*eng, req, "fw/change", data, "Change", "changes.history",
                  "changes", {"box", "changes", id},
                  {"/brand/fwl.js", "/brand/policy.js"});
    });
    CROW_ROUTE(app, "/changes/viewed")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto body = BodyJson(req);
              const auto r = area_->SetViewed(
                  WhoOf(req), Field(body, "group"), Field(body, "digest"),
                  Field(body, "on") != "false");
              if (!r) {
                return Failed(r.error(),
                              MayChange(WhoOf(req).role) ? 409 : 403);
              }
              return JsonReply({{"ok", true}, {"progress", *r}});
            });
    CROW_ROUTE(app, "/changes/discard")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (!MayChange(who.role)) {
                return Failed("your role may look and may not change "
                              "anything",
                              403);
              }
              const auto group = Field(BodyJson(req), "group");
              const auto r = area_->Discard(who, group);
              if (!r) return Failed(r.error());
              changes_.Record(who, "discarded",
                              group.empty() ? std::string("the candidates")
                                            : "the group " + group);
              return Done("/changes/pending");
            });
    CROW_ROUTE(app, "/changes/rebase")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              if (!MayChange(WhoOf(req).role)) {
                return Failed("your role may look and may not change "
                              "anything",
                              403);
              }
              const auto r = area_->Rebase(WhoOf(req));
              if (!r) return Failed(r.error());
              return Done("/changes/pending");
            });
    CROW_ROUTE(app, "/changes/apply")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (!MayChange(who.role)) {
                return Failed("your role may look and may not change "
                              "anything",
                              403);
              }
              const auto applied = area_->Apply(who, AskOf(BodyJson(req)));
              ForgetSystemPending();
              ForgetPendingCount(who.user);
              if (!applied) return Failed(applied.error());
              changes_.Record(
                  who, "change applied",
                  std::format("#{}: {}{}", applied->value("n", 0),
                              applied->value("comment", std::string()),
                              applied->value("system", false)
                                  ? std::string(" (policy and network)")
                                  : std::string()));
              SampleOnce(events_);
              return Done("/changes/live");
            });
    CROW_ROUTE(app, "/changes/confirm")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              if (!MayChange(WhoOf(req).role)) {
                return Failed("your role may look and may not change "
                              "anything",
                              403);
              }
              const auto who = WhoOf(req);
              const auto r = area_->Confirm(who);
              ForgetSystemPending();
              if (!r) return Failed(r.error());
              changes_.Record(who, "change confirmed",
                              std::format("#{}", r->value("n", 0)));
              SampleOnce(events_);
              return Done(std::format("/changes/history/{}",
                                      r->value("n", 0)));
            });
    CROW_ROUTE(app, "/changes/revert")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              if (!MayChange(WhoOf(req).role)) {
                return Failed("your role may look and may not change "
                              "anything",
                              403);
              }
              const auto who = WhoOf(req);
              const auto r = area_->Revert(who);
              ForgetSystemPending();
              if (!r) return Failed(r.error());
              changes_.Record(who, "change reverted",
                              std::format("#{}", r->value("n", 0)));
              SampleOnce(events_);
              return Done("/changes/pending");
            });
    CROW_ROUTE(app, "/changes/extend")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              if (!MayChange(WhoOf(req).role)) {
                return Failed("your role may look and may not change "
                              "anything",
                              403);
              }
              const auto who = WhoOf(req);
              const auto body = BodyJson(req);
              const auto rules = changes_.Rules().rules;
              const auto live = area_->Live();
              if (!live.is_object()) return Failed("no change is waiting");
              // +5, +15, or the longest window the rules allow, counted
              // from now.
              const auto left_min =
                  (live.value("left_s", int64_t{0}) + 59) / 60;
              int minutes = Field(body, "to") == "max"
                                ? rules.confirm_max
                                : static_cast<int>(left_min) +
                                      std::max(1, IntField(body, "minutes"));
              minutes = std::min(minutes, rules.confirm_max);
              const auto r = area_->Extend(who, minutes);
              if (!r) return Failed(r.error());
              return Done();
            });


    // -- An action that is immediate: lifting a ban --
    //
    // A table write is not a policy change: fd applies it at once and
    // there is nothing to confirm or revert. The page says so before
    // it asks, and it is on the record like everything else.
    CROW_ROUTE(app, "/traffic/forget")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (!MayChange(who.role)) {
                return Failed("your role may look and may not change "
                              "anything",
                              403);
              }
              const auto body = BodyJson(req);
              const auto table = Field(body, "table");
              const auto addr = Field(body, "addr");
              if (table.empty() || addr.empty()) {
                return Failed("which table, and which address?");
              }
              const auto reply = AskDaemon(
                  cfg_.fd_socket, f::Cmd::kTableForget,
                  json{{"table", table}, {"entries", {addr}}}.dump(), 5000,
                  Ask::kCommand);
              if (!reply.ok) return Failed(reply.error);
              changes_.Record(who, "table forget",
                              std::format("{} {}", table, addr));
              return Done();
            });

    // -- Settings: the box's change rules and what the System page
    //    showed. What is the user's own is My account; who may reach
    //    the box is Settings, Access (adapters/fw/account_page.h) --
    CROW_ROUTE(app, "/system")([] { return Moved("/settings"); });
    CROW_ROUTE(app, "/settings")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/settings", SettingsData(req), "Settings",
                  "system", "system", {"box", "settings"},
                  {"/brand/settings.js"});
    });
    // The pages that were part of Settings, for a bookmark or a hint
    // that still names them.
    CROW_ROUTE(app, "/settings/account")([] {
      return Moved(*MovedTo("/settings/account"));
    });
    CROW_ROUTE(app, "/settings/users")([] {
      return Moved(*MovedTo("/settings/users"));
    });

    // -- My account: the signed-in user's own, whatever their role --
    CROW_ROUTE(app, "/account")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/account", AccountData(req), "My account",
                  "account", "account", {"box", "my account"},
                  {"/brand/settings.js", "/brand/ssh.js"});
    });
    // A new password for one's own account: the current one checked
    // here against the accounts file, the new one hashed here and
    // handed to f-confd, which writes the file. Every session of the
    // account ends with it, this one included.
    CROW_ROUTE(app, "/account/password")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (req.method == crow::HTTPMethod::Get) {
                return Moved(*MovedTo("/account/password"));
              }
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (req.body.size() > 8 * 1024) {
                return Failed("that is not a password form", 413);
              }
              auto body = BodyJson(req);
              if (auto no = PasswordFormRefusal(body)) return Failed(*no);
              if (const auto wait = PasswordLocked(who.user); wait > 0) {
                return Failed(std::format("too many wrong passwords; try "
                                          "again in {} minute(s)",
                                          (wait + 59) / 60),
                              429);
              }
              const auto users = ui::auth::LoadUsersFile(cfg_.users_file);
              const auto* rec =
                  users ? ui::auth::FindUser(*users, who.user) : nullptr;
              auto current = Field(body, "current");
              const bool right =
                  rec != nullptr &&
                  ui::auth::VerifyPassword(rec->hash, current);
              ui::auth::Wipe(current);
              if (!right) {
                PasswordFailed(who.user);
                return Failed("that is not your current password", 403);
              }
              auto password = Field(body, "password");
              const auto hash = ui::auth::HashPassword(password);
              ui::auth::Wipe(password);
              body = json();
              if (!hash) return Failed(hash.error().message);
              const auto got =
                  confd_.Ask(who, "ui_password", {who.user, *hash}, "");
              if (!got.reached) {
                return Failed("f-confd, which keeps the accounts, is not "
                              "answering; nothing was changed",
                              503);
              }
              if (!got.ok) return Failed(got.error);
              changes_.Record(who, "password", "changed their own");
              // The next page is the login: this session has ended.
              return JsonReply({{"ok", true}, {"next", "/account"}});
            });
    // One of the user's own terminals, ended from My account.
    CROW_ROUTE(app, "/account/terminals/close")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (!MayChange(who.role) || !terminals_) {
                return Failed("the terminal is an operator's or an admin's",
                              403);
              }
              const auto id = Field(BodyJson(req), "id");
              if (!terminals_->Close(id, who.user, "ended from My account")) {
                return Failed("that is not a terminal of yours that is open",
                              404);
              }
              return JsonReply({{"ok", true}});
            });

    // -- Settings, Access: who may reach the box, and how --
    CROW_ROUTE(app, "/settings/access")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/access", AccessData(req), "Access",
                  "system.access", "system", {"box", "settings", "access"},
                  {"/brand/settings.js"});
    });
    // The console's accounts, an admin's: `{op: add|role|password|delete,
    // name, role, password, again}`, judged by ConsoleUserEditOf and done
    // by f-confd, as `set ui user` and `no ui user` are at the CLI.
    CROW_ROUTE(app, "/settings/access/users")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (req.method == crow::HTTPMethod::Get) {
                return Moved("/settings/access#console-users");
              }
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (who.role != "admin") {
                return Failed("the console's accounts are an admin's", 403);
              }
              if (req.body.size() > 8 * 1024) {
                return Failed("that is not an account form", 413);
              }
              const auto users = confd_.Ask(who, "ui_accounts", {}, "");
              if (!users.reached) {
                return Failed("f-confd, which keeps the accounts, is not "
                              "answering; nothing was changed",
                              503);
              }
              if (!users.ok) return Failed(users.error);
              auto edit = ConsoleUserEditOf(
                  BodyJson(req), who.user,
                  json::parse(users.data, nullptr, false));
              if (!edit) return Failed(edit.error());
              std::vector<std::string> args{edit->name};
              if (edit->verb == "ui_account_set") args.push_back(edit->role);
              if (!edit->password.empty()) {
                const auto hash = ui::auth::HashPassword(edit->password);
                ui::auth::Wipe(edit->password);
                if (!hash) return Failed(hash.error().message);
                args.push_back(*hash);
              } else if (edit->verb == "ui_account_set") {
                args.push_back("-");
              }
              const auto got = confd_.Ask(who, edit->verb, args, "");
              if (!got.reached) {
                return Failed("f-confd, which keeps the accounts, is not "
                              "answering; nothing was changed",
                              503);
              }
              if (!got.ok) return Failed(got.error);
              changes_.Record(
                  who, "console user",
                  edit->what == "role"
                      ? std::format("{} is {} now", edit->name, edit->role)
                  : edit->what == "created"
                      ? std::format("{} made, {}", edit->name, edit->role)
                      : std::format("{}: {}", edit->name, edit->what));
              return JsonReply(
                  {{"ok", true},
                   {"next", "/settings/access?users=" + Again() +
                                "#console-users"}});
            });
    // The console's own certificate, replaced by an admin's: the PEM
    // texts go to f-confd, which checks that they belong together and
    // writes them; this process may not write /etc/f. Then it ends,
    // and systemd starts it again with the new certificate: a server
    // reads its certificate once.
    CROW_ROUTE(app, "/settings/certificate")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (req.method == crow::HTTPMethod::Get) {
                return Moved(*MovedTo("/settings/certificate"));
              }
              const auto who = WhoOf(req);
              if (who.role != "admin") {
                return Failed("the console's certificate is an admin's "
                              "to replace",
                              403);
              }
              // Twice what a chain and a key may be, and the JSON
              // around them: nothing larger is even parsed.
              if (req.body.size() > 2 * 64 * 1024 + 4096) {
                return Failed("a certificate and key of that size are "
                              "not taken",
                              413);
              }
              const auto body = BodyJson(req);
              const auto cert = Field(body, "certificate");
              const auto key = Field(body, "key");
              if (cert.empty() || key.empty()) {
                return Failed("paste the certificate and its key, both "
                              "as PEM");
              }
              const auto got =
                  confd_.Ask(who, "ui_tls_install", {cert, key}, "");
              if (!got.reached) {
                return Failed("f-confd, which keeps the certificate, is "
                              "not answering; nothing was replaced",
                              503);
              }
              if (!got.ok) return Failed(got.error);
              const auto kv = ParseConfdReply(got.data);
              changes_.Record(
                  who, "console certificate",
                  "replaced, SHA-256 " +
                      kv.value("fingerprint", std::string("?")));
              if (cfg_.restart) {
                // After the answer has left.
                std::thread([restart = cfg_.restart] {
                  std::this_thread::sleep_for(std::chrono::seconds(1));
                  restart();
                }).detach();
              }
              return JsonReply(
                  {{"ok", true},
                   {"fingerprint", kv.value("fingerprint", std::string())},
                   {"restarting", static_cast<bool>(cfg_.restart)}});
            });
    // sshd's settings, an admin's: an edit of the system candidate,
    // applied from Network, Change with the confirm window like any
    // other (adapters/fw/ssh_page.h). The port must be one the policy
    // admits somewhere; this page never opens one.
    CROW_ROUTE(app, "/settings/ssh")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (req.method == crow::HTTPMethod::Get) {
                return Moved(*MovedTo("/settings/ssh"));
              }
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (who.role != "admin") {
                return Failed("SSH's settings are an admin's to change",
                              403);
              }
              const auto op = SshEditOf(BodyJson(req),
                                        system_.Text(who.user),
                                        changes_.Live());
              if (!op) return Failed(op.error());
              const auto edit = system_.Edit(who, *op);
              if (!edit) return Failed(edit.error());
              return Done("/changes/pending");
            });
    // One SSH key added or taken away: `{op: add|delete, who, keys |
    // fingerprint}`. f-confd keeps them and says what it did in its
    // log; an operator's are their own, an admin's anybody's.
    CROW_ROUTE(app, "/settings/ssh/keys")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (req.method == crow::HTTPMethod::Get) {
                return Moved(*MovedTo("/settings/ssh/keys"));
              }
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (who.role != "admin" && who.role != "operator") {
                return Failed("a viewer has no SSH access", 403);
              }
              // Twenty keys of 16 KiB and the JSON around them.
              if (req.body.size() > 400 * 1024) {
                return Failed("that is more than twenty keys", 413);
              }
              const auto body = BodyJson(req);
              const auto op = Field(body, "op");
              auto target = Field(body, "who");
              if (target.empty()) target = who.user;
              if (who.role != "admin" && target != who.user) {
                return Failed("an operator changes their own SSH keys", 403);
              }
              ConfdAnswer got;
              std::string said;
              if (op == "add") {
                const auto text = Field(body, "keys");
                if (::f::ssh::LooksPrivate(text)) {
                  return Failed(
                      "This is a private key: paste the public key "
                      "instead, the line in the .pub file. A private key "
                      "is never kept");
                }
                got = confd_.Ask(who, "ssh_key_add", {target, text}, "");
              } else if (op == "delete") {
                got = confd_.Ask(who, "ssh_key_delete",
                                 {target, Field(body, "fingerprint")}, "");
              } else {
                return Failed("add a key, or remove one?");
              }
              if (!got.reached) {
                return Failed("f-confd, which keeps the SSH keys, is not "
                              "answering; nothing was changed",
                              503);
              }
              if (!got.ok) return Failed(got.error);
              const auto j = json::parse(got.data, nullptr, false);
              if (j.is_object() && op == "add") {
                for (const auto& k : j.value("added", json::array())) {
                  said += (said.empty() ? "" : ", ") +
                          k.value("fingerprint", std::string());
                }
                changes_.Record(who, "ssh key",
                                std::format("{} added for {}",
                                            said.empty() ? "nothing" : said,
                                            target));
              } else if (j.is_object()) {
                changes_.Record(
                    who, "ssh key",
                    std::format("{} removed from {}",
                                j.value("removed", json::object())
                                    .value("fingerprint", std::string()),
                                target));
              }
              // One's own keys are on My account; somebody else's, and
              // root's, under Settings, Access, where an admin took them
              // away or added them.
              const bool own = Field(body, "who").empty();
              json reply = {
                  {"ok", true},
                  {"next", own ? "/account?ssh=" + Again() + "#my-ssh"
                               : "/settings/access?ssh=" + Again() +
                                     (target == "root" ? "#ssh-root"
                                                       : "#ssh-everyone")}};
              if (j.is_object() && j.contains("sync_error")) {
                reply["warning"] = j["sync_error"];
              }
              return JsonReply(reply);
            });
    // One preference of whoever is signed in: `{key: value}`. Every
    // role may; it is their own.
    CROW_ROUTE(app, "/settings/prefs")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (req.method == crow::HTTPMethod::Get) {
                return Moved(*MovedTo("/settings/prefs"));
              }
              const auto who = WhoOf(req);
              const auto body = BodyJson(req);
              if (body.empty()) return Failed("no preference was named");
              const auto starts =
                  StartPagesOf(ShellMeta(who.user, who.role));
              json now;
              for (const auto& [key, value] : body.items()) {
                const auto word =
                    value.is_boolean()
                        ? std::string(value.get<bool>() ? "on" : "off")
                        : Field(body, key.c_str());
                const auto set = prefs_.Set(who.user, key, word, starts);
                if (!set) return Failed(set.error());
                now = PrefsToJson(*set);
              }
              return JsonReply({{"ok", true}, {"prefs", now}});
            });
    // One change rule of the box: `{key, value}`. An admin's, and fd
    // writes the file, as for `einheit-f set change-rule`.
    CROW_ROUTE(app, "/settings/rules")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              const auto who = WhoOf(req);
              if (who.role != "admin") {
                return Failed("the box's change rules are an admin's to "
                              "set; you are signed in as " +
                                  (who.role.empty() ? std::string("nobody")
                                                    : who.role),
                              403);
              }
              const auto body = BodyJson(req);
              const auto key = Field(body, "key");
              const auto value = Field(body, "value");
              if (!RuleShown(key)) {
                return Failed("there is no such change rule on this box",
                              404);
              }
              const auto reply = AskDaemon(
                  cfg_.fd_socket, f::Cmd::kChangeRules,
                  json{{"key", key}, {"value", value}, {"who", who.user}}
                      .dump(),
                  5000, Ask::kCommand);
              if (!reply.ok) {
                return Failed(reply.error.empty()
                                  ? std::string("fd did not set the rule")
                                  : reply.error);
              }
              const auto changed =
                  reply.body.value("changed", json::object());
              changes_.Record(
                  who, "change rule",
                  std::format("{}: {} (was {})", key,
                              changed.value("to", value),
                              changed.value("from", std::string())));
              return JsonReply(
                  {{"ok", true},
                   {"value", reply.body.value("rules", json::object())
                                 .value(key, value)}});
            });

    // -- Network: interfaces --
    //
    // What the kernel has, what system.yaml says of it, and where the
    // policy filters it. Two documents are edited from here, each
    // through its own candidate and its own confirmed apply: the zone
    // a port is filtered in is policy (changes_), its address, its
    // service zone and its VLANs are the system configuration
    // (system_, applied by f-confd).
    CROW_ROUTE(app, "/network/interfaces")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/interfaces", InterfacesData(req, ""),
                  "Interfaces", "network.interfaces", "network",
                  {"box", "network", "interfaces"}, {"/brand/network.js"});
    });
    CROW_ROUTE(app, "/network/interfaces/detail")
    ([eng, this](const crow::request& req) {
      return Fragment(*eng, req, "fw/interface_detail",
                      InterfacesData(req, Param(req, "id")));
    });
    CROW_ROUTE(app, "/interfaces")
    ([] { return Moved("/network/interfaces"); });
    CROW_ROUTE(app, "/network/zone")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              return EditZones(req);
            });
    CROW_ROUTE(app, "/network/edit")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              auto body = BodyJson(req);
              // A TLS collector's CA goes to f-confd first, which keeps
              // it under /etc/f/logging and says where; the candidate
              // names that file.
              if (Field(body, "op") == "log_remote" &&
                  !Field(body, "ca_pem").empty()) {
                if (!MayChange(who.role)) {
                  return Failed("your role may look and may not change "
                                "anything",
                                403);
                }
                const auto got = confd_.Ask(
                    who, "log_ca", {Field(body, "host"),
                                    Field(body, "ca_pem")}, "");
                if (!got.reached) {
                  return Failed("f-confd, which keeps the CA, is not "
                                "answering; nothing was changed",
                                503);
                }
                if (!got.ok) return Failed(got.error);
                body["ca"] = ParseConfdReply(got.data).value(
                    "path", std::string());
                body.erase("ca_pem");
              }
              const auto edit = system_.Edit(who, body);
              if (!edit) return Failed(edit.error());
              // An edit made on a service's page comes back to it.
              const auto op = Field(body, "op");
              if (op.starts_with("dhcp") || op.starts_with("reservation")) {
                return Done("/network/dhcp");
              }
              if (op.starts_with("dns")) return Done("/network/dns");
              if (op.starts_with("ntp")) return Done("/network/ntp");
              if (op.starts_with("route")) return Done("/network/routes");
              if (op.starts_with("log_remote")) {
                return Done("/network/logging");
              }
              if (op == "metrics" || op == "retention") {
                return Done("/settings/monitoring");
              }
              return Done(edit->ifaces.empty()
                              ? std::string("/network/interfaces")
                              : "/network/interfaces?iface=" +
                                    edit->ifaces.front());
            });
    // -- Network: DHCP --
    //
    // The servers system.yaml binds to zones, the addresses it
    // reserves and who holds a lease now. Every change here is an
    // edit of the system candidate (POST /network/edit), applied by
    // f-confd from Network, Change like an address is. The leases are
    // read from dnsmasq's file and never written.
    CROW_ROUTE(app, "/network/dhcp")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Page(*eng, req, "fw/dhcp", DhcpData(req, true), "DHCP",
                  "network.dhcp", "network", {"box", "network", "dhcp"},
                  {"/brand/dhcp.js"});
    });
    // -- Traffic: Leases --
    //
    // Who holds an address from this box's DHCP server, live: the lease
    // file read as on DHCP, with the neighbour table, the IEEE's list of
    // makers and the console's own lease history. An open page is told
    // a lease changed over /traffic/leases/events (StartLeases) and
    // fetches its rows again; it also fetches them every few seconds.
    CROW_ROUTE(app, "/traffic/leases")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      auto data = LeasesData(req);
      json zones = json::array();
      for (const auto& z : data["zones"]) {
        zones.push_back({{"value", z}, {"label", z}});
      }
      data["zones_json"] = zones.dump();
      data["history"] = LeaseEventsView(*lease_history_, 40, NowS());
      return Page(*eng, req, "fw/leases", std::move(data), "Leases",
                  "traffic.leases", "traffic", {"box", "traffic", "leases"},
                  {"/brand/tail.js", "/brand/leases.js"});
    });
    CROW_ROUTE(app, "/traffic/leases/rows")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Fragment(*eng, req, "fw/leases_rows", LeasesData(req));
    });
    CROW_ROUTE(app, "/traffic/leases/history")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Fragment(*eng, req, "fw/lease_events",
                      {{"history", LeaseEventsView(*lease_history_, 40,
                                                   NowS())}});
    });
    CROW_ROUTE(app, "/traffic/leases/inspect")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      const auto who = WhoOf(req);
      auto in = LeasesInputOf(req, who);
      auto data = LeaseDeviceView(in, Param(req, "id"));
      return Fragment(*eng, req, "fw/lease_inspect", std::move(data));
    });
    // -- Network: DNS, NTP, Routes, Logging --
    //
    // A page each, modelled on DHCP: what system.yaml says of the
    // service in the caller's candidate, changed through POST
    // /network/edit and applied by f-confd from Network, Change. What
    // the box itself reports beside it (the clock, the kernel's
    // routes) is read and never written.
    CROW_ROUTE(app, "/network/dns")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      const auto who = WhoOf(req);
      auto data = DnsPageView(system_.Text(who.user), system_.LiveText());
      SystemPageCommon(who, &data);
      return Page(*eng, req, "fw/dns", std::move(data), "DNS",
                  "network.dns", "network", {"box", "network", "dns"},
                  {"/brand/services.js"});
    });
    CROW_ROUTE(app, "/network/ntp")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Page(*eng, req, "fw/ntp", NtpData(req), "NTP", "network.ntp",
                  "network", {"box", "network", "ntp"},
                  {"/brand/services.js"});
    });
    CROW_ROUTE(app, "/network/ntp/clock")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Fragment(*eng, req, "fw/ntp_clock", NtpData(req));
    });
    CROW_ROUTE(app, "/network/routes")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Page(*eng, req, "fw/routes", RoutesData(req), "Routes",
                  "network.routes", "network",
                  {"box", "network", "routes"}, {"/brand/services.js"});
    });
    CROW_ROUTE(app, "/network/routes/kernel")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Fragment(*eng, req, "fw/routes_kernel", RoutesData(req));
    });
    CROW_ROUTE(app, "/network/logging")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      const auto who = WhoOf(req);
      auto data =
          LoggingPageView(system_.Text(who.user), system_.LiveText());
      SystemPageCommon(who, &data);
      return Page(*eng, req, "fw/logging", std::move(data), "Logging",
                  "network.logging", "network",
                  {"box", "network", "logging"}, {"/brand/services.js"});
    });
    // One line into this box's own log, with a token to look for at
    // the collector. The line takes the path every log line takes
    // (syslog, and from there whatever the applied configuration
    // forwards): the test is of that path, and the console opens no
    // connection to the collector itself. An operator's or an admin's,
    // and at most one every few seconds for the box.
    CROW_ROUTE(app, "/network/logging/test")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (!MayChange(who.role)) {
                return Failed("your role may look and may not change "
                              "anything",
                              403);
              }
              const auto live = ::f::sysconfig::ParseSystemConfigString(
                  system_.LiveText());
              if (!live || live->log_targets.empty()) {
                return Failed("the configuration that is applied copies "
                              "the log nowhere, so a test line would go "
                              "nowhere: apply a collector first");
              }
              {
                std::lock_guard<std::mutex> lk(log_test_mu_);
                const auto now = std::chrono::steady_clock::now();
                if (now < log_test_next_) {
                  return Failed("a test line was written a moment ago: "
                                "wait a few seconds before the next",
                                429);
                }
                log_test_next_ = now + std::chrono::seconds(5);
              }
              const auto token =
                  std::format("{:08x}", static_cast<uint32_t>(MonoNs()));
              const auto line = LogTestLine(token, who.user);
              WriteBoxLog(line);
              changes_.Record(who, "log test", line);
              std::string to;
              for (const auto& t : live->log_targets) {
                to += std::format("{}{}:{} ({})", to.empty() ? "" : ", ",
                                  t.host, t.port, t.protocol);
              }
              return JsonReply(
                  {{"ok", true}, {"line", line}, {"token", token},
                   {"to", to}, {"at", TimeOfDay(NowS())}});
            });

    // -- Network: Diagnostics --
    //
    // ping, traceroute and a DNS lookup run from the box, and its
    // neighbour table. A run is an argument vector decided from the
    // form (adapters/fw/diagnostics.h): no shell, a target that is an
    // address or a host name, every number capped, a deadline, one run
    // at a time and a pause between a user's runs. The programs run as
    // the console's own user, with no privilege of their own. An
    // operator's or an admin's; a viewer reads the neighbour table.
    CROW_ROUTE(app, "/network/diagnostics")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/diagnostics", DiagnosticsData(req),
                  "Diagnostics", "network.diagnostics", "network",
                  {"box", "network", "diagnostics"},
                  {"/brand/tail.js", "/brand/toolstream.js",
                   "/brand/diagnostics.js"});
    });
    CROW_ROUTE(app, "/network/diagnostics/neighbours")
    ([eng, this](const crow::request& req) {
      return Fragment(*eng, req, "fw/diagnostics_neighbours",
                      DiagnosticsData(req));
    });
    // A run is started over the page's socket or with a POST, and
    // what it prints reaches the page over the socket as it comes
    // (StartTools). Both are an operator's or an admin's, and both
    // carry the session's CSRF token.
    CROW_ROUTE(app, "/network/diagnostics/run")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              const auto got = StartTool(WhoOf(req), BodyJson(req));
              if (!got.value("ok", false)) {
                return Failed(got.value("error", std::string()),
                              got.value("status", 400));
              }
              return JsonReply(got);
            });
    CROW_ROUTE(app, "/network/diagnostics/stop")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              const auto who = WhoOf(req);
              if (!MayChange(who.role)) {
                return Failed("your role may look and may not run "
                              "anything",
                              403);
              }
              const auto id = Field(BodyJson(req), "id");
              const bool stopped = tools_->Stop(id, who.user);
              if (stopped) changes_.Record(who, "diagnostic stopped", id);
              return JsonReply({{"ok", true}, {"stopped", stopped}});
            });
    // A run as one document, for a page without its socket, and the
    // caller's own runs, going and kept.
    CROW_ROUTE(app, "/network/diagnostics/runs")
    ([this](const crow::request& req) {
      const auto who = WhoOf(req);
      if (!MayChange(who.role)) {
        return Failed("your role may look and may not run anything", 403);
      }
      const auto id = Param(req, "id");
      if (id.empty()) {
        return JsonReply({{"ok", true}, {"runs", tools_->History(who.user)}});
      }
      const auto from = Param(req, "from");
      const std::uint64_t at =
          from.empty() || from.size() > 9 ||
                  from.find_first_not_of("0123456789") != std::string::npos
              ? 1
              : std::stoull(from);
      return JsonReply(tools_->Snapshot(id, who.user, at));
    });

    // -- Settings: Updates --
    //
    // The box's own update (deploy/f_update.py) through f-confd's
    // `update` verb. Everybody reads it; an admin asks for anything.
    // The page's moving part is asked for again by updates.js while an
    // update is in hand, through the restart it makes of this process.
    CROW_ROUTE(app, "/settings/updates")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      auto data = UpdatesData(req);
      if (Param(req, "part") == "live") {
        return Fragment(*eng, req, "fw/updates_live", data);
      }
      return Page(*eng, req, "fw/updates", data, "Updates",
                  "system.updates", "system", {"box", "settings", "updates"},
                  {"/brand/updates.js"});
    });
    CROW_ROUTE(app, "/settings/updates/<string>")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req, const std::string& verb) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (who.role != "admin") {
                return Failed("an update is an admin's to ask for", 403);
              }
              static const std::set<std::string> kVerbs = {
                  "check", "download", "apply", "confirm", "rollback",
                  "channel"};
              if (!kVerbs.contains(verb)) {
                return Failed("there is no such update verb", 404);
              }
              const auto body = BodyJson(req);
              std::vector<std::string> args{verb};
              std::map<std::string, std::string> flags;
              if (verb == "channel") {
                args.push_back(Field(body, "channel"));
              } else if (verb == "download" || verb == "apply") {
                if (const auto v = Field(body, "version"); !v.empty()) {
                  args.push_back(v);
                }
              }
              if (verb == "apply") {
                if (const auto w = Field(body, "window"); !w.empty()) {
                  flags["window"] = w;
                }
              }
              const auto got = confd_.Ask(who, "update", args, "", flags);
              if (!got.reached) {
                return Failed("f-confd, which runs the update, is not "
                              "answering; nothing was asked for",
                              503);
              }
              if (!got.ok) return Failed(got.error);
              changes_.Record(who, "update " + verb,
                              args.size() > 1 ? args[1] : std::string());
              return JsonReply({{"ok", true}});
            });

    // -- Settings: Backup --
    //
    // The box's configuration as the one document `einheit-f save
    // config` writes, and a backup put back: read, joined to this
    // box's ports, and then put into the caller's candidates of the
    // system configuration and of the policy. Nothing is applied from
    // here: each candidate goes through its own review and its own
    // confirm window.
#ifdef F_UI_DEV_GALLERY
    // Every typed field of the framework in every state: a page of a
    // development build, routed nowhere in a release.
    CROW_ROUTE(app, "/dev/widgets")
    ([eng](const crow::request& req) {
      return Page(*eng, req, "partials/widget_gallery",
                  ui::widgets::GalleryData(), "Widgets", "system.widgets",
                  "system", {"box", "dev", "widgets"});
    });
#endif
    // -- Settings: Monitoring --
    //
    // The box's Prometheus endpoint (f-metrics): `metrics:` of the
    // system configuration, edited through the system candidate like
    // every other part of it (POST /network/edit, op `metrics`), where
    // it listens by the console's own rule, its account (an admin's,
    // through f-confd, hashed here) and a sample of what it serves.
    CROW_ROUTE(app, "/settings/monitoring")
    ([eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Page(*eng, req, "fw/monitoring", MonitoringData(req),
                  "Monitoring", "system.monitoring", "system",
                  {"box", "settings", "monitoring"},
                  {"/brand/services.js", "/brand/monitoring.js"});
    });
    CROW_ROUTE(app, "/settings/monitoring/password")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (who.role != "admin") {
                return Failed("the metrics account is an admin's to set",
                              403);
              }
              if (req.body.size() > 4096) return Failed("too long", 413);
              const auto body = BodyJson(req);
              const auto user = Field(body, "user");
              auto password = Field(body, "password");
              std::vector<std::string> args;
              if (!user.empty()) {
                auto hash = HashMetricsPassword(password);
                std::fill(password.begin(), password.end(), '\0');
                if (!hash) return Failed(hash.error());
                args = {user, *hash};
              }
              const auto got = confd_.Ask(who, "metrics_password", args, "");
              if (!got.reached) {
                return Failed("f-confd, which keeps the metrics account, "
                              "is not answering; nothing was changed",
                              503);
              }
              if (!got.ok) return Failed(got.error);
              changes_.Record(who, "metrics account",
                              user.empty() ? std::string("removed")
                                           : "set for " + user);
              return JsonReply({{"ok", true}, {"user", user}});
            });
    // What f-metrics serves now: one scrape, run as this console's
    // user (which may ask fd and f-confd), the first lines of it.
    CROW_ROUTE(app, "/settings/monitoring/sample")
    ([this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      {
        std::lock_guard<std::mutex> lk(log_test_mu_);
        const auto now = std::chrono::steady_clock::now();
        if (now < sample_next_) {
          return Failed("a sample was taken a moment ago", 429);
        }
        sample_next_ = now + std::chrono::seconds(3);
      }
      const auto got = RunTool({"f-metrics", "--once"});
      std::string text;
      size_t lines = 0;
      for (size_t at = 0; at < got.out.size() && lines < 80;) {
        auto end = got.out.find('\n', at);
        if (end == std::string::npos) end = got.out.size();
        const auto line = got.out.substr(at, end - at);
        at = end + 1;
        if (line.starts_with("# HELP")) continue;
        text += line + "\n";
        ++lines;
      }
      return JsonReply({{"ok", got.rc == 0},
                        {"text", text},
                        {"error", got.rc == 0 ? std::string()
                                              : got.out.substr(0, 400)}});
    });
    CROW_ROUTE(app, "/settings/backup")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/backup", BackupData(req), "Backup",
                  "system.backup", "system", {"box", "settings", "backup"},
                  {"/brand/backup.js"});
    });
    CROW_ROUTE(app, "/settings/backup/download")
    ([this](const crow::request& req) {
      const auto who = WhoOf(req);
      if (!MayChange(who.role)) {
        return Failed("a backup holds the whole configuration of the "
                      "box: an operator or an admin takes one",
                      403);
      }
      ::f::sysconfig::Backup b;
      b.format = 1;
      b.system_yaml = system_.LiveText();
      if (b.system_yaml.empty()) {
        return Failed("the system configuration is empty or cannot be "
                      "read: there is nothing to back up",
                      500);
      }
      b.rules_fw = changes_.Live();
      // A policy directory comes back as its files.
      if (::f::policy::IsPolicyDir(changes_.Source())) {
        for (const auto& f : changes_.LiveFiles()) {
          b.policy_files.emplace_back(f.name, f.text);
        }
      }
      // fd's own configuration, from the path fd says it keeps it at.
      const auto status = AskDaemon(cfg_.fd_socket, f::Cmd::kGetStatus);
      if (status.ok) {
        const auto path =
            status.body.value("log_level_persisted_to", std::string());
        if (!path.empty()) b.fd_yaml = ReadWhole(path);
      }
      b.source_version = ::f::kVersion;
      b.source_git_sha = ::f::kGitSha;
      const auto now = NowS();
      {
        const auto t = static_cast<std::time_t>(now);
        std::tm tm{};
        gmtime_r(&t, &tm);
        char buf[32] = {};
        std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S.000Z", &tm);
        b.taken_at = buf;
      }
      // The name the box answers to: the one the configuration gives
      // it, or the one the image did where the model manages none. A
      // backup that says where it came from is not restored blind.
      std::string hostname = Hostname();
      if (const auto parsed =
              ::f::sysconfig::ParseSystemConfigString(b.system_yaml)) {
        if (!parsed->hostname.empty()) hostname = parsed->hostname;
      }
      b.source_hostname = hostname;
      changes_.Record(who, "backup taken",
                      std::format("{}{}{}", BackupFileName(hostname, now),
                                  b.rules_fw.empty() ? ", no policy" : "",
                                  b.fd_yaml.empty()
                                      ? ", no daemon configuration"
                                      : ""));
      crow::response r{200, ::f::sysconfig::RenderBackup(b)};
      r.set_header("Content-Type", "application/yaml; charset=utf-8");
      r.set_header("Content-Disposition",
                   "attachment; filename=\"" +
                       BackupFileName(hostname, now) + "\"");
      r.set_header("Cache-Control", "no-store");
      r.set_header("X-Content-Type-Options", "nosniff");
      return r;
    });
    // What a backup would mean on this box: `{"document": "<text>"}`.
    // Nothing is written.
    CROW_ROUTE(app, "/settings/backup/check")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              auto plan = UploadedBackup(req);
              if (!plan) return std::move(plan.error());
              return JsonReply(
                  {{"ok", true}, {"plan", RestorePlanView(*plan)}});
            });
    // The same backup into the caller's candidates, when it fits this
    // box. Never further: applying is each candidate's review.
    CROW_ROUTE(app, "/settings/backup/restore")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              auto plan = UploadedBackup(req);
              if (!plan) return std::move(plan.error());
              return StageRestore(WhoOf(req), *plan);
            });

    // -- Settings: History --
    //
    // The configuration's history in git (deploy/f_history.py) through
    // f-confd's `history` verb. Commits are the box's, written when a
    // change is confirmed; here they are read, a commit is restored into
    // the caller's candidates, and an admin sets the remote and pushes.
    // The history is the Changes area's; its remote is a page there.
    CROW_ROUTE(app, "/settings/history")
    ([this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Moved("/changes/history");
    });
    CROW_ROUTE(app, "/settings/history/<string>")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)(
            [eng, this](const crow::request& req, const std::string& what) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              if (req.method == crow::HTTPMethod::Get) {
                // A commit is read in the Changes area's History.
                if (Param(req, "classic") != "1") {
                  return Moved("/changes/history/" + what);
                }
                const auto got = confd_.Ask(who, "history", {"show", what},
                                            "");
                if (!got.reached) {
                  return Failed("f-confd is not answering", 503);
                }
                if (!got.ok) {
                  return ui::RenderError(*eng, req, 404, "not_found",
                                         got.error);
                }
                const auto show = json::parse(got.data, nullptr, false);
                json data = {{"commit", ConfigCommitView(show, who.role)},
                             {"role", who.role}};
                return Page(*eng, req, "fw/config_commit", data, "Commit",
                            "system.history", "system",
                            {"box", "settings", "history"});
              }
              if (who.role != "admin") {
                return Failed("the history's remote and a push are an "
                              "admin's",
                              403);
              }
              std::vector<std::string> args;
              std::map<std::string, std::string> flags;
              if (what == "remote") {
                const auto body = BodyJson(req);
                args = {"remote", Field(body, "url")};
                if (const auto b = Field(body, "branch"); !b.empty()) {
                  flags["branch"] = b;
                }
              } else if (what == "remote-clear") {
                args = {"remote-clear"};
              } else if (what == "push") {
                args = {"push"};
              } else {
                return Failed("there is no such thing to do with the history",
                              404);
              }
              const auto got = confd_.Ask(who, "history", args, "", flags);
              if (!got.reached) return Failed("f-confd is not answering", 503);
              if (!got.ok) return Failed(got.error);
              changes_.Record(who, "history " + what,
                              args.size() > 1 ? args[1] : std::string());
              return JsonReply({{"ok", true}});
            });
    CROW_ROUTE(app, "/settings/history/<string>/<string>")
        .methods(crow::HTTPMethod::Post)([this](const crow::request& req,
                                                const std::string& rev,
                                                const std::string& what) {
          if (auto no = Refused(*eng_, req)) return std::move(*no);
          const auto who = WhoOf(req);
          if (who.role != "admin") {
            return Failed("restoring a version replaces the whole "
                          "configuration and is an admin's to do",
                          403);
          }
          if (what != "restore" && what != "check") {
            return Failed("there is no such thing to do with a commit", 404);
          }
          const auto got = confd_.Ask(who, "history", {"get", rev}, "");
          if (!got.reached) return Failed("f-confd is not answering", 503);
          if (!got.ok) return Failed(got.error, 404);
          const auto j = json::parse(got.data, nullptr, false);
          if (!j.is_object() || j.value("system_yaml", "").empty()) {
            return Failed("that commit holds no system configuration");
          }
          // The version as a backup document, so it is checked against
          // this box and staged exactly as a backup is.
          ::f::sysconfig::Backup b;
          b.format = 1;
          b.system_yaml = j.value("system_yaml", std::string());
          b.rules_fw = j.value("rules_fw", std::string());
          // A policy directory's commit is its files, assembled for the
          // text, and staged as files where the box has a directory.
          if (const auto it = j.find("policy_files");
              it != j.end() && it->is_array() && !it->empty()) {
            ::f::policy::PolicyFiles files;
            for (const auto& f : *it) {
              files.push_back({f.value("name", std::string()),
                               f.value("text", std::string())});
              b.policy_files.emplace_back(files.back().name,
                                          files.back().text);
            }
            b.rules_fw = ::f::policy::PolicyText(files);
          }
          b.fd_yaml = j.value("fd_yaml", std::string());
          b.taken_at = std::format(
              "{:%Y-%m-%dT%H:%M:%SZ}",
              std::chrono::sys_seconds(std::chrono::seconds(
                  j.value("at_s", std::int64_t{0}))));
          b.source_hostname = "commit " + rev.substr(0, 10);
          auto plan = ReadBackupUpload(::f::sysconfig::RenderBackup(b),
                                       ::f::sysconfig::ObservePorts());
          if (!plan) return Failed(plan.error());
          if (what == "check") {
            return JsonReply({{"ok", true}, {"plan", RestorePlanView(*plan)}});
          }
          changes_.Record(who, "history restored", rev.substr(0, 10));
          return StageRestore(who, *plan, "");
        });

    // -- Settings, Backup: the backups the box keeps by itself --
    //
    // f-backup (deploy/f_backup.py) through f-confd's `backup` verb:
    // the files are root's and this process never opens them. Taking
    // one and downloading one are an operator's or an admin's, like the
    // download above; the schedule, a restore and a delete an admin's.
    CROW_ROUTE(app, "/settings/backup/now")
        .methods(crow::HTTPMethod::Post)([this](const crow::request& req) {
          if (auto no = Refused(*eng_, req)) return std::move(*no);
          const auto who = WhoOf(req);
          if (!MayChange(who.role)) {
            return Failed("a backup is taken by an operator or an admin",
                          403);
          }
          const auto got = confd_.Ask(who, "backup", {"now"}, "");
          if (!got.reached) {
            return Failed("f-confd, which keeps the backups, is not "
                          "answering",
                          503);
          }
          if (!got.ok) return Failed(got.error);
          const auto j = json::parse(got.data, nullptr, false);
          const auto id =
              j.is_object() ? j.value("id", std::string()) : std::string();
          changes_.Record(who, "backup stored", id);
          return JsonReply({{"ok", true}, {"id", id}});
        });
    CROW_ROUTE(app, "/settings/backup/schedule")
        .methods(crow::HTTPMethod::Post)([this](const crow::request& req) {
          if (auto no = Refused(*eng_, req)) return std::move(*no);
          const auto who = WhoOf(req);
          if (who.role != "admin") {
            return Failed("the backup schedule is an admin's to set", 403);
          }
          const auto body = BodyJson(req);
          const auto mode = Field(body, "mode");
          std::map<std::string, std::string> when;
          if (const auto at = Field(body, "at"); !at.empty()) when["at"] = at;
          if (const auto day = Field(body, "day"); !day.empty()) {
            when["day"] = day;
          }
          std::map<std::string, std::string> keep;
          for (const auto* k : {"last", "days"}) {
            const auto v = Field(body, (std::string("keep_") + k).c_str());
            if (!v.empty()) keep[k] = v;
          }
          // The retention first: a schedule is in force once it is
          // written, and its first backup is pruned by these numbers.
          if (!keep.empty()) {
            const auto got = confd_.Ask(who, "backup", {"keep"}, "", keep);
            if (!got.reached) {
              return Failed("f-confd is not answering; nothing was changed",
                            503);
            }
            if (!got.ok) return Failed(got.error);
          }
          const auto got =
              confd_.Ask(who, "backup", {"schedule", mode}, "", when);
          if (!got.reached) {
            return Failed("f-confd is not answering; the schedule was not "
                          "changed",
                          503);
          }
          if (!got.ok) return Failed(got.error);
          const auto j = json::parse(got.data, nullptr, false);
          changes_.Record(
              who, "backup schedule",
              j.is_object() ? j.value("message", mode) : mode);
          return JsonReply(
              {{"ok", true},
               {"warning", j.is_object() ? j.value("warning", std::string())
                                         : std::string()}});
        });
    CROW_ROUTE(app, "/settings/backup/stored/<string>/<string>")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)(
            [this](const crow::request& req, const std::string& id,
                   const std::string& what) {
              return StoredBackup(req, id, what);
            });

    // The review of a network change is the Changes area's Pending.
    CROW_ROUTE(app, "/network/review")
    ([this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      return Moved(SystemPending().is_object() ? "/changes/live"
                                               : "/changes/pending");
    });
    CROW_ROUTE(app, "/network/apply")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              const auto ask = AskOf(BodyJson(req));
              const auto doc = changes_.Rules();
              const int minutes = ask.minutes == 0
                                      ? doc.rules.confirm_default
                                      : ask.minutes;
              // The box's change rules, before anything is written:
              // f-confd applies what it is handed.
              ::f::sysconfig::ChangeFacts facts;
              {
                facts.document = "system";
                facts.confirmed = true;
                facts.minutes = minutes;
                facts.reviewed = ask.ack && NetworkSeen(who);
                facts.comment = ask.comment;
                if (const auto no =
                        ::f::sysconfig::JudgeChange(doc, facts)) {
                  return Failed(no->message);
                }
              }
              const auto applied = system_.Apply(
                  who, minutes,
                  changes_.Pending().is_object()
                      ? std::string(
                            "a policy change is live and unconfirmed. "
                            "Confirm it or revert it first (Policy, "
                            "Changes)")
                      : std::string(),
                  facts);
              ForgetSystemPending();
              if (!applied) return Failed(applied.error());
              changes_.Record(
                  who, "network applied",
                  applied->value("summary", std::string()) +
                      (ask.comment.empty() ? std::string()
                                           : " (" + ask.comment + ")"));
              return Done("/changes/live");
            });
    CROW_ROUTE(app, "/network/confirm")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              const auto r = system_.Confirm(who);
              ForgetSystemPending();
              if (!r) return Failed(r.error());
              changes_.Record(who, "network confirmed",
                              r->value("summary", std::string()));
              return Done("/changes/pending");
            });
    CROW_ROUTE(app, "/network/revert")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto who = WhoOf(req);
              const auto r = system_.Revert(who);
              ForgetSystemPending();
              if (!r) return Failed(r.error());
              changes_.Record(who, "network reverted",
                              r->value("summary", std::string()));
              return Done("/changes/pending");
            });
    CROW_ROUTE(app, "/network/discard")
        .methods(crow::HTTPMethod::Post)(
            [this](const crow::request& req) {
              if (auto no = Refused(*eng_, req)) return std::move(*no);
              const auto r = system_.Discard(WhoOf(req));
              if (!r) return Failed(r.error());
              return Done("/network/interfaces");
            });

    // -- Policy: what fd has loaded, per zone --
    //
    // Not the source on disk. `einheit-f show policy` reads the `.fw`
    // files and says in its own output that a file edited and never
    // reloaded reads exactly like one that is live; this page makes
    // the opposite claim — that what it shows is in the packet path —
    // so it is built only from what fd itself attached and loaded.
    CROW_ROUTE(app, "/policy")
    ([eng, this](const crow::request& req) {
      auto zones = AskDaemon(cfg_.fd_socket, f::Cmd::kGetZones);
      auto counters =
          AskDaemon(cfg_.fd_socket, f::Cmd::kGetFwlCounters);
      auto status = AskDaemon(cfg_.fd_socket, f::Cmd::kGetStatus);
      auto rules = AskDaemon(cfg_.fd_socket, f::Cmd::kGetFwlRules);
      json data = PolicyView(zones, counters);
      data["features"] = PolicyFeatures(status);
      // The rules of the loaded policy (opcode 13), captured at load
      // beside the objects. This page used to state in place that fd
      // could not be asked for them; it can now, and it is asked here
      // rather than by reading the bundle directory.
      data["rules"] = PolicyRulesView(rules);
      return Classic(*eng, req, "fw/policy", data, "Loaded policy",
                     "policy.loaded", "policy",
                     {"box", "policy", "loaded"});
    });

    // -- Counters: the policy's own `count` statements (opcode 12) --
    CROW_ROUTE(app, "/counters")
    ([eng, this](const crow::request& req) {
      auto counters =
          AskDaemon(cfg_.fd_socket, f::Cmd::kGetFwlCounters);
      return Classic(*eng, req, "fw/counters", CountersView(counters),
                     "Counters", "policy.counters", "policy",
                     {"box", "policy", "counters"});
    });

    // -- Zones (v0.4) --
    CROW_ROUTE(app, "/zones")
    ([eng, this](const crow::request& req) {
      auto zones = AskDaemon(cfg_.fd_socket, f::Cmd::kGetZones);
      json data = {
          {"zones", DecorateZones(zones.body)},
          {"zones_empty", UnavailableText(
               zones, "no zones (single-program mode)")},
      };
      return Classic(*eng, req, "fw/zones", data, "Zones",
                     "network.zones", "network",
                     {"box", "network", "zones"});
    });
  }

 private:
  FwUiConfig cfg_;
  // The templates, for a handler that answers with a page of its own.
  const ui::render::TemplateEngine* eng_ = nullptr;
  // Before console_, which is made with it.
  std::shared_ptr<HistoryStore> history_;
  Console console_;
  PolicyChanges changes_;
  /// What each user chose (adapters/fw/prefs.h).
  PrefsStore prefs_;
  /// By user: a digest of the staged system edits whose diff the
  /// network review page last showed them. The change rule `review`.
  std::mutex net_seen_mu_;
  // Wrong current passwords on My account, by user: a few, then a
  // wait, as at the login.
  struct PasswordTries {
    int failures = 0;
    int64_t locked_until_s = 0;
  };
  std::mutex pw_mu_;
  std::map<std::string, PasswordTries> pw_tries_;
  std::map<std::string, std::string> net_seen_;
  ConfdClient confd_;
  SystemChanges system_;
  // What f-confd last said is waiting, kept for a second: the shell of
  // every open page asks.
  // What networkd last said of each DHCP-client port, and when.
  std::mutex uplink_mu_;
  std::map<std::string,
           std::pair<std::chrono::steady_clock::time_point, UplinkLease>>
      uplinks_;
  // What the box last said of its clock, and when.
  std::mutex clock_mu_;
  ::f::sysconfig::TimeStatus clock_;
  std::chrono::steady_clock::time_point clock_at_{};
  bool clock_read_ = false;
  // Network, Diagnostics: the runs of a tool and their history.
  std::unique_ptr<ToolRuns> tools_;
  // The terminal's sessions, kept while their pages come and go.
  std::unique_ptr<TerminalSessions> terminals_;
  std::mutex neigh_mu_;
  json neigh_rows_;
  bool neigh_ok_ = false;
  bool neigh_read_ = false;
  std::string neigh_source_;
  std::chrono::steady_clock::time_point neigh_at_{};
  // Traffic, Leases. Declared so that the watch, whose thread uses the
  // other three, is destroyed first.
  std::unique_ptr<ui::EventStream> lease_stream_;
  std::unique_ptr<LeaseHistory> lease_history_;
  // When the next metrics sample may be taken.
  std::chrono::steady_clock::time_point sample_next_{};
  OuiTable oui_;
  std::unique_ptr<LeaseWatch> lease_watch_;
  // Settings, Logs: the stream that says new lines are there, and the
  // watcher that asks f-confd for them while a page listens.
  std::unique_ptr<ui::EventStream> logs_stream_;
  std::thread logs_watch_;
  std::atomic<bool> logs_stop_{false};
  std::chrono::steady_clock::time_point export_next_{};
  // When the next log forwarding test may be written.
  std::mutex log_test_mu_;
  std::chrono::steady_clock::time_point log_test_next_{};
  std::mutex system_mu_;
  json system_pending_;
  std::chrono::steady_clock::time_point system_pending_at_{};
  // The Changes area: the two pipelines as one change
  // (adapters/fw/changes_area.h).
  std::unique_ptr<ChangesArea> area_;
  // By user: how many groups their candidates held, and when that was
  // counted (the rail's badge).
  std::mutex pending_count_mu_;
  std::map<std::string,
           std::pair<std::chrono::steady_clock::time_point, size_t>>
      pending_count_;
  // f-update's state file, read for the bar at most once a second.
  std::mutex update_mu_;
  json update_state_;
  std::chrono::steady_clock::time_point update_at_{};
  std::mutex sample_mu_;
  ui::EventStream* events_ = nullptr;
  std::atomic<bool> sampler_stop_{false};
  std::jthread sampler_;
  // When the policy source was last read, and which file that was.
  std::string source_path_;
  std::filesystem::file_time_type source_mtime_{};

  /// The answer to a request for something a feature switch turned
  /// off, or nullopt when it is served: the console's own not-found
  /// page for a GET, a refusal for a POST. Decided here, on the
  /// server, before the handler does anything.
  static auto Refused(const ui::render::TemplateEngine& eng,
                      const crow::request& req)
      -> std::optional<crow::response> {
    const bool get = req.method == crow::HTTPMethod::Get;
    std::string op;
    if (!get && req.url == "/network/edit") op = Field(BodyJson(req), "op");
    const auto no = GateRoute(req.url, get, op, CurrentFeatures());
    if (!no) return std::nullopt;
    if (no->page) {
      return ui::RenderError(eng, req, no->status, "not_found",
                             "There is no such page on this box.");
    }
    return Failed(no->why, no->status);
  }

  static auto Moved(const std::string& to) -> crow::response {
    crow::response r(302);
    r.set_header("Location", to);
    return r;
  }

  static auto Finish(const ui::render::TemplateEngine& eng,
                     const crow::request& req,
                     std::expected<crow::response,
                                   ui::Error<ui::RouteError>> r)
      -> crow::response {
    if (!r) {
      return ui::RenderError(eng, req, 500, "render", r.error().message);
    }
    return std::move(*r);
  }

  /// A console page: the fragment supplies its own toolbar and content.
  /// @param scripts Further scripts the page needs, after console.js.
  static auto Page(const ui::render::TemplateEngine& eng,
                   const crow::request& req, const char* fragment,
                   json data, const char* title, const char* active,
                   const char* section, std::vector<std::string> crumbs,
                   std::vector<std::string> scripts = {})
      -> crow::response {
    ui::RenderArgs args;
    args.fragment = fragment;
    args.layout = "console";
    args.data = std::move(data);
    args.data["allow"] = ConsoleAllowJson(CurrentFeatures());
    args.meta = {{"title", title},
                 {"active", active},
                 {"section", section},
                 {"crumbs", std::move(crumbs)},
                 {"scripts", std::move(scripts)}};
    return Finish(eng, req, ui::Render(eng, req, args));
  }

  /// A page written for the classic layout, inside the console shell:
  /// the layout gives it a toolbar and restyles the classic classes.
  /// These pages still take their live fragments over the WebSocket.
  static auto Classic(const ui::render::TemplateEngine& eng,
                      const crow::request& req, const char* fragment,
                      json data, const char* title, const char* active,
                      const char* section,
                      std::vector<std::string> crumbs) -> crow::response {
    ui::RenderArgs args;
    args.fragment = fragment;
    args.layout = "console";
    args.data = std::move(data);
    args.data["allow"] = ConsoleAllowJson(CurrentFeatures());
    args.meta = {{"title", title},
                 {"active", active},
                 {"section", section},
                 {"crumbs", std::move(crumbs)},
                 {"wrap", true},
                 {"htmx", true}};
    return Finish(eng, req, ui::Render(eng, req, args));
  }

  /// A region of a console page, re-fetched by the browser: never the
  /// layout, JSON when asked for it.
  static auto Fragment(const ui::render::TemplateEngine& eng,
                       const crow::request& req, const char* fragment,
                       json data) -> crow::response {
    ui::RenderArgs args;
    args.fragment = fragment;
    args.data = std::move(data);
    if (args.data.is_object()) {
      args.data["allow"] = ConsoleAllowJson(CurrentFeatures());
    }
    const auto fmt = ui::DetectFormat(req) == ui::ResponseFormat::Json
                         ? ui::ResponseFormat::Json
                         : ui::ResponseFormat::Fragment;
    return Finish(eng, req, ui::Render(eng, fmt, args));
  }

  static auto DropFilterOf(const crow::request& req) -> DropFilter {
    DropFilter f;
    f.zones = ParamList(req, "zone");
    f.srcs = ParamList(req, "src");
    f.dsts = ParamList(req, "dst");
    f.ports = ParamList(req, "port");
    f.rules = ParamList(req, "rule");
    f.protos = ParamList(req, "proto");
    f.q = Param(req, "q");
    f.from = Param(req, "from");
    f.to = Param(req, "to");
    f.range = Param(req, "range");
    return f;
  }

  static auto RowFilterOf(const crow::request& req) -> RowFilter {
    RowFilter f;
    f.protos = ParamList(req, "proto");
    f.states = ParamList(req, "state");
    f.srcs = ParamList(req, "src");
    f.dsts = ParamList(req, "dst");
    f.ports = ParamList(req, "port");
    f.q = Param(req, "q");
    return f;
  }

  auto ConnectionsData(const crow::request& req) -> json {
    auto data = console_.Connections(
        AskDaemon(cfg_.fd_socket, f::Cmd::kGetConntrack), RowFilterOf(req),
        MonoNs());
    // The timeouts are set and flows forgotten by an admin, as at the
    // CLI; everybody else reads them.
    data["may_admin"] = WhoOf(req).role == "admin";
    // Each end of a flow has Diagnostics' ping and trace.
    data["may_run"] = MayChange(WhoOf(req).role);
    return data;
  }

  auto NatData(const crow::request& req) -> json {
    return console_.Nat(AskDaemon(cfg_.fd_socket, f::Cmd::kGetNat),
                        RowFilterOf(req));
  }

  // ---- the change pipeline's outside world ------------------------------

  auto MakeChangeDeps() -> ChangeDeps {
    ChangeDeps d;
    d.run = RunTool;
    d.fd = [this](uint8_t op, const std::string& payload) -> FdAnswer {
      // A reload compiles and loads before it answers.
      return AskDaemon(cfg_.fd_socket, static_cast<f::Cmd>(op), payload,
                       30000, Ask::kCommand);
    };
    d.now_s = [] {
      return static_cast<int64_t>(
          std::chrono::duration_cast<std::chrono::seconds>(
              std::chrono::system_clock::now().time_since_epoch())
              .count());
    };
    // The CLI's configure lock, read and never taken. Somebody
    // configuring the policy with einheit-f is editing the files
    // themselves, so nothing is applied over them. The console used
    // to take the lock for as long as its own change waited, and to
    // write what the files held beside it; both are writes in root's
    // /var/lib/f/policy, which the packaged console may not make and
    // no longer needs to: fd holds the open window and the text to go
    // back to, and `einheit-f configure` is refused while a window is
    // open (transport.cc, RefuseIfPending).
    d.lock = [this](const std::string&, const std::string&,
                    const auto&) -> std::string {
      namespace confd = einheit::cli::confd;
      const auto held = confd::ReadEditLock(cfg_.policy_state_dir);
      if (!held || !held->has_value()) return {};
      if (!confd::EditLockHolderAlive(**held)) return {};
      return std::format(
          "{} is configuring the policy with einheit-f; `einheit-f show "
          "configure lock` says since when. Apply when that session has "
          "committed or left",
          (*held)->holder.empty() ? std::string("somebody")
                                  : (*held)->holder);
    };
    d.unlock = [](const std::string&) {};
    d.log = [](const std::string& line) { spdlog::info("{}", line); };
    return d;
  }

  auto MakeSystemDeps() -> SystemDeps {
    SystemDeps d;
    d.confd = [this](const Who& who, const std::string& command,
                     const std::vector<std::string>& args,
                     const std::string& session,
                     const std::map<std::string, std::string>& flags) {
      return confd_.Ask(who, command, args, session, flags);
    };
    d.now_s = [] {
      return static_cast<int64_t>(
          std::chrono::duration_cast<std::chrono::seconds>(
              std::chrono::system_clock::now().time_since_epoch())
              .count());
    };
    d.features = [] { return CurrentFeatures(); };
    d.mac_of = [](const std::string& iface) {
      return ReadSysfs(iface, "address");
    };
    d.log = [](const std::string& line) { spdlog::info("{}", line); };
    return d;
  }

  /// Notice a network change whose window ended with nobody pressing
  /// anything (it ran out, or einheit-f confirmed it), and put how it
  /// ended on the record. True if one had.
  auto SettleSystem() -> bool {
    const auto ended = system_.Tick();
    if (!ended.is_object()) return false;
    changes_.Record(Who{.user = ended.value("who", "f-confd"),
                        .role = "",
                        .from = "the box"},
                    ended.value("action", "network change ended"),
                    ended.value("summary", ""));
    return true;
  }

  /// The system change that is live and unconfirmed, or null.
  ///
  /// Settled first: a page that finds the window closed is served in
  /// the same breath as the record of how it closed, not a sampler
  /// tick before it.
  auto SystemPending() -> json {
    std::lock_guard<std::mutex> lk(system_mu_);
    const auto now = std::chrono::steady_clock::now();
    if (now - system_pending_at_ > std::chrono::milliseconds(900)) {
      SettleSystem();
      system_pending_ = system_.Pending();
      system_pending_at_ = now;
    }
    return system_pending_;
  }

  /// After anything that changes it.
  auto ForgetSystemPending() -> void {
    std::lock_guard<std::mutex> lk(system_mu_);
    system_pending_at_ = {};
  }

  static auto SystemPendingLine(const json& pending) -> std::string {
    return std::format(
        "{}'s network change is live and reverts in {} unless confirmed: "
        "{}",
        pending.value("user", "somebody"),
        Clock(pending.value("left_s", int64_t{0})),
        pending.value("summary", ""));
  }

  // ---- what the shell says about a pending change ------------------------

  /// One line for the bar: what is live, whose it is, and how long.
  static auto PendingLine(const json& pending, int64_t left_s)
      -> std::string {
    if (left_s < 0) left_s = 0;
    return std::format(
        "{}'s change is live and reverts in {}:{:02} unless confirmed: {}",
        pending.value("user", "somebody"), left_s / 60, left_s % 60,
        pending.value("summary", ""));
  }

  auto NowS() const -> int64_t {
    return static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
  }

  /// How long the pending change has: fd's own countdown where fd has
  /// just said it, the deadline recorded at the apply otherwise.
  auto PendingLeft(const json& pending) const -> int64_t {
    const auto fd_says = console_.RevertInS();
    if (fd_says >= 0) return fd_says;
    return pending.value("deadline_s", int64_t{0}) - NowS();
  }

  /// What an Apply carried: the window, and what the change rules may
  /// want to hear.
  static auto AskOf(const json& body) -> ApplyAsk {
    ApplyAsk ask;
    ask.minutes = IntField(body, "minutes");
    ask.ack = Field(body, "ack") == "yes";
    ask.comment = Field(body, "comment");
    ask.override_tests = Field(body, "override_tests") == "yes";
    ask.reason = Field(body, "reason");
    return ask;
  }

  /// The pages of a shell's navigation, as places a console may start:
  /// what this user's role reaches and this box's features have.
  static auto StartPagesOf(const json& shell) -> std::vector<StartPage> {
    std::vector<StartPage> out;
    for (const auto& s : shell.value("sections", json::array())) {
      const auto label = s.value("label", std::string());
      const auto items = s.value("items", json::array());
      if (items.empty()) {
        out.push_back({s.value("href", std::string("/")), label});
        continue;
      }
      for (const auto& i : items) {
        out.push_back({i.value("href", std::string("/")),
                       label + ", " + i.value("label", std::string())});
      }
    }
    return out;
  }

  /// Whether this box's console changes the policy, and the system
  /// configuration, at all.
  static auto ChangesPolicy() -> bool {
    return ConsoleAllows("/policy/apply", CurrentFeatures());
  }
  static auto ChangesSystem() -> bool {
    return ConsoleAllows("/network/apply", CurrentFeatures());
  }

  /// Whether the settings page shows the rule `key` on this box: a
  /// rule that is not shown is not set from here either.
  static auto RuleShown(const std::string& key) -> bool {
    if (!ChangesPolicy() && !ChangesSystem()) return false;
    for (const auto& row : ::f::sysconfig::ChangeRuleTable()) {
      if (key == row.key) return !row.policy_only || ChangesPolicy();
    }
    return false;
  }

  /// A digest of what `who` has staged for the system configuration.
  auto NetworkDigest(const Who& who) -> std::string {
    const auto review = system_.Review(who);
    return Sha256Hex(review.value("diff", json::object()).dump());
  }
  auto MarkNetworkSeen(const Who& who) -> void {
    const auto digest = NetworkDigest(who);
    std::lock_guard<std::mutex> lk(net_seen_mu_);
    net_seen_[who.user] = digest;
  }
  auto NetworkSeen(const Who& who) -> bool {
    const auto digest = NetworkDigest(who);
    std::lock_guard<std::mutex> lk(net_seen_mu_);
    const auto it = net_seen_.find(who.user);
    return it != net_seen_.end() && it->second == digest;
  }

  /// What a review page needs of the box's change rules: the windows
  /// it offers and what an apply has to say.
  auto RulesForReview(json* data) -> void {
    const auto doc = changes_.Rules();
    (*data)["windows"] = WindowOptions(doc.rules);
    (*data)["default_minutes"] = doc.rules.confirm_default;
    (*data)["needs"] = {{"ack", doc.Ok() && doc.rules.review},
                        {"comment", doc.Ok() && doc.rules.comment},
                        {"reason", false}};
    (*data)["rules_error"] =
        doc.Ok() ? std::string() : doc.errors.front();
  }

  /// The first account, through f-confd (FwSetupFirstAccount).
  auto SetupFirstAccount(const std::string& code, const std::string& user,
                         const std::string& password,
                         const std::string& from) -> FwSetupOutcome {
    FwSetupOutcome out;
    const auto hash = ui::auth::HashPassword(password);
    if (!hash) {
      out.error = "The password could not be hashed on this box.";
      return out;
    }
    const Who who{user, "admin", from};
    const auto got = confd_.Ask(who, "ui_setup", {code, user, *hash}, "");
    if (!got.reached) {
      out.error = "f-confd, which makes the account, is not answering. "
                  "Nothing was made.";
      return out;
    }
    if (got.ok) {
      spdlog::info("ui setup: f-confd made the first account '{}' for {}",
                   user, from.empty() ? "?" : from);
      out.ok = true;
      return out;
    }
    // f-confd's own words, but for a wrong code: the page says only
    // that it was wrong, and the gate counts it against the address.
    out.wrong_code = got.error.find("not this box's setup code") !=
                     std::string::npos;
    out.error = out.wrong_code ? "That is not this box's setup code."
                               : got.error;
    return out;
  }

  /// The console's certificate as f-confd describes it, for Settings:
  /// `{shown, may_set, origin, self_signed, fingerprint, until}`.
  auto CertificateData(const Who& who) -> json {
    json out = {{"shown", false}, {"may_set", who.role == "admin"}};
    const auto got = confd_.Ask(who, "ui_console_status", {}, "");
    if (!got.reached || !got.ok) return out;
    const auto kv = ParseConfdReply(got.data);
    const auto origin = kv.value("tls_origin", std::string());
    if (origin.empty()) return out;
    out["shown"] = true;
    out["origin"] = origin;
    out["self_signed"] = origin != "installed";
    out["fingerprint"] = kv.value("tls_fingerprint", std::string());
    // Four bytes to a group, so a narrow window breaks the fingerprint
    // between groups and never inside a byte.
    out["fingerprint_groups"] = json::array();
    {
      const auto fp = out["fingerprint"].get<std::string>();
      for (std::size_t at = 0; at < fp.size(); at += 12) {
        auto g = fp.substr(at, 12);
        if (!g.empty() && g.back() == ':') g.pop_back();
        out["fingerprint_groups"].push_back(g);
      }
      // The first and the last three bytes in the row, what fits a
      // phone's: all of it is one click away, and in the title.
      out["fingerprint_short"] =
          fp.size() > 24 ? fp.substr(0, 8) + " \u2026 " +
                               fp.substr(fp.size() - 8)
                         : fp;
    }
    const auto until = kv.value("tls_not_after", std::string());
    if (!until.empty() &&
        until.find_first_not_of("0123456789") == std::string::npos &&
        until.size() < 12) {
      const auto at = std::chrono::sys_seconds(
          std::chrono::seconds(std::stoll(until)));
      out["until"] = std::format("{:%Y-%m-%d}", at);
    } else {
      out["until"] = "";
    }
    return out;
  }

  /// Settings: My account, SSH keys and Settings, SSH
  /// (adapters/fw/ssh_page.h). The keys are f-confd's to hand out.
  auto SshData(const Who& who) -> json {
    SshViewInput in;
    in.user = who.user;
    in.role = who.role;
    in.feature = CurrentFeatures().Enabled(::f::sysconfig::Feature::kSsh);
    if (!in.feature || (who.role != "admin" && who.role != "operator")) {
      return SshView(in);
    }
    in.running = system_.LiveText();
    in.candidate = system_.Text(who.user);
    in.policy = changes_.Live();
    const auto got = confd_.Ask(who, "ssh_keys", {}, "");
    if (got.reached && got.ok) {
      in.keys = json::parse(got.data, nullptr, false);
      if (!in.keys.is_object()) in.keys = nullptr;
    } else {
      in.keys_error = got.reached ? got.error
                                  : std::string("f-confd, which keeps the "
                                                "SSH keys, is not answering");
    }
    in.host_keys = json::array();
    for (const auto& h : ::f::ssh::ReadHostKeys(cfg_.ssh_dir)) {
      in.host_keys.push_back({{"family", h.family},
                              {"type", h.type},
                              {"bits", h.bits},
                              {"fingerprint", h.fingerprint}});
    }
    const auto obs = ::f::sysconfig::ReadOnlySystemdOps(cfg_.systemctl)
                         .observe(::f::sysconfig::kSshUnit);
    in.service = obs.unreachable ? std::string("unknown") : obs.active_state;
    return SshView(in);
  }

  /// Settings: the box's change rules and what the box is. What was
  /// the user's own here is My account (AccountData).
  auto SettingsData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    auto data = console_.System(who.user, who.role);
    data.erase("account");
    data["features"] = FeaturesJson(CurrentFeatures());
    data["rules"] = SettingsView(SettingsInputOf(who))["rules"];
    data["user"] = who.user;
    data["role"] = who.role;
    data["moved"] = MovedAnchors().dump();
    return data;
  }

  auto SettingsInputOf(const Who& who) -> SettingsInput {
    SettingsInput in;
    in.starts = StartPagesOf(ShellMeta(who.user, who.role));
    in.prefs = prefs_.Get(who.user);
    in.rules = changes_.Rules();
    in.role = who.role;
    in.policy_changes = ChangesPolicy();
    in.system_changes = ChangesSystem();
    return in;
  }

  /// My account (adapters/fw/account_page.h): who the user is, their
  /// password, SSH keys, preferences and terminals.
  auto AccountData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    const auto features = CurrentFeatures();
    AccountInput in;
    in.user = who.user;
    in.role = who.role;
    in.password = ConsoleAllows("account-password", features);
    in.ssh = SshData(who);
    in.terminals = MayChange(who.role) && terminals_ &&
                   ConsoleAllows("account-terminals", features);
    if (in.terminals) in.terminal_list = terminals_->List(who.user);
    in.now_s = NowS();
    in.session_idle_min = cfg_.session_idle_min;
    in.session_max_h = cfg_.session_max_h;
    auto data = AccountView(in);
    data["groups"] = SettingsView(SettingsInputOf(who))["groups"];
    return data;
  }

  /// Settings, Access (adapters/fw/account_page.h): the console's
  /// accounts, its certificate and where it listens, and SSH.
  auto AccessData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    const auto features = CurrentFeatures();
    AccessInput in;
    in.user = who.user;
    in.role = who.role;
    in.users_feature = ConsoleAllows("access-users", features);
    in.listen = cfg_.listen;
    if (in.users_feature && who.role == "admin") {
      const auto got = confd_.Ask(who, "ui_accounts", {}, "");
      if (got.reached && got.ok) {
        in.users = json::parse(got.data, nullptr, false);
        if (!in.users.is_object()) in.users = nullptr;
      } else {
        in.users_error =
            got.reached ? got.error
                        : std::string("f-confd, which keeps the accounts, "
                                      "is not answering");
      }
    }
    auto data = AccessView(in);
    data["host"] = console_.System(who.user, who.role).value("host", "");
    data["user"] = who.user;
    data["role"] = who.role;
    data["cert"] = CertificateData(who);
    data["ssh"] = SshData(who);
    return data;
  }

  /// A query that changes, so that a page is read again after a post
  /// and not only scrolled to the anchor it is already at.
  static auto Again() -> std::string {
    return std::to_string(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
  }

  /// Seconds `user` must still wait before a current password is
  /// checked again, or 0.
  auto PasswordLocked(const std::string& user) -> int64_t {
    std::lock_guard<std::mutex> lk(pw_mu_);
    const auto it = pw_tries_.find(user);
    if (it == pw_tries_.end()) return 0;
    return std::max<int64_t>(0, it->second.locked_until_s - NowS());
  }

  /// One wrong current password: five, and fifteen minutes' wait.
  auto PasswordFailed(const std::string& user) -> void {
    std::lock_guard<std::mutex> lk(pw_mu_);
    auto& t = pw_tries_[user];
    if (++t.failures >= 5) {
      t.failures = 0;
      t.locked_until_s = NowS() + 15 * 60;
    }
  }

  auto ShellMeta(const std::string& user, const std::string& role) -> json {
    const auto features = CurrentFeatures();
    auto shell = console_.Shell(
        user, ParseNavRole(role), [&features](std::string_view slug) {
          return ConsoleAllows(slug, features);
        });
    // The terminal: a button in the top bar on every page, for whoever
    // may have one, and the drawer behind it.
    if (MayChange(role) && ConsoleAllows("terminal-drawer", features)) {
      shell["tools"] = json::array(
          {{{"id", "c-term-button"},
            {"icon", "terminal"},
            {"label", "Terminal"},
            {"key", "Ctrl `"},
            {"data", {{"terminal-user", user}, {"terminal-role", role}}}}});
      shell["scripts"].push_back("/brand/terminal.js");
    }
    // The change that waits for its confirmation, whatever it touches,
    // with its countdown first (adapters/fw/changes_area.h).
    const auto live = area_ ? area_->Live() : json(nullptr);
    if (live.is_object()) {
      const auto left = live.value("left_s", int64_t{0});
      const bool mine = live.value("user", "") == user &&
                        !live.value("foreign", false);
      const auto n = live.value("n", 0);
      const auto whose = live.value("user", std::string("somebody"));
      auto& p = shell["pending"];
      p["on"] = true;
      p["kind"] = mine ? "mine" : "other";
      p["text"] = ChangesArea::BarLine(live, user);
      p["parts"] = BarParts(live, user);
      p["left"] = Clock(left);
      p["left_s"] = left;
      p["total_s"] = std::max<int64_t>(1, live.value("window_s", 300));
      p["who"] = whose;
      p["initials"] = AvatarOf(whose);
      p["mine"] = mine;
      p["href"] = "/changes/live";
      p["actions"] = json::array();
      p["extend"] = json::array();
      if (MayChange(role)) {
        json confirm = {{"label", "Confirm"}, {"post", "/changes/confirm"},
                        {"body", "{}"}, {"solid", true}, {"icon", "check"},
                        {"confirm", ""}};
        if (!mine) {
          confirm["confirm"] = std::format("Confirm {}'s #{}?", whose, n);
          confirm["confirm_effect"] = std::format(
              "{}'s change stays. You are recorded as who confirmed it.",
              whose);
          confirm["confirm_ok"] = "Confirm";
          confirm["confirm_kind"] = "immediate";
        }
        json revert = {
            {"label", "Revert now"}, {"post", "/changes/revert"},
            {"body", "{}"}, {"solid", false}, {"icon", "revert"},
            {"confirm", mine ? std::format("Revert #{} now?", n)
                             : std::format("Revert {}'s #{} now?", whose, n)},
            {"confirm_effect",
             mine ? std::string("What ran before comes back at once. "
                                "Your candidates are not touched.")
                  : std::format("{}'s change ends at once and what ran "
                                "before comes back. {} is told who "
                                "reverted it.",
                                whose, whose)},
            {"confirm_ok", "Revert now"},
            {"confirm_kind", "danger"}};
        p["actions"] = json::array({confirm, revert});
        if (live.value("extend", false)) {
          const auto max = changes_.Rules().rules.confirm_max;
          p["extend"] = json::array(
              {{{"label", "+5 min"}, {"post", "/changes/extend"},
                {"body", R"({"minutes": 5})"}},
               {{"label", "+15 min"}, {"post", "/changes/extend"},
                {"body", R"({"minutes": 15})"}},
               {{"label", std::format("to {} min", max)},
                {"post", "/changes/extend"},
                {"body", R"({"to": "max"})"}}});
        }
      }
    }
    // An update waiting to be confirmed, when nothing else is: the same
    // bar, with the update's own Confirm and Roll back.
    const auto upd = live.is_object() ? json(nullptr) : UpdatePending();
    if (upd.is_object()) {
      auto& p = shell["pending"];
      p["on"] = true;
      p["text"] = UpdatePendingLine(upd, NowS());
      p["href"] = "/settings/updates";
      p["actions"] = json::array();
      if (role == "admin") {
        p["actions"] = json::array(
            {{{"label", "Confirm"}, {"post", "/settings/updates/confirm"},
              {"body", "{}"}, {"solid", true}, {"confirm", ""}},
             {{"label", "Roll back"}, {"post", "/settings/updates/rollback"},
              {"body", "{}"}, {"solid", false},
              {"confirm", "Go back to the version before the update now?"},
              {"confirm_effect",
               "The old version is installed again and /etc/f is put "
               "back as it was. The firewall is off the ports for a few "
               "seconds while fd restarts."},
              {"confirm_ok", "Roll back"},
              {"confirm_kind", "immediate"}}});
      }
    }
    // The rail: Changes says how many groups wait, or the countdown.
    for (auto& section : shell["sections"]) {
      if (section.value("slug", "") != "changes") continue;
      section["badge_live"] = "changes_badge";
      if (live.is_object()) {
        section["badge"] = Clock(live.value("left_s", int64_t{0}));
        section["badge_state"] = "warn";
      } else {
        const auto n = user.empty()
                           ? size_t{0}
                           : PendingCount(Who{.user = user, .role = role});
        section["badge"] = n == 0 ? std::string() : std::to_string(n);
        section["badge_state"] = "";
      }
    }
    // The rail's own words for the policy and network sections.
    for (auto& section : shell["sections"]) {
      for (auto& item : section["items"]) {
        if (item.value("live", "") == "n_pending") {
          item["count"] =
              live.is_object()
                  ? std::string()
                  : (user.empty()
                         ? std::string()
                         : [&] {
                             const auto n = PendingCount(
                                 Who{.user = user, .role = role});
                             return n == 0 ? std::string()
                                           : std::to_string(n);
                           }());
        }
        if (item.value("live", "") == "n_leases") {
          item["count"] = LeasesCount();
        }
      }
    }
    return shell;
  }

  /// Leases held now, as decimal text; "" before the watch looked.
  auto LeasesHeld() const -> std::string {
    if (!lease_watch_ || lease_watch_->Source().empty()) return "";
    const auto now = NowS();
    std::size_t n = 0;
    for (const auto& l : lease_watch_->Held()) {
      if (l.expiry == 0 || l.expiry > now) ++n;
    }
    return std::to_string(n);
  }

  /// Leases held now, for the navigation; "" before the watch looked.
  auto LeasesCount() const -> std::string {
    const auto n = LeasesHeld();
    return n.empty() ? n : FormatCount(std::stoull(n));
  }

  auto LiveJson(const Who& who) -> json {
    auto live = console_.Live();
    live["text"]["n_leases"] = LeasesCount();
    if (const auto n = LeasesHeld(); !n.empty()) live["n"]["n_leases"] = n;
    const auto change = area_ ? area_->Live() : json(nullptr);
    if (change.is_object()) {
      const auto left = Clock(change.value("left_s", int64_t{0}));
      live["text"]["pending"] = ChangesArea::BarLine(change, who.user);
      live["text"]["pending_left"] = left;
      live["show"]["pending"] = true;
      live["text"]["changes_badge"] = left;
      live["state"]["changes_badge"] = "warn";
      live["text"]["n_pending"] = "";
      return live;
    }
    {
      const auto n = who.user.empty() ? size_t{0} : PendingCount(who);
      live["text"]["changes_badge"] = n == 0 ? std::string()
                                             : std::to_string(n);
      live["state"]["changes_badge"] = "";
      live["text"]["n_pending"] = live["text"]["changes_badge"];
    }
    if (const auto upd = UpdatePending(); upd.is_object()) {
      live["text"]["pending"] = UpdatePendingLine(upd, NowS());
      live["show"]["pending"] = true;
    }
    return live;
  }

  // ---- the policy pages' data ----------------------------------------------

  /// A candidate without its text: what a toolbar says about it.
  auto CandidateBrief(const std::string& user) -> json {
    auto c = changes_.Candidate(user);
    c.erase("text");
    c.erase("tests");
    c.erase("files");
    c["edit_count"] = c["edits"].size();
    return c;
  }

  /// What every policy page needs to know about the caller and the box.
  auto PolicyCommon(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    const auto unwritable = changes_.Unwritable();
    const auto source = changes_.Source();
    // With policy-edit off the policy is read here and changed
    // nowhere in the console: no form, and no banner about it either.
    const bool edits =
        ConsoleAllows("/policy/rules/edit", CurrentFeatures());
    return {{"may_change",
             edits && MayChange(who.role) && unwritable.empty()},
            {"role", who.role},
            {"unwritable", unwritable},
            {"read_only_why",
             !unwritable.empty()
                 ? unwritable
                 : (MayChange(who.role)
                        ? std::string()
                        : std::string("Your role (") +
                              (who.role.empty() ? "none" : who.role) +
                              ") may look and may not change anything.")},
            {"file", std::filesystem::path(source).filename().string() +
                         (::f::policy::IsPolicyDir(source) ? "/" : "")},
            {"candidate", CandidateBrief(who.user)},
            {"pending", changes_.Pending().is_object()}};
  }

  /// Names a candidate declares: zones, tables, counters.
  static auto DeclaredNames(const std::string& text) -> json {
    json zones = json::array(), tables = json::array(),
         counters = json::array();
    std::istringstream in(text);
    for (std::string line; std::getline(in, line);) {
      std::istringstream words(line);
      std::string first, second;
      words >> first >> second;
      if (second.empty()) continue;
      while (!second.empty() &&
             (second.back() == '{' || second.back() == '=')) {
        second.pop_back();
      }
      if (first == "zone") zones.push_back(second);
      if (first == "endpoints") zones.push_back(second);
      if (first == "table") tables.push_back(second);
      if (first == "count") counters.push_back(second);
    }
    return {{"zones", zones}, {"tables", tables}, {"counters", counters}};
  }

  auto Vocabulary(const std::string& text) -> json {
    // Written at build time from fwl itself (tools/fwl_vocab.py); the
    // names are the candidate's own.
    const auto dir = cfg_.assets_dir.empty()
                         ? std::string(EINHEIT_UI_ADAPTER_FW_ASSETS_DIR)
                         : cfg_.assets_dir;
    json vocab = json::object();
    for (const auto& path :
         {std::filesystem::path(dir) / "fwl-vocab.json",
          std::filesystem::path(EINHEIT_UI_ADAPTER_FW_VOCAB)}) {
      std::ifstream f(path);
      if (!f) continue;
      auto j = json::parse(f, nullptr, false);
      if (j.is_object()) {
        vocab = std::move(j);
        break;
      }
    }
    vocab["names"] = DeclaredNames(text);
    return vocab;
  }

  /// Policy, Names: f-l7's status and the connections it holds.
  auto NamesData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    const auto pattern = Param(req, "name");
    FdAnswer status;
    {
      const auto r = AskDaemon(cfg_.fd_socket, f::Cmd::kGetL7);
      status.ok = r.ok;
      status.error = r.error;
      status.body = r.body;
    }
    FdAnswer flows;
    if (status.ok && status.body.value("enabled", false)) {
      const auto r = AskDaemon(
          cfg_.fd_socket, f::Cmd::kGetL7,
          json{{"flows", true}, {"name", pattern}, {"max", 200}}.dump());
      flows.ok = r.ok;
      flows.error = r.error;
      flows.body = r.body;
    }
    auto data = NamesView(status, flows, who.role == "admin", pattern);
    data["ask"] = NamesAsk(req);
    return data;
  }

  /// "What decides this connection" on the Names page, as `show
  /// verdict` answers it on the CLI: the loaded policy's interpreter
  /// with the tables (and what clients resolved) as fd holds them now,
  /// the zone found by the route to the source when none is named.
  /// `{asked: false}` until the form is sent; then the form's values,
  /// and `answer` (NamesAnswer) or `error`.
  auto NamesAsk(const crow::request& req) -> json {
    json form = json::object();
    for (const char* key : {"from", "to", "proto", "kind", "zone"}) {
      form[key] = Param(req, key);
    }
    // `name` is the connections' filter on this page.
    form["name"] = Param(req, "ask_name");
    json out = form;
    out["asked"] = !form.value("from", std::string()).empty() ||
                   !form.value("to", std::string()).empty();
    if (!out["asked"].get<bool>()) return out;
    auto query = ParseVerdictWords(NamesAskWords(form));
    if (!query) {
      out["error"] = query.error();
      return out;
    }
    const auto live = changes_.Live();
    std::string found_by;
    std::string dev;
    if (query->zone.empty()) {
      const auto r = changes_.RunTool({"ip", "-j", "route", "get",
                                       query->src});
      dev = r.rc == 0 ? RouteDevice(r.out) : std::string();
      if (dev == "local") {
        out["error"] = query->src + " is this box's own address: what the "
                       "box sends meets no zone's rules";
        return out;
      }
      query->zone = dev.empty() ? std::string() : ZoneOfInterface(live, dev);
    }
    // A source that is one of an endpoints zone's endpoints: that zone's
    // @tc_ingress, run for the endpoint, with what it resolved.
    {
      const auto r = AskDaemon(cfg_.fd_socket, f::Cmd::kEndpointList, "");
      auto ep = r.ok ? VerdictEndpointOf(r.body, query->src, dev)
                     : std::nullopt;
      if (ep && (query->zone.empty() || query->zone == ep->zone)) {
        if (query->zone.empty()) {
          found_by = std::format("{} is endpoint {} of zone {}", query->src,
                                 ep->ifname, ep->zone);
        }
        query->zone = ep->zone;
        query->endpoint = std::move(ep);
      }
    }
    if (query->zone.empty()) {
      out["error"] = dev.empty()
          ? std::format("this box has no route to {}, so the zone it "
                        "would arrive in is not known: name the zone",
                        query->src)
          : std::format("this box reaches {} by {}, which no zone of "
                        "the policy lists: name the zone",
                        query->src, dev);
      return out;
    }
    if (found_by.empty() && !dev.empty()) {
      found_by = std::format("this box reaches {} by {}", query->src, dev);
    }
    std::vector<std::string> missed;
    json answers = json::object();
    json by_endpoint = json::object();
    bool fd_up = false;
    const auto tables = LiveVerdictTables(
        [this, &fd_up](const std::string& payload) -> std::optional<json> {
          const auto r = AskDaemon(cfg_.fd_socket, f::Cmd::kTableList,
                                   payload);
          if (!r.ok) return std::nullopt;
          fd_up = true;
          return r.body;
        },
        &missed, &answers, &by_endpoint);
    if (query->endpoint) {
      for (auto& [name, rows] :
           EndpointVerdictAnswers(by_endpoint, query->endpoint->ifindex)
               .items()) {
        answers[name] = rows;
      }
    }
    const auto ran = changes_.InterpretLive(
        VerdictCase(*query, tables, answers, KernelBoxAddresses()),
        VerdictNameArgs(*query));
    auto verdict = ParseVerdict(ran.result.out, ran.text, ran.segments);
    if (ran.result.rc != 0 || !verdict.value("ok", false)) {
      out["error"] = "the policy's interpreter gave no verdict: " +
                     (ran.result.out.empty() ? std::string("(no output)")
                                             : ran.result.out);
      return out;
    }
    verdict["zone"] = query->zone;
    if (!found_by.empty()) verdict["zone_found_by"] = found_by;
    verdict["packet"] = std::format(
        "{} {}{} -> {}{}", query->proto, query->src,
        query->src_port ? ":" + std::to_string(query->src_port) : "",
        query->dst,
        query->dst_port ? ":" + std::to_string(query->dst_port) : "");
    verdict["tables"] = fd_up ? "live" : "empty";
    if (!answers.empty()) {
      std::size_t held = 0;
      for (const auto& [name, rows] : answers.items()) held += rows.size();
      verdict["dns_answers"] = held;
    }
    if (!verdict.contains("file")) verdict["file"] = "the loaded policy";
    out["answer"] = NamesAnswer(verdict);
    return out;
  }

  auto RulesData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    const auto text = changes_.Text(who.user);
    auto data = PolicyCommon(req);
    auto view = BuilderView(text);
    // The proxies "hand to proxy" picks from, and the panel that
    // declares them, before any early return.
    data["upstreams"] = view.value("upstreams", json::array());
    data["upstream_decls"] = view.value("upstream_decls", json::array());
    const auto counters = console_.CounterValues();
    // A policy directory: each row's line in its zone's file.
    std::optional<::f::policy::Assembled> assembled;
    ::f::policy::PolicyFiles files;
    if (changes_.IsDirectory(who.user)) {
      files = changes_.Files(who.user);
      if (auto a = ::f::policy::Assemble(files)) {
        assembled = std::move(*a);
      }
    }
    const auto want_zone = Param(req, "zone");
    const auto policy_zones = ReadPolicyZones(text);
    const auto zone_rates = console_.ZoneRates();
    bool any_held = false;
    json zone_options = json::array();
    std::string selected;
    for (auto& z : view["zones"]) {
      const auto zone = z.value("zone", "");
      if (selected.empty() || zone == want_zone) selected = zone;
      for (auto& row : z["rows"]) {
        // Hits exist only where the policy counts: fd reports the
        // policy's `count` statements and nothing per rule.
        row["hits"] = "";
        row["hits_n"] = "";
        const auto counter = row.value("counter", "");
        if (!counter.empty()) {
          const auto it = counters.find(zone + "/" + counter);
          row["hits"] = it != counters.end()
                            ? FormatCount(static_cast<uint64_t>(
                                  it->get<int64_t>()))
                            : std::string("new");
          if (it != counters.end()) {
            row["hits_n"] = std::to_string(it->get<int64_t>());
          }
        }
        row.update(RuleCells(row));
        row["rule_json"] = row["rule"].dump();
        if (assembled) {
          const auto [file, line] = assembled->Locate(row.value("line", 0));
          row["file"] = file;
          row["file_line"] = line;
        }
      }
      z["count"] = z["rows"].size();
      // The zone's ports, and what it drops now if it counts.
      std::vector<std::string> ports;
      for (const auto& pz : policy_zones) {
        if (pz.name == zone) ports = pz.interfaces;
      }
      const auto rate = zone_rates.find(zone);
      auto option = ZoneOption(
          zone, ports, z["rows"].size(),
          rate != zone_rates.end() ? *rate : json(nullptr));
      // What the page says of the zone it shows, beside the picker.
      z["ports"] = option["sub"];
      z["ports_all"] = option["keys"];
      z["counts"] = option.contains("note");
      z["dropped"] = option.value("note", std::string());
      z["dropping"] = option.value("note_state", std::string()) == "bad";
      zone_options.push_back(std::move(option));
      z["moved"] = 0;
      z["move_note"] = "";
      z["move_state"] = "";
      // The ports its rules by name hold for f-l7, in fwl compile's
      // words.
      std::string held_text;
      for (const auto& h : z.value("held", json::array())) {
        held_text += (held_text.empty() ? "" : ", ") + h.get<std::string>();
      }
      z["held_text"] = held_text;
      if (!held_text.empty()) any_held = true;
      // What the candidate's declaration of the zone asks to observe.
      const auto obs = ReadZoneObserving(text, zone);
      z["observable"] = obs.editable;
      z["drop_events"] = obs.drop_events;
      z["stats"] = obs.stats;
    }
    for (auto& z : view["zones"]) {
      z["selected"] = z.value("zone", "") == selected;
    }
    // A candidate with rules by name on a box where filtering by name
    // is off would be refused at apply: said here, before then, with
    // the one button that turns it on.
    data["l7_needed"] = false;
    data["l7_needed_text"] = "";
    data["is_admin"] = who.role == "admin";
    if (any_held) {
      const auto l7 = AskDaemon(cfg_.fd_socket, f::Cmd::kGetL7);
      if (l7.ok && !l7.body.value("enabled", true)) {
        data["l7_needed"] = true;
        data["l7_needed_text"] =
            "Applying rules by name is refused until it is on.";
      }
    }
    // After a move: first match decides, so say at the rule what the
    // policy's tests make of the new order. The pipeline runs them
    // again before anything is applied.
    const int moved = std::atoi(Param(req, "moved").c_str());
    if (moved > 0) {
      const auto test = changes_.Test(who.user);
      const auto state = test.value("state", "none");
      std::string note, note_state = "ok";
      if (state == "fail" || state == "error") {
        std::string failing;
        int n = 0;
        for (const auto& c : test.value("cases", json::array())) {
          if (c.value("pass", true)) continue;
          ++n;
          if (n <= 3) {
            failing += (failing.empty() ? "" : ", ") +
                       c.value("name", c.value("file", std::string("?")));
          }
        }
        note_state = "bad";
        note = n > 0 ? std::format(
                           "After moving rule {}, {} of {} test(s) fail: "
                           "{}{}. The first rule that matches decides, and "
                           "the new order changed what decides for them. "
                           "It cannot be applied like this.",
                           moved, n, test.value("total", 0), failing,
                           n > 3 ? ", ..." : "")
                     : std::format(
                           "After moving rule {}, fwl test did not run "
                           "through. It cannot be applied like this.",
                           moved);
      } else if (state == "pass") {
        note = std::format(
            "Rule {} moved. fwl test: {} of {} pass with the new order.",
            moved, test.value("passed", 0), test.value("total", 0));
      } else {
        note = std::format(
            "Rule {} moved. The policy has no tests to say whether the "
            "new order decides anything differently.", moved);
      }
      for (auto& z : view["zones"]) {
        if (!z.value("selected", false)) continue;
        z["moved"] = moved;
        z["move_note"] = note;
        z["move_state"] = note_state;
      }
    }
    data["zones"] = view["zones"];
    data["zones_json"] = zone_options.dump();
    data["zone_count"] = view["zones"].size();
    data["other_blocks"] = view["other_blocks"];
    data["zone"] = selected;
    // The Editor opens on the file that holds the zone's blocks.
    if (assembled && !selected.empty()) {
      const auto in_file = ::f::policy::FileOfZone(files, selected);
      if (!in_file.empty()) {
        data["editor_href"] = "/policy/editor?file=" + in_file;
      }
    }
    data["tables"] = DeclaredNames(text)["tables"];
    // "Allow this" from a drop arrives as a filled-in form.
    data["kinds_json"] = TableKinds().dump();
    data["select"] = Param(req, "select");
    data["prefill"] = json{{"action", Param(req, "action")},
                           {"src_table", Param(req, "src_table")},
                           {"dst_table", Param(req, "dst_table")},
                           {"proto", Param(req, "proto")},
                           {"src", Param(req, "src")},
                           {"ports", Param(req, "ports")},
                           {"comment", Param(req, "comment")}}
                          .dump();
    data["has_prefill"] = !Param(req, "action").empty() ||
                          !Param(req, "src_table").empty() ||
                          !Param(req, "dst_table").empty();
    return data;
  }

  auto EditRules(const crow::request& req) -> crow::response {
    const auto who = WhoOf(req);
    if (!MayChange(who.role)) {
      return Failed("your role may look and may not change anything", 403);
    }
    const auto body = BodyJson(req);
    const auto op = Field(body, "op");
    const auto zone = Field(body, "zone");
    const auto text = changes_.Text(who.user);
    if (op == "paste" || op == "paste_replace") {
      return PasteRules(who, body, text);
    }
    std::expected<BuilderEdit, std::string> edit =
        std::unexpected(std::string("what should be done to the rule?"));
    if (op == "add" || op == "replace") {
      const auto rule = RuleFromForm(body);
      if (!rule) return Failed(rule.error());
      edit = op == "add"
                 ? AddRule(text, zone, *rule, IntField(body, "position"),
                           Field(body, "comment"))
                 : ReplaceRule(text, zone, IntField(body, "index"), *rule,
                               Field(body, "comment"));
    } else if (op == "remove") {
      edit = RemoveRule(text, zone, IntField(body, "index"));
    } else if (op == "up" || op == "down") {
      edit = MoveRule(text, zone, IntField(body, "index"),
                      op == "up" ? -1 : 1);    } else if (op == "move") {
      const int to = IntField(body, "to");
      edit = MoveRuleTo(text, zone, IntField(body, "index"), to);
      // Dropped where it was picked up: nothing to save or record.
      if (edit && edit->summary.empty()) {
        return Done("/policy/rules?zone=" + zone);
      }
      if (edit) {
        const auto saved = changes_.Save(who, edit->document, edit->summary);
        if (!saved) return Failed(saved.error());
        return Done(std::format("/policy/rules?zone={}&moved={}", zone, to));
      }
    } else if (op == "observe") {
      // drop_events or stats into the zone's declaration: a change
      // like any other, through the candidate and the pipeline.
      edit = ObserveZone(text, zone, Field(body, "what"));
    } else if (op == "upstream_set" || op == "upstream_remove") {
      // A proxy "hand to proxy" names, declared, changed or deleted as
      // `set upstream` and `no upstream` do it.
      edit = UpstreamFromForm(text, body);
    }
    if (!edit) return Failed(edit.error());
    const auto saved = changes_.Save(who, edit->document, edit->summary);
    if (!saved) return Failed(saved.error());
    return Done("/policy/rules?zone=" + zone);
  }

  /// FWL typed or pasted into a zone's block, or in place of one of
  /// its statements: put where it was asked, compiled with the rest of
  /// the candidate, and saved only when the compiler takes it. A
  /// refusal carries the compiler's diagnostics on the lines and
  /// columns of the text that was given. With `dry`, only the check.
  auto PasteRules(const Who& who, const json& body, const std::string& text)
      -> crow::response {
    const auto zone = Field(body, "zone");
    const auto raw = Field(body, "text");
    if (raw.size() > 64 * 1024) {
      return Failed("that is more than 64 KiB of FWL: the editor is for "
                    "that much");
    }
    const bool replace = Field(body, "op") == "paste_replace";
    const auto edit =
        replace ? ReplaceStatement(text, zone, IntField(body, "index"), raw)
                : InsertStatements(text, zone, IntField(body, "position"),
                                   raw);
    if (!edit) return Failed(edit.error());
    const auto check = changes_.CheckText(edit->document);
    const bool compiles =
        check.value("ran", false) && check.value("ok", false);
    if (!compiles) {
      auto diags = MapPasted(*edit, check.value("diagnostics", json::array()));
      int here = 0;
      for (const auto& d : diags) {
        if (d.value("where", "") == "paste") ++here;
      }
      return JsonReply(
          {{"ok", false},
           {"diagnostics", std::move(diags)},
           {"error", here > 0 ? "the compiler does not take it: see the "
                                "marked line"
                              : "with this text the policy does not "
                                "compile; the problem is outside what "
                                "was given"}});
    }
    if (body.value("dry", false)) {
      return JsonReply({{"ok", true},
                        {"dry", true},
                        {"diagnostics",
                         MapPasted(*edit,
                                   check.value("diagnostics", json::array()))},
                        {"summary", edit->summary}});
    }
    const auto saved = changes_.Save(who, edit->document, edit->summary);
    if (!saved) return Failed(saved.error());
    // The page comes back with the first pasted statement selected.
    const auto view = BuilderView(edit->document);
    int select = 0;
    for (const auto& z : view.value("zones", json::array())) {
      if (z.value("zone", "") != zone) continue;
      for (const auto& r : z.value("rows", json::array())) {
        if (r.value("line", 0) >= edit->first_line && select == 0) {
          select = r.value("index", 0);
        }
      }
    }
    return Done(std::format("/policy/rules?zone={}&select={}", zone, select));
  }

  /// Policy, Forwards: the candidate's forwards against what is
  /// loaded, and where a target may live.
  auto ForwardsData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    auto data = PolicyCommon(req);
    const auto text = changes_.Text(who.user);
    data.update(ForwardsView(text, changes_.Live()));
    // The zones a target can be in: those the box has a static IPv4
    // address in, with it. The form's hint, and why a target is
    // refused when it is in none.
    json inside = json::array();
    if (const auto cfg = ::f::sysconfig::ParseSystemConfigString(
            system_.LiveText())) {
      for (const auto& i : cfg->interfaces) {
        if (i.mode != ::f::sysconfig::AddressMode::kStatic ||
            i.zone.empty() || i.address.empty()) {
          continue;
        }
        inside.push_back({{"zone", i.zone}, {"address", i.address}});
      }
    }
    data["inside"] = std::move(inside);
    data["view"] = "forwards";
    return data;
  }

  /// One edit of the candidate's forwards: `{"op": "set", ...}` with
  /// the form's fields, or `{"op": "remove", "zone", "proto", "port"}`.
  auto EditForwards(const crow::request& req) -> crow::response {
    const auto who = WhoOf(req);
    if (!MayChange(who.role)) {
      return Failed("your role may look and may not change anything", 403);
    }
    const auto body = BodyJson(req);
    const auto op = Field(body, "op");
    const auto text = changes_.Text(who.user);
    std::expected<BuilderEdit, std::string> edit =
        std::unexpected(std::string("what should be done to the forward?"));
    if (op == "set") {
      auto ask = ForwardFromForm(body);
      if (!ask) return Failed(ask.error());
      // Which zone the target is in is the system configuration's to
      // say, as for `set forward`: nobody types it.
      const auto cfg =
          ::f::sysconfig::ParseSystemConfigString(system_.LiveText());
      if (!cfg) {
        return Failed("the system configuration cannot be read, so "
                      "nothing says which zone the target is in");
      }
      const auto inside = ZoneHolding(*cfg, ask->spec.target_ip);
      if (!inside) return Failed(inside.error());
      ask->spec.inside_zone = *inside;
      // Reached from the target's own segment too: the public address
      // is the system configuration's, as for `set forward ... hairpin`.
      if (ask->hairpin) {
        const auto pub = HairpinPublic(*cfg, ask->zone, ask->hairpin_public);
        if (!pub) return Failed(pub.error());
        ask->spec.hairpin_public = *pub;
      }
      edit = SetForward(text, *ask);
    } else if (op == "remove") {
      const auto proto = Field(body, "proto");
      const int port = IntField(body, "port");
      if ((proto != "tcp" && proto != "udp") || port < 1 || port > 65535) {
        return Failed("which forward? A zone, tcp or udp, and a port");
      }
      edit = DropForward(text, Field(body, "zone"), proto, port);
    }
    if (!edit) return Failed(edit.error());
    const auto saved = changes_.Save(who, edit->document, edit->summary);
    if (!saved) return Failed(saved.error());
    return Done("/policy/forwards");
  }

  /// The table kinds the compiler has, as the vocabulary generated
  /// from fwl lists them.
  auto TableKinds() -> json {
    const auto vocab = Vocabulary("");
    const auto it = vocab.find("table_kinds");
    return it != vocab.end() && it->is_array() ? *it : json::array();
  }

  auto TableKindNames() -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& k : TableKinds()) out.push_back(k.value("name", ""));
    return out;
  }

  /// fd's row for one table of the running policy, or null.
  auto LoadedTable(const std::string& name, bool with_entries) -> json {
    const auto reply = AskDaemon(
        cfg_.fd_socket, f::Cmd::kTableList,
        with_entries ? json{{"table", name}}.dump() : std::string(), 3000);
    if (!reply.ok || !reply.body.is_object()) return nullptr;
    if (with_entries) {
      return reply.body.contains("error") ? json(nullptr) : reply.body;
    }
    for (const auto& t : reply.body.value("tables", json::array())) {
      if (t.value("name", "") == name) return t;
    }
    return nullptr;
  }

  /// Where a line that names a table is shown: the builder for a rule
  /// of an @xdp zone, the editor for anything else.
  static auto RefJson(const TableRef& r, const json& view) -> json {
    std::string href = std::format("/policy/editor?line={}", r.line);
    std::string where = r.block.empty() ? std::string("declaration")
                                        : r.block;
    // The same place in columns: whose it is, and which of its lines.
    std::string zone = where;
    std::string rule = std::format("line {}", r.line);
    for (const auto& z : view.value("zones", json::array())) {
      if (z.value("zone", "") != r.zone || !r.block.starts_with("@xdp")) {
        continue;
      }
      for (const auto& row : z.value("rows", json::array())) {
        if (row.value("line", 0) != r.line) continue;
        href = std::format("/policy/rules?zone={}&select={}", r.zone,
                           row.value("index", 0));
        where = std::format("{} rule {}", r.zone, row.value("index", 0));
        zone = r.zone;
        rule = std::format("rule {}", row.value("index", 0));
      }
    }
    return {{"href", href}, {"where", where}, {"zone", zone},
            {"rule", rule}, {"line", r.line}, {"text", r.text},
            {"writes", r.writes}};
  }

  auto TablesData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    const auto text = changes_.Text(who.user);
    auto data = PolicyCommon(req);
    const auto view = BuilderView(text);
    const auto declared = ReadTables(text);
    const auto listed =
        AskDaemon(cfg_.fd_socket, f::Cmd::kTableList, {}, 3000);
    const bool fd_up = listed.ok && listed.body.is_object();
    json loaded = fd_up ? listed.body.value("tables", json::array())
                        : json::array();
    const bool dirty =
        data["candidate"].value("exists", false) &&
        data["candidate"].value("dirty", false);
    auto loaded_row = [&](const std::string& name) -> json {
      for (const auto& t : loaded) {
        if (t.value("name", "") == name) return t;
      }
      return nullptr;
    };
    const auto want = Param(req, "table");
    std::string selected;
    json rows = json::array();
    auto add_row = [&](const std::string& name, const TableDecl* d,
                       const json& l) {
      const bool is_loaded = l.is_object();
      const bool learned =
          is_loaded ? l.value("lifetime", "") == "learned"
                    : (d != nullptr && !d->ttl.empty());
      const auto kind = d != nullptr ? d->kind : l.value("kind", "");
      const auto max = d != nullptr && !d->max.empty()
                           ? d->max
                           : std::to_string(l.value("max", uint64_t{0}));
      const auto source = d != nullptr ? d->source : l.value("source", "");
      const bool writable =
          d != nullptr ? d->writable : l.value("writable", false);
      std::string state = "loaded", state_text = "loaded";
      if (d == nullptr) {
        state = "deleted";
        state_text = "deleted in your candidate";
      } else if (!is_loaded) {
        state = "new";
        state_text = fd_up ? (dirty ? "in your candidate, not applied"
                                    : "declared, not loaded")
                           : "fd is not answering";
      } else if (d->kind != l.value("kind", "") ||
                 d->max != std::to_string(l.value("max", uint64_t{0})) ||
                 (learned &&
                  d->ttl != std::to_string(l.value("ttl_s", uint64_t{0}))) ||
                 (!learned && (d->source != l.value("source", "") ||
                               d->writable !=
                                   l.value("writable", false)))) {
        state = "changed";
        state_text = "changed in your candidate";
      }
      int reads = 0, writes = 0;
      for (const auto& r : TableReferences(text, name)) {
        (r.writes ? writes : reads)++;
      }
      const auto feed =
          d != nullptr && !d->alias_of.empty()
              ? "another name for " + d->alias_of
              : learned ? std::string("learned: written by remember rules")
                        : writable ? "by hand and from " + source
                                   : "fed from " + source;
      if (selected.empty() || name == want) selected = name;
      rows.push_back(
          {{"name", name},
           {"kind", kind},
           {"max", max},
           {"ttl", learned ? (d != nullptr ? d->ttl
                                           : std::to_string(l.value(
                                                 "ttl_s", uint64_t{0}))) +
                                 " s"
                           : std::string("\u2013")},
           {"feed", feed},
           {"learned", learned},
           {"writable", writable},
           {"source", source},
           {"run_writable", is_loaded && l.value("writable", false)},
           {"entries", is_loaded && l.contains("count")
                           ? FormatCount(l.value("count", uint64_t{0}))
                           : std::string("\u2013")},
           {"entries_n", is_loaded && l.contains("count")
                             ? std::to_string(l.value("count", uint64_t{0}))
                             : std::string()},
           {"reads", reads},
           {"writes", writes},
           {"state", state},
           {"state_text", state_text},
           {"loaded", is_loaded},
           {"last", is_loaded && l.value("last_write", int64_t{0}) > 0
                        ? std::format("{} at {}", l.value("last_op", "write"),
                                      TimeOfDay(l.value("last_write",
                                                        int64_t{0})))
                        : is_loaded && l.value("loaded_at", int64_t{0}) > 0
                              ? "loaded at " + TimeOfDay(l.value(
                                                   "loaded_at", int64_t{0}))
                              : std::string("\u2013")}});
    };
    for (const auto& d : declared) add_row(d.name, &d, loaded_row(d.name));
    for (const auto& l : loaded) {
      const auto name = l.value("name", "");
      const bool still = std::any_of(
          declared.begin(), declared.end(),
          [&](const auto& d) { return d.name == name; });
      if (!still) add_row(name, nullptr, l);
    }
    const bool role_may = MayChange(who.role);
    for (auto& r : rows) {
      r["selected"] = r["name"] == selected;
      // What the row offers, in words: the way into its entries.
      const bool on_box = r.value("loaded", false);
      const bool fill = role_may && on_box && !r.value("learned", false) &&
                        r.value("run_writable", false);
      r["action"] = !on_box && r.value("state", "") == "new" && dirty &&
                            data.value("may_change", false)
                        ? "Review"
                        : fill ? "Add entries" : "Entries";
      r["action_href"] =
          r["action"] == "Review"
              ? std::string("/changes/pending")
              // No fragment where the entry field takes the focus: a
              // browser that scrolls to one takes the focus away again.
              : std::format("/policy/tables?table={}{}",
                            r.value("name", ""),
                            fill ? "&do=add" : "#entries");
    }
    data["tables"] = rows;
    data["fd_up"] = fd_up;
    data["fd_error"] = fd_up ? std::string() : listed.error;
    data["kinds_json"] = TableKinds().dump();
    json names = json::array();
    for (const auto& d : declared) names.push_back(d.name);
    data["names_json"] = names.dump();
    data["has_selected"] = !selected.empty();
    if (selected.empty()) return data;

    // ---- the selected table
    json sel;
    for (const auto& r : rows) {
      if (r["name"] == selected) sel = r;
    }
    const TableDecl* decl = nullptr;
    for (const auto& d : declared) {
      if (d.name == selected) decl = &d;
    }
    sel["declared"] = decl != nullptr;
    sel["editable"] = decl != nullptr && decl->alias_of.empty();
    sel["simple"] = decl != nullptr && decl->simple;
    sel["line"] = decl != nullptr ? decl->line : 0;
    sel["decl_json"] =
        decl != nullptr
            ? json{{"name", decl->name}, {"kind", decl->kind},
                   {"max", decl->max}, {"ttl", decl->ttl},
                   {"source", decl->source}, {"writable", decl->writable}}
                  .dump()
            : std::string("{}");
    sel["fwl"] = decl != nullptr ? RenderTable(*decl) : std::string();
    json refs = json::array();
    for (const auto& r : TableReferences(text, selected)) {
      refs.push_back(RefJson(r, view));
    }
    sel["refs"] = refs;
    // Entries are the running policy's, whatever the candidate says.
    const auto q = Param(req, "q");
    const int page = std::max(1, std::atoi(Param(req, "page").c_str()));
    constexpr size_t kPage = 100;
    json entries = json::array();
    size_t matched = 0, total = 0;
    bool truncated = false;
    if (sel.value("loaded", false)) {
      const auto full = LoadedTable(selected, true);
      if (full.is_object()) {
        truncated = full.value("truncated", false);
        const bool learned = sel.value("learned", false);
        const auto& list = learned ? full.value("remembered", json::array())
                                   : full.value("entries", json::array());
        total = list.size();
        for (const auto& e : list) {
          const auto entry = e.is_string() ? e.get<std::string>()
                                           : e.value("entry", "");
          if (!q.empty() && entry.find(q) == std::string::npos) continue;
          ++matched;
          if (matched <= (static_cast<size_t>(page) - 1) * kPage ||
              entries.size() >= kPage) {
            continue;
          }
          entries.push_back(
              {{"entry", entry},
               {"age", e.is_object()
                           ? FormatDuration(e.value("age_s", int64_t{0}))
                           : std::string()},
               {"left", e.is_object()
                            ? FormatDuration(e.value("expires_in_s",
                                                     int64_t{0}))
                            : std::string()}});
        }
      }
    }
    const size_t pages = std::max<size_t>(1, (matched + kPage - 1) / kPage);
    sel["rows"] = entries;
    sel["q"] = q;
    sel["matched"] = matched;
    sel["total"] = total;
    sel["truncated"] = truncated;
    sel["page"] = page;
    sel["pages"] = pages;
    sel["prev"] = page > 1 ? page - 1 : 0;
    sel["next"] = static_cast<size_t>(page) < pages ? page + 1 : 0;
    EntryFacts facts;
    facts.may_change = MayChange(who.role);
    facts.may_declare = data.value("may_change", false);
    facts.fd_up = fd_up;
    facts.loaded = sel.value("loaded", false);
    facts.declared = decl != nullptr;
    facts.simple = decl != nullptr && decl->simple &&
                   decl->alias_of.empty();
    facts.learned = sel.value("learned", false);
    facts.run_writable = sel.value("run_writable", false);
    facts.cand_writable = decl != nullptr && decl->writable;
    facts.dirty = dirty;
    facts.source = sel.value("source", "");
    const auto access = EntriesAccess(facts);
    sel["can_write"] = access.can_write;
    sel["can_forget"] = access.can_forget;
    sel["can_reload"] = access.can_reload;
    sel["can_declare"] = facts.may_declare;
    sel["why_no_write"] = access.why;
    sel["step"] = access.step;
    // The declaration as it would be with `writable = true`, for the
    // step that makes a fed table one a person can fill.
    sel["writable_body"] =
        decl != nullptr
            ? json{{"op", "replace"}, {"name", decl->name},
                   {"kind", decl->kind}, {"max", decl->max},
                   {"ttl", ""}, {"source", decl->source},
                   {"writable", "true"}}
                  .dump()
            : std::string("{}");
    const auto hint = HintForKind(sel.value("kind", ""));
    sel["example"] = hint.example;
    sel["entry_words"] = hint.words;
    sel["focus_add"] = Param(req, "do") == "add" && access.can_write;
    data["sel"] = sel;
    return data;
  }

  /// Declare, change or delete a table: an edit of the candidate.
  auto DeclareTable(const crow::request& req) -> crow::response {
    const auto who = WhoOf(req);
    if (!MayChange(who.role)) {
      return Failed("your role may look and may not change anything", 403);
    }
    const auto body = BodyJson(req);
    const auto op = Field(body, "op");
    const auto text = changes_.Text(who.user);
    const auto kinds = TableKindNames();
    const auto decl = TableFromForm(body);
    std::expected<BuilderEdit, std::string> edit =
        std::unexpected(std::string("what should be done to the table?"));
    if (op == "add") {
      edit = AddTable(text, decl, kinds);
    } else if (op == "replace") {
      edit = ReplaceTable(text, decl.name, decl, kinds);
    } else if (op == "remove") {
      edit = RemoveTable(text, decl.name);
    }
    if (!edit) return Failed(edit.error());
    if (!edit->summary.empty()) {
      const auto saved = changes_.Save(who, edit->document, edit->summary);
      if (!saved) return Failed(saved.error());
    }
    return Done(op == "remove" ? std::string("/policy/tables")
                               : "/policy/tables?table=" + decl.name);
  }

  /// Add, remove, replace, reload or forget entries: fd does it at
  /// once, on the running policy. No candidate, no confirm window.
  auto WriteEntries(const crow::request& req) -> crow::response {
    const auto who = WhoOf(req);
    if (!MayChange(who.role)) {
      return Failed("your role may look and may not change anything", 403);
    }
    const auto body = BodyJson(req);
    const auto op = Field(body, "op");
    const auto table = Field(body, "table");
    const auto row = LoadedTable(table, false);
    if (!row.is_object()) {
      return Failed(std::format(
          "table {} is not in the running policy: there is nothing to "
          "write to until the policy that declares it is applied",
          table));
    }
    const auto kind = row.value("kind", "");
    const bool learned = row.value("lifetime", "") == "learned";
    f::Cmd cmd = f::Cmd::kTableAdd;
    if (op == "add") {
      cmd = f::Cmd::kTableAdd;
    } else if (op == "remove") {
      cmd = f::Cmd::kTableDel;
    } else if (op == "replace") {
      cmd = f::Cmd::kTableReplace;
    } else if (op == "reload") {
      cmd = f::Cmd::kTableReload;
    } else if (op == "forget") {
      cmd = f::Cmd::kTableForget;
    } else {
      return Failed("what should be done to the entries?");
    }
    if (learned != (op == "forget")) {
      return Failed(learned ? "rules write this table: an entry can only "
                              "be forgotten"
                            : "forgetting is for a table rules write; "
                              "remove the entry instead");
    }
    json parsed = {{"accepted", json::array()}, {"refused", json::array()}};
    if (op != "reload") {
      const auto pasted = Field(body, "text");
      if (pasted.size() > 4 * 1024 * 1024) {
        return Failed("more than 4 MiB of entries is not a list to paste");
      }
      parsed = ParseEntries(kind, pasted);
      const auto n_refused = parsed["refused"].size();
      // Replacing with part of a list would delete what the refused
      // lines were meant to keep: all of it or none.
      if (op == "replace" && n_refused > 0) {
        return JsonReply(
            {{"ok", false},
             {"error", std::format("{} line(s) are not entries of a {} "
                                   "table, so nothing was replaced",
                                   n_refused, kind)},
             {"refused", parsed["refused"]}});
      }
      if (parsed["accepted"].empty() && op != "replace") {
        return JsonReply(
            {{"ok", false},
             {"error", n_refused > 0
                           ? std::format("none of the {} line(s) is an "
                                         "entry of a {} table",
                                         n_refused, kind)
                           : std::string("there is no entry in that")},
             {"refused", parsed["refused"]}});
      }
    }
    json payload = {{"table", table}};
    if (op != "reload") payload["entries"] = parsed["accepted"];
    if (op == "replace" && Field(body, "force") == "true") {
      payload["force"] = true;
    }
    const auto reply = AskDaemon(cfg_.fd_socket, cmd, payload.dump(), 10000,
                                 Ask::kCommand);
    if (!reply.ok) return Failed(reply.error);
    if (reply.body.is_object() && reply.body.contains("error")) {
      return JsonReply({{"ok", false},
                        {"error", "fd refused: " +
                                      reply.body.value("error", "")},
                        {"refused", parsed["refused"]}});
    }
    const auto n = parsed["accepted"].size();
    std::string sample;
    for (size_t i = 0; i < n && i < 3; ++i) {
      sample += (sample.empty() ? "" : ", ") +
                parsed["accepted"][i].get<std::string>();
    }
    if (n > 3) sample += ", ...";
    changes_.Record(
        who, "table " + op,
        op == "reload" ? table + ": re-read from its source"
                       : std::format("{}: {} entr{} ({})", table, n,
                                     n == 1 ? "y" : "ies", sample));
    return JsonReply({{"ok", true},
                      {"op", op},
                      {"table", table},
                      {"accepted", n},
                      {"refused", parsed["refused"]},
                      {"fd", reply.body}});
  }

  /// The zones of the policy as it is loaded, for a picker: each with
  /// its ports, or what kind of zone it is.
  auto ZoneOptions() -> json {
    json out = json::array();
    for (const auto& z : ReadPolicyZones(changes_.Live())) {
      std::string ports, keys;
      for (size_t i = 0; i < z.interfaces.size(); ++i) {
        keys += (i > 0 ? " " : "") + z.interfaces[i];
        if (i < 3) ports += (i > 0 ? ", " : "") + z.interfaces[i];
      }
      if (z.interfaces.size() > 3) {
        ports += std::format(" +{}", z.interfaces.size() - 3);
      }
      out.push_back({{"value", z.name},
                     {"label", z.name},
                     {"sub", z.endpoints ? std::string("endpoints") : ports},
                     {"keys", keys}});
    }
    return out;
  }

  // ---- Network: interfaces --------------------------------------------------

  /// The kernel's devices with their addresses.
  static auto KernelNow() -> std::vector<KernelIface> {
    auto k = ReadKernelInterfaces();
    AddAddresses(&k);
    return k;
  }

  /// Everything the Interfaces page shows; with `selected`, also what
  /// the panel for that one interface needs.
  /// What networkd holds for one port that is a DHCP client, asked
  /// with `networkctl status <iface> --json=short` and kept for a few
  /// seconds: every open DHCP page asks.
  auto UplinkOf(const std::string& iface, const std::string& zone)
      -> UplinkLease {
    const auto now = std::chrono::steady_clock::now();
    {
      std::lock_guard<std::mutex> lk(uplink_mu_);
      const auto it = uplinks_.find(iface);
      if (it != uplinks_.end() &&
          now - it->second.first < std::chrono::seconds(5)) {
        return it->second.second;
      }
    }
    struct timespec ts {};
    clock_gettime(CLOCK_BOOTTIME, &ts);
    const auto boot_usec = static_cast<int64_t>(ts.tv_sec) * 1000000 +
                           ts.tv_nsec / 1000;
    // Without a networkd to ask (or a bus to ask it over) the tool
    // says so on stderr and exits non-zero: no lease is claimed.
    const auto asked =
        RunTool({"networkctl", "status", iface, "--json=short"});
    auto lease = ParseUplinkLease(
        asked.rc == 0 ? asked.out : std::string(), boot_usec);
    lease.iface = iface;
    lease.zone = zone;
    std::lock_guard<std::mutex> lk(uplink_mu_);
    uplinks_[iface] = {now, lease};
    return lease;
  }

  /// Network, DHCP. `whole` is false for the lease list's own
  /// refresh, which asks networkd nothing.
  auto DhcpData(const crow::request& req, bool whole) -> json {
    const auto who = WhoOf(req);
    DhcpPageInput in;
    in.system_text = system_.Text(who.user);
    in.system_live = system_.LiveText();
    in.now_s = static_cast<int64_t>(std::time(nullptr));
    if (const auto live =
            ::f::sysconfig::ParseSystemConfigString(in.system_live)) {
      ::f::lease::ViewOptions opts;
      // Looking is not an observation of the network: the device
      // journal is `einheit-f show leases`'s to write.
      opts.record = false;
      in.report = ::f::lease::CollectDevices(*live, opts, in.now_s);
      if (whole) {
        for (const auto& i : live->interfaces) {
          if (i.mode != ::f::sysconfig::AddressMode::kDhcpClient) continue;
          in.uplinks.push_back(UplinkOf(i.name, i.zone));
        }
      }
    }
    auto data = DhcpPageView(in);
    SystemPageCommon(who, &data);
    return data;
  }

  /// What every page of the system configuration says about the
  /// caller's candidate and about f-confd: whether they may change it
  /// and why not, the candidate, a change that waits, the daemon.
  auto SystemPageCommon(const Who& who, json* data) -> void {
    const auto unwritable = system_.Unwritable();
    const bool role_may = MayChange(who.role);
    (*data)["may_system"] =
        role_may && unwritable.empty() &&
        ConsoleAllows("/network/review", CurrentFeatures());
    (*data)["system_why"] =
        !role_may ? std::string("Your role (") +
                        (who.role.empty() ? "none" : who.role) +
                        ") may look and may not change anything."
                  : unwritable;
    (*data)["sys_candidate"] = system_.Candidate(who.user);
    (*data)["net_pending"] = SystemPending().is_object();
    const auto status = system_.Status();
    (*data)["confd_up"] = status.value("up", false);
    (*data)["confd_error"] = status.value("error", std::string());
    (*data)["system_file"] =
        std::filesystem::path(cfg_.system_config).filename().string();
  }

  /// Settings, Monitoring: the live endpoint and where it listens, the
  /// candidate's settings for the form, and who may change what.
  auto MonitoringData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    namespace sc = ::f::sysconfig;
    const auto live = sc::ParseSystemConfigString(system_.LiveText());
    const auto cand = sc::ParseSystemConfigString(system_.Text(who.user));
    const auto lm = live ? live->metrics : sc::MetricsConfig{};
    const auto cm = cand ? cand->metrics : lm;
    const bool feature =
        CurrentFeatures().Enabled(sc::Feature::kMetrics);
    // The policy as the compiler reads it: one file, or a policy
    // directory's files assembled (an ifstream on a directory throws).
    const auto files = ::f::policy::ReadPolicySource(console_.SourcePath());
    const std::string policy =
        files ? ::f::policy::PolicyText(*files) : std::string();
    const auto listen = ChooseListen(policy,
                                     static_cast<std::uint16_t>(lm.port),
                                     feature, KernelAddressesOf);
    json data;
    data["parses"] = cand.has_value();
    data["error"] =
        cand || cand.error().diagnostics.empty()
            ? std::string(cand ? "" : "the configuration does not parse")
            : cand.error().diagnostics.front().Format();
    data["live"] = MetricsView(lm, feature,
                               listen.zone.empty() ? std::string()
                                                   : listen.address,
                               listen.zone, listen.why);
    data["form"] = {{"enabled", cm.enabled ? "on" : "off"},
                    {"port", cm.port},
                    {"bind", cm.bind.empty() ? "management" : cm.bind},
                    {"tls", cm.tls ? "on" : "off"},
                    {"auth", cm.auth ? "on" : "off"}};
    data["candidate_differs"] =
        cm.enabled != lm.enabled || cm.port != lm.port ||
        cm.bind != lm.bind || cm.tls != lm.tls || cm.auth != lm.auth;
    data["is_admin"] = who.role == "admin";
    // What the logs and records take, from f-confd, and their limits.
    json disk = nullptr;
    if (const auto got = confd_.Ask(who, "observe", {}, "");
        got.reached && got.ok) {
      const auto j = json::parse(got.data, nullptr, false);
      if (j.is_object() && j.contains("disk")) disk = j["disk"];
    }
    json rows = json::array();
    if (disk.is_object()) {
      for (const auto& c : disk.value("categories", json::array())) {
        const auto bytes = c.value("bytes", uint64_t{0});
        const auto limit = c.value("limit", uint64_t{0});
        rows.push_back(
            {{"name", c.value("name", "")},
             {"path", c.value("path", "")},
             {"bytes", FormatBytes(bytes)},
             {"limit", limit > 0 ? FormatBytes(limit) : std::string()},
             {"state", limit > 0 && bytes * 10 > limit * 9 ? "warn" : ""}});
      }
    }
    data["disk"] = rows;
    data["disk_known"] = disk.is_object();
    data["disk_tight"] = disk.is_object() && disk.value("tight", false);
    data["disk_free"] = disk.is_object()
                            ? FormatBytes(disk.value("free_bytes",
                                                     uint64_t{0}))
                            : std::string();
    const auto ret = cand ? cand->retention : ::f::sysconfig::LogRetention{};
    const auto lim = ::f::sysconfig::ResolveRetention(ret);
    auto field = [](int v) { return v == 0 ? std::string() : std::to_string(v); };
    data["retention"] = {
        {"journal_mb", field(ret.journal_mb)},
        {"journal_days", field(ret.journal_days)},
        {"file_mb", field(ret.file_mb)},
        {"keep", field(ret.keep)},
        {"history_mb", field(ret.history_mb)},
        {"snapshots", field(ret.snapshots)}};
    data["retention_default"] = {
        {"journal_mb", 200}, {"journal_days", 90}, {"file_mb", 4},
        {"keep", 5}, {"history_mb", 64}, {"snapshots", 100}};
    (void)lim;
    SystemPageCommon(who, &data);
    return data;
  }

  /// Network, NTP. The clock's state is asked of the kernel and of
  /// chronyd at most every five seconds: every open page asks.
  auto NtpData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    const auto live_text = system_.LiveText();
    ::f::sysconfig::TimeStatus clock;
    {
      std::lock_guard<std::mutex> lk(clock_mu_);
      const auto now = std::chrono::steady_clock::now();
      if (!clock_read_ || now - clock_at_ > std::chrono::seconds(5)) {
        const auto live =
            ::f::sysconfig::ParseSystemConfigString(live_text);
        clock_ = ::f::sysconfig::QueryTime(
            live ? *live : ::f::sysconfig::SystemConfig{},
            ::f::sysconfig::TimeSource{});
        clock_at_ = now;
        clock_read_ = true;
      }
      clock = clock_;
    }
    auto data = NtpPageView(system_.Text(who.user), live_text, clock);
    SystemPageCommon(who, &data);
    return data;
  }

  /// Network, Routes: with the kernel's own tables, read from /proc.
  auto RoutesData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    const auto v4 = ReadWhole("/proc/net/route");
    json kernel = ParseKernelRoutes4(v4);
    for (auto& row : ParseKernelRoutes6(ReadWhole("/proc/net/ipv6_route"))) {
      kernel.push_back(std::move(row));
    }
    auto data = RoutesPageView(system_.Text(who.user), system_.LiveText(),
                               kernel, !v4.empty());
    SystemPageCommon(who, &data);
    return data;
  }

  /// Traffic, Leases: the history, the watch on the lease file that
  /// fills it, the makers' list, and the stream that tells an open
  /// page a lease changed. The stream is an EventStream of its own on
  /// its own route: what it carries is only a version, so every page
  /// fetches its rows with its own session, its own role and its own
  /// filter, and no other page is sent a fragment it has no place for.
  auto StartLeases(const ui::render::TemplateEngine& eng, ui::App& app)
      -> void {
    lease_stream_ = std::make_unique<ui::EventStream>(eng);
    lease_stream_->Bind(ui::TopicBinding{.topic = "fw.leases",
                                         .fragment = "fw/leases_tick",
                                         .swap_target = "leases-tick"});
    const auto dir = std::filesystem::path(cfg_.state_dir) / "leases";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    lease_history_ =
        std::make_unique<LeaseHistory>((dir / "events.jsonl").string());
    lease_history_->Load(NowS());
    oui_ = OuiTable::LoadFirst(OuiPaths());
    const std::string path = ::f::lease::kLeaseFilePath;
    lease_watch_ = std::make_unique<LeaseWatch>(
        path,
        [path]() -> std::optional<std::vector<::f::lease::Lease>> {
          auto got = ::f::lease::ReadLeases(path);
          if (!got) {
            // No file is no lease; a file that cannot be read is not.
            if (got.error().code == ::f::lease::LeaseError::kAbsent) {
              return std::vector<::f::lease::Lease>{};
            }
            return std::nullopt;
          }
          return std::move(got->leases);
        },
        [] { return static_cast<std::int64_t>(std::time(nullptr)); },
        lease_history_.get());
    // Whatever the features say now: features.yaml is read again when
    // it changes, and the gate decides what is served. Without a lease
    // file the watch only learns that there is none.
    lease_watch_->Start([this](std::uint64_t v) {
      (void)lease_stream_->Publish("fw.leases", json{{"v", v}});
    });
    CROW_WEBSOCKET_ROUTE(app, "/traffic/leases/events")
        .onaccept([&app](const crow::request& req, void** /*data*/) {
          return ui::auth::UpgradeAllowed(ui::auth::GateOf(app), req) &&
                 ConsoleAllows("/traffic/leases/events", CurrentFeatures());
        })
        .onopen([this](crow::websocket::connection& conn) {
          try {
            lease_stream_->OnOpen(conn);
          } catch (...) {
          }
        })
        .onclose([this](crow::websocket::connection& conn,
                        const std::string& /*reason*/, uint16_t /*code*/) {
          try {
            lease_stream_->OnClose(conn);
          } catch (...) {
          }
        })
        .onmessage([](crow::websocket::connection& /*conn*/,
                      const std::string& /*data*/, bool /*binary*/) {});
  }

  /// The change log's rotation, from logging.retention of the running
  /// system configuration.
  auto LogLimits() -> RotationLimits {
    const auto live =
        ::f::sysconfig::ParseSystemConfigString(system_.LiveText());
    const auto l = ::f::sysconfig::ResolveRetention(
        live ? live->retention : ::f::sysconfig::LogRetention{});
    return {.max_bytes = static_cast<uint64_t>(l.file_mb) << 20,
            .keep = l.keep};
  }

  /// The journal of f's units through f-confd's `journal` verb: the
  /// answer, or why there is none.
  auto AskJournal(const Who& who,
                  std::map<std::string, std::string> flags)
      -> std::pair<json, std::string> {
    const auto got = confd_.Ask(who, "journal", {}, "", std::move(flags));
    if (!got.reached) {
      return {json::object(),
              "f-confd, which reads the journal for the console, is not "
              "answering"};
    }
    if (!got.ok) return {json::object(), got.error};
    auto j = json::parse(got.data, nullptr, false);
    if (!j.is_object()) return {json::object(), "f-confd's answer is not "
                                                "the journal"};
    return {j, ""};
  }

  auto LogFilterOf(const crow::request& req) -> LogFilter {
    return ParseLogFilter(ParamList(req, "unit"), Param(req, "prio"),
                          Param(req, "range"), Param(req, "q"), NowS(),
                          Param(req, "from"), Param(req, "to"));
  }

  /// How many days the journal keeps a line, for the picker's calendar.
  auto JournalDays() -> int {
    const auto live =
        ::f::sysconfig::ParseSystemConfigString(system_.LiveText());
    return ::f::sysconfig::ResolveRetention(
               live ? live->retention : ::f::sysconfig::LogRetention{})
        .journal_days;
  }

  /// Settings, Logs. The page, its rows after a cursor, an export, and
  /// the stream on which an open page is told new lines are there.
  auto StartLogs(const ui::render::TemplateEngine& eng, ui::App& app)
      -> void {
    logs_stream_ = std::make_unique<ui::EventStream>(eng);
    logs_stream_->Bind(ui::TopicBinding{.topic = "fw.logs",
                                        .fragment = "fw/leases_tick",
                                        .swap_target = "logs-tick"});
    CROW_ROUTE(app, "/settings/logs")
    ([&eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      // Logs carry addresses and user names: an operator's and an
      // admin's, not a viewer's.
      if (!MayChange(WhoOf(req).role)) {
        return Failed("the logs are an operator's or an admin's to read",
                      403);
      }
      auto f = LogFilterOf(req);
      f.journal_days = JournalDays();
      const auto [answer, error] =
          AskJournal(WhoOf(req), LogFlags(f, NowS(), 500, ""));
      return Page(eng, req, "fw/logs", LogsView(f, answer, error, NowS()),
                  "Logs",
                  "system.logs", "system", {"box", "settings", "logs"},
                  {"/brand/tail.js", "/brand/logs.js"});
    });
    CROW_ROUTE(app, "/settings/logs/rows")
    ([&eng, this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      // Logs carry addresses and user names: an operator's and an
      // admin's, not a viewer's.
      if (!MayChange(WhoOf(req).role)) {
        return Failed("the logs are an operator's or an admin's to read",
                      403);
      }
      const auto f = LogFilterOf(req);
      const auto after = Param(req, "after");
      const auto [answer, error] =
          AskJournal(WhoOf(req), LogFlags(f, NowS(), 500, after));
      if (!error.empty()) return Failed(error, 502);
      const auto rows = LogRows(answer);
      std::string html;
      if (!rows.empty()) {
        auto r = eng.Render("fw/logs_rows", json{{"rows", rows}});
        if (r) html = *r;
      }
      return JsonReply({{"ok", true},
                        {"html", html},
                        {"count", rows.size()},
                        {"cursor", answer.value("cursor", after)}});
    });
    CROW_ROUTE(app, "/settings/logs/export")
    ([this](const crow::request& req) {
      if (auto no = Refused(*eng_, req)) return std::move(*no);
      // Logs carry addresses and user names: an operator's and an
      // admin's, not a viewer's.
      if (!MayChange(WhoOf(req).role)) {
        return Failed("the logs are an operator's or an admin's to read",
                      403);
      }
      {
        std::lock_guard<std::mutex> lk(log_test_mu_);
        const auto now = std::chrono::steady_clock::now();
        if (now < export_next_) {
          return Failed("an export was made a moment ago", 429);
        }
        export_next_ = now + std::chrono::seconds(2);
      }
      const auto f = LogFilterOf(req);
      const auto format = Param(req, "format") == "json" ? "json" : "text";
      const auto [answer, error] = AskJournal(
          WhoOf(req), LogFlags(f, NowS(), ::f::confd::kJournalMost, ""));
      if (!error.empty()) return Failed(error, 502);
      crow::response r{200, LogExport(answer, format)};
      r.set_header("Content-Type", std::string(format) == "json"
                                       ? "application/x-ndjson"
                                       : "text/plain; charset=utf-8");
      r.set_header("Content-Disposition",
                   std::format("attachment; filename=\"f-logs-{}.{}\"",
                               NowS(), std::string(format) == "json"
                                           ? "jsonl"
                                           : "log"));
      return r;
    });
    CROW_WEBSOCKET_ROUTE(app, "/settings/logs/events")
        .onaccept([&app](const crow::request& req, void** /*data*/) {
          return ui::auth::UpgradeAllowed(ui::auth::GateOf(app), req) &&
                 ConsoleAllows("/settings/logs/events", CurrentFeatures());
        })
        .onopen([this](crow::websocket::connection& conn) {
          try {
            logs_stream_->OnOpen(conn);
          } catch (...) {
          }
        })
        .onclose([this](crow::websocket::connection& conn,
                        const std::string& /*reason*/, uint16_t /*code*/) {
          try {
            logs_stream_->OnClose(conn);
          } catch (...) {
          }
        })
        .onmessage([](crow::websocket::connection& /*conn*/,
                      const std::string& /*data*/, bool /*binary*/) {});
    // Asks f-confd for what is newer than the last line it saw, every
    // two seconds, and only while a page listens: a box nobody watches
    // runs no journalctl for the console.
    logs_watch_ = std::thread([this] {
      const Who self{.user = "console", .role = "viewer", .from = ""};
      std::string cursor;
      std::uint64_t v = 0;
      for (int tick = 0; !logs_stop_.load(); ++tick) {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        if (tick % 8 != 0) continue;
        if (logs_stream_->SubscriberCount() == 0) {
          cursor.clear();
          continue;
        }
        std::map<std::string, std::string> flags = {
            {"priority", "7"}, {"limit", cursor.empty() ? "1" : "100"}};
        if (!cursor.empty()) flags["after"] = cursor;
        const auto [answer, error] = AskJournal(self, flags);
        if (!error.empty()) continue;
        const auto next = answer.value("cursor", std::string());
        const bool fresh = !cursor.empty() && !next.empty();
        if (!next.empty()) cursor = next;
        if (fresh) {
          (void)logs_stream_->Publish("fw.logs", json{{"v", ++v}});
        }
      }
    });
  }

  /// The box as a plan is decided against: its programs, its own
  /// addresses with their networks and zones (read from the kernel,
  /// so an address f does not manage counts too), its DNS forwarder
  /// and the forwarder's upstreams.
  auto ToolEnvNow() -> ToolEnv {
    ToolEnv env;
    env.program = [](const std::string& name) {
      return FindToolProgram(name);
    };
    const auto cfg =
        ::f::sysconfig::ParseSystemConfigString(system_.LiveText());
    const auto zone_of = [&cfg](const std::string& iface) -> std::string {
      if (!cfg) return {};
      const auto* i = cfg->FindInterface(iface);
      return i ? i->zone : std::string();
    };
    ifaddrs* all = nullptr;
    if (getifaddrs(&all) == 0) {
      for (auto* a = all; a != nullptr; a = a->ifa_next) {
        if (a->ifa_addr == nullptr || a->ifa_netmask == nullptr) continue;
        const int fam = a->ifa_addr->sa_family;
        if (fam != AF_INET && fam != AF_INET6) continue;
        char buf[INET6_ADDRSTRLEN] = {};
        int prefix = 0;
        if (fam == AF_INET) {
          const auto* sa = reinterpret_cast<sockaddr_in*>(a->ifa_addr);
          const auto* nm = reinterpret_cast<sockaddr_in*>(a->ifa_netmask);
          inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf));
          prefix = __builtin_popcount(nm->sin_addr.s_addr);
        } else {
          const auto* sa = reinterpret_cast<sockaddr_in6*>(a->ifa_addr);
          const auto* nm = reinterpret_cast<sockaddr_in6*>(a->ifa_netmask);
          inet_ntop(AF_INET6, &sa->sin6_addr, buf, sizeof(buf));
          for (const auto byte : nm->sin6_addr.s6_addr) {
            prefix += __builtin_popcount(byte);
          }
        }
        env.nets.push_back({buf, prefix, a->ifa_name, zone_of(a->ifa_name)});
      }
      freeifaddrs(all);
    }
    if (cfg && !cfg->dns.empty()) {
      for (const auto& d : cfg->dns) {
        for (const auto& u : d.upstreams) {
          if (std::find(env.upstreams.begin(), env.upstreams.end(), u) ==
              env.upstreams.end()) {
            env.upstreams.push_back(u);
          }
        }
        for (const auto& n : env.nets) {
          if (env.forwarder.empty() && n.zone == d.bind.zone &&
              n.address.find(':') == std::string::npos) {
            env.forwarder = n.address;
          }
        }
      }
    }
    env.resolve = [](const std::string& name) {
      std::vector<std::string> out;
      addrinfo hints{};
      hints.ai_socktype = SOCK_STREAM;
      addrinfo* res = nullptr;
      if (getaddrinfo(name.c_str(), nullptr, &hints, &res) != 0) return out;
      for (auto* r = res; r != nullptr && out.size() < 4; r = r->ai_next) {
        char buf[INET6_ADDRSTRLEN] = {};
        const void* at =
            r->ai_family == AF_INET
                ? static_cast<const void*>(
                      &reinterpret_cast<sockaddr_in*>(r->ai_addr)->sin_addr)
                : static_cast<const void*>(
                      &reinterpret_cast<sockaddr_in6*>(r->ai_addr)
                           ->sin6_addr);
        if (inet_ntop(r->ai_family, at, buf, sizeof(buf)) != nullptr) {
          out.emplace_back(buf);
        }
      }
      freeaddrinfo(res);
      return out;
    };
    return env;
  }

  /// Start a run of a tool for `who` from what a form said: the run's
  /// id, or why not with the status to answer.
  auto StartTool(const Who& who, const json& form) -> json {
    if (!MayChange(who.role)) {
      return {{"ok", false},
              {"status", 403},
              {"error", "running a program on the box is an operator's "
                        "or an admin's; your role may look"}};
    }
    if (Field(form, "tool") == "scan" && who.role != "admin") {
      return {{"ok", false},
              {"status", 403},
              {"error", "a port scan is an admin's"}};
    }
    auto plan = PlanTool(form, ToolEnvNow());
    if (!plan) {
      return {{"ok", false}, {"status", 400}, {"error", plan.error()}};
    }
    const auto id = tools_->Start(*plan, {who.user, who.role, who.from});
    if (!id) return {{"ok", false}, {"status", 429}, {"error", id.error()}};
    // Every run is on the change log and in the journal; a scan of
    // what is not the box's own says so in both.
    const auto what = plan->outside
                          ? "diagnostic, outside my networks"
                          : "diagnostic";
    changes_.Record(who, what, plan->words);
    spdlog::info("tool run {} by {} ({}) from {}{}: {}", *id, who.user,
                 who.role, who.from,
                 plan->outside ? ", outside the box's networks" : "",
                 plan->words);
    return {{"ok", true}, {"id", *id}, {"words", plan->words},
            {"tool", plan->tool}, {"params", plan->params}};
  }

  /// One page's socket to its runs: who opened it, whether it has
  /// shown its token, and the run it is attached to.
  struct ToolSocket {
    ui::auth::UpgradeCaller caller;
    std::string from;
    bool shown = false;
    std::mutex mu;
    std::uint64_t handle = 0;
  };

  /// Network, Diagnostics: the runner, its history under the state
  /// directory, and the socket a page follows a run on.
  ///
  /// The socket is opened with the session (same origin, a live
  /// session, an operator or an admin: `UpgradeCallerOf`), and acts
  /// for nobody until the page has sent the session's CSRF token over
  /// it (`hello`). Every message after that asks the session again,
  /// so a logout or a removed account ends what the socket may do.
  ///
  ///   page -> box   {op: hello, csrf}
  ///                 {op: start, form: {...}}      a run, as /run
  ///                 {op: attach, id, from}        follow a run
  ///                 {op: stop, id}
  ///   box -> page   {type: line|note|event|gap|state, id, seq, ...}
  ///                 {type: started, id, words} {type: error, error}
  auto StartTools(ui::App& app) -> void {
    tools_ = std::make_unique<ToolRuns>(
        ToolLimits{},
        (std::filesystem::path(cfg_.state_dir) / "tools").string(),
        [](const ToolPlan& plan) { return MakeToolParser(plan); });
    tools_->Load();
    CROW_WEBSOCKET_ROUTE(app, "/network/diagnostics/stream")
        .onaccept([&app](const crow::request& req, void** data) {
          auto caller =
              ui::auth::UpgradeCallerOf(ui::auth::GateOf(app), req);
          if (!caller ||
              !MayChange(
                  std::string(ui::auth::RoleName(caller->principal.role))) ||
              !ConsoleAllows("/network/diagnostics/stream",
                             CurrentFeatures())) {
            return false;
          }
          auto* sock = new ToolSocket;
          sock->caller = std::move(*caller);
          sock->from = req.remote_ip_address;
          *data = sock;
          return true;
        })
        .onopen([](crow::websocket::connection& /*conn*/) {})
        .onclose([this](crow::websocket::connection& conn,
                        const std::string& /*reason*/, uint16_t /*code*/) {
          auto* sock = static_cast<ToolSocket*>(conn.userdata());
          if (sock == nullptr) return;
          {
            std::lock_guard<std::mutex> lk(sock->mu);
            tools_->Detach(sock->handle);
            sock->handle = 0;
          }
          conn.userdata(nullptr);
          delete sock;
        })
        .onmessage([this, &app](crow::websocket::connection& conn,
                                const std::string& data, bool binary) {
          auto* sock = static_cast<ToolSocket*>(conn.userdata());
          if (sock == nullptr || binary || data.size() > 16 * 1024) return;
          try {
            OnToolMessage(app, conn, *sock, data);
          } catch (...) {
            conn.send_text(json{{"type", "error"},
                                {"error", "the box could not read that"}}
                               .dump());
          }
        });
  }

  auto OnToolMessage(ui::App& app, crow::websocket::connection& conn,
                     ToolSocket& sock, const std::string& data) -> void {
    const auto say = [&conn](const json& m) { conn.send_text(m.dump()); };
    const auto msg = json::parse(data, nullptr, false);
    if (!msg.is_object()) return;
    const auto op = msg.value("op", std::string());
    // The session as it is now: a logout or a changed role ends what
    // this socket may do.
    const auto now =
        ui::auth::SessionPrincipal(ui::auth::GateOf(app), sock.caller.session);
    if (!now || !MayChange(std::string(ui::auth::RoleName(now->role)))) {
      say({{"type", "error"}, {"error", "your session ended"}});
      conn.close("session ended");
      return;
    }
    Who who{now->user, std::string(ui::auth::RoleName(now->role)), sock.from};
    if (op == "hello") {
      sock.shown = ui::auth::TokensEqual(msg.value("csrf", std::string()),
                                         sock.caller.csrf);
      if (!sock.shown) {
        say({{"type", "error"}, {"error", "this page's token is not "
                                          "this session's: reload it"}});
        conn.close("token");
      }
      return;
    }
    if (!sock.shown) return;
    if (op == "start") {
      const auto got = StartTool(who, msg.value("form", json::object()));
      if (!got.value("ok", false)) {
        say({{"type", "error"}, {"error", got.value("error", "")}});
        return;
      }
      say({{"type", "started"},
           {"id", got["id"]},
           {"words", got["words"]},
           {"tool", got["tool"]},
           {"params", got["params"]}});
      return;
    }
    if (op == "attach") {
      const auto id = msg.value("id", std::string());
      std::uint64_t from = 1;
      if (const auto it = msg.find("from");
          it != msg.end() && it->is_number_unsigned()) {
        from = it->get<std::uint64_t>();
      }
      std::lock_guard<std::mutex> lk(sock.mu);
      tools_->Detach(sock.handle);
      sock.handle = 0;
      const auto h = tools_->Attach(
          id, who.user, from,
          [&conn](const json& m) { conn.send_text(m.dump()); });
      if (!h) {
        say({{"type", "error"}, {"id", id}, {"error", h.error()}});
        return;
      }
      sock.handle = *h;
      return;
    }
    if (op == "stop") {
      const auto id = msg.value("id", std::string());
      if (tools_->Stop(id, who.user)) {
        changes_.Record(who, "diagnostic stopped", id);
      }
    }
  }

  /// One page's socket to its terminal.
  struct TermSocket {
    ui::auth::UpgradeCaller caller;
    std::string from;
    bool shown = false;
    std::mutex mu;
    std::string session;
    std::uint64_t handle = 0;
  };

  /// The terminal: the page, the caller's sessions, and the socket a
  /// page (the drawer on every page, or /terminal) types into and
  /// reads from. The session is f-terminal's (include/f/terminal.h),
  /// asked for with the caller's name and role as the session cookie
  /// says them, never as the page does.
  ///
  ///   page -> box   {op: hello, csrf}  {op: open, cols, rows}
  ///                 {op: attach, id, from}  {op: input, d}
  ///                 {op: resize, cols, rows}  {op: close}
  ///   box -> page   binary: 8 bytes of offset, then what the terminal
  ///                 printed; {type: opened|attached|ended|error, ...}
  auto StartTerminal(const ui::render::TemplateEngine& eng, ui::App& app)
      -> void {
    const auto socket = cfg_.terminal_socket;
    terminals_ = std::make_unique<TerminalSessions>(
        TerminalLimits{},
        [socket](const ::f::terminal::TerminalAsk& ask) {
          return ::f::terminal::Open(socket, ask);
        },
        [this](const json& e) {
          const Who who{e.value("user", ""), e.value("role", ""),
                        e.value("from", "")};
          if (e.value("event", "") == "opened") {
            changes_.Record(who, "terminal opened",
                            std::format("session {}, einheit-f pid {}",
                                        e.value("id", ""),
                                        e.value("pid", 0LL)));
            spdlog::info("terminal {} opened by {} ({}) from {}",
                         e.value("id", ""), who.user, who.role, who.from);
          } else {
            changes_.Record(who, "terminal ended",
                            std::format("session {} after {}s: {}",
                                        e.value("id", ""),
                                        e.value("seconds", 0LL),
                                        e.value("why", "")));
            spdlog::info("terminal {} of {} ended after {}s: {}",
                         e.value("id", ""), who.user,
                         e.value("seconds", 0LL), e.value("why", ""));
          }
        });
    CROW_ROUTE(app, "/terminal")
    ([&eng, this](const crow::request& req) {
      if (auto no = Refused(eng, req)) return std::move(*no);
      const auto who = WhoOf(req);
      json data = {{"may_run", MayChange(who.role)},
                   {"role", who.role},
                   {"user", who.user}};
      return Page(eng, req, "fw/terminal", std::move(data), "Terminal",
                  "system.terminal", "system", {"box", "terminal"});
    });
    CROW_ROUTE(app, "/terminal/sessions")
    ([&eng, this](const crow::request& req) {
      if (auto no = Refused(eng, req)) return std::move(*no);
      const auto who = WhoOf(req);
      if (!MayChange(who.role)) {
        return Failed("the terminal is an operator's or an admin's", 403);
      }
      return JsonReply(
          {{"ok", true}, {"sessions", terminals_->List(who.user)}});
    });
    CROW_WEBSOCKET_ROUTE(app, "/terminal/stream")
        .onaccept([&app](const crow::request& req, void** data) {
          auto caller =
              ui::auth::UpgradeCallerOf(ui::auth::GateOf(app), req);
          if (!caller ||
              !MayChange(
                  std::string(ui::auth::RoleName(caller->principal.role))) ||
              !ConsoleAllows("/terminal/stream", CurrentFeatures())) {
            return false;
          }
          auto* sock = new TermSocket;
          sock->caller = std::move(*caller);
          sock->from = req.remote_ip_address;
          *data = sock;
          return true;
        })
        .onopen([](crow::websocket::connection& /*conn*/) {})
        .onclose([this](crow::websocket::connection& conn,
                        const std::string& /*reason*/, uint16_t /*code*/) {
          auto* sock = static_cast<TermSocket*>(conn.userdata());
          if (sock == nullptr) return;
          {
            std::lock_guard<std::mutex> lk(sock->mu);
            terminals_->Detach(sock->handle);
            sock->handle = 0;
          }
          conn.userdata(nullptr);
          delete sock;
        })
        .onmessage([this, &app](crow::websocket::connection& conn,
                                const std::string& data, bool binary) {
          auto* sock = static_cast<TermSocket*>(conn.userdata());
          if (sock == nullptr || binary || data.size() > 80 * 1024) return;
          try {
            OnTermMessage(app, conn, *sock, data);
          } catch (...) {
            conn.send_text(json{{"type", "error"},
                                {"error", "the box could not read that"}}
                               .dump());
          }
        });
  }

  auto OnTermMessage(ui::App& app, crow::websocket::connection& conn,
                     TermSocket& sock, const std::string& data) -> void {
    const auto say = [&conn](const json& m) { conn.send_text(m.dump()); };
    const auto msg = json::parse(data, nullptr, false);
    if (!msg.is_object()) return;
    const auto op = msg.value("op", std::string());
    // The session as it is now: a logout, a removed account, a lost
    // role or the feature turned off end what this socket may do.
    const auto now =
        ui::auth::SessionPrincipal(ui::auth::GateOf(app), sock.caller.session);
    const auto role =
        now ? std::string(ui::auth::RoleName(now->role)) : std::string();
    if (!now || !MayChange(role) ||
        !ConsoleAllows("/terminal/stream", CurrentFeatures())) {
      say({{"type", "error"}, {"error", "your session ended"}});
      conn.close("session ended");
      return;
    }
    const TerminalCaller who{now->user, role, sock.from};
    if (op == "hello") {
      sock.shown = ui::auth::TokensEqual(msg.value("csrf", std::string()),
                                         sock.caller.csrf);
      if (!sock.shown) {
        say({{"type", "error"}, {"error", "this page's token is not "
                                          "this session's: reload it"}});
        conn.close("token");
      }
      return;
    }
    if (!sock.shown) return;
    const auto number = [&msg](const char* key, int fallback) {
      const auto it = msg.find(key);
      return it != msg.end() && it->is_number_integer()
                 ? static_cast<int>(std::clamp<long long>(
                       it->get<long long>(), 1, 1000))
                 : fallback;
    };
    std::lock_guard<std::mutex> lk(sock.mu);
    const auto attach = [&](const std::string& id, std::uint64_t from) {
      terminals_->Detach(sock.handle);
      sock.handle = 0;
      const auto h = terminals_->Attach(
          id, who.user, from, [&conn](const TerminalOut& o) {
            if (o.ended) {
              conn.send_text(
                  json{{"type", "ended"}, {"why", o.why}}.dump());
              return;
            }
            std::string frame(8, '\0');
            for (int i = 0; i < 8; ++i) {
              frame[static_cast<std::size_t>(i)] =
                  static_cast<char>((o.offset >> (56 - 8 * i)) & 0xff);
            }
            frame += o.bytes;
            conn.send_binary(std::move(frame));
          });
      if (!h) {
        say({{"type", "error"}, {"id", id}, {"error", h.error()}});
        return;
      }
      sock.session = id;
      sock.handle = *h;
    };
    if (op == "open") {
      const auto id =
          terminals_->Open(who, number("cols", 80), number("rows", 24));
      if (!id) {
        say({{"type", "error"}, {"error", id.error()}});
        return;
      }
      say({{"type", "opened"},
           {"id", *id},
           {"user", who.user},
           {"role", who.role}});
      attach(*id, 0);
      return;
    }
    if (op == "attach") {
      std::uint64_t from = 0;
      if (const auto it = msg.find("from");
          it != msg.end() && it->is_number_unsigned()) {
        from = it->get<std::uint64_t>();
      }
      const auto id = msg.value("id", std::string());
      say({{"type", "attached"},
           {"id", id},
           {"user", who.user},
           {"role", who.role}});
      attach(id, from);
      return;
    }
    if (sock.session.empty()) return;
    if (op == "input") {
      const auto it = msg.find("d");
      if (it != msg.end() && it->is_string()) {
        terminals_->Input(sock.session, who.user, it->get<std::string>());
      }
    } else if (op == "resize") {
      terminals_->Resize(sock.session, who.user, number("cols", 80),
                         number("rows", 24));
    } else if (op == "close") {
      terminals_->Close(sock.session, who.user);
    }
  }

  /// The neighbour table, read at most every three seconds with
  /// `ip -j neigh show` (a fixed argument vector) or, on a box without
  /// `ip`, from /proc/net/arp. Diagnostics shows it; Leases says from
  /// it which device answers.
  auto Neighbours(json* rows, std::string* source) -> bool {
    bool read = false;
    {
      std::lock_guard<std::mutex> lk(neigh_mu_);
      const auto now = std::chrono::steady_clock::now();
      if (!neigh_read_ || now - neigh_at_ > std::chrono::seconds(3)) {
        neigh_rows_ = json::array();
        neigh_ok_ = false;
        neigh_source_.clear();
        if (const auto ip = FindDiagProgram("ip"); !ip.empty()) {
          const auto got = RunTool({ip, "-j", "neigh", "show"});
          if (got.rc == 0) {
            neigh_rows_ = ParseIpNeighbours(got.out);
            neigh_ok_ = true;
            neigh_source_ = "ip neigh";
          }
        }
        if (!neigh_ok_) {
          const auto arp = ReadWhole("/proc/net/arp");
          if (!arp.empty()) {
            neigh_rows_ = ParseProcArp(arp);
            neigh_ok_ = true;
            neigh_source_ = "/proc/net/arp";
          }
        }
        neigh_at_ = now;
        neigh_read_ = true;
      }
      *rows = neigh_rows_;
      read = neigh_ok_;
      *source = neigh_source_;
    }
    return read;
  }

  /// What the Leases page and its rows are made from, for this caller
  /// and the filter of its query.
  auto LeasesInputOf(const crow::request& req, const Who& who)
      -> LeasesPageInput {
    LeasesPageInput in;
    in.now_s = NowS();
    in.system_text = system_.Text(who.user);
    in.system_live = system_.LiveText();
    if (const auto live =
            ::f::sysconfig::ParseSystemConfigString(in.system_live)) {
      ::f::lease::ViewOptions opts;
      // Looking is not an observation of the network: the device
      // journal is `einheit-f show leases`'s to write.
      opts.record = false;
      in.report = ::f::lease::CollectDevices(*live, opts, in.now_s);
    }
    std::string source;
    in.neighbours_read = Neighbours(&in.neighbours, &source);
    in.oui = &oui_;
    in.history = lease_history_.get();
    in.may_system = MayChange(who.role) &&
                    system_.Unwritable().empty() &&
                    ConsoleAllows("/network/review", CurrentFeatures());
    in.q = Param(req, "q");
    in.zone = Param(req, "zone");
    in.state = Param(req, "state");
    in.new_only = Param(req, "new") == "1h";
    in.source = lease_watch_ ? lease_watch_->Source() : std::string();
    return in;
  }

  auto LeasesData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    auto data = LeasesPageView(LeasesInputOf(req, who));
    data["role"] = who.role;
    return data;
  }

  /// Network, Diagnostics: who may run what, which programs the box
  /// has, the zones a probe may be sent from, the DNS forwarder and
  /// its upstreams, the neighbour table, and what the address bar
  /// asked to fill in (a row action elsewhere: `?tool=ping&target=`).
  auto DiagnosticsData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    json rows;
    std::string source;
    const bool read = Neighbours(&rows, &source);
    auto data = NeighboursView(rows, read, source, system_.LiveText());
    const bool may_run = MayChange(who.role);
    const bool may_scan = who.role == "admin";
    data["may_run"] = may_run;
    data["may_scan"] = may_scan;
    data["role"] = who.role;
    const auto env = ToolEnvNow();
    const auto programs = ToolPrograms(env);
    // What the address bar asked for is only a value in a field, run
    // when somebody presses Run.
    const auto asked = [&req](const char* key) {
      const char* v = req.url_params.get(key);
      return v != nullptr && std::string_view(v).size() <= 253
                 ? std::string(v)
                 : std::string();
    };
    auto tool = asked("tool");
    if (tool == "lookup") tool = "dns";
    if (std::find(ToolNames().begin(), ToolNames().end(), tool) ==
            ToolNames().end() ||
        (tool == "scan" && !may_scan)) {
      tool = "ping";
    }
    data["tool"] = tool;
    data["target"] = asked("target");
    const char* url = req.url_params.get("url");
    data["url"] = url != nullptr && std::string_view(url).size() <= 2000
                      ? std::string(url)
                      : std::string();
    static const std::map<std::string, std::array<const char*, 3>> kTabs = {
        {"ping", {"Ping", "bolt", "Is it there, and how fast"}},
        {"trace", {"Trace", "network", "Each hop on the way, live"}},
        {"dns", {"DNS", "search", "Ask a name, at any resolver"}},
        {"scan", {"Scan", "policy", "Open TCP ports (admin)"}},
        {"http", {"HTTP", "open", "A URL's answer, timing, certificate"}}};
    data["tools"] = json::array();
    for (const auto& name : ToolNames()) {
      const auto& tab = kTabs.at(name);
      const auto& pr = programs[name];
      data["tools"].push_back({{"name", name},
                               {"label", tab[0]},
                               {"icon", tab[1]},
                               {"title", tab[2]},
                               {"allowed", name != "scan" || may_scan},
                               {"installed", pr["installed"]},
                               {"program", pr["program"]},
                               {"package", pr["package"]}});
    }
    std::vector<std::string> zones;
    for (const auto& n : env.nets) {
      if (!n.zone.empty() &&
          std::find(zones.begin(), zones.end(), n.zone) == zones.end()) {
        zones.push_back(n.zone);
      }
    }
    std::sort(zones.begin(), zones.end());
    data["zones"] = zones;
    data["forwarder"] = env.forwarder;
    data["upstreams"] = env.upstreams;
    data["dns_types"] = DnsTypes();
    return data;
  }

  /// f-update's status through f-confd, or its state file while
  /// f-confd does not answer (an update restarts it): `{status,
  /// confd_error}`.
  auto UpdateStatus(const Who& who) -> std::pair<json, std::string> {
    const auto got = confd_.Ask(who, "update", {"status"}, "");
    if (got.reached && got.ok) {
      auto j = json::parse(got.data, nullptr, false);
      if (j.is_object()) return {j, ""};
    }
    json st = ReadUpdateState();
    const std::string why =
        got.reached ? got.error
                    : (got.error.empty() ? std::string("no answer")
                                         : got.error);
    return {st, why};
  }

  /// f-update's state file, as it is now; null when there is none.
  static auto ReadUpdateState() -> json {
    std::ifstream in(kUpdateStateFile);
    if (!in) return json(nullptr);
    std::ostringstream all;
    all << in.rdbuf();
    auto j = json::parse(all.str(), nullptr, false);
    return j.is_object() ? j : json(nullptr);
  }

  /// An update waiting to be confirmed, from the state file, asked at
  /// most once a second for the bar of every page.
  auto UpdatePending() -> json {
    std::lock_guard<std::mutex> lk(update_mu_);
    const auto now = std::chrono::steady_clock::now();
    if (now - update_at_ > std::chrono::seconds(1)) {
      update_state_ = ReadUpdateState();
      update_at_ = now;
    }
    if (!update_state_.is_object() ||
        update_state_.value("phase", std::string()) != "confirming" ||
        !update_state_.contains("pending") ||
        !update_state_["pending"].is_object()) {
      return json(nullptr);
    }
    return update_state_;
  }

  /// Settings, Updates.
  auto UpdatesData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    const auto [status, confd_error] = UpdateStatus(who);
    auto data = UpdatesView(status, who.role, NowS());
    data["confd_error"] = confd_error;
    data["features"] = FeaturesJson(CurrentFeatures());
    data["role"] = who.role;
    return data;
  }

  /// Settings, History: f-history's status and its log.
  auto HistoryData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    const auto st = confd_.Ask(who, "history", {"status"}, "");
    const auto lg = confd_.Ask(who, "history", {"log", "100"}, "");
    json status = json(nullptr), log = json::object();
    if (st.reached && st.ok) {
      status = json::parse(st.data, nullptr, false);
      if (status.is_discarded()) status = json(nullptr);
    }
    if (lg.reached && lg.ok) {
      log = json::parse(lg.data, nullptr, false);
      if (log.is_discarded()) log = json::object();
    }
    json data = {{"hist", ConfigHistoryView(status, log, who.role, NowS())},
                 {"hist_repo", "/var/lib/f/config.git"},
                 {"role", who.role}};
    data["hist_error"] =
        st.reached && st.ok ? std::string()
        : st.error.empty()  ? std::string("f-confd did not answer")
                            : st.error;
    return data;
  }

  /// Settings, Backup: who may take one and who may put one back, and
  /// the candidates a restore went into.
  auto BackupData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    json data = {{"role", who.role},
                 {"may_download", MayChange(who.role)},
                 {"may_restore", who.role == "admin"},
                 {"most_bytes", kBackupMostBytes},
                 {"most_words", "1 MiB"}};
    SystemPageCommon(who, &data);
    data["candidate"] = CandidateBrief(who.user);
    data["policy_file"] =
        std::filesystem::path(changes_.Source()).filename().string();
    const auto status = AskDaemon(cfg_.fd_socket, f::Cmd::kGetStatus);
    data["fd_file"] =
        status.ok ? status.body.value("log_level_persisted_to",
                                      std::string())
                  : std::string();
    // The backups the box keeps by itself, as f-backup says.
    const auto got = confd_.Ask(who, "backup", {"status"}, "");
    json stored = json(nullptr);
    if (got.reached && got.ok) {
      stored = json::parse(got.data, nullptr, false);
      if (stored.is_discarded()) stored = json(nullptr);
    }
    data["stored"] = BackupsView(stored, who.role);
    data["stored"]["error"] =
        got.reached && got.ok ? std::string()
        : got.error.empty()   ? std::string("f-confd did not answer")
                              : got.error;
    return data;
  }

  /// The backup a restore request carries, read defensively and joined
  /// to this box's ports, or the answer that refuses the request: an
  /// admin's, at most `kBackupMostBytes` of text.
  auto UploadedBackup(const crow::request& req)
      -> std::expected<::f::sysconfig::LoadPlan, crow::response> {
    const auto who = WhoOf(req);
    if (who.role != "admin") {
      return std::unexpected(Failed(
          "putting a backup back replaces the whole configuration and "
          "is an admin's to do; you are signed in as " +
              (who.role.empty() ? std::string("nobody") : who.role),
          403));
    }
    // Before anything is parsed: JSON escaping at most doubles a
    // document, so a body past that is not a backup of any size taken.
    if (req.body.size() > 2 * kBackupMostBytes + 4096) {
      return std::unexpected(Failed(
          std::format("the upload is {} bytes, and a backup is at most "
                      "{}",
                      req.body.size(), kBackupMostBytes),
          413));
    }
    const auto body = BodyJson(req);
    const auto it = body.find("document");
    if (it == body.end() || !it->is_string()) {
      return std::unexpected(Failed("which backup? No document was sent"));
    }
    auto plan = ReadBackupUpload(it->get_ref<const std::string&>(),
                                 ::f::sysconfig::ObservePorts());
    if (!plan) return std::unexpected(Failed(plan.error()));
    return std::move(*plan);
  }

  /// A backup put into the caller's candidates: its system
  /// configuration into the network candidate and its policy into the
  /// policy candidate, each to be reviewed and applied with its confirm
  /// window. What an upload and a stored backup both come to.
  /// `next` is where the page goes afterwards; empty: the review of what
  /// was staged.
  auto StageRestore(const Who& who, const ::f::sysconfig::LoadPlan& plan,
                    const std::string& next = "/settings/backup")
      -> crow::response {
    const auto view = RestorePlanView(plan);
    if (!plan.Clean()) {
      return Failed("this backup is not put into your candidates: " +
                    view.value("why_not", std::string()));
    }
    const auto from = std::format(
        "of {}, taken {}",
        view.value("from", std::string()).empty()
            ? std::string("a box with no name")
            : view.value("from", std::string()),
        plan.backup.taken_at);
    json staged = {{"system", false}, {"policy", false},
                   {"notes", json::array()}};
    // The system configuration, when it is another one.
    if (plan.backup.system_yaml == system_.Text(who.user)) {
      staged["notes"].push_back(
          "the system configuration is the one your candidate has "
          "already");
    } else if (!ConsoleAllows("/network/review", CurrentFeatures())) {
      staged["notes"].push_back(
          "the system configuration is not changed from this box "
          "(features.yaml)");
    } else {
      const auto edit =
          system_.Edit(who, {{"op", "restore"},
                             {"document", plan.backup.system_yaml},
                             {"from", from}});
      if (!edit) return Failed(edit.error());
      staged["system"] = true;
    }
    // The policy, when the backup carries one.
    if (plan.backup.rules_fw.empty()) {
      staged["notes"].push_back("the backup carries no policy");
    } else if (plan.backup.rules_fw == changes_.Text(who.user)) {
      staged["notes"].push_back(
          "the policy is the one your candidate has already");
    } else if (!ConsoleAllows("/policy/rules/edit", CurrentFeatures())) {
      staged["notes"].push_back(
          "the policy is not changed from this box (features.yaml)");
    } else {
      // A backup's files go into a policy directory's candidate as they
      // are; its text otherwise.
      ::f::policy::PolicyFiles files;
      for (const auto& [name, text] : plan.backup.policy_files) {
        files.push_back({name, text});
      }
      const auto saved =
          !files.empty() && changes_.IsDirectory(who.user)
              ? changes_.SaveAll(who, files,
                                 "the policy of the backup " + from)
              : changes_.Save(who, plan.backup.rules_fw,
                              "the policy of the backup " + from);
      if (!saved) return Failed(saved.error());
      staged["policy"] = true;
    }
    changes_.Record(
        who, "backup restored into candidates",
        std::format("{}: system {}, policy {}", from,
                    staged["system"].get<bool>() ? "staged" : "unchanged",
                    staged["policy"].get<bool>() ? "staged" : "unchanged"));
    std::string to = next;
    if (to.empty()) {
      to = staged["policy"].get<bool>() || staged["system"].get<bool>()
               ? "/changes/pending"
               : "/changes/history";
    }
    return JsonReply({{"ok", true}, {"next", to}, {"staged", staged}});
  }

  /// One stored backup: `download` (GET, an operator's or an admin's),
  /// `check`, `restore` and `delete` (POST, an admin's). The document
  /// is f-confd's answer to `backup get`; this process never opens
  /// /var/lib/f/backups. A download is on the change record.
  auto StoredBackup(const crow::request& req, const std::string& id,
                    const std::string& what) -> crow::response {
    if (auto no = Refused(*eng_, req)) return std::move(*no);
    const auto who = WhoOf(req);
    const bool post = req.method == crow::HTTPMethod::Post;
    if (what == "download" ? post : !post) {
      return Failed("not this way", 405);
    }
    if (what == "download") {
      if (!MayChange(who.role)) {
        return Failed("a backup holds the whole configuration of the box: "
                      "an operator or an admin downloads one",
                      403);
      }
    } else if (what == "check" || what == "restore" || what == "delete") {
      if (who.role != "admin") {
        return Failed(std::format("to {} a stored backup is an admin's; you "
                                  "are signed in as {}",
                                  what, who.role.empty()
                                            ? std::string("nobody")
                                            : who.role),
                      403);
      }
    } else {
      return Failed("there is no such thing to do with a backup", 404);
    }
    if (what == "delete") {
      const auto got = confd_.Ask(who, "backup", {"delete", id}, "");
      if (!got.reached) return Failed("f-confd is not answering", 503);
      if (!got.ok) return Failed(got.error);
      changes_.Record(who, "backup deleted", id);
      return JsonReply({{"ok", true}});
    }
    const auto got = confd_.Ask(who, "backup", {"get", id}, "");
    if (!got.reached) return Failed("f-confd is not answering", 503);
    if (!got.ok) return Failed(got.error, 404);
    const auto j = json::parse(got.data, nullptr, false);
    if (!j.is_object() || !j.contains("document") ||
        !j["document"].is_string()) {
      return Failed("f-confd's answer holds no backup", 502);
    }
    const auto& text = j["document"].get_ref<const std::string&>();
    if (what == "download") {
      const auto name = j.value("name", id + ".f-backup");
      changes_.Record(who, "backup downloaded", name);
      crow::response r{200, text};
      r.set_header("Content-Type", "application/yaml; charset=utf-8");
      r.set_header("Content-Disposition",
                   "attachment; filename=\"" + name + "\"");
      r.set_header("Cache-Control", "no-store");
      r.set_header("X-Content-Type-Options", "nosniff");
      return r;
    }
    auto plan = ReadBackupUpload(text, ::f::sysconfig::ObservePorts());
    if (!plan) return Failed(plan.error());
    if (what == "check") {
      return JsonReply({{"ok", true}, {"plan", RestorePlanView(*plan)}});
    }
    return StageRestore(who, *plan);
  }

  auto InterfacesData(const crow::request& req, const std::string& selected)
      -> json {
    const auto who = WhoOf(req);
    const auto policy_text = changes_.Text(who.user);
    InterfacesInput in;
    in.kernel = KernelNow();
    in.system_text = system_.Text(who.user);
    in.system_live = system_.LiveText();
    in.policy_zones = ReadPolicyZones(policy_text);
    in.policy_live = ReadPolicyZones(changes_.Live());
    const auto zones = AskDaemon(cfg_.fd_socket, f::Cmd::kGetZones);
    if (zones.ok) {
      in.fd_zones = zones.body;
    } else {
      in.fd_why = zones.error.empty() ? std::string("fd did not answer")
                                      : zones.error;
    }
    in.default_route = DefaultRouteInterfaces(ReadWhole("/proc/net/route"));
    in.session = SessionInterface(req.remote_ip_address, in.kernel);
    json counts = json::object();
    for (const auto& z : BuilderView(policy_text)["zones"]) {
      counts[z.value("zone", "")] = z["rows"].size();
    }
    in.rule_counts = counts;
    auto view = InterfacesView(in);

    auto data = PolicyCommon(req);
    const auto sys_unwritable = system_.Unwritable();
    const bool role_may = MayChange(who.role);
    auto sys_cand = system_.Candidate(who.user);
    data["rows"] = view["rows"];
    data["counts"] = view["counts"];
    data["system"] = view["system"];
    data["zones_json"] = view["zones"].dump();
    data["sys_zones_json"] = view["sys_zones"].dump();
    data["has_zones"] = !view["zones"].empty();
    data["has_sys_zones"] = !view["sys_zones"].empty();
    data["may_policy"] = data.value("may_change", false);
    data["may_system"] = role_may && sys_unwritable.empty() &&
                         ConsoleAllows("/network/review", CurrentFeatures());
    data["system_why"] =
        !role_may ? data.value("read_only_why", std::string())
                  : sys_unwritable;
    data["sys_candidate"] = sys_cand;
    data["session"] = {{"known", in.session.known},
                       {"iface", in.session.iface},
                       {"words", in.session.words}};
    const auto net_pending = SystemPending();
    data["net_pending"] = net_pending.is_object();
    const auto status = system_.Status();
    data["confd_up"] = status.value("up", false);
    data["confd_error"] = status.value("error", std::string());
    data["system_file"] =
        std::filesystem::path(cfg_.system_config).filename().string();
    data["iface"] = Param(req, "iface");
    data["has_sel"] = false;
    if (selected.empty()) return data;
    for (const auto& r : view["rows"]) {
      if (r.value("name", "") != selected) continue;
      data["sel"] = r;
      data["has_sel"] = true;
    }
    return data;
  }

  /// Put ports in a policy zone, take them out, or declare a zone for
  /// them: an edit of the policy candidate, like a rule.
  auto EditZones(const crow::request& req) -> crow::response {
    const auto who = WhoOf(req);
    if (!MayChange(who.role)) {
      return Failed("your role may look and may not change anything", 403);
    }
    const auto body = BodyJson(req);
    const auto op = Field(body, "op");
    const auto zone = Field(body, "zone");
    std::vector<std::string> ifaces;
    if (const auto it = body.find("ifaces");
        it != body.end() && it->is_array()) {
      for (const auto& i : *it) {
        if (i.is_string()) ifaces.push_back(i.get<std::string>());
      }
    }
    // The firewall filters on the port, never on a VLAN riding on it.
    for (const auto& k : ReadKernelInterfaces()) {
      if (k.vlan == 0 ||
          std::find(ifaces.begin(), ifaces.end(), k.name) == ifaces.end()) {
        continue;
      }
      return Failed(std::format(
          "{} is VLAN {} on {}: the firewall filters on the port, before "
          "the kernel strips the tag, so a zone cannot hold a VLAN "
          "sub-interface. Put {} in the zone and match pkt.vlan_id == {} "
          "in its rules",
          k.name, k.vlan, k.parent, k.parent, k.vlan));
    }
    const auto text = changes_.Text(who.user);
    std::expected<BuilderEdit, std::string> edit =
        std::unexpected(std::string("what should be done to the zone?"));
    if (op == "assign") {
      if (zone.empty()) return Failed("which zone?");
      edit = AssignInterfaces(text, zone, ifaces);
    } else if (op == "unassign") {
      edit = UnassignInterfaces(text, ifaces);
    } else if (op == "new") {
      edit = AddPolicyZone(text, zone, ifaces);
    }
    if (!edit) return Failed(edit.error());
    if (edit->summary.empty()) {
      return Failed(ifaces.size() == 1
                        ? std::format("{} is in zone {} already",
                                      ifaces.front(), zone)
                        : std::format("they are all in zone {} already",
                                      zone));
    }
    const auto saved = changes_.Save(who, edit->document, edit->summary);
    if (!saved) return Failed(saved.error());
    return Done(ifaces.size() == 1
                    ? "/network/interfaces?iface=" + ifaces.front()
                    : std::string("/network/interfaces"));
  }

  /// What the editor is told after it changed the candidate: the
  /// candidate's state, its check and tests, and a policy directory's
  /// files as they are now, in the order they are compiled (a save can
  /// change main.fw's import lines too).
  auto EditorSaved(const Who& who) -> json {
    json out = {{"ok", true}};
    const auto cand = changes_.Candidate(who.user);
    out["candidate"] = CandidateBrief(who.user);
    out["check"] = changes_.Check(who.user);
    out["test"] = out["check"].value("ok", false)
                      ? changes_.Test(who.user)
                      : json{{"state", "skipped"},
                             {"cases", json::array()},
                             {"passed", 0},
                             {"total", 0}};
    json files = json::array();
    if (cand.value("form", "") == "directory") {
      for (const auto& f : cand.value("files", json::array())) {
        files.push_back({{"name", f.value("name", "")},
                         {"text", f.value("text", "")}});
      }
    }
    out["files"] = std::move(files);
    return out;
  }

  auto EditorData(const crow::request& req) -> json {
    const auto who = WhoOf(req);
    auto data = PolicyCommon(req);
    const auto cand = changes_.Candidate(who.user);
    data["text"] = cand.value("text", "");
    data["tests_json"] = cand.value("tests", json::array()).dump();
    data["test_count"] = cand.value("tests", json::array()).size();
    // A policy directory is a tab per file: main.fw, then the zones'.
    const bool directory = cand.value("form", "") == "directory";
    data["directory"] = directory;
    json files = json::array();
    if (directory) {
      for (const auto& f : cand.value("files", json::array())) {
        files.push_back({{"name", f.value("name", "")},
                         {"text", f.value("text", "")}});
      }
    }
    data["files_json"] = files.dump();
    // Where to open: a file and its line, or a line of the whole text
    // (a builder row, a table, a forward), which is put in its file.
    auto file = Param(req, "file");
    int line = std::atoi(Param(req, "line").c_str());
    if (directory && file.empty() && line > 0) {
      ::f::policy::PolicyFiles pf;
      for (const auto& f : files) pf.push_back({f["name"], f["text"]});
      if (const auto a = ::f::policy::Assemble(pf)) {
        std::tie(file, line) = a->Locate(line);
      }
    }
    data["open_file"] = file;
    data["line"] = line > 0 ? std::to_string(line) : std::string();
    data["switch_to"] = cand.value("switch_to", "");
    return data;
  }

  /// The five steps of a change, as far as it has come.
  static auto Steps(const json& candidate, const json& check,
                    const json& test, const json& change) -> json {
    auto step = [](int n, const char* title, std::string note,
                   const char* state) {
      return json{{"n", n}, {"title", title}, {"note", std::move(note)},
                  {"state", state}};
    };
    json out = json::array();
    const auto edits = candidate.is_object()
                           ? candidate.value("edit_count", size_t{0})
                           : change.value("edits", json::array()).size();
    out.push_back(step(1, "Candidate",
                       std::format("{} edit{}", edits, edits == 1 ? "" : "s"),
                       "done"));
    const bool compiles = check.value("ok", false);
    out.push_back(step(2, "Check",
                       compiles ? "fwl check ok"
                                : std::format("{} problem(s)",
                                              check.value("diagnostics",
                                                          json::array())
                                                  .size()),
                       compiles ? "done" : "fail"));
    const auto ts = test.value("state", "");
    out.push_back(step(
        3, "Test",
        ts == "none"      ? "the policy has no tests"
        : ts == "skipped" ? "not run: it does not compile"
                          : std::format("{} of {} pass",
                                        test.value("passed", 0),
                                        test.value("total", 0)),
        ts == "pass" ? "done" : (ts == "none" ? "none"
                                 : (ts == "skipped" ? "todo" : "fail"))));
    const auto state = change.is_object() ? change.value("state", "") : "";
    out.push_back(step(
        4, "Apply",
        state.empty() ? "not yet"
                      : "at " + TimeOfDay(change.value("applied_s",
                                                       int64_t{0})),
        state.empty() ? "todo" : "done"));
    out.push_back(step(
        5, "Confirm",
        state == "unconfirmed"
            ? "reverts by itself at " +
                  TimeOfDay(change.value("deadline_s", int64_t{0}))
        : state == "confirmed"
            ? "by " + change.value("ended_by", std::string())
        : state == "reverted"
            ? "reverted by " + change.value("ended_by", std::string())
        : state == "expired" ? "not confirmed: reverted by itself"
                             : "not yet",
        state == "unconfirmed" ? "wait"
        : state == "confirmed" ? "done"
        : state.empty()        ? "todo"
                               : "fail"));
    return out;
  }

  // ---- the Changes area ----------------------------------------------------

  /// Two letters of an account, for its avatar.
  static auto AvatarOf(const std::string& user) -> std::string {
    std::string out;
    for (const char c : user) {
      if (out.size() >= 2) break;
      if (std::isalnum(static_cast<unsigned char>(c))) {
        out.push_back(static_cast<char>(
            std::tolower(static_cast<unsigned char>(c))));
      }
    }
    return out.empty() ? std::string("?") : out;
  }

  /// The words of the bar for the live change, as parts: the change's
  /// number and who in bold. The parts' text is `BarLine` exactly, so
  /// the live poll leaves them standing.
  static auto BarParts(const json& live, const std::string& user) -> json {
    const auto line = ChangesArea::BarLine(live, user);
    const bool mine = live.value("user", "") == user &&
                      !live.value("foreign", false);
    const auto number = std::format("#{}", live.value("n", 0));
    const auto who = mine ? std::string("you") : live.value("user", "");
    json parts = json::array();
    parts.push_back({{"text", number}, {"strong", true}});
    parts.push_back({{"text", " by "}, {"strong", false}});
    parts.push_back({{"text", who}, {"strong", !mine}});
    const auto head = number + " by " + who;
    parts.push_back({{"text", line.substr(std::min(head.size(),
                                                   line.size()))},
                     {"strong", false}});
    return parts;
  }

  /// How many groups `user`'s candidates hold, for the rail; asked at
  /// most every five seconds per user.
  auto PendingCount(const Who& who) -> size_t {
    const auto now = std::chrono::steady_clock::now();
    {
      std::lock_guard<std::mutex> lk(pending_count_mu_);
      const auto it = pending_count_.find(who.user);
      if (it != pending_count_.end() &&
          now - it->second.first < std::chrono::seconds(5)) {
        return it->second.second;
      }
    }
    const auto n = MayChange(who.role)
                       ? area_->Groups(who)["groups"].size()
                       : size_t{0};
    std::lock_guard<std::mutex> lk(pending_count_mu_);
    pending_count_[who.user] = {now, n};
    return n;
  }
  auto ForgetPendingCount(const std::string& user) -> void {
    std::lock_guard<std::mutex> lk(pending_count_mu_);
    pending_count_.erase(user);
  }

  /// What the box says of each group of the live change since it was
  /// applied: the policy armed on its ports, a service's unit running,
  /// a port up. Each group gains `health: {state, text}`; returns the
  /// counts `{good, warn, bad}`.
  auto LiveHealth(const json& live, json* groups) -> json {
    int good = 0, warn = 0, bad = 0;
    // The policy: fd's ports and drops since the apply.
    json impact = json::array();
    const auto pid = live.value("policy_id", std::string());
    if (!pid.empty()) {
      const auto c = changes_.Change(pid);
      if (c.is_object()) {
        impact = console_.Impact(c.value("baseline", json::object()),
                                 c.value("applied_s", int64_t{0}));
      }
    }
    std::string armed, armed_state = "good", drops;
    for (const auto& r : impact) {
      const auto k = r.value("k", std::string());
      if (k == "ports armed") {
        armed = r.value("v", std::string());
        armed_state = r.value("state", std::string("good"));
      }
      if (k == "fd") {
        armed = r.value("v", std::string());
        armed_state = "bad";
      }
      if (k.starts_with("drops recorded")) drops = r.value("v", std::string());
    }
    // The services, as systemd says.
    std::map<std::string, std::string> units;
    if (live.value("system", false)) {
      if (auto cfg = ::f::sysconfig::ParseSystemConfigString(
              system_.LiveText());
          cfg) {
        for (const auto& u : ::f::sysconfig::QueryServices(*cfg)) {
          units[u.unit] = ::f::sysconfig::ServiceStateName(u.state);
        }
      }
    }
    auto unit_state = [&units](const std::string& unit) -> json {
      for (const auto& [u, st] : units) {
        if (u.starts_with(unit)) {
          const bool up = st == "active" || st == "running";
          return {{"state", up ? "good" : "bad"},
                  {"text", std::format("{} {}", u, st)}};
        }
      }
      return {{"state", "info"}, {"text", "applied by f-confd"}};
    };
    for (auto& g : *groups) {
      const auto id = g.value("id", std::string());
      const auto lang = g.value("lang", std::string());
      json h = {{"state", "good"}, {"text", "applied"}};
      if (lang == "none") {
        h = {{"state", "info"}, {"text", "applied with einheit-f"}};
      } else if (lang == "fwl") {
        h = {{"state", armed_state},
             {"text", (armed.empty() ? std::string("loaded")
                                     : "armed " + armed) +
                          (drops.empty() ? std::string()
                                         : " · drops since " + drops)}};
      } else if (lang == "pkt") {
        h = {{"state", "good"}, {"text", "in the policy's tests"}};
        for (const auto& c : live.value("strip", json::array())) {
          if (c.value("key", "") != "tests") continue;
          const auto st = c.value("state", std::string());
          h = {{"state", st == "bad" ? "warn" : "good"},
               {"text", std::format("tests {} at the apply",
                                    c.value("value", std::string()))}};
        }
      } else if (id == "sys-dhcp" || id == "sys-dns") {
        h = unit_state("f-dnsmasq");
      } else if (id == "sys-ntp") {
        h = unit_state("f-chrony");
      } else if (id == "sys-logging") {
        h = unit_state("rsyslog");
      } else if (id == "sys-ssh") {
        h = unit_state("ssh");
      } else if (id == "sys-interfaces") {
        // The ports the change names, as the kernel has them now.
        std::vector<std::string> said;
        for (const auto& s : g.value("summary", json::array())) {
          auto subject = s.value("subject", std::string());
          if (const auto colon = subject.find(':');
              colon != std::string::npos) {
            subject = subject.substr(0, colon);
          }
          if (subject.empty() || subject == "zone" ||
              subject == "addressing") {
            continue;
          }
          const auto state = ReadSysfs(subject, "operstate");
          if (!state.empty()) said.push_back(subject + " " + state);
        }
        if (!said.empty()) {
          std::string text;
          for (const auto& x : said) text += (text.empty() ? "" : " · ") + x;
          h = {{"state", "good"}, {"text", text}};
        } else {
          h = {{"state", "good"}, {"text", "applied by f-confd"}};
        }
      } else if (lang == "yaml") {
        h = {{"state", "good"}, {"text", "applied by f-confd"}};
      }
      // A warning at the apply stays one while it watches.
      for (const auto& f : g.value("flags", json::array())) {
        if (f.value("state", "") == "warn" && h.value("state", "") == "good") {
          h["state"] = "warn";
        }
      }
      const auto st = h.value("state", std::string());
      h["icon"] = StateIcon(st);
      good += st == "good" ? 1 : 0;
      warn += st == "warn" || st == "info" ? 1 : 0;
      bad += st == "bad" ? 1 : 0;
      g["health"] = std::move(h);
    }
    return {{"good", good}, {"warn", warn}, {"bad", bad}};
  }

  /// One commit of f-history as the area's groups.
  static auto CommitGroups(const json& show, const std::string& source,
                           bool directory) -> json {
    ChangesInput in;
    in.policy_source = source;
    in.policy_directory = directory;
    for (const auto& c : show.value("changes", json::array())) {
      const auto path = c.value("path", std::string());
      const auto before = c.value("before", std::string());
      const auto after = c.value("after", std::string());
      auto d = DiffSummary(before, after);
      const char* state = before.empty()  ? "added"
                          : after.empty() ? "removed"
                                          : "changed";
      if (path.starts_with("policy/tests/")) {
        in.test_files.push_back({{"name", path.substr(13)},
                                 {"state", state},
                                 {"diff", d}});
      } else if (path.starts_with("policy/")) {
        in.policy_files.push_back({{"name", path.substr(7)},
                                   {"state", state},
                                   {"diff", d}});
      } else if (path == "system.yaml") {
        in.system_live = before;
        in.system_candidate = after;
      } else {
        in.other_files.push_back({path, {before, after}});
      }
    }
    return ChangeGroups(in);
  }

  /// The History scene: the area's changes and f-history's commits as
  /// one list, newest first, and the one picked.
  auto HistoryScene(const Who& who, const std::string& pick, json* data)
      -> json {
    auto entries = area_->History(300);
    json commits = json::array();
    bool git = ConsoleAllows("/settings/history", CurrentFeatures());
    if (git) {
      const auto lg = confd_.Ask(who, "history", {"log", "300"}, "");
      if (lg.reached && lg.ok) {
        const auto j = json::parse(lg.data, nullptr, false);
        if (j.is_object()) commits = j.value("commits", json::array());
      } else {
        // No history to read (f-history is not on this box, or f-confd
        // did not answer): the console's own record is the list.
        (*data)["git_error"] = lg.error.empty()
                                   ? std::string("f-confd did not answer")
                                   : lg.error;
        git = false;
      }
    }
    (*data)["git"] = git;
    json items = json::array();
    std::set<std::string> matched;
    for (auto& e : entries) {
      const auto pid = e.value("policy_id", std::string());
      const auto sid = e.value("system_id", std::string());
      for (const auto& c : commits) {
        const auto cid = c["trailers"].value("Change-Id", std::string());
        if (!cid.empty() && (cid == pid || cid == sid)) {
          e["sha"] = c.value("sha", std::string());
          e["short"] = c.value("short", std::string()).substr(0, 7);
          matched.insert(c.value("sha", std::string()));
        }
      }
      json tags = e.value("touched", json::array());
      items.push_back({{"key", std::to_string(e.value("n", 0))},
                       {"n", e.value("n", 0)},
                       {"sha", e.value("sha", std::string())},
                       {"short", e.value("short", std::string())},
                       {"who", e.value("user", std::string())},
                       {"avatar", AvatarOf(e.value("user", std::string()))},
                       {"via", e.value("via", std::string())},
                       {"when_s", e.value("applied_s", int64_t{0})},
                       {"comment", e.value("comment", std::string())},
                       {"tags", tags},
                       {"outcome", e.value("outcome", std::string())}});
    }
    for (const auto& c : commits) {
      const auto sha = c.value("sha", std::string());
      if (matched.contains(sha)) continue;
      const auto kind = c["trailers"].value("Change-Kind", std::string());
      json tags = json::array();
      std::string k;
      std::istringstream ks(kind);
      while (std::getline(ks, k, ',')) {
        while (!k.empty() && k.front() == ' ') k.erase(0, 1);
        if (k == "policy") tags.push_back("Policy");
        if (k == "system") tags.push_back("System");
        if (k == "settings") tags.push_back("Settings");
        if (k == "import") tags.push_back("Import");
      }
      items.push_back({{"key", sha},
                       {"n", 0},
                       {"sha", sha},
                       {"short", c.value("short", std::string()).substr(0, 7)},
                       {"who", c.value("author", std::string())},
                       {"avatar", AvatarOf(c.value("author", std::string()))},
                       {"via", "git"},
                       {"when_s", c.value("at_s", int64_t{0})},
                       {"comment", c.value("subject", std::string())},
                       {"tags", tags},
                       {"outcome", kind == "import" ? "import" : "confirmed"}});
    }
    std::stable_sort(items.begin(), items.end(),
                     [](const json& a, const json& b) {
                       return a.value("when_s", int64_t{0}) >
                              b.value("when_s", int64_t{0});
                     });
    (*data)["items"] = items;
    // The one picked: by number, by commit (whole or its start), or the
    // newest.
    json item = nullptr;
    for (const auto& i : items) {
      const auto key = i.value("key", std::string());
      const auto sha = i.value("sha", std::string());
      if (pick.empty() || key == pick ||
          (!sha.empty() && pick.size() >= 7 && sha.starts_with(pick))) {
        item = i;
        break;
      }
    }
    (*data)["item"] = item;
    json groups = json::array();
    json meta = json::array();
    if (!item.is_object()) return groups;
    (*data)["pick_key"] = item.value("key", std::string());
    auto kv = [&meta](const char* k, std::string v) {
      meta.push_back({{"k", k}, {"v", std::move(v)}});
    };
    const int n = item.value("n", 0);
    const auto sha = item.value("sha", std::string());
    if (n > 0) {
      const auto e = area_->Entry(n);
      if (e.is_object()) {
        groups = e.value("groups", json::array());
        (*data)["entry"] = e;
        std::string checks;
        for (const auto& c : e.value("strip", json::array())) {
          if (c.value("state", "") == "none") continue;
          checks += (checks.empty() ? "" : " · ") +
                    c.value("label", std::string()) + " " +
                    c.value("value", std::string());
        }
        if (!checks.empty()) kv("Checks", checks);
        if (const auto r = e.value("reason", std::string()); !r.empty()) {
          kv("Override", r);
        }
        if (const auto by = e.value("ended_by", std::string()); !by.empty()) {
          kv("Ended by", by);
        }
      }
    } else if (!sha.empty()) {
      const auto got = confd_.Ask(who, "history", {"show", sha}, "");
      if (got.reached && got.ok) {
        const auto show = json::parse(got.data, nullptr, false);
        if (show.is_object()) {
          groups = CommitGroups(show, changes_.Source(),
                                ::f::policy::IsPolicyDir(changes_.Source()));
          const auto parent = show.value("parent", std::string());
          kv("Parent", parent.empty() ? std::string("none")
                                      : parent.substr(0, 7));
          for (const auto& [k, v] : show.value("trailers", json::object())
                                        .items()) {
            if (v.is_string()) kv(k.c_str(), v.get<std::string>());
          }
        }
      }
    }
    (*data)["meta"] = meta;
    // A version is put back by an admin, and only one that is not what
    // runs now.
    (*data)["may_restore"] =
        who.role == "admin" && git && !sha.empty() &&
        !(items.size() > 0 && items[0].value("sha", "") == sha);
    return groups;
  }

  /// The Changes area's three scenes: Pending (the caller's candidates),
  /// Live (the change that waits) and History.
  auto ChangesPage(const ui::render::TemplateEngine& eng,
                   const crow::request& req, const std::string& scene,
                   const std::string& pick) -> crow::response {
    const auto who = WhoOf(req);
    json data = {{"scene", scene},
                 {"role", who.role},
                 {"user", who.user},
                 {"may_change", MayChange(who.role)},
                 {"is_admin", who.role == "admin"}};
    const auto live = area_->Live();
    const bool mine = live.is_object() &&
                      live.value("user", "") == who.user &&
                      !live.value("foreign", false);
    data["has_live"] = live.is_object();
    data["live_mine"] = mine;
    data["live"] = live.is_object() ? live : json::object();
    if (live.is_object()) {
      data["live_left"] = Clock(live.value("left_s", int64_t{0}));
      data["live_line"] = ChangesArea::BarLine(live, who.user);
      data["live_avatar"] = AvatarOf(live.value("user", std::string()));
      data["live_when"] = TimeOfDay(live.value("applied_s", int64_t{0}))
                              .substr(0, 5);
    }
    json groups = json::array();
    data["entry"] = json::object();
    data["meta"] = json::array();
    data["may_restore"] = false;
    data["item"] = nullptr;
    data["items"] = json::array();
    data["pick_key"] = "";
    data["git"] = false;
    data["health"] = {{"good", 0}, {"warn", 0}, {"bad", 0}};
    data["counts"] = {{"groups", 0}, {"added", 0}, {"removed", 0}};
    data["progress"] = {{"viewed", 0}, {"total", 0}, {"pct", 0},
                        {"all", false}};
    data["apply"] = {{"waits", false}, {"waits_for", 0}, {"can", false},
                     {"failing", false}, {"failing_tests", json::array()}};
    data["base"] = {{"value", ""}, {"rebase", false}};
    data["strip"] = json::array();
    if (scene == "pending") {
      auto p = area_->Pending(who);
      for (auto& [k, v] : p.items()) {
        if (k != "live") data[k] = v;
      }
      groups = p["groups"];
      ForgetPendingCount(who.user);
      const int total = data["progress"].value("total", 0);
      data["progress"]["pct"] =
          total == 0 ? 0 : 100 * data["progress"].value("viewed", 0) / total;
      DecorateStrip(&data["strip"]);
      // What somebody else's live change and yours both touch.
      if (live.is_object() && !mine) {
        json overlap = json::array();
        for (const auto& a : live.value("groups", json::array())) {
          for (const auto& b : groups) {
            if (a.value("id", "") == b.value("id", "")) {
              overlap.push_back(b.value("title", std::string()));
            }
          }
        }
        data["live"]["overlap"] = overlap;
      }
    } else if (scene == "live") {
      if (!live.is_object()) return Moved("/changes/pending");
      groups = live.value("groups", json::array());
      data["health"] = LiveHealth(live, &groups);
    } else {
      groups = HistoryScene(who, pick, &data);
      if (data["entry"].is_object() && data["entry"].contains("window_s")) {
        data["entry"]["window_min"] =
            data["entry"].value("window_s", 0) / 60;
      }
    }
    DecorateGroups(&groups);
    // The group shown: the one asked for, else the first that has
    // something to say, else the first. A commit shows all of its own.
    const std::string chosen =
        scene == "history" ? (groups.empty() ? std::string()
                                             : groups[0].value("id", ""))
                           : PickGroup(groups, pick);
    data["pick"] = chosen;
    data["picked"] = !pick.empty();
    data["sections"] = ChangeSections(groups);
    data["groups"] = groups;
    data["pending_n"] = scene == "pending" ? groups.size() : PendingCount(who);
    data["history_n"] = area_->History(1000).size();
    const char* title = scene == "pending" ? "Pending"
                        : scene == "live"  ? "Live"
                                           : "History";
    return Page(eng, req, "fw/changes_area", std::move(data), title,
                scene == "history" ? "changes.history" : "changes.pending",
                "changes", {"box", "changes", scene},
                {"/brand/fwl.js", "/brand/changes.js"});
  }

  /// A change-log entry as a table row.
  auto LogRow(const json& e) const -> json {
    const auto action = e.value("action", "");
    const char* state = action == "confirmed"                       ? "good"
                        : action == "applied" || action == "extended" ? "warn"
                        : action == "reverted" || action == "expired" ? "warn"
                                                                      : "info";
    // `when` is what a page with no script shows (the box's clock);
    // `when_s` is what the console writes the user's way.
    return {{"when", TimeOfDay(e.value("when_s", int64_t{0})).substr(0, 5)},
            {"when_s", e.value("when_s", int64_t{0})},
            {"who", e.value("who", "")},
            {"from", e.value("from", "")},
            {"action", action},
            {"state", state},
            {"summary", e.value("summary", "")},
            {"id", e.value("id", "")}};
  }

  auto ChangesData(const crow::request& req) -> json {
    auto data = PolicyCommon(req);
    json rows = json::array();
    for (const auto& e : changes_.Log(200)) rows.push_back(LogRow(e));
    data["rows"] = std::move(rows);
    const auto pending = changes_.Pending();
    data["pending_id"] =
        pending.is_object() ? pending.value("id", "") : std::string();
    return data;
  }

  auto ChangeData(const crow::request& req, const std::string& id) -> json {
    auto change = changes_.Change(id);
    if (change.is_null()) return nullptr;
    auto data = PolicyCommon(req);
    const auto state = change.value("state", "");
    const auto applied = change.value("applied_s", int64_t{0});
    const auto deadline = change.value("deadline_s", int64_t{0});
    data["id"] = id;
    data["state"] = state;
    data["unconfirmed"] = state == "unconfirmed";
    data["default_minutes"] = changes_.Rules().rules.confirm_default;
    data["summary"] = change.value("summary", "");
    data["steps"] = Steps(json(nullptr), change.value("check", json::object()),
                          change.value("test", json::object()), change);
    data["diff"] = change["diff"];
    data["test"] = change.value("test", json::object());
    const auto left = std::max<int64_t>(
        0, state == "unconfirmed" ? PendingLeft(change) : deadline - NowS());
    data["left"] = std::format("{}:{:02}", left / 60, left % 60);
    data["impact"] = state == "unconfirmed" || state == "confirmed"
                         ? console_.Impact(
                               change.value("baseline", json::object()),
                               applied)
                         : json::array();
    // You are reading this, so the change did not cut you off.
    data["session"] = std::format("alive: this page was just served to {}",
                                  req.remote_ip_address);
    json meta = json::array();
    auto kv = [&meta](const char* k, std::string v) {
      meta.push_back({{"k", k}, {"v", std::move(v)}});
    };
    kv("id", id);
    // What whoever applied it said it is for, and why it went ahead
    // although its tests fail: only when something was said.
    if (const auto c = change.value("comment", std::string()); !c.empty()) {
      kv("comment", c);
    }
    if (const auto r = change.value("override_reason", std::string());
        !r.empty()) {
      kv("tests overridden", r);
    }
    kv("by", std::format("{}, from {}", change.value("user", ""),
                         change.value("from", "")));
    kv("applied", TimeOfDay(applied));
    kv("file", std::format("{} {} → {}", data.value("file", ""),
                           change.value("before_sha", "").substr(0, 7),
                           change.value("after_sha", "").substr(0, 7)));
    kv("lines", std::format("+{} −{}", change.value("added", 0),
                            change.value("removed", 0)));
    kv("reverts to", "bundle " + change.value("revert_to", std::string()));
    kv("state", state + (change.value("note", "").empty()
                             ? ""
                             : " (" + change.value("note", "") + ")"));
    data["meta"] = std::move(meta);
    json events = json::array();
    for (const auto& e : change.value("events", json::array())) {
      events.push_back({{"when", TimeOfDay(e.value("when_s", int64_t{0}))},
                        {"when_s", e.value("when_s", int64_t{0})},
                        {"who", e.value("who", "")},
                        {"what", e.value("what", "")}});
    }
    if (change.contains("ended_s")) {
      events.push_back(
          {{"when", TimeOfDay(change.value("ended_s", int64_t{0}))},
           {"when_s", change.value("ended_s", int64_t{0})},
           {"who", change.value("ended_by", "")},
           {"what", state}});
    }
    data["events"] = std::move(events);
    data["edits"] = change.value("edits", json::array());
    data["window_min"] = change.value("window_s", 300) / 60;
    return data;
  }

  /// What can be done about a drop from where it is shown, and which
  /// of those are immediate.
  auto DropActions(const crow::request& req, json* data) -> void {
    auto& d = *data;
    d["can_act"] = false;
    d["allow_href"] = "";
    d["allow_editor_href"] = "";
    d["can_forget"] = false;
    if (!d.value("found", false)) return;
    const auto who = WhoOf(req);
    if (!MayChange(who.role) || !changes_.Unwritable().empty()) return;
    const auto features = CurrentFeatures();
    const bool edits = ConsoleAllows("/policy/rules/edit", features);
    const bool forgets = ConsoleAllows("/traffic/forget", features);
    if (!edits && !forgets) return;
    d["can_act"] = true;
    d["can_forget"] = forgets && !d.value("forget_table", "").empty();
    if (!edits) return;
    const auto zone = d.value("zone", "");
    const auto proto = d.value("proto", "");
    bool in_builder = false;
    for (const auto& z : BuilderView(changes_.Text(who.user))["zones"]) {
      in_builder = in_builder || z.value("zone", "") == zone;
    }
    // A drop by name is undone where its rule is, in its order: an
    // allow by address after it would never be reached.
    if (in_builder && !d.value("by_name", false) &&
        (proto == "tcp" || proto == "udp" || proto == "icmp")) {
      // A candidate rule, filled in: it goes through check, tests and
      // confirm like any other.
      std::string href = std::format(
          "/policy/rules?zone={}&action=allow&proto={}&src={}", zone, proto,
          d.value("src", ""));
      if (proto != "icmp" && d.value("dport", int64_t{0}) != 0) {
        href += std::format("&ports={}", d.value("dport", int64_t{0}));
      }
      href += "&comment=allowed+from+a+drop";
      d["allow_href"] = href;
    } else {
      d["allow_editor_href"] =
          std::format("/policy/editor?line={}", d.value("line", 0));
    }
  }

  auto OverviewData(const crow::request& req) -> json {
    auto data = console_.Overview(Param(req, "range"), Param(req, "from"),
                                  Param(req, "to"));
    // What the plot can be of, and what it is of now.
    data["subjects"] = console_.PlotSubjects();
    data["of"] = Param(req, "of");
    json rows = json::array();
    for (const auto& e : changes_.Log(8)) rows.push_back(LogRow(e));
    data["changes"] = std::move(rows);
    if (Param(req, "part").empty()) data["service_faults"] = ServiceFaults();
    return data;
  }

  /// Every service and f unit that is not healthy, one line each
  /// (`f::sysconfig::ServiceFaults`, the same lines `show status`
  /// prints). A failing service is reported against that service: the
  /// datapath depends on none of them (docs/architecture.md).
  auto ServiceFaults() -> json {
    std::vector<::f::sysconfig::ServiceStatus> units;
    if (auto cfg = ::f::sysconfig::ParseSystemConfigString(
            system_.LiveText());
        cfg) {
      units = ::f::sysconfig::QueryServices(*cfg);
    }
    for (auto& u : ::f::sysconfig::QueryApplianceUnits()) {
      units.push_back(std::move(u));
    }
    // One entry per unit that is down: the line `show status` prints,
    // and whether `restart service` may name it (f's own services; fd,
    // f-confd and the console are not restarted from a page).
    json out = json::array();
    for (const auto& u : units) {
      const auto line = ::f::sysconfig::ServiceFaults({u});
      if (line.empty()) continue;
      out.push_back(
          {{"text", line.front()},
           {"unit", u.unit},
           {"restartable",
            ::f::sysconfig::ServiceModuleUnit(u.unit).has_value()}});
    }
    return out;
  }

  /// Publish one live fragment, and say so when it does not go out.
  ///
  /// `Publish` fails on an unbound topic and on a fragment that will
  /// not render, and every call site here used to discard that. A live
  /// view whose updates stop arriving looks exactly like a box where
  /// nothing is changing — the page keeps showing the numbers it was
  /// loaded with, and nothing anywhere says they are old.
  static void Push(ui::EventStream* events, const char* topic,
                   const json& ctx) {
    auto r = events->Publish(topic, ctx);
    if (!r) {
      spdlog::warn("live update '{}' not sent: {}", topic,
                   r.error().message);
    }
  }

  /// Ask fd what the console keeps, read the ports' kernel counters,
  /// and hand both to `Console`. Then publish the classic pages' live
  /// fragments, if anybody is connected to receive them.
  void SampleOnce(ui::EventStream* events) {
    // One at a time: the sampler's thread, and a request that has
    // just changed the box and will not show a page from before it.
    std::lock_guard<std::mutex> sampling(sample_mu_);
    SampleInput in;
    in.now_s = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count();
    in.mono_s = static_cast<double>(MonoNs()) / 1e9;
    in.status = ReadDaemonStatus(cfg_.fd_socket);
    in.zones = AskDaemon(cfg_.fd_socket, f::Cmd::kGetZones);
    in.counters = AskDaemon(cfg_.fd_socket, f::Cmd::kGetFwlCounters);
    in.tables = AskDaemon(cfg_.fd_socket, f::Cmd::kTableList);
    in.endpoints = AskDaemon(cfg_.fd_socket, f::Cmd::kEndpointList);
    // Incrementally: only what fd numbered after the last one read.
    in.drops = AskDaemon(
        cfg_.fd_socket, f::Cmd::kGetDropEvents,
        json{{"since", console_.DropCursor()}, {"max", 4096}}.dump());
    const bool reloaded = console_.WantsRules(in.status);
    if (reloaded) {
      in.rules = AskDaemon(cfg_.fd_socket, f::Cmd::kGetFwlRules);
    }
    // The source file: read again when fd loaded something, when the
    // file changed, and when it names another file.
    auto path = console_.SourcePath();
    if (in.rules && in.rules->ok && in.rules->body.is_object()) {
      const auto& src = in.rules->body.value("source", json::object());
      path = src.value("path", std::string());
    }
    if (!path.empty()) {
      std::error_code ec;
      const auto mtime = std::filesystem::last_write_time(path, ec);
      if (reloaded || path != source_path_ || ec ||
          mtime != source_mtime_) {
        in.source = ReadPolicySource(path);
        source_path_ = path;
        source_mtime_ = ec ? std::filesystem::file_time_type{} : mtime;
      }
    }
    if (in.zones.ok) port_names_ = PortNames(in.zones, in.endpoints);
    for (const auto& name : port_names_) {
      in.ifaces.push_back(SampleIface(name));
    }

    const bool watched = events != nullptr && events->SubscriberCount() > 0;
    FdAnswer zones, counters;
    if (watched) {
      zones = in.zones;
      counters = in.counters;
    }
    // The pipeline learns from the same status: which file the policy
    // is, and whether a window ran out or was confirmed elsewhere.
    if (in.status.value("connected", false)) {
      changes_.SetSource(in.status.value("autoreload_source", std::string()));
    }
    changes_.Tick(in.status, in.now_s);
    // A network change whose window ended with nobody at the page.
    if (SettleSystem()) ForgetSystemPending();
    // And the change both make up, ended or taken up from einheit-f.
    if (area_) area_->Settle();
    console_.Ingest(std::move(in));
    if (!watched) return;

    // Publish even when the daemon refuses or disappears: a live view
    // that silently keeps showing the last good table is showing
    // something that is no longer true.
    Push(events, "fw.zones",
         {{"zones", DecorateZones(zones.body)},
          {"zones_empty",
           UnavailableText(zones, "no zones (single-program mode)")}});
    Push(events, "fw.counters", CountersView(counters));
    Push(events, "fw.policy", PolicyView(zones, counters));
    auto rules = AskDaemon(cfg_.fd_socket, f::Cmd::kGetFwlRules);
    // Wrapped under `rules`, the same shape the /policy route gives
    // the template. Published bare it rendered nothing and every tick
    // logged a failed live update — which is exactly what that log
    // line exists for.
    Push(events, "fw.rules", json{{"rules", PolicyRulesView(rules)}});
  }

  void StartSampler(ui::EventStream* events) {
    sampler_ = std::jthread(
        [this, events](std::stop_token) {
      while (!sampler_stop_.load()) {
        std::this_thread::sleep_for(
            std::chrono::milliseconds(
                cfg_.sample_interval_ms));
        if (sampler_stop_.load()) break;
        SampleOnce(events);
      }
    });
  }

  // The ports last known to be filtered: fd going away does not make
  // the interfaces stop counting.
  std::vector<std::string> port_names_;
};

}  // namespace

auto FwStartPage(const ui::ProductUiAdapter& adapter,
                 const std::string& user) -> std::string {
  const auto* fw = dynamic_cast<const FwUiAdapter*>(&adapter);
  return fw != nullptr ? fw->StartOf(user) : std::string("/");
}

auto FwSetupFirstAccount(ui::ProductUiAdapter& adapter,
                         const std::string& code, const std::string& user,
                         const std::string& password,
                         const std::string& from) -> FwSetupOutcome {
  auto* fw = dynamic_cast<FwUiAdapter*>(&adapter);
  if (fw == nullptr) return {.ok = false, .wrong_code = false, .error = ""};
  return fw->FirstAccount(code, user, password, from);
}

auto FwLoginInfo(const ui::ProductUiAdapter& adapter) -> json {
  const auto* fw = dynamic_cast<const FwUiAdapter*>(&adapter);
  return fw != nullptr ? fw->LoginInfo() : json::object();
}

auto NewFwUiAdapter(FwUiConfig cfg)
    -> std::unique_ptr<ui::ProductUiAdapter> {
  return std::make_unique<FwUiAdapter>(std::move(cfg));
}

}  // namespace einheit::adapters::fw
