/// @file transport.cc
/// @brief Local transport: BPF map reads + raw ZMQ to fd.

#include "adapters/fw/transport.h"
#include "adapters/fw/locked.h"
#include "adapters/fw/policy_editor.h"
#include "adapters/fw/log_command.h"
#include "adapters/fw/log_view.h"
#include "adapters/fw/time_range.h"
#include "adapters/fw/console_listen.h"

#include "adapters/fw/dhcp_view.h"
#include "adapters/fw/feature_gate.h"
#include "adapters/fw/metrics_view.h"
#include "adapters/fw/verbs.h"
#include "adapters/fw/pipeline.h"
#include "adapters/fw/policy_builder.h"
#include "adapters/fw/policy_check.h"
#include "adapters/fw/policy_tables.h"
#include "adapters/fw/policy_verdict.h"
#include "adapters/fw/zone_holding.h"
#include "adapters/fw/policy_zones.h"
#include "adapters/fw/password_prompt.h"
#include "f/version.h"
#include "f/sysconfig/retention.h"
#include "f/sysconfig/backup.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <map>
#include <format>
#include <fstream>
#include <iostream>
#include <mutex>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <thread>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>
#include <zmq.hpp>

#include "einheit/cli/audit.h"
#include "einheit/cli/confd/edit_lock.h"
#include "einheit/cli/editor.h"
#include "einheit/cli/transport/zmq_local.h"
#include "einheit/ui/auth/password.h"
#include "einheit/ui/auth/user_store.h"
#include "f/confd/journal_verb.h"
#include "f/confd/system_backend.h"
#include "f/control_socket.h"
#include "f/counters.h"
#include "f/lease/journal.h"
#include "f/lease/lease.h"
#include "f/lease/view.h"
#include "f/policy/edit.h"
#include "f/rules.h"
#include "f/sha256.h"
#include "f/ssh/pubkey.h"
#include "f/sysconfig/ssh.h"
#include "f/sysconfig/artifact.h"
#include "f/sysconfig/chrony.h"
#include "f/sysconfig/dnsmasq.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/ipv6.h"
#include "f/sysconfig/edit.h"
#include "f/sysconfig/editors.h"
#include "f/sysconfig/model.h"
#include "f/sysconfig/net.h"
#include "f/sysconfig/networkd.h"
#include "f/sysconfig/sysctl.h"
#include "f/sysconfig/observe.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/service_status.h"
#include "f/sysconfig/service_units.h"
#include "f/sysconfig/storage.h"
#include "f/sysconfig/validate.h"

// fd's control opcodes. The gaps are the v0.1 single-program surface —
// 1 kApplyConfig, 2 kGetCounters, 6 kGetFirewall, 7 kGetRules,
// 8 kClearCounters — retired with the datapath they addressed. The
// numbers do not move: fd answers a retired opcode `unknown command`,
// which is what an older CLI against a newer box should hear. Keep in
// step with include/f/protocol.h.
namespace fd_cmd {
enum : uint8_t {
  kGetStatus = 3,
  kReloadProg = 4,
  kStop = 5,
  kGetZones = 9,
  kGetNat = 10,
  kGetConntrack = 11,
  // The loaded policy's own `count <name>` statements. 12, not 2:
  // opcode 2 asked the removed v0.1 datapath about a different map
  // keyed a different way, and an old daemon must answer this
  // `unknown command` rather than hand back numbers keyed by match
  // tier that would render under FWL counter names.
  kGetFwlCounters = 12,
  // The loaded policy's rules. 13, not 7: opcode 7 was `kGetRules`,
  // and it paired counters with rules by iteration order while the
  // datapath keyed them by match tier, so every number it showed was
  // wrong and next to the wrong rule. An old daemon must answer this
  // `unknown command` rather than a reply this CLI would misread.
  kGetFwlRules = 13,
  // Change the running log level and persist it. The daemon writes
  // the config file, not this process: one writer on a root-owned
  // file, and it works when the operator is not root.
  kSetLogLevel = 14,
  // Start or stop the source-file watcher and set its interval. The
  // daemon owns it because the watcher is a live thread there; a
  // CLI-side file write would change the next boot and not the box.
  kSetAutoreload = 15,
  // Conntrack idle timeout and sweep interval. Runtime because the
  // moment they matter is a table filling up on a live box.
  kSetConntrack = 16,
  // Reload with a revert timer, and the confirmation that disarms it.
  kReloadProgConfirmed = 17,
  kConfirmProg = 18,
  // Runtime tables (TABLES.md). fd is the one writer; this process
  // only carries the request, as JSON, and reports fd's answer.
  kTableAdd = 19,
  kTableDel = 20,
  kTableReplace = 21,
  kTableList = 22,
  kTableReload = 23,
  kTableBatch = 24,
  // Endpoints attached at runtime (IV-A4, f/endpoints.h).
  kEndpointAttach = 25,
  kEndpointDetach = 26,
  kEndpointList = 27,
  // A learned table's entries, deleted from the map (`table forget`).
  // The policy's recent drop events and their tally: `show drops`.
  kGetDropEvents = 29,
  kTableForget = 31,
  kConntrackDelete = 35,
  // The confirm window (f/policy_confirm.h): the previous policy and
  // its text back now, and a new deadline for the window that is open.
  kRevertProg = 32,
  kExtendConfirm = 33,
  kChangeRules = 34,
  // f-l7, which decides connections by name (f/l7_status.h): its
  // status and flows, and turning it on or off.
  kGetL7 = 36,
  kSetL7 = 37,
};
}  // namespace fd_cmd

namespace einheit::adapters::fw {

namespace {

using json = nlohmann::json;
using json_t = nlohmann::json;
using Error_t = cli::Error<cli::transport::TransportError>;
namespace proto = cli::protocol;
namespace sc = ::f::sysconfig;
namespace lease = ::f::lease;
namespace policy = ::f::policy;

}  // namespace

auto EndpointRequestBody(const std::vector<std::string>& args)
    -> std::expected<nlohmann::json, std::string> {
  constexpr const char* kUsage =
      "Usage: endpoint attach <ifname> <identity> [<zone>] "
      "[ip <addr>]... [mac <mac>]";
  if (args.size() < 2) return std::unexpected(kUsage);
  const auto& id = args[1];
  if (id.empty() || id.find_first_not_of("0123456789") != std::string::npos ||
      id.size() > 10) {
    return std::unexpected(std::format(
        "'{}' is not an identity: a decimal number, 1..4294967295", id));
  }
  nlohmann::json body = {{"ifname", args[0]},
                         {"ident", std::stoull(id)}};
  // IV-A3: `ip` and `mac` are keywords, each followed by its value; the
  // one bare word allowed is the zone, before them. fd checks the
  // address and the MAC and says why it refuses one.
  nlohmann::json addrs = nlohmann::json::array();
  for (size_t i = 2; i < args.size(); ++i) {
    const auto& a = args[i];
    if (a == "ip" || a == "mac") {
      if (i + 1 >= args.size()) {
        return std::unexpected(std::format("`{}` needs a value. {}", a,
                                           kUsage));
      }
      if (a == "ip") {
        addrs.push_back(args[++i]);
      } else if (body.contains("mac")) {
        return std::unexpected("`mac` is given once");
      } else {
        body["mac"] = args[++i];
      }
    } else if (i == 2) {
      body["zone"] = a;
    } else {
      return std::unexpected(std::format("unexpected '{}'. {}", a, kUsage));
    }
  }
  if (!addrs.empty()) body["addrs"] = addrs;
  return body;
}

auto TableRequestBody(const std::vector<std::string>& args,
                      bool name_only)
    -> std::expected<nlohmann::json, std::string> {
  nlohmann::json body = {{"table", args.at(0)}};
  nlohmann::json entries = nlohmann::json::array();
  bool force = false;
  for (size_t i = 1; i < args.size(); ++i) {
    const auto& a = args[i];
    if (a == "--force") {
      force = true;
      continue;
    }
    if (name_only) {
      return std::unexpected(std::format(
          "`table reload` takes a table name and --force, not '{}'", a));
    }
    if (a.size() > 1 && a[0] == '@') {
      const std::string path = a.substr(1);
      std::ifstream in(path);
      if (!in) {
        return std::unexpected(
            std::format("cannot read '{}': {}", path,
                        std::strerror(errno)));
      }
      // The feed format fd reads: one prefix per line, `#` comments,
      // blank lines ignored.
      std::string line;
      while (std::getline(in, line)) {
        if (auto hash = line.find('#'); hash != std::string::npos) {
          line.erase(hash);
        }
        const auto b = line.find_first_not_of(" \t\r");
        if (b == std::string::npos) continue;
        const auto e = line.find_last_not_of(" \t\r");
        entries.push_back(line.substr(b, e - b + 1));
      }
      continue;
    }
    entries.push_back(a);
  }
  if (!name_only) body["entries"] = entries;
  if (force) body["force"] = true;
  return body;
}

namespace {

/// Unix seconds. The lease file and the journal are both stamped in
/// wall-clock time, because a lease expiry is a wall-clock fact.
auto NowSeconds() -> std::int64_t {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

/// The daemon stamps conntrack with bpf_ktime_get_ns(), which is
/// CLOCK_MONOTONIC — so an idle time is computed against the same
/// clock, not against the wall.
auto MonotonicNs() -> std::uint64_t {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

/// Render a device report as the wire body `show leases` renders.
///
/// Note what travels next to the list: `leases` and `journal` carry
/// *why* the list looks the way it does. The renderer is not allowed
/// to infer that from the list being empty, so it is sent whether or
/// not anything went wrong.
auto DeviceReportToJson(const lease::DeviceReport& r,
                        std::int64_t now) -> json {
  json devices = json::array();
  for (const auto& d : r.devices) {
    devices.push_back({
        {"mac", d.mac},
        {"address", d.address},
        {"hostname", d.hostname},
        {"zone", d.zone},
        {"first_seen", d.first_seen},
        {"first_seen_age", now - d.first_seen},
        {"first_seen_exact",
         d.precision == lease::FirstSeenPrecision::kObserved},
        {"last_seen", d.last_seen},
        {"last_seen_age", now - d.last_seen},
        {"last_arrival", d.last_arrival},
        {"expiry", d.expiry},
        {"expires_in", d.expiry > 0 ? d.expiry - now : 0},
        {"active", d.active},
        {"new", d.IsNew(now, lease::kNewWindowSeconds)},
        {"reserved", d.reserved},
        {"reserved_address", d.reserved_address},
        {"address_changes", d.address_changes},
    });
  }
  return {
      {"devices", devices},
      {"active", r.ActiveCount()},
      {"leases", lease::LeaseAvailabilityName(r.leases)},
      {"journal", lease::JournalAvailabilityName(r.journal)},
      {"detail", r.detail},
      {"lease_path", r.lease_path},
      {"journal_path", r.journal_path},
      {"unparsable", r.unparsable},
      {"ipv6_skipped", r.ipv6_skipped},
      {"arrived", r.changes.arrived},
      {"departed", r.changes.departed},
      {"readdressed", r.changes.readdressed},
      {"now", now},
  };
}

auto MakeOk(const std::string& id, json data)
    -> proto::Response {
  auto s = data.dump();
  return {
      .id = id,
      .status = proto::ResponseStatus::Ok,
      .data = {s.begin(), s.end()},
  };
}

auto MakeErr(const std::string& id,
             const std::string& code,
             const std::string& msg,
             const std::string& hint = "")
    -> proto::Response {
  return {
      .id = id,
      .status = proto::ResponseStatus::Error,
      .error = proto::ResponseError{code, msg, hint},
  };
}

auto MakeErr(const std::string& id,
             const proto::ResponseError& err)
    -> proto::Response {
  return {
      .id = id,
      .status = proto::ResponseStatus::Error,
      .error = err,
  };
}

auto ReadSysfs(const std::string& iface,
               const std::string& attr)
    -> std::string {
  auto path = std::format(
      "/sys/class/net/{}/{}", iface, attr);
  std::ifstream f(path);
  std::string val;
  if (f) std::getline(f, val);
  return val;
}

auto FormatMac(const std::string& raw) -> std::string {
  return raw;
}

auto FormatSpeed(const std::string& raw) -> std::string {
  if (raw.empty() || raw == "-1") return "unknown";
  long mbps = std::strtol(raw.c_str(), nullptr, 10);
  if (mbps >= 1000) {
    return std::format("{}G", mbps / 1000);
  }
  return std::format("{}M", mbps);
}

auto GatherInterfaces() -> json {
  json ifaces = json::array();
  struct ifaddrs* ifa_list = nullptr;
  if (getifaddrs(&ifa_list) != 0) return ifaces;

  std::map<std::string, json> by_name;
  for (auto* ifa = ifa_list; ifa; ifa = ifa->ifa_next) {
    if (!ifa->ifa_name) continue;
    std::string name = ifa->ifa_name;
    if (name == "lo") continue;
    if (by_name.find(name) == by_name.end()) {
      by_name[name] = {
          {"name", name},
          {"state", (ifa->ifa_flags & IFF_UP) ? "up"
                                              : "down"},
          {"running", (ifa->ifa_flags & IFF_RUNNING) != 0},
          {"mac", FormatMac(
               ReadSysfs(name, "address"))},
          {"mtu", ReadSysfs(name, "mtu")},
          {"speed", FormatSpeed(
               ReadSysfs(name, "speed"))},
          {"addresses", json::array()},
          {"rx_bytes", ReadSysfs(
               name, "statistics/rx_bytes")},
          {"tx_bytes", ReadSysfs(
               name, "statistics/tx_bytes")},
          {"rx_packets", ReadSysfs(
               name, "statistics/rx_packets")},
          {"tx_packets", ReadSysfs(
               name, "statistics/tx_packets")},
      };
    }
    if (ifa->ifa_addr) {
      char buf[64] = {};
      if (ifa->ifa_addr->sa_family == AF_INET) {
        auto* sin = reinterpret_cast<struct sockaddr_in*>(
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
  freeifaddrs(ifa_list);
  for (auto& [_, v] : by_name) ifaces.push_back(v);
  return ifaces;
}

/// How long to wait for fd, per command.
///
/// Three seconds is right for a question — fd answers those from
/// memory — and wrong by two orders of magnitude for `reload`, which
/// is the one command whose work is unbounded: fd runs `fwl compile`
/// and then loads and attaches BPF objects, synchronously, on the
/// same thread that serves this socket. It cannot answer while it is
/// working.
///
/// Measured on a booted image: `reload firewall` returned `fd did not
/// answer: recv timeout` while the reload was SUCCEEDING, and
/// `fctl status` half a minute later showed both zones attached and
/// the masquerade seeded. An operator reading that message has been
/// told their firewall is broken about a change that took, and the
/// documented next move for a commit fd did not apply is `rollback`
/// — which would undo it.
///
/// A compile is clang on whatever CPU the box has. Under emulation it
/// is tens of seconds; on the product board with a large policy it is
/// seconds. The timeout has to bound the pathological case, not the
/// median one.
constexpr int kFdTimeoutMs = 3000;
constexpr int kFdReloadTimeoutMs = 180000;

auto SendRawToFd(zmq::socket_t& sock, uint8_t cmd,
                 const std::string& payload = "",
                 int recv_timeout_ms = kFdTimeoutMs)
    -> std::expected<std::string, std::string> {
  std::string msg;
  msg += static_cast<char>(static_cast<uint8_t>(cmd));
  msg += payload;
  zmq::message_t req(msg.size());
  std::memcpy(req.data(), msg.data(), msg.size());
  if (!sock.send(req, zmq::send_flags::none)) {
    return std::unexpected("send failed");
  }
  sock.set(zmq::sockopt::rcvtimeo, recv_timeout_ms);
  zmq::message_t reply;
  bool got = static_cast<bool>(
      sock.recv(reply, zmq::recv_flags::none));
  sock.set(zmq::sockopt::rcvtimeo, kFdTimeoutMs);
  if (!got) {
    // Not "fd did not answer". The request is still on fd's queue and
    // the work it names may be finishing right now, so the message has
    // to leave the operator somewhere they can act: LOOK, do not
    // assume, and above all do not roll back a change that took.
    return std::unexpected(std::format(
        "no answer in {}s. fd is single-threaded and cannot reply "
        "while it compiles or loads a policy, so this may be a reload "
        "still running rather than a daemon that has stopped. Check "
        "`show status` and `show policy` before doing anything else — "
        "in particular before `rollback`, which would undo a change "
        "that succeeded.",
        recv_timeout_ms / 1000));
  }
  return std::string(
      static_cast<char*>(reply.data()), reply.size());
}

/// The legacy per-user editor preference, which `edit` no longer
/// reads: named in the refusal on a box where one is left, so the
/// operator who had chosen an editor is told how to choose it again.
auto LegacyEditorPreference() -> std::string {
  const auto in = cli::ReadEditorInputs(cli::EditorPreferencePath());
  return ::f::sysconfig::FindEditor(in.stored) ? in.stored : "";
}

auto RunSubprocess(const std::vector<std::string>& argv)
    -> std::pair<int, std::string> {
  int pipefd[2];
  if (pipe(pipefd) != 0) return {-1, "pipe failed"};

  pid_t pid = fork();
  if (pid < 0) {
    close(pipefd[0]);
    close(pipefd[1]);
    return {-1, "fork failed"};
  }
  if (pid == 0) {
    close(pipefd[0]);
    dup2(pipefd[1], STDOUT_FILENO);
    dup2(pipefd[1], STDERR_FILENO);
    close(pipefd[1]);
    std::vector<char*> args;
    for (auto& a : argv) {
      args.push_back(const_cast<char*>(a.c_str()));
    }
    args.push_back(nullptr);
    execvp(args[0], args.data());
    _exit(127);
  }
  close(pipefd[1]);
  std::string output;
  char buf[4096];
  ssize_t n;
  while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
    output.append(buf, n);
  }
  close(pipefd[0]);
  int status = 0;
  waitpid(pid, &status, 0);
  int rc = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return {rc, output};
}

auto RunInteractive(const std::vector<std::string>& argv)
    -> int {
  const pid_t parent = ::getpid();
  pid_t pid = fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    // The editor (or the systemd-run holding the sandboxed one) ends
    // with this process: a dropped session must not leave an editor,
    // and in the console's terminal a unit, behind it.
    ::prctl(PR_SET_PDEATHSIG, SIGHUP);
    if (::getppid() != parent) _exit(127);
    std::vector<char*> args;
    for (auto& a : argv) {
      args.push_back(const_cast<char*>(a.c_str()));
    }
    args.push_back(nullptr);
    execvp(args[0], args.data());
    _exit(127);
  }
  int status = 0;
  waitpid(pid, &status, 0);
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

auto FileMtime(const std::string& path) -> timespec {
  struct stat st {};
  if (stat(path.c_str(), &st) != 0) return {};
  return st.st_mtim;
}

auto ReadFile(const std::string& path) -> std::string {
  std::ifstream f(path);
  if (!f) return "";
  return std::string(std::istreambuf_iterator<char>(f),
                     std::istreambuf_iterator<char>());
}

auto WriteFile(const std::string& path,
               const std::string& content) -> bool {
  auto dir = std::filesystem::path(path).parent_path();
  std::filesystem::create_directories(dir);
  std::ofstream f(path);
  if (!f) return false;
  f << content;
  return f.good();
}

auto ListFwFiles(const std::string& source_path)
    -> std::vector<std::string> {
  std::vector<std::string> files;
  // Single source file.
  if (std::filesystem::is_regular_file(source_path)) {
    files.push_back(source_path);
    return files;
  }
  // A policy directory: main.fw and the zone files, in the order the
  // compiler puts them together (f/policy/files.h), never by name.
  if (auto dir = ::f::policy::ReadPolicyDir(source_path)) {
    for (const auto& f : *dir) {
      files.push_back(
          (std::filesystem::path(source_path) / f.name).string());
    }
    return files;
  }
  // Any other directory of .fw files.
  if (std::filesystem::is_directory(source_path)) {
    for (const auto& e :
         std::filesystem::directory_iterator(
             source_path)) {
      if (e.path().extension() == ".fw") {
        files.push_back(e.path().string());
      }
    }
    std::sort(files.begin(), files.end());
  }
  return files;
}

auto SplitLines(const std::string& text)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  std::istringstream ss(text);
  std::string line;
  while (std::getline(ss, line)) {
    if (!line.empty()) out.push_back(line);
  }
  return out;
}

auto SimpleDiff(const std::string& before,
                const std::string& after,
                const std::string& label) -> std::string {
  if (before == after) return "";
  std::string out;
  out += "--- " + label + " (running)\n";
  out += "+++ " + label + " (candidate)\n";
  std::istringstream ba(before), aa(after);
  std::string bl, al;
  bool have_b = true, have_a = true;
  while (have_b || have_a) {
    have_b = !!std::getline(ba, bl);
    have_a = !!std::getline(aa, al);
    if (!have_b && !have_a) break;
    std::string lb = have_b ? bl : "";
    std::string la = have_a ? al : "";
    if (lb != la) {
      if (!lb.empty()) out += "- " + lb + "\n";
      if (!la.empty()) out += "+ " + la + "\n";
    }
  }
  return out;
}

/// A session id unique among every `einheit-f` that can reach one
/// policy state directory.
///
/// The pid is not decoration. This id is what the edit lock compares
/// to decide who holds configure mode, and `AcquireEditLock` treats a
/// matching id as "our own session refreshing itself" — so two
/// processes that mint the same id are two operators the lock cannot
/// tell apart, and the second one walks straight into a held
/// candidate. The previous form was `s-<epoch-seconds>-<counter>` with
/// a per-process counter, which collides for every pair of sessions
/// opened in the same second: exactly what happens when a script, or a
/// second SSH login, follows the first.
auto NewSessionId() -> std::string {
  static int counter = 0;
  auto now = std::chrono::system_clock::now();
  auto epoch = std::chrono::duration_cast<
      std::chrono::milliseconds>(now.time_since_epoch())
                   .count();
  return std::format("s-{}-{}-{}", static_cast<long>(::getpid()), epoch,
                     ++counter);
}

struct CandidateConfig {
  std::string session_id;
  std::map<std::string, std::string> snapshots;
  bool active = false;
  /// Policy files this session created: going back removes them.
  std::set<std::string> created;
  /// One line per edit a verb made in this session, for the summary
  /// a confirmed commit carries.
  std::vector<std::string> edits;
  /// The system configuration as this session's `set` verbs have
  /// left it, or nothing while none has run. Staged here and applied
  /// once, so several edits get one confirm window.
  std::optional<std::string> system;
  /// `system.yaml` as it was when the first of them was staged: a file
  /// that changed since is not overwritten unseen.
  std::string system_base;
  std::vector<std::string> system_edits;
  /// What `show diff` and `show diff system` last showed, as a digest
  /// of the candidate text: the diff counts as looked at only while
  /// the candidate is still that text.
  std::string reviewed_policy;
  std::string reviewed_system;

  auto Clear() -> void { *this = CandidateConfig{}; }
};

class FLocalTransport final
    : public cli::transport::Transport {
 public:
  explicit FLocalTransport(FLocalConfig cfg)
      : cfg_(std::move(cfg)) {}

  /// A joinable poller thread at destruction would call terminate, so
  /// the watch is always stopped here as well as on Disconnect.
  ~FLocalTransport() override { StopWatch(); }

  auto Connect()
      -> std::expected<void, Error_t> override {
    // Connecting to a dead ipc:// path succeeds, so this proves
    // nothing about fd being up; every command finds that out for
    // itself and says so.
    (void)OpenFdSocket();
    return {};
  }

  auto Disconnect() -> void override {
    StopWatch();
    zmq_sock_.reset();
    zmq_ctx_.reset();
    fd_connected_ = false;
    if (confd_) {
      confd_->Disconnect();
      confd_.reset();
    }
    // BPF map FDs are closed by the OS on process exit.
  }

  auto SendRequest(
      const proto::Request& req,
      std::chrono::milliseconds /*timeout*/)
      -> std::expected<proto::Response, Error_t> override {
    // The feature switches, before anything else. The shell does not
    // register a command whose feature is off, so this is reached
    // only by a caller that did not go through that list (a replay, a
    // macro, a shell started before the switch was thrown). The
    // answer is the same sentence either way.
    if (auto why = RefusalFor(req.command, Features())) {
      return MakeErr(req.id, "feature_off", *why,
                     "`show features` lists what this box does; the "
                     "switches are in " + cfg_.features.etc +
                         " and are root's to change");
    }
    // Locked (the console's terminal): nothing that runs an editor or
    // reads or writes a file named on the command line (locked.h).
    if (cfg_.locked) {
      if (auto why = LockedRefusal(req.command, req.args)) {
        return MakeErr(req.id, "locked", *why,
                       "this is the web console's terminal, which runs "
                       "einheit-f --locked");
      }
    }
    if (req.command == "show_features") {
      return HandleShowFeatures(req);
    }
    if (req.command == "show_change_rules") {
      return HandleShowChangeRules(req);
    }
    if (req.command == "change_rule_set") {
      return HandleSetChangeRule(req);
    }
    if (req.command == "show_status") {
      return HandleShowStatus(req);
    }
    if (req.command == "ui_user_set") {
      return HandleUiUserSet(req);
    }
    if (req.command == "ui_user_delete") {
      return HandleUiUserDelete(req);
    }
    if (req.command == "show_ui_users") {
      return HandleShowUiUsers(req);
    }
    if (req.command == "show_setup_code") {
      return HandleShowSetupCode(req);
    }
    if (req.command == "show_update" || req.command.starts_with("update_")) {
      return HandleUpdate(req);
    }
    if (req.command == "show_backups" || req.command == "backup_now" ||
        req.command == "backup_schedule_set" ||
        req.command == "backup_keep_set" ||
        req.command == "backup_delete") {
      return HandleBackup(req);
    }
    if (req.command == "backup_restore") return HandleRestoreBackup(req);
    if (req.command == "show_history" ||
        req.command == "history_remote_set" ||
        req.command == "history_remote_delete" ||
        req.command == "history_push") {
      return HandleHistory(req);
    }
    if (req.command == "history_restore") return HandleRestoreHistory(req);
    if (req.command == "service_restart") return HandleServiceRestart(req);
    if (req.command == "show_ssh") return HandleShowSsh(req);
    if (req.command == "ssh_set" || req.command == "ssh_delete") {
      return HandleSshSet(req);
    }
    if (req.command == "show_ssh_keys" || req.command == "ssh_key_add" ||
        req.command == "ssh_key_delete") {
      return HandleSshKeys(req);
    }
    if (req.command == "ui_certificate_set") {
      return HandleUiCertificateSet(req);
    }
    if (req.command == "show_interfaces") {
      return HandleShowInterfaces(req);
    }
    if (req.command == "show_leases") {
      return HandleShowLeases(req);
    }
    if (req.command == "show_device") {
      return HandleShowDevice(req);
    }
    if (req.command == "set_reservation") {
      return HandleSetReservation(req);
    }
    if (req.command == "no_reservation") {
      return HandleNoReservation(req);
    }
    if (req.command == "show_zones") {
      return HandleShowZones(req);
    }
    if (req.command == "show_drops") {
      return HandleShowDrops(req);
    }
    if (req.command == "show_verdict") {
      return HandleShowVerdict(req);
    }
    if (req.command == "show_nat") {
      return FdQuery(req.id, fd_cmd::kGetNat);
    }
    if (req.command == "show_conntrack") {
      return FdQuery(req.id, fd_cmd::kGetConntrack);
    }
    if (req.command == "show_conntrack_settings") {
      return HandleShowConntrackSettings(req);
    }
    if (req.command == "show_l7") {
      if (auto err = RequireFd(req.id)) return *err;
      auto reply = AskFd(fd_cmd::kGetL7);
      if (!reply.ok) {
        return MakeErr(req.id, "fd_error", reply.error,
                       "an fd older than 0.18 has no `show l7`");
      }
      return MakeOk(req.id, reply.body);
    }
    if (req.command == "show_l7_flows") return HandleShowL7Flows(req);
    if (req.command == "l7_set") return HandleSetL7(req);
    if (req.command == "conntrack_clear") {
      return HandleClearConntrack(req);
    }
    if (req.command == "show_counters") {
      return HandleShowCounters(req);
    }
    if (req.command == "reload_firewall") {
      return HandleReloadFirewall(req);
    }
    if (req.command == "confirm_firewall") {
      return HandleConfirmFirewall(req);
    }
    if (req.command == "configure") {
      return HandleConfigure(req, /*force=*/false);
    }
    if (req.command == "configure_force") {
      return HandleConfigure(req, /*force=*/true);
    }
    if (req.command == "show_configure_lock") {
      return HandleShowConfigureLock(req);
    }
    if (req.command == "clear_configure_lock") {
      return HandleClearConfigureLock(req);
    }
    if (req.command == "commit") {
      return HandleCommit(req);
    }
    if (req.command == "commit_confirmed") {
      return HandleCommitConfirmed(req);
    }
    if (req.command == "check_policy") {
      return HandleCheckPolicy(req);
    }
    if (req.command == "test_policy") {
      return HandleTestPolicy(req);
    }
    if (req.command == "confirm") {
      return HandleConfirm(req);
    }
    if (req.command == "rollback_now") {
      return HandleRollbackNow(req);
    }
    if (req.command == "extend_confirm") {
      return HandleExtend(req);
    }
    if (req.command == "discard_system") {
      return HandleDiscardSystem(req);
    }
    if (req.command == "rollback") {
      return HandleRollback(req);
    }
    if (req.command == "set") {
      return HandleSet(req);
    }
    if (req.command == "delete") {
      return HandleDelete(req);
    }
    if (req.command == "show_config") {
      return HandleShowConfig(req);
    }
    if (req.command == "show_diff") {
      return HandleShowDiff(req);
    }
    if (req.command == "show_diff_system") {
      return HandleShowDiffSystem(req);
    }
    if (req.command == "show_commits") {
      return HandleShowCommits(req);
    }
    if (req.command == "edit") {
      return HandleEdit(req);
    }
    if (req.command == "show_files") {
      return HandleShowFiles(req);
    }
    if (req.command == "new_file") {
      return HandleNewFile(req);
    }
    if (req.command == "rename_file") {
      return HandleRenameFile(req);
    }
    if (req.command == "delete_file") {
      return HandleDeleteFile(req);
    }
    if (req.command == "set_editor") {
      return HandleSetEditor(req);
    }
    if (req.command == "editor_clear") {
      return HandleEditorClear(req);
    }
    if (req.command == "show_editor") {
      return HandleShowEditor(req);
    }
    if (req.command == "iface_set_address") {
      return HandleIfaceSetAddress(req);
    }
    if (req.command == "show_policy") {
      return HandleShowPolicy(req);
    }
    if (req.command == "move_rule") {
      return HandleMoveRule(req);
    }
    if (req.command == "set_table") {
      return HandleSetTable(req);
    }
    if (req.command == "no_table") {
      return HandleNoTable(req);
    }
    if (req.command == "ban") {
      return HandleBan(req, false);
    }
    if (req.command == "unban") {
      return HandleBan(req, true);
    }
    if (req.command == "set_rule") {
      return HandleSetRule(req);
    }
    if (req.command == "set_upstream") {
      return HandleSetUpstream(req);
    }
    if (req.command == "no_upstream") {
      return HandleNoUpstream(req);
    }
    if (req.command == "insert_rule") {
      return HandleInsertRule(req);
    }
    if (req.command == "policy_split" || req.command == "policy_join") {
      return HandlePolicyForm(req, req.command == "policy_split");
    }
    if (req.command == "policy_file_add" ||
        req.command == "policy_file_rename" ||
        req.command == "policy_file_remove") {
      return HandlePolicyFile(req);
    }
    if (req.command == "no_rule") {
      return HandleNoRule(req);
    }
    if (req.command == "set_forward") {
      return HandleSetForward(req);
    }
    if (req.command == "no_forward") {
      return HandleNoForward(req);
    }
    if (req.command == "dhcp_set") {
      return HandleDhcpSet(req);
    }
    if (req.command == "dhcp_delete") {
      return HandleDhcpDelete(req);
    }
    if (req.command == "dns_set") {
      return HandleDnsSet(req);
    }
    if (req.command == "dns_delete") {
      return HandleDnsDelete(req);
    }
    if (req.command == "dns_host_set") {
      return HandleDnsHostSet(req);
    }
    if (req.command == "dns_host_delete") {
      return HandleDnsHostDelete(req);
    }
    if (req.command == "log_level_set") {
      return HandleSetLogLevel(req);
    }
    if (req.command == "autoreload_set") {
      return HandleSetAutoreload(req);
    }
    if (req.command == "autoreload_off") {
      return HandleAutoreloadOff(req);
    }
    if (req.command == "conntrack_set") {
      return HandleSetConntrack(req);
    }
    if (req.command == "table_add") {
      return HandleTableWrite(req, fd_cmd::kTableAdd);
    }
    if (req.command == "table_del") {
      return HandleTableWrite(req, fd_cmd::kTableDel);
    }
    if (req.command == "table_replace") {
      return HandleTableWrite(req, fd_cmd::kTableReplace);
    }
    if (req.command == "table_forget") {
      return HandleTableWrite(req, fd_cmd::kTableForget);
    }
    if (req.command == "table_reload") {
      return HandleTableWrite(req, fd_cmd::kTableReload);
    }
    if (req.command == "show_tables") {
      return HandleShowTables(req);
    }
    if (req.command == "endpoint_attach" ||
        req.command == "endpoint_detach" ||
        req.command == "show_endpoints") {
      return HandleEndpoint(req);
    }
    if (req.command == "dhcp_dns_set") {
      return HandleDhcpDnsSet(req);
    }
    if (req.command == "dhcp_ntp_set") {
      return HandleDhcpKeySet(
          req, sc::DhcpKey::kNtpServers, "ntp", "[<server> ...]",
          "advertise time servers over dhcp",
          "this box, when it serves NTP on the zone; otherwise none");
    }
    if (req.command == "dhcp_gateway_set") {
      return HandleDhcpKeySet(req, sc::DhcpKey::kGateway, "gateway",
                              "[<address>]", "advertise the gateway",
                              "this box");
    }
    if (req.command == "dhcp_domain_set") {
      return HandleDhcpKeySet(req, sc::DhcpKey::kDomain, "domain",
                              "[<domain>]", "give clients a domain",
                              "none");
    }
    if (req.command == "dhcp_search_set") {
      return HandleDhcpKeySet(req, sc::DhcpKey::kSearch, "search",
                              "[<domain> ...]",
                              "give clients a DNS search list", "none");
    }
    if (req.command == "dhcp_lease_set") {
      return HandleDhcpKeySet(req, sc::DhcpKey::kLease, "lease",
                              "[<time>]", "set the lease time", "12h");
    }
    if (req.command == "dhcp_static_set") {
      return HandleDhcpKeySet(req, sc::DhcpKey::kStaticOnly,
                              "static-only", "<on|off>",
                              "answer reserved devices only", "off");
    }
    if (req.command == "dhcp_option_set") {
      return HandleDhcpOptionSet(req);
    }
    if (req.command == "dhcp_option_delete") {
      return HandleDhcpOptionDelete(req);
    }
    if (req.command == "show_dhcp") {
      return HandleShowDhcp(req);
    }
    if (req.command == "hostname_set") {
      return HandleHostnameSet(req);
    }
    if (req.command == "hostname_clear") {
      return HandleHostnameClear(req);
    }
    if (req.command == "timezone_clear") {
      return HandleTimezoneClear(req);
    }
    if (req.command == "timezone_set") {
      return HandleTimezoneSet(req);
    }
    if (req.command == "ntp_set") {
      return HandleNtpSet(req);
    }
    if (req.command == "route_set") {
      return HandleRouteSet(req);
    }
    if (req.command == "vlan_delete") {
      return HandleVlanDelete(req);
    }
    if (req.command == "vlan_set") {
      return HandleVlanSet(req);
    }
    if (req.command == "log_remote_set") {
      return HandleLogRemoteSet(req);
    }
    if (req.command == "metrics_set") return HandleMetricsSet(req);
    if (req.command == "log_retention_set") {
      return HandleLogRetentionSet(req);
    }
    if (req.command == "show_metrics") return HandleShowMetrics(req);
    if (req.command == "metrics_password_set" ||
        req.command == "metrics_password_delete") {
      return HandleMetricsPassword(req);
    }
    if (req.command == "log_remote_delete") {
      return HandleLogRemoteDelete(req);
    }
    if (req.command == "route_delete") {
      return HandleRouteDelete(req);
    }
    if (req.command == "show_routes") {
      return HandleShowRoutes(req);
    }
    if (req.command == "show_version") {
      return HandleShowVersion(req);
    }
    if (req.command == "show_boot") {
      return HandleShowBoot(req);
    }
    if (req.command == "save_config") {
      return HandleSaveConfig(req);
    }
    if (req.command == "load_config") {
      return HandleLoadConfig(req);
    }
    if (req.command == "ntp_delete") {
      return HandleNtpDelete(req);
    }
    if (req.command == "zone_set") {
      return HandleZoneSet(req);
    }
    if (req.command == "zone_delete") {
      return HandleZoneDelete(req);
    }
    if (req.command == "iface_set_zone") {
      return HandleIfaceSetZone(req);
    }
    if (req.command == "iface_del_zone") {
      return HandleIfaceDelZone(req);
    }
    if (req.command == "iface_del_address") {
      return HandleIfaceDelAddress(req);
    }
    if (req.command == "iface_set_gateway") {
      return HandleIfaceSetGateway(req);
    }
    if (req.command == "iface_del_gateway") {
      return HandleIfaceDelGateway(req);
    }
    if (req.command == "iface_set_mtu") {
      return HandleIfaceSetMtu(req);
    }
    if (req.command == "iface_set_state") {
      return HandleIfaceSetState(req);
    }
    if (req.command == "show_log") {
      return HandleShowLog(req);
    }
    if (req.command == kLogJournalWire) {
      return HandleLogJournal(req);
    }
    if (req.command == kLogExploreWire) {
      // The shell runs it (log_command.h); a request that gets here
      // came from something with no terminal to draw on.
      return MakeErr(req.id, "no_terminal",
                     "`log explore` is full-screen and runs in the shell",
                     "`show log` prints the same lines");
    }
    if (req.command == "show_system") {
      return HandleShowSystem(req);
    }
    if (req.command == "show_ipv6") {
      return HandleShowIpv6(req);
    }
    if (req.command == "show_time") {
      return HandleShowTime(req);
    }
    if (req.command == "show_storage") {
      return HandleShowStorage(req);
    }
    if (req.command == "show_install") {
      return HandleShowInstall(req);
    }
    if (req.command == "show_dns") {
      return HandleShowDns(req);
    }
    if (req.command == "show_services") {
      return HandleShowServices(req);
    }
    if (req.command == "check_system") {
      return HandleCheckSystem(req);
    }
    if (req.command == "apply_system") {
      return HandleApplySystem(req);
    }
    if (req.command == "apply_system_confirmed") {
      return HandleApplySystemConfirmed(req);
    }
    if (req.command == "apply_system_auto") {
      return HandleApplySystemAuto(req);
    }
    if (req.command == "rollback_system") {
      return HandleRollbackSystem(req);
    }
    if (req.command == "confirm_system") {
      return HandleConfirmSystem(req);
    }
    return MakeErr(req.id, "unknown_command",
                   "Unknown command: " + req.command);
  }

  /// `show zones [rate [seconds]]`. With `rate`, two readings of the
  /// verdict counters that many seconds apart (2 unless said, at most
  /// 60), and the difference as packets and bits a second.
  auto HandleShowZones(const proto::Request& req) -> proto::Response {
    if (req.args.empty()) return FdQuery(req.id, fd_cmd::kGetZones);
    int seconds = 2;
    if (req.args[0] != "rate" || req.args.size() > 2 ||
        (req.args.size() == 2 &&
         ((seconds = std::atoi(req.args[1].c_str())) < 1 ||
          seconds > 60))) {
      return MakeErr(req.id, "bad_argument",
          std::format("unexpected '{}'", req.args.back()),
          "show zones, or show zones rate [seconds] (1 to 60; 2 when "
          "left out)");
    }
    if (auto err = RequireFd(req.id)) return *err;
    auto first = AskFd(fd_cmd::kGetZones);
    if (!first.ok) return MakeErr(req.id, "fd_error", first.error);
    const auto t0 = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(std::chrono::seconds(seconds));
    auto second = AskFd(fd_cmd::kGetZones);
    if (!second.ok) return MakeErr(req.id, "fd_error", second.error);
    const double took = std::chrono::duration<double>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
    auto rated = ZoneRates(first.body, second.body, took);
    bool any = false;
    if (rated.is_array()) {
      for (const auto& z : rated) {
        any = any || (z.is_object() && z.contains("stats") &&
                      z["stats"].is_object() &&
                      z["stats"].contains("rate"));
      }
    }
    if (!any) {
      return MakeErr(req.id, "no_stats",
          "no zone of the running policy counts what it allows and "
          "drops (or the policy was reloaded while this measured), so "
          "there is no rate to show",
          "`set zone <zone> stats on` makes a zone count; `show "
          "interfaces` has the kernel's own per-port counters");
    }
    return MakeOk(req.id, rated);
  }

  /// The entries fd holds for every table of the running policy:
  /// `{<name>: [<entry>, ...]}`. A table fd would not list is left
  /// out and named in `missed`.
  auto LiveTables(std::vector<std::string>* missed,
                  json* answers = nullptr,
                  json* endpoint_answers = nullptr) -> json {
    return LiveVerdictTables(
        [this](const std::string& payload) -> std::optional<json> {
          auto r = AskFd(fd_cmd::kTableList, payload);
          if (!r.ok) return std::nullopt;
          return r.body;
        },
        missed, answers, endpoint_answers);
  }

  /// `show verdict <zone> <proto> from <a> to <b>`: what the policy
  /// does to that packet and which statement decides, by the policy's
  /// own interpreter on the policy file, with the tables as fd holds
  /// them now.
  auto HandleShowVerdict(const proto::Request& req) -> proto::Response {
    namespace fs = std::filesystem;
    auto query = ParseVerdictWords(req.args);
    if (!query) {
      return MakeErr(req.id, "bad_argument", query.error(),
                     VerdictUsage());
    }
    // No zone named: the one this box reaches the source by, as the
    // kernel routes it now (`ip route get`), from the zone that lists
    // that interface, or the endpoints zone of the endpoint it is.
    std::string found_by;
    const bool fd_up = FdSocketPresent() && FdStatus().has_value();
    std::string dev;
    if (query->zone.empty()) {
      auto [rrc, rout] = RunSubprocess({"ip", "-j", "route", "get",
                                        query->src});
      dev = rrc == 0 ? RouteDevice(rout) : std::string();
      if (dev == "local") {
        return MakeErr(req.id, "bad_argument",
            std::format("{} is this box's own address: what the box sends "
                        "meets no zone's rules",
                        query->src),
            VerdictUsage());
      }
      if (dev.empty()) {
        return MakeErr(req.id, "no_such_zone",
            std::format("this box has no route to {}, so the zone it "
                        "would arrive in is not known: name the zone",
                        query->src),
            VerdictUsage());
      }
      for (const auto& path : ListFwFiles(SourcePath())) {
        query->zone = ZoneOfInterface(ReadFile(path), dev);
        if (!query->zone.empty()) break;
      }
    }
    // A source that is one of an endpoints zone's endpoints is asked of
    // that zone's @tc_ingress, run for the endpoint, with what it
    // resolved.
    if (fd_up) {
      auto eps = AskFd(fd_cmd::kEndpointList, "");
      auto ep = eps.ok ? VerdictEndpointOf(eps.body, query->src, dev)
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
      return MakeErr(req.id, "no_such_zone",
          std::format("this box reaches {} by {}, which no zone of the "
                      "policy lists: name the zone",
                      query->src, dev),
          VerdictUsage());
    }
    if (found_by.empty() && !dev.empty()) {
      found_by = std::format("this box reaches {} by {}", query->src, dev);
    }
    auto file = FileForZone(query->zone);
    if (!file && query->endpoint) {
      for (const auto& path : ListFwFiles(SourcePath())) {
        if (DeclaresEndpointsZone(ReadFile(path), query->zone)) {
          file = path;
          break;
        }
      }
    }
    if (!file) return MakeErr(req.id, "no_such_zone", file.error());
    const auto source = ReadFile(*file);
    std::vector<std::string> missed;
    json tables = json::object();
    json answers = json::object();
    json by_endpoint = json::object();
    json loaded;
    if (fd_up) {
      tables = LiveTables(&missed, &answers, &by_endpoint);
      loaded = LoadedPolicy(ListFwFiles(SourcePath()));
    }
    // What the endpoint resolved, from the endpoint-keyed tables.
    if (query->endpoint) {
      for (auto& [name, rows] :
           EndpointVerdictAnswers(by_endpoint, query->endpoint->ifindex)
               .items()) {
        answers[name] = rows;
      }
    }
    std::error_code ec;
    const auto dir = fs::temp_directory_path(ec) /
                     std::format("f-verdict-{}", ::getpid());
    fs::create_directories(dir, ec);
    const auto pkt = (dir / "packet.pkt").string();
    if (!WriteFile(pkt, VerdictCase(*query, tables, answers,
                                    KernelBoxAddresses()))) {
      return MakeErr(req.id, "write_failed",
          std::format("could not write the packet under {}",
                      dir.string()));
    }
    // A policy directory is interpreted whole, and its verdict names
    // the file of the rule that decided.
    std::vector<::f::policy::Segment> segments;
    std::string text = source;
    if (SourceIsDir()) {
      if (auto files = ::f::policy::ReadPolicyDir(SourcePath())) {
        if (auto a = ::f::policy::Assemble(*files)) {
          segments = a->segments;
          text = a->text;
        }
      }
    }
    std::vector<std::string> argv = {
        cfg_.fwl_path, "interpret", SourceIsDir() ? SourcePath() : *file,
        pkt};
    for (auto& a : VerdictNameArgs(*query)) argv.push_back(std::move(a));
    auto [rc, out] = RunSubprocess(argv);
    fs::remove_all(dir, ec);
    auto verdict = ParseVerdict(out, text, segments);
    if (rc != 0 || !verdict.value("ok", false)) {
      return MakeErr(req.id, "interpret_failed",
          std::format("`{} interpret` did not give a verdict: {}",
                      cfg_.fwl_path, out.empty() ? "(no output)" : out),
          "`check` says whether the policy compiles; " + VerdictUsage());
    }
    verdict["zone"] = query->zone;
    if (!found_by.empty()) verdict["zone_found_by"] = found_by;
    // How many answers of what clients resolved the case was given.
    std::size_t held = 0;
    for (const auto& [name, rows] : answers.items()) held += rows.size();
    if (!answers.empty()) verdict["dns_answers"] = held;
    verdict["file"] = verdict.contains("file")
                          ? (std::filesystem::path(SourcePath()) /
                             verdict["file"].get<std::string>())
                                .string()
                          : *file;
    verdict["packet"] = std::format(
        "{} {}{} -> {}{}", query->proto, query->src,
        query->src_port ? ":" + std::to_string(query->src_port) : "",
        query->dst,
        query->dst_port ? ":" + std::to_string(query->dst_port) : "");
    if (!query->sni.empty()) verdict["sni"] = query->sni;
    if (!query->host.empty()) verdict["host"] = query->host;
    verdict["tables"] = fd_up ? "live" : "empty";
    verdict["tables_missed"] = missed;
    verdict["candidate"] = candidate_.active;
    if (loaded.is_object()) {
      verdict["drift"] = loaded.value("drift", std::string());
      verdict["drift_text"] = loaded.value("drift_text", std::string());
    }
    return MakeOk(req.id, verdict);
  }

  /// `show drops [zone <z>] [source <address|cidr>] [since <n>s|m|h]`:
  /// the drop events fd holds (it keeps 2048), filtered here.
  auto HandleShowDrops(const proto::Request& req) -> proto::Response {
    auto filter = ParseDropFilter(req.args);
    if (!filter) {
      return MakeErr(req.id, "bad_argument", filter.error(),
          "show drops [zone <name>] [source <address|prefix>] [since "
          "<n>s|m|h]");
    }
    if (filter->follow) {
      // One request gets one answer; following is the shell's `watch`.
      return MakeErr(req.id, "use_watch",
          "`show drops` prints what fd holds and returns; it does not "
          "stay open",
          "to follow drops as they happen: `watch show drops` (Ctrl-C "
          "ends it). Filters apply to `show drops` only");
    }
    auto resp = FdQuery(req.id, fd_cmd::kGetDropEvents,
                        R"({"since": 0, "max": 2048})");
    if (resp.status != proto::ResponseStatus::Ok || filter->Empty()) {
      return resp;
    }
    auto body = json::parse(std::string(resp.data.begin(), resp.data.end()),
                            nullptr, false);
    if (!body.is_object()) return resp;
    return MakeOk(req.id,
                  FilterDrops(std::move(body), *filter,
                              NowSeconds() * 1'000'000'000));
  }

  /// Subscribe to an event topic.
  ///
  /// This used to return success for anything and then deliver
  /// nothing, which made `watch` sit there looking like a quiet
  /// network. A topic with no source behind it is now refused by name.
  auto Subscribe(const std::string& topic_prefix,
                 cli::transport::EventCallback cb)
      -> std::expected<void, Error_t> override {
    if (topic_prefix != kLeaseTopic && topic_prefix != kDropTopic) {
      return std::unexpected(Error_t{
          cli::transport::TransportError::InvalidState,
          std::format(
              "nothing on this box publishes '{}'; the live topics "
              "are '{}' and '{}'",
              topic_prefix, kLeaseTopic, kDropTopic)});
    }
    {
      std::lock_guard<std::mutex> lk(watch_mu_);
      if (watch_thread_.joinable()) {
        return std::unexpected(Error_t{
            cli::transport::TransportError::InvalidState,
            std::format("already watching {}", watch_topic_)});
      }
      watch_stop_ = false;
      watch_topic_ = topic_prefix;
    }
    const bool drops = topic_prefix == kDropTopic;
    watch_thread_ = std::thread([this, drops, cb = std::move(cb)] {
      if (drops) {
        PollDrops(cb);
      } else {
        PollLeases(cb);
      }
    });
    return {};
  }

  auto Unsubscribe(const std::string& topic_prefix)
      -> std::expected<void, Error_t> override {
    if (topic_prefix != kLeaseTopic && topic_prefix != kDropTopic) {
      return std::unexpected(Error_t{
          cli::transport::TransportError::InvalidState,
          std::format("not subscribed to '{}'", topic_prefix)});
    }
    StopWatch();
    return {};
  }

 private:
  /// The one topic this transport can actually publish. Named here so
  /// the adapter and the transport agree on the spelling.
  static constexpr const char* kLeaseTopic = "leases";
  /// The policy's drop events as they happen: `watch show drops`.
  static constexpr const char* kDropTopic = "drops";
  std::string watch_topic_;

  FLocalConfig cfg_;
  std::unique_ptr<zmq::context_t> zmq_ctx_;
  std::unique_ptr<zmq::socket_t> zmq_sock_;
  bool fd_connected_ = false;
  CandidateConfig candidate_;
  // Client onto f-confd, the process that owns the commit-confirmed
  // revert timer. Created on first use; a CLI on a box without it must
  // still be able to do everything else.
  std::unique_ptr<cli::transport::Transport> confd_;
  bool confd_probed_ = false;
  bool confd_up_ = false;
  /// What the look at f-confd's socket file found, before any request.
  ::f::Reach confd_reach_ = ::f::Reach::kReachable;

  // The lease poller behind `watch show leases`.
  std::thread watch_thread_;
  std::mutex watch_mu_;
  std::condition_variable watch_cv_;
  bool watch_stop_ = false;

  auto StopWatch() -> void {
    {
      std::lock_guard<std::mutex> lk(watch_mu_);
      watch_stop_ = true;
    }
    watch_cv_.notify_all();
    if (watch_thread_.joinable()) watch_thread_.join();
  }

  /// Re-read the lease file until told to stop, publishing an event on
  /// the first pass and thereafter only when something changed.
  ///
  /// Repainting a still screen every two seconds would bury the one
  /// line the operator is waiting for, so a quiet segment stays quiet
  /// — but the first paint is immediate, because a watch that shows
  /// nothing until something happens is indistinguishable from a watch
  /// that is broken.
  auto PollLeases(const cli::transport::EventCallback& cb) -> void {
    bool first = true;
    for (;;) {
      auto now = NowSeconds();
      auto parsed = sc::ParseSystemConfigFile(SystemConfigPath());
      json body;
      if (!parsed) {
        // The watch keeps running: a system config being edited
        // underneath it is exactly when an operator is watching.
        body = {
            {"devices", json::array()},
            {"leases", "no-dhcp-configured"},
            {"journal", "unknown"},
            {"detail",
             std::format("{} does not parse", SystemConfigPath())},
            {"now", now},
        };
      } else {
        auto report =
            lease::CollectDevices(*parsed, ViewOptions(), now);
        const bool quiet = report.changes.Quiet();
        if (!first && quiet) {
          if (WaitOrStop()) return;
          continue;
        }
        body = DeviceReportToJson(report, now);
      }
      proto::Event ev;
      ev.topic = kLeaseTopic;
      ev.timestamp = Rfc3339(now);
      auto s = body.dump();
      ev.data.assign(s.begin(), s.end());
      cb(ev);
      first = false;
      if (WaitOrStop()) return;
    }
  }

  /// Ask fd for the drop events after the last one seen, once a
  /// second, and publish the new ones. On its own socket: a REQ socket
  /// belongs to one thread, and the shell's is the main thread's.
  ///
  /// The first event carries the last few fd already holds, so a watch
  /// that starts on a quiet box still shows that it works; after that
  /// only what is new, and a second with nothing new prints nothing.
  auto PollDrops(const cli::transport::EventCallback& cb) -> void {
    std::uint64_t since = 0;
    bool first = true;
    for (;;) {
      json body;
      try {
        zmq::context_t ctx(1);
        zmq::socket_t sock(ctx, zmq::socket_type::req);
        sock.set(zmq::sockopt::linger, 0);
        sock.set(zmq::sockopt::sndtimeo, 1000);
        sock.connect(cfg_.fd_socket);
        auto reply = SendRawToFd(
            sock, fd_cmd::kGetDropEvents,
            json{{"since", since}, {"max", first ? 2048 : 512}}.dump(),
            1500);
        body = reply ? json::parse(*reply, nullptr, false)
                     : json{{"error", reply.error()}};
      } catch (const zmq::error_t& e) {
        body = json{{"error", e.what()}};
      }
      if (body.is_object() && !body.contains("error")) {
        auto events = body.value("events", json::array());
        since = body.value("next", since);
        if (first && events.size() > 20) {
          events.erase(events.begin(), events.end() - 20);
        }
        if (first || !events.empty()) {
          body["events"] = std::move(events);
          body["first"] = first;
          Publish(cb, kDropTopic, body);
        }
        first = false;
      } else if (first) {
        // Said once: a watch that shows nothing when fd is down looks
        // like a quiet network.
        Publish(cb, kDropTopic,
                {{"error", body.is_object()
                               ? body.value("error", std::string("?"))
                               : std::string("fd sent no JSON")}});
        first = false;
      }
      std::unique_lock<std::mutex> lk(watch_mu_);
      watch_cv_.wait_for(lk, std::chrono::seconds(1),
                         [this] { return watch_stop_; });
      if (watch_stop_) return;
    }
  }

  auto Publish(const cli::transport::EventCallback& cb, const char* topic,
               const json& body) -> void {
    proto::Event ev;
    ev.topic = topic;
    ev.timestamp = Rfc3339(NowSeconds());
    auto text = body.dump();
    ev.data.assign(text.begin(), text.end());
    cb(ev);
  }

  /// Sleep for the poll interval. Returns true when asked to stop, so
  /// Ctrl-C does not have to wait out the interval.
  auto WaitOrStop() -> bool {
    std::unique_lock<std::mutex> lk(watch_mu_);
    watch_cv_.wait_for(lk, cfg_.lease_poll,
                       [this] { return watch_stop_; });
    return watch_stop_;
  }

  static auto Rfc3339(std::int64_t epoch) -> std::string {
    auto t = static_cast<std::time_t>(epoch);
    std::tm tm{};
    ::gmtime_r(&t, &tm);
    char buf[32] = {};
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S.000Z", &tm);
    return buf;
  }

  /// Connect to f-confd and prove it answers. The connection alone
  /// proves nothing — a ZMQ connect to a dead ipc:// path succeeds.
  auto ConfdAvailable() -> bool {
    if (confd_probed_) return confd_up_;
    confd_probed_ = true;
    // A socket this user may not open is not a daemon that is down.
    // ZMQ retries a refused connect in silence, so without this look
    // the probe below times out and the operator is told to start a
    // daemon that is running.
    confd_reach_ = ::f::CheckSocketFile(cfg_.confd_socket);
    if (confd_reach_ == ::f::Reach::kPermissionDenied) return false;
    cli::transport::ZmqLocalConfig tcfg;
    tcfg.control_endpoint = cfg_.confd_socket;
    auto tx = cli::transport::NewZmqLocalTransport(tcfg);
    if (!tx) return false;
    if (!(*tx)->Connect()) return false;
    confd_ = std::move(*tx);
    proto::Request probe;
    probe.id = "probe";
    probe.command = "show_status";
    auto resp = confd_->SendRequest(
        probe, std::chrono::milliseconds(500));
    confd_up_ = resp.has_value() &&
                resp->status == proto::ResponseStatus::Ok;
    if (!confd_up_) {
      confd_->Disconnect();
      confd_.reset();
    }
    return confd_up_;
  }

  /// One request to f-confd, with the caller's identity carried over.
  auto ConfdRequest(const proto::Request& from,
                    const std::string& command,
                    std::vector<std::string> args = {},
                    std::optional<std::string> session = {},
                    std::chrono::milliseconds timeout =
                        std::chrono::seconds(10),
                    std::unordered_map<std::string, std::string> flags = {})
      -> std::expected<proto::Response, std::string> {
    if (!confd_) {
      return std::unexpected(
          confd_reach_ == ::f::Reach::kPermissionDenied
              ? ::f::ReachText(confd_reach_, cfg_.confd_socket, "f-confd")
              : std::string("f-confd is not running"));
    }
    proto::Request req;
    req.id = from.id;
    req.user = from.user;
    req.role = from.role;
    req.command = command;
    req.args = std::move(args);
    req.session_id = std::move(session);
    // f-confd holds the box's change rules against every apply
    // itself: a commit carries what SystemGate just judged, so the
    // daemon judges the same facts and not a client that says nothing.
    if (command.starts_with("commit")) {
      req.flags = system_evidence_;
      system_evidence_.clear();
    }
    for (auto& [k, v] : flags) req.flags[k] = std::move(v);
    auto resp = confd_->SendRequest(req, timeout);
    if (!resp) return std::unexpected(resp.error().message);
    return *resp;
  }

  /// The refusal for a caller f-confd's socket does not admit, or
  /// nothing when the socket is reachable or simply absent.
  ///
  /// Asked before every "f-confd is not running" and before every
  /// fallback that applies without it: both are the wrong thing to do
  /// for a daemon that is up and has not let this user in.
  auto ConfdDenied(const std::string& id)
      -> std::optional<proto::Response> {
    (void)ConfdAvailable();
    if (confd_reach_ != ::f::Reach::kPermissionDenied) return std::nullopt;
    return MakeErr(id, "permission_denied",
        ::f::ReachText(confd_reach_, cfg_.confd_socket, "f-confd"),
        PermissionHint());
  }

  /// The command that fixes a refused control socket.
  static auto PermissionHint() -> std::string {
    return std::format(
        "sudo usermod -aG {} $USER, then log in again (`id` must list "
        "{}); or run this one command with sudo",
        ::f::kDefaultControlGroup, ::f::kDefaultControlGroup);
  }

  /// Whether fd's control socket exists on disk.
  ///
  /// A ZMQ connect to a missing `ipc://` path succeeds and then times
  /// out three seconds later with "recv timeout", which reads as a
  /// slow daemon rather than an absent one. The socket file is a
  /// cheap, exact answer to "is fd there at all", so ask it first and
  /// keep the timeout for the case it is meant for: fd running and
  /// not answering.
  auto FdSocketPresent() const -> bool {
    constexpr std::string_view kIpc = "ipc://";
    if (!cfg_.fd_socket.starts_with(kIpc)) return true;
    auto path = cfg_.fd_socket.substr(kIpc.size());
    std::error_code ec;
    return std::filesystem::exists(path, ec);
  }

  auto RequireFd(const std::string& id)
      -> std::optional<proto::Response> {
    if (!FdSocketPresent()) {
      fd_connected_ = false;
      return MakeErr(id, "no_daemon",
          std::format("fd is not running (no socket at {})",
                      cfg_.fd_socket),
          "Start fd: sudo systemctl start fd");
    }
    // There and not ours to open: said now, by name. Left to the
    // request, it comes back three seconds later as "no answer ... a
    // reload still running", which sends the operator to look at a
    // daemon that is fine.
    if (::f::CheckSocketFile(cfg_.fd_socket) ==
        ::f::Reach::kPermissionDenied) {
      fd_connected_ = false;
      return MakeErr(id, "permission_denied",
          ::f::ReachText(::f::Reach::kPermissionDenied, cfg_.fd_socket,
                         "fd"),
          PermissionHint());
    }
    // The socket is there; fd may have been restarted since our last
    // exchange failed, so rebuild the client side if we dropped it.
    if ((!fd_connected_ || !zmq_sock_) && !OpenFdSocket()) {
      return MakeErr(id, "no_daemon",
          "fd's control socket exists but could not be opened",
          "Check permissions on " + cfg_.fd_socket);
    }
    return std::nullopt;
  }

  /// What fd said. A reply arriving is not the same thing as fd having
  /// done the work: every command can answer with an `error` payload,
  /// so nothing may treat "we got bytes back" as success.
  struct FdReply {
    /// True only when fd answered without an `error` field.
    bool ok = false;
    /// fd's own words for why not — verbatim, so the operator sees the
    /// daemon's reason and not our paraphrase of it.
    std::string error;
    /// Parsed reply body: the answer on success, and on a refusal
    /// whatever fd said beside `error` (`stage` for a reload).
    json body = json::object();
  };

  /// Send `cmd` (with optional payload) and classify the answer.
  /// The single place that decides whether fd succeeded.
  /// Build the REQ socket onto fd's control endpoint.
  ///
  /// A ZMQ REQ socket enforces strict send/recv alternation: once a
  /// send has gone out and the reply has not come back, the next send
  /// throws. A connect to a dead `ipc://` path still succeeds, so the
  /// *first* command against a stopped fd times out — and every
  /// command after it in the same session used to die with
  /// "Operation cannot be accomplished in current state", which names
  /// nothing an operator can act on. So a failed exchange throws the
  /// socket away and makes a new one: one timeout, one honest message,
  /// and the session recovers by itself the moment fd comes back.
  auto OpenFdSocket() -> bool {
    try {
      if (!zmq_ctx_) zmq_ctx_ = std::make_unique<zmq::context_t>(1);
      zmq_sock_ = std::make_unique<zmq::socket_t>(
          *zmq_ctx_, zmq::socket_type::req);
      zmq_sock_->set(zmq::sockopt::linger, 0);
      zmq_sock_->set(zmq::sockopt::rcvtimeo, 3000);
      zmq_sock_->set(zmq::sockopt::sndtimeo, 3000);
      zmq_sock_->connect(cfg_.fd_socket);
      fd_connected_ = true;
      return true;
    } catch (const zmq::error_t&) {
      zmq_sock_.reset();
      fd_connected_ = false;
      return false;
    }
  }

  auto AskFd(uint8_t cmd, const std::string& payload = "")
      -> FdReply {
    FdReply out;
    if (!FdSocketPresent()) {
      fd_connected_ = false;
      out.error = std::format("fd is not running (no socket at {})",
                              cfg_.fd_socket);
      return out;
    }
    if (::f::CheckSocketFile(cfg_.fd_socket) ==
        ::f::Reach::kPermissionDenied) {
      fd_connected_ = false;
      out.error = ::f::ReachText(::f::Reach::kPermissionDenied,
                                 cfg_.fd_socket, "fd") +
                  ". Fix: " + PermissionHint();
      return out;
    }
    if ((!fd_connected_ || !zmq_sock_) && !OpenFdSocket()) {
      // A previous exchange failed and dropped the socket; fd may
      // have been restarted since, so this is a retry, not a state.
      out.error = "fd's control socket could not be opened";
      return out;
    }
    std::expected<std::string, std::string> resp;
    // The reload is the one command that runs a compiler. Everything
    // else is a question fd answers from memory.
    // A confirmed reload compiles too (it used to be given three
    // seconds, and a policy of any size timed out with the change
    // going live behind the message); a revert loads a bundle.
    const int timeout_ms =
        cmd == fd_cmd::kReloadProg ||
                cmd == fd_cmd::kReloadProgConfirmed ||
                cmd == fd_cmd::kRevertProg
            ? kFdReloadTimeoutMs
            : kFdTimeoutMs;
    try {
      resp = SendRawToFd(*zmq_sock_, cmd, payload, timeout_ms);
    } catch (const zmq::error_t& e) {
      resp = std::unexpected(e.what());
    }
    if (!resp) {
      // The socket is now mid-transaction and unusable; replace it so
      // the next command starts clean.
      zmq_sock_.reset();
      fd_connected_ = false;
      // Why it was silent, asked of the socket itself: nothing bound
      // to it (fd died and left the file) and a refusal are both
      // things one connect(2) can tell from a daemon that is busy.
      const auto why = ::f::DiagnoseSilence(cfg_.fd_socket);
      if (why == ::f::Reach::kPermissionDenied) {
        out.error = ::f::ReachText(why, cfg_.fd_socket, "fd") +
                    ". Fix: " + PermissionHint();
      } else if (why == ::f::Reach::kNotListening ||
                 why == ::f::Reach::kSocketMissing) {
        out.error = ::f::ReachText(why, cfg_.fd_socket, "fd") +
                    ". Start it: sudo systemctl start fd";
      } else {
        out.error = std::format("fd did not answer: {}", resp.error());
      }
      return out;
    }
    json j;
    try {
      j = json::parse(*resp);
    } catch (...) {
      out.error = std::format(
          "fd sent a reply that is not JSON: {}", *resp);
      return out;
    }
    if (j.is_object() && j.contains("error")) {
      // The field is fd's, so do not assume it is a string.
      out.error = j["error"].is_string()
                      ? j["error"].get<std::string>()
                      : j["error"].dump();
      out.body = std::move(j);
      return out;
    }
    out.ok = true;
    out.body = std::move(j);
    return out;
  }

  auto FdQuery(const std::string& id, uint8_t cmd,
               const std::string& payload = "")
      -> proto::Response {
    if (auto err = RequireFd(id)) return *err;
    auto reply = AskFd(cmd, payload);
    if (!reply.ok) {
      return MakeErr(id, "fd_error", reply.error);
    }
    return MakeOk(id, reply.body);
  }

  auto HandleSetLogLevel(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: set log level <trace|debug|info|warn|error>");
    }
    const auto& level = req.args[0];
    static const std::vector<std::string> kLevels = {
        "trace", "debug", "info", "warn", "error"};
    if (std::find(kLevels.begin(), kLevels.end(), level) ==
        kLevels.end()) {
      return MakeErr(req.id, "bad_argument",
          std::format("'{}' is not a level", level),
          "trace, debug, info, warn or error");
    }
    // The daemon applies it and persists it. Refusing here when fd is
    // down is the honest answer: there is no running logger to change
    // and writing the file behind fd's back would leave the two
    // disagreeing until the next restart.
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kSetLogLevel, level);
    if (!reply.ok) return MakeErr(req.id, "fd_error", reply.error);
    return MakeOk(req.id, reply.body);
  }

  auto HandleSetAutoreload(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: set autoreload <on|off|interval> [seconds]");
    }
    const auto& what = req.args[0];
    std::string payload;
    if (what == "on" || what == "off") {
      if (req.args.size() > 1) {
        return MakeErr(req.id, "bad_argument",
            std::format("'{}' takes no further argument", what),
            "set the poll rate with `set autoreload interval <s>`");
      }
      payload = what;
    } else if (what == "interval") {
      if (req.args.size() != 2) {
        return MakeErr(req.id, "missing_args",
            "Usage: set autoreload interval <seconds>");
      }
      // Range-check in the daemon, which owns the watcher; only the
      // shape is the CLI's business.
      const auto& secs = req.args[1];
      if (secs.empty() ||
          secs.find_first_not_of("0123456789") != std::string::npos) {
        return MakeErr(req.id, "bad_argument",
            std::format("'{}' is not a whole number of seconds",
                        secs),
            "1 to 3600");
      }
      payload = "interval:" + secs;
    } else {
      return MakeErr(req.id, "bad_argument",
          std::format("'{}' is not on, off or interval", what),
          "set autoreload on | off | interval <seconds>");
    }
    // Same reasoning as the log level: the watcher is a live thread
    // in fd, so with fd down there is nothing to start or stop and
    // writing the file alone would make a restart disagree with what
    // the operator was told.
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kSetAutoreload, payload);
    if (!reply.ok) return MakeErr(req.id, "fd_error", reply.error);
    return MakeOk(req.id, reply.body);
  }

  auto HandleAutoreloadOff(const proto::Request& req)
      -> proto::Response {
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kSetAutoreload, "off");
    if (!reply.ok) return MakeErr(req.id, "fd_error", reply.error);
    return MakeOk(req.id, reply.body);
  }

  /// `show l7 flows [--name <pattern>]`: the flows conntrack holds an
  /// L7 state for, with their names where they are kept.
  auto HandleShowL7Flows(const proto::Request& req) -> proto::Response {
    std::string pattern;
    for (size_t i = 0; i < req.args.size(); ++i) {
      const auto& w = req.args[i];
      if ((w == "--name" || w == "name") && i + 1 < req.args.size()) {
        pattern = req.args[++i];
      } else if (w.starts_with("--name=")) {
        pattern = w.substr(7);
      } else {
        return MakeErr(req.id, "bad_argument",
            std::format("'{}' is not a filter of `show l7 flows`", w),
            "show l7 flows [--name <pattern>], a pattern being part of a "
            "name or one with `*` (`*.example.com`)");
      }
    }
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kGetL7,
                       json{{"flows", true}, {"name", pattern}}.dump());
    if (!reply.ok) return MakeErr(req.id, "fd_error", reply.error);
    return MakeOk(req.id, reply.body);
  }

  /// `set l7 on|off`: name filtering, now and in fd.yaml.
  auto HandleSetL7(const proto::Request& req) -> proto::Response {
    const std::string usage = "set l7 on|off";
    if (req.args.size() != 1 ||
        (req.args[0] != "on" && req.args[0] != "off")) {
      return MakeErr(req.id, "bad_argument",
                     req.args.empty() ? std::string("on or off?")
                                      : std::format("'{}' is not on or off",
                                                    req.args[0]),
                     usage);
    }
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kSetL7,
                       json{{"enabled", req.args[0] == "on"},
                            {"who", req.user}}
                           .dump());
    if (!reply.ok) {
      return MakeErr(req.id, "fd_error", reply.error,
                     "`show l7` says what is held and by which zones");
    }
    return MakeOk(req.id, reply.body);
  }

  /// Said beside a rule that reads a name, when name filtering is off:
  /// the policy would be refused at commit, and the one command that
  /// turns it on. Empty when it is on, or fd does not say.
  auto NameFilteringOff() -> std::string {
    if (!FdSocketPresent()) return {};
    auto reply = AskFd(fd_cmd::kGetL7);
    if (!reply.ok || !reply.body.is_object() ||
        reply.body.value("enabled", true)) {
      return {};
    }
    return "filtering by name is off on this box: a policy with this "
           "rule is refused when it is applied. `set l7 on` turns it "
           "on (it starts at once and stays on), then commit";
  }

  auto HandleSetConntrack(const proto::Request& req)
      -> proto::Response {
    static const char* const kUsage =
        "set conntrack <kind> <seconds>, a kind being tcp-established, "
        "tcp-opening, tcp-closing, tcp-closed, udp, udp-stream, icmp or "
        "other; or timeout <seconds> for all of them but tcp-closed; or "
        "gc-interval <seconds>";
    if (req.args.size() != 2) {
      return MakeErr(req.id, "missing_args",
                     std::string("Usage: ") + kUsage,
                     "`show conntrack settings` lists what is set");
    }
    // Hyphen at the CLI, underscore on the wire and in YAML. The
    // command surface is hyphenated everywhere else and there is no
    // reason for this one field to spell itself differently. Which
    // words are fields is fd's to say: it has the list.
    std::string key = req.args[0];
    std::replace(key.begin(), key.end(), '-', '_');
    if (key.empty() || key.find_first_not_of(
                           "abcdefghijklmnopqrstuvwxyz_") !=
                           std::string::npos) {
      return MakeErr(req.id, "bad_argument",
          std::format("'{}' is not a conntrack setting", req.args[0]),
          kUsage);
    }
    const auto& secs = req.args[1];
    if (secs.empty() || secs.size() > 9 ||
        secs.find_first_not_of("0123456789") != std::string::npos) {
      return MakeErr(req.id, "bad_argument",
          std::format("'{}' is not a whole number of seconds", secs),
          "1 to 2592000 (thirty days); 1 to 86400 for gc-interval");
    }
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kSetConntrack, key + ":" + secs);
    if (!reply.ok) {
      return MakeErr(req.id, "fd_error", reply.error, kUsage);
    }
    return MakeOk(req.id, reply.body);
  }

  /// `show conntrack settings`: the idle timeout of each kind of
  /// flow, the sweep, and how full the table is.
  auto HandleShowConntrackSettings(const proto::Request& req)
      -> proto::Response {
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kGetStatus, "");
    if (!reply.ok) return MakeErr(req.id, "fd_error", reply.error);
    if (!reply.body.contains("conntrack") ||
        !reply.body["conntrack"].is_object()) {
      return MakeErr(req.id, "fd_error",
                     "fd's status has no conntrack section");
    }
    json j = reply.body["conntrack"];
    j["settings"] = true;
    return MakeOk(req.id, j);
  }

  /// An address with an optional port, as `show conntrack` prints it:
  /// `10.0.0.2:40000`, `10.0.0.2`, `[2001:db8::1]:443`, `2001:db8::1`.
  static auto SplitEndpoint(const std::string& text)
      -> std::optional<std::pair<std::string, int>> {
    std::string addr = text;
    std::string port;
    if (!text.empty() && text.front() == '[') {
      const auto close = text.find(']');
      if (close == std::string::npos) return std::nullopt;
      addr = text.substr(1, close - 1);
      if (close + 1 < text.size()) {
        if (text[close + 1] != ':') return std::nullopt;
        port = text.substr(close + 2);
      }
    } else if (std::count(text.begin(), text.end(), ':') == 1) {
      addr = text.substr(0, text.find(':'));
      port = text.substr(text.find(':') + 1);
    }
    if (addr.empty()) return std::nullopt;
    if (port.empty()) return std::make_pair(addr, 0);
    if (port.size() > 5 ||
        port.find_first_not_of("0123456789") != std::string::npos ||
        std::stoi(port) > 65535) {
      return std::nullopt;
    }
    return std::make_pair(addr, std::stoi(port));
  }

  /// `clear conntrack all` and `clear conntrack flow <proto> <source>
  /// <destination>`.
  auto HandleClearConntrack(const proto::Request& req)
      -> proto::Response {
    static const char* const kUsage =
        "clear conntrack flow <proto> <address[:port]> "
        "<address[:port]>, as `show conntrack` lists it (an IPv6 "
        "address with a port in brackets); or clear conntrack all";
    json ask;
    if (req.args.size() == 1 && req.args[0] == "all") {
      ask = {{"all", true}};
    } else if (req.args.size() == 4 && req.args[0] == "flow") {
      const auto src = SplitEndpoint(req.args[2]);
      const auto dst = SplitEndpoint(req.args[3]);
      if (!src || !dst) {
        return MakeErr(req.id, "bad_argument",
            std::format("'{}' is not an address with an optional port",
                        !src ? req.args[2] : req.args[3]),
            kUsage);
      }
      ask = {{"proto", req.args[1]},
             {"src", src->first},
             {"src_port", src->second},
             {"dst", dst->first},
             {"dst_port", dst->second}};
    } else {
      return MakeErr(req.id, "missing_args",
                     std::string("Usage: ") + kUsage);
    }
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kConntrackDelete, ask.dump());
    if (!reply.ok) {
      return MakeErr(req.id, "fd_error", reply.error, kUsage);
    }
    json j = reply.body;
    j["asked"] = ask;
    if (!ask.contains("all") && j.value("deleted", 0) == 0) {
      return MakeErr(req.id, "no_such_flow",
          std::format("no tracked flow {} {} {}, in either direction. "
                      "Nothing was changed",
                      req.args[1], req.args[2], req.args[3]),
          "`show conntrack` lists the flows");
    }
    return MakeOk(req.id, j);
  }

  /// `table add|del|forget|replace|reload <name> [<entry>|@<file>|
  /// --force]...`
  ///
  /// The entries are carried, not interpreted: fd parses each one
  /// against the table's declared kind, because only fd knows the kind
  /// and two parsers of one format are two answers to one question.
  /// What this side does is expand `@<file>` -- read here, as the
  /// operator, so a feeder's list never has to be readable by root --
  /// and turn the request into fd's JSON.
  auto HandleTableWrite(const proto::Request& req, uint8_t cmd)
      -> proto::Response {
    const bool needs_entries = cmd == fd_cmd::kTableAdd ||
                               cmd == fd_cmd::kTableDel ||
                               cmd == fd_cmd::kTableForget;
    const char* verb = cmd == fd_cmd::kTableAdd       ? "add"
                       : cmd == fd_cmd::kTableDel     ? "del"
                       : cmd == fd_cmd::kTableForget  ? "forget"
                       : cmd == fd_cmd::kTableReplace ? "replace"
                                                      : "reload";
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          std::format("Usage: table {} <table>{}", verb,
                      cmd == fd_cmd::kTableReload ? " [--force]"
                      : needs_entries ? " <entry>..."
                                      : " [<entry>|@<file>]... [--force]"));
    }
    auto body = TableRequestBody(req.args, cmd == fd_cmd::kTableReload);
    if (!body) {
      return MakeErr(req.id, "bad_argument", body.error());
    }
    if (needs_entries && (*body)["entries"].empty()) {
      return MakeErr(req.id, "missing_args",
          std::format("table {} needs at least one entry", verb),
          std::format("table {} {} 203.0.113.7 198.51.100.0/24", verb,
                      req.args[0]));
    }
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(cmd, body->dump());
    if (!reply.ok) {
      return MakeErr(req.id, "refused", reply.error);
    }
    return MakeOk(req.id, reply.body);
  }

  /// `endpoint attach|detach` and `show endpoints` (IV-A4). Carried to
  /// fd as JSON; fd checks the interface, the identity and the hooks.
  auto HandleEndpoint(const proto::Request& req) -> proto::Response {
    std::string payload;
    uint8_t cmd = fd_cmd::kEndpointList;
    if (req.command == "endpoint_attach") {
      auto body = EndpointRequestBody(req.args);
      if (!body) return MakeErr(req.id, "bad_argument", body.error());
      payload = body->dump();
      cmd = fd_cmd::kEndpointAttach;
    } else if (req.command == "endpoint_detach") {
      if (req.args.size() != 1) {
        return MakeErr(req.id, "missing_args",
                       "Usage: endpoint detach <ifname>");
      }
      payload = json{{"ifname", req.args[0]}}.dump();
      cmd = fd_cmd::kEndpointDetach;
    }
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(cmd, payload);
    if (!reply.ok) return MakeErr(req.id, "refused", reply.error);
    return MakeOk(req.id, reply.body);
  }

  /// `show tables`, or `show table <name>` with its entries.
  auto HandleShowTables(const proto::Request& req) -> proto::Response {
    if (auto err = RequireFd(req.id)) return *err;
    std::string payload;
    if (!req.args.empty()) {
      payload = json{{"table", req.args[0]}}.dump();
    }
    auto reply = AskFd(fd_cmd::kTableList, payload);
    if (!reply.ok) {
      return MakeErr(req.id, "fd_error", reply.error,
                     "`show tables` lists the tables the running "
                     "policy declares");
    }
    return MakeOk(req.id, reply.body);
  }

  auto HandleSaveConfig(const proto::Request& req)
      -> proto::Response {
    sc::Backup b;
    b.format = 1;
    b.system_yaml = ReadFile(SystemConfigPath());
    if (b.system_yaml.empty()) {
      return MakeErr(req.id, "no_config",
          std::format("{} is empty or unreadable — there is nothing "
                      "to back up", SystemConfigPath()));
    }
    b.rules_fw = SourceText();
    // A policy directory comes back as its files.
    if (SourceIsDir()) {
      if (auto files = ::f::policy::ReadPolicyDir(SourcePath())) {
        for (const auto& f : *files) {
          b.policy_files.emplace_back(f.name, f.text);
        }
      }
    }
    // The daemon's own config, and its path comes from the daemon
    // rather than from a guess here: fd reports where it persists a
    // runtime log-level change, which is by construction the file it
    // was started with. With fd down the backup simply carries no
    // fd.yaml and says so, which is honest — the alternative is
    // backing up a path nobody is using.
    if (auto reply = AskFd(fd_cmd::kGetStatus);
        reply.ok && reply.body.is_object()) {
      const auto p =
          reply.body.value("log_level_persisted_to", std::string{});
      if (!p.empty()) b.fd_yaml = ReadFile(p);
    }
    b.source_version = ::f::kVersion;
    b.source_git_sha = ::f::kGitSha;
    b.taken_at = Rfc3339(NowSeconds());
    if (auto parsed = sc::ParseSystemConfigString(b.system_yaml)) {
      b.source_hostname = parsed->hostname;
    }

    json j = {
        {"document", sc::RenderBackup(b)},
        {"has_policy", !b.rules_fw.empty()},
        {"has_daemon_config", !b.fd_yaml.empty()},
        {"hostname", b.source_hostname},
    };
    return MakeOk(req.id, j);
  }

  auto HandleLoadConfig(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: load config <file> [force]");
    }
    const auto& path = req.args[0];
    const bool force = req.args.size() > 1 && req.args[1] == "force";
    auto text = ReadFile(path);
    if (text.empty()) {
      return MakeErr(req.id, "not_found",
          std::format("{} is empty or cannot be read", path));
    }
    auto plan = sc::PlanLoad(text, sc::ObservePorts());
    if (!plan) return MakeErr(req.id, "bad_backup", plan.error());

    json ifaces = json::array();
    for (const auto& p : plan->interfaces) {
      ifaces.push_back({{"interface", p.interface},
                        {"identity", p.identity},
                        {"presence", sc::PortPresenceName(p.presence)},
                        {"detail", p.detail}});
    }
    json j = {
        {"file", path},
        {"from_hostname", plan->backup.source_hostname},
        {"from_version", plan->backup.source_version},
        {"taken_at", plan->backup.taken_at},
        {"has_policy", !plan->backup.rules_fw.empty()},
        {"interfaces", ifaces},
        {"missing_pins", plan->missing_pins},
        {"hardware_checked", plan->hardware_checked},
        {"diagnostics", DiagsToJson(plan->diagnostics)},
        {"clean", plan->Clean()},
    };

    if (!plan->Clean() && !force) {
      // Nothing written. A restore that half-applies is worse than
      // one that refuses, and a configuration pinned to hardware
      // that is not here produces a box with no interfaces and a
      // policy attached to nothing.
      j["written"] = false;
      return MakeOk(req.id, j);
    }

    // Write the files and stop. Applying is `apply system` and
    // `reload firewall`, which is where the confirm timers live —
    // restoring straight into the running configuration would skip
    // the two mechanisms built precisely for changes this large.
    if (!WriteFile(SystemConfigPath(), plan->backup.system_yaml)) {
      return MakeErr(req.id, "write_failed",
                     std::format("cannot write {}",
                                 SystemConfigPath()));
    }
    if (!plan->backup.rules_fw.empty()) {
      if (auto why = WritePolicyBack(plan->backup); !why.empty()) {
        return MakeErr(req.id, "write_failed", why);
      }
    }
    j["written"] = true;
    j["forced"] = force && !plan->Clean();
    return MakeOk(req.id, j);
  }

  auto HandleShowBoot(const proto::Request& req)
      -> proto::Response {
    if (auto denied = ConfdDenied(req.id)) return *denied;
    if (!ConfdAvailable()) {
      return MakeErr(req.id, "no_confd",
          "f-confd is not running, and it is what records what the "
          "last boot did",
          "systemctl start f-confd; the journal for f-confd covers "
          "boots it was running for");
    }
    auto resp = ConfdRequest(req, "show_boot");
    if (!resp) return MakeErr(req.id, "confd_error", resp.error());
    if (resp->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "confd_error",
                     resp->error ? resp->error->message
                                 : "f-confd refused");
    }
    auto body = ParseKv(std::string(resp->data.begin(),
                                    resp->data.end()));
    return MakeOk(req.id, body);
  }

  auto HandleShowVersion(const proto::Request& req)
      -> proto::Response {
    json j = {
        {"cli_version", ::f::kVersion},
        {"cli_git_sha", ::f::kGitSha},
        {"cli_build_type", ::f::kBuildType},
        // The framework commits this CLI was built from. A fix in
        // einheit-cli is as much a part of this binary as one in f,
        // and the f commit alone does not say which one it has.
        {"cli_framework_git_sha", ::f::kCliGitSha},
        {"cli_framework_origin", ::f::kCliOrigin},
        {"ui_framework_git_sha", ::f::kUiGitSha},
        {"ui_framework_origin", ::f::kUiOrigin},
    };
    // The daemon's identity too, and its absence reported as its own
    // state. "fd is not running" and "fd is a different build" are
    // different problems and the second one is the one nobody thinks
    // to check.
    auto reply = AskFd(fd_cmd::kGetStatus);
    if (reply.ok && reply.body.is_object()) {
      j["fd_running"] = true;
      j["fd_version"] = reply.body.value("fd_version", "");
      j["fd_git_sha"] = reply.body.value("fd_git_sha", "");
      j["fd_build_type"] = reply.body.value("fd_build_type", "");
    } else {
      j["fd_running"] = false;
    }
    return MakeOk(req.id, j);
  }

  /// The feature switches as the file says them now.
  auto Features() const -> sc::FeatureSet {
    return sc::LoadFeatures(cfg_.features);
  }

  /// The one judgement of a system.yaml on this box: the model's own
  /// rules and the feature switches.
  auto ValidateSystem(const sc::SystemConfig& cfg) const
      -> sc::ValidationResult {
    return sc::ValidateOnBox(cfg, Features());
  }

  /// The switches in one line, for `show status` and `show system`.
  /// Nothing on a box with no features document.
  auto AddFeaturesNote(json* body) const -> void {
    const auto features = Features();
    if (features.source.empty()) return;
    (*body)["features"] = features.Summary();
    (*body)["features_ok"] = features.Ok();
  }

  /// When the uplink's address and an inside port's are in one
  /// network (the factory LAN is 192.168.0.1/24, and so is many an
  /// upstream router): what is wrong and what to do, for `show status`
  /// and the local console. Nothing is changed for it.
  /// The logs and records over nine tenths of their limits, or the disk
  /// under what journald is told to leave: one line, from f-confd's
  /// `observe` (f/sysconfig/retention.h). Nothing when f-confd cannot
  /// say.
  auto AddLogDiskNote(const proto::Request& from, json* body) -> void {
    if (!confd_) return;
    auto resp = ConfdRequest(from, "observe", {}, {},
                             std::chrono::seconds(10));
    if (!resp || resp->status != proto::ResponseStatus::Ok) return;
    const auto j = json::parse(resp->data.begin(), resp->data.end(),
                               nullptr, false);
    if (!j.is_object() || !j.contains("disk") || !j["disk"].is_object()) {
      return;
    }
    const auto& d = j["disk"];
    if (!d.value("tight", false)) return;
    std::string over;
    for (const auto& c : d.value("categories", json::array())) {
      const auto bytes = c.value("bytes", uint64_t{0});
      const auto limit = c.value("limit", uint64_t{0});
      if (limit > 0 && bytes * 10 > limit * 9) {
        over += std::format("{}{} {} MiB of {}", over.empty() ? "" : ", ",
                            c.value("name", ""), bytes >> 20, limit >> 20);
      }
    }
    (*body)["log_disk"] =
        over.empty()
            ? std::format("{} MiB free where the logs are, under the {} "
                          "MiB journald leaves",
                          d.value("free_bytes", uint64_t{0}) >> 20,
                          d.value("keep_free_bytes", uint64_t{0}) >> 20)
            : over + " (`set log retention`)";
  }

  auto AddLanClashNote(json* body) const -> void {
    const auto clash =
        fw::FindLanClash(SourceText(), fw::KernelNetworksOf);
    if (clash) (*body)["lan_clash"] = clash->Sentence();
  }

  /// The box's change rules, read now (f/sysconfig/change_rules.h).
  auto Rules() -> sc::ChangeRulesDoc {
    return sc::LoadChangeRules(cfg_.change_rules);
  }

  /// The confirm window when nobody names one.
  auto DefaultMinutes() -> int { return Rules().rules.confirm_default; }

  /// The refusal when the change rules do not let this apply through.
  /// fd makes the same judgement for a policy; it is made here first
  /// so that nothing is written, compiled or staged for a change that
  /// will be refused, and so that the system configuration, which
  /// f-confd applies, is held to the same rules.
  auto RulesGate(const proto::Request& req, const sc::ChangeFacts& facts)
      -> std::optional<proto::Response> {
    const auto no = sc::JudgeChange(Rules(), facts);
    if (!no) return std::nullopt;
    return MakeErr(req.id, "change_rule", no->message, no->hint);
  }

  /// The same for a system apply. A window f-confd takes as a
  /// fraction of a minute counts as the minute it is part of.
  auto SystemGate(const proto::Request& req, bool confirmed,
                  const std::string& window, const std::string& comment,
                  bool reviewed) -> std::optional<proto::Response> {
    sc::ChangeFacts facts;
    facts.document = "system";
    facts.confirmed = confirmed;
    facts.minutes =
        static_cast<int>(std::ceil(std::atof(window.c_str())));
    facts.comment = comment;
    facts.reviewed = reviewed;
    system_evidence_ = {{"evidence", sc::FactsJson(facts).dump()}};
    if (!comment.empty()) system_evidence_["comment"] = comment;
    return RulesGate(req, facts);
  }

  /// What the next commit sent to f-confd says of itself (SystemGate).
  std::unordered_map<std::string, std::string> system_evidence_;

  /// A digest of the policy candidate as it is on disk now.
  auto PolicyCandidateDigest() -> std::string {
    std::string all;
    for (const auto& [path, snapshot] : candidate_.snapshots) {
      all += path;
      all += '\0';
      all += ReadFile(path);
      all += '\0';
    }
    return Sha256Hex(all);
  }

  /// Whether `show diff` showed the policy candidate as it is now.
  auto PolicyReviewed() -> bool {
    return candidate_.active && !candidate_.reviewed_policy.empty() &&
           candidate_.reviewed_policy == PolicyCandidateDigest();
  }

  /// Whether `show diff system` showed the staged edits as they are.
  auto SystemReviewed() -> bool {
    return candidate_.active && candidate_.system &&
           candidate_.reviewed_system == Sha256Hex(*candidate_.system);
  }

  /// What a commit of this session's policy candidate says for itself.
  auto CommitFacts(const CommitArgs& args, bool confirmed)
      -> sc::ChangeFacts {
    sc::ChangeFacts facts;
    facts.document = "policy";
    facts.confirmed = confirmed;
    facts.minutes = args.minutes;
    facts.reviewed = PolicyReviewed();
    facts.override_tests = args.ignore_tests;
    facts.reason = args.reason;
    facts.comment = args.comment;
    return facts;
  }

  /// `facts` with the tests taken as passed: what is asked before the
  /// tests are run, so that a commit with no comment is not made to
  /// wait for them first.
  static auto BeforeTests(sc::ChangeFacts facts) -> sc::ChangeFacts {
    facts.tests = "pass";
    return facts;
  }

  /// `show change-rules`: what a change must have gone through.
  auto HandleShowChangeRules(const proto::Request& req)
      -> proto::Response {
    auto body = sc::ChangeRulesJson(Rules());
    body["file"] = cfg_.change_rules;
    body["rows"] = ChangeRuleRows(body);
    return MakeOk(req.id, body);
  }

  /// `set change-rule <rule> <value>`: fd writes the file, so that the
  /// console's admin and this one go the same way and fd's own copy
  /// is never behind.
  auto HandleSetChangeRule(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() != 2) {
      std::string rules;
      for (const auto& row : sc::ChangeRuleTable()) {
        rules += std::format("\n  {:<17} {}", row.key, row.values);
      }
      return MakeErr(req.id, "missing_args",
          "Usage: set change-rule <rule> <value>" + rules,
          "`show change-rules` says what each is now");
    }
    // Refuse a word the rule does not take before fd is asked, so the
    // answer is the same with fd down.
    {
      auto probe = Rules();
      if (!probe.Ok()) probe = sc::ChangeRulesDoc{};
      if (auto set =
              sc::SetChangeRule(&probe.rules, req.args[0], req.args[1]);
          !set) {
        return MakeErr(req.id, "bad_argument", set.error(),
                       "`show change-rules` lists the rules and what "
                       "each may be");
      }
    }
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kChangeRules,
                       json{{"key", req.args[0]},
                            {"value", req.args[1]},
                            {"who", req.user}}
                           .dump());
    if (!reply.ok) {
      return MakeErr(req.id, "fd_error", reply.error,
          "fd writes the rules file; an fd older than 0.18 has no "
          "change rules (`show version`)");
    }
    auto body = reply.body;
    body["file"] = body.value("source", cfg_.change_rules);
    body["rows"] = ChangeRuleRows(body);
    return MakeOk(req.id, body);
  }

  auto HandleShowFeatures(const proto::Request& req)
      -> proto::Response {
    const auto features = Features();
    auto body = FeaturesJson(features);
    body["etc"] = cfg_.features.etc;
    body["packaged"] = cfg_.features.packaged;
    body["conflicts"] = json::array();
    // How the switches sit with the document they are the gate above.
    // A system.yaml that does not parse has its own command to say so.
    if (auto parsed = sc::ParseSystemConfigFile(SystemConfigPath());
        parsed) {
      if (features.Ok()) {
        for (const auto& d : sc::CheckFeatures(*parsed, features)) {
          body["conflicts"].push_back(d.Format());
        }
      }
      const auto owns = sc::DescribeAddressing(*parsed);
      body["addressing"] = std::format(
          "system.yaml says addressing: {}. That is the document's "
          "statement of who addresses each port; the `interfaces` "
          "feature is the gate above it. With `interfaces` off every "
          "port must be `addressing: external`, and f-confd refuses a "
          "document that says otherwise.",
          owns.mode);
    }
    return MakeOk(req.id, body);
  }

  auto HandleShowStatus(const proto::Request& req)
      -> proto::Response {
    auto resp = FdQuery(req.id, fd_cmd::kGetStatus);
    // The one pending change of this box, whoever made it and in
    // which client: its author and the time it has left.
    json pending = json::array();
    json body = json::object();
    const bool fd_down = resp.status == proto::ResponseStatus::Error &&
                         resp.error && resp.error->code == "no_daemon";
    if (fd_down) {
      body = {{"daemon", "not connected"}, {"pin_path", cfg_.pin_path}};
    } else if (resp.status != proto::ResponseStatus::Ok) {
      return resp;
    } else {
      body = json::parse(std::string(resp.data.begin(), resp.data.end()),
                         nullptr, false);
      if (!body.is_object()) return resp;
      if (auto p = PendingPolicy(body); p.is_object()) {
        p["text"] = DescribePending(p);
        pending.push_back(std::move(p));
      }
    }
    if (auto p = SystemPending(req); p.is_object()) {
      p["text"] = DescribePending(p);
      pending.push_back(std::move(p));
    }
    body["pending_changes"] = pending;
    // Every service and f unit that is not healthy, one line each and
    // against its own name. The datapath does not depend on any of
    // them (docs/architecture.md), and these lines are how a failing
    // service is seen without being mistaken for a failing firewall.
    {
      std::vector<sc::ServiceStatus> units;
      if (auto cfg = sc::ParseSystemConfigFile(SystemConfigPath()); cfg) {
        units = sc::QueryServices(*cfg);
      }
      for (auto& u : sc::QueryApplianceUnits()) units.push_back(std::move(u));
      body["service_faults"] = sc::ServiceFaults(units);
    }
    AddFeaturesNote(&body);
    AddLanClashNote(&body);
    AddLogDiskNote(req, &body);
    if (candidate_.active) {
      body["session"] = {
          {"policy_dirty", PolicyDirty()},
          {"system_edits", candidate_.system_edits.size()}};
    }
    return MakeOk(req.id, body);
  }

  auto HandleShowInterfaces(const proto::Request& req)
      -> proto::Response {
    return MakeOk(req.id, GatherInterfaces());
  }

  auto HandleReloadFirewall(const proto::Request& req)
      -> proto::Response {
    // `reload firewall confirmed <minutes>`.
    if (!req.args.empty()) {
      if (req.args[0] != "confirmed") {
        return MakeErr(req.id, "bad_argument",
            std::format("unexpected '{}'", req.args[0]),
            "reload firewall [confirmed <minutes>]");
      }
      if (req.args.size() != 2) {
        return MakeErr(req.id, "missing_args",
            "Usage: reload firewall confirmed <minutes>");
      }
      const auto& m = req.args[1];
      if (m.empty() ||
          m.find_first_not_of("0123456789") != std::string::npos) {
        return MakeErr(req.id, "bad_argument",
            std::format("'{}' is not a number of minutes", m),
            "1 to 1440");
      }
      if (auto err = RequireFd(req.id)) return *err;
      // No source text goes with it: this verb loads a file somebody
      // edited by hand, and what it held before is not known here. fd
      // is still told who, so `show status` names the window.
      if (auto no = RefuseIfPending(req)) return *no;
      {
        // Nothing was reviewed or tested here, and the rules are told
        // so.
        sc::ChangeFacts facts;
        facts.confirmed = true;
        facts.minutes = std::atoi(m.c_str());
        if (auto no = RulesGate(req, facts)) return *no;
      }
      auto reply = AskFd(
          fd_cmd::kReloadProgConfirmed,
          json{{"minutes", std::atoi(m.c_str())},
               {"who", req.user},
               {"from", "cli"},
               {"summary", "reload firewall confirmed"}}
              .dump());
      if (!reply.ok) return ReloadRefused(req.id, reply);
      return MakeOk(req.id, reply.body);
    }
    if (auto err = RequireFd(req.id)) return *err;
    if (auto no = RulesGate(req, sc::ChangeFacts{})) return *no;
    auto reply = AskFd(fd_cmd::kReloadProg);
    if (!reply.ok) return ReloadRefused(req.id, reply);
    return MakeOk(req.id, reply.body);
  }

  /// A reload fd refused. A policy that does not compile is the
  /// operator's to fix, and the compiler's message (which names the
  /// line) is the whole answer; it used to arrive as `fd_error` /
  /// `compile exit=1`.
  auto ReloadRefused(const std::string& id, const FdReply& reply)
      -> proto::Response {
    if (reply.body.is_object() &&
        reply.body.value("stage", "") == "rules") {
      return MakeErr(id, "change_rule", reply.error,
                     reply.body.value("hint", std::string()));
    }
    if (reply.body.is_object() &&
        reply.body.value("stage", "") == "compile") {
      return MakeErr(id, "policy_error", reply.error,
          std::format("fix {} and run `reload firewall` again; the "
                      "running policy is unchanged",
                      SourcePath()));
    }
    return MakeErr(id, "fd_error", reply.error);
  }

  auto HandleConfirmFirewall(const proto::Request& req)
      -> proto::Response {
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kConfirmProg,
                       json{{"who", req.user}}.dump());
    if (!reply.ok) return MakeErr(req.id, "fd_error", reply.error);
    return MakeOk(req.id, reply.body);
  }

  /// `show counters [<name>]` — the policy's named `count` statements,
  /// read out of the map the datapath actually writes.
  ///
  /// The CLI does not open a BPF map. fd holds the loaded objects and
  /// the tables that name their slots, and it is the process that put
  /// them there; a second reader guessing at pin paths is precisely
  /// what the removed UI counter page did, on names no v0.4 bundle
  /// pins, on every box ever deployed.
  auto HandleShowCounters(const proto::Request& req)
      -> proto::Response {
    if (auto err = RequireFd(req.id)) return *err;
    auto reply = AskFd(fd_cmd::kGetFwlCounters);
    if (!reply.ok) {
      return MakeErr(req.id, "fd_error", reply.error);
    }
    if (!reply.body.is_object() || !reply.body.contains("zones") ||
        !reply.body["zones"].is_array()) {
      // An answer arriving is not an answer. An `fd` too old to know
      // opcode 12 replies `unknown command`, which AskFd already
      // turns into an error; anything else that is not the shape
      // agreed here is reported rather than rendered as no counters.
      return MakeErr(req.id, "fd_error",
          "fd answered the counter query with a payload carrying no "
          "zones — this box's fd is not the one this CLI expects",
          "Check that fd and einheit-f are from the same build: "
          "einheit-f show install");
    }
    auto zones = ::f::ZoneCountersFromJson(reply.body);
    if (req.args.empty()) {
      auto out = ::f::ZoneCountersToJson(zones);
      out["query"] = "";
      return MakeOk(req.id, out);
    }
    // Asked for one name. The verdict is three-valued because the
    // three answers are different findings: it exists and here it is,
    // no policy on this box declares it, and it was not found in what
    // could be read — which is not the same as not being there.
    auto q = ::f::FindCounter(zones, req.args[0]);
    auto out = ::f::ZoneCountersToJson(q.zones);
    out["query"] = req.args[0];
    out["verdict"] = std::string(::f::CounterLookupName(q.verdict));
    // The zones that could not be named, so the renderer can say
    // which ones the search was blind to rather than just that it was.
    json blind = json::array();
    for (const auto& z : zones) {
      if (z.availability ==
              ::f::CounterAvailability::kTableUnreadable ||
          z.availability == ::f::CounterAvailability::kUnknown) {
        blind.push_back(z.zone);
      }
    }
    out["unsearchable_zones"] = blind;
    return MakeOk(req.id, out);
  }

  auto HandleConfigure(const proto::Request& req, bool force)
      -> proto::Response {
    if (candidate_.active) {
      return MakeErr(req.id, "already_configuring",
          "A configure session is already active",
          "`commit confirmed` applies it; `rollback candidate` "
          "discards it");
    }
    // One change waits at a time. A session opened over an
    // unconfirmed change would be editing files fd may be about to
    // put back.
    if (auto no = RefuseIfPending(req)) return *no;
    // The lock is DURABLE and lives beside the policy state, because
    // two SSH sessions are two `einheit-f` processes: an in-process
    // flag let both of them hold configure mode over the same
    // `/etc/f/*.fw` files, and this product's candidate IS the file on
    // disk. See cli/docs/EDIT_LOCK.md finding 4.
    auto session = NewSessionId();
    cli::confd::EditLock want;
    want.holder = req.user.empty() ? std::string("operator") : req.user;
    want.session_id = session;
    // This transport runs INSIDE `einheit-f`, so this pid is the
    // operator's own login process — which is why an SSH drop makes
    // the lock genuinely stale here, where on a daemon-hosted confd
    // the same field would be the daemon's and never die.
    want.pid = static_cast<std::int64_t>(::getpid());
    want.client = cli::confd::SelfClientIdentity();
    want.acquired_at = cli::audit::NowTimestamp();
    auto got = cli::confd::AcquireEditLock(cfg_.policy_state_dir, want,
                                           force);
    if (!got) {
      const bool held =
          got.error().code == cli::confd::LockError::Held;
      return MakeErr(req.id,
          held ? "configure_locked" : "lock_error",
          got.error().message,
          held ? "`show configure lock` says since when and whether "
                 "their session is still running; `configure force` "
                 "takes it over, `clear configure lock` just frees it"
               : "check that the policy state directory is writable");
    }

    json displaced;
    std::map<std::string, std::string> inherited;
    const auto* previous = got->stolen_from   ? &*got->stolen_from
                           : got->reclaimed_from ? &*got->reclaimed_from
                                                 : nullptr;
    if (previous != nullptr) {
      // Somebody's session ended without committing. Their edits are
      // ALREADY on disk — this product's candidate is the file — so
      // nothing has to be rescued from memory. What is lost is their
      // way back, and taking that quietly is how a half-finished edit
      // becomes the policy nobody meant to run.
      auto stash = StashSnapshot(*previous);
      inherited = stash.second;
      displaced = {
          {"holder", previous->holder},
          {"session", previous->session_id},
          {"since", previous->acquired_at},
          {"state", got->stolen_from ? "taken over"
                                     : "reclaimed — their client is gone"},
          {"stash", stash.first},
      };
    }

    candidate_.Clear();
    candidate_.session_id = session;
    candidate_.active = true;
    if (!inherited.empty()) {
      // The way back is the last state a session STARTED from, not
      // whatever a dead session left half-typed. Taking the current
      // files as the snapshot would make `rollback candidate` restore
      // an abandoned edit and make `show diff` show nothing, which is
      // exactly how the previous operator's uncommitted work becomes
      // invisible.
      candidate_.snapshots = inherited;
    } else {
      for (const auto& path : ListFwFiles(SourcePath())) {
        candidate_.snapshots[path] = ReadFile(path);
      }
    }
    RecordSessionStart();
    // Session ID goes in data as raw bytes, FIRST LINE — anything a
    // takeover has to say travels on the lines after it.
    std::string body = candidate_.session_id;
    if (!displaced.is_null()) {
      body += std::format(
          "\n!displaced={}\n!displaced_session={}\n!displaced_state={}"
          "\n!stashed={}",
          displaced["holder"].get<std::string>(),
          displaced["session"].get<std::string>(),
          displaced["state"].get<std::string>(),
          displaced["stash"].get<std::string>());
    }
    return {
        .id = req.id,
        .status = proto::ResponseStatus::Ok,
        .data = {body.begin(), body.end()},
    };
  }

  /// Copy the policy as a displaced session saw it into a stash, and
  /// return (name, contents).
  ///
  /// A takeover must never be a way to silently discard somebody's
  /// edits. On this product the edits themselves survive by being on
  /// disk; what the stash preserves is the state their `configure`
  /// started from, which is the thing `rollback candidate` would have
  /// restored and which nothing else on the box remembers.
  auto StashSnapshot(const cli::confd::EditLock& previous)
      -> std::pair<std::string, std::map<std::string, std::string>> {
    std::map<std::string, std::string> before;
    auto src = std::filesystem::path(cfg_.policy_state_dir) / "session" /
               previous.session_id;
    std::error_code ec;
    if (!std::filesystem::is_directory(src, ec)) {
      // No recorded starting state (a session opened by an older
      // build): say so rather than inventing one from the current
      // files, which is precisely the claim that would be wrong.
      return {"<no starting state was recorded for that session>", {}};
    }
    auto name = std::format("stash-{}-{}", previous.holder.empty()
                                               ? "unknown"
                                               : previous.holder,
                            previous.session_id);
    auto dst = std::filesystem::path(cfg_.policy_state_dir) / "stash" /
               name;
    std::filesystem::create_directories(dst, ec);
    for (const auto& e : std::filesystem::directory_iterator(src, ec)) {
      if (!e.is_regular_file()) continue;
      auto content = ReadFile(e.path().string());
      if (e.path().filename() == "MANIFEST") {
        WriteFile((dst / "MANIFEST").string(), content);
        continue;
      }
      WriteFile((dst / e.path().filename()).string(), content);
    }
    // MANIFEST maps stash file names back to the paths they came from,
    // so a restore is a copy and not a guess.
    for (const auto& line : SplitLines(ReadFile((src / "MANIFEST").string()))) {
      const auto sp = line.find(' ');
      if (sp == std::string::npos) continue;
      const auto base = line.substr(0, sp);
      const auto path = line.substr(sp + 1);
      before[path] = ReadFile((src / base).string());
    }
    std::filesystem::remove_all(src, ec);
    return {(dst).string(), before};
  }

  /// Record what this session's `configure` started from, so a later
  /// takeover has something honest to stash.
  auto RecordSessionStart() -> void {
    if (candidate_.session_id.empty()) return;
    auto dir = std::filesystem::path(cfg_.policy_state_dir) / "session" /
               candidate_.session_id;
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    std::string manifest;
    int n = 0;
    for (const auto& [path, content] : candidate_.snapshots) {
      auto base = std::format("{:03d}-{}", n++,
                              std::filesystem::path(path).filename()
                                  .string());
      WriteFile((dir / base).string(), content);
      manifest += base + " " + path + "\n";
    }
    WriteFile((dir / "MANIFEST").string(), manifest);
  }

  /// Forget this session's recorded starting state; called when the
  /// session ends cleanly, so a stash directory is only ever left
  /// behind by a session that did not.
  auto ForgetSessionStart() -> void {
    if (candidate_.session_id.empty()) return;
    std::error_code ec;
    std::filesystem::remove_all(
        std::filesystem::path(cfg_.policy_state_dir) / "session" /
            candidate_.session_id,
        ec);
    std::filesystem::remove_all(
        std::filesystem::path(cfg_.policy_state_dir) / "edit" /
            candidate_.session_id,
        ec);
  }

  /// True while this session still owns the lock. A session displaced
  /// by `configure force` must not be able to commit or roll back:
  /// otherwise the operator who was locked out clobbers the work of
  /// the one who took it.
  auto StillHoldsLock() const -> bool {
    auto held = cli::confd::ReadEditLock(cfg_.policy_state_dir);
    if (!held || !held->has_value()) return false;
    return (*held)->session_id == candidate_.session_id;
  }

  auto LockLostError(const std::string& id) -> proto::Response {
    auto held = cli::confd::ReadEditLock(cfg_.policy_state_dir);
    std::string who = "somebody else";
    if (held && held->has_value()) {
      who = std::format("{} (session {})", (*held)->holder,
                        (*held)->session_id);
    }
    return MakeErr(id, "lock_lost",
        "configure mode was taken over — nothing was changed",
        std::format("{} holds it now; the policy as your session found "
                    "it is stashed under {}/stash. `configure force` "
                    "takes the lock back.",
                    who, cfg_.policy_state_dir));
  }

  auto NoteEditorOnLock(const std::string& editor) -> void {
    (void)cli::confd::SetEditLockEditor(cfg_.policy_state_dir,
                                        candidate_.session_id, editor);
  }

  auto ReleaseLock() -> void {
    cli::confd::ReleaseEditLock(cfg_.policy_state_dir,
                                candidate_.session_id);
  }

  auto HandleShowConfigureLock(const proto::Request& req)
      -> proto::Response {
    auto held = cli::confd::ReadEditLock(cfg_.policy_state_dir);
    json stashes = json::array();
    std::error_code ec;
    auto stash_dir =
        std::filesystem::path(cfg_.policy_state_dir) / "stash";
    if (std::filesystem::is_directory(stash_dir, ec)) {
      for (const auto& e :
           std::filesystem::directory_iterator(stash_dir, ec)) {
        if (e.is_directory()) stashes.push_back(e.path().string());
      }
      std::sort(stashes.begin(), stashes.end());
    }
    if (!held) {
      return MakeErr(req.id, "lock_unreadable", held.error().message,
          std::format("the lock file under {} could not be read",
                      cfg_.policy_state_dir));
    }
    if (!held->has_value()) {
      return MakeOk(req.id, {
          {"held", false},
          {"state", "configure mode is free"},
          {"stashes", stashes},
      });
    }
    const auto& lock = **held;
    const auto liveness = cli::confd::EditLockHolderLiveness(lock);
    json j = {
        {"held", true},
        {"holder", lock.holder},
        {"session", lock.session_id},
        {"since", lock.acquired_at},
        {"pid", lock.pid},
        // Three-valued, and the three read differently on purpose. A
        // screen that cannot tell "typing" from "unreachable" is the
        // defect, not the check.
        {"holder_state", cli::confd::HolderLivenessWord(liveness)},
        {"mine", lock.session_id == candidate_.session_id},
        {"stashes", stashes},
    };
    if (lock.client.pid > 0) j["client_pid"] = lock.client.pid;
    if (!lock.client.host.empty()) j["client_host"] = lock.client.host;
    // The reason a lock can be silent for twenty minutes and be
    // perfectly healthy.
    j["editor"] = lock.editor;
    return MakeOk(req.id, j);
  }

  auto HandleClearConfigureLock(const proto::Request& req)
      -> proto::Response {
    auto held = cli::confd::ReadEditLock(cfg_.policy_state_dir);
    if (!held) {
      return MakeErr(req.id, "lock_unreadable", held.error().message);
    }
    if (!held->has_value()) {
      return MakeOk(req.id, {{"cleared", false},
                             {"state", "configure mode is free"}});
    }
    const auto& lock = **held;
    const auto liveness = cli::confd::EditLockHolderLiveness(lock);
    const bool mine = lock.session_id == candidate_.session_id;
    const bool forced = !req.args.empty() && req.args[0] == "force";
    if (liveness == cli::confd::HolderLiveness::kAlive && !mine &&
        !forced) {
      return MakeErr(req.id, "holder_alive",
          std::format("{} still has a running session (session {})",
                      lock.holder, lock.session_id),
          "`clear configure lock force` releases it anyway — their "
          "starting state is stashed either way");
    }
    auto stash = StashSnapshot(lock);
    cli::confd::ReleaseEditLock(cfg_.policy_state_dir, lock.session_id);
    if (mine) {
      candidate_.Clear();
    }
    return MakeOk(req.id, {
        {"cleared", true},
        {"previous_holder", lock.holder},
        {"previous_session", lock.session_id},
        {"holder_state", cli::confd::HolderLivenessWord(liveness)},
        {"stash", stash.first},
    });
  }

  // -- the change pipeline ---------------------------------------------
  //
  // candidate -> check -> test -> apply confirmed -> confirm, revert
  // now or extend: the console's pipeline, and since 0.17 the CLI's.
  // The window is fd's (policy) or f-confd's (system) and each says
  // whose it is, so a change made in one client is named and ended in
  // the other. `adapters/fw/pipeline.h` holds the wording.

  /// fd's status, or nothing when fd does not answer.
  auto FdStatus() -> std::optional<json> {
    if (!FdSocketPresent()) return std::nullopt;
    if (::f::CheckSocketFile(cfg_.fd_socket) !=
        ::f::Reach::kReachable) {
      return std::nullopt;
    }
    auto reply = AskFd(fd_cmd::kGetStatus);
    if (!reply.ok) return std::nullopt;
    return reply.body;
  }

  /// The system change f-confd holds a window for, or null.
  auto SystemPending(const proto::Request& req) -> json {
    auto state = ConfirmState();
    if (!state.value("pending", false)) return nullptr;
    json commits = json::array();
    auto resp = ConfdRequest(req, "show_commits");
    if (resp && resp->status == proto::ResponseStatus::Ok) {
      std::istringstream lines(
          std::string(resp->data.begin(), resp->data.end()));
      std::string line;
      while (std::getline(lines, line)) {
        if (line.empty()) continue;
        auto kv = ParseKv(line);
        commits.push_back({{"id", kv.value("commit_id", "")},
                           {"by", kv.value("by", "")}});
      }
    }
    return PendingSystem(state, commits);
  }

  /// The change that is live and not confirmed, policy first, or null.
  auto PendingChange(const proto::Request& req) -> json {
    if (auto status = FdStatus()) {
      auto p = PendingPolicy(*status);
      if (p.is_object()) return p;
    }
    return SystemPending(req);
  }

  /// The refusal for a change asked while another waits. One pending
  /// change per box, as at the console.
  auto RefuseIfPending(const proto::Request& req)
      -> std::optional<proto::Response> {
    auto pending = PendingChange(req);
    if (!pending.is_object()) return std::nullopt;
    return MakeErr(req.id, "change_pending", BusyText(pending),
                   BusyHint());
  }

  /// `fwl check` on every policy source on disk: `{ok, files: [{file,
  /// ok, diagnostics}]}`.
  auto CheckSources() -> json {
    json files = json::array();
    bool ok = true;
    if (SourceIsDir()) {
      // One policy in several files: one check, each file with its own
      // diagnostics.
      auto [rc, out] = RunSubprocess({cfg_.fwl_path, "check", SourcePath()});
      // A policy that compiles keeps its warnings, each in its file.
      const auto diags = CheckDiagnostics(rc, out);
      bool placed = false;
      for (const auto& path : ListFwFiles(SourcePath())) {
        const auto name = std::filesystem::path(path)
                              .lexically_relative(SourcePath())
                              .generic_string();
        json mine = json::array();
        bool errors = false;
        for (const auto& d : diags) {
          if (d.value("file", std::string()) != name) continue;
          errors = errors || d.value("severity", "") != "warning";
          mine.push_back(d);
        }
        placed = placed || errors;
        files.push_back({{"file", path},
                         {"ok", !errors},
                         {"diagnostics", std::move(mine)},
                         {"raw", errors ? out : std::string()}});
      }
      if (rc != 0 && !placed) {
        files.push_back({{"file", SourcePath()},
                         {"ok", false},
                         {"diagnostics", diags},
                         {"raw", out}});
      }
      return {{"ok", rc == 0 && !files.empty()}, {"files", std::move(files)}};
    }
    for (const auto& path : ListFwFiles(SourcePath())) {
      auto [rc, out] = RunSubprocess({cfg_.fwl_path, "check", path});
      json diags = CheckDiagnostics(rc, out);
      if (rc != 0 && diags.empty()) {
        diags.push_back({{"line", 0}, {"col", 0}, {"severity", "error"},
                         {"message",
                          std::format("`{} check` failed (exit {}) and "
                                      "said nothing",
                                      cfg_.fwl_path, rc)}});
      }
      ok = ok && rc == 0;
      files.push_back({{"file", path},
                       {"ok", rc == 0},
                       {"diagnostics", std::move(diags)},
                       {"raw", out}});
    }
    return {{"ok", ok && !files.empty()}, {"files", std::move(files)}};
  }

  /// Where the policy's tests are: `tests/` beside the source.
  auto TestsDir() const -> std::string {
    namespace fs = std::filesystem;
    std::error_code ec;
    std::string path = SourcePath();
    while (path.size() > 1 && path.back() == '/') path.pop_back();
    const fs::path src(path);
    // Beside the policy, whichever form it has: /etc/f/tests for
    // /etc/f/rules.fw and for /etc/f/policy. Another directory of .fw
    // files keeps its own.
    if (fs::is_directory(src, ec) && !SourceIsPolicyDir()) {
      return (src / "tests").string();
    }
    return (src.parent_path() / "tests").string();
  }

  /// A policy directory, as opposed to any other directory of files.
  auto SourceIsPolicyDir() const -> bool {
    return ::f::policy::ReadPolicyDir(SourcePath()).has_value();
  }

  /// `fwl test` with the policy on disk and the box's tests, as the
  /// console runs it: `ParseTestOutput`'s shape. `state: none` on a
  /// box with no tests.
  auto TestSources() -> json {
    const auto dir = TestsDir();
    json out = {{"state", "none"}, {"passed", 0}, {"total", 0},
                {"cases", json::array()}, {"raw", ""},
                {"tests_dir", dir}};
    if (ListPolicyTests(dir).empty()) return out;
    bool any_fail = false;
    bool any_error = false;
    const auto sources = SourceIsDir()
                             ? std::vector<std::string>{SourcePath()}
                             : ListFwFiles(SourcePath());
    for (const auto& path : sources) {
      auto [rc, text] = RunSubprocess(
          {cfg_.fwl_path, "test", "--source", path, dir});
      auto one = ParseTestOutput(rc, text);
      const auto state = one.value("state", std::string());
      any_fail = any_fail || state == "fail";
      any_error = any_error || state == "error";
      out["passed"] = out["passed"].get<int>() + one.value("passed", 0);
      out["total"] = out["total"].get<int>() + one.value("total", 0);
      for (auto& c : one["cases"]) out["cases"].push_back(std::move(c));
      out["raw"] = out["raw"].get<std::string>() + text;
    }
    out["state"] = any_fail ? "fail" : any_error ? "error" : "pass";
    return out;
  }

  /// The first failing case of a test run, in a sentence.
  static auto FirstFailure(const json& test) -> std::string {
    for (const auto& c : test.value("cases", json::array())) {
      if (c.value("pass", true)) continue;
      const auto detail = c.value("detail", std::string());
      return std::format("{}{}", c.value("file", std::string("?")),
                         detail.empty() ? "" : " (" + detail + ")");
    }
    const auto raw = test.value("raw", std::string());
    return raw.substr(0, raw.find('\n'));
  }

  /// Compile-check and test what is on disk. The refusal when it may
  /// not be applied; `gate` gets what was found either way.
  auto GateSources(const proto::Request& req, bool ignore_tests,
                   json* gate) -> std::optional<proto::Response> {
    const bool run_tests = Rules().rules.tests != sc::TestRule::kOff;
    // Nothing to validate is not a validated commit. `ListFwFiles`
    // returns {} for a source directory holding no .fw file and for a
    // path that is neither a file nor a directory, so a commit whose
    // sources had gone missing used to report the same "validated" it
    // reports for a clean check.
    if (ListFwFiles(SourcePath()).empty()) {
      return MakeErr(req.id, "no_sources",
          std::format("no .fw source found at {}. There is nothing "
                      "to validate and nothing to commit",
                      SourcePath()),
          "check the configured source path exists and holds at "
          "least one .fw file");
    }
    auto check = CheckSources();
    (*gate)["check"] = check;
    if (!check.value("ok", false)) {
      std::string words;
      for (const auto& f : check["files"]) {
        if (f.value("ok", false)) continue;
        words += f.value("raw", std::string());
      }
      return MakeErr(req.id, "validation_failed",
          words.empty() ? "fwl check failed" : words,
          "Fix errors, then commit again. Nothing was applied");
    }
    if (!run_tests) {
      // The change rule `tests: off`: they are not run for an apply,
      // and the reply says so.
      (*gate)["test"] = {{"state", "skipped"}, {"passed", 0}, {"total", 0}};
      (*gate)["tests_skipped"] =
          "the tests were not run: change rule `tests: off`";
      return std::nullopt;
    }
    auto test = TestSources();
    (*gate)["test"] = {{"state", test["state"]},
                       {"passed", test["passed"]},
                       {"total", test["total"]}};
    const auto why = ApplyRefusal(check, test, ignore_tests);
    if (!why.empty()) {
      return MakeErr(req.id, "tests_failed",
          std::format(
              "{}: {} of {} pass, first failure {}. Nothing was "
              "applied",
              why, test.value("passed", 0), test.value("total", 0),
              FirstFailure(test)),
          std::format(
              "`test` shows every case. Fix the policy or the test "
              "in {}; to apply regardless, add the word `{}` to the "
              "commit",
              test.value("tests_dir", std::string()),
              kIgnoreTestsFlag));
    }
    if (ignore_tests &&
        (test.value("state", "") == "fail" ||
         test.value("state", "") == "error")) {
      (*gate)["tests_ignored"] = std::format(
          "applied with FAILING tests ({} of {} pass) because `{}` "
          "was given",
          test.value("passed", 0), test.value("total", 0),
          kIgnoreTestsFlag);
    }
    return std::nullopt;
  }

  /// Whether this session changed any policy file.
  auto PolicyDirty() -> bool {
    for (const auto& [path, snapshot] : candidate_.snapshots) {
      std::error_code ec;
      if (!std::filesystem::exists(path, ec)) return true;
      if (ReadFile(path) != snapshot) return true;
    }
    return false;
  }

  /// One line saying what a session's policy edits are.
  auto SessionSummary() -> std::string {
    if (!candidate_.edits.empty()) {
      std::string out = candidate_.edits.back();
      if (candidate_.edits.size() > 1) {
        out += std::format(" (+{} more)", candidate_.edits.size() - 1);
      }
      return out;
    }
    int added = 0;
    int removed = 0;
    for (const auto& [path, snapshot] : candidate_.snapshots) {
      const auto d = DiffSummary(snapshot, ReadFile(path));
      added += d.value("added", 0);
      removed += d.value("removed", 0);
    }
    return std::format("{} line(s) added, {} removed", added, removed);
  }

  /// The reply to a failed reload of a candidate that is on disk.
  auto ReloadFailed(const proto::Request& req, const FdReply& reload)
      -> proto::Response {
    // "UNCHANGED" is a claim, and for one class of failure it is a
    // FALSE one. fd refusing a bundle leaves the running policy
    // intact and this wording is exact; fd not ANSWERING says
    // nothing at all about whether it applied, because the reason
    // it cannot answer is that it is busy applying. Measured on a
    // booted image: this line appeared, and the reload had
    // succeeded. Telling an operator their change did not take,
    // and pointing them at `rollback`, is how a change that worked
    // gets undone.
    if (reload.body.is_object() &&
        reload.body.value("stage", "") == "rules") {
      return MakeErr(req.id, "change_rule", reload.error,
                     reload.body.value("hint", std::string()));
    }
    const bool unknown = reload.error.starts_with("no answer in") ||
                         reload.error.starts_with("fd did not answer");
    const std::string what =
        unknown
            ? std::format("saved to {}, and whether fd loaded it is "
                          "UNKNOWN: {}",
                          SourcePath(), reload.error)
            : std::format("saved to {}, but the running policy is "
                          "UNCHANGED: {}",
                          SourcePath(), reload.error);
    return MakeErr(req.id,
        unknown ? "outcome_unknown" : "not_applied", what,
        unknown
            ? "run `show policy` first. It reports what fd has in "
              "the packet path beside the file on disk. Do NOT "
              "`rollback candidate` until you have: the change may "
              "have taken."
            : "fix the cause and commit again, or `rollback "
              "candidate` to restore the previous configuration");
  }

  /// What every commit refuses before it looks at the policy.
  auto CommitPreflight(const proto::Request& req, const char* verb)
      -> std::optional<proto::Response> {
    if (!candidate_.active) {
      return MakeErr(req.id, "no_session",
          "No configure session active",
          std::format("`configure` opens one; `{}` applies what it "
                      "holds",
                      verb));
    }
    // A session displaced by `configure force` must not be able to
    // commit: it would compile whatever is on disk under the thief's
    // nose and make the loser's abandoned edits live.
    if (!StillHoldsLock()) return LockLostError(req.id);
    return RefuseIfPending(req);
  }

  /// `commit [ignore-failing-tests]`: compile, test, and make the
  /// candidate the policy with no window. For a change made at the
  /// console of the box itself; over the network, `commit confirmed`.
  auto HandleCommit(const proto::Request& req)
      -> proto::Response {
    auto args = ParseCommitArgs(req.args, false, DefaultMinutes());
    if (!args) return MakeErr(req.id, "bad_argument", args.error());
    if (auto no = CommitPreflight(req, "commit")) return *no;
    auto facts = CommitFacts(*args, false);
    if (auto no = RulesGate(req, BeforeTests(facts))) return *no;
    if (candidate_.system) {
      return MakeErr(req.id, "system_staged",
          std::format(
              "this session holds {} staged system edit(s), and a "
              "plain `commit` applies the policy only and closes the "
              "session. Nothing was applied",
              candidate_.system_edits.size()),
          "`commit confirmed` applies them with a confirm window; "
          "`show diff system` shows them; `discard system` drops "
          "them");
    }
    json result = json::object();
    if (auto no = GateSources(req, args->ignore_tests, &result)) {
      return *no;
    }
    facts.tests = result["test"].value("state", std::string());
    if (auto no = RulesGate(req, facts)) return *no;
    // The sources are valid. They are not yet *live*: fd has to
    // recompile and swap them in, and that is a second outcome with
    // its own way of failing. A cold start loads the last compiled
    // bundle rather than the source, so a commit fd did not apply is
    // not applied at all.
    auto reload = AskFd(
        fd_cmd::kReloadProg,
        AddEvidence(json{{"who", req.user}}, facts).dump());
    // Leave the session open on a failure: the snapshots are the only
    // way back to the previous policy, and the operator needs
    // `rollback candidate` to still work after a commit that did not
    // take.
    if (!reload.ok) return ReloadFailed(req, reload);

    result["status"] = "committed";
    result["applied"] = true;
    // Name the mechanism, not the intent: fd completed the swap
    // before it answered.
    result["mechanism"] = "fd hot-reload";
    result["reload"] = "applied by fd";
    result["note"] =
        "live with no confirm window. Over the network, use `commit "
        "confirmed`: it reverts by itself if the change cut you off";
    // fd's own account of what it installed.
    for (const char* field :
         {"version", "rules_installed", "program_updated"}) {
      if (reload.body.contains(field)) {
        result[field] = reload.body[field];
      }
    }
    ForgetSessionStart();
    ReleaseLock();
    candidate_.Clear();
    return MakeOk(req.id, result);
  }

  /// `commit confirmed [minutes] [ignore-failing-tests]`: compile,
  /// test, apply, and open a window. fd holds the way back, with this
  /// session's starting files, so the session ends here and the
  /// revert works after this process is gone.
  auto HandleCommitConfirmed(const proto::Request& req)
      -> proto::Response {
    auto args = ParseCommitArgs(req.args, true, DefaultMinutes());
    if (!args) return MakeErr(req.id, "bad_argument", args.error());
    if (auto no = CommitPreflight(req, "commit confirmed")) return *no;
    const bool policy = PolicyDirty();
    if (policy && candidate_.system) {
      return MakeErr(req.id, "two_documents",
          std::format(
              "this session changed the policy and holds {} staged "
              "system edit(s). They are two documents with two "
              "windows, and one change waits at a time. Nothing was "
              "applied",
              candidate_.system_edits.size()),
          "first `apply system confirmed` and `confirm`, then `commit "
          "confirmed`; or `discard system` to drop the system edits");
    }
    if (!policy && candidate_.system) {
      // Only the system configuration was edited: this is its apply.
      auto resp = ApplyStagedSystem(
          req, std::to_string(args->minutes), false, args->comment);
      if (resp.status == proto::ResponseStatus::Ok && !IsRefusal(resp)) {
        ForgetSessionStart();
        ReleaseLock();
        candidate_.Clear();
      }
      return resp;
    }
    if (!policy) {
      return MakeErr(req.id, "nothing_to_commit",
          "this session changed nothing: the policy files are what "
          "they were when `configure` opened. Nothing was applied",
          "`set rule`, `edit` and the other verbs change the "
          "candidate; `rollback candidate` closes the session");
    }
    auto status = FdStatus();
    if (!status) {
      if (auto err = RequireFd(req.id)) return *err;
      return MakeErr(req.id, "fd_error",
          "fd did not answer when asked for its status, so no "
          "confirm window can be opened. Nothing was applied",
          "`show status` says whether fd is up");
    }
    if (const auto old = FdTooOld(*status); !old.empty()) {
      return MakeErr(req.id, "fd_too_old", old);
    }
    auto facts = CommitFacts(*args, true);
    if (auto no = RulesGate(req, BeforeTests(facts))) return *no;
    json result = json::object();
    if (auto no = GateSources(req, args->ignore_tests, &result)) {
      return *no;
    }
    facts.tests = result["test"].value("state", std::string());
    if (auto no = RulesGate(req, facts)) return *no;
    std::map<std::string, std::optional<std::string>> before;
    for (const auto& [path, text] : candidate_.snapshots) {
      if (candidate_.created.contains(path)) {
        before[path] = std::nullopt;
      } else {
        before[path] = text;
      }
    }
    const auto summary = SessionSummary();
    const auto id = ChangeId(NowSeconds(), req.user, summary);
    auto reload = AskFd(
        fd_cmd::kReloadProgConfirmed,
        AddEvidence(ApplyRequest(args->minutes, req.user, summary, id,
                                 {}, before),
                    facts)
            .dump());
    if (!reload.ok) {
      if (reload.body.is_object() &&
          reload.body.value("stage", "") == "compile") {
        return MakeErr(req.id, "policy_error", reload.error,
            "the running policy is unchanged and the session is "
            "still open: fix it and commit again");
      }
      return ReloadFailed(req, reload);
    }
    for (const auto& [key, value] : reload.body.items()) {
      result[key] = value;
    }
    json pending = {{"kind", "policy"},
                    {"by", req.user},
                    {"from", "cli"},
                    {"summary", summary},
                    {"left_s", reload.body.value("window_s", 0)}};
    result["status"] = "applied, not confirmed";
    result["applied"] = true;
    result["summary"] = summary;
    result["pending"] = pending;
    result["next"] = NextSteps(pending, false);
    ForgetSessionStart();
    ReleaseLock();
    candidate_.Clear();
    return MakeOk(req.id, result);
  }

  /// `check`: the compiler's verdict on the policy files as they are
  /// on disk, which inside `configure` is the candidate.
  auto HandleCheckPolicy(const proto::Request& req) -> proto::Response {
    if (ListFwFiles(SourcePath()).empty()) {
      return MakeErr(req.id, "no_sources",
          std::format("no .fw source found at {}", SourcePath()),
          "check the configured source path exists and holds at "
          "least one .fw file");
    }
    auto check = CheckSources();
    check["candidate"] = candidate_.active;
    check["what"] = "check";
    // The policy in force, as against the files: a running bundle the
    // installed fwl could not compile again, or that waits for it, is
    // said here too (fd's `recompile`, f/recompile.h).
    if (auto status = FdStatus();
        status && status->is_object() && status->contains("recompile") &&
        (*status)["recompile"].is_object() &&
        (*status)["recompile"].value("attention", false)) {
      check["recompile"] = (*status)["recompile"];
    }
    return MakeOk(req.id, check);
  }

  /// `test`: the box's tests against the policy files as they are on
  /// disk, which inside `configure` is the candidate.
  auto HandleTestPolicy(const proto::Request& req) -> proto::Response {
    auto check = CheckSources();
    if (!check.value("ok", false)) {
      check["candidate"] = candidate_.active;
      check["what"] = "test";
      check["note"] = "the policy does not compile, so its tests "
                      "were not run";
      return MakeOk(req.id, check);
    }
    auto test = TestSources();
    test["ok"] = test.value("state", "") != "fail" &&
                 test.value("state", "") != "error";
    test["candidate"] = candidate_.active;
    test["what"] = "test";
    return MakeOk(req.id, test);
  }

  /// `confirm`: keep whatever is waiting, policy or system.
  auto HandleConfirm(const proto::Request& req) -> proto::Response {
    json done = json::array();
    if (auto status = FdStatus()) {
      if (auto p = PendingPolicy(*status); p.is_object()) {
        auto reply = AskFd(fd_cmd::kConfirmProg,
                           json{{"who", req.user}}.dump());
        if (!reply.ok) {
          return MakeErr(req.id, "fd_error",
              std::format("fd did not confirm {}, so its timer is "
                          "still running: {}",
                          DescribePending(p), reply.error),
              "`show status` says what is waiting");
        }
        p["confirmed"] = reply.body.value("confirmed", std::string());
        done.push_back(std::move(p));
      }
    }
    if (auto p = SystemPending(req); p.is_object()) {
      auto resp = ConfdRequest(req, "confirm");
      if (!resp || resp->status != proto::ResponseStatus::Ok) {
        return MakeErr(req.id, "confd_error",
            std::format("f-confd did not confirm {}, so its timer is "
                        "still running: {}",
                        DescribePending(p),
                        !resp ? resp.error()
                        : resp->error ? resp->error->message
                                      : std::string("refused")),
            "`show status` says what is waiting");
      }
      done.push_back(std::move(p));
    }
    if (done.empty()) {
      if (auto denied = ConfdDenied(req.id)) return *denied;
      if (auto err = RequireFd(req.id)) return *err;
      return MakeErr(req.id, "not_pending",
          "no change is waiting to be confirmed",
          "`show status` names a pending change when there is one; "
          "a window that ran out has already reverted");
    }
    return MakeOk(req.id, {{"status", "confirmed"},
                           {"what", "confirm"},
                           {"changes", done}});
  }

  /// `rollback now`: put the previous configuration back at once,
  /// for whatever is waiting.
  auto HandleRollbackNow(const proto::Request& req) -> proto::Response {
    json done = json::array();
    if (auto status = FdStatus()) {
      if (auto p = PendingPolicy(*status); p.is_object()) {
        if (const auto old = FdTooOld(*status); !old.empty()) {
          return MakeErr(req.id, "fd_too_old", old);
        }
        auto reply = AskFd(fd_cmd::kRevertProg,
                           json{{"who", req.user}}.dump());
        if (!reply.ok) {
          return MakeErr(req.id, "revert_failed",
              std::format("THE CHANGE IS STILL RUNNING. fd did not "
                          "revert {}: {}",
                          DescribePending(p), reply.error),
              "`show status` and `show policy` say what is loaded; "
              "the window's own deadline tries once more");
        }
        p["reverted_to"] = reply.body.value("reverted_to", std::string());
        p["source_restored"] =
            reply.body.value("source_restored", json::array());
        p["source_errors"] =
            reply.body.value("source_errors", json::array());
        done.push_back(std::move(p));
      }
    }
    if (auto p = SystemPending(req); p.is_object()) {
      auto resp = ConfdRequest(req, "rollback_previous", {}, {},
                               std::chrono::seconds(30));
      if (resp && resp->status != proto::ResponseStatus::Ok &&
          resp->error &&
          resp->error->message.find("no previous commit") !=
              std::string::npos) {
        // The first revision f-confd ever recorded on this box. Its
        // timer can go back before it (to the configuration it found
        // at startup); its `rollback previous` cannot, and going back
        // by hand here would be this client guessing at what the
        // daemon would do.
        return MakeErr(req.id, "first_revision",
            std::format(
                "THE CHANGE IS STILL RUNNING. {} is the first revision "
                "f-confd recorded on this box, and f-confd has no "
                "command that goes back before its first revision. "
                "Its window still reverts by itself",
                DescribePending(p)),
            "wait for the window to run out, or `confirm` to keep the "
            "change. From the second revision on, `rollback now` "
            "works: `apply system` once on a new box records the "
            "first");
      }
      if (!resp || resp->status != proto::ResponseStatus::Ok) {
        return MakeErr(req.id, "rollback_failed",
            std::format("THE CHANGE IS STILL RUNNING. f-confd did not "
                        "revert {}: {}",
                        DescribePending(p),
                        !resp ? resp.error()
                        : resp->error ? resp->error->message
                                      : std::string("refused")),
            "`show status` says what is waiting; its own deadline "
            "still applies");
      }
      done.push_back(std::move(p));
    }
    if (done.empty()) {
      if (auto denied = ConfdDenied(req.id)) return *denied;
      if (auto err = RequireFd(req.id)) return *err;
      return MakeErr(req.id, "not_pending",
          "no change is waiting to be confirmed, so there is nothing "
          "to roll back now",
          "to go back to an earlier system revision: `rollback system "
          "[revision]` (`show commits` lists them). Inside `configure`, "
          "`rollback candidate` discards the edits");
    }
    return MakeOk(req.id, {{"status", "reverted"},
                           {"what", "rollback now"},
                           {"changes", done}});
  }

  /// `extend [minutes]`: start the open window again.
  auto HandleExtend(const proto::Request& req) -> proto::Response {
    auto minutes = ParseWindowMinutes(req.args, 0, DefaultMinutes());
    if (!minutes) {
      return MakeErr(req.id, "bad_argument", minutes.error(),
                     "extend [minutes]");
    }
    if (auto status = FdStatus()) {
      if (auto p = PendingPolicy(*status); p.is_object()) {
        if (const auto old = FdTooOld(*status); !old.empty()) {
          return MakeErr(req.id, "fd_too_old", old);
        }
        auto reply = AskFd(
            fd_cmd::kExtendConfirm,
            json{{"minutes", *minutes}, {"who", req.user}}.dump());
        if (!reply.ok) {
          if (reply.body.is_object() &&
              reply.body.value("stage", "") == "rules") {
            return MakeErr(req.id, "change_rule", reply.error,
                           reply.body.value("hint", std::string()));
          }
          return MakeErr(req.id, "fd_error",
              std::format("fd did not extend the window; the old "
                          "deadline stands: {}",
                          reply.error));
        }
        p["left_s"] = reply.body.value("revert_in_s", *minutes * 60);
        return MakeOk(req.id, {{"status", "extended"},
                               {"what", "extend"},
                               {"minutes", *minutes},
                               {"changes", json::array({p})}});
      }
    }
    if (auto p = SystemPending(req); p.is_object()) {
      return MakeErr(req.id, "not_extendable",
          std::format("{} is waiting, and a system change's window "
                      "cannot be extended: f-confd has no command for "
                      "it. Its deadline stands",
                      DescribePending(p)),
          "`confirm` keeps it; `rollback now` reverts it, and it can "
          "be applied again with a longer window: `apply system "
          "confirmed <minutes>`");
    }
    if (auto err = RequireFd(req.id)) return *err;
    return MakeErr(req.id, "not_pending",
        "no change is waiting to be confirmed, so there is no window "
        "to extend",
        "`show status` names a pending change when there is one");
  }

  auto HandleRollback(const proto::Request& req)
      -> proto::Response {
    if (!candidate_.active) {
      return MakeErr(req.id, "no_session",
          "No configure session active");
    }
    // Restoring OUR snapshot over files a session that took the lock
    // is now editing is the clobber this lock exists to prevent.
    if (!StillHoldsLock()) return LockLostError(req.id);
    // Count the writes that succeeded, not the snapshots that were
    // attempted. `WriteFile` returns bool and this loop used to throw
    // it away, so a rollback that could not write a single file — a
    // full disk, a read-only mount, the exact circumstances under
    // which somebody is rolling back — answered "ok (N files
    // restored)" and left the bad policy on disk.
    int restored = 0;
    std::vector<std::string> failed;
    for (const auto& [path, content] :
         candidate_.snapshots) {
      // A file this session made is removed, not left behind empty.
      if (candidate_.created.contains(path)) {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        if (ec) {
          failed.push_back(path);
        } else {
          restored++;
        }
        continue;
      }
      if (WriteFile(path, content)) {
        restored++;
      } else {
        failed.push_back(path);
      }
    }
    const auto dropped_system = candidate_.system_edits.size();
    ForgetSessionStart();
    ReleaseLock();
    candidate_.Clear();
    if (!failed.empty()) {
      std::string names;
      for (const auto& p : failed) {
        names += (names.empty() ? "" : ", ") + p;
      }
      return MakeErr(req.id, "rollback_incomplete",
          std::format("restored {} file(s); FAILED to restore {}: {}. "
                      "The configuration on disk is neither the "
                      "candidate nor the previous state — fix the "
                      "write error and restore those files by hand "
                      "before committing.",
                      restored, failed.size(), names));
    }
    return MakeOk(req.id, {
        {"status", "rolled back"},
        {"files_restored", restored},
        {"system_edits_dropped", dropped_system},
    });
  }

  auto HandleEdit(const proto::Request& req)
      -> proto::Response {
    if (!candidate_.active) {
      return MakeErr(req.id, "no_session",
          "Enter configure mode first");
    }
    std::string target;
    // A policy directory: `edit` is main.fw, `edit main` too, `edit
    // <zone>` the file that holds that zone's blocks (a new zone's is
    // made with its block), `edit <file>.fw` any file main.fw imports
    // (a new one is made, and imported in the same change).
    std::string new_zone;
    if (SourceIsDir()) {
      namespace pol = ::f::policy;
      const std::string word = req.args.empty() ? "main" : req.args[0];
      const auto files = pol::ReadPolicyDir(SourcePath());
      std::string name = word;
      if (word == "main" || word == "main.fw") {
        name = std::string(pol::kMainFile);
      } else if (pol::IsZoneName(word)) {
        name = files ? pol::FileOfZone(*files, word) : std::string();
        if (name.empty()) {
          name = pol::ZoneFileName(word);
          new_zone = word;
        }
      }
      if (!pol::IsPolicyFileName(name)) {
        return MakeErr(req.id, "bad_argument",
            std::format("'{}' is not a file of this policy: `edit main`, "
                        "`edit <zone>` or `edit <file>.fw`",
                        word),
            "`show files` lists them; " + pol::PathError(name));
      }
      target = (std::filesystem::path(SourcePath()) / name).string();
      // A new file main.fw does not import yet: imported now, in the
      // candidate with it. The older form's new zone file needs none.
      const bool older = files && !pol::HasImports(files->front().text);
      if (files && !std::filesystem::exists(target) &&
          !(older && !pol::ZoneOfFile(name).empty())) {
        auto after = pol::AddFile(
            *files, name,
            new_zone.empty()
                ? std::format("# {}\n", name)
                : std::format("@xdp({})\ndefault drop\n", new_zone));
        if (!after) {
          return MakeErr(req.id, "bad_argument", after.error(),
                         "`show files` lists the policy's files");
        }
        ApplyFilesToCandidate(*files, *after);
      }
    } else if (!req.args.empty() &&
               (req.args[0] == "main" ||
                ::f::policy::IsZoneName(req.args[0]))) {
      // One file holds every zone: `edit main` and `edit <zone>` are it.
      const auto view = ::f::policy::ReadPolicy(ReadFile(SourcePath()));
      const auto& zones = view.zones;
      if (req.args[0] != "main" &&
          std::find(zones.begin(), zones.end(), req.args[0]) ==
              zones.end()) {
        return MakeErr(req.id, "bad_argument",
            std::format("the policy has no zone '{}'", req.args[0]),
            "`show zones` lists them; `edit` opens the policy file");
      }
      target = SourcePath();
    } else if (!req.args.empty()) {
      target = req.args[0];
      // Resolve relative to the source directory.
      if (!std::filesystem::path(target).is_absolute()) {
        auto dir = std::filesystem::path(SourcePath())
                       .parent_path();
        target = (dir / target).string();
      }
    } else {
      target = SourcePath();
    }
    // Create the file if it doesn't exist.
    if (!std::filesystem::exists(target)) {
      auto dir = std::filesystem::path(target)
                     .parent_path();
      std::filesystem::create_directories(dir);
      std::ofstream f(target);
      if (!new_zone.empty()) {
        f << std::format("@xdp({})\ndefault drop\n", new_zone);
      } else {
        f << "# f firewall rules\n"
          << "# See: fwl --help\n\n"
          << "default allow\n";
      }
      // Snapshot the new file too: going back removes it.
      if (!candidate_.snapshots.contains(target)) {
        candidate_.snapshots[target] = "";
        candidate_.created.insert(target);
      }
    }
    // Snapshot if not already tracked.
    if (candidate_.snapshots.find(target) ==
        candidate_.snapshots.end()) {
      candidate_.snapshots[target] = ReadFile(target);
    }
    auto picked = PickEditor();
    if (!picked) return MakeErr(req.id, picked.error());

    // The editor runs on a SCRATCH COPY, never on the candidate.
    //
    // `f`'s candidate is the file on disk: the one `reload firewall`
    // reads, the one `fd` reads on a cold start, and the one the other
    // operator's editor shows. Editing it in place means a broken
    // policy sits there for however long the operator takes, and the
    // first thing that notices is `commit` — a rejection after the
    // damage. So the text is validated where nothing else is looking
    // at it, and only a clean check reaches the candidate.
    auto scratch = ScratchPathFor(target);
    json resumed;
    if (std::filesystem::exists(scratch)) {
      // A previous save was refused. Reopening the operator's own
      // rejected text is the whole reason it was kept: refusing a
      // broken save AND deleting it would make validate-on-save a
      // reason to avoid the editor.
      resumed = std::format(
          "reopening the text a previous save could not accept ({})",
          scratch);
    } else if (!WriteFile(scratch, ReadFile(target))) {
      return MakeErr(req.id, "scratch_failed",
          std::format("cannot stage an edit buffer at {}", scratch),
          "the policy state directory is not writable");
    }
    const auto before = ReadFile(target);

    for (;;) {
      // Say on the lock that an editor is open, so a second operator's
      // `show configure lock` reports a session that is silent BECAUSE
      // somebody is typing in it, rather than one that merely looks
      // dead.
      NoteEditorOnLock(picked->name);
      auto ran = RunEditor(*picked, scratch, target);
      NoteEditorOnLock("");
      if (!ran) return MakeErr(req.id, ran.error());

      auto edited = ReadFile(scratch);
      // Validate on save. `fwl check` runs against the SCRATCH file,
      // as root and on root's own copy, so a refusal leaves the
      // candidate byte-for-byte what it was rather than half-applied.
      // A policy directory's file is checked with the others, as fd
      // compiles them.
      int crc = 0;
      std::string cout;
      if (SourceIsDir()) {
        const auto checked = CheckWith(target, edited);
        crc = checked.value("ok", false) ? 0 : 1;
        cout = checked.value("raw", std::string());
      } else {
        std::tie(crc, cout) =
            RunSubprocess({cfg_.fwl_path, "check", scratch});
      }
      if (crc != 0) {
        const auto why =
            cout.empty()
                ? std::format("fwl check refused the edited policy ({})",
                              scratch)
                : cout;
        // At a terminal the operator decides at once: back into the
        // editor with their text, or throw it away. Anywhere else, and
        // on Enter, the text is kept for a later `edit`.
        const char choice = AskAfterRefusal(why);
        if (choice == 'e') continue;
        if (choice == 'd') {
          std::error_code ec;
          std::filesystem::remove(scratch, ec);
          return MakeErr(req.id, "edit_discarded",
              std::format("the edit was discarded: {} is UNCHANGED",
                          target),
              std::format("`edit {}` starts again from the candidate",
                          EditWord(target)));
        }
        return MakeErr(req.id, "validation_failed", why,
            std::format("{} is UNCHANGED; your text is kept at {} and "
                        "`edit {}` reopens it",
                        target, scratch, EditWord(target)));
      }
      if (!WriteFile(target, edited)) {
        return MakeErr(req.id, "write_failed",
            std::format("fwl check passed but {} could not be written",
                        target),
            std::format("your text is kept at {}", scratch));
      }
      std::error_code ec;
      std::filesystem::remove(scratch, ec);

      auto& snapshot = candidate_.snapshots[target];
      json j = {
          {"file", target},
          {"changed", edited != snapshot},
          {"edited", edited != before},
          {"editor", picked->name},
          {"sandboxed", cfg_.locked},
          {"validated", true},
      };
      // What this edit changed, against the file before it: shown
      // before anything goes near `commit`.
      if (edited != before) {
        j["diff"] = std::format(
            "--- {} (before this edit)\n+++ {} (edited)\n{}",
            EditWord(target), EditWord(target),
            DiffText(DiffSummary(before, edited)));
      }
      if (!resumed.is_null()) j["note"] = resumed;
      return MakeOk(req.id, j);
    }
  }

  /// After fwl refused an edit: `e` to edit again, `d` to discard it,
  /// `k` to keep the text for a later `edit`. Asked only at a
  /// terminal: a question written to a pipe is a hang.
  auto AskAfterRefusal(const std::string& why) -> char {
    if (!::isatty(STDIN_FILENO) || !::isatty(STDOUT_FILENO)) return 'k';
    std::fprintf(stderr, "%s%s", why.c_str(),
                 why.ends_with('\n') ? "" : "\n");
    std::fprintf(stderr,
                 "fwl check refused the edit, so nothing was written. "
                 "[e]dit again, [d]iscard it, or Enter to keep the text "
                 "for later: ");
    std::fflush(stderr);
    std::string line;
    if (!std::getline(std::cin, line)) return 'k';
    for (const char c : line) {
      if (c == ' ' || c == '\t') continue;
      if (c == 'e' || c == 'E') return 'e';
      if (c == 'd' || c == 'D') return 'd';
      break;
    }
    return 'k';
  }

  /// Where a rejected or in-progress edit buffer lives for this
  /// session. Per session, so two operators are never handed the same
  /// buffer, and under the policy state directory rather than /tmp,
  /// because it is the operator's unsaved work and a reboot clearing
  /// it is a surprise.
  auto ScratchPathFor(const std::string& target) -> std::string {
    auto dir = std::filesystem::path(cfg_.policy_state_dir) / "edit" /
               (candidate_.session_id.empty() ? std::string("none")
                                              : candidate_.session_id);
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    // A policy directory's file by its path in it, `/` as `+` (which
    // no path part has): `servers+web.fw` is servers/web.fw's buffer.
    auto name = EditWord(target);
    std::replace(name.begin(), name.end(), '/', '+');
    return (dir / name).string();
  }

  /// The word `edit` takes for `target`: its path in a policy
  /// directory, or its file name.
  auto EditWord(const std::string& target) const -> std::string {
    namespace fs = std::filesystem;
    if (SourceIsDir()) {
      const auto rel =
          fs::path(target).lexically_relative(SourcePath()).generic_string();
      if (!rel.empty() && !rel.starts_with("..")) return rel;
    }
    return fs::path(target).filename().string();
  }

  /// Put a policy directory's files `after` into the candidate where
  /// they differ from `before`: each file written, or taken away, with
  /// its text as it was kept for a rollback.
  auto ApplyFilesToCandidate(const ::f::policy::PolicyFiles& before,
                             const ::f::policy::PolicyFiles& after)
      -> void {
    namespace fs = std::filesystem;
    for (const auto& name : ::f::policy::ChangedFiles(before, after)) {
      const auto path = (fs::path(SourcePath()) / name).string();
      if (!candidate_.snapshots.contains(path)) {
        const bool there = fs::exists(path);
        candidate_.snapshots[path] = there ? ReadFile(path) : "";
        if (!there) candidate_.created.insert(path);
      }
      if (const auto* text = ::f::policy::FileText(after, name)) {
        WriteFile(path, *text);
      } else {
        std::error_code ec;
        fs::remove(path, ec);
      }
    }
  }

  /// `new file`, `rename file` and `delete file` in a policy
  /// directory: the files of the candidate with main.fw's import lines
  /// kept in step (f/policy/files.h).
  auto HandleDirFile(const proto::Request& req, const std::string& op)
      -> proto::Response {
    namespace pol = ::f::policy;
    auto before = pol::ReadPolicyDir(SourcePath());
    if (!before) return MakeErr(req.id, "invalid_edit", before.error());
    auto with_fw = [](std::string n) {
      return n.ends_with(".fw") ? n : n + ".fw";
    };
    std::expected<pol::PolicyFiles, std::string> after;
    json j = {{"changed", true}};
    if (op == "new") {
      const auto name = with_fw(req.args[0]);
      after = pol::AddFile(*before, name, std::format("# {}\n", name));
      j["file"] = name;
    } else if (op == "rename") {
      after = pol::RenameFile(*before, req.args[0], with_fw(req.args[1]));
      j["from"] = req.args[0];
      j["to"] = with_fw(req.args[1]);
    } else {
      after = pol::RemoveFile(*before, req.args[0]);
      j["file"] = req.args[0];
    }
    if (!after) {
      return MakeErr(req.id, "invalid_edit", after.error(),
                     "`show files` lists the policy's files");
    }
    ApplyFilesToCandidate(*before, *after);
    j["path"] = SourcePath();
    return MakeOk(req.id, j);
  }

  /// The editor `edit` runs, as the configuration names it.
  struct PickedEditor {
    std::string name;
    std::string path;
    EditorKind kind = EditorKind::kOther;
  };

  /// The configured editor, or why there is none to run. Never the
  /// environment's: $EDITOR and $VISUAL choose nothing on this box,
  /// over SSH or in the console (policy_editor.h).
  auto PickEditor() -> std::expected<PickedEditor, proto::ResponseError> {
    const auto name = ConfiguredEditor();
    const auto have = InstalledEditors();
    if (name.empty()) {
      std::string hint =
          have.empty()
              ? std::format("none of {} is installed: `apt install nano` "
                            "installs one, then `set editor nano`; `set "
                            "rule` and `set forward` change the policy "
                            "without an editor",
                            sc::EditorNames())
              : std::format("`set editor <name>` chooses one for this "
                            "box; installed here: {}",
                            have);
      if (!cfg_.locked) {
        if (const auto old = LegacyEditorPreference(); !old.empty()) {
          hint += std::format(
              ". Your own choice in {} ({}) is no longer read: the "
              "editor is the box's configuration now",
              cli::EditorPreferencePath(), old);
        }
      }
      return std::unexpected(proto::ResponseError{
          "no_editor", "no editor is configured on this box", hint});
    }
    const auto* spec = sc::FindEditor(name);
    if (!spec) {
      return std::unexpected(proto::ResponseError{
          "no_editor",
          std::format("the configured editor '{}' is not one this box "
                      "runs",
                      name),
          std::format("`set editor` one of {}", sc::EditorNames())});
    }
    // Asked for something that is not here. Running a DIFFERENT editor
    // is not the fix: that is how an operator ends up in vi believing
    // they are in nano and cannot get out.
    if (!EditorInstalled(*spec)) {
      return std::unexpected(proto::ResponseError{
          "editor_not_installed",
          std::format("the configured editor, {}, is not installed on "
                      "this box ({} is missing)",
                      name, EditorPath(*spec)),
          std::format("`apt install {}` installs it, or `set editor` "
                      "another{}",
                      spec->package,
                      have.empty() ? std::string()
                                   : "; installed here: " + have)});
    }
    PickedEditor out{name, EditorPath(*spec), EditorKind::kOther};
    std::error_code ec;
    const auto resolved = std::filesystem::canonical(out.path, ec);
    out.kind = KindOf(name, ec ? out.path : resolved.string());
    return out;
  }

  /// Run the editor on `scratch`: over SSH as the operator, in the
  /// console's terminal in its sandbox.
  auto RunEditor(const PickedEditor& ed, const std::string& scratch,
                 const std::string& target)
      -> std::expected<void, proto::ResponseError> {
    if (cfg_.locked) return RunSandboxedEditor(ed, scratch, target);
    const int rc = RunInteractive(PlainEditorArgv(ed.path, scratch));
    if (rc != 0) {
      return std::unexpected(proto::ResponseError{
          "editor_failed",
          std::format("{} exited with code {}", ed.name, rc),
          std::format("your text is kept at {}; `edit {}` reopens it",
                      scratch, EditWord(target))});
    }
    return {};
  }

  /// The sudoedit model (policy_editor.h): a copy in a directory of
  /// its own, the editor in a transient unit as a user that exists
  /// only while it runs, the unit stopped, and the copy read back by
  /// root with every check sudoedit makes.
  auto RunSandboxedEditor(const PickedEditor& ed,
                          const std::string& scratch,
                          const std::string& target)
      -> std::expected<void, proto::ResponseError> {
    namespace fs = std::filesystem;
    const auto kept = std::format("{} is unchanged; your text is kept "
                                  "at {} and `edit {}` reopens it",
                                  target, scratch, EditWord(target));
    std::error_code ec;
    if (!fs::exists(cfg_.systemd_run, ec) ||
        (cfg_.systemd_run == FLocalConfig{}.systemd_run &&
         !fs::exists("/run/systemd/system", ec))) {
      return std::unexpected(proto::ResponseError{
          "no_sandbox",
          "this terminal runs an editor only in a systemd sandbox, and "
          "systemd is not running this box",
          "`set rule` and its siblings change the policy here, or the "
          "console's Policy, Editor"});
    }
    // What a session that died left behind: a directory whose unit
    // has ended (RuntimeDirectoryPreserve keeps it).
    SweepEditDirs(cfg_.edit_run_dir, [this](const std::string& id) {
      return RunSubprocess({cfg_.systemctl, "is-active", "--quiet",
                            "f-edit-" + id + ".service"})
                 .first == 0;
    });
    const auto id = NewEditId();
    const auto name = fs::path(target).filename().string();
    auto dir = PrepareEditDir(cfg_.edit_run_dir, id, name,
                              ReadFile(scratch));
    if (!dir) {
      return std::unexpected(proto::ResponseError{
          "no_sandbox", "cannot make the editor's directory: " +
                            dir.error(),
          kept});
    }
    SandboxRun run;
    run.systemd_run = cfg_.systemd_run;
    run.unit = "f-edit-" + id;
    // RuntimeDirectory= is relative to /run.
    auto base = cfg_.edit_run_dir;
    if (base.starts_with("/run/")) base = base.substr(5);
    run.runtime_name = base + "/" + id;
    run.dir = *dir;
    const char* term = std::getenv("TERM");
    run.term = SafeTerm(term ? term : "");
    run.bind_to = UnitFromCgroup(ReadFile("/proc/self/cgroup"));
    const int rc = RunInteractive(SandboxArgv(
        run, LockedEditorArgv(ed.kind, ed.path, *dir + "/" + name)));
    // However systemd-run ended, the unit ends before its copy is
    // read: nothing of it may run while root reads.
    (void)RunSubprocess({cfg_.systemctl, "stop", run.unit + ".service"});
    auto text = ReadBackEdit(*dir, name);
    RemoveEditDir(*dir);
    if (!text) {
      return std::unexpected(proto::ResponseError{
          "edit_refused", text.error(), kept});
    }
    // Kept whatever the exit code: an editor that died may still have
    // saved what the operator typed.
    if (!WriteFile(scratch, *text)) {
      return std::unexpected(proto::ResponseError{
          "scratch_failed",
          std::format("cannot keep the edited text at {}", scratch),
          "the policy state directory is not writable"});
    }
    if (rc != 0) {
      return std::unexpected(proto::ResponseError{
          "editor_failed",
          std::format("{} ended with code {} in its sandbox (anything "
                      "systemd-run said is above)",
                      ed.name, rc),
          std::format("your text is kept at {}; `edit {}` reopens it",
                      scratch, EditWord(target))});
    }
    return {};
  }

  auto ResolveFwPath(const std::string& name)
      -> std::string {
    if (std::filesystem::path(name).is_absolute()) {
      return name;
    }
    auto dir = std::filesystem::path(SourcePath())
                   .parent_path();
    return (dir / name).string();
  }

  auto FormatSize(uintmax_t bytes) -> std::string {
    if (bytes >= 1'000'000) {
      return std::format("{:.1f}M",
          static_cast<double>(bytes) / 1'000'000.0);
    }
    if (bytes >= 1'000) {
      return std::format("{:.1f}K",
          static_cast<double>(bytes) / 1'000.0);
    }
    return std::to_string(bytes);
  }

  auto HandleShowFiles(const proto::Request& req)
      -> proto::Response {
    json files = json::array();
    for (const auto& path :
         ListFwFiles(SourcePath())) {
      auto content = ReadFile(path);
      int lines = 0;
      for (char c : content) {
        if (c == '\n') lines++;
      }
      // A policy directory's files by their names in it.
      auto name =
          SourceIsDir()
              ? std::filesystem::path(path)
                    .lexically_relative(SourcePath())
                    .generic_string()
              : std::filesystem::path(path).filename().string();
      uintmax_t sz = 0;
      try {
        sz = std::filesystem::file_size(path);
      } catch (...) {}
      files.push_back({
          {"name", name},
          {"path", path},
          {"size", FormatSize(sz)},
          {"lines", lines},
      });
    }
    return MakeOk(req.id, {{"files", files}});
  }

  auto HandleNewFile(const proto::Request& req)
      -> proto::Response {
    if (!candidate_.active) {
      return MakeErr(req.id, "no_session",
          "Enter configure mode first");
    }
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: new file <name.fw>");
    }
    if (SourceIsDir()) return HandleDirFile(req, "new");
    auto name = req.args[0];
    if (name.find('/') != std::string::npos) {
      return MakeErr(req.id, "invalid_name",
          "Filename must not contain /");
    }
    if (!name.ends_with(".fw")) {
      name += ".fw";
    }
    auto path = ResolveFwPath(name);
    if (std::filesystem::exists(path)) {
      return MakeErr(req.id, "already_exists",
          std::format("{} already exists", name),
          "Use edit to modify it");
    }
    auto dir = std::filesystem::path(path)
                   .parent_path();
    std::filesystem::create_directories(dir);
    std::ofstream f(path);
    f << "# " << name << "\n\n"
      << "default allow\n";
    if (!candidate_.snapshots.contains(path)) {
      candidate_.snapshots[path] = "";
      candidate_.created.insert(path);
    }
    return MakeOk(req.id, {
        {"file", name},
        {"path", path},
        {"changed", true},
    });
  }

  auto HandleRenameFile(const proto::Request& req)
      -> proto::Response {
    if (!candidate_.active) {
      return MakeErr(req.id, "no_session",
          "Enter configure mode first");
    }
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
          "Usage: rename file <from> <to>");
    }
    if (SourceIsDir()) return HandleDirFile(req, "rename");
    auto from = ResolveFwPath(req.args[0]);
    auto to_name = req.args[1];
    if (!to_name.ends_with(".fw")) {
      to_name += ".fw";
    }
    auto to = ResolveFwPath(to_name);
    if (!std::filesystem::exists(from)) {
      return MakeErr(req.id, "not_found",
          std::format("{} not found", req.args[0]));
    }
    if (std::filesystem::exists(to)) {
      return MakeErr(req.id, "already_exists",
          std::format("{} already exists", to_name));
    }
    // Snapshot the old file for rollback.
    if (candidate_.snapshots.find(from) ==
        candidate_.snapshots.end()) {
      candidate_.snapshots[from] = ReadFile(from);
    }
    std::filesystem::rename(from, to);
    if (!candidate_.snapshots.contains(to)) {
      candidate_.snapshots[to] = "";
      candidate_.created.insert(to);
    }
    return MakeOk(req.id, {
        {"from", req.args[0]},
        {"to", to_name},
        {"changed", true},
    });
  }

  auto HandleDeleteFile(const proto::Request& req)
      -> proto::Response {
    if (!candidate_.active) {
      return MakeErr(req.id, "no_session",
          "Enter configure mode first");
    }
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: delete file <name>");
    }
    if (SourceIsDir()) return HandleDirFile(req, "delete");
    auto path = ResolveFwPath(req.args[0]);
    if (!std::filesystem::exists(path)) {
      return MakeErr(req.id, "not_found",
          std::format("{} not found", req.args[0]));
    }
    // Snapshot for rollback.
    if (candidate_.snapshots.find(path) ==
        candidate_.snapshots.end()) {
      candidate_.snapshots[path] = ReadFile(path);
    }
    std::filesystem::remove(path);
    return MakeOk(req.id, {
        {"file", req.args[0]},
        {"changed", true},
    });
  }

  /// The schema-path `set` / `delete` pair, refused by name.
  ///
  /// These used to parse their arguments, answer `status: set`, and
  /// write nothing anywhere — `show diff` said "no changes" on the
  /// next line. Two config systems is confusing; one config system
  /// and one impostor is worse, because the impostor is the one whose
  /// name an operator reaches for first. They are no longer
  /// registered as commands (see `BuildTree`), and the handler stays
  /// so that anything still sending the wire verb is told where the
  /// real ones are instead of being told it worked.
  auto HandleSet(const proto::Request& req)
      -> proto::Response {
    return MakeErr(req.id, "no_such_surface",
        "there is no schema-path candidate on this product — `set "
        "<path> <value>` reported success and changed nothing",
        "the system configuration is `set address` / `set zone` / "
        "`set interface zone` / `set reservation`, applied with "
        "`apply system`; the policy is `set rule` / `set forward`, "
        "applied with `commit` or on the spot");
  }

  auto HandleDelete(const proto::Request& req)
      -> proto::Response {
    return MakeErr(req.id, "no_such_surface",
        "there is no schema-path candidate on this product — "
        "`delete <path>` reported success and changed nothing",
        "the `no ...` verbs remove things: `no address`, `no zone`, "
        "`no interface zone`, `no reservation`, `no rule`, "
        "`no forward`");
  }

  auto HandleShowConfig(const proto::Request& req)
      -> proto::Response {
    json files = json::array();
    for (const auto& path :
         ListFwFiles(SourcePath())) {
      files.push_back({
          {"path", path},
          {"content", ReadFile(path)},
      });
    }
    return MakeOk(req.id, {{"files", files}});
  }

  auto HandleShowDiff(const proto::Request& req)
      -> proto::Response {
    if (!req.args.empty() && req.args[0] == "system") {
      return HandleShowDiffSystem(req);
    }
    if (!req.args.empty()) {
      return MakeErr(req.id, "bad_argument",
          std::format("unexpected '{}'", req.args[0]),
          "`show diff` is the policy candidate; `show diff system` "
          "is the staged system edits");
    }
    if (!candidate_.active) {
      return MakeOk(req.id, {{"diff", ""}});
    }
    std::string diff;
    for (const auto& [path, snapshot] :
         candidate_.snapshots) {
      auto current = ReadFile(path);
      diff += SimpleDiff(snapshot, current, path);
    }
    if (diff.empty()) diff = "no changes";
    // The diff was shown: what the change rule `review` asks for.
    candidate_.reviewed_policy = PolicyCandidateDigest();
    return MakeOk(req.id, {{"diff", diff}});
  }

  /// The system-configuration revisions f-confd has recorded.
  ///
  /// This used to return an empty array unconditionally, on a box
  /// where `apply system` had been answering with a `commit_id` all
  /// along. An empty history and no history at all are different
  /// facts, and only one of them was ever being reported.
  auto HandleShowCommits(const proto::Request& req)
      -> proto::Response {
    if (auto denied = ConfdDenied(req.id)) return *denied;
    if (!ConfdAvailable()) {
      return MakeErr(req.id, "no_confd",
          "f-confd is not running, and it is what records "
          "revisions — this box cannot say what has been applied to "
          "it",
          "systemctl start f-confd");
    }
    auto resp = ConfdRequest(req, "show_commits");
    if (!resp) {
      return MakeErr(req.id, "confd_error", resp.error());
    }
    if (resp->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "confd_error",
          resp->error ? resp->error->message
                      : "f-confd refused the query");
    }
    // `commit_id=3 by=karl at=...` per line.
    json commits = json::array();
    std::istringstream lines(
        std::string(resp->data.begin(), resp->data.end()));
    std::string line;
    while (std::getline(lines, line)) {
      if (line.empty()) continue;
      auto kv = ParseKv(line);
      commits.push_back({
          {"id", kv.value("commit_id", "")},
          {"by", kv.value("by", "")},
          {"at", kv.value("at", "")},
      });
    }
    return MakeOk(req.id, {
        {"commits", commits},
        {"scope", "system configuration"},
    });
  }

  auto IfaceExists(const std::string& name) -> bool {
    return std::filesystem::exists(
        std::format("/sys/class/net/{}", name));
  }

  // -- addressing ------------------------------------------------------
  //
  // `set address` is a statement about the appliance's network, which
  // is what the system configuration is. It therefore edits *that* —
  // the one document — and lets the model generate the networkd unit,
  // rather than writing the same unit itself from a second place. Two
  // writers for one file is how an operator ends up with a running
  // address that no configuration explains.

  using ServiceStates = std::map<std::string, sc::ServiceState>;

  /// What every unit the model implies is doing right now.
  ///
  /// Taken before handing an apply to f-confd, so the report
  /// afterwards names the TRANSITION. Without it the observer reads
  /// the post-apply state as the pre-apply one and reports "already
  /// running" for a unit f-confd has just started, which describes
  /// this process's inaction rather than the operator's change.
  auto ServiceStatesNow(const sc::SystemConfig& cfg) -> ServiceStates {
    return sc::ObserveServiceStates(
        cfg, sc::ReadOnlySystemdOps(cfg_.systemctl_path));
  }

  /// Bring the units the model implies into the state it implies, and
  /// put what systemd says AFTERWARDS into the reply.
  ///
  /// The apply path owns service lifecycle — see
  /// `f/sysconfig/service_units.h` for the decision and why the
  /// alternative was rejected. Two callers, one function:
  ///
  ///  - `act = true`  — this process is the apply (f-confd is down),
  ///    so it enables, starts and stops.
  ///  - `act = false` — f-confd is the apply and has already acted;
  ///    this only observes. A unit that still needs a command is
  ///    reported with that command named, never quietly fixed here,
  ///    because two writers of unit state is how a box ends up in a
  ///    state neither of them can explain.
  ///
  /// Every state in the reply is read back out of systemd. None of it
  /// is derived from `cfg`, which is the whole point: a column
  /// re-derived from the model that generated the config can only ever
  /// agree with itself.
  ///
  /// @returns True when the model and systemd agree afterwards.
  auto ReportServiceUnits(const sc::SystemConfig& cfg, bool act,
                          bool dnsmasq_changed, json* out,
                          const ServiceStates& before = {}) -> bool {
    sc::ReconcileOptions ropts;
    ropts.ops = act ? sc::RealSystemdOps(cfg_.systemctl_path)
                    : sc::ReadOnlySystemdOps(cfg_.systemctl_path);
    ropts.before = before;
    if (dnsmasq_changed) {
      ropts.config_changed.push_back("f-dnsmasq.service");
    }
    if (!act) {
      // f-confd applied this change and judged the services it touched
      // (docs/architecture.md, "A change is judged by what it
      // touches"): it answered Ok, so every one of them runs. A unit
      // that is in the same bad state it was in before is one the
      // change was not about. It is reported, and it does not turn a
      // change that is live into an error: that was the pfSense
      // failure, made here a second time after f-confd stopped making
      // it.
      const auto now = ServiceStatesNow(cfg);
      std::set<std::string> touched;
      for (const auto& [unit, state] : now) {
        const auto was = before.find(unit);
        if (state == sc::ServiceState::kRunning || was == before.end() ||
            was->second != state) {
          touched.insert(unit);
        }
      }
      ropts.touched = std::move(touched);
    }
    auto report = sc::ReconcileServices(cfg, ropts);
    json rows = json::array();
    for (const auto& u : report.units) {
      rows.push_back({
          {"unit", u.unit},
          {"service", u.name},
          {"wanted", u.wanted},
          {"before", sc::ServiceStateName(u.before)},
          {"action", sc::UnitActionName(u.action)},
          {"command", u.command},
          {"after", sc::ServiceStateName(u.after)},
          {"ok", u.Ok()},
          {"quiet", u.Silent()},
          {"detail", u.detail},
          {"summary", u.Summary()},
      });
    }
    (*out)["services"] = rows;
    (*out)["services_ok"] = report.Ok();
    (*out)["services_note"] = report.Format();
    return report.Ok();
  }

  /// The system configuration an edit starts from: what this session
  /// has staged, or the file.
  auto SystemDocument() -> std::string {
    if (candidate_.active && candidate_.system) return *candidate_.system;
    return ReadFile(SystemConfigPath());
  }

  /// Say in a reply that a system change is live and not confirmed.
  auto AddSystemWindow(const proto::Request& req, const json& confd_body,
                       json* out) -> void {
    std::int64_t left = DefaultMinutes() * 60;
    if (confd_body.contains("confirm_within_s")) {
      const auto v = confd_body["confirm_within_s"];
      left = v.is_string() ? std::atoll(v.get<std::string>().c_str())
                           : v.get<std::int64_t>();
    }
    // f-confd answers a moment after it armed the timer, so a five
    // minute window comes back as 299 seconds. What was opened is
    // what is said.
    if (left % 60 == 59) ++left;
    json pending = {{"kind", "system"},
                    {"by", req.user},
                    {"from", "cli"},
                    {"summary", ""},
                    {"commit", confd_body.value("commit_id",
                                                std::string())},
                    {"left_s", left}};
    (*out)["confirm_required"] = true;
    (*out)["status"] = "applied, not confirmed";
    (*out)["window_s"] = left;
    (*out)["pending"] = pending;
    (*out)["headline"] = std::format(
        "live but NOT CONFIRMED: reverts in {} unless confirmed",
        FormatLeft(left));
    (*out)["next"] = NextSteps(pending, false);
  }

  /// Put this session's staged system edits on the box with one
  /// confirm window.
  auto ApplyStagedSystem(const proto::Request& req,
                         const std::string& minutes, bool force,
                         const std::string& comment = "")
      -> proto::Response {
    if (!candidate_.system) {
      return MakeErr(req.id, "nothing_staged",
          "this session holds no staged system edit");
    }
    if (auto no = SystemGate(req, true, minutes, comment,
                             SystemReviewed())) {
      return *no;
    }
    const auto live = ReadFile(SystemConfigPath());
    if (live != candidate_.system_base) {
      return MakeErr(req.id, "stale_candidate",
          std::format("{} changed on the box since this session "
                      "staged its first system edit, so applying the "
                      "staged text would undo that change unseen. "
                      "Nothing was applied",
                      SystemConfigPath()),
          "`show diff system` shows the staged edits against the box "
          "as it is now; `discard system` drops them so they can be "
          "made again on the new base");
    }
    if (auto denied = ConfdDenied(req.id)) return *denied;
    if (auto no = RefuseIfPending(req)) return *no;
    auto installed =
        sc::InstallArtifact(SystemConfigPath(), *candidate_.system);
    if (!installed) {
      return MakeErr(req.id, "write_failed", installed.error(),
                     "root is needed to change the system "
                     "configuration");
    }
    proto::Request on_disk = req;
    on_disk.args = {minutes};
    if (force) on_disk.args.push_back("force");
    auto resp = ApplySystemConfirmedOnDisk(on_disk);
    if (resp.status != proto::ResponseStatus::Ok || IsRefusal(resp)) {
      // Nothing was applied, so the file goes back to what the box is
      // running and the edits stay staged.
      (void)sc::InstallArtifact(SystemConfigPath(), live);
      return resp;
    }
    json body = json::parse(
        std::string(resp.data.begin(), resp.data.end()), nullptr, false);
    if (body.is_object()) {
      body["staged_edits"] = candidate_.system_edits;
      resp = MakeOk(req.id, body);
    }
    candidate_.system.reset();
    candidate_.system_base.clear();
    candidate_.system_edits.clear();
    return resp;
  }

  /// `show diff system`: the staged system edits against the box.
  auto HandleShowDiffSystem(const proto::Request& req)
      -> proto::Response {
    if (!candidate_.active || !candidate_.system) {
      return MakeOk(req.id, {
          {"diff", ""},
          {"what", "system"},
          {"note",
           candidate_.active
               ? "no system edit is staged in this session. A `set` "
                 "verb (`set address`, `set vlan`, ...) stages one"
               : "no session is open, so nothing is staged: outside "
                 "`configure` a `set` verb is applied at once, with a "
                 "confirm window. `show commits` lists what was "
                 "applied"}});
    }
    const auto live = ReadFile(SystemConfigPath());
    const auto diff = DiffSummary(live, *candidate_.system);
    candidate_.reviewed_system = Sha256Hex(*candidate_.system);
    return MakeOk(req.id, {
        {"diff", diff.value("same", false) ? std::string("no changes")
                                           : DiffText(diff)},
        {"what", "system"},
        {"file", SystemConfigPath()},
        {"added", diff.value("added", 0)},
        {"removed", diff.value("removed", 0)},
        {"edits", candidate_.system_edits},
        {"stale", live != candidate_.system_base}});
  }

  /// `discard system`: drop this session's staged system edits.
  auto HandleDiscardSystem(const proto::Request& req) -> proto::Response {
    if (!candidate_.active || !candidate_.system) {
      return MakeErr(req.id, "nothing_staged",
          "no system edit is staged, so there is nothing to discard",
          "`show diff system` shows what a session holds");
    }
    const auto n = candidate_.system_edits.size();
    candidate_.system.reset();
    candidate_.system_base.clear();
    candidate_.system_edits.clear();
    return MakeOk(req.id, {{"status", "discarded"},
                           {"what", "discard system"},
                           {"system_edits_dropped", n}});
  }

  /// Put `document` in place as the system configuration and make it
  /// live, through f-confd when it is running. Returns the fields to
  /// merge into the reply.
  auto InstallSystemDocument(const proto::Request& req,
                             const std::string& document,
                             json* out)
      -> std::optional<proto::Response> {
    auto parsed = sc::ParseSystemConfigString(document);
    if (!parsed) {
      return MakeErr(req.id, "invalid_config",
          "the edited system configuration does not parse");
    }
    auto validation = ValidateSystem(*parsed);
    if (validation.HasErrors()) {
      auto resp = MakeOk(req.id, {
          {"config", SystemConfigPath()},
          {"ok", false},
          {"applied", false},
          {"diagnostics", DiagsToJson(validation.diagnostics)},
      });
      return resp;
    }
    if (candidate_.active) {
      // Inside `configure` nothing is applied by a `set`: the edit is
      // staged, and several of them get one confirm window. It was
      // validated just above, so what is staged always validates.
      if (!candidate_.system) {
        candidate_.system_base = ReadFile(SystemConfigPath());
      }
      candidate_.system = document;
      std::string what = out->value("action", std::string("edit"));
      for (const char* key : {"interface", "zone", "value"}) {
        const auto it = out->find(key);
        if (it != out->end() && it->is_string() &&
            !it->get<std::string>().empty()) {
          what += " " + it->get<std::string>();
        }
      }
      candidate_.system_edits.push_back(what);
      json staged = *out;
      staged["staged"] = true;
      staged["applied"] = false;
      staged["live"] = false;
      staged["staged_edits"] = candidate_.system_edits;
      staged["headline"] = std::format(
          "staged, not applied: {} system edit(s) in this session",
          candidate_.system_edits.size());
      // Said in full once. From the second edit on it is one line:
      // eight edits should not be forty lines of the same advice.
      if (candidate_.system_edits.size() == 1) {
        staged["next"] = json::array(
            {"`show diff system` shows them against the box",
             "`commit confirmed [minutes]` applies them with one "
             "confirm window (`apply system confirmed` does the same "
             "and keeps the session open)",
             "`discard system` drops them"});
      } else {
        staged["next"] = json::array(
            {"`show diff system` shows them, `commit confirmed` "
             "applies them"});
      }
      return MakeOk(req.id, staged);
    }
    // Before the file is written: the box's change rules. One edit
    // outside a session shows nobody a diff and carries no comment.
    const auto window = std::to_string(DefaultMinutes());
    if (auto no = SystemGate(req, ConfdAvailable(), window, "", false)) {
      return *no;
    }
    // A caller f-confd does not admit must not leave a system.yaml
    // nothing has applied.
    if (auto denied = ConfdDenied(req.id)) return *denied;
    // One change waits at a time, and this one is about to open a
    // window of its own.
    if (auto no = RefuseIfPending(req)) return *no;
    const auto previous = ReadFile(SystemConfigPath());
    auto installed =
        sc::InstallArtifact(SystemConfigPath(), document);
    if (!installed) {
      return MakeErr(req.id, "write_failed", installed.error(),
                     "root is needed to change the system "
                     "configuration");
    }

    if (ConfdAvailable()) {
      // Before f-confd touches anything, so the report below can name
      // the transition rather than the state it happens to find.
      const auto before = ServiceStatesNow(*parsed);
      // Applied confirmed. A `set` used to be committed on the spot,
      // with `rollback system` as the way back for whoever could
      // still reach the box to type it.
      auto put_back = [&] {
        (void)sc::InstallArtifact(SystemConfigPath(), previous);
      };
      auto sid = StageSystemConfig(req, false);
      if (!sid) {
        put_back();
        return sid.error();
      }
      auto committed = ConfdRequest(
          req, "commit_confirmed", {window}, *sid,
          std::chrono::seconds(30));
      if (!committed) {
        DropConfdSession(req, *sid);
        put_back();
        return MakeErr(req.id, "confd_error", committed.error());
      }
      if (committed->status != proto::ResponseStatus::Ok) {
        DropConfdSession(req, *sid);
        put_back();
        return MakeErr(req.id, "apply_failed",
            committed->error ? committed->error->message
                             : "f-confd refused the change",
            "the running configuration and the file are unchanged");
      }
      auto body = ParseKv(std::string(committed->data.begin(),
                                      committed->data.end()));
      (*out)["via"] = "f-confd";
      (*out)["commit_id"] = body.value("commit_id", "");
      (*out)["live"] = true;
      (*out)["activated"] = true;
      AddSystemWindow(req, body, out);
      (*out)["next"].push_back(SessionTip());
      // f-confd applied and reconciled the units; this asks systemd
      // what came of it. A commit that returned Ok while the service
      // it bound is not running is the case this exists to catch, and
      // it is the caller's error rather than a note on a success.
      //
      // Nothing is reported as changed here even when it was: the
      // restart is f-confd's to do and it has already done it, and a
      // row saying this process would have restarted the daemon
      // describes a command that was neither run nor needed.
      if (!ReportServiceUnits(*parsed, false, false, out,
                              before)) {
        return MakeErr(req.id, "service_not_running",
            std::format(
                "the system configuration is live (revision {}), but "
                "a service it binds is NOT running: {}",
                (*out)["commit_id"].get<std::string>(),
                (*out)["services_note"].get<std::string>()),
            "`show services` reads systemd and the kernel; "
            "`journalctl -u <unit>` says why");
      }
      return std::nullopt;
    }

    sc::NetworkdOptions net_opts;
    net_opts.dir = cfg_.networkd_dir;
    auto net = sc::ApplyNetworkd(*parsed, net_opts);
    if (!net) {
      return MakeErr(req.id, "drift", net.error(),
                     "fold the hand edit into the system "
                     "configuration, or `apply system force`");
    }
    (*out)["via"] = "direct";
    json written = json::array();
    bool dnsmasq_changed = false;
    for (const auto& p : net->changed) written.push_back(p);
    // Addresses without forwarding is a box that answers pings and
    // routes nothing. It ships in the same apply as the interfaces
    // because it is the same fact about the box — but only the
    // boot-time floor does. `sysctl_applied` is empty by design: the
    // live value of net.ipv4.ip_forward belongs to fd, which raises it
    // only while a bundle is in the packet path. See
    // f/sysconfig/sysctl.h.
    sc::SysctlOptions sysctl_opts;
    sysctl_opts.dir = cfg_.sysctl_dir;
    sysctl_opts.proc_dir = cfg_.sysctl_proc_dir;
    auto sysctl = sc::ApplySysctl(*parsed, sysctl_opts);
    if (!sysctl) {
      (*out)["warning"] = sysctl.error();
    } else {
      if (sysctl->changed) written.push_back(sysctl->unit.path);
      json applied = json::array();
      for (const auto& k : sysctl->applied) applied.push_back(k);
      (*out)["sysctl_applied"] = applied;
    }
    // dnsmasq is derived from the same document, and it is derived
    // from the *zones*: a reservation, a zone, or a port moving
    // between zones all change it. This path used to stop at networkd
    // and sysctl, so `set reservation` on a box with no f-confd wrote
    // the reservation into the model, answered `applied: yes`, and
    // left dnsmasq.conf holding the previous one — the reply was
    // right about the half it had done and silent about the half it
    // had not.
    auto plan = sc::PlanDnsmasq(*parsed);
    if (plan.needed) {
      sc::DnsmasqOptions dm_opts;
      dm_opts.conf_path = cfg_.dnsmasq_conf;
      // The operator did not ask to discard a hand edit, and a
      // targeted `set` is not the place to decide that for them.
      dm_opts.refuse_on_drift = true;
      auto dm = sc::ApplyDnsmasq(*parsed, dm_opts);
      if (!dm) {
        const char* code =
            dm.error().code == sc::BackendError::kDrift ? "drift"
            : dm.error().code == sc::BackendError::kToolMissing
                ? "tool_missing"
                : "rejected";
        return MakeErr(req.id, code,
            std::format("the system configuration was written to {}, "
                        "but the service configuration derived from "
                        "it was NOT: {}",
                        SystemConfigPath(), dm.error().message),
            "resolve it and run `apply system` — the model and the "
            "running services disagree until you do");
      }
      if (dm->changed) written.push_back(dm->conf_path);
      (*out)["dhcp_on"] = dm->plan.dhcp_interfaces;
      dnsmasq_changed = dm->changed;
    }
    // f-confd is down, so this process is the apply and owns the
    // lifecycle of the units the model implies. It does NOT reload
    // networkd — that is a change to the operator's own link and
    // belongs to the daemon that can put it back — so the note below
    // says both halves rather than letting the started unit imply the
    // rest.
    (*out)["activated"] = false;
    bool services_ok =
        ReportServiceUnits(*parsed, true, dnsmasq_changed, out);
    // A separate key from `note`: the caller has its own sentence to
    // say about the change it made, and one overwriting the other is
    // how the operator loses whichever half was not the last write.
    (*out)["activation_note"] =
        "f-confd is not running, so no revision was recorded and the "
        "networkd units were written but NOT reloaded — run "
        "`networkctl reload`, or start f-confd and `apply system`";
    (*out)["written"] = written;
    if (!services_ok) {
      return MakeErr(req.id, "service_not_running",
          std::format(
              "the system configuration was written to {} and a "
              "service it binds is NOT running: {}",
              SystemConfigPath(),
              (*out)["services_note"].get<std::string>()),
          "`show services` reads systemd and the kernel; "
          "`journalctl -u <unit>` says why");
    }
    return std::nullopt;
  }

  auto HandleIfaceSetAddress(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
          "Usage: set address <interface> <addr/prefix|dhcp>");
    }
    const auto& iface = req.args[0];
    const auto& addr = req.args[1];
    if (!IfaceExists(iface)) {
      return MakeErr(req.id, "no_such_interface",
          std::format("interface {} not found", iface));
    }
    sc::InterfaceSeed seed;
    seed.mac = ReadSysfs(iface, "address");
    auto edited = sc::SetInterfaceAddress(
        SystemDocument(), iface, addr, seed);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }

    json j = {
        {"interface", iface},
        {"action", "set address"},
        {"value", addr},
        {"config", SystemConfigPath()},
        {"live", false},
    };
    if (auto fail = InstallSystemDocument(req, *edited, &j)) {
      return *fail;
    }
    // Without f-confd nothing reloads networkd, so put the address on
    // the link directly — otherwise the operator is told about a
    // change the box is not carrying yet.
    if (j.value("via", "") == "direct" && addr != "dhcp" &&
        addr != "none") {
      auto [rc, out] = RunSubprocess(
          {"ip", "addr", "add", addr, "dev", iface});
      j["live"] = rc == 0 ||
                  out.find("File exists") != std::string::npos;
      if (!j["live"].get<bool>() && !out.empty()) {
        j["warning"] = out;
      }
    }
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  // -- policy content --------------------------------------------------
  //
  // These verbs compose the changes an operator makes weekly: open a
  // port, close one, forward one. They hand the result to the compiler
  // before anything is written. `edit` is the other way in, for what
  // they cannot express: the editor the system configuration names
  // (never $EDITOR), on a scratch copy, sandboxed in the console's
  // terminal (policy_editor.h), with the same `fwl check` before the
  // candidate takes the text. `fwl check` stays the authority on what
  // a policy means; nothing here reimplements it.

  /// The `.fw` file holding `@xdp(<zone>)`, or why it cannot be named.
  ///
  /// Answering this from the files rather than from configuration is
  /// what makes the verbs work on a box whose policy is split across
  /// several sources, and what makes an ambiguous split an error the
  /// operator is told about instead of a file picked for them.
  auto FileForZone(const std::string& zone)
      -> std::expected<std::string, std::string> {
    auto sources = ListFwFiles(SourcePath());
    if (sources.empty()) {
      return std::unexpected(std::format(
          "no .fw source found at {}", SourcePath()));
    }
    std::vector<std::string> hits;
    std::set<std::string> zones_seen;
    for (const auto& path : sources) {
      auto view = policy::ReadPolicy(ReadFile(path));
      for (const auto& z : view.zones) zones_seen.insert(z);
      if (std::find(view.zones.begin(), view.zones.end(), zone) !=
          view.zones.end()) {
        hits.push_back(path);
      }
    }
    if (hits.size() == 1) return hits.front();
    if (hits.empty()) {
      std::string list;
      for (const auto& z : zones_seen) {
        if (!list.empty()) list += ", ";
        list += z;
      }
      return std::unexpected(std::format(
          "no policy file has an `@xdp({})` block{}", zone,
          list.empty() ? "" : std::format(" (blocks found: {})",
                                          list)));
    }
    std::string list;
    for (const auto& p : hits) {
      if (!list.empty()) list += ", ";
      list += p;
    }
    return std::unexpected(std::format(
        "zone '{}' has a block in more than one file ({}) — which "
        "one to edit is not a decision this verb may make for you",
        zone, list));
  }

  /// Compile-check `document`, install it over `path`, and reload.
  ///
  /// The check happens on a copy, so a policy that does not compile
  /// never reaches the file that a cold start would load. The reload
  /// is a second outcome with its own way of failing, and it is
  /// reported as one: a policy saved but not loaded is a half-applied
  /// change, and the reply says which half.
  auto InstallPolicyDocument(const proto::Request& req,
                             const std::string& path,
                             const std::string& document, json* out)
      -> std::optional<proto::Response> {
    return InstallPolicyFiles(req, {{path, document}}, {}, out);
  }

  /// A policy directory's files after `writes` (path to text) and
  /// `removes`.
  auto FilesAfter(const std::map<std::string, std::string>& writes,
                  const std::vector<std::string>& removes) const
      -> ::f::policy::PolicyFiles {
    namespace fs = std::filesystem;
    auto files = ::f::policy::ReadPolicyDir(SourcePath());
    ::f::policy::PolicyFiles out =
        files ? *files : ::f::policy::PolicyFiles{};
    auto rel = [this](const std::string& p) {
      return fs::path(p).lexically_relative(SourcePath()).generic_string();
    };
    for (const auto& r : removes) {
      std::erase_if(out, [&](const auto& f) { return f.name == rel(r); });
    }
    for (const auto& [path, text] : writes) {
      bool found = false;
      for (auto& f : out) {
        if (f.name == rel(path)) {
          f.text = text;
          found = true;
        }
      }
      if (!found) out.push_back({rel(path), text});
    }
    auto ordered = ::f::policy::OrderFiles(out);
    return ordered ? *ordered : out;
  }

  /// An edit of the whole policy text (a zone added or deleted, which
  /// is a declaration and a block): one file's edit, or in a policy
  /// directory each line back into the file it came from, and a zone's
  /// file made or taken away with it.
  auto ApplyWholeEdit(const proto::Request& req, const BuilderEdit& edit,
                      const std::string& zone, const std::string& action)
      -> proto::Response {
    namespace fs = std::filesystem;
    if (!SourceIsDir()) {
      return ApplyBuilderEdit(req, SourcePath(), edit, zone, action);
    }
    auto before = ::f::policy::ReadPolicyDir(SourcePath());
    if (!before) return MakeErr(req.id, "invalid_edit", before.error());
    auto after = ::f::policy::MapEdit(*before, edit.document);
    if (!after) {
      return MakeErr(req.id, "invalid_edit",
          "this edit cannot be put into the policy's files: " +
              after.error());
    }
    std::map<std::string, std::string> writes;
    std::vector<std::string> removes;
    for (const auto& name : ::f::policy::ChangedFiles(*before, *after)) {
      const auto path = (fs::path(SourcePath()) / name).string();
      if (const auto* text = ::f::policy::FileText(*after, name)) {
        writes[path] = *text;
      } else {
        removes.push_back(path);
      }
    }
    json j = {{"action", action}, {"statement", edit.summary}};
    if (!zone.empty()) j["zone"] = zone;
    if (auto fail = InstallPolicyFiles(req, writes, removes, &j)) {
      return *fail;
    }
    return MakeOk(req.id, j);
  }

  /// Compile-check the policy with `writes` and `removes` in it,
  /// install them, and reload: what `InstallPolicyDocument` does for
  /// one file, for several (a policy directory's).
  auto InstallPolicyFiles(const proto::Request& req,
                          const std::map<std::string, std::string>& writes,
                          const std::vector<std::string>& removes,
                          json* out, const std::string& switch_to = {})
      -> std::optional<proto::Response> {
    namespace fs = std::filesystem;
    std::error_code ec;
    // What the messages call the change: its one file, or its files.
    std::string path;
    for (const auto& [p, _] : writes) path += (path.empty() ? "" : ", ") + p;
    for (const auto& p : removes) path += (path.empty() ? "" : ", ") + p;
    const std::string document =
        writes.size() == 1 && removes.empty() ? writes.begin()->second
                                              : std::string();
    // The policy with the edit in it: the one file, or the directory
    // with these files changed and the others as they are.
    PolicyTools check_tools{
        .run =
            [](const std::vector<std::string>& argv) {
              auto [code, text] = RunSubprocess(argv);
              return ToolResult{code, text};
            },
        .fwl = cfg_.fwl_path,
        .scratch_dir = (fs::temp_directory_path(ec) /
                        std::format("f-policy-check-{}", ::getpid()))
                           .string(),
        .file_name = writes.empty()
                         ? std::string("rules.fw")
                         : fs::path(writes.begin()->first).filename().string()};
    // A split or a join is checked in the form it switches to.
    ::f::policy::PolicyFiles switched;
    if (!switch_to.empty()) {
      for (const auto& [p, text] : writes) {
        switched.push_back(
            {fs::path(p).lexically_relative(switch_to).generic_string(),
             text});
      }
    }
    // The form the policy has after the change.
    const bool as_dir = switch_to.empty()
                            ? SourceIsDir()
                            : fs::path(switch_to).extension() != ".fw";
    const auto checked_json =
        !switch_to.empty()
            ? (as_dir ? CheckPolicyFiles(check_tools, switched)
                      : CheckPolicyText(check_tools,
                                        writes.begin()->second))
        : SourceIsDir() ? CheckPolicyFiles(check_tools,
                                           FilesAfter(writes, removes))
                        : CheckPolicyText(check_tools, document);
    fs::remove_all(check_tools.scratch_dir, ec);
    const int rc = checked_json.value("ok", false) ? 0 : 1;
    const auto checked = checked_json.value("raw", std::string());
    if (rc != 0) {
      return MakeErr(req.id, "validation_failed",
          checked.empty()
              ? std::format("`{} check` refused the edited policy",
                            cfg_.fwl_path)
              : checked,
          std::format("{} is unchanged and the running policy is "
                      "unchanged",
                      path));
    }

    // What the edit is, in a line: for the session's summary, and for
    // fd to name the window by.
    std::string summary = out->value("action", std::string("edit"));
    if (const auto zone = out->value("zone", std::string());
        !zone.empty()) {
      summary += " in " + zone;
    }
    if (const auto stmt = out->value("statement", std::string());
        !stmt.empty()) {
      summary += ": " + stmt;
    }

    if (candidate_.active) {
      // A configure session is the way back. Snapshot before the
      // write, so `rollback candidate` restores what was there rather
      // than what this command left.
      for (const auto& [file, text] : writes) {
        if (candidate_.snapshots.find(file) ==
            candidate_.snapshots.end()) {
          if (fs::exists(file, ec)) {
            candidate_.snapshots[file] = ReadFile(file);
          } else {
            candidate_.snapshots[file] = "";
            candidate_.created.insert(file);
          }
        }
        auto installed = sc::InstallArtifact(file, text);
        if (!installed) {
          return MakeErr(req.id, "write_failed", installed.error(),
                         "root is needed to change the policy");
        }
      }
      for (const auto& file : removes) {
        if (candidate_.snapshots.find(file) ==
            candidate_.snapshots.end()) {
          candidate_.snapshots[file] = ReadFile(file);
        }
        fs::remove(file, ec);
      }
      candidate_.edits.push_back(summary);
      (*out)["file"] = path;
      (*out)["saved"] = true;
      // Inside a session the operator's own commit is what makes it
      // live, and reloading here would apply half a candidate.
      (*out)["activated"] = false;
      (*out)["note"] =
          "a configure session is open: this is in the candidate, not "
          "running. `show diff`, `check` and `test` look at it; "
          "`commit confirmed` loads it, `rollback candidate` discards "
          "it";
      return std::nullopt;
    }

    // Outside a session this one edit is the whole candidate, and it
    // goes the way every change goes: tested, applied confirmed, with
    // a window. It used to be written and reloaded with no way back.
    if (auto no = RefuseIfPending(req)) return *no;
    if (auto err = RequireFd(req.id)) return *err;
    auto status = FdStatus();
    if (!status) {
      return MakeErr(req.id, "fd_error",
          "fd did not answer when asked for its status, so no "
          "confirm window can be opened. Nothing was changed",
          "`show status` says whether fd is up");
    }
    if (const auto old = FdTooOld(*status); !old.empty()) {
      return MakeErr(req.id, "fd_too_old", old);
    }
    // One edit outside a session: nobody was shown a diff and there
    // is no comment, and the rules are told so before a test is run.
    const auto rules = Rules();
    sc::ChangeFacts facts;
    facts.confirmed = true;
    facts.minutes = rules.rules.confirm_default;
    if (auto no = RulesGate(req, BeforeTests(facts))) return *no;
    const bool run_tests = rules.rules.tests != sc::TestRule::kOff;
    const auto tests =
        run_tests ? ListPolicyTests(TestsDir()) : PolicyTests{};
    PolicyTools tools{
        .run =
            [](const std::vector<std::string>& argv) {
              auto [code, text] = RunSubprocess(argv);
              return ToolResult{code, text};
            },
        .fwl = cfg_.fwl_path,
        .scratch_dir = (fs::temp_directory_path(ec) /
                        std::format("f-policy-test-{}", ::getpid()))
                           .string(),
        .file_name = check_tools.file_name};
    const auto test =
        !switch_to.empty()
            ? (as_dir ? TestPolicyFiles(tools, switched, tests)
                      : TestPolicyText(tools, writes.begin()->second, tests))
        : SourceIsDir()
            ? TestPolicyFiles(tools, FilesAfter(writes, removes), tests)
            : TestPolicyText(tools, document, tests);
    fs::remove_all(tools.scratch_dir, ec);
    const json compiled = {{"ok", true}};
    if (const auto why = ApplyRefusal(compiled, test); !why.empty()) {
      return MakeErr(req.id, "tests_failed",
          std::format(
              "with this edit {}: {} of {} pass, first failure {}. "
              "{} is unchanged and the running policy is unchanged",
              why == "the candidate fails its tests"
                  ? std::string("the policy fails its tests")
                  : why,
              test.value("passed", 0), test.value("total", 0),
              FirstFailure(test), path),
          std::format(
              "the tests are in {}. To make the edit anyway: "
              "`configure`, the same command, `test`, then `commit "
              "confirmed {}`",
              TestsDir(), kIgnoreTestsFlag));
    }
    (*out)["tests"] = {{"state", run_tests ? test.value("state",
                                                        std::string())
                                           : std::string("skipped")},
                       {"passed", test.value("passed", 0)},
                       {"total", test.value("total", 0)}};
    facts.tests = (*out)["tests"].value("state", std::string());
    if (auto no = RulesGate(req, facts)) return *no;

    const auto id = ChangeId(NowSeconds(), req.user, summary);
    // fd writes the file itself, having kept what was there: a policy
    // that does not load leaves no edited file behind, and a revert
    // puts the text back with the bundle.
    auto reload = AskFd(
        fd_cmd::kReloadProgConfirmed,
        [&] {
          auto ask = AddEvidence(
              ApplyRequest(facts.minutes, req.user, summary, id,
                           {writes.begin(), writes.end()}, {}),
              facts);
          if (!removes.empty()) ask["remove"] = removes;
          if (!switch_to.empty()) ask["source"] = switch_to;
          return ask;
        }()
            .dump());
    if (!reload.ok) {
      // Same distinction as `commit`, one verb over: a refusal is a
      // fact about the running policy, a timeout is the absence of
      // one.
      const bool unknown = reload.error.starts_with("no answer in") ||
                           reload.error.starts_with("fd did not answer");
      if (unknown) {
        return MakeErr(req.id, "outcome_unknown",
            std::format("whether fd wrote {} and loaded it is "
                        "UNKNOWN: {}",
                        path, reload.error),
            "run `show status` and `show policy`: they report what "
            "fd has in the packet path and whether a change is "
            "waiting to be confirmed");
      }
      return MakeErr(req.id,
          reload.body.is_object() &&
                  reload.body.value("stage", "") == "compile"
              ? "policy_error"
              : "not_applied",
          std::format("{} is unchanged and the running policy is "
                      "UNCHANGED: {}",
                      path, reload.error),
          "fix the cause and run the command again");
    }
    (*out)["file"] = path;
    (*out)["saved"] = true;
    (*out)["activated"] = true;
    (*out)["mechanism"] = "fd hot-reload, confirmed";
    for (const char* field :
         {"version", "program_updated", "revert_to", "window_s",
          "warning"}) {
      if (reload.body.contains(field)) {
        (*out)[field] = reload.body[field];
      }
    }
    json pending = {{"kind", "policy"},
                    {"by", req.user},
                    {"from", "cli"},
                    {"summary", summary},
                    {"left_s", reload.body.value("window_s", 0)}};
    (*out)["confirm_required"] = true;
    (*out)["pending"] = pending;
    (*out)["headline"] = std::format(
        "live but NOT CONFIRMED: reverts in {} unless confirmed",
        FormatLeft(pending.value("left_s", 0)));
    (*out)["next"] = NextSteps(pending, false);
    (*out)["next"].push_back(SessionTip());
    return std::nullopt;
  }

  auto PlacementJson(const policy::EditResult& r) -> json {
    json j = {
        {"position", r.placement.index},
        {"line", r.placement.line},
    };
    if (!r.placement.before.empty()) {
      j["before"] = r.placement.before;
      j["before_is_unconditional"] =
          r.placement.before_is_unconditional;
    }
    json warnings = json::array();
    for (const auto& w : r.warnings) warnings.push_back(w);
    if (!warnings.empty()) j["warnings"] = warnings;
    json removed = json::array();
    for (const auto& s : r.removed) removed.push_back(s);
    if (!removed.empty()) j["removed"] = removed;
    return j;
  }

  /// What fd has LOADED, and whether the source on disk still is it.
  ///
  /// Two separate claims, kept separate. `loaded` is the packet path:
  /// fd's rules were captured by the load that attached the programs,
  /// from the manifest that named the objects, and nothing here reads
  /// a bundle directory. `drift` is a claim about the DISK, made by
  /// digesting the `.fw` files this CLI can see and weighing them
  /// against the digest the loaded bundle carries.
  ///
  /// The drift answer is three-valued. "It matches", "it has been
  /// edited", and "this box cannot tell" are different findings, and
  /// a box that reported the third as the first would be reassuring
  /// an operator about a comparison it never made.
  auto LoadedPolicy(const std::vector<std::string>& sources) -> json {
    json out;
    auto reply = AskFd(fd_cmd::kGetFwlRules);
    out["answered"] = reply.ok;
    out["error"] = reply.ok ? "" : reply.error;
    out["zones"] = json::array();
    if (reply.ok) {
      if (!reply.body.is_object() || !reply.body.contains("zones") ||
          !reply.body["zones"].is_array()) {
        out["answered"] = false;
        out["error"] =
            "fd answered the rule query with a payload carrying no "
            "zones — this box's fd is not the one this CLI expects";
      } else {
        out["zones"] = reply.body["zones"];
      }
    }
    auto loaded_src = out["answered"].get<bool>()
                          ? ::f::PolicySourceFromJson(reply.body)
                          : ::f::PolicySource{};
    out["source_known"] = loaded_src.known;
    out["source_name"] = loaded_src.name;
    out["source_path"] = loaded_src.path;
    out["source_sha256"] = loaded_src.sha256;

    // Which file on disk to weigh against. The bundle records the
    // path it was compiled from; when that is gone, the file of the
    // same name among the sources this CLI is configured with. A
    // comparison against some OTHER `.fw` in the directory would be a
    // verdict about a file nobody asked about.
    std::string disk_path;
    if (loaded_src.known) {
      if (!loaded_src.path.empty() &&
          std::filesystem::is_regular_file(loaded_src.path)) {
        disk_path = loaded_src.path;
      } else {
        for (const auto& s : sources) {
          if (std::filesystem::path(s).filename().string() ==
              loaded_src.name) {
            disk_path = s;
            break;
          }
        }
      }
    }
    std::optional<std::string> disk_sha;
    if (SourceIsDir()) {
      // A policy directory: its files as the compiler read them, whose
      // digest the bundle records.
      disk_path = SourcePath();
      if (::f::policy::ReadPolicyDir(disk_path)) {
        disk_sha = ::f::Sha256Hex(SourceText());
      }
    } else if (!disk_path.empty()) {
      disk_sha = ::f::Sha256File(disk_path);
    }
    auto cmp = ::f::CompareSource(
        loaded_src, disk_sha,
        disk_path.empty() ? loaded_src.path : disk_path);
    if (!out["answered"].get<bool>()) {
      // fd could not be asked at all, so there is nothing to compare
      // the file against. Saying "cannot tell" for fd's own reason is
      // the honest verdict; saying "matches" would be worse than
      // saying nothing.
      cmp.verdict = ::f::SourceDrift::kCannotTell;
      cmp.text = "cannot read the loaded policy from fd: " +
                 out["error"].get<std::string>();
    }
    out["drift"] = std::string(::f::SourceDriftName(cmp.verdict));
    out["drift_text"] = cmp.text;
    out["compared_file"] = disk_path;
    return out;
  }

  auto HandleShowPolicy(const proto::Request& req)
      -> proto::Response {
    auto sources = ListFwFiles(SourcePath());
    auto loaded = LoadedPolicy(sources);
    if (sources.empty()) {
      // No source on disk is not the same as no policy. A box whose
      // `.fw` was deleted goes on enforcing the bundle it loaded, and
      // an error here would hide the rules it is running behind a
      // complaint about a missing file.
      if (loaded["answered"].get<bool>()) {
        json j = {
            {"blocks", json::array()},
            {"source", SourcePath()},
            {"loaded", loaded},
        };
        j["caveat"] = std::format(
            "no .fw source found at {} — the rules above are what fd "
            "has LOADED; there is no file here to compare them with",
            SourcePath());
        return MakeOk(req.id, j);
      }
      return MakeErr(req.id, "no_sources",
          std::format("no .fw source found at {}", SourcePath()));
    }
    const std::string want =
        req.args.empty() ? std::string() : req.args[0];
    json blocks = json::array();
    bool matched = false;
    for (const auto& path : sources) {
      auto view = policy::ReadPolicy(ReadFile(path));
      for (const auto& zone : view.zones) {
        if (!want.empty() && zone != want) continue;
        matched = true;
        json stmts = json::array();
        for (const auto* s : view.InZone(zone)) {
          stmts.push_back({
              {"index", s->index},
              {"line", s->line},
              {"text", s->text},
              {"verb", policy::VerbName(s->verb)},
              {"guarded", s->guarded},
          });
        }
        blocks.push_back({
            {"zone", zone},
            {"file", path},
            {"statements", stmts},
        });
      }
    }
    if (!want.empty() && !matched) {
      return MakeErr(req.id, "no_such_zone",
          std::format("no policy file has an `@xdp({})` block",
                      want));
    }
    json j = {
        {"blocks", blocks},
        {"source", SourcePath()},
        // What is in the packet path, beside what is in the file. The
        // caveat this used to carry — "the source is not necessarily
        // the running policy, go and look somewhere else" — was the
        // best answer available while the bundle carried no rule
        // metadata. The comparison is now made rather than deferred.
        {"loaded", loaded},
    };
    if (!want.empty()) {
      // A zone filter applies to both halves or the two tables are
      // about different things.
      json filtered = json::array();
      for (const auto& z : loaded["zones"]) {
        if (z.is_object() && z.value("zone", std::string{}) == want) {
          filtered.push_back(z);
        }
      }
      j["loaded"]["zones"] = filtered;
      j["loaded"]["filtered_to"] = want;
    }
    return MakeOk(req.id, j);
  }

  auto HandleSetRule(const proto::Request& req) -> proto::Response {
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args", "Usage: " + RuleUsage());
    }
    const auto& zone = req.args[0];
    auto words = ParseRuleWords(
        std::vector<std::string>(req.args.begin() + 1, req.args.end()));
    if (!words) {
      return MakeErr(req.id, "bad_argument", words.error(), RuleUsage());
    }
    auto file = FileForZone(zone);
    if (!file) return MakeErr(req.id, "no_such_zone", file.error());
    const auto doc = ReadFile(*file);

    if (!words->plain) {
      // What the first `set rule` could not say: a table, several
      // ports, a rate limit, a counter, a chosen place. Written by the
      // console's builder, so it is the statement its form writes.
      std::expected<BuilderEdit, std::string> edit =
          std::unexpected(std::string());
      std::string action = "add rule";
      if (words->replace > 0) {
        // The comment above the statement stays with its place.
        std::string comment;
        for (const auto& z : BuilderView(doc).value("zones",
                                                    json::array())) {
          if (z.value("zone", std::string()) != zone) continue;
          for (const auto& row : z.value("rows", json::array())) {
            if (row.value("index", 0) == words->replace) {
              comment = row.value("comment", std::string());
            }
          }
        }
        edit = ReplaceRule(doc, zone, words->replace, words->rule,
                           comment);
        action = std::format("replace rule {}", words->replace);
      } else {
        edit = fw::AddRule(doc, zone, words->rule, words->at, "");
        if (words->at > 0) {
          action = std::format("insert rule at {}", words->at);
        }
      }
      if (!edit) {
        return MakeErr(req.id, "invalid_edit", edit.error(),
            std::format("`show policy {}` numbers the statements",
                        zone));
      }
      json j = {{"zone", zone}, {"action", action}};
      j["statement"] = RenderRule(words->rule).value_or(edit->summary);
      if (!words->rule.name_field.empty()) {
        // What the edit did to the established shortcut, then whether
        // filtering by name is on.
        const auto at = edit->summary.find("; ");
        std::string note =
            at == std::string::npos ? "" : edit->summary.substr(at + 2);
        if (auto off = NameFilteringOff(); !off.empty()) {
          note += (note.empty() ? "" : ". ") + off;
        }
        if (!note.empty()) j["note"] = note;
      }
      if (auto fail =
              InstallPolicyDocument(req, *file, edit->document, &j)) {
        return *fail;
      }
      return MakeOk(req.id, j);
    }

    policy::RuleSpec spec;
    spec.proto = words->rule.proto;
    spec.from = words->rule.src;
    spec.to = words->rule.dst;
    if (!words->rule.ports.empty()) spec.port = words->rule.ports.front();
    auto edited = policy::AddRule(doc, zone, words->rule.action, spec);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = PlacementJson(*edited);
    j["zone"] = zone;
    j["action"] = "add rule";
    j["statement"] = std::format("{} if {}", words->rule.action,
                                 spec.Condition());
    if (auto fail =
            InstallPolicyDocument(req, *file, edited->document, &j)) {
      return *fail;
    }
    return MakeOk(req.id, j);
  }

  /// `insert rule <zone> [at <n> | replace <n>] <fwl>...`: FWL as it
  /// is written, one or more statements, into a zone's block. The words
  /// after the place are the text, joined by spaces; none, or `-`,
  /// reads it from stdin (when that is not a terminal), so a statement
  /// over several lines, with its comments, is piped in. The compiler
  /// checks it with the rest of the policy first, and its line and
  /// column are said on the text that was given.
  auto HandleInsertRule(const proto::Request& req) -> proto::Response {
    const std::string usage =
        "insert rule <zone> [at <position> | replace <position>] <fwl>, "
        "or the FWL on stdin";
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args", "Usage: " + usage);
    }
    const auto& zone = req.args[0];
    size_t next = 1;
    int at = 0;
    int replace = 0;
    if (req.args.size() > 2 &&
        (req.args[1] == "at" || req.args[1] == "replace")) {
      const auto& n = req.args[2];
      const int v = n.size() <= 6 && !n.empty() &&
                            n.find_first_not_of("0123456789") ==
                                std::string::npos
                        ? std::atoi(n.c_str())
                        : 0;
      if (v < 1) {
        return MakeErr(req.id, "bad_argument",
            std::format("'{}' is not a position: 1 or more", n),
            std::format("`show policy {}` numbers the statements", zone));
      }
      (req.args[1] == "at" ? at : replace) = v;
      next = 3;
    }
    std::string text;
    for (size_t i = next; i < req.args.size(); ++i) {
      if (!text.empty()) text.push_back(' ');
      text += req.args[i];
    }
    if (text.empty() || text == "-") {
      if (::isatty(STDIN_FILENO) != 0) {
        return MakeErr(req.id, "missing_args",
            "no FWL given: write it after the zone (and the place), or "
            "pipe it on stdin",
            "Usage: " + usage);
      }
      std::ostringstream in;
      in << std::cin.rdbuf();
      text = in.str();
    }
    if (text.size() > 64 * 1024) {
      return MakeErr(req.id, "bad_argument",
          "that is more than 64 KiB of FWL: use `configure`, `edit`");
    }
    auto file = FileForZone(zone);
    if (!file) return MakeErr(req.id, "no_such_zone", file.error());
    const auto doc = ReadFile(*file);
    const auto edit = replace > 0
                          ? fw::ReplaceStatement(doc, zone, replace, text)
                          : fw::InsertStatements(doc, zone, at, text);
    if (!edit) {
      return MakeErr(req.id, "invalid_edit", edit.error(),
          std::format("`show policy {}` numbers the statements", zone));
    }
    // The compiler's word first, put back on the lines of the text
    // that was given: "line 2:9 of the FWL given" rather than a line of
    // a file the operator has not seen.
    if (auto why = PastedRefusal(*file, *edit); !why.empty()) {
      return MakeErr(req.id, "validation_failed", why,
          std::format("{} is unchanged and the running policy is "
                      "unchanged",
                      *file));
    }
    json j = {{"zone", zone},
              {"action", replace > 0
                             ? std::format("replace rule {}", replace)
                             : (at > 0 ? std::format("insert rule at {}",
                                                     at)
                                       : std::string("insert rule"))}};
    j["statement"] = edit->summary.substr(edit->summary.find(": ") + 2);
    j["position"] = replace > 0 ? replace : at;
    j["line"] = edit->first_line;
    if (auto fail =
            InstallPolicyDocument(req, *file, edit->document, &j)) {
      return *fail;
    }
    return MakeOk(req.id, j);
  }

  /// Why the compiler refuses a policy with pasted text in it, said on
  /// that text's lines, or empty when it compiles.
  auto PastedRefusal(const std::string& file, const fw::RawEdit& edit)
      -> std::string {
    const auto check = CheckWith(file, edit.document);
    if (check.value("ok", false)) return {};
    std::string out;
    // A policy directory's diagnostics name their file: those of the
    // zone's file are the ones that can be on the pasted lines.
    const auto in_file =
        SourceIsDir() ? std::filesystem::path(file)
                            .lexically_relative(SourcePath())
                            .generic_string()
                      : std::string();
    for (const auto& d : fw::MapPasted(
             edit, check.value("diagnostics", json::array()), in_file)) {
      if (d.value("severity", "") == "warning") continue;
      if (!out.empty()) out += "\n";
      const int line = d.value("line", 0);
      if (d.value("where", "") == "paste") {
        out += std::format("line {}:{} of the FWL given: {}", line,
                           d.value("col", 0),
                           d.value("message", std::string()));
      } else {
        out += std::format("{}{}", line > 0
                                       ? std::format("{} line {}: ",
                                                     file, line)
                                       : std::string(),
                           d.value("message", std::string()));
      }
    }
    return out.empty() ? check.value("raw", std::string()) : out;
  }

  /// `policy split`: the one-file policy as a policy directory beside
  /// it (`main.fw` and one file per zone, `fwl split`), and `policy
  /// join` the other way. The same text either way, so the same
  /// program; the change is the files and fd's policy source, applied
  /// as one change with a confirm window and put back whole by a
  /// revert or the deadline.
  auto HandlePolicyForm(const proto::Request& req, bool split)
      -> proto::Response {
    namespace fs = std::filesystem;
    if (candidate_.active) {
      return MakeErr(req.id, "session_open",
          std::format("{} is a change of its own: end the configure "
                      "session first (`commit confirmed` or `rollback "
                      "candidate`)",
                      split ? "policy split" : "policy join"));
    }
    std::string source = SourcePath();
    while (source.size() > 1 && source.back() == '/') source.pop_back();
    const auto root = fs::path(source).parent_path();
    std::error_code ec;
    std::map<std::string, std::string> writes;
    std::vector<std::string> removes;
    std::string switch_to;
    if (split) {
      if (SourceIsDir()) {
        return MakeErr(req.id, "no_change",
            std::format("{} is in several files already", source),
            "`show files` lists them; `policy join` makes them one");
      }
      switch_to = (root / "policy").string();
      if (fs::exists(switch_to, ec)) {
        return MakeErr(req.id, "invalid_edit",
            std::format("{} exists already: a split writes the policy "
                        "directory there, and does not write over one",
                        switch_to),
            "move it away first");
      }
      auto [rc, out] =
          RunSubprocess({cfg_.fwl_path, "split", source, "--json"});
      const auto brace = out.find('{');
      const auto got = rc == 0 && brace != std::string::npos
                           ? json::parse(out.substr(brace), nullptr, false)
                           : json();
      if (!got.is_object()) {
        return MakeErr(req.id, "invalid_edit",
            "it cannot be split as it is: " +
                std::string(out.empty() ? "fwl split failed" : out),
            "`fwl split` says what to change first");
      }
      ::f::policy::PolicyFiles files;
      for (const auto& [name, text] : got.items()) {
        if (text.is_string()) files.push_back({name, text});
      }
      if (::f::policy::PolicyText(files) != SourceText()) {
        return MakeErr(req.id, "invalid_edit",
            "the files fwl split made are not the policy again; nothing "
            "was changed");
      }
      for (const auto& f : files) {
        writes[(fs::path(switch_to) / f.name).string()] = f.text;
      }
      removes.push_back(source);
    } else {
      if (!SourceIsDir()) {
        return MakeErr(req.id, "no_change",
            std::format("{} is one file already", source),
            "`policy split` makes it a policy directory");
      }
      switch_to = (root / "rules.fw").string();
      if (fs::exists(switch_to, ec)) {
        return MakeErr(req.id, "invalid_edit",
            std::format("{} exists already: a join writes the policy "
                        "there, and does not write over a file",
                        switch_to),
            "move it away first");
      }
      writes[switch_to] = SourceText();
      for (const auto& p : ListFwFiles(source)) removes.push_back(p);
    }
    json j = {{"action", split ? "policy split" : "policy join"},
              {"statement",
               split ? std::format("{} as {} files in {}", source,
                                   writes.size(), switch_to)
                     : std::format("{} as one file, {}", source,
                                   switch_to)},
              {"source", switch_to}};
    if (auto fail = InstallPolicyFiles(req, writes, removes, &j, switch_to)) {
      return *fail;
    }
    json names = json::array();
    for (const auto& [p, _] : writes) names.push_back(p);
    j["files"] = names;
    return MakeOk(req.id, j);
  }

  /// `policy file add <file>`, `policy file rename <from> <to>` and
  /// `policy file remove <file>`: a file of a policy directory made,
  /// renamed or taken away, with main.fw's import line in step, as one
  /// change with a confirm window (f/policy/files.h). A directory in
  /// the older form, with no import line, is put in the import form by
  /// the first.
  auto HandlePolicyFile(const proto::Request& req) -> proto::Response {
    namespace fs = std::filesystem;
    namespace pol = ::f::policy;
    const auto op = req.command.substr(std::string("policy_file_").size());
    const std::string verb = "policy file " + op;
    if (candidate_.active) {
      return MakeErr(req.id, "session_open",
          std::format("{} is a change of its own: end the configure "
                      "session first (`commit confirmed` or `rollback "
                      "candidate`)",
                      verb),
          "in the session, `new file`, `rename file` and `delete file` "
          "do the same in the candidate");
    }
    const size_t want = op == "rename" ? 2 : 1;
    if (req.args.size() != want) {
      return MakeErr(req.id, "missing_args",
          op == "rename" ? "Usage: policy file rename <from> <to>"
                         : std::format("Usage: {} <file>", verb),
          "a file is named by its path in the policy directory, as in "
          "`servers/web.fw`");
    }
    if (!SourceIsDir()) {
      return MakeErr(req.id, "no_change",
          std::format("{} is one file", SourcePath()),
          "`policy split` makes it a policy directory first");
    }
    auto before = pol::ReadPolicyDir(SourcePath());
    if (!before) return MakeErr(req.id, "invalid_edit", before.error());
    std::expected<pol::PolicyFiles, std::string> after;
    std::string statement;
    if (op == "add") {
      after = pol::AddFile(*before, req.args[0]);
      statement = std::format("{} made, and imported by {}", req.args[0],
                              pol::kMainFile);
    } else if (op == "rename") {
      after = pol::RenameFile(*before, req.args[0], req.args[1]);
      statement = std::format("{} named {}, and {}'s import line with it",
                              req.args[0], req.args[1], pol::kMainFile);
    } else {
      after = pol::RemoveFile(*before, req.args[0]);
      statement = std::format("{} taken away, and its import line",
                              req.args[0]);
    }
    if (!after) {
      return MakeErr(req.id, "invalid_edit", after.error(),
                     "`show files` lists the policy's files");
    }
    std::map<std::string, std::string> writes;
    std::vector<std::string> removes;
    for (const auto& name : pol::ChangedFiles(*before, *after)) {
      const auto path = (fs::path(SourcePath()) / name).string();
      if (const auto* text = pol::FileText(*after, name)) {
        writes[path] = *text;
      } else {
        removes.push_back(path);
      }
    }
    json j = {{"action", verb}, {"statement", statement}};
    if (auto fail = InstallPolicyFiles(req, writes, removes, &j)) {
      return *fail;
    }
    json names = json::array();
    for (const auto& [p, _] : writes) names.push_back(p);
    j["files"] = names;
    if (!removes.empty()) j["removed"] = removes;
    return MakeOk(req.id, j);
  }

  /// `move rule <zone> <from> <to>`: a statement to another place in
  /// its block, with the comment above it.
  auto HandleMoveRule(const proto::Request& req) -> proto::Response {
    if (req.args.size() != 3) {
      return MakeErr(req.id, "missing_args",
          "Usage: move rule <zone> <from> <to>",
          "the positions are the numbers `show policy <zone>` gives");
    }
    const auto& zone = req.args[0];
    const int from = std::atoi(req.args[1].c_str());
    const int to = std::atoi(req.args[2].c_str());
    if (from < 1 || to < 1) {
      return MakeErr(req.id, "bad_argument",
          std::format("'{}' to '{}' is not a move: both are positions, "
                      "from 1",
                      req.args[1], req.args[2]),
          std::format("`show policy {}` numbers the statements", zone));
    }
    auto file = FileForZone(zone);
    if (!file) return MakeErr(req.id, "no_such_zone", file.error());
    auto edit = MoveRuleTo(ReadFile(*file), zone, from, to);
    if (!edit) {
      return MakeErr(req.id, "invalid_edit", edit.error(),
          std::format("`show policy {}` numbers the statements", zone));
    }
    if (edit->summary.empty()) {
      return MakeErr(req.id, "no_change",
          std::format("statement {} is at position {} already. Nothing "
                      "was changed",
                      from, to));
    }
    return ApplyBuilderEdit(req, *file, *edit, zone,
                            std::format("move rule {} to {}", from, to));
  }

  /// `set table <name> ...`: declare a table, or change the one that
  /// is declared.
  auto HandleSetTable(const proto::Request& req) -> proto::Response {
    const std::string usage =
        "set table <name> kind <kind> max <entries> (ttl <seconds> | "
        "source <path> [writable on|off])";
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args", "Usage: " + usage);
    }
    const auto& name = req.args[0];
    const std::vector<std::string> words(req.args.begin() + 1,
                                         req.args.end());
    const auto declared = FileDeclaringTable(name);
    std::optional<TableDecl> existing;
    std::string file;
    if (declared) {
      file = *declared;
      for (const auto& t : ReadTables(ReadFile(file))) {
        if (t.name == name) existing = t;
      }
      if (existing && !existing->simple) {
        return MakeErr(req.id, "invalid_edit",
            std::format("table {} says more than this verb holds (an "
                        "alias, or attributes other than kind, max, "
                        "ttl, source and writable). Nothing was changed",
                        name),
            "`configure`, then `edit`: the declaration is at line " +
                std::to_string(existing->line));
      }
    } else {
      auto f = DeclFile();
      if (!f) return MakeErr(req.id, "invalid_edit", f.error());
      file = *f;
    }
    auto decl = ParseTableWords(name, words, existing);
    if (!decl) return MakeErr(req.id, "bad_argument", decl.error(), usage);
    const auto doc = ReadFile(file);
    auto edit = existing ? ReplaceTable(doc, name, *decl, {})
                         : AddTable(doc, *decl, {});
    if (!edit) return MakeErr(req.id, "invalid_edit", edit.error(), usage);
    if (edit->document == doc) {
      return MakeErr(req.id, "no_change",
          std::format("table {} already says that. Nothing was changed",
                      name));
    }
    return ApplyBuilderEdit(req, file, *edit, "",
                            existing ? "change table" : "declare table");
  }

  /// The policy file that declares upstream `name`, or nothing.
  auto FileDeclaringUpstream(const std::string& name)
      -> std::optional<std::string> {
    const std::regex decl("^\\s*upstream\\s+" + name + "[\\s{]");
    for (const auto& path : ListFwFiles(SourcePath())) {
      std::istringstream in(ReadFile(path));
      std::string line;
      while (std::getline(in, line)) {
        if (std::regex_search(line, decl)) return path;
      }
    }
    return std::nullopt;
  }

  /// `set upstream <name> address <a> port <p> [mode <m>]`: declare a
  /// proxy `proxy to` hands connections to (LAYER7_REDESIGN.md § 12),
  /// or change the one declared (a change that names no mode keeps the
  /// one declared).
  auto HandleSetUpstream(const proto::Request& req) -> proto::Response {
    const std::string usage =
        "set upstream <name> address <ip> port <port> "
        "[mode proxy_v2|transparent]";
    if ((req.args.size() != 5 && req.args.size() != 7) ||
        req.args[1] != "address" || req.args[3] != "port" ||
        (req.args.size() == 7 && req.args[5] != "mode")) {
      return MakeErr(req.id, "missing_args", "Usage: " + usage);
    }
    const std::string mode = req.args.size() == 7 ? req.args[6] : "";
    const auto& name = req.args[0];
    int port = 0;
    const auto& p = req.args[4];
    if (std::from_chars(p.data(), p.data() + p.size(), port).ec !=
        std::errc()) {
      return MakeErr(req.id, "bad_argument",
                     std::format("'{}' is not a port", p), usage);
    }
    auto file = FileDeclaringUpstream(name);
    if (!file) {
      auto f = DeclFile();
      if (!f) return MakeErr(req.id, "invalid_edit", f.error());
      file = *f;
    }
    const auto doc = ReadFile(*file);
    auto edit = SetUpstream(doc, name, req.args[2], port, mode);
    if (!edit) return MakeErr(req.id, "bad_argument", edit.error(), usage);
    if (edit->document == doc) {
      return MakeErr(req.id, "no_change",
          std::format("upstream {} already says that. Nothing was changed",
                      name));
    }
    return ApplyBuilderEdit(req, *file, *edit, "",
                            edit->summary.starts_with("declare")
                                ? "declare upstream"
                                : "change upstream");
  }

  /// `no upstream <name>`: delete a proxy's declaration.
  auto HandleNoUpstream(const proto::Request& req) -> proto::Response {
    if (req.args.size() != 1) {
      return MakeErr(req.id, "missing_args", "Usage: no upstream <name>");
    }
    const auto& name = req.args[0];
    const auto file = FileDeclaringUpstream(name);
    if (!file) {
      return MakeErr(req.id, "no_such_upstream",
          std::format("the policy declares no upstream {}", name),
          "`show policy` shows the policy's upstreams");
    }
    auto edit = RemoveUpstream(ReadFile(*file), name);
    if (!edit) {
      return MakeErr(req.id, "invalid_edit", edit.error(),
          "remove or change the rules that hand it connections first "
          "(`no rule <zone> <position>`)");
    }
    return ApplyBuilderEdit(req, *file, *edit, "", "delete upstream");
  }

  /// `no table <name>`: delete a table's declaration.
  auto HandleNoTable(const proto::Request& req) -> proto::Response {
    if (req.args.size() != 1) {
      return MakeErr(req.id, "missing_args", "Usage: no table <name>");
    }
    const auto& name = req.args[0];
    const auto file = FileDeclaringTable(name);
    if (!file) {
      return MakeErr(req.id, "no_such_table",
          std::format("the policy declares no table {}", name),
          "`show tables` lists the tables the running policy has");
    }
    auto edit = RemoveTable(ReadFile(*file), name);
    if (!edit) {
      return MakeErr(req.id, "invalid_edit", edit.error(),
          "remove or change the rules that name it first (`show "
          "policy`, `no rule <zone> <position>`)");
    }
    return ApplyBuilderEdit(req, *file, *edit, "", "delete table");
  }

  /// `ban <address> [<table>]` and `unban <address> [<table>]`: an
  /// entry into, or out of, a table of the running policy, now. Not a
  /// policy change: the policy that reads the table is what it was.
  auto HandleBan(const proto::Request& req, bool unban)
      -> proto::Response {
    const char* verb = unban ? "unban" : "ban";
    if (req.args.empty() || req.args.size() > 2) {
      return MakeErr(req.id, "missing_args",
          std::format("Usage: {} <address> [<table>]", verb));
    }
    if (auto err = RequireFd(req.id)) return *err;
    auto list = AskFd(fd_cmd::kTableList, "");
    if (!list.ok) return MakeErr(req.id, "fd_error", list.error);
    auto target = PickBanTable(
        list.body, req.args.size() > 1 ? req.args[1] : std::string(),
        unban);
    if (!target) {
      return MakeErr(req.id, "no_table", target.error().message,
                     target.error().hint);
    }
    const uint8_t op = !unban            ? fd_cmd::kTableAdd
                       : target->learned ? fd_cmd::kTableForget
                                         : fd_cmd::kTableDel;
    auto reply = AskFd(
        op, json{{"table", target->table},
                 {"entries", json::array({req.args[0]})}}
                .dump());
    if (!reply.ok) {
      return MakeErr(req.id, "refused",
          std::format("{} {} in table {}: {}", verb, req.args[0],
                      target->table, reply.error),
          std::format("`show table {}` lists what it holds",
                      target->table));
    }
    json body = reply.body;
    body["ban"] = verb;
    body["address"] = req.args[0];
    body["table"] = target->table;
    return MakeOk(req.id, body);
  }

  auto HandleNoRule(const proto::Request& req) -> proto::Response {
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
          "Usage: no rule <zone> <position> — `show policy <zone>` "
          "numbers them");
    }
    const auto& zone = req.args[0];
    const int index = std::atoi(req.args[1].c_str());
    auto file = FileForZone(zone);
    if (!file) return MakeErr(req.id, "no_such_zone", file.error());
    auto edited = policy::RemoveRule(ReadFile(*file), zone, index);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = PlacementJson(*edited);
    j["zone"] = zone;
    j["action"] = "remove rule";
    j["statement"] =
        edited->removed.empty() ? "" : edited->removed.front();
    // The last rule by name gone: `and not l7` would be refused.
    if (!edited->removed.empty() && ReadsName(edited->removed.front())) {
      auto [settled, note] = SettleNameShortcut(edited->document, zone);
      edited->document = std::move(settled);
      if (!note.empty()) j["note"] = note;
    }
    if (auto fail =
            InstallPolicyDocument(req, *file, edited->document, &j)) {
      return *fail;
    }
    return MakeOk(req.id, j);
  }

  /// The zone `address` lives in, according to the system config.
  ///
  /// Asked of the model rather than of the operator: a forward whose
  /// `redirect` names the wrong zone sends frames somewhere they are
  /// not inspected, and the model already knows which segment an
  /// address belongs to.
  auto ZoneHolding(const sc::SystemConfig& cfg,
                   const std::string& address)
      -> std::expected<std::string, std::string> {
    return einheit::adapters::fw::ZoneHolding(cfg, address);
  }

  auto HandleSetForward(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() < 4) {
      return MakeErr(req.id, "missing_args",
          "Usage: set forward <zone> tcp|udp <port> "
          "<ip>:<port> [from <cidr>] [hairpin [<public address>]]");
    }
    policy::ForwardSpec spec;
    const auto& zone = req.args[0];
    spec.proto = req.args[1];
    spec.port = std::atoi(req.args[2].c_str());
    const auto& target = req.args[3];
    auto colon = target.rfind(':');
    if (colon == std::string::npos) {
      return MakeErr(req.id, "bad_argument",
          std::format("'{}' is not <ip>:<port>", target));
    }
    spec.target_ip = target.substr(0, colon);
    spec.target_port = std::atoi(target.substr(colon + 1).c_str());
    bool hairpin = false;
    for (std::size_t i = 4; i < req.args.size(); ++i) {
      if (req.args[i] == "from" && i + 1 < req.args.size()) {
        spec.from = req.args[++i];
      } else if (req.args[i] == "hairpin") {
        hairpin = true;
        // The public address, when the box's own on the zone is not it.
        if (i + 1 < req.args.size() && req.args[i + 1] != "from") {
          spec.hairpin_public = req.args[++i];
        }
      } else {
        return MakeErr(req.id, "bad_argument",
            std::format("'{}' is not part of a forward", req.args[i]),
            "the extra terms are `from <cidr>` and `hairpin [<public "
            "address>]`");
      }
    }

    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;
    auto inside = ZoneHolding(cfg, spec.target_ip);
    if (!inside) {
      return MakeErr(req.id, "no_zone_for_target", inside.error());
    }
    spec.inside_zone = *inside;
    // Reached from the target's own segment by the public address, the
    // box's on the zone unless one was named; the server sees it as the
    // source too.
    if (hairpin) {
      auto pub = einheit::adapters::fw::HairpinPublic(cfg, zone,
                                                      spec.hairpin_public);
      if (!pub) {
        return MakeErr(req.id, "no_hairpin_address", pub.error(),
                       "set forward <zone> tcp|udp <port> <ip>:<port> "
                       "hairpin <public address>");
      }
      spec.hairpin_public = *pub;
    }

    auto file = FileForZone(zone);
    if (!file) return MakeErr(req.id, "no_such_zone", file.error());
    auto edited = policy::AddForward(ReadFile(*file), zone, spec);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = PlacementJson(*edited);
    j["zone"] = zone;
    j["action"] = "add forward";
    j["statement"] = std::format(
        "{}/{} -> {}:{} in {}", spec.proto, spec.port,
        spec.target_ip, spec.target_port, spec.inside_zone);
    j["inside_zone"] = spec.inside_zone;
    if (auto f =
            InstallPolicyDocument(req, *file, edited->document, &j)) {
      return *f;
    }
    return MakeOk(req.id, j);
  }

  auto HandleNoForward(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() < 3) {
      return MakeErr(req.id, "missing_args",
          "Usage: no forward <zone> tcp|udp <port>");
    }
    const auto& zone = req.args[0];
    const auto& proto_name = req.args[1];
    const int port = std::atoi(req.args[2].c_str());
    auto file = FileForZone(zone);
    if (!file) return MakeErr(req.id, "no_such_zone", file.error());
    auto edited = policy::RemoveForward(ReadFile(*file), zone,
                                        proto_name, port);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = PlacementJson(*edited);
    j["zone"] = zone;
    j["action"] = "remove forward";
    j["statement"] = std::format("{}/{}", proto_name, port);
    if (auto f =
            InstallPolicyDocument(req, *file, edited->document, &j)) {
      return *f;
    }
    return MakeOk(req.id, j);
  }

  // -- zones -----------------------------------------------------------
  //
  // A zone is a system fact — *these ports* — so it is declared in the
  // same document as the ports, and these verbs edit that document and
  // then take the ordinary apply path. They inherit validation, the
  // artifact regeneration and, when f-confd is up, the recorded
  // revision. Until they existed, firstboot was the only thing on a
  // box that ever wrote a zone.

  // -- the policy's side of a zone ---------------------------------
  //
  // A zone is in two documents: the system configuration says which
  // services it carries, the policy says which ports it filters and
  // what it records. `set zone <z>` and `set zone <z> off|ra` are the
  // first; `interfaces`, `drop-events` and `stats` are the second, and
  // go into the policy candidate like a rule does, by the functions
  // the console's Zones page uses (adapters/fw/policy_zones.h).

  /// The one policy file a new declaration goes into.
  auto DeclFile() -> std::expected<std::string, std::string> {
    const auto sources = ListFwFiles(SourcePath());
    if (sources.empty()) {
      return std::unexpected(
          std::format("no .fw source found at {}", SourcePath()));
    }
    if (sources.size() == 1) return sources.front();
    // A policy directory has one place for declarations.
    if (SourceIsPolicyDir()) {
      return (std::filesystem::path(SourcePath()) / ::f::policy::kMainFile)
          .string();
    }
    std::string list;
    for (const auto& p : sources) list += (list.empty() ? "" : ", ") + p;
    return std::unexpected(std::format(
        "the policy is several files ({}), and which of them a new "
        "declaration belongs in is not a decision this verb may make "
        "for you. `configure`, then `edit <file>`",
        list));
  }

  /// The policy file that declares `zone`, or nothing.
  auto FileDeclaringZone(const std::string& zone)
      -> std::optional<std::string> {
    for (const auto& path : ListFwFiles(SourcePath())) {
      for (const auto& z : ReadPolicyZones(ReadFile(path))) {
        if (z.name == zone) return path;
      }
    }
    return std::nullopt;
  }

  /// The policy file that declares table `name`, or nothing.
  auto FileDeclaringTable(const std::string& name)
      -> std::optional<std::string> {
    for (const auto& path : ListFwFiles(SourcePath())) {
      for (const auto& t : ReadTables(ReadFile(path))) {
        if (t.name == name) return path;
      }
    }
    return std::nullopt;
  }

  /// Put an edit the shared builder made through the pipeline.
  auto ApplyBuilderEdit(const proto::Request& req, const std::string& file,
                        const BuilderEdit& edit, const std::string& zone,
                        const std::string& action) -> proto::Response {
    json j = {{"action", action}, {"statement", edit.summary}};
    if (!zone.empty()) j["zone"] = zone;
    if (auto fail = InstallPolicyDocument(req, file, edit.document, &j)) {
      return *fail;
    }
    return MakeOk(req.id, j);
  }

  /// `set zone <z> interfaces|drop-events|stats ...` and `no zone <z>
  /// interfaces ...|policy`.
  auto HandlePolicyZone(const proto::Request& req, bool set)
      -> proto::Response {
    const auto& zone = req.args[0];
    const auto& what = req.args[1];
    const std::vector<std::string> rest(req.args.begin() + 2,
                                        req.args.end());
    const auto declared = FileDeclaringZone(zone);
    if (what == "interfaces") {
      auto ifaces = ExpandInterfaces(rest);
      if (!ifaces) {
        return MakeErr(req.id, "bad_argument",
            ifaces.error() == "which interfaces?"
                ? std::string("no interface was named")
                : ifaces.error(),
            std::format("{} zone {} interfaces eth1 eth2, or a range: "
                        "eth1-eth24",
                        set ? "set" : "no", zone));
      }
      if (!set) {
        if (!declared) {
          return MakeErr(req.id, "no_such_zone",
              std::format("the policy declares no zone {}", zone),
              "`show policy` lists the zones it has");
        }
        // Only ports that are in THIS zone: naming a zone and taking
        // a port out of another one would be a surprise.
        const auto doc = ReadFile(*declared);
        for (const auto& i : *ifaces) {
          const auto in = PolicyZoneOf(doc, i);
          if (in != zone) {
            return MakeErr(req.id, "invalid_edit",
                std::format("{} is not in zone {}{}. Nothing was "
                            "changed",
                            i, zone,
                            in.empty() ? std::string(": the policy "
                                                     "filters it nowhere")
                                       : ": it is in " + in),
                in.empty() ? std::string("`show policy` lists each "
                                         "zone's ports")
                           : std::format("no zone {} interfaces {}", in,
                                         i));
          }
        }
        auto edit = UnassignInterfaces(doc, *ifaces);
        if (!edit) return MakeErr(req.id, "invalid_edit", edit.error());
        return ApplyBuilderEdit(req, *declared, *edit, zone,
                                "take out of zone");
      }
      if (declared) {
        auto edit = AssignInterfaces(ReadFile(*declared), zone, *ifaces);
        if (!edit) return MakeErr(req.id, "invalid_edit", edit.error());
        if (edit->summary.empty() ||
            edit->document == ReadFile(*declared)) {
          return MakeErr(req.id, "no_change",
              std::format("zone {} already holds every port named. "
                          "Nothing was changed",
                          zone),
              "`show policy` lists each zone's ports");
        }
        return ApplyBuilderEdit(req, *declared, *edit, zone,
                                "put in zone");
      }
      // A declaration and a block: in a policy directory, main.fw and
      // a file of the zone's own.
      if (SourceIsDir()) {
        auto edit = AddPolicyZone(SourceText(), zone, *ifaces);
        if (!edit) return MakeErr(req.id, "invalid_edit", edit.error());
        return ApplyWholeEdit(req, *edit, zone, "new policy zone");
      }
      auto file = DeclFile();
      if (!file) return MakeErr(req.id, "invalid_edit", file.error());
      auto edit = AddPolicyZone(ReadFile(*file), zone, *ifaces);
      if (!edit) return MakeErr(req.id, "invalid_edit", edit.error());
      return ApplyBuilderEdit(req, *file, *edit, zone, "new policy zone");
    }
    if (what == "policy" && !set) {
      if (!rest.empty()) {
        return MakeErr(req.id, "bad_argument",
            std::format("unexpected '{}'", rest[0]),
            std::format("no zone {} policy", zone));
      }
      if (!declared) {
        return MakeErr(req.id, "no_such_zone",
            std::format("the policy declares no zone {}", zone),
            "`show policy` lists the zones it has");
      }
      if (SourceIsDir()) {
        auto edit = RemovePolicyZone(SourceText(), zone);
        if (!edit) return MakeErr(req.id, "invalid_edit", edit.error());
        return ApplyWholeEdit(req, *edit, zone, "delete policy zone");
      }
      auto edit = RemovePolicyZone(ReadFile(*declared), zone);
      if (!edit) return MakeErr(req.id, "invalid_edit", edit.error());
      return ApplyBuilderEdit(req, *declared, *edit, zone,
                              "delete policy zone");
    }
    // drop-events and stats.
    const std::string attr = what == "drop-events" ? "drop_events" : "stats";
    if (!set || rest.size() != 1 || (rest[0] != "on" && rest[0] != "off")) {
      return MakeErr(req.id, "bad_argument",
          std::format("`{}` is turned on or off", what),
          std::format("set zone {} {} on|off", zone, what));
    }
    if (!declared) {
      return MakeErr(req.id, "no_such_zone",
          std::format("the policy declares no zone {}", zone),
          std::format("`show policy` lists the zones it has; `set zone "
                      "{} interfaces <port>...` declares one",
                      zone));
    }
    const auto doc = ReadFile(*declared);
    auto edit = rest[0] == "on" ? ObserveZone(doc, zone, attr)
                                : UnobserveZone(doc, zone, attr);
    if (!edit) return MakeErr(req.id, "invalid_edit", edit.error());
    return ApplyBuilderEdit(req, *declared, *edit, zone,
                            std::format("{} {}", what, rest[0]));
  }

  /// Whether the second word of a zone verb names the policy's side.
  static auto IsPolicyZoneWord(const std::string& word) -> bool {
    return word == "interfaces" || word == "drop-events" ||
           word == "stats" || word == "policy";
  }

  auto HandleZoneSet(const proto::Request& req) -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: set zone <name> [off|ra], or set zone <name> "
          "interfaces <port>... | drop-events on|off | stats on|off");
    }
    if (req.args.size() > 1 && IsPolicyZoneWord(req.args[1])) {
      return HandlePolicyZone(req, true);
    }
    if (req.args.size() > 2) {
      return MakeErr(req.id, "bad_argument",
          std::format("unexpected '{}'", req.args[2]),
          "set zone <name> [off|ra], or set zone <name> interfaces "
          "<port>... | drop-events on|off | stats on|off");
    }
    const auto& zone = req.args[0];
    const std::string stance =
        req.args.size() > 1 ? req.args[1] : std::string();
    auto edited =
        sc::SetZone(SystemDocument(), zone, stance);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"zone", zone},
        {"action", stance.empty() ? "declare zone" : "set ipv6 stance"},
        {"value", stance.empty() ? "(no ipv6 stance — off)" : stance},
        {"config", SystemConfigPath()},
    };
    if (auto fail = InstallSystemDocument(req, *edited, &j)) {
      return *fail;
    }
    j["applied"] = true;
    j["persisted"] = true;
    // A zone with no interfaces attaches no program and carries no
    // service. Saying so here is what stops the operator concluding,
    // from a green reply, that the segment is now filtered.
    auto parsed = sc::ParseSystemConfigString(*edited);
    if (parsed && parsed->InterfacesInZone(zone).empty()) {
      j["note"] = std::format(
          "zone '{}' has no interfaces: nothing is attached to it and "
          "no service can bind to it yet — `set interface zone "
          "<port> {}`",
          zone, zone);
    }
    return MakeOk(req.id, j);
  }

  auto HandleZoneDelete(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
                     "Usage: no zone <name>, or no zone <name> "
                     "interfaces <port>... | policy");
    }
    if (req.args.size() > 1) {
      if (!IsPolicyZoneWord(req.args[1]) || req.args[1] == "drop-events" ||
          req.args[1] == "stats") {
        return MakeErr(req.id, "bad_argument",
            std::format("unexpected '{}'", req.args[1]),
            std::format("no zone {0} removes it from the system "
                        "configuration; no zone {0} interfaces <port>... "
                        "takes ports out of the policy's zone; no zone "
                        "{0} policy deletes the policy's zone and its "
                        "rules; set zone {0} drop-events off",
                        req.args[0]));
      }
      return HandlePolicyZone(req, false);
    }
    const auto& zone = req.args[0];
    auto edited = sc::ClearZone(SystemDocument(), zone);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"zone", zone},
        {"action", "remove zone"},
        {"config", SystemConfigPath()},
    };
    if (auto fail = InstallSystemDocument(req, *edited, &j)) {
      return *fail;
    }
    j["applied"] = true;
    j["persisted"] = true;
    // The policy is a separate document and this did not touch it.
    // A `.fw` still naming the zone is a compile error the operator
    // will otherwise meet at the next reload.
    j["note"] = std::format(
        "the firewall policy is not part of this change — a `.fw` "
        "block still naming zone '{}' will fail to compile",
        zone);
    return MakeOk(req.id, j);
  }

  auto HandleIfaceSetZone(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
          "Usage: set interface zone <interface> <zone>");
    }
    const auto& iface = req.args[0];
    const auto& zone = req.args[1];
    sc::InterfaceSeed seed;
    if (IfaceExists(iface)) {
      seed.mac = ReadSysfs(iface, "address");
    }
    auto edited = sc::SetInterfaceZone(
        SystemDocument(), iface, zone, seed);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"interface", iface},
        {"zone", zone},
        {"action", "set zone"},
        {"value", zone},
        {"config", SystemConfigPath()},
    };
    // A port the kernel does not have is a declaration, not a move.
    // The model is happy either way and the operator should not be
    // left to infer which of the two just happened.
    if (!IfaceExists(iface)) {
      j["warning"] = std::format(
          "no interface named '{}' is present on this box — the "
          "declaration stands, but nothing is in the zone until the "
          "port appears (`show system`)",
          iface);
    }
    if (auto fail = InstallSystemDocument(req, *edited, &j)) {
      return *fail;
    }
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto HandleIfaceDelZone(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: no interface zone <interface>");
    }
    const auto& iface = req.args[0];
    auto edited =
        sc::ClearInterfaceZone(SystemDocument(), iface);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"interface", iface},
        {"action", "remove from zone"},
        {"value", "(none)"},
        {"config", SystemConfigPath()},
    };
    if (auto fail = InstallSystemDocument(req, *edited, &j)) {
      return *fail;
    }
    j["applied"] = true;
    j["persisted"] = true;
    j["note"] =
        "a port in no zone carries no policy and no service; it is "
        "not the same as a port that is down";
    return MakeOk(req.id, j);
  }

  // -- services --------------------------------------------------------
  //
  // A service binds to a zone and names no interface, here as in the
  // model. There is no argument to get wrong, which is the whole
  // reason the rogue-DHCP case is unrepresentable rather than merely
  // discouraged.

  auto HandleDhcpSet(const proto::Request& req) -> proto::Response {
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
          "Usage: set dhcp <zone> <pool>[,<pool>...] [lease], a pool "
          "being <first>-<last> or a prefix");
    }
    const auto& zone = req.args[0];
    // Pools are separated by commas, with or without a space after
    // them: `a-b,c-d` and `a-b, c-d` are both two pools, and what
    // follows the last pool is the lease time. A lease has neither a
    // dash, a dot nor a slash; every pool has one of them.
    std::vector<std::string> ranges;
    std::string lease;
    for (std::size_t i = 1; i < req.args.size(); ++i) {
      const auto& arg = req.args[i];
      if (arg.find_first_of("-./") == std::string::npos &&
          !ranges.empty() && i + 1 == req.args.size()) {
        lease = arg;
        break;
      }
      std::size_t pos = 0;
      while (pos <= arg.size()) {
        auto comma = arg.find(',', pos);
        auto one = arg.substr(pos, comma == std::string::npos
                                       ? std::string::npos
                                       : comma - pos);
        pos = comma == std::string::npos ? arg.size() + 1 : comma + 1;
        if (one.empty()) continue;
        if (auto parsed = sc::ParseDhcpRange(one); !parsed) {
          return MakeErr(req.id, "bad_argument", parsed.error(),
              "e.g. 10.10.0.100-10.10.0.200 or 10.10.0.0/24");
        }
        ranges.push_back(one);
      }
    }
    auto edited =
        sc::SetDhcpRanges(SystemDocument(), zone, ranges, lease);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    std::string range;
    for (const auto& r : ranges) {
      if (!range.empty()) range += ", ";
      range += r;
    }
    json j = {
        {"zone", zone},
        {"action", "serve dhcp"},
        {"value", lease.empty() ? range
                                : std::format("{} lease {}", range,
                                              lease)},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  /// `set dhcp <what> <zone> [value ...]`: one key of a zone's DHCP
  /// server. No value puts its default back, and the answer says what
  /// that default is.
  auto HandleDhcpKeySet(const proto::Request& req, sc::DhcpKey key,
                        const char* what, const char* shape,
                        const char* action, const char* by_default)
      -> proto::Response {
    const bool needs_value = key == sc::DhcpKey::kStaticOnly;
    if (req.args.empty() || (needs_value && req.args.size() < 2)) {
      return MakeErr(req.id, "missing_args",
          std::format("Usage: set dhcp {} <zone> {}", what, shape));
    }
    const auto& zone = req.args[0];
    std::vector<std::string> values(req.args.begin() + 1,
                                    req.args.end());
    auto edited = sc::SetDhcpKey(SystemDocument(), zone, key, values);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    std::string list;
    for (const auto& v : values) {
      if (!list.empty()) list += ", ";
      list += v;
    }
    json j = {
        {"zone", zone},
        {"action", action},
        {"value", list.empty() ? std::string(by_default) : list},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    if (values.empty()) {
      j["note"] = std::format("nothing named: the default applies ({})",
                              by_default);
    } else if (key == sc::DhcpKey::kStaticOnly &&
               (values[0] == "on" || values[0] == "true")) {
      j["note"] = "a device with no reservation gets no answer from "
                  "this server; `set reservation` lists one";
    }
    return MakeOk(req.id, j);
  }

  auto HandleDhcpOptionSet(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() < 3) {
      return MakeErr(req.id, "missing_args",
          "Usage: set dhcp option <zone> <number> <value>",
          "e.g. set dhcp option lan 66 10.9.0.5");
    }
    const auto code = OptionNumber(req.args[1]);
    if (!code) {
      return MakeErr(req.id, "bad_argument",
          std::format("'{}' is not an option number (1 to 254)",
                      req.args[1]));
    }
    // Several words are one value: a boot file name has none, a list
    // of routes is written with commas and may be typed with spaces.
    std::string value;
    for (std::size_t i = 2; i < req.args.size(); ++i) {
      if (!value.empty() && value.back() != ',') value += ",";
      value += req.args[i];
    }
    auto edited = sc::SetDhcpOption(SystemDocument(), req.args[0],
                                    *code, value);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    const auto name = DhcpOptionName(*code);
    json j = {
        {"zone", req.args[0]},
        {"action", name.empty()
                       ? std::format("send dhcp option {}", *code)
                       : std::format("send dhcp option {} ({})", *code,
                                     name)},
        {"value", value},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto HandleDhcpOptionDelete(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
                     "Usage: no dhcp option <zone> <number>");
    }
    const auto code = OptionNumber(req.args[1]);
    if (!code) {
      return MakeErr(req.id, "bad_argument",
          std::format("'{}' is not an option number (1 to 254)",
                      req.args[1]));
    }
    auto edited =
        sc::ClearDhcpOption(SystemDocument(), req.args[0], *code);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"zone", req.args[0]},
        {"action", std::format("stop sending dhcp option {}", *code)},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  /// `66` as 66; anything that is not 1 to 254 in digits as nullopt.
  static auto OptionNumber(const std::string& text)
      -> std::optional<int> {
    if (text.empty() || text.size() > 3 ||
        text.find_first_not_of("0123456789") != std::string::npos) {
      return std::nullopt;
    }
    const int n = std::stoi(text);
    if (n < 1 || n > 254) return std::nullopt;
    return n;
  }

  /// `show dhcp [zone]`: every DHCP server with what it hands out,
  /// defaults applied, and how many devices hold a lease from it.
  auto HandleShowDhcp(const proto::Request& req) -> proto::Response {
    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;
    auto j = DhcpServersJson(cfg);
    const auto now = NowSeconds();
    auto opts = ViewOptions();
    // Looking at the configuration is not an observation of the
    // network: the device journal is `show leases`'s to write.
    opts.record = false;
    const auto report = lease::CollectDevices(cfg, opts, now);
    j["leases"] = lease::LeaseAvailabilityName(report.leases);
    json kept = json::array();
    for (auto& s : j["servers"]) {
      const auto zone = s.value("zone", std::string());
      if (!req.args.empty() && req.args[0] != zone) continue;
      std::size_t held = 0;
      for (const auto& d : report.devices) {
        if (d.active && d.zone == zone) ++held;
      }
      s["leases_held"] = held;
      kept.push_back(s);
    }
    if (!req.args.empty() && kept.empty()) {
      return MakeErr(req.id, "not_found",
          std::format("no DHCP server is bound to zone '{}'",
                      req.args[0]),
          "`show dhcp` lists the zones that have one");
    }
    j["servers"] = kept;
    return MakeOk(req.id, j);
  }

  auto HandleDhcpDelete(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
                     "Usage: no dhcp <zone>");
    }
    auto edited =
        sc::ClearDhcpServer(SystemDocument(),
                            req.args[0]);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"zone", req.args[0]},
        {"action", "stop serving dhcp"},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    j["note"] = "reservations on that zone went with it";
    return MakeOk(req.id, j);
  }

  auto HandleDnsSet(const proto::Request& req) -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: set dns <zone> [<upstream> ...]");
    }
    const auto& zone = req.args[0];
    std::vector<std::string> upstreams(req.args.begin() + 1,
                                       req.args.end());
    auto edited = sc::SetDnsForwarder(SystemDocument(),
                                      zone, upstreams);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    std::string list;
    for (const auto& u : upstreams) {
      if (!list.empty()) list += ", ";
      list += u;
    }
    json j = {
        {"zone", zone},
        {"action", "forward dns"},
        {"value", list.empty() ? "the system resolver" : list},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    if (upstreams.empty()) {
      // On a DHCP uplink that is whatever the upstream handed us,
      // which is a real answer and not the same as "none".
      j["note"] =
          "no upstream named: this forwarder inherits the system "
          "resolver, which on a DHCP uplink is whatever the upstream "
          "handed us";
    }
    return MakeOk(req.id, j);
  }

  auto HandleDhcpDnsSet(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: set dhcp dns <zone> [<server> ...]");
    }
    const auto& zone = req.args[0];
    std::vector<std::string> servers(req.args.begin() + 1,
                                     req.args.end());
    auto edited = sc::SetDhcpDnsServers(SystemDocument(),
                                        zone, servers);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    std::string list;
    for (const auto& srv : servers) {
      if (!list.empty()) list += ", ";
      list += srv;
    }
    json j = {
        {"zone", zone},
        {"action", "advertise resolvers over dhcp"},
        {"value", list.empty()
                      ? "this box, when it forwards DNS on the zone; "
                        "otherwise none"
                      : list},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    if (servers.empty()) {
      j["note"] = "no server named: clients are pointed at this "
                  "box's own address on the zone when it forwards DNS "
                  "there (`set dns`), and are handed no resolver when "
                  "it does not";
    }
    return MakeOk(req.id, j);
  }

  auto HandleHostnameSet(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
                     "Usage: set hostname <name>");
    }
    auto edited =
        sc::SetHostname(SystemDocument(), req.args[0]);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"hostname", req.args[0]},
        {"action", "name this box"},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    // The prompt, the logs and every ssh session already open still
    // carry the old name. Saying so beats an operator wondering
    // whether the change took.
    j["note"] = "sessions already open keep the old name in their "
                "prompt until they reconnect";
    return MakeOk(req.id, j);
  }

  // -- web UI accounts ------------------------------------------------
  //
  // The dashboard has no default login and serves nothing until one
  // of these exists. The file is the framework's format
  // (`ui/include/einheit/ui/auth/user_store.h`); einheit-f-ui
  // re-reads it within a second of a change, so none of these needs a
  // restart, and a reset password ends that user's open sessions.

  auto UiUsersError(const std::string& id,
                    const ui::Error<ui::auth::UserStoreError>& e,
                    bool writing) -> proto::Response {
    const bool denied = e.message.find("ermission denied") !=
                        std::string::npos;
    if (denied) {
      return MakeErr(id, "permission_denied", e.message,
                     writing ? "the account file is root's: run this as "
                               "root (sudo einheit-f ...)"
                             : "the account file is readable by root and "
                               "the UI's group only");
    }
    if (e.code == ui::auth::UserStoreError::Malformed) {
      return MakeErr(id, "ui_users_malformed", e.message,
                     "the UI refuses every login while this is so; fix "
                     "or remove the line, then retry");
    }
    return MakeErr(id, writing ? "write_failed" : "read_failed",
                   e.message);
  }

  auto LoadUiUsers(const std::string& id)
      -> std::expected<std::vector<ui::auth::UserRecord>, proto::Response> {
    auto users = ui::auth::LoadUsersFile(cfg_.ui_users_path);
    if (users) return std::move(*users);
    if (users.error().code == ui::auth::UserStoreError::NotFound) {
      return std::vector<ui::auth::UserRecord>{};
    }
    return std::unexpected(UiUsersError(id, users.error(), false));
  }

  auto SaveUiUsers(const std::string& id,
                   const std::vector<ui::auth::UserRecord>& users,
                   json* out) -> std::optional<proto::Response> {
    ui::auth::WriteOptions opts;
    if (::geteuid() == 0 && !cfg_.ui_users_group.empty()) {
      std::vector<char> buf(4096);
      struct group grp{};
      struct group* found = nullptr;
      if (::getgrnam_r(cfg_.ui_users_group.c_str(), &grp, buf.data(),
                       buf.size(), &found) == 0 &&
          found != nullptr) {
        opts.group = found->gr_gid;
      } else {
        (*out)["warning"] = std::format(
            "there is no group '{}', so einheit-f-ui cannot read {} "
            "until it is given to the group the UI runs as",
            cfg_.ui_users_group, cfg_.ui_users_path);
      }
    }
    if (auto w = ui::auth::WriteUsersFile(cfg_.ui_users_path, users, opts);
        !w) {
      return UiUsersError(id, w.error(), true);
    }
    return std::nullopt;
  }

  auto HandleUiUserSet(const proto::Request& req) -> proto::Response {
    // `set ui user <name> role <role>`, or without the word `role`.
    std::vector<std::string> a = req.args;
    if (a.size() == 3 && a[1] == "role") a.erase(a.begin() + 1);
    if (a.size() != 2) {
      return MakeErr(req.id, "missing_args",
                     "Usage: set ui user <name> role "
                     "<admin|operator|viewer>");
    }
    const auto& name = a[0];
    if (!ui::auth::ValidUserName(name)) {
      return MakeErr(req.id, "bad_argument",
                     std::format("'{}' is not a usable name", name),
                     "1-32 of a-z 0-9 _ . -, starting with a letter or _");
    }
    const auto role = ui::auth::ParseRoleName(a[1]);
    if (!role) {
      return MakeErr(req.id, "bad_argument",
                     std::format("'{}' is not a role", a[1]),
                     "admin, operator or viewer: the CLI's three roles");
    }
    // Read the file before asking for a password, so a file this
    // cannot write is reported before anyone types one.
    auto users = LoadUiUsers(req.id);
    if (!users) return users.error();

    auto pw = cfg_.read_password ? cfg_.read_password(name)
                                 : ReadNewPassword(name);
    if (!pw) {
      return MakeErr(req.id, "no_password", pw.error(),
                     "the password is asked for, never given as an "
                     "argument; pipe it on stdin from a script");
    }
    auto hash = ui::auth::HashPassword(*pw, cfg_.ui_hash_cost);
    ui::auth::Wipe(*pw);
    if (!hash) {
      return MakeErr(req.id, "bad_password", hash.error().message);
    }
    const bool existed = ui::auth::UpsertUser(
        *users, {.name = name, .role = *role, .hash = std::move(*hash)});

    json j = {
        {"user", name},
        {"role", std::string(ui::auth::RoleName(*role))},
        {"action", existed ? "reset" : "created"},
        {"file", cfg_.ui_users_path},
    };
    if (auto err = SaveUiUsers(req.id, *users, &j)) return *err;
    if (existed) {
      j["note"] = "sessions this account already had open end at their "
                  "next request";
    }
    return MakeOk(req.id, j);
  }

  auto HandleUiUserDelete(const proto::Request& req) -> proto::Response {
    if (req.args.size() != 1) {
      return MakeErr(req.id, "missing_args", "Usage: no ui user <name>");
    }
    auto users = LoadUiUsers(req.id);
    if (!users) return users.error();
    if (!ui::auth::RemoveUser(*users, req.args[0])) {
      return MakeErr(req.id, "not_found",
                     std::format("there is no UI account '{}'",
                                 req.args[0]),
                     "show ui users");
    }
    json j = {
        {"user", req.args[0]},
        {"action", "removed"},
        {"file", cfg_.ui_users_path},
    };
    if (auto err = SaveUiUsers(req.id, *users, &j)) return *err;
    j["note"] = users->empty()
                    ? "that was the last account: the UI now serves only "
                      "the page saying how to create one"
                    : "its open sessions end at their next request";
    return MakeOk(req.id, j);
  }

  /// `show setup-code`: what somebody at the box needs to set its
  /// console up from a browser: the one-time code f-confd made (only
  /// root can read the file), and the fingerprint of the certificate
  /// the console serves, to hold against what the browser shows.
  auto HandleShowSetupCode(const proto::Request& req) -> proto::Response {
    auto first_line = [](const std::string& path)
        -> std::optional<std::string> {
      std::ifstream in(path);
      std::string line;
      if (!in || !std::getline(in, line)) return std::nullopt;
      return line;
    };
    json j = {{"code_file", cfg_.ui_setup_code_path}};
    // Where a browser finds the console: the address it binds, by the
    // rule it binds by (adapters/fw/console_listen.h).
    const auto listen = fw::ChooseListen(
        SourceText(), 443,
        Features().Enabled(sc::Feature::kConsoleLan),
        fw::KernelAddressesOf);
    j["url"] = listen.zone.empty()
                   ? std::string("loopback only: ssh -L 8443:127.0.0.1:443")
                   : std::format("https://{}/", listen.address);
    AddLanClashNote(&j);
    j["ssh_host_keys"] = SshHostKeysJson();
    const auto dir = std::filesystem::path(cfg_.ui_tls_dir);
    j["fingerprint"] =
        first_line((dir / "console.fingerprint").string()).value_or("");
    j["certificate"] =
        first_line((dir / "console.origin").string()).value_or("");
    // f-confd makes the code as it starts, and this may be asked a
    // moment after: wait for it briefly rather than say there is none.
    std::optional<std::string> code;
    std::error_code ec;
    for (int i = 0; i < 50; ++i) {
      code = first_line(cfg_.ui_setup_code_path);
      if (code || std::filesystem::exists(cfg_.ui_users_path, ec)) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (code) {
      j["pending"] = true;
      j["code"] = *code;
      return MakeOk(req.id, j);
    }
    j["pending"] = false;
    if (::access(cfg_.ui_setup_code_path.c_str(), F_OK) == 0) {
      return MakeErr(req.id, "permission",
                     std::format("{} is root's to read",
                                 cfg_.ui_setup_code_path),
                     "sudo einheit-f show setup-code");
    }
    const auto users = ui::auth::LoadUsersFile(cfg_.ui_users_path);
    j["accounts"] = users ? users->size() : 0;
    return MakeOk(req.id, j);
  }

  // -- SSH ----------------------------------------------------------
  //
  // sshd's settings are `ssh:` in system.yaml, edited and applied with
  // a window like any other system edit; the keys are f-confd's, the
  // one writer of the key store (f/confd/ssh_verbs.h).

  /// The host keys, as `show ssh` and `show setup-code` list them.
  auto SshHostKeysJson() const -> json {
    auto out = json::array();
    for (const auto& h : ::f::ssh::ReadHostKeys(cfg_.ssh_dir)) {
      out.push_back({{"family", h.family},
                     {"type", h.type},
                     {"bits", h.bits},
                     {"fingerprint", h.fingerprint}});
    }
    return out;
  }

  /// f-confd's `ssh_keys` answer, or why there is none.
  auto AskSshKeys(const proto::Request& req, const std::string& who)
      -> std::expected<json, proto::Response> {
    auto resp = ConfdRequest(req, "ssh_keys",
                             who.empty() ? std::vector<std::string>{}
                                         : std::vector<std::string>{who});
    if (!resp) {
      return std::unexpected(MakeErr(req.id, "confd_error", resp.error(),
                                     "f-confd keeps the SSH keys; start "
                                     "it (systemctl start f-confd)"));
    }
    if (resp->status != proto::ResponseStatus::Ok) {
      return std::unexpected(MakeErr(
          req.id, resp->error ? resp->error->code : "refused",
          resp->error ? resp->error->message : std::string("refused"),
          resp->error ? resp->error->hint : std::string()));
    }
    const auto j =
        json::parse(resp->data.begin(), resp->data.end(), nullptr, false);
    if (!j.is_object()) {
      return std::unexpected(
          MakeErr(req.id, "confd_error", "f-confd answered no JSON"));
    }
    return j;
  }

  /// The zones of the policy, each with whether it admits TCP `port`.
  auto SshZonesJson(int port) const -> json {
    auto out = json::array();
    for (const auto& z : fw::ListenZones(SourceText(),
                                         static_cast<std::uint16_t>(port))) {
      out.push_back(
          {{"zone", z.name}, {"admits", z.admits}, {"uplink", z.uplink}});
    }
    return out;
  }

  auto HandleShowSsh(const proto::Request& req) -> proto::Response {
    const auto parsed =
        sc::ParseSystemConfigString(ReadFile(SystemConfigPath()));
    const auto ssh = parsed ? parsed->ssh : sc::SshService{};
    json j = {{"managed", ssh.stated},
              {"enabled", ssh.enabled},
              {"port", ssh.port},
              {"root_login", ssh.root_login == "off"
                                 ? "off"
                                 : "keys only (prohibit-password)"},
              {"host_keys", SshHostKeysJson()},
              {"zones", SshZonesJson(ssh.stated ? ssh.port : 22)}};
    const auto obs =
        sc::ReadOnlySystemdOps(cfg_.systemctl_path).observe(sc::kSshUnit);
    j["service"] = obs.unreachable ? std::string("unknown")
                                   : obs.active_state;
    std::string password =
        ssh.password ? (*ssh.password ? "on" : "off") : "default";
    if (req.role == "admin" || req.role == "operator") {
      if (auto keys = AskSshKeys(req, ""); keys) {
        j["accounts"] = keys->value("accounts", json::array());
        if (!ssh.password) {
          password = keys->value("password_effective", false)
                         ? "on (the default while nobody has a key)"
                         : "off (the default once anybody has a key)";
        }
        if (req.role == "admin") {
          j["root_keys"] = keys->value("root", json::array()).size();
          j["root_file_keys"] = keys->value("root_file_keys", 0);
          j["root_file"] = keys->value("root_file", std::string());
        }
      }
    }
    j["password"] = password;
    if (!Features().Enabled(sc::Feature::kSsh)) {
      j["note"] = Features().WhyOff(sc::Feature::kSsh);
    }
    return MakeOk(req.id, j);
  }

  /// `set ssh <setting> <value>` and `no ssh [password]`.
  auto HandleSshSet(const proto::Request& req) -> proto::Response {
    std::expected<std::string, std::string> edited;
    std::string what;
    if (req.command == "ssh_delete") {
      if (req.args.empty()) {
        edited = sc::ClearSsh(SystemDocument());
        what = "f no longer manages sshd";
      } else if (req.args.size() == 1 && req.args[0] == "password") {
        edited = sc::SetSshSetting(SystemDocument(), "password", "");
        what = "passwords back to the default";
      } else {
        return MakeErr(req.id, "bad_argument",
                       "Usage: no ssh [password]");
      }
    } else {
      if (req.args.size() != 2) {
        return MakeErr(req.id, "missing_args",
                       "Usage: set ssh enabled|port|password|root-login "
                       "<value>");
      }
      auto key = req.args[0];
      std::replace(key.begin(), key.end(), '-', '_');
      edited = sc::SetSshSetting(SystemDocument(), key, req.args[1]);
      what = std::format("ssh {} {}", req.args[0], req.args[1]);
    }
    if (!edited) return MakeErr(req.id, "invalid_edit", edited.error());
    // Never a port nobody can reach: the policy is what admits it,
    // and this changes only sshd.
    const auto parsed = sc::ParseSystemConfigString(*edited);
    if (parsed && parsed->ssh.stated && parsed->ssh.enabled) {
      const auto zones = SshZonesJson(parsed->ssh.port);
      const bool admitted = std::any_of(
          zones.begin(), zones.end(),
          [](const json& z) { return z.value("admits", false); });
      if (!admitted) {
        return MakeErr(
            req.id, "not_admitted",
            std::format("the policy admits TCP {} on no zone, so SSH would "
                        "be reachable from nowhere",
                        parsed->ssh.port),
            std::format("admit it first, where it should be reachable: "
                        "`set rule <zone> allow tcp {}`",
                        parsed->ssh.port));
      }
    }
    json j = {{"action", what}, {"config", SystemConfigPath()}};
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    if (parsed) {
      j["managed"] = parsed->ssh.stated;
      j["enabled"] = parsed->ssh.enabled;
      j["port"] = parsed->ssh.port;
      j["zones"] = SshZonesJson(parsed->ssh.port);
    }
    j["note"] = what;
    return MakeOk(req.id, j);
  }

  /// `show ssh keys`, `add ssh key`, `no ssh key`: f-confd's.
  auto HandleSshKeys(const proto::Request& req) -> proto::Response {
    if (auto denied = ConfdDenied(req.id)) return *denied;
    if (req.command == "show_ssh_keys") {
      auto keys = AskSshKeys(req, req.args.empty() ? "" : req.args[0]);
      if (!keys) return keys.error();
      return MakeOk(req.id, *keys);
    }
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
                     req.command == "ssh_key_add"
                         ? "Usage: add ssh key <user> <key>|-"
                         : "Usage: no ssh key <user> <fingerprint>");
    }
    std::string text;
    if (req.command == "ssh_key_add" && req.args.size() == 2 &&
        req.args[1] == "-") {
      // Lines from stdin: `einheit-f add ssh key ana - < ana.pub`.
      std::string line;
      while (std::getline(std::cin, line)) text += line + "\n";
    } else {
      for (std::size_t i = 1; i < req.args.size(); ++i) {
        text += (i > 1 ? " " : "") + req.args[i];
      }
    }
    // A private key is said to be one here, and goes nowhere.
    if (req.command == "ssh_key_add" && ::f::ssh::LooksPrivate(text)) {
      return MakeErr(req.id, "private_key",
                     "This is a private key: paste the public key instead, "
                     "the line in the .pub file. A private key is never "
                     "kept",
                     "it was not sent to f-confd");
    }
    auto resp = ConfdRequest(req, req.command, {req.args[0], text}, {},
                             std::chrono::seconds(70));
    if (!resp) {
      return MakeErr(req.id, "confd_error", resp.error(),
                     "f-confd keeps the SSH keys; start it (systemctl "
                     "start f-confd)");
    }
    if (resp->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, resp->error ? resp->error->code : "refused",
                     resp->error ? resp->error->message
                                 : std::string("refused"),
                     resp->error ? resp->error->hint : std::string());
    }
    const auto j =
        json::parse(resp->data.begin(), resp->data.end(), nullptr, false);
    return MakeOk(req.id, j.is_object() ? j : json::object());
  }

  /// `restart service <name>`: f-confd clears the unit's failure,
  /// restarts it and reads it back (f/confd/service_verb.h). Only f's
  /// own services; f-confd refuses anything else, and refuses a viewer.
  auto HandleServiceRestart(const proto::Request& req) -> proto::Response {
    if (auto denied = ConfdDenied(req.id)) return *denied;
    auto resp = ConfdRequest(req, "service_restart", req.args, {},
                             std::chrono::seconds(30));
    if (!resp) {
      return MakeErr(req.id, "confd_error", resp.error(),
                     "f-confd restarts services; start it (systemctl "
                     "start f-confd)");
    }
    resp->id = req.id;
    return *resp;
  }

  /// `show update` and `update <verb>`: f-confd runs f-update
  /// (f/confd/update_verb.h). A check and a download are followed
  /// until they end, so the answer is what they found; an apply is
  /// not, because it restarts f-confd and this connection with it.
  auto HandleUpdate(const proto::Request& req) -> proto::Response {
    std::vector<std::string> args;
    std::unordered_map<std::string, std::string> flags;
    const std::string verb = req.command == "show_update"
                                 ? std::string("status")
                                 : req.command.substr(7);
    args.push_back(verb);
    for (std::size_t i = 0; i < req.args.size(); ++i) {
      const auto& a = req.args[i];
      if (verb == "apply" && a == "window" && i + 1 < req.args.size()) {
        flags["window"] = req.args[++i];
      } else if (args.size() < 2) {
        args.push_back(a);
      } else {
        return MakeErr(req.id, "bad_args",
                       std::format("`update {}` does not take '{}'", verb,
                                   a));
      }
    }
    if (auto denied = ConfdDenied(req.id)) return *denied;
    auto ask = [&](const std::vector<std::string>& what,
                   std::unordered_map<std::string, std::string> f)
        -> std::expected<proto::Response, std::string> {
      return ConfdRequest(req, "update", what, {}, std::chrono::seconds(70),
                          std::move(f));
    };
    auto resp = ask(args, flags);
    if (!resp) {
      return MakeErr(req.id, "confd_error", resp.error(),
                     "f-confd runs the box's update; start it "
                     "(systemctl start f-confd)");
    }
    if (resp->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "refused",
                     resp->error ? resp->error->message
                                 : std::string("refused"),
                     resp->error ? resp->error->hint : std::string());
    }
    if (verb != "check" && verb != "download" && verb != "channel") {
      resp->id = req.id;
      return *resp;
    }
    // Follow it: ask for the status until it is no longer busy.
    const auto end =
        std::chrono::steady_clock::now() + std::chrono::minutes(10);
    while (std::chrono::steady_clock::now() < end) {
      std::this_thread::sleep_for(std::chrono::seconds(1));
      auto st = ask({"status"}, {});
      if (!st || st->status != proto::ResponseStatus::Ok) continue;
      const auto j = json::parse(st->data.begin(), st->data.end(),
                                 nullptr, false);
      if (j.is_discarded() || j.value("busy", false)) continue;
      const auto& last = j["last"];
      if (last.is_object() &&
          (last.value("outcome", std::string()) == "failed" ||
           last.value("outcome", std::string()) == "refused")) {
        return MakeErr(req.id, "update_failed",
                       std::format("{} {}: {}",
                                   last.value("verb", std::string()),
                                   last.value("outcome", std::string()),
                                   last.value("message", std::string())),
                       "journalctl -u f-update");
      }
      st->id = req.id;
      return *st;
    }
    return MakeErr(req.id, "timeout",
                   std::format("`update {}` has not ended after ten "
                               "minutes",
                               verb),
                   "show update; journalctl -u f-update");
  }

  /// `show backups`, `backup now`, `set backup schedule|keep`, `no
  /// backup`: f-confd runs f-backup (f/confd/backup_verb.h).
  auto HandleBackup(const proto::Request& req) -> proto::Response {
    std::vector<std::string> args;
    std::unordered_map<std::string, std::string> flags;
    const auto& c = req.command;
    auto pairs = [&](std::initializer_list<const char*> words,
                     std::size_t from) -> std::optional<proto::Response> {
      for (std::size_t i = from; i < req.args.size(); ++i) {
        bool known = false;
        for (const auto* w : words) {
          if (req.args[i] == w && i + 1 < req.args.size()) {
            flags[std::string(w) == "on" ? "day" : w] = req.args[++i];
            known = true;
            break;
          }
        }
        if (!known) {
          return MakeErr(req.id, "bad_args",
                         std::format("'{}' is not understood here",
                                     req.args[i]));
        }
      }
      return std::nullopt;
    };
    if (c == "show_backups") {
      args = {"status"};
    } else if (c == "backup_now") {
      args = {"now"};
    } else if (c == "backup_delete") {
      if (req.args.size() != 1) {
        return MakeErr(req.id, "missing_args", "Usage: no backup <id>");
      }
      args = {"delete", req.args[0]};
    } else if (c == "backup_schedule_set") {
      if (req.args.empty()) {
        return MakeErr(req.id, "missing_args",
                       "Usage: set backup schedule off | daily at <HH:MM> "
                       "| weekly on <day> at <HH:MM> | change");
      }
      args = {"schedule", req.args[0]};
      if (auto bad = pairs({"at", "on"}, 1)) return *bad;
    } else {
      args = {"keep"};
      if (auto bad = pairs({"last", "days"}, 0)) return *bad;
      if (flags.empty()) {
        return MakeErr(req.id, "missing_args",
                       "Usage: set backup keep [last <n>] [days <n>]");
      }
    }
    if (auto denied = ConfdDenied(req.id)) return *denied;
    auto resp = ConfdRequest(req, "backup", args, {},
                             std::chrono::seconds(130), std::move(flags));
    if (!resp) {
      return MakeErr(req.id, "confd_error", resp.error(),
                     "f-confd keeps the box's backups; start it "
                     "(systemctl start f-confd)");
    }
    if (resp->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "refused",
                     resp->error ? resp->error->message
                                 : std::string("refused"),
                     resp->error ? resp->error->hint : std::string());
    }
    resp->id = req.id;
    return *resp;
  }

  /// `restore backup <id> [force]`: a backup the box keeps, checked
  /// against this box's ports as `load config` checks a file, and put
  /// into this session's candidate: the system configuration as the
  /// staged system edit, the policy as the candidate policy file (with
  /// its snapshot, so `rollback candidate` takes it back). Nothing is
  /// applied.
  auto HandleRestoreBackup(const proto::Request& req) -> proto::Response {
    if (req.args.empty() || req.args.size() > 2 ||
        (req.args.size() == 2 && req.args[1] != "force")) {
      return MakeErr(req.id, "missing_args",
                     "Usage: restore backup <id> [force]");
    }
    if (!candidate_.active) {
      return MakeErr(req.id, "no_session",
                     "a restore is staged in the candidate: enter "
                     "`configure` first",
                     "configure; restore backup <id>; show diff; commit");
    }
    const bool force = req.args.size() == 2;
    if (auto denied = ConfdDenied(req.id)) return *denied;
    auto got = ConfdRequest(req, "backup", {"get", req.args[0]}, {},
                            std::chrono::seconds(60));
    if (!got) return MakeErr(req.id, "confd_error", got.error());
    if (got->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "refused",
                     got->error ? got->error->message
                                : std::string("refused"));
    }
    const auto j = json::parse(got->data.begin(), got->data.end(), nullptr,
                               false);
    if (!j.is_object() || !j.contains("document") ||
        !j["document"].is_string()) {
      return MakeErr(req.id, "bad_backup", "f-confd's answer holds no "
                                           "backup");
    }
    return StageDocument(req, j["document"].get<std::string>(),
                         "backup " + req.args[0], force);
  }

  /// A configuration document (a backup, or a version of the history)
  /// checked against this box's ports and staged into this session's
  /// candidate. Nothing is applied.
  auto StageDocument(const proto::Request& req, const std::string& text,
                     const std::string& label, bool force)
      -> proto::Response {
    auto plan = sc::PlanLoad(text, sc::ObservePorts());
    if (!plan) return MakeErr(req.id, "bad_backup", plan.error());
    json ifaces = json::array();
    for (const auto& p : plan->interfaces) {
      ifaces.push_back({{"interface", p.interface},
                        {"identity", p.identity},
                        {"presence", sc::PortPresenceName(p.presence)},
                        {"detail", p.detail}});
    }
    json out = {
        {"file", label},
        {"from_hostname", plan->backup.source_hostname},
        {"from_version", plan->backup.source_version},
        {"taken_at", plan->backup.taken_at},
        {"has_policy", !plan->backup.rules_fw.empty()},
        {"interfaces", ifaces},
        {"missing_pins", plan->missing_pins},
        {"hardware_checked", plan->hardware_checked},
        {"diagnostics", DiagsToJson(plan->diagnostics)},
        {"clean", plan->Clean()},
        {"staged", false},
        {"notes", json::array()},
    };
    if (!plan->Clean() && !force) return MakeOk(req.id, out);
    // The system configuration, as this session's staged system edit.
    if (plan->backup.system_yaml == SystemDocument()) {
      out["notes"].push_back("the system configuration is the one the "
                             "candidate has already");
    } else {
      if (!candidate_.system) {
        candidate_.system_base = ReadFile(SystemConfigPath());
      }
      candidate_.system = plan->backup.system_yaml;
      candidate_.system_edits.push_back("restore " + label);
    }
    // The policy, as the candidate's policy files: the one file, or a
    // policy directory's files (WritePolicyBack, as `load config`),
    // each with its snapshot so `rollback candidate` takes it back.
    if (plan->backup.rules_fw.empty()) {
      out["notes"].push_back("the backup carries no policy");
    } else if (plan->backup.rules_fw == SourceText()) {
      out["notes"].push_back("the policy is the one the candidate has "
                             "already");
    } else {
      namespace fs = std::filesystem;
      std::vector<std::string> touched;
      if (SourceIsDir()) {
        if (auto now = ::f::policy::ReadPolicyDir(SourcePath())) {
          for (const auto& f : *now) {
            touched.push_back((fs::path(SourcePath()) / f.name).string());
          }
        }
        for (const auto& [name, text] : plan->backup.policy_files) {
          touched.push_back((fs::path(SourcePath()) / name).string());
        }
      } else {
        touched.push_back(SourcePath());
      }
      for (const auto& path : touched) {
        if (candidate_.snapshots.contains(path)) continue;
        if (fs::exists(path)) {
          candidate_.snapshots[path] = ReadFile(path);
        } else {
          candidate_.snapshots[path] = "";
          candidate_.created.insert(path);
        }
      }
      if (auto why = WritePolicyBack(plan->backup); !why.empty()) {
        return MakeErr(req.id, "write_failed", why);
      }
      candidate_.edits.push_back("restore " + label);
    }
    out["staged"] = true;
    out["forced"] = force && !plan->Clean();
    return MakeOk(req.id, out);
  }

  /// `show history [<commit>]`, `set history remote <url> [branch <b>]`,
  /// `no history remote`, `history push`: f-confd runs f-history
  /// (f/confd/history_verb.h).
  auto HandleHistory(const proto::Request& req) -> proto::Response {
    std::vector<std::string> args;
    std::unordered_map<std::string, std::string> flags;
    const auto& c = req.command;
    if (c == "show_history") {
      args = req.args.empty() ? std::vector<std::string>{"log", "30"}
                              : std::vector<std::string>{"show",
                                                         req.args[0]};
    } else if (c == "history_remote_set") {
      if (req.args.empty()) {
        return MakeErr(req.id, "missing_args",
                       "Usage: set history remote <url> [branch <name>]");
      }
      args = {"remote", req.args[0]};
      if (req.args.size() == 3 && req.args[1] == "branch") {
        flags["branch"] = req.args[2];
      } else if (req.args.size() != 1) {
        return MakeErr(req.id, "bad_args",
                       "Usage: set history remote <url> [branch <name>]");
      }
    } else if (c == "history_remote_delete") {
      args = {"remote-clear"};
    } else {
      args = {"push"};
    }
    if (auto denied = ConfdDenied(req.id)) return *denied;
    auto resp = ConfdRequest(req, "history", args, {},
                             std::chrono::seconds(70), std::move(flags));
    if (!resp) {
      return MakeErr(req.id, "confd_error", resp.error(),
                     "f-confd keeps the configuration's history; start it "
                     "(systemctl start f-confd)");
    }
    if (resp->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "refused",
                     resp->error ? resp->error->message
                                 : std::string("refused"));
    }
    if (c == "show_history" && req.args.empty()) {
      // The log, with where it is pushed.
      auto st = ConfdRequest(req, "history", {"status"}, {},
                             std::chrono::seconds(30));
      auto j = json::parse(resp->data.begin(), resp->data.end(), nullptr,
                           false);
      if (st && st->status == proto::ResponseStatus::Ok && j.is_object()) {
        j["status"] = json::parse(st->data.begin(), st->data.end(),
                                  nullptr, false);
        const auto body = j.dump();
        resp->data.assign(body.begin(), body.end());
      }
    }
    resp->id = req.id;
    return *resp;
  }

  /// `restore history <commit> [force]`: a version of the configuration
  /// staged into this session's candidate, as `restore backup` does.
  auto HandleRestoreHistory(const proto::Request& req) -> proto::Response {
    if (req.args.empty() || req.args.size() > 2 ||
        (req.args.size() == 2 && req.args[1] != "force")) {
      return MakeErr(req.id, "missing_args",
                     "Usage: restore history <commit> [force]");
    }
    if (!candidate_.active) {
      return MakeErr(req.id, "no_session",
                     "a restore is staged in the candidate: enter "
                     "`configure` first",
                     "configure; restore history <commit>; show diff");
    }
    if (auto denied = ConfdDenied(req.id)) return *denied;
    auto got = ConfdRequest(req, "history", {"get", req.args[0]}, {},
                            std::chrono::seconds(60));
    if (!got) return MakeErr(req.id, "confd_error", got.error());
    if (got->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "refused",
                     got->error ? got->error->message
                                : std::string("refused"));
    }
    const auto j = json::parse(got->data.begin(), got->data.end(), nullptr,
                               false);
    if (!j.is_object() || j.value("system_yaml", "").empty()) {
      return MakeErr(req.id, "bad_commit",
                     "that commit holds no system configuration");
    }
    sc::Backup b;
    b.format = 1;
    b.system_yaml = j.value("system_yaml", std::string());
    b.rules_fw = j.value("rules_fw", std::string());
    // A policy directory's commit is its files, assembled for the text.
    if (const auto it = j.find("policy_files");
        it != j.end() && it->is_array() && !it->empty()) {
      ::f::policy::PolicyFiles files;
      for (const auto& f : *it) {
        files.push_back({f.value("name", std::string()),
                         f.value("text", std::string())});
        b.policy_files.emplace_back(files.back().name, files.back().text);
      }
      b.rules_fw = ::f::policy::PolicyText(files);
    }
    b.fd_yaml = j.value("fd_yaml", std::string());
    b.taken_at = Rfc3339(j.value("at_s", std::int64_t{0}));
    b.source_hostname = "commit " + req.args[0].substr(0, 10);
    return StageDocument(req, sc::RenderBackup(b),
                         "history " + req.args[0].substr(0, 10),
                         req.args.size() == 2);
  }

  /// `set ui certificate <certificate file> <key file>`: read the two
  /// files here and hand f-confd their text. f-confd checks that they
  /// belong together and writes them; the console is started again by
  /// its unit's own restart when it is running.
  auto HandleUiCertificateSet(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() != 2) {
      return MakeErr(req.id, "missing_args",
                     "Usage: set ui certificate <certificate.pem> "
                     "<key.pem>");
    }
    std::array<std::string, 2> text;
    for (std::size_t i = 0; i < 2; ++i) {
      std::error_code ec;
      const auto size = std::filesystem::file_size(req.args[i], ec);
      if (ec) {
        return MakeErr(req.id, "not_found",
                       std::format("{} cannot be read", req.args[i]));
      }
      if (size > 64 * 1024) {
        return MakeErr(req.id, "too_large",
                       std::format("{} is {} bytes; a certificate chain "
                                   "or a key is at most 65536",
                                   req.args[i], size));
      }
      std::ifstream in(req.args[i], std::ios::binary);
      std::ostringstream all;
      all << in.rdbuf();
      text[i] = all.str();
    }
    if (auto denied = ConfdDenied(req.id)) return *denied;
    auto resp = ConfdRequest(req, "ui_tls_install", {text[0], text[1]});
    if (!resp) {
      return MakeErr(req.id, "confd_error", resp.error(),
                     "f-confd keeps the console's certificate; start it "
                     "(systemctl start f-confd)");
    }
    if (resp->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "refused",
                     resp->error ? resp->error->message
                                 : std::string("refused"),
                     resp->error ? resp->error->hint : std::string());
    }
    const std::string body(resp->data.begin(), resp->data.end());
    json j = {{"action", "installed"}};
    std::istringstream lines(body);
    for (std::string line; std::getline(lines, line);) {
      const auto eq = line.find('=');
      if (eq != std::string::npos) {
        j[line.substr(0, eq)] = line.substr(eq + 1);
      }
    }
    // The console reads its certificate once: start it again if it
    // runs. Not an error when it does not, or on a box with no
    // systemd.
    bool restarted = false;
    if (const pid_t pid = ::fork(); pid == 0) {
      const int null = ::open("/dev/null", O_RDWR);
      if (null >= 0) {
        ::dup2(null, STDOUT_FILENO);
        ::dup2(null, STDERR_FILENO);
      }
      ::execlp(cfg_.systemctl_path.c_str(), cfg_.systemctl_path.c_str(),
               "try-restart", "einheit-f-ui.service",
               static_cast<char*>(nullptr));
      ::_exit(127);
    } else if (pid > 0) {
      int status = 0;
      restarted = ::waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
                  WEXITSTATUS(status) == 0;
    }
    j["restarted"] = restarted;
    return MakeOk(req.id, j);
  }

  auto HandleShowUiUsers(const proto::Request& req) -> proto::Response {
    auto users = LoadUiUsers(req.id);
    if (!users) return users.error();
    json list = json::array();
    for (const auto& u : *users) {
      list.push_back({{"user", u.name},
                      {"role", std::string(ui::auth::RoleName(u.role))}});
    }
    return MakeOk(req.id, {{"users", list}, {"file", cfg_.ui_users_path}});
  }

  auto HandleHostnameClear(const proto::Request& req)
      -> proto::Response {
    auto edited = sc::ClearHostname(SystemDocument());
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"action", "stop managing the hostname"},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    // Unmanaging is not renaming. The box keeps the name it has; the
    // configuration simply stops having an opinion about it.
    j["note"] = "the box keeps the name it has now; this stops the "
                "configuration governing it";
    return MakeOk(req.id, j);
  }

  auto HandleTimezoneClear(const proto::Request& req)
      -> proto::Response {
    auto edited = sc::ClearTimezone(SystemDocument());
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"action", "stop managing the timezone"},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    j["note"] = "the box keeps the zone it has now; this stops the "
                "configuration governing it";
    return MakeOk(req.id, j);
  }

  auto HandleTimezoneSet(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
                     "Usage: set timezone <IANA zone>");
    }
    const auto& tz = req.args[0];
    // Existence is checked here rather than in the validator, which
    // is pure and may be running on a different machine from the one
    // that will apply the document. A zone the box does not have is
    // the commonest way to get this wrong and the cheapest to catch.
    if (tz != "UTC") {
      const std::string path = "/usr/share/zoneinfo/" + tz;
      std::error_code ec;
      if (!std::filesystem::is_regular_file(path, ec) || ec) {
        return MakeErr(req.id, "unknown_timezone",
            std::format("this box has no zone '{}'", tz),
            "`timedatectl list-timezones` shows the ones it has");
      }
    }
    auto edited =
        sc::SetTimezone(SystemDocument(), tz);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"timezone", tz},
        {"action", "set the timezone"},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    // Log lines already written keep the offset they were written
    // with. Saying so beats an operator comparing two timestamps that
    // are both correct and an hour apart.
    j["note"] = "timestamps already written keep the offset they "
                "were written with";
    return MakeOk(req.id, j);
  }

  auto HandleLogRemoteSet(const proto::Request& req)
      -> proto::Response {
    // `set log remote <host> [port <n>] [protocol udp|tcp|tls]
    //  [format legacy|rfc5424|json] [streams <a,b>] [ca <pem file>]
    //  [name <server name>] [rate <lines a second>]`
    constexpr const char* kUsage =
        "set log remote <host> [port <n>] [protocol udp|tcp|tls] "
        "[format legacy|rfc5424|json] [streams all|system,drops,...] "
        "[ca <pem file>] [name <server name>] [rate <n>]";
    sc::LogTarget t;
    std::string ca_file;
    auto number = [&](const std::string& v, int* out) {
      if (v.empty() || v.size() > 6 ||
          v.find_first_not_of("0123456789") != std::string::npos) {
        return false;
      }
      *out = std::stoi(v);
      return true;
    };
    for (std::size_t i = 0; i < req.args.size(); ++i) {
      const auto& a = req.args[i];
      const bool has = i + 1 < req.args.size();
      if (i == 0) {
        t.host = a;
      } else if (a == "port" && has) {
        if (!number(req.args[++i], &t.port)) {
          return MakeErr(req.id, "bad_argument",
              std::format("port '{}' is not a number", req.args[i]));
        }
      } else if (a == "protocol" && has) {
        t.protocol = req.args[++i];
      } else if (a == "format" && has) {
        t.format = req.args[++i];
      } else if (a == "streams" && has) {
        const auto& list = req.args[++i];
        for (std::size_t at = 0; at <= list.size();) {
          auto end = list.find(',', at);
          if (end == std::string::npos) end = list.size();
          if (end > at) t.streams.push_back(list.substr(at, end - at));
          at = end + 1;
        }
      } else if (a == "ca" && has) {
        ca_file = req.args[++i];
      } else if (a == "name" && has) {
        t.server_name = req.args[++i];
      } else if (a == "rate" && has) {
        if (!number(req.args[++i], &t.rate)) {
          return MakeErr(req.id, "bad_argument",
              std::format("rate '{}' is not a number", req.args[i]));
        }
      } else {
        return MakeErr(req.id, "bad_argument",
                       std::format("unexpected '{}'", a), kUsage);
      }
    }
    if (t.host.empty()) {
      return MakeErr(req.id, "missing_args",
                     std::string("Usage: ") + kUsage);
    }
    // The CA travels as text to f-confd, which checks it is one
    // certificate and keeps it where the drop-in names it.
    if (!ca_file.empty()) {
      const auto pem = ReadFile(ca_file);
      if (pem.empty()) {
        return MakeErr(req.id, "bad_argument",
                       std::format("{} cannot be read", ca_file));
      }
      if (auto denied = ConfdDenied(req.id)) return *denied;
      auto resp = ConfdRequest(req, "log_ca", {t.host, pem});
      if (!resp) return MakeErr(req.id, "confd_error", resp.error());
      if (resp->status != proto::ResponseStatus::Ok) {
        return MakeErr(req.id, "refused",
                       resp->error ? resp->error->message : "refused");
      }
      const std::string kv(resp->data.begin(), resp->data.end());
      const auto at = kv.find("path=");
      if (at == std::string::npos) {
        return MakeErr(req.id, "confd_error", "f-confd said no path");
      }
      t.ca = kv.substr(at + 5, kv.find('\n', at) - at - 5);
    } else if (t.protocol == "tls") {
      // Keep the CA a collector already has.
      if (auto live = sc::ParseSystemConfigString(SystemDocument())) {
        for (const auto& old : live->log_targets) {
          if (old.host == t.host) t.ca = old.ca;
        }
      }
    }
    auto edited = sc::SetLogRemote(SystemDocument(), t);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"host", t.host},
        {"port", t.port},
        {"protocol", t.protocol},
        {"format", t.format},
        {"streams", t.streams},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto HandleLogRemoteDelete(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
                     "Usage: no log remote <host>");
    }
    auto edited =
        sc::ClearLogRemote(SystemDocument(), req.args[0]);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {{"host", req.args[0]},
              {"removed", true},
              {"config", SystemConfigPath()}};
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  /// `set log retention journal <MiB> days <n> files <MiB> keep <n>
  /// history <MiB> snapshots <n>`, as many pairs as wanted; `default`
  /// as a value goes back to the default.
  auto HandleLogRetentionSet(const proto::Request& req)
      -> proto::Response {
    constexpr const char* kUsage =
        "set log retention journal <MiB> days <n> files <MiB> keep <n> "
        "history <MiB> snapshots <n>";
    auto parsed = sc::ParseSystemConfigString(SystemDocument());
    auto r = parsed ? parsed->retention : sc::LogRetention{};
    const std::pair<const char*, int*> keys[] = {
        {"journal", &r.journal_mb}, {"days", &r.journal_days},
        {"files", &r.file_mb},      {"keep", &r.keep},
        {"history", &r.history_mb}, {"snapshots", &r.snapshots}};
    if (req.args.empty() || req.args.size() % 2 != 0) {
      return MakeErr(req.id, "missing_args",
                     std::string("Usage: ") + kUsage);
    }
    for (std::size_t i = 0; i + 1 < req.args.size(); i += 2) {
      const auto& k = req.args[i];
      const auto& v = req.args[i + 1];
      int* out = nullptr;
      for (const auto& [name, field] : keys) {
        if (k == name) out = field;
      }
      if (out == nullptr) {
        return MakeErr(req.id, "bad_argument",
                       std::format("unknown limit '{}'", k), kUsage);
      }
      if (v == "default") {
        *out = 0;
      } else if (v.empty() || v.size() > 6 ||
                 v.find_first_not_of("0123456789") != std::string::npos) {
        return MakeErr(req.id, "bad_argument",
                       std::format("'{}' is not a number", v), kUsage);
      } else {
        *out = std::stoi(v);
      }
    }
    r.stated = true;
    auto edited = sc::SetLogRetention(SystemDocument(), r);
    if (!edited) return MakeErr(req.id, "invalid_edit", edited.error());
    const auto l = sc::ResolveRetention(r);
    json j = {{"retention",
               {{"journal_mb", l.journal_mb},
                {"journal_days", l.journal_days},
                {"file_mb", l.file_mb},
                {"keep", l.keep},
                {"history_mb", l.history_mb},
                {"snapshots", l.snapshots}}},
              {"config", SystemConfigPath()}};
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  /// The `metrics:` of the system configuration as it is on disk.
  auto LiveMetrics() -> sc::MetricsConfig {
    auto parsed = sc::ParseSystemConfigString(SystemDocument());
    return parsed ? parsed->metrics : sc::MetricsConfig{};
  }

  /// `set metrics enabled on|off | port <n> | bind <a>|management |
  /// tls on|off | auth on|off`, as many pairs as wanted.
  auto HandleMetricsSet(const proto::Request& req) -> proto::Response {
    auto m = LiveMetrics();
    if (auto ok = fw::ApplyMetricsWords(req.args, &m); !ok) {
      return MakeErr(req.id, "bad_argument", ok.error(),
                     "set metrics enabled on port 9890 tls on auth on");
    }
    auto edited = sc::SetMetrics(SystemDocument(), m);
    if (!edited) return MakeErr(req.id, "invalid_edit", edited.error());
    json j = {{"metrics", MetricsJson(m)}, {"config", SystemConfigPath()}};
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto MetricsJson(const sc::MetricsConfig& m) -> json {
    const auto listen = fw::ChooseListen(
        SourceText(), static_cast<std::uint16_t>(m.port),
        Features().Enabled(sc::Feature::kMetrics), fw::KernelAddressesOf);
    return fw::MetricsView(m, Features().Enabled(sc::Feature::kMetrics),
                           listen.zone.empty() ? std::string()
                                               : listen.address,
                           listen.zone, listen.why);
  }

  /// `show metrics`: the settings, where it listens and why, the URL,
  /// and the scrape configuration a Prometheus needs.
  auto HandleShowMetrics(const proto::Request& req) -> proto::Response {
    json j = MetricsJson(LiveMetrics());
    return MakeOk(req.id, j);
  }

  /// `set metrics password <user>` (asked for, never an argument) and
  /// `no metrics password`. Hashed here; f-confd is given the hash.
  auto HandleMetricsPassword(const proto::Request& req)
      -> proto::Response {
    std::vector<std::string> args;
    std::string user;
    if (req.command == "metrics_password_set") {
      if (req.args.size() != 1) {
        return MakeErr(req.id, "missing_args",
                       "Usage: set metrics password <user>");
      }
      user = req.args[0];
      auto pw = cfg_.read_password ? cfg_.read_password(user)
                                   : ReadNewPassword(user);
      if (!pw) {
        return MakeErr(req.id, "no_password", pw.error(),
                       "the password is asked for, never given as an "
                       "argument; pipe it on stdin from a script");
      }
      auto hash = fw::HashMetricsPassword(*pw);
      ui::auth::Wipe(*pw);
      if (!hash) return MakeErr(req.id, "bad_password", hash.error());
      args = {user, *hash};
    }
    if (auto denied = ConfdDenied(req.id)) return *denied;
    auto resp = ConfdRequest(req, "metrics_password", args);
    if (!resp) {
      return MakeErr(req.id, "confd_error", resp.error(),
                     "f-confd writes the metrics account; start it "
                     "(systemctl start f-confd)");
    }
    if (resp->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "refused",
                     resp->error ? resp->error->message
                                 : std::string("refused"));
    }
    return MakeOk(req.id, {{"user", user},
                           {"cleared", user.empty()},
                           {"auth", LiveMetrics().auth}});
  }

  auto HandleVlanSet(const proto::Request& req) -> proto::Response {
    // `set vlan <name> parent <iface> id <vid>`.
    std::string name, parent, id;
    for (std::size_t i = 0; i < req.args.size(); ++i) {
      const auto& a = req.args[i];
      if (i == 0) {
        name = a;
      } else if (a == "parent" && i + 1 < req.args.size()) {
        parent = req.args[++i];
      } else if (a == "id" && i + 1 < req.args.size()) {
        id = req.args[++i];
      } else {
        return MakeErr(req.id, "bad_argument",
            std::format("unexpected '{}'", a),
            "set vlan <name> parent <interface> id <1-4094>");
      }
    }
    if (name.empty() || parent.empty() || id.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: set vlan <name> parent <interface> id <1-4094>");
    }
    if (id.find_first_not_of("0123456789") != std::string::npos) {
      return MakeErr(req.id, "bad_argument",
          std::format("vlan id '{}' is not a number", id));
    }
    auto edited = sc::SetVlan(SystemDocument(), name,
                              parent, std::stoi(id));
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"interface", name},
        {"parent", parent},
        {"vlan", std::stoi(id)},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  /// `no vlan <name>`: remove an 802.1Q subinterface.
  auto HandleVlanDelete(const proto::Request& req) -> proto::Response {
    if (req.args.size() != 1) {
      return MakeErr(req.id, "missing_args", "Usage: no vlan <name>",
                     "`show system` lists the interfaces and which are "
                     "VLANs");
    }
    const auto& name = req.args[0];
    auto edited = sc::ClearVlan(SystemDocument(), name);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error(),
                     "`show system` lists the interfaces and which are "
                     "VLANs");
    }
    json j = {
        {"interface", name},
        {"action", "remove vlan"},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  /// `set gateway <interface> <address>`: the port's default route.
  auto HandleIfaceSetGateway(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() != 2) {
      return MakeErr(req.id, "missing_args",
                     "Usage: set gateway <interface> <address>",
                     "`show routes` lists the gateway and the routes");
    }
    const auto& iface = req.args[0];
    const auto& gateway = req.args[1];
    auto edited =
        sc::SetInterfaceGateway(SystemDocument(), iface, gateway);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error(),
                     "`show system` lists each interface's address");
    }
    json j = {
        {"interface", iface},
        {"action", "set gateway"},
        {"value", gateway},
        {"config", SystemConfigPath()},
    };
    if (auto fail = InstallSystemDocument(req, *edited, &j)) {
      return *fail;
    }
    // Without f-confd the unit is written and networkd not reloaded
    // (the reply's note says so). Unlike `set address` this does not
    // go on to change the kernel itself: replacing a default route
    // by hand, with nothing to put the old one back, is how the
    // session that typed it is lost.
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  /// `no gateway <interface>`.
  auto HandleIfaceDelGateway(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() != 1) {
      return MakeErr(req.id, "missing_args",
                     "Usage: no gateway <interface>",
                     "`show routes` lists the gateway and the routes");
    }
    const auto& iface = req.args[0];
    std::string was;
    if (auto before = sc::ParseSystemConfigString(SystemDocument())) {
      for (const auto& i : before->interfaces) {
        if (i.name == iface) was = i.gateway;
      }
    }
    auto edited = sc::ClearInterfaceGateway(SystemDocument(), iface);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error(),
                     "`show routes` lists the gateway and the routes");
    }
    json j = {
        {"interface", iface},
        {"action", "remove gateway"},
        {"value", was},
        {"config", SystemConfigPath()},
    };
    if (auto fail = InstallSystemDocument(req, *edited, &j)) {
      return *fail;
    }
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto HandleRouteSet(const proto::Request& req) -> proto::Response {
    // `set route <dest> via <gw> [interface <if>] [metric <n>]`.
    // The keywords are consumed here rather than declared as
    // positionals so the command reads the way an operator says it.
    std::string dest, via, iface;
    int metric = 0;
    for (std::size_t i = 0; i < req.args.size(); ++i) {
      const auto& a = req.args[i];
      if (i == 0) {
        dest = a;
        continue;
      }
      auto need = [&](const char* what) -> bool {
        return i + 1 < req.args.size() &&
               (void(what), true);
      };
      if (a == "via" && need("via")) {
        via = req.args[++i];
      } else if (a == "interface" && need("interface")) {
        iface = req.args[++i];
      } else if (a == "metric" && need("metric")) {
        const auto& m = req.args[++i];
        if (m.empty() ||
            m.find_first_not_of("0123456789") != std::string::npos) {
          return MakeErr(req.id, "bad_argument",
              std::format("metric '{}' is not a number", m));
        }
        metric = std::stoi(m);
      } else {
        return MakeErr(req.id, "bad_argument",
            std::format("unexpected '{}'", a),
            "set route <prefix> via <address> "
            "[interface <name>] [metric <n>]");
      }
    }
    if (dest.empty() || via.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: set route <prefix> via <address> "
          "[interface <name>] [metric <n>]");
    }
    auto edited = sc::SetRoute(SystemDocument(), dest,
                               via, iface, metric);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"destination", dest},
        // `next_hop`, not `via`: InstallSystemDocument below sets
        // j["via"] = "direct" to say how the change was applied, and
        // a route's next hop written under the same key came back
        // rendered as "via direct".
        {"next_hop", via},
        {"interface", iface},
        {"metric", metric},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto HandleRouteDelete(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
                     "Usage: no route <prefix>");
    }
    auto edited =
        sc::ClearRoute(SystemDocument(), req.args[0]);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"destination", req.args[0]},
        {"removed", true},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto HandleShowRoutes(const proto::Request& req)
      -> proto::Response {
    auto parsed = sc::ParseSystemConfigFile(SystemConfigPath());
    if (!parsed) {
      // The file is unreadable, which is a different answer from
      // "no routes" and must not render as an empty table.
      return MakeErr(req.id, "bad_config",
                     "the system configuration could not be read",
                     "`check system` reports what is wrong with it");
    }
    json rows = json::array();
    for (const auto& r : parsed->routes) {
      // Resolve the interface rather than reporting "(derived)".
      // Which port a route leaves by is the question `show routes`
      // is asked, and answering "the box works it out" is not an
      // answer -- it is the same derivation, done where the data is.
      std::string via_if = r.interface;
      bool derived = false;
      if (via_if.empty()) {
        if (auto hop = sc::ParseIpv4(r.via)) {
          for (const auto& i : parsed->interfaces) {
            if (i.mode != sc::AddressMode::kStatic) continue;
            auto pfx = sc::ParseCidr4(i.address);
            if (pfx && pfx->Contains(*hop)) {
              via_if = i.name;
              derived = true;
              break;
            }
          }
        }
      }
      rows.push_back({{"to", r.to},
                      {"via", r.via},
                      {"interface", via_if},
                      {"derived", derived},
                      {"metric", r.metric}});
    }
    // The per-interface default gateways are routes too, and an
    // operator asking "where does traffic go" wants them in the same
    // answer. Reporting only the `routes:` block would show an empty
    // table on a box that routes perfectly well.
    json gws = json::array();
    for (const auto& i : parsed->interfaces) {
      if (i.gateway.empty()) continue;
      gws.push_back({{"interface", i.name}, {"via", i.gateway}});
    }
    json j = {{"routes", rows},
              {"gateways", gws},
              {"config", SystemConfigPath()}};
    return MakeOk(req.id, j);
  }

  auto HandleNtpSet(const proto::Request& req) -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: set ntp <zone> [serve] [<upstream> ...]");
    }
    const auto& zone = req.args[0];
    // Serving is opt-in, the same way DHCP is: a time server that
    // appeared because someone named an upstream would be answering
    // a zone nobody pointed it at. So it is a word that has to be
    // typed, `set ntp <zone> serve [<upstream> ...]`, and a `set ntp`
    // without it says the box does not serve.
    bool serve = false;
    std::vector<std::string> upstreams;
    for (std::size_t i = 1; i < req.args.size(); ++i) {
      if (req.args[i] == "serve") {
        serve = true;
      } else {
        upstreams.push_back(req.args[i]);
      }
    }
    auto edited = sc::SetNtp(SystemDocument(), zone,
                             upstreams, serve);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    std::string list;
    for (const auto& u : upstreams) {
      if (!list.empty()) list += ", ";
      list += u;
    }
    json j = {
        {"zone", zone},
        {"action", serve ? "learn the time, and serve it to the zone"
                         : "learn the time"},
        {"value", list.empty() ? "nowhere" : list},
        {"serve", serve},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    if (upstreams.empty()) {
      // Not the same as "the default pool". A box with no upstream
      // has a clock that drifts, and `show time` says so rather than
      // reporting a time that merely looks plausible.
      j["note"] =
          "no upstream named: this box learns the time from nowhere. "
          "`show time` will report it as untrusted";
    }
    return MakeOk(req.id, j);
  }

  auto HandleNtpDelete(const proto::Request& req) -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args", "Usage: no ntp <zone>");
    }
    auto edited =
        sc::ClearNtp(SystemDocument(), req.args[0]);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"zone", req.args[0]},
        {"action", "stop serving and learning time"},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  /// `set dns host <name> <address>`: a name the box answers itself.
  auto HandleDnsHostSet(const proto::Request& req) -> proto::Response {
    if (req.args.size() != 2) {
      return MakeErr(req.id, "missing_args",
                     "Usage: set dns host <name> <address>");
    }
    const auto before = SystemDocument();
    auto edited = sc::SetDnsHost(before, req.args[0], req.args[1]);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"host", req.args[0]},
        {"action", "answer the name here"},
        {"value", req.args[1]},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    if (const auto cfg = sc::ParseSystemConfigString(*edited);
        cfg && cfg->dns.empty()) {
      j["note"] =
          "no zone forwards DNS yet, so nothing answers with this "
          "name: `set dns <zone>` does";
    }
    return MakeOk(req.id, j);
  }

  /// `no dns host <name>`.
  auto HandleDnsHostDelete(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() != 1) {
      return MakeErr(req.id, "missing_args",
                     "Usage: no dns host <name>");
    }
    auto edited = sc::ClearDnsHost(SystemDocument(), req.args[0]);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"host", req.args[0]},
        {"action", "stop answering the name here"},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto HandleDnsDelete(const proto::Request& req) -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
                     "Usage: no dns <zone>");
    }
    auto edited = sc::ClearDnsForwarder(SystemDocument(),
                                        req.args[0]);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"zone", req.args[0]},
        {"action", "stop forwarding dns"},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto HandleIfaceDelAddress(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: no address <interface> [addr/prefix]");
    }
    const auto& iface = req.args[0];
    const std::string cidr = req.args.size() > 1 ? req.args[1] : "";
    const auto before = SystemDocument();
    // Exactly the address named, of either family, or the only one
    // there is. This used to delete the IPv4 `address:` line whatever
    // was named, and could not reach `address6:` at all.
    auto edited = sc::RemoveInterfaceAddress(before, iface, cidr);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    // What was removed, for the reply and for the live link: with no
    // cidr given it is whichever line the edit took out.
    std::string removed = cidr;
    if (removed.empty()) {
      if (auto was = sc::ParseSystemConfigString(before)) {
        if (const auto* i = was->FindInterface(iface)) {
          removed = !i->address.empty() ? i->address : i->address6;
        }
      }
    }

    json j = {
        {"interface", iface},
        {"action", "remove address"},
        {"value", removed},
        {"config", SystemConfigPath()},
        {"live", false},
    };
    if (auto fail = InstallSystemDocument(req, *edited, &j)) {
      return *fail;
    }
    if (j.value("via", "") == "direct" && !removed.empty()) {
      auto [rc, out] = RunSubprocess(
          {"ip", "addr", "del", removed, "dev", iface});
      j["live"] = rc == 0 ||
                  out.find("Cannot assign") != std::string::npos;
      if (!j["live"].get<bool>() && !out.empty()) {
        j["warning"] = out;
      }
    }
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto HandleIfaceSetMtu(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
          "Usage: set mtu <interface> <bytes>");
    }
    const auto& iface = req.args[0];
    const auto& mtu = req.args[1];
    if (!IfaceExists(iface)) {
      return MakeErr(req.id, "no_such_interface",
          std::format("interface {} not found", iface));
    }
    auto [rc, out] = RunSubprocess(
        {"ip", "link", "set", "dev", iface, "mtu", mtu});
    // MTU is not (yet) part of the system configuration, and the
    // generated networkd unit belongs to the model — so this changes
    // the live link and says plainly that it will not survive a
    // reboot, rather than writing a rival copy of the model's file.
    json j = {
        {"interface", iface}, {"action", "set mtu"},
        {"value", mtu}, {"applied", rc == 0},
        {"persisted", false},
        {"warning", "applied to the live link only — the system "
                    "configuration has no MTU setting, so this does "
                    "not survive a reboot"},
    };
    if (rc != 0 && !out.empty()) j["warning"] = out;
    return MakeOk(req.id, j);
  }

  auto HandleIfaceSetState(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
          "Usage: set link <interface> <up|down>");
    }
    const auto& iface = req.args[0];
    const auto& state = req.args[1];
    if (state != "up" && state != "down") {
      return MakeErr(req.id, "invalid_state",
          "state must be 'up' or 'down'");
    }
    if (!IfaceExists(iface)) {
      return MakeErr(req.id, "no_such_interface",
          std::format("interface {} not found", iface));
    }
    auto [rc, out] = RunSubprocess(
        {"ip", "link", "set", "dev", iface, state});
    json j = {
        {"interface", iface}, {"action", "set link"},
        {"value", state}, {"applied", rc == 0},
        {"persisted", false},
        {"warning", "admin state is applied but not "
                    "persisted across reboot"},
    };
    if (rc != 0 && !out.empty()) j["warning"] = out;
    return MakeOk(req.id, j);
  }

  /// The editor this box's configuration names, staged in this
  /// session or applied, or empty.
  auto ConfiguredEditor() -> std::string {
    auto parsed = sc::ParseSystemConfigString(SystemDocument());
    return parsed ? parsed->editor : std::string();
  }

  /// Where an editor's program is on this box (`editor_root` is a
  /// test's).
  auto EditorPath(const sc::EditorSpec& e) const -> std::string {
    return cfg_.editor_root + std::string(e.path);
  }

  auto EditorInstalled(const sc::EditorSpec& e) const -> bool {
    return ::access(EditorPath(e).c_str(), X_OK) == 0;
  }

  /// The installed editors' names, for a message.
  auto InstalledEditors() const -> std::string {
    std::string out;
    for (const auto& e : sc::Editors()) {
      if (!EditorInstalled(e)) continue;
      if (!out.empty()) out += ", ";
      out += e.name;
    }
    return out;
  }

  /// `set editor <name>`: the system configuration's `editor:`, staged
  /// in a session or applied with a confirm window like any other
  /// system edit.
  auto HandleSetEditor(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
                     "Usage: set editor <name>",
                     std::format("one of {}; `show editor` says which "
                                 "are installed",
                                 sc::EditorNames()));
    }
    const auto& name = req.args[0];
    const auto* spec = sc::FindEditor(name);
    if (!spec) {
      return MakeErr(req.id, "no_such_editor",
          std::format("'{}' is not an editor this box runs", name),
          std::format("one of {}: the editor is a name from that list, "
                      "never a command",
                      sc::EditorNames()));
    }
    // Configuring an editor nobody can start moves the failure to the
    // next `edit`. The package is named, since it is the fix.
    if (!EditorInstalled(*spec)) {
      const auto have = InstalledEditors();
      return MakeErr(req.id, "editor_not_installed",
          std::format("{} is not installed on this box ({} is missing)",
                      name, EditorPath(*spec)),
          std::format("`apt install {}` installs it{}", spec->package,
                      have.empty() ? std::string()
                                   : "; installed here: " + have));
    }
    auto edited = sc::SetEditor(SystemDocument(), name);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"action", "set the editor"},
        {"value", name},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  /// `no editor`.
  auto HandleEditorClear(const proto::Request& req) -> proto::Response {
    auto edited = sc::ClearEditor(SystemDocument());
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"action", "configure no editor"},
        {"config", SystemConfigPath()},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  /// `show editor`.
  auto HandleShowEditor(const proto::Request& req) -> proto::Response {
    const auto chosen = ConfiguredEditor();
    json list = json::array();
    json j = {{"editor", chosen}, {"config", SystemConfigPath()}};
    for (const auto& e : sc::Editors()) {
      const bool here = EditorInstalled(e);
      list.push_back({{"name", std::string(e.name)},
                      {"path", EditorPath(e)},
                      {"package", std::string(e.package)},
                      {"installed", here}});
      if (e.name == chosen) {
        j["installed"] = here;
        j["path"] = EditorPath(e);
        j["package"] = std::string(e.package);
      }
    }
    j["editors"] = list;
    return MakeOk(req.id, j);
  }

  /// The journal of f's units, as the console reads it: f-confd's
  /// `journal` verb with `flags` (f/confd/journal_verb.h).
  ///
  /// When f-confd is not there to ask (stopped, or a box from before
  /// the verb), the same verb is run here: the same argument vector
  /// from the same checked flags, journalctl's output read by the same
  /// parser. That reads the journal as this process, which root and
  /// the systemd-journal group may; the answer says so in `note`.
  auto AskJournal(const proto::Request& from, const JournalFlags& flags)
      -> std::expected<json, std::string> {
    if (ConfdAvailable()) {
      auto resp = ConfdRequest(from, ::f::confd::kJournalVerb, {}, {},
                               std::chrono::seconds(20), flags);
      if (resp && resp->status == proto::ResponseStatus::Ok) {
        auto j = json::parse(resp->data.begin(), resp->data.end(),
                             nullptr, false);
        if (!j.is_object()) {
          return std::unexpected("f-confd's answer is not the journal");
        }
        return j;
      }
      if (!resp) return std::unexpected(resp.error());
      const auto code = resp->error ? resp->error->code : std::string();
      if (code != "unknown") {
        return std::unexpected(resp->error ? resp->error->message
                                           : std::string("refused"));
      }
    }
    proto::Request local;
    local.id = from.id;
    for (const auto& [k, v] : flags) local.flags[k] = v;
    const auto q = ::f::confd::ParseJournalQuery(local);
    if (!q) return std::unexpected(q.error());
    const auto [rc, out] =
        RunSubprocess(::f::confd::JournalArgv(*q, cfg_.journalctl));
    // journalctl exits 1 when nothing after a cursor matched.
    if (rc != 0 && rc != 1) {
      return std::unexpected(std::format(
          "f-confd is not answering, and journalctl, asked here "
          "instead, answered with status {}",
          rc));
    }
    auto j = ::f::confd::ParseJournalOutput(out);
    std::string note =
        "f-confd is not answering; this is the journal as this user "
        "reads it";
    if (out.find("insufficient permissions") != std::string::npos ||
        out.find("not seeing messages") != std::string::npos) {
      note += ", which is not all of it (root and the systemd-journal "
              "group read all of it)";
    }
    j["note"] = note;
    return j;
  }

  static auto MayReadLogs(const proto::Request& req) -> bool {
    return req.role == "admin" || req.role == "operator";
  }

  /// The shell's ask for the journal (log_command.h): the `journal`
  /// verb's own flags, its own answer.
  auto HandleLogJournal(const proto::Request& req) -> proto::Response {
    if (!MayReadLogs(req)) {
      return MakeErr(req.id, "permission_denied",
                     "the logs are an operator's or an admin's to read");
    }
    JournalFlags flags(req.flags.begin(), req.flags.end());
    const auto got = AskJournal(req, flags);
    if (!got) return MakeErr(req.id, "journal", got.error());
    return MakeOk(req.id, *got);
  }

  /// `show log [<unit>...] [priority <p>] [grep <text>] [since <t>]
  /// [until <t>] [lines <n>]`: the newest lines of f's units that
  /// match, oldest first, from f-confd's `journal` verb. The shell
  /// runs the same thing itself (log_command.h); this is the answer to
  /// a client that sends the request.
  auto HandleShowLog(const proto::Request& req) -> proto::Response {
    if (!MayReadLogs(req)) {
      return MakeErr(req.id, "permission_denied",
                     "the logs are an operator's or an admin's to read");
    }
    const auto r = ParseLogArgs(req.args);
    if (!r) return MakeErr(req.id, "bad_argument", r.error(), LogUsage());
    if (r->follow) {
      return MakeErr(req.id, "no_terminal",
                     "`follow` keeps printing until it is ended, and runs "
                     "in the shell",
                     "einheit-f show log follow");
    }
    const auto now = cfg_.log_clock ? cfg_.log_clock() : NowSeconds();
    const auto zone = cfg_.log_zone ? cfg_.log_zone(now) : BoxZone(now);
    const auto period = ResolveLogPeriod(
        *r, now, zone.offset_s,
        cfg_.parse_time ? cfg_.parse_time : DefaultLogTimeParser());
    if (!period) {
      return MakeErr(req.id, "bad_argument", period.error(), LogUsage());
    }
    auto got = AskJournal(req, LogJournalFlags(*r, *period, r->lines));
    if (!got) return MakeErr(req.id, "journal", got.error());
    (*got)["request"] = {{"units", r->units},
                         {"priority", r->priority},
                         {"grep", r->grep},
                         {"since", r->since},
                         {"until", r->until},
                         {"lines", r->lines}};
    (*got)["caption"] = LogCaption(*r, *period, now, zone.offset_s);
    (*got)["zone"] = zone.name;
    return MakeOk(req.id, *got);
  }

  // -- system configuration model ------------------------------------
  //
  // The appliance's network configuration:
  //     physical port -> interface -> zone -> services bind here
  // The CLI reads and applies the same model f-sysconf does; there is
  // one source of truth and one set of diagnostics.

  static auto DiagsToJson(
      const std::vector<sc::Diagnostic>& diags) -> json {
    json out = json::array();
    for (const auto& d : diags) {
      out.push_back({
          {"code", d.code},
          {"severity", d.severity == sc::Severity::kError
                           ? "error"
                           : "warning"},
          {"message", d.message},
          {"line", d.span.line},
          {"column", d.span.column},
          {"hint", d.hint},
          {"text", d.Format()},
      });
    }
    return out;
  }

  auto SystemConfigPath() const -> std::string {
    return cfg_.system_config;
  }

  /// The policy source: the configured one, or when it is not there
  /// the other form beside it. A split took `rules.fw` away and made
  /// `policy/`; a join the other way round (fd's `watch.source` moved
  /// with it).
  auto SourcePath() const -> std::string {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (fs::exists(cfg_.fw_source, ec)) return cfg_.fw_source;
    std::string path = cfg_.fw_source;
    while (path.size() > 1 && path.back() == '/') path.pop_back();
    const auto root = fs::path(path).parent_path();
    for (const auto* other : {"policy", "rules.fw"}) {
      if (fs::exists(root / other, ec)) return (root / other).string();
    }
    return cfg_.fw_source;
  }

  /// Put a backup's policy into the box's form of it: a one-file box
  /// gets the text; a policy directory the backup's files (its zone
  /// files that are not in the backup taken away), or the text put
  /// back into the files it has (`MapEdit`) when the backup has none.
  /// Empty on success, or what could not be written.
  auto WritePolicyBack(const sc::Backup& b) -> std::string {
    namespace fs = std::filesystem;
    if (!SourceIsDir()) {
      return WriteFile(SourcePath(), b.rules_fw)
                 ? std::string()
                 : std::format("cannot write {}", SourcePath());
    }
    auto current = ::f::policy::ReadPolicyDir(SourcePath());
    ::f::policy::PolicyFiles files;
    if (!b.policy_files.empty()) {
      for (const auto& [name, text] : b.policy_files) {
        if (!::f::policy::IsPolicyFileName(name)) {
          return std::format("the backup names {}, which is not a file "
                             "of a policy directory",
                             name);
        }
        files.push_back({name, text});
      }
    } else {
      auto mapped = ::f::policy::MapEdit(
          current ? *current : ::f::policy::PolicyFiles{}, b.rules_fw);
      if (!mapped) {
        return "the backup's policy cannot be put into this box's "
               "policy files: " + mapped.error();
      }
      files = *mapped;
    }
    for (const auto& f : files) {
      if (!WriteFile((fs::path(SourcePath()) / f.name).string(), f.text)) {
        return std::format("cannot write {}/{}", SourcePath(), f.name);
      }
    }
    std::error_code ec;
    for (const auto& f : current ? *current : ::f::policy::PolicyFiles{}) {
      if (::f::policy::FileText(files, f.name) == nullptr) {
        fs::remove(fs::path(SourcePath()) / f.name, ec);
      }
    }
    return {};
  }

  /// Whether the policy is a policy directory.
  auto SourceIsDir() const -> bool {
    return ::f::policy::IsPolicyDir(SourcePath());
  }

  /// The policy's text as the compiler reads it: the file, or the
  /// directory's files assembled.
  auto SourceText() const -> std::string {
    auto files = ::f::policy::ReadPolicySource(SourcePath());
    return files ? ::f::policy::PolicyText(*files) : std::string();
  }

  /// The policy's files with `path`'s text replaced by `text` (added
  /// when it is a new file), as a policy directory's.
  auto FilesWith(const std::string& path, const std::string& text) const
      -> ::f::policy::PolicyFiles {
    namespace fs = std::filesystem;
    auto files = ::f::policy::ReadPolicyDir(SourcePath());
    ::f::policy::PolicyFiles out = files ? *files : ::f::policy::PolicyFiles{};
    const auto name =
        fs::path(path).lexically_relative(SourcePath()).generic_string();
    bool found = false;
    for (auto& f : out) {
      if (f.name == name) {
        f.text = text;
        found = true;
      }
    }
    if (!found) out.push_back({name, text});
    return out;
  }

  /// `fwl check` on the policy with `path` holding `text`: a copy of
  /// the one file, or of the whole directory with that file in it. The
  /// diagnostics of a directory name their file.
  auto CheckWith(const std::string& path, const std::string& text)
      -> json {
    namespace fs = std::filesystem;
    std::error_code ec;
    PolicyTools tools{
        .run =
            [](const std::vector<std::string>& argv) {
              auto [code, out] = RunSubprocess(argv);
              return ToolResult{code, out};
            },
        .fwl = cfg_.fwl_path,
        .scratch_dir = (fs::temp_directory_path(ec) /
                        std::format("f-policy-check-{}", ::getpid()))
                           .string(),
        .file_name = fs::path(path).filename().string()};
    const auto check = SourceIsDir()
                           ? CheckPolicyFiles(tools, FilesWith(path, text))
                           : CheckPolicyText(tools, text);
    fs::remove_all(tools.scratch_dir, ec);
    return check;
  }

  /// Load the model. On failure, hands back the response the caller
  /// should return, so every entry point reports a bad config the
  /// same way.
  auto LoadSystem(const proto::Request& req,
                  sc::SystemConfig* out,
                  std::optional<proto::Response>* fail)
      -> bool {
    auto parsed = sc::ParseSystemConfigFile(SystemConfigPath());
    if (!parsed) {
      auto resp = MakeOk(req.id, {
          {"config", SystemConfigPath()},
          {"ok", false},
          {"diagnostics",
           DiagsToJson(parsed.error().diagnostics)},
      });
      *fail = resp;
      return false;
    }
    *out = *parsed;
    return true;
  }

  auto HandleShowSystem(const proto::Request& req)
      -> proto::Response {
    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;

    auto plan = sc::PlanDnsmasq(cfg);
    json zones = json::array();
    for (const auto& z : cfg.zones) {
      zones.push_back({
          {"zone", z.name},
          {"ipv6", sc::Ipv6StanceName(z.ipv6)},
          {"interfaces", cfg.InterfaceNamesInZone(z.name)},
          {"dhcp", cfg.ZoneServesDhcp(z.name)},
          {"services", cfg.ZoneHasService(z.name)},
      });
    }
    // PRESENT is answered from the hardware identity the row already
    // prints, never from the name. Matching by name reports "no" for
    // a port that is plugged in, powered and correctly identified —
    // and it does so at exactly the moment it matters, before a
    // pending `.link` rename has happened.
    auto ports = sc::ObservePorts();
    auto presence = sc::MatchInterfaces(cfg, ports);
    json ifaces = json::array();
    for (std::size_t idx = 0; idx < cfg.interfaces.size(); ++idx) {
      const auto& i = cfg.interfaces[idx];
      const auto& p = presence[idx];
      ifaces.push_back({
          {"name", i.name},
          {"addressing", sc::AddressingName(i.addressing)},
          {"match_kind",
           i.match.kind == sc::MatchKind::kMac ? "mac" : "path"},
          {"match", i.match.value},
          {"mode", sc::AddressModeName(i.mode)},
          {"address", i.address},
          {"address6", i.address6},
          {"gateway", i.gateway},
          {"zone", i.zone},
          {"presence", sc::PortPresenceName(p.presence)},
          {"present",
           p.presence == sc::PortPresence::kPresentNamed},
          {"current_name", p.current_name},
          {"presence_detail", p.detail},
      });
    }
    auto result = ValidateSystem(cfg);
    json pending = json::array();
    for (const auto& p : presence) {
      if (!p.RenamePending() &&
          p.presence != sc::PortPresence::kNameTakenByOther) {
        continue;
      }
      pending.push_back({
          {"interface", p.interface},
          {"current_name", p.current_name},
          {"identity", p.identity},
          {"detail", p.detail},
      });
    }
    json system_body = {
        {"config", SystemConfigPath()},
        {"ok", !result.HasErrors()},
        {"addressing", AddressingJson(cfg)},
        {"zones", zones},
        {"interfaces", ifaces},
        {"ports_read",
         ports.availability == sc::PortAvailability::kObserved},
        {"ports_detail", ports.detail},
        {"pending", pending},
        {"listen", plan.allowed_interfaces},
        {"excluded", plan.excluded_interfaces},
        {"dhcp_on", plan.dhcp_interfaces},
        // An operator who reconnects after a confirmed apply must be
        // told the clock is running without having to know to ask.
        {"confirm", ConfirmState()},
        {"diagnostics", DiagsToJson(result.diagnostics)},
    };
    AddFeaturesNote(&system_body);
    return MakeOk(req.id, system_body);
  }

  /// The v6 stance, as it stands on this box right now.
  ///
  /// The question an operator has is not "what does the config say" —
  /// it is "is anything routing around me". So the answer carries the
  /// two numbers that settle it together: how many advertisements
  /// arrived, and how many addresses were formed. A zero on its own
  /// is ambiguous in exactly the direction that gets someone hurt.
  auto HandleShowIpv6(const proto::Request& req) -> proto::Response {
    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;

    auto report = sc::ObserveIpv6(cfg, sc::Ipv6Source{});
    json ports = json::array();
    for (const auto& i : report.interfaces) {
      ports.push_back({
          {"interface", i.intent.interface},
          {"zone", i.intent.zone},
          {"stance", sc::Ipv6StanceName(i.intent.stance)},
          {"counters_read", i.counters_read},
          {"ras_received", i.ras_received},
          {"v6_received", i.v6_received},
          {"v6_discarded", i.v6_discarded},
          {"addresses", i.global_addresses},
          {"sends_ra", i.intent.sends_ra},
          {"advertised_prefix", i.intent.advertised_prefix},
      });
    }
    return MakeOk(req.id, {
        {"availability",
         sc::Ipv6AvailabilityName(report.availability)},
        {"observed",
         report.availability == sc::Ipv6Availability::kObserved},
        {"forwarding", report.forwarding},
        {"refused_ras", report.RefusedRas()},
        {"violations", report.Violations()},
        {"interfaces", ports},
    });
  }

  /// The clock, and whether a timestamp taken now means anything.
  ///
  /// Every other view on this box is stamped in this clock — leases,
  /// the device journal, the log ring, conntrack ages. So the honest
  /// thing is not to print a time; it is to print the time together
  /// with how much of it to believe.
  auto HandleShowTime(const proto::Request& req) -> proto::Response {
    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;

    auto t = sc::QueryTime(cfg, sc::TimeSource{});
    // Where the box was TOLD to look, alongside what it managed to
    // do about it. `show time` answered whether the clock could be
    // believed and not where it was supposed to be getting it, which
    // is the next question every single time the answer is no.
    json upstreams = json::array();
    for (const auto& n : cfg.ntp) {
      for (const auto& u : n.upstreams) upstreams.push_back(u);
    }
    return MakeOk(req.id, {
        {"upstreams", upstreams},
        {"timezone", cfg.timezone},
        {"trust", sc::TimeTrustName(t.trust)},
        {"trustworthy", t.Trustworthy()},
        {"rtc", sc::RtcPresenceName(t.rtc)},
        {"rtc_name", t.rtc_name},
        {"wall_seconds", t.wall_seconds},
        {"uptime_seconds", t.uptime_seconds},
        {"implausible", t.implausible},
        {"max_error_us", t.max_error_us},
        {"reference", t.reference},
        {"detail", t.detail},
        {"banner", sc::TimeWarningBanner(t)},
    });
  }

  /// Disk, bundles, and — the number this view exists for — how much
  /// logging has already been thrown away.
  auto HandleShowStorage(const proto::Request& req)
      -> proto::Response {
    sc::StorageSource src;
    // The default is resolved the way fd resolves it, so a box still
    // booting from the pre-0.2 location reports the bundles it runs.
    src.retention.compiled_dir =
        cfg_.compiled_dir == ::f::kBundleDir
            ? ::f::ChooseBundleDir("").dir
            : cfg_.compiled_dir;
    auto r = sc::QueryStorage(src);
    return MakeOk(req.id, {
        {"availability",
         sc::StorageAvailabilityName(r.availability)},
        {"observed",
         r.availability == sc::StorageAvailability::kObserved},
        {"fs_total_bytes", r.fs_total_bytes},
        {"fs_free_bytes", r.fs_free_bytes},
        {"tight", r.Tight()},
        {"bundle_count", r.bundle_count},
        {"bundle_bytes", r.bundle_bytes},
        {"bundles_over_policy", r.bundles_over_policy},
        {"keep", src.retention.keep},
        {"compiled_dir", src.retention.compiled_dir},
        {"journal_bytes", r.journal_bytes},
        {"journal_read", r.journal_read},
        {"suppressed_messages", r.suppressed_messages},
        {"suppression_read", r.suppression_read},
        {"detail", r.detail},
        {"banner", sc::StorageWarningBanner(r)},
    });
  }

  /// What this box has of the deployable set.
  ///
  /// The answer comes from `f-install verify`, not from a list kept
  /// here. A second enumeration of what an appliance needs would be a
  /// second thing to forget `f-confd` in, which is how the deployable
  /// set came to be missing three binaries in the first place.
  ///
  /// A verifier that is not installed is itself a finding, and it is
  /// reported as one rather than as an empty, healthy-looking table.
  auto HandleShowInstall(const proto::Request& req)
      -> proto::Response {
    if (!std::filesystem::exists(cfg_.install_tool)) {
      return MakeErr(
          req.id, "no_installer",
          std::format(
              "{} is not installed, so this box cannot say what else "
              "it is missing", cfg_.install_tool),
          "it is part of the deployable set itself; reinstall from "
          "the build with `f-install install --build-dir <dir>`");
    }
    auto [rc, out] = RunSubprocess(
        {cfg_.install_tool, "verify", "--format", "json"});
    if (rc < 0) {
      return MakeErr(req.id, "installer_failed",
                     std::format("could not run {}: {}",
                                 cfg_.install_tool, out));
    }
    json parsed;
    try {
      parsed = json::parse(out);
    } catch (const std::exception&) {
      return MakeErr(
          req.id, "installer_failed",
          std::format("{} produced no report (exit {}): {}",
                      cfg_.install_tool, rc, out));
    }
    // The exit code is the machine-readable verdict; carry it so the
    // renderer never has to re-derive one from the rows.
    parsed["exit_code"] = rc;
    return MakeOk(req.id, parsed);
  }

  /// `show dns`: the forwarder of each zone and the names the box
  /// answers itself, from the system configuration.
  auto HandleShowDns(const proto::Request& req) -> proto::Response {
    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;
    json forwarders = json::array();
    for (const auto& d : cfg.dns) {
      json on = json::array();
      for (const auto* i : cfg.InterfacesInZone(d.bind.zone)) {
        if (i->mode != sc::AddressMode::kStatic || i->address.empty()) {
          continue;
        }
        on.push_back(i->address.substr(0, i->address.find('/')));
      }
      forwarders.push_back({{"zone", d.bind.zone},
                            {"upstreams", d.upstreams},
                            {"answers_on", on},
                            {"stop_dns_rebind", d.stop_dns_rebind},
                            {"rebind_ok", d.rebind_ok}});
    }
    json hosts = json::array();
    for (const auto& h : cfg.dns_hosts) {
      hosts.push_back({{"name", h.name}, {"address", h.address}});
    }
    return MakeOk(req.id, {{"forwarders", forwarders},
                           {"hosts", hosts},
                           {"config", SystemConfigPath()}});
  }

  auto HandleShowServices(const proto::Request& req)
      -> proto::Response {
    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;

    json services = json::array();
    const auto features = Features();
    for (const auto& s : sc::QueryServices(cfg)) {
      // A unit every one of whose features is off is not a service of
      // this box: no row, and so no "not installed" for a dnsmasq
      // nobody was ever going to run.
      if (const auto owners = sc::UnitFeatures(s.unit);
          !owners.empty() &&
          std::none_of(owners.begin(), owners.end(),
                       [&](sc::Feature f) {
                         return features.Enabled(f);
                       })) {
        continue;
      }
      json listening = json::array();
      for (const auto& l : s.observed.listeners) {
        listening.push_back(l.Format());
      }
      bool observed =
          s.observed.availability ==
          sc::BindingAvailability::kObserved;
      services.push_back({
          {"name", s.name},
          {"unit", s.unit},
          {"state", sc::ServiceStateName(s.state)},
          {"expected", s.expected},
          {"healthy", s.Healthy()},
          {"serves_clients", s.serves_clients},
          {"zones", s.zones},
          // Intent and observation are two keys, never one. A single
          // "interfaces" key is what let this view print identical
          // bytes for a working bind and for a daemon listening on
          // 127.0.0.1 and nothing else.
          {"bound_to", s.interfaces},
          {"observed",
           sc::BindingAvailabilityName(s.observed.availability)},
          {"answers_on", observed ? json(s.observed.interfaces)
                                  : json(json::array())},
          {"answers_known", observed},
          {"listening", listening},
          {"wildcard", s.observed.wildcard},
          {"loopback_only", s.observed.LoopbackOnly()},
          {"mismatch", s.Mismatched()},
          {"mismatch_detail", s.MismatchDetail()},
          {"detail", s.detail.empty() ? s.observed.detail : s.detail},
      });
    }
    // f's own units, beside the services and apart from them: a
    // service that fails is reported against that service, and these
    // rows say what the datapath and the configuration daemon are
    // doing meanwhile.
    json appliance = json::array();
    for (const auto& s : sc::QueryApplianceUnits()) {
      appliance.push_back({{"name", s.name},
                           {"unit", s.unit},
                           {"state", sc::ServiceStateName(s.state)},
                           {"healthy", s.Healthy()},
                           {"detail", s.detail}});
    }
    auto plan = sc::PlanDnsmasq(cfg);
    auto drift = sc::CheckDnsmasqDrift(cfg, cfg_.dnsmasq_conf);
    return MakeOk(req.id, {
        {"services", services},
        {"appliance", appliance},
        {"dhcp_dns", [&] {
           // Only the zones that override it. The default -- point
           // clients at this box -- is the common case and saying so
           // on every line would bury the one zone that differs.
           json out = json::array();
           for (const auto& d : cfg.dhcp) {
             if (d.dns_servers.empty()) continue;
             out.push_back({{"zone", d.bind.zone},
                            {"servers", d.dns_servers}});
           }
           return out;
         }()},
        // How many names the box answers itself, and whether anything
        // answers with them: `show dns` lists them.
        {"dns_hosts", cfg.dns_hosts.size()},
        {"dns_forwarders", cfg.dns.size()},
        {"artifact", cfg_.dnsmasq_conf},
        {"drift", sc::DriftKindName(drift)},
        // The one DNS setting whose failure mode is a name that
        // silently does not exist. Surfaced here because no other view
        // of a healthy-looking box would ever mention it.
        {"rebind_protection", plan.rebind_protection},
        {"rebind_exempt", plan.rebind_exempt},
    });
  }

  // -- device visibility ----------------------------------------------
  //
  // Plug something in; find out what it is and what it is talking to.
  //
  // The lease view is assembled from three sources that fail
  // independently — the system configuration, dnsmasq's lease file and
  // the device journal — plus fd for the flow half. Each one's
  // availability travels with the answer, because an empty table has
  // to be able to say which kind of empty it is.

  auto ViewOptions() const -> lease::ViewOptions {
    lease::ViewOptions o;
    o.lease_path = cfg_.lease_file;
    o.journal_path = cfg_.device_journal;
    return o;
  }

  /// The device report, or the response that explains why there is
  /// none. A system configuration that will not parse is not a lease
  /// view with no devices in it.
  auto CollectReport(const proto::Request& req,
                     lease::DeviceReport* out,
                     std::optional<proto::Response>* fail,
                     std::int64_t now) -> bool {
    sc::SystemConfig cfg;
    if (!LoadSystem(req, &cfg, fail)) return false;
    *out = lease::CollectDevices(cfg, ViewOptions(), now);
    return true;
  }

  auto HandleShowLeases(const proto::Request& req)
      -> proto::Response {
    const auto now = NowSeconds();
    lease::DeviceReport report;
    std::optional<proto::Response> fail;
    if (!CollectReport(req, &report, &fail, now)) return *fail;

    bool only_new = false;
    bool include_gone = false;
    for (const auto& a : req.args) {
      if (a == "new") only_new = true;
      if (a == "all") include_gone = true;
    }
    if (only_new || !include_gone) {
      std::vector<lease::Device> kept;
      for (const auto& d : report.devices) {
        if (only_new && !d.IsNew(now, lease::kNewWindowSeconds)) {
          continue;
        }
        if (!include_gone && !only_new && !d.active) continue;
        kept.push_back(d);
      }
      // How many rows were left out is part of the answer: "3 devices"
      // next to a table of one is a question the operator should not
      // have to ask.
      auto hidden = report.devices.size() - kept.size();
      auto j = DeviceReportToJson(report, now);
      report.devices = std::move(kept);
      auto shown = DeviceReportToJson(report, now);
      shown["hidden"] = hidden;
      shown["filter"] = only_new ? "new" : "active";
      shown["active"] = j["active"];
      return MakeOk(req.id, shown);
    }
    auto j = DeviceReportToJson(report, now);
    j["hidden"] = 0;
    j["filter"] = "all";
    return MakeOk(req.id, j);
  }

  auto HandleShowDevice(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "Usage: show device <mac|address|hostname>");
    }
    const auto& query = req.args[0];
    const auto now = NowSeconds();
    lease::DeviceReport report;
    std::optional<proto::Response> fail;
    if (!CollectReport(req, &report, &fail, now)) return *fail;

    auto hits = lease::MatchDevices(report, query);
    if (hits.empty()) {
      // Not knowing the device and not being able to read the leases
      // are different answers, and the hint says which one happened.
      std::string hint =
          report.leases == lease::LeaseAvailability::kOk
              ? "`show leases all` lists every device seen"
              : std::format("the lease view is unavailable: {}",
                            lease::LeaseAvailabilityName(
                                report.leases));
      return MakeErr(req.id, "no_such_device",
                     std::format("no device matches '{}'", query),
                     hint);
    }
    if (hits.size() > 1) {
      std::string names;
      for (const auto* d : hits) {
        if (!names.empty()) names += ", ";
        names += std::format("{} ({})", d->mac, d->address);
      }
      return MakeErr(req.id, "ambiguous_device",
          std::format("'{}' matches {} devices", query, hits.size()),
          names);
    }
    const auto& d = *hits[0];

    json j = {
        {"mac", d.mac},
        {"address", d.address},
        {"hostname", d.hostname},
        {"zone", d.zone},
        {"first_seen", d.first_seen},
        {"first_seen_age", now - d.first_seen},
        {"first_seen_exact",
         d.precision == lease::FirstSeenPrecision::kObserved},
        {"last_seen_age", now - d.last_seen},
        {"expires_in", d.expiry > 0 ? d.expiry - now : 0},
        {"active", d.active},
        {"new", d.IsNew(now, lease::kNewWindowSeconds)},
        {"reserved", d.reserved},
        {"reserved_address", d.reserved_address},
        {"address_changes", d.address_changes},
        {"leases", lease::LeaseAvailabilityName(report.leases)},
        {"journal", lease::JournalAvailabilityName(report.journal)},
    };

    // NAT first, because the flow half needs it.
    //
    // Conntrack is keyed on the addresses that are *on the wire*, and
    // behind a masquerade those are the gateway's, not the device's.
    // Filtering conntrack by the device's own address therefore finds
    // nothing on exactly the topology this appliance exists to run,
    // and reports "tracking no connections" about a device with two.
    // The NAT table is what makes the two views joinable: it maps
    // each translated endpoint back to the host that owns it.
    auto nat = AskFd(fd_cmd::kGetNat);
    // Endpoints seen on the wire that really belong to this device.
    struct WireAlias {
      std::string addr;
      int port = 0;
      int local_port = 0;
    };
    std::vector<WireAlias> aliases;
    if (nat.ok) {
      j["nat_available"] = true;
      json translations = json::array();
      for (const auto& t : nat.body.value("translations",
                                          json::array())) {
        // `type` is the *original* direction. For an outbound
        // masquerade the device is behind `new_addr`, and the wire
        // carries `orig_dst`; for an inbound port-forward it is the
        // other way round.
        const auto type = t.value("type", "");
        std::string device_side;
        WireAlias alias;
        if (type == "snat") {
          device_side = t.value("new_addr", "");
          alias.addr = t.value("orig_dst", "");
          alias.port = t.value("orig_dst_port", 0);
          alias.local_port = t.value("new_port", 0);
        } else {
          device_side = t.value("orig_src", "");
          alias.addr = t.value("new_addr", "");
          alias.port = t.value("new_port", 0);
          alias.local_port = t.value("orig_src_port", 0);
        }
        if (device_side != d.address) continue;
        translations.push_back(t);
        if (!alias.addr.empty()) aliases.push_back(alias);
      }
      j["nat"] = translations;
    } else {
      j["nat_available"] = false;
      j["nat_detail"] = nat.error;
    }
    j["translated"] = !aliases.empty();

    // The flow half. fd being down is reported as such; it is not the
    // same picture as a device that is talking to nobody.
    auto ct = AskFd(fd_cmd::kGetConntrack);
    if (!ct.ok) {
      j["flows_available"] = false;
      j["flows_detail"] = ct.error;
    } else {
      j["flows_available"] = true;
      json flows = json::array();
      const auto now_ns = MonotonicNs();
      std::uint64_t packets_total = 0;
      std::unordered_map<std::string, std::uint64_t> peers;
      for (const auto& c : ct.body) {
        auto src = c.value("src", "");
        auto dst = c.value("dst", "");
        auto sport = c.value("src_port", 0);
        auto dport = c.value("dst_port", 0);
        bool outbound = src == d.address;
        bool mine = outbound || dst == d.address;
        bool translated = false;
        int local_port = outbound ? sport : dport;
        if (!mine) {
          for (const auto& a : aliases) {
            if (src == a.addr && sport == a.port) {
              mine = true;
              outbound = true;
              translated = true;
              local_port = a.local_port;
              break;
            }
            if (dst == a.addr && dport == a.port) {
              mine = true;
              outbound = false;
              translated = true;
              local_port = a.local_port;
              break;
            }
          }
        }
        if (!mine) continue;
        auto seen = c.value("last_seen_ns", std::uint64_t{0});
        std::int64_t idle = -1;
        if (seen > 0 && now_ns > seen) {
          idle = static_cast<std::int64_t>((now_ns - seen) /
                                           1'000'000'000ULL);
        }
        auto pkts = c.value("packets", std::uint64_t{0});
        packets_total += pkts;
        auto peer = outbound ? dst : src;
        peers[peer] += pkts;
        flows.push_back({
            {"proto", c.value("proto", "any")},
            {"direction", outbound ? "out" : "in"},
            {"peer", peer},
            {"peer_port", outbound ? dport : sport},
            {"local_port", local_port},
            // True when this row was found through the NAT table
            // rather than by the device's own address — worth saying,
            // because the address conntrack shows is not the
            // device's.
            {"translated", translated},
            {"state", c.value("state", "")},
            {"packets", pkts},
            {"idle", idle},
        });
      }
      j["flows"] = flows;
      j["packets"] = packets_total;
      json top = json::array();
      std::vector<std::pair<std::string, std::uint64_t>> ranked(
          peers.begin(), peers.end());
      std::sort(ranked.begin(), ranked.end(),
                [](const auto& a, const auto& b) {
                  return a.second > b.second;
                });
      for (std::size_t i = 0; i < ranked.size() && i < 5; ++i) {
        top.push_back({{"peer", ranked[i].first},
                       {"packets", ranked[i].second}});
      }
      j["top_peers"] = top;
    }

    return MakeOk(req.id, j);
  }

  auto HandleSetReservation(const proto::Request& req)
      -> proto::Response {
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
          "Usage: set reservation <mac> <address> [hostname]");
    }
    const auto& mac = req.args[0];
    const auto& address = req.args[1];
    const std::string hostname =
        req.args.size() > 2 ? req.args[2] : std::string();

    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;

    // Which DHCP server owns this address is a question the model can
    // answer, so the operator is not made to repeat it. When it cannot
    // be answered without guessing, say so rather than pick.
    std::vector<std::string> candidates;
    auto want = sc::ParseIpv4(address);
    if (!want) {
      return MakeErr(req.id, "invalid_address",
          std::format("'{}' is not an IPv4 address", address));
    }
    for (const auto& d : cfg.dhcp) {
      for (const auto* i : cfg.InterfacesInZone(d.bind.zone)) {
        if (i->mode != sc::AddressMode::kStatic) continue;
        auto p = sc::ParseCidr4(i->address);
        if (p && p->Contains(*want)) {
          candidates.push_back(d.bind.zone);
          break;
        }
      }
    }
    if (candidates.empty()) {
      std::string zones;
      for (const auto& d : cfg.dhcp) {
        if (!zones.empty()) zones += ", ";
        zones += d.bind.zone;
      }
      return MakeErr(req.id, "no_zone_for_address",
          std::format("{} is not in the subnet of any zone that "
                      "serves DHCP", address),
          zones.empty()
              ? "no DHCP server is configured"
              : std::format("zones serving DHCP: {}", zones));
    }
    if (candidates.size() > 1) {
      std::string zones;
      for (const auto& z : candidates) {
        if (!zones.empty()) zones += ", ";
        zones += z;
      }
      return MakeErr(req.id, "ambiguous_zone",
          std::format("{} falls in more than one DHCP zone",
                      address),
          zones);
    }
    const auto& zone = candidates.front();

    auto edited = sc::SetDhcpReservation(
        SystemDocument(), zone, mac, address, hostname);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }

    json j = {
        {"action", "set reservation"},
        {"mac", sc::NormalizeMac(mac)},
        {"address", address},
        {"hostname", hostname},
        {"zone", zone},
        {"config", SystemConfigPath()},
        {"live", false},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    // A reservation only takes effect on the client's next DHCP
    // request. Saying so here is the difference between an operator
    // who waits and one who reboots a board for no reason.
    j["note"] =
        "the client keeps its current address until its lease is "
        "renewed";
    return MakeOk(req.id, j);
  }

  auto HandleNoReservation(const proto::Request& req)
      -> proto::Response {
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
                     "Usage: no reservation <mac>");
    }
    auto edited = sc::ClearDhcpReservation(
        SystemDocument(), req.args[0]);
    if (!edited) {
      return MakeErr(req.id, "invalid_edit", edited.error());
    }
    json j = {
        {"action", "remove reservation"},
        {"mac", req.args[0]},
        {"config", SystemConfigPath()},
        {"live", false},
    };
    if (auto f = InstallSystemDocument(req, *edited, &j)) return *f;
    j["applied"] = true;
    j["persisted"] = true;
    return MakeOk(req.id, j);
  }

  auto HandleCheckSystem(const proto::Request& req)
      -> proto::Response {
    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;
    auto result = ValidateSystem(cfg);
    return MakeOk(req.id, {
        {"config", SystemConfigPath()},
        {"ok", !result.HasErrors()},
        {"diagnostics", DiagsToJson(result.diagnostics)},
    });
  }

  // -- applying the system configuration ------------------------------
  //
  // Two routes, and the operator is always told which one ran:
  //
  //  - through f-confd, which records the revision and — for a
  //    confirmed apply — counts down the revert in a process that
  //    survives the session. This is the one that protects against
  //    locking yourself out of the box you are reconfiguring.
  //  - directly, when f-confd is not running. Same artifacts, no
  //    revision history, no revert timer, and nothing is reloaded.

  /// Parse confd's `key=value ...` reply body.
  static auto ParseKv(const std::string& body) -> json {
    json out = json::object();
    std::istringstream ss(body);
    std::string tok;
    while (ss >> tok) {
      auto eq = tok.find('=');
      if (eq == std::string::npos) continue;
      out[tok.substr(0, eq)] = tok.substr(eq + 1);
    }
    return out;
  }

  /// One `key=value` per LINE, value running to the end of it.
  ///
  /// `ParseKv` splits on whitespace, which is right for a body of
  /// single-token values and wrong the moment one of them is a phrase:
  /// `check=counter wan_total increasing` arrives there as
  /// `check=counter`, with the two words that say what is being
  /// watched dropped without a trace.
  static auto ParseKvLines(const std::string& body) -> json {
    json out = json::object();
    std::istringstream ss(body);
    std::string line;
    while (std::getline(ss, line)) {
      while (!line.empty() && (line.back() == '\r' ||
                               line.back() == ' ')) {
        line.pop_back();
      }
      auto eq = line.find('=');
      if (eq == std::string::npos) continue;
      out[line.substr(0, eq)] = line.substr(eq + 1);
    }
    return out;
  }

  /// Close a candidate f-confd did not apply.
  ///
  /// f-confd keeps a refused candidate open "so the operator can fix
  /// and retry", which is right for its own shell and wrong here: this
  /// client opens one candidate per apply and never comes back to it,
  /// and f-confd does not exit, so the candidate held f-confd's edit
  /// lock for good. One `set dhcp` that systemd would not start left
  /// every later system change refused with "configure mode is held
  /// by root (session confd-..., alive)".
  auto DropConfdSession(const proto::Request& req, const std::string& sid)
      -> void {
    (void)ConfdRequest(req, "rollback", {}, sid);
  }

  /// Open a candidate on f-confd holding the system configuration
  /// currently on disk. Returns the session id.
  auto StageSystemConfig(const proto::Request& req, bool force)
      -> std::expected<std::string, proto::Response> {
    auto text = ReadFile(SystemConfigPath());
    if (text.empty()) {
      return std::unexpected(MakeErr(req.id, "no_config",
          std::format("{} is empty or unreadable",
                      SystemConfigPath())));
    }
    auto opened = ConfdRequest(req, "configure");
    if (!opened) {
      return std::unexpected(
          MakeErr(req.id, "confd_error", opened.error()));
    }
    if (opened->status != proto::ResponseStatus::Ok) {
      return std::unexpected(MakeErr(req.id, "confd_error",
          opened->error ? opened->error->message
                        : "f-confd refused to open a candidate"));
    }
    std::string sid(opened->data.begin(), opened->data.end());
    // f-confd resolves the digest against the same file; it refuses if
    // the two do not match, so a config edited between here and there
    // is never applied unseen.
    auto set = ConfdRequest(req, "set",
        {::f::confd::kConfigKey, sc::BodyDigest(text)}, sid);
    if (!set || set->status != proto::ResponseStatus::Ok) {
      DropConfdSession(req, sid);
      return std::unexpected(MakeErr(req.id, "confd_error",
          set ? (set->error ? set->error->message : "set refused")
              : set.error()));
    }
    auto forced = ConfdRequest(req, "set",
        {::f::confd::kForceKey, force ? "true" : "false"}, sid);
    if (!forced || forced->status != proto::ResponseStatus::Ok) {
      DropConfdSession(req, sid);
      return std::unexpected(MakeErr(req.id, "confd_error",
          forced ? "set force refused" : forced.error()));
    }
    return sid;
  }

  auto HandleApplySystemConfirmed(const proto::Request& req)
      -> proto::Response {
    // `apply system confirmed [minutes] [force] [comment <text>]`.
    proto::Request with_window = req;
    bool force = false;
    std::vector<std::string> rest;
    const auto [plain_args, comment] = SplitComment(req.args);
    for (const auto& a : plain_args) {
      if (a == "force") {
        force = true;
      } else {
        rest.push_back(a);
      }
    }
    if (rest.size() > 1) {
      return MakeErr(req.id, "bad_argument",
          std::format("unexpected '{}'", rest[1]),
          "apply system confirmed [minutes] [force] [comment <text>]");
    }
    // The window is f-confd's to judge when one is named (it takes a
    // fraction of a minute, which its own tests use); only its absence
    // is decided here.
    const std::string window =
        rest.empty() ? std::to_string(DefaultMinutes()) : rest[0];
    if (candidate_.active && candidate_.system) {
      return ApplyStagedSystem(req, window, force, comment);
    }
    // The file as it is on disk: nobody was shown a diff of it here.
    if (auto no = SystemGate(req, true, window, comment, false)) {
      return *no;
    }
    with_window.args = {window};
    if (force) with_window.args.push_back("force");
    if (auto denied = ConfdDenied(req.id)) return *denied;
    if (ConfdAvailable()) {
      if (auto no = RefuseIfPending(req)) return *no;
    }
    return ApplySystemConfirmedOnDisk(with_window);
  }

  /// Apply what is in the system configuration file, confirmed.
  /// `req.args` is `<minutes> [force]`.
  auto ApplySystemConfirmedOnDisk(const proto::Request& req)
      -> proto::Response {
    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;
    auto result = ValidateSystem(cfg);
    if (result.HasErrors()) {
      return MakeOk(req.id, {
          {"config", SystemConfigPath()},
          {"ok", false},
          {"applied", false},
          {"diagnostics", DiagsToJson(result.diagnostics)},
      });
    }
    if (req.args.empty()) {
      return MakeErr(req.id, "missing_args",
          "usage: apply system confirmed <minutes> [force]");
    }
    if (auto denied = ConfdDenied(req.id)) return *denied;
    if (!ConfdAvailable()) {
      return MakeErr(req.id, "no_confd",
          "the revert timer lives in f-confd, which is not "
          "running — a confirmed apply would have nothing to "
          "undo it",
          "start it (systemctl start f-confd), or use `apply "
          "system` and accept that a change which severs your "
          "access will not be rolled back");
    }
    bool force = req.args.size() > 1 && req.args[1] == "force";
    auto stale_before = StaleNetworkdUnits(cfg);
    auto sid = StageSystemConfig(req, force);
    if (!sid) return sid.error();

    auto committed = ConfdRequest(req, "commit_confirmed",
                                  {req.args[0]}, *sid,
                                  std::chrono::seconds(30));
    if (!committed) {
      DropConfdSession(req, *sid);
      return MakeErr(req.id, "confd_error", committed.error());
    }
    if (committed->status != proto::ResponseStatus::Ok) {
      DropConfdSession(req, *sid);
      return MakeErr(req.id, "apply_failed",
          committed->error ? committed->error->message
                           : "f-confd refused the apply",
          "the running configuration is unchanged");
    }
    auto body = ParseKv(
        std::string(committed->data.begin(),
                    committed->data.end()));
    body["config"] = SystemConfigPath();
    body["ok"] = true;
    body["applied"] = true;
    body["via"] = "f-confd";
    body["addressing"] = AddressingJson(cfg);
    body["confirm_required"] = true;
    AddSystemWindow(req, body, &body);
    AddArtifactSweep(cfg, stale_before, &body);
    auto pending = PendingRenames(cfg);
    body["pending"] = pending;
    body["pending_note"] = RenameNote(pending);
    body["diagnostics"] = DiagsToJson(result.diagnostics);
    return MakeOk(req.id, body);
  }

  /// `apply system auto <minutes> <check...>` — the health-gated
  /// apply.
  ///
  /// Structurally identical to `apply system confirmed`, and that is
  /// deliberate: the same candidate, the same digest check, the same
  /// window, the same durable revert timer. The single difference is
  /// the wire verb, and everything the check does happens inside
  /// f-confd, on this box.
  ///
  /// `force` is NOT accepted here. `apply system confirmed 5 force`
  /// overwrites hand-edited artifacts on an operator's explicit say-so
  /// in the same breath as arming a window they are watching. Handing
  /// that to a check they will not be watching is a different
  /// proposition, and the verb that does it should be typed
  /// deliberately.
  auto HandleApplySystemAuto(const proto::Request& req)
      -> proto::Response {
    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;
    auto result = ValidateSystem(cfg);
    if (result.HasErrors()) {
      return MakeOk(req.id, {
          {"config", SystemConfigPath()},
          {"ok", false},
          {"applied", false},
          {"diagnostics", DiagsToJson(result.diagnostics)},
      });
    }
    if (req.args.size() < 2) {
      return MakeErr(req.id, "missing_args",
          "usage: apply system auto <minutes> <check>",
          "checks: service <unit> active | link <interface> up | "
          "ping <address> | counter <name> increasing | "
          "script <path>");
    }
    if (auto no = SystemGate(req, true, req.args[0], "", false)) {
      return *no;
    }
    if (auto denied = ConfdDenied(req.id)) return *denied;
    if (!ConfdAvailable()) {
      return MakeErr(req.id, "no_confd",
          "the revert timer and the health check both live in "
          "f-confd, which is not running — there would be nothing "
          "to run the check and nothing to undo the apply",
          "start it (systemctl start f-confd), or use `apply "
          "system` and accept that a change which severs your "
          "access will not be rolled back");
    }
    auto stale_before = StaleNetworkdUnits(cfg);
    auto sid = StageSystemConfig(req, /*force=*/false);
    if (!sid) return sid.error();

    auto committed = ConfdRequest(req, "commit_auto", req.args, *sid,
                                  std::chrono::seconds(30));
    if (!committed) {
      DropConfdSession(req, *sid);
      return MakeErr(req.id, "confd_error", committed.error());
    }
    if (committed->status != proto::ResponseStatus::Ok) {
      DropConfdSession(req, *sid);
      // A check f-confd does not recognise is refused BEFORE the
      // apply, so this really does mean the box is unchanged.
      return MakeErr(req.id,
          committed->error ? committed->error->code
                           : std::string("apply_failed"),
          committed->error ? committed->error->message
                           : "f-confd refused the apply",
          committed->error && !committed->error->hint.empty()
              ? committed->error->hint
              : "the running configuration is unchanged");
    }
    auto body = ParseKvLines(
        std::string(committed->data.begin(),
                    committed->data.end()));
    body["config"] = SystemConfigPath();
    body["ok"] = true;
    body["applied"] = true;
    body["via"] = "f-confd";
    body["addressing"] = AddressingJson(cfg);
    body["confirm_required"] = true;
    AddSystemWindow(req, body, &body);
    AddArtifactSweep(cfg, stale_before, &body);
    auto pending = PendingRenames(cfg);
    body["pending"] = pending;
    body["pending_note"] = RenameNote(pending);
    body["diagnostics"] = DiagsToJson(result.diagnostics);
    return MakeOk(req.id, body);
  }

  /// Go back to a recorded system-configuration revision.
  ///
  /// `show commits` was made honest before this existed, which left a
  /// list of revisions and no way to reach any of them. The targeted
  /// verbs (`set zone`, `set address`, `set dhcp`) apply on the spot
  /// with no confirm window, so a recorded revision *is* the way back
  /// from one of them — and a way back that cannot be taken is not a
  /// way back.
  auto HandleRollbackSystem(const proto::Request& req)
      -> proto::Response {
    if (auto denied = ConfdDenied(req.id)) return *denied;
    if (!ConfdAvailable()) {
      return MakeErr(req.id, "no_confd",
          "f-confd is not running, and it is what holds the "
          "revisions — there is nothing on this box to roll back to",
          "systemctl start f-confd; from here the way back is the "
          "system configuration file itself");
    }
    const bool to_named = !req.args.empty();
    auto resp = ConfdRequest(
        req, to_named ? "rollback_to" : "rollback_previous",
        to_named ? std::vector<std::string>{req.args[0]}
                 : std::vector<std::string>{},
        {}, std::chrono::seconds(30));
    if (!resp) {
      return MakeErr(req.id, "confd_error", resp.error());
    }
    if (resp->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "rollback_failed",
          resp->error ? resp->error->message
                      : "f-confd refused the rollback",
          "the running configuration is unchanged");
    }
    auto body = ParseKv(
        std::string(resp->data.begin(), resp->data.end()));
    body["action"] = to_named
                         ? std::format("roll back to revision {}",
                                       req.args[0])
                         : "roll back to the previous revision";
    body["config"] = SystemConfigPath();
    body["applied"] = true;
    body["persisted"] = true;
    body["activated"] = true;
    body["via"] = "f-confd";
    // The policy is a separate document with a separate history, and
    // this did not touch it.
    body["note"] =
        "this restored the system configuration only — the firewall "
        "policy is a separate document and is unchanged";
    return MakeOk(req.id, body);
  }

  auto HandleConfirmSystem(const proto::Request& req)
      -> proto::Response {
    if (auto denied = ConfdDenied(req.id)) return *denied;
    if (!ConfdAvailable()) {
      return MakeErr(req.id, "no_confd",
          "f-confd is not running, so no confirm window is open");
    }
    auto resp = ConfdRequest(req, "confirm");
    if (!resp) {
      return MakeErr(req.id, "confd_error", resp.error());
    }
    if (resp->status != proto::ResponseStatus::Ok) {
      return MakeErr(req.id, "not_pending",
          resp->error ? resp->error->message
                      : "no commit-confirm is pending");
    }
    return MakeOk(req.id, {
        {"status", "confirmed"},
        {"detail", std::string(resp->data.begin(),
                               resp->data.end())},
    });
  }

  /// The open confirm window, if f-confd reports one. Folded into
  /// `show system` so a reconnecting operator sees the countdown
  /// without knowing to ask.
  auto ConfirmState() -> json {
    json out = {{"pending", false}};
    if (!ConfdAvailable()) {
      out["confd"] = "not running";
      return out;
    }
    out["confd"] = "running";
    proto::Request probe;
    probe.id = "status";
    probe.command = "show_status";
    auto resp = ConfdRequest(probe, "show_status", {}, {},
                             std::chrono::seconds(2));
    if (!resp || resp->status != proto::ResponseStatus::Ok) {
      return out;
    }
    std::string body(resp->data.begin(), resp->data.end());
    std::istringstream ss(body);
    std::string line;
    while (std::getline(ss, line)) {
      auto eq = line.find('=');
      if (eq == std::string::npos) continue;
      auto key = line.substr(0, eq);
      auto val = line.substr(eq + 1);
      if (key == "confirm_pending") {
        out["pending"] = val == "yes";
      } else if (key == "confirm_seconds_remaining") {
        out["seconds_remaining"] = val;
      } else if (key == "confirm_commit") {
        out["commit"] = val;
      } else if (key == "confirm_check") {
        // confd spells "no check, the operator confirms" as a
        // <bracketed> phrase rather than an empty value, so that a
        // reader cannot mistake a dropped field for a plain
        // commit-confirmed. Here it means there is no check row to
        // draw.
        if (val.rfind("<none", 0) != 0) out["check"] = val;
      } else if (key == "confirm_check_state") {
        out["check_state"] = val;
      } else if (key == "confirm_check_runs") {
        out["check_runs"] = val;
      } else if (key == "confirm_check_detail") {
        out["check_detail"] = val;
      }
    }
    return out;
  }

  /// Generated networkd units in the unit directory that the current
  /// model does not name. Read from the directory, not from a record
  /// of what we wrote, so the answer survives a previous session, a
  /// crash, and an `apply` that ran under a different model.
  auto StaleNetworkdUnits(const sc::SystemConfig& cfg)
      -> std::vector<std::string> {
    sc::NetworkdOptions opts;
    opts.dir = cfg_.networkd_dir;
    std::set<std::string> planned;
    for (const auto& u : sc::PlanNetworkd(cfg, opts)) {
      planned.insert(u.path);
    }
    std::vector<std::string> stale;
    std::error_code ec;
    std::filesystem::directory_iterator it(cfg_.networkd_dir, ec);
    if (ec) return stale;
    for (const auto& entry : it) {
      auto name = entry.path().filename().string();
      if (name.rfind("10-f-", 0) != 0) continue;
      auto ext = entry.path().extension().string();
      if (ext != ".link" && ext != ".network") continue;
      auto path = entry.path().string();
      if (planned.count(path) != 0) continue;
      stale.push_back(path);
    }
    std::sort(stale.begin(), stale.end());
    return stale;
  }

  /// Interfaces the model names that the kernel does not have under
  /// that name yet, because a `.link` rename is still pending.
  ///
  /// `apply system` must say this. A reply of "applied, revision 1"
  /// over a config whose `interface=` lines name ports that will not
  /// exist until reboot is true about the files and false about the
  /// box, and the difference is a DHCP server bound to nothing.
  auto PendingRenames(const sc::SystemConfig& cfg) -> json {
    auto ports = sc::ObservePorts();
    json out = json::array();
    for (const auto& p : sc::MatchInterfaces(cfg, ports)) {
      if (p.presence != sc::PortPresence::kPendingRename &&
          p.presence != sc::PortPresence::kNameTakenByOther) {
        continue;
      }
      out.push_back({
          {"interface", p.interface},
          {"current_name", p.current_name},
          {"identity", p.identity},
          {"detail", p.detail},
      });
    }
    return out;
  }

  /// The sentence that turns a pending rename into something an
  /// operator can act on. The handbook says generated files are never
  /// hand-edited, so the recovery cannot be "edit the unit" — it has
  /// to be a sequence, and it has to be written down somewhere the
  /// person reading the apply output can see it.
  /// Who owns addressing, as `show system` and `apply system` both
  /// report it. Built from the one derivation the daemons use, so the
  /// CLI cannot word it differently from f-confd's report.
  static auto AddressingJson(const sc::SystemConfig& cfg) -> json {
    const auto st = sc::DescribeAddressing(cfg);
    return {
        {"mode", st.mode},
        {"default", sc::AddressingName(cfg.addressing)},
        {"stated", cfg.addressing_stated},
        {"external", st.external},
        {"owned", st.owned},
        {"host_owns", st.host_owns},
        {"f_owns", st.f_owns},
    };
  }

  static auto RenameNote(const json& pending) -> std::string {
    if (pending.empty()) return "";
    std::string names;
    std::string first_now;
    for (const auto& p : pending) {
      names += (names.empty() ? "" : ", ") +
               p.value("interface", "") + " (currently " +
               p.value("current_name", "?") + ")";
      if (first_now.empty()) first_now = p.value("current_name", "");
    }
    return std::format(
        "PENDING RENAME: {}. Until the rename happens those names "
        "match no device, so every generated file that mentions them "
        "binds nothing — dnsmasq will start cleanly and answer on "
        "loopback. Either reboot, or apply the rename now:\n"
        "  udevadm control --reload\n"
        "  ip link set {} down\n"
        "  udevadm trigger --action=add /sys/class/net/{}\n"
        "Then `show system` must read PRESENT: yes before this "
        "configuration is doing anything.",
        names, first_now.empty() ? "<port>" : first_now,
        first_now.empty() ? "<port>" : first_now);
  }

  /// Record what the sweep actually did, by looking twice.
  ///
  /// A derived file whose interface left the model is not clutter:
  /// udev applies `.link` units in filename order, so a leftover whose
  /// name sorts first wins the rename for a MAC the current model
  /// pins elsewhere — and the port then never gets its configured
  /// name, with nothing logged anywhere.
  auto AddArtifactSweep(const sc::SystemConfig& cfg,
                        const std::vector<std::string>& before,
                        json* body) -> void {
    auto after = StaleNetworkdUnits(cfg);
    std::set<std::string> still(after.begin(), after.end());
    json removed = json::array();
    for (const auto& p : before) {
      if (still.count(p) == 0) removed.push_back(p);
    }
    (*body)["removed"] = removed;
    (*body)["leftover"] = after;
  }

  auto HandleApplySystem(const proto::Request& req)
      -> proto::Response {
    if (candidate_.active && candidate_.system) {
      return MakeErr(req.id, "system_staged",
          std::format(
              "this session holds {} staged system edit(s), which "
              "`apply system` does not look at: it applies the file. "
              "Nothing was applied",
              candidate_.system_edits.size()),
          "`apply system confirmed [minutes]` applies the staged "
          "edits with a confirm window; `discard system` drops them");
    }
    sc::SystemConfig cfg;
    std::optional<proto::Response> fail;
    if (!LoadSystem(req, &cfg, &fail)) return *fail;

    auto result = ValidateSystem(cfg);
    if (result.HasErrors()) {
      return MakeOk(req.id, {
          {"config", SystemConfigPath()},
          {"ok", false},
          {"applied", false},
          {"diagnostics", DiagsToJson(result.diagnostics)},
      });
    }

    const auto [plain_args, comment] = SplitComment(req.args);
    bool force = !plain_args.empty() && plain_args[0] == "force";
    if (auto no = SystemGate(req, false, "0", comment, false)) return *no;
    auto stale_before = StaleNetworkdUnits(cfg);

    // Prefer f-confd: one writer, a recorded revision, and a box that
    // can be rolled back to a named configuration afterwards.
    if (auto denied = ConfdDenied(req.id)) return *denied;
    if (ConfdAvailable()) {
      const auto before = ServiceStatesNow(cfg);
      auto sid = StageSystemConfig(req, force);
      if (!sid) return sid.error();
      auto committed = ConfdRequest(req, "commit", {}, *sid,
                                    std::chrono::seconds(30));
      if (!committed) {
        DropConfdSession(req, *sid);
        return MakeErr(req.id, "confd_error", committed.error());
      }
      if (committed->status != proto::ResponseStatus::Ok) {
        DropConfdSession(req, *sid);
        return MakeErr(req.id, "apply_failed",
            committed->error ? committed->error->message
                             : "f-confd refused the apply",
            "the running configuration is unchanged");
      }
      auto body = ParseKv(std::string(committed->data.begin(),
                                      committed->data.end()));
      body["config"] = SystemConfigPath();
      body["ok"] = true;
      body["applied"] = true;
      body["via"] = "f-confd";
      body["addressing"] = AddressingJson(cfg);
      body["note"] =
          "applied without a confirm window — use `apply system "
          "confirmed <minutes>` when the change could cut your "
          "own access";
      AddArtifactSweep(cfg, stale_before, &body);
      auto pending = PendingRenames(cfg);
      body["pending"] = pending;
      body["pending_note"] = RenameNote(pending);
      body["diagnostics"] = DiagsToJson(result.diagnostics);
      // f-confd reconciled the units; this asks systemd what came of
      // it, and an apply whose service is not running is an error
      // rather than a success with a quiet column. Nothing is marked
      // changed: the restart was f-confd's and is already done.
      if (!ReportServiceUnits(cfg, false, false, &body,
                              before)) {
        return MakeErr(req.id, "service_not_running",
            std::format(
                "the system configuration is live (revision {}), but "
                "a service it binds is NOT running: {}",
                body.value("commit_id", "?"),
                body["services_note"].get<std::string>()),
            "`show services` reads systemd and the kernel; "
            "`journalctl -u <unit>` says why");
      }
      return MakeOk(req.id, body);
    }

    sc::NetworkdOptions net_opts;
    net_opts.dir = cfg_.networkd_dir;
    net_opts.refuse_on_drift = !force;
    auto net = sc::ApplyNetworkd(cfg, net_opts);
    if (!net) {
      return MakeErr(req.id, "drift", net.error(),
                     "re-run with `apply system force` to discard "
                     "the edit");
    }

    json written = json::array();
    for (const auto& p : net->changed) written.push_back(p);
    json removed = json::array();
    for (const auto& p : net->removed) removed.push_back(p);
    json conflicts = json::array();
    for (const auto& p : net->conflicts) conflicts.push_back(p);
    auto pending = PendingRenames(cfg);
    auto pending_note = RenameNote(pending);

    // Said on every direct apply, because it is the difference
    // between "the files are right" and "the box is running them".
    // No `networkctl reload` advice when f wrote no unit to adopt:
    // on a host that addresses its own ports, telling the operator to
    // reload networkd is telling them to do the thing this mode
    // exists to keep f from doing.
    const std::string kDirectNote =
        net->changed.empty()
            ? "f-confd is not running: no revision was recorded and "
              "no revert timer is armed"
            : "f-confd is not running: no revision was recorded, no "
              "revert timer is armed, and nothing was reloaded — run "
              "`networkctl reload` to adopt the new units";

    auto plan = sc::PlanDnsmasq(cfg);
    bool dnsmasq_changed = false;
    json dhcp_on = json::array();
    std::string note = kDirectNote;
    if (!plan.needed) {
      note = "no service is bound to any zone; dnsmasq is not "
             "needed. " + kDirectNote;
    } else {
      sc::DnsmasqOptions dm_opts;
      dm_opts.conf_path = cfg_.dnsmasq_conf;
      dm_opts.refuse_on_drift = !force;
      auto dm = sc::ApplyDnsmasq(cfg, dm_opts);
      if (!dm) {
        const char* code =
            dm.error().code == sc::BackendError::kDrift ? "drift"
            : dm.error().code == sc::BackendError::kToolMissing
                ? "tool_missing"
                : "rejected";
        return MakeErr(req.id, code, dm.error().message);
      }
      if (dm->changed) written.push_back(dm->conf_path);
      dnsmasq_changed = dm->changed;
      dhcp_on = dm->plan.dhcp_interfaces;
    }

    json body = {
        {"config", SystemConfigPath()},
        {"ok", true},
        {"applied", true},
        {"via", "direct"},
        {"addressing", AddressingJson(cfg)},
        {"activated", false},
        {"written", written},
        {"removed", removed},
        {"leftover", conflicts},
        {"pending", pending},
        {"pending_note", pending_note},
        {"dhcp_on", dhcp_on},
        {"note", note},
        {"diagnostics", DiagsToJson(result.diagnostics)},
    };
    // No f-confd, so this process is the apply: it owns the lifecycle
    // of the units the model implies, including stopping one the model
    // no longer binds anywhere. `plan.needed` being false is exactly
    // that case and is reconciled the same way, not skipped — a box
    // that goes on serving DHCP after `no dhcp` is the same defect as
    // one that never starts, pointed the other way.
    if (!ReportServiceUnits(cfg, true, dnsmasq_changed, &body)) {
      return MakeErr(req.id, "service_not_running",
          std::format(
              "the system configuration was written to {} and a "
              "service it binds is NOT running: {}",
              SystemConfigPath(),
              body["services_note"].get<std::string>()),
          "`show services` reads systemd and the kernel; "
          "`journalctl -u <unit>` says why");
    }
    return MakeOk(req.id, body);
  }
};

}  // namespace

auto IsRefusal(const proto::Response& resp) -> bool {
  if (resp.status == proto::ResponseStatus::Error) return true;
  if (resp.data.empty()) return false;
  const auto j = json::parse(resp.data.begin(), resp.data.end(),
                             nullptr, false);
  if (j.is_discarded() || !j.is_object()) return false;
  // Only an explicit false counts. A payload with no verdict field at
  // all is a `show`, and absence is not refusal.
  for (const char* key : {"ok", "applied"}) {
    auto it = j.find(key);
    if (it != j.end() && it->is_boolean() && !it->get<bool>()) {
      return true;
    }
  }
  return false;
}

auto NewFLocalTransport(const FLocalConfig& cfg)
    -> std::expected<
        std::unique_ptr<cli::transport::Transport>,
        cli::Error<cli::transport::TransportError>> {
  auto tx = std::make_unique<FLocalTransport>(cfg);
  return std::unique_ptr<cli::transport::Transport>(
      std::move(tx));
}

}  // namespace einheit::adapters::fw
