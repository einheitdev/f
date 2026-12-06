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
#include <netinet/in.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>
#include <sodium.h>
#include <spdlog/spdlog.h>
#include <zmq.hpp>

#include "einheit/ui/auth/gate.h"
#include "einheit/ui/route.h"
#include "einheit/ui/static_files.h"
#include "einheit/ui/stream.h"

#include "adapters/fw/console.h"
#include "adapters/fw/views.h"
#include "f/control_socket.h"
#include "f/protocol.h"
#include "f/types.h"

namespace einheit::adapters::fw {
namespace {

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
  if (a == "drop") return "bad";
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

auto AskDaemon(const std::string& fd_socket, f::Cmd cmd,
               std::string_view payload = {}) -> DaemonReply {
  DaemonReply out;
  if (auto why = f::CheckSocketFile(fd_socket);
      why != f::Reach::kReachable) {
    return Unreachable(fd_socket, why, std::move(out));
  }
  {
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
    sock.set(zmq::sockopt::rcvtimeo, 1000);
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
  std::ifstream f(path, std::ios::binary);
  if (!f) return out;
  std::ostringstream buf;
  buf << f.rdbuf();
  const auto text = buf.str();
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

class FwUiAdapter final : public ui::ProductUiAdapter {
 public:
  explicit FwUiAdapter(FwUiConfig cfg)
      : cfg_(std::move(cfg)),
        console_(ConsoleConfig{
            .hostname = Hostname(),
            .sample_ms = cfg_.sample_interval_ms,
        }) {}

  ~FwUiAdapter() override {
    sampler_stop_.store(true);
    if (sampler_.joinable()) sampler_.join();
    ui::SetLayoutMetaProvider({});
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
        {"/policy", "Policy", "policy.rules", "shield"},
        {"/counters", "Counters", "policy.counters", "list"},
        {"/zones", "Zones", "network.zones", "layers"},
        {"/interfaces", "Interfaces", "network.interfaces", "network"},
        {"/system", "System", "system", "monitor"},
    };
  }

  auto LoginInfo() const -> json { return console_.LoginInfo(); }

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
      return json{{"console",
                   console_.Shell(
                       who ? who->user : std::string(),
                       who ? ParseNavRole(ui::auth::RoleName(who->role))
                           : NavRole::kViewer)}};
    });
    ui::MountStatic(app, "/brand",
                    cfg_.assets_dir.empty()
                        ? std::string(EINHEIT_UI_ADAPTER_FW_ASSETS_DIR)
                        : cfg_.assets_dir);

    // One sample before the first page can be asked for, so no page
    // ever renders from nothing.
    SampleOnce(events);
    StartSampler(events);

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
    CROW_ROUTE(app, "/shell/live")
    ([this](const crow::request&) {
      crow::response r{200, console_.Live().dump()};
      r.set_header("Content-Type", "application/json; charset=utf-8");
      return r;
    });

    // -- Overview --
    CROW_ROUTE(app, "/")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/overview",
                  console_.Overview(Param(req, "range")), "Overview",
                  "overview", "overview", {"box", "overview"});
    });
    CROW_ROUTE(app, "/overview/part")
    ([eng, this](const crow::request& req) {
      const auto part = Param(req, "part");
      const char* fragment = part == "cells"    ? "fw/overview_cells"
                             : part == "byrule" ? "fw/overview_byrule"
                                                : "fw/overview_bottom";
      return Fragment(*eng, req, fragment,
                      console_.Overview(Param(req, "range")));
    });
    CROW_ROUTE(app, "/api/plot")
    ([this](const crow::request& req) {
      crow::response r{
          200, console_.Plot(Param(req, "which"), Param(req, "range"))
                   .dump()};
      r.set_header("Content-Type", "application/json; charset=utf-8");
      return r;
    });

    // -- Traffic: drops --
    CROW_ROUTE(app, "/traffic/drops")
    ([eng, this](const crow::request& req) {
      return Page(*eng, req, "fw/drops", console_.Drops(DropFilterOf(req)),
                  "Drops", "traffic.drops", "traffic",
                  {"box", "traffic", "drops"});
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
                  {"box", "traffic", "connections"});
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

    // -- System --
    CROW_ROUTE(app, "/system")
    ([eng, this](const crow::request& req) {
      const auto who = ui::auth::CurrentPrincipal();
      return Page(*eng, req, "fw/system",
                  console_.System(
                      who ? who->user : std::string(),
                      who ? std::string(ui::auth::RoleName(who->role))
                          : std::string()),
                  "System", "system", "system", {"box", "system"});
    });

    // -- Interfaces --
    CROW_ROUTE(app, "/interfaces")
    ([eng, this](const crow::request& req) {
      auto ifaces = GatherInterfaces();
      for (auto& iface : ifaces) {
        iface["state_semantic"] =
            StateSemantic(iface.value("state", ""));
        auto addrs =
            iface.value("addresses", json::array());
        std::string addr_str;
        for (const auto& a : addrs) {
          if (!addr_str.empty()) addr_str += ", ";
          addr_str += a.get<std::string>();
        }
        iface["addr_str"] =
            addr_str.empty() ? "-" : addr_str;
      }
      return Classic(*eng, req, "fw/interfaces",
                     {{"interfaces", ifaces}}, "Interfaces",
                     "network.interfaces", "network",
                     {"box", "network", "interfaces"});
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
      return Classic(*eng, req, "fw/policy", data, "Policy",
                     "policy.rules", "policy", {"box", "policy", "rules"});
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
  Console console_;
  std::atomic<bool> sampler_stop_{false};
  std::jthread sampler_;
  // When the policy source was last read, and which file that was.
  std::string source_path_;
  std::filesystem::file_time_type source_mtime_{};

  static auto Moved(const char* to) -> crow::response {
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
  static auto Page(const ui::render::TemplateEngine& eng,
                   const crow::request& req, const char* fragment,
                   json data, const char* title, const char* active,
                   const char* section, std::vector<std::string> crumbs)
      -> crow::response {
    ui::RenderArgs args;
    args.fragment = fragment;
    args.layout = "console";
    args.data = std::move(data);
    args.meta = {{"title", title},
                 {"active", active},
                 {"section", section},
                 {"crumbs", std::move(crumbs)}};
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
    return console_.Connections(
        AskDaemon(cfg_.fd_socket, f::Cmd::kGetConntrack), RowFilterOf(req),
        MonoNs());
  }

  auto NatData(const crow::request& req) -> json {
    return console_.Nat(AskDaemon(cfg_.fd_socket, f::Cmd::kGetNat),
                        RowFilterOf(req));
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

auto FwLoginInfo(const ui::ProductUiAdapter& adapter) -> json {
  const auto* fw = dynamic_cast<const FwUiAdapter*>(&adapter);
  return fw != nullptr ? fw->LoginInfo() : json::object();
}

auto NewFwUiAdapter(FwUiConfig cfg)
    -> std::unique_ptr<ui::ProductUiAdapter> {
  return std::make_unique<FwUiAdapter>(std::move(cfg));
}

}  // namespace einheit::adapters::fw
