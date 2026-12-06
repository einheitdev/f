/// @file ui_console_fixture.h
/// @brief What fd 0.15.1 answered on a box with two XDP zones and one
/// recording endpoints zone, cut down, for the console's tests.

#ifndef TESTS_SUPPORT_UI_CONSOLE_FIXTURE_H_
#define TESTS_SUPPORT_UI_CONSOLE_FIXTURE_H_

#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/console.h"

namespace einheit::adapters::fw::fixture {

using json = nlohmann::json;

inline constexpr const char* kSha =
    "f6bab8fbf9d4fcf5983c95dde0e04dee5f8ff3bdf28be0fe9c763ebc3b6a191f";

inline auto Ok(json body) -> FdAnswer {
  FdAnswer a;
  a.ok = true;
  a.body = std::move(body);
  return a;
}

inline auto Down(const std::string& why = "fd is not answering")
    -> FdAnswer {
  FdAnswer a;
  a.error = why;
  return a;
}

inline auto Status() -> json {
  return json::parse(R"({
    "connected": true,
    "fd_version": "0.15.1", "fd_git_sha": "c43eb3f6989d",
    "fd_build_type": "Release", "pid": 5454, "uptime_s": 3700,
    "log_level": "info", "autoreload": true, "autoreload_interval_s": 5,
    "autoreload_source": "/etc/f/rules.fw",
    "policy_unconfirmed": false,
    "bundle": {"current": "v1", "running": "v1", "last_known_good": "v1",
               "degraded": false, "reason": "",
               "failure_policy": "fallback"},
    "conntrack": {"enabled": true, "entries": 4, "entries6": 1,
                  "timeout_s": 300},
    "nat": {"enabled": false, "entries": 0},
    "process": {"resident_bytes": 10485760},
    "route": {"forwarding_reason": "reload: datapath armed"},
    "reloads": {"ok": 1, "failed": 0, "compiles": 1, "compile_failed": 0,
                "last_attempt_s": 1000, "last_ok_s": 1000,
                "last_compile_ms": 356.8, "last_load_ms": 142.9,
                "last_error": ""}
  })");
}

inline auto Zones() -> json {
  return json::parse(R"([
    {"zone": "wan", "interfaces": ["eth0"], "attached": ["eth0"],
     "attached_count": 1, "xdp_mode": "native", "masquerades": false,
     "redirects_to": []},
    {"zone": "lan", "interfaces": ["lan0"], "attached": ["lan0"],
     "attached_count": 1, "xdp_mode": "native", "masquerades": false,
     "redirects_to": []}
  ])");
}

inline auto Endpoints() -> json {
  return json::parse(R"({
    "mode": "tcx", "zones": ["guests"],
    "endpoints": [{"endpoint": "g1", "ifindex": 4, "ident": 100,
                   "zone": "guests", "mode": "tcx", "present": true,
                   "hooks": {"tc_ingress": {"attached": true}}}]
  })");
}

inline auto Counters(uint64_t wan_total = 298, uint64_t lan_dropped = 2)
    -> json {
  return {{"zones",
           json::array(
               {{{"zone", "wan"},
                 {"availability", "read"},
                 {"counters",
                  json::array({{{"name", "wan_total"},
                                {"packets", wan_total},
                                {"read", true},
                                {"slot", 0}}})}},
                {{"zone", "lan"},
                 {"availability", "read"},
                 {"counters",
                  json::array({{{"name", "lan_dropped"},
                                {"packets", lan_dropped},
                                {"read", true},
                                {"slot", 0}}})}}})}};
}

inline auto Tables(int banned = 3) -> json {
  return {{"tables",
           json::array({{{"name", "banned"},
                         {"kind", "ipv4"},
                         {"lifetime", "learned"},
                         {"count", banned},
                         {"max", 65536},
                         {"ttl_s", 600}}})}};
}

// Opcode 13 lists the XDP zones only: `guests` is an endpoints zone.
inline auto Rules(const std::string& sha = kSha) -> json {
  json j = json::parse(R"({
    "source": {"known": true, "name": "rules.fw",
               "path": "/etc/f/rules.fw", "bytes": 1498},
    "zones": [{"zone": "wan", "availability": "listed",
      "default": {"action": "drop", "line": 9, "stated": true},
      "rules": [
        {"action": "count wan_total", "line": 4, "text": "count wan_total"},
        {"action": "drop", "line": 5, "text": "drop if pkt.src_ip in banned"},
        {"action": "allow", "line": 6,
         "text": "allow if pkt.proto == tcp and pkt.dst_port == 22"},
        {"action": "allow", "line": 7, "text": "allow if pkt.proto == icmp"}
      ]}]
  })");
  j["source"]["sha256"] = sha;
  return j;
}

// A source file whose line 5 is the `banned` rule and line 14 the
// guests' SSH rule, as the events below name them.
inline auto Source(const std::string& sha = kSha) -> PolicySource {
  PolicySource s;
  s.readable = true;
  s.sha256 = sha;
  s.lines = {"table banned { kind = ipv4 max = 65536 ttl = 600 }",
             "zone wan = [eth0]",
             "@xdp(wan)",
             "count wan_total",
             "drop if pkt.src_ip in banned",
             "allow if pkt.proto == tcp and pkt.dst_port == 22",
             "allow if pkt.proto == icmp",
             "",
             "default drop",
             "",
             "# What a guest sends.",
             "@tc_ingress(guests)",
             "allow if pkt.proto == icmp",
             "drop if pkt.proto == tcp and pkt.dst_port == 22",
             "default drop"};
  return s;
}

inline auto Event(uint64_t seq, int64_t time_s, const std::string& src,
                  int dport, const std::string& rule, int line,
                  const std::string& zone = "guests") -> json {
  return {{"seq", seq},
          {"time_ns", time_s * 1'000'000'000LL + 412'000'000LL},
          {"zone", zone},
          {"hook", "tc_ingress"},
          {"rule_index", rule.starts_with("default") ? -1 : 3},
          {"rule", rule},
          {"line", line},
          {"policy_id", 4139432187U},
          {"policy_match", rule.empty() ? "differs" : "match"},
          {"ifindex", 4},
          {"endpoint", "g1"},
          {"ident", 100},
          {"family", 4},
          {"proto", "tcp"},
          {"src", src},
          {"dst", "10.9.1.1"},
          {"src_port", 44334},
          {"dst_port", dport}};
}

inline auto Drops(json events, uint64_t next, uint64_t recorded,
                  bool enabled = true) -> json {
  return {{"enabled", enabled},
          {"events", std::move(events)},
          {"next", next},
          {"stats", enabled ? json{{"recorded", recorded},
                                   {"suppressed", 0},
                                   {"lost", 0}}
                            : json::object()},
          {"evicted", 0},
          {"decode_errors", 0}};
}

inline auto Iface(const std::string& name, uint64_t rx_packets,
                  uint64_t rx_bytes) -> IfaceSample {
  IfaceSample s;
  s.name = name;
  s.present = true;
  s.operstate = "up";
  s.speed_mbps = 10000;
  s.rx_packets = rx_packets;
  s.rx_bytes = rx_bytes;
  return s;
}

/// A tick on a healthy box at wall time `now_s`. Counters and
/// interface totals grow with time, so two ticks give rates: 1000
/// packets and 125 kB a second on each port, 50 a second on wan_total.
inline auto Tick(int64_t now_s) -> SampleInput {
  SampleInput in;
  in.now_s = now_s;
  in.mono_s = static_cast<double>(now_s);
  in.status = Status();
  in.zones = Ok(Zones());
  in.counters = Ok(Counters(static_cast<uint64_t>(now_s) * 50, 2));
  in.tables = Ok(Tables());
  in.endpoints = Ok(Endpoints());
  in.drops = Ok(Drops(json::array(), 0, 0));
  const auto n = static_cast<uint64_t>(now_s);
  in.ifaces = {Iface("eth0", n * 1000, n * 125000),
               Iface("lan0", n * 1000, n * 125000),
               Iface("g1", n * 1000, n * 125000)};
  return in;
}

/// The first tick: with the rules and the source file, as the sampler
/// sends them when `WantsRules` says so.
inline auto FirstTick(int64_t now_s) -> SampleInput {
  auto in = Tick(now_s);
  in.rules = Ok(Rules());
  in.source = Source();
  return in;
}

/// A tick with fd gone.
inline auto DownTick(int64_t now_s,
                     const std::string& why = "fd is not running (no "
                                              "control socket at "
                                              "/run/f/control.sock)")
    -> SampleInput {
  SampleInput in;
  in.now_s = now_s;
  in.mono_s = static_cast<double>(now_s);
  in.status = {{"connected", false}, {"error", why}};
  in.zones = Down(why);
  in.counters = Down(why);
  in.tables = Down(why);
  in.endpoints = Down(why);
  in.drops = Down(why);
  return in;
}

}  // namespace einheit::adapters::fw::fixture

#endif  // TESTS_SUPPORT_UI_CONSOLE_FIXTURE_H_
