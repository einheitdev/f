/// @file conntrack_page.cc
/// @brief Traffic, Connections: timeouts by kind, fill level, forget.

#include "adapters/fw/conntrack_page.h"

#include <arpa/inet.h>

#include <algorithm>
#include <format>
#include <set>
#include <utility>

#include "adapters/fw/console.h"

namespace einheit::adapters::fw {
namespace {

using nlohmann::json;

auto Int(const json& j, const char* key) -> std::int64_t {
  const auto it = j.find(key);
  return it != j.end() && it->is_number_integer()
             ? it->get<std::int64_t>()
             : 0;
}

// A posted field: a string, or a number somebody sent as one.
auto Word(const json& j, const char* key) -> std::string {
  const auto it = j.find(key);
  if (it == j.end()) return {};
  if (it->is_string()) return it->get<std::string>();
  if (it->is_number_integer()) return std::to_string(it->get<std::int64_t>());
  return {};
}

auto Digits(const std::string& s) -> bool {
  return !s.empty() && s.size() <= 9 &&
         s.find_first_not_of("0123456789") == std::string::npos;
}

auto IsAddress(const std::string& s) -> bool {
  unsigned char buf[sizeof(in6_addr)];
  return inet_pton(AF_INET, s.c_str(), buf) == 1 ||
         inet_pton(AF_INET6, s.c_str(), buf) == 1;
}

// `10.0.0.2:40000`, or `[2001:db8::1]:443`, as the CLI takes them.
auto EndpointWords(const std::string& addr, std::int64_t port)
    -> std::string {
  if (port == 0) return addr;
  return addr.find(':') != std::string::npos
             ? std::format("[{}]:{}", addr, port)
             : std::format("{}:{}", addr, port);
}

// A share of a table to two places below one percent, to none above:
// 4 of 65,536 is neither "0%" nor "0.00%".
auto Percent(std::int64_t entries, std::int64_t capacity) -> std::string {
  if (capacity <= 0) return "0";
  const double p = 100.0 * static_cast<double>(entries) /
                   static_cast<double>(capacity);
  if (entries > 0 && p < 0.01) return "under 0.01";
  if (entries > 0 && p < 1.0) return std::format("{:.2f}", p);
  return std::format("{:.0f}", p);
}

}  // namespace

auto ConnKinds() -> const std::vector<ConnKindInfo>& {
  static const std::vector<ConnKindInfo> kinds = {
      {"tcp_established", "tcp-established",
       "TCP past its handshake, neither end closed"},
      {"tcp_opening", "tcp-opening",
       "TCP, a SYN its sender has not followed up"},
      {"tcp_closing", "tcp-closing", "TCP, one end sent a FIN"},
      {"tcp_closed", "tcp-closed", "TCP, a FIN from each end or a RST"},
      {"udp", "udp", "UDP seen one way"},
      {"udp_stream", "udp-stream", "UDP seen both ways, or translated"},
      {"icmp", "icmp", "ICMP and ICMPv6"},
      {"other", "other", "every other protocol"},
  };
  return kinds;
}

auto ConnKindWord(std::string kind) -> std::string {
  std::replace(kind.begin(), kind.end(), '_', '-');
  return kind;
}

auto IdleSpanWords(std::int64_t seconds) -> std::string {
  if (seconds < 0) seconds = 0;
  if (seconds != 0 && seconds % 86400 == 0) {
    return std::format("{}d", seconds / 86400);
  }
  if (seconds != 0 && seconds % 3600 == 0) {
    return std::format("{}h", seconds / 3600);
  }
  if (seconds != 0 && seconds % 60 == 0) {
    return std::format("{}m", seconds / 60);
  }
  return std::format("{}s", seconds);
}

auto ConntrackSettingsView(const json& ct) -> json {
  json out = {{"known", false}};
  if (!ct.is_object() || !ct.contains("timeouts") ||
      !ct["timeouts"].is_object()) {
    return out;
  }
  out["known"] = true;
  // The longest timeout a form takes: its fields say so, and refuse
  // more where they are typed.
  out["most_s"] = kConnTimeoutMostS;
  out["enabled"] = ct.value("enabled", false);
  const bool marks = ct.value("marks", true);
  out["marks"] = marks;
  out["gc_interval_s"] = Int(ct, "gc_interval_s");
  const auto scale =
      ct.contains("pressure_scale") ? Int(ct, "pressure_scale") : 1000;
  json kinds = json::array();
  for (const auto& k : ConnKinds()) {
    const auto set = Int(ct["timeouts"], k.key);
    auto now = set;
    // What fd applies to a bundle whose datapath cannot tell an
    // established flow from a SYN: fd's own number, in `timeout_s`.
    if (!marks && std::string(k.key) == "tcp_established" &&
        ct.contains("timeout_s")) {
      now = std::min(now, Int(ct, "timeout_s"));
    }
    now = now * scale / 1000;
    kinds.push_back({{"key", k.key},
                     {"name", k.name},
                     {"what", k.what},
                     {"set_s", set},
                     {"set", IdleSpanWords(set)},
                     {"now_s", now},
                     {"now", IdleSpanWords(now)},
                     {"shortened", now != set}});
  }
  out["kinds"] = std::move(kinds);

  const auto entries = Int(ct, "entries");
  const auto capacity = Int(ct, "capacity");
  const auto entries6 = Int(ct, "entries6");
  const auto capacity6 = Int(ct, "capacity6");
  const bool full = (capacity > 0 && entries >= capacity) ||
                    (capacity6 > 0 && entries6 >= capacity6);
  std::string pressure;
  const char* state = "good";
  if (full) {
    state = "bad";
    pressure = "The table is full: a new flow is not tracked, and a "
               "stateful policy drops its answers.";
  } else if (scale < 1000) {
    state = "warn";
    pressure = std::format(
        "The table is more than 60% full: every idle timeout is at {}% "
        "of what is set until it is not.",
        scale / 10);
  }
  out["fill"] = {
      {"entries", entries},
      {"capacity", capacity},
      {"percent", Percent(entries, capacity)},
      {"state", state},
      {"words", capacity > 0
                    ? std::format("{} of {} flows ({}%)",
                                  FormatCount(static_cast<uint64_t>(entries)),
                                  FormatCount(
                                      static_cast<uint64_t>(capacity)),
                                  Percent(entries, capacity))
                    : std::format("{} flows", FormatCount(static_cast<uint64_t>(
                                                  entries)))},
      {"pressure", pressure},
      {"v6", capacity6 > 0
                 ? std::format("{} of {} IPv6 ({}%)",
                               FormatCount(static_cast<uint64_t>(entries6)),
                               FormatCount(static_cast<uint64_t>(capacity6)),
                               Percent(entries6, capacity6))
                 : std::string()}};
  return out;
}

auto ConntrackEdits(const json& ct, const json& form)
    -> std::expected<std::vector<ConnTimeoutEdit>, std::string> {
  if (!ct.is_object() || !ct.contains("timeouts") ||
      !ct["timeouts"].is_object()) {
    return std::unexpected(std::string(
        "fd did not say what the timeouts are now, so nothing was "
        "changed"));
  }
  std::set<std::string> known;
  std::vector<ConnTimeoutEdit> out;
  for (const auto& k : ConnKinds()) {
    known.insert(k.key);
    const auto text = Word(form, k.key);
    if (text.empty()) continue;
    if (!Digits(text)) {
      return std::unexpected(std::format(
          "{}: '{}' is not a whole number of seconds", k.name, text));
    }
    const auto seconds = std::stoll(text);
    if (seconds < 1 || seconds > kConnTimeoutMostS) {
      return std::unexpected(std::format(
          "{}: {} is not from 1 to {} seconds (thirty days)", k.name,
          seconds, kConnTimeoutMostS));
    }
    const auto was = Int(ct["timeouts"], k.key);
    if (seconds != was) out.push_back({k.key, k.name, seconds, was});
  }
  if (form.is_object()) {
    for (const auto& [key, value] : form.items()) {
      if (!known.contains(key)) {
        return std::unexpected(
            std::format("'{}' is not a kind of flow", key));
      }
    }
  }
  if (out.empty()) {
    return std::unexpected(std::string(
        "nothing to change: every timeout is what fd has already"));
  }
  return out;
}

auto ForgetRequest(const json& body)
    -> std::expected<json, std::string> {
  if (!body.is_object()) {
    return std::unexpected(std::string("which flow?"));
  }
  if (body.contains("all")) {
    if (!body["all"].is_boolean() || !body["all"].get<bool>() ||
        Word(body, "confirm") != kForgetAllWord) {
      return std::unexpected(std::format(
          "forgetting every flow cuts every open connection through a "
          "stateful policy, yours included: type '{}' to do it",
          kForgetAllWord));
    }
    return json{{"all", true}};
  }
  const auto proto = Word(body, "proto");
  if (proto.empty() || proto.size() > 12 ||
      proto.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789") !=
          std::string::npos) {
    return std::unexpected(std::string(
        "which flow? A protocol, two addresses and two ports, as a row "
        "of the list carries them"));
  }
  json out = {{"proto", proto}};
  for (const auto& [addr_key, port_key] :
       {std::pair{"src", "src_port"}, std::pair{"dst", "dst_port"}}) {
    const auto addr = Word(body, addr_key);
    if (!IsAddress(addr)) {
      return std::unexpected(
          std::format("'{}' is not an address", addr));
    }
    const auto port = Word(body, port_key);
    if (!port.empty() && (!Digits(port) || std::stoll(port) > 65535)) {
      return std::unexpected(std::format("'{}' is not a port", port));
    }
    out[addr_key] = addr;
    out[port_key] = port.empty() ? 0 : std::stoi(port);
  }
  return out;
}

auto ForgetWords(const json& request) -> std::string {
  if (request.value("all", false)) return "every flow";
  return std::format(
      "{} {} {}", request.value("proto", std::string()),
      EndpointWords(request.value("src", std::string()),
                    request.value("src_port", 0)),
      EndpointWords(request.value("dst", std::string()),
                    request.value("dst_port", 0)));
}

}  // namespace einheit::adapters::fw
