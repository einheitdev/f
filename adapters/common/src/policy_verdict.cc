/// @file policy_verdict.cc
/// @brief A packet in words as a `.pkt` case, and the interpreter's
/// answer read back. See policy_verdict.h.

#include "adapters/fw/policy_verdict.h"

#include <algorithm>
#include <charconv>
#include <format>
#include <regex>

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

struct Endpoint {
  std::string address;
  int port = 0;
};

/// `10.0.0.1`, `10.0.0.1:443`, `2001:db8::1`, `[2001:db8::1]:443`.
auto ParseEndpoint(const std::string& text)
    -> std::expected<Endpoint, std::string> {
  Endpoint out;
  std::string port;
  if (!text.empty() && text.front() == '[') {
    const auto close = text.find(']');
    if (close == std::string::npos) {
      return std::unexpected(
          std::format("'{}' opens a bracket and does not close it", text));
    }
    out.address = text.substr(1, close - 1);
    if (close + 1 < text.size()) {
      if (text[close + 1] != ':') {
        return std::unexpected(std::format(
            "'{}': after the bracket comes `:<port>`", text));
      }
      port = text.substr(close + 2);
    }
  } else if (std::count(text.begin(), text.end(), ':') == 1) {
    out.address = text.substr(0, text.find(':'));
    port = text.substr(text.find(':') + 1);
  } else {
    out.address = text;
  }
  const bool v6 = out.address.find(':') != std::string::npos;
  if (out.address.empty() ||
      out.address.find_first_not_of(v6 ? "0123456789abcdefABCDEF:."
                                       : "0123456789.") !=
          std::string::npos ||
      (!v6 && std::count(out.address.begin(), out.address.end(), '.') !=
                  3)) {
    return std::unexpected(std::format(
        "'{}' is not an address (10.0.0.7, 10.0.0.7:443, "
        "[2001:db8::7]:443)",
        text));
  }
  if (!port.empty()) {
    const auto* end = port.data() + port.size();
    const auto r = std::from_chars(port.data(), end, out.port);
    if (r.ec != std::errc() || r.ptr != end || out.port < 1 ||
        out.port > 65535) {
      return std::unexpected(
          std::format("'{}' is not a port (1 to 65535)", port));
    }
  }
  return out;
}

auto LineOf(std::string_view source, int line) -> std::string {
  std::size_t at = 0;
  for (int n = 1; n < line; ++n) {
    at = source.find('\n', at);
    if (at == std::string_view::npos) return {};
    ++at;
  }
  const auto end = source.find('\n', at);
  auto text = std::string(source.substr(
      at, end == std::string_view::npos ? std::string_view::npos
                                        : end - at));
  const auto first = text.find_first_not_of(" \t");
  return first == std::string::npos ? std::string() : text.substr(first);
}

}  // namespace

auto VerdictUsage() -> std::string {
  return "show verdict <zone> tcp|udp|icmp from <address>[:<port>] to "
         "<address>[:<port>] [sni <name> | host <name>]";
}

auto VerdictNameArgs(const VerdictQuery& q) -> std::vector<std::string> {
  if (!q.sni.empty()) return {"--sni", q.sni};
  if (!q.host.empty()) return {"--host", q.host};
  return {};
}

auto ParseVerdictWords(const std::vector<std::string>& words)
    -> std::expected<VerdictQuery, std::string> {
  VerdictQuery q;
  if (words.size() < 2) {
    return std::unexpected(std::string(
        "a packet is a zone it arrives in, a protocol, and where it is "
        "from and to"));
  }
  q.zone = words[0];
  q.proto = words[1];
  if (q.proto != "tcp" && q.proto != "udp" && q.proto != "icmp") {
    return std::unexpected(std::format(
        "'{}' is not a protocol this can build a packet of: tcp, udp or "
        "icmp",
        q.proto));
  }
  bool have_from = false;
  bool have_to = false;
  for (std::size_t i = 2; i < words.size(); i += 2) {
    auto key = words[i];
    if (key.starts_with("--")) key = key.substr(2);
    if (key == "sni" || key == "host") {
      if (i + 1 >= words.size()) {
        return std::unexpected(std::format(
            "`{}` needs a name: `{} www.example.org`", key, key));
      }
      if (!q.sni.empty() || !q.host.empty()) {
        return std::unexpected(std::string(
            "a connection opens with one name: `sni <name>` for TLS or "
            "`host <name>` for HTTP, once"));
      }
      const auto& name = words[i + 1];
      if (name.empty() || name.size() > 253 ||
          name.find_first_not_of(
              "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
              "0123456789.-_") != std::string::npos) {
        return std::unexpected(std::format(
            "'{}' is not a name: letters, digits, `-` and dots", name));
      }
      (key == "sni" ? q.sni : q.host) = name;
      continue;
    }
    if (key != "from" && key != "to") {
      return std::unexpected(std::format("unexpected '{}'", key));
    }
    if (i + 1 >= words.size()) {
      return std::unexpected(std::format("`{}` needs an address", key));
    }
    auto ep = ParseEndpoint(words[i + 1]);
    if (!ep) return std::unexpected(ep.error());
    if (key == "from") {
      q.src = ep->address;
      q.src_port = ep->port;
      have_from = true;
    } else {
      q.dst = ep->address;
      q.dst_port = ep->port;
      have_to = true;
    }
  }
  if (!have_from || !have_to) {
    return std::unexpected(std::string(
        "the packet needs both ends: `from <address>` and `to "
        "<address>`"));
  }
  if ((q.src.find(':') != std::string::npos) !=
      (q.dst.find(':') != std::string::npos)) {
    return std::unexpected(std::string(
        "one address is IPv4 and the other IPv6: a packet is one or "
        "the other"));
  }
  if (q.proto != "icmp" && q.dst_port == 0) {
    return std::unexpected(std::format(
        "a {} packet goes to a port: `to {}:<port>`", q.proto, q.dst));
  }
  if (q.proto == "icmp" && (q.src_port != 0 || q.dst_port != 0)) {
    return std::unexpected(std::string("icmp has no ports"));
  }
  if (!q.host.empty() && q.proto != "tcp") {
    return std::unexpected(std::string(
        "a Host is asked of an HTTP request, which runs on TCP: `tcp` "
        "with `host`"));
  }
  if (!q.sni.empty() && q.proto != "tcp" && q.proto != "udp") {
    return std::unexpected(std::string(
        "a server name is asked of a TLS ClientHello, on TCP, or of a "
        "QUIC connection's Initial packets (HTTP/3), on UDP: `tcp` or "
        "`udp` with `sni`"));
  }
  return q;
}

auto VerdictCase(const VerdictQuery& q, const json& tables) -> std::string {
  const bool v6 = q.src.find(':') != std::string::npos;
  std::string builder = q.proto + (v6 ? "6" : "");
  builder += std::format("(src_ip=\"{}\", dst_ip=\"{}\"", q.src, q.dst);
  if (q.proto != "icmp") {
    // Not named: a port a client would pick.
    builder += std::format(", src_port={}, dst_port={}",
                           q.src_port == 0 ? 40000 : q.src_port,
                           q.dst_port);
    if (q.proto == "tcp") builder += ", syn=true";
  }
  builder += ")";
  // JSON is YAML: the case is written as one, so no address or table
  // name needs quoting rules of its own.
  json doc = {{"name", "show verdict"},
              {"ingress_zone", q.zone},
              {"test_packet", {{"builder", builder}}},
              {"expected", {{"bpf_action", "allow"}}}};
  if (tables.is_object() && !tables.empty()) doc["table_data"] = tables;
  return doc.dump(2) + "\n";
}

auto ParseVerdict(std::string_view output, std::string_view source,
                  const std::vector<::f::policy::Segment>& segments)
    -> json {
  static const std::regex kLine(R"(^(\w+) \((.*)\)\s*$)");
  static const std::regex kRule(
      R"(rule (\d+) at line (\d+)(?: of ([A-Za-z0-9_./-]+))?)");
  static const std::regex kDefault(
      R"(default \w+ at line (\d+)(?: of ([A-Za-z0-9_./-]+))?)");
  std::string first(output.substr(0, output.find('\n')));
  std::smatch m;
  if (!std::regex_match(first, m, kLine)) {
    return {{"ok", false}, {"text", std::string(output)}};
  }
  // The interpreter says it as the datapath would (`XDP_DROP`,
  // `TC_ACT_OK`); a person asked whether it is let through.
  const std::string raw = m[1];
  std::string action = raw;
  if (raw.ends_with("PASS") || raw.ends_with("_OK") || raw == "allow") {
    action = "allow";
  } else if (raw.ends_with("DROP") || raw.ends_with("SHOT") ||
             raw == "drop") {
    action = "drop";
  } else if (raw == "XDP_TX" || raw == "reject") {
    // The one thing the policy sends back out of the port a packet
    // came in by: the answer of a `reject` (a TCP RST, an ICMP
    // unreachable).
    action = "reject";
  }
  json out = {{"ok", true},
              {"action", action},
              {"datapath", raw},
              {"text", first},
              {"decided_by", "other"},
              {"line", 0},
              {"statement", ""},
              {"why", m[2].str()}};
  const std::string why = m[2];
  std::smatch r;
  std::string file;
  if (std::regex_search(why, r, kRule)) {
    out["decided_by"] = "rule";
    out["line"] = std::stoi(r[2]);
    file = r[3];
  } else if (std::regex_search(why, r, kDefault)) {
    out["decided_by"] = "default";
    out["line"] = std::stoi(r[1]);
    file = r[2];
  } else if (why.find("no rule matched") != std::string::npos) {
    out["decided_by"] = "fallthrough";
  }
  int doc_line = out["line"].get<int>();
  if (!file.empty()) {
    out["file"] = file;
    // A file's own line, wherever its run of the text is (main.fw is
    // cut where it imports).
    doc_line = ::f::policy::Assembled{"", segments}.LineOf(
        file, out["line"].get<int>());
  }
  if (doc_line > 0) out["statement"] = LineOf(source, doc_line);
  // What f-l7 makes of the connection, when its block holds it.
  constexpr std::string_view kL7 = "l7: ";
  std::size_t at = 0;
  while ((at = output.find('\n', at)) != std::string_view::npos) {
    ++at;
    if (output.substr(at).starts_with(kL7)) {
      const auto end = output.find('\n', at);
      auto l7 = json::parse(
          output.substr(at + kL7.size(),
                        end == std::string_view::npos
                            ? std::string_view::npos
                            : end - at - kL7.size()),
          nullptr, false);
      if (l7.is_object()) out["l7"] = std::move(l7);
      break;
    }
  }
  return out;
}

}  // namespace einheit::adapters::fw
