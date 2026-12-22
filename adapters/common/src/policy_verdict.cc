/// @file policy_verdict.cc
/// @brief A packet in words as a `.pkt` case, and the interpreter's
/// answer read back. See policy_verdict.h.

#include "adapters/fw/policy_verdict.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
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
  return "show verdict [<zone>] [tcp|udp|icmp] from <address>[:<port>] "
         "to <address>[:<port>][/<protocol>] [sni <name> | host <name>]";
}

auto VerdictNameArgs(const VerdictQuery& q) -> std::vector<std::string> {
  if (!q.sni.empty()) return {"--sni", q.sni};
  if (!q.host.empty()) return {"--host", q.host};
  return {};
}

auto ParseVerdictWords(const std::vector<std::string>& words)
    -> std::expected<VerdictQuery, std::string> {
  VerdictQuery q;
  const auto bare = [](std::string w) {
    if (w.starts_with("--")) w = w.substr(2);
    return w;
  };
  const auto is_key = [&bare](const std::string& w) {
    const auto k = bare(w);
    return k == "from" || k == "to" || k == "sni" || k == "host";
  };
  const auto is_proto = [](const std::string& w) {
    return w == "tcp" || w == "udp" || w == "icmp";
  };
  // `<zone> <proto> from .. to ..`, as ever; or, as `explain` asks it,
  // `from .. to <address>:<port>/<proto>`, the zone left to the box (the
  // caller finds the one the source arrives in) and the protocol said
  // with the port.
  std::size_t i = 0;
  if (i < words.size() && !is_key(words[i]) && !is_proto(words[i])) {
    q.zone = words[i++];
  }
  if (i < words.size() && !is_key(words[i])) {
    if (!is_proto(words[i])) {
      return std::unexpected(std::format(
          "'{}' is not a protocol this can build a packet of: tcp, udp "
          "or icmp",
          words[i]));
    }
    q.proto = words[i++];
  }
  if (i >= words.size()) {
    return std::unexpected(std::string(
        q.zone.empty() && q.proto.empty()
            ? "a packet is where it is from and to: `from <address> to "
              "<address>:<port>/tcp`, and the zone it arrives in if "
              "this box is not to find it"
            : "a packet is a zone it arrives in, a protocol, and where "
              "it is from and to"));
  }
  bool have_from = false;
  bool have_to = false;
  for (; i < words.size(); i += 2) {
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
    auto text = words[i + 1];
    // `to 203.0.113.9:443/tcp`: the protocol with the port.
    if (const auto slash = text.rfind('/');
        key == "to" && slash != std::string::npos) {
      const auto proto = text.substr(slash + 1);
      if (!is_proto(proto)) {
        return std::unexpected(std::format(
            "'{}' is not a protocol: `to <address>:<port>/tcp` (or udp, "
            "or icmp)",
            proto));
      }
      if (!q.proto.empty() && q.proto != proto) {
        return std::unexpected(std::format(
            "the packet is {} and the destination says {}: one protocol",
            q.proto, proto));
      }
      q.proto = proto;
      text = text.substr(0, slash);
    }
    auto ep = ParseEndpoint(text);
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
  if (q.proto.empty()) {
    return std::unexpected(std::format(
        "which protocol: `tcp`, `udp` or `icmp` before `from`, or `to "
        "{}:<port>/tcp`",
        q.dst));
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

auto VerdictCase(const VerdictQuery& q, const json& tables,
                 const json& answers, const std::vector<std::string>& box)
    -> std::string {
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
  // What the box's DNS-observed tables hold now, as they are listed.
  if (answers.is_object() && !answers.empty()) {
    doc["state"] = {{"dns", answers}};
  }
  // From an endpoint: its zone's @tc_ingress, run for it, with the
  // addresses its source check holds the packet to and its identity.
  if (q.endpoint) {
    doc["hook"] = "tc_ingress";
    if (!q.endpoint->addrs.empty()) {
      doc["endpoint_addrs"] = q.endpoint->addrs;
    }
    if (q.endpoint->ident) doc["endpoint_ident"] = *q.endpoint->ident;
  }
  // The box's own addresses, which `pkt.to_box` asks about.
  if (!box.empty()) {
    doc["box_addresses"] = box;
  }
  return doc.dump(2) + "\n";
}

auto KernelBoxAddresses() -> std::vector<std::string> {
  std::vector<std::string> out;
  ifaddrs* list = nullptr;
  if (::getifaddrs(&list) != 0) {
    return out;
  }
  for (auto* a = list; a != nullptr; a = a->ifa_next) {
    if (a->ifa_addr == nullptr) {
      continue;
    }
    std::array<char, INET6_ADDRSTRLEN> text{};
    const char* got = nullptr;
    // The kernel's sockaddr of the family it names, copied out rather
    // than cast.
    if (a->ifa_addr->sa_family == AF_INET) {
      sockaddr_in in{};
      std::memcpy(&in, a->ifa_addr, sizeof(in));
      got = ::inet_ntop(AF_INET, &in.sin_addr, text.data(), text.size());
    } else if (a->ifa_addr->sa_family == AF_INET6) {
      sockaddr_in6 in6{};
      std::memcpy(&in6, a->ifa_addr, sizeof(in6));
      got = ::inet_ntop(AF_INET6, &in6.sin6_addr, text.data(), text.size());
    }
    if (got != nullptr && std::ranges::find(out, std::string(got)) ==
                              out.end()) {
      out.emplace_back(got);
    }
  }
  ::freeifaddrs(list);
  return out;
}

auto VerdictL7Lines(const json& l7) -> json {
  json out = json::array();
  if (!l7.is_object()) return out;
  auto say = [&out](std::string text, bool item = false) {
    out.push_back({{"text", std::move(text)}, {"item", item}});
  };
  if (!l7.value("held", false)) {
    say("No rule on a name applies to this connection: its zone does "
        "not hold it for f-l7, so the name changes nothing.");
    return out;
  }
  const auto& d = l7.value("decision", json());
  // `proxy to`: a port some proxy takes ends at the box, and f-l7
  // decides on the bytes it reads there.
  const bool terminated = l7.value("terminated", false);
  if (d.is_object() && d.value("verdict", std::string()) == "proxy") {
    const bool transparent =
        d.value("mode", std::string()) == "transparent";
    say(std::format(
        "This connection is terminated at the box for `proxy to`: f-l7 "
        "reads its first bytes and hands it to the proxy {} by `{}` "
        "(line {}), {}",
        d.value("upstream", std::string()),
        d.value("statement", std::string()), d.value("line", 0),
        transparent
            ? "from the client's own address and port (mode = "
              "transparent), so the proxy sees the client and nothing "
              "else: no header."
            : "a PROXY v2 header first with the client's address, the "
              "destination it asked for and the name."));
  } else if (d.is_object()) {
    const bool deny = d.value("verdict", std::string()) == "deny";
    say(std::format(
        "This connection is {}, which decides it once on the client's "
        "first bytes: {} by `{}` (line {}).{}",
        terminated ? "terminated at the box for `proxy to` and read by "
                     "f-l7"
                   : "held for f-l7",
        deny ? "denied, with a reset to both ends,"
        : terminated ? "connected onward by fwd to the destination it "
                       "asked for"
                     : "allowed",
        d.value("statement", std::string()), d.value("line", 0),
        deny ? " A drop on a name is always a reset." : ""));
  } else {
    say("This connection is held for f-l7, which decides it once on the "
        "client's first bytes. The rules its name decides between:");
    for (const auto& r : l7.value("depends", json::array())) {
      say(std::format("line {}: {}", r.value("line", 0),
                      r.value("statement", std::string())),
          true);
    }
    const auto& o = l7.value("otherwise", json::object());
    say(std::format("otherwise, line {}: {}", o.value("line", 0),
                    o.value("statement", std::string())),
        true);
    say("Ask with its name to see which one decides: `sni <name>` for "
        "TLS, `host <name>` for HTTP.");
  }
  if (l7.value("ech_public", false)) {
    say("That name is an Encrypted Client Hello provider's outer name: "
        "the client hid the real one, and f does not see it. A rule on "
        "tls.sni cannot tell one site behind this provider from "
        "another.");
  }
  return out;
}

auto LiveVerdictTables(
    const std::function<std::optional<json>(const std::string&)>& ask,
    std::vector<std::string>* missed, json* answers,
    json* endpoint_answers) -> json {
  json out = json::object();
  const auto list = ask("");
  if (!list) return out;
  for (const auto& row : list->value("tables", json::array())) {
    const auto name = row.value("name", std::string());
    if (name.empty() || !row.value("loaded", true)) continue;
    const auto one = ask(json{{"table", name}}.dump());
    const json* table = nullptr;
    if (one && one->contains("entries")) {
      table = &*one;
    } else if (one && one->contains("tables") &&
               (*one)["tables"].is_array() && !(*one)["tables"].empty()) {
      table = &(*one)["tables"][0];
    }
    if (table == nullptr || !table->contains("entries")) {
      missed->push_back(name);
      continue;
    }
    // A DNS-observed table's answers, `<client> <address>=<class>`
    // each, are what its clients resolved: the case's `state.dns`. An
    // endpoint-keyed one's, `<ifindex>/<address>=<class>`, are what each
    // endpoint resolved, for the caller to pick the asking one's.
    if (table->contains("key")) {
      const auto key = table->value("key", std::string());
      if (answers != nullptr && key == "client") {
        (*answers)[name] = (*table)["entries"];
      } else if (endpoint_answers != nullptr && key == "endpoint") {
        (*endpoint_answers)[name] = (*table)["entries"];
      }
      continue;
    }
    json entries = json::array();
    for (const auto& e : (*table)["entries"]) {
      if (!e.is_string()) continue;
      // `<prefix> <identity>` for a table with a value: the key.
      const auto text = e.get<std::string>();
      entries.push_back(text.substr(0, text.find(' ')));
    }
    out[name] = std::move(entries);
  }
  return out;
}

auto EndpointVerdictAnswers(const json& endpoint_answers, int ifindex)
    -> json {
  json out = json::object();
  if (!endpoint_answers.is_object()) return out;
  const auto prefix = std::format("{}/", ifindex);
  for (const auto& [name, rows] : endpoint_answers.items()) {
    if (!rows.is_array()) continue;
    json mine = json::array();
    for (const auto& r : rows) {
      if (!r.is_string()) continue;
      const auto text = r.get<std::string>();
      if (text.starts_with(prefix)) mine.push_back(text.substr(prefix.size()));
    }
    if (!mine.empty()) out[name] = std::move(mine);
  }
  return out;
}

auto VerdictEndpointOf(const json& endpoint_list, const std::string& src,
                       const std::string& dev)
    -> std::optional<VerdictEndpoint> {
  if (!endpoint_list.is_object()) return std::nullopt;
  const auto rows = endpoint_list.value("endpoints", json::array());
  if (!rows.is_array()) return std::nullopt;
  const auto read = [](const json& row) {
    VerdictEndpoint ep;
    ep.ifname = row.value("endpoint", std::string());
    ep.zone = row.value("zone", std::string());
    ep.ifindex = row.value("ifindex", 0);
    if (row.contains("ident") && row["ident"].is_number_integer() &&
        row["ident"].get<int64_t>() >= 0) {
      ep.ident = row["ident"].get<uint64_t>();
    }
    for (const auto& a : row.value("addrs", json::array())) {
      if (a.is_string()) ep.addrs.push_back(a.get<std::string>());
    }
    return ep;
  };
  // By the address fd recorded for it: the endpoint the source is,
  // compared as addresses (`fd00::20` is `fd00:0::20`).
  const auto canon = [](const std::string& text) {
    unsigned char raw[16] = {};
    char buf[INET6_ADDRSTRLEN] = {};
    const int family = text.find(':') == std::string::npos ? AF_INET
                                                            : AF_INET6;
    if (inet_pton(family, text.c_str(), raw) != 1 ||
        inet_ntop(family, raw, buf, sizeof(buf)) == nullptr) {
      return text;
    }
    return std::string(buf);
  };
  const auto want = canon(src);
  for (const auto& row : rows) {
    if (!row.is_object()) continue;
    for (const auto& a : row.value("addrs", json::array())) {
      if (a.is_string() && canon(a.get<std::string>()) == want) {
        return read(row);
      }
    }
  }
  // Else by the interface the box reaches the source by.
  if (dev.empty()) return std::nullopt;
  for (const auto& row : rows) {
    if (row.is_object() && row.value("endpoint", std::string()) == dev) {
      return read(row);
    }
  }
  return std::nullopt;
}

auto ZoneOfInterface(std::string_view document, const std::string& iface)
    -> std::string {
  static const std::regex kZone(
      R"(^\s*zone\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\[([^\]]*)\])");
  const auto parent = iface.substr(0, iface.find('.'));
  std::string by_parent;
  std::size_t at = 0;
  while (at <= document.size()) {
    const auto end = document.find('\n', at);
    const std::string line(document.substr(
        at, end == std::string_view::npos ? std::string_view::npos
                                          : end - at));
    std::smatch m;
    if (std::regex_search(line, m, kZone)) {
      const std::string list = m[2];
      std::size_t p = 0;
      while (p < list.size()) {
        const auto comma = list.find(',', p);
        auto name = list.substr(p, comma == std::string::npos
                                       ? std::string::npos
                                       : comma - p);
        name.erase(0, name.find_first_not_of(" \t"));
        name.erase(name.find_last_not_of(" \t") + 1);
        if (name == iface) return m[1];
        if (name == parent && by_parent.empty()) by_parent = m[1];
        if (comma == std::string::npos) break;
        p = comma + 1;
      }
    }
    if (end == std::string_view::npos) break;
    at = end + 1;
  }
  return by_parent;
}

auto DeclaresEndpointsZone(std::string_view document, const std::string& zone)
    -> bool {
  static const std::regex kEndpoints(
      R"(^\s*endpoints\s+([A-Za-z_][A-Za-z0-9_]*)\b)");
  std::size_t at = 0;
  while (at <= document.size()) {
    const auto end = document.find('\n', at);
    const std::string line(document.substr(
        at, end == std::string_view::npos ? std::string_view::npos
                                          : end - at));
    std::smatch m;
    if (std::regex_search(line, m, kEndpoints) && m[1] == zone) return true;
    if (end == std::string_view::npos) break;
    at = end + 1;
  }
  return false;
}

auto RouteDevice(std::string_view ip_json) -> std::string {
  const auto j = json::parse(ip_json, nullptr, false);
  if (!j.is_array() || j.empty() || !j[0].is_object()) return {};
  if (j[0].value("type", std::string()) == "local") return "local";
  return j[0].value("dev", std::string());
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
