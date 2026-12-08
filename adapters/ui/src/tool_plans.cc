/// @file tool_plans.cc
/// @brief Network, Diagnostics: each tool's form read into an argument
/// vector. See tool_plans.h.

#include "adapters/fw/tool_plans.h"

#include <arpa/inet.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <format>
#include <map>

#include "adapters/fw/diagnostics.h"

namespace einheit::adapters::fw {
namespace {

using nlohmann::json;

/// The most of each number, and its default.
constexpr int kMostPings = 100;
constexpr int kPings = 5;
constexpr int kMostWait = 5;
constexpr int kWait = 1;
constexpr int kMostSize = 9000;
constexpr int kSize = 56;
constexpr int kMostCycles = 30;
constexpr int kCycles = 10;
constexpr int kMostHops = 30;
constexpr int kHops = 30;
/// The most addresses a scan may cover.
constexpr int kMostScanHosts = 256;

// A field as text: a string trimmed of blanks, a whole number written
// out, a boolean as on or empty; anything else is not a field and
// reads as `?`, which no rule accepts.
auto Get(const json& form, const char* key) -> std::string {
  const auto it = form.find(key);
  if (it == form.end() || it->is_null()) return {};
  if (it->is_string()) {
    auto s = it->get<std::string>();
    const auto a = s.find_first_not_of(" \t");
    if (a == std::string::npos) return {};
    return s.substr(a, s.find_last_not_of(" \t") - a + 1);
  }
  if (it->is_number_integer()) return std::to_string(it->get<long long>());
  if (it->is_boolean()) return it->get<bool>() ? "on" : "";
  return "?";
}

auto On(const json& form, const char* key) -> bool {
  const auto v = Get(form, key);
  return v == "on" || v == "yes" || v == "true" || v == "1";
}

auto Cut(const std::string& s) -> std::string {
  return s.size() > 80 ? s.substr(0, 80) + "..." : s;
}

auto Whole(const json& form, const char* key, const char* what, int low,
           int most, int fallback) -> std::expected<int, std::string> {
  const auto text = Get(form, key);
  if (text.empty()) return fallback;
  if (text.size() > 5 ||
      text.find_first_not_of("0123456789") != std::string::npos) {
    return std::unexpected(
        std::format("{}: '{}' is not a whole number", what, Cut(text)));
  }
  const int v = std::stoi(text);
  if (v < low || v > most) {
    return std::unexpected(
        std::format("{}: {} is not from {} to {}", what, v, low, most));
  }
  return v;
}

// Tenths of a second from 0.2 to 5, written as `1`, `0.5` or `2.5`.
auto Tenths(const json& form, const char* key, const char* what,
            int fallback) -> std::expected<int, std::string> {
  const auto text = Get(form, key);
  if (text.empty()) return fallback;
  const auto dot = text.find('.');
  const auto whole = text.substr(0, dot);
  const auto frac = dot == std::string::npos ? "" : text.substr(dot + 1);
  if (whole.empty() || whole.size() > 1 || frac.size() > 1 ||
      (dot != std::string::npos && frac.empty()) ||
      whole.find_first_not_of("0123456789") != std::string::npos ||
      frac.find_first_not_of("0123456789") != std::string::npos) {
    return std::unexpected(std::format(
        "{}: '{}' is not a number of seconds like 1 or 0.5", what,
        Cut(text)));
  }
  const int v = std::stoi(whole) * 10 + (frac.empty() ? 0 : frac[0] - '0');
  if (v < 2 || v > 50) {
    return std::unexpected(
        std::format("{}: {} is not from 0.2 to 5 seconds", what, text));
  }
  return v;
}

auto TenthsText(int t) -> std::string {
  return t % 10 == 0 ? std::to_string(t / 10)
                     : std::format("{}.{}", t / 10, t % 10);
}

auto IsV4(const std::string& s) -> bool {
  in_addr a{};
  return inet_pton(AF_INET, s.c_str(), &a) == 1;
}

auto IsV6(const std::string& s) -> bool {
  in6_addr a{};
  return inet_pton(AF_INET6, s.c_str(), &a) == 1;
}

auto HasNonAscii(std::string_view s) -> bool {
  return std::any_of(s.begin(), s.end(), [](char c) {
    return static_cast<unsigned char>(c) >= 0x80;
  });
}

// A target that is an address or a host name, and why not.
auto Target(const std::string& t, const char* what)
    -> std::expected<std::string, std::string> {
  if (t.empty()) {
    return std::unexpected(
        std::format("which {}? An address or a host name", what));
  }
  if (HasNonAscii(t)) {
    return std::unexpected(std::format(
        "'{}' has letters beyond ASCII: write an international name in "
        "its xn-- form",
        Cut(t)));
  }
  if (!IsDiagAddress(t) && !IsDiagHostName(t)) {
    return std::unexpected(std::format(
        "'{}' is not a {}: an IPv4 or IPv6 address, or a host name of "
        "letters, digits, hyphens and dots",
        Cut(t), what));
  }
  return t;
}

// 4, 6 or 0 from `auto`, `4`, `6`.
auto Family(const json& form) -> std::expected<int, std::string> {
  const auto f = Get(form, "family");
  if (f.empty() || f == "auto") return 0;
  if (f == "4" || f == "ipv4") return 4;
  if (f == "6" || f == "ipv6") return 6;
  return std::unexpected(
      std::format("family: '{}' is not auto, 4 or 6", Cut(f)));
}

// The address to send from for `zone`, of the family the target is,
// or why not.
auto ZoneSource(const json& form, const ToolEnv& env, int family,
                const std::string& target)
    -> std::expected<std::string, std::string> {
  const auto zone = Get(form, "from");
  if (zone.empty() || zone == "auto") return std::string();
  const int want = family != 0 ? family
                   : IsV6(target) ? 6
                                  : 4;
  bool known = false;
  for (const auto& n : env.nets) {
    if (n.zone != zone) continue;
    known = true;
    if ((want == 6) == IsV6(n.address)) {
      // A link-local address needs its interface named; a zone's
      // global one does not.
      if (n.address.starts_with("fe80")) continue;
      return n.address;
    }
  }
  if (!known) {
    return std::unexpected(std::format(
        "from: '{}' is not a zone with an address on this box", Cut(zone)));
  }
  return std::unexpected(std::format(
      "from: the zone {} has no IPv{} address to send from", zone, want));
}

auto Step(const ToolEnv& env, std::vector<std::string> argv,
          std::string label = "") -> ToolStep {
  ToolStep s;
  s.program = env.program(argv.front());
  s.argv = std::move(argv);
  s.label = std::move(label);
  return s;
}

auto Missing(const std::string& program, const std::string& package)
    -> std::string {
  return std::format(
      "{} is not installed on this box: the package {} holds it", program,
      package);
}

auto PlanPing(const json& form, const ToolEnv& env)
    -> std::expected<ToolPlan, std::string> {
  if (env.program("ping").empty()) {
    return std::unexpected(Missing("ping", "iputils-ping"));
  }
  const auto target = Target(Get(form, "target"), "target");
  if (!target) return std::unexpected(target.error());
  const auto family = Family(form);
  if (!family) return std::unexpected(family.error());
  const auto count =
      Whole(form, "count", "count", 1, kMostPings, kPings);
  if (!count) return std::unexpected(count.error());
  const auto every = Tenths(form, "interval", "interval", 10);
  if (!every) return std::unexpected(every.error());
  const auto wait = Whole(form, "wait", "wait", 1, kMostWait, kWait);
  if (!wait) return std::unexpected(wait.error());
  const auto size = Whole(form, "size", "size", 0, kMostSize, kSize);
  if (!size) return std::unexpected(size.error());
  const auto from = ZoneSource(form, env, *family, *target);
  if (!from) return std::unexpected(from.error());
  if (*family == 4 && IsV6(*target)) {
    return std::unexpected(std::string("an IPv6 address pinged over IPv4"));
  }
  if (*family == 6 && IsV4(*target)) {
    return std::unexpected(std::string("an IPv4 address pinged over IPv6"));
  }
  const int total_s = (*count * *every + 9) / 10 + *wait;
  std::vector<std::string> argv = {"ping", "-n", "-O"};
  if (*family != 0) argv.push_back(*family == 4 ? "-4" : "-6");
  argv.insert(argv.end(),
              {"-c", std::to_string(*count), "-i", TenthsText(*every), "-W",
               std::to_string(*wait), "-w", std::to_string(total_s + 1),
               "-s", std::to_string(*size)});
  const bool df = On(form, "df");
  if (df) argv.insert(argv.end(), {"-M", "do"});
  if (!from->empty()) argv.insert(argv.end(), {"-I", *from});
  argv.insert(argv.end(), {"--", *target});
  ToolPlan p;
  p.tool = "ping";
  p.target = *target;
  p.deadline_s = total_s + 5;
  p.params = {{"tool", "ping"},
              {"target", *target},
              {"family", *family == 0 ? "auto" : std::to_string(*family)},
              {"count", *count},
              {"interval", TenthsText(*every)},
              {"wait", *wait},
              {"size", *size},
              {"df", df},
              {"from", Get(form, "from")}};
  p.steps.push_back(Step(env, std::move(argv), *target));
  return p;
}

auto PlanTrace(const json& form, const ToolEnv& env)
    -> std::expected<ToolPlan, std::string> {
  const auto target = Target(Get(form, "target"), "target");
  if (!target) return std::unexpected(target.error());
  const auto family = Family(form);
  if (!family) return std::unexpected(family.error());
  const auto cycles =
      Whole(form, "cycles", "cycles", 1, kMostCycles, kCycles);
  if (!cycles) return std::unexpected(cycles.error());
  const auto hops = Whole(form, "hops", "hops", 1, kMostHops, kHops);
  if (!hops) return std::unexpected(hops.error());
  const auto from = ZoneSource(form, env, *family, *target);
  if (!from) return std::unexpected(from.error());
  const bool names = Get(form, "names") != "off";
  ToolPlan p;
  p.tool = "trace";
  p.target = *target;
  p.params = {{"tool", "trace"},
              {"target", *target},
              {"family", *family == 0 ? "auto" : std::to_string(*family)},
              {"cycles", *cycles},
              {"hops", *hops},
              {"names", names ? "on" : "off"},
              {"from", Get(form, "from")}};
  if (!env.program("f-probe").empty()) {
    std::vector<std::string> argv = {"f-probe", "trace"};
    if (!names) argv.push_back("-n");
    if (*family != 0) argv.push_back(*family == 4 ? "-4" : "-6");
    argv.insert(argv.end(), {"-c", std::to_string(*cycles), "-m",
                             std::to_string(*hops), "-i", "1000", "-W",
                             "1000"});
    if (!from->empty()) argv.insert(argv.end(), {"-I", *from});
    argv.insert(argv.end(), {"--", *target});
    p.steps.push_back(Step(env, std::move(argv), *target));
    // A round a second, and the names looked up after it.
    p.deadline_s = *cycles * 2 + 20;
    p.params["program"] = "f-probe";
    return p;
  }
  if (env.program("tracepath").empty()) {
    return std::unexpected(std::string(
        "neither f-probe nor tracepath is on this box: the package "
        "iputils-tracepath holds tracepath"));
  }
  if (!from->empty()) {
    return std::unexpected(std::string(
        "from: tracepath sends from the address the route chooses; "
        "this box has no f-probe to send from a zone"));
  }
  std::vector<std::string> argv = {"tracepath"};
  if (!names) argv.push_back("-n");
  if (*family != 0) argv.push_back(*family == 4 ? "-4" : "-6");
  argv.insert(argv.end(), {"-m", std::to_string(*hops), "--", *target});
  p.steps.push_back(Step(env, std::move(argv), *target));
  p.deadline_s = *hops * 3 + 10;
  p.params["program"] = "tracepath";
  return p;
}

auto PlanDns(const json& form, const ToolEnv& env)
    -> std::expected<ToolPlan, std::string> {
  if (env.program("dig").empty()) {
    return std::unexpected(Missing("dig", "bind9-dnsutils"));
  }
  const auto name = Get(form, "name");
  if (name.empty()) {
    return std::unexpected(
        std::string("which name? A host name, or an address to look up "
                    "backwards"));
  }
  if (HasNonAscii(name)) {
    return std::unexpected(std::format(
        "'{}' has letters beyond ASCII: write an international name in "
        "its xn-- form",
        Cut(name)));
  }
  const bool reverse = IsDiagAddress(name);
  if (!reverse && !IsDnsName(name)) {
    return std::unexpected(std::format(
        "'{}' is not a name: labels of letters, digits, hyphens and "
        "underscores joined by dots, or an address to look up backwards",
        Cut(name)));
  }
  auto type = Get(form, "type");
  if (type.empty()) type = reverse ? "PTR" : "A";
  std::transform(type.begin(), type.end(), type.begin(), [](char c) {
    return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c;
  });
  const auto& types = DnsTypes();
  if (std::find(types.begin(), types.end(), type) == types.end()) {
    return std::unexpected(std::format(
        "type: '{}' is not one of A, AAAA, MX, TXT, NS, SOA, PTR, CAA, "
        "SRV, CNAME",
        Cut(type)));
  }
  if (reverse && type != "PTR") {
    return std::unexpected(std::string(
        "an address is looked up backwards: its type is PTR"));
  }
  const bool dnssec = On(form, "dnssec");
  const bool compare = On(form, "compare");
  // Where the query is sent: label and the address, empty for the
  // box's own resolver.
  std::vector<std::pair<std::string, std::string>> servers;
  if (compare) {
    if (!env.forwarder.empty()) {
      servers.emplace_back("forwarder " + env.forwarder, env.forwarder);
    } else {
      servers.emplace_back("system resolver", "");
    }
    for (const auto& u : env.upstreams) {
      servers.emplace_back("upstream " + u, u);
    }
    if (servers.size() < 2) {
      return std::unexpected(std::string(
          "compare: this box's DNS forwarder names no upstream to "
          "compare it with"));
    }
  } else {
    const auto server = Get(form, "server");
    if (server.empty() || server == "system") {
      servers.emplace_back("system resolver", "");
    } else if (server == "forwarder") {
      if (env.forwarder.empty()) {
        return std::unexpected(std::string(
            "server: this box runs no DNS forwarder"));
      }
      servers.emplace_back("forwarder " + env.forwarder, env.forwarder);
    } else if (IsDiagAddress(server)) {
      const bool upstream =
          std::find(env.upstreams.begin(), env.upstreams.end(), server) !=
          env.upstreams.end();
      servers.emplace_back((upstream ? "upstream " : "server ") + server,
                           server);
    } else {
      return std::unexpected(std::format(
          "server: '{}' is not system, forwarder or an address",
          Cut(server)));
    }
  }
  ToolPlan p;
  p.tool = "dns";
  p.target = name;
  for (const auto& [label, at] : servers) {
    std::vector<std::string> argv = {"dig", "+nocmd", "+time=3",
                                     "+tries=1"};
    if (dnssec) argv.push_back("+dnssec");
    if (!at.empty()) argv.push_back("@" + at);
    if (reverse) {
      argv.insert(argv.end(), {"-x", name});
    } else {
      argv.insert(argv.end(), {"-t", type, "-q", name});
    }
    p.steps.push_back(Step(env, std::move(argv), label));
  }
  p.deadline_s = static_cast<int>(p.steps.size()) * 5 + 5;
  p.params = {{"tool", "dns"},     {"name", name},
              {"type", type},      {"server", Get(form, "server")},
              {"compare", compare}, {"dnssec", dnssec}};
  return p;
}

// `a.b.c.d/n` or `x::/n` into the address and the length; nullopt
// for anything else.
auto Prefix(const std::string& t) -> std::optional<std::pair<std::string,
                                                             int>> {
  const auto slash = t.find('/');
  if (slash == std::string::npos) return std::nullopt;
  const auto addr = t.substr(0, slash);
  const auto len = t.substr(slash + 1);
  if (len.empty() || len.size() > 3 ||
      len.find_first_not_of("0123456789") != std::string::npos) {
    return std::nullopt;
  }
  const int n = std::stoi(len);
  if (IsV4(addr) && n <= 32) return std::make_pair(addr, n);
  if (IsV6(addr) && n <= 128) return std::make_pair(addr, n);
  return std::nullopt;
}

auto PlanScan(const json& form, const ToolEnv& env)
    -> std::expected<ToolPlan, std::string> {
  if (env.program("nmap").empty()) {
    return std::unexpected(Missing("nmap", "nmap"));
  }
  const auto raw = Get(form, "target");
  if (raw.empty()) {
    return std::unexpected(std::string(
        "which target? An address, a network like 192.0.2.0/24, or a "
        "host name"));
  }
  if (HasNonAscii(raw)) {
    return std::unexpected(std::format(
        "'{}' has letters beyond ASCII: write an international name in "
        "its xn-- form",
        Cut(raw)));
  }
  std::string address;
  int prefix = 0;
  if (const auto pre = Prefix(raw)) {
    address = pre->first;
    prefix = pre->second;
    const bool v6 = IsV6(address);
    const int hosts_bits = (v6 ? 128 : 32) - prefix;
    if (hosts_bits > 8) {
      return std::unexpected(std::format(
          "{} is more than {} addresses: a scan covers a /24 (IPv4) or a "
          "/120 (IPv6) at most",
          raw, kMostScanHosts));
    }
  } else if (IsDiagAddress(raw)) {
    address = raw;
    prefix = IsV6(raw) ? 128 : 32;
  } else if (IsDiagHostName(raw)) {
    // A scan is given an address, so that what it is allowed to reach
    // is decided here and not by a lookup nmap does later.
    const auto got = env.resolve ? env.resolve(raw)
                                 : std::vector<std::string>{};
    if (got.empty()) {
      return std::unexpected(
          std::format("{} does not resolve to an address on this box", raw));
    }
    address = got.front();
    prefix = IsV6(address) ? 128 : 32;
  } else {
    return std::unexpected(std::format(
        "'{}' is not a target: an address, a network like 192.0.2.0/24, "
        "or a host name",
        Cut(raw)));
  }
  const bool v6 = IsV6(address);
  const bool inside = InsideNets(address, prefix, env.nets);
  const bool outside = !inside;
  if (outside && Get(form, "outside") != "yes") {
    return std::unexpected(std::format(
        "{} is outside this box's own networks: confirm that you mean to "
        "scan it",
        raw));
  }
  const auto profile =
      Get(form, "profile").empty() ? std::string("quick")
                                   : Get(form, "profile");
  std::vector<std::string> ports_args;
  std::string ports;
  if (profile == "quick") {
    ports_args = {"-F"};
  } else if (profile == "ports" || profile == "service") {
    ports = Get(form, "ports");
    // The field writes a list with a space after each comma.
    std::erase(ports, ' ');
    if (profile == "ports" && ports.empty()) {
      return std::unexpected(std::string(
          "ports: which ports? Like 22,80,443 or 8000-8100"));
    }
    if (!ports.empty() && !IsPortList(ports)) {
      return std::unexpected(std::format(
          "ports: '{}' is not a list of ports like 22,80,443 or "
          "8000-8100 (at most 32 items)",
          Cut(ports)));
    }
    ports_args = ports.empty() ? std::vector<std::string>{"-F"}
                               : std::vector<std::string>{"-p", ports};
    if (profile == "service") {
      ports_args.insert(ports_args.begin(), {"-sV", "--version-light"});
    }
  } else if (profile == "udp") {
    return std::unexpected(std::string(
        "a UDP scan needs raw sockets, which the console does not have: "
        "it is not offered"));
  } else {
    return std::unexpected(std::format(
        "profile: '{}' is not quick, ports or service", Cut(profile)));
  }
  const std::string target =
      prefix == (v6 ? 128 : 32) ? address
                                : std::format("{}/{}", address, prefix);
  std::vector<std::string> argv = {
      "nmap",          "-sT",          "-n",           "-T3",
      "--max-retries", "2",            "--host-timeout", "120s",
      "--max-rate",    "300",          "--stats-every", "2s",
      "--noninteractive", "-oX",       "-",            "-oN",
      "/dev/stderr"};
  if (v6) argv.push_back("-6");
  // One address is scanned whether or not it answers a ping (which
  // nmap, without raw sockets, asks with a connection to 80 and 443).
  if (prefix == (v6 ? 128 : 32)) argv.push_back("-Pn");
  argv.insert(argv.end(), ports_args.begin(), ports_args.end());
  argv.push_back(target);
  ToolPlan p;
  p.tool = "scan";
  p.target = target;
  p.outside = outside;
  p.deadline_s = 600;
  p.params = {{"tool", "scan"},     {"target", raw},
              {"address", target},  {"profile", profile},
              {"ports", ports},     {"outside", outside}};
  p.steps.push_back(Step(env, std::move(argv), target));
  return p;
}

auto PlanHttp(const json& form, const ToolEnv& env)
    -> std::expected<ToolPlan, std::string> {
  if (env.program("curl").empty()) {
    return std::unexpected(Missing("curl", "curl"));
  }
  const auto url = PlainUrl(Get(form, "url"));
  if (!url) return std::unexpected(url.error());
  ToolPlan p;
  p.tool = "http";
  p.target = *url;
  // -q first: no curlrc. -g: the URL is not a pattern. -k: a
  // certificate that does not verify is still read, and the result of
  // the verification is reported (ssl_verify_result) rather than
  // ending the check. Only http and https, no redirect followed,
  // nothing written but to /dev/null.
  p.steps.push_back(Step(
      env, {"curl", "-q", "-sS", "-g", "-k", "-o", "/dev/null",
            "--max-time", "15", "--connect-timeout", "5", "--proto",
            "=http,https", "--max-redirs", "0", "--max-filesize", "10M",
            "-w", "%{json}\\n", "--", *url},
      *url));
  p.deadline_s = 20;
  p.most_line = 64 * 1024;
  p.params = {{"tool", "http"}, {"url", *url}};
  return p;
}

auto V4Number(const std::string& s) -> std::uint32_t {
  in_addr a{};
  inet_pton(AF_INET, s.c_str(), &a);
  return ntohl(a.s_addr);
}

}  // namespace

auto ToolNames() -> const std::vector<std::string>& {
  static const std::vector<std::string> names = {"ping", "trace", "dns",
                                                 "scan", "http"};
  return names;
}

auto DnsTypes() -> const std::vector<std::string>& {
  static const std::vector<std::string> types = {
      "A", "AAAA", "MX", "TXT", "NS", "SOA", "PTR", "CAA", "SRV", "CNAME"};
  return types;
}

auto ToolPrograms(const ToolEnv& env) -> json {
  const auto has = [&env](const char* p) { return !env.program(p).empty(); };
  const bool probe = has("f-probe");
  return {
      {"ping",
       {{"program", "ping"}, {"package", "iputils-ping"},
        {"installed", has("ping")}}},
      {"trace",
       {{"program", probe ? "f-probe" : "tracepath"},
        {"package", probe ? "f-firewall" : "iputils-tracepath"},
        {"installed", probe || has("tracepath")},
        {"live", probe}}},
      {"dns",
       {{"program", "dig"}, {"package", "bind9-dnsutils"},
        {"installed", has("dig")}}},
      {"scan",
       {{"program", "nmap"}, {"package", "nmap"}, {"installed", has("nmap")}}},
      {"http",
       {{"program", "curl"}, {"package", "curl"}, {"installed", has("curl")}}},
  };
}

auto IsDnsName(std::string_view s) -> bool {
  if (!s.empty() && s.back() == '.') s.remove_suffix(1);
  if (s.empty() || s.size() > 253) return false;
  std::size_t label = 0;
  char prev = '.';
  for (const char c : s) {
    const bool word = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_';
    if (c == '.') {
      if (prev == '.' || prev == '-') return false;
      label = 0;
    } else if (c == '-') {
      if (prev == '.') return false;
      ++label;
    } else if (word) {
      ++label;
    } else {
      return false;
    }
    if (label > 63) return false;
    prev = c;
  }
  return prev != '.' && prev != '-';
}

auto IsPortList(std::string_view s) -> bool {
  if (s.empty() || s.size() > 200) return false;
  int items = 0;
  std::size_t at = 0;
  while (at <= s.size()) {
    const auto comma = s.find(',', at);
    const auto item =
        s.substr(at, comma == std::string_view::npos ? s.npos : comma - at);
    if (item.empty() || ++items > 32) return false;
    const auto dash = item.find('-');
    const auto num = [](std::string_view n) -> int {
      if (n.empty() || n.size() > 5 ||
          n.find_first_not_of("0123456789") != std::string_view::npos) {
        return -1;
      }
      const int v = std::stoi(std::string(n));
      return v >= 1 && v <= 65535 ? v : -1;
    };
    if (dash == std::string_view::npos) {
      if (num(item) < 0) return false;
    } else {
      const int a = num(item.substr(0, dash));
      const int b = num(item.substr(dash + 1));
      if (a < 0 || b < 0 || a >= b) return false;
    }
    if (comma == std::string_view::npos) break;
    at = comma + 1;
  }
  return true;
}

auto PlainUrl(std::string_view url) -> std::expected<std::string, std::string> {
  const auto bad = [&url](const std::string& why) {
    return std::unexpected(std::format(
        "'{}' is not a URL this check fetches: {}",
        Cut(std::string(url)), why));
  };
  if (url.empty()) {
    return std::unexpected(std::string(
        "which URL? Like https://example.net/ or http://192.0.2.1:8080/"));
  }
  if (url.size() > 2000) return bad("it is longer than 2000 characters");
  if (HasNonAscii(url)) {
    return bad("it has letters beyond ASCII (write a name in its xn-- "
               "form)");
  }
  std::string_view rest;
  if (url.starts_with("http://")) {
    rest = url.substr(7);
  } else if (url.starts_with("https://")) {
    rest = url.substr(8);
  } else {
    return bad("it begins with http:// or https://");
  }
  const auto end = rest.find_first_of("/?#");
  const auto authority = rest.substr(0, end);
  const auto path = end == std::string_view::npos ? std::string_view()
                                                  : rest.substr(end);
  if (authority.find('@') != std::string_view::npos) {
    return bad("a user or a password in it is not sent");
  }
  std::string host;
  std::string_view port;
  if (authority.starts_with("[")) {
    const auto close = authority.find(']');
    if (close == std::string_view::npos) return bad("its [ is not closed");
    host = std::string(authority.substr(1, close - 1));
    if (!IsV6(host)) return bad("what is in [ ] is not an IPv6 address");
    const auto after = authority.substr(close + 1);
    if (!after.empty()) {
      if (after.front() != ':') return bad("after ] comes a port");
      port = after.substr(1);
    }
  } else {
    const auto colon = authority.find(':');
    host = std::string(authority.substr(0, colon));
    if (colon != std::string_view::npos) port = authority.substr(colon + 1);
    if (!IsV4(host) && !IsDiagHostName(host)) {
      return bad("its host is not an address or a host name");
    }
  }
  if (authority.find(':') != std::string_view::npos &&
      !authority.starts_with("[") && port.empty()) {
    return bad("a : with no port after it");
  }
  if (!port.empty()) {
    if (port.size() > 5 ||
        port.find_first_not_of("0123456789") != std::string_view::npos ||
        std::stoi(std::string(port)) < 1 ||
        std::stoi(std::string(port)) > 65535) {
      return bad("its port is not a number from 1 to 65535");
    }
  }
  for (const char c : path) {
    const auto u = static_cast<unsigned char>(c);
    if (u <= 0x20 || u == 0x7f || c == '"' || c == '\'' || c == '\\' ||
        c == '{' || c == '}' || c == '[' || c == ']' || c == '<' ||
        c == '>' || c == '`' || c == '^' || c == '|') {
      return bad("its path has a space, a quote or a character a URL "
                 "does not carry");
    }
  }
  return std::string(url);
}

auto InsideNets(const std::string& address, int prefix,
                const std::vector<ToolNet>& nets) -> bool {
  if (IsV4(address)) {
    const auto a = V4Number(address);
    const auto mask_of = [](int len) -> std::uint32_t {
      return len <= 0 ? 0 : len >= 32 ? 0xffffffffU
                                      : ~((1U << (32 - len)) - 1);
    };
    for (const auto& n : nets) {
      if (!IsV4(n.address)) continue;
      const auto b = V4Number(n.address);
      if (prefix == 32 && a == b) return true;
      // The whole target network lies within the box's network.
      if (n.prefix > 0 && prefix >= n.prefix &&
          (a & mask_of(n.prefix)) == (b & mask_of(n.prefix))) {
        return true;
      }
    }
    return false;
  }
  in6_addr a{};
  if (inet_pton(AF_INET6, address.c_str(), &a) != 1) return false;
  for (const auto& n : nets) {
    in6_addr b{};
    if (inet_pton(AF_INET6, n.address.c_str(), &b) != 1) continue;
    if (prefix == 128 && std::memcmp(&a, &b, sizeof(a)) == 0) return true;
    if (n.prefix <= 0 || prefix < n.prefix) continue;
    bool same = true;
    for (int bit = 0; bit < n.prefix && same; ++bit) {
      const int byte = bit / 8;
      const int mask = 0x80 >> (bit % 8);
      same = (a.s6_addr[byte] & mask) == (b.s6_addr[byte] & mask);
    }
    if (same) return true;
  }
  return false;
}

auto PlanTool(const json& form, const ToolEnv& env)
    -> std::expected<ToolPlan, std::string> {
  if (!form.is_object()) {
    return std::unexpected(std::string("that is not a form"));
  }
  const auto tool = Get(form, "tool");
  std::expected<ToolPlan, std::string> plan =
      std::unexpected(std::string());
  if (tool == "ping") {
    plan = PlanPing(form, env);
  } else if (tool == "trace") {
    plan = PlanTrace(form, env);
  } else if (tool == "dns") {
    plan = PlanDns(form, env);
  } else if (tool == "scan") {
    plan = PlanScan(form, env);
  } else if (tool == "http") {
    plan = PlanHttp(form, env);
  } else {
    return std::unexpected(std::format(
        "'{}' is not a tool of this page: ping, trace, dns, scan or http",
        Cut(tool)));
  }
  if (!plan) return plan;
  for (const auto& s : plan->steps) {
    if (s.program.empty()) {
      return std::unexpected(std::format("{} is not installed on this box",
                                         s.argv.front()));
    }
    plan->words += (plan->words.empty() ? "" : "; ");
    for (std::size_t i = 0; i < s.argv.size(); ++i) {
      plan->words += (i == 0 ? "" : " ") + s.argv[i];
    }
  }
  return plan;
}

}  // namespace einheit::adapters::fw
