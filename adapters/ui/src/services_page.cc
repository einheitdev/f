/// @file services_page.cc
/// @brief Network: DNS, NTP, Routes, Logging; Settings: Backup.

#include "adapters/fw/services_page.h"

#include <syslog.h>

#include <algorithm>
#include <array>
#include <ctime>
#include <format>
#include <set>
#include <sstream>
#include <utility>
#include <vector>

#include "f/sysconfig/model.h"
#include "f/sysconfig/net.h"
#include "f/sysconfig/observe.h"
#include "f/sysconfig/parse.h"

namespace einheit::adapters::fw {
namespace {

using nlohmann::json;
namespace sc = ::f::sysconfig;

auto Joined(const std::vector<std::string>& words, const char* sep)
    -> std::string {
  std::string out;
  for (const auto& w : words) out += (out.empty() ? "" : sep) + w;
  return out;
}

// The two documents a page compares, and what the candidate's parse
// said when it has none.
struct Docs {
  sc::SystemConfig cand;
  sc::SystemConfig live;
  json head;
};

auto ReadDocs(std::string_view system_text, std::string_view system_live)
    -> Docs {
  Docs d;
  d.head = {{"parses", true}, {"error", ""}};
  const auto cand = sc::ParseSystemConfigString(system_text);
  if (cand) {
    d.cand = *cand;
  } else {
    d.head["parses"] = false;
    d.head["error"] =
        cand.error().diagnostics.empty()
            ? std::string("the configuration does not parse")
            : cand.error().diagnostics.front().Format();
  }
  if (const auto live = sc::ParseSystemConfigString(system_live)) {
    d.live = *live;
  }
  return d;
}

// The static IPv4 addresses the box has in `zone`, without their
// prefix lengths: where a service bound to the zone answers.
auto AddressesIn(const sc::SystemConfig& cfg, const std::string& zone)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto* i : cfg.InterfacesInZone(zone)) {
    if (i->mode != sc::AddressMode::kStatic || i->address.empty()) continue;
    out.push_back(i->address.substr(0, i->address.find('/')));
  }
  return out;
}

// The zones of `cfg` that are not in `taken`.
auto FreeZones(const sc::SystemConfig& cfg,
               const std::set<std::string>& taken) -> json {
  json out = json::array();
  for (const auto& z : cfg.zones) {
    if (!taken.contains(z.name)) out.push_back(z.name);
  }
  return out;
}

auto Ipv4Dotted(std::uint32_t host_order) -> std::string {
  return std::format("{}.{}.{}.{}", host_order >> 24,
                     (host_order >> 16) & 0xff, (host_order >> 8) & 0xff,
                     host_order & 0xff);
}

// 32 hex digits of an IPv6 address as its shortest text.
auto Ipv6Text(const std::string& hex) -> std::string {
  if (hex.size() != 32) return {};
  std::array<unsigned, 8> g{};
  for (std::size_t i = 0; i < 8; ++i) {
    g[i] = static_cast<unsigned>(std::stoul(hex.substr(i * 4, 4),
                                            nullptr, 16));
  }
  // The longest run of zero groups, two or more, becomes `::`.
  int best = -1, best_len = 0;
  for (int i = 0; i < 8;) {
    if (g[static_cast<std::size_t>(i)] != 0) {
      ++i;
      continue;
    }
    int j = i;
    while (j < 8 && g[static_cast<std::size_t>(j)] == 0) ++j;
    if (j - i > best_len) {
      best = i;
      best_len = j - i;
    }
    i = j;
  }
  if (best_len < 2) best = -1;
  std::string out;
  for (int i = 0; i < 8; ++i) {
    if (i == best) {
      out += "::";
      i += best_len - 1;
      continue;
    }
    if (!out.empty() && out.back() != ':') out += ':';
    out += std::format("{:x}", g[static_cast<std::size_t>(i)]);
  }
  return out;
}

auto IsHex(const std::string& s) -> bool {
  return !s.empty() &&
         s.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
}

}  // namespace

auto DnsPageView(std::string_view system_text,
                 std::string_view system_live) -> json {
  auto docs = ReadDocs(system_text, system_live);
  json out = std::move(docs.head);
  const auto& cfg = docs.cand;
  const auto find = [](const sc::SystemConfig& c, const std::string& zone)
      -> const sc::DnsForwarder* {
    for (const auto& d : c.dns) {
      if (d.bind.zone == zone) return &d;
    }
    return nullptr;
  };
  json forwarders = json::array();
  std::set<std::string> taken;
  for (const auto& d : cfg.dns) {
    const auto& zone = d.bind.zone;
    taken.insert(zone);
    const auto* was = find(docs.live, zone);
    const auto on = AddressesIn(cfg, zone);
    const json form = {{"zone", zone},
                       {"upstreams", Joined(d.upstreams, " ")},
                       {"exists", true}};
    forwarders.push_back(
        {{"zone", zone},
         {"upstreams", Joined(d.upstreams, " ")},
         {"upstreams_text", Joined(d.upstreams, ", ")},
         {"inherits", d.upstreams.empty()},
         {"answers_on", Joined(on, ", ")},
         {"served", !on.empty()},
         // Set in the file, by nobody's verb: shown, not edited.
         {"rebind", !d.stop_dns_rebind
                        ? std::string()
                        : d.rebind_ok.empty()
                              ? std::string("private answers discarded")
                              : "private answers discarded, but for " +
                                    Joined(d.rebind_ok, ", ")},
         {"state", was == nullptr
                       ? "new"
                       : was->upstreams == d.upstreams ? "" : "changed"},
         {"form", form.dump()}});
  }
  out["forwarders"] = std::move(forwarders);
  out["free_zones"] = FreeZones(cfg, taken);
  json removed = json::array();
  for (const auto& d : docs.live.dns) {
    if (find(cfg, d.bind.zone) == nullptr) removed.push_back(d.bind.zone);
  }
  out["removed"] = std::move(removed);

  // Host records: a name and an address, the same on every zone.
  const auto key = [](const sc::DnsHost& h) {
    std::string name = h.name;
    std::transform(name.begin(), name.end(), name.begin(), [](char c) {
      return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    return name + " " + h.address;
  };
  std::set<std::string> live_hosts, cand_hosts;
  for (const auto& h : docs.live.dns_hosts) live_hosts.insert(key(h));
  json hosts = json::array();
  for (const auto& h : cfg.dns_hosts) {
    cand_hosts.insert(key(h));
    const json form = {{"name", h.name},
                       {"address", h.address},
                       {"was", h.name}};
    hosts.push_back({{"name", h.name},
                     {"address", h.address},
                     {"state", live_hosts.contains(key(h)) ? "" : "new"},
                     {"form", form.dump()}});
  }
  json hosts_removed = json::array();
  for (const auto& h : docs.live.dns_hosts) {
    if (!cand_hosts.contains(key(h))) {
      hosts_removed.push_back(h.name + " " + h.address);
    }
  }
  out["hosts"] = std::move(hosts);
  out["hosts_removed"] = std::move(hosts_removed);
  out["hosts_idle"] = !cfg.dns_hosts.empty() && cfg.dns.empty();
  out["counts"] = {{"forwarders", out["forwarders"].size()},
                   {"hosts", out["hosts"].size()}};
  return out;
}

auto NtpPageView(std::string_view system_text,
                 std::string_view system_live,
                 const sc::TimeStatus& clock) -> json {
  auto docs = ReadDocs(system_text, system_live);
  json out = std::move(docs.head);
  const auto& cfg = docs.cand;
  const auto find = [](const sc::SystemConfig& c, const std::string& zone)
      -> const sc::NtpService* {
    for (const auto& n : c.ntp) {
      if (n.bind.zone == zone) return &n;
    }
    return nullptr;
  };
  json services = json::array();
  std::set<std::string> taken;
  for (const auto& n : cfg.ntp) {
    const auto& zone = n.bind.zone;
    taken.insert(zone);
    const auto* was = find(docs.live, zone);
    const auto on = AddressesIn(cfg, zone);
    const json form = {{"zone", zone},
                       {"upstreams", Joined(n.upstreams, " ")},
                       {"serve", n.serve},
                       {"exists", true}};
    services.push_back(
        {{"zone", zone},
         {"upstreams", Joined(n.upstreams, " ")},
         {"upstreams_text", Joined(n.upstreams, ", ")},
         {"serve", n.serve},
         {"answers_on", n.serve ? Joined(on, ", ") : std::string()},
         {"state", was == nullptr
                       ? "new"
                       : was->upstreams == n.upstreams &&
                                 was->serve == n.serve
                             ? ""
                             : "changed"},
         {"form", form.dump()}});
  }
  out["services"] = std::move(services);
  out["free_zones"] = FreeZones(cfg, taken);
  json removed = json::array();
  for (const auto& n : docs.live.ntp) {
    if (find(cfg, n.bind.zone) == nullptr) removed.push_back(n.bind.zone);
  }
  out["removed"] = std::move(removed);

  // The clock as it is now: what the kernel and chronyd say, which is
  // about the configuration that is applied, not about the candidate.
  const char* state = "warn";
  std::string words;
  switch (clock.trust) {
    case sc::TimeTrust::kSynchronised:
      state = clock.implausible ? "bad" : "good";
      words = "synchronised";
      break;
    case sc::TimeTrust::kNotYetSynchronised:
      words = "not synchronised yet";
      break;
    case sc::TimeTrust::kNoTimeSource:
      state = "bad";
      words = "no time source";
      break;
    case sc::TimeTrust::kUnknown:
      words = "unknown";
      break;
  }
  std::string error;
  if (clock.trust == sc::TimeTrust::kSynchronised &&
      clock.max_error_us > 0) {
    error = clock.max_error_us >= 1000000
                ? std::format("within {:.1f} s",
                              static_cast<double>(clock.max_error_us) / 1e6)
                : std::format("within {} ms",
                              std::max<std::int64_t>(
                                  1, clock.max_error_us / 1000));
  }
  out["clock"] = {
      {"trust", sc::TimeTrustName(clock.trust)},
      {"trustworthy", clock.Trustworthy()},
      {"state", state},
      {"words", words},
      {"detail", clock.detail},
      {"reference", clock.reference},
      {"error", error},
      {"rtc", clock.rtc == sc::RtcPresence::kPresent
                  ? (clock.rtc_name.empty() ? std::string("present")
                                            : clock.rtc_name)
                  : clock.rtc == sc::RtcPresence::kAbsent
                        ? std::string("none: the clock does not survive "
                                      "a power cut")
                        : std::string("unknown")},
      {"wall_s", clock.wall_seconds},
      {"banner", sc::TimeWarningBanner(clock)}};
  return out;
}

auto ParseKernelRoutes4(std::string_view text) -> json {
  json out = json::array();
  std::istringstream in{std::string(text)};
  std::string line;
  // The first line names the columns.
  std::getline(in, line);
  while (std::getline(in, line)) {
    std::istringstream cols(line);
    std::string dev, dest, gw, flags, refcnt, use, metric, mask;
    if (!(cols >> dev >> dest >> gw >> flags >> refcnt >> use >> metric >>
          mask)) {
      continue;
    }
    if (dest.size() != 8 || gw.size() != 8 || mask.size() != 8 ||
        !IsHex(dest) || !IsHex(gw) || !IsHex(mask) || !IsHex(flags) ||
        metric.find_first_not_of("0123456789") != std::string::npos) {
      continue;
    }
    // The file prints each address as the kernel holds it, in network
    // byte order read as a little-endian number.
    const auto swap = [](const std::string& hex) {
      const auto v = static_cast<std::uint32_t>(std::stoul(hex, nullptr, 16));
      return ((v & 0xffU) << 24) | ((v & 0xff00U) << 8) |
             ((v >> 8) & 0xff00U) | (v >> 24);
    };
    const auto m = swap(mask);
    int len = 0;
    for (std::uint32_t bit = 0x80000000U; bit != 0 && (m & bit) != 0;
         bit >>= 1) {
      ++len;
    }
    const auto g = swap(gw);
    const auto f = std::stoul(flags, nullptr, 16);
    out.push_back({{"to", std::format("{}/{}", Ipv4Dotted(swap(dest)), len)},
                   {"via", g == 0 ? std::string() : Ipv4Dotted(g)},
                   {"dev", dev},
                   {"metric", std::stoi(metric.substr(0, 9))},
                   {"family", 4},
                   // RTF_UP.
                   {"up", (f & 0x1U) != 0}});
  }
  return out;
}

auto ParseKernelRoutes6(std::string_view text) -> json {
  json out = json::array();
  std::istringstream in{std::string(text)};
  std::string line;
  while (std::getline(in, line)) {
    std::istringstream cols(line);
    std::string dest, dest_len, src, src_len, hop, metric, refcnt, use,
        flags, dev;
    if (!(cols >> dest >> dest_len >> src >> src_len >> hop >> metric >>
          refcnt >> use >> flags >> dev)) {
      continue;
    }
    if (dest.size() != 32 || hop.size() != 32 || !IsHex(dest) ||
        !IsHex(hop) || !IsHex(dest_len) || dest_len.size() > 2 ||
        !IsHex(metric) || metric.size() > 8 || !IsHex(flags) ||
        flags.size() > 8) {
      continue;
    }
    const auto f = std::stoul(flags, nullptr, 16);
    const auto to = Ipv6Text(dest);
    // What is on every box and says nothing about where traffic goes:
    // loopback, the kernel's local and anycast entries (RTF_LOCAL,
    // RTF_ANYCAST), multicast, and its unreachable placeholders
    // (RTF_REJECT).
    if (dev == "lo" || (f & 0x80000000UL) != 0 ||
        (f & 0x00100000UL) != 0 || (f & 0x0200UL) != 0 ||
        to.starts_with("ff")) {
      continue;
    }
    const bool gateway = (f & 0x2U) != 0;
    out.push_back(
        {{"to", std::format("{}/{}", to, std::stoul(dest_len, nullptr, 16))},
         {"via", gateway ? Ipv6Text(hop) : std::string()},
         {"dev", dev},
         {"metric", std::stoul(metric, nullptr, 16)},
         {"family", 6},
         {"up", (f & 0x1U) != 0}});
  }
  return out;
}

auto RoutesPageView(std::string_view system_text,
                    std::string_view system_live, const json& kernel,
                    bool kernel_read) -> json {
  auto docs = ReadDocs(system_text, system_live);
  json out = std::move(docs.head);
  const auto& cfg = docs.cand;
  const auto find = [](const sc::SystemConfig& c, const std::string& to)
      -> const sc::Route* {
    for (const auto& r : c.routes) {
      if (r.to == to) return &r;
    }
    return nullptr;
  };
  json routes = json::array();
  for (const auto& r : cfg.routes) {
    // Which port it leaves by, worked out as the box works it out:
    // the port whose own network holds the next hop.
    std::string via_if = r.interface;
    bool derived = false;
    if (via_if.empty()) {
      if (const auto hop = sc::ParseIpv4(r.via)) {
        for (const auto& i : cfg.interfaces) {
          if (i.mode != sc::AddressMode::kStatic) continue;
          const auto pfx = sc::ParseCidr4(i.address);
          if (pfx && pfx->Contains(*hop)) {
            via_if = i.name;
            derived = true;
            break;
          }
        }
      }
    }
    const auto* was = find(docs.live, r.to);
    const json form = {
        {"to", r.to},
        {"via", r.via},
        {"interface", r.interface},
        {"metric", r.metric == 0 ? std::string() : std::to_string(r.metric)},
        {"exists", true}};
    routes.push_back(
        {{"to", r.to},
         {"via", r.via},
         {"interface", via_if},
         {"derived", derived},
         {"metric", r.metric == 0 ? std::string()
                                  : std::to_string(r.metric)},
         {"state", was == nullptr
                       ? "new"
                       : was->via == r.via &&
                                 was->interface == r.interface &&
                                 was->metric == r.metric
                             ? ""
                             : "changed"},
         {"form", form.dump()}});
  }
  out["routes"] = std::move(routes);
  // The default gateways are routes too: listed, and changed where
  // they are set, on the port.
  json gateways = json::array();
  for (const auto& i : cfg.interfaces) {
    if (i.gateway.empty()) continue;
    gateways.push_back({{"interface", i.name}, {"via", i.gateway}});
  }
  out["gateways"] = std::move(gateways);
  json removed = json::array();
  for (const auto& r : docs.live.routes) {
    if (find(cfg, r.to) == nullptr) removed.push_back(r.to);
  }
  out["removed"] = std::move(removed);
  json ports = json::array();
  for (const auto& i : cfg.interfaces) ports.push_back(i.name);
  out["ports"] = std::move(ports);
  out["kernel"] = kernel.is_array() ? kernel : json::array();
  out["kernel_read"] = kernel_read;
  out["counts"] = {{"routes", out["routes"].size()},
                   {"kernel", out["kernel"].size()}};
  return out;
}

auto LoggingPageView(std::string_view system_text,
                     std::string_view system_live) -> json {
  auto docs = ReadDocs(system_text, system_live);
  json out = std::move(docs.head);
  const auto find = [](const sc::SystemConfig& c, const std::string& host)
      -> const sc::LogTarget* {
    for (const auto& t : c.log_targets) {
      if (t.host == host) return &t;
    }
    return nullptr;
  };
  json targets = json::array();
  const auto same = [](const sc::LogTarget& a, const sc::LogTarget& b) {
    return a.port == b.port && a.protocol == b.protocol &&
           a.format == b.format && a.streams == b.streams && a.ca == b.ca &&
           a.server_name == b.server_name && a.rate == b.rate;
  };
  for (const auto& t : docs.cand.log_targets) {
    const auto* was = find(docs.live, t.host);
    json form = {{"host", t.host},
                 {"port", t.port},
                 {"protocol", t.protocol},
                 {"format", t.format},
                 {"server_name", t.server_name},
                 {"rate", t.rate == 0 ? std::string()
                                      : std::to_string(t.rate)},
                 {"exists", true}};
    std::string streams;
    for (const auto& st : t.streams) {
      form["stream_" + st] = "on";
      streams += (streams.empty() ? "" : ", ") + st;
    }
    targets.push_back(
        {{"host", t.host},
         {"port", t.port},
         {"protocol", t.protocol},
         {"format", t.format},
         {"streams", streams.empty() ? std::string("all") : streams},
         {"rate", t.rate == 0 ? sc::kLogRateDefault : t.rate},
         {"pinned", !t.ca.empty()},
         {"state", was == nullptr ? "new" : same(*was, t) ? "" : "changed"},
         // Only what is applied receives anything, a test line too.
         {"live", was != nullptr && same(*was, t)},
         {"form", form.dump()}});
  }
  json streams = json::array();
  for (const char* st : sc::kLogStreams) {
    if (std::string_view(st) == "all") continue;
    streams.push_back(st);
  }
  out["streams"] = std::move(streams);
  out["targets"] = std::move(targets);
  json removed = json::array();
  for (const auto& t : docs.live.log_targets) {
    if (find(docs.cand, t.host) == nullptr) removed.push_back(t.host);
  }
  out["removed"] = std::move(removed);
  out["live_count"] = docs.live.log_targets.size();
  return out;
}

auto LogTestLine(std::string_view token, std::string_view user)
    -> std::string {
  // Both are the console's own words; kept to what a log line holds.
  const auto plain = [](std::string_view s) {
    std::string out;
    for (const char c : s) {
      const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                      c == '.';
      if (ok && out.size() < 64) out.push_back(c);
    }
    return out;
  };
  return std::format("einheit-f log forwarding test {}, asked by {}",
                     plain(token), plain(user));
}

auto WriteBoxLog(const std::string& line) -> void {
  ::syslog(LOG_NOTICE | LOG_DAEMON, "%s", line.c_str());
}

auto BackupFileName(std::string_view hostname, std::int64_t now_s)
    -> std::string {
  std::string host;
  for (const char c : hostname) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '.';
    if (ok && host.size() < 63) host.push_back(c);
  }
  while (!host.empty() && host.front() == '.') host.erase(host.begin());
  if (host.empty()) host = "f";
  const auto t = static_cast<std::time_t>(now_s);
  std::tm tm{};
  gmtime_r(&t, &tm);
  return std::format("{}-{:04}{:02}{:02}T{:02}{:02}{:02}Z.f-backup", host,
                     tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec);
}

auto ReadBackupUpload(std::string_view text, const sc::PortTable& ports)
    -> std::expected<sc::LoadPlan, std::string> {
  if (text.empty()) {
    return std::unexpected(std::string(
        "the file is empty: a backup is the document `einheit-f save "
        "config` writes"));
  }
  if (text.size() > kBackupMostBytes) {
    return std::unexpected(std::format(
        "the file is {} bytes, and a backup is at most {}: this is not "
        "one",
        text.size(), kBackupMostBytes));
  }
  // Text, and nothing else: no NUL, and every byte part of UTF-8.
  for (std::size_t i = 0; i < text.size();) {
    const auto c = static_cast<unsigned char>(text[i]);
    std::size_t more = 0;
    if (c == 0) {
      more = 99;
    } else if (c < 0x80) {
      more = 0;
    } else if ((c & 0xe0) == 0xc0 && c >= 0xc2) {
      more = 1;
    } else if ((c & 0xf0) == 0xe0) {
      more = 2;
    } else if ((c & 0xf8) == 0xf0 && c <= 0xf4) {
      more = 3;
    } else {
      more = 99;
    }
    bool ok = more != 99 && i + more < text.size() + (more == 0 ? 1 : 0);
    for (std::size_t k = 1; ok && k <= more; ++k) {
      ok = (static_cast<unsigned char>(text[i + k]) & 0xc0) == 0x80;
    }
    if (!ok) {
      return std::unexpected(std::string(
          "the file is not text: a backup is a YAML document, and this "
          "holds bytes that are not"));
    }
    i += more + 1;
  }
  return sc::PlanLoad(std::string(text), ports);
}

auto RestorePlanView(const sc::LoadPlan& plan) -> json {
  json ifaces = json::array();
  for (const auto& p : plan.interfaces) {
    // The join's own word for the table of a terminal, and a sentence
    // for a page.
    const char* words = "could not be looked for";
    switch (p.presence) {
      case sc::PortPresence::kPresentNamed:
        words = "its hardware is on this box";
        break;
      case sc::PortPresence::kPendingRename:
        words = "its hardware is here under another name";
        break;
      case sc::PortPresence::kNameTakenByOther:
        words = "another port has its name here";
        break;
      case sc::PortPresence::kAbsent:
        words = "its hardware is not on this box";
        break;
      case sc::PortPresence::kUnknown:
        break;
    }
    ifaces.push_back({{"interface", p.interface},
                      {"identity", p.identity},
                      {"presence", sc::PortPresenceName(p.presence)},
                      {"words", words},
                      {"detail", p.detail}});
  }
  // A box that manages no hostname writes none, and YAML reads the
  // empty field back as its word for nothing.
  const auto named = [](const std::string& s) {
    return s == "null" || s == "~" ? std::string() : s;
  };
  json diags = json::array();
  int errors = 0;
  for (const auto& d : plan.diagnostics) {
    const bool error = d.severity == sc::Severity::kError;
    if (error) ++errors;
    diags.push_back({{"code", d.code},
                     {"severity", error ? "error" : "warning"},
                     {"message", d.message},
                     {"hint", d.hint}});
  }
  std::string why;
  if (!plan.Clean()) {
    if (!plan.missing_pins.empty()) {
      why = std::format(
          "{} of its ports {} pinned to hardware that is not on this "
          "box ({}). Applied, the box would come up without {}",
          plan.missing_pins.size(),
          plan.missing_pins.size() == 1 ? "is" : "are",
          Joined(plan.missing_pins, ", "),
          plan.missing_pins.size() == 1 ? "it" : "them");
    } else if (errors > 0) {
      why = std::format("its system configuration has {} error{} on "
                        "this build",
                        errors, errors == 1 ? "" : "s");
    } else if (!plan.hardware_checked) {
      why = "this box's ports could not be read, so nothing says that "
            "the backup's ports are here";
    } else {
      why = "it does not fit this box";
    }
  }
  return {{"from", named(plan.backup.source_hostname)},
          {"version", named(plan.backup.source_version)},
          {"taken_at", plan.backup.taken_at},
          {"has_policy", !plan.backup.rules_fw.empty()},
          {"has_daemon_config", !plan.backup.fd_yaml.empty()},
          {"clean", plan.Clean()},
          {"hardware_checked", plan.hardware_checked},
          {"interfaces", std::move(ifaces)},
          {"missing_pins", plan.missing_pins},
          {"diagnostics", std::move(diags)},
          {"errors", errors},
          {"why_not", why}};
}

}  // namespace einheit::adapters::fw
