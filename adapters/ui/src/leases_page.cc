/// @file leases_page.cc
/// @brief See leases_page.h.
// Copyright (c) 2026 Einheit Networks

#include "adapters/fw/leases_page.h"

#include <algorithm>
#include <cctype>
#include <format>
#include <fstream>
#include <set>
#include <sstream>
#include <utility>

#include "f/sysconfig/net.h"
#include "f/sysconfig/model.h"
#include "f/sysconfig/parse.h"

namespace einheit::adapters::fw {
namespace {

namespace sc = ::f::sysconfig;
namespace lease = ::f::lease;
using nlohmann::json;

auto Lower(std::string_view s) -> std::string {
  std::string out(s);
  for (auto& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

auto Trim(std::string_view s) -> std::string_view {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return s;
}

// The six hex digits of a MAC's first three bytes, upper case, or "".
auto PrefixOf(std::string_view mac) -> std::string {
  std::string hex;
  for (char c : mac) {
    if (std::isxdigit(static_cast<unsigned char>(c))) {
      hex.push_back(
          static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    if (hex.size() == 6) return hex;
  }
  return {};
}

// What the neighbour table says of an address: "yes" (it answered a
// moment ago), "idle" (known, not confirmed lately), "no" (asked and
// not answered, or not in the table) or "" (the table was not read),
// and the port it was seen on.
struct Seen {
  std::string online;
  std::string port;
};

auto SeenOf(const json& neighbours, bool read, const std::string& address,
            const std::string& mac) -> Seen {
  if (!read) return {};
  for (const auto& n : neighbours) {
    if (n.value("address", "") != address) continue;
    const auto state = Lower(n.value("state", ""));
    const auto seen_mac = Lower(n.value("mac", ""));
    const auto port = n.value("dev", "");
    if (seen_mac.empty() || state == "failed" || state == "incomplete") {
      return {"no", port};
    }
    // The address answers for another card: not this device.
    if (!mac.empty() && seen_mac != mac) return {"no", port};
    if (state == "stale") return {"idle", port};
    return {"yes", port};
  }
  return {"no", ""};
}

auto Contains(std::string_view hay, std::string_view needle) -> bool {
  return Lower(hay).find(Lower(needle)) != std::string::npos;
}

auto ExpiresWords(std::int64_t expiry, std::int64_t now) -> std::string {
  if (expiry == 0) return "never";
  if (expiry <= now) return "expired";
  return LeaseCountdown(expiry - now);
}

// A value in a query string.
auto Encoded(std::string_view s) -> std::string {
  std::string out;
  for (unsigned char c : s) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == ':' ||
        c == '~') {
      out.push_back(static_cast<char>(c));
    } else {
      out += std::format("%{:02X}", c);
    }
  }
  return out;
}

// One device as a row: everything the page shows and filters by.
auto RowOf(const LeasesPageInput& in, const lease::Device& d,
           const sc::SystemConfig* candidate) -> json {
  const auto seen = SeenOf(in.neighbours, in.neighbours_read, d.address,
                           d.mac);
  std::int64_t first = d.first_seen;
  std::int64_t renewed = 0;
  if (in.history) {
    const auto h = in.history->FirstSeen(d.mac);
    if (h != 0 && (first == 0 || h < first)) first = h;
    renewed = in.history->LastRenewed(d.mac);
  }
  const bool is_new = d.IsNew(in.now_s, 3600) ||
                      (first != 0 && in.now_s - first <= 3600);
  std::string state = d.active ? "active" : "expired";
  if (d.active && seen.online == "no") state = "offline";
  const bool can = d.active && !d.reserved && candidate &&
                   candidate->FindDhcp(d.zone) != nullptr;
  const auto vendor = in.oui ? in.oui->Vendor(d.mac) : std::string();
  const auto expires = ExpiresWords(d.expiry, in.now_s);
  // What changes when the row changes: the page flashes it.
  const auto hostname =
      sc::IsDhcpHostname(d.hostname) ? d.hostname : std::string();
  const auto reserve = std::format(
      "/network/dhcp?reserve={}&address={}&hostname={}", Encoded(d.mac),
      Encoded(d.address), Encoded(hostname));
  const auto sig = std::format("{}|{}|{}|{}|{}|{}", d.address, d.hostname,
                               d.expiry, seen.online, state, d.reserved);
  return {{"mac", d.mac},
          {"address", d.address},
          {"address_key", sc::ParseIpv4(d.address).value_or(0)},
          {"hostname", d.hostname},
          {"vendor", vendor},
          {"zone", d.zone},
          {"port", seen.port},
          {"first_seen", first},
          {"renewed", renewed},
          {"expiry", d.expiry},
          {"expires", expires},
          {"online", seen.online},
          {"state", state},
          {"reserved", d.reserved},
          {"active", d.active},
          {"new", is_new},
          {"can_reserve", can},
          {"href_reserve", reserve},
          {"href_ping",
           "/network/diagnostics?tool=ping&target=" + Encoded(d.address)},
          {"href_conns", "/traffic/connections?q=" + Encoded(d.address)},
          {"href_drops", "/traffic/drops?src=" + Encoded(d.address)},
          {"copy", std::format("{} {}{}{}", d.address, d.mac,
                               d.hostname.empty() ? "" : " ", d.hostname)},
          {"sig", sig}};
}

auto Passes(const json& row, const LeasesPageInput& in) -> bool {
  if (!in.zone.empty() && row["zone"] != in.zone) return false;
  if (in.new_only && !row["new"].get<bool>()) return false;
  const auto& state = in.state;
  if (state == "active" && !row["active"].get<bool>()) return false;
  if (state == "expired" && row["active"].get<bool>()) return false;
  if (state == "static" && !row["reserved"].get<bool>()) return false;
  if (state == "offline" && row["state"] != "offline") return false;
  const auto q = Trim(in.q);
  if (q.empty()) return true;
  for (const char* key : {"address", "mac", "hostname", "vendor", "zone"}) {
    if (Contains(row[key].get<std::string>(), q)) return true;
  }
  return false;
}

// The zone whose statically addressed interface covers `address`, as
// the lease view finds it (f/lease/view.cc).
auto ZoneFor(const sc::SystemConfig* cfg, const std::string& address)
    -> std::string {
  const auto a = sc::ParseIpv4(address);
  if (!cfg || !a) return "";
  for (const auto& i : cfg->interfaces) {
    if (i.mode != sc::AddressMode::kStatic) continue;
    const auto p = sc::ParseCidr4(i.address);
    if (p && p->Contains(*a)) return i.zone;
  }
  return "";
}

// The lease view's devices, and those only the history knows of that
// are gone: their last event let the address go or let it run out.
auto DevicesOf(const LeasesPageInput& in) -> std::vector<lease::Device> {
  auto out = in.report.devices;
  if (!in.history) return out;
  std::set<std::string> known;
  for (const auto& d : out) known.insert(d.mac);
  const auto live = sc::ParseSystemConfigString(in.system_live);
  for (const auto& e : in.history->Recent(5000)) {
    if (!known.insert(e.mac).second) continue;
    if (e.kind != "released" && e.kind != "expired") continue;
    lease::Device d;
    d.mac = e.mac;
    d.address = e.address;
    d.hostname = e.hostname;
    d.zone = ZoneFor(live ? &*live : nullptr, e.address);
    d.active = false;
    d.expiry = e.at;
    d.last_seen = e.at;
    out.push_back(std::move(d));
  }
  return out;
}

auto EventJsonFor(const LeaseEvent& e) -> json {
  return {{"at", e.at},       {"kind", e.kind},
          {"mac", e.mac},     {"address", e.address},
          {"hostname", e.hostname},
          {"words", LeaseEventWords(e)}};
}

}  // namespace

auto OuiTable::Parse(std::string_view text) -> OuiTable {
  OuiTable t;
  std::istringstream in{std::string(text)};
  for (std::string line; std::getline(in, line);) {
    const auto mark = line.find("(hex)");
    if (mark == std::string::npos) continue;
    const auto prefix = PrefixOf(line.substr(0, mark));
    const auto maker = Trim(std::string_view(line).substr(mark + 5));
    if (prefix.size() == 6 && !maker.empty()) {
      t.makers_.emplace(prefix, std::string(maker));
    }
  }
  return t;
}

auto OuiTable::LoadFirst(const std::vector<std::string>& paths)
    -> OuiTable {
  for (const auto& p : paths) {
    std::ifstream in(p);
    if (!in) continue;
    std::stringstream ss;
    ss << in.rdbuf();
    auto t = Parse(ss.str());
    if (t.Size() == 0) continue;
    t.source_ = p;
    return t;
  }
  return {};
}

auto OuiTable::Vendor(std::string_view mac) const -> std::string {
  const auto it = makers_.find(PrefixOf(mac));
  return it == makers_.end() ? std::string() : it->second;
}

auto LeaseCountdown(std::int64_t s) -> std::string {
  if (s < 0) s = 0;
  if (s < 60) return std::format("{}s", s);
  if (s < 3600) return std::format("{}m {:02}s", s / 60, s % 60);
  if (s < 86400) return std::format("{}h {:02}m", s / 3600, s % 3600 / 60);
  return std::format("{}d {}h", s / 86400, s % 86400 / 3600);
}

auto LeaseEventWords(const LeaseEvent& e) -> std::string {
  if (e.kind == "new") {
    return e.was.empty() ? std::format("took {}", e.address)
                         : std::format("took {} (had {})", e.address, e.was);
  }
  if (e.kind == "renewed") return std::format("renewed {}", e.address);
  if (e.kind == "released") return std::format("let {} go", e.address);
  if (e.kind == "expired") return std::format("{} ran out", e.address);
  if (e.kind == "conflict") {
    return std::format("{} was held by {}", e.address, e.was);
  }
  return e.kind;
}

auto LeasesPageView(const LeasesPageInput& in) -> json {
  const auto candidate = sc::ParseSystemConfigString(in.system_text);
  const sc::SystemConfig* cand = candidate ? &*candidate : nullptr;
  json rows = json::array();
  std::set<std::string> zones;
  std::size_t active = 0;
  std::size_t total = 0;
  for (const auto& d : DevicesOf(in)) {
    auto row = RowOf(in, d, cand);
    if (!d.zone.empty()) zones.insert(d.zone);
    ++total;
    if (d.active) ++active;
    if (Passes(row, in)) rows.push_back(std::move(row));
  }
  // Held leases first, then by address as a person looks for one.
  std::sort(rows.begin(), rows.end(), [](const json& a, const json& b) {
    if (a["active"] != b["active"]) return a["active"].get<bool>();
    const auto x = sc::ParseIpv4(a.value("address", ""));
    const auto y = sc::ParseIpv4(b.value("address", ""));
    return x.value_or(0) < y.value_or(0);
  });
  json zone_list = json::array();
  for (const auto& z : zones) zone_list.push_back(z);
  const bool filtered = !Trim(in.q).empty() || !in.zone.empty() ||
                        !in.state.empty() || in.new_only;
  std::string headline;
  std::string detail;
  bool ok = true;
  switch (in.report.leases) {
    case lease::LeaseAvailability::kOk:
      if (total == 0) {
        headline = "No device holds a lease";
        detail = "The lease file was read and is empty: the server runs "
                 "and no client has asked.";
      } else if (rows.empty()) {
        headline = "No device matches";
        detail = "Nothing the filter names: clear it to see all.";
      }
      break;
    case lease::LeaseAvailability::kNoDhcpConfigured:
      ok = false;
      headline = "No DHCP server is live";
      detail = "The configuration that is applied binds no DHCP server "
               "to a zone, so there is no lease to show.";
      break;
    case lease::LeaseAvailability::kNoLeaseFileYet:
      ok = false;
      headline = "No lease file yet";
      detail = std::format(
          "DHCP is configured and {} does not exist: the server has not "
          "started, or no client has ever asked it.",
          in.report.lease_path);
      break;
    case lease::LeaseAvailability::kUnreadable:
      ok = false;
      headline = "The lease file cannot be read";
      detail = std::format(
          "{} is there and this page may not read it ({}). That is not "
          "the same as no devices.",
          in.report.lease_path, in.report.detail);
      break;
  }
  return {{"rows", std::move(rows)},
          {"zones", std::move(zone_list)},
          {"active", active},
          {"total", total},
          {"filtered", filtered},
          {"state", {{"ok", ok}, {"headline", headline}, {"detail", detail}}},
          {"may_system", in.may_system},
          {"vendors_known", in.oui && in.oui->Size() > 0},
          {"vendors_from", in.oui ? in.oui->Source() : std::string()},
          {"neighbours_read", in.neighbours_read},
          {"source", in.source},
          {"now", in.now_s}};
}

auto LeaseDeviceView(const LeasesPageInput& in, std::string_view mac)
    -> json {
  const auto candidate = sc::ParseSystemConfigString(in.system_text);
  json out = {{"found", false}, {"mac", std::string(mac)}};
  for (const auto& d : DevicesOf(in)) {
    if (d.mac != mac) continue;
    out["found"] = true;
    out["row"] = RowOf(in, d, candidate ? &*candidate : nullptr);
    break;
  }
  json events = json::array();
  if (in.history) {
    for (const auto& e : in.history->Recent(50, mac)) {
      events.push_back(EventJsonFor(e));
    }
  }
  out["events"] = std::move(events);
  out["may_system"] = in.may_system;
  out["now"] = in.now_s;
  return out;
}

auto LeaseEventsView(const LeaseHistory& history, std::size_t n,
                     std::int64_t now_s) -> json {
  // The newest n, drawn oldest first: the panel reads like a log, the
  // newest event at the bottom.
  auto recent = history.Recent(n);
  json events = json::array();
  for (auto it = recent.rbegin(); it != recent.rend(); ++it) {
    events.push_back(EventJsonFor(*it));
  }
  return {{"events", std::move(events)},
          {"kept", history.Size()},
          {"error", history.Error()},
          {"now", now_s}};
}

}  // namespace einheit::adapters::fw
