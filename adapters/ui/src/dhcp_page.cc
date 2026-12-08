/// @file dhcp_page.cc
/// @brief Network, DHCP: servers, reservations, leases, uplink leases.

#include "adapters/fw/dhcp_page.h"

#include <algorithm>
#include <format>
#include <map>
#include <set>
#include <string>
#include <utility>

#include "adapters/fw/dhcp_view.h"
#include "f/sysconfig/model.h"
#include "f/sysconfig/net.h"
#include "f/sysconfig/parse.h"

namespace einheit::adapters::fw {
namespace {

using nlohmann::json;
namespace sc = ::f::sysconfig;
namespace lease = ::f::lease;

auto Joined(const json& arr, const char* sep) -> std::string {
  std::string out;
  for (const auto& v : arr) {
    if (!v.is_string()) continue;
    out += (out.empty() ? "" : sep) + v.get<std::string>();
  }
  return out;
}

// An address networkctl prints as a list of its bytes.
auto Ipv4Of(const json& bytes) -> std::string {
  if (!bytes.is_array() || bytes.size() != 4) return {};
  std::string out;
  for (const auto& b : bytes) {
    if (!b.is_number_integer()) return {};
    out += (out.empty() ? "" : ".") + std::to_string(b.get<int>());
  }
  return out;
}

// Seconds from `now` to a CLOCK_BOOTTIME stamp; -1 when it is not one.
auto SecondsTo(const json& j, const char* key, std::int64_t now_usec)
    -> std::int64_t {
  const auto it = j.find(key);
  if (it == j.end() || !it->is_number_integer()) return -1;
  const auto at = it->get<std::int64_t>();
  return at <= now_usec ? -1 : (at - now_usec) / 1000000;
}

// What a client of this server is handed, in one line.
auto HandoutLine(const json& s) -> std::string {
  std::string out;
  // A pool written as a network: the addresses it stands for, which
  // the Ranges column does not show.
  const auto pools = s.value("pools", json::array());
  if (pools != s.value("ranges", json::array())) {
    out = "addresses " + Joined(pools, ", ") + ", ";
  }
  out += "gateway " + s.value("gateway", std::string());
  if (s.value("gateway_is_box", false)) out += " (this box)";
  const auto dns = Joined(s.value("dns", json::array()), ", ");
  out += dns.empty() ? ", no DNS server"
                     : ", DNS " + dns +
                           (s.value("dns_is_box", false) ? " (this box)"
                                                         : "");
  const auto ntp = Joined(s.value("ntp", json::array()), ", ");
  if (!ntp.empty()) {
    out += ", NTP " + ntp +
           (s.value("ntp_is_box", false) ? " (this box)" : "");
  }
  if (!s.value("domain", std::string()).empty()) {
    out += ", domain " + s.value("domain", std::string());
  }
  const auto n = s.value("options", json::array()).size();
  if (n > 0) out += std::format(", {} option{}", n, n == 1 ? "" : "s");
  return out;
}

// The values a server's sheet opens with: what the document says, so
// that a field left as it is changes nothing.
auto ServerForm(const json& s) -> json {
  std::string options;
  for (const auto& o : s.value("options", json::array())) {
    options += std::format("{} {}\n", o.value("code", 0),
                           o.value("value", std::string()));
  }
  const auto& set = s["set"];
  return {{"zone", s.value("zone", std::string())},
          {"ranges", Joined(s.value("ranges", json::array()), ", ")},
          {"lease", s.value("lease", std::string())},
          {"static_only", s.value("static_only", false)},
          {"gateway", set.value("gateway", std::string())},
          {"dns", Joined(set.value("dns", json::array()), " ")},
          {"ntp", Joined(set.value("ntp", json::array()), " ")},
          {"domain", s.value("domain", std::string())},
          {"search", Joined(s.value("search", json::array()), " ")},
          {"options", options},
          {"address", s.value("address", std::string())},
          {"subnet", s.value("subnet", std::string())},
          {"exists", true}};
}

auto LeasesState(const lease::DeviceReport& r, std::size_t shown) -> json {
  switch (r.leases) {
    case lease::LeaseAvailability::kOk:
      return {{"ok", true},
              {"headline", shown == 0 ? "No device holds a lease" : ""},
              {"detail", shown == 0
                             ? "The lease file was read and is empty: "
                               "the server runs and no client has "
                               "asked."
                             : ""}};
    case lease::LeaseAvailability::kNoDhcpConfigured:
      return {{"ok", false},
              {"headline", "No DHCP server is live"},
              {"detail", "The configuration that is applied binds no "
                         "DHCP server to a zone, so there is no lease "
                         "to show."}};
    case lease::LeaseAvailability::kNoLeaseFileYet:
      return {{"ok", false},
              {"headline", "No lease file yet"},
              {"detail",
               std::format("DHCP is configured and {} does not exist: "
                           "the server has not started, or no client "
                           "has ever asked it.",
                           r.lease_path)}};
    case lease::LeaseAvailability::kUnreadable:
      break;
  }
  return {{"ok", false},
          {"headline", "The lease file cannot be read"},
          {"detail",
           std::format("{} is there and this page may not read it "
                       "({}). That is not the same as no devices.",
                       r.lease_path, r.detail)}};
}

auto UplinkJson(const UplinkLease& u) -> json {
  json out = {{"iface", u.iface}, {"zone", u.zone}};
  if (!u.readable) {
    out["state"] = "unknown";
    out["words"] = u.why.empty() ? "systemd-networkd did not answer"
                                 : u.why;
    return out;
  }
  if (!u.leased) {
    out["state"] = "none";
    out["words"] = "No lease: the port asks and nobody has answered.";
    return out;
  }
  out["state"] = "leased";
  out["address"] = u.address;
  out["gateway"] = u.gateway;
  out["server"] = u.server;
  out["dns"] = u.dns.empty() ? std::string("none")
                             : Joined(json(u.dns), ", ");
  out["held"] = u.held_s < 0 ? std::string()
                             : lease::FormatAge(u.held_s) + " ago";
  out["left"] = u.left_s < 0 ? std::string("unknown")
                             : "in " + lease::FormatAge(u.left_s);
  out["renews"] = u.renew_in_s < 0
                      ? std::string()
                      : "in " + lease::FormatAge(u.renew_in_s);
  return out;
}

}  // namespace

auto ParseUplinkLease(std::string_view networkctl_json,
                      std::int64_t boottime_usec) -> UplinkLease {
  UplinkLease out;
  const auto j = json::parse(networkctl_json, nullptr, false);
  if (!j.is_object() || !j.contains("Name")) {
    out.why = "systemd-networkd did not answer";
    return out;
  }
  out.readable = true;
  out.iface = j.value("Name", std::string());
  for (const auto& a : j.value("Addresses", json::array())) {
    if (a.value("ConfigSource", std::string()) != "DHCPv4") continue;
    const auto addr = Ipv4Of(a.value("Address", json()));
    if (addr.empty()) continue;
    out.leased = true;
    out.address = std::format("{}/{}", addr, a.value("PrefixLength", 0));
    out.server = Ipv4Of(a.value("ConfigProvider", json()));
    out.left_s = SecondsTo(a, "ValidLifetimeUSec", boottime_usec);
    break;
  }
  if (!out.leased) return out;
  for (const auto& r : j.value("Routes", json::array())) {
    if (r.value("ConfigSource", std::string()) != "DHCPv4") continue;
    if (r.value("DestinationPrefixLength", -1) != 0) continue;
    out.gateway = Ipv4Of(r.value("Gateway", json()));
    if (!out.gateway.empty()) break;
  }
  for (const auto& d : j.value("DNS", json::array())) {
    if (d.value("ConfigSource", std::string()) != "DHCPv4") continue;
    const auto addr = Ipv4Of(d.value("Address", json()));
    if (!addr.empty()) out.dns.push_back(addr);
  }
  if (const auto c = j.find("DHCPv4Client");
      c != j.end() && c->is_object() && c->contains("Lease")) {
    const auto& l = (*c)["Lease"];
    if (const auto t = l.find("LeaseTimestampUSec");
        t != l.end() && t->is_number_integer() &&
        t->get<std::int64_t>() <= boottime_usec) {
      out.held_s = (boottime_usec - t->get<std::int64_t>()) / 1000000;
    }
    out.renew_in_s = SecondsTo(l, "Timeout1USec", boottime_usec);
  }
  return out;
}

auto DhcpPageView(const DhcpPageInput& in) -> json {
  json out = {{"parses", true},           {"error", ""},
              {"servers", json::array()}, {"removed", json::array()},
              {"free_zones", json::array()},
              {"reservations", json::array()},
              {"leases", json::array()},  {"uplinks", json::array()}};
  const auto cand = sc::ParseSystemConfigString(in.system_text);
  const auto live = sc::ParseSystemConfigString(in.system_live);
  if (!cand) {
    out["parses"] = false;
    out["error"] = cand.error().diagnostics.empty()
                       ? std::string("the configuration does not parse")
                       : cand.error().diagnostics.front().Format();
  }
  const sc::SystemConfig none;
  const auto& cfg = cand ? *cand : none;
  const auto& running = live ? *live : none;

  // Who holds what now, by MAC and by zone.
  std::map<std::string, const lease::Device*> by_mac;
  std::map<std::string, std::size_t> held;
  for (const auto& d : in.report.devices) {
    if (!d.active) continue;
    by_mac[d.mac] = &d;
    ++held[d.zone];
  }

  const auto all = DhcpServersJson(cfg);
  out["free_zones"] = all["free_zones"];
  std::set<std::string> reserved_macs;
  for (auto s : all["servers"]) {
    const auto zone = s.value("zone", std::string());
    const auto* was = running.FindDhcp(zone);
    // What the candidate changes is said on the row it changes.
    s["state"] = was == nullptr
                     ? "new"
                     : DhcpServerJson(running, *was) == s ? "" : "changed";
    s["ranges_text"] = Joined(s.value("ranges", json::array()), ", ");
    s["handout"] = HandoutLine(s);
    s["leases_held"] = held.contains(zone) ? held[zone] : 0;
    s["n_reservations"] = s["reservations"].size();
    s["form"] = ServerForm(s).dump();
    for (const auto& r : s["reservations"]) {
      const auto mac = r.value("mac", std::string());
      const auto address = r.value("address", std::string());
      reserved_macs.insert(mac);
      std::string now = "no lease";
      std::string now_state;
      if (const auto it = by_mac.find(mac); it != by_mac.end()) {
        if (it->second->address == address) {
          now = "holds it";
          now_state = "good";
        } else {
          now = std::format("holds {} until it renews",
                            it->second->address);
          now_state = "warn";
        }
      }
      json form = {{"mac", mac},
                   {"was", mac},
                   {"address", address},
                   {"hostname", r.value("hostname", std::string())}};
      out["reservations"].push_back(
          {{"mac", mac},
           {"address", address},
           {"hostname", r.value("hostname", std::string())},
           {"zone", zone},
           {"now", now},
           {"now_state", now_state},
           {"form", form.dump()}});
    }
    out["servers"].push_back(std::move(s));
  }
  for (const auto& d : running.dhcp) {
    if (cfg.FindDhcp(d.bind.zone) == nullptr) {
      out["removed"].push_back(d.bind.zone);
    }
  }

  for (const auto& d : in.report.devices) {
    if (!d.active) continue;
    const bool reserved = reserved_macs.contains(d.mac);
    // A lease can be made a reservation where the candidate still
    // serves its zone.
    const bool can = !reserved && cfg.FindDhcp(d.zone) != nullptr;
    json form = {{"mac", d.mac},
                 {"was", ""},
                 {"address", d.address},
                 {"hostname", sc::IsDhcpHostname(d.hostname) ? d.hostname
                                                          : ""}};
    out["leases"].push_back(
        {{"address", d.address},
         {"mac", d.mac},
         {"hostname", d.hostname},
         {"zone", d.zone},
         {"expires", d.expiry == 0
                         ? std::string("never")
                         : d.expiry <= in.now_s
                               ? std::string("now")
                               : lease::FormatAge(d.expiry - in.now_s)},
         {"expiry_s", d.expiry},
         {"reserved", reserved},
         {"can_reserve", can},
         {"form", form.dump()}});
  }
  // By address, as a person looks for one: numerically.
  std::sort(out["leases"].begin(), out["leases"].end(),
            [](const json& a, const json& b) {
              const auto x = sc::ParseIpv4(a.value("address", ""));
              const auto y = sc::ParseIpv4(b.value("address", ""));
              return x.value_or(0) < y.value_or(0);
            });
  out["leases_state"] = LeasesState(in.report, out["leases"].size());
  out["unparsable"] = in.report.unparsable.size();

  for (const auto& u : in.uplinks) out["uplinks"].push_back(UplinkJson(u));
  out["counts"] = {{"servers", out["servers"].size()},
                   {"reservations", out["reservations"].size()},
                   {"leases", out["leases"].size()}};
  return out;
}

}  // namespace einheit::adapters::fw
