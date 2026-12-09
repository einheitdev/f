/// @file validate.cc
/// @brief Structural validation: named, located, refused.

#include "f/sysconfig/validate.h"

#include <algorithm>
#include <cctype>
#include <format>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "f/sysconfig/net.h"
#include "f/sysconfig/retention.h"

namespace f::sysconfig {
namespace {

class Validator {
 public:
  explicit Validator(const SystemConfig& cfg) : cfg_(cfg) {}

  auto Run() -> ValidationResult {
    CheckHostname();
    CheckTimezone();
    CheckZoneNames();
    CheckInterfaceNames();
    CheckHardwareIdentity();
    CheckInterfaceZones();
    CheckAddresses();
    CheckSubnetOverlap();
    CheckServiceZones();
    CheckDhcp();
    CheckDns();
    CheckNtp();
    CheckIpv6();
    CheckRoutes();
    CheckDefaultRoutes();
    CheckVlans();
    CheckLogging();
    CheckMetrics();
    CheckRetention();
    CheckAddressing();
    CheckSsh();
    return {std::move(diags_)};
  }

 private:
  const SystemConfig& cfg_;
  std::vector<Diagnostic> diags_;

  static auto Join(const std::vector<std::string>& v)
      -> std::string {
    std::string out;
    for (size_t i = 0; i < v.size(); ++i) {
      if (i) out += ", ";
      out += v[i];
    }
    return out;
  }

  auto Err(const std::string& code, const Span& span,
           const std::string& msg, const std::string& hint = "")
      -> void {
    diags_.push_back({code, Severity::kError, msg, span, hint});
  }

  auto Warn(const std::string& code, const Span& span,
            const std::string& msg, const std::string& hint = "")
      -> void {
    diags_.push_back({code, Severity::kWarning, msg, span, hint});
  }

  auto CheckHostname() -> void {
    const auto& h = cfg_.hostname;
    if (h.empty()) return;  // unmanaged; the image's name stands
    // RFC 1123 host label: letters, digits and hyphens, not starting
    // or ending with one, at most 63 octets. Checked here rather than
    // left to `hostnamectl` because a name it rejects is a name the
    // operator has to be told about at `check system`, not after a
    // half-applied configuration.
    if (h.size() > 63) {
      Err("SC010", {}, std::format(
          "hostname '{}' is {} characters; a host label may be at "
          "most 63", h, h.size()));
      return;
    }
    if (h.front() == '-' || h.back() == '-') {
      Err("SC010", {}, std::format(
          "hostname '{}' starts or ends with a hyphen", h));
      return;
    }
    for (const char c : h) {
      const bool ok = (c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-';
      if (!ok) {
        Err("SC010", {}, std::format(
            "hostname '{}' contains '{}'; a host label may hold only "
            "letters, digits and hyphens", h, c),
            "a dotted name belongs in DNS, not in the box's own name");
        return;
      }
    }
  }

  auto CheckTimezone() -> void {
    const auto& tz = cfg_.timezone;
    if (tz.empty()) return;  // unmanaged; the image's zone stands
    // Shape only. Whether the zone exists is a property of the
    // filesystem this validator must not touch -- it runs on a
    // candidate document, sometimes on a different machine from the
    // one that will apply it. The backend checks existence, where
    // getting it wrong is recoverable.
    if (tz == "UTC") return;
    const auto slash = tz.find('/');
    if (slash == std::string::npos || slash == 0 ||
        slash + 1 >= tz.size()) {
      Err("SC011", {}, std::format(
          "timezone '{}' is not an IANA zone name", tz),
          "IANA names look like Europe/Berlin or America/New_York; "
          "UTC is the one bare name");
      return;
    }
    for (const char c : tz) {
      const bool ok = (c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '/' ||
                      c == '_' || c == '-' || c == '+';
      if (!ok) {
        Err("SC011", {}, std::format(
            "timezone '{}' contains '{}', which no IANA zone name "
            "holds", tz, c));
        return;
      }
    }
  }

  /// Which interface can reach `via`, or empty if that is not
  /// determinable. Only statically addressed ports can answer: a
  /// DHCP port has no address at config time, so nothing can be
  /// shown to contain the gateway.
  auto InterfaceOwning(const std::string& via) const
      -> std::vector<std::string> {
    std::vector<std::string> out;
    const auto hop = ParseIpv4(via);
    if (!hop) return out;
    for (const auto& i : cfg_.interfaces) {
      if (i.mode != AddressMode::kStatic) continue;
      const auto pfx = ParseCidr4(i.address);
      if (pfx && pfx->Contains(*hop)) out.push_back(i.name);
    }
    return out;
  }

  /// The hint for a service that needs a subnet the model cannot
  /// know, because every port in its zone is addressed by the host.
  /// Empty when the zone has an f-addressed port, so the ordinary
  /// hint stands.
  auto ExternalOnlyHint(const std::string& zone) const -> std::string {
    const auto members = cfg_.InterfacesInZone(zone);
    if (members.empty()) return "";
    for (const auto* i : members) {
      if (i->addressing != Addressing::kExternal) return "";
    }
    return std::format(
        "every interface in zone '{}' is externally addressed, so the "
        "model does not know the subnet this would serve. Give the "
        "serving port `addressing: f` and its address here, or run "
        "the service from the host's own configuration",
        zone);
  }

  /// `addressing: external` is a promise: for those ports f writes no
  /// networkd unit and runs no networkctl, hostnamectl or
  /// timedatectl. Anything in the document that only makes sense if
  /// f did one of those things is a contradiction, and it is refused
  /// rather than quietly dropped -- an address that is written down
  /// and not applied is a configuration that lies about the box.
  auto CheckAddressing() -> void {
    std::map<std::string, const Interface*> by_name;
    for (const auto& i : cfg_.interfaces) by_name[i.name] = &i;

    for (const auto& i : cfg_.interfaces) {
      if (i.addressing != Addressing::kExternal) {
        // An f-owned VLAN is attached by a `VLAN=` line in its
        // parent's .network, which f does not write for an external
        // parent. The device would be created and never carry a
        // frame.
        if (i.vlan != 0 && !i.parent.empty()) {
          auto it = by_name.find(i.parent);
          if (it != by_name.end() &&
              it->second->addressing == Addressing::kExternal) {
            Err("SC085", i.span, std::format(
                "VLAN subinterface '{}' is addressed by f but rides "
                "on '{}', whose addressing is external",
                i.name, i.parent),
                "f attaches a VLAN through its parent's networkd "
                "unit, and writes none for an external port. Create "
                "the VLAN in the host's configuration and give it "
                "`addressing: external` too, or let f own the "
                "parent");
          }
        }
        continue;
      }
      std::vector<std::string> set;
      if (i.mode == AddressMode::kDhcpClient) {
        set.push_back("address: dhcp");
      } else if (i.mode == AddressMode::kStatic) {
        set.push_back("address: " + i.address);
      }
      if (!i.address6.empty()) set.push_back("address6: " + i.address6);
      if (!i.gateway.empty()) set.push_back("gateway: " + i.gateway);
      if (i.vlan != 0) set.push_back(std::format("vlan: {}", i.vlan));
      if (!i.parent.empty()) set.push_back("parent: " + i.parent);
      if (!set.empty()) {
        Err("SC081", i.span, std::format(
            "interface '{}' sets {}, but its addressing is external: "
            "the host's network configuration owns it, and f writes "
            "nothing for it",
            i.name, Join(set)),
            "remove the key and configure it where the host's network "
            "is configured (netplan, cloud-init, NetworkManager), or "
            "give this interface `addressing: f` to have f own it");
      }
    }

    for (const auto& r : cfg_.routes) {
      if (r.interface.empty()) continue;
      auto it = by_name.find(r.interface);
      if (it == by_name.end()) continue;
      if (it->second->addressing != Addressing::kExternal) continue;
      Err("SC082", r.span, std::format(
          "route to {} rides on '{}', whose addressing is external",
          r.to, r.interface),
          "f renders routes into the networkd unit it writes for a "
          "port, and writes none for this one. Add the route to the "
          "host's network configuration");
    }

    if (cfg_.addressing == Addressing::kExternal) {
      if (!cfg_.hostname.empty()) {
        Err("SC083", {}, std::format(
            "hostname '{}' is set, but addressing is external, so the "
            "host's name is the host's", cfg_.hostname),
            "remove `hostname:` and set it where the host is "
            "provisioned (cloud-init `hostname:`, or hostnamectl)");
      }
      if (!cfg_.timezone.empty()) {
        Err("SC083", {}, std::format(
            "timezone '{}' is set, but addressing is external, so the "
            "host's timezone is the host's", cfg_.timezone),
            "remove `timezone:` and set it where the host is "
            "provisioned (cloud-init `timezone:`, or timedatectl)");
      }
    }

    // `ra` makes the box a v6 router: it needs a v6 address of its
    // own on the zone, and it turns on net.ipv6.conf.all.forwarding,
    // which the kernel copies to every interface -- and a port with
    // forwarding on ignores router advertisements. On a host whose v6
    // comes from an RA, that is the host's v6 gone.
    if (cfg_.AnyExternal()) {
      for (const auto& z : cfg_.zones) {
        if (z.ipv6 != Ipv6Stance::kRouterAdvertise) continue;
        Err("SC084", z.span, std::format(
            "zone '{}' asks for ipv6: ra, but {} externally "
            "addressed", z.name,
            Join(cfg_.ExternalInterfaceNames()) +
                (cfg_.ExternalInterfaceNames().size() == 1 ? " is"
                                                           : " are")),
            "being the v6 router turns on IPv6 forwarding for the "
            "whole host, and the kernel then ignores the router "
            "advertisements those ports take their addresses from. "
            "Use `ipv6: off`, or let f own every port");
      }
    }
  }

  // `ssh:` (f/sysconfig/ssh.h). Who may reach the port is the
  // policy's to say and is not judged here: a document cannot see it.
  auto CheckSsh() -> void {
    const auto& ssh = cfg_.ssh;
    if (!ssh.stated) return;
    if (ssh.port < 1 || ssh.port > 65535) {
      Err("SC132", ssh.span,
          std::format("ssh.port {} is not from 1 to 65535", ssh.port));
    } else if (ssh.port == 443 || ssh.port == 53) {
      // The console listens on 443 and dnsmasq on 53; sshd binds every
      // address, so it would take the port from them, or fail to.
      Err("SC132", ssh.span,
          std::format("ssh.port {} is {}'s on this box", ssh.port,
                      ssh.port == 443 ? "the web console" : "DNS"),
          "22, or a free port above 1024 such as 2222");
    }
    if (ssh.root_login != "keys" && ssh.root_login != "off") {
      Err("SC133", ssh.span,
          std::format("ssh.root_login '{}' is neither keys nor off",
                      ssh.root_login),
          "keys: root signs in only with a key from its break-glass "
          "list; off: root does not sign in over SSH");
    }
  }

  auto CheckRetention() -> void {
    const auto& r = cfg_.retention;
    if (!r.stated) return;
    const std::pair<const char*, int> values[] = {
        {"journal_mb", r.journal_mb}, {"journal_days", r.journal_days},
        {"file_mb", r.file_mb},       {"keep", r.keep},
        {"history_mb", r.history_mb}, {"snapshots", r.snapshots}};
    for (const auto& [key, v] : values) {
      if (v == 0) continue;
      for (const auto& b : RetentionBounds()) {
        if (std::string_view(b.key) != key) continue;
        if (v < b.least || v > b.most) {
          Err("SC075", r.span,
              std::format("logging.retention.{} is {}, not {} to {}", key,
                          v, b.least, b.most));
        }
      }
    }
  }

  auto CheckMetrics() -> void {
    const auto& m = cfg_.metrics;
    if (!m.stated) return;
    if (m.port < 1 || m.port > 65535) {
      Err("SC090", m.span,
          std::format("metrics port {} is out of range", m.port));
    } else if (m.port == 22 || m.port == 80 || m.port == 443 ||
               m.port == 53 || m.port == 67 || m.port == 123) {
      // The console, ssh and the box's own services already have
      // these; two listeners on one port is one that does not start.
      Err("SC090", m.span,
          std::format("metrics port {} is one this box already serves",
                      m.port),
          "the default is 9890");
    }
    if (!m.bind.empty() && !ParseIpv4(m.bind)) {
      Err("SC091", m.span,
          std::format("metrics bind '{}' is not an IPv4 address",
                      m.bind),
          "leave it out: the policy then decides, as for the console");
    }
    if (m.enabled && !m.tls && !m.auth) {
      Warn("SC092", m.span,
           "metrics are served over plain HTTP without a password: "
           "anyone who reaches the port reads them",
           "`set metrics tls on` and `set metrics auth on`");
    }
  }

  auto CheckLogging() -> void {
    std::set<std::pair<std::string, int>> seen;
    for (const auto& t : cfg_.log_targets) {
      if (t.host.empty()) {
        Err("SC070", t.span, "a log target must name a host",
            "host: <address of the collector>");
        continue;
      }
      if (t.protocol != "udp" && t.protocol != "tcp" &&
          t.protocol != "tls") {
        Err("SC070", t.span, std::format(
            "log target '{}': protocol '{}' is not udp, tcp or tls",
            t.host, t.protocol));
      }
      if (t.format != "legacy" && t.format != "rfc5424" &&
          t.format != "json") {
        Err("SC073", t.span, std::format(
            "log target '{}': format '{}' is not legacy, rfc5424 or json",
            t.host, t.format));
      }
      for (const auto& st : t.streams) {
        const bool known = std::any_of(
            std::begin(kLogStreams), std::end(kLogStreams),
            [&](const char* k) { return st == k; });
        if (!known) {
          Err("SC073", t.span, std::format(
              "log target '{}': '{}' is not a stream", t.host, st),
              "all, system, drops, flows, leases, changes, updates, audit");
        }
      }
      if (t.rate != 0 && (t.rate < 1 || t.rate > kLogRateMax)) {
        Err("SC073", t.span, std::format(
            "log target '{}': rate {} is not 1 to {} lines a second",
            t.host, t.rate, kLogRateMax));
      }
      if (t.protocol == "tls") {
        // A TLS collector that is not checked against a CA of the
        // operator's is a collector anybody on the way can be.
        const std::string dir = std::string(kLogCaDir) + "/";
        if (t.ca.empty()) {
          Err("SC074", t.span, std::format(
              "log target '{}': tls needs the collector's CA (`ca:`)",
              t.host),
              "einheit-f set log remote <host> protocol tls ca <pem file>");
        } else if (!t.ca.starts_with(dir) || t.ca.find("..") !=
                                                 std::string::npos) {
          Err("SC074", t.span, std::format(
              "log target '{}': ca '{}' is not a file under {}", t.host,
              t.ca, dir));
        }
      } else if (!t.ca.empty() || !t.server_name.empty()) {
        Err("SC074", t.span, std::format(
            "log target '{}': ca and server_name are for protocol tls",
            t.host));
      }
      for (const char ch : t.server_name) {
        const auto u = static_cast<unsigned char>(ch);
        if (!(std::isalnum(u) || ch == '.' || ch == '-')) {
          Err("SC074", t.span, std::format(
              "log target '{}': '{}' is not a host name", t.host,
              t.server_name));
          break;
        }
      }
      if (t.port < 1 || t.port > 65535) {
        Err("SC070", t.span, std::format(
            "log target '{}': port {} is out of range", t.host,
            t.port));
      }
      if (!seen.insert({t.host, t.port}).second) {
        // Two identical targets means every line is sent twice, and
        // the duplicate is invisible from this end.
        Err("SC071", t.span, std::format(
            "log target {}:{} is listed twice", t.host, t.port));
      }
    }

    // UDP loses lines silently, which is the wrong default for the
    // evidence trail of a security appliance -- but it is what every
    // collector accepts, so it is a warning and not a refusal.
    for (const auto& t : cfg_.log_targets) {
      if (t.protocol == "udp") {
        Warn("SC072", t.span, std::format(
            "log target {}:{} uses UDP, which drops lines without "
            "saying so", t.host, t.port),
            "use `protocol tcp` where losing log lines silently is "
            "not acceptable");
      }
    }
  }

  auto CheckVlans() -> void {
    std::map<std::string, const Interface*> by_name;
    for (const auto& i : cfg_.interfaces) by_name[i.name] = &i;
    std::set<std::pair<std::string, int>> seen;

    for (const auto& i : cfg_.interfaces) {
      if (i.vlan == 0) {
        if (!i.parent.empty()) {
          Err("SC060", i.span, std::format(
              "interface '{}' names a parent but no vlan", i.name),
              "`parent:` is only meaningful on a VLAN "
              "subinterface; add `vlan: <id>` or drop it");
        }
        continue;
      }
      if (i.vlan < 1 || i.vlan > 4094) {
        Err("SC060", i.span, std::format(
            "interface '{}': vlan {} is out of range", i.name,
            i.vlan),
            "802.1Q IDs run 1..4094; 0 means untagged and 4095 is "
            "reserved");
      }
      if (!i.match.value.empty()) {
        Err("SC061", i.span, std::format(
            "VLAN subinterface '{}' has its own mac/path", i.name),
            "a subinterface has no hardware of its own — pin the "
            "parent instead");
      }
      if (i.parent.empty()) {
        Err("SC061", i.span, std::format(
            "VLAN subinterface '{}' names no parent", i.name),
            "parent: <the physical port carrying the trunk>");
        continue;
      }
      auto it = by_name.find(i.parent);
      if (it == by_name.end()) {
        Err("SC061", i.span, std::format(
            "VLAN subinterface '{}' rides on '{}', which is not an "
            "interface", i.name, i.parent));
        continue;
      }
      if (it->second->vlan != 0) {
        // Refused rather than silently produced: systemd will make
        // the device, and a stacked tag nobody meant is the sort of
        // thing found by wondering why a subnet is unreachable.
        Err("SC061", i.span, std::format(
            "VLAN subinterface '{}' rides on '{}', which is itself a "
            "VLAN", i.name, i.parent),
            "stacked tags (QinQ) are not supported; ride on the "
            "physical port");
        continue;
      }
      if (!seen.insert({i.parent, i.vlan}).second) {
        Err("SC061", i.span, std::format(
            "vlan {} is defined twice on '{}'", i.vlan, i.parent));
      }

      // The one that matters, and the reason this check exists at
      // all. Zone membership is what the firewall attaches to, and
      // native XDP runs on the physical device BEFORE the kernel
      // demuxes the tag -- so a program attached to a VLAN device
      // never sees a packet. The subinterface is still the right
      // place for addresses and for services; it is the wrong place
      // for a policy, and nothing else would have said so.
      if (!i.zone.empty()) {
        Warn("SC062", i.span, std::format(
            "VLAN subinterface '{}' is in zone '{}'. Services bound "
            "to that zone work, but the firewall cannot filter here: "
            "native XDP runs on '{}' before the kernel strips the "
            "tag, so a policy attached to '{}' sees nothing",
            i.name, i.zone, i.parent, i.name),
            std::format(
                "put '{}' in the zone the policy attaches to and "
                "match `pkt.vlan_id == {}` in the rules",
                i.parent, i.vlan));
      }
    }
  }

  auto CheckRoutes() -> void {
    for (const auto& r : cfg_.routes) {
      if (r.to.empty()) {
        Err("SC050", r.span, "a route must have a destination",
            "to: 10.8.0.0/16");
        continue;
      }
      const bool v6_dst = r.to.find(':') != std::string::npos;
      if (v6_dst) {
        if (!ParseCidr6(r.to)) {
          Err("SC050", r.span, std::format(
              "route destination '{}' is not an IPv6 prefix", r.to));
          continue;
        }
      } else if (!ParseCidr4(r.to)) {
        Err("SC050", r.span, std::format(
            "route destination '{}' is not a CIDR prefix", r.to),
            "a prefix, not a bare address: 10.8.0.0/16, not 10.8.0.0");
        continue;
      }
      if (r.via.empty()) {
        Err("SC051", r.span, std::format(
            "route to {} has no next hop", r.to),
            "via: <address of the router that reaches it>");
        continue;
      }
      const bool v6_hop = r.via.find(':') != std::string::npos;
      if (v6_hop != v6_dst) {
        // Worth its own error rather than falling through to
        // "unreachable": mixing families is a typo with a confusing
        // downstream symptom, and the kernel would simply refuse.
        Err("SC052", r.span, std::format(
            "route to {} goes via {}, which is a different address "
            "family", r.to, r.via));
        continue;
      }
      if (!v6_hop && !ParseIpv4(r.via)) {
        Err("SC051", r.span, std::format(
            "route next hop '{}' is not an address", r.via));
        continue;
      }

      if (!r.interface.empty()) {
        const bool known = std::any_of(
            cfg_.interfaces.begin(), cfg_.interfaces.end(),
            [&](const Interface& i) { return i.name == r.interface; });
        if (!known) {
          Err("SC053", r.span, std::format(
              "route to {} names interface '{}', which does not "
              "exist", r.to, r.interface));
        }
        continue;
      }

      // No interface named, so it has to be derived. v6 has no
      // Contains() here, so a v6 route must say which port it uses
      // rather than be guessed at.
      if (v6_dst) {
        Err("SC053", r.span, std::format(
            "IPv6 route to {} must name its interface", r.to),
            "interface: <port that reaches the next hop>");
        continue;
      }
      const auto owners = InterfaceOwning(r.via);
      if (owners.empty()) {
        Err("SC054", r.span, std::format(
            "nothing on this box can reach next hop {} for the "
            "route to {}", r.via, r.to),
            "give an interface a static address in that subnet, or "
            "name the interface explicitly (required for a DHCP "
            "port, which has no address until it is up)");
      } else if (owners.size() > 1) {
        Err("SC053", r.span, std::format(
            "next hop {} is reachable on {} interfaces ({}), so the "
            "route to {} is ambiguous", r.via, owners.size(),
            Join(owners), r.to),
            "name the interface this route should use");
      }
    }
  }

  auto CheckZoneNames() -> void {
    std::set<std::string> seen;
    for (const auto& z : cfg_.zones) {
      if (z.name.empty()) {
        Err("SC001", z.span, "a zone must have a name");
        continue;
      }
      if (!seen.insert(z.name).second) {
        Err("SC001", z.span,
            std::format("duplicate zone name '{}'", z.name));
      }
    }
  }

  auto CheckInterfaceNames() -> void {
    std::set<std::string> seen;
    for (const auto& i : cfg_.interfaces) {
      if (i.name.empty()) {
        Err("SC002", i.span, "an interface must have a name");
        continue;
      }
      if (!seen.insert(i.name).second) {
        Err("SC002", i.span,
            std::format("duplicate interface name '{}'", i.name));
      }
    }
  }

  auto CheckHardwareIdentity() -> void {
    std::map<std::string, std::string> owner;
    for (const auto& i : cfg_.interfaces) {
      // A VLAN subinterface has no hardware of its own; it inherits
      // its parent's, and the parent is the one that must be pinned.
      if (i.vlan != 0) continue;
      // An externally addressed port is named by the host, so the key
      // IS the identity: there is no rename to pin. `mac:`/`path:`
      // may still be given, and then `show system` checks that the
      // port under that name carries it.
      if (i.match.value.empty() &&
          i.addressing == Addressing::kExternal) {
        continue;
      }
      if (i.match.value.empty()) {
        Err("SC004", i.span,
            std::format(
                "interface '{}' has no hardware identity", i.name),
            "give it `mac:` or `path:` — a name derived from probe "
            "order can be reassigned by udev, and a firewall "
            "pointing at the wrong port is a bypass, not an outage");
        continue;
      }
      if (i.match.kind == MatchKind::kMac &&
          !IsMacAddress(i.match.value)) {
        Err("SC004", i.span,
            std::format("interface '{}': '{}' is not a MAC address",
                        i.name, i.match.value),
            "six colon-separated hex octets, e.g. 52:54:00:11:22:33");
        continue;
      }
      auto key = std::format(
          "{}:{}",
          i.match.kind == MatchKind::kMac ? "mac" : "path",
          i.match.value);
      auto [it, fresh] = owner.emplace(key, i.name);
      if (!fresh) {
        Err("SC003", i.span,
            std::format("interfaces '{}' and '{}' both claim "
                        "hardware {}",
                        it->second, i.name, i.match.value),
            "one physical port, one durable name");
      }
    }
  }

  auto CheckInterfaceZones() -> void {
    for (const auto& i : cfg_.interfaces) {
      if (i.zone.empty()) continue;
      if (cfg_.FindZone(i.zone) == nullptr) {
        Err("SC005", i.span,
            std::format("interface '{}' is in zone '{}', which is "
                        "not declared",
                        i.name, i.zone),
            "declare it under `zones:`");
      }
    }
  }

  auto CheckAddresses() -> void {
    for (const auto& i : cfg_.interfaces) {
      if (i.mode != AddressMode::kStatic) {
        if (!i.gateway.empty() &&
            i.mode == AddressMode::kUnconfigured) {
          Warn("SC011", i.span,
               std::format("interface '{}' has a gateway but no "
                           "address",
                           i.name));
        }
        if (!i.gateway.empty() &&
            i.mode == AddressMode::kDhcpClient) {
          Warn("SC011", i.span,
               std::format("interface '{}' has a gateway but takes "
                           "its address from DHCP: the lease names "
                           "the router and gateway {} is not used",
                           i.name, i.gateway),
               "remove the `gateway:` line, or give the interface a "
               "static address");
        }
        continue;
      }
      auto pfx = ParseCidr4(i.address);
      if (!pfx) {
        Err("SC010", i.span,
            std::format("interface '{}': '{}' is not an IPv4 "
                        "address with a prefix",
                        i.name, i.address),
            "e.g. 10.10.0.1/24, or `dhcp`, or omit for no address");
        continue;
      }
      if (!i.gateway.empty()) {
        if (auto no = CheckGateway(i.name, i.address, i.gateway)) {
          Err("SC011", i.span, no->message, no->hint);
        }
      }
    }
  }

  /// Two default routes of one metric are a choice the kernel makes
  /// per packet. A warning and not a refusal: a document written by
  /// hand for two uplinks may mean it, and a DHCP port's own default
  /// route (which nothing here can see) already competes the same way.
  auto CheckDefaultRoutes() -> void {
    struct Source {
      std::string what;
      int metric;
      Span span;
    };
    std::vector<Source> sources;
    for (const auto& i : cfg_.interfaces) {
      if (i.gateway.empty() || i.mode != AddressMode::kStatic) continue;
      sources.push_back({std::format("gateway {} on interface '{}'",
                                     i.gateway, i.name),
                         0, i.span});
    }
    for (const auto& r : cfg_.routes) {
      const auto to = ParseCidr4(r.to);
      if (!to || to->bits != 0) continue;
      sources.push_back(
          {std::format("the route to {} via {}", r.to, r.via), r.metric,
           r.span});
    }
    for (std::size_t a = 0; a < sources.size(); ++a) {
      for (std::size_t b = a + 1; b < sources.size(); ++b) {
        if (sources[a].metric != sources[b].metric) continue;
        Warn("SC055", sources[b].span,
             std::format("two IPv4 default routes of the same metric: "
                         "{} and {}",
                         sources[a].what, sources[b].what),
             "keep one, or give the routes different metrics; which "
             "one a packet takes is otherwise the kernel's choice");
      }
    }
  }

  /// Two zones that overlap in address space cannot be routed between
  /// and cannot be told apart by a DHCP server. Same-zone overlap is
  /// odd but sometimes deliberate (two ports on one segment), so it
  /// warns rather than refuses.
  auto CheckSubnetOverlap() -> void {
    struct Entry {
      const Interface* iface;
      Prefix4 pfx;
    };
    std::vector<Entry> entries;
    for (const auto& i : cfg_.interfaces) {
      if (i.mode != AddressMode::kStatic) continue;
      auto p = ParseCidr4(i.address);
      if (p) entries.push_back({&i, *p});
    }
    for (std::size_t a = 0; a < entries.size(); ++a) {
      for (std::size_t b = a + 1; b < entries.size(); ++b) {
        if (!PrefixesOverlap(entries[a].pfx, entries[b].pfx)) {
          continue;
        }
        const auto* ia = entries[a].iface;
        const auto* ib = entries[b].iface;
        auto msg = std::format(
            "subnets overlap: '{}' ({}, zone '{}') and '{}' ({}, "
            "zone '{}')",
            ia->name, ia->address,
            ia->zone.empty() ? "-" : ia->zone, ib->name,
            ib->address, ib->zone.empty() ? "-" : ib->zone);
        if (ia->zone != ib->zone) {
          Err("SC012", ib->span, msg,
              "two zones sharing address space cannot be routed "
              "between, and a DHCP server cannot tell them apart");
        } else {
          Warn("SC012", ib->span, msg);
        }
      }
    }
  }

  /// One place answers "does this service have somewhere to run", for
  /// every service kind.
  auto CheckBinding(const ServiceBinding& bind,
                    const std::string& what) -> void {
    if (bind.zone.empty()) {
      Err("SC020", bind.span,
          std::format("{} is not bound to a zone", what),
          "every service binds to a zone; it never names an "
          "interface");
      return;
    }
    if (cfg_.FindZone(bind.zone) == nullptr) {
      Err("SC020", bind.span,
          std::format("{} is bound to zone '{}', which is not "
                      "declared",
                      what, bind.zone),
          "declare it under `zones:`");
      return;
    }
    if (cfg_.InterfacesInZone(bind.zone).empty()) {
      Err("SC021", bind.span,
          std::format("{} is bound to zone '{}', which has no "
                      "interfaces",
                      what, bind.zone),
          "a service with nowhere to answer is a service that "
          "silently does nothing");
    }
  }

  auto CheckServiceZones() -> void {
    for (const auto& d : cfg_.dhcp) {
      CheckBinding(d.bind, "dhcp server");
    }
    for (const auto& d : cfg_.dns) {
      CheckBinding(d.bind, "dns forwarder");
    }
    for (const auto& n : cfg_.ntp) {
      // A client-only entry has no placement, so it has nothing to
      // check. Only the server half is bound to anywhere.
      if (n.serve) CheckBinding(n.bind, "ntp server");
    }
  }

  auto CheckNtp() -> void {
    std::set<std::string> zones_served;
    bool any_upstream = false;
    for (const auto& n : cfg_.ntp) {
      if (!n.upstreams.empty()) any_upstream = true;
      for (const auto& u : n.upstreams) {
        // Hostnames are legitimate here — pool.ntp.org is the normal
        // answer — so only obvious nonsense is refused.
        if (u.empty() || u.find(' ') != std::string::npos) {
          Err("SC040", n.bind.span,
              std::format("ntp upstream '{}' is not an address or "
                          "hostname",
                          u));
        }
      }
      if (!n.serve) continue;
      const auto& zone = n.bind.zone;
      if (zone.empty() || cfg_.FindZone(zone) == nullptr) continue;
      if (!zones_served.insert(zone).second) {
        Err("SC041", n.bind.span,
            std::format("more than one ntp server bound to zone "
                        "'{}'",
                        zone));
      }
      // The rogue-service check, in the shape SC022 gave it for DHCP.
      // A zone whose port takes its own address from somebody else's
      // server is a zone we are a guest on; answering time queries
      // there makes us a second authority on somebody's network.
      for (const auto* i : cfg_.InterfacesInZone(zone)) {
        if (i->mode == AddressMode::kDhcpClient) {
          Err("SC042", n.bind.span,
              std::format(
                  "ntp server is bound to zone '{}', but interface "
                  "'{}' in that zone is a dhcp *client*",
                  zone, i->name),
              "we would be answering on a network we are a guest "
              "of; set `serve: false`, or move the uplink to its "
              "own zone");
        }
      }
      if (!ZoneSubnet(zone)) {
        Err("SC043", n.bind.span,
            std::format("ntp server on zone '{}' has no statically "
                        "addressed interface to answer from",
                        zone),
            ExternalOnlyHint(zone).empty()
                ? "give one interface in the zone a static address — "
                  "a server with no address to bind is a service "
                  "that silently does nothing"
                : ExternalOnlyHint(zone));
      }
    }
    // Not an error: a box with no upstream is a legitimate,
    // deliberate configuration. It is a *warning* because the
    // consequence is invisible — conntrack timeouts, rate-limit
    // windows and every log line are stated in a clock that will
    // never be set, and on a board with no battery-backed RTC that
    // means logs stamped 1970.
    if (!cfg_.ntp.empty() && !any_upstream) {
      Warn("SC044", cfg_.ntp.front().bind.span,
           "no ntp upstream is configured, so nothing will ever set "
           "this box's clock",
           "add `upstream: [...]` — log timestamps, conntrack "
           "timeouts and rate-limit windows all depend on it, and a "
           "board with no battery-backed RTC boots at 1970");
    }
  }

  /// The zone's own address on the segment it serves. A DHCP server
  /// needs one: it is the subnet the pool must live in and the address
  /// handed out as the gateway.
  auto ZoneSubnet(const std::string& zone) const
      -> std::optional<Prefix4> {
    for (const auto* i : cfg_.InterfacesInZone(zone)) {
      if (i->mode != AddressMode::kStatic) continue;
      auto p = ParseCidr4(i->address);
      if (p) return p;
    }
    return std::nullopt;
  }

  auto CheckDhcp() -> void {
    std::set<std::string> zones_served;
    for (const auto& d : cfg_.dhcp) {
      const auto& zone = d.bind.zone;
      if (zone.empty() || cfg_.FindZone(zone) == nullptr) continue;
      if (!zones_served.insert(zone).second) {
        Err("SC023", d.bind.span,
            std::format("more than one dhcp server bound to zone "
                        "'{}'",
                        zone));
      }

      // The rogue-DHCP structural check. A zone whose port takes its
      // own address from someone else's DHCP server is a zone we are
      // a client on; running a server there makes us the second
      // answer on somebody's network.
      for (const auto* i : cfg_.InterfacesInZone(zone)) {
        if (i->mode == AddressMode::kDhcpClient) {
          Err("SC022", d.bind.span,
              std::format(
                  "dhcp server is bound to zone '{}', but interface "
                  "'{}' in that zone is a dhcp *client*",
                  zone, i->name),
              "we would be answering on a network we are a client "
              "of; move the uplink to its own zone");
        }
      }

      auto subnet = ZoneSubnet(zone);
      if (!subnet) {
        Err("SC024", d.bind.span,
            std::format("dhcp server on zone '{}' has no "
                        "statically addressed interface to serve "
                        "from",
                        zone),
            ExternalOnlyHint(zone).empty()
                ? "give one interface in the zone a static address, "
                  "e.g. 10.10.0.1/24"
                : ExternalOnlyHint(zone));
        continue;
      }

      CheckDhcpRanges(d, *subnet);
      CheckDhcpHandout(d, *subnet);
      CheckDhcpOptions(d);

      std::set<std::string> macs;
      std::set<std::string> addresses;
      for (const auto& r : d.reservations) {
        if (!IsMacAddress(r.mac)) {
          Err("SC027", r.span,
              std::format("reservation '{}' is not a MAC address",
                          r.mac));
          continue;
        }
        if (!macs.insert(r.mac).second) {
          Err("SC027", r.span,
              std::format("duplicate reservation for {}", r.mac));
        }
        // The name goes into the generated dnsmasq file and into
        // DNS, so it is a host label or it is refused.
        if (!r.hostname.empty() && !IsDhcpHostname(r.hostname)) {
          Err("SC027", r.span,
              std::format("reservation {}: '{}' is not a hostname",
                          r.mac, r.hostname),
              "letters, digits, '-' and '_', at most 63, e.g. bench-3");
        }
        auto a = ParseIpv4(r.address);
        if (!a) {
          Err("SC027", r.span,
              std::format("reservation {}: '{}' is not an IPv4 "
                          "address",
                          r.mac, r.address));
          continue;
        }
        if (!addresses.insert(r.address).second) {
          Err("SC027", r.span,
              std::format("reservation {}: {} is already reserved "
                          "for another device",
                          r.mac, r.address),
              "one address, one device: two that answer on it take "
              "each other off the network");
        }
        if (!subnet->Contains(*a)) {
          Err("SC027", r.span,
              std::format("reservation {} -> {} is outside zone "
                          "'{}' subnet {}/{}",
                          r.mac, r.address, zone,
                          FormatIpv4(subnet->Network()),
                          subnet->bits));
        }
      }
      if (d.static_only && d.reservations.empty()) {
        Warn("SC038", d.bind.span,
             std::format("dhcp on zone '{}' answers only reserved "
                         "devices and has no reservation: nobody "
                         "gets an address",
                         zone),
             "add a reservation (`set reservation <mac> <address>`) "
             "or turn static_only off");
      }
    }
  }

  /// Every pool: two addresses, in order, on the segment, and no two
  /// pools sharing an address.
  auto CheckDhcpRanges(const DhcpServer& d, const Prefix4& subnet)
      -> void {
    const auto& zone = d.bind.zone;
    const auto own = cfg_.OwnAddressesInZone(zone);
    // A pool written as a network spans its host addresses here, so
    // the segment and the overlap are judged on what it covers.
    struct Seen {
      std::uint32_t start;
      std::uint32_t end;
      std::string written;
    };
    std::vector<Seen> seen;
    for (const auto& r : d.Ranges()) {
      auto start = ParseIpv4(r.start);
      auto end = ParseIpv4(r.end);
      if (!start || !end) {
        Err("SC025", d.bind.span,
            std::format("dhcp range '{}-{}' on zone '{}' is not "
                        "two IPv4 addresses",
                        r.start, r.end, zone));
        continue;
      }
      if (*start > *end) {
        Err("SC025", d.bind.span,
            std::format("dhcp range on zone '{}' runs backwards: "
                        "{} > {}",
                        zone, r.start, r.end));
        continue;
      }
      if (!subnet.Contains(*start) || !subnet.Contains(*end)) {
        Err("SC026", d.bind.span,
            std::format("dhcp range {} is outside zone '{}' "
                        "subnet {}/{}",
                        r.Written(), zone,
                        FormatIpv4(subnet.Network()), subnet.bits),
            "the pool has to be on the segment the server answers "
            "on");
      } else if (!r.prefix.empty() &&
                 ExpandDhcpPools({r}, own).empty()) {
        Err("SC025", d.bind.span,
            std::format("dhcp range {} on zone '{}' has no address "
                        "left to hand out: this box's own addresses "
                        "take all of it",
                        r.Written(), zone),
            "a wider prefix, or <first>-<last>");
      }
      for (const auto& s : seen) {
        if (*start <= s.end && s.start <= *end) {
          Err("SC036", d.bind.span,
              std::format("dhcp ranges on zone '{}' overlap: {} "
                          "and {}",
                          zone, s.written, r.Written()),
              "two pools that share an address are one pool: write "
              "it as one range");
        }
      }
      seen.push_back({*start, *end, r.Written()});
    }
    // dnsmasq raises anything shorter to two minutes without a word,
    // so the document would say one lease time and the clients get
    // another.
    // A warning, not a refusal: a document that has said `60s` for
    // years still serves, with the two minutes it always really had.
    if (d.lease_seconds < 120) {
      Warn("SC039", d.bind.span,
           std::format("dhcp lease on zone '{}' is {}s, and clients "
                       "get two minutes: the server gives nothing "
                       "shorter",
                       zone, d.lease_seconds),
           "lease: 2m or longer");
    }
  }

  /// What the server hands out beside the address: every value is
  /// written into the generated dnsmasq file, so every value is
  /// checked for being what its key says.
  auto CheckDhcpHandout(const DhcpServer& d, const Prefix4& subnet)
      -> void {
    const auto& zone = d.bind.zone;
    auto addresses = [&](const std::vector<std::string>& list,
                         const char* key) {
      for (const auto& a : list) {
        if (ParseIpv4(a)) continue;
        Err("SC033", d.bind.span,
            std::format("dhcp on zone '{}': {} entry '{}' is not an "
                        "IPv4 address",
                        zone, key, a));
      }
    };
    addresses(d.dns_servers, "dns_servers");
    addresses(d.ntp_servers, "ntp_servers");
    if (!d.gateway.empty()) {
      auto gw = ParseIpv4(d.gateway);
      if (!gw) {
        Err("SC033", d.bind.span,
            std::format("dhcp on zone '{}': gateway '{}' is not an "
                        "IPv4 address",
                        zone, d.gateway));
      } else if (!subnet.Contains(*gw)) {
        Err("SC033", d.bind.span,
            std::format("dhcp on zone '{}': gateway {} is outside "
                        "the zone's subnet {}/{}",
                        zone, d.gateway,
                        FormatIpv4(subnet.Network()), subnet.bits),
            "a client can only reach a router on its own segment");
      }
    }
    if (!d.domain.empty() && !IsDomainName(d.domain)) {
      Err("SC034", d.bind.span,
          std::format("dhcp on zone '{}': domain '{}' is not a "
                      "domain name",
                      zone, d.domain),
          "e.g. lan.example.com");
    }
    for (const auto& name : d.search) {
      if (IsDomainName(name)) continue;
      Err("SC034", d.bind.span,
          std::format("dhcp on zone '{}': search entry '{}' is not "
                      "a domain name",
                      zone, name));
    }
    if (d.dns_servers.empty() && !cfg_.ZoneServesDns(zone)) {
      Warn("SC037", d.bind.span,
           std::format("dhcp on zone '{}' hands its clients no DNS "
                       "server: none is named and this box forwards "
                       "no DNS on the zone",
                       zone),
           std::format("`set dns {}` has this box answer and be "
                       "handed out; `set dhcp dns {} <server>` names "
                       "another",
                       zone, zone));
    }
  }

  /// Options by number. The ones the model has a key for are refused
  /// here so that one fact is not written in two places, and the ones
  /// the protocol itself fills in are refused because a server that
  /// lies about them hands out leases nobody can use.
  auto CheckDhcpOptions(const DhcpServer& d) -> void {
    static const std::map<int, const char*> kOwned = {
        {1, "the netmask is the zone's own"},
        {3, "use gateway:"},
        {6, "use dns_servers:"},
        {15, "use domain:"},
        {42, "use ntp_servers:"},
        {51, "use lease:"},
        {119, "use search:"},
        {50, "the protocol fills it in"},
        {52, "the protocol fills it in"},
        {53, "the protocol fills it in"},
        {54, "the protocol fills it in"},
        {55, "the protocol fills it in"},
        {56, "the protocol fills it in"},
        {57, "the protocol fills it in"},
        {58, "the protocol fills it in"},
        {59, "the protocol fills it in"},
        {61, "the protocol fills it in"},
        {82, "the protocol fills it in"},
    };
    const auto& zone = d.bind.zone;
    std::set<int> codes;
    for (const auto& o : d.options) {
      if (o.code < 1 || o.code > 254) {
        Err("SC035", o.span,
            std::format("dhcp on zone '{}': {} is not an option "
                        "number (1 to 254)",
                        zone, o.code));
        continue;
      }
      if (auto it = kOwned.find(o.code); it != kOwned.end()) {
        Err("SC035", o.span,
            std::format("dhcp on zone '{}': option {} is not set by "
                        "number",
                        zone, o.code),
            it->second);
        continue;
      }
      if (!codes.insert(o.code).second) {
        Err("SC035", o.span,
            std::format("dhcp on zone '{}': option {} is set twice",
                        zone, o.code));
      }
      if (!IsDhcpOptionValue(o.value)) {
        Err("SC035", o.span,
            std::format("dhcp on zone '{}': option {} has {}",
                        zone, o.code,
                        o.value.empty()
                            ? "no value"
                            : "a value with a character that cannot "
                              "be written"),
            "printable ASCII without \", \\ and #; bytes are written "
            "as hex, 01:02:03");
      }
    }
  }

  // Names the box answers itself. Each is written into dnsmasq's
  // configuration as it stands, so nothing that is not a name and an
  // address may get that far.
  auto CheckDnsHosts() -> void {
    std::set<std::string> seen;
    for (const auto& h : cfg_.dns_hosts) {
      const bool v4 = ParseIpv4(h.address).has_value();
      const bool v6 = !v4 && ParseCidr6(h.address + "/128").has_value();
      if (!IsDomainName(h.name)) {
        Err("SC047", h.span,
            std::format("dns host '{}' is not a name", h.name),
            "labels of letters, digits and `-`, joined by dots: "
            "nas.lab.example");
        continue;
      }
      if (!v4 && !v6) {
        Err("SC047", h.span,
            std::format("dns host '{}' has '{}', which is not an IPv4 "
                        "or IPv6 address",
                        h.name, h.address));
        continue;
      }
      std::string lower = h.name;
      for (auto& c : lower) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
      }
      if (!seen.insert(lower + (v4 ? " 4" : " 6")).second) {
        Err("SC048", h.span,
            std::format("dns host '{}' has two {} addresses", h.name,
                        v4 ? "IPv4" : "IPv6"),
            "one record of each family for a name: a second one would "
            "make the answer depend on which the resolver picks");
      }
    }
    if (!cfg_.dns_hosts.empty() && cfg_.dns.empty()) {
      Warn("SC049", cfg_.dns_hosts.front().span,
           std::format("{} dns host record{} and no dns forwarder: "
                       "nothing on this box answers DNS, so nobody is "
                       "told",
                       cfg_.dns_hosts.size(),
                       cfg_.dns_hosts.size() == 1 ? "" : "s"),
           "`set dns <zone>` forwards DNS for a zone; its clients are "
           "then answered with these names");
    }
  }

  auto CheckDns() -> void {
    CheckDnsHosts();
    std::set<std::string> zones_served;
    for (const auto& d : cfg_.dns) {
      const auto& zone = d.bind.zone;
      if (zone.empty() || cfg_.FindZone(zone) == nullptr) continue;
      if (!zones_served.insert(zone).second) {
        Err("SC028", d.bind.span,
            std::format("more than one dns forwarder bound to zone "
                        "'{}'",
                        zone));
      }
      for (const auto& u : d.upstreams) {
        if (!ParseIpv4(u)) {
          Err("SC028", d.bind.span,
              std::format("dns upstream '{}' is not an IPv4 "
                          "address",
                          u));
        }
      }
      // Rebind protection with nothing exempted is the configuration
      // that makes every internal name in the building fail. It is a
      // legitimate thing to ask for on a zone that resolves only
      // public names, so it is a warning rather than a refusal — but
      // it is never allowed to be silent, because the symptom is an
      // empty answer with no error and one journal line.
      if (d.stop_dns_rebind && d.rebind_ok.empty()) {
        Warn("SC045", d.bind.span,
             std::format(
                 "zone '{}' discards upstream answers that point into "
                 "private address space, and exempts no domain",
                 zone),
             "an office's internal names are private-addressed by "
             "definition, so they will resolve to an empty answer "
             "with no error. List the internal domains under "
             "`rebind_ok:`, or drop `stop_dns_rebind`");
      }
      if (!d.stop_dns_rebind && !d.rebind_ok.empty()) {
        Warn("SC046", d.bind.span,
             std::format("zone '{}' lists `rebind_ok` domains but "
                         "rebind protection is off, so they exempt "
                         "nothing",
                         zone),
             "remove `rebind_ok`, or set `stop_dns_rebind: true`");
      }
    }
  }

  /// The zone's own v6 prefix, if any interface in it carries one.
  auto ZonePrefix6(const std::string& zone) const -> std::string {
    for (const auto* i : cfg_.InterfacesInZone(zone)) {
      if (i->address6.empty()) continue;
      auto p = ParseCidr6(i->address6);
      if (p) return i->address6;
    }
    return "";
  }

  auto CheckIpv6() -> void {
    for (const auto& z : cfg_.zones) {
      // `full` is representable so that the refusal can name it. The
      // reason is not "unimplemented": the datapath forwards v6 today
      // and would forward it here too. It is that the datapath cannot
      // classify an ICMPv6 error as `related`, and IPv6 routers never
      // fragment — PMTU discovery is the ONLY mechanism there is — so
      // a path with a smaller MTU anywhere along it fails completely,
      // with no drop counter and no log, presenting as "the network
      // is slow". Offering the stance and letting the operator find
      // that at the office is the failure mode this whole model
      // exists to refuse.
      if (z.ipv6 == Ipv6Stance::kFull) {
        Err("SC030", z.span,
            std::format("zone '{}' asks for full IPv6, which this "
                        "build refuses",
                        z.name),
            "the datapath cannot classify an ICMPv6 error as "
            "`related`, so Packet Too Big cannot reach a host in "
            "this zone; IPv6 routers never fragment, so path-MTU "
            "discovery is the only mechanism and a large transfer "
            "would hang with nothing logged. Use ipv6: off, or "
            "ipv6: ra if this box is the router here");
        continue;
      }
      if (z.ipv6 != Ipv6Stance::kRouterAdvertise) continue;
      if (!cfg_.ZoneServesDhcp(z.name)) {
        Err("SC029", z.span,
            std::format("zone '{}' asks for IPv6 router "
                        "advertisements but has no dhcp service to "
                        "send them",
                        z.name),
            "router advertisements come from the same daemon; bind "
            "a dhcp service to this zone or set ipv6: off");
      }
      // dnsmasq advertises a prefix taken from the interface's own v6
      // address. Without one, `enable-ra` is a line in a config file
      // that sends nothing — a stance that reads as configured and is
      // not, which is the shape of every bug this week.
      if (ZonePrefix6(z.name).empty()) {
        Err("SC031", z.span,
            std::format("zone '{}' asks for IPv6 router "
                        "advertisements but no interface in it "
                        "carries a v6 prefix to advertise",
                        z.name),
            "give one interface in the zone an `address6:`, e.g. "
            "fd00:10:10::1/64 — without a prefix the advertisement "
            "would be generated and send nothing");
      }
    }

    // The other direction: a v6 address on a port whose zone says v6
    // is off is a contradiction, and the resolution must not be
    // "quietly ignore one of them".
    for (const auto& i : cfg_.interfaces) {
      if (i.address6.empty()) continue;
      if (!ParseCidr6(i.address6)) {
        Err("SC032", i.span,
            std::format("interface '{}': '{}' is not an IPv6 "
                        "address with a prefix length",
                        i.name, i.address6),
            "e.g. fd00:10:10::1/64");
        continue;
      }
      if (cfg_.StanceOf(i) == Ipv6Stance::kOff) {
        Err("SC032", i.span,
            std::format("interface '{}' has a v6 address but its "
                        "zone '{}' is ipv6: off",
                        i.name,
                        i.zone.empty() ? "(none)" : i.zone),
            "either drop the address6, or set the zone to ipv6: ra "
            "— an address on a port the stance says has no v6 is a "
            "disagreement, and the resolution must not be to "
            "silently pick one");
      }
    }
  }
};

}  // namespace

auto Validate(const SystemConfig& cfg) -> ValidationResult {
  return Validator(cfg).Run();
}

}  // namespace f::sysconfig
