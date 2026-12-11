/// @file parse.cc
/// @brief YAML -> SystemConfig, with located diagnostics.

#include "f/sysconfig/parse.h"

#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <yaml-cpp/yaml.h>

#include "f/sysconfig/editors.h"
#include "f/sysconfig/net.h"

namespace f::sysconfig {
namespace {

auto SpanOf(const YAML::Node& n) -> Span {
  auto m = n.Mark();
  if (m.line < 0) return {};
  return {m.line + 1, m.column + 1};
}

/// Collects diagnostics as it walks the document. Parsing continues
/// past a recoverable problem so the operator sees every bad key in
/// one pass instead of one per edit-run cycle.
class Parser {
 public:
  auto Run(const YAML::Node& doc) -> SystemConfig {
    SystemConfig cfg;
    RequireMapKeys(doc, {"addressing", "hostname", "timezone", "editor",
                         "zones", "interfaces", "services", "routes",
                         "logging", "ssh", "metrics"},
                   "top level");
    // First: every interface inherits it unless it says otherwise.
    if (auto a = doc["addressing"]; a) {
      cfg.addressing_stated = true;
      if (auto parsed = ParseAddressing(a, "top level")) {
        cfg.addressing = *parsed;
      }
    }
    ParseHostname(doc["hostname"], &cfg);
    ParseTimezone(doc["timezone"], &cfg);
    ParseEditor(doc["editor"], &cfg);
    ParseZones(doc["zones"], &cfg);
    ParseInterfaces(doc["interfaces"], &cfg);
    ParseServices(doc["services"], &cfg);
    ParseRoutes(doc["routes"], &cfg);
    ParseLogging(doc["logging"], &cfg);
    ParseMetrics(doc["metrics"], &cfg);
    ParseSsh(doc["ssh"], &cfg);
    return cfg;
  }

  auto Diagnostics() const -> const std::vector<Diagnostic>& {
    return diags_;
  }

  auto Failed() const -> bool {
    for (const auto& d : diags_) {
      if (d.severity == Severity::kError) return true;
    }
    return false;
  }

 private:
  std::vector<Diagnostic> diags_;

  auto Err(const std::string& code, const Span& span,
           const std::string& msg, const std::string& hint = "")
      -> void {
    diags_.push_back({code, Severity::kError, msg, span, hint});
  }

  /// Reject any key not in `allowed`, located at the offending key.
  auto RequireMapKeys(const YAML::Node& n,
                      const std::set<std::string>& allowed,
                      const std::string& what) -> void {
    if (!n || !n.IsMap()) return;
    for (const auto& kv : n) {
      auto key = kv.first.as<std::string>("");
      if (allowed.count(key) == 0) {
        std::string list;
        for (const auto& a : allowed) {
          if (!list.empty()) list += ", ";
          list += a;
        }
        Err("SC101", SpanOf(kv.first),
            std::format("unknown key '{}' in {}", key, what),
            std::format("known keys: {}", list));
      }
    }
  }

  auto Str(const YAML::Node& n, const std::string& key)
      -> std::string {
    if (!n[key]) return "";
    return n[key].as<std::string>("");
  }

  /// A list of scalars under `key`; a single scalar is a list of one.
  auto StrList(const YAML::Node& n, const std::string& key,
               const std::string& what) -> std::vector<std::string> {
    std::vector<std::string> out;
    auto v = n[key];
    if (!v) return out;
    if (v.IsScalar()) {
      out.push_back(v.as<std::string>(""));
      return out;
    }
    if (!v.IsSequence()) {
      Err("SC102", SpanOf(v),
          std::format("{}: {} must be a list", what, key));
      return out;
    }
    for (const auto& e : v) out.push_back(e.as<std::string>(""));
    return out;
  }

  static auto Trimmed(const std::string& s) -> std::string {
    auto b = s.find_first_not_of(" \t");
    if (b == std::string::npos) return "";
    auto e = s.find_last_not_of(" \t");
    return s.substr(b, e - b + 1);
  }

  /// `f` or `external`. Anything else is refused by name rather than
  /// read as either one: guessing wrong in one direction takes over a
  /// host's network, and in the other leaves an appliance's ports
  /// with no address.
  auto ParseAddressing(const YAML::Node& n, const std::string& where)
      -> std::optional<Addressing> {
    auto v = n.IsScalar() ? n.as<std::string>("") : std::string();
    if (v == "f") return Addressing::kOwned;
    if (v == "external") return Addressing::kExternal;
    Err("SC080", SpanOf(n),
        std::format("{}: addressing '{}' is neither 'f' nor "
                    "'external'",
                    where, v),
        "`addressing: external` leaves addresses, MTU and routes to "
        "the host's own network configuration; `addressing: f` has "
        "f generate them");
    return std::nullopt;
  }

  auto ParseZones(const YAML::Node& n, SystemConfig* cfg) -> void {
    if (!n) return;
    if (!n.IsMap()) {
      Err("SC102", SpanOf(n),
          "zones must be a map of zone name -> settings");
      return;
    }
    for (const auto& kv : n) {
      Zone z;
      z.name = kv.first.as<std::string>("");
      z.span = SpanOf(kv.first);
      const auto& body = kv.second;
      if (body && body.IsMap()) {
        RequireMapKeys(body, {"ipv6"},
                       std::format("zone '{}'", z.name));
        auto v6 = Str(body, "ipv6");
        if (v6.empty() || v6 == "off" || v6 == "false") {
          z.ipv6 = Ipv6Stance::kOff;
        } else if (v6 == "ra") {
          z.ipv6 = Ipv6Stance::kRouterAdvertise;
        } else if (v6 == "full") {
          // Parsed, then refused by name in Validate (SC030). An
          // unknown-key error would tell the operator the word does
          // not exist; the real answer is that it exists and does not
          // work yet, and why.
          z.ipv6 = Ipv6Stance::kFull;
        } else {
          Err("SC103", SpanOf(body["ipv6"]),
              std::format("zone '{}': unknown ipv6 stance '{}'",
                          z.name, v6),
              "expected 'off', 'ra' or 'full'");
        }
      } else if (body && !body.IsNull()) {
        Err("SC102", SpanOf(body),
            std::format("zone '{}' must be a map or empty", z.name));
      }
      cfg->zones.push_back(z);
    }
  }

  auto ParseInterfaces(const YAML::Node& n, SystemConfig* cfg)
      -> void {
    if (!n) return;
    if (!n.IsMap()) {
      Err("SC102", SpanOf(n),
          "interfaces must be a map of name -> settings");
      return;
    }
    for (const auto& kv : n) {
      Interface iface;
      iface.name = kv.first.as<std::string>("");
      iface.span = SpanOf(kv.first);
      iface.addressing = cfg->addressing;
      const auto& body = kv.second;
      if (!body || !body.IsMap()) {
        Err("SC102", SpanOf(body ? body : kv.first),
            std::format("interface '{}' must be a map",
                        iface.name));
        cfg->interfaces.push_back(iface);
        continue;
      }
      RequireMapKeys(body,
                     {"mac", "path", "address", "address6",
                      "gateway", "zone", "vlan", "parent",
                      "addressing"},
                     std::format("interface '{}'", iface.name));
      if (auto a = body["addressing"]; a) {
        if (auto parsed = ParseAddressing(
                a, std::format("interface '{}'", iface.name))) {
          iface.addressing = *parsed;
        }
      }

      auto mac = Str(body, "mac");
      auto path = Str(body, "path");
      if (!mac.empty() && !path.empty()) {
        Err("SC104", SpanOf(body["path"]),
            std::format("interface '{}' has both mac and path",
                        iface.name),
            "pin a name to exactly one hardware identity");
      }
      if (!mac.empty()) {
        iface.match = {MatchKind::kMac, NormalizeMac(mac)};
      } else if (!path.empty()) {
        iface.match = {MatchKind::kPath, path};
      }

      auto addr = Str(body, "address");
      if (addr.empty() || addr == "none") {
        iface.mode = AddressMode::kUnconfigured;
      } else if (addr == "dhcp") {
        iface.mode = AddressMode::kDhcpClient;
      } else {
        iface.mode = AddressMode::kStatic;
        iface.address = addr;
      }
      iface.address6 = Str(body, "address6");
      iface.gateway = Str(body, "gateway");
      iface.zone = Str(body, "zone");
      iface.parent = Str(body, "parent");
      if (auto v = body["vlan"]; v) {
        try {
          iface.vlan = v.as<int>();
        } catch (const YAML::Exception&) {
          Err("SC060", SpanOf(v), std::format(
              "interface '{}': vlan must be a number", iface.name));
        }
      }
      cfg->interfaces.push_back(iface);
    }
  }

  /// `routes:` is a LIST, not a map keyed by destination.
  ///
  /// Two routes to the same prefix with different metrics is a real
  /// configuration -- a primary and a backup path -- and a map keyed
  /// by destination cannot hold it. Order is preserved so the
  /// rendered units read in the order they were written.
  auto ParseRoutes(const YAML::Node& n, SystemConfig* cfg) -> void {
    if (!n) return;
    if (!n.IsSequence()) {
      Err("SC102", SpanOf(n),
          "routes must be a list of route entries",
          "routes:\n  - to: 10.8.0.0/16\n    via: 192.168.1.254");
      return;
    }
    for (const auto& item : n) {
      Route r;
      r.span = SpanOf(item);
      if (!item.IsMap()) {
        Err("SC102", r.span, "each route must be a map");
        cfg->routes.push_back(r);
        continue;
      }
      RequireMapKeys(item, {"to", "via", "interface", "metric"},
                     "route");
      r.to = Str(item, "to");
      r.via = Str(item, "via");
      r.interface = Str(item, "interface");
      if (auto m = item["metric"]; m) {
        try {
          r.metric = m.as<int>();
        } catch (const YAML::Exception&) {
          Err("SC050", SpanOf(m), "route metric must be a number");
        }
      }
      cfg->routes.push_back(r);
    }
  }

  /// `on`/`off` and YAML's other spellings of a switch.
  auto Switch(const YAML::Node& n, const std::string& what)
      -> std::optional<bool> {
    const auto v = n.IsScalar() ? n.as<std::string>("") : std::string();
    if (v == "on" || v == "true" || v == "yes") return true;
    if (v == "off" || v == "false" || v == "no") return false;
    Err("SC130", SpanOf(n),
        std::format("{} is '{}': it is on or off", what, v));
    return std::nullopt;
  }

  auto ParseSsh(const YAML::Node& n, SystemConfig* cfg) -> void {
    if (!n) return;
    auto& ssh = cfg->ssh;
    ssh.stated = true;
    ssh.span = SpanOf(n);
    // `ssh:` with nothing under it is YAML's null: f owns sshd with
    // every setting at its default.
    if (n.IsNull()) return;
    if (!n.IsMap()) {
      Err("SC102", SpanOf(n), "ssh must be a map",
          "ssh:\n  port: 22");
      return;
    }
    RequireMapKeys(n, {"enabled", "port", "password", "root_login"},
                   "ssh");
    if (auto v = n["enabled"]; v) {
      if (auto on = Switch(v, "ssh.enabled")) ssh.enabled = *on;
    }
    if (auto v = n["password"]; v) {
      if (auto on = Switch(v, "ssh.password")) ssh.password = *on;
    }
    if (auto v = n["port"]; v) {
      try {
        ssh.port = v.as<int>();
      } catch (const YAML::Exception&) {
        Err("SC131", SpanOf(v), "ssh.port must be a number");
      }
    }
    if (auto v = n["root_login"]; v) {
      ssh.root_login = v.IsScalar() ? v.as<std::string>("") : "";
    }
  }

  auto ParseLogging(const YAML::Node& n, SystemConfig* cfg)
      -> void {
    if (!n) return;
    if (!n.IsMap()) {
      Err("SC102", SpanOf(n), "logging must be a map");
      return;
    }
    RequireMapKeys(n, {"remote", "retention"}, "logging");
    if (auto r = n["retention"]; r) {
      auto& ret = cfg->retention;
      ret.stated = true;
      ret.span = SpanOf(r);
      if (!r.IsMap()) {
        Err("SC102", SpanOf(r), "logging.retention must be a map");
      } else {
        RequireMapKeys(r,
                       {"journal_mb", "journal_days", "file_mb", "keep",
                        "history_mb", "snapshots"},
                       "logging.retention");
        for (const auto& [key, out] :
             {std::pair{"journal_mb", &ret.journal_mb},
              std::pair{"journal_days", &ret.journal_days},
              std::pair{"file_mb", &ret.file_mb}, std::pair{"keep", &ret.keep},
              std::pair{"history_mb", &ret.history_mb},
              std::pair{"snapshots", &ret.snapshots}}) {
          if (auto v = r[key]; v) {
            try {
              *out = v.as<int>();
            } catch (const YAML::Exception&) {
              Err("SC075", SpanOf(v),
                  std::format("logging.retention.{} must be a number",
                              key));
            }
          }
        }
      }
    }
    auto rem = n["remote"];
    if (!rem) return;
    if (!rem.IsSequence()) {
      Err("SC102", SpanOf(rem),
          "logging.remote must be a list of collectors",
          "logging:\n  remote:\n    - host: 10.0.0.5");
      return;
    }
    for (const auto& item : rem) {
      LogTarget t;
      t.span = SpanOf(item);
      if (!item.IsMap()) {
        Err("SC102", t.span, "each log target must be a map");
        cfg->log_targets.push_back(t);
        continue;
      }
      RequireMapKeys(item,
                     {"host", "port", "protocol", "format", "streams",
                      "ca", "server_name", "rate"},
                     "log target");
      t.host = Str(item, "host");
      auto proto = Str(item, "protocol");
      if (!proto.empty()) t.protocol = proto;
      if (auto f = Str(item, "format"); !f.empty()) t.format = f;
      t.streams = StrList(item, "streams", "log target");
      t.ca = Str(item, "ca");
      t.server_name = Str(item, "server_name");
      if (auto rn = item["rate"]; rn) {
        try {
          t.rate = rn.as<int>();
        } catch (const YAML::Exception&) {
          Err("SC070", SpanOf(rn), "log target rate must be a number");
        }
      }
      if (auto pn = item["port"]; pn) {
        try {
          t.port = pn.as<int>();
        } catch (const YAML::Exception&) {
          Err("SC070", SpanOf(pn), "log target port must be a number");
        }
      }
      cfg->log_targets.push_back(t);
    }
  }

  /// `on`/`off` and what YAML reads as the same, or nullopt.
  auto Switch(const YAML::Node& n, const std::string& key,
              const std::string& what) -> std::optional<bool> {
    auto v = n[key];
    if (!v) return std::nullopt;
    const auto word = v.as<std::string>("");
    if (word == "on" || word == "true" || word == "yes") return true;
    if (word == "off" || word == "false" || word == "no") return false;
    Err("SC102", SpanOf(v),
        std::format("{}: {} must be on or off, not '{}'", what, key,
                    word));
    return std::nullopt;
  }

  auto ParseMetrics(const YAML::Node& n, SystemConfig* cfg) -> void {
    if (!n) return;
    cfg->metrics.stated = true;
    cfg->metrics.span = SpanOf(n);
    if (!n.IsMap()) {
      Err("SC102", SpanOf(n), "metrics must be a map",
          "metrics:\n  enabled: on\n  port: 9890");
      return;
    }
    RequireMapKeys(n, {"enabled", "port", "bind", "tls", "auth"},
                   "metrics");
    auto& m = cfg->metrics;
    if (auto v = Switch(n, "enabled", "metrics")) m.enabled = *v;
    if (auto v = Switch(n, "tls", "metrics")) m.tls = *v;
    if (auto v = Switch(n, "auth", "metrics")) m.auth = *v;
    m.bind = Str(n, "bind");
    if (auto pn = n["port"]; pn) {
      try {
        m.port = pn.as<int>();
      } catch (const YAML::Exception&) {
        Err("SC090", SpanOf(pn), "metrics port must be a number");
      }
    }
  }

  auto ParseServices(const YAML::Node& n, SystemConfig* cfg)
      -> void {
    if (!n) return;
    if (!n.IsMap()) {
      Err("SC102", SpanOf(n),
          "services must be a map of service kind -> list");
      return;
    }
    RequireMapKeys(n, {"dhcp", "dns", "dns_hosts", "ntp"}, "services");
    ParseDhcp(n["dhcp"], cfg);
    ParseDns(n["dns"], cfg);
    ParseDnsHosts(n["dns_hosts"], cfg);
    ParseNtp(n["ntp"], cfg);
  }

  /// A service body is a map. Note what is *not* in the allowed key
  /// set: there is no `interface`, `interfaces`, `listen` or `device`.
  /// Placement is `zone`, only ever `zone`.
  auto ParseDhcp(const YAML::Node& n, SystemConfig* cfg) -> void {
    if (!n) return;
    if (!n.IsSequence()) {
      Err("SC102", SpanOf(n), "services.dhcp must be a list");
      return;
    }
    for (const auto& item : n) {
      DhcpServer d;
      d.bind.span = SpanOf(item);
      if (!item.IsMap()) {
        Err("SC102", SpanOf(item),
            "each services.dhcp entry must be a map");
        continue;
      }
      RequireMapKeys(item,
                     {"zone", "range", "lease", "reservations",
                      "dns_servers", "ntp_servers", "gateway",
                      "domain", "search", "static_only", "options"},
                     "services.dhcp entry");
      d.bind.zone = Str(item, "zone");
      if (item["zone"]) d.bind.span = SpanOf(item["zone"]);

      // One pool, or several separated by commas: a pool with a hole
      // in it is two pools.
      auto range = Str(item, "range");
      if (range.empty()) {
        Err("SC105", d.bind.span,
            std::format("dhcp on zone '{}' has no range",
                        d.bind.zone),
            "range: <first>-<last> or a prefix, e.g. "
            "10.10.0.100-10.10.0.200 or 10.10.0.0/24");
      }
      bool first = true;
      std::size_t pos = 0;
      while (!range.empty() && pos <= range.size()) {
        auto comma = range.find(',', pos);
        auto one = Trimmed(range.substr(
            pos, comma == std::string::npos ? std::string::npos
                                            : comma - pos));
        pos = comma == std::string::npos ? range.size() + 1
                                         : comma + 1;
        auto dash = one.find('-');
        DhcpRange r;
        if (one.find('/') != std::string::npos ||
            dash == std::string::npos) {
          // A network is read here in full: the expansion needs its
          // ends. Two ends that are not addresses are left to SC025,
          // which says which zone they are on.
          auto parsed = ParseDhcpRange(one);
          if (!parsed) {
            Err("SC105", SpanOf(item["range"]),
                std::format("dhcp range {}", parsed.error()),
                "several pools are separated by commas: "
                "10.10.0.50-10.10.0.99, 10.10.0.150-10.10.0.199");
            continue;
          }
          r = std::move(*parsed);
        } else {
          r = DhcpRange{Trimmed(one.substr(0, dash)),
                        Trimmed(one.substr(dash + 1)), ""};
        }
        if (first) {
          d.range_start = r.start;
          d.range_end = r.end;
          d.range_prefix = r.prefix;
          first = false;
        } else {
          d.more_ranges.push_back(std::move(r));
        }
      }

      auto lease = Str(item, "lease");
      if (!lease.empty()) {
        auto secs = ParseSeconds(lease);
        if (!secs) {
          Err("SC106", SpanOf(item["lease"]),
              std::format("bad lease duration '{}'", lease),
              "e.g. 600s, 30m, 12h, 2d");
        } else {
          d.lease_seconds = *secs;
        }
      }

      d.dns_servers = StrList(item, "dns_servers", "services.dhcp");
      d.ntp_servers = StrList(item, "ntp_servers", "services.dhcp");
      d.search = StrList(item, "search", "services.dhcp");
      d.gateway = Str(item, "gateway");
      d.domain = Str(item, "domain");
      if (auto so = item["static_only"]; so) {
        try {
          d.static_only = so.as<bool>();
        } catch (const YAML::Exception&) {
          Err("SC102", SpanOf(so),
              "static_only must be true or false");
        }
      }
      if (auto opts = item["options"]; opts) {
        if (!opts.IsMap()) {
          Err("SC102", SpanOf(opts),
              "options must be a map of option number -> value",
              "options:\n  66: \"10.10.0.5\"\n  67: \"pxelinux.0\"");
        } else {
          for (const auto& kv : opts) {
            DhcpOption o;
            o.span = SpanOf(kv.first);
            auto code = kv.first.as<std::string>("");
            auto n = ParseSeconds(code);
            // Digits only: ParseSeconds would read `66s` as well.
            if (!n || code.find_first_not_of("0123456789") !=
                          std::string::npos) {
              Err("SC102", o.span,
                  std::format("dhcp option '{}' is not an option "
                              "number",
                              code),
                  "options are keyed by their number, e.g. 66");
              continue;
            }
            o.code = static_cast<int>(*n);
            if (!kv.second.IsScalar()) {
              Err("SC102", SpanOf(kv.second),
                  std::format("dhcp option {} must have one value",
                              o.code),
                  "several values go in one text, separated by "
                  "commas");
              continue;
            }
            o.value = kv.second.as<std::string>("");
            d.options.push_back(std::move(o));
          }
        }
      }

      if (item["reservations"] && !item["reservations"].IsSequence()) {
        Err("SC102", SpanOf(item["reservations"]),
            "reservations must be a list");
      }
      for (const auto& r : item["reservations"]) {
        Reservation res;
        res.span = SpanOf(r);
        if (!r.IsMap()) {
          Err("SC102", res.span,
              "each reservation must be a map");
          continue;
        }
        RequireMapKeys(r, {"mac", "address", "hostname"},
                       "reservation");
        res.mac = NormalizeMac(Str(r, "mac"));
        res.address = Str(r, "address");
        res.hostname = Str(r, "hostname");
        d.reservations.push_back(res);
      }
      cfg->dhcp.push_back(d);
    }
  }

  auto ParseHostname(const YAML::Node& n, SystemConfig* cfg)
      -> void {
    if (!n) return;
    if (!n.IsScalar()) {
      Err("SC102", SpanOf(n), "hostname must be a single name");
      return;
    }
    cfg->hostname = n.as<std::string>("");
  }

  auto ParseTimezone(const YAML::Node& n, SystemConfig* cfg)
      -> void {
    if (!n) return;
    if (!n.IsScalar()) {
      Err("SC102", SpanOf(n), "timezone must be a single zone name");
      return;
    }
    cfg->timezone = n.as<std::string>("");
  }

  auto ParseEditor(const YAML::Node& n, SystemConfig* cfg) -> void {
    if (!n) return;
    if (!n.IsScalar()) {
      Err("SC102", SpanOf(n), "editor must be a single name");
      return;
    }
    const auto name = n.as<std::string>("");
    // A name from the list and never a command: einheit-f runs it as
    // root (f/sysconfig/editors.h).
    if (!FindEditor(name)) {
      Err("SC134", SpanOf(n),
          std::format("editor '{}' is not one this box runs", name),
          std::format("one of {}", EditorNames()));
      return;
    }
    cfg->editor = name;
  }

  auto ParseNtp(const YAML::Node& n, SystemConfig* cfg) -> void {
    if (!n) return;
    if (!n.IsSequence()) {
      Err("SC102", SpanOf(n), "services.ntp must be a list");
      return;
    }
    for (const auto& item : n) {
      NtpService s;
      s.bind.span = SpanOf(item);
      if (!item.IsMap()) {
        Err("SC102", SpanOf(item),
            "each services.ntp entry must be a map");
        continue;
      }
      RequireMapKeys(item, {"zone", "upstream", "serve"},
                     "services.ntp entry");
      s.bind.zone = Str(item, "zone");
      if (item["zone"]) s.bind.span = SpanOf(item["zone"]);
      for (const auto& u : item["upstream"]) {
        s.upstreams.push_back(u.as<std::string>(""));
      }
      if (item["serve"]) s.serve = item["serve"].as<bool>(true);
      cfg->ntp.push_back(s);
    }
  }

  auto ParseDnsHosts(const YAML::Node& n, SystemConfig* cfg) -> void {
    if (!n) return;
    if (!n.IsSequence()) {
      Err("SC102", SpanOf(n), "services.dns_hosts must be a list");
      return;
    }
    for (const auto& item : n) {
      if (!item.IsMap()) {
        Err("SC102", SpanOf(item),
            "each services.dns_hosts entry must be a map");
        continue;
      }
      RequireMapKeys(item, {"name", "address"},
                     "services.dns_hosts entry");
      DnsHost h;
      h.span = SpanOf(item);
      h.name = Str(item, "name");
      h.address = Str(item, "address");
      cfg->dns_hosts.push_back(h);
    }
  }

  auto ParseDns(const YAML::Node& n, SystemConfig* cfg) -> void {
    if (!n) return;
    if (!n.IsSequence()) {
      Err("SC102", SpanOf(n), "services.dns must be a list");
      return;
    }
    for (const auto& item : n) {
      DnsForwarder d;
      d.bind.span = SpanOf(item);
      if (!item.IsMap()) {
        Err("SC102", SpanOf(item),
            "each services.dns entry must be a map");
        continue;
      }
      RequireMapKeys(item,
                     {"zone", "upstream", "stop_dns_rebind",
                      "rebind_ok"},
                     "services.dns entry");
      d.bind.zone = Str(item, "zone");
      if (item["zone"]) d.bind.span = SpanOf(item["zone"]);
      for (const auto& u : item["upstream"]) {
        d.upstreams.push_back(u.as<std::string>(""));
      }
      if (item["stop_dns_rebind"]) {
        d.stop_dns_rebind =
            item["stop_dns_rebind"].as<bool>(false);
      }
      for (const auto& r : item["rebind_ok"]) {
        d.rebind_ok.push_back(r.as<std::string>(""));
      }
      cfg->dns.push_back(d);
    }
  }
};

}  // namespace

auto ParseSystemConfigString(std::string_view yaml)
    -> std::expected<SystemConfig, ParseFailure> {
  YAML::Node doc;
  try {
    doc = YAML::Load(std::string(yaml));
  } catch (const YAML::Exception& ex) {
    Diagnostic d{
        "SC100", Severity::kError,
        std::format("yaml parse: {}", ex.msg),
        {ex.mark.line + 1, ex.mark.column + 1}, ""};
    return std::unexpected(ParseFailure{{d}});
  }
  if (!doc || doc.IsNull()) return SystemConfig{};
  if (!doc.IsMap()) {
    Diagnostic d{"SC102",
                 Severity::kError,
                 "system config must be a YAML map",
                 SpanOf(doc),
                 ""};
    return std::unexpected(ParseFailure{{d}});
  }

  Parser p;
  auto cfg = p.Run(doc);
  if (p.Failed()) {
    return std::unexpected(ParseFailure{p.Diagnostics()});
  }
  return cfg;
}

auto ParseSystemConfigFile(std::string_view path)
    -> std::expected<SystemConfig, ParseFailure> {
  std::string p(path);
  if (!std::filesystem::exists(p)) {
    Diagnostic d{"SC001",
                 Severity::kError,
                 std::format("system config not found: {}", p),
                 {},
                 "write one, or run `f system example` for a "
                 "starting point"};
    return std::unexpected(ParseFailure{{d}});
  }
  std::ifstream in(p);
  if (!in) {
    Diagnostic d{"SC001", Severity::kError,
                 std::format("open {}: failed", p), {}, ""};
    return std::unexpected(ParseFailure{{d}});
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return ParseSystemConfigString(ss.str());
}

}  // namespace f::sysconfig
