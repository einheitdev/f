/// @file features.cc
/// @brief The feature table, the profiles, and the features document.

#include "f/sysconfig/features.h"

#include "f/sysconfig/validate.h"

#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>

#include <yaml-cpp/yaml.h>

namespace f::sysconfig {
namespace {

// The table. A feature added later is one row here (and its enum
// value, and the count): the parser, the profiles, `show features`,
// the CLI's filter and the console's accessor all read this.
//
// Columns after the text: appliance, host, kubernetes.
const std::array<FeatureInfo, kFeatureCount> kTable = {{
    {Feature::kInterfaces, "interfaces", "interface configuration",
     "addresses, gateway, MTU, link state, name pinning and static "
     "routes; every port must be `addressing: external` when off",
     true, false, false},
    {Feature::kVlans, "vlans", "VLAN configuration",
     "802.1Q subinterfaces (`vlan`, `parent`)", true, false, false},
    {Feature::kIdentity, "identity", "hostname and timezone",
     "`hostname` and `timezone` in system.yaml", true, false, false},
    {Feature::kZones, "zones", "zone configuration",
     "`zones` and each interface's `zone` in system.yaml", true, true,
     false},
    {Feature::kDhcp, "dhcp", "DHCP",
     "the DHCP server (`services.dhcp`), reservations, leases and "
     "the device history; f-dnsmasq.service",
     true, false, false},
    {Feature::kDns, "dns", "DNS",
     "the DNS forwarder (`services.dns`); f-dnsmasq.service", true,
     false, false},
    {Feature::kNtp, "ntp", "NTP",
     "time sources and the NTP server (`services.ntp`); "
     "f-chrony.service",
     true, false, false},
    {Feature::kLogForwarding, "log-forwarding", "log forwarding",
     "copying the log to a collector (`logging.remote`); the rsyslog "
     "drop-in",
     true, false, false},
    {Feature::kPolicyEdit, "policy-edit", "policy editing",
     "changing the policy from this box: the candidate, the editor, "
     "rules, commit",
     true, true, false},
    {Feature::kForwards, "forwards", "port forwarding",
     "port forwards written from this box", true, true, false},
    {Feature::kTables, "tables", "runtime tables",
     "bans and table entries written from this box", true, true,
     true},
    {Feature::kEndpoints, "endpoints", "endpoints",
     "attaching and listing endpoints (containers, pods)", true, true,
     true},
    {Feature::kConsoleUsers, "console-users", "console accounts",
     "the web console's own accounts (`set ui user`; Settings, Access, "
     "Console users; My account, Password)",
     true, true, false},
    {Feature::kConsoleLan, "console-lan", "console on the LAN",
     "the web console listens on a management zone's address (a zone "
     "whose policy admits its port and that no zone leaves through); "
     "off, it is on loopback only",
     true, false, false},
    {Feature::kUpdates, "updates", "updates",
     "f updating itself from its APT repository when an admin asks "
     "(`update check`, `update apply`, Settings, Updates), with a "
     "confirm window and the way back; f-update.service. Off, the "
     "system's own apt updates f",
     true, false, false},
    {Feature::kWebTerminal, "web-terminal", "the console's terminal",
     "einheit-f in the web console, for an operator or an admin "
     "(f-terminal.socket); off, the console has no terminal",
     true, false, false},
    {Feature::kSsh, "ssh", "SSH",
     "f running sshd (`ssh:` in system.yaml: its port, passwords, root's "
     "login), an OS account for each console admin or operator with an "
     "SSH key, and the keys (`show ssh`, `set ssh`, `add ssh key`; "
     "Settings, Access, SSH; My account, SSH keys); f-ssh-sync.service. "
     "Off, sshd and the box's accounts are the host's own administrator's",
     true, false, false},
    {Feature::kBackups, "backups", "scheduled backups",
     "the box backs its configuration up by itself, on a schedule or "
     "after every applied change, into /var/lib/f/backups (`backup now`, "
     "Settings, Backup); f-backup.timer. Off, a backup is a download",
     true, true, false},
    {Feature::kHistory, "history", "configuration history",
     "the configuration in a git repository on the box, a commit for "
     "every confirmed change with who made it, pushed to a remote over "
     "SSH when one is set (`show history`, Changes, History); "
     "f-history.path. Off, nothing is recorded",
     true, true, false},
    {Feature::kMetrics, "metrics", "the metrics endpoint",
     "the box's own Prometheus endpoint (`metrics:`, `set metrics`, "
     "Settings, Monitoring); f-metrics.service. Off on a Kubernetes "
     "node, where f-agent serves the node's metrics",
     true, true, false},
}};

auto Index(Feature f) -> std::size_t {
  return static_cast<std::size_t>(f);
}

auto SpanOf(const YAML::Node& n) -> Span {
  const auto m = n.Mark();
  if (m.line < 0) return {};
  return {m.line + 1, m.column + 1};
}

auto KnownFeatures() -> std::string {
  std::string out;
  for (const auto& row : kTable) {
    if (!out.empty()) out += ", ";
    out += row.key;
  }
  return out;
}

/// `on`/`off` and the words YAML already reads as the same thing.
auto ParseSwitch(const YAML::Node& n) -> std::optional<bool> {
  if (!n.IsScalar()) return std::nullopt;
  const auto v = n.as<std::string>("");
  if (v == "on" || v == "true" || v == "yes") return true;
  if (v == "off" || v == "false" || v == "no") return false;
  return std::nullopt;
}

/// A document in error turns everything off and says so.
auto Failed(FeatureSet set) -> FeatureSet {
  for (const auto& row : kTable) {
    set.Set(row.id, false, FeatureOrigin::kError);
  }
  return set;
}

auto Contradiction(const FeatureSet& features, Feature f,
                   const Span& span, const std::string& what)
    -> Diagnostic {
  const auto& info = InfoOf(f);
  return {"FT010", Severity::kError,
          std::format("{}, but {}", what, features.WhyOff(f)), span,
          std::format("remove it from system.yaml, or have `{}: on` "
                      "written to {} by whoever owns this box's shape",
                      info.key,
                      features.source.empty()
                          ? std::string("/etc/f/features.yaml")
                          : features.source)};
}

}  // namespace

auto FeatureTable() -> const std::array<FeatureInfo, kFeatureCount>& {
  return kTable;
}

auto InfoOf(Feature f) -> const FeatureInfo& {
  return kTable[Index(f)];
}

auto FeatureByKey(std::string_view key) -> std::optional<Feature> {
  for (const auto& row : kTable) {
    if (key == row.key) return row.id;
  }
  return std::nullopt;
}

auto ProfileName(Profile p) -> std::string {
  switch (p) {
    case Profile::kAppliance: return "appliance";
    case Profile::kHost: return "host";
    case Profile::kKubernetes: return "kubernetes";
  }
  return "appliance";
}

auto ProfileByName(std::string_view name) -> std::optional<Profile> {
  if (name == "appliance") return Profile::kAppliance;
  if (name == "host") return Profile::kHost;
  if (name == "kubernetes") return Profile::kKubernetes;
  return std::nullopt;
}

auto ProfileDefault(Profile p, Feature f) -> bool {
  const auto& row = InfoOf(f);
  switch (p) {
    case Profile::kAppliance: return row.appliance;
    case Profile::kHost: return row.host;
    case Profile::kKubernetes: return row.kubernetes;
  }
  return row.appliance;
}

auto FeatureOriginName(FeatureOrigin o) -> std::string {
  switch (o) {
    case FeatureOrigin::kDefault: return "default";
    case FeatureOrigin::kProfile: return "profile";
    case FeatureOrigin::kOverride: return "override";
    case FeatureOrigin::kError: return "error";
  }
  return "default";
}

FeatureSet::FeatureSet() {
  for (const auto& row : kTable) {
    states_[Index(row.id)] = {row.appliance, FeatureOrigin::kDefault};
  }
}

auto FeatureSet::Enabled(Feature f) const -> bool {
  return states_[Index(f)].on;
}

auto FeatureSet::State(Feature f) const -> FeatureState {
  return states_[Index(f)];
}

auto FeatureSet::Set(Feature f, bool on, FeatureOrigin origin) -> void {
  states_[Index(f)] = {on, origin};
}

auto FeatureSet::WhyOff(Feature f) const -> std::string {
  const auto& info = InfoOf(f);
  // A set built in memory has no file; the name alone still says
  // where such a decision is made.
  const std::string where = source.empty() ? "features.yaml" : source;
  if (!Ok()) {
    // The diagnostic already names the file.
    return std::format(
        "{} is off on this box because the features document is in "
        "error: {}",
        info.title, errors.front().message);
  }
  const auto state = State(f);
  if (state.origin == FeatureOrigin::kProfile) {
    return std::format("{} is turned off on this box ({}, profile {})",
                       info.title, where, ProfileName(profile));
  }
  return std::format("{} is turned off on this box ({})", info.title,
                     where);
}

auto FeatureSet::Summary() const -> std::string {
  if (!Ok()) {
    return std::format("every optional feature is off: {}",
                       errors.front().message);
  }
  std::string off;
  for (const auto& row : kTable) {
    if (Enabled(row.id)) continue;
    if (!off.empty()) off += ", ";
    off += row.key;
  }
  const std::string where =
      source.empty() ? std::string("no features.yaml") : source;
  if (off.empty()) {
    return std::format("every feature is on (profile {}, {})",
                       ProfileName(profile), where);
  }
  return std::format("profile {} ({}); off: {}", ProfileName(profile),
                     where, off);
}

auto ParseFeatures(const std::string& text, const std::string& source)
    -> FeatureSet {
  FeatureSet set;
  set.source = source;
  auto fail = [&](const std::string& code, const Span& span,
                  const std::string& message,
                  const std::string& hint = "") {
    set.errors.push_back({code, Severity::kError,
                          std::format("{}: {}", source, message), span,
                          hint});
  };

  YAML::Node doc;
  try {
    doc = YAML::Load(text);
  } catch (const YAML::Exception& e) {
    fail("FT001",
         {e.mark.line < 0 ? 0 : e.mark.line + 1,
          e.mark.column < 0 ? 0 : e.mark.column + 1},
         std::format("not valid YAML: {}", e.msg));
    return Failed(std::move(set));
  }
  // An empty file states nothing, so it is the appliance, the same as
  // no file. It still counts as the file that was read.
  if (!doc || doc.IsNull()) {
    for (const auto& row : kTable) {
      set.Set(row.id, row.appliance, FeatureOrigin::kProfile);
    }
    return set;
  }
  if (!doc.IsMap()) {
    fail("FT001", SpanOf(doc),
         "a features document is a mapping with `profile:` and "
         "`features:`");
    return Failed(std::move(set));
  }

  for (const auto& kv : doc) {
    const auto key = kv.first.as<std::string>("");
    if (key != "profile" && key != "features") {
      // The likeliest mistake is a feature written at top level.
      fail("FT002", SpanOf(kv.first),
           std::format("unknown key '{}'", key),
           FeatureByKey(key)
               ? std::format("features go under `features:`, as "
                             "`features: {{{}: off}}`",
                             key)
               : std::string("known keys: profile, features"));
    }
  }

  if (const auto p = doc["profile"]; p) {
    const auto name = p.IsScalar() ? p.as<std::string>("") : "";
    if (const auto profile = ProfileByName(name)) {
      set.profile = *profile;
    } else {
      fail("FT003", SpanOf(p),
           std::format("unknown profile '{}'", name),
           "profiles: appliance, host, kubernetes");
    }
  }
  for (const auto& row : kTable) {
    set.Set(row.id, ProfileDefault(set.profile, row.id),
            FeatureOrigin::kProfile);
  }

  if (const auto overrides = doc["features"]; overrides) {
    if (!overrides.IsMap()) {
      fail("FT001", SpanOf(overrides),
           "`features:` is a mapping of feature to on or off");
    } else {
      for (const auto& kv : overrides) {
        const auto key = kv.first.as<std::string>("");
        const auto feature = FeatureByKey(key);
        if (!feature) {
          fail("FT002", SpanOf(kv.first),
               std::format("unknown feature '{}'", key),
               std::format("features: {}", KnownFeatures()));
          continue;
        }
        const auto on = ParseSwitch(kv.second);
        if (!on) {
          fail("FT004", SpanOf(kv.second),
               std::format("'{}' is neither on nor off", key));
          continue;
        }
        set.Set(*feature, *on, FeatureOrigin::kOverride);
      }
    }
  }

  if (!set.Ok()) return Failed(std::move(set));
  return set;
}

auto LoadFeatures(const FeaturePaths& paths) -> FeatureSet {
  for (const auto& path : {paths.etc, paths.packaged}) {
    if (path.empty()) continue;
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) continue;
    std::ifstream in(path, std::ios::in | std::ios::binary);
    if (!in) {
      // It exists and cannot be read. Falling through to the packaged
      // file, or to "everything on", would turn a switch back on
      // because of a permission bit.
      FeatureSet set;
      set.source = path;
      set.errors.push_back(
          {"FT001", Severity::kError,
           std::format("{}: exists but cannot be read", path), {},
           "it should be mode 0644, owned by root"});
      return Failed(std::move(set));
    }
    std::ostringstream text;
    text << in.rdbuf();
    return ParseFeatures(text.str(), path);
  }
  return FeatureSet{};
}

auto CheckFeatures(const SystemConfig& cfg, const FeatureSet& features)
    -> std::vector<Diagnostic> {
  if (!features.Ok()) return features.errors;
  std::vector<Diagnostic> out;
  auto off = [&](Feature f) { return !features.Enabled(f); };

  if (off(Feature::kInterfaces)) {
    for (const auto& i : cfg.interfaces) {
      if (i.addressing == Addressing::kExternal) continue;
      // Its own code: the fix is a different one. Nothing has to be
      // removed, the document has to say whose the port is.
      out.push_back(
          {"FT011", Severity::kError,
           std::format("interface '{}' is addressed by f, but {}",
                       i.name, features.WhyOff(Feature::kInterfaces)),
           i.span,
           "write `addressing: external` at the top of system.yaml "
           "(or on this interface): the host addresses its own ports "
           "and f only puts them in zones"});
    }
    for (const auto& r : cfg.routes) {
      out.push_back(Contradiction(
          features, Feature::kInterfaces, r.span,
          std::format("system.yaml sets a route to {}", r.to)));
    }
  }
  if (off(Feature::kVlans)) {
    for (const auto& i : cfg.interfaces) {
      if (i.vlan == 0 && i.parent.empty()) continue;
      out.push_back(Contradiction(
          features, Feature::kVlans, i.span,
          std::format("interface '{}' is a VLAN", i.name)));
    }
  }
  if (off(Feature::kIdentity)) {
    if (!cfg.hostname.empty()) {
      out.push_back(Contradiction(features, Feature::kIdentity, {},
                                  "system.yaml sets `hostname`"));
    }
    if (!cfg.timezone.empty()) {
      out.push_back(Contradiction(features, Feature::kIdentity, {},
                                  "system.yaml sets `timezone`"));
    }
  }
  if (off(Feature::kZones)) {
    for (const auto& z : cfg.zones) {
      out.push_back(Contradiction(
          features, Feature::kZones, z.span,
          std::format("system.yaml declares zone '{}'", z.name)));
    }
    for (const auto& i : cfg.interfaces) {
      if (i.zone.empty()) continue;
      out.push_back(Contradiction(
          features, Feature::kZones, i.span,
          std::format("interface '{}' is put in zone '{}'", i.name,
                      i.zone)));
    }
  }
  if (off(Feature::kDhcp)) {
    for (const auto& d : cfg.dhcp) {
      out.push_back(Contradiction(
          features, Feature::kDhcp, d.bind.span,
          std::format("system.yaml serves DHCP in zone '{}' "
                      "(`services.dhcp`)",
                      d.bind.zone)));
    }
  }
  if (off(Feature::kDns)) {
    for (const auto& d : cfg.dns) {
      out.push_back(Contradiction(
          features, Feature::kDns, d.bind.span,
          std::format("system.yaml forwards DNS in zone '{}' "
                      "(`services.dns`)",
                      d.bind.zone)));
    }
  }
  if (off(Feature::kDns)) {
    for (const auto& h : cfg.dns_hosts) {
      out.push_back(Contradiction(
          features, Feature::kDns, h.span,
          std::format("system.yaml names the host {} "
                      "(`services.dns_hosts`)",
                      h.name)));
    }
  }
  if (off(Feature::kNtp)) {
    for (const auto& n : cfg.ntp) {
      out.push_back(Contradiction(
          features, Feature::kNtp, n.bind.span,
          "system.yaml configures time (`services.ntp`)"));
    }
  }
  if (off(Feature::kMetrics) && cfg.metrics.enabled) {
    out.push_back(Contradiction(features, Feature::kMetrics,
                                cfg.metrics.span,
                                "system.yaml serves metrics "
                                "(`metrics.enabled`)"));
  }
  if (off(Feature::kSsh) && cfg.ssh.stated) {
    out.push_back(Contradiction(features, Feature::kSsh, cfg.ssh.span,
                                "system.yaml runs sshd (`ssh:`)"));
  }
  if (off(Feature::kLogForwarding)) {
    for (const auto& t : cfg.log_targets) {
      out.push_back(Contradiction(
          features, Feature::kLogForwarding, t.span,
          std::format("system.yaml forwards the log to {} "
                      "(`logging.remote`)",
                      t.host)));
    }
  }
  return out;
}

auto ValidateOnBox(const SystemConfig& cfg, const FeatureSet& features)
    -> ValidationResult {
  auto result = Validate(cfg);
  for (auto& d : CheckFeatures(cfg, features)) {
    result.diagnostics.push_back(std::move(d));
  }
  return result;
}

auto UnitFeatures(const std::string& unit) -> std::vector<Feature> {
  if (unit == "f-dnsmasq.service") {
    return {Feature::kDhcp, Feature::kDns};
  }
  if (unit == "f-chrony.service") return {Feature::kNtp};
  if (unit == "f-update.service") return {Feature::kUpdates};
  if (unit == "f-metrics.service") return {Feature::kMetrics};
  if (unit == "f-events.service") return {Feature::kLogForwarding};
  if (unit.starts_with("f-backup")) return {Feature::kBackups};
  if (unit.starts_with("f-history")) return {Feature::kHistory};
  return {};
}

auto GateUnit(const std::string& unit, const SystemConfig* cfg,
              const FeatureSet& features) -> UnitGate {
  const auto owners = UnitFeatures(unit);
  if (owners.empty()) return {};
  if (!features.Ok()) {
    return {false, features.WhyOff(owners.front())};
  }
  bool any_on = false;
  for (const auto f : owners) any_on = any_on || features.Enabled(f);
  if (!any_on) return {false, features.WhyOff(owners.front())};
  if (cfg == nullptr) return {};
  auto configured = [&](Feature f) {
    switch (f) {
      case Feature::kDhcp: return !cfg->dhcp.empty();
      case Feature::kDns: return !cfg->dns.empty();
      case Feature::kNtp: return !cfg->ntp.empty();
      case Feature::kMetrics: return cfg->metrics.enabled;
      case Feature::kLogForwarding: return !cfg->log_targets.empty();
      default: return false;
    }
  };
  for (const auto f : owners) {
    if (features.Enabled(f) || !configured(f)) continue;
    return {false,
            std::format("system.yaml still configures it, and {}",
                        features.WhyOff(f))};
  }
  return {};
}

}  // namespace f::sysconfig
