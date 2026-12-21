/// @file config.cc
/// @brief fd.yaml parser implementation.

#include <vector>
#include <spdlog/spdlog.h>

#include "f/config.h"

#include <cctype>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>
#include <stdexcept>

#include <yaml-cpp/yaml.h>

namespace f {
namespace {

/// Parse strings like "5", "5s", "30s", "2m", "1h" into seconds.
/// Returns nullopt for unrecognized formats.
auto ParseDuration(const std::string& s)
    -> std::optional<std::chrono::seconds> {
  if (s.empty()) return std::nullopt;
  size_t i = 0;
  while (i < s.size() && std::isdigit(
             static_cast<unsigned char>(s[i]))) {
    i++;
  }
  if (i == 0) return std::nullopt;
  long n = 0;
  try {
    n = std::stol(s.substr(0, i));
  } catch (...) {
    return std::nullopt;
  }
  std::string unit = s.substr(i);
  if (unit.empty() || unit == "s") {
    return std::chrono::seconds(n);
  }
  if (unit == "m") return std::chrono::seconds(n * 60);
  if (unit == "h") return std::chrono::seconds(n * 3600);
  return std::nullopt;
}

}  // namespace

auto ParseConfigString(std::string_view yaml)
    -> std::expected<DaemonConfig, Error<ConfigError>> {
  YAML::Node doc;
  try {
    doc = YAML::Load(std::string(yaml));
  } catch (const YAML::Exception& ex) {
    // The only failure left. A document YAML cannot read has no
    // salvageable fields, so there is nothing to default to
    // key-by-key; the caller falls back to defaults wholesale and
    // says so. Every other problem below keeps the default and is
    // reported, because refusing to start a firewall over a typo is
    // the worse outcome.
    return MakeError(ConfigError::kParseFailed,
                     std::format("yaml parse: {}",
                                 ex.what()));
  }

  DaemonConfig cfg;
  const auto problem = [&cfg](std::string text) {
    cfg.problems.push_back(std::move(text));
  };

  // A duration key: parsed, range-checked, and on any failure left
  // at whatever it already held. Returns nothing and reports through
  // `problem`, so no call site can forget the reporting half.
  const auto duration = [&](const YAML::Node& n, const char* key,
                            long lo, long hi, auto& out) {
    std::string raw;
    try {
      raw = n.as<std::string>();
    } catch (const YAML::Exception&) {
      problem(std::format("{}: not a duration; using {}s", key,
                          static_cast<long>(out)));
      return;
    }
    auto d = ParseDuration(raw);
    if (!d) {
      problem(std::format("{}: '{}' is not a duration; using {}s",
                          key, raw, static_cast<long>(out)));
      return;
    }
    const long v = d->count();
    // Zero is the trap this guards. A zero sweep never reclaims
    // anything and a zero timeout expires every flow the instant it
    // is created -- and YAML spells both of those exactly the way it
    // spells "I left this key out".
    if (v < lo || v > hi) {
      problem(std::format(
          "{}: {}s is outside {}-{}s; using {}s", key, v, lo, hi,
          static_cast<long>(out)));
      return;
    }
    out = static_cast<std::remove_reference_t<decltype(out)>>(v);
  };

  const auto text = [&](const YAML::Node& n, const char* key,
                        std::string& out) {
    try {
      out = n.as<std::string>();
    } catch (const YAML::Exception&) {
      problem(std::format("{}: not a string; ignored", key));
    }
  };

  // Top-level scalars.
  if (auto n = doc["interfaces"]; n && n.IsSequence()) {
    for (const auto& item : n) {
      try {
        cfg.interfaces.push_back(item.as<std::string>());
      } catch (const YAML::Exception&) {
        problem("interfaces: items must be strings");
      }
    }
  }
  // `interfaces:` was the v0.1 attach list. Every interface `fd`
  // attaches to now comes from the bundle manifest's zones, so a box
  // whose fd.yaml still names ports is a box whose operator believes
  // he chose them. Naming the key is the only way he finds out he
  // did not.
  if (!cfg.interfaces.empty()) {
    problem(
        "interfaces: is no longer read. fd attaches to the "
        "interfaces the bundle's zones name; declare them in "
        "/etc/f/system.yaml and in the policy's `zone` lines. "
        "Remove the key to silence this.");
  }
  if (auto n = doc["socket"]; n) text(n, "socket", cfg.socket_addr);
  if (auto n = doc["pin_path"]; n) text(n, "pin_path", cfg.pin_path);
  // `n.IsDefined()`, not `n`: a key written with no value is YAML
  // null, and that is an operator saying "no group", not one who left
  // the key out. (`as<std::string>()` would have made it the group
  // named "null".)
  if (auto n = doc["control_group"]; n.IsDefined()) {
    std::string group;
    if (!n.IsNull()) text(n, "control_group", group);
    cfg.control_group = std::move(group);
  }
  if (auto n = doc["log_level"]; n) {
    std::string level;
    text(n, "log_level", level);
    // Checked here rather than at apply time. `fd` sets the level
    // before it opens anything else, so a level it silently ignored
    // would take the one message that explains why with it.
    if (!level.empty() && !IsLogLevelName(level)) {
      problem(std::format(
          "log_level: '{}' is not a level (trace, debug, info, warn, "
          "error); using {}", level, cfg.log_level));
    } else if (!level.empty()) {
      cfg.log_level = level;
    }
  }

  // f-l7.
  if (auto l7 = doc["l7"]; l7 && l7.IsMap()) {
    if (auto n = l7["enabled"]; n) {
      try {
        cfg.l7_enabled = n.as<bool>();
      } catch (const YAML::Exception&) {
        problem("l7.enabled: not true or false; f-l7 off, and a bundle "
                "with Layer 7 rules is refused");
      }
    }
    if (auto n = l7["mark"]; n) {
      uint32_t mark = 0;
      try {
        mark = n.as<uint32_t>();
      } catch (const YAML::Exception&) {
        mark = 0;
      }
      if (mark == 0) {
        problem(std::format("l7.mark: not a non-zero 32-bit number; using "
                            "0x{:x}",
                            cfg.l7_mark));
      } else {
        cfg.l7_mark = mark;
      }
    }
    if (auto n = l7["socket"]; n) {
      std::string path;
      text(n, "l7.socket", path);
      if (path.starts_with("/")) {
        cfg.l7_socket = path;
      } else {
        problem(std::format("l7.socket: '{}' is not an absolute path; using "
                            "{}",
                            path, cfg.l7_socket));
      }
    }
    if (auto n = l7["group"]; n) text(n, "l7.group", cfg.l7_group);
    if (auto n = l7["link"]; n) {
      try {
        cfg.l7_link = n.as<bool>();
      } catch (const YAML::Exception&) {
        problem(std::format("l7.link: not true or false; using {}",
                            cfg.l7_link));
      }
    }
    if (auto n = l7["link_mark"]; n) {
      uint32_t mark = 0;
      try {
        mark = n.as<uint32_t>();
      } catch (const YAML::Exception&) {
        mark = 0;
      }
      if (mark == 0) {
        problem(std::format("l7.link_mark: not a non-zero 32-bit number; "
                            "using 0x{:x}",
                            cfg.l7_link_mark));
      } else {
        cfg.l7_link_mark = mark;
      }
    }
    if ((cfg.l7_link_mark & cfg.l7_mark) != 0) {
      // The guard tells the packet socket's frames by the second bit;
      // one the raw sockets carry too would tell nothing.
      problem(std::format("l7.link_mark 0x{:x} shares a bit with l7.mark "
                          "0x{:x}; f-l7 is handed no packet socket",
                          cfg.l7_link_mark, cfg.l7_mark));
      cfg.l7_link = false;
    }
    // `proxy to`: a number each, within its range, else the default.
    struct Ranged {
      const char* key;
      uint32_t* value;
      uint32_t lo;
      uint32_t hi;
    };
    constexpr uint32_t kTableMax = 252;
    constexpr uint32_t kWorkersMax = 16;
    for (const Ranged& r :
         {Ranged{"terminate_mark", &cfg.l7_terminate_mark, 1, UINT32_MAX},
          Ranged{"terminate_table", &cfg.l7_terminate_table, 1, kTableMax},
          Ranged{"terminate_rule_priority",
                 &cfg.l7_terminate_rule_priority, 1, UINT32_MAX - 1},
          Ranged{"terminate_workers", &cfg.l7_terminate_workers, 1,
                 kWorkersMax}}) {
      auto n = l7[r.key];
      if (!n) {
        continue;
      }
      uint32_t v = 0;
      try {
        v = n.as<uint32_t>();
      } catch (const YAML::Exception&) {
        v = 0;
      }
      if (v < r.lo || v > r.hi) {
        problem(std::format("l7.{}: not a number from {} to {}; using {}",
                            r.key, r.lo, r.hi, *r.value));
      } else {
        *r.value = v;
      }
    }
    if ((cfg.l7_terminate_mark & (cfg.l7_mark | cfg.l7_link_mark)) != 0) {
      // A terminated flow's packets are told by this bit alone; one f-l7's
      // own segments carry would route them to the box.
      problem(std::format("l7.terminate_mark 0x{:x} shares a bit with "
                          "l7.mark or l7.link_mark; using 0x40000000",
                          cfg.l7_terminate_mark));
      cfg.l7_terminate_mark = 0x40000000;
    }
  }

  // Anti-lockout section.
  if (auto b = doc["bundle"]; b && b.IsMap()) {
    if (auto n = b["on_load_failure"]; n) {
      std::string name;
      text(n, "bundle.on_load_failure", name);
      auto parsed = ParseGuardPolicy(name);
      if (parsed) {
        cfg.bundle_policy = *parsed;
      } else {
        // Refusing to start over a typo in an anti-lockout setting
        // would be its own lockout. Keep the default, which is the
        // one that keeps the box filtering.
        problem(std::format("bundle.on_load_failure: {}; using '{}'",
                            parsed.error(),
                            GuardPolicyName(cfg.bundle_policy)));
      }
    }
    if (auto n = b["max_load_attempts"]; n) {
      try {
        cfg.bundle_max_attempts = std::max(1, n.as<int>());
      } catch (const YAML::Exception&) {
        problem(std::format(
            "bundle.max_load_attempts: not a number; using {}",
            cfg.bundle_max_attempts));
      }
    }
  }

  // Watch section.
  if (auto w = doc["watch"]; w && w.IsMap()) {
    if (auto n = w["enabled"]; n) {
      try {
        cfg.watch_enabled = n.as<bool>();
      } catch (const YAML::Exception&) {
        problem("watch.enabled: not true or false; autoreload off");
      }
    }
    if (auto n = w["interval"]; n) {
      long secs = cfg.watch_interval.count();
      duration(n, "watch.interval", 1, 3600, secs);
      cfg.watch_interval = std::chrono::seconds{secs};
    }
    if (auto n = w["source"]; n) {
      text(n, "watch.source", cfg.watch_source);
    }
    if (auto n = w["compiled_dir"]; n) {
      text(n, "watch.compiled_dir", cfg.watch_compiled_dir);
    }
    if (auto n = w["fwl"]; n) text(n, "watch.fwl", cfg.watch_fwl);
  }

  // Conntrack section.
  if (auto c = doc["conntrack"]; c && c.IsMap()) {
    if (auto n = c["timeout"]; n) {
      duration(n, "conntrack.timeout", 1, kConnTimeoutMaxS,
               cfg.conntrack_timeout_s);
      // The one timeout of every kind of flow, before 0.17. A file
      // that still says the shipped 300 s says nothing: its box gets
      // the per-kind defaults. A value somebody chose still applies
      // to every kind, as it did, until a kind has a key of its own.
      if (cfg.conntrack_timeout_s != kConnLegacyTcpS) {
        for (const auto kind : kConnKinds) {
          if (kind == ConnKind::kTcpClosed) continue;
          cfg.conntrack_timeouts.Set(kind, cfg.conntrack_timeout_s);
        }
      }
    }
    for (const auto kind : kConnKinds) {
      const std::string key = ConnKindName(kind);
      if (auto n = c[key]; n) {
        uint32_t seconds = cfg.conntrack_timeouts.Of(kind);
        duration(n, ("conntrack." + key).c_str(), 1, kConnTimeoutMaxS,
                 seconds);
        cfg.conntrack_timeouts.Set(kind, seconds);
      }
    }
    if (auto n = c["gc_interval"]; n) {
      duration(n, "conntrack.gc_interval", 1, 86400,
               cfg.conntrack_gc_interval_s);
    }
  }

  // Endpoints section (IV-A4).
  if (auto ep = doc["endpoints"]; ep && ep.IsMap()) {
    if (auto n = ep["tc"]; n) {
      std::string mode;
      text(n, "endpoints.tc", mode);
      if (mode == "auto" || mode == "tcx" || mode == "clsact") {
        cfg.endpoints_tc = mode;
      } else {
        problem(std::format(
            "endpoints.tc: '{}' is not auto, tcx or clsact; using {}",
            mode, cfg.endpoints_tc));
      }
    }
    if (auto n = ep["xdp_on_veth"]; n) {
      try {
        cfg.endpoints_xdp_on_veth = n.as<bool>();
      } catch (const YAML::Exception&) {
        problem("endpoints.xdp_on_veth: not true or false; off");
      }
    }
  }

  // Socket-level Services.
  if (auto so = doc["sockets"]; so && so.IsMap()) {
    if (auto n = so["cgroup"]; n) {
      std::string path;
      text(n, "sockets.cgroup", path);
      if (path.starts_with("/")) {
        cfg.sockets_cgroup = path;
      } else {
        problem(std::format(
            "sockets.cgroup: '{}' is not an absolute path; using {}", path,
            cfg.sockets_cgroup));
      }
    }
  }

  // What a clean stop does.
  if (auto n = doc["on_stop"]; n) {
    std::string mode;
    text(n, "on_stop", mode);
    if (mode == "detach" || mode == "keep") {
      cfg.on_stop_keep = mode == "keep";
    } else {
      problem(std::format(
          "on_stop: '{}' is not detach or keep; using detach", mode));
    }
  }

  // Autoreload with nothing to reload from. Turned off rather than
  // refused: the box still filters, and a watcher polling the empty
  // string would have reported itself on while reloading nothing.
  if (cfg.watch_enabled && cfg.watch_source.empty()) {
    problem(
        "watch.enabled is true but watch.source is empty; "
        "autoreload off");
    cfg.watch_enabled = false;
  }

  return cfg;
}

auto ParseConfigFile(std::string_view path)
    -> std::expected<DaemonConfig, Error<ConfigError>> {
  std::string p(path);
  if (!std::filesystem::exists(p)) {
    return MakeError(ConfigError::kFileNotFound,
                     std::format("config not found: {}", p));
  }
  std::ifstream in(p);
  if (!in) {
    return MakeError(ConfigError::kFileNotFound,
                     std::format("open {}: failed", p));
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return ParseConfigString(ss.str());
}

auto IsLogLevelName(const std::string& level) -> bool {
  return level == "trace" || level == "debug" || level == "info" ||
         level == "warn" || level == "error";
}

auto ApplyLogLevel(const std::string& level) -> bool {
  if (level == "trace") {
    spdlog::set_level(spdlog::level::trace);
  } else if (level == "debug") {
    spdlog::set_level(spdlog::level::debug);
  } else if (level == "info") {
    spdlog::set_level(spdlog::level::info);
  } else if (level == "warn") {
    spdlog::set_level(spdlog::level::warn);
  } else if (level == "error") {
    spdlog::set_level(spdlog::level::err);
  } else {
    return false;
  }
  return true;
}

auto PersistLogLevel(const std::string& path,
                     const std::string& level)
    -> std::optional<std::string> {
  // Line-wise rather than a YAML round-trip, for the same reason the
  // system-config editors are: a reserialise would drop the comments
  // an operator put there, and a config file that loses its notes
  // every time a level changes is one nobody annotates twice.
  std::vector<std::string> lines;
  {
    std::ifstream in{std::string(path)};
    if (in) {
      for (std::string line; std::getline(in, line);) {
        lines.push_back(line);
      }
    }
  }
  bool replaced = false;
  for (auto& line : lines) {
    if (line.rfind("log_level:", 0) == 0) {
      line = std::format("log_level: {}", level);
      replaced = true;
      break;
    }
  }
  if (!replaced) lines.push_back(std::format("log_level: {}", level));

  const std::string tmp = std::string(path) + ".tmp";
  {
    std::ofstream out{tmp, std::ios::trunc};
    if (!out) return std::format("cannot write {}", tmp);
    for (const auto& line : lines) out << line << "\n";
    if (!out) return std::format("writing {} failed", tmp);
  }
  std::error_code ec;
  std::filesystem::rename(tmp, path, ec);
  if (ec) {
    std::filesystem::remove(tmp, ec);
    return std::format("cannot replace {}: {}", path, ec.message());
  }
  return std::nullopt;
}

auto PersistBlockKey(const std::string& path,
                     const std::string& block,
                     const std::string& key,
                     const std::string& value)
    -> std::optional<std::string> {
  // Same line-wise reasoning as PersistLogLevel, one level deeper.
  // These are blocks, so the key has to be found within the
  // block's own indented span: a bare search for "enabled:" would
  // happily rewrite some other section's enabled flag, and the
  // operator would not find out until the wrong thing turned on.
  std::vector<std::string> lines;
  {
    std::ifstream in{path};
    if (in) {
      for (std::string line; std::getline(in, line);) {
        lines.push_back(line);
      }
    }
  }

  const auto indent_of = [](const std::string& l) -> size_t {
    return l.find_first_not_of(" \t");
  };
  const auto is_blank = [&](const std::string& l) {
    return indent_of(l) == std::string::npos;
  };

  size_t header = lines.size();
  for (size_t i = 0; i < lines.size(); ++i) {
    if (lines[i].rfind(block + ":", 0) == 0) {
      header = i;
      break;
    }
  }
  if (header == lines.size()) {
    // No block at all. Append one rather than refusing: a daemon
    // whose config file predates this key should still be able to
    // record the operator's answer.
    lines.push_back(block + ":");
    lines.push_back(std::format("  {}: {}", key, value));
  } else {
    // The block runs until the next line that starts in column 0.
    size_t end = header + 1;
    for (; end < lines.size(); ++end) {
      if (is_blank(lines[end])) continue;
      if (indent_of(lines[end]) == 0) break;
    }
    const std::string prefix = key + ":";
    bool replaced = false;
    size_t insert_at = header + 1;
    for (size_t i = header + 1; i < end; ++i) {
      if (is_blank(lines[i])) continue;
      const size_t col = indent_of(lines[i]);
      if (lines[i].compare(col, prefix.size(), prefix) == 0) {
        lines[i] = std::format("{}{}: {}",
                               lines[i].substr(0, col), key, value);
        replaced = true;
        break;
      }
      // Track the last real key so a new one lands inside the
      // block rather than above its existing contents.
      insert_at = i + 1;
    }
    if (!replaced) {
      lines.insert(lines.begin() + static_cast<long>(insert_at),
                   std::format("  {}: {}", key, value));
    }
  }

  const std::string tmp = path + ".tmp";
  {
    std::ofstream out{tmp, std::ios::trunc};
    if (!out) return std::format("cannot write {}", tmp);
    for (const auto& line : lines) out << line << "\n";
    if (!out) return std::format("writing {} failed", tmp);
  }
  std::error_code ec;
  std::filesystem::rename(tmp, path, ec);
  if (ec) {
    std::filesystem::remove(tmp, ec);
    return std::format("cannot replace {}: {}", path, ec.message());
  }
  return std::nullopt;
}

}  // namespace f
