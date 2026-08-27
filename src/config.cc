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
    return MakeError(ConfigError::kParseFailed,
                     std::format("yaml parse: {}",
                                 ex.what()));
  }

  DaemonConfig cfg;

  // Top-level scalars.
  if (auto n = doc["interfaces"]; n && n.IsSequence()) {
    for (const auto& item : n) {
      try {
        cfg.interfaces.push_back(item.as<std::string>());
      } catch (const YAML::Exception&) {
        return MakeError(
            ConfigError::kInvalidValue,
            "interfaces: items must be strings");
      }
    }
  }
  if (auto n = doc["socket"]; n) {
    cfg.socket_addr = n.as<std::string>();
  }
  if (auto n = doc["pin_path"]; n) {
    cfg.pin_path = n.as<std::string>();
  }
  if (auto n = doc["log_level"]; n) {
    cfg.log_level = n.as<std::string>();
  }

  // Watch section.
  if (auto w = doc["watch"]; w && w.IsMap()) {
    if (auto n = w["enabled"]; n) {
      cfg.watch_enabled = n.as<bool>();
    }
    if (auto n = w["interval"]; n) {
      auto raw = n.as<std::string>();
      auto d = ParseDuration(raw);
      if (!d) {
        return MakeError(
            ConfigError::kInvalidValue,
            std::format(
                "watch.interval: bad duration '{}'", raw));
      }
      cfg.watch_interval = *d;
    }
    if (auto n = w["source"]; n) {
      cfg.watch_source = n.as<std::string>();
    }
    if (auto n = w["compiled_dir"]; n) {
      cfg.watch_compiled_dir = n.as<std::string>();
    }
    if (auto n = w["fwl"]; n) {
      cfg.watch_fwl = n.as<std::string>();
    }
  }

  // Conntrack section.
  if (auto c = doc["conntrack"]; c && c.IsMap()) {
    if (auto n = c["timeout"]; n) {
      auto raw = n.as<std::string>();
      auto d = ParseDuration(raw);
      if (!d) {
        return MakeError(
            ConfigError::kInvalidValue,
            std::format(
                "conntrack.timeout: bad duration '{}'", raw));
      }
      cfg.conntrack_timeout_s =
          static_cast<uint32_t>(d->count());
    }
    if (auto n = c["gc_interval"]; n) {
      auto raw = n.as<std::string>();
      auto d = ParseDuration(raw);
      if (!d) {
        return MakeError(
            ConfigError::kInvalidValue,
            std::format(
                "conntrack.gc_interval: bad duration '{}'", raw));
      }
      cfg.conntrack_gc_interval_s =
          static_cast<uint32_t>(d->count());
    }
  }

  // A sweep that never runs is a table that only ever grows, and a
  // zero timeout expires every flow the instant it is created. Both
  // are spelled the same way as "unset" in YAML, so name them here
  // rather than let a typo disable connection tracking quietly.
  if (cfg.conntrack_timeout_s == 0) {
    return MakeError(ConfigError::kInvalidValue,
                     "conntrack.timeout must be at least 1s");
  }
  if (cfg.conntrack_gc_interval_s == 0) {
    return MakeError(ConfigError::kInvalidValue,
                     "conntrack.gc_interval must be at least 1s");
  }

  // Validate: if watch is enabled, source must be set.
  if (cfg.watch_enabled && cfg.watch_source.empty()) {
    return MakeError(
        ConfigError::kInvalidValue,
        "watch.enabled is true but watch.source is empty");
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
