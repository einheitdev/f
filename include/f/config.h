/// @file config.h
/// @brief fd.yaml configuration parser.

#ifndef INCLUDE_F_CONFIG_H_
#define INCLUDE_F_CONFIG_H_

#include <chrono>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "f/error.h"

namespace f {

enum class ConfigError : uint8_t {
  kFileNotFound,
  kParseFailed,
  kInvalidValue,
};

/// Parsed fd.yaml — populated from disk by ParseConfigFile.
/// Each field has a sensible default; missing keys leave them.
struct DaemonConfig {
  // ---- Engine settings ----
  std::vector<std::string> interfaces;
  std::string socket_addr = "ipc:///tmp/fd-control.sock";
  std::string pin_path = "/sys/fs/bpf/f";
  std::string log_level = "info";

  // ---- Watcher settings ----
  bool watch_enabled = false;
  std::chrono::seconds watch_interval{5};
  std::string watch_source;
  std::string watch_compiled_dir = "/usr/share/f/compiled";
  std::string watch_fwl = "fwl";

  // ---- Conntrack settings ----
  //
  // How long an idle flow stays in the table, and how often the
  // daemon sweeps for expired ones. These were struct defaults with
  // no way to reach them, which made `egress:` advice to "lower
  // conntrack.timeout_s" name a knob that did not exist.
  uint32_t conntrack_timeout_s = 300;
  uint32_t conntrack_gc_interval_s = 30;
};

/// Parse a YAML config file. Missing optional keys leave the
/// corresponding DaemonConfig field at its default.
auto ParseConfigFile(std::string_view path)
    -> std::expected<DaemonConfig, Error<ConfigError>>;

/// Parse a YAML config from an in-memory string. Public for
/// testability — ParseConfigFile is a thin wrapper over this.
auto ParseConfigString(std::string_view yaml)
    -> std::expected<DaemonConfig, Error<ConfigError>>;

/// Apply a level name to the running logger.
///
/// Shared so the startup path and the control command cannot disagree
/// about what "debug" means -- the mapping used to live inline in
/// `main`, where only startup could reach it.
/// @return false when the name is not a level, having changed nothing.
auto ApplyLogLevel(const std::string& level) -> bool;

/// Rewrite `log_level:` in the config file at `path`, preserving
/// everything else in it.
///
/// The daemon does this rather than the CLI: one writer on a
/// root-owned file, and the process that persists the level is the
/// one that already had the file open.
/// @return an error string, or nothing on success.
auto PersistLogLevel(const std::string& path,
                     const std::string& level)
    -> std::optional<std::string>;

/// Rewrite one key inside a named top-level block of the config
/// file, preserving comments and the rest of the file.
///
/// Scoped to the block on purpose: `enabled` is not a rare word in a
/// config file, and a bare key search would silently turn on
/// whichever section happened to come first. Returns an error
/// message on failure, nullopt on success.
auto PersistBlockKey(const std::string& path,
                     const std::string& block,
                     const std::string& key,
                     const std::string& value)
    -> std::optional<std::string>;

}  // namespace f

#endif  // INCLUDE_F_CONFIG_H_
