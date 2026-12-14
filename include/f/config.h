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

#include "f/bundle_guard.h"
#include "f/conntrack_mgr.h"
#include "f/error.h"

namespace f {

enum class ConfigError : uint8_t {
  kFileNotFound,
  kParseFailed,
  kInvalidValue,
};

/// Parsed fd.yaml — populated from disk by ParseConfigFile.
/// Each field has a sensible default; missing keys leave them.
///
/// A bad *value* never fails the parse. This is a firewall: a typo
/// in fd.yaml stopping the box from filtering is a worse outcome
/// than a defaulted field, and `fd` has always behaved this way. But
/// the default is not applied silently — every rejected value lands
/// in `problems`, and `fd` logs each one at boot, because a setting
/// the operator wrote and the box is not doing is exactly the thing
/// he will otherwise believe is in force.
struct DaemonConfig {
  // ---- Engine settings ----
  std::vector<std::string> interfaces;
  // These are THE defaults, not a second copy of them. `fd`
  // initialises its own variables from a default-constructed
  // DaemonConfig, because the moment the two disagreed, a config
  // file that merely omitted `socket:` would move the socket and the
  // CLI would stop finding the daemon. That is not hypothetical --
  // this field said ipc:///tmp/fd-control.sock while fd used
  // ipc:///run/f/control.sock, and it went unnoticed for exactly as
  // long as nothing read this struct.
  std::string socket_addr = "ipc:///run/f/control.sock";
  std::string pin_path = "/sys/fs/bpf/f";
  /// Unix group allowed to reach the control socket.
  ///
  /// Three states, and absent is not the same as empty
  /// (`ResolveSocketAccess` in f/control_socket.h):
  ///
  ///   - no key: the packaged group `f-control` when the box has it,
  ///     owner-only (0600) when it does not;
  ///   - `control_group: ""`: owner-only;
  ///   - a name: that group, and fd refuses to start without it.
  ///
  /// Whoever can open that socket controls the firewall outright --
  /// there is no role check behind it. The default used to be
  /// owner-only, full stop, which left the packaged dashboard (it
  /// runs as www-data) unable to reach fd on every box, and saying so
  /// nowhere. The default group has no members: the only thing the
  /// package lets in is its own dashboard unit.
  std::optional<std::string> control_group;
  std::string log_level = "info";

  // ---- Watcher settings ----
  bool watch_enabled = false;
  std::chrono::seconds watch_interval{5};
  std::string watch_source;
  // Empty on purpose. `fd` falls back to the bundle root when this
  // is unset, so an on-demand reload updates the same `current`
  // symlink the cold-boot path reads. A baked-in default here would
  // silently send reloads somewhere else.
  std::string watch_compiled_dir;
  std::string watch_fwl = "fwl";

  // ---- Conntrack settings ----
  //
  // How long an idle flow stays in the table, and how often the
  // daemon sweeps for expired ones. These were struct defaults with
  // no way to reach them, which made `egress:` advice to "lower
  // conntrack.timeout_s" name a knob that did not exist.
  //
  // `conntrack_timeout_s` is the `timeout:` key of a file from before
  // 0.18, when one timeout covered every kind of flow; 300 s, the
  // value every such file shipped with, when the key is absent.
  // `conntrack_timeouts` is what the sweep uses: each kind's own key
  // (`tcp_established:`, `udp:` ...), else a `timeout:` somebody
  // changed from the shipped 300 s (which still means every kind, as
  // it did), else the default.
  uint32_t conntrack_timeout_s = 300;
  ConnTimeouts conntrack_timeouts;
  uint32_t conntrack_gc_interval_s = 30;

  // ---- Endpoints (IV-A4), from the `endpoints:` block ----
  //
  // How tc programs go on an endpoint's interface: `auto` (tcx where
  // the kernel has it, clsact where it does not), `tcx` or `clsact`.
  std::string endpoints_tc = "auto";
  // XDP NodePort acceleration on a veth endpoint (`xdp_on_veth`), off by
  // default: a veth hands XDP the frames of the stack on its far side
  // with their checksum left to the hardware (CHECKSUM_PARTIAL), which
  // XDP cannot see, and an XDP_TX of one leaves with a checksum that is
  // not one. A bench whose senders fill in their checksums turns it on.
  bool endpoints_xdp_on_veth = false;

  // ---- Socket-level Services, from the `sockets:` block ----
  //
  // The cgroup v2 directory a bundle's socket programs (connect4,
  // sendmsg4, recvmsg4, getpeername4) are attached to: every process
  // beneath it has its sockets translated. The node's root by default.
  std::string sockets_cgroup = "/sys/fs/cgroup";

  // ---- What a clean stop does, from `on_stop:` ----
  //
  // `detach` (the default): fail-closed -- forwarding lowered, every
  // XDP and endpoint program taken off, the record removed. `keep`:
  // the datapath stays exactly as a SIGKILL leaves it and the next
  // start adopts it, so pods keep their network across a restart.
  bool on_stop_keep = false;

  // ---- f-l7, from the `l7:` block (LAYER7_PHASE1.md milestone 4) ----
  //
  // `enabled`: f-l7 runs beside fwd, so a bundle with Layer 7 rules may
  // load; without it such a bundle is refused, since its held flows
  // would wait for nobody. `mark`: the SO_MARK bit fwd sets on f-l7's
  // raw sockets, which the egress programs read as "judged already";
  // pick a bit nothing else on the box marks with. `socket`: where fwd
  // hands f-l7 its descriptors. `group`: who may connect there (the
  // f-l7 unit's group); owner-only when the box has no such group.
  // `link`: f-l7 is also handed a packet socket and sends a held
  // flow's bytes as frames on the link the datapath forwarded the
  // flow's own segments by (so `ip rule iif` routes apply to them);
  // off, every send goes through the raw sockets and the output path.
  bool l7_enabled = false;
  uint32_t l7_mark = 0x10000000;
  std::string l7_socket = "/run/f/l7.sock";
  std::string l7_group = "f-l7";
  bool l7_link = true;
  // `link_mark`: the packet socket's second mark bit; a frame with both
  // came from it, and the link guard lets it leave only as a held
  // flow's segment on its recorded link. Not one of `mark`'s bits.
  uint32_t l7_link_mark = 0x20000000;
  // `proxy to` (LAYER7_REDESIGN.md § 12; f/l7_term.h).
  // `terminate_mark`: the mark bit the tc companion gives a terminated
  // flow's packets; fwd routes packets with it to the box itself by
  // `terminate_table` (an `ip rule` of priority
  // `terminate_rule_priority`). Neither `mark`'s bits nor `link_mark`'s.
  // `terminate_workers`: f-l7's listeners of each family, one per
  // worker that relays terminated connections.
  uint32_t l7_terminate_mark = 0x40000000;
  uint32_t l7_terminate_table = 247;
  uint32_t l7_terminate_rule_priority = 2470;
  uint32_t l7_terminate_workers = 2;

  // ---- Anti-lockout settings, from the `bundle:` block ----
  int bundle_max_attempts = 2;
  GuardPolicy bundle_policy = GuardPolicy::kFallback;

  // ---- What was in the file and is not in force ----
  //
  // Every entry is one key whose written value was rejected, with
  // the default that is being used instead. Empty on a clean file.
  std::vector<std::string> problems;
};

/// Parse a YAML config file. Missing optional keys leave the
/// corresponding DaemonConfig field at its default.
auto ParseConfigFile(std::string_view path)
    -> std::expected<DaemonConfig, Error<ConfigError>>;

/// Parse a YAML config from an in-memory string. Public for
/// testability — ParseConfigFile is a thin wrapper over this.
auto ParseConfigString(std::string_view yaml)
    -> std::expected<DaemonConfig, Error<ConfigError>>;

/// Whether a string names a log level, without applying it.
///
/// Split out so the config parser can reject a bad level while
/// keeping the old one, rather than having to change the logger in
/// order to find out whether it could.
auto IsLogLevelName(const std::string& level) -> bool;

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
