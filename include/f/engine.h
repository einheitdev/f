/// @file engine.h
/// @brief BPF engine state and lifecycle. No HTTP, no Crow.

#ifndef INCLUDE_F_ENGINE_H_
#define INCLUDE_F_ENGINE_H_

#include <atomic>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <string_view>
#include <vector>

#include <zmq.hpp>

#include "f/policy_confirm.h"
#include "f/sysconfig/change_rules.h"
#include "f/bpf_loader.h"
#include "f/drop_events.h"
#include "f/flow_events.h"
#include "f/bundle_guard.h"
#include "f/conntrack_mgr.h"
#include "f/egress_mgr.h"
#include "f/endpoints.h"
#include "f/sockets.h"
#include "f/error.h"
#include "f/iface_mgr.h"
#include "f/l7_host.h"
#include "f/link_watch.h"
#include "f/nat_mgr.h"
#include "f/neigh_mgr.h"
#include "f/observe.h"
#include "f/route_mgr.h"
#include "f/protocol.h"
#include "f/recompile.h"
#include "f/tables.h"
#include "f/types.h"
#include "f/watcher.h"

namespace f {

enum class EngineError : uint8_t {
  kBpfLoadFailed,
  kBpfAttachFailed,
  kMapUpdateFailed,
  kSocketError,
  kInvalidConfig,
  kAlreadyRunning,
};

enum class EngineState : uint8_t {
  kNotRunning,
  kStarting,
  kRunning,
  kStopping,
};

/// BPF engine state — no HTTP, no Crow.
struct Engine {
  std::atomic<EngineState> state{
      EngineState::kNotRunning};

  // ZMQ control socket.
  std::string socket_addr;

  /// Unix group allowed to reach the control socket: absent is the
  /// packaged default where the box has it, empty is nobody but the
  /// owner, a name is that group or no start
  /// (`ResolveSocketAccess`, f/control_socket.h).
  ///
  /// This is the ONLY thing standing between a local user and full
  /// control of the firewall. The role gate lives in the CLI, which
  /// is the caller's own process, and `fd` checks no role on any
  /// command -- so whoever can open this socket can load a policy or
  /// stop the daemon, whatever the CLI would have told them.
  std::optional<std::string> control_group;

  /// A policy reload waiting to be confirmed: who opened the window,
  /// what goes back if nobody confirms (f/policy_confirm.h).
  using PolicyConfirm = ::f::PolicyConfirm;
  PolicyConfirm confirm;
  /// How the last window ended, for the client that did not end it.
  ConfirmOutcome confirm_last;
  std::unique_ptr<zmq::context_t> zmq_ctx;
  std::unique_ptr<zmq::socket_t> ctrl_socket;

  // v0.4 § 6.2: handles for the loaded multi-zone bundle, populated
  // when EngineInit cold-boots one or ApplyBundle hot-loads one. Kept
  // so a later reload can detach the per-zone programs before
  // re-attaching. There is no other kind of loaded policy: the v0.1
  // single-program `BpfHandles` that used to sit beside this is gone
  // (see bpf_loader.h for what it did when it ran).
  ZoneBundleHandles zone_bundle;

  // Pin path for BPF maps.
  std::string pin_path = "/sys/fs/bpf/f";

  // The config file this daemon was started from, so a runtime log
  // level can be written back to the place the next boot reads. Empty
  // when fd was started with no config file, in which case a level
  // change applies and says it could not be persisted.
  std::string config_path;
  /// The box's change rules, read for every apply and written by
  /// `Cmd::kChangeRules` (f/sysconfig/change_rules.h).
  std::string change_rules_path = sysconfig::kChangeRulesPath;
  // The level in force, so `show status` can report what is running
  // rather than what someone believes they set.
  std::string log_level = "info";

  // Components — each owns its state.
  IfaceMgr ifaces;
  ConntrackMgr conntrack;
  NatMgr nat;
  RouteMgr route;
  // Beside RouteMgr and not inside it, because they answer opposite
  // questions about the same event: RouteMgr REPORTS that forwards were
  // lost, NeighMgr acts so that the next one is not. Folding the second
  // into the first is how the report would end up conditional on the
  // cure — and the whole reason this defect stayed invisible for a week
  // is that the box had no honest report of it.
  NeighMgr neigh;
  EgressMgr egress;
  /// The running bundle's tables, as the runtime write path sees them.
  /// Rebuilt by AttachTables wherever `zone_bundle` changes, because
  /// every map fd in it belongs to that bundle's objects.
  TableStore tables;
  /// Where the table pin ownership record is kept (kTablePinsPath for
  /// the daemon). Empty: keep none, which is what a test engine wants
  /// so that it never writes into the host's /run.
  std::string table_pins_path;
  /// IV-A4: the endpoints attached at runtime, and how to reach their
  /// tc hooks. `endpoints.record_path` is kEndpointsPath for the daemon
  /// and empty for a test engine, for the reason table_pins_path is.
  EndpointMgr endpoints;
  /// Socket-level Services: the bundle's cgroup programs, on the cgroup
  /// fd.yaml names (`sockets.cgroup`), for the node's own sockets
  /// (f/sockets.h). Attached at every load of a bundle that has them.
  SocketMgr sockets;
  /// Link deletions from RTNETLINK: an endpoint whose veth vanished
  /// without a DEL is dropped as soon as the kernel says so
  /// (f/link_watch.h). Opened by EngineInit; closed is not an error,
  /// the periodic rescan below still catches it.
  LinkWatch links;
  /// When the last rescan of every endpoint against the kernel ran.
  std::int64_t last_endpoint_sweep_s = 0;
  /// When the DNS-observed tables' fill was last checked
  /// (CheckDnsFill), CLOCK_MONOTONIC nanoseconds.
  std::uint64_t last_dns_fill_ns = 0;
  /// When the masquerade source addresses were last read again
  /// (`RefreshMasqueradeAddresses`), unix seconds.
  std::int64_t last_masq_refresh_s = 0;
  /// The last error writing the box's own addresses for the Layer 7
  /// park (f/l7_local.h), so that a lasting one is logged once.
  std::string last_l7_local_error;

  /// `on_stop: keep` in fd.yaml: a clean stop leaves the datapath --
  /// every XDP program, every endpoint's tc programs, the record and
  /// `net.ipv4.ip_forward` -- exactly as a SIGKILL would, and the next
  /// start adopts it. For a Kubernetes node, where a stop is a
  /// DaemonSet update and pods must keep their network through it.
  /// Off by default: an appliance's stop is fail-closed.
  bool keep_datapath_on_stop = false;
  /// Written by a keep stop, read and removed by the next start, which
  /// then knows the programs in the packet path are a previous fd's
  /// and does not lower forwarding under them. Empty: none (tests).
  std::string kept_marker_path;
  /// Written by f-agent's preStop hook when f is being uninstalled
  /// (its DaemonSet deleted): a stop that finds it detaches everything
  /// whatever `on_stop` says, so nothing of f stays in the packet path.
  /// Empty: none (tests).
  std::string uninstall_marker_path;

  // Source file-watcher / hot-reload state (ReloadFromSource reads
  // source_path, compiled_dir, fwl_path from here).
  Watcher watcher;

  // The anti-lockout guard on the cold-boot load path. `guard.policy`
  // and `guard.max_attempts` come from fd.yaml; `guard.bundle_dir` is
  // set by EngineInit from the bundle root it was given.
  GuardConfig guard;
  // What the guard decided this start, kept so `fctl status` can say
  // that the box is running a bundle the operator did not ask for. A
  // fallback nobody can see is the same defect as no fallback at all.
  GuardStatus guard_status;

  // Uptime tracking.
  uint64_t start_time_s = 0;

  /// Every policy load attempted since this daemon started, and how it
  /// went (f/observe.h): `fctl status`'s `reloads`, which f-agent
  /// exports as metrics.
  ReloadStats reloads;

  /// The policy compiled again by the installed fwl when the running
  /// bundle was compiled by another (f/recompile.h): looked at once the
  /// datapath is up, and again while it waits. `fctl status` reports it.
  RecompileStatus recompile;
  /// f-update's state, read for an update waiting to be confirmed
  /// (kUpdateStatePath for the daemon). Empty: none (tests).
  std::string update_state_path;

  /// The policy's drop events (f/drop_events.h): the ring's consumer,
  /// rebound to the running bundle's ring every turn of the loop, and
  /// the most recent events, named, for `drops`.
  DropReader drop_reader;
  DropEventLog drop_log;

  /// The policy's flow records (f/flow_events.h), kept the same way for
  /// `flows`.
  FlowReader flow_reader;
  FlowEventLog flow_log;

  /// f-l7 (f/l7_host.h): fd.yaml's `l7:` block, and the handoff socket,
  /// the raw sockets and the drop events of the f-l7 beside this fwd.
  /// Started by EngineInit before the bundle loads, since a bundle with
  /// Layer 7 rules is loaded only where f-l7 can be handed its park.
  L7Settings l7_settings;
  L7Host l7;
  /// When the generic-XDP seal (`fwl_l7_seal`, f/l7_local.h) is drawn
  /// again, and the one it replaced cleared: on the loop's first turn
  /// with the map, then every ten minutes.
  SealRotation seal_rotation;
};

// PID lock. Under /run/f, never /tmp: a root daemon writing a
// predictable name in a world-writable directory follows whatever
// symlink was planted there.
inline constexpr const char* kEnginePidPath =
    "/run/f/fd.pid";

// Which table each pinned fed-table map held at the last load. In /run
// for the same reason as the pid file, and because /run is tmpfs like
// bpffs: the record is lost exactly when the pins are.
inline constexpr const char* kTablePinsPath =
    "/run/f/table-pins.json";

/// Take the single-instance lock: an exclusive flock(2) on `path`,
/// creating the file and its directory if needed. Returns the open fd,
/// which must stay open for the life of the process, or -1. On -1,
/// `*holder` (if given) is the pid recorded by the process that holds
/// it, or -1 when the file could not be opened at all.
///
/// The lock, not the pid in the file, is the truth. The kernel drops it
/// when the holder dies, however it dies, so a SIGKILL or an OOM kill
/// cannot leave a stale claim behind. Checking `kill(pid, 0)` instead
/// fails in a container: the stale pid is 1, which is the new fd
/// itself, and it refuses to start forever.
// The endpoints attached at runtime (f/endpoints.h). In /run with the
// pid file: an endpoint record outliving a reboot would describe
// interfaces that no longer exist.
inline constexpr const char* kEndpointsPath =
    "/run/f/endpoints.json";

// Engine::kept_marker_path and Engine::uninstall_marker_path for the
// daemon. In /run: both describe this boot's packet path.
inline constexpr const char* kDatapathKeptPath = "/run/f/datapath-kept";
inline constexpr const char* kUninstallMarkerPath = "/run/f/uninstalling";

/// Whether the datapath is armed, and the sentence that says so.
struct DatapathArming {
  bool armed = false;
  std::string summary;
};

/// The arming rule, from counts: armed when every kind of hook the
/// bundle declares is in the packet path.
///
/// - A bundle with @xdp programs is armed when the kernel accepted one
///   on at least one interface -- the appliance's rule, unchanged.
/// - An endpoints-only bundle (no @xdp block: a Kubernetes node) is
///   armed when its tc programs are loaded. Its hooks are the pods'
///   veths, attached at runtime, each all-or-nothing, so every endpoint
///   fd attaches is policed from its first packet; a node with no pod
///   yet has nothing unpoliced to forward. Counting the attached
///   endpoints instead would raise and lower `ip_forward` with the
///   first and last pod -- a host-wide toggle in a loop.
/// - Anything else is not armed.
///
/// Endpoints whose hooks are not on right now are `fctl health`'s to
/// report (EndpointStatus), not a reason to stop forwarding for every
/// other pod.
auto JudgeArming(size_t xdp_programs, size_t xdp_interfaces,
                 size_t endpoint_programs, size_t endpoints)
    -> DatapathArming;

/// JudgeArming over the engine's loaded bundle.
auto DatapathArmed(const Engine& e) -> DatapathArming;

/// The periodic and event-driven endpoint upkeep of the main loop:
/// drain the link watch and drop the endpoints whose interface was
/// deleted, and every `sweep_s` (or after a netlink overflow) rescan
/// all of them. Public for the tests.
auto ServiceLinkEvents(Engine& e, const LinkDrain& drain,
                       std::int64_t now_s, std::int64_t sweep_s = 30)
    -> std::vector<std::string>;

/// `zones` (opcode 9): every XDP zone of the running bundle, with its
/// interfaces, where it redirects, its verdict counters (`stats`,
/// f/verdicts.h) and its drop-event rate. Public for the tests.
auto ZonesAnswer(const Engine& e) -> nlohmann::json;

/// The drop events' upkeep of the main loop: follow the running
/// bundle's ring (a reload replaces it), drain it, and name and keep
/// what it held. The count kept. Public for the tests.
auto ServiceDropEvents(Engine& e) -> size_t;

/// `drops` (opcode 29) for `payload`, `{"since": N, "max": M}`.
auto DropEventsAnswer(Engine& e, std::string_view payload)
    -> nlohmann::json;

/// The flow records' upkeep of the main loop, as ServiceDropEvents is
/// the drop events'. The count kept.
auto ServiceFlowEvents(Engine& e) -> size_t;

/// `flows` (opcode 30) for `payload`, `{"since": N, "max": M}`.
auto FlowEventsAnswer(Engine& e, std::string_view payload)
    -> nlohmann::json;

auto AcquirePidLock(const char* path, int* holder) -> int;

/// Record this process's pid in a held lock file. Call again after
/// daemon(3): the lock survives the fork, but the pid changes.
auto StampPidLock(int lock_fd) -> bool;

/// Remove the file and drop the lock. Unlink first, so a successor
/// cannot open the old inode in between and lock a file nobody sees.
auto ReleasePidLock(int lock_fd, const char* path) -> void;

auto ReadPidFile(const char* path) -> int;
auto IsProcessRunning(int pid) -> bool;

/// Initialize the engine: load the staged bundle, attach XDP per zone,
/// bind the ZMQ control socket.
///
/// `bundle_dir` is the parent of the `current` symlink the reload
/// pipeline maintains; `<bundle_dir>/current` must hold a compiled
/// bundle. There is no fallback. A missing, unreadable or non-bundle
/// `current` is an error and the daemon does not start — a box that
/// cannot load the operator's policy must not come up claiming to be a
/// firewall, and the fallback that used to be here came up ALLOWING
/// everything.
auto EngineInit(Engine& e,
                std::string_view sock_addr,
                std::string_view pin_path,
                std::string_view bundle_dir)
    -> std::expected<void, Error<EngineError>>;

/// Run the engine ZMQ control loop (blocks until stop).
auto EngineRun(Engine& e, std::stop_token stop)
    -> std::expected<void, Error<EngineError>>;

/// Answer one control-socket request: `req` is the raw frame the
/// client sent (`[1B Cmd][payload]`), the result is the JSON body to
/// send back.
///
/// Exposed rather than kept private to the control loop because the
/// dispatch table is where several of this project's silent defects
/// have lived — a handler reading a file descriptor its own daemon
/// never opened and reporting the empty result as an answer. A test
/// cannot see that through a socket it has to stand a daemon up for,
/// so the loop calls this and so do the tests.
auto HandleControlRequest(Engine& e, const std::string& req)
    -> std::string;

/// Stop the engine: detach XDP, cleanup ZMQ.
auto EngineStop(Engine& e) -> void;

/// Aggregate state from all components.
auto GetFullState(const Engine& e)
    -> nlohmann::json;

/// Point the NAT manager at the currently loaded bundle's maps.
///
/// Called from both places a bundle becomes live — cold boot and hot
/// reload — because they are the two places `e.zone_bundle` changes and
/// a manager left holding the previous bundle's fds reports plausible
/// numbers about a table nothing is using.
auto AttachNatMgr(Engine& e) -> void;

/// Point RouteMgr at the loaded bundle's routing tally.
///
/// Called from the same two places, and it was NOT — cold boot only.
/// After any hot reload (which is what every `commit` performs)
/// `e.route.stats_fd` still pointed into the object `CloseZoneBundle`
/// had just closed, so `fctl status` reported `0 routed / 0 bridged`
/// for the rest of the process's life and `RouteMgr::Report()` could
/// never fire. Routed-versus-bridged is the entire difference between
/// a working gateway and a silent one and it is invisible in a
/// capture, so this component going blind has no other symptom. Third
/// site of the same defect, after NAT and egress.
auto AttachRouteMgr(Engine& e) -> void;

/// Point NeighMgr at the loaded bundle's unresolved-next-hop queue, and
/// at the interfaces the datapath is on.
///
/// Called from the same two places as the three above, and AFTER
/// `e.ifaces` has been re-derived at each of them, because the
/// interface list is not decoration here — it is the gate that decides
/// which interfaces this daemon may put ARP on. A stale list would let
/// it solicit through a port the current policy has left, and the port
/// this box is administered over is exactly the one that must never be
/// reachable that way.
auto AttachNeighMgr(Engine& e) -> void;

/// Decide `net.ipv4.ip_forward` from what is actually in the packet
/// path, and write it. `when` names the moment for the journal and for
/// `fctl status` ("cold boot", "reload", "shutdown").
///
/// Fail-closed: this box forwards only while it filters. See
/// `RouteMgr`'s header for the invariant and for why the periodic
/// check is asymmetric.
auto SetForwardingFromDatapath(Engine& e, std::string_view when)
    -> void;

/// Rebuild the table store from the loaded bundle.
///
/// Called from the same two places as the managers above and for the
/// same reason: every fd the store holds belongs to the objects of the
/// bundle that was just swapped in, and a store left pointing at the
/// previous bundle's maps would accept writes into a table nothing
/// reads -- reporting success while the datapath enforced the old
/// contents.
auto AttachTables(Engine& e) -> void;

/// Tells fwd's broker which interfaces an endpoints zone's onward leg
/// from the node may leave by (`L7Host::SetOnwardPorts`): those of the
/// endpoints attached to a zone the loaded bundle's manifest names as
/// masquerading. After a load and every change of the endpoints.
auto SyncL7Onward(Engine& e) -> void;

/// Hands f-l7 the bundle just loaded (`L7Host::Offer`), after
/// AttachTables: the tables its ruleset reads are marked, and those no
/// loaded object reads are given a map in memory so they take runtime
/// writes (`AdoptL7Tables`).
auto OfferL7(Engine& e, const std::string& bundle_dir) -> void;

/// After a runtime table write: f-l7 told of the keys it changed in
/// every table f-l7 reads (`L7Host::NoteTables`, as a table delta,
/// merged with others within an interval, f/l7_tables.h), so its next
/// decisions read what the datapath reads.
auto TellL7OfTables(Engine& e) -> void;

/// Point EgressMgr at the loaded bundle's egress tracker.
///
/// Called from the same two places for the same reason: a manager left
/// holding the previous bundle's `fwl_egress_stats` fd reports numbers
/// that look right about a hook that is no longer there.
auto AttachEgressMgr(Engine& e, std::string_view bundle_dir) -> void;

/// Move every recorded endpoint onto the loaded bundle's programs
/// (f/endpoints.h RebindEndpoints): after a reload, and at a cold boot
/// to adopt what a previous fd left attached.
auto AttachEndpoints(Engine& e, std::string_view when) -> void;

}  // namespace f

#endif  // INCLUDE_F_ENGINE_H_
