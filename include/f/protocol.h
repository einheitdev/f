/// @file protocol.h
/// @brief Control socket command opcodes.

#ifndef INCLUDE_F_PROTOCOL_H_
#define INCLUDE_F_PROTOCOL_H_

#include <cstdint>

namespace f {

// ============================================================================
// Commands
// ============================================================================

/// The one-byte opcode a control request opens with. A request is
/// `[1B Cmd][payload]` over the ZMQ REP socket; the reply is JSON.
///
/// The gaps are deliberate and the numbers do not move. 1, 2, 6, 7 and
/// 8 were kApplyConfig, kGetCounters, kGetFirewall, kGetRules and
/// kClearCounters — the control surface of the v0.1 single-program
/// datapath, removed with it. Renumbering the survivors would make an
/// older `einheit-f` on an upgraded box send 7 and be answered as if it
/// had asked something else. Retired, they fall through to `default:`
/// and are told `unknown command`, which is the answer.
enum class Cmd : uint8_t {
  kGetStatus = 3,
  kReloadProg = 4,
  kStop = 5,
  // v0.4 multi-zone bundle introspection.
  kGetZones = 9,
  kGetNat = 10,
  kGetConntrack = 11,
  /// The loaded policy's own named counters: every `count <name>` in
  /// every zone, read out of that zone's `fwl_counters_<zone>` map and
  /// presented under the name the policy gave it.
  ///
  /// A NEW number rather than a reuse of 2 (`kGetCounters`), which
  /// asked the v0.1 datapath about a different map with a different
  /// key. An old `einheit-f` sending 2 to this daemon must hear
  /// `unknown command` and not be answered with counters keyed a way
  /// it does not expect.
  kGetFwlCounters = 12,
  /// The loaded policy's RULES: every zone's rules in policy order,
  /// with the action and the match the compiler wrote into the bundle
  /// manifest, captured at load beside the object they were compiled
  /// into — plus the identity of the policy text the bundle came from,
  /// so a consumer can tell a live policy from an edited file.
  ///
  /// A NEW number again, for the reason 12 was: 7 was `kGetRules`, and
  /// it paired counters with rules by iteration order while the
  /// datapath keyed them by match tier, so every number it showed was
  /// wrong and next to the wrong rule. An old `einheit-f` sending 7
  /// must hear `unknown command`, not a reply in a shape it will
  /// misread.
  kGetFwlRules = 13,
  /// Change the running log level, and persist it.
  ///
  /// The payload is the level name. Persistence is the point rather
  /// than a convenience: the reason to raise the level is usually
  /// that something killed the box, and a level that reverted on
  /// reboot would be off again exactly when the next occurrence
  /// happened.
  ///
  /// The DAEMON writes the config file, not the CLI. One writer means
  /// no race on a root-owned file, it works when the operator is not
  /// root, and the process that persists it is the one that already
  /// had it open -- so "changed but not persisted" is a state it can
  /// report rather than a thing it cannot know.
  kSetLogLevel = 14,

  /// Turn source-file autoreload on or off, and set its poll
  /// interval. Payload is "on", "off", or "interval:<seconds>".
  ///
  /// The daemon owns this for the same reason it owns the log
  /// level, plus one more: the watcher is a live thread. Rewriting
  /// the config file from outside would change what a restart does
  /// without changing what the running box does, and the gap
  /// between those two is exactly the kind of thing an operator
  /// discovers at the worst moment.
  kSetAutoreload = 15,

  /// Change one conntrack idle timeout or the GC sweep interval.
  /// Payload is "<kind>:<seconds>" (a `ConnKindName`:
  /// `tcp_established`, `udp_stream` ...), "gc_interval:<seconds>",
  /// or "timeout:<seconds>", which until 0.18 was the one timeout
  /// there was and still sets every kind but `tcp_closed`.
  ///
  /// Runtime, because the case that needs it is a table filling up
  /// on a running box: `egress:` already tells the operator to lower
  /// the timeout, and until now that advice named nothing he could
  /// reach.
  kSetConntrack = 16,

  /// Reload the policy and arm a revert timer. Payload is the
  /// window in minutes, or (control protocol 2) a JSON object that
  /// also says who is applying and may carry the source text for fd
  /// to write: `ParseConfirmRequest` in f/policy_confirm.h.
  ///
  /// The counterpart of `apply system confirmed`, and it exists for
  /// the sharper case: a policy that loads cleanly and drops the
  /// operator's own traffic looks, from inside the box, exactly like
  /// one that worked.
  kReloadProgConfirmed = 17,

  /// Confirm the pending policy and disarm the timer.
  kConfirmProg = 18,

  // Runtime tables (TABLES.md, f/tables.h). The payload of each is
  // JSON, `{"table": "<name>", "entries": [...], "force": false}`, and
  // the reply is JSON with `error` on a refusal. `fd` is the one
  // writer: the pins stay root-only, every write is written through to
  // the table's `source` before the map, and every write and every
  // refusal is an audit line in the journal.

  /// Insert entries into a writable table, all or none. Refused at
  /// capacity, never evicting.
  kTableAdd = 19,
  /// Remove entries from a writable table, all or none.
  kTableDel = 20,
  /// Make a writable table hold exactly the given entries, by diff --
  /// adds before deletes, so it is never briefly empty. Refused below
  /// the suspicious-update floor unless `force`.
  kTableReplace = 21,
  /// Every table the running bundle declares, with its occupancy and
  /// where its contents came from; with a `table` in the payload, that
  /// one table and its entries. An empty payload lists them all.
  kTableList = 22,
  /// Re-read one fed table's `source` now and diff the map to it,
  /// without reloading the policy.
  kTableReload = 23,
  /// Many adds, dels and replaces, over one table or several, in one
  /// request: `{"ops": [{"op": "add", "table": ..., "entries": [...]},
  /// ...]}`. All or nothing; each table's file is written once, and the
  /// maps change table by table in the order the ops first name them.
  /// What an agent sends per burst of pod events.
  kTableBatch = 24,

  // Endpoints attached at runtime (RELEASE_GAP_MAP.md IV-A4,
  // f/endpoints.h). JSON payloads, JSON replies with `error` on a
  // refusal. No compile and no reload: the bundle's one program per
  // hook is put on, or taken off, one more interface.

  /// Attach an endpoint, or relabel one already attached:
  /// `{"ifname": "<veth>", "ident": <u32 != 0>, "zone": "<endpoints>"}`,
  /// `zone` optional when the policy declares one endpoints zone. The
  /// identity is in the endpoint map before the programs go on.
  kEndpointAttach = 25,
  /// Take the programs off an endpoint and delete its identity:
  /// `{"ifname": "<veth>"}`. Not an error when it is not attached.
  kEndpointDetach = 26,
  /// Every attached endpoint, each hook asked of the kernel. Empty
  /// payload.
  kEndpointList = 27,

  /// Load a bundle that is already compiled: `{"version": "<dir>"}`,
  /// a directory directly under the compiled directory. Staged, applied
  /// and made `current` exactly as a reload's own bundle is, and old
  /// bundles pruned after. No compile: the compiler runs elsewhere --
  /// the CNI agent, in a container that has clang where `fd`'s does
  /// not (RELEASE_GAP_MAP I-B3) -- and `fd` only loads what it wrote.
  /// Refused while a confirmed reload is waiting, whose way back must
  /// not move under it.
  kLoadBundle = 28,

  /// The policy's recent drop events (f/drop_events.h): `{"since": N,
  /// "max": M}`, both optional. The events numbered after `since`,
  /// oldest first, each named -- zone, hook, rule, endpoint -- and the
  /// next number to ask from; whether the running bundle records drops
  /// at all, and its tally of records written, suppressed by the rate
  /// and lost to a full ring. What f-agent's `drops` reads.
  kGetDropEvents = 29,

  /// The policy's recent flow records (f/flow_events.h): `{"since": N,
  /// "max": M}`, both optional. The flows numbered after `since`, oldest
  /// first, each named -- zone, hook, admitting rule, endpoint, Service
  /// -- and the next number to ask from; whether the running bundle
  /// records flows at all, and its tally of flows recorded, suppressed
  /// by the rate, lost to a full ring and left out by the sample. What
  /// f-agent's `flows` reads.
  kGetFlowEvents = 30,

  /// Delete entries a learned table's own rules remembered (`remember
  /// ... in <table>`): `{"table": "<name>", "entries": [...]}`, as the
  /// other table verbs. The map only; a learned table has no file, and
  /// the next `remember` writes an entry again. Listing them is
  /// `kTableList` with the table's name. What `f-agent bans --delete`
  /// sends to lift a FirewallPolicy's ban before its ttl.
  kTableForget = 31,

  // The confirm window of a policy change (f/policy_confirm.h). 17 and
  // 18 open and close it; these two are what a client used to have to
  // put together from other commands, and each got slightly wrong.

  /// Put the previous policy back now: the bundle the window would
  /// have gone back to, and the source files as they were when it
  /// opened. Payload empty, or `{"who": "<caller>"}`. An error when no
  /// window is open.
  kRevertProg = 32,
  /// Start the open window again: a number of minutes from now, or
  /// `{"minutes": N, "who": "<caller>"}`. Compiles nothing and loads
  /// nothing; the policy and the way back stay what they were.
  kExtendConfirm = 33,

  /// The box's change rules (f/sysconfig/change_rules.h). An empty
  /// payload reads them; `{"key": "<rule>", "value": "<word>", "who":
  /// "<caller>"}` sets one, writes the file and answers with the rules
  /// as they now are. The reply is `ChangeRulesJson`'s shape, or
  /// `{"error": ...}` when the value is not one the rule takes or the
  /// file could not be written. Like `kSetAutoreload` it is in force
  /// at once and is not a change that waits for a confirmation.
  kChangeRules = 34,

  /// Forget tracked flows now: `{"all": true}` for every entry of
  /// both families, or one flow by its 5-tuple, in either direction,
  /// `{"proto": "tcp", "src": "10.0.0.2", "src_port": 40000, "dst":
  /// "203.0.113.10", "dst_port": 22}` (ports 0 or absent for a
  /// protocol without them). Answers `{"deleted": N}`. The next
  /// packet of a forgotten flow is judged as one of a flow nobody
  /// tracked: a TCP segment without SYN reads `invalid`. A NAT
  /// mapping behind a forgotten flow is freed by the NAT collector
  /// as for any ended flow.
  kConntrackDelete = 35,

  /// Layer 7 (f/l7_status.h): an empty payload is f-l7's status, the
  /// state of the handoff, the heartbeat's age, what each zone holds,
  /// f-l7's counters with decisions a second, and the datapath's own;
  /// `GetStatus` carries the same under `l7`. `{"flows": true, "name":
  /// "<pattern>", "max": N}` lists the flows conntrack holds an L7
  /// state for, with the name f-l7 decided each by where it is kept
  /// (every denied flow's; an allowed one's in a zone with `l7_names =
  /// all`), only those whose name matches the pattern when one is
  /// given (`*.example.com`, or a part of a name).
  kGetL7 = 36,
  /// Turn f-l7's handoff on or off: `{"enabled": true|false, "who":
  /// "<caller>"}`. In force at once and written to fd.yaml (`l7:
  /// enabled:`), as `kSetConntrack` is. Turning it off is refused while
  /// the running policy holds flows for f-l7: a held flow would wait for
  /// nobody. Answers `{"ok": true, "enabled": ..., "persisted": ...}`
  /// with the status as `kGetL7` gives it.
  kSetL7 = 37,
  /// Gateway API TLS passthrough (f/l7_gateway_host.h): `{"gateway": <the
  /// document, f/l7/gateway.h>, "digest": "<the sender's digest of
  /// it>"}`, the routes of every Gateway listener this node serves,
  /// replacing the ones before whole. Answers `{"ok": true}` with the
  /// gateway's status, or `{"error": ...}` where the document does not
  /// read or f-l7's handoff is off, with nothing changed. Not
  /// persisted: f-agent sends it again when `GetStatus`'s
  /// `l7.handoff.gateway.digest` is not its own. What f-agent's
  /// Gateway controller sends.
  kSetGateway = 38,
};

/// What this daemon's control socket understands, as one number in
/// `GetStatus` (`control_protocol`), so a client can tell an fd that
/// is too old for what it is about to ask from one that refused it.
///
/// Opcodes are never renumbered and never reused, and a payload form
/// an older client sends keeps its meaning; this number only ever
/// says what was ADDED:
///
///  - absent: everything up to `kTableForget`. `kReloadProgConfirmed`
///    takes a number of minutes.
///  - 2 (0.17): `kRevertProg`, `kExtendConfirm`; `kReloadProgConfirmed`
///    also takes a JSON object naming who applied, and may carry the
///    source text; `GetStatus` names the pending change's author.
///  - 3 (0.18): `kChangeRules`; `kReloadProg` and
///    `kReloadProgConfirmed` take `comment` and `evidence` and are
///    held to the change rules; `kReloadProg` with `{"restore": true}`
///    is a client putting back what ran before, and is not.
///
///  - 4 (0.19): the policy source may be a policy directory
///    (`main.fw` and the files it imports, f/policy/files.h). The files
///    `kReloadProgConfirmed` writes may be its files, and nothing else
///    in it (`IsPolicySourcePath` in f/policy_confirm.h); it and
///    `kReloadProg` take `source`, the policy source from then on (a
///    file split into the directory, or joined back), which a revert
///    and the deadline switch back; `GetStatus` says `policy_form`.
///
/// 0.18 also added `kSetGateway`, which an older fd answers `unknown
/// command`.
///
/// 0.18 also added `kGetL7` and `kSetL7`, and `l7` in `GetStatus`,
/// which an older fd answers `unknown command` and leaves out.
///
/// 0.18 also added `kConntrackDelete`, a kind of flow as
/// `kSetConntrack`'s field, and `kind`, `idle_s` and `timeout_s` in a
/// conntrack listing's entries, which needed no new number: nothing
/// has to ask first. An older fd answers the opcode `unknown command`
/// and the field by naming the two it knows, and a reader of an older
/// listing finds the fields absent.
inline constexpr int kControlProtocol = 4;

}  // namespace f

#endif  // INCLUDE_F_PROTOCOL_H_
