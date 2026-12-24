/// @file bpf_loader.h
/// @brief BPF program loading, attaching, and map management.

#ifndef INCLUDE_F_BPF_LOADER_H_
#define INCLUDE_F_BPF_LOADER_H_

#include <array>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/bpf_error.h"
#include "f/counters.h"
#include "f/error.h"
#include "f/l7_companion.h"
#include "f/l7_local.h"
#include "f/rules.h"
#include "f/tc_egress.h"
#include "f/xdp_modes.h"

// libbpf handle; opaque here so the header stays libbpf-free.
struct bpf_object;

namespace f {

// There was a second datapath here: `LoadProgram`, `BpfHandles` and a
// search list ending in `/usr/lib/f/fw.bpf.o`, loading the v0.1
// single-program `bpf/fw.bpf.c` when no multi-zone bundle was staged.
// It is gone, and the whole point of removing it rather than repairing
// it is what it did when it ran. Measured on deb-03 against master
// `dc0b0fc`: with `current` moved aside, `fd` loaded
// `/usr/lib/f/fw.bpf.o`, attached it to a real NIC in native mode,
// reported READY to systemd, and passed every packet — because
// `LoadProgram` seeded the config map with `default_action = kAllow`
// so that the daemon "would not lock itself out before rules are
// configured". A firewall whose fallback is ALLOW is worse than a
// firewall that will not start: `systemctl status` said active,
// `show zones` said attached, and nothing anywhere said the policy on
// that box was not the operator's.
//
// A bundle that cannot be loaded is now a daemon that refuses to run.
// That is the same rule the zero-interface fix established one level
// down (BUGLOG #43): there is no configuration in which "up, and not
// enforcing the configured policy" is the correct outcome.

/// Detach the XDP program from an interface, in whichever mode it runs:
/// a detach without the mode flag reaches only the driver-mode slot on
/// a NIC with native XDP, and would leave a generic program in place.
auto DetachXdp(int ifindex)
    -> std::expected<void, Error<BpfError>>;

/// Atomically replace the XDP program on `ifindex`: swap `old_prog_fd`
/// for `new_prog_fd` in a single kernel op (XDP_FLAGS_REPLACE), failing
/// if the attached program is not `old_prog_fd`. Pass `old_prog_fd < 0`
/// to attach without the replace constraint. `mode` is
/// XDP_FLAGS_DRV_MODE or XDP_FLAGS_SKB_MODE, or 0 for the kernel's
/// default (driver mode where the NIC has it); a replace across modes
/// fails, as the kernel never holds a native and a generic program on
/// one port. The zero-drop hot-reload primitive.
auto ReplaceXdp(int ifindex, int new_prog_fd, int old_prog_fd,
                uint32_t mode = 0)
    -> std::expected<void, Error<BpfError>>;

/// The XDP_FLAGS_*_MODE flag of the program on `ifindex` now, or 0 when
/// there is none or the kernel cannot be asked.
auto CurrentXdpModeFlag(int ifindex) -> uint32_t;

/// What the kernel says about one port's XDP abilities: name, driver
/// and, when `features_known`, its `NETDEV_XDP_ACT_*` features.
/// `native` is left false; the caller knows which mode it wants.
auto QueryXdpPortCaps(int ifindex, bool features_known) -> XdpPortCaps;

/// ETHTOOL_GDRVINFO's driver name for `ifindex`, or "".
auto EthtoolDriverName(int ifindex) -> std::string;

/// Whether a kernel program name is one fwl emits (`fwl_prog`,
/// `fwl_stage_N`). An XDP attachment outlives the process that made
/// it, so after a restart the program on an interface is usually our
/// own previous one, and replacing it is the restart working. Anything
/// else belongs to someone else — on a Kubernetes node, typically the
/// CNI — and a cold attach must refuse rather than evict it.
auto IsFwlXdpProgramName(std::string_view name) -> bool;

/// The manifest's endpoint program entries (`endpoints.programs`), or an
/// empty array for a bundle with none. Each is `{zone, hook, source,
/// object, program, rules}`.
auto EndpointProgramEntries(const nlohmann::json& manifest)
    -> nlohmann::json;

/// The manifest's XDP NodePort entries (`endpoints.accelerate`), or an
/// empty array for a bundle with none. Each is `{zone, active, reason,
/// source, object, program, mode, stats}`.
auto AccelEntries(const nlohmann::json& manifest) -> nlohmann::json;

/// The XDP program currently attached to `ifindex`, if any.
struct IncumbentXdp {
  uint32_t id = 0;
  std::string name;
  /// The program is the one fd pinned when it attached it (below): an
  /// fd that died left it, and the next one may replace it.
  bool pinned_by_fd = false;
};
auto QueryIncumbentXdp(int ifindex) -> IncumbentXdp;

/// The same, and when the program cannot be opened by its id — which
/// needs CAP_SYS_ADMIN, and fd.service does not grant it — recognised
/// by the pin fd made when it attached it (`RecordAttachedXdp`). Found
/// on a KVM guest: an fd killed with SIGKILL left its programs on the
/// ports, and the fd systemd started next read the incumbent's name as
/// '?', refused it as somebody else's and never came back.
auto QueryIncumbentXdp(int ifindex, std::string_view pin_root)
    -> IncumbentXdp;

/// Where fd pins the program it attached to a port:
/// `<pin_root>/attached/xdp-<ifindex>`. A directory of its own, which
/// the pinned-map reconcile walks past.
auto AttachedXdpPin(std::string_view pin_root, int ifindex) -> std::string;

/// Pin `prog_fd` as what fd attached to `ifindex`, replacing the pin of
/// what was there before (so a replaced program is not kept alive by
/// it). Best effort: a pin that cannot be made is logged, and costs
/// only the adoption after a crash.
auto RecordAttachedXdp(std::string_view pin_root, int ifindex, int prog_fd)
    -> void;

/// Remove the pin of `ifindex`, after fd detached it.
auto ForgetAttachedXdp(std::string_view pin_root, int ifindex) -> void;

// --- v0.4 § 6.2 multi-zone bundle loading ---------------------------

/// The shape of a table's key: its declared `kind`, less the family,
/// which `TableSpec::v6` carries (TABLES.md).
enum class TableKeyShape : uint8_t {
  /// `cidr4`/`cidr6`: an LPM trie, {__u32 prefixlen; address}.
  kPrefix,
  /// `ipv4`/`ipv6`: a hash on one address, network order.
  kAddress,
  /// `ident`: a hash on a u32 identity, host order. A selector.
  kIdent,
  /// `port`: a hash on a u16 port, host order.
  kPort,
  /// `service`: a Service frontend, {__be32 vip; __be16 port; __u8
  /// proto; __u8 pad}, valued with a service number (f/services.h).
  /// `service6` (v6): the same with a 16-byte address.
  kService,
  /// `backend`: {__u32 number; __be32 ip; __be16 port; __u16 pad}, a
  /// set: the backends of every service number. `backend6` (v6): the
  /// same with a 16-byte address.
  kBackend,
  /// `origin`: a frontend's sources by service number, an LPM trie
  /// {__u32 prefixlen (32 + the prefix's); __u32 number; __be32 addr},
  /// valued with the service number those sources reach. `origin6`
  /// (v6): the same with a 16-byte address.
  kOrigin,
  /// `affinity`: ClientIP affinity timeouts, a hash on a u32 service
  /// number (host order) valued with the frontend's timeout in seconds
  /// (docs/FWL_V04_SPEC.md § Services, "Affinity timeouts").
  kAffinity,
  /// `policy`: NetworkPolicy admission, a set in an LPM trie keyed
  /// {__u32 prefixlen; __u32 local; __u32 peer; __u8 proto; __be16
  /// port; __u8 pad} (16 bytes). The identities are host order and
  /// peer 0xFFFFFFFF is any peer; prefixlen 64 is any protocol, 72 one
  /// protocol and any port, 72 + p a port block of p prefix bits. One
  /// kind for both families: the key holds identities, not addresses.
  kPolicy,
  /// `fqdn`: DNS names and wildcards, each valued with a name class
  /// (a u32 identity, never 0), an LPM trie keyed {__u32 prefixlen;
  /// __u8 name[256]} with the name written backwards: `www.example.com`
  /// is `moc.elpmaxe.www` and a NUL, `*.example.com` is `moc.elpmaxe.`,
  /// `*` is nothing (docs/FWL_V04_SPEC.md § DNS-observed tables).
  kFqdn,
  /// `dns`: learned by `observe dns_responses`, never fed: an LRU hash
  /// keyed {__u32 ifindex; __u32 family; __u8 addr[16]} (an endpoints
  /// zone's, `fwl_dnl_`) or {__u32 cfamily; __u8 client[16]; __u32
  /// family; __u8 addr[16]} (an @xdp block's, keyed by the client's
  /// address, `fwl_dnc_`; TableSpec::dns_client) valued {__u64 expires
  /// (ktime ns); __u32 name class; __u32 pad}.
  kDns,
  /// `cgroup`: cgroup v2 ids, a hash on a u64 (host order), a set,
  /// read by `pkt.cgroup in` (docs/FWL_V04_SPEC.md § pkt.cgroup).
  kCgroup,
};

/// The kernel key bytes of one table entry. Order is the map's own.
using TableKey = std::vector<uint8_t>;

/// One table entry: its key, and for a table declared `value = ident`
/// the identity it maps to. For a set `value` is meaningless and is 0.
struct TableRow {
  TableKey key;
  uint32_t value = 0;
};

/// One `table` declaration, as the manifest carries it (TABLES.md).
///
/// The bundle ships the DECLARATION and not the data: tables are
/// disk-authoritative, `source` is a path on this appliance, and the
/// compiler never opens it. Everything needed to go and read that file
/// -- and to refuse if what is in it does not fit -- is here.
struct TableSpec {
  /// The full name the policy uses. Never shortened; this is what an
  /// operator types and what every message says.
  std::string name;
  /// The small allocated id its kernel map is named for. Exists only
  /// because BPF_OBJ_NAME_LEN is 16.
  uint32_t id = 0;
  /// `fwl_tbl_<id>`. Taken from the manifest, never re-derived here:
  /// a second implementation of the naming rule in another language
  /// is how the same defect got in three times.
  std::string map_name;
  /// kind = cidr6 or ipv6 rather than cidr4 or ipv4, so keys are 16
  /// address bytes. Meaningless for the ident and port shapes.
  bool v6 = false;
  /// What the key is: a prefix (the default, and every table before
  /// exact-match keys existed), an address, an identity or a port.
  TableKeyShape shape = TableKeyShape::kPrefix;
  /// `value = ident`: every entry maps its key to a u32 identity, the
  /// map's value is that u32, and the file's lines are `<key> <id>`.
  /// The datapath reads it with `ident(field, table)`; a miss reads as
  /// identity 0, so no entry may map to 0.
  bool valued = false;
  /// `value = ipv4` (with `valued`): the value is an IPv4 address -- a
  /// tunnel endpoint, the node map of an endpoints zone's `tunnel`, or
  /// with an IPv6 key (`v6`) of its `tunnel6`
  /// (docs/FWL_V04_SPEC.md § Encapsulation) -- held as the same host-
  /// order u32 an identity is, written and printed dotted. 0.0.0.0 is
  /// refused as identity 0 is: it is what a miss reads.
  bool addr_value = false;
  /// The capacity the map was created with. A feed longer than this
  /// is refused, never truncated.
  uint32_t max_entries = 0;
  /// Path on THIS box to the file of prefixes.
  std::string source;
  /// Whether any rule matches against it. A declared-but-unmatched
  /// table has no map in any object, so there is nothing to fill.
  bool referenced = true;
  /// Written by the datapath (`remember ... in <table>`) rather than
  /// loaded from a file. There is no feed to reconcile against, so
  /// every rule that makes a fed table safe to adopt across a reload
  /// stops applying: see MapLifetime.LEARNED in the emitter.
  bool learned = false;
  /// A `dns` table an @xdp block observes into: keyed by the client's
  /// address as well as the answer's (manifest `"key": "client"`),
  /// rather than by the endpoint's interface.
  bool dns_client = false;
  /// Seconds an entry stays live, enforced on READ by the datapath
  /// against a stored insertion timestamp. Zero for a fed table.
  uint32_t ttl_s = 0;
  /// `writable = true`: `fd` may change the contents at runtime through
  /// its control socket, writing every change through to `source`
  /// first (f/tables.h). A writable table's file is the daemon's, so it
  /// may be empty or not exist yet -- an empty selector or an empty ban
  /// list is a state, not a broken feeder. A table that is not writable
  /// keeps every refusal ReadTableFeed has.
  bool writable = false;
  /// A frontend table (kService): the backend table its numbers index,
  /// the size of each service's selection table, and the map fd
  /// derives that table into (f/services.h). Empty / 0 otherwise.
  std::string backends;
  uint32_t slots = 0;
  std::string lb_map;
};

/// One loaded zone program within a multi-zone bundle.
struct ZoneProgramHandle {
  std::string zone;            ///< zone name (the @xdp argument)
  int prog_fd = -1;            ///< the XDP program fd (fwl_prog)
  std::vector<int> ifindexes;  ///< interfaces it was attached to
  std::vector<std::string> interfaces;  ///< zone interface names
  std::vector<std::string> redirects_to;  ///< redirect destinations
  bool masquerades = false;    ///< true if this zone masquerades
  /// This zone's private `fwl_counters_<zone>` per-CPU array, or -1
  /// when the policy declares no `count` statement (the emitter then
  /// declares no map at all).
  int counters_fd = -1;
  /// This zone's verdict counters (`fwl_verdicts_<zone>`, f/verdicts.h),
  /// or -1 when the zone does not say `stats = on`.
  int verdicts_fd = -1;
  /// The zone's `drop_events` rate from the manifest, records a second;
  /// 0 when it records none (and for a bundle compiled before an XDP
  /// zone could).
  uint32_t drop_events = 0;
  /// This zone's masquerade source slot (`fwl_nat_cfg_<zone>`), or -1
  /// when the object carries no NAT machinery at all.
  ///
  /// PER ZONE, because the address it holds is: `masquerade` means
  /// "translate to the address of the zone this one redirects to", and
  /// nothing makes two masquerading zones redirect to the same place —
  /// `deploy/firstboot` writes `masquerade` + `redirect to <uplink>`
  /// for every non-uplink zone, and a box with two uplinks names two.
  /// While the map was pinned under the bundle-global name
  /// `fwl_nat_cfg` it was ONE kernel map with one slot 0 and this loop
  /// wrote it once per masquerading zone, so the last zone loaded
  /// decided what every masquerading program in the bundle translated
  /// to.
  ///
  /// On a bundle compiled before the split this points at that one
  /// shared map, for every zone, and `ZoneBundleHandles::legacy_nat_cfg`
  /// says so — see the comment on that field.
  int nat_cfg_fd = -1;
  /// The masquerade source address this loader wrote into that slot,
  /// or 0 when it wrote none (this zone does not masquerade, or no
  /// redirect-destination interface carried an IPv4 address).
  uint32_t masq_addr = 0;
  /// The interfaces whose first IPv4 address is this zone's
  /// masquerade source, in the order they are asked: the ports of
  /// each zone it redirects to. Empty when the zone does not
  /// masquerade. Kept past the load so the address can be read again
  /// (`RefreshMasqueradeAddresses`): an uplink that is a DHCP client
  /// has no address yet when the box boots and another one when its
  /// lease changes.
  std::vector<std::string> masq_interfaces;
  /// The name->slot table for that map, read from the same bundle
  /// directory, in the same call, as the object it describes.
  ///
  /// Captured at LOAD time on purpose. Re-reading the bundle directory
  /// later to name the slots of a map loaded earlier is a second
  /// derivation of one pairing, and a reload between the two answers
  /// it differently — the counter names would then belong to a policy
  /// that is no longer in the packet path while the values belong to
  /// one that is. The table and the descriptor come from one load or
  /// neither does.
  CounterTable counters;
  /// This zone's rules as the compiler wrote them into the manifest,
  /// captured in the SAME call, from the SAME parsed manifest, that
  /// opened the object above.
  ///
  /// Same rule as the counter table and for the same reason. A
  /// consumer that re-read the bundle directory to list the rules
  /// would be describing whatever policy is on disk now beside a
  /// program loaded from an earlier one — and the two look identical
  /// on the screen. `RuleAvailability::kNotEmitted` is what a bundle
  /// compiled before this metadata existed produces, so an old bundle
  /// reads as "cannot say" and never as "no rules".
  ZoneRules rules;
};

/// The two clsact hooks of an endpoint's interface (IV-A4). On a pod's
/// host-side veth, ingress is what the pod sends and egress what is
/// delivered to it.
enum class TcHook : uint8_t { kIngress, kEgress };

/// `tc_ingress` / `tc_egress`, the words the policy and the manifest use.
auto TcHookName(TcHook hook) -> std::string_view;

/// One loaded endpoint program: the shared tc program a bundle's
/// `@tc_ingress(<zone>)` or `@tc_egress(<zone>)` block compiled to.
/// Loaded with the bundle, attached to nothing until `fd` is told to
/// (f/endpoints.h), and then to as many interfaces as it is told to.
struct EndpointProgram {
  std::string zone;
  TcHook hook = TcHook::kIngress;
  /// The entry program -- `fwl_tc_ingress`, or `fwl_stage_0` of a split
  /// one with its prog array already wired.
  int prog_fd = -1;
  /// Its kernel id, so "is OUR program on this hook" is asked about this
  /// program and not about whatever occupies the hook.
  uint32_t prog_id = 0;
  std::string name;
  /// This program's own `fwl_counters_<zone>_<hook>` map, or -1.
  int counters_fd = -1;
  /// This program's verdict counters (`fwl_verdicts_<zone>_<hook>`,
  /// f/verdicts.h), or -1 when its zone does not say `stats = on`.
  int verdicts_fd = -1;
  CounterTable counters;
  ZoneRules rules;
};

/// XDP NodePort acceleration (FWL_V04_SPEC.md § XDP NodePort): one
/// loaded XDP object of an endpoints zone with `accelerate = xdp`, built
/// from the zone's @tc_ingress block onto its pinned maps. Attached by
/// `fd` in driver mode to the zone's endpoints, beside their tc programs
/// (f/endpoints.h), and nowhere a driver refuses it.
struct AccelProgram {
  std::string zone;
  int prog_fd = -1;
  uint32_t prog_id = 0;
  std::string name;
  /// The shared tally (`fwl_xdp_stats`, `kXdpStatNames`), or -1.
  int stats_fd = -1;
};

/// The kernel name of every XDP NodePort object's entry program.
inline constexpr const char* kAccelProgramName = "fwl_xdp_accel";

/// The cgroup hooks of socket-level Services (f/sockets.h), in the order
/// `fd` attaches them.
enum class SockHook : uint8_t {
  kConnect4,
  kSendmsg4,
  kRecvmsg4,
  kGetpeername4,
  /// IPv6 Services (`services6`): the same four for IPv6 sockets.
  kConnect6,
  kSendmsg6,
  kRecvmsg6,
  kGetpeername6,
};

/// `connect4`, `sendmsg4`, `recvmsg4`, `getpeername4`, and the IPv6
/// `connect6` ... `getpeername6`: the manifest's words for them.
auto SockHookName(SockHook hook) -> std::string_view;

/// Whether `hook` is one of the IPv6 four, which a bundle has only when
/// its sockets zone names `services6`.
auto IsSockHook6(SockHook hook) -> bool;

/// One loaded program of the bundle's socket object (`fwl_sock.bpf.o`):
/// loaded with the bundle, attached by `fd` to a cgroup (f/sockets.h).
struct SockProgram {
  SockHook hook = SockHook::kConnect4;
  int prog_fd = -1;
  uint32_t prog_id = 0;
  std::string name;
};

/// Result of loading a multi-zone bundle: one entry per @xdp block.
struct ZoneBundleHandles {
  std::vector<ZoneProgramHandle> programs;
  /// The bpffs root the bundle was loaded under: where the pins of what
  /// it attached are (`AttachedXdpPin`).
  std::string pin_root;
  /// The shared, bpffs-pinned conntrack map fd (cross-zone state), or
  /// -1 when no zone program uses conntrack.
  int conntrack_fd = -1;
  /// The shared `conntrack6` map fd (IPv6 flows), or -1 when no zone
  /// program both reads conntrack state and parses IPv6.
  int conntrack6_fd = -1;
  /// The shared, bpffs-pinned NAT reply-mapping map fd (`fwl_nat`), or
  /// -1 when no zone program uses NAT. Read to report active
  /// translations (`show nat`).
  int nat_fd = -1;
  /// The shared `fwl_nat6` map fd (the tc NAT's IPv6 reply mappings),
  /// or -1 when no endpoints zone translates IPv6.
  int nat6_fd = -1;
  /// The shared `fwl_nat_stats` per-CPU tally fd, or -1. Counts what
  /// the datapath did with the table: mappings claimed, source ports
  /// reallocated around a collision, and allocations REFUSED (a
  /// refusal means the packet was dropped). Read by NatMgr for
  /// `fctl status` and for the log line that fires when refusals move.
  int nat_stats_fd = -1;
  /// The shared `fwl_route_stats` per-CPU tally fd, or -1 when no zone
  /// program can redirect. Says whether a forwarded frame was ROUTED
  /// (next hop resolved through the zone the policy named, MACs
  /// rewritten, TTL decremented) or BRIDGED (forwarded with the header
  /// it arrived with). A masquerading gateway whose forwards are all
  /// bridged is a black hole, and nothing on the wire says so.
  int route_stats_fd = -1;
  /// The shared `fwl_neigh_wanted` hash fd, or -1 when no zone program
  /// can redirect (or when the bundle predates the map). The next hops
  /// the datapath could not address a forward to, so that `fd` can ask
  /// the kernel to resolve them: on a masquerading box the stack never
  /// will by itself, because the frame XDP hands it carries one of this
  /// box's own addresses as its source and is discarded as a martian
  /// before anything asks for a neighbour. -1 means this box heals only
  /// when something it originates happens to go the same way, which is
  /// the pre-fix behaviour and is reported rather than assumed away.
  int neigh_wanted_fd = -1;
  /// True when this bundle was compiled before the masquerade source
  /// became per zone, so every object resolves ONE bundle-global
  /// `fwl_nat_cfg` and every `ZoneProgramHandle::nat_cfg_fd` names the
  /// same kernel map.
  ///
  /// The loader still seeds it — an `fd` upgrade must not turn
  /// masquerade into a silent no-op on a bundle staged by an older
  /// `fwl`, which is the same rule `ManifestStatesMasquerade` follows
  /// — but on such a bundle two masquerading zones with different
  /// redirect destinations cannot both be right, so the loader says
  /// which one it overwrote instead of leaving that to be discovered
  /// on the wire. Recompiling the policy is the fix; nothing here can
  /// be.
  bool legacy_nat_cfg = false;
  /// The manifest's `ct_marks`: this bundle's datapath marks a
  /// conntrack entry `opening` and `unreplied` (f/conntrack_mgr.h),
  /// which is what lets the GC give an established TCP flow its long
  /// idle timeout. False for a bundle compiled before 0.17.
  bool ct_marks = false;
  /// The loaded bpf_object per zone; owned by this bundle and closed
  /// by CloseZoneBundle once the bundle is replaced or shut down.
  std::vector<::bpf_object*> objs;
  /// The bundle's TC clsact egress conntrack tracker, attached to every
  /// interface above. Empty (`Attached()` false) for a bundle whose
  /// policy never reads conntrack, and for one compiled before the
  /// tracker existed. See f/tc_egress.h for why the second attach point
  /// exists and why it is at the qdisc layer.
  EgressTracker egress;
  /// The holding zones' tc ingress companions (f/l7_companion.h): on
  /// the same ports as their zones' XDP programs, attached before them.
  /// Empty for a bundle that holds no flows.
  L7Companions l7_companions;
  /// The identity of the policy TEXT this bundle was compiled from,
  /// taken from the same manifest read as everything else above. It is
  /// what lets a box answer "is the `.fw` on disk the one I am
  /// running" with a fact rather than a hope.
  PolicySource policy_source;
  /// The fwl release that compiled this bundle (the manifest's
  /// `fwl_version`), or empty for a bundle compiled before 0.18.2, which
  /// did not record it. fwd's start compares it with the fwl installed
  /// (f/recompile.h).
  std::string compiler_version;
  /// The bundle's `table` declarations, from the same manifest read,
  /// and its aliases. What the runtime write path (f/tables.h) checks a
  /// request against: a write to a table the running bundle does not
  /// declare is refused by name.
  std::vector<TableSpec> tables;
  std::map<std::string, std::string> table_aliases;
  /// Table map name (`fwl_tbl_<id>`, `fwl_lrn_<hash>`) -> the loaded
  /// map's fd, owned by whichever object declared it first. A table no
  /// object declares has no entry.
  std::map<std::string, int> table_fds;
  /// IV-A4: the policy's `endpoints` zones, in declaration order, and
  /// their loaded tc programs. Empty for a policy with none, and for a
  /// bundle compiled before they existed.
  std::vector<std::string> endpoint_zones;
  std::vector<EndpointProgram> endpoint_programs;
  /// The shared `fwl_endpoints` map (ifindex -> identity) fd writes on
  /// `attach endpoint`, or -1 when no program reads `pkt.endpoint`.
  int endpoint_map_fd = -1;
  /// Its capacity, from the manifest: past it an attach is refused.
  uint32_t endpoint_map_max = 0;
  /// IV-A3: the shared endpoint address maps (`fwl_ep_addr4` /
  /// `fwl_ep_addr6`, address -> EndpointAddrValue) fd writes on an
  /// attach with addresses, or -1 when no program delivers to an
  /// endpoint; their capacity; and the delivery tally.
  int endpoint_addr4_fd = -1;
  int endpoint_addr6_fd = -1;
  int endpoint_stats_fd = -1;
  uint32_t endpoint_addr_max = 0;
  /// Whether some program delivers to an endpoint (`redirect to
  /// <endpoints zone>`), from the manifest's per-program `delivers`.
  /// The address maps exist without delivery when a zone checks its
  /// endpoints' sources, so their presence no longer says it.
  bool endpoint_delivers = false;
  /// The endpoints zones whose @tc_ingress program checks that a pod
  /// sends from the address fd recorded for it, and the tally of what
  /// that check dropped (`fwl_ep_guard`), or -1.
  std::vector<std::string> endpoint_source_checked;
  int endpoint_guard_fd = -1;
  /// Services: the shared tally of the translations (`fwl_svc_stats`,
  /// per-CPU, `kSvcStatNames` in f/observe.h), or -1 when no endpoints
  /// zone names a frontend table.
  int svc_stats_fd = -1;
  /// Drop events: the bundle's `fwl_drop_events` ring and its tally
  /// (`fwl_drop_stats`), or -1 when no zone records drops. One ring for
  /// the XDP zones and the endpoints zones alike.
  int drop_events_fd = -1;
  int drop_stats_fd = -1;
  /// The manifest's `zone_ids`, every zone's: the id a drop event of a
  /// zone's program carries.
  std::map<std::string, uint32_t> zone_ids;
  /// Flow records: the bundle's `fwl_flow_events` ring and its tally
  /// (`fwl_flow_stats`), or -1 when no endpoints zone records flows.
  int flow_events_fd = -1;
  int flow_stats_fd = -1;
  /// The Layer 7 park (f/l7_abi.h): the copy rings, the heartbeat and
  /// mark map, the park's tally, all pinned and adopted across reloads;
  /// -1 in a bundle that holds no flows. And the manifest's `l7`
  /// section, null then.
  std::array<int, 4> l7_ring_fds{-1, -1, -1, -1};
  int l7_cfg_fd = -1;
  int l7_stats_fd = -1;
  /// The box's own addresses, which the park holds no flow to
  /// (f/l7_local.h), and what fwd last wrote into them.
  int l7_local4_fd = -1;
  int l7_local6_fd = -1;
  /// The link each held flow's segments last left by (`fwl_l7_hop`),
  /// which f-l7 reads; -1 in a bundle compiled before it.
  int l7_hop_fd = -1;
  /// The zone ports with their XDP modes (`fwl_l7_inject`,
  /// f/l7_local.h), which fwd writes at every load; -1 in a bundle
  /// compiled before it.
  int l7_inject_fd = -1;
  /// The seal (`fwl_l7_seal`, f/l7_local.h), which fwd writes once; -1
  /// in a bundle compiled before it.
  int l7_seal_fd = -1;
  std::set<LocalAddress> l7_local_written;
  nlohmann::json l7_manifest;
  /// The manifest's `zone_ids` for the endpoints zones: the id an
  /// address entry carries, which a delivery compares against the zone
  /// its policy named.
  std::map<std::string, uint32_t> endpoint_zone_ids;
  /// Masquerade / SNAT to a remote backend: per endpoints zone that
  /// translates sources, the `fwl_nat_cfg_<object>` map of each of its
  /// objects. Slot 0 is the zone's address -- the IPv4 address fd
  /// recorded for the endpoint attached to the zone -- written on
  /// attach and rebind (f/endpoints.h). Empty for a zone that does not
  /// translate.
  std::map<std::string, std::vector<int>> endpoint_nat_cfg;
  /// The same for the zones that translate IPv6 too (`masquerade6`,
  /// `snat_remote` over IPv6 Services): the `fwl_nat6_cfg_<object>` map
  /// of each of their objects, whose slot 0 is the IPv6 address fd
  /// recorded for the zone's endpoint. Empty for an IPv4-only bundle.
  std::map<std::string, std::vector<int>> endpoint_nat6_cfg;
  /// Socket-level Services: the socket object's four programs, empty
  /// when the bundle has none (no zone with `sockets = host`); the zone
  /// whose frontends they translate; the object's own configuration map
  /// (`fwl_sock_cfg`: the namespace cookie fd writes before attaching)
  /// and its tally (`fwl_sock_stats`).
  std::vector<SockProgram> sock_programs;
  /// XDP NodePort acceleration: the zones' loaded XDP objects, and the
  /// zones that asked for one and have none, each with the manifest's
  /// reason (an egress block that does more than allow, ...). Empty for
  /// a bundle whose policy asks for none.
  std::vector<AccelProgram> accel_programs;
  std::map<std::string, std::string> accel_inactive;
  std::string sock_zone;
  int sock_cfg_fd = -1;
  int sock_stats_fd = -1;
  /// Every zone port's XDP mode and, for a generic one, why: a port
  /// whose redirects would be dropped in native mode runs generic
  /// (f/xdp_modes.h). In the order the ports were attached.
  std::vector<XdpPortReport> xdp_ports;
  /// Whether this kernel reports XDP features (6.3+). Without them a
  /// port is taken to accept redirected frames when its native attach
  /// succeeded.
  bool xdp_features_known = false;
};

/// The hook of endpoints zone `zone`'s park, by the manifest's
/// `l7.zones`: @tc_egress where it says so (the box's own flows, fwl's
/// `out_park`), else @tc_ingress. What an f-l7 drop or flow record of
/// the zone names a rule of.
auto L7ParkHook(const ZoneBundleHandles& bundle, std::string_view zone)
    -> TcHook;

/// Every interface a loaded bundle is attached to, zone by zone, in
/// manifest order. What IfaceMgr records after a load or a reload.
auto AttachedIfindexes(const ZoneBundleHandles& handles)
    -> std::vector<int>;

/// The running kernel's release string, or empty when it cannot be read.
auto RunningKernelRelease() -> std::string;

/// True when `release` is at least `floor`, comparing numeric parts.
///
/// Used against the manifest's `min_kernel`, which a bundle carries
/// when a zone was too large to assemble with clang's default 16-bit
/// branch offsets and had to be built for BPF ISA v4 -- whose `gotol`
/// the kernel gained in 6.6.
///
/// Deliberately lenient about what it cannot read. A release string it
/// cannot parse -- an empty one, a vendor string with no digits --
/// answers TRUE, because refusing to load the operator's policy over a
/// version number this function could not understand would turn a
/// cosmetic problem into an outage. The check exists to replace an
/// unreadable verifier message ("unknown opcode") with a sentence, not
/// to be a gate.
auto KernelAtLeast(const std::string& release, const std::string& floor)
    -> bool;

/// Why this fwd will not load a bundle that holds flows for f-l7 (its
/// manifest has an `l7` section), or nullopt for one it can run.
///
/// A zone that holds flows fails closed by default: with nobody to
/// decide, every inspected flow's data is held until its client gives
/// up. So a bundle with an `l7` section is loaded only when fd.yaml
/// says f-l7 runs beside fwd (`l7.enabled`, LAYER7_PHASE1.md finding
/// 10), and only when its copy events are the layout this build reads.
auto RefuseL7Bundle(const nlohmann::json& manifest, bool l7_enabled = false)
    -> std::optional<std::string>;

/// Load every zone program in a `fwl compile --bundle` directory.
///
/// Reads `<bundle_dir>/manifest.json` (zones, per-zone `<zone>.bpf.o`,
/// and redirect topology), opens each object under the common
/// `pin_root` so the `LIBBPF_PIN_BY_NAME` shared maps — above all
/// `conntrack` — resolve to a single kernel map across every zone
/// program, loads it, populates each `fwl_devmap_<dest>` with the
/// destination zone's interface ifindexes, and attaches the program to
/// every interface in its own zone. A zone interface that does not yet
/// exist on the host is skipped with a warning (interfaces may appear
/// after boot), not treated as a fatal error.
///
/// This is the only way a policy is loaded; the per-program
/// load/attach/devmap mechanism is exercised end-to-end by
/// tests/system/zone_redirect_netns.sh.
///
/// `replace`: a previously loaded bundle whose programs are still
/// attached. When given, each interface present in both bundles is
/// swapped atomically (XDP_FLAGS_REPLACE) instead of detach+attach —
/// the hot-reload zero-loss primitive; a detach/attach cycle resets
/// real NICs (igb takes the link down for seconds) and leaves a window
/// in which the interface has no XDP program at all. Interfaces only
/// in the old bundle are left attached — the caller detaches them
/// after adopting the new handles.
///
/// A fresh attach prefers native (driver) XDP and falls back to
/// generic (SKB) mode; some NICs have no native XDP at all — the
/// RTL8125 (`r8169`) rejects a native attach outright — and there the
/// program must run generic or not run.
///
/// A load that ends with ZERO interfaces attached is an error, always.
/// Loading and attaching are different jobs, and a count of the first
/// is not evidence about the second: the failure this rule exists to
/// close reported "1 zone program(s)" — which was true — while every
/// packet on the box flowed unfiltered. There is no bundle for which
/// "attached to nothing" is a correct outcome, whatever the manifest
/// said, so the caller never has to know why the interface list came
/// out empty to know the firewall is not up.
auto LoadZoneBundle(std::string_view bundle_dir,
                    std::string_view pin_root,
                    const ZoneBundleHandles* replace = nullptr,
                    bool l7_enabled = false)
    -> std::expected<ZoneBundleHandles, Error<BpfError>>;

/// Close every bpf_object a LoadZoneBundle call opened for `handles`.
/// Detaches nothing — swap or detach first.
auto CloseZoneBundle(ZoneBundleHandles& handles) -> void;

/// The map properties libbpf compares when it reuses an existing bpffs
/// pin. A difference in any of them makes the second zone object's
/// load fail with -EINVAL — reported by libbpf as nothing more useful
/// than "Invalid argument".
struct PinnedMapShape {
  uint32_t type = 0;
  uint32_t key_size = 0;
  uint32_t value_size = 0;
  uint32_t max_entries = 0;
  uint32_t map_flags = 0;
};

/// One sentence explaining a pinned-map shape conflict.
///
/// `want` is what the zone now loading declares; `have` is what the
/// map already pinned under that name actually is. `owner` describes
/// who holds the existing pin — "zone 'a'" when this bundle load
/// pinned it, or a path when it is left over from an earlier load.
/// Returns the empty string when the shapes agree: there is then
/// nothing to explain and the caller should keep its own message.
///
/// Exposed for unit tests; the loader calls it on every failed zone
/// object load.
auto DescribePinConflict(std::string_view map_name,
                         std::string_view loading_zone,
                         std::string_view owner,
                         const PinnedMapShape& want,
                         const PinnedMapShape& have) -> std::string;

/// Which incarnation of the daemon left the pins being reconciled, and
/// therefore what a pin that cannot be reused costs.
enum class PinPolicy : uint8_t {
  /// Cold boot. The pins belong to a PREVIOUS `fd` process: this one
  /// has no in-memory state to match them against and nothing attached
  /// to fall back to. A pin that cannot be reused is removed, because
  /// the alternative is a daemon that will not start — and a firewall
  /// that is down filters nothing at all.
  kColdBoot,
  /// Hot reload. The pins belong to the policy this same process has
  /// attached and running. A pin that cannot be reused is LEFT ALONE:
  /// the load then fails, ExplainPinConflict says which map and which
  /// definitions, and the running policy stays up. There is a fallback
  /// here, so silently destroying live state to force the new bundle
  /// in would be the wrong trade.
  kReload,
};

/// What ReconcilePinnedMaps did, for the journal and for tests.
struct PinReconcileReport {
  /// Pins removed: policy-scoped leftovers, plus (kColdBoot only) any
  /// persistent pin the incoming bundle cannot reuse.
  std::vector<std::string> discarded;
  /// The subset of `discarded` that backed a fed table and was dropped
  /// because the map name now belongs to a DIFFERENT table, or because
  /// the table's shape changed. Each is refilled from its table's file
  /// before the new programs attach, so this costs a repopulate and
  /// never data.
  std::vector<std::string> tables_rekeyed;
  /// Persistent pins carried into the load, definition checked.
  std::vector<std::string> adopted;
  /// Entries dropped from an adopted conntrack map because the
  /// daemon's own GC rule had already condemned them (kColdBoot only).
  uint32_t conntrack_swept = 0;
};

/// A live `fwl_counters_<zone>` per-CPU array, seen as the counter
/// join needs to see it.
///
/// The bound is taken from the map at construction (`bpf_map_get_info`)
/// and is 0 when the kernel could not be asked — never a default and
/// never a literal. A literal 256 here against a map declared with
/// 10000 slots is a defect this project has already shipped once: it
/// hid every counter from 256 up, accruing packets that no view could
/// surface.
class BpfCounterMap final : public CounterMap {
 public:
  /// `fd` may be negative; `Slots()` is then 0 and every read fails.
  explicit BpfCounterMap(int fd);
  auto Slots() const -> uint32_t override { return slots_; }
  auto Read(uint32_t slot) const -> std::optional<uint64_t> override;

 private:
  int fd_ = -1;
  uint32_t slots_ = 0;
  int ncpus_ = 1;
};

/// The persistent map names assumed for a bundle whose manifest predates
/// `persistent_maps` (compiled by an older `fwl`).
///
/// MUST equal `emitter.persistent_map_names()`;
/// fwl/tests/unit/test_map_lifetime.py reads this function's source and
/// fails if the two drift.
auto DefaultPersistentMapNames() -> std::vector<std::string>;

/// The `persistent_maps` list from `<bundle_dir>/manifest.json`, or
/// DefaultPersistentMapNames() when the manifest is missing the field.
auto ReadPersistentMapNames(std::string_view bundle_dir)
    -> std::vector<std::string>;

/// What a bundle asks the loader to attach, and where.
///
/// The manifest's `zones` array does not answer this on its own. A
/// unit written in the simple form — `@xdp(eth0)` with no `zone`
/// declaration, which FWL_V04_SPEC.md § 6.2 defines as "one implicit
/// zone whose name is the @xdp argument" — declares no zones at all,
/// so its `zones` array is `[]` while its `programs` array names
/// `eth0`. Reading only the array yielded an empty interface list for
/// that program, and the loader attached it to nothing and returned
/// success.
struct BundleAttachPlan {
  /// Zone name -> the interface names belonging to it. Carries every
  /// DECLARED zone, including one with no `@xdp` block of its own (it
  /// is still a redirect destination, and its interfaces are what
  /// fills the destination devmap), plus one implicit entry per `@xdp`
  /// block whose zone is not declared — the simple form, where the
  /// zone name IS the interface name.
  std::map<std::string, std::vector<std::string>> zone_interfaces;
  /// Zone programs for which the manifest names no interface at all.
  /// This is a malformed bundle — a compiler/daemon contract
  /// disagreement — and is a different thing from a host that is
  /// missing a NIC the manifest did name.
  std::vector<std::string> zones_without_interfaces;
  /// Each zone that holds flows for f-l7: its tc ingress companion
  /// (f/l7_companion.h), attached to the zone's interfaces before the
  /// zone's XDP program and taken off with it.
  std::map<std::string, L7CompanionSpec> l7_companions;
  /// Why the manifest's companions cannot be attached (a holding zone
  /// without one, or one that did not compile), or empty. The load is
  /// refused then.
  std::string l7_companion_error;
};

/// Derive the attach plan from `<bundle_dir>/manifest.json`.
///
/// Exposed so the whole manifest-to-interfaces derivation is testable
/// without bpffs, root, or a compiled object. An unreadable or
/// unparseable manifest yields an empty plan; LoadZoneBundle reports
/// those cases itself with the parse error attached.
auto PlanBundleAttach(std::string_view bundle_dir) -> BundleAttachPlan;

/// True when the bundle's manifest states, per program, which zones
/// masquerade (the `masquerades` flag).
///
/// The flag is what decides whose address is written into a zone's
/// `fwl_nat_cfg_<zone>`, because the map's presence decides nothing:
/// every object in a NAT bundle carries one, since the NAT helper
/// block is emitted whole into any object that carries NAT at all. A
/// bundle compiled before the flag existed answers the
/// question not at all, and there the loader falls back to the old
/// presence rule rather than seeding nothing — an `fd` upgrade must
/// not silently turn every masquerade in an already-deployed bundle
/// into a no-op. Exposed so that fallback is testable without bpffs.
///
/// The two fallbacks compose, and it is worth stating how. A bundle
/// that predates the flag also predates the per-zone map, so its
/// fallback seeding writes every masquerading zone's address into the
/// one shared slot — the old behaviour exactly, which is the point.
/// A bundle that has the flag but not the per-zone map (compiled in
/// between) is gated correctly and still shares the slot; the loader
/// logs an error naming both zones when the second write changes the
/// value, because nothing in a one-slot map can be right for two
/// uplinks. On a current bundle the fallback seeding, if it ever fired
/// again, would write into each zone's OWN map and could no longer
/// take another zone down with it.
auto ManifestStatesMasquerade(std::string_view bundle_dir) -> bool;

/// The names a zone object's masquerade source map may go by, in the
/// order the loader tries them.
///
/// [0] is `fwl_nat_cfg_<zone>`, which is what `fwl` emits: the address
/// is a per-zone fact — "translate to the address of the zone THIS one
/// redirects to" — and two masquerading zones need not name the same
/// uplink. [1] is the historical bundle-global `fwl_nat_cfg`, one
/// kernel map with one slot 0 shared by every object, where the last
/// zone loaded decided what all of them translated to.
///
/// The second name is not dead code and must not be removed: a bundle
/// staged by an older `fwl` carries only that map, and an `fd` upgrade
/// that could not find it would turn every masquerade in an
/// already-deployed bundle into a silent no-op — the same rule, and
/// the same reason, as `ManifestStatesMasquerade`'s fallback.
///
/// Exposed so the preference order is testable without an object.
auto NatCfgMapNames(std::string_view zone)
    -> std::array<std::string, 2>;

/// What to do with one pin found under the root, given what the bundle
/// about to load declares.
enum class PinVerdict : uint8_t {
  kAdopt,    ///< carry it into the load: same name, same definition
  kDiscard,  ///< remove it: stale by policy, by name, or by definition
  kDefer,    ///< leave it for the loader to fail on (reload only)
};

/// Which table each pinned fed-table map held at the last load:
/// map name (`fwl_tbl_<id>`) -> the table's full name.
///
/// Kept in /run, beside the pid file, which is tmpfs exactly as bpffs
/// is: the record and the pins it describes appear and disappear
/// together, so a record never describes pins from another boot.
using TablePinOwners = std::map<std::string, std::string>;

/// Read the record; empty when there is none or it cannot be parsed,
/// which means "do not know", never "nothing was pinned".
auto ReadTablePinOwners(const std::string& path) -> TablePinOwners;

/// Record which table each of `specs`' fed-table maps now holds. False
/// when it could not be written; the next load then knows nothing and
/// falls back to adopting by shape, which the diff still corrects.
auto WriteTablePinOwners(const std::string& path,
                         const std::vector<TableSpec>& specs) -> bool;

/// The fate of a pin that backs a fed table the incoming bundle reads.
///
/// Table ids follow declaration order, so a policy edit can hand
/// `fwl_tbl_0` from one table to another. The load diffs the map to
/// the new owner's file either way, so the CONTENTS end right -- but
/// the diff runs before the swap, and for that window the running
/// program, which still reads `fwl_tbl_0` as the OLD table, would be
/// matching against the new table's entries. A pin whose recorded
/// owner differs from the incoming one is therefore discarded, and the
/// new map starts empty and fills from its file while the old program
/// keeps the map it holds a reference to.
///
/// A shape change (a larger `max`, say) discards too, on reload as well
/// as on cold boot. For any other persistent map that would lose state;
/// for a fed table it loses nothing, because every entry -- including
/// every runtime write -- is in the file, and deferring instead would
/// make raising a full table's capacity impossible without a restart.
///
/// `previous_owner` is null when there is no record (first boot, or an
/// upgrade from a daemon that kept none): adopt by shape, as before.
auto DecideTablePinFate(std::string_view incoming_owner,
                        const std::string* previous_owner,
                        bool same_shape) -> PinVerdict;

/// The whole cold-boot/reload pin decision, as one pure function.
///
/// `persistent` is the bundle's `persistent_maps`. `declared` is the
/// definition the incoming bundle gives this name, or nullptr when no
/// zone object declares it at all. `existing` is what is actually
/// pinned. Exposed so the decision is testable without bpffs or root;
/// ReconcilePinnedMaps is the loop that applies it.
auto DecidePinFate(std::string_view name,
                   const std::vector<std::string>& persistent,
                   const PinnedMapShape* declared,
                   const PinnedMapShape& existing,
                   PinPolicy policy) -> PinVerdict;

/// Reconcile the pins under `pin_root` against the bundle at
/// `bundle_dir`, before it is loaded.
///
/// A pinned map outlives the process that made it: bpffs holds a
/// reference, so every pin an `fd` incarnation left behind is still
/// there for the next one. Only a reboot clears it (bpffs is a fresh
/// mount), which is why the symptom of getting this wrong is the
/// especially nasty "works after a reboot, fails after a restart".
///
/// Two questions decide each pin, and they are different questions:
///
///   Do the CONTENTS still mean anything? Answered per map by
///   `_MAP_KINDS`' MapLifetime and carried in the manifest as
///   `persistent_maps`. Only flow-keyed state qualifies — conntrack and
///   fwl_nat. Everything else is numbered, sized or populated by one
///   compilation, and adopting it reports a dead policy's numbers
///   against live rules (or, when the shape moved, fails the load).
///
///   Does the DEFINITION still match? A name that survives the first
///   question is still only adoptable if the incoming bundle declares
///   it exactly as it is pinned — the same check libbpf makes, made
///   before libbpf gets a chance to answer it with -EINVAL and no
///   detail. Adopting without it would reintroduce the load failure
///   through the map that is allowed to persist.
///
/// The sweep is an ALLOWLIST of what survives, not a blocklist of what
/// goes: a map added to the emitter and forgotten here is discarded,
/// which costs state at worst, where the previous prefix-blocklist
/// adopted it and was silently wrong.
///
/// On kColdBoot an adopted conntrack map is also swept of entries older
/// than `conntrack_timeout_s` — the rule the daemon's GC applies
/// anyway, applied here so it lands BEFORE the datapath is armed rather
/// than up to one GC interval after. Without it, a table adopted after
/// a long stop would answer ESTABLISHED for flows that ended hours ago.
/// Removing a pin never disturbs a program still using that map: an
/// attached XDP program holds its own reference, which is what keeps
/// the datapath filtering while `fd` is dead.
///
/// `table_owners` is the record of which table each fed-table pin held
/// at the last load (see DecideTablePinFate), or null for none.
auto ReconcilePinnedMaps(std::string_view bundle_dir,
                         std::string_view pin_root,
                         PinPolicy policy,
                         uint32_t conntrack_timeout_s,
                         const TablePinOwners* table_owners = nullptr)
    -> PinReconcileReport;

/// One LPM-trie entry parsed from a bundle's geoip.json.
struct GeoipTrieEntry {
  uint32_t prefixlen = 0;
  bool v6 = false;
  /// Network-order address bytes; the first 4 are used for v4.
  uint8_t addr[16] = {};
};

/// Parsed geoip.json: trie map name -> its prefix entries.
using GeoipTries =
    std::map<std::string, std::vector<GeoipTrieEntry>>;

/// First IPv4 address (network byte order) configured on any of the
/// named interfaces, or 0 when none carries one. The masquerade
/// source: the daemon writes this into the masquerading zone's OWN
/// `fwl_nat_cfg_<zone>` map so its `masquerade` rules translate to the
/// address of the zone it redirects to. Resolved per masquerading
/// zone, from that zone's own `redirects_to`, because two of them need
/// not name the same uplink.
auto FirstZoneIpv4(const std::vector<std::string>& ifaces) -> uint32_t;

/// What to say of a zone whose policy rejects and whose port is a
/// veth, or empty when there is nothing to say.
///
/// A `reject` answers with `XDP_TX`. On a veth pair the kernel hands
/// such a frame to the other end only when that end runs an XDP
/// program of its own; otherwise it is counted as sent and never
/// arrives. A physical port has no such rule, and neither has a
/// program attached in generic mode. So a rejecting zone on a veth
/// drops as it should and its answers may go nowhere, which nothing
/// else would say.
///
/// @param zone The zone's name.
/// @param rules Its rules, as the manifest gave them.
/// @param veth_ports The veth interfaces it is attached to.
auto RejectOnVethNote(const std::string& zone, const ZoneRules& rules,
                      const std::vector<std::string>& veth_ports)
    -> std::string;

/// What `RefreshMasqueradeAddresses` asks of the kernel. Unset members
/// are the kernel itself; a test sets both.
struct MasqueradeOps {
  /// The first IPv4 address on the named interfaces, network byte
  /// order, or 0. Unset: `FirstZoneIpv4`.
  std::function<uint32_t(const std::vector<std::string>&)> first_ipv4;
  /// Write `addr` into slot 0 of a zone's masquerade map. Unset:
  /// `bpf_map_update_elem`.
  std::function<bool(int nat_cfg_fd, uint32_t addr)> write;
};

/// One zone whose masquerade source was rewritten.
struct MasqueradeChange {
  std::string zone;
  /// Network byte order; `before` is 0 when the zone had none.
  uint32_t before = 0;
  uint32_t after = 0;
};

/// Read every masquerading zone's source address again and write the
/// ones that changed into their maps.
///
/// The load writes the address once. That is right for a static
/// uplink and wrong for one that is a DHCP client, which is most
/// uplinks: fd loads the policy before the lease arrives (so there
/// was no address and nothing was translated until the next reload),
/// and a lease that comes back with another address left every new
/// connection leaving with the old one. Measured in a container with
/// a real upstream DHCP server: the uplink moved from .110 to .120
/// and the LAN's traffic went on leaving as .110.
///
/// An uplink that has NO address now keeps what its zone had: nothing
/// can leave through it either way, and zero is not an address to
/// translate to. A bundle from before the per-zone map (one slot for
/// every zone) is left alone, for the reason `legacy_nat_cfg` gives.
/// @returns the zones whose address was rewritten.
auto RefreshMasqueradeAddresses(ZoneBundleHandles* handles,
                                const MasqueradeOps& ops = {})
    -> std::vector<MasqueradeChange>;

/// One devmap slot `FillDevmap` could not write.
struct DevmapWriteFailure {
  uint32_t slot = 0;
  int ifindex = 0;
  /// The positive errno the write returned.
  int error = 0;
};

/// Writes one devmap slot; returns 0 or a negative errno, as
/// bpf_map_update_elem does.
using DevmapWrite = std::function<int(uint32_t slot, uint32_t ifindex)>;

/// Fill a redirect destination's devmap: slot i <- `ifindexes[i]`.
///
/// The daemon's half of the redirect contract (FWL_V04_SPEC.md § 6.3).
/// The datapath matches the FIB's egress ifindex against the value in
/// every slot the zone declares and redirects to the slot that holds
/// it, and treats an empty slot 0 as "nothing known about this zone".
/// So the slots must be dense from 0; their ORDER carries no meaning.
///
/// Stops at, and returns, the first write that fails. A slot left
/// unwritten is an interface that no routed frame can ever leave
/// through, so the caller refuses the load rather than logging it.
/// `write` is bpf_map_update_elem on the devmap in production, and is
/// injected so the contract is testable without a map.
auto FillDevmap(const std::vector<int>& ifindexes, const DevmapWrite& write)
    -> std::optional<DevmapWriteFailure>;

/// Parse `<bundle_dir>/geoip.json` (written by `fwl compile --bundle
/// --geoip`). Returns an empty map when the file is absent — a bundle
/// without geoip() calls has no geoip.json. Malformed JSON or an
/// unparseable prefix is an error: silently loading empty tries would
/// make every geoip() rule a no-op, which is exactly the failure mode
/// the bundle file exists to prevent.
auto ParseGeoipFile(std::string_view bundle_dir)
    -> std::expected<GeoipTries, Error<BpfError>>;

/// The kernel's LPM key for one entry: __u32 prefixlen (host order)
/// followed by the address bytes. One definition, because the loader
/// and the runtime write path both build this key and two copies of a
/// byte layout is how the layouts drift.
auto TrieKeyBytes(const GeoipTrieEntry& e) -> std::vector<uint8_t>;

/// Parse the `tables` block of `<bundle_dir>/manifest.json`.
///
/// An absent block yields an empty vector: a bundle whose policy
/// declares no tables, or one compiled before tables existed. A block
/// that is present but malformed is an error, because the alternative
/// is a policy whose blocklist rules match nothing.
auto ParseTableSpecs(std::string_view bundle_dir)
    -> std::expected<std::vector<TableSpec>, Error<BpfError>>;

/// Read `spec.source` into trie entries.
///
/// One prefix per line; `#` starts a comment; blank lines are ignored.
/// Fails with kFeedUnavailable -- never with an empty result -- when
/// the file is missing, unreadable, holds nothing, holds an entry of
/// the wrong family, holds an unparseable line, or holds more distinct
/// prefixes than the table has room for.
///
/// Empty is a failure and not a state. `drop if pkt.src_ip in
/// badhosts` against an empty table blocks nothing while reporting
/// perfect health, so "the feed came back empty" has to read as "the
/// feeder is broken", not as "nothing is dangerous any more".
auto ReadTableFeed(const TableSpec& spec)
    -> std::expected<std::vector<GeoipTrieEntry>, Error<BpfError>>;

/// Read `spec.source` into entries of the table's kind.
///
/// The general form of ReadTableFeed, for every kind: one entry per
/// line (`<key>`, or `<key> <identity>` for a value table), `#`
/// comments, blank lines ignored, and the same refusals -- missing,
/// unreadable, empty (unless writable), malformed, wrong family, more
/// distinct keys than `max`. A key repeated with two different
/// identities is refused too: which pod an address belongs to is not
/// something the loader may pick.
auto ReadTableRows(const TableSpec& spec)
    -> std::expected<std::vector<TableRow>, Error<BpfError>>;

/// What one table's reconciliation did.
struct TableSyncReport {
  uint32_t added = 0;
  uint32_t removed = 0;
  uint32_t unchanged = 0;
  /// Keys present before and after whose value changed, written in
  /// place: the datapath reads the old identity or the new one, never
  /// neither.
  uint32_t updated = 0;
};

/// Reconcile the map behind `map_fd` to hold exactly `want`, for any
/// kind. The same diff as SyncTableTrie -- adds and in-place updates
/// first, deletes last, never clear-and-refill -- with a value table's
/// changed identities updated where they stand rather than deleted
/// and re-added, which would open a window where the address reads as
/// world.
auto SyncTableMap(int map_fd, const TableSpec& spec,
                  const std::vector<TableRow>& want)
    -> std::expected<TableSyncReport, Error<BpfError>>;

/// Reconcile the LPM trie behind `map_fd` to hold exactly `want`.
///
/// A diff, never a clear-and-refill. Every bpf_map_update_elem and
/// bpf_map_delete_elem is atomic on its own, so the datapath sees the
/// table gain and lose entries but never sees it EMPTY -- and a
/// blocklist that is briefly empty is an open firewall. With a feeder
/// on a timer that window would recur all day rather than once at
/// deploy, which is what makes the difference structural rather than
/// stylistic.
///
/// Adds land before deletes for the same reason: at no point is the
/// table a subset of both the old contents and the new.
auto SyncTableTrie(int map_fd, bool v6,
                   const std::vector<GeoipTrieEntry>& want)
    -> std::expected<TableSyncReport, Error<BpfError>>;

/// True when `<bundle_dir>/manifest.json` describes a multi-zone bundle
/// (a non-empty "zones" array and a non-empty "programs" array). The
/// cold-boot (EngineInit) and hot-reload (ApplyBundle) paths use this
/// to route to LoadZoneBundle instead of the single-program loader.
/// Returns false when the manifest is missing or unparseable.
auto IsMultiZoneBundle(std::string_view bundle_dir) -> bool;

/// Detach every program in a previously loaded zone bundle from its
/// interfaces. Best-effort: logs and continues on per-interface error.
/// Used before a hot-reload re-attaches a new bundle.
auto DetachZoneBundle(const ZoneBundleHandles& handles) -> void;

}  // namespace f

#endif  // INCLUDE_F_BPF_LOADER_H_
