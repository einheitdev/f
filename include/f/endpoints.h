/// @file endpoints.h
/// @brief Endpoints attached at runtime: one shared tc program per hook.
///
/// RELEASE_GAP_MAP.md IV-A4. On a Kubernetes node the interfaces that
/// need policy are the host-side veths of the pods, and they come and
/// go with the pods. XDP on such a veth sees only what the pod sends,
/// and a zone's interface list is fixed when the policy is compiled.
/// So an `endpoints <zone>` declaration names no interfaces, its
/// `@tc_ingress` / `@tc_egress` blocks compile to ONE program per hook,
/// and `fd` attaches those same two programs to each endpoint when it
/// is told to -- `attach endpoint <ifname> <identity>` -- with no
/// compile and no reload. A pod appearing is an attach, a pod going
/// away is a detach, and neither touches any other pod.
///
/// **Which pod am I.** One program serves every endpoint, so the
/// program cannot know from its own text which pod it is running for.
/// The endpoint map (`fwl_endpoints`, ifindex -> identity) answers it:
/// `fd` writes the identity BEFORE the programs go on the interface,
/// so no packet of an attached endpoint reads as world, and deletes it
/// AFTER they come off. The policy reads it as `pkt.endpoint`.
///
/// **The hook.** tcx (Linux 6.6) where the kernel has it, the legacy
/// clsact qdisc where it does not, chosen once per daemon. Both attach
/// without a link, so -- like XDP -- an endpoint stays policed across
/// an `fd` crash, and a restart adopts it from the record in /run.
///
/// **Whose program.** `fd` refuses to replace a tc program it did not
/// attach, by the rule the XDP path uses (`IsFwlXdpProgramName`): on a
/// node still running another CNI, evicting its program silently is
/// the worst thing a half-migration can do. Under tcx the check covers
/// every program on the hook; under clsact it covers the one filter
/// slot `fd` uses, because legacy tc has no list to ask.
///
/// **Lifetime.** The set is API-authoritative: the agent that calls
/// `attach endpoint` is the source of truth and re-lists after a
/// restart. `fd` keeps it in memory and in `/run/f/endpoints.json` so a
/// reload moves every endpoint onto the new programs atomically and a
/// restart after a crash adopts what is still attached. A clean stop
/// detaches every endpoint and removes the record.
///
/// **Where a pod lives (IV-A3).** An endpoint attached with addresses
/// (`ip <addr>`, one per family, and the pod's `mac`) also gets an
/// entry per address in the endpoint address maps (`fwl_ep_addr4` /
/// `fwl_ep_addr6`): ifindex, identity, zone, the pod's MAC and the MAC
/// of the node's side of its veth, which `fd` reads itself. A
/// `redirect to <endpoints zone>` in another pod's `@tc_ingress`
/// program looks the destination up there and delivers straight to
/// this veth. The addresses go in AFTER the programs are on and come
/// out BEFORE they come off: a delivery through this veth's egress hook
/// must never find that hook empty.

#ifndef INCLUDE_F_ENDPOINTS_H_
#define INCLUDE_F_ENDPOINTS_H_

#include <array>
#include <compare>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/bpf_loader.h"
#include "f/types.h"

namespace f {

/// How tc programs are attached: tcx, or the legacy clsact qdisc.
enum class TcMode : uint8_t { kTcx, kClsact };

/// `tcx` or `clsact`.
auto TcModeName(TcMode mode) -> std::string_view;

/// The mode an `endpoints.tc` setting names: `auto` (nullopt: decide
/// from the kernel), `tcx` or `clsact`. Anything else is an error.
auto ParseTcModePreference(std::string_view text)
    -> std::expected<std::optional<TcMode>, std::string>;

/// Whether a tc program name is one fwl emits: the entry programs
/// `fwl_tc_ingress` / `fwl_tc_egress`, the stages of a split one, and
/// the egress tracker. The same rule as IsFwlXdpProgramName.
auto IsFwlTcProgramName(std::string_view name) -> bool;

/// Whether `name` (as the kernel keeps it, cut to 15 bytes) is the
/// Layer 7 link guard's (`l7::kLinkGuardProgram`), which fwd attaches
/// at every interface's egress, a pod's veth included, before the
/// endpoint's own programs, by a link: an endpoint's attach and detach
/// leave it where it is.
auto IsL7LinkGuardProgramName(std::string_view name) -> bool;

/// One program on a tc hook, as the kernel reports it.
struct TcAttached {
  uint32_t id = 0;
  std::string name;
};

/// Everything on one hook of one interface.
struct TcHookState {
  std::vector<TcAttached> progs;
  /// tcx's revision counter: an attach that names it fails if anything
  /// changed on the hook since the query. Zero under clsact.
  uint64_t revision = 0;
};

/// The kernel operations on tc hooks, behind an interface so the
/// endpoint lifecycle is testable without root. The real ones are
/// MakeTcxKernel and MakeClsactKernel.
class TcKernel {
 public:
  virtual ~TcKernel() = default;
  /// Which mode this is.
  virtual auto Mode() const -> TcMode = 0;
  /// Make the hook attachable. clsact: create the qdisc, setting
  /// `*created` when this call made it. tcx: nothing.
  virtual auto Prepare(int ifindex, bool* created) -> int = 0;
  /// Remove what Prepare created (the clsact qdisc). Only ever called
  /// for an interface Prepare said it created.
  virtual auto Release(int ifindex) -> void = 0;
  /// What is on the hook now. A negative errno on failure.
  virtual auto Query(int ifindex, TcHook hook)
      -> std::expected<TcHookState, int> = 0;
  /// Attach `prog_fd`. `replace_id` nonzero replaces that program in one
  /// atomic step; zero attaches fresh and fails if the hook changed
  /// since `revision` (tcx) or the slot is taken (clsact). 0 or a
  /// negative errno.
  virtual auto Attach(int ifindex, TcHook hook, int prog_fd,
                      uint32_t replace_id, uint64_t revision) -> int = 0;
  /// Detach the program with kernel id `id`. 0 or a negative errno.
  virtual auto Detach(int ifindex, TcHook hook, uint32_t id) -> int = 0;
};

/// tcx: `bpf_prog_attach_opts` on BPF_TCX_INGRESS / BPF_TCX_EGRESS,
/// without a link.
auto MakeTcxKernel() -> std::unique_ptr<TcKernel>;

/// clsact: `bpf_tc_attach` on a fixed handle and priority, distinct from
/// the egress tracker's.
auto MakeClsactKernel() -> std::unique_ptr<TcKernel>;

/// Whether this kernel has tcx (6.6+), asked of it.
auto TcxAvailable() -> bool;

/// XDP NodePort acceleration: the XDP program on an interface, as the
/// kernel reports it. `id` 0 is none.
struct XdpAttached {
  uint32_t id = 0;
  std::string name;
  /// Attached in driver (native) mode.
  bool driver = false;
  /// The device's XDP features (`NETDEV_XDP_ACT_*`, <linux/netdev.h>),
  /// whatever is attached.
  uint64_t features = 0;
  /// The device is a veth. Its XDP_TX hands a frame to its peer, which
  /// takes it only with NAPI on -- GRO or an XDP program of its own --
  /// and drops it otherwise; the device says which in NDO_XMIT.
  bool veth = false;
};

/// The kernel operations on an interface's XDP hook, behind an
/// interface so the endpoint lifecycle is testable without root. The
/// real one is MakeXdpKernel. Driver mode only: generic XDP runs after
/// the skb exists, where it would only add work to the tc programs it
/// is meant to spare.
class XdpKernel {
 public:
  virtual ~XdpKernel() = default;
  /// What is on the hook now. A negative errno on failure.
  virtual auto Query(int ifindex) -> std::expected<XdpAttached, int> = 0;
  /// Attach `prog_fd` in driver mode. `replace_id` nonzero replaces that
  /// program in one atomic step; zero fails if anything is attached. 0
  /// or a negative errno (EOPNOTSUPP: the driver has no native XDP).
  virtual auto Attach(int ifindex, int prog_fd, uint32_t replace_id)
      -> int = 0;
  /// Detach program `id`, and only it. 0 or a negative errno.
  virtual auto Detach(int ifindex, uint32_t id) -> int = 0;
};

/// `bpf_xdp_attach` with XDP_FLAGS_DRV_MODE, without a link: an XDP
/// program outlives `fd`, as its tc programs do.
auto MakeXdpKernel() -> std::unique_ptr<XdpKernel>;

/// The endpoint map: ifindex -> identity. An interface for the tests;
/// MakeBpfEndpointMap is the real one.
class EndpointIdentityMap {
 public:
  virtual ~EndpointIdentityMap() = default;
  /// Write (or overwrite in place) the identity of `ifindex`.
  virtual auto Set(int ifindex, uint32_t ident) -> int = 0;
  /// Remove the entry; an absent one is not an error.
  virtual auto Erase(int ifindex) -> int = 0;
};

/// The map behind `fd`, or nullptr when `fd` < 0 (the policy reads no
/// `pkt.endpoint`, so the bundle has no map and there is nothing to
/// write).
auto MakeBpfEndpointMap(int fd) -> std::unique_ptr<EndpointIdentityMap>;

/// A MAC address.
using Mac = std::array<uint8_t, 6>;

/// One endpoint address (IV-A3), IPv4 or IPv6, in network order.
struct EndpointAddr {
  /// AF_INET or AF_INET6.
  int family = 0;
  /// The address; the first four bytes for IPv4.
  std::array<uint8_t, 16> bytes{};
  /// The address as text, the way inet_ntop writes it.
  auto Text() const -> std::string;
  auto operator<=>(const EndpointAddr&) const = default;
};

/// `10.244.0.20` or `fd00::20`; nullopt for anything else.
auto ParseEndpointAddr(std::string_view text) -> std::optional<EndpointAddr>;

/// `02:00:00:00:02:02`; nullopt for anything else.
auto ParseMac(std::string_view text) -> std::optional<Mac>;

/// Lower-case, colon-separated.
auto MacText(const Mac& mac) -> std::string;

/// The endpoint address maps: address -> where the pod is. An
/// interface for the tests; MakeBpfEndpointAddressMap is the real one.
class EndpointAddressMap {
 public:
  virtual ~EndpointAddressMap() = default;
  /// Write (or overwrite in place) the entry for `addr`.
  virtual auto Set(const EndpointAddr& addr, const EndpointAddrValue& value)
      -> int = 0;
  /// Remove the entry; an absent one is not an error.
  virtual auto Erase(const EndpointAddr& addr) -> int = 0;
};

/// The maps behind `v4_fd` / `v6_fd`, or nullptr when both are < 0 (no
/// program of the policy delivers, so there is nothing to write).
auto MakeBpfEndpointAddressMap(int v4_fd, int v6_fd)
    -> std::unique_ptr<EndpointAddressMap>;

/// One attached endpoint, as `fd` records it.
struct Endpoint {
  std::string ifname;
  int ifindex = 0;
  uint32_t ident = 0;
  std::string zone;
  /// IV-A3: the pod's addresses, at most one per family, and the two
  /// MACs a delivery addresses a frame with. Empty for an endpoint
  /// attached without addresses, which no delivery reaches.
  std::vector<EndpointAddr> addrs;
  Mac mac{};
  /// The node's side of the veth, read by `fd` at attach.
  Mac host_mac{};
  TcMode mode = TcMode::kTcx;
  /// clsact only: `fd` created the qdisc on this interface and so may
  /// remove it at detach.
  bool created_qdisc = false;
  /// XDP NodePort acceleration, for an endpoint of a zone that asks:
  /// `driver` (the zone's XDP object is on the interface), or why not --
  /// `unsupported: ...` (the driver refused a native attach; the tc
  /// programs do everything), `foreign: <program>` (someone else's XDP
  /// program is there, and is left alone), `failed: ...`. Empty for an
  /// endpoint of a zone that does not ask. Decided at attach and rebind;
  /// the kernel is asked again after a restart.
  std::string accel;
  /// The kernel id of the XDP object put on the interface, or 0;
  /// recorded, so that a restart into a bundle without one takes ours
  /// off. Nothing else makes `fd` ask the kernel about XDP here.
  uint32_t accel_id = 0;
};

/// The runtime endpoint set and how to reach the kernel.
struct EndpointMgr {
  /// Attached endpoints by interface name.
  std::map<std::string, Endpoint> endpoints;
  /// Where the set is recorded (/run/f/endpoints.json); empty for none.
  std::string record_path;
  /// The configured mode, or nullopt to ask the kernel.
  std::optional<TcMode> preference;
  /// The mode new attaches use, decided on first use.
  std::optional<TcMode> mode;
  /// Injected for the tests; MakeTcxKernel / MakeClsactKernel otherwise.
  /// Mutable because Kernel() makes them on first use, which a status
  /// read (const) may be the first to need.
  mutable std::unique_ptr<TcKernel> tcx;
  mutable std::unique_ptr<TcKernel> clsact;
  /// Injected for the tests; MakeXdpKernel otherwise, made on first use.
  mutable std::unique_ptr<XdpKernel> xdp;
  /// XDP NodePort acceleration on a veth endpoint (fd.yaml
  /// `endpoints.xdp_on_veth`): off, a veth is never accelerated. A veth
  /// hands XDP the far side's frames with the checksum left to hardware
  /// that does not exist (CHECKSUM_PARTIAL, invisible to XDP), so a frame
  /// XDP sends back out carries the pseudo-header's sum where its
  /// checksum should be. On, for a bench whose senders fill theirs in,
  /// a veth is accelerated where its peer takes XDP frames -- which it
  /// says (NDO_XMIT) with GRO as with an XDP program, though only an XDP
  /// program on the peer gets them delivered at once: with GRO alone
  /// they wait in its ring for other traffic to wake it.
  bool accel_on_veth = false;
  /// Injected for the tests; if_nametoindex otherwise. 0 means absent.
  std::function<int(const std::string&)> ifindex_of;
  /// Injected for the tests; TcxAvailable otherwise.
  std::function<bool()> tcx_available;
  /// Injected for the tests; SIOCGIFHWADDR otherwise.
  std::function<std::optional<Mac>(const std::string&)> mac_of;
  /// Injected for the tests; a write of slot 0 of the `fwl_nat_cfg_*`
  /// map `fd` otherwise. Masquerade: `addr` (network order, 0 for none)
  /// is the zone's address. Returns 0 or -errno.
  std::function<int(int fd, uint32_t addr)> write_zone_addr;
  /// Injected for the tests; a write of slot 0 of a `fwl_nat6_cfg_*`
  /// map `fd` otherwise: `addr` is the zone's IPv6 address (all zero
  /// for none). Returns 0 or -errno.
  std::function<int(int fd, const std::array<uint8_t, 16>& addr)>
      write_zone_addr6;

  /// The kernel for `m`, made on first use.
  auto Kernel(TcMode m) const -> TcKernel&;
  /// The XDP kernel, made on first use.
  auto Xdp() const -> XdpKernel&;
  /// The mode new attaches use.
  auto Mode() -> TcMode;
  /// The ifindex of `name`, or 0.
  auto IfIndex(const std::string& name) const -> int;
  /// The MAC of `name`, or nullopt.
  auto MacOf(const std::string& name) const -> std::optional<Mac>;
  /// Write `addr` into the address slot `fd` (write_zone_addr).
  auto WriteZoneAddr(int fd, uint32_t addr) const -> int;
  /// Write IPv6 `addr` into the address slot `fd` (write_zone_addr6).
  auto WriteZoneAddr6(int fd, const std::array<uint8_t, 16>& addr) const
      -> int;
};

/// Masquerade: the address an endpoints zone that translates sources
/// has -- the first IPv4 address of the first endpoint (by interface
/// name) attached to it with one -- network order, or 0.
auto ZoneAddress(const EndpointMgr& mgr, const std::string& zone)
    -> uint32_t;

/// IPv6 masquerade: the IPv6 address of an endpoints zone that
/// translates IPv6 -- the first IPv6 address of the first endpoint (by
/// interface name) attached to it with one -- or all zero.
auto ZoneAddress6(const EndpointMgr& mgr, const std::string& zone)
    -> std::array<uint8_t, 16>;

/// Write every translating zone's address (ZoneAddress) into its
/// objects' address slots (`ZoneBundleHandles::endpoint_nat_cfg`), and
/// a zone that translates IPv6 its IPv6 address (ZoneAddress6) into
/// `endpoint_nat6_cfg`.
/// Called after an attach or relabel, and by a rebind before the new
/// programs go on, so a reload never runs them without an address.
auto WriteZoneAddresses(const EndpointMgr& mgr,
                        const ZoneBundleHandles& bundle) -> void;

/// `{"ifname": ..., "ident": N, "zone": ..., "addrs": [...], "mac": ...}`;
/// `zone` optional when the bundle declares exactly one endpoints zone.
/// IV-A3: `addrs` (one per family) and `mac`, the pod's, are what a
/// delivery needs; `mac` is required with addresses. Absent, a relabel
/// keeps the addresses the endpoint has; present, even empty, they are
/// replaced.
struct EndpointRequest {
  std::string ifname;
  std::optional<uint64_t> ident;
  std::string zone;
  std::optional<std::vector<EndpointAddr>> addrs;
  std::optional<Mac> mac;
};

/// Parse an attach or detach payload. `need_ident` for attach.
auto ParseEndpointRequest(std::string_view payload, bool need_ident)
    -> std::expected<EndpointRequest, std::string>;

/// XDP NodePort acceleration: put the bundle's XDP object for `ep`'s
/// zone on its interface in driver mode (replacing our previous one in
/// one step), or take ours off when the bundle has none for the zone,
/// and record the outcome in `ep.accel`. Never refuses the endpoint: a
/// driver without native XDP, or someone else's program on the hook,
/// leaves the tc programs doing everything, as without acceleration.
auto BindAccel(EndpointMgr& mgr, const ZoneBundleHandles& bundle,
               Endpoint& ep) -> void;

/// Take our XDP object off `ep`'s interface, if `ep` records one and it
/// is ours that is there.
auto UnbindAccel(EndpointMgr& mgr, const Endpoint& ep) -> void;

/// The `accelerate` section of the endpoint listing and status: per zone
/// that asks, whether it has an XDP object (and if not why), its
/// endpoints' states, and the tally (`kXdpStatNames`). Empty when no
/// zone asks.
auto AccelStatus(const EndpointMgr& mgr, const ZoneBundleHandles& bundle)
    -> nlohmann::json;

/// Attach (or relabel) one endpoint: write its identity, then put the
/// bundle's programs on both hooks. All or nothing: a refusal on the
/// second hook takes the first back off and restores the map.
///
/// An endpoint already attached under the same ifindex is relabelled
/// in place -- one map write, the programs untouched -- which is what
/// a pod's identity changing is. One attached under a different
/// ifindex is a veth that was deleted and made again with the same
/// name: the old record is dropped and this is a new attach.
///
/// IV-A3: with addresses, each goes into `addr_map` once the programs
/// are on; an address another endpoint owns is refused. A relabel
/// rewrites every address entry with the new identity.
auto AttachEndpoint(EndpointMgr& mgr, const ZoneBundleHandles& bundle,
                    EndpointIdentityMap* map, const EndpointRequest& req,
                    EndpointAddressMap* addr_map = nullptr)
    -> nlohmann::json;

/// Take the bundle's programs off an endpoint's hooks, then delete its
/// identity. Detaching one that is not attached is not an error; the
/// reply says so, so an agent can resend its state.
/// IV-A3: its addresses come out of `addr_map` first.
auto DetachEndpoint(EndpointMgr& mgr, EndpointIdentityMap* map,
                    const std::string& ifname,
                    EndpointAddressMap* addr_map = nullptr)
    -> nlohmann::json;

/// Every attached endpoint, with each hook asked of the kernel: is the
/// running bundle's program on it right now.
auto ListEndpoints(EndpointMgr& mgr, const ZoneBundleHandles& bundle)
    -> nlohmann::json;

/// What a rebind did.
struct EndpointRebindReport {
  uint32_t moved = 0;
  /// Endpoints dropped, each with why.
  std::vector<std::string> dropped;
};

/// Move every recorded endpoint onto `bundle`'s programs: write its
/// identity into `bundle`'s map, then replace the program on each hook
/// atomically. Called after a reload has loaded the new bundle and
/// before it closes the old one, and at a cold boot to adopt what a
/// previous `fd` left attached. An endpoint whose interface is gone
/// (or was made again: a different ifindex), whose zone the new bundle
/// no longer declares, or whose hook now holds someone else's program,
/// is taken off and dropped.
///
/// IV-A3: the addresses go into `bundle`'s address maps after the
/// programs, under the zone id the new bundle gives the zone.
auto RebindEndpoints(EndpointMgr& mgr, const ZoneBundleHandles& bundle,
                     EndpointIdentityMap* map,
                     EndpointAddressMap* addr_map = nullptr)
    -> EndpointRebindReport;

/// Detach every endpoint and remove the record. `fd` stopping.
auto DetachAllEndpoints(EndpointMgr& mgr, EndpointIdentityMap* map,
                        EndpointAddressMap* addr_map = nullptr) -> void;

/// Drop every endpoint recorded under `ifindex`: its addresses, its
/// identity and its record. Called when RTNETLINK says the interface
/// was deleted (f/link_watch.h), so nothing is detached from the
/// kernel -- the programs went with the device. Matched by ifindex,
/// never by name: a veth made again under the same name is a new
/// ifindex and keeps its record. Returns the names dropped.
auto DropEndpointsOnIfindex(EndpointMgr& mgr, EndpointIdentityMap* map,
                            EndpointAddressMap* addr_map, int ifindex,
                            std::string_view why = "its interface was "
                                                   "deleted")
    -> std::vector<std::string>;

/// Drop every endpoint whose interface is gone or was made again (a
/// different ifindex under the name): the rescan after a netlink
/// overflow, and the periodic backstop. Returns the names dropped.
auto PruneVanishedEndpoints(EndpointMgr& mgr, EndpointIdentityMap* map,
                            EndpointAddressMap* addr_map)
    -> std::vector<std::string>;

/// The endpoints whose interface is present and on which some hook the
/// bundle has a program for does not run it, asked of the kernel. What
/// `fctl health` refuses on: a pod fd has recorded and does not police.
auto UnpolicedEndpoints(const EndpointMgr& mgr,
                        const ZoneBundleHandles& bundle)
    -> std::vector<std::string>;

/// Read the record into `mgr.endpoints` (cold boot). False when there
/// is none or it does not parse.
auto ReadEndpointRecord(EndpointMgr& mgr) -> bool;

/// Write `mgr.endpoints` to the record (tmp + rename). False on failure.
auto WriteEndpointRecord(const EndpointMgr& mgr) -> bool;

/// The `endpoints` section of `fctl status`: the count, the mode, how
/// many tc programs the bundle loaded for its endpoints zones, and the
/// endpoints not policed right now (UnpolicedEndpoints) -- which is
/// what `fctl health` judges an endpoints-only node by.
auto EndpointStatus(const EndpointMgr& mgr, const ZoneBundleHandles& bundle)
    -> nlohmann::json;

}  // namespace f

#endif  // INCLUDE_F_ENDPOINTS_H_
