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

#ifndef INCLUDE_F_ENDPOINTS_H_
#define INCLUDE_F_ENDPOINTS_H_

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

/// One attached endpoint, as `fd` records it.
struct Endpoint {
  std::string ifname;
  int ifindex = 0;
  uint32_t ident = 0;
  std::string zone;
  TcMode mode = TcMode::kTcx;
  /// clsact only: `fd` created the qdisc on this interface and so may
  /// remove it at detach.
  bool created_qdisc = false;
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
  std::unique_ptr<TcKernel> tcx;
  std::unique_ptr<TcKernel> clsact;
  /// Injected for the tests; if_nametoindex otherwise. 0 means absent.
  std::function<int(const std::string&)> ifindex_of;
  /// Injected for the tests; TcxAvailable otherwise.
  std::function<bool()> tcx_available;

  /// The kernel for `m`, made on first use.
  auto Kernel(TcMode m) -> TcKernel&;
  /// The mode new attaches use.
  auto Mode() -> TcMode;
  /// The ifindex of `name`, or 0.
  auto IfIndex(const std::string& name) const -> int;
};

/// `{"ifname": ..., "ident": N, "zone": ...}`; `zone` optional when the
/// bundle declares exactly one endpoints zone.
struct EndpointRequest {
  std::string ifname;
  std::optional<uint64_t> ident;
  std::string zone;
};

/// Parse an attach or detach payload. `need_ident` for attach.
auto ParseEndpointRequest(std::string_view payload, bool need_ident)
    -> std::expected<EndpointRequest, std::string>;

/// Attach (or relabel) one endpoint: write its identity, then put the
/// bundle's programs on both hooks. All or nothing: a refusal on the
/// second hook takes the first back off and restores the map.
///
/// An endpoint already attached under the same ifindex is relabelled
/// in place -- one map write, the programs untouched -- which is what
/// a pod's identity changing is. One attached under a different
/// ifindex is a veth that was deleted and made again with the same
/// name: the old record is dropped and this is a new attach.
auto AttachEndpoint(EndpointMgr& mgr, const ZoneBundleHandles& bundle,
                    EndpointIdentityMap* map, const EndpointRequest& req)
    -> nlohmann::json;

/// Take the bundle's programs off an endpoint's hooks, then delete its
/// identity. Detaching one that is not attached is not an error; the
/// reply says so, so an agent can resend its state.
auto DetachEndpoint(EndpointMgr& mgr, EndpointIdentityMap* map,
                    const std::string& ifname) -> nlohmann::json;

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
auto RebindEndpoints(EndpointMgr& mgr, const ZoneBundleHandles& bundle,
                     EndpointIdentityMap* map) -> EndpointRebindReport;

/// Detach every endpoint and remove the record. `fd` stopping.
auto DetachAllEndpoints(EndpointMgr& mgr, EndpointIdentityMap* map)
    -> void;

/// Read the record into `mgr.endpoints` (cold boot). False when there
/// is none or it does not parse.
auto ReadEndpointRecord(EndpointMgr& mgr) -> bool;

/// Write `mgr.endpoints` to the record (tmp + rename). False on failure.
auto WriteEndpointRecord(const EndpointMgr& mgr) -> bool;

/// One line for `fctl status`: the count, the mode.
auto EndpointStatus(const EndpointMgr& mgr) -> nlohmann::json;

}  // namespace f

#endif  // INCLUDE_F_ENDPOINTS_H_
