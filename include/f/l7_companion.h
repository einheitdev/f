/// @file l7_companion.h
/// @brief The Layer 7 park's tc ingress companion: what fwd loads and
///        attaches beside each holding zone's XDP program.
///
/// f.planning/LAYER7_PHASE1.md milestone 7 (decision 10, finding 6). A
/// zone whose `@xdp` block holds flows for f-l7 passes two kinds of
/// segment up from XDP with a tag in the XDP metadata: a Fast Open SYN
/// the rules forwarded, whose data must come off (XDP has no checksum
/// helpers for that), and a pending flow's data segment met while f-l7
/// is gone in a zone that fails closed, which is answered with a RST
/// to each side (XDP cannot send two). The zone's companion, a
/// `sched_cls` program on the zone's ports' clsact ingress, does both
/// (fwl/fwl/l7_companion.py). XDP also overwrites a tagged segment's IP
/// length field, which the companion puts back: a port without its
/// companion drops such a segment in the stack, as the park dropped it
/// before the companion existed, and never forwards it unseen.
///
/// The bundle's manifest names each holding zone's companion
/// (`l7.companions`, read into `BundleAttachPlan` by bpf_loader.cc).
/// `LoadZoneBundle` attaches it to every port of the zone before the
/// zone's XDP program, so no tagged segment arrives at a port without
/// one; replaces it on a reload (one fixed handle and priority); takes
/// it off ports the new bundle holds no flows on; and `DetachZoneBundle`
/// takes it off at a stop. The lifecycle is here, against `TcIngress`,
/// so that it is testable without root (tests/test_l7_companion.cc).

#ifndef INCLUDE_F_L7_COMPANION_H_
#define INCLUDE_F_L7_COMPANION_H_

#include <expected>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

struct bpf_object;

namespace f {

/// One holding zone's companion, as the manifest names it: the object
/// (relative to the bundle directory) and its program.
struct L7CompanionSpec {
  std::string object;
  std::string program;
};

/// The `hook` of a holding zone in the manifest's `l7.zones` whose park
/// is in its endpoints zone's @tc_ingress object (fwl's milestone 5).
/// Such a park strips a Fast Open SYN and sends the fail-closed RSTs
/// itself, so it has no companion.
inline constexpr std::string_view kParkAtTcIngress = "tc_ingress";
/// ... and of one whose park is in its @tc_egress object, which holds
/// the box's own flows and needs no companion either.
inline constexpr std::string_view kParkAtTcEgress = "tc_egress";

/// The holding zones' companions from a manifest's `l7` section, by
/// zone, but for a zone whose park is at @tc_ingress. Empty for a bundle
/// that holds no flows, and for one compiled before the companion existed
/// (no `companions` key: its park drops a
/// Fast Open SYN and a fail-closed segment itself, and tags nothing).
/// An error, worded for the log, when a holding zone has no companion
/// or one that did not compile: such a park's tagged segments would
/// all be dropped, and Fast Open and fail-closed resets would silently
/// not work.
auto ParseL7Companions(const nlohmann::json& manifest)
    -> std::expected<std::map<std::string, L7CompanionSpec>, std::string>;

/// A program in the companion's slot of one port.
struct TcSlot {
  int ifindex = 0;
  int prog_fd = -1;
};

/// What attaching a companion asks of the kernel, on one port's clsact
/// ingress: an interface, so the lifecycle is testable with a fake.
class TcIngress {
 public:
  virtual ~TcIngress() = default;
  /// The clsact qdisc on `ifindex`: 1 when this call made it, 0 when
  /// it was there already, a negative errno otherwise.
  virtual auto EnsureQdisc(int ifindex) -> int = 0;
  /// The program in the port's companion slot (one fixed handle and
  /// priority), replacing what is there: 0, or a negative errno.
  virtual auto Attach(const TcSlot& slot) -> int = 0;
  /// The companion's slot emptied.
  virtual auto Detach(int ifindex) -> void = 0;
  /// The clsact qdisc removed, with every filter on it either way.
  virtual auto DestroyQdisc(int ifindex) -> void = 0;
};

/// The kernel's, through libbpf's `bpf_tc_*`.
auto KernelTcIngress() -> TcIngress&;

/// The companions a loaded bundle has: their objects (owned, closed by
/// `CloseL7Companions`), the ports they are on with the program on
/// each, and the ports whose clsact qdisc fwd made for them, which are
/// the only ones it may remove (the egress tracker's rule,
/// f/tc_egress.h: another's qdisc carries another's filters).
struct L7Companions {
  std::vector<::bpf_object*> objs;
  std::map<int, int> attached;
  std::set<int> created_qdisc;
};

/// `prog_fd` attached to each of `ifindexes`, recorded in `now`.
/// `previous` is the bundle being replaced, or null: ownership of a
/// qdisc it made carries over. On an error (worded for the log) `now`
/// says how far it got, for `RollbackL7Companions`.
auto AttachL7Companion(TcIngress& tc, const std::vector<int>& ifindexes,
                       int prog_fd, const L7Companions* previous,
                       L7Companions& now) -> std::optional<std::string>;

/// A failed load undone: the previous bundle's companion back on every
/// port `now` replaced it on, `now`'s taken off where there was none,
/// and the qdiscs this load made removed.
auto RollbackL7Companions(TcIngress& tc, const L7Companions& now,
                          const L7Companions* previous) -> void;

/// After a load that succeeded: the previous bundle's companions off
/// every port the new bundle has none on. A qdisc fwd made for one is
/// removed where the new bundle has no XDP program at all (`covered`),
/// and otherwise kept and still owned (the egress tracker may be on it).
auto RetireL7Companions(TcIngress& tc, const L7Companions& previous,
                        const std::set<int>& covered, L7Companions& now)
    -> void;

/// At a stop: every companion off, and the qdiscs fwd made for them.
auto DetachL7Companions(TcIngress& tc, const L7Companions& companions)
    -> void;

/// A loaded companion: its object (the caller's to close) and the
/// descriptor of its program.
struct LoadedL7Companion {
  ::bpf_object* obj = nullptr;
  int prog_fd = -1;
};

/// One companion object loaded onto the bundle's pinned maps
/// (`pin_root`: the park's tally and heartbeat map are pinned by name).
auto LoadL7Companion(const std::string& path, const std::string& pin_root,
                     const std::string& program)
    -> std::expected<LoadedL7Companion, std::string>;

/// The objects closed. Detaches nothing: on a reload the incoming
/// bundle's companions have replaced these in place.
auto CloseL7Companions(L7Companions& companions) -> void;

}  // namespace f

#endif  // INCLUDE_F_L7_COMPANION_H_
