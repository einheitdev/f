/// @file l7_host.h
/// @brief fwd's half of f-l7 (LAYER7_PHASE1.md milestone 4): it listens
/// on the handoff socket, makes f-l7's raw sockets, hands f-l7 the
/// bundle's park (f/l7/handoff.h), and reads the drop events f-l7 sends
/// back.
///
/// fwd keeps everything f-l7 needs a privilege for: the maps are its
/// bundle's, the raw sockets are made here with `SO_MARK`, and f-l7
/// gets descriptors. A handoff goes out when f-l7 connects and after
/// every load of a bundle that holds flows (`Offer`). The mark is also
/// written into `fwl_l7_cfg`, where the egress tracker reads it.

#ifndef INCLUDE_F_L7_HOST_H_
#define INCLUDE_F_L7_HOST_H_

#include <sys/types.h>

#include <array>
#include <cstdint>
#include <deque>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/bpf_loader.h"
#include "f/drop_events.h"
#include "f/flow_events.h"
#include "f/l7_gateway_host.h"
#include "f/l7_guard.h"
#include "f/l7_local.h"
#include "f/l7_status.h"
#include "f/l7_tables.h"
#include "f/l7_term.h"
#include "f/link_watch.h"

namespace f {

struct L7Settings {
  bool enabled = false;
  uint32_t mark = 0;
  std::string socket;
  /// The group allowed to connect; empty or unknown: owner only.
  std::string group;
  /// Hand f-l7 a packet socket too (fd.yaml `l7.link`), marked with
  /// `mark | link_mark` (`l7.link_mark`), and only behind the bundle's
  /// link guard (f/l7_guard.h), whose pins go under `pin_root`.
  bool link = true;
  uint32_t link_mark = 0x20000000;
  std::string pin_root = "/sys/fs/bpf/f";
  /// `proxy to` (f/l7_term.h): the mark the policy route reads, its
  /// table and rule, the listeners per family.
  L7TermSettings term;
};

/// Makes the link guard's attacher for a bundle's guard object (the
/// real one: `MakeBpfGuardAttacher`; a test's fake).
using GuardAttacherFactory = std::function<
    std::expected<std::unique_ptr<GuardAttacher>, std::string>(
        const std::string& object_path, const std::string& program,
        const std::string& pin_root)>;

/// Reads a file whole (the table files the ruleset names), or nothing.
using L7FileReader =
    std::function<std::optional<std::string>(const std::string& path)>;

/// The handoff document for a loaded bundle: the ruleset, the entries
/// of every table it names (read with `read`; one that cannot be read
/// is left out, which f-l7 refuses unless the table is writable), the
/// mark, the zones. Null when the bundle holds no flows or its
/// `l7.json` cannot be read.
auto L7OfferDocument(const ZoneBundleHandles& bundle,
                     const std::string& bundle_dir, uint32_t mark,
                     const L7FileReader& read) -> nlohmann::json;

/// A ruleset offered ahead of a reload (f/l7/handoff.h,
/// `kUpdateRuleset`): `bundle_dir`'s `l7.json` and the entries of every
/// table it names, read with `read`, as a handoff carries them. Null
/// when the bundle has no `l7.json`, or it cannot be read.
auto L7RulesetOffer(const std::string& bundle_dir, const L7FileReader& read)
    -> nlohmann::json;

/// The names of the tables a ruleset (`l7.json`, parsed) reads: what
/// f-l7 must be told of when they are written at runtime. Empty for
/// one that is not a ruleset.
auto L7TableNamesOf(const nlohmann::json& ruleset) -> std::set<std::string>;

/// A whole table update (f/l7/handoff.h): every table of `offer`'s
/// ruleset read again with `read`, and those whose text differs from
/// what `offer` holds put into `offer` (so the next f-l7 to connect is
/// handed them too) and into the update; with `all`, every table read
/// goes into the update, changed or not (what f-l7 asks for when it
/// refused a delta). Null when none goes in, or there is no offer. A
/// table that cannot be read is left as the offer has it: a runtime
/// write always writes the file.
auto L7TableUpdate(nlohmann::json* offer, const L7FileReader& read,
                   bool all = false) -> nlohmann::json;

/// The flow record of an allowed name notice (f/l7/report.h: verdict
/// `allow`), as the datapath's flow records are kept: the zone, the
/// deciding rule's block index, the interface, the client's tuple as
/// it sent it, the name. Nothing for a denied one (that is a drop
/// event), or one that cannot be read.
auto L7FlowRecordOf(const nlohmann::json& notice)
    -> std::optional<FlowRecord>;

/// The heartbeat f-l7 last wrote (`fwl_l7_cfg` slot 0, CLOCK_MONOTONIC
/// nanoseconds; 0 when never), or nullopt with no map.
auto ReadL7Heartbeat(int cfg_fd) -> std::optional<uint64_t>;

/// `fwl_l7_stats` summed over the CPUs, in `l7::kStatNames` order;
/// empty with no map or when it cannot be read.
auto ReadL7Datapath(int stats_fd) -> std::vector<uint64_t>;

/// A bundle's relabel programs, loaded on its conntrack maps
/// (fwl/fwl/l7_relabel.py): f-l7 runs them to relabel a decided flow's
/// entry in place after a reload (f/l7/decided.h, `SweepDecided`). A
/// descriptor -1 where the program is not there; `keep` holds the
/// loaded object for as long as the descriptors are handed.
struct RelabelPrograms {
  int fd4 = -1;
  int fd6 = -1;
  std::shared_ptr<void> keep;
};

/// Loads the relabel object at `object_path`, its maps the pinned
/// ones under `pin_root`; `programs` is the manifest's
/// `l7.relabel.programs` (`{"4": name, "6": name}`).
using RelabelLoader = std::function<std::expected<RelabelPrograms, std::string>(
    const std::string& object_path, const nlohmann::json& programs,
    const std::string& pin_root)>;

/// The `RelabelLoader` of the kernel (libbpf).
auto LoadBpfRelabel(const std::string& object_path,
                    const nlohmann::json& programs,
                    const std::string& pin_root)
    -> std::expected<RelabelPrograms, std::string>;

/// What fwd told the connected f-l7 of the proxy hold (f/l7/handoff.h's
/// `kUpdateProxyHold`), and so what fwd's exit leaves to it. The order
/// on the connection: the handoff as f-l7 connects (where a bundle is
/// loaded), f-l7's hello, then the update, with the sk_lookup link where
/// the bundle terminates flows; again whenever the link is another.
class L7HoldPeer {
 public:
  /// f-l7's hello, and whether it says it holds (`HelloHoldsProxy`).
  void Hello(bool holds) { holds_ = holds; }
  /// Whether an update is due, the link in force being of generation
  /// `gen` (`L7Lookup::Generation`): to an f-l7 that holds, when it is
  /// not the one sent last.
  [[nodiscard]] auto Due(uint64_t gen) const -> bool {
    return holds_ && !(sent_ && gen_ == gen);
  }
  /// An update went out, with the link or with none, of generation
  /// `gen`.
  void Sent(bool link, uint64_t gen) {
    sent_ = true;
    sent_link_ = link;
    gen_ = gen;
  }
  /// Whether f-l7 holds the listeners across fwd's restart: it said it
  /// does and was handed the link.
  [[nodiscard]] auto Held() const -> bool { return holds_ && sent_link_; }
  /// Whether fwd exiting (`kept`: with its datapath kept, `on_stop:
  /// keep`) leaves what the listeners queued to f-l7, which accepts it
  /// once the next fwd's handoff comes; else fwd resets it. Before the
  /// link went (an exit between the handoff and the hello's answer),
  /// f-l7 holds by the link of the fwd before, if any, whose program
  /// picks the old listeners, not these.
  [[nodiscard]] auto LeavesQueued(bool kept) const -> bool {
    return kept && Held();
  }
  /// The connection gone: nothing told.
  void Reset() { *this = L7HoldPeer{}; }

 private:
  bool holds_ = false;
  bool sent_ = false;
  bool sent_link_ = false;
  uint64_t gen_ = 0;
};

/// A test's fault point in f-l7's handoff (fwd's `--testing-die-at`,
/// never set otherwise): called with the point's name (`kL7FaultPoints`)
/// as fwd reaches it. True stops the host from sending f-l7 anything
/// more, as in an fwd whose exit has begun.
using L7FaultHook = std::function<bool(std::string_view point)>;
/// f-l7's connection accepted, nothing sent; the handoff sent; the
/// proxy-hold update sent with the sk_lookup link.
inline constexpr std::array<std::string_view, 3> kL7FaultPoints = {
    "accept", "handoff", "proxy_hold"};

class L7Host {
 public:
  L7Host() = default;
  L7Host(const L7Host&) = delete;
  auto operator=(const L7Host&) -> L7Host& = delete;
  L7Host(L7Host&&) = delete;
  auto operator=(L7Host&&) -> L7Host& = delete;
  ~L7Host();

  /// Listens and makes the raw sockets; nothing when not enabled.
  auto Start(const L7Settings& settings) -> std::expected<void, std::string>;
  /// Closes everything.
  void Stop();
  /// Stops and turns off: what `set l7 off` does at runtime.
  void Disable();

  [[nodiscard]] auto Enabled() const -> bool { return settings_.enabled; }

  /// What to hand f-l7 from the bundle just loaded: sent now to a
  /// connected f-l7, and to the next one that connects.
  void Offer(const ZoneBundleHandles& bundle, const std::string& bundle_dir);
  /// Before a reload attaches `bundle_dir`'s programs: its ruleset to a
  /// connected f-l7 that reads it (`L7RulesetOffer`), so the copies the
  /// new programs stamp are decided by it at once rather than when the
  /// handoff comes after the attach. True when it was sent.
  auto OfferAhead(const std::string& bundle_dir) -> bool;
  /// The interfaces an endpoints zone's onward leg from the node may
  /// leave by (`OnwardPorts`, f/l7_term.h): fwd's broker refuses a leg
  /// whose route goes anywhere else. Given again whenever the attached
  /// endpoints or the bundle change.
  void SetOnwardPorts(OnwardPorts ports) {
    broker_.SetOnwardPorts(std::move(ports));
  }

  /// Gateway API passthrough (f/l7_gateway_host.h): the routes f-agent
  /// sent (`Cmd::kSetGateway`), served by f-l7 while it is connected.
  auto SetGateway(const nlohmann::json& request)
      -> std::expected<void, std::string> {
    return gateway_.Set(request);
  }

  /// The descriptors the engine's loop polls; -1 when there is none.
  [[nodiscard]] auto ListenFd() const -> int { return listen_fd_; }
  [[nodiscard]] auto PeerFd() const -> int { return peer_fd_; }
  [[nodiscard]] auto DropsFd() const -> int { return drops_fd_; }

  /// The listening socket is readable: take the connection (it replaces
  /// an earlier one) and hand it the current offer.
  void OnListen();
  /// The peer's socket is readable: f-l7's hello (f/l7/handoff.h), the
  /// only thing it writes, or f-l7 went away.
  void OnPeer();
  /// The Gateway listeners' waits (`L7Gateway::Tick`), at `now_ns`
  /// (CLOCK_MONOTONIC); every turn of the engine's loop.
  void TickGateway(uint64_t now_ns) { gateway_.Tick(now_ns); }
  /// fwd exiting: the Gateway listeners let go of without resetting
  /// what they queued, for the f-l7 that holds them and the next fwd
  /// (`L7Gateway::Release`). Before `Stop`.
  void ReleaseGateway() { gateway_.Release(); }
  /// fwd exiting with its datapath kept (`on_stop: keep`): `proxy to`'s
  /// policy routes are left in place, as a SIGKILL leaves them (a
  /// terminated flow's packets otherwise go on as forwarded ones,
  /// around the proxy), and where the connected f-l7 holds the
  /// listeners across fwd's restart (it was handed the sk_lookup link,
  /// f/l7/handoff.h's `kUpdateProxyHold`) what they queued is left for
  /// it, not reset. Before `Stop`.
  void ReleaseTerminate() { release_term_ = true; }
  /// A test's fault points (`L7FaultHook`); none by default.
  void SetFaultHook(L7FaultHook hook) { fault_ = std::move(hook); }
  /// Every datagram waiting (f/l7/report.h): drop events decoded into
  /// `out`, f-l7's report and the names of decided flows kept here.
  /// `now_ns` (CLOCK_MONOTONIC) is when a report counts as received.
  /// Returns the count of datagrams refused.
  auto DrainDrops(std::vector<DropRecord>* out, uint64_t now_ns) -> size_t;

  /// For status: connected or not, handoffs sent, the last error.
  [[nodiscard]] auto Status() const -> nlohmann::json;

  /// Runtime writes changed table `name` (one the offered ruleset
  /// reads), which now holds `size` entries: the changes are kept for
  /// the next `FlushTables` (f/l7_tables.h).
  void NoteTables(const std::string& name, size_t size,
                  std::vector<L7Change> changes);
  /// Sends a connected f-l7 what the tables' changes call for, if one
  /// is due at `now_ns` (CLOCK_MONOTONIC): a delta, or the tables
  /// whole. True when something was sent.
  auto FlushTables(uint64_t now_ns) -> bool;
  /// Nanoseconds until `FlushTables` has something to send; nothing
  /// when nothing is pending.
  [[nodiscard]] auto TablesDueIn(uint64_t now_ns) const
      -> std::optional<uint64_t> {
    return tables_.DueIn(now_ns);
  }
  /// The tables the offered ruleset reads, by name.
  [[nodiscard]] auto TableNames() const -> const std::set<std::string>& {
    return table_names_;
  }
  /// Some zone of the offered ruleset records allowed names
  /// (`l7_names = all`), so `flows` has records to give.
  [[nodiscard]] auto RecordsNames() const -> bool;
  /// The flow records of allowed names received since the last call.
  auto TakeFlowRecords() -> std::vector<FlowRecord>;
  /// Flow records let go because fwd did not take them in time.
  [[nodiscard]] auto FlowRecordsDropped() const -> uint64_t {
    return flows_dropped_;
  }

  /// f-l7's last report and the one before, for `show l7`.
  [[nodiscard]] auto LastReport() const -> const std::optional<L7Sample>& {
    return last_;
  }
  [[nodiscard]] auto ReportBefore() const
      -> const std::optional<L7Sample>& {
    return before_;
  }
  /// The names of decided flows, `{<L7FlowKey>: <notice>}`, the most
  /// recent `kNamesKept` of them.
  [[nodiscard]] auto Names() const -> const nlohmann::json& {
    return names_;
  }
  /// `L7ZonesOf` the ruleset last offered; empty when it held nothing.
  [[nodiscard]] auto Zones() const -> const nlohmann::json& {
    return zones_;
  }
  [[nodiscard]] auto Unreadable() const -> uint64_t { return unreadable_; }

  /// Takes one datagram from f-l7 that is not a drop event: a report
  /// or a name. False when it is neither, or cannot be read.
  auto TakeDatagram(std::span<const uint8_t> bytes, uint64_t now_ns) -> bool;

  static constexpr size_t kNamesKept = 4096;
  /// Flow records held between two of fwd's turns, at most.
  static constexpr size_t kFlowsPending = 4096;

  /// The link guard's interface watch, for poll(2); -1 when none.
  [[nodiscard]] auto GuardLinkFd() const -> int { return links_.Fd(); }
  /// Interfaces that appeared or went: the guard follows them, and a
  /// deleted one leaves `fwl_l7_inject` (`inject_fd`, -1: none;
  /// `ForgetDeletedInjectPorts`).
  void OnGuardLinks(int inject_fd);
  /// What `OnGuardLinks` does with what it read (tests).
  void OnGuardLinkEvents(const LinkDrain& drain, int inject_fd,
                         const InjectPortOps& ops);
  /// The link guard's attacher factory (tests).
  void SetGuardAttacherFactory(GuardAttacherFactory factory) {
    guard_factory_ = std::move(factory);
  }
  /// The relabel programs' loader (tests).
  void SetRelabelLoader(RelabelLoader loader) {
    relabel_loader_ = std::move(loader);
  }

 private:
  void SendOffer();
  /// The test's fault point `point` reached: whether the hook stopped
  /// the handoff there (and every one after).
  auto Fault(std::string_view point) -> bool;
  /// To an f-l7 whose hello said it holds (`HelloHoldsProxy`): the
  /// sk_lookup link, or none, whenever it is not the one sent last.
  void SendProxyHold();
  void DropPeer();
  /// What f-l7 says it refused, from `before` to `now` (its "FL7T"
  /// `refused`, f/l7/refusal.h): logged once, and kept as the last
  /// error.
  void SayRefusal(const nlohmann::json& before,
                  const nlohmann::json& now);
  /// `proxy to`: the listeners, routes and sk_lookup program a bundle
  /// that terminates flows needs (`manifest` is its `l7` section), or
  /// all of them gone for one that does not. Adds the listeners to the
  /// offer. False, with `last_error_` set, where it could not.
  auto OfferTerminate(const ZoneBundleHandles& bundle,
                      const std::string& bundle_dir) -> bool;
  void StopTerminate();
  /// Loads the bundle's relabel programs and adds them to the offer;
  /// none where the bundle has none, or they did not load (f-l7 then
  /// writes a relabelled entry whole, as before them).
  void OfferRelabel(const ZoneBundleHandles& bundle,
                    const std::string& bundle_dir);
  /// Loads the bundle's link guard; true when f-l7 may be handed the
  /// packet socket.
  auto LoadGuard(const ZoneBundleHandles& bundle,
                 const std::string& bundle_dir) -> bool;

  L7LinkGuard guard_;
  L7Gateway gateway_;
  L7Listeners listeners_;
  L7Routes routes_{KernelNetlink()};
  L7Lookup lookup_;
  L7Broker broker_;
  /// The loaded ruleset's `mode = transparent` upstreams.
  std::vector<l7::ProxyAddr> transparent_;
  /// f-l7's end of the broker pair, handed with the offer.
  int peer_broker_fd_ = -1;
  bool terminating_ = false;
  uint64_t drained_ = 0;
  /// The connected f-l7's hello said it holds (`SendProxyHold`); the
  /// link generation sent it (`L7Lookup::Generation`), whether that
  /// carried a link, and whether one was sent at all.
  L7HoldPeer hold_peer_;
  /// The test's fault hook, and whether it stopped the handoff.
  L7FaultHook fault_;
  bool faulted_ = false;
  /// `ReleaseTerminate` was called.
  bool release_term_ = false;
  LinkWatch links_;
  GuardAttacherFactory guard_factory_ = MakeBpfGuardAttacher;
  RelabelLoader relabel_loader_ = LoadBpfRelabel;
  RelabelPrograms relabel_;

  L7Settings settings_;
  int listen_fd_ = -1;
  int peer_fd_ = -1;
  /// When a message f-l7 began first waited for its rest; 0: none.
  uint64_t partial_since_ns_ = 0;
  int drops_fd_ = -1;
  int peer_drops_fd_ = -1;
  int raw4_ = -1;
  int raw6_ = -1;
  int link_ = -1;
  nlohmann::json offer_;
  std::vector<std::pair<std::string, int>> offer_fds_;
  uint64_t handoffs_ = 0;
  uint64_t connections_ = 0;
  std::string last_error_;
  std::optional<L7Sample> last_;
  std::optional<L7Sample> before_;
  nlohmann::json names_ = nlohmann::json::object();
  std::deque<std::string> name_order_;
  nlohmann::json zones_ = nlohmann::json::array();
  uint64_t unreadable_ = 0;
  std::set<std::string> table_names_;
  /// The connected f-l7 reads a ruleset offered ahead of a reload
  /// (said in its "FL7T"); and how many were sent.
  bool offers_ahead_ok_ = false;
  uint64_t offers_ahead_ = 0;
  L7TableSender tables_;
  uint64_t table_updates_ = 0;
  std::vector<FlowRecord> flows_;
  uint64_t flows_dropped_ = 0;
};

}  // namespace f

#endif  // INCLUDE_F_L7_HOST_H_
