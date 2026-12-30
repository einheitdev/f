/// @file l7_term.h
/// @brief fwd's half of `proxy to` (LAYER7_REDESIGN.md § 12): what a
/// terminated flow needs a capability for, which f-l7 has not.
///
/// - **The listeners** (`MakeListeners`): one reuseport group per
///   family, `IP_TRANSPARENT` (so an accepted socket answers from the
///   address the client asked for, which is not the box's), f-l7's
///   mark (so the egress programs pass its segments as judged), bound
///   to a loopback port nobody connects to; handed to f-l7, one of each
///   family per worker.
/// - **The sk_lookup program** (`L7Lookup`, fwl/fwl/l7_lookup.py),
///   loaded from the bundle on the pinned conntrack and the box's
///   addresses, its listener map filled with the groups' first
///   sockets, attached to the network namespace.
/// - **The policy routes** (`L7Routes`): `ip rule fwmark <mark>/<mark>
///   lookup <table>` and `local 0.0.0.0/0 dev lo` and `local ::/0 dev
///   lo` in that table, so that a packet the tc companion marked is the
///   box's own.
/// - **The broker** (`L7Broker`, f/l7/broker.h): the far legs of a
///   terminated flow, opened and connected here, only for a tuple
///   conntrack holds as TERMINATE: the onward leg to the tuple's own
///   destination (from the client's address, or from the source the
///   zone's rewrites would give the flow, with a TERMINATE entry and a
///   held NAT reply key of its own, or, for an endpoints zone's flow,
///   from the node's own address), and the leg to an upstream the
///   loaded ruleset declares.
#ifndef INCLUDE_F_L7_TERM_H_
#define INCLUDE_F_L7_TERM_H_

#include <sys/types.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/l7/broker.h"
#include "f/l7_abi.h"
#include "f/types.h"

struct bpf_object;
struct bpf_link;

namespace f {

/// fd.yaml's `l7` settings for `proxy to`.
struct L7TermSettings {
  /// The skb mark bit the tc companion gives a terminated flow's
  /// packets, and the policy route reads (`l7.terminate_mark`).
  uint32_t terminate_mark = 0x40000000;
  /// The routing table the local routes go in (`l7.terminate_table`),
  /// and the rule's priority (`l7.terminate_rule_priority`).
  uint32_t table = 247;
  uint32_t rule_priority = 2470;
  /// Listeners of each family: one per f-l7 worker
  /// (`l7.terminate_workers`).
  uint32_t workers = 2;
};

/// One family's listeners, a reuseport group: `fds[0]` is the one the
/// sk_lookup program answers with, and the kernel picks among them.
struct L7Listeners {
  std::vector<int> v4;
  std::vector<int> v6;
  /// Every descriptor closed.
  void Close();
};

/// `count` listeners of `family` (4 or 6), as above, with `mark`. An
/// IPv6 group on a box without IPv6 fails; the caller goes on with
/// IPv4's alone.
auto MakeListenerGroup(int family, uint32_t mark, uint32_t count)
    -> std::expected<std::vector<int>, std::string>;

/// Takes every connection queued on `listeners` and resets it: what a
/// terminated flow f-l7 never accepted gets, when f-l7 is gone. Returns
/// how many.
auto DrainListeners(std::span<const int> listeners) -> size_t;

/// A netlink request, as bytes, for the tests.
using NetlinkBytes = std::vector<uint8_t>;

/// `ip [-6] rule add fwmark <mark>/<mark> lookup <table> pref <prio>`
/// (`add`) or `del`, of family AF_INET or AF_INET6.
auto RuleMessage(int af, bool add, uint32_t mark, uint32_t table,
                 uint32_t priority, uint32_t seq) -> NetlinkBytes;

/// `ip [-6] route replace local 0.0.0.0/0 dev lo table <table>` (`add`)
/// or `del`, `::/0` for AF_INET6.
auto LocalRouteMessage(int af, bool add, uint32_t table, uint32_t seq)
    -> NetlinkBytes;

/// Sends one netlink request and waits for its acknowledgment: 0 or a
/// negative errno. A function so the routes are testable without
/// rtnetlink.
using NetlinkTalk = std::function<int(const NetlinkBytes&)>;

/// rtnetlink's own.
auto KernelNetlink() -> NetlinkTalk;

/// A transparent upstream's reply rule: `ip [-6] rule add iif lo from
/// <addr> ipproto tcp sport <port> lookup <table> pref <priority>`
/// (`add`) or `del`. It matches only what the box itself sends from
/// the upstream's own address and port (`iif lo` is every locally
/// made packet's input interface in a route lookup): a proxy on the
/// box answering a leg fwd connected from a client's address, whose
/// replies the table's local route then delivers to that leg's socket
/// instead of out to the client.
auto ProxyRuleMessage(const l7::ProxyAddr& up, bool add, uint32_t table,
                      uint32_t priority, uint32_t seq) -> NetlinkBytes;

/// A rule of `af` at `priority` in `table`, whatever it matches, taken
/// out (`ip rule del pref <priority> lookup <table>`): what clears the
/// reply rules a daemon before this one left.
auto RuleAtMessage(int af, uint32_t table, uint32_t priority, uint32_t seq)
    -> NetlinkBytes;

/// The policy routes that make a marked packet local, and the reply
/// rules of the transparent upstreams.
class L7Routes {
 public:
  /// The reply rules' priority, after the mark's (`rule_priority`).
  static constexpr uint32_t kProxyRuleOffset = 1;
  /// At most this many stale reply rules are cleared at a time.
  static constexpr int kMaxStaleRules = 4096;

  explicit L7Routes(NetlinkTalk talk) : talk_(std::move(talk)) {}

  /// In place for both families (IPv6 only where the box has it):
  /// idempotent. The error of the first IPv4 step that failed.
  auto Ensure(const L7TermSettings& s) -> std::expected<void, std::string>;
  /// The reply rules of exactly `transparent` (once `Ensure` has put
  /// the table in place): those of upstreams no longer named taken out,
  /// new ones added. The first `Ensure`, or `Remove` before any, takes
  /// out every rule at the reply rules' priority in the table, which a
  /// daemon before this one may have left. The upstreams whose rule
  /// failed, by error.
  auto SetProxies(const std::vector<l7::ProxyAddr>& transparent)
      -> std::vector<std::string>;
  /// Taken out, where this daemon put them, the reply rules with them.
  void Remove();
  [[nodiscard]] auto Installed() const -> bool { return installed_; }
  /// The upstreams whose reply rules are in place.
  [[nodiscard]] auto Proxies() const -> const std::vector<l7::ProxyAddr>& {
    return proxies_;
  }

 private:
  void ClearProxyRules();

  NetlinkTalk talk_;
  bool installed_ = false;
  bool cleared_ = false;
  L7TermSettings at_;
  std::vector<l7::ProxyAddr> proxies_;
  uint32_t seq_ = 1;
};

/// The sk_lookup program of a bundle that terminates flows, loaded and
/// attached to this network namespace.
class L7Lookup {
 public:
  L7Lookup() = default;
  L7Lookup(const L7Lookup&) = delete;
  L7Lookup(L7Lookup&&) = delete;
  auto operator=(const L7Lookup&) -> L7Lookup& = delete;
  auto operator=(L7Lookup&&) -> L7Lookup& = delete;
  ~L7Lookup() { Close(); }

  /// Loads `object_path` with the bundle's pins under `pin_root`, puts
  /// `listen4` and `listen6` (-1: none) into its listener map, and
  /// attaches it, replacing one this daemon attached before: in the
  /// same link where the kernel updates it (so a descriptor of the link
  /// f-l7 holds goes on naming the program in force), else by a new
  /// link attached before the old one is destroyed.
  auto Load(const std::string& object_path, const std::string& program,
            const std::string& pin_root, int listen4, int listen6)
      -> std::expected<void, std::string>;
  /// Detached and closed.
  void Close();
  [[nodiscard]] auto Attached() const -> bool { return link_ != nullptr; }
  /// The link's descriptor (fwd's; -1 with none): what f-l7 is handed
  /// to keep the program attached while fwd is away (f/l7/handoff.h's
  /// `kUpdateProxyHold`).
  [[nodiscard]] auto LinkFd() const -> int;
  /// Counts the links this daemon attached or closed: changed whenever
  /// `LinkFd` names another link, or none.
  [[nodiscard]] auto Generation() const -> uint64_t { return generation_; }

 private:
  bpf_object* obj_ = nullptr;
  bpf_link* link_ = nullptr;
  uint64_t generation_ = 0;
};

/// A TERMINATE entry's onward source (`fwl_l7_term_up`): the IPv4
/// address, network order, the zone's rewrites would have given the
/// flow; 0 for none. Its first two bytes are in `l7_guard`, the last
/// two in `l7_released`.
auto OnwardSource(const ConnValue& v) -> uint32_t;

/// The flow's conntrack entry (TCP), where it is TERMINATE: the
/// broker's check. A function so it is testable without maps.
using TerminatedLookup =
    std::function<std::optional<ConnValue>(const l7::Tuple& flow)>;

/// The lookup over the conntrack maps' descriptors (-1: no such map).
auto ConntrackTerminated(int ct4_fd, int ct6_fd) -> TerminatedLookup;

/// The onward leg's socket: TCP of the tuple's family, non-blocking,
/// `IP_TRANSPARENT`, `mark`, `SO_REUSEADDR`, bound to `at`'s source
/// address and port (0: one the kernel picks). The socket or an errno.
auto MakeTransparentSocket(const l7::Tuple& at, uint32_t mark)
    -> std::expected<int, int>;

/// Starts `fd`'s connect to `to`'s destination: 0 (or in progress), or
/// an errno.
auto StartConnect(int fd, const l7::Tuple& to) -> int;

/// The port `fd` is bound to, or 0.
auto LocalPort(int fd) -> uint16_t;

/// A non-blocking TCP socket from the box to `up`, connecting, or an
/// errno.
auto OpenProxy(const l7::ProxyAddr& up) -> std::expected<int, int>;

/// What an endpoints zone's onward leg from the node may reach (a
/// Kubernetes node's pods): only a destination the node's masquerade
/// would have given the node's address anyway, so that a connection
/// f-l7 connects onward reaches nothing the pod could not have reached
/// as the node. Learnt from fwd's own bundle (the manifest's
/// `terminate.onward`, the agent's tables), never from f-l7.
struct OnwardRanges {
  /// Whether a masquerading endpoints zone translates the family.
  bool masq4 = false;
  bool masq6 = false;
  /// The maps (cidr4, cidr6 tries) of the ranges it leaves untranslated:
  /// the cluster's own (every node's pod range and address, the
  /// operator's `cluster-cidrs`).
  std::vector<int> keep4;
  std::vector<int> keep6;
  /// The box's own addresses (`fwl_l7_local4`, `fwl_l7_local6`), -1 for
  /// none.
  int local4 = -1;
  int local6 = -1;
};

/// A destination no onward leg from the node reaches whatever the
/// masquerade says: unspecified, loopback, link-local (169.254.0.0/16,
/// fe80::/10, where a node's metadata service listens), multicast and
/// broadcast, IPv4-mapped IPv6.
auto OnwardNeverFromNode(const l7::Tuple& flow) -> bool;

/// How the ranges are read: whether `addr` (of `family`, 4 or 6) is in
/// the trie `fd`, or in the address map `fd`. Functions so the check is
/// testable without maps.
struct OnwardLookups {
  std::function<bool(int fd, int family, const std::array<uint8_t, 16>&)>
      in_trie;
  std::function<bool(int fd, int family, const std::array<uint8_t, 16>&)>
      in_local;
};

/// The kernel maps'.
auto KernelOnwardLookups() -> OnwardLookups;

/// Whether `flow`'s destination may be reached by an onward leg from the
/// node: its family masqueraded, and the destination in none of the
/// ranges the masquerade leaves alone, not the node's own, and not one
/// `OnwardNeverFromNode` names. A range whose map is missing refuses.
auto OnwardAllowed(const l7::Tuple& flow, const OnwardRanges& r,
                   const OnwardLookups& lk) -> bool;

/// The ranges a bundle's manifest (`l7`) names for its onward legs
/// (`terminate.onward`: the masquerade tables of each family), with
/// `fd_of(table)` the table's map (-1: none, which then refuses every
/// destination of its family) and the box's own address maps.
auto OnwardRangesOf(const nlohmann::json& manifest,
                    const std::function<int(const std::string&)>& fd_of,
                    int local4, int local6) -> OnwardRanges;

/// The interfaces an endpoints zone's onward leg from the node may
/// leave by, per family: those attached to an endpoints zone that
/// masquerades the family (the uplink), where the masquerade the leg
/// stands in for would have given the destination the node's address.
/// Never a pod's veth, the tunnel or WireGuard, which reach cluster
/// addresses the ranges may miss (another node's address the API does
/// not list).
struct OnwardPorts {
  std::set<int> v4;
  std::set<int> v6;
  auto operator==(const OnwardPorts&) const -> bool = default;
};

/// The ports of the zones a bundle's manifest (`l7`) names for its
/// onward legs (`terminate.onward`'s `zones` and `zones6`), among
/// `endpoints` (each attached endpoint's zone and ifindex). A bundle
/// that names none has none, and every leg is refused.
auto OnwardPortsOf(const nlohmann::json& manifest,
                   const std::vector<std::pair<std::string, int>>& endpoints)
    -> OnwardPorts;

/// The kernel's route for an onward leg's destination: its type
/// (`RTN_UNICAST`, `RTN_LOCAL`, ...) and the interface it leaves by.
struct OnwardRoute {
  uint8_t type = 0;
  int oif = 0;
};

/// How the route is asked: as the leg's own socket would be routed (an
/// output lookup, no source, no mark). nullopt where there is none.
using RouteLookup =
    std::function<std::optional<OnwardRoute>(const l7::Tuple& flow)>;

/// The route of a `RTM_GETROUTE` answer (a `RTM_NEWROUTE`), or nullopt
/// for an error or anything else.
auto ParseRouteAnswer(std::span<const uint8_t> answer)
    -> std::optional<OnwardRoute>;

/// The `RTM_GETROUTE` request for `flow`'s destination.
auto RouteRequest(const l7::Tuple& flow, uint32_t seq) -> NetlinkBytes;

/// The kernel's: `RTM_GETROUTE` over rtnetlink.
auto KernelRouteLookup() -> RouteLookup;

/// Whether `flow`'s onward leg from the node routes as it should: a
/// unicast route out of one of `ports` of its family. No route, a
/// local, blackhole or unreachable one, or one into any other interface
/// refuses.
auto OnwardRouteAllowed(const l7::Tuple& flow, const OnwardPorts& ports,
                        const RouteLookup& lk) -> bool;

/// Whether the proxy's replies on a transparent upstream's leg for
/// `flow` come back to the box: the upstream is the box's own (a
/// `local` route; the reply rule catches them), or the kernel routes the
/// leg out of one of `reply_ports` (a port with the tc companion, where
/// the leg's TERMINATE entry sends them up) and not out of the port the
/// client's own address is routed by (a proxy on the client's segment
/// would answer the client directly). No route, or any other, refuses.
auto ProxyRouteAllowed(const l7::Tuple& flow, const l7::ProxyAddr& up,
                       const std::set<int>& reply_ports,
                       const RouteLookup& lk) -> bool;

/// The leg to a transparent upstream for `flow`: from the client's
/// address and port to the upstream's.
auto TransparentLeg(const l7::Tuple& flow, const l7::ProxyAddr& up)
    -> l7::Tuple;

/// What claiming a leg's tuple in conntrack found: no entry, made
/// TERMINATE now; a TERMINATE entry already (an earlier leg on the same
/// tuple, live or ending), kept; another flow's entry, left alone.
enum class LegClaim : uint8_t { kMade, kKept, kTaken };

/// The claim of a transparent upstream's leg over the conntrack maps'
/// descriptors (-1: none of that family): a TERMINATE entry for the
/// leg's tuple (`zone` its `l7_base`), so the proxy's replies go up to
/// the box and the link guard lets the leg out; and its taking out.
auto MapLegClaim(int ct4_fd, int ct6_fd)
    -> std::pair<std::function<LegClaim(const l7::Tuple&, uint32_t)>,
                 std::function<void(const l7::Tuple&)>>;

/// An endpoints zone's onward leg: a non-blocking TCP socket from the
/// box's own address (a port and address the kernel picks, no mark:
/// the node's own connection, as the proxy leg is) to `flow`'s
/// destination, connecting, or an errno.
auto OpenFromNode(const l7::Tuple& flow) -> std::expected<int, int>;

/// Destroys the TIME_WAIT socket whose local end is `flow`'s source
/// and remote its destination (inet_diag, SOCK_DESTROY): 0, ENOENT when
/// none on the tuple is in TIME_WAIT, or an errno.
auto DestroyTimeWait(const l7::Tuple& flow) -> int;

/// What the broker does to the kernel: the defaults are the kernel's.
struct BrokerOps {
  std::function<std::expected<int, int>(const l7::Tuple&, uint32_t)>
      transparent = MakeTransparentSocket;
  std::function<int(int, const l7::Tuple&)> connect = StartConnect;
  std::function<uint16_t(int)> local_port = LocalPort;
  std::function<int(const l7::Tuple&)> destroy = DestroyTimeWait;
  std::function<std::expected<int, int>(const l7::ProxyAddr&)> proxy =
      OpenProxy;
  std::function<std::expected<int, int>(const l7::Tuple&)> from_node =
      OpenFromNode;
};

/// What the broker reads and writes of the datapath's state, and of the
/// loaded ruleset.
struct BrokerState {
  /// The flow's TERMINATE entry.
  TerminatedLookup terminated;
  /// Whether the loaded ruleset declares `up`.
  std::function<bool(const l7::ProxyAddr&)> upstream;
  /// An onward leg from a rewritten source (`leg`, its source the
  /// leg's own address and port): its TERMINATE entry (`zone` its
  /// `l7_base`), so the replies go up to the box, and its reply key
  /// held in the NAT's table (`kFwlNatHeld`). False, with nothing
  /// left, where either is taken: another port is tried.
  std::function<bool(const l7::Tuple& leg, uint32_t zone)> claim;
  /// Both taken out again (a connect that failed at once).
  std::function<void(const l7::Tuple& leg)> unclaim;
  /// Whether a TERMINATE entry's zone (its `l7_base`) connects onward
  /// from the node's own address: an endpoints zone's (a Kubernetes
  /// node's pods), where a leg from the pod's address would have its
  /// replies forwarded to the pod, never to f-l7.
  std::function<bool(uint32_t zone)> from_node;
  /// Whether such a leg may reach the flow's destination
  /// (`OnwardAllowed`); refused (EPERM) where absent or false.
  std::function<bool(const l7::Tuple& flow)> onward_allowed;
  /// Whether its route leaves as it should (`OnwardRouteAllowed`),
  /// asked once the range allows it; refused (`l7::kOnwardRouteRefused`)
  /// where absent or false.
  std::function<bool(const l7::Tuple& flow)> onward_route;
  /// Told of each leg from the node refused so, by either check.
  std::function<void()> refused_onward;
  /// Told of each refused by its route, besides.
  std::function<void()> refused_onward_route;
  /// Whether the loaded ruleset (fwd's copy) says `up` is `mode =
  /// transparent`: its leg leaves from the client's address.
  std::function<bool(const l7::ProxyAddr&)> transparent;
  /// Whether such a leg's replies come back (`ProxyRouteAllowed`);
  /// refused (`l7::kProxyRouteRefused`) where absent or false.
  std::function<bool(const l7::Tuple& flow, const l7::ProxyAddr& up)>
      proxy_route;
  /// The leg's TERMINATE entry (`MapLegClaim`), and its taking out where
  /// the claim made it and the connect failed.
  std::function<LegClaim(const l7::Tuple& leg, uint32_t zone)> claim_leg;
  std::function<void(const l7::Tuple& leg)> unclaim_leg;
  /// Told of each transparent leg refused (family, route, tuple).
  std::function<void()> refused_proxy;
};

/// How many ports an onward leg from a rewritten source is tried on.
inline constexpr int kClaimTries = 8;

/// The claim over the maps' descriptors: `conntrack` and `fwl_nat`
/// (IPv4: the XDP NAT translates nothing else).
auto MapClaim(int ct4_fd, int nat_fd)
    -> std::pair<std::function<bool(const l7::Tuple&, uint32_t)>,
                 std::function<void(const l7::Tuple&)>>;

/// One request answered: the reply, and the socket to send with it
/// (-1 for none), which the caller closes once sent.
auto AnswerBroker(const l7::BrokerRequest& req, const BrokerState& state,
                  const BrokerOps& ops, uint32_t mark, int* fd)
    -> l7::BrokerReply;

/// The upstreams a ruleset (l7-ruleset.schema.json) declares.
auto UpstreamsOf(const nlohmann::json& ruleset) -> std::vector<l7::ProxyAddr>;

/// Of those, the ones whose `mode` is `transparent`.
auto TransparentUpstreamsOf(const nlohmann::json& ruleset)
    -> std::vector<l7::ProxyAddr>;

/// The ids of the zones whose park a bundle's manifest (`l7`) puts at a
/// tc hook: an endpoints zone's, whose onward legs leave from the node's
/// own address (`BrokerState::from_node`).
auto FromNodeZones(const nlohmann::json& manifest) -> std::vector<uint32_t>;

/// fwd's end of the broker pair, answered on a thread of its own so
/// that a request never waits for the engine's loop.
class L7Broker {
 public:
  L7Broker() = default;
  L7Broker(const L7Broker&) = delete;
  L7Broker(L7Broker&&) = delete;
  auto operator=(const L7Broker&) -> L7Broker& = delete;
  auto operator=(L7Broker&&) -> L7Broker& = delete;
  ~L7Broker() {
    Stop();
    SetMaps(-1, -1, -1);
    SetOnward(OnwardRanges{});
  }

  /// Serves `sock` (owned from here) until Stop or its end.
  void Start(int sock, uint32_t mark, BrokerOps ops = {});
  void Stop();
  /// The maps the check and the claims read and write, replaced at
  /// every load: `conntrack`, `conntrack6`, `fwl_nat` (-1: none).
  void SetMaps(int ct4_fd, int ct6_fd, int nat_fd = -1);
  /// The upstreams the loaded ruleset declares.
  void SetUpstreams(std::vector<l7::ProxyAddr> upstreams);
  /// The zones (by id) whose terminated connections are connected
  /// onward from the node's own address (`BrokerState::from_node`): the
  /// bundle's parks at a tc hook.
  void SetFromNode(std::vector<uint32_t> zones);
  /// What those legs may reach (`OnwardRanges`); its descriptors are
  /// duplicated here, and the caller keeps its own.
  void SetOnward(const OnwardRanges& ranges);
  /// The interfaces they may leave by (`OnwardPorts`), as the
  /// endpoints attached now say.
  void SetOnwardPorts(OnwardPorts ports);
  /// The upstreams the loaded ruleset says are `mode = transparent`.
  void SetTransparent(std::vector<l7::ProxyAddr> upstreams);
  /// The ports a transparent upstream's replies may come back by: those
  /// with the tc companion.
  void SetReplyPorts(std::set<int> ports);
  /// Transparent legs refused (family, route, tuple).
  [[nodiscard]] auto RefusedProxy() const -> uint64_t {
    return refused_proxy_.load();
  }
  [[nodiscard]] auto Served() const -> uint64_t { return served_.load(); }
  [[nodiscard]] auto Refused() const -> uint64_t { return refused_.load(); }
  /// Onward legs from the node refused for their destination.
  [[nodiscard]] auto RefusedOnward() const -> uint64_t {
    return refused_onward_.load();
  }
  /// Of those, the ones refused for their route.
  [[nodiscard]] auto RefusedOnwardRoute() const -> uint64_t {
    return refused_onward_route_.load();
  }

 private:
  void Run();

  int sock_ = -1;
  uint32_t mark_ = 0;
  BrokerOps ops_;
  std::thread thread_;
  std::atomic<bool> stop_{false};
  std::mutex mu_;
  int ct4_ = -1;
  int ct6_ = -1;
  int nat_ = -1;
  std::vector<l7::ProxyAddr> upstreams_;
  std::vector<uint32_t> from_node_;
  OnwardRanges onward_;
  OnwardPorts onward_ports_;
  std::vector<l7::ProxyAddr> transparent_;
  std::set<int> reply_ports_;
  std::atomic<uint64_t> refused_proxy_{0};
  std::atomic<uint64_t> refused_onward_{0};
  std::atomic<uint64_t> refused_onward_route_{0};
  std::atomic<uint64_t> served_{0};
  std::atomic<uint64_t> refused_{0};
};

}  // namespace f

#endif  // INCLUDE_F_L7_TERM_H_
