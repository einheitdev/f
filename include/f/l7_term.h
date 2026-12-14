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
/// - **The broker** (`L7Broker`, f/l7/broker.h): the onward leg's
///   transparent socket, bound to the client's address, and the
///   destruction of a TIME_WAIT socket in its way, each only for a
///   tuple conntrack holds as TERMINATE.
#ifndef INCLUDE_F_L7_TERM_H_
#define INCLUDE_F_L7_TERM_H_

#include <sys/types.h>

#include <atomic>
#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "f/l7/broker.h"
#include "f/l7_abi.h"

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

/// The policy routes that make a marked packet local.
class L7Routes {
 public:
  explicit L7Routes(NetlinkTalk talk) : talk_(std::move(talk)) {}

  /// In place for both families (IPv6 only where the box has it):
  /// idempotent. The error of the first IPv4 step that failed.
  auto Ensure(const L7TermSettings& s) -> std::expected<void, std::string>;
  /// Taken out, where this daemon put them.
  void Remove();
  [[nodiscard]] auto Installed() const -> bool { return installed_; }

 private:
  NetlinkTalk talk_;
  bool installed_ = false;
  L7TermSettings at_;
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
  /// attaches it, replacing one this daemon attached before.
  auto Load(const std::string& object_path, const std::string& program,
            const std::string& pin_root, int listen4, int listen6)
      -> std::expected<void, std::string>;
  /// Detached and closed.
  void Close();
  [[nodiscard]] auto Attached() const -> bool { return link_ != nullptr; }

 private:
  bpf_object* obj_ = nullptr;
  bpf_link* link_ = nullptr;
};

/// Whether conntrack holds `flow` (TCP) as TERMINATE: the broker's
/// check. A function so it is testable without maps.
using TerminatedCheck = std::function<bool(const l7::Tuple& flow)>;

/// The check over the conntrack maps' descriptors (-1: no such map).
auto ConntrackTerminated(int ct4_fd, int ct6_fd) -> TerminatedCheck;

/// The onward leg's socket for `flow`: TCP of its family, non-blocking,
/// `IP_TRANSPARENT`, `mark`, `SO_REUSEADDR`, bound to the client's
/// address and port. The socket or an errno.
auto MakeTransparentSocket(const l7::Tuple& flow, uint32_t mark)
    -> std::expected<int, int>;

/// Destroys the TIME_WAIT socket whose local end is `flow`'s source
/// and remote its destination (inet_diag, SOCK_DESTROY): 0, ENOENT when
/// none on the tuple is in TIME_WAIT, or an errno.
auto DestroyTimeWait(const l7::Tuple& flow) -> int;

/// What the broker answers with: the default is the kernel's.
struct BrokerOps {
  std::function<std::expected<int, int>(const l7::Tuple&, uint32_t)>
      transparent = MakeTransparentSocket;
  std::function<int(const l7::Tuple&)> destroy = DestroyTimeWait;
};

/// One request answered: the reply, and the socket to send with it
/// (-1 for none), which the caller closes once sent.
auto AnswerBroker(const l7::BrokerRequest& req, const TerminatedCheck& check,
                  const BrokerOps& ops, uint32_t mark, int* fd)
    -> l7::BrokerReply;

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
    SetMaps(-1, -1);
  }

  /// Serves `sock` (owned from here) until Stop or its end.
  void Start(int sock, uint32_t mark, BrokerOps ops = {});
  void Stop();
  /// The conntrack maps the check reads, replaced at every load.
  void SetMaps(int ct4_fd, int ct6_fd);
  [[nodiscard]] auto Served() const -> uint64_t { return served_.load(); }
  [[nodiscard]] auto Refused() const -> uint64_t { return refused_.load(); }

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
  std::atomic<uint64_t> served_{0};
  std::atomic<uint64_t> refused_{0};
};

}  // namespace f

#endif  // INCLUDE_F_L7_TERM_H_
