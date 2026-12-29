/// @file l7_gateway_host.h
/// @brief fwd's half of Gateway API TLS passthrough (f/l7/gateway.h):
/// the routes f-agent sends (`Cmd::kSetGateway`), a listener on the
/// node for each Gateway listener, handed to f-l7, and the broker that
/// connects f-l7's legs to the backends.
///
/// - **The listeners**: one TCP socket per node port the document
///   names, of both families where the node has IPv6 (an IPv6 socket
///   that also takes IPv4, `IPV6_V6ONLY` off), else IPv4, bound to
///   every address of the node, no mark (a connection to it is the
///   node's own, as a hostNetwork server's is). The Gateway's address
///   is a LoadBalancer Service whose endpoints are the nodes at that
///   port, so f's Services translation sends a connection here. They
///   exist only while f-l7 is connected: with f-l7 gone, a SYN to the
///   port finds no listener and is reset by the kernel, and the
///   connections queued and never accepted are reset when it goes
///   (fail closed, and never forwarded unread).
/// - **fwd started again**: f-l7, which holds the listeners too, keeps
///   them while fwd is away (it accepts on none of them, and routes
///   nothing: it has no broker), so the kernel queues a connection to
///   the port rather than reset it. The new fwd waits for f-l7's hello
///   (`l7::kHello`, at most `kHelloWaitNs`; an f-l7 from before it
///   sends none) and takes the listeners it carries back
///   (`IsGatewayListener`), each as the listener of its port, once the
///   document names that port again (f-agent sends it as soon as fwd
///   answers); a port the document no longer names is reset and closed,
///   as is every listener taken back that no document claims within
///   `kAdoptHoldNs`. What was queued is then served by the new
///   document's routes: nothing is routed by the routes before.
/// - **The handoff**: `{"update": "gateway", "gateway": <the
///   document>}` with the listeners (`gw.<port>`) and f-l7's end of the
///   broker pair (`gwbroker`), sent when f-l7 connects and whenever the
///   document changes.
/// - **The broker** (`GatewayBroker`): `BrokerOp::kBackend` alone, on a
///   pair of its own and a thread of its own: a leg from the node's own
///   address (a plain socket, no mark, no bind) to an endpoint some
///   route of the listener at the flow's destination port names
///   (`ListenerReaches`), and nothing else.
#ifndef INCLUDE_F_L7_GATEWAY_HOST_H_
#define INCLUDE_F_L7_GATEWAY_HOST_H_

#include <atomic>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#include "f/l7/broker.h"
#include "f/l7/gateway.h"
#include "f/l7/handoff.h"

namespace f {

/// The endpoint of a backend as the broker names it.
auto EndpointOf(const l7::ProxyAddr& to) -> l7::GatewayEndpoint;

/// One `kBackend` request answered against `config` (null: no
/// document, every leg refused): the reply, and the socket opened with
/// `open` (-1 for none), which the caller closes once sent. Any other
/// op is refused.
auto AnswerGatewayBroker(
    const l7::BrokerRequest& req, const l7::GatewayConfig* config,
    const std::function<std::expected<int, int>(const l7::ProxyAddr&)>& open,
    int* fd) -> l7::BrokerReply;

/// fwd's end of the gateway's broker pair, served on a thread of its
/// own.
class GatewayBroker {
 public:
  using Open = std::function<std::expected<int, int>(const l7::ProxyAddr&)>;

  GatewayBroker() = default;
  GatewayBroker(const GatewayBroker&) = delete;
  GatewayBroker(GatewayBroker&&) = delete;
  auto operator=(const GatewayBroker&) -> GatewayBroker& = delete;
  auto operator=(GatewayBroker&&) -> GatewayBroker& = delete;
  ~GatewayBroker() { Stop(); }

  /// Serves `sock` (owned from here) until Stop or its end; `open`
  /// opens a leg (`OpenProxy`, f/l7_term.h, unless a test gives
  /// another).
  void Start(int sock, Open open);
  void Stop();
  /// The routes a leg is checked against from now on.
  void SetConfig(std::shared_ptr<const l7::GatewayConfig> config);
  [[nodiscard]] auto Served() const -> uint64_t { return served_.load(); }
  [[nodiscard]] auto Refused() const -> uint64_t { return refused_.load(); }

 private:
  void Run();

  int sock_ = -1;
  Open open_;
  std::thread thread_;
  std::atomic<bool> stop_{false};
  std::mutex mu_;
  std::shared_ptr<const l7::GatewayConfig> config_;
  std::atomic<uint64_t> served_{0};
  std::atomic<uint64_t> refused_{0};
};

/// A listener of a node port: the socket, or an errno.
using GatewayListen = std::function<std::expected<int, int>(uint16_t port)>;

/// The kernel's: as the file comment says.
auto MakeGatewayListener(uint16_t port) -> std::expected<int, int>;

/// Whether `fd` is a listener as `MakeGatewayListener` makes them for
/// `port`: a TCP socket of either family, listening, bound to every
/// address at `port`. What fwd takes back from f-l7's hello is checked
/// by it, so f-l7 can give it no other socket.
auto IsGatewayListener(int fd, uint16_t port) -> bool;

/// Sends a gateway update on f-l7's handoff socket (f/l7/handoff.h's
/// `SendHandoff`, unless a test gives another).
using GatewaySend = std::function<std::expected<void, std::string>(
    int sock, nlohmann::json doc, std::span<const l7::NamedFd> fds)>;

class L7Gateway {
 public:
  /// The kernel's listeners, `SendHandoff` and `OpenProxy` unless a
  /// test gives others.
  L7Gateway();
  L7Gateway(GatewayListen listen, GatewaySend send, GatewayBroker::Open open);
  L7Gateway(const L7Gateway&) = delete;
  L7Gateway(L7Gateway&&) = delete;
  auto operator=(const L7Gateway&) -> L7Gateway& = delete;
  auto operator=(L7Gateway&&) -> L7Gateway& = delete;
  ~L7Gateway();

  /// What `Cmd::kSetGateway` carries: `{"gateway": <the document>,
  /// "digest": "<f-agent's digest of it>"}`. Refused, with nothing
  /// changed, where the document does not read. Taken: kept, the
  /// listeners brought to it and f-l7 told while one is connected.
  auto Set(const nlohmann::json& request) -> std::expected<void, std::string>;
  /// How long a connected f-l7's hello is waited for before the
  /// listeners are made without it, and how long listeners taken back
  /// wait for a document that names their ports.
  static constexpr uint64_t kHelloWaitNs = 500'000'000;
  static constexpr uint64_t kAdoptHoldNs = 60'000'000'000;

  /// f-l7 connected on `peer` (borrowed) at `now_ns`: a broker pair;
  /// the listeners made and the update sent once its hello came
  /// (`Hello`) or `kHelloWaitNs` passed (`Tick`).
  void Connected(int peer, uint64_t now_ns = 0);
  /// f-l7's hello (`l7::IsHello`): the listeners it held, each taken
  /// back for its port where `IsGatewayListener` says it is one, the
  /// rest closed; then the listeners to the document and the update
  /// sent. One that comes after the listeners were made without it is
  /// taken all the same, for a port that has none.
  void Hello(l7::Handoff hello, uint64_t now_ns = 0);
  /// The waits above, at `now_ns`.
  void Tick(uint64_t now_ns);
  /// f-l7 gone: every listener closed, what they queued reset, the
  /// broker stopped.
  void Disconnected();
  /// fwd stopping: its copies of the listeners closed with what they
  /// queued left as it is, the broker stopped. An f-l7 that holds them
  /// serves that once the next fwd takes them back; with none, closing
  /// the last copy resets it.
  void Release();
  /// The document's digest, its listeners and whether each listens,
  /// the broker's counts.
  [[nodiscard]] auto Status() const -> nlohmann::json;
  /// Node ports listening now (tests).
  [[nodiscard]] auto Listening() const -> size_t { return listeners_.size(); }
  /// Listeners taken back from f-l7 that no document has claimed yet.
  [[nodiscard]] auto Adopted() const -> size_t { return adopted_.size(); }
  /// Whether a connected f-l7's hello is still waited for.
  [[nodiscard]] auto AwaitingHello() const -> bool { return hello_pending_; }

 private:
  /// The listeners to the document: ports it keeps kept, new ones
  /// taken back from f-l7 or opened, gone ones reset and closed; then
  /// the update sent. Only while connected, and its hello in.
  void Sync();
  void CloseAll();
  /// Every listener taken back and not claimed: reset and closed.
  void CloseAdopted();

  GatewayListen listen_;
  GatewaySend send_;
  GatewayBroker::Open open_;
  nlohmann::json doc_;
  std::string digest_;
  std::shared_ptr<const l7::GatewayConfig> config_;
  int peer_ = -1;
  int peer_broker_ = -1;
  GatewayBroker broker_;
  std::map<uint16_t, int> listeners_;
  std::map<uint16_t, std::string> errors_;
  /// Taken back from f-l7's hello, by port, until a document claims
  /// them (into `listeners_`) or `adopt_due_ns_`.
  std::map<uint16_t, int> adopted_;
  bool hello_pending_ = false;
  uint64_t hello_due_ns_ = 0;
  uint64_t adopt_due_ns_ = 0;
  uint64_t updates_ = 0;
  uint64_t drained_ = 0;
  /// Listeners taken back and claimed, and those refused, in all.
  uint64_t kept_ = 0;
  uint64_t kept_refused_ = 0;
  std::string last_error_;
};

}  // namespace f

#endif  // INCLUDE_F_L7_GATEWAY_HOST_H_
