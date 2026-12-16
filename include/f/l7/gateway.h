/// @file gateway.h
/// @brief Gateway API TLS passthrough (`TLSRoute`) as f-l7 serves it:
/// the routes of each Gateway listener, read from the document f-agent
/// gives fwd and fwd hands f-l7, and the choice of a backend for a
/// connection's SNI.
///
/// A Gateway of f's class with a `TLS` listener in `Passthrough` mode
/// is served on every node with Layer 7 on: fwd listens on a port of
/// the node's own (the listener's *node port*), the Gateway's address is
/// a LoadBalancer Service whose endpoints are the nodes at that port
/// (f's own Services translation takes a connection there, from outside
/// the cluster, from a pod or from a node), and f-l7 accepts it, reads
/// the ClientHello's name, picks a backend by the routes and connects
/// to it through fwd's broker (`BrokerOp::kBackend`), from the node's
/// own address, then moves the bytes unchanged both ways.
///
/// The document (`{"v": 1, "listeners": [...]}`), which f-agent writes
/// from the Gateways, the TLSRoutes and the backends' EndpointSlices:
///
///     {"v": 1, "listeners": [
///       {"port": 29001, "name": "app/gw:443", "routes": [
///         {"route": "app/one", "host": "one.example.test",
///          "backends": [{"weight": 1, "endpoints": [
///            {"address": "10.244.1.5", "port": 8443}]}]},
///         {"route": "app/wild", "host": "*.example.test",
///          "backends": [...]},
///         {"route": "", "host": "*", "backends": []}]}]}
///
/// A listener's `routes` are in the order they are tried, the first
/// whose `host` matches the name deciding (f-agent orders them as the
/// Gateway API says: the most specific listener hostname first, then
/// within it the most specific route hostname, then the oldest route).
/// `host` is a name (matched exactly, without regard to case), `*.`
/// and a suffix (matches any name ending with `.suffix`, never the
/// suffix itself), or `*` (any name, a connection without one
/// included). A route without backends resets what it matches: an
/// entry f-agent writes so that a name a listener takes and no route
/// of it does is not decided by a less specific listener's route. A
/// backend is a share (`weight`) and the endpoints it is spread over
/// evenly; a share with no endpoint (a Service with no ready endpoint,
/// a reference that does not resolve) resets the connections it is
/// picked for, as the Gateway API says a request to an invalid backend
/// fails.
#ifndef INCLUDE_F_L7_GATEWAY_H_
#define INCLUDE_F_L7_GATEWAY_H_

#include <array>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace f::l7 {

/// The document's version this reads.
inline constexpr int kGatewayVersion = 1;
/// Listeners in one document at most (each is a port fwd listens on and
/// a descriptor in a handoff).
inline constexpr size_t kGatewayListenersMax = 64;
/// Routes of one listener, backends of one route and endpoints of one
/// backend, at most.
inline constexpr size_t kGatewayRoutesMax = 4096;
inline constexpr size_t kGatewayBackendsMax = 16;
inline constexpr size_t kGatewayEndpointsMax = 4096;

/// An endpoint of a backend: an address of either family and a port.
struct GatewayEndpoint {
  /// 4 or 6, and the address's bytes (IPv4 in the first four).
  uint8_t family = 0;
  std::array<uint8_t, 16> addr{};
  uint16_t port = 0;
  auto operator==(const GatewayEndpoint&) const -> bool = default;
};

/// A route's share of the connections it takes, and where they go.
struct GatewayBackend {
  uint32_t weight = 0;
  std::vector<GatewayEndpoint> endpoints;
};

/// How a route's `host` matches a name.
enum class HostMatch : uint8_t {
  /// The name itself.
  kExact,
  /// Any name ending with `.` and the suffix.
  kSuffix,
  /// Any name, or none.
  kAny,
};

struct GatewayRoute {
  /// The TLSRoute's namespace and name, for what is said of it; empty
  /// for an entry that only resets.
  std::string route;
  HostMatch match = HostMatch::kAny;
  /// The name, lower case, without a trailing dot; for kSuffix, the
  /// suffix without its leading `*.`.
  std::string host;
  std::vector<GatewayBackend> backends;
};

struct GatewayListener {
  /// The node port fwd listens on for it.
  uint16_t port = 0;
  /// The Gateway's namespace and name, and the listener's port, for
  /// what is said of it.
  std::string name;
  std::vector<GatewayRoute> routes;
};

struct GatewayConfig {
  std::vector<GatewayListener> listeners;
  /// The listener at node port `port`, or null.
  [[nodiscard]] auto Listener(uint16_t port) const -> const GatewayListener*;
};

/// Reads the document. Refuses anything it does not understand (an
/// unknown key, a version it does not speak, a port out of range or
/// twice, a host that is not a name or a wildcard of one, an address
/// that does not parse, too many of anything), naming where: a
/// listener half read would route a name the routes did not say how
/// to.
auto ParseGatewayConfig(const nlohmann::json& doc)
    -> std::expected<GatewayConfig, std::string>;

/// Whether `route`'s host matches `name` (canonical, as f/l7/name.h
/// makes an SNI; empty for a connection that sent none).
auto HostMatches(const GatewayRoute& route, std::string_view name) -> bool;

/// The route of `listener` that decides a connection whose ClientHello
/// named `name` (empty: none): the first that matches, or null.
auto RouteFor(const GatewayListener& listener, std::string_view name)
    -> const GatewayRoute*;

/// The endpoint `route` sends a connection to, for a random `draw`
/// (uniform over 64 bits): a backend by its weight, then one of its
/// endpoints evenly. Null when the draw lands on a share with no
/// endpoint, or the route has none with a weight: the connection is
/// reset.
auto PickEndpoint(const GatewayRoute& route, uint64_t draw)
    -> const GatewayEndpoint*;

/// Whether `endpoint` is one some route of the listener at node port
/// `port` may send a connection to: fwd's broker connects to nothing
/// else for that listener.
auto ListenerReaches(const GatewayConfig& config, uint16_t port,
                     const GatewayEndpoint& endpoint) -> bool;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_GATEWAY_H_
