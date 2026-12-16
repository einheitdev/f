/// @file gateway.cc
/// @brief The Gateway API passthrough routes f-l7 serves
/// (f/l7/gateway.h).

#include "f/l7/gateway.h"

#include <arpa/inet.h>

#include <format>
#include <set>

#include "f/l7/name.h"

namespace f::l7 {

namespace {

using Json = nlohmann::json;

/// Refuses a key of `obj` not among `known`.
auto OnlyKeys(const Json& obj, std::initializer_list<std::string_view> known,
              const std::string& where) -> std::expected<void, std::string> {
  for (const auto& [key, value] : obj.items()) {
    (void)value;
    bool ok = false;
    for (auto k : known) {
      ok = ok || key == k;
    }
    if (!ok) {
      return std::unexpected(std::format("{}: unknown key '{}'", where, key));
    }
  }
  return {};
}

auto UnsignedAt(const Json& obj, std::string_view key, uint64_t max,
                const std::string& where)
    -> std::expected<uint64_t, std::string> {
  auto it = obj.find(key);
  // A whole number, signed or not as the writer had it, never below 0.
  if (it == obj.end() || !it->is_number_integer() ||
      (!it->is_number_unsigned() && it->get<int64_t>() < 0) ||
      it->get<uint64_t>() > max) {
    return std::unexpected(
        std::format("{}: '{}' must be a whole number from 0 to {}", where, key,
                    max));
  }
  return it->get<uint64_t>();
}

auto ParseEndpoint(const Json& e, const std::string& where)
    -> std::expected<GatewayEndpoint, std::string> {
  if (!e.is_object()) {
    return std::unexpected(where + ": not an object");
  }
  if (auto ok = OnlyKeys(e, {"address", "port"}, where); !ok) {
    return std::unexpected(ok.error());
  }
  auto port = UnsignedAt(e, "port", 65535, where);
  if (!port) {
    return std::unexpected(port.error());
  }
  if (*port == 0) {
    return std::unexpected(where + ": 'port' must not be 0");
  }
  auto a = e.find("address");
  if (a == e.end() || !a->is_string()) {
    return std::unexpected(where + ": 'address' must be a string");
  }
  GatewayEndpoint out;
  out.port = static_cast<uint16_t>(*port);
  auto text = a->get<std::string>();
  if (::inet_pton(AF_INET, text.c_str(), out.addr.data()) == 1) {
    out.family = 4;
  } else if (::inet_pton(AF_INET6, text.c_str(), out.addr.data()) == 1) {
    out.family = 6;
  } else {
    return std::unexpected(
        std::format("{}: '{}' is not an address", where, text));
  }
  return out;
}

auto ParseBackend(const Json& b, const std::string& where)
    -> std::expected<GatewayBackend, std::string> {
  if (!b.is_object()) {
    return std::unexpected(where + ": not an object");
  }
  if (auto ok = OnlyKeys(b, {"weight", "endpoints"}, where); !ok) {
    return std::unexpected(ok.error());
  }
  // The Gateway API's bound on a backendRef's weight.
  auto weight = UnsignedAt(b, "weight", 1000000, where);
  if (!weight) {
    return std::unexpected(weight.error());
  }
  GatewayBackend out;
  out.weight = static_cast<uint32_t>(*weight);
  auto eps = b.find("endpoints");
  if (eps == b.end()) {
    return out;
  }
  if (!eps->is_array() || eps->size() > kGatewayEndpointsMax) {
    return std::unexpected(std::format(
        "{}: 'endpoints' must be a list of at most {}", where,
        kGatewayEndpointsMax));
  }
  for (size_t i = 0; i < eps->size(); ++i) {
    auto e =
        ParseEndpoint(eps->at(i), std::format("{}.endpoints[{}]", where, i));
    if (!e) {
      return std::unexpected(e.error());
    }
    out.endpoints.push_back(*e);
  }
  return out;
}

auto ParseRoute(const Json& r, const std::string& where)
    -> std::expected<GatewayRoute, std::string> {
  if (!r.is_object()) {
    return std::unexpected(where + ": not an object");
  }
  if (auto ok = OnlyKeys(r, {"route", "host", "backends"}, where); !ok) {
    return std::unexpected(ok.error());
  }
  GatewayRoute out;
  if (auto it = r.find("route"); it != r.end()) {
    if (!it->is_string() || it->get<std::string>().size() > 512) {
      return std::unexpected(where + ": 'route' must be a string");
    }
    out.route = it->get<std::string>();
  }
  auto h = r.find("host");
  if (h == r.end() || !h->is_string()) {
    return std::unexpected(where + ": 'host' must be a string");
  }
  auto host = h->get<std::string>();
  if (host == "*") {
    out.match = HostMatch::kAny;
  } else {
    bool wild = host.starts_with("*.");
    auto name = NormaliseName(wild ? std::string_view(host).substr(2)
                                   : std::string_view(host));
    if (!name || *name != (wild ? host.substr(2) : host)) {
      return std::unexpected(std::format(
          "{}: '{}' is not a name in canonical form, '*.' and one, or '*'",
          where, host));
    }
    out.match = wild ? HostMatch::kSuffix : HostMatch::kExact;
    out.host = *name;
  }
  auto bs = r.find("backends");
  if (bs == r.end() || !bs->is_array() || bs->size() > kGatewayBackendsMax) {
    return std::unexpected(std::format(
        "{}: 'backends' must be a list of at most {}", where,
        kGatewayBackendsMax));
  }
  for (size_t i = 0; i < bs->size(); ++i) {
    auto b = ParseBackend(bs->at(i), std::format("{}.backends[{}]", where, i));
    if (!b) {
      return std::unexpected(b.error());
    }
    out.backends.push_back(std::move(*b));
  }
  return out;
}

}  // namespace

auto GatewayConfig::Listener(uint16_t port) const -> const GatewayListener* {
  for (const auto& l : listeners) {
    if (l.port == port) {
      return &l;
    }
  }
  return nullptr;
}

auto ParseGatewayConfig(const Json& doc)
    -> std::expected<GatewayConfig, std::string> {
  if (!doc.is_object()) {
    return std::unexpected("gateway: not an object");
  }
  if (auto ok = OnlyKeys(doc, {"v", "listeners"}, "gateway"); !ok) {
    return std::unexpected(ok.error());
  }
  auto v = doc.find("v");
  if (v == doc.end() || !v->is_number_integer() ||
      v->get<int>() != kGatewayVersion) {
    return std::unexpected(
        std::format("gateway: 'v' must be {}", kGatewayVersion));
  }
  GatewayConfig out;
  auto ls = doc.find("listeners");
  if (ls == doc.end()) {
    return out;
  }
  if (!ls->is_array() || ls->size() > kGatewayListenersMax) {
    return std::unexpected(std::format(
        "gateway: 'listeners' must be a list of at most {}",
        kGatewayListenersMax));
  }
  std::set<uint16_t> ports;
  for (size_t i = 0; i < ls->size(); ++i) {
    const Json& l = ls->at(i);
    auto where = std::format("gateway.listeners[{}]", i);
    if (!l.is_object()) {
      return std::unexpected(where + ": not an object");
    }
    if (auto ok = OnlyKeys(l, {"port", "name", "routes"}, where); !ok) {
      return std::unexpected(ok.error());
    }
    auto port = UnsignedAt(l, "port", 65535, where);
    if (!port) {
      return std::unexpected(port.error());
    }
    if (*port == 0 || !ports.insert(static_cast<uint16_t>(*port)).second) {
      return std::unexpected(
          std::format("{}: port {} is 0 or taken twice", where, *port));
    }
    GatewayListener gl;
    gl.port = static_cast<uint16_t>(*port);
    if (auto n = l.find("name"); n != l.end()) {
      if (!n->is_string() || n->get<std::string>().size() > 512) {
        return std::unexpected(where + ": 'name' must be a string");
      }
      gl.name = n->get<std::string>();
    }
    auto rs = l.find("routes");
    if (rs != l.end()) {
      if (!rs->is_array() || rs->size() > kGatewayRoutesMax) {
        return std::unexpected(std::format(
            "{}: 'routes' must be a list of at most {}", where,
            kGatewayRoutesMax));
      }
      for (size_t j = 0; j < rs->size(); ++j) {
        auto r = ParseRoute(rs->at(j), std::format("{}.routes[{}]", where, j));
        if (!r) {
          return std::unexpected(r.error());
        }
        gl.routes.push_back(std::move(*r));
      }
    }
    out.listeners.push_back(std::move(gl));
  }
  return out;
}

auto HostMatches(const GatewayRoute& route, std::string_view name) -> bool {
  switch (route.match) {
    case HostMatch::kAny:
      return true;
    case HostMatch::kExact:
      return !name.empty() && name == route.host;
    case HostMatch::kSuffix:
      return name.size() > route.host.size() + 1 &&
             name.ends_with(route.host) &&
             name[name.size() - route.host.size() - 1] == '.';
  }
  return false;
}

auto RouteFor(const GatewayListener& listener, std::string_view name)
    -> const GatewayRoute* {
  for (const auto& r : listener.routes) {
    if (HostMatches(r, name)) {
      return &r;
    }
  }
  return nullptr;
}

auto PickEndpoint(const GatewayRoute& route, uint64_t draw)
    -> const GatewayEndpoint* {
  uint64_t total = 0;
  for (const auto& b : route.backends) {
    total += b.weight;
  }
  if (total == 0) {
    return nullptr;
  }
  // The high half picks the share, the low half the endpoint in it, so
  // the two are not one number read twice.
  uint64_t at = (draw >> 32) % total;
  for (const auto& b : route.backends) {
    if (at >= b.weight) {
      at -= b.weight;
      continue;
    }
    if (b.endpoints.empty()) {
      return nullptr;
    }
    return &b.endpoints.at((draw & 0xFFFFFFFFu) % b.endpoints.size());
  }
  return nullptr;
}

auto ListenerReaches(const GatewayConfig& config, uint16_t port,
                     const GatewayEndpoint& endpoint) -> bool {
  const GatewayListener* l = config.Listener(port);
  if (l == nullptr) {
    return false;
  }
  for (const auto& r : l->routes) {
    for (const auto& b : r.backends) {
      if (b.weight == 0) {
        continue;
      }
      for (const auto& e : b.endpoints) {
        if (e == endpoint) {
          return true;
        }
      }
    }
  }
  return false;
}

}  // namespace f::l7
