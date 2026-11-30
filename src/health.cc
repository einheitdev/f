/// @file health.cc
/// @brief See health.h.

#include "f/health.h"

#include <format>
#include <string>

namespace f {

auto JudgeHealth(const std::string& status_reply) -> Health {
  const auto j = nlohmann::json::parse(status_reply, nullptr, false);
  if (j.is_discarded() || !j.is_object()) {
    return {HealthCode::kUnreachable, "fd sent no readable status"};
  }
  if (j.contains("error")) {
    return {HealthCode::kUnreachable,
            j["error"].is_string() ? j["error"].get<std::string>()
                                   : "fd reported an error"};
  }
  const auto ifs = j.value("interfaces", nlohmann::json::object())
                       .value("interfaces", nlohmann::json::array());
  // IV-A4: the endpoints half. A Kubernetes node's bundle may have no
  // XDP interface at all; it is armed by the tc programs every pod's
  // veth gets on attach (engine.h JudgeArming).
  const auto ep = j.value("endpoints", nlohmann::json::object());
  const size_t ep_programs = ep.value("programs", size_t{0});
  const size_t ep_attached = ep.value("attached", size_t{0});
  const bool no_ifs = !ifs.is_array() || ifs.empty();
  if (no_ifs && ep_programs == 0) {
    return {HealthCode::kUnhealthy,
            "fd is up but attached to no interface: nothing is "
            "being filtered"};
  }
  if (!no_ifs) {
    for (const auto& i : ifs) {
      if (!i.value("xdp_attached", false)) {
        return {HealthCode::kUnhealthy,
                std::format("interface {} has no XDP program: its "
                            "traffic is not being filtered",
                            i.value("name", std::string("?")))};
      }
    }
  }
  const auto unpoliced = ep.value("unpoliced", nlohmann::json::array());
  if (unpoliced.is_array() && !unpoliced.empty()) {
    return {HealthCode::kUnhealthy,
            std::format("endpoint {} is not running fd's program (and {} "
                        "more): that pod's traffic is not being policed",
                        unpoliced.front().is_string()
                            ? unpoliced.front().get<std::string>()
                            : std::string("?"),
                        unpoliced.size() - 1)};
  }
  // Socket-level Services: a bundle that translates the node's sockets
  // and whose programs are not all on the cgroup leaves the node's
  // processes and hostNetwork pods without their ClusterIPs.
  const auto so = j.value("sockets", nlohmann::json::object());
  if (so.value("declared", false) && !so.value("attached", false)) {
    return {HealthCode::kUnhealthy,
            std::format("the socket programs are not all on {}: the "
                        "node's own sockets reach no ClusterIP",
                        so.value("cgroup", std::string("the cgroup")))};
  }
  if (no_ifs) {
    return {HealthCode::kHealthy,
            std::format("datapath armed: {} endpoint program(s) loaded, "
                        "{} endpoint(s) attached",
                        ep_programs, ep_attached)};
  }
  if (ep_programs > 0) {
    return {HealthCode::kHealthy,
            std::format("datapath armed on {} interface(s) and {} "
                        "endpoint(s)", ifs.size(), ep_attached)};
  }
  return {HealthCode::kHealthy,
          std::format("datapath armed on {} interface(s)", ifs.size())};
}

}  // namespace f
