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
  if (!ifs.is_array() || ifs.empty()) {
    return {HealthCode::kUnhealthy,
            "fd is up but attached to no interface: nothing is "
            "being filtered"};
  }
  for (const auto& i : ifs) {
    if (!i.value("xdp_attached", false)) {
      return {HealthCode::kUnhealthy,
              std::format("interface {} has no XDP program: its "
                          "traffic is not being filtered",
                          i.value("name", std::string("?")))};
    }
  }
  return {HealthCode::kHealthy,
          std::format("datapath armed on {} interface(s)", ifs.size())};
}

}  // namespace f
