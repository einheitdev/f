/// @file iface_mgr.h
/// @brief Interface manager component — tracks XDP attachments.

#ifndef INCLUDE_F_IFACE_MGR_H_
#define INCLUDE_F_IFACE_MGR_H_

#include <net/if.h>

#include <cstdint>
#include <vector>

#include "f/component.h"

namespace f {

struct IfAttach {
  int ifindex;
  char name[IF_NAMESIZE];
};

/// The interfaces the kernel accepted an f program on.
///
/// This was a fixed array of 16 that stopped recording silently at the
/// seventeenth (RELEASE_GAP_MAP.md IV-B). On an appliance that never
/// mattered; on a node with one veth per pod it meant `fctl status`
/// under-reported, EngineStop detached only the first 16, and
/// neighbour resolution ignored the rest.
struct IfaceMgr : Component {
  std::vector<IfAttach> interfaces;

  auto count() const -> uint32_t {
    return static_cast<uint32_t>(interfaces.size());
  }
  /// Replace the record with exactly these ifindexes, in order.
  auto Record(const std::vector<int>& ifindexes) -> void;

  auto GetState() const -> nlohmann::json override;
  auto SetState(const nlohmann::json& j) -> bool override;
};

}  // namespace f

#endif  // INCLUDE_F_IFACE_MGR_H_
