/// @file health.h
/// @brief What "fd is healthy" means, for a probe.
///
/// Outside systemd nothing replaces WATCHDOG=1, so a container runtime
/// or a Kubernetes probe needs a command whose exit status is the
/// answer (RELEASE_GAP_MAP.md I-B7). The control socket is served from
/// fd's main loop, so any reply at all proves that loop is turning —
/// the property the watchdog checks. A reply is not enough on its own,
/// though: an fd that attached to nothing stays up indefinitely and
/// answers every request, while filtering nothing.

#pragma once

#include <string>

#include <nlohmann/json.hpp>

namespace f {

/// Exit codes shared by `fctl status` and `fctl health`, distinct so a
/// script can tell "fd said no" from "nobody answered".
enum class HealthCode : int {
  kHealthy = 0,
  kUnhealthy = 1,
  kUnreachable = 2,
};

struct Health {
  HealthCode code = HealthCode::kUnreachable;
  std::string reason;
};

/// Judge a raw `kGetStatus` reply. Healthy means: fd answered; every
/// interface it manages is running an XDP program according to the
/// kernel (`xdp_attached` is queried live, not remembered); every
/// endpoint it has recorded runs its programs on every hook the bundle
/// has one for (`endpoints.unpoliced`, also asked of the kernel); and
/// there is something in the packet path -- at least one XDP interface,
/// or, for an endpoints-only bundle, its endpoint programs loaded.
/// Anything that is not a JSON object, or that carries an "error" key,
/// is unreachable — that is the shape fctl itself produces on a timeout
/// or a refused connect.
auto JudgeHealth(const std::string& status_reply) -> Health;

}  // namespace f
