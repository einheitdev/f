/// @file plugin.h
/// @brief The verbs of `f-cni`: ADD, DEL, CHECK, VERSION, STATUS, GC.
///
/// RELEASE_GAP_MAP.md IV-A2. ADD makes the pod's veth, gives it an
/// address from the node's podCIDR (host-local, in process) and asks
/// `fd` to attach the endpoint -- the zone's tc programs on the node
/// side of the veth, the pod's address and MAC in the endpoint address
/// maps -- under a provisional identity, the reserved `init`. The agent
/// knows the pod's labels and relabels it as soon as it sees the record
/// ADD leaves in `recordDir` (docs/kubernetes.md, "A new pod").
///
/// Order, ADD: address, veth, pod side, node route, `fd` attach,
/// record. Anything that fails undoes what came before it, so a failed
/// ADD leaves no veth, no address and no endpoint behind. DEL is the
/// reverse -- `fd` detach, veth, address, record -- and is idempotent:
/// every step treats "already gone" as done, and `fd` not answering is
/// not a failure, because the veth's deletion takes its programs with
/// it and `fd` drops an endpoint whose interface is gone when it next
/// rebinds.

#ifndef INCLUDE_F_CNI_PLUGIN_H_
#define INCLUDE_F_CNI_PLUGIN_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "f/cni/dataplane.h"
#include "f/cni/spec.h"

namespace f::cni {

/// The opcodes f-cni sends (include/f/protocol.h, which it does not
/// link: tests/test_protocol.cc pins the numbers).
inline constexpr uint8_t kOpGetStatus = 3;
inline constexpr uint8_t kOpEndpointAttach = 25;
inline constexpr uint8_t kOpEndpointDetach = 26;
inline constexpr uint8_t kOpEndpointList = 27;

/// How `fd` answered.
struct FdReply {
  /// False when `fd` could not be reached or did not answer.
  bool reached = false;
  /// The reply, when it was reached and it parsed.
  nlohmann::json body;
  /// Why it was not reached, or did not parse.
  std::string error;
};

/// One request to `fd`. The real one is ZmtpRequest over the socket.
using FdCall = std::function<FdReply(const std::string& socket, uint8_t op,
                                     const std::string& payload)>;

/// The real FdCall.
auto ZmtpFdCall() -> FdCall;

/// What one invocation prints and exits with.
struct Outcome {
  std::string stdout_text;
  /// Diagnostics for the runtime's log.
  std::string stderr_text;
  int exit_code = 0;
};

/// The plugin, with its kernel and its `fd` injected.
class Plugin {
 public:
  Plugin(Dataplane& dataplane, FdCall fd);

  /// Run one invocation: the environment and stdin, as the runtime
  /// gives them.
  auto Run(const Getenv& getenv, std::string_view stdin_text) -> Outcome;

 private:
  auto Add(const Env& env, const NetConf& conf)
      -> std::expected<nlohmann::json, CniError>;
  auto Del(const Env& env, const NetConf& conf)
      -> std::expected<void, CniError>;
  auto Check(const Env& env, const NetConf& conf)
      -> std::expected<void, CniError>;
  auto Status(const NetConf& conf) -> std::expected<void, CniError>;
  auto Gc(const NetConf& conf) -> std::expected<void, CniError>;
  /// IPv6 off on both ends of a pod's veth that carries no IPv6, the
  /// pod's end first. A failure is logged, never fatal: the pod works
  /// either way, it only sends link-local noise.
  auto DisableVethIpv6(const Env& env, const std::string& host) -> void;

  auto Log(std::string line) -> void;

  Dataplane& dp_;
  FdCall fd_;
  std::string log_;
};

/// The record ADD leaves for the agent: where the endpoint lives and
/// whose it is. `<recordDir>/<host ifname>.json`.
auto RecordJson(const Env& env, const AddResult& r) -> nlohmann::json;

}  // namespace f::cni

#endif  // INCLUDE_F_CNI_PLUGIN_H_
