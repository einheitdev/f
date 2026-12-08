/// @file service_verb.cc
/// @brief `restart service <name>`, on f-confd's side.

#include "f/confd/service_verb.h"

#include <format>
#include <string>
#include <thread>
#include <utility>

#include <nlohmann/json.hpp>

#include "f/sysconfig/service_module.h"
#include "f/sysconfig/service_status.h"

namespace f::confd {
namespace {

namespace proto = einheit::cli::protocol;
namespace sc = f::sysconfig;
using nlohmann::json;

auto Refusal(std::string code, std::string message, std::string hint = "")
    -> proto::Response {
  proto::Response r;
  r.status = proto::ResponseStatus::Error;
  r.error = proto::ResponseError{std::move(code), std::move(message),
                                 std::move(hint)};
  return r;
}

}  // namespace

auto RestartableUnit(const std::string& name) -> std::optional<std::string> {
  return sc::ServiceModuleUnit(name);
}

auto ServiceRestartVerb(sc::SystemdOps ops, std::chrono::milliseconds settle)
    -> einheit::cli::confd::ProductVerb {
  return [ops = std::move(ops), settle](const proto::Request& req) {
    if (req.role != "admin" && req.role != "operator") {
      return Refusal("forbidden",
                     "restarting a service needs the operator or admin "
                     "role");
    }
    if (req.args.size() != 1) {
      return Refusal("bad_request", "Usage: restart service <name>",
                     "dnsmasq, chrony, rsyslog or ssh");
    }
    const auto unit = RestartableUnit(req.args[0]);
    if (!unit) {
      return Refusal(
          "not_a_service",
          std::format("'{}' is not one of f's services", req.args[0]),
          "dnsmasq, chrony, rsyslog or ssh; `show services` lists them");
    }
    if (!ops.observe || !ops.act) {
      return Refusal("unavailable",
                     "this f-confd may not change unit state");
    }
    const auto before = ops.observe(*unit);
    if (!before.Installed()) {
      return Refusal("not_installed",
                     std::format("{} is not installed on this box", *unit));
    }
    (void)ops.act({"reset-failed"}, *unit);
    auto [rc, out] = ops.act({"restart"}, *unit);
    auto after = ops.observe(*unit);
    if (settle.count() > 0) {
      std::this_thread::sleep_for(settle);
      after = ops.observe(*unit);
    }
    const auto state = sc::ClassifyState(after.active_state, true,
                                         after.restarts, after.result,
                                         after.load_state);
    const bool healthy = state == sc::ServiceState::kRunning;
    std::string detail;
    if (!healthy) {
      detail = ops.log ? ops.log(*unit) : std::string();
      if (detail.empty()) detail = out;
    }
    if (!healthy) {
      return Refusal(
          "service_not_running",
          std::format("{} is {} after `systemctl restart`{}{}", *unit,
                      sc::ServiceStateName(state),
                      detail.empty() ? "" : ": ", detail),
          std::format("journalctl -u {}", *unit));
    }
    (void)rc;
    proto::Response r;
    const auto body = json{{"unit", *unit},
                           {"state", sc::ServiceStateName(state)},
                           {"healthy", healthy},
                           {"detail", detail}}
                          .dump();
    r.data.assign(body.begin(), body.end());
    return r;
  };
}

}  // namespace f::confd
