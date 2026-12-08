/// @file service_status.cc
/// @brief Query the backing services' health.

#include "f/sysconfig/service_status.h"

#include <sys/wait.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <format>
#include <string>
#include <utility>
#include <vector>

#include "f/sysconfig/observe.h"
#include "f/sysconfig/service_units.h"

namespace f::sysconfig {
namespace {

auto RunCapture(const std::string& cmd)
    -> std::pair<int, std::string> {
  std::string out;
  FILE* p = popen((cmd + " 2>/dev/null").c_str(), "r");
  if (p == nullptr) return {-1, ""};
  std::array<char, 512> buf{};
  while (std::fgets(buf.data(), buf.size(), p) != nullptr) {
    out += buf.data();
  }
  int rc = pclose(p);
  return {rc == -1 ? -1 : (WIFEXITED(rc) ? WEXITSTATUS(rc) : -1),
          out};
}

auto Trim(std::string s) -> std::string {
  while (!s.empty() &&
         (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) {
    s.pop_back();
  }
  return s;
}

/// Substitute the unit name into a probe command template.
auto Format(const std::string& tmpl, const std::string& unit)
    -> std::string {
  auto brace = tmpl.find("{}");
  if (brace == std::string::npos) return tmpl + " " + unit;
  return tmpl.substr(0, brace) + unit + tmpl.substr(brace + 2);
}

}  // namespace

auto ServiceStatus::MissingInterfaces() const
    -> std::vector<std::string> {
  std::vector<std::string> missing;
  if (observed.availability != BindingAvailability::kObserved) {
    return missing;
  }
  // The DHCP server's one socket, wherever it is bound.
  const bool dhcp_socket = std::any_of(
      observed.listeners.begin(), observed.listeners.end(),
      [](const Listener& l) { return l.udp && l.port == 67; });
  for (const auto& want : interfaces) {
    if (std::find(observed.interfaces.begin(),
                  observed.interfaces.end(),
                  want) != observed.interfaces.end()) {
      continue;
    }
    // A port that carries DHCP alone has no socket of its own to
    // show. Calling it unanswered because of that marked every
    // DHCP-only box as failed while its clients held leases.
    const bool dhcp_only =
        std::find(dhcp_only_interfaces.begin(),
                  dhcp_only_interfaces.end(),
                  want) != dhcp_only_interfaces.end();
    if (dhcp_only && dhcp_socket) continue;
    missing.push_back(want);
  }
  return missing;
}

auto ServiceStatus::Healthy() const -> bool {
  return (state == ServiceState::kRunning ||
          state == ServiceState::kNotConfigured ||
          state == ServiceState::kActivating) &&
         !Mismatched();
}

auto ServiceStatus::Mismatched() const -> bool {
  if (!expected) return false;
  if (state != ServiceState::kRunning) return false;
  return !MissingInterfaces().empty();
}

auto ServiceStatus::MismatchDetail() const -> std::string {
  if (!Mismatched()) return "";
  std::string want;
  for (const auto& n : MissingInterfaces()) {
    want += (want.empty() ? "" : ", ") + n;
  }
  std::string have;
  for (const auto& l : observed.listeners) {
    have += (have.empty() ? "" : ", ") + l.Format();
  }
  if (have.empty()) have = "nothing at all";
  return std::format(
      "systemd says this unit is running, and it is — but the model "
      "binds it to {} and the kernel shows it listening on {}. It is "
      "running and answering nobody on {}. The usual cause is a "
      "generated file naming an interface that does not exist yet: "
      "check `show system` for a pending rename.",
      want, have, want);
}

auto ServiceStateName(ServiceState s) -> std::string {
  switch (s) {
    case ServiceState::kNotConfigured:
      return "not configured";
    case ServiceState::kRunning:
      return "running";
    case ServiceState::kActivating:
      return "starting";
    case ServiceState::kRestarting:
      return "RESTARTING (failing)";
    case ServiceState::kFailed:
      return "FAILED";
    case ServiceState::kNotInstalled:
      return "NOT INSTALLED";
    case ServiceState::kStopped:
      return "STOPPED";
    case ServiceState::kUnexpected:
      return "running (not in the config)";
    case ServiceState::kUnknown:
      break;
  }
  return "unknown";
}

auto ClassifyState(const std::string& active_state, bool expected,
                   int restarts, const std::string& result,
                   const std::string& load_state) -> ServiceState {
  // A missing unit file outranks ActiveState, which systemd keeps
  // reporting from the last time the unit existed.
  if (Trim(load_state) == "not-found") {
    return expected ? ServiceState::kNotInstalled
                    : ServiceState::kNotConfigured;
  }
  const auto s = Trim(active_state);
  if (s.empty()) return ServiceState::kUnknown;
  if (s == "active" || s == "reloading") {
    return expected ? ServiceState::kRunning
                    : ServiceState::kUnexpected;
  }
  if (s == "activating") {
    if (!expected) return ServiceState::kUnexpected;
    // systemd reports `activating` both for a first start and for
    // every gap in a Restart=on-failure burst. Rendering the second
    // as "starting" is how a unit that has never once served a packet
    // passes for healthy until somebody watches it for a minute.
    const auto r = Trim(result);
    bool already_failed = restarts > 0 ||
                          (!r.empty() && r != "success");
    return already_failed ? ServiceState::kRestarting
                          : ServiceState::kActivating;
  }
  if (s == "failed") {
    // A unit that failed is a fault whether or not the model wants it
    // — the operator needs to see it either way.
    return ServiceState::kFailed;
  }
  if (s == "inactive" || s == "deactivating") {
    // The load-bearing distinction: not running *and expected to be*
    // is a fault with a name, not an empty row.
    return expected ? ServiceState::kStopped
                    : ServiceState::kNotConfigured;
  }
  return ServiceState::kUnknown;
}

namespace {

/// Ask systemd about one unit and classify what it says. Shared so
/// that a second service cannot accidentally get a laxer reading of
/// "healthy" than the first.
auto Probe(const ServiceProbe& probe, ServiceStatus* out) -> void {
  auto [rc, active] = RunCapture(Format(probe.is_active_cmd,
                                        out->unit));
  (void)rc;
  int restarts = 0;
  auto [rrc, restart_text] =
      RunCapture(Format(probe.restarts_cmd, out->unit));
  (void)rrc;
  try {
    auto trimmed = Trim(restart_text);
    if (!trimmed.empty()) restarts = std::stoi(trimmed);
  } catch (...) {
    restarts = 0;
  }
  auto [src, result] = RunCapture(Format(probe.result_cmd,
                                         out->unit));
  (void)src;
  auto [lsrc, load_state] =
      RunCapture(Format(probe.load_state_cmd, out->unit));
  (void)lsrc;
  out->state = ClassifyState(active, out->expected, restarts, result,
                             load_state);

  if (out->state == ServiceState::kNotInstalled) {
    out->detail = std::format(
        "the model binds a service to {}, but {} is not installed "
        "on this box",
        out->zones.empty() ? "a zone" : out->zones.front(),
        out->unit);
    return;
  }
  if (out->state != ServiceState::kFailed &&
      out->state != ServiceState::kRestarting &&
      out->state != ServiceState::kStopped &&
      out->state != ServiceState::kUnknown) {
    return;
  }
  auto [lrc, log] = RunCapture(Format(probe.log_cmd, out->unit));
  (void)lrc;
  out->detail = Trim(log);
  if (out->state == ServiceState::kRestarting) {
    auto how = restarts > 0
                   ? std::format("failed and restarted {} time(s)",
                                 restarts)
                   : std::string("failed on start and is retrying");
    out->detail = std::format("{}{}{}", how,
                              out->detail.empty() ? "" : ": ",
                              out->detail);
  }
  if (out->detail.empty()) {
    out->detail =
        out->state == ServiceState::kUnknown
            ? "systemd did not answer; state is unknown, which is "
              "not the same as healthy"
            : "no log output — the unit was never started";
  }
}

/// Ask the kernel where this unit is actually listening.
///
/// Deliberately a second question, asked of a second source. Deriving
/// it from the model would make the answer agree with the config by
/// construction, which is the defect this exists to close: a status
/// column that cannot disagree with the thing it is reporting on is
/// not a report.
auto ObserveBinding(const ServiceProbe& probe, const PortTable& ports,
                    ServiceStatus* out) -> void {
  if (out->state == ServiceState::kNotInstalled ||
      out->state == ServiceState::kNotConfigured) {
    out->observed.availability = BindingAvailability::kNoProcess;
    out->observed.detail =
        "the unit is not running, so it holds no sockets";
    return;
  }
  auto [rc, pid_text] =
      RunCapture(Format(probe.main_pid_cmd, out->unit));
  (void)rc;
  int pid = 0;
  try {
    auto trimmed = Trim(pid_text);
    if (!trimmed.empty()) pid = std::stoi(trimmed);
  } catch (...) {
    pid = 0;
  }
  out->observed = ObserveListeners(pid, probe.listeners);
  ResolveListenerInterfaces(ports, &out->observed);
}

}  // namespace

auto QueryServices(const SystemConfig& cfg,
                   const ServiceProbe& probe)
    -> std::vector<ServiceStatus> {
  // The unit list and the `expected` flag come from
  // `PlanServiceUnits`, which is also what the apply path acts on.
  // Two derivations would let the thing that starts a service and the
  // screen an operator checks afterwards disagree about whether it
  // should be running at all — and the screen is the only evidence
  // the operator has.
  //
  // Every unit is probed, including one the model does not want: a
  // chronyd nobody asked for is `running (not in the config)`, a box
  // quietly taking its time from a source the model never named.
  // Skipping the probe would render that as `unknown`, which is a
  // fault state, and would hide a real one behind it.
  std::vector<ServiceStatus> out;
  for (const auto& want : PlanServiceUnits(cfg)) {
    ServiceStatus s;
    s.unit = want.unit;
    s.name = want.name;
    s.expected = want.wanted;
    s.zones = want.zones;
    s.interfaces = want.interfaces;
    if (want.unit == "f-dnsmasq.service") {
      for (const auto& z : want.zones) {
        if (cfg.ZoneServesDns(z) || !cfg.ZoneServesDhcp(z)) continue;
        for (const auto& n : cfg.InterfaceNamesInZone(z)) {
          s.dhcp_only_interfaces.push_back(n);
        }
      }
    }
    Probe(probe, &s);
    out.push_back(std::move(s));
  }

  // Log forwarding, when the document asks for it. rsyslog is the
  // distribution's unit and f adds a fragment to it, so it is a row
  // only while there is a fragment; it answers nobody on the box's
  // ports, so there is no binding to observe.
  if (!cfg.log_targets.empty()) {
    ServiceStatus s;
    s.unit = "rsyslog.service";
    s.name = "log forwarding (rsyslog)";
    s.expected = true;
    s.serves_clients = false;
    Probe(probe, &s);
    out.push_back(std::move(s));
  }

  // The port table is read once and shared: every service resolves its
  // listening addresses through the same view of the hardware, so they
  // cannot disagree about which port an address is on.
  auto ports = ObservePorts(probe.ports);
  for (auto& s : out) {
    if (s.serves_clients) ObserveBinding(probe, ports, &s);
  }
  return out;
}

auto QueryApplianceUnits(const ServiceProbe& probe)
    -> std::vector<ServiceStatus> {
  std::vector<ServiceStatus> out;
  for (const auto& [unit, name] :
       {std::pair<const char*, const char*>{"fd.service", "datapath (fd)"},
        {"f-confd.service", "configuration (f-confd)"},
        {"einheit-f-ui.service", "web console"}}) {
    ServiceStatus s;
    s.unit = unit;
    s.name = name;
    s.expected = true;
    s.serves_clients = false;
    Probe(probe, &s);
    // A box without the console (a host, a node) is not a box with a
    // console missing.
    if (s.state == ServiceState::kNotInstalled) continue;
    out.push_back(std::move(s));
  }
  return out;
}

auto ServiceFaults(const std::vector<ServiceStatus>& units)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& s : units) {
    if (s.Healthy()) continue;
    std::string line =
        std::format("{} ({}): {}", s.name, s.unit, ServiceStateName(s.state));
    if (s.Mismatched()) {
      line += " but not answering where the configuration binds it";
    } else if (!s.detail.empty()) {
      // The first line is the reason; the rest is in `show services`.
      line += ": " + s.detail.substr(0, s.detail.find('\n'));
    }
    out.push_back(std::move(line));
  }
  return out;
}

}  // namespace f::sysconfig
