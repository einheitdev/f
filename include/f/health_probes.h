/// @file health_probes.h
/// @brief The four declarative health checks `commit auto` can arm.
///
/// The framework owns the contract — the hard timeout, the script
/// runner, the grammar checker, the rule that only a healthy verdict
/// confirms. It deliberately ships no probes: what is worth watching is
/// a product fact, and a framework-supplied default would be a probe
/// nobody validated against the box it runs on. These are f's four:
///
///     service <unit> active
///     link <interface> up
///     ping <address>
///     counter <name> increasing
///
/// Schema-validated, auditable, no code — an operator arms one by
/// typing it, and nothing on the box executes anything they wrote.
///
/// **They run on the box.** Every one of them reads something local:
/// systemd through the same `ClassifyState` `show services` uses,
/// sysfs, `fd`'s own control socket, and — for `ping` alone — a packet
/// this machine sends. A checker on the operator's laptop cannot
/// confirm a commit that just severed management, which is the exact
/// scenario the confirm window exists for.
///
/// **Three of the four are passive.** `service`, `link` and `counter`
/// read evidence the box already has: what systemd did, what the driver
/// says, what the datapath counted while doing its job. `ping` is the
/// odd one out and it is the one to reach for last, because the new
/// policy may be correctly refusing exactly the packet the probe
/// depends on. That is why a ping that gets no answer here is
/// `no_evidence` and never `unhealthy`: a health check that a CORRECT
/// firewall rule causes to FAIL rolls back good configurations, and an
/// operator who has watched that happen twice stops using the feature.

#ifndef INCLUDE_F_HEALTH_PROBES_H_
#define INCLUDE_F_HEALTH_PROBES_H_

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "einheit/cli/confd/health.h"
#include "f/counters.h"

namespace f {

/// What systemd said about one unit. The four fields `ClassifyState`
/// weighs, plus whether we managed to ask at all — because "systemd
/// did not answer" and "the unit is not running" are different findings
/// and only one of them is about the unit.
struct UnitObservation {
  bool asked = false;
  std::string active_state;
  std::string result;
  std::string load_state;
  int restarts = 0;
};

/// What the kernel says about one interface.
struct LinkObservation {
  /// False when there is no such interface. During a `.link` rename
  /// this is a transient truth, not a fault, which is why the probe
  /// reports it as no-evidence rather than as a failure.
  bool present = false;
  /// `operstate` verbatim: up / down / dormant / lowerlayerdown /
  /// unknown / notpresent / testing.
  std::string operstate;
  /// `carrier`, when the driver has one. Absent for devices that do not
  /// implement it — a veth with no peer up, a tunnel — which is exactly
  /// the population whose `operstate` is `unknown`.
  std::optional<bool> carrier;
};

/// The seams. Injected so that every decision each probe makes is
/// reachable from a unit test with no systemd, no NIC and no daemon —
/// and so that the counter probe can be driven through the states an
/// `fd` only produces under a contrived policy.
struct HealthProbeDeps {
  /// Ask systemd about one unit.
  std::function<UnitObservation(const std::string& unit)> unit;
  /// Ask the kernel about one interface.
  std::function<LinkObservation(const std::string& ifname)> link;
  /// Ask `fd` for the loaded policy's named counters (opcode 12).
  /// nullopt means fd could not be asked at all — which is a fact about
  /// the daemon, never a counter reading of zero.
  std::function<std::optional<std::vector<ZoneCounters>>()> counters;
  /// Run a program. Defaults to the framework's script runner; injected
  /// so the ping probe's decision table is testable without a network.
  std::function<einheit::cli::confd::HealthResult(
      const std::vector<std::string>& argv,
      const einheit::cli::confd::HealthContext& ctx)>
      run;
};

/// The production seams: systemctl, sysfs, fd's control socket, and
/// the framework's script runner.
/// @param fd_socket Where `fd` listens, e.g. `ipc:///run/f/fd.sock`.
auto DefaultHealthProbeDeps(const std::string& fd_socket)
    -> HealthProbeDeps;

/// Register f's four probes on `registry`.
///
/// `deps` is copied into each factory, so the registry may outlive the
/// caller's locals — it is read from a worker thread inside confd.
auto RegisterHealthProbes(einheit::cli::confd::HealthRegistry* registry,
                          HealthProbeDeps deps) -> void;

// The four probes are also exposed directly, because their decision
// tables are the interesting part and a test that has to go through the
// registry to reach them is a test of the registry.

/// `service <unit> active`.
auto MakeServiceProbe(HealthProbeDeps deps, std::string unit)
    -> std::unique_ptr<einheit::cli::confd::Probe>;

/// `link <interface> up`.
auto MakeLinkProbe(HealthProbeDeps deps, std::string ifname)
    -> std::unique_ptr<einheit::cli::confd::Probe>;

/// `ping <address>`. Null when `address` is not an address literal.
///
/// A hostname is refused on purpose, and not for tidiness: resolving it
/// needs DNS, DNS is one of the things a bad commit takes down, and a
/// probe that fails because its own name lookup broke reports the
/// wrong fault about the wrong subsystem.
auto MakePingProbe(HealthProbeDeps deps, const std::string& address)
    -> std::unique_ptr<einheit::cli::confd::Probe>;

/// `counter <name> increasing`.
///
/// The passive-evidence probe, and the one whose design question is
/// sharp. It takes a baseline on its first evaluation and compares
/// every later reading against it, for as long as the window is open.
///
/// Three outcomes, and the middle one is the whole argument:
///   - the counter moved            -> healthy. Traffic the policy was
///     supposed to pass is being passed and counted.
///   - the counter has not moved    -> **no evidence**. A quiet link is
///     not a failed one. Reporting this as a failure rolls back a
///     healthy box at three in the morning because nobody happened to
///     be using it, and that is the outcome that teaches an operator to
///     stop arming health checks at all.
///   - fd cannot be asked, or the
///     name is not in the policy    -> could-not-run / unhealthy
///     respectively, kept apart for the same reason `show counters`
///     keeps its four kinds of empty apart.
///
/// No-evidence does not confirm — nothing but healthy does — so a
/// genuinely idle window still ends in the rollback `commit confirmed`
/// would have given it. What it buys is that the operator reads *why*,
/// and that a link which carries a single packet at minute four of a
/// five-minute window confirms, because the probe is still watching.
auto MakeCounterProbe(HealthProbeDeps deps, std::string name)
    -> std::unique_ptr<einheit::cli::confd::Probe>;

}  // namespace f

#endif  // INCLUDE_F_HEALTH_PROBES_H_
