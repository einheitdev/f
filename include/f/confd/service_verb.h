/// @file service_verb.h
/// @brief `restart service <name>`: start again a service whose
///     configuration is fine and that has stopped or that systemd gave
///     up on.
///
/// A change to a service restarts it (docs/architecture.md, "A change
/// is judged by what it touches"); this is for the other case, a
/// service that went down for a reason outside its configuration (a
/// port somebody else held, memory) and stays down after the reason is
/// gone. Only f's own service modules may be named, never fd, f-confd
/// or an arbitrary unit, and only by an operator or an admin. It does
/// `systemctl reset-failed` and `systemctl restart`, then reads the
/// unit back after it has had time to fail, and answers with what
/// systemd says, never with the exit code.

#ifndef INCLUDE_F_CONFD_SERVICE_VERB_H_
#define INCLUDE_F_CONFD_SERVICE_VERB_H_

#include <chrono>
#include <optional>
#include <string>

#include "einheit/cli/confd/runtime.h"
#include "f/sysconfig/service_units.h"

namespace f::confd {

/// The verb's name on the wire.
inline constexpr const char* kServiceRestartVerb = "service_restart";

/// The unit of a service a client may name, by the name the CLI and
/// the console use (`dnsmasq`, `chrony`, `rsyslog`, `ssh`) or by its
/// unit; nothing when it is not one of f's services.
auto RestartableUnit(const std::string& name) -> std::optional<std::string>;

/// The verb: `service_restart <name>`. Answers
/// `{"unit", "state", "healthy", "detail"}`; an error naming the unit
/// when it does not run afterwards.
/// @param ops How to ask and tell systemd.
/// @param settle How long a restarted unit is given before it is read
///     back the second time.
auto ServiceRestartVerb(sysconfig::SystemdOps ops,
                        std::chrono::milliseconds settle)
    -> einheit::cli::confd::ProductVerb;

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_SERVICE_VERB_H_
