/// @file diagnostics.h
/// @brief Network, Diagnostics: ping, traceroute and a DNS lookup run
/// from the box, and its neighbour table.
///
/// A person at a browser names a target and the box runs a program
/// about it. Everything here exists to keep that from being more than
/// it says:
///
/// - **No shell, ever.** A request becomes an argument vector
///   (`DiagnosticPlan`) and the program is started with `posix_spawn`
///   from a fixed directory list. Nothing a browser sent is a command
///   line, and nothing is interpolated into one.
/// - **The target is an address or a host name, by a strict pattern.**
///   An IPv4 or IPv6 address as `inet_pton` reads it, or labels of
///   letters, digits and `-` joined by dots. It can therefore not
///   begin with `-` (it would be read as an option), and it is passed
///   after `--` as well.
/// - **Every number is capped**: how many probes, how long each may
///   wait, how many hops, and the whole run has a deadline after which
///   it is killed. Its output is capped too.
/// - **Rate limited**: the runner (tool_runs.h) holds a few runs at a
///   time on the box, one per user, and a pause between runs of one
///   user.
/// - **No privilege.** The programs are run as the console's own user
///   (www-data on an appliance, with NoNewPrivileges): `ping` through
///   the kernel's unprivileged ICMP sockets, `traceroute` or
///   `tracepath` with UDP probes, `getent` for the lookup, `ip` to
///   read the neighbour table. There is no helper, no sudo rule and no
///   capability for this page.
///
/// What is decided is a function of its inputs and is tested as one.
/// The runs themselves, their stream and their history are
/// tool_runs.h's.

#ifndef INCLUDE_ADAPTERS_FW_DIAGNOSTICS_H_
#define INCLUDE_ADAPTERS_FW_DIAGNOSTICS_H_

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// True when `s` is an IPv4 or IPv6 address as `inet_pton` reads one.
auto IsDiagAddress(const std::string& s) -> bool;

/// True when `s` is a host name: labels of letters, digits and `-`
/// (not first, not last), joined by single dots, at most 253 long.
auto IsDiagHostName(std::string_view s) -> bool;

/// The directories a diagnostic program is looked for in, in order.
auto DiagProgramDirs() -> const std::vector<std::string>&;

/// The full path of `name` in `DiagProgramDirs()`, or empty. `name` is
/// one of the runner's own words, never a browser's.
auto FindDiagProgram(const std::string& name) -> std::string;

/// The neighbour table from `ip -j neigh show`, as rows `{"address",
/// "mac", "dev", "state", "family", "router"}` sorted by port and
/// address. An entry with no link-layer address (FAILED, INCOMPLETE)
/// is kept with `mac` empty: that somebody is asked for and does not
/// answer is what the table is read for.
auto ParseIpNeighbours(std::string_view ip_json) -> nlohmann::json;

/// The same rows from the text of `/proc/net/arp`, IPv4 only: for a
/// box without `ip`.
auto ParseProcArp(std::string_view proc_net_arp) -> nlohmann::json;

/// Network, Diagnostics, the neighbour panel:
///
///     {"neighbours": [{..., "zone": "lan", "state_class": "good"}],
///      "read": true, "source": "ip neigh", "count": 3}
///
/// @param rows The parsed table.
/// @param read False when neither source could be read.
/// @param source What was read: `ip neigh` or `/proc/net/arp`.
/// @param system_live The applied `system.yaml`, for each port's zone.
auto NeighboursView(const nlohmann::json& rows, bool read,
                    const std::string& source,
                    std::string_view system_live) -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_DIAGNOSTICS_H_
