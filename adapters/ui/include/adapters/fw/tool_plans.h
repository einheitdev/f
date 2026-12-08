/// @file tool_plans.h
/// @brief Network, Diagnostics: what a form may become. Each tool's
/// form is read field by field into an argument vector, or refused in
/// plain words; nothing a browser sends is ever a command line.
///
/// | tool  | program          | what it may do                          |
/// |-------|------------------|-----------------------------------------|
/// | ping  | ping (iputils)   | ICMP echo to an address or a name, from |
/// |       |                  | a zone's address, with a size and DF    |
/// | trace | f-probe, else    | ICMP echo per hop; tracepath sends UDP  |
/// |       | tracepath        |                                         |
/// | dns   | dig              | one query of a name and a type, at the  |
/// |       |                  | box's resolver, its forwarder, an       |
/// |       |                  | upstream of it or an address; or the    |
/// |       |                  | same query at each of them              |
/// | scan  | nmap             | TCP connect scan (no raw sockets, no    |
/// |       |                  | OS detection, no scripts) of the box's  |
/// |       |                  | own networks; elsewhere only confirmed  |
/// | http  | curl             | one GET of an http or https URL, no     |
/// |       |                  | redirect followed, nothing saved        |
///
/// The rules every tool keeps:
///
/// - A target is an address as `inet_pton` reads one, a host name of
///   letters, digits and `-` joined by dots (a DNS name may also have
///   `_` and end in a dot), a prefix where a scan takes one, or a URL
///   of the plain form `curl` is given. None of them can begin with
///   `-`, and every program is given `--` before it as well where it
///   reads one.
/// - A name with letters beyond ASCII is refused and asked for in its
///   `xn--` form: the box does not guess at an international name.
/// - Every number has a range and a default; every choice is one of a
///   fixed list. A field that is not one is refused, never dropped.
/// - Every run has a deadline.

#ifndef INCLUDE_ADAPTERS_FW_TOOL_PLANS_H_
#define INCLUDE_ADAPTERS_FW_TOOL_PLANS_H_

#include <expected>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/tool_runs.h"

namespace einheit::adapters::fw {

/// One of the box's own addresses, with its network.
struct ToolNet {
  /// The address.
  std::string address;
  /// Its prefix length.
  int prefix = 0;
  /// The interface.
  std::string iface;
  /// Its zone, or empty.
  std::string zone;
};

/// What a plan is decided against: the box as it is now.
struct ToolEnv {
  /// The full path of a program, or empty when the box does not have
  /// it (FindToolProgram).
  std::function<std::string(const std::string& name)> program;
  /// The box's own addresses and networks.
  std::vector<ToolNet> nets;
  /// An address the box's DNS forwarder answers on, or empty.
  std::string forwarder;
  /// The forwarder's upstream resolvers.
  std::vector<std::string> upstreams;
  /// A host name's addresses, for a scan (which is given an address,
  /// never a name). May be empty: a scan then takes addresses only.
  std::function<std::vector<std::string>(const std::string& name)>
      resolve;
};

/// The tools, in the order the page offers them.
auto ToolNames() -> const std::vector<std::string>&;

/// The packages that hold each tool's program, for the page to say
/// what is missing: {tool: {program, package, installed}}.
auto ToolPrograms(const ToolEnv& env) -> nlohmann::json;

/// The record types a DNS query may ask for.
auto DnsTypes() -> const std::vector<std::string>&;

/// True for a DNS name: labels of letters, digits, `-` and `_` (not
/// `-` first or last), joined by dots, at most 253 long, optionally
/// ending in a dot.
auto IsDnsName(std::string_view s) -> bool;

/// True for a list of TCP ports: numbers from 1 to 65535 and ranges
/// `a-b` (a < b), separated by commas, at most 32 items.
auto IsPortList(std::string_view s) -> bool;

/// The URL an HTTP check may fetch, made plain, or why not: `http` or
/// `https`, a host that is an address (an IPv6 one in brackets) or a
/// host name, an optional port, and a path and query of printable
/// characters without spaces, quotes, backslashes, braces or
/// brackets. No user and no password in it.
auto PlainUrl(std::string_view url) -> std::expected<std::string, std::string>;

/// Whether `address` (or every address of `prefix`) is the box's own or
/// on one of its networks.
auto InsideNets(const std::string& address, int prefix,
                const std::vector<ToolNet>& nets) -> bool;

/// Decide a run from a form, or say why not.
/// @param form `{tool, ...}`, the fields of that tool's form.
/// @param env The box.
/// @returns The plan, every step's program a full path.
auto PlanTool(const nlohmann::json& form, const ToolEnv& env)
    -> std::expected<ToolPlan, std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_TOOL_PLANS_H_
