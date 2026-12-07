/// @file policy_zones.h
/// @brief Which interface the policy filters in which zone, as text
/// edits of the candidate.
///
/// `zone lan = [lan0, lan1]` is the policy's own statement of where a
/// zone's program is attached. Moving a port from one zone to another
/// changes which rules its packets meet, so it is a policy change like
/// a rule: an edit of the candidate here, text in and text out, applied
/// by the pipeline (policy_change.h) and never written to the box from
/// a form.
///
/// A zone declared on one line is edited in place, keeping its
/// attribute block and comment. One written over several lines is the
/// editor's, and the edit says so.

#ifndef INCLUDE_ADAPTERS_FW_POLICY_ZONES_H_
#define INCLUDE_ADAPTERS_FW_POLICY_ZONES_H_

#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "adapters/fw/policy_builder.h"

namespace einheit::adapters::fw {

/// A `zone` or `endpoints` declaration as the policy text has it.
struct PolicyZone {
  std::string name;
  /// The interfaces in its bracket list, in order. Empty for an
  /// `endpoints` zone: those are attached at runtime.
  std::vector<std::string> interfaces;
  /// True for `endpoints <name>`.
  bool endpoints = false;
  /// False when the declaration runs over several lines, which only
  /// the editor changes.
  bool editable = false;
  /// 1-based line of the declaration.
  int line = 0;
};

/// Every zone the document declares, in order.
auto ReadPolicyZones(std::string_view document) -> std::vector<PolicyZone>;

/// The zone that lists `iface`, or empty.
auto PolicyZoneOf(std::string_view document, const std::string& iface)
    -> std::string;

/// Put `ifaces` into `zone`, taking each out of the zone that lists it
/// now. Refused when `zone` is not declared, is an endpoints zone, or
/// when a zone would be left with no interface (FWL has no empty zone:
/// the refusal names the zone and says what to do instead).
auto AssignInterfaces(std::string_view document, const std::string& zone,
                      const std::vector<std::string>& ifaces)
    -> std::expected<BuilderEdit, std::string>;

/// Take `ifaces` out of the zones that list them: the policy then
/// filters nothing on them. Refused when a zone would be left empty.
auto UnassignInterfaces(std::string_view document,
                        const std::vector<std::string>& ifaces)
    -> std::expected<BuilderEdit, std::string>;

/// Declare a new zone holding `ifaces` (taken out of the zones that
/// list them now) with an `@xdp(<zone>)` block that drops everything:
/// a new zone filters from its first packet, and rules are added to
/// it in the builder.
auto AddPolicyZone(std::string_view document, const std::string& zone,
                   const std::vector<std::string>& ifaces)
    -> std::expected<BuilderEdit, std::string>;

/// Delete `zone`: its declaration and every block that is its own
/// (`@xdp(zone)`, with the comment directly above it). Refused for an
/// endpoints zone, for a declaration over several lines, and while
/// another block still names the zone (`redirect to <zone>`), with the
/// lines that do: deleting it under them would leave a policy that
/// does not compile.
auto RemovePolicyZone(std::string_view document, const std::string& zone)
    -> std::expected<BuilderEdit, std::string>;

/// The interfaces a command line names: each word an interface, or a
/// range `eth1-eth24` (the same name before the number on both sides,
/// the first number not above the second, at most 256 ports), in the
/// order given and each once.
auto ExpandInterfaces(const std::vector<std::string>& words)
    -> std::expected<std::vector<std::string>, std::string>;

/// True for a name FWL accepts for an interface in a zone's list:
/// lowercase letters, digits and `_`, at most 15 characters.
auto IsInterfaceName(std::string_view name) -> bool;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_POLICY_ZONES_H_
