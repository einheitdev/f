/// @file feature_gate.h
/// @brief What the feature switches mean for the two clients: which
///     commands and which console surfaces exist on this box.
///
/// The switches themselves are `f/sysconfig/features.h`; f-confd
/// enforces them. This is the one place that says what hangs on each
/// of them in the CLI and the console, so that a verb the CLI hides is
/// the form the console hides, and a feature added later is one row in
/// each table here.
///
/// The CLI does not register a command whose features are off: it is
/// absent from `help`, from completion and from the overview, and
/// typing it is answered with why (`RefusalFor`). The console calls
/// `ConsoleAllows` for a nav entry, a page, a route or a form before
/// it renders or serves one.
#ifndef INCLUDE_ADAPTERS_FW_FEATURE_GATE_H_
#define INCLUDE_ADAPTERS_FW_FEATURE_GATE_H_

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {

/// What a command or a surface needs in order to exist.
struct FeatureNeed {
  /// Every one of these must be on.
  std::vector<::f::sysconfig::Feature> all;
  /// And, when not empty, at least one of these.
  std::vector<::f::sysconfig::Feature> any;

  /// True when nothing is needed: the thing is always there.
  auto Always() const -> bool { return all.empty() && any.empty(); }
};

/// What the CLI command with this wire name needs. A wire name that
/// is not in the table needs nothing.
auto NeedOfWire(std::string_view wire) -> FeatureNeed;

/// Every wire name the table gates, for tests and for the reference.
auto GatedWires() -> std::vector<std::string>;

/// True when `need` is met by `features`.
auto Met(const FeatureNeed& need,
         const ::f::sysconfig::FeatureSet& features) -> bool;

/// Why a command with this wire name is not on this box: "DHCP is
/// turned off on this box (/etc/f/features.yaml)". nullopt when it
/// is.
auto RefusalFor(std::string_view wire,
                const ::f::sysconfig::FeatureSet& features)
    -> std::optional<std::string>;

/// The feature keys a wire name hangs on, as the reference prints
/// them: "dhcp", "policy-edit + tables", "dhcp / dns / ntp". Empty
/// for a command that is always there.
auto FeatureLabel(std::string_view wire) -> std::string;

/// One thing the console shows or serves.
struct ConsoleSurface {
  /// "nav", "page", "route", "form" or "text".
  std::string kind;
  /// Its stable id: a nav key ("policy.tables"), a path
  /// ("/network/edit"), a form id ("detail-address"), or for a route
  /// that carries an op, `<path>#<op>` ("/network/edit#vlan").
  std::string id;
  /// What it is, for whoever maps it to a template.
  std::string what;
  FeatureNeed need;
};

/// Every console surface a feature gates. A surface that is not
/// listed is always there.
auto ConsoleSurfaces() -> const std::vector<ConsoleSurface>&;

/// True when the console should render or serve the surface `id`. An
/// id that is not in `ConsoleSurfaces()` is allowed.
auto ConsoleAllows(std::string_view id,
                   const ::f::sysconfig::FeatureSet& features) -> bool;

/// Why the console refuses a request for surface `id` (for the 404 or
/// 403 body). nullopt when it is allowed.
auto ConsoleRefusal(std::string_view id,
                    const ::f::sysconfig::FeatureSet& features)
    -> std::optional<std::string>;

/// The resolved set as JSON: what `show features` renders and what a
/// template can branch on.
///
///     {"ok": true, "profile": "host", "source": "/etc/f/...",
///      "summary": "...", "errors": [...],
///      "on": {"dhcp": false, ...},
///      "features": [{"feature": "dhcp", "title": "DHCP",
///                    "state": "off", "origin": "profile",
///                    "gates": "..."}, ...]}
auto FeaturesJson(const ::f::sysconfig::FeatureSet& features)
    -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_FEATURE_GATE_H_
