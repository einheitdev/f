/// @file adapter.h
/// @brief Factory for the f firewall CLI adapter.

#ifndef INCLUDE_ADAPTERS_FW_ADAPTER_H_
#define INCLUDE_ADAPTERS_FW_ADAPTER_H_

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "einheit/cli/adapter.h"
#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {

/// Create the f firewall CLI adapter with every command: the
/// appliance, and what the reference page documents.
auto NewFwAdapter()
    -> std::unique_ptr<cli::ProductAdapter>;

/// Create the adapter for a box with these feature switches. A
/// command whose feature is off is not in `Commands()`, so it is
/// absent from `help`, the overview and completion alike.
auto NewFwAdapter(const ::f::sysconfig::FeatureSet& features)
    -> std::unique_ptr<cli::ProductAdapter>;

/// The answer to typing a command this box does not register because
/// its feature is off: "DHCP is turned off on this box
/// (/etc/f/features.yaml)". nullopt when `tokens` do not name such a
/// command, and the caller's own "no matching command" stands.
///
/// Call it only after the registered commands failed to parse the
/// line: `confirm system` must not be answered for the hidden
/// `confirm`.
auto HiddenCommandAnswer(const ::f::sysconfig::FeatureSet& features,
                         const std::vector<std::string>& tokens)
    -> std::optional<std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_ADAPTER_H_
