/// @file zone_holding.h
/// @brief Which zone of the system configuration an address lives in.
///
/// A port forward's `redirect` has to name the zone its target is in.
/// That is asked of the model and not of the operator: a redirect
/// that names the wrong zone sends frames where nothing inspects them,
/// and the system configuration already says which segment an address
/// belongs to. `einheit-f set forward` and the console's forward form
/// both ask here.

#ifndef INCLUDE_ADAPTERS_FW_ZONE_HOLDING_H_
#define INCLUDE_ADAPTERS_FW_ZONE_HOLDING_H_

#include <expected>
#include <string>

#include "f/sysconfig/model.h"

namespace einheit::adapters::fw {

/// The zone whose subnet holds `address`: the zone of the one
/// interface with a static IPv4 address whose network contains it.
/// Refused, naming the address, when it is not an IPv4 address, when
/// no zone's subnet holds it, and when more than one does.
auto ZoneHolding(const ::f::sysconfig::SystemConfig& cfg,
                 const std::string& address)
    -> std::expected<std::string, std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_ZONE_HOLDING_H_
