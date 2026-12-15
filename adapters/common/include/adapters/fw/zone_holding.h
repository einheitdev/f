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
#include <utility>

#include "f/sysconfig/model.h"

namespace einheit::adapters::fw {

/// The zone whose subnet holds `address`: the zone of the one
/// interface with a static IPv4 address whose network contains it.
/// Refused, naming the address, when it is not an IPv4 address, when
/// no zone's subnet holds it, and when more than one does.
auto ZoneHolding(const ::f::sysconfig::SystemConfig& cfg,
                 const std::string& address)
    -> std::expected<std::string, std::string>;

/// The box's own static IPv4 address in `zone` (`10.10.0.1`, its
/// prefix left off): the public address a forward on an uplink is
/// reached by. Refused, naming the zone, when the box has none there or
/// more than one.
auto BoxAddressIn(const ::f::sysconfig::SystemConfig& cfg,
                  const std::string& zone)
    -> std::expected<std::string, std::string>;

/// A hairpin's public address, for a forward arriving on `zone`:
/// `public_address`, or else the box's own on `zone`. It is the source
/// the server sees too (FWL_V04_SPEC.md § A port forward from its own
/// segment). Refused in words that say what to name.
auto HairpinPublic(const ::f::sysconfig::SystemConfig& cfg,
                   const std::string& zone,
                   const std::string& public_address)
    -> std::expected<std::string, std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_ZONE_HOLDING_H_
