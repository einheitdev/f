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
/// prefix left off): what a hairpin's source NAT gives the server, and
/// the public address a forward on an uplink is reached by. Refused,
/// naming the zone, when the box has none there or more than one.
auto BoxAddressIn(const ::f::sysconfig::SystemConfig& cfg,
                  const std::string& zone)
    -> std::expected<std::string, std::string>;

/// A hairpin's addresses, for a forward arriving on `zone` to a target
/// in `inside`: (the public address, `public_address` or else the
/// box's own on `zone`; the box's own address in `inside`, the source
/// the server sees). Refused in words that say what to name.
auto HairpinAddresses(const ::f::sysconfig::SystemConfig& cfg,
                      const std::string& zone, const std::string& inside,
                      const std::string& public_address)
    -> std::expected<std::pair<std::string, std::string>, std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_ZONE_HOLDING_H_
