/// @file dhcp_view.h
/// @brief The DHCP servers of a system configuration as both clients
///     show them: `einheit-f show dhcp` and the console's DHCP page.
///
/// One derivation, on top of `SystemConfig::Handout`, so the CLI's
/// table and the console's cannot say different things about what a
/// client is handed, and neither can differ from the generated
/// dnsmasq file, which reads the same handout.
#ifndef INCLUDE_ADAPTERS_FW_DHCP_VIEW_H_
#define INCLUDE_ADAPTERS_FW_DHCP_VIEW_H_

#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

#include "f/sysconfig/model.h"

namespace einheit::adapters::fw {

/// A lease time as the system configuration writes it: the largest
/// unit that divides it (`12h`, `90m`, `45s`, `2d`).
auto FormatLeaseTime(std::uint32_t seconds) -> std::string;

/// What a DHCP option number is called, or empty for one this table
/// does not know. For a label beside the number, never a judgement.
auto DhcpOptionName(int code) -> std::string;

/// One DHCP server:
///
///     {"zone": "lan", "interfaces": ["lan0"], "served": true,
///      "address": "10.9.0.1", "subnet": "10.9.0.0/24",
///      "ranges": ["10.9.0.100-10.9.0.200"], "lease": "12h",
///      "lease_seconds": 43200, "static_only": false,
///      "gateway": "10.9.0.1", "gateway_is_box": true,
///      "dns": ["10.9.0.1"], "dns_is_box": true,
///      "ntp": [], "ntp_is_box": false,
///      "domain": "", "search": [],
///      "options": [{"code": 66, "name": "...", "value": "..."}],
///      "reservations": [{"mac": ..., "address": ..., "hostname": ...}],
///      "set": {"gateway": "", "dns": [], "ntp": []}}
///
/// `gateway`, `dns` and `ntp` are what a client gets, after the
/// defaults; `set` is what the document itself says, for a form that
/// must tell "this box, by default" from "this address, written".
auto DhcpServerJson(const ::f::sysconfig::SystemConfig& cfg,
                    const ::f::sysconfig::DhcpServer& d)
    -> nlohmann::json;

/// Every DHCP server of `cfg`, in document order, and the zones that
/// could have one and do not:
///
///     {"servers": [...], "free_zones": ["guest"]}
///
/// A free zone is a declared zone with no DHCP server and no port
/// that is itself a DHCP client (a server there would be refused,
/// SC022).
auto DhcpServersJson(const ::f::sysconfig::SystemConfig& cfg)
    -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_DHCP_VIEW_H_
