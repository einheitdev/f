/// @file dhcp_page.h
/// @brief Network, DHCP: the servers `system.yaml` binds to zones, the
/// addresses it reserves, who holds a lease now, and what this box
/// was itself leased on a port where it is the client.
///
/// Four sources, kept apart on the page as they are here: the system
/// configuration (the caller's candidate of it, so an edit shows where
/// it was made), dnsmasq's lease file (who holds what, read and never
/// written), the configuration that is live (what those leases came
/// out of), and systemd-networkd (what an uplink was leased). Every
/// one of them can be missing, and the page then says which, with
/// what to do about it, instead of drawing an empty table.
///
/// Everything here is a function of its inputs: the adapter reads the
/// files and asks networkd, and a test hands in text.

#ifndef INCLUDE_ADAPTERS_FW_DHCP_PAGE_H_
#define INCLUDE_ADAPTERS_FW_DHCP_PAGE_H_

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/lease/view.h"

namespace einheit::adapters::fw {

/// A port on which this box is a DHCP client, and its lease.
struct UplinkLease {
  std::string iface;
  /// The zone the port is in, from the system configuration.
  std::string zone;
  /// False when networkd could not be asked; `why` says so.
  bool readable = false;
  std::string why;
  /// True when networkd holds a DHCPv4 lease for the port.
  bool leased = false;
  /// The leased address with its prefix length, `192.0.2.110/24`.
  std::string address;
  /// The router the lease named, or empty.
  std::string gateway;
  /// The DHCP server that gave the lease.
  std::string server;
  /// The resolvers the lease named.
  std::vector<std::string> dns;
  /// Seconds since the lease was given or last renewed; -1 unknown.
  std::int64_t held_s = -1;
  /// Seconds until the address stops being valid; -1 unknown.
  std::int64_t left_s = -1;
  /// Seconds until networkd asks to renew it; -1 unknown or past.
  std::int64_t renew_in_s = -1;
};

/// Read one port's lease out of `networkctl status <iface>
/// --json=short`.
///
/// networkd stamps a lease in microseconds of CLOCK_BOOTTIME, so the
/// caller hands in that clock's reading from the same moment.
/// @param networkctl_json What networkctl printed.
/// @param boottime_usec CLOCK_BOOTTIME now, in microseconds.
/// @returns the lease; `readable` false when the text is not what
///     networkctl prints, `leased` false when it names no DHCPv4
///     address.
auto ParseUplinkLease(std::string_view networkctl_json,
                      std::int64_t boottime_usec) -> UplinkLease;

/// What the page is made from.
struct DhcpPageInput {
  /// The caller's candidate of the system configuration.
  std::string system_text;
  /// The configuration on disk, which the leases came out of.
  std::string system_live;
  /// The lease view of the live configuration.
  ::f::lease::DeviceReport report;
  /// Unix seconds.
  std::int64_t now_s = 0;
  /// One entry per port that is a DHCP client in the live
  /// configuration, asked of networkd by the adapter.
  std::vector<UplinkLease> uplinks;
};

/// The page:
///
///     {"parses": true, "error": "",
///      "servers": [{..., "ranges_text", "handout", "state",
///                   "leases_held", "form": "<json>"}],
///      "removed": ["guest"], "free_zones": [...],
///      "reservations": [{"mac", "address", "hostname", "zone",
///                        "now", "now_state", "form": "<json>"}],
///      "leases": [{"address", "mac", "hostname", "zone", "expires",
///                  "reserved", "can_reserve", "form": "<json>"}],
///      "leases_state": {"ok", "headline", "detail"},
///      "uplinks": [{"iface", "zone", "state", "address", ...}],
///      "counts": {"servers", "reservations", "leases"}}
///
/// A server's `form` and a reservation's are what their sheet is
/// filled from: the document's own values, not the defaults.
auto DhcpPageView(const DhcpPageInput& in) -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_DHCP_PAGE_H_
