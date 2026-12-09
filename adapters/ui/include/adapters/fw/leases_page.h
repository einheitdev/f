/// @file leases_page.h
/// @brief Traffic, Leases: who holds an address from this box's DHCP
/// server, live. The rows are the lease view of the live configuration
/// (`f::lease::CollectDevices`), with what the neighbour table says of
/// each address (online now, and on which port), the maker of each
/// network card from the MAC's first half where the box has the IEEE's
/// list, and what the console's lease history says (first seen, last
/// renewed, every event). The configuration of the servers stays on
/// Network, DHCP.
///
/// Everything here is a function of its inputs; the adapter reads the
/// files and asks the kernel.
// Copyright (c) 2026 Einheit Networks

#ifndef INCLUDE_ADAPTERS_FW_LEASES_PAGE_H_
#define INCLUDE_ADAPTERS_FW_LEASES_PAGE_H_

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/lease_watch.h"
#include "f/lease/view.h"

namespace einheit::adapters::fw {

/// Where Debian keeps the IEEE's list of who makes which network cards
/// (the `ieee-data` package), in the order they are tried. Nothing is
/// ever fetched.
inline const std::vector<std::string>& OuiPaths() {
  static const std::vector<std::string> kPaths = {
      "/usr/share/ieee-data/oui.txt", "/usr/share/misc/oui.txt",
      "/var/lib/ieee-data/oui.txt"};
  return kPaths;
}

/// The maker of a network card, by the first three bytes of its MAC.
class OuiTable {
 public:
  /// Read the IEEE's oui.txt: lines like `00-00-0C   (hex)\t\tCisco`.
  /// Other lines are skipped.
  static auto Parse(std::string_view text) -> OuiTable;
  /// The first of `paths` that can be read, or an empty table.
  static auto LoadFirst(const std::vector<std::string>& paths) -> OuiTable;

  /// The maker, or "" when the MAC's prefix is not in the list.
  auto Vendor(std::string_view mac) const -> std::string;
  /// Prefixes known.
  auto Size() const -> std::size_t { return makers_.size(); }
  /// The file it was read from, or "".
  auto Source() const -> const std::string& { return source_; }

 private:
  std::map<std::string, std::string> makers_;
  std::string source_;
};

/// What the page and its rows are made from.
struct LeasesPageInput {
  /// The lease view of the live configuration.
  ::f::lease::DeviceReport report;
  /// The caller's candidate of the system configuration: whether a
  /// lease can still be made a reservation there.
  std::string system_text;
  /// The configuration that is live: the zone of a device that is gone
  /// from the lease file and is known only from the history.
  std::string system_live;
  /// `ParseIpNeighbours` rows, and whether they could be read.
  nlohmann::json neighbours = nlohmann::json::array();
  bool neighbours_read = false;
  /// May be empty.
  const OuiTable* oui = nullptr;
  /// May be null.
  const LeaseHistory* history = nullptr;
  /// Unix seconds.
  std::int64_t now_s = 0;
  /// Whether the caller may change the system configuration.
  bool may_system = false;
  /// The filter: free text, a zone, a state (active, expired, static,
  /// offline) and only those first seen in the last hour.
  std::string q;
  std::string zone;
  std::string state;
  bool new_only = false;
  /// How lease changes reach the page ("inotify", ...).
  std::string source;
};

/// The rows that pass the filter and what the page says around them.
/// A device the lease view does not know (the device journal is only
/// written by `einheit-f show leases`) and whose last event in the
/// history is that it let its address go or let it run out is a row
/// too: it is gone.
auto LeasesPageView(const LeasesPageInput& in) -> nlohmann::json;

/// One device, for the inspector: what the page knows of it and its
/// events, newest first.
/// @param in As for the page; the filter is not used.
/// @param mac The device.
auto LeaseDeviceView(const LeasesPageInput& in, std::string_view mac)
    -> nlohmann::json;

/// The box's newest `n` lease events, for the history panel, oldest
/// first: the newest is the last, at the bottom of the panel.
auto LeaseEventsView(const LeaseHistory& history, std::size_t n,
                     std::int64_t now_s) -> nlohmann::json;

/// How long a lease still runs, as the page counts it down: "45s",
/// "33m 20s", "5h 07m", "2d 3h" (leases.js writes the same).
auto LeaseCountdown(std::int64_t seconds) -> std::string;

/// How one event reads: "took 10.9.0.50", "renewed", ...
auto LeaseEventWords(const LeaseEvent& e) -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_LEASES_PAGE_H_
