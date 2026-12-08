/// @file services_page.h
/// @brief Network: DNS, NTP, Routes and Logging, and Settings: Backup.
/// What `system.yaml` says of each service, as the caller's candidate
/// has it against what is live, and what the box itself reports beside
/// it (the clock's state, the kernel's routing table).
///
/// Each page is modelled on Network, DHCP (`dhcp_page.h`): its rows
/// are the candidate of the system configuration, a row the candidate
/// adds or changes says so, and every change is an edit of that
/// candidate (`system_change.h`, POST /network/edit) applied by f-confd
/// from Network, Change with a confirm window. What is only read (the
/// clock, the kernel's routes) is kept apart from what is configured
/// and is never written.
///
/// Everything here is a function of its inputs: the adapter reads the
/// files and asks the box, and a test hands in text.

#ifndef INCLUDE_ADAPTERS_FW_SERVICES_PAGE_H_
#define INCLUDE_ADAPTERS_FW_SERVICES_PAGE_H_

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "f/sysconfig/backup.h"
#include "f/sysconfig/chrony.h"

namespace einheit::adapters::fw {

/// Network, DNS: the forwarder of each zone.
///
///     {"parses": true, "error": "",
///      "forwarders": [{"zone": "lan", "upstreams": "9.9.9.9 1.1.1.1",
///         "upstreams_text": "9.9.9.9, 1.1.1.1", "inherits": false,
///         "answers_on": "10.9.0.1", "served": true, "rebind": "",
///         "state": "new", "form": "{...}"}],
///      "free_zones": ["guests"], "removed": ["dmz"],
///      "hosts": [{"name": "nas.lab.example", "address": "10.9.0.7",
///         "state": "", "form": "{...}"}],
///      "hosts_removed": [], "hosts_idle": false}
///
/// `hosts_idle` is true when names are kept and no zone forwards DNS:
/// nothing answers with them.
///
/// @param system_text The caller's candidate of `system.yaml`.
/// @param system_live The `system.yaml` that is applied.
auto DnsPageView(std::string_view system_text,
                 std::string_view system_live) -> nlohmann::json;

/// Network, NTP: where the box learns the time, which zones it serves
/// it to, and whether the clock can be believed now.
///
///     {"parses": true, "error": "",
///      "services": [{"zone": "lan", "upstreams": "pool.ntp.org",
///         "upstreams_text": "pool.ntp.org", "serve": true,
///         "state": "", "form": "{...}"}],
///      "free_zones": [...], "removed": [...],
///      "clock": {"trust": "synchronised", "state": "good",
///         "words": "synchronised", "detail": "...", "reference": "...",
///         "error": "within 12 ms", "rtc": "rtc0", "banner": ""}}
///
/// @param clock What the box says of its clock (`QueryTime`).
auto NtpPageView(std::string_view system_text,
                 std::string_view system_live,
                 const ::f::sysconfig::TimeStatus& clock)
    -> nlohmann::json;

/// The kernel's IPv4 routing table from the text of `/proc/net/route`,
/// as rows `{"to", "via", "dev", "metric", "family": 4, "up"}`; a
/// route with no gateway has `via` empty (it is on the link).
auto ParseKernelRoutes4(std::string_view proc_net_route)
    -> nlohmann::json;

/// The kernel's IPv6 routing table from `/proc/net/ipv6_route`, as the
/// same rows with `"family": 6`. Routes of the loopback device and the
/// kernel's own multicast and local entries are left out: they are on
/// every box and say nothing about where traffic goes.
auto ParseKernelRoutes6(std::string_view proc_net_ipv6_route)
    -> nlohmann::json;

/// Network, Routes: the static routes of the candidate, the default
/// gateways that are routes too, and the table the kernel has now.
///
///     {"parses": true, "error": "",
///      "routes": [{"to": "10.20.0.0/16", "via": "10.9.0.254",
///         "interface": "lan0", "derived": true, "metric": "",
///         "state": "new", "form": "{...}"}],
///      "gateways": [{"interface": "wan0", "via": "192.0.2.1"}],
///      "removed": ["10.30.0.0/16"],
///      "kernel": [...], "kernel_read": true}
///
/// @param kernel The rows of both kernel tables, IPv4 first.
/// @param kernel_read False when the kernel's table could not be read:
///     that is said, and is not an empty table.
auto RoutesPageView(std::string_view system_text,
                    std::string_view system_live,
                    const nlohmann::json& kernel, bool kernel_read)
    -> nlohmann::json;

/// Network, Logging: where the log is copied to.
///
///     {"parses": true, "error": "",
///      "targets": [{"host": "192.0.2.5", "port": 514,
///         "protocol": "udp", "state": "", "live": true,
///         "form": "{...}"}],
///      "removed": ["10.0.0.9"]}
///
/// `live` is true for a collector the applied configuration has too:
/// only such a one receives a test line.
auto LoggingPageView(std::string_view system_text,
                     std::string_view system_live) -> nlohmann::json;

/// The line a forwarding test writes to the box's log, and what the
/// page says of it. The token makes the line findable at the
/// collector: `einheit-f log forwarding test 7f3a9c21, asked by ada`.
auto LogTestLine(std::string_view token, std::string_view user)
    -> std::string;

/// Write one line to this box's system log (syslog, facility daemon,
/// priority notice): the path every log line of the box takes, and so
/// the one a forwarding test has to take.
auto WriteBoxLog(const std::string& line) -> void;

/// The most a restore upload may be, in bytes. A box's configuration
/// is a few kilobytes; a megabyte is a generous bound that still keeps
/// an upload from being a way to fill the box's memory.
inline constexpr std::size_t kBackupMostBytes = 1024 * 1024;

/// The name a downloaded backup is saved under:
/// `fw-edge-01-20261208T120311Z.f-backup`. Only letters, digits, `-`
/// and `.` of the hostname are kept, so no name a box was given can
/// put anything else into a response header.
auto BackupFileName(std::string_view hostname, std::int64_t now_s)
    -> std::string;

/// Read an uploaded backup, defensively, and join it to this box
/// without writing anything.
///
/// Refused before it is parsed when it is empty, larger than
/// `kBackupMostBytes`, or not text (a NUL byte, or bytes that are not
/// UTF-8). After that `PlanLoad` decides: a document that is not a
/// backup, a format this build cannot read, or a digest that does not
/// match (a truncated or edited file) is refused in its words.
///
/// @param text The uploaded document.
/// @param ports The ports of this box, for the interface pins.
auto ReadBackupUpload(std::string_view text,
                      const ::f::sysconfig::PortTable& ports)
    -> std::expected<::f::sysconfig::LoadPlan, std::string>;

/// What restoring `plan` would mean here, for the page:
///
///     {"from": "fw-edge-01", "version": "0.18.0",
///      "taken_at": "2026-12-08T12:03:11Z", "has_policy": true,
///      "has_daemon_config": true, "clean": true,
///      "hardware_checked": true,
///      "interfaces": [{"interface": "wan0", "identity": "...",
///                      "presence": "present", "detail": ""}],
///      "missing_pins": [], "diagnostics": [...], "errors": 0,
///      "why_not": ""}
///
/// `why_not` says in one sentence why the backup is not put into the
/// candidates, or is empty when it may be.
auto RestorePlanView(const ::f::sysconfig::LoadPlan& plan)
    -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_SERVICES_PAGE_H_
