/// @file backup.h
/// @brief Getting a box's configuration off it, and back onto another.
///
/// The gap this closes is the ordinary disaster rather than an exotic
/// one: a box dies and its configuration dies with it. Everything an
/// operator ever typed lives in `/etc/f/` and in `f-confd`'s state
/// directory, all of it on the box, and there was no verb containing
/// *backup*, *export*, *import* or *save*. The replacement is
/// provisioned from scratch and every zone, interface pin, route,
/// VLAN, DHCP range, reservation and policy is retyped from memory.
///
/// One self-describing YAML document, written to stdout by default so
/// the ordinary use is `ssh box f save config > box.backup` — the
/// backup has to leave the box to be worth anything, and a file
/// written to the box's own disk has not left it.
///
/// **The load side is where the thought is.** Interfaces are pinned to
/// MAC addresses, on purpose: a name derived from probe order can be
/// reassigned by udev and a firewall pointing at the wrong port is a
/// bypass, not an outage. That same decision means a configuration
/// restored onto REPLACEMENT hardware pins names to MACs that do not
/// exist here — every generated file would name a device that is not
/// present, and the box would come up with no interfaces and a policy
/// attached to nothing. So a load joins the configuration to the
/// hardware in front of it and says which pins do not match, before
/// writing anything.

#ifndef INCLUDE_F_SYSCONFIG_BACKUP_H_
#define INCLUDE_F_SYSCONFIG_BACKUP_H_

#include <expected>
#include <string>
#include <utility>
#include <vector>

#include "f/sysconfig/model.h"
#include "f/sysconfig/observe.h"

namespace f::sysconfig {

/// The files a backup carries, plus what it was taken from.
struct Backup {
  /// Format version of the backup document itself. Bumped only when
  /// an older `load` could not read a newer file correctly.
  int format = 1;
  /// Identity of the box it came from, so a restore is not done
  /// blind. None of it is applied; it is there to be read.
  std::string source_hostname;
  std::string source_version;
  std::string source_git_sha;
  std::string taken_at;
  /// The system configuration document, verbatim.
  std::string system_yaml;
  /// The policy source, verbatim. Empty when the box has none. A
  /// policy directory's files assembled, as the compiler reads them.
  std::string rules_fw;
  /// A policy directory's files (`main.fw` and what it imports) in their
  /// order, so it comes back as files; empty for a one-file policy.
  /// `rules_fw` is their text either way, for a reader that knows no
  /// directories.
  std::vector<std::pair<std::string, std::string>> policy_files;
  /// The daemon configuration, verbatim. Empty when there is none.
  std::string fd_yaml;
  /// sha256 over the three documents, so a truncated or edited
  /// backup is refused rather than half-applied.
  std::string digest;
};

/// Serialise a backup to its YAML form.
auto RenderBackup(const Backup& b) -> std::string;

/// Parse a backup document. Fails on a bad digest, a missing
/// required section, or a format this build cannot read.
auto ParseBackup(const std::string& text)
    -> std::expected<Backup, std::string>;

/// What a load would mean on this box, decided before anything is
/// written.
struct LoadPlan {
  /// The parsed backup.
  Backup backup;
  /// Validation of the system configuration it carries.
  std::vector<Diagnostic> diagnostics;
  /// Every declared interface joined to the hardware present here.
  std::vector<InterfacePresence> interfaces;
  /// Interfaces whose pinned identity is on no port of this box.
  /// Non-empty means this backup came from other hardware.
  std::vector<std::string> missing_pins;
  /// True when the port table could actually be read.
  ///
  /// Separate from `missing_pins` being empty, and the distinction
  /// matters: a box whose ports could not be enumerated reports
  /// every interface as `kUnknown`, which is "could not look" and
  /// never "absent". Without this flag an unreadable port table
  /// produced no missing pins and read as a clean match — the exact
  /// confusion `PortPresence::kUnknown` is documented to prevent.
  bool hardware_checked = false;
  /// True when nothing stands in the way of writing the files.
  auto Clean() const -> bool;
};

/// Join a backup to this box without writing anything.
auto PlanLoad(const std::string& text, const PortTable& ports)
    -> std::expected<LoadPlan, std::string>;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_BACKUP_H_
