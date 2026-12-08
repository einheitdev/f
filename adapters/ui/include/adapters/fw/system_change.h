/// @file system_change.h
/// @brief The box's own network (`system.yaml`) through the change
/// pipeline: a candidate, its check, a confirmed apply by `f-confd`,
/// and a confirm or the automatic revert.
///
/// This is the second document the console changes, and it goes the
/// same way as the policy: no form writes to the box. A form edits the
/// caller's candidate of `system.yaml` with the very functions the
/// CLI's `set address`, `set interface zone` and `set vlan` use
/// (`f/sysconfig/edit.h`), so the line the console writes is the line
/// the CLI would have written. Applying is `f-confd`'s
/// `commit_confirmed`: the countdown runs in the daemon that survives
/// the session, and the revert is its own.
///
/// What is here is what `f-confd` and the CLI can really do, and no
/// more. The system configuration has no MTU, no admin state and no
/// description for an interface, so this file edits none of them (a
/// VLAN sub-interface is deleted with `einheit-f no vlan`, which the
/// console's form does not offer yet); `f-confd` has no
/// verb that lengthens a confirm window, so there is no Extend.
///
/// Everything that touches the outside (the daemon, the clock, a
/// port's MAC) is injected, so every decision here runs in a unit
/// test without a daemon.

#ifndef INCLUDE_ADAPTERS_FW_SYSTEM_CHANGE_H_
#define INCLUDE_ADAPTERS_FW_SYSTEM_CHANGE_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/policy_change.h"
#include "f/sysconfig/change_rules.h"
#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {

/// What `f-confd` said to one request.
struct ConfdAnswer {
  /// False when the daemon could not be reached at all.
  bool reached = false;
  /// True when it answered without an error.
  bool ok = false;
  /// The reply body, as text.
  std::string data;
  /// The daemon's words for a refusal, or why it was not reached.
  std::string error;
};

/// The outside world of the system pipeline.
struct SystemDeps {
  /// One request to `f-confd` in the caller's name: a wire command,
  /// its arguments, the session it belongs to (empty for none) and
  /// its named flags (what a commit says of itself for the box's
  /// change rules).
  std::function<ConfdAnswer(
      const Who& who, const std::string& command,
      const std::vector<std::string>& args, const std::string& session,
      const std::map<std::string, std::string>& flags)>
      confd;
  /// Unix seconds.
  std::function<int64_t()> now_s;
  /// The MAC of a port the kernel has, or empty: an interface the
  /// configuration does not mention yet is declared pinned to it.
  std::function<std::string(const std::string& iface)> mac_of;
  /// A line for the service's log.
  std::function<void(const std::string& line)> log;
  /// This box's feature switches, read when asked. Unset: every
  /// feature is on, and the check is the document's own.
  std::function<::f::sysconfig::FeatureSet()> features;
};

/// Where the pipeline reads and writes.
struct SystemFiles {
  /// The running system configuration.
  std::string config_path = "/etc/f/system.yaml";
  /// Candidates and the record of the change that is pending.
  std::string state_dir = "/var/lib/f/ui";
};

/// `key=value` lines of an `f-confd` reply, one per line or separated
/// by spaces, as an object of strings.
auto ParseConfdReply(std::string_view body) -> nlohmann::json;

/// One edit a form asks for, as the function that makes it and the
/// CLI command that makes the same line.
struct SystemEdit {
  /// The edited document.
  std::string document;
  /// What changed, in a sentence for the change log.
  std::string summary;
  /// The `einheit-f` commands that write the same lines.
  std::vector<std::string> cli;
  /// The interfaces the edit is about.
  std::vector<std::string> ifaces;
};

/// Apply the edit `op` describes to `document`:
///
/// - `{"op": "address", "ifaces": [...], "address": "<cidr>|dhcp|none"}`
///   (a form's `"mode": "static"|"dhcp"|"none"` beside it decides
///   whether `address` is read)
/// - `{"op": "zone", "ifaces": [...], "zone": "<name>"}` (empty takes
///   them out of their zone)
/// - `{"op": "vlan", "name": ..., "parent": ..., "id": <1-4094>}`
/// - `{"op": "new_zone", "name": ...}`
/// - `{"op": "dhcp", "zone": ..., "ranges": "a-b, c-d", "lease": "12h",
///   "gateway", "dns", "ntp", "domain", "search", "static_only",
///   "options": "66 10.9.0.5\n67 pxelinux.0"}`: a zone's DHCP server
///   as it should be. Lists are separated by spaces or commas; an
///   empty field is the default. Only what differs is edited.
/// - `{"op": "dhcp_off", "zone": ...}`
/// - `{"op": "reservation", "mac", "address", "hostname", "was"}`
///   (`was`: the MAC the entry had before, when it is being changed)
/// - `{"op": "reservation_off", "mac": ...}`
///
/// `mac_of` names the hardware of a port the document does not declare
/// yet. Refusals are the edit functions' own words.
auto EditSystem(std::string_view document, const nlohmann::json& op,
                const std::function<std::string(const std::string&)>& mac_of)
    -> std::expected<SystemEdit, std::string>;

/// The validator's verdict on a system configuration:
/// `{ok, parses, diagnostics: [{code, severity, message, hint, line}],
/// errors, warnings}`.
///
/// With `features` it is the check f-confd makes on this box
/// (`ValidateOnBox`): what the document configures that a feature
/// switch has turned off is an error here as it is there.
auto CheckSystem(std::string_view document,
                 const ::f::sysconfig::FeatureSet* features = nullptr)
    -> nlohmann::json;

/// The system configuration's candidates, and the one change that can
/// be waiting for its confirmation.
class SystemChanges {
 public:
  SystemChanges(SystemFiles files, SystemDeps deps);

  /// Why the configuration cannot be changed from here, or empty: the
  /// box has none. Whether this process may write the file is not
  /// asked: `f-confd` is handed the text and writes it.
  auto Unwritable() const -> std::string;

  /// The configuration on disk.
  auto LiveText() const -> std::string;

  /// The caller's candidate, or the configuration on disk.
  auto Text(const std::string& user) const -> std::string;

  /// `{exists, dirty, stale, edits: [{what, cli: [...]}], edit_count}`.
  auto Candidate(const std::string& user) const -> nlohmann::json;

  /// Make one edit (`EditSystem`) in the caller's candidate.
  auto Edit(const Who& who, const nlohmann::json& op)
      -> std::expected<SystemEdit, std::string>;

  /// Delete the caller's candidate.
  auto Discard(const Who& who) -> std::expected<void, std::string>;

  /// The candidate against the file, the validator's verdict and
  /// whether it can be applied: `{candidate, diff, check, can_apply,
  /// why_not, ifaces}`.
  auto Review(const Who& who) const -> nlohmann::json;

  /// Apply the caller's candidate with a confirm window of `minutes`:
  /// hand `f-confd` the text (`stage_system`), then its digest and
  /// `commit_confirmed`. This process writes nothing outside its
  /// state directory; on a refusal nothing was written at all.
  /// `busy` is why nothing may be applied now for a reason outside
  /// this class (a policy change waiting), or empty. `facts` is what
  /// the change went through, which `f-confd` holds against the box's
  /// change rules.
  auto Apply(const Who& who, int minutes, const std::string& busy,
             const ::f::sysconfig::ChangeFacts& facts = {})
      -> std::expected<nlohmann::json, std::string>;

  /// Keep the change that is waiting (`confirm`).
  auto Confirm(const Who& who) -> std::expected<nlohmann::json, std::string>;

  /// Put the previous configuration back now (`rollback_previous`).
  auto Revert(const Who& who) -> std::expected<nlohmann::json, std::string>;

  /// What `f-confd` says of itself: `{up, error, pending,
  /// seconds_remaining, commit, rollback_to, commits}`.
  auto Status() const -> nlohmann::json;

  /// The change that is live and unconfirmed, with who applied it and
  /// how long it has (`left_s`), or null. A window `f-confd` holds
  /// that was not armed from here (the CLI's) is reported too, with
  /// `foreign: true`.
  auto Pending() const -> nlohmann::json;

  /// Notice a window that ended while nobody pressed anything: it
  /// expired and `f-confd` reverted, or the CLI confirmed it. Returns
  /// the change-log entry to record (`{action, summary, who}`), or
  /// null when nothing ended.
  auto Tick() -> nlohmann::json;

  /// The last change that ended, for the page that reports it:
  /// `{state, summary, user, ended_s, note}` or null.
  auto Last() const -> nlohmann::json;

 private:
  auto UserDir(const std::string& user) const -> std::string;
  auto HasCandidate(const std::string& user) const -> bool;
  auto LoadPending() const -> nlohmann::json;
  auto StatusLocked() const -> nlohmann::json;
  auto End(const nlohmann::json& pending, const std::string& state,
           const std::string& by, const std::string& note) -> void;

  SystemFiles files_;
  SystemDeps deps_;
  mutable std::mutex mu_;
};

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_SYSTEM_CHANGE_H_
