/// @file policy_forwards.h
/// @brief Port forwards as both clients see them: the `dnat` and
/// `redirect` pair `set forward` writes, read back out of a policy
/// text, and the edits that add, change and remove one.
///
/// A forward is two statements with one guard (`f/policy/edit.h`,
/// `docs/howto/forward-a-port.md`). `einheit-f set forward` writes the
/// pair as one edit; the console lists the pairs a policy holds, one
/// row each, and changes them through the policy candidate with the
/// same functions. A `dnat` that is not one of those pairs (a guard the
/// form cannot hold, a half that is missing, a `redirect` whose guard
/// differs) is listed as what it is and never rewritten.
///
/// FWL forwards one port to one port: `dnat to <ip>:<port>` names a
/// single target port, so a range of ports cannot be forwarded port
/// for port, and a form that is given one says so.

#ifndef INCLUDE_ADAPTERS_FW_POLICY_FORWARDS_H_
#define INCLUDE_ADAPTERS_FW_POLICY_FORWARDS_H_

#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/policy_builder.h"
#include "f/policy/edit.h"

namespace einheit::adapters::fw {

/// One `dnat` of a zone's block, with the `redirect` that goes with it.
struct Forward {
  /// The zone the traffic arrives on: the block that holds the pair.
  std::string zone;
  /// `tcp` or `udp`; empty when the guard is not one the form holds.
  std::string proto;
  /// The port as it arrives.
  int port = 0;
  std::string target_ip;
  int target_port = 0;
  /// The zone its `redirect` emits into; empty when there is none.
  std::string inside_zone;
  /// The source it is restricted to, or empty.
  std::string from;
  /// 1-based line of the `dnat`.
  int line = 0;
  /// The `dnat` as the policy says it.
  std::string text;
  /// True when this is the pair `set forward` writes and the form can
  /// hold: a `dnat` guarded by protocol, port and at most a source,
  /// and a `redirect` with the same guard.
  bool whole = false;
  /// Why it is not, in words for the row.
  std::string problem;
  /// The public address its hairpin is reached by from the target's
  /// own segment (`AddForward`'s, in the inside zone's block), or
  /// empty; `hairpin_source` the address the server sees then (the
  /// public address itself, as `AddForward` writes it).
  std::string hairpin;
  std::string hairpin_source;
};

/// Every `dnat` of every `@xdp` block of `document`, in policy order.
auto ReadForwards(std::string_view document) -> std::vector<Forward>;

/// What a forward form asked for.
struct ForwardAsk {
  std::string zone;
  f::policy::ForwardSpec spec;
  /// The forward this one replaces, for a change: its protocol and
  /// port as they were. Empty and 0 for a new one.
  std::string was_proto;
  int was_port = 0;
  /// Reach it from the target's own segment by the public address too
  /// (`hairpin`), and that address when it is not the box's own on the
  /// zone (`hairpin_public`). The caller fills the spec's addresses.
  bool hairpin = false;
  std::string hairpin_public;
};

/// Read a forward form: `{"zone", "proto", "port", "target",
/// "target_port", "from", "was_proto", "was_port", "hairpin",
/// "hairpin_public"}`.
///
/// Refused in plain words when a field is not what it has to be. A
/// port is one number from 1 to 65535: a range (`8000-8010`) is
/// refused with why FWL cannot forward one. The target is an IPv4
/// address, and `from` an IPv4 address or prefix. `inside_zone` is not
/// read: the caller derives it from the system configuration.
auto ForwardFromForm(const nlohmann::json& form)
    -> std::expected<ForwardAsk, std::string>;

/// Add the forward to the policy, or change the one `ask` replaces: a
/// change removes the old pair and writes the new one in the same
/// edit, where `set forward` puts one, so no candidate has neither or
/// both.
///
/// `ask.spec.inside_zone` has to be set. What `f::policy::AddForward`
/// refuses is refused here in its words.
auto SetForward(std::string_view document, const ForwardAsk& ask)
    -> std::expected<BuilderEdit, std::string>;

/// Remove both halves of `zone`'s forward for `proto`/`port`, with the
/// comment `set forward` wrote above them (`f::policy::RemoveForward`).
auto DropForward(std::string_view document, const std::string& zone,
                 const std::string& proto, int port)
    -> std::expected<BuilderEdit, std::string>;

/// The forwards as the page lists them, by zone, in policy order:
///
///     {"zones": [{"zone": "wan", "forwards": [{"proto": "tcp",
///        "port": 80, "target": "10.10.0.20:8080", "inside": "lan",
///        "from": "", "from_text": "anyone", "whole": true,
///        "problem": "", "state": "new", "line": 14, "text": "...",
///        "form": "{...}"}]}],
///      "count": 1, "removed": [{"zone": "wan", "what": "tcp/22"}]}
///
/// `state` says what the candidate changes against `loaded`: `new`,
/// `changed` or empty. `removed` lists forwards the loaded policy has
/// and the candidate does not. Every `@xdp` zone is listed, with or
/// without forwards, so a sheet can offer it.
///
/// @param candidate The caller's candidate of the policy.
/// @param loaded The policy text that is loaded.
auto ForwardsView(std::string_view candidate, std::string_view loaded)
    -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_POLICY_FORWARDS_H_
