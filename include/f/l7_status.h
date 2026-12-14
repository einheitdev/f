/// @file l7_status.h
/// @brief What `show l7`, `fctl status` and the console's Names page say
/// of f-l7 (LAYER7_PHASE1.md milestone 8, LAYER7_REDESIGN.md § 7).
///
/// Three sources, put together here and nowhere else: the datapath's
/// own counters (`fwl_l7_stats`) and heartbeat (`fwl_l7_cfg` slot 0),
/// which fwd reads from the maps it owns; f-l7's report, which it sends
/// fwd once a second (f/l7/report.h); and the running bundle's
/// `l7.json`, for what each zone holds. Pure functions over those, so
/// every word of the answer is reachable from a test.

#ifndef INCLUDE_F_L7_STATUS_H_
#define INCLUDE_F_L7_STATUS_H_

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/rules.h"

namespace f {

/// One report from f-l7, and when fwd received it (CLOCK_MONOTONIC).
struct L7Sample {
  uint64_t at_ns = 0;
  nlohmann::json doc;
};

/// Each zone the bundle holds flows in, from its `l7.json`: `[{zone,
/// zone_id, fail: closed | bypass, names: drops | all, held: ["tcp/443",
/// ...], rules: [<block rule index>, ...]}]`, in the ruleset's order.
/// Empty for a ruleset that is not one.
auto L7ZonesOf(const nlohmann::json& ruleset) -> nlohmann::json;

/// A held port entry of `l7.json` (`{ports: [[lo, hi], ...], table}`)
/// as `fwl compile` writes it: `tcp/443`, `tcp/8000-8080`, `tcp/<table>`.
auto L7HeldText(const nlohmann::json& held) -> std::string;

struct L7StatusInput {
  /// fd.yaml `l7.enabled`, as in force.
  bool enabled = false;
  /// f-l7 is connected to fwd's handoff socket.
  bool connected = false;
  /// The running bundle holds flows for f-l7 (its manifest has `l7`).
  bool holds = false;
  /// `L7ZonesOf` the running bundle's ruleset.
  nlohmann::json zones = nlohmann::json::array();
  /// The heartbeat slot; nullopt when there is no map, 0 when f-l7
  /// never wrote it.
  std::optional<uint64_t> heartbeat_ns;
  /// CLOCK_MONOTONIC now.
  uint64_t now_ns = 0;
  /// `fwl_l7_stats` summed over the CPUs, in `l7::kStatNames` order;
  /// empty when there is no map.
  std::vector<uint64_t> datapath;
  /// f-l7's last report and the one before it.
  std::optional<L7Sample> last;
  std::optional<L7Sample> before;
  /// Datagrams from f-l7 fwd could not read.
  uint64_t unreadable = 0;
};

/// The answer to `kGetL7` with no flows asked for. `state` is one word:
/// `off` (not enabled), `idle` (enabled, the policy holds nothing),
/// `up` (holding, heartbeat fresh), `waiting` (holding, f-l7 never
/// wrote a heartbeat), `stale` (holding, the heartbeat is older than a
/// second: the fail mode is deciding). Grouped as the console and the
/// CLI show it (decisions, pending against the caps, guarded flows,
/// releases, late re-injections, resends, resets and drops by reason,
/// allowed names recorded and left out by the rate, runtime table
/// updates taken), with every raw counter beside the groups.
auto L7StatusJson(const L7StatusInput& in) -> nlohmann::json;

/// One conntrack entry with an L7 state, for `show l7 flows`.
struct L7FlowEntry {
  uint8_t family = 4;
  /// The conntrack key's protocol: TCP, or UDP for QUIC.
  uint8_t proto = 6;
  std::string src;
  std::string dst;
  uint16_t sport = 0;
  uint16_t dport = 0;
  /// `l7::State`.
  uint8_t state = 0;
  uint8_t rule = 0;
  uint16_t guard = 0;
  uint64_t idle_s = 0;
};

/// The key a flow's name is held under: its conntrack key as text.
auto L7FlowKey(std::string_view src, uint16_t sport, std::string_view dst,
               uint16_t dport) -> std::string;

/// Whether `name` is what `pattern` asks for: `*` matches any run of
/// characters (`*.tiktok.com`), and a pattern without one matches a
/// name containing it. Case does not matter.
auto L7NameMatches(std::string_view pattern, std::string_view name) -> bool;

/// The answer to `kGetL7` with `{"flows": true}`: `{flows: [{proto,
/// src, sport, dst, dport, state: pending | allowed | denied | bypassed,
/// rule, guard, idle_s, name, zone}], total, shown, by_state, pattern,
/// named}`. `names` is `{<L7FlowKey>: <name notice>}`; a flow without a
/// notice has no name (pending, or allowed in a zone that records names
/// of drops only). With a pattern, only named flows that match it. The
/// most recently active first.
auto L7FlowsJson(const std::vector<L7FlowEntry>& entries,
                 const nlohmann::json& names, std::string_view pattern,
                 size_t max) -> nlohmann::json;

/// Where in the policy each flow of `answer` (`L7FlowsJson`'s) was
/// decided: the rule as the drop events name it, by the running
/// bundle's rule tables, which say each rule's file and line in it.
/// Adds to a flow f-l7 decided by a rule `zone`, `rule_at` (`rules.fw:56`,
/// `zones/lan.fw:12` in a policy directory), `rule_line`, `rule_file`
/// and `rule_text`. A flow's `rule` is its place in the zone's `l7.json`
/// rules (`zones`, `L7ZonesOf`), counted from the zone's first rule by
/// name, which `rule_index`, its index in the zone's block, translates;
/// the block's default where that place is the ruleset's last. The
/// zone is the one the flow's name notice says, else the only zone that
/// holds flows; a flow neither names is left as it was. `rules` is each
/// zone's rule table by zone; `source_name` the policy's file name, for
/// a one-file policy whose rules name no file.
auto PlaceL7FlowRules(nlohmann::json* answer, const nlohmann::json& zones,
                      const std::map<std::string, const ZoneRules*>& rules,
                      std::string_view source_name) -> void;

}  // namespace f

#endif  // INCLUDE_F_L7_STATUS_H_
