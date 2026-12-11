/// @file views.h
/// @brief The daemon's answers turned into what a page renders.
///
/// These functions are the whole of the UI's judgement, kept out of
/// the Crow handlers on purpose: every one of them is reachable from a
/// unit test, and the decisions they make are the ones this surface
/// has got wrong before.
///
/// Two rules run through all of them.
///
/// **A reply arriving is not an answer.** `FdAnswer::ok` is false for
/// a daemon that is down, a request that timed out, and a reply
/// carrying `error` — and in every one of those cases a page must say
/// so rather than render an empty table. The removed `/firewall` page
/// said `no rules loaded` on every box ever deployed because it drew
/// the empty case for a question it never managed to ask.
///
/// **The four kinds of empty stay four.** `read`, `none_declared`,
/// `table_unreadable` and `table_map_mismatch` are different findings
/// about a firewall, and a page that renders all four as a blank table
/// undoes the whole reason fd distinguishes them. The words come from
/// `f::CounterStateWord`, which the CLI also uses, so a zone reads the
/// same in the terminal and on the screen.

#ifndef INCLUDE_ADAPTERS_FW_VIEWS_H_
#define INCLUDE_ADAPTERS_FW_VIEWS_H_

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {

/// What fd said, and whether it is an answer at all.
struct FdAnswer {
  bool ok = false;
  /// fd's own words for why not, or why we could not reach it.
  std::string error;
  nlohmann::json body;
};

/// The message a view shows instead of a table: never a claim that the
/// thing is empty when the truth is that we could not read it.
auto UnavailableText(const FdAnswer& answer,
                     std::string_view empty_text) -> std::string;

/// Comma-join a JSON array of strings.
auto JoinArr(const nlohmann::json& arr) -> std::string;

/// Add the display fields the zones table renders (joined interface /
/// redirect lists, yes/no + semantic badges).
auto DecorateZones(nlohmann::json zones) -> nlohmann::json;

/// Tag each conntrack entry with a badge semantic for its state.
auto DecorateConntrack(nlohmann::json entries) -> nlohmann::json;

/// The counters page and the `fw.counters` live fragment.
///
/// `answer` is fd's reply to opcode 12. The result always carries
/// `answered`; when it is false the page prints `unavailable` and no
/// table at all, because "fd could not be asked" is not a count of
/// zero counters.
///
/// Every zone in the payload gets a row whatever its availability. A
/// zone that drops out of the table when its names cannot be read is
/// how a firewall with unreadable counters comes to look like a
/// firewall with none.
auto CountersView(const FdAnswer& answer) -> nlohmann::json;

/// The dashboard's counters line.
///
/// A measurement or an explicit failure — never a fixed badge. The
/// tile it replaces was an unconditional red `unavailable` that
/// nothing on the box ever set, which taught operators to skip the one
/// row that existed to catch the eye.
auto CountersSummary(const FdAnswer& answer) -> nlohmann::json;

/// The policy page: what fd has LOADED, per zone.
///
/// Joined from the two answers fd can give about the running policy —
/// the zone topology it attached (opcode 9) and the counters that
/// policy declares, captured at load time (opcode 12). Nothing here
/// reads the bundle directory or the `.fw` source: this page's claim
/// is "this is what is in the packet path", and a claim built from the
/// files on disk cannot support it.
///
/// It does not list rules, and the page says so rather than leaving a
/// gap that looks like a policy with no rules in it. fd holds compiled
/// objects; the bundle manifest carries no per-zone rule metadata and
/// the daemon has never seen the policy text.
auto PolicyView(const FdAnswer& zones, const FdAnswer& counters)
    -> nlohmann::json;

/// The rules of the loaded policy, zone by zone, in policy order.
///
/// `answer` is fd's reply to opcode 13. Every rule in it was written
/// into the bundle manifest by the compiler and captured by the load
/// that put the programs in the packet path — the same discipline the
/// counter table follows, and for the same reason: a rule table
/// re-derived from the bundle directory would describe whatever is on
/// disk now beside a program loaded from something else.
///
/// Every zone gets a section whatever its availability, and the five
/// states get five different words. `not_emitted` — a bundle compiled
/// before this metadata existed — is the one that matters across an
/// upgrade: rendered as "no rules" it would show a working firewall
/// as an empty one.
///
/// There is no position column and no counter column. The `no rule`
/// positions belong to the SOURCE statements, which are numbered
/// differently, and pairing a rule with a counter by position is the
/// defect the retired rule surface shipped.
auto PolicyRulesView(const FdAnswer& answer) -> nlohmann::json;

/// The two policy-wide facts a per-zone table cannot carry: whether
/// connections are tracked, and whether the flows the BOX ITSELF
/// starts are tracked with them.
///
/// Both are read out of fd's own status (opcode 3), where each is
/// already reported with its reason — an egress tracker that is off
/// because the policy asks no conntrack question and one that is off
/// because it was removed behind the daemon's back are different
/// boxes, and this returns different rows for them.
auto PolicyFeatures(const FdAnswer& status) -> nlohmann::json;

/// What one row of the rule builder shows of its rule.
///
/// `row` is a row of `BuilderView`. For a rule the form holds
/// (`editable`) the result carries its parts as the columns print them
/// (`c_proto`, `c_src`, `c_dst`, `c_port`, `c_limit`) and `summary`,
/// the whole rule on one line for a card on a phone:
/// `tcp  any -> any :443`, with the limit after it when there is one.
/// A statement the form does not hold has none of them (all empty):
/// the page prints its FWL instead, in full. Nothing is shortened
/// here; a long table name or prefix is the page's to wrap.
auto RuleCells(const nlohmann::json& row) -> nlohmann::json;

/// What a zone drops per second as the zone header and the picker
/// say it: `shown` (the rate as the console's number format writes
/// it, without a unit) after a minus sign and before "/s", as
/// "\u221212/s". A rate that reads as zero ("0", "0.0") has no
/// sign: "0/s", never "\u22120/s". Text that is not a number (the
/// ellipsis of a rate not measured yet) is kept as it is.
auto DroppedNote(const std::string& shown) -> std::string;

/// One zone as the zone picker offers it (select.js): its name, the
/// ports it filters (the first two and how many more as `sub`, all of
/// them as `keys` so that a port's name finds its zone), how many
/// statements it has, and what it drops per second now.
///
/// `rate` is the zone's entry of `Console::ZoneRates()`, or null for a
/// zone that does not count: such a zone gets no rate at all, never a
/// zero nobody measured.
auto ZoneOption(const std::string& zone,
                const std::vector<std::string>& ports, size_t rules,
                const nlohmann::json& rate) -> nlohmann::json;

/// What the console answers a request for something a feature
/// switch has turned off.
struct RouteRefusal {
  /// 404 for a page (it does not exist on this box), 403 for a POST.
  int status = 404;
  /// True for a GET: the answer is the console's own not-found page.
  bool page = true;
  /// Why, in the words of `ConsoleRefusal`.
  std::string why;
};

/// Whether a request is for a surface that is off on this box
/// (`ConsoleSurfaces()` in feature_gate.h), decided on the server and
/// before the handler runs. `path` is the request's path, `get` whether
/// it is a GET, `op` the `op` of a POST body where the route carries
/// one (`/network/edit`). A path with an id in it (`/policy/changes/7`)
/// is the route it belongs to. nullopt when the request is served.
auto GateRoute(std::string_view path, bool get, std::string_view op,
               const ::f::sysconfig::FeatureSet& features)
    -> std::optional<RouteRefusal>;

/// What a template may show, by feature: `policy_edit`, `tables`,
/// `declare` (both), `sysdoc` (the system candidate and its review),
/// `address`, `syszone`, `vlan`, `mtu_hint`, `terminal`. A thing that is
/// off is not
/// rendered at all: its form, its panel, its link and its CLI line.
auto ConsoleAllowJson(const ::f::sysconfig::FeatureSet& features)
    -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_VIEWS_H_
