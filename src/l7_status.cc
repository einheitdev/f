/// @file l7_status.cc
/// @brief What `show l7` says; see f/l7_status.h.

#include "f/l7_status.h"

#include <algorithm>
#include <cctype>
#include <format>
#include <map>
#include <string>

#include "f/l7_abi.h"

namespace f {

namespace {

using json = nlohmann::json;

constexpr uint64_t kNsPerMs = 1'000'000;
constexpr double kNsPerS = 1e9;

auto Lower(std::string_view s) -> std::string {
  std::string out(s);
  std::ranges::transform(out, out.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return out;
}

// One counter of a report, 0 when the report has none.
auto Counter(const json& doc, const char* name) -> int64_t {
  if (!doc.is_object() || !doc.contains("counters")) {
    return 0;
  }
  const auto& c = doc["counters"];
  return c.is_object() && c.contains(name) && c[name].is_number()
             ? c[name].get<int64_t>()
             : 0;
}

auto Limit(const json& doc, const char* name) -> json {
  if (!doc.is_object() || !doc.contains("limits") ||
      !doc["limits"].is_object() || !doc["limits"].contains(name)) {
    return nullptr;
  }
  return doc["limits"][name];
}

// The state and the rule are an entry's two bytes, named at every call.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
auto StateName(uint8_t state, uint8_t rule) -> std::string {
  switch (static_cast<l7::State>(state)) {
    case l7::State::kPending:
      return "pending";
    case l7::State::kAllow:
      return rule == l7::kRuleBypass ? "bypassed" : "allowed";
    case l7::State::kDeny:
      return "denied";
    case l7::State::kTerminate:
      return "terminated";
    case l7::State::kNone:
      break;
  }
  return "none";
}

// Glob with `*` only, over the lowercased strings.
auto Glob(std::string_view p, std::string_view s) -> bool {
  size_t pi = 0;
  size_t si = 0;
  size_t star = std::string_view::npos;
  size_t mark = 0;
  while (si < s.size()) {
    if (pi < p.size() && p[pi] == '*') {
      star = pi++;
      mark = si;
    } else if (pi < p.size() && p[pi] == s[si]) {
      ++pi;
      ++si;
    } else if (star != std::string_view::npos) {
      pi = star + 1;
      si = ++mark;
    } else {
      return false;
    }
  }
  while (pi < p.size() && p[pi] == '*') {
    ++pi;
  }
  return pi == p.size();
}

}  // namespace

auto L7HeldText(const json& held) -> std::string {
  std::string parts;
  auto add = [&parts](const std::string& part) {
    parts += (parts.empty() ? "" : ",") + part;
  };
  if (held.contains("ports") && held["ports"].is_array()) {
    for (const auto& r : held["ports"]) {
      if (!r.is_array() || r.size() != 2) {
        continue;
      }
      auto lo = r[0].get<int64_t>();
      auto hi = r[1].get<int64_t>();
      add(lo == hi ? std::to_string(lo) : std::format("{}-{}", lo, hi));
    }
  }
  if (held.contains("port_table")) {
    const auto& t = held["port_table"];
    add(t.is_string() ? "table " + t.get<std::string>()
                      : std::format("table {}", t.dump()));
  }
  return held.value("proto", std::string("tcp")) + "/" + parts;
}

auto L7ZonesOf(const json& ruleset) -> json {
  json out = json::array();
  if (!ruleset.is_object() || !ruleset.contains("zones") ||
      !ruleset["zones"].is_object()) {
    return out;
  }
  // A port table's name, which is what an operator wrote.
  std::map<std::string, std::string> table_names;
  if (ruleset.contains("tables") && ruleset["tables"].is_object()) {
    for (const auto& [id, t] : ruleset["tables"].items()) {
      if (t.is_object()) {
        table_names[id] = t.value("name", id);
      }
    }
  }
  for (const auto& [name, z] : ruleset["zones"].items()) {
    if (!z.is_object()) {
      continue;
    }
    json held = json::array();
    for (auto h : z.value("held", json::array())) {
      if (!h.is_object()) {
        continue;
      }
      if (h.contains("port_table")) {
        auto id = h["port_table"].dump();
        if (auto it = table_names.find(id); it != table_names.end()) {
          h["port_table"] = it->second;
        }
      }
      auto text = L7HeldText(h);
      if (std::ranges::find(held, json(text)) == held.end()) {
        held.push_back(text);
      }
    }
    json rules = json::array();
    for (const auto& r : z.value("rules", json::array())) {
      if (!r.is_object()) {
        continue;
      }
      rules.push_back({{"rule", r.value("rule", json(nullptr))},
                       {"line", r.value("line", 0)},
                       {"text", r.value("text", std::string{})},
                       {"action", r.value("action", std::string{})}});
    }
    out.push_back({{"zone", name},
                   {"zone_id", z.value("zone_id", 0)},
                   {"fail", z.value("fail", std::string("closed"))},
                   {"names", z.value("names", std::string("drops"))},
                   {"held", held},
                   {"rules", rules}});
  }
  return out;
}

auto L7StatusJson(const L7StatusInput& in) -> json {
  json j;
  j["enabled"] = in.enabled;
  j["connected"] = in.connected;
  j["holds"] = in.holds;
  j["zones"] = in.zones;
  j["unreadable"] = in.unreadable;
  json hb_age = nullptr;
  bool fresh = false;
  if (in.heartbeat_ns && *in.heartbeat_ns != 0) {
    uint64_t age =
        in.now_ns > *in.heartbeat_ns ? in.now_ns - *in.heartbeat_ns : 0;
    hb_age = age / kNsPerMs;
    fresh = age <= l7::kHeartbeatStaleNs;
  }
  j["heartbeat_age_ms"] = hb_age;
  j["up"] = in.connected && fresh;
  std::string state;
  if (!in.enabled) {
    state = "off";
  } else if (!in.holds) {
    state = "idle";
  } else if (fresh) {
    state = "up";
  } else if (hb_age.is_null()) {
    state = "waiting";
  } else {
    state = "stale";
  }
  j["state"] = state;

  // f-l7's own view, from its last report.
  json last = in.last ? in.last->doc : json(nullptr);
  if (in.last) {
    j["report_age_ms"] =
        in.now_ns > in.last->at_ns ? (in.now_ns - in.last->at_ns) / kNsPerMs
                                   : 0;
    j["f_l7"] = {{"pid", last.value("pid", 0)},
                 {"workers", last.value("workers", 0)},
                 {"policy_id", last.value("policy_id", 0)},
                 {"stamp", last.value("stamp", 0)},
                 {"zones", last.value("zones", 0)},
                 // Its tables' entries together, and its bound on them
                 // (`--max-table-entries`; 0: none); null from an f-l7
                 // before 0.19.
                 {"table_entries", last.contains("table_entries")
                                       ? last["table_entries"]
                                       : json(nullptr)},
                 {"max_table_entries", last.contains("max_table_entries")
                                           ? last["max_table_entries"]
                                           : json(nullptr)}};
  } else {
    j["report_age_ms"] = nullptr;
    j["f_l7"] = nullptr;
  }
  json rate = nullptr;
  if (in.last && in.before && in.last->at_ns > in.before->at_ns) {
    auto decided = [](const json& d) {
      return Counter(d, "allowed") + Counter(d, "denied");
    };
    double dt =
        static_cast<double>(in.last->at_ns - in.before->at_ns) / kNsPerS;
    auto delta = decided(last) - decided(in.before->doc);
    rate = delta < 0 ? 0.0 : static_cast<double>(delta) / dt;
  }
  j["decisions_per_s"] = rate;
  if (in.last) {
    j["decided"] = {{"allowed", Counter(last, "allowed")},
                    {"denied", Counter(last, "denied")},
                    {"no_name", Counter(last, "absent")},
                    {"at_deadline", Counter(last, "deadline")},
                    {"again_after_restart", Counter(last, "redecided")},
                    {"head_lost_bypassed", Counter(last, "lost_head_bypass")}};
    j["pending"] = {{"now", Counter(last, "pending")},
                    {"per_source_cap", Limit(last, "per_source")},
                    {"global_cap", Limit(last, "global")},
                    {"hello_timeout_ms", Limit(last, "hello_timeout_ms")}};
    j["guarded"] = Counter(last, "retained");
    j["releases"] = Counter(last, "released");
    j["late_reinjections"] = Counter(last, "late_reinjected");
    j["resends"] = {{"guard", Counter(last, "guard_resends")},
                    {"released", Counter(last, "frozen_resends")}};
    // Packets sent as frames on the link the flow was forwarded by,
    // and sends on it the kernel refused (sent by the raw socket).
    j["link"] = {{"sent", Counter(last, "link_sent")},
                 {"fallback", Counter(last, "link_fallback")}};
    // Every deny is two resets; the caps and a zone the ruleset lacks
    // are denies no rule made.
    auto cap_source = Counter(last, "cap_source");
    auto cap_global = Counter(last, "cap_global");
    auto no_rules = Counter(last, "unknown_zone");
    // A pending flow whose head the f-l7 before a restart had released
    // (it cannot be decided by name), reset by the zone's fail mode.
    auto head_lost = Counter(last, "lost_head_reset");
    j["resets"] = {
        {"rule", std::max<int64_t>(0, Counter(last, "denied") - cap_source -
                                          cap_global - no_rules - head_lost)},
        {"per_source_cap", cap_source},
        {"global_cap", cap_global},
        {"no_rules", no_rules},
        {"head_lost", head_lost},
        {"sent", Counter(last, "rsts")}};
    j["errors"] = {{"send", Counter(last, "send_errors")},
                   {"build", Counter(last, "build_errors")},
                   {"verdict", Counter(last, "verdict_failed")},
                   {"bad_events", Counter(last, "bad_events")}};
    j["counters"] = last.value("counters", json::object());
    // Allowed names kept as flow records (`l7_names = all`), and those
    // the rate left out; the runtime table writes f-l7 took.
    j["allowed_names"] = {{"recorded", Counter(last, "names_recorded")},
                          {"suppressed", Counter(last, "names_suppressed")},
                          {"per_s", Limit(last, "names_per_s")}};
    j["table_updates"] = {{"taken", Counter(last, "table_updates")},
                          {"refused", Counter(last, "table_update_errors")}};
    // Reloads: each copy is decided by the ruleset its program was
    // compiled with. Those fwd offered ahead of a reload's programs,
    // the connections decided by one not in force (the old programs'
    // after the handoff, the new ones' before it), those that waited
    // for theirs, and those refused when it never came. And the flows
    // decided before a reload: those written with an entry that
    // forwards their way, and those failed closed because none does
    // (f/l7/decided.h).
    j["reloads"] = {
        {"offered_ahead", Counter(last, "rulesets_offered")},
        {"offers_refused", Counter(last, "ruleset_offer_errors")},
        {"kept", last.value("rulesets_kept", 0)},
        {"decided_by_another", Counter(last, "ruleset_not_in_force")},
        {"waited", Counter(last, "ruleset_waits")},
        {"refused_no_ruleset", Counter(last, "ruleset_unknown")},
        {"moved_with_their_rule",
         Counter(last, "swept_moved") + Counter(last, "decided_carried")},
        {"closed_rule_gone",
         Counter(last, "swept_gone") + Counter(last, "decided_rule_gone")},
        {"closed_unknown", Counter(last, "swept_unknown")}};
    // `proxy to`: the connections f-l7 terminated, what became of them,
    // and how many it holds now.
    j["terminated"] = {
        {"accepted", Counter(last, "term_accepted")},
        {"proxied", Counter(last, "term_proxied")},
        {"onward", Counter(last, "term_onward")},
        {"denied", Counter(last, "term_denied")},
        {"at_deadline", Counter(last, "term_deadline")},
        {"capped", Counter(last, "term_capped")},
        {"unverified", Counter(last, "term_unverified")},
        {"connect_failed", Counter(last, "term_connect_failed")},
        {"onward_refused", Counter(last, "term_onward_refused")},
        {"onward_refused_route",
         Counter(last, "term_onward_refused_route")},
        {"proxy_refused", Counter(last, "term_proxy_refused")},
        {"time_wait_destroyed", Counter(last, "term_tw_destroyed")},
        {"closed", Counter(last, "term_closed")},
        {"reset", Counter(last, "term_reset")},
        {"open", Counter(last, "term_open")}};
  } else {
    for (const char* k :
         {"decided", "pending", "guarded", "releases", "late_reinjections",
          "resends", "resets", "errors", "allowed_names", "table_updates",
          "terminated", "reloads"}) {
      j[k] = nullptr;
    }
    j["counters"] = json::object();
  }

  // The datapath's own counters: what it dropped, and why.
  json datapath = json::object();
  for (size_t i = 0; i < in.datapath.size() && i < l7::kStatNames.size();
       ++i) {
    datapath[std::string(l7::kStatNames.at(i))] = in.datapath[i];
  }
  j["datapath"] = datapath;
  if (!in.datapath.empty()) {
    auto at = [&datapath](const char* name) -> uint64_t {
      return datapath.contains(name) ? datapath[name].get<uint64_t>() : 0;
    };
    j["held"] = {{"flows", at("syn")}, {"copies", at("copy")}};
    j["drops"] = {{"fragment", at("frag_drop")},
                  {"orphan", at("orphan")},
                  {"copy_cap", at("copy_cap")},
                  {"guard_cap", at("guard_drop")},
                  {"ring_full", at("ring_full")},
                  {"denied_flow", at("deny_drop") + at("reply_deny_drop")},
                  {"fail_closed", at("unavailable_drop")},
                  {"fast_open", at("tfo_drop")},
                  {"conntrack_full", at("ct_full")},
                  {"malformed", at("malformed") + at("unreachable")},
                  {"companion_failed", at("tc_fail")}};
    j["bypassed"] = at("unavailable_bypass");
    // Segments the hold matched of connections to the box itself, which
    // the park leaves unheld (f/l7_local.h).
    j["to_the_box"] = at("local");
    // The tc companion's (milestone 7): Fast Open data taken off the
    // SYN, and the resets of a held connection while f-l7 is gone.
    j["fast_open_stripped"] = at("tc_strip");
    j["fail_mode_resets"] = {{"both_ends", at("tc_rst_client")},
                             {"client_only", at("reset_tx")}};
  } else {
    j["held"] = nullptr;
    j["drops"] = nullptr;
    j["bypassed"] = nullptr;
    j["to_the_box"] = nullptr;
    j["fast_open_stripped"] = nullptr;
    j["fail_mode_resets"] = nullptr;
  }
  return j;
}

auto L7FlowKey(std::string_view src, uint16_t sport, std::string_view dst,
               uint16_t dport) -> std::string {
  return std::format("{} {} {} {}", src, sport, dst, dport);
}

// The pattern first, as `grep` has it.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
auto L7NameMatches(std::string_view pattern, std::string_view name) -> bool {
  auto p = Lower(pattern);
  auto n = Lower(name);
  if (p.find('*') == std::string::npos) {
    return n.find(p) != std::string::npos;
  }
  return Glob(p, n);
}

auto L7FlowsJson(const std::vector<L7FlowEntry>& entries, const json& names,
                 std::string_view pattern, size_t max) -> json {
  json flows = json::array();
  std::map<std::string, uint64_t> by_state;
  size_t named = 0;
  size_t matched = 0;
  // The most recently active first: the connection someone asks about
  // is usually the one just made.
  std::vector<const L7FlowEntry*> order;
  order.reserve(entries.size());
  for (const auto& e : entries) {
    order.push_back(&e);
  }
  std::ranges::stable_sort(order, {}, &L7FlowEntry::idle_s);
  for (const auto* ep : order) {
    const auto& e = *ep;
    auto state = StateName(e.state, e.rule);
    if (state == "none") {
      continue;
    }
    ++by_state[state];
    auto key = L7FlowKey(e.src, e.sport, e.dst, e.dport);
    const json* notice = names.is_object() && names.contains(key)
                             ? &names[key]
                             : nullptr;
    std::string name =
        notice != nullptr ? notice->value("name", std::string{}) : "";
    if (!name.empty()) {
      ++named;
    }
    if (!pattern.empty() && (name.empty() || !L7NameMatches(pattern, name))) {
      continue;
    }
    ++matched;
    if (flows.size() >= max) {
      continue;
    }
    json f = {{"proto", e.proto == 17 ? "udp" : "tcp"},
              {"family", e.family},
              {"src", e.src},
              {"sport", e.sport},
              {"dst", e.dst},
              {"dport", e.dport},
              {"state", state},
              {"rule", e.rule == l7::kRuleNone || e.rule == l7::kRuleBypass
                           ? json(nullptr)
                           : json(e.rule)},
              {"guard", e.guard},
              {"idle_s", e.idle_s},
              {"name", name.empty() ? json(nullptr) : json(name)}};
    if (notice != nullptr) {
      f["zone_id"] = notice->value("zone_id", 0);
      if (notice->contains("wire")) {
        f["client"] = (*notice)["wire"];
      }
    }
    flows.push_back(std::move(f));
  }
  json states = json::object();
  for (const auto& [k, v] : by_state) {
    states[k] = v;
  }
  return {{"flows", flows},
          {"total", entries.size()},
          {"matched", matched},
          {"shown", flows.size()},
          {"named", named},
          {"by_state", states},
          {"pattern", std::string(pattern)}};
}

auto PlaceL7FlowRules(json* answer, const json& zones,
                      const std::map<std::string, const ZoneRules*>& rules,
                      std::string_view source_name) -> void {
  if (answer == nullptr || !answer->contains("flows") || !zones.is_array()) {
    return;
  }
  auto zone_of = [&zones](const json& f) -> const json* {
    if (f.contains("zone_id")) {
      for (const auto& z : zones) {
        if (z.value("zone_id", int64_t{-1}) ==
            f.value("zone_id", int64_t{-2})) {
          return &z;
        }
      }
      return nullptr;
    }
    return zones.size() == 1 ? &zones[0] : nullptr;
  };
  for (auto& f : (*answer)["flows"]) {
    if (!f.contains("rule") || !f["rule"].is_number_integer()) continue;
    const json* z = zone_of(f);
    if (z == nullptr) continue;
    const auto& entries = (*z)["rules"];
    const auto at = f["rule"].get<int64_t>();
    if (!entries.is_array() || at < 0 ||
        at >= static_cast<int64_t>(entries.size())) {
      continue;
    }
    const auto& entry = entries[static_cast<size_t>(at)];
    const auto zone = z->value("zone", std::string{});
    int line = entry.value("line", 0);
    std::string file;
    std::string text = entry.value("text", std::string{});
    // The rule table says the file and the line in it; the ruleset's
    // line is the assembled source's, which is a directory's no file.
    if (auto it = rules.find(zone); it != rules.end() && it->second != nullptr) {
      const ZoneRules& zr = *it->second;
      if (entry["rule"].is_number_integer()) {
        const int index = entry["rule"].get<int>();
        f["rule_index"] = index;
        for (const auto& r : zr.rules) {
          if (r.log_rule_index == index) {
            line = r.line;
            file = r.file;
            text = r.text;
          }
        }
      } else {
        line = zr.default_action.line;
        file = zr.default_action.file;
      }
    }
    if (file.empty()) file = std::string(source_name);
    f["zone"] = zone;
    f["rule_line"] = line;
    f["rule_file"] = file;
    f["rule_text"] = text;
    f["rule_at"] = file.empty() ? std::format("line {}", line)
                                : std::format("{}:{}", file, line);
  }
}

}  // namespace f
