/// @file names_page.cc
/// @brief Policy, Names. See names_page.h.

#include "adapters/fw/names_page.h"

#include <array>
#include <cstdint>
#include <format>
#include <string>
#include <utility>
#include <vector>

#include "adapters/fw/policy_verdict.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

// The outer names of Encrypted Client Hello providers
// (LAYER7_REDESIGN.md § 5; fwl/fwl/l7_explain.py ECH_PUBLIC_NAMES).
constexpr std::array<std::string_view, 1> kEchPublicNames = {
    "cloudflare-ech.com"};

auto Group(const json& j, const char* key) -> const json& {
  static const json kNull;
  return j.is_object() && j.contains(key) ? j[key] : kNull;
}

auto Count(const json& v) -> std::string {
  if (!v.is_number()) return "-";
  const auto n = v.get<int64_t>();
  // Thousands with a thin space, as the console writes counts.
  auto digits = std::to_string(n < 0 ? -n : n);
  std::string out;
  for (size_t i = 0; i < digits.size(); ++i) {
    if (i > 0 && (digits.size() - i) % 3 == 0) out += " ";
    out += digits[i];
  }
  return (n < 0 ? "-" : "") + out;
}

auto CountOf(const json& group, const char* key) -> std::string {
  return group.is_object() ? Count(group.value(key, json())) : "-";
}

// The non-zero entries of a group, in this order and these words.
auto Reasons(const json& group,
             const std::vector<std::pair<const char*, const char*>>& words)
    -> json {
  json out = json::array();
  if (!group.is_object()) return out;
  for (const auto& [key, word] : words) {
    const auto v = group.value(key, int64_t{0});
    if (v == 0) continue;
    out.push_back({{"k", word}, {"v", Count(v)}});
  }
  return out;
}

auto Endpoint(const std::string& addr, int port) -> std::string {
  return addr.find(':') != std::string::npos
             ? std::format("[{}]:{}", addr, port)
             : std::format("{}:{}", addr, port);
}

}  // namespace

auto IsEchPublicName(std::string_view name) -> bool {
  for (const auto n : kEchPublicNames) {
    if (name == n) return true;
  }
  return false;
}

auto NamesNavWord(const json& l7) -> std::string {
  if (!l7.is_object() || !l7.contains("state")) return {};
  const auto state = l7.value("state", std::string());
  if (state == "off") return "off";
  if (state == "idle") return "on";
  if (state == "up") return "up";
  return "down";
}

auto NameCondition(const json& rule) -> std::string {
  if (!rule.is_object()) return {};
  const auto field = rule.value("name_field", std::string("none"));
  if (field == "none" || field.empty()) return {};
  const auto op = rule.value("name_op", std::string("=="));
  const auto value = rule.value("name", std::string());
  const auto what = field == "http.host" ? "HTTP host" : "TLS name";
  if (op == "ends_with") return std::format("{} ends with {}", what, value);
  if (op == "in") return std::format("{} in table {}", what, value);
  return std::format("{} is {}", what, value);
}

auto L7DropWords(std::string_view zone, std::string_view rule, int line,
                 std::string_view file, std::string_view name,
                 bool refused) -> json {
  std::string headline;
  std::string prose;
  if (refused) {
    headline = "Refused by f-l7";
    prose = std::format(
        "f-l7 reset this connection without deciding it by a rule: the "
        "client had too many connections waiting for their name, or the "
        "box had, or the policy f-l7 holds has no rules for zone {}.",
        zone);
  } else {
    headline = "Dropped by name";
    prose = std::format(
        "f-l7 decided this connection once, on the first bytes its "
        "client sent, by the rule on line {} of {} in zone {}'s block, "
        "and reset both ends. Every later packet of the connection was "
        "dropped by the datapath on that decision.",
        line, file, zone);
    if (rule.starts_with("default")) {
      headline = "No rule allowed the name";
      prose = std::format(
          "f-l7 read the name and no rule from the zone's first rule on "
          "a name on allowed it, so zone {}'s default on line {} of {} "
          "decided, and both ends were reset.",
          zone, line, file);
    }
  }
  if (IsEchPublicName(name)) {
    prose += std::format(
        " {} is the name an Encrypted Client Hello provider shows for "
        "every site behind it: the client hid the real name, and f "
        "never sees it.",
        name);
  }
  return {{"headline", headline},
          {"prose", prose},
          {"name_fact",
           name.empty() ? std::string("none: the first bytes carried no "
                                      "name f-l7 could read")
                        : std::string(name)}};
}

auto NamesAskWords(const json& form) -> std::vector<std::string> {
  auto field = [&form](const char* key) {
    const auto it = form.find(key);
    return it != form.end() && it->is_string() ? it->get<std::string>()
                                               : std::string();
  };
  std::vector<std::string> words;
  if (!field("zone").empty()) words.push_back(field("zone"));
  words.push_back(field("proto").empty() ? "tcp" : field("proto"));
  words.insert(words.end(), {"from", field("from"), "to", field("to")});
  const auto kind = field("kind");
  if ((kind == "sni" || kind == "host") && !field("name").empty()) {
    words.insert(words.end(), {kind, field("name")});
  }
  return words;
}

auto NamesAnswer(const json& v) -> json {
  json out;
  const auto action = v.value("action", std::string("?"));
  out["action"] = action;
  out["tone"] = action == "allow"                       ? "good"
                : action == "drop" || action == "reject" ? "bad"
                                                         : "info";
  out["packet"] = v.value("packet", std::string());
  out["zone"] = v.value("zone", std::string());
  out["found_by"] = v.value("zone_found_by", std::string());
  const auto by = v.value("decided_by", std::string());
  if (by == "rule" || by == "default") {
    out["decided"] = v.value("statement", std::string());
    out["where"] = std::format("line {} of {}", v.value("line", 0),
                               v.value("file", std::string()));
  } else if (by == "fallthrough") {
    out["decided"] = std::string(
        "no rule matched and the block has no `default`: it falls through");
    out["where"] = std::string();
  } else {
    out["decided"] = v.value("why", std::string());
    out["where"] = std::string();
  }
  out["l7"] = VerdictL7Lines(v.value("l7", json()));
  json notes = json::array();
  notes.push_back(
      "This is the first packet of a new connection; one of an "
      "established connection is decided by the policy's conntrack "
      "rule, which this does not model.");
  if (v.value("tables", std::string()) == "live") {
    notes.push_back("Tables were read from fd as they are now.");
  } else {
    notes.push_back("fd did not answer, so every table was taken as "
                    "empty.");
  }
  if (v.contains("dns_answers")) {
    const int n = v.value("dns_answers", 0);
    notes.push_back(std::format(
        "What clients resolved is in the answer too: the {} DNS answer{} "
        "the box holds now, each for the client it was given to.",
        n, n == 1 ? "" : "s"));
  }
  out["notes"] = std::move(notes);
  return out;
}

auto NamesView(const FdAnswer& status, const FdAnswer& flows, bool admin,
               std::string_view pattern) -> json {
  json out;
  out["pattern"] = std::string(pattern);
  out["facts"] = json::array();
  out["zones"] = json::array();
  out["resets"] = json::array();
  out["drops"] = json::array();
  out["flows"] = json::array();
  out["can_toggle"] = false;
  out["enabled"] = false;
  out["toggle_note"] = "";
  if (!status.ok || !status.body.is_object()) {
    out["state"] = "down";
    out["word"] = "unknown";
    out["tone"] = "bad";
    out["headline"] = "fd is not answering";
    out["text"] = UnavailableText(status, "fd did not say");
    out["flows_title"] = "";
    out["flows_text"] = "";
    out["flows_foot"] = "";
    return out;
  }
  const auto& j = status.body;
  const auto state = j.value("state", std::string("off"));
  const bool enabled = j.value("enabled", false);
  const bool holds = j.value("holds", false);
  out["state"] = state;
  out["enabled"] = enabled;
  // Turning it off is refused while the policy holds flows; the button
  // is not offered then, and the page says why.
  out["can_toggle"] = admin && (!enabled || !holds);
  const auto age = j.value("heartbeat_age_ms", json());
  const auto& f7 = Group(j, "f_l7");
  if (state == "off") {
    out["word"] = "off";
    out["tone"] = "muted";
    out["headline"] = "Filtering by name is off";
    out["text"] =
        "A policy with rules on names (tls.sni, http.host) is refused "
        "while it is off. Turned on, fd hands the connections such a "
        "policy holds to f-l7, which reads each one's name once, from "
        "its first bytes.";
  } else if (state == "idle") {
    out["word"] = "on";
    out["tone"] = "good";
    out["headline"] = "On, and no rule decides by name";
    out["text"] =
        "No zone of the running policy holds connections for a name. A "
        "rule with By name set in Rules adds one; the same from the CLI: "
        "einheit-f set rule lan drop tls.sni ends_with .example.com.";
  } else if (state == "up") {
    out["word"] = "up";
    out["tone"] = "good";
    out["headline"] = "f-l7 is deciding";
    out["text"] = std::format(
        "Its heartbeat is {} ms old. Every connection to a held port "
        "waits for f-l7 to read its name, once; after that it is "
        "forwarded at the datapath's speed.",
        age.is_number() ? age.get<int64_t>() : 0);
  } else if (state == "waiting") {
    out["word"] = "down";
    out["tone"] = "bad";
    out["headline"] = "f-l7 has never written its heartbeat";
    out["text"] =
        "The policy holds connections for f-l7 and nothing is deciding "
        "them: each zone's fail mode does. Check f-l7.service (systemctl "
        "status f-l7) and fd's log.";
  } else {
    out["word"] = "down";
    out["tone"] = "bad";
    out["headline"] = "f-l7 is not deciding";
    out["text"] = std::format(
        "Its heartbeat is {:.1f} s old, past the second the datapath "
        "waits: each zone's fail mode decides new connections until it "
        "is back. Check f-l7.service (systemctl status f-l7).",
        age.is_number() ? static_cast<double>(age.get<int64_t>()) / 1000
                        : 0.0);
  }
  out["toggle_note"] =
      admin && enabled && holds
          ? "It cannot be turned off while the running policy decides by "
            "name: take those rules out and apply first."
          : "";

  // The facts, in the order a person asks them.
  auto fact = [&out](const std::string& k, const std::string& v,
                     const std::string& st = "") {
    out["facts"].push_back({{"k", k}, {"v", v}, {"state", st}});
  };
  if (enabled) {
    fact("f-l7",
         f7.is_object()
             ? std::format("pid {}, {} worker{}", f7.value("pid", 0),
                           f7.value("workers", 0),
                           f7.value("workers", 0) == 1 ? "" : "s")
         : j.value("connected", false) ? std::string("connected")
                                       : std::string("not connected"),
         f7.is_object() || j.value("connected", false) ? "" : "bad");
    fact("Heartbeat",
         age.is_number() ? std::format("{} ms ago", age.get<int64_t>())
                         : std::string("never written"),
         state == "stale" || state == "waiting" ? "bad" : "");
    const auto rate = j.value("decisions_per_s", json());
    fact("Decisions",
         rate.is_number() ? std::format("{:.1f}/s", rate.get<double>())
                          : std::string("-"));
    const auto& d = Group(j, "decided");
    fact("Allowed", CountOf(d, "allowed"));
    fact("Denied", CountOf(d, "denied"));
    const auto& p = Group(j, "pending");
    fact("Waiting for a name",
         p.is_object()
             ? std::format("{} now, at most {} a client and {} in all",
                           CountOf(p, "now"), CountOf(p, "per_source_cap"),
                           CountOf(p, "global_cap"))
             : std::string("-"));
    fact("Guarded", Count(j.value("guarded", json())));
    fact("Stall releases", Count(j.value("releases", json())));
    fact("Late re-injections", Count(j.value("late_reinjections", json())));
    const auto& r = Group(j, "resends");
    fact("Resends", r.is_object()
                        ? std::format("{} guarded, {} released",
                                      CountOf(r, "guard"),
                                      CountOf(r, "released"))
                        : std::string("-"));
    // fd says null for what it has not counted yet (f-l7 between a
    // policy and its first report).
    const auto bypassed = j.value("bypassed", json());
    if (bypassed.is_number() && bypassed.get<int64_t>() > 0) {
      fact("Let through uninspected", Count(j.value("bypassed", json())),
           "warn");
    }
  }
  for (const auto& z : j.value("zones", json::array())) {
    std::string held;
    for (const auto& h : z.value("held", json::array())) {
      held += (held.empty() ? "" : ", ") + h.get<std::string>();
    }
    const bool bypass = z.value("fail", std::string()) == "bypass";
    out["zones"].push_back(
        {{"zone", z.value("zone", std::string())},
         {"held", held},
         {"fail", bypass ? "bypass" : "closed"},
         {"fail_text", bypass ? "let through uninspected while f-l7 is gone"
                              : "reset while f-l7 is gone"},
         {"names_text", z.value("names", std::string()) == "all"
                            ? "kept for every connection"
                            : "kept for drops only"}});
  }
  out["resets"] = Reasons(Group(j, "resets"),
                          {{"rule", "by a rule"},
                           {"per_source_cap", "per-client cap"},
                           {"global_cap", "global cap"},
                           {"no_rules", "no rules for the zone"}});
  out["drops"] = Reasons(Group(j, "drops"),
                         {{"fragment", "fragment"},
                          {"orphan", "orphan"},
                          {"copy_cap", "copy cap"},
                          {"guard_cap", "guard cap"},
                          {"ring_full", "ring full"},
                          {"denied_flow", "of denied connections"},
                          {"fail_closed", "fail closed"},
                          {"fast_open", "Fast Open"},
                          {"conntrack_full", "conntrack full"},
                          {"malformed", "malformed"},
                          {"companion_failed", "tc companion failed"}});
  // Resets the tc companion sent while f-l7 was gone (fail closed).
  for (const auto& r : Reasons(Group(j, "fail_mode_resets"),
                               {{"both_ends", "while f-l7 was gone"},
                                {"client_only",
                                 "to the client alone while f-l7 was "
                                 "gone"}})) {
    out["resets"].push_back(r);
  }

  // The connections.
  out["flows_title"] = "";
  out["flows_text"] = "";
  out["flows_foot"] = "";
  if (!enabled) return out;
  if (!flows.ok || !flows.body.is_object()) {
    out["flows_title"] = "The connections cannot be listed";
    out["flows_text"] = UnavailableText(flows, "fd did not say");
    return out;
  }
  const auto& fb = flows.body;
  for (const auto& f : fb.value("flows", json::array())) {
    const auto st = f.value("state", std::string());
    // The client as it sent, where f-l7 said; else the connection as
    // conntrack keys it, which is the same but for a rewrite.
    const auto src =
        Endpoint(f.value("src", std::string()), f.value("sport", 0));
    std::string client = src;
    if (f.contains("client") && f["client"].is_object()) {
      client = Endpoint(f["client"].value("src", std::string()),
                        f["client"].value("sport", 0));
    }
    out["flows"].push_back(
        {{"state", st},
         {"tone", st == "denied"    ? "bad"
                  : st == "allowed" ? "good"
                  : st == "pending" ? "info"
                                    : "warn"},
         {"src", src},
         {"via", client == src ? std::string() : src},
         {"dst", Endpoint(f.value("dst", std::string()), f.value("dport", 0))},
         {"name", f["name"].is_string() ? f["name"].get<std::string>() : ""},
         // Where the deciding rule is in the policy, as the drop
         // inspector names it (`rules.fw:56`), and the rule itself.
         {"rule", f.value("rule_at", std::string())},
         {"rule_text", f.value("rule_text", std::string())},
         {"idle", std::format("{}s", f.value("idle_s", 0))},
         {"client", client}});
  }
  if (out["flows"].empty()) {
    out["flows_title"] = pattern.empty()
                             ? std::string("No connection held or decided")
                             : std::format("No name matches {}", pattern);
    out["flows_text"] =
        pattern.empty()
            ? std::string("A connection to a held port shows here while it "
                          "waits for its name and while conntrack keeps "
                          "its decision.")
            : std::string("A name is kept for every denied connection, "
                          "and for an allowed one only in a zone with "
                          "l7_names = all.");
  }
  std::string states;
  for (const auto& [k, v] : fb.value("by_state", json::object()).items()) {
    states += std::format("{}{} {}", states.empty() ? "" : ", ", Count(v), k);
  }
  out["flows_foot"] = std::format(
      "{} shown of {} held or decided{}{}", Count(fb.value("shown", 0)),
      Count(fb.value("total", 0)), states.empty() ? "" : ": ", states);
  return out;
}

}  // namespace einheit::adapters::fw
