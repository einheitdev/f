/// @file change_rules.cc
/// @brief The box-wide change rules: the document, and the one
/// judgement every apply is held to.

#include "f/sysconfig/change_rules.h"

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>

#include <yaml-cpp/yaml.h>

namespace f::sysconfig {

namespace {

using nlohmann::json;

const std::vector<ChangeRuleInfo> kTable = {
    {"review", "on | off",
     "The diff must have been shown to whoever applies a change, after "
     "its last edit.",
     false},
    {"tests", "must-pass | override-reason | override | off",
     "What a failing policy test means: never applied, applied by "
     "someone who gives a reason, applied by someone who says so, or "
     "the tests are not run.",
     true},
    {"comment", "on | off",
     "An apply must say what the change is for.", false},
    {"confirm-default", "minutes",
     "The confirm window opened when nobody names one.", false},
    {"confirm-min", "minutes, 1 or more",
     "The shortest confirm window anybody may ask for.", false},
    {"confirm-max", "minutes, 1440 or fewer",
     "The longest confirm window anybody may ask for.", false},
    {"confirm-required", "on | off",
     "An apply without a confirm window is refused.", false},
};

auto Switch(bool on) -> std::string { return on ? "on" : "off"; }

auto ParseSwitch(std::string_view word) -> std::optional<bool> {
  if (word == "on" || word == "true" || word == "yes") return true;
  if (word == "off" || word == "false" || word == "no") return false;
  return std::nullopt;
}

auto ParseTestRule(std::string_view word) -> std::optional<TestRule> {
  if (word == "must-pass") return TestRule::kMustPass;
  if (word == "override-reason") return TestRule::kOverrideReason;
  if (word == "override") return TestRule::kOverride;
  if (word == "off") return TestRule::kOff;
  return std::nullopt;
}

auto ParseMinutes(std::string_view word) -> std::optional<int> {
  if (word.empty() || word.size() > 6) return std::nullopt;
  int v = 0;
  const auto* end = word.data() + word.size();
  const auto got = std::from_chars(word.data(), end, v);
  if (got.ec != std::errc() || got.ptr != end) return std::nullopt;
  return v;
}

auto Trimmed(std::string_view s) -> std::string_view {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return s;
}

// Set one rule with no look at the others.
auto SetOne(ChangeRules* r, std::string_view key, std::string_view value)
    -> std::expected<void, std::string> {
  const auto sw = [&](bool* field) -> std::expected<void, std::string> {
    const auto on = ParseSwitch(value);
    if (!on) {
      return std::unexpected(
          std::format("'{}' is neither on nor off ({})", value, key));
    }
    *field = *on;
    return {};
  };
  const auto minutes = [&](int* field) -> std::expected<void, std::string> {
    const auto m = ParseMinutes(value);
    if (!m) {
      return std::unexpected(std::format(
          "'{}' is not a number of minutes ({})", value, key));
    }
    *field = *m;
    return {};
  };
  if (key == "review") return sw(&r->review);
  if (key == "comment") return sw(&r->comment);
  if (key == "confirm-required") return sw(&r->confirm_required);
  if (key == "confirm-default") return minutes(&r->confirm_default);
  if (key == "confirm-min") return minutes(&r->confirm_min);
  if (key == "confirm-max") return minutes(&r->confirm_max);
  if (key == "tests") {
    const auto t = ParseTestRule(value);
    if (!t) {
      return std::unexpected(std::format(
          "'{}' is not what `tests` may be: must-pass, override-reason, "
          "override or off",
          value));
    }
    r->tests = *t;
    return {};
  }
  std::string known;
  for (const auto& row : kTable) {
    if (!known.empty()) known += ", ";
    known += row.key;
  }
  return std::unexpected(
      std::format("'{}' is not a change rule. The rules: {}", key, known));
}

auto Refuse(const ChangeRulesDoc& doc, std::string_view key,
            std::string what, std::string hint) -> RuleRefusal {
  RuleRefusal r;
  r.rule = std::string(key);
  r.message = std::format(
      "change rule `{}: {}` {}. Nothing was applied. {}", key,
      ChangeRuleValue(doc.rules, key), what, WhereSet(doc, key));
  r.hint = std::move(hint);
  return r;
}

}  // namespace

auto TestRuleName(TestRule r) -> std::string {
  switch (r) {
    case TestRule::kMustPass:
      return "must-pass";
    case TestRule::kOverrideReason:
      return "override-reason";
    case TestRule::kOverride:
      return "override";
    case TestRule::kOff:
      return "off";
  }
  return "override";
}

auto ChangeRuleTable() -> const std::vector<ChangeRuleInfo>& {
  return kTable;
}

auto ChangeRuleValue(const ChangeRules& rules, std::string_view key)
    -> std::string {
  if (key == "review") return Switch(rules.review);
  if (key == "tests") return TestRuleName(rules.tests);
  if (key == "comment") return Switch(rules.comment);
  if (key == "confirm-default") return std::to_string(rules.confirm_default);
  if (key == "confirm-min") return std::to_string(rules.confirm_min);
  if (key == "confirm-max") return std::to_string(rules.confirm_max);
  if (key == "confirm-required") return Switch(rules.confirm_required);
  return "";
}

auto CheckChangeRules(const ChangeRules& rules) -> std::string {
  if (rules.confirm_min < kWindowFloor) {
    return std::format("confirm-min is {}: the shortest window is {} "
                       "minute",
                       rules.confirm_min, kWindowFloor);
  }
  if (rules.confirm_max > kWindowCeiling) {
    return std::format("confirm-max is {}: the longest window is {} "
                       "minutes",
                       rules.confirm_max, kWindowCeiling);
  }
  if (rules.confirm_min > rules.confirm_max) {
    return std::format("confirm-min ({}) is above confirm-max ({})",
                       rules.confirm_min, rules.confirm_max);
  }
  if (rules.confirm_default < rules.confirm_min ||
      rules.confirm_default > rules.confirm_max) {
    return std::format(
        "confirm-default ({}) is outside confirm-min to confirm-max ({} "
        "to {})",
        rules.confirm_default, rules.confirm_min, rules.confirm_max);
  }
  return "";
}

auto SetChangeRule(ChangeRules* rules, std::string_view key,
                   std::string_view value)
    -> std::expected<void, std::string> {
  ChangeRules next = *rules;
  auto set = SetOne(&next, key, value);
  if (!set) return set;
  if (const auto why = CheckChangeRules(next); !why.empty()) {
    return std::unexpected(why);
  }
  *rules = next;
  return {};
}

auto ParseChangeRules(const std::string& text, const std::string& source)
    -> ChangeRulesDoc {
  ChangeRulesDoc doc;
  doc.source = source;
  YAML::Node node;
  try {
    node = YAML::Load(text);
  } catch (const YAML::Exception& e) {
    doc.errors.push_back(std::format("{}: line {}: not valid YAML: {}",
                                     source, e.mark.line + 1, e.msg));
    return doc;
  }
  // An empty file states nothing: the defaults.
  if (!node || node.IsNull()) return doc;
  if (!node.IsMap()) {
    doc.errors.push_back(std::format(
        "{}: a change-rules document is a mapping of rule to value",
        source));
    return doc;
  }
  for (const auto& kv : node) {
    const auto key = kv.first.as<std::string>("");
    const auto value =
        kv.second.IsScalar() ? kv.second.as<std::string>("") : "";
    if (auto set = SetOne(&doc.rules, key, value); !set) {
      doc.errors.push_back(std::format("{}: line {}: {}", source,
                                       kv.first.Mark().line + 1,
                                       set.error()));
    }
  }
  if (doc.errors.empty()) {
    if (const auto why = CheckChangeRules(doc.rules); !why.empty()) {
      doc.errors.push_back(std::format("{}: {}", source, why));
    }
  }
  // What a file in error says is not half believed.
  if (!doc.errors.empty()) doc.rules = ChangeRules{};
  return doc;
}

auto LoadChangeRules(const std::string& path) -> ChangeRulesDoc {
  std::error_code ec;
  if (path.empty() || !std::filesystem::exists(path, ec)) return {};
  std::ifstream in(path, std::ios::in | std::ios::binary);
  if (!in) {
    ChangeRulesDoc doc;
    doc.source = path;
    doc.errors.push_back(std::format("{}: cannot be read: {}", path,
                                     std::strerror(errno)));
    return doc;
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return ParseChangeRules(ss.str(), path);
}

auto RenderChangeRules(const ChangeRules& rules) -> std::string {
  std::string out =
      "# What a change must have gone through before this box applies "
      "it.\n"
      "# Written by `einheit-f set change-rule` and the console's "
      "Settings page;\n"
      "# read again for every apply. docs/reference/change-rules.md\n";
  for (const auto& row : kTable) {
    out += std::format("{}: {}\n", row.key,
                       ChangeRuleValue(rules, row.key));
  }
  return out;
}

auto WriteChangeRules(const std::string& path, const ChangeRules& rules)
    -> std::string {
  const auto wrong = CheckChangeRules(rules);
  if (!wrong.empty()) return wrong;
  const auto tmp = path + ".tmp";
  {
    std::ofstream out(tmp, std::ios::out | std::ios::binary |
                               std::ios::trunc);
    if (!out) {
      return std::format("{} cannot be written: {}", path,
                         std::strerror(errno));
    }
    out << RenderChangeRules(rules);
    out.flush();
    if (!out) {
      const auto why = std::format("{} cannot be written: {}", path,
                                   std::strerror(errno));
      ::unlink(tmp.c_str());
      return why;
    }
  }
  // Everybody may read what binds everybody.
  ::chmod(tmp.c_str(), 0644);
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    const auto why = std::format("{} cannot be written: {}", path,
                                 std::strerror(errno));
    ::unlink(tmp.c_str());
    return why;
  }
  return "";
}

auto ChangeRulesJson(const ChangeRulesDoc& doc) -> json {
  json out = {{"ok", doc.Ok()},
              {"source", doc.source},
              {"errors", doc.errors},
              {"rules", json::object()},
              {"table", json::array()}};
  const ChangeRules defaults;
  for (const auto& row : kTable) {
    const auto value = ChangeRuleValue(doc.rules, row.key);
    out["rules"][row.key] = value;
    out["table"].push_back({{"key", row.key},
                            {"value", value},
                            {"default", ChangeRuleValue(defaults, row.key)},
                            {"values", row.values},
                            {"what", row.what},
                            {"policy_only", row.policy_only}});
  }
  return out;
}

auto ChangeRulesFromJson(const json& j) -> ChangeRulesDoc {
  ChangeRulesDoc doc;
  if (!j.is_object() || !j.contains("rules") || !j["rules"].is_object()) {
    doc.errors.push_back("the change rules could not be read");
    return doc;
  }
  doc.source = j.value("source", std::string());
  if (j.contains("errors") && j["errors"].is_array()) {
    for (const auto& e : j["errors"]) {
      if (e.is_string()) doc.errors.push_back(e.get<std::string>());
    }
  }
  if (!doc.errors.empty()) return doc;
  for (const auto& [key, value] : j["rules"].items()) {
    if (!value.is_string()) continue;
    if (auto set = SetOne(&doc.rules, key, value.get<std::string>());
        !set) {
      doc.errors.push_back(set.error());
    }
  }
  if (!doc.errors.empty()) doc.rules = ChangeRules{};
  return doc;
}

auto ChangeRulesRequest(const std::string& path, std::string_view payload)
    -> json {
  auto doc = LoadChangeRules(path);
  if (Trimmed(payload).empty()) return ChangeRulesJson(doc);
  const auto j = json::parse(payload, nullptr, false);
  if (j.is_discarded() || !j.is_object() || !j.contains("key") ||
      !j["key"].is_string() || !j.contains("value") ||
      !j["value"].is_string()) {
    return {{"error",
             "payload is empty, or {\"key\": \"<rule>\", \"value\": "
             "\"<word>\", \"who\": \"<caller>\"}"}};
  }
  const auto key = j["key"].get<std::string>();
  const auto value = j["value"].get<std::string>();
  std::string discarded;
  if (!doc.Ok()) {
    // A file nobody can read is not half kept: setting a rule starts
    // from the defaults, and the answer says what was thrown away.
    discarded = doc.errors.front();
    doc = ChangeRulesDoc{};
  }
  const auto was = ChangeRuleValue(doc.rules, key);
  if (auto set = SetChangeRule(&doc.rules, key, value); !set) {
    return {{"error", set.error()}};
  }
  if (const auto why = WriteChangeRules(path, doc.rules); !why.empty()) {
    return {{"error", why}};
  }
  doc.source = path;
  auto out = ChangeRulesJson(doc);
  out["changed"] = {{"key", key},
                    {"from", was},
                    {"to", ChangeRuleValue(doc.rules, key)},
                    {"who", j.value("who", std::string())}};
  if (!discarded.empty()) out["discarded"] = discarded;
  return out;
}

auto WhereSet(const ChangeRulesDoc& doc, std::string_view key)
    -> std::string {
  const auto file = doc.source.empty() ? std::string(kChangeRulesPath)
                                       : doc.source;
  return std::format(
      "An admin sets the rule with `set change-rule {} <value>` or in "
      "the console under Settings, Change rules ({})",
      key, file);
}

auto JudgeWindow(const ChangeRulesDoc& doc, int minutes)
    -> std::optional<RuleRefusal> {
  if (minutes < doc.rules.confirm_min) {
    return Refuse(doc, "confirm-min",
                  std::format("refuses a confirm window of {} minute{}",
                              minutes, minutes == 1 ? "" : "s"),
                  std::format("ask for {} to {} minutes",
                              doc.rules.confirm_min,
                              doc.rules.confirm_max));
  }
  if (minutes > doc.rules.confirm_max) {
    return Refuse(doc, "confirm-max",
                  std::format("refuses a confirm window of {} minutes",
                              minutes),
                  std::format("ask for {} to {} minutes",
                              doc.rules.confirm_min,
                              doc.rules.confirm_max));
  }
  return std::nullopt;
}

auto JudgeChange(const ChangeRulesDoc& doc, const ChangeFacts& facts)
    -> std::optional<RuleRefusal> {
  if (!doc.Ok()) {
    RuleRefusal r;
    r.rule = "file";
    r.message = std::format(
        "the change rules cannot be read, so no change is applied: {}",
        doc.errors.front());
    r.hint = "fix the file, or remove it to go back to the defaults; "
             "`confirm` and `rollback now` still work";
    return r;
  }
  const auto& rules = doc.rules;
  const bool policy = facts.document != "system";
  if (!facts.confirmed) {
    if (rules.confirm_required) {
      return Refuse(doc, "confirm-required",
                    "refuses an apply without a confirm window",
                    policy ? "use `commit confirmed`, or Apply in the "
                             "console"
                           : "use `apply system confirmed`, or Apply in "
                             "the console");
    }
  } else if (auto no = JudgeWindow(doc, facts.minutes)) {
    return no;
  }
  if (rules.review && !facts.reviewed) {
    return Refuse(
        doc, "review",
        "refuses a change whose diff nobody was shown since its last "
        "edit",
        policy ? "in `configure`, run `show diff` and then commit; in "
                 "the console, tick the box under the diff on the "
                 "review page"
               : "in `configure`, run `show diff system` and then "
                 "commit; in the console, tick the box under the diff "
                 "on the review page");
  }
  if (policy && rules.tests != TestRule::kOff) {
    const bool failing = facts.tests == "fail" || facts.tests == "error";
    const bool unknown = facts.tests.empty() || facts.tests == "skipped";
    if (rules.tests == TestRule::kMustPass) {
      if (failing) {
        return Refuse(doc, "tests",
                      "refuses a policy that fails its tests, and no "
                      "word overrides it",
                      "`test` shows every case; fix the policy or the "
                      "test");
      }
      if (unknown) {
        return Refuse(doc, "tests",
                      "refuses a policy whose tests were not run",
                      "apply it with `commit confirmed` or in the "
                      "console, which run them");
      }
    } else if (rules.tests == TestRule::kOverrideReason) {
      if (unknown) {
        return Refuse(doc, "tests",
                      "refuses a policy whose tests were not run",
                      "apply it with `commit confirmed` or in the "
                      "console, which run them");
      }
      if (failing && !facts.override_tests) {
        return Refuse(doc, "tests",
                      "refuses a policy that fails its tests unless "
                      "the apply says why",
                      "fix it, or `commit confirmed "
                      "ignore-failing-tests reason <why>`");
      }
      if (failing && Trimmed(facts.reason).empty()) {
        return Refuse(doc, "tests",
                      "refuses to override failing tests without a "
                      "reason",
                      "`commit confirmed ignore-failing-tests reason "
                      "<why>`, or the reason field on the console's "
                      "review page");
      }
    } else if (failing && !facts.override_tests) {
      return Refuse(doc, "tests",
                    "refuses a policy that fails its tests unless the "
                    "apply says to ignore them",
                    "fix it, or add `ignore-failing-tests` to the "
                    "commit");
    }
  }
  if (rules.comment && Trimmed(facts.comment).empty()) {
    return Refuse(doc, "comment",
                  "refuses an apply that does not say what it is for",
                  policy ? "`commit confirmed comment <text>`, or the "
                           "comment field on the console's review page"
                         : "`apply system confirmed comment <text>`, or "
                           "the comment field on the console's review "
                           "page");
  }
  return std::nullopt;
}

auto FactsJson(const ChangeFacts& facts) -> json {
  return {{"document", facts.document},
          {"reviewed", facts.reviewed},
          {"tests", facts.tests},
          {"override_tests", facts.override_tests},
          {"reason", facts.reason},
          {"comment", facts.comment}};
}

auto FactsFromJson(const json& j, ChangeFacts facts) -> ChangeFacts {
  if (!j.is_object()) return facts;
  const auto str = [&](const char* key, std::string* into) {
    if (j.contains(key) && j[key].is_string()) {
      *into = j[key].get<std::string>();
    }
  };
  const auto flag = [&](const char* key, bool* into) {
    if (j.contains(key) && j[key].is_boolean()) *into = j[key].get<bool>();
  };
  str("document", &facts.document);
  str("tests", &facts.tests);
  str("reason", &facts.reason);
  str("comment", &facts.comment);
  flag("reviewed", &facts.reviewed);
  flag("override_tests", &facts.override_tests);
  return facts;
}

}  // namespace f::sysconfig
