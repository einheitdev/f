/// @file changes_area.cc
/// @brief One change made of two pipelines. See changes_area.h.

#include "adapters/fw/changes_area.h"

#include <algorithm>
#include <filesystem>
#include <format>
#include <fstream>
#include <set>
#include <sstream>
#include <vector>

#include "adapters/fw/prefs.h"
#include "f/policy/files.h"
#include "f/sysconfig/change_rules.h"

namespace einheit::adapters::fw {
namespace {

namespace fs = std::filesystem;
namespace sc = ::f::sysconfig;
using json = nlohmann::json;

auto Slurp(const fs::path& p) -> std::string {
  std::ifstream in(p);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

auto Spill(const fs::path& p, const std::string& text) -> bool {
  std::error_code ec;
  fs::create_directories(p.parent_path(), ec);
  const auto tmp = p.string() + ".tmp";
  {
    std::ofstream out(tmp, std::ios::trunc);
    out << text;
    if (!out) return false;
  }
  fs::rename(tmp, p, ec);
  return !ec;
}

// The sections a change touched, by name, in their order.
auto Touched(const json& groups) -> json {
  json out = json::array();
  for (const auto& s : ChangeSections(groups)) {
    out.push_back(s.value("label", std::string()));
  }
  return out;
}

auto Totals(const json& groups) -> std::pair<int, int> {
  int a = 0, r = 0;
  for (const auto& g : groups) {
    a += g.value("added", 0);
    r += g.value("removed", 0);
  }
  return {a, r};
}

// A group the console can name and not show: a part of a change that
// was made with einheit-f, of which the box keeps no diff here.
auto Unknown(const std::string& id, const std::string& section,
             const std::string& title, const std::string& icon) -> json {
  return {{"id", id},
          {"section", section},
          {"title", title},
          {"icon", icon},
          {"path", ""},
          {"lang", "none"},
          {"state", "changed"},
          {"added", 0},
          {"removed", 0},
          {"digest", ""},
          {"rows", json::array()},
          {"summary",
           json::array({{{"kind", "info"},
                         {"subject", ""},
                         {"before", ""},
                         {"after", ""},
                         {"text", "applied with einheit-f: the console "
                                  "holds no diff of it"}}})},
          {"notes", json::array()},
          {"flags", json::array()}};
}

auto Has(const json& groups, const char* lang) -> bool {
  for (const auto& g : groups) {
    const auto l = g.value("lang", std::string());
    if (std::string_view(lang) == "policy" ? (l == "fwl" || l == "pkt")
                                            : l == lang) {
      return true;
    }
  }
  return false;
}

}  // namespace

auto ServicesOf(const json& groups) -> json {
  struct Svc {
    const char* name;
    const char* check;
    std::vector<std::string> what;
  };
  std::vector<std::pair<std::string, Svc>> found;
  auto add = [&found](const char* unit, const char* name, const char* check,
                      const std::string& what) {
    for (auto& [u, s] : found) {
      if (u == unit) {
        s.what.push_back(what);
        return;
      }
    }
    found.push_back({unit, Svc{name, check, {what}}});
  };
  for (const auto& g : groups) {
    const auto id = g.value("id", std::string());
    if (id == "sys-dhcp") add("f-dnsmasq", "dnsmasq", "dnsmasq --test", "DHCP");
    if (id == "sys-dns") add("f-dnsmasq", "dnsmasq", "dnsmasq --test", "DNS");
    if (id == "sys-ntp") add("f-chrony", "chrony", "chronyd -p", "NTP");
    if (id == "sys-logging") {
      add("rsyslog", "rsyslog", "rsyslogd -N1", "Logging");
    }
    if (id == "sys-ssh") add("ssh", "sshd", "sshd -t", "SSH");
    if (id == "sys-metrics") add("f-metrics", "f-metrics", "", "Metrics");
  }
  json out = json::array();
  for (const auto& [unit, s] : found) {
    std::string what;
    for (const auto& w : s.what) what += (what.empty() ? "" : ", ") + w;
    out.push_back({{"name", s.name},
                   {"unit", unit},
                   {"check", *s.check ? std::string(s.check) : unit},
                   {"text", what + ": checked by f-confd at the apply"},
                   {"state", "info"},
                   {"touched", true}});
  }
  return out;
}

ChangesArea::ChangesArea(std::string state_dir, AreaDeps deps)
    : state_dir_(std::move(state_dir)),
      deps_(std::move(deps)),
      viewed_((fs::path(state_dir_) / "changes" / "viewed").string()) {}

auto ChangesArea::Dir() const -> std::string {
  return (fs::path(state_dir_) / "changes").string();
}

auto ChangesArea::LoadLive() const -> json {
  auto j = json::parse(Slurp(fs::path(Dir()) / "live.json"), nullptr, false);
  return j.is_object() ? j : json(nullptr);
}

auto ChangesArea::StoreLive(const json& live) const -> void {
  const auto p = fs::path(Dir()) / "live.json";
  if (live.is_null()) {
    std::error_code ec;
    fs::remove(p, ec);
    return;
  }
  Spill(p, live.dump());
}

auto ChangesArea::NextNumber() -> int {
  const auto p = fs::path(Dir()) / "seq";
  int n = 0;
  try {
    n = std::stoi(Slurp(p));
  } catch (...) {
    n = 0;
  }
  ++n;
  Spill(p, std::to_string(n));
  return n;
}

auto ChangesArea::Input(const Who& who, json* policy_review,
                        json* system_review, bool heavy) -> ChangesInput {
  ChangesInput in;
  auto* pol = deps_.policy;
  if (pol != nullptr && (!deps_.policy_on || deps_.policy_on()) &&
      pol->Unwritable().empty()) {
    in.policy_source = pol->Source();
    in.policy_directory = pol->IsDirectory(who.user);
    const auto cand = pol->Candidate(who.user);
    if (cand.value("exists", false)) {
      if (heavy) {
        *policy_review = pol->Review(who);
        in.policy_files = (*policy_review)["diff"].value("files",
                                                          json::array());
      } else {
        in.policy_files = pol->Diff(who.user).value("files", json::array());
      }
      in.test_files = pol->TestDiffs(who.user);
    }
  }
  auto* sys = deps_.system;
  if (sys != nullptr && (!deps_.system_on || deps_.system_on()) &&
      sys->Unwritable().empty()) {
    const auto cand = sys->Candidate(who.user);
    if (cand.value("exists", false) && cand.value("dirty", false)) {
      in.system_live = sys->LiveText();
      in.system_candidate = sys->Text(who.user);
      if (heavy) *system_review = sys->Review(who);
    }
  }
  return in;
}

auto ChangesArea::Groups(const Who& who) -> json {
  json pr, sr;
  auto groups = ChangeGroups(Input(who, &pr, &sr, false));
  auto progress = viewed_.Apply(who.user, &groups);
  return {{"groups", std::move(groups)}, {"progress", std::move(progress)}};
}

auto ChangesArea::Pending(const Who& who) -> json {
  json pr = nullptr, sr = nullptr;
  const auto in = Input(who, &pr, &sr, true);
  auto groups = ChangeGroups(in);
  CheckInput chk;
  if (pr.is_object()) {
    chk.check = pr.value("check", json::object());
    chk.test = pr.value("test", json::object());
    if (in.policy_directory && deps_.policy != nullptr) {
      auto assembled = ::f::policy::Assemble(deps_.policy->Files(who.user));
      if (assembled) {
        chk.locate = [a = std::move(*assembled)](int line) {
          return a.Locate(line);
        };
      }
    } else {
      chk.single_file = fs::path(in.policy_source).filename().string();
    }
  }
  if (sr.is_object()) chk.system = sr.value("check", json::object());
  auto unplaced = Annotate(&groups, chk);
  auto progress = viewed_.Apply(who.user, &groups);
  const auto live = Live();
  const bool has_policy = Has(groups, "policy");
  const bool has_system = Has(groups, "yaml");
  const auto services = ServicesOf(groups);
  const auto doc = deps_.policy != nullptr ? deps_.policy->Rules()
                                           : sc::ChangeRulesDoc{};
  const auto& rules = doc.rules;

  // What the candidate was started from.
  const auto base_entry = Base();
  const auto base_word = base_entry.is_object()
                             ? std::format("#{}", base_entry.value("n", 0))
                             : std::string("what runs");
  json base = {{"state", "good"}, {"value", base_word}, {"rebase", false},
               {"short", base_entry.is_object() ? base_word
                                                : std::string("now")},
               {"detail", json::array()}};
  const bool mine = live.is_object() && live.value("user", "") == who.user &&
                    !live.value("foreign", false);
  if (live.is_object()) {
    const auto n = live.value("n", 0);
    base["state"] = "warn";
    base["value"] = std::format("after #{}", n);
    base["short"] = std::format("#{}", n);
    base["detail"] = json::array(
        {{{"state", "warn"},
          {"label", std::format("#{} {}", n, live.value("user", ""))},
          {"text", "live and unconfirmed: what yours goes onto is not "
                   "decided until it ends"}},
         {{"state", "info"},
          {"label", "Rebase"},
          {"text", std::format("offered when #{} ends, if it is kept", n)}}});
  } else if (pr.is_object() &&
             pr["candidate"].value("stale", false)) {
    base["state"] = "bad";
    base["value"] = "rebase";
    base["short"] = "rebase";
    base["rebase"] = MayChange(who.role);
    base["detail"] = json::array(
        {{{"state", "bad"},
          {"label", "policy"},
          {"text", "the policy on the box changed after your candidate was "
                   "started: rebase it onto what runs and read the diff "
                   "again"}}});
  } else if (sr.is_object() && sr["candidate"].value("stale", false)) {
    base["state"] = "bad";
    base["value"] = "stale";
    base["short"] = "stale";
    base["detail"] = json::array(
        {{{"state", "bad"},
          {"label", "system.yaml"},
          {"text", "the system configuration changed after your candidate "
                   "was started: discard its groups and make them again on "
                   "what runs"}}});
  } else {
    base["detail"].push_back(
        {{"state", "good"},
         {"label", base_word},
         {"text", "what runs now; no rebase needed"}});
  }
  auto strip = CheckStrip(chk, has_policy, has_system, services, base);

  // What an apply needs, and whether it can be made.
  const auto test_state = chk.test.value("state", std::string());
  const bool failing = test_state == "fail" || test_state == "error";
  std::string why;
  if (groups.empty()) {
    why = "there is nothing to apply: your candidates are what runs";
  } else if (!MayChange(who.role)) {
    why = "your role may look and may not change anything";
  } else if (live.is_object()) {
    why = std::format("#{} by {} is live and unconfirmed: it is confirmed "
                      "or reverted first",
                      live.value("n", 0),
                      mine ? std::string("you") : live.value("user", ""));
  } else if (has_policy && pr.is_object() && !pr.value("can_apply", false)) {
    why = pr.value("why_not", std::string());
  } else if (has_system && sr.is_object() && !sr.value("can_apply", false)) {
    why = sr.value("why_not", std::string());
  } else if (!doc.Ok()) {
    why = "the box's change rules cannot be read: " + doc.errors.front();
  }
  while (!why.empty() && why.back() == '.') why.pop_back();
  json apply = {
      {"can", why.empty()},
      {"why_not", why},
      {"waits", live.is_object()},
      {"waits_for", live.is_object() ? live.value("n", 0) : 0},
      {"failing", failing},
      {"windows", WindowOptions(rules)},
      {"default_minutes", rules.confirm_default},
      {"min", rules.confirm_min},
      {"max", rules.confirm_max},
      {"rules",
       {{"review", rules.review},
        {"comment", rules.comment},
        {"tests", sc::TestRuleName(rules.tests)},
        {"confirm",
         std::format("{} to {} min · {}", rules.confirm_min,
                     rules.confirm_max, rules.confirm_default)},
        {"source", doc.source}}},
      {"needs",
       {{"review", rules.review},
        {"comment", rules.comment},
        {"reason", failing && rules.tests == sc::TestRule::kOverrideReason},
        {"override",
         failing && (rules.tests == sc::TestRule::kOverrideReason ||
                     rules.tests == sc::TestRule::kOverride)}}}};
  json failing_tests = json::array();
  for (const auto& c : chk.test.value("cases", json::array())) {
    if (!c.value("pass", true)) failing_tests.push_back(c);
  }
  apply["failing_tests"] = failing_tests;
  const auto [added, removed] = Totals(groups);
  auto sections = ChangeSections(groups);
  return {{"groups", groups},
          {"sections", std::move(sections)},
          {"progress", progress},
          {"strip", std::move(strip)},
          {"unplaced", std::move(unplaced)},
          {"has_policy", has_policy},
          {"has_system", has_system},
          {"apply", std::move(apply)},
          {"base", base},
          {"live", live},
          {"live_mine", mine},
          {"counts",
           {{"groups", groups.size()}, {"added", added},
            {"removed", removed}}},
          {"policy_edits",
           pr.is_object() ? pr["candidate"].value("edits", json::array())
                          : json::array()},
          {"system_edits",
           sr.is_object() ? sr["candidate"].value("edits", json::array())
                          : json::array()}};
}

auto ChangesArea::SetViewed(const Who& who, const std::string& id,
                            const std::string& digest, bool on)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  auto g = Groups(who);
  const json* found = nullptr;
  for (const auto& x : g["groups"]) {
    if (x.value("id", "") == id) found = &x;
  }
  if (found == nullptr) {
    return std::unexpected(
        std::string("that group is not in your candidate any more"));
  }
  if (on && found->value("digest", "") != digest) {
    return std::unexpected(std::string(
        "that group changed since it was shown to you: look at it again"));
  }
  viewed_.Set(who.user, id, found->value("digest", std::string()), on);
  auto groups = g["groups"];
  return viewed_.Apply(who.user, &groups);
}

auto ChangesArea::Discard(const Who& who, const std::string& id)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  auto* pol = deps_.policy;
  auto* sys = deps_.system;
  if (id.empty()) {
    if (pol != nullptr && pol->Candidate(who.user).value("exists", false)) {
      if (auto r = pol->Discard(who); !r) {
        return r;
      }
    }
    if (sys != nullptr && sys->Candidate(who.user).value("exists", false)) {
      if (auto r = sys->Discard(who); !r) {
        return r;
      }
    }
    viewed_.Clear(who.user);
    return {};
  }
  const auto g = Groups(who);
  json group = nullptr;
  for (const auto& x : g["groups"]) {
    if (x.value("id", "") == id) group = x;
  }
  if (!group.is_object()) {
    return std::unexpected(
        std::string("that group is not in your candidate any more"));
  }
  const auto lang = group.value("lang", std::string());
  const auto title = group.value("title", std::string());
  if (lang == "fwl" && pol != nullptr) {
    if (pol->IsDirectory(who.user)) {
      std::string text;
      for (const auto& f : pol->LiveFiles()) {
        if (f.name == title) text = f.text;
      }
      return pol->SaveFile(who, title, text, "back to what runs: " + title);
    }
    return pol->Save(who, pol->Live(), "back to what runs: " + title);
  }
  if (lang == "pkt" && pol != nullptr) {
    const auto name = title.starts_with("tests/") ? title.substr(6) : title;
    return pol->SaveTest(who, name, pol->LiveTestText(name).value_or(""));
  }
  if (lang == "yaml" && sys != nullptr) {
    const auto live = sys->LiveText();
    const auto doc = RevertYamlGroup(live, sys->Text(who.user), id);
    if (doc == live) return sys->Discard(who);
    const auto edit = sys->Edit(
        who, {{"op", "replace"}, {"document", doc},
              {"what", "took back the change to " + title}});
    if (!edit) return std::unexpected(edit.error());
    return {};
  }
  return std::unexpected(std::string("that group cannot be taken back here"));
}

auto ChangesArea::Rebase(const Who& who) -> std::expected<void, std::string> {
  if (deps_.policy == nullptr) {
    return std::unexpected(std::string("there is no policy to rebase"));
  }
  return deps_.policy->Rebase(who);
}

auto ChangesArea::Apply(const Who& who, const ApplyAsk& ask)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  if (auto live = Live(); live.is_object()) {
    return std::unexpected(std::format(
        "#{} by {} is live and unconfirmed: it is confirmed or reverted "
        "first",
        live.value("n", 0), live.value("user", "")));
  }
  ++applying_;
  struct Done {
    std::atomic<int>* n;
    ~Done() { --*n; }
  } done{&applying_};
  const auto p = Pending(who);
  if (!p["apply"].value("can", false)) {
    return std::unexpected(p["apply"].value("why_not", std::string()));
  }
  const bool reviewed = p["progress"].value("all", false);
  const auto doc = deps_.policy->Rules();
  const int minutes =
      ask.minutes == 0 ? doc.rules.confirm_default : ask.minutes;
  const bool has_policy = p.value("has_policy", false);
  const bool has_system = p.value("has_system", false);
  // `review`, said here: every group of the change was ticked viewed at
  // the content it has now.
  if (doc.Ok() && doc.rules.review && !reviewed) {
    // The rule's own words, which say where it is set.
    sc::ChangeFacts facts;
    facts.confirmed = true;
    facts.minutes = minutes;
    facts.reviewed = false;
    facts.tests = "pass";
    facts.comment = "given";
    const auto no = sc::JudgeChange(doc, facts);
    return std::unexpected(std::format(
        "{} ({} of {} groups are ticked viewed)",
        no ? no->message : std::string("the change rule review refuses it"),
        p["progress"].value("viewed", 0), p["progress"].value("total", 0)));
  }
  json policy_change = nullptr;
  if (has_policy) {
    if (reviewed) deps_.policy->MarkReviewed(who);
    ApplyAsk a = ask;
    a.ack = reviewed;
    a.minutes = minutes;
    auto r = deps_.policy->Apply(
        who, a, deps_.baseline ? deps_.baseline() : json::object());
    if (!r) return std::unexpected(r.error());
    policy_change = std::move(*r);
  }
  json system_change = nullptr;
  if (has_system) {
    sc::ChangeFacts facts;
    facts.document = "system";
    facts.confirmed = true;
    facts.minutes = minutes;
    facts.reviewed = reviewed;
    facts.comment = ask.comment;
    auto undo = [&](const std::string& why) {
      if (policy_change.is_object()) {
        (void)deps_.policy->Revert(who);
        return std::unexpected(
            why + ". The policy part was put back at once: nothing of the "
                  "change runs");
      }
      return std::unexpected(why);
    };
    if (const auto no = sc::JudgeChange(doc, facts)) {
      return undo(no->message);
    }
    auto r = deps_.system->Apply(who, minutes, "", facts);
    if (!r) return undo(r.error());
    system_change = std::move(*r);
  }
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  std::lock_guard<std::mutex> lk(mu_);
  const auto [added, removed] = Totals(p["groups"]);
  json live = {
      {"n", NextNumber()},
      {"user", who.user},
      {"role", who.role},
      {"from", who.from},
      {"via", "console"},
      {"foreign", false},
      {"comment", ask.comment},
      {"reason", ask.override_tests ? ask.reason : std::string()},
      {"applied_s", now},
      {"window_s", minutes * 60},
      {"deadline_s", now + minutes * 60},
      {"policy_id", policy_change.is_object()
                        ? policy_change.value("id", std::string())
                        : std::string()},
      {"system", system_change.is_object()},
      {"system_id", system_change.is_object()
                        ? system_change.value("commit", std::string())
                        : std::string()},
      {"groups", p["groups"]},
      {"touched", Touched(p["groups"])},
      {"strip", p["strip"]},
      {"added", added},
      {"removed", removed},
  };
  StoreLive(live);
  viewed_.Clear(who.user);
  if (deps_.log) {
    deps_.log(std::format("ui change #{}: applied by '{}', {} groups, "
                          "reverts in {} min unless confirmed",
                          live.value("n", 0), who.user,
                          p["groups"].size(), minutes));
  }
  return live;
}

auto ChangesArea::Finish(json live, const std::string& outcome,
                         const std::string& by) -> void {
  live["outcome"] = outcome;
  live["ended_s"] = deps_.now_s ? deps_.now_s() : 0;
  live["ended_by"] = by;
  live.erase("left_s");
  Spill(fs::path(Dir()) / "log" / std::format("{}.json", live.value("n", 0)),
        live.dump());
  StoreLive(nullptr);
}

auto ChangesArea::Confirm(const Who& who) -> std::expected<json, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  auto live = Live();
  if (!live.is_object()) {
    return std::unexpected(std::string("no change is waiting"));
  }
  std::string errors;
  const auto p = deps_.policy != nullptr ? deps_.policy->Pending()
                                         : json(nullptr);
  if (p.is_object()) {
    if (auto r = deps_.policy->Confirm(who); !r) {
      errors = r.error();
    }
  }
  const auto s = deps_.system_pending ? deps_.system_pending()
                                      : json(nullptr);
  if (s.is_object()) {
    if (auto r = deps_.system->Confirm(who); !r) {
      errors += (errors.empty() ? "" : "; ") + r.error();
    }
  }
  if (!errors.empty()) return std::unexpected(errors);
  std::lock_guard<std::mutex> lk(mu_);
  Finish(live, "confirmed", who.user);
  live["outcome"] = "confirmed";
  return live;
}

auto ChangesArea::Revert(const Who& who) -> std::expected<json, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  auto live = Live();
  if (!live.is_object()) {
    return std::unexpected(std::string("no change is waiting"));
  }
  std::string errors;
  const auto s = deps_.system_pending ? deps_.system_pending()
                                      : json(nullptr);
  if (s.is_object()) {
    if (auto r = deps_.system->Revert(who); !r) {
      errors = r.error();
    }
  }
  const auto p = deps_.policy != nullptr ? deps_.policy->Pending()
                                         : json(nullptr);
  if (p.is_object()) {
    if (auto r = deps_.policy->Revert(who); !r) {
      errors += (errors.empty() ? "" : "; ") + r.error();
    }
  }
  if (!errors.empty()) return std::unexpected(errors);
  std::lock_guard<std::mutex> lk(mu_);
  Finish(live, "reverted", who.user);
  live["outcome"] = "reverted";
  return live;
}

auto ChangesArea::Extend(const Who& who, int minutes)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  auto live = Live();
  if (!live.is_object()) {
    return std::unexpected(std::string("no change is waiting"));
  }
  if (live.value("system", false)) {
    return std::unexpected(std::format(
        "#{} changes the system configuration, and f-confd has no verb "
        "that lengthens a window: confirm it, or let it revert",
        live.value("n", 0)));
  }
  auto r = deps_.policy->Extend(who, minutes);
  if (!r) return std::unexpected(r.error());
  std::lock_guard<std::mutex> lk(mu_);
  auto stored = LoadLive();
  if (stored.is_object()) {
    const auto now = deps_.now_s ? deps_.now_s() : 0;
    stored["window_s"] = r->value("window_s", minutes * 60);
    stored["deadline_s"] = now + stored["window_s"].get<int64_t>();
    StoreLive(stored);
  }
  return Live();
}

auto ChangesArea::Adopt(const json& policy, const json& system) -> json {
  json groups = json::array();
  json live = {{"n", NextNumber()},
               {"foreign", false},
               {"comment", ""},
               {"reason", ""},
               {"policy_id", ""},
               {"system", false},
               {"system_id", ""}};
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  auto via_of = [](const json& p) {
    if (!p.value("foreign", false)) return std::string("console");
    const auto from = p.value("from", std::string());
    return from.find("terminal") != std::string::npos ? std::string("terminal")
                                                      : std::string("CLI");
  };
  if (policy.is_object()) {
    live["user"] = policy.value("user", std::string("somebody"));
    live["from"] = policy.value("from", std::string());
    live["via"] = via_of(policy);
    live["foreign"] = policy.value("foreign", false);
    live["policy_id"] = policy.value("id", std::string());
    live["policy_foreign"] = policy.value("foreign", false);
    live["comment"] = policy.value("comment", std::string());
    live["applied_s"] = policy.value("applied_s", now);
    live["window_s"] = policy.value("window_s", 300);
    live["deadline_s"] = policy.value("deadline_s", now + 300);
    const auto id = policy.value("id", std::string());
    const auto change = !policy.value("foreign", false) && !id.empty()
                            ? deps_.policy->Change(id)
                            : json(nullptr);
    if (change.is_object()) {
      ChangesInput in;
      in.policy_source = deps_.policy->Source();
      in.policy_directory = change.value("after_form", "") == "directory";
      in.policy_files = change["diff"].value("files", json::array());
      if (in.policy_files.empty()) {
        in.policy_files = json::array(
            {{{"name", fs::path(in.policy_source).filename().string()},
              {"state", "changed"},
              {"diff", change["diff"]}}});
      }
      for (auto& g : ChangeGroups(in)) groups.push_back(std::move(g));
    } else {
      groups.push_back(Unknown("fw-cli", "policy", "Policy", "policy"));
    }
  }
  if (system.is_object()) {
    live["system"] = true;
    live["system_id"] = system.value("commit", std::string());
    if (!live.contains("user")) {
      live["user"] = system.value("user", std::string("somebody"));
      live["from"] = system.value("from", std::string());
      live["via"] = via_of(system);
      live["foreign"] = system.value("foreign", false);
      live["applied_s"] = system.value("applied_s", now);
      live["window_s"] = system.value("window_s", 300);
      live["deadline_s"] = system.value("deadline_s", now + 300);
    }
    if (system.contains("after") && system.contains("before")) {
      ChangesInput in;
      in.system_live = system.value("before", std::string());
      in.system_candidate = system.value("after", std::string());
      for (auto& g : ChangeGroups(in)) groups.push_back(std::move(g));
    } else {
      groups.push_back(Unknown("sys-cli", "network", "System configuration",
                               "network"));
    }
  }
  const auto [added, removed] = Totals(groups);
  live["groups"] = groups;
  live["touched"] = Touched(groups);
  live["added"] = added;
  live["removed"] = removed;
  return live;
}

auto ChangesArea::SettleLocked() -> void {
  if (applying_.load() > 0) return;
  auto rec = LoadLive();
  const auto p = deps_.policy != nullptr ? deps_.policy->Pending()
                                         : json(nullptr);
  const auto s = deps_.system_pending ? deps_.system_pending()
                                      : json(nullptr);
  if (rec.is_object()) {
    const auto pid = rec.value("policy_id", std::string());
    const bool p_live =
        p.is_object() &&
        ((!pid.empty() && p.value("id", std::string()) == pid) ||
         (pid.empty() && rec.value("policy_foreign", false)));
    const bool s_live = rec.value("system", false) && s.is_object();
    if (p_live || s_live) return;
    // It ended without the console: how, as the pipelines recorded it.
    std::string outcome = "confirmed";
    std::string by;
    if (!pid.empty() && deps_.policy != nullptr) {
      const auto c = deps_.policy->Change(pid);
      const auto st = c.is_object() ? c.value("state", std::string())
                                    : std::string();
      if (st == "reverted" || st == "expired") outcome = st;
      if (c.is_object()) by = c.value("ended_by", std::string());
    }
    if (rec.value("system", false) && deps_.system != nullptr) {
      const auto last = deps_.system->Last();
      const auto st = last.is_object() ? last.value("state", std::string())
                                       : std::string();
      if (st == "reverted" || st == "expired") outcome = st;
      if (by.empty() && last.is_object()) {
        by = last.value("ended_by", std::string());
      }
    }
    Finish(rec, outcome, by);
  }
  if (p.is_object() || s.is_object()) StoreLive(Adopt(p, s));
}

auto ChangesArea::Settle() -> void {
  std::lock_guard<std::mutex> lk(mu_);
  SettleLocked();
}

auto ChangesArea::Live() -> json {
  std::lock_guard<std::mutex> lk(mu_);
  SettleLocked();
  auto rec = LoadLive();
  if (!rec.is_object()) return nullptr;
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  int64_t left = rec.value("deadline_s", now) - now;
  if (!rec.value("policy_id", std::string()).empty() ||
      rec.value("policy_foreign", false)) {
    const auto fd = deps_.policy_left ? deps_.policy_left() : -1;
    if (fd >= 0) left = fd;
  }
  if (rec.value("system", false) && deps_.system_pending) {
    const auto s = deps_.system_pending();
    if (s.is_object()) {
      left = std::min<int64_t>(left, s.value("left_s", left));
    }
  }
  rec["left_s"] = std::max<int64_t>(0, left);
  rec["extend"] = !rec.value("system", false);
  return rec;
}

auto ChangesArea::History(size_t limit) -> json {
  const auto live = Live();
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<json> entries;
  std::error_code ec;
  for (const auto& e :
       fs::directory_iterator(fs::path(Dir()) / "log", ec)) {
    if (e.path().extension() != ".json") continue;
    auto j = json::parse(Slurp(e.path()), nullptr, false);
    if (j.is_object()) entries.push_back(std::move(j));
  }
  std::sort(entries.begin(), entries.end(), [](const json& a, const json& b) {
    return a.value("n", 0) > b.value("n", 0);
  });
  json out = json::array();
  auto brief = [](json j) {
    json titles = json::array();
    for (const auto& g : j.value("groups", json::array())) {
      titles.push_back(g.value("title", std::string()));
    }
    j.erase("groups");
    j.erase("strip");
    j["titles"] = titles;
    return j;
  };
  if (live.is_object()) {
    auto j = brief(live);
    j["outcome"] = "watching";
    out.push_back(std::move(j));
  }
  for (auto& e : entries) {
    if (out.size() >= limit) break;
    out.push_back(brief(std::move(e)));
  }
  return out;
}

auto ChangesArea::Entry(int n) -> json {
  const auto live = Live();
  if (live.is_object() && live.value("n", 0) == n) {
    auto j = live;
    j["outcome"] = "watching";
    return j;
  }
  std::lock_guard<std::mutex> lk(mu_);
  auto j = json::parse(
      Slurp(fs::path(Dir()) / "log" / std::format("{}.json", n)), nullptr,
      false);
  return j.is_object() ? j : json(nullptr);
}

auto ChangesArea::Base() -> json {
  std::vector<json> entries;
  std::error_code ec;
  for (const auto& e :
       fs::directory_iterator(fs::path(Dir()) / "log", ec)) {
    if (e.path().extension() != ".json") continue;
    auto j = json::parse(Slurp(e.path()), nullptr, false);
    if (j.is_object() && j.value("outcome", "") == "confirmed") {
      j.erase("groups");
      entries.push_back(std::move(j));
    }
  }
  json best = nullptr;
  for (auto& e : entries) {
    if (!best.is_object() || e.value("n", 0) > best.value("n", 0)) best = e;
  }
  return best;
}

auto ChangesArea::BarLine(const json& live, const std::string& user)
    -> std::string {
  const bool mine = live.value("user", "") == user &&
                    !live.value("foreign", false);
  std::string out =
      std::format("#{} by {}", live.value("n", 0),
                  mine ? std::string("you") : live.value("user", ""));
  const auto via = live.value("via", std::string());
  if (!mine && !via.empty() && via != "console") out += " · " + via;
  if (const auto c = live.value("comment", std::string()); !c.empty()) {
    out += " · " + c;
  }
  std::string touched;
  for (const auto& t : live.value("touched", json::array())) {
    touched += (touched.empty() ? "" : " · ") + t.get<std::string>();
  }
  if (!touched.empty()) out += " · " + touched;
  return out;
}

}  // namespace einheit::adapters::fw
