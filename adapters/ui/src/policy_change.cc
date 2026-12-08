/// @file policy_change.cc
/// @brief The change pipeline. See policy_change.h.

#include "adapters/fw/policy_change.h"
#include "adapters/fw/prefs.h"

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <format>
#include <map>
#include <fstream>
#include <sstream>
#include <utility>

#include "f/sha256.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace fs = std::filesystem;

constexpr uint8_t kOpReload = 4;
constexpr uint8_t kOpRules = 13;
constexpr uint8_t kOpReloadConfirmed = 17;
constexpr uint8_t kOpConfirm = 18;
constexpr uint8_t kOpRevert = 32;
constexpr uint8_t kOpExtend = 33;

/// Who is asking, as fd is told it.
auto WhoJson(const Who& who) -> std::string {
  return json{{"who", who.user}}.dump();
}

auto ReadFile(const fs::path& p) -> std::string {
  std::ifstream f(p, std::ios::binary);
  if (!f) return {};
  std::ostringstream out;
  out << f.rdbuf();
  return out.str();
}

// Atomically: a reader (fd's watcher, the compiler) sees the old file
// or the new one, never half of either.
auto WriteFile(const fs::path& p, const std::string& text) -> bool {
  std::error_code ec;
  fs::create_directories(p.parent_path(), ec);
  const auto tmp = p.string() + ".tmp-" + std::to_string(::getpid());
  {
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f << text;
    if (!f.good()) return false;
  }
  fs::rename(tmp, p, ec);
  if (ec) {
    fs::remove(tmp, ec);
    return false;
  }
  return true;
}

auto SplitLines(std::string_view text) -> std::vector<std::string> {
  std::vector<std::string> out;
  size_t at = 0;
  while (at < text.size()) {
    const auto nl = text.find('\n', at);
    if (nl == std::string_view::npos) {
      out.emplace_back(text.substr(at));
      break;
    }
    out.emplace_back(text.substr(at, nl - at));
    at = nl + 1;
  }
  return out;
}

// A user name as a directory name: what an account may be called is
// decided elsewhere, and this must be safe whatever that is.
auto SafeName(const std::string& s) -> std::string {
  std::string out;
  for (const unsigned char c : s) {
    if (std::isalnum(c) != 0 || c == '-' || c == '_' || c == '.') {
      out.push_back(static_cast<char>(c));
    } else {
      out += std::format("%{:02x}", c);
    }
  }
  if (out.empty() || out == "." || out == "..") return "%";
  return out;
}

// `<name>.pkt`, a plain file name and nothing else.
auto SafeTestName(const std::string& name) -> bool {
  if (name.size() < 5 || name.size() > 80 || !name.ends_with(".pkt")) {
    return false;
  }
  return std::all_of(name.begin(), name.end(), [](unsigned char c) {
    return std::isalnum(c) != 0 || c == '-' || c == '_' || c == '.';
  }) && name.front() != '.';
}

auto ListPkt(const fs::path& dir)
    -> std::vector<std::pair<std::string, std::string>> {
  return ListPolicyTests(dir.string());
}

auto Refuse(const Who& who) -> std::string {
  return std::format(
      "your role ({}) may look and may not change anything; an operator "
      "or an admin can",
      who.role.empty() ? "none" : who.role);
}

auto Trim(std::string_view s) -> std::string_view {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() &&
         (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
    s.remove_suffix(1);
  }
  return s;
}

}  // namespace

auto PolicyChanges::NotOwner() const -> std::string {
  return std::format(
      "another dashboard process is using the state directory {}",
      cfg_.state_dir);
}

PolicyChanges::~PolicyChanges() {
  if (lock_fd_ >= 0) ::close(lock_fd_);
}

PolicyChanges::PolicyChanges(ChangeConfig cfg, ChangeDeps deps)
    : cfg_(std::move(cfg)), deps_(std::move(deps)) {
  // One dashboard per state directory. Two of them would both notice
  // a window running out, both put the file back and both write the
  // record: the second to start looks and does not touch.
  std::error_code ec;
  fs::create_directories(cfg_.state_dir, ec);
  lock_fd_ = ::open((fs::path(cfg_.state_dir) / "owner.lock").c_str(),
                    O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  owner_ = lock_fd_ < 0 || ::flock(lock_fd_, LOCK_EX | LOCK_NB) == 0;
  if (!owner_) return;
  Adopt();
}

auto PolicyChanges::TryOwn() -> bool {
  if (owner_) return true;
  // The other process may have been the one this one replaces, on its
  // way out: ask again, and take up its unfinished change if so.
  if (lock_fd_ >= 0 && ::flock(lock_fd_, LOCK_EX | LOCK_NB) == 0) {
    owner_ = true;
    Adopt();
  }
  return owner_;
}

auto PolicyChanges::Adopt() -> void {
  // A change left unconfirmed by a dashboard that then restarted is
  // still fd's to revert and still this dashboard's to finish: take
  // the lock again under the same session.
  const auto pending = LoadPending();
  if (pending.is_object() && !pending.value("foreign", false) &&
      deps_.lock) {
    deps_.lock("ui:" + pending.value("user", ""), pending.value("id", ""),
               {});
  }
}

auto PolicyChanges::SetSource(const std::string& path) -> void {
  std::lock_guard<std::mutex> lk(mu_);
  if (!path.empty()) source_ = path;
}

auto PolicyChanges::Source() const -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  return source_;
}

auto PolicyChanges::Unwritable() const -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  if (!owner_) {
    return std::format(
        "another dashboard process is using the state directory {}; this "
        "one shows the policy and does not change it",
        cfg_.state_dir);
  }
  if (source_.empty()) {
    return "fd has not said which file the policy is, so there is "
           "nothing to change yet";
  }
  if (::access(source_.c_str(), W_OK) != 0 ||
      ::access(fs::path(source_).parent_path().c_str(), W_OK) != 0) {
    return std::format(
        "the dashboard runs as a user that may not write {}; the policy "
        "can be read here and is changed with einheit-f",
        source_);
  }
  std::error_code ec;
  fs::create_directories(cfg_.state_dir, ec);
  if (::access(cfg_.state_dir.c_str(), W_OK) != 0) {
    return std::format("the dashboard cannot write its state directory {}",
                       cfg_.state_dir);
  }
  return {};
}

auto PolicyChanges::UserDir(const std::string& user) const -> std::string {
  return (fs::path(cfg_.state_dir) / "candidates" / SafeName(user)).string();
}

auto PolicyChanges::LiveText() const -> std::string {
  return source_.empty() ? std::string() : ReadFile(source_);
}

auto PolicyChanges::Live() const -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  return LiveText();
}

auto PolicyChanges::LiveTests() const
    -> std::vector<std::pair<std::string, std::string>> {
  if (source_.empty()) return {};
  return ListPkt(fs::path(source_).parent_path() / "tests");
}

auto PolicyChanges::CandidateTests(const std::string& user) const
    -> std::vector<std::pair<std::string, std::string>> {
  if (!HasCandidate(user)) return LiveTests();
  return ListPkt(fs::path(UserDir(user)) / "tests");
}

auto PolicyChanges::HasCandidate(const std::string& user) const -> bool {
  std::error_code ec;
  return fs::exists(fs::path(UserDir(user)) / "policy.fw", ec);
}

auto PolicyChanges::EnsureCandidate(const std::string& user) -> bool {
  if (HasCandidate(user)) return true;
  const fs::path dir = UserDir(user);
  const auto live = LiveText();
  bool ok = WriteFile(dir / "base.fw", live) &&
            WriteFile(dir / "policy.fw", live) &&
            WriteFile(dir / "edits.json", "[]");
  for (const auto& [name, text] : LiveTests()) {
    ok = ok && WriteFile(dir / "tests" / name, text) &&
         WriteFile(dir / "base-tests" / name, text);
  }
  return ok;
}

auto PolicyChanges::Text(const std::string& user) const -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  if (HasCandidate(user)) {
    return ReadFile(fs::path(UserDir(user)) / "policy.fw");
  }
  return LiveText();
}

auto PolicyChanges::Candidate(const std::string& user) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  const auto live = LiveText();
  json tests = json::array();
  for (const auto& [name, text] : CandidateTests(user)) {
    tests.push_back({{"name", name}, {"text", text}});
  }
  if (!HasCandidate(user)) {
    return {{"exists", false}, {"dirty", false}, {"stale", false},
            {"text", live}, {"base_sha", Sha256Hex(live)},
            {"edits", json::array()}, {"tests", std::move(tests)}};
  }
  const fs::path dir = UserDir(user);
  const auto text = ReadFile(dir / "policy.fw");
  const auto base = ReadFile(dir / "base.fw");
  auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
  if (!edits.is_array()) edits = json::array();
  bool tests_dirty = false;
  {
    const auto mine = ListPkt(dir / "tests");
    tests_dirty = mine != ListPkt(dir / "base-tests");
  }
  return {{"exists", true},
          {"dirty", text != base || tests_dirty},
          {"policy_dirty", text != base},
          // Somebody changed the policy on the box since this copy
          // was taken: applying it would undo their change unseen.
          {"stale", base != live},
          {"text", text},
          {"base_sha", Sha256Hex(base)},
          {"edits", std::move(edits)},
          {"tests", std::move(tests)}};
}

auto PolicyChanges::Save(const Who& who, const std::string& text,
                         const std::string& what)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  std::lock_guard<std::mutex> lk(mu_);
  if (source_.empty()) {
    return std::unexpected("fd has not said which file the policy is");
  }
  if (text.size() > 4 * 1024 * 1024) {
    return std::unexpected("a policy of more than 4 MiB is not one");
  }
  if (!EnsureCandidate(who.user)) {
    return std::unexpected(std::format(
        "the candidate could not be written under {}", cfg_.state_dir));
  }
  const fs::path dir = UserDir(who.user);
  if (!WriteFile(dir / "policy.fw", text)) {
    return std::unexpected("the candidate could not be written");
  }
  if (!what.empty()) {
    auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
    if (!edits.is_array()) edits = json::array();
    edits.push_back(what);
    while (edits.size() > 200) edits.erase(edits.begin());
    WriteFile(dir / "edits.json", edits.dump());
  }
  return {};
}

auto PolicyChanges::SaveTest(const Who& who, const std::string& name,
                             const std::string& text)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  if (!SafeTestName(name)) {
    return std::unexpected(
        "a test is a file named <letters, digits, - or _>.pkt");
  }
  std::lock_guard<std::mutex> lk(mu_);
  if (!EnsureCandidate(who.user)) {
    return std::unexpected("the candidate could not be written");
  }
  const auto path = fs::path(UserDir(who.user)) / "tests" / name;
  std::error_code ec;
  if (text.empty()) {
    fs::remove(path, ec);
    return {};
  }
  if (!WriteFile(path, text)) {
    return std::unexpected("the test could not be written");
  }
  return {};
}

auto PolicyChanges::Discard(const Who& who)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  std::lock_guard<std::mutex> lk(mu_);
  std::error_code ec;
  fs::remove_all(UserDir(who.user), ec);
  return {};
}

auto PolicyChanges::Rebase(const Who& who)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  std::lock_guard<std::mutex> lk(mu_);
  if (!HasCandidate(who.user)) {
    return std::unexpected("there is no candidate to rebase");
  }
  const fs::path dir = UserDir(who.user);
  std::error_code ec;
  fs::remove_all(dir / "base-tests", ec);
  bool ok = WriteFile(dir / "base.fw", LiveText());
  for (const auto& [name, text] : LiveTests()) {
    ok = ok && WriteFile(dir / "base-tests" / name, text);
  }
  if (!ok) return std::unexpected("the candidate could not be written");
  return {};
}

auto PolicyChanges::DiffJson(const std::string& a, const std::string& b) const
    -> json {
  return DiffSummary(a, b);
}

auto PolicyChanges::Diff(const std::string& user) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  const auto live = LiveText();
  const auto text = HasCandidate(user)
                        ? ReadFile(fs::path(UserDir(user)) / "policy.fw")
                        : live;
  return DiffJson(live, text);
}

auto PolicyChanges::Tools() const -> PolicyTools {
  // On a copy, under the policy's own file name: the compiler's
  // messages name the file, and the live one is never what it reads.
  return {.run = deps_.run,
          .fwl = cfg_.fwl,
          .scratch_dir = (fs::path(cfg_.state_dir) / "scratch").string(),
          .file_name = source_.empty()
                           ? std::string("policy.fw")
                           : fs::path(source_).filename().string()};
}

auto PolicyChanges::RunCheck(const std::string& text) const -> json {
  return CheckPolicyText(Tools(), text);
}

auto PolicyChanges::CheckText(const std::string& text) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  if (text.size() > 4 * 1024 * 1024) {
    return {{"ok", false}, {"ran", false}, {"raw", ""},
            {"diagnostics",
             json::array({{{"line", 0}, {"col", 0}, {"severity", "error"},
                           {"message", "a policy of more than 4 MiB is "
                                       "not one"},
                           {"suggestions", json::array()}}})}};
  }
  return RunCheck(text);
}

auto PolicyChanges::Check(const std::string& user) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  return RunCheck(HasCandidate(user)
                      ? ReadFile(fs::path(UserDir(user)) / "policy.fw")
                      : LiveText());
}

auto PolicyChanges::RunTest(
    const std::string& text,
    const std::vector<std::pair<std::string, std::string>>& tests) const
    -> json {
  return TestPolicyText(Tools(), text, tests);
}

auto PolicyChanges::Test(const std::string& user) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  return RunTest(HasCandidate(user)
                     ? ReadFile(fs::path(UserDir(user)) / "policy.fw")
                     : LiveText(),
                 CandidateTests(user));
}

auto PolicyChanges::LoadPending() const -> json {
  auto j = json::parse(ReadFile(fs::path(cfg_.state_dir) / "pending.json"),
                       nullptr, false);
  return j.is_object() ? j : json(nullptr);
}

auto PolicyChanges::StorePending(const json& pending) -> void {
  const auto path = fs::path(cfg_.state_dir) / "pending.json";
  if (pending.is_null()) {
    std::error_code ec;
    fs::remove(path, ec);
  } else {
    WriteFile(path, pending.dump());
  }
}

auto PolicyChanges::Pending() const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  auto p = LoadPending();
  if (p.is_object()) {
    // The texts are for the change page, not for every poll.
    p.erase("before");
    p.erase("after");
    p.erase("before_tests");
  }
  return p;
}

auto PolicyChanges::Review(const Who& who) const -> json {
  json cand = Candidate(who.user);
  json out = {{"candidate", cand},
              {"diff", Diff(who.user)},
              {"pending", Pending()},
              {"may_change", MayChange(who.role)},
              {"unwritable", Unwritable()}};
  namespace sc = ::f::sysconfig;
  const auto doc = Rules();
  const auto& rules = doc.rules;
  // The change rule `tests: off`: they are not run for an apply.
  const bool run_tests = !doc.Ok() || rules.tests != sc::TestRule::kOff;
  out["check"] = Check(who.user);
  out["test"] = out["check"].value("ok", false) && run_tests
                    ? Test(who.user)
                    : json{{"state", "skipped"}, {"passed", 0}, {"total", 0},
                           {"cases", json::array()}, {"raw", ""}};
  out["tests_off"] = !run_tests;
  out["rules"] = sc::ChangeRulesJson(doc)["rules"];
  out["windows"] = WindowOptions(rules);
  const auto test_state = out["test"].value("state", std::string());
  const bool failing = test_state == "fail" || test_state == "error";
  // Failing tests may be overridden here only with a reason: under
  // plain `override` the console applies no failing policy, as it
  // never did.
  const bool overridable =
      failing && doc.Ok() && rules.tests == sc::TestRule::kOverrideReason;
  out["needs"] = {{"ack", doc.Ok() && rules.review},
                  {"comment", doc.Ok() && rules.comment},
                  {"reason", overridable}};
  std::string why;
  if (!MayChange(who.role)) {
    why = Refuse(who);
  } else if (!out["unwritable"].get<std::string>().empty()) {
    why = out["unwritable"].get<std::string>();
  } else if (out["pending"].is_object()) {
    why = "another change is live and unconfirmed: confirm it or revert "
          "it first";
  } else if (!cand.value("exists", false) || !cand.value("dirty", false)) {
    why = "there is nothing to apply: the candidate is the policy that "
          "is loaded";
  } else if (cand.value("stale", false)) {
    why = "the policy on the box changed since this candidate was "
          "started; rebase it and look at the diff again";
  } else {
    // The one rule, shared with `einheit-f commit`.
    why = ApplyRefusal(out["check"], out["test"], overridable);
    if (why.empty() || (failing && rules.tests == sc::TestRule::kMustPass)) {
      // What the box's change rules refuse whatever is said with the
      // apply: a rules file in error, tests that must pass. What they
      // only want said (`needs`) is taken as said here.
      sc::ChangeFacts facts;
      facts.confirmed = true;
      facts.minutes = rules.confirm_default;
      facts.reviewed = true;
      facts.tests = run_tests ? test_state : std::string("skipped");
      facts.override_tests = overridable;
      facts.reason = "given";
      facts.comment = "given";
      if (const auto no = sc::JudgeChange(doc, facts)) why = no->message;
    }
  }
  // The sentence is put in "Not applicable: <why>."
  while (!why.empty() && why.back() == '.') why.pop_back();
  out["can_apply"] = why.empty();
  out["why_not"] = why;
  return out;
}

auto PolicyChanges::Append(const json& entry) -> void {
  std::error_code ec;
  fs::create_directories(cfg_.state_dir, ec);
  std::ofstream f(fs::path(cfg_.state_dir) / "changes.jsonl",
                  std::ios::app);
  f << entry.dump() << "\n";
}

auto PolicyChanges::Note(const Who& who, const std::string& action,
                         const std::string& summary, const std::string& id)
    -> void {
  Append({{"when_s", deps_.now_s ? deps_.now_s() : 0},
          {"who", who.user},
          {"role", who.role},
          {"from", who.from},
          {"action", action},
          {"summary", summary},
          {"id", id}});
  if (deps_.log) {
    deps_.log(std::format("ui change: {} by '{}' ({}) from {}{}{}", action,
                          who.user, who.role,
                          who.from.empty() ? "?" : who.from,
                          id.empty() ? "" : " [" + id + "]",
                          summary.empty() ? "" : ": " + summary));
  }
}

auto PolicyChanges::Record(const Who& who, const std::string& action,
                           const std::string& summary) -> void {
  std::lock_guard<std::mutex> lk(mu_);
  Note(who, action, summary, "");
}

auto PolicyChanges::SaveChange(const json& change) -> void {
  WriteFile(fs::path(cfg_.state_dir) / "changes" /
                (SafeName(change.value("id", "x")) + ".json"),
            change.dump());
}

auto PolicyChanges::Change(const std::string& id) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  auto j = json::parse(ReadFile(fs::path(cfg_.state_dir) / "changes" /
                                (SafeName(id) + ".json")),
                       nullptr, false);
  if (!j.is_object()) return nullptr;
  j["diff"] = DiffJson(j.value("before", ""), j.value("after", ""));
  return j;
}

auto PolicyChanges::Log(size_t n) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  json out = json::array();
  const auto lines =
      SplitLines(ReadFile(fs::path(cfg_.state_dir) / "changes.jsonl"));
  for (auto it = lines.rbegin(); it != lines.rend() && out.size() < n;
       ++it) {
    auto j = json::parse(*it, nullptr, false);
    if (j.is_object()) out.push_back(std::move(j));
  }
  return out;
}

auto PolicyChanges::RestoreLive(const json& pending) -> bool {
  bool ok = WriteFile(source_, pending.value("before", ""));
  // The tests as they were: remove what the change added, put back
  // what it changed.
  const auto dir = fs::path(source_).parent_path() / "tests";
  const auto& before = pending.value("before_tests", json::object());
  std::error_code ec;
  for (const auto& [name, _] : ListPkt(dir)) {
    if (!before.contains(name)) fs::remove(dir / name, ec);
  }
  for (const auto& [name, text] : before.items()) {
    ok = WriteFile(dir / name, text.get<std::string>()) && ok;
  }
  return ok;
}

auto PolicyChanges::Finish(json pending, const std::string& state,
                           const Who& who, const std::string& note)
    -> json {
  pending["state"] = state;
  pending["ended_s"] = deps_.now_s ? deps_.now_s() : 0;
  pending["ended_by"] = who.user;
  pending["note"] = note;
  SaveChange(pending);
  StorePending(nullptr);
  if (deps_.unlock) deps_.unlock(pending.value("id", ""));
  Note(who, state, pending.value("summary", "") +
                       (note.empty() ? "" : " (" + note + ")"),
       pending.value("id", ""));
  pending.erase("before");
  pending.erase("after");
  pending.erase("before_tests");
  return pending;
}

auto PolicyChanges::Rules() const -> ::f::sysconfig::ChangeRulesDoc {
  return ::f::sysconfig::LoadChangeRules(cfg_.change_rules);
}

auto PolicyChanges::CandidateDigest(const std::string& user) const
    -> std::string {
  const auto cand = Candidate(user);
  return Sha256Hex(cand.value("text", std::string()) + '\0' +
                   cand.value("tests", json::array()).dump());
}

auto PolicyChanges::MarkReviewed(const Who& who) -> void {
  const auto digest = CandidateDigest(who.user);
  std::lock_guard<std::mutex> lk(mu_);
  reviewed_[who.user] = digest;
}

auto PolicyChanges::WasReviewed(const std::string& user) const -> bool {
  const auto digest = CandidateDigest(user);
  std::lock_guard<std::mutex> lk(mu_);
  const auto it = reviewed_.find(user);
  return it != reviewed_.end() && it->second == digest;
}

auto PolicyChanges::Apply(const Who& who, int minutes, const json& baseline)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  // A window that was named: 0 is not the default here.
  if (minutes < 1 || minutes > 1440) {
    return std::unexpected("the confirm window is 1 to 1440 minutes");
  }
  ApplyAsk ask;
  ask.minutes = minutes;
  return Apply(who, ask, baseline);
}

auto PolicyChanges::Apply(const Who& who, const ApplyAsk& asked,
                          const json& baseline)
    -> std::expected<json, std::string> {
  namespace sc = ::f::sysconfig;
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  const auto doc = Rules();
  const int minutes =
      asked.minutes == 0 ? doc.rules.confirm_default : asked.minutes;
  if (minutes < 1 || minutes > 1440) {
    return std::unexpected("the confirm window is 1 to 1440 minutes");
  }
  // Decided with everything that is shown on the review page, by the
  // same code, so the button and the refusal cannot disagree.
  const auto review = Review(who);
  if (!review.value("can_apply", false)) {
    return std::unexpected(review.value("why_not", "not applicable"));
  }
  // What the box's change rules ask of this apply. The diff counts as
  // read when this user was served the review page of the candidate
  // as it is now AND ticked the box under it: the first is this
  // server's own knowledge, so a request that only claims the tick
  // does not pass.
  sc::ChangeFacts facts;
  facts.confirmed = true;
  facts.minutes = minutes;
  facts.reviewed = asked.ack && WasReviewed(who.user);
  facts.tests = review.value("tests_off", false)
                    ? std::string("skipped")
                    : review["test"].value("state", std::string());
  facts.override_tests =
      asked.override_tests && review["needs"].value("reason", false);
  facts.reason = asked.reason;
  facts.comment = asked.comment;
  if (const auto no = sc::JudgeChange(doc, facts)) {
    return std::unexpected(no->message);
  }
  std::lock_guard<std::mutex> lk(mu_);
  const fs::path dir = UserDir(who.user);
  const auto before = LiveText();
  const auto after = ReadFile(dir / "policy.fw");
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  const auto id = std::format("{:x}-{}", now,
                              Sha256Hex(after + who.user).substr(0, 6));

  json before_tests = json::object();
  std::vector<std::pair<std::string, std::string>> snapshot = {
      {source_, before}};
  for (const auto& [name, text] : LiveTests()) {
    before_tests[name] = text;
    snapshot.emplace_back(
        (fs::path(source_).parent_path() / "tests" / name).string(), text);
  }
  if (deps_.lock) {
    if (auto why = deps_.lock("ui:" + who.user, id, snapshot);
        !why.empty()) {
      return std::unexpected(why);
    }
  }
  auto give_up = [&](const std::string& why) {
    json was = {{"before", before}, {"before_tests", before_tests}};
    RestoreLive(was);
    if (deps_.unlock) deps_.unlock(id);
    return std::unexpected(why);
  };

  // The candidate becomes the file fd compiles, tests beside it.
  const auto tests_dir = fs::path(source_).parent_path() / "tests";
  const auto mine = ListPkt(dir / "tests");
  bool wrote = true;
  std::error_code ec;
  for (const auto& [name, _] : ListPkt(tests_dir)) {
    const bool kept = std::any_of(mine.begin(), mine.end(),
                                  [&](const auto& t) {
                                    return t.first == name;
                                  });
    if (!kept) fs::remove(tests_dir / name, ec);
  }
  for (const auto& [name, text] : mine) {
    wrote = WriteFile(tests_dir / name, text) && wrote;
  }
  wrote = WriteFile(source_, after) && wrote;
  if (!wrote) {
    return give_up(std::format("{} could not be written; nothing was "
                               "applied",
                               source_));
  }

  auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
  if (!edits.is_array()) edits = json::array();
  const auto diff = DiffJson(before, after);
  std::string summary = edits.empty()
                            ? std::format("{} line(s) added, {} removed",
                                          diff.value("added", 0),
                                          diff.value("removed", 0))
                            : edits.back().get<std::string>();
  if (edits.size() > 1) {
    summary += std::format(" (+{} more)", edits.size() - 1);
  }

  // fd is told whose change this is and what the files held before
  // it, so `einheit-f show status` names it, and so the files go back
  // with the bundle whoever reverts it: this console, the CLI or the
  // deadline.
  json was = json::object();
  was[source_] = before;
  for (const auto& [name, text] : before_tests.items()) {
    was[(tests_dir / name).string()] = text;
  }
  for (const auto& [name, _] : mine) {
    if (!before_tests.contains(name)) {
      was[(tests_dir / name).string()] = nullptr;
    }
  }
  // fd holds the same rules against what it is told here.
  json ask = {{"minutes", minutes},
              {"who", who.user},
              {"from", who.from.empty() ? std::string("console")
                                        : "console " + who.from},
              {"summary", summary},
              {"id", id},
              {"before", std::move(was)},
              {"evidence", sc::FactsJson(facts)}};
  if (!facts.comment.empty()) ask["comment"] = facts.comment;
  const auto reply = deps_.fd(kOpReloadConfirmed, ask.dump());
  if (!reply.ok) {
    return give_up(std::format(
        "fd did not load it, and the previous policy is still running: {}",
        reply.error));
  }
  const auto version = reply.body.value("version", std::string());
  const auto revert_to = reply.body.value("revert_to", std::string());
  if (revert_to.empty() || revert_to == version) {
    // fd's file watcher loaded the candidate by itself in the instant
    // between the write and the request, so the way back fd recorded
    // is the candidate. That is no safety net: take it down now.
    deps_.fd(kOpConfirm, WhoJson(who));
    json back = {{"before", before}, {"before_tests", before_tests}};
    RestoreLive(back);
    // A way out, said as one: fd does not hold it to the change rules
    // (`confirm-required` would otherwise refuse the reload that puts
    // the previous policy back).
    deps_.fd(kOpReload,
             json{{"restore", true}, {"who", who.user}}.dump());
    if (deps_.unlock) deps_.unlock(id);
    return std::unexpected(
        "fd had already loaded the change by itself (its file watcher) "
        "before the confirm window could be opened, so there was "
        "nothing to revert to. The previous policy was put back; apply "
        "again.");
  }

  json pending = {
      {"id", id},
      {"state", "unconfirmed"},
      {"user", who.user},
      {"from", who.from},
      {"applied_s", now},
      {"window_s", reply.body.value("window_s", minutes * 60)},
      {"deadline_s", now + reply.body.value("window_s", minutes * 60)},
      {"version", version},
      {"revert_to", revert_to},
      {"summary", summary},
      {"comment", facts.comment},
      {"override_reason",
       facts.override_tests ? facts.reason : std::string()},
      {"edits", edits},
      {"before", before},
      {"after", after},
      {"before_tests", before_tests},
      {"before_sha", Sha256Hex(before)},
      {"after_sha", Sha256Hex(after)},
      {"added", diff.value("added", 0)},
      {"removed", diff.value("removed", 0)},
      {"check", review["check"]},
      {"test", review["test"]},
      {"baseline", baseline},
      {"events", json::array({{{"when_s", now},
                               {"who", who.user},
                               {"what", std::format(
                                            "applied, to be confirmed "
                                            "within {} min",
                                            minutes)}}})},
  };
  StorePending(pending);
  SaveChange(pending);
  Note(who, "applied",
       summary +
           (facts.comment.empty() ? std::string()
                                  : " (" + facts.comment + ")") +
           (facts.override_tests
                ? " [tests overridden: " + facts.reason + "]"
                : std::string()),
       id);
  reviewed_.erase(who.user);
  pending.erase("before");
  pending.erase("after");
  pending.erase("before_tests");
  return pending;
}

auto PolicyChanges::Confirm(const Who& who)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  std::lock_guard<std::mutex> lk(mu_);
  auto pending = LoadPending();
  if (!pending.is_object()) {
    return std::unexpected("no change is waiting to be confirmed");
  }
  const auto reply = deps_.fd(kOpConfirm, WhoJson(who));
  if (!reply.ok) {
    return std::unexpected(std::format(
        "fd did not confirm it, so its timer is still running: {}",
        reply.error));
  }
  // It is the policy now: the candidate it came from has nothing left
  // to say. (A change made outside the console came from none here.)
  std::error_code ec;
  if (!pending.value("foreign", false)) {
    fs::remove_all(UserDir(pending.value("user", "")), ec);
  }
  return Finish(std::move(pending), "confirmed", who, "");
}

auto PolicyChanges::Revert(const Who& who)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  std::lock_guard<std::mutex> lk(mu_);
  auto pending = LoadPending();
  if (!pending.is_object()) {
    return std::unexpected("no change is waiting to be reverted");
  }
  // fd puts the previous bundle in the packet path and the previous
  // text in the files (`Cmd::kRevertProg`). It used to have no such
  // command, and this was three requests that had to be got right.
  const auto reply = deps_.fd(kOpRevert, WhoJson(who));
  if (!reply.ok) {
    return std::unexpected(std::format(
        "THE CHANGE IS STILL RUNNING, and its timer with it. fd did not "
        "revert it: {}. `einheit-f rollback now` asks again; `einheit-f "
        "show status` says what is loaded.",
        reply.error));
  }
  // A change fd holds no text for (applied by an older client) has
  // its file put back from this side's record.
  const bool fd_restored =
      !reply.body.value("source_restored", json::array()).empty();
  const bool fd_failed =
      !reply.body.value("source_errors", json::array()).empty();
  bool restored = fd_restored && !fd_failed;
  if (!restored && pending.contains("before")) {
    restored = RestoreLive(pending);
  }
  const bool nothing_to_restore =
      !fd_restored && !fd_failed && !pending.contains("before");
  return Finish(std::move(pending), "reverted", who,
                restored || nothing_to_restore
                    ? ""
                    : "the policy file could not be restored");
}

auto PolicyChanges::Extend(const Who& who, int minutes)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  if (minutes < 1 || minutes > 1440) {
    return std::unexpected("the confirm window is 1 to 1440 minutes");
  }
  std::lock_guard<std::mutex> lk(mu_);
  auto pending = LoadPending();
  if (!pending.is_object()) {
    return std::unexpected("no change is waiting");
  }
  // fd moves its deadline and nothing else (`Cmd::kExtendConfirm`):
  // the same policy, the same way back, more time, and no compile.
  const auto reply = deps_.fd(
      kOpExtend, json{{"minutes", minutes}, {"who", who.user}}.dump());
  if (!reply.ok) {
    return std::unexpected(std::format(
        "fd did not extend the window; the old deadline stands: {}",
        reply.error));
  }
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  pending["window_s"] = reply.body.value("window_s", minutes * 60);
  pending["deadline_s"] = now + pending["window_s"].get<int64_t>();
  if (!pending.contains("events")) pending["events"] = json::array();
  pending["events"].push_back(
      {{"when_s", now},
       {"who", who.user},
       {"what", std::format("window extended to {} min", minutes)}});
  StorePending(pending);
  SaveChange(pending);
  Note(who, "extended", std::format("{} min", minutes),
       pending.value("id", ""));
  pending.erase("before");
  pending.erase("after");
  pending.erase("before_tests");
  return pending;
}

auto PolicyChanges::Tick(const json& status, int64_t asked_s) -> void {
  std::lock_guard<std::mutex> lk(mu_);
  if (!TryOwn()) return;
  if (source_.empty() && status.is_object()) {
    source_ = status.value("autoreload_source", std::string());
  }
  auto pending = LoadPending();
  if (!status.is_object() || !status.value("connected", false)) return;
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  if (status.value("policy_unconfirmed", false)) {
    if (pending.is_object()) return;
    // A window this console did not open: `einheit-f commit confirmed`
    // on the box. It is the one pending change of this box all the
    // same, so it is taken up here, with its author, and can be
    // confirmed, reverted or extended from the page like any other.
    const auto left = status.value("policy_revert_in_s", int64_t{0});
    const auto window = status.value("policy_window_s", left);
    auto id = status.value("policy_pending_id", std::string());
    if (id.empty()) {
      id = std::format("fd-{}", status.value("policy_pending",
                                             std::string("pending")));
    }
    const auto by = status.value("policy_pending_by", std::string());
    const auto summary = status.value("policy_pending_summary",
                                      std::string());
    json adopted = {
        {"id", id},
        {"state", "unconfirmed"},
        {"foreign", true},
        {"user", by.empty() ? std::string("einheit-f") : by},
        {"from", status.value("policy_pending_from", std::string("cli"))},
        {"applied_s", status.value("policy_applied_s", now - (window - left))},
        {"window_s", window},
        {"deadline_s", now + left},
        {"version", status.value("policy_pending", std::string())},
        {"revert_to", status.value("policy_revert_to", std::string())},
        {"summary", summary.empty()
                        ? std::string("a change applied outside the console")
                        : summary},
        {"edits", json::array()},
        {"after", LiveText()},
        {"after_sha", Sha256Hex(LiveText())},
        {"added", 0},
        {"removed", 0},
        {"baseline", nullptr},
        {"events",
         json::array({{{"when_s", now},
                       {"who", by.empty() ? std::string("einheit-f") : by},
                       {"what", "applied outside the console, to be "
                                "confirmed"}}})},
    };
    StorePending(adopted);
    SaveChange(adopted);
    Note(Who{adopted.value("user", ""), "", adopted.value("from", "")},
         "applied", adopted.value("summary", ""), id);
    return;
  }
  if (!pending.is_object()) return;
  // A status read a moment before the apply says "nothing pending"
  // and is about the box as it was. Only a status asked for after it
  // counts: by when it was asked, not by when it is looked at, for fd
  // may have been busy with the apply itself in between.
  const auto asked = asked_s > 0 ? asked_s : now;
  if (asked - pending.value("applied_s", int64_t{0}) < 3) return;
  // fd is no longer waiting, and says how its last window ended and
  // who ended it. That is the record when it is about this change.
  const auto last = status.value("policy_last_change", json::object());
  const auto last_state = last.value("state", std::string());
  if (!last_state.empty() &&
      last.value("id", std::string()) == pending.value("id", "")) {
    const auto by = last.value("ended_by", std::string());
    if (last_state == "confirmed") {
      std::error_code ec;
      if (!pending.value("foreign", false)) {
        fs::remove_all(UserDir(pending.value("user", "")), ec);
      }
      Finish(std::move(pending), "confirmed",
             Who{by.empty() ? std::string("einheit-f") : by, "", ""},
             "confirmed outside the dashboard");
      return;
    }
    // fd reverted, and put the files back with the bundle.
    const auto note = last.value("note", std::string());
    const bool by_deadline = last_state == "expired";
    Finish(std::move(pending), by_deadline ? "expired" : "reverted",
           Who{by_deadline || by.empty() ? std::string("fd") : by, "", ""},
           by_deadline
               ? (note.empty()
                      ? std::string("not confirmed in time; the previous "
                                    "policy is back")
                      : "not confirmed in time; fd reverted, but: " + note)
               : (note.empty()
                      ? std::string("reverted outside the dashboard")
                      : "reverted outside the dashboard, but: " + note));
    return;
  }
  // An fd that does not say (it restarted, or is older). Which way did
  // it end? What is loaded now says: fd's rule table carries the
  // digest of the text it compiled.
  const auto rules = deps_.fd(kOpRules, "");
  if (!rules.ok || !rules.body.is_object()) return;
  const auto loaded = rules.body.value("source", json::object())
                          .value("sha256", std::string());
  if (loaded == pending.value("after_sha", "")) {
    std::error_code ec;
    if (!pending.value("foreign", false)) {
      fs::remove_all(UserDir(pending.value("user", "")), ec);
    }
    Finish(std::move(pending), "confirmed", Who{"einheit-f", "", ""},
           "confirmed outside the dashboard");
    return;
  }
  // Not confirmed in time: fd went back to the previous bundle, and
  // the file goes back to the previous text with it. The candidate
  // stays, so its author can see what it was and try again.
  const bool restored =
      !pending.contains("before") || RestoreLive(pending);
  Finish(std::move(pending), "expired", Who{"fd", "", ""},
         restored ? "not confirmed in time; the previous policy is back"
                  : "not confirmed in time; fd reverted, but the policy "
                    "file could not be restored");
}

}  // namespace einheit::adapters::fw
