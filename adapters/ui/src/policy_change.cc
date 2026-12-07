/// @file policy_change.cc
/// @brief The change pipeline. See policy_change.h.

#include "adapters/fw/policy_change.h"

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
constexpr uint8_t kOpLoadBundle = 28;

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
  std::vector<std::pair<std::string, std::string>> out;
  std::error_code ec;
  if (!fs::is_directory(dir, ec)) return out;
  for (const auto& e : fs::directory_iterator(dir, ec)) {
    if (!e.is_regular_file() || e.path().extension() != ".pkt") continue;
    out.emplace_back(e.path().filename().string(), ReadFile(e.path()));
  }
  std::sort(out.begin(), out.end());
  return out;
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

auto MayChange(std::string_view role) -> bool {
  return role == "operator" || role == "admin";
}

auto Sha256Hex(std::string_view text) -> std::string {
  return ::f::Sha256Hex(text);
}

auto DiffLines(std::string_view a_text, std::string_view b_text, int context)
    -> std::vector<DiffRow> {
  const auto a = SplitLines(a_text);
  const auto b = SplitLines(b_text);
  // Longest common subsequence, after peeling what is the same at
  // both ends: a policy edit changes a few lines of a few hundred.
  size_t head = 0;
  while (head < a.size() && head < b.size() && a[head] == b[head]) ++head;
  size_t tail = 0;
  while (tail < a.size() - head && tail < b.size() - head &&
         a[a.size() - 1 - tail] == b[b.size() - 1 - tail]) {
    ++tail;
  }
  const size_t n = a.size() - head - tail;
  const size_t m = b.size() - head - tail;
  std::vector<std::vector<uint32_t>> lcs(n + 1,
                                         std::vector<uint32_t>(m + 1, 0));
  for (size_t i = n; i-- > 0;) {
    for (size_t j = m; j-- > 0;) {
      lcs[i][j] = a[head + i] == b[head + j]
                      ? lcs[i + 1][j + 1] + 1
                      : std::max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }
  std::vector<DiffRow> all;
  for (size_t i = 0; i < head; ++i) {
    all.push_back({"ctx", static_cast<int>(i) + 1, static_cast<int>(i) + 1,
                   a[i]});
  }
  size_t i = 0, j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[head + i] == b[head + j]) {
      all.push_back({"ctx", static_cast<int>(head + i) + 1,
                     static_cast<int>(head + j) + 1, a[head + i]});
      ++i;
      ++j;
    } else if (i < n && (j == m || lcs[i + 1][j] >= lcs[i][j + 1])) {
      all.push_back({"del", static_cast<int>(head + i) + 1, 0, a[head + i]});
      ++i;
    } else {
      all.push_back({"add", 0, static_cast<int>(head + j) + 1, b[head + j]});
      ++j;
    }
  }
  for (size_t k = 0; k < tail; ++k) {
    all.push_back({"ctx", static_cast<int>(head + n + k) + 1,
                   static_cast<int>(head + m + k) + 1, a[head + n + k]});
  }
  if (context < 0) return all;
  // Keep `context` unchanged lines around each change.
  std::vector<bool> keep(all.size(), false);
  for (size_t k = 0; k < all.size(); ++k) {
    if (all[k].kind == "ctx") continue;
    const size_t from = k > static_cast<size_t>(context)
                            ? k - static_cast<size_t>(context)
                            : 0;
    const size_t to =
        std::min(all.size(), k + static_cast<size_t>(context) + 1);
    for (size_t x = from; x < to; ++x) keep[x] = true;
  }
  std::vector<DiffRow> out;
  bool gap = false;
  for (size_t k = 0; k < all.size(); ++k) {
    if (keep[k]) {
      out.push_back(all[k]);
      gap = false;
    } else if (!gap && !out.empty()) {
      out.push_back({"gap", 0, 0, ""});
      gap = true;
    }
  }
  while (!out.empty() && out.back().kind == "gap") out.pop_back();
  return out;
}

auto MarkMoves(json* rows) -> void {
  if (rows == nullptr || !rows->is_array()) return;
  // Removed lines by text, each to be claimed by one added line.
  std::map<std::string, std::vector<size_t>> removed;
  for (size_t i = 0; i < rows->size(); ++i) {
    auto& r = (*rows)[i];
    r["moved"] = false;
    const auto text = r.value("text", std::string());
    if (r.value("kind", "") == "del" &&
        text.find_first_not_of(" \t") != std::string::npos) {
      removed[text].push_back(i);
    }
  }
  for (auto& r : *rows) {
    if (r.value("kind", "") != "add") continue;
    const auto it = removed.find(r.value("text", std::string()));
    if (it == removed.end() || it->second.empty()) continue;
    (*rows)[it->second.back()]["moved"] = true;
    it->second.pop_back();
    r["moved"] = true;
  }
}

auto ParseDiagnostics(std::string_view output) -> json {
  json out = json::array();
  for (const auto& raw : SplitLines(output)) {
    const auto line = Trim(raw);
    if (line.empty()) continue;
    json d = {{"line", 0},
              {"col", 0},
              {"severity", "error"},
              {"message", std::string(line)},
              {"suggestions", json::array()}};
    for (const char* sev : {"error", "warning"}) {
      const auto prefix = std::string(sev) + ": ";
      if (!line.starts_with(prefix)) continue;
      d["severity"] = sev;
      auto rest = line.substr(prefix.size());
      d["message"] = std::string(rest);
      // `L:C: message`
      const auto c1 = rest.find(':');
      const auto c2 = c1 == std::string_view::npos
                          ? std::string_view::npos
                          : rest.find(':', c1 + 1);
      if (c2 == std::string_view::npos) break;
      const auto l = rest.substr(0, c1);
      const auto c = rest.substr(c1 + 1, c2 - c1 - 1);
      const auto digits = [](std::string_view s) {
        return !s.empty() && s.size() < 8 &&
               std::all_of(s.begin(), s.end(), [](unsigned char ch) {
                 return std::isdigit(ch) != 0;
               });
      };
      if (!digits(l) || !digits(c)) break;
      d["line"] = std::stoi(std::string(l));
      d["col"] = std::stoi(std::string(c));
      d["message"] = std::string(Trim(rest.substr(c2 + 1)));
    }
    // The compiler's own "did you mean `a` or `b`?".
    const auto msg = d["message"].get<std::string>();
    if (const auto at = msg.find("did you mean "); at != std::string::npos) {
      auto rest = std::string_view(msg).substr(at);
      rest = rest.substr(0, rest.find('?'));
      size_t tick = 0;
      while ((tick = rest.find('`', tick)) != std::string_view::npos) {
        const auto end = rest.find('`', tick + 1);
        if (end == std::string_view::npos) break;
        d["suggestions"].push_back(
            std::string(rest.substr(tick + 1, end - tick - 1)));
        tick = end + 1;
      }
      // What the suggestion would replace: the first `quoted` thing.
      const auto q1 = msg.find('`');
      const auto q2 = q1 == std::string::npos ? q1 : msg.find('`', q1 + 1);
      if (q2 != std::string::npos && q1 < at) {
        d["found"] = msg.substr(q1 + 1, q2 - q1 - 1);
      }
    }
    out.push_back(std::move(d));
  }
  return out;
}

auto ParseTestOutput(int rc, std::string_view output) -> json {
  json cases = json::array();
  int passed = 0;
  for (const auto& raw : SplitLines(output)) {
    std::string_view line = raw;
    const bool pass = line.starts_with("PASS  ");
    if (pass || line.starts_with("FAIL  ")) {
      auto rest = Trim(line.substr(6));
      const auto sp = rest.find("  ");
      const auto file = rest.substr(0, sp);
      auto name = sp == std::string_view::npos ? std::string_view{}
                                               : Trim(rest.substr(sp));
      if (name.size() >= 2 && name.front() == '(' && name.back() == ')') {
        name = name.substr(1, name.size() - 2);
      }
      cases.push_back({{"file", std::string(file)},
                       {"name", std::string(name)},
                       {"pass", pass},
                       {"detail", ""},
                       {"oracles", json::array()}});
      if (pass) ++passed;
      continue;
    }
    if (cases.empty() || !line.starts_with("      ")) continue;
    // `      interpreter  fail  -- expected allow, got drop`
    auto rest = Trim(line);
    const auto s1 = rest.find(' ');
    if (s1 == std::string_view::npos) continue;
    const auto oracle = rest.substr(0, s1);
    rest = Trim(rest.substr(s1));
    const auto s2 = rest.find(' ');
    const auto result = rest.substr(0, s2);
    auto detail = s2 == std::string_view::npos ? std::string_view{}
                                               : Trim(rest.substr(s2));
    if (detail.starts_with("-- ")) detail.remove_prefix(3);
    auto& last = cases.back();
    last["oracles"].push_back({{"name", std::string(oracle)},
                               {"result", std::string(result)},
                               {"detail", std::string(detail)}});
    if (result == "fail" && last["detail"].get<std::string>().empty()) {
      last["detail"] = std::format("{}: {}", oracle, detail);
    }
  }
  std::string state;
  if (cases.empty()) {
    state = output.find("no .pkt cases") != std::string_view::npos
                ? "none"
                : "error";
  } else {
    state = rc == 0 && passed == static_cast<int>(cases.size()) ? "pass"
                                                               : "fail";
  }
  return {{"state", state},
          {"passed", passed},
          {"total", cases.size()},
          {"cases", std::move(cases)},
          {"raw", std::string(output)}};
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
  if (pending.is_object() && deps_.lock) {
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
  json rows = json::array();
  int added = 0, removed = 0;
  for (const auto& r : DiffLines(a, b)) {
    if (r.kind == "add") ++added;
    if (r.kind == "del") ++removed;
    rows.push_back(
        {{"kind", r.kind}, {"a", r.a}, {"b", r.b}, {"text", r.text}});
  }
  MarkMoves(&rows);
  int moved = 0;
  for (const auto& r : rows) {
    if (r["kind"] == "add" && r["moved"].get<bool>()) ++moved;
  }
  return {{"rows", std::move(rows)},
          {"moved", moved},
          {"added", added},
          {"removed", removed},
          {"same", added == 0 && removed == 0}};
}

auto PolicyChanges::Diff(const std::string& user) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  const auto live = LiveText();
  const auto text = HasCandidate(user)
                        ? ReadFile(fs::path(UserDir(user)) / "policy.fw")
                        : live;
  return DiffJson(live, text);
}

auto PolicyChanges::RunCheck(const std::string& text) const -> json {
  // On a copy, under the policy's own file name: the compiler's
  // messages name the file, and the live one is never what it reads.
  const auto name = source_.empty()
                        ? std::string("policy.fw")
                        : fs::path(source_).filename().string();
  const auto dir = fs::path(cfg_.state_dir) / "scratch" /
                   std::format("check-{}-{}", ::getpid(),
                               std::hash<std::string>{}(text) % 1000000);
  const auto probe = dir / name;
  if (!WriteFile(probe, text)) {
    return {{"ok", false},
            {"ran", false},
            {"diagnostics",
             json::array({{{"line", 0}, {"col", 0}, {"severity", "error"},
                           {"message", "the check copy could not be "
                                       "written under " + cfg_.state_dir},
                           {"suggestions", json::array()}}})},
            {"raw", ""}};
  }
  const auto r = deps_.run({cfg_.fwl, "check", probe.string()});
  std::error_code ec;
  fs::remove_all(dir, ec);
  json diags = r.rc == 0 ? json::array() : ParseDiagnostics(r.out);
  if (r.rc != 0 && diags.empty()) {
    diags.push_back({{"line", 0}, {"col", 0}, {"severity", "error"},
                     {"message", std::format("`{} check` failed (exit {}) "
                                             "and said nothing",
                                             cfg_.fwl, r.rc)},
                     {"suggestions", json::array()}});
  }
  return {{"ok", r.rc == 0},
          {"ran", true},
          {"diagnostics", std::move(diags)},
          {"raw", r.out}};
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
  if (tests.empty()) {
    return {{"state", "none"}, {"passed", 0}, {"total", 0},
            {"cases", json::array()}, {"raw", ""}};
  }
  const auto dir = fs::path(cfg_.state_dir) / "scratch" /
                   std::format("test-{}-{}", ::getpid(),
                               std::hash<std::string>{}(text) % 1000000);
  const auto name = source_.empty()
                        ? std::string("policy.fw")
                        : fs::path(source_).filename().string();
  bool ok = WriteFile(dir / name, text);
  for (const auto& [file, body] : tests) {
    ok = ok && WriteFile(dir / "tests" / file, body);
  }
  json out;
  if (!ok) {
    out = {{"state", "error"}, {"passed", 0}, {"total", 0},
           {"cases", json::array()},
           {"raw", "the test copy could not be written"}};
  } else {
    const auto r = deps_.run({cfg_.fwl, "test", "--source",
                              (dir / name).string(),
                              (dir / "tests").string()});
    out = ParseTestOutput(r.rc, r.out);
  }
  std::error_code ec;
  fs::remove_all(dir, ec);
  return out;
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
  out["check"] = Check(who.user);
  out["test"] = out["check"].value("ok", false)
                    ? Test(who.user)
                    : json{{"state", "skipped"}, {"passed", 0}, {"total", 0},
                           {"cases", json::array()}, {"raw", ""}};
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
  } else if (!out["check"].value("ok", false)) {
    why = "the candidate does not compile";
  } else if (out["test"].value("state", "") == "fail" ||
             out["test"].value("state", "") == "error") {
    why = "the candidate fails its tests";
  }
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

auto PolicyChanges::Apply(const Who& who, int minutes, const json& baseline)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  if (minutes < 1 || minutes > 1440) {
    return std::unexpected("the confirm window is 1 to 1440 minutes");
  }
  // Decided with everything that is shown on the review page, by the
  // same code, so the button and the refusal cannot disagree.
  const auto review = Review(who);
  if (!review.value("can_apply", false)) {
    return std::unexpected(review.value("why_not", "not applicable"));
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

  const auto reply = deps_.fd(kOpReloadConfirmed, std::to_string(minutes));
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
    deps_.fd(kOpConfirm, "");
    json was = {{"before", before}, {"before_tests", before_tests}};
    RestoreLive(was);
    deps_.fd(kOpReload, "");
    if (deps_.unlock) deps_.unlock(id);
    return std::unexpected(
        "fd had already loaded the change by itself (its file watcher) "
        "before the confirm window could be opened, so there was "
        "nothing to revert to. The previous policy was put back; apply "
        "again.");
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
  Note(who, "applied", summary, id);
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
  const auto reply = deps_.fd(kOpConfirm, "");
  if (!reply.ok) {
    return std::unexpected(std::format(
        "fd did not confirm it, so its timer is still running: {}",
        reply.error));
  }
  // It is the policy now: the candidate it came from has nothing left
  // to say.
  std::error_code ec;
  fs::remove_all(UserDir(pending.value("user", "")), ec);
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
  // fd has no "revert now". The same result in three steps: disarm
  // its timer, load the bundle it would have gone back to, and put
  // the text back. If the bundle will not load, the text is compiled
  // again instead.
  deps_.fd(kOpConfirm, "");
  const auto loaded = deps_.fd(
      kOpLoadBundle,
      json{{"version", pending.value("revert_to", "")}}.dump());
  const bool restored = RestoreLive(pending);
  if (!loaded.ok) {
    const auto reloaded = deps_.fd(kOpReload, "");
    if (!reloaded.ok) {
      return std::unexpected(std::format(
          "THE CHANGE IS STILL RUNNING. fd would not load the previous "
          "bundle ({}) nor compile the previous text ({}). The file is "
          "{}; run `einheit-f reload firewall`.",
          loaded.error, reloaded.error,
          restored ? "restored" : "NOT restored"));
    }
  }
  return Finish(std::move(pending), "reverted", who,
                restored ? "" : "the policy file could not be restored");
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
  // A confirmed reload inside an open window keeps the window's way
  // back and starts its clock again: the same policy, more time.
  const auto reply = deps_.fd(kOpReloadConfirmed, std::to_string(minutes));
  if (!reply.ok) {
    return std::unexpected(std::format(
        "fd did not extend the window; the old deadline stands: {}",
        reply.error));
  }
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  pending["window_s"] = reply.body.value("window_s", minutes * 60);
  pending["deadline_s"] = now + pending["window_s"].get<int64_t>();
  pending["version"] = reply.body.value("version", "");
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
  if (!pending.is_object()) return;
  if (!status.is_object() || !status.value("connected", false)) return;
  if (status.value("policy_unconfirmed", false)) return;
  // A status read a moment before the apply says "nothing pending"
  // and is about the box as it was. Only a status asked for after it
  // counts: by when it was asked, not by when it is looked at, for fd
  // may have been busy with the apply itself in between.
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  const auto asked = asked_s > 0 ? asked_s : now;
  if (asked - pending.value("applied_s", int64_t{0}) < 3) return;
  // fd is no longer waiting. Which way did it end? What is loaded now
  // says: fd's rule table carries the digest of the text it compiled.
  const auto rules = deps_.fd(kOpRules, "");
  if (!rules.ok || !rules.body.is_object()) return;
  const auto loaded = rules.body.value("source", json::object())
                          .value("sha256", std::string());
  if (loaded == pending.value("after_sha", "")) {
    std::error_code ec;
    fs::remove_all(UserDir(pending.value("user", "")), ec);
    Finish(std::move(pending), "confirmed", Who{"einheit-f", "", ""},
           "confirmed outside the dashboard");
    return;
  }
  // Not confirmed in time: fd went back to the previous bundle, and
  // the file goes back to the previous text with it. The candidate
  // stays, so its author can see what it was and try again.
  const bool restored = RestoreLive(pending);
  Finish(std::move(pending), "expired", Who{"fd", "", ""},
         restored ? "not confirmed in time; the previous policy is back"
                  : "not confirmed in time; fd reverted, but the policy "
                    "file could not be restored");
}

}  // namespace einheit::adapters::fw
