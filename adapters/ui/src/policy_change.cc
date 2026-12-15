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
#include <string_view>
#include <utility>
#include <vector>

#include "f/policy/files.h"
#include "f/sha256.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace fs = std::filesystem;
namespace pol = ::f::policy;

// Where a candidate keeps its policy: one file, or a policy directory's
// files under a directory of their own.
constexpr const char* kCandFile = "policy.fw";
constexpr const char* kCandDir = "policy.d";
constexpr const char* kBaseFile = "base.fw";
constexpr const char* kBaseDir = "base.d";
// The one file a policy directory is joined into, and the directory a
// file is split into, beside the source.
constexpr const char* kJoinedName = "rules.fw";
constexpr const char* kSplitName = "policy";

auto ReadFile(const fs::path& p) -> std::string;

// `files` in the order they are compiled, or, when they are not a
// policy directory's as they are (a file main.fw does not import, an
// import of one that is not there), in the nearest order there is:
// main.fw, the files its lines import, then the rest by name. A
// candidate is the owner's work in progress, and is shown as it is;
// the check says what is wrong with it.
auto LenientOrder(const pol::PolicyFiles& files) -> pol::PolicyFiles {
  auto ordered = pol::OrderFiles(files);
  if (ordered) return *ordered;
  pol::PolicyFiles out;
  std::vector<bool> taken(files.size(), false);
  auto take = [&](std::string_view name) {
    for (size_t i = 0; i < files.size(); ++i) {
      if (!taken[i] && files[i].name == name) {
        taken[i] = true;
        out.push_back(files[i]);
      }
    }
  };
  take(pol::kMainFile);
  if (const auto* main = pol::FileText(files, pol::kMainFile)) {
    size_t at = 0;
    while (at < main->size()) {
      auto nl = main->find('\n', at);
      if (nl == std::string::npos) nl = main->size();
      const std::string_view line(main->data() + at, nl - at);
      const auto open = line.find('"');
      const auto close = open == std::string_view::npos
                             ? open
                             : line.find('"', open + 1);
      if (pol::IsImportLine(line) && close != std::string_view::npos) {
        take(line.substr(open + 1, close - open - 1));
      }
      at = nl + 1;
    }
  }
  std::vector<size_t> rest;
  for (size_t i = 0; i < files.size(); ++i) {
    if (!taken[i]) rest.push_back(i);
  }
  std::sort(rest.begin(), rest.end(), [&](size_t a, size_t b) {
    return files[a].name < files[b].name;
  });
  for (const auto i : rest) out.push_back(files[i]);
  return out;
}

// The files of a candidate's directory: every `.fw` file in it, as it
// is, whether or not it is a policy directory yet.
auto ReadTree(const fs::path& dir) -> pol::PolicyFiles {
  if (auto files = pol::ReadPolicyDir(dir.string())) return *files;
  pol::PolicyFiles out;
  std::error_code ec;
  for (auto it = fs::recursive_directory_iterator(dir, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    if (!it->is_regular_file(ec)) continue;
    const auto name = it->path().lexically_relative(dir).generic_string();
    if (!name.ends_with(".fw") || !pol::IsPolicyFileName(name)) continue;
    out.push_back({name, ReadFile(it->path())});
  }
  return LenientOrder(out);
}

auto FilesJson(const pol::PolicyFiles& files) -> json {
  json out = json::object();
  for (const auto& f : files) out[f.name] = f.text;
  return out;
}

auto SameFiles(const pol::PolicyFiles& a, const pol::PolicyFiles& b)
    -> bool {
  return FilesJson(a) == FilesJson(b);
}

// A record's files, in the order they are compiled when they are a
// policy directory's.
auto FilesFromJson(const json& j) -> pol::PolicyFiles {
  pol::PolicyFiles out;
  if (!j.is_object()) return out;
  for (const auto& [name, text] : j.items()) {
    if (text.is_string()) out.push_back({name, text.get<std::string>()});
  }
  return LenientOrder(out);
}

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
    : cfg_(std::move(cfg)),
      deps_(std::move(deps)),
      log_((fs::path(cfg_.state_dir) / "changes.jsonl").string(),
           cfg_.log_limits) {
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
  // The policy file is fd's to write: an apply hands it the text
  // (`files` of `Cmd::kReloadProgConfirmed`). Whether this process
  // could write the file itself is therefore not asked, and on a
  // packaged box it cannot.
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

auto PolicyChanges::LiveIsDirectory() const -> bool {
  return pol::IsPolicyDir(source_);
}

auto PolicyChanges::LiveFilesLocked() const -> pol::PolicyFiles {
  if (source_.empty()) return {};
  if (LiveIsDirectory()) {
    auto files = pol::ReadPolicyDir(source_);
    return files ? *files : pol::PolicyFiles{};
  }
  return {{fs::path(source_).filename().string(), ReadFile(source_)}};
}

auto PolicyChanges::LiveText() const -> std::string {
  if (source_.empty()) return {};
  if (!LiveIsDirectory()) return ReadFile(source_);
  return pol::PolicyText(LiveFilesLocked());
}

auto PolicyChanges::LiveFiles() const -> pol::PolicyFiles {
  std::lock_guard<std::mutex> lk(mu_);
  return LiveFilesLocked();
}

auto PolicyChanges::Root() const -> std::string {
  std::string path = source_;
  while (path.size() > 1 && path.back() == '/') path.pop_back();
  return fs::path(path).parent_path().string();
}

auto PolicyChanges::CandIsDirectory(const std::string& user) const -> bool {
  std::error_code ec;
  if (fs::is_directory(fs::path(UserDir(user)) / kCandDir, ec)) return true;
  if (fs::exists(fs::path(UserDir(user)) / kCandFile, ec)) return false;
  return LiveIsDirectory();
}

auto PolicyChanges::CandFiles(const std::string& user) const
    -> pol::PolicyFiles {
  const fs::path dir = UserDir(user);
  std::error_code ec;
  if (fs::is_directory(dir / kCandDir, ec)) return ReadTree(dir / kCandDir);
  if (fs::exists(dir / kCandFile, ec)) {
    // A one-file candidate keeps the live file's name, or the name a
    // join gives it.
    const auto name = LiveIsDirectory()
                          ? std::string(kJoinedName)
                          : fs::path(source_).filename().string();
    return {{name, ReadFile(dir / kCandFile)}};
  }
  return LiveFilesLocked();
}

auto PolicyChanges::BaseFiles(const std::string& user) const
    -> pol::PolicyFiles {
  const fs::path dir = UserDir(user);
  std::error_code ec;
  if (fs::is_directory(dir / kBaseDir, ec)) return ReadTree(dir / kBaseDir);
  if (fs::exists(dir / kBaseFile, ec)) {
    return {{fs::path(source_).filename().string(),
             ReadFile(dir / kBaseFile)}};
  }
  return LiveFilesLocked();
}

// `which` is "policy" or "base": the files go into `<which>.d/` when
// `directory`, else the one file's text into `<which>.fw`, and the
// other form is taken away.
auto PolicyChanges::WriteFiles(const std::string& user,
                               const std::string& which,
                               const pol::PolicyFiles& files,
                               bool directory) -> bool {
  const fs::path dir = UserDir(user);
  const auto tree = dir / (which + ".d");
  const auto one = dir / (which + ".fw");
  std::error_code ec;
  if (!directory) {
    fs::remove_all(tree, ec);
    return WriteFile(one, files.empty() ? std::string()
                                        : pol::PolicyText(files));
  }
  fs::remove(one, ec);
  // The whole tree again: a zone whose file is gone has none.
  const auto fresh = dir / (which + ".d.new");
  fs::remove_all(fresh, ec);
  bool ok = true;
  for (const auto& f : files) {
    if (!pol::IsPolicyFileName(f.name)) return false;
    ok = ok && WriteFile(fresh / f.name, f.text);
  }
  if (!ok) return false;
  fs::create_directories(fresh, ec);
  fs::remove_all(tree, ec);
  fs::rename(fresh, tree, ec);
  return !ec;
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
  return fs::exists(fs::path(UserDir(user)) / kCandFile, ec) ||
         fs::exists(fs::path(UserDir(user)) / kCandDir, ec);
}

auto PolicyChanges::EnsureCandidate(const std::string& user) -> bool {
  if (HasCandidate(user)) return true;
  const fs::path dir = UserDir(user);
  const auto live = LiveFilesLocked();
  const bool directory = LiveIsDirectory();
  bool ok = WriteFiles(user, "base", live, directory) &&
            WriteFiles(user, "policy", live, directory) &&
            WriteFile(dir / "edits.json", "[]");
  for (const auto& [name, text] : LiveTests()) {
    ok = ok && WriteFile(dir / "tests" / name, text) &&
         WriteFile(dir / "base-tests" / name, text);
  }
  return ok;
}

auto PolicyChanges::Text(const std::string& user) const -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  if (HasCandidate(user)) return pol::PolicyText(CandFiles(user));
  return LiveText();
}

auto PolicyChanges::Files(const std::string& user) const
    -> pol::PolicyFiles {
  std::lock_guard<std::mutex> lk(mu_);
  return HasCandidate(user) ? CandFiles(user) : LiveFilesLocked();
}

auto PolicyChanges::IsDirectory(const std::string& user) const -> bool {
  std::lock_guard<std::mutex> lk(mu_);
  return CandIsDirectory(user);
}

auto PolicyChanges::Candidate(const std::string& user) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  const auto live = LiveText();
  json tests = json::array();
  for (const auto& [name, text] : CandidateTests(user)) {
    tests.push_back({{"name", name}, {"text", text}});
  }
  const bool live_dir = LiveIsDirectory();
  const auto live_files = LiveFilesLocked();
  // Each file as the candidate has it, beside what it was taken from.
  auto file_list = [](const pol::PolicyFiles& mine,
                      const pol::PolicyFiles& base) {
    json out = json::array();
    for (const auto& f : mine) {
      const auto* was = pol::FileText(base, f.name);
      out.push_back({{"name", f.name},
                     {"text", f.text},
                     {"base", was == nullptr ? json(nullptr) : json(*was)},
                     {"changed", was == nullptr || *was != f.text}});
    }
    return out;
  };
  if (!HasCandidate(user)) {
    return {{"exists", false}, {"dirty", false}, {"stale", false},
            {"text", live}, {"base_sha", Sha256Hex(live)},
            {"edits", json::array()}, {"tests", std::move(tests)},
            {"form", live_dir ? "directory" : "file"},
            {"files", file_list(live_files, live_files)},
            {"switch_to", ""}};
  }
  const fs::path dir = UserDir(user);
  const auto mine = CandFiles(user);
  const auto base_files = BaseFiles(user);
  const bool cand_dir = CandIsDirectory(user);
  const auto text = pol::PolicyText(mine);
  const auto base = pol::PolicyText(base_files);
  auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
  if (!edits.is_array()) edits = json::array();
  bool tests_dirty = false;
  {
    const auto mine_tests = ListPkt(dir / "tests");
    tests_dirty = mine_tests != ListPkt(dir / "base-tests");
  }
  // The same text in the other form is a change too: of the files and
  // of fd's source.
  const bool reshaped = cand_dir != live_dir;
  const bool policy_dirty = reshaped || !SameFiles(mine, base_files);
  std::string switch_to;
  if (reshaped && !source_.empty()) {
    switch_to = (fs::path(Root()) / (cand_dir ? kSplitName : kJoinedName))
                    .string();
  }
  return {{"exists", true},
          {"dirty", policy_dirty || tests_dirty},
          {"policy_dirty", policy_dirty},
          // Somebody changed the policy on the box since this copy
          // was taken: applying it would undo their change unseen.
          {"stale", base != live || !SameFiles(base_files, live_files)},
          {"text", text},
          {"base_sha", Sha256Hex(base)},
          {"edits", std::move(edits)},
          {"tests", std::move(tests)},
          {"form", cand_dir ? "directory" : "file"},
          {"files", file_list(mine, base_files)},
          {"switch_to", switch_to}};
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
  if (CandIsDirectory(who.user)) {
    // An edit of the whole text goes back into the files it came from.
    auto files = pol::MapEdit(CandFiles(who.user), text);
    if (!files) {
      return std::unexpected(
          "this edit cannot be put into the policy's files: " +
          files.error());
    }
    if (!WriteFiles(who.user, "policy", *files, true)) {
      return std::unexpected("the candidate could not be written");
    }
  } else if (!WriteFile(dir / kCandFile, text)) {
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
  bool ok = WriteFiles(who.user, "base", LiveFilesLocked(),
                       LiveIsDirectory());
  for (const auto& [name, text] : LiveTests()) {
    ok = ok && WriteFile(dir / "base-tests" / name, text);
  }
  if (!ok) return std::unexpected("the candidate could not be written");
  return {};
}

auto PolicyChanges::SaveFile(const Who& who, const std::string& name,
                             const std::string& text,
                             const std::string& what)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  std::lock_guard<std::mutex> lk(mu_);
  if (source_.empty()) {
    return std::unexpected("fd has not said which file the policy is");
  }
  if (!pol::IsPolicyFileName(name)) {
    return std::unexpected(std::format(
        "{} is not a file of a policy directory: {}",
        name, pol::PathError(name)));
  }
  if (text.size() > pol::kMaxFileBytes) {
    return std::unexpected("a policy file of more than 4 MiB is not one");
  }
  if (!EnsureCandidate(who.user)) {
    return std::unexpected(std::format(
        "the candidate could not be written under {}", cfg_.state_dir));
  }
  if (!CandIsDirectory(who.user)) {
    return std::unexpected(
        "the policy is one file: it is edited as one, or split first");
  }
  auto files = CandFiles(who.user);
  const bool gone = text.empty();
  if (gone && name == pol::kMainFile) {
    return std::unexpected("main.fw is not removed: it holds the "
                           "declarations every zone needs");
  }
  // When main.fw imports its files, a file made or taken away here is
  // imported or no longer: its line in main.fw goes with it.
  const auto* main = pol::FileText(files, pol::kMainFile);
  const bool imports = main != nullptr && pol::HasImports(*main);
  const bool found = pol::FileText(files, name) != nullptr;
  if (imports && name != pol::kMainFile && found != !gone) {
    auto changed = gone ? pol::RemoveFile(files, name)
                        : pol::AddFile(files, name, text);
    if (!changed) return std::unexpected(changed.error());
    files = std::move(*changed);
  } else {
    for (auto it = files.begin(); it != files.end(); ++it) {
      if (it->name != name) continue;
      if (gone) {
        files.erase(it);
      } else {
        it->text = text;
      }
      break;
    }
    if (!found && !gone) files.push_back({name, text});
  }
  if (!WriteFiles(who.user, "policy", files, true)) {
    return std::unexpected("the candidate could not be written");
  }
  if (!what.empty()) {
    const fs::path dir = UserDir(who.user);
    auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
    if (!edits.is_array()) edits = json::array();
    edits.push_back(what);
    while (edits.size() > 200) edits.erase(edits.begin());
    WriteFile(dir / "edits.json", edits.dump());
  }
  return {};
}

auto PolicyChanges::FileOp(const Who& who, const std::string& op,
                           const std::string& name, const std::string& to,
                           const std::string& text)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  std::lock_guard<std::mutex> lk(mu_);
  if (source_.empty()) {
    return std::unexpected("fd has not said which file the policy is");
  }
  if (text.size() > pol::kMaxFileBytes) {
    return std::unexpected("a policy file of more than 4 MiB is not one");
  }
  if (!EnsureCandidate(who.user)) {
    return std::unexpected(std::format(
        "the candidate could not be written under {}", cfg_.state_dir));
  }
  if (!CandIsDirectory(who.user)) {
    return std::unexpected(
        "the policy is one file: split it into files first");
  }
  const auto files = CandFiles(who.user);
  std::expected<pol::PolicyFiles, std::string> after =
      std::unexpected(std::format("there is no file operation {}", op));
  std::string what;
  if (op == "add") {
    after = pol::AddFile(files, name, text);
    what = std::format("new file {}, imported by {}", name, pol::kMainFile);
  } else if (op == "rename") {
    after = pol::RenameFile(files, name, to);
    what = std::format("renamed {} to {}", name, to);
  } else if (op == "remove") {
    after = pol::RemoveFile(files, name);
    what = std::format("removed {} and its import", name);
  }
  if (!after) return std::unexpected(after.error());
  if (!WriteFiles(who.user, "policy", *after, true)) {
    return std::unexpected("the candidate could not be written");
  }
  const fs::path dir = UserDir(who.user);
  auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
  if (!edits.is_array()) edits = json::array();
  edits.push_back(what);
  while (edits.size() > 200) edits.erase(edits.begin());
  WriteFile(dir / "edits.json", edits.dump());
  return {};
}

auto PolicyChanges::SaveAll(const Who& who, const pol::PolicyFiles& files,
                            const std::string& what)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  std::lock_guard<std::mutex> lk(mu_);
  auto ordered = pol::OrderFiles(files);
  if (!ordered) return std::unexpected(ordered.error());
  if (!EnsureCandidate(who.user) ||
      !WriteFiles(who.user, "policy", *ordered, true)) {
    return std::unexpected("the candidate could not be written");
  }
  const fs::path dir = UserDir(who.user);
  auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
  if (!edits.is_array()) edits = json::array();
  edits.push_back(what);
  WriteFile(dir / "edits.json", edits.dump());
  return {};
}

auto PolicyChanges::Split(const Who& who)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  std::lock_guard<std::mutex> lk(mu_);
  if (source_.empty()) {
    return std::unexpected("fd has not said which file the policy is");
  }
  if (!EnsureCandidate(who.user)) {
    return std::unexpected("the candidate could not be written");
  }
  if (CandIsDirectory(who.user)) {
    return std::unexpected("the policy is in several files already");
  }
  // The compiler splits it, as `fwl split` does on the CLI: where each
  // zone's file starts is its parser's, and what it cannot keep in
  // files (blocks out of their declarations' order) it says.
  const auto text = pol::PolicyText(CandFiles(who.user));
  const auto scratch = fs::path(cfg_.state_dir) / "scratch" /
                       std::format("split-{}", ::getpid());
  std::error_code ec;
  if (!WriteFile(scratch / kJoinedName, text)) {
    return std::unexpected("the split copy could not be written");
  }
  const auto r = deps_.run
                     ? deps_.run({cfg_.fwl, "split",
                                  (scratch / kJoinedName).string(),
                                  "--json"})
                     : ToolResult{};
  fs::remove_all(scratch, ec);
  if (r.rc != 0) {
    auto why = std::string(Trim(r.out));
    if (why.starts_with("error: ")) why = why.substr(7);
    return std::unexpected("it cannot be split as it is: " +
                           (why.empty() ? std::string("fwl split failed")
                                        : why));
  }
  // `fwl split --json` prints the files and nothing else on stdout; a
  // warning of its own comes first, on its own lines.
  const auto brace = r.out.find('{');
  const auto got = json::parse(
      brace == std::string::npos ? std::string() : r.out.substr(brace),
      nullptr, false);
  if (!got.is_object()) {
    return std::unexpected("fwl split answered something else than files");
  }
  pol::PolicyFiles files;
  for (const auto& [name, body] : got.items()) {
    if (!body.is_string()) continue;
    files.push_back({name, body.get<std::string>()});
  }
  auto ordered = pol::OrderFiles(files);
  if (!ordered || pol::PolicyText(*ordered) != text) {
    return std::unexpected(
        "the files fwl split made are not the policy again; nothing was "
        "changed");
  }
  if (!WriteFiles(who.user, "policy", *ordered, true)) {
    return std::unexpected("the candidate could not be written");
  }
  const fs::path dir = UserDir(who.user);
  auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
  if (!edits.is_array()) edits = json::array();
  edits.push_back(std::format("split into {} files: main.fw and one per "
                              "zone",
                              ordered->size()));
  WriteFile(dir / "edits.json", edits.dump());
  return {};
}

auto PolicyChanges::Join(const Who& who)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) return std::unexpected(Refuse(who));
  if (!owner_) return std::unexpected(NotOwner());
  std::lock_guard<std::mutex> lk(mu_);
  if (source_.empty()) {
    return std::unexpected("fd has not said which file the policy is");
  }
  if (!EnsureCandidate(who.user)) {
    return std::unexpected("the candidate could not be written");
  }
  if (!CandIsDirectory(who.user)) {
    return std::unexpected("the policy is one file already");
  }
  const auto files = CandFiles(who.user);
  if (!WriteFiles(who.user, "policy", files, false)) {
    return std::unexpected("the candidate could not be written");
  }
  const fs::path dir = UserDir(who.user);
  auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
  if (!edits.is_array()) edits = json::array();
  edits.push_back(std::format("joined {} files into {}", files.size(),
                              kJoinedName));
  WriteFile(dir / "edits.json", edits.dump());
  return {};
}

auto PolicyChanges::DiffJson(const std::string& a, const std::string& b) const
    -> json {
  return DiffSummary(a, b);
}

namespace {

// The names of the files a diff of files leaves as they were.
auto Unchanged(const json& files) -> std::string {
  std::string out;
  for (const auto& f : files) {
    if (f.value("state", "") != "same") continue;
    out += (out.empty() ? "" : ", ") + f.value("name", std::string());
  }
  return out;
}

// One diff per file of two sets: in `after`'s order, then what only
// `before` had.
auto FileDiffs(const pol::PolicyFiles& before, const pol::PolicyFiles& after)
    -> json {
  json out = json::array();
  auto one = [&out](const std::string& name, const std::string* a,
                    const std::string* b) {
    auto d = DiffSummary(a ? *a : std::string(), b ? *b : std::string());
    const char* state = a == nullptr   ? "added"
                        : b == nullptr ? "removed"
                        : *a == *b     ? "same"
                                       : "changed";
    out.push_back({{"name", name},
                   {"state", state},
                   {"added", d.value("added", 0)},
                   {"removed", d.value("removed", 0)},
                   {"diff", std::move(d)}});
  };
  for (const auto& f : after) {
    one(f.name, pol::FileText(before, f.name), &f.text);
  }
  for (const auto& f : before) {
    if (pol::FileText(after, f.name) == nullptr) {
      one(f.name, &f.text, nullptr);
    }
  }
  return out;
}

}  // namespace

auto PolicyChanges::Diff(const std::string& user) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  const auto live_files = LiveFilesLocked();
  const auto mine = HasCandidate(user) ? CandFiles(user) : live_files;
  auto out = DiffJson(pol::PolicyText(live_files), pol::PolicyText(mine));
  out["files"] = FileDiffs(live_files, mine);
  out["unchanged"] = Unchanged(out["files"]);
  out["reshaped"] = HasCandidate(user) &&
                    CandIsDirectory(user) != LiveIsDirectory();
  return out;
}

auto PolicyChanges::TestDiffs(const std::string& user) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  pol::PolicyFiles live, mine;
  for (const auto& [name, text] : LiveTests()) live.push_back({name, text});
  for (const auto& [name, text] : CandidateTests(user)) {
    mine.push_back({name, text});
  }
  return FileDiffs(live, mine);
}

auto PolicyChanges::LiveTestText(const std::string& name) const
    -> std::optional<std::string> {
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& [n, text] : LiveTests()) {
    if (n == name) return text;
  }
  return std::nullopt;
}

auto PolicyChanges::Tools() const -> PolicyTools {
  // On a copy, under the policy's own file name: the compiler's
  // messages name the file, and the live one is never what it reads.
  return {.run = deps_.run,
          .fwl = cfg_.fwl,
          .scratch_dir = (fs::path(cfg_.state_dir) / "scratch").string(),
          .file_name = source_.empty() || LiveIsDirectory()
                           ? std::string(kJoinedName)
                           : fs::path(source_).filename().string()};
}

auto PolicyChanges::RunCheck(const std::string& text) const -> json {
  return CheckPolicyText(Tools(), text);
}

auto PolicyChanges::RunCheckFiles(const pol::PolicyFiles& files) const
    -> json {
  return CheckPolicyFiles(Tools(), files);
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

auto PolicyChanges::CheckFiles(const pol::PolicyFiles& files) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  if (auto a = pol::Assemble(files); !a) {
    return {{"ok", false}, {"ran", false}, {"raw", ""},
            {"diagnostics",
             json::array({{{"line", 0}, {"col", 0}, {"severity", "error"},
                           {"message", a.error()},
                           {"suggestions", json::array()}}})}};
  }
  return RunCheckFiles(files);
}

auto PolicyChanges::InterpretLive(const std::string& case_text,
                                  const std::vector<std::string>& args) const
    -> Interpreted {
  std::lock_guard<std::mutex> lk(mu_);
  Interpreted out;
  const auto files = LiveFilesLocked();
  const bool dir = LiveIsDirectory();
  out.text = pol::PolicyText(files);
  if (dir) {
    if (auto a = pol::Assemble(files)) {
      out.text = a->text;
      out.segments = a->segments;
    }
  }
  out.result = InterpretPolicy(Tools(), files, dir, case_text, args);
  return out;
}

auto PolicyChanges::RunTool(const std::vector<std::string>& argv) const
    -> ToolResult {
  if (!deps_.run) return {};
  return deps_.run(argv);
}

auto PolicyChanges::Check(const std::string& user) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  if (CandIsDirectory(user)) {
    return RunCheckFiles(HasCandidate(user) ? CandFiles(user)
                                            : LiveFilesLocked());
  }
  return RunCheck(HasCandidate(user) ? pol::PolicyText(CandFiles(user))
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
  if (CandIsDirectory(user)) {
    return TestPolicyFiles(Tools(),
                           HasCandidate(user) ? CandFiles(user)
                                              : LiveFilesLocked(),
                           CandidateTests(user));
  }
  return RunTest(HasCandidate(user) ? pol::PolicyText(CandFiles(user))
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
    p.erase("before_files");
    p.erase("after_files");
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
  log_.Append(entry.dump());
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
  if (j.contains("after_files")) {
    j["diff"]["files"] = FileDiffs(FilesFromJson(j["before_files"]),
                                   FilesFromJson(j["after_files"]));
    j["diff"]["unchanged"] = Unchanged(j["diff"]["files"]);
    j["diff"]["reshaped"] =
        j.value("before_form", "") != j.value("after_form", "");
  }
  return j;
}

auto PolicyChanges::Log(size_t n) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  json out = json::array();
  // Newest first, across the rotated generations.
  for (const auto& line : log_.Tail(n)) {
    auto j = json::parse(line, nullptr, false);
    if (j.is_object()) out.push_back(std::move(j));
  }
  return out;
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
  pending.erase("before_files");
  pending.erase("after_files");
  return pending;
}

auto PolicyChanges::Rules() const -> ::f::sysconfig::ChangeRulesDoc {
  return ::f::sysconfig::LoadChangeRules(cfg_.change_rules);
}

auto PolicyChanges::CandidateDigest(const std::string& user) const
    -> std::string {
  const auto cand = Candidate(user);
  json files = json::array();
  for (const auto& f : cand.value("files", json::array())) {
    files.push_back({f.value("name", ""), f.value("text", "")});
  }
  return Sha256Hex(cand.value("text", std::string()) + '\0' +
                   cand.value("tests", json::array()).dump() + '\0' +
                   cand.value("form", std::string()) + files.dump());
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
  const auto before_files = LiveFilesLocked();
  const auto after_files = CandFiles(who.user);
  const bool live_dir = LiveIsDirectory();
  const bool cand_dir = CandIsDirectory(who.user);
  const auto before = pol::PolicyText(before_files);
  const auto after = pol::PolicyText(after_files);
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  const auto id = std::format("{:x}-{}", now,
                              Sha256Hex(after + who.user).substr(0, 6));

  json before_tests = json::object();
  for (const auto& [name, text] : LiveTests()) before_tests[name] = text;
  // Somebody configuring the policy with einheit-f holds its lock,
  // and their candidate is the file itself: nothing is applied over
  // it. The lock is read here, never taken: while this change waits,
  // fd's open window is what refuses the CLI's `configure`.
  if (deps_.lock) {
    if (auto why = deps_.lock("ui:" + who.user, id, {}); !why.empty()) {
      return std::unexpected(why);
    }
  }
  auto give_up = [&](const std::string& why) {
    if (deps_.unlock) deps_.unlock(id);
    return std::unexpected(why);
  };

  // The candidate goes to fd as text. fd keeps what the files held,
  // writes them, compiles, and puts them back itself when the compile
  // fails, when somebody reverts and when the window runs out
  // (f/policy_confirm.h). This process writes nothing outside its own
  // state directory.
  const auto tests_dir = fs::path(Root()) / "tests";
  const auto mine = ListPkt(dir / "tests");
  json files = json::object();
  json remove = json::array();
  // The policy's files, where fd writes them. A directory: the files
  // that changed, and the zone files that are gone; the form switched
  // (a split or a join): every file of the new form, the old one's
  // taken away, and fd told the new source.
  std::string switch_to;
  if (cand_dir == live_dir) {
    const auto base = live_dir ? fs::path(source_) : fs::path(Root());
    for (const auto& name : pol::ChangedFiles(before_files, after_files)) {
      const auto* text = pol::FileText(after_files, name);
      const auto path = live_dir ? (base / name).string() : source_;
      if (text != nullptr) {
        files[path] = *text;
      } else {
        remove.push_back(path);
      }
    }
  } else {
    switch_to = (fs::path(Root()) / (cand_dir ? kSplitName : kJoinedName))
                    .string();
    if (cand_dir) {
      for (const auto& f : after_files) {
        files[(fs::path(switch_to) / f.name).string()] = f.text;
      }
      remove.push_back(source_);
    } else {
      files[switch_to] = after;
      for (const auto& f : before_files) {
        remove.push_back((fs::path(source_) / f.name).string());
      }
    }
  }
  for (const auto& [name, text] : mine) {
    if (!before_tests.contains(name) ||
        before_tests[name].get<std::string>() != text) {
      files[(tests_dir / name).string()] = text;
    }
  }
  for (const auto& [name, _] : before_tests.items()) {
    const bool kept = std::any_of(mine.begin(), mine.end(),
                                  [&](const auto& t) {
                                    return t.first == name;
                                  });
    if (!kept) remove.push_back((tests_dir / name).string());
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

  // fd is told whose change this is, so `einheit-f show status` names
  // it, and holds the same change rules against what it is told here.
  json ask = {{"minutes", minutes},
              {"who", who.user},
              {"from", who.from.empty() ? std::string("console")
                                        : "console " + who.from},
              {"summary", summary},
              {"id", id},
              {"files", std::move(files)},
              {"remove", std::move(remove)},
              {"evidence", sc::FactsJson(facts)}};
  if (!facts.comment.empty()) ask["comment"] = facts.comment;
  if (!switch_to.empty()) ask["source"] = switch_to;
  const auto reply = deps_.fd(kOpReloadConfirmed, ask.dump());
  if (!reply.ok) {
    return give_up(std::format(
        "fd did not load it, and the previous policy is still running: {}",
        reply.error));
  }
  const auto version = reply.body.value("version", std::string());
  const auto revert_to = reply.body.value("revert_to", std::string());
  if (revert_to.empty() || revert_to == version) {
    // The way back fd recorded is the candidate itself: something
    // loaded it before the window opened. That is no safety net: take
    // it down now. fd puts the files back, and the reload that follows
    // is a way out, said as one, so the change rules do not hold it.
    deps_.fd(kOpRevert, WhoJson(who));
    deps_.fd(kOpReload,
             json{{"restore", true}, {"who", who.user}}.dump());
    if (deps_.unlock) deps_.unlock(id);
    return std::unexpected(
        "fd had already loaded the change before the confirm window "
        "could be opened, so there was nothing to revert to. The "
        "previous policy was put back; apply again.");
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
      {"before_files", FilesJson(before_files)},
      {"after_files", FilesJson(after_files)},
      {"before_form", live_dir ? "directory" : "file"},
      {"after_form", cand_dir ? "directory" : "file"},
      {"switch_to", switch_to},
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
  pending.erase("before_files");
  pending.erase("after_files");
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
  // The files are fd's to put back, and it says when it could not.
  const bool fd_failed =
      !reply.body.value("source_errors", json::array()).empty();
  return Finish(std::move(pending), "reverted", who,
                fd_failed ? "fd could not put the policy file back; "
                            "`einheit-f show policy` says what differs"
                          : "");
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
  pending.erase("before_files");
  pending.erase("after_files");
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
  // Not confirmed in time: fd went back to the previous bundle and
  // put the previous text in the file with it. The candidate stays,
  // so its author can see what it was and try again. An fd that
  // restarted inside the window no longer says how it ended; whether
  // the file went back with the bundle is what `show policy` reports,
  // and it is not this process's to repair.
  const bool file_back =
      !pending.contains("before_sha") ||
      Sha256Hex(LiveText()) == pending.value("before_sha", std::string());
  Finish(std::move(pending), "expired", Who{"fd", "", ""},
         file_back ? "not confirmed in time; the previous policy is back"
                   : "not confirmed in time; the previous policy is "
                     "running, and the policy file does not hold it: "
                     "`einheit-f show policy` says what differs");
}

}  // namespace einheit::adapters::fw
