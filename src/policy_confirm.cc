/// @file policy_confirm.cc
/// @brief The confirm window's state machine (see policy_confirm.h).

#include "f/policy_confirm.h"

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>

#include "f/policy/files.h"

namespace f {
namespace {

using json = nlohmann::json;

/// The most source text one request may carry. A policy is kilobytes;
/// this bounds what a mistaken client can make a root daemon write.
constexpr std::size_t kMaxSourceBytes = 8 * 1024 * 1024;

auto Err(const std::string& message) -> json {
  return json{{"error", message}};
}

auto ParseMinutes(std::string_view text) -> std::optional<int> {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\n')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == ' ' || text.back() == '\n')) {
    text.remove_suffix(1);
  }
  int v = 0;
  const auto* end = text.data() + text.size();
  const auto r = std::from_chars(text.data(), end, v);
  if (r.ec != std::errc() || r.ptr != end) return std::nullopt;
  return v;
}

auto WindowError(std::string_view got) -> std::string {
  return std::format("window must be {}-{} minutes, got '{}'",
                     kMinConfirmMinutes, kMaxConfirmMinutes, got);
}

auto InWindowRange(int minutes) -> bool {
  return minutes >= kMinConfirmMinutes && minutes <= kMaxConfirmMinutes;
}

auto Str(const json& j, const char* key) -> std::string {
  const auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>()
                                          : std::string();
}

auto HasEntry(const SourceSnapshot& snap, const std::string& path) -> bool {
  return std::any_of(snap.begin(), snap.end(),
                     [&](const auto& e) { return e.first == path; });
}

/// Put every file of `snap` back as it was. Returns the paths put
/// back and, for those that could not be, why.
auto Restore(const SourceSnapshot& snap, const ConfirmDeps& deps)
    -> std::pair<std::vector<std::string>, std::vector<std::string>> {
  std::vector<std::string> done;
  std::vector<std::string> failed;
  for (const auto& [path, text] : snap) {
    const std::string why = text ? deps.write_file(path, *text)
                                 : deps.remove_file(path);
    if (why.empty()) {
      done.push_back(path);
    } else {
      failed.push_back(std::format("{}: {}", path, why));
    }
  }
  if (!snap.empty() && deps.source_changed) deps.source_changed();
  return {std::move(done), std::move(failed)};
}

/// What a window that ends unconfirmed puts back: the policy source
/// when the change switched it, then the files.
auto RestoreAll(const PolicyConfirm& state, const ConfirmDeps& deps)
    -> std::pair<std::vector<std::string>, std::vector<std::string>> {
  std::string source_error;
  if (!state.restore_source.empty() && deps.set_source) {
    source_error = deps.set_source(state.restore_source);
  }
  auto out = Restore(state.restore, deps);
  if (!source_error.empty()) {
    out.second.push_back(std::format("the policy source {}: {}",
                                     state.restore_source, source_error));
  }
  return out;
}

auto Joined(const std::vector<std::string>& parts) -> std::string {
  std::string out;
  for (const auto& p : parts) {
    if (!out.empty()) out += "; ";
    out += p;
  }
  return out;
}

auto Finish(PolicyConfirm* state, ConfirmOutcome* last,
            const std::string& how, const std::string& by,
            std::int64_t now, const std::string& note) -> void {
  if (last != nullptr) {
    *last = ConfirmOutcome{.state = how,
                           .id = state->id,
                           .who = state->who,
                           .summary = state->summary,
                           .comment = state->comment,
                           .ended_by = by,
                           .ended_s = now,
                           .note = note};
  }
  *state = PolicyConfirm{};
}

// What a request says the change went through.
auto FactsOf(const json& j) -> sysconfig::ChangeFacts {
  sysconfig::ChangeFacts facts;
  if (const auto e = j.find("evidence"); e != j.end()) {
    facts = sysconfig::FactsFromJson(*e, facts);
  }
  // The document is the policy whatever a client wrote: this is fd.
  facts.document = "policy";
  const auto comment = Str(j, "comment");
  if (!comment.empty()) facts.comment = comment;
  return facts;
}

}  // namespace

auto ParseConfirmRequest(std::string_view payload)
    -> std::expected<ConfirmRequest, std::string> {
  ConfirmRequest out;
  const auto first = payload.find_first_not_of(" \t\r\n");
  if (first == std::string_view::npos || payload[first] != '{') {
    // The form every client before 0.17 sends.
    const auto m = ParseMinutes(payload);
    if (!m || !InWindowRange(*m)) {
      return std::unexpected(WindowError(payload));
    }
    out.minutes = *m;
    return out;
  }
  if (payload.size() > kMaxSourceBytes + 65536) {
    return std::unexpected(
        "the request carries more than 8 MiB of policy source");
  }
  const auto j = json::parse(payload, nullptr, false);
  if (j.is_discarded() || !j.is_object()) {
    return std::unexpected(
        "the payload is neither a number of minutes nor a JSON object");
  }
  const auto m = j.find("minutes");
  if (m == j.end() || !m->is_number_integer()) {
    return std::unexpected("the payload has no whole number `minutes`");
  }
  out.minutes = m->get<int>();
  if (!InWindowRange(out.minutes)) {
    return std::unexpected(WindowError(std::to_string(out.minutes)));
  }
  out.who = Str(j, "who");
  out.from = Str(j, "from");
  out.summary = Str(j, "summary");
  out.id = Str(j, "id");
  std::size_t bytes = 0;
  if (const auto f = j.find("files"); f != j.end()) {
    if (!f->is_object()) {
      return std::unexpected("`files` is an object of path to text");
    }
    for (const auto& [path, text] : f->items()) {
      if (!text.is_string()) {
        return std::unexpected(
            std::format("`files`: the text of {} is not a string", path));
      }
      out.files.emplace_back(path, text.get<std::string>());
      bytes += out.files.back().second.size();
      if (out.files.back().second.size() > policy::kMaxFileBytes) {
        return std::unexpected(std::format(
            "{} is {} bytes: a policy file is at most {}", path,
            out.files.back().second.size(), policy::kMaxFileBytes));
      }
    }
  }
  if (const auto r = j.find("remove"); r != j.end()) {
    if (!r->is_array()) {
      return std::unexpected("`remove` is a list of paths");
    }
    for (const auto& p : *r) {
      if (!p.is_string()) {
        return std::unexpected("`remove` is a list of paths");
      }
      out.remove.push_back(p.get<std::string>());
    }
  }
  if (const auto b = j.find("before"); b != j.end()) {
    if (!b->is_object()) {
      return std::unexpected("`before` is an object of path to text");
    }
    for (const auto& [path, text] : b->items()) {
      if (text.is_null()) {
        out.before.emplace_back(path, std::nullopt);
      } else if (text.is_string()) {
        out.before.emplace_back(path, text.get<std::string>());
        bytes += out.before.back().second->size();
      } else {
        return std::unexpected(std::format(
            "`before`: the text of {} is neither a string nor null",
            path));
      }
    }
  }
  if (bytes > kMaxSourceBytes) {
    return std::unexpected(
        "the request carries more than 8 MiB of policy source");
  }
  out.facts = FactsOf(j);
  out.source = Str(j, "source");
  return out;
}

auto ParsePlainRequest(std::string_view payload) -> sysconfig::ChangeFacts {
  const auto j = json::parse(payload, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return {};
  return FactsOf(j);
}

auto IsRestoreRequest(std::string_view payload) -> bool {
  const auto j = json::parse(payload, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return false;
  const auto it = j.find("restore");
  return it != j.end() && it->is_boolean() && it->get<bool>();
}

auto RulesRefusal(const ConfirmDeps& deps, const sysconfig::ChangeFacts& facts)
    -> std::optional<json> {
  if (!deps.rules) return std::nullopt;
  const auto no = sysconfig::JudgeChange(deps.rules(), facts);
  if (!no) return std::nullopt;
  return json{{"error", no->message},
              {"rule", no->rule},
              {"hint", no->hint},
              {"stage", "rules"}};
}

auto ParseExtendRequest(std::string_view payload)
    -> std::expected<std::pair<int, std::string>, std::string> {
  const auto first = payload.find_first_not_of(" \t\r\n");
  if (first != std::string_view::npos && payload[first] == '{') {
    const auto j = json::parse(payload, nullptr, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("minutes") ||
        !j["minutes"].is_number_integer()) {
      return std::unexpected("the payload has no whole number `minutes`");
    }
    const int m = j["minutes"].get<int>();
    if (!InWindowRange(m)) {
      return std::unexpected(WindowError(std::to_string(m)));
    }
    return std::pair{m, Str(j, "who")};
  }
  const auto m = ParseMinutes(payload);
  if (!m || !InWindowRange(*m)) return std::unexpected(WindowError(payload));
  return std::pair{*m, std::string()};
}

auto ParseWho(std::string_view payload) -> std::string {
  const auto j = json::parse(payload, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return {};
  return Str(j, "who");
}

namespace {

auto NormalRoot(std::string_view source_root) -> std::filesystem::path {
  std::string root_text(source_root);
  while (root_text.size() > 1 && root_text.back() == '/') {
    root_text.pop_back();
  }
  return std::filesystem::path{root_text}.lexically_normal();
}

// An absolute path said exactly: no `.`, no `..`, nothing that
// normalising would change, no NUL.
auto ExactPath(std::string_view path) -> bool {
  if (path.empty() || path.front() != '/') return false;
  if (path.find('\0') != std::string_view::npos) return false;
  const std::filesystem::path p{std::string(path)};
  if (p.lexically_normal().string() != path) return false;
  for (const auto& part : p) {
    if (part == "." || part == "..") return false;
  }
  return true;
}

}  // namespace

auto IsPolicySourceRoot(std::string_view source_root,
                        std::string_view source,
                        std::string_view policy_dir) -> bool {
  if (source_root.empty() || !ExactPath(source)) return false;
  const std::filesystem::path p{std::string(source)};
  const auto root = NormalRoot(source_root);
  if (p.parent_path() != root) return false;
  if (!policy_dir.empty() && p.filename() == policy_dir) return true;
  const auto stem = p.stem().string();
  return p.extension() == ".fw" && !stem.empty() && stem.front() != '.';
}

auto IsPolicySourcePath(std::string_view source_root,
                        std::string_view path,
                        std::string_view policy_dir) -> bool {
  namespace fs = std::filesystem;
  if (source_root.empty() || path.empty() || path.front() != '/') {
    return false;
  }
  if (path.find('\0') != std::string_view::npos) return false;
  const fs::path p{std::string(path)};
  // Said exactly, or not at all: a path that needs normalising is a
  // path somebody built by hand.
  if (p.lexically_normal().string() != path) return false;
  for (const auto& part : p) {
    if (part == "." || part == "..") return false;
  }
  std::string root_text(source_root);
  while (root_text.size() > 1 && root_text.back() == '/') {
    root_text.pop_back();
  }
  const auto root = fs::path{root_text}.lexically_normal();
  const auto parent = p.parent_path();
  const auto ext = p.extension().string();
  const auto stem = p.stem().string();
  if (stem.empty() || stem.front() == '.') return false;
  if (parent == root) return ext == ".fw";
  if (parent == root / "tests") return ext == ".pkt";
  // A policy directory's own files, by their names in it.
  if (!policy_dir.empty()) {
    const auto dir = root / std::string(policy_dir);
    const auto rel = p.lexically_relative(dir);
    if (!rel.empty() && *rel.begin() != ".." &&
        p.string().starts_with(dir.string() + "/")) {
      return policy::IsPolicyFileName(rel.generic_string());
    }
  }
  return false;
}

auto PolicyPathStaysInside(std::string_view source_root,
                           std::string_view path,
                           std::string_view policy_dir) -> bool {
  namespace fs = std::filesystem;
  const auto root = fs::path{NormalRoot(source_root)};
  const fs::path p{std::string(path)};
  const auto dir = root / std::string(policy_dir);
  const bool in_dir = !policy_dir.empty() &&
                      p.string().starts_with(dir.string() + "/");
  const auto base = in_dir ? dir : root;
  std::error_code ec;
  const auto real_base = fs::weakly_canonical(base, ec);
  if (ec) return false;
  auto under = [&](const fs::path& real) {
    const auto rel = real.lexically_relative(real_base);
    return !rel.empty() && *rel.begin() != ".." && *rel.begin() != ".";
  };
  // Each link on the way, a dangling one too, followed by itself:
  // `weakly_canonical` stops at the first part that does not exist.
  fs::path at = base;
  for (const auto& part : p.lexically_relative(base)) {
    at /= part;
    if (!fs::is_symlink(fs::symlink_status(at, ec))) continue;
    auto target = fs::read_symlink(at, ec);
    if (ec) return false;
    if (target.is_relative()) target = at.parent_path() / target;
    const auto real = fs::weakly_canonical(target, ec);
    if (ec || !under(real)) return false;
  }
  const auto real = fs::weakly_canonical(p, ec);
  return !ec && under(real);
}

auto ReadSourceFile(const std::string& path) -> std::optional<std::string> {
  std::ifstream in(path, std::ios::in | std::ios::binary);
  if (!in) return std::nullopt;
  return std::string((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
}

auto WriteSourceFile(const std::string& path, const std::string& text)
    -> std::string {
  namespace fs = std::filesystem;
  std::error_code ec;
  const fs::path target(path);
  fs::create_directories(target.parent_path(), ec);
  struct stat was{};
  const bool existed = ::stat(path.c_str(), &was) == 0;
  const std::string tmp =
      std::format("{}.f-new.{}", path, static_cast<long>(::getpid()));
  {
    std::ofstream out(tmp, std::ios::out | std::ios::binary |
                               std::ios::trunc);
    if (!out) return std::strerror(errno);
    out << text;
    out.flush();
    if (!out) {
      const std::string why = std::strerror(errno);
      ::unlink(tmp.c_str());
      return why;
    }
  }
  // The file a reader opens next has the owner and mode the old one
  // had: a policy readable by the console's group stays readable.
  ::chmod(tmp.c_str(), existed ? (was.st_mode & 07777) : 0644);
  if (existed) (void)::chown(tmp.c_str(), was.st_uid, was.st_gid);
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    const std::string why = std::strerror(errno);
    ::unlink(tmp.c_str());
    return why;
  }
  return {};
}

auto RemoveSourceFile(const std::string& path, std::string_view stop_at)
    -> std::string {
  if (::unlink(path.c_str()) != 0 && errno != ENOENT) {
    return std::strerror(errno);
  }
  // A policy directory's last file taken away takes the directory: a
  // revert of a split leaves no empty `policy/zones/` behind. `rmdir`
  // removes only what is empty.
  namespace fs = std::filesystem;
  const fs::path p(path);
  if (!stop_at.empty()) {
    const fs::path stop{NormalRoot(stop_at)};
    for (auto d = p.parent_path(); d != stop && d.has_relative_path();
         d = d.parent_path()) {
      const auto rel = d.lexically_relative(stop);
      if (rel.empty() || *rel.begin() == ".." || *rel.begin() == ".") break;
      if (::rmdir(d.c_str()) != 0) break;
    }
    return {};
  }
  const auto parent = p.parent_path();
  if (parent.filename() == policy::kZonesDir) {
    ::rmdir(parent.c_str());
    ::rmdir(parent.parent_path().c_str());
  } else if (p.filename() == policy::kMainFile) {
    ::rmdir(parent.c_str());
  }
  return {};
}

auto ApplyConfirmed(PolicyConfirm* state, ConfirmOutcome* last,
                    const ConfirmDeps& deps, const ConfirmRequest& req)
    -> json {
  (void)last;
  if (!InWindowRange(req.minutes)) {
    return Err(WindowError(std::to_string(req.minutes)));
  }
  // The box's rules, before a file is touched.
  {
    auto facts = req.facts;
    facts.confirmed = true;
    facts.minutes = req.minutes;
    if (auto no = RulesRefusal(deps, facts)) return *no;
  }
  for (const auto& [path, _] : req.files) {
    if (!IsPolicySourcePath(deps.source_root, path, deps.policy_dir)) {
      return Err(std::format(
          "{} is not a file of this box's policy (a .fw file in {} or "
          "its policy directory, or a .pkt file in its tests/); nothing "
          "was changed",
          path, deps.source_root.empty() ? "<no source configured>"
                                         : deps.source_root));
    }
    if (!PolicyPathStaysInside(deps.source_root, path, deps.policy_dir)) {
      return Err(std::format(
          "{} is behind a link out of the policy's directory, and fd "
          "writes no file there; nothing was changed",
          path));
    }
  }
  for (const auto& path : req.remove) {
    if (!IsPolicySourcePath(deps.source_root, path, deps.policy_dir) ||
        !PolicyPathStaysInside(deps.source_root, path, deps.policy_dir)) {
      return Err(std::format(
          "{} is not a file of this box's policy; nothing was changed",
          path));
    }
  }
  for (const auto& [path, _] : req.before) {
    if (!IsPolicySourcePath(deps.source_root, path, deps.policy_dir)) {
      return Err(std::format(
          "{} is not a file of this box's policy; nothing was changed",
          path));
    }
  }
  // A change of the source itself: one file to the policy directory or
  // back, and nothing else.
  const bool switching = !req.source.empty() && req.source != deps.source;
  if (switching) {
    if (!IsPolicySourceRoot(deps.source_root, req.source, deps.policy_dir)) {
      return Err(std::format(
          "{} cannot be this box's policy: it is a .fw file in {} or its "
          "policy directory {}/{}; nothing was changed",
          req.source, deps.source_root, deps.source_root, deps.policy_dir));
    }
    if (!deps.set_source) {
      return Err("this fd cannot switch its policy source; nothing was "
                 "changed");
    }
  }

  // The version to go back to is decided BEFORE the reload, and an
  // already-open window keeps its original target: the way back is the
  // last policy someone confirmed, not the most recent unconfirmed
  // one. Reloading twice inside a window and reverting to the first of
  // the two would revert to something nobody had ever approved.
  const std::string revert_to =
      state->armed ? state->revert_to : deps.current_version();
  if (revert_to.empty()) {
    return Err("this box is not running a bundle from the compiled "
               "directory, so there is nothing to revert to");
  }

  // The files as they are now, before anything of this request is
  // written. What the client says they were (`before`) wins: it
  // changed them itself, so what is on disk is already the change.
  SourceSnapshot snapshot = req.before;
  SourceSnapshot written;
  for (const auto& [path, _] : req.files) {
    auto was = deps.read_file(path);
    if (!HasEntry(snapshot, path)) snapshot.emplace_back(path, was);
    written.emplace_back(path, std::move(was));
  }
  for (const auto& path : req.remove) {
    auto was = deps.read_file(path);
    if (!HasEntry(snapshot, path)) snapshot.emplace_back(path, was);
    written.emplace_back(path, std::move(was));
  }

  auto undo_writes = [&](std::size_t n) {
    SourceSnapshot part(written.begin(),
                        written.begin() + static_cast<long>(n));
    return Restore(part, deps);
  };
  std::size_t n = 0;
  for (const auto& [path, text] : req.files) {
    if (const auto why = deps.write_file(path, text); !why.empty()) {
      const auto undone = undo_writes(n);
      return Err(std::format(
          "could not write {}: {}. Nothing was applied{}", path, why,
          undone.second.empty()
              ? std::string()
              : "; AND could not put back: " + Joined(undone.second)));
    }
    ++n;
  }
  for (const auto& path : req.remove) {
    if (const auto why = deps.remove_file(path); !why.empty()) {
      const auto undone = undo_writes(n);
      return Err(std::format(
          "could not remove {}: {}. Nothing was applied{}", path, why,
          undone.second.empty()
              ? std::string()
              : "; AND could not put back: " + Joined(undone.second)));
    }
    ++n;
  }
  if (!written.empty() && deps.source_changed) deps.source_changed();
  // The source after the files: the watcher looks at a directory that
  // is complete.
  const std::string old_source = deps.source;
  if (switching) {
    if (const auto why = deps.set_source(req.source); !why.empty()) {
      const auto undone = Restore(written, deps);
      return Err(std::format(
          "could not make {} the policy source: {}. Nothing was "
          "applied{}",
          req.source, why,
          undone.second.empty()
              ? std::string()
              : "; AND could not put back: " + Joined(undone.second)));
    }
  }

  auto r = deps.reload();
  if (!r) {
    if (switching) (void)deps.set_source(old_source);
    // Nothing was installed, so nothing is armed. An operator who
    // sees a compile error must not also be left holding a timer, or
    // a file that holds the text that did not compile.
    auto reply = json::parse(r.error(), nullptr, false);
    if (reply.is_discarded() || !reply.is_object()) {
      reply = Err(r.error());
    }
    if (!written.empty()) {
      const auto undone = Restore(written, deps);
      reply["source_restored"] = undone.second.empty();
      if (!undone.second.empty()) {
        reply["error"] = reply.value("error", std::string()) +
                         ". The source could NOT be put back: " +
                         Joined(undone.second);
      }
    }
    return reply;
  }

  const bool was_armed = state->armed;
  state->armed = true;
  state->revert_to = revert_to;
  // The bundle DIRECTORY, read back after the swap: `revert_to` is a
  // directory, and a pending version that could not be compared
  // against it is worse than no version at all.
  state->pending = deps.current_version();
  if (state->pending.empty()) state->pending = r->version;
  state->window_s = static_cast<std::int64_t>(req.minutes) * 60;
  const auto now = deps.now_s();
  state->deadline_s = now + state->window_s;
  if (switching && state->restore_source.empty()) {
    state->restore_source = old_source;
  }
  if (!was_armed) {
    state->applied_s = now;
    state->restore = std::move(snapshot);
    state->who = req.who;
    state->from = req.from;
    state->summary = req.summary;
    state->id = req.id;
    state->comment = req.facts.comment;
    state->override_reason =
        req.facts.override_tests ? req.facts.reason : std::string();
  } else {
    // A second apply inside the window: more files may be on the way
    // back, and none that already is gets a newer "before".
    for (auto& e : snapshot) {
      if (!HasEntry(state->restore, e.first)) {
        state->restore.push_back(std::move(e));
      }
    }
    if (!req.who.empty()) state->who = req.who;
    if (!req.from.empty()) state->from = req.from;
    if (!req.summary.empty()) state->summary = req.summary;
    if (!req.id.empty()) state->id = req.id;
    if (!req.facts.comment.empty()) state->comment = req.facts.comment;
    if (req.facts.override_tests && !req.facts.reason.empty()) {
      state->override_reason = req.facts.reason;
    }
  }
  json out = {
      {"status", "reloaded"},
      {"version", state->pending},
      {"program_updated", r->program_updated},
      {"confirm_required", true},
      {"revert_to", revert_to},
      {"window_s", state->window_s},
      {"restores_source", !state->restore.empty()},
  };
  if (switching) out["source"] = req.source;
  if (!state->who.empty()) out["who"] = state->who;
  if (!state->id.empty()) out["id"] = state->id;
  // The client changed the files itself and the watcher is running:
  // its edit may have been loaded before this request, and then the
  // way back recorded above already is the change.
  if (req.files.empty() && !req.before.empty() && deps.autoreload &&
      deps.autoreload()) {
    out["warning"] =
        "autoreload is on, so the edited files may have gone live "
        "before this window opened; if they had, the bundle this "
        "window goes back to is the change itself. The source files "
        "still go back to what they were, and the watcher then loads "
        "them";
  }
  return out;
}

auto ConfirmPolicy(PolicyConfirm* state, ConfirmOutcome* last,
                   const ConfirmDeps& deps, const std::string& who)
    -> json {
  if (!state->armed) {
    return Err("no policy is waiting to be confirmed");
  }
  json out = {{"ok", true}, {"confirmed", state->pending}};
  if (!state->who.empty()) out["applied_by"] = state->who;
  if (!state->summary.empty()) out["summary"] = state->summary;
  Finish(state, last, "confirmed", who, deps.now_s(), "");
  return out;
}

auto RevertNow(PolicyConfirm* state, ConfirmOutcome* last,
               const ConfirmDeps& deps, const std::string& who) -> json {
  if (!state->armed) {
    return Err("no policy is waiting to be confirmed, so there is "
               "nothing to revert");
  }
  const std::string back_to = state->revert_to;
  const std::string abandoned = state->pending;
  if (auto rv = deps.revert(back_to); !rv) {
    // Still armed: the deadline tries once more, and `confirm` is
    // still there for an operator who decides to keep it.
    return Err(std::format(
        "REVERT FAILED ({}). This box is still running the unconfirmed "
        "policy {}, and its timer is still running",
        rv.error(), abandoned));
  }
  auto restored = RestoreAll(*state, deps);
  json out = {{"ok", true},
              {"reverted_to", back_to},
              {"abandoned", abandoned},
              {"source_restored", restored.first},
              {"source_errors", restored.second}};
  if (!state->who.empty()) out["applied_by"] = state->who;
  if (!state->summary.empty()) out["summary"] = state->summary;
  Finish(state, last, "reverted", who, deps.now_s(),
         Joined(restored.second));
  return out;
}

auto ExtendConfirm(PolicyConfirm* state, const ConfirmDeps& deps,
                   int minutes, const std::string& who) -> json {
  (void)who;
  if (!state->armed) {
    return Err("no policy is waiting to be confirmed, so there is no "
               "window to extend");
  }
  if (!InWindowRange(minutes)) {
    return Err(WindowError(std::to_string(minutes)));
  }
  if (deps.rules) {
    const auto doc = deps.rules();
    // A rules file in error holds applies back, not the window of one
    // that is already live: the range is then the built-in one.
    if (doc.Ok()) {
      if (const auto no = sysconfig::JudgeWindow(doc, minutes)) {
        return json{{"error", no->message},
                    {"rule", no->rule},
                    {"hint", no->hint},
                    {"stage", "rules"}};
      }
    }
  }
  state->window_s = static_cast<std::int64_t>(minutes) * 60;
  state->deadline_s = deps.now_s() + state->window_s;
  json out = {{"ok", true},
              {"version", state->pending},
              {"revert_to", state->revert_to},
              {"window_s", state->window_s},
              {"revert_in_s", state->window_s}};
  if (!state->who.empty()) out["applied_by"] = state->who;
  return out;
}

auto ConfirmTick(PolicyConfirm* state, ConfirmOutcome* last,
                 const ConfirmDeps& deps)
    -> std::optional<std::pair<bool, std::string>> {
  if (!state->armed || deps.now_s() < state->deadline_s) {
    return std::nullopt;
  }
  const std::string back_to = state->revert_to;
  const std::string abandoned = state->pending;
  // Disarmed first. A revert that throws or fails must not leave a
  // timer that tries again every tick.
  if (auto rv = deps.revert(back_to); !rv) {
    Finish(state, last, "expired", "fd", deps.now_s(),
           "REVERT FAILED: " + rv.error());
    // The box keeps running the unconfirmed policy, which is the only
    // thing left to run. The files are left as they are: they are the
    // text of what is running.
    return std::pair{
        true,
        std::format(
            "policy {} was never confirmed. REVERT FAILED ({}). This "
            "box is still running the unconfirmed policy {}. Fix the "
            "source and reload, or restart fd to fall back to the "
            "last-known-good bundle.",
            abandoned, rv.error(), abandoned)};
  }
  auto restored = RestoreAll(*state, deps);
  Finish(state, last, "expired", "fd", deps.now_s(),
         Joined(restored.second));
  std::string line = std::format(
      "policy {} was never confirmed; reverted to {}", abandoned, back_to);
  if (!restored.first.empty()) {
    line += std::format(", {} source file(s) put back",
                        restored.first.size());
  }
  if (!restored.second.empty()) {
    return std::pair{true,
                     line + "; could NOT put back: " +
                         Joined(restored.second)};
  }
  return std::pair{false, line};
}

auto ConfirmStatus(const PolicyConfirm& state, const ConfirmOutcome& last,
                   std::int64_t now_s, json* status) -> void {
  auto& j = *status;
  // An unconfirmed policy is the most urgent thing `show status` can
  // say, because it is the state with a clock on it.
  j["policy_unconfirmed"] = state.armed;
  if (state.armed) {
    j["policy_pending"] = state.pending;
    j["policy_revert_to"] = state.revert_to;
    j["policy_revert_in_s"] = state.deadline_s - now_s;
    j["policy_window_s"] = state.window_s;
    j["policy_applied_s"] = state.applied_s;
    j["policy_pending_by"] = state.who;
    j["policy_pending_from"] = state.from;
    j["policy_pending_summary"] = state.summary;
    j["policy_pending_id"] = state.id;
    j["policy_pending_comment"] = state.comment;
    j["policy_pending_override"] = state.override_reason;
    j["policy_restores_source"] = !state.restore.empty();
    if (!state.restore_source.empty()) {
      j["policy_restore_source"] = state.restore_source;
    }
  }
  if (!last.state.empty()) {
    j["policy_last_change"] = {{"state", last.state},
                               {"id", last.id},
                               {"who", last.who},
                               {"summary", last.summary},
                               {"comment", last.comment},
                               {"ended_by", last.ended_by},
                               {"ended_s", last.ended_s},
                               {"note", last.note}};
  }
}

}  // namespace f
