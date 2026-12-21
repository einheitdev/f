/// @file policy_check.cc
/// @brief The diff, the check and the tests of a policy text. See
/// policy_check.h.

#include "adapters/fw/policy_check.h"

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <sstream>

#include "f/sha256.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace fs = std::filesystem;

auto ReadFile(const fs::path& p) -> std::string {
  std::ifstream f(p, std::ios::binary);
  if (!f) return {};
  std::ostringstream out;
  out << f.rdbuf();
  return out.str();
}

auto WriteFile(const fs::path& p, const std::string& text) -> bool {
  std::error_code ec;
  fs::create_directories(p.parent_path(), ec);
  std::ofstream f(p, std::ios::binary | std::ios::trunc);
  if (!f) return false;
  f << text;
  return f.good();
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

/// A scratch directory no other check of this process is using.
auto ScratchFor(const PolicyTools& tools, const char* what,
                const std::string& text) -> fs::path {
  return fs::path(tools.scratch_dir) /
         std::format("{}-{}-{}", what, ::getpid(),
                     std::hash<std::string>{}(text) % 1000000);
}

}  // namespace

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
      // A policy directory's: `zones/wan.fw:L:C: ...`, or
      // `zones/wan.fw: ...` for a file as a whole.
      if (const auto fw = rest.find(".fw:"); fw != std::string_view::npos &&
          rest.substr(0, fw + 3).find(' ') == std::string_view::npos) {
        d["file"] = std::string(rest.substr(0, fw + 3));
        rest = rest.substr(fw + 4);
        if (!rest.empty() && rest.front() == ' ') {
          d["message"] = std::string(Trim(rest));
          break;
        }
        d["message"] = std::string(rest);
      }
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

auto DiffSummary(std::string_view a, std::string_view b) -> json {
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

auto DiffText(const json& diff) -> std::string {
  std::string out;
  for (const auto& r : diff.value("rows", json::array())) {
    const auto kind = r.value("kind", std::string());
    if (kind == "gap") {
      out += "...\n";
      continue;
    }
    const bool moved = r.value("moved", false);
    const char mark = kind == "add"   ? (moved ? '~' : '+')
                      : kind == "del" ? (moved ? '~' : '-')
                                      : ' ';
    const int line = kind == "del" ? r.value("a", 0) : r.value("b", 0);
    out += std::format("{} {:>4}  {}\n", mark, line,
                       r.value("text", std::string()));
  }
  return out;
}

auto ListPolicyTests(const std::string& dir) -> PolicyTests {
  PolicyTests out;
  std::error_code ec;
  if (!fs::is_directory(dir, ec)) return out;
  for (const auto& e : fs::directory_iterator(dir, ec)) {
    if (!e.is_regular_file() || e.path().extension() != ".pkt") continue;
    out.emplace_back(e.path().filename().string(), ReadFile(e.path()));
  }
  std::sort(out.begin(), out.end());
  return out;
}

auto CheckDiagnostics(int rc, std::string_view output) -> json {
  auto all = ParseDiagnostics(output);
  if (rc != 0) return all;
  json warnings = json::array();
  for (auto& d : all) {
    if (d.value("severity", "") == "warning") warnings.push_back(d);
  }
  return warnings;
}

auto CheckPolicyText(const PolicyTools& tools, const std::string& text)
    -> json {
  const auto dir = ScratchFor(tools, "check", text);
  const auto probe = dir / tools.file_name;
  if (!WriteFile(probe, text)) {
    return {{"ok", false},
            {"ran", false},
            {"diagnostics",
             json::array({{{"line", 0}, {"col", 0}, {"severity", "error"},
                           {"message", "the check copy could not be "
                                       "written under " +
                                           tools.scratch_dir},
                           {"suggestions", json::array()}}})},
            {"raw", ""}};
  }
  const auto r = tools.run({tools.fwl, "check", probe.string()});
  std::error_code ec;
  fs::remove_all(dir, ec);
  json diags = CheckDiagnostics(r.rc, r.out);
  if (r.rc != 0 && diags.empty()) {
    diags.push_back({{"line", 0}, {"col", 0}, {"severity", "error"},
                     {"message", std::format("`{} check` failed (exit {}) "
                                             "and said nothing",
                                             tools.fwl, r.rc)},
                     {"suggestions", json::array()}});
  }
  return {{"ok", r.rc == 0},
          {"ran", true},
          {"diagnostics", std::move(diags)},
          {"raw", r.out}};
}

auto TestPolicyText(const PolicyTools& tools, const std::string& text,
                    const PolicyTests& tests) -> json {
  if (tests.empty()) {
    return {{"state", "none"}, {"passed", 0}, {"total", 0},
            {"cases", json::array()}, {"raw", ""}};
  }
  const auto dir = ScratchFor(tools, "test", text);
  bool ok = WriteFile(dir / tools.file_name, text);
  for (const auto& [file, body] : tests) {
    ok = ok && WriteFile(dir / "tests" / file, body);
  }
  json out;
  if (!ok) {
    out = {{"state", "error"}, {"passed", 0}, {"total", 0},
           {"cases", json::array()},
           {"raw", "the test copy could not be written"}};
  } else {
    const auto r = tools.run({tools.fwl, "test", "--source",
                              (dir / tools.file_name).string(),
                              (dir / "tests").string()});
    out = ParseTestOutput(r.rc, r.out);
  }
  std::error_code ec;
  fs::remove_all(dir, ec);
  return out;
}

namespace {

// A copy of a policy directory under the scratch directory.
auto WriteCopy(const fs::path& dir, const ::f::policy::PolicyFiles& files)
    -> bool {
  std::error_code ec;
  fs::remove_all(dir, ec);
  for (const auto& f : files) {
    if (!::f::policy::IsPolicyFileName(f.name)) return false;
    if (!WriteFile(dir / f.name, f.text)) return false;
  }
  return true;
}

}  // namespace

auto InterpretPolicy(const PolicyTools& tools,
                     const ::f::policy::PolicyFiles& files, bool directory,
                     const std::string& case_text,
                     const std::vector<std::string>& args) -> ToolResult {
  const auto scratch = ScratchFor(tools, "interpret",
                                  ::f::policy::PolicyText(files) + case_text);
  std::error_code ec;
  fs::create_directories(scratch, ec);
  const auto pkt = scratch / "packet.pkt";
  fs::path policy = scratch / "policy";
  bool ok = WriteFile(pkt, case_text);
  if (directory) {
    ok = ok && WriteCopy(policy, files);
  } else {
    policy = scratch / tools.file_name;
    ok = ok && !files.empty() && WriteFile(policy, files.front().text);
  }
  if (!ok) {
    fs::remove_all(scratch, ec);
    return {.rc = -1,
            .out = "the copy of the policy and the packet could not be "
                   "written under " + tools.scratch_dir};
  }
  std::vector<std::string> argv = {tools.fwl, "interpret", policy.string(),
                                   pkt.string()};
  argv.insert(argv.end(), args.begin(), args.end());
  auto r = tools.run(argv);
  fs::remove_all(scratch, ec);
  return r;
}

auto CheckPolicyFiles(const PolicyTools& tools,
                      const ::f::policy::PolicyFiles& files) -> json {
  const auto scratch = ScratchFor(tools, "checkdir",
                                  ::f::policy::PolicyText(files));
  const auto dir = scratch / "policy";
  if (!WriteCopy(dir, files)) {
    std::error_code ec;
    fs::remove_all(scratch, ec);
    return {{"ok", false},
            {"ran", false},
            {"diagnostics",
             json::array({{{"line", 0}, {"col", 0}, {"severity", "error"},
                           {"message", "the check copy of the policy "
                                       "directory could not be written "
                                       "under " + tools.scratch_dir},
                           {"suggestions", json::array()}}})},
            {"raw", ""}};
  }
  const auto r = tools.run({tools.fwl, "check", dir.string()});
  std::error_code ec;
  fs::remove_all(scratch, ec);
  // Warnings name their file too.
  json diags = CheckDiagnostics(r.rc, r.out);
  if (r.rc != 0 && diags.empty()) {
    diags.push_back({{"line", 0}, {"col", 0}, {"severity", "error"},
                     {"message", std::format("`{} check` failed (exit {}) "
                                             "and said nothing",
                                             tools.fwl, r.rc)},
                     {"suggestions", json::array()}});
  }
  return {{"ok", r.rc == 0},
          {"ran", true},
          {"diagnostics", std::move(diags)},
          {"raw", r.out}};
}

auto TestPolicyFiles(const PolicyTools& tools,
                     const ::f::policy::PolicyFiles& files,
                     const PolicyTests& tests) -> json {
  if (tests.empty()) {
    return {{"state", "none"}, {"passed", 0}, {"total", 0},
            {"cases", json::array()}, {"raw", ""}};
  }
  const auto scratch = ScratchFor(tools, "testdir",
                                  ::f::policy::PolicyText(files));
  bool ok = WriteCopy(scratch / "policy", files);
  for (const auto& [file, body] : tests) {
    ok = ok && WriteFile(scratch / "tests" / file, body);
  }
  json out;
  if (!ok) {
    out = {{"state", "error"}, {"passed", 0}, {"total", 0},
           {"cases", json::array()},
           {"raw", "the test copy could not be written"}};
  } else {
    const auto r = tools.run({tools.fwl, "test", "--source",
                              (scratch / "policy").string(),
                              (scratch / "tests").string()});
    out = ParseTestOutput(r.rc, r.out);
  }
  std::error_code ec;
  fs::remove_all(scratch, ec);
  return out;
}

auto ApplyRefusal(const json& check, const json& test, bool force_tests)
    -> std::string {
  if (!check.value("ok", false)) return "the candidate does not compile";
  const auto state = test.value("state", std::string());
  if (!force_tests && (state == "fail" || state == "error")) {
    return "the candidate fails its tests";
  }
  return {};
}

}  // namespace einheit::adapters::fw
