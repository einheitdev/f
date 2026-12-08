/// @file files.cc
/// @brief A policy directory, assembled. See f/policy/files.h.

#include "f/policy/files.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <optional>
#include <regex>
#include <set>
#include <sstream>

namespace f::policy {
namespace {

namespace fs = std::filesystem;

// `text` as lines that keep their `\n`, as the parser counts lines.
auto CutLines(std::string_view text) -> std::vector<std::string> {
  std::vector<std::string> out;
  size_t at = 0;
  while (at < text.size()) {
    const auto nl = text.find('\n', at);
    if (nl == std::string_view::npos) {
      out.emplace_back(text.substr(at));
      break;
    }
    out.emplace_back(text.substr(at, nl - at + 1));
    at = nl + 1;
  }
  return out;
}

auto Trimmed(std::string_view s) -> std::string_view {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' ||
                        s.back() == ' ' || s.back() == '\t')) {
    s.remove_suffix(1);
  }
  return s;
}

auto IsComment(std::string_view line) -> bool {
  return Trimmed(line).starts_with("#");
}

auto IsBlank(std::string_view line) -> bool { return Trimmed(line).empty(); }

// The zone of a block's first line, or empty.
auto HookZone(std::string_view line) -> std::string {
  static const std::regex kHook(
      R"(^[ \t]*@(xdp|tc_ingress|tc_egress)[ \t]*\([ \t]*)"
      R"(([a-z_][a-z0-9_]{0,63})[ \t]*\))");
  std::match_results<std::string_view::const_iterator> m;
  if (!std::regex_search(line.begin(), line.end(), m, kHook)) return {};
  return m[2].str();
}

auto Find(const PolicyFiles& files, std::string_view name)
    -> const PolicyFile* {
  for (const auto& f : files) {
    if (f.name == name) return &f;
  }
  return nullptr;
}

auto ReadAll(const fs::path& p) -> std::optional<std::string> {
  std::ifstream in(p, std::ios::binary);
  if (!in) return std::nullopt;
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

// Which lines of `b` are lines of `a` kept by an edit: for each line of
// `b`, the index of the line of `a` it is, or -1 for a new one. The
// longest common subsequence, after what is the same at both ends.
auto KeptLines(const std::vector<std::string>& a,
               const std::vector<std::string>& b) -> std::vector<int> {
  std::vector<int> out(b.size(), -1);
  size_t head = 0;
  while (head < a.size() && head < b.size() && a[head] == b[head]) {
    out[head] = static_cast<int>(head);
    ++head;
  }
  size_t tail = 0;
  while (tail < a.size() - head && tail < b.size() - head &&
         a[a.size() - 1 - tail] == b[b.size() - 1 - tail]) {
    out[b.size() - 1 - tail] = static_cast<int>(a.size() - 1 - tail);
    ++tail;
  }
  const size_t n = a.size() - head - tail;
  const size_t m = b.size() - head - tail;
  if (n == 0 || m == 0) return out;
  // An edit of a policy changes a few lines of a few hundred; a text
  // replaced whole is matched no further than its ends.
  if (n * m > 16'000'000) return out;
  std::vector<std::vector<uint32_t>> lcs(n + 1,
                                         std::vector<uint32_t>(m + 1, 0));
  for (size_t i = n; i-- > 0;) {
    for (size_t j = m; j-- > 0;) {
      lcs[i][j] = a[head + i] == b[head + j]
                      ? lcs[i + 1][j + 1] + 1
                      : std::max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }
  size_t i = 0, j = 0;
  while (i < n && j < m) {
    if (a[head + i] == b[head + j]) {
      out[head + j] = static_cast<int>(head + i);
      ++i;
      ++j;
    } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
      ++i;
    } else {
      ++j;
    }
  }
  return out;
}

}  // namespace

auto IsZoneName(std::string_view zone) -> bool {
  if (zone.empty() || zone.size() > 64) return false;
  if (!(std::islower(static_cast<unsigned char>(zone[0])) != 0 ||
        zone[0] == '_')) {
    return false;
  }
  return std::all_of(zone.begin(), zone.end(), [](unsigned char c) {
    return std::islower(c) != 0 || std::isdigit(c) != 0 || c == '_';
  });
}

auto ZoneFileName(std::string_view zone) -> std::string {
  return std::format("{}/{}.fw", kZonesDir, zone);
}

auto ZoneOfFile(std::string_view name) -> std::string {
  const std::string prefix = std::string(kZonesDir) + "/";
  if (!name.starts_with(prefix) || !name.ends_with(".fw")) return {};
  const auto zone = name.substr(prefix.size(),
                                name.size() - prefix.size() - 3);
  return IsZoneName(zone) ? std::string(zone) : std::string();
}

auto IsPolicyFileName(std::string_view name) -> bool {
  return name == kMainFile || !ZoneOfFile(name).empty();
}

auto DeclaredZones(std::string_view main) -> std::vector<std::string> {
  static const std::regex kDecl(
      R"(^[ \t]*(zone|endpoints)[ \t]+([a-z_][a-z0-9_]{0,63})\b)");
  std::vector<std::string> out;
  for (const auto& line : CutLines(main)) {
    std::smatch m;
    if (std::regex_search(line, m, kDecl) &&
        std::find(out.begin(), out.end(), m[2].str()) == out.end()) {
      out.push_back(m[2].str());
    }
  }
  return out;
}

auto OrderFiles(const PolicyFiles& files)
    -> std::expected<PolicyFiles, std::string> {
  std::set<std::string> names;
  for (const auto& f : files) {
    if (!IsPolicyFileName(f.name)) {
      return std::unexpected(std::format(
          "{} is not a file of a policy directory: it holds {} and "
          "{}/<zone>.fw, one per zone, and nothing else",
          f.name, kMainFile, kZonesDir));
    }
    if (!names.insert(f.name).second) {
      return std::unexpected(std::format("{} is named twice", f.name));
    }
  }
  const auto* main = Find(files, kMainFile);
  if (main == nullptr) {
    return std::unexpected(std::format(
        "there is no {}: a policy directory has one, with the zones' "
        "declarations, the tables and the helpers",
        kMainFile));
  }
  const auto declared = DeclaredZones(main->text);
  std::vector<std::string> stray;
  for (const auto& f : files) {
    const auto zone = ZoneOfFile(f.name);
    if (!zone.empty() &&
        std::find(declared.begin(), declared.end(), zone) ==
            declared.end()) {
      stray.push_back(zone);
    }
  }
  std::sort(stray.begin(), stray.end());
  if (!stray.empty() && !declared.empty()) {
    return std::unexpected(std::format(
        "{} declares no zone {}: a zone file's zone is declared in {} "
        "(`zone {} = [...]` or `endpoints {}`), and the declarations' "
        "order is the files' order",
        kMainFile, stray.front(), kMainFile, stray.front(), stray.front()));
  }
  if (stray.size() > 1) {
    return std::unexpected(std::format(
        "{} declares no zone, so the policy is the one block of an "
        "interface; {} and {} are two. Declare the zones in {}",
        kMainFile, ZoneFileName(stray[0]), ZoneFileName(stray[1]),
        kMainFile));
  }
  PolicyFiles out{*main};
  for (const auto& zone : declared) {
    if (const auto* f = Find(files, ZoneFileName(zone))) out.push_back(*f);
  }
  for (const auto& zone : stray) {
    out.push_back(*Find(files, ZoneFileName(zone)));
  }
  return out;
}

auto Assembled::Locate(int line) const -> std::pair<std::string, int> {
  const Segment* last = nullptr;
  for (const auto& s : segments) {
    if (s.lines == 0) continue;
    if (line >= s.first_line && line < s.first_line + s.lines) {
      return {s.name, line - s.first_line + 1};
    }
    last = &s;
  }
  if (last == nullptr) return {std::string(kMainFile), line};
  return {last->name, line - last->first_line + 1};
}

auto Assembled::LineOf(std::string_view name, int line) const -> int {
  for (const auto& s : segments) {
    if (s.name == name && line >= 1 && line <= std::max(s.lines, 1)) {
      return s.first_line + line - 1;
    }
  }
  return 0;
}

auto Assemble(const PolicyFiles& files)
    -> std::expected<Assembled, std::string> {
  auto ordered = OrderFiles(files);
  if (!ordered) return std::unexpected(ordered.error());
  size_t total = 0;
  for (const auto& f : *ordered) {
    if (f.text.size() > kMaxFileBytes) {
      return std::unexpected(std::format(
          "{} is {} bytes: a policy file is at most {} bytes", f.name,
          f.text.size(), kMaxFileBytes));
    }
    total += f.text.size();
  }
  if (total > kMaxPolicyBytes) {
    return std::unexpected(std::format(
        "the policy is {} bytes: at most {} in all", total,
        kMaxPolicyBytes));
  }
  Assembled out;
  int line = 1;
  for (size_t i = 0; i < ordered->size(); ++i) {
    std::string text = (*ordered)[i].text;
    if (!text.empty() && text.back() != '\n' && i + 1 < ordered->size()) {
      text.push_back('\n');
    }
    const int n = static_cast<int>(CutLines(text).size());
    out.segments.push_back({(*ordered)[i].name, line, n});
    out.text += text;
    line += n;
  }
  return out;
}

auto IsPolicyDir(const std::string& path) -> bool {
  std::error_code ec;
  return !path.empty() && fs::is_directory(path, ec);
}

auto ReadPolicyDir(const std::string& dir)
    -> std::expected<PolicyFiles, std::string> {
  std::error_code ec;
  if (!fs::is_directory(dir, ec)) {
    return std::unexpected(std::format("{} is not a directory", dir));
  }
  PolicyFiles files;
  size_t total = 0;
  for (auto it = fs::recursive_directory_iterator(dir, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    if (!it->is_regular_file(ec) || it->path().extension() != ".fw") {
      continue;
    }
    const auto name = fs::relative(it->path(), dir, ec).generic_string();
    if (!IsPolicyFileName(name)) {
      return std::unexpected(std::format(
          "{} is not compiled: a policy directory holds {} and "
          "{}/<zone>.fw, one per zone. Move it into one of them, or out "
          "of {}",
          name, kMainFile, kZonesDir, dir));
    }
    const auto size = it->file_size(ec);
    total += size;
    if (size > kMaxFileBytes || total > kMaxPolicyBytes) {
      return std::unexpected(std::format(
          "{} is too large for a policy: at most {} bytes a file, {} in "
          "all",
          name, kMaxFileBytes, kMaxPolicyBytes));
    }
    auto text = ReadAll(it->path());
    if (!text) {
      return std::unexpected(std::format("cannot read {}", name));
    }
    files.push_back({name, std::move(*text)});
  }
  if (ec) {
    return std::unexpected(
        std::format("cannot list {}: {}", dir, ec.message()));
  }
  return OrderFiles(files);
}

auto ReadPolicySource(const std::string& path)
    -> std::expected<PolicyFiles, std::string> {
  if (IsPolicyDir(path)) return ReadPolicyDir(path);
  auto text = ReadAll(path);
  if (!text) return std::unexpected(std::format("cannot read {}", path));
  return PolicyFiles{{fs::path(path).filename().string(), std::move(*text)}};
}

auto PolicyText(const PolicyFiles& files) -> std::string {
  if (files.size() == 1 && !IsPolicyFileName(files.front().name)) {
    return files.front().text;
  }
  auto a = Assemble(files);
  if (a) return a->text;
  // Not a directory's files: one after the other, as they are.
  std::string out;
  for (const auto& f : files) out += f.text;
  return out;
}

auto MapEdit(const PolicyFiles& before, std::string_view after)
    -> std::expected<PolicyFiles, std::string> {
  // Each line of the text as it was, and whose it was.
  std::vector<std::string> old_lines;
  std::vector<std::string> old_owner;
  if (!before.empty()) {
    auto a = Assemble(before);
    if (!a) return std::unexpected(a.error());
    old_lines = CutLines(a->text);
    for (const auto& s : a->segments) {
      for (int k = 0; k < s.lines; ++k) old_owner.push_back(s.name);
    }
  }
  // The edit may leave the last line without a new line where a file
  // had one; compare lines without it.
  auto bare = [](std::vector<std::string> v) {
    for (auto& l : v) {
      if (!l.empty() && l.back() == '\n') l.pop_back();
    }
    return v;
  };
  const auto lines = CutLines(after);
  const auto kept = KeptLines(bare(old_lines), bare(lines));
  auto was = [&](size_t i) -> std::string {
    return kept[i] < 0 ? std::string()
                       : old_owner[static_cast<size_t>(kept[i])];
  };

  // The parts: main.fw, then one per zone from its first block.
  struct Part {
    std::string file;
    size_t hook = 0;
    size_t cut = 0;
  };
  std::vector<Part> parts;
  for (size_t i = 0; i < lines.size(); ++i) {
    const auto zone = HookZone(lines[i]);
    if (zone.empty()) continue;
    const auto file = ZoneFileName(zone);
    if (!parts.empty() && parts.back().file == file) continue;
    for (const auto& p : parts) {
      if (p.file == file) {
        return std::unexpected(std::format(
            "the blocks of zone {} are not together: another zone's block "
            "is between them, and a zone's blocks are one file",
            zone));
      }
    }
    parts.push_back({file, i, i});
  }
  // Where each part starts: in the comments and empty lines between the
  // code above its first block and the block, where its lines were
  // before, else from the comments directly above the block.
  for (size_t k = 0; k < parts.size(); ++k) {
    const size_t floor = k == 0 ? 0 : parts[k - 1].hook + 1;
    const size_t hook = parts[k].hook;
    size_t gap = hook;
    while (gap > floor && (IsBlank(lines[gap - 1]) ||
                           IsComment(lines[gap - 1]))) {
      --gap;
    }
    size_t rule = hook;
    while (rule > gap && IsComment(lines[rule - 1])) --rule;
    const std::string previous =
        k == 0 ? std::string(kMainFile) : parts[k - 1].file;
    size_t lo = gap;
    size_t hi = hook;
    for (size_t i = gap; i < hook; ++i) {
      if (was(i) == previous) lo = i + 1;
    }
    for (size_t i = hook; i-- > gap;) {
      if (was(i) == parts[k].file) hi = i;
    }
    parts[k].cut = lo <= hi ? std::clamp(rule, lo, hi) : rule;
  }
  PolicyFiles out;
  auto take = [&](size_t from, size_t to) {
    std::string text;
    for (size_t i = from; i < to; ++i) text += lines[i];
    return text;
  };
  out.push_back({std::string(kMainFile),
                 take(0, parts.empty() ? lines.size() : parts[0].cut)});
  for (size_t k = 0; k < parts.size(); ++k) {
    const size_t end = k + 1 < parts.size() ? parts[k + 1].cut
                                            : lines.size();
    out.push_back({parts[k].file, take(parts[k].cut, end)});
  }
  // The files have to be the text again, in their order: a zone's block
  // where its declaration's order does not put it cannot be a file.
  auto again = Assemble(out);
  if (!again) return std::unexpected(again.error());
  if (again->text != after) {
    std::string in_text;
    for (const auto& p : parts) {
      in_text += (in_text.empty() ? "" : ", ") + ZoneOfFile(p.file);
    }
    return std::unexpected(std::format(
        "the blocks are in the order {} and the files are put together "
        "in the order {} declares their zones: order the blocks (or the "
        "declarations) the same way",
        in_text, kMainFile));
  }
  return OrderFiles(out);
}

auto SplitPolicy(std::string_view text)
    -> std::expected<PolicyFiles, std::string> {
  return MapEdit({}, text);
}

auto ChangedFiles(const PolicyFiles& before, const PolicyFiles& after)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& f : after) {
    const auto* was = Find(before, f.name);
    if (was == nullptr || was->text != f.text) out.push_back(f.name);
  }
  for (const auto& f : before) {
    if (Find(after, f.name) == nullptr) out.push_back(f.name);
  }
  return out;
}

auto FileText(const PolicyFiles& files, std::string_view name)
    -> const std::string* {
  const auto* f = Find(files, name);
  return f == nullptr ? nullptr : &f->text;
}

}  // namespace f::policy
