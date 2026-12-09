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

// An import line: the keyword at the start of the line, the file in
// double quotes, and nothing after it but a comment.
auto ImportPath(std::string_view line) -> std::optional<std::string> {
  static const std::regex kImport(
      R"re(^import[ \t]+"([^"\n]*)"[ \t]*(#[^\n]*)?\r?\n?$)re");
  const std::string s(line);
  std::smatch m;
  if (!std::regex_match(s, m, kImport)) return std::nullopt;
  return m[1].str();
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

// `file:line: why`, as an error in a file is named.
auto At(std::string_view file, int line, std::string_view why)
    -> std::string {
  return std::format("{}:{}: {}", file, line, why);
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

// `kept` (as `KeptLines` gives it for `a` and `b`) with every run of
// added lines, and every run of lines taken out, as late as it can be
// with the same lines kept: an addition or a removal that could be cut
// either way is taken to be after the lines it repeats.
auto SlideLate(const std::vector<std::string>& a,
               const std::vector<std::string>& b, std::vector<int>* kept)
    -> void {
  auto& k = *kept;
  const size_t n = k.size();
  for (size_t s = 0; s < n; ++s) {
    if (k[s] >= 0) continue;
    size_t e = s;
    while (e < n && k[e] < 0) ++e;
    while (e < n && b[s] == b[e]) {
      k[s] = k[e];
      k[e] = -1;
      ++s;
      ++e;
      while (e < n && k[e] < 0) ++e;
    }
    s = e;
  }
  for (size_t j = 1; j < n; ++j) {
    if (k[j] < 0 || k[j - 1] < 0 || k[j] <= k[j - 1] + 1) continue;
    const auto gone = static_cast<size_t>(k[j - 1] + 1);
    if (a[gone] == a[static_cast<size_t>(k[j])]) {
      k[j] = static_cast<int>(gone);
    }
  }
}

// Lines without their new line, to compare an edit whose last line
// has none where a file had one.
auto Bare(std::vector<std::string> v) -> std::vector<std::string> {
  for (auto& l : v) {
    if (!l.empty() && l.back() == '\n') l.pop_back();
  }
  return v;
}

auto WithNewLine(std::string s) -> std::string {
  if (!s.empty() && s.back() != '\n') s.push_back('\n');
  return s;
}

// `main.fw`'s imports, held to the rules: no import line outside it,
// each file there and imported once, and every file imported.
auto CheckedImports(const PolicyFiles& files, std::string_view main)
    -> std::expected<std::vector<Import>, std::string> {
  auto imports = ImportLines(main);
  if (!imports) return std::unexpected(imports.error());
  std::vector<const PolicyFile*> sorted;
  for (const auto& f : files) {
    if (f.name != kMainFile) sorted.push_back(&f);
  }
  std::sort(sorted.begin(), sorted.end(),
            [](auto* a, auto* b) { return a->name < b->name; });
  for (const auto* f : sorted) {
    const auto lines = CutLines(f->text);
    for (size_t i = 0; i < lines.size(); ++i) {
      if (IsImportLine(lines[i])) {
        return std::unexpected(At(
            f->name, static_cast<int>(i) + 1,
            std::format("only {} imports: an imported file imports "
                        "nothing, so move this line into {}",
                        kMainFile, kMainFile)));
      }
    }
  }
  std::map<std::string, int> seen;
  for (const auto& imp : *imports) {
    if (auto it = seen.find(imp.path); it != seen.end()) {
      return std::unexpected(At(
          kMainFile, imp.line,
          std::format("{} is imported twice, at line {} and here: a file "
                      "is one place in the policy",
                      imp.path, it->second)));
    }
    seen[imp.path] = imp.line;
    if (Find(files, imp.path) == nullptr) {
      return std::unexpected(At(
          kMainFile, imp.line,
          std::format("{} imports {}, and there is no such file in the "
                      "policy directory",
                      kMainFile, imp.path)));
    }
  }
  for (const auto* f : sorted) {
    if (seen.contains(f->name)) continue;
    return std::unexpected(std::format(
        "{} is not compiled: {} imports its files and does not import "
        "this one. Import it (`import \"{}\"` in {}) or move or remove it",
        f->name, kMainFile, f->name, kMainFile));
  }
  return *imports;
}

auto CheckSizes(const PolicyFiles& ordered)
    -> std::expected<void, std::string> {
  size_t total = 0;
  for (const auto& f : ordered) {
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
  return {};
}

// `main.fw` with each import line replaced by its file.
auto AssembleImports(const PolicyFiles& files)
    -> std::expected<Assembled, std::string> {
  const auto* main = Find(files, kMainFile);
  auto imports = CheckedImports(files, main->text);
  if (!imports) return std::unexpected(imports.error());
  std::map<int, std::string> at_line;
  for (const auto& imp : *imports) at_line[imp.line] = imp.path;
  const auto main_lines = CutLines(main->text);
  Assembled out;
  out.explicit_imports = true;
  int line = 1;
  std::string run;
  int run_start = 0;
  auto close_run = [&] {
    const int n = static_cast<int>(CutLines(run).size());
    if (n > 0) {
      out.segments.push_back({std::string(kMainFile), line, n, run_start});
      out.text += run;
      line += n;
    }
    run.clear();
  };
  for (size_t i = 0; i < main_lines.size(); ++i) {
    const auto it = at_line.find(static_cast<int>(i) + 1);
    if (it == at_line.end()) {
      if (run.empty()) run_start = static_cast<int>(i) + 1;
      run += main_lines[i];
      continue;
    }
    close_run();
    std::string body = Find(files, it->second)->text;
    if (!body.empty() && body.back() != '\n' &&
        i + 1 < main_lines.size()) {
      body.push_back('\n');
    }
    const int n = static_cast<int>(CutLines(body).size());
    out.segments.push_back({it->second, line, n, 1});
    out.text += body;
    line += n;
  }
  close_run();
  return out;
}

// The older form's order: `main.fw`, then the zone files in the order
// of their declarations.
auto OrderZoneFiles(const PolicyFiles& files, const PolicyFile& main)
    -> std::expected<PolicyFiles, std::string> {
  for (const auto& f : files) {
    if (f.name != kMainFile && ZoneOfFile(f.name).empty()) {
      return std::unexpected(std::format(
          "{} is not compiled: {} imports nothing, so the policy is {} and "
          "{}/<zone>.fw, one per zone. Import it (`import \"{}\"` in {}, "
          "and then every other file too), or move or remove it",
          f.name, kMainFile, kMainFile, kZonesDir, f.name, kMainFile));
    }
  }
  const auto declared = DeclaredZones(main.text);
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
  PolicyFiles out{main};
  for (const auto& zone : declared) {
    if (const auto* f = Find(files, ZoneFileName(zone))) out.push_back(*f);
  }
  for (const auto& zone : stray) {
    out.push_back(*Find(files, ZoneFileName(zone)));
  }
  return out;
}

// The older form's `MapEdit`: each zone's blocks in its own file.
auto MapEditZones(const PolicyFiles& before, std::string_view after)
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
  const auto lines = CutLines(after);
  const auto kept = KeptLines(Bare(old_lines), Bare(lines));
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

// The import form's `MapEdit`: a new line goes with the line above it;
// a new zone's block where one file ends starts a file of its own.
auto MapEditImports(const PolicyFiles& before, const Assembled& a,
                    std::string_view after)
    -> std::expected<PolicyFiles, std::string> {
  const std::string main_name(kMainFile);
  const auto old_lines = CutLines(a.text);
  std::vector<std::string> old_owner;
  for (const auto& s : a.segments) {
    for (int k = 0; k < s.lines; ++k) old_owner.push_back(s.name);
  }
  // Each file's import line as main.fw has it, a comment after it kept.
  std::map<std::string, std::string> import_text;
  for (const auto& l : CutLines(Find(before, kMainFile)->text)) {
    if (auto path = ImportPath(l)) import_text[*path] = WithNewLine(l);
  }
  auto import_of = [&](const std::string& name) {
    const auto it = import_text.find(name);
    return it != import_text.end() ? it->second : ImportLine(name);
  };

  const auto lines = CutLines(after);
  const auto bare = Bare(lines);
  auto kept = KeptLines(Bare(old_lines), bare);
  // A run of new lines that ends where the kept line after it begins
  // could be cut either way: `default drop` added after a block ending
  // in `default drop`. It is taken as late as it goes, so lines added
  // at a file's end are after its last line and not inside it.
  // And lines taken out the same way: out of a file's end.
  SlideLate(Bare(old_lines), bare, &kept);
  std::vector<int> old_kept(old_lines.size(), -1);
  for (size_t i = 0; i < kept.size(); ++i) {
    if (kept[i] >= 0) {
      old_kept[static_cast<size_t>(kept[i])] = static_cast<int>(i);
    }
  }
  // A file with no line keeps its import, after the line of the new
  // text that is the nearest kept line above where it was.
  struct Empty {
    std::string name;
    int after = -1;
  };
  std::vector<Empty> empties;
  for (const auto& s : a.segments) {
    if (s.lines != 0 || s.name == main_name) continue;
    int j = s.first_line - 2;
    while (j >= 0 && old_kept[static_cast<size_t>(j)] < 0) --j;
    empties.push_back(
        {s.name, j < 0 ? -1 : old_kept[static_cast<size_t>(j)]});
  }

  std::set<std::string> old_zones;
  for (const auto& l : old_lines) {
    if (auto z = HookZone(l); !z.empty()) {
      old_zones.insert(z);
    }
  }
  std::set<std::string> names;
  for (const auto& f : before) names.insert(f.name);
  const size_t n = lines.size();
  // The owner of the first kept line after each line.
  std::vector<std::string> next_kept(n + 1);
  for (size_t i = n; i-- > 0;) {
    next_kept[i] = kept[i] >= 0 ? old_owner[static_cast<size_t>(kept[i])]
                                : next_kept[i + 1];
  }
  std::vector<std::string> owner(n);
  std::string cur;
  for (size_t i = 0; i < n; ++i) {
    if (kept[i] >= 0) {
      owner[i] = old_owner[static_cast<size_t>(kept[i])];
      cur = owner[i];
      continue;
    }
    const auto zone = HookZone(lines[i]);
    const auto file = zone.empty() ? std::string() : ZoneFileName(zone);
    if (!zone.empty() && !old_zones.contains(zone) &&
        !names.contains(file) && cur != next_kept[i + 1]) {
      // Its own file, from the new comments directly above it.
      size_t start = i;
      while (start > 0 && kept[start - 1] < 0 && owner[start - 1] == cur &&
             IsComment(lines[start - 1])) {
        --start;
      }
      for (size_t k = start; k <= i; ++k) owner[k] = file;
      cur = file;
      names.insert(file);
      old_zones.insert(zone);
      continue;
    }
    owner[i] = cur;
  }
  // New lines above every kept one go with the first owner below them.
  std::string first = main_name;
  for (const auto& o : owner) {
    if (!o.empty()) {
      first = o;
      break;
    }
  }
  for (auto& o : owner) {
    if (!o.empty()) break;
    o = first;
  }

  // A file is one run of lines; main.fw is around them.
  std::set<std::string> closed;
  for (size_t i = 0; i < n; ++i) {
    if (i > 0 && owner[i] != owner[i - 1] && owner[i - 1] != main_name) {
      closed.insert(owner[i - 1]);
    }
    if (owner[i] != main_name && closed.contains(owner[i])) {
      return std::unexpected(std::format(
          "the lines of {} would be apart, with other lines between them, "
          "and a file is one place in the policy: edit {} as a file "
          "instead",
          owner[i], owner[i]));
    }
  }

  std::string main_text;
  std::map<std::string, std::string> body;
  std::vector<std::string> order;
  auto add_import = [&](const std::string& name) {
    if (!main_text.empty() && main_text.back() != '\n') {
      main_text.push_back('\n');
    }
    main_text += import_of(name);
  };
  auto empties_after = [&](int line) {
    for (const auto& e : empties) {
      if (e.after == line) add_import(e.name);
    }
  };
  empties_after(-1);
  for (size_t i = 0; i < n; ++i) {
    const auto& o = owner[i];
    if (o == main_name) {
      main_text += lines[i];
    } else {
      if (i == 0 || owner[i - 1] != o) {
        add_import(o);
        order.push_back(o);
      }
      body[o] += lines[i];
    }
    empties_after(static_cast<int>(i));
  }
  PolicyFiles out{{main_name, main_text}};
  for (const auto& name : order) out.push_back({name, body[name]});
  for (const auto& e : empties) out.push_back({e.name, ""});
  auto again = Assemble(out);
  if (!again) return std::unexpected(again.error());
  if (again->text != after) {
    return std::unexpected(
        "the edit cannot be put back into the files main.fw imports as "
        "it is: edit the files themselves instead");
  }
  return OrderFiles(out);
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

auto PathError(std::string_view name) -> std::string {
  if (name.empty()) return "a file needs a name";
  if (name.front() == '/') {
    return std::format(
        "{} is an absolute path: name the file from the policy directory, "
        "as in `servers/web.fw`",
        name);
  }
  if (name.size() > kMaxPathBytes) {
    return std::format("{} is longer than {} bytes", name, kMaxPathBytes);
  }
  if (!name.ends_with(".fw")) {
    return std::format("{} does not end in .fw: a policy file does", name);
  }
  std::vector<std::string_view> parts;
  for (size_t at = 0;;) {
    const auto slash = name.find('/', at);
    parts.push_back(name.substr(at, slash == std::string_view::npos
                                        ? std::string_view::npos
                                        : slash - at));
    if (slash == std::string_view::npos) break;
    at = slash + 1;
  }
  if (parts.size() > kMaxPathParts) {
    return std::format("{} is more than {} directories deep", name,
                       kMaxPathParts - 1);
  }
  for (const auto part : parts) {
    if (part == "." || part == "..") {
      return std::format(
          "{} leaves the policy directory or names it twice: no `.` or "
          "`..` in a policy file's path",
          name);
    }
    auto ok_char = [](unsigned char c) {
      return std::isalnum(c) != 0 || c == '_' || c == '.' || c == '-';
    };
    const bool ok =
        !part.empty() && part.size() <= kMaxPathPartBytes &&
        (std::isalnum(static_cast<unsigned char>(part.front())) != 0 ||
         part.front() == '_') &&
        std::all_of(part.begin(), part.end(), ok_char);
    if (!ok) {
      return std::format(
          "{} is not a name a policy file can have: each part of the path "
          "is at most {} letters, digits, `_`, `-` and `.`, starting with "
          "a letter, digit or `_`",
          name, kMaxPathPartBytes);
    }
  }
  return {};
}

auto IsPolicyFileName(std::string_view name) -> bool {
  return name == kMainFile || PathError(name).empty();
}

auto IsImportLine(std::string_view line) -> bool {
  static const std::regex kLike(R"(^[ \t]*import[ \t]*["'])");
  const std::string s(line);
  return ImportPath(line).has_value() || std::regex_search(s, kLike);
}

auto ImportLine(std::string_view path) -> std::string {
  return std::format("import \"{}\"\n", path);
}

auto HasImports(std::string_view main) -> bool {
  for (const auto& l : CutLines(main)) {
    if (IsImportLine(l)) return true;
  }
  return false;
}

auto ImportLines(std::string_view main)
    -> std::expected<std::vector<Import>, std::string> {
  std::vector<Import> out;
  const auto lines = CutLines(main);
  for (size_t i = 0; i < lines.size(); ++i) {
    const int line = static_cast<int>(i) + 1;
    const auto path = ImportPath(lines[i]);
    if (!path) {
      if (IsImportLine(lines[i])) {
        return std::unexpected(At(
            kMainFile, line,
            "an import line is `import \"<file>.fw\"` at the start of a "
            "line, with nothing after it but a comment"));
      }
      continue;
    }
    if (auto why = PathError(*path); !why.empty()) {
      return std::unexpected(At(kMainFile, line, why));
    }
    if (*path == kMainFile) {
      return std::unexpected(
          At(kMainFile, line, std::format("{} cannot import itself",
                                          kMainFile)));
    }
    out.push_back({*path, line});
  }
  return out;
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
    if (f.name != kMainFile) {
      if (auto why = PathError(f.name); !why.empty()) {
        return std::unexpected(why);
      }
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
  if (!HasImports(main->text)) return OrderZoneFiles(files, *main);
  auto imports = CheckedImports(files, main->text);
  if (!imports) return std::unexpected(imports.error());
  PolicyFiles out{*main};
  for (const auto& imp : *imports) out.push_back(*Find(files, imp.path));
  return out;
}

auto Assembled::Locate(int line) const -> std::pair<std::string, int> {
  const Segment* last = nullptr;
  for (const auto& s : segments) {
    if (s.lines == 0) continue;
    if (line >= s.first_line && line < s.first_line + s.lines) {
      return {s.name, line - s.first_line + s.file_line};
    }
    last = &s;
  }
  if (last == nullptr) return {std::string(kMainFile), line};
  return {last->name, line - last->first_line + last->file_line};
}

auto Assembled::LineOf(std::string_view name, int line) const -> int {
  for (const auto& s : segments) {
    if (s.name == name && line >= s.file_line &&
        line < s.file_line + std::max(s.lines, 1)) {
      return s.first_line + line - s.file_line;
    }
  }
  return 0;
}

auto Assemble(const PolicyFiles& files)
    -> std::expected<Assembled, std::string> {
  auto ordered = OrderFiles(files);
  if (!ordered) return std::unexpected(ordered.error());
  if (auto sizes = CheckSizes(*ordered); !sizes) {
    return std::unexpected(sizes.error());
  }
  if (HasImports(ordered->front().text)) return AssembleImports(*ordered);
  Assembled out;
  int line = 1;
  for (size_t i = 0; i < ordered->size(); ++i) {
    std::string text = (*ordered)[i].text;
    if (!text.empty() && text.back() != '\n' && i + 1 < ordered->size()) {
      text.push_back('\n');
    }
    const int n = static_cast<int>(CutLines(text).size());
    out.segments.push_back({(*ordered)[i].name, line, n, 1});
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
  const auto root = fs::canonical(dir, ec);
  if (ec) {
    return std::unexpected(std::format("cannot read {}: {}", dir,
                                       ec.message()));
  }
  // A link is followed only as far as the directory goes.
  auto inside = [&](const fs::path& p) {
    std::error_code e;
    const auto real = fs::weakly_canonical(p, e);
    if (e) return false;
    const auto rel = real.lexically_relative(root);
    return !rel.empty() && *rel.begin() != "..";
  };
  PolicyFiles files;
  size_t total = 0;
  for (auto it = fs::recursive_directory_iterator(dir, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    // Its name in the directory, a link's own and not its target's.
    const auto name =
        it->path().lexically_relative(fs::path(dir)).generic_string();
    const bool fw = name.ends_with(".fw");
    if (it->is_symlink(ec) && (fw || it->is_directory(ec)) &&
        !inside(it->path())) {
      return std::unexpected(std::format(
          "{} is a link out of the policy directory: what is compiled is "
          "in {}",
          name, dir));
    }
    if (!fw || !it->is_regular_file(ec)) continue;
    if (name != kMainFile) {
      if (auto why = PathError(name); !why.empty()) {
        return std::unexpected(std::format(
            "{} is not compiled: {}. Rename it, or move it out of {}", name,
            why, dir));
      }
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
  if (Find(files, kMainFile) == nullptr) {
    return std::unexpected(std::format("{} has no {}", dir, kMainFile));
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
  if (files.size() == 1 && files.front().name != kMainFile) {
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
  const auto* main = Find(before, kMainFile);
  if (main == nullptr || !HasImports(main->text)) {
    return MapEditZones(before, after);
  }
  auto a = Assemble(before);
  if (!a) return std::unexpected(a.error());
  return MapEditImports(before, *a, after);
}

auto SplitPolicy(std::string_view text)
    -> std::expected<PolicyFiles, std::string> {
  auto zones = MapEdit({}, text);
  if (!zones) return std::unexpected(zones.error());
  auto out = WithImports(*zones);
  if (!out) return std::unexpected(out.error());
  return out;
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

auto WithImports(const PolicyFiles& files)
    -> std::expected<PolicyFiles, std::string> {
  auto ordered = OrderFiles(files);
  if (!ordered) return std::unexpected(ordered.error());
  auto& main = ordered->front();
  if (HasImports(main.text) || ordered->size() == 1) return ordered;
  const auto was = Assemble(*ordered);
  if (!was) return std::unexpected(was.error());
  main.text = WithNewLine(main.text);
  for (size_t i = 1; i < ordered->size(); ++i) {
    main.text += ImportLine((*ordered)[i].name);
  }
  const auto now = Assemble(*ordered);
  if (!now || now->text != was->text) {
    return std::unexpected(
        "the files cannot be put in the import form as they are");
  }
  return ordered;
}

auto AddFile(const PolicyFiles& files, std::string_view path,
             std::string_view text)
    -> std::expected<PolicyFiles, std::string> {
  if (path == kMainFile) {
    return std::unexpected(std::format("{} is there already", kMainFile));
  }
  if (auto why = PathError(path); !why.empty()) {
    return std::unexpected(why);
  }
  if (Find(files, path) != nullptr) {
    return std::unexpected(
        std::format("{} is a file of the policy already", path));
  }
  auto out = WithImports(files);
  if (!out) return std::unexpected(out.error());
  auto& main = out->front();
  main.text = WithNewLine(main.text) + ImportLine(path);
  out->push_back({std::string(path), std::string(text)});
  return OrderFiles(*out);
}

auto RenameFile(const PolicyFiles& files, std::string_view from,
                std::string_view to)
    -> std::expected<PolicyFiles, std::string> {
  if (from == kMainFile) {
    return std::unexpected(std::format(
        "{} keeps its name: it is the file the others are imported from",
        kMainFile));
  }
  if (Find(files, from) == nullptr) {
    return std::unexpected(std::format("there is no {}", from));
  }
  if (to == kMainFile) {
    return std::unexpected(std::format("{} is there already", kMainFile));
  }
  if (auto why = PathError(to); !why.empty()) {
    return std::unexpected(why);
  }
  if (Find(files, to) != nullptr) {
    return std::unexpected(
        std::format("{} is a file of the policy already", to));
  }
  auto out = WithImports(files);
  if (!out) return std::unexpected(out.error());
  std::string main_text;
  const std::string quoted = std::format("\"{}\"", from);
  for (auto& l : CutLines(out->front().text)) {
    if (ImportPath(l) == std::string(from)) {
      l.replace(l.find(quoted), quoted.size(), std::format("\"{}\"", to));
    }
    main_text += l;
  }
  out->front().text = main_text;
  for (auto& f : *out) {
    if (f.name == from) f.name = std::string(to);
  }
  return OrderFiles(*out);
}

auto RemoveFile(const PolicyFiles& files, std::string_view path)
    -> std::expected<PolicyFiles, std::string> {
  if (path == kMainFile) {
    return std::unexpected(std::format(
        "{} is not removed: it is the file the others are imported from",
        kMainFile));
  }
  if (Find(files, path) == nullptr) {
    return std::unexpected(std::format("there is no {}", path));
  }
  PolicyFiles out;
  for (const auto& f : files) {
    if (f.name == path) continue;
    if (f.name != kMainFile) {
      out.push_back(f);
      continue;
    }
    std::string main_text;
    for (const auto& l : CutLines(f.text)) {
      if (ImportPath(l) != std::string(path)) main_text += l;
    }
    out.push_back({f.name, main_text});
  }
  return OrderFiles(out);
}

auto FileOfZone(const PolicyFiles& files, std::string_view zone)
    -> std::string {
  if (zone.empty()) return {};
  auto a = Assemble(files);
  if (!a) return {};
  const auto lines = CutLines(a->text);
  for (size_t i = 0; i < lines.size(); ++i) {
    if (HookZone(lines[i]) == zone) {
      return a->Locate(static_cast<int>(i) + 1).first;
    }
  }
  return {};
}

}  // namespace f::policy
