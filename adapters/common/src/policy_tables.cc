/// @file policy_tables.cc
/// @brief Table declarations and pasted entries. See policy_tables.h.

#include "adapters/fw/policy_tables.h"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <format>
#include <optional>
#include <regex>
#include <set>

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Lines(std::string_view doc) -> std::vector<std::string> {
  std::vector<std::string> out;
  size_t at = 0;
  while (at <= doc.size()) {
    const auto nl = doc.find('\n', at);
    if (nl == std::string_view::npos) {
      if (at < doc.size()) out.emplace_back(doc.substr(at));
      break;
    }
    out.emplace_back(doc.substr(at, nl - at));
    at = nl + 1;
  }
  return out;
}

auto Joined(const std::vector<std::string>& lines) -> std::string {
  std::string out;
  for (const auto& l : lines) {
    out += l;
    out.push_back('\n');
  }
  return out;
}

auto Trimmed(std::string_view s) -> std::string {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return std::string(s);
}

// The line without its comment. A `#` inside a quoted string (a path)
// is not one.
auto Code(const std::string& line) -> std::string {
  bool quoted = false;
  for (size_t i = 0; i < line.size(); ++i) {
    if (line[i] == '"') quoted = !quoted;
    if (line[i] == '#' && !quoted) return line.substr(0, i);
  }
  return line;
}

auto IsIdentifier(const std::string& s) -> bool {
  if (s.empty() || s.size() > 63) return false;
  if (!std::isalpha(static_cast<unsigned char>(s[0])) && s[0] != '_') {
    return false;
  }
  return std::all_of(s.begin(), s.end(), [](unsigned char c) {
    return std::isalnum(c) || c == '_';
  });
}

auto IsDigits(const std::string& s) -> bool {
  return !s.empty() && s.size() <= 9 &&
         std::all_of(s.begin(), s.end(),
                     [](unsigned char c) { return std::isdigit(c); });
}

// The first line of the comment directly above line `at` (0-based).
auto CommentStart(const std::vector<std::string>& lines, size_t at)
    -> size_t {
  while (at > 0 && Trimmed(lines[at - 1]).starts_with("#")) --at;
  return at;
}

// Where the first block starts: the line of its `@hook(...)` header, or
// the line count.
auto FirstBlock(const std::vector<std::string>& lines) -> size_t {
  for (size_t i = 0; i < lines.size(); ++i) {
    if (Trimmed(Code(lines[i])).starts_with("@")) return i;
  }
  return lines.size();
}

auto Unquoted(std::string v) -> std::string {
  if (v.size() >= 2 && v.front() == '"' && v.back() == '"') {
    return v.substr(1, v.size() - 2);
  }
  return v;
}

// The attributes the form holds.
auto FormHolds(const std::string& attr) -> bool {
  static const std::set<std::string> kHeld = {"kind", "max", "ttl", "source",
                                              "writable"};
  return kHeld.count(attr) > 0;
}

auto Fill(TableDecl* d) -> void {
  for (const auto& [name, value] : d->attrs) {
    if (name == "kind") d->kind = value;
    if (name == "max") d->max = value;
    if (name == "ttl") d->ttl = value;
    if (name == "source") d->source = Unquoted(value);
    if (name == "writable") d->writable = value == "true";
    if (!FormHolds(name)) d->simple = false;
  }
}

// The attributes of `decl` as they are to be written: the form's own in
// a fixed order, then whatever else the declaration carried.
auto AttrLines(const TableDecl& decl) -> std::vector<std::string> {
  std::vector<std::string> out;
  out.push_back("  kind = " + decl.kind);
  out.push_back("  max = " + decl.max);
  if (!decl.ttl.empty()) out.push_back("  ttl = " + decl.ttl);
  if (!decl.source.empty()) {
    out.push_back(std::format("  source = \"{}\"", decl.source));
    if (decl.writable) out.emplace_back("  writable = true");
  }
  for (const auto& [name, value] : decl.attrs) {
    if (!FormHolds(name)) out.push_back(std::format("  {} = {}", name, value));
  }
  return out;
}

}  // namespace

auto ReadTables(std::string_view document) -> std::vector<TableDecl> {
  static const std::regex kHead(
      R"(^\s*table\s+([A-Za-z_][A-Za-z0-9_]*)\s*(\{|=\s*([A-Za-z_]\w*))?)");
  static const std::regex kAttr(
      R"(([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("[^"]*"|[^\s{}]+))");
  const auto lines = Lines(document);
  const auto end = FirstBlock(lines);
  std::vector<TableDecl> out;
  for (size_t i = 0; i < end; ++i) {
    const auto code = Code(lines[i]);
    std::smatch m;
    if (!std::regex_search(code, m, kHead)) continue;
    TableDecl d;
    d.name = m[1];
    d.line = static_cast<int>(i) + 1;
    if (m[3].matched) {
      d.alias_of = m[3];
      d.lines = 1;
      d.simple = false;
      out.push_back(std::move(d));
      continue;
    }
    // The block's text, to its closing brace.
    std::string body;
    size_t last = i;
    bool open = false, closed = false;
    for (size_t j = i; j < end && !closed; ++j) {
      const auto c = Code(lines[j]);
      for (const char ch : j == i ? c.substr(static_cast<size_t>(
                                        m.position(0) + m.length(1) +
                                        (m.position(1) - m.position(0))))
                                  : c) {
        if (ch == '{' && !open) {
          open = true;
        } else if (ch == '}' && open) {
          closed = true;
          break;
        } else if (open) {
          body.push_back(ch);
        }
      }
      body.push_back(' ');
      last = j;
    }
    d.lines = static_cast<int>(last - i) + 1;
    for (std::sregex_iterator it(body.begin(), body.end(), kAttr), stop;
         it != stop; ++it) {
      d.attrs.emplace_back((*it)[1], (*it)[2]);
    }
    Fill(&d);
    i = last;
    out.push_back(std::move(d));
  }
  return out;
}

auto TableReferences(std::string_view document, const std::string& name)
    -> std::vector<TableRef> {
  static const std::regex kBlock(R"(^\s*(@[a-z_]+)\(([A-Za-z_]\w*)\))");
  std::vector<TableRef> out;
  if (!IsIdentifier(name)) return out;
  const std::regex word("\\b" + name + "\\b");
  const std::regex writes("^\\s*remember\\b.*\\bin\\s+" + name + "\\b");
  const auto lines = Lines(document);
  // The table's own declaration is not a reference to it.
  size_t own_first = lines.size(), own_last = 0;
  for (const auto& d : ReadTables(document)) {
    if (d.name != name) continue;
    own_first = static_cast<size_t>(d.line) - 1;
    own_last = own_first + static_cast<size_t>(d.lines);
  }
  std::string zone, block;
  for (size_t i = 0; i < lines.size(); ++i) {
    // Strings are paths, not names.
    const auto code = std::regex_replace(Code(lines[i]),
                                         std::regex("\"[^\"]*\""), "\"\"");
    std::smatch m;
    if (std::regex_search(code, m, kBlock)) {
      block = std::format("{}({})", m[1].str(), m[2].str());
      zone = m[2];
      continue;
    }
    if (i >= own_first && i < own_last) continue;
    if (!std::regex_search(code, word)) continue;
    out.push_back({.zone = zone,
                   .block = block,
                   .line = static_cast<int>(i) + 1,
                   .text = Trimmed(Code(lines[i])),
                   .writes = std::regex_search(code, writes)});
  }
  return out;
}

auto TableRefusal(const TableDecl& decl,
                  const std::vector<std::string>& kinds) -> std::string {
  if (!IsIdentifier(decl.name)) {
    return "a table is named with letters, digits and _, starting with a "
           "letter (at most 63)";
  }
  if (decl.kind.empty()) return "the table needs a kind";
  if (!IsIdentifier(decl.kind) ||
      (!kinds.empty() &&
       std::find(kinds.begin(), kinds.end(), decl.kind) == kinds.end())) {
    return std::format("fwl has no table kind '{}'", decl.kind);
  }
  if (!IsDigits(decl.max) || decl.max == "0" || decl.max[0] == '0') {
    return "max is how many entries the table holds at most: a number "
           "from 1";
  }
  if (!decl.ttl.empty() && (!IsDigits(decl.ttl) || decl.ttl[0] == '0')) {
    return "ttl is a number of seconds from 1";
  }
  if (!decl.ttl.empty() && !decl.source.empty()) {
    return "a table is written by rules (ttl) or fed from a file (source), "
           "not both: a feed would overwrite what the policy learned";
  }
  if (decl.ttl.empty() && decl.source.empty()) {
    return "a table needs a ttl (rules write it) or a source file (it is "
           "fed): with neither, nothing could ever put an entry in it";
  }
  if (!decl.source.empty()) {
    if (decl.source.front() != '/') {
      return "the source is a file's absolute path";
    }
    for (const unsigned char c : decl.source) {
      if (c < 0x20 || c == '"' || c == '\\' || c == 0x7f) {
        return "the source path holds a character a path here cannot";
      }
    }
  }
  if (decl.writable && decl.source.empty()) {
    return "only a table fed from a file can be writable";
  }
  return "";
}

auto RenderTable(const TableDecl& decl) -> std::string {
  std::string out = std::format("table {} {{\n", decl.name);
  for (const auto& l : AttrLines(decl)) out += l + "\n";
  out += "}";
  return out;
}

auto TableFromForm(const json& form) -> TableDecl {
  auto field = [&](const char* key) {
    const auto it = form.find(key);
    if (it == form.end()) return std::string();
    if (it->is_string()) return Trimmed(it->get<std::string>());
    if (it->is_number_integer()) return std::to_string(it->get<int64_t>());
    return std::string();
  };
  TableDecl d;
  d.name = field("name");
  d.kind = field("kind");
  d.max = field("max");
  d.ttl = field("ttl");
  d.source = field("source");
  const auto w = form.find("writable");
  d.writable = w != form.end() &&
               ((w->is_boolean() && w->get<bool>()) ||
                (w->is_string() && (*w == "true" || *w == "on")));
  return d;
}

auto AddTable(std::string_view document, const TableDecl& decl,
              const std::vector<std::string>& kinds)
    -> std::expected<BuilderEdit, std::string> {
  if (const auto why = TableRefusal(decl, kinds); !why.empty()) {
    return std::unexpected(why);
  }
  const auto tables = ReadTables(document);
  for (const auto& t : tables) {
    if (t.name == decl.name) {
      return std::unexpected(
          std::format("the policy already declares a table {}", decl.name));
    }
  }
  auto lines = Lines(document);
  std::vector<std::string> insert;
  for (const auto& l : Lines(RenderTable(decl) + "\n")) insert.push_back(l);
  size_t at = 0;
  if (!tables.empty()) {
    // After the last table, set off by an empty line.
    const auto& last = tables.back();
    at = static_cast<size_t>(last.line - 1 + last.lines);
    insert.insert(insert.begin(), std::string());
  } else {
    // Before the first declaration or block, with its comment.
    static const std::regex kFirst(R"(^\s*(zone\s|endpoints\s|@))");
    at = lines.size();
    for (size_t i = 0; i < lines.size(); ++i) {
      if (std::regex_search(Code(lines[i]), kFirst)) {
        at = CommentStart(lines, i);
        break;
      }
    }
    if (at < lines.size()) {
      insert.emplace_back();
    } else if (!lines.empty() && !Trimmed(lines.back()).empty()) {
      insert.insert(insert.begin(), std::string());
    }
  }
  lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(at),
               insert.begin(), insert.end());
  return BuilderEdit{
      Joined(lines),
      std::format("declare table {}: kind {}, max {}, {}", decl.name,
                  decl.kind, decl.max,
                  decl.ttl.empty() ? "fed from " + decl.source
                                   : "ttl " + decl.ttl + "s")};
}

auto ReplaceTable(std::string_view document, const std::string& name,
                  const TableDecl& decl,
                  const std::vector<std::string>& kinds)
    -> std::expected<BuilderEdit, std::string> {
  const auto tables = ReadTables(document);
  const auto it = std::find_if(tables.begin(), tables.end(),
                               [&](const auto& t) { return t.name == name; });
  if (it == tables.end()) {
    return std::unexpected(std::format("the policy declares no table {}",
                                       name));
  }
  if (!it->alias_of.empty()) {
    return std::unexpected(std::format(
        "{} is another name for table {}: change it in the editor", name,
        it->alias_of));
  }
  if (decl.name != name) {
    return std::unexpected(
        "a table keeps its name: rules read it by that name. Declare a new "
        "one and move the rules");
  }
  TableDecl next = decl;
  next.attrs = it->attrs;
  if (const auto why = TableRefusal(next, kinds); !why.empty()) {
    return std::unexpected(why);
  }
  auto lines = Lines(document);
  const auto first = static_cast<size_t>(it->line) - 1;
  // What follows the closing brace on its line (a comment) is kept.
  const auto& closing = lines[first + static_cast<size_t>(it->lines) - 1];
  const auto brace = Code(closing).rfind('}');
  const auto tail = brace == std::string::npos ? std::string()
                                               : closing.substr(brace + 1);
  auto fresh = Lines(RenderTable(next) + "\n");
  fresh.back() += tail;
  lines.erase(lines.begin() + static_cast<std::ptrdiff_t>(first),
              lines.begin() + static_cast<std::ptrdiff_t>(first) + it->lines);
  lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(first),
               fresh.begin(), fresh.end());
  auto out = Joined(lines);
  if (out == document) return BuilderEdit{std::move(out), ""};
  return BuilderEdit{
      std::move(out),
      std::format("change table {}: kind {}, max {}, {}", name, next.kind,
                  next.max,
                  next.ttl.empty() ? "fed from " + next.source
                                   : "ttl " + next.ttl + "s")};
}

auto RemoveTable(std::string_view document, const std::string& name)
    -> std::expected<BuilderEdit, std::string> {
  const auto tables = ReadTables(document);
  const auto it = std::find_if(tables.begin(), tables.end(),
                               [&](const auto& t) { return t.name == name; });
  if (it == tables.end()) {
    return std::unexpected(std::format("the policy declares no table {}",
                                       name));
  }
  const auto refs = TableReferences(document, name);
  if (!refs.empty()) {
    std::string where;
    for (size_t i = 0; i < refs.size() && i < 5; ++i) {
      where += std::format("{}line {}{}: {}", where.empty() ? "" : "; ",
                           refs[i].line,
                           refs[i].block.empty() ? ""
                                                 : " in " + refs[i].block,
                           refs[i].text);
    }
    if (refs.size() > 5) {
      where += std::format("; and {} more", refs.size() - 5);
    }
    return std::unexpected(std::format(
        "table {} is still used, so it cannot be deleted: {}. Remove or "
        "change {} first.",
        name, where, refs.size() == 1 ? "that line" : "those lines"));
  }
  auto lines = Lines(document);
  const auto at = static_cast<size_t>(it->line) - 1;
  auto first = CommentStart(lines, at);
  auto last = at + static_cast<size_t>(it->lines);
  // One of the empty lines around it goes with it.
  if (last < lines.size() && Trimmed(lines[last]).empty() &&
      (first == 0 || Trimmed(lines[first - 1]).empty())) {
    ++last;
  }
  lines.erase(lines.begin() + static_cast<std::ptrdiff_t>(first),
              lines.begin() + static_cast<std::ptrdiff_t>(last));
  return BuilderEdit{Joined(lines), std::format("delete table {}", name)};
}

namespace {

auto ParseNumber(std::string_view s, uint64_t max) -> std::optional<uint64_t> {
  int base = 10;
  if (s.starts_with("0x") || s.starts_with("0X")) {
    base = 16;
    s.remove_prefix(2);
  }
  if (s.empty()) return std::nullopt;
  uint64_t v = 0;
  const auto r = std::from_chars(s.data(), s.data() + s.size(), v, base);
  if (r.ec != std::errc() || r.ptr != s.data() + s.size() || v > max) {
    return std::nullopt;
  }
  return v;
}

// An address of `family` in the kernel's own spelling, or nothing.
auto Address(int family, const std::string& text)
    -> std::optional<std::string> {
  unsigned char raw[sizeof(in6_addr)];
  if (::inet_pton(family, text.c_str(), raw) != 1) return std::nullopt;
  char out[INET6_ADDRSTRLEN];
  if (::inet_ntop(family, raw, out, sizeof(out)) == nullptr) {
    return std::nullopt;
  }
  return std::string(out);
}

// True if the address has a bit set beyond its first `len` bits.
auto HostBits(int family, const std::string& text, int len) -> bool {
  unsigned char raw[sizeof(in6_addr)] = {};
  ::inet_pton(family, text.c_str(), raw);
  const int bytes = family == AF_INET ? 4 : 16;
  for (int bit = len; bit < bytes * 8; ++bit) {
    if (raw[bit / 8] & (0x80 >> (bit % 8))) return true;
  }
  return false;
}

}  // namespace

auto NormaliseEntry(const std::string& kind, std::string_view text)
    -> std::expected<std::string, std::string> {
  const auto entry = Trimmed(text);
  if (entry.empty()) return std::unexpected(std::string("empty"));
  if (entry.size() > 128) return std::unexpected(std::string("too long"));
  const bool v4 = kind == "ipv4" || kind == "cidr4";
  if (kind == "ipv4" || kind == "ipv6") {
    if (entry.find('/') != std::string::npos) {
      return std::unexpected(std::format(
          "a {} table holds single addresses, not prefixes (that is kind "
          "cidr{})",
          kind, v4 ? 4 : 6));
    }
    const auto a = Address(v4 ? AF_INET : AF_INET6, entry);
    if (!a) {
      return std::unexpected(
          std::format("not an IPv{} address", v4 ? 4 : 6));
    }
    return *a;
  }
  if (kind == "cidr4" || kind == "cidr6") {
    const int family = v4 ? AF_INET : AF_INET6;
    const int width = v4 ? 32 : 128;
    const auto slash = entry.find('/');
    const auto a = Address(family, entry.substr(0, slash));
    if (!a) {
      return std::unexpected(
          std::format("not an IPv{} prefix", v4 ? 4 : 6));
    }
    int len = width;
    if (slash != std::string::npos) {
      const auto n = ParseNumber(
          std::string_view(entry).substr(slash + 1), 999);
      if (!n) {
        return std::unexpected(std::string("the prefix length is a number"));
      }
      if (*n > static_cast<uint64_t>(width)) {
        return std::unexpected(
            std::format("the prefix length is at most {}", width));
      }
      len = static_cast<int>(*n);
    }
    if (HostBits(family, *a, len)) {
      return std::unexpected(std::format(
          "{}/{} has bits set beyond the prefix: did you mean a longer "
          "prefix?",
          *a, len));
    }
    return std::format("{}/{}", *a, len);
  }
  if (kind == "port") {
    const auto n = ParseNumber(entry, 65535);
    if (!n || *n == 0 || entry.starts_with("0")) {
      return std::unexpected(std::string("a port is a number from 1 to "
                                         "65535"));
    }
    return std::to_string(*n);
  }
  if (kind == "ident") {
    const auto n = ParseNumber(entry, 0xffffffffULL);
    if (!n) {
      return std::unexpected(
          std::string("an identity is a number up to 4294967295"));
    }
    return std::to_string(*n);
  }
  // A kind with a shape of its own: fd reads it.
  for (const unsigned char c : entry) {
    if (c < 0x20 || c == 0x7f) {
      return std::unexpected(std::string("holds a control character"));
    }
  }
  return entry;
}

auto ParseEntries(const std::string& kind, std::string_view pasted) -> json {
  json accepted = json::array();
  json refused = json::array();
  std::set<std::string> seen;
  int number = 0;
  for (const auto& raw : Lines(pasted)) {
    ++number;
    auto line = raw;
    if (const auto hash = line.find('#'); hash != std::string::npos) {
      line.resize(hash);
    }
    line = Trimmed(line);
    if (line.empty()) continue;
    const auto entry = NormaliseEntry(kind, line);
    if (!entry) {
      refused.push_back(
          {{"line", number}, {"text", line}, {"why", entry.error()}});
      continue;
    }
    if (!seen.insert(*entry).second) {
      refused.push_back(
          {{"line", number}, {"text", line}, {"why", "listed twice"}});
      continue;
    }
    accepted.push_back(*entry);
  }
  return {{"accepted", std::move(accepted)}, {"refused", std::move(refused)}};
}

auto HintForKind(const std::string& kind) -> EntryHint {
  if (kind == "ipv4") {
    return {"203.0.113.7", "one IPv4 address, like 203.0.113.7"};
  }
  if (kind == "ipv6") {
    return {"2001:db8::7", "one IPv6 address, like 2001:db8::7"};
  }
  if (kind == "cidr4") {
    return {"203.0.113.0/24",
            "an IPv4 prefix like 203.0.113.0/24, or a single address"};
  }
  if (kind == "cidr6") {
    return {"2001:db8::/32",
            "an IPv6 prefix like 2001:db8::/32, or a single address"};
  }
  if (kind == "port") return {"8443", "a port number from 1 to 65535"};
  if (kind == "ident") return {"7", "an identity number"};
  return {"", std::format("an entry of kind {}, as fd reads it", kind)};
}

auto EntriesAccess(const EntryFacts& f) -> EntryAccess {
  EntryAccess out;
  const bool on_box = f.fd_up && f.loaded;
  out.can_write = f.may_change && on_box && !f.learned && f.run_writable;
  out.can_forget = f.may_change && on_box && f.learned;
  out.can_reload = f.may_change && on_box && !f.learned;
  if (out.can_write) return out;
  if (!f.fd_up) {
    out.why = "fd is not answering, so the entries can neither be listed "
              "nor changed. Nothing is wrong with the table.";
    return out;
  }
  if (!f.loaded) {
    out.why = f.dirty
                  ? "This table is in your candidate and not on the box "
                    "yet, so there is nothing to put entries into. Apply "
                    "the candidate and it can be filled here."
                  : "The policy file declares this table and fd has not "
                    "loaded it. Applying the policy loads it.";
    if (f.may_declare && f.dirty) out.step = "review";
    return out;
  }
  if (!f.may_change) {
    out.why = "Your role may look at the entries and may not change them.";
    return out;
  }
  if (f.learned) {
    out.why = "Rules fill this table (remember), and each entry leaves by "
              "itself when its ttl is over. An entry can be forgotten "
              "early; none can be added by hand. For a list you keep by "
              "hand, declare a table of its own.";
    if (f.may_declare) out.step = "new";
    return out;
  }
  if (f.declared && f.cand_writable) {
    out.why = std::format(
        "Your candidate makes this table writable. The running policy "
        "still fills it from {} and nothing else. Apply the candidate and "
        "entries can be changed here.",
        f.source);
    if (f.may_declare) out.step = "review";
    return out;
  }
  out.why = std::format(
      "fd fills this table from {} and nothing else, so its entries "
      "cannot be changed from here or with einheit-f table add. Declared "
      "writable = true they can; the file is then fd's to rewrite.",
      f.source);
  if (f.may_declare && f.declared && f.simple) out.step = "writable";
  return out;
}

}  // namespace einheit::adapters::fw
