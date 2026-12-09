/// @file policy_builder.cc
/// @brief Builder rows to FWL and back. See policy_builder.h.

#include "adapters/fw/policy_builder.h"

#include <algorithm>
#include <cctype>
#include <format>
#include <regex>
#include <utility>

#include "f/policy/edit.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace policy = ::f::policy;

auto SplitLines(std::string_view doc) -> std::vector<std::string> {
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

auto Join(const std::vector<std::string>& lines) -> std::string {
  std::string out;
  for (const auto& l : lines) {
    out += l;
    out.push_back('\n');
  }
  return out;
}

auto Trim(std::string_view s) -> std::string_view {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' ||
                        s.back() == '\r')) {
    s.remove_suffix(1);
  }
  return s;
}

auto IsName(std::string_view s) -> bool {
  if (s.empty() || std::isdigit(static_cast<unsigned char>(s[0])) != 0) {
    return false;
  }
  return std::all_of(s.begin(), s.end(), [](unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
  });
}

auto IsNumber(std::string_view s) -> bool {
  return !s.empty() && s.size() <= 7 &&
         std::all_of(s.begin(), s.end(), [](unsigned char c) {
           return std::isdigit(c) != 0;
         });
}

// An IPv4 address, optionally with a prefix length. Deliberately
// strict: what the form holds must be what the compiler will read.
auto IsAddress(std::string_view s) -> bool {
  const auto slash = s.find('/');
  const auto addr = s.substr(0, slash);
  if (slash != std::string_view::npos) {
    const auto len = s.substr(slash + 1);
    if (!IsNumber(len) || std::stoi(std::string(len)) > 32) return false;
  }
  int parts = 0;
  size_t at = 0;
  while (at <= addr.size()) {
    const auto dot = addr.find('.', at);
    const auto part = addr.substr(
        at, dot == std::string_view::npos ? std::string_view::npos
                                          : dot - at);
    if (!IsNumber(part) || part.size() > 3 ||
        std::stoi(std::string(part)) > 255) {
      return false;
    }
    ++parts;
    if (dot == std::string_view::npos) break;
    at = dot + 1;
  }
  return parts == 4;
}

// What `f::policy` writes for the part of a rule the CLI can say.
auto CliSpec(const BuilderRule& r) -> policy::RuleSpec {
  policy::RuleSpec spec;
  spec.proto = r.proto;
  spec.from = r.src;
  spec.to = r.dst;
  spec.port = r.ports.size() == 1 ? r.ports[0] : 0;
  return spec;
}

// True when `set rule` could have been given this rule.
auto CliCanSay(const BuilderRule& r) -> bool {
  return (r.action == "allow" || r.action == "drop" ||
          r.action == "reject") &&
         r.src_table.empty() && r.dst_table.empty() &&
         r.ports.size() <= 1 && r.limit == 0;
}

// The condition, in `RuleSpec::Condition`'s order: protocol, source,
// destination, port.
auto Condition(const BuilderRule& r) -> std::string {
  if (r.src_table.empty() && r.dst_table.empty() && r.ports.size() <= 1) {
    return CliSpec(r).Condition();
  }
  std::vector<std::string> terms;
  if (!r.proto.empty()) terms.push_back("pkt.proto == " + r.proto);
  if (!r.src_table.empty()) {
    terms.push_back("pkt.src_ip in " + r.src_table);
  } else if (!r.src.empty()) {
    terms.push_back(std::format(
        "pkt.src_ip {} {}",
        r.src.find('/') == std::string::npos ? "==" : "in", r.src));
  }
  if (!r.dst_table.empty()) {
    terms.push_back("pkt.dst_ip in " + r.dst_table);
  } else if (!r.dst.empty()) {
    terms.push_back(std::format(
        "pkt.dst_ip {} {}",
        r.dst.find('/') == std::string::npos ? "==" : "in", r.dst));
  }
  if (r.ports.size() == 1) {
    terms.push_back(std::format("pkt.dst_port == {}", r.ports[0]));
  } else if (r.ports.size() > 1) {
    std::string list;
    for (const int p : r.ports) {
      list += (list.empty() ? "" : ", ") + std::to_string(p);
    }
    terms.push_back("pkt.dst_port in [" + list + "]");
  }
  std::string out;
  for (const auto& t : terms) out += (out.empty() ? "" : " and ") + t;
  return out;
}

// One `a op b` term of a condition into `r`. Empty when the form holds
// it, else why not, naming the term.
auto TakeTerm(std::string_view term, BuilderRule* r) -> std::string {
  const auto no = [term] {
    return std::format("the form has no field for `{}`", term);
  };
  if (term.starts_with("not ") || term.starts_with("(") ||
      term.find(" or ") != std::string_view::npos) {
    return std::format(
        "the form joins its conditions with `and` only, and this rule "
        "says `{}`",
        term);
  }
  const auto sp1 = term.find(' ');
  if (sp1 == std::string_view::npos) return no();
  const auto sp2 = term.find(' ', sp1 + 1);
  if (sp2 == std::string_view::npos) return no();
  const auto field = term.substr(0, sp1);
  const auto op = term.substr(sp1 + 1, sp2 - sp1 - 1);
  const auto value = term.substr(sp2 + 1);
  const auto twice = [field] {
    return std::format(
        "the form holds one condition on `{}`, and this rule has two",
        field);
  };
  const auto cannot = [term] {
    return std::format("the form cannot say `{}`", term);
  };
  if (field == "pkt.proto") {
    if (!r->proto.empty()) return twice();
    if (op != "==" ||
        (value != "tcp" && value != "udp" && value != "icmp")) {
      return std::format(
          "the form's protocols are tcp, udp and icmp, and this rule "
          "says `{}`",
          term);
    }
    r->proto = std::string(value);
    return {};
  }
  if (field == "pkt.src_ip") {
    if (!r->src.empty() || !r->src_table.empty()) return twice();
    if (op == "==" && IsAddress(value) &&
        value.find('/') == std::string_view::npos) {
      r->src = std::string(value);
      return {};
    }
    if (op == "in" && IsAddress(value) &&
        value.find('/') != std::string_view::npos) {
      r->src = std::string(value);
      return {};
    }
    if (op == "in" && IsName(value)) {
      r->src_table = std::string(value);
      return {};
    }
    return cannot();
  }
  if (field == "pkt.dst_ip") {
    if (!r->dst.empty() || !r->dst_table.empty()) return twice();
    if (op == "in" && IsName(value)) {
      r->dst_table = std::string(value);
      return {};
    }
    if (!IsAddress(value)) return cannot();
    const bool cidr = value.find('/') != std::string_view::npos;
    if ((op == "==" && cidr) || (op == "in" && !cidr) ||
        (op != "==" && op != "in")) {
      return cannot();
    }
    r->dst = std::string(value);
    return {};
  }
  if (field == "pkt.dst_port") {
    if (!r->ports.empty()) return twice();
    if (op == "==" && IsNumber(value)) {
      r->ports.push_back(std::stoi(std::string(value)));
      return {};
    }
    if (op == "in" && value.size() > 2 && value.front() == '[' &&
        value.back() == ']') {
      // Read loosely: `[22,80]` and `[22]` are ports the form holds,
      // though it writes them `[22, 80]` and `== 22`.
      auto list = value.substr(1, value.size() - 2);
      while (true) {
        const auto comma = list.find(',');
        const auto item = Trim(list.substr(0, comma));
        if (!IsNumber(item)) return cannot();
        r->ports.push_back(std::stoi(std::string(item)));
        if (comma == std::string_view::npos) break;
        list = list.substr(comma + 1);
      }
      return {};
    }
    return cannot();
  }
  return no();
}

// The comment lines directly above line `at` (0-based), as a range.
auto CommentAbove(const std::vector<std::string>& lines, size_t at)
    -> std::pair<size_t, size_t> {
  size_t first = at;
  while (first > 0 && Trim(lines[first - 1]).starts_with("#")) --first;
  return {first, at};
}

auto CommentText(const std::vector<std::string>& lines, size_t first,
                 size_t last) -> std::string {
  std::string out;
  for (size_t i = first; i < last; ++i) {
    auto t = Trim(lines[i]);
    t.remove_prefix(1);
    if (!out.empty()) out.push_back(' ');
    out += std::string(Trim(t));
  }
  return out;
}

// A comment as the lines it is written on. One line of prose is one
// `#` line; a newline in it would start a statement.
auto CommentLines(std::string_view comment) -> std::vector<std::string> {
  std::string flat;
  for (const char c : Trim(comment)) {
    flat.push_back(c == '\n' || c == '\r' ? ' ' : c);
  }
  if (flat.empty()) return {};
  return {"# " + flat};
}

struct Located {
  policy::PolicyView view;
  std::vector<const policy::Statement*> stmts;
  /// True when `f::policy` counts statements of a following block as
  /// this zone's, so its own placement cannot be used.
  bool foreign_tail = false;
};

// The first line (1-based) after `zone`'s `@xdp` header that opens
// another block, or 0 when the zone's block runs to the end.
//
// `f::policy` knows `@xdp` blocks only: a `@tc_ingress(...)` block
// below an `@xdp` one reads to it as more statements of that zone.
// The builder must not list, number or move those as the zone's.
auto BlockEnd(std::string_view document, const std::string& zone) -> int {
  const auto lines = SplitLines(document);
  bool inside = false;
  for (size_t i = 0; i < lines.size(); ++i) {
    const auto t = Trim(lines[i]);
    if (!t.starts_with("@")) continue;
    if (inside) return static_cast<int>(i) + 1;
    auto head = std::string(t.substr(0, t.find('#')));
    head.erase(std::remove(head.begin(), head.end(), ' '), head.end());
    if (head == "@xdp(" + zone + ")") inside = true;
  }
  return 0;
}

auto OwnStatements(const policy::PolicyView& view, std::string_view document,
                   const std::string& zone, bool* foreign)
    -> std::vector<const policy::Statement*> {
  const int end = BlockEnd(document, zone);
  std::vector<const policy::Statement*> out;
  for (const auto* s : view.InZone(zone)) {
    if (end != 0 && s->line >= end) {
      if (foreign != nullptr) *foreign = true;
      continue;
    }
    out.push_back(s);
  }
  return out;
}

auto Locate(std::string_view document, const std::string& zone)
    -> std::expected<Located, std::string> {
  Located out;
  out.view = policy::ReadPolicy(document);
  if (std::find(out.view.zones.begin(), out.view.zones.end(), zone) ==
      out.view.zones.end()) {
    return std::unexpected(
        std::format("the policy has no `@xdp({})` block", zone));
  }
  out.stmts = OwnStatements(out.view, document, zone, &out.foreign_tail);
  return out;
}

auto NoSuch(const std::string& zone, size_t n, int index) -> std::string {
  return std::format("zone '{}' has {} statement(s); there is no {}", zone,
                     n, index);
}

// The 0-based line of `zone`'s `@xdp(...)` header, or the end.
auto HeaderLine(const std::vector<std::string>& lines,
                const std::string& zone) -> size_t {
  for (size_t i = 0; i < lines.size(); ++i) {
    auto head = std::string(Trim(lines[i]));
    head = head.substr(0, head.find('#'));
    head.erase(std::remove(head.begin(), head.end(), ' '), head.end());
    if (head == "@xdp(" + zone + ")") return i;
  }
  return lines.size();
}

// The 0-based line a statement put at `position` of the block goes
// before: 0 is where `set rule` puts one (after the last guarded
// statement, else before the first that acts on every packet), 1..n
// above that statement and its comment, n + 1 after the last.
auto InsertIndex(const Located& where, const std::vector<std::string>& lines,
                 int position, const std::string& zone = {}) -> size_t {
  const auto n = static_cast<int>(where.stmts.size());
  if (where.stmts.empty()) {
    // An empty block: right under its header.
    const auto head = HeaderLine(lines, zone);
    return head < lines.size() ? head + 1 : lines.size();
  }
  if (position == 0) {
    const policy::Statement* last_guarded = nullptr;
    for (const auto* s : where.stmts) {
      if (s->guarded) last_guarded = s;
    }
    if (last_guarded != nullptr) {
      return static_cast<size_t>(last_guarded->line - 1 +
                                 last_guarded->lines);
    }
    const auto* target = where.stmts.back();
    for (const auto* s : where.stmts) {
      const bool acts = !s->guarded &&
                        (s->verb == policy::Verb::kDefault ||
                         s->text.starts_with("allow") ||
                         s->text.starts_with("drop") ||
                         s->text.starts_with("reject") ||
                         s->text.starts_with("masquerade") ||
                         s->text.starts_with("redirect"));
      if (acts) {
        target = s;
        break;
      }
    }
    return CommentAbove(lines, static_cast<size_t>(target->line) - 1).first;
  }
  if (position <= n) {
    const auto* before = where.stmts[static_cast<size_t>(position) - 1];
    return CommentAbove(lines, static_cast<size_t>(before->line) - 1).first;
  }
  const auto* last = where.stmts.back();
  return static_cast<size_t>(last->line - 1 + last->lines);
}

// A pasted text as lines: line ends made `\n`, empty lines at either
// end taken off (those at the front counted), and the indentation
// every other line has in common taken off (its width counted).
struct Normalised {
  std::vector<std::string> lines;
  int skipped = 0;
  int dedent = 0;
};

auto Normalise(std::string_view text) -> Normalised {
  std::string flat;
  for (size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '\r') {
      if (i + 1 < text.size() && text[i + 1] == '\n') continue;
      flat.push_back('\n');
      continue;
    }
    // A tab is two columns, as the editor indents.
    if (text[i] == '\t') {
      flat += "  ";
      continue;
    }
    flat.push_back(text[i]);
  }
  Normalised out;
  out.lines = SplitLines(flat);
  for (auto& l : out.lines) {
    while (!l.empty() && l.back() == ' ') l.pop_back();
  }
  while (!out.lines.empty() && out.lines.front().empty()) {
    out.lines.erase(out.lines.begin());
    ++out.skipped;
  }
  while (!out.lines.empty() && out.lines.back().empty()) {
    out.lines.pop_back();
  }
  size_t common = std::string::npos;
  for (const auto& l : out.lines) {
    if (l.empty()) continue;
    common = std::min(common, l.find_first_not_of(' '));
  }
  if (common != std::string::npos && common > 0) {
    for (auto& l : out.lines) {
      if (!l.empty()) l = l.substr(common);
    }
    out.dedent = static_cast<int>(common);
  }
  return out;
}

// The first statement of a pasted text, for a summary: its first line
// that is not a comment, and how many more lines there are.
auto PasteHead(const std::vector<std::string>& lines) -> std::string {
  std::string head;
  int more = 0;
  for (const auto& l : lines) {
    const auto t = Trim(l);
    if (t.empty() || t.starts_with("#")) continue;
    if (head.empty()) {
      head = std::string(t);
    } else {
      ++more;
    }
  }
  if (head.empty()) head = "a comment";
  if (head.size() > 80) head = head.substr(0, 77) + "...";
  return more == 0 ? head : std::format("{} (+{} line(s))", head, more);
}

}  // namespace

auto RuleRefusal(const BuilderRule& r) -> std::string {
  if (r.action != "allow" && r.action != "drop" && r.action != "reject" &&
      r.action != "count") {
    return std::format(
        "'{}' is not an action: allow, drop, reject or count", r.action);
  }
  if (r.action == "count") {
    if (!IsName(r.counter)) {
      return "a counter needs a name: letters, digits and _";
    }
    if (r.limit != 0) return "a counter is not rate limited here";
  } else if (!r.counter.empty()) {
    return "only `count` has a counter name";
  }
  if (!r.proto.empty() && r.proto != "tcp" && r.proto != "udp" &&
      r.proto != "icmp") {
    return std::format("'{}' is not a protocol: tcp, udp or icmp", r.proto);
  }
  if (!r.src.empty() && !r.src_table.empty()) {
    return "the source is an address or a table, not both";
  }
  if (!r.src.empty() && !IsAddress(r.src)) {
    return std::format("'{}' is not an IPv4 address or prefix", r.src);
  }
  if (!r.src_table.empty() && !IsName(r.src_table)) {
    return std::format("'{}' is not a table name", r.src_table);
  }
  if (!r.dst.empty() && !r.dst_table.empty()) {
    return "the destination is an address or a table, not both";
  }
  if (!r.dst.empty() && !IsAddress(r.dst)) {
    return std::format("'{}' is not an IPv4 address or prefix", r.dst);
  }
  if (!r.dst_table.empty() && !IsName(r.dst_table)) {
    return std::format("'{}' is not a table name", r.dst_table);
  }
  for (const int p : r.ports) {
    if (p < 1 || p > 65535) {
      return std::format("port {} is outside 1-65535", p);
    }
  }
  if (!r.ports.empty() && r.proto != "tcp" && r.proto != "udp") {
    // The CLI's words (f::policy::RuleSpec::Refusal), for the same
    // reason: the compiler does not infer the guard.
    return "a port needs a protocol: choose tcp or udp. FWL does not "
           "infer the guard, and without it the rule reads whatever "
           "bytes sit at the port offset of a packet that has no ports";
  }
  if (r.limit < 0 || r.limit > 1000000) {
    return "a rate limit is 1 to 1000000 a second";
  }
  if (r.action != "count" && Condition(r).empty() && r.limit == 0) {
    return "a rule with no match condition acts on every packet: that "
           "is what the zone's default is for";
  }
  return {};
}

auto RenderRule(const BuilderRule& r)
    -> std::expected<std::string, std::string> {
  if (auto why = RuleRefusal(r); !why.empty()) {
    return std::unexpected(why);
  }
  const auto cond = Condition(r);
  std::string out = r.action;
  if (r.action == "count") out += " " + r.counter;
  if (!cond.empty()) out += " if " + cond;
  if (r.limit > 0) {
    out += std::format(" limited by rate_limit({}, per=src_ip)", r.limit);
  }
  return out;
}

auto ReadRule(std::string_view statement)
    -> std::expected<BuilderRule, std::string> {
  BuilderRule r;
  auto rest = statement;
  const auto sp = rest.find(' ');
  r.action = std::string(rest.substr(0, sp));
  rest = sp == std::string_view::npos ? std::string_view{}
                                      : rest.substr(sp + 1);
  if (r.action.empty()) {
    return std::unexpected(std::string("there is no statement to read"));
  }
  if (r.action == "default") {
    return std::unexpected(std::string(
        "this is the zone's default, which the form does not write: "
        "change it as FWL"));
  }
  if (r.action == "count") {
    const auto end = rest.find(' ');
    r.counter = std::string(rest.substr(0, end));
    rest = end == std::string_view::npos ? std::string_view{}
                                         : rest.substr(end + 1);
  } else if (r.action != "allow" && r.action != "drop" &&
             r.action != "reject") {
    return std::unexpected(std::format(
        "the form writes allow, drop, reject and count rules, and this "
        "statement is `{}`",
        r.action));
  }
  constexpr std::string_view kLimit = "limited by rate_limit(";
  constexpr std::string_view kPer = ", per=src_ip)";
  std::string_view cond;
  if (rest.starts_with("if ")) {
    cond = rest.substr(3);
    if (const auto at = cond.find(" limited by ");
        at != std::string_view::npos) {
      rest = cond.substr(at + 1);
      cond = cond.substr(0, at);
    } else {
      rest = {};
    }
  }
  if (!rest.empty()) {
    if (!rest.starts_with("limited by ")) {
      return std::unexpected(std::format("the form cannot say `{}`", rest));
    }
    if (!rest.starts_with(kLimit) || !rest.ends_with(kPer)) {
      return std::unexpected(std::format(
          "the form's rate limit is per source address, "
          "`rate_limit(<n>, per=src_ip)`, and this rule says `{}`",
          rest));
    }
    const auto n = rest.substr(kLimit.size(),
                               rest.size() - kLimit.size() - kPer.size());
    if (!IsNumber(n) || std::stoi(std::string(n)) == 0) {
      return std::unexpected(std::format("the form cannot say `{}`", rest));
    }
    r.limit = std::stoi(std::string(n));
  }
  while (!cond.empty()) {
    const auto conj = cond.find(" and ");
    if (auto why = TakeTerm(cond.substr(0, conj), &r); !why.empty()) {
      return std::unexpected(why);
    }
    if (conj == std::string_view::npos) break;
    cond = cond.substr(conj + 5);
  }
  if (auto why = RuleRefusal(r); !why.empty()) {
    return std::unexpected(why);
  }
  return r;
}

auto ParseRule(std::string_view statement) -> std::optional<BuilderRule> {
  const auto r = ReadRule(statement);
  if (!r) return std::nullopt;
  // Only what renders back to exactly this text is the form's to
  // rewrite in place. That refuses terms in another order and a port
  // list written another way, which `ReadRule` takes.
  const auto back = RenderRule(*r);
  if (!back || *back != statement) return std::nullopt;
  return *r;
}

auto RuleFromForm(const json& form)
    -> std::expected<BuilderRule, std::string> {
  auto text = [&form](const char* key) {
    const auto it = form.find(key);
    return it != form.end() && it->is_string()
               ? std::string(Trim(it->get<std::string>()))
               : std::string();
  };
  BuilderRule r;
  r.action = text("action");
  if (r.action == "count") r.counter = text("counter");
  r.proto = text("proto");
  if (r.proto == "any") r.proto.clear();
  const auto kind = text("src_kind");
  if (kind == "table") {
    r.src_table = text("src");
  } else if (kind != "any") {
    r.src = text("src");
  }
  // `dst_kind` is the form's; a caller that sends only `dst` means an
  // address, as before the form could name a table.
  const auto dst_kind = text("dst_kind");
  if (dst_kind == "table") {
    r.dst_table = text("dst");
  } else if (dst_kind != "any") {
    r.dst = text("dst");
  }
  auto ports = text("ports");
  for (auto& c : ports) {
    if (c == ',') c = ' ';
  }
  size_t at = 0;
  while (at < ports.size()) {
    while (at < ports.size() && ports[at] == ' ') ++at;
    auto end = ports.find(' ', at);
    if (end == std::string::npos) end = ports.size();
    if (end > at) {
      const auto item = ports.substr(at, end - at);
      if (!IsNumber(item)) {
        return std::unexpected(
            std::format("'{}' is not a port number", item));
      }
      r.ports.push_back(std::stoi(item));
    }
    at = end;
  }
  if (const auto limit = text("limit"); !limit.empty()) {
    if (!IsNumber(limit)) {
      return std::unexpected(
          std::format("'{}' is not a number of packets a second", limit));
    }
    r.limit = std::stoi(limit);
  }
  if (auto why = RuleRefusal(r); !why.empty()) {
    return std::unexpected(why);
  }
  return r;
}

auto AddRule(std::string_view document, const std::string& zone,
             const BuilderRule& rule, int position,
             std::string_view comment)
    -> std::expected<BuilderEdit, std::string> {
  const auto statement = RenderRule(rule);
  if (!statement) return std::unexpected(statement.error());
  auto where = Locate(document, zone);
  if (!where) return std::unexpected(where.error());
  for (const auto* s : where->stmts) {
    if (s->text == *statement) {
      return std::unexpected(std::format(
          "zone '{}' already has that rule, at position {}", zone,
          s->index));
    }
  }
  BuilderEdit out;
  out.summary = std::format("add to {}: {}", zone, *statement);
  const auto n = static_cast<int>(where->stmts.size());
  if (position < 0 || position > n + 1) {
    return std::unexpected(NoSuch(zone, where->stmts.size(), position));
  }

  // The CLI's own edit, when it is one the CLI makes: same statement,
  // same place.
  if (position == 0 && comment.empty() && CliCanSay(rule) &&
      !where->foreign_tail) {
    auto edited =
        policy::AddRule(document, zone, rule.action, CliSpec(rule));
    if (!edited) return std::unexpected(edited.error());
    out.document = std::move(edited->document);
    return out;
  }

  auto lines = SplitLines(document);
  const size_t at = InsertIndex(*where, lines, position, zone);
  auto insert = CommentLines(comment);
  insert.push_back(*statement);
  // As `set rule` leaves it: a rule put at the end of the guarded
  // rules is set off from what follows by an empty line.
  if (position == 0 && at < lines.size() && !lines[at].empty()) {
    insert.emplace_back();
  }
  lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(at),
               insert.begin(), insert.end());
  out.document = Join(lines);
  return out;
}

auto ReplaceRule(std::string_view document, const std::string& zone,
                 int index, const BuilderRule& rule,
                 std::string_view comment)
    -> std::expected<BuilderEdit, std::string> {
  const auto statement = RenderRule(rule);
  if (!statement) return std::unexpected(statement.error());
  auto where = Locate(document, zone);
  if (!where) return std::unexpected(where.error());
  if (index < 1 || index > static_cast<int>(where->stmts.size())) {
    return std::unexpected(NoSuch(zone, where->stmts.size(), index));
  }
  const auto* target = where->stmts[static_cast<size_t>(index) - 1];
  // Only a statement the form could read is the form's to rewrite.
  if (!ParseRule(target->text)) {
    return std::unexpected(
        "this statement is not one the builder can express; change it "
        "in the editor");
  }
  for (const auto* s : where->stmts) {
    if (s != target && s->text == *statement) {
      return std::unexpected(std::format(
          "zone '{}' already has that rule, at position {}", zone,
          s->index));
    }
  }
  auto lines = SplitLines(document);
  const auto at = static_cast<size_t>(target->line) - 1;
  const auto [first, last] = CommentAbove(lines, at);
  auto with = CommentLines(comment);
  with.push_back(*statement);
  lines.erase(lines.begin() + static_cast<std::ptrdiff_t>(first),
              lines.begin() + static_cast<std::ptrdiff_t>(
                                  at + static_cast<size_t>(target->lines)));
  lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(first),
               with.begin(), with.end());
  (void)last;
  return BuilderEdit{
      .document = Join(lines),
      .summary = std::format("change in {}: {} (was: {})", zone, *statement,
                             target->text)};
}

auto RemoveRule(std::string_view document, const std::string& zone,
                int index) -> std::expected<BuilderEdit, std::string> {
  auto where = Locate(document, zone);
  if (!where) return std::unexpected(where.error());
  if (index < 1 || index > static_cast<int>(where->stmts.size())) {
    return std::unexpected(NoSuch(zone, where->stmts.size(), index));
  }
  const auto* target = where->stmts[static_cast<size_t>(index) - 1];
  if (target->verb == policy::Verb::kDefault) {
    return std::unexpected(
        "the zone's default is not a rule to remove; change it in the "
        "editor");
  }
  auto lines = SplitLines(document);
  const auto at = static_cast<size_t>(target->line) - 1;
  const auto first = CommentAbove(lines, at).first;
  lines.erase(lines.begin() + static_cast<std::ptrdiff_t>(first),
              lines.begin() + static_cast<std::ptrdiff_t>(
                                  at + static_cast<size_t>(target->lines)));
  return BuilderEdit{
      .document = Join(lines),
      .summary = std::format("remove from {}: {}", zone, target->text)};
}

auto MoveRule(std::string_view document, const std::string& zone,
              int index, int delta)
    -> std::expected<BuilderEdit, std::string> {
  auto where = Locate(document, zone);
  if (!where) return std::unexpected(where.error());
  const auto n = static_cast<int>(where->stmts.size());
  if (index < 1 || index > n) {
    return std::unexpected(NoSuch(zone, where->stmts.size(), index));
  }
  if (delta != 1 && delta != -1) {
    return std::unexpected("a rule moves one place at a time");
  }
  const int other = index + delta;
  if (other < 1 || other > n) {
    return std::unexpected(delta < 0 ? "it is the first statement already"
                                     : "it is the last statement already");
  }
  const auto* a = where->stmts[static_cast<size_t>(std::min(index, other)) -
                               1];
  const auto* b = where->stmts[static_cast<size_t>(std::max(index, other)) -
                               1];
  if (a->verb == policy::Verb::kDefault ||
      b->verb == policy::Verb::kDefault) {
    return std::unexpected(
        "the zone's default stays last: nothing after it is ever reached");
  }
  auto lines = SplitLines(document);
  const auto a_at = static_cast<size_t>(a->line) - 1;
  const auto b_at = static_cast<size_t>(b->line) - 1;
  const auto a_first = CommentAbove(lines, a_at).first;
  const auto a_end = a_at + static_cast<size_t>(a->lines);
  const auto b_first = CommentAbove(lines, b_at).first;
  const auto b_end = b_at + static_cast<size_t>(b->lines);
  if (b_first < a_end) {
    return std::unexpected("these two statements cannot be told apart");
  }
  // [a][between][b] becomes [b][between][a]: blank lines and loose
  // comments between the two stay where they are.
  std::vector<std::string> out(lines.begin(),
                               lines.begin() +
                                   static_cast<std::ptrdiff_t>(a_first));
  out.insert(out.end(), lines.begin() + static_cast<std::ptrdiff_t>(b_first),
             lines.begin() + static_cast<std::ptrdiff_t>(b_end));
  out.insert(out.end(), lines.begin() + static_cast<std::ptrdiff_t>(a_end),
             lines.begin() + static_cast<std::ptrdiff_t>(b_first));
  out.insert(out.end(), lines.begin() + static_cast<std::ptrdiff_t>(a_first),
             lines.begin() + static_cast<std::ptrdiff_t>(a_end));
  out.insert(out.end(), lines.begin() + static_cast<std::ptrdiff_t>(b_end),
             lines.end());
  const auto* moved = where->stmts[static_cast<size_t>(index) - 1];
  return BuilderEdit{
      .document = Join(out),
      .summary = std::format("move {} in {}: {}", delta < 0 ? "up" : "down",
                             zone, moved->text)};
}

auto MoveRuleTo(std::string_view document, const std::string& zone,
                int index, int to)
    -> std::expected<BuilderEdit, std::string> {
  auto where = Locate(document, zone);
  if (!where) return std::unexpected(where.error());
  const auto n = static_cast<int>(where->stmts.size());
  if (index < 1 || index > n) {
    return std::unexpected(NoSuch(zone, where->stmts.size(), index));
  }
  if (to < 1 || to > n) {
    return std::unexpected(std::format(
        "zone {} has {} statement(s): there is no position {}", zone, n,
        to));
  }
  const std::string text = where->stmts[static_cast<size_t>(index) - 1]->text;
  BuilderEdit out{.document = std::string(document), .summary = ""};
  if (to == index) return out;
  const int delta = to > index ? 1 : -1;
  for (int at = index; at != to; at += delta) {
    auto step = MoveRule(out.document, zone, at, delta);
    if (!step) return std::unexpected(step.error());
    out.document = std::move(step->document);
  }
  out.summary = std::format("move in {}: rule {} to position {}: {}", zone,
                            index, to, text);
  return out;
}

auto RawRefusal(std::string_view text) -> std::string {
  const auto norm = Normalise(text);
  bool any = false;
  for (size_t i = 0; i < norm.lines.size(); ++i) {
    const auto t = Trim(norm.lines[i]);
    if (t.empty() || t.starts_with("#")) continue;
    any = true;
    const auto line = static_cast<int>(i) + 1 + norm.skipped;
    if (t.starts_with("@")) {
      return std::format(
          "line {} opens a block ({}): what is pasted here goes inside "
          "the zone's block, so paste its statements, or write a new "
          "block in the editor",
          line, std::string(t.substr(0, t.find(')') + 1)));
    }
    for (const char* word : {"zone", "endpoints", "table", "def"}) {
      const std::string w = word;
      if (t.starts_with(w + " ") || t == w) {
        return std::format(
            "line {} is a `{}`, which is declared outside a zone's block: "
            "write it in the editor",
            line, w);
      }
    }
  }
  if (!any) return "there is no statement in it";
  return {};
}

namespace {

// `text` in place of lines [first, end) of `document`, at the place
// `zone`'s statements put it.
auto SpliceRaw(std::string_view document, size_t first, size_t end,
               std::string_view text, std::string summary)
    -> std::expected<RawEdit, std::string> {
  if (auto why = RawRefusal(text); !why.empty()) {
    return std::unexpected(why);
  }
  const auto norm = Normalise(text);
  auto lines = SplitLines(document);
  first = std::min(first, lines.size());
  end = std::clamp(end, first, lines.size());
  lines.erase(lines.begin() + static_cast<std::ptrdiff_t>(first),
              lines.begin() + static_cast<std::ptrdiff_t>(end));
  lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(first),
               norm.lines.begin(), norm.lines.end());
  RawEdit out;
  out.document = Join(lines);
  out.summary = std::move(summary) + PasteHead(norm.lines);
  out.first_line = static_cast<int>(first) + 1;
  out.lines = static_cast<int>(norm.lines.size());
  out.dedent = norm.dedent;
  out.skipped = norm.skipped;
  return out;
}

}  // namespace

auto InsertStatements(std::string_view document, const std::string& zone,
                      int position, std::string_view text)
    -> std::expected<RawEdit, std::string> {
  auto where = Locate(document, zone);
  if (!where) return std::unexpected(where.error());
  const auto n = static_cast<int>(where->stmts.size());
  if (position < 0 || position > n + 1) {
    return std::unexpected(NoSuch(zone, where->stmts.size(), position));
  }
  const auto lines = SplitLines(document);
  const auto at = InsertIndex(*where, lines, position, zone);
  return SpliceRaw(document, at, at, text,
                   position == 0
                       ? std::format("paste into {}: ", zone)
                       : std::format("paste into {} at {}: ", zone,
                                     std::min(position, n + 1)));
}

auto ReplaceStatement(std::string_view document, const std::string& zone,
                      int index, std::string_view text)
    -> std::expected<RawEdit, std::string> {
  auto where = Locate(document, zone);
  if (!where) return std::unexpected(where.error());
  if (index < 1 || index > static_cast<int>(where->stmts.size())) {
    return std::unexpected(NoSuch(zone, where->stmts.size(), index));
  }
  const auto* target = where->stmts[static_cast<size_t>(index) - 1];
  const auto lines = SplitLines(document);
  const auto at = static_cast<size_t>(target->line) - 1;
  const auto first = CommentAbove(lines, at).first;
  return SpliceRaw(document, first, at + static_cast<size_t>(target->lines),
                   text,
                   std::format("change {} in {} (was: {}): ", index, zone,
                               target->text));
}

auto StatementSource(std::string_view document, const std::string& zone,
                     int index) -> std::expected<std::string, std::string> {
  auto where = Locate(document, zone);
  if (!where) return std::unexpected(where.error());
  if (index < 1 || index > static_cast<int>(where->stmts.size())) {
    return std::unexpected(NoSuch(zone, where->stmts.size(), index));
  }
  const auto* target = where->stmts[static_cast<size_t>(index) - 1];
  const auto lines = SplitLines(document);
  const auto at = static_cast<size_t>(target->line) - 1;
  const auto first = CommentAbove(lines, at).first;
  std::string out;
  const auto end =
      std::min(lines.size(), at + static_cast<size_t>(target->lines));
  for (size_t i = first; i < end; ++i) {
    if (!out.empty()) out.push_back('\n');
    out += lines[i];
  }
  return out;
}

auto MapPasted(const RawEdit& edit, const json& diagnostics,
               std::string_view file) -> json {
  json out = json::array();
  if (!diagnostics.is_array()) return out;
  for (auto d : diagnostics) {
    const int line = d.value("line", 0);
    const bool inside = line >= edit.first_line &&
                        line < edit.first_line + edit.lines &&
                        d.value("file", std::string()) == file;
    if (inside) {
      d["where"] = "paste";
      d["doc_line"] = line;
      d["line"] = line - edit.first_line + 1 + edit.skipped;
      if (d.value("col", 0) > 0) d["col"] = d.value("col", 0) + edit.dedent;
    } else {
      d["where"] = "elsewhere";
    }
    out.push_back(std::move(d));
  }
  return out;
}

namespace {

// A zone's declaration on one line: indent, name, port list, the
// attribute block's inside (if any), and a trailing comment.
struct ZoneDecl {
  size_t line = 0;
  bool found = false;
  bool whole = false;
  std::string head;
  std::string attrs;
  std::string tail;
};

auto FindZoneDecl(const std::vector<std::string>& lines,
                  const std::string& zone) -> ZoneDecl {
  static const std::regex kStart(R"(^\s*zone\s+([A-Za-z_][A-Za-z0-9_]*)\b)");
  static const std::regex kWhole(
      R"(^(\s*zone\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*\[[^\]#]*\]))"
      R"(\s*(?:\{([^}#]*)\})?(\s*(?:#.*)?)$)");
  ZoneDecl d;
  for (size_t i = 0; i < lines.size(); ++i) {
    std::smatch m;
    if (!std::regex_search(lines[i], m, kStart) || m[1] != zone) continue;
    d.found = true;
    d.line = i;
    if (std::regex_match(lines[i], m, kWhole)) {
      d.whole = true;
      d.head = m[1];
      d.attrs = m[2];
      d.tail = m[3];
    }
    break;
  }
  return d;
}

// The `name = value` pairs of an attribute block, in order.
auto ZoneAttrs(const std::string& inside)
    -> std::vector<std::pair<std::string, std::string>> {
  static const std::regex kPair(R"(([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\S+))");
  std::vector<std::pair<std::string, std::string>> out;
  for (std::sregex_iterator it(inside.begin(), inside.end(), kPair), end;
       it != end; ++it) {
    out.emplace_back((*it)[1], (*it)[2]);
  }
  return out;
}

}  // namespace

auto ReadZoneObserving(std::string_view document, const std::string& zone)
    -> ZoneObserving {
  const auto decl = FindZoneDecl(SplitLines(document), zone);
  ZoneObserving out;
  out.declared = decl.found;
  out.editable = decl.whole;
  for (const auto& [name, value] : ZoneAttrs(decl.attrs)) {
    if (name == "drop_events") out.drop_events = value != "off";
    if (name == "stats") out.stats = value == "on";
  }
  return out;
}

auto ObserveZone(std::string_view document, const std::string& zone,
                 const std::string& what)
    -> std::expected<BuilderEdit, std::string> {
  if (what != "drop_events" && what != "stats") {
    return std::unexpected(std::string(
        "a zone can be asked for drop_events or stats, nothing else here"));
  }
  auto lines = SplitLines(document);
  const auto decl = FindZoneDecl(lines, zone);
  if (!decl.found) {
    return std::unexpected(
        std::format("the policy declares no zone {}", zone));
  }
  if (!decl.whole) {
    return std::unexpected(std::format(
        "zone {} is declared over several lines: change it in the editor",
        zone));
  }
  // One rate for the box: take the one the document already names.
  std::string value = "on";
  if (what == "drop_events") {
    static const std::regex kRate(R"(\bdrop_events\s*=\s*(\S+))");
    for (const auto& l : lines) {
      const auto code = l.substr(0, l.find('#'));
      std::smatch m;
      if (std::regex_search(code, m, kRate) && m[1] != "off" &&
          m[1] != "on") {
        value = m[1];
        // A closing brace directly after the number is not part of it.
        while (!value.empty() && !std::isdigit(static_cast<unsigned char>(
                                     value.back()))) {
          value.pop_back();
        }
        if (value.empty()) value = "on";
        break;
      }
    }
  }
  auto attrs = ZoneAttrs(decl.attrs);
  bool had = false;
  for (auto& [name, v] : attrs) {
    if (name != what) continue;
    if (v != "off") {
      return std::unexpected(
          std::format("zone {} already says {} = {}", zone, what, v));
    }
    v = value;
    had = true;
  }
  if (!had) attrs.emplace_back(what, value);
  std::string block;
  for (const auto& [name, v] : attrs) {
    block += std::format("{}{} = {}", block.empty() ? "" : "  ", name, v);
  }
  const auto statement = std::format("{} {{ {} }}", decl.head, block);
  lines[decl.line] = statement + decl.tail;
  const auto start = statement.find_first_not_of(" \t");
  return BuilderEdit{
      Join(lines),
      std::format("observe {}: {}", zone, statement.substr(start))};
}

auto UnobserveZone(std::string_view document, const std::string& zone,
                   const std::string& what)
    -> std::expected<BuilderEdit, std::string> {
  if (what != "drop_events" && what != "stats") {
    return std::unexpected(std::string(
        "a zone can be asked for drop_events or stats, nothing else here"));
  }
  auto lines = SplitLines(document);
  const auto decl = FindZoneDecl(lines, zone);
  if (!decl.found) {
    return std::unexpected(
        std::format("the policy declares no zone {}", zone));
  }
  if (!decl.whole) {
    return std::unexpected(std::format(
        "zone {} is declared over several lines: change it in the editor",
        zone));
  }
  auto attrs = ZoneAttrs(decl.attrs);
  const auto before = attrs.size();
  bool was_on = false;
  std::erase_if(attrs, [&](const auto& a) {
    if (a.first != what) return false;
    was_on = a.second != "off";
    return true;
  });
  if (attrs.size() == before || !was_on) {
    return std::unexpected(
        std::format("zone {} does not record {}: it is off already", zone,
                    what));
  }
  std::string block;
  for (const auto& [name, v] : attrs) {
    block += std::format("{}{} = {}", block.empty() ? "" : "  ", name, v);
  }
  const auto statement =
      block.empty() ? decl.head
                    : std::format("{} {{ {} }}", decl.head, block);
  lines[decl.line] = statement + decl.tail;
  const auto start = statement.find_first_not_of(" \t");
  return BuilderEdit{
      Join(lines),
      std::format("stop observing {} ({} off): {}", zone, what,
                  statement.substr(start))};
}

auto BuilderView(std::string_view document) -> json {
  const auto view = policy::ReadPolicy(document);
  const auto lines = SplitLines(document);
  json zones = json::array();
  for (const auto& zone : view.zones) {
    const auto stmts = OwnStatements(view, document, zone, nullptr);
    json rows = json::array();
    for (size_t i = 0; i < stmts.size(); ++i) {
      const auto* s = stmts[i];
      const auto at = static_cast<size_t>(s->line) - 1;
      const auto [first, last] = CommentAbove(lines, at);
      const bool is_default = s->verb == policy::Verb::kDefault;
      const auto rule = ParseRule(s->text);
      std::string source;
      for (size_t k = first;
           k < std::min(lines.size(), at + static_cast<size_t>(s->lines));
           ++k) {
        if (!source.empty()) source.push_back('\n');
        source += lines[k];
      }
      json row = {
          {"index", s->index},
          {"line", s->line},
          {"text", s->text},
          {"source", source},
          {"action", s->text.substr(0, s->text.find(' '))},
          // What the row is drawn as: a default that rejects is a
          // reject, with its edge, and every other default a default.
          {"act", is_default && s->text == "default reject"
                      ? std::string("reject")
                      : s->text.substr(0, s->text.find(' '))},
          {"is_default", is_default},
          {"editable", rule.has_value()},
          {"comment", CommentText(lines, first, last)},
          {"counter", ""},
          {"can_up", !is_default && i > 0},
          {"can_down",
           !is_default && i + 1 < stmts.size() &&
               stmts[i + 1]->verb != policy::Verb::kDefault},
          {"rule", json::object()},
      };
      if (s->text.starts_with("count ")) {
        const auto name = s->text.substr(6, s->text.find(' ', 6) - 6);
        row["counter"] = name;
      }
      if (rule) row["rule"] = FormFields(*rule);
      // Why the form cannot take the statement as its FWL reads, which
      // is what the sheet's Form button says; empty when it can.
      const auto read = ReadForForm(source);
      row["form_why"] = read ? std::string() : read.error();
      rows.push_back(std::move(row));
    }
    zones.push_back({{"zone", zone}, {"rows", std::move(rows)}});
  }
  // Blocks the builder does not edit: named, so the page can say that
  // they exist and where to change them.
  json other = json::array();
  for (size_t i = 0; i < lines.size(); ++i) {
    const auto t = Trim(lines[i]);
    if (t.starts_with("@tc_ingress(") || t.starts_with("@tc_egress(")) {
      other.push_back({{"line", i + 1}, {"header", std::string(t)}});
    }
  }
  return {{"zones", std::move(zones)}, {"other_blocks", std::move(other)}};
}

auto ReadForForm(std::string_view text)
    -> std::expected<FormRead, std::string> {
  if (auto why = RawRefusal(text); !why.empty()) {
    return std::unexpected(why);
  }
  // The text as a block of its own, read the way the policy is read:
  // continuation lines fold, comments are not statements.
  const auto norm = Normalise(text);
  const std::string zone = "form";
  std::vector<std::string> lines = {"@xdp(" + zone + ")"};
  lines.insert(lines.end(), norm.lines.begin(), norm.lines.end());
  const auto document = Join(lines);
  const auto view = policy::ReadPolicy(document);
  const auto stmts = view.InZone(zone);
  if (stmts.size() != 1) {
    return std::unexpected(std::format(
        "this is {} statements, and the form holds one rule",
        stmts.size()));
  }
  const auto* s = stmts.front();
  const auto at = static_cast<size_t>(s->line) - 1;
  const auto end = at + static_cast<size_t>(s->lines);
  const auto [first, last] = CommentAbove(lines, at);
  // Comments the form would drop: any but those directly above, and
  // one at the end of a line of the statement.
  for (size_t i = 1; i < lines.size(); ++i) {
    const auto t = Trim(lines[i]);
    if (t.empty() || (i >= first && i < end && t.starts_with("#"))) {
      continue;
    }
    const auto line = i + static_cast<size_t>(norm.skipped);
    if (i < first || i >= end) {
      return std::unexpected(std::format(
          "the form keeps a rule and the comment directly above it, and "
          "line {} is neither",
          line));
    }
    if (t.find('#') != std::string_view::npos) {
      return std::unexpected(std::format(
          "line {} ends in a comment, which the form does not keep: put "
          "it on a line of its own above the rule",
          line));
    }
  }
  auto rule = ReadRule(s->text);
  if (!rule) return std::unexpected(rule.error());
  FormRead out;
  out.rule = std::move(*rule);
  out.comment = CommentText(lines, first, last);
  out.fwl = *RenderRule(out.rule);
  out.exact = out.fwl == s->text;
  return out;
}

auto FormFields(const BuilderRule& rule) -> json {
  std::string ports;
  for (const int p : rule.ports) {
    ports += (ports.empty() ? "" : ", ") + std::to_string(p);
  }
  return {
      {"action", rule.action},
      {"counter", rule.counter},
      {"proto", rule.proto.empty() ? "any" : rule.proto},
      {"src_kind", !rule.src_table.empty() ? "table"
                   : (rule.src.empty() ? "any" : "address")},
      {"src", rule.src_table.empty() ? rule.src : rule.src_table},
      {"dst_kind", !rule.dst_table.empty() ? "table"
                   : (rule.dst.empty() ? "any" : "address")},
      {"dst", rule.dst_table.empty() ? rule.dst : rule.dst_table},
      {"ports", ports},
      {"limit", rule.limit > 0 ? std::to_string(rule.limit)
                               : std::string()},
  };
}

}  // namespace einheit::adapters::fw
