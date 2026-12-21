/// @file policy_builder.cc
/// @brief Builder rows to FWL and back. See policy_builder.h.

#include "adapters/fw/policy_builder.h"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <format>
#include <optional>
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
         r.ports.size() <= 1 && r.limit == 0 && r.name_field.empty();
}

// A name as f-l7 reads one (normalised: lowercase, no trailing dot):
// labels of letters, digits, `-` and `_`, at most 253 characters.
auto IsHostName(std::string_view s) -> bool {
  if (s.empty() || s.size() > 253 || s.front() == '.' || s.back() == '.' ||
      s.find("..") != std::string_view::npos) {
    return false;
  }
  return std::all_of(s.begin(), s.end(), [](unsigned char c) {
    return (std::islower(c) != 0) || (std::isdigit(c) != 0) || c == '-' ||
           c == '_' || c == '.';
  });
}

// The name term of a rule by name, or empty.
auto NameTerm(const BuilderRule& r) -> std::string {
  if (r.name_field.empty()) return {};
  if (r.name_op == "in") return r.name_field + " in " + r.name_value;
  return std::format("{} {} \"{}\"", r.name_field, r.name_op,
                     r.name_value);
}

auto PacketCondition(const BuilderRule& r) -> std::string;

// The condition, in `RuleSpec::Condition`'s order: protocol, source,
// destination, port; a name last, since what is held is said first.
auto Condition(const BuilderRule& r) -> std::string {
  auto out = PacketCondition(r);
  const auto name = NameTerm(r);
  if (name.empty()) return out;
  return out.empty() ? name : out + " and " + name;
}

auto PacketCondition(const BuilderRule& r) -> std::string {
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
  if (field == "tls.sni" || field == "http.host") {
    if (!r->name_field.empty()) {
      return "the form holds one condition on a name, and this rule has "
             "two";
    }
    if (op == "in" && IsName(value)) {
      r->name_value = std::string(value);
    } else if ((op == "==" || op == "ends_with") && value.size() > 2 &&
               value.front() == '"' && value.back() == '"') {
      r->name_value = std::string(value.substr(1, value.size() - 2));
    } else {
      return cannot();
    }
    r->name_field = std::string(field);
    r->name_op = std::string(op);
    return {};
  }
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

// True for a statement no packet passes: a default, or an action with
// no condition.
auto EndsEveryPacket(const policy::Statement& s) -> bool {
  return !s.guarded && (s.verb == policy::Verb::kDefault ||
                        s.text.starts_with("allow") ||
                        s.text.starts_with("drop") ||
                        s.text.starts_with("reject") ||
                        s.text.starts_with("redirect"));
}

// True when f-l7 decides `text` (a statement, or several): it reads a
// name, or hands connections to a proxy.
auto HeldForF7(std::string_view text) -> bool {
  static const std::regex kProxy(R"((^|\n)\s*proxy\s+to\s)");
  return ReadsName(text) ||
         std::regex_search(text.begin(), text.end(), kProxy);
}

// The 0-based line a statement put at `position` of the block goes
// before: 0 is where `set rule` puts one (after the last guarded
// statement, else before the first that acts on every packet), 1..n
// above that statement and its comment, n + 1 after the last.
//
// What `adding` holds for f-l7 (a rule by name, a `proxy to`) goes, at
// 0, right above the first statement that ends every packet's way
// (`redirect to wan`, `default drop`): a `masquerade` or a `count`
// between the guarded rules and that one, as firstboot writes a
// gateway's LAN, may not stand below a zone's first such rule
// (FWL_V04_SPEC.md § Layer 7, rules 5 and 8).
auto InsertIndex(const Located& where, const std::vector<std::string>& lines,
                 int position, const std::string& zone,
                 std::string_view adding) -> size_t {
  const auto n = static_cast<int>(where.stmts.size());
  if (where.stmts.empty()) {
    // An empty block: right under its header.
    const auto head = HeaderLine(lines, zone);
    return head < lines.size() ? head + 1 : lines.size();
  }
  if (position == 0 && HeldForF7(adding)) {
    for (const auto* s : where.stmts) {
      if (EndsEveryPacket(*s)) {
        return CommentAbove(lines, static_cast<size_t>(s->line) - 1).first;
      }
    }
    const auto* last = where.stmts.back();
    return static_cast<size_t>(last->line - 1 + last->lines);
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
      if (EndsEveryPacket(*s) ||
          (!s->guarded && s->text.starts_with("masquerade"))) {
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
      r.action != "count" && r.action != "proxy") {
    return std::format(
        "'{}' is not an action: allow, drop, reject, count or proxy",
        r.action);
  }
  if (r.action == "proxy") {
    // `proxy to <upstream>` (FWL_V04_SPEC.md § Layer 7, `proxy to`):
    // the analyzer's rule 9, said before the compiler has to.
    if (!IsName(r.upstream)) {
      return "a proxy rule names its upstream: `proxy to <name>`, a "
             "declared `upstream`";
    }
    if (r.proto != "tcp") {
      return "a proxy takes a TCP connection: choose tcp";
    }
    if (r.ports.empty()) {
      return "a proxy rule names its ports: every connection to them is "
             "terminated at the box and handed on";
    }
    if (r.limit != 0) {
      return "a connection handed to a proxy is decided once, and a rate "
             "limit counts packets: the two do not mix in one rule";
    }
  } else if (!r.upstream.empty()) {
    return "only a proxy rule has an upstream";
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
  if (!r.ports.empty() && r.proto != "tcp" && r.proto != "udp" &&
      r.name_field.empty()) {
    // A rule on a name is exempt: its name says what it holds (TCP,
    // and QUIC's UDP for tls.*), and the compiler guards it so.
    // The CLI's words (f::policy::RuleSpec::Refusal), for the same
    // reason: the compiler does not infer the guard.
    return "a port needs a protocol: choose tcp or udp. FWL does not "
           "infer the guard, and without it the rule reads whatever "
           "bytes sit at the port offset of a packet that has no ports";
  }
  if (r.limit < 0 || r.limit > 1000000) {
    return "a rate limit is 1 to 1000000 a second";
  }
  if (!r.name_field.empty()) {
    // The analyzer's rules for a rule on a name (FWL_V04_SPEC.md §
    // Layer 7), said before the compiler has to.
    if (r.name_field != "tls.sni" && r.name_field != "http.host") {
      return std::format(
          "'{}' is not a name the form reads: tls.sni (the server name "
          "of a TLS connection) or http.host (the Host of an HTTP "
          "request)",
          r.name_field);
    }
    if (r.action == "count") {
      return "a name is read once per connection, and a counter counts "
             "packets: count by name is not something f does";
    }
    if (r.limit != 0) {
      return "a name is read once per connection, and a rate limit "
             "counts packets: the two do not mix in one rule";
    }
    if (r.name_field == "http.host" && r.proto != "tcp") {
      return "a Host is HTTP/1's, which runs on TCP: choose tcp";
    }
    if (!r.proto.empty() && r.proto != "tcp" && r.proto != "udp") {
      return "a server name is TLS's, on TCP, or QUIC's (HTTP/3), on "
             "UDP: choose tcp, udp, or no protocol for both";
    }
    if (r.ports.empty()) {
      return std::format(
          "a rule on a name names its ports, so only those connections "
          "wait for f-l7 to read the name: {} for {}",
          DefaultNamePort(r.name_field),
          r.name_field == "tls.sni" ? "TLS" : "HTTP");
    }
    if (r.name_op == "in") {
      if (!IsName(r.name_value)) {
        return std::format("'{}' is not a table name", r.name_value);
      }
    } else if (r.name_op == "ends_with") {
      if (r.name_value.empty() || r.name_value.front() != '.') {
        return std::format(
            "a suffix starts with a dot, so it matches whole labels: "
            "`.{}` matches www.{} and never not{}",
            r.name_value, r.name_value, r.name_value);
      }
      if (!IsHostName(r.name_value.substr(1))) {
        return std::format(
            "'{}' is not the end of a name: lowercase letters, digits, "
            "`-` and dots",
            r.name_value);
      }
    } else if (r.name_op == "==") {
      if (!IsHostName(r.name_value)) {
        return std::format(
            "'{}' is not a name as f reads one: lowercase letters, "
            "digits, `-` and dots, no trailing dot (`*.` patterns go in "
            "a table)",
            r.name_value);
      }
    } else {
      return std::format(
          "'{}' is not a way to match a name: is, ends with, or in a "
          "table",
          r.name_op);
    }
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
  if (r.action == "proxy") out += " to " + r.upstream;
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
  } else if (r.action == "proxy") {
    if (!rest.starts_with("to ")) {
      return std::unexpected(std::string(
          "a proxy rule is `proxy to <upstream>`"));
    }
    rest = rest.substr(3);
    const auto end = rest.find(' ');
    r.upstream = std::string(rest.substr(0, end));
    rest = end == std::string_view::npos ? std::string_view{}
                                         : rest.substr(end + 1);
  } else if (r.action != "allow" && r.action != "drop" &&
             r.action != "reject") {
    return std::unexpected(std::format(
        "the form writes allow, drop, reject, count and proxy rules, and "
        "this statement is `{}`",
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
  if (r.action == "proxy") r.upstream = text("upstream");
  r.proto = text("proto");
  if (r.proto == "any") r.proto.clear();
  // A proxy takes TCP: the form's `any` means TCP there.
  if (r.action == "proxy" && r.proto.empty()) r.proto = "tcp";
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
  if (const auto field = text("name_field");
      !field.empty() && field != "none") {
    r.name_field = field;
    r.name_op = text("name_op");
    if (r.name_op.empty()) r.name_op = "==";
    r.name_value = text("name");
    if (r.name_op != "in") {
      // As f-l7 reads names: case and one trailing dot do not matter.
      std::transform(r.name_value.begin(), r.name_value.end(),
                     r.name_value.begin(), [](unsigned char c) {
                       return static_cast<char>(std::tolower(c));
                     });
      if (r.name_value.size() > 1 && r.name_value.back() == '.') {
        r.name_value.pop_back();
      }
    }
    // TLS on 443 and HTTP on 80 unless the form says otherwise. A
    // server name with no protocol holds TCP and QUIC alike.
    if (r.proto.empty() && r.name_field == "http.host") r.proto = "tcp";
    if (r.ports.empty() && r.proto != "icmp") {
      r.ports.push_back(DefaultNamePort(r.name_field));
    }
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
  const size_t at = InsertIndex(*where, lines, position, zone, *statement);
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
  if (!rule.name_field.empty()) {
    auto [settled, note] = SettleNameShortcut(out.document, zone);
    out.document = std::move(settled);
    if (!note.empty()) out.summary += "; " + note;
  }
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
  BuilderEdit out{
      .document = Join(lines),
      .summary = std::format("change in {}: {} (was: {})", zone, *statement,
                             target->text)};
  if (!rule.name_field.empty() || ReadsName(target->text)) {
    auto [settled, note] = SettleNameShortcut(out.document, zone);
    out.document = std::move(settled);
    if (!note.empty()) out.summary += "; " + note;
  }
  return out;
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
  BuilderEdit out{
      .document = Join(lines),
      .summary = std::format("remove from {}: {}", zone, target->text)};
  if (ReadsName(target->text)) {
    auto [settled, note] = SettleNameShortcut(out.document, zone);
    out.document = std::move(settled);
    if (!note.empty()) out.summary += "; " + note;
  }
  return out;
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
  const auto at = InsertIndex(*where, lines, position, zone, text);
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

namespace {

/// Where `upstream <name>` is declared: its first and one past its last
/// line (0-based), or nullopt.
auto FindUpstream(const std::vector<std::string>& lines,
                  const std::string& name)
    -> std::optional<std::pair<size_t, size_t>> {
  for (size_t i = 0; i < lines.size(); ++i) {
    const auto t = Trim(lines[i]);
    if (!t.starts_with("upstream ")) continue;
    const auto rest = Trim(t.substr(9));
    const auto end = rest.find_first_of(" {");
    if (rest.substr(0, end) != name) continue;
    int depth = 0;
    for (size_t k = i; k < lines.size(); ++k) {
      for (const char c : lines[k]) {
        if (c == '#') break;
        depth += c == '{' ? 1 : c == '}' ? -1 : 0;
      }
      if (depth <= 0 && lines[k].find('}') != std::string::npos) {
        return std::pair{i, k + 1};
      }
    }
    return std::pair{i, i + 1};
  }
  return std::nullopt;
}

}  // namespace

namespace {

/// The `mode` an upstream's declaration (lines `at`) says, or empty.
auto DeclaredMode(const std::vector<std::string>& lines,
                  std::pair<size_t, size_t> at) -> std::string {
  std::string body;
  for (size_t k = at.first; k < at.second; ++k) {
    auto l = lines[k];
    if (const auto hash = l.find('#'); hash != std::string::npos) {
      l.resize(hash);
    }
    body += " " + l;
  }
  static const std::regex kMode("\\bmode\\s*=\\s*([A-Za-z0-9_]+)");
  std::smatch m;
  return std::regex_search(body, m, kMode) ? m[1].str() : std::string();
}

}  // namespace

auto SetUpstream(std::string_view document, const std::string& name,
                 const std::string& address, int port,
                 const std::string& mode)
    -> std::expected<BuilderEdit, std::string> {
  if (!mode.empty() && mode != "proxy_v2" && mode != "transparent") {
    return std::unexpected(std::format(
        "mode '{}': proxy_v2 (a PROXY protocol v2 header from the box's "
        "address) or transparent (from the client's own address)",
        mode));
  }
  if (!IsName(name)) {
    return std::unexpected(std::format(
        "'{}' is not an upstream's name: letters, digits and _", name));
  }
  std::array<unsigned char, 16> buf{};
  if (::inet_pton(AF_INET, address.c_str(), buf.data()) != 1 &&
      ::inet_pton(AF_INET6, address.c_str(), buf.data()) != 1) {
    return std::unexpected(std::format(
        "'{}' is not an address: a proxy is reached at an IPv4 or IPv6 "
        "address",
        address));
  }
  if (port < 1 || port > 65535) {
    return std::unexpected(std::format("port {} is outside 1-65535", port));
  }
  auto lines = SplitLines(document);
  const auto at = FindUpstream(lines, name);
  // A change that names no mode keeps the one declared.
  auto want = mode;
  if (want.empty() && at) want = DeclaredMode(lines, *at);
  const auto decl = std::format(
      "upstream {} {{ address = {} port = {}{} }}", name, address, port,
      want == "transparent" ? " mode = transparent" : "");
  const auto says = std::format("{} port {}{}", address, port,
                                want == "transparent" ? " transparent" : "");
  if (at) {
    std::vector<std::string> next(lines.begin(),
                                  lines.begin() +
                                      static_cast<std::ptrdiff_t>(at->first));
    next.push_back(decl);
    next.insert(next.end(),
                lines.begin() + static_cast<std::ptrdiff_t>(at->second),
                lines.end());
    auto out = Join(next);
    return BuilderEdit{
        out, out == document
                 ? std::string()
                 : std::format("change upstream {}: {}", name, says)};
  }
  // Before the first zone, endpoints or block, with an empty line after.
  size_t first = lines.size();
  for (size_t i = 0; i < lines.size(); ++i) {
    const auto t = Trim(lines[i]);
    if (t.starts_with("zone ") || t.starts_with("endpoints ") ||
        t.starts_with("@")) {
      first = i;
      // Its comment stays with it.
      while (first > 0 && Trim(lines[first - 1]).starts_with("#")) --first;
      break;
    }
  }
  lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(first),
               {decl, std::string()});
  return BuilderEdit{Join(lines),
                     std::format("declare upstream {}: {}", name, says)};
}

auto UpstreamsView(std::string_view document) -> json {
  const auto lines = SplitLines(document);
  json out = json::array();
  for (size_t i = 0; i < lines.size(); ++i) {
    const auto t = Trim(lines[i]);
    if (!t.starts_with("upstream ")) continue;
    auto rest = Trim(t.substr(9));
    const auto name = std::string(rest.substr(0, rest.find_first_of(" {")));
    if (!IsName(name)) continue;
    const auto at = FindUpstream(lines, name);
    if (!at || at->first != i) continue;
    // The declaration's text, comments left out, on one line.
    std::string body;
    for (size_t k = at->first; k < at->second; ++k) {
      auto l = lines[k];
      if (const auto hash = l.find('#'); hash != std::string::npos) {
        l.resize(hash);
      }
      body += " " + l;
    }
    std::smatch m;
    std::string address;
    int port = 0;
    std::string mode = "proxy_v2";
    static const std::regex kAddress("\\baddress\\s*=\\s*([0-9A-Fa-f:.]+)");
    static const std::regex kPort("\\bport\\s*=\\s*([0-9]+)");
    static const std::regex kMode("\\bmode\\s*=\\s*([A-Za-z0-9_]+)");
    if (std::regex_search(body, m, kAddress)) address = m[1].str();
    if (std::regex_search(body, m, kPort) && m[1].str().size() <= 5) {
      port = std::stoi(m[1].str());
    }
    if (std::regex_search(body, m, kMode)) mode = m[1].str();
    json uses = json::array();
    const std::regex named("\\bproxy\\s+to\\s+" + name + "\\b");
    for (size_t k = 0; k < lines.size(); ++k) {
      auto l = lines[k];
      if (const auto hash = l.find('#'); hash != std::string::npos) {
        l.resize(hash);
      }
      if (std::regex_search(l, named)) uses.push_back(k + 1);
    }
    std::string used;
    for (const auto& l : uses) {
      used += std::format("{}{}", used.empty() ? "line " : ", ",
                          l.get<size_t>());
    }
    const bool in_use = !uses.empty();
    out.push_back({{"name", name},
                   {"address", address},
                   {"port", port},
                   {"mode", mode},
                   {"line", i + 1},
                   {"uses", std::move(uses)},
                   {"used", in_use ? used : std::string("no rule")},
                   {"in_use", in_use},
                   {"editable", !address.empty() && port > 0 &&
                                    (mode == "proxy_v2" ||
                                     mode == "transparent")},
                   {"form", json{{"name", name},
                                 {"address", address},
                                 {"port", port},
                                 {"mode", mode}}
                                .dump()}});
  }
  return out;
}

auto UpstreamFromForm(std::string_view document, const json& form)
    -> std::expected<BuilderEdit, std::string> {
  auto text = [&form](const char* key) -> std::string {
    const auto it = form.find(key);
    if (it == form.end()) return {};
    if (it->is_string()) return it->get<std::string>();
    if (it->is_number_integer()) return std::to_string(it->get<int64_t>());
    return {};
  };
  const auto name = text("name");
  const auto op = text("op");
  if (op == "upstream_remove") return RemoveUpstream(document, name);
  if (op != "upstream_set") {
    return std::unexpected(std::string("what should be done to the proxy?"));
  }
  const auto was = text("was");
  if (!was.empty() && was != name) {
    return std::unexpected(std::format(
        "a proxy keeps its name: to call {} something else, declare the "
        "new one, point its rules at it, and delete {}",
        was, was));
  }
  if (was.empty()) {
    for (const auto& u : UpstreamsView(document)) {
      if (u.value("name", "") == name) {
        return std::unexpected(std::format(
            "the policy declares upstream {} already (line {}): change that "
            "one",
            name, u.value("line", 0)));
      }
    }
  }
  const auto port_text = text("port");
  int port = 0;
  if (!port_text.empty() && port_text.size() <= 5 &&
      port_text.find_first_not_of("0123456789") == std::string::npos) {
    port = std::stoi(port_text);
  }
  if (port < 1 || port > 65535) {
    return std::unexpected(std::format(
        "port: '{}' is not a port number, 1 to 65535", port_text));
  }
  return SetUpstream(document, name, text("address"), port, text("mode"));
}

auto RemoveUpstream(std::string_view document, const std::string& name)
    -> std::expected<BuilderEdit, std::string> {
  auto lines = SplitLines(document);
  const auto at = FindUpstream(lines, name);
  if (!at) {
    return std::unexpected(std::format("the policy declares no upstream {}",
                                       name));
  }
  std::string uses;
  const std::regex named("\\bproxy\\s+to\\s+" + name + "\\b");
  for (size_t i = 0; i < lines.size(); ++i) {
    if (std::regex_search(lines[i], named)) {
      uses += std::format("{}line {}: {}", uses.empty() ? "" : "; ", i + 1,
                          std::string(Trim(lines[i])));
    }
  }
  if (!uses.empty()) {
    return std::unexpected(std::format(
        "upstream {} is still handed connections, so it cannot be "
        "deleted: {}. Remove or change those rules first",
        name, uses));
  }
  auto last = at->second;
  if (last < lines.size() && Trim(lines[last]).empty()) ++last;
  lines.erase(lines.begin() + static_cast<std::ptrdiff_t>(at->first),
              lines.begin() + static_cast<std::ptrdiff_t>(last));
  return BuilderEdit{Join(lines), std::format("delete upstream {}", name)};
}

auto BuilderView(std::string_view document) -> json {
  const auto view = policy::ReadPolicy(document);
  const auto lines = SplitLines(document);
  json zones = json::array();
  for (const auto& zone : view.zones) {
    const auto stmts = OwnStatements(view, document, zone, nullptr);
    json rows = json::array();
    std::vector<std::string> held;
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
      // Decided once per connection, by f-l7, from its first bytes.
      row["by_name"] = !is_default && ReadsName(s->text);
      if (row["by_name"].get<bool>()) {
        for (const auto& ports : HeldPortsText(s->text)) {
          if (std::find(held.begin(), held.end(), ports) == held.end()) {
            held.push_back(ports);
          }
        }
      }
      // Why the form cannot take the statement as its FWL reads, which
      // is what the sheet's Form button says; empty when it can.
      const auto read = ReadForForm(source);
      row["form_why"] = read ? std::string() : read.error();
      rows.push_back(std::move(row));
    }
    zones.push_back(
        {{"zone", zone}, {"held", held}, {"rows", std::move(rows)}});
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
  // The proxies the policy declares (`upstream <name> { ... }`), which
  // the form's "hand to proxy" picks from.
  json upstreams = json::array();
  for (const auto& line : lines) {
    const auto t = Trim(line);
    if (!t.starts_with("upstream ")) continue;
    auto rest = Trim(t.substr(9));
    const auto end = rest.find_first_of(" {");
    const auto name = rest.substr(0, end);
    if (IsName(name)) upstreams.push_back(std::string(name));
  }
  return {{"zones", std::move(zones)},
          {"other_blocks", std::move(other)},
          {"upstreams", std::move(upstreams)},
          {"upstream_decls", UpstreamsView(document)}};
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
      {"name_field", rule.name_field.empty() ? "none" : rule.name_field},
      {"name_op", rule.name_op.empty() ? "==" : rule.name_op},
      {"name", rule.name_value},
      {"upstream", rule.upstream},
  };
}

namespace {

/// Where a `#` comment starts on `line`, outside a quoted string; npos
/// when it has none.
auto CommentStart(const std::string& line) -> std::size_t {
  bool quoted = false;
  for (std::size_t i = 0; i < line.size(); ++i) {
    if (line[i] == '"') quoted = !quoted;
    if (line[i] == '#' && !quoted) return i;
  }
  return std::string::npos;
}

}  // namespace

auto SettleNameShortcut(std::string_view document, const std::string& zone)
    -> std::pair<std::string, std::string> {
  auto where = Locate(document, zone);
  if (!where) return {std::string(document), {}};
  const policy::Statement* first_name = nullptr;
  for (const auto* s : where->stmts) {
    if (ReadsName(s->text)) {
      first_name = s;
      break;
    }
  }
  static const std::regex kEstablished(
      R"(conntrack\(pkt\)\.state\s*(==|in)\s*\[?[^\]]*\bestablished\b)");
  constexpr std::string_view kNotL7 = " and not l7";
  auto lines = SplitLines(document);
  std::vector<int> changed;
  for (const auto* s : where->stmts) {
    if (first_name != nullptr && s->line >= first_name->line) break;
    if (s->lines != 1) continue;
    auto& line = lines[static_cast<size_t>(s->line) - 1];
    // The statement's end: where a comment on its line starts, if any.
    const auto comment = CommentStart(line);
    if (first_name == nullptr) {
      // Nothing is held: `l7` would be refused.
      const auto code = line.substr(0, comment);
      const auto at = code.rfind(kNotL7);
      if (at != std::string::npos &&
          Trim(code.substr(at + kNotL7.size())).empty()) {
        line.erase(at, kNotL7.size());
        changed.push_back(s->line);
      }
      continue;
    }
    const bool forwards = s->text.starts_with("allow ") ||
                          s->text.starts_with("redirect ");
    if (!forwards || !std::regex_search(s->text, kEstablished) ||
        s->text.find(" not l7") != std::string::npos ||
        s->text.find(" or ") != std::string::npos) {
      continue;
    }
    auto end = std::min(comment, line.size());
    while (end > 0 && (line[end - 1] == ' ' || line[end - 1] == '\t')) {
      --end;
    }
    line.insert(end, kNotL7);
    changed.push_back(s->line);
  }
  if (changed.empty()) return {std::string(document), {}};
  std::string where_text;
  for (const int l : changed) {
    where_text += (where_text.empty() ? "" : ", ") + std::to_string(l);
  }
  return {Join(lines),
          first_name != nullptr
              ? std::format("`and not l7` added on line {}, so the "
                            "connections a name decides are not let "
                            "through as established before f-l7 reads "
                            "them",
                            where_text)
              : std::format("`and not l7` taken off line {}: no rule of "
                            "the zone decides by name now",
                            where_text)};
}

auto ReadsName(std::string_view statement) -> bool {
  static const std::regex kField(
      R"(\b(tls\.(sni|alpn|ech|present)|http\.(host|present)|)"
      R"(quic\.version)\b)");
  return std::regex_search(statement.begin(), statement.end(), kField);
}

auto DefaultNamePort(std::string_view field) -> int {
  if (field == "tls.sni") return 443;
  if (field == "http.host") return 80;
  return 0;
}

auto HeldPortsText(std::string_view statement)
    -> std::vector<std::string> {
  // `pkt.dst_port == 443`, `in [80, 8080]`, `in 8000..8080`, or `in
  // <port table>`.
  static const std::regex kPort(
      R"(pkt\.dst_port\s*(==|in)\s*(\[[^\]]*\]|\d+\s*\.\.\s*\d+|\w+))");
  static const std::regex kProto(R"(pkt\.proto\s*==\s*(tcp|udp)\b)");
  static const std::regex kTls(R"(\btls\.(sni|alpn|ech|present)\b)");
  static const std::regex kQuic(R"(\bquic\.version\b)");
  std::match_results<std::string_view::const_iterator> m;
  if (!std::regex_search(statement.begin(), statement.end(), m, kPort)) {
    return {};
  }
  std::string what = m[2].str();
  std::string out;
  if (what.front() == '[') {
    for (char c : what.substr(1, what.size() - 2)) {
      if (c == ' ') continue;
      out.push_back(c);
    }
  } else if (what.find("..") != std::string::npos) {
    what.erase(std::remove(what.begin(), what.end(), ' '), what.end());
    out = what.replace(what.find(".."), 2, "-");
  } else if (IsNumber(what)) {
    out = what;
  } else {
    out = "table " + what;
  }
  // The protocol the rule names, or, naming none, TCP, and QUIC's UDP
  // too for a rule on tls.* (as the compiler holds it).
  std::match_results<std::string_view::const_iterator> p;
  if (std::regex_search(statement.begin(), statement.end(), p, kProto)) {
    return {p[1].str() + "/" + out};
  }
  // quic.* is QUIC's alone.
  if (std::regex_search(statement.begin(), statement.end(), kQuic)) {
    return {"udp/" + out};
  }
  if (std::regex_search(statement.begin(), statement.end(), kTls)) {
    return {"tcp/" + out, "udp/" + out};
  }
  return {"tcp/" + out};
}

}  // namespace einheit::adapters::fw
