/// @file edit.cc
/// @brief Reading and editing an FWL policy as text.

#include "f/policy/edit.h"

#include <algorithm>
#include <cctype>
#include <format>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace f::policy {
namespace {

using Lines = std::vector<std::string>;

auto SplitLines(std::string_view text) -> Lines {
  Lines out;
  std::string cur;
  for (char c : text) {
    if (c == '\n') {
      out.push_back(cur);
      cur.clear();
    } else if (c != '\r') {
      cur.push_back(c);
    }
  }
  out.push_back(cur);
  return out;
}

auto Join(const Lines& lines) -> std::string {
  std::string out;
  for (std::size_t i = 0; i < lines.size(); ++i) {
    out += lines[i];
    if (i + 1 < lines.size()) out += '\n';
  }
  return out;
}

auto Indent(const std::string& line) -> std::size_t {
  std::size_t n = 0;
  while (n < line.size() && (line[n] == ' ' || line[n] == '\t')) ++n;
  return n;
}

auto IsBlankOrComment(const std::string& line) -> bool {
  auto n = Indent(line);
  return n >= line.size() || line[n] == '#';
}

/// The line with its trailing comment and surrounding space removed.
auto StripComment(const std::string& line) -> std::string {
  auto hash = line.find('#');
  auto body = hash == std::string::npos ? line : line.substr(0, hash);
  auto b = body.find_first_not_of(" \t");
  if (b == std::string::npos) return "";
  auto e = body.find_last_not_of(" \t");
  return body.substr(b, e - b + 1);
}

/// Whitespace collapsed to single spaces, so a statement spread over
/// three lines compares and prints as one.
auto Collapse(const std::string& text) -> std::string {
  std::string out;
  bool space = false;
  for (char c : text) {
    if (std::isspace(static_cast<unsigned char>(c))) {
      space = !out.empty();
      continue;
    }
    if (space) out.push_back(' ');
    space = false;
    out.push_back(c);
  }
  return out;
}

auto FirstWord(const std::string& text) -> std::string {
  std::istringstream ss(text);
  std::string w;
  ss >> w;
  return w;
}

auto ClassifyVerb(const std::string& text) -> Verb {
  auto w = FirstWord(text);
  if (w == "allow" || w == "drop" || w == "reject") return Verb::kFilter;
  if (w == "dnat" || w == "snat" || w == "masquerade") {
    return Verb::kTranslate;
  }
  if (w == "redirect") return Verb::kRedirect;
  if (w == "default") return Verb::kDefault;
  return Verb::kOther;
}

/// True when the collapsed statement carries an `if` guard. Matched as
/// a whole word so an identifier such as `if_index` is not one.
auto HasGuard(const std::string& text) -> bool {
  std::istringstream ss(text);
  std::string w;
  while (ss >> w) {
    if (w == "if") return true;
  }
  return false;
}

/// A statement that acts on every packet reaching it. Nothing may be
/// inserted after one of these and still match anything.
auto IsUnconditionalAction(const Statement& s) -> bool {
  if (s.guarded) return false;
  return s.verb == Verb::kFilter || s.verb == Verb::kTranslate ||
         s.verb == Verb::kRedirect || s.verb == Verb::kDefault;
}

/// The zone named by an `@xdp(<name>)` header, or empty.
auto XdpZone(const std::string& stripped) -> std::string {
  if (!stripped.starts_with("@xdp")) return "";
  auto open = stripped.find('(');
  auto close = stripped.rfind(')');
  if (open == std::string::npos || close == std::string::npos ||
      close <= open + 1) {
    return "";
  }
  auto inner = stripped.substr(open + 1, close - open - 1);
  auto b = inner.find_first_not_of(" \t");
  if (b == std::string::npos) return "";
  auto e = inner.find_last_not_of(" \t");
  return inner.substr(b, e - b + 1);
}

/// The zone named by a `zone <name> = [...]` declaration, or empty.
auto DeclaredZone(const std::string& stripped) -> std::string {
  if (!stripped.starts_with("zone ")) return "";
  std::istringstream ss(stripped);
  std::string kw, name;
  ss >> kw >> name;
  if (name.empty()) return "";
  auto eq = name.find('=');
  if (eq != std::string::npos) name = name.substr(0, eq);
  return name;
}

/// Where a statement lands in the document, once found.
struct Slot {
  /// Line index (0-based) to insert at.
  std::size_t at = 0;
  Placement placement;
};

/// The block header line for `zone`, or npos.
auto FindBlock(const Lines& lines, const std::string& zone)
    -> std::size_t {
  for (std::size_t i = 0; i < lines.size(); ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    if (XdpZone(StripComment(lines[i])) == zone) return i;
  }
  return std::string::npos;
}

/// The half-open line range of `zone`'s block body.
auto BlockRange(const Lines& lines, std::size_t header)
    -> std::pair<std::size_t, std::size_t> {
  for (std::size_t i = header + 1; i < lines.size(); ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    if (!XdpZone(StripComment(lines[i])).empty()) {
      return {header + 1, i};
    }
  }
  return {header + 1, lines.size()};
}

/// Skip back over blank lines and the comment block above `at`, so an
/// insertion lands above a comment that introduces the statement it is
/// being placed in front of rather than between the two.
auto SkipBackOverPrologue(const Lines& lines, std::size_t begin,
                          std::size_t at) -> std::size_t {
  while (at > begin && IsBlankOrComment(lines[at - 1])) --at;
  return at;
}

}  // namespace

auto VerbName(Verb v) -> std::string {
  switch (v) {
    case Verb::kFilter: return "filter";
    case Verb::kTranslate: return "translate";
    case Verb::kRedirect: return "redirect";
    case Verb::kDefault: return "default";
    case Verb::kOther: break;
  }
  return "other";
}

auto PolicyView::InZone(const std::string& zone) const
    -> std::vector<const Statement*> {
  std::vector<const Statement*> out;
  for (const auto& s : statements) {
    if (s.zone == zone) out.push_back(&s);
  }
  return out;
}

auto ReadPolicy(std::string_view document) -> PolicyView {
  auto lines = SplitLines(document);
  PolicyView view;
  std::string zone;
  int index = 0;
  for (std::size_t i = 0; i < lines.size(); ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    // A continuation line is indented; it belongs to the statement
    // above it and is never a statement of its own.
    if (Indent(lines[i]) > 0) continue;
    auto stripped = StripComment(lines[i]);
    if (stripped.empty()) continue;

    auto header = XdpZone(stripped);
    if (!header.empty()) {
      zone = header;
      index = 0;
      if (std::find(view.zones.begin(), view.zones.end(), zone) ==
          view.zones.end()) {
        view.zones.push_back(zone);
      }
      continue;
    }
    auto declared = DeclaredZone(stripped);
    if (!declared.empty() && zone.empty()) {
      view.declared.push_back(declared);
    }

    // Fold the continuation lines in.
    std::string text = stripped;
    std::size_t span = 1;
    for (std::size_t j = i + 1; j < lines.size(); ++j) {
      if (IsBlankOrComment(lines[j])) break;
      if (Indent(lines[j]) == 0) break;
      text += " " + StripComment(lines[j]);
      span = j - i + 1;
    }

    Statement s;
    s.zone = zone;
    s.line = static_cast<int>(i) + 1;
    s.lines = static_cast<int>(span);
    s.text = Collapse(text);
    s.verb = ClassifyVerb(s.text);
    s.guarded = HasGuard(s.text);
    s.index = ++index;
    view.statements.push_back(std::move(s));
  }
  return view;
}

auto RuleSpec::Condition() const -> std::string {
  std::vector<std::string> terms;
  if (!proto.empty()) {
    terms.push_back(std::format("pkt.proto == {}", proto));
  }
  if (!from.empty()) {
    terms.push_back(std::format(
        "pkt.src_ip {} {}",
        from.find('/') == std::string::npos ? "==" : "in", from));
  }
  if (!to.empty()) {
    terms.push_back(std::format(
        "pkt.dst_ip {} {}",
        to.find('/') == std::string::npos ? "==" : "in", to));
  }
  if (port > 0) {
    terms.push_back(std::format("pkt.dst_port == {}", port));
  }
  std::string out;
  for (const auto& t : terms) {
    if (!out.empty()) out += " and ";
    out += t;
  }
  return out;
}

auto RuleSpec::Refusal() const -> std::string {
  if (!proto.empty() && proto != "tcp" && proto != "udp" &&
      proto != "icmp") {
    return std::format(
        "'{}' is not a protocol this verb knows — tcp, udp or icmp",
        proto);
  }
  if (port != 0 && (port < 1 || port > 65535)) {
    return std::format("port {} is outside 1-65535", port);
  }
  // The compiler does not infer protocol guards, and the reason is
  // better than the guess: without one, the program reads whatever
  // bytes sit at the port offset of an ICMP packet.
  if (port > 0 && proto != "tcp" && proto != "udp") {
    return "a port needs a protocol: say `tcp <port>` or "
           "`udp <port>`. FWL does not infer the guard, and without "
           "it the rule reads whatever bytes sit at the port offset "
           "of a packet that has no ports";
  }
  if (Condition().empty()) {
    return "a rule with no match condition acts on every packet — "
           "that is what `default allow` / `default drop` is for";
  }
  return "";
}

namespace {

/// The insertion point at the *end* of a block's guarded region.
///
/// Immediately after the last guarded statement, which is the end of
/// the list a new rule is being added to. Not merely "before the first
/// unconditional action": in the shape firstboot writes, `count
/// <zone>_out` sits under the comment that introduces the egress
/// group and above `masquerade`, and a rule dropped between the two
/// would be counted as egress and sit under a heading that is about
/// something else.
///
/// A block with no guarded statement at all falls back to the first
/// unconditional action, and then to the end of the block.
auto EndOfGuardedRegion(const Lines& lines, const std::string& zone,
                        std::size_t begin, std::size_t end,
                        const PolicyView& view)
    -> Slot {
  Slot slot;
  slot.at = end;
  auto stmts = view.InZone(zone);

  const Statement* last_guarded = nullptr;
  for (const auto* s : stmts) {
    if (s->guarded) last_guarded = s;
  }
  if (last_guarded != nullptr) {
    slot.at = static_cast<std::size_t>(last_guarded->line - 1 +
                                       last_guarded->lines);
    slot.placement.index = last_guarded->index + 1;
    for (const auto* s : stmts) {
      if (s->index != last_guarded->index + 1) continue;
      slot.placement.before = s->text;
      slot.placement.before_is_unconditional =
          IsUnconditionalAction(*s);
    }
    slot.placement.line = static_cast<int>(slot.at) + 1;
    return slot;
  }

  for (const auto* s : stmts) {
    if (!IsUnconditionalAction(*s)) continue;
    slot.at = static_cast<std::size_t>(s->line) - 1;
    slot.placement.index = s->index;
    slot.placement.before = s->text;
    slot.placement.before_is_unconditional = true;
    break;
  }
  if (slot.placement.before.empty()) {
    slot.placement.index = static_cast<int>(stmts.size()) + 1;
  }
  slot.at = SkipBackOverPrologue(lines, begin, slot.at);
  // Trailing blank lines at the very end of a block belong to the
  // separation from the next block, not to this statement.
  while (slot.at > begin && IsBlankOrComment(lines[slot.at - 1]) &&
         StripComment(lines[slot.at - 1]).empty() &&
         Indent(lines[slot.at - 1]) >= lines[slot.at - 1].size()) {
    --slot.at;
  }
  slot.placement.line = static_cast<int>(slot.at) + 1;
  return slot;
}

/// The insertion point at the *top* of a block's guarded region:
/// before the first statement that decides a packet's fate, after any
/// leading `count` / `log`.
auto TopOfGuardedRegion(const Lines& lines, const std::string& zone,
                        std::size_t begin, std::size_t end,
                        const PolicyView& view) -> Slot {
  Slot slot;
  slot.at = end;
  auto stmts = view.InZone(zone);
  for (const auto* s : stmts) {
    if (s->verb == Verb::kOther) continue;
    slot.at = static_cast<std::size_t>(s->line) - 1;
    slot.placement.index = s->index;
    slot.placement.before = s->text;
    slot.placement.before_is_unconditional = IsUnconditionalAction(*s);
    break;
  }
  if (slot.placement.before.empty()) {
    slot.placement.index = static_cast<int>(stmts.size()) + 1;
  }
  slot.at = SkipBackOverPrologue(lines, begin, slot.at);
  slot.placement.line = static_cast<int>(slot.at) + 1;
  return slot;
}

/// Common preamble: find the block, or say which zones exist.
auto LocateBlock(const Lines& lines, const PolicyView& view,
                 const std::string& zone)
    -> std::expected<std::size_t, std::string> {
  auto header = FindBlock(lines, zone);
  if (header != std::string::npos) return header;
  std::string list;
  for (const auto& z : view.zones) {
    if (!list.empty()) list += ", ";
    list += z;
  }
  return std::unexpected(std::format(
      "the policy has no `@xdp({})` block{}", zone,
      list.empty()
          ? " — it has no zone blocks at all"
          : std::format(" (it has: {})", list)));
}

/// Insert `block` at `slot`, followed by a blank line when the line it
/// lands in front of is not already blank.
auto InsertAt(Lines* lines, const Slot& slot, Lines block) -> void {
  if (slot.at < lines->size() && !(*lines)[slot.at].empty()) {
    block.push_back("");
  }
  lines->insert(lines->begin() + static_cast<long>(slot.at),
                block.begin(), block.end());
}

}  // namespace

auto AddRule(std::string_view document, const std::string& zone,
             const std::string& action, const RuleSpec& spec)
    -> std::expected<EditResult, std::string> {
  if (action != "allow" && action != "drop" && action != "reject") {
    return std::unexpected(std::format(
        "'{}' is not an action: a rule is `allow`, `drop` or `reject`",
        action));
  }
  if (auto why = spec.Refusal(); !why.empty()) {
    return std::unexpected(why);
  }
  auto lines = SplitLines(document);
  auto view = ReadPolicy(document);
  auto header = LocateBlock(lines, view, zone);
  if (!header) return std::unexpected(header.error());
  auto [begin, end] = BlockRange(lines, *header);

  auto statement = std::format("{} if {}", action, spec.Condition());
  // A rule already saying exactly this is not a change, and reporting
  // one would teach the operator that the verb writes duplicates.
  for (const auto* s : view.InZone(zone)) {
    if (s->text == statement) {
      return std::unexpected(std::format(
          "zone '{}' already has that rule, at position {}", zone,
          s->index));
    }
  }

  auto slot = EndOfGuardedRegion(lines, zone, begin, end, view);
  InsertAt(&lines, slot, {statement});
  EditResult out;
  out.document = Join(lines);
  out.placement = slot.placement;
  return out;
}

auto RemoveRule(std::string_view document, const std::string& zone,
                int index) -> std::expected<EditResult, std::string> {
  auto lines = SplitLines(document);
  auto view = ReadPolicy(document);
  auto header = LocateBlock(lines, view, zone);
  if (!header) return std::unexpected(header.error());
  auto stmts = view.InZone(zone);
  if (index < 1 || index > static_cast<int>(stmts.size())) {
    return std::unexpected(std::format(
        "zone '{}' has {} statement(s); there is no {}", zone,
        stmts.size(), index));
  }
  const auto* target = stmts[static_cast<std::size_t>(index) - 1];
  EditResult out;
  out.removed.push_back(target->text);

  // A `dnat` and a `redirect` sharing a guard are the two halves of
  // one port forward. Removing one of them is legal and is sometimes
  // what the operator means, but a `redirect` without its `dnat`
  // sends untranslated frames into the inside zone, so the survivor
  // is named rather than left to be discovered.
  if (target->verb == Verb::kTranslate ||
      target->verb == Verb::kRedirect) {
    auto guard = target->text.find(" if ");
    if (guard != std::string::npos) {
      auto cond = target->text.substr(guard);
      for (const auto* s : stmts) {
        if (s == target) continue;
        if (s->verb != Verb::kTranslate && s->verb != Verb::kRedirect) {
          continue;
        }
        if (s->verb == target->verb) continue;
        if (!s->text.ends_with(cond)) continue;
        out.warnings.push_back(std::format(
            "`{}` at position {} carries the same guard and is still "
            "there — the two are the halves of one port forward, and "
            "a redirect without its dnat sends untranslated frames "
            "into the inside zone. `no forward` removes both.",
            s->text, s->index));
      }
    }
  }

  auto at = static_cast<std::size_t>(target->line) - 1;
  lines.erase(lines.begin() + static_cast<long>(at),
              lines.begin() +
                  static_cast<long>(at + static_cast<std::size_t>(
                                             target->lines)));
  out.document = Join(lines);
  out.placement.index = index;
  out.placement.line = target->line;
  return out;
}

auto ForwardSpec::Refusal() const -> std::string {
  if (proto != "tcp" && proto != "udp") {
    return std::format(
        "'{}' cannot be forwarded — a port forward is tcp or udp",
        proto);
  }
  if (port < 1 || port > 65535) {
    return std::format("port {} is outside 1-65535", port);
  }
  if (target_port < 1 || target_port > 65535) {
    return std::format("target port {} is outside 1-65535",
                       target_port);
  }
  if (target_ip.empty()) return "no target address";
  if (inside_zone.empty()) return "no inside zone";
  return "";
}

auto ForwardSpec::HairpinCondition() const -> std::string {
  return std::format("pkt.proto == {} and pkt.dst_ip == {} and "
                     "pkt.dst_port == {}",
                     proto, hairpin_public, port);
}

auto ForwardSpec::HairpinReplyCondition() const -> std::string {
  return std::format("pkt.proto == {} and pkt.src_ip == {} and "
                     "pkt.src_port == {} and pkt.dst_ip == {}",
                     proto, target_ip, target_port, hairpin_public);
}

namespace {

/// The hairpin of `spec` into the inside zone's block of `document`:
/// at the top of its guarded region, refused when it is there already.
auto AddHairpin(std::string_view document, const ForwardSpec& spec)
    -> std::expected<std::string, std::string> {
  auto lines = SplitLines(document);
  auto view = ReadPolicy(document);
  auto header = LocateBlock(lines, view, spec.inside_zone);
  if (!header) {
    return std::unexpected(std::format(
        "the hairpin goes in zone '{}''s block, which is not in this "
        "file: {}",
        spec.inside_zone, header.error()));
  }
  const auto cond = spec.HairpinCondition();
  for (const auto* s : view.InZone(spec.inside_zone)) {
    if (s->verb == Verb::kTranslate && s->text.ends_with(cond)) {
      return std::unexpected(std::format(
          "zone '{}' already reaches {}/{} on {}, at position {}",
          spec.inside_zone, spec.proto, spec.port, spec.hairpin_public,
          s->index));
    }
  }
  auto [begin, end] = BlockRange(lines, *header);
  // The source is the public address, not the box's own on the
  // segment: the server's answer then names the public address, so the
  // rule that sends it back is the hairpin's alone, and the box's own
  // connections to the server, from its address there, stay the box's.
  // The answer's rule comes first, so an answer to a client whose port
  // is the forward's (a WireGuard peer's 51820) never meets the
  // hairpin's dnat, whose guard it would match.
  Lines block = {
      std::format("# {}/{} on {} from {} itself -> {}:{} (hairpin)",
                  spec.proto, spec.port, spec.hairpin_public,
                  spec.inside_zone, spec.target_ip, spec.target_port),
      std::format("redirect to {} if {}", spec.inside_zone,
                  spec.HairpinReplyCondition()),
      std::format("dnat to {}:{} if {}", spec.target_ip, spec.target_port,
                  cond),
      std::format("snat to {} if {}", spec.hairpin_public, cond),
      std::format("redirect to {} if {}", spec.inside_zone, cond),
  };
  auto slot = TopOfGuardedRegion(lines, spec.inside_zone, begin, end, view);
  InsertAt(&lines, slot, block);
  return Join(lines);
}

}  // namespace

namespace {

/// The hairpin `AddHairpin` wrote for the forward of `proto`/`port` to
/// `target` (`<ip>:<port>`) into `inside`'s block, taken out: the
/// document without it and the statements removed, or nullopt when
/// that block holds none.
auto RemoveHairpin(std::string_view document, const std::string& inside,
                   const std::string& proto, int port,
                   const std::string& target)
    -> std::optional<std::pair<std::string, std::vector<std::string>>> {
  auto lines = SplitLines(document);
  const auto view = ReadPolicy(document);
  const auto stmts = view.InZone(inside);
  const std::regex dnat(std::format(
      R"(^dnat to {} if pkt\.proto == {} and pkt\.dst_ip == (\S+) and )"
      R"(pkt\.dst_port == {}$)",
      std::regex_replace(target, std::regex(R"(\.)"), R"(\.)"), proto,
      port));
  std::string pub;
  for (const auto* s : stmts) {
    std::smatch m;
    if (s->verb == Verb::kTranslate && std::regex_match(s->text, m, dnat)) {
      pub = m[1];
      break;
    }
  }
  if (pub.empty()) return std::nullopt;
  const auto cond = std::format(
      "pkt.proto == {} and pkt.dst_ip == {} and pkt.dst_port == {}", proto,
      pub, port);
  std::string source;
  for (const auto* s : stmts) {
    if (s->verb == Verb::kTranslate && s->text.starts_with("snat to ") &&
        s->text.ends_with(" if " + cond)) {
      source = s->text.substr(8, s->text.find(' ', 8) - 8);
    }
  }
  const auto colon = target.rfind(':');
  const auto reply = std::format(
      "redirect to {} if pkt.proto == {} and pkt.src_ip == {} and "
      "pkt.src_port == {} and pkt.dst_ip == {}",
      inside, proto, target.substr(0, colon), target.substr(colon + 1),
      source);
  std::vector<const Statement*> hits;
  for (const auto* s : stmts) {
    const bool ours =
        (s->verb == Verb::kTranslate || s->verb == Verb::kRedirect) &&
        s->text.ends_with(" if " + cond);
    if (ours || (!source.empty() && s->text == reply)) hits.push_back(s);
  }
  std::vector<std::string> removed;
  const auto own_comment = std::format("# {}/{} on {} from {} itself -> ",
                                       proto, port, pub, inside);
  std::sort(hits.begin(), hits.end(),
            [](const auto* a, const auto* b) { return a->line > b->line; });
  std::size_t stood = lines.size();
  for (const auto* h : hits) {
    removed.insert(removed.begin(), h->text);
    auto at = static_cast<std::size_t>(h->line) - 1;
    auto n = static_cast<std::size_t>(h->lines);
    if (at >= 1) {
      const auto& above = lines[at - 1];
      const auto first = above.find_first_not_of(" \t");
      if (first != std::string::npos &&
          std::string_view(above).substr(first).starts_with(own_comment)) {
        --at;
        ++n;
      }
    }
    lines.erase(lines.begin() + static_cast<long>(at),
                lines.begin() + static_cast<long>(at + n));
    stood = at;
  }
  const auto blank = [&lines](std::size_t i) {
    return lines[i].find_first_not_of(" \t") == std::string::npos;
  };
  while (stood >= 1 && stood < lines.size() && blank(stood) &&
         blank(stood - 1)) {
    lines.erase(lines.begin() + static_cast<long>(stood));
  }
  return std::pair{Join(lines), std::move(removed)};
}

}  // namespace

auto ForwardSpec::Condition() const -> std::string {
  std::string out = std::format(
      "pkt.proto == {} and pkt.dst_port == {}", proto, port);
  if (!from.empty()) {
    out += std::format(
        " and pkt.src_ip {} {}",
        from.find('/') == std::string::npos ? "==" : "in", from);
  }
  return out;
}

auto AddForward(std::string_view document, const std::string& zone,
                const ForwardSpec& spec)
    -> std::expected<EditResult, std::string> {
  if (auto why = spec.Refusal(); !why.empty()) {
    return std::unexpected(why);
  }
  if (spec.inside_zone == zone) {
    return std::unexpected(std::format(
        "the target is in zone '{}', which is the zone the traffic "
        "arrives on — there is nothing to forward",
        zone));
  }
  // The hairpin first, so the pair's placement is where it ends up.
  std::string hairpinned;
  if (!spec.hairpin_public.empty()) {
    auto with = AddHairpin(document, spec);
    if (!with) return std::unexpected(with.error());
    hairpinned = std::move(*with);
    document = hairpinned;
  }
  auto lines = SplitLines(document);
  auto view = ReadPolicy(document);
  auto header = LocateBlock(lines, view, zone);
  if (!header) return std::unexpected(header.error());
  if (std::find(view.zones.begin(), view.zones.end(),
                spec.inside_zone) == view.zones.end()) {
    return std::unexpected(std::format(
        "the policy has no `@xdp({})` block, so a frame redirected "
        "there would arrive somewhere nothing inspects it",
        spec.inside_zone));
  }
  auto [begin, end] = BlockRange(lines, *header);

  const auto cond = spec.Condition();
  for (const auto* s : view.InZone(zone)) {
    if (s->verb == Verb::kTranslate && s->text.ends_with(cond)) {
      return std::unexpected(std::format(
          "zone '{}' already forwards {}/{}, at position {}", zone,
          spec.proto, spec.port, s->index));
    }
  }

  Lines block = {
      std::format("# {}/{} on this zone -> {}:{} in {}", spec.proto,
                  spec.port, spec.target_ip, spec.target_port,
                  spec.inside_zone),
      std::format("dnat to {}:{} if {}", spec.target_ip,
                  spec.target_port, cond),
      // The same guard, character for character. A redirect whose
      // guard is wider than its dnat's is the documented way to get
      // untranslated frames into the inside zone, and writing the
      // pair as one edit is how this verb makes that unreachable.
      std::format("redirect to {} if {}", spec.inside_zone, cond),
  };
  auto slot = TopOfGuardedRegion(lines, zone, begin, end, view);
  InsertAt(&lines, slot, block);
  EditResult out;
  out.document = Join(lines);
  out.placement = slot.placement;
  out.warnings.push_back(std::format(
      "this is a hole through the stateful rules below it: anything "
      "on {}/{} reaches {} whether or not the inside asked for it",
      spec.proto, spec.port, spec.target_ip));
  if (!hairpinned.empty()) {
    out.warnings.push_back(std::format(
        "zone {} reaches it by {} too, and {} sees those connections "
        "come from {}",
        spec.inside_zone, spec.hairpin_public, spec.target_ip,
        spec.hairpin_public));
  }
  return out;
}

auto GuardStartsWith(std::string_view statement, std::string_view guard)
    -> bool {
  constexpr std::string_view kIf = " if ";
  const auto at = statement.find(kIf);
  if (at == std::string_view::npos) return false;
  const auto rest = statement.substr(at + kIf.size());
  if (!rest.starts_with(guard)) return false;
  return rest.size() == guard.size() ||
         rest.substr(guard.size()).starts_with(" and ");
}

auto RemoveForward(std::string_view document, const std::string& zone,
                   const std::string& proto, int port)
    -> std::expected<EditResult, std::string> {
  auto lines = SplitLines(document);
  auto view = ReadPolicy(document);
  auto header = LocateBlock(lines, view, zone);
  if (!header) return std::unexpected(header.error());

  const auto needle =
      std::format("pkt.proto == {} and pkt.dst_port == {}", proto,
                  port);
  std::vector<const Statement*> hits;
  for (const auto* s : view.InZone(zone)) {
    if (s->verb != Verb::kTranslate && s->verb != Verb::kRedirect) {
      continue;
    }
    // The whole guard, not its first characters: `no forward wan tcp
    // 80` must leave a forward of port 8080 where it is.
    if (!GuardStartsWith(s->text, needle)) continue;
    hits.push_back(s);
  }
  if (hits.empty()) {
    return std::unexpected(std::format(
        "zone '{}' forwards nothing on {}/{}", zone, proto, port));
  }

  EditResult out;
  bool saw_dnat = false;
  bool saw_redirect = false;
  for (const auto* s : hits) {
    out.removed.push_back(s->text);
    if (s->verb == Verb::kTranslate) saw_dnat = true;
    if (s->verb == Verb::kRedirect) saw_redirect = true;
  }
  // Erase from the bottom so the earlier line numbers stay valid.
  // The comment `set forward` wrote above its `dnat` goes with it:
  // left behind, it would go on saying that the port is forwarded.
  // Only that comment; a line somebody else wrote above the pair is
  // theirs.
  const auto own_comment =
      std::format("# {}/{} on this zone -> ", proto, port);
  std::size_t stood = lines.size();
  for (auto it = hits.rbegin(); it != hits.rend(); ++it) {
    auto at = static_cast<std::size_t>((*it)->line) - 1;
    auto n = static_cast<std::size_t>((*it)->lines);
    if ((*it)->verb == Verb::kTranslate && at >= 1) {
      const auto& above = lines[at - 1];
      const auto text = above.find_first_not_of(" \t");
      if (text != std::string::npos &&
          std::string_view(above).substr(text).starts_with(own_comment)) {
        --at;
        ++n;
      }
    }
    lines.erase(lines.begin() + static_cast<long>(at),
                lines.begin() + static_cast<long>(at + n));
    stood = at;
  }
  // `set forward` parts the pair from its neighbours with an empty
  // line on each side. With the pair gone the two meet: one is kept,
  // or adding and removing forwards would leave a taller gap each
  // time.
  const auto blank = [&lines](std::size_t i) {
    return lines[i].find_first_not_of(" \t") == std::string::npos;
  };
  while (stood >= 1 && stood < lines.size() && blank(stood) &&
         blank(stood - 1)) {
    lines.erase(lines.begin() + static_cast<long>(stood));
  }
  if (!saw_dnat) {
    out.warnings.push_back(
        "there was a `redirect` but no `dnat` — the forward was "
        "already half missing, and frames were reaching the inside "
        "zone untranslated");
  }
  if (!saw_redirect) {
    out.warnings.push_back(
        "there was a `dnat` but no `redirect` — the rewrite was "
        "happening and nothing was emitting the frame into the "
        "inside zone, so the forward was not working");
  }
  out.document = Join(lines);
  out.placement.index = hits.front()->index;
  out.placement.line = hits.front()->line;
  // Its hairpin, in the zone its redirect emitted into.
  static const std::regex kDnat(R"(^dnat to (\S+):(\d+) if )");
  static const std::regex kRedirect(R"(^redirect to (\S+) if )");
  std::string target;
  std::string inside;
  for (const auto& text : out.removed) {
    std::smatch m;
    if (std::regex_search(text, m, kDnat)) {
      target = m[1].str() + ":" + m[2].str();
    }
    if (std::regex_search(text, m, kRedirect)) inside = m[1];
  }
  if (!target.empty() && !inside.empty() && inside != zone) {
    if (auto gone = RemoveHairpin(out.document, inside, proto, port,
                                  target)) {
      out.document = std::move(gone->first);
      for (auto& r : gone->second) out.removed.push_back(std::move(r));
    }
  }
  return out;
}

}  // namespace f::policy
