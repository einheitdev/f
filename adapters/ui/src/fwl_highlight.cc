/// @file fwl_highlight.cc
/// @brief The FWL tokenizer. See fwl_highlight.h.
///
/// The website's highlighter is one regular expression with eight
/// alternatives tried in order at each position. This is the same
/// thing written out by hand, alternative by alternative, including
/// where a `\b` in the expression makes it decline a match.

#include "adapters/fw/fwl_highlight.h"

#include <array>
#include <cstddef>

namespace einheit::adapters::fw {
namespace {

// Words that shape a policy: declarations, hooks' companions, logic.
constexpr std::array<std::string_view, 26> kKeywords = {
    "table", "zone",  "endpoints", "default", "if",     "in",   "and",
    "or",    "not",   "limited",   "by",      "to",     "into", "per",
    "kind",  "max",   "ttl",       "source",  "const",  "let",  "fn",
    "match", "return", "from",     "as",      "with",
};

// What a rule does to a packet, other than allow and drop.
constexpr std::array<std::string_view, 11> kActions = {
    "remember", "forget", "redirect", "masquerade", "observe", "snat",
    "dnat",     "log",    "count",    "mark",       "reject",
};

// Named values: protocols, conntrack states, table kinds.
constexpr std::array<std::string_view, 15> kConstants = {
    "tcp",     "udp",     "icmp",  "icmp6", "sctp", "established",
    "related", "new",     "invalid", "cidr4", "cidr6", "ipv4",
    "ipv6",    "true",    "false",
};

template <size_t N>
auto Has(const std::array<std::string_view, N>& set, std::string_view w)
    -> bool {
  for (const auto& s : set) {
    if (s == w) return true;
  }
  return false;
}

auto IsDigit(char c) -> bool { return c >= '0' && c <= '9'; }
auto IsAlpha(char c) -> bool {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
auto IsWord(char c) -> bool { return IsAlpha(c) || IsDigit(c); }

// `\b` before position `i`: the character before is not a word one.
auto BoundaryBefore(std::string_view s, size_t i) -> bool {
  return i == 0 || !IsWord(s[i - 1]);
}
// `\b` after a word character at `i - 1`: the next is not a word one.
auto BoundaryAfter(std::string_view s, size_t i) -> bool {
  return i >= s.size() || !IsWord(s[i]);
}

// `\bpkt(?:\.\w+)*` at `i`: the end of the match, or `i` for none.
auto FieldEnd(std::string_view s, size_t i) -> size_t {
  if (!BoundaryBefore(s, i) || s.substr(i, 3) != "pkt") return i;
  size_t end = i + 3;
  while (end + 1 < s.size() && s[end] == '.' && IsWord(s[end + 1])) {
    ++end;
    while (end < s.size() && IsWord(s[end])) ++end;
  }
  return end;
}

// `\b\d+(?:[.:/]\d+)*\b` at `i`: the end of the longest match, or `i`.
// The trailing `\b` is why `10abc` is not a number, and why `1.2x`
// is the number `1` and not `1.2`.
auto NumberEnd(std::string_view s, size_t i) -> size_t {
  if (!BoundaryBefore(s, i) || i >= s.size() || !IsDigit(s[i])) return i;
  size_t end = i;
  while (end < s.size() && IsDigit(s[end])) ++end;
  size_t best = BoundaryAfter(s, end) ? end : i;
  while (end + 1 < s.size() &&
         (s[end] == '.' || s[end] == ':' || s[end] == '/') &&
         IsDigit(s[end + 1])) {
    ++end;
    while (end < s.size() && IsDigit(s[end])) ++end;
    if (BoundaryAfter(s, end)) best = end;
  }
  return best;
}

auto OperatorEnd(std::string_view s, size_t i) -> size_t {
  const auto two = s.substr(i, 2);
  if (two == "==" || two == "!=" || two == "<=" || two == ">=") return i + 2;
  if (s[i] == '=' || s[i] == '<' || s[i] == '>') return i + 1;
  return i;
}

}  // namespace

auto FwlWordClass(std::string_view word, bool call) -> std::string {
  if (word == "drop") return "e-tok-drop";
  // A drop that answers: drawn beside drop, never as it.
  if (word == "reject") return "e-tok-reject";
  if (word == "allow") return "e-tok-allow";
  if (Has(kActions, word)) return "e-tok-action";
  if (Has(kKeywords, word)) return "e-tok-keyword";
  if (Has(kConstants, word)) return "e-tok-const";
  return call ? "e-tok-func" : "";
}

auto FwlTokens(std::string_view line) -> std::vector<FwlToken> {
  std::vector<FwlToken> out;
  size_t plain_from = 0;
  size_t i = 0;
  auto emit = [&](std::string cls, size_t end) {
    if (i > plain_from) {
      out.push_back({"", std::string(line.substr(plain_from, i - plain_from))});
    }
    out.push_back({std::move(cls), std::string(line.substr(i, end - i))});
    i = end;
    plain_from = end;
  };
  while (i < line.size()) {
    const char c = line[i];
    if (c == '#') {
      emit("e-tok-comment", line.size());
      break;
    }
    if (c == '@' && i + 1 < line.size() && IsWord(line[i + 1])) {
      size_t end = i + 1;
      while (end < line.size() && IsWord(line[end])) ++end;
      emit("e-tok-hook", end);
      continue;
    }
    if (c == '"') {
      const auto close = line.find('"', i + 1);
      if (close != std::string_view::npos) {
        emit("e-tok-string", close + 1);
        continue;
      }
    }
    if (const auto end = FieldEnd(line, i); end > i) {
      emit("e-tok-field", end);
      continue;
    }
    if (const auto end = NumberEnd(line, i); end > i) {
      emit("e-tok-number", end);
      continue;
    }
    if (const auto end = OperatorEnd(line, i); end > i) {
      emit("e-tok-op", end);
      continue;
    }
    if (IsAlpha(c)) {
      size_t end = i + 1;
      while (end < line.size() && IsWord(line[end])) ++end;
      const bool call = end < line.size() && line[end] == '(';
      emit(FwlWordClass(line.substr(i, end - i), call), end);
      continue;
    }
    ++i;
  }
  if (line.size() > plain_from) {
    out.push_back({"", std::string(line.substr(plain_from))});
  }
  // The website's highlighter emits a word with no class as a token of
  // its own; adjacent plain runs are merged here, which changes
  // nothing a reader sees and halves the markup.
  std::vector<FwlToken> merged;
  for (auto& t : out) {
    if (t.cls.empty() && !merged.empty() && merged.back().cls.empty()) {
      merged.back().text += t.text;
    } else {
      merged.push_back(std::move(t));
    }
  }
  return merged;
}

auto EscapeHtml(std::string_view text) -> std::string {
  std::string out;
  out.reserve(text.size() + 8);
  for (const char c : text) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&#39;"; break;
      default: out.push_back(c);
    }
  }
  return out;
}

auto HighlightFwl(std::string_view line) -> std::string {
  std::string out;
  for (const auto& t : FwlTokens(line)) {
    if (t.cls.empty()) {
      out += EscapeHtml(t.text);
    } else {
      out += "<span class=\"" + t.cls + "\">" + EscapeHtml(t.text) +
             "</span>";
    }
  }
  return out;
}

}  // namespace einheit::adapters::fw
