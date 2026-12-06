/// @file fwl_highlight.h
/// @brief FWL syntax highlighting, done on the server.
///
/// The dashboard shows rules as the policy wrote them. This splits a
/// line of FWL into the same tokens, with the same class names, as the
/// website's highlighter (`site/src/components/tokens.ts`), so a rule
/// reads the same in the documentation and on the box, and the page
/// needs no script to colour it.
///
/// It is a tokenizer, not a parser: it classifies words and never
/// decides whether a line is valid. A line it does not understand
/// comes back as plain, escaped text.

#ifndef INCLUDE_ADAPTERS_FW_FWL_HIGHLIGHT_H_
#define INCLUDE_ADAPTERS_FW_FWL_HIGHLIGHT_H_

#include <string>
#include <string_view>
#include <vector>

namespace einheit::adapters::fw {

/// One token: its CSS class ("" for plain text) and its text.
struct FwlToken {
  std::string cls;
  std::string text;
  auto operator==(const FwlToken&) const -> bool = default;
};

/// The class of an FWL word: `e-tok-drop`, `e-tok-allow`,
/// `e-tok-action`, `e-tok-keyword`, `e-tok-const`, `e-tok-func` for a
/// name followed by a parenthesis, or "" for a name the policy made up.
/// @param word The word.
/// @param call Whether a `(` follows it.
auto FwlWordClass(std::string_view word, bool call = false) -> std::string;

/// Split one line of FWL into tokens: comments, hooks (`@xdp`),
/// strings, packet fields (`pkt.*`), numbers and addresses, operators,
/// keywords, actions (allow and drop apart), constants and calls.
/// Concatenating the tokens' text gives the line back.
/// @param line One line, without its newline.
auto FwlTokens(std::string_view line) -> std::vector<FwlToken>;

/// One line of FWL as HTML: each classified token in a
/// `<span class="...">`, everything escaped.
/// @param line One line, without its newline.
auto HighlightFwl(std::string_view line) -> std::string;

/// Escape text for an HTML text node or a double-quoted attribute.
auto EscapeHtml(std::string_view text) -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_FWL_HIGHLIGHT_H_
