/// @file test_ui_fwl_highlight.cc
/// @brief FWL highlighting: the same tokens and classes as the
/// website's highlighter (site/src/components/tokens.ts), so a rule
/// reads the same in the documentation and on the box.

#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "adapters/fw/fwl_highlight.h"

namespace einheit::adapters::fw {
namespace {

using Tokens = std::vector<FwlToken>;

// The class of the token whose text is `text`, or "(absent)".
auto ClassOf(const Tokens& tokens, const std::string& text) -> std::string {
  for (const auto& t : tokens) {
    if (t.text == text) return t.cls;
  }
  return "(absent)";
}

auto Joined(const Tokens& tokens) -> std::string {
  std::string out;
  for (const auto& t : tokens) out += t.text;
  return out;
}

TEST(FwlWords, AllowAndDropAreApartFromEveryOtherAction) {
  EXPECT_EQ(FwlWordClass("allow"), "e-tok-allow");
  EXPECT_EQ(FwlWordClass("drop"), "e-tok-drop");
  // A reject has a class of its own: beside drop, never as it.
  EXPECT_EQ(FwlWordClass("reject"), "e-tok-reject");
  EXPECT_EQ(FwlWordClass("remember"), "e-tok-action");
  EXPECT_EQ(FwlWordClass("count"), "e-tok-action");
  EXPECT_EQ(FwlWordClass("if"), "e-tok-keyword");
  EXPECT_EQ(FwlWordClass("default"), "e-tok-keyword");
  EXPECT_EQ(FwlWordClass("tcp"), "e-tok-const");
  EXPECT_EQ(FwlWordClass("established"), "e-tok-const");
  EXPECT_EQ(FwlWordClass("banned"), "");
  EXPECT_EQ(FwlWordClass("rate_limit", true), "e-tok-func");
  // A keyword followed by a parenthesis is still a keyword.
  EXPECT_EQ(FwlWordClass("if", true), "e-tok-keyword");
}

TEST(FwlTokens, ARuleSplitsIntoItsParts) {
  const auto t = FwlTokens(
      "allow if pkt.proto == tcp and pkt.dst_port == 22");
  EXPECT_EQ(ClassOf(t, "allow"), "e-tok-allow");
  EXPECT_EQ(ClassOf(t, "if"), "e-tok-keyword");
  EXPECT_EQ(ClassOf(t, "pkt.proto"), "e-tok-field");
  EXPECT_EQ(ClassOf(t, "=="), "e-tok-op");
  EXPECT_EQ(ClassOf(t, "tcp"), "e-tok-const");
  EXPECT_EQ(ClassOf(t, "and"), "e-tok-keyword");
  EXPECT_EQ(ClassOf(t, "pkt.dst_port"), "e-tok-field");
  EXPECT_EQ(ClassOf(t, "22"), "e-tok-number");
}

TEST(FwlTokens, TheTextComesBackWhole) {
  for (const std::string line : {
           "  drop if pkt.src_ip in banned   # gone",
           "table banned { kind = ipv4 max = 65536 ttl = 600 }",
           "remember pkt.src_ip in banned if pkt.tcp.syn limited by "
           "rate_limit(50, per=src_ip)",
           "", "   ", "\"unterminated", "@", "a<=b>=c!=d<e>f=g",
           "\xc3\xa4 caf\xc3\xa9 \xe2\x86\x92"}) {
    EXPECT_EQ(Joined(FwlTokens(line)), line) << line;
  }
}

TEST(FwlTokens, HooksCommentsAndStrings) {
  const auto hook = FwlTokens("@xdp(wan)");
  EXPECT_EQ(ClassOf(hook, "@xdp"), "e-tok-hook");
  const auto c = FwlTokens("drop # allow \"this\" is a comment 22");
  EXPECT_EQ(ClassOf(c, "drop"), "e-tok-drop");
  EXPECT_EQ(c.back().cls, "e-tok-comment");
  EXPECT_EQ(c.back().text, "# allow \"this\" is a comment 22");
  const auto s = FwlTokens("source = \"/var/lib/f/allow.txt\"");
  EXPECT_EQ(ClassOf(s, "\"/var/lib/f/allow.txt\""), "e-tok-string");
  // Nothing inside a string is a token of its own.
  EXPECT_EQ(ClassOf(s, "allow"), "(absent)");
  EXPECT_EQ(ClassOf(s, "source"), "e-tok-keyword");
}

TEST(FwlTokens, AddressesAndPrefixesAreOneNumber) {
  const auto t = FwlTokens("drop if pkt.dst_ip in 10.9.0.0/24");
  EXPECT_EQ(ClassOf(t, "10.9.0.0/24"), "e-tok-number");
  const auto list = FwlTokens("pkt.dst_port in [23, 445]");
  EXPECT_EQ(ClassOf(list, "23"), "e-tok-number");
  EXPECT_EQ(ClassOf(list, "445"), "e-tok-number");
}

TEST(FwlTokens, ANumberEndsAtAWordBoundaryAsOnTheWebsite) {
  // `\b\d+(?:[.:/]\d+)*\b`: digits glued to letters are no number...
  const auto glued = FwlTokens("x 10abc");
  EXPECT_EQ(ClassOf(glued, "10"), "(absent)");
  for (const auto& t : glued) EXPECT_NE(t.cls, "e-tok-number");
  // ...a name with a digit in it is a name...
  const auto name = FwlTokens("drop if pkt.src_ip in net10");
  for (const auto& t : name) EXPECT_NE(t.cls, "e-tok-number");
  // ...and a group that runs into a letter is left off.
  EXPECT_EQ(ClassOf(FwlTokens("1.2x"), "1"), "e-tok-number");
  EXPECT_EQ(ClassOf(FwlTokens("1.2 x"), "1.2"), "e-tok-number");
}

TEST(FwlTokens, AFieldIsPktAndItsDottedPath) {
  EXPECT_EQ(ClassOf(FwlTokens("pkt.tcp.syn"), "pkt.tcp.syn"), "e-tok-field");
  EXPECT_EQ(ClassOf(FwlTokens("conntrack(pkt).state"), "pkt"),
            "e-tok-field");
  EXPECT_EQ(ClassOf(FwlTokens("conntrack(pkt).state"), "conntrack"),
            "e-tok-func");
  // `mypkt.x` does not start at a word boundary.
  for (const auto& t : FwlTokens("mypkt.x")) EXPECT_NE(t.cls, "e-tok-field");
  // A trailing dot is not part of the field.
  EXPECT_EQ(ClassOf(FwlTokens("pkt.proto."), "pkt.proto"), "e-tok-field");
}

TEST(FwlTokens, ACallIsANameBeforeAParenthesis) {
  const auto t = FwlTokens("limited by rate_limit(10, per=src_ip)");
  EXPECT_EQ(ClassOf(t, "limited"), "e-tok-keyword");
  EXPECT_EQ(ClassOf(t, "by"), "e-tok-keyword");
  EXPECT_EQ(ClassOf(t, "rate_limit"), "e-tok-func");
  EXPECT_EQ(ClassOf(t, "per"), "e-tok-keyword");
  EXPECT_EQ(ClassOf(t, "="), "e-tok-op");
  EXPECT_EQ(ClassOf(t, "10"), "e-tok-number");
}

TEST(FwlHtml, EveryClassifiedTokenIsASpanAndEverythingIsEscaped) {
  EXPECT_EQ(HighlightFwl("default drop"),
            "<span class=\"e-tok-keyword\">default</span> "
            "<span class=\"e-tok-drop\">drop</span>");
  // Policy text is the operator's; it must not become markup.
  const auto html =
      HighlightFwl("drop if a < b # <script>alert(1)</script> & \"x\"");
  EXPECT_EQ(html.find("<script>"), std::string::npos);
  EXPECT_NE(html.find("&lt;script&gt;"), std::string::npos);
  EXPECT_NE(html.find("<span class=\"e-tok-op\">&lt;</span>"),
            std::string::npos);
  EXPECT_NE(html.find("&amp;"), std::string::npos);
  EXPECT_NE(html.find("&quot;x&quot;"), std::string::npos);
  EXPECT_EQ(HighlightFwl("\"<b>\""),
            "<span class=\"e-tok-string\">&quot;&lt;b&gt;&quot;</span>");
  EXPECT_EQ(EscapeHtml("a'b"), "a&#39;b");
}

}  // namespace
}  // namespace einheit::adapters::fw
