/// @file test_ui_policy_builder.cc
/// @brief The rule builder: what a form writes is what `set rule`
/// writes, what the builder reads it writes back unchanged, and what
/// it cannot read it never touches.

#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/policy_builder.h"
#include "f/policy/edit.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

constexpr const char* kPolicy =
    "table banned { kind = ipv4 max = 65536 ttl = 600 }\n"
    "zone wan = [eth0]\n"
    "zone lan = [lan0]\n"
    "\n"
    "@xdp(wan)\n"
    "count wan_total\n"
    "drop if pkt.src_ip in banned\n"
    "allow if conntrack(pkt).state in [established, related]\n"
    "# Reaching the box to configure it.\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
    "allow if pkt.proto == icmp\n"
    "default drop\n"
    "\n"
    "@xdp(lan)\n"
    "allow if pkt.proto == udp and pkt.dst_port in [53, 67, 123]\n"
    "default drop\n";

auto Rule(const std::string& action, const std::string& proto = "",
          std::vector<int> ports = {}) -> BuilderRule {
  BuilderRule r;
  r.action = action;
  r.proto = proto;
  r.ports = std::move(ports);
  return r;
}

TEST(BuilderRender, TheStatementsOfEachKindOfRule) {
  EXPECT_EQ(*RenderRule(Rule("allow", "tcp", {443})),
            "allow if pkt.proto == tcp and pkt.dst_port == 443");
  EXPECT_EQ(*RenderRule(Rule("allow", "udp", {53, 67, 123})),
            "allow if pkt.proto == udp and pkt.dst_port in [53, 67, 123]");
  auto r = Rule("drop", "tcp", {22});
  r.src = "203.0.113.0/24";
  r.dst = "192.0.2.1";
  r.limit = 10;
  EXPECT_EQ(*RenderRule(r),
            "drop if pkt.proto == tcp and pkt.src_ip in 203.0.113.0/24 and "
            "pkt.dst_ip == 192.0.2.1 and pkt.dst_port == 22 limited by "
            "rate_limit(10, per=src_ip)");
  auto t = Rule("drop");
  t.src_table = "banned";
  EXPECT_EQ(*RenderRule(t), "drop if pkt.src_ip in banned");
  auto c = Rule("count");
  c.counter = "wan_total";
  EXPECT_EQ(*RenderRule(c), "count wan_total");
  c.proto = "icmp";
  EXPECT_EQ(*RenderRule(c), "count wan_total if pkt.proto == icmp");
  auto flood = Rule("drop");
  flood.limit = 2000;
  EXPECT_EQ(*RenderRule(flood),
            "drop limited by rate_limit(2000, per=src_ip)");
}

TEST(BuilderRender, WhatTheCliCanSayIsWrittenAsTheCliWritesIt) {
  // Every combination `set rule` takes: the statement is
  // f::policy::RuleSpec's, not a second spelling of it.
  for (const char* action : {"allow", "drop"}) {
    for (const char* proto : {"", "tcp", "udp", "icmp"}) {
      for (const char* from : {"", "10.0.0.5", "10.0.0.0/8"}) {
        for (const char* to : {"", "192.0.2.1", "192.0.2.0/24"}) {
          for (const int port : {0, 443}) {
            f::policy::RuleSpec spec;
            spec.proto = proto;
            spec.from = from;
            spec.to = to;
            spec.port = port;
            BuilderRule r;
            r.action = action;
            r.proto = proto;
            r.src = from;
            r.dst = to;
            if (port != 0) r.ports = {port};
            const auto mine = RenderRule(r);
            if (!spec.Refusal().empty()) {
              // What the CLI refuses the builder refuses.
              EXPECT_FALSE(mine.has_value()) << spec.Condition();
              continue;
            }
            ASSERT_TRUE(mine.has_value()) << mine.error();
            EXPECT_EQ(*mine, std::string(action) + " if " +
                                 spec.Condition());
          }
        }
      }
    }
  }
}

TEST(BuilderRender, RejectIsAnAction) {
  EXPECT_EQ(RuleRefusal(Rule("reject", "tcp", {23})), "");
  EXPECT_NE(RuleRefusal(Rule("permit", "tcp", {22}))
                .find("allow, drop, reject, count or proxy"),
            std::string::npos);
}

TEST(BuilderRender, WhatCannotBeARuleIsRefusedWithAReason) {
  EXPECT_NE(RuleRefusal(Rule("permit", "tcp", {22})).find("not an action"),
            std::string::npos);
  EXPECT_NE(RuleRefusal(Rule("allow", "", {22})).find("needs a protocol"),
            std::string::npos);
  EXPECT_NE(RuleRefusal(Rule("allow", "icmp", {22})).find("needs a protocol"),
            std::string::npos);
  EXPECT_NE(RuleRefusal(Rule("allow", "tcp", {70000})).find("outside"),
            std::string::npos);
  EXPECT_NE(RuleRefusal(Rule("allow")).find("every packet"),
            std::string::npos);
  auto both = Rule("drop");
  both.src = "10.0.0.1";
  both.src_table = "banned";
  EXPECT_NE(RuleRefusal(both).find("not both"), std::string::npos);
  auto bad = Rule("drop");
  bad.src = "10.0.0.300";
  EXPECT_NE(RuleRefusal(bad).find("not an IPv4"), std::string::npos);
  bad.src = "10.0.0.0/33";
  EXPECT_FALSE(RuleRefusal(bad).empty());
  // Text that would be FWL of its own must not get in through a name.
  auto inject = Rule("drop");
  inject.src_table = "banned\nallow";
  EXPECT_FALSE(RuleRefusal(inject).empty());
  auto counter = Rule("count");
  counter.counter = "x if pkt.proto == tcp\ndefault allow";
  EXPECT_FALSE(RuleRefusal(counter).empty());
  counter.counter = "";
  EXPECT_FALSE(RuleRefusal(counter).empty());
}

TEST(BuilderParse, EveryRuleTheBuilderWritesItReadsBackTheSame) {
  std::vector<BuilderRule> rules;
  for (const char* action : {"allow", "drop", "count"}) {
    for (const char* proto : {"", "tcp", "udp", "icmp"}) {
      for (const char* src : {"", "10.0.0.5", "10.0.0.0/8", "@banned"}) {
        for (const char* dst : {"", "192.0.2.1", "192.0.2.0/24"}) {
          for (const auto& ports : std::vector<std::vector<int>>{
                   {}, {443}, {80, 443}, {53, 67, 123}}) {
            for (const int limit : {0, 50}) {
              BuilderRule r;
              r.action = action;
              if (r.action == "count") r.counter = "hits";
              r.proto = proto;
              if (src[0] == '@') {
                r.src_table = src + 1;
              } else {
                r.src = src;
              }
              r.dst = dst;
              r.ports = ports;
              r.limit = limit;
              if (RuleRefusal(r).empty()) rules.push_back(r);
            }
          }
        }
      }
    }
  }
  // Enough of them that a shape left out would be a surprise.
  EXPECT_GT(rules.size(), 500U);
  for (const auto& r : rules) {
    const auto text = RenderRule(r);
    ASSERT_TRUE(text.has_value());
    const auto back = ParseRule(*text);
    ASSERT_TRUE(back.has_value()) << *text;
    EXPECT_EQ(*back, r) << *text;
    EXPECT_EQ(*RenderRule(*back), *text);
  }
}

TEST(BuilderParse, WhatTheFormCannotHoldIsDetectedNeverMangled) {
  for (const char* text : {
           "allow if conntrack(pkt).state in [established, related]",
           "drop if pkt.src_ip6 in ::/0",
           "allow if pkt.proto == tcp or pkt.proto == udp",
           "allow if pkt.proto == tcp and pkt.dst_port == 22 and "
           "pkt.tcp.syn",
           "allow if not pkt.proto == tcp",
           "remember pkt.src_ip in banned if pkt.proto == tcp",
           "masquerade",
           "redirect to lan",
           "default drop",
           "log if pkt.proto == icmp",
           "allow",
           // Right words, another order: rendering it back would
           // rewrite the operator's line.
           "allow if pkt.dst_port == 22 and pkt.proto == tcp",
           "allow if pkt.proto == tcp and pkt.dst_port in [22]",
           "allow if pkt.proto == tcp and pkt.dst_port in [22,80]",
           "allow if pkt.proto == sctp",
           "allow if pkt.src_port == 22 and pkt.proto == tcp",
           "allow if pkt.proto == tcp and pkt.proto == udp",
           "drop if pkt.src_ip == 10.0.0.0/8",
           "drop if pkt.src_ip in 10.0.0.5",
           "drop if pkt.proto == tcp limited by rate_limit(10, "
           "per=dst_ip)",
           "drop if pkt.proto == tcp limited by rate_limit(10, "
           "per=src_ip, scope=global)",
           "count",
           "count a b",
           "allow if pkt.proto == tcp and pkt.dst_port == 0x16",
           "",
       }) {
    EXPECT_FALSE(ParseRule(text).has_value()) << text;
  }
}

TEST(BuilderRead, WhatTheFormHoldsWrittenAnotherWayIsRead) {
  // ParseRule refuses these; the form holds them, and writes them its
  // own way.
  for (const auto& [text, as] :
       std::vector<std::pair<std::string, std::string>>{
           {"allow if pkt.dst_port == 22 and pkt.proto == tcp",
            "allow if pkt.proto == tcp and pkt.dst_port == 22"},
           {"allow if pkt.proto == tcp and pkt.dst_port in [22]",
            "allow if pkt.proto == tcp and pkt.dst_port == 22"},
           {"allow if pkt.proto == tcp and pkt.dst_port in [22,80]",
            "allow if pkt.proto == tcp and pkt.dst_port in [22, 80]"},
       }) {
    const auto r = ReadRule(text);
    ASSERT_TRUE(r.has_value()) << text << ": " << r.error();
    EXPECT_EQ(*RenderRule(*r), as);
    EXPECT_FALSE(ParseRule(text).has_value()) << text;
  }
  // What ParseRule reads, ReadRule reads the same.
  const auto exact = "drop if pkt.proto == tcp and pkt.src_ip in banned";
  EXPECT_EQ(*ReadRule(exact), *ParseRule(exact));
}

TEST(BuilderRead, WhatTheFormCannotHoldIsNamed) {
  for (const auto& [text, says] :
       std::vector<std::pair<std::string, std::string>>{
           {"allow if conntrack(pkt).state in [established, related]",
            "conntrack(pkt).state in [established, related]"},
           {"drop if pkt.src_ip6 in ::/0", "`pkt.src_ip6 in ::/0`"},
           {"allow if pkt.proto == tcp or pkt.proto == udp", "`and` only"},
           {"allow if not pkt.proto == tcp", "`and` only"},
           {"allow if pkt.proto == udp and pkt.src_port == 67 and "
            "pkt.dst_port == 68",
            "no field for `pkt.src_port == 67`"},
           {"remember pkt.src_ip in banned if pkt.proto == tcp",
            "`remember`"},
           {"default drop", "the zone's default"},
           {"allow if pkt.proto == sctp", "`pkt.proto == sctp`"},
           {"allow if pkt.proto == tcp and pkt.proto == udp",
            "one condition on `pkt.proto`"},
           {"drop if pkt.proto == tcp limited by rate_limit(10, "
            "per=dst_ip)",
            "per source address"},
           {"allow", "no match condition"},
           {"", "no statement"},
       }) {
    const auto r = ReadRule(text);
    ASSERT_FALSE(r.has_value()) << text;
    EXPECT_NE(r.error().find(says), std::string::npos)
        << text << ": " << r.error();
  }
}

TEST(BuilderRead, TheSheetsFwlIntoTheForm) {
  const auto r = ReadForForm(
      "  # Reaching the box\n"
      "  # to configure it.\n"
      "  allow if pkt.proto == tcp and\n"
      "      pkt.dst_port == 22\n");
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->comment, "Reaching the box to configure it.");
  EXPECT_EQ(r->rule.proto, "tcp");
  EXPECT_EQ(r->rule.ports, std::vector<int>{22});
  EXPECT_TRUE(r->exact);
  EXPECT_EQ(FormFields(r->rule)["ports"], "22");
  EXPECT_EQ(FormFields(r->rule)["src_kind"], "any");
  const auto loose = ReadForForm("allow if pkt.dst_port == 22 and "
                                 "pkt.proto == tcp");
  ASSERT_TRUE(loose.has_value());
  EXPECT_FALSE(loose->exact);
  EXPECT_EQ(loose->fwl, "allow if pkt.proto == tcp and pkt.dst_port == 22");
  EXPECT_EQ(loose->comment, "");
}

TEST(BuilderRead, TheSheetsFwlTheFormWouldLoseIsRefused) {
  for (const auto& [text, says] :
       std::vector<std::pair<std::string, std::string>>{
           {"allow if pkt.proto == icmp\ndrop if pkt.proto == udp",
            "2 statements"},
           {"# only a comment", "no statement"},
           {"", "no statement"},
           {"# far above\n\nallow if pkt.proto == icmp", "line 1 is"},
           {"allow if pkt.proto == icmp  # ping", "ends in a comment"},
           {"allow if pkt.proto == icmp\n# below", "line 2 is"},
           {"allow if conntrack(pkt).state in [established]",
            "no field for"},
       }) {
    const auto r = ReadForForm(text);
    ASSERT_FALSE(r.has_value()) << text;
    EXPECT_NE(r.error().find(says), std::string::npos)
        << text << ": " << r.error();
  }
}

TEST(BuilderView, ARowSaysWhyTheFormCannotHoldIt) {
  const auto v = BuilderView(kPolicy);
  const auto& wan = v["zones"][0]["rows"];
  // Rules the form holds, with and without the comment above them.
  EXPECT_EQ(wan[1]["form_why"], "");
  EXPECT_EQ(wan[3]["form_why"], "");
  // conntrack and the default are FWL's, and the row says so.
  EXPECT_NE(wan[2]["form_why"].get<std::string>().find("conntrack"),
            std::string::npos);
  EXPECT_NE(wan[5]["form_why"].get<std::string>().find("default"),
            std::string::npos);
  // Written another way, not editable in place, but the form takes it.
  const auto other = BuilderView(
      "zone wan = [eth0]\n\n@xdp(wan)\n"
      "allow if pkt.dst_port == 22 and pkt.proto == tcp\n"
      "default drop\n");
  const auto& row = other["zones"][0]["rows"][0];
  EXPECT_FALSE(row["editable"].get<bool>());
  EXPECT_EQ(row["form_why"], "");
}

TEST(BuilderForm, ASubmittedFormBecomesARule) {
  auto r = RuleFromForm(json{{"action", "allow"},
                             {"proto", "tcp"},
                             {"src_kind", "address"},
                             {"src", " 10.0.0.0/8 "},
                             {"dst", ""},
                             {"ports", "80, 443"},
                             {"limit", ""}});
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(*RenderRule(*r),
            "allow if pkt.proto == tcp and pkt.src_ip in 10.0.0.0/8 and "
            "pkt.dst_port in [80, 443]");
  auto t = RuleFromForm(json{{"action", "drop"}, {"proto", "any"},
                             {"src_kind", "table"}, {"src", "banned"}});
  ASSERT_TRUE(t.has_value());
  EXPECT_EQ(*RenderRule(*t), "drop if pkt.src_ip in banned");
  // "any" leaves whatever is still typed in the box out of the rule.
  auto any = RuleFromForm(json{{"action", "allow"}, {"proto", "icmp"},
                               {"src_kind", "any"}, {"src", "10.0.0.1"}});
  ASSERT_TRUE(any.has_value());
  EXPECT_EQ(*RenderRule(*any), "allow if pkt.proto == icmp");
  EXPECT_FALSE(RuleFromForm(json{{"action", "allow"}, {"proto", "tcp"},
                                 {"ports", "22; drop"}})
                   .has_value());
  EXPECT_FALSE(RuleFromForm(json{{"action", "allow"}, {"proto", "tcp"},
                                 {"ports", "22"}, {"limit", "many"}})
                   .has_value());
  EXPECT_FALSE(RuleFromForm(json::object()).has_value());
}

TEST(BuilderAdd, ARuleTheCliCanSayLandsWhereAndAsSetRulePutsIt) {
  auto r = Rule("allow", "tcp", {8080});
  f::policy::RuleSpec spec;
  spec.proto = "tcp";
  spec.port = 8080;
  const auto cli = f::policy::AddRule(kPolicy, "wan", "allow", spec);
  ASSERT_TRUE(cli.has_value());
  const auto ui = AddRule(kPolicy, "wan", r, 0, "");
  ASSERT_TRUE(ui.has_value()) << ui.error();
  EXPECT_EQ(ui->document, cli->document);
  EXPECT_EQ(ui->summary,
            "add to wan: allow if pkt.proto == tcp and pkt.dst_port == "
            "8080");
  // After the last guarded rule, set off from the default.
  EXPECT_NE(ui->document.find("allow if pkt.proto == icmp\n"
                              "allow if pkt.proto == tcp and pkt.dst_port "
                              "== 8080\n\ndefault drop\n"),
            std::string::npos);
}

TEST(BuilderAdd, TheBuildersOwnPlacementIsTheClis) {
  // A rule with a comment does not go through f::policy, and must
  // still land on the line `set rule` would have chosen.
  auto r = Rule("allow", "tcp", {8080});
  f::policy::RuleSpec spec;
  spec.proto = "tcp";
  spec.port = 8080;
  const auto cli = f::policy::AddRule(kPolicy, "wan", "allow", spec);
  const auto ui = AddRule(kPolicy, "wan", r, 0, "the proxy");
  ASSERT_TRUE(ui.has_value()) << ui.error();
  auto expected = cli->document;
  const std::string stmt =
      "allow if pkt.proto == tcp and pkt.dst_port == 8080\n";
  expected.insert(expected.find(stmt), "# the proxy\n");
  EXPECT_EQ(ui->document, expected);
}

TEST(BuilderAdd, AtAChosenPositionItGoesAboveThatRulesComment) {
  auto r = Rule("drop", "tcp", {23});
  const auto ui = AddRule(kPolicy, "wan", r, 4, "");
  ASSERT_TRUE(ui.has_value()) << ui.error();
  EXPECT_NE(ui->document.find(
                "allow if conntrack(pkt).state in [established, related]\n"
                "drop if pkt.proto == tcp and pkt.dst_port == 23\n"
                "# Reaching the box to configure it.\n"
                "allow if pkt.proto == tcp and pkt.dst_port == 22\n"),
            std::string::npos);
  // The other zone is untouched.
  EXPECT_NE(ui->document.find("@xdp(lan)\nallow if pkt.proto == udp"),
            std::string::npos);
}

TEST(BuilderAdd, RefusesADuplicateAnUnknownZoneAndABadPosition) {
  EXPECT_NE(AddRule(kPolicy, "wan", Rule("allow", "icmp"), 0, "")
                .error()
                .find("already has that rule"),
            std::string::npos);
  EXPECT_NE(AddRule(kPolicy, "dmz", Rule("allow", "icmp"), 0, "")
                .error()
                .find("no `@xdp(dmz)` block"),
            std::string::npos);
  EXPECT_FALSE(AddRule(kPolicy, "wan", Rule("allow", "udp", {53}), 99, "")
                   .has_value());
  EXPECT_FALSE(AddRule(kPolicy, "wan", Rule("allow", "", {53}), 0, "")
                   .has_value());
}

TEST(BuilderAdd, ACommentIsOneLineAndNeverAStatement) {
  const auto ui = AddRule(kPolicy, "lan", Rule("allow", "tcp", {22}), 0,
                          "ssh\ndefault allow");
  ASSERT_TRUE(ui.has_value());
  EXPECT_NE(ui->document.find("# ssh default allow\nallow if pkt.proto == "
                              "tcp and pkt.dst_port == 22\n"),
            std::string::npos);
  EXPECT_EQ(ui->document.find("\ndefault allow"), std::string::npos);
}

TEST(BuilderEdit, ReplaceRewritesOneStatementAndItsComment) {
  // wan's fourth statement is the SSH rule, with a comment.
  const auto ui = ReplaceRule(kPolicy, "wan", 4, Rule("allow", "tcp",
                                                      {22, 2222}),
                              "SSH, both ports.");
  ASSERT_TRUE(ui.has_value()) << ui.error();
  EXPECT_NE(ui->document.find(
                "# SSH, both ports.\nallow if pkt.proto == tcp and "
                "pkt.dst_port in [22, 2222]\nallow if pkt.proto == icmp\n"),
            std::string::npos);
  EXPECT_EQ(ui->document.find("Reaching the box"), std::string::npos);
  EXPECT_NE(ui->summary.find("was: allow if pkt.proto == tcp and "
                             "pkt.dst_port == 22"),
            std::string::npos);
  // A statement the form could not read is not the form's to rewrite.
  const auto no = ReplaceRule(kPolicy, "wan", 3, Rule("allow", "icmp"), "");
  ASSERT_FALSE(no.has_value());
  EXPECT_NE(no.error().find("in the editor"), std::string::npos);
}

TEST(BuilderEdit, RemoveTakesTheRuleAndItsCommentAndNeverTheDefault) {
  const auto ui = RemoveRule(kPolicy, "wan", 4);
  ASSERT_TRUE(ui.has_value()) << ui.error();
  EXPECT_EQ(ui->document.find("dst_port == 22"), std::string::npos);
  EXPECT_EQ(ui->document.find("Reaching the box"), std::string::npos);
  EXPECT_NE(ui->document.find("related]\nallow if pkt.proto == icmp\n"),
            std::string::npos);
  EXPECT_FALSE(RemoveRule(kPolicy, "wan", 6).has_value());
  EXPECT_FALSE(RemoveRule(kPolicy, "wan", 7).has_value());
  EXPECT_FALSE(RemoveRule(kPolicy, "wan", 0).has_value());
}

TEST(BuilderEdit, MoveSwapsNeighboursWithTheirCommentsAndBack) {
  // The SSH rule (4) down: below icmp (5).
  const auto down = MoveRule(kPolicy, "wan", 4, 1);
  ASSERT_TRUE(down.has_value()) << down.error();
  EXPECT_NE(down->document.find(
                "related]\nallow if pkt.proto == icmp\n"
                "# Reaching the box to configure it.\n"
                "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
                "default drop\n"),
            std::string::npos);
  // And up again is the document it started as.
  const auto back = MoveRule(down->document, "wan", 5, -1);
  ASSERT_TRUE(back.has_value());
  EXPECT_EQ(back->document, kPolicy);
  // Nothing passes the default, and the ends are ends.
  EXPECT_FALSE(MoveRule(kPolicy, "wan", 5, 1).has_value());
  EXPECT_FALSE(MoveRule(kPolicy, "wan", 6, -1).has_value());
  EXPECT_FALSE(MoveRule(kPolicy, "wan", 1, -1).has_value());
  EXPECT_FALSE(MoveRule(kPolicy, "wan", 2, 2).has_value());
}

TEST(BuilderEdit, EveryEditLeavesEveryOtherLineAlone) {
  const auto edited = *MoveRule(kPolicy, "wan", 2, 1);
  const auto again = *MoveRule(edited.document, "wan", 3, -1);
  EXPECT_EQ(again.document, kPolicy);
  const auto added = *AddRule(kPolicy, "lan", Rule("allow", "icmp"), 2, "");
  const auto removed = *RemoveRule(added.document, "lan", 2);
  EXPECT_EQ(removed.document, kPolicy);
}

TEST(BuilderView, RowsSayWhatTheFormCanHold) {
  const auto v = BuilderView(kPolicy);
  ASSERT_EQ(v["zones"].size(), 2U);
  const auto& wan = v["zones"][0];
  EXPECT_EQ(wan["zone"], "wan");
  ASSERT_EQ(wan["rows"].size(), 6U);
  EXPECT_EQ(wan["rows"][0]["counter"], "wan_total");
  EXPECT_TRUE(wan["rows"][0]["editable"].get<bool>());
  EXPECT_TRUE(wan["rows"][1]["editable"].get<bool>());
  EXPECT_EQ(wan["rows"][1]["rule"]["src_kind"], "table");
  // conntrack is FWL the form does not hold.
  EXPECT_FALSE(wan["rows"][2]["editable"].get<bool>());
  EXPECT_EQ(wan["rows"][3]["comment"], "Reaching the box to configure it.");
  EXPECT_EQ(wan["rows"][3]["rule"]["ports"], "22");
  EXPECT_TRUE(wan["rows"][5]["is_default"].get<bool>());
  EXPECT_FALSE(wan["rows"][5]["can_up"].get<bool>());
  EXPECT_FALSE(wan["rows"][0]["can_up"].get<bool>());
  EXPECT_TRUE(wan["rows"][0]["can_down"].get<bool>());
  // The rule above the default cannot move below it.
  EXPECT_FALSE(wan["rows"][4]["can_down"].get<bool>());
  EXPECT_EQ(v["zones"][1]["rows"][0]["rule"]["ports"], "53, 67, 123");
}

TEST(BuilderView, ARowSaysWhatItIsDrawnAs) {
  const auto v = BuilderView(
      "zone wan = [eth0]\n\n@xdp(wan)\n"
      "reject if pkt.proto == tcp and pkt.dst_port == 23\n"
      "drop if pkt.proto == udp\n"
      "default reject\n");
  const auto& rows = v["zones"][0]["rows"];
  ASSERT_EQ(rows.size(), 3U);
  EXPECT_EQ(rows[0]["action"], "reject");
  EXPECT_EQ(rows[0]["act"], "reject");
  EXPECT_TRUE(rows[0]["editable"].get<bool>());
  EXPECT_EQ(rows[1]["act"], "drop");
  // A default that rejects is drawn as a reject; its word stays.
  EXPECT_EQ(rows[2]["action"], "default");
  EXPECT_EQ(rows[2]["act"], "reject");
  const auto plain = BuilderView(kPolicy);
  EXPECT_EQ(plain["zones"][0]["rows"][5]["act"], "default");
}

TEST(BuilderView, AnEndpointsBlockBelowAZoneIsNotThatZonesRules) {
  // f::policy knows @xdp blocks only: to it the tc block's statements
  // are more of `lan`. The builder must not list, number or edit them
  // as lan's.
  const std::string doc =
      std::string(kPolicy) +
      "\n# What a guest sends.\n@tc_ingress(guests)\n"
      "allow if pkt.proto == icmp\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 22\n"
      "default drop\n";
  const auto v = BuilderView(doc);
  ASSERT_EQ(v["zones"].size(), 2U);
  EXPECT_EQ(v["zones"][1]["rows"].size(), 2U);
  ASSERT_EQ(v["other_blocks"].size(), 1U);
  EXPECT_EQ(v["other_blocks"][0]["header"], "@tc_ingress(guests)");
  // Adding to lan lands in lan's block, above ITS default.
  const auto ui = AddRule(doc, "lan", Rule("allow", "tcp", {22}), 0, "");
  ASSERT_TRUE(ui.has_value()) << ui.error();
  EXPECT_NE(ui->document.find(
                "pkt.dst_port in [53, 67, 123]\nallow if pkt.proto == tcp "
                "and pkt.dst_port == 22\n\ndefault drop\n\n# What a guest"),
            std::string::npos);
  // And lan has no fourth statement to remove or move.
  EXPECT_FALSE(RemoveRule(doc, "lan", 4).has_value());
  EXPECT_FALSE(MoveRule(doc, "lan", 2, 1).has_value());
}

// Five rules, comments, a blank line, a statement over two lines.
constexpr const char* kMovable =
    "zone wan = [eth0]\n"
    "@xdp(wan)\n"
    "count wan_total\n"
    "# Reaching the box.\n"
    "# By SSH only.\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
    "\n"
    "allow if pkt.proto == tcp and\n"
    "    pkt.dst_port in [80, 443]\n"
    "# Names.\n"
    "allow if pkt.proto == udp and pkt.dst_port == 53\n"
    "allow if pkt.proto == icmp\n"
    "default drop\n";

auto Order(const std::string& doc) -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& r : BuilderView(doc)["zones"][0]["rows"]) {
    out.push_back(r["text"].get<std::string>());
  }
  return out;
}

TEST(MoveRuleTo, MovesTheStatementWithItsCommentsAndNothingElse) {
  const auto before = Order(kMovable);
  ASSERT_EQ(before.size(), 6U);
  // Rule 4 (DNS, with its comment) above rule 2 (SSH, with two).
  const auto m = MoveRuleTo(kMovable, "wan", 4, 2);
  ASSERT_TRUE(m.has_value()) << m.error();
  EXPECT_EQ(m->document,
            "zone wan = [eth0]\n"
            "@xdp(wan)\n"
            "count wan_total\n"
            "# Names.\n"
            "allow if pkt.proto == udp and pkt.dst_port == 53\n"
            // The blank line is not the rule's: it stays where it
            // was, between the second and the third statement.
            "\n"
            "# Reaching the box.\n"
            "# By SSH only.\n"
            "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
            "allow if pkt.proto == tcp and\n"
            "    pkt.dst_port in [80, 443]\n"
            "allow if pkt.proto == icmp\n"
            "default drop\n");
  EXPECT_EQ(m->summary,
            "move in wan: rule 4 to position 2: allow if pkt.proto == udp "
            "and pkt.dst_port == 53");
  const auto after = Order(m->document);
  EXPECT_EQ(after, (std::vector<std::string>{before[0], before[3], before[1],
                                             before[2], before[4],
                                             before[5]}));
  // And back again is the document it was.
  const auto back = MoveRuleTo(m->document, "wan", 2, 4);
  ASSERT_TRUE(back.has_value());
  EXPECT_EQ(back->document, kMovable);
}

TEST(MoveRuleTo, AStatementOverSeveralLinesMovesWhole) {
  // Rule 3 is written on two lines; it goes last of the movable ones,
  // across the comment of rule 4.
  const auto m = MoveRuleTo(kMovable, "wan", 3, 5);
  ASSERT_TRUE(m.has_value()) << m.error();
  EXPECT_NE(m->document.find(
                "allow if pkt.proto == icmp\n"
                "allow if pkt.proto == tcp and\n"
                "    pkt.dst_port in [80, 443]\n"
                "default drop\n"),
            std::string::npos)
      << m->document;
  // The blank line stays where it was, after SSH.
  EXPECT_NE(m->document.find("pkt.dst_port == 22\n\n# Names.\n"),
            std::string::npos)
      << m->document;
  const auto before = Order(kMovable);
  EXPECT_EQ(Order(m->document),
            (std::vector<std::string>{before[0], before[1], before[3],
                                      before[4], before[2], before[5]}));
}

TEST(MoveRuleTo, FirstLastAndWhereItWasPickedUp) {
  const auto before = Order(kMovable);
  // To the first position.
  const auto first = MoveRuleTo(kMovable, "wan", 5, 1);
  ASSERT_TRUE(first.has_value()) << first.error();
  EXPECT_EQ(Order(first->document).front(), before[4]);
  EXPECT_TRUE(first->document.starts_with(
      "zone wan = [eth0]\n@xdp(wan)\nallow if pkt.proto == icmp\n"
      "count wan_total\n"));
  // To the last position a rule can have: above the default.
  const auto last = MoveRuleTo(kMovable, "wan", 1, 5);
  ASSERT_TRUE(last.has_value()) << last.error();
  EXPECT_TRUE(last->document.ends_with(
      "allow if pkt.proto == icmp\ncount wan_total\ndefault drop\n"));
  // Dropped where it was: no edit, and nothing to record.
  const auto same = MoveRuleTo(kMovable, "wan", 3, 3);
  ASSERT_TRUE(same.has_value());
  EXPECT_EQ(same->document, kMovable);
  EXPECT_EQ(same->summary, "");
  // The default does not move and nothing moves past it.
  EXPECT_FALSE(MoveRuleTo(kMovable, "wan", 6, 2).has_value());
  const auto past = MoveRuleTo(kMovable, "wan", 2, 6);
  ASSERT_FALSE(past.has_value());
  EXPECT_NE(past.error().find("default stays last"), std::string::npos);
  EXPECT_FALSE(MoveRuleTo(kMovable, "wan", 2, 7).has_value());
  EXPECT_FALSE(MoveRuleTo(kMovable, "wan", 0, 2).has_value());
  EXPECT_FALSE(MoveRuleTo(kMovable, "lan", 1, 2).has_value());
}

TEST(ObserveZone, WritesTheAttributeIntoTheZonesDeclaration) {
  const std::string doc =
      "zone wan = [eth0]\nzone lan = [lan0, lan1] { stats = on }  # in\n"
      "@xdp(wan)\ndefault drop\n";
  auto before = ReadZoneObserving(doc, "wan");
  EXPECT_TRUE(before.declared);
  EXPECT_TRUE(before.editable);
  EXPECT_FALSE(before.drop_events);
  EXPECT_FALSE(before.stats);
  EXPECT_TRUE(ReadZoneObserving(doc, "lan").stats);
  EXPECT_FALSE(ReadZoneObserving(doc, "dmz").declared);

  const auto a = ObserveZone(doc, "wan", "drop_events");
  ASSERT_TRUE(a.has_value()) << a.error();
  EXPECT_TRUE(a->document.starts_with(
      "zone wan = [eth0] { drop_events = on }\nzone lan"));
  EXPECT_EQ(a->summary, "observe wan: zone wan = [eth0] { drop_events = on }");
  EXPECT_TRUE(ReadZoneObserving(a->document, "wan").drop_events);

  // A second attribute joins the first; the comment stays.
  const auto b = ObserveZone(doc, "lan", "drop_events");
  ASSERT_TRUE(b.has_value()) << b.error();
  EXPECT_NE(b->document.find("zone lan = [lan0, lan1] { stats = on  "
                             "drop_events = on }  # in\n"),
            std::string::npos);
  // Everything else is as it was.
  EXPECT_TRUE(b->document.ends_with("@xdp(wan)\ndefault drop\n"));

  // Already on is said, not written twice; off is turned on in place.
  EXPECT_FALSE(ObserveZone(doc, "lan", "stats").has_value());
  const auto c = ObserveZone(
      "zone wan = [eth0] { stats = off }\n", "wan", "stats");
  ASSERT_TRUE(c.has_value());
  EXPECT_EQ(c->document, "zone wan = [eth0] { stats = on }\n");
}

TEST(ObserveZone, TakesTheRateTheBoxAlreadyNamesAndRefusesWhatItCannotRead) {
  // Every zone that records names the same rate: the compiler says so.
  const auto a = ObserveZone(
      "zone wan = [eth0]\nendpoints guests { drop_events = 20 }\n", "wan",
      "drop_events");
  ASSERT_TRUE(a.has_value()) << a.error();
  EXPECT_TRUE(a->document.starts_with(
      "zone wan = [eth0] { drop_events = 20 }\n"));
  // A commented-out rate is nobody's.
  const auto b = ObserveZone(
      "zone wan = [eth0]\n# endpoints g { drop_events = 20 }\n", "wan",
      "drop_events");
  ASSERT_TRUE(b.has_value());
  EXPECT_TRUE(b->document.starts_with(
      "zone wan = [eth0] { drop_events = on }\n"));

  EXPECT_FALSE(ObserveZone("zone wan = [eth0]\n", "lan", "stats"));
  EXPECT_FALSE(ObserveZone("zone wan = [eth0]\n", "wan", "kind"));
  // Spread over lines: the editor's.
  const std::string spread = "zone wan = [eth0] {\n  stats = off\n}\n";
  EXPECT_TRUE(ReadZoneObserving(spread, "wan").declared);
  EXPECT_FALSE(ReadZoneObserving(spread, "wan").editable);
  const auto refused = ObserveZone(spread, "wan", "stats");
  ASSERT_FALSE(refused.has_value());
  EXPECT_NE(refused.error().find("editor"), std::string::npos);
}

TEST(Rule, TheDestinationCanBeATableAsTheSourceCan) {
  BuilderRule r;
  r.action = "drop";
  r.proto = "tcp";
  r.dst_table = "servers";
  r.ports = {443};
  const auto text = RenderRule(r);
  ASSERT_TRUE(text.has_value()) << text.error();
  EXPECT_EQ(*text,
            "drop if pkt.proto == tcp and pkt.dst_ip in servers and "
            "pkt.dst_port == 443");
  // And back: the row the builder shows is the rule that was written.
  const auto back = ParseRule(*text);
  ASSERT_TRUE(back.has_value());
  EXPECT_EQ(*back, r);

  // Source and destination tables together.
  r.src_table = "blocked";
  const auto both = RenderRule(r);
  ASSERT_TRUE(both.has_value());
  EXPECT_EQ(*both,
            "drop if pkt.proto == tcp and pkt.src_ip in blocked and "
            "pkt.dst_ip in servers and pkt.dst_port == 443");
  EXPECT_EQ(*ParseRule(*both), r);

  // An address and a table for the same end is not a rule.
  r.dst = "192.0.2.1";
  EXPECT_NE(RuleRefusal(r).find("an address or a table, not both"),
            std::string::npos);
}

TEST(Rule, TheFormSaysWhichKindOfDestinationItMeans) {
  const auto table = RuleFromForm({{"action", "allow"}, {"proto", "any"},
                                   {"src_kind", "any"},
                                   {"dst_kind", "table"},
                                   {"dst", "servers"}});
  ASSERT_TRUE(table.has_value()) << table.error();
  EXPECT_EQ(table->dst_table, "servers");
  EXPECT_TRUE(table->dst.empty());
  // A caller from before the form could name a table sends only `dst`.
  const auto old = RuleFromForm({{"action", "allow"}, {"proto", "any"},
                                 {"src_kind", "any"},
                                 {"dst", "192.0.2.0/24"}});
  ASSERT_TRUE(old.has_value()) << old.error();
  EXPECT_EQ(old->dst, "192.0.2.0/24");
  // `any` wins over a field left filled in.
  const auto any = RuleFromForm({{"action", "allow"}, {"proto", "tcp"},
                                 {"src_kind", "any"}, {"dst_kind", "any"},
                                 {"dst", "192.0.2.1"}, {"ports", "22"}});
  ASSERT_TRUE(any.has_value()) << any.error();
  EXPECT_TRUE(any->dst.empty());
  // The view gives the form back what it needs to show the row.
  const auto view = BuilderView(
      "zone wan = [eth0]\n@xdp(wan)\n"
      "drop if pkt.dst_ip in servers\ndefault drop\n");
  const auto& rule = view["zones"][0]["rows"][0]["rule"];
  EXPECT_EQ(rule["dst_kind"], "table");
  EXPECT_EQ(rule["dst"], "servers");
}

// ---- FWL pasted into a zone's block ---------------------------------------

constexpr const char* kPaste =
    "# Only the office reaches the box.\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
    "       and pkt.src_ip in 10.1.0.0/16\n"
    "remember pkt.src_ip in banned if pkt.proto == tcp and "
    "pkt.dst_port == 23\n";

TEST(InsertStatements, ExactlyWhereItIsAskedWithItsCommentsAndLines) {
  // Above rule 3 of wan: before the conntrack rule, and the text goes
  // in as it was written, continuation line and comment included.
  const auto edit = InsertStatements(kPolicy, "wan", 3, kPaste);
  ASSERT_TRUE(edit) << edit.error();
  EXPECT_EQ(edit->first_line, 8);
  EXPECT_EQ(edit->lines, 4);
  const auto view = BuilderView(edit->document);
  const auto& rows = view["zones"][0]["rows"];
  ASSERT_EQ(rows.size(), 8u);
  EXPECT_EQ(rows[2]["text"],
            "allow if pkt.proto == tcp and pkt.dst_port == 22 and "
            "pkt.src_ip in 10.1.0.0/16");
  EXPECT_EQ(rows[2]["comment"], "Only the office reaches the box.");
  // A statement the form does not hold is a read-only row, as written.
  EXPECT_FALSE(rows[3]["editable"].get<bool>());
  EXPECT_EQ(rows[4]["text"],
            "allow if conntrack(pkt).state in [established, related]");
  EXPECT_NE(edit->document.find(
                "drop if pkt.src_ip in banned\n# Only the office"),
            std::string::npos);
  EXPECT_EQ(edit->summary,
            "paste into wan at 3: allow if pkt.proto == tcp and "
            "pkt.dst_port == 22 (+2 line(s))");
  // Everything else is untouched: taking the lines back out is the
  // document it was.
  auto lines = edit->document;
  const auto at = lines.find("# Only the office");
  lines.erase(at, std::string(kPaste).size());
  EXPECT_EQ(lines, kPolicy);
}

TEST(InsertStatements, IndentationAndEmptyLinesAtTheEndsComeOff) {
  const auto edit = InsertStatements(
      kPolicy, "lan", 1,
      "\r\n\n    drop if pkt.proto == udp and pkt.dst_port == 137\r\n"
      "      and pkt.src_ip in 10.0.0.0/8\n\n");
  ASSERT_TRUE(edit) << edit.error();
  EXPECT_EQ(edit->skipped, 2);
  EXPECT_EQ(edit->dedent, 4);
  EXPECT_EQ(edit->lines, 2);
  EXPECT_NE(edit->document.find(
                "@xdp(lan)\ndrop if pkt.proto == udp and pkt.dst_port == "
                "137\n  and pkt.src_ip in 10.0.0.0/8\nallow if"),
            std::string::npos);
}

TEST(InsertStatements, TheDefaultPlaceIsWhereSetRulePutsOne) {
  const auto edit = InsertStatements(kPolicy, "wan", 0, "log(sample=10)\n");
  ASSERT_TRUE(edit) << edit.error();
  const auto view = BuilderView(edit->document);
  const auto& rows = view["zones"][0]["rows"];
  // After the last guarded rule, before `default drop`.
  EXPECT_EQ(rows[5]["text"], "log(sample=10)");
  EXPECT_EQ(rows[6]["text"], "default drop");
  EXPECT_EQ(edit->summary, "paste into wan: log(sample=10)");
}

TEST(InsertStatements, RefusesWhatDoesNotBelongInABlock) {
  EXPECT_FALSE(InsertStatements(kPolicy, "wan", 1, "  \n# only prose\n"));
  const auto header = InsertStatements(kPolicy, "wan", 1,
                                       "allow if pkt.proto == icmp\n"
                                       "@xdp(dmz)\n");
  ASSERT_FALSE(header);
  EXPECT_NE(header.error().find("line 2 opens a block (@xdp(dmz))"),
            std::string::npos);
  const auto decl =
      InsertStatements(kPolicy, "wan", 1, "table t { kind = ipv4 }\n");
  ASSERT_FALSE(decl);
  EXPECT_NE(decl.error().find("`table`"), std::string::npos);
  EXPECT_FALSE(InsertStatements(kPolicy, "dmz", 1, "allow"));
  EXPECT_FALSE(InsertStatements(kPolicy, "wan", 9, "allow"));
}

TEST(ReplaceStatement, AStatementAndItsCommentBecomeTheText) {
  const auto source = StatementSource(kPolicy, "wan", 4);
  ASSERT_TRUE(source);
  EXPECT_EQ(*source,
            "# Reaching the box to configure it.\n"
            "allow if pkt.proto == tcp and pkt.dst_port == 22");
  // The row carries the same text for the raw editor.
  EXPECT_EQ(BuilderView(kPolicy)["zones"][0]["rows"][3]["source"], *source);
  const auto edit = ReplaceStatement(
      kPolicy, "wan", 4,
      "# Reaching the box, from the office only.\n"
      "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
      "       and pkt.src_ip in 10.1.0.0/16\n");
  ASSERT_TRUE(edit) << edit.error();
  EXPECT_EQ(edit->first_line, 9);
  const auto view = BuilderView(edit->document);
  const auto& rows = view["zones"][0]["rows"];
  ASSERT_EQ(rows.size(), 6u);
  EXPECT_EQ(rows[3]["comment"], "Reaching the box, from the office only.");
  EXPECT_EQ(*StatementSource(edit->document, "wan", 4),
            "# Reaching the box, from the office only.\n"
            "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
            "       and pkt.src_ip in 10.1.0.0/16");
  EXPECT_EQ(edit->document.find("Reaching the box to configure"),
            std::string::npos);
}

TEST(MapPasted, TheCompilersPlaceIsPutBackOnWhatWasPasted) {
  const auto edit = InsertStatements(
      kPolicy, "lan", 1, "\n  allow if pkt.proto == tcp\n  drop if pkt.prot\n");
  ASSERT_TRUE(edit);
  ASSERT_EQ(edit->first_line, 15);
  const json diags = json::array(
      {{{"line", 16}, {"col", 9}, {"message", "unknown field"}},
       {{"line", 3}, {"col", 1}, {"message", "elsewhere"}}});
  const auto mapped = MapPasted(*edit, diags);
  ASSERT_EQ(mapped.size(), 2u);
  EXPECT_EQ(mapped[0]["where"], "paste");
  // Line 2 of the text, after its one empty line: line 3 as pasted.
  EXPECT_EQ(mapped[0]["line"], 3);
  EXPECT_EQ(mapped[0]["col"], 11);
  EXPECT_EQ(mapped[0]["doc_line"], 16);
  EXPECT_EQ(mapped[1]["where"], "elsewhere");
  EXPECT_EQ(mapped[1]["line"], 3);
}

}  // namespace
}  // namespace einheit::adapters::fw
