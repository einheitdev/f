/// @file test_ui_policy_verdict.cc
/// @brief A packet in words becomes a case the interpreter runs, and
/// its answer is read back with the statement that decided.

#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/policy_verdict.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

TEST(VerdictWords, APacketIsAZoneAProtocolAndTwoEnds) {
  const auto q = ParseVerdictWords(
      {"wan", "tcp", "from", "203.0.113.7", "to", "10.0.0.1:22"});
  ASSERT_TRUE(q.has_value()) << q.error();
  EXPECT_EQ(q->zone, "wan");
  EXPECT_EQ(q->src, "203.0.113.7");
  EXPECT_EQ(q->src_port, 0);
  EXPECT_EQ(q->dst, "10.0.0.1");
  EXPECT_EQ(q->dst_port, 22);
  const auto v6 = ParseVerdictWords(
      {"wan", "udp", "to", "[2001:db8::1]:53", "from", "2001:db8::9"});
  ASSERT_TRUE(v6.has_value()) << v6.error();
  EXPECT_EQ(v6->dst, "2001:db8::1");
  EXPECT_EQ(v6->dst_port, 53);
  EXPECT_TRUE(ParseVerdictWords({"lan", "icmp", "from", "10.0.0.2", "to",
                                 "10.0.0.1"})
                  .has_value());
}

TEST(VerdictWords, EveryRefusalSaysWhatIsMissing) {
  const std::vector<std::pair<std::vector<std::string>, std::string>>
      cases = {
          {{"wan"}, "a zone it arrives in"},
          {{"wan", "gre", "from", "1.1.1.1", "to", "2.2.2.2"},
           "tcp, udp or icmp"},
          {{"wan", "tcp", "from", "1.1.1.1"}, "needs both ends"},
          {{"wan", "tcp", "from", "1.1.1.1", "to", "2.2.2.2"},
           "goes to a port: `to 2.2.2.2:<port>`"},
          {{"wan", "tcp", "from", "banana", "to", "2.2.2.2:1"},
           "not an address"},
          {{"wan", "tcp", "from", "1.1.1.1", "to", "2.2.2.2:99999"},
           "not a port"},
          {{"wan", "tcp", "from", "1.1.1.1", "to", "[2001:db8::1]:1"},
           "one or the other"},
          {{"wan", "icmp", "from", "1.1.1.1", "to", "2.2.2.2:8"},
           "icmp has no ports"},
          {{"wan", "tcp", "via", "1.1.1.1"}, "unexpected 'via'"},
          {{"wan", "tcp", "from"}, "`from` needs an address"},
      };
  for (const auto& [words, want] : cases) {
    const auto q = ParseVerdictWords(words);
    ASSERT_FALSE(q.has_value()) << want;
    EXPECT_TRUE(Has(q.error(), want)) << q.error();
  }
  EXPECT_TRUE(Has(VerdictUsage(), "show verdict [<zone>]"));
}

TEST(VerdictCase, IsACaseTheInterpreterReads) {
  const auto q = *ParseVerdictWords(
      {"wan", "tcp", "from", "203.0.113.7:5555", "to", "10.0.0.1:22"});
  const auto text = VerdictCase(
      q, {{"blocked", {"203.0.113.0/24"}}, {"banned", json::array()}});
  const auto doc = json::parse(text);
  EXPECT_EQ(doc["ingress_zone"], "wan");
  EXPECT_EQ(doc["test_packet"]["builder"],
            "tcp(src_ip=\"203.0.113.7\", dst_ip=\"10.0.0.1\", "
            "src_port=5555, dst_port=22, syn=true)");
  EXPECT_EQ(doc["table_data"]["blocked"][0], "203.0.113.0/24");
  // The first packet of a connection, from a port a client would use.
  const auto udp = json::parse(VerdictCase(
      *ParseVerdictWords({"lan", "udp", "from", "10.0.0.2", "to",
                          "10.0.0.1:53"}),
      json::object()));
  EXPECT_EQ(udp["test_packet"]["builder"],
            "udp(src_ip=\"10.0.0.2\", dst_ip=\"10.0.0.1\", "
            "src_port=40000, dst_port=53)");
  EXPECT_FALSE(udp.contains("table_data"));
  const auto v6 = json::parse(VerdictCase(
      *ParseVerdictWords({"lan", "icmp", "from", "2001:db8::2", "to",
                          "2001:db8::1"}),
      json::object()));
  EXPECT_EQ(v6["test_packet"]["builder"],
            "icmp6(src_ip=\"2001:db8::2\", dst_ip=\"2001:db8::1\")");
}

constexpr const char* kSource =
    "zone wan = [eth0]\n"
    "@xdp(wan)\n"
    "  drop if pkt.src_ip in blocked\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
    "default drop\n";

TEST(Verdict, TheAnswerNamesTheStatementThatDecided) {
  const auto rule = ParseVerdict(
      "XDP_DROP (zone wan, rule 0 at line 3: drop)\n", kSource);
  EXPECT_TRUE(rule["ok"].get<bool>());
  EXPECT_EQ(rule["action"], "drop");
  EXPECT_EQ(rule["datapath"], "XDP_DROP");
  EXPECT_EQ(ParseVerdict("XDP_PASS (zone wan, rule 1 at line 4: allow)",
                         kSource)["action"],
            "allow");
  EXPECT_EQ(ParseVerdict("TC_ACT_SHOT (zone g, default drop at line 5)",
                         kSource)["action"],
            "drop");
  EXPECT_EQ(ParseVerdict("XDP_REDIRECT (zone wan, rule 1 at line 4: x)",
                         kSource)["action"],
            "XDP_REDIRECT");
  // A reject is the one verdict that sends something back.
  const auto reject = ParseVerdict(
      "XDP_TX (zone wan, rule 0 at line 3: reject)\n", kSource);
  EXPECT_EQ(reject["action"], "reject");
  EXPECT_EQ(reject["datapath"], "XDP_TX");
  EXPECT_EQ(rule["decided_by"], "rule");
  EXPECT_EQ(rule["line"], 3);
  EXPECT_EQ(rule["statement"], "drop if pkt.src_ip in blocked");
  const auto def = ParseVerdict(
      "drop (zone wan, default drop at line 5)", kSource);
  EXPECT_EQ(def["decided_by"], "default");
  EXPECT_EQ(def["statement"], "default drop");
  const auto fall = ParseVerdict(
      "allow (zone wan, no rule matched and there is no default)", kSource);
  EXPECT_EQ(fall["decided_by"], "fallthrough");
  EXPECT_EQ(fall["line"], 0);
}

// A policy directory's verdict names a file and its own line; main.fw,
// cut where it imports, is found in whichever of its runs the line is.
TEST(Verdict, AFilesLineIsFoundInTheAssembledText) {
  const auto a = ::f::policy::Assemble(
      {{"main.fw", "zone wan = [eth0]\nimport \"rules/wan.fw\"\n"
                   "# after\n@xdp(lan)\ndefault drop\n"},
       {"rules/wan.fw", "@xdp(wan)\nallow if pkt.proto == icmp\n"
                        "default drop\n"}});
  ASSERT_TRUE(a) << a.error();
  const auto in_file = ParseVerdict(
      "XDP_PASS (zone wan, rule 0 at line 2 of rules/wan.fw: allow)\n",
      a->text, a->segments);
  EXPECT_EQ(in_file["file"], "rules/wan.fw");
  EXPECT_EQ(in_file["statement"], "allow if pkt.proto == icmp");
  const auto in_main = ParseVerdict(
      "XDP_DROP (zone lan, default drop at line 5 of main.fw)\n", a->text,
      a->segments);
  EXPECT_EQ(in_main["file"], "main.fw");
  EXPECT_EQ(in_main["line"], 5);
  EXPECT_EQ(in_main["statement"], "default drop");
  // An import line is no line of the text.
  EXPECT_EQ(ParseVerdict(
                "XDP_DROP (zone lan, default drop at line 2 of main.fw)\n",
                a->text, a->segments)["statement"],
            "");
  // A name with a dash is a file's name too.
  const auto b = ::f::policy::Assemble(
      {{"main.fw", "import \"web-1.fw\"\n"},
       {"web-1.fw", "@xdp(eth0)\ndefault drop\n"}});
  ASSERT_TRUE(b) << b.error();
  EXPECT_EQ(ParseVerdict("XDP_DROP (default drop at line 2 of web-1.fw)\n",
                         b->text, b->segments)["file"],
            "web-1.fw");
}

TEST(Verdict, WhatIsNotAVerdictIsKeptAsItWasSaid) {
  const auto bad = ParseVerdict("error: 3:1: no such zone\n", kSource);
  EXPECT_FALSE(bad["ok"].get<bool>());
  EXPECT_TRUE(Has(bad["text"].get<std::string>(), "no such zone"));
}

}  // namespace
}  // namespace einheit::adapters::fw
