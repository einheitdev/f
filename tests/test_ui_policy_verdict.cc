/// @file test_ui_policy_verdict.cc
/// @brief A packet in words becomes a case the interpreter runs, and
/// its answer is read back with the statement that decided.

#include <algorithm>
#include <map>
#include <optional>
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

// `pkt.to_box` is asked of the box the verdict is asked on: the case
// carries its addresses, as fwd writes them for the datapath.
TEST(VerdictCase, CarriesTheBoxsOwnAddresses) {
  const auto q = *ParseVerdictWords(
      {"lan", "tcp", "from", "10.0.0.2", "to", "10.0.0.1:22"});
  const auto doc = json::parse(
      VerdictCase(q, json::object(), json::object(),
                  {"10.0.0.1", "203.0.113.7", "fd00::1"}));
  EXPECT_EQ(doc["box_addresses"],
            json::array({"10.0.0.1", "203.0.113.7", "fd00::1"}));
  EXPECT_FALSE(json::parse(VerdictCase(q, json::object()))
                   .contains("box_addresses"));
  // Loopback is the box's on any box, and is listed once.
  const auto box = KernelBoxAddresses();
  EXPECT_EQ(std::ranges::count(box, std::string("127.0.0.1")), 1);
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

// fd's table listing as `LiveVerdictTables` asks it: every table, then
// each by name. A client-keyed DNS table goes into the answers, an
// endpoint-keyed one into the endpoints' answers, and neither into the
// tables.
TEST(VerdictTables, EachKindOfDnsTableGoesWhereItIsRead) {
  const std::map<std::string, json> by_name = {
      {"blocked", {{"name", "blocked"}, {"entries", {"203.0.113.0/24"}}}},
      {"resolved",
       {{"name", "resolved"},
        {"key", "client"},
        {"entries", {"192.168.1.20 203.0.113.10=1"}}}},
      {"pod_dns",
       {{"name", "pod_dns"},
        {"key", "endpoint"},
        {"entries", {"7/192.0.2.10=1", "9/192.0.2.11=2"}}}},
  };
  const auto ask = [&](const std::string& payload) -> std::optional<json> {
    if (payload.empty()) {
      json list = json::array();
      for (const auto& [name, _] : by_name) list.push_back({{"name", name}});
      return json{{"tables", list}};
    }
    return by_name.at(json::parse(payload).at("table").get<std::string>());
  };
  std::vector<std::string> missed;
  json answers = json::object();
  json by_endpoint = json::object();
  const auto tables =
      LiveVerdictTables(ask, &missed, &answers, &by_endpoint);
  EXPECT_TRUE(missed.empty());
  EXPECT_EQ(tables, (json{{"blocked", {"203.0.113.0/24"}}}));
  EXPECT_EQ(answers, (json{{"resolved", {"192.168.1.20 203.0.113.10=1"}}}));
  EXPECT_EQ(by_endpoint,
            (json{{"pod_dns", {"7/192.0.2.10=1", "9/192.0.2.11=2"}}}));
  // Asked without a place for them, the endpoints' answers are left out
  // as before.
  json only = json::object();
  EXPECT_EQ(LiveVerdictTables(ask, &missed, &only), tables);
  EXPECT_EQ(only, answers);
}

TEST(VerdictTables, AnEndpointsAnswersAreItsOwn) {
  const json by_endpoint = {
      {"pod_dns", {"7/192.0.2.10=1", "9/192.0.2.11=2", "7/2001:db8::a=1",
                   "70/192.0.2.12=1"}},
      {"other", {"9/192.0.2.13=1"}}};
  EXPECT_EQ(EndpointVerdictAnswers(by_endpoint, 7),
            (json{{"pod_dns", {"192.0.2.10=1", "2001:db8::a=1"}}}));
  EXPECT_EQ(EndpointVerdictAnswers(by_endpoint, 9),
            (json{{"other", {"192.0.2.13=1"}}, {"pod_dns", {"192.0.2.11=2"}}}));
  EXPECT_EQ(EndpointVerdictAnswers(by_endpoint, 8), json::object());
  EXPECT_EQ(EndpointVerdictAnswers(json(), 7), json::object());
}

const json kEndpoints = {
    {"endpoints",
     {{{"endpoint", "veth-a"},
       {"ifindex", 7},
       {"ident", 1001},
       {"zone", "pods"},
       {"addrs", {"10.244.0.10", "fd00:244::a"}}},
      {{"endpoint", "tap-vm"},
       {"ifindex", 9},
       {"zone", "vms"},
       {"addrs", json::array()}}}}};

TEST(VerdictEndpoint, TheSourceIsTheEndpointWhoseAddressItIs) {
  auto ep = VerdictEndpointOf(kEndpoints, "10.244.0.10", "");
  ASSERT_TRUE(ep.has_value());
  EXPECT_EQ(ep->ifname, "veth-a");
  EXPECT_EQ(ep->zone, "pods");
  EXPECT_EQ(ep->ifindex, 7);
  EXPECT_EQ(ep->ident, std::optional<uint64_t>(1001));
  EXPECT_EQ(ep->addrs,
            (std::vector<std::string>{"10.244.0.10", "fd00:244::a"}));
  // An address as written another way is the same address.
  ep = VerdictEndpointOf(kEndpoints, "fd00:244:0::a", "eth9");
  ASSERT_TRUE(ep.has_value());
  EXPECT_EQ(ep->ifname, "veth-a");
  // One with no address recorded, by the interface the box routes by.
  ep = VerdictEndpointOf(kEndpoints, "10.9.0.5", "tap-vm");
  ASSERT_TRUE(ep.has_value());
  EXPECT_EQ(ep->zone, "vms");
  EXPECT_FALSE(ep->ident.has_value());
  EXPECT_FALSE(VerdictEndpointOf(kEndpoints, "10.9.0.5", "").has_value());
  EXPECT_FALSE(VerdictEndpointOf(kEndpoints, "10.9.0.5", "lan0").has_value());
  EXPECT_FALSE(VerdictEndpointOf(json{{"error", "x"}}, "10.244.0.10", "")
                   .has_value());
}

TEST(VerdictCase, FromAnEndpointIsItsZonesTcIngressWithItsAnswers) {
  auto q = *ParseVerdictWords({"pods", "tcp", "from", "10.244.0.10", "to",
                               "192.0.2.10:443"});
  q.endpoint = VerdictEndpointOf(kEndpoints, "10.244.0.10", "");
  const json by_endpoint = {{"pod_dns", {"7/192.0.2.10=1", "9/192.0.2.11=1"}}};
  const auto doc = json::parse(
      VerdictCase(q, json::object(), EndpointVerdictAnswers(by_endpoint, 7)));
  EXPECT_EQ(doc["hook"], "tc_ingress");
  EXPECT_EQ(doc["ingress_zone"], "pods");
  EXPECT_EQ(doc["endpoint_addrs"],
            (json{"10.244.0.10", "fd00:244::a"}));
  EXPECT_EQ(doc["endpoint_ident"], 1001);
  EXPECT_EQ(doc["state"]["dns"], (json{{"pod_dns", {"192.0.2.10=1"}}}));
  // Without an endpoint, the case is an @xdp block's, as it was.
  q.endpoint.reset();
  const auto plain = json::parse(VerdictCase(q, json::object()));
  EXPECT_FALSE(plain.contains("hook"));
  EXPECT_FALSE(plain.contains("endpoint_addrs"));
}

TEST(VerdictCase, AnEndpointsZoneIsDeclaredNotListed) {
  const std::string doc =
      "zone wan = [eth0]\n"
      "endpoints pods { source_check = off }\n"
      "  endpoints vms\n"
      "@tc_ingress(pods)\nallow\n";
  EXPECT_TRUE(DeclaresEndpointsZone(doc, "pods"));
  EXPECT_TRUE(DeclaresEndpointsZone(doc, "vms"));
  EXPECT_FALSE(DeclaresEndpointsZone(doc, "wan"));
  EXPECT_FALSE(DeclaresEndpointsZone(doc, "pod"));
}

}  // namespace
}  // namespace einheit::adapters::fw
