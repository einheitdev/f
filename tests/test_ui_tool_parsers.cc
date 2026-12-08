/// @file test_ui_tool_parsers.cc
/// @brief Network, Diagnostics: each tool's output, as Debian 13's
/// programs print it, read into the events the page draws.

#include <memory>
#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/tool_parsers.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto PlanFor(const std::string& tool, int steps = 1) -> ToolPlan {
  ToolPlan p;
  p.tool = tool;
  for (int i = 0; i < steps; ++i) {
    p.steps.push_back({{"x"}, "/bin/x", "server " + std::to_string(i)});
  }
  return p;
}

// Feed `lines` (stdout) through a tool's parser, then end the step.
auto Feed(const std::string& tool, const std::vector<std::string>& lines,
          int status = 0) -> std::vector<json> {
  auto parser = MakeToolParser(PlanFor(tool), [] {
    return std::int64_t{1796759168};
  });
  std::vector<json> out;
  for (const auto& l : lines) {
    for (auto& e : parser->Line(0, false, l)) out.push_back(e);
  }
  for (auto& e : parser->End(0, status)) out.push_back(e);
  return out;
}

auto Of(const std::vector<json>& events, const std::string& type)
    -> std::vector<json> {
  std::vector<json> out;
  for (const auto& e : events) {
    if (e.value("type", "") == type) out.push_back(e);
  }
  return out;
}

TEST(PingParser, RepliesLossAndTheRunningFigures) {
  const auto ev = Feed(
      "ping",
      {"PING 10.9.0.2 (10.9.0.2) 56(84) bytes of data.",
       "64 bytes from 10.9.0.2: icmp_seq=1 ttl=64 time=0.033 ms",
       "no answer yet for icmp_seq=2",
       "64 bytes from 10.9.0.2: icmp_seq=3 ttl=64 time=0.061 ms",
       "",
       "--- 10.9.0.2 ping statistics ---",
       "3 packets transmitted, 2 received, 33.3333% packet loss, time 2031ms",
       "rtt min/avg/max/mdev = 0.033/0.047/0.061/0.014 ms"});
  ASSERT_EQ(Of(ev, "target").size(), 1U);
  EXPECT_EQ(Of(ev, "target")[0]["address"], "10.9.0.2");
  const auto replies = Of(ev, "reply");
  ASSERT_EQ(replies.size(), 2U);
  EXPECT_EQ(replies[0]["seq"], 1);
  EXPECT_EQ(replies[0]["ttl"], 64);
  EXPECT_DOUBLE_EQ(replies[0]["rtt"].get<double>(), 0.033);
  EXPECT_EQ(Of(ev, "lost").size(), 1U);
  // After the second reply, from the replies alone: 3 sent, 2 back.
  const auto stats = Of(ev, "stats");
  ASSERT_GE(stats.size(), 3U);
  const auto running = stats[2];
  EXPECT_EQ(running["sent"], 3);
  EXPECT_EQ(running["received"], 2);
  EXPECT_DOUBLE_EQ(running["loss"].get<double>(), 33.3);
  EXPECT_DOUBLE_EQ(running["min"].get<double>(), 0.033);
  EXPECT_DOUBLE_EQ(running["max"].get<double>(), 0.061);
  EXPECT_DOUBLE_EQ(running["avg"].get<double>(), 0.047);
  EXPECT_DOUBLE_EQ(running["mdev"].get<double>(), 0.014);
  // ping's own figures at the end, and they agree.
  const auto& last = stats.back();
  EXPECT_TRUE(last["final"].get<bool>());
  EXPECT_EQ(last["sent"], 3);
  EXPECT_EQ(last["received"], 2);
  EXPECT_DOUBLE_EQ(last["avg"].get<double>(), 0.047);
  EXPECT_EQ(Of(ev, "summary")[0]["text"], "2/3 replies, 33.3% lost, avg "
                                          "0.047 ms");
}

TEST(PingParser, ErrorsAndTheMtuTheyName) {
  const auto ev = Feed(
      "ping",
      {"PING 10.9.0.99 (10.9.0.99) 56(84) bytes of data.",
       "no answer yet for icmp_seq=1",
       "From 10.9.0.1 icmp_seq=1 Destination Host Unreachable",
       "From 10.9.0.254 icmp_seq=2 Frag needed and DF set (mtu = 1400)",
       "ping: local error: message too long, mtu=1500",
       "ping: sendmsg: Message too long",
       "4 packets transmitted, 0 received, +3 errors, 100% packet loss, "
       "time 3072ms"},
      1);
  const auto errors = Of(ev, "error");
  ASSERT_EQ(errors.size(), 4U);
  EXPECT_EQ(errors[0]["from"], "10.9.0.1");
  EXPECT_EQ(errors[0]["seq"], 1);
  EXPECT_EQ(errors[0]["text"], "Destination Host Unreachable");
  EXPECT_EQ(errors[1]["mtu"], 1400);
  EXPECT_EQ(errors[2]["mtu"], 1500);
  EXPECT_FALSE(errors[3].contains("mtu"));
  const auto final = Of(ev, "stats").back();
  EXPECT_EQ(final["errors"], 3);
  EXPECT_DOUBLE_EQ(final["loss"].get<double>(), 100.0);
  EXPECT_EQ(Of(ev, "summary")[0]["text"], "no reply to 4 probes");
}

TEST(PingParser, IPv6AndWhatIsNotAReply) {
  const auto r = ParsePingReply(
      "64 bytes from ::1: icmp_seq=2 ttl=64 time=0.026 ms");
  ASSERT_TRUE(r.is_object());
  EXPECT_EQ(r["from"], "::1");
  EXPECT_EQ(r["seq"], 2);
  EXPECT_TRUE(ParsePingReply("PING ::1 (::1) 56 data bytes").is_null());
  EXPECT_TRUE(ParsePingReply("64 bytes from x: icmp_seq=a ttl=1 time=1 ms")
                  .is_null());
  EXPECT_TRUE(ParsePingReply("64 bytes from x: icmp_seq=1 ttl=1 time=inf")
                  .is_null());
  EXPECT_TRUE(ParsePingReply("").is_null());
}

TEST(TraceParser, MtrsRawFormatIsAHopTable) {
  const auto ev = Feed("trace", {"x 0 0", "x 1 1", "h 0 10.9.0.1",
                                 "p 0 500 0", "h 1 10.9.0.2", "d 1 www.lab",
                                 "p 1 1500 1", "x 0 2", "p 0 700 2",
                                 "x 1 3", "x 1 4", "p 1 2500 4",
                                 "e 0 9 prohibited", "garbage",
                                 "x 999 1", "p 1 notanumber 5"});
  const auto hops = Of(ev, "hop");
  ASSERT_FALSE(hops.empty());
  json first;
  json second;
  for (const auto& h : hops) (h["hop"] == 1 ? first : second) = h;
  EXPECT_EQ(second["addr"], "10.9.0.2");
  EXPECT_EQ(second["name"], "www.lab");
  EXPECT_EQ(second["sent"], 3);
  EXPECT_EQ(second["recv"], 2);
  EXPECT_DOUBLE_EQ(second["loss"].get<double>(), 33.3);
  EXPECT_DOUBLE_EQ(second["best"].get<double>(), 1.5);
  EXPECT_DOUBLE_EQ(second["worst"].get<double>(), 2.5);
  EXPECT_DOUBLE_EQ(second["avg"].get<double>(), 2.0);
  EXPECT_DOUBLE_EQ(second["last"].get<double>(), 2.5);
  EXPECT_DOUBLE_EQ(second["jitter"].get<double>(), 1.0);
  EXPECT_EQ(first["sent"], 2);
  EXPECT_EQ(first["recv"], 2);
  EXPECT_EQ(first["error"], "prohibited");
  EXPECT_EQ(Of(ev, "summary")[0]["text"], "2 hops, the last 33% lost");
}

TEST(TraceParser, TracepathPerHop) {
  const auto ev = Feed(
      "trace",
      {" 1?: [LOCALHOST]                      pmtu 1500",
       " 1:  172.17.0.1                                            0.041ms ",
       " 1:  172.17.0.1                                            0.013ms ",
       " 2:  no reply",
       " 3:  10.9.0.2                                              0.032ms "
       "reached",
       "     Resume: pmtu 1500 hops 3 back 3 "});
  const auto hops = Of(ev, "hop");
  ASSERT_EQ(hops.size(), 4U);
  EXPECT_EQ(hops[1]["hop"], 1);
  EXPECT_EQ(hops[1]["sent"], 2);
  EXPECT_EQ(hops[1]["recv"], 2);
  EXPECT_EQ(hops[2]["hop"], 2);
  EXPECT_EQ(hops[2]["recv"], 0);
  EXPECT_EQ(hops[3]["addr"], "10.9.0.2");
  EXPECT_EQ(Of(ev, "path").size(), 1U);
}

TEST(DigParser, AnAnswerItsFlagsAndItsTime) {
  const auto got = ParseDigOutput({
      ";; Got answer:",
      ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4549",
      ";; flags: qr aa rd ra ad; QUERY: 1, ANSWER: 1, AUTHORITY: 0, "
      "ADDITIONAL: 2",
      "",
      ";; OPT PSEUDOSECTION:",
      "; EDNS: version: 0, flags: do; udp: 1232",
      ";; QUESTION SECTION:",
      ";lab.test.\t\t\tIN\tMX",
      "",
      ";; ANSWER SECTION:",
      "lab.test.\t\t0\tIN\tMX\t10 mail.lab.test.",
      "",
      ";; ADDITIONAL SECTION:",
      "mail.lab.test.\t\t0\tIN\tA\t10.9.0.25",
      "",
      ";; Query time: 3 msec",
      ";; SERVER: 10.9.0.2#53(10.9.0.2) (UDP)",
      ";; WHEN: Tue Dec 08 19:45:25 UTC 2026",
      ";; MSG SIZE  rcvd: 82"});
  EXPECT_EQ(got["rcode"], "NOERROR");
  EXPECT_EQ(got["flags"], json({"qr", "aa", "rd", "ra", "ad"}));
  EXPECT_TRUE(got["ad"].get<bool>());
  ASSERT_EQ(got["answer"].size(), 1U);
  EXPECT_EQ(got["answer"][0]["name"], "lab.test.");
  EXPECT_EQ(got["answer"][0]["ttl"], 0);
  EXPECT_EQ(got["answer"][0]["type"], "MX");
  EXPECT_EQ(got["answer"][0]["data"], "10 mail.lab.test.");
  ASSERT_EQ(got["additional"].size(), 1U);
  EXPECT_EQ(got["additional"][0]["data"], "10.9.0.25");
  EXPECT_TRUE(got["authority"].empty());
  EXPECT_EQ(got["query_ms"], 3);
  EXPECT_EQ(got["server"], "10.9.0.2#53(10.9.0.2) (UDP)");
  EXPECT_EQ(got["error"], "");
  EXPECT_EQ(got["edns"], " version: 0, flags: do; udp: 1232");
}

TEST(DigParser, TxtAndCaaKeepTheirQuotesAndNxdomainIsAnAnswer) {
  const auto txt = ParseDigOutput(
      {";; ANSWER SECTION:", "lab.test. 0 IN TXT \"v=spf1 -all\"",
       "lab.test. 0 IN CAA 0 issue \"letsencrypt.org\""});
  EXPECT_EQ(txt["answer"][0]["data"], "\"v=spf1 -all\"");
  EXPECT_EQ(txt["answer"][1]["data"], "0 issue \"letsencrypt.org\"");
  const auto nx = ParseDigOutput(
      {";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 51989",
       ";; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, "
       "ADDITIONAL: 1",
       ";; Query time: 0 msec"});
  EXPECT_EQ(nx["rcode"], "NXDOMAIN");
  EXPECT_FALSE(nx["ad"].get<bool>());
  EXPECT_TRUE(nx["answer"].empty());
}

TEST(DigParser, AServerThatDoesNotAnswerIsAnError) {
  const auto got = ParseDigOutput(
      {";; communications error to 10.9.0.99#53: timed out",
       ";; no servers could be reached"});
  EXPECT_EQ(got["error"],
            "communications error to 10.9.0.99#53: timed out; no servers "
            "could be reached");
  EXPECT_EQ(got["rcode"], "");
}

TEST(DigParser, EachServerIsOneEventWithItsLabelAndASummaryAtTheEnd) {
  auto parser = MakeToolParser(PlanFor("dns", 2));
  for (const char* l : {";; ->>HEADER<<- opcode: QUERY, status: NOERROR, "
                        "id: 1",
                        ";; ANSWER SECTION:", "a. 5 IN A 10.9.0.80"}) {
    EXPECT_TRUE(parser->Line(0, false, l).empty());
  }
  const auto first = parser->End(0, 0);
  ASSERT_EQ(first.size(), 1U);
  EXPECT_EQ(first[0]["label"], "server 0");
  EXPECT_EQ(first[0]["answer"][0]["data"], "10.9.0.80");
  parser->Line(1, false, ";; no servers could be reached");
  const auto second = parser->End(1, 9);
  ASSERT_EQ(second.size(), 2U);
  EXPECT_EQ(second[0]["label"], "server 1");
  EXPECT_FALSE(second[0]["error"].get<std::string>().empty());
  EXPECT_EQ(second[1]["text"], "1 of 2 servers answered");
}

// nmap 7.95's XML for a /29 with two hosts up, as printed with -oX -.
auto NmapXml() -> std::vector<std::string> {
  return {
      R"(<?xml version="1.0" encoding="UTF-8"?>)",
      R"(<nmaprun scanner="nmap" args="nmap -sT -n -F 10.9.0.0/29" start="1796759168" version="7.95" xmloutputversion="1.05">)",
      R"(<taskbegin task="Connect Scan" time="1796759168"/>)",
      R"(<taskprogress task="Connect Scan" time="1796759169" percent="42.50" remaining="3" etc="1796759172"/>)",
      R"(<hosthint><status state="up" reason="unknown-response" reason_ttl="0"/>)",
      R"(<address addr="10.9.0.2" addrtype="ipv4"/>)",
      "</hosthint>",
      R"(<host starttime="1796759169" endtime="1796759169"><status state="up" reason="syn-ack" reason_ttl="0"/>)",
      R"(<address addr="10.9.0.2" addrtype="ipv4"/>)",
      R"(<address addr="DA:AD:B2:31:BC:0B" addrtype="mac"/>)",
      "<hostnames>",
      R"(<hostname name="lan&#45;host.lab.test" type="PTR"/>)",
      "</hostnames>",
      R"(<ports><extraports state="closed" count="95">)",
      R"(<extrareasons reason="conn-refused" count="95" proto="tcp" ports="7,9"/>)",
      "</extraports>",
      R"(<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="ssh" product="OpenSSH" version="9.2p1" extrainfo="Debian &amp; co" method="probed" conf="10"/></port>)",
      R"(<port protocol="tcp" portid="80"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="http" method="table" conf="3"/></port>)",
      R"(<port protocol="tcp" portid="5432"><state state="filtered" reason="no-response" reason_ttl="0"/><service name="postgresql" method="table" conf="3"/></port>)",
      "</ports>",
      R"(<times srtt="91" rttvar="65" to="100000"/>)",
      "</host>",
      R"(<runstats><finished time="1796759169" timestr="Tue Dec  8 19:46:09 2026" summary="Nmap done at Tue Dec  8 19:46:09 2026; 8 IP addresses (2 hosts up) scanned in 1.22 seconds" elapsed="1.22" exit="success"/><hosts up="2" down="6" total="8"/>)",
      "</runstats>",
      "</nmaprun>"};
}

TEST(NmapParser, AHostItsPortsAndTheProgress) {
  const auto ev = Feed("scan", NmapXml());
  const auto progress = Of(ev, "progress");
  ASSERT_EQ(progress.size(), 2U);
  EXPECT_EQ(progress[1]["task"], "Connect Scan");
  EXPECT_EQ(progress[1]["percent"], "42.50");
  EXPECT_EQ(progress[1]["remaining"], "3");
  // Host discovery says who is up before the ports are scanned.
  const auto hints = Of(ev, "hint");
  ASSERT_EQ(hints.size(), 1U);
  EXPECT_EQ(hints[0]["addr"], "10.9.0.2");
  const auto hosts = Of(ev, "host");
  ASSERT_EQ(hosts.size(), 1U);
  const auto& h = hosts[0];
  EXPECT_EQ(h["addr"], "10.9.0.2");
  EXPECT_EQ(h["mac"], "DA:AD:B2:31:BC:0B");
  EXPECT_EQ(h["names"], json({"lan-host.lab.test"}));
  EXPECT_EQ(h["state"], "up");
  EXPECT_EQ(h["closed"], 95);
  ASSERT_EQ(h["ports"].size(), 3U);
  EXPECT_EQ(h["ports"][0]["port"], 22);
  EXPECT_EQ(h["ports"][0]["state"], "open");
  EXPECT_EQ(h["ports"][0]["service"], "ssh");
  EXPECT_EQ(h["ports"][0]["product"], "OpenSSH");
  EXPECT_EQ(h["ports"][0]["version"], "9.2p1 Debian & co");
  EXPECT_EQ(h["ports"][2]["state"], "filtered");
  EXPECT_EQ(Of(ev, "done")[0]["elapsed"], "1.22");
  EXPECT_EQ(Of(ev, "hosts")[0]["up"], "2");
  EXPECT_EQ(Of(ev, "summary")[0]["text"], "1 host up, 2 open ports");
}

TEST(NmapParser, AttributesAreDecodedAndNothingElseIsRead) {
  const auto a = XmlAttributes(
      R"(<port protocol="tcp" portid='22' x="&lt;b&gt;&quot;&#45;&#7;"/>)");
  EXPECT_EQ(a["protocol"], "tcp");
  EXPECT_EQ(a["portid"], "22");
  EXPECT_EQ(a["x"], "<b>\"-?");
  EXPECT_TRUE(XmlAttributes("no tag").empty());
  EXPECT_TRUE(XmlAttributes(R"(<a b="unclosed)").empty());
  // A host element on one line.
  const auto ev = Feed(
      "scan", {R"(<host><status state="down" reason="no-response"/><address addr="10.9.0.9" addrtype="ipv4"/></host>)"});
  ASSERT_EQ(Of(ev, "host").size(), 1U);
  EXPECT_EQ(Of(ev, "host")[0]["state"], "down");
}

TEST(CurlParser, TimingVerificationAndTheChain) {
  const std::string line =
      R"({"certs":"Subject:CN = www.lab.test\nIssuer:CN = www.lab.test\nVersion:2\nX509v3 Subject Alternative Name:DNS:www.lab.test, IP Address:10.9.0.2\nStart date:Dec  8 19:45:44 2026 GMT\nExpire date:Jan  7 19:45:44 2027 GMT\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n","errormsg":null,"exitcode":0,"http_code":200,"http_version":"1.1","remote_ip":"10.9.0.2","remote_port":443,"scheme":"https","size_download":3,"ssl_verify_result":18,"time_appconnect":0.005760,"time_connect":0.000210,"time_namelookup":0.000032,"time_pretransfer":0.005793,"time_starttransfer":0.006008,"time_total":0.006043,"redirect_url":null})";
  const auto got = ParseCurlJson(line, 1796759168);
  ASSERT_TRUE(got.is_object());
  EXPECT_EQ(got["code"], 200);
  EXPECT_EQ(got["remote"], "10.9.0.2");
  EXPECT_EQ(got["port"], 443);
  EXPECT_DOUBLE_EQ(got["timing"]["dns"].get<double>(), 0.03);
  EXPECT_DOUBLE_EQ(got["timing"]["connect"].get<double>(), 0.18);
  EXPECT_DOUBLE_EQ(got["timing"]["tls"].get<double>(), 5.55);
  EXPECT_NEAR(got["timing"]["wait"].get<double>(), 0.215, 0.006);
  EXPECT_DOUBLE_EQ(got["timing"]["total"].get<double>(), 6.04);
  EXPECT_EQ(got["verify"]["code"], 18);
  EXPECT_FALSE(got["verify"]["ok"].get<bool>());
  EXPECT_EQ(got["verify"]["text"], "self-signed");
  ASSERT_EQ(got["certs"].size(), 1U);
  EXPECT_EQ(got["certs"][0]["subject"], "CN = www.lab.test");
  EXPECT_EQ(got["certs"][0]["names"], "DNS:www.lab.test, IP Address:10.9.0.2");
  EXPECT_EQ(got["certs"][0]["expire"], "Jan  7 19:45:44 2027 GMT");
  // 2026-12-08 19:46:08 to 2027-01-07 19:45:44: 29 whole days.
  EXPECT_EQ(got["certs"][0]["days_left"], 29);
}

TEST(CurlParser, AFailureIsSaidAndPlainHttpHasNoVerification) {
  const auto bad = ParseCurlJson(
      R"({"certs":"","errormsg":"Connection timed out after 3002 milliseconds","exitcode":28,"http_code":0,"scheme":"https","time_total":3.002103})",
      0);
  EXPECT_EQ(bad["exit"], 28);
  EXPECT_EQ(bad["error"], "Connection timed out after 3002 milliseconds");
  EXPECT_TRUE(bad["verify"].is_null());
  const auto plain = ParseCurlJson(
      R"({"exitcode":0,"http_code":301,"scheme":"http","redirect_url":"https://x/","time_total":0.01})",
      0);
  EXPECT_EQ(plain["code"], 301);
  EXPECT_EQ(plain["redirect"], "https://x/");
  EXPECT_TRUE(plain["verify"].is_null());
  EXPECT_TRUE(ParseCurlJson("not json", 0).is_null());
  EXPECT_TRUE(ParseCurlJson("[1,2]", 0).is_null());
  EXPECT_EQ(VerifyText(10), "expired");
  EXPECT_EQ(VerifyText(999), "not verified (OpenSSL error 999)");
}

TEST(CurlParser, TheHttpToolSaysItsResultInOneLine) {
  const auto ev = Feed(
      "http",
      {R"({"exitcode":0,"http_code":200,"scheme":"https","ssl_verify_result":0,"time_total":0.012})"});
  ASSERT_EQ(Of(ev, "http").size(), 1U);
  EXPECT_EQ(Of(ev, "summary")[0]["text"], "200 in 12 ms");
}

}  // namespace
}  // namespace einheit::adapters::fw
