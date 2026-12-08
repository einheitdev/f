/// @file test_ui_services.cc
/// @brief Network: DNS, NTP, Routes, Logging; Settings: Backup. What
/// each page is given, the edits behind its sheets, what the kernel's
/// tables are read as, and what an uploaded backup has to be.

#include <format>
#include <string>
#include <tuple>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/feature_gate.h"
#include "adapters/fw/services_page.h"
#include "adapters/fw/system_change.h"
#include "adapters/fw/views.h"
#include "f/sysconfig/backup.h"
#include "f/sysconfig/edit.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/observe.h"
#include "f/sysconfig/parse.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace sc = ::f::sysconfig;

constexpr const char* kLive =
    "addressing: f\n"
    "zones:\n  wan:\n    ipv6: off\n  lan:\n    ipv6: off\n"
    "  guests:\n    ipv6: off\n"
    "interfaces:\n"
    "  wan0:\n    mac: \"02:00:00:00:00:10\"\n    address: 192.0.2.2/24\n"
    "    gateway: 192.0.2.1\n    zone: wan\n"
    "  lan0:\n    mac: \"02:00:00:00:00:11\"\n    address: 10.9.0.1/24\n"
    "    zone: lan\n"
    "  g0:\n    mac: \"02:00:00:00:00:12\"\n    address: dhcp\n"
    "    zone: guests\n"
    "services: {}\n";

// kLive once its last service is gone: the editor takes the empty
// `services:` key with it.
auto NoServices() -> std::string {
  std::string doc = kLive;
  const std::string key = "services: {}\n";
  doc.erase(doc.find(key), key.size());
  return doc;
}

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

auto NoMac(const std::string&) -> std::string { return {}; }

// The document after the edits `ops` name, each of which must be taken.
auto After(std::string doc, const std::vector<json>& ops) -> std::string {
  for (const auto& op : ops) {
    const auto edit = EditSystem(doc, op, NoMac);
    EXPECT_TRUE(edit.has_value()) << op.dump() << ": "
                                  << (edit ? "" : edit.error());
    if (edit) doc = edit->document;
  }
  return doc;
}

// -- the edits ---------------------------------------------------------

TEST(ServiceEdits, ADnsForwarderIsTheLineSetDnsWrites) {
  const auto edit = EditSystem(
      kLive, {{"op", "dns"}, {"zone", "lan"},
              {"upstreams", "9.9.9.9, 1.1.1.1"}},
      NoMac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_EQ(edit->document,
            *sc::SetDnsForwarder(kLive, "lan", {"9.9.9.9", "1.1.1.1"}));
  EXPECT_EQ(edit->cli, std::vector<std::string>{
                           "einheit-f set dns lan 9.9.9.9 1.1.1.1"});
  EXPECT_EQ(edit->summary, "DNS forwarded for lan, to 9.9.9.9, 1.1.1.1");
  // The same again changes nothing, and says so.
  const auto same = EditSystem(edit->document,
                               {{"op", "dns"}, {"zone", "lan"},
                                {"upstreams", "9.9.9.9 1.1.1.1"}},
                               NoMac);
  ASSERT_FALSE(same.has_value());
  EXPECT_TRUE(Has(same.error(), "nothing to change"));
  // Back to the system resolver: taken out and declared again.
  const auto bare = EditSystem(
      edit->document, {{"op", "dns"}, {"zone", "lan"}, {"upstreams", ""}},
      NoMac);
  ASSERT_TRUE(bare.has_value()) << bare.error();
  EXPECT_EQ(bare->cli,
            (std::vector<std::string>{"einheit-f no dns lan",
                                      "einheit-f set dns lan"}));
  const auto cfg = sc::ParseSystemConfigString(bare->document);
  ASSERT_TRUE(cfg.has_value());
  ASSERT_EQ(cfg->dns.size(), 1u);
  EXPECT_TRUE(cfg->dns[0].upstreams.empty());
  const auto off = EditSystem(
      edit->document, {{"op", "dns_off"}, {"zone", "lan"}}, NoMac);
  ASSERT_TRUE(off.has_value()) << off.error();
  EXPECT_EQ(off->document, NoServices());
  EXPECT_EQ(off->cli, std::vector<std::string>{"einheit-f no dns lan"});
}

TEST(ServiceEdits, AHostRecordIsAddedRenamedAndRemoved) {
  const auto one = EditSystem(
      kLive, {{"op", "dns_host"}, {"name", "nas.lab.example"},
              {"address", "10.9.0.7"}},
      NoMac);
  ASSERT_TRUE(one.has_value()) << one.error();
  EXPECT_EQ(one->document,
            *sc::SetDnsHost(kLive, "nas.lab.example", "10.9.0.7"));
  EXPECT_EQ(one->cli,
            std::vector<std::string>{
                "einheit-f set dns host nas.lab.example 10.9.0.7"});
  // The sheet renames: the old name goes in the same edit.
  const auto renamed = EditSystem(
      one->document,
      {{"op", "dns_host"}, {"name", "store.lab.example"},
       {"address", "10.9.0.7"}, {"was", "nas.lab.example"}},
      NoMac);
  ASSERT_TRUE(renamed.has_value()) << renamed.error();
  const auto cfg = sc::ParseSystemConfigString(renamed->document);
  ASSERT_EQ(cfg->dns_hosts.size(), 1u);
  EXPECT_EQ(cfg->dns_hosts[0].name, "store.lab.example");
  EXPECT_EQ(renamed->cli.size(), 2u);
  const auto gone = EditSystem(
      one->document, {{"op", "dns_host_off"}, {"name", "nas.lab.example"}},
      NoMac);
  ASSERT_TRUE(gone.has_value()) << gone.error();
  EXPECT_EQ(gone->document, NoServices());
}

TEST(ServiceEdits, TheTimeServiceServesOnlyWhereThatIsSaid) {
  const auto learn = EditSystem(
      kLive, {{"op", "ntp"}, {"zone", "lan"},
              {"upstreams", "pool.ntp.org 192.0.2.123"}},
      NoMac);
  ASSERT_TRUE(learn.has_value()) << learn.error();
  EXPECT_EQ(learn->document,
            *sc::SetNtp(kLive, "lan", {"pool.ntp.org", "192.0.2.123"},
                        false));
  EXPECT_EQ(learn->cli,
            std::vector<std::string>{
                "einheit-f set ntp lan pool.ntp.org 192.0.2.123"});
  EXPECT_TRUE(Has(learn->summary, "not served"));
  const auto serve = EditSystem(
      learn->document,
      {{"op", "ntp"}, {"zone", "lan"}, {"upstreams", "pool.ntp.org"},
       {"serve", "true"}},
      NoMac);
  ASSERT_TRUE(serve.has_value()) << serve.error();
  EXPECT_EQ(serve->cli, std::vector<std::string>{
                            "einheit-f set ntp lan serve pool.ntp.org"});
  const auto cfg = sc::ParseSystemConfigString(serve->document);
  ASSERT_EQ(cfg->ntp.size(), 1u);
  EXPECT_TRUE(cfg->ntp[0].serve);
  const auto off = EditSystem(serve->document,
                              {{"op", "ntp_off"}, {"zone", "lan"}}, NoMac);
  ASSERT_TRUE(off.has_value()) << off.error();
  EXPECT_EQ(off->document, NoServices());
}

TEST(ServiceEdits, ARouteIsTheLineSetRouteWrites) {
  const auto edit = EditSystem(
      kLive, {{"op", "route"}, {"to", "10.20.0.0/16"},
              {"via", "10.9.0.254"}, {"interface", ""}, {"metric", ""}},
      NoMac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_EQ(edit->document,
            *sc::SetRoute(kLive, "10.20.0.0/16", "10.9.0.254", "", 0));
  EXPECT_EQ(edit->cli,
            std::vector<std::string>{
                "einheit-f set route 10.20.0.0/16 via 10.9.0.254"});
  const auto named = EditSystem(
      edit->document,
      {{"op", "route"}, {"to", "10.20.0.0/16"}, {"via", "10.9.0.253"},
       {"interface", "lan0"}, {"metric", "50"}},
      NoMac);
  ASSERT_TRUE(named.has_value()) << named.error();
  EXPECT_EQ(named->cli,
            std::vector<std::string>{
                "einheit-f set route 10.20.0.0/16 via 10.9.0.253 "
                "interface lan0 metric 50"});
  const auto off = EditSystem(
      named->document, {{"op", "route_off"}, {"to", "10.20.0.0/16"}},
      NoMac);
  ASSERT_TRUE(off.has_value()) << off.error();
  EXPECT_EQ(off->document, kLive);
}

TEST(ServiceEdits, ALogCollectorIsTheLineSetLogRemoteWrites) {
  const auto edit = EditSystem(
      kLive, {{"op", "log_remote"}, {"host", "192.0.2.5"}, {"port", ""},
              {"protocol", ""}},
      NoMac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_EQ(edit->document,
            *sc::SetLogRemote(kLive, "192.0.2.5", 514, "udp"));
  EXPECT_EQ(edit->cli,
            std::vector<std::string>{"einheit-f set log remote 192.0.2.5 "
                                     "port 514 protocol udp"});
  const auto tcp = EditSystem(
      edit->document,
      {{"op", "log_remote"}, {"host", "192.0.2.5"}, {"port", "6514"},
       {"protocol", "tcp"}},
      NoMac);
  ASSERT_TRUE(tcp.has_value()) << tcp.error();
  const auto cfg = sc::ParseSystemConfigString(tcp->document);
  ASSERT_EQ(cfg->log_targets.size(), 1u);
  EXPECT_EQ(cfg->log_targets[0].port, 6514);
  EXPECT_EQ(cfg->log_targets[0].protocol, "tcp");
  const auto off = EditSystem(
      tcp->document, {{"op", "log_remote_off"}, {"host", "192.0.2.5"}},
      NoMac);
  ASSERT_TRUE(off.has_value()) << off.error();
  EXPECT_EQ(off->document, kLive);
}

TEST(ServiceEdits, WhatIsNotOneIsRefusedInPlainWordsAndNothingIsEdited) {
  for (const auto& [op, why] : std::vector<std::pair<json, const char*>>{
           {{{"op", "dns"}, {"zone", ""}}, "which zone"},
           {{{"op", "dns"}, {"zone", "lan"}, {"upstreams", "dns.example"}},
            "is not an address"},
           {{{"op", "dns"}, {"zone", "lan"},
             {"upstreams", "9.9.9.9;server=198.51.100.1"}},
            "is not an address"},
           {{{"op", "dns"}, {"zone", "nope"}, {"upstreams", "9.9.9.9"}},
            "not declared"},
           {{{"op", "dns_off"}, {"zone", "lan"}}, ""},
           {{{"op", "dns_host"}, {"name", "nas lab"},
             {"address", "10.9.0.7"}},
            "is not a name"},
           {{{"op", "dns_host"}, {"name", "nas"}, {"address", "nowhere"}},
            "is not an IPv4 or IPv6 address"},
           {{{"op", "dns_host_off"}, {"name", "nas"}},
            "no host record names"},
           {{{"op", "ntp"}, {"zone", "lan"},
             {"upstreams", "pool.ntp.org;reboot"}},
            "is not a time server"},
           {{{"op", "ntp"}, {"zone", "lan"}, {"upstreams", "a b$c"}},
            "is not a time server"},
           {{{"op", "route"}, {"to", "10.20.0.0"}, {"via", "10.9.0.254"}},
            "is not a destination"},
           {{{"op", "route"}, {"to", "10.20.0.0/16"}, {"via", "router"}},
            "is not a next hop"},
           {{{"op", "route"}, {"to", "10.20.0.0/16"},
             {"via", "10.9.0.254"}, {"interface", "lan0; ip link"}},
            "is not the name of a port"},
           {{{"op", "route"}, {"to", "10.20.0.0/16"},
             {"via", "10.9.0.254"}, {"metric", "low"}},
            "is not a number"},
           {{{"op", "route_off"}, {"to", "10.20.0.0/16"}}, ""},
           {{{"op", "log_remote"}, {"host", "log host"}},
            "is not a collector"},
           {{{"op", "log_remote"}, {"host", "192.0.2.5\"\naction("}},
            "is not a collector"},
           {{{"op", "log_remote"}, {"host", "192.0.2.5"},
             {"port", "70000"}},
            "is not from 1 to 65535"},
           {{{"op", "log_remote"}, {"host", "192.0.2.5"},
             {"protocol", "sctp"}},
            "is not a transport"},
           {{{"op", "log_remote_off"}, {"host", "192.0.2.5"}}, ""},
           {{{"op", "restore"}, {"document", "zones: [not, a, map"}},
            "does not parse"},
           {{{"op", "nothing"}}, "what should be changed"}}) {
    const auto got = EditSystem(kLive, op, NoMac);
    ASSERT_FALSE(got.has_value()) << op.dump();
    EXPECT_TRUE(Has(got.error(), why)) << op.dump() << ": " << got.error();
  }
}

TEST(ServiceEdits, ARestoreMakesTheCandidateTheBackupsDocument) {
  const auto other = After(kLive, {{{"op", "dns"}, {"zone", "lan"},
                                    {"upstreams", "9.9.9.9"}}});
  const auto edit = EditSystem(
      kLive, {{"op", "restore"}, {"document", other},
              {"from", "of fw-old, taken 2026-12-01T10:00:00.000Z"}},
      NoMac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_EQ(edit->document, other);
  EXPECT_TRUE(Has(edit->summary, "of fw-old, taken 2026-12-01"));
  // The document it already is: nothing to change.
  EXPECT_FALSE(EditSystem(other, {{"op", "restore"}, {"document", other}},
                          NoMac)
                   .has_value());
}

// -- the pages ---------------------------------------------------------

TEST(DnsPage, SaysWhereAForwarderAnswersWhatItAsksAndWhatIsNew) {
  const auto cand = After(
      kLive,
      {{{"op", "dns"}, {"zone", "lan"}, {"upstreams", "9.9.9.9"}},
       {{"op", "dns"}, {"zone", "guests"}, {"upstreams", ""}},
       {{"op", "dns_host"}, {"name", "nas.lab.example"},
        {"address", "10.9.0.7"}}});
  const auto v = DnsPageView(cand, kLive);
  EXPECT_TRUE(v["parses"].get<bool>());
  ASSERT_EQ(v["forwarders"].size(), 2u);
  const auto& lan = v["forwarders"][0];
  EXPECT_EQ(lan["zone"], "lan");
  EXPECT_EQ(lan["upstreams_text"], "9.9.9.9");
  EXPECT_FALSE(lan["inherits"].get<bool>());
  EXPECT_EQ(lan["answers_on"], "10.9.0.1");
  EXPECT_TRUE(lan["served"].get<bool>());
  EXPECT_EQ(lan["state"], "new");
  EXPECT_EQ(json::parse(lan["form"].get<std::string>()),
            (json{{"zone", "lan"}, {"upstreams", "9.9.9.9"},
                  {"exists", true}}));
  // A zone whose port is a DHCP client has no address to answer on.
  const auto& guests = v["forwarders"][1];
  EXPECT_TRUE(guests["inherits"].get<bool>());
  EXPECT_FALSE(guests["served"].get<bool>());
  EXPECT_EQ(v["free_zones"], (json::array({"wan"})));
  ASSERT_EQ(v["hosts"].size(), 1u);
  EXPECT_EQ(v["hosts"][0]["name"], "nas.lab.example");
  EXPECT_EQ(v["hosts"][0]["state"], "new");
  EXPECT_FALSE(v["hosts_idle"].get<bool>());
  // Against itself nothing is new, and what the candidate drops is said.
  const auto same = DnsPageView(cand, cand);
  EXPECT_EQ(same["forwarders"][0]["state"], "");
  EXPECT_EQ(same["hosts"][0]["state"], "");
  const auto dropped = DnsPageView(kLive, cand);
  EXPECT_EQ(dropped["removed"], (json::array({"lan", "guests"})));
  EXPECT_EQ(dropped["hosts_removed"],
            (json::array({"nas.lab.example 10.9.0.7"})));
  // Names kept with nothing answering.
  const auto idle = DnsPageView(
      After(kLive, {{{"op", "dns_host"}, {"name", "nas"},
                     {"address", "10.9.0.7"}}}),
      kLive);
  EXPECT_TRUE(idle["hosts_idle"].get<bool>());
  // A candidate that does not parse says so and lists nothing.
  const auto broken = DnsPageView("zones: [", kLive);
  EXPECT_FALSE(broken["parses"].get<bool>());
  EXPECT_NE(broken["error"], "");
  EXPECT_TRUE(broken["forwarders"].empty());
}

TEST(NtpPage, ListsTheServiceAndSaysWhatTheClockIs) {
  const auto cand = After(
      kLive, {{{"op", "ntp"}, {"zone", "lan"},
               {"upstreams", "pool.ntp.org"}, {"serve", "true"}}});
  sc::TimeStatus clock;
  clock.trust = sc::TimeTrust::kSynchronised;
  clock.max_error_us = 12000;
  clock.rtc = sc::RtcPresence::kPresent;
  clock.rtc_name = "rtc0 (rk808-rtc)";
  clock.wall_seconds = 1796731391;
  clock.reference = "192.0.2.123, stratum 2";
  clock.detail = "the kernel reports the clock is disciplined";
  const auto v = NtpPageView(cand, kLive, clock);
  ASSERT_EQ(v["services"].size(), 1u);
  EXPECT_EQ(v["services"][0]["upstreams_text"], "pool.ntp.org");
  EXPECT_TRUE(v["services"][0]["serve"].get<bool>());
  EXPECT_EQ(v["services"][0]["answers_on"], "10.9.0.1");
  EXPECT_EQ(v["services"][0]["state"], "new");
  EXPECT_EQ(v["free_zones"], (json::array({"wan", "guests"})));
  EXPECT_EQ(v["clock"]["state"], "good");
  EXPECT_EQ(v["clock"]["words"], "synchronised");
  EXPECT_EQ(v["clock"]["error"], "within 12 ms");
  EXPECT_EQ(v["clock"]["rtc"], "rtc0 (rk808-rtc)");
  EXPECT_EQ(v["clock"]["reference"], "192.0.2.123, stratum 2");
  EXPECT_EQ(v["clock"]["banner"], "");
  // The three clocks that cannot be believed are three different
  // words, and none of them is drawn as synchronised.
  sc::TimeStatus none;
  none.trust = sc::TimeTrust::kNoTimeSource;
  none.rtc = sc::RtcPresence::kAbsent;
  const auto bad = NtpPageView(kLive, kLive, none);
  EXPECT_EQ(bad["clock"]["state"], "bad");
  EXPECT_EQ(bad["clock"]["words"], "no time source");
  EXPECT_TRUE(Has(bad["clock"]["rtc"], "does not survive a power cut"));
  EXPECT_NE(bad["clock"]["banner"], "");
  sc::TimeStatus soon;
  soon.trust = sc::TimeTrust::kNotYetSynchronised;
  EXPECT_EQ(NtpPageView(kLive, kLive, soon)["clock"]["state"], "warn");
  EXPECT_EQ(NtpPageView(kLive, kLive, sc::TimeStatus{})["clock"]["words"],
            "unknown");
  sc::TimeStatus epoch = clock;
  epoch.implausible = true;
  EXPECT_EQ(NtpPageView(kLive, kLive, epoch)["clock"]["state"], "bad");
}

TEST(KernelRoutes, AreReadFromProcAsThePageShowsThem) {
  const auto v4 = ParseKernelRoutes4(
      "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask"
      "\t\tMTU\tWindow\tIRTT\n"
      "eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
      "lan0\t0000090A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
      "lan0\t0000140A\tFE00090A\t0003\t0\t0\t50\t0000FFFF\t0\t0\t0\n"
      "junk line\n"
      "eth9\tZZZZZZZZ\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n");
  ASSERT_EQ(v4.size(), 3u);
  EXPECT_EQ(v4[0], (json{{"to", "0.0.0.0/0"}, {"via", "172.17.0.1"},
                         {"dev", "eth0"}, {"metric", 0}, {"family", 4},
                         {"up", true}}));
  EXPECT_EQ(v4[1]["to"], "10.9.0.0/24");
  EXPECT_EQ(v4[1]["via"], "");
  EXPECT_EQ(v4[2]["to"], "10.20.0.0/16");
  EXPECT_EQ(v4[2]["via"], "10.9.0.254");
  EXPECT_EQ(v4[2]["metric"], 50);
  EXPECT_TRUE(ParseKernelRoutes4("").empty());
  const auto v6 = ParseKernelRoutes6(
      "fd001000000000000000000000000000 40 "
      "00000000000000000000000000000000 00 "
      "00000000000000000000000000000000 00000100 00000001 00000000 "
      "00000001     lan0\n"
      "00000000000000000000000000000000 00 "
      "00000000000000000000000000000000 00 "
      "fe800000000000000000000000000001 00000400 00000001 00000000 "
      "00000003     wan0\n"
      // The loopback, a local address and multicast are on every box.
      "00000000000000000000000000000001 80 "
      "00000000000000000000000000000000 00 "
      "00000000000000000000000000000000 00000000 00000001 00000000 "
      "80200001       lo\n"
      "fd001000000000000000000000000001 80 "
      "00000000000000000000000000000000 00 "
      "00000000000000000000000000000000 00000000 00000001 00000000 "
      "80200001     lan0\n"
      "ff000000000000000000000000000000 08 "
      "00000000000000000000000000000000 00 "
      "00000000000000000000000000000000 00000100 00000001 00000000 "
      "00000001     lan0\n"
      "not a route\n");
  ASSERT_EQ(v6.size(), 2u);
  EXPECT_EQ(v6[0], (json{{"to", "fd00:1000::/64"}, {"via", ""},
                         {"dev", "lan0"}, {"metric", 256}, {"family", 6},
                         {"up", true}}));
  EXPECT_EQ(v6[1]["to"], "::/0");
  EXPECT_EQ(v6[1]["via"], "fe80::1");
  EXPECT_EQ(v6[1]["metric"], 1024);
}

TEST(RoutesPage, ListsRoutesGatewaysAndTheKernelsTableApart) {
  const auto cand = After(
      kLive, {{{"op", "route"}, {"to", "10.20.0.0/16"},
               {"via", "10.9.0.254"}},
              {{"op", "route"}, {"to", "10.30.0.0/16"},
               {"via", "198.51.100.1"}, {"interface", "g0"},
               {"metric", "50"}}});
  const json kernel = json::array(
      {{{"to", "10.9.0.0/24"}, {"via", ""}, {"dev", "lan0"},
        {"metric", 0}, {"family", 4}, {"up", true}}});
  const auto v = RoutesPageView(cand, kLive, kernel, true);
  ASSERT_EQ(v["routes"].size(), 2u);
  // The port is worked out as the box works it out, and said to be.
  EXPECT_EQ(v["routes"][0]["interface"], "lan0");
  EXPECT_TRUE(v["routes"][0]["derived"].get<bool>());
  EXPECT_EQ(v["routes"][0]["metric"], "");
  EXPECT_EQ(v["routes"][0]["state"], "new");
  EXPECT_EQ(v["routes"][1]["interface"], "g0");
  EXPECT_FALSE(v["routes"][1]["derived"].get<bool>());
  EXPECT_EQ(v["routes"][1]["metric"], "50");
  // What the sheet opens with is what the document says, not what was
  // worked out: a route saved untouched stays the same line.
  EXPECT_EQ(json::parse(v["routes"][0]["form"].get<std::string>()),
            (json{{"to", "10.20.0.0/16"}, {"via", "10.9.0.254"},
                  {"interface", ""}, {"metric", ""}, {"exists", true}}));
  EXPECT_EQ(v["gateways"],
            (json::array({{{"interface", "wan0"}, {"via", "192.0.2.1"}}})));
  EXPECT_EQ(v["ports"], (json::array({"wan0", "lan0", "g0"})));
  EXPECT_EQ(v["kernel"], kernel);
  EXPECT_TRUE(v["kernel_read"].get<bool>());
  EXPECT_EQ(RoutesPageView(kLive, cand, json::array(), false)["removed"],
            (json::array({"10.20.0.0/16", "10.30.0.0/16"})));
  EXPECT_FALSE(RoutesPageView(kLive, kLive, json(), false)["kernel_read"]
                   .get<bool>());
}

TEST(LoggingPage, SaysWhichCollectorsAreAppliedAndWhichOnlyStaged) {
  const auto live = After(kLive, {{{"op", "log_remote"},
                                   {"host", "192.0.2.5"}}});
  const auto cand = After(
      live, {{{"op", "log_remote"}, {"host", "192.0.2.5"},
              {"port", "6514"}, {"protocol", "tcp"}},
             {{"op", "log_remote"}, {"host", "logs.example.net"}}});
  const auto v = LoggingPageView(cand, live);
  ASSERT_EQ(v["targets"].size(), 2u);
  EXPECT_EQ(v["targets"][0]["state"], "changed");
  EXPECT_FALSE(v["targets"][0]["live"].get<bool>());
  EXPECT_EQ(v["targets"][1]["state"], "new");
  EXPECT_EQ(v["live_count"], 1);
  const auto same = LoggingPageView(live, live);
  EXPECT_TRUE(same["targets"][0]["live"].get<bool>());
  EXPECT_EQ(same["targets"][0]["state"], "");
  EXPECT_EQ(LoggingPageView(kLive, live)["removed"],
            (json::array({"192.0.2.5"})));
}

TEST(LogTest, TheLineHoldsOnlyWhatALogLineMayHold) {
  EXPECT_EQ(LogTestLine("7f3a9c21", "ada"),
            "einheit-f log forwarding test 7f3a9c21, asked by ada");
  const auto odd = LogTestLine("7f3a\n<13>forged", "ada\r\nroot: x");
  EXPECT_EQ(odd.find('\n'), std::string::npos);
  EXPECT_EQ(odd.find('\r'), std::string::npos);
  EXPECT_EQ(odd.find('<'), std::string::npos);
  EXPECT_EQ(odd.find(':'), std::string::npos);
}

// -- backup ------------------------------------------------------------

auto ABackup(const std::string& system_yaml) -> std::string {
  sc::Backup b;
  b.format = 1;
  b.system_yaml = system_yaml;
  b.rules_fw = "zone wan = [wan0]\n\n@xdp(wan)\ndefault drop\n";
  b.fd_yaml = "log_level: info\n";
  b.source_hostname = "fw-old";
  b.source_version = "0.18.0";
  b.taken_at = "2026-12-01T10:00:00.000Z";
  return sc::RenderBackup(b);
}

TEST(BackupName, IsTheHostTheTimeAndNothingABoxWasNamed) {
  EXPECT_EQ(BackupFileName("fw-edge-01", 1796731391),
            "fw-edge-01-20261208T120311Z.f-backup");
  EXPECT_EQ(BackupFileName("", 0), "f-19700101T000000Z.f-backup");
  // Whatever a name holds, a header gets letters, digits, - and .
  const auto odd =
      BackupFileName("fw\"\r\nSet-Cookie: x=1; ../../etc", 1796731391);
  EXPECT_EQ(odd, "fwSet-Cookiex1....etc-20261208T120311Z.f-backup");
  EXPECT_EQ(BackupFileName("../x", 0), "x-19700101T000000Z.f-backup");
}

TEST(BackupUpload, IsReadDefensivelyBeforeItIsParsed) {
  const sc::PortTable ports;
  const auto refused = [&ports](const std::string& text) {
    const auto got = ReadBackupUpload(text, ports);
    return got ? std::string() : got.error();
  };
  EXPECT_TRUE(Has(refused(""), "the file is empty"));
  EXPECT_TRUE(Has(refused(std::string(kBackupMostBytes + 1, 'a')),
                  "a backup is at most 1048576"));
  EXPECT_TRUE(Has(refused(std::string("format: 1\n\0system", 17)),
                  "the file is not text"));
  EXPECT_TRUE(Has(refused("format: 1\n\xff\xfe"), "the file is not text"));
  // A cut-off multi-byte character at the very end.
  EXPECT_TRUE(Has(refused("format: 1\n\xe2\x82"), "the file is not text"));
  // Text that is not a backup is the parser's to refuse, in its words.
  EXPECT_NE(refused("hello: world\n"), "");
  EXPECT_NE(refused("just some words"), "");
  EXPECT_NE(refused("- a\n- list\n"), "");
  // A backup somebody edited: the digest no longer matches.
  auto edited = ABackup(kLive);
  const auto at = edited.find("10.9.0.1/24");
  ASSERT_NE(at, std::string::npos);
  edited.replace(at, 11, "10.9.0.9/24");
  EXPECT_NE(refused(edited), "");
  // And one that was cut off.
  const auto whole = ABackup(kLive);
  EXPECT_NE(refused(whole.substr(0, whole.size() / 2)), "");
}

TEST(BackupUpload, AWholeBackupIsJoinedToThisBoxAndSaysWhatItWouldMean) {
  // A box whose ports could not be read: nothing says the backup's
  // ports are here, so it is not staged, and that is the reason given.
  const auto plan = ReadBackupUpload(ABackup(kLive), sc::PortTable{});
  ASSERT_TRUE(plan.has_value()) << plan.error();
  EXPECT_EQ(plan->backup.system_yaml, kLive);
  const auto v = RestorePlanView(*plan);
  EXPECT_EQ(v["from"], "fw-old");
  EXPECT_EQ(v["version"], "0.18.0");
  EXPECT_EQ(v["taken_at"], "2026-12-01T10:00:00.000Z");
  EXPECT_TRUE(v["has_policy"].get<bool>());
  EXPECT_TRUE(v["has_daemon_config"].get<bool>());
  EXPECT_EQ(v["interfaces"].size(), 3u);
  EXPECT_EQ(v["clean"].get<bool>(), plan->Clean());
  if (!plan->Clean()) {
    EXPECT_NE(v["why_not"], "");
  } else {
    EXPECT_EQ(v["why_not"], "");
  }
}

TEST(BackupUpload, PortsThatAreNotOnThisBoxAreNamedAsTheReason) {
  sc::LoadPlan plan;
  plan.backup.source_hostname = "fw-old";
  plan.hardware_checked = true;
  plan.missing_pins = {"wan0", "lan0"};
  const auto v = RestorePlanView(plan);
  EXPECT_FALSE(v["clean"].get<bool>());
  EXPECT_TRUE(Has(v["why_not"], "2 of its ports are pinned to hardware "
                                "that is not on this box (wan0, lan0)"));
  sc::LoadPlan errors;
  errors.hardware_checked = true;
  errors.diagnostics.push_back(
      {"SC011", sc::Severity::kError, "gateway off the subnet", {}, ""});
  const auto e = RestorePlanView(errors);
  EXPECT_EQ(e["errors"], 1);
  EXPECT_TRUE(Has(e["why_not"], "has 1 error on this build"));
  EXPECT_EQ(e["diagnostics"][0]["severity"], "error");
}

// -- the feature switches ----------------------------------------------

TEST(GateServices, EachPageAndItsEditsGoWithItsFeature) {
  const sc::FeatureSet all;
  struct Service {
    const char* feature;
    const char* nav;
    std::vector<const char*> pages;
    std::vector<const char*> ops;
    const char* post;
  };
  const std::vector<Service> services = {
      {"dns", "network.dns", {"/network/dns"},
       {"dns", "dns_off", "dns_host", "dns_host_off"}, ""},
      {"ntp", "network.ntp", {"/network/ntp", "/network/ntp/clock"},
       {"ntp", "ntp_off"}, ""},
      {"interfaces", "network.routes",
       {"/network/routes", "/network/routes/kernel"},
       {"route", "route_off"}, ""},
      {"log-forwarding", "network.logging", {"/network/logging"},
       {"log_remote", "log_remote_off"}, "/network/logging/test"},
  };
  for (const auto& s : services) {
    EXPECT_TRUE(ConsoleAllows(s.nav, all)) << s.nav;
    const auto box = sc::ParseFeatures(
        std::format("features:\n  {}: off\n", s.feature),
        "/etc/f/features.yaml");
    EXPECT_FALSE(ConsoleAllows(s.nav, box)) << s.nav;
    for (const char* page : s.pages) {
      EXPECT_FALSE(GateRoute(page, true, "", all).has_value()) << page;
      const auto no = GateRoute(page, true, "", box);
      ASSERT_TRUE(no.has_value()) << page;
      EXPECT_EQ(no->status, 404) << page;
    }
    for (const char* op : s.ops) {
      EXPECT_FALSE(GateRoute("/network/edit", false, op, all).has_value());
      const auto no = GateRoute("/network/edit", false, op, box);
      ASSERT_TRUE(no.has_value()) << op;
      EXPECT_EQ(no->status, 403) << op;
      EXPECT_TRUE(Has(no->why, "features.yaml")) << no->why;
    }
    if (*s.post != '\0') {
      const auto no = GateRoute(s.post, false, "", box);
      ASSERT_TRUE(no.has_value()) << s.post;
      EXPECT_EQ(no->status, 403);
    }
    // Nothing else goes with it.
    EXPECT_FALSE(GateRoute("/network/dhcp", true, "", box).has_value())
        << s.feature;
  }
}

}  // namespace
}  // namespace einheit::adapters::fw
