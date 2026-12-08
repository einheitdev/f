/// @file test_sysconfig_dhcp.cc
/// @brief What a DHCP server hands out beside an address: the model's
///     keys for it, what the validator refuses, the dnsmasq lines they
///     become and the edits that write them.
///
/// Each key is checked at the three places it has to agree: the
/// parse, the generated file, and the edit that a `set dhcp ...` verb
/// or the console's form makes. The defaults are checked hardest,
/// because a default is what nobody wrote down: the box as DNS server
/// only when it forwards DNS on that zone, as NTP server only when it
/// serves NTP there.

#include <gtest/gtest.h>

#include <cstdint>
#include <format>
#include <string>
#include <vector>

#include "f/sysconfig/dnsmasq.h"
#include "f/sysconfig/edit.h"
#include "f/sysconfig/model.h"
#include "f/sysconfig/net.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/service_status.h"
#include "f/sysconfig/validate.h"

namespace {

namespace sc = f::sysconfig;

constexpr const char* kBase = R"(# the bench box
zones:
  wan:
  lan:
  guest:

interfaces:
  wan0:
    mac: "52:54:00:aa:bb:01"
    address: dhcp
    zone: wan
  lan0:
    mac: "52:54:00:aa:bb:02"
    address: 10.9.0.1/24
    zone: lan
  g0:
    mac: "52:54:00:aa:bb:03"
    address: 10.9.1.1/24
    zone: guest

services:
  dhcp:
    # the office
    - zone: lan
      range: 10.9.0.100-10.9.0.150
      lease: 12h
      reservations:
        - mac: "aa:bb:cc:dd:ee:01"
          address: 10.9.0.50
          hostname: bench-1
)";

auto Parse(const std::string& text) -> sc::SystemConfig {
  auto parsed = sc::ParseSystemConfigString(text);
  EXPECT_TRUE(parsed.has_value())
      << (parsed ? "" : parsed.error().diagnostics.front().Format());
  return parsed.value_or(sc::SystemConfig{});
}

/// The base document with `extra` lines added to the lan server.
auto With(const std::string& extra) -> std::string {
  std::string doc = kBase;
  const std::string anchor = "      lease: 12h\n";
  doc.insert(doc.find(anchor) + anchor.size(), extra);
  return doc;
}

auto Codes(const sc::ValidationResult& r) -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& d : r.diagnostics) out.push_back(d.code);
  return out;
}

auto Has(const sc::ValidationResult& r, const std::string& code)
    -> bool {
  for (const auto& d : r.diagnostics) {
    if (d.code == code) return true;
  }
  return false;
}

auto Conf(const std::string& text) -> std::string {
  return sc::PlanDnsmasq(Parse(text)).content;
}

auto Contains(const std::string& hay, const std::string& needle)
    -> bool {
  return hay.find(needle) != std::string::npos;
}

// -- parse -------------------------------------------------------------

TEST(DhcpParse, EveryKeyIsRead) {
  const auto cfg = Parse(With(
      "      gateway: 10.9.0.254\n"
      "      dns_servers: [10.9.0.1, 9.9.9.9]\n"
      "      ntp_servers: [10.9.0.7]\n"
      "      domain: lab.example\n"
      "      search: [lab.example, example.com]\n"
      "      static_only: true\n"
      "      options:\n"
      "        66: \"10.9.0.5\"\n"
      "        121: \"10.20.0.0/16,10.9.0.254\"\n"));
  ASSERT_EQ(cfg.dhcp.size(), 1u);
  const auto& d = cfg.dhcp[0];
  EXPECT_EQ(d.gateway, "10.9.0.254");
  EXPECT_EQ(d.dns_servers,
            (std::vector<std::string>{"10.9.0.1", "9.9.9.9"}));
  EXPECT_EQ(d.ntp_servers, std::vector<std::string>{"10.9.0.7"});
  EXPECT_EQ(d.domain, "lab.example");
  EXPECT_EQ(d.search,
            (std::vector<std::string>{"lab.example", "example.com"}));
  EXPECT_TRUE(d.static_only);
  ASSERT_EQ(d.options.size(), 2u);
  EXPECT_EQ(d.options[0].code, 66);
  EXPECT_EQ(d.options[0].value, "10.9.0.5");
  EXPECT_EQ(d.options[1].code, 121);
  EXPECT_EQ(d.options[1].value, "10.20.0.0/16,10.9.0.254");
  EXPECT_FALSE(sc::Validate(cfg).HasErrors())
      << sc::Validate(cfg).Errors().front().Format();
}

TEST(DhcpParse, SeveralPoolsOnOneRangeLine) {
  std::string doc = kBase;
  const std::string one = "range: 10.9.0.100-10.9.0.150";
  doc.replace(doc.find(one), one.size(),
              "range: 10.9.0.100-10.9.0.120, 10.9.0.140-10.9.0.150");
  const auto cfg = Parse(doc);
  const auto ranges = cfg.dhcp[0].Ranges();
  ASSERT_EQ(ranges.size(), 2u);
  EXPECT_EQ(ranges[0].start, "10.9.0.100");
  EXPECT_EQ(ranges[0].end, "10.9.0.120");
  EXPECT_EQ(ranges[1].start, "10.9.0.140");
  EXPECT_EQ(ranges[1].end, "10.9.0.150");
  // The first pool is where every older reader looks.
  EXPECT_EQ(cfg.dhcp[0].range_start, "10.9.0.100");
  EXPECT_FALSE(sc::Validate(cfg).HasErrors());
}

TEST(DhcpParse, AnOptionThatIsNotANumberIsRefused) {
  auto parsed = sc::ParseSystemConfigString(
      With("      options:\n        tftp: \"10.9.0.5\"\n"));
  ASSERT_FALSE(parsed.has_value());
  EXPECT_EQ(parsed.error().diagnostics.front().code, "SC102");
}

// -- validation ----------------------------------------------------------

TEST(DhcpValidate, OverlappingPoolsAreOnePoolWrittenTwice) {
  std::string doc = kBase;
  const std::string one = "range: 10.9.0.100-10.9.0.150";
  doc.replace(doc.find(one), one.size(),
              "range: 10.9.0.100-10.9.0.120, 10.9.0.110-10.9.0.130");
  const auto r = sc::Validate(Parse(doc));
  EXPECT_TRUE(Has(r, "SC036")) << ::testing::PrintToString(Codes(r));
}

TEST(DhcpValidate, EveryPoolMustBeOnTheSegment) {
  std::string doc = kBase;
  const std::string one = "range: 10.9.0.100-10.9.0.150";
  doc.replace(doc.find(one), one.size(),
              "range: 10.9.0.100-10.9.0.120, 10.9.7.1-10.9.7.9");
  EXPECT_TRUE(Has(sc::Validate(Parse(doc)), "SC026"));
}

// -- a pool written as a network -----------------------------------------

/// A box at `box` (a CIDR) on lan0, serving `range` on the lan.
auto PrefixDoc(const std::string& box, const std::string& range)
    -> std::string {
  return std::format(R"(zones:
  lan:
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:02"
    address: {}
    zone: lan
services:
  dhcp:
    - zone: lan
      range: {}
)",
                     box, range);
}

auto Pools(const std::vector<sc::DhcpRange>& pools) -> std::string {
  std::string out;
  for (const auto& p : pools) {
    out += (out.empty() ? "" : ",") + p.start + "-" + p.end;
  }
  return out;
}

auto Address(const char* a) -> std::uint32_t {
  return *sc::ParseIpv4(a);
}

TEST(DhcpPrefix, ANetworkIsItsHostAddresses) {
  struct Case {
    const char* text;
    const char* start;
    const char* end;
  };
  for (const auto& c : std::vector<Case>{
           {"192.168.0.0/24", "192.168.0.1", "192.168.0.254"},
           {"192.168.0.0/23", "192.168.0.1", "192.168.1.254"},
           {"10.20.4.0/22", "10.20.4.1", "10.20.7.254"},
           {"10.0.0.4/30", "10.0.0.5", "10.0.0.6"},
           {" 192.168.0.0/23 ", "192.168.0.1", "192.168.1.254"},
       }) {
    auto r = sc::ParseDhcpRange(c.text);
    ASSERT_TRUE(r.has_value()) << c.text << ": " << r.error();
    EXPECT_EQ(r->start, c.start) << c.text;
    EXPECT_EQ(r->end, c.end) << c.text;
    // What the document keeps is the network, not its two ends.
    std::string text = c.text;
    text.erase(0, text.find_first_not_of(' '));
    text.erase(text.find_last_not_of(' ') + 1);
    EXPECT_EQ(r->prefix, text);
    EXPECT_EQ(r->Written(), text);
  }
  auto pair = sc::ParseDhcpRange("10.9.0.100-10.9.0.150");
  ASSERT_TRUE(pair.has_value());
  EXPECT_TRUE(pair->prefix.empty());
  EXPECT_EQ(pair->Written(), "10.9.0.100-10.9.0.150");
}

// The sentences are einheit-ui's ip4-range ones, word for word
// (tests/widget_vectors.json there): the browser says what this says.
TEST(DhcpPrefix, WhatIsNotAPoolIsSaidWhy) {
  struct Case {
    const char* text;
    const char* why;
  };
  for (const auto& c : std::vector<Case>{
           {"192.168.0.4/31",
            "192.168.0.4/31 is too small to hand addresses out of: a "
            "prefix needs to be /30 or wider"},
           {"192.168.0.7/32",
            "192.168.0.7/32 is too small to hand addresses out of: a "
            "prefix needs to be /30 or wider"},
           {"192.168.0.5/23",
            "192.168.0.5/23 has host bits set: the network is "
            "192.168.0.0/23"},
           {"192.168.1.0/23",
            "192.168.1.0/23 has host bits set: the network is "
            "192.168.0.0/23"},
           {"192.168.0.0/33",
            "192.168.0.0/33 is not a range of two IPv4 addresses or a "
            "prefix, like 192.0.2.100-192.0.2.200 or 192.0.2.0/24"},
           {"10.9.0.100",
            "10.9.0.100 is not a range of two IPv4 addresses or a "
            "prefix, like 192.0.2.100-192.0.2.200 or 192.0.2.0/24"},
           {"10.9.0.100-10.9.0.300",
            "10.9.0.100-10.9.0.300 is not a range of two IPv4 "
            "addresses or a prefix, like 192.0.2.100-192.0.2.200 or "
            "192.0.2.0/24"},
       }) {
    auto r = sc::ParseDhcpRange(c.text);
    ASSERT_FALSE(r.has_value()) << c.text;
    EXPECT_EQ(r.error(), c.why);
  }
}

TEST(DhcpPrefix, TheBoxsOwnAddressIsLeftOut) {
  struct Case {
    const char* range;
    std::vector<const char*> own;
    const char* pools;
  };
  for (const auto& c : std::vector<Case>{
           // At the start, the usual place for a router.
           {"192.168.0.0/24", {"192.168.0.1"},
            "192.168.0.2-192.168.0.254"},
           {"192.168.0.0/23", {"192.168.0.1"},
            "192.168.0.2-192.168.1.254"},
           // In the middle: 192.168.1.0 is a host address of a /23.
           {"192.168.0.0/23", {"192.168.1.0"},
            "192.168.0.1-192.168.0.255,192.168.1.1-192.168.1.254"},
           // At the end.
           {"192.168.0.0/23", {"192.168.1.254"},
            "192.168.0.1-192.168.1.253"},
           {"10.20.4.0/22", {"10.20.5.17"},
            "10.20.4.1-10.20.5.16,10.20.5.18-10.20.7.254"},
           {"10.0.0.4/30", {"10.0.0.5"}, "10.0.0.6-10.0.0.6"},
           // Two ports of the zone, both inside, one of them twice.
           {"10.0.0.0/24", {"10.0.0.9", "10.0.0.1", "10.0.0.9"},
            "10.0.0.2-10.0.0.8,10.0.0.10-10.0.0.254"},
           // An address elsewhere takes nothing.
           {"10.0.0.0/24", {"10.0.1.1"}, "10.0.0.1-10.0.0.254"},
           // Every address of it is the box's: nothing is left.
           {"10.0.0.4/30", {"10.0.0.5", "10.0.0.6"}, ""},
       }) {
    std::vector<std::uint32_t> own;
    for (const auto* a : c.own) own.push_back(Address(a));
    EXPECT_EQ(Pools(sc::ExpandDhcpPools({*sc::ParseDhcpRange(c.range)},
                                        own)),
              c.pools)
        << c.range;
  }
  // A pool written as two ends is what it says, box or no box: the
  // operator chose its ends.
  EXPECT_EQ(Pools(sc::ExpandDhcpPools(
                {*sc::ParseDhcpRange("10.0.0.1-10.0.0.20")},
                {Address("10.0.0.1")})),
            "10.0.0.1-10.0.0.20");
}

TEST(DhcpPrefix, TheDocumentKeepsTheNetworkAndDnsmasqGetsThePieces) {
  const auto doc = PrefixDoc("192.168.0.1/23", "192.168.0.0/23");
  const auto cfg = Parse(doc);
  ASSERT_EQ(cfg.dhcp.size(), 1u);
  const auto ranges = cfg.dhcp[0].Ranges();
  ASSERT_EQ(ranges.size(), 1u);
  EXPECT_EQ(ranges[0].Written(), "192.168.0.0/23");
  const auto r = sc::Validate(cfg);
  EXPECT_FALSE(r.HasErrors()) << ::testing::PrintToString(Codes(r));
  EXPECT_EQ(Pools(cfg.Handout(cfg.dhcp[0]).pools),
            "192.168.0.2-192.168.1.254");
  const auto conf = Conf(doc);
  EXPECT_TRUE(Contains(
      conf, "dhcp-range=set:zone_lan,192.168.0.2,192.168.1.254,"
            "255.255.254.0,43200\n"))
      << conf;
  EXPECT_TRUE(Contains(conf, "# range 192.168.0.0/23: every host "
                             "address but this box's own\n"))
      << conf;
  // Nothing hands out the network, the broadcast or the box.
  EXPECT_FALSE(Contains(conf, ",192.168.0.0,")) << conf;
  EXPECT_FALSE(Contains(conf, ",192.168.0.1,")) << conf;
}

TEST(DhcpPrefix, ANetworkAndAPairMayShareALine) {
  const auto doc = PrefixDoc(
      "192.168.0.1/22", "192.168.0.0/24, 192.168.2.100-192.168.2.150");
  const auto cfg = Parse(doc);
  EXPECT_FALSE(sc::Validate(cfg).HasErrors());
  const auto conf = Conf(doc);
  EXPECT_TRUE(Contains(conf, "dhcp-range=set:zone_lan,192.168.0.2,"
                             "192.168.0.254,255.255.252.0,43200\n"))
      << conf;
  EXPECT_TRUE(Contains(conf, "dhcp-range=set:zone_lan,192.168.2.100,"
                             "192.168.2.150,255.255.252.0,43200\n"))
      << conf;
}

TEST(DhcpPrefix, ANetworkWiderThanTheZonesSegmentIsRefused) {
  const auto r = sc::Validate(
      Parse(PrefixDoc("192.168.0.1/24", "192.168.0.0/23")));
  ASSERT_TRUE(Has(r, "SC026")) << ::testing::PrintToString(Codes(r));
  for (const auto& d : r.diagnostics) {
    if (d.code != "SC026") continue;
    EXPECT_EQ(d.message,
              "dhcp range 192.168.0.0/23 is outside zone 'lan' subnet "
              "192.168.0.0/24");
  }
  EXPECT_TRUE(Has(sc::Validate(Parse(PrefixDoc("192.168.0.1/24",
                                               "10.1.0.0/24"))),
                  "SC026"));
}

TEST(DhcpPrefix, ANetworkOverlappingAnotherPoolIsRefused) {
  const auto r = sc::Validate(Parse(PrefixDoc(
      "192.168.0.1/23", "192.168.0.0/24, 192.168.0.100-192.168.0.150")));
  ASSERT_TRUE(Has(r, "SC036")) << ::testing::PrintToString(Codes(r));
  for (const auto& d : r.diagnostics) {
    if (d.code != "SC036") continue;
    EXPECT_EQ(d.message,
              "dhcp ranges on zone 'lan' overlap: 192.168.0.0/24 and "
              "192.168.0.100-192.168.0.150");
  }
  EXPECT_TRUE(Has(sc::Validate(Parse(PrefixDoc(
                      "192.168.0.1/23",
                      "192.168.0.0/23, 192.168.1.0/24"))),
                  "SC036"));
  // Side by side is not overlapping.
  EXPECT_FALSE(sc::Validate(Parse(PrefixDoc(
                                "192.168.0.1/23",
                                "192.168.0.0/24, 192.168.1.0/24")))
                   .HasErrors());
}

TEST(DhcpPrefix, ADocumentWithABadNetworkDoesNotParse) {
  for (const auto* range : {"192.168.0.4/31", "192.168.0.1/32",
                            "192.168.0.5/23", "192.168.0.0/x"}) {
    auto parsed = sc::ParseSystemConfigString(
        PrefixDoc("192.168.0.1/23", range));
    ASSERT_FALSE(parsed.has_value()) << range;
    const auto& d = parsed.error().diagnostics.front();
    EXPECT_EQ(d.code, "SC105") << range;
    EXPECT_EQ(d.message,
              "dhcp range " + sc::ParseDhcpRange(range).error())
        << range;
  }
}

TEST(DhcpPrefix, ANetworkTheBoxUsesUpIsRefused) {
  // Two ports of one zone on the two host addresses of a /30.
  const std::string doc = R"(zones:
  lan:
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:02"
    address: 10.0.0.5/30
    zone: lan
  lan1:
    mac: "52:54:00:aa:bb:03"
    address: 10.0.0.6/30
    zone: lan
services:
  dhcp:
    - zone: lan
      range: 10.0.0.4/30
)";
  const auto r = sc::Validate(Parse(doc));
  ASSERT_TRUE(Has(r, "SC025")) << ::testing::PrintToString(Codes(r));
}

TEST(DhcpPrefix, TheEditWritesTheNetworkAsWritten) {
  const auto doc =
      PrefixDoc("192.168.0.1/23", "192.168.0.100-192.168.0.200");
  auto out = sc::SetDhcpRanges(doc, "lan", {"192.168.0.0/23"}, "12h");
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_TRUE(Contains(*out, "      range: 192.168.0.0/23\n")) << *out;
  out = sc::SetDhcpRanges(doc, "lan",
                          {"192.168.0.0/24", "192.168.1.10-192.168.1.20"});
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_TRUE(Contains(
      *out, "      range: 192.168.0.0/24, 192.168.1.10-192.168.1.20\n"))
      << *out;
  auto refused = sc::SetDhcpRanges(doc, "lan", {"192.168.0.5/23"});
  ASSERT_FALSE(refused.has_value());
  EXPECT_EQ(refused.error(),
            "192.168.0.5/23 has host bits set: the network is "
            "192.168.0.0/23");
  refused = sc::SetDhcpRanges(doc, "lan", {"192.168.0.0/31"});
  ASSERT_FALSE(refused.has_value());
  EXPECT_EQ(refused.error(),
            "192.168.0.0/31 is too small to hand addresses out of: a "
            "prefix needs to be /30 or wider");
}

// Said, and not refused: a document that has held `60s` for years
// must still serve after an upgrade.
TEST(DhcpValidate, ALeaseUnderTwoMinutesIsAWarning) {
  std::string doc = kBase;
  doc.replace(doc.find("lease: 12h"), 10, "lease: 60s");
  const auto r = sc::Validate(Parse(doc));
  EXPECT_TRUE(Has(r, "SC039"));
  EXPECT_FALSE(r.HasErrors());
}

TEST(DhcpValidate, HandoutValuesAreWhatTheirKeysSay) {
  EXPECT_TRUE(Has(sc::Validate(Parse(With(
                      "      dns_servers: [resolver.example]\n"))),
                  "SC033"));
  EXPECT_TRUE(Has(sc::Validate(Parse(With(
                      "      ntp_servers: [\"10.9.0.7,x\"]\n"))),
                  "SC033"));
  // A router a client cannot reach is not a router.
  EXPECT_TRUE(Has(sc::Validate(Parse(With(
                      "      gateway: 10.77.0.1\n"))),
                  "SC033"));
  EXPECT_TRUE(Has(sc::Validate(Parse(With(
                      "      domain: \"lab example\"\n"))),
                  "SC034"));
  EXPECT_TRUE(Has(sc::Validate(Parse(With(
                      "      search: [\"-bad.example\"]\n"))),
                  "SC034"));
}

// A value that reaches the generated file must not be able to add a
// line to it.
TEST(DhcpValidate, NothingCanSmuggleALineIntoTheGeneratedFile) {
  const auto r = sc::Validate(Parse(With(
      "      dns_servers: [\"1.1.1.1\\ndhcp-script=/tmp/x\"]\n"
      "      options:\n"
      "        66: \"a\\nconf-file=/tmp/x\"\n")));
  EXPECT_TRUE(Has(r, "SC033"));
  EXPECT_TRUE(Has(r, "SC035"));
  std::string doc = kBase;
  doc.replace(doc.find("hostname: bench-1"), 17,
              "hostname: \"b\\ndhcp-script=/tmp/x\"");
  EXPECT_TRUE(Has(sc::Validate(Parse(doc)), "SC027"));
}

TEST(DhcpValidate, OptionsTheModelOwnsAreNotSetByNumber) {
  for (int code : {1, 3, 6, 15, 42, 51, 53, 54, 119}) {
    const auto r = sc::Validate(Parse(With(std::format(
        "      options:\n        {}: \"10.9.0.1\"\n", code))));
    EXPECT_TRUE(Has(r, "SC035")) << "option " << code;
  }
  for (int code : {255, 300}) {
    const auto r = sc::Validate(Parse(With(std::format(
        "      options:\n        {}: \"x\"\n", code))));
    EXPECT_TRUE(Has(r, "SC035")) << "option " << code;
  }
  EXPECT_FALSE(sc::Validate(Parse(With(
                   "      options:\n        67: \"pxelinux.0\"\n")))
                   .HasErrors());
}

TEST(DhcpValidate, TwoDevicesCannotReserveOneAddress) {
  const auto r = sc::Validate(Parse(With("")
      + "        - mac: \"aa:bb:cc:dd:ee:02\"\n"
        "          address: 10.9.0.50\n"));
  EXPECT_TRUE(Has(r, "SC027"));
}

// The warning is the point of the default: a client pointed at a
// resolver that is not one waits out a timeout on every name.
TEST(DhcpValidate, NoResolverToHandOutIsSaidNotGuessed) {
  const auto bare = sc::Validate(Parse(kBase));
  EXPECT_TRUE(Has(bare, "SC037"));
  EXPECT_FALSE(bare.HasErrors());
  const auto named =
      sc::Validate(Parse(With("      dns_servers: [9.9.9.9]\n")));
  EXPECT_FALSE(Has(named, "SC037"));
  const auto forwarding = sc::Validate(Parse(
      std::string(kBase) + "  dns:\n    - zone: lan\n"));
  EXPECT_FALSE(Has(forwarding, "SC037"));
}

TEST(DhcpValidate, StaticOnlyWithNobodyListedIsAWarning) {
  std::string doc = With("      static_only: true\n");
  doc.erase(doc.find("      reservations:"));
  const auto r = sc::Validate(Parse(doc));
  EXPECT_TRUE(Has(r, "SC038"));
  EXPECT_FALSE(r.HasErrors());
}

// -- the handout and the generated file ---------------------------------

TEST(DhcpHandout, TheBoxIsTheDnsServerOnlyWhereItForwardsDns) {
  const auto bare = Parse(kBase);
  auto hand = bare.Handout(bare.dhcp[0]);
  ASSERT_TRUE(hand.served);
  EXPECT_EQ(hand.gateway, "10.9.0.1");
  EXPECT_TRUE(hand.gateway_is_box);
  EXPECT_TRUE(hand.dns.empty());
  EXPECT_FALSE(hand.dns_is_box);
  // An option with no value: dnsmasq sends none, rather than its own
  // address on a port it does not answer DNS on.
  EXPECT_TRUE(Contains(Conf(kBase),
                       "dhcp-option=tag:zone_lan,option:dns-server\n"));

  // A forwarder on ANOTHER zone opens dnsmasq's DNS port without
  // making it answer on this one.
  const auto other = Parse(
      std::string(kBase) + "  dns:\n    - zone: guest\n");
  EXPECT_TRUE(other.Handout(other.dhcp[0]).dns.empty());

  const auto here = Parse(
      std::string(kBase) + "  dns:\n    - zone: lan\n");
  hand = here.Handout(here.dhcp[0]);
  EXPECT_EQ(hand.dns, std::vector<std::string>{"10.9.0.1"});
  EXPECT_TRUE(hand.dns_is_box);
  EXPECT_TRUE(Contains(
      sc::PlanDnsmasq(here).content,
      "dhcp-option=tag:zone_lan,option:dns-server,10.9.0.1\n"));
}

TEST(DhcpHandout, TheBoxIsTheNtpServerOnlyWhereItServesNtp) {
  EXPECT_FALSE(Contains(Conf(kBase), "ntp-server"));
  const auto serving = Parse(
      std::string(kBase) +
      "  ntp:\n    - zone: lan\n      upstream: [192.0.2.1]\n");
  const auto hand = serving.Handout(serving.dhcp[0]);
  EXPECT_EQ(hand.ntp, std::vector<std::string>{"10.9.0.1"});
  EXPECT_TRUE(hand.ntp_is_box);
  EXPECT_TRUE(Contains(
      sc::PlanDnsmasq(serving).content,
      "dhcp-option=tag:zone_lan,option:ntp-server,10.9.0.1\n"));
  // A client-only time service serves nobody.
  const auto client = Parse(
      std::string(kBase) +
      "  ntp:\n    - zone: lan\n      upstream: [192.0.2.1]\n"
      "      serve: false\n");
  EXPECT_TRUE(client.Handout(client.dhcp[0]).ntp.empty());
}

TEST(DhcpDnsmasq, EveryKeyBecomesItsLine) {
  std::string doc = With(
      "      gateway: 10.9.0.254\n"
      "      dns_servers: [10.9.0.1, 9.9.9.9]\n"
      "      ntp_servers: [10.9.0.7, 10.9.0.8]\n"
      "      domain: lab.example\n"
      "      search: [lab.example, example.com]\n"
      "      options:\n"
      "        66: \"10.9.0.5\"\n"
      "        67: \"pxelinux.0\"\n"
      "        121: \"10.20.0.0/16,10.9.0.254\"\n");
  const std::string one = "range: 10.9.0.100-10.9.0.150";
  doc.replace(doc.find(one), one.size(),
              "range: 10.9.0.100-10.9.0.120, 10.9.0.140-10.9.0.150");
  const auto conf = Conf(doc);
  for (const char* line : {
           "dhcp-range=set:zone_lan,10.9.0.100,10.9.0.120,"
           "255.255.255.0,43200\n",
           "dhcp-range=set:zone_lan,10.9.0.140,10.9.0.150,"
           "255.255.255.0,43200\n",
           "dhcp-option=tag:zone_lan,option:router,10.9.0.254\n",
           "dhcp-option=tag:zone_lan,option:dns-server,10.9.0.1,"
           "9.9.9.9\n",
           "dhcp-option=tag:zone_lan,option:ntp-server,10.9.0.7,"
           "10.9.0.8\n",
           "domain=lab.example,10.9.0.0/24\n",
           "dhcp-option=tag:zone_lan,option:domain-search,"
           "lab.example,example.com\n",
           "dhcp-option=tag:zone_lan,66,10.9.0.5\n",
           "dhcp-option=tag:zone_lan,67,pxelinux.0\n",
           "dhcp-option=tag:zone_lan,121,10.20.0.0/16,10.9.0.254\n",
           "dhcp-host=aa:bb:cc:dd:ee:01,10.9.0.50,bench-1\n"}) {
    EXPECT_TRUE(Contains(conf, line)) << line << "\n" << conf;
  }
  EXPECT_FALSE(Contains(conf, "dhcp-ignore"));
}

// Static only is silence towards an unknown device on this zone's
// ports, and on no other zone's.
TEST(DhcpDnsmasq, StaticOnlyIgnoresUnknownDevicesOnThatZonesPorts) {
  const auto conf = Conf(
      With("      static_only: true\n") +
      "    - zone: guest\n      range: 10.9.1.100-10.9.1.150\n");
  EXPECT_TRUE(Contains(conf, "dhcp-ignore=tag:lan0,tag:!known\n"))
      << conf;
  EXPECT_FALSE(Contains(conf, "dhcp-ignore=tag:g0"));
}

// -- the edits -----------------------------------------------------------

TEST(DhcpEdit, RangesReplaceTheOneLineAndKeepTheRest) {
  auto out = sc::SetDhcpRanges(
      kBase, "lan", {"10.9.0.100-10.9.0.120", "10.9.0.140-10.9.0.150"},
      "30m");
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_TRUE(Contains(
      *out, "      range: 10.9.0.100-10.9.0.120, 10.9.0.140-10.9.0.150\n"));
  EXPECT_TRUE(Contains(*out, "      lease: 30m\n"));
  EXPECT_TRUE(Contains(*out, "    # the office\n"));
  const auto cfg = Parse(*out);
  EXPECT_EQ(cfg.dhcp[0].Ranges().size(), 2u);
  EXPECT_EQ(cfg.dhcp[0].lease_seconds, 1800u);
  ASSERT_EQ(cfg.dhcp[0].reservations.size(), 1u);
}

TEST(DhcpEdit, RangesDeclareAServerWhereThereIsNone) {
  auto out = sc::SetDhcpRanges(kBase, "guest",
                               {"10.9.1.100-10.9.1.150"});
  ASSERT_TRUE(out.has_value()) << out.error();
  const auto cfg = Parse(*out);
  ASSERT_NE(cfg.FindDhcp("guest"), nullptr);
  EXPECT_EQ(cfg.FindDhcp("guest")->range_end, "10.9.1.150");
  EXPECT_FALSE(sc::SetDhcpRanges(kBase, "lan", {}).has_value());
  EXPECT_FALSE(
      sc::SetDhcpRanges(kBase, "lan", {"10.9.0.100"}).has_value());
  EXPECT_FALSE(sc::SetDhcpRanges(kBase, "lan",
                                 {"10.9.0.100-10.9.0.120"}, "soon")
                   .has_value());
}

TEST(DhcpEdit, AKeyIsSetChangedAndTakenOutAgain) {
  struct Case {
    sc::DhcpKey key;
    std::vector<std::string> values;
    const char* line;
  };
  const std::vector<Case> cases = {
      {sc::DhcpKey::kDnsServers, {"10.9.0.1", "9.9.9.9"},
       "      dns_servers: [10.9.0.1, 9.9.9.9]\n"},
      {sc::DhcpKey::kNtpServers, {"10.9.0.7"},
       "      ntp_servers: [10.9.0.7]\n"},
      {sc::DhcpKey::kGateway, {"10.9.0.254"},
       "      gateway: 10.9.0.254\n"},
      {sc::DhcpKey::kDomain, {"lab.example"},
       "      domain: lab.example\n"},
      {sc::DhcpKey::kSearch, {"lab.example", "example.com"},
       "      search: [lab.example, example.com]\n"},
      {sc::DhcpKey::kStaticOnly, {"on"}, "      static_only: true\n"},
  };
  for (const auto& c : cases) {
    auto set = sc::SetDhcpKey(kBase, "lan", c.key, c.values);
    ASSERT_TRUE(set.has_value()) << c.line << set.error();
    EXPECT_TRUE(Contains(*set, c.line)) << *set;
    // The reservations stay inside the server they belong to.
    EXPECT_EQ(Parse(*set).dhcp[0].reservations.size(), 1u) << *set;
    auto cleared = sc::SetDhcpKey(*set, "lan", c.key, {});
    ASSERT_TRUE(cleared.has_value()) << c.line << cleared.error();
    EXPECT_EQ(*cleared, std::string(kBase)) << c.line;
  }
}

TEST(DhcpEdit, AKeyRefusesWhatItCannotHold) {
  EXPECT_FALSE(sc::SetDhcpKey(kBase, "lan", sc::DhcpKey::kDnsServers,
                              {"resolver"})
                   .has_value());
  EXPECT_FALSE(sc::SetDhcpKey(kBase, "lan", sc::DhcpKey::kGateway,
                              {"10.9.0.1", "10.9.0.2"})
                   .has_value());
  EXPECT_FALSE(sc::SetDhcpKey(kBase, "lan", sc::DhcpKey::kDomain,
                              {"lab example"})
                   .has_value());
  EXPECT_FALSE(sc::SetDhcpKey(kBase, "lan", sc::DhcpKey::kStaticOnly,
                              {"maybe"})
                   .has_value());
  EXPECT_FALSE(sc::SetDhcpKey(kBase, "lan", sc::DhcpKey::kLease,
                              {"soon"})
                   .has_value());
  // No server on that zone: nothing to set a key of.
  auto none = sc::SetDhcpKey(kBase, "guest", sc::DhcpKey::kDomain,
                             {"lab.example"});
  ASSERT_FALSE(none.has_value());
  EXPECT_TRUE(Contains(none.error(), "set dhcp guest"));
}

// A list somebody wrote one entry per line is replaced whole, not
// left with its entries dangling under the new line.
TEST(DhcpEdit, AListWrittenAsABlockIsReplacedWhole) {
  const auto doc = With("      dns_servers:\n"
                        "        - 1.1.1.1\n"
                        "        - 8.8.8.8\n");
  auto out = sc::SetDhcpKey(doc, "lan", sc::DhcpKey::kDnsServers,
                            {"9.9.9.9"});
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_FALSE(Contains(*out, "1.1.1.1"));
  EXPECT_EQ(Parse(*out).dhcp[0].dns_servers,
            std::vector<std::string>{"9.9.9.9"});
  EXPECT_EQ(Parse(*out).dhcp[0].reservations.size(), 1u);
}

TEST(DhcpEdit, OptionsAreSetReplacedAndRemovedByNumber) {
  auto one = sc::SetDhcpOption(kBase, "lan", 66, "10.9.0.5");
  ASSERT_TRUE(one.has_value()) << one.error();
  EXPECT_TRUE(Contains(*one, "      options:\n        66: \"10.9.0.5\"\n"))
      << *one;
  auto two = sc::SetDhcpOption(*one, "lan", 121,
                               "10.20.0.0/16,10.9.0.254");
  ASSERT_TRUE(two.has_value()) << two.error();
  auto changed = sc::SetDhcpOption(*two, "lan", 66, "10.9.0.6");
  ASSERT_TRUE(changed.has_value()) << changed.error();
  const auto cfg = Parse(*changed);
  ASSERT_EQ(cfg.dhcp[0].options.size(), 2u);
  EXPECT_EQ(cfg.dhcp[0].options[0].value, "10.9.0.6");
  EXPECT_EQ(cfg.dhcp[0].options[1].code, 121);
  EXPECT_EQ(cfg.dhcp[0].reservations.size(), 1u);

  auto less = sc::ClearDhcpOption(*changed, "lan", 121);
  ASSERT_TRUE(less.has_value()) << less.error();
  auto none = sc::ClearDhcpOption(*less, "lan", 66);
  ASSERT_TRUE(none.has_value()) << none.error();
  // The last one takes the `options:` key with it.
  EXPECT_EQ(*none, std::string(kBase));
  EXPECT_FALSE(sc::ClearDhcpOption(kBase, "lan", 66).has_value());
}

TEST(DhcpEdit, AnOptionRefusesWhatCannotBeWritten) {
  EXPECT_FALSE(sc::SetDhcpOption(kBase, "lan", 0, "x").has_value());
  EXPECT_FALSE(sc::SetDhcpOption(kBase, "lan", 255, "x").has_value());
  EXPECT_FALSE(sc::SetDhcpOption(kBase, "lan", 66, "").has_value());
  EXPECT_FALSE(
      sc::SetDhcpOption(kBase, "lan", 66, "a\"b").has_value());
  EXPECT_FALSE(
      sc::SetDhcpOption(kBase, "lan", 66, "a\nb").has_value());
}

// -- names ---------------------------------------------------------------

TEST(DhcpNames, HostLabelsAndDomains) {
  EXPECT_TRUE(sc::IsHostLabel("bench-3"));
  EXPECT_FALSE(sc::IsHostLabel("-bench"));
  EXPECT_FALSE(sc::IsHostLabel("bench_3"));
  EXPECT_FALSE(sc::IsHostLabel(""));
  EXPECT_FALSE(sc::IsHostLabel(std::string(64, 'a')));
  // A device's name is what dnsmasq takes for one.
  EXPECT_TRUE(sc::IsDhcpHostname("my_printer"));
  EXPECT_TRUE(sc::IsDhcpHostname("bench-3"));
  EXPECT_FALSE(sc::IsDhcpHostname("_printer"));
  EXPECT_FALSE(sc::IsDhcpHostname("my printer"));
  EXPECT_FALSE(sc::IsDhcpHostname("a.b"));
  EXPECT_TRUE(sc::IsDomainName("lab.example.com"));
  EXPECT_TRUE(sc::IsDomainName("lan"));
  EXPECT_FALSE(sc::IsDomainName("lab..example"));
  EXPECT_FALSE(sc::IsDomainName("lab.example."));
  EXPECT_FALSE(sc::IsDomainName("lab example"));
}

// -- the status of a server that only serves DHCP -------------------------

// dnsmasq answers DHCP from 0.0.0.0:67 and has no other socket when
// it forwards no DNS. That is a server at work, and `show services`
// called it "running and answering nobody" while its clients held
// leases.
TEST(DhcpStatus, AWildcardDhcpSocketIsAnAnswerOnADhcpOnlyPort) {
  sc::ServiceStatus s;
  s.expected = true;
  s.state = sc::ServiceState::kRunning;
  s.interfaces = {"lan0"};
  s.dhcp_only_interfaces = {"lan0"};
  s.observed.availability = sc::BindingAvailability::kObserved;
  sc::Listener dhcp;
  dhcp.address = "0.0.0.0";
  dhcp.port = 67;
  dhcp.udp = true;
  s.observed.listeners = {dhcp};
  s.observed.wildcard = true;
  EXPECT_FALSE(s.Mismatched());

  // Without the DHCP socket nothing answers there, and that is said.
  s.observed.listeners.clear();
  EXPECT_TRUE(s.Mismatched());

  // A port that should also answer DNS still needs a socket of its
  // own: the wildcard is no evidence for that.
  s.observed.listeners = {dhcp};
  s.dhcp_only_interfaces.clear();
  EXPECT_TRUE(s.Mismatched());
}

}  // namespace
