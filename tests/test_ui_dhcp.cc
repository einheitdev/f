/// @file test_ui_dhcp.cc
/// @brief Network, DHCP: the page's view model, the lease this box
///     holds as a client read out of networkd's own words, and the
///     edits the page's two sheets make.
///
/// The page is made of four sources that fail apart from each other,
/// so the assertions here are about keeping them apart: a server in
/// the candidate and not yet live, a device that holds another address
/// than its reservation, a lease file that cannot be read, an uplink
/// networkd would not talk about.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/dhcp_page.h"
#include "adapters/fw/feature_gate.h"
#include "adapters/fw/system_change.h"
#include "adapters/fw/views.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace sc = ::f::sysconfig;
namespace lease = ::f::lease;

constexpr const char* kBare = R"(# the bench box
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

services: {}
)";

constexpr const char* kServing = R"(# the bench box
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
    - zone: lan
      range: 10.9.0.100-10.9.0.150
      lease: 30m
      options:
        66: "10.9.0.5"
      reservations:
        - mac: "aa:bb:cc:dd:ee:01"
          address: 10.9.0.50
          hostname: bench-1
        - mac: "aa:bb:cc:dd:ee:02"
          address: 10.9.0.51
)";

auto NoMac(const std::string&) -> std::string { return {}; }

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

auto Device(const std::string& mac, const std::string& address,
            const std::string& hostname, std::int64_t expiry)
    -> lease::Device {
  lease::Device d;
  d.mac = mac;
  d.address = address;
  d.hostname = hostname;
  d.zone = "lan";
  d.expiry = expiry;
  d.active = true;
  return d;
}

auto Page(const std::string& candidate, const std::string& live,
          std::vector<lease::Device> devices = {}) -> json {
  DhcpPageInput in;
  in.system_text = candidate;
  in.system_live = live;
  in.now_s = 1000;
  in.report.devices = std::move(devices);
  in.report.lease_path = "/var/lib/f/dnsmasq.leases";
  return DhcpPageView(in);
}

auto Server(const json& page, const std::string& zone) -> json {
  for (const auto& s : page["servers"]) {
    if (s.value("zone", "") == zone) return s;
  }
  return json();
}

// -- the page ------------------------------------------------------------

TEST(DhcpPage, ABoxWithNoServerOffersTheZonesOneCouldBeIn) {
  DhcpPageInput in;
  in.system_text = kBare;
  in.system_live = kBare;
  in.report.leases = lease::LeaseAvailability::kNoDhcpConfigured;
  const auto page = DhcpPageView(in);
  EXPECT_TRUE(page["servers"].empty());
  // Not the zone whose port is itself a DHCP client: a server there
  // would be the second answer on somebody else's network.
  EXPECT_EQ(page["free_zones"], json::array({"lan", "guest"}));
  EXPECT_FALSE(page["leases_state"].value("ok", true));
  EXPECT_EQ(page["leases_state"].value("headline", ""),
            "No DHCP server is live");
}

TEST(DhcpPage, AServerSaysWhatAClientIsHandedAndWhoHoldsALease) {
  const auto page = Page(
      kServing, kServing,
      {Device("aa:bb:cc:dd:ee:01", "10.9.0.50", "bench-1", 2800),
       Device("aa:bb:cc:dd:ee:02", "10.9.0.117", "", 1060),
       Device("aa:bb:cc:dd:ee:09", "10.9.0.9", "odd name", 0)});
  const auto s = Server(page, "lan");
  ASSERT_TRUE(s.is_object());
  EXPECT_EQ(s.value("state", "x"), "");
  EXPECT_EQ(s.value("ranges_text", ""), "10.9.0.100-10.9.0.150");
  EXPECT_EQ(s.value("leases_held", 0), 3);
  // No forwarder on the zone: the row says no DNS server, in words.
  EXPECT_EQ(s.value("handout", ""),
            "gateway 10.9.0.1 (this box), no DNS server, 1 option");
  // The sheet opens with the document's values: a default is empty.
  const auto form = json::parse(s.value("form", "{}"));
  EXPECT_EQ(form.value("gateway", "x"), "");
  EXPECT_EQ(form.value("dns", "x"), "");
  EXPECT_EQ(form.value("lease", ""), "30m");
  EXPECT_EQ(form.value("options", ""), "66 10.9.0.5\n");
  EXPECT_TRUE(form.value("exists", false));

  // A reservation and what its device holds now are two facts.
  ASSERT_EQ(page["reservations"].size(), 2u);
  EXPECT_EQ(page["reservations"][0].value("now", ""), "holds it");
  EXPECT_EQ(page["reservations"][0].value("now_state", ""), "good");
  EXPECT_EQ(page["reservations"][1].value("now", ""),
            "holds 10.9.0.117 until it renews");
  EXPECT_EQ(page["reservations"][1].value("now_state", ""), "warn");

  // Leases by address, numerically: .9 before .50 before .117.
  ASSERT_EQ(page["leases"].size(), 3u);
  EXPECT_EQ(page["leases"][0].value("address", ""), "10.9.0.9");
  EXPECT_EQ(page["leases"][1].value("address", ""), "10.9.0.50");
  EXPECT_EQ(page["leases"][2].value("address", ""), "10.9.0.117");
  EXPECT_EQ(page["leases"][0].value("expires", ""), "never");
  EXPECT_EQ(page["leases"][1].value("expires", ""), "30m");
  EXPECT_EQ(page["leases"][2].value("expires", ""), "1m");
  // Only a device with no reservation can be made static, and a name
  // that could not be a hostname is not carried into the form.
  EXPECT_TRUE(page["leases"][0].value("can_reserve", false));
  EXPECT_FALSE(page["leases"][1].value("can_reserve", true));
  EXPECT_TRUE(page["leases"][1].value("reserved", false));
  EXPECT_EQ(json::parse(page["leases"][0].value("form", "{}"))
                .value("hostname", "x"),
            "");
  EXPECT_TRUE(page["leases_state"].value("ok", false));
}

TEST(DhcpPage, WhatTheCandidateChangesIsSaidOnTheRowItChanges) {
  auto edited = EditSystem(
      kServing, {{"op", "dhcp"}, {"zone", "lan"},
                 {"ranges", "10.9.0.100-10.9.0.150"}, {"lease", "30m"},
                 {"options", "66 10.9.0.5"}, {"gateway", "10.9.0.254"}},
      NoMac);
  ASSERT_TRUE(edited.has_value()) << edited.error();
  auto page = Page(edited->document, kServing);
  EXPECT_EQ(Server(page, "lan").value("state", ""), "changed");

  auto added = EditSystem(
      kServing, {{"op", "dhcp"}, {"zone", "guest"},
                 {"ranges", "10.9.1.100-10.9.1.150"}},
      NoMac);
  ASSERT_TRUE(added.has_value()) << added.error();
  page = Page(added->document, kServing);
  EXPECT_EQ(Server(page, "guest").value("state", ""), "new");
  EXPECT_EQ(Server(page, "lan").value("state", "x"), "");

  auto removed =
      EditSystem(kServing, {{"op", "dhcp_off"}, {"zone", "lan"}}, NoMac);
  ASSERT_TRUE(removed.has_value()) << removed.error();
  // The leases it gave are still listed: it answers until the
  // candidate is applied.
  page = Page(removed->document, kServing,
              {Device("aa:bb:cc:dd:ee:07", "10.9.0.120", "x", 2000)});
  EXPECT_TRUE(page["servers"].empty());
  EXPECT_EQ(page["removed"], json::array({"lan"}));
  ASSERT_EQ(page["leases"].size(), 1u);
  EXPECT_FALSE(page["leases"][0].value("can_reserve", true));
}

TEST(DhcpPage, ALeaseFileThatCannotBeReadIsNotAnEmptyOne) {
  DhcpPageInput in;
  in.system_text = kServing;
  in.system_live = kServing;
  in.report.leases = lease::LeaseAvailability::kUnreadable;
  in.report.lease_path = "/var/lib/f/dnsmasq.leases";
  in.report.detail = "Permission denied";
  const auto unreadable = DhcpPageView(in)["leases_state"];
  EXPECT_FALSE(unreadable.value("ok", true));
  EXPECT_TRUE(Has(unreadable.value("detail", ""), "Permission denied"));
  EXPECT_TRUE(Has(unreadable.value("detail", ""), "not the same as no"));
  in.report.leases = lease::LeaseAvailability::kNoLeaseFileYet;
  const auto none_yet = DhcpPageView(in)["leases_state"];
  EXPECT_NE(none_yet.value("headline", ""),
            unreadable.value("headline", ""));
  in.report.leases = lease::LeaseAvailability::kOk;
  EXPECT_EQ(DhcpPageView(in)["leases_state"].value("headline", ""),
            "No device holds a lease");
}

TEST(DhcpPage, ACandidateThatDoesNotParseSaysSoAndShowsNothingOfIt) {
  const auto page = Page("zones: [", kServing);
  EXPECT_FALSE(page.value("parses", true));
  EXPECT_FALSE(page.value("error", "").empty());
  EXPECT_TRUE(page["servers"].empty());
}

// -- the uplink's own lease ----------------------------------------------

// What `networkctl status wan0 --json=short` printed on the test box
// (systemd 257), cut down to what is read and to one of each.
constexpr const char* kNetworkctl = R"({
  "Index": 4, "Name": "wan0", "OperationalState": "routable",
  "DNS": [
    {"Family": 2, "Address": [192,0,2,53], "ConfigSource": "DHCPv4",
     "ConfigProvider": [192,0,2,1]},
    {"Family": 2, "Address": [192,0,2,54], "ConfigSource": "DHCPv4",
     "ConfigProvider": [192,0,2,1]},
    {"Family": 2, "Address": [9,9,9,9], "ConfigSource": "static"}],
  "Addresses": [
    {"Family": 10, "Address": [254,128,0,0,0,0,0,0,80,116,139,255,254,48,
     182,152], "PrefixLength": 64, "ConfigSource": "foreign"},
    {"Family": 2, "Address": [192,0,2,110], "PrefixLength": 24,
     "ConfigSource": "DHCPv4", "ConfigProvider": [192,0,2,1],
     "ValidLifetimeUSec": 134214237695}],
  "Routes": [
    {"Family": 2, "Destination": [192,0,2,1],
     "DestinationPrefixLength": 32, "ConfigSource": "DHCPv4"},
    {"Family": 2, "Destination": [0,0,0,0], "DestinationPrefixLength": 0,
     "Gateway": [192,0,2,1], "ConfigSource": "DHCPv4"}],
  "DHCPv4Client": {"Lease": {"LeaseTimestampUSec": 134094205456,
                             "Timeout1USec": 134154205456,
                             "Timeout2USec": 134199205456}}
})";

TEST(UplinkLease, IsReadOutOfNetworkdsOwnWords) {
  // Twenty seconds after the lease was given.
  const auto u = ParseUplinkLease(kNetworkctl, 134114205456);
  EXPECT_TRUE(u.readable);
  EXPECT_TRUE(u.leased);
  EXPECT_EQ(u.iface, "wan0");
  EXPECT_EQ(u.address, "192.0.2.110/24");
  EXPECT_EQ(u.gateway, "192.0.2.1");
  EXPECT_EQ(u.server, "192.0.2.1");
  // The resolvers the lease named, not one somebody configured.
  EXPECT_EQ(u.dns, (std::vector<std::string>{"192.0.2.53",
                                             "192.0.2.54"}));
  EXPECT_EQ(u.held_s, 20);
  EXPECT_EQ(u.left_s, 100);
  EXPECT_EQ(u.renew_in_s, 40);
}

TEST(UplinkLease, NoLeaseAndNoAnswerAreTwoThings) {
  const auto none = ParseUplinkLease(
      R"({"Name": "wan0", "Addresses": [], "Routes": []})", 1);
  EXPECT_TRUE(none.readable);
  EXPECT_FALSE(none.leased);
  const auto silent = ParseUplinkLease("", 1);
  EXPECT_FALSE(silent.readable);
  EXPECT_FALSE(silent.leased);
  const auto noise = ParseUplinkLease(
      "Failed to connect to system bus: No such file or directory", 1);
  EXPECT_FALSE(noise.readable);

  DhcpPageInput in;
  in.system_text = kBare;
  in.system_live = kBare;
  auto leased = ParseUplinkLease(kNetworkctl, 134114205456);
  leased.zone = "wan";
  in.uplinks = {leased, none, silent};
  const auto rows = DhcpPageView(in)["uplinks"];
  ASSERT_EQ(rows.size(), 3u);
  EXPECT_EQ(rows[0].value("state", ""), "leased");
  EXPECT_EQ(rows[0].value("dns", ""), "192.0.2.53, 192.0.2.54");
  EXPECT_EQ(rows[0].value("left", ""), "in 1m");
  EXPECT_EQ(rows[0].value("renews", ""), "in 40s");
  EXPECT_EQ(rows[1].value("state", ""), "none");
  EXPECT_EQ(rows[2].value("state", ""), "unknown");
  EXPECT_NE(rows[1].value("words", ""), rows[2].value("words", ""));
}

TEST(DhcpPage, ARangeWrittenAsANetworkSaysTheAddressesItHandsOut) {
  std::string doc = kServing;
  const std::string one = "address: 10.9.0.1/24";
  doc.replace(doc.find(one), one.size(), "address: 192.168.0.1/23");
  const std::string range = "range: 10.9.0.100-10.9.0.150";
  doc.replace(doc.find(range), range.size(), "range: 192.168.0.0/23");
  // The reservations of the base document are on 10.9.0.0/24.
  doc.erase(doc.find("      reservations:"));
  const auto s = Server(Page(doc, doc), "lan");
  ASSERT_TRUE(s.is_object());
  // As written, in the Ranges column and in the sheet.
  EXPECT_EQ(s.value("ranges_text", ""), "192.168.0.0/23");
  EXPECT_EQ(json::parse(s.value("form", "{}")).value("ranges", ""),
            "192.168.0.0/23");
  // What it stands for, where the row says what a client is handed.
  EXPECT_EQ(s["pools"], json::array({"192.168.0.2-192.168.1.254"}));
  EXPECT_EQ(s.value("handout", ""),
            "addresses 192.168.0.2-192.168.1.254, gateway 192.168.0.1 "
            "(this box), no DNS server, 1 option");
}

// -- the sheets' edits -----------------------------------------------------

TEST(EditDhcp, TheSheetTakesANetworkAndTheCliLineSaysIt) {
  const auto edit = EditSystem(
      kBare,
      {{"op", "dhcp"}, {"zone", "lan"}, {"ranges", "10.9.0.0/24"},
       {"lease", ""}, {"domain", ""}, {"search", ""}, {"ntp", ""},
       {"static_only", ""}, {"gateway", ""}, {"dns", ""},
       {"options", ""}},
      NoMac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_EQ(edit->cli,
            std::vector<std::string>{"einheit-f set dhcp lan 10.9.0.0/24"});
  EXPECT_TRUE(Has(edit->document, "range: 10.9.0.0/24\n"))
      << edit->document;
  const auto refused = EditSystem(
      kBare,
      {{"op", "dhcp"}, {"zone", "lan"}, {"ranges", "10.9.0.0/31"}},
      NoMac);
  ASSERT_FALSE(refused.has_value());
  EXPECT_EQ(refused.error(),
            "10.9.0.0/31 is too small to hand addresses out of: a prefix "
            "needs to be /30 or wider");
}

TEST(EditDhcp, ANewServerIsTheLinesTheCliWouldWrite) {
  const auto edit = EditSystem(
      kBare,
      {{"op", "dhcp"}, {"zone", "lan"},
       {"ranges", "10.9.0.100-10.9.0.120, 10.9.0.140-10.9.0.150"},
       {"lease", "30m"}, {"domain", "lab.example"},
       {"search", "lab.example example.com"}, {"ntp", "10.9.0.7"},
       {"static_only", ""}, {"gateway", ""}, {"dns", ""},
       {"options", "66 10.9.0.5\n121 10.20.0.0/16,10.9.0.254\n"}},
      NoMac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_EQ(edit->cli,
            (std::vector<std::string>{
                "einheit-f set dhcp lan 10.9.0.100-10.9.0.120,"
                "10.9.0.140-10.9.0.150 30m",
                "einheit-f set dhcp ntp lan 10.9.0.7",
                "einheit-f set dhcp domain lan lab.example",
                "einheit-f set dhcp search lan lab.example example.com",
                "einheit-f set dhcp option lan 66 10.9.0.5",
                "einheit-f set dhcp option lan 121 "
                "10.20.0.0/16,10.9.0.254"}));
  const auto cfg = sc::ParseSystemConfigString(edit->document);
  ASSERT_TRUE(cfg.has_value());
  const auto* d = cfg->FindDhcp("lan");
  ASSERT_NE(d, nullptr);
  EXPECT_EQ(d->Ranges().size(), 2u);
  EXPECT_EQ(d->lease_seconds, 1800u);
  EXPECT_EQ(d->options.size(), 2u);
  EXPECT_FALSE(sc::Validate(*cfg).HasErrors());
  EXPECT_TRUE(Has(edit->summary, "DHCP on lan: range"));
}

TEST(EditDhcp, OnlyWhatDiffersIsEdited) {
  // The sheet posts every field; one of them was changed.
  const json same = {{"op", "dhcp"}, {"zone", "lan"},
                     {"ranges", "10.9.0.100-10.9.0.150"},
                     {"lease", "30m"}, {"options", "66 10.9.0.5\n"}};
  const auto nothing = EditSystem(kServing, same, NoMac);
  ASSERT_FALSE(nothing.has_value());
  EXPECT_TRUE(Has(nothing.error(), "nothing differs"));

  auto op = same;
  op["static_only"] = "true";
  op["options"] = "67 pxelinux.0\n";
  const auto edit = EditSystem(kServing, op, NoMac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_EQ(edit->cli,
            (std::vector<std::string>{
                "einheit-f set dhcp static-only lan on",
                "einheit-f set dhcp option lan 67 pxelinux.0",
                "einheit-f no dhcp option lan 66"}));
  // The reservations are where they were.
  const auto cfg = sc::ParseSystemConfigString(edit->document);
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(cfg->FindDhcp("lan")->reservations.size(), 2u);
  EXPECT_TRUE(cfg->FindDhcp("lan")->static_only);
}

TEST(EditDhcp, AFieldEmptiedGoesBackToItsDefault) {
  auto with = EditSystem(
      kServing, {{"op", "dhcp"}, {"zone", "lan"},
                 {"ranges", "10.9.0.100-10.9.0.150"}, {"lease", "30m"},
                 {"options", "66 10.9.0.5"}, {"gateway", "10.9.0.254"},
                 {"static_only", "true"}},
      NoMac);
  ASSERT_TRUE(with.has_value()) << with.error();
  auto back = EditSystem(
      with->document, {{"op", "dhcp"}, {"zone", "lan"},
                       {"ranges", "10.9.0.100-10.9.0.150"},
                       {"lease", "30m"}, {"options", "66 10.9.0.5"},
                       {"gateway", ""}, {"static_only", ""}},
      NoMac);
  ASSERT_TRUE(back.has_value()) << back.error();
  EXPECT_EQ(back->cli,
            (std::vector<std::string>{
                "einheit-f set dhcp gateway lan",
                "einheit-f set dhcp static-only lan off"}));
  EXPECT_EQ(back->document, std::string(kServing));
}

TEST(EditDhcp, WhatAFormCannotMeanIsRefusedInItsOwnWords) {
  auto no_range = EditSystem(
      kBare, {{"op", "dhcp"}, {"zone", "lan"}, {"ranges", ""}}, NoMac);
  ASSERT_FALSE(no_range.has_value());
  EXPECT_TRUE(Has(no_range.error(), "needs a range"));
  auto half = EditSystem(
      kBare, {{"op", "dhcp"}, {"zone", "lan"},
              {"ranges", "10.9.0.100-10.9.0.150"}, {"options", "66"}},
      NoMac);
  ASSERT_FALSE(half.has_value());
  EXPECT_TRUE(Has(half.error(), "a number and its value"));
  auto words = EditSystem(
      kBare, {{"op", "dhcp"}, {"zone", "lan"},
              {"ranges", "10.9.0.100-10.9.0.150"}, {"dns", "resolver"}},
      NoMac);
  ASSERT_FALSE(words.has_value());
  EXPECT_TRUE(Has(words.error(), "not an IPv4 address"));
  EXPECT_FALSE(
      EditSystem(kBare, {{"op", "dhcp"}, {"ranges", "a-b"}}, NoMac)
          .has_value());
}

TEST(EditReservation, ALeaseBecomesAReservationInTheServerOfItsSegment) {
  const auto edit = EditSystem(
      kServing, {{"op", "reservation"}, {"mac", "AA:BB:CC:DD:EE:07"},
                 {"address", "10.9.0.60"}, {"hostname", "alpha"},
                 {"was", ""}},
      NoMac);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_EQ(edit->cli,
            std::vector<std::string>{
                "einheit-f set reservation aa:bb:cc:dd:ee:07 10.9.0.60 "
                "alpha"});
  const auto cfg = sc::ParseSystemConfigString(edit->document);
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(cfg->FindDhcp("lan")->reservations.size(), 3u);

  auto off_net = EditSystem(
      kServing, {{"op", "reservation"}, {"mac", "aa:bb:cc:dd:ee:07"},
                 {"address", "10.99.0.60"}},
      NoMac);
  ASSERT_FALSE(off_net.has_value());
  EXPECT_TRUE(Has(off_net.error(), "on no segment a DHCP server here"));
  EXPECT_FALSE(EditSystem(kServing,
                          {{"op", "reservation"}, {"mac", "nope"},
                           {"address", "10.9.0.60"}},
                          NoMac)
                   .has_value());
  EXPECT_FALSE(EditSystem(kServing,
                          {{"op", "reservation"},
                           {"mac", "aa:bb:cc:dd:ee:07"},
                           {"address", "10.9.0.60"},
                           {"hostname", "not a name"}},
                          NoMac)
                   .has_value());
}

TEST(EditReservation, AChangedMacOrARemovedNameRewritesTheEntry) {
  // A new MAC for the same entry: the old one goes.
  auto moved = EditSystem(
      kServing, {{"op", "reservation"}, {"mac", "aa:bb:cc:dd:ee:99"},
                 {"address", "10.9.0.50"}, {"hostname", "bench-1"},
                 {"was", "aa:bb:cc:dd:ee:01"}},
      NoMac);
  ASSERT_TRUE(moved.has_value()) << moved.error();
  EXPECT_EQ(moved->cli,
            (std::vector<std::string>{
                "einheit-f no reservation aa:bb:cc:dd:ee:01",
                "einheit-f set reservation aa:bb:cc:dd:ee:99 10.9.0.50 "
                "bench-1"}));
  auto cfg = sc::ParseSystemConfigString(moved->document);
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(cfg->FindDhcp("lan")->reservations.size(), 2u);
  EXPECT_FALSE(sc::Validate(*cfg).HasErrors());

  // The name taken away: the edit in place would keep it.
  auto unnamed = EditSystem(
      kServing, {{"op", "reservation"}, {"mac", "aa:bb:cc:dd:ee:01"},
                 {"address", "10.9.0.50"}, {"hostname", ""},
                 {"was", "aa:bb:cc:dd:ee:01"}},
      NoMac);
  ASSERT_TRUE(unnamed.has_value()) << unnamed.error();
  cfg = sc::ParseSystemConfigString(unnamed->document);
  ASSERT_TRUE(cfg.has_value());
  for (const auto& r : cfg->FindDhcp("lan")->reservations) {
    if (r.mac == "aa:bb:cc:dd:ee:01") EXPECT_TRUE(r.hostname.empty());
  }

  // Only the address: one command, the entry edited where it is.
  auto readdressed = EditSystem(
      kServing, {{"op", "reservation"}, {"mac", "aa:bb:cc:dd:ee:01"},
                 {"address", "10.9.0.55"}, {"hostname", "bench-1"},
                 {"was", "aa:bb:cc:dd:ee:01"}},
      NoMac);
  ASSERT_TRUE(readdressed.has_value()) << readdressed.error();
  EXPECT_EQ(readdressed->cli.size(), 1u);

  auto gone = EditSystem(
      kServing, {{"op", "reservation_off"}, {"mac", "aa:bb:cc:dd:ee:02"}},
      NoMac);
  ASSERT_TRUE(gone.has_value()) << gone.error();
  EXPECT_EQ(gone->cli, std::vector<std::string>{
                           "einheit-f no reservation aa:bb:cc:dd:ee:02"});
  EXPECT_FALSE(EditSystem(kServing,
                          {{"op", "reservation_off"},
                           {"mac", "aa:bb:cc:dd:ee:77"}},
                          NoMac)
                   .has_value());
}

// -- the feature switch ----------------------------------------------------

auto Box(const std::string& yaml) -> sc::FeatureSet {
  return sc::ParseFeatures(yaml, "/etc/f/features.yaml");
}

TEST(GateDhcp, WithDhcpOffThePageIsNotFoundAndItsEditsAreRefused) {
  const sc::FeatureSet all;
  EXPECT_FALSE(GateRoute("/network/dhcp", true, "", all).has_value());
  EXPECT_FALSE(GateRoute("/network/edit", false, "dhcp", all).has_value());
  EXPECT_TRUE(ConsoleAllows("network.dhcp", all));

  const auto box = Box("features:\n  dhcp: off\n");
  for (const char* path :
       {"/network/dhcp", "/traffic/leases", "/traffic/leases/rows",
        "/traffic/leases/inspect", "/traffic/leases/history",
        "/traffic/leases/events"}) {
    const auto no = GateRoute(path, true, "", box);
    ASSERT_TRUE(no.has_value()) << path;
    EXPECT_EQ(no->status, 404) << path;
    EXPECT_TRUE(no->page) << path;
  }
  for (const char* op :
       {"dhcp", "dhcp_off", "reservation", "reservation_off"}) {
    const auto no = GateRoute("/network/edit", false, op, box);
    ASSERT_TRUE(no.has_value()) << op;
    EXPECT_EQ(no->status, 403) << op;
    EXPECT_NE(no->why.find("features.yaml"), std::string::npos) << no->why;
  }
  EXPECT_FALSE(ConsoleAllows("network.dhcp", box));
  EXPECT_FALSE(ConsoleAllows("traffic.leases", box));
  EXPECT_TRUE(ConsoleAllows("traffic.leases", all));
  // Nothing else goes with it.
  EXPECT_FALSE(GateRoute("/network/edit", false, "address", box));
  EXPECT_FALSE(GateRoute("/network/interfaces", true, "", box));
  EXPECT_FALSE(GateRoute("/network/review", true, "", box));
}

}  // namespace
}  // namespace einheit::adapters::fw
