/// @file test_ui_policy_forwards.cc
/// @brief Port forwards as the console lists and edits them: the pair
/// `set forward` writes read back out of a policy, the form, the edits
/// through the candidate, and the zone a target lives in.

#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/feature_gate.h"
#include "adapters/fw/policy_forwards.h"
#include "adapters/fw/views.h"
#include "adapters/fw/zone_holding.h"
#include "f/policy/edit.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/parse.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace policy = ::f::policy;
namespace sc = ::f::sysconfig;

constexpr const char* kPolicy =
    "zone wan = [wan0]\n"
    "zone lan = [lan0]\n"
    "zone dmz = [dmz0]\n"
    "\n"
    "@xdp(wan)\n"
    "count wan_total\n"
    "allow if conntrack(pkt).state in [established, related]\n"
    "default drop\n"
    "\n"
    "@xdp(lan)\n"
    "masquerade\n"
    "redirect to wan\n"
    "\n"
    "@xdp(dmz)\n"
    "default drop\n";

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

auto Spec(const std::string& proto, int port, const std::string& ip,
          int target_port, const std::string& inside,
          const std::string& from = "") -> policy::ForwardSpec {
  policy::ForwardSpec s;
  s.proto = proto;
  s.port = port;
  s.target_ip = ip;
  s.target_port = target_port;
  s.inside_zone = inside;
  s.from = from;
  return s;
}

// A policy with the forwards `set forward` writes, as it writes them.
auto With(std::string doc,
          const std::vector<policy::ForwardSpec>& specs,
          const std::string& zone = "wan") -> std::string {
  for (const auto& s : specs) {
    auto out = policy::AddForward(doc, zone, s);
    EXPECT_TRUE(out.has_value()) << out.error();
    if (out) doc = out->document;
  }
  return doc;
}

TEST(ReadForwards, FindsThePairsSetForwardWrites) {
  const auto doc = With(
      kPolicy, {Spec("tcp", 80, "10.10.0.20", 8080, "lan"),
                Spec("udp", 5060, "10.20.0.5", 5060, "dmz",
                     "203.0.113.0/24")});
  const auto got = ReadForwards(doc);
  ASSERT_EQ(got.size(), 2U);
  // Policy order: the one added last stands first.
  const auto& sip = got[0];
  EXPECT_EQ(sip.zone, "wan");
  EXPECT_EQ(sip.proto, "udp");
  EXPECT_EQ(sip.port, 5060);
  EXPECT_EQ(sip.target_ip, "10.20.0.5");
  EXPECT_EQ(sip.target_port, 5060);
  EXPECT_EQ(sip.inside_zone, "dmz");
  EXPECT_EQ(sip.from, "203.0.113.0/24");
  EXPECT_TRUE(sip.whole) << sip.problem;
  const auto& web = got[1];
  EXPECT_EQ(web.proto, "tcp");
  EXPECT_EQ(web.port, 80);
  EXPECT_EQ(web.target_port, 8080);
  EXPECT_EQ(web.inside_zone, "lan");
  EXPECT_EQ(web.from, "");
  EXPECT_TRUE(web.whole);
  EXPECT_GT(web.line, sip.line);
  // A source that is one address is `==`, and is read back too.
  const auto one = ReadForwards(
      With(kPolicy, {Spec("tcp", 22, "10.10.0.9", 22, "lan",
                          "198.51.100.7")}));
  ASSERT_EQ(one.size(), 1U);
  EXPECT_EQ(one[0].from, "198.51.100.7");
  EXPECT_TRUE(one[0].whole);
  EXPECT_TRUE(ReadForwards(kPolicy).empty());
  EXPECT_TRUE(ReadForwards("").empty());
}

TEST(ReadForwards, APairThatIsNotOneSaysWhatIsWrongWithIt) {
  // No redirect: the rewrite happens and nothing emits the frame.
  std::string doc = kPolicy;
  const std::string at = "count wan_total\n";
  doc.insert(doc.find(at) + at.size(),
             "dnat to 10.10.0.20:8080 if pkt.proto == tcp and "
             "pkt.dst_port == 80\n");
  auto got = ReadForwards(doc);
  ASSERT_EQ(got.size(), 1U);
  EXPECT_FALSE(got[0].whole);
  EXPECT_TRUE(Has(got[0].problem, "no redirect follows it"));
  EXPECT_EQ(got[0].proto, "tcp");
  // A redirect with a wider guard: untranslated frames get inside.
  doc.insert(doc.find("allow if conntrack"),
             "redirect to lan if pkt.proto == tcp\n");
  got = ReadForwards(doc);
  ASSERT_EQ(got.size(), 1U);
  EXPECT_FALSE(got[0].whole);
  EXPECT_TRUE(Has(got[0].problem, "another guard"));
  EXPECT_EQ(got[0].inside_zone, "lan");
  // A guard the form does not hold is listed as its text.
  std::string odd = kPolicy;
  odd.insert(odd.find(at) + at.size(),
             "dnat to 10.10.0.20:8080 if pkt.proto == tcp and "
             "pkt.dst_port in [80, 81]\n"
             "redirect to lan if pkt.proto == tcp and pkt.dst_port in "
             "[80, 81]\n");
  got = ReadForwards(odd);
  ASSERT_EQ(got.size(), 1U);
  EXPECT_FALSE(got[0].whole);
  EXPECT_EQ(got[0].proto, "");
  EXPECT_TRUE(Has(got[0].problem, "more than a protocol, a port"));
  EXPECT_TRUE(Has(got[0].text, "pkt.dst_port in [80, 81]"));
  // And a dnat with no guard at all.
  std::string bare = kPolicy;
  bare.insert(bare.find(at) + at.size(), "dnat to 10.10.0.20:8080\n");
  got = ReadForwards(bare);
  ASSERT_EQ(got.size(), 1U);
  EXPECT_TRUE(Has(got[0].problem, "no guard"));
}

TEST(ForwardForm, IsReadAsTheCliReadsItsWords) {
  const auto ask = ForwardFromForm({{"zone", "wan"},
                                    {"proto", "tcp"},
                                    {"port", "80"},
                                    {"target", " 10.10.0.20 "},
                                    {"target_port", "8080"},
                                    {"from", "10.1.0.0/16"}});
  ASSERT_TRUE(ask.has_value()) << ask.error();
  EXPECT_EQ(ask->zone, "wan");
  EXPECT_EQ(ask->spec.proto, "tcp");
  EXPECT_EQ(ask->spec.port, 80);
  EXPECT_EQ(ask->spec.target_ip, "10.10.0.20");
  EXPECT_EQ(ask->spec.target_port, 8080);
  EXPECT_EQ(ask->spec.from, "10.1.0.0/16");
  EXPECT_EQ(ask->was_proto, "");
  // The inside zone is never the form's to say.
  EXPECT_EQ(ask->spec.inside_zone, "");
  // An empty target port is the port it arrived on; `ip:port` in one
  // field is what the CLI takes; a number may be sent as one.
  const auto same = ForwardFromForm(
      {{"zone", "wan"}, {"proto", "udp"}, {"port", 53},
       {"target", "10.10.0.2"}});
  ASSERT_TRUE(same.has_value()) << same.error();
  EXPECT_EQ(same->spec.target_port, 53);
  const auto joined = ForwardFromForm(
      {{"zone", "wan"}, {"proto", "tcp"}, {"port", "80"},
       {"target", "10.10.0.20:8080"}});
  ASSERT_TRUE(joined.has_value()) << joined.error();
  EXPECT_EQ(joined->spec.target_ip, "10.10.0.20");
  EXPECT_EQ(joined->spec.target_port, 8080);
  // A change names the forward it replaces.
  const auto change = ForwardFromForm(
      {{"zone", "wan"}, {"proto", "tcp"}, {"port", "81"},
       {"target", "10.10.0.20"}, {"was_proto", "tcp"},
       {"was_port", 80}});
  ASSERT_TRUE(change.has_value()) << change.error();
  EXPECT_EQ(change->was_proto, "tcp");
  EXPECT_EQ(change->was_port, 80);
}

TEST(ForwardForm, WhatIsNotAForwardIsRefusedInPlainWords) {
  const json good = {{"zone", "wan"}, {"proto", "tcp"}, {"port", "80"},
                     {"target", "10.10.0.20"}, {"target_port", "8080"}};
  const auto with = [&good](const char* key, const json& value) {
    auto form = good;
    form[key] = value;
    return ForwardFromForm(form);
  };
  for (const auto& [key, value, why] :
       std::vector<std::tuple<const char*, json, const char*>>{
           {"zone", "", "which zone"},
           {"proto", "icmp", "a port forward is tcp or udp"},
           {"proto", "", "a port forward is tcp or udp"},
           {"port", "", "which port"},
           {"port", "0", "outside 1-65535"},
           {"port", "65536", "outside 1-65535"},
           {"port", "http", "is not a port number"},
           {"port", "80; reboot", "is not a port number"},
           {"target_port", "99999", "outside 1-65535"},
           {"target", "", "is not an IPv4 address"},
           {"target", "rig.lab.example", "is not an IPv4 address"},
           {"target", "2001:db8::20", "is not an IPv4 address"},
           {"target", "10.10.0.20\ndefault allow",
            "is not an IPv4 address"},
           {"from", "the office", "is not an IPv4 address or prefix"},
           {"from", "10.1.0.0/33", "is not an IPv4 address or prefix"},
           {"from", "10.1.0.0/16 or true",
            "is not an IPv4 address or prefix"},
           {"was_proto", "icmp", "which forward is being changed"},
           {"was_port", "80", "which forward is being changed"}}) {
    const auto got = with(key, value);
    ASSERT_FALSE(got.has_value()) << key << "=" << value.dump();
    EXPECT_TRUE(Has(got.error(), why)) << got.error();
  }
}

TEST(ForwardForm, ARangeOfPortsIsRefusedWithWhyFwlCannotForwardOne) {
  for (const char* range : {"8000-8010", "8000:8010", "8000..8010",
                            "80,443"}) {
    const auto got = ForwardFromForm(
        {{"zone", "wan"}, {"proto", "tcp"}, {"port", range},
         {"target", "10.10.0.20"}});
    ASSERT_FALSE(got.has_value()) << range;
    EXPECT_TRUE(Has(got.error(), "is not one port")) << got.error();
    EXPECT_TRUE(Has(got.error(), "names a single target port"))
        << got.error();
    EXPECT_TRUE(Has(got.error(), "Add a forward for each port"));
  }
  const auto target = ForwardFromForm(
      {{"zone", "wan"}, {"proto", "tcp"}, {"port", "8000"},
       {"target", "10.10.0.20"}, {"target_port", "8000-8010"}});
  ASSERT_FALSE(target.has_value());
  EXPECT_TRUE(Has(target.error(), "target port"));
}

TEST(SetForward, WritesWhatSetForwardWrites) {
  ForwardAsk ask;
  ask.zone = "wan";
  ask.spec = Spec("tcp", 80, "10.10.0.20", 8080, "lan");
  const auto edit = SetForward(kPolicy, ask);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  const auto cli = policy::AddForward(kPolicy, "wan", ask.spec);
  ASSERT_TRUE(cli.has_value());
  EXPECT_EQ(edit->document, cli->document);
  EXPECT_EQ(edit->summary,
            "add forward in wan: tcp/80 -> 10.10.0.20:8080 in lan");
  EXPECT_TRUE(Has(
      edit->document,
      "dnat to 10.10.0.20:8080 if pkt.proto == tcp and pkt.dst_port == "
      "80\nredirect to lan if pkt.proto == tcp and pkt.dst_port == 80\n"));
  // What the edit refuses, in its words.
  const auto twice = SetForward(edit->document, ask);
  ASSERT_FALSE(twice.has_value());
  EXPECT_TRUE(Has(twice.error(), "already forwards tcp/80"));
  ask.spec.inside_zone = "wan";
  EXPECT_FALSE(SetForward(kPolicy, ask).has_value());
  ask.spec.inside_zone = "";
  const auto nowhere = SetForward(kPolicy, ask);
  ASSERT_FALSE(nowhere.has_value());
  EXPECT_TRUE(Has(nowhere.error(), "no inside zone"));
  ask.spec.inside_zone = "lan";
  ask.zone = "nope";
  EXPECT_FALSE(SetForward(kPolicy, ask).has_value());
}

TEST(SetForward, AChangeReplacesThePairInOneEdit) {
  const auto doc =
      With(kPolicy, {Spec("tcp", 80, "10.10.0.20", 8080, "lan")});
  ForwardAsk ask;
  ask.zone = "wan";
  ask.was_proto = "tcp";
  ask.was_port = 80;
  // Another target and a source, the port as it was.
  ask.spec = Spec("tcp", 80, "10.10.0.21", 80, "lan", "10.1.0.0/16");
  const auto edit = SetForward(doc, ask);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_FALSE(Has(edit->document, "10.10.0.20"));
  const auto got = ReadForwards(edit->document);
  ASSERT_EQ(got.size(), 1U);
  EXPECT_EQ(got[0].target_ip, "10.10.0.21");
  EXPECT_EQ(got[0].from, "10.1.0.0/16");
  EXPECT_TRUE(got[0].whole);
  EXPECT_EQ(edit->summary,
            "change forward in wan: tcp/80 is now tcp/80 -> "
            "10.10.0.21:80 in lan from 10.1.0.0/16");
  // The old pair's own comment went with it: one comment, the new one.
  EXPECT_FALSE(Has(edit->document, "-> 10.10.0.20:8080 in lan"));
  EXPECT_TRUE(Has(edit->document,
                  "# tcp/80 on this zone -> 10.10.0.21:80 in lan\n"));
  // Another port: the old one is gone, the new one is there.
  ask.spec = Spec("tcp", 8443, "10.10.0.20", 443, "lan");
  const auto moved = SetForward(doc, ask);
  ASSERT_TRUE(moved.has_value()) << moved.error();
  const auto after = ReadForwards(moved->document);
  ASSERT_EQ(after.size(), 1U);
  EXPECT_EQ(after[0].port, 8443);
  // Nothing differs: said, not saved.
  ask.spec = Spec("tcp", 80, "10.10.0.20", 8080, "lan");
  const auto same = SetForward(doc, ask);
  ASSERT_FALSE(same.has_value());
  EXPECT_TRUE(Has(same.error(), "nothing to change"));
  // A forward that is not there cannot be changed.
  ask.was_port = 81;
  const auto none = SetForward(doc, ask);
  ASSERT_FALSE(none.has_value());
  EXPECT_TRUE(Has(none.error(), "forwards nothing on tcp/81"));
}

TEST(DropForward, TakesBothHalvesAndItsOwnCommentAndNothingElse) {
  const auto doc =
      With(kPolicy, {Spec("tcp", 80, "10.10.0.20", 8080, "lan"),
                     Spec("tcp", 8080, "10.10.0.21", 8080, "lan")});
  const auto edit = DropForward(doc, "wan", "tcp", 80);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_EQ(edit->summary, "remove forward from wan: tcp/80");
  // Port 80 is not the start of port 8080: that forward stays whole.
  const auto left = ReadForwards(edit->document);
  ASSERT_EQ(left.size(), 1U);
  EXPECT_EQ(left[0].port, 8080);
  EXPECT_TRUE(left[0].whole);
  EXPECT_TRUE(Has(edit->document, "# tcp/8080 on this zone"));
  EXPECT_FALSE(Has(edit->document, "# tcp/80 on this zone"));
  // With both gone nothing of them is left, and no stack of empty
  // lines marks where they stood: at most the one that parts a block's
  // statements.
  const auto both = DropForward(edit->document, "wan", "tcp", 8080);
  ASSERT_TRUE(both.has_value()) << both.error();
  EXPECT_TRUE(ReadForwards(both->document).empty());
  EXPECT_FALSE(Has(both->document, "on this zone"));
  EXPECT_FALSE(Has(both->document, "\n\n\n"));
  std::string spaced = kPolicy;
  spaced.insert(spaced.find("allow if conntrack"), "\n");
  EXPECT_EQ(both->document, spaced);
  // Adding and removing again changes nothing more: it does not grow.
  const auto again = DropForward(
      With(both->document, {Spec("tcp", 80, "10.10.0.20", 8080, "lan")}),
      "wan", "tcp", 80);
  ASSERT_TRUE(again.has_value());
  EXPECT_EQ(again->document, both->document);
  // A comment somebody wrote above the pair is theirs.
  std::string noted = doc;
  const std::string own = "# tcp/80 on this zone -> 10.10.0.20:8080 in lan";
  noted.replace(noted.find(own), own.size(),
                "# The rig's web UI, for the office.");
  const auto kept = DropForward(noted, "wan", "tcp", 80);
  ASSERT_TRUE(kept.has_value());
  EXPECT_TRUE(Has(kept->document, "# The rig's web UI, for the office."));
  const auto none = DropForward(kPolicy, "wan", "tcp", 80);
  ASSERT_FALSE(none.has_value());
  EXPECT_TRUE(Has(none.error(), "forwards nothing on tcp/80"));
}

TEST(ForwardsView, ListsByZoneAndSaysWhatTheCandidateChanges) {
  const auto loaded =
      With(kPolicy, {Spec("tcp", 80, "10.10.0.20", 8080, "lan"),
                     Spec("tcp", 22, "10.10.0.9", 22, "lan")});
  // The candidate: 80 goes elsewhere, 22 is removed, 443 is new on
  // wan and 25 on dmz.
  auto cand = DropForward(loaded, "wan", "tcp", 22)->document;
  ForwardAsk change;
  change.zone = "wan";
  change.was_proto = "tcp";
  change.was_port = 80;
  change.spec = Spec("tcp", 80, "10.10.0.21", 8080, "lan");
  cand = SetForward(cand, change)->document;
  cand = With(cand, {Spec("tcp", 443, "10.20.0.5", 443, "dmz")});
  cand = With(cand, {Spec("tcp", 25, "10.10.0.25", 25, "lan")}, "dmz");
  const auto v = ForwardsView(cand, loaded);
  EXPECT_EQ(v["count"], 3);
  // Every zone with a block is there, with or without forwards.
  ASSERT_EQ(v["zones"].size(), 3U);
  EXPECT_EQ(v["zones"][0]["zone"], "wan");
  EXPECT_EQ(v["zones"][1]["zone"], "lan");
  EXPECT_EQ(v["zones"][1]["count"], 0);
  EXPECT_EQ(v["zones"][2]["zone"], "dmz");
  const auto& wan = v["zones"][0]["forwards"];
  ASSERT_EQ(wan.size(), 2U);
  EXPECT_EQ(wan[0]["what"], "tcp/443");
  EXPECT_EQ(wan[0]["state"], "new");
  EXPECT_EQ(wan[0]["target"], "10.20.0.5:443");
  EXPECT_EQ(wan[0]["inside"], "dmz");
  EXPECT_EQ(wan[0]["from_text"], "anyone");
  EXPECT_EQ(wan[1]["what"], "tcp/80");
  EXPECT_EQ(wan[1]["state"], "changed");
  EXPECT_EQ(wan[1]["target"], "10.10.0.21:8080");
  EXPECT_TRUE(wan[1]["whole"].get<bool>());
  // What the sheet opens with.
  const auto form = json::parse(wan[1]["form"].get<std::string>());
  EXPECT_EQ(form, (json{{"zone", "wan"}, {"proto", "tcp"}, {"port", 80},
                        {"target", "10.10.0.21"}, {"target_port", 8080},
                        {"from", ""}, {"was_proto", "tcp"},
                        {"was_port", 80}, {"hairpin", false},
                        {"hairpin_public", ""}}));
  EXPECT_EQ(v["zones"][2]["forwards"][0]["what"], "tcp/25");
  ASSERT_EQ(v["removed"].size(), 1U);
  EXPECT_EQ(v["removed"][0], (json{{"zone", "wan"}, {"what", "tcp/22"}}));
  // Nothing changed: no row is marked and nothing is removed.
  const auto same = ForwardsView(loaded, loaded);
  EXPECT_EQ(same["zones"][0]["forwards"][0]["state"], "");
  EXPECT_TRUE(same["removed"].empty());
}

constexpr const char* kSystem =
    "addressing: f\n"
    "zones:\n  wan:\n    ipv6: off\n  lan:\n    ipv6: off\n"
    "  dmz:\n    ipv6: off\n"
    "interfaces:\n"
    "  wan0:\n    mac: \"02:00:00:00:00:10\"\n    address: dhcp\n"
    "    zone: wan\n"
    "  lan0:\n    mac: \"02:00:00:00:00:11\"\n    address: 10.10.0.1/24\n"
    "    zone: lan\n"
    "  dmz0:\n    mac: \"02:00:00:00:00:12\"\n    address: 10.20.0.1/24\n"
    "    zone: dmz\n"
    "services: {}\n";

TEST(ZoneHolding, TheSystemConfigurationSaysWhichZoneATargetIsIn) {
  const auto cfg = sc::ParseSystemConfigString(kSystem);
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(ZoneHolding(*cfg, "10.10.0.20").value_or("?"), "lan");
  EXPECT_EQ(ZoneHolding(*cfg, "10.20.0.5").value_or("?"), "dmz");
  const auto nowhere = ZoneHolding(*cfg, "192.0.2.9");
  ASSERT_FALSE(nowhere.has_value());
  EXPECT_TRUE(Has(nowhere.error(), "not in the subnet of any zone"));
  // A DHCP port's network is not known to the model.
  EXPECT_FALSE(ZoneHolding(*cfg, "198.51.100.4").has_value());
  const auto junk = ZoneHolding(*cfg, "lan");
  ASSERT_FALSE(junk.has_value());
  EXPECT_TRUE(Has(junk.error(), "is not an IPv4 address"));
}

TEST(ZoneHolding, AHairpinsAddressesAreTheBoxsOwn) {
  const auto cfg = sc::ParseSystemConfigString(kSystem);
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(BoxAddressIn(*cfg, "lan").value_or("?"), "10.10.0.1");
  // The uplink is DHCP: its address is not the model's to know.
  const auto wan = BoxAddressIn(*cfg, "wan");
  ASSERT_FALSE(wan.has_value());
  EXPECT_TRUE(Has(wan.error(), "no static IPv4 address in zone wan"));
  const auto named = HairpinAddresses(*cfg, "wan", "dmz", "198.51.100.9");
  ASSERT_TRUE(named.has_value()) << named.error();
  const std::pair<std::string, std::string> want("198.51.100.9",
                                                 "10.20.0.1");
  EXPECT_EQ(*named, want);
  const auto unnamed = HairpinAddresses(*cfg, "wan", "dmz", "");
  ASSERT_FALSE(unnamed.has_value());
  EXPECT_TRUE(Has(unnamed.error(), "name the address the forward is "
                                   "reached by"));
  EXPECT_FALSE(HairpinAddresses(*cfg, "wan", "dmz", "wan0").has_value());
  // A forward on the LAN, its hairpin in the DMZ: both the box's.
  const auto both = HairpinAddresses(*cfg, "lan", "dmz", "");
  ASSERT_TRUE(both.has_value()) << both.error();
  EXPECT_EQ(both->first, "10.10.0.1");
}

TEST(ForwardsHairpin, IsPartOfItsForwardEverywhere) {
  auto spec = Spec("tcp", 443, "10.20.0.5", 443, "dmz");
  spec.hairpin_public = "198.51.100.9";
  spec.hairpin_source = "10.20.0.1";
  const auto doc = With(kPolicy, {spec});
  // One forward, not a second one with a strange guard in the DMZ.
  const auto all = ReadForwards(doc);
  ASSERT_EQ(all.size(), 1U);
  EXPECT_TRUE(all[0].whole);
  EXPECT_EQ(all[0].hairpin, "198.51.100.9");
  EXPECT_EQ(all[0].hairpin_source, "10.20.0.1");
  const auto v = ForwardsView(doc, kPolicy);
  const auto row = v["zones"][0]["forwards"][0];
  EXPECT_EQ(row["hairpin_text"],
            "dmz reaches it by 198.51.100.9 too (the server sees 10.20.0.1)");
  EXPECT_EQ(v["count"], 1);
  const auto form = json::parse(row["form"].get<std::string>());
  EXPECT_EQ(form["hairpin"], true);
  EXPECT_EQ(form["hairpin_public"], "198.51.100.9");
  // The form: the box, or a named address.
  auto ask = ForwardFromForm({{"zone", "wan"}, {"proto", "tcp"},
                              {"port", "443"}, {"target", "10.20.0.5"},
                              {"hairpin", "on"}});
  ASSERT_TRUE(ask.has_value()) << ask.error();
  EXPECT_TRUE(ask->hairpin);
  EXPECT_EQ(ask->hairpin_public, "");
  EXPECT_FALSE(ForwardFromForm({{"zone", "wan"}, {"proto", "tcp"},
                                {"port", "443"}, {"target", "10.20.0.5"},
                                {"hairpin", "on"},
                                {"hairpin_public", "wan0"}})
                   .has_value());
  // Unchanged is said; taking the hairpin away is a change; removing
  // the forward takes it.
  ask->spec.inside_zone = "dmz";
  ask->was_proto = "tcp";
  ask->was_port = 443;
  ask->spec.hairpin_public = "198.51.100.9";
  ask->spec.hairpin_source = "10.20.0.1";
  const auto same = SetForward(doc, *ask);
  ASSERT_FALSE(same.has_value());
  EXPECT_TRUE(Has(same.error(), "nothing to change"));
  ask->spec.hairpin_public.clear();
  ask->spec.hairpin_source.clear();
  // The statements, blank lines aside.
  const auto statements = [](const std::string& text) {
    std::vector<std::string> out;
    const auto view = policy::ReadPolicy(text);
    for (const auto& z : view.zones) {
      for (const auto* st : view.InZone(z)) out.push_back(st->text);
    }
    return out;
  };
  const auto plain = SetForward(doc, *ask);
  ASSERT_TRUE(plain.has_value()) << plain.error();
  EXPECT_EQ(statements(plain->document),
            statements(With(kPolicy, {Spec("tcp", 443, "10.20.0.5", 443,
                                            "dmz")})));
  const auto gone = DropForward(doc, "wan", "tcp", 443);
  ASSERT_TRUE(gone.has_value()) << gone.error();
  EXPECT_EQ(statements(gone->document), statements(kPolicy));
  EXPECT_FALSE(Has(gone->document, "hairpin"));
}

TEST(GateForwards, ThePageAndItsEditHangOnTwoFeatures) {
  const sc::FeatureSet all;
  EXPECT_TRUE(ConsoleAllows("policy.forwards", all));
  EXPECT_FALSE(GateRoute("/policy/forwards", true, "", all).has_value());
  EXPECT_FALSE(
      GateRoute("/policy/forwards/edit", false, "", all).has_value());
  for (const char* yaml : {"features:\n  forwards: off\n",
                           "features:\n  policy-edit: off\n"}) {
    const auto box = sc::ParseFeatures(yaml, "/etc/f/features.yaml");
    EXPECT_FALSE(ConsoleAllows("policy.forwards", box)) << yaml;
    EXPECT_FALSE(ConsoleAllows("forward-sheet", box)) << yaml;
    const auto page = GateRoute("/policy/forwards", true, "", box);
    ASSERT_TRUE(page.has_value()) << yaml;
    EXPECT_EQ(page->status, 404);
    EXPECT_TRUE(page->page);
    const auto post = GateRoute("/policy/forwards/edit", false, "", box);
    ASSERT_TRUE(post.has_value()) << yaml;
    EXPECT_EQ(post->status, 403);
    EXPECT_TRUE(Has(post->why, "features.yaml")) << post->why;
  }
  // With forwards off the rest of the policy is still edited.
  const auto box =
      sc::ParseFeatures("features:\n  forwards: off\n", "/etc/f/f.yaml");
  EXPECT_FALSE(GateRoute("/policy/rules", true, "", box).has_value());
}

}  // namespace
}  // namespace einheit::adapters::fw
