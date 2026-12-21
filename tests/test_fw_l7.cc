/// @file test_fw_l7.cc
/// @brief Filtering by name in `einheit-f` (LAYER7_REDESIGN.md § 7):
/// `set rule ... tls.sni ...`, `show l7`, `show l7 flows`, `set l7`, and
/// `show verdict ... sni <name>`; the words, the FWL they write, and
/// what each answer puts on the screen.
///
/// The screens are held to the facts a careless renderer would spell
/// alike: off is not idle, a stale heartbeat is not up, a held
/// connection without a name is not one decided.

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/adapter.h"
#include "adapters/fw/policy_builder.h"
#include "adapters/fw/policy_verdict.h"
#include "adapters/fw/transport.h"
#include "adapters/fw/verbs.h"
#include "einheit/cli/command_tree.h"
#include "einheit/cli/protocol/envelope.h"
#include "einheit/cli/render/table.h"
#include "einheit/cli/render/terminal_caps.h"
#include "support/command_spec.h"

namespace {

using json = nlohmann::json;
using std::chrono_literals::operator""s;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace render = cli::render;
namespace fw = einheit::adapters::fw;

auto Has(const std::string& hay, const std::string& needle) -> bool {
  return hay.find(needle) != std::string::npos;
}

// -- the words of `set rule` ------------------------------------------

TEST(L7RuleWords, ASuffixIsTlsOn443UnlessSaidOtherwise) {
  // No protocol: the rule holds TLS on TCP and QUIC (HTTP/3) alike, as
  // the compiler holds a rule on tls.* that names none.
  const auto r = fw::ParseRuleWords(
      {"drop", "tls.sni", "ends_with", ".TikTok.com."});
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_FALSE(r->plain);
  EXPECT_EQ(r->rule.proto, "");
  EXPECT_EQ(r->rule.ports, std::vector<int>{443});
  EXPECT_EQ(r->rule.name_value, ".tiktok.com");
  EXPECT_EQ(fw::RenderRule(r->rule).value(),
            "drop if pkt.dst_port == 443 and tls.sni ends_with "
            "\".tiktok.com\"");
}

TEST(L7RuleWords, TcpOrUdpHoldsTheOne) {
  const auto tcp = fw::ParseRuleWords(
      {"drop", "tcp", "tls.sni", "is", "a.example"});
  ASSERT_TRUE(tcp.has_value()) << tcp.error();
  EXPECT_EQ(fw::RenderRule(tcp->rule).value(),
            "drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni "
            "== \"a.example\"");
  const auto udp = fw::ParseRuleWords(
      {"drop", "udp", "tls.sni", "is", "a.example"});
  ASSERT_TRUE(udp.has_value()) << udp.error();
  EXPECT_EQ(fw::RenderRule(udp->rule).value(),
            "drop if pkt.proto == udp and pkt.dst_port == 443 and tls.sni "
            "== \"a.example\"");
  // The form reads each back as it wrote it.
  for (const auto* text :
       {"drop if pkt.dst_port == 443 and tls.sni == \"a.example\"",
        "drop if pkt.proto == udp and pkt.dst_port == 443 and tls.sni == "
        "\"a.example\""}) {
    const auto back = fw::ParseRule(text);
    ASSERT_TRUE(back.has_value()) << text;
    EXPECT_EQ(fw::RenderRule(*back).value(), text);
    EXPECT_EQ(fw::RuleFromForm(fw::FormFields(*back)).value(), *back);
  }
}

TEST(L7RuleWords, TheHostIsHttpOn80AndPortsAreKept) {
  const auto r =
      fw::ParseRuleWords({"reject", "http.host", "is", "shop.example"});
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->rule.ports, std::vector<int>{80});
  EXPECT_EQ(r->rule.name_op, "==");
  EXPECT_EQ(r->rule.proto, "tcp");
  const auto p = fw::ParseRuleWords(
      {"allow", "tcp", "8443", "tls.sni", "==", "a.example", "from",
       "10.9.0.0/24"});
  ASSERT_TRUE(p.has_value()) << p.error();
  EXPECT_EQ(p->rule.ports, std::vector<int>{8443});
  EXPECT_EQ(fw::RenderRule(p->rule).value(),
            "allow if pkt.proto == tcp and pkt.src_ip in 10.9.0.0/24 and "
            "pkt.dst_port == 8443 and tls.sni == \"a.example\"");
}

TEST(L7RuleWords, ATableOfNames) {
  for (const auto& words :
       {std::vector<std::string>{"drop", "tls.sni", "in", "blocked_names"},
        std::vector<std::string>{"drop", "tls.sni", "in", "table",
                                 "blocked_names"}}) {
    const auto r = fw::ParseRuleWords(words);
    ASSERT_TRUE(r.has_value()) << r.error();
    EXPECT_EQ(fw::RenderRule(r->rule).value(),
              "drop if pkt.dst_port == 443 and tls.sni in blocked_names");
  }
}

TEST(L7RuleWords, WhatANameCannotBeIsRefusedWithWhy) {
  const auto no_dot =
      fw::ParseRuleWords({"drop", "tls.sni", "ends_with", "tiktok.com"});
  ASSERT_FALSE(no_dot.has_value());
  EXPECT_TRUE(Has(no_dot.error(), "starts with a dot")) << no_dot.error();
  EXPECT_TRUE(Has(no_dot.error(), "nottiktok.com")) << no_dot.error();
  const auto icmp =
      fw::ParseRuleWords({"drop", "icmp", "tls.sni", "is", "a.example"});
  ASSERT_FALSE(icmp.has_value());
  EXPECT_TRUE(Has(icmp.error(), "QUIC")) << icmp.error();
  const auto host_udp = fw::ParseRuleWords(
      {"drop", "udp", "80", "http.host", "is", "a.example"});
  ASSERT_FALSE(host_udp.has_value());
  EXPECT_TRUE(Has(host_udp.error(), "TCP")) << host_udp.error();
  const auto count =
      fw::ParseRuleWords({"count", "n", "tls.sni", "is", "a.example"});
  ASSERT_FALSE(count.has_value());
  EXPECT_TRUE(Has(count.error(), "once per connection")) << count.error();
  const auto limit = fw::ParseRuleWords(
      {"drop", "tls.sni", "is", "a.example", "limit", "5"});
  ASSERT_FALSE(limit.has_value());
  const auto op = fw::ParseRuleWords({"drop", "tls.sni", "like", "x"});
  ASSERT_FALSE(op.has_value());
  EXPECT_TRUE(Has(op.error(), "is, ends_with or in")) << op.error();
  const auto twice = fw::ParseRuleWords(
      {"drop", "tls.sni", "is", "a.example", "http.host", "is", "b"});
  ASSERT_FALSE(twice.has_value());
  const auto star =
      fw::ParseRuleWords({"drop", "tls.sni", "is", "*.a.example"});
  ASSERT_FALSE(star.has_value());
  EXPECT_TRUE(Has(star.error(), "table")) << star.error();
  EXPECT_FALSE(fw::ParseRuleWords({"drop", "tls.sni"}).has_value());
}

// -- the builder ------------------------------------------------------

constexpr const char* kPolicy =
    "zone lan = [lan0]\n"
    "zone wan = [wan0]\n"
    "\n"
    "@xdp(lan)\n"
    "allow if conntrack(pkt).state in [established, related] and not l7\n"
    "masquerade\n"
    "drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni "
    "ends_with \".tiktok.com\"\n"
    "drop if pkt.dst_port in [80, 8080] and http.host == \"bad.example\"\n"
    "drop if pkt.proto == udp and pkt.dst_port == 443\n"
    "redirect to wan\n"
    "\n"
    "@xdp(wan)\n"
    "redirect to lan if conntrack(pkt).state in [established, related]\n"
    "drop\n";

TEST(L7Builder, ARuleByNameIsTheFormsAndRoundTrips) {
  const auto r = fw::ParseRule(
      "drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni "
      "ends_with \".tiktok.com\"");
  ASSERT_TRUE(r.has_value());
  EXPECT_EQ(r->name_field, "tls.sni");
  EXPECT_EQ(r->name_op, "ends_with");
  EXPECT_EQ(r->name_value, ".tiktok.com");
  const auto f = fw::FormFields(*r);
  EXPECT_EQ(f["name_field"], "tls.sni");
  EXPECT_EQ(f["name"], ".tiktok.com");
  EXPECT_EQ(fw::RuleFromForm(f).value(), *r);
  // `not l7` is not something the form says: read-only, never broken.
  EXPECT_FALSE(fw::ParseRule("allow if conntrack(pkt).state in "
                             "[established, related] and not l7"));
}

TEST(L7Builder, TheFormDefaultsTheProtocolAndPortByTheField) {
  const auto tls = fw::RuleFromForm({{"action", "drop"},
                                     {"proto", "any"},
                                     {"name_field", "tls.sni"},
                                     {"name_op", "in"},
                                     {"name", "blocked_names"}});
  ASSERT_TRUE(tls.has_value()) << tls.error();
  // `any`: TLS on TCP and QUIC alike.
  EXPECT_EQ(tls->proto, "");
  EXPECT_EQ(tls->ports, std::vector<int>{443});
  const auto http = fw::RuleFromForm({{"action", "drop"},
                                      {"name_field", "http.host"},
                                      {"name_op", "=="},
                                      {"name", "Shop.Example."}});
  ASSERT_TRUE(http.has_value()) << http.error();
  EXPECT_EQ(http->ports, std::vector<int>{80});
  EXPECT_EQ(http->name_value, "shop.example");
  const auto none = fw::RuleFromForm({{"action", "drop"},
                                      {"proto", "tcp"},
                                      {"ports", "22"},
                                      {"name_field", "none"}});
  ASSERT_TRUE(none.has_value());
  EXPECT_TRUE(none->name_field.empty());
  EXPECT_FALSE(fw::RuleFromForm({{"action", "drop"},
                                 {"name_field", "tls.sni"},
                                 {"name_op", "ends_with"},
                                 {"name", "tiktok.com"}})
                   .has_value());
}

TEST(L7Builder, AProxyRuleIsTheFormsAndRoundTrips) {
  // `proxy to <upstream>` (LAYER7_REDESIGN.md § 7: "hand to proxy").
  const auto r = fw::ParseRule(
      "proxy to squid if pkt.proto == tcp and pkt.dst_port == 80 and "
      "http.host ends_with \".example\"");
  ASSERT_TRUE(r.has_value());
  EXPECT_EQ(r->action, "proxy");
  EXPECT_EQ(r->upstream, "squid");
  const auto f = fw::FormFields(*r);
  EXPECT_EQ(f["upstream"], "squid");
  EXPECT_EQ(fw::RuleFromForm(f).value(), *r);
  // The form's `any` is TCP for a proxy.
  const auto whole = fw::RuleFromForm({{"action", "proxy"},
                                       {"upstream", "squid"},
                                       {"proto", "any"},
                                       {"ports", "80, 8080"}});
  ASSERT_TRUE(whole.has_value()) << whole.error();
  EXPECT_EQ(fw::RenderRule(*whole).value(),
            "proxy to squid if pkt.proto == tcp and pkt.dst_port in "
            "[80, 8080]");
  // What a proxy rule cannot be, said with why.
  EXPECT_FALSE(fw::RuleFromForm({{"action", "proxy"},
                                 {"upstream", "squid"},
                                 {"proto", "tcp"}})
                   .has_value());
  EXPECT_FALSE(fw::RuleFromForm({{"action", "proxy"},
                                 {"proto", "tcp"},
                                 {"ports", "80"}})
                   .has_value());
  EXPECT_FALSE(fw::RuleFromForm({{"action", "proxy"},
                                 {"upstream", "squid"},
                                 {"proto", "udp"},
                                 {"ports", "443"}})
                   .has_value());
  // The view lists the declared proxies for the form's list.
  const auto view = fw::BuilderView(
      "upstream squid { address = 10.0.2.5 port = 3128 }\n"
      "upstream envoy {\n  address = 10.0.2.6\n  port = 10000\n}\n"
      "zone lan = [lan0]\n@xdp(lan)\n"
      "proxy to squid if pkt.proto == tcp and pkt.dst_port == 80\n"
      "redirect to wan\n");
  EXPECT_EQ(view["upstreams"], json({"squid", "envoy"}));
  EXPECT_TRUE(view["zones"][0]["rows"][0]["editable"].get<bool>());
}

TEST(L7Builder, AnUpstreamIsDeclaredChangedAndDeleted) {
  const std::string doc =
      "# the policy\n"
      "zone lan = [lan0]\n"
      "@xdp(lan)\n"
      "redirect to wan\n";
  auto add = fw::SetUpstream(doc, "squid", "10.0.2.5", 3128);
  ASSERT_TRUE(add.has_value()) << add.error();
  EXPECT_EQ(add->document,
            "upstream squid { address = 10.0.2.5 port = 3128 }\n\n"
            "# the policy\n"
            "zone lan = [lan0]\n"
            "@xdp(lan)\n"
            "redirect to wan\n");
  EXPECT_EQ(add->summary, "declare upstream squid: 10.0.2.5 port 3128");
  // Changed where it is; one over several lines becomes one line.
  const std::string multi =
      "upstream squid {\n  address = 10.0.2.5\n  port = 3128\n}\n" + doc;
  auto change = fw::SetUpstream(multi, "squid", "2001:db8::5", 8080);
  ASSERT_TRUE(change.has_value()) << change.error();
  EXPECT_EQ(change->document,
            "upstream squid { address = 2001:db8::5 port = 8080 }\n" + doc);
  auto same = fw::SetUpstream(add->document, "squid", "10.0.2.5", 3128);
  ASSERT_TRUE(same.has_value());
  EXPECT_EQ(same->document, add->document);
  EXPECT_FALSE(fw::SetUpstream(doc, "squid", "proxy.example", 3128));
  EXPECT_FALSE(fw::SetUpstream(doc, "squid", "10.0.2.5", 0));
  EXPECT_FALSE(fw::SetUpstream(doc, "9lives", "10.0.2.5", 3128));
  // `mode transparent` is written; a change naming no mode keeps it,
  // `mode proxy_v2` takes it out again.
  auto tp = fw::SetUpstream(doc, "squid", "10.0.2.5", 3129, "transparent");
  ASSERT_TRUE(tp.has_value()) << tp.error();
  EXPECT_TRUE(Has(tp->document, "upstream squid { address = 10.0.2.5 port "
                                "= 3129 mode = transparent }\n"));
  EXPECT_EQ(tp->summary, "declare upstream squid: 10.0.2.5 port 3129 "
                         "transparent");
  const std::string tp_multi =
      "upstream squid {\n  address = 10.0.2.5\n  port = 3129\n"
      "  mode = transparent  # no header\n}\n" + doc;
  auto keep = fw::SetUpstream(tp_multi, "squid", "10.0.2.6", 3129);
  ASSERT_TRUE(keep.has_value()) << keep.error();
  EXPECT_EQ(keep->document, "upstream squid { address = 10.0.2.6 port = "
                            "3129 mode = transparent }\n" + doc);
  auto back = fw::SetUpstream(keep->document, "squid", "10.0.2.6", 3129,
                              "proxy_v2");
  ASSERT_TRUE(back.has_value()) << back.error();
  EXPECT_EQ(back->document,
            "upstream squid { address = 10.0.2.6 port = 3129 }\n" + doc);
  const auto bad_mode =
      fw::SetUpstream(doc, "squid", "10.0.2.5", 3128, "splice");
  ASSERT_FALSE(bad_mode.has_value());
  EXPECT_TRUE(Has(bad_mode.error(), "proxy_v2")) << bad_mode.error();
  // Deleted, unless a rule hands it connections.
  auto gone = fw::RemoveUpstream(add->document, "squid");
  ASSERT_TRUE(gone.has_value()) << gone.error();
  EXPECT_EQ(gone->document, doc);
  const auto used = fw::RemoveUpstream(
      "upstream squid { address = 10.0.2.5 port = 3128 }\n"
      "zone lan = [lan0]\n@xdp(lan)\n"
      "proxy to squid if pkt.proto == tcp and pkt.dst_port == 80\n",
      "squid");
  ASSERT_FALSE(used.has_value());
  EXPECT_TRUE(Has(used.error(), "line 4: proxy to squid")) << used.error();
  EXPECT_FALSE(fw::RemoveUpstream(doc, "squid").has_value());
}

TEST(L7Builder, TheConsoleListsTheProxiesWithWhatUsesThem) {
  const std::string doc =
      "upstream squid { address = 10.0.2.5 port = 3128 }\n"
      "upstream envoy {\n  address = 2001:db8::7  # v6\n  port = 10000\n}\n"
      "upstream local { address = 10.0.2.1 port = 3129 "
      "mode = transparent }\n"
      "upstream odd { address = 10.0.2.9 port = 1 mode = splice }\n"
      "zone lan = [lan0]\n@xdp(lan)\n"
      "# proxy to envoy in a comment is not a use\n"
      "proxy to squid if pkt.proto == tcp and pkt.dst_port == 80\n"
      "proxy to squid if pkt.proto == tcp and pkt.dst_port == 8080\n"
      "redirect to wan\n";
  const auto view = fw::UpstreamsView(doc);
  ASSERT_EQ(view.size(), 4u) << view.dump();
  EXPECT_EQ(view[0]["name"], "squid");
  EXPECT_EQ(view[0]["address"], "10.0.2.5");
  EXPECT_EQ(view[0]["port"], 3128);
  EXPECT_EQ(view[0]["line"], 1);
  EXPECT_EQ(view[0]["uses"], json({11, 12}));
  EXPECT_EQ(view[0]["used"], "line 11, 12");
  EXPECT_TRUE(view[0]["in_use"].get<bool>());
  EXPECT_TRUE(view[0]["editable"].get<bool>());
  EXPECT_EQ(json::parse(view[0]["form"].get<std::string>()),
            json({{"name", "squid"}, {"address", "10.0.2.5"},
                  {"port", 3128}, {"mode", "proxy_v2"}}));
  // Over several lines, a comment beside it: read whole.
  EXPECT_EQ(view[1]["address"], "2001:db8::7");
  EXPECT_EQ(view[1]["port"], 10000);
  EXPECT_FALSE(view[1]["in_use"].get<bool>());
  EXPECT_EQ(view[1]["used"], "no rule");
  // Transparent is the form's too, its mode in the form.
  EXPECT_EQ(view[2]["mode"], "transparent");
  EXPECT_TRUE(view[2]["editable"].get<bool>());
  EXPECT_EQ(json::parse(view[2]["form"].get<std::string>())["mode"],
            "transparent");
  // A mode the form would drop is the editor's.
  EXPECT_EQ(view[3]["mode"], "splice");
  EXPECT_FALSE(view[3]["editable"].get<bool>());
  EXPECT_EQ(fw::BuilderView(doc)["upstream_decls"], view);
}

TEST(L7Builder, TheProxySheetDeclaresChangesAndDeletes) {
  const std::string doc = "zone lan = [lan0]\n@xdp(lan)\nredirect to wan\n";
  auto add = fw::UpstreamFromForm(
      doc, {{"op", "upstream_set"}, {"name", "squid"},
            {"address", "10.0.2.5"}, {"port", "3128"}});
  ASSERT_TRUE(add.has_value()) << add.error();
  EXPECT_EQ(add->document,
            "upstream squid { address = 10.0.2.5 port = 3128 }\n\n" + doc);
  // A second one of the same name is a change, said as one.
  auto twice = fw::UpstreamFromForm(
      add->document, {{"op", "upstream_set"}, {"name", "squid"},
                      {"address", "10.0.2.6"}, {"port", 3128}});
  ASSERT_FALSE(twice.has_value());
  EXPECT_TRUE(Has(twice.error(), "declares upstream squid already (line 1)"))
      << twice.error();
  auto change = fw::UpstreamFromForm(
      add->document, {{"op", "upstream_set"}, {"name", "squid"},
                      {"was", "squid"}, {"address", "10.0.2.6"},
                      {"port", 3129}});
  ASSERT_TRUE(change.has_value()) << change.error();
  EXPECT_TRUE(Has(change->document,
                  "upstream squid { address = 10.0.2.6 port = 3129 }"));
  auto renamed = fw::UpstreamFromForm(
      add->document, {{"op", "upstream_set"}, {"name", "envoy"},
                      {"was", "squid"}, {"address", "10.0.2.6"},
                      {"port", 3129}});
  ASSERT_FALSE(renamed.has_value());
  EXPECT_TRUE(Has(renamed.error(), "a proxy keeps its name"));
  for (const char* port : {"", "0", "65536", "80a", "-1"}) {
    auto bad = fw::UpstreamFromForm(
        doc, {{"op", "upstream_set"}, {"name", "squid"},
              {"address", "10.0.2.5"}, {"port", port}});
    ASSERT_FALSE(bad.has_value()) << port;
    EXPECT_TRUE(Has(bad.error(), "is not a port number")) << bad.error();
  }
  EXPECT_FALSE(fw::UpstreamFromForm(
      doc, {{"op", "upstream_set"}, {"name", "squid"},
            {"address", "proxy.example"}, {"port", 3128}}));
  // The sheet's mode.
  auto tp = fw::UpstreamFromForm(
      change->document, {{"op", "upstream_set"}, {"name", "squid"},
                         {"was", "squid"}, {"address", "10.0.2.6"},
                         {"port", 3129}, {"mode", "transparent"}});
  ASSERT_TRUE(tp.has_value()) << tp.error();
  EXPECT_TRUE(Has(tp->document, "upstream squid { address = 10.0.2.6 port "
                                "= 3129 mode = transparent }"));
  auto gone = fw::UpstreamFromForm(
      change->document, {{"op", "upstream_remove"}, {"name", "squid"}});
  ASSERT_TRUE(gone.has_value()) << gone.error();
  EXPECT_EQ(gone->document, doc);
  EXPECT_FALSE(fw::UpstreamFromForm(doc, {{"op", "what"}}));
}

TEST(L7RuleWords, ProxyToAnUpstream) {
  const auto r = fw::ParseRuleWords({"proxy", "to", "squid", "80"});
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(fw::RenderRule(r->rule).value(),
            "proxy to squid if pkt.proto == tcp and pkt.dst_port == 80");
  const auto named = fw::ParseRuleWords(
      {"proxy", "to", "envoy", "tls.sni", "ends_with", ".internal"});
  ASSERT_TRUE(named.has_value()) << named.error();
  EXPECT_EQ(fw::RenderRule(named->rule).value(),
            "proxy to envoy if pkt.proto == tcp and pkt.dst_port == 443 "
            "and tls.sni ends_with \".internal\"");
  EXPECT_FALSE(fw::ParseRuleWords({"proxy", "squid", "80"}).has_value());
  EXPECT_FALSE(fw::ParseRuleWords({"proxy", "to"}).has_value());
  // No ports: every TCP connection of the zone would be terminated.
  EXPECT_FALSE(fw::ParseRuleWords({"proxy", "to", "squid"}).has_value());
}

TEST(L7Builder, TheViewMarksRowsByNameAndTheHeldPorts) {
  const auto view = fw::BuilderView(kPolicy);
  const auto& lan = view["zones"][0];
  ASSERT_EQ(lan["zone"], "lan");
  EXPECT_EQ(lan["held"], json({"tcp/443", "tcp/80,8080"}));
  const auto& rows = lan["rows"];
  ASSERT_EQ(rows.size(), 6U);
  // `not l7` reads the hold, not a name: not decided by f-l7.
  EXPECT_FALSE(rows[0]["by_name"].get<bool>());
  EXPECT_FALSE(rows[1]["by_name"].get<bool>());
  EXPECT_TRUE(rows[2]["by_name"].get<bool>());
  EXPECT_TRUE(rows[2]["editable"].get<bool>());
  EXPECT_TRUE(rows[3]["by_name"].get<bool>());
  EXPECT_FALSE(rows[4]["by_name"].get<bool>());
  EXPECT_TRUE(view["zones"][1]["held"].empty());
}

TEST(L7Builder, HeldPortsAsTheCompilerWritesThem) {
  using V = std::vector<std::string>;
  // A rule on tls.* that names no protocol holds TCP and QUIC's UDP.
  EXPECT_EQ(fw::HeldPortsText("drop if pkt.dst_port == 443 and tls.sni "
                              "== \"a\""),
            (V{"tcp/443", "udp/443"}));
  EXPECT_EQ(fw::HeldPortsText("drop if pkt.proto == tcp and pkt.dst_port "
                              "== 443 and tls.sni == \"a\""),
            V{"tcp/443"});
  EXPECT_EQ(fw::HeldPortsText("drop if pkt.proto == udp and pkt.dst_port "
                              "== 443 and tls.sni == \"a\""),
            V{"udp/443"});
  EXPECT_EQ(fw::HeldPortsText("drop if pkt.dst_port in [80, 8080] and "
                              "http.host == \"a\""),
            V{"tcp/80,8080"});
  EXPECT_EQ(fw::HeldPortsText("drop if pkt.proto == tcp and pkt.dst_port "
                              "in 8000..8080 and tls.sni == \"a\""),
            V{"tcp/8000-8080"});
  EXPECT_EQ(fw::HeldPortsText("drop if pkt.proto == tcp and pkt.dst_port "
                              "in web and tls.sni == \"a\""),
            V{"tcp/table web"});
  EXPECT_TRUE(fw::HeldPortsText("drop if tls.sni == \"a\"").empty());
  // quic.version is QUIC's alone, and decided by f-l7.
  EXPECT_EQ(fw::HeldPortsText("drop if pkt.dst_port == 443 and "
                              "quic.version == other"),
            V{"udp/443"});
  EXPECT_TRUE(fw::ReadsName("drop if pkt.dst_port == 443 and quic.version "
                            "== other"));
  EXPECT_TRUE(fw::ReadsName("x if http.present"));
  EXPECT_FALSE(fw::ReadsName("allow if pkt.dst_port == 443 and not l7"));
  EXPECT_FALSE(fw::ReadsName("drop if pkt.src_ip in tls_hosts"));
}

TEST(L7Builder, AddingARuleByNamePutsItWithTheGuardedRules) {
  auto r = fw::ParseRuleWords({"drop", "tls.sni", "in", "blocked"});
  ASSERT_TRUE(r.has_value());
  const auto edit = fw::AddRule(kPolicy, "lan", r->rule, 0, "");
  ASSERT_TRUE(edit.has_value()) << edit.error();
  const auto at = edit->document.find("tls.sni in blocked");
  ASSERT_NE(at, std::string::npos);
  // Above the unconditional redirect, below the rewrite.
  EXPECT_LT(at, edit->document.find("redirect to wan"));
  EXPECT_GT(at, edit->document.find("masquerade"));
}

// The LAN block firstboot writes: a count and the masquerade stand
// between the guarded rules and the redirect, and the compiler refuses
// either below a zone's first rule by name.
constexpr const char* kFirstbootLan =
    "zone wan = [wan0]\n"
    "zone lan = [lan0]\n"
    "\n"
    "@xdp(lan)\n"
    "\n"
    "count lan_total\n"
    "allow if pkt.dst_ip == 10.9.8.15\n"
    "drop if pkt.dst_ip == 255.255.255.255\n"
    "\n"
    "# 3. Only what is left goes out, wearing the uplink's address.\n"
    "count lan_out\n"
    "masquerade\n"
    "redirect to wan\n"
    "\n"
    "default drop\n";

TEST(L7Builder, OnFirstbootsPolicyARuleByNameGoesBelowTheMasquerade) {
  const auto lines_from = [](const std::string& doc) {
    return doc.substr(doc.find("count lan_out"));
  };
  auto r = fw::ParseRuleWords({"drop", "tls.sni", "is", "a.example"});
  ASSERT_TRUE(r.has_value());
  const auto edit = fw::AddRule(kFirstbootLan, "lan", r->rule, 0, "");
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_EQ(lines_from(edit->document),
            "count lan_out\nmasquerade\n"
            "drop if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
            "\nredirect to wan\n\ndefault drop\n");
  // The next one below it, and a `proxy to` by port alone likewise.
  auto p = fw::ParseRuleWords({"proxy", "to", "squid", "80"});
  ASSERT_TRUE(p.has_value());
  const auto proxy = fw::AddRule(kFirstbootLan, "lan", p->rule, 0, "");
  ASSERT_TRUE(proxy.has_value()) << proxy.error();
  EXPECT_GT(proxy->document.find("proxy to squid"),
            proxy->document.find("masquerade"));
  // Typed as FWL too.
  const auto raw = fw::InsertStatements(
      kFirstbootLan, "lan", 0,
      "drop if pkt.dst_port == 443 and tls.sni == \"b.example\"");
  ASSERT_TRUE(raw.has_value()) << raw.error();
  EXPECT_GT(raw->document.find("b.example"),
            raw->document.find("masquerade"));
  EXPECT_LT(raw->document.find("b.example"),
            raw->document.find("redirect to wan"));
  // A rule f-l7 does not decide keeps its place among the guarded ones.
  auto plain = fw::ParseRuleWords({"drop", "tcp", "23", "limit", "5"});
  ASSERT_TRUE(plain.has_value()) << plain.error();
  const auto kept = fw::AddRule(kFirstbootLan, "lan", plain->rule, 0, "");
  ASSERT_TRUE(kept.has_value()) << kept.error();
  EXPECT_LT(kept->document.find("dst_port == 23"),
            kept->document.find("count lan_out"));
}

TEST(L7Builder, TheFirstRuleByNameLeavesHeldConnectionsToF7) {
  const std::string doc =
      "zone lan = [lan0]\n@xdp(lan)\n"
      "allow if conntrack(pkt).state in [established, related]\n"
      "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
      "default drop\n";
  auto r = fw::ParseRuleWords({"drop", "tls.sni", "is", "a.example"});
  ASSERT_TRUE(r.has_value());
  const auto added = fw::AddRule(doc, "lan", r->rule, 0, "");
  ASSERT_TRUE(added.has_value()) << added.error();
  EXPECT_TRUE(Has(added->document,
                  "allow if conntrack(pkt).state in [established, related] "
                  "and not l7\n"))
      << added->document;
  EXPECT_TRUE(Has(added->summary, "`and not l7` added on line 3"))
      << added->summary;
  // Once only, however many rules by name follow.
  auto r2 = fw::ParseRuleWords({"drop", "http.host", "is", "b.example"});
  const auto again = fw::AddRule(added->document, "lan", r2->rule, 0, "");
  ASSERT_TRUE(again.has_value());
  EXPECT_EQ(again->document.find("not l7"), again->document.rfind("not l7"));
  // The last one gone, `l7` is taken off: the compiler refuses it in a
  // block that holds nothing.
  const auto one = fw::RemoveRule(again->document, "lan", 3);
  ASSERT_TRUE(one.has_value());
  EXPECT_TRUE(Has(one->document, "not l7")) << one->document;
  const auto none = fw::RemoveRule(one->document, "lan", 3);
  ASSERT_TRUE(none.has_value()) << none.error();
  EXPECT_FALSE(Has(none->document, "not l7")) << none->document;
  EXPECT_TRUE(Has(none->summary, "taken off line 3")) << none->summary;
  EXPECT_TRUE(Has(none->document,
                  "allow if conntrack(pkt).state in [established, related]\n"))
      << none->document;
}

TEST(L7Builder, ACommentOnTheShortcutsLineStaysAComment) {
  const std::string doc =
      "zone lan = [lan0]\n@xdp(lan)\n"
      "allow if conntrack(pkt).state in [established, related]  # replies\n"
      "default drop\n";
  auto r = fw::ParseRuleWords({"drop", "tls.sni", "is", "a.example"});
  ASSERT_TRUE(r.has_value());
  const auto added = fw::AddRule(doc, "lan", r->rule, 0, "");
  ASSERT_TRUE(added.has_value()) << added.error();
  EXPECT_TRUE(Has(added->document,
                  "allow if conntrack(pkt).state in [established, related] "
                  "and not l7  # replies\n"))
      << added->document;
  EXPECT_TRUE(Has(added->summary, "`and not l7` added on line 3"))
      << added->summary;
  // And taken off again before the comment, the comment kept.
  const auto none = fw::RemoveRule(added->document, "lan", 2);
  ASSERT_TRUE(none.has_value()) << none.error();
  EXPECT_TRUE(Has(none->document,
                  "allow if conntrack(pkt).state in [established, related]"
                  "  # replies\n"))
      << none->document;
}

// The compiler refuses such a shortcut, naming its line and the fix
// (FWL_V04_SPEC.md § Layer 7, rule 9): an `or` is not the builder's to
// rewrite.
TEST(L7Builder, AShortcutWithAnOrOrAFurtherLineIsLeftAlone) {
  const std::string doc =
      "zone lan = [lan0]\n@xdp(lan)\n"
      "allow if conntrack(pkt).state == established or pkt.dst_port == 1\n"
      "default drop\n";
  auto r = fw::ParseRuleWords({"drop", "tls.sni", "is", "a.example"});
  const auto added = fw::AddRule(doc, "lan", r->rule, 0, "");
  ASSERT_TRUE(added.has_value());
  EXPECT_FALSE(Has(added->document, "not l7"));
  EXPECT_EQ(fw::SettleNameShortcut(doc, "lan").first, doc);
  EXPECT_TRUE(fw::SettleNameShortcut(doc, "lan").second.empty());
}

// -- `show verdict ... sni <name>` ------------------------------------

TEST(L7Verdict, TheNameIsPartOfTheQuestion) {
  const auto q = fw::ParseVerdictWords({"lan", "tcp", "from", "10.9.0.20",
                                        "to", "203.0.113.9:443", "sni",
                                        "www.tiktok.com"});
  ASSERT_TRUE(q.has_value()) << q.error();
  EXPECT_EQ(q->sni, "www.tiktok.com");
  EXPECT_EQ(fw::VerdictNameArgs(*q),
            (std::vector<std::string>{"--sni", "www.tiktok.com"}));
  const auto h = fw::ParseVerdictWords({"lan", "tcp", "--host", "a.example",
                                        "from", "10.9.0.20", "to",
                                        "203.0.113.9:80"});
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_EQ(fw::VerdictNameArgs(*h),
            (std::vector<std::string>{"--host", "a.example"}));
  // QUIC: a server name on UDP, read from its Initial packets.
  const auto quic = fw::ParseVerdictWords({"lan", "udp", "from",
                                           "10.9.0.20", "to",
                                           "203.0.113.9:443", "sni",
                                           "a.example"});
  ASSERT_TRUE(quic.has_value()) << quic.error();
  EXPECT_EQ(fw::VerdictNameArgs(*quic),
            (std::vector<std::string>{"--sni", "a.example"}));
  EXPECT_FALSE(fw::ParseVerdictWords({"lan", "udp", "from", "10.9.0.20",
                                      "to", "203.0.113.9:80", "host",
                                      "a.example"})
                   .has_value());
  EXPECT_FALSE(fw::ParseVerdictWords({"lan", "icmp", "from", "10.9.0.20",
                                      "to", "203.0.113.9", "sni",
                                      "a.example"})
                   .has_value());
  EXPECT_FALSE(fw::ParseVerdictWords({"lan", "tcp", "from", "10.9.0.20",
                                      "to", "203.0.113.9:443", "sni",
                                      "a b"})
                   .has_value());
  EXPECT_TRUE(fw::VerdictNameArgs(fw::VerdictQuery{}).empty());
}

TEST(L7Verdict, TheL7LineIsRead) {
  const auto v = fw::ParseVerdict(
      "XDP_DROP (zone lan, rule 2 at line 7: drop; decided by f-l7 by "
      "name)\n"
      "l7: {\"held\": true, \"decision\": {\"verdict\": \"deny\"}}\n",
      kPolicy);
  ASSERT_TRUE(v.value("ok", false));
  EXPECT_EQ(v["action"], "drop");
  EXPECT_EQ(v["line"], 7);
  EXPECT_EQ(v["l7"]["decision"]["verdict"], "deny");
  EXPECT_FALSE(fw::ParseVerdict("XDP_PASS (zone lan, rule 0 at line 5: "
                                "allow)\n",
                                kPolicy)
                   .contains("l7"));
}

// -- what is put on the screen ----------------------------------------

class L7Screens : public ::testing::Test {
 protected:
  void SetUp() override {
    adapter_ = fw::NewFwAdapter();
    commands_ = adapter_->Commands();
  }

  auto Render(const std::string& path, const json& data) -> std::string {
    const auto* spec = f::test::FindSpec(commands_, path);
    EXPECT_NE(spec, nullptr) << path;
    if (spec == nullptr) return {};
    auto s = data.dump();
    proto::Response resp{
        .id = "t",
        .status = proto::ResponseStatus::Ok,
        .data = {s.begin(), s.end()},
    };
    std::ostringstream out;
    render::TerminalCaps caps{};
    caps.colors = render::ColorDepth::None;
    caps.width = 200;
    caps.height = 60;
    caps.unicode = false;
    render::Renderer r(out, caps, render::OutputFormat::Table);
    adapter_->RenderResponse(*spec, resp, r);
    return out.str();
  }

  static auto Status(const std::string& state) -> json {
    return {{"enabled", state != "off"},
            {"connected", state == "up" || state == "idle"},
            {"holds", state == "up" || state == "stale"},
            {"state", state},
            {"heartbeat_age_ms", state == "stale" ? json(3200) : json(40)},
            {"f_l7", {{"pid", 412}, {"workers", 2}}},
            {"zones",
             state == "up" || state == "stale"
                 ? json::array({{{"zone", "lan"},
                                 {"fail", "closed"},
                                 {"names", "drops"},
                                 {"held", {"tcp/443", "tcp/80"}}}})
                 : json::array()},
            {"decisions_per_s", 12.5},
            {"decided",
             {{"allowed", 120},
              {"denied", 7},
              {"at_deadline", 1},
              {"no_name", 2}}},
            {"pending",
             {{"now", 3},
              {"per_source_cap", 64},
              {"global_cap", 8192},
              {"hello_timeout_ms", 5000}}},
            {"guarded", 4},
            {"releases", 1},
            {"late_reinjections", 0},
            {"resends", {{"guard", 2}, {"released", 0}}},
            {"resets",
             {{"rule", 5}, {"per_source_cap", 2}, {"global_cap", 0},
              {"no_rules", 0}}},
            {"held", {{"flows", 130}}},
            {"drops", {{"fragment", 1}, {"orphan", 0}, {"fail_closed", 0}}},
            {"fail_mode_resets", {{"both_ends", 3}, {"client_only", 0}}},
            {"bypassed", 0}};
  }

  std::unique_ptr<cli::ProductAdapter> adapter_;
  std::vector<cli::CommandSpec> commands_;
};

TEST_F(L7Screens, OffSaysHowToTurnItOn) {
  const auto out = Render("show l7", Status("off"));
  EXPECT_TRUE(Has(out, "filtering by name")) << out;
  EXPECT_TRUE(Has(out, "`set l7 on` turns it on")) << out;
  EXPECT_FALSE(Has(out, "decisions")) << out;
}

TEST_F(L7Screens, UpSaysWhatEachZoneHoldsAndTheCounters) {
  const auto out = Render("show l7", Status("up"));
  EXPECT_TRUE(Has(out, "up, heartbeat 40 ms ago (pid 412, 2 workers)"))
      << out;
  EXPECT_TRUE(Has(out, "holds tcp/443, tcp/80 for f-l7; fail closed"))
      << out;
  EXPECT_TRUE(Has(out, "12.5 a second; 120 allowed, 7 denied")) << out;
  EXPECT_TRUE(Has(out, "3 now; at most 64 a client, 8192 in all")) << out;
  EXPECT_TRUE(Has(out, "by a rule 5, per-client cap 2")) << out;
  EXPECT_TRUE(Has(out, "fragment 1")) << out;
  EXPECT_TRUE(Has(out, "both ends 3")) << out;
  EXPECT_FALSE(Has(out, "orphan")) << out;
}

TEST_F(L7Screens, AStaleHeartbeatIsNotUp) {
  const auto out = Render("show l7", Status("stale"));
  EXPECT_TRUE(Has(out, "heartbeat is 3.2 s old, so the fail mode decides"))
      << out;
  EXPECT_FALSE(Has(out, "up, heartbeat")) << out;
}

TEST_F(L7Screens, IdleIsNotOff) {
  const auto out = Render("show l7", Status("idle"));
  EXPECT_TRUE(Has(out, "the policy holds nothing")) << out;
  EXPECT_TRUE(Has(out, "set rule lan drop tls.sni ends_with")) << out;
  EXPECT_FALSE(Has(out, "`set l7 on` turns it on")) << out;
}

TEST_F(L7Screens, FlowsWithNamesAndWithout) {
  const json flows = {
      {"enabled", true},
      {"pattern", ""},
      {"total", 2},
      {"matched", 2},
      {"shown", 2},
      {"by_state", {{"denied", 1}, {"pending", 1}}},
      {"flows",
       {{{"state", "denied"},
         {"src", "203.0.113.1"},
         {"sport", 61000},
         {"dst", "198.51.100.9"},
         {"dport", 443},
         {"name", "www.tiktok.com"},
         {"rule", 0},
         {"rule_at", "zones/lan.fw:12"},
         {"idle_s", 3},
         {"client", {{"src", "10.9.0.20"}, {"sport", 40000}}}},
        {{"state", "pending"},
         {"src", "2001:db8::1"},
         {"sport", 40001},
         {"dst", "2001:db8::9"},
         {"dport", 443},
         {"name", nullptr},
         {"rule", nullptr},
         {"idle_s", 0}}}}};
  const auto out = Render("show l7 flows", flows);
  EXPECT_TRUE(Has(out, "www.tiktok.com")) << out;
  EXPECT_TRUE(Has(out, "10.9.0.20:40000")) << out;
  EXPECT_TRUE(Has(out, "[2001:db8::1]:40001")) << out;
  // The rule as `show drops` names it.
  EXPECT_TRUE(Has(out, "zones/lan.fw:12")) << out;
  EXPECT_TRUE(Has(out, "2 held or decided now: 1 denied, 1 pending")) << out;
  const auto none = Render("show l7 flows", {{"enabled", true},
                                             {"pattern", "*.x.example"},
                                             {"flows", json::array()},
                                             {"total", 5}});
  EXPECT_TRUE(Has(none, "no connection named like *.x.example")) << none;
}

TEST_F(L7Screens, SetL7SaysWhereItIsWritten) {
  const auto out = Render("set l7", {{"enabled", true},
                                     {"changed", true},
                                     {"persisted", true},
                                     {"status", {{"holds", false}}}});
  EXPECT_TRUE(Has(out, "filtering by name is on")) << out;
  EXPECT_TRUE(Has(out, "`l7: enabled: true`")) << out;
  const auto again = Render("set l7", {{"enabled", false},
                                       {"changed", false},
                                       {"persisted", false},
                                       {"note", "no config file"}});
  EXPECT_TRUE(Has(again, "off (it already was)")) << again;
  EXPECT_TRUE(Has(again, "no config file")) << again;
}

TEST_F(L7Screens, AVerdictByNameSaysF7DecidedAndTheEchCaveat) {
  json v = {{"ok", true},
            {"action", "drop"},
            {"datapath", "XDP_DROP"},
            {"decided_by", "rule"},
            {"line", 7},
            {"statement", "drop if ... tls.sni ends_with \".tiktok.com\""},
            {"file", "/etc/f/rules.fw"},
            {"zone", "lan"},
            {"packet", "tcp 10.9.0.20 -> 203.0.113.9:443"},
            {"sni", "www.tiktok.com"},
            {"tables", "live"},
            {"l7",
             {{"held", true},
              {"decision",
               {{"verdict", "deny"},
                {"line", 7},
                {"statement",
                 "drop if ... tls.sni ends_with \".tiktok.com\""}}},
              {"ech_public", false}}}};
  auto out = Render("show verdict", v);
  EXPECT_TRUE(Has(out, "server name")) << out;
  EXPECT_TRUE(Has(out, "held for f-l7")) << out;
  EXPECT_TRUE(Has(out, "denied, with a reset to both ends")) << out;
  EXPECT_FALSE(Has(out, "Encrypted Client Hello")) << out;
  v["l7"]["ech_public"] = true;
  out = Render("show verdict", v);
  EXPECT_TRUE(Has(out, "Encrypted Client Hello")) << out;
  v["l7"] = {{"held", true},
             {"decision", nullptr},
             {"depends", {{{"line", 7}, {"statement", "drop if x"}}}},
             {"otherwise", {{"line", 9}, {"statement", "redirect to wan"}}}};
  out = Render("show verdict", v);
  EXPECT_TRUE(Has(out, "line 7: drop if x")) << out;
  EXPECT_TRUE(Has(out, "otherwise, line 9: redirect to wan")) << out;
  EXPECT_TRUE(Has(out, "`sni <name>`")) << out;
  v["l7"] = {{"held", false}};
  out = Render("show verdict", v);
  EXPECT_TRUE(Has(out, "the name changes nothing")) << out;
}

TEST_F(L7Screens, AProxyDecisionNamesTheProxyAndTheTermination) {
  // `proxy to`: the verdict line's word is `proxy`, and what f-l7 does
  // with a terminated connection is said.
  auto v = fw::ParseVerdict(
      "proxy (zone lan, rule 2 at line 8: proxy; terminated: decided by "
      "f-l7 on the bytes it reads, handed to the proxy squid with a "
      "PROXY v2 header)\n"
      "l7: {\"held\": true, \"terminated\": true, \"decision\": "
      "{\"verdict\": \"proxy\", \"upstream\": \"squid\", \"line\": 8, "
      "\"statement\": \"proxy to squid if pkt.dst_port == 80\"}}\n",
      kPolicy);
  ASSERT_TRUE(v.value("ok", false)) << v.dump();
  EXPECT_EQ(v["action"], "proxy");
  EXPECT_EQ(v["line"], 8);
  v["zone"] = "lan";
  v["packet"] = "tcp 10.9.0.20 -> 203.0.113.9:80";
  auto out = Render("show verdict", v);
  EXPECT_TRUE(Has(out, "terminated at the box for `proxy to`")) << out;
  EXPECT_TRUE(Has(out, "hands it to the proxy squid")) << out;
  EXPECT_TRUE(Has(out, "PROXY v2 header")) << out;
  v["l7"]["decision"] = {{"verdict", "allow"},
                         {"line", 9},
                         {"statement", "redirect to wan"}};
  out = Render("show verdict", v);
  EXPECT_TRUE(Has(out, "connected onward by fwd")) << out;
}

TEST(L7Verdict, AsExplainAsksIt) {
  // The zone left to the box, the protocol with the port.
  const auto q = fw::ParseVerdictWords(
      {"--from", "192.168.1.20", "--to", "203.0.113.9:443/tcp", "--sni",
       "www.tiktok.com"});
  ASSERT_TRUE(q.has_value()) << q.error();
  EXPECT_EQ(q->zone, "");
  EXPECT_EQ(q->proto, "tcp");
  EXPECT_EQ(q->dst, "203.0.113.9");
  EXPECT_EQ(q->dst_port, 443);
  EXPECT_EQ(q->sni, "www.tiktok.com");
  // A zone with it, and a protocol word that agrees.
  const auto z = fw::ParseVerdictWords(
      {"lan", "udp", "from", "2001:db8::20", "to", "[2001:db8::9]:443/udp"});
  ASSERT_TRUE(z.has_value()) << z.error();
  EXPECT_EQ(z->zone, "lan");
  EXPECT_EQ(z->dst, "2001:db8::9");
  const auto icmp = fw::ParseVerdictWords(
      {"from", "10.9.0.20", "to", "203.0.113.9/icmp"});
  ASSERT_TRUE(icmp.has_value()) << icmp.error();
  EXPECT_EQ(icmp->proto, "icmp");
  const std::vector<std::pair<std::vector<std::string>, std::string>>
      refused = {
          {{"from", "10.9.0.20", "to", "203.0.113.9:443"},
           "which protocol"},
          {{"tcp", "from", "10.9.0.20", "to", "203.0.113.9:443/udp"},
           "one protocol"},
          {{"from", "10.9.0.20", "to", "203.0.113.9:443/gre"},
           "'gre' is not a protocol"},
          {{"lan", "gre", "from", "1.1.1.1", "to", "2.2.2.2:1"},
           "tcp, udp or icmp"},
          {{}, "where it is from and to"},
      };
  for (const auto& [words, why] : refused) {
    const auto r = fw::ParseVerdictWords(words);
    ASSERT_FALSE(r.has_value()) << why;
    EXPECT_TRUE(Has(r.error(), why)) << r.error();
  }
}

TEST(L7Verdict, TheZoneIsTheOneThatListsTheRoutesInterface) {
  const std::string doc =
      "zone lan = [lan0, lan1]\n"
      "zone wan = [wan0]\n"
      "zone guests = [lan0.20]\n"
      "@xdp(lan)\nallow\n";
  EXPECT_EQ(fw::ZoneOfInterface(doc, "lan1"), "lan");
  EXPECT_EQ(fw::ZoneOfInterface(doc, "wan0"), "wan");
  // A VLAN listed itself is its own zone's; one that is not, its
  // parent's.
  EXPECT_EQ(fw::ZoneOfInterface(doc, "lan0.20"), "guests");
  EXPECT_EQ(fw::ZoneOfInterface(doc, "lan0.30"), "lan");
  EXPECT_EQ(fw::ZoneOfInterface(doc, "eth9"), "");
  EXPECT_EQ(fw::RouteDevice(
                R"([{"dst":"192.168.1.20","dev":"lan0","prefsrc":"x"}])"),
            "lan0");
  EXPECT_EQ(fw::RouteDevice(
                R"([{"type":"local","dst":"10.0.0.1","dev":"lo"}])"),
            "local");
  EXPECT_EQ(fw::RouteDevice("RTNETLINK answers: Network is unreachable"),
            "");
}

TEST(L7Verdict, WhatClientsResolvedGoesIntoTheCase) {
  const auto q = fw::ParseVerdictWords(
      {"lan", "tcp", "from", "192.168.1.20", "to", "203.0.113.10:443"});
  ASSERT_TRUE(q.has_value()) << q.error();
  const auto with = json::parse(fw::VerdictCase(
      *q, json{{"blocked_names", {"*.tiktok.com=1"}}},
      json{{"resolved", {"192.168.1.20 203.0.113.10=1"}}}));
  EXPECT_EQ(with["state"]["dns"]["resolved"][0],
            "192.168.1.20 203.0.113.10=1");
  EXPECT_EQ(with["table_data"]["blocked_names"][0], "*.tiktok.com=1");
  const auto without = json::parse(fw::VerdictCase(*q, json::object()));
  EXPECT_FALSE(without.contains("state"));
}

TEST_F(L7Screens, AFoundZoneAndHeldAnswersAreSaid) {
  auto v = fw::ParseVerdict(
      "XDP_DROP (zone lan, rule 0 at line 1: drop)\n", kPolicy);
  ASSERT_TRUE(v.value("ok", false)) << v.dump();
  v["zone"] = "lan";
  v["zone_found_by"] = "this box reaches 192.168.1.20 by lan0";
  v["packet"] = "tcp 192.168.1.20 -> 203.0.113.10:443";
  v["tables"] = "live";
  v["dns_answers"] = 3;
  const auto out = Render("show verdict", v);
  EXPECT_TRUE(Has(out, "this box reaches 192.168.1.20 by lan0")) << out;
  EXPECT_TRUE(Has(out, "the 3 DNS answers the box holds now")) << out;
}

TEST_F(L7Screens, TerminatedConnectionsInShowL7) {
  auto st = Status("up");
  st["terminated"] = {{"accepted", 9}, {"open", 2},    {"proxied", 5},
                      {"onward", 3},   {"denied", 1},  {"connect_failed", 0}};
  const auto out = Render("show l7", st);
  EXPECT_TRUE(Has(out, "terminated (proxy to)")) << out;
  EXPECT_TRUE(Has(out, "9 accepted, 2 open; 5 to a proxy, 3 onward"))
      << out;
  // None terminated: no row.
  EXPECT_FALSE(Has(Render("show l7", Status("up")), "terminated (proxy to)"));
}

TEST_F(L7Screens, ShowStatusSaysIt) {
  auto out = Render("show status", {{"l7", Status("up")}});
  EXPECT_TRUE(Has(out, "up, f-l7's heartbeat 40 ms ago")) << out;
  out = Render("show status", {{"l7", Status("stale")}});
  EXPECT_TRUE(Has(out, "NOT DECIDING")) << out;
  out = Render("show status", {{"l7", Status("off")}});
  EXPECT_FALSE(Has(out, "filtering by name")) << out;
}

TEST_F(L7Screens, AnF7DropNamesItsName) {
  json drops = {{"enabled", true},
                {"events",
                 {{{"time_ns", 1'765'000'000'000'000'000LL},
                   {"zone", "lan"},
                   {"hook", "l7"},
                   {"rule_index", 2},
                   {"rule", "drop if pkt.dst_port == 443 and tls.sni in b"},
                   {"line", 7},
                   {"policy_match", "match"},
                   {"proto", "tcp"},
                   {"src", "10.9.0.20"},
                   {"src_port", 40000},
                   {"dst", "203.0.113.9"},
                   {"dst_port", 443},
                   {"name", "www.tiktok.com"}}}},
                {"stats", json::object()}};
  const auto out = Render("show drops", drops);
  EXPECT_TRUE(Has(out, "tls.sni in b (line 7): www.tiktok.com")) << out;
}

// -- what the CLI refuses before asking fd ----------------------------

class L7Verbs : public ::testing::Test {
 protected:
  L7Verbs() {
    root_ = std::filesystem::temp_directory_path() /
            ("f_l7_verbs_" + std::to_string(::getpid()));
    std::filesystem::create_directories(root_);
    fw::FLocalConfig cfg;
    cfg.system_config = (root_ / "system.yaml").string();
    cfg.confd_socket = "ipc://" + (root_ / "confd.sock").string();
    cfg.fd_socket = "ipc://" + (root_ / "fd.sock").string();
    cfg.fw_source = (root_ / "rules").string();
    cfg.policy_state_dir = (root_ / "state").string();
    cfg.fwl_path = "/bin/true";
    auto tx = fw::NewFLocalTransport(cfg);
    EXPECT_TRUE(tx.has_value());
    tx_ = std::move(*tx);
    tx_->Connect();
  }

  ~L7Verbs() override {
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  auto Ask(const std::string& command, std::vector<std::string> args)
      -> proto::Response {
    proto::Request r;
    r.id = "t";
    r.user = "admin";
    r.role = "admin";
    r.command = command;
    r.args = std::move(args);
    auto resp = tx_->SendRequest(r, 5s);
    EXPECT_TRUE(resp.has_value());
    return resp ? *resp : proto::Response{};
  }

  static auto Said(const proto::Response& r) -> std::string {
    if (!r.error) return "";
    return r.error->code + ": " + r.error->message + " / " +
           r.error->hint;
  }

  std::filesystem::path root_;
  std::unique_ptr<cli::transport::Transport> tx_;
};

TEST_F(L7Verbs, SetL7IsOnOrOff) {
  const auto r = Ask("l7_set", {"yes"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_TRUE(Has(Said(r), "'yes' is not on or off")) << Said(r);
  EXPECT_TRUE(Has(Said(r), "set l7 on|off")) << Said(r);
  const auto none = Ask("l7_set", {});
  ASSERT_EQ(none.status, proto::ResponseStatus::Error);
  // A word that is one goes to fd, which is not there.
  const auto on = Ask("l7_set", {"on"});
  ASSERT_EQ(on.status, proto::ResponseStatus::Error);
  EXPECT_TRUE(Has(Said(on), "no_daemon")) << Said(on);
}

TEST_F(L7Verbs, FlowsTakeANameAndNothingElse) {
  const auto r = Ask("show_l7_flows", {"zone", "lan"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_TRUE(Has(Said(r), "'zone' is not a filter")) << Said(r);
  const auto ok = Ask("show_l7_flows", {"--name", "*.example.com"});
  EXPECT_TRUE(Has(Said(ok), "no_daemon")) << Said(ok);
}

}  // namespace
