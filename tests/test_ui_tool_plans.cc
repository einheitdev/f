/// @file test_ui_tool_plans.cc
/// @brief Network, Diagnostics: what each tool's form may become. An
/// argument vector with every value said and nothing a browser sent as
/// an option or a command, or a refusal in plain words.

#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/tool_plans.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
using Argv = std::vector<std::string>;

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

// A box with every program, a LAN and a guest network, a forwarder on
// the LAN with two upstreams, and a resolver that knows one name.
auto Box() -> ToolEnv {
  ToolEnv env;
  env.program = [](const std::string& name) { return "/usr/bin/" + name; };
  env.nets = {{"10.9.0.1", 24, "lan0", "lan"},
              {"fd00:9::1", 64, "lan0", "lan"},
              {"fe80::1", 64, "lan0", "lan"},
              {"10.9.1.1", 24, "g1", "guests"},
              {"172.17.0.7", 16, "eth0", "wan"},
              {"127.0.0.1", 8, "lo", ""}};
  env.forwarder = "10.9.0.1";
  env.upstreams = {"10.9.0.2", "10.9.0.3"};
  env.resolve = [](const std::string& name) -> std::vector<std::string> {
    if (name == "nas.lab.test") return {"10.9.0.20"};
    if (name == "far.example") return {"198.51.100.7"};
    return {};
  };
  return env;
}

// A box with none of them.
auto Bare() -> ToolEnv {
  auto env = Box();
  env.program = [](const std::string&) { return std::string(); };
  return env;
}

auto Plan(const json& form, const ToolEnv& env = Box()) {
  return PlanTool(form, env);
}

auto ArgvOf(const json& form, const ToolEnv& env = Box()) -> Argv {
  const auto p = Plan(form, env);
  EXPECT_TRUE(p.has_value()) << form.dump() << ": "
                             << (p ? "" : p.error());
  if (!p || p->steps.empty()) return {};
  return p->steps.front().argv;
}

auto Refused(const json& form, const std::string& why,
             const ToolEnv& env = Box()) -> void {
  const auto p = Plan(form, env);
  ASSERT_FALSE(p.has_value()) << form.dump() << " became "
                              << (p ? p->words : "");
  EXPECT_TRUE(Has(p.error(), why)) << form.dump() << ": " << p.error();
}

// What a person might type, or a page might be made to send, to get a
// program to do something else.
auto Hostile() -> std::vector<std::string> {
  return {"-c 100000 10.9.0.2",
          "--help",
          "-oN/etc/passwd",
          "10.9.0.2; id",
          "10.9.0.2 && reboot",
          "10.9.0.2|nc 1 2",
          "$(reboot)",
          "`id`",
          "10.9.0.2\nid",
          "10.9.0.2\rid",
          "10.9.0.2\tid",
          "'10.9.0.2'",
          "\"10.9.0.2\"",
          "10.9.0.2 -f",
          "10.9.0.2/../../x",
          "a\\b",
          "caf\xc3\xa9.example",
          "\xef\xbc\x8d\x63",
          std::string(300, 'a'),
          std::string(70, 'a') + ".example",
          "@10.9.0.2",
          "+short",
          "file:///etc/passwd",
          "10.9.0.2 --script=all"};
}

TEST(ToolPlan, AFormThatIsNotOneIsRefused) {
  Refused(json::array(), "not a form");
  Refused({{"tool", "shell"}}, "not a tool of this page");
  Refused({{"tool", "ping; id"}}, "not a tool of this page");
  Refused({{"tool", {{"a", 1}}}}, "not a tool of this page");
  EXPECT_EQ(ToolNames(),
            (std::vector<std::string>{"ping", "trace", "dns", "scan",
                                      "http"}));
}

TEST(ToolPlan, APingIsAnArgumentVectorWithEveryValueSaid) {
  EXPECT_EQ(ArgvOf({{"tool", "ping"}, {"target", "10.9.0.2"}}),
            (Argv{"ping", "-n", "-O", "-c", "5", "-i", "1", "-W", "1",
                  "-w", "7", "-s", "56", "--", "10.9.0.2"}));
  EXPECT_EQ(ArgvOf({{"tool", "ping"},
                    {"target", "fd00:9::2"},
                    {"family", "6"},
                    {"count", "3"},
                    {"interval", "0.5"},
                    {"wait", 2},
                    {"size", "1472"},
                    {"df", "on"},
                    {"from", "lan"}}),
            (Argv{"ping", "-n", "-O", "-6", "-c", "3", "-i", "0.5", "-W",
                  "2", "-w", "5", "-s", "1472", "-M", "do", "-I",
                  "fd00:9::1", "--", "fd00:9::2"}));
  // From a zone: its address of the target's family, never link-local.
  const auto v4 = ArgvOf({{"tool", "ping"}, {"target", "10.9.0.2"},
                          {"from", "lan"}});
  EXPECT_NE(std::find(v4.begin(), v4.end(), "10.9.0.1"), v4.end());
  const auto p = Plan({{"tool", "ping"}, {"target", "example.net"}});
  ASSERT_TRUE(p.has_value());
  EXPECT_EQ(p->deadline_s, 11);
  EXPECT_EQ(p->words.substr(0, 5), "ping ");
  EXPECT_EQ(p->steps.front().program, "/usr/bin/ping");
}

TEST(ToolPlan, APingsNumbersHaveRanges) {
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"count", "101"}},
          "count: 101 is not from 1 to 100");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"count", "0"}},
          "count: 0 is not from 1 to 100");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"count", "1e9"}},
          "not a whole number");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"count", "-1"}},
          "not a whole number");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"interval", "0.1"}},
          "not from 0.2 to 5 seconds");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"interval", ".5"}},
          "not a number of seconds");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"interval", "0.25"}},
          "not a number of seconds");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"wait", "6"}},
          "wait: 6 is not from 1 to 5");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"size", "9001"}},
          "size: 9001 is not from 0 to 9000");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"family", "5"}},
          "family: '5' is not auto, 4 or 6");
  Refused({{"tool", "ping"}, {"target", "fd00:9::2"}, {"family", "4"}},
          "an IPv6 address pinged over IPv4");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"from", "dmz"}},
          "not a zone with an address");
  Refused({{"tool", "ping"}, {"target", "fd00:9::2"}, {"from", "guests"}},
          "the zone guests has no IPv6 address");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"},
           {"from", "lan; id"}},
          "not a zone");
  Refused({{"tool", "ping"}, {"target", ""}}, "which target");
  Refused({{"tool", "ping"}, {"target", "10.9.0.2"}, {"count", {1, 2}}},
          "not a whole number");
  Refused({{"tool", "ping"}, {"target", "x"}}, "not installed on this box: "
                                               "the package iputils-ping",
          Bare());
}

TEST(ToolPlan, NoTargetABrowserSendsBecomesAnOptionOrACommand) {
  for (const auto& t : Hostile()) {
    for (const char* tool : {"ping", "trace", "scan"}) {
      const auto p = Plan({{"tool", tool}, {"target", t}, {"outside", "yes"}});
      EXPECT_FALSE(p.has_value()) << tool << " " << t << " became "
                                  << (p ? p->words : "");
    }
    const auto d = Plan({{"tool", "dns"}, {"name", t}});
    EXPECT_FALSE(d.has_value()) << "dns " << t << " became "
                                << (d ? d->words : "");
    const auto h = Plan({{"tool", "http"}, {"url", t}});
    EXPECT_FALSE(h.has_value()) << "http " << t;
  }
  // An international name is asked for in its xn-- form.
  Refused({{"tool", "ping"}, {"target", "b\xc3\xbc" "cher.example"}},
          "xn-- form");
  EXPECT_TRUE(Plan({{"tool", "ping"}, {"target", "xn--bcher-kva.example"}})
                  .has_value());
}

TEST(ToolPlan, ATraceIsFProbeOrElseTracepath) {
  EXPECT_EQ(ArgvOf({{"tool", "trace"}, {"target", "10.9.0.2"},
                    {"names", "off"}, {"cycles", "3"}}),
            (Argv{"f-probe", "trace", "-n", "-c", "3", "-m", "30", "-i",
                  "1000", "-W", "1000", "--", "10.9.0.2"}));
  EXPECT_EQ(ArgvOf({{"tool", "trace"}, {"target", "10.9.0.2"},
                    {"from", "lan"}, {"hops", "8"}}),
            (Argv{"f-probe", "trace", "-c", "10", "-m", "8", "-i", "1000",
                  "-W", "1000", "-I", "10.9.0.1", "--", "10.9.0.2"}));
  auto env = Box();
  env.program = [](const std::string& n) {
    return n == "tracepath" ? "/usr/bin/tracepath" : std::string();
  };
  EXPECT_EQ(ArgvOf({{"tool", "trace"}, {"target", "10.9.0.2"}}, env),
            (Argv{"tracepath", "-m", "30", "--", "10.9.0.2"}));
  Refused({{"tool", "trace"}, {"target", "10.9.0.2"}, {"from", "lan"}},
          "tracepath sends from the address the route chooses", env);
  Refused({{"tool", "trace"}, {"target", "10.9.0.2"}},
          "neither f-probe nor tracepath", Bare());
  Refused({{"tool", "trace"}, {"target", "10.9.0.2"}, {"cycles", "31"}},
          "cycles: 31 is not from 1 to 30");
  Refused({{"tool", "trace"}, {"target", "10.9.0.2"}, {"hops", "0"}},
          "hops: 0 is not from 1 to 30");
}

TEST(ToolPlan, ADnsQueryAsksOneServerOrComparesThemAll) {
  EXPECT_EQ(ArgvOf({{"tool", "dns"}, {"name", "www.lab.test"}}),
            (Argv{"dig", "+nocmd", "+time=3", "+tries=1", "-t", "A", "-q",
                  "www.lab.test"}));
  EXPECT_EQ(ArgvOf({{"tool", "dns"}, {"name", "_sip._tcp.lab.test."},
                    {"type", "srv"}, {"server", "forwarder"},
                    {"dnssec", "on"}}),
            (Argv{"dig", "+nocmd", "+time=3", "+tries=1", "+dnssec",
                  "@10.9.0.1", "-t", "SRV", "-q", "_sip._tcp.lab.test."}));
  EXPECT_EQ(ArgvOf({{"tool", "dns"}, {"name", "10.9.0.80"}}),
            (Argv{"dig", "+nocmd", "+time=3", "+tries=1", "-x",
                  "10.9.0.80"}));
  EXPECT_EQ(ArgvOf({{"tool", "dns"}, {"name", "lab.test"}, {"type", "MX"},
                    {"server", "192.0.2.53"}}),
            (Argv{"dig", "+nocmd", "+time=3", "+tries=1", "@192.0.2.53",
                  "-t", "MX", "-q", "lab.test"}));
  const auto cmp = Plan({{"tool", "dns"}, {"name", "www.lab.test"},
                         {"compare", "on"}});
  ASSERT_TRUE(cmp.has_value()) << cmp.error();
  ASSERT_EQ(cmp->steps.size(), 3U);
  EXPECT_EQ(cmp->steps[0].label, "forwarder 10.9.0.1");
  EXPECT_EQ(cmp->steps[1].label, "upstream 10.9.0.2");
  EXPECT_EQ(cmp->steps[2].label, "upstream 10.9.0.3");
  EXPECT_EQ(cmp->steps[2].argv[4], "@10.9.0.3");
  EXPECT_TRUE(Has(cmp->words, "; dig "));
  for (const char* type : {"ANY", "AXFR", "IXFR", "any", "A;", "TXT MX"}) {
    Refused({{"tool", "dns"}, {"name", "lab.test"}, {"type", type}},
            "is not one of");
  }
  Refused({{"tool", "dns"}, {"name", "10.9.0.80"}, {"type", "A"}},
          "its type is PTR");
  Refused({{"tool", "dns"}, {"name", "lab.test"}, {"server", "+tcp"}},
          "is not system, forwarder or an address");
  Refused({{"tool", "dns"}, {"name", "lab.test"}, {"server", "@1.1.1.1"}},
          "is not system, forwarder or an address");
  Refused({{"tool", "dns"}, {"name", "lab.test"},
           {"server", "ns.example"}},
          "is not system, forwarder or an address");
  auto lone = Box();
  lone.forwarder.clear();
  lone.upstreams.clear();
  Refused({{"tool", "dns"}, {"name", "lab.test"}, {"server", "forwarder"}},
          "runs no DNS forwarder", lone);
  Refused({{"tool", "dns"}, {"name", "lab.test"}, {"compare", "on"}},
          "names no upstream", lone);
  Refused({{"tool", "dns"}, {"name", "lab.test"}},
          "the package bind9-dnsutils", Bare());
}

TEST(ToolPlan, DnsNamesAndPortListsAreStrict) {
  for (const char* ok : {"a", "lab.test", "lab.test.", "_sip._tcp.lab.test",
                         "xn--bcher-kva.example", "9.example"}) {
    EXPECT_TRUE(IsDnsName(ok)) << ok;
  }
  for (const char* no : {"", ".", "..", "-a.test", "a-.test", "a..test",
                         "a test", "a;b", "a/b", "a@b", "a\nb", "*.test"}) {
    EXPECT_FALSE(IsDnsName(no)) << no;
  }
  EXPECT_FALSE(IsDnsName(std::string(64, 'a') + ".test"));
  for (const char* ok : {"22", "22,80,443", "1-1024", "1,65535", "8000-8100"}) {
    EXPECT_TRUE(IsPortList(ok)) << ok;
  }
  for (const char* no : {"", "0", "65536", "22,", ",22", "22,,80", "80-22",
                         "22-22", "a", "22 80", "-22", "22;id", "T:22",
                         "U:53", "1-"}) {
    EXPECT_FALSE(IsPortList(no)) << no;
  }
  std::string many;
  for (int i = 1; i <= 33; ++i) many += (i > 1 ? "," : "") + std::to_string(i);
  EXPECT_FALSE(IsPortList(many));
}

TEST(ToolPlan, AScanIsAConnectScanOfTheBoxsOwnNetworks) {
  EXPECT_EQ(ArgvOf({{"tool", "scan"}, {"target", "10.9.0.2"}}),
            (Argv{"nmap", "-sT", "-n", "-T3", "--max-retries", "2",
                  "--host-timeout", "120s", "--max-rate", "300",
                  "--stats-every", "2s", "--noninteractive", "-oX", "-",
                  "-oN", "/dev/stderr", "-Pn", "-F", "10.9.0.2"}));
  const auto net = ArgvOf({{"tool", "scan"}, {"target", "10.9.0.0/24"},
                           {"profile", "ports"}, {"ports", "22,80,5432"}});
  EXPECT_EQ(Argv(net.end() - 3, net.end()),
            (Argv{"-p", "22,80,5432", "10.9.0.0/24"}));
  // As the form's list field writes it.
  const auto spaced = ArgvOf({{"tool", "scan"}, {"target", "10.9.0.2"},
                              {"profile", "ports"}, {"ports", "22, 80"}});
  EXPECT_EQ(spaced[spaced.size() - 2], "22,80");
  EXPECT_EQ(std::find(net.begin(), net.end(), "-Pn"), net.end());
  const auto svc = ArgvOf({{"tool", "scan"}, {"target", "10.9.0.2"},
                           {"profile", "service"}});
  EXPECT_EQ(Argv(svc.end() - 4, svc.end()),
            (Argv{"-sV", "--version-light", "-F", "10.9.0.2"}));
  // A host name is resolved here, and the address is what is scanned.
  const auto byname = Plan({{"tool", "scan"}, {"target", "nas.lab.test"}});
  ASSERT_TRUE(byname.has_value());
  EXPECT_EQ(byname->steps[0].argv.back(), "10.9.0.20");
  EXPECT_FALSE(byname->outside);
  // The box's own address, and IPv6 inside its network.
  EXPECT_TRUE(Plan({{"tool", "scan"}, {"target", "127.0.0.1"}}).has_value());
  EXPECT_TRUE(Plan({{"tool", "scan"}, {"target", "fd00:9::20"}})
                  .has_value());
  // Never what needs privilege or runs scripts.
  for (const auto& a : net) {
    EXPECT_FALSE(a == "-O" || a == "-sS" || a == "-sU" || a == "-A" ||
                 a.starts_with("--script"))
        << a;
  }
}

TEST(ToolPlan, ScanningOutsideTheBoxsNetworksIsConfirmedAndSaid) {
  Refused({{"tool", "scan"}, {"target", "198.51.100.7"}},
          "outside this box's own networks: confirm");
  Refused({{"tool", "scan"}, {"target", "far.example"}},
          "outside this box's own networks");
  // A network beside the box's own is not inside it.
  Refused({{"tool", "scan"}, {"target", "10.9.2.0/24"}},
          "outside this box's own networks");
  Refused({{"tool", "scan"}, {"target", "198.51.100.7"},
           {"outside", "on"}},
          "confirm");
  const auto p = Plan({{"tool", "scan"}, {"target", "198.51.100.7"},
                       {"outside", "yes"}});
  ASSERT_TRUE(p.has_value());
  EXPECT_TRUE(p->outside);
  EXPECT_TRUE(p->params["outside"].get<bool>());
}

TEST(ToolPlan, AScanIsBoundedAndHasNoUdp) {
  Refused({{"tool", "scan"}, {"target", "10.0.0.0/8"}, {"outside", "yes"}},
          "a /24 (IPv4) or a /120 (IPv6) at most");
  Refused({{"tool", "scan"}, {"target", "fd00:9::/64"}},
          "at most");
  Refused({{"tool", "scan"}, {"target", "10.9.0.2/33"}}, "is not a target");
  Refused({{"tool", "scan"}, {"target", "10.9.0.2"}, {"profile", "udp"}},
          "needs raw sockets");
  Refused({{"tool", "scan"}, {"target", "10.9.0.2"}, {"profile", "os"}},
          "is not quick, ports or service");
  Refused({{"tool", "scan"}, {"target", "10.9.0.2"}, {"profile", "ports"}},
          "which ports");
  Refused({{"tool", "scan"}, {"target", "10.9.0.2"}, {"profile", "ports"},
           {"ports", "22,--script=all"}},
          "is not a list of ports");
  Refused({{"tool", "scan"}, {"target", "unknown.lab.test"}},
          "does not resolve");
  Refused({{"tool", "scan"}, {"target", "10.9.0.2"}}, "the package nmap",
          Bare());
}

TEST(ToolPlan, InsideIsTheBoxsAddressesAndTheirNetworks) {
  const auto nets = Box().nets;
  EXPECT_TRUE(InsideNets("10.9.0.200", 32, nets));
  EXPECT_TRUE(InsideNets("10.9.0.0", 24, nets));
  EXPECT_TRUE(InsideNets("10.9.0.128", 25, nets));
  EXPECT_FALSE(InsideNets("10.9.0.0", 23, nets));
  EXPECT_FALSE(InsideNets("10.9.2.1", 32, nets));
  EXPECT_TRUE(InsideNets("fd00:9::abcd", 128, nets));
  EXPECT_FALSE(InsideNets("fd00:8::1", 128, nets));
  EXPECT_FALSE(InsideNets("not an address", 32, nets));
}

TEST(ToolPlan, AnHttpCheckFetchesOnePlainUrlAndNothingElse) {
  EXPECT_EQ(ArgvOf({{"tool", "http"}, {"url", "https://10.9.0.2/"}}),
            (Argv{"curl", "-q", "-sS", "-g", "-k", "-o", "/dev/null",
                  "--max-time", "15", "--connect-timeout", "5", "--proto",
                  "=http,https", "--max-redirs", "0", "--max-filesize",
                  "10M", "-w", "%{json}\\n", "--", "https://10.9.0.2/"}));
  for (const char* ok :
       {"http://10.9.0.2", "https://www.lab.test:8443/a/b?c=d&e=f#x",
        "https://[fd00:9::2]:443/", "http://nas/", "https://a.b/~x/%20y"}) {
    EXPECT_TRUE(PlainUrl(ok).has_value()) << ok;
  }
  for (const char* no :
       {"", "ftp://x/", "file:///etc/passwd", "gopher://x/", "x",
        "https://user:pw@host/", "https://host:/", "https://host:0/",
        "https://host:99999/", "https://-host/", "https://ho st/",
        "https://host/a b", "https://host/\"", "https://host/'",
        "https://host/{a,b}", "https://host/[1-9]", "https://host/\\",
        "https://[::1/", "https://[nothex]/", "https://host/\n",
        "https://host/`id`", "HTTPS://host/"}) {
    EXPECT_FALSE(PlainUrl(no).has_value()) << no;
  }
  EXPECT_FALSE(PlainUrl("https://h/" + std::string(2000, 'a')).has_value());
  const auto p = Plan({{"tool", "http"}, {"url", "https://10.9.0.2/"}});
  ASSERT_TRUE(p.has_value());
  EXPECT_EQ(p->most_line, 64U * 1024U);
  Refused({{"tool", "http"}, {"url", "https://x/"}}, "the package curl",
          Bare());
}

TEST(ToolPlan, ThePageIsToldWhatIsInstalledAndWhatHoldsIt) {
  const auto all = ToolPrograms(Box());
  EXPECT_TRUE(all["scan"]["installed"].get<bool>());
  EXPECT_EQ(all["trace"]["program"], "f-probe");
  EXPECT_TRUE(all["trace"]["live"].get<bool>());
  const auto none = ToolPrograms(Bare());
  EXPECT_FALSE(none["dns"]["installed"].get<bool>());
  EXPECT_EQ(none["dns"]["package"], "bind9-dnsutils");
  EXPECT_EQ(none["trace"]["program"], "tracepath");
}

}  // namespace
}  // namespace einheit::adapters::fw
