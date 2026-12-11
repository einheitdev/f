// The Changes area: which group each hunk belongs to, what each part
// of system.yaml means in words, the ticks of `review`, and what the
// checkers say put on the lines they are about.

#include "adapters/fw/changes_view.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <vector>

#include "adapters/fw/policy_check.h"

namespace fw = einheit::adapters::fw;
using json = nlohmann::json;

namespace {

// A box as the scenario has it before the change.
constexpr const char* kLive = R"(addressing: f
hostname: fw-01
timezone: UTC

zones:
  wan:
    ipv6: off
  lan:
    ipv6: off

interfaces:
  eth0:
    mac: "52:54:00:aa:bb:01"
    address: 192.0.2.2/24
    gateway: 192.0.2.1
    zone: wan
  lan0:
    mac: "52:54:00:aa:bb:02"
    address: 10.9.0.1/24
    zone: lan

services:
  dhcp:
    - zone: lan
      range: 10.9.0.100-10.9.0.150
      lease: 12h
      options:
        66: "10.9.0.5"
        42: "10.9.0.7"
  dns:
    - zone: lan
      upstream: [9.9.9.9]
  dns_hosts:
    - name: router.lab.example
      address: 10.9.0.1
    - name: old.lab.example
      address: 10.9.0.9
  ntp:
    - zone: lan
      upstream: [pool.ntp.org]

ssh:
  port: 22
  password: on
)";

// The same box after the change.
constexpr const char* kCand = R"(addressing: f
hostname: fw-01
timezone: Europe/Berlin

zones:
  wan:
    ipv6: off
  lan:
    ipv6: off
  guests:
    ipv6: off

interfaces:
  eth0:
    mac: "52:54:00:aa:bb:01"
    address: 192.0.2.2/24
    gateway: 192.0.2.254
    zone: wan
  lan0:
    mac: "52:54:00:aa:bb:02"
    address: 10.9.0.1/24
    zone: lan
  lan0.20:
    vlan: 20
    parent: lan0
    address: 10.9.1.1/24
    zone: guests

routes:
  - to: 172.16.0.0/16
    via: 10.9.0.254
    metric: 100

services:
  dhcp:
    - zone: lan
      range: 10.9.0.0/24
      lease: 12h
      options:
        66: "10.9.0.6"
        150: "10.9.0.8"
      reservations:
        - {mac: "52:54:00:3a:7c:01", address: 10.9.0.7, hostname: nas}
    - zone: guests
      range: 10.9.1.100-10.9.1.199
      lease: 2h
  dns:
    - zone: lan
      upstream: [9.9.9.9, 1.1.1.1]
    - zone: guests
      upstream: [9.9.9.9]
  dns_hosts:
    - name: router.lab.example
      address: 10.9.0.2
    - name: nas.lab.example
      address: 10.9.0.7
  ntp:
    - zone: lan
      upstream: [pool.ntp.org]
    - zone: guests

logging:
  remote:
    - host: 192.0.2.5
      port: 514
      protocol: udp

ssh:
  port: 2222
  password: off
)";

auto Texts(const json& summary) -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& i : summary) out.push_back(fw::SummaryText(i));
  return out;
}

auto Has(const std::vector<std::string>& v, const std::string& s) -> bool {
  for (const auto& x : v) {
    if (x == s) return true;
  }
  return false;
}

auto GroupById(const json& groups, const std::string& id) -> json {
  for (const auto& g : groups) {
    if (g.value("id", "") == id) return g;
  }
  return nullptr;
}

auto Ids(const json& groups) -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& g : groups) out.push_back(g.value("id", ""));
  return out;
}

// A policy file's change as PolicyChanges::Diff lists it.
auto FileChange(const std::string& name, const std::string& a,
                const std::string& b) -> json {
  auto d = fw::DiffSummary(a, b);
  return {{"name", name},
          {"state", a == b ? "same" : a.empty() ? "added" : "changed"},
          {"added", d.value("added", 0)},
          {"removed", d.value("removed", 0)},
          {"diff", d}};
}

auto Summary(const std::string& id) -> std::vector<std::string> {
  return Texts(fw::SummariseSystem(kLive, kCand, id));
}

}  // namespace

// ---- which group a line belongs to -----------------------------------

TEST(ChangesYamlPaths, KeysOfEveryLine) {
  const auto p = fw::YamlKeyPaths(
      "services:\n"
      "  dhcp:\n"
      "    - zone: lan\n"
      "      range: 10.9.0.0/24\n"
      "      reservations:\n"
      "        - {mac: \"aa\", address: 10.9.0.7}\n"
      "\n"
      "  # the forwarders\n"
      "  dns:\n"
      "    - zone: lan\n"
      "interfaces:\n"
      "  eth0:\n"
      "    gateway: 192.0.2.1\n");
  ASSERT_EQ(p.size(), 13u);
  EXPECT_EQ(p[0], (std::vector<std::string>{"services"}));
  EXPECT_EQ(p[2], (std::vector<std::string>{"services", "dhcp", "zone"}));
  EXPECT_EQ(p[3], (std::vector<std::string>{"services", "dhcp", "range"}));
  EXPECT_EQ(p[5],
            (std::vector<std::string>{"services", "dhcp", "reservations"}));
  // A blank line and a comment go with what follows them.
  EXPECT_EQ(p[6], (std::vector<std::string>{"services", "dns"}));
  EXPECT_EQ(p[7], (std::vector<std::string>{"services", "dns"}));
  EXPECT_EQ(p[12],
            (std::vector<std::string>{"interfaces", "eth0", "gateway"}));
}

TEST(ChangesYamlPaths, GroupOfEachSection) {
  auto id = [](std::vector<std::string> p) {
    return fw::YamlGroupOf(p).id;
  };
  EXPECT_EQ(id({"interfaces", "lan0", "address"}), "sys-interfaces");
  EXPECT_EQ(id({"zones", "guests"}), "sys-interfaces");
  EXPECT_EQ(id({"addressing"}), "sys-interfaces");
  // A port's gateway is a route.
  EXPECT_EQ(id({"interfaces", "eth0", "gateway"}), "sys-routes");
  EXPECT_EQ(id({"routes", "to"}), "sys-routes");
  EXPECT_EQ(id({"services", "dhcp", "range"}), "sys-dhcp");
  EXPECT_EQ(id({"services", "dns"}), "sys-dns");
  EXPECT_EQ(id({"services", "dns_hosts", "name"}), "sys-dns");
  EXPECT_EQ(id({"services", "ntp"}), "sys-ntp");
  EXPECT_EQ(id({"logging", "remote", "host"}), "sys-logging");
  EXPECT_EQ(id({"ssh", "port"}), "sys-ssh");
  EXPECT_EQ(id({"hostname"}), "sys-hostname");
  EXPECT_EQ(id({"timezone"}), "sys-timezone");
  EXPECT_EQ(id({"editor"}), "sys-editor");
  EXPECT_EQ(id({"metrics", "port"}), "sys-metrics");
  EXPECT_EQ(fw::YamlGroupOf({"metrics"}).section, "services");
  EXPECT_EQ(id({"backups", "keep"}), "sys-backups");
  EXPECT_EQ(id({"history", "remote"}), "sys-history");
  // `services:` alone opens a section: it has no group of its own.
  EXPECT_EQ(id({"services"}), "");
  // The other files of /etc/f.
  EXPECT_EQ(fw::YamlGroupOf({"review"}, "change-rules.yaml").id,
            "set-rules");
  EXPECT_EQ(fw::YamlGroupOf({"remote"}, "history.yaml").title,
            "History remote");
}

TEST(ChangesGroups, EverySystemHunkInItsGroup) {
  fw::ChangesInput in;
  in.system_live = kLive;
  in.system_candidate = kCand;
  const auto groups = fw::ChangeGroups(in);
  // Network, then services, then settings.
  EXPECT_EQ(Ids(groups),
            (std::vector<std::string>{"sys-interfaces", "sys-routes",
                                      "sys-dhcp", "sys-dns", "sys-ntp",
                                      "sys-logging", "sys-ssh",
                                      "sys-timezone"}));
  // Every changed line is in exactly one group, and the totals add up.
  const auto whole = fw::DiffSummary(kLive, kCand);
  int added = 0, removed = 0;
  for (const auto& g : groups) {
    added += g.value("added", 0);
    removed += g.value("removed", 0);
    for (const auto& r : g["rows"]) {
      const auto k = r.value("kind", "");
      EXPECT_TRUE(k == "ctx" || k == "add" || k == "del" || k == "gap");
    }
  }
  EXPECT_EQ(added, whole.value("added", 0));
  EXPECT_EQ(removed, whole.value("removed", 0));
  // The gateway line of eth0 is the Routes group's, not the
  // interfaces'.
  auto has_line = [](const json& g, const std::string& text) {
    for (const auto& r : g["rows"]) {
      if (r.value("kind", "") != "ctx" &&
          r.value("text", "").find(text) != std::string::npos) {
        return true;
      }
    }
    return false;
  };
  EXPECT_TRUE(has_line(GroupById(groups, "sys-routes"),
                       "gateway: 192.0.2.254"));
  EXPECT_FALSE(has_line(GroupById(groups, "sys-interfaces"),
                        "gateway: 192.0.2.254"));
  // `routes:` opens the routes section and is the routes group's.
  EXPECT_TRUE(has_line(GroupById(groups, "sys-routes"), "routes:"));
  // The guests' NTP and DNS lines are their services'.
  EXPECT_TRUE(has_line(GroupById(groups, "sys-dns"), "nas.lab.example"));
  EXPECT_TRUE(has_line(GroupById(groups, "sys-dhcp"), "zone: guests"));
  EXPECT_TRUE(has_line(GroupById(groups, "sys-ntp"), "zone: guests"));
  // The path says which keys.
  EXPECT_EQ(GroupById(groups, "sys-dns").value("path", ""),
            "system.yaml › services.dns, services.dns_hosts");
  EXPECT_EQ(GroupById(groups, "sys-interfaces").value("path", ""),
            "system.yaml › interfaces, zones");
}

TEST(ChangesGroups, ServicesHeaderGoesWithWhatItOpens) {
  fw::ChangesInput in;
  in.system_live = "hostname: a\n";
  in.system_candidate =
      "hostname: a\n"
      "services:\n"
      "  ntp:\n"
      "    - zone: lan\n";
  const auto groups = fw::ChangeGroups(in);
  ASSERT_EQ(groups.size(), 1u);
  EXPECT_EQ(groups[0].value("id", ""), "sys-ntp");
  EXPECT_EQ(groups[0].value("added", 0), 3);
}

TEST(ChangesGroups, OnePolicyFile) {
  fw::ChangesInput in;
  in.policy_source = "/etc/f/rules.fw";
  in.policy_files = json::array(
      {FileChange("rules.fw", "zone wan = [eth0]\n@xdp(wan)\ndefault drop\n",
                  "zone wan = [eth0]\n@xdp(wan)\nallow if pkt.proto == icmp"
                  "\ndefault drop\n")});
  in.test_files = json::array(
      {FileChange("ping.pkt", "", "name: ping\n"),
       FileChange("same.pkt", "x\n", "x\n")});
  const auto groups = fw::ChangeGroups(in);
  ASSERT_EQ(groups.size(), 2u);
  EXPECT_EQ(groups[0].value("id", ""), "fw-rules");
  EXPECT_EQ(groups[0].value("title", ""), "rules.fw");
  EXPECT_EQ(groups[0].value("path", ""), "/etc/f/rules.fw");
  EXPECT_EQ(groups[0].value("lang", ""), "fwl");
  EXPECT_EQ(groups[0].value("added", 0), 1);
  EXPECT_EQ(groups[1].value("id", ""), "pkt-ping");
  EXPECT_EQ(groups[1].value("title", ""), "tests/ping.pkt");
  EXPECT_EQ(groups[1].value("path", ""), "/etc/f/tests/ping.pkt");
  EXPECT_EQ(groups[1].value("section", ""), "policy");
}

TEST(ChangesGroups, PolicyDirectoryOneGroupPerChangedFile) {
  fw::ChangesInput in;
  in.policy_source = "/etc/f/policy";
  in.policy_directory = true;
  in.policy_files = json::array(
      {FileChange("main.fw", "zone wan = [eth0]\n", "zone wan = [eth0]\n"),
       FileChange("zones/wan.fw", "@xdp(wan)\ndefault drop\n",
                  "@xdp(wan)\nallow if pkt.proto == icmp\ndefault drop\n"),
       FileChange("zones/guests.fw", "", "@xdp(guests)\ndefault drop\n")});
  const auto groups = fw::ChangeGroups(in);
  EXPECT_EQ(Ids(groups),
            (std::vector<std::string>{"fw-zones-wan", "fw-zones-guests"}));
  EXPECT_EQ(groups[0].value("path", ""), "/etc/f/policy/zones/wan.fw");
  EXPECT_EQ(groups[1].value("state", ""), "added");
  const auto sections = fw::ChangeSections(groups);
  ASSERT_EQ(sections.size(), 1u);
  EXPECT_EQ(sections[0].value("key", ""), "policy");
  EXPECT_EQ(sections[0].value("added", 0), 3);
}

TEST(ChangesGroups, DigestFollowsWhatTheGroupShows) {
  fw::ChangesInput a, b;
  a.system_live = b.system_live = kLive;
  a.system_candidate = kCand;
  std::string other = kCand;
  other.replace(other.find("Europe/Berlin"), 13, "Europe/Vienna");
  b.system_candidate = other;
  const auto ga = fw::ChangeGroups(a);
  const auto gb = fw::ChangeGroups(b);
  EXPECT_EQ(GroupById(ga, "sys-dns").value("digest", ""),
            GroupById(gb, "sys-dns").value("digest", ""));
  EXPECT_NE(GroupById(ga, "sys-timezone").value("digest", ""),
            GroupById(gb, "sys-timezone").value("digest", ""));
}

// ---- in words ------------------------------------------------------------

TEST(ChangesWords, Interfaces) {
  const auto s = Summary("sys-interfaces");
  EXPECT_TRUE(Has(s, "zone guests")) << s.size();
  EXPECT_TRUE(Has(s, "lan0.20 VLAN 20 on lan0 · 10.9.1.1/24 · guests"));
  EXPECT_EQ(s.size(), 2u);
}

TEST(ChangesWords, InterfaceChanged) {
  const auto s = Texts(fw::SummariseSystem(
      "interfaces:\n  lan0:\n    address: 10.9.0.1/24\n    zone: lan\n",
      "interfaces:\n  lan0:\n    address: dhcp\n    zone: guests\n",
      "sys-interfaces"));
  EXPECT_TRUE(Has(s, "lan0: address 10.9.0.1/24 → dhcp"));
  EXPECT_TRUE(Has(s, "lan0: service zone lan → guests"));
}

TEST(ChangesWords, RoutesAndGateway) {
  const auto s = Summary("sys-routes");
  EXPECT_TRUE(Has(s, "172.16.0.0/16 via 10.9.0.254 · metric 100"));
  EXPECT_TRUE(Has(s, "eth0: gateway 192.0.2.1 → 192.0.2.254"));
  const auto gone = Texts(fw::SummariseSystem(
      "interfaces:\n  eth0:\n    address: 192.0.2.2/24\n"
      "    gateway: 192.0.2.1\n"
      "routes:\n  - to: 10.0.0.0/8\n    via: 192.0.2.9\n",
      "interfaces:\n  eth0:\n    address: 192.0.2.2/24\n"
      "routes:\n  - to: 10.0.0.0/8\n    via: 192.0.2.8\n",
      "sys-routes"));
  EXPECT_TRUE(Has(gone, "10.0.0.0/8: via 192.0.2.9 → via 192.0.2.8"));
  EXPECT_TRUE(Has(gone, "eth0: gateway 192.0.2.1"));
}

TEST(ChangesWords, DhcpPrefixRangesOptionsReservations) {
  const auto s = Summary("sys-dhcp");
  EXPECT_TRUE(Has(s, "lan: range 10.9.0.100-10.9.0.150 → 10.9.0.0/24"));
  EXPECT_TRUE(Has(s, "lan: nas 52:54:00:3a:7c:01 → 10.9.0.7"));
  EXPECT_TRUE(Has(s, "guests: 10.9.1.100-10.9.1.199 · lease 2h"));
  EXPECT_TRUE(Has(s, "lan: option 66 10.9.0.5 → 10.9.0.6"));
  EXPECT_TRUE(Has(s, "lan: option 150 10.9.0.8"));
  EXPECT_TRUE(Has(s, "lan: option 42"));
  const auto more = Texts(fw::SummariseSystem(
      "services:\n  dhcp:\n    - zone: lan\n      range: 10.9.0.0/24\n"
      "      lease: 12h\n",
      "services:\n  dhcp:\n    - zone: lan\n"
      "      range: 10.9.0.0/25, 10.9.0.200-10.9.0.250\n"
      "      lease: 30m\n      static_only: true\n"
      "      dns_servers: [10.9.0.53]\n      domain: lab.example\n",
      "sys-dhcp"));
  EXPECT_TRUE(Has(more, "lan: range 10.9.0.0/24 → 10.9.0.0/25, "
                        "10.9.0.200-10.9.0.250"));
  EXPECT_TRUE(Has(more, "lan: lease 12h → 30m"));
  EXPECT_TRUE(Has(more, "lan: reserved devices only off → on"));
  EXPECT_TRUE(Has(more, "lan: DNS servers default → 10.9.0.53"));
  EXPECT_TRUE(Has(more, "lan: domain none → lab.example"));
  const auto off = Texts(fw::SummariseSystem(
      "services:\n  dhcp:\n    - zone: lan\n      range: 10.9.0.0/24\n",
      "services: {}\n", "sys-dhcp"));
  EXPECT_TRUE(Has(off, "lan: no DHCP server"));
}

TEST(ChangesWords, DnsForwardersAndHostRecords) {
  const auto s = Summary("sys-dns");
  EXPECT_TRUE(Has(s, "lan: upstream 9.9.9.9 → 9.9.9.9, 1.1.1.1"));
  EXPECT_TRUE(Has(s, "guests: upstream 9.9.9.9"));
  EXPECT_TRUE(Has(s, "nas.lab.example → 10.9.0.7"));
  EXPECT_TRUE(Has(s, "router.lab.example: 10.9.0.1 → 10.9.0.2"));
  EXPECT_TRUE(Has(s, "old.lab.example 10.9.0.9"));
}

TEST(ChangesWords, Ntp) {
  const auto s = Summary("sys-ntp");
  EXPECT_EQ(s, (std::vector<std::string>{"serve guests"}));
}

TEST(ChangesWords, Ssh) {
  const auto s = Summary("sys-ssh");
  EXPECT_TRUE(Has(s, "port 22 → 2222"));
  EXPECT_TRUE(Has(s, "password login on → off"));
}

TEST(ChangesWords, Logging) {
  EXPECT_EQ(Summary("sys-logging"),
            (std::vector<std::string>{"192.0.2.5:514 · udp"}));
}

TEST(ChangesWords, TimeZoneAndHostName) {
  EXPECT_EQ(Summary("sys-timezone"),
            (std::vector<std::string>{"time zone UTC → Europe/Berlin"}));
  const auto s = Texts(fw::SummariseSystem("hostname: fw-01\n",
                                           "hostname: fw-02\n",
                                           "sys-hostname"));
  EXPECT_EQ(s, (std::vector<std::string>{"host name fw-01 → fw-02"}));
}

TEST(ChangesWords, Editor) {
  EXPECT_EQ(Texts(fw::SummariseSystem("", "editor: vim\n", "sys-editor")),
            (std::vector<std::string>{"editor vim"}));
  EXPECT_EQ(Texts(fw::SummariseSystem("editor: vim\n", "editor: emacs\n",
                                      "sys-editor")),
            (std::vector<std::string>{"editor vim → emacs"}));
  EXPECT_EQ(Texts(fw::SummariseSystem("editor: vim\n", "", "sys-editor")),
            (std::vector<std::string>{"editor vim (none configured)"}));
}

TEST(ChangesWords, SectionsTheModelDoesNotKnow) {
  // metrics, backups and the history's remote, as a later f writes
  // them: said key by key.
  const auto m = Texts(fw::SummariseSystem(
      "metrics:\n  port: 9890\n  listen: [10.9.0.1]\n",
      "metrics:\n  port: 9891\n  listen: [10.9.0.1, ::1]\n  auth: on\n",
      "sys-metrics"));
  EXPECT_TRUE(Has(m, "port 9890 → 9891"));
  EXPECT_TRUE(Has(m, "listen 10.9.0.1 → 10.9.0.1, ::1"));
  EXPECT_TRUE(Has(m, "auth on"));
  const auto b = Texts(fw::SummariseSystem(
      "backups:\n  schedule: daily\n  keep_last: 7\n",
      "backups:\n  schedule: weekly\n  keep_last: 7\n", "sys-backups"));
  EXPECT_EQ(b, (std::vector<std::string>{"schedule daily → weekly"}));
  const auto h = Texts(fw::SummariseYaml(
      "remote: \"\"\nbranch: main\n",
      "remote: git@git.example:box.git\nbranch: main\n"));
  EXPECT_EQ(h, (std::vector<std::string>{
                   "remote none → git@git.example:box.git"}));
}

TEST(ChangesWords, ChangeRulesFile) {
  fw::ChangesInput in;
  in.other_files.push_back(
      {"change-rules.yaml",
       {"review: off\ncomment: off\nconfirm-max: 30\n",
        "review: on\ncomment: off\nconfirm-max: 60\n"}});
  const auto groups = fw::ChangeGroups(in);
  ASSERT_EQ(groups.size(), 1u);
  EXPECT_EQ(groups[0].value("id", ""), "set-rules");
  EXPECT_EQ(groups[0].value("section", ""), "settings");
  const auto s = Texts(groups[0]["summary"]);
  EXPECT_TRUE(Has(s, "review off → on"));
  EXPECT_TRUE(Has(s, "confirm-max 30 → 60"));
}

TEST(ChangesWords, FwlLinesAsStatements) {
  const auto rows = fw::DiffSummary(
      "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
      "allow if pkt.proto == tcp and pkt.dst_port == 8080\n",
      "# only the admins\n"
      "allow if pkt.proto == tcp and pkt.dst_port == 22 and pkt.src_ip in "
      "admins\n")["rows"];
  const auto s = Texts(fw::SummariseLines(rows));
  ASSERT_EQ(s.size(), 2u);
  EXPECT_EQ(s[0],
            "allow if pkt.proto == tcp and pkt.dst_port == 22 → allow if "
            "pkt.proto == tcp and pkt.dst_port == 22 and pkt.src_ip in "
            "admins");
  EXPECT_EQ(s[1], "allow if pkt.proto == tcp and pkt.dst_port == 8080");
}

// ---- viewed ----------------------------------------------------------------

TEST(ChangesViewed, PerUserPerContent) {
  fw::ChangesInput in;
  in.system_live = kLive;
  in.system_candidate = kCand;
  auto groups = fw::ChangeGroups(in);
  fw::ViewedLog log;
  auto p = log.Apply("ada", &groups);
  EXPECT_EQ(p.value("viewed", -1), 0);
  EXPECT_EQ(p.value("total", 0), 8);
  for (const auto& g : groups) {
    log.Set("ada", g.value("id", ""), g.value("digest", ""), true);
  }
  p = log.Apply("ada", &groups);
  EXPECT_TRUE(p.value("all", false));
  // Somebody else has read nothing.
  EXPECT_EQ(log.Apply("bob", &groups).value("viewed", -1), 0);
  // An edit of one group makes that group unread again, and only it.
  std::string other = kCand;
  other.replace(other.find("Europe/Berlin"), 13, "Europe/Vienna");
  in.system_candidate = other;
  auto edited = fw::ChangeGroups(in);
  p = log.Apply("ada", &edited);
  EXPECT_EQ(p.value("viewed", 0), 7);
  EXPECT_FALSE(p.value("all", true));
  EXPECT_FALSE(GroupById(edited, "sys-timezone").value("viewed", true));
  // Unticking.
  log.Set("ada", "sys-dns", "", false);
  EXPECT_EQ(log.Apply("ada", &edited).value("viewed", 0), 6);
  log.Clear("ada");
  EXPECT_EQ(log.Apply("ada", &edited).value("viewed", -1), 0);
}

TEST(ChangesViewed, KeptAcrossARestart) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("viewed-" + std::to_string(::getpid()));
  std::filesystem::remove_all(dir);
  json groups = json::array({{{"id", "fw-main"}, {"digest", "d1"}}});
  {
    fw::ViewedLog log(dir.string());
    log.Set("ada", "fw-main", "d1", true);
  }
  fw::ViewedLog again(dir.string());
  EXPECT_TRUE(again.Apply("ada", &groups).value("all", false));
  std::filesystem::remove_all(dir);
}

// ---- the checks on their lines ---------------------------------------------

TEST(ChangesChecks, DecidingLine) {
  EXPECT_EQ(fw::DecidingLine("expected allow, got drop (the default, line "
                             "16)"),
            16);
  EXPECT_EQ(fw::DecidingLine("expected drop, got allow (decided by line 7)"),
            7);
  EXPECT_EQ(fw::DecidingLine("expected allow, got drop"), 0);
}

TEST(ChangesChecks, FailingTestUnderTheLineThatBreaksIt) {
  const std::string wan_live =
      "@xdp(wan)\n"
      "count wan_new\n"
      "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
      "allow if pkt.proto == icmp\n"
      "default drop\n";
  const std::string wan_cand =
      "@xdp(wan)\n"
      "count wan_new\n"
      "allow if pkt.proto == tcp and pkt.dst_port == 22 and pkt.src_ip in "
      "admins\n"
      "allow if pkt.proto == icmp\n"
      "default drop\n";
  fw::ChangesInput in;
  in.policy_source = "/etc/f/policy";
  in.policy_directory = true;
  in.policy_files = json::array(
      {FileChange("main.fw", "zone wan = [eth0]\n",
                  "zone wan = [eth0]\ntable admins { kind = cidr4 }\n"),
       FileChange("zones/wan.fw", wan_live, wan_cand)});
  in.test_files = json::array({FileChange("ntp.pkt", "", "name: ntp\n")});
  auto groups = fw::ChangeGroups(in);
  fw::CheckInput chk;
  chk.check = {{"ok", true}, {"diagnostics", json::array()}};
  chk.test = {
      {"state", "fail"},
      {"passed", 1},
      {"total", 3},
      {"cases",
       json::array(
           {{{"file", "ssh.pkt"},
             {"pass", false},
             {"detail", "expected allow, got drop (the default, line 7)"}},
            {{"file", "ntp.pkt"},
             {"pass", false},
             {"detail", "expected allow, got drop"}},
            {{"file", "ok.pkt"}, {"pass", true}, {"detail", ""}}})}};
  // The assembled text: main.fw has 2 lines, so line 7 is wan.fw:5.
  chk.locate = [](int line) -> std::pair<std::string, int> {
    if (line <= 2) return {"main.fw", line};
    return {"zones/wan.fw", line - 2};
  };
  const auto unplaced = fw::Annotate(&groups, chk);
  EXPECT_TRUE(unplaced.empty());
  const auto wan = GroupById(groups, "fw-zones-wan");
  // The default decided (an unchanged line): the note is under the last
  // line the change put in before it.
  bool under_change = false;
  for (const auto& r : wan["rows"]) {
    if (!r.contains("notes")) continue;
    EXPECT_EQ(r.value("kind", ""), "add");
    EXPECT_EQ(r.value("b", 0), 3);
    EXPECT_EQ(r["notes"][0].value("text", "").substr(0, 8), "ssh.pkt:");
    under_change = true;
  }
  EXPECT_TRUE(under_change);
  ASSERT_EQ(wan["flags"].size(), 1u);
  EXPECT_EQ(wan["flags"][0].value("text", ""), "1 test fails");
  // A failure that names no line is on its own test.
  const auto ntp = GroupById(groups, "pkt-ntp");
  ASSERT_EQ(ntp["notes"].size(), 1u);
  EXPECT_EQ(ntp["rows"][0]["notes"][0].value("source", ""), "tests");
  // A decided line that is a change carries the note itself.
  auto again = fw::ChangeGroups(in);
  chk.test["cases"] = json::array(
      {{{"file", "ssh.pkt"},
        {"pass", false},
        {"detail", "expected drop, got allow (decided by line 5)"}}});
  fw::Annotate(&again, chk);
  bool on_three = false;
  for (const auto& r : GroupById(again, "fw-zones-wan")["rows"]) {
    if (r.contains("notes")) on_three = r.value("b", 0) == 3;
  }
  EXPECT_TRUE(on_three);
}

TEST(ChangesChecks, CompileErrorAndValidatorWarningOnTheirLines) {
  fw::ChangesInput in;
  in.policy_source = "/etc/f/rules.fw";
  in.policy_files = json::array(
      {FileChange("rules.fw", "@xdp(wan)\ndefault drop\n",
                  "@xdp(wan)\nallow if pkt.prto == icmp\ndefault drop\n")});
  in.system_live = kLive;
  in.system_candidate = kCand;
  auto groups = fw::ChangeGroups(in);
  // The logging target's `protocol: udp` line in the candidate.
  int line = 0;
  {
    const auto paths = fw::YamlKeyPaths(kCand);
    for (size_t i = 0; i < paths.size(); ++i) {
      if (!paths[i].empty() && paths[i][0] == "logging" &&
          paths[i].back() == "protocol") {
        line = static_cast<int>(i) + 1;
      }
    }
  }
  ASSERT_GT(line, 0);
  fw::CheckInput chk;
  chk.single_file = "rules.fw";
  chk.check = {{"ok", false},
               {"diagnostics",
                json::array({{{"line", 2},
                              {"col", 10},
                              {"severity", "error"},
                              {"message", "unknown field pkt.prto"}}})}};
  chk.system = {
      {"ok", true},
      {"errors", 0},
      {"warnings", 1},
      {"diagnostics",
       json::array({{{"code", "SC072"},
                     {"severity", "warning"},
                     {"message", "UDP drops lines without saying so"},
                     {"hint", ""},
                     {"line", line}}})}};
  EXPECT_TRUE(fw::Annotate(&groups, chk).empty());
  const auto rules = GroupById(groups, "fw-rules");
  bool on_two = false;
  for (const auto& r : rules["rows"]) {
    if (r.contains("notes")) on_two = r.value("b", 0) == 2;
  }
  EXPECT_TRUE(on_two);
  EXPECT_EQ(rules["flags"][0].value("text", ""), "does not compile");
  const auto logging = GroupById(groups, "sys-logging");
  bool on_protocol = false;
  for (const auto& r : logging["rows"]) {
    if (r.contains("notes")) {
      on_protocol = r.value("b", 0) == line &&
                    r["notes"][0].value("state", "") == "warn";
    }
  }
  EXPECT_TRUE(on_protocol);
  EXPECT_EQ(logging["flags"][0].value("text", ""), "SC072");
  // The strip says the same.
  const auto strip = fw::CheckStrip(
      chk, true, true,
      json::array({{{"name", "rsyslog"}, {"unit", "rsyslog"},
                    {"touched", true}}}),
      {{"state", "good"}, {"value", "#41"}});
  ASSERT_EQ(strip.size(), 5u);
  EXPECT_EQ(strip[0].value("state", ""), "bad");
  EXPECT_EQ(strip[0].value("value", ""), "1 error");
  EXPECT_EQ(strip[2].value("state", ""), "warn");
  EXPECT_EQ(strip[2].value("value", ""), "1 warning");
  EXPECT_EQ(strip[3].value("value", ""), "1 at apply");
  EXPECT_EQ(strip[4].value("value", ""), "#41");
}

TEST(ChangesChecks, StripWithoutAPart) {
  fw::CheckInput chk;
  const auto strip = fw::CheckStrip(chk, false, false, json::array(),
                                    {{"state", "good"}, {"value", "#3"}});
  EXPECT_EQ(strip[0].value("state", ""), "none");
  EXPECT_EQ(strip[1].value("state", ""), "none");
  EXPECT_EQ(strip[2].value("state", ""), "none");
  EXPECT_EQ(strip[3].value("state", ""), "none");
}
