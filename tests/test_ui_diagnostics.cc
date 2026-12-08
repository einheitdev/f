/// @file test_ui_diagnostics.cc
/// @brief Network, Diagnostics: what a form may become (an argument
/// vector and nothing else), how often, what a run is held to, and the
/// neighbour table.

#include <unistd.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/diagnostics.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

TEST(DiagTarget, IsAnAddressOrAHostNameAndNothingElse) {
  for (const char* ok : {"192.0.2.1", "10.9.0.2", "2001:db8::1", "::1",
                         "fe80::1"}) {
    EXPECT_TRUE(IsDiagAddress(ok)) << ok;
  }
  for (const char* no : {"", "192.0.2", "192.0.2.1/24", "fe80::1%eth0",
                         "1.2.3.4 ", "-1.2.3.4", "0x7f.1"}) {
    EXPECT_FALSE(IsDiagAddress(no)) << no;
  }
  for (const char* ok : {"example.net", "a", "nas.lab.example", "xn--bcher",
                         "host-1.example", "9gag.com", "A.B"}) {
    EXPECT_TRUE(IsDiagHostName(ok)) << ok;
  }
  for (const char* no :
       {"", "-c", "-example.net", "example-.net", "example..net",
        ".example.net", "example.net.", "exa mple.net", "a;b", "a|b",
        "a&b", "$(id)", "`id`", "a\nb", "a\tb", "a/b", "a\\b", "a'b",
        "a\"b", "a>b", "a*b", "a_b", "a,b", "a=b", "caf\xc3\xa9.example",
        "--help", "a.-b"}) {
    EXPECT_FALSE(IsDiagHostName(no)) << no;
  }
  EXPECT_FALSE(IsDiagHostName(std::string(254, 'a')));
  EXPECT_FALSE(IsDiagHostName(std::string(64, 'a') + ".example"));
  EXPECT_TRUE(IsDiagHostName(std::string(63, 'a') + ".example"));
}

TEST(DiagPrograms, AreFoundInAFixedListAndNeverByAPath) {
  EXPECT_EQ(DiagProgramDirs(),
            (std::vector<std::string>{"/usr/bin", "/usr/sbin", "/bin",
                                      "/sbin"}));
  EXPECT_EQ(FindDiagProgram("../bin/sh"), "");
  EXPECT_EQ(FindDiagProgram("/bin/sh"), "");
  EXPECT_EQ(FindDiagProgram(""), "");
  EXPECT_EQ(FindDiagProgram("no-such-program-anywhere"), "");
  const auto echo = FindDiagProgram("echo");
  ASSERT_FALSE(echo.empty());
  EXPECT_EQ(echo.front(), '/');
}

TEST(Neighbours, AreReadFromIpAsJson) {
  const auto rows = ParseIpNeighbours(R"([
    {"dst":"10.9.0.2","dev":"lan0","lladdr":"de:17:b1:98:4c:4c",
     "state":["REACHABLE"]},
    {"dst":"10.9.0.9","dev":"lan0","state":["FAILED"]},
    {"dst":"fe80::1","dev":"eth0","lladdr":"66:8f:54:36:86:5b",
     "router":null,"state":["STALE"]},
    {"dst":"172.17.0.1","dev":"eth0","lladdr":"02:42:ac:11:00:01",
     "state":["DELAY"]},
    {"dst":"not an address","dev":"eth0","lladdr":"x","state":["STALE"]},
    {"dst":"10.9.0.3","dev":"<script>","state":["STALE"]},
    {"dst":"10.9.0.4","dev":"lan0","lladdr":"<img src=x>",
     "state":["<b>"]},
    "junk"])");
  ASSERT_EQ(rows.size(), 5u);
  // Sorted by port, family, address.
  EXPECT_EQ(rows[0], (json{{"address", "172.17.0.1"},
                           {"mac", "02:42:ac:11:00:01"}, {"dev", "eth0"},
                           {"state", "delay"}, {"family", 4},
                           {"router", false}}));
  EXPECT_EQ(rows[1]["address"], "fe80::1");
  EXPECT_EQ(rows[1]["family"], 6);
  EXPECT_TRUE(rows[1]["router"].get<bool>());
  EXPECT_EQ(rows[2]["address"], "10.9.0.2");
  EXPECT_EQ(rows[2]["state"], "reachable");
  // What is not a MAC or a state word is not carried.
  EXPECT_EQ(rows[3]["address"], "10.9.0.4");
  EXPECT_EQ(rows[3]["mac"], "");
  EXPECT_EQ(rows[3]["state"], "unknown");
  // Asked for and silent: kept, with no MAC.
  EXPECT_EQ(rows[4]["address"], "10.9.0.9");
  EXPECT_EQ(rows[4]["mac"], "");
  EXPECT_EQ(rows[4]["state"], "failed");
  EXPECT_TRUE(ParseIpNeighbours("").empty());
  EXPECT_TRUE(ParseIpNeighbours("{}").empty());
  EXPECT_TRUE(ParseIpNeighbours("not json").empty());
}

TEST(Neighbours, AreReadFromProcWhereThereIsNoIp) {
  const auto rows = ParseProcArp(
      "IP address       HW type     Flags       HW address            "
      "Mask     Device\n"
      "10.9.1.2         0x1         0x2         ca:fb:69:ff:11:e4     "
      "*        g1\n"
      "10.9.0.9         0x1         0x0         00:00:00:00:00:00     "
      "*        lan0\n"
      "garbage\n");
  ASSERT_EQ(rows.size(), 2u);
  EXPECT_EQ(rows[0], (json{{"address", "10.9.1.2"},
                           {"mac", "ca:fb:69:ff:11:e4"}, {"dev", "g1"},
                           {"state", "reachable"}, {"family", 4},
                           {"router", false}}));
  EXPECT_EQ(rows[1]["state"], "incomplete");
  EXPECT_EQ(rows[1]["mac"], "");
}

TEST(Neighbours, ThePageNamesEachPortsZoneAndWhatAStateMeans) {
  const auto rows = ParseIpNeighbours(R"([
    {"dst":"10.9.0.2","dev":"lan0","lladdr":"de:17:b1:98:4c:4c",
     "state":["REACHABLE"]},
    {"dst":"10.9.0.9","dev":"lan0","state":["FAILED"]},
    {"dst":"172.17.0.1","dev":"eth0","lladdr":"02:42:ac:11:00:01",
     "state":["STALE"]}])");
  const auto v = NeighboursView(
      rows, true, "ip neigh",
      "zones:\n  lan:\ninterfaces:\n  lan0:\n"
      "    mac: \"02:00:00:00:00:11\"\n    address: 10.9.0.1/24\n"
      "    zone: lan\n");
  EXPECT_TRUE(v["read"].get<bool>());
  EXPECT_EQ(v["count"], 3);
  EXPECT_EQ(v["source"], "ip neigh");
  EXPECT_EQ(v["neighbours"][0]["zone"], "");
  EXPECT_EQ(v["neighbours"][0]["state_class"], "");
  EXPECT_EQ(v["neighbours"][1]["zone"], "lan");
  EXPECT_EQ(v["neighbours"][1]["state_class"], "good");
  EXPECT_EQ(v["neighbours"][2]["state_class"], "bad");
  // Not read is not empty.
  const auto none = NeighboursView(json::array(), false, "", "");
  EXPECT_FALSE(none["read"].get<bool>());
  EXPECT_EQ(none["count"], 0);
}

}  // namespace
}  // namespace einheit::adapters::fw
