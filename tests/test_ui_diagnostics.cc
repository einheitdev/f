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
using std::chrono::milliseconds;
using std::chrono::seconds;

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

auto All(const std::string&) -> bool { return true; }

auto Form(const std::string& tool, const std::string& target,
          const std::string& count = "", const std::string& wait = "")
    -> json {
  return {{"tool", tool}, {"target", target}, {"count", count},
          {"wait", wait}};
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

TEST(DiagPlan, APingIsAnArgumentVectorWithEveryNumberSaid) {
  const auto plan = PlanDiagnostic(Form("ping", " 10.9.0.2 ", "3", "1"),
                                   All);
  ASSERT_TRUE(plan.has_value()) << plan.error();
  EXPECT_EQ(plan->argv,
            (std::vector<std::string>{"ping", "-n", "-c", "3", "-W", "1",
                                      "-w", "4", "--", "10.9.0.2"}));
  EXPECT_EQ(plan->words, "ping -n -c 3 -W 1 -w 4 -- 10.9.0.2");
  EXPECT_EQ(plan->deadline_s, 5);
  // Empty numbers are the defaults, and a host name is a target.
  const auto def = PlanDiagnostic(Form("ping", "example.net"), All);
  ASSERT_TRUE(def.has_value());
  EXPECT_EQ(def->argv,
            (std::vector<std::string>{"ping", "-n", "-c", "4", "-W", "2",
                                      "-w", "9", "--", "example.net"}));
  // The longest run there can be still has an end.
  const auto most = PlanDiagnostic(Form("ping", "::1", "10", "5"), All);
  ASSERT_TRUE(most.has_value());
  EXPECT_EQ(most->deadline_s, 52);
}

TEST(DiagPlan, ATracerouteIsWhicheverProgramTheBoxHas) {
  const auto both =
      PlanDiagnostic(Form("traceroute", "192.0.2.1", "", "3"), All);
  ASSERT_TRUE(both.has_value()) << both.error();
  EXPECT_EQ(both->argv,
            (std::vector<std::string>{"traceroute", "-n", "-q", "1", "-w",
                                      "3", "-m", "20", "--", "192.0.2.1"}));
  EXPECT_EQ(both->deadline_s, 65);
  const auto path = PlanDiagnostic(
      Form("traceroute", "192.0.2.1"),
      [](const std::string& name) { return name == "tracepath"; });
  ASSERT_TRUE(path.has_value()) << path.error();
  EXPECT_EQ(path->argv,
            (std::vector<std::string>{"tracepath", "-n", "-m", "20", "--",
                                      "192.0.2.1"}));
  const auto none = PlanDiagnostic(Form("traceroute", "192.0.2.1"),
                                   [](const std::string&) { return false; });
  ASSERT_FALSE(none.has_value());
  EXPECT_TRUE(Has(none.error(), "neither traceroute nor tracepath"));
}

TEST(DiagPlan, ALookupAsksTheBoxesResolverAndAnAddressBackwards) {
  const auto name = PlanDiagnostic(Form("lookup", "example.net"), All);
  ASSERT_TRUE(name.has_value()) << name.error();
  EXPECT_EQ(name->argv, (std::vector<std::string>{"getent", "ahosts", "--",
                                                  "example.net"}));
  const auto addr = PlanDiagnostic(Form("lookup", "192.0.2.1"), All);
  ASSERT_TRUE(addr.has_value());
  EXPECT_EQ(addr->argv, (std::vector<std::string>{"getent", "hosts", "--",
                                                  "192.0.2.1"}));
  EXPECT_EQ(addr->deadline_s, 15);
}

TEST(DiagPlan, NothingABrowserSendsBecomesAnOptionOrACommand) {
  for (const char* target :
       {"-c 100000 10.9.0.2", "-f", "--help", "10.9.0.2; id",
        "10.9.0.2 && reboot", "$(reboot)", "`reboot`", "10.9.0.2|nc x 1",
        "10.9.0.2\n-f", "a b", "10.9.0.2 -s 65000", "../../bin/sh",
        "example.net>/etc/f/x", "", " ", "10.9.0.2/24"}) {
    for (const char* tool : {"ping", "traceroute", "lookup"}) {
      const auto plan = PlanDiagnostic(Form(tool, target), All);
      ASSERT_FALSE(plan.has_value()) << tool << " " << target;
      EXPECT_TRUE(Has(plan.error(), "is not a target") ||
                  Has(plan.error(), "which target"))
          << plan.error();
    }
  }
  // A tool that is not one of the three, whatever it is called.
  for (const char* tool : {"", "sh", "ping -f", "/bin/sh", "nc", "PING"}) {
    const auto plan = PlanDiagnostic(Form(tool, "10.9.0.2"), All);
    ASSERT_FALSE(plan.has_value()) << tool;
    EXPECT_TRUE(Has(plan.error(), "is not something this page runs"));
  }
  // Every number is a number, inside its range.
  for (const auto& [count, wait, why] :
       std::vector<std::tuple<const char*, const char*, const char*>>{
           {"0", "", "count: 0 is not from 1 to 10"},
           {"11", "", "count: 11 is not from 1 to 10"},
           {"1000000", "", "is not a whole number"},
           {"-1", "", "is not a whole number"},
           {"4; id", "", "is not a whole number"},
           {"1e1", "", "is not a whole number"},
           {"", "0", "wait: 0 is not from 1 to 5"},
           {"", "6", "wait: 6 is not from 1 to 5"},
           {"", "0.1", "is not a whole number"}}) {
    const auto plan =
        PlanDiagnostic(Form("ping", "10.9.0.2", count, wait), All);
    ASSERT_FALSE(plan.has_value()) << count << " / " << wait;
    EXPECT_TRUE(Has(plan.error(), why)) << plan.error();
  }
  // What is refused is not echoed back at length.
  const auto longer =
      PlanDiagnostic(Form("ping", std::string(5000, '!')), All);
  ASSERT_FALSE(longer.has_value());
  EXPECT_LT(longer.error().size(), 300u);
  // A form that is not a form.
  EXPECT_FALSE(PlanDiagnostic(json::array(), All).has_value());
  EXPECT_FALSE(PlanDiagnostic({{"tool", 7}, {"target", {{"a", 1}}}}, All)
                   .has_value());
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

TEST(DiagLimiter, OneRunEveryFewSecondsForEachUser) {
  DiagLimiter limit(milliseconds(3000));
  const auto t0 = std::chrono::steady_clock::now();
  EXPECT_EQ(limit.Admit("ada", t0), "");
  const auto soon = limit.Admit("ada", t0 + milliseconds(500));
  EXPECT_TRUE(Has(soon, "one run every 3 seconds: wait 3 more")) << soon;
  EXPECT_TRUE(Has(limit.Admit("ada", t0 + milliseconds(2500)), "wait 1"));
  // Another user is not held by the first.
  EXPECT_EQ(limit.Admit("bob", t0 + milliseconds(500)), "");
  EXPECT_EQ(limit.Admit("ada", t0 + milliseconds(3000)), "");
  // A refused attempt does not push the next one further away.
  EXPECT_NE(limit.Admit("ada", t0 + milliseconds(4000)), "");
  EXPECT_EQ(limit.Admit("ada", t0 + milliseconds(6000)), "");
}

// A plan that runs `argv` for the runner's tests.
auto PlanOf(std::vector<std::string> argv, int deadline_s)
    -> DiagnosticPlan {
  DiagnosticPlan plan;
  plan.tool = "test";
  plan.argv = std::move(argv);
  plan.words = plan.argv.front();
  plan.deadline_s = deadline_s;
  return plan;
}

// Read a run to its end, at most `most` long.
auto Finish(DiagRunner* runner, const std::string& id,
            const std::string& user, seconds most = seconds(10)) -> json {
  const auto until = std::chrono::steady_clock::now() + most;
  std::string all;
  std::size_t next = 0;
  json last;
  while (std::chrono::steady_clock::now() < until) {
    last = runner->Read(id, user, next);
    if (!last.value("ok", false)) return last;
    all += last.value("out", std::string());
    next = last.value("next", next);
    if (last.value("done", false)) break;
    std::this_thread::sleep_for(milliseconds(20));
  }
  last["all"] = all;
  return last;
}

TEST(DiagRunner, RunsAnArgumentVectorAndGivesItsOutputInPieces) {
  DiagRunner runner;
  // An argument that a shell would act on is one argument, printed.
  const auto id = runner.Start(
      PlanOf({"echo", "one; echo two", "$(id)", "`id`"}, 5),
      FindDiagProgram("echo"), "ada");
  ASSERT_TRUE(id.has_value()) << id.error();
  const auto got = Finish(&runner, *id, "ada");
  EXPECT_EQ(got["all"], "one; echo two $(id) `id`\n");
  EXPECT_EQ(got["state"], "finished");
  EXPECT_TRUE(got["done"].get<bool>());
  // Read again from the end: nothing more, still done.
  const auto again = runner.Read(*id, "ada", got["next"].get<std::size_t>());
  EXPECT_EQ(again["out"], "");
  EXPECT_TRUE(again["done"].get<bool>());
  // Somebody else's run is not theirs to read or to stop.
  EXPECT_FALSE(runner.Read(*id, "bob", 0)["ok"].get<bool>());
  EXPECT_FALSE(runner.Stop(*id, "bob"));
  EXPECT_FALSE(runner.Read("0000000000000000", "ada", 0)["ok"].get<bool>());
  EXPECT_FALSE(runner.Busy());
}

TEST(DiagRunner, ARunHasNoEnvironmentOfTheConsolesAndNothingToRead) {
  setenv("F_DIAG_SECRET", "do-not-leak", 1);
  DiagRunner runner;
  const auto id =
      runner.Start(PlanOf({"env"}, 5), FindDiagProgram("env"), "ada");
  ASSERT_TRUE(id.has_value()) << id.error();
  const auto got = Finish(&runner, *id, "ada");
  const auto env = got["all"].get<std::string>();
  EXPECT_FALSE(Has(env, "F_DIAG_SECRET"));
  EXPECT_TRUE(Has(env, "PATH=/usr/bin:/usr/sbin:/bin:/sbin\n"));
  EXPECT_TRUE(Has(env, "LC_ALL=C\n"));
  // Standard input is /dev/null: a program that reads ends at once.
  const auto cat =
      runner.Start(PlanOf({"cat"}, 5), FindDiagProgram("cat"), "ada");
  ASSERT_TRUE(cat.has_value()) << cat.error();
  EXPECT_EQ(Finish(&runner, *cat, "ada")["state"], "finished");
  unsetenv("F_DIAG_SECRET");
}

TEST(DiagRunner, OneAtATimeAndARunThatOverstaysIsKilled) {
  DiagRunner runner;
  const auto slow = runner.Start(PlanOf({"sleep", "30"}, 1),
                                 FindDiagProgram("sleep"), "ada");
  ASSERT_TRUE(slow.has_value()) << slow.error();
  EXPECT_TRUE(runner.Busy());
  const auto second = runner.Start(PlanOf({"echo", "x"}, 5),
                                   FindDiagProgram("echo"), "bob");
  ASSERT_FALSE(second.has_value());
  EXPECT_TRUE(Has(second.error(), "one at a time"));
  const auto got = Finish(&runner, *slow, "ada");
  EXPECT_EQ(got["state"], "killed");
  EXPECT_TRUE(Has(got["note"], "its time was up"));
  EXPECT_FALSE(runner.Busy());
  // A run its owner stops.
  const auto stopped = runner.Start(PlanOf({"sleep", "30"}, 20),
                                    FindDiagProgram("sleep"), "ada");
  ASSERT_TRUE(stopped.has_value());
  EXPECT_TRUE(runner.Stop(*stopped, "ada"));
  EXPECT_EQ(Finish(&runner, *stopped, "ada")["state"], "stopped");
  EXPECT_FALSE(runner.Stop(*stopped, "ada"));
}

TEST(DiagRunner, OutputIsCutAtItsCapAndAFailureIsSaid) {
  DiagRunner runner;
  const auto loud =
      runner.Start(PlanOf({"yes", "noise"}, 2), FindDiagProgram("yes"),
                   "ada");
  ASSERT_TRUE(loud.has_value()) << loud.error();
  const auto got = Finish(&runner, *loud, "ada");
  EXPECT_EQ(got["all"].get<std::string>().size(), kDiagMostOutput);
  EXPECT_TRUE(Has(got["note"], "output cut at 64 KiB"));
  const auto fail = runner.Start(PlanOf({"false"}, 5),
                                 FindDiagProgram("false"), "ada");
  ASSERT_TRUE(fail.has_value());
  const auto bad = Finish(&runner, *fail, "ada");
  EXPECT_EQ(bad["state"], "failed");
  EXPECT_EQ(bad["note"], "exit status 1");
  // What cannot be started is said, and nothing is left running.
  EXPECT_FALSE(runner.Start(PlanOf({"x"}, 5), "", "ada").has_value());
  EXPECT_FALSE(runner.Start(PlanOf({"x"}, 5), "relative/x", "ada")
                   .has_value());
  EXPECT_FALSE(
      runner.Start(PlanOf({"x"}, 5), "/no/such/program", "ada").has_value());
  EXPECT_FALSE(runner.Busy());
}

TEST(DiagRunner, WhatAProgramPrintsReachesThePageAsPlainText) {
  DiagRunner runner;
  const auto id = runner.Start(
      PlanOf({"printf", "a\\033[31mb\\000c\\tz\\n"}, 5),
      FindDiagProgram("printf"), "ada");
  ASSERT_TRUE(id.has_value()) << id.error();
  const auto got = Finish(&runner, *id, "ada");
  EXPECT_EQ(got["all"], "a?[31mb?c\tz\n");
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
