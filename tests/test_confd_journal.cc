/// @file test_confd_journal.cc
/// @brief f-confd's `journal` verb: what a client may ask, the argument
/// vector journalctl is given, and what is made of its answer.

#include <unistd.h>

#include <algorithm>
#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "f/confd/journal_verb.h"

namespace f::confd {
namespace {

namespace proto = einheit::cli::protocol;
using json = nlohmann::json;

auto Req(std::unordered_map<std::string, std::string> flags)
    -> proto::Request {
  proto::Request r;
  r.command = kJournalVerb;
  r.flags = std::move(flags);
  return r;
}

auto Has(const std::vector<std::string>& v, const std::string& s) -> bool {
  return std::find(v.begin(), v.end(), s) != v.end();
}

TEST(JournalQuery, TheDefaultsAreEveryUnitAtInfo) {
  const auto q = ParseJournalQuery(Req({}));
  ASSERT_TRUE(q.has_value());
  EXPECT_TRUE(q->units.empty());
  EXPECT_EQ(q->priority, 6);
  EXPECT_EQ(q->limit, 500);
}

TEST(JournalQuery, WhatIsNotAllowedIsRefused) {
  for (const auto& flags :
       std::vector<std::unordered_map<std::string, std::string>>{
           {{"units", "fd,systemd-logind"}},
           {{"units", "../../etc"}},
           {{"priority", "9"}},
           {{"priority", "high"}},
           {{"since", "-5"}},
           {{"since", "yesterday"}},
           {{"text", std::string(201, 'a')}},
           {{"text", "a\nb"}},
           {{"after", "s=1; rm -rf /"}},
           {{"limit", "0"}},
           {{"limit", "100000"}}}) {
    EXPECT_FALSE(ParseJournalQuery(Req(flags)).has_value())
        << flags.begin()->first << "=" << flags.begin()->second;
  }
  auto with_args = Req({});
  with_args.args = {"-u", "anything"};
  EXPECT_FALSE(ParseJournalQuery(with_args).has_value());
}

TEST(JournalArgv, OnlyTheListsUnitsAndTheTextLiterally) {
  const auto q = ParseJournalQuery(
      Req({{"units", "fd,console"}, {"priority", "3"}, {"since", "1000"},
           {"until", "2000"}, {"text", "a.b*(c)"},
           {"after", "s=ab;i=1"}, {"limit", "20"}}));
  ASSERT_TRUE(q.has_value());
  const auto argv = JournalArgv(*q, "/usr/bin/journalctl");
  EXPECT_EQ(argv[0], "/usr/bin/journalctl");
  EXPECT_TRUE(Has(argv, "--unit=fd.service"));
  EXPECT_TRUE(Has(argv, "--unit=einheit-f-ui.service"));
  EXPECT_FALSE(Has(argv, "--unit=f-confd.service"));
  EXPECT_TRUE(Has(argv, "--priority=0..3"));
  EXPECT_TRUE(Has(argv, "--since=@1000"));
  EXPECT_TRUE(Has(argv, "--until=@2000"));
  EXPECT_TRUE(Has(argv, "--grep=a\\.b\\*\\(c\\)"));
  EXPECT_TRUE(Has(argv, "--after-cursor=s=ab;i=1"));
  EXPECT_TRUE(Has(argv, "--lines=20"));
  // Every unit, when none is named: and never one that is not listed.
  const auto all = JournalArgv(*ParseJournalQuery(Req({})), "journalctl");
  size_t units = 0;
  for (const auto& a : all) units += a.starts_with("--unit=") ? 1 : 0;
  EXPECT_EQ(units, JournalUnits().size());
}

TEST(JournalArgv, JournalctlTakesIt) {
  // The real tool, on this machine's journal, at a time with nothing in
  // it: the arguments are ones journalctl reads.
  if (::access("/usr/bin/journalctl", X_OK) != 0) GTEST_SKIP();
  const auto q = ParseJournalQuery(
      Req({{"units", "fd"}, {"since", "4000000000"}, {"text", "x.y"},
           {"limit", "1"}}));
  std::string cmd;
  for (const auto& a : JournalArgv(*q, "/usr/bin/journalctl")) {
    cmd += "'" + a + "' ";
  }
  const int rc = std::system((cmd + ">/dev/null 2>&1").c_str());
  EXPECT_TRUE(WIFEXITED(rc) && WEXITSTATUS(rc) <= 1) << cmd;
}

TEST(JournalOutput, EntriesWithTheirUnitWordAndTheLastCursor) {
  const std::string out =
      R"({"__CURSOR":"s=1;i=1","__REALTIME_TIMESTAMP":"1765200000123456",)"
      R"("_SYSTEMD_UNIT":"fd.service","PRIORITY":"3","_PID":"42",)"
      R"("SYSLOG_IDENTIFIER":"fd","MESSAGE":"reload failed"})"
      "\n"
      R"({"__CURSOR":"s=1;i=2","__REALTIME_TIMESTAMP":"1765200001000000",)"
      R"("UNIT":"einheit-f-ui.service","_SYSTEMD_UNIT":"init.scope",)"
      R"("PRIORITY":"6","MESSAGE":[104,105]})"
      "\nnot json\n";
  const auto j = ParseJournalOutput(out);
  ASSERT_EQ(j["entries"].size(), 2U);
  EXPECT_EQ(j["entries"][0]["unit"], "fd");
  EXPECT_EQ(j["entries"][0]["priority"], 3);
  EXPECT_EQ(j["entries"][0]["t"], 1765200000123456LL);
  EXPECT_EQ(j["entries"][0]["pid"], "42");
  EXPECT_EQ(j["entries"][1]["unit"], "console");
  EXPECT_EQ(j["entries"][1]["message"], "hi");
  EXPECT_EQ(j["cursor"], "s=1;i=2");
}

TEST(JournalOutput, ATemplatedUnitIsItsTemplatesWord) {
  const std::string out =
      R"({"__CURSOR":"c1","__REALTIME_TIMESTAMP":"1",)"
      R"("_SYSTEMD_UNIT":"f-backup@schedule.service",)"
      R"("PRIORITY":"6","MESSAGE":"took one"})"
      "\n"
      R"({"__CURSOR":"c2","__REALTIME_TIMESTAMP":"1",)"
      R"("_SYSTEMD_UNIT":"f-history-push.service",)"
      R"("PRIORITY":"6","MESSAGE":"pushed"})"
      "\n"
      R"({"__CURSOR":"c3","__REALTIME_TIMESTAMP":"1",)"
      R"("_SYSTEMD_UNIT":"f-terminal@3.service",)"
      R"("PRIORITY":"6","MESSAGE":"opened"})"
      "\n";
  const auto j = ParseJournalOutput(out);
  ASSERT_EQ(j["entries"].size(), 3U);
  EXPECT_EQ(j["entries"][0]["unit"], "f-backup");
  EXPECT_EQ(j["entries"][1]["unit"], "f-history");
  EXPECT_EQ(j["entries"][2]["unit"], "f-terminal");
}

TEST(JournalArgv, AToolF_confdRunsIsAskedForByIdentifier) {
  JournalQuery q;
  q.units = {"f-backup"};
  auto argv = JournalArgv(q, "journalctl");
  EXPECT_NE(std::find(argv.begin(), argv.end(), "--identifier=f-backup"),
            argv.end());
  for (const auto& a : argv) EXPECT_FALSE(a.starts_with("--unit=")) << a;
  // With a word that has no identifier, units for all of them.
  q.units = {"f-backup", "fd"};
  argv = JournalArgv(q, "journalctl");
  EXPECT_NE(std::find(argv.begin(), argv.end(), "--unit=f-backup*.service"),
            argv.end());
  for (const auto& a : argv) {
    EXPECT_FALSE(a.starts_with("--identifier=")) << a;
  }
  // A backup taken now runs in f-confd's unit and is still f-backup's.
  const auto j = ParseJournalOutput(
      R"({"__CURSOR":"c","__REALTIME_TIMESTAMP":"1",)"
      R"("_SYSTEMD_UNIT":"f-confd.service","SYSLOG_IDENTIFIER":"f-backup",)"
      R"("PRIORITY":"6","MESSAGE":"taken"})");
  ASSERT_EQ(j["entries"].size(), 1U);
  EXPECT_EQ(j["entries"][0]["unit"], "f-backup");
}

TEST(JournalOutput, ALongMessageIsCut) {
  const std::string out =
      R"({"__CURSOR":"c","__REALTIME_TIMESTAMP":"1","MESSAGE":")" +
      std::string(10000, 'a') + "\"}\n";
  const auto msg =
      ParseJournalOutput(out)["entries"][0]["message"].get<std::string>();
  EXPECT_LE(msg.size(), kJournalMessageMost + 10);
  EXPECT_TRUE(msg.ends_with("[cut]"));
}

TEST(JournalVerb, RunsTheVectorAndRefusesWithoutRunning) {
  std::vector<std::string> ran;
  auto verb = JournalVerb("journalctl", [&](const auto& argv) {
    ran = argv;
    return std::pair<int, std::string>{
        1, R"({"__CURSOR":"c1","__REALTIME_TIMESTAMP":"5","MESSAGE":"m"})"};
  });
  auto r = verb(Req({{"units", "fd"}}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok);
  const auto j = json::parse(std::string(r.data.begin(), r.data.end()));
  EXPECT_EQ(j["cursor"], "c1");
  EXPECT_TRUE(Has(ran, "--unit=fd.service"));
  ran.clear();
  EXPECT_EQ(verb(Req({{"units", "cron"}})).status,
            proto::ResponseStatus::Error);
  EXPECT_TRUE(ran.empty());
  auto broken = JournalVerb("journalctl", [](const auto&) {
    return std::pair<int, std::string>{127, ""};
  });
  EXPECT_EQ(broken(Req({})).status, proto::ResponseStatus::Error);
}

}  // namespace
}  // namespace f::confd
