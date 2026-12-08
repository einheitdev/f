/// @file test_confd_backup_verb.cc
/// @brief f-confd's `backup` verb: what reaches f-backup's argument
/// vector, what never does, what a role may ask for, and what a client
/// is told.

#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "f/confd/backup_verb.h"

namespace {

namespace proto = einheit::cli::protocol;
using Argv = std::vector<std::string>;

auto Req(std::vector<std::string> args, std::string role = "admin",
         std::string user = "alice") -> proto::Request {
  proto::Request r;
  r.command = f::confd::kBackupVerb;
  r.args = std::move(args);
  r.user = std::move(user);
  r.role = std::move(role);
  return r;
}

auto Argvs(const proto::Request& req)
    -> std::expected<std::vector<std::string>, std::string> {
  return f::confd::BackupArgv(req, "/usr/bin/f-backup");
}

TEST(BackupArgv, EachActionIsTheToolsOwnWord) {
  EXPECT_EQ(*Argvs(Req({"status"})),
            (Argv{"/usr/bin/f-backup", "--json", "--by", "alice",
                  "status"}));
  EXPECT_EQ(*Argvs(Req({"now"})),
            (Argv{"/usr/bin/f-backup", "--json", "--by", "alice", "take",
                  "--trigger", "manual"}));
  EXPECT_EQ(*Argvs(Req({"get", "20261208T030000Z-1a2b"})),
            (Argv{"/usr/bin/f-backup", "--json", "--by", "alice", "get",
                  "20261208T030000Z-1a2b"}));
  EXPECT_EQ(*Argvs(Req({"delete", "20261208T030000Z-1a2b"})),
            (Argv{"/usr/bin/f-backup", "--json", "--by", "alice",
                  "delete", "20261208T030000Z-1a2b"}));
}

TEST(BackupArgv, AScheduleCarriesItsTimeAndDay) {
  auto req = Req({"schedule", "weekly"});
  req.flags["at"] = "03:30";
  req.flags["day"] = "sun";
  EXPECT_EQ(*Argvs(req),
            (Argv{"/usr/bin/f-backup", "--json", "--by", "alice",
                  "schedule", "weekly", "--at", "03:30", "--day", "sun"}));
  auto keep = Req({"keep"});
  keep.flags["last"] = "14";
  keep.flags["days"] = "0";
  EXPECT_EQ(*Argvs(keep),
            (Argv{"/usr/bin/f-backup", "--json", "--by", "alice", "keep",
                  "--last", "14", "--days", "0"}));
}

TEST(BackupArgv, NothingButAnIdNamesAFile) {
  for (const char* id :
       {"../../etc/shadow", "20261208T030000Z-1a2b/..",
        "20261208T030000Z-1A2B", "20261208T030000Z-1a2", "-rf",
        "20261208T030000Z_1a2b", ""}) {
    EXPECT_FALSE(Argvs(Req({"get", id}))) << id;
    EXPECT_FALSE(Argvs(Req({"delete", id}))) << id;
  }
}

TEST(BackupArgv, WhatIsNotOnTheListIsRefused) {
  EXPECT_FALSE(Argvs(Req({})));
  EXPECT_FALSE(Argvs(Req({"reschedule"})));
  EXPECT_FALSE(Argvs(Req({"run", "schedule"})));
  EXPECT_FALSE(Argvs(Req({"status", "extra"})));
  EXPECT_FALSE(Argvs(Req({"get"})));
  EXPECT_FALSE(Argvs(Req({"schedule", "hourly"})));
  auto at = Req({"schedule", "daily"});
  at.flags["at"] = "3:00;x";
  EXPECT_FALSE(Argvs(at));
  auto day = Req({"schedule", "weekly"});
  day.flags["day"] = "--root=/";
  EXPECT_FALSE(Argvs(day));
  auto keep = Req({"keep"});
  EXPECT_FALSE(Argvs(keep)) << "keep with nothing";
  keep.flags["last"] = "-1";
  EXPECT_FALSE(Argvs(keep));
}

TEST(BackupArgv, ARoleMayDoWhatItsRoleMay) {
  for (const char* a : {"status"}) {
    EXPECT_TRUE(Argvs(Req({a}, "viewer"))) << a;
  }
  EXPECT_FALSE(Argvs(Req({"now"}, "viewer")));
  EXPECT_FALSE(Argvs(Req({"get", "20261208T030000Z-1a2b"}, "viewer")));
  EXPECT_TRUE(Argvs(Req({"now"}, "operator")));
  EXPECT_TRUE(Argvs(Req({"get", "20261208T030000Z-1a2b"}, "operator")));
  EXPECT_FALSE(Argvs(Req({"delete", "20261208T030000Z-1a2b"}, "operator")));
  EXPECT_FALSE(Argvs(Req({"schedule", "off"}, "operator")));
  EXPECT_FALSE(Argvs(Req({"keep"}, "operator")));
  const auto no = Argvs(Req({"delete", "20261208T030000Z-1a2b"},
                            "operator"));
  EXPECT_NE(no.error().find("an admin's"), std::string::npos) << no.error();
  // A local caller that names no role is held by the socket's group.
  EXPECT_TRUE(Argvs(Req({"schedule", "off"}, "")));
}

TEST(BackupArgv, AUserNameThatIsNotOneIsLeftOut) {
  const auto argv = Argvs(Req({"status"}, "admin", "bob --root=/tmp"));
  ASSERT_TRUE(argv);
  EXPECT_EQ(*argv, (Argv{"/usr/bin/f-backup", "--json", "status"}));
}

TEST(BackupVerb, TheToolsAnswerIsTheReply) {
  Argv seen;
  auto verb = f::confd::BackupVerb(
      "f-backup", [&seen](const Argv& argv) -> std::pair<int, std::string> {
        seen = argv;
        return {0, R"({"ok": true, "backups": []})"};
      });
  const auto r = verb(Req({"status"}));
  EXPECT_EQ(r.status, proto::ResponseStatus::Ok);
  EXPECT_EQ(std::string(r.data.begin(), r.data.end()),
            R"({"backups":[],"ok":true})");
  EXPECT_EQ(seen.back(), "status");
}

TEST(BackupVerb, ARefusalIsSaidAndNothingRunsForABadRequest) {
  int runs = 0;
  auto verb = f::confd::BackupVerb(
      "f-backup", [&runs](const Argv&) -> std::pair<int, std::string> {
        ++runs;
        return {1, R"({"ok": false, "error": "there is no backup x"})"};
      });
  const auto bad = verb(Req({"get", "../x"}));
  EXPECT_EQ(bad.status, proto::ResponseStatus::Error);
  EXPECT_EQ(runs, 0);
  const auto refused = verb(Req({"get", "20261208T030000Z-1a2b"}));
  EXPECT_EQ(refused.status, proto::ResponseStatus::Error);
  ASSERT_TRUE(refused.error);
  EXPECT_EQ(refused.error->message, "there is no backup x");
  auto garbled = f::confd::BackupVerb(
      "f-backup", [](const Argv&) -> std::pair<int, std::string> {
        return {2, "Traceback"};
      });
  const auto g = garbled(Req({"status"}));
  ASSERT_TRUE(g.error);
  EXPECT_NE(g.error->message.find("nothing it could read"),
            std::string::npos);
}

}  // namespace
