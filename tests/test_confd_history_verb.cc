/// @file test_confd_history_verb.cc
/// @brief f-confd's `history` verb and the note a system commit leaves
/// for f-history.

#include <unistd.h>

#include <filesystem>
#include <optional>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "f/confd/history_verb.h"

namespace {

namespace proto = einheit::cli::protocol;
using Argv = std::vector<std::string>;

auto Req(std::vector<std::string> args, std::string role = "admin")
    -> proto::Request {
  proto::Request r;
  r.command = f::confd::kHistoryVerb;
  r.args = std::move(args);
  r.user = "alice";
  r.role = std::move(role);
  return r;
}

auto A(const proto::Request& req) {
  return f::confd::HistoryArgv(req, "f-history");
}

TEST(HistoryArgv, EachActionIsTheToolsOwnWord) {
  EXPECT_EQ(*A(Req({"status"})),
            (Argv{"f-history", "--json", "--by", "alice", "status"}));
  EXPECT_EQ(*A(Req({"log", "30"})),
            (Argv{"f-history", "--json", "--by", "alice", "log", "--limit",
                  "30"}));
  EXPECT_EQ(*A(Req({"show", "0123abcd"})),
            (Argv{"f-history", "--json", "--by", "alice", "show",
                  "0123abcd"}));
  auto remote = Req({"remote", "git@git.lan:fw/c.git"});
  remote.flags["branch"] = "gw1";
  EXPECT_EQ(*A(remote),
            (Argv{"f-history", "--json", "--by", "alice", "remote",
                  "git@git.lan:fw/c.git", "--branch", "gw1"}));
  EXPECT_EQ(*A(Req({"remote-clear"})),
            (Argv{"f-history", "--json", "--by", "alice", "remote",
                  "--clear"}));
  EXPECT_EQ(*A(Req({"push"})),
            (Argv{"f-history", "--json", "--by", "alice",
                  "request-push"}));
}

TEST(HistoryArgv, NothingElseGetsThrough) {
  for (const char* rev : {"HEAD", "--all", "0123abc^", "../x", "0123ab",
                          "0123ABCD"}) {
    EXPECT_FALSE(A(Req({"show", rev}))) << rev;
    EXPECT_FALSE(A(Req({"get", rev}))) << rev;
  }
  EXPECT_FALSE(A(Req({"remote", "-oProxyCommand=x"})));
  EXPECT_FALSE(A(Req({"remote", "git@h:p q"})));
  auto branch = Req({"remote", "git@h:p"});
  branch.flags["branch"] = "--force";
  EXPECT_FALSE(A(branch));
  EXPECT_FALSE(A(Req({"log", "1000"})));
  EXPECT_FALSE(A(Req({"record"})));
  EXPECT_FALSE(A(Req({"push", "now"})));
}

TEST(HistoryArgv, ReadingIsEverybodysTheRestAnAdmins) {
  for (const char* role : {"viewer", "operator"}) {
    EXPECT_TRUE(A(Req({"status"}, role)));
    EXPECT_TRUE(A(Req({"log"}, role)));
    EXPECT_TRUE(A(Req({"show", "0123abcd"}, role)));
    EXPECT_FALSE(A(Req({"get", "0123abcd"}, role)));
    EXPECT_FALSE(A(Req({"remote", "git@h:p"}, role)));
    EXPECT_FALSE(A(Req({"remote-clear"}, role)));
    EXPECT_FALSE(A(Req({"push"}, role)));
  }
}

TEST(HistoryVerb, TheToolsAnswerOrItsRefusal) {
  auto ok = f::confd::HistoryVerb(
      "f-history", [](const Argv&) -> std::pair<int, std::string> {
        return {0, R"({"ok": true, "commits": []})"};
      });
  EXPECT_EQ(ok(Req({"log"})).status, proto::ResponseStatus::Ok);
  auto no = f::confd::HistoryVerb(
      "f-history", [](const Argv&) -> std::pair<int, std::string> {
        return {1, R"({"ok": false, "error": "there is no commit x"})"};
      });
  const auto r = no(Req({"show", "0123abcd"}));
  ASSERT_TRUE(r.error);
  EXPECT_EQ(r.error->message, "there is no commit x");
}

TEST(HistoryNote, WhoAndWhatTheySaid) {
  const auto line = f::confd::HistoryNote("alice", "rename the box", 1234);
  const auto j = nlohmann::json::parse(line);
  EXPECT_EQ(j["who"], "alice");
  EXPECT_EQ(j["comment"], "rename the box");
  EXPECT_EQ(j["at_s"], 1234);
  EXPECT_EQ(line.back(), '\n');
  EXPECT_EQ(f::confd::HistoryNote("", "", 1), "");
  // A name that is not one is not written.
  EXPECT_EQ(nlohmann::json::parse(f::confd::HistoryNote("a\nb", "x", 1))
                ["who"],
            "");
}

TEST(HistoryNote, AppendedPrivately) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("hist-note-" + std::to_string(::getpid()));
  std::filesystem::remove_all(dir);
  const auto path = (dir / "h" / "notes.jsonl").string();
  ASSERT_TRUE(f::confd::AppendNote(path, "one\n"));
  ASSERT_TRUE(f::confd::AppendNote(path, "two\n"));
  std::ifstream in(path);
  std::stringstream all;
  all << in.rdbuf();
  EXPECT_EQ(all.str(), "one\ntwo\n");
  const auto perms = std::filesystem::status(path).permissions();
  EXPECT_EQ(perms & std::filesystem::perms::all,
            std::filesystem::perms::owner_read |
                std::filesystem::perms::owner_write);
  std::filesystem::remove_all(dir);
}

TEST(HistoryNotingGuard, ARefusedCommitLeavesNoNote) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("hist-guard-" + std::to_string(::getpid()));
  std::filesystem::remove_all(dir);
  const auto path = (dir / "notes.jsonl").string();
  auto req = Req({});
  req.flags["comment"] = "for the lab";
  auto refuse = f::confd::HistoryNotingGuard(
      [](const proto::Request&, const einheit::cli::confd::CommitAsk&)
          -> std::optional<proto::ResponseError> {
        return proto::ResponseError{"change_rule", "a comment is too short",
                                    ""};
      },
      path, [] { return std::int64_t{7}; });
  EXPECT_TRUE(refuse(req, {}));
  EXPECT_FALSE(std::filesystem::exists(path));
  auto pass = f::confd::HistoryNotingGuard(nullptr, path,
                                           [] { return std::int64_t{7}; });
  EXPECT_FALSE(pass(req, {}));
  std::ifstream in(path);
  std::string line;
  std::getline(in, line);
  EXPECT_EQ(nlohmann::json::parse(line)["comment"], "for the lab");
  std::filesystem::remove_all(dir);
}

}  // namespace
