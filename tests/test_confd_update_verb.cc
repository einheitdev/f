/// @file test_confd_update_verb.cc
/// @brief f-confd's `update` verb: what reaches f-update's argument
/// vector, what never does, and what a client is told.
///
/// The runner is injected: the verb is held to the argv it builds and
/// to how it reads f-update's answer. The real runner is run once
/// against /bin/sh-free programs (`/bin/echo`, `/bin/sleep`), which
/// proves no shell is involved and a hung updater is cut off.

#include <chrono>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "f/confd/update_verb.h"

namespace {

namespace proto = einheit::cli::protocol;

auto Req(std::vector<std::string> args, std::string user = "alice")
    -> proto::Request {
  proto::Request r;
  r.command = f::confd::kUpdateVerb;
  r.args = std::move(args);
  r.user = std::move(user);
  return r;
}

TEST(UpdateArgv, StatusIsAskedOfTheToolAlone) {
  const auto argv = f::confd::UpdateArgv(Req({"status"}), "/usr/bin/f-update");
  ASSERT_TRUE(argv) << argv.error();
  EXPECT_EQ(*argv, (std::vector<std::string>{"/usr/bin/f-update", "--json",
                                             "status"}));
}

TEST(UpdateArgv, AnApplyCarriesItsVersionUserAndWindow) {
  auto req = Req({"apply", "0.17.1-1"});
  req.flags[f::confd::kUpdateWindowFlag] = "15";
  const auto argv = f::confd::UpdateArgv(req, "f-update");
  ASSERT_TRUE(argv) << argv.error();
  EXPECT_EQ(*argv,
            (std::vector<std::string>{"f-update", "--json", "request",
                                      "apply", "0.17.1-1", "--by", "alice",
                                      "--window", "15"}));
}

TEST(UpdateArgv, WhatIsNotOnTheListIsRefused) {
  for (const auto& args : std::vector<std::vector<std::string>>{
           {},
           {"upgrade"},
           {"apply", "1.0; rm -rf /"},
           {"apply", "--root=/tmp"},
           {"apply", "../../x"},
           {"confirm", "0.17.1-1"},
           {"channel", "nightly"},
           {"channel"},
           {"status", "x"},
           {"apply", "1", "2"}}) {
    EXPECT_FALSE(f::confd::UpdateArgv(Req(args), "f-update"))
        << (args.empty() ? std::string("(none)") : args[0]);
  }
  auto req = Req({"check"});
  req.flags[f::confd::kUpdateWindowFlag] = "5";
  EXPECT_FALSE(f::confd::UpdateArgv(req, "f-update"));
  req = Req({"apply"});
  req.flags[f::confd::kUpdateWindowFlag] = "-5";
  EXPECT_FALSE(f::confd::UpdateArgv(req, "f-update"));
}

TEST(UpdateArgv, AUserNameThatIsNotOneIsLeftOut) {
  const auto argv =
      f::confd::UpdateArgv(Req({"check"}, "--root=/x"), "f-update");
  ASSERT_TRUE(argv);
  for (const auto& a : *argv) EXPECT_NE(a, "--root=/x");
}

TEST(UpdateVerb, TheToolsAnswerIsTheReply) {
  std::vector<std::string> seen;
  auto verb = f::confd::UpdateVerb(
      "f-update", [&seen](const std::vector<std::string>& argv) {
        seen = argv;
        return std::pair<int, std::string>{
            0, R"({"ok": true, "message": "check started"})"};
      });
  const auto resp = verb(Req({"check"}));
  ASSERT_EQ(resp.status, proto::ResponseStatus::Ok);
  const std::string body(resp.data.begin(), resp.data.end());
  EXPECT_NE(body.find("check started"), std::string::npos);
  EXPECT_EQ(seen[3], "check");
}

TEST(UpdateVerb, ARefusalIsTheToolsSentence) {
  auto verb = f::confd::UpdateVerb(
      "f-update", [](const std::vector<std::string>&) {
        return std::pair<int, std::string>{
            1, R"({"ok": false, "error": "not now: a policy change"})"};
      });
  const auto resp = verb(Req({"apply", "0.17.1-1"}));
  ASSERT_EQ(resp.status, proto::ResponseStatus::Error);
  EXPECT_EQ(resp.error->message, "not now: a policy change");
}

TEST(UpdateVerb, NoAnswerIsSaidAsSuch) {
  auto verb = f::confd::UpdateVerb(
      "f-update", [](const std::vector<std::string>&) {
        return std::pair<int, std::string>{127, ""};
      });
  const auto resp = verb(Req({"status"}));
  ASSERT_EQ(resp.status, proto::ResponseStatus::Error);
  EXPECT_NE(resp.error->message.find("exit 127"), std::string::npos);
}

TEST(RealUpdateRunner, RunsWithoutAShellAndCutsOffAHang) {
  const auto run = f::confd::RealUpdateRunner(std::chrono::seconds(1));
  const auto [rc, out] = run({"/bin/echo", "a;b", "$HOME"});
  EXPECT_EQ(rc, 0);
  EXPECT_EQ(out, "a;b $HOME\n");
  const auto start = std::chrono::steady_clock::now();
  const auto [rc2, out2] = run({"/bin/sleep", "30"});
  EXPECT_EQ(rc2, 124);
  EXPECT_LT(std::chrono::steady_clock::now() - start,
            std::chrono::seconds(5));
  EXPECT_EQ(run({"/nonexistent/f-update"}).first, 127);
}

}  // namespace
