/// @file test_fw_pipeline_text.cc
/// @brief What the CLI says about a pending change, and what it reads
/// out of `commit confirmed`'s arguments.
///
/// The words here are read by somebody who has just cut their own
/// access, or is about to. Each one is held to naming what is waiting,
/// whose it is, how long it has, and the command that ends it.

#include <gtest/gtest.h>

#include <map>
#include <optional>
#include <string>
#include <tuple>

#include <nlohmann/json.hpp>

#include "adapters/fw/pipeline.h"
#include "adapters/fw/policy_check.h"

namespace {

using json = nlohmann::json;
namespace fw = einheit::adapters::fw;

TEST(CommitArgs, NothingNamedIsTheConsolesDefaultWindow) {
  auto a = fw::ParseCommitArgs({}, true);
  ASSERT_TRUE(a.has_value());
  EXPECT_EQ(a->minutes, fw::kDefaultConfirmMinutes);
  EXPECT_EQ(fw::kDefaultConfirmMinutes, 5);
  EXPECT_FALSE(a->ignore_tests);
}

TEST(CommitArgs, MinutesAndTheWordInEitherOrder) {
  auto a = fw::ParseCommitArgs({"12", "ignore-failing-tests"}, true);
  ASSERT_TRUE(a.has_value());
  EXPECT_EQ(a->minutes, 12);
  EXPECT_TRUE(a->ignore_tests);
  auto b = fw::ParseCommitArgs({"ignore-failing-tests", "3"}, true);
  ASSERT_TRUE(b.has_value());
  EXPECT_EQ(b->minutes, 3);
  EXPECT_TRUE(b->ignore_tests);
  auto c = fw::ParseCommitArgs({"ignore-failing-tests"}, false);
  ASSERT_TRUE(c.has_value());
  EXPECT_TRUE(c->ignore_tests);
}

TEST(CommitArgs, AWindowThatIsNotOneSaysWhatOneIs) {
  for (const char* bad : {"0", "1441", "soon", "5m", "-1", "2.5"}) {
    auto a = fw::ParseCommitArgs({bad}, true);
    ASSERT_FALSE(a.has_value()) << bad;
    EXPECT_NE(a.error().find("1 to 1440"), std::string::npos) << a.error();
    EXPECT_NE(a.error().find("commit confirmed [minutes]"),
              std::string::npos)
        << a.error();
  }
}

TEST(CommitArgs, NothingForcesByAccident) {
  // A near miss is refused, not read as the flag.
  for (const char* near : {"force", "--force", "ignore-tests", "yes"}) {
    EXPECT_FALSE(fw::ParseCommitArgs({near}, false).has_value()) << near;
  }
  // A plain commit takes no window.
  EXPECT_FALSE(fw::ParseCommitArgs({"5"}, false).has_value());
  EXPECT_FALSE(fw::ParseCommitArgs({"5", "6"}, true).has_value());
}

TEST(Window, AnOptionalArgument) {
  EXPECT_EQ(fw::ParseWindowMinutes({}, 0).value_or(-1), 5);
  EXPECT_EQ(fw::ParseWindowMinutes({"30"}, 0).value_or(-1), 30);
  EXPECT_FALSE(fw::ParseWindowMinutes({"0"}, 0).has_value());
}

TEST(Left, ReadsAsTimeNotAsANumber) {
  EXPECT_EQ(fw::FormatLeft(45), "45 s");
  EXPECT_EQ(fw::FormatLeft(60), "1 min");
  EXPECT_EQ(fw::FormatLeft(250), "4 min 10 s");
  EXPECT_EQ(fw::FormatLeft(7500), "2 h 5 min");
  EXPECT_EQ(fw::FormatLeft(7200), "2 h");
  EXPECT_EQ(fw::FormatLeft(-3), "0 s");
}

TEST(Pending, APolicyChangeIsNamedWithItsAuthorAndItsClient) {
  const json status = {{"policy_unconfirmed", true},
                       {"policy_pending", "v9"},
                       {"policy_revert_to", "v8"},
                       {"policy_revert_in_s", 250},
                       {"policy_window_s", 300},
                       {"policy_pending_by", "ada"},
                       {"policy_pending_from", "console 10.9.0.2"},
                       {"policy_pending_summary", "add to wan: allow"},
                       {"policy_pending_id", "c-1"},
                       {"policy_restores_source", true}};
  const auto p = fw::PendingPolicy(status);
  ASSERT_TRUE(p.is_object());
  EXPECT_EQ(p["kind"], "policy");
  EXPECT_EQ(p["by"], "ada");
  EXPECT_EQ(p["left_s"], 250);
  const auto text = fw::DescribePending(p);
  EXPECT_EQ(text, "a policy change by ada (console 10.9.0.2): add to "
                  "wan: allow, 4 min 10 s left");
  // No dash a terminal may not have.
  EXPECT_EQ(text.find("\xe2\x80\x94"), std::string::npos);
}

TEST(Pending, NothingWaitingIsNull) {
  EXPECT_TRUE(fw::PendingPolicy(json::object()).is_null());
  EXPECT_TRUE(fw::PendingPolicy({{"policy_unconfirmed", false}}).is_null());
  EXPECT_TRUE(fw::PendingPolicy(nullptr).is_null());
  EXPECT_TRUE(fw::PendingSystem({{"pending", false}}, json::array())
                  .is_null());
}

TEST(Pending, AnOlderClientsWindowHasNoNameAndSaysSo) {
  const auto p = fw::PendingPolicy(
      {{"policy_unconfirmed", true}, {"policy_revert_in_s", 30}});
  EXPECT_EQ(fw::DescribePending(p),
            "a policy change by an unnamed client, 30 s left");
}

TEST(Pending, ASystemChangeTakesItsAuthorFromTheRevision) {
  const json commits = json::array(
      {{{"id", "3"}, {"by", "ole"}}, {{"id", "4"}, {"by", "kim"}}});
  // f-confd's reply is text, so its numbers arrive as strings.
  const auto p = fw::PendingSystem(
      {{"pending", true}, {"seconds_remaining", "200"}, {"commit", "4"}},
      commits);
  ASSERT_TRUE(p.is_object());
  EXPECT_EQ(p["kind"], "system");
  EXPECT_EQ(p["by"], "kim");
  EXPECT_EQ(p["left_s"], 200);
  EXPECT_EQ(fw::DescribePending(p),
            "a system change (revision 4) by kim, 3 min 20 s left");
}

TEST(Busy, TheRefusalSaysWhatWaitsAndBothWaysOut) {
  const auto text = fw::BusyText(
      {{"kind", "policy"}, {"by", "ada"}, {"left_s", 90}});
  EXPECT_NE(text.find("a policy change by ada"), std::string::npos);
  EXPECT_NE(text.find("nothing was changed"), std::string::npos);
  EXPECT_NE(text.find("`confirm`"), std::string::npos);
  EXPECT_NE(text.find("`rollback now`"), std::string::npos);
}

TEST(Busy, TheHintIsHowToMakeSeveralChanges) {
  // The person refused is usually making several changes in a row
  // from a shell. The way to do that is one session.
  const auto hint = fw::BusyHint();
  for (const char* word : {"`configure`", "`commit confirmed`",
                           "`confirm`", "one window", "`show status`"}) {
    EXPECT_NE(hint.find(word), std::string::npos) << word;
  }
  const auto tip = fw::SessionTip();
  EXPECT_NE(tip.find("refused while this one waits"), std::string::npos);
  EXPECT_NE(tip.find("`configure`"), std::string::npos);
}

TEST(Next, EveryApplyEndsWithTheCommandsThatEndIt) {
  const auto policy = fw::NextSteps({{"kind", "policy"}}, false);
  std::string all;
  for (const auto& l : policy) all += l + "\n";
  EXPECT_NE(all.find("`confirm` keeps it"), std::string::npos);
  // Short enough to be read under every change.
  EXPECT_LE(policy.size(), 2u);
  EXPECT_NE(all.find("`rollback now`"), std::string::npos);
  EXPECT_NE(all.find("`extend [minutes]`"), std::string::npos);
  EXPECT_NE(all.find("do nothing and wait"), std::string::npos);
  // f-confd cannot extend, so a system change is not offered it.
  std::string system;
  for (const auto& l : fw::NextSteps({{"kind", "system"}}, false)) {
    system += l + "\n";
  }
  EXPECT_EQ(system.find("extend"), std::string::npos);
  // From a shell prompt the command is spelled whole.
  EXPECT_NE(fw::NextSteps({{"kind", "policy"}}, true)[0].find(
                "`einheit-f confirm`"),
            std::string::npos);
}

TEST(Request, WhatFdIsSentForAConfirmedApply) {
  const auto files = std::map<std::string, std::string>{
      {"/etc/f/rules.fw", "default drop\n"}};
  const auto before =
      std::map<std::string, std::optional<std::string>>{
          {"/etc/f/a.fw", std::string("old\n")},
          {"/etc/f/new.fw", std::nullopt}};
  const auto j = fw::ApplyRequest(7, "ada", "one rule", "c-9", files, {});
  EXPECT_EQ(j["minutes"], 7);
  EXPECT_EQ(j["who"], "ada");
  EXPECT_EQ(j["from"], "cli");
  EXPECT_EQ(j["files"]["/etc/f/rules.fw"], "default drop\n");
  EXPECT_FALSE(j.contains("before"));
  const auto k = fw::ApplyRequest(7, "ada", "s", "c-9", {}, before);
  EXPECT_FALSE(k.contains("files"));
  EXPECT_EQ(k["before"]["/etc/f/a.fw"], "old\n");
  EXPECT_TRUE(k["before"]["/etc/f/new.fw"].is_null());
}

TEST(Request, AChangeHasAnIdOfItsOwn) {
  EXPECT_NE(fw::ChangeId(100, "ada", "x"), fw::ChangeId(100, "bob", "x"));
  EXPECT_NE(fw::ChangeId(100, "ada", "x"), fw::ChangeId(101, "ada", "x"));
}

TEST(OldFd, AnFdWithoutTheWindowIsNamedNotAsked) {
  EXPECT_EQ(fw::FdTooOld({{"control_protocol", 2}}), "");
  const auto text = fw::FdTooOld({{"fd_version", "0.16.0"}});
  EXPECT_NE(text.find("0.16.0"), std::string::npos);
  EXPECT_NE(text.find("Nothing was changed"), std::string::npos);
  EXPECT_NE(text.find("systemctl restart fd"), std::string::npos);
}

TEST(Refusal, TheCompilerHasNoOverrideAndTheTestsHaveOne) {
  const json ok = {{"ok", true}};
  const json bad = {{"ok", false}};
  const json pass = {{"state", "pass"}};
  const json fail = {{"state", "fail"}};
  const json none = {{"state", "none"}};
  const json broke = {{"state", "error"}};
  EXPECT_EQ(fw::ApplyRefusal(ok, pass), "");
  EXPECT_EQ(fw::ApplyRefusal(ok, none), "");
  EXPECT_EQ(fw::ApplyRefusal(ok, fail), "the candidate fails its tests");
  EXPECT_EQ(fw::ApplyRefusal(ok, broke), "the candidate fails its tests");
  EXPECT_EQ(fw::ApplyRefusal(ok, fail, true), "");
  EXPECT_EQ(fw::ApplyRefusal(bad, pass, true),
            "the candidate does not compile");
}

TEST(DiffText, MarksWhatWasAddedRemovedAndOnlyMoved) {
  const auto diff = fw::DiffSummary("a\nb\nc\n", "a\nc\nb\nd\n");
  const auto text = fw::DiffText(diff);
  EXPECT_NE(text.find("+    4  d"), std::string::npos) << text;
  EXPECT_NE(text.find("~"), std::string::npos) << text;
  EXPECT_EQ(fw::DiffText(fw::DiffSummary("x\n", "x\n")), "");
}

TEST(PipelineText, ACommitTakesACommentAndAReasonToTheEndOfTheLine) {
  auto a = fw::ParseCommitArgs(
      {"10", "ignore-failing-tests", "comment", "open", "443", "reason",
       "the", "test", "is", "stale"},
      true);
  ASSERT_TRUE(a.has_value()) << a.error();
  EXPECT_EQ(a->minutes, 10);
  EXPECT_TRUE(a->ignore_tests);
  EXPECT_EQ(a->comment, "open 443");
  EXPECT_EQ(a->reason, "the test is stale");
  // Either order, and a plain commit takes them too.
  a = fw::ParseCommitArgs({"reason", "why", "comment", "what", "for"},
                          false);
  ASSERT_TRUE(a.has_value()) << a.error();
  EXPECT_EQ(a->reason, "why");
  EXPECT_EQ(a->comment, "what for");
  // A number inside a comment is a word of it, not a window.
  a = fw::ParseCommitArgs({"comment", "port", "8443"}, true);
  ASSERT_TRUE(a.has_value());
  EXPECT_EQ(a->comment, "port 8443");
  // The box's default window, when none is named.
  EXPECT_EQ(fw::ParseCommitArgs({}, true, 12)->minutes, 12);
  EXPECT_EQ(fw::ParseCommitArgs({}, true)->minutes, 5);
  EXPECT_EQ(*fw::ParseWindowMinutes({}, 0, 9), 9);
  // What is not one of the words is still refused, and the usage
  // names the new ones.
  const auto bad = fw::ParseCommitArgs({"force"}, false);
  ASSERT_FALSE(bad.has_value());
  EXPECT_NE(bad.error().find("comment <text>"), std::string::npos);
}

TEST(PipelineText, ACommentIsSplitOffAnApplysArguments) {
  auto [rest, comment] =
      fw::SplitComment({"5", "force", "comment", "new", "uplink"});
  EXPECT_EQ(rest, (std::vector<std::string>{"5", "force"}));
  EXPECT_EQ(comment, "new uplink");
  std::tie(rest, comment) = fw::SplitComment({"force"});
  EXPECT_EQ(rest, (std::vector<std::string>{"force"}));
  EXPECT_TRUE(comment.empty());
  // The word inside a comment is a word of the comment.
  std::tie(rest, comment) = fw::SplitComment({"comment", "no", "comment"});
  EXPECT_TRUE(rest.empty());
  EXPECT_EQ(comment, "no comment");
}

TEST(PipelineText, TheEvidenceRidesOnTheApplyRequest) {
  f::sysconfig::ChangeFacts facts;
  facts.reviewed = true;
  facts.tests = "pass";
  facts.comment = "open 443";
  const auto j = fw::AddEvidence(
      fw::ApplyRequest(5, "ada", "one rule", "id-1", {}, {}), facts);
  EXPECT_EQ(j["minutes"], 5);
  EXPECT_EQ(j["comment"], "open 443");
  EXPECT_TRUE(j["evidence"]["reviewed"].get<bool>());
  EXPECT_EQ(j["evidence"]["tests"], "pass");
  // No comment, no key: an older fd is sent nothing it would trip on.
  facts.comment.clear();
  EXPECT_FALSE(
      fw::AddEvidence(json::object(), facts).contains("comment"));
}

}  // namespace
