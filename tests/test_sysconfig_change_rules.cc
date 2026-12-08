/// @file test_sysconfig_change_rules.cc
/// @brief The box-wide change rules: the document, and the judgement
/// every apply is held to.

#include <gtest/gtest.h>

#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#include <nlohmann/json.hpp>

#include "f/sysconfig/change_rules.h"

namespace {

namespace sc = f::sysconfig;
namespace fs = std::filesystem;
using json = nlohmann::json;

auto Doc(const std::string& text) -> sc::ChangeRulesDoc {
  return sc::ParseChangeRules(text, "/etc/f/change-rules.yaml");
}

/// A confirmed policy apply that did everything right.
auto Good() -> sc::ChangeFacts {
  sc::ChangeFacts f;
  f.confirmed = true;
  f.minutes = 5;
  f.reviewed = true;
  f.tests = "pass";
  f.comment = "open 443 for the new proxy";
  return f;
}

auto ReadAll(const fs::path& p) -> std::string {
  std::ifstream in(p);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

class RulesFile : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f-rules-" + std::to_string(::getpid()) + "-" +
            std::to_string(++counter_));
    fs::create_directories(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }
  auto Path() const -> std::string {
    return (dir_ / "change-rules.yaml").string();
  }
  fs::path dir_;
  static inline int counter_ = 0;
};

// -- the document ------------------------------------------------------

TEST(ChangeRules, TheDefaultsAreWhatABoxDidBeforeTheRules) {
  const sc::ChangeRules r;
  EXPECT_FALSE(r.review);
  EXPECT_EQ(r.tests, sc::TestRule::kOverride);
  EXPECT_FALSE(r.comment);
  EXPECT_EQ(r.confirm_default, 5);
  EXPECT_EQ(r.confirm_min, 1);
  EXPECT_EQ(r.confirm_max, 1440);
  EXPECT_FALSE(r.confirm_required);
  EXPECT_EQ(sc::CheckChangeRules(r), "");
}

TEST(ChangeRules, NoFileAndAnEmptyFileAreTheDefaults) {
  EXPECT_EQ(sc::LoadChangeRules("/nonexistent/change-rules.yaml").rules,
            sc::ChangeRules{});
  EXPECT_TRUE(sc::LoadChangeRules("/nonexistent/x.yaml").source.empty());
  const auto empty = Doc("");
  EXPECT_TRUE(empty.Ok());
  EXPECT_EQ(empty.rules, sc::ChangeRules{});
  const auto comment = Doc("# nothing set\n");
  EXPECT_TRUE(comment.Ok());
}

TEST(ChangeRules, EveryRuleIsReadFromItsWord) {
  const auto d = Doc("review: on\n"
                     "tests: must-pass\n"
                     "comment: on\n"
                     "confirm-default: 10\n"
                     "confirm-min: 3\n"
                     "confirm-max: 60\n"
                     "confirm-required: on\n");
  ASSERT_TRUE(d.Ok()) << d.errors.front();
  EXPECT_TRUE(d.rules.review);
  EXPECT_EQ(d.rules.tests, sc::TestRule::kMustPass);
  EXPECT_TRUE(d.rules.comment);
  EXPECT_EQ(d.rules.confirm_default, 10);
  EXPECT_EQ(d.rules.confirm_min, 3);
  EXPECT_EQ(d.rules.confirm_max, 60);
  EXPECT_TRUE(d.rules.confirm_required);
}

TEST(ChangeRules, WhatIsRenderedIsReadBackTheSame) {
  sc::ChangeRules r;
  r.review = true;
  r.tests = sc::TestRule::kOverrideReason;
  r.confirm_default = 15;
  r.confirm_max = 120;
  r.confirm_required = true;
  const auto back = Doc(sc::RenderChangeRules(r));
  ASSERT_TRUE(back.Ok()) << back.errors.front();
  EXPECT_EQ(back.rules, r);
  // Every rule of the table is in the file, by its own word.
  const auto text = sc::RenderChangeRules(r);
  for (const auto& row : sc::ChangeRuleTable()) {
    EXPECT_NE(text.find(std::string(row.key) + ": "), std::string::npos)
        << row.key;
  }
}

TEST(ChangeRules, AFileInErrorSaysWhereAndKeepsNoneOfIt) {
  for (const char* bad :
       {"review: maybe\n", "tests: sometimes\n", "confirm-min: soon\n",
        "reviews: on\n", "- review\n", "review: [on\n",
        "confirm-min: 10\nconfirm-max: 5\n",
        "confirm-default: 90\nconfirm-max: 60\n", "confirm-min: 0\n",
        "confirm-max: 2000\n"}) {
    const auto d = Doc(std::string("comment: on\n") + bad);
    EXPECT_FALSE(d.Ok()) << bad;
    ASSERT_FALSE(d.errors.empty()) << bad;
    EXPECT_NE(d.errors.front().find("/etc/f/change-rules.yaml"),
              std::string::npos)
        << d.errors.front();
    // Not half believed: `comment: on` above is not in force either.
    EXPECT_EQ(d.rules, sc::ChangeRules{}) << bad;
  }
}

TEST(ChangeRules, SettingOneRuleChecksTheWhole) {
  sc::ChangeRules r;
  EXPECT_TRUE(sc::SetChangeRule(&r, "confirm-max", "60").has_value());
  EXPECT_EQ(r.confirm_max, 60);
  // The default would fall outside the range: refused, nothing moved.
  const auto no = sc::SetChangeRule(&r, "confirm-min", "10");
  ASSERT_FALSE(no.has_value());
  EXPECT_NE(no.error().find("confirm-default (5)"), std::string::npos)
      << no.error();
  EXPECT_EQ(r.confirm_min, 1);
  EXPECT_FALSE(sc::SetChangeRule(&r, "confirm-max", "0").has_value());
  EXPECT_FALSE(sc::SetChangeRule(&r, "tests", "on").has_value());
  const auto unknown = sc::SetChangeRule(&r, "reviews", "on");
  ASSERT_FALSE(unknown.has_value());
  EXPECT_NE(unknown.error().find("confirm-required"), std::string::npos);
  EXPECT_EQ(sc::ChangeRuleValue(r, "confirm-max"), "60");
  EXPECT_EQ(sc::ChangeRuleValue(r, "nothing"), "");
}

TEST(ChangeRules, TheJsonCarriesEveryRuleAndComesBack) {
  auto d = Doc("tests: off\nconfirm-required: on\n");
  const auto j = sc::ChangeRulesJson(d);
  EXPECT_TRUE(j["ok"].get<bool>());
  EXPECT_EQ(j["rules"]["tests"], "off");
  EXPECT_EQ(j["table"].size(), sc::ChangeRuleTable().size());
  for (const auto& row : j["table"]) {
    EXPECT_FALSE(row["what"].get<std::string>().empty());
    EXPECT_FALSE(row["default"].get<std::string>().empty());
  }
  const auto back = sc::ChangeRulesFromJson(j);
  EXPECT_TRUE(back.Ok());
  EXPECT_EQ(back.rules, d.rules);
  EXPECT_EQ(back.source, "/etc/f/change-rules.yaml");
  EXPECT_FALSE(sc::ChangeRulesFromJson(json{{"x", 1}}).Ok());
  // An error travels too, and with it no rule.
  const auto bad = sc::ChangeRulesFromJson(
      sc::ChangeRulesJson(Doc("review: maybe\n")));
  EXPECT_FALSE(bad.Ok());
}

TEST_F(RulesFile, ARequestSetsOneRuleAndWritesTheFile) {
  // Reading first: no file, the defaults.
  auto got = sc::ChangeRulesRequest(Path(), "");
  EXPECT_EQ(got["rules"]["review"], "off");
  EXPECT_EQ(got["source"], "");
  got = sc::ChangeRulesRequest(
      Path(), R"({"key":"review","value":"on","who":"ada"})");
  ASSERT_FALSE(got.contains("error")) << got.dump();
  EXPECT_EQ(got["changed"]["from"], "off");
  EXPECT_EQ(got["changed"]["to"], "on");
  EXPECT_EQ(got["changed"]["who"], "ada");
  EXPECT_EQ(got["source"], Path());
  EXPECT_TRUE(sc::LoadChangeRules(Path()).rules.review);
  // Everybody may read what binds everybody.
  struct stat st {};
  ASSERT_EQ(::stat(Path().c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0644u);
  // A second rule keeps the first.
  got = sc::ChangeRulesRequest(Path(),
                               R"({"key":"comment","value":"on"})");
  EXPECT_EQ(got["rules"]["review"], "on");
  EXPECT_EQ(got["rules"]["comment"], "on");
  // A word the rule does not take changes nothing.
  const auto before = ReadAll(Path());
  got = sc::ChangeRulesRequest(Path(),
                               R"({"key":"tests","value":"maybe"})");
  EXPECT_TRUE(got.contains("error"));
  EXPECT_EQ(ReadAll(Path()), before);
  EXPECT_TRUE(sc::ChangeRulesRequest(Path(), "review on").contains("error"));
}

TEST_F(RulesFile, SettingARuleOnAFileInErrorStartsFromTheDefaults) {
  {
    std::ofstream out(Path());
    out << "comment: on\nreview: maybe\n";
  }
  const auto got = sc::ChangeRulesRequest(
      Path(), R"({"key":"confirm-required","value":"on"})");
  ASSERT_FALSE(got.contains("error")) << got.dump();
  EXPECT_NE(got.value("discarded", "").find("neither on nor off"),
            std::string::npos);
  const auto now = sc::LoadChangeRules(Path());
  EXPECT_TRUE(now.Ok());
  EXPECT_TRUE(now.rules.confirm_required);
  EXPECT_FALSE(now.rules.comment);
}

TEST_F(RulesFile, AFileThatCannotBeWrittenIsAnErrorNotASilence) {
  const auto got = sc::ChangeRulesRequest(
      (dir_ / "no" / "such" / "dir" / "rules.yaml").string(),
      R"({"key":"review","value":"on"})");
  ASSERT_TRUE(got.contains("error"));
  EXPECT_NE(got["error"].get<std::string>().find("cannot be written"),
            std::string::npos);
}

// -- the judgement -----------------------------------------------------

TEST(JudgeChange, WithTheDefaultsNothingABoxAcceptedIsRefused) {
  const sc::ChangeRulesDoc d;
  // A plain commit, nothing reviewed, no comment, tests unknown.
  EXPECT_FALSE(sc::JudgeChange(d, sc::ChangeFacts{}).has_value());
  // `reload firewall confirmed 1440`.
  sc::ChangeFacts f;
  f.confirmed = true;
  f.minutes = 1440;
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
  f.minutes = 1;
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
  // Failing tests with the word.
  f.tests = "fail";
  f.override_tests = true;
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
  // And without it, refused as it always was.
  f.override_tests = false;
  const auto no = sc::JudgeChange(d, f);
  ASSERT_TRUE(no.has_value());
  EXPECT_EQ(no->rule, "tests");
}

TEST(JudgeChange, ARefusalNamesTheRuleItsValueAndWhereItIsSet) {
  const auto d = Doc("confirm-required: on\n");
  const auto no = sc::JudgeChange(d, sc::ChangeFacts{});
  ASSERT_TRUE(no.has_value());
  EXPECT_EQ(no->rule, "confirm-required");
  for (const char* part :
       {"change rule `confirm-required: on`", "without a confirm window",
        "Nothing was applied", "set change-rule confirm-required",
        "Settings, Change rules", "/etc/f/change-rules.yaml"}) {
    EXPECT_NE(no->message.find(part), std::string::npos)
        << part << " in: " << no->message;
  }
  EXPECT_NE(no->hint.find("commit confirmed"), std::string::npos);
  // The same rule, for the other document, points at its own verb.
  sc::ChangeFacts sys;
  sys.document = "system";
  const auto no_sys = sc::JudgeChange(d, sys);
  ASSERT_TRUE(no_sys.has_value());
  EXPECT_NE(no_sys->hint.find("apply system confirmed"), std::string::npos);
  // With a window it goes through.
  EXPECT_FALSE(sc::JudgeChange(d, Good()).has_value());
}

TEST(JudgeChange, TheWindowMustBeInsideTheAllowedRange) {
  const auto d =
      Doc("confirm-min: 3\nconfirm-max: 30\nconfirm-default: 5\n");
  auto f = Good();
  f.minutes = 2;
  auto no = sc::JudgeChange(d, f);
  ASSERT_TRUE(no.has_value());
  EXPECT_EQ(no->rule, "confirm-min");
  EXPECT_NE(no->hint.find("3 to 30"), std::string::npos);
  f.minutes = 31;
  no = sc::JudgeChange(d, f);
  ASSERT_TRUE(no.has_value());
  EXPECT_EQ(no->rule, "confirm-max");
  f.minutes = 3;
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
  f.minutes = 30;
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
  EXPECT_TRUE(sc::JudgeWindow(d, 45).has_value());
  EXPECT_FALSE(sc::JudgeWindow(d, 10).has_value());
}

TEST(JudgeChange, ReviewAsksThatTheDiffWasShown) {
  const auto d = Doc("review: on\n");
  auto f = Good();
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
  f.reviewed = false;
  const auto no = sc::JudgeChange(d, f);
  ASSERT_TRUE(no.has_value());
  EXPECT_EQ(no->rule, "review");
  EXPECT_NE(no->hint.find("show diff"), std::string::npos);
  f.document = "system";
  const auto no_sys = sc::JudgeChange(d, f);
  ASSERT_TRUE(no_sys.has_value());
  EXPECT_NE(no_sys->hint.find("show diff system"), std::string::npos);
}

TEST(JudgeChange, MustPassHasNoWordThatOverridesIt) {
  const auto d = Doc("tests: must-pass\n");
  auto f = Good();
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
  f.tests = "none";
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
  for (const char* state : {"fail", "error"}) {
    f.tests = state;
    f.override_tests = true;
    f.reason = "the test is wrong";
    const auto no = sc::JudgeChange(d, f);
    ASSERT_TRUE(no.has_value()) << state;
    EXPECT_EQ(no->rule, "tests");
    EXPECT_NE(no->message.find("no word overrides"), std::string::npos);
  }
  // Tests nobody ran are not tests that passed.
  for (const char* state : {"", "skipped"}) {
    f.tests = state;
    const auto no = sc::JudgeChange(d, f);
    ASSERT_TRUE(no.has_value()) << state;
    EXPECT_NE(no->message.find("were not run"), std::string::npos);
  }
}

TEST(JudgeChange, OverrideReasonWantsTheWordAndAReason) {
  const auto d = Doc("tests: override-reason\n");
  auto f = Good();
  f.tests = "fail";
  auto no = sc::JudgeChange(d, f);
  ASSERT_TRUE(no.has_value());
  EXPECT_NE(no->hint.find("reason <why>"), std::string::npos);
  f.override_tests = true;
  no = sc::JudgeChange(d, f);
  ASSERT_TRUE(no.has_value());
  EXPECT_NE(no->message.find("without a reason"), std::string::npos);
  f.reason = "   ";
  EXPECT_TRUE(sc::JudgeChange(d, f).has_value());
  f.reason = "the upstream range moved; test updated in the next change";
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
  f.tests = "";
  EXPECT_TRUE(sc::JudgeChange(d, f).has_value());
}

TEST(JudgeChange, TestsOffAsksNothingOfThem) {
  const auto d = Doc("tests: off\n");
  auto f = Good();
  for (const char* state : {"fail", "error", "skipped", ""}) {
    f.tests = state;
    EXPECT_FALSE(sc::JudgeChange(d, f).has_value()) << state;
  }
}

TEST(JudgeChange, TheTestsAreThePolicysAndNotTheSystems) {
  const auto d = Doc("tests: must-pass\n");
  sc::ChangeFacts f;
  f.document = "system";
  f.confirmed = true;
  f.minutes = 5;
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
}

TEST(JudgeChange, ACommentOfSpacesIsNoComment) {
  const auto d = Doc("comment: on\n");
  auto f = Good();
  EXPECT_FALSE(sc::JudgeChange(d, f).has_value());
  for (const char* c : {"", "  ", "\t\n"}) {
    f.comment = c;
    const auto no = sc::JudgeChange(d, f);
    ASSERT_TRUE(no.has_value());
    EXPECT_EQ(no->rule, "comment");
  }
}

TEST(JudgeChange, AFileInErrorLetsNoApplyThrough) {
  const auto d = Doc("review: maybe\n");
  const auto no = sc::JudgeChange(d, Good());
  ASSERT_TRUE(no.has_value());
  EXPECT_EQ(no->rule, "file");
  EXPECT_NE(no->message.find("neither on nor off"), std::string::npos);
  EXPECT_NE(no->hint.find("rollback now"), std::string::npos);
}

TEST(JudgeChange, NoSentenceCarriesAnEmDash) {
  for (const char* text :
       {"confirm-required: on\n", "review: on\n", "tests: must-pass\n",
        "tests: override-reason\n", "comment: on\n", "confirm-min: 9\n"}) {
    auto d = Doc(std::string(text) +
                 (std::string(text).starts_with("confirm-min")
                      ? "confirm-default: 9\n"
                      : ""));
    sc::ChangeFacts f;
    f.confirmed = std::string(text).starts_with("confirm-min");
    f.minutes = 2;
    f.tests = "fail";
    const auto no = sc::JudgeChange(d, f);
    ASSERT_TRUE(no.has_value()) << text;
    EXPECT_EQ(no->message.find("\xE2\x80\x94"), std::string::npos);
    EXPECT_EQ(no->hint.find("\xE2\x80\x94"), std::string::npos);
  }
  for (const auto& row : sc::ChangeRuleTable()) {
    EXPECT_EQ(std::string(row.what).find("\xE2\x80\x94"),
              std::string::npos);
  }
}

TEST(ChangeFacts, TheEvidenceGoesToJsonAndBack) {
  auto f = Good();
  f.override_tests = true;
  f.reason = "why";
  const auto back = sc::FactsFromJson(sc::FactsJson(f), {});
  EXPECT_EQ(back.reviewed, f.reviewed);
  EXPECT_EQ(back.tests, f.tests);
  EXPECT_EQ(back.reason, f.reason);
  EXPECT_EQ(back.comment, f.comment);
  EXPECT_TRUE(back.override_tests);
  // The window is not evidence: it is the request's own.
  EXPECT_FALSE(back.confirmed);
  // What is not an object, or not of the type, changes nothing.
  EXPECT_FALSE(sc::FactsFromJson(json("x"), {}).reviewed);
  EXPECT_FALSE(sc::FactsFromJson(json{{"reviewed", "yes"}}, {}).reviewed);
}

}  // namespace
