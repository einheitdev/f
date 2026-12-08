/// @file test_fw_help_topics.cc
/// @brief What `help` shows for this product: one screen, every
/// command under a heading, and examples that are commands.

#include <gtest/gtest.h>

#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "adapters/fw/adapter.h"
#include "adapters/fw/help_topics.h"
#include "einheit/cli/command_tree.h"
#include "einheit/cli/globals.h"
#include "einheit/cli/help.h"

namespace {

namespace fw = einheit::adapters::fw;
namespace help = einheit::cli::help;
using einheit::cli::CommandTree;
using einheit::cli::RoleGate;

/// The tree as `einheit-f` builds it.
auto Tree() -> CommandTree {
  CommandTree tree;
  (void)einheit::cli::RegisterGlobals(
      tree, einheit::cli::GlobalsOptions{.config_verbs = false});
  for (auto& spec : fw::NewFwAdapter()->Commands()) {
    (void)einheit::cli::Register(tree, std::move(spec));
  }
  return tree;
}

auto Lines(const std::string& text) -> std::vector<std::string> {
  std::vector<std::string> out;
  std::istringstream in(text);
  for (std::string line; std::getline(in, line);) out.push_back(line);
  return out;
}

auto Words(const std::string& text) -> std::vector<std::string> {
  std::vector<std::string> out;
  std::istringstream in(text);
  for (std::string w; in >> w;) out.push_back(w);
  return out;
}

TEST(FwHelp, TheOverviewFitsOnOneScreen) {
  const auto tree = Tree();
  const auto text = help::PlainText(
      help::Overview(tree, fw::FwHelpGroups(), help::Layout{}));
  const auto lines = Lines(text);
  // 25 rows, less the line `help` was typed on and the next prompt.
  EXPECT_LE(lines.size(), 23U) << text;
  for (const auto& line : lines) {
    EXPECT_LE(line.size(), 80U) << line;
    // A one-line description that had to be cut is one to rewrite.
    EXPECT_EQ(line.find("\xe2\x80\xa6"), std::string::npos) << line;
  }
}

TEST(FwHelp, TheOverviewIsByTaskAndNamesTheWayToTheRest) {
  const auto tree = Tree();
  const auto text = help::PlainText(
      help::Overview(tree, fw::FwHelpGroups(), help::Layout{}));
  for (const char* want :
       {"Look", "Change the policy", "Change the system",
        "Apply and confirm", "Finding more", "show status", "set rule",
        "set address", "commit confirmed", "confirm", "rollback now",
        "help <word>", "help <command>", "help all", "Tab"}) {
    EXPECT_NE(text.find(want), std::string::npos) << want << "\n" << text;
  }
  // In the order a change goes.
  EXPECT_LT(text.find("Look"), text.find("Change the policy"));
  EXPECT_LT(text.find("show diff"), text.find("commit confirmed"));
  EXPECT_LT(text.find("commit confirmed"), text.find("rollback now"));
}

TEST(FwHelp, EveryCommandIsUnderAHeading) {
  std::set<std::string> ids;
  for (const auto& g : fw::FwHelpGroups()) ids.insert(g.id);
  for (const auto& c : fw::NewFwAdapter()->Commands()) {
    EXPECT_TRUE(ids.contains(c.group))
        << "`" << c.path << "` has group '" << c.group
        << "': classify it in adapters/cli/src/help_topics.cc";
  }
}

TEST(FwHelp, EveryExampleIsACommandThatParses) {
  const auto tree = Tree();
  std::size_t examples = 0;
  for (const auto& [path, spec] : tree.by_path) {
    for (const auto& example : spec.examples) {
      ++examples;
      const auto parsed =
          einheit::cli::Parse(tree, Words(example), RoleGate::AdminOnly);
      EXPECT_TRUE(parsed.has_value())
          << "`" << example << "` (an example of `" << path
          << "`): " << (parsed ? "" : parsed.error().message);
    }
    if (spec.overview > 0) {
      EXPECT_FALSE(spec.examples.empty())
          << "`" << path << "` is on the overview with no example";
      EXPECT_FALSE(spec.brief.empty()) << path;
    }
  }
  EXPECT_GE(examples, 12U);
}

TEST(FwHelp, HelpSetListsTheSetCommandsUnderTheirHeadings) {
  const auto tree = Tree();
  const auto answer =
      help::Resolve(tree, fw::FwHelpGroups(), {"set"}, help::Layout{});
  ASSERT_EQ(answer.kind, help::Kind::Listing);
  const auto text = help::PlainText(answer.lines);
  EXPECT_NE(text.find("set rule"), std::string::npos) << text;
  EXPECT_NE(text.find("set address"), std::string::npos) << text;
  EXPECT_LT(text.find("Change the policy"), text.find("set rule"));
  EXPECT_LT(text.find("Change the system"), text.find("set address"));
  for (const auto& line : Lines(text)) EXPECT_LE(line.size(), 82U) << line;
}

TEST(FwHelp, TheChangeRulesAreListedWhereApplyingIs) {
  const auto tree = Tree();
  for (const char* path : {"show change-rules", "set change-rule"}) {
    ASSERT_TRUE(tree.by_path.contains(path)) << path;
    EXPECT_EQ(tree.by_path.at(path).group, "apply") << path;
  }
  // `set change-rule` is an admin's; reading the rules is anybody's.
  EXPECT_EQ(tree.by_path.at("set change-rule").role, RoleGate::AdminOnly);
  EXPECT_EQ(tree.by_path.at("show change-rules").role,
            RoleGate::AnyAuthenticated);
  const auto answer =
      help::Resolve(tree, fw::FwHelpGroups(), {"set"}, help::Layout{});
  const auto text = help::PlainText(answer.lines);
  EXPECT_LT(text.find("Apply and confirm"), text.find("set change-rule"))
      << text;
  // And a commit takes the words the rules may ask for.
  help::Layout layout;
  const auto commit = help::PlainText(
      help::Resolve(tree, fw::FwHelpGroups(), {"commit", "confirmed"},
                    layout)
          .lines);
  EXPECT_NE(commit.find("comment <text>"), std::string::npos) << commit;
  EXPECT_NE(commit.find("reason <text>"), std::string::npos) << commit;
}

TEST(FwHelp, HelpSetRuleShowsTheGrammarTheArgumentsAndExamples) {
  const auto tree = Tree();
  help::Layout layout;
  layout.caller = RoleGate::AnyAuthenticated;
  const auto answer = help::Resolve(tree, fw::FwHelpGroups(),
                                    {"set", "rule"}, layout);
  ASSERT_EQ(answer.kind, help::Kind::Command);
  const auto text = help::PlainText(answer.lines);
  EXPECT_TRUE(text.starts_with("set rule <zone> allow|drop|reject|count"))
      << text;
  EXPECT_NE(text.find("Zone whose block to edit"), std::string::npos);
  EXPECT_NE(text.find("set rule lan allow tcp 9443"), std::string::npos);
  // The caller here may not run it, and is told.
  EXPECT_NE(text.find("operator"), std::string::npos) << text;
  EXPECT_NE(text.find("refused"), std::string::npos) << text;
  for (const auto& line : Lines(text)) EXPECT_LE(line.size(), 80U) << line;
}

}  // namespace
