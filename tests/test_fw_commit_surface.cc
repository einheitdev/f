/// @file test_fw_commit_surface.cc
/// @brief What `einheit-f` tells the history explorer about its own
/// revision records — and, more importantly, what it refuses to
/// claim.
///
/// `einheit-f` registers the framework's config globals with
/// `config_verbs = false`: its `configure`/`commit`/`rollback` govern
/// the POLICY, and the system configuration is `apply system`. So the
/// browser's default verbs (`show commit <id>`, `rollback to <id>`)
/// do not exist on this box. A surface that claimed them anyway would
/// put a daemon's "unknown command" on screen where a diff belongs,
/// which is the failure this declaration exists to prevent.
// Copyright (c) 2026 Einheit Networks

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "adapters/fw/adapter.h"
#include "einheit/cli/command_tree.h"
#include "einheit/cli/globals.h"

namespace {

namespace cli = einheit::cli;

auto Adapter() -> std::unique_ptr<cli::ProductAdapter> {
  return einheit::adapters::fw::NewFwAdapter();
}

}  // namespace

TEST(FwCommitSurface, TheVerbsItNamesAreVerbsItActuallyRegisters) {
  // The claim under test is not "these strings are right" but "these
  // strings resolve" — a surface naming a path the tree does not hold
  // is a browser sending a command that cannot be parsed.
  auto adapter = Adapter();
  cli::CommandTree tree;
  ASSERT_TRUE(cli::RegisterGlobals(
                  tree, cli::GlobalsOptions{.config_verbs = false})
                  .has_value());
  for (auto& spec : adapter->Commands()) {
    (void)cli::Register(tree, std::move(spec));
  }

  const auto surface = adapter->GetCommitSurface();
  ASSERT_FALSE(surface.list_path.empty());
  EXPECT_NE(tree.by_path.find(surface.list_path), tree.by_path.end())
      << surface.list_path << " is not a command this CLI has";
  ASSERT_FALSE(surface.rollback_path.empty());
  EXPECT_NE(tree.by_path.find(surface.rollback_path),
            tree.by_path.end())
      << surface.rollback_path << " is not a command this CLI has";
  EXPECT_EQ(surface.rollback_wire,
            tree.by_path.at(surface.rollback_path).wire_command);
  EXPECT_EQ(surface.list_wire,
            tree.by_path.at(surface.list_path).wire_command);
}

TEST(FwCommitSurface, ItDeclaresNoDiffVerbBecauseThereIsNone) {
  auto adapter = Adapter();
  cli::CommandTree tree;
  ASSERT_TRUE(cli::RegisterGlobals(
                  tree, cli::GlobalsOptions{.config_verbs = false})
                  .has_value());
  for (auto& spec : adapter->Commands()) {
    (void)cli::Register(tree, std::move(spec));
  }
  const auto surface = adapter->GetCommitSurface();
  EXPECT_TRUE(surface.diff_wire.empty())
      << "a diff verb was declared; if one now exists this test "
         "should be changed to require it in the tree";
  EXPECT_EQ(tree.by_path.find("show commit"), tree.by_path.end())
      << "the CLI grew a `show commit` — the surface should name it";
}

TEST(FwCommitSurface, TheApplyVerbsAreTheOnesThatProduceARevision) {
  // The commit join is declarative: `produces_commit` on the spec is
  // what makes the history journal read an id out of the reply. A
  // verb that got the flag and returns no id, or one that returns an
  // id without the flag, is the join silently going wrong.
  auto adapter = Adapter();
  std::vector<std::string> flagged;
  for (const auto& spec : adapter->Commands()) {
    if (spec.produces_commit) flagged.push_back(spec.path);
  }
  EXPECT_NE(std::find(flagged.begin(), flagged.end(), "apply system"),
            flagged.end());
  EXPECT_NE(std::find(flagged.begin(), flagged.end(),
                      "apply system confirmed"),
            flagged.end());
  EXPECT_NE(std::find(flagged.begin(), flagged.end(),
                      "apply system auto"),
            flagged.end());
  EXPECT_NE(
      std::find(flagged.begin(), flagged.end(), "rollback system"),
      flagged.end());
  // And the POLICY commit is deliberately NOT flagged: `commit`
  // recompiles and reloads the firewall and answers
  // `{"status":"committed"}` with no revision id at all. Flagging it
  // would make every policy commit read as "the daemon gave no id"
  // rather than "this command does not produce a revision".
  EXPECT_EQ(std::find(flagged.begin(), flagged.end(), "commit"),
            flagged.end());
  EXPECT_EQ(flagged.size(), 4u) << "a new commit-producing verb "
                                   "appeared; it needs a line here";
}

TEST(FwCommitSurface, TheListingReaderReadsThisAdaptersOwnDocument) {
  // The exact body `HandleShowCommits` builds.
  auto adapter = Adapter();
  const auto surface = adapter->GetCommitSurface();
  ASSERT_TRUE(static_cast<bool>(surface.parse_list));
  const std::string body =
      R"({"commits":[)"
      R"({"id":"1","by":"karl","at":"2026-08-16T09:00:00.000Z"},)"
      R"({"id":"4","by":"karl","at":"2026-08-16T09:05:00.000Z"}],)"
      R"("scope":"system configuration"})";
  const auto listed = surface.parse_list(body);
  ASSERT_EQ(listed.size(), 2u);
  EXPECT_EQ(listed[0].id, 1u);
  EXPECT_EQ(listed[1].id, 4u);
  EXPECT_EQ(listed[0].author, "karl");
  EXPECT_FALSE(listed[1].timestamp.empty());
}

TEST(FwCommitSurface, TheReaderKeepsTheDaemonsOrderRatherThanSorting) {
  auto adapter = Adapter();
  const auto surface = adapter->GetCommitSurface();
  const std::string body =
      R"({"commits":[{"id":"9","by":"a","at":"t"},)"
      R"({"id":"4","by":"a","at":"t"}]})";
  const auto listed = surface.parse_list(body);
  ASSERT_EQ(listed.size(), 2u);
  EXPECT_EQ(listed[0].id, 9u) << "the reader re-sorted the daemon's "
                                 "listing, which is exactly the "
                                 "ordering it must not supply";
}

TEST(FwCommitSurface, AnUnreadableIdIsSkippedRatherThanGuessed) {
  auto adapter = Adapter();
  const auto surface = adapter->GetCommitSurface();
  const auto listed = surface.parse_list(
      R"({"commits":[{"id":"","by":"a","at":"t"},)"
      R"({"id":"2","by":"a","at":"t"}]})");
  ASSERT_EQ(listed.size(), 1u)
      << "a revision with no id must not become a revision the "
         "browser offers to roll back past";
  EXPECT_EQ(listed[0].id, 2u);
}

TEST(FwCommitSurface, ANonDocumentYieldsNothingRatherThanThrowing) {
  // f-confd down, an error body, an old daemon: none of them may take
  // the browser down with them.
  auto adapter = Adapter();
  const auto surface = adapter->GetCommitSurface();
  EXPECT_TRUE(surface.parse_list("").empty());
  EXPECT_TRUE(surface.parse_list("not json at all").empty());
  EXPECT_TRUE(surface.parse_list(R"({"error":"no_confd"})").empty());
  EXPECT_TRUE(surface.parse_list(R"({"commits":"nope"})").empty());
}
