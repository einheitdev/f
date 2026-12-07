/// @file test_fw_cli_reference.cc
/// @brief `docs/reference/cli.md` is what the registered commands say.
///
/// The page is generated (adapters/fw/reference.h). This test fails
/// when the checked-in file differs from what the commands in this
/// build produce, and writes the file when run with
/// `F_UPDATE_CLI_REFERENCE=1`, so the fix for a failure is one command
/// and a commit, and a command added without its line cannot merge.

#include <gtest/gtest.h>

#include <cstdlib>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "adapters/fw/adapter.h"
#include "adapters/fw/reference.h"
#include "einheit/cli/command_tree.h"
#include "einheit/cli/globals.h"

namespace {

namespace fw = einheit::adapters::fw;
using einheit::cli::CommandSpec;

constexpr const char* kPage = F_SOURCE_DIR "/docs/reference/cli.md";
constexpr const char* kNotes = F_SOURCE_DIR "/docs/reference/cli-notes.md";

auto ReadText(const char* path) -> std::string {
  std::ifstream in(path);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

/// The framework's verbs as `einheit-f` registers them: without the
/// generic candidate family, which this product replaces.
auto FrameworkCommands() -> std::vector<CommandSpec> {
  einheit::cli::CommandTree tree;
  (void)einheit::cli::RegisterGlobals(
      tree, einheit::cli::GlobalsOptions{.config_verbs = false});
  std::vector<CommandSpec> out;
  for (const auto& [path, spec] : tree.by_path) out.push_back(spec);
  return out;
}

auto Generated() -> std::string {
  return fw::RenderCliReference(fw::NewFwAdapter()->Commands(),
                                FrameworkCommands(), ReadText(kNotes));
}

TEST(CliReference, TheCheckedInPageIsWhatTheCommandsSay) {
  const auto want = Generated();
  if (const char* update = std::getenv("F_UPDATE_CLI_REFERENCE");
      update != nullptr && std::string(update) == "1") {
    std::ofstream(kPage) << want;
  }
  const auto have = ReadText(kPage);
  EXPECT_TRUE(have == want)
      << kPage << " is not what the registered commands generate. A "
      << "command was added, removed or reworded, or the notes "
      << "changed. Regenerate it and commit the result:\n"
      << "  F_UPDATE_CLI_REFERENCE=1 build/tests/test_fw_cli_reference";
}

TEST(CliReference, EveryCommandSaysHowItRelatesToThePipeline) {
  // A new command has to be classified before it can be documented:
  // "does this go live with no window?" is not left to be forgotten.
  for (const auto& c : fw::NewFwAdapter()->Commands()) {
    EXPECT_FALSE(fw::PipelineOf(c).empty())
        << "`" << c.path << "` (wire " << c.wire_command
        << ") is not classified in adapters/cli/src/reference.cc";
  }
}

TEST(CliReference, EveryCommandHasHelpAndAppearsOnce) {
  const auto page = Generated();
  std::set<std::string> seen;
  for (const auto& c : fw::NewFwAdapter()->Commands()) {
    EXPECT_FALSE(c.help.empty()) << c.path;
    EXPECT_TRUE(seen.insert(c.path).second) << c.path << " twice";
    EXPECT_NE(page.find("| `" + c.path), std::string::npos) << c.path;
  }
}

TEST(CliReference, UsageShowsOptionalAndVariadicArguments) {
  CommandSpec c;
  c.path = "set rule";
  c.args = {{.name = "zone", .help = "", .required = true},
            {.name = "match", .help = "", .required = false}};
  c.variadic = true;
  EXPECT_EQ(fw::Usage(c), "set rule <zone> [<match>...]");
  CommandSpec d;
  d.path = "commit confirmed";
  d.args = {{.name = "minutes", .help = "", .required = false},
            {.name = "ignore-failing-tests", .help = "",
             .required = false}};
  EXPECT_EQ(fw::Usage(d),
            "commit confirmed [<minutes>] [ignore-failing-tests]");
}

TEST(CliReference, TheStaleNotesAreGone) {
  const auto page = Generated();
  for (const char* stale :
       {"NTP has no verb", "every page is read-only",
        "`address6:` have no verb", "apply on the spot"}) {
    EXPECT_EQ(page.find(stale), std::string::npos) << stale;
  }
  // And no em dash, in a page of commands people paste.
  EXPECT_EQ(page.find("\xe2\x80\x94"), std::string::npos);
}

}  // namespace
