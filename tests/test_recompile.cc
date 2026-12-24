/// @file test_recompile.cc
/// @brief The policy compiled again by the installed fwl (f/recompile.h):
/// the decision, the tick with fakes, `fwl --version`, and the refusals
/// of RecompileRunning that keep the running bundle.

#include <gtest/gtest.h>

#include <unistd.h>

#include <filesystem>
#include <format>
#include <fstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/engine.h"
#include "f/recompile.h"
#include "f/reload.h"

namespace f {
namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;

auto Facts() -> RecompileFacts {
  RecompileFacts f;
  f.source_configured = true;
  f.bundle_from_source = true;
  f.bundle_compiler = "0.18.1";
  f.installed = std::string("0.19.0");
  return f;
}

TEST(UpdateHold, NoFileOrNoPendingIsNone) {
  EXPECT_EQ(UpdateHoldFrom(""), UpdateHold::kNone);
  EXPECT_EQ(UpdateHoldFrom("not json"), UpdateHold::kNone);
  EXPECT_EQ(UpdateHoldFrom(R"({"phase":"idle"})"), UpdateHold::kNone);
  EXPECT_EQ(UpdateHoldFrom(R"({"pending":null})"), UpdateHold::kNone);
}

TEST(UpdateHold, AnOlderUpdatersPendingHolds) {
  // f-update before 0.18.2 checks that `current` is the bundle it was.
  EXPECT_EQ(UpdateHoldFrom(R"({"pending":{"from":"0.18.0-1"}})"),
            UpdateHold::kHolds);
  EXPECT_EQ(UpdateHoldFrom(R"({"pending":{"recompile":false}})"),
            UpdateHold::kHolds);
}

TEST(UpdateHold, AnUpdaterThatAcceptsTheRecompileSaysSo) {
  EXPECT_EQ(UpdateHoldFrom(R"({"pending":{"recompile":true}})"),
            UpdateHold::kAccepts);
}

TEST(DecideRecompile, AnOlderCompilersBundleIsCompiledAgain) {
  const auto d = DecideRecompile(Facts());
  EXPECT_EQ(d.action, RecompileAction::kRecompile);
  EXPECT_NE(d.message.find("fwl 0.18.1"), std::string::npos);
  EXPECT_NE(d.message.find("0.19.0"), std::string::npos);
}

TEST(DecideRecompile, ABundleFromBefore019RecordsNoCompiler) {
  auto f = Facts();
  f.bundle_compiler.clear();
  const auto d = DecideRecompile(f);
  EXPECT_EQ(d.action, RecompileAction::kRecompile);
  EXPECT_NE(d.message.find("before 0.18.2"), std::string::npos);
}

TEST(DecideRecompile, ANewerCompilersBundleIsCompiledAgainToo) {
  // Going back by apt leaves `current` at a bundle the newer fwl
  // wrote; the fwd that runs now loads what its own fwl writes.
  auto f = Facts();
  f.bundle_compiler = "0.20.0";
  EXPECT_EQ(DecideRecompile(f).action, RecompileAction::kRecompile);
}

TEST(DecideRecompile, TheInstalledCompilersBundleIsCurrent) {
  auto f = Facts();
  f.bundle_compiler = "0.19.0";
  const auto d = DecideRecompile(f);
  EXPECT_EQ(d.action, RecompileAction::kNone);
  EXPECT_EQ(d.state, "current");
}

TEST(DecideRecompile, ABundleCompiledElsewhereIsNotTouched) {
  auto f = Facts();
  f.bundle_from_source = false;
  EXPECT_EQ(DecideRecompile(f).state, "not_applicable");
  f = Facts();
  f.source_configured = false;
  EXPECT_EQ(DecideRecompile(f).state, "not_applicable");
}

TEST(DecideRecompile, AFallbackIsNotCompiledAgain) {
  auto f = Facts();
  f.degraded = true;
  const auto d = DecideRecompile(f);
  EXPECT_EQ(d.action, RecompileAction::kNone);
  EXPECT_EQ(d.state, "skipped");
}

TEST(DecideRecompile, AnFwlThatCannotBeAskedIsAFailure) {
  auto f = Facts();
  f.installed = std::unexpected(std::string("spawn fwl: not found"));
  const auto d = DecideRecompile(f);
  EXPECT_EQ(d.action, RecompileAction::kNone);
  EXPECT_EQ(d.state, "failed");
  EXPECT_NE(d.message.find("not found"), std::string::npos);
}

TEST(DecideRecompile, AConfirmWindowDefers) {
  auto f = Facts();
  f.confirm_armed = true;
  EXPECT_EQ(DecideRecompile(f).action, RecompileAction::kDefer);
}

TEST(DecideRecompile, AnUpdateThatHoldsDefersAndOneThatAcceptsDoesNot) {
  auto f = Facts();
  f.update = UpdateHold::kHolds;
  EXPECT_EQ(DecideRecompile(f).action, RecompileAction::kDefer);
  f.update = UpdateHold::kAccepts;
  EXPECT_EQ(DecideRecompile(f).action, RecompileAction::kRecompile);
}

/// A fake fwd for RecompileTick.
struct Fake {
  RecompileFacts facts = Facts();
  std::int64_t now = 1000;
  int compiles = 0;
  std::expected<RecompileDone, RecompileRefused> result =
      RecompileDone{.version = "20261224T150000Z"};

  auto Deps() -> RecompileDeps {
    RecompileDeps d;
    d.facts = [this] { return facts; };
    d.running = [] { return std::string("20261224T131653Z"); };
    d.recompile = [this] {
      ++compiles;
      return result;
    };
    d.now_s = [this] { return now; };
    return d;
  }
};

TEST(RecompileTick, RecompilesOnceAndSaysFromWhatToWhat) {
  Fake fake;
  RecompileStatus st;
  EXPECT_TRUE(RecompileTick(&st, fake.Deps()));
  EXPECT_EQ(fake.compiles, 1);
  EXPECT_EQ(st.state, "recompiled");
  EXPECT_EQ(st.from, "20261224T131653Z");
  EXPECT_EQ(st.to, "20261224T150000Z");
  EXPECT_EQ(st.compiled_by, "0.18.1");
  EXPECT_EQ(st.installed, "0.19.0");
  EXPECT_EQ(st.due_s, -1);
  // Never again in this process.
  fake.now += 3600;
  EXPECT_FALSE(RecompileTick(&st, fake.Deps()));
  EXPECT_EQ(fake.compiles, 1);
}

TEST(RecompileTick, AFailedCompileKeepsTheBundleAndSaysSo) {
  Fake fake;
  fake.result = std::unexpected(
      RecompileRefused{.message = "error: 3:1: unexpected token"});
  RecompileStatus st;
  RecompileTick(&st, fake.Deps());
  EXPECT_EQ(st.state, "failed");
  EXPECT_TRUE(st.to.empty());
  EXPECT_NE(st.message.find("20261224T131653Z still runs"),
            std::string::npos);
  EXPECT_NE(st.message.find("unexpected token"), std::string::npos);
  EXPECT_TRUE(RecompileStatusJson(st)["attention"].get<bool>());
  EXPECT_EQ(st.due_s, -1);
}

TEST(RecompileTick, AnEditedSourceIsNotLoaded) {
  Fake fake;
  fake.result = std::unexpected(RecompileRefused{
      .source_changed = true, .message = "the text differs"});
  RecompileStatus st;
  RecompileTick(&st, fake.Deps());
  EXPECT_EQ(st.state, "source_changed");
  EXPECT_TRUE(RecompileStatusJson(st)["attention"].get<bool>());
}

TEST(RecompileTick, ADeferralLooksAgainAndGoesAheadOnceFree) {
  Fake fake;
  fake.facts.update = UpdateHold::kHolds;
  RecompileStatus st;
  EXPECT_TRUE(RecompileTick(&st, fake.Deps()));
  EXPECT_EQ(st.state, "deferred");
  EXPECT_EQ(st.due_s, 1000 + kRecompileRecheckS);
  EXPECT_EQ(fake.compiles, 0);
  // Not yet due.
  fake.now += 1;
  EXPECT_FALSE(RecompileTick(&st, fake.Deps()));
  // Due, still held.
  fake.now = st.due_s;
  EXPECT_TRUE(RecompileTick(&st, fake.Deps()));
  EXPECT_EQ(st.state, "deferred");
  // The update is confirmed.
  fake.facts.update = UpdateHold::kNone;
  fake.now = st.due_s;
  EXPECT_TRUE(RecompileTick(&st, fake.Deps()));
  EXPECT_EQ(st.state, "recompiled");
  EXPECT_EQ(fake.compiles, 1);
}

TEST(RecompileTick, AReloadMeanwhileMakesItCurrent) {
  // A deferral that ends after an operator's reload finds the bundle
  // already the installed fwl's, and compiles nothing.
  Fake fake;
  fake.facts.confirm_armed = true;
  RecompileStatus st;
  RecompileTick(&st, fake.Deps());
  fake.facts.confirm_armed = false;
  fake.facts.bundle_compiler = "0.19.0";
  fake.now = st.due_s;
  RecompileTick(&st, fake.Deps());
  EXPECT_EQ(st.state, "current");
  EXPECT_EQ(fake.compiles, 0);
  EXPECT_FALSE(RecompileStatusJson(st)["attention"].get<bool>());
}

class FakeFwlTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f_recompile_" + std::to_string(::getpid()));
    fs::remove_all(dir_);
    fs::create_directories(dir_ / "compiled" / "OLD");
    std::ofstream(dir_ / "rules.fw") << "# policy\n";
    fs::create_directory_symlink("OLD", dir_ / "compiled" / "current");
  }
  void TearDown() override { fs::remove_all(dir_); }

  /// A stand-in fwl: `--version` prints `version`; `compile SRC
  /// --bundle DIR` writes a manifest naming `sha` as the source's
  /// digest and exits `code`.
  auto FakeFwl(std::string_view version, std::string_view sha, int code)
      -> std::string {
    const auto path = dir_ / "fwl";
    const json manifest = {
        {"version", "0.4"},
        {"fwl_version", version},
        {"zones", json::array()},
        {"programs", json::array()},
        {"policy_source",
         {{"path", (dir_ / "rules.fw").string()},
          {"name", "rules.fw"},
          {"sha256", sha},
          {"bytes", 9}}},
    };
    std::ofstream(path) << std::format(
        "#!/bin/sh\n"
        "if [ \"$1\" = --version ]; then echo '{}'; exit 0; fi\n"
        "mkdir -p \"$4\"\n"
        "printf '%s' '{}' > \"$4/manifest.json\"\n"
        "[ {} = 0 ] || echo 'error: 1:1: refused' >&2\n"
        "exit {}\n",
        version, manifest.dump(), code, code);
    fs::permissions(path, fs::perms::owner_all);
    return path.string();
  }

  auto Configure(Engine& e, const std::string& fwl) -> void {
    e.watcher.source_path = (dir_ / "rules.fw").string();
    e.watcher.compiled_dir = (dir_ / "compiled").string();
    e.watcher.fwl_path = fwl;
  }

  /// The bundle directories other than OLD.
  auto NewBundles() -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& ent : fs::directory_iterator(dir_ / "compiled")) {
      const auto name = ent.path().filename().string();
      if (name != "OLD" && name != "current" && name[0] != '.') {
        out.push_back(name);
      }
    }
    return out;
  }

  fs::path dir_;
};

TEST_F(FakeFwlTest, FwlVersionIsWhatItPrints) {
  auto v = FwlVersion(FakeFwl("0.19.0", "aa", 0));
  ASSERT_TRUE(v) << v.error();
  EXPECT_EQ(*v, "0.19.0");
}

TEST_F(FakeFwlTest, FwlVersionOfNothingIsAnError) {
  auto v = FwlVersion((dir_ / "nonexistent-fwl").string());
  EXPECT_FALSE(v);
}

TEST_F(FakeFwlTest, ATextThatDiffersIsNotLoaded) {
  Engine e;
  Configure(e, FakeFwl("0.19.0", "bbbbbbbbbbbbbbbb", 0));
  auto r = RecompileRunning(e, "aaaaaaaaaaaaaaaa");
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().code, ReloadError::kSourceChanged);
  EXPECT_NE(r.error().message.find("reload firewall"), std::string::npos);
  EXPECT_TRUE(NewBundles().empty());
  EXPECT_EQ(fs::read_symlink(dir_ / "compiled" / "current"), "OLD");
}

TEST_F(FakeFwlTest, AFailedCompileLeavesNothingBehind) {
  Engine e;
  Configure(e, FakeFwl("0.19.0", "aaaaaaaaaaaaaaaa", 1));
  auto r = RecompileRunning(e, "aaaaaaaaaaaaaaaa");
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().code, ReloadError::kCompileFailed);
  EXPECT_NE(r.error().message.find("refused"), std::string::npos);
  EXPECT_TRUE(NewBundles().empty());
  EXPECT_EQ(fs::read_symlink(dir_ / "compiled" / "current"), "OLD");
  EXPECT_EQ(e.reloads.compile_failed, 1u);
}

TEST_F(FakeFwlTest, ABundleThatDoesNotLoadKeepsTheRunningOne) {
  // The same text, a bundle the loader refuses (no @xdp program): the
  // running bundle stays `current`, and the refused one is removed.
  Engine e;
  Configure(e, FakeFwl("0.19.0", "aaaaaaaaaaaaaaaa", 0));
  auto r = RecompileRunning(e, "aaaaaaaaaaaaaaaa");
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().code, ReloadError::kManifestInvalid);
  EXPECT_TRUE(NewBundles().empty());
  EXPECT_EQ(fs::read_symlink(dir_ / "compiled" / "current"), "OLD");
}

TEST_F(FakeFwlTest, ARunningBundleWithNoRecordedTextIsNotRecompiled) {
  Engine e;
  Configure(e, FakeFwl("0.19.0", "aaaaaaaaaaaaaaaa", 0));
  auto r = RecompileRunning(e, "");
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().code, ReloadError::kSourceChanged);
  EXPECT_TRUE(NewBundles().empty());
}

TEST_F(FakeFwlTest, AnOrdinaryReloadStillKeepsItsDirectory) {
  // Unchanged behaviour of `reload firewall`: only a recompile cleans
  // up after itself.
  Engine e;
  Configure(e, FakeFwl("0.19.0", "aaaaaaaaaaaaaaaa", 1));
  auto r = ReloadFromSource(e);
  ASSERT_FALSE(r);
  EXPECT_EQ(NewBundles().size(), 1u);
}

}  // namespace
}  // namespace f
