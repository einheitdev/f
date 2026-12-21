/// @file test_reload.cc
/// @brief Unit tests for the reload pipeline.
///
/// Covers deterministic pieces: manifest parsing, the multi-zone
/// routing signal, and subprocess envelope handling. Full end-to-end
/// reload against a live BPF engine is covered in the integration
/// test.

#include <gtest/gtest.h>

#include <unistd.h>

#include <filesystem>
#include <format>
#include <fstream>

#include <nlohmann/json.hpp>

#include "f/bpf_loader.h"
#include "f/engine.h"
#include "f/reload.h"

namespace f {
namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;

auto WriteFile(const fs::path& p, std::string_view body) -> void {
  fs::create_directories(p.parent_path());
  std::ofstream(p) << body;
}

auto MakeBundleDir(const fs::path& base,
                   const json& manifest) -> fs::path {
  auto dir = base / "bundle";
  WriteFile(dir / "manifest.json", manifest.dump());
  return dir;
}

TEST(ReloadApplyBundle, MissingManifestFails) {
  auto tmp = fs::temp_directory_path()
           / "fwl_reload_test_no_manifest";
  fs::remove_all(tmp);
  fs::create_directories(tmp);

  Engine e;
  auto res = ApplyBundle(e, tmp.string());
  EXPECT_FALSE(res);
  EXPECT_EQ(res.error().code,
            ReloadError::kManifestInvalid);
  fs::remove_all(tmp);
}

TEST(ReloadApplyBundle, BadManifestJsonFails) {
  auto tmp = fs::temp_directory_path()
           / "fwl_reload_test_bad_manifest";
  fs::remove_all(tmp);
  fs::create_directories(tmp);
  WriteFile(tmp / "manifest.json", "not json");

  Engine e;
  auto res = ApplyBundle(e, tmp.string());
  EXPECT_FALSE(res);
  EXPECT_EQ(res.error().code,
            ReloadError::kManifestInvalid);
  fs::remove_all(tmp);
}

TEST(ReloadApplyBundle, MissingVersionInManifest) {
  auto tmp = fs::temp_directory_path()
           / "fwl_reload_test_no_version";
  fs::remove_all(tmp);
  auto dir = MakeBundleDir(tmp, json{{"programs", json::array()}});
  Engine e;
  auto res = ApplyBundle(e, dir.string());
  EXPECT_FALSE(res);
  EXPECT_EQ(res.error().code,
            ReloadError::kManifestInvalid);
  fs::remove_all(tmp);
}

TEST(ReloadApplyBundle, AManifestWithNoProgramsIsRefused) {
  // `fwl compile --bundle` cannot write this: the grammar is
  // `program : zone_decl* function_def* xdp_block+`, so every bundle
  // names at least one @xdp program. A manifest without one came from
  // somewhere else, and what used to happen here was that ApplyBundle
  // fell through to the v0.1 rules.json/ApplyConfig tail and reported
  // success with `rules_installed: 0`. It refuses now, by name, and
  // says the running policy is untouched.
  auto tmp = fs::temp_directory_path()
           / "fwl_reload_test_no_programs";
  fs::remove_all(tmp);
  auto dir = MakeBundleDir(tmp, json{{"version", "20260414T000000Z"},
                                     {"programs", json::array()}});
  Engine e;
  auto res = ApplyBundle(e, dir.string());
  ASSERT_FALSE(res);
  EXPECT_EQ(res.error().code, ReloadError::kManifestInvalid);
  EXPECT_NE(res.error().message.find("no @xdp programs"),
            std::string::npos)
      << res.error().message;
  fs::remove_all(tmp);
}

// v0.4 § 6.2: the routing signal ApplyBundle and EngineInit use to
// decide whether a directory holds a loadable bundle at all.
TEST(LoadCompiledBundle, VersionNamesAreOneSafeComponent) {
  EXPECT_TRUE(IsBundleVersionName("20261130T101500Z-3fa2c1"));
  EXPECT_TRUE(IsBundleVersionName("v-1"));
  EXPECT_TRUE(IsBundleVersionName("a.b_c"));
  EXPECT_FALSE(IsBundleVersionName(""));
  EXPECT_FALSE(IsBundleVersionName("."));
  EXPECT_FALSE(IsBundleVersionName(".."));
  EXPECT_FALSE(IsBundleVersionName(".current.new"));
  EXPECT_FALSE(IsBundleVersionName("../etc"));
  EXPECT_FALSE(IsBundleVersionName("a/b"));
  EXPECT_FALSE(IsBundleVersionName("current version"));
  EXPECT_FALSE(IsBundleVersionName(std::string(129, 'a')));
}

TEST(LoadCompiledBundle, RefusesWithoutACompiledDirectory) {
  Engine e;
  auto r = LoadCompiledBundle(e, "v-1");
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().message.find("compiled directory"),
            std::string::npos);
}

TEST(LoadCompiledBundle, RefusesAPathAndAMissingBundle) {
  const auto base = fs::temp_directory_path() /
                    ("f_load_" + std::to_string(::getpid()));
  fs::create_directories(base / "compiled" / "empty");
  Engine e;
  e.watcher.compiled_dir = (base / "compiled").string();
  auto escape = LoadCompiledBundle(e, "../x");
  ASSERT_FALSE(escape.has_value());
  EXPECT_NE(escape.error().message.find("not a bundle version"),
            std::string::npos);
  auto missing = LoadCompiledBundle(e, "nope");
  ASSERT_FALSE(missing.has_value());
  EXPECT_NE(missing.error().message.find("no manifest.json"),
            std::string::npos);
  auto empty = LoadCompiledBundle(e, "empty");
  ASSERT_FALSE(empty.has_value());
  // Nothing was staged: `current` was never touched.
  EXPECT_FALSE(fs::exists(base / "compiled" / ".current.new"));
  EXPECT_FALSE(fs::exists(base / "compiled" / "current"));
  fs::remove_all(base);
}

TEST(ZoneBundleRouting, MultiZoneManifestDetected) {
  auto tmp = fs::temp_directory_path() / "fwl_multizone_detect";
  fs::remove_all(tmp);
  json manifest = {
      {"version", "0.4"},
      {"zones",
       {{{"name", "wan"}, {"interfaces", {"wan0"}}},
        {{"name", "lan"}, {"interfaces", {"lan0"}}}}},
      {"programs",
       {{{"zone", "wan"}, {"object", "wan.bpf.o"}, {"redirects_to", json::array()}},
        {{"zone", "lan"}, {"object", "lan.bpf.o"}, {"redirects_to", {"wan"}}}}},
  };
  WriteFile(tmp / "manifest.json", manifest.dump());
  EXPECT_TRUE(IsMultiZoneBundle(tmp.string()));
  fs::remove_all(tmp);
}

TEST(ZoneBundleRouting, AV01ManifestIsNotABundle) {
  auto tmp = fs::temp_directory_path() / "fwl_singleprog_detect";
  fs::remove_all(tmp);
  // A v0.1 manifest, as staged on boxes deployed before v0.4. It named
  // one `main.bpf.o` and no zones. It is not a bundle, and the answer
  // is now terminal rather than a route into a second loader: EngineInit
  // refuses to start on it and ApplyBundle leaves the running policy
  // alone.
  json manifest = {
      {"version", "20260414T000000Z"},
      {"has_program", true},
      {"program", {{"path", "main.bpf.o"}}},
  };
  WriteFile(tmp / "manifest.json", manifest.dump());
  EXPECT_FALSE(IsMultiZoneBundle(tmp.string()));
  fs::remove_all(tmp);
}

TEST(ZoneBundleRouting, AnEndpointsOnlyBundleIsABundle) {
  // A Kubernetes node's policy: no @xdp block, its tc programs under
  // `endpoints`. An empty `programs` with no endpoint program is still
  // not one.
  auto tmp = fs::temp_directory_path() / "fwl_endpoints_only_detect";
  fs::remove_all(tmp);
  fs::create_directories(tmp);
  json manifest = {
      {"version", "0.4"},
      {"zones", json::array()},
      {"programs", json::array()},
      {"endpoints",
       {{"zones", {"pods"}},
        {"programs",
         {{{"zone", "pods"}, {"hook", "tc_ingress"},
           {"object", "pods.tc_ingress.bpf.o"}}}}}},
  };
  WriteFile(tmp / "manifest.json", manifest.dump());
  EXPECT_TRUE(IsMultiZoneBundle(tmp.string()));
  manifest["endpoints"]["programs"] = json::array();
  WriteFile(tmp / "manifest.json", manifest.dump());
  EXPECT_FALSE(IsMultiZoneBundle(tmp.string()));
  fs::remove_all(tmp);
}

TEST(ZoneBundleRouting, MissingManifestIsNotMultiZone) {
  auto tmp = fs::temp_directory_path() / "fwl_nomanifest_detect";
  fs::remove_all(tmp);
  EXPECT_FALSE(IsMultiZoneBundle(tmp.string()));
}

TEST(ReloadRunCompiler, MissingBinarySurfacesSpawnError) {
  auto res = RunCompiler(
      "/nonexistent/fwl_xxx", "/tmp/source.fw", "/tmp/out");
  EXPECT_FALSE(res);
  // posix_spawnp may return either kSpawnFailed or
  // kCompileFailed depending on where failure surfaces.
  EXPECT_TRUE(res.error().code == ReloadError::kSpawnFailed
              || res.error().code
                 == ReloadError::kCompileFailed);
}

// Newcomer pass 3, finding 6: a policy with a syntax error reloaded
// as `compile exit=1`, because only the compiler's stdout was read and
// it says what is wrong on stderr.
class CompilerOutputTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f_fake_fwl_" + std::to_string(::getpid()));
    fs::remove_all(dir_);
    fs::create_directories(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }

  // A stand-in compiler: prints `out` on stdout, `err` on stderr and
  // exits `code`.
  auto FakeFwl(std::string_view out, std::string_view err, int code)
      -> std::string {
    const auto path = dir_ / "fwl";
    WriteFile(path, std::format("#!/bin/sh\nprintf '{}'\n"
                                "printf '{}' >&2\nexit {}\n",
                                out, err, code));
    fs::permissions(path, fs::perms::owner_all);
    return path.string();
  }

  fs::path dir_;
};

TEST_F(CompilerOutputTest, StderrIsTheErrorMessage) {
  const auto fwl = FakeFwl(
      "", "error: 42:1: zone declarations must come before the first "
          "block\\n", 1);
  auto res = RunCompiler(fwl, "/etc/f/rules.fw", (dir_ / "out").string());
  ASSERT_FALSE(res);
  EXPECT_EQ(res.error().code, ReloadError::kCompileFailed);
  EXPECT_EQ(res.error().message,
            "error: 42:1: zone declarations must come before the first "
            "block");
}

TEST_F(CompilerOutputTest, BothStreamsAreKept) {
  const auto fwl = FakeFwl("wrote nothing\\n", "error: 1:1: bad\\n", 2);
  auto res = RunCompiler(fwl, "/etc/f/rules.fw", (dir_ / "out").string());
  ASSERT_FALSE(res);
  EXPECT_NE(res.error().message.find("wrote nothing"), std::string::npos);
  EXPECT_NE(res.error().message.find("error: 1:1: bad"),
            std::string::npos);
}

TEST_F(CompilerOutputTest, SilenceStillNamesTheExitCode) {
  auto res = RunCompiler(FakeFwl("", "", 3), "/etc/f/rules.fw",
                         (dir_ / "out").string());
  ASSERT_FALSE(res);
  EXPECT_EQ(res.error().message, "compile exit=3");
}

TEST_F(CompilerOutputTest, SuccessReturnsWhatItPrinted) {
  auto res = RunCompiler(FakeFwl("ok\\n", "warning: w\\n", 0),
                         "/etc/f/rules.fw", (dir_ / "out").string());
  ASSERT_TRUE(res);
  EXPECT_NE(res->find("warning: w"), std::string::npos);
}

TEST(CompilerWarnings, EachWarningLineWithoutItsPrefix) {
  EXPECT_TRUE(CompilerWarnings("").empty());
  EXPECT_TRUE(CompilerWarnings("ok\n").empty());
  const auto w = CompilerWarnings(
      "warning: 77:1: this `allow` stands above\r\n"
      "ok\n"
      "  warning: indented is not one\n"
      "warning: zones/lan.fw:2:1: another");
  ASSERT_EQ(w.size(), 2u);
  EXPECT_EQ(w[0], "77:1: this `allow` stands above");
  EXPECT_EQ(w[1], "zones/lan.fw:2:1: another");
}

TEST(CompileFailureMessage, TrimsAndBounds) {
  EXPECT_EQ(CompileFailureMessage("error: x\n\n", 1), "error: x");
  EXPECT_EQ(CompileFailureMessage("\n \n", 1), "compile exit=1");
  const auto cut = CompileFailureMessage(std::string(10000, 'a'), 1);
  EXPECT_LT(cut.size(), 4200u);
  EXPECT_NE(cut.find("cut at 4096 bytes"), std::string::npos);
}

TEST(ReloadErrorReply, ACompileFailureSaysSo) {
  const auto compile = json::parse(ReloadErrorReply(
      Error<ReloadError>{ReloadError::kCompileFailed, "error: 1:1: x"}));
  EXPECT_EQ(compile["error"], "error: 1:1: x");
  EXPECT_EQ(compile["stage"], "compile");
  const auto apply = json::parse(ReloadErrorReply(
      Error<ReloadError>{ReloadError::kApplyFailed, "attach failed"}));
  EXPECT_EQ(apply["error"], "attach failed");
  EXPECT_FALSE(apply.contains("stage"));
}

// finding/2026-08-17-reload-swallows-current-symlink-swap-failure.
// `current` was moved after the attach and a failure only logged, so
// the kernel could run a policy that nothing on disk named, and the
// confirm window recorded the OLD bundle as the one being confirmed.
class CurrentSymlinkTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("f_current_link_" + std::to_string(::getpid()) + "_" +
            ::testing::UnitTest::GetInstance()->current_test_info()
                ->name());
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_ / "v1");
    std::filesystem::create_directories(dir_ / "v2");
    std::filesystem::create_symlink("v1", dir_ / "current");
  }
  void TearDown() override {
    std::filesystem::permissions(dir_, std::filesystem::perms::owner_all,
                                 std::filesystem::perm_options::add);
    std::filesystem::remove_all(dir_);
  }
  std::filesystem::path dir_;
};

TEST_F(CurrentSymlinkTest, StageThenCommitMovesCurrent) {
  ASSERT_TRUE(StageCurrentSymlink(dir_, "v2").has_value());
  // Staging alone must not move what the next boot loads.
  EXPECT_EQ(std::filesystem::read_symlink(dir_ / "current"), "v1");
  ASSERT_TRUE(CommitCurrentSymlink(dir_).has_value());
  EXPECT_EQ(std::filesystem::read_symlink(dir_ / "current"), "v2");
  EXPECT_FALSE(std::filesystem::exists(dir_ / ".current.new"));
}

TEST_F(CurrentSymlinkTest, AnUnwritableDirectoryIsRefusedAtStage) {
  if (::geteuid() == 0) GTEST_SKIP() << "root ignores the mode";
  // Read-only: the reload must be refused here, before the kernel is
  // touched, not discovered after the new policy is already attached.
  std::filesystem::permissions(
      dir_, std::filesystem::perms::owner_read |
                std::filesystem::perms::owner_exec);
  auto st = StageCurrentSymlink(dir_, "v2");
  ASSERT_FALSE(st.has_value());
  EXPECT_NE(st.error().find(".current.new"), std::string::npos)
      << st.error();
  EXPECT_EQ(std::filesystem::read_symlink(dir_ / "current"), "v1");
}

TEST_F(CurrentSymlinkTest, CommitWithoutAStageIsAnErrorNotASilentNoop) {
  auto c = CommitCurrentSymlink(dir_);
  ASSERT_FALSE(c.has_value());
  EXPECT_NE(c.error().find("current"), std::string::npos) << c.error();
  EXPECT_EQ(std::filesystem::read_symlink(dir_ / "current"), "v1");
}

}  // namespace
}  // namespace f

