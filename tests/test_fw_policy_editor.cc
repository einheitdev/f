/// @file test_fw_policy_editor.cc
/// @brief How `edit` starts the editor, the sandbox unit it runs in
/// from the console's terminal, and the sudoedit-style read back.
///
/// The unit itself, and the escapes from inside each editor, are the
/// PTY suite's (tests/pty/suite_editor_sandbox.py): they need systemd
/// and root. What is here is everything decided before and after it.

#include <gtest/gtest.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "adapters/fw/policy_editor.h"

namespace einheit::adapters::fw {
namespace {

namespace fs = std::filesystem;

auto Has(const std::vector<std::string>& v, const std::string& s) -> bool {
  return std::find(v.begin(), v.end(), s) != v.end();
}

auto Slurp(const fs::path& p) -> std::string {
  std::ifstream f(p);
  return std::string(std::istreambuf_iterator<char>(f),
                     std::istreambuf_iterator<char>());
}

TEST(PolicyEditor, KindIsReadFromTheProgramTheLinkNames) {
  EXPECT_EQ(KindOf("vim", "/usr/bin/vim.basic"), EditorKind::kVim);
  EXPECT_EQ(KindOf("vi", "/usr/bin/vim.tiny"), EditorKind::kVim);
  EXPECT_EQ(KindOf("vi", "/usr/bin/nvim"), EditorKind::kNvim);
  EXPECT_EQ(KindOf("vim", "/usr/bin/nvim"), EditorKind::kNvim);
  EXPECT_EQ(KindOf("vi", "/usr/bin/nvi"), EditorKind::kOther);
  EXPECT_EQ(KindOf("vi", "/bin/busybox"), EditorKind::kOther);
  EXPECT_EQ(KindOf("nvim", "/usr/bin/nvim"), EditorKind::kNvim);
  EXPECT_EQ(KindOf("nano", "/usr/bin/nano"), EditorKind::kNano);
  EXPECT_EQ(KindOf("emacs", "/usr/bin/emacs-nox"), EditorKind::kEmacs);
  EXPECT_EQ(KindOf("mg", "/usr/bin/mg"), EditorKind::kMg);
  EXPECT_EQ(KindOf("zile", "/usr/bin/zile"), EditorKind::kZile);
}

TEST(PolicyEditor, OverSshTheEditorIsJustTheProgramAndTheFile) {
  EXPECT_EQ(PlainEditorArgv("/usr/bin/vim", "/x/rules.fw"),
            (std::vector<std::string>{"/usr/bin/vim", "/x/rules.fw"}));
}

TEST(PolicyEditor, LockedStartsEachEditorRestricted) {
  const std::string f = "/run/f-edit/1/rules.fw";
  const auto vim = LockedEditorArgv(EditorKind::kVim, "/usr/bin/vim", f);
  for (const char* want : {"-Z", "-u", "NONE", "-i", "--noplugin", "-n"}) {
    EXPECT_TRUE(Has(vim, want)) << want;
  }
  const auto nano = LockedEditorArgv(EditorKind::kNano, "/usr/bin/nano", f);
  EXPECT_TRUE(Has(nano, "-R"));
  EXPECT_TRUE(Has(nano, "-I"));
  // Neovim 0.10 has no -Z: passing it is an error, not a mode.
  const auto nvim = LockedEditorArgv(EditorKind::kNvim, "/usr/bin/nvim", f);
  EXPECT_FALSE(Has(nvim, "-Z"));
  EXPECT_TRUE(Has(nvim, "--noplugin"));
  EXPECT_TRUE(Has(nvim, "set shell=/usr/sbin/nologin"));
  const auto emacs =
      LockedEditorArgv(EditorKind::kEmacs, "/usr/bin/emacs", f);
  EXPECT_TRUE(Has(emacs, "-nw"));
  EXPECT_TRUE(Has(emacs, "-Q"));
  EXPECT_TRUE(Has(emacs, EmacsLayer()));
  EXPECT_TRUE(Has(LockedEditorArgv(EditorKind::kZile, "/z", f),
                  "--no-init-file"));
  // Always the program first and the file last.
  for (auto k : {EditorKind::kVim, EditorKind::kNvim, EditorKind::kNano,
                 EditorKind::kEmacs, EditorKind::kMg, EditorKind::kZile,
                 EditorKind::kOther}) {
    const auto a = LockedEditorArgv(k, "/p", f);
    EXPECT_EQ(a.front(), "/p");
    EXPECT_EQ(a.back(), f);
  }
}

TEST(PolicyEditor, TheEmacsLayerDisablesTheShellEvalAndPackages) {
  const auto layer = EmacsLayer();
  for (const char* want :
       {"shell", "eshell", "term", "shell-command", "eval-expression",
        "package-install", "dired", "native-comp-jit-compilation nil",
        "/usr/sbin/nologin"}) {
    EXPECT_NE(layer.find(want), std::string::npos) << want;
  }
}

TEST(PolicyEditor, OnlyAPlainTermIsHandedOn) {
  EXPECT_EQ(SafeTerm("xterm-256color"), "xterm-256color");
  EXPECT_EQ(SafeTerm("screen.xterm-256color"), "screen.xterm-256color");
  EXPECT_EQ(SafeTerm(""), "xterm-256color");
  EXPECT_EQ(SafeTerm("x\nLD_PRELOAD=/tmp/x"), "xterm-256color");
  EXPECT_EQ(SafeTerm("../../tmp/evil"), "xterm-256color");
  EXPECT_EQ(SafeTerm(std::string(100, 'a')), "xterm-256color");
}

TEST(PolicyEditor, TheUnitIsHardenedAndGetsNoInheritedEnvironment) {
  SandboxRun run;
  run.unit = "f-edit-abc";
  run.runtime_name = "f-edit/abc";
  run.dir = "/run/f-edit/abc";
  run.bind_to = "f-terminal@3.service";
  const auto argv = SandboxArgv(run, {"/usr/bin/nano", "-R", "x.fw"});
  EXPECT_EQ(argv.front(), "/usr/bin/systemd-run");
  for (const char* want :
       {"--pty", "--wait", "--collect", "--no-ask-password",
        "--unit=f-edit-abc"}) {
    EXPECT_TRUE(Has(argv, want)) << want;
  }
  const auto props = SandboxProperties(run);
  for (const char* want :
       {"DynamicUser=yes", "RuntimeDirectory=f-edit/abc",
        "RuntimeDirectoryPreserve=yes", "ProtectSystem=strict",
        "ProtectHome=yes", "PrivateTmp=yes", "PrivateNetwork=yes",
        "PrivateDevices=yes", "NoNewPrivileges=yes",
        "CapabilityBoundingSet=", "RestrictAddressFamilies=AF_UNIX",
        "SystemCallFilter=@system-service", "InaccessiblePaths=-/etc/f",
        "InaccessiblePaths=-/var/lib/f", "BindsTo=f-terminal@3.service",
        "WorkingDirectory=/run/f-edit/abc"}) {
    EXPECT_TRUE(Has(props, want)) << want;
  }
  // Exactly the environment written here.
  std::vector<std::string> env;
  for (std::size_t i = 0; i + 1 < argv.size(); ++i) {
    if (argv[i] == "-E") env.push_back(argv[i + 1]);
  }
  EXPECT_EQ(env, (std::vector<std::string>{
                     "HOME=/run/f-edit/abc/home", "TERM=xterm-256color",
                     "LANG=C.UTF-8", "PATH=/usr/bin:/bin",
                     "SHELL=/usr/sbin/nologin"}));
  // And the editor after `--`, as given.
  const auto dash = std::find(argv.begin(), argv.end(), "--");
  ASSERT_NE(dash, argv.end());
  EXPECT_EQ(std::vector<std::string>(dash + 1, argv.end()),
            (std::vector<std::string>{"/usr/bin/nano", "-R", "x.fw"}));
  run.bind_to.clear();
  for (const auto& p : SandboxProperties(run)) {
    EXPECT_FALSE(p.starts_with("BindsTo=")) << p;
  }
}

TEST(PolicyEditor, TheSessionsUnitIsReadFromItsCgroup) {
  EXPECT_EQ(UnitFromCgroup("0::/system.slice/system-f\\x2dterminal.slice/"
                           "f-terminal@3-1234-0.service\n"),
            "f-terminal@3-1234-0.service");
  EXPECT_EQ(UnitFromCgroup("0::/user.slice/user-0.slice/session-4.scope\n"),
            "session-4.scope");
  EXPECT_EQ(UnitFromCgroup("0::/\n"), "");
  EXPECT_EQ(UnitFromCgroup(""), "");
}

TEST(PolicyEditor, EditIdsAreFreshHex) {
  const auto a = NewEditId();
  EXPECT_EQ(a.size(), 16u);
  EXPECT_TRUE(std::all_of(a.begin(), a.end(), [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
  }));
  EXPECT_NE(a, NewEditId());
}

class EditDir : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = fs::temp_directory_path() /
            ("f-edit-dir-" + std::to_string(::getpid()) + "-" +
             ::testing::UnitTest::GetInstance()->current_test_info()->name());
    fs::remove_all(root_);
    fs::create_directories(root_);
    parent_ = (root_ / "f-edit").string();
  }
  void TearDown() override { fs::remove_all(root_); }
  fs::path root_;
  std::string parent_;
};

TEST_F(EditDir, TheCopyGoesInAFreshPrivateDirectory) {
  auto dir = PrepareEditDir(parent_, "abc", "rules.fw", "default drop\n");
  ASSERT_TRUE(dir) << dir.error();
  EXPECT_EQ(*dir, parent_ + "/abc");
  struct stat st {};
  ASSERT_EQ(::stat(dir->c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0700u);
  ASSERT_EQ(::stat((*dir + "/rules.fw").c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);
  EXPECT_TRUE(fs::is_directory(*dir + "/home"));
  EXPECT_EQ(Slurp(*dir + "/rules.fw"), "default drop\n");
  // Never a directory that is already there.
  EXPECT_FALSE(PrepareEditDir(parent_, "abc", "rules.fw", "x"));
}

TEST_F(EditDir, AParentAnybodyMayWriteOrALinkIsRefused) {
  fs::create_directories(parent_);
  ::chmod(parent_.c_str(), 0777);
  EXPECT_FALSE(PrepareEditDir(parent_, "a", "rules.fw", "x"));
  fs::remove(parent_);
  fs::create_directories(root_ / "elsewhere");
  fs::create_directory_symlink(root_ / "elsewhere", parent_);
  EXPECT_FALSE(PrepareEditDir(parent_, "a", "rules.fw", "x"));
  EXPECT_TRUE(fs::is_empty(root_ / "elsewhere"));
}

TEST_F(EditDir, AnEditedFileIsReadBack) {
  auto dir = PrepareEditDir(parent_, "a", "rules.fw", "default drop\n");
  ASSERT_TRUE(dir);
  // An editor that saves by renaming a new file over the old one, as
  // vim does.
  std::ofstream(*dir + "/new") << "default allow\n";
  fs::rename(*dir + "/new", *dir + "/rules.fw");
  auto text = ReadBackEdit(*dir, "rules.fw");
  ASSERT_TRUE(text) << text.error();
  EXPECT_EQ(*text, "default allow\n");
}

TEST_F(EditDir, ALinkIsNeverFollowed) {
  auto dir = PrepareEditDir(parent_, "a", "rules.fw", "x");
  ASSERT_TRUE(dir);
  std::ofstream(root_ / "secret") << "SECRET\n";
  fs::remove(*dir + "/rules.fw");
  fs::create_symlink(root_ / "secret", *dir + "/rules.fw");
  auto text = ReadBackEdit(*dir, "rules.fw");
  ASSERT_FALSE(text);
  EXPECT_NE(text.error().find("symbolic link"), std::string::npos);
}

TEST_F(EditDir, AHardLinkIsRefused) {
  auto dir = PrepareEditDir(parent_, "a", "rules.fw", "x");
  ASSERT_TRUE(dir);
  fs::create_hard_link(*dir + "/rules.fw", root_ / "other-name");
  auto text = ReadBackEdit(*dir, "rules.fw");
  ASSERT_FALSE(text);
  EXPECT_NE(text.error().find("hard link"), std::string::npos);
}

TEST_F(EditDir, AFifoIsRefusedWithoutHanging) {
  auto dir = PrepareEditDir(parent_, "a", "rules.fw", "x");
  ASSERT_TRUE(dir);
  fs::remove(*dir + "/rules.fw");
  ASSERT_EQ(::mkfifo((*dir + "/rules.fw").c_str(), 0600), 0);
  auto text = ReadBackEdit(*dir, "rules.fw");
  ASSERT_FALSE(text);
  EXPECT_NE(text.error().find("not a regular file"), std::string::npos);
}

TEST_F(EditDir, ADirectoryOrAMissingCopyIsRefused) {
  auto dir = PrepareEditDir(parent_, "a", "rules.fw", "x");
  ASSERT_TRUE(dir);
  fs::remove(*dir + "/rules.fw");
  EXPECT_FALSE(ReadBackEdit(*dir, "rules.fw"));
  fs::create_directory(*dir + "/rules.fw");
  EXPECT_FALSE(ReadBackEdit(*dir, "rules.fw"));
}

TEST_F(EditDir, AnOversizedCopyIsRefused) {
  auto dir = PrepareEditDir(parent_, "a", "rules.fw", std::string(100, 'x'));
  ASSERT_TRUE(dir);
  EXPECT_TRUE(ReadBackEdit(*dir, "rules.fw", 100));
  auto text = ReadBackEdit(*dir, "rules.fw", 99);
  ASSERT_FALSE(text);
  EXPECT_NE(text.error().find("more than"), std::string::npos);
}

TEST_F(EditDir, ACopyOwnedBySomebodyElseIsRefused) {
  if (::geteuid() != 0) GTEST_SKIP() << "needs root to give a file away";
  auto dir = PrepareEditDir(parent_, "a", "rules.fw", "x");
  ASSERT_TRUE(dir);
  // The directory is the editor's user's (systemd chowns it); the file
  // is not.
  ASSERT_EQ(::chown(dir->c_str(), 65534, 65534), 0);
  auto text = ReadBackEdit(*dir, "rules.fw");
  ASSERT_FALSE(text);
  EXPECT_NE(text.error().find("belongs to uid"), std::string::npos);
}

TEST_F(EditDir, RemovingFollowsOnlySystemdsOwnLink) {
  auto dir = PrepareEditDir(parent_, "a", "rules.fw", "x");
  ASSERT_TRUE(dir);
  RemoveEditDir(*dir);
  EXPECT_FALSE(fs::exists(*dir));
  // A link to somewhere other than /run/private is removed, and what
  // it names is left alone.
  fs::create_directories(root_ / "keep");
  std::ofstream(root_ / "keep" / "file") << "x";
  fs::create_directory_symlink(root_ / "keep", parent_ + "/b");
  RemoveEditDir(parent_ + "/b");
  EXPECT_FALSE(fs::exists(fs::symlink_status(parent_ + "/b")));
  EXPECT_TRUE(fs::exists(root_ / "keep" / "file"));
}

TEST_F(EditDir, ASweepTakesOnlyOldDirectoriesWhoseUnitHasEnded) {
  for (const char* id : {"ended", "running", "young"}) {
    ASSERT_TRUE(PrepareEditDir(parent_, id, "rules.fw", "x"));
  }
  const auto old = fs::file_time_type::clock::now() - std::chrono::hours(1);
  fs::last_write_time(parent_ + "/ended", old);
  fs::last_write_time(parent_ + "/running", old);
  SweepEditDirs(parent_,
                [](const std::string& id) { return id == "running"; });
  EXPECT_FALSE(fs::exists(parent_ + "/ended"));
  EXPECT_TRUE(fs::exists(parent_ + "/running"));
  EXPECT_TRUE(fs::exists(parent_ + "/young"));
  // A parent that is not there is nothing to sweep.
  SweepEditDirs((root_ / "none").string(),
                [](const std::string&) { return false; });
}

}  // namespace
}  // namespace einheit::adapters::fw
