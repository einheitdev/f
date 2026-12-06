/// @file test_control_socket.cc
/// @brief Who a control socket is granted to, and what a client that
/// was not let in is told.

#include <gtest/gtest.h>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>

#include "f/config.h"
#include "f/control_socket.h"

namespace f {
namespace {

/// A group database with one group in it, or none.
auto Groups(std::optional<std::string> name, gid_t gid = 4242)
    -> GroupLookup {
  return [name, gid](const std::string& asked) -> std::optional<gid_t> {
    if (name && asked == *name) return gid;
    return std::nullopt;
  };
}

class TempDir : public ::testing::Test {
 protected:
  void SetUp() override {
    // Short, because a unix socket path has 108 bytes to live in.
    char tmpl[] = "/tmp/f-sock-XXXXXX";
    ASSERT_NE(::mkdtemp(tmpl), nullptr);
    dir_ = tmpl;
  }
  void TearDown() override {
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
  }
  auto Path(const std::string& name) const -> std::string {
    return (dir_ / name).string();
  }
  auto Write(const std::string& name, const std::string& text) const
      -> std::string {
    std::ofstream(Path(name)) << text;
    return Path(name);
  }
  /// A bound unix socket at `name`; listening when asked. The caller
  /// closes the descriptor.
  auto Bind(const std::string& name, bool listening) const -> int {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const std::string path = Path(name);
    std::memcpy(addr.sun_path, path.data(), path.size());
    EXPECT_EQ(::bind(fd, reinterpret_cast<struct sockaddr*>(&addr),
                     sizeof(addr)),
              0)
        << std::strerror(errno);
    if (listening) EXPECT_EQ(::listen(fd, 1), 0);
    return fd;
  }
  std::filesystem::path dir_;
};

auto ModeOf(const std::string& path) -> mode_t {
  struct stat st{};
  EXPECT_EQ(::stat(path.c_str(), &st), 0);
  return st.st_mode & 07777;
}

// ---- The server's decision -------------------------------------------

// The upgrade path. A box that ran 0.15 has an fd.yaml with no
// control_group in it, and nothing rewrites an operator's file: the
// absent key has to mean "the packaged group" or the packaged
// dashboard never reaches fd.
TEST(ResolveSocketAccess, AnAbsentKeyGrantsThePackagedGroupWhereItExists) {
  auto access = ResolveSocketAccess(std::nullopt, Groups("f-control"));
  ASSERT_TRUE(access);
  EXPECT_EQ(access->mode, 0660);
  EXPECT_EQ(access->gid, 4242u);
  EXPECT_EQ(access->group, "f-control");
  EXPECT_FALSE(access->required);
}

// A build tree, the container image, a Kubernetes node: no package
// ran, there is no such group, and the socket is what it always was.
TEST(ResolveSocketAccess, AnAbsentKeyIsOwnerOnlyWhereTheGroupIsNot) {
  auto access = ResolveSocketAccess(std::nullopt, Groups(std::nullopt));
  ASSERT_TRUE(access);
  EXPECT_EQ(access->mode, 0600);
  EXPECT_FALSE(access->gid);
  EXPECT_TRUE(access->group.empty());
  EXPECT_NE(access->note.find("f-control"), std::string::npos);
}

// The way to say no. The group exists and is not used.
TEST(ResolveSocketAccess, AnEmptyNameIsOwnerOnlyEvenWithTheGroupThere) {
  auto access =
      ResolveSocketAccess(std::string(), Groups("f-control"));
  ASSERT_TRUE(access);
  EXPECT_EQ(access->mode, 0600);
  EXPECT_FALSE(access->gid);
}

TEST(ResolveSocketAccess, ANamedGroupIsUsedAndRequired) {
  auto access =
      ResolveSocketAccess(std::string("f-admin"), Groups("f-admin", 7));
  ASSERT_TRUE(access);
  EXPECT_EQ(access->mode, 0660);
  EXPECT_EQ(access->gid, 7u);
  EXPECT_TRUE(access->required);
}

// Never a fallback from what was written down, in either direction:
// not to owner-only, and above all not to the default group.
TEST(ResolveSocketAccess, ANamedGroupThatDoesNotExistRefuses) {
  auto access =
      ResolveSocketAccess(std::string("f-admin"), Groups("f-control"));
  ASSERT_FALSE(access);
  EXPECT_NE(access.error().find("f-admin"), std::string::npos);
  EXPECT_NE(access.error().find("does not exist"), std::string::npos);
}

TEST(SystemGroupLookup, FindsRootAndNotAGroupNobodyHas) {
  const auto lookup = SystemGroupLookup();
  EXPECT_EQ(lookup("root"), 0u);
  EXPECT_FALSE(lookup("f-no-such-group-anywhere"));
}

// ---- Applying it -----------------------------------------------------

struct Calls {
  std::optional<gid_t> gid;
  std::optional<mode_t> mode;
};

auto Ops(Calls* calls, int chgrp_errno, int chmod_errno)
    -> SocketFileOps {
  SocketFileOps ops;
  ops.chgrp = [=](const std::string&, gid_t gid) {
    calls->gid = gid;
    return chgrp_errno;
  };
  ops.chmod = [=](const std::string&, mode_t mode) {
    calls->mode = mode;
    return chmod_errno;
  };
  return ops;
}

TEST(ApplySocketAccess, GivesTheGroupAndSetsGroupMode) {
  auto access = *ResolveSocketAccess(std::nullopt, Groups("f-control"));
  Calls calls;
  ASSERT_TRUE(ApplySocketAccess("/x", &access, Ops(&calls, 0, 0)));
  EXPECT_EQ(calls.gid, 4242u);
  EXPECT_EQ(calls.mode, 0660);
}

TEST(ApplySocketAccess, OwnerOnlyTouchesNoGroup) {
  auto access = *ResolveSocketAccess(std::string(), Groups("f-control"));
  Calls calls;
  ASSERT_TRUE(ApplySocketAccess("/x", &access, Ops(&calls, 0, 0)));
  EXPECT_FALSE(calls.gid);
  EXPECT_EQ(calls.mode, 0600);
}

// fd.service has no CAP_CHOWN unless the unit grants it, and a root
// without it may not hand a file to a group it is not in. For the
// default group that must narrow, never fail and never stay 0660 with
// the wrong group on it.
TEST(ApplySocketAccess, ADefaultGroupThatCannotBeGivenNarrowsToOwner) {
  auto access = *ResolveSocketAccess(std::nullopt, Groups("f-control"));
  Calls calls;
  ASSERT_TRUE(ApplySocketAccess("/x", &access, Ops(&calls, EPERM, 0)));
  EXPECT_EQ(calls.mode, 0600);
  EXPECT_EQ(access.mode, 0600);
  EXPECT_FALSE(access.gid);
  EXPECT_NE(access.note.find("owner only"), std::string::npos);
  EXPECT_NE(access.note.find("f-control"), std::string::npos);
}

TEST(ApplySocketAccess, ANamedGroupThatCannotBeGivenIsAnError) {
  auto access =
      *ResolveSocketAccess(std::string("f-admin"), Groups("f-admin"));
  Calls calls;
  auto r = ApplySocketAccess("/x", &access, Ops(&calls, EPERM, 0));
  ASSERT_FALSE(r);
  EXPECT_NE(r.error().find("f-admin"), std::string::npos);
  // And the mode is not touched: the caller unlinks.
  EXPECT_FALSE(calls.mode);
}

TEST(ApplySocketAccess, AModeThatCannotBeSetIsAnError) {
  auto access = *ResolveSocketAccess(std::string(), Groups("f-control"));
  Calls calls;
  auto r = ApplySocketAccess("/x", &access, Ops(&calls, 0, EROFS));
  ASSERT_FALSE(r);
  EXPECT_NE(r.error().find("cannot set mode"), std::string::npos);
}

TEST_F(TempDir, ApplySetsTheModeOnARealFile) {
  const auto path = Write("sock", "");
  ::chmod(path.c_str(), 0666);
  auto access = *ResolveSocketAccess(std::string(), Groups("f-control"));
  ASSERT_TRUE(ApplySocketAccess(path, &access));
  EXPECT_EQ(ModeOf(path), 0600);
}

TEST_F(TempDir, AFileMadeUnderBindUmaskIsBornOwnerOnly) {
  const mode_t before = ::umask(0);
  ::umask(before);
  {
    const BindUmask narrow;
    const int fd = Bind("born", false);
    ::close(fd);
  }
  EXPECT_EQ(ModeOf(Path("born")) & 0177, 0);
  // And the process's own umask is back.
  const mode_t after = ::umask(before);
  EXPECT_EQ(after, before);
}

// ---- fd.yaml ---------------------------------------------------------

TEST(ControlGroupKey, AbsentEmptyNullAndNamedAreFourDifferentAnswers) {
  auto absent = ParseConfigString("log_level: info\n");
  ASSERT_TRUE(absent);
  EXPECT_FALSE(absent->control_group);

  auto empty = ParseConfigString("control_group: \"\"\n");
  ASSERT_TRUE(empty);
  ASSERT_TRUE(empty->control_group);
  EXPECT_EQ(*empty->control_group, "");

  // A key with nothing after it. yaml-cpp reads that as the string
  // "null" if asked for a string, which would have been a group name.
  auto null = ParseConfigString("control_group:\n");
  ASSERT_TRUE(null);
  ASSERT_TRUE(null->control_group);
  EXPECT_EQ(*null->control_group, "");

  auto named = ParseConfigString("control_group: f-admin\n");
  ASSERT_TRUE(named);
  ASSERT_TRUE(named->control_group);
  EXPECT_EQ(*named->control_group, "f-admin");
}

// The file the package ships must leave the key out, or the default
// group would be decided twice.
TEST(ControlGroupKey, TheShippedFdYamlLeavesItToTheDefault) {
  const std::string path = std::string(F_SOURCE_DIR) + "/deploy/fd.yaml";
  auto cfg = ParseConfigFile(path);
  ASSERT_TRUE(cfg) << cfg.error().message;
  EXPECT_FALSE(cfg->control_group);
  EXPECT_FALSE(ReadControlGroupKey(path));
}

TEST_F(TempDir, FConfdReadsTheSameKeyFdDoes) {
  EXPECT_FALSE(ReadControlGroupKey(Path("missing.yaml")));
  EXPECT_FALSE(ReadControlGroupKey(Write("a.yaml", "socket: x\n")));
  EXPECT_EQ(ReadControlGroupKey(Write("b.yaml", "control_group: ''\n")),
            "");
  EXPECT_EQ(ReadControlGroupKey(Write("c.yaml", "control_group:\n")),
            "");
  EXPECT_EQ(
      ReadControlGroupKey(Write("d.yaml", "control_group: f-admin\n")),
      "f-admin");
  EXPECT_FALSE(ReadControlGroupKey(Write("e.yaml", "{ not yaml")));
  EXPECT_FALSE(ReadControlGroupKey(Write("f.yaml", "- a\n- list\n")));
}

// ---- The client's why ------------------------------------------------

TEST(IpcPath, OnlyAFileBackedIpcEndpointHasOne) {
  EXPECT_EQ(IpcPath("ipc:///run/f/control.sock"), "/run/f/control.sock");
  EXPECT_FALSE(IpcPath("tcp://127.0.0.1:5555"));
  EXPECT_FALSE(IpcPath("ipc://@abstract"));
  EXPECT_FALSE(IpcPath("ipc://"));
}

TEST(ReachName, AreTheNamesTheDashboardIsTold) {
  EXPECT_EQ(ReachName(Reach::kReachable), "");
  EXPECT_EQ(ReachName(Reach::kSocketMissing), "socket_missing");
  EXPECT_EQ(ReachName(Reach::kPermissionDenied), "permission_denied");
  EXPECT_EQ(ReachName(Reach::kNotListening), "not_listening");
  EXPECT_EQ(ReachName(Reach::kNoAnswer), "no_answer");
}

TEST_F(TempDir, NoFileIsSocketMissing) {
  const std::string ep = "ipc://" + Path("control.sock");
  EXPECT_EQ(CheckSocketFile(ep), Reach::kSocketMissing);
  EXPECT_EQ(DiagnoseSilence(ep), Reach::kSocketMissing);
  const auto text = ReachText(Reach::kSocketMissing, ep);
  EXPECT_NE(text.find("fd is not running"), std::string::npos);
  EXPECT_NE(text.find(Path("control.sock")), std::string::npos);
}

TEST(CheckSocketFile, ATransportWithNoFileIsNotJudged) {
  EXPECT_EQ(CheckSocketFile("tcp://127.0.0.1:5555"), Reach::kReachable);
}

// The packaged dashboard's case: the socket is there, fd is serving
// it, and this process is not let in.
TEST_F(TempDir, ASocketThisProcessMayNotOpenIsPermissionDenied) {
  if (::geteuid() == 0) {
    GTEST_SKIP() << "root is let in everywhere; nothing to refuse";
  }
  const int fd = Bind("control.sock", true);
  ::chmod(Path("control.sock").c_str(), 0000);
  const std::string ep = "ipc://" + Path("control.sock");
  EXPECT_EQ(CheckSocketFile(ep), Reach::kPermissionDenied);
  EXPECT_EQ(DiagnoseSilence(ep), Reach::kPermissionDenied);
  const auto text = ReachText(Reach::kPermissionDenied, ep);
  EXPECT_NE(text.find("permission denied"), std::string::npos) << text;
  EXPECT_NE(text.find("mode 0000"), std::string::npos) << text;
  EXPECT_NE(text.find("f-control"), std::string::npos) << text;
  ::close(fd);
}

TEST_F(TempDir, ADirectoryThatCannotBeSearchedIsPermissionDenied) {
  if (::geteuid() == 0) {
    GTEST_SKIP() << "root is let in everywhere; nothing to refuse";
  }
  std::filesystem::create_directory(Path("run"));
  const int fd = Bind("run/c.sock", true);
  ::chmod(Path("run").c_str(), 0000);
  const std::string ep = "ipc://" + Path("run/c.sock");
  EXPECT_EQ(CheckSocketFile(ep), Reach::kPermissionDenied);
  const auto text = ReachText(Reach::kPermissionDenied, ep);
  EXPECT_NE(text.find("cannot be searched"), std::string::npos) << text;
  ::chmod(Path("run").c_str(), 0700);
  ::close(fd);
}

// fd killed: the file outlives it. The file check passes, the request
// times out, and one connect says nobody is there.
TEST_F(TempDir, ASocketNobodyIsBoundToIsNotListening) {
  const int fd = Bind("control.sock", true);
  ::close(fd);
  const std::string ep = "ipc://" + Path("control.sock");
  EXPECT_EQ(CheckSocketFile(ep), Reach::kReachable);
  EXPECT_EQ(DiagnoseSilence(ep), Reach::kNotListening);
  const auto text = ReachText(Reach::kNotListening, ep);
  EXPECT_NE(text.find("not running"), std::string::npos);
  EXPECT_NE(text.find("nothing is listening"), std::string::npos);
}

TEST_F(TempDir, ASocketThatAcceptsAndSaysNothingIsNoAnswer) {
  const int fd = Bind("control.sock", true);
  const std::string ep = "ipc://" + Path("control.sock");
  EXPECT_EQ(CheckSocketFile(ep), Reach::kReachable);
  EXPECT_EQ(DiagnoseSilence(ep), Reach::kNoAnswer);
  const auto text = ReachText(Reach::kNoAnswer, ep);
  EXPECT_NE(text.find("not answering"), std::string::npos);
  ::close(fd);
}

TEST(ReachText, NamesTheDaemonWhoseSocketItIs) {
  const auto text = ReachText(Reach::kSocketMissing,
                              "ipc:///run/f/confd.sock", "f-confd");
  EXPECT_NE(text.find("f-confd is not running"), std::string::npos);
  EXPECT_EQ(ReachText(Reach::kReachable, "ipc:///x"), "");
}

// One line per change, none for a steady state, and none for a
// dashboard that starts against a healthy fd.
TEST(ReachChange, IsTrueOnceForEachChange) {
  ReachChange change;
  EXPECT_FALSE(change.Note(Reach::kReachable));
  EXPECT_TRUE(change.Note(Reach::kPermissionDenied));
  EXPECT_FALSE(change.Note(Reach::kPermissionDenied));
  EXPECT_TRUE(change.Note(Reach::kSocketMissing));
  EXPECT_TRUE(change.Note(Reach::kReachable));
  EXPECT_FALSE(change.Note(Reach::kReachable));
}

}  // namespace
}  // namespace f
