/// @file test_pid_lock.cc
/// @brief fd's single-instance lock.
///
/// From RELEASE_GAP_MAP.md I-A3. The old check read a pid from
/// /tmp/fd.pid and asked kill(pid, 0) whether it was alive. In a
/// container fd is pid 1, so after an unclean exit the stale file
/// names pid 1 — the new fd itself — and every restart refused to
/// start. The lock is now an flock(2), which the kernel drops when
/// the holder dies, whatever kills it.

#include <gtest/gtest.h>

#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

#include "f/engine.h"

namespace f {
namespace {

class PidLockTest : public ::testing::Test {
 protected:
  void SetUp() override {
    const char* tmp = std::getenv("TMPDIR");
    std::string tmpl =
        std::string(tmp ? tmp : "/tmp") + "/f-pidlock-XXXXXX";
    ASSERT_NE(mkdtemp(tmpl.data()), nullptr);
    dir_ = tmpl;
    // A subdirectory that does not exist yet: /run/f is absent in a
    // fresh container and the lock must create it.
    path_ = dir_ + "/run/f/fd.pid";
  }
  void TearDown() override { std::filesystem::remove_all(dir_); }

  std::string dir_;
  std::string path_;
};

TEST_F(PidLockTest, TakesTheLockAndRecordsItsPid) {
  int fd = AcquirePidLock(path_.c_str(), nullptr);
  ASSERT_GE(fd, 0);
  ASSERT_TRUE(StampPidLock(fd));
  EXPECT_EQ(ReadPidFile(path_.c_str()), getpid());
  ReleasePidLock(fd, path_.c_str());
  EXPECT_FALSE(std::filesystem::exists(path_));
}

TEST_F(PidLockTest, ASecondInstanceIsRefusedAndToldWhoHoldsIt) {
  int fd = AcquirePidLock(path_.c_str(), nullptr);
  ASSERT_GE(fd, 0);
  ASSERT_TRUE(StampPidLock(fd));
  // A child process, because flock locks belong to the open file
  // description: a second open() in this process would conflict too,
  // but a separate process is what fd actually faces.
  pid_t child = fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    int holder = 0;
    int got = AcquirePidLock(path_.c_str(), &holder);
    _exit(got < 0 && holder == getppid() ? 0 : 1);
  }
  int status = 0;
  waitpid(child, &status, 0);
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
  ReleasePidLock(fd, path_.c_str());
}

TEST_F(PidLockTest, AStaleFileFromAKilledHolderDoesNotBlock) {
  // Exactly the container case: the file survives and names pid 1,
  // which is alive (it is init, or the new fd), but nobody holds the
  // lock. The old kill(pid, 0) check refused here forever.
  std::filesystem::create_directories(
      std::filesystem::path(path_).parent_path());
  {
    std::ofstream(path_) << 1;
  }
  int fd = AcquirePidLock(path_.c_str(), nullptr);
  ASSERT_GE(fd, 0);
  ASSERT_TRUE(StampPidLock(fd));
  EXPECT_EQ(ReadPidFile(path_.c_str()), getpid());
  ReleasePidLock(fd, path_.c_str());
}

TEST_F(PidLockTest, TheLockDiesWithItsHolder) {
  pid_t child = fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    int fd = AcquirePidLock(path_.c_str(), nullptr);
    StampPidLock(fd);
    // Die holding it, without releasing — SIGKILL in miniature.
    _exit(fd >= 0 ? 0 : 1);
  }
  int status = 0;
  waitpid(child, &status, 0);
  ASSERT_EQ(WEXITSTATUS(status), 0);
  // The file is still there, naming a dead pid; the lock is gone.
  EXPECT_TRUE(std::filesystem::exists(path_));
  int fd = AcquirePidLock(path_.c_str(), nullptr);
  EXPECT_GE(fd, 0);
  ReleasePidLock(fd, path_.c_str());
}

TEST_F(PidLockTest, RefusesAPlantedSymlink) {
  std::filesystem::create_directories(
      std::filesystem::path(path_).parent_path());
  const std::string target = dir_ + "/victim";
  {
    std::ofstream(target) << "precious";
  }
  std::filesystem::create_symlink(target, path_);
  int holder = 0;
  EXPECT_LT(AcquirePidLock(path_.c_str(), &holder), 0);
  EXPECT_EQ(holder, -1);
  std::ifstream in(target);
  std::string body;
  in >> body;
  EXPECT_EQ(body, "precious");
}

}  // namespace
}  // namespace f
