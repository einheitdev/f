/// @file test_l7_seccomp.cc
/// @brief f-l7's seccomp filter (f/l7/seccomp.h), installed for real in
/// a forked child: what it lets through, what answers EPERM, and what
/// kills. Needs no privilege: no_new_privs is all a filter asks.

#include "f/l7/seccomp.h"

#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <functional>
#include <thread>

#include <gtest/gtest.h>

namespace f::l7 {
namespace {

// How a child ended: its exit code, or the signal that killed it.
struct Ended {
  bool exited = false;
  int code = -1;
  int signal = 0;
};

// Runs `body` in a child under the filter; the child exits with what
// `body` returns (0 for a pass), or dies of what the filter does.
auto UnderFilter(SeccompMode mode, const std::function<int()>& body)
    -> Ended {
  pid_t pid = ::fork();
  if (pid == 0) {
    if (!InstallSeccomp(mode)) {
      ::_exit(100);
    }
    ::_exit(body());
  }
  int status = 0;
  ::waitpid(pid, &status, 0);
  Ended out;
  if (WIFEXITED(status)) {
    out.exited = true;
    out.code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    out.signal = WTERMSIG(status);
  }
  return out;
}

// bpf(2) with an attribute of zeros but for the command's map fd.
auto Bpf(int cmd, int map_fd = -1) -> int {
  bpf_attr attr{};
  attr.map_fd = static_cast<uint32_t>(map_fd);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
  return static_cast<int>(::syscall(__NR_bpf, cmd, &attr, sizeof(attr)));
}

TEST(L7Seccomp, FilterIsBuiltForThisArchitecture) {
  auto filter = BuildSeccompFilter(SeccompMode::kEnforce);
  ASSERT_TRUE(filter.has_value()) << filter.error();
  // A classic BPF program has at most 4,096 instructions.
  EXPECT_LT(filter->size(), 4096U);
  EXPECT_GT(filter->size(), SeccompAllowed().size() * 2);
  // The last instruction is the refusal.
  EXPECT_EQ(filter->back().k, SECCOMP_RET_KILL_PROCESS);
  auto log = BuildSeccompFilter(SeccompMode::kLog);
  ASSERT_TRUE(log.has_value());
  EXPECT_EQ(log->back().k, SECCOMP_RET_LOG);
}

TEST(L7Seccomp, NoSystemCallIsListedTwiceOrDangerous) {
  auto allowed = SeccompAllowed();
  auto sorted = allowed;
  std::ranges::sort(sorted);
  EXPECT_EQ(std::ranges::adjacent_find(sorted), sorted.end());
  for (long nr : {__NR_execve, __NR_execveat, __NR_ptrace, __NR_bpf,
                  __NR_socket, __NR_clone, __NR_clone3, __NR_mount,
                  __NR_setns, __NR_unshare, __NR_init_module,
                  __NR_process_vm_writev, __NR_kill}) {
    EXPECT_EQ(std::ranges::count(allowed, static_cast<uint32_t>(nr)), 0)
        << "system call " << nr << " is allowed outright";
  }
  auto cmds = SeccompBpfCommands();
  EXPECT_EQ(std::ranges::count(cmds, uint32_t{BPF_PROG_LOAD}), 0);
  EXPECT_EQ(std::ranges::count(cmds, uint32_t{BPF_MAP_CREATE}), 0);
}

TEST(L7Seccomp, ModeWords) {
  EXPECT_EQ(SeccompModeOf("enforce"), SeccompMode::kEnforce);
  EXPECT_EQ(SeccompModeOf("log"), SeccompMode::kLog);
  EXPECT_FALSE(SeccompModeOf("off").has_value());
}

TEST(L7Seccomp, ForbiddenBpfCommandsAnswerEperm) {
  auto end = UnderFilter(SeccompMode::kEnforce, [] {
    int i = 1;
    for (int cmd : {BPF_PROG_LOAD, BPF_MAP_CREATE, BPF_PROG_ATTACH,
                    BPF_PROG_GET_FD_BY_ID, BPF_MAP_GET_FD_BY_ID,
                    BPF_OBJ_GET, BPF_LINK_CREATE, BPF_BTF_LOAD,
                    BPF_MAP_DELETE_ELEM}) {
      if (Bpf(cmd) != -1 || errno != EPERM) {
        return i;
      }
      ++i;
    }
    return 0;
  });
  EXPECT_TRUE(end.exited) << "killed by signal " << end.signal;
  EXPECT_EQ(end.code, 0) << "command number " << end.code
                         << " of the list was not refused with EPERM";
}

TEST(L7Seccomp, MapCommandsReachTheKernel) {
  // On a descriptor that is no map the kernel answers EBADF: the call
  // got past the filter.
  // A container's own seccomp profile (Docker's default, as in the
  // Debian core build) may answer bpf(2) with EPERM before ours is
  // installed; then there is nothing of ours to see.
  if (Bpf(BPF_MAP_LOOKUP_ELEM) == -1 && errno == EPERM) {
    GTEST_SKIP() << "bpf(2) is refused here without our filter";
  }
  auto end = UnderFilter(SeccompMode::kEnforce, [] {
    int i = 1;
    // GET_NEXT_KEY: the walk of conntrack after a handoff
    // (f/l7/decided.h), which reads keys of a map f-l7 holds.
    // LOOKUP_AND_DELETE: a TCP flow's verdict write (`WriteVerdict`).
    // PROG_TEST_RUN: the walk's relabel program, on a handed
    // descriptor (`FdCtMap::Relabel`).
    for (int cmd : {BPF_MAP_LOOKUP_ELEM, BPF_MAP_UPDATE_ELEM,
                    BPF_MAP_LOOKUP_AND_DELETE_ELEM, BPF_MAP_GET_NEXT_KEY,
                    BPF_PROG_TEST_RUN}) {
      if (Bpf(cmd, -1) != -1 || errno == EPERM) {
        return i;
      }
      ++i;
    }
    return 0;
  });
  EXPECT_TRUE(end.exited) << "killed by signal " << end.signal;
  EXPECT_EQ(end.code, 0);
}

TEST(L7Seccomp, ThreadsUnixSocketsAndFilesWork) {
  auto end = UnderFilter(SeccompMode::kEnforce, [] {
    int seen = 0;
    std::thread t([&seen] { seen = 1; });
    t.join();
    if (seen != 1) {
      return 1;
    }
    int s = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) {
      return 2;
    }
    ::close(s);
    int fd = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (fd < 0 || ::write(fd, "x", 1) != 1) {
      return 3;
    }
    ::close(fd);
    // isatty(3) asks an ioctl, which answers "not a terminal".
    if (::isatty(STDIN_FILENO) != 0 || errno != ENOTTY) {
      return 4;
    }
    return 0;
  });
  EXPECT_TRUE(end.exited) << "killed by signal " << end.signal;
  EXPECT_EQ(end.code, 0);
}

TEST(L7Seccomp, AHandedTcpSocketIsUsedNotOpened) {
  // `proxy to` (f/l7/broker.h): fwd opens and connects every far leg;
  // f-l7 sets TCP_NODELAY and SO_LINGER on what it is handed, and sends
  // and receives on it.
  int tcp = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  ASSERT_GE(tcp, 0);
  std::array<int, 2> pair{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
                         pair.data()),
            0);
  auto end = UnderFilter(SeccompMode::kEnforce, [tcp, pair] {
    int one = 1;
    if (::setsockopt(tcp, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) !=
        0) {
      return 1;
    }
    linger l{.l_onoff = 1, .l_linger = 0};
    if (::setsockopt(tcp, SOL_SOCKET, SO_LINGER, &l, sizeof(l)) != 0) {
      return 2;
    }
    if (::sendto(pair[0], "x", 1, MSG_NOSIGNAL, nullptr, 0) != 1) {
      return 3;
    }
    msghdr msg{};
    std::array<char, 1> b{'y'};
    iovec iov{.iov_base = b.data(), .iov_len = b.size()};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (::sendmsg(pair[0], &msg, MSG_NOSIGNAL) != 1) {
      return 4;
    }
    return 0;
  });
  ::close(tcp);
  for (int fd : pair) {
    ::close(fd);
  }
  EXPECT_TRUE(end.exited) << "killed by signal " << end.signal;
  EXPECT_EQ(end.code, 0);
}

TEST(L7Seccomp, NoConnectionIsOpenedByFL7Itself) {
  // An IP socket, and a send with MSG_FASTOPEN, which connects: each
  // kills. connect(2) itself is fwd's handoff socket's.
  auto inet = UnderFilter(SeccompMode::kEnforce, [] {
    ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    return 0;
  });
  EXPECT_FALSE(inet.exited);
  EXPECT_EQ(inet.signal, SIGSYS);
  int tcp = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(tcp, 0);
  sockaddr_in to{};
  to.sin_family = AF_INET;
  to.sin_port = htons(9);
  to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  auto fastopen = UnderFilter(SeccompMode::kEnforce, [tcp, &to] {
    ::sendto(tcp, "x", 1, MSG_FASTOPEN,
             // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
             reinterpret_cast<sockaddr*>(&to), sizeof(to));
    return 0;
  });
  EXPECT_FALSE(fastopen.exited);
  EXPECT_EQ(fastopen.signal, SIGSYS);
  auto fastopen_msg = UnderFilter(SeccompMode::kEnforce, [tcp, &to] {
    msghdr msg{};
    msg.msg_name = &to;
    msg.msg_namelen = sizeof(to);
    ::sendmsg(tcp, &msg, MSG_FASTOPEN);
    return 0;
  });
  EXPECT_FALSE(fastopen_msg.exited);
  EXPECT_EQ(fastopen_msg.signal, SIGSYS);
  ::close(tcp);
  // fwd's handoff: a Unix socket, connected.
  auto unix_connect = UnderFilter(SeccompMode::kEnforce, [] {
    int s = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::snprintf(a.sun_path, sizeof(a.sun_path), "%s",
                  "/nonexistent/f-l7-test.sock");
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    int rc = ::connect(s, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    ::close(s);
    return rc == -1 && errno == ENOENT ? 0 : 1;
  });
  EXPECT_TRUE(unix_connect.exited) << "killed by signal "
                                   << unix_connect.signal;
  EXPECT_EQ(unix_connect.code, 0);
}

TEST(L7Seccomp, AnInetDatagramOrRawSocketKills) {
  for (int type : {SOCK_DGRAM, SOCK_RAW}) {
    auto end = UnderFilter(SeccompMode::kEnforce, [type] {
      ::socket(AF_INET, type, type == SOCK_RAW ? IPPROTO_RAW : 0);
      return 0;
    });
    EXPECT_FALSE(end.exited) << type;
    EXPECT_EQ(end.signal, SIGSYS) << type;
  }
  auto packet = UnderFilter(SeccompMode::kEnforce, [] {
    ::socket(AF_PACKET, SOCK_RAW, 0);
    return 0;
  });
  EXPECT_FALSE(packet.exited);
  EXPECT_EQ(packet.signal, SIGSYS);
}

TEST(L7Seccomp, ExecAndForkKill) {
  auto exec = UnderFilter(SeccompMode::kEnforce, [] {
    const char* argv[] = {"/bin/true", nullptr};
    ::execv("/bin/true", const_cast<char* const*>(argv));
    return 0;
  });
  EXPECT_FALSE(exec.exited);
  EXPECT_EQ(exec.signal, SIGSYS);
  auto fork = UnderFilter(SeccompMode::kEnforce, [] {
    ::fork();
    return 0;
  });
  EXPECT_FALSE(fork.exited);
  EXPECT_EQ(fork.signal, SIGSYS);
}

TEST(L7Seccomp, LogModeLetsAnUnlistedCallThroughButNotBpf) {
  auto end = UnderFilter(SeccompMode::kLog, [] {
    // Off the list: logged, not killed.
    if (::getppid() <= 0) {
      return 1;
    }
    if (Bpf(BPF_PROG_LOAD) != -1 || errno != EPERM) {
      return 2;
    }
    return 0;
  });
  EXPECT_TRUE(end.exited) << "killed by signal " << end.signal;
  EXPECT_EQ(end.code, 0);
}

}  // namespace
}  // namespace f::l7
