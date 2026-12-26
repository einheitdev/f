/// @file seccomp.cc
/// @brief f-l7's seccomp filter; see f/l7/seccomp.h.

#include "f/l7/seccomp.h"

#include <linux/audit.h>
#include <linux/bpf.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <format>

namespace f::l7 {

namespace {

// The architecture a filter is for: a system call of another (a 32-bit
// one on a 64-bit kernel) has other numbers, and is killed.
#if defined(__x86_64__)
constexpr uint32_t kArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__) && !defined(__AARCH64EB__)
constexpr uint32_t kArch = AUDIT_ARCH_AARCH64;
#elif defined(__riscv) && __riscv_xlen == 64
constexpr uint32_t kArch = AUDIT_ARCH_RISCV64;
#elif defined(__powerpc64__) && \
    __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
constexpr uint32_t kArch = AUDIT_ARCH_PPC64LE;
#else
constexpr uint32_t kArch = 0;
#endif

// socket(2)'s type without its flags (SOCK_NONBLOCK, SOCK_CLOEXEC).
constexpr uint32_t kSockTypeMask = 0xF;

// The low half of an argument: every architecture above is little
// endian, so it is the first four bytes of the u64.
constexpr uint32_t ArgLow(size_t n) {
  return static_cast<uint32_t>(offsetof(seccomp_data, args) +
                               (n * sizeof(uint64_t)));
}

auto Stmt(uint16_t code, uint32_t k) -> sock_filter {
  return sock_filter{code, 0, 0, k};
}

auto Jump(uint16_t code, uint32_t k, uint8_t jt, uint8_t jf)
    -> sock_filter {
  return sock_filter{code, jt, jf, k};
}

auto Ret(uint32_t action) -> sock_filter {
  return Stmt(BPF_RET | BPF_K, action);
}

// "Is the accumulator `k`? Then return `action`" as two instructions.
void ReturnIf(std::vector<sock_filter>* out, uint32_t k, uint32_t action) {
  out->push_back(Jump(BPF_JMP | BPF_JEQ | BPF_K, k, 0, 1));
  out->push_back(Ret(action));
}

// A system call with a rule of its own: if the number is `nr`, run
// `body`, which returns on every path; else go on after it.
void Special(std::vector<sock_filter>* out, uint32_t nr,
             const std::vector<sock_filter>& body) {
  out->push_back(Jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0,
                      static_cast<uint8_t>(body.size())));
  out->insert(out->end(), body.begin(), body.end());
}

}  // namespace

auto SeccompModeOf(std::string_view word) -> std::optional<SeccompMode> {
  if (word == "enforce") {
    return SeccompMode::kEnforce;
  }
  if (word == "log") {
    return SeccompMode::kLog;
  }
  return std::nullopt;
}

auto SeccompBpfCommands() -> std::vector<uint32_t> {
  // The verdicts (a TCP flow's entry taken out and put back,
  // `WriteVerdict`) and the heartbeat; the walk of conntrack after a
  // handoff and its relabel program, run on a handed descriptor
  // (f/l7/decided.h); and what libbpf's ring buffer asks of each ring
  // before it maps it. No program is loaded.
  return {BPF_MAP_LOOKUP_ELEM, BPF_MAP_UPDATE_ELEM,
          BPF_MAP_LOOKUP_AND_DELETE_ELEM, BPF_MAP_GET_NEXT_KEY,
          BPF_PROG_TEST_RUN, BPF_OBJ_GET_INFO_BY_FD};
}

auto SeccompAllowed() -> std::vector<uint32_t> {
  std::vector<uint32_t> out;
  // What f-l7 does after its start: threads and their memory, the
  // rings (mmap, epoll), the handoff socket and the handed sockets
  // (send, receive, poll), the clock, the stats file (open, write,
  // rename), the log (write), and the C library's own needs.
  // NOLINTBEGIN(cppcoreguidelines-macro-usage)
#define F_ALLOW(name) out.push_back(static_cast<uint32_t>(__NR_##name))
  F_ALLOW(read);
  F_ALLOW(write);
  F_ALLOW(writev);
  F_ALLOW(close);
  F_ALLOW(lseek);
  F_ALLOW(openat);
  F_ALLOW(statx);
  F_ALLOW(fcntl);
  F_ALLOW(renameat2);
  F_ALLOW(mmap);
  F_ALLOW(munmap);
  F_ALLOW(mprotect);
  F_ALLOW(mremap);
  F_ALLOW(madvise);
  F_ALLOW(brk);
  F_ALLOW(futex);
  F_ALLOW(set_robust_list);
  F_ALLOW(get_robust_list);
  F_ALLOW(rseq);
  F_ALLOW(set_tid_address);
  F_ALLOW(exit);
  F_ALLOW(exit_group);
  F_ALLOW(rt_sigaction);
  F_ALLOW(rt_sigprocmask);
  F_ALLOW(rt_sigreturn);
  F_ALLOW(sigaltstack);
  F_ALLOW(tgkill);
  F_ALLOW(getpid);
  F_ALLOW(gettid);
  F_ALLOW(getuid);
  F_ALLOW(geteuid);
  F_ALLOW(getgid);
  F_ALLOW(getegid);
  F_ALLOW(sched_yield);
  F_ALLOW(sched_getaffinity);
  F_ALLOW(getrandom);
  F_ALLOW(clock_gettime);
  F_ALLOW(clock_getres);
  F_ALLOW(clock_nanosleep);
  F_ALLOW(nanosleep);
  F_ALLOW(gettimeofday);
  F_ALLOW(restart_syscall);
  // connect(2) for fwd's handoff socket, which f-l7 dials again when
  // fwd restarts: f-l7 has no IP socket of its own (socket(2) below),
  // and the TCP sockets it is handed are connected by fwd, a reconnect
  // of one refused at the egress (the link guard's terminate pin,
  // fwl/fwl/l7_guard.py). sendto(2) and sendmsg(2) have rules of their
  // own (no MSG_FASTOPEN, which would connect).
  F_ALLOW(connect);
  F_ALLOW(recvfrom);
  F_ALLOW(recvmsg);
  F_ALLOW(getsockopt);
  F_ALLOW(shutdown);
  // `proxy to` (f/l7/terminate.h): the listeners fwd hands are accepted
  // on, the sockets' ends read, TCP_NODELAY and SO_LINGER set (SO_MARK
  // and the like need a capability f-l7 has not).
  F_ALLOW(accept4);
  F_ALLOW(getsockname);
  F_ALLOW(getpeername);
  F_ALLOW(setsockopt);
  F_ALLOW(ppoll);
  F_ALLOW(epoll_create1);
  F_ALLOW(epoll_ctl);
  F_ALLOW(epoll_pwait);
  // Only some architectures have these; the rest use the *at and p*
  // forms above.
#ifdef __NR_rename
  F_ALLOW(rename);
#endif
#ifdef __NR_renameat
  F_ALLOW(renameat);
#endif
#ifdef __NR_fstat
  F_ALLOW(fstat);
#endif
#ifdef __NR_newfstatat
  F_ALLOW(newfstatat);
#endif
#ifdef __NR_poll
  F_ALLOW(poll);
#endif
#ifdef __NR_epoll_wait
  F_ALLOW(epoll_wait);
#endif
#ifdef __NR_epoll_pwait2
  F_ALLOW(epoll_pwait2);
#endif
#ifdef __NR_open
  F_ALLOW(open);
#endif
#ifdef __NR_stat
  F_ALLOW(stat);
#endif
#ifdef __NR_lstat
  F_ALLOW(lstat);
#endif
#ifdef __NR_getdents64
  F_ALLOW(getdents64);
#endif
#undef F_ALLOW
  // NOLINTEND(cppcoreguidelines-macro-usage)
  return out;
}

auto BuildSeccompFilter(SeccompMode mode)
    -> std::expected<std::vector<sock_filter>, std::string> {
  if (kArch == 0) {
    return std::unexpected(std::string(
        "no seccomp filter for this architecture (f-l7 has one for "
        "x86_64, aarch64, riscv64 and ppc64el)"));
  }
  const uint32_t refuse = mode == SeccompMode::kLog
                              ? SECCOMP_RET_LOG
                              : SECCOMP_RET_KILL_PROCESS;
  const uint32_t eperm = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
  std::vector<sock_filter> out;
  out.push_back(Stmt(BPF_LD | BPF_W | BPF_ABS,
                     offsetof(seccomp_data, arch)));
  out.push_back(Jump(BPF_JMP | BPF_JEQ | BPF_K, kArch, 1, 0));
  out.push_back(Ret(SECCOMP_RET_KILL_PROCESS));
  out.push_back(Stmt(BPF_LD | BPF_W | BPF_ABS,
                     offsetof(seccomp_data, nr)));
#if defined(__x86_64__)
  // x32's system calls are x86_64's numbers with this bit set.
  constexpr uint32_t kX32Bit = 0x40000000U;
  out.push_back(Jump(BPF_JMP | BPF_JGE | BPF_K, kX32Bit, 0, 1));
  out.push_back(Ret(SECCOMP_RET_KILL_PROCESS));
#endif
  // bpf(2): the map commands f-l7 uses, EPERM for every other.
  std::vector<sock_filter> bpf_body;
  bpf_body.push_back(Stmt(BPF_LD | BPF_W | BPF_ABS, ArgLow(0)));
  for (auto cmd : SeccompBpfCommands()) {
    ReturnIf(&bpf_body, cmd, SECCOMP_RET_ALLOW);
  }
  bpf_body.push_back(Ret(eperm));
  Special(&out, __NR_bpf, bpf_body);
  // socket(2): AF_UNIX alone, to reach fwd. No socket of an IP family:
  // fwd opens and connects every far leg (f/l7/broker.h), so f-l7 can
  // reach nothing but what fwd connected for a terminated flow.
  std::vector<sock_filter> socket_body;
  socket_body.push_back(Stmt(BPF_LD | BPF_W | BPF_ABS, ArgLow(0)));
  ReturnIf(&socket_body, AF_UNIX, SECCOMP_RET_ALLOW);
  socket_body.push_back(Ret(refuse));
  Special(&out, __NR_socket, socket_body);
  // sendto(2) and sendmsg(2), without MSG_FASTOPEN: with it, a send on
  // an unconnected TCP socket connects it, to the address it names.
  for (auto [nr, flags_arg] : {std::pair{__NR_sendto, size_t{3}},
                               std::pair{__NR_sendmsg, size_t{2}}}) {
    std::vector<sock_filter> send_body;
    send_body.push_back(Stmt(BPF_LD | BPF_W | BPF_ABS, ArgLow(flags_arg)));
    send_body.push_back(Jump(BPF_JMP | BPF_JSET | BPF_K, MSG_FASTOPEN, 0, 1));
    send_body.push_back(Ret(refuse));
    send_body.push_back(Ret(SECCOMP_RET_ALLOW));
    Special(&out, static_cast<uint32_t>(nr), send_body);
  }
  // clone(2): threads, never a process.
  std::vector<sock_filter> clone_body;
  clone_body.push_back(Stmt(BPF_LD | BPF_W | BPF_ABS, ArgLow(0)));
  clone_body.push_back(
      Jump(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 0, 1));
  clone_body.push_back(Ret(SECCOMP_RET_ALLOW));
  clone_body.push_back(Ret(refuse));
  Special(&out, __NR_clone, clone_body);
  // clone3(2)'s flags are behind a pointer: ENOSYS, and the C library
  // uses clone(2).
  ReturnIf(&out, __NR_clone3,
           SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA));
  // isatty(3) and the like: no terminal here.
  ReturnIf(&out, __NR_ioctl,
           SECCOMP_RET_ERRNO | (ENOTTY & SECCOMP_RET_DATA));
  for (auto nr : SeccompAllowed()) {
    ReturnIf(&out, nr, SECCOMP_RET_ALLOW);
  }
  out.push_back(Ret(refuse));
  return out;
}

auto InstallSeccomp(SeccompMode mode) -> std::expected<void, std::string> {
  auto filter = BuildSeccompFilter(mode);
  if (!filter) {
    return std::unexpected(filter.error());
  }
  if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    return std::unexpected(
        std::format("no_new_privs: {}", std::strerror(errno)));
  }
  sock_fprog prog{};
  prog.len = static_cast<uint16_t>(filter->size());
  prog.filter = filter->data();
  // seccomp(2) has no wrapper in every C library this builds with.
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
  if (::syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC, &prog) != 0) {
    return std::unexpected(
        std::format("seccomp: {}", std::strerror(errno)));
  }
  return {};
}

}  // namespace f::l7
