/// @file seccomp.h
/// @brief f-l7's own seccomp filter (LAYER7_REDESIGN.md § 10).
///
/// f-l7 parses bytes an attacker chooses, so a bug in a parser must
/// find as little as possible behind it. The unit's sandbox
/// (deploy/systemd/f-l7.service) already takes every capability and
/// allows `bpf(2)` back, whole; this filter is f-l7's own, installed by
/// the process before it reads a byte of anyone's, and holds wherever
/// it runs (a unit, a container, a test bench):
///
///  - `bpf(2)` only for the commands f-l7 uses on the descriptors fwd
///    hands it: `BPF_MAP_LOOKUP_ELEM` and `BPF_MAP_UPDATE_ELEM` (the
///    verdicts and the heartbeat), and `BPF_OBJ_GET_INFO_BY_FD`, which
///    libbpf's ring buffer asks of each ring before it maps it. Every
///    other command fails with EPERM: no program load, no map create,
///    no attach, no lookup of an object by id.
///  - `socket(2)` only for AF_UNIX, the connection to fwd's handoff
///    socket; the raw sockets are fwd's, handed over.
///  - `clone(2)` only for a thread (CLONE_THREAD); `clone3(2)` answers
///    ENOSYS, so the C library falls back to `clone(2)`, whose flags a
///    filter can read. `ioctl(2)` answers ENOTTY.
///  - every other system call on an allow-list; one not on it kills
///    the process (SIGSYS), so a parser bug that reaches for one ends
///    f-l7 and the policy's fail mode decides, as for any crash.
///
/// Installing it is all or nothing, and f-l7 does not run without it
/// (`Install` fails: f-l7 exits). `kLog` is for finding a missing
/// system call on a new platform: what would be killed is allowed and
/// logged by the kernel instead; a `bpf(2)` command off the list still
/// answers EPERM.

#ifndef INCLUDE_F_L7_SECCOMP_H_
#define INCLUDE_F_L7_SECCOMP_H_

#include <linux/filter.h>

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace f::l7 {

enum class SeccompMode : uint8_t {
  kEnforce,
  kLog,
};

/// "enforce" or "log"; nothing for any other word.
auto SeccompModeOf(std::string_view word) -> std::optional<SeccompMode>;

/// The `bpf(2)` commands the filter lets through.
auto SeccompBpfCommands() -> std::vector<uint32_t>;

/// The system calls the filter allows outright, by number, for the
/// architecture this was built for.
auto SeccompAllowed() -> std::vector<uint32_t>;

/// The filter as a classic BPF program, or why there is none for this
/// architecture.
auto BuildSeccompFilter(SeccompMode mode)
    -> std::expected<std::vector<sock_filter>, std::string>;

/// Sets no_new_privs and installs the filter on every thread of the
/// process (SECCOMP_FILTER_FLAG_TSYNC). An error names what failed;
/// nothing is half installed.
auto InstallSeccomp(SeccompMode mode) -> std::expected<void, std::string>;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_SECCOMP_H_
