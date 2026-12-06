/// @file control_socket.h
/// @brief Who may open a control socket, and why a client could not.
///
/// Two halves of one fact. The servers (`fd`, `f-confd`) decide a mode
/// and a group for the socket they bind; the clients (the dashboard,
/// the CLI) meet that decision as `connect()` succeeding or not. Both
/// halves live here so that the text a client prints about a refused
/// socket names the same group the server would have granted it to.
///
/// The socket is the whole access control. `fd` checks no role on any
/// command, so whoever can open `control.sock` can load a policy or
/// stop the daemon. A group on it is therefore a grant of root on the
/// firewall, and everything here is written to never grant wider than
/// was asked for.
#ifndef INCLUDE_F_CONTROL_SOCKET_H_
#define INCLUDE_F_CONTROL_SOCKET_H_

#include <sys/types.h>

#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace f {

/// The group the package creates and the shipped units use.
///
/// `deploy/debian/postinst` and `deploy/sysusers/f.conf` create it,
/// `deploy/systemd/einheit-f-ui.service` runs with it. Nothing makes
/// anybody a member.
inline constexpr std::string_view kDefaultControlGroup = "f-control";

/// Resolves a group name to its gid, or nothing when there is none.
using GroupLookup =
    std::function<std::optional<gid_t>(const std::string&)>;

/// `getgrnam_r` against the system's group database.
auto SystemGroupLookup() -> GroupLookup;

/// What a server does to the socket it has just bound.
struct SocketAccess {
  /// 0600, or 0660 when `gid` is set. Never anything else.
  mode_t mode = 0600;
  /// The group that gets the socket, when one does.
  std::optional<gid_t> gid;
  /// Its name, for the log. Empty when owner-only.
  std::string group;
  /// True when the operator named the group. A named group that
  /// cannot be applied refuses the start; the default one that cannot
  /// be applied leaves the socket owner-only.
  bool required = false;
  /// One clause for the log line saying where this came from.
  std::string note;
};

/// Decide the access for a control socket.
///
/// Three cases, and the difference between the first two is the point:
///
///   - no key at all (`nullopt`): the default group when it exists,
///     owner-only when it does not. A box upgraded from a release
///     whose fd.yaml never had the key gets the dashboard working; a
///     build tree, a container image and a Kubernetes node, none of
///     which has the group, stay exactly as they were.
///   - an empty name: owner-only, because the operator said so.
///   - a name: that group, and an error when it does not exist --
///     never a silent fallback to something other than what was
///     written down.
///
/// @param configured The `control_group` key, absent / empty / named.
/// @param lookup Group database, injectable for tests.
/// @returns The access to apply, or the reason to refuse the start.
auto ResolveSocketAccess(const std::optional<std::string>& configured,
                         const GroupLookup& lookup)
    -> std::expected<SocketAccess, std::string>;

/// The syscalls `ApplySocketAccess` makes, injectable for tests.
struct SocketFileOps {
  /// chown(path, -1, gid). Returns 0 or an errno.
  std::function<int(const std::string&, gid_t)> chgrp;
  /// chmod(path, mode). Returns 0 or an errno.
  std::function<int(const std::string&, mode_t)> chmod;
};

/// chown(2) and chmod(2) themselves.
auto SystemSocketFileOps() -> SocketFileOps;

/// Give a bound socket file its group and mode.
///
/// The mode that ends up on the file is returned in `access` (a
/// default group that could not be applied narrows it to 0600).
/// On error the caller must not serve the socket: it may be at a mode
/// nobody chose.
///
/// @param path The socket file.
/// @param access What `ResolveSocketAccess` decided; updated to what
///   was actually applied.
/// @param ops Syscalls, injectable for tests.
auto ApplySocketAccess(const std::string& path, SocketAccess* access,
                       const SocketFileOps& ops = SystemSocketFileOps())
    -> std::expected<void, std::string>;

/// The path of an `ipc://` endpoint, or nothing for any other
/// transport (and for an abstract `ipc://@name`, which has no file).
auto IpcPath(std::string_view endpoint) -> std::optional<std::string>;

/// The `control_group` key of an fd.yaml, for the daemons that are not
/// fd but must grant their socket to the same people.
///
/// @returns nullopt when the file cannot be read or has no such key;
///   an empty string when the key is there and empty.
auto ReadControlGroupKey(const std::string& fd_yaml_path)
    -> std::optional<std::string>;

/// Narrows the umask to 0177 for as long as it lives.
///
/// ZMQ creates an ipc socket file itself, at 0666 masked by whatever
/// umask the process inherited, so between bind() and the chmod that
/// follows there is a window where the socket is live at a mode nobody
/// chose. Held across bind(), the file is born 0600.
class BindUmask {
 public:
  BindUmask();
  ~BindUmask();
  BindUmask(const BindUmask&) = delete;
  auto operator=(const BindUmask&) -> BindUmask& = delete;

 private:
  mode_t old_;
};

// ---------------------------------------------------------------------
// The client's side: why a socket could not be reached.
// ---------------------------------------------------------------------

/// Why a control socket did not give an answer.
enum class Reach {
  /// Nothing known to be wrong.
  kReachable,
  /// No file at the path: the daemon is not running.
  kSocketMissing,
  /// The file is there and this process may not open it.
  kPermissionDenied,
  /// The file is there and nothing is bound to it: the daemon died
  /// and left it behind.
  kNotListening,
  /// Something accepted the connection and did not reply in time.
  kNoAnswer,
};

/// A stable machine name: `socket_missing`, `permission_denied`,
/// `not_listening`, `no_answer`; empty for `kReachable`.
auto ReachName(Reach reach) -> std::string_view;

/// What a client can find out without connecting: is there a socket
/// at the path, and may this process open it. Any transport but
/// `ipc://` answers `kReachable`, because there is nothing to look at.
auto CheckSocketFile(std::string_view endpoint) -> Reach;

/// What a client finds out after a request went unanswered: one
/// connect(2) to the path tells a socket nobody is bound to from a
/// daemon that accepted and stayed silent.
auto DiagnoseSilence(std::string_view endpoint) -> Reach;

/// A sentence an operator can act on, naming the path, and for a
/// refusal the file's owner, group and mode and the group that would
/// have been let in.
///
/// @param reach What was found.
/// @param endpoint The endpoint that was asked.
/// @param daemon Whose socket it is: `fd` or `f-confd`.
auto ReachText(Reach reach, std::string_view endpoint,
               std::string_view daemon = "fd") -> std::string;

/// Says when a reason is new, so a poller logs a change and not every
/// sample.
class ReachChange {
 public:
  /// @returns true when `reach` differs from the last one noted (and
  ///   the first time, unless that first one is `kReachable`).
  auto Note(Reach reach) -> bool;

 private:
  Reach last_ = Reach::kReachable;
};

}  // namespace f

#endif  // INCLUDE_F_CONTROL_SOCKET_H_
