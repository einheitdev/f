/// @file control_socket.cc
/// @brief Control socket access: the server's grant, the client's why.

#include "f/control_socket.h"

#include <grp.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <format>
#include <vector>

#include <yaml-cpp/yaml.h>

namespace f {
namespace {

constexpr std::string_view kIpc = "ipc://";

/// `root`, or the number when the database has no name for it.
auto UserName(uid_t uid) -> std::string {
  std::vector<char> buf(4096);
  struct passwd pwd{};
  struct passwd* result = nullptr;
  if (getpwuid_r(uid, &pwd, buf.data(), buf.size(), &result) == 0 &&
      result != nullptr) {
    return result->pw_name;
  }
  return std::to_string(uid);
}

auto GroupName(gid_t gid) -> std::string {
  std::vector<char> buf(4096);
  struct group grp{};
  struct group* result = nullptr;
  if (getgrgid_r(gid, &grp, buf.data(), buf.size(), &result) == 0 &&
      result != nullptr) {
    return result->gr_name;
  }
  return std::to_string(gid);
}

}  // namespace

auto SystemGroupLookup() -> GroupLookup {
  return [](const std::string& name) -> std::optional<gid_t> {
    // getgrnam_r rather than getgrnam: the static buffer version is a
    // trap someone eventually copies into a loop.
    std::vector<char> buf(4096);
    struct group grp{};
    struct group* result = nullptr;
    const int rc = getgrnam_r(name.c_str(), &grp, buf.data(),
                              buf.size(), &result);
    if (rc != 0 || result == nullptr) return std::nullopt;
    return result->gr_gid;
  };
}

auto ResolveSocketAccess(const std::optional<std::string>& configured,
                         const GroupLookup& lookup)
    -> std::expected<SocketAccess, std::string> {
  SocketAccess access;
  if (configured && configured->empty()) {
    access.note = "owner only, as control_group says";
    return access;
  }
  if (!configured) {
    const std::string name(kDefaultControlGroup);
    const auto gid = lookup(name);
    if (!gid) {
      access.note = std::format(
          "owner only: no control_group is set and this box has no "
          "group '{}'",
          name);
      return access;
    }
    access.mode = 0660;
    access.gid = gid;
    access.group = name;
    access.note = std::format("group '{}', the default", name);
    return access;
  }
  const auto gid = lookup(*configured);
  if (!gid) {
    return std::unexpected(std::format(
        "control_group '{}' does not exist. Create it, or set the "
        "key to \"\" to keep the socket owner-only. Refusing to start "
        "rather than fall back to something other than what was "
        "asked for.",
        *configured));
  }
  access.mode = 0660;
  access.gid = gid;
  access.group = *configured;
  access.required = true;
  access.note = std::format("group '{}'", *configured);
  return access;
}

auto SystemSocketFileOps() -> SocketFileOps {
  SocketFileOps ops;
  ops.chgrp = [](const std::string& path, gid_t gid) {
    return ::chown(path.c_str(), static_cast<uid_t>(-1), gid) == 0
               ? 0
               : errno;
  };
  ops.chmod = [](const std::string& path, mode_t mode) {
    return ::chmod(path.c_str(), mode) == 0 ? 0 : errno;
  };
  return ops;
}

auto ApplySocketAccess(const std::string& path, SocketAccess* access,
                       const SocketFileOps& ops)
    -> std::expected<void, std::string> {
  if (access->gid) {
    if (const int err = ops.chgrp(path, *access->gid); err != 0) {
      if (access->required) {
        return std::unexpected(
            std::format("cannot give {} to group '{}': {}", path,
                        access->group, std::strerror(err)));
      }
      // The default group, and this process may not hand the socket
      // to it (an unprivileged fd in a build tree, on a box that
      // happens to have the group). Narrower than the default is
      // always allowed; wider never is.
      access->note = std::format(
          "owner only: cannot give it to the default group '{}' ({})",
          access->group, std::strerror(err));
      access->gid.reset();
      access->group.clear();
      access->mode = 0600;
    }
  }
  // 0660 with a group, 0600 without. A failure here leaves a socket
  // at a mode nobody chose, which is the one outcome worth refusing
  // to start over.
  if (const int err = ops.chmod(path, access->mode); err != 0) {
    return std::unexpected(std::format("cannot set mode on {}: {}",
                                       path, std::strerror(err)));
  }
  return {};
}

auto IpcPath(std::string_view endpoint) -> std::optional<std::string> {
  if (!endpoint.starts_with(kIpc)) return std::nullopt;
  endpoint.remove_prefix(kIpc.size());
  if (endpoint.empty() || endpoint.front() == '@') return std::nullopt;
  return std::string(endpoint);
}

auto ReadControlGroupKey(const std::string& fd_yaml_path)
    -> std::optional<std::string> {
  try {
    const YAML::Node doc = YAML::LoadFile(fd_yaml_path);
    if (!doc.IsMap()) return std::nullopt;
    const YAML::Node n = doc["control_group"];
    if (!n.IsDefined()) return std::nullopt;
    if (n.IsNull()) return std::string();
    return n.as<std::string>();
  } catch (const YAML::Exception&) {
    return std::nullopt;
  }
}

BindUmask::BindUmask() : old_(::umask(0177)) {}

BindUmask::~BindUmask() { ::umask(old_); }

auto ReachName(Reach reach) -> std::string_view {
  switch (reach) {
    case Reach::kReachable: return "";
    case Reach::kSocketMissing: return "socket_missing";
    case Reach::kPermissionDenied: return "permission_denied";
    case Reach::kNotListening: return "not_listening";
    case Reach::kNoAnswer: return "no_answer";
  }
  return "";
}

auto CheckSocketFile(std::string_view endpoint) -> Reach {
  const auto path = IpcPath(endpoint);
  if (!path) return Reach::kReachable;
  // connect(2) on a unix socket needs write permission on the file
  // and search permission on the way to it; access(2) asks exactly
  // that, with this process's supplementary groups.
  if (::access(path->c_str(), R_OK | W_OK) == 0) return Reach::kReachable;
  switch (errno) {
    case ENOENT:
    case ENOTDIR:
      return Reach::kSocketMissing;
    case EACCES:
    case EPERM:
    case EROFS:
      return Reach::kPermissionDenied;
    default:
      // Not something to guess about: let the request be made and
      // its own failure be the report.
      return Reach::kReachable;
  }
}

auto DiagnoseSilence(std::string_view endpoint) -> Reach {
  const auto path = IpcPath(endpoint);
  struct sockaddr_un addr{};
  if (!path || path->size() >= sizeof(addr.sun_path)) {
    return Reach::kNoAnswer;
  }
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return Reach::kNoAnswer;
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path->data(), path->size());
  const int rc = ::connect(
      fd, reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr));
  const int err = errno;
  ::close(fd);
  if (rc == 0) return Reach::kNoAnswer;
  switch (err) {
    case ECONNREFUSED: return Reach::kNotListening;
    case ENOENT: return Reach::kSocketMissing;
    case EACCES:
    case EPERM:
      return Reach::kPermissionDenied;
    default: return Reach::kNoAnswer;
  }
}

auto ReachText(Reach reach, std::string_view endpoint,
               std::string_view daemon) -> std::string {
  const std::string where =
      IpcPath(endpoint).value_or(std::string(endpoint));
  switch (reach) {
    case Reach::kReachable:
      return {};
    case Reach::kSocketMissing:
      return std::format("{} is not running (no control socket at {})",
                         daemon, where);
    case Reach::kPermissionDenied: {
      std::string file = "its directory cannot be searched";
      struct stat st{};
      if (::stat(where.c_str(), &st) == 0) {
        file = std::format("{}:{} mode {:04o}", UserName(st.st_uid),
                           GroupName(st.st_gid), st.st_mode & 07777);
      }
      return std::format(
          "permission denied on {} ({}) for user {}. By default {} "
          "grants its socket to group '{}' (control_group in "
          "fd.yaml): run this process with that group, and restart "
          "{} if it started before the group existed",
          where, file, UserName(::geteuid()), daemon,
          kDefaultControlGroup, daemon);
    }
    case Reach::kNotListening:
      return std::format(
          "{} is not running (nothing is listening on {}; it stopped "
          "without removing its socket)",
          daemon, where);
    case Reach::kNoAnswer:
      return std::format(
          "{} is not answering ({} accepts connections and no reply "
          "came back in time)",
          daemon, where);
  }
  return {};
}

auto ReachChange::Note(Reach reach) -> bool {
  if (reach == last_) return false;
  last_ = reach;
  return true;
}

}  // namespace f
