/// @file policy_editor.cc
/// @brief How `edit` starts the editor. See policy_editor.h.

#include "adapters/fw/policy_editor.h"

#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>

namespace einheit::adapters::fw {

namespace {

namespace fs = std::filesystem;

// What an editor's shell is set to in the sandbox: a program that
// says the account is not available and exits 1.
constexpr const char* kNoShell = "/usr/sbin/nologin";

auto Basename(std::string_view path) -> std::string_view {
  const auto slash = path.rfind('/');
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

// Closes a descriptor on every way out.
class Fd {
 public:
  explicit Fd(int fd) : fd_(fd) {}
  ~Fd() {
    if (fd_ >= 0) ::close(fd_);
  }
  Fd(const Fd&) = delete;
  auto operator=(const Fd&) -> Fd& = delete;
  auto get() const -> int { return fd_; }

 private:
  int fd_;
};

}  // namespace

auto KindOf(std::string_view name, std::string_view resolved)
    -> EditorKind {
  if (name == "nano") return EditorKind::kNano;
  if (name == "emacs") return EditorKind::kEmacs;
  if (name == "mg") return EditorKind::kMg;
  if (name == "zile") return EditorKind::kZile;
  // vi, vim and nvim by the program the alternatives' link names.
  const auto base = Basename(resolved);
  if (base.starts_with("nvim")) return EditorKind::kNvim;
  if (base.starts_with("vim")) return EditorKind::kVim;
  if (name == "nvim") return EditorKind::kNvim;
  return EditorKind::kOther;
}

auto PlainEditorArgv(const std::string& path, const std::string& file)
    -> std::vector<std::string> {
  return {path, file};
}

auto EmacsLayer() -> std::string {
  // A second layer and not the boundary: anybody who can evaluate
  // elisp can undo it, and some routes to evaluation are left open on
  // purpose (C-j in *scratch*). What holds is the sandbox's unit.
  return "(progn"
         " (setq native-comp-jit-compilation nil"
         " native-comp-enable-subr-trampolines nil"
         " package-archives nil package-enable-at-startup nil"
         " enable-local-variables nil enable-local-eval nil"
         " make-backup-files nil auto-save-default nil"
         " create-lockfiles nil"
         " shell-file-name \"/usr/sbin/nologin\""
         " explicit-shell-file-name \"/usr/sbin/nologin\")"
         " (dolist (c (quote (shell term ansi-term eshell shell-command"
         " async-shell-command shell-command-on-region eval-expression"
         " ielm package-install package-list-packages list-packages"
         " package-refresh-contents dired dired-jump find-dired"
         " load-file load-library compile grep)))"
         " (fset c (lambda (&rest _) (interactive)"
         " (user-error \"Not in the f console's editor\")))))";
}

auto LockedEditorArgv(EditorKind kind, const std::string& path,
                      const std::string& file) -> std::vector<std::string> {
  const std::string shell = std::format("set shell={}", kNoShell);
  switch (kind) {
    case EditorKind::kVim:
      // -Z is restricted mode: no shell, :terminal, system(), and no
      // Lua, Python, Perl or Ruby (vim 9.1 in trixie: E145, E981).
      return {path, "-Z", "-u", "NONE", "-U", "NONE", "-i", "NONE",
              "-n", "-N", "--noplugin", "--cmd", "set nomodeline",
              "--cmd", shell, "--", file};
    case EditorKind::kNvim:
      // Neovim 0.10 (trixie) has no restricted mode at all: `-Z` is an
      // unknown option. What is set here keeps the shell out of `:!`
      // and `:terminal` and plugins and configuration from loading,
      // and `:lua` can still start a process: as the unit's user.
      return {path, "-u", "NONE", "--noplugin", "-i", "NONE", "-n",
              "--cmd", "set nomodeline", "--cmd", shell,
              "--cmd", "lua os.execute = nil; io.popen = nil",
              "--", file};
    case EditorKind::kNano:
      // -R: no other file read or written, no ^R, ^T, spell checker,
      // suspend, history or backups; -I: no nanorc.
      return {path, "-R", "-I", "--", file};
    case EditorKind::kEmacs:
      // emacs has no restricted mode. -Q reads no init or site files.
      return {path, "-nw", "-Q", "--eval", EmacsLayer(), "--file", file};
    case EditorKind::kMg:
      // No backups; ~/.mg is the sandbox's empty home.
      return {path, "-n", "--", file};
    case EditorKind::kZile:
      return {path, "--no-init-file", file};
    case EditorKind::kOther:
      break;
  }
  return {path, file};
}

auto SafeTerm(std::string_view term) -> std::string {
  if (term.empty() || term.size() > 64) return "xterm-256color";
  for (const char c : term) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '.' ||
                    c == '_' || c == '+';
    if (!ok) return "xterm-256color";
  }
  return std::string(term);
}

auto SandboxProperties(const SandboxRun& run) -> std::vector<std::string> {
  std::vector<std::string> p = {
      // A user that exists while the unit runs and owns nothing else.
      "DynamicUser=yes",
      "RuntimeDirectory=" + run.runtime_name,
      // Kept when the unit ends: root reads the copy back from it.
      "RuntimeDirectoryPreserve=yes",
      "WorkingDirectory=" + run.dir,
      "UMask=0077",
      // Nothing to gain: no capabilities, no set-uid, no new
      // privileges, no namespaces of its own.
      "NoNewPrivileges=yes",
      "CapabilityBoundingSet=",
      "AmbientCapabilities=",
      "RestrictSUIDSGID=yes",
      "RestrictNamespaces=yes",
      "LockPersonality=yes",
      "RestrictRealtime=yes",
      "SystemCallArchitectures=native",
      "SystemCallFilter=@system-service",
      // A call outside the set fails rather than killing the editor
      // mid-save: vim calls setfsuid, for one.
      "SystemCallErrorNumber=EPERM",
      // Nothing to write but its own directory, nothing to read in the
      // homes, and the box's own state out of sight.
      "ProtectSystem=strict",
      "ProtectHome=yes",
      "PrivateTmp=yes",
      "InaccessiblePaths=-/etc/f",
      "InaccessiblePaths=-/var/lib/f",
      "InaccessiblePaths=-/run/f",
      "InaccessiblePaths=-/var/log",
      "InaccessiblePaths=-/var/backups",
      "InaccessiblePaths=-/etc/ssh",
      // No network, no devices but the null ones and its terminal, no
      // other process, no IPC with anybody.
      "PrivateNetwork=yes",
      "IPAddressDeny=any",
      "RestrictAddressFamilies=AF_UNIX",
      "PrivateDevices=yes",
      "PrivateIPC=yes",
      "ProtectProc=invisible",
      "ProcSubset=pid",
      "ProtectKernelTunables=yes",
      "ProtectKernelModules=yes",
      "ProtectKernelLogs=yes",
      "ProtectControlGroups=yes",
      "ProtectClock=yes",
      "ProtectHostname=yes",
      "KeyringMode=private",
      // An editor is small; a fork bomb is not.
      "TasksMax=32",
      "MemoryMax=512M",
      "LimitCORE=0",
      // An editor left open past a working day is an abandoned one.
      "RuntimeMaxSec=8h",
  };
  if (!run.bind_to.empty()) {
    // The session ends, the editor ends.
    p.push_back("BindsTo=" + run.bind_to);
  }
  return p;
}

auto SandboxArgv(const SandboxRun& run,
                 const std::vector<std::string>& editor)
    -> std::vector<std::string> {
  std::vector<std::string> argv = {
      run.systemd_run,  "--quiet",           "--pty",
      "--wait",         "--collect",         "--no-ask-password",
      "--service-type=exec", "--unit=" + run.unit,
      "--description=f policy editor (einheit-f edit)",
  };
  for (const auto& p : SandboxProperties(run)) {
    argv.push_back("-p");
    argv.push_back(p);
  }
  // The whole environment: a unit inherits none of the caller's.
  for (const auto& e : std::vector<std::string>{
           "HOME=" + run.dir + "/home", "TERM=" + run.term,
           "LANG=C.UTF-8", "PATH=/usr/bin:/bin",
           std::string("SHELL=") + kNoShell}) {
    argv.push_back("-E");
    argv.push_back(e);
  }
  argv.push_back("--");
  argv.insert(argv.end(), editor.begin(), editor.end());
  return argv;
}

auto UnitFromCgroup(std::string_view text) -> std::string {
  // cgroup v2: one line, `0::/system.slice/.../f-terminal@3.service`.
  for (std::size_t at = 0; at < text.size();) {
    auto end = text.find('\n', at);
    if (end == std::string_view::npos) end = text.size();
    auto line = text.substr(at, end - at);
    at = end + 1;
    if (!line.starts_with("0::")) continue;
    // The innermost unit: the last path part that is one.
    std::string found;
    std::size_t from = 3;
    while (from <= line.size()) {
      auto slash = line.find('/', from);
      if (slash == std::string_view::npos) slash = line.size();
      const auto part = line.substr(from, slash - from);
      if (part.ends_with(".service") || part.ends_with(".scope")) {
        found = std::string(part);
      }
      from = slash + 1;
    }
    return found;
  }
  return "";
}

auto NewEditId() -> std::string {
  unsigned char bytes[8] = {};
  if (::getrandom(bytes, sizeof(bytes), 0) !=
      static_cast<ssize_t>(sizeof(bytes))) {
    // Not secret, only unique: the directory is created exclusively.
    const auto now = static_cast<unsigned long long>(::time(nullptr));
    std::memcpy(bytes, &now, sizeof(bytes));
    bytes[0] ^= static_cast<unsigned char>(::getpid());
  }
  std::string out;
  for (const auto b : bytes) out += std::format("{:02x}", b);
  return out;
}

auto PrepareEditDir(const std::string& parent, const std::string& id,
                    const std::string& name, const std::string& content)
    -> std::expected<std::string, std::string> {
  if (::mkdir(parent.c_str(), 0711) != 0 && errno != EEXIST) {
    return std::unexpected(std::format("cannot make {}: {}", parent,
                                       std::strerror(errno)));
  }
  struct stat ps {};
  if (::lstat(parent.c_str(), &ps) != 0 || !S_ISDIR(ps.st_mode) ||
      ps.st_uid != ::geteuid() || (ps.st_mode & 022) != 0) {
    return std::unexpected(std::format(
        "{} is not a directory of this process's that only it may "
        "write",
        parent));
  }
  const auto dir = parent + "/" + id;
  if (::mkdir(dir.c_str(), 0700) != 0) {
    return std::unexpected(std::format("cannot make {}: {}", dir,
                                       std::strerror(errno)));
  }
  const auto home = dir + "/home";
  if (::mkdir(home.c_str(), 0700) != 0) {
    return std::unexpected(std::format("cannot make {}: {}", home,
                                       std::strerror(errno)));
  }
  const auto file = dir + "/" + name;
  Fd fd(::open(file.c_str(),
               O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
               0600));
  if (fd.get() < 0) {
    return std::unexpected(std::format("cannot make {}: {}", file,
                                       std::strerror(errno)));
  }
  std::size_t done = 0;
  while (done < content.size()) {
    const auto n =
        ::write(fd.get(), content.data() + done, content.size() - done);
    if (n < 0) {
      if (errno == EINTR) continue;
      return std::unexpected(std::format("cannot write {}: {}", file,
                                         std::strerror(errno)));
    }
    done += static_cast<std::size_t>(n);
  }
  return dir;
}

auto ReadBackEdit(const std::string& dir, const std::string& name,
                  std::size_t max)
    -> std::expected<std::string, std::string> {
  // The directory by its path: its last part may be the link systemd
  // leaves to /run/private, which only root could have made, in a
  // parent only root may write (PrepareEditDir).
  Fd dfd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (dfd.get() < 0) {
    return std::unexpected(std::format("the editor's directory {} is "
                                       "gone: {}",
                                       dir, std::strerror(errno)));
  }
  struct stat ds {};
  if (::fstat(dfd.get(), &ds) != 0 || !S_ISDIR(ds.st_mode)) {
    return std::unexpected("the editor's directory is not one");
  }
  // The file by name in that directory, never through a link: the
  // editor's user may have put anything there.
  Fd fd(::openat(dfd.get(), name.c_str(),
                 O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY |
                     O_CLOEXEC));
  if (fd.get() < 0) {
    if (errno == ELOOP) {
      return std::unexpected(std::format(
          "the edited copy was replaced with a symbolic link, so it is "
          "not read"));
    }
    return std::unexpected(std::format("the edited copy cannot be read: "
                                       "{}",
                                       std::strerror(errno)));
  }
  struct stat fs {};
  if (::fstat(fd.get(), &fs) != 0) {
    return std::unexpected("the edited copy cannot be examined");
  }
  if (!S_ISREG(fs.st_mode)) {
    return std::unexpected(
        "the edited copy is not a regular file, so it is not read");
  }
  if (fs.st_uid != ds.st_uid) {
    return std::unexpected(std::format(
        "the edited copy belongs to uid {}, not to the editor's user "
        "({}), so it is not read",
        fs.st_uid, ds.st_uid));
  }
  if (fs.st_nlink != 1) {
    return std::unexpected(
        "the edited copy has another name (a hard link), so it is not "
        "read");
  }
  if (static_cast<std::size_t>(fs.st_size) > max) {
    return std::unexpected(std::format(
        "the edited copy is {} bytes, more than the {} a policy file "
        "may be",
        fs.st_size, max));
  }
  // Non-blocking was only for the open (a FIFO would have hung it).
  ::fcntl(fd.get(), F_SETFL, 0);
  std::string out;
  char buf[65536];
  for (;;) {
    const auto n = ::read(fd.get(), buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) continue;
      return std::unexpected(std::format("reading the edited copy: {}",
                                         std::strerror(errno)));
    }
    if (n == 0) break;
    out.append(buf, static_cast<std::size_t>(n));
    if (out.size() > max) {
      return std::unexpected("the edited copy grew while it was read");
    }
  }
  return out;
}

auto RemoveEditDir(const std::string& dir) -> void {
  std::error_code ec;
  if (fs::is_symlink(dir, ec)) {
    const auto target = fs::read_symlink(dir, ec);
    if (!ec) {
      const auto real =
          (fs::path(dir).parent_path() / target).lexically_normal();
      // Only systemd's own copy, never wherever a link might point.
      if (real.string().starts_with("/run/private/")) {
        fs::remove_all(real, ec);
      }
    }
  }
  fs::remove_all(dir, ec);
}

auto SweepEditDirs(const std::string& parent,
                   const std::function<bool(const std::string&)>& active,
                   int min_age_s) -> void {
  std::error_code ec;
  const auto now = ::time(nullptr);
  for (const auto& e : fs::directory_iterator(parent, ec)) {
    const auto id = e.path().filename().string();
    struct stat st {};
    if (::lstat(e.path().c_str(), &st) != 0) continue;
    if (now - st.st_mtime < min_age_s) continue;
    if (active(id)) continue;
    RemoveEditDir(e.path().string());
  }
}

}  // namespace einheit::adapters::fw
