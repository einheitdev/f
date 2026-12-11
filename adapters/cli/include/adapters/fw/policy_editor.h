/// @file policy_editor.h
/// @brief How `edit` starts the configured editor, and the sandbox it
/// runs in from the console's terminal.
///
/// The editor is the system configuration's (`editor:` in system.yaml,
/// f/sysconfig/editors.h), never the environment's, over SSH or in the
/// console. Over SSH it runs as the operator, on a scratch copy of the
/// file, with their own environment. In the console's terminal
/// (`einheit-f --locked`, run as root for a person who has no account
/// on the box) an editor is a shell to whoever knows its escape, so
/// there it follows the sudoedit model:
///
///  1. The text goes into a fresh directory, `/run/f-edit/<id>/`, that
///     only root can reach (PrepareEditDir).
///  2. The editor runs in a transient systemd unit (SandboxArgv) with
///     DynamicUser=yes: an unprivileged user that exists only while it
///     runs, a read-only system, no network, no devices, no home
///     directories, an empty capability set, a system-call filter and
///     the box's own state (/etc/f, /var/lib/f, /run/f) out of sight.
///     systemd hands it that directory, chowned to it, and nothing
///     else it can write. The editor is started in its restricted mode
///     where it has one (LockedEditorArgv), as a second layer only:
///     the unit is the boundary.
///  3. When the unit has ended (every process of it stopped), root
///     reads the copy back the way sudoedit does (ReadBackEdit): by
///     name in that directory, never following a link, refusing
///     anything that is not one regular file owned by the unit's user,
///     and only up to a size. The text is then checked with fwl as root
///     on root's own copy, so what the editor's user can still touch
///     afterwards is nothing the box reads.

#ifndef INCLUDE_ADAPTERS_FW_POLICY_EDITOR_H_
#define INCLUDE_ADAPTERS_FW_POLICY_EDITOR_H_

#include <cstddef>
#include <expected>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace einheit::adapters::fw {

/// Which program answers for an editor, which decides its flags.
enum class EditorKind { kVim, kNvim, kNano, kEmacs, kMg, kZile, kOther };

/// The kind of the editor `name` whose path resolves to `resolved`.
///
/// `vi` and `vim` are Debian alternatives: vim.basic, vim.tiny, nvim,
/// nvi or BusyBox may answer, so the link's target decides.
auto KindOf(std::string_view name, std::string_view resolved)
    -> EditorKind;

/// The argument vector over SSH: the program and the file.
auto PlainEditorArgv(const std::string& path, const std::string& file)
    -> std::vector<std::string>;

/// The argument vector in the console's terminal: the editor in its
/// restricted mode where it has one, with no configuration files read,
/// no plugins, no swap, history or backup files, and its shell set to
/// a program that refuses to run.
auto LockedEditorArgv(EditorKind kind, const std::string& path,
                      const std::string& file) -> std::vector<std::string>;

/// The emacs code `LockedEditorArgv` runs before the file is visited:
/// shell, terminal, evaluation, package and directory commands
/// replaced by a refusal, native compilation off (the directory is
/// noexec), no backups, lock files or local variables.
auto EmacsLayer() -> std::string;

/// `term` when it is a plain terminal name, else `xterm-256color`.
auto SafeTerm(std::string_view term) -> std::string;

/// One sandboxed run of an editor.
struct SandboxRun {
  /// The systemd-run to call.
  std::string systemd_run = "/usr/bin/systemd-run";
  /// The transient unit's name: `f-edit-<id>`.
  std::string unit;
  /// Its RuntimeDirectory=, relative to /run: `f-edit/<id>`.
  std::string runtime_name;
  /// That directory's absolute path, the editor's working directory.
  std::string dir;
  /// TERM for the editor (SafeTerm).
  std::string term = "xterm-256color";
  /// The unit this process runs in, which the editor's unit is bound
  /// to so that it ends with the session; empty for none.
  std::string bind_to;
};

/// The systemd unit properties of the sandbox, as `-p` values.
auto SandboxProperties(const SandboxRun& run) -> std::vector<std::string>;

/// The whole `systemd-run` command line for `editor`.
auto SandboxArgv(const SandboxRun& run,
                 const std::vector<std::string>& editor)
    -> std::vector<std::string>;

/// The unit (`*.service` or `*.scope`) in the text of
/// /proc/self/cgroup, or empty.
auto UnitFromCgroup(std::string_view text) -> std::string;

/// A fresh random id for a run: 16 hex digits.
auto NewEditId() -> std::string;

/// Make `<parent>/<id>/` (mode 0700) with `home/` and the file `name`
/// holding `content`, refusing a parent that is a link, is not this
/// process's, or may be written by anybody else, and an id that is
/// already there. Returns the directory.
auto PrepareEditDir(const std::string& parent, const std::string& id,
                    const std::string& name, const std::string& content)
    -> std::expected<std::string, std::string>;

/// The largest edited file read back.
inline constexpr std::size_t kMaxEditBytes = 8u << 20;

/// Read `name` in `dir` back after the editor's unit has ended, as
/// sudoedit does: opened by name in the directory without following a
/// link, and refused unless it is one regular file (not a link, a
/// FIFO, a device or a hard link to something else) owned by the
/// directory's owner, at most `max` bytes.
auto ReadBackEdit(const std::string& dir, const std::string& name,
                  std::size_t max = kMaxEditBytes)
    -> std::expected<std::string, std::string>;

/// Remove a run's directory, and systemd's own copy of it under
/// /run/private when `dir` has become the link to it.
auto RemoveEditDir(const std::string& dir) -> void;

/// Remove what runs that ended without their session left in
/// `parent`: every directory older than `min_age_s` whose unit
/// `active(id)` says is not running. Young ones are left, since a run
/// makes its directory a moment before its unit starts.
auto SweepEditDirs(const std::string& parent,
                   const std::function<bool(const std::string&)>& active,
                   int min_age_s = 10) -> void;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_POLICY_EDITOR_H_
