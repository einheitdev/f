/// @file reload.h
/// @brief Reload pipeline: compile source → apply bundle atomically.

#ifndef INCLUDE_F_RELOAD_H_
#define INCLUDE_F_RELOAD_H_

#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "f/bundle_guard.h"
#include "f/error.h"

namespace f {

struct Engine;

enum class ReloadError : uint8_t {
  /// Subprocess exec or I/O failed.
  kSpawnFailed,
  /// `fwl compile` returned a non-ok envelope.
  kCompileFailed,
  /// manifest.json missing, unparseable, or violates schema.
  kManifestInvalid,
  /// Loading or attaching the bundle failed against the engine.
  kApplyFailed,
  /// Filesystem error.
  kIoError,
};

struct ReloadResult {
  /// The bundle: its directory under the compiled dir
  /// ("20260414T200000Z", "-1" for a second one that second), set by
  /// InstallBundle. ApplyBundle alone, which has only a path, leaves the
  /// manifest's format version here.
  std::string version;
  /// The manifest's format version ("0.4"), the FWL language the
  /// bundle was compiled from. The same on every bundle this compiler
  /// writes, so it is never what tells two policies apart: `reload
  /// firewall` said "policy 0.4 is live" on every reload.
  std::string language;
  /// True once the new bundle's programs are the ones attached.
  bool program_updated = false;
};

// `rules_installed` was here, and it was always 0 on a bundle: it
// counted rows written into the v0.1 `rules_a` map, and a bundle
// carries its rules compiled into the BPF objects. `commit` reported
// "0 rules installed" for every successful policy change on every box.
// A number that cannot be anything but zero is not a measurement.

/// Write `<compiled_dir>/.current.new -> version` without touching
/// `current`. Done BEFORE the kernel is changed, so a directory that
/// cannot take a write (read-only, full, wrong owner) refuses the
/// reload while the old policy is still the one attached.
auto StageCurrentSymlink(const std::filesystem::path& compiled_dir,
                         std::string_view version)
    -> std::expected<void, std::string>;

/// Rename the staged link over `current`. Atomic, and expected to
/// succeed once staging has; a failure is still reported, never only
/// logged, because `current` is what the next boot and a pending
/// confirm both read.
auto CommitCurrentSymlink(const std::filesystem::path& compiled_dir)
    -> std::expected<void, std::string>;

/// Compile the current source into a new bundle and apply it.
/// On any failure, no state changes are visible to the data plane.
/// `acceptance` is kOnTrial for a reload that opens a confirm window:
/// the bundle becomes the last-known-good when it is confirmed, not
/// when it goes live (NoteBundleLive).
auto ReloadFromSource(Engine& e,
                      Acceptance acceptance = Acceptance::kAccepted)
    -> std::expected<ReloadResult, Error<ReloadError>>;

/// `version` went live: `fctl status` names it, and the last-known-good
/// moves to it when the datapath is armed on it and it is accepted
/// (NoteBundleLive, which this logs). Also what a confirm calls, with
/// the bundle that was confirmed.
auto NoteLive(Engine& e, const std::string& version, Acceptance acceptance)
    -> void;

/// The control socket's reply for a failed reload or load:
/// `{"error": <message>}`, plus `"stage": "compile"` when the policy
/// did not compile, so the CLI can say "your policy has an error" with
/// the compiler's line rather than a generic daemon failure.
auto ReloadErrorReply(const Error<ReloadError>& error) -> std::string;

/// The error message of a compile that exited `exit_code` having
/// printed `output`: the output, trimmed and bounded, or the exit code
/// when it printed nothing.
auto CompileFailureMessage(std::string_view output, int exit_code)
    -> std::string;

/// The warnings in what a compile that succeeded printed: each
/// `warning: ...` line, without the prefix, in order. A reload logs
/// them, so a policy that loads with one says so in fwd's journal too.
auto CompilerWarnings(std::string_view output) -> std::vector<std::string>;

/// Invoke `fwl compile --bundle` as a subprocess. Returns what the
/// compiler printed (stdout and stderr together). On a failed
/// compile, the error's message is that output (`error: 42:1: ...`),
/// so `reload firewall` can say which line is wrong. Public for
/// testability.
auto RunCompiler(std::string_view fwl_path,
                 std::string_view source_path,
                 std::string_view output_dir)
    -> std::expected<std::string, Error<ReloadError>>;

/// Apply an already-built bundle directory to the engine: reads
/// manifest.json, reconciles the pins, loads every zone program and
/// swaps it onto its interfaces atomically. Public for testability.
/// Re-attach a bundle version that is already on disk and point
/// `current` at it.
///
/// The way back from a confirmed reload nobody confirmed. Does not
/// compile anything: the target is a bundle this box has already run.
auto RevertPolicy(Engine& e, const std::string& version)
    -> std::expected<void, std::string>;

/// Whether `version` may name a bundle directory under the compiled
/// directory: one path component of letters, digits, `.`, `_` and `-`,
/// not starting with `.` (so never `.`, `..` or the staged link).
auto IsBundleVersionName(std::string_view version) -> bool;

/// Load the already-compiled bundle `<compiled_dir>/<version>`: stage
/// `current`, apply, commit, prune (kLoadBundle). What a reload does
/// after its compile, without the compile. On any failure the running
/// policy is untouched.
auto LoadCompiledBundle(Engine& e, std::string_view version)
    -> std::expected<ReloadResult, Error<ReloadError>>;

auto ApplyBundle(Engine& e, std::string_view bundle_dir)
    -> std::expected<ReloadResult, Error<ReloadError>>;

}  // namespace f

#endif  // INCLUDE_F_RELOAD_H_
