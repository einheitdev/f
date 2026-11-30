/// @file paths.h
/// @brief Where f keeps what it writes, and the one path that moved.
///
/// Three directories hold everything f changes at runtime, and they
/// are the three volumes a container needs:
///
///   /etc/f        configuration the operator owns
///   /var/lib/f    state f owns: bundles, revisions, leases, journals
///   /run/f        sockets and locks, gone at reboot
///
/// Compiled bundles and their `current` link lived under
/// /usr/share/f/compiled until 2026-11-29. /usr is a read-only layer
/// in a container and a package-owned tree on a VM, so a policy
/// change wrote into the one place a package upgrade or an image
/// rollout replaces. They live under /var/lib/f/compiled now. For one
/// release, a box that still has its bundles at the old path keeps
/// booting from them, and says so.

#ifndef INCLUDE_F_PATHS_H_
#define INCLUDE_F_PATHS_H_

#include <filesystem>
#include <functional>
#include <string>

namespace f {

inline constexpr const char* kConfigDir = "/etc/f";
inline constexpr const char* kStateDir = "/var/lib/f";
inline constexpr const char* kRuntimeDir = "/run/f";
inline constexpr const char* kBundleDir = "/var/lib/f/compiled";
/// Never read or written since 0.7.0. Only looked at to explain why a
/// box upgraded from 0.5.x has no bundle.
inline constexpr const char* kLegacyBundleDir = "/usr/share/f/compiled";

/// Which bundle root a process should use, and why.
struct BundleDirChoice {
  std::string dir;
  /// Non-empty when bundles were found only at the legacy path: the
  /// sentence to log. `dir` is still the new location.
  std::string warning;
};

/// Whether `<dir>/current` exists, as a symlink or otherwise.
inline auto HasCurrent(const std::string& dir) -> bool {
  std::error_code ec;
  return std::filesystem::exists(
             std::filesystem::path(dir) / "current", ec) ||
         std::filesystem::is_symlink(
             std::filesystem::path(dir) / "current", ec);
}

/// Pick the bundle root.
///
/// An explicit choice (a flag, a config key) always wins, even when
/// nothing is there: whoever named a directory meant it. With no
/// explicit choice it is kBundleDir. The old path is never used -- 0.6.0
/// was the last release that read it -- but a box whose only bundles
/// are still there is told exactly how to move them, since fd will now
/// refuse to start for want of a `current`.
///
/// @param explicit_dir  the directory named by the operator, or empty
/// @param has_current   injectable for tests; HasCurrent by default
inline auto ChooseBundleDir(
    const std::string& explicit_dir,
    const std::function<bool(const std::string&)>& has_current =
        HasCurrent) -> BundleDirChoice {
  if (!explicit_dir.empty()) return {explicit_dir, ""};
  if (!has_current(kBundleDir) && has_current(kLegacyBundleDir)) {
    return {kBundleDir,
            std::string("bundles are only under ") + kLegacyBundleDir +
                ", which this release no longer reads (0.6.0 was the "
                "last). Move them: mv " + kLegacyBundleDir + "/* " +
                kBundleDir + "/ and remove watch.compiled_dir from "
                "/etc/f/fd.yaml if it names the old path."};
  }
  return {kBundleDir, ""};
}

}  // namespace f

#endif  // INCLUDE_F_PATHS_H_
