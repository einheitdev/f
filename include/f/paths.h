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
/// Read, never written, and only when kBundleDir has no `current`.
/// Remove after the release that follows 0.5.0, the first that moved it.
inline constexpr const char* kLegacyBundleDir = "/usr/share/f/compiled";

/// Which bundle root a process should use, and why.
struct BundleDirChoice {
  std::string dir;
  /// Non-empty when the legacy path was chosen: the sentence to log.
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
/// nothing is there: whoever named a directory meant it, and quietly
/// reading another one would be a box running a policy from somewhere
/// nobody asked for. With no explicit choice, the default is used
/// unless it has no `current` and the legacy path does.
///
/// @param explicit_dir  the directory named by the operator, or empty
/// @param has_current   injectable for tests; HasCurrent by default
inline auto ChooseBundleDir(
    const std::string& explicit_dir,
    const std::function<bool(const std::string&)>& has_current =
        HasCurrent) -> BundleDirChoice {
  if (!explicit_dir.empty()) return {explicit_dir, ""};
  if (!has_current(kBundleDir) && has_current(kLegacyBundleDir)) {
    return {kLegacyBundleDir,
            std::string("bundles are still under ") + kLegacyBundleDir +
                ", which this release reads but will not write. Move "
                "them: mv " + kLegacyBundleDir + "/* " + kBundleDir +
                "/ and set watch.compiled_dir in /etc/f/fd.yaml to " +
                kBundleDir + ". The next release does not look there."};
  }
  return {kBundleDir, ""};
}

}  // namespace f

#endif  // INCLUDE_F_PATHS_H_
