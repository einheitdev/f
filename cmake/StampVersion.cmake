# Regenerate f/version.h from git, at BUILD time rather than configure
# time.
#
# Configure-time stamping is the usual shortcut and it is wrong for an
# appliance: rebuild without re-running cmake and the binary reports
# the commit it was configured at, not the one it was built from. A
# version that is confidently wrong is worse than none, because the
# whole point of `show version` is for someone to decide whether the
# box in front of them has a given fix.
execute_process(
  COMMAND git rev-parse --short=12 HEAD
  WORKING_DIRECTORY ${SRC_DIR}
  OUTPUT_VARIABLE GIT_SHA
  OUTPUT_STRIP_TRAILING_WHITESPACE
  ERROR_QUIET)
if(NOT GIT_SHA)
  set(GIT_SHA "unknown")
endif()

# A dirty tree is named. A build from uncommitted work is not the
# commit it claims, and on a box that matters more than it does on a
# workstation.
execute_process(
  COMMAND git status --porcelain --untracked-files=no
  WORKING_DIRECTORY ${SRC_DIR}
  OUTPUT_VARIABLE GIT_DIRTY
  ERROR_QUIET)
if(GIT_DIRTY)
  set(GIT_SHA "${GIT_SHA}-dirty")
endif()

set(CONTENT
"/// @file version.h
/// @brief Build identity. GENERATED -- do not edit.
///
/// Regenerated on every build, not at configure time: a binary that
/// reports the commit it was configured at is a binary that lies
/// after the next rebuild.

#ifndef INCLUDE_F_VERSION_H_
#define INCLUDE_F_VERSION_H_

namespace f {

inline constexpr const char* kVersion = \"${PROJ_VERSION}\";
inline constexpr const char* kGitSha = \"${GIT_SHA}\";
inline constexpr const char* kBuildType = \"${BUILD_TYPE}\";

}  // namespace f

#endif  // INCLUDE_F_VERSION_H_
")

# Write only on change, so a rebuild does not recompile the world for
# a header whose contents are identical.
if(EXISTS ${OUT_FILE})
  file(READ ${OUT_FILE} EXISTING)
else()
  set(EXISTING "")
endif()
if(NOT EXISTING STREQUAL CONTENT)
  file(WRITE ${OUT_FILE} "${CONTENT}")
endif()
