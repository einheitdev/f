# Regenerate f/version.h from git, at BUILD time rather than configure
# time.
#
# Configure-time stamping is the usual shortcut and it is wrong for an
# appliance: rebuild without re-running cmake and the binary reports
# the commit it was configured at, not the one it was built from. A
# version that is confidently wrong is worse than none, because the
# whole point of `show version` is for someone to decide whether the
# box in front of them has a given fix.
#
# Three trees are stamped, not one. f is built from f, einheit-cli and
# einheit-ui source, and a fix in either framework is as much a part of
# the binary as one in f. Until 2026-11-29 only f's commit was recorded,
# so two builds of the same f commit against different framework
# commits reported the same identity.
#
# Inputs (all -D):
#   SRC_DIR, CLI_DIR, UI_DIR     the three source trees
#   CLI_ORIGIN, UI_ORIGIN        how each framework was found
#   *_SHA_OVERRIDE               a commit to stamp instead of asking git,
#                                for a tree with no .git in it
#   OUT_FILE, PROJ_VERSION, BUILD_TYPE
#   SHA_FILE                     optional: f's commit alone, in a file
#                                of its own (f-agent's f_agent_info)

# The short commit of the tree at `dir`, with `-dirty` when it has
# uncommitted changes, or `override` when one is given, or "unknown".
function(f_git_identity dir override out_var)
  if(override)
    set(${out_var} "${override}" PARENT_SCOPE)
    return()
  endif()
  if(NOT dir OR NOT EXISTS "${dir}")
    set(${out_var} "unknown" PARENT_SCOPE)
    return()
  endif()
  execute_process(
    COMMAND git rev-parse --short=12 HEAD
    WORKING_DIRECTORY ${dir}
    OUTPUT_VARIABLE sha
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET)
  if(NOT sha)
    set(${out_var} "unknown" PARENT_SCOPE)
    return()
  endif()
  # A dirty tree is named. A build from uncommitted work is not the
  # commit it claims, and on a box that matters more than it does on a
  # workstation.
  execute_process(
    COMMAND git status --porcelain --untracked-files=no
    WORKING_DIRECTORY ${dir}
    OUTPUT_VARIABLE dirty
    ERROR_QUIET)
  if(dirty)
    set(sha "${sha}-dirty")
  endif()
  set(${out_var} "${sha}" PARENT_SCOPE)
endfunction()

f_git_identity("${SRC_DIR}" "${GIT_SHA_OVERRIDE}" GIT_SHA)
f_git_identity("${CLI_DIR}" "${CLI_SHA_OVERRIDE}" CLI_SHA)
f_git_identity("${UI_DIR}" "${UI_SHA_OVERRIDE}" UI_SHA)
if(NOT CLI_ORIGIN)
  set(CLI_ORIGIN "unknown")
endif()
if(NOT UI_ORIGIN)
  set(UI_ORIGIN "unknown")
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

/// The release version, from the repository's VERSION file. fwl
/// reports the same number.
inline constexpr const char* kVersion = \"${PROJ_VERSION}\";
inline constexpr const char* kGitSha = \"${GIT_SHA}\";
inline constexpr const char* kBuildType = \"${BUILD_TYPE}\";
/// The einheit-cli and einheit-ui commits this binary was built from,
/// and how each was found: \"pin\" (cmake/frameworks.cmake), \"sibling\"
/// (../cli, ../ui) or \"F_CLI_DIR\"/\"F_UI_DIR\" (named explicitly).
inline constexpr const char* kCliGitSha = \"${CLI_SHA}\";
inline constexpr const char* kCliOrigin = \"${CLI_ORIGIN}\";
inline constexpr const char* kUiGitSha = \"${UI_SHA}\";
inline constexpr const char* kUiOrigin = \"${UI_ORIGIN}\";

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

# f's commit alone, for what is not C++: f-agent reads it beside its
# package (agent/f_agent/status.py, agent_git_sha). Written on change.
if(SHA_FILE)
  if(EXISTS ${SHA_FILE})
    file(READ ${SHA_FILE} EXISTING_SHA)
  else()
    set(EXISTING_SHA "")
  endif()
  if(NOT EXISTING_SHA STREQUAL "${GIT_SHA}\n")
    file(WRITE ${SHA_FILE} "${GIT_SHA}\n")
  endif()
endif()
