# The einheit-cli and einheit-ui frameworks: where their sources come
# from.
#
# f links both as source trees, not as installed packages. Until
# 2026-11-29 that meant `../cli` and `../ui` had to sit beside the
# checkout, at whatever commit they happened to be on. Nothing
# recorded which commits a release was built with, and a clean
# checkout did not configure at all.
#
# Now there are two sources, in this order:
#
#   1. F_CLI_DIR / F_UI_DIR, when set, and otherwise a sibling `../cli`
#      / `../ui` when one exists and F_USE_SIBLINGS is ON. This is the
#      development path: edit the framework, rebuild f.
#   2. The pin below, fetched. This is the release path, and the only
#      one the `release` preset allows (it turns F_USE_SIBLINGS off).
#
# THE PINS ARE HERE AND NOWHERE ELSE. Bump them in the same commit as
# the f change that needs the new framework, so that any f commit names
# exactly the framework commits it was built and tested against.
#
# The repository URLs are cache variables so that a mirror, or a local
# clone that holds a commit not yet pushed, can stand in:
#
#   cmake --preset release -DF_CLI_GIT_REPOSITORY=/path/to/cli

set(F_CLI_PIN c4ae7c7444d89b8fc61d92eaeea87ee1a247fab1)
set(F_CLI_PIN c4ae7c7444d89b8fc61d92eaeea87ee1a247fab1)
set(F_UI_PIN 87164b0c80e84bd7dcfa10393986d74720811457)

set(F_CLI_GIT_REPOSITORY "https://github.com/einheitdev/cli.git"
  CACHE STRING "Where to fetch einheit-cli from when it is not local")
set(F_UI_GIT_REPOSITORY "https://github.com/einheitdev/ui.git"
  CACHE STRING "Where to fetch einheit-ui from when it is not local")
set(F_CLI_DIR "" CACHE PATH
  "einheit-cli source tree. Empty: ../cli if present, else the pin")
set(F_UI_DIR "" CACHE PATH
  "einheit-ui source tree. Empty: ../ui if present, else the pin")
option(F_USE_SIBLINGS
  "Use ../cli and ../ui when they exist instead of the pinned commits"
  ON)

include(FetchContent)

# Resolve one framework to a source directory.
#
# Sets <out_var> in the caller to the directory, and <out_var>_ORIGIN
# to how it was found ("F_CLI_DIR", "sibling" or "pin"), which is
# printed and stamped so that a build says where its framework came
# from.
function(f_resolve_framework name dir_var sibling repo pin out_var)
  set(_dir "${${dir_var}}")
  set(_origin "${dir_var}")
  if(_dir)
    if(NOT EXISTS "${_dir}/CMakeLists.txt")
      message(FATAL_ERROR
        "${dir_var}=${_dir} has no CMakeLists.txt. Point it at an "
        "${name} checkout, or clear it to use the pinned commit.")
    endif()
  elseif(F_USE_SIBLINGS AND EXISTS "${sibling}/CMakeLists.txt")
    set(_dir "${sibling}")
    set(_origin "sibling")
  else()
    # A full clone rather than a shallow one: a shallow fetch cannot
    # ask for an arbitrary commit, only a branch or a tag, and the pin
    # is a commit so that nobody can move it by moving a tag.
    #
    # SOURCE_SUBDIR names a directory that does not exist, which makes
    # MakeAvailable download and stop there. The add_subdirectory is
    # done by the caller, with EXCLUDE_FROM_ALL and a binary dir of its
    # choosing, exactly as for a local tree.
    FetchContent_Declare(${name}
      GIT_REPOSITORY "${repo}"
      GIT_TAG "${pin}"
      SOURCE_SUBDIR "f-does-not-add-this"
    )
    FetchContent_MakeAvailable(${name})
    string(TOLOWER "${name}" _lc)
    set(_dir "${${_lc}_SOURCE_DIR}")
    set(_origin "pin")
  endif()
  get_filename_component(_dir "${_dir}" ABSOLUTE)
  set(${out_var} "${_dir}" PARENT_SCOPE)
  set(${out_var}_ORIGIN "${_origin}" PARENT_SCOPE)
  message(STATUS "${name}: ${_dir} (${_origin})")
endfunction()

f_resolve_framework(einheit_cli F_CLI_DIR
  "${CMAKE_CURRENT_SOURCE_DIR}/../cli"
  "${F_CLI_GIT_REPOSITORY}" "${F_CLI_PIN}" F_CLI_SOURCE_DIR)
f_resolve_framework(einheit_ui F_UI_DIR
  "${CMAKE_CURRENT_SOURCE_DIR}/../ui"
  "${F_UI_GIT_REPOSITORY}" "${F_UI_PIN}" F_UI_SOURCE_DIR)

# For deploy/f_install.py, which stages the UI's templates and assets
# from whichever tree the build used: there may be no ../ui at all.
file(WRITE ${CMAKE_BINARY_DIR}/frameworks.json
"{\"cli_dir\": \"${F_CLI_SOURCE_DIR}\", \"ui_dir\": \"${F_UI_SOURCE_DIR}\", \
\"cli_pin\": \"${F_CLI_PIN}\", \"ui_pin\": \"${F_UI_PIN}\"}\n")
