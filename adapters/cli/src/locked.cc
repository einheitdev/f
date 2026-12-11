/// @file locked.cc
/// @brief What `einheit-f --locked` refuses. See locked.h.

#include "adapters/fw/locked.h"

#include <format>

#include "f/policy/files.h"

namespace einheit::adapters::fw {

auto IsPlainFileName(std::string_view name) -> bool {
  if (name.empty() || name.size() > 64 || name.front() == '.') {
    return false;
  }
  for (const char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                    c == '-';
    if (!ok) return false;
  }
  return true;
}

auto LockedRefusal(std::string_view command,
                   const std::vector<std::string>& args)
    -> std::optional<std::string> {
  // `edit` runs (in a sandbox, policy_editor.h), but on a policy file
  // only: root reads the file it is given into the editor's copy, so a
  // path elsewhere (`edit /etc/shadow`, `edit ui-users`) would be a
  // way to read any file root may.
  if (command == "edit" && !args.empty()) {
    const auto& a = args[0];
    const bool word = ::f::policy::IsZoneName(a) || a == "main";
    if (!word && !::f::policy::IsPolicyFileName(a)) {
      return std::format(
          "'{}' is not a policy file: in this terminal `edit` opens "
          "`main`, a zone's file or a policy file by its path in the "
          "policy (`show files`), never a path elsewhere",
          a.size() > 80 ? a.substr(0, 80) + "..." : a);
    }
  }
  if (command == "load_config") {
    return std::string(
        "this terminal reads no file named on its command line: a "
        "backup is put back in the console's Settings, Backup");
  }
  if (command == "ui_certificate_set") {
    return std::string(
        "this terminal reads no file named on its command line: the "
        "console's own certificate is replaced in Settings");
  }
  if (command == "new_file" || command == "rename_file" ||
      command == "delete_file") {
    for (const auto& a : args) {
      if (!IsPlainFileName(a)) {
        return std::format(
            "'{}' is not a plain file name: in this terminal a policy "
            "file is named, never given as a path",
            a.size() > 80 ? a.substr(0, 80) + "..." : a);
      }
    }
  }
  // A file of the policy directory, by its path in it: what fd writes
  // is held to the same rules, and to that directory.
  if (command == "policy_file_add" || command == "policy_file_rename" ||
      command == "policy_file_remove") {
    for (const auto& a : args) {
      if (const auto why = ::f::policy::PathError(a); !why.empty()) {
        return std::format(
            "'{}' is not a policy file's path: {}",
            a.size() > 80 ? a.substr(0, 80) + "..." : a, why);
      }
    }
  }
  return std::nullopt;
}

}  // namespace einheit::adapters::fw
