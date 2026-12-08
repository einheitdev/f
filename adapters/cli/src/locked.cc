/// @file locked.cc
/// @brief What `einheit-f --locked` refuses. See locked.h.

#include "adapters/fw/locked.h"

#include <format>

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
  if (command == "edit" || command == "set_editor") {
    return std::string(
        "there is no editor in this terminal: an editor is a shell to "
        "whoever knows its escape. Change the policy with `set rule` "
        "and its siblings here, or in the console's Policy, Editor");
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
  return std::nullopt;
}

}  // namespace einheit::adapters::fw
