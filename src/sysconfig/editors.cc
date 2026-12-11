/// @file editors.cc
/// @brief The editors `edit` may run. See editors.h.

#include "f/sysconfig/editors.h"

#include <array>

namespace f::sysconfig {

namespace {

// /usr/bin on a merged-/usr Debian, which trixie is. `vim` and `vi` are
// the alternatives' links: which program answers is read from the link
// when the editor is started (policy_editor.h), because `vi` may be
// vim, nvi or BusyBox, and only vim has a restricted mode.
constexpr std::array<EditorSpec, 7> kEditors = {{
    {"nano", "/usr/bin/nano", "nano"},
    {"vim", "/usr/bin/vim", "vim"},
    {"vi", "/usr/bin/vi", "vim-tiny"},
    {"nvim", "/usr/bin/nvim", "neovim"},
    {"emacs", "/usr/bin/emacs", "emacs-nox"},
    {"mg", "/usr/bin/mg", "mg"},
    {"zile", "/usr/bin/zile", "zile"},
}};

}  // namespace

auto Editors() -> std::span<const EditorSpec> {
  return kEditors;
}

auto FindEditor(std::string_view name) -> const EditorSpec* {
  for (const auto& e : kEditors) {
    if (e.name == name) return &e;
  }
  return nullptr;
}

auto EditorNames() -> std::string {
  std::string out;
  for (const auto& e : kEditors) {
    if (!out.empty()) out += ", ";
    out += e.name;
  }
  return out;
}

}  // namespace f::sysconfig
