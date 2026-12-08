/// @file login_shell.cc
/// @brief einheit-f as a login shell.

#include "adapters/fw/login_shell.h"

namespace einheit::adapters::fw {

auto SplitCommandLine(std::string_view line, std::string* error)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  std::string cur;
  bool in_word = false;
  char quote = 0;
  for (std::size_t i = 0; i < line.size(); ++i) {
    const char c = line[i];
    if (quote == '\'') {
      if (c == '\'') {
        quote = 0;
      } else {
        cur.push_back(c);
      }
      continue;
    }
    if (quote == '"') {
      if (c == '"') {
        quote = 0;
      } else if (c == '\\' && i + 1 < line.size() &&
                 (line[i + 1] == '"' || line[i + 1] == '\\')) {
        cur.push_back(line[++i]);
      } else {
        cur.push_back(c);
      }
      continue;
    }
    if (c == ' ' || c == '\t' || c == '\n') {
      if (in_word) out.push_back(std::move(cur));
      cur.clear();
      in_word = false;
      continue;
    }
    in_word = true;
    if (c == '\'' || c == '"') {
      quote = c;
    } else if (c == '\\' && i + 1 < line.size()) {
      cur.push_back(line[++i]);
    } else {
      cur.push_back(c);
    }
  }
  if (quote != 0) {
    if (error) *error = "a quote is not closed";
    return {};
  }
  if (in_word) out.push_back(std::move(cur));
  return out;
}

auto ReadLoginShellArgs(const std::vector<std::string>& argv)
    -> LoginShellArgs {
  LoginShellArgs out;
  out.args = argv;
  if (argv.empty()) return out;
  out.login = argv[0].starts_with("-");
  if (argv.size() >= 2 && argv[1] == "-c") {
    out.login = true;
    if (argv.size() != 3) {
      out.error = "-c takes one command line";
      return out;
    }
    auto words = SplitCommandLine(argv[2], &out.error);
    if (!out.error.empty()) return out;
    // `ssh ana@box einheit-f show status` names the CLI itself first.
    if (!words.empty() &&
        (words.front() == "einheit-f" ||
         words.front().ends_with("/einheit-f"))) {
      words.erase(words.begin());
    }
    out.args = {argv[0]};
    out.args.insert(out.args.end(), words.begin(), words.end());
  }
  return out;
}

}  // namespace einheit::adapters::fw
