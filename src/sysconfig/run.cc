/// @file run.cc
/// @brief Helper programs as argument vectors. See run.h.

#include "f/sysconfig/run.h"

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <sstream>

namespace f::sysconfig {

auto RunArgv(const std::vector<std::string>& argv, Output keep)
    -> std::pair<int, std::string> {
  if (argv.empty() || argv.front().empty()) return {127, ""};
  int fds[2];
  if (pipe2(fds, O_CLOEXEC) != 0) return {-1, ""};
  std::vector<char*> args;
  args.reserve(argv.size() + 1);
  for (const auto& a : argv) args.push_back(const_cast<char*>(a.c_str()));
  args.push_back(nullptr);
  const pid_t pid = fork();
  if (pid < 0) {
    close(fds[0]);
    close(fds[1]);
    return {-1, ""};
  }
  if (pid == 0) {
    const int null = open("/dev/null", O_RDWR);
    if (null >= 0) dup2(null, STDIN_FILENO);
    dup2(fds[1], STDOUT_FILENO);
    if (keep == Output::kBoth) {
      dup2(fds[1], STDERR_FILENO);
    } else if (null >= 0) {
      dup2(null, STDERR_FILENO);
    }
    execvp(args[0], args.data());
    _exit(127);
  }
  close(fds[1]);
  std::string out;
  std::array<char, 4096> buf{};
  ssize_t n = 0;
  while ((n = read(fds[0], buf.data(), buf.size())) > 0 ||
         (n < 0 && errno == EINTR)) {
    if (n > 0) out.append(buf.data(), static_cast<std::size_t>(n));
  }
  close(fds[0]);
  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }
  return {WIFEXITED(status) ? WEXITSTATUS(status) : -1, out};
}

auto FillArgv(const std::vector<std::string>& tmpl,
              const std::string& value) -> std::vector<std::string> {
  std::vector<std::string> out;
  out.reserve(tmpl.size());
  for (auto word : tmpl) {
    for (auto at = word.find("{}"); at != std::string::npos;
         at = word.find("{}", at + value.size())) {
      word.replace(at, 2, value);
    }
    out.push_back(std::move(word));
  }
  return out;
}

auto SplitWords(const std::string& line) -> std::vector<std::string> {
  std::vector<std::string> out;
  std::istringstream in(line);
  std::string w;
  while (in >> w) out.push_back(w);
  return out;
}

}  // namespace f::sysconfig
