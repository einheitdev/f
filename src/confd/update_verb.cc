/// @file update_verb.cc
/// @brief f-confd's `update` verb (f/confd/update_verb.h).

#include "f/confd/update_verb.h"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cctype>
#include <format>
#include <string_view>

#include <nlohmann/json.hpp>

namespace f::confd {
namespace {

namespace proto = einheit::cli::protocol;
using json = nlohmann::json;

constexpr std::array<std::string_view, 7> kActions = {
    "status", "check", "download", "apply", "confirm", "rollback",
    "channel"};

// What the most a reply may be: f-update's status with its history.
constexpr std::size_t kMostReply = 1024 * 1024;

auto Refusal(std::string code, std::string message, std::string hint = "")
    -> proto::Response {
  proto::Response r;
  r.status = proto::ResponseStatus::Error;
  r.error = proto::ResponseError{std::move(code), std::move(message),
                                 std::move(hint)};
  return r;
}

/// A Debian version: what dpkg allows, and short.
auto IsVersion(std::string_view v) -> bool {
  if (v.empty() || v.size() > 64 || !std::isdigit(
          static_cast<unsigned char>(v.front()))) {
    return false;
  }
  for (const char c : v) {
    const bool ok = std::isalnum(static_cast<unsigned char>(c)) ||
                    c == '.' || c == '+' || c == '~' || c == '-' ||
                    c == ':';
    if (!ok) return false;
  }
  return true;
}

/// A user name as the CLI and the console carry it.
auto IsUser(std::string_view u) -> bool {
  if (u.size() > 64) return false;
  for (const char c : u) {
    const bool ok = std::isalnum(static_cast<unsigned char>(c)) ||
                    c == '.' || c == '_' || c == '-' || c == '@';
    if (!ok) return false;
  }
  return true;
}

}  // namespace

auto UpdateArgv(const proto::Request& req, const std::string& tool)
    -> std::expected<std::vector<std::string>, std::string> {
  if (req.args.empty() || req.args.size() > 2) {
    return std::unexpected(
        "usage: update status|check|download|apply|confirm|rollback "
        "[<version>] | update channel stable|testing");
  }
  const auto& action = req.args[0];
  bool known = false;
  for (const auto a : kActions) known = known || action == a;
  if (!known) {
    return std::unexpected(std::format("unknown update action '{}'",
                                       action));
  }
  if (action == "status") {
    if (req.args.size() != 1) {
      return std::unexpected("`update status` takes nothing more");
    }
    return std::vector<std::string>{tool, "--json", "status"};
  }
  std::vector<std::string> argv{tool, "--json", "request", action};
  if (req.args.size() == 2) {
    const auto& word = req.args[1];
    if (action == "channel") {
      if (word != "stable" && word != "testing") {
        return std::unexpected("a channel is stable or testing");
      }
    } else if (action == "download" || action == "apply") {
      if (!IsVersion(word)) {
        return std::unexpected(std::format(
            "'{}' is not a package version", word.substr(0, 64)));
      }
    } else {
      return std::unexpected(std::format("`update {}` takes no version",
                                         action));
    }
    argv.push_back(word);
  } else if (action == "channel") {
    return std::unexpected("a channel is stable or testing");
  }
  if (!req.user.empty() && IsUser(req.user)) {
    argv.push_back("--by");
    argv.push_back(req.user);
  }
  if (const auto it = req.flags.find(kUpdateWindowFlag);
      it != req.flags.end() && !it->second.empty()) {
    if (action != "apply") {
      return std::unexpected("a window is an apply's");
    }
    const auto& w = it->second;
    if (w.size() > 3 || w.find_first_not_of("0123456789") !=
                            std::string::npos) {
      return std::unexpected("a window is a number of minutes");
    }
    argv.push_back("--window");
    argv.push_back(w);
  }
  return argv;
}

auto UpdateVerb(std::string tool, UpdateRunner run)
    -> einheit::cli::confd::ProductVerb {
  return [tool = std::move(tool),
          run = std::move(run)](const proto::Request& req) {
    const auto argv = UpdateArgv(req, tool);
    if (!argv) return Refusal("bad_request", argv.error());
    const auto [rc, out] = run(*argv);
    const auto parsed = json::parse(out, nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object()) {
      return Refusal(
          "update_failed",
          std::format("f-update answered nothing it could read (exit "
                      "{})",
                      rc),
          "journalctl -u f-confd -u f-update");
    }
    if (rc != 0 || parsed.value("ok", true) == false) {
      return Refusal("refused",
                     parsed.value("error", std::string("refused")));
    }
    proto::Response r;
    const auto body = parsed.dump();
    r.data.assign(body.begin(), body.end());
    return r;
  };
}

auto RealUpdateRunner(std::chrono::seconds timeout) -> UpdateRunner {
  return [timeout](const std::vector<std::string>& argv)
             -> std::pair<int, std::string> {
    int fds[2];
    if (::pipe2(fds, O_CLOEXEC) != 0) return {-1, ""};
    const pid_t pid = ::fork();
    if (pid < 0) {
      ::close(fds[0]);
      ::close(fds[1]);
      return {-1, ""};
    }
    if (pid == 0) {
      ::dup2(fds[1], STDOUT_FILENO);
      const int null = ::open("/dev/null", O_RDONLY);
      if (null >= 0) ::dup2(null, STDIN_FILENO);
      std::vector<char*> args;
      args.reserve(argv.size() + 1);
      for (const auto& a : argv) {
        args.push_back(const_cast<char*>(a.c_str()));
      }
      args.push_back(nullptr);
      ::execv(args[0], args.data());
      ::_exit(127);
    }
    ::close(fds[1]);
    std::string out;
    const auto end = std::chrono::steady_clock::now() + timeout;
    std::array<char, 4096> buf{};
    bool killed = false;
    while (true) {
      const auto left =
          std::chrono::duration_cast<std::chrono::milliseconds>(
              end - std::chrono::steady_clock::now());
      if (left.count() <= 0) {
        ::kill(pid, SIGKILL);
        killed = true;
        break;
      }
      pollfd p{fds[0], POLLIN, 0};
      const int n = ::poll(&p, 1, static_cast<int>(left.count()));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) continue;
      const auto got = ::read(fds[0], buf.data(), buf.size());
      if (got <= 0) break;
      if (out.size() < kMostReply) {
        out.append(buf.data(), static_cast<std::size_t>(got));
      }
    }
    ::close(fds[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    if (killed) return {124, out};
    return {WIFEXITED(status) ? WEXITSTATUS(status) : -1, out};
  };
}

}  // namespace f::confd
