/// @file history_verb.cc
/// @brief f-confd's `history` verb (f/confd/history_verb.h).

#include "f/confd/history_verb.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <optional>
#include <cctype>
#include <filesystem>
#include <format>
#include <string_view>

#include <nlohmann/json.hpp>

namespace f::confd {
namespace {

namespace proto = einheit::cli::protocol;
using json = nlohmann::json;

auto Refusal(std::string code, std::string message) -> proto::Response {
  proto::Response r;
  r.status = proto::ResponseStatus::Error;
  r.error = proto::ResponseError{std::move(code), std::move(message), ""};
  return r;
}

auto AllOf(std::string_view s, std::string_view alphabet) -> bool {
  return s.find_first_not_of(alphabet) == std::string_view::npos;
}

auto IsRev(std::string_view rev) -> bool {
  return rev.size() >= 7 && rev.size() <= 40 &&
         AllOf(rev, "0123456789abcdef");
}

auto IsUser(std::string_view u) -> bool {
  return u.size() <= 64 &&
         AllOf(u,
               "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
               "0123456789._-@");
}

/// What f-history checks properly; here only what could be an option
/// or leave the argument: a leading dash, a space, a control byte.
auto PlainWord(std::string_view w, std::size_t most) -> bool {
  if (w.empty() || w.size() > most || w.front() == '-') return false;
  for (const char c : w) {
    if (std::iscntrl(static_cast<unsigned char>(c)) || c == ' ') {
      return false;
    }
  }
  return true;
}

auto RoleMay(std::string_view role, std::string_view action) -> bool {
  if (role.empty() || role == "admin") return true;
  return action == "status" || action == "log" || action == "show";
}

}  // namespace

auto HistoryArgv(const proto::Request& req, const std::string& tool)
    -> std::expected<std::vector<std::string>, std::string> {
  constexpr std::string_view kUsage =
      "usage: history status | log [<n>] | show <rev> | get <rev> | "
      "remote <url> | remote-clear | push";
  if (req.args.empty() || req.args.size() > 2) {
    return std::unexpected(std::string(kUsage));
  }
  const auto& action = req.args[0];
  constexpr std::array<std::string_view, 7> kActions = {
      "status", "log", "show", "get", "remote", "remote-clear", "push"};
  bool known = false;
  for (const auto a : kActions) known = known || action == a;
  if (!known) {
    return std::unexpected(
        std::format("unknown history action '{}'", action.substr(0, 32)));
  }
  if (!RoleMay(req.role, action)) {
    return std::unexpected(std::format(
        "`history {}` is an admin's; you are signed in as {}", action,
        req.role));
  }
  std::vector<std::string> argv{tool, "--json"};
  if (!req.user.empty() && IsUser(req.user)) {
    argv.push_back("--by");
    argv.push_back(req.user);
  }
  const bool word = action == "show" || action == "get" ||
                    action == "remote";
  if (word && req.args.size() != 2) {
    return std::unexpected(std::string(kUsage));
  }
  if (!word && action != "log" && req.args.size() != 1) {
    return std::unexpected(std::string(kUsage));
  }
  if (action == "status") {
    argv.push_back("status");
  } else if (action == "log") {
    argv.push_back("log");
    if (req.args.size() == 2) {
      const auto& n = req.args[1];
      if (n.empty() || n.size() > 3 || !AllOf(n, "0123456789")) {
        return std::unexpected("how many commits: a number");
      }
      argv.insert(argv.end(), {"--limit", n});
    }
  } else if (action == "show" || action == "get") {
    if (!IsRev(req.args[1])) {
      return std::unexpected(std::format("'{}' is not a commit",
                                         req.args[1].substr(0, 40)));
    }
    argv.push_back(action);
    argv.push_back(req.args[1]);
  } else if (action == "remote") {
    if (!PlainWord(req.args[1], 300)) {
      return std::unexpected("that is not a git address");
    }
    argv.push_back("remote");
    argv.push_back(req.args[1]);
    if (const auto it = req.flags.find("branch");
        it != req.flags.end() && !it->second.empty()) {
      if (!PlainWord(it->second, 100)) {
        return std::unexpected("that is not a branch name");
      }
      argv.insert(argv.end(), {"--branch", it->second});
    }
  } else if (action == "remote-clear") {
    argv.insert(argv.end(), {"remote", "--clear"});
  } else {
    argv.push_back("request-push");
  }
  return argv;
}

auto HistoryVerb(std::string tool, UpdateRunner run)
    -> einheit::cli::confd::ProductVerb {
  return [tool = std::move(tool),
          run = std::move(run)](const proto::Request& req) {
    const auto argv = HistoryArgv(req, tool);
    if (!argv) return Refusal("bad_request", argv.error());
    const auto [rc, out] = run(*argv);
    const auto parsed = json::parse(out, nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object()) {
      return Refusal("history_failed",
                     std::format("f-history answered nothing it could read "
                                 "(exit {})",
                                 rc));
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

auto HistoryNote(const std::string& user, const std::string& comment,
                 std::int64_t now_s) -> std::string {
  if (user.empty() && comment.empty()) return {};
  return json{{"at_s", now_s},
              {"kind", "system"},
              {"who", IsUser(user) ? user : std::string()},
              {"comment", comment.substr(0, 500)}}
             .dump() +
         "\n";
}

auto AppendNote(const std::string& path, const std::string& line) -> bool {
  if (line.empty()) return true;
  std::error_code ec;
  const auto dir = std::filesystem::path(path).parent_path();
  std::filesystem::create_directories(dir, ec);
  ::chmod(dir.c_str(), 0700);
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND |
                                          O_CLOEXEC, 0600);
  if (fd < 0) return false;
  const auto n = ::write(fd, line.data(), line.size());
  ::close(fd);
  return n == static_cast<ssize_t>(line.size());
}

auto HistoryNotingGuard(einheit::cli::confd::CommitGuard inner,
                        std::string notes_path,
                        std::function<std::int64_t()> now_s)
    -> einheit::cli::confd::CommitGuard {
  return [inner = std::move(inner), notes_path = std::move(notes_path),
          now_s = std::move(now_s)](
             const proto::Request& req,
             const einheit::cli::confd::CommitAsk& ask)
             -> std::optional<proto::ResponseError> {
    auto refused = inner ? inner(req, ask) : std::nullopt;
    if (refused) return refused;
    // The comment flag's name, as the system verbs define it.
    const auto it = req.flags.find("comment");
    const auto note = HistoryNote(
        req.user, it == req.flags.end() ? std::string() : it->second,
        now_s());
    (void)AppendNote(notes_path, note);
    return refused;
  };
}

}  // namespace f::confd
