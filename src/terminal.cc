/// @file terminal.cc
/// @brief f-terminal: einheit-f on a pseudo-terminal, for the web
/// console's user. See terminal.h.

#include "f/terminal.h"

#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <pwd.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <format>
#include <fstream>
#include <sstream>

#include <nlohmann/json.hpp>

namespace f::terminal {
namespace {

using nlohmann::json;
using Clock = std::chrono::steady_clock;

// The longest request line, and how long the console has to send it.
constexpr std::size_t kMostLine = 4096;
constexpr int kAskMs = 5000;

auto IsUserName(std::string_view s) -> bool {
  if (s.empty() || s.size() > 32) return false;
  const char first = s.front();
  if (!((first >= 'a' && first <= 'z') || first == '_')) return false;
  for (const char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                    c == '_' || c == '.' || c == '-';
    if (!ok) return false;
  }
  return true;
}

auto RoleRank(std::string_view r) -> int {
  if (r == "admin") return 2;
  if (r == "operator") return 1;
  return 0;
}

// Send a reply line, with `fd` attached when it is not -1.
auto Reply(int conn, const json& j, int fd) -> bool {
  const auto text = j.dump() + "\n";
  iovec iov{const_cast<char*>(text.data()), text.size()};
  msghdr msg{};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
  if (fd >= 0) {
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    cmsghdr* c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(c), &fd, sizeof(int));
  }
  return sendmsg(conn, &msg, MSG_NOSIGNAL) ==
         static_cast<ssize_t>(text.size());
}

auto Refuse(int conn, const std::string& why,
            const std::function<void(const std::string&)>& log) -> int {
  log("refused: " + why);
  Reply(conn, {{"ok", false}, {"error", why}}, -1);
  return 1;
}

// One line from `conn`, within `ms`.
auto ReadLine(int conn, int ms) -> std::expected<std::string, std::string> {
  std::string line;
  const auto deadline = Clock::now() + std::chrono::milliseconds(ms);
  while (true) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - Clock::now());
    if (left.count() <= 0) {
      return std::unexpected(std::string("no request in time"));
    }
    pollfd p{conn, POLLIN, 0};
    if (poll(&p, 1, static_cast<int>(left.count())) <= 0) continue;
    char buf[512];
    const auto n = read(conn, buf, sizeof(buf));
    if (n <= 0) return std::unexpected(std::string("the console went away"));
    line.append(buf, static_cast<std::size_t>(n));
    const auto nl = line.find('\n');
    if (nl != std::string::npos) return line.substr(0, nl);
    if (line.size() > kMostLine) {
      return std::unexpected(std::string("the request is too long"));
    }
  }
}

auto ConsoleUid(const std::string& name) -> long long {
  std::vector<char> buf(4096);
  passwd pw{};
  passwd* found = nullptr;
  if (getpwnam_r(name.c_str(), &pw, buf.data(), buf.size(), &found) != 0 ||
      found == nullptr) {
    return -1;
  }
  return static_cast<long long>(found->pw_uid);
}

auto ReadFile(const std::string& path) -> std::string {
  std::ifstream f(path);
  std::stringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

}  // namespace

auto ParseAsk(std::string_view line)
    -> std::expected<TerminalAsk, std::string> {
  if (line.size() > kMostLine) {
    return std::unexpected(std::string("the request is too long"));
  }
  const auto j = json::parse(line, nullptr, false);
  if (!j.is_object()) {
    return std::unexpected(std::string("the request is not a JSON object"));
  }
  TerminalAsk a;
  const auto text = [&j](const char* key) -> std::string {
    const auto it = j.find(key);
    return it != j.end() && it->is_string() ? it->get<std::string>()
                                            : std::string();
  };
  a.user = text("user");
  if (!IsUserName(a.user)) {
    return std::unexpected(std::string("the user is not an account name"));
  }
  a.role = text("role");
  if (a.role != "admin" && a.role != "operator") {
    return std::unexpected(std::format(
        "role '{}': the terminal is an operator's or an admin's",
        a.role.substr(0, 20)));
  }
  const auto number = [&j](const char* key, int low, int most,
                           int fallback) -> std::expected<int, std::string> {
    const auto it = j.find(key);
    if (it == j.end()) return fallback;
    if (!it->is_number_integer()) {
      return std::unexpected(std::format("{} is not a whole number", key));
    }
    const auto v = it->get<long long>();
    if (v < low || v > most) {
      return std::unexpected(
          std::format("{} is not from {} to {}", key, low, most));
    }
    return static_cast<int>(v);
  };
  const auto cols = number("cols", 20, 500, 80);
  if (!cols) return std::unexpected(cols.error());
  const auto rows = number("rows", 5, 300, 24);
  if (!rows) return std::unexpected(rows.error());
  a.cols = *cols;
  a.rows = *rows;
  a.from = text("from");
  if (a.from.size() > 64 ||
      std::any_of(a.from.begin(), a.from.end(), [](char c) {
        return static_cast<unsigned char>(c) < 0x20 ||
               static_cast<unsigned char>(c) >= 0x7f;
      })) {
    return std::unexpected(std::string("the address it came from is not one"));
  }
  return a;
}

auto PeerMayAsk(uid_t peer_uid, long long console_uid) -> bool {
  return peer_uid == 0 ||
         (console_uid >= 0 &&
          static_cast<long long>(peer_uid) == console_uid);
}

auto RoleRefusal(std::string_view asked, std::string_view account_role)
    -> std::optional<std::string> {
  if (account_role.empty()) {
    return std::string("there is no such account of the console");
  }
  if (RoleRank(asked) == 0) {
    return std::string("the terminal is an operator's or an admin's");
  }
  if (RoleRank(account_role) < RoleRank(asked)) {
    return std::format("the account is an {}'s, not an {}'s",
                       std::string(account_role), std::string(asked));
  }
  return std::nullopt;
}

auto AccountRole(std::string_view users_text, std::string_view user)
    -> std::string {
  std::istringstream in{std::string(users_text)};
  std::string line;
  while (std::getline(in, line)) {
    if (line.empty() || line.front() == '#') continue;
    const auto a = line.find(':');
    if (a == std::string::npos) continue;
    const auto b = line.find(':', a + 1);
    if (b == std::string::npos) continue;
    if (std::string_view(line).substr(0, a) != user) continue;
    const auto role = line.substr(a + 1, b - a - 1);
    return role == "admin" || role == "operator" || role == "viewer"
               ? role
               : std::string();
  }
  return {};
}

auto ChildEnvironment(const TerminalAsk& ask) -> std::vector<std::string> {
  return {"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
          "TERM=xterm-256color",
          "LANG=C.UTF-8",
          "HOME=/nonexistent",
          std::format("COLUMNS={}", ask.cols),
          std::format("LINES={}", ask.rows),
          "EINHEIT_USER=" + ask.user,
          "EINHEIT_ROLE=" + ask.role,
          "EINHEIT_TERMINAL=web"};
}

auto ChildArgv(const TerminalConfig& cfg) -> std::vector<std::string> {
  std::vector<std::string> argv = {cfg.cli};
  argv.insert(argv.end(), cfg.cli_args.begin(), cfg.cli_args.end());
  return argv;
}

auto Serve(int conn, const TerminalConfig& cfg,
           const std::function<void(const std::string&)>& log) -> int {
  ucred peer{};
  socklen_t len = sizeof(peer);
  if (getsockopt(conn, SOL_SOCKET, SO_PEERCRED, &peer, &len) != 0) {
    return Refuse(conn, "the peer cannot be told", log);
  }
  if (!PeerMayAsk(peer.uid, ConsoleUid(cfg.console_user))) {
    return Refuse(conn,
                  std::format("uid {} is not the console's account ({})",
                              peer.uid, cfg.console_user),
                  log);
  }
  const auto line = ReadLine(conn, kAskMs);
  if (!line) return Refuse(conn, line.error(), log);
  const auto ask = ParseAsk(*line);
  if (!ask) return Refuse(conn, ask.error(), log);
  const auto features = ::f::sysconfig::LoadFeatures(cfg.features);
  if (!features.Enabled(::f::sysconfig::Feature::kWebTerminal)) {
    return Refuse(conn,
                  features.WhyOff(::f::sysconfig::Feature::kWebTerminal),
                  log);
  }
  const auto account = AccountRole(ReadFile(cfg.users_file), ask->user);
  if (const auto why = RoleRefusal(ask->role, account)) {
    return Refuse(conn, std::format("{}: {}", ask->user, *why), log);
  }
  int master = -1;
  int slave = -1;
  winsize ws{};
  ws.ws_col = static_cast<unsigned short>(ask->cols);
  ws.ws_row = static_cast<unsigned short>(ask->rows);
  if (openpty(&master, &slave, nullptr, nullptr, &ws) != 0) {
    return Refuse(conn, std::format("no terminal: {}", std::strerror(errno)),
                  log);
  }
  termios t{};
  if (tcgetattr(slave, &t) == 0) {
    // Ctrl-Z would stop the CLI with no shell to bring it back, and
    // Ctrl-\ would end it with a core dump of a root process.
    t.c_cc[VSUSP] = _POSIX_VDISABLE;
    t.c_cc[VQUIT] = _POSIX_VDISABLE;
    tcsetattr(slave, TCSANOW, &t);
  }
  const auto argv_s = ChildArgv(cfg);
  const auto env_s = ChildEnvironment(*ask);
  std::vector<char*> argv;
  for (const auto& a : argv_s) argv.push_back(const_cast<char*>(a.c_str()));
  argv.push_back(nullptr);
  std::vector<char*> env;
  for (const auto& e : env_s) env.push_back(const_cast<char*>(e.c_str()));
  env.push_back(nullptr);
  const pid_t pid = fork();
  if (pid < 0) {
    close(master);
    close(slave);
    return Refuse(conn, "the CLI could not be started", log);
  }
  if (pid == 0) {
    // The CLI: a session of its own on the terminal, and nothing of
    // this process but the terminal.
    setsid();
    ioctl(slave, TIOCSCTTY, 0);
    dup2(slave, STDIN_FILENO);
    dup2(slave, STDOUT_FILENO);
    dup2(slave, STDERR_FILENO);
    close_range(3, ~0U, 0);
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, nullptr);
    for (int sig = 1; sig < NSIG; ++sig) signal(sig, SIG_DFL);
    execve(argv[0], argv.data(), env.data());
    _exit(127);
  }
  close(slave);
  const auto started = Clock::now();
  if (!Reply(conn, {{"ok", true}, {"pid", pid}}, master)) {
    close(master);
    kill(-pid, SIGHUP);
    kill(-pid, SIGKILL);
    waitpid(pid, nullptr, 0);
    log("the console went away before the terminal reached it");
    return 1;
  }
  close(master);
  log(std::format("session for {} ({}) from {} started, pid {}",
                  ask->user, ask->role,
                  ask->from.empty() ? "?" : ask->from, pid));
  std::string why = "the CLI ended";
  int status = 0;
  bool ended = false;
  bool hung_up = false;
  auto kill_at = Clock::time_point::max();
  while (!ended) {
    const pid_t got = waitpid(pid, &status, WNOHANG | WUNTRACED);
    if (got == pid && WIFSTOPPED(status)) {
      // The CLI's line editor stops itself on Ctrl-Z (raise(SIGSTOP),
      // which nothing can ignore), and there is no shell here to bring
      // it back: it is continued at once.
      kill(pid, SIGCONT);
      log("the CLI stopped itself (Ctrl-Z) and was continued");
      continue;
    }
    if (got == pid) {
      ended = true;
      break;
    }
    const auto now = Clock::now();
    if (!hung_up &&
        now - started >= std::chrono::seconds(cfg.most_seconds)) {
      why = std::format("its {} hours were up", cfg.most_seconds / 3600);
      kill(-pid, SIGHUP);
      hung_up = true;
      kill_at = now + std::chrono::seconds(2);
    }
    if (now >= kill_at) {
      kill(-pid, SIGKILL);
      kill_at = Clock::time_point::max();
    }
    pollfd p{conn, POLLIN | POLLRDHUP, 0};
    if (poll(&p, 1, 200) > 0 && !hung_up) {
      char buf[64];
      const auto n = recv(conn, buf, sizeof(buf), MSG_DONTWAIT);
      if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR) ||
          (p.revents & (POLLHUP | POLLRDHUP | POLLERR)) != 0) {
        why = "the console closed it";
        kill(-pid, SIGHUP);
        hung_up = true;
        kill_at = Clock::now() + std::chrono::seconds(2);
      }
    }
  }
  // Whatever the CLI left in its session goes with it.
  kill(-pid, SIGKILL);
  const auto took = std::chrono::duration_cast<std::chrono::seconds>(
      Clock::now() - started);
  Reply(conn,
        {{"ended", WIFEXITED(status) ? WEXITSTATUS(status) : -1},
         {"why", why}},
        -1);
  log(std::format("session for {} ({}) ended after {}s: {}", ask->user,
                  ask->role, took.count(), why));
  return 0;
}

auto Open(const std::string& socket_path, const TerminalAsk& ask)
    -> std::expected<Opened, std::string> {
  const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return std::unexpected(std::string("no socket"));
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (socket_path.size() >= sizeof(addr.sun_path)) {
    close(fd);
    return std::unexpected(std::string("the socket path is too long"));
  }
  std::memcpy(addr.sun_path, socket_path.c_str(), socket_path.size());
  if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    const int e = errno;
    close(fd);
    return std::unexpected(std::format(
        "f-terminal does not answer at {}: {}", socket_path,
        std::strerror(e)));
  }
  const json j = {{"user", ask.user}, {"role", ask.role},
                  {"cols", ask.cols}, {"rows", ask.rows},
                  {"from", ask.from}};
  const auto line = j.dump() + "\n";
  if (send(fd, line.data(), line.size(), MSG_NOSIGNAL) !=
      static_cast<ssize_t>(line.size())) {
    close(fd);
    return std::unexpected(std::string("f-terminal went away"));
  }
  pollfd p{fd, POLLIN, 0};
  if (poll(&p, 1, 10000) <= 0) {
    close(fd);
    return std::unexpected(std::string("f-terminal did not answer"));
  }
  char buf[1024] = {};
  iovec iov{buf, sizeof(buf) - 1};
  alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
  msghdr msg{};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof(control);
  const auto n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
  if (n <= 0) {
    close(fd);
    return std::unexpected(std::string("f-terminal said nothing"));
  }
  int master = -1;
  for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr;
       c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
      std::memcpy(&master, CMSG_DATA(c), sizeof(int));
    }
  }
  std::string text(buf, static_cast<std::size_t>(n));
  text = text.substr(0, text.find('\n'));
  const auto reply = json::parse(text, nullptr, false);
  if (!reply.is_object() || !reply.value("ok", false) || master < 0) {
    if (master >= 0) close(master);
    close(fd);
    return std::unexpected(
        reply.is_object() ? reply.value("error", std::string("refused"))
                          : std::string("f-terminal's answer is not one"));
  }
  return Opened{fd, master, reply.value("pid", 0LL)};
}

}  // namespace f::terminal
