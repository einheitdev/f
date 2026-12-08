/// @file f_terminal.cc
/// @brief f-terminal: einheit-f on a pseudo-terminal for the web
/// console. See include/f/terminal.h.
///
///   f-terminal serve            one connection, on standard input, as
///                               systemd's f-terminal.socket hands it
///                               (Accept=yes)
///   f-terminal listen PATH      listen on PATH (0660, group f-control)
///                               and serve each connection in a
///                               process of its own: for a box without
///                               systemd, a container under test

#include <grp.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <CLI/CLI.hpp>

#include "f/terminal.h"

namespace {

auto Log(const std::string& line) -> void {
  std::fprintf(stderr, "f-terminal: %s\n", line.c_str());
  std::fflush(stderr);
}

auto Listen(const std::string& path, const std::string& group,
            const f::terminal::TerminalConfig& cfg) -> int {
  const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (fd < 0 || path.size() >= sizeof(addr.sun_path)) {
    Log("no socket");
    return 1;
  }
  std::memcpy(addr.sun_path, path.c_str(), path.size());
  unlink(path.c_str());
  const auto old = umask(0177);
  if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      listen(fd, 8) != 0) {
    umask(old);
    Log(std::string("cannot listen on ") + path + ": " +
        std::strerror(errno));
    return 1;
  }
  umask(old);
  if (!group.empty()) {
    std::vector<char> buf(4096);
    struct group gr {};
    struct group* g = nullptr;
    if (getgrnam_r(group.c_str(), &gr, buf.data(), buf.size(), &g) != 0 ||
        g == nullptr || chown(path.c_str(), 0, g->gr_gid) != 0 ||
        chmod(path.c_str(), 0660) != 0) {
      Log("cannot give the socket to the group " + group);
      return 1;
    }
  }
  Log("listening on " + path);
  // Finished sessions are reaped here; each one waits for its own CLI.
  struct sigaction sa {};
  sa.sa_handler = SIG_IGN;
  sa.sa_flags = SA_NOCLDWAIT;
  sigaction(SIGCHLD, &sa, nullptr);
  while (true) {
    const int conn = accept4(fd, nullptr, nullptr, SOCK_CLOEXEC);
    if (conn < 0) continue;
    const pid_t pid = fork();
    if (pid == 0) {
      close(fd);
      struct sigaction dfl {};
      dfl.sa_handler = SIG_DFL;
      sigaction(SIGCHLD, &dfl, nullptr);
      _exit(f::terminal::Serve(conn, cfg, Log));
    }
    close(conn);
  }
}

}  // namespace

auto main(int argc, char** argv) -> int {
  CLI::App app{"f-terminal: einheit-f on a terminal for the web console"};
  f::terminal::TerminalConfig cfg;
  std::string listen_path;
  std::string group = "f-control";
  app.add_option("--cli", cfg.cli, "The CLI to run (a full path)");
  app.add_option("--users-file", cfg.users_file, "The console's accounts");
  app.add_option("--console-user", cfg.console_user,
                 "The account the console runs as");
  app.add_option("--features", cfg.features.etc,
                 "This box's feature switches");
  app.add_option("--most-seconds", cfg.most_seconds,
                 "A session's longest life")
      ->check(CLI::Range(60, 7 * 24 * 3600));
  auto* serve = app.add_subcommand(
      "serve", "Serve the connection on standard input (systemd)");
  auto* listen = app.add_subcommand(
      "listen", "Listen on a socket and serve each connection");
  listen->add_option("path", listen_path, "The socket")->required();
  listen->add_option("--group", group, "The group given the socket");
  app.require_subcommand(1);
  CLI11_PARSE(app, argc, argv);
  if (cfg.cli.empty() || cfg.cli.front() != '/') {
    Log("--cli is a full path");
    return 2;
  }
  if (*serve) return f::terminal::Serve(STDIN_FILENO, cfg, Log);
  return Listen(listen_path, group, cfg);
}
