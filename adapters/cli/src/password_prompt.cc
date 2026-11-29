/// @file password_prompt.cc

#include "adapters/fw/password_prompt.h"

#include <fcntl.h>
#include <termios.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <format>
#include <string_view>

#include "einheit/ui/auth/password.h"

namespace einheit::adapters::fw {
namespace {

namespace auth = einheit::ui::auth;

auto WriteTty(int fd, std::string_view s) -> void {
  while (!s.empty()) {
    const auto n = ::write(fd, s.data(), s.size());
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return;
    s.remove_prefix(static_cast<std::size_t>(n));
  }
}

// One line from a terminal in canonical mode. EINTR is a Ctrl-C: the
// shell keeps running, and the answer is "cancelled", not a retry.
auto ReadTtyLine(int fd) -> std::expected<std::string, std::string> {
  std::string line;
  for (;;) {
    char c = 0;
    const auto n = ::read(fd, &c, 1);
    if (n < 0) {
      auth::Wipe(line);
      return std::unexpected(errno == EINTR ? std::string("cancelled")
                                            : std::string(
                                                  std::strerror(errno)));
    }
    if (n == 0) {
      if (line.empty()) return std::unexpected(std::string("no input"));
      return line;
    }
    if (c == '\n') return line;
    if (c == '\r') continue;
    if (line.size() > auth::kMaxPasswordLength) {
      auth::Wipe(line);
      return std::unexpected(std::string("password too long"));
    }
    line.push_back(c);
  }
}

// Echo off for as long as it is in scope, whatever happens.
class NoEcho {
 public:
  explicit NoEcho(int fd) : fd_(fd) {
    if (::tcgetattr(fd_, &saved_) == 0) {
      termios quiet = saved_;
      quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
      quiet.c_lflag |= ICANON | ECHONL;
      ok_ = ::tcsetattr(fd_, TCSAFLUSH, &quiet) == 0;
    }
  }
  ~NoEcho() {
    if (ok_) ::tcsetattr(fd_, TCSAFLUSH, &saved_);
  }
  NoEcho(const NoEcho&) = delete;
  auto operator=(const NoEcho&) -> NoEcho& = delete;
  auto ok() const -> bool { return ok_; }

 private:
  int fd_;
  termios saved_{};
  bool ok_ = false;
};

}  // namespace

auto ReadPasswordLine(std::FILE* in)
    -> std::expected<std::string, std::string> {
  std::string line;
  for (;;) {
    const int c = std::fgetc(in);
    if (c == EOF) {
      if (line.empty()) {
        return std::unexpected(std::string("no password on stdin"));
      }
      break;
    }
    if (c == '\n') break;
    if (line.size() > auth::kMaxPasswordLength) {
      auth::Wipe(line);
      return std::unexpected(std::string("password too long"));
    }
    line.push_back(static_cast<char>(c));
  }
  if (!line.empty() && line.back() == '\r') line.pop_back();
  return line;
}

auto PromptPasswordOnTty(int tty_fd, const std::string& who)
    -> std::expected<std::string, std::string> {
  NoEcho quiet(tty_fd);
  if (!quiet.ok()) {
    // Never fall back to reading with echo on: the password would be
    // on the screen and in any session recording.
    return std::unexpected(std::string("cannot turn terminal echo off"));
  }
  WriteTty(tty_fd, std::format("New web UI password for {}: ", who));
  auto first = ReadTtyLine(tty_fd);
  if (!first) return first;
  WriteTty(tty_fd, "Type it again: ");
  auto second = ReadTtyLine(tty_fd);
  if (!second) {
    auth::Wipe(*first);
    return second;
  }
  const bool same = *first == *second;
  auth::Wipe(*second);
  if (!same) {
    auth::Wipe(*first);
    return std::unexpected(std::string("the two passwords differ"));
  }
  return first;
}

auto ReadNewPassword(const std::string& who)
    -> std::expected<std::string, std::string> {
  if (::isatty(STDIN_FILENO) == 0) return ReadPasswordLine(stdin);
  const int fd = ::open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
  if (fd < 0) {
    return std::unexpected(
        std::format("/dev/tty: {}", std::strerror(errno)));
  }
  auto pw = PromptPasswordOnTty(fd, who);
  ::close(fd);
  return pw;
}

}  // namespace einheit::adapters::fw
