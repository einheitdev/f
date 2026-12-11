/// @file terminal_sessions.cc
/// @brief The console's terminal sessions. See terminal_sessions.h.

#include "adapters/fw/terminal_sessions.h"

#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <format>
#include <random>
#include <thread>
#include <utility>
#include <vector>

namespace einheit::adapters::fw {
namespace {

using nlohmann::json;
using Clock = std::chrono::steady_clock;

auto RandomId() -> std::string {
  std::random_device rd;
  return std::format("{:08x}{:08x}", rd(), rd());
}

auto Now() -> std::int64_t {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace

struct TerminalSessions::Session {
  std::string id;
  TerminalCaller who;
  int conn = -1;
  int master = -1;
  long long pid = 0;
  std::int64_t started = 0;
  std::mutex mu;
  Clock::time_point last_input;
  Clock::time_point ended_at;
  // What the terminal printed: `ring` holds the bytes from offset
  // `base` on.
  std::string ring;
  std::uint64_t base = 0;
  bool ended = false;
  bool closing = false;
  std::string why;
  std::map<std::uint64_t, Sink> sinks;
  std::thread reader;
};

TerminalSessions::TerminalSessions(TerminalLimits limits,
                                   TerminalOpener opener, Log log)
    : limits_(limits), opener_(std::move(opener)), log_(std::move(log)) {}

TerminalSessions::~TerminalSessions() {
  std::vector<std::shared_ptr<Session>> all;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [id, s] : sessions_) all.push_back(s);
    handles_.clear();
  }
  for (auto& s : all) {
    {
      std::lock_guard<std::mutex> lk(s->mu);
      s->closing = true;
      s->sinks.clear();
      if (s->conn >= 0) shutdown(s->conn, SHUT_RDWR);
    }
    if (s->reader.joinable()) s->reader.join();
  }
}

auto TerminalSessions::Forget() -> void {
  // Called with mu_ held: ended sessions nobody was told about in time
  // go, with their threads.
  const auto now = Clock::now();
  for (auto it = sessions_.begin(); it != sessions_.end();) {
    bool old = false;
    {
      std::lock_guard<std::mutex> lk(it->second->mu);
      old = it->second->ended &&
            now - it->second->ended_at > limits_.keep_ended;
    }
    if (old) {
      if (it->second->reader.joinable()) it->second->reader.join();
      for (auto h = handles_.begin(); h != handles_.end();) {
        h = h->second == it->second ? handles_.erase(h) : std::next(h);
      }
      it = sessions_.erase(it);
    } else {
      ++it;
    }
  }
}

auto TerminalSessions::Open(const TerminalCaller& who, int cols, int rows)
    -> std::expected<std::string, std::string> {
  if (who.role != "admin" && who.role != "operator") {
    return std::unexpected(
        std::string("the terminal is an operator's or an admin's"));
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    Forget();
    int box = 0;
    int mine = 0;
    for (const auto& [id, s] : sessions_) {
      std::lock_guard<std::mutex> sl(s->mu);
      if (s->ended) continue;
      ++box;
      if (s->who.user == who.user) ++mine;
    }
    if (mine >= limits_.most_user) {
      return std::unexpected(std::format(
          "{} terminals of yours are open, the most there may be: close "
          "one first",
          mine));
    }
    if (box >= limits_.most_box) {
      return std::unexpected(std::format(
          "{} terminals are open on this box, the most there may be",
          box));
    }
  }
  ::f::terminal::TerminalAsk ask;
  ask.user = who.user;
  ask.role = who.role;
  ask.cols = std::clamp(cols, 20, 500);
  ask.rows = std::clamp(rows, 5, 300);
  ask.from = who.from;
  auto opened = opener_(ask);
  if (!opened) return std::unexpected(opened.error());
  auto s = std::make_shared<Session>();
  s->who = who;
  s->conn = opened->conn;
  s->master = opened->master;
  s->pid = opened->pid;
  s->started = Now();
  s->last_input = Clock::now();
  fcntl(s->master, F_SETFL, fcntl(s->master, F_GETFL) | O_NONBLOCK);
  {
    std::lock_guard<std::mutex> lk(mu_);
    do {
      s->id = RandomId();
    } while (sessions_.contains(s->id));
    sessions_[s->id] = s;
  }
  if (log_) {
    log_({{"event", "opened"}, {"id", s->id}, {"user", who.user},
          {"role", who.role}, {"from", who.from}, {"pid", s->pid}});
  }
  s->reader = std::thread([this, s] { Reader(s); });
  return s->id;
}

auto TerminalSessions::End(Session& s, const std::string& why) -> void {
  // Called with s.mu held.
  if (s.ended) return;
  s.ended = true;
  s.ended_at = Clock::now();
  s.why = why;
  TerminalOut out;
  out.ended = true;
  out.why = why;
  out.offset = s.base + s.ring.size();
  for (auto& [h, sink] : s.sinks) sink(out);
}

auto TerminalSessions::Reader(std::shared_ptr<Session> s) -> void {
  std::string why = "the CLI ended";
  std::string line;
  while (true) {
    {
      std::lock_guard<std::mutex> lk(s->mu);
      if (s->closing) {
        why = s->why.empty() ? std::string("closed") : s->why;
        break;
      }
      if (Clock::now() - s->last_input > limits_.idle) {
        why = std::format("nobody typed in it for {} minutes",
                          limits_.idle.count() / 60);
        break;
      }
    }
    pollfd p[2] = {{s->master, POLLIN, 0}, {s->conn, POLLIN, 0}};
    if (poll(p, 2, 500) <= 0) continue;
    if ((p[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
      char buf[16384];
      const auto n = read(s->master, buf, sizeof(buf));
      if (n > 0) {
        std::lock_guard<std::mutex> lk(s->mu);
        TerminalOut out;
        out.offset = s->base + s->ring.size();
        out.bytes.assign(buf, static_cast<std::size_t>(n));
        s->ring += out.bytes;
        if (s->ring.size() > limits_.scrollback) {
          const auto drop = s->ring.size() - limits_.scrollback;
          s->ring.erase(0, drop);
          s->base += drop;
        }
        for (auto& [h, sink] : s->sinks) sink(out);
      } else if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
        break;
      }
    }
    if ((p[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
      char buf[512];
      const auto n = read(s->conn, buf, sizeof(buf));
      if (n <= 0) {
        std::lock_guard<std::mutex> lk(s->mu);
        // A close of ours shuts the connection down first.
        why = s->closing && !s->why.empty() ? s->why
                                            : "f-terminal went away";
        break;
      }
      line.append(buf, static_cast<std::size_t>(n));
      const auto nl = line.find('\n');
      if (nl != std::string::npos) {
        const auto j = json::parse(line.substr(0, nl), nullptr, false);
        if (j.is_object() && j.contains("why")) {
          why = j.value("why", why);
        }
        line.erase(0, nl + 1);
      }
    }
  }
  int ms = 0;
  // What the CLI printed last, before the session is said to be over.
  while (ms < 200) {
    char buf[16384];
    const auto n = read(s->master, buf, sizeof(buf));
    if (n <= 0) break;
    std::lock_guard<std::mutex> lk(s->mu);
    TerminalOut out;
    out.offset = s->base + s->ring.size();
    out.bytes.assign(buf, static_cast<std::size_t>(n));
    s->ring += out.bytes;
    for (auto& [h, sink] : s->sinks) sink(out);
    ms += 10;
  }
  {
    std::lock_guard<std::mutex> lk(s->mu);
    // Closing the connection is what ends the CLI (f-terminal hangs it
    // up); the terminal goes with it.
    if (s->conn >= 0) close(s->conn);
    if (s->master >= 0) close(s->master);
    s->conn = -1;
    s->master = -1;
    // A close of ours names why, even when the terminal's hang-up was
    // read before the loop saw `closing`.
    if (s->closing && !s->why.empty()) why = s->why;
    End(*s, why);
  }
  if (log_) {
    log_({{"event", "ended"},
          {"id", s->id},
          {"user", s->who.user},
          {"role", s->who.role},
          {"from", s->who.from},
          {"seconds", Now() - s->started},
          {"why", why}});
  }
}

auto TerminalSessions::Find(const std::string& id, const std::string& user)
    -> std::shared_ptr<Session> {
  std::lock_guard<std::mutex> lk(mu_);
  const auto it = sessions_.find(id);
  if (it == sessions_.end() || it->second->who.user != user) return nullptr;
  return it->second;
}

auto TerminalSessions::Attach(const std::string& id, const std::string& user,
                              std::uint64_t from, Sink sink)
    -> std::expected<std::uint64_t, std::string> {
  const auto s = Find(id, user);
  if (!s) {
    return std::unexpected(
        std::string("there is no such terminal of yours"));
  }
  std::lock_guard<std::mutex> lk(s->mu);
  const auto at = std::max(from, s->base);
  if (at < s->base + s->ring.size()) {
    TerminalOut out;
    out.offset = at;
    out.bytes = s->ring.substr(static_cast<std::size_t>(at - s->base));
    sink(out);
  }
  if (s->ended) {
    TerminalOut out;
    out.ended = true;
    out.why = s->why;
    out.offset = s->base + s->ring.size();
    sink(out);
    return 0;
  }
  std::lock_guard<std::mutex> ml(mu_);
  const auto h = next_handle_++;
  s->sinks[h] = std::move(sink);
  handles_[h] = s;
  return h;
}

auto TerminalSessions::Detach(std::uint64_t handle) -> void {
  if (handle == 0) return;
  std::shared_ptr<Session> s;
  {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = handles_.find(handle);
    if (it == handles_.end()) return;
    s = it->second;
    handles_.erase(it);
  }
  std::lock_guard<std::mutex> lk(s->mu);
  s->sinks.erase(handle);
}

auto TerminalSessions::Input(const std::string& id, const std::string& user,
                             std::string_view bytes) -> bool {
  if (bytes.size() > limits_.most_input) return false;
  const auto s = Find(id, user);
  if (!s) return false;
  std::lock_guard<std::mutex> lk(s->mu);
  if (s->ended || s->master < 0) return false;
  s->last_input = Clock::now();
  std::size_t done = 0;
  int tries = 0;
  while (done < bytes.size() && tries < 100) {
    const auto n = write(s->master, bytes.data() + done, bytes.size() - done);
    if (n > 0) {
      done += static_cast<std::size_t>(n);
    } else if (errno == EAGAIN || errno == EINTR) {
      ++tries;
      pollfd p{s->master, POLLOUT, 0};
      poll(&p, 1, 10);
    } else {
      return false;
    }
  }
  return done == bytes.size();
}

auto TerminalSessions::Resize(const std::string& id, const std::string& user,
                              int cols, int rows) -> bool {
  const auto s = Find(id, user);
  if (!s) return false;
  std::lock_guard<std::mutex> lk(s->mu);
  if (s->ended || s->master < 0) return false;
  winsize ws{};
  ws.ws_col = static_cast<unsigned short>(std::clamp(cols, 20, 500));
  ws.ws_row = static_cast<unsigned short>(std::clamp(rows, 5, 300));
  return ioctl(s->master, TIOCSWINSZ, &ws) == 0;
}

auto TerminalSessions::Close(const std::string& id, const std::string& user,
                             const std::string& why) -> bool {
  const auto s = Find(id, user);
  if (!s) return false;
  std::lock_guard<std::mutex> lk(s->mu);
  if (s->ended || s->closing) return false;
  s->closing = true;
  s->why = why;
  if (s->conn >= 0) shutdown(s->conn, SHUT_RDWR);
  return true;
}

auto TerminalSessions::List(const std::string& user) -> json {
  json out = json::array();
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& [id, s] : sessions_) {
    std::lock_guard<std::mutex> sl(s->mu);
    if (s->who.user != user) continue;
    out.push_back(
        {{"id", id},
         {"started", s->started},
         {"open", !s->ended},
         {"why", s->why},
         {"attached", s->sinks.size()},
         {"idle_s", std::chrono::duration_cast<std::chrono::seconds>(
                        Clock::now() - s->last_input)
                        .count()}});
  }
  return out;
}

auto TerminalSessions::Count() -> int {
  std::lock_guard<std::mutex> lk(mu_);
  int n = 0;
  for (const auto& [id, s] : sessions_) {
    std::lock_guard<std::mutex> sl(s->mu);
    if (!s->ended) ++n;
  }
  return n;
}

}  // namespace einheit::adapters::fw
