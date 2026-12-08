/// @file terminal_sessions.h
/// @brief The console's terminals: einheit-f sessions f-terminal runs
/// for its users (include/f/terminal.h), kept while their pages come
/// and go.
///
/// A session belongs to the user who opened it and to nobody else. It
/// outlives the page that opened it: the console keeps the terminal
/// and the last of what it printed (its scrollback), and the next page
/// attaches to it again and is given that scrollback first, so a
/// drawer that follows its user from page to page shows the same
/// terminal. It ends when its user closes it, when the CLI ends, when
/// nobody has typed in it for its idle time, or after its longest
/// life (f-terminal's). A few at a time on the box, fewer per user.
///
/// What a session is opened with is the console's word, never the
/// page's: the session's user and role are the caller's, read from
/// the session cookie on the server.

#ifndef INCLUDE_ADAPTERS_FW_TERMINAL_SESSIONS_H_
#define INCLUDE_ADAPTERS_FW_TERMINAL_SESSIONS_H_

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "f/terminal.h"

namespace einheit::adapters::fw {

/// The terminals' limits.
struct TerminalLimits {
  /// Sessions open at once on the box.
  int most_box = 8;
  /// Sessions open at once for one user.
  int most_user = 2;
  /// How long a session may go without a key typed in it.
  std::chrono::seconds idle{15 * 60};
  /// What a session keeps of what it printed, bytes.
  std::size_t scrollback = 512 * 1024;
  /// The most one message may type, bytes.
  std::size_t most_input = 64 * 1024;
  /// How long an ended session is kept for a page to be told so.
  std::chrono::seconds keep_ended{300};
};

/// Who opens a terminal: the console's word.
struct TerminalCaller {
  std::string user;
  /// `admin` or `operator`.
  std::string role;
  std::string from;
};

/// Asks f-terminal for a session (f::terminal::Open, or a test's).
using TerminalOpener = std::function<
    std::expected<::f::terminal::Opened, std::string>(
        const ::f::terminal::TerminalAsk&)>;

/// What an attached page is sent: what the terminal printed from
/// `offset` on, or that the session ended and why.
struct TerminalOut {
  /// True when this says the session ended.
  bool ended = false;
  /// The bytes, and where in the session's output they begin.
  std::string bytes;
  std::uint64_t offset = 0;
  /// Why it ended.
  std::string why;
};

/// The console's terminal sessions.
class TerminalSessions {
 public:
  /// Where an attached page's output goes. Called with the session's
  /// lock held, from any thread: it must not block and must not call
  /// back into this object.
  using Sink = std::function<void(const TerminalOut& out)>;
  /// One line for the log: a session opened or ended, with who.
  using Log = std::function<void(const nlohmann::json& event)>;

  TerminalSessions(TerminalLimits limits, TerminalOpener opener, Log log);
  ~TerminalSessions();

  TerminalSessions(const TerminalSessions&) = delete;
  auto operator=(const TerminalSessions&) -> TerminalSessions& = delete;

  /// Open a session for `who`, `cols` by `rows`, or say why not.
  /// @returns Its id.
  auto Open(const TerminalCaller& who, int cols, int rows)
      -> std::expected<std::string, std::string>;

  /// Attach a page to a session of `user`'s: it is sent what the
  /// scrollback holds from `from` on (from its start when `from` is
  /// older), then each new piece as it comes, and the end.
  /// @returns A handle for Detach, or why not.
  auto Attach(const std::string& id, const std::string& user,
              std::uint64_t from, Sink sink)
      -> std::expected<std::uint64_t, std::string>;

  /// Stop sending to a page. Safe with a handle already detached;
  /// once it returns the sink is not called again.
  auto Detach(std::uint64_t handle) -> void;

  /// Type into a session of `user`'s. False when it is not theirs, is
  /// over, or the input is too long.
  auto Input(const std::string& id, const std::string& user,
             std::string_view bytes) -> bool;

  /// The size of the page's terminal.
  auto Resize(const std::string& id, const std::string& user, int cols,
              int rows) -> bool;

  /// End a session of `user`'s.
  auto Close(const std::string& id, const std::string& user,
             const std::string& why = "closed by its user") -> bool;

  /// `user`'s sessions: `[{id, started, idle_s, open, attached}]`.
  auto List(const std::string& user) -> nlohmann::json;

  /// Sessions open on the box.
  auto Count() -> int;

 private:
  struct Session;

  auto Reader(std::shared_ptr<Session> s) -> void;
  auto End(Session& s, const std::string& why) -> void;
  auto Find(const std::string& id, const std::string& user)
      -> std::shared_ptr<Session>;
  auto Forget() -> void;

  TerminalLimits limits_;
  TerminalOpener opener_;
  Log log_;
  std::mutex mu_;
  std::map<std::string, std::shared_ptr<Session>> sessions_;
  std::map<std::uint64_t, std::shared_ptr<Session>> handles_;
  std::uint64_t next_handle_ = 1;
};

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_TERMINAL_SESSIONS_H_
