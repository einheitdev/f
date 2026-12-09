/// @file log_command.cc
/// @brief `show log`, `logs` and `log explore` at the shell. See
/// log_command.h.

#include "adapters/fw/log_command.h"

#include <signal.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <ctime>
#include <format>
#include <iostream>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#include "adapters/fw/log_explorer.h"
#include "adapters/fw/time_range.h"
#include "einheit/cli/audit.h"
#include "einheit/cli/render/line_marks.h"
#include "einheit/cli/render/table.h"
#include "einheit/cli/render/theme.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace cli = einheit::cli;
namespace proto = einheit::cli::protocol;
namespace render = einheit::cli::render;

/// Where Ctrl-C lands while a log is followed.
std::atomic<bool>* g_log_stop = nullptr;

/// Ctrl-C ends the follow and not the shell: routed to a flag for the
/// duration, and the shell's own disposition put back afterwards.
class ScopedInterrupt {
 public:
  explicit ScopedInterrupt(std::atomic<bool>* stop) {
    g_log_stop = stop;
    struct sigaction act {};
    act.sa_handler = [](int) {
      if (g_log_stop != nullptr) g_log_stop->store(true);
    };
    act.sa_flags = 0;
    ::sigaction(SIGINT, &act, &prev_);
  }
  ~ScopedInterrupt() {
    ::sigaction(SIGINT, &prev_, nullptr);
    g_log_stop = nullptr;
  }
  ScopedInterrupt(const ScopedInterrupt&) = delete;
  auto operator=(const ScopedInterrupt&) -> ScopedInterrupt& = delete;

 private:
  struct sigaction prev_ {};
};

auto SystemNow() -> int64_t {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

auto SessionTheme(const cli::shell::Shell& s) -> render::Theme {
  return s.theme ? *s.theme : render::PickTheme(s.caps);
}

auto Refuse(const cli::shell::Shell& s, const std::string& code,
            const std::string& message, const std::string& hint) -> int {
  render::Renderer r(std::cerr, s.caps,
                     s.format.value_or(render::OutputFormat::Table),
                     SessionTheme(s));
  render::RenderError(code, message, hint, r);
  return 1;
}

auto IsJson(const cli::shell::Shell& s) -> bool {
  const auto f = s.format.value_or(render::OutputFormat::Table);
  return f == render::OutputFormat::Json || f == render::OutputFormat::Yaml;
}

// Said once on stderr, dim: where the lines came from when it was not
// f-confd.
auto SayNote(const json& answer,
             const LogStyle& style) -> void {
  if (!answer.is_object() || !answer.contains("note")) return;
  const auto note = answer.value("note", std::string());
  if (note.empty()) return;
  const auto dim = style.theme ? render::FgAnsi(style.theme->dim) : "";
  std::cerr << std::format("{}  {}{}\n", dim, note,
                           dim.empty() ? "" : "\x1b[0m");
}

}  // namespace

auto DefaultLogTimeParser() -> TimePointParser {
  return LogTimePoint;
}

auto BoxZoneOffset(int64_t now) -> int64_t {
  return BoxZone(now).offset_s;
}

auto TransportJournal(cli::transport::Transport& tx,
                      const cli::auth::CallerIdentity& caller)
    -> JournalSource {
  return [&tx, caller](const JournalFlags& flags)
             -> std::expected<json, std::string> {
    proto::Request req;
    req.id = "log";
    cli::audit::StampIdentity(caller, req.user, req.role);
    req.command = kLogJournalWire;
    req.flags = flags;
    const auto resp = tx.SendRequest(req, std::chrono::seconds(20));
    if (!resp) return std::unexpected(resp.error().message);
    if (resp->status == proto::ResponseStatus::Error) {
      return std::unexpected(resp->error ? resp->error->message
                                         : std::string("refused"));
    }
    auto j = json::parse(resp->data.begin(), resp->data.end(), nullptr,
                         false);
    if (!j.is_object()) {
      return std::unexpected("the journal's answer is not JSON");
    }
    return j;
  };
}

auto LogPipeRefusal(const cli::ParsedCommand& parsed)
    -> std::optional<std::string> {
  if (parsed.spec == nullptr || parsed.spec->wire_command != "show_log") {
    return std::nullopt;
  }
  const auto r = ParseLogArgs(parsed.args);
  if (!r || !r->follow) return std::nullopt;
  return std::string(
      "`follow` does not end, and a pipe shows what it caught when the "
      "command has ended: filter it with the command's own `grep "
      "<text>` (show log grep <text> follow)");
}

auto RunLogCommand(cli::shell::Shell& s, const cli::ParsedCommand& parsed,
                   const LogCommandEnv& env) -> std::optional<int> {
  if (parsed.spec == nullptr) return std::nullopt;
  const auto& wire = parsed.spec->wire_command;
  const bool explore = wire == kLogExploreWire;
  if (wire != "show_log" && !explore) return std::nullopt;
  // A plain `show log` is a request like any other, answered by the
  // transport and drawn by the adapter, so a pipe after it sees its
  // lines (RenderShowLog). Only what does not come back until it is
  // ended runs here.
  if (!explore) {
    const auto r = ParseLogArgs(parsed.args);
    if (!r || !r->follow) return std::nullopt;
  }
  if (!s.tx) return Refuse(s, "show_log", "no transport", "");
  // A shell that captures for a pipe while this runs (render/
  // line_marks.h) would show the capture only when it ended.
  if (cli::render::LineMarksOn()) {
    if (auto why = LogPipeRefusal(parsed)) {
      return Refuse(s, "pipe", *why, "");
    }
  }

  // The console's Logs page is an operator's and an admin's: logs
  // carry addresses and user names.
  if (!cli::RoleAllows(s.caller.role, cli::RoleGate::OperatorOrAdmin)) {
    return Refuse(s, "permission_denied",
                  "the logs are an operator's or an admin's to read",
                  "");
  }
  auto request = ParseLogArgs(parsed.args);
  if (!request) {
    return Refuse(s, "bad_argument", request.error(),
                  explore ? "log explore [<unit>...] [priority <p>] "
                            "[grep <text>] [since <t>] [until <t>] "
                            "[lines <n>]"
                          : LogUsage());
  }
  if (explore && request->follow) {
    return Refuse(s, "bad_argument",
                  "`log explore` follows new lines already", "");
  }
  const auto now = env.now ? env.now() : SystemNow();
  const auto box_zone = env.zone ? env.zone(now) : BoxZone(now);
  const auto zone = box_zone.offset_s;
  const auto parse = env.parse ? env.parse : DefaultLogTimeParser();
  const auto period = ResolveLogPeriod(*request, now, zone, parse);
  if (!period) {
    return Refuse(s, "bad_argument", period.error(), LogUsage());
  }

  const auto source = TransportJournal(*s.tx, s.caller);
  auto style = LogStyleFor(s.caps, SessionTheme(s));
  style.zone = box_zone.name;
  const bool as_json = IsJson(s);
  const EntryWriter write_entry = [&](const json& e) {
    return as_json ? LogJsonLine(e) + "\n" : FormatLogEntry(e, style);
  };
  // The filter and the period in words, then the columns.
  const auto caption = LogCaption(*request, *period, now, zone);
  const auto dim = style.theme ? render::FgAnsi(style.theme->dim) : "";
  const auto header =
      as_json ? std::string()
              : std::format(" {}{}{}\n", dim, caption,
                            dim.empty() ? "" : "\x1b[0m") +
                    FormatLogHeader(style);

  if (explore) {
    if (::isatty(STDIN_FILENO) == 0 || ::isatty(STDOUT_FILENO) == 0) {
      return Refuse(s, "no_terminal",
                    "`log explore` is full-screen and needs a terminal",
                    "`show log` prints the same lines; `show log "
                    "follow` keeps printing new ones");
    }
    auto m = NewLogExplorer(*request, *period, now, zone);
    RunLogExplorer(m, source, style, parse, zone);
    return 0;
  }

  if (request->follow) {
    std::atomic<bool> stop{false};
    ScopedInterrupt interrupt(&stop);
    if (s.caps.is_tty && !as_json) {
      std::cerr << "following; Ctrl-C ends it\n";
    }
    FollowIo io;
    bool noted = false;
    io.ask = [&](const JournalFlags& flags) {
      auto got = source(flags);
      // Where the lines come from is said once, not at every ask.
      if (got && !noted) {
        SayNote(*got, style);
        noted = got->contains("note");
      }
      return got;
    };
    io.write = [](const std::string& text) {
      std::cout << text << std::flush;
    };
    io.wait = [&](std::chrono::milliseconds total) {
      const auto until = std::chrono::steady_clock::now() + total;
      while (!stop.load() && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
      }
      return stop.load();
    };
    io.started_s = now;
    const auto r = FollowLog(*request, *period, io, write_entry, header);
    if (!r) return Refuse(s, "journal", r.error(), "");
    return 0;
  }

  return 0;
}

}  // namespace einheit::adapters::fw
