/// @file log_explorer_ui.cc
/// @brief `log explore` drawn with FTXUI. Every decision is in
/// log_explorer.cc; this file draws the model and names the keys.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <format>
#include <iostream>
#include <streambuf>
#include <string_view>
#include <mutex>
#include <thread>

#include <ftxui/component/component.hpp>
#include <ftxui/component/event.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <ftxui/dom/elements.hpp>
#include <ftxui/screen/terminal.hpp>

#include "adapters/fw/log_explorer.h"

namespace einheit::adapters::fw {
namespace {

using ftxui::Element;
using ftxui::Elements;
using ftxui::Event;
namespace render = einheit::cli::render;

// Title, two rules, the status and the keys.
constexpr int kChrome = 5;
constexpr std::chrono::seconds kPoll{2};

auto Coloured(const LogStyle& style,
              ftxui::Color render::Theme::*role) -> ftxui::Decorator {
  if (!style.theme) return ftxui::nothing;
  return ftxui::color((*style.theme).*role);
}

auto Pad(std::string s, std::size_t width) -> std::string {
  std::size_t points = 0;
  for (const char c : s) {
    if ((static_cast<unsigned char>(c) & 0xC0) != 0x80) ++points;
  }
  if (points < width) s += std::string(width - points, ' ');
  return s;
}

// One line of a message for the list: its newlines shown as spaces.
auto OneLine(const std::string& message) -> std::string {
  auto s = LogPrintable(message);
  std::replace(s.begin(), s.end(), '\n', ' ');
  return s;
}

// The message with the search's matches marked.
auto Highlighted(const std::string& line, const std::string& needle,
                 const LogStyle& style) -> Element {
  const auto spans = MatchSpans(line, needle);
  if (spans.empty()) return ftxui::text(line);
  Elements parts;
  std::size_t at = 0;
  for (const auto& [b, e] : spans) {
    if (b > at) parts.push_back(ftxui::text(line.substr(at, b - at)));
    auto hit = ftxui::text(line.substr(b, e - b)) | ftxui::bold;
    hit = style.theme ? hit | ftxui::bgcolor((*style.theme).warn) |
                            ftxui::color(ftxui::Color::Black)
                      : hit | ftxui::underlined;
    parts.push_back(hit);
    at = e;
  }
  if (at < line.size()) parts.push_back(ftxui::text(line.substr(at)));
  return ftxui::hbox(std::move(parts));
}

auto Row(const LogExplorerModel& m, std::size_t i, const LogStyle& style)
    -> Element {
  const auto& e = m.entries[i];
  const int p = e.value("priority", 6);
  auto prio = ftxui::text(Pad(LogPriorityWord(p), 8));
  if (p <= 3) prio = prio | Coloured(style, &render::Theme::bad);
  if (p == 4) prio = prio | Coloured(style, &render::Theme::warn);
  if (p == 7) prio = prio | Coloured(style, &render::Theme::dim);
  // A new element each time: one element placed three times in a box
  // is drawn only where it was laid out last.
  const auto sep = [&] {
    return ftxui::text(style.unicode ? " \xe2\x94\x82 " : " | ") |
           Coloured(style, &render::Theme::border);
  };
  auto message =
      Highlighted(OneLine(e.value("message", std::string())), m.search,
                  style);
  if (p == 7) message = message | Coloured(style, &render::Theme::dim);
  auto row = ftxui::hbox({
      ftxui::text(" " + Pad(LogTime(e.value("t", int64_t{0}), style), 15)) |
          Coloured(style, &render::Theme::dim),
      sep(),
      ftxui::text(Pad(e.value("unit", std::string()), 10)),
      sep(),
      prio,
      sep(),
      message | ftxui::flex,
  });
  if (i == m.selected) row = row | ftxui::inverted;
  return row;
}

auto List(LogExplorerModel& m, const LogStyle& style) -> Element {
  Elements rows;
  if (m.entries.empty()) {
    rows.push_back(
        ftxui::text(m.error.empty()
                        ? "  no line matches; new ones appear here"
                        : "  the journal did not answer") |
        Coloured(style, &render::Theme::dim));
    return ftxui::vbox(std::move(rows));
  }
  const auto first = ExploreWindow(m);
  for (std::size_t i = first;
       i < m.entries.size() && i < first + m.page; ++i) {
    rows.push_back(Row(m, i, style));
  }
  return ftxui::vbox(std::move(rows));
}

auto Units(const LogExplorerModel& m) -> Element {
  Elements rows;
  const auto words = LogUnitWords();
  rows.push_back(ftxui::text(m.ticked.empty()
                                 ? "  none ticked: all of them"
                                 : "  only the ticked ones") |
                 ftxui::dim);
  for (std::size_t i = 0; i < words.size(); ++i) {
    const bool on = std::find(m.ticked.begin(), m.ticked.end(),
                              words[i]) != m.ticked.end();
    auto row = ftxui::text(
        std::format("  [{}] {}", on ? "x" : " ", words[i]));
    if (i == m.menu) row = row | ftxui::inverted;
    rows.push_back(row);
  }
  return ftxui::vbox(std::move(rows));
}

auto Priorities(const LogExplorerModel& m) -> Element {
  Elements rows;
  for (int p = 0; p <= 7; ++p) {
    auto row = ftxui::text(std::format(
        "  ({}) {} {}", p == m.filter.priority ? "*" : " ", p,
        LogPriorityWord(p)));
    if (static_cast<std::size_t>(p) == m.menu) row = row | ftxui::inverted;
    rows.push_back(row);
  }
  rows.push_back(ftxui::text("  each shows itself and what is more "
                             "urgent") |
                 ftxui::dim);
  return ftxui::vbox(std::move(rows));
}

auto Detail(const LogExplorerModel& m, const LogStyle& style)
    -> Element {
  Elements rows;
  for (const auto& [label, value] : ExploreDetail(m, style)) {
    if (label == "message") {
      rows.push_back(ftxui::separator());
      // A paragraph a line of the message, so its own lines stay.
      std::string chunk;
      const auto text = LogPrintable(value);
      for (const char c : text + "\n") {
        if (c == '\n') {
          rows.push_back(ftxui::paragraph(chunk.empty() ? " " : chunk));
          chunk.clear();
        } else {
          chunk += c;
        }
      }
      continue;
    }
    rows.push_back(ftxui::hbox({
        ftxui::text(Pad(" " + label, 12)) | ftxui::bold,
        ftxui::text(value),
    }));
  }
  return ftxui::vbox(std::move(rows));
}

// The word ExploreKey reads for an event; empty for one it does not.
auto KeyOf(const Event& e) -> std::string {
  if (e == Event::ArrowUp) return "up";
  if (e == Event::ArrowDown) return "down";
  if (e == Event::PageUp) return "pgup";
  if (e == Event::PageDown) return "pgdn";
  if (e == Event::Home) return "home";
  if (e == Event::End) return "end";
  if (e == Event::Return) return "enter";
  if (e == Event::Escape) return "esc";
  if (e == Event::Backspace) return "backspace";
  if (e == Event::Tab) return "tab";
  if (e == Event::CtrlC) return "ctrl-c";
  if (e.is_mouse()) {
    // FTXUI's mouse() is not const.
    auto copy = e;
    if (copy.mouse().button == ftxui::Mouse::WheelUp) return "up";
    if (copy.mouse().button == ftxui::Mouse::WheelDown) return "down";
    return {};
  }
  if (e.is_character()) return e.character();
  return {};
}

// FTXUI asks the terminal for its cursor's shape when it starts
// (DECRQSS) and sets one on the way out. An answer that arrives after
// the explorer has gone, or that the console's drawer gives again when
// it replays its scrollback to a reopened page, is typed at the
// shell's prompt as `1$r1 q`. The explorer changes no cursor shape, so
// it neither asks nor restores: this buffer passes everything FTXUI
// writes but those two, as the framework's pager does (einheit-cli
// pager_view.cc).
class NoCursorQuery : public std::streambuf {
 public:
  explicit NoCursorQuery(std::streambuf* out) : out_(out) {}

 protected:
  auto overflow(int_type c) -> int_type override {
    if (traits_type::eq_int_type(c, traits_type::eof())) {
      return traits_type::not_eof(c);
    }
    return out_->sputc(traits_type::to_char_type(c));
  }
  auto xsputn(const char* s, std::streamsize n) -> std::streamsize override {
    const std::string_view chunk(s, static_cast<std::size_t>(n));
    if (chunk == kQuery || chunk == kRestore) return n;
    return out_->sputn(s, n);
  }
  auto sync() -> int override { return out_->pubsync(); }

 private:
  static constexpr std::string_view kQuery = "\x1bP$q q\x1b\\";
  static constexpr std::string_view kRestore = "\x1b[1 q";
  std::streambuf* out_;
};

// The box's zone and the clock, for the time range prompt.
auto Now() -> int64_t {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace

auto RunLogExplorer(LogExplorerModel& m, const JournalSource& source,
                    const LogStyle& style, const TimePointParser& parse,
                    int64_t zone_offset_s) -> void {
  auto load = [&] {
    const auto got = source(ExploreQueryFlags(m));
    if (got) {
      ExploreReplace(m, *got);
    } else {
      m.entries.clear();
      m.cursor.clear();
      m.error = got.error();
    }
  };
  load();

  auto screen = ftxui::ScreenInteractive::Fullscreen();
  // Ctrl-C quits as q does, and Ctrl-Z does nothing: in the console's
  // terminal there is no shell to stop to, and a stopped CLI is a
  // terminal that no longer answers.
  screen.ForceHandleCtrlC(false);
  screen.ForceHandleCtrlZ(false);

  auto view = ftxui::Renderer([&] {
    const auto size = ftxui::Terminal::Size();
    m.page = static_cast<std::size_t>(std::max(1, size.dimy - kChrome));
    Element body;
    switch (m.mode) {
      case ExploreMode::kUnits:
        body = Units(m);
        break;
      case ExploreMode::kPriority:
        body = Priorities(m);
        break;
      case ExploreMode::kDetail:
        body = Detail(m, style);
        break;
      default:
        body = List(m, style);
    }
    auto status = ftxui::text(" " + ExploreStatusLine(m));
    if (!m.error.empty()) {
      status = status | Coloured(style, &render::Theme::bad);
    } else if (!m.following && m.unseen > 0 &&
               m.mode == ExploreMode::kList) {
      status = status | Coloured(style, &render::Theme::warn);
    }
    return ftxui::vbox({
        ftxui::text(" " + ExploreTitle(m, Now(), style.zone)) |
            ftxui::bold,
        ftxui::separator() | Coloured(style, &render::Theme::border),
        body | ftxui::flex,
        ftxui::separator() | Coloured(style, &render::Theme::border),
        status,
        ftxui::text(" " + ExploreKeysLine(m)) |
            Coloured(style, &render::Theme::dim),
    });
  });

  auto app = ftxui::CatchEvent(view, [&](const Event& e) {
    if (e == Event::Custom) {
      const auto got = source(ExplorePollFlags(m));
      if (got) {
        ExploreAppend(m, *got);
      } else {
        m.error = got.error();
      }
      return true;
    }
    if (e == Event::CtrlZ) return true;
    const auto key = KeyOf(e);
    if (key.empty()) return false;
    switch (ExploreKey(m, key, Now(), zone_offset_s, parse)) {
      case ExploreAction::kQuit:
        screen.Exit();
        break;
      case ExploreAction::kRequery: {
        const auto status = m.status;
        load();
        m.status = status;
        break;
      }
      case ExploreAction::kNone:
        break;
    }
    return true;
  });

  // Every two seconds the loop is told to ask for what is new; the ask
  // is made on the loop's own thread, which is the only one that
  // touches the model or the journal's connection.
  std::mutex mu;
  std::condition_variable cv;
  bool stop = false;
  std::thread ticker([&] {
    std::unique_lock<std::mutex> lk(mu);
    while (!cv.wait_for(lk, kPoll, [&] { return stop; })) {
      screen.PostEvent(Event::Custom);
    }
  });
  std::cout << std::flush;
  {
    NoCursorQuery filter(std::cout.rdbuf());
    std::streambuf* const previous = std::cout.rdbuf(&filter);
    try {
      screen.Loop(app);
    } catch (...) {
      std::cout.rdbuf(previous);
      throw;
    }
    std::cout.flush();
    std::cout.rdbuf(previous);
  }
  {
    std::lock_guard<std::mutex> lk(mu);
    stop = true;
  }
  cv.notify_all();
  ticker.join();
}

}  // namespace einheit::adapters::fw
