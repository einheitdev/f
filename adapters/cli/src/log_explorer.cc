/// @file log_explorer.cc
/// @brief `log explore`'s decisions. See log_explorer.h; the drawing is
/// in log_explorer_ui.cc.

#include "adapters/fw/log_explorer.h"

#include <algorithm>
#include <cctype>
#include <format>

#include "f/confd/journal_units.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Lower(std::string_view s) -> std::string {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(), [](char c) {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  });
  return out;
}

auto Last(const LogExplorerModel& m) -> std::size_t {
  return m.entries.empty() ? 0 : m.entries.size() - 1;
}

auto Message(const LogExplorerModel& m, std::size_t i) -> std::string {
  return i < m.entries.size()
             ? m.entries[i].value("message", std::string())
             : std::string();
}

auto Trim(std::string_view s) -> std::string {
  const auto b = s.find_first_not_of(' ');
  if (b == std::string_view::npos) return {};
  const auto e = s.find_last_not_of(' ');
  return std::string(s.substr(b, e - b + 1));
}

auto Plural(std::size_t n, const char* one, const char* many)
    -> std::string {
  return std::format("{} {}", n, n == 1 ? one : many);
}

// Keep the held entries to kExploreMost, the oldest going first, and
// the selection on the entry it was on.
auto Hold(LogExplorerModel& m) -> void {
  if (m.entries.size() <= kExploreMost) return;
  const auto drop = m.entries.size() - kExploreMost;
  m.entries.erase(m.entries.begin(),
                  m.entries.begin() + static_cast<long>(drop));
  m.selected = m.selected > drop ? m.selected - drop : 0;
  m.top = m.top > drop ? m.top - drop : 0;
}

auto OpenMenu(LogExplorerModel& m, ExploreMode mode) -> void {
  m.mode = mode;
  m.menu = 0;
  if (mode == ExploreMode::kUnits) m.ticked = m.filter.units;
  if (mode == ExploreMode::kPriority) {
    m.menu = static_cast<std::size_t>(m.filter.priority);
  }
}

auto ListKey(LogExplorerModel& m, std::string_view key) -> ExploreAction {
  const long page = static_cast<long>(std::max<std::size_t>(m.page, 1));
  if (key == "up" || key == "k") {
    ExploreMove(m, -1);
  } else if (key == "down" || key == "j") {
    ExploreMove(m, 1);
  } else if (key == "pgup" || key == "b") {
    ExploreMove(m, -page);
  } else if (key == "pgdn" || key == " ") {
    ExploreMove(m, page);
  } else if (key == "home" || key == "g") {
    ExploreHome(m);
  } else if (key == "end" || key == "G") {
    ExploreEnd(m);
  } else if (key == "/") {
    m.mode = ExploreMode::kSearch;
    m.input = m.search;
  } else if (key == "n" || key == "N") {
    if (m.search.empty()) {
      m.status = "no search: / starts one";
    } else {
      ExploreNextMatch(m, key == "n");
    }
  } else if (key == "u") {
    OpenMenu(m, ExploreMode::kUnits);
  } else if (key == "p") {
    OpenMenu(m, ExploreMode::kPriority);
  } else if (key == "t") {
    m.mode = ExploreMode::kRange;
    m.input = m.filter.since.empty()
                  ? (m.filter.until.empty() ? ""
                                            : "until " + m.filter.until)
                  : m.filter.since + (m.filter.until.empty()
                                          ? ""
                                          : " until " + m.filter.until);
  } else if (key == "enter") {
    if (!m.entries.empty()) m.mode = ExploreMode::kDetail;
  } else if (key == "esc") {
    // Esc clears what is on top: the search, then the status.
    if (!m.search.empty()) {
      m.search.clear();
      m.status = "search cleared";
    } else {
      m.status.clear();
    }
  } else if (key == "q" || key == "ctrl-c") {
    return ExploreAction::kQuit;
  }
  return ExploreAction::kNone;
}

auto PromptKey(LogExplorerModel& m, std::string_view key, int64_t now,
               int64_t zone_offset_s, const TimePointParser& parse)
    -> ExploreAction {
  if (key == "esc" || key == "ctrl-c") {
    m.mode = ExploreMode::kList;
    m.input.clear();
    return ExploreAction::kNone;
  }
  if (key == "backspace") {
    // A whole UTF-8 character, not its last byte: the continuation
    // bytes, then the byte that leads them.
    while (!m.input.empty() &&
           (static_cast<unsigned char>(m.input.back()) & 0xC0) == 0x80) {
      m.input.pop_back();
    }
    if (!m.input.empty()) m.input.pop_back();
    return ExploreAction::kNone;
  }
  if (key == "enter") {
    const auto text = m.input;
    const auto mode = m.mode;
    m.mode = ExploreMode::kList;
    m.input.clear();
    if (mode == ExploreMode::kSearch) {
      ExploreSetSearch(m, text);
      return ExploreAction::kNone;
    }
    if (!ExploreSetRange(m, text, now, zone_offset_s, parse)) {
      return ExploreAction::kNone;
    }
    return ExploreAction::kRequery;
  }
  // A character typed; the words for keys are not text.
  const bool word = key.size() > 1 && (static_cast<unsigned char>(
                                           key[0]) & 0x80) == 0;
  if (!word && !key.empty() && m.input.size() < 200) {
    m.input += std::string(key);
  }
  return ExploreAction::kNone;
}

auto UnitsKey(LogExplorerModel& m, std::string_view key) -> ExploreAction {
  const auto words = LogUnitWords();
  if (key == "up" || key == "k") {
    if (m.menu > 0) --m.menu;
  } else if (key == "down" || key == "j" || key == "tab") {
    if (m.menu + 1 < words.size()) ++m.menu;
  } else if (key == " " || key == "x") {
    const auto& w = words[m.menu];
    const auto it = std::find(m.ticked.begin(), m.ticked.end(), w);
    if (it == m.ticked.end()) {
      m.ticked.push_back(w);
    } else {
      m.ticked.erase(it);
    }
  } else if (key == "a") {
    // All of them is none ticked: the filter then names no unit.
    m.ticked.clear();
  } else if (key == "enter") {
    // In the allow-list's order, whatever order they were ticked in.
    std::vector<std::string> units;
    for (const auto& w : words) {
      if (std::find(m.ticked.begin(), m.ticked.end(), w) !=
          m.ticked.end()) {
        units.push_back(w);
      }
    }
    m.mode = ExploreMode::kList;
    if (units == m.filter.units) return ExploreAction::kNone;
    m.filter.units = std::move(units);
    return ExploreAction::kRequery;
  } else if (key == "esc" || key == "q" || key == "ctrl-c") {
    m.mode = ExploreMode::kList;
  }
  return ExploreAction::kNone;
}

auto PriorityKey(LogExplorerModel& m, std::string_view key)
    -> ExploreAction {
  if (key == "up" || key == "k") {
    if (m.menu > 0) --m.menu;
  } else if (key == "down" || key == "j" || key == "tab") {
    if (m.menu < 7) ++m.menu;
  } else if (key.size() == 1 && key[0] >= '0' && key[0] <= '7') {
    m.menu = static_cast<std::size_t>(key[0] - '0');
  } else if (key == "enter" || key == " ") {
    m.mode = ExploreMode::kList;
    const int p = static_cast<int>(m.menu);
    if (p == m.filter.priority) return ExploreAction::kNone;
    m.filter.priority = p;
    return ExploreAction::kRequery;
  } else if (key == "esc" || key == "q" || key == "ctrl-c") {
    m.mode = ExploreMode::kList;
  }
  return ExploreAction::kNone;
}

}  // namespace

auto NewLogExplorer(LogRequest filter, LogPeriod period, int64_t now,
                    int64_t zone_offset_s) -> LogExplorerModel {
  LogExplorerModel m;
  m.zone_offset_s = zone_offset_s;
  filter.follow = false;
  m.filter = std::move(filter);
  m.period = period;
  m.started_s = now;
  return m;
}

auto ExploreQueryFlags(const LogExplorerModel& m) -> JournalFlags {
  return LogJournalFlags(
      m.filter, m.period,
      m.filter.lines_given ? m.filter.lines : kExploreLoad);
}

auto ExplorePollFlags(const LogExplorerModel& m) -> JournalFlags {
  // A period that has ended has nothing new to give.
  LogPeriod open{.since_s = m.cursor.empty() ? m.started_s : 0};
  if (m.period.until_s > 0) open.until_s = m.period.until_s;
  return LogJournalFlags(m.filter, open, ::f::confd::kJournalMost,
                         m.cursor);
}

auto ExploreReplace(LogExplorerModel& m, const json& answer) -> void {
  m.entries.clear();
  for (const auto& e : LogEntries(answer)) m.entries.push_back(e);
  m.cursor = answer.is_object() ? answer.value("cursor", std::string())
                                : std::string();
  m.error.clear();
  Hold(m);
  m.unseen = 0;
  ExploreEnd(m);
}

auto ExploreAppend(LogExplorerModel& m, const json& answer) -> void {
  const auto added = LogEntries(answer);
  m.error.clear();
  if (answer.is_object()) {
    const auto next = answer.value("cursor", std::string());
    if (!next.empty()) m.cursor = next;
  }
  if (added.empty()) return;
  for (const auto& e : added) m.entries.push_back(e);
  if (m.following) {
    Hold(m);
    m.selected = Last(m);
  } else {
    m.unseen += added.size();
    Hold(m);
  }
}

auto ExploreMove(LogExplorerModel& m, long delta) -> void {
  if (m.entries.empty()) {
    m.selected = 0;
    m.following = true;
    return;
  }
  const long last = static_cast<long>(Last(m));
  const long to = std::clamp(static_cast<long>(m.selected) + delta, 0L,
                             last);
  m.selected = static_cast<std::size_t>(to);
  m.following = to == last;
  if (m.following) m.unseen = 0;
}

auto ExploreEnd(LogExplorerModel& m) -> void {
  m.selected = Last(m);
  m.following = true;
  m.unseen = 0;
}

auto ExploreHome(LogExplorerModel& m) -> void {
  m.selected = 0;
  m.following = m.entries.size() <= 1;
  if (m.following) m.unseen = 0;
}

auto ExploreWindow(LogExplorerModel& m) -> std::size_t {
  const auto page = std::max<std::size_t>(m.page, 1);
  const auto n = m.entries.size();
  if (n <= page) {
    m.top = 0;
    return 0;
  }
  if (m.following) {
    m.top = n - page;
    return m.top;
  }
  if (m.selected < m.top) m.top = m.selected;
  if (m.selected >= m.top + page) m.top = m.selected + 1 - page;
  m.top = std::min(m.top, n - page);
  return m.top;
}

auto MatchSpans(std::string_view text, std::string_view needle)
    -> std::vector<std::pair<std::size_t, std::size_t>> {
  std::vector<std::pair<std::size_t, std::size_t>> out;
  if (needle.empty()) return out;
  const auto hay = Lower(text);
  const auto pin = Lower(needle);
  for (auto at = hay.find(pin); at != std::string::npos;
       at = hay.find(pin, at + pin.size())) {
    out.emplace_back(at, at + pin.size());
  }
  return out;
}

auto ExploreMatches(const LogExplorerModel& m, std::size_t i) -> bool {
  return !m.search.empty() && !MatchSpans(Message(m, i), m.search).empty();
}

auto ExploreNextMatch(LogExplorerModel& m, bool older) -> bool {
  const auto n = m.entries.size();
  if (n == 0 || m.search.empty()) {
    m.status = std::format("\"{}\" is in no line", m.search);
    return false;
  }
  for (std::size_t step = 1; step <= n; ++step) {
    const auto i = older ? (m.selected + n - step % n) % n
                         : (m.selected + step) % n;
    if (!ExploreMatches(m, i)) continue;
    const bool wrapped = older ? i >= m.selected : i <= m.selected;
    const bool same = i == m.selected;
    ExploreMove(m, static_cast<long>(i) - static_cast<long>(m.selected));
    m.status = wrapped && !same
                   ? std::format("\"{}\": round the {}", m.search,
                                 older ? "top" : "bottom")
               : wrapped ? std::format("\"{}\": the only line", m.search)
                         : std::format("\"{}\"", m.search);
    return true;
  }
  m.status = std::format("\"{}\" is in no line", m.search);
  return false;
}

auto ExploreSetSearch(LogExplorerModel& m, std::string needle) -> void {
  m.search = std::move(needle);
  if (m.search.empty()) {
    m.status = "search cleared";
    return;
  }
  if (ExploreMatches(m, m.selected)) {
    m.status = std::format("\"{}\"", m.search);
    return;
  }
  ExploreNextMatch(m, true);
}

auto ExploreSetRange(LogExplorerModel& m, std::string_view text,
                     int64_t now, int64_t zone_offset_s,
                     const TimePointParser& parse) -> bool {
  auto t = Trim(text);
  if (t.starts_with("since ")) t = Trim(t.substr(6));
  std::string since = t;
  std::string until;
  if (t.starts_with("until ")) {
    since.clear();
    until = Trim(t.substr(6));
  } else if (const auto at = t.find(" until "); at != std::string::npos) {
    since = Trim(t.substr(0, at));
    until = Trim(t.substr(at + 7));
  }
  LogRequest want = m.filter;
  want.since = since;
  want.until = until;
  const auto period = ResolveLogPeriod(want, now, zone_offset_s, parse);
  if (!period) {
    m.status = period.error();
    return false;
  }
  m.filter = std::move(want);
  m.period = *period;
  m.status = since.empty() && until.empty()
                 ? "any time"
                 : std::format("{}{}{}",
                               since.empty() ? "" : "since " + since,
                               !since.empty() && !until.empty() ? ", "
                                                                : "",
                               until.empty() ? "" : "until " + until);
  return true;
}

auto ExploreKey(LogExplorerModel& m, std::string_view key, int64_t now,
                int64_t zone_offset_s, const TimePointParser& parse)
    -> ExploreAction {
  switch (m.mode) {
    case ExploreMode::kList:
      return ListKey(m, key);
    case ExploreMode::kSearch:
    case ExploreMode::kRange:
      return PromptKey(m, key, now, zone_offset_s, parse);
    case ExploreMode::kUnits:
      return UnitsKey(m, key);
    case ExploreMode::kPriority:
      return PriorityKey(m, key);
    case ExploreMode::kDetail:
      if (key == "esc" || key == "enter" || key == "q" ||
          key == "ctrl-c") {
        m.mode = ExploreMode::kList;
      } else if (key == "up" || key == "k" || key == "down" ||
                 key == "j") {
        // The neighbour's detail, without going back to the list.
        ExploreMove(m, key == "up" || key == "k" ? -1 : 1);
      }
      return ExploreAction::kNone;
  }
  return ExploreAction::kNone;
}

auto ExploreDetail(const LogExplorerModel& m, const LogStyle& style)
    -> std::vector<std::pair<std::string, std::string>> {
  std::vector<std::pair<std::string, std::string>> out;
  if (m.selected >= m.entries.size()) return out;
  const auto& e = m.entries[m.selected];
  const auto us = e.value("t", int64_t{0});
  const int p = e.value("priority", 6);
  auto utc = json::parse(LogJsonLine(e), nullptr, false);
  out.emplace_back("time", LogTime(us, style));
  out.emplace_back("utc", utc.is_object()
                              ? utc.value("time", std::string())
                              : std::string());
  out.emplace_back("unit", e.value("unit", std::string()));
  out.emplace_back("priority",
                   std::format("{} ({})", LogPriorityWord(p), p));
  out.emplace_back("pid", e.value("pid", std::string()));
  out.emplace_back("identifier", e.value("ident", std::string()));
  out.emplace_back("cursor", e.value("cursor", std::string()));
  out.emplace_back("message", e.value("message", std::string()));
  return out;
}

auto ExploreTitle(const LogExplorerModel& m, int64_t now,
                  const std::string& zone) -> std::string {
  std::string units;
  for (const auto& u : m.filter.units) {
    units += (units.empty() ? "" : ", ") + u;
  }
  std::string out = std::format(
      "log: {}; {} and more urgent",
      units.empty() ? std::string("f's units") : units,
      LogPriorityWord(m.filter.priority));
  if (!m.filter.grep.empty()) {
    out += std::format("; containing \"{}\"", m.filter.grep);
  }
  const auto words = LogPeriodWords(m.filter, m.period, now,
                                    m.zone_offset_s);
  if (!words.empty()) out += "; " + words;
  out += "; " + Plural(m.entries.size(), "line", "lines");
  if (!zone.empty()) out += "; times in " + zone;
  return out;
}

auto ExploreStatusLine(const LogExplorerModel& m) -> std::string {
  switch (m.mode) {
    case ExploreMode::kSearch:
      return "/" + m.input;
    case ExploreMode::kRange:
      return "time range (15m, 3h, today, 2026-12-09T10:00, "
             "<since> until <until>; empty for any): " +
             m.input;
    case ExploreMode::kUnits:
      return "units: space ticks, a for all of them, Enter applies, Esc "
             "cancels";
    case ExploreMode::kPriority:
      return "least urgent shown: Enter applies, Esc cancels";
    case ExploreMode::kDetail:
    case ExploreMode::kList:
      break;
  }
  std::string where;
  if (!m.error.empty()) {
    where = "the journal did not answer: " + m.error;
  } else if (m.following) {
    where = "following new lines";
  } else if (m.unseen > 0) {
    where = std::format("paused; {} new {}; End to follow", m.unseen,
                        m.unseen == 1 ? "line" : "lines");
  } else {
    where = "paused; End to follow";
  }
  return m.status.empty() ? where : where + "  |  " + m.status;
}

auto ExploreKeysLine(const LogExplorerModel& m) -> std::string {
  switch (m.mode) {
    case ExploreMode::kDetail:
      return "Enter or Esc back  Up/Down the next line  q back";
    case ExploreMode::kUnits:
    case ExploreMode::kPriority:
      return "Up/Down choose  Space tick  Enter apply  Esc cancel";
    case ExploreMode::kSearch:
    case ExploreMode::kRange:
      return "Enter apply  Esc cancel";
    case ExploreMode::kList:
      break;
  }
  return "Up/Down PgUp/PgDn Home/End  / search  n older  N newer  "
         "u units  p priority  t time  Enter the line  q quit";
}

}  // namespace einheit::adapters::fw
