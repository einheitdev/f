/// @file log_view.cc
/// @brief `show log`, decided without a terminal. See log_view.h.

#include "adapters/fw/log_view.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <format>
#include <set>

#include "adapters/fw/time_range.h"
#include "einheit/cli/render/table.h"
#include "f/confd/journal_units.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace render = einheit::cli::render;

constexpr std::size_t kTimeWidth = 15;
constexpr std::size_t kUnitWidth = 10;
constexpr std::size_t kPriorityWidth = 8;
// The least a message column is given before it stops being wrapped.
constexpr std::size_t kLeastMessage = 20;
constexpr const char* kReset = "\x1b[0m";

const std::set<std::string>& Keywords() {
  static const std::set<std::string> kWords = {
      "priority", "grep", "since", "until", "lines", "follow"};
  return kWords;
}

auto IsUnitWord(std::string_view w) -> bool {
  const auto& all = ::f::confd::JournalUnits();
  return std::any_of(all.begin(), all.end(),
                     [&](const auto& u) { return w == u.word; });
}

auto IsNumber(std::string_view s) -> bool {
  return !s.empty() && s.size() <= 9 &&
         std::all_of(s.begin(), s.end(), [](char c) {
           return std::isdigit(static_cast<unsigned char>(c)) != 0;
         });
}

auto Lines(std::string_view s) -> std::expected<int, std::string> {
  int n = 0;
  if (IsNumber(s)) {
    std::from_chars(s.data(), s.data() + s.size(), n);
  }
  if (n < 1 || n > ::f::confd::kJournalMost) {
    return std::unexpected(std::format(
        "'{}' is not a number of lines: 1 to {}", s.substr(0, 20),
        ::f::confd::kJournalMost));
  }
  return n;
}

auto Unquote(std::string s) -> std::string {
  if (s.size() >= 2 && (s.front() == '"' || s.front() == '\'') &&
      s.back() == s.front()) {
    return s.substr(1, s.size() - 2);
  }
  return s;
}

auto Join(const std::vector<std::string>& words, const char* sep = " ")
    -> std::string {
  std::string out;
  for (const auto& w : words) out += (out.empty() ? "" : sep) + w;
  return out;
}

auto Sgr(const std::optional<render::Theme>& theme,
         ftxui::Color render::Theme::*role) -> std::string {
  return theme ? render::FgAnsi((*theme).*role) : std::string();
}

auto Paint(const std::string& text, const std::string& sgr)
    -> std::string {
  return sgr.empty() ? text : sgr + text + kReset;
}

// Column text, padded to `width` code points.
auto Pad(const std::string& text, std::size_t width) -> std::string {
  std::size_t points = 0;
  for (const char c : text) {
    if ((static_cast<unsigned char>(c) & 0xC0) != 0x80) ++points;
  }
  return points >= width ? text : text + std::string(width - points, ' ');
}

}  // namespace

auto LogPrintable(std::string_view msg) -> std::string {
  std::string out;
  out.reserve(msg.size());
  for (std::size_t i = 0; i < msg.size(); ++i) {
    const auto c = static_cast<unsigned char>(msg[i]);
    if (c == '\n') {
      out += '\n';
    } else if (c == '\t') {
      out += ' ';
    } else if (c < 0x20) {
      out += '^';
      out += static_cast<char>(c + 0x40);
    } else if (c == 0x7F) {
      out += "^?";
    } else if (c == 0xC2 && i + 1 < msg.size() &&
               static_cast<unsigned char>(msg[i + 1]) >= 0x80 &&
               static_cast<unsigned char>(msg[i + 1]) <= 0x9F) {
      out += std::format("<U+{:04X}>",
                         static_cast<unsigned char>(msg[i + 1]));
      ++i;
    } else {
      out += static_cast<char>(c);
    }
  }
  return out;
}

namespace {

// 2026-12-08T21:30:32.123456Z, as the console's export writes it.
auto UtcStamp(int64_t us) -> std::string {
  const auto s = static_cast<std::time_t>(us / 1000000);
  std::tm tm{};
  ::gmtime_r(&s, &tm);
  return std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
                     tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec, us % 1000000);
}

}  // namespace

auto LogUsage() -> std::string {
  return "show log [<unit>...] [priority <p>] [grep <text>] [since <t>] "
         "[until <t>] [lines <n>] [follow]";
}

auto PriorityOf(std::string_view word) -> std::optional<int> {
  static const std::pair<const char*, int> kWords[] = {
      {"emerg", 0},   {"emergency", 0}, {"alert", 1}, {"crit", 2},
      {"critical", 2}, {"err", 3},      {"error", 3}, {"warning", 4},
      {"warn", 4},    {"notice", 5},    {"info", 6},  {"debug", 7}};
  if (word.size() == 1 && word[0] >= '0' && word[0] <= '7') {
    return word[0] - '0';
  }
  std::string lower(word);
  std::transform(lower.begin(), lower.end(), lower.begin(), [](char c) {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  });
  for (const auto& [w, p] : kWords) {
    if (lower == w) return p;
  }
  return std::nullopt;
}

auto LogPriorityWord(int priority) -> std::string {
  static const char* kWords[] = {"emerg",   "alert",  "crit", "err",
                                 "warning", "notice", "info", "debug"};
  return priority >= 0 && priority <= 7 ? kWords[priority] : "info";
}

auto LogUnitWords() -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& u : ::f::confd::JournalUnits()) out.push_back(u.word);
  return out;
}

auto ParseLogArgs(const std::vector<std::string>& args)
    -> std::expected<LogRequest, std::string> {
  LogRequest r;
  bool& lines_given = r.lines_given;
  bool priority_given = false;
  std::set<std::string> seen_runs;
  for (std::size_t i = 0; i < args.size();) {
    const auto& word = args[i];
    if (word == "follow") {
      r.follow = true;
      ++i;
      continue;
    }
    if (word == "priority" || word == "lines") {
      if (i + 1 >= args.size()) {
        return std::unexpected(std::format(
            "`{}` wants a value: {}", word,
            word == "priority"
                ? "emerg, alert, crit, err, warning, notice, info or "
                  "debug"
                : std::format("1 to {}", ::f::confd::kJournalMost)));
      }
      const auto& value = args[i + 1];
      if (word == "priority") {
        if (priority_given) {
          return std::unexpected("`priority` is given twice");
        }
        const auto p = PriorityOf(value);
        if (!p) {
          return std::unexpected(std::format(
              "'{}' is not a priority: emerg, alert, crit, err, "
              "warning, notice, info or debug (or 0 to 7)",
              value.substr(0, 20)));
        }
        r.priority = *p;
        priority_given = true;
      } else {
        if (lines_given) return std::unexpected("`lines` is given twice");
        const auto n = Lines(value);
        if (!n) return std::unexpected(n.error());
        r.lines = *n;
        lines_given = true;
      }
      i += 2;
      continue;
    }
    if (word == "grep" || word == "since" || word == "until") {
      if (!seen_runs.insert(word).second) {
        return std::unexpected(std::format("`{}` is given twice", word));
      }
      std::vector<std::string> run;
      std::size_t j = i + 1;
      const char quote =
          j < args.size() && !args[j].empty() &&
                  (args[j].front() == '"' || args[j].front() == '\'')
              ? args[j].front()
              : '\0';
      for (; j < args.size(); ++j) {
        if (quote != '\0') {
          // Quoted, a keyword is text: the run ends with the quote.
          run.push_back(args[j]);
          const bool closes = args[j].size() > (run.size() == 1 ? 1U : 0U) &&
                              args[j].back() == quote;
          if (closes) {
            ++j;
            break;
          }
          continue;
        }
        if (Keywords().contains(args[j])) break;
        // A time has no unit word in it; a text may.
        if (word != "grep" && IsUnitWord(args[j])) break;
        run.push_back(args[j]);
      }
      if (run.empty()) {
        return std::unexpected(std::format(
            "`{}` wants {}", word,
            word == "grep" ? "the text to look for"
                           : "a time: 15m, 3h, 2d, now-1h, today, "
                             "yesterday or 2026-12-09T10:00"));
      }
      auto text = Unquote(Join(run));
      if (word == "grep") {
        if (text.empty()) {
          return std::unexpected("`grep` wants the text to look for");
        }
        r.grep = std::move(text);
      } else if (word == "since") {
        r.since = std::move(text);
      } else {
        r.until = std::move(text);
      }
      i = j;
      continue;
    }
    if (IsUnitWord(word)) {
      if (std::find(r.units.begin(), r.units.end(), word) ==
          r.units.end()) {
        r.units.push_back(word);
      }
      ++i;
      continue;
    }
    if (IsNumber(word)) {
      if (lines_given) return std::unexpected("`lines` is given twice");
      const auto n = Lines(word);
      if (!n) return std::unexpected(n.error());
      r.lines = *n;
      lines_given = true;
      ++i;
      continue;
    }
    return std::unexpected(std::format(
        "'{}' is not a unit, a keyword or a number of lines. Units: {}",
        word.substr(0, 40), Join(LogUnitWords(), ", ")));
  }
  return r;
}

auto LogCompletions(const std::vector<std::string>& args, bool follow)
    -> std::vector<std::string> {
  const std::string prev = args.empty() ? std::string() : args.back();
  if (prev == "priority") {
    return {"emerg", "alert", "crit", "err",
            "warning", "notice", "info", "debug"};
  }
  if (prev == "since") {
    return {"15m", "1h", "24h", "7d", "today", "yesterday"};
  }
  if (prev == "until") return {"now", "1h", "today"};
  if (prev == "lines") return {"50", "200", "1000", "5000"};
  if (prev == "grep") return {};
  std::vector<std::string> out;
  for (auto& w : LogUnitWords()) {
    if (std::find(args.begin(), args.end(), w) == args.end()) {
      out.push_back(std::move(w));
    }
  }
  for (const char* k : {"priority", "grep", "since", "until", "lines",
                        "follow"}) {
    if (std::string_view(k) == "follow" && !follow) continue;
    if (std::find(args.begin(), args.end(), k) == args.end()) {
      out.emplace_back(k);
    }
  }
  return out;
}

auto LogArgs(const LogRequest& r) -> std::vector<std::string> {
  std::vector<std::string> out = r.units;
  if (r.priority != 6) {
    out.push_back("priority");
    out.push_back(LogPriorityWord(r.priority));
  }
  // A text is quoted when a word of it would end it.
  auto words = [](const std::string& text) {
    std::vector<std::string> w;
    std::string cur;
    for (const char c : text) {
      if (c == ' ') {
        if (!cur.empty()) w.push_back(cur);
        cur.clear();
      } else {
        cur += c;
      }
    }
    if (!cur.empty()) w.push_back(cur);
    return w;
  };
  if (!r.grep.empty()) {
    out.push_back("grep");
    const auto w = words(r.grep);
    const bool quote =
        w.size() != 1 || r.grep.front() == '"' || r.grep.front() == '\'' ||
        std::any_of(w.begin(), w.end(), [](const std::string& x) {
          return Keywords().contains(x);
        });
    if (quote) {
      out.push_back("\"" + r.grep + "\"");
    } else {
      out.push_back(r.grep);
    }
  }
  for (const auto& [key, value] :
       {std::pair{"since", &r.since}, std::pair{"until", &r.until}}) {
    if (value->empty()) continue;
    out.push_back(key);
    for (auto& w : words(*value)) out.push_back(std::move(w));
  }
  if (r.lines_given || r.lines != kLogDefaultLines) {
    out.push_back("lines");
    out.push_back(std::to_string(r.lines));
  }
  if (r.follow) out.push_back("follow");
  return out;
}

auto ResolveLogPeriod(const LogRequest& r, int64_t now,
                      int64_t zone_offset_s, const TimePointParser& parse)
    -> std::expected<LogPeriod, std::string> {
  LogPeriod p;
  if (r.follow && !r.until.empty()) {
    return std::unexpected(
        "`follow` shows what comes next, and `until` ends before it: "
        "one or the other");
  }
  if ((!r.since.empty() || !r.until.empty()) && !parse) {
    return std::unexpected("this build reads no times");
  }
  if (!r.since.empty()) {
    const auto t = parse(r.since, now, zone_offset_s);
    if (!t) return std::unexpected(std::format("since: {}", t.error()));
    p.since_s = *t;
  }
  if (!r.until.empty()) {
    const auto t = parse(r.until, now, zone_offset_s);
    if (!t) return std::unexpected(std::format("until: {}", t.error()));
    p.until_s = *t;
  }
  if (p.since_s > 0 && p.until_s > 0 && p.since_s >= p.until_s) {
    return std::unexpected(std::format(
        "since ({}) is not before until ({})", r.since, r.until));
  }
  // Nothing has been written yet that a start in the future would show.
  if (p.since_s > now) {
    return std::unexpected(
        std::format("since ({}) is still to come", r.since));
  }
  return p;
}

auto LogJournalFlags(const LogRequest& r, const LogPeriod& period,
                     int limit, std::string_view after) -> JournalFlags {
  JournalFlags out;
  std::string units;
  for (const auto& u : r.units) units += (units.empty() ? "" : ",") + u;
  if (!units.empty()) out["units"] = units;
  out["priority"] = std::to_string(r.priority);
  if (period.since_s > 0) out["since"] = std::to_string(period.since_s);
  if (period.until_s > 0) out["until"] = std::to_string(period.until_s);
  if (!r.grep.empty()) out["text"] = r.grep;
  if (!after.empty()) out["after"] = std::string(after);
  out["limit"] = std::to_string(
      std::clamp(limit, 1, ::f::confd::kJournalMost));
  return out;
}

auto LogEntries(const json& answer) -> json {
  if (!answer.is_object() || !answer.contains("entries") ||
      !answer["entries"].is_array()) {
    return json::array();
  }
  return answer["entries"];
}

auto LogStyleFor(const render::TerminalCaps& caps,
                 const render::Theme& theme) -> LogStyle {
  LogStyle s;
  const bool colour =
      !caps.force_plain && caps.colors != render::ColorDepth::None;
  if (colour) s.theme = render::ForDepth(theme, caps.colors);
  s.unicode = caps.unicode;
  s.width = caps.unbounded_width ? 0 : caps.width;
  return s;
}

auto LogTime(int64_t us, const LogStyle& style) -> std::string {
  const auto secs = us / 1000000;
  std::tm tm{};
  if (style.calendar) {
    tm = style.calendar(secs);
  } else {
    const auto t = static_cast<std::time_t>(secs);
    ::localtime_r(&t, &tm);
  }
  static const char* kMonths[] = {"Jan", "Feb", "Mar", "Apr",
                                  "May", "Jun", "Jul", "Aug",
                                  "Sep", "Oct", "Nov", "Dec"};
  return std::format("{} {:02} {:02}:{:02}:{:02}",
                     kMonths[std::clamp(tm.tm_mon, 0, 11)], tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec);
}

auto FormatLogHeader(const LogStyle& style) -> std::string {
  const std::string bar = style.unicode ? "\xe2\x94\x82" : "|";
  const auto sep = Paint(bar, Sgr(style.theme, &render::Theme::border));
  const std::string bold = style.theme ? "\x1b[1m" : "";
  const std::string unbold = style.theme ? "\x1b[22m" : "";
  const auto time =
      style.zone.empty() ? std::string("TIME")
                         : std::format("TIME ({})", style.zone);
  return std::format(" {}{}{} {} {}{}{} {} {}{}{} {} {}MESSAGE{}\n", bold,
                     Pad(time, kTimeWidth), unbold, sep, bold,
                     Pad("UNIT", kUnitWidth), unbold, sep, bold,
                     Pad("PRIORITY", kPriorityWidth), unbold, sep, bold,
                     unbold);
}

auto FormatLogEntry(const json& entry, const LogStyle& style)
    -> std::string {
  const std::string bar = style.unicode ? "\xe2\x94\x82" : "|";
  const auto sep = Paint(bar, Sgr(style.theme, &render::Theme::border));
  const int p = entry.value("priority", 6);
  const auto prio_sgr = p <= 3   ? Sgr(style.theme, &render::Theme::bad)
                        : p == 4 ? Sgr(style.theme, &render::Theme::warn)
                        : p == 7 ? Sgr(style.theme, &render::Theme::dim)
                                 : std::string();
  const auto dim = Sgr(style.theme, &render::Theme::dim);
  const auto message =
      LogPrintable(entry.value("message", std::string()));
  const std::size_t prefix = 1 + kTimeWidth + 3 + kUnitWidth + 3 +
                             kPriorityWidth + 3;
  std::vector<std::string> lines;
  if (style.width == 0) {
    // Unbounded: one line an entry, its own newlines shown as such.
    std::string one = message;
    std::replace(one.begin(), one.end(), '\n', ' ');
    lines.push_back(one);
  } else {
    const auto room = style.width > prefix + kLeastMessage
                          ? style.width - prefix
                          : kLeastMessage;
    lines = render::WrapText(message, room);
  }
  // A debug line is dim whole: it is the least of what is there.
  const auto msg_sgr = p == 7 ? dim : std::string();
  std::string out = std::format(
      " {} {} {} {} {} {} {}\n",
      Paint(Pad(LogTime(entry.value("t", int64_t{0}), style), kTimeWidth),
            dim),
      sep, Pad(entry.value("unit", std::string()), kUnitWidth), sep,
      Paint(Pad(LogPriorityWord(p), kPriorityWidth), prio_sgr), sep,
      Paint(lines.empty() ? std::string() : lines.front(), msg_sgr));
  for (std::size_t i = 1; i < lines.size(); ++i) {
    out += std::format(" {} {} {} {} {} {} {}\n",
                       std::string(kTimeWidth, ' '), sep,
                       std::string(kUnitWidth, ' '), sep,
                       std::string(kPriorityWidth, ' '), sep,
                       Paint(lines[i], msg_sgr));
  }
  return out;
}

auto LogJsonLine(const json& entry) -> std::string {
  json line = entry;
  line.erase("cursor");
  line["time"] = UtcStamp(entry.value("t", int64_t{0}));
  line["priority"] = LogPriorityWord(entry.value("priority", 6));
  return line.dump(-1, ' ', false, json::error_handler_t::replace);
}

auto LogNothingMatched(const LogRequest& r) -> std::string {
  std::string what = r.units.empty() ? "f's units" : Join(r.units, ", ");
  what += std::format(", {} and more urgent", LogPriorityWord(r.priority));
  if (!r.grep.empty()) what += std::format(", containing \"{}\"", r.grep);
  if (!r.since.empty()) what += std::format(", since {}", r.since);
  if (!r.until.empty()) what += std::format(", until {}", r.until);
  return std::format("no log lines match ({})", what);
}

namespace {

constexpr int64_t kDay = 86400;

// Midnight of the box's day that holds `t`.
auto Midnight(int64_t t, int64_t zone_offset_s) -> int64_t {
  const auto local = t + zone_offset_s;
  const auto day = local >= 0 ? local / kDay : (local - kDay + 1) / kDay;
  return day * kDay - zone_offset_s;
}

// `10:00` or `10:00:30`: seconds into the day, or nothing.
auto ClockTime(std::string_view s) -> std::optional<int64_t> {
  if (s.size() != 5 && s.size() != 8) return std::nullopt;
  auto two = [&](std::size_t at) -> std::optional<int> {
    if (!std::isdigit(static_cast<unsigned char>(s[at])) ||
        !std::isdigit(static_cast<unsigned char>(s[at + 1]))) {
      return std::nullopt;
    }
    return (s[at] - '0') * 10 + (s[at + 1] - '0');
  };
  const auto h = two(0);
  const auto m = s[2] == ':' ? two(3) : std::nullopt;
  const auto sec = s.size() == 8 ? (s[5] == ':' ? two(6) : std::nullopt)
                                 : std::optional<int>(0);
  if (!h || !m || !sec || *h > 23 || *m > 59 || *sec > 59) {
    return std::nullopt;
  }
  return *h * 3600 + *m * 60 + *sec;
}

auto LowerTrim(std::string_view text) -> std::string {
  std::string s;
  for (const char c : text) {
    s += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  const auto b = s.find_first_not_of(' ');
  if (b == std::string::npos) return {};
  return s.substr(b, s.find_last_not_of(' ') - b + 1);
}

// A time said back from now (now-1h, 2d, last 3 hours), which the
// console says as `Last ...`.
auto IsRelative(std::string_view text) -> bool {
  const auto s = LowerTrim(text);
  if (s.empty() || s == "now" || s == "today" || s == "yesterday" ||
      s.starts_with("@") || ClockTime(s)) {
    return false;
  }
  return !(s.size() >= 5 && std::isdigit(static_cast<unsigned char>(s[0])) &&
           s[4] == '-');
}

}  // namespace

auto LogTimePoint(std::string_view text, int64_t now,
                  int64_t zone_offset_s)
    -> std::expected<int64_t, std::string> {
  const auto s = LowerTrim(text);
  const auto midnight = Midnight(now, zone_offset_s);
  if (s == "today") return midnight;
  if (s == "yesterday") return midnight - kDay;
  if (const auto clock = ClockTime(s)) return midnight + *clock;
  if (s.size() == 5 && s[2] == ':') {
    return std::unexpected(std::format(
        "'{}' is not a time of day: 00:00 to 23:59", text.substr(0, 20)));
  }
  auto t = ParseTimePoint(text, now,
                          TimeRangeOptions{.zone_offset_s = zone_offset_s});
  if (!t && t.error().find("is not a time:") != std::string::npos) {
    // The grammar's own reason, and the words it does not know of.
    return std::unexpected(t.error() + "; or today, yesterday, 10:00");
  }
  return t;
}

auto LogPeriodWords(const LogRequest& r, const LogPeriod& p, int64_t now,
                    int64_t zone_offset_s) -> std::string {
  if (p.since_s <= 0 && p.until_s <= 0) return {};
  if (p.since_s <= 0) {
    TimeRange end{.since = p.until_s, .until = p.until_s};
    // `9 Dec 10:00 to 10:00`, of which the start is the end.
    const auto w = TimeRangeWords(end, now, zone_offset_s);
    return "until " + w.substr(0, w.find(" to "));
  }
  TimeRange range{.since = p.since_s,
                  .until = p.until_s > 0 ? p.until_s : now,
                  .live = p.until_s <= 0};
  if (range.live && IsRelative(r.since)) {
    range.from = "now-" + DurationToken(now - p.since_s);
  }
  return TimeRangeWords(range, now, zone_offset_s);
}

auto LogCaption(const LogRequest& r, const LogPeriod& p, int64_t now,
                int64_t zone_offset_s) -> std::string {
  std::string out = r.units.empty() ? "f's units" : Join(r.units, ", ");
  out += std::format(", {} and more urgent", LogPriorityWord(r.priority));
  if (!r.grep.empty()) out += std::format(", containing \"{}\"", r.grep);
  const auto words = LogPeriodWords(r, p, now, zone_offset_s);
  out += "; " + (words.empty() ? std::string("any time") : words);
  return out;
}

auto FollowLog(const LogRequest& r, const LogPeriod& period,
               const FollowIo& io, const EntryWriter& entry,
               const std::string& header)
    -> std::expected<std::size_t, std::string> {
  const auto first = io.ask(LogJournalFlags(r, period, r.lines));
  if (!first) return std::unexpected(first.error());
  if (!header.empty()) io.write(header);
  std::size_t written = 0;
  std::string cursor = first->is_object()
                           ? first->value("cursor", std::string())
                           : std::string();
  for (const auto& e : LogEntries(*first)) {
    io.write(entry(e));
    ++written;
  }
  // Nothing matched yet: the place to follow from is the newest entry
  // of any of the units, whatever it says.
  if (cursor.empty()) {
    LogRequest any;
    any.priority = 7;
    const auto newest = io.ask(LogJournalFlags(any, {}, 1));
    if (newest && newest->is_object()) {
      cursor = newest->value("cursor", std::string());
    }
  }
  bool failing = false;
  // Follow-up asks: the same filter, after the place, and no `since`:
  // what is new is after the cursor whatever the period said. With no
  // place at all (a journal with nothing of these units in it), what
  // is new is what is newer than the start.
  while (!io.wait(io.interval)) {
    const LogPeriod open{.since_s = cursor.empty() ? io.started_s : 0};
    const auto got = io.ask(
        LogJournalFlags(r, open, ::f::confd::kJournalMost, cursor));
    if (!got) {
      if (!failing) {
        io.write(std::format("  (the journal did not answer: {}; asking "
                             "again)\n",
                             got.error()));
      }
      failing = true;
      continue;
    }
    failing = false;
    const auto next =
        got->is_object() ? got->value("cursor", std::string()) : "";
    for (const auto& e : LogEntries(*got)) {
      io.write(entry(e));
      ++written;
    }
    if (!next.empty()) cursor = next;
  }
  return written;
}

}  // namespace einheit::adapters::fw
