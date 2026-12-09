/// @file time_range.cc
/// @brief A period of time as both clients name it. See time_range.h.

#include "adapters/fw/time_range.h"

#include <algorithm>
#include <cctype>
#include <ctime>
#include <format>
#include <utility>

namespace einheit::adapters::fw {
namespace {

constexpr int64_t kDay = 86400;

struct Unit {
  const char* word;
  int64_t seconds;
};

// Every spelling of a unit; a unit is read as the whole run of letters.
constexpr Unit kUnits[] = {
    {"s", 1},              {"sec", 1},           {"secs", 1},
    {"second", 1},         {"seconds", 1},       {"m", 60},
    {"min", 60},           {"mins", 60},         {"minute", 60},
    {"minutes", 60},       {"h", 3600},          {"hr", 3600},
    {"hrs", 3600},         {"hour", 3600},       {"hours", 3600},
    {"d", kDay},           {"day", kDay},        {"days", kDay},
    {"w", 7 * kDay},       {"wk", 7 * kDay},     {"week", 7 * kDay},
    {"weeks", 7 * kDay},   {"mo", 30 * kDay},    {"month", 30 * kDay},
    {"months", 30 * kDay}, {"y", 365 * kDay},    {"yr", 365 * kDay},
    {"yrs", 365 * kDay},   {"year", 365 * kDay}, {"years", 365 * kDay},
};

auto Lower(std::string_view s) -> std::string {
  std::string out(s);
  for (auto& c : out) c = static_cast<char>(std::tolower(
                          static_cast<unsigned char>(c)));
  return out;
}

auto Trim(std::string_view s) -> std::string_view {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return s;
}

auto UnitSeconds(std::string_view word) -> int64_t {
  for (const auto& u : kUnits) {
    if (word == u.word) return u.seconds;
  }
  return 0;
}

// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm).
auto DaysFromCivil(int64_t y, int64_t m, int64_t d) -> int64_t {
  y -= m <= 2 ? 1 : 0;
  const int64_t era = (y >= 0 ? y : y - 399) / 400;
  const int64_t yoe = y - era * 400;
  const int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + doe - 719468;
}

struct Civil {
  int64_t y, m, d, hh, mm, ss;
  // 0 is Monday.
  int64_t weekday;
};

auto FloorDiv(int64_t a, int64_t b) -> int64_t {
  return a / b - ((a % b != 0) && ((a < 0) != (b < 0)) ? 1 : 0);
}

auto CivilOf(int64_t t) -> Civil {
  const int64_t days = FloorDiv(t, kDay);
  const int64_t secs = t - days * kDay;
  const int64_t z = days + 719468;
  const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  const int64_t doe = z - era * 146097;
  const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const int64_t mp = (5 * doy + 2) / 153;
  const int64_t d = doy - (153 * mp + 2) / 5 + 1;
  const int64_t m = mp + (mp < 10 ? 3 : -9);
  const int64_t y = yoe + era * 400 + (m <= 2 ? 1 : 0);
  // 1970-01-01 was a Thursday, 3 days after a Monday.
  const int64_t wd = ((days % 7) + 7 + 3) % 7;
  return {y, m, d, secs / 3600, secs % 3600 / 60, secs % 60, wd};
}

// Digits at `s[*at]`, exactly `n` of them.
auto Digits(std::string_view s, size_t* at, size_t n, int64_t* out) -> bool {
  if (*at + n > s.size()) return false;
  int64_t v = 0;
  for (size_t i = 0; i < n; ++i) {
    const char c = s[*at + i];
    if (c < '0' || c > '9') return false;
    v = v * 10 + (c - '0');
  }
  *at += n;
  *out = v;
  return true;
}

auto ParseIso(std::string_view s, const TimeRangeOptions& options)
    -> std::expected<int64_t, std::string> {
  const auto bad = [&s]() {
    return std::unexpected(std::format(
        "'{}' is not a time: write now-1h, 2d, or an ISO time like "
        "2026-12-09T10:00:00Z",
        s.substr(0, 40)));
  };
  size_t at = 0;
  int64_t y = 0, mo = 0, d = 0, hh = 0, mm = 0, ss = 0;
  if (!Digits(s, &at, 4, &y) || at >= s.size() || s[at++] != '-' ||
      !Digits(s, &at, 2, &mo) || at >= s.size() || s[at++] != '-' ||
      !Digits(s, &at, 2, &d)) {
    return bad();
  }
  if (at < s.size() && (s[at] == 'T' || s[at] == 't' || s[at] == ' ')) {
    ++at;
    if (!Digits(s, &at, 2, &hh) || at >= s.size() || s[at++] != ':' ||
        !Digits(s, &at, 2, &mm)) {
      return bad();
    }
    if (at < s.size() && s[at] == ':') {
      ++at;
      if (!Digits(s, &at, 2, &ss)) return bad();
      if (at < s.size() && (s[at] == '.' || s[at] == ',')) {
        ++at;
        const size_t start = at;
        while (at < s.size() && s[at] >= '0' && s[at] <= '9') ++at;
        if (at == start) return bad();
      }
    }
  }
  std::optional<int64_t> offset;
  if (at < s.size() && (s[at] == 'Z' || s[at] == 'z')) {
    ++at;
    offset = 0;
  } else if (at < s.size() && (s[at] == '+' || s[at] == '-')) {
    const int64_t sign = s[at++] == '-' ? -1 : 1;
    int64_t oh = 0, om = 0;
    if (!Digits(s, &at, 2, &oh)) return bad();
    if (at < s.size() && s[at] == ':') ++at;
    if (!Digits(s, &at, 2, &om)) return bad();
    if (oh > 23 || om > 59) return bad();
    offset = sign * (oh * 3600 + om * 60);
  }
  if (at != s.size()) return bad();
  const int64_t mdays[] = {31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
  if (y < 1970 || y > 9999 || mo < 1 || mo > 12 || d < 1 ||
      d > mdays[mo - 1] || (mo == 2 && d == 29 && !leap) || hh > 23 ||
      mm > 59 || ss > 60) {
    return std::unexpected(
        std::format("'{}' is not a date and time there is",
                    s.substr(0, 40)));
  }
  if (!offset) {
    if (!options.zone_offset_s) {
      return std::unexpected(std::format(
          "'{}' says no time zone: end it with Z for UTC, or +01:00",
          s.substr(0, 40)));
    }
    offset = *options.zone_offset_s;
  }
  return DaysFromCivil(y, mo, d) * kDay + hh * 3600 + mm * 60 +
         std::min<int64_t>(ss, 59) - *offset;
}

constexpr const char* kMonths[] = {"Jan", "Feb", "Mar", "Apr",
                                   "May", "Jun", "Jul", "Aug",
                                   "Sep", "Oct", "Nov", "Dec"};

auto Clock(const Civil& c) -> std::string {
  if (c.ss != 0) return std::format("{:02}:{:02}:{:02}", c.hh, c.mm, c.ss);
  return std::format("{:02}:{:02}", c.hh, c.mm);
}

auto Day(const Civil& c, int64_t this_year) -> std::string {
  if (c.y != this_year) {
    return std::format("{} {} {}", c.d, kMonths[c.m - 1], c.y);
  }
  return std::format("{} {}", c.d, kMonths[c.m - 1]);
}

// HH:MM or HH:MM:SS, digits where they belong.
auto IsTimeOfDay(std::string_view s) -> bool {
  if (s.size() != 5 && s.size() != 8) return false;
  for (size_t i = 0; i < s.size(); ++i) {
    const bool colon = i == 2 || i == 5;
    if (colon != (s[i] == ':')) return false;
    if (!colon && !std::isdigit(static_cast<unsigned char>(s[i]))) {
      return false;
    }
  }
  return true;
}

auto LongDuration(int64_t s) -> std::string {
  struct Part {
    int64_t seconds;
    const char* one;
    const char* many;
  };
  constexpr Part kParts[] = {{365 * kDay, "year", "years"},
                             {kDay, "day", "days"},
                             {3600, "hour", "hours"},
                             {60, "minute", "minutes"},
                             {1, "second", "seconds"}};
  // 24 hours reads as such, as the old word did; 48 hours as 2 days.
  std::string out;
  for (const auto& p : kParts) {
    if (p.seconds == kDay && s < 2 * kDay) continue;
    if (p.seconds == 365 * kDay && s % p.seconds != 0) continue;
    const int64_t n = s / p.seconds;
    if (n == 0) continue;
    s -= n * p.seconds;
    if (!out.empty()) out += ' ';
    out += std::format("{} {}", n, n == 1 ? p.one : p.many);
  }
  return out;
}

}  // namespace

auto ParseDuration(std::string_view text)
    -> std::expected<int64_t, std::string> {
  const auto s = Lower(Trim(text));
  const auto bad = [&text]() {
    return std::unexpected(std::format(
        "'{}' is not a duration: a number and a unit, like 15m, 3h, 2d "
        "or 1w",
        Trim(text).substr(0, 40)));
  };
  size_t at = 0;
  int64_t total = 0;
  bool any = false;
  while (at < s.size()) {
    while (at < s.size() && s[at] == ' ') ++at;
    if (at >= s.size()) break;
    int64_t n = 0;
    const size_t start = at;
    while (at < s.size() && std::isdigit(static_cast<unsigned char>(s[at]))) {
      if (at - start >= 9) return bad();
      n = n * 10 + (s[at] - '0');
      ++at;
    }
    if (at == start) return bad();
    while (at < s.size() && s[at] == ' ') ++at;
    const size_t word = at;
    while (at < s.size() && std::isalpha(static_cast<unsigned char>(s[at]))) {
      ++at;
    }
    const int64_t unit = UnitSeconds(std::string_view(s).substr(
        word, at - word));
    if (unit == 0) return bad();
    total += n * unit;
    if (total > kLongestDuration) {
      return std::unexpected(std::format(
          "'{}' is longer than ten years", Trim(text).substr(0, 40)));
    }
    any = true;
  }
  if (!any || total <= 0) return bad();
  return total;
}

auto DurationToken(int64_t s) -> std::string {
  if (s <= 0) return "0s";
  if (s % (365 * kDay) == 0) return std::format("{}y", s / (365 * kDay));
  std::string out;
  if (s >= 2 * kDay) {
    out += std::format("{}d", s / kDay);
    s %= kDay;
  }
  if (s >= 3600) {
    out += std::format("{}h", s / 3600);
    s %= 3600;
  }
  if (s >= 60) {
    out += std::format("{}m", s / 60);
    s %= 60;
  }
  if (s > 0) out += std::format("{}s", s);
  return out;
}

auto ParseTimePoint(std::string_view text, int64_t now,
                    const TimeRangeOptions& options)
    -> std::expected<int64_t, std::string> {
  const auto raw = Trim(text);
  if (raw.empty()) return std::unexpected("no time was given");
  if (raw.size() > 64) return std::unexpected("that time is too long");
  const auto s = Lower(raw);
  if (s == "now") return now;
  // today, yesterday and a time of day are of the day in the caller's
  // zone (UTC when it names none).
  const int64_t offset = options.zone_offset_s.value_or(0);
  const int64_t midnight = FloorDiv(now + offset, kDay) * kDay - offset;
  if (s == "today") return midnight;
  if (s == "yesterday") return midnight - kDay;
  if (IsTimeOfDay(s)) {
    size_t at = 0;
    int64_t hh = 0, mm = 0, ss = 0;
    Digits(s, &at, 2, &hh);
    ++at;
    Digits(s, &at, 2, &mm);
    if (at < s.size()) {
      ++at;
      Digits(s, &at, 2, &ss);
    }
    if (hh > 23 || mm > 59 || ss > 59) {
      return std::unexpected(std::format(
          "'{}' is not a time of day, 00:00 to 23:59:59", raw));
    }
    return midnight + hh * 3600 + mm * 60 + ss;
  }
  if (s.starts_with("@")) {
    int64_t v = 0;
    size_t at = 1;
    if (s.size() < 2 || s.size() > 12 || !Digits(s, &at, s.size() - 1, &v)) {
      return std::unexpected(std::format(
          "'{}' is not a number of seconds since 1970", raw));
    }
    return v;
  }
  // A date starts with four digits and a dash; anything else is a
  // duration back from now.
  if (s.size() >= 5 && std::isdigit(static_cast<unsigned char>(s[0])) &&
      std::isdigit(static_cast<unsigned char>(s[3])) && s[4] == '-') {
    return ParseIso(raw, options);
  }
  std::string_view rest = s;
  if (rest.starts_with("now")) {
    rest.remove_prefix(3);
    rest = Trim(rest);
    if (!rest.starts_with("-")) {
      return std::unexpected(std::format(
          "'{}' is not a time: now, or now-1h for an hour ago", raw));
    }
    rest.remove_prefix(1);
  } else if (rest.starts_with("last ")) {
    rest.remove_prefix(5);
  } else if (rest.starts_with("-")) {
    rest.remove_prefix(1);
  }
  const auto d = ParseDuration(rest);
  if (!d) {
    return std::unexpected(std::format(
        "'{}' is not a time: write now-1h, 2d, or an ISO time like "
        "2026-12-09T10:00:00Z",
        raw));
  }
  return now - *d;
}

namespace {

// `now`, `now-<token>` or an ISO time in UTC, for a point parsed from
// `text`.
auto Canonical(std::string_view text, int64_t t, int64_t now) -> std::string {
  const auto s = Lower(Trim(text));
  if (s == "now") return "now";
  const bool absolute =
      s.starts_with("@") || s == "today" || s == "yesterday" ||
      IsTimeOfDay(s) ||
      (s.size() >= 5 && std::isdigit(static_cast<unsigned char>(s[0])) &&
       s[4] == '-');
  if (absolute) return IsoUtc(t);
  return "now-" + DurationToken(now - t);
}

}  // namespace

auto ParseTimeRange(std::string_view from, std::string_view to, int64_t now,
                    const TimeRangeOptions& options)
    -> std::expected<TimeRange, std::string> {
  if (Trim(from).empty()) return std::unexpected("the range has no start");
  const auto since = ParseTimePoint(from, now, options);
  if (!since) return std::unexpected("start: " + since.error());
  const auto to_text = Trim(to).empty() ? std::string_view("now") : to;
  const auto until = ParseTimePoint(to_text, now, options);
  if (!until) return std::unexpected("end: " + until.error());
  TimeRange r;
  r.since = *since;
  r.until = *until;
  r.from = Canonical(from, r.since, now);
  r.to = Canonical(to_text, r.until, now);
  if (r.since < 0) return std::unexpected("the start is before 1970");
  if (r.since >= now) {
    return std::unexpected("the start is not in the past");
  }
  // Nothing has happened yet after now.
  if (r.until >= now) {
    r.until = now;
    r.to = "now";
  }
  r.live = r.to == "now";
  if (r.since >= r.until) {
    return std::unexpected("the start is not before the end");
  }
  if (options.longest_s > 0 && r.until - r.since > options.longest_s) {
    r.since = r.until - options.longest_s;
    r.from = r.from.starts_with("now") && r.live
                 ? "now-" + DurationToken(options.longest_s)
                 : IsoUtc(r.since);
  }
  return r;
}

auto LastRange(int64_t seconds, int64_t now) -> TimeRange {
  return {.since = now - seconds,
          .until = now,
          .live = true,
          .from = "now-" + DurationToken(seconds),
          .to = "now"};
}

auto TimeRangeOfQuery(std::string_view from, std::string_view to,
                      std::string_view range, int64_t now,
                      int64_t default_s, const TimeRangeOptions& options)
    -> std::pair<TimeRange, std::string> {
  auto fallback = LastRange(default_s, now);
  if (!Trim(from).empty()) {
    auto r = ParseTimeRange(from, to, now, options);
    if (!r) return {fallback, r.error()};
    return {*r, ""};
  }
  if (!Trim(to).empty()) {
    return {fallback, "the range has an end but no start"};
  }
  if (!range.empty()) {
    static constexpr std::pair<const char*, int64_t> kWords[] = {
        {"15m", 900},      {"1h", 3600},      {"6h", 6 * 3600},
        {"24h", kDay},     {"7d", 7 * kDay},  {"30d", 30 * kDay},
        {"1y", 365 * kDay}};
    for (const auto& [w, span] : kWords) {
      if (range == w) {
        auto r = ParseTimeRange(std::string("now-") + w, "now", now,
                                options);
        if (r) return {*r, ""};
      }
    }
    return {fallback, std::format("'{}' is not a time range",
                                  range.substr(0, 20))};
  }
  return {fallback, ""};
}

auto RangeWord(const TimeRange& r) -> std::string {
  if (!r.live) return "";
  for (const char* w : {"15m", "1h", "6h", "24h", "7d", "30d", "1y"}) {
    if (r.from == std::string("now-") + w) return w;
  }
  return "";
}

auto IsoUtc(int64_t t) -> std::string {
  const auto c = CivilOf(t);
  return std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", c.y, c.m, c.d,
                     c.hh, c.mm, c.ss);
}

auto TimeRangeWords(const TimeRange& r, int64_t now, int64_t zone_offset_s)
    -> std::string {
  if (r.live && r.from.starts_with("now-")) {
    return "Last " + LongDuration(r.until - r.since);
  }
  const auto local_now = CivilOf(now + zone_offset_s);
  const int64_t today =
      FloorDiv(now + zone_offset_s, kDay) * kDay - zone_offset_s;
  const int64_t yesterday = today - kDay;
  const int64_t week = today - local_now.weekday * kDay;
  if (r.live && r.since == today) return "Today";
  if (r.live && r.since == week) return "This week";
  if (!r.live && r.since == yesterday && r.until == today) {
    return "Yesterday";
  }
  const auto a = CivilOf(r.since + zone_offset_s);
  const auto b = CivilOf(r.until + zone_offset_s);
  const auto start = Day(a, local_now.y) + " " + Clock(a);
  if (r.live) return start + " to now";
  if (a.y == b.y && a.m == b.m && a.d == b.d) {
    return start + " to " + Clock(b);
  }
  return start + " to " + Day(b, local_now.y) + " " + Clock(b);
}

auto BoxZone(int64_t t) -> Zone {
  const auto tt = static_cast<std::time_t>(t);
  std::tm tm{};
  if (::localtime_r(&tt, &tm) == nullptr) return {0, "UTC"};
  char buf[16] = {};
  std::strftime(buf, sizeof(buf), "%Z", &tm);
  return {tm.tm_gmtoff, buf[0] != 0 ? buf : "UTC"};
}

}  // namespace einheit::adapters::fw
