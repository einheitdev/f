/// @file time_range.h
/// @brief A period of time as both clients name it: the console's time
/// range picker (`from=` / `to=` in a page's address) and the CLI's
/// `show log since <x> until <y>`.
///
/// One grammar, so that what a link says and what an operator types
/// are read the same way:
///
///   now                    the moment the request is answered
///   now-1h, 1h, last 1h    that long before now; units s, m (min),
///                          h, d, w, mo (30 d), y (365 d), in short or
///                          long words, and in sequence: 1h30m
///   2026-12-09T10:00:00Z   ISO 8601 with its zone (Z, +01:00, +0100);
///                          seconds and a fraction may be left out, a
///                          space may stand for the T, and a date alone
///                          is its midnight. Without a zone only where
///                          the caller says which zone it means
///   @1765274400            seconds since the epoch (journalctl's way)
///   today, yesterday       midnight of the day, or of the day before
///   14:30, 14:30:05        that time of today
///
/// today, yesterday and a time of day are read in
/// TimeRangeOptions::zone_offset_s, and in UTC when it is unset.
///
/// and the console's old `range=` words (15m, 1h, 6h, 24h, 7d, 30d, 1y),
/// which are `from=now-<word>`.
///
/// Nothing here reads the clock, and only BoxZone reads the time zone:
/// both are arguments everywhere else, which is what makes it testable.
#ifndef INCLUDE_ADAPTERS_FW_TIME_RANGE_H_
#define INCLUDE_ADAPTERS_FW_TIME_RANGE_H_

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace einheit::adapters::fw {

/// A period, `since` to `until`, in seconds since the epoch.
struct TimeRange {
  int64_t since = 0;
  int64_t until = 0;
  /// The end is now: the range moves with the clock.
  bool live = false;
  /// The two ends in the grammar, as an address carries them: `now`,
  /// `now-<duration>` or an ISO time in UTC (`2026-12-09T10:00:00Z`).
  std::string from;
  std::string to;
};

/// What a caller allows of a range.
struct TimeRangeOptions {
  /// The longest span, seconds; a longer range keeps its end and starts
  /// later. 0 is no limit.
  int64_t longest_s = 0;
  /// The zone an ISO time without one is read in, as seconds east of
  /// UTC. Unset: such a time is refused.
  std::optional<int64_t> zone_offset_s;
};

/// The longest a relative duration may be: ten years.
inline constexpr int64_t kLongestDuration = 10 * 365 * 86400LL;

/// A duration: `90s`, `15m`, `15 min`, `1h30m`, `2 days`, `1w`.
/// @returns Seconds, more than 0 and at most kLongestDuration.
auto ParseDuration(std::string_view text)
    -> std::expected<int64_t, std::string>;

/// A duration in the grammar's shortest words: 5400 is `1h30m`.
auto DurationToken(int64_t seconds) -> std::string;

/// One end of a range, as seconds since the epoch.
/// @param text `now`, a duration back from now, an ISO time, `@<s>`.
/// @param now The clock, seconds since the epoch.
auto ParseTimePoint(std::string_view text, int64_t now,
                    const TimeRangeOptions& options = {})
    -> std::expected<int64_t, std::string>;

/// A range from its two ends.
///
/// An empty `to` is now. An end after now is pulled back to now: there
/// is nothing yet to show of the future. Refused: an empty or unreadable
/// `from`, a start that is not before the end, one before the epoch.
/// A range longer than `options.longest_s` starts later.
auto ParseTimeRange(std::string_view from, std::string_view to,
                    int64_t now, const TimeRangeOptions& options = {})
    -> std::expected<TimeRange, std::string>;

/// The last `seconds` up to now.
auto LastRange(int64_t seconds, int64_t now) -> TimeRange;

/// A range as a page's address gives it: `from` and `to` when `from` is
/// there, else the old `range` word (15m, 1h, 6h, 24h, 7d, 30d, 1y),
/// else the last `default_s`. What cannot be read is the default, and
/// the second member says why; it is empty when all was well.
auto TimeRangeOfQuery(std::string_view from, std::string_view to,
                      std::string_view range, int64_t now,
                      int64_t default_s,
                      const TimeRangeOptions& options = {})
    -> std::pair<TimeRange, std::string>;

/// The old `range=` word a live range is exactly, or empty.
auto RangeWord(const TimeRange& r) -> std::string;

/// An ISO time in UTC: `2026-12-09T10:00:00Z`.
auto IsoUtc(int64_t t) -> std::string;

/// A range in words, as a person reads it: `Last 1 hour`, `Today`,
/// `Yesterday`, `This week`, `9 Dec 10:00 to 14:30`,
/// `9 Dec 10:00 to 10 Dec 08:00`, `9 Dec 10:00 to now`. Days and times
/// are in the zone `zone_offset_s` east of UTC; a year is written when
/// it is not the year of `now`. Weeks start on Monday.
auto TimeRangeWords(const TimeRange& r, int64_t now,
                    int64_t zone_offset_s = 0) -> std::string;

/// The zone this machine writes times in at `t`: seconds east of UTC
/// and its abbreviation (`CET`, `UTC`), from the C library's local time
/// (TZ, /etc/localtime).
struct Zone {
  int64_t offset_s = 0;
  std::string name;
};
auto BoxZone(int64_t t) -> Zone;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_TIME_RANGE_H_
