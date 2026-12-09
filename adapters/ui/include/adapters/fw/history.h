/// @file history.h
/// @brief The dashboard's memory: rates over the last year, and what
/// the recent drops had in common.
///
/// `fd` keeps no history. The dashboard's sampler asks it every
/// `--sample-ms` anyway, so it keeps what it saw: each value at full
/// resolution for a day, averaged into minutes for thirty days and into
/// hours for a year. A series can hand what it closes to a sink, which
/// is how `HistoryStore` (history_store.h) keeps it on disk across a
/// restart, and be given it back (`Restore`).
///
/// Nothing here knows about `fd`, Crow or the clock: every function
/// takes its time as an argument, which is what makes the wraparound,
/// the gaps and a counter that starts again testable.

#ifndef INCLUDE_ADAPTERS_FW_HISTORY_H_
#define INCLUDE_ADAPTERS_FW_HISTORY_H_

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace einheit::adapters::fw {

/// A rate from a counter that only grows.
///
/// The first reading has no rate: there is nothing to subtract it
/// from. A reading below the last one means the counter started again
/// (a policy reload restarts the policy's counters; a restarted `fd`
/// restarts everything), and the packets between the two readings are
/// not known, so that sample has no rate either rather than a negative
/// or an enormous one. "No rate" is NaN, which a plot draws as a gap.
class RateTracker {
 public:
  /// Take a reading.
  /// @param value The counter now.
  /// @param t_s When, in seconds on any steady clock.
  /// @returns Units per second since the last reading, or NaN.
  auto Update(uint64_t value, double t_s) -> double;

  /// Forget the last reading: the next one has no rate.
  auto Reset() -> void { has_ = false; }

 private:
  bool has_ = false;
  uint64_t last_ = 0;
  double last_t_ = 0;
};

/// One resolution of a series: `capacity` buckets of `step_s` seconds.
struct TierSpec {
  int step_s = 1;
  size_t capacity = 0;
};

/// A stretch of a series, oldest first. `values[i]` is the mean of the
/// samples in the `step_s` seconds from `start_s + i * step_s`; NaN
/// where there was none.
struct Window {
  int64_t start_s = 0;
  int step_s = 1;
  std::vector<double> values;
};

/// `w` in at most `max_points` values: each the mean of the known
/// values of `ceil(n / max_points)` neighbours, NaN where none is known.
/// `start_s` stays; `step_s` grows by the same factor.
auto Downsample(const Window& w, size_t max_points) -> Window;

/// One value over time, at several resolutions at once.
///
/// Each tier is a ring: a bucket's slot is its number modulo the
/// capacity, so writing is O(1) and old buckets are overwritten in
/// place. A sample goes into every tier's open bucket; a bucket closes
/// when a sample for a later one arrives, as the mean of what it
/// received. Buckets nothing arrived in (the dashboard was not
/// sampling, or `fd` was not answering) read NaN, never zero and never
/// the last value. Values are kept as floats: they are rates, and a
/// year of three tiers is half a megabyte a series.
class Series {
 public:
  /// What a tier wrote: `values` for the buckets from `first`, in
  /// order. A closed bucket is one value; a silence is a run of NaN.
  using Sink = std::function<void(size_t tier, int64_t first,
                                  const std::vector<float>& values)>;

  /// @param tiers Finest first.
  explicit Series(std::vector<TierSpec> tiers);

  /// Add a sample. NaN is "no value at this time": it opens the bucket
  /// without adding to it. A time before the newest bucket (the wall
  /// clock stepped back) is ignored.
  /// @param t_s Seconds since the epoch.
  /// @param value The sample.
  auto Push(int64_t t_s, double value) -> void;

  /// Read the newest `span_s` seconds of a tier, ending at `now_s`.
  /// @param tier Index into the tiers given at construction.
  /// @param now_s The right edge.
  /// @param span_s How far back; capped at what the tier holds.
  /// @returns The window; empty values for a tier that does not exist.
  auto Read(size_t tier, int64_t now_s, int64_t span_s) const -> Window;

  /// The start of the oldest second any tier still holds a bucket
  /// for, or 0 when nothing was ever pushed or restored.
  auto Oldest() const -> int64_t;

  /// How many tiers there are.
  auto Tiers() const -> size_t { return tiers_.size(); }

  /// A tier's resolution; {0, 0} for one that does not exist.
  auto Spec(size_t tier) const -> TierSpec;

  /// Hand every bucket written from now on to `sink`.
  auto SetSink(Sink sink) -> void { sink_ = std::move(sink); }

  /// Write each open bucket's mean so far to the sink, so that a
  /// restart loses at most what came after the last flush.
  auto Flush() -> void;

  /// Put back what a store kept of a tier: its ring (`capacity` values,
  /// a bucket's slot its number modulo the capacity), the oldest bucket
  /// it ever held and the newest one written. The newest is opened
  /// again with its value, so a sample in the same bucket joins it.
  /// Refused (nothing changes) when the ring is not the tier's size or
  /// the tier has seen a sample already.
  auto Restore(size_t tier, int64_t first, int64_t newest,
               std::vector<float> ring) -> bool;

 private:
  struct Tier {
    TierSpec spec;
    std::vector<float> ring;
    // The open bucket and what it has received.
    bool open = false;
    int64_t bucket = 0;
    double sum = 0;
    size_t n = 0;
    // The oldest bucket ever closed or opened: nothing before it.
    int64_t first = 0;
  };

  static auto ValueOf(const Tier& t, int64_t bucket) -> double;
  auto Emit(size_t tier, int64_t first, std::vector<float> values) -> void;

  std::vector<Tier> tiers_;
  Sink sink_;
};

/// The tiers a kept dashboard series uses: `sample_s` steps for a day,
/// a minute for thirty days, an hour for a year.
auto DefaultTiers(int sample_s) -> std::vector<TierSpec>;

/// The tiers of a series past the history's budget, in memory only:
/// `sample_s` steps for 15 minutes, 10 s for 6 hours, a minute for a
/// day.
auto ShortTiers(int sample_s) -> std::vector<TierSpec>;

/// Which tier and span a time-range word selects.
struct RangeSpec {
  /// The word as accepted: 15m, 1h, 6h, 24h, 7d, 30d or 1y.
  std::string word = "1h";
  size_t tier = 0;
  int64_t span_s = 3600;
};

/// The most points a plot is sent; a longer window is averaged down.
inline constexpr size_t kPlotPoints = 1000;

/// Parse a time-range word. Anything else is `fallback`.
auto ParseRange(std::string_view word, std::string_view fallback = "1h")
    -> RangeSpec;

/// The finest tier of `tiers` that holds `span_s`, or the last.
auto TierFor(const std::vector<TierSpec>& tiers, int64_t span_s) -> size_t;

/// The finest tier of `tiers` that still holds `age_s` back from now
/// and draws `span_s` in few enough points, or the last: a window of
/// `span_s` that starts `age_s` ago.
auto TierForWindow(const std::vector<TierSpec>& tiers, int64_t span_s,
                   int64_t age_s) -> size_t;

/// One dropped packet, as far as the aggregation cares.
struct DropFact {
  int64_t time_s = 0;
  uint64_t seq = 0;
  std::string zone;
  std::string src;
  std::string dst;
  uint16_t dst_port = 0;
  std::string proto;
  /// The deciding rule as the policy wrote it, and its line.
  std::string rule;
  int line = 0;
};

/// A key and how often it was seen.
struct KeyCount {
  std::string key;
  uint64_t count = 0;
};

/// What the recorded drops of the last day had in common: counts per
/// source, per zone and per deciding rule, in one-minute buckets.
///
/// A bucket keeps at most `max_keys` distinct keys per dimension; what
/// arrives after that is counted under `kOtherKey`, so a scan from ten
/// thousand sources costs a bounded amount of memory and still adds up.
class DropStats {
 public:
  /// Which question a count answers.
  enum class Dim { kSource, kZone, kRule };

  /// The key the overflow of a full bucket is counted under.
  static constexpr const char* kOtherKey = "(other)";

  /// @param max_minutes Buckets kept.
  /// @param max_keys Distinct keys per bucket and dimension.
  explicit DropStats(size_t max_minutes = 1440, size_t max_keys = 512);

  /// Count one drop.
  auto Add(const DropFact& fact) -> void;

  /// The most frequent keys from `since_s` to `until_s`.
  /// @param dim The dimension.
  /// @param since_s Left edge; a bucket counts when it ends after it.
  /// @param n At most this many, most frequent first.
  /// @param until_s Right edge; a bucket counts when it starts before
  /// it.
  auto Top(Dim dim, int64_t since_s, size_t n,
           int64_t until_s = kNoEnd) const -> std::vector<KeyCount>;

  /// Drops counted from `since_s` to `until_s`.
  auto Total(int64_t since_s, int64_t until_s = kNoEnd) const -> uint64_t;

  /// No right edge.
  static constexpr int64_t kNoEnd = INT64_MAX;

  /// The last drop seen from `src`, or nullptr.
  auto LastFrom(const std::string& src) const -> const DropFact*;

  /// The label a rule is counted under: `<zone> · <rule> :<line>`.
  static auto RuleKey(const DropFact& fact) -> std::string;

 private:
  struct Bucket {
    int64_t minute = 0;
    uint64_t total = 0;
    std::unordered_map<std::string, uint64_t> by[3];
  };

  auto Count(Bucket* b, Dim dim, const std::string& key) -> void;

  size_t max_minutes_;
  size_t max_keys_;
  std::deque<Bucket> buckets_;
  // Bounded like the buckets: the least recently seen go first.
  std::unordered_map<std::string, DropFact> last_;
  std::deque<std::string> last_order_;
};

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_HISTORY_H_
