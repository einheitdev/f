/// @file history.cc
/// @brief Rings, rates and drop counts. See history.h.

#include "adapters/fw/history.h"

#include <algorithm>
#include <cmath>
#include <format>
#include <limits>
#include <utility>

namespace einheit::adapters::fw {
namespace {

constexpr double kNone = std::numeric_limits<double>::quiet_NaN();

// Floor division: a bucket number is right for times before the epoch
// too, which is where a test's small clock values live.
auto BucketOf(int64_t t_s, int step_s) -> int64_t {
  const int64_t q = t_s / step_s;
  return (t_s % step_s < 0) ? q - 1 : q;
}

auto SlotOf(int64_t bucket, size_t capacity) -> size_t {
  const auto cap = static_cast<int64_t>(capacity);
  return static_cast<size_t>(((bucket % cap) + cap) % cap);
}

}  // namespace

auto RateTracker::Update(uint64_t value, double t_s) -> double {
  double rate = kNone;
  if (has_ && value >= last_ && t_s > last_t_) {
    rate = static_cast<double>(value - last_) / (t_s - last_t_);
  }
  has_ = true;
  last_ = value;
  last_t_ = t_s;
  return rate;
}

Series::Series(std::vector<TierSpec> tiers) {
  for (const auto& spec : tiers) {
    if (spec.step_s <= 0 || spec.capacity == 0) continue;
    Tier t;
    t.spec = spec;
    t.ring.assign(spec.capacity, std::numeric_limits<float>::quiet_NaN());
    tiers_.push_back(std::move(t));
  }
}

auto Series::Spec(size_t tier) const -> TierSpec {
  return tier < tiers_.size() ? tiers_[tier].spec : TierSpec{0, 0};
}

auto Series::Emit(size_t tier, int64_t first, std::vector<float> values)
    -> void {
  if (sink_ && !values.empty()) sink_(tier, first, values);
}

auto Series::Push(int64_t t_s, double value) -> void {
  for (size_t i = 0; i < tiers_.size(); ++i) {
    auto& t = tiers_[i];
    const int64_t b = BucketOf(t_s, t.spec.step_s);
    if (!t.open) {
      t.open = true;
      t.bucket = b;
      t.first = b;
    } else if (b < t.bucket) {
      continue;
    } else if (b > t.bucket) {
      // Close the open bucket, and blank the ones nothing arrived in:
      // their slots still hold what was there a whole ring ago.
      const float closed = t.n > 0 ? static_cast<float>(
                                         t.sum / static_cast<double>(t.n))
                                   : std::numeric_limits<float>::quiet_NaN();
      t.ring[SlotOf(t.bucket, t.spec.capacity)] = closed;
      Emit(i, t.bucket, {closed});
      const auto cap = static_cast<int64_t>(t.spec.capacity);
      const int64_t from = std::max(t.bucket + 1, b - cap);
      for (int64_t skipped = from; skipped < b; ++skipped) {
        t.ring[SlotOf(skipped, t.spec.capacity)] =
            std::numeric_limits<float>::quiet_NaN();
      }
      if (from < b) {
        Emit(i, from,
             std::vector<float>(static_cast<size_t>(b - from),
                                std::numeric_limits<float>::quiet_NaN()));
      }
      t.bucket = b;
      t.sum = 0;
      t.n = 0;
    }
    if (std::isfinite(value)) {
      t.sum += value;
      ++t.n;
    }
  }
}

auto Series::Flush() -> void {
  for (size_t i = 0; i < tiers_.size(); ++i) {
    const auto& t = tiers_[i];
    if (!t.open || t.n == 0) continue;
    Emit(i, t.bucket,
         {static_cast<float>(t.sum / static_cast<double>(t.n))});
  }
}

auto Series::Restore(size_t tier, int64_t first, int64_t newest,
                     std::vector<float> ring) -> bool {
  if (tier >= tiers_.size()) return false;
  auto& t = tiers_[tier];
  if (t.open || ring.size() != t.spec.capacity || newest < first) {
    return false;
  }
  t.ring = std::move(ring);
  t.open = true;
  t.first = first;
  t.bucket = newest;
  const float v = t.ring[SlotOf(newest, t.spec.capacity)];
  t.sum = std::isfinite(v) ? v : 0;
  t.n = std::isfinite(v) ? 1 : 0;
  return true;
}

auto Series::ValueOf(const Tier& t, int64_t bucket) -> double {
  if (!t.open || bucket < t.first || bucket > t.bucket) return kNone;
  if (bucket == t.bucket) {
    return t.n > 0 ? t.sum / static_cast<double>(t.n) : kNone;
  }
  if (bucket <= t.bucket - static_cast<int64_t>(t.spec.capacity)) {
    return kNone;
  }
  return t.ring[SlotOf(bucket, t.spec.capacity)];
}

auto Series::Read(size_t tier, int64_t now_s, int64_t span_s) const
    -> Window {
  Window w;
  if (tier >= tiers_.size()) return w;
  const auto& t = tiers_[tier];
  w.step_s = t.spec.step_s;
  const int64_t want = std::max<int64_t>(1, span_s / t.spec.step_s);
  const auto n = static_cast<size_t>(
      std::min<int64_t>(want, static_cast<int64_t>(t.spec.capacity)));
  const int64_t last = BucketOf(now_s, t.spec.step_s);
  const int64_t first = last - static_cast<int64_t>(n) + 1;
  w.start_s = first * t.spec.step_s;
  w.values.reserve(n);
  for (int64_t b = first; b <= last; ++b) w.values.push_back(ValueOf(t, b));
  return w;
}

auto Series::Oldest() const -> int64_t {
  int64_t oldest = 0;
  for (const auto& t : tiers_) {
    if (!t.open) continue;
    const auto cap = static_cast<int64_t>(t.spec.capacity);
    const int64_t b = std::max(t.first, t.bucket - cap + 1);
    const int64_t at = b * t.spec.step_s;
    if (oldest == 0 || at < oldest) oldest = at;
  }
  return oldest;
}

auto Downsample(const Window& w, size_t max_points) -> Window {
  if (max_points < 2 || w.values.size() <= max_points) return w;
  // One more group than a plain division may need: the first is
  // aligned to a multiple of the coarser step, so that a point stands
  // for the same seconds in every read and does not shift as time goes.
  const size_t k = (w.values.size() + max_points - 2) / (max_points - 1);
  const int64_t first = w.start_s / w.step_s;
  const auto lead = static_cast<size_t>(
      ((first % static_cast<int64_t>(k)) + static_cast<int64_t>(k)) %
      static_cast<int64_t>(k));
  Window out;
  out.start_s = w.start_s - static_cast<int64_t>(lead) * w.step_s;
  out.step_s = w.step_s * static_cast<int>(k);
  const size_t total = w.values.size() + lead;
  out.values.reserve((total + k - 1) / k);
  for (size_t i = 0; i < total; i += k) {
    double sum = 0;
    size_t n = 0;
    for (size_t j = i; j < std::min(i + k, total); ++j) {
      if (j < lead) continue;
      const double v = w.values[j - lead];
      if (std::isfinite(v)) {
        sum += v;
        ++n;
      }
    }
    out.values.push_back(n > 0 ? sum / static_cast<double>(n) : kNone);
  }
  return out;
}

auto DefaultTiers(int sample_s) -> std::vector<TierSpec> {
  const int step = std::clamp(sample_s, 1, 10);
  return {
      {step, static_cast<size_t>(86400 / step)},
      {60, 30 * 1440},
      {3600, 365 * 24},
  };
}

auto ShortTiers(int sample_s) -> std::vector<TierSpec> {
  const int step = std::clamp(sample_s, 1, 10);
  return {
      {step, static_cast<size_t>(900 / step)},
      {10, 2160},
      {60, 1440},
  };
}

auto TierFor(const std::vector<TierSpec>& tiers, int64_t span_s)
    -> size_t {
  for (size_t i = 0; i < tiers.size(); ++i) {
    const auto held =
        static_cast<int64_t>(tiers[i].step_s) *
        static_cast<int64_t>(tiers[i].capacity);
    // A day of seconds is too many points for a day's plot: past six
    // hours a coarser tier that still holds the span is read instead.
    const bool fine_enough =
        span_s / tiers[i].step_s <= 6 * 3600 ||
        i + 1 >= tiers.size();
    if (held >= span_s && fine_enough) return i;
  }
  return tiers.empty() ? 0 : tiers.size() - 1;
}

auto TierForWindow(const std::vector<TierSpec>& tiers, int64_t span_s,
                   int64_t age_s) -> size_t {
  for (size_t i = 0; i < tiers.size(); ++i) {
    const auto held =
        static_cast<int64_t>(tiers[i].step_s) *
        static_cast<int64_t>(tiers[i].capacity);
    const bool fine_enough =
        span_s / tiers[i].step_s <= 6 * 3600 || i + 1 >= tiers.size();
    if (held >= std::max(span_s, age_s) && fine_enough) return i;
  }
  return tiers.empty() ? 0 : tiers.size() - 1;
}

auto ParseRange(std::string_view word, std::string_view fallback)
    -> RangeSpec {
  static const std::pair<const char*, int64_t> kWords[] = {
      {"15m", 900},         {"1h", 3600},        {"6h", 6 * 3600},
      {"24h", 24 * 3600},   {"7d", 7 * 86400},   {"30d", 30 * 86400},
      {"1y", 365 * 86400}};
  for (const auto& [w, span] : kWords) {
    if (word == w) {
      return {w, TierFor(DefaultTiers(1), span), span};
    }
  }
  if (fallback == word) return ParseRange("1h", "1h");
  return ParseRange(fallback, fallback);
}

DropStats::DropStats(size_t max_minutes, size_t max_keys)
    : max_minutes_(std::max<size_t>(1, max_minutes)),
      max_keys_(std::max<size_t>(1, max_keys)) {}

auto DropStats::RuleKey(const DropFact& fact) -> std::string {
  if (fact.rule.empty()) return std::format("{} · (rule not named)",
                                            fact.zone);
  return std::format("{} · {} :{}", fact.zone, fact.rule, fact.line);
}

auto DropStats::Count(Bucket* b, Dim dim, const std::string& key) -> void {
  auto& map = b->by[static_cast<size_t>(dim)];
  auto it = map.find(key);
  if (it == map.end() && map.size() >= max_keys_) {
    ++map[kOtherKey];
    return;
  }
  ++map[key];
}

auto DropStats::Add(const DropFact& fact) -> void {
  const int64_t minute = BucketOf(fact.time_s, 60);
  if (buckets_.empty() || minute > buckets_.back().minute) {
    buckets_.push_back(Bucket{.minute = minute});
    while (buckets_.size() > max_minutes_) buckets_.pop_front();
  }
  // An event stamped before the newest bucket (events arrive in order,
  // so only a clock step does this) is counted in the newest one.
  auto& b = buckets_.back();
  ++b.total;
  Count(&b, Dim::kSource, fact.src);
  Count(&b, Dim::kZone, fact.zone);
  Count(&b, Dim::kRule, RuleKey(fact));

  if (last_.find(fact.src) == last_.end()) {
    last_order_.push_back(fact.src);
    while (last_order_.size() > max_keys_ * 8) {
      last_.erase(last_order_.front());
      last_order_.pop_front();
    }
  }
  last_[fact.src] = fact;
}

auto DropStats::Top(Dim dim, int64_t since_s, size_t n,
                    int64_t until_s) const -> std::vector<KeyCount> {
  std::unordered_map<std::string, uint64_t> sum;
  const int64_t first = BucketOf(since_s, 60);
  const int64_t last =
      until_s == kNoEnd ? kNoEnd : BucketOf(until_s - 1, 60);
  for (const auto& b : buckets_) {
    if (b.minute < first || b.minute > last) continue;
    for (const auto& [k, c] : b.by[static_cast<size_t>(dim)]) sum[k] += c;
  }
  std::vector<KeyCount> out;
  out.reserve(sum.size());
  for (auto& [k, c] : sum) out.push_back({k, c});
  std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
    return a.count != b.count ? a.count > b.count : a.key < b.key;
  });
  if (out.size() > n) out.resize(n);
  return out;
}

auto DropStats::Total(int64_t since_s, int64_t until_s) const
    -> uint64_t {
  uint64_t total = 0;
  const int64_t first = BucketOf(since_s, 60);
  const int64_t last =
      until_s == kNoEnd ? kNoEnd : BucketOf(until_s - 1, 60);
  for (const auto& b : buckets_) {
    if (b.minute >= first && b.minute <= last) total += b.total;
  }
  return total;
}

auto DropStats::LastFrom(const std::string& src) const -> const DropFact* {
  const auto it = last_.find(src);
  return it == last_.end() ? nullptr : &it->second;
}

}  // namespace einheit::adapters::fw
