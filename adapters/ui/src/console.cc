/// @file console.cc
/// @brief The console pages' state and view models. See console.h.

#include "adapters/fw/console.h"

#include <algorithm>
#include <cmath>
#include <ctime>
#include <format>
#include <limits>
#include <set>
#include <utility>

#include "adapters/fw/conntrack_page.h"
#include "adapters/fw/fwl_highlight.h"
#include "adapters/fw/names_page.h"
#include "einheit/ui/numbers.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace numbers = ::einheit::ui::numbers;

constexpr double kNone = std::numeric_limits<double>::quiet_NaN();
constexpr const char* kMiddot = " · ";
constexpr const char* kArrow = " → ";

auto Str(const json& j, const char* key) -> std::string {
  if (!j.is_object()) return {};
  const auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>()
                                          : std::string();
}

auto Num(const json& j, const char* key) -> int64_t {
  if (!j.is_object()) return 0;
  const auto it = j.find(key);
  if (it == j.end()) return 0;
  if (it->is_number_integer()) return it->get<int64_t>();
  if (it->is_number()) return static_cast<int64_t>(it->get<double>());
  return 0;
}

auto Flag(const json& j, const char* key) -> bool {
  if (!j.is_object()) return false;
  const auto it = j.find(key);
  return it != j.end() && it->is_boolean() && it->get<bool>();
}

auto Sub(const json& j, const char* key) -> const json& {
  static const json kEmpty = json::object();
  if (!j.is_object()) return kEmpty;
  const auto it = j.find(key);
  return it != j.end() && it->is_object() ? *it : kEmpty;
}

auto Arr(const json& j, const char* key) -> const json& {
  static const json kEmpty = json::array();
  if (!j.is_object()) return kEmpty;
  const auto it = j.find(key);
  return it != j.end() && it->is_array() ? *it : kEmpty;
}

auto LocalTime(int64_t s) -> std::tm {
  const auto t = static_cast<std::time_t>(s);
  std::tm tm{};
  localtime_r(&t, &tm);
  return tm;
}

auto Clock(int64_t s, bool seconds) -> std::string {
  const auto tm = LocalTime(s);
  return seconds ? std::format("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min,
                               tm.tm_sec)
                 : std::format("{:02}:{:02}", tm.tm_hour, tm.tm_min);
}

// The time of day for today, the weekday and time for another day.
auto When(int64_t s, int64_t now_s) -> std::string {
  static constexpr const char* kDays[] = {"Sun", "Mon", "Tue", "Wed",
                                          "Thu", "Fri", "Sat"};
  const auto tm = LocalTime(s);
  const auto now = LocalTime(now_s);
  if (tm.tm_yday == now.tm_yday && tm.tm_year == now.tm_year) {
    return Clock(s, false);
  }
  return std::format("{} {}", kDays[tm.tm_wday % 7], Clock(s, false));
}

auto ClockMs(int64_t ns) -> std::string {
  return std::format("{}.{:03}", Clock(ns / 1'000'000'000, true),
                     (ns / 1'000'000) % 1000);
}

auto ZoneAbbrev(int64_t s) -> std::string {
  const auto tm = LocalTime(s);
  char buf[16] = {};
  std::strftime(buf, sizeof(buf), "%Z", &tm);
  return buf;
}

auto Short(const std::string& sha) -> std::string { return sha.substr(0, 7); }

auto Lower(std::string s) -> std::string {
  for (auto& c : s) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return s;
}

auto Words(const std::string& q) -> std::vector<std::string> {
  std::vector<std::string> out;
  std::string cur;
  for (const char c : Lower(q)) {
    if (c == ' ' || c == '\t') {
      if (!cur.empty()) out.push_back(std::move(cur));
      cur.clear();
    } else {
      cur.push_back(c);
    }
  }
  if (!cur.empty()) out.push_back(std::move(cur));
  return out;
}

auto AnyOf(const std::vector<std::string>& wanted, const std::string& have)
    -> bool {
  return wanted.empty() ||
         std::find(wanted.begin(), wanted.end(), have) != wanted.end();
}

auto HasAllWords(const std::string& q, const std::string& haystack) -> bool {
  const auto hay = Lower(haystack);
  for (const auto& w : Words(q)) {
    if (hay.find(w) == std::string::npos) return false;
  }
  return true;
}

auto Endpoint(const std::string& addr, int64_t port) -> std::string {
  if (port == 0) return addr;
  if (addr.find(':') != std::string::npos) {
    return std::format("[{}]:{}", addr, port);
  }
  return std::format("{}:{}", addr, port);
}

auto Initials(std::string_view user) -> std::string {
  std::string out;
  for (const char c : user) {
    if (out.size() >= 2) break;
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9')) {
      out.push_back(c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A')
                                         : c);
    }
  }
  return out.empty() ? "?" : out;
}

auto Finite(double v) -> json {
  return std::isfinite(v) ? json(v) : json(nullptr);
}

// One navigation entry and who may see it. Phase 1 is read-only, so
// everything is a viewer's; the write pages that follow name a role.
struct NavItem {
  const char* label;
  const char* slug;
  const char* href;
  const char* live;
  NavRole min_role;
};
struct NavSection {
  const char* label;
  const char* slug;
  const char* href;
  const char* icon;
  const char* key;
  NavRole min_role;
  std::vector<NavItem> items;
};

auto NavTree() -> const std::vector<NavSection>& {
  static const std::vector<NavSection> kTree = {
      {"Overview", "overview", "/", "overview", "o", NavRole::kViewer, {}},
      {"Traffic", "traffic", "/traffic/drops", "traffic", "t",
       NavRole::kViewer,
       {{"Drops", "traffic.drops", "/traffic/drops", "n_drops",
         NavRole::kViewer},
        {"Connections", "traffic.connections", "/traffic/connections",
         "n_conns", NavRole::kViewer},
        {"NAT", "traffic.nat", "/traffic/nat", "n_nat", NavRole::kViewer},
        {"Leases", "traffic.leases", "/traffic/leases", "n_leases",
         NavRole::kViewer}}},
      {"Policy", "policy", "/policy/rules", "policy", "p", NavRole::kViewer,
       {{"Rules", "policy.rules", "/policy/rules", "n_rules",
         NavRole::kViewer},
        {"Forwards", "policy.forwards", "/policy/forwards", "n_forwards",
         NavRole::kViewer},
        {"Tables", "policy.tables", "/policy/tables", "n_tables",
         NavRole::kViewer},
        {"Names", "policy.names", "/policy/names", "n_names",
         NavRole::kViewer},
        {"Editor", "policy.editor", "/policy/editor", "n_editor",
         NavRole::kViewer},
        {"Loaded", "policy.loaded", "/policy", "n_loaded",
         NavRole::kViewer},
        {"Counters", "policy.counters", "/counters", "n_counters",
         NavRole::kViewer}}},
      {"Network", "network", "/network/interfaces", "network", "n",
       NavRole::kViewer,
       {{"Interfaces", "network.interfaces", "/network/interfaces",
         "n_ifaces", NavRole::kViewer},
        {"Zones", "network.zones", "/zones", "n_zones", NavRole::kViewer},
        {"DHCP", "network.dhcp", "/network/dhcp", "n_dhcp",
         NavRole::kViewer},
        {"DNS", "network.dns", "/network/dns", "n_dns", NavRole::kViewer},
        {"NTP", "network.ntp", "/network/ntp", "n_ntp", NavRole::kViewer},
        {"Routes", "network.routes", "/network/routes", "n_routes",
         NavRole::kViewer},
        {"Logging", "network.logging", "/network/logging", "n_logging",
         NavRole::kViewer},
        {"Diagnostics", "network.diagnostics", "/network/diagnostics",
         "n_diagnostics", NavRole::kViewer}}},
      // Every change, whatever it touches: the candidates to read and
      // apply, the change that waits, and the history.
      {"Changes", "changes", "/changes", "changes", "c", NavRole::kViewer,
       {{"Pending", "changes.pending", "/changes/pending", "n_pending",
         NavRole::kViewer},
        {"History", "changes.history", "/changes/history", "n_history",
         NavRole::kViewer}}},
      // Settings is the box's: a page of its own (the change rules and
      // the box), and the pages under it. What is the signed-in user's
      // own is My account (/account), in the account menu.
      {"Settings", "system", "/settings", "system", "s", NavRole::kViewer,
       {{"Access", "system.access", "/settings/access", "n_access",
         NavRole::kViewer},
        {"Backup", "system.backup", "/settings/backup", "n_backup",
         NavRole::kViewer},
        {"Updates", "system.updates", "/settings/updates", "n_updates",
         NavRole::kViewer},
        {"Monitoring", "system.monitoring", "/settings/monitoring",
         "n_monitoring", NavRole::kViewer},
        {"Logs", "system.logs", "/settings/logs", "n_logs",
         NavRole::kOperator}}},
  };
  return kTree;
}

}  // namespace

auto ParseNavRole(std::string_view role) -> NavRole {
  if (role == "admin") return NavRole::kAdmin;
  if (role == "operator") return NavRole::kOperator;
  return NavRole::kViewer;
}

auto SpliceRaw(std::string html, std::string_view marker,
               std::string_view raw) -> std::string {
  if (const auto at = html.find(marker); at != std::string::npos) {
    html.replace(at, marker.size(), raw);
  }
  return html;
}

// Every number of the console is written by einheit-ui's formatter,
// in the format of the person the page is for (numbers::Current: the
// preferences of the request's user). Outside a request (a fragment
// pushed to everyone) it is the default, and the page writes the
// marked numbers again (console.js).
auto FormatCount(uint64_t n) -> std::string {
  return numbers::Format(numbers::Text(n), numbers::Kind::kCount,
                         numbers::Current());
}

auto FormatRate(double per_s) -> std::string {
  if (!std::isfinite(per_s)) return "–";
  return numbers::Format(numbers::Text(per_s), numbers::Kind::kRate,
                         numbers::Current());
}

auto FormatBits(double bits_per_s) -> std::string {
  if (!std::isfinite(bits_per_s)) return "–";
  return numbers::Format(numbers::Text(bits_per_s), numbers::Kind::kBits,
                         numbers::Current());
}

auto StampSeconds(std::string_view stamp) -> int64_t {
  // 20261207T082737Z: a bundle's name, the UTC second it was made.
  if (stamp.size() != 16 || stamp[8] != 'T' || stamp[15] != 'Z') return 0;
  for (std::size_t i = 0; i < 15; ++i) {
    if (i != 8 && (stamp[i] < '0' || stamp[i] > '9')) return 0;
  }
  auto num = [&](std::size_t at, std::size_t n) {
    int v = 0;
    for (std::size_t i = at; i < at + n; ++i) v = v * 10 + (stamp[i] - '0');
    return v;
  };
  std::tm tm{};
  tm.tm_year = num(0, 4) - 1900;
  tm.tm_mon = num(4, 2) - 1;
  tm.tm_mday = num(6, 2);
  tm.tm_hour = num(9, 2);
  tm.tm_min = num(11, 2);
  tm.tm_sec = num(13, 2);
  return static_cast<int64_t>(timegm(&tm));
}

auto FormatBytes(uint64_t bytes) -> std::string {
  return numbers::Format(numbers::Text(bytes), numbers::Kind::kBytes,
                         numbers::Current());
}

namespace {

// A rate under a heading that says "/s" already.
auto PerSecond(double v) -> std::string {
  if (!std::isfinite(v)) return "\u2013";
  return numbers::Format(numbers::Text(v), numbers::Kind::kPerSecond,
                         numbers::Current());
}

// The decimal text a page marks a number with (data-n), or "" for
// one that is not known.
auto RawOf(double v) -> std::string {
  return std::isfinite(v) ? numbers::Text(v) : std::string();
}

}  // namespace

auto FormatDuration(int64_t s) -> std::string {
  if (s < 0) s = 0;
  // The smaller unit only when it is not zero: a ttl is "10m".
  auto two = [](int64_t big, const char* b, int64_t small, const char* u) {
    return small == 0 ? std::format("{}{}", big, b)
                      : std::format("{}{} {}{}", big, b, small, u);
  };
  if (s >= 86400) return two(s / 86400, "d", s % 86400 / 3600, "h");
  if (s >= 3600) return two(s / 3600, "h", s % 3600 / 60, "m");
  if (s >= 60) return two(s / 60, "m", s % 60, "s");
  return std::format("{}s", s);
}

auto FormatAge(int64_t s) -> std::string {
  if (s < 0) s = 0;
  if (s >= 86400) return std::format("{}d", s / 86400);
  if (s >= 3600) return std::format("{}h", s / 3600);
  if (s >= 60) return std::format("{}m", s / 60);
  return std::format("{}s", s);
}

auto SparkPoints(const std::vector<double>& values, int w, int h)
    -> std::string {
  double max = 0;
  size_t known = 0;
  for (const double v : values) {
    if (!std::isfinite(v)) continue;
    max = std::max(max, v);
    ++known;
  }
  if (known < 2 || values.size() < 2) return {};
  if (max <= 0) max = 1;
  std::string out;
  for (size_t i = 0; i < values.size(); ++i) {
    if (!std::isfinite(values[i])) continue;
    const double x = static_cast<double>(w) * static_cast<double>(i) /
                     static_cast<double>(values.size() - 1);
    const double y = static_cast<double>(h - 1) -
                     values[i] / max * static_cast<double>(h - 2);
    if (!out.empty()) out.push_back(' ');
    out += std::format("{:.1f},{:.1f}", x, y);
  }
  return out;
}

Console::Console(ConsoleConfig cfg) : cfg_(std::move(cfg)) {}

auto Console::DropCursor() const -> uint64_t {
  std::lock_guard<std::mutex> lk(mu_);
  return drop_cursor_;
}

/// What says that fd may have another policy in the packet path than
/// when it was last asked for its rules.
///
/// Not the time of the last reload alone: fd goes back to an earlier
/// bundle when a confirm window runs out or a change is reverted, and
/// that is not a reload in its counters. A console that asked only
/// after a reload went on showing the abandoned policy's rules and
/// digest, and said "the file differs" of a file fd had put back. So
/// the bundle in the path and how the last window ended count too.
static auto LoadedStamp(const json& status) -> std::string {
  const auto& last = Sub(status, "policy_last_change");
  return std::format("{}|{}|{}|{}|{}",
                     Num(Sub(status, "reloads"), "last_ok_s"),
                     Str(Sub(status, "bundle"), "current"),
                     Str(last, "id"), Str(last, "state"),
                     Flag(status, "policy_unconfirmed"));
}

auto Console::WantsRules(const json& status) const -> bool {
  std::lock_guard<std::mutex> lk(mu_);
  if (!Flag(status, "connected")) return false;
  return !rules_asked_ || LoadedStamp(status) != rules_stamp_;
}

auto Console::SourcePath() const -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  return Str(Sub(rules_.body, "source"), "path");
}

auto Console::Connected() const -> bool { return Flag(status_, "connected"); }

auto Console::FdError() const -> std::string {
  auto e = Str(status_, "error");
  return e.empty() ? "fd is not answering" : e;
}

auto Console::MakeSeries(const std::string& name) const -> Series {
  if (cfg_.make_series) return cfg_.make_series(name);
  return Series(ShortTiers((cfg_.sample_ms + 500) / 1000));
}

auto Console::Record(const std::string& name, int64_t now_s, double v)
    -> void {
  auto it = series_.find(name);
  if (it == series_.end()) {
    // A policy can declare any number of counters; the dashboard's
    // memory is not theirs to spend.
    if (series_.size() >= 256) return;
    it = series_.emplace(name, MakeSeries(name)).first;
  }
  it->second.Push(now_s, v);
}

auto Console::ReadSeries(const std::string& name, int64_t since_s,
                         int64_t until_s) const -> Window {
  const auto it = series_.find(name);
  // The shape of the window, with nothing in it.
  const Series blank(ShortTiers((cfg_.sample_ms + 500) / 1000));
  const Series& s = it == series_.end() ? blank : it->second;
  std::vector<TierSpec> tiers;
  for (size_t i = 0; i < s.Tiers(); ++i) tiers.push_back(s.Spec(i));
  const int64_t span = std::max<int64_t>(1, until_s - since_s);
  // The finest tier that still holds the window's start; a series kept
  // in memory only holds a day, and reads as gaps before that.
  const auto tier =
      TierForWindow(tiers, span, std::max<int64_t>(0, now_s_ - since_s));
  auto w = s.Read(tier, until_s, span);
  if (!tiers.empty()) {
    // Pad the front with gaps, so that every series of a plot spans the
    // range asked for.
    const int64_t step = tiers[tier].step_s;
    const auto have = static_cast<int64_t>(w.values.size()) * step;
    if (have < span) {
      const auto missing = static_cast<size_t>((span - have) / step);
      w.values.insert(w.values.begin(), missing, kNone);
      w.start_s -= static_cast<int64_t>(missing) * step;
    }
  }
  return Downsample(w, kPlotPoints);
}

auto Console::PeriodOf(std::string_view range, std::string_view from,
                       std::string_view to, int64_t default_s) const
    -> std::pair<TimeRange, std::string> {
  // Before the first sample the console has no time of its own yet.
  const int64_t now = now_s_ > 0 ? now_s_ : std::time(nullptr);
  return TimeRangeOfQuery(from, to, range, now, default_s,
                          {.longest_s = kLongestPlot});
}

auto Console::RangeOf(std::string_view range, std::string_view from,
                      std::string_view to, int64_t default_s) const
    -> json {
  std::lock_guard<std::mutex> lk(mu_);
  return RangeJson(range, from, to, default_s);
}

auto Console::RangeJson(std::string_view range, std::string_view from,
                        std::string_view to, int64_t default_s) const
    -> json {
  const auto [r, error] = PeriodOf(range, from, to, default_s);
  int64_t oldest = 0;
  for (const auto& [_, series] : series_) {
    const auto o = series.Oldest();
    if (o > 0 && (oldest == 0 || o < oldest)) oldest = o;
  }
  const int64_t now = now_s_ > 0 ? now_s_ : std::time(nullptr);
  const auto zone = BoxZone(now);
  return {{"from", r.from},
          {"to", r.to},
          {"live", r.live},
          {"since", r.since},
          {"until", r.until},
          {"words", TimeRangeWords(r, now, zone.offset_s)},
          {"zone", zone.name},
          {"zone_offset_s", zone.offset_s},
          {"oldest_s", oldest},
          {"longest_s", kLongestPlot},
          {"note", "The plots hold what this console sampled since it "
                   "started, for a year at most."},
          {"error", error}};
}

auto Console::LatestOf(const std::string& name) const -> double {
  const auto it = series_.find(name);
  if (it == series_.end()) return kNone;
  // The mean of the last ten seconds, not the last sample: a number a
  // person reads must not flicker between 0 and 7 because drops come
  // in bursts. The plot keeps every sample.
  const auto w = it->second.Read(0, now_s_, 10);
  double sum = 0;
  size_t n = 0;
  for (const double v : w.values) {
    if (!std::isfinite(v)) continue;
    sum += v;
    ++n;
  }
  return n > 0 ? sum / static_cast<double>(n) : kNone;
}

auto Console::Spark(const std::string& name) const -> std::string {
  const auto it = series_.find(name);
  if (it == series_.end()) return {};
  // Forty minutes, in 240 points.
  return SparkPoints(
      Downsample(it->second.Read(0, now_s_, 2400), 240).values, 70, 16);
}

auto Console::NoteReloads(const json& status, int64_t now_s) -> void {
  if (!Flag(status, "connected")) return;
  const auto& r = Sub(status, "reloads");
  const auto ok = static_cast<uint64_t>(Num(r, "ok"));
  const auto failed = static_cast<uint64_t>(Num(r, "failed"));
  const auto compile_failed =
      static_cast<uint64_t>(Num(r, "compile_failed"));
  const auto attempt = Num(r, "last_attempt_s");
  auto detail_ok = [&r] {
    return std::format("compiled in {:.0f} ms, loaded in {:.0f} ms",
                       r.value("last_compile_ms", 0.0),
                       r.value("last_load_ms", 0.0));
  };
  auto add = [this](Reload e) {
    reloads_.push_front(std::move(e));
    while (reloads_.size() > 64) reloads_.pop_back();
  };
  if (!reloads_seen_) {
    reloads_seen_ = true;
    add({.when_s = now_s - Num(status, "uptime_s"),
         .result = "fd started",
         .state = "info",
         .detail = "f " + Str(status, "fd_version"),
         .policy = ""});
    if (attempt > 0) {
      const bool good = Num(r, "last_ok_s") == attempt;
      add({.when_s = attempt,
           .result = good ? "reloaded" : "reload failed",
           .state = good ? "good" : "bad",
           .detail = good ? detail_ok() : Str(r, "last_error"),
           .policy = ""});
    }
  } else if (ok < last_ok_ || failed < last_failed_) {
    // The tallies started again: another fd.
    add({.when_s = now_s - Num(status, "uptime_s"),
         .result = "fd restarted",
         .state = "warn",
         .detail = "f " + Str(status, "fd_version"),
         .policy = ""});
  } else if (ok > last_ok_) {
    add({.when_s = attempt, .result = "reloaded", .state = "good",
         .detail = detail_ok(), .policy = ""});
  } else if (compile_failed > last_compile_failed_) {
    add({.when_s = attempt, .result = "compile failed", .state = "bad",
         .detail = Str(r, "last_error"), .policy = ""});
  } else if (failed > last_failed_) {
    add({.when_s = attempt, .result = "load failed", .state = "bad",
         .detail = Str(r, "last_error"), .policy = ""});
  }
  last_ok_ = ok;
  last_failed_ = failed;
  last_compile_failed_ = compile_failed;
  last_attempt_s_ = attempt;
}

auto Console::IngestDrops(const FdAnswer& drops, int64_t now_s,
                          double mono_s) -> void {
  drops_answered_ = drops.ok;
  if (!drops.ok) {
    rates_["drops"].Reset();
    Record("drop_pps", now_s, kNone);
    return;
  }
  const auto& body = drops.body;
  drops_enabled_ = Flag(body, "enabled");
  drop_tally_ = Sub(body, "stats");
  if (drops_enabled_) {
    const auto all = static_cast<uint64_t>(Num(drop_tally_, "recorded") +
                                           Num(drop_tally_, "suppressed") +
                                           Num(drop_tally_, "lost"));
    Record("drop_pps", now_s, rates_["drops"].Update(all, mono_s));
  } else {
    rates_["drops"].Reset();
    Record("drop_pps", now_s, kNone);
  }
  for (const auto& ev : Arr(body, "events")) {
    const auto seq = static_cast<uint64_t>(Num(ev, "seq"));
    // Numbers that jump mean fd let events go before they were read.
    if (drop_cursor_ > 0 && seq > drop_cursor_ + 1 &&
        !drop_events_.empty()) {
      drops_missed_ += seq - drop_cursor_ - 1;
    }
    drop_cursor_ = seq;
    drop_events_.push_back(ev);
    while (drop_events_.size() > cfg_.max_drop_events) {
      drop_events_.pop_front();
    }
    drop_stats_.Add({
        .time_s = Num(ev, "time_ns") / 1'000'000'000,
        .seq = seq,
        .zone = Str(ev, "zone"),
        .src = Str(ev, "src"),
        .dst = Str(ev, "dst"),
        .dst_port = static_cast<uint16_t>(Num(ev, "dst_port")),
        .proto = Str(ev, "proto"),
        .rule = Str(ev, "rule"),
        .line = static_cast<int>(Num(ev, "line")),
    });
  }
  // `next` below the cursor is another fd, numbering from 1 again.
  const auto next = static_cast<uint64_t>(Num(body, "next"));
  if (next < drop_cursor_) drop_cursor_ = next;
}

auto Console::Ingest(SampleInput in) -> void {
  std::lock_guard<std::mutex> lk(mu_);
  if (!sampled_) {
    sampled_ = true;
    started_s_ = in.now_s;
    // The box's own series first: when the history's budget runs out,
    // what is left out is a port's, a zone's or a counter's.
    for (const char* name :
         {"rx_pps", "rx_bps", "tx_bps", "conns", "allowed_pps",
          "allowed_bps", "verdict_drop_pps", "drop_pps"}) {
      series_.emplace(name, MakeSeries(name));
    }
  }
  now_s_ = in.now_s;
  NoteReloads(in.status, in.now_s);
  status_ = std::move(in.status);
  // The topology survives fd going away: the ports are still there,
  // and the page says fd is not answering beside them.
  if (in.zones.ok || !zones_.ok) zones_ = std::move(in.zones);
  if (in.endpoints.ok || !endpoints_.ok) endpoints_ = std::move(in.endpoints);
  counters_ = std::move(in.counters);
  tables_ = std::move(in.tables);
  if (in.rules) {
    rules_ = std::move(*in.rules);
    rules_asked_ = rules_.ok;
    rules_stamp_ = LoadedStamp(status_);
    if (rules_.ok && !reloads_.empty() && reloads_.front().policy.empty() &&
        reloads_.front().state == "good") {
      reloads_.front().policy =
          Short(Str(Sub(rules_.body, "source"), "sha256"));
    }
  }
  if (in.source) source_ = std::move(*in.source);

  // Interface counters, per port and summed.
  double rx_pps = 0, rx_bps = 0, tx_bps = 0;
  bool any = false;
  for (const auto& i : in.ifaces) {
    if (!i.present) {
      port_rates_.erase(i.name);
      continue;
    }
    PortRate pr;
    pr.rx_pps = rates_["if:" + i.name + ":rxp"].Update(i.rx_packets,
                                                       in.mono_s);
    pr.rx_bps =
        rates_["if:" + i.name + ":rxb"].Update(i.rx_bytes, in.mono_s) * 8;
    pr.tx_bps =
        rates_["if:" + i.name + ":txb"].Update(i.tx_bytes, in.mono_s) * 8;
    pr.known = std::isfinite(pr.rx_pps);
    port_rates_[i.name] = pr;
    // Each port's own, for the plot of one port.
    Record("port:" + i.name + ":rx_bps", in.now_s, pr.rx_bps);
    Record("port:" + i.name + ":tx_bps", in.now_s, pr.tx_bps);
    if (pr.known) {
      any = true;
      rx_pps += pr.rx_pps;
      rx_bps += pr.rx_bps;
      tx_bps += pr.tx_bps;
    }
  }
  ifaces_ = std::move(in.ifaces);
  Record("rx_pps", in.now_s, any ? rx_pps : kNone);
  Record("rx_bps", in.now_s, any ? rx_bps : kNone);
  Record("tx_bps", in.now_s, any ? tx_bps : kNone);

  const auto& ct = Sub(status_, "conntrack");
  Record("conns", in.now_s,
         Connected() ? static_cast<double>(Num(ct, "entries") +
                                           Num(ct, "entries6"))
                     : kNone);

  // What each zone's program returned (`stats = on`): allowed and
  // dropped, per zone and summed. A zone that does not count adds
  // nothing, and a box where none does has no such series at all:
  // "not counting" is not zero.
  zone_rates_.clear();
  double allowed_pps = 0, allowed_bps = 0, dropped_pps = 0;
  size_t counting = 0;
  auto verdict = [&](const std::string& name, const json& stats,
                     bool arrives) {
    if (!Flag(stats, "enabled")) return;
    ZoneRate zr;
    const auto key = "zone:" + name;
    zr.allowed_total =
        static_cast<uint64_t>(Num(Sub(stats, "allowed"), "packets"));
    zr.dropped_total =
        static_cast<uint64_t>(Num(Sub(stats, "dropped"), "packets"));
    zr.allowed_pps = rates_[key + ":ap"].Update(zr.allowed_total, in.mono_s);
    const double bps =
        rates_[key + ":ab"].Update(
            static_cast<uint64_t>(Num(Sub(stats, "allowed"), "bytes")),
            in.mono_s) *
        8;
    zr.dropped_pps = rates_[key + ":dp"].Update(zr.dropped_total, in.mono_s);
    zr.known = std::isfinite(zr.allowed_pps) && std::isfinite(zr.dropped_pps);
    zone_rates_[name] = zr;
    // Each zone's own, for the plot of one zone.
    Record("zone:" + name + ":allowed_pps", in.now_s, zr.allowed_pps);
    Record("zone:" + name + ":dropped_pps", in.now_s, zr.dropped_pps);
    ++counting;
    if (!zr.known) return;
    // What an endpoint is delivered arrived somewhere else and was
    // counted there: only its drops are new.
    if (arrives) {
      allowed_pps += zr.allowed_pps;
      allowed_bps += std::isfinite(bps) ? bps : 0;
    }
    dropped_pps += zr.dropped_pps;
  };
  if (zones_.ok && zones_.body.is_array() && Connected()) {
    for (const auto& z : zones_.body) {
      verdict(Str(z, "zone"), Sub(z, "stats"), true);
    }
  }
  if (endpoints_.ok && Connected()) {
    for (const auto& [zone, hooks] :
         Sub(endpoints_.body, "verdicts").items()) {
      if (!hooks.is_object()) continue;
      for (const auto& [hook, stats] : hooks.items()) {
        verdict(zone + " " + hook, stats, hook == "tc_ingress");
      }
    }
  }
  bool rates_known = counting > 0;
  for (const auto& [_, zr] : zone_rates_) {
    rates_known = rates_known && zr.known;
  }
  zones_counting_ = counting;
  Record("allowed_pps", in.now_s, rates_known ? allowed_pps : kNone);
  Record("allowed_bps", in.now_s, rates_known ? allowed_bps : kNone);
  Record("verdict_drop_pps", in.now_s, rates_known ? dropped_pps : kNone);

  // The policy's own counters, each a rate.
  if (counters_.ok) {
    for (const auto& z : Arr(counters_.body, "zones")) {
      const auto zone = Str(z, "zone");
      for (const auto& c : Arr(z, "counters")) {
        if (!Flag(c, "read")) continue;
        const auto name = "ctr:" + zone + "/" + Str(c, "name");
        Record(name, in.now_s,
               rates_[name].Update(static_cast<uint64_t>(Num(c, "packets")),
                                   in.mono_s));
      }
    }
  }
  IngestDrops(in.drops, in.now_s, in.mono_s);
  // What the open buckets hold so far, to disk once a minute: a restart
  // then loses at most a minute of the coarse tiers.
  if (in.now_s - flushed_s_ >= 60) {
    for (auto& [_, series] : series_) series.Flush();
    flushed_s_ = in.now_s;
  }
}

auto Console::ArmedText(size_t* armed, size_t* total) const -> std::string {
  *armed = 0;
  *total = 0;
  if (zones_.ok && zones_.body.is_array()) {
    for (const auto& z : zones_.body) {
      *armed += static_cast<size_t>(Num(z, "attached_count"));
      *total += Arr(z, "interfaces").size();
    }
  }
  if (endpoints_.ok) {
    for (const auto& e : Arr(endpoints_.body, "endpoints")) {
      ++*total;
      bool on = false;
      for (const auto& [_, h] : Sub(e, "hooks").items()) {
        on = on || Flag(h, "attached");
      }
      if (on && Flag(e, "present")) ++*armed;
    }
  }
  return std::format("armed {}/{} ports", *armed, *total);
}

auto Console::PolicySync(std::string* text) const -> std::string {
  if (!Connected() || !rules_.ok) {
    *text = "policy unknown";
    return "";
  }
  if (Flag(Sub(status_, "bundle"), "degraded")) {
    *text = "policy: running a fallback bundle";
    return "bad";
  }
  // The running bundle was compiled by another fwl and the installed
  // one could not compile it again (f/recompile.h): the policy is the
  // operator's, its datapath the old compiler's.
  if (const auto& rc = Sub(status_, "recompile");
      Str(rc, "state") == "failed") {
    *text = "policy: not compiled by the installed fwl";
    return "bad";
  }
  const auto& src = Sub(rules_.body, "source");
  if (!Flag(src, "known")) {
    *text = "policy source not recorded in the bundle";
    return "";
  }
  // A policy directory is named as one: `policy/`.
  const auto name = Str(src, "name") +
                    (Str(src, "form") == "directory" ? "/" : "");
  const auto sha = Str(src, "sha256");
  if (!source_.readable) {
    *text = std::format("policy {} {} loaded", name, Short(sha));
    return "";
  }
  if (source_.sha256 == sha) {
    *text = std::format("policy {} {} in sync", name, Short(sha));
    return "good";
  }
  *text = std::format("policy {} {} loaded, the file differs", name,
                      Short(sha));
  return "warn";
}

auto Console::PendingText() const -> std::string {
  if (!Flag(status_, "policy_unconfirmed")) return {};
  const auto left = Num(status_, "policy_revert_in_s");
  return std::format(
      "Policy {} is live and reverts to {} in {}:{:02} unless confirmed "
      "(einheit-f confirm).",
      Str(status_, "policy_pending"), Str(status_, "policy_revert_to"),
      left / 60, left % 60);
}

auto Console::HistoryText() const -> std::string {
  const auto age = now_s_ - started_s_;
  if (cfg_.history_said) return "history " + cfg_.history_said();
  return std::format("history {} of 24h, in memory",
                     FormatDuration(std::min<int64_t>(age, 86400)));
}

auto Console::DropsState() const -> std::string {
  if (!Connected() || !drops_answered_) return "down";
  if (!drops_enabled_) return "off";
  return "ok";
}

auto Console::Live() const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  size_t armed = 0, total = 0;
  const auto armed_text = ArmedText(&armed, &total);
  std::string policy_text;
  const auto policy_state = PolicySync(&policy_text);
  const bool up = Connected();
  const bool pending = Flag(status_, "policy_unconfirmed");
  std::string node = "good";
  if (!up || total == 0 || armed == 0 || policy_state == "bad") {
    node = "bad";
  } else if (armed < total || pending || policy_state == "warn") {
    node = "warn";
  }
  const auto drops_state = DropsState();
  const auto drop_rate = LatestOf("drop_pps");
  size_t n_counters = 0, n_rule_zones = 0;
  if (counters_.ok) {
    for (const auto& z : Arr(counters_.body, "zones")) {
      n_counters += Arr(z, "counters").size();
    }
  }
  if (rules_.ok) n_rule_zones = Arr(rules_.body, "zones").size();
  const size_t n_zones =
      zones_.ok && zones_.body.is_array() ? zones_.body.size() : 0;
  auto count = [up](size_t n) {
    return up ? FormatCount(n) : std::string();
  };
  json text = {
      {"fd", up ? "fd connected" : "fd not connected: " + FdError()},
      {"armed", up ? armed_text : "armed unknown"},
      {"policy", policy_text},
      {"version", up ? "f " + Str(status_, "fd_version") : std::string()},
      {"uptime", up ? "up " + FormatDuration(Num(status_, "uptime_s"))
                    : std::string()},
      {"history", HistoryText()},
      {"pending", PendingText()},
      {"n_drops", drops_state == "ok"
                      ? FormatRate(std::isfinite(drop_rate) ? drop_rate : 0)
                      : (drops_state == "off" ? "off" : "")},
      {"n_conns", count(static_cast<size_t>(
                      Num(Sub(status_, "conntrack"), "entries") +
                      Num(Sub(status_, "conntrack"), "entries6")))},
      {"n_nat",
       count(static_cast<size_t>(Num(Sub(status_, "nat"), "entries")))},
      {"n_rules", rules_.ok ? std::format("{} zone{}", n_rule_zones,
                                          n_rule_zones == 1 ? "" : "s")
                            : std::string()},
      {"n_tables", tables_.ok ? FormatCount(Arr(tables_.body, "tables")
                                                .size())
                              : std::string()},
      {"n_counters", counters_.ok ? FormatCount(n_counters) : std::string()},
      // Filtering by name: off, on, up, or down (f-l7 not deciding).
      {"n_names", up ? NamesNavWord(Sub(status_, "l7")) : std::string()},
      {"n_zones", zones_.ok ? FormatCount(n_zones) : std::string()},
      {"n_ifaces", total > 0 ? FormatCount(total) : std::string()},
  };
  json state = {
      {"fd", up ? "good" : "bad"},
      {"node", node},
      {"armed", !up ? "" : (armed == total && total > 0 ? "" : "bad")},
      {"policy", policy_state == "good" ? "" : policy_state},
  };
  // The counts again as numbers, for the page to write the reader's
  // way and to give their exact value in a tip (console.js applyLive).
  json n = json::object();
  const auto put = [&n, &text](const char* key, const std::string& v) {
    if (!text.value(key, std::string()).empty()) n[key] = v;
  };
  if (drops_state == "ok") {
    put("n_drops", numbers::Text(std::isfinite(drop_rate) ? drop_rate : 0));
  }
  if (up) {
    put("n_conns", numbers::Text(static_cast<int64_t>(
                       Num(Sub(status_, "conntrack"), "entries") +
                       Num(Sub(status_, "conntrack"), "entries6"))));
    put("n_nat", numbers::Text(static_cast<int64_t>(
                     Num(Sub(status_, "nat"), "entries"))));
  }
  if (tables_.ok) {
    put("n_tables", numbers::Text(static_cast<uint64_t>(
                        Arr(tables_.body, "tables").size())));
  }
  if (counters_.ok) {
    put("n_counters", numbers::Text(static_cast<uint64_t>(n_counters)));
  }
  if (zones_.ok) put("n_zones", numbers::Text(static_cast<uint64_t>(n_zones)));
  if (total > 0) put("n_ifaces", numbers::Text(static_cast<uint64_t>(total)));
  return {{"text", text},
          {"n", std::move(n)},
          {"nk", {{"n_drops", "rate"}}},
          {"state", state},
          {"show", {{"pending", pending}}},
          {"reason", Str(status_, "reason")}};
}

auto Console::LoginInfo() const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  size_t armed = 0, total = 0;
  ArmedText(&armed, &total);
  std::string state;
  if (!Connected()) {
    // Not FdError(): that sentence names the socket's path and owner.
    state = "The firewall daemon is not answering.";
  } else if (total == 0 || armed == 0) {
    state = "NOT filtering: no port is armed.";
  } else if (armed < total) {
    state = std::format("NOT filtering on {} of {} ports.", total - armed,
                        total);
  }
  return {{"host", cfg_.hostname},
          {"version", Connected() ? "f " + Str(status_, "fd_version")
                                  : std::string()},
          {"state_text", state},
          {"password_rule", "10 characters or more"}};
}

auto Console::Shell(std::string_view user, NavRole role,
                    const std::function<bool(std::string_view)>& allows)
    const -> json {
  const auto live = Live();
  const auto& text = live["text"];
  const auto& state = live["state"];
  json sections = json::array();
  for (const auto& s : NavTree()) {
    if (role < s.min_role) continue;
    json items = json::array();
    for (const auto& i : s.items) {
      if (role < i.min_role) continue;
      if (allows && !allows(i.slug)) continue;
      items.push_back({{"label", i.label},
                       {"slug", i.slug},
                       {"href", i.href},
                       {"live", i.live},
                       {"count", text.value(i.live, "")}});
    }
    // A section leads to its first entry that is there. One that is
    // a page of its own (its address is none of its entries') keeps
    // its address, and stays when none of its entries does.
    std::string href = s.href;
    bool own_page = true;
    for (const auto& i : s.items) own_page = own_page && s.href != i.href;
    if (!s.items.empty() && !own_page) {
      if (items.empty()) continue;
      bool there = false;
      for (const auto& i : items) there = there || i["href"] == href;
      if (!there) href = items.front()["href"].get<std::string>();
    }
    sections.push_back({{"label", s.label},
                        {"slug", s.slug},
                        {"href", href},
                        {"icon", s.icon},
                        {"key", s.key},
                        {"items", std::move(items)}});
  }
  auto item = [&](const char* key, bool dot, bool optional) {
    return json{{"key", key},
                {"text", text.value(key, "")},
                {"state", state.value(key, "")},
                {"dot", dot},
                {"optional", optional}};
  };
  json left = json::array({item("fd", true, false),
                           item("armed", false, false),
                           item("policy", false, true),
                           item("version", false, true),
                           item("uptime", false, true)});
  json right = json::array(
      {json{{"key", "sampling"},
            {"text", std::format("sampling {} s",
                                 std::max(1, (cfg_.sample_ms + 500) / 1000))},
            {"optional", true}},
       json{{"key", "history"},
            {"text", text.value("history", "")},
            {"optional", true}}});
  const bool up = state.value("fd", "") == "good";
  return {
      {"product", "einheit f"},
      {"logo_dark", "/brand/lockup-dark.svg"},
      {"logo_light", "/brand/lockup-light.svg"},
      {"favicon", "/brand/favicon-32.png"},
      {"live_url", "/shell/live"},
      {"node",
       {{"name", cfg_.hostname},
        {"state", state.value("node", "")},
        {"title", up ? text.value("armed", "") : text.value("fd", "")}}},
      {"user", {{"initials", Initials(user)}}},
      {"pending",
       {{"on", live["show"].value("pending", false)},
        {"text", text.value("pending", "")}}},
      {"sections", std::move(sections)},
      {"status", {{"left", std::move(left)}, {"right", std::move(right)}}},
      // What every page loads of the product's own: the network tools'
      // views and the terminal's drawer (tools.css), the change bar
      // (changes.css), the clear button of every search and filter
      // field (search.js, search.css), no spelling or grammar marks in
      // a field that takes code (codefields.js), the Rules builder's
      // rows and sheet (rules.css), and the time range picker of the
      // pages that show a period (timerange.js, timerange.css).
      {"styles", json::array({"/brand/tools.css", "/brand/changes.css",
                              "/brand/search.css", "/brand/rules.css",
                              "/brand/timerange.css"})},
      {"scripts",
       json::array({"/brand/search.js", "/brand/codefields.js",
                    "/brand/timerange.js"})},
  };
}

auto Console::Ports() const -> json {
  json out = json::array();
  // A zone's verdict rate, or a dash for one that does not count.
  auto zone_rate = [this](const std::string& key, bool dropped) {
    const auto it = zone_rates_.find(key);
    if (it == zone_rates_.end()) return std::string("\u2013");
    if (!it->second.known) return std::string("\u2026");
    return PerSecond(dropped ? it->second.dropped_pps
                             : it->second.allowed_pps);
  };
  auto zone_raw = [this](const std::string& key, bool dropped) {
    const auto it = zone_rates_.find(key);
    if (it == zone_rates_.end() || !it->second.known) return std::string();
    return RawOf(dropped ? it->second.dropped_pps : it->second.allowed_pps);
  };
  auto row = [this, &zone_rate, &zone_raw](const std::string& name,
                                const std::string& zone, bool attached,
                                const std::string& mode,
                                const std::string& rate_key) {
    const IfaceSample* s = nullptr;
    for (const auto& i : ifaces_) {
      if (i.name == name) s = &i;
    }
    std::string link = "absent";
    std::string link_state = "bad";
    if (s != nullptr && s->present) {
      const bool up = s->operstate == "up" || s->operstate == "unknown";
      link = !up ? s->operstate
                 : s->speed_mbps >= 1000
                       ? std::format("{}G", s->speed_mbps / 1000)
                       : s->speed_mbps > 0
                             ? std::format("{}M", s->speed_mbps)
                             : "up";
      link_state = up ? "" : "bad";
    }
    const auto pr = port_rates_.find(name);
    const bool known = pr != port_rates_.end() && pr->second.known;
    return json{
        {"name", name},
        {"zone", zone},
        {"link", link},
        {"link_state", link_state},
        {"rx_pps", known ? PerSecond(pr->second.rx_pps) : "–"},
        {"rx_pps_n", known ? RawOf(pr->second.rx_pps) : ""},
        {"rx_bps", known ? FormatBits(pr->second.rx_bps) : "–"},
        {"tx_bps", known ? FormatBits(pr->second.tx_bps) : "–"},
        {"zone_allowed", zone_rate(rate_key, false)},
        {"zone_dropped", zone_rate(rate_key, true)},
        {"zone_allowed_n", zone_raw(rate_key, false)},
        {"zone_dropped_n", zone_raw(rate_key, true)},
        {"zone_counts", zone_rates_.count(rate_key) > 0},
        {"mode", attached ? mode : "not attached"},
        {"mode_state", !attached ? "bad"
                                 : (mode == "generic" ? "warn" : "good")},
    };
  };
  if (zones_.ok && zones_.body.is_array()) {
    for (const auto& z : zones_.body) {
      std::set<std::string> attached;
      for (const auto& a : Arr(z, "attached")) {
        if (a.is_string()) attached.insert(a.get<std::string>());
      }
      for (const auto& i : Arr(z, "interfaces")) {
        if (!i.is_string()) continue;
        const auto name = i.get<std::string>();
        out.push_back(row(name, Str(z, "zone"), attached.count(name) > 0,
                          Str(z, "xdp_mode"), Str(z, "zone")));
      }
    }
  }
  if (endpoints_.ok) {
    for (const auto& e : Arr(endpoints_.body, "endpoints")) {
      bool on = false;
      for (const auto& [_, h] : Sub(e, "hooks").items()) {
        on = on || Flag(h, "attached");
      }
      out.push_back(row(Str(e, "endpoint"), Str(e, "zone"),
                        on && Flag(e, "present"), Str(e, "mode"),
                        Str(e, "zone") + " tc_ingress"));
    }
  }
  return out;
}

auto Console::Overview(std::string_view range_word, std::string_view from,
                       std::string_view to) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  const auto [range, range_error] = PeriodOf(range_word, from, to, 3600);
  // The drop events' counts are kept for a day, in memory: a longer
  // range says so instead of counting less than it names.
  const int64_t drop_since =
      std::max<int64_t>(range.since, now_s_ - 86400);
  const int64_t drop_until =
      range.live ? DropStats::kNoEnd : range.until;
  const std::string drop_word =
      range.live ? "the last " + DurationToken(std::min<int64_t>(
                                     range.until - range.since, 86400))
                 : "this period";
  const bool up = Connected();
  size_t armed = 0, total = 0;
  ArmedText(&armed, &total);
  std::string policy_text;
  const auto policy_state = PolicySync(&policy_text);
  const auto& reloads = Sub(status_, "reloads");
  const auto drops_state = DropsState();

  // ---- the status cells
  json cells = json::array();
  // `note` is the line under the value and has room for some twenty
  // characters; what does not fit is said in full in `detail`, the
  // cell's tooltip.
  // A cell whose value is a number says which, for the page to write
  // it the reader's way and give its exact value in a tip.
  auto number = [&cells](const std::string& raw, const char* kind) {
    cells.back()["n"] = raw;
    cells.back()["nk"] = kind;
  };
  auto cell = [&cells](const char* label, const char* icon,
                       std::string value, std::string note,
                       const char* state, std::string spark = "",
                       const char* series = "",
                       std::string detail = "") {
    cells.push_back({{"label", label},
                     {"icon", icon},
                     {"value", std::move(value)},
                     {"n", ""},
                     {"nk", "count"},
                     {"detail", detail.empty() ? note : std::move(detail)},
                     {"note", std::move(note)},
                     {"state", state},
                     {"spark", std::move(spark)},
                     {"series", series}});
  };
  {
    std::set<std::string> modes;
    if (zones_.ok && zones_.body.is_array()) {
      for (const auto& z : zones_.body) {
        if (Num(z, "attached_count") > 0) {
          modes.insert(Str(z, "xdp_mode") + " XDP");
        }
      }
    }
    if (endpoints_.ok && !Arr(endpoints_.body, "endpoints").empty()) {
      modes.insert(Str(endpoints_.body, "mode"));
    }
    std::string how;
    for (const auto& m : modes) how += (how.empty() ? "" : ", ") + m;
    const auto note = std::format("{} of {} ports", armed, total);
    const auto detail = how.empty() ? note : note + ", " + how;
    if (!up) {
      cell("Datapath", "bolt", "Unknown", FdError(), "bad");
    } else if (total > 0 && armed == total) {
      cell("Datapath", "bolt", "Armed", note, "good", "", "", detail);
    } else if (armed == 0) {
      cell("Datapath", "bolt", "NOT armed", note, "bad", "", "", detail);
    } else {
      cell("Datapath", "bolt", "Partly armed", note, "bad", "", "", detail);
    }
  }
  {
    const auto loaded = Num(reloads, "last_ok_s");
    auto note = policy_text.starts_with("policy ") ? policy_text.substr(7)
                                                   : policy_text;
    auto detail = note;
    const auto& src = Sub(rules_.body, "source");
    if (up && rules_.ok && Flag(src, "known")) {
      note = std::format("{} {}", Str(src, "name"),
                         Short(Str(src, "sha256")));
      if (loaded > 0) detail += ", loaded " + When(loaded, now_s_);
    }
    const char* value = policy_state == "good"   ? "In sync"
                        : policy_state == "warn" ? "Differs"
                        : policy_state == "bad"  ? "Fallback"
                        : (up && rules_.ok)      ? "Loaded"
                                                 : "Unknown";
    cell("Policy", "policy", value, note,
         policy_state == "good" ? "" : policy_state.c_str(), "", "", detail);
  }
  const bool counting = up && zones_counting_ > 0;
  if (counting) {
    // Measured: what the zones' programs returned.
    const auto pps = LatestOf("allowed_pps");
    const auto dps = LatestOf("verdict_drop_pps");
    cell("Allowed", "traffic", FormatRate(pps),
         std::isfinite(pps) ? FormatBits(LatestOf("allowed_bps"))
                            : "counting from now",
         "", Spark("allowed_pps"), "blue",
         std::format("passed or forwarded by the {} zone program{} that "
                     "count (stats = on)",
                     zones_counting_, zones_counting_ == 1 ? "" : "s"));
    number(RawOf(pps), "rate");
    const double share =
        std::isfinite(pps) && std::isfinite(dps) && pps + dps > 0
            ? 100.0 * dps / (pps + dps)
            : 0;
    cell("Dropped", "minus", FormatRate(dps),
         std::isfinite(dps) ? std::format("{:.1f}% of packets", share)
                            : "counting from now",
         std::isfinite(dps) && dps > 0 ? "bad" : "",
         Spark("verdict_drop_pps"), "red",
         "dropped by the zone programs that count, whatever dropped "
         "them: a rule, a default, or a refusal no rule made");
    number(RawOf(dps), "rate");
  } else {
    // Nothing counts verdicts: say what is measured instead, by name.
    const auto pps = LatestOf("rx_pps");
    const auto in = FormatBits(LatestOf("rx_bps")) + " in";
    cell("Received", "traffic", FormatRate(pps),
         std::isfinite(pps) ? in : "no counters yet", "", Spark("rx_pps"),
         "blue",
         std::isfinite(pps)
             ? in + ", " + FormatBits(LatestOf("tx_bps")) +
                   " out, on the filtered ports (kernel interface "
                   "counters). No zone counts its verdicts: stats = on "
                   "on a zone gives allowed and dropped."
             : "");
    number(RawOf(pps), "rate");
    if (drops_state == "ok") {
      const auto dps = LatestOf("drop_pps");
      const auto n =
          FormatCount(drop_stats_.Total(drop_since, drop_until));
      cell("Dropped", "minus", FormatRate(std::isfinite(dps) ? dps : 0),
           std::format("{} in {}", n, drop_word),
           std::isfinite(dps) && dps > 0 ? "bad" : "", Spark("drop_pps"),
           "red",
           std::format("{} drop events recorded in {}; the rate "
                       "is the policy's drop tally",
                       n, drop_word));
      number(RawOf(std::isfinite(dps) ? dps : 0), "rate");
    } else if (drops_state == "off") {
      cell("Dropped", "minus", "Not measured", "no stats, no events", "",
           "", "",
           "no zone counts its verdicts and none records drop events");
    } else {
      cell("Dropped", "minus", "Unknown", "fd is not answering", "");
    }
  }
  {
    const auto& ct = Sub(status_, "conntrack");
    if (!up) {
      cell("Connections", "network", "Unknown", "fd is not answering", "");
    } else if (!Flag(ct, "enabled")) {
      cell("Connections", "network", "Off", "the policy tracks none", "");
    } else {
      cell("Connections", "network",
           FormatCount(static_cast<uint64_t>(Num(ct, "entries") +
                                             Num(ct, "entries6"))),
           std::format("idle timeout {}",
                       FormatDuration(Num(ct, "timeout_s"))),
           "", Spark("conns"), "muted");
      number(numbers::Text(static_cast<int64_t>(Num(ct, "entries") +
                                                Num(ct, "entries6"))),
             "count");
    }
  }
  {
    uint64_t entries = 0;
    size_t learned = 0;
    std::string note;
    if (tables_.ok) {
      for (const auto& t : Arr(tables_.body, "tables")) {
        if (Str(t, "lifetime") != "learned") continue;
        ++learned;
        entries += static_cast<uint64_t>(Num(t, "count"));
        if (!note.empty()) note += ", ";
        note += std::format("{} {}, ttl {}", Str(t, "name"),
                            Num(t, "count"),
                            FormatDuration(Num(t, "ttl_s")));
      }
    }
    if (!tables_.ok) {
      cell("Learned tables", "clock", "Unknown", "fd is not answering", "");
    } else if (learned == 0) {
      cell("Learned tables", "clock", "None", "the policy has none", "");
    } else {
      cell("Learned tables", "clock", FormatCount(entries), note,
           entries > 0 ? "warn" : "");
      number(numbers::Text(entries), "count");
    }
  }
  if (Flag(status_, "policy_unconfirmed")) {
    const auto left = Num(status_, "policy_revert_in_s");
    cell("Pending change", "clock", "Unconfirmed",
         std::format("reverts in {}:{:02}", left / 60, left % 60), "warn");
  } else if (!up) {
    cell("Pending change", "check", "Unknown", "fd is not answering", "");
  } else {
    const auto last = Num(reloads, "last_ok_s");
    cell("Pending change", "check", "None",
         last > 0 ? "last reload " + When(last, now_s_) : "no reload yet",
         "");
  }

  // ---- drops by rule, or what stands in for it
  json byrule = {{"bars", json::array()},
                 {"zones", json::array()},
                 {"title", "Drops by rule"},
                 {"tools", range.live ? drop_word.substr(4) : drop_word},
                 {"empty_title", ""},
                 {"empty_text", ""},
                 {"state", ""}};
  const auto since = drop_since;
  const auto total_drops = drop_stats_.Total(since, drop_until);
  // A period that ended more than a day ago: its drops are not kept.
  const bool forgotten = range.until <= now_s_ - 86400;
  if (drops_state == "ok" || total_drops > 0) {
    if (total_drops == 0) {
      byrule["empty_title"] = "No drops in " + drop_word;
      byrule["empty_text"] =
          forgotten ? "The console keeps the drop counts of the last day "
                      "only."
                    : "Drop events are on and none was recorded in this "
                      "time.";
    }
    const auto top =
        drop_stats_.Top(DropStats::Dim::kRule, since, 6, drop_until);
    const double max = top.empty() ? 1 : static_cast<double>(top[0].count);
    for (const auto& k : top) {
      byrule["bars"].push_back(
          {{"label", k.key},
           {"value", FormatCount(k.count)},
           {"n", numbers::Text(static_cast<uint64_t>(k.count))},
           {"nk", "count"},
           {"pct", static_cast<int>(100.0 * static_cast<double>(k.count) /
                                    max)},
           {"note", std::format("{}%", 100 * k.count / total_drops)},
           {"series", "red"}});
    }
    for (const auto& k :
         drop_stats_.Top(DropStats::Dim::kZone, since, 4, drop_until)) {
      byrule["zones"].push_back(
          {{"zone", k.key}, {"pct", 100 * k.count / total_drops}});
    }
  } else if (drops_state == "off") {
    // An XDP-only policy records no drops. Its own counters are what
    // it measures, so they are shown, under their own name.
    byrule["title"] = "Policy counters";
    byrule["tools"] = "pkt/s now";
    std::vector<std::pair<std::string, double>> rows;
    if (counters_.ok) {
      for (const auto& z : Arr(counters_.body, "zones")) {
        for (const auto& c : Arr(z, "counters")) {
          const auto zone = Str(z, "zone");
          const auto v = LatestOf("ctr:" + zone + "/" + Str(c, "name"));
          rows.emplace_back(zone + kMiddot + Str(c, "name"),
                            std::isfinite(v) ? v : 0);
        }
      }
    }
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
      return a.second > b.second;
    });
    if (rows.size() > 6) rows.resize(6);
    const double max = rows.empty() || rows[0].second <= 0 ? 1
                                                           : rows[0].second;
    for (const auto& [label, v] : rows) {
      byrule["bars"].push_back({{"label", label},
                                {"value", PerSecond(v)},
                                {"n", RawOf(v)},
                                {"nk", "persec"},
                                {"pct", static_cast<int>(100.0 * v / max)},
                                {"note", ""},
                                {"series", "blue"}});
    }
    if (rows.empty()) {
      byrule["empty_title"] = "Drops are not measured";
      byrule["empty_text"] =
          "This policy records no drop events and declares no counters.";
    }
  } else {
    byrule["state"] = "bad";
    byrule["empty_title"] = "fd is not answering";
    byrule["empty_text"] = FdError();
  }

  // ---- top dropped sources
  json sources = {{"rows", json::array()},
                  {"empty_title", ""},
                  {"empty_text", ""},
                  {"state", ""}};
  for (const auto& k :
       drop_stats_.Top(DropStats::Dim::kSource, since, 8, drop_until)) {
    const auto* last = drop_stats_.LastFrom(k.key);
    json r = {{"src", k.key}, {"count", FormatCount(k.count)},
              {"count_n", numbers::Text(static_cast<uint64_t>(k.count))},
              {"zone", ""}, {"to", ""}, {"rule", ""}, {"last", ""}};
    if (last != nullptr) {
      r["zone"] = last->zone;
      r["to"] = last->dst_port != 0
                    ? std::format(":{}", last->dst_port)
                    : last->proto;
      r["rule"] = last->rule.empty()
                      ? "(not named)"
                      : std::format("{} :{}", last->rule, last->line);
      r["last"] = FormatAge(now_s_ - last->time_s);
    }
    sources["rows"].push_back(std::move(r));
  }
  if (sources["rows"].empty()) {
    if (drops_state == "down") {
      sources["state"] = "bad";
      sources["empty_title"] = "fd is not answering";
      sources["empty_text"] = FdError();
    } else if (drops_state == "off") {
      sources["empty_title"] = "Drop events are off";
      sources["empty_text"] =
          "Sources are known only for drops the policy records. See "
          "Traffic, Drops for how to turn that on.";
    } else {
      sources["empty_title"] = "No drops in " + drop_word;
      sources["empty_text"] = "Nothing was dropped by a recording zone.";
    }
  }

  // ---- reloads this dashboard saw
  json reload_rows = json::array();
  for (const auto& r : reloads_) {
    if (reload_rows.size() >= 12) break;
    reload_rows.push_back({{"when", When(r.when_s, now_s_)},
                           {"when_s", r.when_s},
                           {"result", r.result},
                           {"state", r.state},
                           {"detail", r.detail},
                           {"policy", r.policy}});
  }

  return {
      {"range", RangeWord(range)},
      {"range_error", range_error},
      {"tr", RangeJson(range_word, from, to, 3600)},
      {"connected", up},
      {"cells", std::move(cells)},
      {"byrule", std::move(byrule)},
      {"sources", std::move(sources)},
      {"ports", Ports()},
      {"ports_empty", up ? "The loaded policy names no port."
                         : "cannot read this from fd: " + FdError()},
      {"reloads", std::move(reload_rows)},
      // What was changed through the dashboard, and by whom: the
      // adapter fills it from the change log.
      {"changes", json::array()},
      {"drops_measured", drops_state == "ok"},
      {"counting", counting},
  };
}

auto Console::Plot(std::string_view which, std::string_view range_word,
                   std::string_view of, std::string_view from,
                   std::string_view to) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  const auto [range, range_error] =
      PeriodOf(range_word, from, to, which == "drops" ? 900 : 3600);
  struct Def {
    const char* key;
    const char* label;
    const char* shortname;
    const char* color;
  };
  std::vector<Def> defs;
  std::string caption;
  std::string empty;
  // Owned: Def keeps pointers into these.
  std::string key_a, key_b, label_a, label_b;
  std::string measured_of;
  if (which != "drops" && of.starts_with("zone:")) {
    const std::string z(of.substr(5));
    key_a = "zone:" + z + ":allowed_pps";
    key_b = "zone:" + z + ":dropped_pps";
    label_a = z + " allowed pkt/s";
    label_b = z + " dropped pkt/s";
    defs = {{key_a.c_str(), label_a.c_str(), "allowed", "blue"},
            {key_b.c_str(), label_b.c_str(), "dropped", "red"}};
    caption = "Packets zone " + z + "'s program allowed and dropped, per "
              "second";
    empty = "this zone does not count its verdicts, or no samples yet";
    measured_of = "zone";
  } else if (which != "drops" && of.starts_with("port:")) {
    const std::string i(of.substr(5));
    key_a = "port:" + i + ":rx_bps";
    key_b = "port:" + i + ":tx_bps";
    label_a = i + " received bit/s";
    label_b = i + " sent bit/s";
    defs = {{key_a.c_str(), label_a.c_str(), "rx", "blue"},
            {key_b.c_str(), label_b.c_str(), "tx", "violet"}};
    caption = "Bits port " + i + " received and sent, per second";
    empty = "no samples yet";
    measured_of = "port";
  } else if (which == "drops") {
    defs = {{"drop_pps", "dropped pkt/s", "drop", "red"}};
    caption = "Policy drops per second, from the drop-event tally";
    empty = DropsState() == "off" ? "drop events are off"
                                  : "no samples yet";
  } else {
    if (Connected() && zones_counting_ > 0) {
      defs = {{"allowed_pps", "allowed pkt/s", "allowed", "blue"},
              {"verdict_drop_pps", "dropped pkt/s", "dropped", "red"}};
      caption = "Packets the zone programs allowed and dropped, per second";
    } else {
      defs = {{"rx_pps", "received pkt/s", "rx", "blue"},
              {"drop_pps", "dropped pkt/s", "drop", "red"}};
      caption = "Packets received on the filtered ports and policy drops "
                "recorded, per second";
    }
    empty = "no samples yet";
  }
  json series = json::array();
  json t = json::array();
  bool first = true;
  int step = 1;
  for (const auto& d : defs) {
    const auto w = ReadSeries(d.key, range.since, range.until);
    step = w.step_s;
    json values = json::array();
    for (size_t i = 0; i < w.values.size(); ++i) {
      if (first) t.push_back(w.start_s + static_cast<int64_t>(i) * w.step_s);
      values.push_back(Finite(w.values[i]));
    }
    first = false;
    series.push_back({{"key", d.key},
                      {"label", d.label},
                      {"short", d.shortname},
                      {"color", d.color},
                      {"values", std::move(values)}});
  }
  return {{"range", RangeWord(range)},
          {"from", range.from},
          {"to", range.to},
          {"since", range.since},
          {"until", range.until},
          {"live", range.live},
          {"range_error", range_error},
          {"of", std::string(of)},
          {"measured", !measured_of.empty() ? measured_of
                       : which != "drops" && Connected() &&
                               zones_counting_ > 0
                           ? "verdicts"
                           : "interfaces"},
          {"step_s", step},
          {"t", std::move(t)},
          {"series", std::move(series)},
          {"caption", caption},
          {"empty", empty}};
}

auto Console::PlotSubjects() const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  json out = json::array({{{"value", ""}, {"label", "the box"}}});
  for (const auto& [zone, zr] : zone_rates_) {
    if (zone.find(' ') != std::string::npos) continue;
    out.push_back({{"value", "zone:" + zone}, {"label", "zone " + zone}});
  }
  for (const auto& i : ifaces_) {
    if (!i.present) continue;
    out.push_back({{"value", "port:" + i.name}, {"label", "port " + i.name}});
  }
  return out;
}

auto Console::Drops(const DropFilter& f) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  constexpr size_t kMaxRows = 200;
  json rows = json::array();
  size_t matched = 0;
  // The flags column is there when the records carry flags at all.
  bool has_flags = false;
  // A period in the address: only its drops.
  const bool timed = !f.from.empty() || !f.to.empty() || !f.range.empty();
  const auto period = PeriodOf(f.range, f.from, f.to, 900).first;
  for (auto it = drop_events_.rbegin(); it != drop_events_.rend(); ++it) {
    const auto& ev = *it;
    if (timed) {
      const auto t = Num(ev, "time_ns") / 1'000'000'000;
      if (t < period.since || (!period.live && t >= period.until)) continue;
    }
    const auto zone = Str(ev, "zone");
    const auto src = Str(ev, "src");
    const auto dst = Str(ev, "dst");
    const auto proto = Str(ev, "proto");
    const auto rule = Str(ev, "rule");
    const auto line = Num(ev, "line");
    const auto dport = std::to_string(Num(ev, "dst_port"));
    if (!AnyOf(f.zones, zone) || !AnyOf(f.srcs, src) ||
        !AnyOf(f.dsts, dst) || !AnyOf(f.protos, proto) ||
        !AnyOf(f.ports, dport)) {
      continue;
    }
    if (!f.rules.empty()) {
      bool hit = false;
      for (const auto& want : f.rules) {
        hit = hit || want == std::to_string(line) ||
              Lower(rule).find(Lower(want)) != std::string::npos;
      }
      if (!hit) continue;
    }
    const auto src_ep = Endpoint(src, Num(ev, "src_port"));
    const auto dst_ep = Endpoint(dst, Num(ev, "dst_port"));
    // f-l7's drop names the name it was decided by (decision 3).
    const auto l7_name =
        Str(ev, "hook") == "l7" ? Str(ev, "name") : std::string();
    const auto decided =
        rule.empty() ? std::string("(rule not named: another policy)")
        : l7_name.empty()
            ? std::format("{} :{}", rule, line)
            : std::format("{}: {} :{}", rule, l7_name, line);
    if (!f.q.empty() &&
        !HasAllWords(f.q, zone + " " + src_ep + " " + dst_ep + " " + proto +
                              " " + decided + " " + Str(ev, "endpoint") +
                              " " + Str(ev, "hook"))) {
      continue;
    }
    ++matched;
    if (rows.size() >= kMaxRows) continue;
    const auto flags_it = ev.find("tcp_flags");
    const bool flagged = flags_it != ev.end() && flags_it->is_string();
    has_flags = has_flags || flagged;
    rows.push_back({{"seq", Num(ev, "seq")},
                    {"flags", flagged ? flags_it->get<std::string>()
                                      : std::string()},
                    {"time", ClockMs(Num(ev, "time_ns"))},
                    // For the page to write it in the reader's zone.
                    {"ms", Num(ev, "time_ns") / 1'000'000},
                    {"zone", zone},
                    {"src", src_ep},
                    {"dst", dst_ep},
                    {"proto", proto},
                    {"decided", decided},
                    {"named", !rule.empty()},
                    {"title", src_ep + kArrow + dst_ep}});
  }
  const bool up = Connected() && drops_answered_;
  std::string state = "ok";
  std::string title, text, code;
  if (rows.empty()) {
    if (!up && drop_events_.empty()) {
      state = "down";
      title = "fd is not answering";
      text = FdError();
    } else if (up && !drops_enabled_ && drop_events_.empty()) {
      state = "off";
      title = "Drop events are off";
      text = "No zone of the loaded policy records its drops, so there "
             "is nothing to list. A zone records them when its "
             "declaration says so; every zone that records names the "
             "same rate, and on is 100 records a second for the box. "
             "Policy, Rules has a button per zone that writes this into "
             "your candidate.";
      // The zones as they are declared, with what to add.
      if (zones_.ok && zones_.body.is_array()) {
        for (const auto& z : zones_.body) {
          std::string ports;
          for (const auto& i : Arr(z, "interfaces")) {
            if (i.is_string()) {
              ports += (ports.empty() ? "" : ", ") + i.get<std::string>();
            }
          }
          code += std::format("{}zone {} = [{}] {{ drop_events = on }}",
                              code.empty() ? "" : "\n", Str(z, "zone"),
                              ports);
        }
      }
      if (endpoints_.ok) {
        for (const auto& z : Arr(endpoints_.body, "zones")) {
          if (!z.is_string()) continue;
          code += std::format("{}endpoints {} {{ drop_events = on }}",
                              code.empty() ? "" : "\n",
                              z.get<std::string>());
        }
      }
      if (code.empty()) {
        code = "zone <name> = [<ports>] { drop_events = on }";
      }
    } else if (drop_events_.empty()) {
      state = "none";
      title = "No drops";
      text = std::format(
          "Drop events are on and none was recorded since {}.",
          Clock(started_s_, false));
    } else {
      state = "nomatch";
      title = "No drop matches the filter";
      text = std::format("{} events are held; none of them matches.",
                         FormatCount(drop_events_.size()));
    }
  }
  std::string foot = std::format(
      "{} shown of {} matching, {} held", FormatCount(rows.size()),
      FormatCount(matched), FormatCount(drop_events_.size()));
  if (drop_tally_.is_object() && !drop_tally_.empty()) {
    foot += std::format(
        "{}since the policy loaded: {} recorded, {} past the rate, {} lost",
        kMiddot, FormatCount(static_cast<uint64_t>(
                     Num(drop_tally_, "recorded"))),
        FormatCount(static_cast<uint64_t>(Num(drop_tally_, "suppressed"))),
        FormatCount(static_cast<uint64_t>(Num(drop_tally_, "lost"))));
  }
  if (drops_missed_ > 0) {
    foot += std::format("{}{} not read in time", kMiddot,
                        FormatCount(drops_missed_));
  }
  return {{"state", state},
          {"rows", std::move(rows)},
          {"empty_title", title},
          {"empty_text", text},
          {"empty_code", code},
          {"foot", foot},
          {"stale", !up && !drop_events_.empty()},
          {"stale_text", "fd is not answering: " + FdError() +
                             ". These were recorded before."},
          {"has_flags", has_flags},
          {"tz", ZoneAbbrev(now_s_)},
          {"tr", RangeJson(f.range, f.from, f.to, 900)}};
}

auto PolicySource::DocLine(const std::string& file, int line) const -> int {
  if (file.empty()) return line;
  // main.fw is cut where it imports: its line is in one of its runs.
  return ::f::policy::Assembled{"", segments}.LineOf(file, line);
}

auto Console::CodeAround(const std::string& zone, int line,
                         const std::string& file, int file_line) const
    -> json {
  json out = {{"lines", json::array()}, {"from", ""}};
  const auto& src = Sub(rules_.body, "source");
  const auto name = Str(src, "name");
  // The file, when it is byte for byte what fd compiled the running
  // policy from. Otherwise it is some other text with the same line
  // numbers, and the rule table fd holds is what is true.
  if (rules_.ok && source_.readable && !source_.sha256.empty() &&
      source_.sha256 == Str(src, "sha256") && line >= 1 &&
      static_cast<size_t>(line) <= source_.lines.size()) {
    const int first = std::max(1, line - 3);
    const int last = std::min<int>(static_cast<int>(source_.lines.size()),
                                   line + 2);
    for (int n = first; n <= last; ++n) {
      out["lines"].push_back({{"no", n},
                              {"text", source_.lines[n - 1]},
                              {"mark", n == line}});
    }
    out["from"] = std::format("{}, as loaded ({})",
                              file.empty() ? name : file,
                              Short(source_.sha256));
    if (!file.empty()) {
      // A policy directory's file: its own line numbers, and none of
      // the file before or after it.
      json mine = json::array();
      for (auto& l : out["lines"]) {
        const auto [in_file, n] =
            ::f::policy::Assembled{"", source_.segments}.Locate(
                static_cast<int>(l["no"].get<int>()));
        if (in_file != file) continue;
        l["no"] = n;
        mine.push_back(l);
      }
      out["lines"] = std::move(mine);
    }
    return out;
  }
  if (rules_.ok) {
    for (const auto& z : Arr(rules_.body, "zones")) {
      if (Str(z, "zone") != zone) continue;
      const auto& rules = Arr(z, "rules");
      size_t at = rules.size();
      // A policy directory's rules are where they are by their file.
      const int want = file.empty() ? line : file_line;
      for (size_t i = 0; i < rules.size(); ++i) {
        if (Num(rules[i], "line") == want &&
            Str(rules[i], "file") == file) {
          at = i;
        }
      }
      const auto& def = Sub(z, "default");
      const bool is_default =
          Num(def, "line") == want && Str(def, "file") == file;
      if (at == rules.size() && !is_default) break;
      const size_t first = at == rules.size()
                               ? (rules.size() > 3 ? rules.size() - 3 : 0)
                               : (at > 2 ? at - 2 : 0);
      const size_t last = std::min(rules.size(), at + 3);
      for (size_t i = first; i < last; ++i) {
        out["lines"].push_back({{"no", Num(rules[i], "line")},
                                {"text", Str(rules[i], "text")},
                                {"mark", i == at}});
      }
      if (def.contains("action") && (is_default || last == rules.size())) {
        out["lines"].push_back({{"no", Num(def, "line")},
                                {"text", "default " + Str(def, "action")},
                                {"mark", is_default}});
      }
      out["from"] = std::format(
          "zone {}'s rules as fd loaded them (the file on disk is not "
          "what is loaded, or cannot be read here)",
          zone);
      return out;
    }
  }
  return out;
}

auto DropActionWord(std::string_view rule) -> std::string {
  const bool rejected = rule == "default reject" || rule == "reject" ||
                        rule.starts_with("reject ");
  return rejected ? "reject" : "drop";
}

auto Console::DropInspect(uint64_t seq) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  const json* found = nullptr;
  for (const auto& ev : drop_events_) {
    if (static_cast<uint64_t>(Num(ev, "seq")) == seq) found = &ev;
  }
  if (found == nullptr) {
    return {{"found", false},
            {"title", "Gone"},
            {"message",
             "This event is no longer held: newer drops took its place."}};
  }
  const auto& ev = *found;
  const auto zone = Str(ev, "zone");
  const auto src = Str(ev, "src");
  const auto dst = Str(ev, "dst");
  const auto proto = Str(ev, "proto");
  const auto rule = Str(ev, "rule");
  const auto hook = Str(ev, "hook");
  const auto line = static_cast<int>(Num(ev, "line"));
  const auto sport = Num(ev, "src_port");
  const auto dport = Num(ev, "dst_port");
  const auto src_ep = Endpoint(src, sport);
  const auto dst_ep = Endpoint(dst, dport);
  const auto& source = Sub(rules_.body, "source");
  // In a policy directory the rule's own file, and its line in it.
  const auto in_file = Str(ev, "file");
  const auto file = !in_file.empty() ? in_file
                    : Str(source, "name").empty()
                        ? std::string("the policy")
                        : Str(source, "name");

  // A reject is recorded as the drop it is, and its rule says which
  // of the two the packet met.
  const auto act = DropActionWord(rule);
  const bool rejected = act == "reject";
  std::string headline, prose;
  if (rule.empty()) {
    headline = "Dropped by a policy that is no longer loaded";
    prose = std::format(
        "The drop was recorded by policy {:08x}. The policy loaded now is "
        "another compilation, so fd does not name the rule.",
        static_cast<uint32_t>(Num(ev, "policy_id")));
  } else if (rule.starts_with("default")) {
    headline = "No rule allowed it";
    prose = std::format(
        "Nothing in zone {}'s {} block matched this packet, so the "
        "block's default on line {} of {} {} it.",
        zone, hook, line, file, rejected ? "rejected" : "dropped");
  } else {
    headline = rejected ? "Rejected by a rule" : "Dropped by a rule";
    prose = std::format(
        "The rule on line {} of {} matched this packet in zone {}'s {} "
        "block.",
        line, file, zone, hook);
  }
  // Decided by f-l7, on the connection's first bytes: its words, and
  // the name.
  const bool by_name = hook == "l7";
  json l7_words;
  if (by_name) {
    l7_words = L7DropWords(zone, rule, line, file, Str(ev, "name"),
                           Num(ev, "rule_index") == -2);
    headline = l7_words.value("headline", headline);
    prose = l7_words.value("prose", prose);
  }
  if (rejected && !by_name) {
    prose += " A reject discards the packet and answers its sender (a "
             "TCP reset, or an ICMP unreachable), unless the zone has "
             "answered 100 times this second or the packet is one that "
             "is never answered; then it is a silent drop.";
  }

  json facts = json::array();
  auto fact = [&facts](const char* k, std::string v) {
    facts.push_back({{"k", k}, {"v", std::move(v)}});
  };
  {
    auto packet = std::format("{} {}{}{}", proto, src_ep, kArrow, dst_ep);
    const auto flags = Str(ev, "tcp_flags");
    if (!flags.empty()) packet += " [" + flags + "]";
    fact("packet", packet);
  }
  {
    auto in = !Str(ev, "endpoint").empty()    ? Str(ev, "endpoint")
              : !Str(ev, "interface").empty() ? Str(ev, "interface")
                                              : std::format(
                                                    "ifindex {}",
                                                    Num(ev, "ifindex"));
    in += std::format(" (zone {}), {}", zone, hook);
    if (Num(ev, "ident") != 0) {
      in += std::format(", identity {}", Num(ev, "ident"));
    }
    fact("in", in);
  }
  if (by_name) {
    fact("name", l7_words.value("name_fact", std::string()));
    fact("decided", "by f-l7, once, on the connection's first bytes");
  }
  fact("time", ClockMs(Num(ev, "time_ns")) + " " + ZoneAbbrev(now_s_));
  // For the page to write it in the reader's zone, as every other time.
  facts.back()["ms"] = Num(ev, "time_ns") / 1'000'000;
  if (!rule.empty()) {
    DropFact as;
    as.zone = zone;
    as.rule = rule;
    as.line = line;
    const auto key = DropStats::RuleKey(as);
    uint64_t hits = 0;
    for (const auto& k :
         drop_stats_.Top(DropStats::Dim::kRule, now_s_ - 3600, 4096)) {
      if (k.key == key) hits = k.count;
    }
    fact("rule", std::format("{}:{}, {} recorded drop{} in the last hour",
                             file, line, FormatCount(hits),
                             hits == 1 ? "" : "s"));
  }
  if (Str(ev, "policy_match") == "differs") {
    fact("policy", "recorded by another compilation than the one loaded");
  }

  // The deciding rule in its place, highlighted.
  const auto code =
      in_file.empty()
          ? CodeAround(zone, line)
          : CodeAround(zone, source_.DocLine(in_file, line), in_file, line);
  std::string code_html;
  json code_lines = code["lines"];
  if (code_lines.empty() && !rule.empty()) {
    code_lines.push_back({{"no", line}, {"text", rule}, {"mark", true}});
  }
  if (!code_lines.empty()) {
    code_html = "<div class=\"c-code\">";
    for (const auto& l : code_lines) {
      code_html += std::format(
          "<div class=\"c-code-line\"{}><span class=\"c-code-no\">{}</span>"
          "<span class=\"c-code-text\">{}</span></div>",
          !l.value("mark", false) ? ""
          : rejected              ? " data-mark=\"reject\""
                                  : " data-mark=\"drop\"",
          l.value("no", 0), HighlightFwl(l.value("text", "")));
    }
    code_html += "</div>";
  }
  const auto code_from =
      code["lines"].empty()
          ? std::string(rule.empty() ? "" : "the rule as the drop event "
                                            "names it")
          : code.value("from", "");

  // What an operator would do next, as the CLI says it. Text only:
  // this dashboard changes nothing yet.
  json cli = json::array();
  if (by_name && !Str(ev, "name").empty()) {
    cli.push_back(
        {{"label", "What the policy does with this name"},
         {"cmd", std::format("einheit-f show verdict {} tcp from {} to {} "
                             "sni {}",
                             zone, src, dst_ep, Str(ev, "name"))}});
    cli.push_back({{"label", "Connections decided by this name"},
                   {"cmd", std::format("einheit-f show l7 flows --name {}",
                                       Str(ev, "name"))}});
  } else if (proto == "tcp" || proto == "udp" || proto == "icmp") {
    auto cmd = std::format("einheit-f set rule {} allow {}", zone, proto);
    if (proto != "icmp" && dport != 0) cmd += std::format(" {}", dport);
    cmd += " from " + src;
    cli.push_back({{"label", "Allow this"}, {"cmd", cmd}});
  }
  std::string forget_table;
  if (tables_.ok) {
    for (const auto& t : Arr(tables_.body, "tables")) {
      const auto name = Str(t, "name");
      if (Str(t, "lifetime") == "learned" && !name.empty() &&
          rule.find("in " + name) != std::string::npos) {
        forget_table = name;
        cli.push_back({{"label", "Lift the ban"},
                       {"cmd", std::format("einheit-f table forget {} {}",
                                           name, src)}});
      }
    }
  }
  cli.push_back({{"label", "See the policy as loaded"},
                 {"cmd", "einheit-f show policy"}});

  json chips = json::array();
  chips.push_back({{"label", "zone " + zone}, {"chip", "zone=" + zone}});
  chips.push_back({{"label", "source " + src}, {"chip", "src=" + src}});
  if (dport != 0) {
    chips.push_back({{"label", std::format("port {}", dport)},
                     {"chip", std::format("port={}", dport)}});
  }
  if (!rule.empty()) {
    chips.push_back(
        {{"label", in_file.empty() ? std::format("rule :{}", line)
                                   : std::format("rule {}:{}", in_file, line)},
         {"chip", std::format("rule={}", line)}});
  }

  return {{"found", true},
          {"title", src_ep + kArrow + dst_ep},
          // What an action on this drop starts from.
          {"zone", zone},
          {"src", src},
          {"proto", proto},
          {"dport", dport},
          {"line", line},
          {"file", in_file},
          {"forget_table", forget_table},
          {"act", act},
          {"by_name", by_name},
          {"headline", headline},
          {"prose", prose},
          {"facts", std::move(facts)},
          {"has_code", !code_html.empty()},
          {"code_html", code_html},
          {"code_from", code_from},
          {"cli", std::move(cli)},
          {"chips", std::move(chips)},
          {"raw", ev.dump(2)}};
}

auto Console::Connections(const FdAnswer& answer, const RowFilter& f,
                          uint64_t mono_ns) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  constexpr size_t kMaxRows = 200;
  json rows = json::array();
  size_t matched = 0;
  const auto& all = answer.body.is_array() ? answer.body : json::array();
  // Most recently seen first: the connection someone is asking about
  // is one that is talking.
  std::vector<const json*> order;
  order.reserve(all.size());
  for (const auto& c : all) order.push_back(&c);
  std::stable_sort(order.begin(), order.end(),
                   [](const json* a, const json* b) {
                     return Num(*a, "last_seen_ns") > Num(*b, "last_seen_ns");
                   });
  for (const auto* c : order) {
    const auto proto = Str(*c, "proto");
    const auto state = Str(*c, "state");
    const auto src = Str(*c, "src");
    const auto dst = Str(*c, "dst");
    const auto sport = std::to_string(Num(*c, "src_port"));
    const auto dport = std::to_string(Num(*c, "dst_port"));
    if (!AnyOf(f.protos, proto) || !AnyOf(f.states, state) ||
        !AnyOf(f.srcs, src) || !AnyOf(f.dsts, dst)) {
      continue;
    }
    if (!f.ports.empty() && !AnyOf(f.ports, sport) &&
        !AnyOf(f.ports, dport)) {
      continue;
    }
    const auto src_ep = Endpoint(src, Num(*c, "src_port"));
    const auto dst_ep = Endpoint(dst, Num(*c, "dst_port"));
    if (!f.q.empty() &&
        !HasAllWords(f.q, proto + " " + src_ep + " " + dst_ep + " " +
                              state)) {
      continue;
    }
    ++matched;
    if (rows.size() >= kMaxRows) continue;
    const auto seen = static_cast<uint64_t>(Num(*c, "last_seen_ns"));
    const bool delivered = c->value("delivered", true);
    // The kind its idle timeout is chosen by and the timeout the sweep
    // applies to it now: fd's own words. An fd older than the kinds
    // sends neither, and the row says so with a dash.
    const auto kind = Str(*c, "kind");
    // The flow as a request to forget it names it.
    const json forget = {{"proto", proto},
                         {"src", src},
                         {"src_port", Num(*c, "src_port")},
                         {"dst", dst},
                         {"dst_port", Num(*c, "dst_port")}};
    rows.push_back({
        {"id", proto + " " + src_ep + " " + dst_ep},
        {"proto", proto},
        {"src", src_ep},
        {"dst", dst_ep},
        {"src_addr", src},
        {"dst_addr", dst},
        {"state", state},
        {"state_class", state == "established" ? "good"
                        : (state == "closed" ? "" : "warn")},
        {"delivered", delivered ? "yes" : "not yet"},
        {"packets",
         FormatCount(static_cast<uint64_t>(Num(*c, "packets")))},
        {"packets_n",
         numbers::Text(static_cast<uint64_t>(Num(*c, "packets")))},
        {"kind", kind.empty() ? std::string("–") : ConnKindWord(kind)},
        {"idle", c->contains("idle_s")
                     ? FormatDuration(Num(*c, "idle_s"))
                     : mono_ns > seen && seen > 0
                           ? FormatDuration(static_cast<int64_t>(
                                 (mono_ns - seen) / 1'000'000'000ULL))
                           : "–"},
        {"timeout", c->contains("timeout_s")
                        ? FormatDuration(Num(*c, "timeout_s"))
                        : "–"},
        {"title", src_ep + kArrow + dst_ep},
        {"forget", forget.dump()},
        {"raw", c->dump()},
    });
  }
  std::string state = "ok", title, text;
  if (!answer.ok) {
    state = "down";
    title = "fd is not answering";
    text = answer.error;
  } else if (all.empty()) {
    state = "none";
    const bool tracked = Flag(Sub(status_, "conntrack"), "enabled");
    title = tracked ? "No tracked connections"
                    : "Connections are not tracked";
    text = tracked ? "Nothing is passing a rule that asks conntrack."
                   : "The loaded policy asks no conntrack question, so fd "
                     "tracks nothing.";
  } else if (rows.empty()) {
    state = "nomatch";
    title = "No connection matches the filter";
    text = std::format("{} are tracked; none of them matches.",
                       FormatCount(all.size()));
  }
  auto foot = std::format("{} shown of {} matching, {} tracked",
                          FormatCount(rows.size()), FormatCount(matched),
                          FormatCount(all.size()));
  if (all.size() >= 4096) foot += " (fd lists at most 4,096)";
  // How full the table is, beside what is listed: a list of 200 says
  // nothing about a table of 65,536.
  auto ct = ConntrackSettingsView(Sub(status_, "conntrack"));
  if (ct.value("known", false)) {
    const auto& fill = ct["fill"];
    foot += std::format(" · table: {}", fill.value("words", ""));
    if (!fill.value("v6", std::string()).empty()) {
      foot += ", " + fill.value("v6", std::string());
    }
  }
  return {{"state", state},
          {"rows", std::move(rows)},
          {"empty_title", title},
          {"empty_text", text},
          {"ct", std::move(ct)},
          {"foot", foot}};
}

auto Console::Nat(const FdAnswer& answer, const RowFilter& f) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  constexpr size_t kMaxRows = 200;
  json rows = json::array();
  size_t matched = 0;
  const auto& all = Arr(answer.body, "translations");
  for (const auto& t : all) {
    const auto proto = Str(t, "proto");
    const auto type = Str(t, "type");
    const auto src = Str(t, "orig_src");
    const auto dst = Str(t, "orig_dst");
    const auto sport = std::to_string(Num(t, "orig_src_port"));
    const auto dport = std::to_string(Num(t, "orig_dst_port"));
    if (!AnyOf(f.protos, proto) || !AnyOf(f.states, type) ||
        !AnyOf(f.srcs, src) || !AnyOf(f.dsts, dst)) {
      continue;
    }
    if (!f.ports.empty() && !AnyOf(f.ports, sport) &&
        !AnyOf(f.ports, dport)) {
      continue;
    }
    const auto src_ep = Endpoint(src, Num(t, "orig_src_port"));
    const auto dst_ep = Endpoint(dst, Num(t, "orig_dst_port"));
    const auto to = Endpoint(Str(t, "new_addr"), Num(t, "new_port"));
    if (!f.q.empty() && !HasAllWords(f.q, proto + " " + type + " " + src_ep +
                                              " " + dst_ep + " " + to)) {
      continue;
    }
    ++matched;
    if (rows.size() >= kMaxRows) continue;
    rows.push_back({{"id", proto + " " + src_ep + " " + dst_ep},
                    {"type", type},
                    {"proto", proto},
                    {"src", src_ep},
                    {"dst", dst_ep},
                    {"to", to},
                    {"idle", FormatDuration(Num(t, "idle_s"))},
                    {"title", src_ep + kArrow + dst_ep},
                    {"raw", t.dump()}});
  }
  std::string state = "ok", title, text;
  if (!answer.ok) {
    state = "down";
    title = "fd is not answering";
    text = answer.error;
  } else if (all.empty()) {
    state = "none";
    const bool nat = Flag(Sub(status_, "nat"), "enabled");
    title = nat ? "No active translations" : "This policy translates nothing";
    text = nat ? "No connection is being translated right now."
               : "The loaded policy has no masquerade, snat or dnat rule.";
  } else if (rows.empty()) {
    state = "nomatch";
    title = "No translation matches the filter";
    text = std::format("{} are active; none of them matches.",
                       FormatCount(all.size()));
  }
  json masq = json::array();
  for (const auto& m : Arr(answer.body, "masq_sources")) {
    masq.push_back(Str(m, "zone") + kArrow + Str(m, "address"));
  }
  auto foot = std::format("{} shown of {} matching, {} active",
                          FormatCount(rows.size()), FormatCount(matched),
                          FormatCount(all.size()));
  if (Flag(answer.body, "truncated")) foot += " (fd lists at most 4,096)";
  for (const auto& m : masq) {
    foot += kMiddot + std::string("masquerade ") + m.get<std::string>();
  }
  return {{"state", state},
          {"rows", std::move(rows)},
          {"empty_title", title},
          {"empty_text", text},
          {"foot", foot}};
}

auto Console::RevertInS() const -> int64_t {
  std::lock_guard<std::mutex> lk(mu_);
  if (!Connected() || !Flag(status_, "policy_unconfirmed")) return -1;
  return Num(status_, "policy_revert_in_s");
}

auto Console::ZoneRates() const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  json out = json::object();
  for (const auto& [zone, zr] : zone_rates_) {
    out[zone] = {{"dropped", zr.known ? PerSecond(zr.dropped_pps)
                                      : std::string("\u2026")},
                 {"allowed", zr.known ? PerSecond(zr.allowed_pps)
                                      : std::string("\u2026")},
                 {"dropped_n", zr.known ? RawOf(zr.dropped_pps) : ""},
                 {"allowed_n", zr.known ? RawOf(zr.allowed_pps) : ""},
                 {"dropping", zr.known && zr.dropped_pps > 0}};
  }
  return out;
}

auto Console::CounterValues() const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  json out = json::object();
  if (!counters_.ok) return out;
  for (const auto& z : Arr(counters_.body, "zones")) {
    for (const auto& c : Arr(z, "counters")) {
      if (!Flag(c, "read")) continue;
      out[Str(z, "zone") + "/" + Str(c, "name")] = Num(c, "packets");
    }
  }
  return out;
}

auto Console::TableNames() const -> std::vector<std::string> {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<std::string> out;
  if (!tables_.ok) return out;
  for (const auto& t : Arr(tables_.body, "tables")) {
    out.push_back(Str(t, "name"));
  }
  return out;
}

auto Console::Baseline() const -> json {
  const auto counters = CounterValues();
  std::lock_guard<std::mutex> lk(mu_);
  size_t armed = 0, total = 0;
  ArmedText(&armed, &total);
  const auto& ct = Sub(status_, "conntrack");
  return {{"connected", Connected()},
          {"conns", Num(ct, "entries") + Num(ct, "entries6")},
          {"armed", armed},
          {"ports", total},
          {"counters", counters}};
}

auto Console::Impact(const json& baseline, int64_t since_s) const -> json {
  const auto counters = CounterValues();
  std::lock_guard<std::mutex> lk(mu_);
  json rows = json::array();
  auto row = [&rows](const std::string& k, std::string v,
                     const char* state = "") {
    rows.push_back({{"k", k}, {"v", std::move(v)}, {"state", state}});
  };
  if (!Connected()) {
    row("fd", "not answering: " + FdError(), "bad");
    return rows;
  }
  size_t armed = 0, total = 0;
  ArmedText(&armed, &total);
  row("ports armed", std::format("{} of {}", armed, total),
      armed == total && total > 0 ? "good" : "bad");
  const auto& ct = Sub(status_, "conntrack");
  const auto now = Num(ct, "entries") + Num(ct, "entries6");
  const auto then = Num(baseline, "conns");
  row("connections tracked",
      std::format("{} now, {} when it was applied", FormatCount(
                      static_cast<uint64_t>(now)),
                  FormatCount(static_cast<uint64_t>(then))),
      then > 4 && now * 2 < then ? "warn" : "");
  if (DropsState() == "ok") {
    row("drops recorded since",
        FormatCount(drop_stats_.Total(since_s)));
  }
  // The policy's own counters. A reload starts them again, so their
  // value now is what they counted since the apply.
  for (const auto& [name, v] : counters.items()) {
    row("count " + name,
        FormatCount(static_cast<uint64_t>(v.get<int64_t>())) +
            " since the reload");
  }
  if (counters.empty()) {
    row("rule hits", "the policy declares no counters, and fd counts "
                     "nothing else per rule");
  }
  return rows;
}

auto Console::System(std::string_view user, std::string_view role) const
    -> json {
  std::lock_guard<std::mutex> lk(mu_);
  // One row of a key/value panel: a short label, a short value, and
  // what may stand beside it: a state word in front, a time the page
  // writes in the reader's way, a dim note after, and the long text
  // behind "more".
  struct Row {
    const char* k;
    std::string v;
    std::string word = "";
    std::string state = "";
    int64_t ts = 0;
    std::string sub = "";
    std::string more = "";
  };
  auto kv = [](const Row& r) {
    json j = {{"k", r.k}, {"v", r.v.empty() && r.word.empty() && r.ts == 0
                                    ? std::string("\u2013")
                                    : r.v}};
    if (!r.word.empty()) {
      j["word"] = r.word;
      j["state"] = r.state;
    }
    if (r.ts > 0) j["ts"] = r.ts;
    if (!r.sub.empty()) j["sub"] = r.sub;
    if (!r.more.empty()) j["more"] = r.more;
    return j;
  };
  const bool up = Connected();
  json fd = json::array();
  if (!up) {
    fd.push_back(kv({.k = "State", .v = "", .word = "down",
                     .state = "bad", .more = FdError()}));
    fd.push_back(kv({.k = "Why", .v = FdError()}));
    if (!Str(status_, "reason").empty()) {
      fd.push_back(kv({.k = "Reason", .v = Str(status_, "reason")}));
    }
  } else {
    const auto& b = Sub(status_, "bundle");
    const auto& p = Sub(status_, "process");
    const auto& route = Sub(status_, "route");
    const auto sha = Str(status_, "fd_git_sha");
    fd.push_back(kv({.k = "Version",
                     .v = Str(status_, "fd_version"),
                     .sub = Str(status_, "fd_build_type") == "Release"
                                ? sha.substr(0, 8)
                                : std::format("{} \u00b7 {}", sha.substr(0, 8),
                                              Str(status_, "fd_build_type"))}));
    fd.push_back(kv({.k = "Process", .v = std::to_string(Num(status_, "pid")),
                     .sub = "up " + FormatDuration(Num(status_, "uptime_s"))}));
    fd.push_back(kv({.k = "Memory",
                     .v = FormatBytes(static_cast<uint64_t>(
                         std::max<int64_t>(0, Num(p, "resident_bytes")))),
                     .sub = "resident"}));
    fd.push_back(kv({.k = "Log level", .v = Str(status_, "log_level")}));
    const bool autoreload = Flag(status_, "autoreload");
    fd.push_back(kv(
        {.k = "Autoreload",
         .v = autoreload ? std::format("every {} s",
                                       Num(status_, "autoreload_interval_s"))
                         : std::string(),
         .word = autoreload ? "on" : "off",
         .state = autoreload ? "good" : "info",
         .more = autoreload ? "watching " + Str(status_, "autoreload_source")
                            : std::string()}));
    fd.push_back(kv({.k = "Bundle",
                     .v = Str(b, "running"),
                     .ts = StampSeconds(Str(b, "running"))}));
    fd.push_back(kv({.k = "Last good",
                     .v = Str(b, "last_known_good"),
                     .ts = StampSeconds(Str(b, "last_known_good"))}));
    if (Flag(b, "degraded")) {
      fd.push_back(kv({.k = "Degraded", .v = "", .word = "yes",
                       .state = "bad", .more = Str(b, "reason")}));
    }
    // Whether the running bundle is the installed fwl's: said when fwd
    // compiled it again at its start, or could not, or waits to.
    if (const auto& rc = Sub(status_, "recompile");
        !Str(rc, "state").empty() && Str(rc, "state") != "pending" &&
        Str(rc, "state") != "not_applicable" &&
        Str(rc, "state") != "current") {
      const auto st = Str(rc, "state");
      fd.push_back(kv(
          {.k = "Recompile",
           .v = st == "recompiled" ? Str(rc, "to") : std::string(),
           .word = st == "recompiled" ? "done"
                   : st == "source_changed" ? "source changed"
                                            : st,
           .state = st == "recompiled" ? "good"
                    : st == "failed"   ? "bad"
                                       : "warn",
           .more = Str(rc, "message")}));
    }
    fd.push_back(kv({.k = "On failure", .v = Str(b, "failure_policy")}));
    const bool fwd = Flag(route, "ip_forward");
    fd.push_back(kv({.k = "Forwarding",
                     .v = "",
                     .word = fwd ? "on" : "off",
                     .state = fwd ? "good" : "warn",
                     .more = Str(route, "forwarding_reason")}));
  }
  const int step = std::max(1, (cfg_.sample_ms + 500) / 1000);
  json ui = json::array();
  ui.push_back(kv({.k = "Sampling", .v = std::format("every {} s", step)}));
  ui.push_back(kv(
      {.k = "History",
       .v = cfg_.history_said ? "1 y" : "24 h",
       .sub = cfg_.history_said ? "on disk" : "in memory",
       .more = cfg_.history_said
                   ? std::format("{} s steps for a day, a minute for 30 "
                                 "days, an hour for a year; {}",
                                 step, cfg_.history_said())
                   : std::format("{} s steps for 15 min, 10 s for 6 h, 60 "
                                 "s for 24 h; in memory, lost when the "
                                 "dashboard restarts",
                                 step)}));
  ui.push_back(kv({.k = "Since", .v = When(started_s_, now_s_),
                   .ts = started_s_}));
  ui.push_back(kv({.k = "Series", .v = std::to_string(series_.size())}));
  ui.push_back(kv({.k = "Drop events",
                   .v = FormatCount(drop_events_.size()),
                   .sub = "of " + FormatCount(cfg_.max_drop_events)}));
  json account = json::array();
  account.push_back(kv({.k = "User", .v = std::string(user)}));
  account.push_back(kv({.k = "Role", .v = "", .word = std::string(role),
                        .state = "info"}));
  const bool changes = role == "admin" || role == "operator";
  account.push_back(kv(
      {.k = "May change",
       .v = changes ? "the policy" : "nothing",
       .more = changes
                   ? "the policy, through Policy, Rules or Editor: every "
                     "change is checked, tested and applied with a confirm "
                     "window"
                   : "nothing: a viewer looks; an operator or an admin "
                     "changes"}));
  return {{"fd", std::move(fd)},
          {"ui", std::move(ui)},
          {"account", std::move(account)},
          {"host", cfg_.hostname}};
}

}  // namespace einheit::adapters::fw
