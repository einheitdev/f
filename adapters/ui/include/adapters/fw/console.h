/// @file console.h
/// @brief What the console pages show, and the state behind them.
///
/// `Console` is the dashboard's whole memory and judgement for the new
/// pages (Overview, Traffic, the shell around every page). The sampler
/// hands it what `fd` answered and what the kernel's interface counters
/// read (`Ingest`); the route handlers ask it for the JSON a template
/// renders. It talks to nobody: no socket, no file, no clock of its
/// own. Every decision a page makes is therefore reachable from a unit
/// test, which is the rule `views.h` set for this adapter.
///
/// Three rules run through it.
///
/// **Nothing is shown that was not measured.** A zone counts what its
/// program allowed and dropped only when the policy says `stats = on`,
/// and records its drops only with `drop_events`. Where a zone counts,
/// the Overview shows Allowed and Dropped from those counters; where
/// none does, it shows what is measured instead under its own name:
/// packets received on the filtered ports (the kernel's interface
/// counters) and the drop events' tally. A zone that does not count
/// reads "not counting", never zero.
///
/// **Every kind of empty has its own words.** No drops, drop events
/// off, and `fd` not answering are three different pages.
///
/// **History is the dashboard's.** A day by the second, thirty days by
/// the minute, a year by the hour, kept on disk by `HistoryStore` when
/// the adapter gives one (`ConsoleConfig::make_series`). See history.h.

#ifndef INCLUDE_ADAPTERS_FW_CONSOLE_H_
#define INCLUDE_ADAPTERS_FW_CONSOLE_H_

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/policy/files.h"

#include "adapters/fw/history.h"
#include "adapters/fw/time_range.h"
#include "adapters/fw/views.h"

namespace einheit::adapters::fw {

/// One interface's kernel counters, read from `/sys/class/net`.
struct IfaceSample {
  std::string name;
  /// False when the interface does not exist (any more).
  bool present = false;
  /// `operstate`: up, down, lowerlayerdown, unknown.
  std::string operstate;
  /// Link speed in Mb/s; 0 when the driver reports none (a veth).
  int64_t speed_mbps = 0;
  uint64_t rx_packets = 0;
  uint64_t rx_bytes = 0;
  uint64_t tx_packets = 0;
  uint64_t tx_bytes = 0;
};

/// The policy source as it is on disk now: the file, or a policy
/// directory's files assembled as the compiler reads them.
struct PolicySource {
  /// False when the dashboard may not read it.
  bool readable = false;
  /// Hex SHA-256 of its bytes.
  std::string sha256;
  std::vector<std::string> lines;
  /// A policy directory's files in `lines` (f/policy/files.h); empty
  /// for one file.
  std::vector<::f::policy::Segment> segments;

  /// The line of `lines` that is line `line` of file `file` (`line`
  /// itself for a one-file policy), or 0.
  auto DocLine(const std::string& file, int line) const -> int;
};

/// Everything one sampler tick learned.
struct SampleInput {
  /// Wall clock, seconds since the epoch.
  int64_t now_s = 0;
  /// CLOCK_MONOTONIC, seconds. Rates are computed on this one.
  double mono_s = 0;
  /// `fd`'s status with `connected`, and `error` (and `reason`, when
  /// the adapter knows one) when it is false.
  nlohmann::json status;
  FdAnswer zones;
  FdAnswer counters;
  FdAnswer tables;
  FdAnswer endpoints;
  /// Opcode 29 from `Console::DropCursor()`.
  FdAnswer drops;
  /// Opcode 13, only on ticks `Console::WantsRules` asked for it.
  std::optional<FdAnswer> rules;
  /// Only on ticks the source was (re)read.
  std::optional<PolicySource> source;
  std::vector<IfaceSample> ifaces;
};

/// What does not change while the dashboard runs.
struct ConsoleConfig {
  std::string hostname = "this box";
  int sample_ms = 1000;
  /// Drop events kept for the Drops page.
  size_t max_drop_events = 4096;
  /// Makes the series `name`: the adapter's gives one kept on disk
  /// (history_store.h) while the budget lasts. Unset, every series is
  /// `ShortTiers` in memory.
  std::function<Series(const std::string& name)> make_series;
  /// What the history keeps and where, for the System page and the
  /// status bar: "a year on disk, 12.4 MiB of 64 MiB". Unset: in memory.
  std::function<std::string()> history_said;
};

/// A logged-in caller's role, as far as navigation cares.
enum class NavRole { kViewer = 0, kOperator = 1, kAdmin = 2 };

/// Parse a role name; anything unknown is a viewer.
auto ParseNavRole(std::string_view role) -> NavRole;

/// What the Drops page is filtered by. Within a key the values are
/// alternatives; the keys and the free text must all hold.
struct DropFilter {
  std::vector<std::string> zones;
  std::vector<std::string> srcs;
  std::vector<std::string> dsts;
  /// Destination ports.
  std::vector<std::string> ports;
  /// A line number, or text the rule contains.
  std::vector<std::string> rules;
  std::vector<std::string> protos;
  /// Free text: every word must appear somewhere in the row.
  std::string q;
  /// The period, as the page's address says it (adapters/fw/
  /// time_range.h): `from`/`to`, or the old `range` word. All empty
  /// is every drop still held; anything else is only those of the
  /// period.
  std::string from;
  std::string to;
  std::string range;
};

/// The longest period a plot is drawn for: what the history keeps.
inline constexpr int64_t kLongestPlot = 365 * 86400LL;

/// What the Connections and NAT pages are filtered by.
struct RowFilter {
  std::vector<std::string> protos;
  std::vector<std::string> states;
  std::vector<std::string> srcs;
  std::vector<std::string> dsts;
  std::vector<std::string> ports;
  std::string q;
};

/// The dashboard's state for the console pages. Thread-safe.
class Console {
 public:
  explicit Console(ConsoleConfig cfg);

  /// The `since` to ask opcode 29 with.
  auto DropCursor() const -> uint64_t;

  /// Whether this tick should ask opcode 13: at start, after every
  /// reload `status` reports, and when the last ask failed.
  auto WantsRules(const nlohmann::json& status) const -> bool;

  /// The policy source file `fd` loaded, or "" when not known yet.
  auto SourcePath() const -> std::string;

  /// Take one tick's findings.
  auto Ingest(SampleInput in) -> void;

  /// `meta.console` for the layout: navigation, node, status bar.
  /// @param user Login name ("" when the gate is not armed).
  /// @param role The caller's role.
  /// @param allows Says whether the entry with a slug exists on this
  ///     box (the feature switches). An entry it refuses is not in the
  ///     navigation at all, a section left with no entry and no page
  ///     of its own is gone, and a section leads to its first entry.
  auto Shell(std::string_view user, NavRole role,
             const std::function<bool(std::string_view)>& allows = {})
      const -> nlohmann::json;

  /// The shell's live values, as `console.js` applies them.
  auto Live() const -> nlohmann::json;

  /// What a caller who has not logged in may be shown: the host name,
  /// fd's version, and `state_text`, one line that is empty unless fd
  /// does not answer or a port is not filtered. State only: never an
  /// address, a path or anything of the policy.
  auto LoginInfo() const -> nlohmann::json;

  /// The Overview page.
  /// @param range The old time-range word, used when `from` is empty.
  /// @param from, to The period (adapters/fw/time_range.h).
  auto Overview(std::string_view range, std::string_view from = {},
                std::string_view to = {}) const -> nlohmann::json;

  /// A plot's data: `throughput` or `drops`.
  /// @param range The old time-range word, used when `from` is empty.
  /// @param of `""` for the box, `zone:<name>` for one zone's verdicts,
  ///   `port:<name>` for one port's traffic.
  /// @param from, to The period (adapters/fw/time_range.h).
  auto Plot(std::string_view which, std::string_view range,
            std::string_view of = {}, std::string_view from = {},
            std::string_view to = {}) const -> nlohmann::json;

  /// What a page's time range picker is told of a period: `from`,
  /// `to`, `live`, `since`, `until` (seconds), `words` (in UTC, until a
  /// script writes them in the reader's zone), `oldest_s` (the start
  /// of what the plots still hold, 0 when nothing yet), `error` (why
  /// the address's period was not taken, or empty).
  /// @param default_s The period when the address names none.
  auto RangeOf(std::string_view range, std::string_view from,
               std::string_view to, int64_t default_s) const
      -> nlohmann::json;

  /// What a plot may be drawn of: the box, each zone that counts its
  /// verdicts and each port, as `{value, label}`.
  auto PlotSubjects() const -> nlohmann::json;

  /// The Drops page's table.
  auto Drops(const DropFilter& filter) const -> nlohmann::json;

  /// One drop, explained. `code_html` is trusted HTML (highlighted
  /// FWL) for the handler to splice in; everything else is text.
  /// @param seq The event's number.
  auto DropInspect(uint64_t seq) const -> nlohmann::json;

  /// The Connections page's table from opcode 11's answer.
  /// @param answer fd's reply.
  /// @param filter What to show.
  /// @param mono_ns CLOCK_MONOTONIC now, for the idle column.
  auto Connections(const FdAnswer& answer, const RowFilter& filter,
                   uint64_t mono_ns) const -> nlohmann::json;

  /// The NAT page's table from opcode 10's answer.
  auto Nat(const FdAnswer& answer, const RowFilter& filter) const
      -> nlohmann::json;

  /// Seconds until fd reverts an unconfirmed policy, as fd last said,
  /// or -1 when none is unconfirmed or fd could not be asked.
  auto RevertInS() const -> int64_t;

  /// What the box measures now, to compare with later: tracked
  /// connections, the policy's counters, ports armed, drops recorded.
  auto Baseline() const -> nlohmann::json;

  /// What changed since `baseline` was taken at `since_s`: rows of
  /// `{k, v, state}` for a change's "since apply".
  auto Impact(const nlohmann::json& baseline, int64_t since_s) const
      -> nlohmann::json;

  /// The policy's counters as fd last read them: `"<zone>/<name>"` to
  /// packets.
  auto CounterValues() const -> nlohmann::json;

  /// What each zone that counts its verdicts (`stats = on`) dropped
  /// and allowed in the last sample, as the cells show a rate:
  /// `{"<zone>": {"dropped": "12", "allowed": "1.4k"}}`. A zone that
  /// does not count is not in it: not counting is not zero.
  auto ZoneRates() const -> nlohmann::json;

  /// Names of the tables the loaded policy declares.
  auto TableNames() const -> std::vector<std::string>;

  /// The System page.
  /// @param user Login name.
  /// @param role Its role name.
  auto System(std::string_view user, std::string_view role) const
      -> nlohmann::json;

 private:
  struct Reload {
    int64_t when_s = 0;
    std::string result;
    std::string state;
    std::string detail;
    std::string policy;
  };
  struct ZoneRate {
    double allowed_pps = 0;
    double dropped_pps = 0;
    uint64_t allowed_total = 0;
    uint64_t dropped_total = 0;
    bool known = false;
  };
  struct PortRate {
    double rx_pps = 0;
    double rx_bps = 0;
    double tx_bps = 0;
    bool known = false;
  };

  auto Record(const std::string& name, int64_t now_s, double v) -> void;
  auto ReadSeries(const std::string& name, int64_t since_s,
                  int64_t until_s) const -> Window;
  auto RangeJson(std::string_view range, std::string_view from,
                 std::string_view to, int64_t default_s) const
      -> nlohmann::json;
  auto PeriodOf(std::string_view range, std::string_view from,
                std::string_view to, int64_t default_s) const
      -> std::pair<TimeRange, std::string>;
  auto MakeSeries(const std::string& name) const -> Series;
  auto LatestOf(const std::string& name) const -> double;
  auto Spark(const std::string& name) const -> std::string;
  auto NoteReloads(const nlohmann::json& status, int64_t now_s) -> void;
  auto IngestDrops(const FdAnswer& drops, int64_t now_s, double mono_s)
      -> void;
  auto Connected() const -> bool;
  auto FdError() const -> std::string;
  auto ArmedText(size_t* armed, size_t* total) const -> std::string;
  auto PolicySync(std::string* text) const -> std::string;
  auto PendingText() const -> std::string;
  auto DropsState() const -> std::string;
  auto Ports() const -> nlohmann::json;
  auto CodeAround(const std::string& zone, int line,
                  const std::string& file = {}, int file_line = 0) const
      -> nlohmann::json;
  auto HistoryText() const -> std::string;

  ConsoleConfig cfg_;
  mutable std::mutex mu_;

  bool sampled_ = false;
  int64_t started_s_ = 0;
  int64_t now_s_ = 0;
  nlohmann::json status_ = nlohmann::json::object();
  FdAnswer zones_;
  FdAnswer counters_;
  FdAnswer tables_;
  FdAnswer endpoints_;
  FdAnswer rules_;
  bool rules_asked_ = false;
  // What fd had loaded when its rule table was last read: see
  // LoadedStamp in console.cc.
  std::string rules_stamp_;
  PolicySource source_;
  std::vector<IfaceSample> ifaces_;

  std::map<std::string, Series> series_;
  int64_t flushed_s_ = 0;
  std::map<std::string, RateTracker> rates_;
  std::map<std::string, PortRate> port_rates_;
  // Zones (and endpoint hooks, as "<zone> <hook>") that count their
  // verdicts, and how many there are.
  std::map<std::string, ZoneRate> zone_rates_;
  size_t zones_counting_ = 0;

  // Drop events.
  uint64_t drop_cursor_ = 0;
  bool drops_answered_ = false;
  bool drops_enabled_ = false;
  nlohmann::json drop_tally_ = nlohmann::json::object();
  uint64_t drops_missed_ = 0;
  std::deque<nlohmann::json> drop_events_;
  DropStats drop_stats_;

  // Reloads seen since the dashboard started, newest first.
  std::deque<Reload> reloads_;
  bool reloads_seen_ = false;
  int64_t last_attempt_s_ = 0;
  uint64_t last_ok_ = 0;
  uint64_t last_failed_ = 0;
  uint64_t last_compile_failed_ = 0;
};

/// Replace the first `marker` in `html` with `raw`, unescaped. For
/// HTML built in C++ (highlighted FWL) inside a template whose
/// interpolation escapes everything.
auto SpliceRaw(std::string html, std::string_view marker,
               std::string_view raw) -> std::string;

/// A count the way the reader of the page reads numbers
/// (einheit-ui's numbers::Current): "1,842" by default, "1.842" or
/// "1.8k" by their choice.
auto FormatCount(uint64_t n) -> std::string;

/// Bytes, in KiB or kB as the reader chose: "12.3 MiB".
auto FormatBytes(uint64_t bytes) -> std::string;

/// What a drop event's rule did to the packet: `reject` for a rule
/// that rejects and for `default reject`, `drop` for everything else
/// (an event with no rule named included). A reject is recorded as
/// the drop it is, so the rule's own word is the only place that says
/// which of the two it was.
auto DropActionWord(std::string_view rule) -> std::string;

/// A rate the reader's way: "48,213/s" or "48.2k/s", "312/s",
/// "0.4/s".
auto FormatRate(double per_s) -> std::string;

/// Bits per second, scaled whatever the reader chose: "412 Mb/s".
auto FormatBits(double bits_per_s) -> std::string;

/// A length of time, two units at most and the smaller only when it is
/// not zero: "12d 4h", "3m 20s", "10m", "41s".
auto FormatDuration(int64_t seconds) -> std::string;

/// A bundle's stamp (`20261207T082737Z`, UTC) in seconds since the
/// epoch; 0 when it is not one.
auto StampSeconds(std::string_view stamp) -> int64_t;

/// How long ago, in one unit: "5s", "2m", "3h", "4d".
auto FormatAge(int64_t seconds) -> std::string;

/// An SVG polyline's points for a sparkline of `values` in a box of
/// `w` by `h`; NaN values are skipped. Empty when fewer than two
/// values are known.
auto SparkPoints(const std::vector<double>& values, int w, int h)
    -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_CONSOLE_H_
