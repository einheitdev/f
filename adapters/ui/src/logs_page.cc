/// @file logs_page.cc
/// @brief Settings, Logs. See logs_page.h.

#include "adapters/fw/logs_page.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <format>

#include "f/confd/journal_units.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

constexpr std::pair<const char*, int64_t> kRanges[] = {
    {"15m", 900}, {"1h", 3600}, {"24h", 86400}, {"7d", 7 * 86400}};

auto SpanOf(std::string_view range) -> int64_t {
  for (const auto& [w, s] : kRanges) {
    if (range == w) return s;
  }
  return 3600;
}

auto IsUnit(std::string_view word) -> bool {
  const auto& all = ::f::confd::JournalUnits();
  return std::any_of(all.begin(), all.end(), [&](const auto& u) {
    return word == u.word;
  });
}

// 2026-12-08T21:30:32.123456Z
auto Stamp(int64_t us) -> std::string {
  const std::time_t s = static_cast<std::time_t>(us / 1000000);
  std::tm tm{};
  ::gmtime_r(&s, &tm);
  return std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
                     tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec, us % 1000000);
}

auto Entries(const json& answer) -> json {
  if (!answer.is_object() || !answer.contains("entries") ||
      !answer["entries"].is_array()) {
    return json::array();
  }
  return answer["entries"];
}

}  // namespace

auto LogUnits() -> json {
  json out = json::array();
  for (const auto& u : ::f::confd::JournalUnits()) {
    out.push_back({{"word", u.word}, {"label", u.label}});
  }
  return out;
}

auto ParseLogFilter(const std::vector<std::string>& units,
                    std::string_view prio, std::string_view range,
                    std::string_view q) -> LogFilter {
  LogFilter f;
  for (const auto& u : units) {
    if (IsUnit(u) &&
        std::find(f.units.begin(), f.units.end(), u) == f.units.end()) {
      f.units.push_back(u);
    }
  }
  if (prio.size() == 1 && prio[0] >= '0' && prio[0] <= '7') {
    f.priority = prio[0] - '0';
  }
  for (const auto& [w, _] : kRanges) {
    if (range == w) f.range = w;
  }
  f.text = std::string(q.substr(0, 200));
  return f;
}

auto LogFlags(const LogFilter& f, int64_t now_s, int limit,
              std::string_view after)
    -> std::map<std::string, std::string> {
  std::map<std::string, std::string> out;
  std::string units;
  for (const auto& u : f.units) units += (units.empty() ? "" : ",") + u;
  if (!units.empty()) out["units"] = units;
  out["priority"] = std::to_string(f.priority);
  out["since"] = std::to_string(now_s - SpanOf(f.range));
  if (!f.text.empty()) out["text"] = f.text;
  if (!after.empty()) out["after"] = std::string(after);
  out["limit"] = std::to_string(limit);
  return out;
}

auto PriorityWord(int priority) -> std::string {
  static const char* kWords[] = {"emerg", "alert", "crit",   "err",
                                 "warning", "notice", "info", "debug"};
  return priority >= 0 && priority <= 7 ? kWords[priority] : "info";
}

auto LogRows(const json& answer) -> json {
  json rows = json::array();
  // As the journal gives them, oldest first: the page reads like a
  // terminal, the newest line at the bottom.
  for (const auto& e : Entries(answer)) {
    const int p = e.value("priority", 6);
    const auto us = e.value("t", int64_t{0});
    rows.push_back({{"ts", us / 1000000},
                    {"us", us},
                    {"unit", e.value("unit", "")},
                    {"priority", p},
                    {"word", PriorityWord(p)},
                    {"state", p <= 3 ? "bad" : p == 4 ? "warn" : ""},
                    {"pid", e.value("pid", "")},
                    {"ident", e.value("ident", "")},
                    {"message", e.value("message", "")}});
  }
  return rows;
}

auto LogExport(const json& answer, std::string_view format) -> std::string {
  std::string out;
  for (const auto& e : Entries(answer)) {
    if (format == "json") {
      json line = e;
      line.erase("cursor");
      line["time"] = Stamp(e.value("t", int64_t{0}));
      line["priority"] = PriorityWord(e.value("priority", 6));
      out += line.dump() + "\n";
      continue;
    }
    const auto pid = e.value("pid", "");
    out += std::format("{} {}{} {}: {}\n", Stamp(e.value("t", int64_t{0})),
                       e.value("unit", ""),
                       pid.empty() ? std::string() : "[" + pid + "]",
                       PriorityWord(e.value("priority", 6)),
                       e.value("message", ""));
  }
  return out;
}

auto LogsView(const LogFilter& f, const json& answer,
              const std::string& error) -> json {
  json units = json::array();
  for (const auto& u : LogUnits()) {
    const auto w = u["word"].get<std::string>();
    units.push_back({{"word", w},
                     {"label", u["label"]},
                     {"on", std::find(f.units.begin(), f.units.end(), w) !=
                                f.units.end()}});
  }
  json prios = json::array();
  for (int p = 0; p <= 7; ++p) {
    prios.push_back({{"value", p},
                     {"word", PriorityWord(p)},
                     {"on", p == f.priority}});
  }
  const auto rows = LogRows(answer);
  return {{"units", std::move(units)},
          {"unit_chosen", !f.units.empty()},
          {"priorities", std::move(prios)},
          {"range", f.range},
          {"q", f.text},
          {"rows", rows},
          {"count", rows.size()},
          {"cursor", answer.is_object() ? answer.value("cursor", "") : ""},
          {"error", error}};
}

}  // namespace einheit::adapters::fw
