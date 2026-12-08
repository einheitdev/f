/// @file updates_page.cc
/// @brief Settings, Updates (adapters/fw/updates_page.h).

#include "adapters/fw/updates_page.h"

#include <array>
#include <ctime>
#include <utility>
#include <format>
#include <string_view>

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

// A history message longer than this is cut to one line in its row,
// and "more" opens all of it.
constexpr std::size_t kShortMessage = 60;

auto Str(const json& j, const char* key) -> std::string {
  return j.is_object() && j.contains(key) && j[key].is_string()
             ? j[key].get<std::string>()
             : std::string();
}

auto Int(const json& j, const char* key) -> std::int64_t {
  return j.is_object() && j.contains(key) && j[key].is_number()
             ? j[key].get<std::int64_t>()
             : 0;
}

/// How an outcome reads: good, warn or bad.
auto OutcomeState(std::string_view outcome) -> std::string {
  if (outcome == "ok" || outcome == "confirmed" || outcome == "installed") {
    return "good";
  }
  if (outcome == "started") return "info";
  if (outcome == "rolled-back" || outcome == "refused") return "warn";
  return "bad";
}

/// What a verb is called in the history, and the icon in front of it.
auto VerbLabel(std::string_view verb) -> std::pair<std::string, std::string> {
  if (verb == "check") return {"Check", "search"};
  if (verb == "download") return {"Download", "arrow-down"};
  if (verb == "apply") return {"Install", "bolt"};
  if (verb == "confirm") return {"Confirm", "check"};
  if (verb == "rollback") return {"Roll back", "revert"};
  if (verb == "channel") return {"Channel", "list"};
  return {std::string(verb), "info"};
}

/// `2026-12-08T14:05:00Z` at `at` in `text`, in seconds since the
/// epoch; -1 when there is none.
auto IsoAt(std::string_view text, std::size_t at) -> std::int64_t {
  constexpr std::string_view kShape = "dddd-dd-ddTdd:dd:ddZ";
  if (at + kShape.size() > text.size()) return -1;
  for (std::size_t i = 0; i < kShape.size(); ++i) {
    const char c = text[at + i];
    if (kShape[i] == 'd' ? (c < '0' || c > '9') : c != kShape[i]) return -1;
  }
  auto num = [&](std::size_t from, std::size_t n) {
    int v = 0;
    for (std::size_t i = from; i < from + n; ++i) {
      v = v * 10 + (text[at + i] - '0');
    }
    return v;
  };
  std::tm tm{};
  tm.tm_year = num(0, 4) - 1900;
  tm.tm_mon = num(5, 2) - 1;
  tm.tm_mday = num(8, 2);
  tm.tm_hour = num(11, 2);
  tm.tm_min = num(14, 2);
  tm.tm_sec = num(17, 2);
  return static_cast<std::int64_t>(timegm(&tm));
}

auto Clock(std::int64_t s) -> std::string {
  if (s < 0) s = 0;
  return std::format("{}:{:02}", s / 60, s % 60);
}

// The steps of an apply, in the order f-update takes them, each with
// the words its step line starts with.
struct Step {
  const char* label;
  std::array<std::string_view, 2> starts;
};
constexpr std::array<Step, 6> kApplySteps = {{
    {"Download", {"preparing", "downloading"}},
    {"Backup", {"taking a backup", ""}},
    {"Install", {"installing", ""}},
    {"Restart", {"restarting", ""}},
    {"Check", {"checking", ""}},
    {"Confirm", {"", ""}},
}};

auto ApplySteps(std::string_view phase, std::string_view step) -> json {
  int now = -1;
  if (phase == "confirming") {
    now = 5;
  } else if (phase == "applying") {
    for (std::size_t i = 0; i < kApplySteps.size(); ++i) {
      for (const auto s : kApplySteps[i].starts) {
        if (!s.empty() && step.starts_with(s)) now = static_cast<int>(i);
      }
    }
    if (now < 0) now = 0;
  }
  json out = json::array();
  for (std::size_t i = 0; i < kApplySteps.size(); ++i) {
    const int n = static_cast<int>(i);
    out.push_back(
        {{"title", kApplySteps[i].label},
         {"n", n + 1},
         {"note", n == now ? std::string(step) : std::string()},
         {"state", n < now ? "done" : (n == now ? "wait" : "todo")}});
  }
  return out;
}

}  // namespace

auto PlainChanges(std::string_view text) -> std::string {
  std::string out;
  std::size_t start = 0;
  while (start <= text.size()) {
    auto end = text.find('\n', start);
    if (end == std::string_view::npos) end = text.size();
    std::string line(text.substr(start, end - start));
    start = end + 1;
    // Markdown's marks, which the page does not draw.
    std::string clean;
    for (std::size_t i = 0; i < line.size(); ++i) {
      if (line.compare(i, 2, "**") == 0) {
        ++i;
        continue;
      }
      if (line[i] == '`') continue;
      clean.push_back(line[i]);
    }
    if (clean.starts_with("#")) {
      clean.erase(0, clean.find_first_not_of('#'));
      clean.erase(0, clean.find_first_not_of(' '));
    } else if (clean.starts_with("- ")) {
      clean.replace(0, 2, "\u2022 ");
    }
    // Links: [text](target) is the text.
    for (auto open = clean.find('['); open != std::string::npos;
         open = clean.find('[', open)) {
      const auto close = clean.find("](", open);
      const auto paren = close == std::string::npos
                             ? std::string::npos
                             : clean.find(')', close);
      if (paren == std::string::npos) break;
      clean = clean.substr(0, open) +
              clean.substr(open + 1, close - open - 1) +
              clean.substr(paren + 1);
    }
    out += clean;
    if (start <= text.size()) out += '\n';
  }
  return out;
}

auto MessageParts(std::string_view text) -> json {
  json out = json::array();
  std::string run;
  auto flush = [&] {
    if (!run.empty()) out.push_back({{"kind", "text"}, {"t", run}});
    run.clear();
  };
  for (std::size_t i = 0; i < text.size();) {
    if (const auto ts = IsoAt(text, i); ts >= 0) {
      flush();
      out.push_back({{"kind", "time"},
                     {"t", std::string(text.substr(i, 20))},
                     {"ts", ts}});
      i += 20;
      continue;
    }
    if (text[i] == '`') {
      const auto close = text.find('`', i + 1);
      if (close != std::string_view::npos && close > i + 1) {
        flush();
        out.push_back({{"kind", "code"},
                       {"t", std::string(text.substr(i + 1, close - i - 1))}});
        i = close + 1;
        continue;
      }
    }
    // A line break in a message (apt's output) is a space in a row.
    run.push_back(text[i] == '\n' ? ' ' : text[i]);
    ++i;
  }
  flush();
  return out;
}

auto HumanBytes(std::int64_t n) -> std::string {
  if (n <= 0) return "";
  if (n < 1024) return std::format("{} B", n);
  if (n < 1024 * 1024) return std::format("{:.0f} kB", n / 1024.0);
  return std::format("{:.1f} MB", n / (1024.0 * 1024.0));
}

auto UpdatePendingLine(const json& status, std::int64_t now_s)
    -> std::string {
  const auto& p = status.is_object() && status.contains("pending")
                      ? status["pending"]
                      : json();
  if (!p.is_object() || Str(status, "phase") != "confirming") return "";
  return std::format(
      "{} is installed and goes back to {} in {} unless confirmed",
      Str(p, "to"), Str(p, "from"), Clock(Int(p, "deadline_s") - now_s));
}

auto UpdatesView(const json& status, const std::string& role,
                 std::int64_t now_s) -> json {
  json v;
  const bool feature =
      !status.is_object() || status.value("feature", true);
  v["feature"] = feature;
  v["feature_off"] = Str(status, "feature_off");
  v["may_change"] = feature && role == "admin";
  v["installed"] = Str(status, "installed");
  const auto channel = Str(status, "channel");
  v["channel"] = channel.empty() ? std::string("stable") : channel;
  v["channels"] = json::array();
  for (const auto* c : {"stable", "testing"}) {
    v["channels"].push_back(
        {{"value", c},
         {"label", std::string_view(c) == "stable" ? "Stable" : "Testing"},
         {"on", v["channel"] == c}});
  }
  v["repository"] = Str(status, "repository");
  {
    // The host alone in the row; the whole URL in its title.
    auto host = Str(status, "repository");
    if (const auto at = host.find("://"); at != std::string::npos) {
      host.erase(0, at + 3);
    }
    if (const auto at = host.find('/'); at != std::string::npos) {
      host.erase(at);
    }
    v["repository_host"] = host;
  }
  v["key"] = Str(status, "key");
  const auto key = Str(status, "key");
  v["key_name"] = key.substr(key.rfind('/') == std::string::npos
                                 ? 0
                                 : key.rfind('/') + 1);
  v["key_present"] = status.is_object() && status.value("key_present", false);
  v["config_error"] = Str(status, "config_error");

  const auto& check = status.is_object() && status.contains("last_check")
                          ? status["last_check"]
                          : json();
  v["checked"] = check.is_object();
  v["check_ok"] = check.is_object() && check.value("ok", false);
  v["check_s"] = Int(check, "at_s");
  v["check_error"] = Str(check, "error");

  const auto& avail = status.is_object() && status.contains("available")
                          ? status["available"]
                          : json();
  v["has_available"] = avail.is_object();
  if (avail.is_object()) {
    const auto& dl = status.contains("downloaded") ? status["downloaded"]
                                                   : json();
    v["available"] = {
        {"version", Str(avail, "version")},
        {"size", HumanBytes(Int(avail, "size"))},
        {"changes", PlainChanges(Str(avail, "changes"))},
        {"downloaded",
         dl.is_object() && Str(dl, "version") == Str(avail, "version")}};
  } else {
    v["available"] = json::object();
  }

  const auto phase = Str(status, "phase").empty()
                         ? std::string("idle")
                         : Str(status, "phase");
  const auto step = Str(status, "step");
  v["phase"] = phase;
  v["step"] = step;
  v["busy"] = phase != "idle" && phase != "confirming";
  v["applying"] = phase == "applying" || phase == "confirming" ||
                  (phase == "queued" && status.contains("request") &&
                   status["request"].is_object() &&
                   Str(status["request"], "verb") == "apply");
  v["rolling_back"] = phase == "rolling-back";
  v["steps"] = ApplySteps(phase, step);

  const auto& p = status.is_object() && status.contains("pending")
                      ? status["pending"]
                      : json();
  v["has_pending"] = p.is_object() && phase == "confirming";
  if (p.is_object()) {
    const auto left = Int(p, "deadline_s") - now_s;
    v["pending"] = {{"to", Str(p, "to")},
                    {"from", Str(p, "from")},
                    {"by", Str(p, "by")},
                    {"deadline_s", Int(p, "deadline_s")},
                    {"left_s", left < 0 ? 0 : left},
                    {"left", Clock(left)},
                    {"window", Clock(Int(p, "window_s"))}};
  } else {
    v["pending"] = json::object();
  }

  const auto& last = status.is_object() && status.contains("last")
                         ? status["last"]
                         : json();
  v["has_last"] = last.is_object();
  if (last.is_object()) {
    const auto outcome = Str(last, "outcome");
    v["last"] = {{"verb", Str(last, "verb")},
                 {"label", VerbLabel(Str(last, "verb")).first},
                 {"outcome", outcome},
                 {"message", Str(last, "message")},
                 {"parts", MessageParts(Str(last, "message"))},
                 {"by", Str(last, "by")},
                 {"at_s", Int(last, "at_s")},
                 {"state", OutcomeState(outcome)}};
  } else {
    v["last"] = json::object();
  }

  v["history"] = json::array();
  if (status.is_object() && status.contains("history") &&
      status["history"].is_array()) {
    for (const auto& h : status["history"]) {
      const auto outcome = Str(h, "outcome");
      const auto [label, icon] = VerbLabel(Str(h, "verb"));
      const auto message = Str(h, "message");
      v["history"].push_back({{"at_s", Int(h, "at_s")},
                              {"verb", Str(h, "verb")},
                              {"label", label},
                              {"icon", icon},
                              {"outcome", outcome},
                              {"by", Str(h, "by")},
                              {"version", Str(h, "version")},
                              {"message", message},
                              {"parts", MessageParts(message)},
                              {"long", message.size() > kShortMessage},
                              {"state", OutcomeState(outcome)}});
    }
  }

  const auto& sec = status.is_object() && status.contains("security")
                        ? status["security"]
                        : json();
  v["security"] = {{"shown", sec.is_object()}};
  if (sec.is_object()) {
    const bool automatic = sec.value("automatic", false);
    const bool installed = sec.value("unattended_installed", false);
    v["security"]["automatic"] = automatic;
    v["security"]["state"] = automatic ? "good" : "warn";
    v["security"]["words"] =
        automatic ? std::string("installed by unattended-upgrades")
        : installed
            ? std::string("unattended-upgrades is installed and off")
            : std::string("not automatic: unattended-upgrades is not "
                          "installed");
    v["security"]["pending"] =
        sec.contains("pending") && sec["pending"].is_number()
            ? std::to_string(sec["pending"].get<int>())
            : std::string("unknown");
    v["security"]["last_run"] = Str(sec, "last_run");
    v["security"]["f_excluded"] = sec.value("f_excluded", false);
  }

  const auto window_min = status.is_object() && status.contains("window_min")
                              ? Int(status, "window_min")
                              : 10;
  v["windows"] = json::array();
  for (const int m : {5, 10, 15, 30, 60}) {
    v["windows"].push_back({{"minutes", m},
                            {"label", std::format("{} min", m)},
                            {"selected", m == window_min}});
  }
  v["window_min"] = window_min;
  v["live"] = phase != "idle";
  return v;
}

}  // namespace einheit::adapters::fw
