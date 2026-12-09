/// @file journal_verb.cc
/// @brief f-confd's `journal` verb (f/confd/journal_verb.h).

#include "f/confd/journal_verb.h"

#include <fnmatch.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <format>
#include <sstream>

namespace f::confd {
namespace {

namespace proto = einheit::cli::protocol;
using json = nlohmann::json;

auto Refusal(std::string code, std::string message) -> proto::Response {
  proto::Response r;
  r.status = proto::ResponseStatus::Error;
  r.error = proto::ResponseError{std::move(code), std::move(message), ""};
  return r;
}

auto Flag(const proto::Request& req, const char* key) -> std::string {
  const auto it = req.flags.find(key);
  return it == req.flags.end() ? std::string() : it->second;
}

auto Number(std::string_view s, int64_t* out) -> bool {
  if (s.empty() || s.size() > 12) return false;
  const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), *out);
  return ec == std::errc() && p == s.data() + s.size() && *out >= 0;
}

// A cursor as journald writes them: `s=...;i=...;b=...;m=...;t=...;x=...`.
auto IsCursor(std::string_view c) -> bool {
  if (c.empty() || c.size() > 256) return false;
  return std::all_of(c.begin(), c.end(), [](char ch) {
    const auto u = static_cast<unsigned char>(ch);
    return std::isalnum(u) || ch == '=' || ch == ';';
  });
}

auto WordOf(std::string_view unit) -> std::string {
  const std::string name(unit);
  for (const auto& u : JournalUnits()) {
    // f-backup@schedule.service is f-backup*.service's.
    if (::fnmatch(u.unit, name.c_str(), 0) == 0) return u.word;
  }
  return std::string(unit);
}

// A field journald wrote as a string, or as bytes when it is not UTF-8.
auto Text(const json& v) -> std::string {
  if (v.is_string()) return v.get<std::string>();
  if (v.is_array()) {
    std::string out;
    for (const auto& b : v) {
      if (b.is_number_unsigned()) out += static_cast<char>(b.get<unsigned>());
    }
    return out;
  }
  return {};
}

}  // namespace

auto ParseJournalQuery(const proto::Request& req)
    -> std::expected<JournalQuery, std::string> {
  JournalQuery q;
  if (!req.args.empty()) {
    return std::unexpected("journal takes flags, not arguments");
  }
  const auto units = Flag(req, "units");
  for (size_t at = 0; !units.empty() && at <= units.size();) {
    auto end = units.find(',', at);
    if (end == std::string::npos) end = units.size();
    const auto word = units.substr(at, end - at);
    at = end + 1;
    if (word.empty()) continue;
    const auto& all = JournalUnits();
    const bool known = std::any_of(all.begin(), all.end(),
                                   [&](const JournalUnit& u) {
                                     return word == u.word;
                                   });
    if (!known) {
      return std::unexpected(std::format(
          "'{}' is not one of the units whose log may be read",
          word.substr(0, 40)));
    }
    q.units.push_back(word);
  }
  if (const auto p = Flag(req, "priority"); !p.empty()) {
    if (p.size() != 1 || p[0] < '0' || p[0] > '7') {
      return std::unexpected("a priority is 0 (emerg) to 7 (debug)");
    }
    q.priority = p[0] - '0';
  }
  for (const auto& [key, out] :
       {std::pair{"since", &q.since_s}, std::pair{"until", &q.until_s}}) {
    const auto v = Flag(req, key);
    if (!v.empty() && !Number(v, out)) {
      return std::unexpected(std::format("{} is a time in seconds", key));
    }
  }
  q.text = Flag(req, "text");
  if (q.text.size() > 200) return std::unexpected("the text is too long");
  for (const char ch : q.text) {
    if (static_cast<unsigned char>(ch) < 0x20) {
      return std::unexpected("the text has a control character");
    }
  }
  q.after = Flag(req, "after");
  if (!q.after.empty() && !IsCursor(q.after)) {
    return std::unexpected("that is not a journal cursor");
  }
  if (const auto l = Flag(req, "limit"); !l.empty()) {
    int64_t n = 0;
    if (!Number(l, &n) || n < 1 || n > kJournalMost) {
      return std::unexpected(
          std::format("a limit is 1 to {}", kJournalMost));
    }
    q.limit = static_cast<int>(n);
  }
  return q;
}

auto LiteralPattern(std::string_view text) -> std::string {
  std::string out;
  for (const char ch : text) {
    if (std::string_view("\\^$.|?*+()[]{}-/#").find(ch) !=
        std::string_view::npos) {
      out += '\\';
    }
    out += ch;
  }
  return out;
}

auto JournalArgv(const JournalQuery& q, const std::string& tool)
    -> std::vector<std::string> {
  std::vector<std::string> argv{tool, "--no-pager", "--quiet",
                                "--output=json",
                                "--output-fields=MESSAGE,PRIORITY,_PID,"
                                "SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,UNIT"};
  auto asked = [&q](const JournalUnit& u) {
    return q.units.empty() || std::find(q.units.begin(), q.units.end(),
                                        u.word) != q.units.end();
  };
  // journalctl ANDs --unit with --identifier, so one kind or the other:
  // identifiers when every word asked for has one, units otherwise.
  bool by_ident = !q.units.empty();
  for (const auto& u : JournalUnits()) {
    if (asked(u) && u.ident == nullptr) by_ident = false;
  }
  for (const auto& u : JournalUnits()) {
    if (!asked(u)) continue;
    argv.push_back(by_ident ? "--identifier=" + std::string(u.ident)
                            : "--unit=" + std::string(u.unit));
  }
  argv.push_back(std::format("--priority=0..{}", q.priority));
  if (q.since_s > 0) argv.push_back(std::format("--since=@{}", q.since_s));
  if (q.until_s > 0) argv.push_back(std::format("--until=@{}", q.until_s));
  if (!q.text.empty()) {
    argv.push_back("--case-sensitive=false");
    argv.push_back("--grep=" + LiteralPattern(q.text));
  }
  if (!q.after.empty()) argv.push_back("--after-cursor=" + q.after);
  argv.push_back(std::format("--lines={}", q.limit));
  return argv;
}

auto ParseJournalOutput(std::string_view out) -> json {
  json entries = json::array();
  std::string cursor;
  std::istringstream in{std::string(out)};
  for (std::string line; std::getline(in, line);) {
    const auto j = json::parse(line, nullptr, false);
    if (!j.is_object() || !j.contains("__REALTIME_TIMESTAMP")) continue;
    int64_t t = 0;
    const auto ts = Text(j["__REALTIME_TIMESTAMP"]);
    if (!Number(ts, &t) && ts.size() <= 20) {
      try {
        t = std::stoll(ts);
      } catch (...) {
        continue;
      }
    }
    auto msg = j.contains("MESSAGE") ? Text(j["MESSAGE"]) : std::string();
    if (msg.size() > kJournalMessageMost) {
      msg.resize(kJournalMessageMost);
      msg += " [cut]";
    }
    std::string unit = j.contains("_SYSTEMD_UNIT") ? Text(j["_SYSTEMD_UNIT"])
                                                   : std::string();
    // systemd's own lines about a unit carry it in UNIT.
    if ((unit.empty() || unit == "init.scope") && j.contains("UNIT")) {
      unit = Text(j["UNIT"]);
    }
    // A tool f-confd ran is named as itself, not as f-confd.
    std::string word = WordOf(unit);
    if (j.contains("SYSLOG_IDENTIFIER")) {
      const auto ident = Text(j["SYSLOG_IDENTIFIER"]);
      for (const auto& u : JournalUnits()) {
        if (u.ident != nullptr && ident == u.ident) word = u.word;
      }
    }
    const auto prio = j.contains("PRIORITY") ? Text(j["PRIORITY"]) : "6";
    cursor = j.contains("__CURSOR") ? Text(j["__CURSOR"]) : cursor;
    entries.push_back({
        {"t", t},
        {"unit", word},
        {"priority", prio.size() == 1 && prio[0] >= '0' && prio[0] <= '7'
                         ? prio[0] - '0'
                         : 6},
        {"pid", j.contains("_PID") ? Text(j["_PID"]) : std::string()},
        {"ident", j.contains("SYSLOG_IDENTIFIER")
                      ? Text(j["SYSLOG_IDENTIFIER"])
                      : std::string()},
        {"message", msg},
        {"cursor", j.contains("__CURSOR") ? Text(j["__CURSOR"]) : ""},
    });
  }
  return {{"entries", std::move(entries)}, {"cursor", cursor}};
}

auto JournalVerb(std::string tool, JournalRunner run)
    -> einheit::cli::confd::ProductVerb {
  return [tool = std::move(tool),
          run = std::move(run)](const proto::Request& req) {
    const auto q = ParseJournalQuery(req);
    if (!q) return Refusal("bad_request", q.error());
    const auto [rc, out] = run(JournalArgv(*q, tool));
    // journalctl exits 1 when a cursor matched nothing new and when the
    // pattern matched nothing; neither is an error to the reader.
    if (rc != 0 && rc != 1) {
      return Refusal("journal_failed",
                     std::format("journalctl answered with status {}", rc));
    }
    proto::Response r;
    const auto body = ParseJournalOutput(out).dump();
    r.data.assign(body.begin(), body.end());
    return r;
  };
}

}  // namespace f::confd
