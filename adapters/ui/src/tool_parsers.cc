/// @file tool_parsers.cc
/// @brief Network, Diagnostics: each tool's output read into events.
/// See tool_parsers.h.

#include "adapters/fw/tool_parsers.h"

#include <algorithm>
#include <cmath>
#include <ctime>
#include <format>
#include <map>
#include <set>
#include <sstream>
#include <utility>

namespace einheit::adapters::fw {
namespace {

using nlohmann::json;

auto Trim(std::string_view s) -> std::string_view {
  const auto a = s.find_first_not_of(" \t");
  if (a == std::string_view::npos) return {};
  return s.substr(a, s.find_last_not_of(" \t") - a + 1);
}

auto Words(std::string_view s) -> std::vector<std::string> {
  std::vector<std::string> out;
  std::istringstream in{std::string(s)};
  std::string w;
  while (in >> w) out.push_back(w);
  return out;
}

auto ToDouble(std::string_view s, double* out) -> bool {
  if (s.empty() || s.size() > 32) return false;
  try {
    std::size_t used = 0;
    *out = std::stod(std::string(s), &used);
    return used == s.size() && std::isfinite(*out);
  } catch (...) {
    return false;
  }
}

auto ToInt(std::string_view s, long long* out) -> bool {
  if (s.empty() || s.size() > 18) return false;
  bool neg = s.front() == '-';
  if (neg) s.remove_prefix(1);
  if (s.empty() || s.find_first_not_of("0123456789") != s.npos) return false;
  *out = std::stoll(std::string(s)) * (neg ? -1 : 1);
  return true;
}

// The value after `key=` up to a space, or empty.
auto After(std::string_view line, std::string_view key) -> std::string {
  const auto at = line.find(key);
  if (at == std::string_view::npos) return {};
  const auto from = at + key.size();
  const auto end = line.find_first_of(" ,):", from);
  return std::string(line.substr(from, end == line.npos ? line.npos
                                                        : end - from));
}

auto Round(double v, int places = 3) -> double {
  const double f = std::pow(10.0, places);
  return std::round(v * f) / f;
}

// Running statistics of a set of round trips, in milliseconds.
struct Rtts {
  int n = 0;
  double sum = 0;
  double sumsq = 0;
  double best = 0;
  double worst = 0;
  double last = 0;
  double jitter_sum = 0;
  int jitter_n = 0;

  auto Add(double ms) -> void {
    if (n > 0) {
      jitter_sum += std::abs(ms - last);
      ++jitter_n;
    }
    best = n == 0 ? ms : std::min(best, ms);
    worst = n == 0 ? ms : std::max(worst, ms);
    sum += ms;
    sumsq += ms * ms;
    last = ms;
    ++n;
  }
  auto Avg() const -> double { return n == 0 ? 0 : sum / n; }
  auto Mdev() const -> double {
    if (n == 0) return 0;
    const double mean = Avg();
    return std::sqrt(std::max(0.0, sumsq / n - mean * mean));
  }
  auto Jitter() const -> double {
    return jitter_n == 0 ? 0 : jitter_sum / jitter_n;
  }
};

// ---- ping -----------------------------------------------------------

class PingParser : public ToolParser {
 public:
  auto Line(int /*step*/, bool /*err*/, std::string_view line)
      -> std::vector<json> override {
    std::vector<json> out;
    const auto t = Trim(line);
    if (t.starts_with("PING ")) {
      // PING host (address) 56(84) bytes of data.
      const auto open = t.find('(');
      const auto close = t.find(')', open == t.npos ? 0 : open);
      json e = {{"type", "target"}};
      if (open != t.npos && close != t.npos) {
        e["address"] = std::string(t.substr(open + 1, close - open - 1));
        const auto w = Words(t.substr(close + 1));
        if (!w.empty()) e["size"] = w.front();
      }
      out.push_back(e);
      return out;
    }
    if (auto r = ParsePingReply(t); r.is_object()) {
      const int seq = r["seq"];
      rtts_.Add(r["rtt"].get<double>());
      lost_.erase(seq);
      max_seq_ = std::max(max_seq_, seq);
      r["type"] = "reply";
      out.push_back(r);
      out.push_back(Stats());
      return out;
    }
    if (t.starts_with("no answer yet for icmp_seq=")) {
      long long seq = 0;
      if (ToInt(t.substr(27), &seq)) {
        lost_.insert(static_cast<int>(seq));
        max_seq_ = std::max(max_seq_, static_cast<int>(seq));
        out.push_back({{"type", "lost"}, {"seq", seq}});
        out.push_back(Stats());
      }
      return out;
    }
    if (t.starts_with("From ")) {
      // From 10.9.0.1 icmp_seq=1 Destination Host Unreachable
      const auto w = Words(t);
      json e = {{"type", "error"}};
      if (w.size() >= 2) e["from"] = w[1];
      long long seq = 0;
      if (ToInt(After(t, "icmp_seq="), &seq)) {
        e["seq"] = seq;
        max_seq_ = std::max(max_seq_, static_cast<int>(seq));
      }
      const auto text_at = t.find(' ', t.find("icmp_seq="));
      e["text"] = text_at == t.npos ? std::string(t)
                                    : std::string(Trim(t.substr(text_at)));
      AddMtu(t, &e);
      ++errors_;
      out.push_back(e);
      out.push_back(Stats());
      return out;
    }
    if (t.starts_with("ping: ")) {
      json e = {{"type", "error"}, {"text", std::string(t.substr(6))}};
      AddMtu(t, &e);
      out.push_back(e);
      return out;
    }
    if (t.find("packets transmitted") != t.npos) {
      // 4 packets transmitted, 0 received, +3 errors, 100% packet loss
      json e = {{"type", "stats"}, {"final", true}};
      const auto w = Words(t);
      long long v = 0;
      if (!w.empty() && ToInt(w[0], &v)) e["sent"] = v;
      for (std::size_t i = 1; i < w.size(); ++i) {
        auto word = w[i];
        if (word.ends_with(",")) word.pop_back();
        if (word == "received" && ToInt(w[i - 1], &v)) e["received"] = v;
        if (word == "errors" && w[i - 1].starts_with("+") &&
            ToInt(w[i - 1].substr(1), &v)) {
          e["errors"] = v;
        }
        if (word.ends_with("%") && i + 1 < w.size() && w[i + 1] == "packet") {
          double loss = 0;
          if (ToDouble(word.substr(0, word.size() - 1), &loss)) {
            e["loss"] = loss;
          }
        }
      }
      final_ = e;
      out.push_back(e);
      return out;
    }
    if (t.starts_with("rtt min/avg/max/mdev = ")) {
      // rtt min/avg/max/mdev = 0.033/0.044/0.061/0.012 ms
      auto nums = Words(t.substr(23));
      if (!nums.empty()) {
        std::vector<double> v;
        std::string part;
        std::istringstream in(nums.front());
        while (std::getline(in, part, '/')) {
          double d = 0;
          if (ToDouble(part, &d)) v.push_back(d);
        }
        if (v.size() == 4) {
          json e = final_.is_object() ? final_ : json{{"type", "stats"}};
          e["final"] = true;
          e["min"] = v[0];
          e["avg"] = v[1];
          e["max"] = v[2];
          e["mdev"] = v[3];
          final_ = e;
          out.push_back(e);
        }
      }
      return out;
    }
    return out;
  }

  auto End(int /*step*/, int /*status*/) -> std::vector<json> override {
    // ping's own count when it said one: it knows what it sent.
    const auto s = final_.is_object() && final_.contains("sent") ? final_
                                                                  : Stats();
    const int sent = s.value("sent", 0);
    const int got = s.value("received", 0);
    std::string text;
    if (sent == 0) {
      text = "nothing was sent";
    } else if (got == 0) {
      text = std::format("no reply to {} probes", sent);
    } else {
      text = std::format("{}/{} replies, {}% lost, avg {:.3f} ms", got, sent,
                         Round(s.value("loss", 0.0), 1), rtts_.Avg());
    }
    return {{{"type", "summary"}, {"text", text}}};
  }

 private:
  static auto AddMtu(std::string_view t, json* e) -> void {
    for (const char* key : {"mtu = ", "mtu="}) {
      long long mtu = 0;
      if (ToInt(After(t, key), &mtu)) {
        (*e)["mtu"] = mtu;
        return;
      }
    }
  }

  auto Stats() const -> json {
    const int sent = max_seq_;
    const int got = rtts_.n;
    json e = {{"type", "stats"},
              {"sent", sent},
              {"received", got},
              {"errors", errors_},
              {"loss", sent == 0 ? 0.0
                                 : Round(100.0 * (sent - std::min(got, sent)) /
                                             sent,
                                         1)}};
    if (got > 0) {
      e["min"] = Round(rtts_.best);
      e["avg"] = Round(rtts_.Avg());
      e["max"] = Round(rtts_.worst);
      e["mdev"] = Round(rtts_.Mdev());
    }
    return e;
  }

  Rtts rtts_;
  std::set<int> lost_;
  int max_seq_ = 0;
  int errors_ = 0;
  json final_;
};

// ---- trace ------------------------------------------------------------

struct Hop {
  std::string addr;
  std::string name;
  int sent = 0;
  int recv = 0;
  std::string error;
  Rtts rtt;
};

class TraceParser : public ToolParser {
 public:
  auto Line(int /*step*/, bool err, std::string_view line)
      -> std::vector<json> override {
    if (err) return {};
    const auto t = Trim(line);
    if (t.empty()) return {};
    // mtr's raw format: a letter, a hop from 0, and its words.
    if (t.size() > 2 && t[1] == ' ' &&
        std::string_view("xhpde").find(t[0]) != std::string_view::npos) {
      return Raw(t);
    }
    return Tracepath(t);
  }

  auto End(int /*step*/, int /*status*/) -> std::vector<json> override {
    int last = 0;
    for (const auto& [n, h] : hops_) {
      if (!h.addr.empty()) last = std::max(last, n);
    }
    std::string text =
        hops_.empty() ? std::string("no hop answered")
                      : std::format("{} hops", last + 1);
    if (!hops_.empty()) {
      const auto& h = hops_[last];
      if (h.sent > 0) {
        text += std::format(", the last {}% lost",
                            100 * (h.sent - std::min(h.recv, h.sent)) /
                                h.sent);
      }
    }
    return {{{"type", "summary"}, {"text", text}}};
  }

 private:
  auto Event(int n) -> json {
    const auto& h = hops_[n];
    json e = {{"type", "hop"},
              {"hop", n + 1},
              {"addr", h.addr},
              {"name", h.name},
              {"sent", h.sent},
              {"recv", h.recv},
              {"loss", h.sent == 0 ? 0.0
                                   : Round(100.0 *
                                               (h.sent -
                                                std::min(h.recv, h.sent)) /
                                               h.sent,
                                           1)},
              {"error", h.error}};
    if (h.rtt.n > 0) {
      e["last"] = Round(h.rtt.last);
      e["avg"] = Round(h.rtt.Avg());
      e["best"] = Round(h.rtt.best);
      e["worst"] = Round(h.rtt.worst);
      e["jitter"] = Round(h.rtt.Jitter());
      e["stdev"] = Round(h.rtt.Mdev());
    }
    return e;
  }

  auto Raw(std::string_view t) -> std::vector<json> {
    const auto w = Words(t);
    long long n = 0;
    if (w.size() < 3 || !ToInt(w[1], &n) || n < 0 || n > 255) return {};
    const int hop = static_cast<int>(n);
    auto& h = hops_[hop];
    switch (t[0]) {
      case 'x':
        ++h.sent;
        break;
      case 'h':
        h.addr = w[2];
        break;
      case 'd':
        h.name = w[2];
        break;
      case 'p': {
        long long usec = 0;
        if (!ToInt(w[2], &usec)) return {};
        ++h.recv;
        h.error.clear();
        h.rtt.Add(static_cast<double>(usec) / 1000.0);
        break;
      }
      case 'e':
        if (w.size() >= 4) h.error = w[3];
        break;
      default:
        return {};
    }
    return {Event(hop)};
  }

  auto Tracepath(std::string_view t) -> std::vector<json> {
    // " 1?: [LOCALHOST]   pmtu 1500", " 2:  192.0.2.1  0.854ms",
    // " 3:  no reply", "Resume: pmtu 1460 hops 3 back 3".
    if (t.starts_with("Resume:") || t.starts_with("Too many hops")) {
      return {{{"type", "path"}, {"text", std::string(t)}}};
    }
    const auto colon = t.find(':');
    if (colon == t.npos || colon == 0) return {};
    auto num = t.substr(0, colon);
    if (num.back() == '?') return {};
    long long n = 0;
    if (!ToInt(num, &n) || n < 1 || n > 255) return {};
    const int hop = static_cast<int>(n) - 1;
    auto& h = hops_[hop];
    const auto w = Words(t.substr(colon + 1));
    ++h.sent;
    if (w.size() >= 2 && w[0] == "no" && w[1] == "reply") return {Event(hop)};
    if (w.empty()) return {Event(hop)};
    h.addr = w[0];
    if (w.size() >= 2 && w[1].ends_with("ms")) {
      double ms = 0;
      if (ToDouble(std::string_view(w[1]).substr(0, w[1].size() - 2), &ms)) {
        ++h.recv;
        h.rtt.Add(ms);
      }
    }
    return {Event(hop)};
  }

  std::map<int, Hop> hops_;
};

// ---- dns --------------------------------------------------------------

class DnsParser : public ToolParser {
 public:
  explicit DnsParser(std::vector<std::string> labels)
      : labels_(std::move(labels)) {}

  auto Line(int step, bool /*err*/, std::string_view line)
      -> std::vector<json> override {
    auto& lines = lines_[step];
    if (lines.size() < 400) lines.emplace_back(line);
    return {};
  }

  auto End(int step, int status) -> std::vector<json> override {
    auto e = ParseDigOutput(lines_[step]);
    e["type"] = "dns";
    e["step"] = step;
    e["label"] = step < static_cast<int>(labels_.size())
                     ? labels_[static_cast<std::size_t>(step)]
                     : std::string();
    if (status != 0 && e.value("error", std::string()).empty()) {
      e["error"] = std::format("dig ended with status {}", status);
    }
    lines_.erase(step);
    std::vector<json> out = {e};
    ++done_;
    if (e.value("error", std::string()).empty()) {
      ++answered_;
      last_ = std::format("{}, {} answer{}", e.value("rcode", "?"),
                          e["answer"].size(),
                          e["answer"].size() == 1 ? "" : "s");
    }
    if (done_ == static_cast<int>(labels_.size())) {
      const auto text =
          labels_.size() > 1
              ? std::format("{} of {} servers answered", answered_, done_)
          : answered_ == 1 ? last_
                           : std::string("no answer");
      out.push_back({{"type", "summary"}, {"text", text}});
    }
    return out;
  }

 private:
  std::vector<std::string> labels_;
  std::map<int, std::vector<std::string>> lines_;
  int done_ = 0;
  int answered_ = 0;
  std::string last_;
};

// ---- scan -------------------------------------------------------------

class ScanParser : public ToolParser {
 public:
  auto Line(int /*step*/, bool err, std::string_view line)
      -> std::vector<json> override {
    // Standard error carries nmap's own words for people.
    if (err) return {};
    const auto t = Trim(line);
    std::vector<json> out;
    // What host discovery found, said before any host is scanned.
    if (t.starts_with("<hosthint>")) {
      in_hint_ = true;
      hint_.clear();
    }
    if (in_hint_) {
      if (t.starts_with("<address ")) {
        hint_ = XmlAttributes(t).value("addr", "");
      }
      if (t.find("</hosthint>") != t.npos) {
        in_hint_ = false;
        if (!hint_.empty()) out.push_back({{"type", "hint"}, {"addr", hint_}});
      }
      return out;
    }
    if (!in_host_ && (t.starts_with("<host ") || t.starts_with("<host>"))) {
      in_host_ = true;
      host_.clear();
    }
    if (in_host_) {
      if (host_.size() < 2000) host_.emplace_back(t);
      if (t.find("</host>") != t.npos) {
        in_host_ = false;
        auto h = ParseNmapHost(host_);
        host_.clear();
        h["type"] = "host";
        if (h.value("state", "") == "up") ++up_;
        for (const auto& p : h["ports"]) {
          if (p.value("state", "") == "open") ++open_;
        }
        out.push_back(h);
      }
      return out;
    }
    if (t.starts_with("<taskprogress ")) {
      auto a = XmlAttributes(t);
      out.push_back({{"type", "progress"},
                     {"task", a.value("task", "")},
                     {"percent", a.value("percent", "")},
                     {"remaining", a.value("remaining", "")}});
    } else if (t.starts_with("<taskbegin ")) {
      auto a = XmlAttributes(t);
      out.push_back({{"type", "progress"},
                     {"task", a.value("task", "")},
                     {"percent", "0"}});
    } else if (t.starts_with("<runstats>") ||
               t.starts_with("<finished ")) {
      const auto at = t.find("<finished ");
      if (at != t.npos) {
        auto a = XmlAttributes(t.substr(at));
        out.push_back({{"type", "done"},
                       {"summary", a.value("summary", "")},
                       {"elapsed", a.value("elapsed", "")},
                       {"exit", a.value("exit", "")}});
      }
      const auto hosts = t.find("<hosts ");
      if (hosts != t.npos) {
        auto a = XmlAttributes(t.substr(hosts));
        out.push_back({{"type", "hosts"},
                       {"up", a.value("up", "")},
                       {"down", a.value("down", "")},
                       {"total", a.value("total", "")}});
      }
    } else if (t.starts_with("<hosts ")) {
      auto a = XmlAttributes(t);
      out.push_back({{"type", "hosts"},
                     {"up", a.value("up", "")},
                     {"down", a.value("down", "")},
                     {"total", a.value("total", "")}});
    }
    return out;
  }

  auto End(int /*step*/, int /*status*/) -> std::vector<json> override {
    return {{{"type", "summary"},
             {"text", std::format("{} host{} up, {} open port{}", up_,
                                  up_ == 1 ? "" : "s", open_,
                                  open_ == 1 ? "" : "s")}}};
  }

 private:
  bool in_host_ = false;
  bool in_hint_ = false;
  std::string hint_;
  std::vector<std::string> host_;
  int up_ = 0;
  int open_ = 0;
};

// ---- http -------------------------------------------------------------

class HttpParser : public ToolParser {
 public:
  explicit HttpParser(std::function<std::int64_t()> now)
      : now_(std::move(now)) {}

  auto Line(int /*step*/, bool err, std::string_view line)
      -> std::vector<json> override {
    if (err || !line.starts_with("{")) return {};
    auto e = ParseCurlJson(line, now_());
    if (!e.is_object()) return {};
    e["type"] = "http";
    std::string text;
    if (e.value("exit", 0) != 0) {
      text = e.value("error", std::string("failed"));
    } else {
      text = std::format("{} in {:.0f} ms", e.value("code", 0),
                         e["timing"].value("total", 0.0));
      if (e.contains("verify") && e["verify"].is_object() &&
          !e["verify"].value("ok", true)) {
        text += ", certificate: " + e["verify"].value("text", "");
      }
    }
    return {e, {{"type", "summary"}, {"text", text}}};
  }

 private:
  std::function<std::int64_t()> now_;
};

auto Decode(std::string_view s) -> std::string {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] != '&') {
      out += s[i];
      continue;
    }
    const auto semi = s.find(';', i);
    if (semi == s.npos || semi - i > 8) {
      out += s[i];
      continue;
    }
    const auto ent = s.substr(i + 1, semi - i - 1);
    if (ent == "amp") {
      out += '&';
    } else if (ent == "lt") {
      out += '<';
    } else if (ent == "gt") {
      out += '>';
    } else if (ent == "quot") {
      out += '"';
    } else if (ent == "apos") {
      out += '\'';
    } else if (ent.starts_with("#") && ent.size() > 1) {
      long long code = 0;
      if (ToInt(ent.substr(1), &code) && code >= 0x20 && code < 0x7f) {
        out += static_cast<char>(code);
      } else {
        out += '?';
      }
    } else {
      out += '?';
    }
    i = semi;
  }
  return out;
}

auto CertDate(const std::string& text) -> std::int64_t {
  std::tm tm{};
  if (strptime(text.c_str(), "%b %d %H:%M:%S %Y", &tm) == nullptr) return 0;
  return static_cast<std::int64_t>(timegm(&tm));
}

}  // namespace

auto ParsePingReply(std::string_view line) -> json {
  const auto t = Trim(line);
  // 64 bytes from 192.0.2.1: icmp_seq=3 ttl=64 time=0.045 ms
  const auto from_at = t.find(" bytes from ");
  if (from_at == t.npos) return nullptr;
  const auto w = Words(t.substr(from_at + 12));
  if (w.empty()) return nullptr;
  auto from = w[0];
  if (from.ends_with(":")) from.pop_back();
  long long seq = 0;
  long long ttl = 0;
  double rtt = 0;
  long long bytes = 0;
  if (!ToInt(After(t, "icmp_seq="), &seq) || !ToInt(After(t, "ttl="), &ttl)) {
    return nullptr;
  }
  if (!ToDouble(After(t, "time="), &rtt)) return nullptr;
  ToInt(t.substr(0, t.find(' ')), &bytes);
  return {{"seq", seq},   {"ttl", ttl},    {"rtt", rtt},
          {"from", from}, {"bytes", bytes}, {"dup", t.find("(DUP!)") !=
                                                       t.npos}};
}

auto ParseDigOutput(const std::vector<std::string>& lines) -> json {
  json out = {{"rcode", ""},       {"flags", json::array()},
              {"ad", false},       {"answer", json::array()},
              {"authority", json::array()},
              {"additional", json::array()},
              {"query_ms", nullptr}, {"server", ""},
              {"error", ""},       {"edns", ""}};
  std::string section;
  for (const auto& raw : lines) {
    const auto t = Trim(raw);
    if (t.empty()) {
      section.clear();
      continue;
    }
    if (t.starts_with(";; ->>HEADER<<-")) {
      out["rcode"] = After(t, "status: ");
      continue;
    }
    if (t.starts_with(";; flags:")) {
      const auto semi = t.find(';', 9);
      const auto flags = Words(t.substr(9, semi == t.npos ? t.npos
                                                          : semi - 9));
      out["flags"] = flags;
      out["ad"] = std::find(flags.begin(), flags.end(), "ad") != flags.end();
      continue;
    }
    if (t.starts_with("; EDNS:")) {
      out["edns"] = std::string(t.substr(7));
      continue;
    }
    if (t.starts_with(";; ") && t.ends_with(" SECTION:")) {
      const auto name = t.substr(3, t.size() - 3 - 9);
      section = name == "ANSWER"       ? "answer"
                : name == "AUTHORITY"  ? "authority"
                : name == "ADDITIONAL" ? "additional"
                                       : "";
      continue;
    }
    if (t.starts_with(";; Query time:")) {
      long long ms = 0;
      const auto w = Words(t.substr(14));
      if (!w.empty() && ToInt(w[0], &ms)) out["query_ms"] = ms;
      continue;
    }
    if (t.starts_with(";; SERVER:")) {
      out["server"] = std::string(Trim(t.substr(10)));
      continue;
    }
    if (t.starts_with(";; communications error") ||
        t.starts_with(";; connection timed out") ||
        t.starts_with(";; no servers could be reached") ||
        t.starts_with("dig: ") || t.starts_with(";; UDP setup") ||
        t.starts_with(";; Warning")) {
      const auto msg = std::string(t.starts_with(";; ") ? t.substr(3) : t);
      if (!t.starts_with(";; Warning")) {
        out["error"] = out["error"].get<std::string>().empty()
                           ? msg
                           : out["error"].get<std::string>() + "; " + msg;
      }
      continue;
    }
    if (t.starts_with(";") || section.empty()) continue;
    // name ttl class type data...
    const auto w = Words(t);
    if (w.size() < 4) continue;
    long long ttl = 0;
    if (!ToInt(w[1], &ttl)) continue;
    // The data is the line after the fourth word, as dig wrote it.
    std::size_t at = 0;
    for (int k = 0; k < 4; ++k) {
      at = t.find_first_not_of(" \t", at);
      at = t.find_first_of(" \t", at);
    }
    const auto data = at == t.npos ? std::string() : std::string(Trim(
                                                         t.substr(at)));
    if (out[section].size() < 200) {
      out[section].push_back({{"name", w[0]},
                              {"ttl", ttl},
                              {"class", w[2]},
                              {"type", w[3]},
                              {"data", data}});
    }
  }
  return out;
}

auto XmlAttributes(std::string_view element) -> json {
  json out = json::object();
  auto s = element;
  const auto open = s.find('<');
  if (open == s.npos) return out;
  s.remove_prefix(open + 1);
  const auto name_end = s.find_first_of(" \t/>");
  if (name_end == s.npos) return out;
  s.remove_prefix(name_end);
  while (!s.empty()) {
    const auto a = s.find_first_not_of(" \t\r\n");
    if (a == s.npos || s[a] == '>' || s[a] == '/') break;
    s.remove_prefix(a);
    const auto eq = s.find('=');
    if (eq == s.npos) break;
    const auto key = Trim(s.substr(0, eq));
    s.remove_prefix(eq + 1);
    if (s.empty() || (s[0] != '"' && s[0] != '\'')) break;
    const char q = s[0];
    const auto close = s.find(q, 1);
    if (close == s.npos) break;
    out[std::string(key)] = Decode(s.substr(1, close - 1));
    s.remove_prefix(close + 1);
  }
  return out;
}

auto ParseNmapHost(const std::vector<std::string>& lines) -> json {
  json out = {{"addr", ""},         {"mac", ""},
              {"names", json::array()}, {"state", ""},
              {"reason", ""},       {"ports", json::array()},
              {"closed", 0},        {"filtered", 0}};
  std::string all;
  for (const auto& l : lines) all += l + "\n";
  json* port = nullptr;
  std::size_t at = 0;
  while ((at = all.find('<', at)) != std::string::npos) {
    const auto end = all.find('>', at);
    if (end == std::string::npos) break;
    const std::string_view tag(all.data() + at, end - at + 1);
    at = end + 1;
    if (tag.starts_with("</port>")) {
      port = nullptr;
      continue;
    }
    const auto a = XmlAttributes(tag);
    if (tag.starts_with("<status ")) {
      out["state"] = a.value("state", "");
      out["reason"] = a.value("reason", "");
    } else if (tag.starts_with("<address ")) {
      if (a.value("addrtype", "") == "mac") {
        out["mac"] = a.value("addr", "");
      } else {
        out["addr"] = a.value("addr", "");
      }
    } else if (tag.starts_with("<hostname ")) {
      if (out["names"].size() < 8) out["names"].push_back(a.value("name", ""));
    } else if (tag.starts_with("<extraports ")) {
      long long n = 0;
      ToInt(a.value("count", ""), &n);
      const auto state = a.value("state", "");
      if (state == "closed") out["closed"] = out["closed"].get<int>() + n;
      if (state == "filtered") {
        out["filtered"] = out["filtered"].get<int>() + n;
      }
    } else if (tag.starts_with("<port ")) {
      long long p = 0;
      ToInt(a.value("portid", ""), &p);
      if (out["ports"].size() >= 1000) continue;
      out["ports"].push_back({{"port", p},
                              {"proto", a.value("protocol", "")},
                              {"state", ""},
                              {"reason", ""},
                              {"service", ""},
                              {"product", ""},
                              {"version", ""}});
      port = &out["ports"].back();
    } else if (tag.starts_with("<state ") && port != nullptr) {
      (*port)["state"] = a.value("state", "");
      (*port)["reason"] = a.value("reason", "");
    } else if (tag.starts_with("<service ") && port != nullptr) {
      (*port)["service"] = a.value("name", "");
      (*port)["product"] = a.value("product", "");
      auto version = a.value("version", "");
      const auto extra = a.value("extrainfo", "");
      if (!extra.empty()) version += (version.empty() ? "" : " ") + extra;
      (*port)["version"] = version;
    }
  }
  return out;
}

auto VerifyText(int code) -> std::string {
  switch (code) {
    case 0: return "verified";
    case 2: return "the issuer's certificate is not known to this box";
    case 9: return "not valid yet";
    case 10: return "expired";
    case 18: return "self-signed";
    case 19: return "a self-signed certificate in the chain";
    case 20: return "the issuer is not known to this box";
    case 21: return "the first certificate could not be verified";
    case 62: return "not issued for this host name";
    case 64: return "not issued for this address";
    default: return std::format("not verified (OpenSSL error {})", code);
  }
}

auto ParseCurlJson(std::string_view line, std::int64_t now_s) -> json {
  const auto j = json::parse(line, nullptr, false);
  if (!j.is_object()) return nullptr;
  const auto num = [&j](const char* key) -> double {
    const auto it = j.find(key);
    return it != j.end() && it->is_number() ? it->get<double>() : 0.0;
  };
  const auto text = [&j](const char* key) -> std::string {
    const auto it = j.find(key);
    return it != j.end() && it->is_string() ? it->get<std::string>()
                                            : std::string();
  };
  const double dns = num("time_namelookup");
  const double connect = num("time_connect");
  const double tls = num("time_appconnect");
  const double pre = num("time_pretransfer");
  const double first = num("time_starttransfer");
  const double total = num("time_total");
  const auto ms = [](double s) { return Round(s * 1000.0, 2); };
  json out = {
      {"code", static_cast<int>(num("http_code"))},
      {"version", text("http_version")},
      {"scheme", text("scheme")},
      {"remote", text("remote_ip")},
      {"port", static_cast<int>(num("remote_port"))},
      {"exit", static_cast<int>(num("exitcode"))},
      {"error", text("errormsg")},
      {"redirect", text("redirect_url")},
      {"size", static_cast<long long>(num("size_download"))},
      {"timing",
       {{"dns", ms(dns)},
        {"connect", ms(connect > 0 ? connect - dns : 0)},
        {"tls", ms(tls > 0 ? tls - connect : 0)},
        {"wait", ms(first > 0 ? first - std::max(pre, tls) : 0)},
        {"transfer", ms(first > 0 ? total - first : 0)},
        {"total", ms(total)}}},
      {"certs", json::array()},
      {"verify", nullptr}};
  const bool https = text("scheme") == "https" || text("scheme") == "HTTPS";
  if (https && out["exit"] == 0) {
    const int code = static_cast<int>(num("ssl_verify_result"));
    out["verify"] = {{"code", code}, {"ok", code == 0},
                     {"text", VerifyText(code)}};
  }
  // The chain as curl gives it: each certificate's fields, one a line,
  // from its Subject on.
  std::istringstream certs(text("certs"));
  std::string l;
  json cert;
  const auto flush = [&out, &cert, now_s] {
    if (!cert.is_object()) return;
    const auto expire = cert.value("expire_s", std::int64_t{0});
    if (expire > 0) cert["days_left"] = (expire - now_s) / 86400;
    if (out["certs"].size() < 10) out["certs"].push_back(cert);
    cert = nullptr;
  };
  while (std::getline(certs, l)) {
    const auto colon = l.find(':');
    if (colon == std::string::npos || l.starts_with("-----")) continue;
    const auto key = l.substr(0, colon);
    const auto value = std::string(Trim(l.substr(colon + 1)));
    if (key == "Subject") {
      flush();
      cert = {{"subject", value}, {"issuer", ""}, {"start", ""},
              {"expire", ""}, {"names", ""}};
    } else if (!cert.is_object()) {
      continue;
    } else if (key == "Issuer") {
      cert["issuer"] = value;
    } else if (key == "Start date") {
      cert["start"] = value;
      cert["start_s"] = CertDate(value);
    } else if (key == "Expire date") {
      cert["expire"] = value;
      cert["expire_s"] = CertDate(value);
    } else if (key == "X509v3 Subject Alternative Name") {
      cert["names"] = value;
    }
  }
  flush();
  return out;
}

auto MakeToolParser(const ToolPlan& plan, std::function<std::int64_t()> now)
    -> std::unique_ptr<ToolParser> {
  if (!now) {
    now = [] { return static_cast<std::int64_t>(std::time(nullptr)); };
  }
  if (plan.tool == "ping") return std::make_unique<PingParser>();
  if (plan.tool == "trace") return std::make_unique<TraceParser>();
  if (plan.tool == "dns") {
    std::vector<std::string> labels;
    for (const auto& s : plan.steps) labels.push_back(s.label);
    return std::make_unique<DnsParser>(std::move(labels));
  }
  if (plan.tool == "scan") return std::make_unique<ScanParser>();
  if (plan.tool == "http") return std::make_unique<HttpParser>(now);
  return nullptr;
}

}  // namespace einheit::adapters::fw
