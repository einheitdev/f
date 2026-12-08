/// @file observe_verbs.cc
/// @brief f-confd's `observe` and `metrics_password` verbs
/// (f/confd/observe_verbs.h).

#include "f/confd/observe_verbs.h"

#include <arpa/inet.h>

#include <cctype>
#include <format>
#include <map>
#include <memory>
#include <mutex>
#include <utility>

#include "f/confd/console_setup.h"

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

auto Reply(const std::string& body) -> proto::Response {
  proto::Response r;
  r.data.assign(body.begin(), body.end());
  return r;
}

auto Ipv4(const std::string& text) -> std::optional<std::uint32_t> {
  in_addr a{};
  if (::inet_pton(AF_INET, text.c_str(), &a) != 1) return std::nullopt;
  return ntohl(a.s_addr);
}

auto IsBase64(std::string_view s) -> bool {
  if (s.empty()) return false;
  for (const char c : s) {
    const bool ok = std::isalnum(static_cast<unsigned char>(c)) ||
                    c == '+' || c == '/' || c == '=';
    if (!ok) return false;
  }
  return true;
}

}  // namespace

auto Ipv4RangeSize(const std::string& start, const std::string& end)
    -> std::uint64_t {
  const auto a = Ipv4(start);
  const auto b = Ipv4(end);
  if (!a || !b || *b < *a) return 0;
  return static_cast<std::uint64_t>(*b - *a) + 1;
}

auto ObserveJson(const ObserveSources& src, const json& update) -> json {
  json out = json::object();
  out["commits"] = src.commits ? src.commits() : 0;
  json confirm = {{"open", false}};
  if (src.confirm) {
    if (auto c = src.confirm()) {
      confirm = *c;
      confirm["open"] = true;
    }
  }
  out["confirm"] = confirm;
  json dhcp = json::array();
  json metrics = nullptr;
  json dns = nullptr;
  if (src.running) {
    if (const auto cfg = src.running()) {
      // One row per zone: a zone may have more than one pool.
      std::map<std::string, json> zones;
      for (const auto& d : cfg->dhcp) {
        auto& row = zones[d.bind.zone];
        if (row.is_null()) {
          row = {{"zone", d.bind.zone},
                 {"pool_size", 0},
                 {"ranges", json::array()}};
        }
        for (const auto& r : d.Ranges()) {
          row["pool_size"] = row["pool_size"].get<std::uint64_t>() +
                             Ipv4RangeSize(r.start, r.end);
          row["ranges"].push_back({r.start, r.end});
        }
      }
      for (auto& [_, row] : zones) dhcp.push_back(std::move(row));
      dns = !cfg->dns.empty();
      const auto& m = cfg->metrics;
      metrics = {{"enabled", m.enabled}, {"port", m.port},
                 {"bind", m.bind},       {"tls", m.tls},
                 {"auth", m.auth}};
    }
  }
  out["dhcp"] = std::move(dhcp);
  out["metrics"] = std::move(metrics);
  // Whether the box forwards DNS at all: dnsmasq's statistics are not
  // asked for, and not missed, on a box that does not.
  out["dns"] = std::move(dns);
  out["update"] = update;
  out["now_s"] = src.now ? src.now() : 0;
  return out;
}

auto ObserveVerb(ObserveSources src) -> einheit::cli::confd::ProductVerb {
  struct Cache {
    std::mutex mu;
    std::int64_t asked_s = -1;
    json update = nullptr;
    json disk = nullptr;
    json backups = nullptr;
    json history = nullptr;
  };
  auto cache = std::make_shared<Cache>();
  return [src = std::move(src), cache](const proto::Request& req) {
    if (!req.args.empty()) {
      return Refusal("bad_args", "observe takes nothing");
    }
    json update;
    json disk;
    json backups;
    json history;
    {
      std::lock_guard<std::mutex> lk(cache->mu);
      const auto now = src.now ? src.now() : 0;
      // f-update is a process of its own: once a minute is plenty for
      // a state that changes when an admin asks for an update.
      if (cache->asked_s < 0 || now - cache->asked_s >= 60 ||
          now < cache->asked_s) {
        cache->update = src.update ? src.update() : json(nullptr);
        // Walking the journal's files is the other slow part.
        cache->disk = src.disk ? src.disk() : json(nullptr);
        cache->backups = src.backups ? src.backups() : json(nullptr);
        cache->history = src.history ? src.history() : json(nullptr);
        cache->asked_s = now;
      }
      update = cache->update;
      disk = cache->disk;
      backups = cache->backups;
      history = cache->history;
    }
    auto out = ObserveJson(src, update);
    out["disk"] = disk;
    out["backups"] = backups;
    out["history"] = history;
    return Reply(out.dump());
  };
}

auto BackupFacts(const json& status, const json& results) -> json {
  if (!status.is_object() || !status.value("ok", false)) return nullptr;
  const auto list = status.value("backups", json::array());
  int64_t newest = 0;
  std::string trigger;
  for (const auto& b : list) {
    const auto at = b.value("at_s", int64_t{0});
    if (at > newest) {
      newest = at;
      trigger = b.value("trigger", "");
    }
  }
  json out = {{"count", list.size()},
              {"bytes", status.value("total_bytes", uint64_t{0})},
              {"last_s", newest},
              {"last_trigger", trigger},
              {"schedule", status.value("on_calendar", "")},
              {"feature", status.value("feature", false)}};
  json runs = json::object();
  if (results.is_object()) {
    for (const auto& [t, r] : results.items()) {
      // systemd's Result of the unit's last run: `success`, or how it
      // failed; a unit that never ran says success too.
      if (r.is_string() && !r.get<std::string>().empty()) {
        runs[t] = r.get<std::string>() == "success";
      }
    }
  }
  out["runs_ok"] = runs;
  return out;
}

auto HistoryFacts(const json& status) -> json {
  if (!status.is_object() || !status.value("ok", false)) return nullptr;
  const auto push = status.value("push", json::object());
  return {{"commits", status.value("commits", 0)},
          {"feature", status.value("feature", false)},
          {"remote", !status.value("remote", std::string()).empty()},
          {"behind", status.value("behind", false)},
          {"push_s", push.value("pushed_s", int64_t{0})},
          {"push_at_s", push.value("at_s", int64_t{0})},
          {"push_ok", push.contains("ok") ? json(push.value("ok", false))
                                          : json(nullptr)}};
}

auto IsPbkdf2Hash(const std::string& hash) -> bool {
  // pbkdf2-sha256$<iterations>$<salt>$<digest>
  std::vector<std::string_view> parts;
  std::string_view rest = hash;
  while (true) {
    const auto at = rest.find('$');
    parts.push_back(rest.substr(0, at));
    if (at == std::string_view::npos) break;
    rest.remove_prefix(at + 1);
  }
  if (parts.size() != 4 || parts[0] != "pbkdf2-sha256") return false;
  if (parts[1].empty() || parts[1].size() > 8) return false;
  for (const char c : parts[1]) {
    if (!std::isdigit(static_cast<unsigned char>(c))) return false;
  }
  return hash.size() <= 256 && IsBase64(parts[2]) && IsBase64(parts[3]);
}

auto MetricsPasswordVerb(std::string path, CredentialsWriter write,
                         std::function<void()> restart)
    -> einheit::cli::confd::ProductVerb {
  return [path = std::move(path), write = std::move(write),
          restart = std::move(restart)](const proto::Request& req) {
    std::string text =
        "# The metrics endpoint's account (einheit-f set metrics "
        "password).\n";
    std::string said = "cleared";
    if (req.args.size() == 2) {
      const auto& user = req.args[0];
      bool ok = !user.empty() && user.size() <= 32;
      for (const char c : user) {
        ok = ok && (std::isalnum(static_cast<unsigned char>(c)) ||
                    c == '-' || c == '_' || c == '.');
      }
      if (!ok) {
        return Refusal("invalid",
                       "a metrics user is up to 32 letters, digits, "
                       "'-', '_' or '.'");
      }
      if (!IsPbkdf2Hash(req.args[1])) {
        return Refusal("invalid",
                       "the hash is not a pbkdf2-sha256 hash; the "
                       "client hashes the password, never this daemon");
      }
      text += user + ":" + req.args[1] + "\n";
      said = "user=" + user;
    } else if (!req.args.empty()) {
      return Refusal("bad_args",
                     "metrics_password takes a user and a hash, or "
                     "nothing to clear the account");
    }
    if (const auto err = write(path, text); !err.empty()) {
      return Refusal("write_failed", err);
    }
    if (restart) restart();
    return Reply(said + "\n");
  };
}

auto LogCaVerb(std::string dir, CredentialsWriter write)
    -> einheit::cli::confd::ProductVerb {
  return [dir = std::move(dir),
          write = std::move(write)](const proto::Request& req) {
    if (req.args.size() != 2) {
      return Refusal("bad_args", "log_ca takes a collector and a PEM CA");
    }
    const auto& host = req.args[0];
    bool ok = !host.empty() && host.size() <= 253;
    for (const char c : host) {
      ok = ok && (std::isalnum(static_cast<unsigned char>(c)) || c == '.' ||
                  c == '-' || c == ':');
    }
    if (!ok || host.front() == '.' || host.find("..") != std::string::npos) {
      return Refusal("invalid", "a collector is a host name or an address");
    }
    const auto& pem = req.args[1];
    if (pem.size() > 64 * 1024) {
      return Refusal("invalid", "a CA of that size is not taken");
    }
    // One certificate, and nothing that is not one.
    const auto begin = pem.find("-----BEGIN CERTIFICATE-----");
    if (begin == std::string::npos ||
        pem.find("-----BEGIN CERTIFICATE-----", begin + 1) !=
            std::string::npos ||
        pem.find("PRIVATE KEY") != std::string::npos || !DescribeCert(pem)) {
      return Refusal("invalid",
                     "that is not one PEM certificate (the collector's CA)");
    }
    std::string name = host;
    for (auto& c : name) {
      if (c == ':') c = '_';
    }
    const auto path = dir + "/" + name + ".pem";
    if (const auto err = write(path, pem); !err.empty()) {
      return Refusal("write_failed", err);
    }
    return Reply("path=" + path + "\n");
  };
}

}  // namespace f::confd
