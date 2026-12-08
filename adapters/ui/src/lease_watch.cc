/// @file lease_watch.cc
/// @brief See lease_watch.h.
// Copyright (c) 2026 Einheit Networks

#include "adapters/fw/lease_watch.h"

#include <fcntl.h>
#include <poll.h>
#include <sys/inotify.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <sstream>
#include <utility>

namespace einheit::adapters::fw {
namespace {

using f::lease::Lease;
using nlohmann::json;

auto Event(std::int64_t at, const char* kind, const Lease& l,
           std::string was = {}) -> LeaseEvent {
  return {at, kind, l.mac, l.address, l.hostname, std::move(was)};
}

auto ExpiryKey(const Lease& l) -> std::string {
  return l.mac + "@" + std::to_string(l.expiry);
}

}  // namespace

auto DiffLeases(const std::vector<Lease>& before,
                const std::vector<Lease>& after, std::int64_t now)
    -> std::vector<LeaseEvent> {
  std::map<std::string, const Lease*> was_by_mac;
  std::map<std::string, const Lease*> was_by_address;
  for (const auto& l : before) {
    was_by_mac[l.mac] = &l;
    was_by_address[l.address] = &l;
  }
  std::map<std::string, const Lease*> now_by_mac;
  std::map<std::string, std::string> now_by_address;
  std::vector<LeaseEvent> out;
  for (const auto& l : after) {
    now_by_mac[l.mac] = &l;
    // Two MACs holding one address in the same file.
    if (auto other = now_by_address.find(l.address);
        other != now_by_address.end() && other->second != l.mac) {
      out.push_back(Event(now, "conflict", l, other->second));
    }
    now_by_address.emplace(l.address, l.mac);
    const auto old = was_by_mac.find(l.mac);
    if (old == was_by_mac.end() || old->second->address != l.address) {
      // An address another device held a moment ago, with time left.
      if (auto holder = was_by_address.find(l.address);
          holder != was_by_address.end() &&
          holder->second->mac != l.mac &&
          (holder->second->expiry == 0 || holder->second->expiry > now)) {
        out.push_back(Event(now, "conflict", l, holder->second->mac));
      }
      out.push_back(Event(now, "new", l,
                          old == was_by_mac.end() ? std::string()
                                                  : old->second->address));
      continue;
    }
    const auto& o = *old->second;
    // An infinite lease (0) is never renewed; a longer one is.
    if (l.expiry != 0 && o.expiry != 0 && l.expiry > o.expiry) {
      out.push_back(Event(now, "renewed", l));
    }
  }
  for (const auto& l : before) {
    if (now_by_mac.contains(l.mac)) continue;
    const bool ran_out = l.expiry != 0 && l.expiry <= now;
    out.push_back(Event(ran_out ? l.expiry : now,
                        ran_out ? "expired" : "released", l));
  }
  return out;
}

auto ExpiredBetween(const std::vector<Lease>& held, std::int64_t from,
                    std::int64_t to) -> std::vector<LeaseEvent> {
  std::vector<LeaseEvent> out;
  for (const auto& l : held) {
    if (l.expiry != 0 && l.expiry > from && l.expiry <= to) {
      out.push_back(Event(l.expiry, "expired", l));
    }
  }
  return out;
}

auto EventJson(const LeaseEvent& e) -> json {
  json j = {{"at", e.at},           {"kind", e.kind},
            {"mac", e.mac},         {"address", e.address},
            {"hostname", e.hostname}};
  if (!e.was.empty()) j["was"] = e.was;
  return j;
}

auto EventFromJson(const json& j) -> std::optional<LeaseEvent> {
  if (!j.is_object() || !j.contains("at") || !j["at"].is_number_integer() ||
      !j.contains("kind") || !j["kind"].is_string() || !j.contains("mac") ||
      !j["mac"].is_string()) {
    return std::nullopt;
  }
  LeaseEvent e;
  e.at = j["at"].get<std::int64_t>();
  e.kind = j["kind"].get<std::string>();
  e.mac = j["mac"].get<std::string>();
  e.address = j.value("address", "");
  e.hostname = j.value("hostname", "");
  e.was = j.value("was", "");
  return e;
}

// ---- the history ---------------------------------------------------------

LeaseHistory::LeaseHistory(std::string path, Limits limits)
    : path_(std::move(path)), limits_(limits) {}

auto LeaseHistory::Load(std::int64_t now) -> void {
  std::lock_guard<std::mutex> lk(mu_);
  events_.clear();
  if (path_.empty()) return;
  std::ifstream in(path_);
  if (!in) return;
  for (std::string line; std::getline(in, line);) {
    if (line.empty()) continue;
    const auto j = json::parse(line, nullptr, false);
    if (auto e = EventFromJson(j)) events_.push_back(std::move(*e));
  }
  std::stable_sort(events_.begin(), events_.end(),
                   [](const LeaseEvent& a, const LeaseEvent& b) {
                     return a.at < b.at;
                   });
  if (Trim(now)) Rewrite();
}

auto LeaseHistory::Trim(std::int64_t now) -> bool {
  bool trimmed = false;
  while (!events_.empty() &&
         (events_.size() > limits_.most ||
          events_.front().at < now - limits_.keep_s)) {
    events_.pop_front();
    trimmed = true;
  }
  return trimmed;
}

auto LeaseHistory::Rewrite() -> void {
  since_rewrite_ = 0;
  if (path_.empty()) return;
  const auto tmp = path_ + ".tmp";
  {
    std::ofstream out(tmp, std::ios::trunc);
    for (const auto& e : events_) out << EventJson(e).dump() << '\n';
    if (!out) {
      error_ = std::format("{} could not be written", tmp);
      return;
    }
  }
  std::error_code ec;
  std::filesystem::rename(tmp, path_, ec);
  error_ = ec ? std::format("{}: {}", path_, ec.message()) : std::string();
}

auto LeaseHistory::Append(const std::vector<LeaseEvent>& events,
                          std::int64_t now) -> void {
  if (events.empty()) return;
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& e : events) events_.push_back(e);
  since_rewrite_ += events.size();
  // The file is written again once what it holds past the limits is a
  // tenth of them: appending is the common case.
  const bool trimmed = Trim(now);
  if (trimmed && since_rewrite_ > limits_.most / 10) {
    Rewrite();
    return;
  }
  if (path_.empty()) return;
  std::ofstream out(path_, std::ios::app);
  for (const auto& e : events) out << EventJson(e).dump() << '\n';
  error_ = out ? std::string()
               : std::format("{} could not be written", path_);
}

auto LeaseHistory::Recent(std::size_t n, std::string_view mac) const
    -> std::vector<LeaseEvent> {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<LeaseEvent> out;
  for (auto it = events_.rbegin(); it != events_.rend() && out.size() < n;
       ++it) {
    if (mac.empty() || it->mac == mac) out.push_back(*it);
  }
  return out;
}

auto LeaseHistory::FirstSeen(std::string_view mac) const -> std::int64_t {
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& e : events_) {
    if (e.mac == mac) return e.at;
  }
  return 0;
}

auto LeaseHistory::LastRenewed(std::string_view mac) const
    -> std::int64_t {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = events_.rbegin(); it != events_.rend(); ++it) {
    if (it->mac == mac && (it->kind == "new" || it->kind == "renewed")) {
      return it->at;
    }
  }
  return 0;
}

auto LeaseHistory::Size() const -> std::size_t {
  std::lock_guard<std::mutex> lk(mu_);
  return events_.size();
}

auto LeaseHistory::Error() const -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  return error_;
}

// ---- the watch -----------------------------------------------------------

LeaseWatch::LeaseWatch(std::string lease_path, Reader read, Clock clock,
                       LeaseHistory* history)
    : path_(std::move(lease_path)),
      read_(std::move(read)),
      clock_(std::move(clock)),
      history_(history) {}

LeaseWatch::~LeaseWatch() {
  stop_ = true;
  if (wake_[1] >= 0) {
    const char c = 'x';
    [[maybe_unused]] const auto n = ::write(wake_[1], &c, 1);
  }
  if (thread_.joinable()) thread_.join();
  for (int fd : wake_) {
    if (fd >= 0) ::close(fd);
  }
}

auto LeaseWatch::Step() -> std::vector<LeaseEvent> {
  const auto now = clock_();
  auto read = read_();
  std::vector<LeaseEvent> events;
  {
    std::lock_guard<std::mutex> lk(mu_);
    // A file that cannot be read is not a file with no lease in it:
    // nothing is said until it can be read again.
    if (!read) {
      last_ = now;
      return {};
    }
    if (!looked_) {
      looked_ = true;
      held_ = std::move(*read);
      last_ = now;
      return {};
    }
    for (auto& e : ExpiredBetween(held_, last_, now)) {
      expired_.insert(e.mac + "@" + std::to_string(e.at));
      events.push_back(std::move(e));
    }
    for (auto& e : DiffLeases(held_, *read, now)) {
      if (e.kind == "expired" &&
          expired_.contains(e.mac + "@" + std::to_string(e.at))) {
        continue;
      }
      events.push_back(std::move(e));
    }
    // What was said to have run out is forgotten once the lease is out
    // of the file, or renewed under another expiry.
    std::set<std::string> still;
    for (const auto& l : *read) {
      if (expired_.contains(ExpiryKey(l))) still.insert(ExpiryKey(l));
    }
    expired_.swap(still);
    held_ = std::move(*read);
    last_ = now;
  }
  if (!events.empty()) {
    if (history_) history_->Append(events, now);
    ++version_;
  }
  return events;
}

auto LeaseWatch::Held() const -> std::vector<Lease> {
  std::lock_guard<std::mutex> lk(mu_);
  return held_;
}

auto LeaseWatch::Source() const -> std::string {
  return inotify_ ? "inotify" : "a look every second";
}

auto LeaseWatch::Start(Changed changed) -> void {
  if (thread_.joinable()) return;
  if (::pipe2(wake_, O_CLOEXEC | O_NONBLOCK) != 0) {
    wake_[0] = wake_[1] = -1;
  }
  const auto dir = std::filesystem::path(path_).parent_path();
  int fd = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
  if (fd >= 0) {
    // dnsmasq keeps its lease file open and writes it in place, so a
    // write is IN_MODIFY; a file made again is created or moved in.
    const int wd = ::inotify_add_watch(
        fd, dir.c_str(),
        IN_MODIFY | IN_CLOSE_WRITE | IN_CREATE | IN_MOVED_TO | IN_DELETE |
            IN_MOVED_FROM);
    if (wd < 0) {
      ::close(fd);
      fd = -1;
    }
  }
  inotify_ = fd >= 0;
  Step();
  thread_ = std::thread([this, fd, changed = std::move(changed)] {
    Run(fd, changed);
  });
}

auto LeaseWatch::Run(int fd, Changed changed) -> void {
  const auto name = std::filesystem::path(path_).filename().string();
  alignas(inotify_event) char buf[4096];
  while (!stop_) {
    pollfd fds[2] = {{fd, POLLIN, 0}, {wake_[0], POLLIN, 0}};
    // Once a second at least: a lease runs out with nobody writing.
    const int n = ::poll(fds, 2, 1000);
    if (stop_) break;
    bool ours = false;
    if (n > 0 && fd >= 0 && (fds[0].revents & POLLIN)) {
      for (;;) {
        const auto len = ::read(fd, buf, sizeof buf);
        if (len <= 0) break;
        for (ssize_t at = 0; at < len;) {
          const auto* ev = reinterpret_cast<const inotify_event*>(buf + at);
          if (ev->len > 0 && name == ev->name) ours = true;
          at += static_cast<ssize_t>(sizeof(inotify_event) + ev->len);
        }
      }
      // dnsmasq writes a lease file in a few writes: what it wrote is
      // read once it has stopped for a moment.
      if (ours) {
        for (int i = 0; i < 10; ++i) {
          pollfd more = {fd, POLLIN, 0};
          if (::poll(&more, 1, 30) <= 0) break;
          while (::read(fd, buf, sizeof buf) > 0) {
          }
        }
      }
    }
    if (!Step().empty() && changed) changed(Version());
  }
  if (fd >= 0) ::close(fd);
}

}  // namespace einheit::adapters::fw
