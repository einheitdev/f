/// @file lease_watch.h
/// @brief Traffic, Leases: what happens to the DHCP server's leases, as
/// it happens. The console already reads dnsmasq's lease file as
/// itself; `LeaseWatch` watches that file's directory with inotify,
/// reads the file again when dnsmasq writes it, and says what changed
/// between two reads (`DiffLeases`) and what ran out between two looks
/// (`ExpiredBetween`). What it saw is kept in a `LeaseHistory`, a file
/// of one event a line in the console's state directory.
// Copyright (c) 2026 Einheit Networks

#ifndef INCLUDE_ADAPTERS_FW_LEASE_WATCH_H_
#define INCLUDE_ADAPTERS_FW_LEASE_WATCH_H_

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/lease/lease.h"

namespace einheit::adapters::fw {

/// One thing that happened to a lease.
struct LeaseEvent {
  /// Unix seconds.
  std::int64_t at = 0;
  /// "new", "renewed", "released", "expired" or "conflict".
  std::string kind;
  std::string mac;
  std::string address;
  std::string hostname;
  /// For "new": the address the device held before, if it had another.
  /// For "conflict": the MAC that held the address before.
  std::string was;
};

/// What changed between two reads of the lease file.
///
/// A MAC that was not there is new (with `was` the address it held, if
/// it held another); one whose lease runs longer than it did is
/// renewed; one that is gone is released if its lease had time left at
/// `now` and expired if not; an address another MAC held a moment ago,
/// or one two MACs hold at once, is a conflict.
/// @param before The leases of the earlier read.
/// @param after The leases of this read.
/// @param now Unix seconds of this read.
/// @returns The events, in the order of `after` then of `before`.
auto DiffLeases(const std::vector<f::lease::Lease>& before,
                const std::vector<f::lease::Lease>& after, std::int64_t now)
    -> std::vector<LeaseEvent>;

/// The leases among `held` whose time ran out after `from` and at or
/// before `to`: dnsmasq takes an expired lease out of its file only when
/// it next writes it, so the watch looks at the clock as well.
/// @param held The leases of the last read.
/// @param from Unix seconds of the previous look.
/// @param to Unix seconds of this look.
/// @returns One "expired" event each, at its expiry.
auto ExpiredBetween(const std::vector<f::lease::Lease>& held,
                    std::int64_t from, std::int64_t to)
    -> std::vector<LeaseEvent>;

/// An event as a line of the history file, and back.
auto EventJson(const LeaseEvent& e) -> nlohmann::json;
/// @returns The event, or nothing for a line that is not one.
auto EventFromJson(const nlohmann::json& j) -> std::optional<LeaseEvent>;

/// The lease events of the box, newest last, kept in a file of one JSON
/// object a line. Older than `keep_s`, or past `most`, an event is
/// forgotten; the file is written again without them now and then.
class LeaseHistory {
 public:
  /// How much is kept.
  struct Limits {
    /// Events, at most.
    std::size_t most = 20000;
    /// Seconds an event is kept: thirty days.
    std::int64_t keep_s = 30 * 86400;
  };

  /// @param path The file; "" keeps the events in memory only.
  /// @param limits How much is kept.
  explicit LeaseHistory(std::string path, Limits limits);
  explicit LeaseHistory(std::string path) : LeaseHistory(path, Limits{}) {}

  /// Read the file, forgetting what is past the limits at `now`. A file
  /// that is not there is no history yet; a line that is not an event
  /// is skipped.
  auto Load(std::int64_t now) -> void;

  /// Keep `events`, appending them to the file.
  auto Append(const std::vector<LeaseEvent>& events, std::int64_t now)
      -> void;

  /// The newest events, newest first.
  /// @param n At most this many.
  /// @param mac Only this device's, or every device's for "".
  auto Recent(std::size_t n, std::string_view mac = {}) const
      -> std::vector<LeaseEvent>;

  /// When a device was first seen in the history; 0 if it is not in it.
  auto FirstSeen(std::string_view mac) const -> std::int64_t;
  /// When a device last took or renewed its lease; 0 if it never did in
  /// the history.
  auto LastRenewed(std::string_view mac) const -> std::int64_t;
  /// Events kept.
  auto Size() const -> std::size_t;
  /// Why the file could not be written, or "".
  auto Error() const -> std::string;
  /// The file.
  auto Path() const -> const std::string& { return path_; }

 private:
  auto Trim(std::int64_t now) -> bool;
  auto Rewrite() -> void;

  std::string path_;
  Limits limits_;
  mutable std::mutex mu_;
  std::deque<LeaseEvent> events_;
  std::size_t since_rewrite_ = 0;
  std::string error_;
};

/// Watches the lease file and keeps a history of what happens to it.
/// `Step()` is one look; `Start()` runs looks on a thread of its own,
/// woken by inotify when the file is written and once a second for the
/// leases that run out.
class LeaseWatch {
 public:
  /// Reads the lease file: the leases, or nothing when it cannot.
  using Reader =
      std::function<std::optional<std::vector<f::lease::Lease>>()>;
  /// Unix seconds now.
  using Clock = std::function<std::int64_t()>;
  /// Told the new version after a look that changed something.
  using Changed = std::function<void(std::uint64_t)>;

  /// @param lease_path The lease file; its directory is watched.
  /// @param read How the file is read.
  /// @param clock The time.
  /// @param history Where events are kept; outlives the watch.
  LeaseWatch(std::string lease_path, Reader read, Clock clock,
             LeaseHistory* history);
  ~LeaseWatch();
  LeaseWatch(const LeaseWatch&) = delete;
  auto operator=(const LeaseWatch&) -> LeaseWatch& = delete;

  /// One look: read the file, say what changed since the last look and
  /// what ran out, keep it. The first look only learns what is held.
  /// @returns The events of this look.
  auto Step() -> std::vector<LeaseEvent>;

  /// Look on a thread until destroyed, calling `changed` after a look
  /// with events. inotify where the kernel gives it, else a look a
  /// second.
  auto Start(Changed changed) -> void;

  /// Goes up by one with every look that had events.
  auto Version() const -> std::uint64_t { return version_.load(); }
  /// How changes are noticed: "inotify" or "a look every second".
  auto Source() const -> std::string;
  /// The leases of the last look.
  auto Held() const -> std::vector<f::lease::Lease>;

 private:
  auto Run(int fd, Changed changed) -> void;

  std::string path_;
  Reader read_;
  Clock clock_;
  LeaseHistory* history_;
  mutable std::mutex mu_;
  bool looked_ = false;
  std::int64_t last_ = 0;
  std::vector<f::lease::Lease> held_;
  // MAC and expiry of the leases already said to have run out, so the
  // file losing them later is not said again.
  std::set<std::string> expired_;
  std::atomic<std::uint64_t> version_{0};
  std::atomic<bool> stop_{false};
  std::atomic<bool> inotify_{false};
  int wake_[2] = {-1, -1};
  std::thread thread_;
};

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_LEASE_WATCH_H_
