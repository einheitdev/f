/// @file tables.cc
/// @brief Runtime writes to a running bundle's tables. See f/tables.h.

#include "f/tables.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <format>
#include <utility>

namespace f {

namespace {

using json = nlohmann::json;

auto WallNowS() -> int64_t {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

auto Trim(std::string_view s) -> std::string_view {
  const auto begin = s.find_first_not_of(" \t\r\n");
  if (begin == std::string_view::npos) return {};
  const auto end = s.find_last_not_of(" \t\r\n");
  return s.substr(begin, end - begin + 1);
}

auto KindName(const TableSpec& s) -> std::string {
  if (s.learned) return s.v6 ? "ipv6" : "ipv4";
  return s.v6 ? "cidr6" : "cidr4";
}

/// Decode an LPM key back into an entry.
auto EntryFromKey(const TableKey& key, bool v6) -> GeoipTrieEntry {
  GeoipTrieEntry e;
  e.v6 = v6;
  std::memcpy(&e.prefixlen, key.data(), sizeof(e.prefixlen));
  std::memcpy(e.addr, key.data() + 4, v6 ? 16 : 4);
  return e;
}

/// Elapsed microseconds since `start`, for the reply and the audit
/// line. Measured inside fd, so it is the cost of the write and not of
/// the socket round trip.
auto ElapsedUs(std::chrono::steady_clock::time_point start) -> int64_t {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now() - start)
      .count();
}

/// Up to kTableEchoMax canonical entries, for a reply and a log line.
auto Echo(const std::vector<GeoipTrieEntry>& entries) -> json {
  json out = json::array();
  for (size_t i = 0; i < entries.size() && i < kTableEchoMax; ++i) {
    out.push_back(FormatTableEntry(entries[i]));
  }
  return out;
}

auto EchoLog(const std::vector<GeoipTrieEntry>& entries) -> std::string {
  std::string out;
  for (size_t i = 0; i < entries.size() && i < 8; ++i) {
    out += (i == 0 ? "" : ",");
    out += FormatTableEntry(entries[i]);
  }
  if (entries.size() > 8) {
    out += std::format(",... ({} more)", entries.size() - 8);
  }
  return out.empty() ? "-" : out;
}

/// A refusal: logged as an audit line, answered with `error`.
///
/// Refusals are audited as well as writes. A feeder that has been
/// refused every five minutes since Tuesday is the security problem
/// that looks exactly like a healthy one, and the journal is where
/// somebody will look for it.
auto Refuse(std::string_view table, std::string_view op,
            const std::string& message) -> json {
  spdlog::warn("table audit: op={} table={} result=refused reason=\"{}\"",
               op, table.empty() ? "-" : table, message);
  return json{{"error", message},
              {"refused", true},
              {"table", std::string(table)},
              {"op", std::string(op)}};
}

/// Resolve a requested name to the table it means: itself, or the
/// target of an alias. Refuses a name the running bundle does not
/// declare, by name, listing what it does declare.
auto Resolve(const TableStore& store, std::string_view name)
    -> std::expected<std::string, std::string> {
  std::string n(name);
  if (store.tables.contains(n)) return n;
  if (auto it = store.aliases.find(n); it != store.aliases.end() &&
                                       store.tables.contains(it->second)) {
    return it->second;
  }
  std::string declared;
  for (const auto& [t, _] : store.tables) {
    declared += (declared.empty() ? "" : ", ");
    declared += t;
  }
  if (declared.empty()) {
    return std::unexpected(std::format(
        "table '{}' is not declared by the running policy, which "
        "declares no tables at all",
        n));
  }
  return std::unexpected(std::format(
      "table '{}' is not declared by the running policy (it declares: "
      "{}). A write to a table the datapath does not read would be "
      "accepted and change nothing",
      n, declared));
}

/// Why `t` cannot take a runtime write, or nothing when it can.
auto NotWritable(const LiveTable& t) -> std::optional<std::string> {
  const auto& s = t.spec;
  if (s.learned) {
    return std::format(
        "table '{}' is written by the policy's own rules (`remember ... "
        "in {}`) and expires its entries after {}s; the control socket "
        "is not a second writer for it",
        s.name, s.name, s.ttl_s);
  }
  if (!s.writable) {
    return std::format(
        "table '{}' is fed from {} and is not declared writable, so "
        "that file is not this daemon's to rewrite. Change the file "
        "and run `table reload {}`, or add `writable = true` to the "
        "table's declaration",
        s.name, s.source, s.name);
  }
  if (t.map == nullptr) {
    return std::format(
        "table '{}' is declared but no rule matches against it, so the "
        "running policy has no map for it and a write would change "
        "nothing",
        s.name);
  }
  return std::nullopt;
}

/// Parse every requested entry, or refuse the lot naming the first bad
/// one. Duplicates in the request collapse.
auto ParseAll(const LiveTable& t, const std::vector<std::string>& texts)
    -> std::expected<std::map<TableKey, GeoipTrieEntry>, std::string> {
  std::map<TableKey, GeoipTrieEntry> out;
  for (size_t i = 0; i < texts.size(); ++i) {
    auto e = ParseTableEntry(texts[i], t.spec.v6);
    if (!e) {
      return std::unexpected(std::format(
          "table '{}' (kind = {}): entry {} {}. Nothing was written",
          t.spec.name, KindName(t.spec), i + 1, e.error()));
    }
    out.emplace(TrieKeyBytes(*e), *e);
  }
  return out;
}

auto FileHeader(const TableSpec& s) -> std::string {
  return std::format(
      "table {} (kind = {}, max = {}), written by fd.\n"
      "This file IS the table: fd writes every runtime change here\n"
      "before the map, and reconciles the map to it at every load.\n"
      "Change it with `einheit-f table add|del|replace {}`, or edit\n"
      "it and run `einheit-f table reload {}`.",
      s.name, KindName(s), s.max_entries, s.name, s.name);
}

auto Lines(const std::map<TableKey, GeoipTrieEntry>& set)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  out.reserve(set.size());
  for (const auto& [_, e] : set) out.push_back(FormatTableEntry(e));
  return out;
}

/// Write `set` through to the table's file. `us`, when given, gets the
/// time it took: the fsyncs are nearly all of a write's cost, and a
/// reply that says so lets an operator tell a slow disk from a slow
/// daemon.
auto Persist(TableStore& store, const LiveTable& t,
             const std::map<TableKey, GeoipTrieEntry>& set,
             int64_t* us = nullptr) -> std::optional<std::string> {
  const auto start = std::chrono::steady_clock::now();
  auto err = store.persist(t.spec.source, FileHeader(t.spec), Lines(set));
  if (us != nullptr) *us = ElapsedUs(start);
  return err;
}

/// Apply adds and deletes to the map, all or none.
///
/// Adds land first and deletes after, so the datapath sees a superset
/// of the old contents and the new and never a gap. When the union is
/// larger than the map, exactly as many leaving entries as are needed
/// to make room are removed before the adds -- those are leaving
/// anyway, and the entries both sets hold are never touched.
///
/// On the first kernel refusal every change already made is undone in
/// reverse, so the map is back where it started and the caller can say
/// "nothing was applied" truthfully.
auto ApplyDiff(LiveTable& t,
               const std::vector<std::pair<TableKey, GeoipTrieEntry>>& adds,
               const std::vector<TableKey>& dels)
    -> std::optional<std::string> {
  const size_t max = t.spec.max_entries;
  const size_t peak = t.entries.size() + adds.size();
  const size_t early = peak > max ? std::min(peak - max, dels.size()) : 0;

  // (inserted?, key) for every change made, in order.
  std::vector<std::pair<bool, TableKey>> done;
  auto undo = [&]() {
    for (auto it = done.rbegin(); it != done.rend(); ++it) {
      auto err = it->first ? t.map->Erase(it->second)
                           : t.map->Insert(it->second);
      if (err) {
        spdlog::error(
            "table '{}': could not undo a partial write ({}); the map "
            "and the mirror may now disagree until the next load",
            t.spec.name, *err);
      }
    }
  };
  for (size_t i = 0; i < early; ++i) {
    if (auto err = t.map->Erase(dels[i])) {
      undo();
      return std::format("delete failed: {}", *err);
    }
    done.emplace_back(false, dels[i]);
  }
  for (const auto& [key, _] : adds) {
    if (auto err = t.map->Insert(key)) {
      undo();
      return std::format("insert failed after {} of {}: {}",
                         done.size() - early, adds.size(), *err);
    }
    done.emplace_back(true, key);
  }
  for (size_t i = early; i < dels.size(); ++i) {
    if (auto err = t.map->Erase(dels[i])) {
      undo();
      return std::format("delete failed: {}", *err);
    }
    done.emplace_back(false, dels[i]);
  }
  for (const auto& k : dels) t.entries.erase(k);
  for (const auto& [k, e] : adds) t.entries.emplace(k, e);
  return std::nullopt;
}

/// The bulk floor: why `want` looks like a broken feeder rather than a
/// real update, or nothing.
auto BelowFloor(const LiveTable& t, size_t removing, size_t want_size)
    -> std::optional<std::string> {
  const size_t have = t.entries.size();
  if (want_size == 0 && have > 0) {
    return std::format(
        "this would empty table '{}', which holds {} entries. An empty "
        "update is what a feeder whose query failed or whose credential "
        "expired sends, and an empty blocklist is an open firewall. "
        "Refused; pass force to empty it on purpose",
        t.spec.name, have);
  }
  if (have >= kReplaceFloorMinEntries && removing * 2 > have) {
    return std::format(
        "this would remove {} of the {} entries in table '{}', more "
        "than half. Refused as a probable broken feeder; pass force if "
        "it is meant",
        removing, have, t.spec.name);
  }
  return std::nullopt;
}

/// Record a successful runtime write and log its audit line.
auto Audit(TableStore& store, LiveTable& t, std::string_view op,
           const std::vector<GeoipTrieEntry>& added,
           const std::vector<GeoipTrieEntry>& removed, int64_t us)
    -> void {
  t.writes_since_load++;
  t.last_write_s = store.now ? store.now() : WallNowS();
  t.last_op = std::string(op);
  spdlog::info(
      "table audit: op={} table={} result=ok added={} removed={} "
      "count={}/{} +[{}] -[{}] elapsed_us={}",
      op, t.spec.name, added.size(), removed.size(), t.entries.size(),
      t.spec.max_entries, EchoLog(added), EchoLog(removed), us);
}

auto WriteReply(const LiveTable& t, std::string_view op,
                const std::vector<GeoipTrieEntry>& added,
                const std::vector<GeoipTrieEntry>& removed,
                size_t unchanged, int64_t us) -> json {
  json j = {
      {"ok", true},
      {"op", std::string(op)},
      {"table", t.spec.name},
      {"added", added.size()},
      {"removed", removed.size()},
      {"unchanged", unchanged},
      {"count", t.entries.size()},
      {"max", t.spec.max_entries},
      {"source", t.spec.source},
      {"elapsed_us", us},
  };
  if (!added.empty()) j["added_entries"] = Echo(added);
  if (!removed.empty()) j["removed_entries"] = Echo(removed);
  if (added.size() > kTableEchoMax || removed.size() > kTableEchoMax) {
    j["entries_truncated"] = true;
  }
  return j;
}

/// Make `t` hold exactly `want`, writing the file first when `persist`
/// is set. Shared by replace and reload, which differ only in where
/// `want` came from and whether the file already says it.
auto Converge(TableStore& store, LiveTable& t, std::string_view op,
              const std::map<TableKey, GeoipTrieEntry>& want, bool force,
              bool persist,
              std::chrono::steady_clock::time_point start) -> json {
  if (want.size() > t.spec.max_entries) {
    return Refuse(t.spec.name, op, std::format(
        "table '{}' was created with room for {} entries and this "
        "update holds {}. Refused rather than truncated: {} entries "
        "would be missing and a blocklist short of its entries fails "
        "open. Raise `max` in the declaration and reload the policy",
        t.spec.name, t.spec.max_entries, want.size(),
        want.size() - t.spec.max_entries));
  }
  std::vector<std::pair<TableKey, GeoipTrieEntry>> adds;
  std::vector<GeoipTrieEntry> added;
  for (const auto& [k, e] : want) {
    if (!t.entries.contains(k)) {
      adds.emplace_back(k, e);
      added.push_back(e);
    }
  }
  std::vector<TableKey> dels;
  std::vector<GeoipTrieEntry> removed;
  for (const auto& [k, e] : t.entries) {
    if (!want.contains(k)) {
      dels.push_back(k);
      removed.push_back(e);
    }
  }
  if (!force) {
    if (auto why = BelowFloor(t, dels.size(), want.size())) {
      return Refuse(t.spec.name, op, *why);
    }
  }
  const size_t unchanged = want.size() - adds.size();
  if (adds.empty() && dels.empty()) {
    return WriteReply(t, op, added, removed, unchanged, ElapsedUs(start));
  }
  const auto before = t.entries;
  int64_t persist_us = 0;
  if (persist) {
    if (auto err = Persist(store, t, want, &persist_us)) {
      return Refuse(t.spec.name, op, std::format(
          "table '{}': could not write {} ({}). Nothing was changed: a "
          "write the file does not hold would be undone by the next "
          "reload",
          t.spec.name, t.spec.source, *err));
    }
  }
  if (auto err = ApplyDiff(t, adds, dels)) {
    if (persist) {
      if (auto back = Persist(store, t, before)) {
        spdlog::error("table '{}': map write failed and {} could not be "
                      "restored ({}); it now holds the refused update",
                      t.spec.name, t.spec.source, *back);
      }
    }
    return Refuse(t.spec.name, op, std::format(
        "table '{}': the kernel refused the update ({}). Every change "
        "was undone",
        t.spec.name, *err));
  }
  const auto us = ElapsedUs(start);
  Audit(store, t, op, added, removed, us);
  auto j = WriteReply(t, op, added, removed, unchanged, us);
  if (persist) j["persist_us"] = persist_us;
  return j;
}

/// The JSON row `table list` gives one table.
auto Row(const LiveTable& t, const TableStore& store) -> json {
  const auto& s = t.spec;
  json aliases = json::array();
  for (const auto& [alias, target] : store.aliases) {
    if (target == s.name) aliases.push_back(alias);
  }
  json row = {
      {"name", s.name},
      {"id", s.id},
      {"map", s.map_name},
      {"kind", KindName(s)},
      {"max", s.max_entries},
      {"lifetime", s.learned ? "learned" : "external"},
      {"writable", s.writable && !s.learned},
      {"referenced", s.referenced},
      {"loaded", t.map != nullptr},
      {"aliases", aliases},
      {"writes_since_load", t.writes_since_load},
      {"loaded_at", t.loaded_at_s},
  };
  if (!s.learned) {
    row["source"] = s.source;
    row["count"] = t.entries.size();
    // Where the contents came from, which "what is this box enforcing"
    // needs once the bundle alone stops answering it. Every runtime
    // write is also in the file, so a reload turns "runtime" back into
    // "source" without losing anything.
    row["origin"] = t.writes_since_load > 0 ? "runtime" : "source";
  } else {
    row["ttl_s"] = s.ttl_s;
    // The datapath writes this one, so the mirror means nothing: count
    // what the map holds now.
    if (t.map != nullptr) {
      if (auto keys = t.map->Keys()) row["count"] = keys->size();
    }
  }
  if (t.last_write_s > 0) {
    row["last_write"] = t.last_write_s;
    row["last_op"] = t.last_op;
  }
  return row;
}

}  // namespace

auto CanonicalPrefix(const GeoipTrieEntry& e) -> GeoipTrieEntry {
  GeoipTrieEntry out = e;
  const uint32_t width = e.v6 ? 128 : 32;
  const uint32_t len = std::min(e.prefixlen, width);
  for (uint32_t bit = len; bit < width; ++bit) {
    out.addr[bit / 8] &= static_cast<uint8_t>(~(0x80u >> (bit % 8)));
  }
  return out;
}

auto ParseTableEntry(std::string_view text, bool v6)
    -> std::expected<GeoipTrieEntry, std::string> {
  const auto item = std::string(Trim(text));
  const char* kind = v6 ? "cidr6" : "cidr4";
  if (item.empty()) {
    return std::unexpected("is empty");
  }
  GeoipTrieEntry e;
  e.v6 = v6;
  const uint32_t width = v6 ? 128 : 32;
  std::string addr = item;
  const auto slash = item.find('/');
  if (slash != std::string::npos) {
    addr = item.substr(0, slash);
    const auto len = item.substr(slash + 1);
    if (len.empty() || len.size() > 3 ||
        len.find_first_not_of("0123456789") != std::string::npos) {
      return std::unexpected(
          std::format("'{}' has no valid prefix length", item));
    }
    e.prefixlen = static_cast<uint32_t>(std::stoul(len));
    if (e.prefixlen > width) {
      return std::unexpected(std::format(
          "'{}': prefix length {} is out of range for kind = {}", item,
          e.prefixlen, kind));
    }
  } else {
    // A bare address is a host. Operators type `table add badhosts
    // 203.0.113.7`, and refusing it for want of a /32 would be pedantry
    // that teaches people to stop using the verb.
    e.prefixlen = width;
  }
  if (inet_pton(v6 ? AF_INET6 : AF_INET, addr.c_str(), e.addr) != 1) {
    uint8_t other[16] = {};
    if (inet_pton(v6 ? AF_INET : AF_INET6, addr.c_str(), other) == 1) {
      return std::unexpected(std::format(
          "'{}' is an IPv{} address and this table is kind = {}", item,
          v6 ? 4 : 6, kind));
    }
    return std::unexpected(
        std::format("'{}' is not an IPv{} address", item, v6 ? 6 : 4));
  }
  return CanonicalPrefix(e);
}

auto FormatTableEntry(const GeoipTrieEntry& e) -> std::string {
  char buf[INET6_ADDRSTRLEN] = {};
  inet_ntop(e.v6 ? AF_INET6 : AF_INET, e.addr, buf, sizeof(buf));
  return std::format("{}/{}", buf, e.prefixlen);
}

namespace {

class BpfTableMap : public TableMap {
 public:
  BpfTableMap(int fd, uint32_t key_size, uint32_t value_size)
      : fd_(fd), key_size_(key_size), value_(value_size, 0) {
    // The tries' value is a presence byte; the loader writes 1.
    if (!value_.empty()) value_[0] = 1;
  }

  auto Insert(const TableKey& key) -> std::optional<std::string> override {
    if (bpf_map_update_elem(fd_, key.data(), value_.data(), BPF_ANY) != 0) {
      return std::string(std::strerror(errno));
    }
    return std::nullopt;
  }

  auto Erase(const TableKey& key) -> std::optional<std::string> override {
    if (bpf_map_delete_elem(fd_, key.data()) != 0) {
      return std::string(std::strerror(errno));
    }
    return std::nullopt;
  }

  auto Keys() const
      -> std::expected<std::vector<TableKey>, std::string> override {
    std::vector<TableKey> out;
    TableKey key(key_size_, 0);
    TableKey next(key_size_, 0);
    bool have = false;
    while (bpf_map_get_next_key(fd_, have ? key.data() : nullptr,
                                next.data()) == 0) {
      out.push_back(next);
      key = next;
      have = true;
    }
    if (errno != ENOENT) {
      return std::unexpected(std::string(std::strerror(errno)));
    }
    return out;
  }

 private:
  int fd_;
  uint32_t key_size_;
  std::vector<uint8_t> value_;
};

}  // namespace

auto MakeBpfTableMap(int map_fd) -> std::unique_ptr<TableMap> {
  struct bpf_map_info info = {};
  uint32_t len = sizeof(info);
  if (bpf_obj_get_info_by_fd(map_fd, &info, &len) != 0) {
    return nullptr;
  }
  return std::make_unique<BpfTableMap>(map_fd, info.key_size,
                                       info.value_size);
}

auto WriteTableFile(const std::string& path, const std::string& header,
                    const std::vector<std::string>& lines)
    -> std::optional<std::string> {
  namespace fs = std::filesystem;
  const fs::path target(path);
  const fs::path dir =
      target.has_parent_path() ? target.parent_path() : fs::path(".");
  std::error_code ec;
  fs::create_directories(dir, ec);
  if (ec) {
    return std::format("cannot create {}: {}", dir.string(), ec.message());
  }
  // Keep the mode an operator gave the file; a new one is 0644 like
  // every other feed.
  mode_t mode = 0644;
  struct stat st = {};
  if (::stat(path.c_str(), &st) == 0) mode = st.st_mode & 07777;

  const auto tmp = (dir / ("." + target.filename().string() + ".fd-" +
                           std::to_string(::getpid())))
                       .string();
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC |
                                   O_NOFOLLOW, mode);
  if (fd < 0) {
    return std::format("cannot create {}: {}", tmp, std::strerror(errno));
  }
  std::string body;
  size_t start = 0;
  while (start <= header.size()) {
    const auto nl = header.find('\n', start);
    const auto line = header.substr(
        start, nl == std::string::npos ? std::string::npos : nl - start);
    body += "# " + line + "\n";
    if (nl == std::string::npos) break;
    start = nl + 1;
  }
  for (const auto& l : lines) body += l + "\n";
  const char* p = body.data();
  size_t left = body.size();
  while (left > 0) {
    const ssize_t n = ::write(fd, p, left);
    if (n < 0) {
      if (errno == EINTR) continue;
      const int err = errno;
      ::close(fd);
      ::unlink(tmp.c_str());
      return std::format("write {}: {}", tmp, std::strerror(err));
    }
    p += n;
    left -= static_cast<size_t>(n);
  }
  if (::fchmod(fd, mode) != 0 || ::fsync(fd) != 0) {
    const int err = errno;
    ::close(fd);
    ::unlink(tmp.c_str());
    return std::format("fsync {}: {}", tmp, std::strerror(err));
  }
  ::close(fd);
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    const int err = errno;
    ::unlink(tmp.c_str());
    return std::format("rename {} -> {}: {}", tmp, path,
                       std::strerror(err));
  }
  // The rename is durable only once the directory is.
  int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd >= 0) {
    ::fsync(dfd);
    ::close(dfd);
  }
  return std::nullopt;
}

auto ParseTableRequest(std::string_view payload, bool need_entries)
    -> std::expected<TableRequest, std::string> {
  json j;
  try {
    j = json::parse(payload);
  } catch (const std::exception& e) {
    return std::unexpected(
        std::format("table request is not JSON: {}", e.what()));
  }
  if (!j.is_object() || !j.contains("table") || !j["table"].is_string() ||
      j["table"].get<std::string>().empty()) {
    return std::unexpected(
        std::string("table request names no table"));
  }
  TableRequest req;
  req.table = j["table"].get<std::string>();
  if (j.contains("force")) {
    if (!j["force"].is_boolean()) {
      return std::unexpected(std::string("'force' must be true or false"));
    }
    req.force = j["force"].get<bool>();
  }
  if (j.contains("entries")) {
    if (!j["entries"].is_array()) {
      return std::unexpected(
          std::string("'entries' must be a list of prefixes"));
    }
    for (const auto& e : j["entries"]) {
      if (!e.is_string()) {
        return std::unexpected(
            std::string("'entries' must be a list of strings"));
      }
      req.entries.push_back(e.get<std::string>());
    }
  } else if (need_entries) {
    return std::unexpected(std::string("table request has no 'entries'"));
  }
  return req;
}

auto BuildTableStore(
    const std::vector<TableSpec>& specs,
    const std::map<std::string, std::string>& aliases,
    const std::map<std::string, int>& fds, int64_t now_s,
    const std::function<std::unique_ptr<TableMap>(int)>& make_map)
    -> TableStore {
  TableStore store;
  store.aliases = aliases;
  for (const auto& spec : specs) {
    LiveTable t;
    t.spec = spec;
    t.loaded_at_s = now_s;
    if (auto it = fds.find(spec.map_name);
        !spec.map_name.empty() && it != fds.end()) {
      t.map = make_map(it->second);
    }
    if (t.map != nullptr && !spec.learned) {
      if (auto keys = t.map->Keys()) {
        for (const auto& k : *keys) {
          auto e = CanonicalPrefix(EntryFromKey(k, spec.v6));
          t.entries.emplace(TrieKeyBytes(e), e);
        }
      } else {
        spdlog::error("table '{}': cannot read map {} back ({}); writes "
                      "to it are refused until the next load",
                      spec.name, spec.map_name, keys.error());
        t.map.reset();
      }
    }
    store.tables.emplace(spec.name, std::move(t));
  }
  return store;
}

auto TableAdd(TableStore& store, const TableRequest& req) -> json {
  const auto start = std::chrono::steady_clock::now();
  auto name = Resolve(store, req.table);
  if (!name) return Refuse(req.table, "add", name.error());
  auto& t = store.tables.at(*name);
  if (auto why = NotWritable(t)) return Refuse(*name, "add", *why);
  if (req.entries.empty()) {
    return Refuse(*name, "add", "no entries to add");
  }
  auto parsed = ParseAll(t, req.entries);
  if (!parsed) return Refuse(*name, "add", parsed.error());

  std::vector<std::pair<TableKey, GeoipTrieEntry>> adds;
  std::vector<GeoipTrieEntry> added;
  size_t present = 0;
  for (const auto& [k, e] : *parsed) {
    if (t.entries.contains(k)) {
      present++;
    } else {
      adds.emplace_back(k, e);
      added.push_back(e);
    }
  }
  if (t.entries.size() + adds.size() > t.spec.max_entries) {
    const size_t room = t.spec.max_entries - t.entries.size();
    return Refuse(*name, "add", std::format(
        "table '{}' holds {} of its {} entries, so {} of these {} new "
        "entries would not fit. Refused whole and nothing was written: "
        "a table never evicts to make room, because a blocklist that "
        "quietly lost entries fails open. Remove entries, or raise "
        "`max` and reload the policy",
        *name, t.entries.size(), t.spec.max_entries,
        adds.size() - room, adds.size()));
  }
  if (adds.empty()) {
    return WriteReply(t, "add", {}, {}, present, ElapsedUs(start));
  }
  auto want = t.entries;
  for (const auto& [k, e] : adds) want.emplace(k, e);
  const auto before = t.entries;
  int64_t persist_us = 0;
  if (auto err = Persist(store, t, want, &persist_us)) {
    return Refuse(*name, "add", std::format(
        "table '{}': could not write {} ({}). Nothing was changed: a "
        "write the file does not hold would be undone by the next "
        "reload",
        *name, t.spec.source, *err));
  }
  if (auto err = ApplyDiff(t, adds, {})) {
    if (auto back = Persist(store, t, before)) {
      spdlog::error("table '{}': map write failed and {} could not be "
                    "restored ({})",
                    *name, t.spec.source, *back);
    }
    return Refuse(*name, "add", std::format(
        "table '{}': the kernel refused the insert ({}). Every change "
        "was undone",
        *name, *err));
  }
  const auto us = ElapsedUs(start);
  Audit(store, t, "add", added, {}, us);
  auto j = WriteReply(t, "add", added, {}, present, us);
  j["persist_us"] = persist_us;
  return j;
}

auto TableDel(TableStore& store, const TableRequest& req) -> json {
  const auto start = std::chrono::steady_clock::now();
  auto name = Resolve(store, req.table);
  if (!name) return Refuse(req.table, "del", name.error());
  auto& t = store.tables.at(*name);
  if (auto why = NotWritable(t)) return Refuse(*name, "del", *why);
  if (req.entries.empty()) {
    return Refuse(*name, "del", "no entries to remove");
  }
  auto parsed = ParseAll(t, req.entries);
  if (!parsed) return Refuse(*name, "del", parsed.error());

  std::vector<TableKey> dels;
  std::vector<GeoipTrieEntry> removed;
  json absent = json::array();
  for (const auto& [k, e] : *parsed) {
    if (t.entries.contains(k)) {
      dels.push_back(k);
      removed.push_back(e);
    } else if (absent.size() < kTableEchoMax) {
      absent.push_back(FormatTableEntry(e));
    }
  }
  const size_t not_present = parsed->size() - dels.size();
  if (dels.empty()) {
    auto j = WriteReply(t, "del", {}, {}, 0, ElapsedUs(start));
    j["not_present"] = not_present;
    j["not_present_entries"] = absent;
    return j;
  }
  auto want = t.entries;
  for (const auto& k : dels) want.erase(k);
  const auto before = t.entries;
  int64_t persist_us = 0;
  if (auto err = Persist(store, t, want, &persist_us)) {
    return Refuse(*name, "del", std::format(
        "table '{}': could not write {} ({}). Nothing was changed",
        *name, t.spec.source, *err));
  }
  if (auto err = ApplyDiff(t, {}, dels)) {
    if (auto back = Persist(store, t, before)) {
      spdlog::error("table '{}': map delete failed and {} could not be "
                    "restored ({})",
                    *name, t.spec.source, *back);
    }
    return Refuse(*name, "del", std::format(
        "table '{}': the kernel refused the delete ({}). Every change "
        "was undone",
        *name, *err));
  }
  const auto us = ElapsedUs(start);
  Audit(store, t, "del", {}, removed, us);
  auto j = WriteReply(t, "del", {}, removed, 0, us);
  j["persist_us"] = persist_us;
  if (not_present > 0) {
    j["not_present"] = not_present;
    j["not_present_entries"] = absent;
  }
  return j;
}

auto TableReplace(TableStore& store, const TableRequest& req) -> json {
  const auto start = std::chrono::steady_clock::now();
  auto name = Resolve(store, req.table);
  if (!name) return Refuse(req.table, "replace", name.error());
  auto& t = store.tables.at(*name);
  if (auto why = NotWritable(t)) return Refuse(*name, "replace", *why);
  auto parsed = ParseAll(t, req.entries);
  if (!parsed) return Refuse(*name, "replace", parsed.error());
  return Converge(store, t, "replace", *parsed, req.force,
                  /*persist=*/true, start);
}

auto TableReload(TableStore& store, const TableRequest& req) -> json {
  const auto start = std::chrono::steady_clock::now();
  auto name = Resolve(store, req.table);
  if (!name) return Refuse(req.table, "reload", name.error());
  auto& t = store.tables.at(*name);
  if (t.spec.learned) {
    return Refuse(*name, "reload", std::format(
        "table '{}' is written by the policy's own rules and has no "
        "source file to reload from",
        *name));
  }
  if (t.map == nullptr) {
    return Refuse(*name, "reload", std::format(
        "table '{}' is declared but no rule matches against it, so the "
        "running policy has no map to reload into",
        *name));
  }
  auto feed = ReadTableFeed(t.spec);
  if (!feed) return Refuse(*name, "reload", feed.error().message);
  std::map<TableKey, GeoipTrieEntry> want;
  for (const auto& e : *feed) want.emplace(TrieKeyBytes(e), e);
  return Converge(store, t, "reload", want, req.force,
                  /*persist=*/false, start);
}

auto TableList(const TableStore& store, std::string_view name) -> json {
  if (name.empty()) {
    json arr = json::array();
    for (const auto& [_, t] : store.tables) arr.push_back(Row(t, store));
    return json{{"tables", arr}};
  }
  auto resolved = Resolve(store, name);
  if (!resolved) return json{{"error", resolved.error()}};
  const auto& t = store.tables.at(*resolved);
  json row = Row(t, store);
  if (!t.spec.learned) {
    json entries = json::array();
    for (const auto& [_, e] : t.entries) {
      if (entries.size() >= kTableListMax) {
        row["truncated"] = true;
        break;
      }
      entries.push_back(FormatTableEntry(e));
    }
    row["entries"] = entries;
  }
  return row;
}

auto TableStatus(const TableStore& store) -> json {
  size_t writable = 0;
  json written = json::array();
  for (const auto& [name, t] : store.tables) {
    if (t.spec.writable && !t.spec.learned) writable++;
    if (t.writes_since_load > 0) written.push_back(name);
  }
  return json{{"declared", store.tables.size()},
              {"writable", writable},
              {"written_since_load", written}};
}

}  // namespace f
