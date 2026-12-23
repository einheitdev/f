/// @file tables.cc
/// @brief Runtime writes to a running bundle's tables. See f/tables.h.

#include "f/tables.h"

#include <arpa/inet.h>
#include <endian.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <cctype>
#include <bit>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <optional>
#include <set>
#include <utility>

#include "f/services.h"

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

/// Elapsed microseconds since `start`, for the reply and the audit
/// line. Measured inside fd, so it is the cost of the write and not of
/// the socket round trip.
auto ElapsedUs(std::chrono::steady_clock::time_point start) -> int64_t {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now() - start)
      .count();
}

/// Up to kTableEchoMax entries, for a reply.
auto Echo(const std::vector<std::string>& entries) -> json {
  json out = json::array();
  for (size_t i = 0; i < entries.size() && i < kTableEchoMax; ++i) {
    out.push_back(entries[i]);
  }
  return out;
}

/// Up to eight entries, for an audit line.
auto EchoLog(const std::vector<std::string>& entries) -> std::string {
  std::string out;
  for (size_t i = 0; i < entries.size() && i < 8; ++i) {
    out += (i == 0 ? "" : ",");
    out += entries[i];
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

using EntrySet = std::map<TableKey, uint32_t>;

/// Parse every requested entry, or refuse the lot naming the first bad
/// one. Duplicates in the request collapse; one key given two
/// different identities is refused, because which one was meant is
/// not the daemon's to guess.
auto ParseAll(const LiveTable& t, const std::vector<std::string>& texts)
    -> std::expected<EntrySet, std::string> {
  EntrySet out;
  for (size_t i = 0; i < texts.size(); ++i) {
    auto row = ParseTableRow(texts[i], t.spec);
    if (!row) {
      return std::unexpected(std::format(
          "table '{}' (kind = {}{}): entry {} {}. Nothing was written",
          t.spec.name, TableKindName(t.spec),
          t.spec.valued ? ", value = " + TableValueName(t.spec) : "", i + 1,
          row.error()));
    }
    auto [it, fresh] = out.emplace(row->key, row->value);
    if (!fresh && it->second != row->value) {
      return std::unexpected(std::format(
          "table '{}': entry {} gives {} identity {} and an earlier "
          "entry gave it {}. Nothing was written",
          t.spec.name, i + 1, FormatTableKey(t.spec, row->key),
          row->value, it->second));
    }
  }
  return out;
}

/// Parse the keys a `del` names, or refuse the lot.
auto ParseKeys(const LiveTable& t, const std::vector<std::string>& texts)
    -> std::expected<std::vector<TableKey>, std::string> {
  std::vector<TableKey> out;
  for (size_t i = 0; i < texts.size(); ++i) {
    const auto text = Trim(texts[i]);
    if (text.find_first_of("= \t") != std::string_view::npos) {
      return std::unexpected(std::format(
          "table '{}': entry {} '{}' carries a value; `del` names the "
          "keys to remove. Nothing was written",
          t.spec.name, i + 1, text));
    }
    auto key = ParseTableKey(text, t.spec);
    if (!key) {
      return std::unexpected(std::format(
          "table '{}' (kind = {}): entry {} {}. Nothing was written",
          t.spec.name, TableKindName(t.spec), i + 1, key.error()));
    }
    out.push_back(std::move(*key));
  }
  return out;
}

auto FileHeader(const TableSpec& s) -> std::string {
  return std::format(
      "table {} (kind = {}{}, max = {}), written by fd.\n"
      "This file IS the table: fd writes every runtime change here\n"
      "before the map, and reconciles the map to it at every load.\n"
      "{}"
      "Change it with `einheit-f table add|del|replace {}`, or edit\n"
      "it and run `einheit-f table reload {}`.",
      s.name, TableKindName(s),
      s.valued && s.shape != TableKeyShape::kService
          ? ", value = " + TableValueName(s)
          : "",
      s.max_entries,
      s.shape == TableKeyShape::kService
          ? "One frontend per line: the key, a space, its service "
            "number.\n"
      : s.shape == TableKeyShape::kOrigin
          ? "One origin per line: the key, a space, the service number "
            "its sources reach.\n"
      : s.shape == TableKeyShape::kAffinity
          ? "One frontend per line: its service number, a space, its "
            "ClientIP affinity timeout in seconds.\n"
      : s.shape == TableKeyShape::kPolicy
          ? "One rule per line: <local>/<peer>/<proto>[/<ports>].\n"
      : s.shape == TableKeyShape::kFqdn
          ? "One name per line: a name, *.<name> or *, a space, its "
            "class.\n"
      : s.addr_value
          ? "One entry per line: the key, a space, its address.\n"
      : s.valued ? "One entry per line: the key, a space, its identity.\n"
                 : "",
      s.name, s.name);
}

/// The file's lines for `set`: the key, and for a value table a space
/// and the identity -- what ReadTableRows reads back.
auto Lines(const TableSpec& spec, const EntrySet& set)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  out.reserve(set.size());
  for (const auto& [k, v] : set) {
    out.push_back(FormatTableLine(spec, k, v));
  }
  return out;
}

/// Write `set` through to the table's file. `us`, when given, gets the
/// time it took: the fsyncs are nearly all of a write's cost, and a
/// reply that says so lets an operator tell a slow disk from a slow
/// daemon.
auto Persist(TableStore& store, const LiveTable& t, const EntrySet& set,
             int64_t* us = nullptr) -> std::optional<std::string> {
  const auto start = std::chrono::steady_clock::now();
  auto err = store.persist(t.spec.source, FileHeader(t.spec),
                           Lines(t.spec, set));
  if (us != nullptr) *us = ElapsedUs(start);
  return err;
}

/// What it takes to move a table from what it holds to `want`.
struct Diff {
  std::vector<TableRow> adds;
  /// The new row, and the identity it replaces.
  std::vector<std::pair<TableRow, uint32_t>> updates;
  std::vector<TableKey> dels;
  size_t unchanged = 0;

  auto Empty() const -> bool {
    return adds.empty() && updates.empty() && dels.empty();
  }
};

auto DiffTo(const LiveTable& t, const EntrySet& want) -> Diff {
  Diff d;
  for (const auto& [k, v] : want) {
    auto it = t.entries.find(k);
    if (it == t.entries.end()) {
      d.adds.push_back({k, v});
    } else if (it->second != v) {
      d.updates.push_back({{k, v}, it->second});
    } else {
      d.unchanged++;
    }
  }
  for (const auto& [k, _] : t.entries) {
    if (!want.contains(k)) d.dels.push_back(k);
  }
  return d;
}

/// The text of every entry a diff adds, updates and removes.
struct DiffText {
  std::vector<std::string> added;
  std::vector<std::string> updated;
  std::vector<std::string> removed;
};

auto Describe(const LiveTable& t, const Diff& d) -> DiffText {
  DiffText out;
  for (const auto& r : d.adds) out.added.push_back(FormatTableRow(t.spec, r));
  for (const auto& [r, was] : d.updates) {
    out.updated.push_back(
        std::format("{} (was {})", FormatTableRow(t.spec, r), was));
  }
  for (const auto& k : d.dels) {
    out.removed.push_back(
        FormatTableRow(t.spec, {k, t.entries.contains(k) ? t.entries.at(k)
                                                         : 0}));
  }
  return out;
}

/// Apply a diff to the map, all or none.
///
/// Adds land first and deletes after, so the datapath sees a superset
/// of the old contents and the new and never a gap. When the union is
/// larger than the map, exactly as many leaving entries as are needed
/// to make room are removed before the adds -- those are leaving
/// anyway, and the entries both sets hold are never touched. An
/// identity that changes is one in-place update: deleting and
/// re-adding it would leave the address reading as world in between.
///
/// On the first kernel refusal every change already made is undone in
/// reverse, so the map is back where it started and the caller can say
/// "nothing was applied" truthfully.
auto ApplyDiff(LiveTable& t, const Diff& d) -> std::optional<std::string> {
  const size_t max = t.spec.max_entries;
  const size_t peak = t.entries.size() + d.adds.size();
  const size_t early =
      peak > max ? std::min(peak - max, d.dels.size()) : 0;

  // What each change undoes to: (key, the value to put back, or none
  // to erase).
  std::vector<std::pair<TableKey, std::optional<uint32_t>>> done;
  auto undo = [&]() {
    for (auto it = done.rbegin(); it != done.rend(); ++it) {
      auto err = it->second ? t.map->Insert(it->first, *it->second)
                            : t.map->Erase(it->first);
      if (err) {
        spdlog::error(
            "table '{}': could not undo a partial write ({}); the map "
            "and the mirror may now disagree until the next load",
            t.spec.name, *err);
      }
    }
  };
  auto erase = [&](const TableKey& k) -> std::optional<std::string> {
    if (auto err = t.map->Erase(k)) {
      undo();
      return std::format("delete failed: {}", *err);
    }
    done.emplace_back(k, t.entries.at(k));
    return std::nullopt;
  };
  for (size_t i = 0; i < early; ++i) {
    if (auto err = erase(d.dels[i])) return err;
  }
  size_t inserted = 0;
  for (const auto& r : d.adds) {
    if (auto err = t.map->Insert(r.key, r.value)) {
      undo();
      return std::format("insert failed after {} of {}: {}", inserted,
                         d.adds.size(), *err);
    }
    done.emplace_back(r.key, std::nullopt);
    inserted++;
  }
  for (const auto& [r, was] : d.updates) {
    if (auto err = t.map->Insert(r.key, r.value)) {
      undo();
      return std::format("update failed: {}", *err);
    }
    done.emplace_back(r.key, was);
  }
  for (size_t i = early; i < d.dels.size(); ++i) {
    if (auto err = erase(d.dels[i])) return err;
  }
  for (const auto& k : d.dels) t.entries.erase(k);
  for (const auto& r : d.adds) t.entries.emplace(r.key, r.value);
  for (const auto& [r, _] : d.updates) t.entries[r.key] = r.value;
  if (t.l7) {
    // f-l7 is told these keys as they then stand (f/l7_tables.h).
    t.l7_touched.insert(d.dels.begin(), d.dels.end());
    for (const auto& r : d.adds) t.l7_touched.insert(r.key);
    for (const auto& [r, _] : d.updates) t.l7_touched.insert(r.key);
  }
  if (!t.on_change.empty()) {
    // Services: the numbers whose backends this changed, so each
    // selection map derived from this table is rebuilt for them alone.
    std::set<uint32_t> numbers;
    auto note = [&](const TableKey& k) {
      numbers.insert(SvcBackendFromKey(k).first);
    };
    for (const auto& k : d.dels) note(k);
    for (const auto& r : d.adds) note(r.key);
    for (const auto& [r, _] : d.updates) note(r.key);
    for (const auto& hook : t.on_change) hook(t, numbers);
  }
  return std::nullopt;
}

/// The bulk floor: why an update that leaves `want_size` entries and
/// removes `removing` of the `have` a table holds looks like a broken
/// feeder rather than a real update, or nothing.
auto BelowFloor(std::string_view name, size_t have, size_t removing,
                size_t want_size) -> std::optional<std::string> {
  if (want_size == 0 && have > 0) {
    return std::format(
        "this would empty table '{}', which holds {} entries. An empty "
        "update is what a feeder whose query failed or whose credential "
        "expired sends, and an empty blocklist is an open firewall. "
        "Refused; pass force to empty it on purpose",
        name, have);
  }
  if (have >= kReplaceFloorMinEntries && removing * 2 > have) {
    return std::format(
        "this would remove {} of the {} entries in table '{}', more "
        "than half. Refused as a probable broken feeder; pass force if "
        "it is meant",
        removing, have, name);
  }
  return std::nullopt;
}

/// The refusal for an update that would leave `t` holding `want_size`
/// entries, `new_keys` of them not there now, past its capacity.
auto OverCapacity(const LiveTable& t, size_t want_size, size_t new_keys)
    -> std::string {
  return std::format(
      "table '{}' holds {} of its {} entries, so {} of these {} new "
      "entries would not fit. Refused whole and nothing was written: "
      "a table never evicts to make room, because a blocklist that "
      "quietly lost entries fails open. Remove entries, or raise "
      "`max` and reload the policy",
      t.spec.name, t.entries.size(), t.spec.max_entries,
      want_size - t.spec.max_entries, new_keys);
}

/// Record a successful runtime write and log its audit line.
auto Audit(TableStore& store, LiveTable& t, std::string_view op,
           const DiffText& d, int64_t us) -> void {
  t.writes_since_load++;
  t.last_write_s = store.now ? store.now() : WallNowS();
  t.last_op = std::string(op);
  spdlog::info(
      "table audit: op={} table={} result=ok added={} updated={} "
      "removed={} count={}/{} +[{}] ~[{}] -[{}] elapsed_us={}",
      op, t.spec.name, d.added.size(), d.updated.size(), d.removed.size(),
      t.entries.size(), t.spec.max_entries, EchoLog(d.added),
      EchoLog(d.updated), EchoLog(d.removed), us);
}

auto WriteReply(const LiveTable& t, std::string_view op, const DiffText& d,
                size_t unchanged, int64_t us) -> json {
  json j = {
      {"ok", true},
      {"op", std::string(op)},
      {"table", t.spec.name},
      {"added", d.added.size()},
      {"updated", d.updated.size()},
      {"removed", d.removed.size()},
      {"unchanged", unchanged},
      {"count", t.entries.size()},
      {"max", t.spec.max_entries},
      {"source", t.spec.source},
      {"elapsed_us", us},
  };
  if (!d.added.empty()) j["added_entries"] = Echo(d.added);
  if (!d.updated.empty()) j["updated_entries"] = Echo(d.updated);
  if (!d.removed.empty()) j["removed_entries"] = Echo(d.removed);
  if (d.added.size() > kTableEchoMax || d.updated.size() > kTableEchoMax ||
      d.removed.size() > kTableEchoMax) {
    j["entries_truncated"] = true;
  }
  return j;
}

/// Write `want` through to the file and then apply `d` to the map, or
/// change nothing. The tail every single-table write shares.
auto Commit(TableStore& store, LiveTable& t, std::string_view op,
            const EntrySet& want, const Diff& d, bool persist,
            std::chrono::steady_clock::time_point start) -> json {
  const auto text = Describe(t, d);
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
  if (auto err = ApplyDiff(t, d)) {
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
  Audit(store, t, op, text, us);
  auto j = WriteReply(t, op, text, d.unchanged, us);
  if (persist) j["persist_us"] = persist_us;
  return j;
}

/// Make `t` hold exactly `want`, writing the file first when `persist`
/// is set. Shared by replace and reload, which differ only in where
/// `want` came from and whether the file already says it.
auto Converge(TableStore& store, LiveTable& t, std::string_view op,
              const EntrySet& want, bool force, bool persist,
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
  const auto d = DiffTo(t, want);
  if (!force) {
    if (auto why = BelowFloor(t.spec.name, t.entries.size(), d.dels.size(),
                              want.size())) {
      return Refuse(t.spec.name, op, *why);
    }
  }
  if (d.Empty()) {
    return WriteReply(t, op, {}, d.unchanged, ElapsedUs(start));
  }
  return Commit(store, t, op, want, d, persist, start);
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
      {"kind", TableKindName(s)},
      {"max", s.max_entries},
      {"lifetime", s.learned ? "learned" : "external"},
      {"writable", s.writable && !s.learned},
      {"referenced", s.referenced},
      {"loaded", t.map != nullptr},
      {"l7", t.l7},
      {"aliases", aliases},
      {"writes_since_load", t.writes_since_load},
      {"loaded_at", t.loaded_at_s},
  };
  if (s.valued) {
    row["value"] = TableValueName(s);
  }
  if (!s.backends.empty()) {
    row["backends"] = s.backends;
    row["slots"] = s.slots;
  }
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
      if (auto rows = t.map->Read()) row["count"] = rows->size();
    }
  }
  if (t.last_write_s > 0) {
    row["last_write"] = t.last_write_s;
    row["last_op"] = t.last_op;
  }
  return row;
}

/// `text` as a u32 (decimal, or 0x hex), or nothing.
auto ParseU32(std::string_view text) -> std::optional<uint32_t> {
  int base = 10;
  if (text.size() > 2 && (text.starts_with("0x") || text.starts_with("0X"))) {
    base = 16;
    text.remove_prefix(2);
  }
  const char* digits = base == 16 ? "0123456789abcdefABCDEF" : "0123456789";
  const size_t widest = base == 16 ? 8 : 10;
  if (text.empty() || text.size() > widest ||
      text.find_first_not_of(digits) != std::string_view::npos) {
    return std::nullopt;
  }
  const auto n = std::stoull(std::string(text), nullptr, base);
  if (n > UINT32_MAX) return std::nullopt;
  return static_cast<uint32_t>(n);
}

/// `text` as a u64 in decimal, or nothing.
auto ParseU64(std::string_view text) -> std::optional<uint64_t> {
  constexpr size_t kDigitsMax = 20;
  if (text.empty() || text.size() > kDigitsMax ||
      text.find_first_not_of("0123456789") != std::string_view::npos) {
    return std::nullopt;
  }
  uint64_t n = 0;
  for (char c : text) {
    const auto d = static_cast<uint64_t>(c - '0');
    if (n > (UINT64_MAX - d) / 10) return std::nullopt;
    n = (n * 10) + d;
  }
  return n;
}

/// `<address>:<port>` -> (address in network order, port), or a
/// sentence. The port is 1..65535.
auto ParseAddrPort(std::string_view text, bool v6)
    -> std::expected<std::pair<std::vector<uint8_t>, uint16_t>,
                     std::string> {
  const auto colon = text.rfind(':');
  if (colon == std::string_view::npos) {
    return std::unexpected(std::format("'{}' has no :<port>", text));
  }
  std::string_view addr_text = text.substr(0, colon);
  // An IPv6 address is written in brackets, as a URL writes it, so the
  // port's colon is not one of the address's.
  if (v6) {
    if (addr_text.size() < 2 || addr_text.front() != '[' ||
        addr_text.back() != ']') {
      return std::unexpected(std::format(
          "'{}' is not [<IPv6 address>]:<port>", text));
    }
    addr_text = addr_text.substr(1, addr_text.size() - 2);
  }
  const std::string addr(addr_text);
  std::vector<uint8_t> ip(v6 ? 16 : 4, 0);
  if (inet_pton(v6 ? AF_INET6 : AF_INET, addr.c_str(), ip.data()) != 1) {
    return std::unexpected(std::format("'{}' is not an IPv{} address",
                                       addr, v6 ? 6 : 4));
  }
  auto port = ParseU32(text.substr(colon + 1));
  if (!port || *port == 0 || *port > UINT16_MAX) {
    return std::unexpected(std::format(
        "'{}' is not a port (1..65535)", text.substr(colon + 1)));
  }
  return std::make_pair(std::move(ip), static_cast<uint16_t>(*port));
}

/// `<vip>:<port>/<tcp|udp>` -> {__be32 vip; __be16 port; __u8 proto;
/// __u8 pad}; with `v6` (`service6`), `[<vip6>]:<port>/<proto>` ->
/// {__be32 vip[4]; __be16 port; __u8 proto; __u8 pad}.
auto ParseServiceKey(std::string_view text, bool v6)
    -> std::expected<TableKey, std::string> {
  const auto slash = text.rfind('/');
  if (slash == std::string_view::npos) {
    return std::unexpected(std::format(
        "'{}' is not a Service frontend, written "
        "{}:<port>/<tcp|udp>",
        text, v6 ? "[<address>]" : "<address>"));
  }
  const auto proto_text = text.substr(slash + 1);
  uint8_t proto = 0;
  if (proto_text == "tcp") {
    proto = 6;
  } else if (proto_text == "udp") {
    proto = 17;
  } else {
    return std::unexpected(std::format(
        "'{}': protocol '{}' is not tcp or udp", text, proto_text));
  }
  auto ap = ParseAddrPort(text.substr(0, slash), v6);
  if (!ap) return std::unexpected(std::format("'{}': {}", text, ap.error()));
  const size_t alen = ap->first.size();
  TableKey key(alen + 4, 0);
  const uint16_t port = htons(ap->second);
  std::memcpy(key.data(), ap->first.data(), alen);
  std::memcpy(key.data() + alen, &port, 2);
  key[alen + 2] = proto;
  return key;
}

/// `<number>/<address>:<port>` -> {__u32 number; __be32 ip; __be16
/// port; __u16 pad}; with `v6` (`backend6`), `<number>/[<address6>]:
/// <port>` -> {__u32 number; __be32 ip[4]; __be16 port; __u16 pad}.
auto ParseBackendKey(std::string_view text, bool v6)
    -> std::expected<TableKey, std::string> {
  const auto slash = text.find('/');
  if (slash == std::string_view::npos) {
    return std::unexpected(std::format(
        "'{}' is not a backend, written <service number>/{}:<port>",
        text, v6 ? "[<address>]" : "<address>"));
  }
  auto number = ParseU32(text.substr(0, slash));
  if (!number || *number == 0 || *number > kSvcNumberMask) {
    return std::unexpected(std::format(
        "'{}': the service number is 1..{}", text, kSvcNumberMask));
  }
  auto ap = ParseAddrPort(text.substr(slash + 1), v6);
  if (!ap) return std::unexpected(std::format("'{}': {}", text, ap.error()));
  const size_t alen = ap->first.size();
  TableKey key(alen + 8, 0);
  const uint16_t port = htons(ap->second);
  std::memcpy(key.data(), &*number, 4);
  std::memcpy(key.data() + 4, ap->first.data(), alen);
  std::memcpy(key.data() + 4 + alen, &port, 2);
  return key;
}

/// A frontend's value: `<number>`, then optionally `+affinity` and
/// `+origins`, each at most once and in either order.
auto ParseServiceValue(std::string_view text)
    -> std::expected<uint32_t, std::string> {
  const auto whole = text;
  uint32_t flags = 0;
  constexpr std::pair<std::string_view, uint32_t> kFlags[] = {
      {"+affinity", kSvcAffinity}, {"+origins", kSvcOrigins}};
  for (bool more = true; more;) {
    more = false;
    for (const auto& [name, bit] : kFlags) {
      if (text.ends_with(name) && (flags & bit) == 0) {
        flags |= bit;
        text.remove_suffix(name.size());
        more = true;
      }
    }
  }
  auto n = ParseU32(text);
  if (!n || *n == 0 || *n > kSvcNumberMask) {
    return std::unexpected(std::format(
        "'{}' is not a service number (1..{}, optionally +affinity and "
        "+origins)",
        whole, kSvcNumberMask));
  }
  return *n | flags;
}

/// An origin key: its prefix length counts the number's 32 bits, then
/// come the number (host order) and the address (network order).
constexpr uint32_t kOriginNumberBits = 32;
constexpr size_t kOriginAddrOffset = 8;

/// An origin key's number and prefix, or nothing for a short key.
auto DecodeOriginKey(const TableKey& key, bool v6)
    -> std::optional<std::pair<uint32_t, GeoipTrieEntry>> {
  const size_t alen = v6 ? sizeof(in6_addr) : sizeof(in_addr);
  if (key.size() < kOriginAddrOffset + alen) {
    return std::nullopt;
  }
  GeoipTrieEntry e;
  e.v6 = v6;
  uint32_t number = 0;
  std::memcpy(&e.prefixlen, key.data(), sizeof(e.prefixlen));
  e.prefixlen = e.prefixlen >= kOriginNumberBits
                    ? e.prefixlen - kOriginNumberBits
                    : 0;
  std::memcpy(&number, key.data() + sizeof(e.prefixlen), sizeof(number));
  std::memcpy(e.addr, key.data() + kOriginAddrOffset, alen);
  return std::pair{number, e};
}

/// `<number>/<prefix>` -> {__u32 prefixlen (32 + the prefix's); __u32
/// number; address}, the host bits cleared; a bare address is a host.
auto ParseOriginKey(std::string_view text, bool v6)
    -> std::expected<TableKey, std::string> {
  const auto slash = text.find('/');
  if (slash == std::string_view::npos) {
    return std::unexpected(std::format(
        "'{}' is not an origin, written <service number>/<prefix>", text));
  }
  auto number = ParseU32(text.substr(0, slash));
  if (!number || *number == 0 || *number > kSvcNumberMask) {
    return std::unexpected(std::format(
        "'{}': the service number is 1..{}", text, kSvcNumberMask));
  }
  auto e = ParseTableEntry(text.substr(slash + 1), v6);
  if (!e) {
    return std::unexpected(std::format("'{}': {}", text, e.error()));
  }
  const size_t alen = v6 ? sizeof(in6_addr) : sizeof(in_addr);
  TableKey key(kOriginAddrOffset + alen, 0);
  const uint32_t prefixlen = kOriginNumberBits + e->prefixlen;
  std::memcpy(key.data(), &prefixlen, sizeof(prefixlen));
  std::memcpy(key.data() + sizeof(prefixlen), &*number, sizeof(*number));
  std::memcpy(key.data() + kOriginAddrOffset, e->addr, alen);
  return key;
}

/// A policy key: {__u32 prefixlen; __u32 local; __u32 peer; __u8 proto;
/// __be16 port; __u8 pad}. Every prefix this daemon writes covers both
/// identities; fwl's emitter and agent write the same 16 bytes.
constexpr size_t kPolicyKeySize = 16;
constexpr size_t kPolicyLocalOffset = 4;
constexpr size_t kPolicyPeerOffset = 8;
constexpr size_t kPolicyProtoOffset = 12;
constexpr size_t kPolicyPortOffset = 13;
/// The prefix lengths: both identities (any protocol), then the
/// protocol (any port), then the port's 16 bits.
constexpr uint32_t kPolicyAnyProto = 64;
constexpr uint32_t kPolicyAnyPort = 72;
constexpr uint32_t kPolicyPortBits = 16;
/// The bits the trie compares: everything after the prefix length.
constexpr uint32_t kPolicyDataBits = 96;
/// The peer of a rule that admits every peer.
constexpr uint32_t kPolicyAnyPeer = 0xFFFFFFFFu;
constexpr uint8_t kProtoTcp = 6;
constexpr uint8_t kProtoUdp = 17;

/// `key` with every bit beyond its prefix cleared, the trie's way (most
/// significant bit of each byte first): the node the trie holds it as.
auto CanonicalPolicyKey(const TableKey& key) -> TableKey {
  if (key.size() < kPolicyKeySize) {
    return key;
  }
  TableKey out = key;
  uint32_t prefixlen = 0;
  std::memcpy(&prefixlen, out.data(), sizeof(prefixlen));
  const uint32_t len = std::min(prefixlen, kPolicyDataBits);
  uint8_t* data = out.data() + sizeof(prefixlen);
  for (uint32_t bit = len; bit < kPolicyDataBits; ++bit) {
    data[bit / 8] &= static_cast<uint8_t>(~(0x80u >> (bit % 8)));
  }
  return out;
}

/// A policy entry's protocol: `any` (0), `tcp`, `udp` or 1..255.
auto ParsePolicyProto(std::string_view text) -> std::optional<uint8_t> {
  if (text == "any")
    return 0;
  if (text == "tcp")
    return kProtoTcp;
  if (text == "udp")
    return kProtoUdp;
  auto n = ParseU32(text);
  if (!n || *n == 0 || *n > UINT8_MAX)
    return std::nullopt;
  return static_cast<uint8_t>(*n);
}

/// `<port>` (1..65535) or an aligned block `<lo>-<hi>` -> the block's
/// first port and its prefix bits (16 for one port, 0 for all of them).
auto ParsePolicyPorts(std::string_view text, std::string_view item)
    -> std::expected<std::pair<uint16_t, uint32_t>, std::string> {
  const auto dash = text.find('-');
  if (dash == std::string_view::npos) {
    auto port = ParseU32(text);
    if (!port || *port == 0 || *port > UINT16_MAX) {
      return std::unexpected(
          std::format("'{}': '{}' is not a port (1..65535)", item, text));
    }
    return std::make_pair(static_cast<uint16_t>(*port), kPolicyPortBits);
  }
  auto lo = ParseU32(text.substr(0, dash));
  auto hi = ParseU32(text.substr(dash + 1));
  if (!lo || !hi || *lo > UINT16_MAX || *hi > UINT16_MAX) {
    return std::unexpected(std::format(
        "'{}': '{}' is not a port block <lo>-<hi> (0..65535)", item, text));
  }
  if (*hi < *lo) {
    return std::unexpected(
        std::format("'{}': port block '{}' ends before it starts", item, text));
  }
  if (*hi == 0) {
    return std::unexpected(
        std::format("'{}': port 0 is not a port a flow can use", item));
  }
  // A trie node is a block of 2^n ports starting at a multiple of 2^n.
  const uint32_t size = *hi - *lo + 1;
  if (!std::has_single_bit(size) || *lo % size != 0) {
    return std::unexpected(std::format(
        "'{}': port block '{}' is not aligned: its size must be a power "
        "of two and its first port a multiple of that size",
        item, text));
  }
  return std::make_pair(
      static_cast<uint16_t>(*lo),
      kPolicyPortBits - static_cast<uint32_t>(std::countr_zero(size)));
}

/// `<local>/<peer>/<proto>[/<ports>]` -> the 16-byte policy key.
auto ParsePolicyKey(std::string_view text)
    -> std::expected<TableKey, std::string> {
  std::vector<std::string_view> parts;
  for (size_t start = 0;;) {
    const auto slash = text.find('/', start);
    parts.push_back(text.substr(start, slash - start));
    if (slash == std::string_view::npos)
      break;
    start = slash + 1;
  }
  if (parts.size() < 3 || parts.size() > 4) {
    return std::unexpected(
        std::format("'{}' is not a policy entry, written "
                    "<local>/<peer>/<proto>[/<ports>]",
                    text));
  }
  if (parts[0] == "*") {
    return std::unexpected(
        std::format("'{}': the local identity is one identity, not *", text));
  }
  auto local = ParseU32(parts[0]);
  if (!local) {
    return std::unexpected(
        std::format("'{}': '{}' is not an identity (a u32, decimal or 0x hex)",
                    text, parts[0]));
  }
  auto peer = parts[1] == "*" ? std::optional<uint32_t>(kPolicyAnyPeer)
                              : ParseU32(parts[1]);
  if (!peer) {
    return std::unexpected(std::format(
        "'{}': '{}' is not a peer identity (a u32, decimal or 0x hex, "
        "or *)",
        text, parts[1]));
  }
  auto proto = ParsePolicyProto(parts[2]);
  if (!proto) {
    return std::unexpected(
        std::format("'{}': '{}' is not a protocol (any, tcp, udp or 1..255)",
                    text, parts[2]));
  }
  uint32_t prefixlen = *proto == 0 ? kPolicyAnyProto : kPolicyAnyPort;
  uint16_t port = 0;
  if (parts.size() == 4) {
    if (*proto == 0) {
      return std::unexpected(
          std::format("'{}': any protocol takes no ports", text));
    }
    if (*proto != kProtoTcp && *proto != kProtoUdp) {
      return std::unexpected(std::format(
          "'{}': ports are for tcp and udp, not protocol {}", text, *proto));
    }
    auto ports = ParsePolicyPorts(parts[3], text);
    if (!ports)
      return std::unexpected(ports.error());
    prefixlen += ports->second;
    // The whole port space is the protocol's node, written no port.
    port = ports->second == 0 ? 0 : htons(ports->first);
  }
  TableKey key(kPolicyKeySize, 0);
  std::memcpy(key.data(), &prefixlen, sizeof(prefixlen));
  std::memcpy(key.data() + kPolicyLocalOffset, &*local, sizeof(*local));
  std::memcpy(key.data() + kPolicyPeerOffset, &*peer, sizeof(*peer));
  key[kPolicyProtoOffset] = *proto;
  std::memcpy(key.data() + kPolicyPortOffset, &port, sizeof(port));
  return key;
}

/// A policy key's canonical text, or `?` for one no entry spells.
// fqdn (docs/FWL_V04_SPEC.md § DNS-observed tables): the key is
// {__u32 prefixlen; __u8 name[256]}, the name written backwards so a
// wildcard is a prefix of every name under it. fwl/fwl/table_entries.py
// (`fqdn_key_bytes`) writes the same bytes for the oracles;
// tests/test_tables.cc and fwl/tests/unit/test_dns_observe.py pin them.
constexpr size_t kFqdnNameBytes = 256;
constexpr size_t kFqdnKeySize = 4 + kFqdnNameBytes;
// The longest name in text: 255 bytes on the wire less the first
// length byte and the root (RFC 1035 § 2.3.4).
constexpr size_t kFqdnTextMax = 253;
// dns: {__u32 ifindex; __u32 family; __u8 addr[16]}, or keyed by the
// client {__u32 cfamily; __u8 client[16]; __u32 family; __u8 addr[16]}.
constexpr size_t kDnsKeySize = 24;
constexpr size_t kDnsClientKeySize = 40;

auto ParseFqdnKey(std::string_view text)
    -> std::expected<TableKey, std::string> {
  std::string t(Trim(text));
  for (auto& c : t) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  while (!t.empty() && t.back() == '.') t.pop_back();
  TableKey key(kFqdnKeySize, 0);
  if (t == "*") return key;
  const bool wild = t.starts_with("*.");
  const std::string name = wild ? t.substr(2) : t;
  bool ok = !name.empty() && name.size() <= kFqdnTextMax;
  size_t label = 0;
  for (size_t i = 0; ok && i <= name.size(); ++i) {
    if (i == name.size() || name[i] == '.') {
      ok = label >= 1 && label <= 63;
      label = 0;
      continue;
    }
    const char c = name[i];
    ok = std::isalnum(static_cast<unsigned char>(c)) || c == '-' ||
         c == '_';
    ++label;
  }
  if (!ok) {
    return std::unexpected(std::format(
        "'{}' is not a DNS name, `*.` and a name, or `*`: labels of "
        "1..63 letters, digits, '-' or '_', at most {} characters",
        text, kFqdnTextMax));
  }
  std::string data = wild ? "." + name : name;
  std::reverse(data.begin(), data.end());
  if (!wild) data.push_back('\0');
  const auto plen = static_cast<uint32_t>(8 * data.size());
  std::memcpy(key.data(), &plen, sizeof(plen));
  std::memcpy(key.data() + 4, data.data(), data.size());
  return key;
}

auto CanonicalFqdnKey(const TableKey& key) -> TableKey {
  if (key.size() < kFqdnKeySize) return key;
  uint32_t plen = 0;
  std::memcpy(&plen, key.data(), sizeof(plen));
  TableKey out(kFqdnKeySize, 0);
  const size_t n = std::min<size_t>(plen / 8, kFqdnNameBytes);
  std::memcpy(out.data(), &plen, sizeof(plen));
  std::memcpy(out.data() + 4, key.data() + 4, n);
  return out;
}

auto FormatFqdnKey(const TableKey& key) -> std::string {
  if (key.size() < kFqdnKeySize) return "?";
  uint32_t plen = 0;
  std::memcpy(&plen, key.data(), sizeof(plen));
  const size_t n = std::min<size_t>(plen / 8, kFqdnNameBytes);
  if (n == 0) return "*";
  std::string data(reinterpret_cast<const char*>(key.data() + 4), n);
  if (data.back() == '\0') {
    data.pop_back();
    std::reverse(data.begin(), data.end());
    return data;
  }
  std::reverse(data.begin(), data.end());
  return "*" + data;
}

// One address of a dns key: its family word at `at`, the 16 bytes
// after it.
auto DnsAddressText(const TableKey& key, size_t at) -> std::string {
  uint32_t family = 0;
  std::memcpy(&family, key.data() + at, 4);
  char buf[INET6_ADDRSTRLEN] = {};
  inet_ntop(family == 6 ? AF_INET6 : AF_INET, key.data() + at + 4, buf,
            sizeof(buf));
  return buf;
}

auto FormatDnsKey(const TableKey& key, bool client) -> std::string {
  if (client) {
    // The client, then the address it was told.
    if (key.size() < kDnsClientKeySize) return "?";
    return std::format("{} {}", DnsAddressText(key, 0),
                       DnsAddressText(key, 20));
  }
  if (key.size() < kDnsKeySize) return "?";
  uint32_t ifindex = 0;
  uint32_t family = 0;
  std::memcpy(&ifindex, key.data(), 4);
  std::memcpy(&family, key.data() + 4, 4);
  char buf[INET6_ADDRSTRLEN] = {};
  inet_ntop(family == 6 ? AF_INET6 : AF_INET, key.data() + 8, buf,
            sizeof(buf));
  return std::format("{}/{}", ifindex, buf);
}

auto FormatPolicyKey(const TableKey& raw) -> std::string {
  if (raw.size() < kPolicyKeySize) {
    return "?";
  }
  const auto key = CanonicalPolicyKey(raw);
  uint32_t prefixlen = 0;
  uint32_t local = 0;
  uint32_t peer = 0;
  uint16_t port = 0;
  std::memcpy(&prefixlen, key.data(), sizeof(prefixlen));
  std::memcpy(&local, key.data() + kPolicyLocalOffset, sizeof(local));
  std::memcpy(&peer, key.data() + kPolicyPeerOffset, sizeof(peer));
  std::memcpy(&port, key.data() + kPolicyPortOffset, sizeof(port));
  const uint8_t proto = key[kPolicyProtoOffset];
  auto out = std::format(
      "{}/{}", local,
      peer == kPolicyAnyPeer ? std::string("*") : std::to_string(peer));
  if (prefixlen == kPolicyAnyProto) {
    return out + "/any";
  }
  if (prefixlen < kPolicyAnyPort ||
      prefixlen > kPolicyAnyPort + kPolicyPortBits || proto == 0) {
    return "?";
  }
  out += "/";
  out += proto == kProtoTcp   ? std::string("tcp")
         : proto == kProtoUdp ? std::string("udp")
                              : std::to_string(proto);
  const uint32_t bits = prefixlen - kPolicyAnyPort;
  if (bits == 0) {
    return out;
  }
  const uint32_t lo = ntohs(port);
  if ((proto != kProtoTcp && proto != kProtoUdp) ||
      (bits == kPolicyPortBits && lo == 0)) {
    return "?";
  }
  if (bits == kPolicyPortBits) {
    return std::format("{}/{}", out, lo);
  }
  const uint32_t hi = lo + (1u << (kPolicyPortBits - bits)) - 1;
  return std::format("{}/{}-{}", out, lo, hi);
}

/// `addr:port`, from network-order bytes; `[addr6]:port` with `v6`.
auto FormatAddrPort(const uint8_t* ip, const uint8_t* port, bool v6 = false)
    -> std::string {
  char buf[INET6_ADDRSTRLEN] = {};
  inet_ntop(v6 ? AF_INET6 : AF_INET, ip, buf, sizeof(buf));
  uint16_t p = 0;
  std::memcpy(&p, port, 2);
  if (v6) return std::format("[{}]:{}", buf, ntohs(p));
  return std::format("{}:{}", buf, ntohs(p));
}

}  // namespace

auto TableValueName(const TableSpec& spec) -> std::string {
  if (!spec.valued) return "";
  if (spec.shape == TableKeyShape::kService) return "service";
  if (spec.shape == TableKeyShape::kOrigin) return "number";
  if (spec.shape == TableKeyShape::kAffinity) return "seconds";
  return spec.addr_value ? "ipv4" : "ident";
}

auto FormatTableValue(const TableSpec& spec, uint32_t value)
    -> std::string {
  if (spec.addr_value) {
    const uint32_t be = htonl(value);
    char buf[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &be, buf, sizeof(buf));
    return buf;
  }
  if (spec.shape == TableKeyShape::kService) {
    auto out = std::to_string(value & kSvcNumberMask);
    if (value & kSvcAffinity) out += "+affinity";
    if (value & kSvcOrigins) out += "+origins";
    return out;
  }
  return std::to_string(value);
}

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

auto TableKindName(const TableSpec& spec) -> std::string {
  switch (spec.shape) {
    case TableKeyShape::kPrefix:
      return spec.v6 ? "cidr6" : "cidr4";
    case TableKeyShape::kAddress:
      return spec.v6 ? "ipv6" : "ipv4";
    case TableKeyShape::kIdent:
      return "ident";
    case TableKeyShape::kPort:
      return "port";
    case TableKeyShape::kService:
      return spec.v6 ? "service6" : "service";
    case TableKeyShape::kBackend:
      return spec.v6 ? "backend6" : "backend";
    case TableKeyShape::kOrigin:
      return spec.v6 ? "origin6" : "origin";
    case TableKeyShape::kAffinity:
      return "affinity";
    case TableKeyShape::kPolicy:
      return "policy";
    case TableKeyShape::kFqdn:
      return "fqdn";
    case TableKeyShape::kDns:
      return "dns";
    case TableKeyShape::kCgroup:
      return "cgroup";
  }
  return "?";
}

auto TableKeySize(const TableSpec& spec) -> uint32_t {
  switch (spec.shape) {
    case TableKeyShape::kPrefix:
      return spec.v6 ? 20 : 8;
    case TableKeyShape::kAddress:
      return spec.v6 ? 16 : 4;
    case TableKeyShape::kIdent:
      return 4;
    case TableKeyShape::kPort:
      return 2;
    case TableKeyShape::kService:
      return spec.v6 ? 20 : 8;
    case TableKeyShape::kBackend:
      return spec.v6 ? 24 : 12;
    case TableKeyShape::kOrigin:
      return static_cast<uint32_t>(
          kOriginAddrOffset + (spec.v6 ? sizeof(in6_addr) : sizeof(in_addr)));
    case TableKeyShape::kAffinity:
      return 4;
    case TableKeyShape::kPolicy:
      return kPolicyKeySize;
    case TableKeyShape::kFqdn:
      return kFqdnKeySize;
    case TableKeyShape::kDns:
      return spec.dns_client ? kDnsClientKeySize : kDnsKeySize;
    case TableKeyShape::kCgroup:
      return sizeof(uint64_t);
  }
  return 0;
}

auto ParseTableKey(std::string_view text, const TableSpec& spec)
    -> std::expected<TableKey, std::string> {
  const auto item = std::string(Trim(text));
  if (item.empty()) return std::unexpected("is empty");
  switch (spec.shape) {
    case TableKeyShape::kPrefix: {
      auto e = ParseTableEntry(item, spec.v6);
      if (!e) return std::unexpected(e.error());
      return TrieKeyBytes(*e);
    }
    case TableKeyShape::kAddress: {
      const uint32_t width = spec.v6 ? 128 : 32;
      std::string addr = item;
      if (const auto slash = item.find('/'); slash != std::string::npos) {
        addr = item.substr(0, slash);
        if (item.substr(slash + 1) != std::to_string(width)) {
          return std::unexpected(std::format(
              "'{}' is a prefix and kind = {} holds single addresses",
              item, TableKindName(spec)));
        }
      }
      TableKey key(spec.v6 ? 16 : 4, 0);
      if (inet_pton(spec.v6 ? AF_INET6 : AF_INET, addr.c_str(),
                    key.data()) != 1) {
        uint8_t other[16] = {};
        if (inet_pton(spec.v6 ? AF_INET : AF_INET6, addr.c_str(),
                      other) == 1) {
          return std::unexpected(std::format(
              "'{}' is an IPv{} address and this table is kind = {}",
              item, spec.v6 ? 4 : 6, TableKindName(spec)));
        }
        return std::unexpected(std::format(
            "'{}' is not an IPv{} address", item, spec.v6 ? 6 : 4));
      }
      return key;
    }
    case TableKeyShape::kIdent: {
      auto n = ParseU32(item);
      if (!n) {
        return std::unexpected(std::format(
            "'{}' is not an identity (a u32, decimal or 0x hex)", item));
      }
      TableKey key(4, 0);
      std::memcpy(key.data(), &*n, 4);
      return key;
    }
    case TableKeyShape::kPort: {
      auto n = ParseU32(item);
      if (!n || *n > UINT16_MAX) {
        return std::unexpected(
            std::format("'{}' is not a port (0..65535)", item));
      }
      const auto port = static_cast<uint16_t>(*n);
      TableKey key(2, 0);
      std::memcpy(key.data(), &port, 2);
      return key;
    }
    case TableKeyShape::kCgroup: {
      auto n = ParseU64(item);
      if (!n || *n == 0) {
        return std::unexpected(std::format(
            "'{}' is not a cgroup id (a u64 other than 0, decimal)", item));
      }
      TableKey key(sizeof(uint64_t), 0);
      std::memcpy(key.data(), &*n, sizeof(uint64_t));
      return key;
    }
    case TableKeyShape::kService:
      return ParseServiceKey(item, spec.v6);
    case TableKeyShape::kBackend:
      return ParseBackendKey(item, spec.v6);
    case TableKeyShape::kOrigin:
      return ParseOriginKey(item, spec.v6);
    case TableKeyShape::kPolicy:
      return ParsePolicyKey(item);
    case TableKeyShape::kFqdn:
      return ParseFqdnKey(item);
    case TableKeyShape::kDns:
      return std::unexpected(
          "is a key of a dns table, which the policy's `observe` learns "
          "and nothing writes");
    case TableKeyShape::kAffinity: {
      auto n = ParseU32(item);
      if (!n || *n == 0 || *n > kSvcNumberMask) {
        return std::unexpected(std::format(
            "'{}' is not a service number (1..{})", item, kSvcNumberMask));
      }
      TableKey key(4, 0);
      std::memcpy(key.data(), &*n, 4);
      return key;
    }
  }
  return std::unexpected("has a kind this daemon cannot parse");
}

auto ParseTableRow(std::string_view text, const TableSpec& spec)
    -> std::expected<TableRow, std::string> {
  const auto item = Trim(text);
  std::string_view key_text = item;
  std::optional<std::string_view> value_text;
  if (const auto eq = item.find('='); eq != std::string_view::npos) {
    key_text = Trim(item.substr(0, eq));
    value_text = Trim(item.substr(eq + 1));
  } else if (const auto ws = item.find_first_of(" \t");
             ws != std::string_view::npos) {
    // `<key> <identity>`: a line of the table's own file.
    key_text = item.substr(0, ws);
    value_text = Trim(item.substr(ws));
  }
  TableRow row;
  if (spec.valued) {
    if (!value_text) {
      return std::unexpected(std::format(
          "'{}' has no identity; this table maps each key to one, "
          "written <key>=<identity>",
          item));
    }
    if (spec.shape == TableKeyShape::kService) {
      auto sv = ParseServiceValue(*value_text);
      if (!sv) {
        return std::unexpected(std::format("'{}': {}", item, sv.error()));
      }
      auto key = ParseTableKey(key_text, spec);
      if (!key) return std::unexpected(key.error());
      return TableRow{std::move(*key), *sv};
    }
    if (spec.shape == TableKeyShape::kOrigin) {
      auto n = ParseU32(*value_text);
      if (!n || *n == 0 || *n > kSvcNumberMask) {
        return std::unexpected(std::format(
            "'{}': '{}' is not a service number (1..{})", item,
            *value_text, kSvcNumberMask));
      }
      auto key = ParseTableKey(key_text, spec);
      if (!key) return std::unexpected(key.error());
      return TableRow{std::move(*key), *n};
    }
    if (spec.shape == TableKeyShape::kAffinity) {
      // 0 would expire every client at once; Kubernetes refuses it and
      // anything above a day.
      auto secs = ParseU32(*value_text);
      if (!secs || *secs == 0 || *secs > kSvcAffinityMaxSeconds) {
        return std::unexpected(std::format(
            "'{}': '{}' is not a timeout in seconds (1..{})", item,
            *value_text, kSvcAffinityMaxSeconds));
      }
      auto key = ParseTableKey(key_text, spec);
      if (!key) return std::unexpected(key.error());
      return TableRow{std::move(*key), *secs};
    }
    if (spec.addr_value) {
      in_addr a{};
      const std::string vt(*value_text);
      if (inet_pton(AF_INET, vt.c_str(), &a) != 1) {
        return std::unexpected(std::format(
            "'{}': '{}' is not an IPv4 address (this table maps each key "
            "to one, a tunnel endpoint)",
            item, *value_text));
      }
      if (a.s_addr == 0) {
        return std::unexpected(std::format(
            "'{}' maps to 0.0.0.0, which is what a key no entry covers "
            "reads as. An entry that reads like a miss is a delete; use "
            "`table del`",
            item));
      }
      auto key = ParseTableKey(key_text, spec);
      if (!key) return std::unexpected(key.error());
      return TableRow{std::move(*key), ntohl(a.s_addr)};
    }
    auto v = ParseU32(*value_text);
    if (!v) {
      return std::unexpected(std::format(
          "'{}': '{}' is not an identity (a u32)", item, *value_text));
    }
    if (*v == 0) {
      return std::unexpected(std::format(
          "'{}' maps to identity 0, which is what an address no entry "
          "covers reads as (world). An entry that reads like a miss is "
          "a delete; use `table del`",
          item));
    }
    row.value = *v;
  } else if (value_text) {
    return std::unexpected(std::format(
        "'{}' carries a value and this table is a set", item));
  }
  auto key = ParseTableKey(key_text, spec);
  if (!key) return std::unexpected(key.error());
  row.key = std::move(*key);
  return row;
}

auto FormatTableKey(const TableSpec& spec, const TableKey& key)
    -> std::string {
  switch (spec.shape) {
    case TableKeyShape::kPrefix: {
      GeoipTrieEntry e;
      e.v6 = spec.v6;
      std::memcpy(&e.prefixlen, key.data(), sizeof(e.prefixlen));
      std::memcpy(e.addr, key.data() + 4, spec.v6 ? 16 : 4);
      return FormatTableEntry(e);
    }
    case TableKeyShape::kAddress: {
      char buf[INET6_ADDRSTRLEN] = {};
      inet_ntop(spec.v6 ? AF_INET6 : AF_INET, key.data(), buf, sizeof(buf));
      return buf;
    }
    case TableKeyShape::kIdent:
    case TableKeyShape::kAffinity: {
      uint32_t n = 0;
      std::memcpy(&n, key.data(), 4);
      return std::to_string(n);
    }
    case TableKeyShape::kPort: {
      uint16_t n = 0;
      std::memcpy(&n, key.data(), 2);
      return std::to_string(n);
    }
    case TableKeyShape::kCgroup: {
      uint64_t n = 0;
      if (key.size() < sizeof(n)) return "?";
      std::memcpy(&n, key.data(), sizeof(n));
      return std::to_string(n);
    }
    case TableKeyShape::kService: {
      const size_t alen = spec.v6 ? 16 : 4;
      if (key.size() < alen + 4) return "?";
      const uint8_t proto = key[alen + 2];
      return std::format(
          "{}/{}", FormatAddrPort(key.data(), key.data() + alen, spec.v6),
          proto == 6 ? "tcp" : proto == 17 ? "udp" : "?");
    }
    case TableKeyShape::kBackend: {
      const size_t alen = spec.v6 ? 16 : 4;
      if (key.size() < alen + 8) return "?";
      uint32_t n = 0;
      std::memcpy(&n, key.data(), 4);
      return std::format("{}/{}", n,
                         FormatAddrPort(key.data() + 4,
                                        key.data() + 4 + alen, spec.v6));
    }
    case TableKeyShape::kOrigin: {
      const auto origin = DecodeOriginKey(key, spec.v6);
      if (!origin) {
        return "?";
      }
      return std::format("{}/{}", origin->first,
                         FormatTableEntry(origin->second));
    }
    case TableKeyShape::kPolicy:
      return FormatPolicyKey(key);
    case TableKeyShape::kFqdn:
      return FormatFqdnKey(key);
    case TableKeyShape::kDns:
      return FormatDnsKey(key, spec.dns_client);
  }
  return "?";
}

auto FormatTableLine(const TableSpec& spec, const TableKey& key,
                     uint32_t value) -> std::string {
  auto line = FormatTableKey(spec, key);
  if (spec.valued) line += " " + FormatTableValue(spec, value);
  return line;
}

auto FormatTableRow(const TableSpec& spec, const TableRow& row)
    -> std::string {
  auto out = FormatTableKey(spec, row.key);
  if (spec.valued) out += "=" + FormatTableValue(spec, row.value);
  return out;
}

auto CanonicalTableKey(const TableSpec& spec, const TableKey& key)
    -> TableKey {
  if (spec.shape == TableKeyShape::kOrigin) {
    // The number's 32 bits, then the prefix: clear the prefix's host
    // bits as for a trie, and keep the number.
    const auto origin = DecodeOriginKey(key, spec.v6);
    if (!origin) {
      return key;
    }
    const auto canonical = CanonicalPrefix(origin->second);
    TableKey out = key;
    std::memcpy(out.data() + kOriginAddrOffset, canonical.addr,
                spec.v6 ? sizeof(in6_addr) : sizeof(in_addr));
    return out;
  }
  if (spec.shape == TableKeyShape::kPolicy) {
    // Protocol, port and pad bits beyond the prefix are not part of the
    // node, whoever wrote them.
    return CanonicalPolicyKey(key);
  }
  if (spec.shape == TableKeyShape::kFqdn) {
    // Neither are the name's bytes past it.
    return CanonicalFqdnKey(key);
  }
  if (spec.shape != TableKeyShape::kPrefix) return key;
  GeoipTrieEntry e;
  e.v6 = spec.v6;
  std::memcpy(&e.prefixlen, key.data(), sizeof(e.prefixlen));
  std::memcpy(e.addr, key.data() + 4, spec.v6 ? 16 : 4);
  return TrieKeyBytes(CanonicalPrefix(e));
}

namespace {

class BpfTableMap : public TableMap {
 public:
  BpfTableMap(int fd, uint32_t key_size, uint32_t value_size)
      : fd_(fd), key_size_(key_size), value_size_(value_size) {}

  auto Insert(const TableKey& key, uint32_t value)
      -> std::optional<std::string> override {
    // A set's value is a presence byte, 1 as the loader writes it; a
    // value table's is the u32 identity, host order.
    std::vector<uint8_t> buf(value_size_, 0);
    if (value_size_ == sizeof(uint32_t)) {
      std::memcpy(buf.data(), &value, sizeof(value));
    } else if (!buf.empty()) {
      buf[0] = 1;
    }
    if (bpf_map_update_elem(fd_, key.data(), buf.data(), BPF_ANY) != 0) {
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

  auto Read() const
      -> std::expected<std::vector<TableRow>, std::string> override {
    std::vector<TableRow> out;
    TableKey key(key_size_, 0);
    TableKey next(key_size_, 0);
    std::vector<uint8_t> value(std::max<uint32_t>(value_size_, 1), 0);
    bool have = false;
    while (bpf_map_get_next_key(fd_, have ? key.data() : nullptr,
                                next.data()) == 0) {
      TableRow row{next, 0};
      if (value_size_ == sizeof(uint32_t) &&
          bpf_map_lookup_elem(fd_, next.data(), value.data()) == 0) {
        std::memcpy(&row.value, value.data(), sizeof(row.value));
      }
      out.push_back(std::move(row));
      key = next;
      have = true;
    }
    if (errno != ENOENT) {
      return std::unexpected(std::string(std::strerror(errno)));
    }
    return out;
  }

  auto ReadStamped() const
      -> std::expected<std::vector<std::pair<TableKey, uint64_t>>,
                       std::string> override {
    if (value_size_ != sizeof(uint64_t)) {
      return std::unexpected(std::format(
          "the map's values are {} bytes, not a timestamp", value_size_));
    }
    std::vector<std::pair<TableKey, uint64_t>> out;
    TableKey key(key_size_, 0);
    TableKey next(key_size_, 0);
    bool have = false;
    while (bpf_map_get_next_key(fd_, have ? key.data() : nullptr,
                                next.data()) == 0) {
      uint64_t stamp = 0;
      // An entry the LRU evicted between the two calls is skipped.
      if (bpf_map_lookup_elem(fd_, next.data(), &stamp) == 0) {
        out.emplace_back(next, stamp);
      }
      key = next;
      have = true;
    }
    if (errno != ENOENT) {
      return std::unexpected(std::string(std::strerror(errno)));
    }
    return out;
  }

  auto ReadRaw() const
      -> std::expected<
          std::vector<std::pair<TableKey, std::vector<uint8_t>>>,
          std::string> override {
    std::vector<std::pair<TableKey, std::vector<uint8_t>>> out;
    TableKey key(key_size_, 0);
    TableKey next(key_size_, 0);
    std::vector<uint8_t> value(std::max<uint32_t>(value_size_, 1), 0);
    bool have = false;
    while (bpf_map_get_next_key(fd_, have ? key.data() : nullptr,
                                next.data()) == 0) {
      // An entry the LRU evicted between the two calls is skipped.
      if (bpf_map_lookup_elem(fd_, next.data(), value.data()) == 0) {
        out.emplace_back(next, value);
      }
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
  uint32_t value_size_;
};

}  // namespace

namespace {

/// A map in memory alone (MakeMemoryTableMap).
class MemoryTableMap : public TableMap {
 public:
  auto Insert(const TableKey& key, uint32_t value)
      -> std::optional<std::string> override {
    rows_[key] = value;
    return std::nullopt;
  }
  auto Erase(const TableKey& key) -> std::optional<std::string> override {
    if (rows_.erase(key) == 0) return std::string("not present");
    return std::nullopt;
  }
  auto Read() const
      -> std::expected<std::vector<TableRow>, std::string> override {
    std::vector<TableRow> out;
    out.reserve(rows_.size());
    for (const auto& [k, v] : rows_) out.push_back(TableRow{k, v});
    return out;
  }

 private:
  std::map<TableKey, uint32_t> rows_;
};

}  // namespace

auto MakeMemoryTableMap() -> std::unique_ptr<TableMap> {
  return std::make_unique<MemoryTableMap>();
}

auto AdoptL7Tables(TableStore& store, const std::set<std::string>& names,
                   const TableRowReader& read) -> size_t {
  size_t adopted = 0;
  for (auto& [name, t] : store.tables) {
    if (!names.contains(name)) continue;
    t.l7 = true;
    if (t.map != nullptr || t.spec.learned) continue;
    auto rows = read(t.spec);
    if (!rows) {
      spdlog::error("table '{}': f-l7 reads it, and its file cannot be "
                    "read ({}); writes to it are refused until the next "
                    "load",
                    name, rows.error());
      continue;
    }
    auto map = MakeMemoryTableMap();
    for (const auto& r : *rows) {
      const auto key = CanonicalTableKey(t.spec, r.key);
      const uint32_t value = t.spec.valued ? r.value : 0;
      map->Insert(key, value);
      t.entries[key] = value;
    }
    t.map = std::move(map);
    ++adopted;
  }
  return adopted;
}

auto AdoptL7Tables(TableStore& store, const std::set<std::string>& names)
    -> size_t {
  return AdoptL7Tables(
      store, names,
      [](const TableSpec& spec)
          -> std::expected<std::vector<TableRow>, std::string> {
        auto rows = ReadTableRows(spec);
        if (!rows) return std::unexpected(rows.error().message);
        return *rows;
      });
}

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

namespace {

/// Decode the object form every table verb shares.
auto RequestFromJson(const json& j)
    -> std::expected<TableRequest, std::string> {
  if (!j.is_object() || !j.contains("table") || !j["table"].is_string() ||
      j["table"].get<std::string>().empty()) {
    return std::unexpected(std::string("table request names no table"));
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
  }
  return req;
}

}  // namespace

auto ParseTableRequest(std::string_view payload, bool need_entries)
    -> std::expected<TableRequest, std::string> {
  json j;
  try {
    j = json::parse(payload);
  } catch (const std::exception& e) {
    return std::unexpected(
        std::format("table request is not JSON: {}", e.what()));
  }
  auto req = RequestFromJson(j);
  if (req && need_entries && !j.contains("entries")) {
    return std::unexpected(std::string("table request has no 'entries'"));
  }
  return req;
}

auto ParseTableBatch(std::string_view payload)
    -> std::expected<std::vector<TableBatchOp>, std::string> {
  json j;
  try {
    j = json::parse(payload);
  } catch (const std::exception& e) {
    return std::unexpected(
        std::format("table batch is not JSON: {}", e.what()));
  }
  if (!j.is_object() || !j.contains("ops") || !j["ops"].is_array()) {
    return std::unexpected(
        std::string("table batch needs 'ops', a list of operations"));
  }
  std::vector<TableBatchOp> out;
  for (size_t i = 0; i < j["ops"].size(); ++i) {
    const auto& o = j["ops"][i];
    if (!o.is_object() || !o.contains("op") || !o["op"].is_string()) {
      return std::unexpected(
          std::format("table batch op {} names no 'op'", i + 1));
    }
    TableBatchOp op;
    op.op = o["op"].get<std::string>();
    if (op.op != "add" && op.op != "del" && op.op != "replace") {
      return std::unexpected(std::format(
          "table batch op {}: '{}' is not add, del or replace", i + 1,
          op.op));
    }
    auto req = RequestFromJson(o);
    if (!req) {
      return std::unexpected(
          std::format("table batch op {}: {}", i + 1, req.error()));
    }
    if (op.op != "replace" && !o.contains("entries")) {
      return std::unexpected(
          std::format("table batch op {} has no 'entries'", i + 1));
    }
    op.req = std::move(*req);
    out.push_back(std::move(op));
  }
  return out;
}

auto BuildTableStore(
    const std::vector<TableSpec>& specs,
    const std::map<std::string, std::string>& aliases,
    const std::map<std::string, int>& fds, int64_t now_s,
    const std::function<std::unique_ptr<TableMap>(int)>& make_map,
    const std::function<std::unique_ptr<SvcLbMap>(int)>& make_lb)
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
      if (auto rows = t.map->Read()) {
        for (const auto& r : *rows) {
          t.entries[CanonicalTableKey(spec, r.key)] =
              spec.valued ? r.value : 0;
        }
      } else {
        spdlog::error("table '{}': cannot read map {} back ({}); writes "
                      "to it are refused until the next load",
                      spec.name, spec.map_name, rows.error());
        t.map.reset();
      }
    }
    store.tables.emplace(spec.name, std::move(t));
  }
  // Services: each frontend table's selection map follows its backend
  // table. The hook runs inside the backend table's map change, so a
  // batch that writes backends before frontends has every selection in
  // place before the frontend that reads it appears.
  for (const auto& spec : specs) {
    if (spec.shape != TableKeyShape::kService || spec.lb_map.empty()) {
      continue;
    }
    auto fd = fds.find(spec.lb_map);
    auto back = store.tables.find(spec.backends);
    if (fd == fds.end() || back == store.tables.end()) continue;
    std::shared_ptr<SvcLbMap> lb = make_lb(fd->second);
    if (lb == nullptr) continue;
    back->second.on_change.push_back(
        [lb, slots = spec.slots, name = spec.name, v6 = spec.v6](
            const LiveTable& t, const std::set<uint32_t>& numbers) {
          auto r = SyncSvcLb(*lb, slots, t.entries, &numbers, v6);
          if (!r) {
            spdlog::error("services '{}': the selection of {} service(s) "
                          "could not be rewritten ({}); their new "
                          "connections reach the old backends until the "
                          "next load",
                          name, numbers.size(), r.error());
            return;
          }
          spdlog::info("services '{}': {} selection table(s) rewritten, "
                       "{} removed",
                       name, r->written, r->erased);
        });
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

  auto want = t.entries;
  for (const auto& [k, v] : *parsed) want[k] = v;
  const auto d = DiffTo(t, want);
  if (t.entries.size() + d.adds.size() > t.spec.max_entries) {
    return Refuse(*name, "add",
                  OverCapacity(t, t.entries.size() + d.adds.size(),
                               d.adds.size()));
  }
  // `unchanged` counts the requested entries that were already there
  // as given, not the rest of the table.
  const size_t present = parsed->size() - d.adds.size() - d.updates.size();
  if (d.Empty()) {
    return WriteReply(t, "add", {}, present, ElapsedUs(start));
  }
  auto j = Commit(store, t, "add", want, d, /*persist=*/true, start);
  if (!j.contains("error")) j["unchanged"] = present;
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
  auto keys = ParseKeys(t, req.entries);
  if (!keys) return Refuse(*name, "del", keys.error());

  auto want = t.entries;
  json absent = json::array();
  size_t not_present = 0;
  std::set<TableKey> seen;
  for (const auto& k : *keys) {
    if (!seen.insert(k).second) continue;
    if (want.erase(k) == 0) {
      not_present++;
      if (absent.size() < kTableEchoMax) {
        absent.push_back(FormatTableKey(t.spec, k));
      }
    }
  }
  const auto d = DiffTo(t, want);
  json j;
  if (d.Empty()) {
    j = WriteReply(t, "del", {}, 0, ElapsedUs(start));
  } else {
    j = Commit(store, t, "del", want, d, /*persist=*/true, start);
    if (j.contains("error")) return j;
    j["unchanged"] = 0;
  }
  if (not_present > 0 || d.Empty()) {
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
  auto feed = ReadTableRows(t.spec);
  if (!feed) return Refuse(*name, "reload", feed.error().message);
  EntrySet want;
  for (const auto& r : *feed) want[r.key] = r.value;
  return Converge(store, t, "reload", want, req.force,
                  /*persist=*/false, start);
}

auto TableBatch(TableStore& store, const std::vector<TableBatchOp>& ops)
    -> json {
  const auto start = std::chrono::steady_clock::now();
  if (ops.empty()) return Refuse("", "batch", "the batch holds no ops");

  // Every table the batch touches, in the order the ops first name it,
  // with what it will hold once every op has been applied.
  std::vector<std::string> order;
  std::map<std::string, EntrySet> work;
  for (size_t i = 0; i < ops.size(); ++i) {
    const auto& op = ops[i];
    auto fail = [&](const std::string& table, const std::string& why) {
      return Refuse(table, "batch", std::format(
          "op {} ({} {}): {}. Nothing in the batch was written", i + 1,
          op.op, op.req.table, why));
    };
    auto name = Resolve(store, op.req.table);
    if (!name) return fail(op.req.table, name.error());
    const auto& t = store.tables.at(*name);
    if (auto why = NotWritable(t)) return fail(*name, *why);
    if (!work.contains(*name)) {
      order.push_back(*name);
      work.emplace(*name, t.entries);
    }
    auto& w = work.at(*name);
    if (op.op == "del") {
      auto keys = ParseKeys(t, op.req.entries);
      if (!keys) return fail(*name, keys.error());
      for (const auto& k : *keys) w.erase(k);
      continue;
    }
    auto parsed = ParseAll(t, op.req.entries);
    if (!parsed) return fail(*name, parsed.error());
    if (op.op == "add") {
      if (parsed->empty()) return fail(*name, "no entries to add");
      for (const auto& [k, v] : *parsed) w[k] = v;
    } else {
      size_t removing = 0;
      for (const auto& [k, _] : w) removing += parsed->contains(k) ? 0 : 1;
      if (!op.req.force) {
        if (auto why = BelowFloor(*name, w.size(), removing,
                                  parsed->size())) {
          return fail(*name, *why);
        }
      }
      w = *parsed;
    }
    if (w.size() > t.spec.max_entries) {
      size_t fresh = 0;
      for (const auto& [k, _] : w) fresh += t.entries.contains(k) ? 0 : 1;
      return fail(*name, OverCapacity(t, w.size(), fresh));
    }
  }

  // The file of every table that changes, written once, before any map.
  std::map<std::string, Diff> diffs;
  std::map<std::string, EntrySet> before;
  std::vector<std::string> persisted;
  int64_t persist_us = 0;
  auto restore_files = [&]() {
    for (const auto& n : persisted) {
      if (auto back = Persist(store, store.tables.at(n), before.at(n))) {
        spdlog::error("table '{}': could not restore {} ({})", n,
                      store.tables.at(n).spec.source, *back);
      }
    }
  };
  for (const auto& n : order) {
    auto& t = store.tables.at(n);
    auto d = DiffTo(t, work.at(n));
    if (d.Empty()) continue;
    before.emplace(n, t.entries);
    int64_t us = 0;
    if (auto err = Persist(store, t, work.at(n), &us)) {
      restore_files();
      return Refuse(n, "batch", std::format(
          "table '{}': could not write {} ({}). Nothing in the batch was "
          "changed",
          n, t.spec.source, *err));
    }
    persist_us += us;
    persisted.push_back(n);
    diffs.emplace(n, std::move(d));
  }

  // Then the maps, in op order.
  std::vector<std::string> applied;
  std::map<std::string, DiffText> texts;
  for (const auto& n : order) {
    if (!diffs.contains(n)) continue;
    auto& t = store.tables.at(n);
    texts.emplace(n, Describe(t, diffs.at(n)));
    if (auto err = ApplyDiff(t, diffs.at(n))) {
      for (auto it = applied.rbegin(); it != applied.rend(); ++it) {
        auto& done = store.tables.at(*it);
        if (auto back = ApplyDiff(done, DiffTo(done, before.at(*it)))) {
          spdlog::error("table '{}': could not undo its part of a refused "
                        "batch ({}); the map and the mirror may disagree "
                        "until the next load",
                        *it, *back);
        }
      }
      restore_files();
      return Refuse(n, "batch", std::format(
          "table '{}': the kernel refused the update ({}). Every change "
          "in the batch was undone",
          n, *err));
    }
    applied.push_back(n);
  }

  const auto us = ElapsedUs(start);
  json tables = json::array();
  for (const auto& n : order) {
    auto& t = store.tables.at(n);
    if (!diffs.contains(n)) {
      tables.push_back(WriteReply(t, "batch", {}, work.at(n).size(), 0));
      continue;
    }
    Audit(store, t, "batch", texts.at(n), us);
    tables.push_back(
        WriteReply(t, "batch", texts.at(n), diffs.at(n).unchanged, us));
  }
  return json{{"ok", true},
              {"op", "batch"},
              {"ops", ops.size()},
              {"tables", tables},
              {"elapsed_us", us},
              {"persist_us", persist_us}};
}

namespace {

auto MonoNowNs(const TableStore& store) -> uint64_t {
  if (store.mono_ns) return store.mono_ns();
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000ULL +
         static_cast<uint64_t>(ts.tv_nsec);
}

/// A learned table's live entries into `row`: `entries` (the addresses,
/// as every other table's are listed), `remembered` (each with its age
/// and the seconds its ttl has left) and `expired` (still in the map,
/// read as absent by the datapath until the LRU reclaims them). The
/// mirror is not consulted: the datapath is this table's writer.
auto ListLearned(const TableStore& store, const LiveTable& t, json& row)
    -> void {
  auto rows = t.map->ReadStamped();
  if (!rows) {
    row["entries_error"] = rows.error();
    return;
  }
  const uint64_t now = MonoNowNs(store);
  const uint64_t ttl_ns = uint64_t{t.spec.ttl_s} * 1'000'000'000ULL;
  // The longest-remembered first: the order a ban was put in.
  std::sort(rows->begin(), rows->end(),
            [](const auto& a, const auto& b) { return a.second < b.second; });
  json entries = json::array();
  json remembered = json::array();
  size_t expired = 0;
  for (const auto& [key, stamp] : *rows) {
    const uint64_t age = now > stamp ? now - stamp : 0;
    // The datapath's own test (`fwl_tbl_<id>_v4`): older than the ttl
    // reads as a miss.
    if (age > ttl_ns) {
      expired++;
      continue;
    }
    if (entries.size() >= kTableListMax) {
      row["truncated"] = true;
      continue;
    }
    const auto text = FormatLearnedKey(t.spec, key);
    entries.push_back(text);
    remembered.push_back({{"entry", text},
                          {"age_s", age / 1'000'000'000ULL},
                          {"expires_in_s",
                           (ttl_ns - age + 999'999'999ULL) / 1'000'000'000ULL}});
  }
  row["entries"] = entries;
  row["remembered"] = remembered;
  row["live"] = remembered.size();
  row["expired"] = expired;
}

/// A DNS-observed table's entries into `row`: `entries` (each key with
/// its name class, `<key>=<class>`), `remembered` (each with the seconds
/// its answer has left, as a learned table's are listed), `live` and
/// `expired` (still in the map, read as a miss by the datapath, and the
/// first the LRU reclaims). Soonest to expire first.
auto ListDns(const TableStore& store, const LiveTable& t, json& row)
    -> void {
  auto entries = ReadDnsEntries(t);
  if (!entries) {
    row["entries_error"] = entries.error();
    return;
  }
  const uint64_t now = MonoNowNs(store);
  std::sort(entries->begin(), entries->end(),
            [](const auto& a, const auto& b) {
              return a.expires_ns < b.expires_ns;
            });
  json texts = json::array();
  json remembered = json::array();
  const auto fill = CountDnsFill(*entries, now);
  for (const auto& e : *entries) {
    if (now >= e.expires_ns) continue;
    if (texts.size() >= kTableListMax) {
      row["truncated"] = true;
      continue;
    }
    const auto text = std::format("{}={}", e.key, e.name_class);
    texts.push_back(text);
    remembered.push_back(
        {{"entry", text},
         {"class", e.name_class},
         {"expires_in_s",
          (e.expires_ns - now + 999'999'999ULL) / 1'000'000'000ULL}});
  }
  row["entries"] = texts;
  row["remembered"] = remembered;
  row["live"] = fill.live;
  row["expired"] = fill.expired;
  row["key"] = t.spec.dns_client ? "client" : "endpoint";
}

}  // namespace

auto FormatLearnedKey(const TableSpec& spec, const TableKey& key)
    -> std::string {
  uint8_t addr[16] = {};
  if (!spec.v6) {
    if (key.size() != 4) return "?";
    uint32_t host = 0;
    std::memcpy(&host, key.data(), 4);
    const uint32_t net = htonl(host);
    std::memcpy(addr, &net, 4);
  } else {
    if (key.size() != 16) return "?";
    for (int half = 0; half < 2; ++half) {
      uint64_t host = 0;
      std::memcpy(&host, key.data() + 8 * half, 8);
      const uint64_t net = htobe64(host);
      std::memcpy(addr + 8 * half, &net, 8);
    }
  }
  char buf[INET6_ADDRSTRLEN] = {};
  inet_ntop(spec.v6 ? AF_INET6 : AF_INET, addr, buf, sizeof(buf));
  return buf;
}

auto ParseLearnedKey(std::string_view text, const TableSpec& spec)
    -> std::expected<TableKey, std::string> {
  // One parse of an address and its family's words: the fed tables'.
  TableSpec fed = spec;
  fed.learned = false;
  fed.shape = TableKeyShape::kAddress;
  auto net = ParseTableKey(text, fed);
  if (!net) return std::unexpected(net.error());
  TableKey key(net->size(), 0);
  if (!spec.v6) {
    uint32_t be = 0;
    std::memcpy(&be, net->data(), 4);
    const uint32_t host = ntohl(be);
    std::memcpy(key.data(), &host, 4);
  } else {
    for (int half = 0; half < 2; ++half) {
      uint64_t be = 0;
      std::memcpy(&be, net->data() + 8 * half, 8);
      const uint64_t host = be64toh(be);
      std::memcpy(key.data() + 8 * half, &host, 8);
    }
  }
  return key;
}

auto TableForget(TableStore& store, const TableRequest& req) -> json {
  const auto start = std::chrono::steady_clock::now();
  auto name = Resolve(store, req.table);
  if (!name) return Refuse(req.table, "forget", name.error());
  auto& t = store.tables.at(*name);
  if (!t.spec.learned) {
    return Refuse(*name, "forget", std::format(
        "table '{}' is not written by the policy's rules, so it has "
        "nothing remembered to forget; `table del {}` removes its entries",
        *name, *name));
  }
  if (t.spec.shape != TableKeyShape::kAddress) {
    return Refuse(*name, "forget", std::format(
        "table '{}' is kind = {}: only a table of remembered addresses "
        "can be told to forget",
        *name, TableKindName(t.spec)));
  }
  if (t.map == nullptr) {
    return Refuse(*name, "forget", std::format(
        "table '{}' is declared but no rule matches against it, so the "
        "running policy has no map for it",
        *name));
  }
  if (req.entries.empty()) {
    return Refuse(*name, "forget", "no entries to forget");
  }
  // Every entry parsed before any is deleted: all or none, as the other
  // verbs are, for what the request says.
  std::vector<std::pair<std::string, TableKey>> keys;
  for (size_t i = 0; i < req.entries.size(); ++i) {
    auto key = ParseLearnedKey(Trim(req.entries[i]), t.spec);
    if (!key) {
      return Refuse(*name, "forget", std::format(
          "entry {} ('{}'): {}. Nothing was forgotten", i + 1,
          req.entries[i], key.error()));
    }
    keys.emplace_back(FormatLearnedKey(t.spec, *key), std::move(*key));
  }
  auto held = t.map->ReadStamped();
  std::set<TableKey> present;
  if (held) {
    const uint64_t now = MonoNowNs(store);
    const uint64_t ttl_ns = uint64_t{t.spec.ttl_s} * 1'000'000'000ULL;
    for (const auto& [k, stamp] : *held) {
      if (now <= stamp || now - stamp <= ttl_ns) present.insert(k);
    }
  }
  std::vector<std::string> removed;
  std::vector<std::string> absent;
  for (const auto& [text, key] : keys) {
    // An expired entry is deleted too, but it was not a ban any more.
    const bool live = present.contains(key);
    if (auto err = t.map->Erase(key); err && live) {
      return Refuse(*name, "forget", std::format(
          "the kernel refused to delete {} ({}); {} entr{} before it "
          "were forgotten",
          text, *err, removed.size(), removed.size() == 1 ? "y" : "ies"));
    }
    (live ? removed : absent).push_back(text);
  }
  const auto us = ElapsedUs(start);
  t.last_write_s = store.now ? store.now() : WallNowS();
  t.last_op = "forget";
  spdlog::info(
      "table audit: op=forget table={} result=ok removed={} not_present={} "
      "-[{}] elapsed_us={}",
      t.spec.name, removed.size(), absent.size(), EchoLog(removed), us);
  json j = {{"ok", true},
            {"op", "forget"},
            {"table", t.spec.name},
            {"added", 0},
            {"updated", 0},
            {"removed", removed.size()},
            {"unchanged", 0},
            {"max", t.spec.max_entries},
            {"elapsed_us", us}};
  if (held) j["count"] = present.size() - removed.size();
  if (!removed.empty()) j["removed_entries"] = Echo(removed);
  if (!absent.empty()) {
    j["not_present"] = absent.size();
    j["not_present_entries"] = Echo(absent);
  }
  return j;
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
    for (const auto& [k, v] : t.entries) {
      if (entries.size() >= kTableListMax) {
        row["truncated"] = true;
        break;
      }
      entries.push_back(FormatTableRow(t.spec, {k, v}));
    }
    row["entries"] = entries;
  } else if (t.spec.shape == TableKeyShape::kAddress && t.map != nullptr) {
    ListLearned(store, t, row);
  } else if (t.spec.shape == TableKeyShape::kDns && t.map != nullptr) {
    ListDns(store, t, row);
  }
  return row;
}

auto ReadDnsEntries(const LiveTable& t)
    -> std::expected<std::vector<DnsEntry>, std::string> {
  if (t.map == nullptr) return std::vector<DnsEntry>{};
  auto raw = t.map->ReadRaw();
  if (!raw) return std::unexpected(raw.error());
  std::vector<DnsEntry> out;
  out.reserve(raw->size());
  for (const auto& [key, value] : *raw) {
    // {__u64 expires; __u32 class; __u32 pad}.
    if (value.size() < 12) {
      return std::unexpected(std::format(
          "the map's values are {} bytes, not a DNS answer's 16",
          value.size()));
    }
    DnsEntry e;
    e.key = FormatTableKey(t.spec, key);
    std::memcpy(&e.expires_ns, value.data(), 8);
    std::memcpy(&e.name_class, value.data() + 8, 4);
    out.push_back(std::move(e));
  }
  return out;
}

auto CountDnsFill(const std::vector<DnsEntry>& entries, uint64_t now_ns)
    -> DnsFill {
  DnsFill fill;
  for (const auto& e : entries) {
    // The datapath's own test: `now >= expires` reads as a miss.
    (now_ns >= e.expires_ns ? fill.expired : fill.live)++;
  }
  return fill;
}

auto CheckDnsFill(TableStore& store, uint64_t now_ns)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (auto& [name, t] : store.tables) {
    if (t.spec.shape != TableKeyShape::kDns || t.map == nullptr ||
        t.spec.max_entries == 0) {
      continue;
    }
    auto entries = ReadDnsEntries(t);
    if (!entries) continue;
    const auto fill = CountDnsFill(*entries, now_ns);
    const uint64_t max = t.spec.max_entries;
    if (!t.dns_near_full && fill.live * 10 >= max * 9) {
      t.dns_near_full = true;
      out.push_back(std::format(
          "table '{}' holds {} DNS answers that still last, of its max "
          "{}: the map now evicts the least recently used, answers a "
          "client may still be decided by among them, and a client "
          "whose answer was evicted is decided as if it had not asked. "
          "Raise the table's max",
          name, fill.live, max));
    } else if (t.dns_near_full && fill.live * 4 < max * 3) {
      t.dns_near_full = false;
      out.push_back(std::format(
          "table '{}' holds {} DNS answers that still last, of its max "
          "{}: below three quarters again",
          name, fill.live, max));
    }
  }
  return out;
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
