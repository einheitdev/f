/// @file tables.h
/// @brief Runtime writes to a running bundle's tables (TABLES.md).
///
/// A `table` is a named set whose contents change without recompiling
/// the policy. The load path fills each one from its `source` file;
/// this is the other half, the write path a running box takes when an
/// operator types `table add badhosts 203.0.113.7` or a feeder pushes
/// a fresh list.
///
/// **One writer.** Everything here is called by `fd`, from its control
/// loop, and nothing else in the tree writes a table map. The pins are
/// root-only and stay that way: going through the socket costs a
/// syscall per batch and buys one writer to reason about, an audit
/// line per write, a place to enforce capacity and a place to refuse.
///
/// **Disk-authoritative, written through.** TABLES.md decides that the
/// table's real contents are a file and the kernel map is a cache. A
/// runtime write keeps that true instead of quietly switching models:
/// the new contents are written to `source` (atomically, and fsynced)
/// BEFORE the map changes. So a reload, an `fd` restart and a reboot
/// all reconcile the map against a file that already holds every
/// runtime write, and none of them needs a journal, a registry or any
/// machinery the load path does not already have. A write that cannot
/// reach the file changes nothing.
///
/// **Only a table the policy says is writable.** `writable = true` in
/// the declaration, carried in the manifest. A feed maintained by
/// configuration management must not be rewritten by the daemon, and
/// which tables another process may change has to be visible to
/// whoever reviews the policy.
///
/// **Diff, never clear-and-refill; refuse, never evict.** A blocklist
/// that is briefly empty is an open firewall, and one that silently
/// dropped entries to make room for new ones fails open exactly where
/// it was meant to hold.

#ifndef INCLUDE_F_TABLES_H_
#define INCLUDE_F_TABLES_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/bpf_loader.h"
#include "f/services.h"

namespace f {

/// Parse one entry as an operator or a feeder writes it.
///
/// Accepts `addr/len` and a bare `addr` (a host: /32 or /128). Host
/// bits below the prefix length are cleared, so `10.0.0.5/24` and
/// `10.0.0.0/24` are one entry, which is what the kernel's trie
/// considers them. Fails with a sentence naming the entry and the kind
/// when the family is wrong, the address does not parse, or the length
/// is out of range: the map cannot hold it, and a blocklist entry that
/// was silently dropped is a hole.
auto ParseTableEntry(std::string_view text, bool v6)
    -> std::expected<GeoipTrieEntry, std::string>;

/// The canonical text of an entry: `addr/len`, host bits cleared.
auto FormatTableEntry(const GeoipTrieEntry& e) -> std::string;

/// `e` with every bit below its prefix length cleared.
auto CanonicalPrefix(const GeoipTrieEntry& e) -> GeoipTrieEntry;

/// The policy's word for a table's kind: cidr4, cidr6, ipv4, ipv6,
/// ident or port.
auto TableKindName(const TableSpec& spec) -> std::string;

/// The kernel key size of a table of `spec`'s kind, in bytes.
auto TableKeySize(const TableSpec& spec) -> uint32_t;

/// Parse a key as the table's kind holds it, with no value.
///
/// A prefix kind takes what ParseTableEntry takes. An address kind
/// takes one address (a host-length prefix is accepted, a shorter one
/// refused: the hash has no prefix length). `ident` takes a u32 and
/// `port` a u16, decimal or 0x hex. Fails with a sentence naming the
/// text and the kind.
auto ParseTableKey(std::string_view text, const TableSpec& spec)
    -> std::expected<TableKey, std::string>;

/// Parse one entry -- `<key>`, or for a value table `<key>=<identity>`
/// or `<key> <identity>` -- for the table `spec` declares.
///
/// A value table refuses an entry with no identity, and identity 0:
/// that is what a miss reads, so an entry mapping to it would be a
/// delete spelled as an insert. A set refuses an entry that carries
/// one.
auto ParseTableRow(std::string_view text, const TableSpec& spec)
    -> std::expected<TableRow, std::string>;

/// The canonical text of a key: `addr/len` for a prefix, the bare
/// address for an address hash, decimal for an identity or a port.
auto FormatTableKey(const TableSpec& spec, const TableKey& key)
    -> std::string;

/// The canonical text of a value: the identity, or a frontend's
/// service number with `+affinity` when bit 31 is set.
auto FormatTableValue(const TableSpec& spec, uint32_t value) -> std::string;

/// The value type a valued table declares, as fwl spells it: "ident",
/// "ipv4" or "service". Empty for a set.
auto TableValueName(const TableSpec& spec) -> std::string;

/// The canonical text of an entry as the verbs echo it: the key, then
/// `=<identity>` for a value table.
auto FormatTableRow(const TableSpec& spec, const TableRow& row)
    -> std::string;

/// `key` as the map holds it canonically: host bits cleared for a
/// prefix, unchanged for every other kind.
auto CanonicalTableKey(const TableSpec& spec, const TableKey& key)
    -> TableKey;

/// The map behind one table, as the write path needs it.
///
/// An interface so the write path is testable without bpffs or root.
/// The real one is `MakeBpfTableMap`; the tests hold a fake that can be
/// told to fail on the Nth write, which is the only way to reach the
/// rollback paths.
class TableMap {
 public:
  virtual ~TableMap() = default;
  /// Insert `key`, or change the value of a present `key` in place (one
  /// BPF_ANY update: the datapath sees the old value or the new, never
  /// a gap). `value` is the identity of a value table and ignored for a
  /// set. A message on failure.
  virtual auto Insert(const TableKey& key, uint32_t value)
      -> std::optional<std::string> = 0;
  /// Remove `key`. A message on failure, including "not present".
  virtual auto Erase(const TableKey& key) -> std::optional<std::string> = 0;
  /// Every entry the map holds now, read from the map. A set's values
  /// read as 0.
  virtual auto Read() const
      -> std::expected<std::vector<TableRow>, std::string> = 0;
  /// Every key with the 8-byte value a learned table keeps beside it:
  /// the CLOCK_MONOTONIC nanoseconds of the `remember` that last wrote
  /// it (`bpf_ktime_get_ns`, fwl's emitter `_emit_exact_table`). A map
  /// whose values are not 8 bytes says so.
  virtual auto ReadStamped() const
      -> std::expected<std::vector<std::pair<TableKey, uint64_t>>,
                       std::string> {
    return std::unexpected(std::string("the map keeps no timestamps"));
  }
  /// Every key with its value's bytes as the map holds them: what a
  /// DNS-observed table keeps ({__u64 expires; __u32 class; __u32 pad},
  /// docs/FWL_V04_SPEC.md § DNS-observed tables). A map with no kernel
  /// map behind it says so.
  virtual auto ReadRaw() const
      -> std::expected<
          std::vector<std::pair<TableKey, std::vector<uint8_t>>>,
          std::string> {
    return std::unexpected(std::string("the map has no kernel values"));
  }
};

/// A TableMap over a loaded map's fd. The fd is borrowed: the bundle's
/// object owns it, and the TableStore is rebuilt whenever the bundle
/// changes, so a store never outlives the fds it points at.
auto MakeBpfTableMap(int map_fd) -> std::unique_ptr<TableMap>;

/// A TableMap with no kernel map behind it, holding what is written in
/// memory: the map of a table only f-l7 reads (`tls.sni in <t>`), which
/// no loaded object declares and which takes runtime writes all the
/// same, its file the source of truth as for every other table.
auto MakeMemoryTableMap() -> std::unique_ptr<TableMap>;

/// Write `lines` to `path` atomically: a temporary file in the same
/// directory, fsynced, renamed over `path`, then the directory fsynced.
/// A reader sees the old file or the new one and never a torn one, and
/// once this returns the new one survives a power cut. `header` is
/// written first as `#` comment lines. A message on failure, in which
/// case `path` is untouched.
auto WriteTableFile(const std::string& path, const std::string& header,
                    const std::vector<std::string>& lines)
    -> std::optional<std::string>;

/// One table of the running bundle, as the write path sees it.
struct LiveTable {
  TableSpec spec;
  /// Null when no loaded object declares the map (the table is
  /// declared but no rule reads it). Such a table cannot be written:
  /// there is nothing a write could change.
  std::unique_ptr<TableMap> map;
  /// What the map holds: canonical key bytes -> value (the identity of
  /// a value table, 0 for a set). Read from the map when the store is
  /// attached and maintained by every write after that; `fd` is the
  /// only writer, so it stays exact, and it is what makes a capacity
  /// check O(log n) rather than a map scan.
  std::map<TableKey, uint32_t> entries;
  /// f-l7 reads it (the running bundle's `l7.json` names it): fwd
  /// tells f-l7 of every runtime write to it (f/l7_host.h).
  bool l7 = false;
  /// For a table f-l7 reads: the keys runtime writes have changed
  /// since fwd last told f-l7 (`TakeL7Changes`, f/l7_tables.h), what
  /// it sends as a table delta rather than the whole file.
  std::set<TableKey> l7_touched;
  /// Runtime writes since this bundle was loaded. Non-zero is the
  /// state TABLES.md says `show policy` must be able to name: the
  /// policy text matches and the box enforces something else, because
  /// a table changed underneath it.
  uint64_t writes_since_load = 0;
  /// Wall-clock seconds of the load and of the last runtime write.
  int64_t loaded_at_s = 0;
  int64_t last_write_s = 0;
  /// "add", "del", "replace", "reload" or "batch"; empty until the
  /// first write.
  std::string last_op;
  /// Services: called after every change to this table's map with the
  /// table as it now stands and the service numbers the change touched
  /// -- how a backend table keeps the selection maps derived from it
  /// (f/services.h) in step. Empty for every other table.
  std::vector<std::function<void(const LiveTable&,
                                 const std::set<uint32_t>&)>>
      on_change;
  /// A DNS-observed table: whether its live answers were last seen
  /// near its capacity (CheckDnsFill), so the warning is said once per
  /// crossing and not every check.
  bool dns_near_full = false;
};

/// One DNS-observed entry, decoded: the key as `table list` spells it
/// (`<ifindex>/<address>` for an endpoint's, `<client> <address>` for a
/// client's), its name class and when its answer runs out.
struct DnsEntry {
  std::string key;
  uint32_t name_class = 0;
  uint64_t expires_ns = 0;
};

/// The entries of a DNS-observed table's map, decoded (`ReadRaw`).
auto ReadDnsEntries(const LiveTable& t)
    -> std::expected<std::vector<DnsEntry>, std::string>;

/// How full a DNS-observed table is at `now_ns` (CLOCK_MONOTONIC, the
/// datapath's clock): answers that still last, and entries past their
/// answer, which the datapath reads as a miss and the LRU reclaims
/// first.
struct DnsFill {
  size_t live = 0;
  size_t expired = 0;
};

auto CountDnsFill(const std::vector<DnsEntry>& entries, uint64_t now_ns)
    -> DnsFill;

/// One entry as its table's file has it: the key, and the value after
/// a space where the table has values.
auto FormatTableLine(const TableSpec& spec, const TableKey& key,
                     uint32_t value) -> std::string;

/// The tables of the running bundle, by full name.
struct TableStore {
  std::map<std::string, LiveTable> tables;
  /// alias -> the table it names. A write through an alias writes the
  /// table, and every reply names the table, never the alias.
  std::map<std::string, std::string> aliases;
  /// How a write reaches the file. Defaults to WriteTableFile; the
  /// tests inject a failing one.
  std::function<std::optional<std::string>(
      const std::string&, const std::string&,
      const std::vector<std::string>&)>
      persist = WriteTableFile;
  /// Wall-clock seconds. Injected so a test can pin it.
  std::function<int64_t()> now;
  /// CLOCK_MONOTONIC nanoseconds, the datapath's clock: what a learned
  /// entry's age is measured against. Injected so a test can pin it.
  std::function<uint64_t()> mono_ns;
};

/// One table write request, decoded from the control payload.
///
/// The payload is JSON: `{"table": "<name>", "entries": [...],
/// "force": false}`. JSON rather than a delimited string because an
/// entry list is the one payload in the protocol with no natural
/// separator that cannot also appear in it, and a feeder is a program
/// that should not have to quote anything.
struct TableRequest {
  std::string table;
  std::vector<std::string> entries;
  /// Override the suspicious-update floor on `replace` and `reload`.
  bool force = false;
};

/// Decode a control payload. `need_entries` is false for the verbs that
/// carry only a name.
auto ParseTableRequest(std::string_view payload, bool need_entries)
    -> std::expected<TableRequest, std::string>;

/// The floor on a bulk update: refuse one that would remove more than
/// half of a table of at least this many entries, or that would empty
/// a non-empty table, unless `force`. A feeder whose query failed or
/// whose credential expired returns zero rows with a 200, and the safe
/// reading of "the blocklist is now empty" is "the feeder is broken".
inline constexpr size_t kReplaceFloorMinEntries = 8;

/// Most entries a reply echoes back by name; the counts are always
/// complete.
inline constexpr size_t kTableEchoMax = 64;

/// Most entries `table list <name>` returns; beyond this the reply is
/// marked truncated. Same reason as the conntrack dump cap: an
/// unbounded answer blocks the single-threaded control loop.
inline constexpr size_t kTableListMax = 4096;

/// Build the store for a freshly loaded bundle. `fds` maps a table's
/// map name to the loaded map's fd; a map absent from it is a table no
/// object declares. Each table's mirror is read from its map, so it
/// reports what the kernel holds rather than what the loader meant to
/// write. `make_map` is injected for the tests.
///
/// Services: a frontend table's selection map (`lb_map`) is found in
/// `fds` too, and its backend table is given an `on_change` hook that
/// rederives the selection of every service number a write touches
/// (f/services.h). `make_lb` is injected for the tests.
auto BuildTableStore(
    const std::vector<TableSpec>& specs,
    const std::map<std::string, std::string>& aliases,
    const std::map<std::string, int>& fds, int64_t now_s,
    const std::function<std::unique_ptr<TableMap>(int)>& make_map =
        MakeBpfTableMap,
    const std::function<std::unique_ptr<SvcLbMap>(int)>& make_lb =
        MakeBpfSvcLbMap) -> TableStore;

/// The entries of a table's file, as `ReadTableRows` reads them.
using TableRowReader =
    std::function<std::expected<std::vector<TableRow>, std::string>(
        const TableSpec&)>;

/// Marks the tables f-l7 reads (`names`, from the running bundle's
/// `l7.json`), and gives each that has no map (no loaded object reads
/// it: a name table) a memory one filled from its file by `read`, so
/// it takes runtime writes like any table. A learned table is left
/// alone, and so is one whose file cannot be read (its writes are
/// refused, as for any table without a map). Returns how many were
/// given a map.
auto AdoptL7Tables(TableStore& store, const std::set<std::string>& names,
                   const TableRowReader& read) -> size_t;

/// The same, reading each file with `ReadTableRows`.
auto AdoptL7Tables(TableStore& store, const std::set<std::string>& names)
    -> size_t;

/// `table add <name> <entry>...`: insert every entry, or none.
///
/// All entries are parsed before anything changes; one bad entry
/// refuses the whole request. An entry already present is not an
/// error (an agent re-sending its state must be able to), and is
/// reported. In a value table a present key with a different identity
/// is UPDATED in place -- a pod relabelled, an address reassigned --
/// and counted apart from the adds; it takes no new room. A request
/// that would take the table past `max` is refused whole, naming the
/// capacity and how many did not fit.
///
/// Every reply is a JSON object; a refusal carries `error`, which the
/// CLI turns into a non-zero exit.
auto TableAdd(TableStore& store, const TableRequest& req)
    -> nlohmann::json;

/// `table del <name> <key>...`: remove every entry, or none. An entry
/// that is not present is reported, not refused. Entries are named by
/// key; an identity on a `del` is refused rather than guessed at.
auto TableDel(TableStore& store, const TableRequest& req)
    -> nlohmann::json;

/// `table replace <name> <entry>...`: make the table hold exactly the
/// given entries, by diff. Adds land before deletes, so the datapath
/// sees a superset of old and new and never an empty table; when the
/// union would not fit, only as many leaving entries are removed first
/// as are needed to make room. Refused below the floor unless `force`.
auto TableReplace(TableStore& store, const TableRequest& req)
    -> nlohmann::json;

/// `table reload <name>`: re-read the table's `source` now and diff the
/// map to it. The path a feeder that writes the file takes instead of
/// asking for a whole policy reload. Any fed table, writable or not.
auto TableReload(TableStore& store, const TableRequest& req)
    -> nlohmann::json;

/// One operation of a batch: a verb, a table, and its entries.
struct TableBatchOp {
  /// "add", "del" or "replace".
  std::string op;
  TableRequest req;
};

/// Decode a `table batch` payload: `{"ops": [{"op": "add", "table":
/// "...", "entries": [...], "force": false}, ...]}`.
auto ParseTableBatch(std::string_view payload)
    -> std::expected<std::vector<TableBatchOp>, std::string>;

/// `table batch`: many writes, to one table or several, in one request.
///
/// What an agent sends per burst of pod events instead of one request
/// per event. All or nothing: every op is parsed and checked against
/// the tables as the ops before it leave them, and one refusal refuses
/// the batch. Each table's file is then written ONCE with its final
/// contents (one fsync per table touched, however many ops named it),
/// and only then are the maps changed, table by table in the order the
/// ops first name them -- so an agent that lists the selector change
/// before the ipcache change never has the datapath read an identity
/// no selector knows yet. A kernel refusal undoes every map change and
/// restores every file.
auto TableBatch(TableStore& store, const std::vector<TableBatchOp>& ops)
    -> nlohmann::json;

/// `table list` (every table, no entries) or `table list <name>` (one,
/// with its entries). A learned address table's entries are the live
/// ones, read from the map, with `remembered` giving each one's age and
/// the seconds left of its ttl, and `expired` counting those the
/// datapath already reads as absent.
auto TableList(const TableStore& store, std::string_view name)
    -> nlohmann::json;

/// A learned address table's key as text. Not the fed tables' layout:
/// the datapath remembers the address as the host-order integer it
/// compares (`bpf_ntohl` of the header's), an IPv6 one as two host-order
/// u64 halves, so the bytes differ from `ParseTableKey`'s.
auto FormatLearnedKey(const TableSpec& spec, const TableKey& key)
    -> std::string;

/// The key a learned address table holds `text` under; a message when
/// `text` is not one address of the table's family.
auto ParseLearnedKey(std::string_view text, const TableSpec& spec)
    -> std::expected<TableKey, std::string>;

/// `table forget`: delete entries a learned table's rules remembered
/// (`remember ... in <table>`), from the map only -- a learned table has
/// no file. What an operator does to lift a ban before its ttl runs
/// out. An entry not there (or there but expired) is reported, not
/// refused; the next `remember` writes it again, which is the point.
auto TableForget(TableStore& store, const TableRequest& req)
    -> nlohmann::json;

/// The summary `show status` carries: how many tables, how many are
/// writable, and which have been written since the bundle was loaded.
auto TableStatus(const TableStore& store) -> nlohmann::json;

/// What to log about the DNS-observed tables' fill at `now_ns`: one
/// warning when a table's answers that still last first reach 90% of
/// its `max` (the LRU then evicts answers a client may still be
/// decided by), and one line when it falls back under 75%. Said once
/// per crossing (LiveTable::dns_near_full). A table whose map cannot be
/// read is skipped.
auto CheckDnsFill(TableStore& store, uint64_t now_ns)
    -> std::vector<std::string>;

}  // namespace f

#endif  // INCLUDE_F_TABLES_H_
