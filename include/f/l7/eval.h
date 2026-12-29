/// @file eval.h
/// @brief The verdict: a block's rules from its first L7 rule on,
/// evaluated once with a flow's L7 fields (LAYER7_REDESIGN.md § 2.4,
/// § 6; docs/FWL_V04_SPEC.md § Layer 7, "The ruleset f-l7 is given").
///
/// The rules are f-l7's own representation, which `LoadRuleset`
/// (ruleset.h) builds from the bundle's `l7.json`. The first rule whose
/// condition holds decides; its position in the zone's rules is the
/// `l7_rule` written beside ALLOW or DENY. Conditions read the flow's
/// facts and the copy event's `wire` tuple (the packet as the block's
/// rules read it, before the block's rewrites). An absent field
/// compares false whatever the comparison, `ne` included; `not` is
/// plain negation; `ends_with` is label-aligned; `in_table` asks the
/// table (`Tables`).

#ifndef INCLUDE_F_L7_EVAL_H_
#define INCLUDE_F_L7_EVAL_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "f/l7/facts.h"
#include "f/l7_abi.h"

namespace f::l7 {

/// What a comparison reads: an L7 field, or a packet field of the wire
/// tuple. `kSrcIp`/`kDstIp` are IPv4 (false on an IPv6 flow), the `6`
/// ones IPv6 (false on an IPv4 flow).
enum class Field : uint8_t {
  kTlsPresent,
  kTlsSni,
  kTlsAlpn,
  kTlsEch,
  /// `quic.version`: `v1`, `v2` or `other`, in `Expr::quic`.
  kQuicVersion,
  kHttpPresent,
  kHttpHost,
  kProto,
  kSrcPort,
  kDstPort,
  kSrcIp,
  kDstIp,
  kSrcIp6,
  kDstIp6,
  /// `pkt.cgroup in <table>`: the copy event's bit for the table
  /// (`Expr::bit`, `FlowView::cgroups`), which the park read.
  kCgroup,
};

enum class Op : uint8_t {
  /// A flag field is set (`tls.present`, `http.present`).
  kTrue,
  kEq,
  kNe,
  kLt,
  kGt,
  kLe,
  kGe,
  /// A name ends with `.suffix`, on a label boundary.
  kEndsWith,
  /// A port in ranges, an address in prefixes, a protocol in a set.
  kIn,
  /// A name, port or address covered by an entry of a table.
  kInTable,
  /// The offered ALPN protocols hold this one.
  kContains,
};

struct PortRange {
  uint16_t lo = 0;
  uint16_t hi = 0;
};

/// An address and how many of its leading bits count.
struct Prefix {
  uint8_t family = 0;
  decltype(Tuple::saddr) addr{};
  uint8_t len = 0;
};

/// A condition: a tree of `all`, `any`, `not` over comparisons.
struct Expr {
  enum class Kind : uint8_t { kAll, kAny, kNot, kCmp };
  /// `all` of nothing: true, the default rule's condition.
  Kind kind = Kind::kAll;
  std::vector<Expr> children;

  // A comparison (kCmp): `field op operand`, the operand in the member
  // its field's type uses.
  Field field = Field::kTlsPresent;
  Op op = Op::kTrue;
  /// `tls.ech`: `present` is true.
  bool flag = false;
  /// `quic.version`'s value.
  QuicVersion quic = QuicVersion::kAbsent;
  /// A name (canonical), a `.suffix`, or an ALPN protocol's bytes.
  std::string text;
  /// `in_table`, by the table's id.
  uint32_t table = 0;
  /// `pkt.cgroup`'s bit of the copy event's `cgroups`.
  uint8_t bit = 0;
  /// A port compared, or the port ranges of `in`.
  uint16_t port = 0;
  std::vector<PortRange> ports;
  /// Protocols: one for `eq`/`ne`, the set of `in`.
  std::vector<uint8_t> protos;
  /// Addresses: one full-length prefix for `eq`/`ne`, those of `in`.
  std::vector<Prefix> prefixes;
};

/// A rule's action, and what the datapath does with a flow it allows.
enum class Action : uint8_t {
  kAllow,
  kDrop,
  kReject,
  kRedirect,
  /// `proxy to <upstream>` (LAYER7_REDESIGN.md § 12): a terminated
  /// flow's connection is handed to the upstream.
  kProxy,
};

struct Rule {
  /// The rule's index in its block (what drop events name), or nothing
  /// for the block's default.
  std::optional<uint32_t> block_rule;
  uint32_t line = 0;
  /// The rule as written, for logs and drop events.
  std::string text;
  Action action = Action::kAllow;
  /// The zone a redirect forwards to.
  std::string to;
  /// The upstream a `proxy to` hands the connection to.
  std::string upstream;
  /// What f-l7 writes when this rule decides: kAllow or kDeny; for
  /// `proxy to`, kTerminate (nothing is written: the connection is
  /// handed on, and a parked flow it decides is denied).
  State verdict = State::kAllow;
  Expr when;
  /// The way the entry forwards a flow it allows, across compiles
  /// (`l7.json`'s `key`: its zone and its action with its target, never
  /// its condition or its place), and the same as 16 bits (`tag`,
  /// written beside `l7_rule` in an allowed flow's entry); 0 for an
  /// entry no flow reaches, and from a ruleset compiled before them.
  uint64_t key = 0;
  uint16_t tag = 0;
};

/// `l7_unavailable` (decision 1), and `l7_names` (decision 3).
enum class FailMode : uint8_t {
  kClosed,
  kBypass,
};

enum class Names : uint8_t {
  kDrops,
  kAll,
};

/// What a block holds, for logs: one L7 rule's protocol and ports.
struct Held {
  uint32_t rule = 0;
  /// TCP, or UDP (QUIC).
  uint8_t proto = kIpProtoTcp;
  std::vector<PortRange> ports;
  std::optional<uint32_t> port_table;
};

/// One zone's decided rules: the block's from its first L7 rule on, in
/// order, the default last.
struct ZoneRules {
  std::string name;
  uint32_t zone_id = 0;
  FailMode fail = FailMode::kClosed;
  Names names = Names::kDrops;
  uint32_t first_rule = 0;
  std::vector<Held> held;
  std::vector<Rule> rules;
  /// The entry of `rules` that forwards a flow the fail mode lets
  /// through uninspected.
  std::optional<size_t> bypass;
  /// The entry the datapath tail starts at: from there on the flow is
  /// decided by the entry its copy event's `tail` names, which the
  /// park read from rules f-l7 cannot (docs/FWL_V04_SPEC.md § Layer 7,
  /// "The datapath tail").
  std::optional<size_t> tail;
  /// The ports the block terminates for `proxy to`, as `held` lists
  /// them; empty where it terminates none.
  std::vector<Held> terminate;
};

/// An `upstream` a `proxy to` names (LAYER7_REDESIGN.md § 12).
struct Upstream {
  std::string name;
  /// 4 or 6, and the address's bytes (IPv4 in the first four).
  uint8_t family = 0;
  decltype(Tuple::saddr) addr{};
  uint16_t port = 0;
  /// `mode = transparent`: fwd connects the leg from the client's own
  /// address and port, and no PROXY header is sent. Else `proxy_v2`.
  bool transparent = false;
};

enum class TableKind : uint8_t {
  kFqdn,
  kCidr4,
  kCidr6,
  kIpv4,
  kIpv6,
  kPort,
};

struct TableInfo {
  uint32_t id = 0;
  std::string name;
  TableKind kind = TableKind::kFqdn;
  /// The file the entries are in, in `fwd`'s syntax.
  std::string source;
  bool writable = false;
};

struct Ruleset {
  /// The copy event's layout version the objects were compiled with.
  uint32_t abi = 0;
  uint32_t policy_id = 0;
  /// The number every park of the bundle writes into its copy events
  /// (`l7_abi.h`, `Event::stamp`): a copy is decided by the ruleset
  /// whose stamp it carries. 0 for a ruleset whose parks stamp nothing.
  uint32_t stamp = 0;
  std::string source_sha256;
  std::map<uint32_t, TableInfo> tables;
  /// By `zone_id`, as a copy event names the zone.
  std::map<uint32_t, ZoneRules> zones;
  /// By name: every upstream a `proxy to` of the ruleset names.
  std::map<std::string, Upstream> upstreams;
};

/// What `in_table` asks. The daemon answers from the tables' files and
/// `fwd`'s runtime writes; tests from memory.
class Tables {
 public:
  Tables() = default;
  Tables(const Tables&) = default;
  Tables(Tables&&) = default;
  auto operator=(const Tables&) -> Tables& = default;
  auto operator=(Tables&&) -> Tables& = default;
  virtual ~Tables() = default;
  /// Some entry of `fqdn` table `id` covers `name`.
  [[nodiscard]] virtual auto NameIn(uint32_t id, std::string_view name) const
      -> bool = 0;
  /// `port` table `id` holds `port`.
  [[nodiscard]] virtual auto PortIn(uint32_t id, uint16_t port) const
      -> bool = 0;
  /// Some prefix of address table `id` covers the address.
  [[nodiscard]] virtual auto AddrIn(uint32_t id, uint8_t family,
                                    const decltype(Tuple::saddr)& addr) const
      -> bool = 0;
};

/// An `fqdn` table in memory (docs/FWL_V04_SPEC.md § DNS-observed
/// tables): exact names, `*.` wildcards, `*`. A name is covered by
/// itself, by `*.` and a proper suffix of it, or by `*`; `Lookup`
/// gives the most specific entry's class.
class FqdnTable {
 public:
  /// An entry's pattern, read: an exact name, `*.` and a name (kept as
  /// the suffix with its leading dot), or `*`.
  struct Pattern {
    enum class Kind : uint8_t { kExact, kWild, kAny };
    Kind kind = Kind::kExact;
    std::string name;
  };
  /// `pattern` read, or nothing if it is not a name, `*.` and a name,
  /// or `*`.
  static auto Parse(std::string_view pattern) -> std::optional<Pattern>;
  /// False if `pattern` is not a name, `*.` and a name, or `*`.
  auto Add(std::string_view pattern, uint32_t cls) -> bool;
  /// The entry `p` with class `cls`, replacing one of the same pattern.
  void Add(const Pattern& p, uint32_t cls);
  /// The entry `p` gone, if it was there.
  void Remove(const Pattern& p);
  [[nodiscard]] auto Lookup(std::string_view name) const
      -> std::optional<uint32_t>;
  /// The entries it holds: exact names, wildcards and `*`.
  [[nodiscard]] auto Size() const -> size_t {
    return exact_.size() + wild_.size() + (any_ ? 1 : 0);
  }

 private:
  std::unordered_map<std::string, uint32_t> exact_;
  /// Keyed by the suffix with its leading dot.
  std::unordered_map<std::string, uint32_t> wild_;
  std::optional<uint32_t> any_;
};

/// An address table in memory: its prefixes by family and length, so
/// a lookup costs one hash probe a distinct length present, whatever
/// the table's size. A `proxy to` by name reads the ipcache, every
/// pod's address in the cluster (docs/kubernetes-internals.md,
/// "Handing connections to a proxy").
class PrefixTable {
 public:
  /// Adds `p` (its bits past `len` ignored).
  void Add(const Prefix& p);
  /// Removes `p` (its bits past `len` ignored), if it was there: the
  /// change a table delta makes in place (f/l7/table_delta.h).
  void Remove(const Prefix& p);
  /// Some prefix covers the address of `family`.
  [[nodiscard]] auto Covers(uint8_t family,
                            const decltype(Tuple::saddr)& addr) const -> bool;
  [[nodiscard]] auto Size() const -> size_t { return keys_.size(); }

 private:
  struct Key {
    decltype(Tuple::saddr) addr{};
    uint8_t family = 0;
    uint8_t len = 0;
    auto operator==(const Key&) const -> bool = default;
  };
  struct KeyHash {
    auto operator()(const Key& k) const -> size_t;
  };
  /// `addr` with every bit past `len` cleared.
  static auto Masked(uint8_t family, const decltype(Tuple::saddr)& addr,
                     uint8_t len) -> Key;
  std::unordered_set<Key, KeyHash> keys_;
  /// The lengths present, IPv4's and IPv6's.
  std::set<uint8_t> lens4_;
  std::set<uint8_t> lens6_;
  /// How many prefixes of each length, by family, so a removal knows
  /// when a length is no longer present.
  std::array<uint32_t, 33> count4_{};
  std::array<uint32_t, 129> count6_{};
};

/// One entry of a table, read from a line of its file or of a table
/// delta: the field its table's kind uses.
struct TableEntry {
  TableKind kind = TableKind::kFqdn;
  /// The address kinds'.
  Prefix prefix;
  /// An `fqdn` table's pattern and class (the class only when added).
  FqdnTable::Pattern name;
  uint32_t cls = 0;
  /// A `port` table's.
  uint16_t port = 0;
};

/// Every table of a ruleset, in memory.
class MemoryTables : public Tables {
 public:
  auto Fqdn(uint32_t id) -> FqdnTable& { return fqdn_[id]; }

  auto Ports(uint32_t id) -> std::set<uint16_t>& { return ports_[id]; }

  auto Prefixes(uint32_t id) -> PrefixTable& { return prefixes_[id]; }

  /// Table `id` emptied, whatever its kind: before its entries are read
  /// again from a runtime write.
  void Clear(uint32_t id) {
    fqdn_.erase(id);
    ports_.erase(id);
    prefixes_.erase(id);
  }

  /// `e` into table `id`, replacing an entry of the same key.
  void Insert(uint32_t id, const TableEntry& e);
  /// The entry of `e`'s key gone from table `id`, if it was there.
  void Erase(uint32_t id, const TableEntry& e);

  /// The entries of every table together: what f-l7's
  /// `--max-table-entries` bounds (f/l7/policy_store.h).
  [[nodiscard]] auto Entries() const -> size_t;

  [[nodiscard]] auto NameIn(uint32_t id, std::string_view name) const
      -> bool override;
  [[nodiscard]] auto PortIn(uint32_t id, uint16_t port) const -> bool override;
  [[nodiscard]] auto AddrIn(uint32_t id, uint8_t family,
                            const decltype(Tuple::saddr)& addr) const
      -> bool override;

 private:
  std::map<uint32_t, FqdnTable> fqdn_;
  std::map<uint32_t, std::set<uint16_t>> ports_;
  std::map<uint32_t, PrefixTable> prefixes_;
};

/// The prefix covers the address of `family`.
auto PrefixCovers(const Prefix& p, uint8_t family,
                  const decltype(Tuple::saddr)& addr) -> bool;

/// The packet part's view of a held flow: the copy event's wire tuple.
struct FlowView {
  uint8_t proto = kIpProtoTcp;
  Tuple wire;
  /// The `tail` of the flow's latest copy event: the datapath tail's
  /// entry plus one, 0 for none.
  uint16_t tail = 0;
  /// The `cgroups` of the flow's latest copy event: what `pkt.cgroup
  /// in` reads.
  uint32_t cgroups = 0;
};

struct Decision {
  State state = State::kPending;
  /// `l7_rule`: the deciding entry's position in `ZoneRules::rules`.
  uint8_t rule = kRuleNone;
  /// The same position, and the deciding rule's index in its block.
  size_t position = 0;
  std::optional<uint32_t> block_rule;
  /// The name a drop carries: the SNI, else the Host, if valid.
  std::string name;
};

/// Evaluates a zone's rules for a flow: the first whose condition holds
/// decides. A zone whose rules all fail (never, from a loaded ruleset:
/// the default is unconditional) is left pending. Reaching a zone's
/// datapath tail, the entry `flow.tail` names decides, and a flow whose
/// copy names none of the tail's entries is denied by no rule
/// (`kRuleNone`), as a held flow f-l7 cannot decide is.
auto Evaluate(const ZoneRules& rules, const Facts& facts, const FlowView& flow,
              const Tables& tables) -> Decision;

/// What a terminated flow's rules say before its opening bytes are
/// read: the decision, where the first rule that can match a flow of
/// this tuple reads no L7 field and holds (a `proxy to` without a name,
/// an allow or drop by address); nullopt where some rule before it
/// needs the flow's L7 fields, or the datapath tail is reached.
auto DecideEarly(const ZoneRules& rules, const FlowView& flow,
                 const Tables& tables) -> std::optional<Decision>;

/// Whether a condition reads an L7 field.
auto ReadsL7(const Expr& expr) -> bool;

/// One condition, for tests and `explain`.
auto Holds(const Expr& expr, const Facts& facts, const FlowView& flow,
           const Tables& tables) -> bool;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_EVAL_H_
