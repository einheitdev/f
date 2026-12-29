/// @file eval.cc
/// @brief The verdict over a zone's decided rules.

#include "f/l7/eval.h"

#include <algorithm>
#include <span>

#include "f/l7/bytes.h"
#include "f/l7/name.h"

namespace f::l7 {

namespace {

constexpr size_t kIpv4Bits = 32;
constexpr size_t kIpv6Bits = 128;

/// A name compared; `name` is nullptr when the field is absent, and
/// every comparison on an absent field is false.
auto NameHolds(const Expr& e, const std::string* name, const Tables& tables)
    -> bool {
  if (name == nullptr) {
    return false;
  }
  switch (e.op) {
    case Op::kEq:
      return *name == e.text;
    case Op::kNe:
      return *name != e.text;
    case Op::kEndsWith:
      return EndsWithLabels(*name, e.text);
    case Op::kInTable:
      return tables.NameIn(e.table, *name);
    default:
      return false;
  }
}

auto PortHolds(const Expr& e, uint16_t port, const Tables& tables) -> bool {
  switch (e.op) {
    case Op::kEq:
      return port == e.port;
    case Op::kNe:
      return port != e.port;
    case Op::kLt:
      return port < e.port;
    case Op::kGt:
      return port > e.port;
    case Op::kLe:
      return port <= e.port;
    case Op::kGe:
      return port >= e.port;
    case Op::kIn:
      return std::ranges::any_of(e.ports, [port](const PortRange& r) {
        return port >= r.lo && port <= r.hi;
      });
    case Op::kInTable:
      return tables.PortIn(e.table, port);
    default:
      return false;
  }
}

/// An address of the field's family; false, `ne` included, on a flow of
/// the other family.
auto AddrHolds(const Expr& e, uint8_t field_family, const Tuple& wire,
               bool source, const Tables& tables) -> bool {
  if (wire.family != field_family) {
    return false;
  }
  const auto& addr = source ? wire.saddr : wire.daddr;
  auto in = [&] {
    return std::ranges::any_of(e.prefixes, [&](const Prefix& p) {
      return PrefixCovers(p, wire.family, addr);
    });
  };
  switch (e.op) {
    case Op::kEq:
    case Op::kIn:
      return in();
    case Op::kNe:
      return !in();
    case Op::kInTable:
      return tables.AddrIn(e.table, wire.family, addr);
    default:
      return false;
  }
}

auto ProtoHolds(const Expr& e, uint8_t proto) -> bool {
  bool in = std::ranges::find(e.protos, proto) != e.protos.end();
  switch (e.op) {
    case Op::kEq:
    case Op::kIn:
      return in;
    case Op::kNe:
      return !in;
    default:
      return false;
  }
}

auto Compare(const Expr& e, const Facts& facts, const FlowView& flow,
             const Tables& tables) -> bool {
  switch (e.field) {
    case Field::kTlsPresent:
      return e.op == Op::kTrue && facts.tls_present;
    case Field::kHttpPresent:
      return e.op == Op::kTrue && facts.http_present;
    case Field::kTlsEch: {
      // No ClientHello read: `tls.ech` is absent, `none` included.
      if (!facts.tls_present) {
        return false;
      }
      bool same = (facts.ech == Ech::kPresent) == e.flag;
      return e.op == Op::kEq ? same : e.op == Op::kNe && !same;
    }
    case Field::kQuicVersion: {
      // Not QUIC, or no long header: absent, `!=` included.
      if (facts.quic_version == QuicVersion::kAbsent) {
        return false;
      }
      bool same = facts.quic_version == e.quic;
      return e.op == Op::kEq ? same : e.op == Op::kNe && !same;
    }
    case Field::kTlsSni:
      return NameHolds(
          e, facts.sni_status == FieldStatus::kValid ? &facts.sni : nullptr,
          tables);
    case Field::kHttpHost:
      return NameHolds(
          e, facts.host_status == FieldStatus::kValid ? &facts.host : nullptr,
          tables);
    case Field::kTlsAlpn:
      return e.op == Op::kContains && facts.tls_present &&
             std::ranges::find(facts.alpn, e.text) != facts.alpn.end();
    case Field::kProto:
      return ProtoHolds(e, flow.proto);
    case Field::kSrcPort:
      return PortHolds(e, flow.wire.sport, tables);
    case Field::kDstPort:
      return PortHolds(e, flow.wire.dport, tables);
    case Field::kSrcIp:
      return AddrHolds(e, kFamilyIpv4, flow.wire, true, tables);
    case Field::kDstIp:
      return AddrHolds(e, kFamilyIpv4, flow.wire, false, tables);
    case Field::kSrcIp6:
      return AddrHolds(e, kFamilyIpv6, flow.wire, true, tables);
    case Field::kDstIp6:
      return AddrHolds(e, kFamilyIpv6, flow.wire, false, tables);
    case Field::kCgroup:
      return e.op == Op::kIn && e.bit < kCgroupBits &&
             ((flow.cgroups >> e.bit) & 1U) != 0;
  }
  return false;
}

}  // namespace

auto PrefixCovers(const Prefix& p, uint8_t family,
                  const decltype(Tuple::saddr)& addr) -> bool {
  if (p.family != family) {
    return false;
  }
  auto net = std::span<const uint8_t>(p.addr);
  auto a = std::span<const uint8_t>(addr);
  size_t len =
      std::min<size_t>(p.len, family == kFamilyIpv4 ? kIpv4Bits : kIpv6Bits);
  size_t whole = len / kByteBits;
  if (!std::ranges::equal(net.first(whole), a.first(whole))) {
    return false;
  }
  size_t rest = len % kByteBits;
  if (rest == 0) {
    return true;
  }
  auto mask = static_cast<uint8_t>(kByteMask << (kByteBits - rest));
  return (net[whole] & mask) == (a[whole] & mask);
}

auto Holds(const Expr& expr, const Facts& facts, const FlowView& flow,
           const Tables& tables) -> bool {
  switch (expr.kind) {
    case Expr::Kind::kAll:
      return std::ranges::all_of(expr.children, [&](const Expr& c) {
        return Holds(c, facts, flow, tables);
      });
    case Expr::Kind::kAny:
      return std::ranges::any_of(expr.children, [&](const Expr& c) {
        return Holds(c, facts, flow, tables);
      });
    case Expr::Kind::kNot:
      return expr.children.size() == 1 &&
             !Holds(expr.children[0], facts, flow, tables);
    case Expr::Kind::kCmp:
      return Compare(expr, facts, flow, tables);
  }
  return false;
}

auto ReadsL7(const Expr& expr) -> bool {
  if (expr.kind != Expr::Kind::kCmp) {
    return std::ranges::any_of(expr.children,
                               [](const Expr& c) { return ReadsL7(c); });
  }
  switch (expr.field) {
    case Field::kProto:
    case Field::kSrcPort:
    case Field::kDstPort:
    case Field::kSrcIp:
    case Field::kDstIp:
    case Field::kSrcIp6:
    case Field::kDstIp6:
    case Field::kCgroup:
      return false;
    default:
      return true;
  }
}

namespace {

/// Whether a rule's condition is false for every flow of this tuple,
/// whatever its L7 fields: some top-level conjunct that reads no L7
/// field is false. Anything else may hold once the bytes are read.
auto PacketPartFails(const Expr& when, const FlowView& flow,
                     const Tables& tables) -> bool {
  Facts none;
  if (when.kind != Expr::Kind::kAll) {
    return !ReadsL7(when) && !Holds(when, none, flow, tables);
  }
  return std::ranges::any_of(when.children, [&](const Expr& c) {
    return !ReadsL7(c) && !Holds(c, none, flow, tables);
  });
}

}  // namespace

auto DecideEarly(const ZoneRules& rules, const FlowView& flow,
                 const Tables& tables) -> std::optional<Decision> {
  Facts none;
  for (size_t i = 0; i < rules.rules.size(); ++i) {
    if (rules.tail && i == *rules.tail) {
      return std::nullopt;
    }
    const Rule& r = rules.rules[i];
    if (ReadsL7(r.when)) {
      if (PacketPartFails(r.when, flow, tables)) {
        continue;
      }
      return std::nullopt;
    }
    if (Holds(r.when, none, flow, tables)) {
      Decision d;
      d.position = i;
      d.rule = static_cast<uint8_t>(i);
      d.block_rule = r.block_rule;
      d.state = r.verdict;
      return d;
    }
  }
  return std::nullopt;
}

auto Evaluate(const ZoneRules& rules, const Facts& facts, const FlowView& flow,
              const Tables& tables) -> Decision {
  Decision d;
  d.position = rules.rules.size();
  for (size_t i = 0; i < rules.rules.size(); ++i) {
    if (rules.tail && i == *rules.tail) {
      // The datapath tail: the park's pick, never f-l7's reading.
      size_t pick = flow.tail;
      if (pick > *rules.tail && pick <= rules.rules.size()) {
        d.position = pick - 1;
        d.rule = static_cast<uint8_t>(pick - 1);
        d.block_rule = rules.rules[pick - 1].block_rule;
        d.state = rules.rules[pick - 1].verdict;
      } else {
        d.state = State::kDeny;
      }
      break;
    }
    const Rule& r = rules.rules[i];
    if (Holds(r.when, facts, flow, tables)) {
      d.position = i;
      d.rule = static_cast<uint8_t>(i);
      d.block_rule = r.block_rule;
      d.state = r.verdict;
      break;
    }
  }
  if (facts.sni_status == FieldStatus::kValid) {
    d.name = facts.sni;
  } else if (facts.host_status == FieldStatus::kValid) {
    d.name = facts.host;
  }
  return d;
}

auto FqdnTable::Parse(std::string_view pattern) -> std::optional<Pattern> {
  if (pattern == "*") {
    return Pattern{.kind = Pattern::Kind::kAny, .name = {}};
  }
  if (pattern.starts_with("*.")) {
    auto name = NormaliseName(pattern.substr(2));
    if (!name) {
      return std::nullopt;
    }
    return Pattern{.kind = Pattern::Kind::kWild, .name = "." + *name};
  }
  auto name = NormaliseName(pattern);
  if (!name) {
    return std::nullopt;
  }
  return Pattern{.kind = Pattern::Kind::kExact, .name = std::move(*name)};
}

auto FqdnTable::Add(std::string_view pattern, uint32_t cls) -> bool {
  auto p = Parse(pattern);
  if (!p) {
    return false;
  }
  Add(*p, cls);
  return true;
}

void FqdnTable::Add(const Pattern& p, uint32_t cls) {
  switch (p.kind) {
    case Pattern::Kind::kAny:
      any_ = cls;
      break;
    case Pattern::Kind::kWild:
      wild_[p.name] = cls;
      break;
    case Pattern::Kind::kExact:
      exact_[p.name] = cls;
      break;
  }
}

void FqdnTable::Remove(const Pattern& p) {
  switch (p.kind) {
    case Pattern::Kind::kAny:
      any_.reset();
      break;
    case Pattern::Kind::kWild:
      wild_.erase(p.name);
      break;
    case Pattern::Kind::kExact:
      exact_.erase(p.name);
      break;
  }
}

auto FqdnTable::Lookup(std::string_view name) const -> std::optional<uint32_t> {
  if (auto it = exact_.find(std::string(name)); it != exact_.end()) {
    return it->second;
  }
  // The longest wildcard first: the suffix after each label in turn.
  for (size_t dot = name.find('.'); dot != std::string_view::npos;
       dot = name.find('.', dot + 1)) {
    if (auto it = wild_.find(std::string(name.substr(dot)));
        it != wild_.end()) {
      return it->second;
    }
  }
  return any_;
}

auto MemoryTables::NameIn(uint32_t id, std::string_view name) const -> bool {
  auto it = fqdn_.find(id);
  return it != fqdn_.end() && it->second.Lookup(name).has_value();
}

// Table ids and what is looked up in them differ in type only by
// width; the interface is Tables' (eval.h).
// NOLINTBEGIN(bugprone-easily-swappable-parameters)
auto MemoryTables::PortIn(uint32_t id, uint16_t port) const -> bool {
  auto it = ports_.find(id);
  return it != ports_.end() && it->second.contains(port);
}

auto MemoryTables::AddrIn(uint32_t id, uint8_t family,
                          const decltype(Tuple::saddr)& addr) const -> bool {
  auto it = prefixes_.find(id);
  return it != prefixes_.end() && it->second.Covers(family, addr);
}

auto PrefixTable::Masked(uint8_t family, const decltype(Tuple::saddr)& addr,
                         uint8_t len) -> Key {
  Key k;
  k.family = family;
  size_t bits = family == kFamilyIpv4 ? kIpv4Bits : kIpv6Bits;
  k.len = static_cast<uint8_t>(std::min<size_t>(len, bits));
  size_t whole = k.len / kByteBits;
  auto from = std::span<const uint8_t>(addr);
  auto to = std::span<uint8_t>(k.addr);
  std::ranges::copy(from.first(whole), to.begin());
  if (size_t rest = k.len % kByteBits; rest != 0) {
    to[whole] =
        from[whole] & static_cast<uint8_t>(kByteMask << (kByteBits - rest));
  }
  return k;
}

auto PrefixTable::KeyHash::operator()(const Key& k) const -> size_t {
  // FNV-1a over the masked address, the family and the length.
  uint64_t h = 1469598103934665603ULL;
  auto mix = [&h](uint8_t b) {
    h ^= b;
    h *= 1099511628211ULL;
  };
  for (uint8_t b : k.addr) {
    mix(b);
  }
  mix(k.family);
  mix(k.len);
  return static_cast<size_t>(h);
}

void PrefixTable::Add(const Prefix& p) {
  Key k = Masked(p.family, p.addr, p.len);
  if (!keys_.insert(k).second) {
    return;
  }
  bool v4 = p.family == kFamilyIpv4;
  uint32_t& n = v4 ? count4_.at(k.len) : count6_.at(k.len);
  if (n++ == 0) {
    (v4 ? lens4_ : lens6_).insert(k.len);
  }
}

void PrefixTable::Remove(const Prefix& p) {
  Key k = Masked(p.family, p.addr, p.len);
  if (keys_.erase(k) == 0) {
    return;
  }
  bool v4 = p.family == kFamilyIpv4;
  uint32_t& n = v4 ? count4_.at(k.len) : count6_.at(k.len);
  if (--n == 0) {
    (v4 ? lens4_ : lens6_).erase(k.len);
  }
}

void MemoryTables::Insert(uint32_t id, const TableEntry& e) {
  switch (e.kind) {
    case TableKind::kFqdn:
      fqdn_[id].Add(e.name, e.cls);
      break;
    case TableKind::kPort:
      ports_[id].insert(e.port);
      break;
    case TableKind::kCidr4:
    case TableKind::kCidr6:
    case TableKind::kIpv4:
    case TableKind::kIpv6:
      prefixes_[id].Add(e.prefix);
      break;
  }
}

auto MemoryTables::Entries() const -> size_t {
  size_t n = 0;
  for (const auto& [id, t] : fqdn_) {
    (void)id;
    n += t.Size();
  }
  for (const auto& [id, t] : ports_) {
    (void)id;
    n += t.size();
  }
  for (const auto& [id, t] : prefixes_) {
    (void)id;
    n += t.Size();
  }
  return n;
}

void MemoryTables::Erase(uint32_t id, const TableEntry& e) {
  switch (e.kind) {
    case TableKind::kFqdn:
      if (auto it = fqdn_.find(id); it != fqdn_.end()) {
        it->second.Remove(e.name);
      }
      break;
    case TableKind::kPort:
      if (auto it = ports_.find(id); it != ports_.end()) {
        it->second.erase(e.port);
      }
      break;
    case TableKind::kCidr4:
    case TableKind::kCidr6:
    case TableKind::kIpv4:
    case TableKind::kIpv6:
      if (auto it = prefixes_.find(id); it != prefixes_.end()) {
        it->second.Remove(e.prefix);
      }
      break;
  }
}

auto PrefixTable::Covers(uint8_t family,
                         const decltype(Tuple::saddr)& addr) const -> bool {
  const auto& lens = family == kFamilyIpv4 ? lens4_ : lens6_;
  return std::ranges::any_of(lens, [&](uint8_t len) {
    return keys_.contains(Masked(family, addr, len));
  });
}

// NOLINTEND(bugprone-easily-swappable-parameters)

}  // namespace f::l7
