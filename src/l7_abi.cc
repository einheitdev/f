/// @file l7_abi.cc
/// @brief The Layer 7 park's ABI: decoding copies, writing verdicts.

#include "f/l7_abi.h"

#include <bpf/bpf.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstring>

namespace f::l7 {

namespace {

constexpr unsigned kBitsPerByte = 8;

auto TupleOf(const RawTuple& raw) -> Tuple {
  Tuple t;
  t.family = raw.family;
  std::memcpy(t.saddr.data(), &raw.saddr[0], t.saddr.size());
  std::memcpy(t.daddr.data(), &raw.daddr[0], t.daddr.size());
  t.sport = raw.sport;
  t.dport = raw.dport;
  return t;
}

}  // namespace

auto DecodeErrorName(DecodeError error) -> std::string_view {
  switch (error) {
    case DecodeError::kShort:
      return "shorter than an event header";
    case DecodeError::kMagic:
      return "not a copy event (magic)";
    case DecodeError::kVersion:
      return "a layout this build does not read (version)";
    case DecodeError::kKind:
      return "an unknown kind";
    case DecodeError::kFamily:
      return "a family neither 4 nor 6";
    case DecodeError::kLength:
      return "a copy length past the record or the bound";
  }
  return "unknown";
}

auto DecodeEvent(std::span<const uint8_t> record)
    -> std::expected<Event, DecodeError> {
  if (record.size() < sizeof(RawEvent)) {
    return std::unexpected(DecodeError::kShort);
  }
  RawEvent raw{};
  std::memcpy(&raw, record.data(), sizeof(raw));
  if (raw.magic != kEventMagic) {
    return std::unexpected(DecodeError::kMagic);
  }
  if (raw.version != kEventVersion) {
    return std::unexpected(DecodeError::kVersion);
  }
  if (raw.kind != static_cast<uint8_t>(Kind::kPending) &&
      raw.kind != static_cast<uint8_t>(Kind::kGuard)) {
    return std::unexpected(DecodeError::kKind);
  }
  if (raw.family != kFamilyIpv4 && raw.family != kFamilyIpv6) {
    return std::unexpected(DecodeError::kFamily);
  }
  if (raw.len > kCopyMax || sizeof(RawEvent) + raw.len > record.size()) {
    return std::unexpected(DecodeError::kLength);
  }
  Event ev;
  ev.kind = static_cast<Kind>(raw.kind);
  ev.family = raw.family;
  ev.flags = raw.flags;
  ev.zone_id = raw.zone_id;
  ev.base_seq = raw.base_seq;
  ev.ifindex = raw.ifindex;
  ev.egress_ifindex = raw.egress_ifindex;
  ev.l4_off = raw.l4_off;
  ev.gso_size = raw.gso_size;
  ev.tail = raw.tail;
  ev.pkt_len = raw.pkt_len;
  ev.proto = raw.proto == 0 ? kIpProtoTcp : raw.proto;
  // Three bytes, little-endian.
  ev.stamp = uint32_t{raw.stamp[0]} |
             (uint32_t{raw.stamp[1]} << kBitsPerByte) |
             (uint32_t{raw.stamp[2]} << (2 * kBitsPerByte));
  ev.ts_ns = raw.ts_ns;
  // The key's padding: the cgroup tables the socket is under, three
  // bytes, little-endian.
  ev.cgroups = uint32_t{raw.key.pad[0]} |
               (uint32_t{raw.key.pad[1]} << kBitsPerByte) |
               (uint32_t{raw.key.pad[2]} << (2 * kBitsPerByte));
  ev.key = TupleOf(raw.key);
  ev.wire = TupleOf(raw.wire);
  ev.data = record.subspan(sizeof(RawEvent), raw.len);
  return ev;
}

auto RawTupleOf(const Tuple& tuple) -> RawTuple {
  RawTuple raw{};
  std::memcpy(&raw.saddr[0], tuple.saddr.data(), sizeof(raw.saddr));
  std::memcpy(&raw.daddr[0], tuple.daddr.data(), sizeof(raw.daddr));
  raw.sport = tuple.sport;
  raw.dport = tuple.dport;
  raw.family = tuple.family;
  return raw;
}

auto FdHopMap::Lookup(const Tuple& key) -> std::optional<LinkHop> {
  RawTuple k = RawTupleOf(key);
  RawHop v{};
  if (fd_ < 0 || bpf_map_lookup_elem(fd_, &k, &v) != 0 || v.ifindex == 0) {
    return std::nullopt;
  }
  LinkHop hop;
  hop.ifindex = v.ifindex & ~kHopIngress;
  hop.ingress = (v.ifindex & kHopIngress) != 0;
  if (hop.ifindex == 0) {
    return std::nullopt;
  }
  std::memcpy(hop.dmac.data(), &v.dmac[0], hop.dmac.size());
  std::memcpy(hop.smac.data(), &v.smac[0], hop.smac.size());
  return hop;
}

auto ConnKeyOf(const Tuple& tuple, uint8_t proto) -> ConnKey {
  ConnKey k{};
  std::memcpy(&k.src_addr, tuple.saddr.data(), sizeof(k.src_addr));
  std::memcpy(&k.dst_addr, tuple.daddr.data(), sizeof(k.dst_addr));
  k.src_port = tuple.sport;
  k.dst_port = tuple.dport;
  k.proto = proto;
  return k;
}

auto ConnKey6Of(const Tuple& tuple, uint8_t proto) -> ConnKey6 {
  ConnKey6 k{};
  std::memcpy(&k.src_addr[0], tuple.saddr.data(), sizeof(k.src_addr));
  std::memcpy(&k.dst_addr[0], tuple.daddr.data(), sizeof(k.dst_addr));
  k.src_port = tuple.sport;
  k.dst_port = tuple.dport;
  k.proto = proto;
  return k;
}

auto ApplyVerdict(const ConnValue& old, const Verdict& verdict) -> ConnValue {
  ConnValue v = old;
  v.l7_state = static_cast<uint8_t>(verdict.state);
  v.l7_guard = verdict.state == State::kAllow ? verdict.guard : 0;
  v.l7_copies = 0;
  v.l7_rule = verdict.rule;
  // Decided: what was released before the verdict no longer matters,
  // and the two bytes carry the deciding entry's tag instead.
  v.l7_released = verdict.state == State::kAllow ? verdict.tag : 0;
  return v;
}

auto TagOf(const ConnValue& v) -> uint16_t {
  return v.l7_state == static_cast<uint8_t>(State::kAllow) ? v.l7_released
                                                             : 0;
}

auto Decidable(const ConnValue& v, uint32_t base) -> bool {
  return v.l7_base == base &&
         (v.l7_state == static_cast<uint8_t>(State::kPending) ||
          v.l7_state == static_cast<uint8_t>(State::kAllow));
}

auto PutBack(const ConnValue& v) -> ConnValue {
  if (v.l7_state != static_cast<uint8_t>(State::kNone)) {
    return v;
  }
  ConnValue out = v;
  out.l7_state = static_cast<uint8_t>(State::kDeny);
  out.l7_rule = kRuleNone;
  return out;
}

auto GapOrphan(const ConnValue& v) -> bool {
  return v.l7_state == static_cast<uint8_t>(State::kDeny) &&
         v.l7_rule == kRuleNone && v.l7_base == 0 &&
         (v.state & kConnStateOpening) == 0;
}

namespace {

/// Whether `key` (a ConnKey's or a ConnKey6's bytes) is a TCP flow's.
auto IsTcpKey(std::span<const uint8_t> key) -> bool {
  size_t at = key.size() == sizeof(ConnKey)    ? offsetof(ConnKey, proto)
              : key.size() == sizeof(ConnKey6) ? offsetof(ConnKey6, proto)
                                               : key.size();
  return at < key.size() && key[at] == kIpProtoTcp;
}

/// The result of an update's errno.
auto ResultOf(int err) -> WriteResult {
  if (err == 0) {
    return WriteResult::kWritten;
  }
  return err == ENOENT || err == EEXIST ? WriteResult::kGone
                                        : WriteResult::kFailed;
}

/// How often an entry is put back over an orphan's anchor that its
/// flow's own segment made while the entry was out (`GapOrphan`).
constexpr int kPutTries = 3;

/// `value` put back for the flow `key` where it has no entry. Where it
/// has one again, and that is an anchor a rewrite before the park made
/// for a segment without SYN while the entry was out, which the park
/// then refused as an orphan (DENY, rule none, no base, not `opening`):
/// the flow's own segment, dropped. That anchor is taken out again and
/// `value` put in its place, so that a segment in those microseconds
/// costs its flow a retransmission and not the connection. A new
/// connection's entry (a SYN's, PENDING from its base) is never taken.
auto PutOver(CtMap& map, std::span<const uint8_t> key, const ConnValue& value)
    -> int {
  int err = map.PutNew(key, value);
  for (int i = 1; i < kPutTries && err == EEXIST; ++i) {
    ConnValue there{};
    if (!map.Lookup(key, &there) || !GapOrphan(there) ||
        !map.Take(key, &there)) {
      break;
    }
    if (!GapOrphan(there)) {
      // Not the anchor after all: back as it was (`PutBack`).
      map.PutNew(key, PutBack(there));
      break;
    }
    err = map.PutNew(key, value);
  }
  return err;
}

/// `change` of the entry, for one `ok` holds of: taken out of the map
/// and put back only where none is (`WriteVerdict`'s TCP write), or
/// read and written back (its UDP write).
template <typename Ok, typename Change>
auto WriteDecided(CtMap& map, std::span<const uint8_t> key, Ok ok,
                  Change change) -> WriteResult {
  ConnValue read{};
  if (!map.Lookup(key, &read) || !ok(read)) {
    return WriteResult::kGone;
  }
  if (!IsTcpKey(key)) {
    // Nothing between the read and the write but this: see the header.
    return ResultOf(map.UpdateExisting(key, change(read)));
  }
  ConnValue took{};
  if (!map.Take(key, &took)) {
    return WriteResult::kGone;
  }
  if (!ok(took)) {
    // Another connection's since the read, or refused: back as it was.
    PutOver(map, key, PutBack(took));
    return WriteResult::kGone;
  }
  return ResultOf(PutOver(map, key, change(took)));
}

}  // namespace

auto WriteVerdict(CtMap& map, std::span<const uint8_t> key, uint32_t base,
                  const Verdict& verdict) -> WriteResult {
  return WriteDecided(
      map, key, [base](const ConnValue& v) { return Decidable(v, base); },
      [&verdict](const ConnValue& v) { return ApplyVerdict(v, verdict); });
}

// A sequence number and a byte count, of different widths: not swapped
// by mistake.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
auto WriteReleased(CtMap& map, std::span<const uint8_t> key, uint32_t base,
                   uint16_t released) -> WriteResult {
  ConnValue v{};
  if (map.Lookup(key, &v) && v.l7_base == base &&
      v.l7_state == static_cast<uint8_t>(State::kPending) &&
      v.l7_released >= released) {
    return WriteResult::kWritten;
  }
  return WriteDecided(
      map, key,
      [base](const ConnValue& e) {
        return e.l7_base == base &&
               e.l7_state == static_cast<uint8_t>(State::kPending);
      },
      [released](ConnValue e) {
        e.l7_released = std::max(e.l7_released, released);
        return e;
      });
}

auto WriteHeartbeat(CfgMap& map, uint64_t now_ns) -> bool {
  return map.Update(kCfgHeartbeat, now_ns) == 0;
}

auto FdCtMap::Lookup(std::span<const uint8_t> key, ConnValue* out) -> bool {
  return bpf_map_lookup_elem(fd_, key.data(), out) == 0;
}

auto FdCtMap::NextKey(std::span<const uint8_t> key, std::span<uint8_t> next)
    -> bool {
  return bpf_map_get_next_key(fd_, key.empty() ? nullptr : key.data(),
                              next.data()) == 0;
}

auto FdCtMap::UpdateExisting(std::span<const uint8_t> key,
                             const ConnValue& value) -> int {
  if (bpf_map_update_elem(fd_, key.data(), &value, BPF_EXIST) == 0) {
    return 0;
  }
  return errno;
}

auto FdCtMap::Take(std::span<const uint8_t> key, ConnValue* out) -> bool {
  return bpf_map_lookup_and_delete_elem(fd_, key.data(), out) == 0;
}

auto FdCtMap::PutNew(std::span<const uint8_t> key, const ConnValue& value)
    -> int {
  if (bpf_map_update_elem(fd_, key.data(), &value, BPF_NOEXIST) == 0) {
    return 0;
  }
  return errno;
}

auto FdCtMap::Relabel(const RelabelRequest& r) -> RelabelResult {
  if (relabel_fd_ < 0) {
    return RelabelResult::kUnsupported;
  }
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &r,
              .data_size_in = sizeof(r), .repeat = 1);
  if (bpf_prog_test_run_opts(relabel_fd_, &opts) != 0) {
    relabel_fd_ = -1;
    return RelabelResult::kUnsupported;
  }
  switch (opts.retval) {
    case kRelabelWritten:
      return RelabelResult::kWritten;
    case kRelabelChanged:
      return RelabelResult::kChanged;
    case kRelabelGone:
      return RelabelResult::kGone;
    default:
      return RelabelResult::kFailed;
  }
}

auto FdCfgMap::Update(uint32_t slot, uint64_t value) -> int {
  if (bpf_map_update_elem(fd_, &slot, &value, BPF_ANY) == 0) {
    return 0;
  }
  return errno;
}

}  // namespace f::l7
