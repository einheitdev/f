/// @file daemon.cc
/// @brief f-l7's flow state machine (daemon.h).

#include "f/l7/daemon.h"

#include <algorithm>
#include <ranges>
#include <cstring>
#include <utility>

#include "f/l7/bytes.h"
#include "f/l7/facts.h"

namespace f::l7 {

namespace {

constexpr uint8_t kTcpAck = 0x10;
constexpr size_t kTcpFlagsAt = 13;
constexpr size_t kAddrBytes = 16;
constexpr size_t kGuardMax = 0xFFFF;
constexpr size_t kIpv6Fixed = 40;
// Where a packet's destination address starts, by family.
constexpr size_t kIpv4DstAt = 16;
constexpr size_t kIpv6DstAt = 24;
constexpr size_t kIpv4AddrBytes = 4;
// A per-source key: the family, then the address.
constexpr size_t kSourceKeyBytes = 1 + 16;
// FNV-1a, 64 bits.
constexpr uint64_t kFnvOffset = 1469598103934665603ULL;
constexpr uint64_t kFnvPrime = 1099511628211ULL;
// A flow id: the family, both addresses, both ports.
constexpr size_t kIdSport = 1 + (2 * 16);
constexpr size_t kIdDport = kIdSport + 2;
constexpr size_t kIpv6PayloadLen = 4;
constexpr size_t kIpv6NextHeader = 6;

/// Packets to the server, by one hop.
class IfSink : public PacketSink {
 public:
  IfSink(Sender* sender, Hop hop, Counters* counters)
      : sender_(sender), hop_(hop), counters_(counters) {}

  void Send(std::span<const uint8_t> packet) override {
    if (SendCounted(sender_, packet, hop_, counters_)) {
      counters_->packets_sent.fetch_add(1, std::memory_order_relaxed);
    }
  }

 private:
  Sender* sender_;
  Hop hop_;
  Counters* counters_;
};

/// A deny's RSTs: the one to the client out of the interface it came
/// in by, through the output path; the others by the server's hop, as
/// the held bytes would have gone.
class RstSink : public PacketSink {
 public:
  /// The hops, toward the client and toward the server.
  struct Hops {
    Hop client;
    Hop server;
  };

  RstSink(Sender* sender, const Tuple& wire, Hops hops, Counters* counters)
      : sender_(sender),
        wire_(wire),
        hops_(hops),
        counters_(counters) {}

  void Send(std::span<const uint8_t> packet) override {
    auto info = ReadHeader(packet);
    const Hop* hop = &hops_.server;
    if (info) {
      size_t at = info->family == kFamilyIpv4 ? kIpv4DstAt : kIpv6DstAt;
      size_t n = info->family == kFamilyIpv4 ? kIpv4AddrBytes : kAddrBytes;
      if (std::equal(packet.begin() + static_cast<std::ptrdiff_t>(at),
                     packet.begin() + static_cast<std::ptrdiff_t>(at + n),
                     wire_.saddr.begin())) {
        hop = &hops_.client;
      }
    }
    if (SendCounted(sender_, packet, *hop, counters_)) {
      counters_->rsts.fetch_add(1, std::memory_order_relaxed);
    }
  }

 private:
  Sender* sender_;
  Tuple wire_;
  Hops hops_;
  Counters* counters_;
};

void Bump(std::atomic<uint64_t>& c) {
  c.fetch_add(1, std::memory_order_relaxed);
}

}  // namespace

auto SendCounted(Sender* sender, std::span<const uint8_t> packet,
                 const Hop& hop, Counters* counters) -> bool {
  auto result = sender->Send(packet, hop);
  if (result == SendResult::kLink) {
    counters->link_sent.fetch_add(1, std::memory_order_relaxed);
  } else if (result == SendResult::kRoute && hop.link) {
    counters->link_fallback.fetch_add(1, std::memory_order_relaxed);
  } else if (result == SendResult::kFailed) {
    counters->send_errors.fetch_add(1, std::memory_order_relaxed);
  }
  return result != SendResult::kFailed;
}

auto KeyBytes(const Tuple& key, std::array<uint8_t, sizeof(ConnKey6)>* out,
              uint8_t proto) -> std::span<const uint8_t> {
  if (key.family == kFamilyIpv4) {
    ConnKey k = ConnKeyOf(key, proto);
    std::memcpy(out->data(), &k, sizeof(k));
    return {out->data(), sizeof(k)};
  }
  ConnKey6 k = ConnKey6Of(key, proto);
  std::memcpy(out->data(), &k, sizeof(k));
  return {out->data(), sizeof(k)};
}

auto CounterValues(const Counters& c)
    -> std::vector<std::pair<std::string_view, int64_t>> {
  auto v = [](const std::atomic<uint64_t>& a) {
    return static_cast<int64_t>(a.load(std::memory_order_relaxed));
  };
  return {
      {"events", v(c.events)},
      {"bad_events", v(c.bad_events)},
      {"guard_events", v(c.guard_events)},
      {"ext_headers", v(c.ext_headers)},
      {"flows", v(c.flows)},
      {"allowed", v(c.allowed)},
      {"denied", v(c.denied)},
      {"absent", v(c.absent)},
      {"deadline", v(c.deadline)},
      {"cap_source", v(c.cap_source)},
      {"cap_global", v(c.cap_global)},
      {"released", v(c.released)},
      {"guard_resends", v(c.guard_resends)},
      {"frozen_resends", v(c.frozen_resends)},
      {"redecided", v(c.redecided)},
      {"lost_head_reset", v(c.lost_head_reset)},
      {"lost_head_bypass", v(c.lost_head_bypass)},
      {"late_reinjected", v(c.late_reinjected)},
      {"late_dropped", v(c.late_dropped)},
      {"packets_sent", v(c.packets_sent)},
      {"link_sent", v(c.link_sent)},
      {"link_fallback", v(c.link_fallback)},
      {"send_errors", v(c.send_errors)},
      {"rsts", v(c.rsts)},
      {"build_errors", v(c.build_errors)},
      {"verdict_gone", v(c.verdict_gone)},
      {"verdict_failed", v(c.verdict_failed)},
      {"unknown_zone", v(c.unknown_zone)},
      {"ruleset_waits", v(c.ruleset_waits)},
      {"ruleset_unknown", v(c.ruleset_unknown)},
      {"ruleset_not_in_force", v(c.ruleset_not_in_force)},
      {"rulesets_offered", v(c.rulesets_offered)},
      {"ruleset_offer_errors", v(c.ruleset_offer_errors)},
      {"ruleset_stamp_clashes", v(c.ruleset_stamp_clashes)},
      {"decided_carried", v(c.decided_carried)},
      {"decided_rule_gone", v(c.decided_rule_gone)},
      {"sweeps", v(c.sweeps)},
      {"swept_moved", v(c.swept_moved)},
      {"swept_gone", v(c.swept_gone)},
      {"swept_unknown", v(c.swept_unknown)},
      {"retain_timeout", v(c.retain_timeout)},
      {"names_recorded", v(c.names_recorded)},
      {"names_suppressed", v(c.names_suppressed)},
      {"table_updates", v(c.table_updates)},
      {"table_update_errors", v(c.table_update_errors)},
      {"table_deltas", v(c.table_deltas)},
      {"table_delta_gaps", v(c.table_delta_gaps)},
      {"table_standby_copies", v(c.table_standby_copies)},
      {"quic_flows", v(c.quic_flows)},
      {"quic_sent", v(c.quic_sent)},
      {"quic_guard_sent", v(c.quic_guard_sent)},
      {"quic_guard_dropped", v(c.quic_guard_dropped)},
      {"quic_unsent", v(c.quic_unsent)},
      {"pending", c.pending.load(std::memory_order_relaxed)},
      {"retained", c.retained.load(std::memory_order_relaxed)},
      {"term_accepted", v(c.term_accepted)},
      {"term_unverified", v(c.term_unverified)},
      {"term_capped", v(c.term_capped)},
      {"term_deadline", v(c.term_deadline)},
      {"term_denied", v(c.term_denied)},
      {"term_onward", v(c.term_onward)},
      {"term_proxied", v(c.term_proxied)},
      {"term_connect_failed", v(c.term_connect_failed)},
      {"term_onward_refused", v(c.term_onward_refused)},
      {"term_onward_refused_route", v(c.term_onward_refused_route)},
      {"term_proxy_refused", v(c.term_proxy_refused)},
      {"term_tw_destroyed", v(c.term_tw_destroyed)},
      {"term_closed", v(c.term_closed)},
      {"term_reset", v(c.term_reset)},
      {"term_open", c.term_open.load(std::memory_order_relaxed)},
      {"gw_accepted", v(c.gw_accepted)},
      {"gw_routed", v(c.gw_routed)},
      {"gw_no_route", v(c.gw_no_route)},
      {"gw_no_backend", v(c.gw_no_backend)},
      {"gw_refused", v(c.gw_refused)},
      {"gw_deadline", v(c.gw_deadline)},
      {"gw_held", v(c.gw_held)},
      {"gw_hold_expired", v(c.gw_hold_expired)},
      {"term_held", v(c.term_held)},
      {"term_hold_expired", v(c.term_hold_expired)},
      {"term_drained", v(c.term_drained)},
  };
}

auto Shared::GetPolicy() const -> std::shared_ptr<const Policy> {
  std::lock_guard lock(mu_);
  return policy_;
}

void Shared::SetPolicy(std::shared_ptr<const Policy> policy,
                       uint64_t now_ns) {
  std::lock_guard lock(mu_);
  ExpireLocked(now_ns);
  uint32_t stamp = policy ? policy->ruleset.stamp : 0;
  if (policy_ && policy && policy_->ruleset.stamp != stamp) {
    // A reload: the programs before it may have copies in the rings,
    // and flows they stamped, still to decide.
    KeepLocked(std::move(policy_), now_ns, false);
  }
  // The ruleset in force is the one of its stamp: none kept beside it
  // (a reload back to a ruleset kept, or the one offered ahead of it).
  std::erase_if(kept_, [&](const KeptPolicy& k) {
    return policy && k.policy->ruleset.stamp == stamp;
  });
  policy_ = std::move(policy);
}

void Shared::Prepare(std::shared_ptr<const Policy> policy, uint64_t now_ns) {
  if (!policy) {
    return;
  }
  std::lock_guard lock(mu_);
  ExpireLocked(now_ns);
  if (policy_ && policy_->ruleset.stamp == policy->ruleset.stamp) {
    // In force already: a reload to the same ruleset.
    return;
  }
  KeepLocked(std::move(policy), now_ns, true);
}

void Shared::KeepLocked(std::shared_ptr<const Policy> policy,
                        uint64_t now_ns, bool offered) {
  const auto& rs = policy->ruleset;
  std::erase_if(kept_, [&](const KeptPolicy& k) {
    if (k.policy->ruleset.stamp != rs.stamp) {
      return false;
    }
    if (k.policy->ruleset.source_sha256 != rs.source_sha256) {
      // Two rulesets, one stamp: a copy cannot say which it is of. The
      // newer is the one the programs attached last were compiled with.
      counters.ruleset_stamp_clashes.fetch_add(1, std::memory_order_relaxed);
    }
    return true;
  });
  kept_.push_back({std::move(policy), now_ns + limits_.keep_ns, offered});
  if (kept_.size() > kRulesetsKept) {
    kept_.erase(kept_.begin(),
                kept_.begin() + static_cast<ptrdiff_t>(kept_.size() -
                                                       kRulesetsKept));
  }
}

void Shared::ExpireLocked(uint64_t now_ns) {
  std::erase_if(kept_,
                [&](const KeptPolicy& k) { return k.until_ns <= now_ns; });
}

// The stamp is a ruleset's and the time a u64: not swapped by mistake.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
auto Shared::PolicyFor(uint32_t stamp, uint64_t now_ns)
    -> std::shared_ptr<const Policy> {
  std::lock_guard lock(mu_);
  if (policy_ && policy_->ruleset.stamp == stamp) {
    return policy_;
  }
  ExpireLocked(now_ns);
  // The newest first, though two kept rulesets never share a stamp.
  for (const auto& k : std::views::reverse(kept_)) {
    if (k.policy->ruleset.stamp == stamp) {
      return k.policy;
    }
  }
  return nullptr;
}

auto Shared::Kept(uint64_t now_ns) -> size_t {
  std::lock_guard lock(mu_);
  ExpireLocked(now_ns);
  return kept_.size();
}

auto Shared::KeptByAge(uint64_t now_ns) -> KeptRulesets {
  std::lock_guard lock(mu_);
  ExpireLocked(now_ns);
  KeptRulesets out;
  for (const auto& k : kept_) {
    (k.offered ? out.newer : out.older).push_back(k.policy);
  }
  return out;
}

auto Shared::IsOlder(const Policy* policy) -> bool {
  std::lock_guard lock(mu_);
  return std::ranges::any_of(kept_, [&](const KeptPolicy& k) {
    return !k.offered && k.policy.get() == policy;
  });
}

auto Shared::TakeName(uint32_t zone_id, uint64_t now_ns) -> bool {
  std::lock_guard lock(mu_);
  return names_.Take(zone_id, now_ns);
}

auto NameBudget::Take(uint32_t zone_id, uint64_t now_ns) -> bool {
  if (per_s_ == 0) {
    return false;
  }
  constexpr double kNsPerSecond = 1e9;
  auto& b = buckets_[zone_id];
  const auto cap = static_cast<double>(per_s_);
  if (!b.seen) {
    b.tokens = cap;
    b.at_ns = now_ns;
    b.seen = true;
  } else if (now_ns > b.at_ns) {
    b.tokens = std::min(cap, b.tokens + (static_cast<double>(now_ns - b.at_ns) *
                                         cap / kNsPerSecond));
    b.at_ns = now_ns;
  }
  if (b.tokens < 1.0) {
    return false;
  }
  b.tokens -= 1.0;
  return true;
}

auto Shared::TryPend(uint8_t family, const decltype(Tuple::saddr)& source)
    -> Pend {
  std::array<uint8_t, kSourceKeyBytes> key{};
  key[0] = family;
  std::ranges::copy(source, key.begin() + 1);
  std::lock_guard lock(mu_);
  if (global_ >= limits_.global) {
    return Pend::kGlobalCap;
  }
  auto& n = per_source_[key];
  if (n >= limits_.per_source) {
    if (n == 0) {
      per_source_.erase(key);
    }
    return Pend::kSourceCap;
  }
  ++n;
  ++global_;
  return Pend::kOk;
}

void Shared::Unpend(uint8_t family, const decltype(Tuple::saddr)& source) {
  std::array<uint8_t, kSourceKeyBytes> key{};
  key[0] = family;
  std::ranges::copy(source, key.begin() + 1);
  std::lock_guard lock(mu_);
  auto it = per_source_.find(key);
  if (it != per_source_.end() && --it->second == 0) {
    per_source_.erase(it);
  }
  if (global_ > 0) {
    --global_;
  }
}

auto Worker::FlowIdHash::operator()(const FlowId& id) const -> size_t {
  // FNV-1a: the tuple is attacker-chosen, but the table is per worker
  // and bounded by the caps, so a collision costs a probe, not memory.
  uint64_t h = kFnvOffset;
  for (uint8_t b : id) {
    h = (h ^ b) * kFnvPrime;
  }
  return static_cast<size_t>(h);
}

Worker::Worker(Shared* shared, CtMaps maps, Sender* sender, DropSink* drops)
    : shared_(shared), maps_(maps), sender_(sender), drops_(drops) {}

void Worker::Rebind(CtMaps maps, Sender* sender, DropSink* drops) {
  maps_ = maps;
  sender_ = sender;
  drops_ = drops;
}

auto Worker::IdOf(const Tuple& key) -> FlowId {
  FlowId id{};
  id[0] = key.family;
  std::ranges::copy(key.saddr, id.begin() + 1);
  std::ranges::copy(key.daddr, id.begin() + 1 + kAddrBytes);
  id[kIdSport] = static_cast<uint8_t>(key.sport >> kByteBits);
  id[kIdSport + 1] = static_cast<uint8_t>(key.sport);
  id[kIdDport] = static_cast<uint8_t>(key.dport >> kByteBits);
  id[kIdDport + 1] = static_cast<uint8_t>(key.dport);
  return id;
}

auto Worker::MapOf(uint8_t family) const -> CtMap* {
  return family == kFamilyIpv4 ? maps_.ct4 : maps_.ct6;
}

auto Worker::LookupEntry(const Tuple& key, ConnValue* out,
                         uint8_t proto) const -> bool {
  CtMap* map = MapOf(key.family);
  if (map == nullptr) {
    return false;
  }
  std::array<uint8_t, sizeof(ConnKey6)> buf{};
  return map->Lookup(KeyBytes(key, &buf, proto), out);
}

auto Worker::Pending() const -> size_t {
  return static_cast<size_t>(
      std::ranges::count_if(
          flows_, [](const auto& kv) { return !kv.second.decided; }) +
      std::ranges::count_if(quic_flows_, [](const auto& kv) {
        return !kv.second.written && !kv.second.entry_decided;
      }));
}

auto Worker::Retained() const -> size_t {
  return Flows() - Pending();
}

auto Worker::ServerHop(const Flow& flow) const -> Hop {
  Hop hop{.ifindex = flow.egress_ifindex, .local = flow.local};
  if (maps_.hops != nullptr) {
    hop.link = maps_.hops->Lookup(flow.key);
  }
  return hop;
}

auto Worker::ServerHop(const QuicFlow& flow) const -> Hop {
  Hop hop{.ifindex = flow.egress_ifindex, .local = flow.local};
  if (maps_.hops != nullptr) {
    hop.link = maps_.hops->Lookup(flow.key);
  }
  return hop;
}

void Worker::Uncount(Flow& flow) {
  if (flow.counted) {
    shared_->Unpend(flow.wire.family, flow.wire.saddr);
    shared_->counters.pending.fetch_sub(1, std::memory_order_relaxed);
    flow.counted = false;
  }
}

void Worker::Free(const FlowId& id) {
  auto it = flows_.find(id);
  if (it == flows_.end()) {
    return;
  }
  Uncount(it->second);
  if (it->second.decided) {
    shared_->counters.retained.fetch_sub(1, std::memory_order_relaxed);
  }
  flows_.erase(it);
}

void Worker::OnRecord(std::span<const uint8_t> record, uint64_t now_ns) {
  Counters& c = shared_->counters;
  Bump(c.events);
  auto ev = DecodeEvent(record);
  if (!ev) {
    Bump(c.bad_events);
    return;
  }
  // An IPv6 segment behind extension headers (the park parses through
  // them, milestone 6): its TCP header is at `l4_off`. The headers
  // between are not carried on; the bytes held, placed and re-injected
  // are the fixed header's and TCP's, the next header made TCP.
  std::vector<uint8_t> flat;
  if (ev->family == kFamilyIpv6 && ev->l4_off > kIpv6Fixed &&
      ev->l4_off < ev->data.size() && ev->l4_off <= ev->pkt_len) {
    size_t cut = ev->l4_off - kIpv6Fixed;
    flat.assign(ev->data.begin(), ev->data.begin() + kIpv6Fixed);
    flat.insert(flat.end(), ev->data.begin() + ev->l4_off, ev->data.end());
    flat[kIpv6NextHeader] = ev->proto;
    size_t payload =
        std::min<size_t>(ev->pkt_len, ev->data.size()) - ev->l4_off;
    flat[kIpv6PayloadLen] = static_cast<uint8_t>(payload >> kByteBits);
    flat[kIpv6PayloadLen + 1] = static_cast<uint8_t>(payload);
    ev->data = flat;
    ev->pkt_len -= static_cast<uint32_t>(cut);
    ev->l4_off = kIpv6Fixed;
    Bump(c.ext_headers);
  }
  if (ev->proto == kIpProtoUdp) {
    OnDatagram(*ev, now_ns);
    return;
  }
  auto info = ReadHeader(ev->data);
  size_t avail = std::min<size_t>(ev->data.size(), ev->pkt_len);
  if (!info || info->len > avail || ev->key.family != ev->family) {
    Bump(c.bad_events);
    return;
  }
  if (ev->kind == Kind::kGuard) {
    Bump(c.guard_events);
  }
  Copy copy;
  copy.header = ev->data.first(info->len);
  copy.payload = ev->data.subspan(info->len, avail - info->len);
  copy.seq = SeqOf(copy.header).value_or(0);
  copy.ack = AckOf(copy.header).value_or(0);
  copy.has_ack = (copy.header[info->l3_len + kTcpFlagsAt] & kTcpAck) != 0;
  copy.gso_size = ev->gso_size;

  FlowId id = IdOf(ev->key);
  auto it = flows_.find(id);
  if (it != flows_.end() && it->second.re.Base() != ev->base_seq) {
    // Another connection on the tuple: the datapath made the entry
    // pending again at its SYN.
    Free(id);
    it = flows_.end();
  }
  if (it == flows_.end()) {
    OnUnknown(*ev, copy, now_ns);
    return;
  }
  Flow& flow = it->second;
  if (flow.decided) {
    // A guarded copy, or a pending one queued before the verdict: the
    // decided bytes go out in its place, its own bytes past them.
    Resend(flow, flow.re.Frozen(), copy, &c.guard_resends);
    return;
  }
  if (ev->egress_ifindex != 0) {
    flow.egress_ifindex = ev->egress_ifindex;
  }
  flow.ingress_ifindex = ev->ifindex;
  // The pick, the ruleset it is an entry of and the zone, all from the
  // latest copy: a reload between two copies of a flow swaps the
  // program that parks it, and the flow is decided by the program it
  // last met, whole.
  flow.tail = ev->tail;
  flow.stamp = ev->stamp;
  flow.cgroups = ev->cgroups;
  flow.zone_id = ev->zone_id;
  Place(flow, copy, now_ns);
}

void Worker::OnUnknown(const Event& ev, const Copy& copy, uint64_t now_ns) {
  Counters& c = shared_->counters;
  ConnValue entry{};
  if (!LookupEntry(ev.key, &entry)) {
    // Reaped or evicted: the datapath drops the flow's data as an
    // orphan from now on, and so does this.
    Bump(c.late_dropped);
    return;
  }
  auto state = static_cast<State>(entry.l7_state);
  if (state == State::kDeny || state == State::kNone) {
    Bump(c.late_dropped);
    return;
  }
  if (state == State::kAllow && entry.l7_guard == 0) {
    // Decided, the guard over, and let go here: the copy was in the
    // ring before the verdict reached the datapath. Its bytes go on as
    // they are; the server has acknowledged the decided ones, so it
    // discards any other version of them.
    Flow late(ev.base_seq);
    late.key = ev.key;
    late.egress_ifindex = ev.egress_ifindex;
    late.local = (ev.flags & kFlagLocal) != 0;
    Resend(late, 0, copy, &c.late_reinjected);
    return;
  }
  if (state == State::kAllow) {
    // Guarded, and its bytes not here: this f-l7 started after the
    // verdict. Decided again from the client's retransmissions, as a
    // pending flow is (decision 5).
    Bump(c.redecided);
  }
  auto policy = shared_->GetPolicy();
  FlowId id = IdOf(ev.key);
  Flow& flow = flows_.try_emplace(id, ev.base_seq).first->second;
  flow.key = ev.key;
  flow.wire = ev.wire.family != 0 ? ev.wire : ev.key;
  flow.zone_id = ev.zone_id;
  flow.ingress_ifindex = ev.ifindex;
  flow.egress_ifindex = ev.egress_ifindex;
  flow.local = (ev.flags & kFlagLocal) != 0;
  flow.tail = ev.tail;
  flow.stamp = ev.stamp;
  flow.cgroups = ev.cgroups;
  flow.created_ns = now_ns;
  flow.progress_ns = now_ns;
  flow.deadline_ns = now_ns + shared_->GetLimits().hello_timeout_ns;
  flow.client_ack = copy.ack;
  Bump(c.flows);
  if (state == State::kPending && entry.l7_released > 0) {
    // An f-l7 before this one released the head, and the server has
    // it: the client will not send it again, and what it may send in
    // its place is not what the server got. Not decided by name, and
    // not left to the deadline: the zone's fail mode, now.
    flow.lost = entry.l7_released;
    if (copy.has_ack) {
      flow.client_ack = copy.ack;
    }
    flow.re.Place(copy.seq, copy.payload, copy.header, copy.gso_size);
    LostHead(flow, now_ns);
    return;
  }
  auto pend = shared_->TryPend(flow.wire.family, flow.wire.saddr);
  switch (pend) {
    case Shared::Pend::kOk:
      flow.counted = true;
      c.pending.fetch_add(1, std::memory_order_relaxed);
      break;
    case Shared::Pend::kSourceCap:
    case Shared::Pend::kGlobalCap: {
      Bump(pend == Shared::Pend::kGlobalCap ? c.cap_global : c.cap_source);
      DropNotice notice;
      notice.ts_ns = now_ns;
      notice.zone_id = flow.zone_id;
      notice.refused = true;
      notice.policy_id = policy ? policy->ruleset.policy_id : 0;
      notice.wire = flow.wire;
      notice.ifindex = flow.ingress_ifindex;
      Deny(flow, kRuleNone, notice);
      return;
    }
  }
  Place(flow, copy, now_ns);
}

void Worker::Place(Flow& flow, const Copy& copy, uint64_t now_ns) {
  if (copy.has_ack) {
    flow.client_ack = copy.ack;
  }
  auto placed =
      flow.re.Place(copy.seq, copy.payload, copy.header, copy.gso_size);
  if (placed.frozen_hits > 0) {
    // The client resends bytes the server was sent already (a
    // released prefix): they go out again as sent, never in its new
    // version.
    Resend(flow, flow.re.Frozen(), copy, &shared_->counters.frozen_resends);
  }
  if (!placed.grew) {
    return;
  }
  flow.progress_ns = now_ns;
  auto facts = ExtractFacts(flow.re.Prefix());
  if (facts.status == Extraction::kNeedMore) {
    return;
  }
  Decide(flow, facts.facts, now_ns);
}

// The stamp is a ruleset's, the times u64: not swapped by mistake.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
auto Worker::PolicyToDecide(uint32_t stamp, uint64_t deadline_ns,
                            uint64_t now_ns, bool* wait)
    -> std::shared_ptr<const Policy> {
  auto policy = shared_->PolicyFor(stamp, now_ns);
  // Not here yet: fwd attaches a reload's programs before it hands the
  // ruleset they were compiled with (and offers it ahead only when f-l7
  // is connected). Any other ruleset's decision may be wrong: an entry
  // the datapath picked is another rule there, and a rule by name may
  // be another rule or none. So the flow waits, held as before, until
  // the ruleset comes or its deadline passes.
  *wait = policy == nullptr && now_ns < deadline_ns;
  return policy;
}

void Worker::Decide(Flow& flow, const Facts& facts, uint64_t now_ns) {
  Counters& c = shared_->counters;
  bool wait = false;
  auto policy = PolicyToDecide(flow.stamp, flow.deadline_ns, now_ns, &wait);
  if (wait) {
    if (!flow.waiting) {
      flow.waiting = true;
      Bump(c.ruleset_waits);
    }
    return;
  }
  if (policy == nullptr && flow.waiting) {
    Bump(c.ruleset_unknown);
  }
  if (policy != nullptr && policy != shared_->GetPolicy()) {
    Bump(c.ruleset_not_in_force);
  }
  if (!facts.tls_present && !facts.http_present) {
    Bump(c.absent);
  }
  DropNotice notice;
  notice.ts_ns = now_ns;
  notice.zone_id = flow.zone_id;
  notice.wire = flow.wire;
  notice.ifindex = flow.ingress_ifindex;
  const ZoneRules* zone = nullptr;
  if (policy) {
    notice.policy_id = policy->ruleset.policy_id;
    auto z = policy->ruleset.zones.find(flow.zone_id);
    if (z != policy->ruleset.zones.end()) {
      zone = &z->second;
    }
  }
  if (zone == nullptr) {
    // A held flow with no rules to decide it: the bundle and the
    // ruleset disagree, or no ruleset came yet. Fail closed.
    Bump(c.unknown_zone);
    notice.refused = true;
    Deny(flow, kRuleNone, notice);
    return;
  }
  FlowView view;
  view.wire = flow.wire;
  view.tail = flow.tail;
  view.cgroups = flow.cgroups;
  auto d = Evaluate(*zone, facts, view, policy->tables);
  // The name, for `show l7 flows`: a denied flow's always, an allowed
  // one's only where the zone asks for it (decision 3). Said before
  // the verdict acts, since Allow and Deny may free the flow.
  bool tell = !d.name.empty() &&
                    (d.state != State::kAllow || zone->names == Names::kAll);
  // An allowed name is a flow record at fwd: at most so many a second
  // a zone. A denied one is a drop and always said.
  if (tell && d.state == State::kAllow) {
    tell = shared_->TakeName(flow.zone_id, now_ns);
    Bump(tell ? c.names_recorded : c.names_suppressed);
  }
  if (tell && drops_ != nullptr) {
    NameNotice named;
    named.ts_ns = now_ns;
    named.allowed = d.state == State::kAllow;
    named.zone_id = flow.zone_id;
    named.rule = d.rule;
    named.block_rule = d.block_rule;
    named.ifindex = flow.ingress_ifindex;
    named.policy_id = notice.policy_id;
    named.key = flow.key;
    named.wire = flow.wire;
    named.name = d.name;
    drops_->Named(named);
  }
  notice.block_rule = d.block_rule;
  notice.name = d.name;
  if (d.state == State::kAllow) {
    auto label = LabelFor(*policy, *zone, d.rule);
    if (label) {
      Allow(flow, *label, now_ns);
      return;
    }
    // Allowed by a rule the ruleset in force, whose programs forward
    // the flow now, does not have: refused below, as the new programs
    // would drop it (f/l7/decided.h).
  }
  if (d.state != State::kDeny) {
    notice.refused = true;
  }
  Deny(flow, d.rule, notice);
}

auto Worker::LabelFor(const Policy& policy, const ZoneRules& zone,
                      uint8_t rule) -> std::optional<Label> {
  auto own = LabelOf(zone, rule).value_or(Label{.rule = rule, .tag = 0});
  if (!shared_->IsOlder(&policy)) {
    // The ruleset in force, or one offered ahead whose program parked
    // the copy: its entry is the one its program has.
    return own;
  }
  auto in_force = shared_->GetPolicy();
  if (!in_force) {
    return own;
  }
  Counters& c = shared_->counters;
  auto z = in_force->ruleset.zones.find(zone.zone_id);
  auto carried = z == in_force->ruleset.zones.end()
                     ? std::nullopt
                     : Carry(zone, rule, z->second);
  if (!carried) {
    Bump(c.decided_rule_gone);
  } else if (!(*carried == own)) {
    Bump(c.decided_carried);
  }
  return carried;
}

void Worker::Allow(Flow& flow, Label label, uint64_t now_ns) {
  Counters& c = shared_->counters;
  FlowId id = IdOf(flow.key);
  size_t decided = std::min(flow.re.Contiguous(), kGuardMax);
  std::array<uint8_t, sizeof(ConnKey6)> buf{};
  CtMap* map = MapOf(flow.key.family);
  Verdict verdict;
  verdict.state = State::kAllow;
  verdict.guard = static_cast<uint16_t>(decided);
  verdict.rule = label.rule;
  verdict.tag = label.tag;
  // The verdict before the bytes: a server's answer may come back
  // before the last send returns, and must meet an allowed flow.
  auto written =
      map == nullptr
          ? WriteResult::kGone
          : WriteVerdict(*map, KeyBytes(flow.key, &buf), flow.re.Base(),
                         verdict);
  if (written != WriteResult::kWritten) {
    Bump(written == WriteResult::kGone ? c.verdict_gone : c.verdict_failed);
    Free(id);
    return;
  }
  IfSink sink(sender_, ServerHop(flow), &c);
  auto sent = BuildSegments(
      flow.re, {.from = flow.re.Frozen(), .to = decided}, sink);
  if (sent.error != BuildError::kNone) {
    Bump(c.build_errors);
  }
  // Bytes past a gap after the decided ones: allowed, and sent too,
  // rather than left for the client's retransmission timer.
  if (flow.re.Top() > decided) {
    BuildSegments(flow.re, {.from = decided, .to = flow.re.Top()}, sink);
  }
  flow.re.Freeze(decided);
  Bump(c.allowed);
  Uncount(flow);
  flow.decided = true;
  flow.decided_ns = now_ns;
  flow.checked_ns = now_ns;
  c.retained.fetch_add(1, std::memory_order_relaxed);
  if (decided == 0) {
    // Nothing to guard: the datapath has no guard to clear.
    Free(id);
  }
}

void Worker::Deny(Flow& flow, uint8_t rule, const DropNotice& notice) {
  Counters& c = shared_->counters;
  FlowId id = IdOf(flow.key);
  std::array<uint8_t, sizeof(ConnKey6)> buf{};
  CtMap* map = MapOf(flow.key.family);
  Verdict verdict;
  verdict.state = State::kDeny;
  verdict.rule = rule;
  if (map != nullptr) {
    auto written = WriteVerdict(*map, KeyBytes(flow.key, &buf),
                                flow.re.Base(), verdict);
    if (written == WriteResult::kGone) {
      Bump(c.verdict_gone);
    } else if (written == WriteResult::kFailed) {
      Bump(c.verdict_failed);
    }
  }
  // A RST to each side, each at the sequence number its receiver
  // expects (§ 2.9): the server has a real socket since the handshake
  // passed, and the client is waiting for an answer.
  DenyRsts rsts;
  rsts.key = flow.key;
  rsts.wire = flow.wire;
  rsts.base = flow.re.Base();
  // Where the server's next byte is: past what this f-l7 released,
  // or what an earlier one did.
  rsts.frozen = std::max(flow.re.Frozen(), flow.lost);
  rsts.client_ack = flow.client_ack;
  // A RST is built with its own TTL, not one hop down.
  Hop server = ServerHop(flow);
  server.local = false;
  RstSink sink(sender_, flow.wire,
               {.client = Hop{.ifindex = flow.ingress_ifindex},
                .server = server},
               &c);
  BuildDenyRsts(rsts, sink);
  Bump(c.denied);
  if (drops_ != nullptr) {
    drops_->Dropped(notice);
  }
  Free(id);
}

void Worker::Release(Flow& flow, uint64_t now_ns) {
  // The client resends only its first unacknowledged segment after a
  // timeout: a held head with a lost tail would never be completed.
  // The prefix goes on (it is inert: no server acts on part of a
  // record or of a head) and is frozen from now on (§ 2.8).
  IfSink sink(sender_, ServerHop(flow), &shared_->counters);
  BuildSegments(flow.re,
                {.from = flow.re.Frozen(), .to = flow.re.Contiguous()}, sink);
  flow.re.Freeze(flow.re.Contiguous());
  flow.progress_ns = now_ns;
  Bump(shared_->counters.released);
  // Said in the entry, for an f-l7 that starts before the verdict: the
  // server has these bytes, and the client will not send them again.
  if (CtMap* map = MapOf(flow.key.family); map != nullptr) {
    std::array<uint8_t, sizeof(ConnKey6)> buf{};
    WriteReleased(*map, KeyBytes(flow.key, &buf), flow.re.Base(),
                  static_cast<uint16_t>(std::min(flow.re.Frozen(), kGuardMax)));
  }
}

void Worker::LostHead(Flow& flow, uint64_t now_ns) {
  Counters& c = shared_->counters;
  // The fail mode of the zone as the flow's own ruleset has it, else as
  // the one in force does.
  auto policy = shared_->PolicyFor(flow.stamp, now_ns);
  if (!policy) {
    policy = shared_->GetPolicy();
  }
  const ZoneRules* zone = nullptr;
  if (policy) {
    auto z = policy->ruleset.zones.find(flow.zone_id);
    if (z != policy->ruleset.zones.end()) {
      zone = &z->second;
    }
  }
  if (zone != nullptr && zone->fail == FailMode::kBypass) {
    // As the datapath's bypass: allowed uninspected, nothing guarded.
    FlowId id = IdOf(flow.key);
    std::array<uint8_t, sizeof(ConnKey6)> buf{};
    CtMap* map = MapOf(flow.key.family);
    Verdict verdict;
    verdict.state = State::kAllow;
    verdict.rule = kRuleBypass;
    // The bypass entry's tag, as the park writes it.
    verdict.tag = LabelOf(*zone, kRuleBypass).value_or(Label{}).tag;
    auto written = map == nullptr
                       ? WriteResult::kGone
                       : WriteVerdict(*map, KeyBytes(flow.key, &buf),
                                      flow.re.Base(), verdict);
    if (written != WriteResult::kWritten) {
      Bump(written == WriteResult::kGone ? c.verdict_gone : c.verdict_failed);
      Free(id);
      return;
    }
    // What is held past the released head goes on; a byte of the head
    // itself is the server's already.
    IfSink sink(sender_, ServerHop(flow), &c);
    BuildSegments(flow.re, {.from = flow.lost, .to = flow.re.Top()}, sink);
    Bump(c.lost_head_bypass);
    Free(id);
    return;
  }
  // Closed (or no rules for the zone): both ends reset, refused as a
  // cap refuses, at the sequence numbers each expects.
  DropNotice notice;
  notice.ts_ns = now_ns;
  notice.zone_id = flow.zone_id;
  notice.refused = true;
  notice.policy_id = policy ? policy->ruleset.policy_id : 0;
  notice.wire = flow.wire;
  notice.ifindex = flow.ingress_ifindex;
  Bump(c.lost_head_reset);
  Deny(flow, kRuleNone, notice);
}

void Worker::Resend(const Flow& flow, size_t upto, const Copy& copy,
                    std::atomic<uint64_t>* counter) {
  Counters& c = shared_->counters;
  HeldCopy held;
  held.header = copy.header;
  held.seq = copy.seq;
  held.payload = copy.payload;
  held.gso_size = copy.gso_size;
  std::span<const uint8_t> decided = flow.re.Bytes().first(
      std::min(upto, flow.re.Bytes().size()));
  if (!flow.decided && upto > 0) {
    // Pending: only the frozen part goes out; the rest of the copy is
    // held like any other byte of an undecided flow.
    auto off = static_cast<int32_t>(copy.seq - flow.re.Base());
    int64_t keep =
        std::clamp<int64_t>(static_cast<int64_t>(upto) - off, 0,
                            static_cast<int64_t>(copy.payload.size()));
    held.payload = copy.payload.first(static_cast<size_t>(keep));
  }
  IfSink sink(sender_, ServerHop(flow), &c);
  auto r = BuildResend(flow.re.Base(), decided, held, sink);
  if (r.error != BuildError::kNone) {
    Bump(c.build_errors);
  }
  if (r.packets > 0) {
    Bump(*counter);
  }
}

void Worker::Sweep(uint64_t now_ns) {
  SweepQuic(now_ns);
  const Limits& limits = shared_->GetLimits();
  std::vector<FlowId> done;
  std::vector<FlowId> due;
  std::vector<FlowId> ready;
  for (auto& [id, flow] : flows_) {
    if (flow.decided) {
      if (now_ns - flow.decided_ns > limits.retain_ns) {
        Bump(shared_->counters.retain_timeout);
        done.push_back(id);
        continue;
      }
      if (now_ns - flow.checked_ns < limits.retain_check_ns) {
        continue;
      }
      flow.checked_ns = now_ns;
      ConnValue entry{};
      if (!LookupEntry(flow.key, &entry) ||
          static_cast<State>(entry.l7_state) != State::kAllow ||
          entry.l7_guard == 0 || entry.l7_base != flow.re.Base()) {
        done.push_back(id);
      }
      continue;
    }
    if (now_ns >= flow.deadline_ns) {
      due.push_back(id);
      continue;
    }
    if (flow.waiting) {
      // Whole, and never released: its bytes wait for its ruleset.
      if (shared_->PolicyFor(flow.stamp, now_ns)) {
        ready.push_back(id);
      }
      continue;
    }
    if (flow.re.Contiguous() > flow.re.Frozen() &&
        now_ns - flow.progress_ns >= limits.stall_release_ns) {
      Release(flow, now_ns);
    }
  }
  for (const auto& id : done) {
    Free(id);
  }
  for (const auto& id : ready) {
    auto it = flows_.find(id);
    if (it == flows_.end()) {
      continue;
    }
    // Its ruleset came: decided as it would have been at once.
    auto facts = ExtractFacts(it->second.re.Prefix());
    Decide(it->second,
           facts.status == Extraction::kNeedMore
               ? FinalFacts(it->second.re.Prefix()).facts
               : facts.facts,
           now_ns);
  }
  for (const auto& id : due) {
    auto it = flows_.find(id);
    if (it == flows_.end()) {
      continue;
    }
    // The hello or head never became whole: decided by what the bytes
    // say now, the fields they cannot give absent (§ 2.12).
    Bump(shared_->counters.deadline);
    auto facts = FinalFacts(it->second.re.Prefix());
    Decide(it->second, facts.facts, now_ns);
  }
}

}  // namespace f::l7
