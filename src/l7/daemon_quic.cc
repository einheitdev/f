/// @file daemon_quic.cc
/// @brief f-l7's QUIC flows: held Initials read, decided, sent on
/// (daemon.h; LAYER7_REDESIGN.md § 4).
///
/// A UDP flow the park holds sends f-l7 a copy of each datagram while
/// it is pending (at most `kCopiesUdp`): the client's first Initials.
/// They are read with `quic::InitialReader` (the Initial keys from the
/// first DCID, header protection off, AES-128-GCM opened, CRYPTO placed
/// by offset), and once the ClientHello is whole, or cannot become one,
/// the zone's rules decide with its fields. Allowed: the verdict is
/// written, then the held datagrams go to the server as they came, the
/// TTL or hop limit one less, a datagram whose CRYPTO bytes disagree
/// with the ones decided on never; as frames on the link the rules sent
/// them by where the datapath recorded one (`fwl_l7_hop`), as for TCP.
/// Denied: the verdict is written and the datagrams discarded; QUIC has
/// no reset a box could send.
///
/// The guard. After the verdict the datapath still copies a client
/// datagram whose first packet is an Initial (or another version's
/// long header), and drops it: a QUIC server tells connections apart
/// by their connection IDs, not the tuple, so a client may open a
/// second connection on an allowed tuple, or retransmit the first
/// one's Initials with other bytes. Each such datagram is checked: one
/// of the decided connection (its DCID, or the server's, which the
/// client takes after the server's first answer: Initial keys stay the
/// first DCID's) whose CRYPTO agrees is sent on; one that disagrees is
/// dropped; another connection's is read and decided for itself, and
/// sent on or dropped by that decision. The guard does not end while
/// f-l7 holds the flow (`Limits::retain_ns`); after that, a datagram
/// the datapath copies starts a flow of its own the same way.

#include <algorithm>
#include <array>
#include <cstring>
#include <utility>

#include "f/l7/daemon.h"
#include "f/l7/quic.h"

namespace f::l7 {

namespace {

constexpr uint8_t kAllowState = static_cast<uint8_t>(State::kAllow);
constexpr uint8_t kDenyState = static_cast<uint8_t>(State::kDeny);
constexpr uint8_t kNoneState = static_cast<uint8_t>(State::kNone);
// Connections a client may open on one tuple that f-l7 decides apart.
constexpr size_t kQuicConnsMax = 4;

void Bump(std::atomic<uint64_t>& c) {
  c.fetch_add(1, std::memory_order_relaxed);
}

/// `quic.version` of a flow whose first long header had `version` (0:
/// none was read).
auto VersionOf(uint32_t version) -> QuicVersion {
  switch (version) {
    case 0:
      return QuicVersion::kAbsent;
    case quic::kVersion1:
      return QuicVersion::kV1;
    case quic::kVersion2:
      return QuicVersion::kV2;
    default:
      return QuicVersion::kOther;
  }
}

/// The fields of a QUIC flow's Initials: its ClientHello's, or none,
/// and the version of its first long header.
auto QuicFacts(const quic::InitialReader& reader) -> Facts {
  Facts f;
  f.quic_version = VersionOf(reader.Version());
  if (reader.Status() != quic::HelloStatus::kHello) {
    return f;
  }
  const ClientHello& h = reader.Tls().hello;
  f.tls_present = true;
  f.sni_status = h.sni_status;
  f.sni = h.sni;
  f.alpn_status = h.alpn_status;
  f.alpn = h.alpn;
  f.ech = h.ech ? Ech::kPresent : Ech::kNone;
  return f;
}

}  // namespace

void Worker::OnDatagram(const Event& ev, uint64_t now_ns) {
  Counters& c = shared_->counters;
  auto info = ReadDatagram(ev.data);
  if (!info || (ev.flags & kFlagTruncated) != 0) {
    // Cut short by the copy, or not a datagram the park holds: nothing
    // to read and nothing that could be sent on whole.
    Bump(c.bad_events);
    return;
  }
  size_t length = info->payload_at + info->payload_len;
  std::span<const uint8_t> packet = ev.data.first(length);
  auto payload = packet.subspan(info->payload_at, info->payload_len);
  FlowId id = IdOf(ev.key);
  auto it = quic_flows_.find(id);
  if (it != quic_flows_.end() && it->second.base != ev.base_seq) {
    // Another flow on the tuple: the datapath made its entry pending
    // again (the old one expired).
    FreeQuic(id);
    it = quic_flows_.end();
  }
  if (it == quic_flows_.end()) {
    ConnValue entry{};
    if (!LookupEntry(ev.key, &entry, kIpProtoUdp) ||
        entry.l7_state == kDenyState || entry.l7_state == kNoneState) {
      Bump(c.late_dropped);
      return;
    }
    QuicFlow& flow = quic_flows_.try_emplace(id).first->second;
    flow.base = ev.base_seq;
    flow.key = ev.key;
    flow.local = (ev.flags & kFlagLocal) != 0;
    flow.wire = ev.wire.family != 0 ? ev.wire : ev.key;
    flow.zone_id = ev.zone_id;
    flow.created_ns = now_ns;
    // An entry allowed already, and a flow this f-l7 does not hold:
    // a guarded datagram after a restart or after the flow was let go.
    // Each connection is decided for itself; the entry stays as it is.
    flow.entry_decided = entry.l7_state == kAllowState;
    Bump(c.flows);
    Bump(c.quic_flows);
    if (!flow.entry_decided) {
      auto pend = shared_->TryPend(flow.wire.family, flow.wire.saddr);
      if (pend != Shared::Pend::kOk) {
        Bump(pend == Shared::Pend::kGlobalCap ? c.cap_global : c.cap_source);
        flow.ingress_ifindex = ev.ifindex;
        DropNotice notice;
        notice.ts_ns = now_ns;
        notice.zone_id = flow.zone_id;
        notice.proto = kIpProtoUdp;
        notice.refused = true;
        auto policy = shared_->GetPolicy();
        notice.policy_id = policy ? policy->ruleset.policy_id : 0;
        notice.wire = flow.wire;
        notice.ifindex = ev.ifindex;
        flow.conns.emplace_back();
        DenyQuic(flow, kRuleNone, notice);
        return;
      }
      flow.counted = true;
      c.pending.fetch_add(1, std::memory_order_relaxed);
    }
    it = quic_flows_.find(id);
  }
  QuicFlow& flow = it->second;
  flow.ingress_ifindex = ev.ifindex;
  if (ev.egress_ifindex != 0) {
    flow.egress_ifindex = ev.egress_ifindex;
  }
  flow.tail = ev.tail;
  flow.stamp = ev.stamp;
  flow.cgroups = ev.cgroups;
  // The connection this datagram is of: a decided one it agrees or
  // disagrees with, an undecided one it adds to, or a new one.
  for (size_t i = 0; i < flow.conns.size(); ++i) {
    QuicConn& conn = flow.conns[i];
    auto kind = conn.reader.Done() ? conn.reader.Check(payload)
                                   : conn.reader.Add(payload);
    if (kind == quic::DatagramKind::kForeign) {
      continue;
    }
    if (kind == quic::DatagramKind::kConflict ||
        kind == quic::DatagramKind::kMalformed) {
      // Other bytes where the hello was read, or an Initial of this
      // connection that does not open: never sent on.
      Bump(c.quic_unsent);
      return;
    }
    if (kind == quic::DatagramKind::kOther && conn.reader.Done() &&
        conn.reader.Status() != quic::HelloStatus::kNotQuic &&
        quic::ReadLongHeader(payload).first.type ==
            quic::PacketType::kOtherVersion) {
      // Another version's long header on a tuple decided as QUIC: a
      // connection of its own. (A 0-RTT, Handshake or short header
      // packet copied before the verdict is the decided connection's.)
      continue;
    }
    if (conn.decided) {
      if (conn.allowed) {
        SendDatagram(flow, packet, &c.quic_guard_sent);
      } else {
        Bump(c.quic_guard_dropped);
      }
      return;
    }
    if (conn.held.size() < kCopiesUdp) {
      conn.held.emplace_back(packet.begin(), packet.end());
    }
    if (conn.reader.Done()) {
      DecideQuic(flow, i, now_ns);
    }
    return;
  }
  if (flow.conns.size() >= kQuicConnsMax) {
    Bump(c.quic_guard_dropped);
    return;
  }
  // A connection the flow does not have yet: its first (the flow's own,
  // while the entry is pending) or another on the tuple.
  QuicConn& conn = flow.conns.emplace_back();
  conn.deadline_ns = now_ns + shared_->GetLimits().hello_timeout_ns;
  auto kind = conn.reader.Add(payload);
  if (kind == quic::DatagramKind::kInitial ||
      kind == quic::DatagramKind::kOther) {
    conn.held.emplace_back(packet.begin(), packet.end());
  } else {
    Bump(c.quic_unsent);
  }
  if (conn.reader.Done()) {
    DecideQuic(flow, flow.conns.size() - 1, now_ns);
  }
}

// The index is a position and the time a u64: not swapped by mistake.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void Worker::DecideQuic(QuicFlow& flow, size_t index, uint64_t now_ns) {
  Counters& c = shared_->counters;
  QuicConn& conn = flow.conns[index];
  // By the ruleset its datagrams were stamped with, as a TCP flow is
  // (Worker::PolicyToDecide): waiting for it until the deadline.
  bool wait = false;
  auto policy = PolicyToDecide(flow.stamp, conn.deadline_ns, now_ns, &wait);
  if (wait) {
    if (!conn.waiting) {
      conn.waiting = true;
      Bump(c.ruleset_waits);
    }
    return;
  }
  if (policy == nullptr && conn.waiting) {
    Bump(c.ruleset_unknown);
  }
  if (policy != nullptr && policy != shared_->GetPolicy()) {
    Bump(c.ruleset_not_in_force);
  }
  Facts facts = QuicFacts(conn.reader);
  if (!facts.tls_present) {
    Bump(c.absent);
  }
  DropNotice notice;
  notice.ts_ns = now_ns;
  notice.zone_id = flow.zone_id;
  notice.proto = kIpProtoUdp;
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
    Bump(c.unknown_zone);
    notice.refused = true;
    conn.decided = true;
    if (index == 0 && !flow.entry_decided) {
      DenyQuic(flow, kRuleNone, notice);
    } else {
      conn.held.clear();
    }
    return;
  }
  FlowView view;
  view.proto = kIpProtoUdp;
  view.wire = flow.wire;
  view.tail = flow.tail;
  view.cgroups = flow.cgroups;
  auto d = Evaluate(*zone, facts, view, policy->tables);
  std::optional<Label> label;
  if (d.state == State::kAllow) {
    label = LabelFor(*policy, *zone, d.rule);
    if (!label) {
      // Allowed by a rule the ruleset in force, whose programs forward
      // the flow now, does not have: refused, as they would drop it
      // (f/l7/decided.h).
      d.state = State::kPending;
    }
  }
  bool tell = !d.name.empty() &&
              (d.state != State::kAllow || zone->names == Names::kAll);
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
    named.proto = kIpProtoUdp;
    named.name = d.name;
    drops_->Named(named);
  }
  conn.decided = true;
  conn.allowed = d.state == State::kAllow;
  conn.rule = d.rule;
  bool owns_entry = index == 0 && !flow.entry_decided;
  if (conn.allowed) {
    if (owns_entry) {
      std::array<uint8_t, sizeof(ConnKey6)> buf{};
      CtMap* map = MapOf(flow.key.family);
      Verdict verdict;
      verdict.state = State::kAllow;
      verdict.rule = label->rule;
      verdict.tag = label->tag;
      // The verdict before the datagrams: the server's answer must meet
      // an allowed flow.
      auto written =
          map == nullptr
              ? WriteResult::kGone
              : WriteVerdict(*map, KeyBytes(flow.key, &buf, kIpProtoUdp),
                             flow.base, verdict);
      if (written != WriteResult::kWritten) {
        Bump(written == WriteResult::kGone ? c.verdict_gone
                                           : c.verdict_failed);
        FreeQuic(IdOf(flow.key));
        return;
      }
      flow.written = true;
      flow.decided_ns = now_ns;
      UncountQuic(flow);
      c.retained.fetch_add(1, std::memory_order_relaxed);
    }
    Bump(c.allowed);
    for (const auto& dg : conn.held) {
      SendDatagram(flow, dg, &c.quic_sent);
    }
    conn.held.clear();
    return;
  }
  notice.block_rule = d.block_rule;
  notice.name = d.name;
  if (d.state != State::kDeny) {
    notice.refused = true;
  }
  if (owns_entry) {
    DenyQuic(flow, d.rule, notice);
    return;
  }
  // Another connection on an allowed tuple, denied: its datagrams are
  // dropped, the tuple's entry left as it is.
  Bump(c.denied);
  Bump(c.quic_guard_dropped);
  conn.held.clear();
  if (drops_ != nullptr) {
    drops_->Dropped(notice);
  }
}

void Worker::DenyQuic(QuicFlow& flow, uint8_t rule, const DropNotice& notice) {
  Counters& c = shared_->counters;
  std::array<uint8_t, sizeof(ConnKey6)> buf{};
  CtMap* map = MapOf(flow.key.family);
  Verdict verdict;
  verdict.state = State::kDeny;
  verdict.rule = rule;
  if (map != nullptr) {
    auto written =
        WriteVerdict(*map, KeyBytes(flow.key, &buf, kIpProtoUdp), flow.base,
                     verdict);
    if (written == WriteResult::kGone) {
      Bump(c.verdict_gone);
    } else if (written == WriteResult::kFailed) {
      Bump(c.verdict_failed);
    }
  }
  Bump(c.denied);
  if (drops_ != nullptr) {
    drops_->Dropped(notice);
  }
  FreeQuic(IdOf(flow.key));
}

void Worker::SendDatagram(const QuicFlow& flow,
                          std::span<const uint8_t> packet,
                          std::atomic<uint64_t>* counter) {
  Counters& c = shared_->counters;
  std::array<uint8_t, kCopyMax> out{};
  size_t n = ForwardDatagram(packet, out);
  if (n == 0) {
    Bump(c.build_errors);
    return;
  }
  // On the link the rules sent the held datagram by (the datapath
  // records it before the copy reaches f-l7), else by the raw socket out
  // of the interface the park's FIB lookup named.
  if (!SendCounted(sender_, std::span<const uint8_t>(out).first(n),
                   ServerHop(flow), &c)) {
    return;
  }
  Bump(c.packets_sent);
  Bump(*counter);
}

void Worker::UncountQuic(QuicFlow& flow) {
  if (flow.counted) {
    shared_->Unpend(flow.wire.family, flow.wire.saddr);
    shared_->counters.pending.fetch_sub(1, std::memory_order_relaxed);
    flow.counted = false;
  }
}

void Worker::FreeQuic(const FlowId& id) {
  auto it = quic_flows_.find(id);
  if (it == quic_flows_.end()) {
    return;
  }
  UncountQuic(it->second);
  if (it->second.written) {
    shared_->counters.retained.fetch_sub(1, std::memory_order_relaxed);
  }
  quic_flows_.erase(it);
}

void Worker::SweepQuic(uint64_t now_ns) {
  const Limits& limits = shared_->GetLimits();
  std::vector<FlowId> done;
  std::vector<std::pair<FlowId, size_t>> due;
  std::vector<std::pair<FlowId, size_t>> ready;
  for (auto& [id, flow] : quic_flows_) {
    bool open = false;
    for (size_t i = 0; i < flow.conns.size(); ++i) {
      const QuicConn& conn = flow.conns[i];
      if (conn.decided) {
        continue;
      }
      open = true;
      if (now_ns >= conn.deadline_ns) {
        due.emplace_back(id, i);
      } else if (conn.waiting && shared_->PolicyFor(flow.stamp, now_ns)) {
        ready.emplace_back(id, i);
      }
    }
    // Kept for the guard while the retain time runs; a flow whose
    // first connection never got a datagram decided (it is due) or
    // that has one still open stays.
    uint64_t since = flow.written ? flow.decided_ns : flow.created_ns;
    if (!open && !flow.conns.empty() && now_ns - since > limits.retain_ns) {
      done.push_back(id);
    }
  }
  for (const auto& [id, i] : ready) {
    auto it = quic_flows_.find(id);
    if (it == quic_flows_.end() || i >= it->second.conns.size() ||
        it->second.conns[i].decided) {
      continue;
    }
    // Its ruleset came: decided as it would have been at once.
    DecideQuic(it->second, i, now_ns);
  }
  for (const auto& [id, i] : due) {
    auto it = quic_flows_.find(id);
    if (it == quic_flows_.end() || i >= it->second.conns.size()) {
      continue;
    }
    // The hello never became whole: decided by what the Initials say
    // by now, the fields they cannot give absent.
    Bump(shared_->counters.deadline);
    it->second.conns[i].reader.Finish();
    DecideQuic(it->second, i, now_ns);
  }
  for (const auto& id : done) {
    FreeQuic(id);
  }
}

}  // namespace f::l7
