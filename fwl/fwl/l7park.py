"""The Layer 7 park in an `@xdp` program: the C, and where it goes.

`f.planning/LAYER7_REDESIGN.md` § 2; `LAYER7_PHASE1.md` milestone 1.
A block that holds flows for f-l7 carries an `ast.L7Park`: the rule
index it sits at, the hold predicate (the packet part of its L7 rules,
from milestone 2's analyzer) and the zone's fail mode. The emitter
puts three things into the block's program:

- before the rules (and before `fwl_nat_denat`, so on the tuple as it
  arrives), `fwl_l7_wire` for a segment the hold predicate matches,
  which remembers the tuple the client sent to, and `fwl_l7_reply` for
  every other one;
- at the park's index, which the analyzer keeps after the block's
  rewrites, `fwl_l7_park` for a segment the hold predicate matches;
- in every other `@xdp` program of the bundle, `fwl_l7_reply` alone.

`fwl_l7_park` is the client-facing side. A SYN makes the flow's
conntrack entry PENDING with `l7_base` = ISN + 1 (making the entry if
the block's rewrites have not: an `@xdp` `redirect` makes none), and
passes. A pending flow's data segment is copied into the flow's ring
and dropped; its ACKs, FINs and RSTs pass. After f-l7's ALLOW a
segment passes, unless it reaches into the guarded range, which is
copied and dropped for f-l7 to answer with the decided bytes. A DENY
drops. A heartbeat older than a second is f-l7 gone: a pending flow's
data is dropped and both ends reset (closed) or the flow is allowed
uninspected (bypass), and a guard ends in either mode.

Two things are handed to the zone's tc ingress companion
(`l7_companion.py`, milestone 7), with a tag in the XDP metadata
(`fwl_l7_tag`): a Fast Open SYN the rules forwarded, which the park
marks and `fwl_l7_after` (around the entry program, `wrap`) passes up
with the port its redirect chose (`fwl_l7_note`), for the companion to
strip its data and send it there; and a fail-closed segment, for the
companion's RST to each side. Where no metadata can be had, the SYN is
dropped and the client's RST goes back by XDP_TX (`fwl_l7_rst_tx`).

`fwl_l7_reply` is the server-facing side, on the reverse key: a
denied flow's replies are dropped, and an acknowledgment past
`l7_base + l7_guard` ends the guard. Both sides refresh the entry and
mark it as a NAT anchor is marked (`fwl_ct_anchor_marks`), because
nothing else may: an entry the park made is keyed where no rule's
probe looks, and an entry the GC reaps while a flow idles turns the
flow's next segment into an orphan.

`fwl/fwl/l7_model.py` is the same state machine in Python, which
`fwl/tests/unit/test_l7_park.py` holds this C to.
"""
from __future__ import annotations

import re

from fwl import l7_abi
from fwl import l7_companion
from fwl import l7_guard
from fwl import l7_relabel
from fwl import log_abi

# What `fwl_l7_parse` found.
_PARSE_DEFS = """\
#define FWL_L7_P_OTHER 0
#define FWL_L7_P_TCP 1
#define FWL_L7_P_FRAG 2
#define FWL_L7_P_MALFORMED 3
#define FWL_L7_P_UDP 4
// What `fwl_l7_park` returns for a segment the block's rules go on
// with; every other value is the XDP action the segment ends with.
#define FWL_L7_GO (-1)
// ... and for a segment of a flow to one of the box's own addresses,
// which it does not hold: the block's rules go on with every L7 rule
// false for it.
#define FWL_L7_LOCAL (-2)
// EEXIST, which `bpf_map_update_elem` returns negated for an entry
// BPF_NOEXIST finds there.
#define FWL_L7_EEXIST 17
// What `fwl_l7_term_wire` returns for a segment of a flow it terminated
// before the block's rewrites: it goes up at the park
// (`fwl_l7_term_up`), and the rewrites between leave it as it is.
#define FWL_L7_UP (-3)
"""


def ring_decl(index: int) -> str:
  """One copy ring's declaration."""
  return f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, {l7_abi.RING_BYTES});
}} {l7_abi.RING_MAPS[index]} SEC(".maps");
"""


CFG_DECL = f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, {l7_abi.CFG_SLOTS});
  __type(key, __u32);
  __type(value, __u64);
}} {l7_abi.CFG_MAP} SEC(".maps");
"""

STATS_DECL = f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, {len(l7_abi.STATS)});
  __type(key, __u32);
  __type(value, __u64);
}} {l7_abi.STATS_MAP} SEC(".maps");
"""

# Per CPU, never pinned: the event being built, its copied bytes, the
# wire tuple remembered before the block's rewrites, and for a Fast
# Open SYN the park let through, the mark that says so and the port a
# redirect of it chose. XDP runs a packet to its end on one CPU, so the
# slot is the packet's alone.
SCRATCH_DECL = f"""\
struct fwl_l7_scratch {{
  // A copy goes into the ring as `ev` and `data` in one: nothing may
  // come between them.
  struct fwl_l7_event ev;
  __u8 data[FWL_L7_COPY_MAX];
  // The held flow a segment the park let through belongs to, for
  // `fwl_l7_after` to record the link a redirect of it leaves by
  // (`fwl_l7_want_hop`), and that record, built here and not on the
  // entry program's stack.
  struct fwl_l7_tuple hop_key;
  struct fwl_l7_hop hop_val;
  __u32 hop;
  __u32 tfo;
  __u32 redir;
  // What the block's rewrite before the park found of the flow's anchor
  // (`fwl_l7_anchored`): its key, and 1 where it is an orphan's.
  struct fwl_conn_key anchor;
  __u32 anchored;
  // A held datagram's copy, built in `ev` and `data` and put in its
  // ring by `fwl_l7_after` once the rules have run on the datagram and
  // its link is on record (`fwl_l7_hold`): its length, 0 for none.
  __u32 held;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_l7_scratch);
}} {l7_abi.SCRATCH_MAP} SEC(".maps");
"""

# Before the XDP NAT's helpers, which call it (`FWL_L7_ANCHORED` in
# `emitter._NAT_HELPERS`): its definition is with the park's.
ANCHORED_DECL = """\
static __noinline void fwl_l7_anchored(const struct fwl_conn_key *k,
                                       int orphan);
#define FWL_L7_ANCHORED(k, orphan) fwl_l7_anchored((k), (orphan))
"""

# Before the zone's redirect helpers, which call it.
NOTE_HELPER = """\
// A redirect of the segment the park marked as a Fast Open SYN: the
// port it goes to, which the tc companion sends it out of once the
// data is off (`fwl_l7_after`). A flood to every port of a zone (a
// bridged frame into a zone of several interfaces) is ~0: the
// companion sends to one port, so that SYN is dropped instead and the
// client sends a plain one. The same for a segment of a held flow the
// park let through (`fwl_l7_want_hop`): the port is the link f-l7
// sends the flow's segments on, and a flood is none.
static __always_inline void fwl_l7_note(void *devmap, __u32 slot,
                                        __u64 flags) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s || !(s->tfo || s->hop)) return;
  __u32 *ifindex = flags ? 0 : bpf_map_lookup_elem(devmap, &slot);
  s->redir = ifindex ? *ifindex : 0xFFFFFFFFu;
}
"""


# The box's own addresses, which fwd writes (`l7_abi.LOCAL_MAPS`).
LOCAL_DECL = f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, {l7_abi.LOCAL_MAX});
  __type(key, __u32);
  __type(value, __u8);
}} {l7_abi.LOCAL_MAPS[0]} SEC(".maps");
"""

LOCAL6_DECL = f"""\
struct fwl_l7_addr6 {{
  __u32 addr[4];
}};

struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, {l7_abi.LOCAL_MAX});
  __type(key, struct fwl_l7_addr6);
  __type(value, __u8);
}} {l7_abi.LOCAL_MAPS[1]} SEC(".maps");
"""


# The link each held flow's segments last left by (`l7_abi.HOP_MAP`).
HOP_DECL = f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, {l7_abi.HOP_MAX});
  __type(key, struct fwl_l7_tuple);
  __type(value, struct fwl_l7_hop);
}} {l7_abi.HOP_MAP} SEC(".maps");
"""


# The ports whose ingress a held flow's frame may enter
# (`l7_abi.INJECT_MAP`): the zone ports, each with the mode its XDP
# runs in, which fwd writes.
INJECT_DECL = f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, {l7_abi.INJECT_MAX});
  __type(key, __u32);
  __type(value, __u8);
}} {l7_abi.INJECT_MAP} SEC(".maps");
"""

# The seal (`l7_abi.SEAL_MAP`), which fwd writes: the current one, and
# the one it replaced while frames sealed with it may still be queued.
SEAL_DECL = f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, {l7_abi.SEAL_SLOTS});
  __type(key, __u32);
  __type(value, struct fwl_l7_seal);
}} {l7_abi.SEAL_MAP} SEC(".maps");
"""


def shared_decls(tc: bool = False) -> str:
  """The pinnable maps, each its own block for `_maybe_pin`. A tc
  object has no use for the zone ports (`INJECT_DECL`) or the seal
  (`SEAL_DECL`), which only an `@xdp` park and the link guard read,
  and an endpoints zone's @tc_ingress program is at the verifier's 64
  maps without them."""
  blocks = [ring_decl(i) for i in range(l7_abi.RINGS)]
  blocks += [CFG_DECL, STATS_DECL, LOCAL_DECL, LOCAL6_DECL, HOP_DECL]
  if not tc:
    blocks += [INJECT_DECL, SEAL_DECL]
  return "\n".join(blocks)


def _ring_cases() -> str:
  return "".join(
    f"    case {i}:\n"
    f"      rc = bpf_ringbuf_output(&{name}, s, sizeof(s->ev) + len, 0);\n"
    f"      break;\n"
    for i, name in enumerate(l7_abi.RING_MAPS[:-1])) + (
    f"    default:\n"
    f"      rc = bpf_ringbuf_output(&{l7_abi.RING_MAPS[-1]}, s,\n"
    f"                              sizeof(s->ev) + len, 0);\n"
    f"      break;\n")


HELPERS = """\
static __always_inline void fwl_l7_bump(__u32 slot) {
  __u64 *c = bpf_map_lookup_elem(&fwl_l7_stats, &slot);
  if (c) *c += 1;
}

// A TCP segment or a UDP datagram as the park reads it, at the
// packet's current state (after the block's rewrites, where it is
// called after them). A datagram has no flags and no sequence numbers.
struct fwl_l7_pkt {
  __u32 saddr[4];
  __u32 daddr[4];
  __u16 sport;
  __u16 dport;
  __u8  family;
  __u8  flags;
  __u16 l3_off;
  __u16 l4_off;
  __u8  proto;
  __u8  pad;
  __u32 seq;
  __u32 ack_seq;
  __u32 paylen;
  __u32 pkt_len;
};

// Parses an Ethernet frame down to its TCP or UDP header, through what
// every parse prelude reads through (parse_through.py):
// an 802.1Q or 802.1ad tag and an 802.1Q tag behind it (`fwl_l3_of`),
// IPv4 options, and the IPv6 extension-header chain up to
// FWL_IP6_EXT_MAX headers (`fwl_ip6_chain`). A
// first fragment, IPv4's or IPv6's, is FWL_L7_P_FRAG: the box does not
// reassemble, so a held flow's bytes may not arrive in fragments. A
// segment or datagram whose lengths contradict each other is
// FWL_L7_P_MALFORMED. The lengths come from the IP header, not the
// frame: a short frame on a wire is padded, and padding is not data.
static __always_inline int fwl_l7_parse(struct xdp_md *ctx,
                                        struct fwl_l7_pkt *p) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  __u64 l2 = fwl_l3_of(ctx);
  __u16 l3_proto = (__u16)(l2 >> 16);
  void *l3 = data + (l2 & 0x1F);
  asm volatile("" : "+r"(l3));
  void *l4;
  __u32 l3_len, l4_off;
  __u8 proto;
  if (l3_proto == bpf_htons(ETH_P_IP)) {
    struct iphdr *ip = l3;
    if ((void *)(ip + 1) > data_end) return FWL_L7_P_OTHER;
    proto = ip->protocol;
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return FWL_L7_P_OTHER;
    __u32 ihl = ip->ihl * 4;
    if (ihl < sizeof(struct iphdr)) return FWL_L7_P_MALFORMED;
    __u16 frag = bpf_ntohs(ip->frag_off);
    // A later fragment carries no transport header at all.
    if (frag & 0x1FFF) return FWL_L7_P_OTHER;
    if (frag & 0x2000) return FWL_L7_P_FRAG;
    l4 = l3 + ihl;
    p->family = 4;
    p->saddr[0] = ip->saddr;
    p->daddr[0] = ip->daddr;
    l3_len = bpf_ntohs(ip->tot_len);
    l4_off = ihl;
  } else if (l3_proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr *ip6 = l3;
    if ((void *)(ip6 + 1) > data_end) return FWL_L7_P_OTHER;
    __u64 ch = fwl_ip6_chain(ctx, (__u32)(l3 - data));
    __u32 off = ch & 0x3FFF;
    proto = (ch >> 16) & 0xFF;
    if ((ch & FWL_IP6_CHAIN_LATER) ||
        (proto != IPPROTO_TCP && proto != IPPROTO_UDP))
      return FWL_L7_P_OTHER;
    // A fragment header with the M flag, and no later one: a first
    // fragment.
    if (ch & FWL_IP6_CHAIN_MORE) return FWL_L7_P_FRAG;
    l4 = (void *)ip6 + off;
    p->family = 6;
    __builtin_memcpy(p->saddr, &ip6->saddr, 16);
    __builtin_memcpy(p->daddr, &ip6->daddr, 16);
    l3_len = sizeof(struct ipv6hdr) + bpf_ntohs(ip6->payload_len);
    l4_off = off;
  } else {
    return FWL_L7_P_OTHER;
  }
  // One pointer, checked and read (see `fwl_ip6_chain`).
  asm volatile("" : "+r"(l4));
  p->proto = proto;
  p->pkt_len = l3_len;
  p->l3_off = (__u16)(l3 - data);
  p->l4_off = (__u16)l4_off;
  if (proto == IPPROTO_UDP) {
    struct udphdr *uh = l4;
    if ((void *)(uh + 1) > data_end) return FWL_L7_P_OTHER;
    __u32 ulen = bpf_ntohs(uh->len);
    if (ulen < sizeof(struct udphdr) || l3_len < l4_off + ulen)
      return FWL_L7_P_MALFORMED;
    p->sport = bpf_ntohs(uh->source);
    p->dport = bpf_ntohs(uh->dest);
    p->flags = 0;
    p->seq = 0;
    p->ack_seq = 0;
    p->paylen = ulen - sizeof(struct udphdr);
    return FWL_L7_P_UDP;
  }
  struct tcphdr *th = l4;
  if ((void *)(th + 1) > data_end) return FWL_L7_P_OTHER;
  __u32 doff = th->doff * 4;
  if (doff < sizeof(struct tcphdr) || l3_len < l4_off + doff)
    return FWL_L7_P_MALFORMED;
  p->sport = bpf_ntohs(th->source);
  p->dport = bpf_ntohs(th->dest);
  p->flags = ((__u8 *)th)[13];
  p->seq = bpf_ntohl(th->seq);
  p->ack_seq = bpf_ntohl(th->ack_seq);
  p->paylen = l3_len - l4_off - doff;
  return FWL_L7_P_TCP;
}

// Whether a parse is a segment or datagram the park holds.
static __always_inline int fwl_l7_l4(int r) {
  return r == FWL_L7_P_TCP || r == FWL_L7_P_UDP;
}

static __always_inline void fwl_l7_tuple_of(const struct fwl_l7_pkt *p,
                                            struct fwl_l7_tuple *t) {
  __builtin_memcpy(t->saddr, p->saddr, 16);
  __builtin_memcpy(t->daddr, p->daddr, 16);
  t->sport = p->sport;
  t->dport = p->dport;
  t->family = p->family;
  t->pad[0] = 0;
  t->pad[1] = 0;
  t->pad[2] = 0;
}

// A decided entry's label (`FWL_L7_LABEL`): `l7_rule`, and the tag of
// the entry f-l7 wrote beside it in `l7_released`, which a decided flow
// no longer needs. The dispatch forwards by an entry the flows decided
// by an entry of that tag at that index alone.
static __always_inline __u32 fwl_l7_label(const struct fwl_conn_value *v) {
  return FWL_L7_LABEL(v->l7_rule, v->l7_released);
}

// The flow's conntrack entry: its own key (rev 0, the client's
// segment) or the reverse (rev 1, the server's).
static __always_inline struct fwl_conn_value *fwl_l7_ct(
    const struct fwl_l7_pkt *p, int rev) {
  if (p->family == 4) {
    struct fwl_conn_key k = {
      .src_addr = rev ? p->daddr[0] : p->saddr[0],
      .dst_addr = rev ? p->saddr[0] : p->daddr[0],
      .src_port = rev ? p->dport : p->sport,
      .dst_port = rev ? p->sport : p->dport,
      .proto = p->proto,
    };
    return bpf_map_lookup_elem(&conntrack, &k);
  }
  struct fwl_conn_key6 k6 = {
    .src_port = rev ? p->dport : p->sport,
    .dst_port = rev ? p->sport : p->dport,
    .proto = p->proto,
  };
  __builtin_memcpy(k6.src_addr, rev ? p->daddr : p->saddr, 16);
  __builtin_memcpy(k6.dst_addr, rev ? p->saddr : p->daddr, 16);
  return bpf_map_lookup_elem(&conntrack6, &k6);
}

// The `state` marks of a segment from the side that opened the flow
// are `fwl_ct_mark_opener`'s, as on a NAT anchor: `opening` ends with
// its first segment without SYN, its FIN and a RST are marked, each
// atomically, since the other side's marks are written on another CPU
// at the same moment (`fwl_ct_mark_answer`, `fwl_l7_reply`).

// Closed: both FINs, or a RST. A SYN on such a tuple is a new flow.
static __always_inline int fwl_l7_closed(__u8 state) {
  return (state & 0x30) == 0x30 || (state & 0x04);
}

// A SYN that is the allowed flow's own SYN again, a retransmission of
// it: its sequence number is the one the entry was held from (`l7_base`
// is the client's ISN + 1), and neither end has closed or reset the
// connection. Any other SYN on an allowed entry starts a connection of
// its own, whatever the entry's close marks say (a mark lost, or reset
// by a NAT anchor on the same key, `fwl_ct_anchor_seen`), and is held
// and read as any new connection: a verdict by name is one
// connection's, never the next one's on the tuple. Nor is a SYN on an
// entry that reads `opening` (0x80): the allowed connection's client
// sent its hello, a segment without SYN, which ended it, and only a
// SYN's new entry or a reset of the marks (`v->state = 0x81`) sets it
// again. Such a reset, written late through a pointer to an element
// the map had meanwhile given to another connection's entry (a hash
// map hands an element it took out to the next update that needs one),
// would otherwise clear a closed allowed connection's close marks, and
// its client's next SYN with the same ISN would pass as this one.
static __always_inline int fwl_l7_syn_again(const struct fwl_conn_value *v,
                                            const struct fwl_l7_pkt *p) {
  return v->l7_state == FWL_L7_ALLOW && v->l7_base == p->seq + 1 &&
         !(v->state & 0xB4);
}

// Told by the block's XDP NAT, which runs before the park in the same
// run of the program on this CPU (`FWL_L7_ANCHORED`): the anchor it
// found or made for the flow keyed `k`, and whether that is an orphan's
// (`emitter.fwl_ct_anchor_lone`). Kept in the scratch for the park; a
// later rewrite of the same packet says again. A function of its own,
// as `fwl_l7_guard_end` is: inlined into the NAT's rewrites, its key's
// copy and its lookup's slot made the XDP program's frame 16 bytes
// deeper, and a gateway that also observes DNS went over 512 bytes on
// Linux 6.6 (test_stack_budget.py, the gateway's shapes).
static __noinline void fwl_l7_anchored(const struct fwl_conn_key *k,
                                       int orphan) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return;
  s->anchor = *k;
  s->anchored = orphan ? 1 : 0;
}

// Whether the XDP NAT said of this packet's anchor that it is an
// orphan's (`fwl_l7_anchored`): the anchor it named is the segment's
// own, as the park keys it, and what it said is taken. The NAT
// translates IPv4 alone. `fwl_l7_wire` forgets what an earlier packet
// was told before the rules run on this one.
static __always_inline int fwl_l7_anchor_said(const struct fwl_l7_pkt *p) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s || !s->anchored || p->family != 4) return 0;
  s->anchored = 0;
  return s->anchor.src_addr == p->saddr[0] &&
         s->anchor.dst_addr == p->daddr[0] &&
         s->anchor.src_port == p->sport && s->anchor.dst_port == p->dport &&
         s->anchor.proto == p->proto;
}

// An entry without an L7 state that the segment the park holds made
// itself, without a SYN: a rewrite before the park (`masquerade`,
// `snat`, a port forward) makes its anchor on any segment, and a
// segment without SYN makes one only for a flow conntrack lost: one
// held while its entry was reaped, evicted or deleted (the collector's
// sweep as its tuple was used again). It is an orphan, as a segment
// with no entry is where no rewrite comes first, and is never passed
// unread as a flow from before the park: one of those has counted more
// than one packet, or was made by its SYN (`opening`, which only the
// opener's next segment clears, and that one counts a second packet).
// The rewrite says so itself, for this packet (`fwl_l7_anchor_said`):
// it made the anchor, or found it as one other segment without SYN
// left it (the same lost flow's, on another CPU a moment before, whose
// park had yet to refuse it), and the segment is one too. The count
// and the marks are read here only where it says nothing (a rewrite
// whose condition left this packet alone): read here, another CPU's
// segment may have counted on the anchor since this one made it, and a
// store made late through a pointer to an element the map has since
// given this anchor may have counted on it or set `opening`
// (FWL_V04_SPEC.md, "Conntrack entries are changed in place").
static __always_inline int fwl_l7_orphaned(const struct fwl_conn_value *v,
                                           const struct fwl_l7_pkt *p) {
  return fwl_l7_anchor_said(p) || (v->packets == 1 && !(v->state & 0x80));
}

// The `l7_base` of a UDP flow: no sequence numbers, so a stamp of the
// time its entry turned PENDING, which tells f-l7 a new flow on a tuple
// from the one it held before. Never 0.
static __always_inline __u32 fwl_l7_udp_base(__u64 now) {
  return (__u32)(now >> 10) | 1;
}

// Makes the client's entry `v` (`flags` BPF_NOEXIST): the map's own
// update, so under the lock of the key's bucket, which f-l7 takes to
// write a verdict too (`WriteVerdict`, src/l7_abi.cc). The update's
// result: 0, -EEXIST where there is an entry, or another error. Never a
// replace (`fwl_l7_ct_claim`).
static __always_inline long fwl_l7_ct_put(const struct fwl_l7_pkt *p,
                                          const struct fwl_conn_value *v,
                                          __u64 flags) {
  if (p->family == 4) {
    struct fwl_conn_key k = {
      .src_addr = p->saddr[0], .dst_addr = p->daddr[0],
      .src_port = p->sport, .dst_port = p->dport, .proto = p->proto,
    };
    return bpf_map_update_elem(&conntrack, &k, v, flags);
  }
  struct fwl_conn_key6 k6 = {
    .src_port = p->sport, .dst_port = p->dport, .proto = p->proto,
  };
  __builtin_memcpy(k6.src_addr, p->saddr, 16);
  __builtin_memcpy(k6.dst_addr, p->daddr, 16);
  return bpf_map_update_elem(&conntrack6, &k6, v, flags);
}

// Makes a new entry for a SYN no block rewrite has tracked: `tracked`
// and `opening`, PENDING from the client's first data byte. For a UDP
// datagram: `tracked`, PENDING from this datagram on. 0 when made
// (`fwl_l7_ct_put`).
static __always_inline long fwl_l7_ct_make(const struct fwl_l7_pkt *p,
                                           __u64 now) {
  int udp = p->proto == IPPROTO_UDP;
  struct fwl_conn_value nv = {
    .last_seen_ns = now, .packets = 1, .state = udp ? 0x01 : 0x81,
    .l7_state = FWL_L7_PENDING,
    .l7_base = udp ? fwl_l7_udp_base(now) : p->seq + 1,
    .l7_rule = FWL_L7_RULE_NONE,
  };
  return fwl_l7_ct_put(p, &nv, BPF_NOEXIST);
}

// A new entry (`fwl_l7_ct_make`), and the entry there after it: the
// new one, or one another CPU made first.
static __always_inline struct fwl_conn_value *fwl_l7_ct_new(
    const struct fwl_l7_pkt *p, __u64 now) {
  fwl_l7_ct_make(p, now);
  return fwl_l7_ct(p, 0);
}

// Whether the client's entry is, under the lock of its bucket, the new
// connection a SYN made it from `p->seq + 1`: PENDING from that base.
// f-l7 writes a verdict by taking the entry out of the map, deciding on
// what it took, and putting an entry back only where there is none
// (`WriteVerdict`, src/l7_abi.cc). First a new entry for the SYN,
// BPF_NOEXIST (`fwl_l7_ct_make`): where f-l7 has the entry out, that
// makes the new connection's, which f-l7 then does not put over; where
// there is an entry, it changes nothing. Then that entry is read: the
// SYN's own stores, made before the update took the lock, are there
// unless f-l7 took the entry first and put its own back, an older
// connection's decided state; that is not PENDING from this base, and
// the SYN is refused. The entry is never replaced: a replace hands the
// element it took out to the next update on this CPU, for any key, and
// another CPU's stores through a pointer to it, a moment late, would
// land in that key's entry (FWL_V04_SPEC.md, "Conntrack entries are
// changed in place").
static __always_inline int fwl_l7_ct_claim(const struct fwl_l7_pkt *p,
                                           __u64 now) {
  long made = fwl_l7_ct_make(p, now);
  if (made == 0) return 1;
  if (made != -FWL_L7_EEXIST) return 0;
  struct fwl_conn_value *v = fwl_l7_ct(p, 0);
  return v && v->l7_state == FWL_L7_PENDING && v->l7_base == p->seq + 1;
}

// The segment is to one of the box's own addresses, as fwd lists them:
// a connection to the box itself (its console, its SSH), which the
// park does not hold. A rule by name is about forwarded connections,
// and the box's answers never pass an XDP program, so a held one's
// guard would never see the server's acknowledgment. The key is read
// where the parse put the address: no stack of its own.
static __always_inline int fwl_l7_to_box(struct fwl_l7_pkt *p) {
  if (p->family == 4)
    return bpf_map_lookup_elem(&fwl_l7_local4, &p->daddr[0]) != 0;
  return bpf_map_lookup_elem(&fwl_l7_local6, p->daddr) != 0;
}

// f-l7's heartbeat is older than a second, or was never written.
static __always_inline int fwl_l7_stale(__u64 now) {
  __u32 k = FWL_L7_CFG_HEARTBEAT;
  __u64 *hb = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
  if (!hb || !*hb) return 1;
  return (__s64)(now - *hb) > (__s64)FWL_L7_HEARTBEAT_STALE_NS;
}

// Remembers the tuple the client sent to, before the block rewrites
// it: what f-l7's RST to the client must come from.
static __always_inline void fwl_l7_wire(struct xdp_md *ctx) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return;
  s->anchored = 0;
  struct fwl_l7_pkt p = {};
  if (!fwl_l7_l4(fwl_l7_parse(ctx, &p))) {
    s->ev.wire.family = 0;
    return;
  }
  fwl_l7_tuple_of(&p, &s->ev.wire);
}

// The interface forwarding would leave by: the FIB's answer for the
// packet as it stands, asked as from the interface it came in on, so a
// box's policy routes choose it (LAYER7_REDESIGN.md § 2.6). f-l7 sends
// the flow's segments out of it. 0 when the FIB has no route.
static __always_inline __u32 fwl_l7_egress(struct xdp_md *ctx,
                                           const struct fwl_l7_pkt *p) {
  struct bpf_fib_lookup fib = {};
  fib.ifindex = ctx->ingress_ifindex;
  fib.l4_protocol = p->proto;
  fib.sport = bpf_htons(p->sport);
  fib.dport = bpf_htons(p->dport);
  fib.tot_len = (__u16)p->pkt_len;
  if (p->family == 4) {
    fib.family = 2;
    fib.ipv4_src = p->saddr[0];
    fib.ipv4_dst = p->daddr[0];
  } else {
    fib.family = 10;
    __builtin_memcpy(fib.ipv6_src, p->saddr, 16);
    __builtin_memcpy(fib.ipv6_dst, p->daddr, 16);
  }
  long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
  if (rc == BPF_FIB_LKUP_RET_SUCCESS || rc == BPF_FIB_LKUP_RET_NO_NEIGH)
    return fib.ifindex;
  return 0;
}

// Builds the copy of the packet as it stands, from its IP header on, in
// the scratch (`ev` and `data`), for `fwl_l7_emit`. Its length, or 0
// where there is nothing to copy.
static __always_inline __u32 fwl_l7_fill(struct xdp_md *ctx,
                                         const struct fwl_l7_pkt *p,
                                         __u32 base, __u8 kind,
                                         __u32 zone_id, __u32 ifindex,
                                         __u32 tail) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return 0;
  __u32 frame = bpf_xdp_get_buff_len(ctx);
  __u32 avail = frame > p->l3_off ? frame - p->l3_off : 0;
  __u32 len = p->pkt_len < avail ? p->pkt_len : avail;
  __u8 flags = len < p->pkt_len ? FWL_L7_FLAG_TRUNCATED : 0;
  if (len > FWL_L7_COPY_MAX) {
    len = FWL_L7_COPY_MAX;
    flags |= FWL_L7_FLAG_TRUNCATED;
    fwl_l7_bump(FWL_L7_ST_TRUNC);
  }
  // An IPv4 header and a UDP one at least.
  if (len < 28) return 0;
  // 1 to FWL_L7_COPY_MAX (a power of two) in a form the verifier can
  // prove, which it cannot from the comparisons clang folds together.
  // The value is unchanged: len is already within that range.
  len = ((len - 1) & (FWL_L7_COPY_MAX - 1)) + 1;
  asm volatile("" : "+r"(len));
  if (bpf_xdp_load_bytes(ctx, p->l3_off, s->data, len)) return 0;
  s->ev.magic = FWL_L7_MAGIC;
  s->ev.version = FWL_L7_VERSION;
  s->ev.kind = kind;
  s->ev.family = p->family;
  s->ev.flags = flags;
  s->ev.zone_id = zone_id;
  s->ev.base_seq = base;
  s->ev.ifindex = ifindex;
  s->ev.egress_ifindex = fwl_l7_egress(ctx, p);
  s->ev.l4_off = p->l4_off;
  s->ev.gso_size = 0;
  s->ev.len = (__u16)len;
  s->ev.tail = (__u16)tail;
  s->ev.pkt_len = p->pkt_len;
  s->ev.proto = p->proto;
  // The ruleset this program was compiled with: f-l7 decides the copy
  // by that one, whatever a reload has swapped in since.
  s->ev.stamp[0] = (__u8)FWL_L7_STAMP;
  s->ev.stamp[1] = (__u8)(FWL_L7_STAMP >> 8);
  s->ev.stamp[2] = (__u8)(FWL_L7_STAMP >> 16);
  s->ev.ts_ns = bpf_ktime_get_ns();
  fwl_l7_tuple_of(p, &s->ev.key);
  return len;
}

// Puts the copy `fwl_l7_fill` built into the flow's ring. The ring is
// chosen by the flow's tuple, so one flow's copies stay in order on one
// f-l7 worker.
static __always_inline void fwl_l7_emit(struct fwl_l7_scratch *s,
                                        __u32 len) {
  // Bounded as `fwl_l7_fill` bounds it, for the verifier, which may
  // read it from the map here.
  len = ((len - 1) & (FWL_L7_COPY_MAX - 1)) + 1;
  asm volatile("" : "+r"(len));
  const struct fwl_l7_tuple *t = &s->ev.key;
  __u32 h = t->saddr[0] ^ t->saddr[3] ^ t->daddr[0] ^ t->daddr[3] ^
            ((__u32)t->sport << 16) ^ t->dport;
  h ^= h >> 16;
  h ^= h >> 8;
  long rc;
  switch (h & (FWL_L7_RINGS - 1)) {
RING_CASES  }
  if (rc) fwl_l7_bump(FWL_L7_ST_RING_FULL);
}

// Copies the packet as it stands, from its IP header on, into the
// flow's ring, at once.
static __always_inline void fwl_l7_copy(struct xdp_md *ctx,
                                        const struct fwl_l7_pkt *p,
                                        __u32 base, __u8 kind,
                                        __u32 zone_id, __u32 ifindex,
                                        __u32 tail) {
  __u32 len = fwl_l7_fill(ctx, p, base, kind, zone_id, ifindex, tail);
  if (!len) return;
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (s) fwl_l7_emit(s, len);
}

// Passes the segment up to the zone's tc companion (l7_companion.py):
// the tag in front of it in the XDP metadata, and its IP length field
// overwritten, so that the stack drops it if no companion is there to
// put the field back. A tagged segment nobody answers is therefore a
// dropped one, as the park dropped it before the companion existed,
// and never one forwarded with its data unseen. 0 when tagged; -1 when
// the driver keeps no metadata, with nothing changed.
static __always_inline int fwl_l7_tag(struct xdp_md *ctx,
                                      const struct fwl_l7_pkt *p,
                                      __u8 kind, __u32 ifindex,
                                      __u32 base) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return -1;
  // The tuple the client sent to, for its RST. The XDP NAT translates
  // IPv4 alone, so an IPv6 segment's own tuple is it.
  __u32 wsa = 0, wda = 0;
  __u16 wsp = 0, wdp = 0;
  if (p->family == 4 && s->ev.wire.family == 4) {
    wsa = s->ev.wire.saddr[0];
    wda = s->ev.wire.daddr[0];
    wsp = bpf_htons(s->ev.wire.sport);
    wdp = bpf_htons(s->ev.wire.dport);
  }
  int size = (int)sizeof(struct fwl_l7_meta);
  if (bpf_xdp_adjust_meta(ctx, -size)) return -1;
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct fwl_l7_meta *m = (void *)(long)ctx->data_meta;
  __u16 *len = data + (p->l3_off & 0x1F) + (p->family == 4 ? 2 : 4);
  if ((void *)(m + 1) > data || (void *)(len + 1) > data_end) {
    bpf_xdp_adjust_meta(ctx, size);
    return -1;
  }
  m->magic = FWL_L7_META_MAGIC;
  m->kind = kind;
  m->family = p->family;
  m->l3_len = *len;
  m->l4_off = p->l4_off;
  m->pad = 0;
  m->ifindex = ifindex;
  m->base = base;
  m->wire_saddr = wsa;
  m->wire_daddr = wda;
  m->wire_sport = wsp;
  m->wire_dport = wdp;
  *len = FWL_L7_META_POISON;
  return 0;
}

// The sum of `words` 16-bit words at `p`, within the frame.
static __always_inline __u32 fwl_l7_sum(void *p, void *data_end,
                                        int words) {
  __u32 sum = 0;
  __u16 *w = p;
  for (int i = 0; i < words; i++) {
    if ((void *)(w + i + 1) > data_end) break;
    sum += w[i];
  }
  return sum;
}

static __always_inline __u16 fwl_l7_fold(__u32 sum) {
  sum = (sum & 0xFFFF) + (sum >> 16);
  sum = (sum & 0xFFFF) + (sum >> 16);
  return (__u16)~sum;
}

// The RST to the client alone, built in the segment's own frame and
// sent back out of the port it came in by: what the companion's two
// RSTs come down to where they cannot be had (LAYER7_PHASE1.md
// finding 6). As f-l7 builds it (src/l7/segments.cc `BuildRst`): from
// the tuple the client sent to, at the sequence number the client
// acknowledged, RST alone, a TTL of 64, no options. Any VLAN tags stay:
// the answer goes back on the link the segment came by. 0 when built.
static __always_inline int fwl_l7_rst_tx(struct xdp_md *ctx,
                                         const struct fwl_l7_pkt *p) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return -1;
  struct fwl_l7_tuple w = s->ev.wire;
  if (w.family != p->family) fwl_l7_tuple_of(p, &w);
  __u32 seq = bpf_htonl(p->ack_seq);
  __u32 l3 = p->l3_off & 0x1F;
  __u32 want = l3 + (p->family == 4 ? 40 : 60);
  __u32 have = bpf_xdp_get_buff_len(ctx);
  if (have < want) return -1;
  if (have > want && bpf_xdp_adjust_tail(ctx, -(int)(have - want)))
    return -1;
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return -1;
  __u8 mac[6];
  __builtin_memcpy(mac, eth->h_dest, 6);
  __builtin_memcpy(eth->h_dest, eth->h_source, 6);
  __builtin_memcpy(eth->h_source, mac, 6);
  struct tcphdr *t;
  __u32 sum;
  if (p->family == 4) {
    struct iphdr *ip = data + l3;
    t = (void *)(ip + 1);
    if ((void *)(t + 1) > data_end) return -1;
    __builtin_memset(ip, 0, sizeof(*ip));
    ip->version = 4;
    ip->ihl = 5;
    ip->tot_len = bpf_htons(40);
    ip->ttl = FWL_L7_RST_TTL;
    ip->protocol = IPPROTO_TCP;
    ip->saddr = w.daddr[0];
    ip->daddr = w.saddr[0];
    ip->check = fwl_l7_fold(fwl_l7_sum(ip, data_end, 10));
    sum = fwl_l7_sum(&ip->saddr, data_end, 4);
  } else {
    struct ipv6hdr *ip6 = data + l3;
    t = (void *)(ip6 + 1);
    if ((void *)(t + 1) > data_end) return -1;
    __builtin_memset(ip6, 0, 8);
    ip6->version = 6;
    ip6->payload_len = bpf_htons(20);
    ip6->nexthdr = IPPROTO_TCP;
    ip6->hop_limit = FWL_L7_RST_TTL;
    __builtin_memcpy(&ip6->saddr, w.daddr, 16);
    __builtin_memcpy(&ip6->daddr, w.saddr, 16);
    sum = fwl_l7_sum(&ip6->saddr, data_end, 16);
  }
  __builtin_memset(t, 0, sizeof(*t));
  t->source = bpf_htons(w.dport);
  t->dest = bpf_htons(w.sport);
  t->seq = seq;
  ((__u8 *)t)[12] = 0x50;
  ((__u8 *)t)[13] = 0x04;
  sum += bpf_htons(IPPROTO_TCP) + bpf_htons(20) +
         fwl_l7_sum(t, data_end, 10);
  t->check = fwl_l7_fold(sum);
  return 0;
}

// A pending flow's data segment met while f-l7 is gone, in a zone that
// fails closed (LAYER7_REDESIGN.md § 2.12): dropped, and both ends
// told, so that neither waits out its own timeout (the client's
// handshake has completed, and the server holds an established
// socket). The server's RST goes at `base`, the client's first data
// byte, which is what the server expects next: no byte of a pending
// flow has reached it. The companion sends both; where the segment
// cannot be passed up to it (no XDP metadata), or carries IPv4 options
// or IPv6 extension headers the companion would have to carry into
// both RSTs, the client's alone goes back from here.
static __always_inline int fwl_l7_reset(struct xdp_md *ctx,
                                        const struct fwl_l7_pkt *p,
                                        __u32 base) {
  if (p->l4_off == (p->family == 4 ? 20 : 40) &&
      !fwl_l7_tag(ctx, p, FWL_L7_META_RESET, 0, base)) {
    fwl_l7_bump(FWL_L7_ST_RESET_UP);
    return XDP_PASS;
  }
  if (!fwl_l7_rst_tx(ctx, p)) {
    fwl_l7_bump(FWL_L7_ST_RESET_TX);
    return XDP_TX;
  }
  return XDP_DROP;
}

// Passes a terminated flow's segment up to the zone's tc companion
// (`proxy to`, LAYER7_REDESIGN.md § 12), which marks it with fd.yaml
// `l7.terminate_mark`; fwd's policy route makes a packet with that mark
// local, and the namespace's sk_lookup program (`l7_lookup.py`) gives a
// SYN to f-l7's listener. Tagged as every segment passed up is, its IP
// length overwritten: without a companion the stack drops it, and it
// is never forwarded past the proxy. XDP_DROP where the driver keeps
// no metadata.
static __always_inline int fwl_l7_up(struct xdp_md *ctx,
                                     const struct fwl_l7_pkt *p) {
  if (!fwl_l7_tag(ctx, p, FWL_L7_META_TERMINATE, 0, 0)) return XDP_PASS;
  fwl_l7_bump(FWL_L7_ST_TERMINATE_FAIL);
  return XDP_DROP;
}

// A TCP segment to a port the block terminates (`proxy to`): the
// connection ends in f-l7, which decides it on the bytes it reads and
// hands it to the upstream, connects onward to the original destination
// itself, or resets it. A SYN makes or resets the flow's entry
// TERMINATE and goes up to the box's stack, as does every later segment
// of the flow, and one of a flow conntrack lost (the stack finds its
// socket by the 4-tuple, or drops it). f-l7 gone: the SYN is dropped
// (closed), or parked as before so that the fail mode lets it through
// uninspected (bypass); the box's own stack resets what f-l7's sockets
// held. An allowed flow's own SYN again (`fwl_l7_syn_again`), and a
// segment of a flow decided otherwise before the policy terminated its
// port, go on as they were; any other SYN on an allowed flow's tuple is
// a new connection, terminated as any. A TERMINATE entry's `l7_base` is
// the zone's id (`zone_id`), which no sequence number is placed
// against: f-l7 reads there whose rules decide the connection it
// accepts. Its `l7_copies`, which a terminated flow never uses, is the
// datapath tail's pick for the SYN (`tail`, as a copy event carries it;
// 0 for a block without a tail): f-l7 decides a connection the rules
// before the tail leave undecided by it, as for a parked one. Returns
// the XDP action, or FWL_L7_GO for the park.
static __always_inline int fwl_l7_terminate(struct xdp_md *ctx,
                                            struct fwl_l7_pkt *p,
                                            struct fwl_conn_value *v,
                                            __u32 zone_id, int fail_open,
                                            __u32 tail, __u64 now) {
  if ((p->flags & 0x12) == 0x02) {
    if (v && fwl_l7_syn_again(v, p)) return FWL_L7_GO;
    if (fwl_l7_stale(now)) {
      if (fail_open) return FWL_L7_GO;
      fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_DROP);
      return XDP_DROP;
    }
    if (!v) {
      v = fwl_l7_ct_new(p, now);
      if (!v) {
        fwl_l7_bump(FWL_L7_ST_CT_FULL);
        return XDP_DROP;
      }
    }
    v->last_seen_ns = now;
    v->state = 0x81;
    v->l7_base = zone_id;
    v->l7_guard = 0;
    v->l7_released = 0;
    v->l7_copies = (__u8)tail;
    v->l7_rule = FWL_L7_RULE_NONE;
    v->l7_state = FWL_L7_TERMINATE;
    fwl_l7_bump(FWL_L7_ST_TERMINATE);
    return fwl_l7_up(ctx, p);
  }
  if (v && v->l7_state != FWL_L7_TERMINATE) return FWL_L7_GO;
  if (v) {
    v->last_seen_ns = now;
    fwl_ct_mark_opener(v, p->flags);
  }
  fwl_l7_bump(FWL_L7_ST_TERMINATED);
  return fwl_l7_up(ctx, p);
}

// The far side of a terminated flow: what the server sends to f-l7's
// transparent upstream socket (an allowed flow on a terminated port,
// which f-l7 connects onward from the client's address). Up to the
// box's stack as the client's side goes; 2 when passed up, 1 to drop.
static __always_inline int fwl_l7_reply_up(struct xdp_md *ctx,
                                           const struct fwl_l7_pkt *p) {
  if (!fwl_l7_tag(ctx, p, FWL_L7_META_TERMINATE, 0, 0)) {
    fwl_l7_bump(FWL_L7_ST_REPLY_TERMINATED);
    return 2;
  }
  fwl_l7_bump(FWL_L7_ST_TERMINATE_FAIL);
  return 1;
}

// `proxy to` below a source rewrite (`masquerade`, `snat`;
// `ast.L7Park.prewrite`): the terminate step, run where the block's
// first rewrite is, on the segment as the client sent it, for one the
// hold and terminate predicates match. As `fwl_l7_terminate`, but keyed
// by the client's own tuple, which is the one the box's stack and
// f-l7's accepted socket have: a SYN makes the entry TERMINATE (or is
// dropped, f-l7 gone in a zone that fails closed), a later segment of a
// TERMINATE flow is one more. Both return FWL_L7_UP: the rewrites
// leave the segment alone (no NAT mapping, no anchor), and it goes up
// at the park. Anything else goes on as it would without `proxy to`
// (FWL_L7_GO): rewritten, then parked, which is where a SYN f-l7 is
// not there to take in a zone that bypasses goes, and every segment of
// a flow that has no TERMINATE entry on the client's tuple (a flow
// parked before the policy terminated its port, keyed as rewritten).
// A SYN's entry keeps `tail`, the datapath tail's pick for it, in
// `l7_copies`, as `fwl_l7_terminate` keeps it at the park: the tail's
// rules read the packet as it arrived wherever they are evaluated, so
// the pick here is the park's, and f-l7 decides a connection the rules
// before the tail leave undecided by it (0: no tail).
static __always_inline int fwl_l7_term_wire(struct xdp_md *ctx,
                                            __u32 zone_id, int fail_open,
                                            __u32 tail) {
  struct fwl_l7_pkt p = {};
  if (fwl_l7_parse(ctx, &p) != FWL_L7_P_TCP) return FWL_L7_GO;
  if (fwl_l7_to_box(&p)) return FWL_L7_GO;
  __u64 now = bpf_ktime_get_ns();
  struct fwl_conn_value *v = fwl_l7_ct(&p, 0);
  if ((p.flags & 0x12) != 0x02) {
    if (!v || v->l7_state != FWL_L7_TERMINATE) return FWL_L7_GO;
    v->last_seen_ns = now;
    fwl_ct_mark_opener(v, p.flags);
    fwl_l7_bump(FWL_L7_ST_TERMINATED);
    return FWL_L7_UP;
  }
  if (v && fwl_l7_syn_again(v, &p)) return FWL_L7_GO;
  if (fwl_l7_stale(now)) {
    if (fail_open) return FWL_L7_GO;
    fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_DROP);
    return XDP_DROP;
  }
  if (!v) {
    v = fwl_l7_ct_new(&p, now);
    if (!v) {
      fwl_l7_bump(FWL_L7_ST_CT_FULL);
      return XDP_DROP;
    }
  }
  v->last_seen_ns = now;
  v->state = 0x81;
  v->l7_base = zone_id;
  v->l7_guard = 0;
  v->l7_released = 0;
  v->l7_copies = (__u8)tail;
  v->l7_rule = FWL_L7_RULE_NONE;
  v->l7_state = FWL_L7_TERMINATE;
  fwl_l7_bump(FWL_L7_ST_TERMINATE);
  return FWL_L7_UP;
}

// At the park, for a segment `fwl_l7_term_wire` terminated: up to the
// box (`fwl_l7_up`). A SYN's entry is given `src`, the source the
// block's rewrites would have given the flow (0: none, or IPv6, which
// the XDP NAT does not translate), in `l7_guard` (its first two bytes,
// as on the wire) and `l7_released` (the last two), where a TERMINATE
// entry has nothing else: fwd's broker binds an allowed flow's onward
// leg to it, so that the leg leaves as the flow would have, translated.
static __always_inline int fwl_l7_term_up(struct xdp_md *ctx, __u32 src) {
  struct fwl_l7_pkt p = {};
  if (fwl_l7_parse(ctx, &p) != FWL_L7_P_TCP) return XDP_DROP;
  if ((p.flags & 0x12) == 0x02) {
    struct fwl_conn_value *v = fwl_l7_ct(&p, 0);
    if (p.family != 4 || src == p.saddr[0]) src = 0;
    if (v && v->l7_state == FWL_L7_TERMINATE) {
      __builtin_memcpy(&v->l7_guard, &src, 2);
      __builtin_memcpy(&v->l7_released, (__u8 *)&src + 2, 2);
    }
  }
  return fwl_l7_up(ctx, &p);
}

// Marks a segment of a held flow the park lets through, for
// `fwl_l7_after` to record the link the rules forward it by
// (`l7_abi.HOP_MAP`): a pending flow's ACK (the handshake's last the
// first), a guarded flow's segment. Not the SYN: a spoofed SYN flood
// would churn the map and evict real flows' records. A client whose
// first data rides on the handshake's ACK has no record until it sends
// another, and f-l7 sends by the raw socket meanwhile. These segments
// go through the rules as any flow's do, so the record is what
// forwarding did a moment ago, after every route lookup it made (an
// `ip rule iif` included), with the MACs it wrote for the next hop.
static __always_inline void fwl_l7_want_hop(struct xdp_md *ctx,
                                            const struct fwl_l7_pkt *p) {
  (void)ctx;
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return;
  fwl_l7_tuple_of(p, &s->hop_key);
  s->hop = 1;
  s->redir = 0;
}

// Holds a UDP datagram for f-l7 in a way that learns its link: its copy
// is built (`fwl_l7_fill`) and the datagram goes on through the block's
// rules as the flow's own would (`*rule`: the decided rule's action, or
// the pending flow's rules for FWL_L7_RULE_NONE), so `fwl_l7_after`
// records the link they send it by (`fwl_l7_want_hop`), puts the copy in
// its ring after that, and drops the datagram whatever the rules did. A
// held QUIC flow has no handshake of its own for the link to be learnt
// from, as a TCP flow's ACK is; and f-l7 reads the record only once the
// copy is in the ring. XDP_DROP where nothing could be copied.
static __always_inline int fwl_l7_hold(struct xdp_md *ctx,
                                       const struct fwl_l7_pkt *p,
                                       __u32 base, __u8 kind,
                                       __u32 zone_id, __u32 ifindex,
                                       __u32 tail) {
  __u32 len = fwl_l7_fill(ctx, p, base, kind, zone_id, ifindex, tail);
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!len || !s) return XDP_DROP;
  s->held = len;
  fwl_l7_want_hop(ctx, p);
  return FWL_L7_GO;
}

// Marks the segment as a Fast Open SYN for `fwl_l7_after`.
static __always_inline void fwl_l7_mark_tfo(void) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return;
  s->tfo = 1;
  s->redir = 0;
}

// Whether a datagram of a flow f-l7 allowed goes to f-l7 all the same:
// the first packet in it is a QUIC long header that is not a version 1
// or 2 0-RTT or Handshake packet. That is an Initial (a retransmission
// of the decided connection's, or a new connection on the tuple: a QUIC
// server tells connections apart by their IDs, not by the tuple) or
// another version's long header, which f-l7 cannot read and decides
// with its fields absent. A datagram whose first bytes cannot be read
// goes to f-l7 too.
static __always_inline int fwl_l7_quic_guarded(struct xdp_md *ctx,
                                               const struct fwl_l7_pkt *p) {
  if (p->paylen < 5) return 0;
  __u8 b[8] = {};
  if (bpf_xdp_load_bytes(ctx, (__u32)p->l3_off + p->l4_off + 8, b, 5))
    return 1;
  if (!(b[0] & 0x80)) return 0;
  __u32 v = ((__u32)b[1] << 24) | ((__u32)b[2] << 16) | ((__u32)b[3] << 8) |
            b[4];
  __u8 t = (b[0] >> 4) & 3;
  if (v == FWL_L7_QUIC_V1 && (t == 1 || t == 2)) return 0;
  if (v == FWL_L7_QUIC_V2 && (t == 2 || t == 3)) return 0;
  return 1;
}

// The client-facing side for a UDP datagram the hold predicate matched
// (LAYER7_REDESIGN.md § 4): QUIC, or whatever else uses the port. There
// is no handshake to pass: the flow's first datagram makes its entry
// PENDING and is copied and held, and so is each one after it while the
// flow is pending, FWL_L7_UDP_COPIES at most; f-l7 reads the client's
// Initials and on ALLOW sends them on itself. A held datagram goes
// through the block's rules before it is dropped (`fwl_l7_hold`), so
// that f-l7 sends it by the link they chose. An entry without an L7
// state (a flow from before the park, or one this datagram's rewrite
// made) turns PENDING all the same: f-l7 can decide any datagram, with
// its fields absent where it cannot read them. After an ALLOW a
// datagram passes, but one `fwl_l7_quic_guarded` names still goes to
// f-l7, which sends it on only if it agrees with what was decided, or
// decides it as the new connection it is: the guard of a QUIC flow
// does not end. A DENY drops. f-l7 gone: a pending flow's datagram is
// dropped (closed: QUIC has no reset a box could send) or the flow is
// allowed uninspected (bypass), and a guarded datagram goes the same
// way.
static __always_inline int fwl_l7_park_udp(struct xdp_md *ctx,
                                           struct fwl_l7_pkt *p,
                                           __u32 zone_id, int fail_open,
                                           __u32 tail, __u32 *rule,
                                           __u64 now) {
  __u32 ifindex = ctx->ingress_ifindex;
  struct fwl_conn_value *v = fwl_l7_ct(p, 0);
  if (!v) {
    v = fwl_l7_ct_new(p, now);
    if (!v) {
      fwl_l7_bump(FWL_L7_ST_CT_FULL);
      return XDP_DROP;
    }
    fwl_l7_bump(FWL_L7_ST_UDP_NEW);
  } else if (v->l7_state == FWL_L7_NONE) {
    v->l7_base = fwl_l7_udp_base(now);
    v->l7_guard = 0;
    v->l7_released = 0;
    v->l7_copies = 0;
    v->l7_rule = FWL_L7_RULE_NONE;
    v->l7_state = FWL_L7_PENDING;
    fwl_l7_bump(FWL_L7_ST_UDP_NEW);
  }
  v->last_seen_ns = now;
  if (v->l7_state == FWL_L7_DENY) {
    fwl_l7_bump(FWL_L7_ST_DENY_DROP);
    return XDP_DROP;
  }
  if (v->l7_state == FWL_L7_ALLOW) {
    *rule = fwl_l7_label(v);
    if (!fwl_l7_quic_guarded(ctx, p)) {
      fwl_l7_bump(FWL_L7_ST_DECIDED);
      return FWL_L7_GO;
    }
    if (fwl_l7_stale(now)) {
      if (fail_open) {
        fwl_l7_bump(FWL_L7_ST_GUARD_STALE);
        return FWL_L7_GO;
      }
      fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_DROP);
      return XDP_DROP;
    }
    if (v->l7_copies < FWL_L7_COPIES_MAX) {
      v->l7_copies += 1;
      fwl_l7_bump(FWL_L7_ST_GUARD_COPY);
      return fwl_l7_hold(ctx, p, v->l7_base, FWL_L7_KIND_GUARD, zone_id,
                         ifindex, tail);
    }
    fwl_l7_bump(FWL_L7_ST_GUARD_DROP);
    return XDP_DROP;
  }
  if (fwl_l7_stale(now)) {
    if (fail_open) {
      v->l7_guard = 0;
      v->l7_rule = FWL_L7_RULE_BYPASS;
      // The bypass entry's tag: what `fail_open` is, where it is one.
      v->l7_released = (__u16)fail_open;
      v->l7_state = FWL_L7_ALLOW;
      *rule = fwl_l7_label(v);
      fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_BYPASS);
      return FWL_L7_GO;
    }
    fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_DROP);
    return XDP_DROP;
  }
  if (v->l7_copies < FWL_L7_UDP_COPIES) {
    v->l7_copies += 1;
    fwl_l7_bump(FWL_L7_ST_COPY);
    *rule = FWL_L7_RULE_NONE;
    return fwl_l7_hold(ctx, p, v->l7_base, FWL_L7_KIND_PENDING, zone_id,
                       ifindex, tail);
  }
  fwl_l7_bump(FWL_L7_ST_COPY_CAP);
  return XDP_DROP;
}

// The client-facing side, for a segment the hold predicate matched;
// `term`: the terminate predicate holds for it too (`proxy to`,
// `fwl_l7_terminate`). Returns the XDP action the segment ends with
// (XDP_DROP when it is held or refused; XDP_PASS when it is passed up
// to the tc companion, XDP_TX when the client's RST goes back in its
// place), or
// FWL_L7_GO to go on with the block's rules, or FWL_L7_LOCAL for a
// segment to one of the box's own addresses, which it does not hold
// (`fwl_l7_to_box`). On FWL_L7_GO, *rule is the
// rule f-l7 allowed the flow by (FWL_L7_RULE_BYPASS for the fail
// mode's), or FWL_L7_RULE_NONE for a segment of a flow nobody has
// decided: the handshake, a pending flow's ACK, a flow from before the
// park.
static __always_inline int fwl_l7_park(struct xdp_md *ctx, __u32 zone_id,
                                       int fail_open, __u32 tail, int term,
                                       __u32 *rule) {
  __u32 ifindex = ctx->ingress_ifindex;
  struct fwl_l7_pkt p = {};
  int r = fwl_l7_parse(ctx, &p);
  if (r == FWL_L7_P_FRAG) {
    fwl_l7_bump(FWL_L7_ST_FRAG_DROP);
    return XDP_DROP;
  }
  if (r == FWL_L7_P_MALFORMED) {
    fwl_l7_bump(FWL_L7_ST_MALFORMED);
    return XDP_DROP;
  }
  if (!fwl_l7_l4(r)) return FWL_L7_GO;
  if (fwl_l7_to_box(&p)) {
    fwl_l7_bump(FWL_L7_ST_LOCAL);
    return FWL_L7_LOCAL;
  }
  __u64 now = bpf_ktime_get_ns();
  // A bundle that holds no UDP compiles this out (FWL_L7_UDP 0); its
  // hold predicates never match UDP.
  if (r == FWL_L7_P_UDP)
    return FWL_L7_UDP ? fwl_l7_park_udp(ctx, &p, zone_id, fail_open, tail,
                                        rule, now)
                      : FWL_L7_GO;
  struct fwl_conn_value *v = fwl_l7_ct(&p, 0);
  if (term) {
    int t = fwl_l7_terminate(ctx, &p, v, zone_id, fail_open, tail, now);
    if (t != FWL_L7_GO) return t;
  }
  if ((p.flags & 0x12) == 0x02) {
    // A SYN. One with data (Fast Open) is a SYN to the park all the
    // same; it is marked, and if the rules forward it, it goes up to
    // the zone's tc companion instead, which strips the data and sends
    // it on (`fwl_l7_after`). The client then sends the data again as
    // ordinary segments, which are held (LAYER7_REDESIGN.md § 2.11).
    if (p.paylen) fwl_l7_mark_tfo();
    if (!v) {
      // Made new under the bucket's lock (`fwl_l7_ct_put`): f-l7 puts
      // an entry it took out to write a verdict back only where there
      // is none, so it cannot write over this one. Where one is there
      // after all (another CPU's SYN, or f-l7's write, the moment it
      // put its entry back), it is this SYN's to take as any entry on
      // the tuple is, below.
      long made = fwl_l7_ct_make(&p, now);
      if (made == 0) {
        fwl_l7_bump(FWL_L7_ST_SYN);
        return FWL_L7_GO;
      }
      v = made == -FWL_L7_EEXIST ? fwl_l7_ct(&p, 0) : 0;
      if (!v) {
        fwl_l7_bump(FWL_L7_ST_CT_FULL);
        return XDP_DROP;
      }
    }
    v->last_seen_ns = now;
    if (fwl_l7_syn_again(v, &p)) {
      // The allowed connection's own SYN again (the server answers it
      // with a challenge ACK): not a new connection.
      fwl_l7_bump(FWL_L7_ST_SYN_LIVE);
      return FWL_L7_GO;
    }
    // A new connection, held from this SYN on; on an allowed entry its
    // close marks did not say so (`syn_reheld`).
    int reheld = v->l7_state == FWL_L7_ALLOW && !fwl_l7_closed(v->state);
    if (v->l7_state != FWL_L7_PENDING || fwl_l7_closed(v->state))
      v->state = 0x81;
    v->l7_base = p.seq + 1;
    v->l7_guard = 0;
    v->l7_released = 0;
    v->l7_copies = 0;
    v->l7_rule = FWL_L7_RULE_NONE;
    v->l7_state = FWL_L7_PENDING;
    // Before the SYN goes on, the entry is asked under the bucket's
    // lock whether it is the new connection's (`fwl_l7_ct_claim`):
    // f-l7 may have had it out of the map, to write an older
    // connection's verdict, while these stores went in. Otherwise the
    // client sends the SYN again (`syn_raced`). Through 0.18.2 an older
    // connection's verdict, read before this SYN and written after it,
    // became the new connection's, and its bytes went on unread.
    if (!fwl_l7_ct_claim(&p, now)) {
      fwl_l7_bump(FWL_L7_ST_SYN_RACED);
      return XDP_DROP;
    }
    fwl_l7_bump(reheld ? FWL_L7_ST_SYN_REHELD : FWL_L7_ST_SYN);
    return FWL_L7_GO;
  }
  if (!v) {
    // Evicted while held, or a flow from before the park: its data
    // would reach the server undecided.
    if (p.paylen) {
      fwl_l7_bump(FWL_L7_ST_ORPHAN);
      return XDP_DROP;
    }
    return FWL_L7_GO;
  }
  if (v->l7_state == FWL_L7_NONE) {
    if (fwl_l7_orphaned(v, &p)) {
      // Refused from now on: the segments after this one count more
      // packets, and would read as a flow from before the park.
      v->l7_rule = FWL_L7_RULE_NONE;
      v->l7_state = FWL_L7_DENY;
      fwl_l7_bump(FWL_L7_ST_ORPHAN);
      return XDP_DROP;
    }
    fwl_l7_bump(FWL_L7_ST_UNTRACKED);
    return FWL_L7_GO;
  }
  v->last_seen_ns = now;
  fwl_ct_mark_opener(v, p.flags);
  if (v->l7_state == FWL_L7_DENY) {
    fwl_l7_bump(FWL_L7_ST_DENY_DROP);
    return XDP_DROP;
  }
  if (v->l7_state == FWL_L7_ALLOW) {
    *rule = fwl_l7_label(v);
    if (!v->l7_guard || !p.paylen) {
      // A guarded flow's ACK: f-l7 may still send its decided bytes.
      if (v->l7_guard) fwl_l7_want_hop(ctx, &p);
      fwl_l7_bump(FWL_L7_ST_DECIDED);
      return FWL_L7_GO;
    }
    __s32 off = (__s32)(p.seq - v->l7_base);
    if (off >= (__s32)v->l7_guard) {
      fwl_l7_want_hop(ctx, &p);
      fwl_l7_bump(FWL_L7_ST_DECIDED);
      return FWL_L7_GO;
    }
    if (fwl_l7_stale(now)) {
      // f-l7, and with it the decided bytes, is gone: the client's own
      // retransmission is the only copy left (decision 5).
      v->l7_guard = 0;
      fwl_l7_bump(FWL_L7_ST_GUARD_STALE);
      return FWL_L7_GO;
    }
    if (off + (__s32)p.paylen > 0 && v->l7_copies < FWL_L7_COPIES_MAX) {
      v->l7_copies += 1;
      fwl_l7_copy(ctx, &p, v->l7_base, FWL_L7_KIND_GUARD, zone_id, ifindex,
                  tail);
      fwl_l7_bump(FWL_L7_ST_GUARD_COPY);
    } else {
      fwl_l7_bump(FWL_L7_ST_GUARD_DROP);
    }
    return XDP_DROP;
  }
  if (!p.paylen) {
    fwl_l7_want_hop(ctx, &p);
    fwl_l7_bump(FWL_L7_ST_PENDING_PASS);
    return FWL_L7_GO;
  }
  if (fwl_l7_stale(now)) {
    if (fail_open) {
      v->l7_guard = 0;
      v->l7_rule = FWL_L7_RULE_BYPASS;
      // The bypass entry's tag: what `fail_open` is, where it is one.
      v->l7_released = (__u16)fail_open;
      v->l7_state = FWL_L7_ALLOW;
      *rule = fwl_l7_label(v);
      fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_BYPASS);
      return FWL_L7_GO;
    }
    fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_DROP);
    return fwl_l7_reset(ctx, &p, v->l7_base);
  }
  if (v->l7_copies < FWL_L7_COPIES_PENDING) {
    v->l7_copies += 1;
    fwl_l7_copy(ctx, &p, v->l7_base, FWL_L7_KIND_PENDING, zone_id, ifindex,
                tail);
    fwl_l7_bump(FWL_L7_ST_COPY);
  } else {
    fwl_l7_bump(FWL_L7_ST_COPY_CAP);
  }
  return XDP_DROP;
}

// The link a segment `fwl_l7_want_hop` marked left by, recorded for
// its flow: a redirect to one port of an untagged frame, as the rules
// left it (the next hop's MACs `fwl_route_l2` wrote, or the frame's
// own where it bridged). A pass to the kernel's forwarding is recorded
// as the port it came in by, flagged FWL_L7_HOP_INGRESS, with the MACs
// it arrived with, where fwd wrote that port into fwl_l7_inject (the
// zone ports, native or generic XDP: into a generic one the guard
// sends the frame sealed, and `fwl_l7_sealed` lets it by): f-l7's
// frame then enters that port as the segment did, and the kernel
// routes it by its input interface, as it routed the flow's own.
// Anything else (a pass on a port fwd did not write; a flood, a tagged
// frame, a drop) takes the record out, and f-l7 sends by the raw
// socket, through the output path, as before there was one.
static __always_inline void fwl_l7_hop_of(struct xdp_md *ctx,
                                          struct fwl_l7_scratch *s,
                                          int act) {
  s->hop = 0;
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  __u32 ifindex = s->redir;
  int ip = (void *)(eth + 1) <= data_end &&
           (eth->h_proto == bpf_htons(ETH_P_IP) ||
            eth->h_proto == bpf_htons(ETH_P_IPV6));
  if (ip && act == XDP_REDIRECT && ifindex && ifindex != 0xFFFFFFFFu) {
    s->hop_val.ifindex = ifindex;
    __builtin_memcpy(s->hop_val.dmac, eth->h_dest, 6);
    __builtin_memcpy(s->hop_val.smac, eth->h_source, 6);
    bpf_map_update_elem(&fwl_l7_hop, &s->hop_key, &s->hop_val, BPF_ANY);
    return;
  }
  __u32 in = ctx->ingress_ifindex;
  if (ip && act == XDP_PASS && !(in & FWL_L7_HOP_INGRESS) &&
      bpf_map_lookup_elem(&fwl_l7_inject, &in)) {
    s->hop_val.ifindex = in | FWL_L7_HOP_INGRESS;
    __builtin_memcpy(s->hop_val.dmac, eth->h_dest, 6);
    __builtin_memcpy(s->hop_val.smac, eth->h_source, 6);
    bpf_map_update_elem(&fwl_l7_hop, &s->hop_key, &s->hop_val, BPF_ANY);
    return;
  }
  bpf_map_delete_elem(&fwl_l7_hop, &s->hop_key);
}

// Runs on what the block's rules returned (`wrap`). The link a held
// flow's segment left by is recorded (`fwl_l7_hop_of`). A Fast Open
// SYN the park marked goes where the rules sent it only once its data
// is off: a forward of it (XDP_PASS to the stack, or XDP_REDIRECT to
// the port `fwl_l7_note` saw) is passed up to the tc companion with
// that destination in the tag instead, and the companion strips the
// data and sends it on. Whatever else the rules did with it stands.
// Where the companion cannot be told, the SYN is dropped, and the
// client sends a plain one on its timer.
static __always_inline int fwl_l7_after(struct xdp_md *ctx, int act) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return act;
  if (s->hop) fwl_l7_hop_of(ctx, s, act);
  if (s->held) {
    // A held datagram (`fwl_l7_hold`): its link is on record now, and
    // its copy goes to f-l7. It goes no further, whatever the rules did.
    __u32 len = s->held;
    s->held = 0;
    fwl_l7_emit(s, len);
    return XDP_DROP;
  }
  if (!s->tfo) return act;
  s->tfo = 0;
  if (act != XDP_PASS && act != XDP_REDIRECT) return act;
  __u32 ifindex = 0;
  if (act == XDP_REDIRECT) {
    ifindex = s->redir;
    if (!ifindex || ifindex == 0xFFFFFFFFu) {
      fwl_l7_bump(FWL_L7_ST_TFO_DROP);
      return XDP_DROP;
    }
  }
  struct fwl_l7_pkt p = {};
  if (fwl_l7_parse(ctx, &p) != FWL_L7_P_TCP ||
      fwl_l7_tag(ctx, &p, FWL_L7_META_STRIP, ifindex, 0)) {
    fwl_l7_bump(FWL_L7_ST_TFO_DROP);
    return XDP_DROP;
  }
  fwl_l7_bump(FWL_L7_ST_TFO_STRIP);
  return XDP_PASS;
}

// The bits of `l7_state` and `l7_guard` in the aligned 64 bits from
// `state` on (`fwl_ct_mark`).
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define FWL_L7_W_STATE 48
#define FWL_L7_W_GUARD 32
#else
#define FWL_L7_W_STATE 8
#define FWL_L7_W_GUARD 16
#endif

// Ends the guard of an allowed flow whose server acknowledged past it
// (`fwl_l7_reply`, the flow's entry `v` on the reverse key). The entry
// is read once, as the 64 bits from `state` on, and the guard ended
// with a compare-and-swap of those bits from what was read to the same
// with the guard 0, only where the reverse key's entry is still the
// element `v` after the read: an element the map took out of the entry
// (a delete, or an update put whole over it) goes to the next entry it
// makes, for any key, without waiting for this program, and through a
// pointer to it the guard of another connection, allowed by another
// hello, would end (FWL_V04_SPEC.md, "Conntrack entries are changed in
// place"). Should the element still change hands between the second
// lookup and the swap, the swap ends nothing unless the entry it went
// to holds the 64 bits this one did; and where the key's entry is no
// longer `v` after the swap, the guard is put back as it was, wherever
// the element's 64 bits are still what the swap left (a guard kept on
// ends at its own connection's next acknowledgment past it). A
// function of its own: inlined, its two lookups' keys and what it keeps
// across them made the XDP program's frame 16 bytes deeper (the chain
// of a masquerading gateway that observes DNS, test_stack_budget.py).
static __noinline void fwl_l7_guard_end(const struct fwl_l7_pkt *p,
                                        struct fwl_conn_value *v) {
  __u64 *w = (__u64 *)&v->state;
  __u64 was = *(volatile __u64 *)w;
  __u32 base = *(volatile __u32 *)&v->l7_base;
  __u16 guard = (__u16)(was >> FWL_L7_W_GUARD);
  if ((__u8)(was >> FWL_L7_W_STATE) != FWL_L7_ALLOW || !guard ||
      (__s32)(p->ack_seq - (base + guard)) < 0)
    return;
  if (fwl_l7_ct(p, 1) != v) return;
  __u64 ended = was & ~((__u64)0xFFFF << FWL_L7_W_GUARD);
  if (__sync_val_compare_and_swap(w, was, ended) != was) return;
  if (fwl_l7_ct(p, 1) == v) {
    fwl_l7_bump(FWL_L7_ST_GUARD_CLEAR);
    return;
  }
  __sync_val_compare_and_swap(w, ended, was);
}

// The server-facing side, on the reverse key, before any reverse
// translation: a denied flow's replies are dropped, TCP's and UDP's; a
// TCP acknowledgment past the guard ends it; a terminated flow's
// segment goes up to the box (`fwl_l7_reply_up`). Returns 1 to drop, 2
// for XDP_PASS (passed up), 0 to go on.
static __always_inline int fwl_l7_reply(struct xdp_md *ctx) {
  struct fwl_l7_pkt p = {};
  int r = fwl_l7_parse(ctx, &p);
  // UDP flows have L7 states only where the bundle holds UDP: elsewhere
  // a datagram costs no lookup.
  if (r != FWL_L7_P_TCP && (r != FWL_L7_P_UDP || !FWL_L7_UDP)) return 0;
  struct fwl_conn_value *v = fwl_l7_ct(&p, 1);
  if (!v || v->l7_state == FWL_L7_NONE) return 0;
  v->last_seen_ns = bpf_ktime_get_ns();
  fwl_ct_mark_answer(v, p.flags);
  if (v->l7_state == FWL_L7_DENY) {
    fwl_l7_bump(FWL_L7_ST_REPLY_DENY_DROP);
    return 1;
  }
  if (v->l7_state == FWL_L7_TERMINATE) return fwl_l7_reply_up(ctx, &p);
  if (v->l7_state == FWL_L7_ALLOW && v->l7_guard && (p.flags & 0x10))
    fwl_l7_guard_end(&p, v);
  return 0;
}
""".replace("RING_CASES", _ring_cases())


# The park at an endpoints zone's @tc_ingress (milestone 5): the same
# machine on an skb, after the zone's Services translation. What only
# XDP needed goes (the tag for the companion and the XDP_TX RST), and
# what the companion did is done here, with the same code
# (`l7_companion.SEGMENT_C`): a tc program can rewrite and send.

_TC_DEFS = """\
#ifndef TC_ACT_REDIRECT
#define TC_ACT_REDIRECT 7
#endif
#define FWL_AF_INET 2
#define FWL_AF_INET6 10
"""

_TC_EGRESS = """\
// The interface forwarding would leave by, as the XDP park asks it
// (LAYER7_REDESIGN.md § 2.6). Without a length: a GSO skb is longer
// than the route's MTU and would read "fragmentation needed", which
// its segments, cut to the GSO size, never need.
static __always_inline __u32 fwl_l7_egress(struct xdp_md *ctx,
                                           const struct fwl_l7_pkt *p) {
  struct bpf_fib_lookup fib = {};
  fib.ifindex = ctx->ingress_ifindex;
  fib.l4_protocol = p->proto;
  fib.sport = bpf_htons(p->sport);
  fib.dport = bpf_htons(p->dport);
  if (p->family == 4) {
    fib.family = 2;
    fib.ipv4_src = p->saddr[0];
    fib.ipv4_dst = p->daddr[0];
  } else {
    fib.family = 10;
    __builtin_memcpy(fib.ipv6_src, p->saddr, 16);
    __builtin_memcpy(fib.ipv6_dst, p->daddr, 16);
  }
  long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
  if (rc == BPF_FIB_LKUP_RET_SUCCESS || rc == BPF_FIB_LKUP_RET_NO_NEIGH ||
      rc == BPF_FIB_LKUP_RET_FRAG_NEEDED)
    return fib.ifindex;
  return 0;
}
"""

_TC_COPY = """\
// Copies the packet as it stands, from its IP header on, into the
// flow's ring. A GSO or GRO skb (many segments in one) is copied in
// part, at most FWL_L7_COPY_MAX bytes and marked truncated, with the
// size its segments are cut to, and dropped whole: f-l7 places the
// bytes it was given and re-injects them in segments of that size, and
// the client sends the rest again.
static __always_inline void fwl_l7_copy(struct xdp_md *ctx,
                                        const struct fwl_l7_pkt *p,
                                        __u32 base, __u8 kind,
                                        __u32 zone_id, __u32 ifindex,
                                        __u32 tail) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return;
  __u32 frame = ctx->len;
  __u32 avail = frame > p->l3_off ? frame - p->l3_off : 0;
  __u32 len = p->pkt_len < avail ? p->pkt_len : avail;
  __u8 flags = len < p->pkt_len ? FWL_L7_FLAG_TRUNCATED : 0;
  if (len > FWL_L7_COPY_MAX) {
    len = FWL_L7_COPY_MAX;
    flags |= FWL_L7_FLAG_TRUNCATED;
    fwl_l7_bump(FWL_L7_ST_TRUNC);
  }
  // An IPv4 header and a UDP one at least.
  if (len < 28) return;
  // 1 to FWL_L7_COPY_MAX, in a form the verifier can prove (as the XDP
  // park's copy).
  len = ((len - 1) & (FWL_L7_COPY_MAX - 1)) + 1;
  asm volatile("" : "+r"(len));
  if (bpf_skb_load_bytes(ctx, p->l3_off, s->data, len)) return;
  s->ev.magic = FWL_L7_MAGIC;
  s->ev.version = FWL_L7_VERSION;
  s->ev.kind = kind;
  s->ev.family = p->family;
  s->ev.flags = flags;
  s->ev.zone_id = zone_id;
  s->ev.base_seq = base;
  s->ev.ifindex = ifindex;
  s->ev.egress_ifindex = fwl_l7_egress(ctx, p);
  s->ev.l4_off = p->l4_off;
  s->ev.gso_size = (__u16)ctx->gso_size;
  s->ev.len = (__u16)len;
  s->ev.tail = (__u16)tail;
  s->ev.pkt_len = p->pkt_len;
  s->ev.proto = p->proto;
  // The ruleset this program was compiled with: f-l7 decides the copy
  // by that one, whatever a reload has swapped in since.
  s->ev.stamp[0] = (__u8)FWL_L7_STAMP;
  s->ev.stamp[1] = (__u8)(FWL_L7_STAMP >> 8);
  s->ev.stamp[2] = (__u8)(FWL_L7_STAMP >> 16);
  s->ev.ts_ns = bpf_ktime_get_ns();
  fwl_l7_tuple_of(p, &s->ev.key);
#ifdef FWL_L7_CGROUPS
  // The cgroup tables the segment's socket is under (`pkt.cgroup in`),
  // in the key's padding, for f-l7 to read the rules by.
  __u32 cg = fwl_l7_cgroups(ctx);
  s->ev.key.pad[0] = (__u8)cg;
  s->ev.key.pad[1] = (__u8)(cg >> 8);
  s->ev.key.pad[2] = (__u8)(cg >> 16);
#endif
  __u32 h = p->saddr[0] ^ p->saddr[3] ^ p->daddr[0] ^ p->daddr[3] ^
            ((__u32)p->sport << 16) ^ p->dport;
  h ^= h >> 16;
  h ^= h >> 8;
  long rc;
  switch (h & (FWL_L7_RINGS - 1)) {
RING_CASES  }
  if (rc) fwl_l7_bump(FWL_L7_ST_RING_FULL);
}
""".replace("RING_CASES", _ring_cases())

_TC_SEG = """\
// Where the park's segment is in its frame, for the code it shares
// with the companion (l7_companion.SEGMENT_C).
static __always_inline void fwl_l7_seg_of(const struct fwl_l7_pkt *p,
                                          struct fwl_l7_seg *g) {
  g->l3 = p->l3_off;
  g->l4 = (__u32)p->l3_off + p->l4_off;
  g->tcp_len = p->pkt_len - p->l4_off;
  g->doff = p->pkt_len - p->l4_off - p->paylen;
  g->family = p->family;
}
"""

_TC_RESET = """\
// A pending flow's data segment met while f-l7 is gone, in a zone that
// fails closed (LAYER7_REDESIGN.md § 2.12): a RST to each side, as the
// companion sends them behind an XDP park, and the segment dropped.
// The server's from the tuple as it stands, at `base`, by the FIB; the
// client's from the same tuple turned round, at what it acknowledged,
// back out of the port it came in by, where the zone's @tc_egress
// gives a Service flow its frontend back as it does every reply. Both
// carry f-l7's mark, so no @tc_egress policy judges them. A segment
// with IPv4 options or IPv6 extension headers is dropped alone.
static __always_inline int fwl_l7_reset(struct xdp_md *ctx,
                                        const struct fwl_l7_pkt *p,
                                        __u32 base) {
  __u32 z = 0;
  struct fwl_l7_tcbuf *b = bpf_map_lookup_elem(&fwl_l7_tcbuf, &z);
  if (!b || p->l4_off != (p->family == 4 ? 20 : 40)) return XDP_DROP;
  struct fwl_l7_seg g = {};
  fwl_l7_seg_of(p, &g);
  __u16 sport = bpf_htons(p->sport), dport = bpf_htons(p->dport);
  // The client's MACs, before the server's RST takes the FIB's.
  __u8 *macs = fwl_l7_macs_slot();
  if (!macs || bpf_skb_load_bytes(ctx, 0, macs, 12)) return XDP_DROP;
  fwl_l7_tc_mark(ctx);
  if (fwl_l7_tc_cut(ctx, &g, 20)) {
    fwl_l7_bump(FWL_L7_ST_TC_FAIL);
    return XDP_DROP;
  }
  if (fwl_l7_tc_to_server(ctx, &g, p->saddr, p->daddr, sport, dport,
                          bpf_htonl(base), b) == 0)
    fwl_l7_bump(FWL_L7_ST_TC_RST_SERVER);
  if (fwl_l7_tc_rst(ctx, &g, p->daddr, p->saddr, dport, sport,
                    bpf_htonl(p->ack_seq), b)) {
    fwl_l7_bump(FWL_L7_ST_TC_FAIL);
    return XDP_DROP;
  }
  __builtin_memcpy(b->new, macs + 6, 6);
  __builtin_memcpy(b->new + 6, macs, 6);
  if (bpf_skb_store_bytes(ctx, 0, b->new, 12, 0) ||
      bpf_clone_redirect(ctx, ctx->ifindex, 0)) {
    fwl_l7_bump(FWL_L7_ST_TC_FAIL);
    return XDP_DROP;
  }
  fwl_l7_bump(FWL_L7_ST_TC_RST_CLIENT);
  return XDP_DROP;
}
"""

_TC_AFTER = """\
// Runs on what the block's rules returned (`wrap`). A Fast Open SYN
// the park marked loses its data here if the rules forward it (to the
// stack, or delivered to an endpoint), as the companion strips one
// behind an XDP park: the client then sends the data again as
// ordinary segments, which are held (LAYER7_REDESIGN.md § 2.11).
// Whatever else the rules did with it stands. A SYN that cannot be cut
// is dropped, and the client sends a plain one on its timer.
static __always_inline int fwl_l7_after(struct xdp_md *ctx, int act) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s || !s->tfo) return act;
  s->tfo = 0;
  if (act != XDP_PASS && act != TC_ACT_REDIRECT) return act;
  struct fwl_l7_pkt p = {};
  struct fwl_l7_seg g = {};
  if (fwl_l7_parse(ctx, &p) != FWL_L7_P_TCP) {
    fwl_l7_bump(FWL_L7_ST_TFO_DROP);
    return XDP_DROP;
  }
  fwl_l7_seg_of(&p, &g);
  if (fwl_l7_tc_cut(ctx, &g, g.doff)) {
    fwl_l7_bump(FWL_L7_ST_TFO_DROP);
    return XDP_DROP;
  }
  fwl_l7_bump(FWL_L7_ST_TFO_STRIP);
  return act;
}
"""

_TC_QUIC_GUARDED = """\
// Whether a datagram of a flow f-l7 allowed goes to f-l7 all the same
// (the XDP park's `fwl_l7_quic_guarded`), its first bytes read into the
// scratch rather than onto the stack.
static __always_inline int fwl_l7_quic_guarded(struct xdp_md *ctx,
                                               const struct fwl_l7_pkt *p) {
  if (p->paylen < 5) return 0;
  __u8 *b = fwl_l7_quic_slot();
  if (!b ||
      bpf_skb_load_bytes(ctx, (__u32)p->l3_off + p->l4_off + 8, b, 5))
    return 1;
  if (!(b[0] & 0x80)) return 0;
  __u32 v = ((__u32)b[1] << 24) | ((__u32)b[2] << 16) | ((__u32)b[3] << 8) |
            b[4];
  __u8 t = (b[0] >> 4) & 3;
  if (v == FWL_L7_QUIC_V1 && (t == 1 || t == 2)) return 0;
  if (v == FWL_L7_QUIC_V2 && (t == 2 || t == 3)) return 0;
  return 1;
}
"""

_TC_PARK_UDP = """\
// A UDP datagram the hold predicate matched, at an endpoints zone's
// park: the XDP park's machine (`fwl_l7_park_udp` there), but a held
// datagram is copied and dropped at once, its way in recorded first
// (`fwl_l7_want_hop`), as a TCP flow's ACK records it.
static __always_inline int fwl_l7_park_udp(struct xdp_md *ctx,
                                           struct fwl_l7_pkt *p,
                                           __u32 zone_id, int fail_open,
                                           __u32 tail, __u32 *rule,
                                           __u64 now) {
  __u32 ifindex = ctx->ingress_ifindex;
  struct fwl_conn_value *v = fwl_l7_ct(p, 0);
  if (!v) {
    v = fwl_l7_ct_new(p, now);
    if (!v) {
      fwl_l7_bump(FWL_L7_ST_CT_FULL);
      return XDP_DROP;
    }
    fwl_l7_bump(FWL_L7_ST_UDP_NEW);
  } else if (v->l7_state == FWL_L7_NONE) {
    v->l7_base = fwl_l7_udp_base(now);
    v->l7_guard = 0;
    v->l7_released = 0;
    v->l7_copies = 0;
    v->l7_rule = FWL_L7_RULE_NONE;
    v->l7_state = FWL_L7_PENDING;
    fwl_l7_bump(FWL_L7_ST_UDP_NEW);
  }
  v->last_seen_ns = now;
  if (v->l7_state == FWL_L7_DENY) {
    fwl_l7_bump(FWL_L7_ST_DENY_DROP);
    return XDP_DROP;
  }
  if (v->l7_state == FWL_L7_ALLOW) {
    *rule = fwl_l7_label(v);
    if (!fwl_l7_quic_guarded(ctx, p)) {
      fwl_l7_bump(FWL_L7_ST_DECIDED);
      return FWL_L7_GO;
    }
    if (fwl_l7_stale(now)) {
      if (fail_open) {
        fwl_l7_bump(FWL_L7_ST_GUARD_STALE);
        return FWL_L7_GO;
      }
      fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_DROP);
      return XDP_DROP;
    }
    if (v->l7_copies < FWL_L7_COPIES_MAX) {
      v->l7_copies += 1;
      fwl_l7_want_hop(ctx, p);
      fwl_l7_copy(ctx, p, v->l7_base, FWL_L7_KIND_GUARD, zone_id, ifindex,
                  tail);
      fwl_l7_bump(FWL_L7_ST_GUARD_COPY);
    } else {
      fwl_l7_bump(FWL_L7_ST_GUARD_DROP);
    }
    return XDP_DROP;
  }
  if (fwl_l7_stale(now)) {
    if (fail_open) {
      v->l7_guard = 0;
      v->l7_rule = FWL_L7_RULE_BYPASS;
      // The bypass entry's tag: what `fail_open` is, where it is one.
      v->l7_released = (__u16)fail_open;
      v->l7_state = FWL_L7_ALLOW;
      *rule = fwl_l7_label(v);
      fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_BYPASS);
      return FWL_L7_GO;
    }
    fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_DROP);
    return XDP_DROP;
  }
  if (v->l7_copies < FWL_L7_UDP_COPIES) {
    v->l7_copies += 1;
    fwl_l7_want_hop(ctx, p);
    fwl_l7_copy(ctx, p, v->l7_base, FWL_L7_KIND_PENDING, zone_id, ifindex,
                tail);
    fwl_l7_bump(FWL_L7_ST_COPY);
  } else {
    fwl_l7_bump(FWL_L7_ST_COPY_CAP);
  }
  return XDP_DROP;
}
"""

# An endpoints zone whose sources are not checked records no link: f-l7
# sends its flows' packets by the raw socket, through the output path.
# No XDP NAT runs before a tc park: nothing tells it of an anchor.
_TC_ANCHOR_SAID = """\
static __always_inline int fwl_l7_anchor_said(const struct fwl_l7_pkt *p) {
  (void)p;
  return 0;
}
"""

_TC_WANT_HOP = """\
static __always_inline void fwl_l7_want_hop(struct xdp_md *ctx,
                                            const struct fwl_l7_pkt *p) {
  (void)ctx;
  (void)p;
}
"""

# One whose sources are checked records the way in (LAYER7_REDESIGN.md
# § 2.6): the veth the segment came in by, flagged FWL_L7_HOP_INGRESS,
# with the MACs it arrived with, where the address map says that veth
# is the source's own (the check the link guard makes again before it
# turns f-l7's frame into the veth's ingress). The frame then enters as
# the pod's own segment did, this program lets it by before anything
# else (`fwl_l7_injected`), and the node forwards it as it forwarded
# the flow's: its input interface and source, rp_filter, netfilter, the
# uplink's masquerade, the tunnel and WireGuard. Written at once: what
# the rules do with the segment does not change the way in. A segment
# whose source is not the veth's takes the record out (f-l7 sends by
# the raw socket). The address maps are the source check's, so the
# program reads no map more.
_TC_WANT_HOP_LINK = """\
static __always_inline void fwl_l7_want_hop(struct xdp_md *ctx,
                                            const struct fwl_l7_pkt *p) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return;
  fwl_l7_tuple_of(p, &s->hop_key);
  struct fwl_ep_addr *ep =
      p->family == 4 ? bpf_map_lookup_elem(&fwl_ep_addr4, &p->saddr[0])
                     : bpf_map_lookup_elem(&fwl_ep_addr6, p->saddr);
  // The device the program runs on, as the source check reads it.
  __u32 in = ctx->ifindex;
  if (!ep || ep->ifindex != in || (in & FWL_L7_HOP_INGRESS) ||
      bpf_skb_load_bytes(ctx, 0, s->hop_val.dmac, 12)) {
    bpf_map_delete_elem(&fwl_l7_hop, &s->hop_key);
    return;
  }
  s->hop_val.ifindex = in | FWL_L7_HOP_INGRESS;
  bpf_map_update_elem(&fwl_l7_hop, &s->hop_key, &s->hop_val, BPF_ANY);
}
"""

# f-l7's frame of a held flow, which the link guard turned into this
# veth's ingress (`_TC_WANT_HOP_LINK`): it carries `l7.mark` (the guard
# took the packet socket's own bit off), which no frame from a pod can
# (a veth clears the mark of what crosses from the pod's namespace).
# Let by before everything, as the gateway's sealed frame is: the
# rules, the Services translation and the park have had the flow's
# bytes once already. Most frames have no mark: no lookup for them.
INJECTED_HELPER = """\
static __always_inline int fwl_l7_injected(struct xdp_md *ctx) {
  __u32 mark = fwl_ctx_mark(ctx);
  if (!mark) return 0;
  __u32 k = FWL_L7_CFG_MARK;
  __u64 *m = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
  if (!m || !*m || (mark & (__u32)*m) != (__u32)*m) return 0;
  fwl_l7_bump(FWL_L7_ST_SEALED);
  return 1;
}
"""
INJECTED_CALL = "  if (fwl_l7_injected(ctx)) return XDP_PASS;\n"

# A terminated flow's segment at an endpoints zone's park (`proxy to` on
# a Kubernetes node, `l7_rules._check_tc_proxy`): the park is the tc
# companion itself, so the segment is given fd.yaml `l7.terminate_mark`
# here and goes on to the node's stack, whose policy route for the mark
# makes it local, and the namespace's sk_lookup program gives a SYN to
# f-l7's listener (`l7_lookup.py`). Dropped where no mark is written
# (fwd has not routed it): never forwarded past the proxy. Its other
# side, f-l7's accepted socket, carries f-l7's mark, which the pods'
# @tc_egress passes as judged (`EGRESS_SKIP`); an endpoints zone never
# connects a terminated flow onward, so no server's reply comes back
# for one (`_TC_REPLY_UP`).
_TC_UP = """\
static __always_inline int fwl_l7_up(struct xdp_md *ctx,
                                     const struct fwl_l7_pkt *p) {
  (void)p;
  __u32 k = FWL_L7_CFG_TERMINATE_MARK;
  __u64 *mark = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
  if (!mark || !*mark) {
    fwl_l7_bump(FWL_L7_ST_TERMINATE_FAIL);
    return XDP_DROP;
  }
  ctx->mark |= (__u32)*mark;
  return XDP_PASS;
}
"""

_TC_REPLY_UP = """\
static __always_inline int fwl_l7_reply_up(struct xdp_md *ctx,
                                           const struct fwl_l7_pkt *p) {
  (void)ctx;
  (void)p;
  return 0;
}
"""

# The XDP park's functions the tc park replaces (None: has no use for).
_TC_SWAP = {
  "fwl_l7_want_hop": _TC_WANT_HOP,
  "fwl_l7_up": _TC_UP,
  "fwl_l7_reply_up": _TC_REPLY_UP,
  "fwl_l7_term_wire": None,
  "fwl_l7_term_up": None,
  "fwl_l7_hop_of": None,
  "fwl_l7_ct": None,
  "fwl_l7_ct_new": None,
  "fwl_l7_ct_put": None,
  "fwl_l7_ct_make": None,
  "fwl_l7_egress": _TC_EGRESS,
  "fwl_l7_copy": _TC_COPY,
  "fwl_l7_fill": None,
  "fwl_l7_emit": None,
  "fwl_l7_hold": None,
  "fwl_l7_tag": None,
  "fwl_l7_sum": None,
  "fwl_l7_fold": None,
  "fwl_l7_rst_tx": None,
  "fwl_l7_reset": _TC_SEG + "\n" + _TC_RESET,
  "fwl_l7_after": _TC_AFTER,
  "fwl_l7_quic_guarded": _TC_QUIC_GUARDED,
  # Defined beside the tc park's own `fwl_l7_ct_new` (`_TC_CT_NEW`).
  "fwl_l7_udp_base": None,
  "fwl_l7_park_udp": _TC_PARK_UDP,
  "fwl_l7_anchored": None,
  "fwl_l7_anchor_said": _TC_ANCHOR_SAID,
}

# One top-level function of HELPERS, with the comment above it.
_FUNC_RE = re.compile(
  r"(?:^//[^\n]*\n)*^static (?:__always_inline|__noinline) [^(]*?"
  r"\b(fwl_\w+)\(.*?^\}\n",
  re.MULTILINE | re.DOTALL)


def _swap_functions(text: str, swap: dict) -> str:
  """`text` with each function named in `swap` replaced by its value,
  or taken out for None."""
  missing = [n for n in swap if not re.search(rf"\b{n}\(", text)]
  if missing:
    raise ValueError(f"no function {missing} in the park's helpers")

  def one(m):
    name = m.group(1)
    if name not in swap:
      return m.group(0)
    return swap[name] if swap[name] is not None else ""

  return re.sub(r"\n\n\n+", "\n\n", _FUNC_RE.sub(one, text))


# The tc park's scratch: the XDP park's, and what the park would
# otherwise hold on its stack.
_TC_SCRATCH_DECL = SCRATCH_DECL.replace(
  "  __u32 held;\n};",
  "  __u32 held;\n"
  "  struct fwl_l7_pkt pkt;\n"
  "  struct bpf_fib_lookup fib;\n"
  "  struct fwl_conn_key k;\n"
  "  struct fwl_conn_key6 k6;\n"
  "  struct fwl_conn_value nv;\n"
  "  struct fwl_l7_seg seg;\n"
  "  __u8 macs[12];\n"
  "  __u8 quic[8];\n"
  "};")

_TC_SLOTS = """\
// The segment's parse and a FIB lookup's parameters, in the scratch
// rather than on the stack.
static __always_inline struct fwl_l7_pkt *fwl_l7_pkt_slot(void) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return 0;
  __builtin_memset(&s->pkt, 0, sizeof(s->pkt));
  return &s->pkt;
}

static __always_inline struct bpf_fib_lookup *fwl_l7_fib_slot(void) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return 0;
  __builtin_memset(&s->fib, 0, sizeof(s->fib));
  return &s->fib;
}

static __always_inline struct fwl_l7_seg *fwl_l7_seg_slot(void) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return 0;
  __builtin_memset(&s->seg, 0, sizeof(s->seg));
  return &s->seg;
}

static __always_inline __u8 *fwl_l7_macs_slot(void) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  return s ? s->macs : 0;
}

// A datagram's first bytes, for `fwl_l7_quic_guarded`.
static __always_inline __u8 *fwl_l7_quic_slot(void) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  return s ? s->quic : 0;
}
"""

_TC_CT = """\
// The flow's conntrack entry: its own key (rev 0, the client's
// segment) or the reverse (rev 1, the server's). The key is built in
// the scratch.
static __always_inline struct fwl_conn_value *fwl_l7_ct(
    const struct fwl_l7_pkt *p, int rev) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return 0;
  if (p->family == 4) {
    struct fwl_conn_key *k = &s->k;
    __builtin_memset(k, 0, sizeof(*k));
    k->src_addr = rev ? p->daddr[0] : p->saddr[0];
    k->dst_addr = rev ? p->saddr[0] : p->daddr[0];
    k->src_port = rev ? p->dport : p->sport;
    k->dst_port = rev ? p->sport : p->dport;
    k->proto = p->proto;
    return bpf_map_lookup_elem(&conntrack, k);
  }
  struct fwl_conn_key6 *k6 = &s->k6;
  __builtin_memset(k6, 0, sizeof(*k6));
  k6->src_port = rev ? p->dport : p->sport;
  k6->dst_port = rev ? p->sport : p->dport;
  k6->proto = p->proto;
  __builtin_memcpy(k6->src_addr, rev ? p->daddr : p->saddr, 16);
  __builtin_memcpy(k6->dst_addr, rev ? p->saddr : p->daddr, 16);
  return bpf_map_lookup_elem(&conntrack6, k6);
}
"""

_TC_CT_NEW = """\
// The `l7_base` of a UDP flow (the XDP park's `fwl_l7_udp_base`).
static __always_inline __u32 fwl_l7_udp_base(__u64 now) {
  return (__u32)(now >> 10) | 1;
}

// Makes the client's entry `v` (the XDP park's `fwl_l7_ct_put`), keyed
// in the scratch.
static __always_inline long fwl_l7_ct_put(const struct fwl_l7_pkt *p,
                                          const struct fwl_conn_value *v,
                                          __u64 flags) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return -1;
  if (p->family == 4) {
    struct fwl_conn_key *k = &s->k;
    __builtin_memset(k, 0, sizeof(*k));
    k->src_addr = p->saddr[0];
    k->dst_addr = p->daddr[0];
    k->src_port = p->sport;
    k->dst_port = p->dport;
    k->proto = p->proto;
    return bpf_map_update_elem(&conntrack, k, v, flags);
  }
  struct fwl_conn_key6 *k6 = &s->k6;
  __builtin_memset(k6, 0, sizeof(*k6));
  k6->src_port = p->sport;
  k6->dst_port = p->dport;
  k6->proto = p->proto;
  __builtin_memcpy(k6->src_addr, p->saddr, 16);
  __builtin_memcpy(k6->dst_addr, p->daddr, 16);
  return bpf_map_update_elem(&conntrack6, k6, v, flags);
}

// Makes a new entry for a SYN no block rewrite has tracked: `tracked`
// and `opening`, PENDING from the client's first data byte; for a UDP
// datagram, `tracked` and PENDING from it on. Built in the scratch, as
// the key is. 0 when made.
static __always_inline long fwl_l7_ct_make(const struct fwl_l7_pkt *p,
                                           __u64 now) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return -1;
  struct fwl_conn_value *nv = &s->nv;
  __builtin_memset(nv, 0, sizeof(*nv));
  int udp = p->proto == IPPROTO_UDP;
  nv->last_seen_ns = now;
  nv->packets = 1;
  nv->state = udp ? 0x01 : 0x81;
  nv->l7_state = FWL_L7_PENDING;
  nv->l7_base = udp ? fwl_l7_udp_base(now) : p->seq + 1;
  nv->l7_rule = FWL_L7_RULE_NONE;
  return fwl_l7_ct_put(p, nv, BPF_NOEXIST);
}

// A new entry (`fwl_l7_ct_make`), and the entry there after it.
static __always_inline struct fwl_conn_value *fwl_l7_ct_new(
    const struct fwl_l7_pkt *p, __u64 now) {
  fwl_l7_ct_make(p, now);
  return fwl_l7_ct(p, 0);
}
"""

# What a function that keeps a struct in the scratch returns when the
# scratch is not there (it always is: a one-slot per-CPU array).
_SLOT_MISS = {"fwl_l7_wire": "", "fwl_l7_park": "FWL_L7_GO",
              "fwl_l7_after": "act", "fwl_l7_reply": "0",
              "fwl_l7_egress": "0", "fwl_l7_tc_to_server": "-1",
              "fwl_l7_reset": "XDP_DROP"}

# (the declaration on the stack, the variable, the slot it moves to)
_SLOTTED = (("struct fwl_l7_pkt p = {};", "p", "fwl_l7_pkt_slot"),
            ("struct bpf_fib_lookup fib = {};", "fib", "fwl_l7_fib_slot"),
            ("struct fwl_l7_seg g = {};", "g", "fwl_l7_seg_slot"))


def _in_scratch(text: str) -> str:
  """`text` with each function's `struct fwl_l7_pkt p` and `struct
  bpf_fib_lookup fib` a pointer into the scratch (`_TC_SLOTS`)."""
  def one(m):
    body = m.group(0)
    for decl, var, slot in _SLOTTED:
      if decl not in body:
        continue
      miss = _SLOT_MISS[m.group(1)]
      ret = f"return {miss};" if miss else "return;"
      typ = decl.split(f" {var} ")[0]
      body = body.replace(
        decl, f"{typ} *{var} = {slot}();\n  if (!{var}) {ret}")
      body = re.sub(rf"sizeof\({var}\)", f"sizeof(*{var})", body)
      body = re.sub(rf"&{var}\b", var, body)
      body = re.sub(rf"\b{var}\.", f"{var}->", body)
    return body
  return _FUNC_RE.sub(one, text)


def _pkt_struct(text: str) -> tuple[str, str]:
  """(`struct fwl_l7_pkt`'s definition with its comment, `text`
  without it)."""
  at = text.index("// A TCP segment or a UDP datagram as the park reads it")
  end = text.index("};\n", text.index("struct fwl_l7_pkt {", at)) + 3
  return text[at:end], text[:at] + text[end:].lstrip("\n")


# The tc park's helpers: the segment struct and the scratch that holds
# it, the companion's segment code (cut, RST, send to the server, mark),
# then the park's own, swapped where tc differs. An endpoints zone's
# @tc_ingress program is the agent's widest, at the verifier's 512 bytes
# of stack with no park in it (agent/tests/test_stack_budget.py): what
# the park would otherwise hold on its stack is in the scratch.
_PKT_STRUCT, _TC_PARK = _pkt_struct(_swap_functions(HELPERS, _TC_SWAP))
_TC_COMMON = (
  _PKT_STRUCT + "\n" + l7_companion.SEGMENT_STRUCT + "\n"
  + _TC_SCRATCH_DECL + "\n" + _TC_SLOTS + "\n" + l7_companion.SEGMENT_C
  + l7_companion.MARK_C + "\n" + _TC_CT + "\n" + _TC_CT_NEW + "\n")
TC_HELPERS = _in_scratch(_TC_COMMON + _TC_PARK)
# The same where the zone checks sources: the park records each held
# flow's way in, and the entry lets f-l7's frame by (`_TC_WANT_HOP_LINK`).
_TC_PARK_LINK = _pkt_struct(_swap_functions(
  HELPERS, dict(_TC_SWAP, fwl_l7_want_hop=_TC_WANT_HOP_LINK)))[1]
TC_HELPERS_LINK = _in_scratch(
  _TC_COMMON + _TC_PARK_LINK + "\n" + INJECTED_HELPER)


# The park at an endpoints zone's @tc_egress: the flows the box's own
# sockets open out of the zone's interfaces (a Kubernetes node's
# processes and hostNetwork pods, out of its uplink), which no earlier
# hook of f's sees. The tc park's machine, with four differences.
#
# The frame here is the one the stack built, after its route, its
# neighbour and netfilter: it is what leaves, so the link it leaves by
# is this interface with these MACs (`fwl_l7_want_hop`, no
# FWL_L7_HOP_INGRESS: f-l7's frame goes out here, past the link guard,
# as the stack's own did), and nothing forwards it, so its copies say
# so (FWL_L7_FLAG_LOCAL) and f-l7 sends the flow's bytes with the TTL
# they have.
#
# Only a packet with a socket is held (`fwl_l7_own`): a forwarded one
# has none (the stack orphans what it receives), and was held, if at
# all, where it entered. f-l7's own packets carry its mark and never
# reach the park (`EGRESS_SKIP`).
#
# A held segment the park drops is consumed (`fwl_l7_consume`), not
# shot: TC_ACT_SHOT at egress is NET_XMIT_DROP to the socket, which TCP
# reads as never sent, so it would neither advance past the bytes nor
# take the server's acknowledgment of f-l7's copy of them, and would
# send them again only on its probe timer. A redirect to no interface
# frees the skb and reports NET_XMIT_SUCCESS: to the socket the segment
# left, as it does for a pod whose segment the park dropped behind its
# veth, and the server's answer to f-l7's copy is the answer it waits
# for. bpf_redirect to ifindex 0 is TC_ACT_REDIRECT, which tcx passes
# through (TC_ACT_STOLEN would be TCX_NEXT there) and skb_do_redirect
# drops for want of a device; a @tc_egress block redirects nowhere else.
#
# The fail-closed resets go out of this interface as the segment would
# have (the server's) and into its ingress as the server's own would
# arrive (the client's, to the box's socket).
_TC_OUT_EGRESS = """\
static __always_inline __u32 fwl_l7_egress(struct xdp_md *ctx,
                                           const struct fwl_l7_pkt *p) {
  (void)p;
  return ctx->ifindex;
}
"""

_TC_OUT_WANT_HOP = """\
static __always_inline void fwl_l7_want_hop(struct xdp_md *ctx,
                                            const struct fwl_l7_pkt *p) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return;
  fwl_l7_tuple_of(p, &s->hop_key);
  // An Ethernet frame without a tag, as the guard lets one go out.
  if (p->l3_off != 14 || ctx->vlan_present ||
      bpf_skb_load_bytes(ctx, 0, s->hop_val.dmac, 12)) {
    bpf_map_delete_elem(&fwl_l7_hop, &s->hop_key);
    return;
  }
  s->hop_val.ifindex = ctx->ifindex;
  bpf_map_update_elem(&fwl_l7_hop, &s->hop_key, &s->hop_val, BPF_ANY);
}
"""

_TC_OUT_COPY_FROM = (
  "__u8 flags = len < p->pkt_len ? FWL_L7_FLAG_TRUNCATED : 0;")
_TC_OUT_COPY_TO = (
  "__u8 flags = (len < p->pkt_len ? FWL_L7_FLAG_TRUNCATED : 0) |\n"
  "              FWL_L7_FLAG_LOCAL;")
if _TC_OUT_COPY_FROM not in _TC_COPY:
  raise ValueError("the tc park's copy no longer sets its flags as the "
                   "@tc_egress park's expects")
_TC_OUT_COPY = _TC_COPY.replace(_TC_OUT_COPY_FROM, _TC_OUT_COPY_TO)

_TC_OUT_RESET = """\
// A pending flow's data segment met while f-l7 is gone, at a park that
// holds the box's own flows (fail closed): a RST to each side and the
// segment consumed. The server's from the tuple as it stands, at
// `base`, out of this interface with the MACs the stack gave it; the
// box's socket's from the tuple turned round, at what it acknowledged,
// into this interface's ingress, as the server's own would arrive.
// Both carry f-l7's mark. A segment with IPv4 options, IPv6 extension
// headers or no Ethernet header is consumed alone.
static __always_inline int fwl_l7_reset(struct xdp_md *ctx,
                                        const struct fwl_l7_pkt *p,
                                        __u32 base) {
  __u32 z = 0;
  struct fwl_l7_tcbuf *b = bpf_map_lookup_elem(&fwl_l7_tcbuf, &z);
  if (!b || p->l3_off != 14 || p->l4_off != (p->family == 4 ? 20 : 40))
    return XDP_DROP;
  struct fwl_l7_seg g = {};
  fwl_l7_seg_of(p, &g);
  __u16 sport = bpf_htons(p->sport), dport = bpf_htons(p->dport);
  __u8 *macs = fwl_l7_macs_slot();
  if (!macs || bpf_skb_load_bytes(ctx, 0, macs, 12)) return XDP_DROP;
  fwl_l7_tc_mark(ctx);
  if (fwl_l7_tc_cut(ctx, &g, 20)) {
    fwl_l7_bump(FWL_L7_ST_TC_FAIL);
    return XDP_DROP;
  }
  if (fwl_l7_tc_rst(ctx, &g, p->saddr, p->daddr, sport, dport,
                    bpf_htonl(base), b) == 0 &&
      bpf_clone_redirect(ctx, ctx->ifindex, 0) == 0)
    fwl_l7_bump(FWL_L7_ST_TC_RST_SERVER);
  if (fwl_l7_tc_rst(ctx, &g, p->daddr, p->saddr, dport, sport,
                    bpf_htonl(p->ack_seq), b)) {
    fwl_l7_bump(FWL_L7_ST_TC_FAIL);
    return XDP_DROP;
  }
  __builtin_memcpy(b->new, macs + 6, 6);
  __builtin_memcpy(b->new + 6, macs, 6);
  if (bpf_skb_store_bytes(ctx, 0, b->new, 12, 0) ||
      bpf_clone_redirect(ctx, ctx->ifindex, BPF_F_INGRESS)) {
    fwl_l7_bump(FWL_L7_ST_TC_FAIL);
    return XDP_DROP;
  }
  fwl_l7_bump(FWL_L7_ST_TC_RST_CLIENT);
  return XDP_DROP;
}
"""

OUT_HELPER = """\
// Whether the packet is one of the box's own sockets': a forwarded
// packet has none.
static __always_inline int fwl_l7_own(struct xdp_md *ctx) {
  return ctx->sk != 0;
}

// A held segment of the box's own, gone from the queue as if sent.
static __always_inline int fwl_l7_consume(void) {
  return bpf_redirect(0, 0);
}
"""

_TC_PARK_OUT = _pkt_struct(_swap_functions(
  HELPERS, dict(_TC_SWAP, fwl_l7_want_hop=_TC_OUT_WANT_HOP,
                fwl_l7_egress=_TC_OUT_EGRESS, fwl_l7_copy=_TC_OUT_COPY,
                fwl_l7_reset=_TC_SEG + "\n" + _TC_OUT_RESET)))[1]
TC_HELPERS_OUT = _in_scratch(
  _TC_COMMON + _TC_PARK_OUT + "\n" + OUT_HELPER)


# The park at the @tc_egress of an L3 device's zone (FWL_V04_SPEC.md § L3
# devices: a WireGuard device, which the box's own connections to other
# nodes' pods are routed into). The packet starts at its IP header and
# there is no link to record: no MACs, and no frame f-l7's packet socket
# could send there that the link guard would let by. So the flow's
# record is taken out (f-l7 sends its bytes by the raw socket, which
# routes them into the device, where they carry f-l7's mark and skip the
# block), and the fail-closed RSTs are the IP packets alone: the
# server's out of the device as the segment would have left, the box's
# socket's into its ingress as the server's own would arrive, where the
# zone's @tc_ingress lets f's RST by (`emitter._L3_RST_HELPER`).
_TC_L3_WANT_HOP = """\
static __always_inline void fwl_l7_want_hop(struct xdp_md *ctx,
                                            const struct fwl_l7_pkt *p) {
  (void)ctx;
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return;
  fwl_l7_tuple_of(p, &s->hop_key);
  bpf_map_delete_elem(&fwl_l7_hop, &s->hop_key);
}
"""

_TC_L3_RESET = """\
// A pending flow's data segment met while f-l7 is gone, at the park of
// an L3 device (fail closed): a RST to each side and the segment
// consumed. The server's from the tuple as it stands, at `base`, out of
// this device; the box's socket's from the tuple turned round, at what
// it acknowledged, into this device's ingress, as the server's own
// would arrive. Both carry f-l7's mark. The packet starts at its IP
// header; one with IPv4 options or IPv6 extension headers is consumed
// alone.
static __always_inline int fwl_l7_reset(struct xdp_md *ctx,
                                        const struct fwl_l7_pkt *p,
                                        __u32 base) {
  __u32 z = 0;
  struct fwl_l7_tcbuf *b = bpf_map_lookup_elem(&fwl_l7_tcbuf, &z);
  if (!b || p->l3_off != 0 || p->l4_off != (p->family == 4 ? 20 : 40))
    return XDP_DROP;
  struct fwl_l7_seg g = {};
  fwl_l7_seg_of(p, &g);
  __u16 sport = bpf_htons(p->sport), dport = bpf_htons(p->dport);
  fwl_l7_tc_mark(ctx);
  if (fwl_l7_tc_cut(ctx, &g, 20)) {
    fwl_l7_bump(FWL_L7_ST_TC_FAIL);
    return XDP_DROP;
  }
  if (fwl_l7_tc_rst(ctx, &g, p->saddr, p->daddr, sport, dport,
                    bpf_htonl(base), b) == 0 &&
      bpf_clone_redirect(ctx, ctx->ifindex, 0) == 0)
    fwl_l7_bump(FWL_L7_ST_TC_RST_SERVER);
  if (fwl_l7_tc_rst(ctx, &g, p->daddr, p->saddr, dport, sport,
                    bpf_htonl(p->ack_seq), b) ||
      bpf_clone_redirect(ctx, ctx->ifindex, BPF_F_INGRESS)) {
    fwl_l7_bump(FWL_L7_ST_TC_FAIL);
    return XDP_DROP;
  }
  fwl_l7_bump(FWL_L7_ST_TC_RST_CLIENT);
  return XDP_DROP;
}
"""

_TC_PARK_OUT_L3 = _pkt_struct(_swap_functions(
  HELPERS, dict(_TC_SWAP, fwl_l7_want_hop=_TC_L3_WANT_HOP,
                fwl_l7_egress=_TC_OUT_EGRESS, fwl_l7_copy=_TC_OUT_COPY,
                fwl_l7_reset=_TC_SEG + "\n" + _TC_L3_RESET)))[1]
TC_HELPERS_OUT_L3 = _in_scratch(
  _TC_COMMON + _TC_PARK_OUT_L3 + "\n" + OUT_HELPER)


def holds_udp(program) -> bool:
  """Whether some block holds UDP (QUIC) for f-l7, a gateway's `@xdp`
  or an endpoints zone's `@tc_ingress`: then every object of the bundle
  with a park or a server-facing check reads UDP too (`FWL_L7_UDP`).
  Otherwise the UDP code is compiled out, and a UDP packet costs the
  server-facing check nothing: no entry of a UDP flow has an L7
  state."""
  from fwl import l7_rules  # pylint: disable=import-outside-toplevel
  return any(getattr(zp, "l7_park", None) is not None
             and l7_rules._tri(zp.l7_park.hold, "udp", None) is not False
             for zp in program.programs)


def early(tc: bool = False, udp: bool = False, stamp: int = 0) -> str:
  """The constants, structs, scratch map and `fwl_l7_note`: what must
  come before the zone's redirect helpers (`note_redirects`). A tc
  object has no devmap redirect to note; it has the companion's
  buffer, for the code it shares with it. `udp`: the bundle holds UDP
  (`holds_udp`). `stamp`: the bundle's ruleset (`l7ruleset.stamp`),
  which every copy event carries."""
  if not 0 <= stamp <= l7_abi.STAMP_MAX:
    raise ValueError(f"stamp {stamp} does not fit {l7_abi.STAMP_BITS} bits")
  udp_def = f"#define FWL_L7_UDP {int(udp)}\n"
  # Before the constants, which give an object without one stamp 0.
  stamp_def = f"#define FWL_L7_STAMP 0x{stamp:06X}u\n"
  if tc:
    # The scratch is declared with the helpers, after the struct it
    # holds (`TC_HELPERS`).
    return (stamp_def + l7_abi.c_defines() + udp_def + _PARSE_DEFS
            + _TC_DEFS + "\n"
            + l7_abi.C_STRUCTS + "\n" + l7_companion.SCRATCH_DECL)
  return (stamp_def + l7_abi.c_defines() + udp_def + _PARSE_DEFS + "\n"
          + l7_abi.C_STRUCTS + "\n" + SCRATCH_DECL + "\n" + NOTE_HELPER)


# Whether a frame is one the link guard sealed (`l7_abi.SEAL_MAP`): f-l7's
# frame of a flow the kernel forwards, turned into this port's ingress
# where the port runs generic XDP, which (unlike native XDP) runs on such
# a frame. It is exactly the seal's length longer than its IP packet
# says and ends in the seal; it is let by as native XDP would never have
# seen it, the seal cut off, before the rules, their rewrites and the
# park, which held the flow's bytes once already. A host's frame cannot
# carry the seal, which only fwd and the datapath read, so it goes on to
# the rules as every frame does. Any other frame costs a few loads and a
# compare of two lengths; one of the seal's length a copy and up to two
# lookups. The seal it ends in is the current one or, while fwd keeps it
# after drawing a new one, the previous: a frame the guard sealed just
# before the draw may still be queued for this port (`fwl_l7_seal_is`).
SEALED_HELPER = """\
static __always_inline int fwl_l7_seal_is(const struct fwl_l7_seal *t,
                                          __u32 slot) {
  struct fwl_l7_seal *s = bpf_map_lookup_elem(&fwl_l7_seal, &slot);
  if (!s || !(s->w[0] | s->w[1])) return 0;
  return !((t->w[0] ^ s->w[0]) | (t->w[1] ^ s->w[1]));
}

static __always_inline int fwl_l7_sealed(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  __u8 *f = data;
  if ((void *)(f + 20) > data_end) return 0;
  __u32 ip;
  if (f[12] == 0x08 && f[13] == 0x00)
    ip = ((__u32)f[16] << 8) | f[17];
  else if (f[12] == 0x86 && f[13] == 0xDD)
    ip = 40 + (((__u32)f[18] << 8) | f[19]);
  else
    return 0;
  __u32 len = (__u32)(data_end - data);
  if (len != 14 + ip + FWL_L7_SEAL_SIZE) return 0;
  struct fwl_l7_seal t;
  if (bpf_xdp_load_bytes(ctx, len - FWL_L7_SEAL_SIZE, &t, sizeof(t)))
    return 0;
  if (!fwl_l7_seal_is(&t, FWL_L7_SEAL_CURRENT) &&
      !fwl_l7_seal_is(&t, FWL_L7_SEAL_PREVIOUS))
    return 0;
  // Should the seal not come off, the frame is held as any other: it
  // must not go up with the seal on it.
  if (bpf_xdp_adjust_tail(ctx, -FWL_L7_SEAL_SIZE)) return 0;
  fwl_l7_bump(FWL_L7_ST_SEALED);
  return 1;
}
"""


def late(tc: bool = False, link: bool = False, out: bool = False,
         l3: bool = False) -> str:
  """The park's helpers, after the IPv6 chain walk they read through.
  `link`: a tc park whose zone checks sources, which records the way
  in of the flows it holds (`tc_records_links`). `out`: a park at an
  endpoints zone's @tc_egress, which holds the box's own flows
  (`TC_HELPERS_OUT`); `l3` with it, on an L3 device
  (`TC_HELPERS_OUT_L3`)."""
  if tc and out:
    return TC_HELPERS_OUT_L3 if l3 else TC_HELPERS_OUT
  if tc:
    return TC_HELPERS_LINK if link else TC_HELPERS
  return HELPERS + "\n" + SEALED_HELPER


def helpers(tc: bool = False, udp: bool = False, link: bool = False,
            out: bool = False) -> str:
  """The constants, structs, scratch map and helpers, in order."""
  return early(tc, udp) + "\n" + late(tc, link, out)


# A redirect into a destination zone's devmap, as the zone's redirect
# helper writes it (`emitter._ROUTE_ZONE_TEMPLATE`).
_REDIRECT_RE = re.compile(
  r"^(?P<indent>[ ]*)return bpf_redirect_map\((?P<map>&fwl_devmap_\w+), "
  r"(?P<slot>[^,]+), (?P<flags>[^)]+)\);$", re.MULTILINE)


def note_redirects(route_helpers: str) -> str:
  """The redirect helpers of a block with a park, each telling
  `fwl_l7_note` where it sends the segment before it does."""
  return _REDIRECT_RE.sub(
    r"\g<indent>fwl_l7_note(\g<map>, \g<slot>, \g<flags>);\n"
    r"\g<indent>return bpf_redirect_map(\g<map>, \g<slot>, \g<flags>);",
    route_helpers)


# The entry of every program an object holds, as the emitter writes it.
_PROGRAM_HEAD_RE = re.compile(
  r'SEC\("xdp"\)\nint (fwl_\w+)\(struct xdp_md \*ctx\) \{')

# The suffix of an entry program's body once `wrap` stands in its place.
BODY_SUFFIX = "_l7"

_WRAPPER_TEMPLATE = """\
SEC("xdp")
int {entry}(struct xdp_md *ctx) {{
{sealed}  return fwl_l7_after(ctx, {entry}{suffix}(ctx));
}}
"""
SEALED_CALL = "  if (fwl_l7_sealed(ctx)) return XDP_PASS;\n"


def wrap(programs: str, sealed: bool = True, injected: bool = False) -> str:
  """`programs` (an object's entry program) with every program handing
  what its body returned to `fwl_l7_after`: a Fast Open SYN the rules
  forwarded goes up to the companion. Applied last, after the verdict
  counter and the answer to a `reject`, which see the SYN as it
  arrived. Before the body, in an `@xdp` object (`sealed`), a frame
  the link guard sealed goes up untouched (`SEALED_HELPER`); in a tc
  park that records the way in (`injected`), a frame the guard turned
  into the veth's ingress goes to the stack untouched
  (`INJECTED_HELPER`)."""
  entries = _PROGRAM_HEAD_RE.findall(programs)
  bodies = _PROGRAM_HEAD_RE.sub(
    rf"static __always_inline int \1{BODY_SUFFIX}(struct xdp_md *ctx) {{",
    programs)
  first = SEALED_CALL if sealed else INJECTED_CALL if injected else ""
  return bodies + "\n" + "\n".join(
    _WRAPPER_TEMPLATE.format(entry=e, suffix=BODY_SUFFIX, sealed=first)
    for e in entries)


# Every @tc_egress object of a bundle that holds flows (milestone 5).
EGRESS_DECL = f"""\
#define FWL_L7_CFG_MARK {l7_abi.CFG_MARK}
"""

EGRESS_HELPER = """\
// A packet f sends on its own carries f-l7's mark (fd.yaml `l7.mark`,
// which fwd writes into fwl_l7_cfg): f-l7's re-injected segments and
// RSTs, and the RSTs of a park at an endpoints zone's @tc_ingress. The
// flow they belong to was judged where it entered, so no @tc_egress
// policy judges them again; what the hook translates (the Services
// reverse, the masquerade) it still translates, as for a forwarded
// packet (LAYER7_REDESIGN.md § 2, "the output path").
static __always_inline int fwl_l7_marked(struct xdp_md *ctx) {
  __u32 k = FWL_L7_CFG_MARK;
  __u64 *m = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
  return m && *m && (fwl_ctx_mark(ctx) & (__u32)*m) == (__u32)*m;
}
"""

# Before the prelude; the caller routes its pass through the hook's
# translation, as every pass of the body.
EGRESS_SKIP = "  if (fwl_l7_marked(ctx)) return XDP_PASS;\n"

# The server-facing check in the @tc_egress object of a zone whose
# @tc_ingress holds flows: every reply to one of its endpoints passes
# there last, after the uplink's reverse translation and before the
# Services reverse, so on the tuple the park keyed the flow by.
EGRESS_REPLY = "  if (fwl_l7_reply(ctx)) return XDP_DROP;\n"


# The server-facing check's answer: 1 drops, 2 passes up (a terminated
# flow's far side, `fwl_l7_reply_up`).
_REPLY_CHECK = ("{\n"
                "    int fwl_l7q = fwl_l7_reply(ctx);\n"
                "    if (fwl_l7q) return fwl_l7q == 2 ? XDP_PASS : XDP_DROP;\n"
                "  }\n")


def pre_call(hold: str | None) -> str:
  """What runs before the rules and the de-NAT: the wire tuple of a
  held segment, the server-facing check of every other one. `hold` is
  the block's hold predicate as C, or None in a block without a park."""
  if hold is None:
    return "  " + _REPLY_CHECK
  return (f"  if ({hold}) fwl_l7_wire(ctx);\n"
          f"  else {_REPLY_CHECK}")


def term_wire_call(hold: str, terminate: str, zone_id: int,
                   fail_open: bool, tail: str | None = None) -> str:
  """The terminate step before the block's first source rewrite
  (`ast.L7Park.prewrite`, `fwl_l7_term_wire`): what it decides in
  `fwl_l7_tw` (FWL_L7_UP for a segment it terminated), and the source
  the rewrites would give the flow in `fwl_l7_ts`, which each rewrite
  notes for such a segment in place of rewriting it (`noted_rewrite`).
  A segment it drops ends here. `tail` is the datapath tail's pick as a
  C expression, kept in a terminated SYN's entry (None: no tail)."""
  return (f"  int fwl_l7_tw = FWL_L7_GO;\n"
          f"  __u32 fwl_l7_ts = 0;\n"
          f"  if (({hold}) && ({terminate})) {{\n"
          f"    fwl_l7_tw = fwl_l7_term_wire(ctx, 0x{zone_id:08X}u, "
          f"{int(fail_open)}, {tail or '0u'});\n"
          f"    if (fwl_l7_tw != FWL_L7_GO && fwl_l7_tw != FWL_L7_UP)\n"
          f"      return fwl_l7_tw;\n"
          f"  }}\n")


def noted_rewrite(rule_text: str, cond: str | None, source: str) -> str:
  """A source rewrite of a block that terminates before its rewrites:
  `rule_text` as emitted, for a segment the terminate step did not
  take; for one it took, the source the rewrite would give (`source`,
  a C expression of a __be32, 0 for none) noted when its condition
  (`cond`, None for none) holds."""
  test = f"if ({cond}) " if cond is not None else ""
  return (f"  if (fwl_l7_tw == FWL_L7_UP) {{\n"
          f"    {test}fwl_l7_ts = {source};\n"
          f"  }} else {{\n{rule_text}  }}\n")


# The source a `masquerade` gives: the zone's address, from the map the
# rewrite reads (`fwl_masquerade`), 0 where none is set.
MASQ_SOURCE = "fwl_l7_masq_src()"
MASQ_SOURCE_HELPER = """\
// The source `masquerade` would give (`fwl_masquerade`): the zone's
// address, or 0.
static __always_inline __u32 fwl_l7_masq_src(void) {
  __u32 k = 0;
  struct fwl_nat_cfg *cfg = bpf_map_lookup_elem(&FWL_NAT_CFG_MAP, &k);
  return cfg ? cfg->masq_addr : 0;
}
"""

# At the park, a segment the terminate step took before the rewrites.
TERM_UP = ("  if (fwl_l7_tw == FWL_L7_UP) "
           "return fwl_l7_term_up(ctx, fwl_l7_ts);\n")


def onward_manifest(program) -> dict:
  """What fwd's broker reads, beside its own addresses, before it
  connects an endpoints zone's terminated connection onward from the
  node (`OpenFromNode`): the tables of the ranges each family's
  masquerading endpoints zones leave untranslated (`masquerade`,
  `masquerade6`), by name, and those zones (`zones`, `zones6`): a leg
  must route out of an interface attached to one (the uplink), where
  the masquerade it stands in for would have applied, never into a pod's
  veth, the tunnel or WireGuard. A family with none is masqueraded
  nowhere, and fwd connects none of its connections onward."""
  def tables(attr):
    out = []
    for e in program.endpoints:
      ref = getattr(e, attr)
      if ref is not None:
        out.append(ref.resolved or ref.name)
    return sorted(set(out))

  def zones(attr):
    return sorted(e.name for e in program.endpoints
                  if getattr(e, attr) is not None)
  return {"masquerade": tables("masquerade"),
          "masquerade6": tables("masquerade6"),
          "zones": zones("masquerade"), "zones6": zones("masquerade6")}


def park_call(hold: str, zone_id: int, fail_open: bool,
              dispatch: list[tuple[list[str], str]] | None = None,
              pending: str = "", tail: str | None = None,
              terminate: str | None = None, out: bool = False,
              bypass: str | None = None, bypass_tag: int = 0) -> str:
  """The park, at its place among the rules, after the drop of a TCP
  segment the prelude could not read far enough to judge.

  Without `dispatch` (a park built without L7 rules) a segment the
  park lets through goes on to the rules after it. With it, the
  segment of a held flow does not leave this block: `dispatch` is
  (case labels, C body) per entry, each label a value of the park's
  label (`fwl_l7_label`: `l7_rule` and the tag f-l7 wrote beside it),
  each body ending in a return, and `pending` the rules for a segment
  of an undecided flow (`LAYER7_PHASE1.md` finding 2), also ending in a
  return. A decided flow whose label is none of the cases was decided by
  an entry this program does not have at that index (a reload moved or
  took out its rule): its segment is dropped and counted `rule_moved`
  until f-l7 writes the entry again (FWL_V04_SPEC.md § Layer 7, "A
  decided flow across a reload"), or, in a zone that bypasses
  (`bypass`, the bypass entry's body), forwarded by that entry while
  f-l7 is gone. `bypass_tag` is the bypass entry's tag, which the park
  writes beside FWL_L7_RULE_BYPASS (and is the fail mode it is told:
  non-zero is bypass). `tail` is
  the C expression of the datapath tail's pick (`ast.L7Park.tail`),
  which every copy carries in its `tail`; None for a block without
  one, whose copies carry 0. `terminate` is the C expression of the
  block's terminate predicate (`ast.L7Park.terminate`), read inside the
  hold, or None for a block that terminates nothing. `out`: a park at
  an endpoints zone's @tc_egress (`TC_HELPERS_OUT`), which holds only
  what the box's own sockets send and consumes what it drops.
  """
  term = f"({terminate})" if terminate is not None else "0"
  fail = (f"0x{bypass_tag:04X}" if fail_open and bypass_tag
          else str(int(fail_open)))
  call = (f"fwl_l7_park(ctx, 0x{zone_id:08X}u, {fail}, "
          f"{'fwl_l7t' if tail is not None else '0'}, {term}, &fwl_l7r)")
  drop = "fwl_l7_consume()" if out else "XDP_DROP"
  # A TCP segment whose header the parse could not reach may belong to
  # a held flow: the hold predicate cannot say (parse_through.py).
  own = "fwl_l7_own(ctx) && " if out else ""
  lost = (f"  if ({own}fwl_l4_lost(ctx)) {{\n"
          "    fwl_l7_bump(FWL_L7_ST_UNREACHABLE);\n"
          f"    return {drop};\n"
          "  }\n")
  # The datapath tail's pick for the copy (`ast.L7Park.tail`), read on
  # the segment as the rules before the park left it.
  pick = (f"    __u32 fwl_l7t = {tail};\n" if tail is not None else "")
  # A segment to the box itself (FWL_L7_LOCAL) is not held: it leaves
  # the park's block and meets the rules after it, where every L7 rule
  # is false for it.
  ends = ("fwl_l7a == XDP_DROP ? fwl_l7_consume() : fwl_l7a" if out
          else "fwl_l7a")
  held = f"{own}({hold})" if out else hold
  head = (f"  if ({held}) {{\n"
          f"{pick}"
          f"    __u32 fwl_l7r = FWL_L7_RULE_NONE;\n"
          f"    int fwl_l7a = {call};\n"
          f"    if (fwl_l7a != FWL_L7_GO && fwl_l7a != FWL_L7_LOCAL)\n"
          f"      return {ends};\n")
  if dispatch is None:
    return lost + head + "  }\n"
  cases = "".join("".join(f"    case {label}:\n" for label in labels) + body
                  for labels, body in dispatch)
  # f-l7 gone, in a zone that bypasses: forwarded the bypass's way, as
  # an undecided flow's data is.
  gone = (f"      if (fwl_l7_stale(bpf_ktime_get_ns())) {{\n{bypass}"
          f"      }}\n" if bypass is not None else "")
  return lost + (f"{head}"
                 f"    if (fwl_l7a == FWL_L7_GO) {{\n"
                 f"    switch (fwl_l7r) {{\n"
                 f"{cases}"
                 f"    case FWL_L7_RULE_NONE:\n"
                 f"      break;\n"
                 f"    default:\n"
                 f"{gone}"
                 f"      fwl_l7_bump(FWL_L7_ST_RULE_MOVED);\n"
                 f"      return {drop};\n"
                 f"    }}\n"
                 f"{pending}"
                 f"    }}\n"
                 f"  }}\n")


def tc_records_links(zp, endpoints) -> bool:
  """Whether `zp` is an endpoints zone's @tc_ingress park that records
  the way in of the flows it holds (`_TC_WANT_HOP_LINK`): its zone
  checks sources, so the program reads the address maps the record is
  checked against, and the link guard can check it again."""
  if (getattr(zp, "l7_park", None) is None
      or zp.hook.kind != "tc_ingress"):
    return False
  decl = next((e for e in endpoints if e.name == zp.zone_name), None)
  return decl is not None and decl.source_check


def out_park(zp) -> bool:
  """Whether `zp` is an endpoints zone's @tc_egress park, which holds
  the box's own flows (`TC_HELPERS_OUT`)."""
  return (getattr(zp, "l7_park", None) is not None
          and zp.hook.kind == "tc_egress")


def records_links(program) -> bool:
  """Whether some zone's park records the links its flows leave by
  (`l7_abi.HOP_MAP`), an `@xdp` one, an endpoints zone's @tc_ingress
  one (`tc_records_links`) or a @tc_egress one (`out_park`, every
  frame it holds): where fwd may hand f-l7 its packet socket, behind
  the link guard (`l7_guard.py`)."""
  return any(
    getattr(zp, "l7_park", None) is not None
    and (not zp.hook.is_tc or tc_records_links(zp, program.endpoints)
         or out_park(zp))
    for zp in program.programs)


def tc_links(program) -> bool:
  """Whether some endpoints zone's park records links: the link guard
  then checks a frame for a veth by the address maps
  (`l7_guard.EP_PORT_C`)."""
  return any(tc_records_links(zp, program.endpoints)
             for zp in program.programs)


def manifest(program) -> dict | None:
  """The bundle manifest's `l7` section, or None for a unit that holds
  no flows (whose manifest then has no `l7` key at all).

  What `fwd` hands f-l7 (milestone 4): the ABI the rings carry, the
  rings and the heartbeat map by pinned name, the tally, and each
  holding zone's id and fail mode. Until f-l7 exists `fwd` refuses a
  bundle that has the section, since fail closed with nobody to decide
  holds every inspected flow.
  """
  held = {}
  at_tc = set()
  for zp in program.programs:
    park = getattr(zp, "l7_park", None)
    if park is None:
      continue
    held[zp.zone_name] = {
      "zone_id": log_abi.zone_id(zp.zone_name),
      "fail": "bypass" if park.fail_open else "closed",
    }
    if zp.hook.is_tc:
      # An endpoints zone's park (milestone 5) is in its @tc_ingress
      # object and needs no companion: fwd attaches nothing beside it.
      held[zp.zone_name]["hook"] = zp.hook.kind
      at_tc.add(zp.zone_name)
  if not held:
    return None
  from fwl import l7_lookup  # pylint: disable=import-outside-toplevel
  from fwl import l7_rules  # pylint: disable=import-outside-toplevel
  companions = set(held) - at_tc
  terminate = None
  if l7_lookup.terminates(program):
    # `proxy to` (LAYER7_REDESIGN.md § 12): every @xdp zone gets the
    # companion, since the far side of a terminated flow arrives on
    # whichever port faces the server; fwd routes the companion's mark
    # to the box and attaches the sk_lookup program.
    companions |= {zp.zone_name for zp in program.programs
                   if not zp.hook.is_tc}
    terminate = {
      "lookup": l7_lookup.manifest(),
      "zones": {
        zp.zone_name: l7_rules.terminated_ports(
          [r for r in zp.rules if l7_rules.is_proxy_rule(r)])
        for zp in program.programs
        if zp.l7_park is not None and zp.l7_park.terminate is not None},
    }
    if at_tc & set(terminate["zones"]):
      terminate["onward"] = onward_manifest(program)
  return {
    "abi": l7_abi.VERSION,
    "rings": list(l7_abi.RING_MAPS),
    "cfg": l7_abi.CFG_MAP,
    "stats": l7_abi.STATS_MAP,
    "stat_names": list(l7_abi.STATS),
    "zones": held,
    # Each holding zone's tc ingress companion, which fwd attaches to
    # the zone's interfaces beside its XDP program (milestone 7).
    # `object` is None where it did not compile (`fwl compile` sets it).
    "companions": {
      zone: {"source": l7_companion.source_name(zone),
             "object": l7_companion.object_name(zone),
             "program": l7_companion.PROGRAM}
      for zone in sorted(companions)
    },
    # What f-l7 relabels a decided flow's entry by, in place, after a
    # reload (l7_relabel.py), a program for each conntrack map; fwd
    # hands f-l7 the programs, and without them f-l7 writes the entry.
    "relabel": l7_relabel.manifest(),
    # `proxy to`: the ports each zone terminates (None for a port table)
    # and the sk_lookup program fwd attaches; absent where nothing
    # terminates.
    **({"terminate": terminate} if terminate is not None else {}),
    # What may leave by f-l7's packet socket (l7_guard.py), which fwd
    # attaches at every interface's egress before it hands the socket;
    # absent where no XDP park records links, and then fwd hands none.
    **({"link_guard": l7_guard.manifest()} if records_links(program)
       else {}),
  }
