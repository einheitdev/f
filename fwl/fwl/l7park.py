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
data is dropped (closed) or the flow is allowed uninspected (bypass),
and a guard ends in either mode.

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

from fwl import l7_abi
from fwl import log_abi

# What `fwl_l7_parse` found.
_PARSE_DEFS = """\
#define FWL_L7_P_OTHER 0
#define FWL_L7_P_TCP 1
#define FWL_L7_P_FRAG 2
#define FWL_L7_P_MALFORMED 3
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

# Per CPU, never pinned: the event being built, its copied bytes, and
# the wire tuple remembered before the block's rewrites. XDP runs a
# packet to its end on one CPU, so the slot is the packet's alone.
SCRATCH_DECL = f"""\
struct fwl_l7_scratch {{
  struct fwl_l7_event ev;
  __u8 data[FWL_L7_COPY_MAX];
}};

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_l7_scratch);
}} {l7_abi.SCRATCH_MAP} SEC(".maps");
"""


def shared_decls() -> str:
  """The pinnable maps, each its own block for `_maybe_pin`."""
  blocks = [ring_decl(i) for i in range(l7_abi.RINGS)]
  blocks += [CFG_DECL, STATS_DECL]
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

// A TCP segment as the park reads it, at the packet's current state
// (after the block's rewrites, where it is called after them).
struct fwl_l7_pkt {
  __u32 saddr[4];
  __u32 daddr[4];
  __u16 sport;
  __u16 dport;
  __u8  family;
  __u8  flags;
  __u16 l3_off;
  __u16 l4_off;
  __u16 pad;
  __u32 seq;
  __u32 ack_seq;
  __u32 paylen;
  __u32 pkt_len;
};

// Parses an Ethernet frame down to its TCP header, through what the
// parse prelude of a block with a park reads through (parse_through.py):
// an 802.1Q or 802.1ad tag and an 802.1Q tag behind it (`fwl_l3_of`),
// IPv4 options, and the IPv6 extension-header chain up to
// FWL_IP6_EXT_MAX headers (`fwl_ip6_chain`). A
// first fragment, IPv4's or IPv6's, is FWL_L7_P_FRAG: the box does not
// reassemble, so a held flow's bytes may not arrive in fragments. A
// segment whose lengths contradict each other is FWL_L7_P_MALFORMED.
// The lengths come from the IP header, not the frame: a short frame on
// a wire is padded, and padding is not data.
static __always_inline int fwl_l7_parse(struct xdp_md *ctx,
                                        struct fwl_l7_pkt *p) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  __u64 l2 = fwl_l3_of(ctx);
  __u16 l3_proto = (__u16)(l2 >> 16);
  void *l3 = data + (l2 & 0x1F);
  asm volatile("" : "+r"(l3));
  struct tcphdr *th;
  __u32 l3_len, l4_off;
  if (l3_proto == bpf_htons(ETH_P_IP)) {
    struct iphdr *ip = l3;
    if ((void *)(ip + 1) > data_end) return FWL_L7_P_OTHER;
    if (ip->protocol != IPPROTO_TCP) return FWL_L7_P_OTHER;
    __u32 ihl = ip->ihl * 4;
    if (ihl < sizeof(struct iphdr)) return FWL_L7_P_MALFORMED;
    __u16 frag = bpf_ntohs(ip->frag_off);
    // A later fragment carries no transport header at all.
    if (frag & 0x1FFF) return FWL_L7_P_OTHER;
    if (frag & 0x2000) return FWL_L7_P_FRAG;
    th = l3 + ihl;
    if ((void *)(th + 1) > data_end) return FWL_L7_P_OTHER;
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
    if ((ch & FWL_IP6_CHAIN_LATER) || ((ch >> 16) & 0xFF) != IPPROTO_TCP)
      return FWL_L7_P_OTHER;
    // A fragment header with the M flag, and no later one: a first
    // fragment.
    if (ch & FWL_IP6_CHAIN_MORE) return FWL_L7_P_FRAG;
    th = (void *)ip6 + off;
    // One pointer, checked and read (see `fwl_ip6_chain`).
    asm volatile("" : "+r"(th));
    if ((void *)(th + 1) > data_end) return FWL_L7_P_OTHER;
    p->family = 6;
    __builtin_memcpy(p->saddr, &ip6->saddr, 16);
    __builtin_memcpy(p->daddr, &ip6->daddr, 16);
    l3_len = sizeof(struct ipv6hdr) + bpf_ntohs(ip6->payload_len);
    l4_off = off;
  } else {
    return FWL_L7_P_OTHER;
  }
  __u32 doff = th->doff * 4;
  if (doff < sizeof(struct tcphdr) || l3_len < l4_off + doff)
    return FWL_L7_P_MALFORMED;
  p->sport = bpf_ntohs(th->source);
  p->dport = bpf_ntohs(th->dest);
  p->flags = ((__u8 *)th)[13];
  p->seq = bpf_ntohl(th->seq);
  p->ack_seq = bpf_ntohl(th->ack_seq);
  p->paylen = l3_len - l4_off - doff;
  p->pkt_len = l3_len;
  p->l3_off = (__u16)(l3 - data);
  p->l4_off = (__u16)l4_off;
  return FWL_L7_P_TCP;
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
      .proto = IPPROTO_TCP,
    };
    return bpf_map_lookup_elem(&conntrack, &k);
  }
  struct fwl_conn_key6 k6 = {
    .src_port = rev ? p->dport : p->sport,
    .dst_port = rev ? p->sport : p->dport,
    .proto = IPPROTO_TCP,
  };
  __builtin_memcpy(k6.src_addr, rev ? p->daddr : p->saddr, 16);
  __builtin_memcpy(k6.dst_addr, rev ? p->saddr : p->daddr, 16);
  return bpf_map_lookup_elem(&conntrack6, &k6);
}

// The `state` marks of a segment from the side that opened the flow,
// as `fwl_ct_anchor_marks` makes them on a NAT anchor: `opening` ends
// with its first segment without SYN, its FIN and a RST are marked.
static __always_inline __u8 fwl_l7_marks(__u8 state, __u8 tcp_fl) {
  if (!(tcp_fl & 0x02)) state &= ~0x80;
  if (tcp_fl & 0x01) state |= 0x10;
  if (tcp_fl & 0x04) state |= 0x04;
  return state;
}

// Closed: both FINs, or a RST. A SYN on such a tuple is a new flow.
static __always_inline int fwl_l7_closed(__u8 state) {
  return (state & 0x30) == 0x30 || (state & 0x04);
}

// A new entry for a SYN no block rewrite has tracked: `tracked` and
// `opening`, PENDING from the client's first data byte.
static __always_inline struct fwl_conn_value *fwl_l7_ct_new(
    const struct fwl_l7_pkt *p, __u64 now) {
  struct fwl_conn_value nv = {
    .last_seen_ns = now, .packets = 1, .state = 0x81,
    .l7_state = FWL_L7_PENDING, .l7_base = p->seq + 1,
    .l7_rule = FWL_L7_RULE_NONE,
  };
  if (p->family == 4) {
    struct fwl_conn_key k = {
      .src_addr = p->saddr[0], .dst_addr = p->daddr[0],
      .src_port = p->sport, .dst_port = p->dport, .proto = IPPROTO_TCP,
    };
    bpf_map_update_elem(&conntrack, &k, &nv, BPF_NOEXIST);
    return bpf_map_lookup_elem(&conntrack, &k);
  }
  struct fwl_conn_key6 k6 = {
    .src_port = p->sport, .dst_port = p->dport, .proto = IPPROTO_TCP,
  };
  __builtin_memcpy(k6.src_addr, p->saddr, 16);
  __builtin_memcpy(k6.dst_addr, p->daddr, 16);
  bpf_map_update_elem(&conntrack6, &k6, &nv, BPF_NOEXIST);
  return bpf_map_lookup_elem(&conntrack6, &k6);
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
  struct fwl_l7_pkt p = {};
  if (fwl_l7_parse(ctx, &p) != FWL_L7_P_TCP) {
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
  fib.l4_protocol = IPPROTO_TCP;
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

// Copies the packet as it stands, from its IP header on, into the
// flow's ring. The ring is chosen by the flow's tuple, so one flow's
// copies stay in order on one f-l7 worker.
static __always_inline void fwl_l7_copy(struct xdp_md *ctx,
                                        const struct fwl_l7_pkt *p,
                                        __u32 base, __u8 kind,
                                        __u32 zone_id, __u32 ifindex) {
  __u32 z = 0;
  struct fwl_l7_scratch *s = bpf_map_lookup_elem(&fwl_l7_scratch, &z);
  if (!s) return;
  __u32 frame = bpf_xdp_get_buff_len(ctx);
  __u32 avail = frame > p->l3_off ? frame - p->l3_off : 0;
  __u32 len = p->pkt_len < avail ? p->pkt_len : avail;
  __u8 flags = len < p->pkt_len ? FWL_L7_FLAG_TRUNCATED : 0;
  if (len > FWL_L7_COPY_MAX) {
    len = FWL_L7_COPY_MAX;
    flags |= FWL_L7_FLAG_TRUNCATED;
    fwl_l7_bump(FWL_L7_ST_TRUNC);
  }
  if (len < 40) return;
  // 1 to FWL_L7_COPY_MAX (a power of two) in a form the verifier can
  // prove, which it cannot from the comparisons clang folds together.
  // The value is unchanged: len is already within that range.
  len = ((len - 1) & (FWL_L7_COPY_MAX - 1)) + 1;
  asm volatile("" : "+r"(len));
  if (bpf_xdp_load_bytes(ctx, p->l3_off, s->data, len)) return;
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
  s->ev.pad = 0;
  s->ev.pkt_len = p->pkt_len;
  s->ev.pad2 = 0;
  s->ev.ts_ns = bpf_ktime_get_ns();
  fwl_l7_tuple_of(p, &s->ev.key);
  __u32 h = p->saddr[0] ^ p->saddr[3] ^ p->daddr[0] ^ p->daddr[3] ^
            ((__u32)p->sport << 16) ^ p->dport;
  h ^= h >> 16;
  h ^= h >> 8;
  long rc;
  switch (h & (FWL_L7_RINGS - 1)) {
RING_CASES  }
  if (rc) fwl_l7_bump(FWL_L7_ST_RING_FULL);
}

// The client-facing side, for a segment the hold predicate matched.
// Returns 1 to drop the segment (held, or refused), 0 to go on with
// the block's rules. On 0, *rule is the rule f-l7 allowed the flow by
// (FWL_L7_RULE_BYPASS for the fail mode's), or FWL_L7_RULE_NONE for a
// segment of a flow nobody has decided: the handshake, a pending
// flow's ACK, a flow from before the park.
static __always_inline int fwl_l7_park(struct xdp_md *ctx, __u32 zone_id,
                                       int fail_open, __u32 *rule) {
  __u32 ifindex = ctx->ingress_ifindex;
  struct fwl_l7_pkt p = {};
  int r = fwl_l7_parse(ctx, &p);
  if (r == FWL_L7_P_FRAG) {
    fwl_l7_bump(FWL_L7_ST_FRAG_DROP);
    return 1;
  }
  if (r == FWL_L7_P_MALFORMED) {
    fwl_l7_bump(FWL_L7_ST_MALFORMED);
    return 1;
  }
  if (r != FWL_L7_P_TCP) return 0;
  __u64 now = bpf_ktime_get_ns();
  struct fwl_conn_value *v = fwl_l7_ct(&p, 0);
  if ((p.flags & 0x12) == 0x02) {
    // A SYN. With data (Fast Open) it is dropped until the tc
    // companion strips it (milestone 7); the client resends a plain
    // SYN on its timer.
    if (p.paylen) {
      fwl_l7_bump(FWL_L7_ST_TFO_DROP);
      return 1;
    }
    if (v) {
      v->last_seen_ns = now;
      if (v->l7_state == FWL_L7_ALLOW && !fwl_l7_closed(v->state)) {
        // A live allowed flow's tuple: not a new connection, and the
        // server answers it with a challenge ACK.
        fwl_l7_bump(FWL_L7_ST_SYN_LIVE);
        return 0;
      }
      if (v->l7_state != FWL_L7_PENDING || fwl_l7_closed(v->state))
        v->state = 0x81;
      v->l7_base = p.seq + 1;
      v->l7_guard = 0;
      v->l7_copies = 0;
      v->l7_rule = FWL_L7_RULE_NONE;
      v->l7_state = FWL_L7_PENDING;
      fwl_l7_bump(FWL_L7_ST_SYN);
      return 0;
    }
    if (!fwl_l7_ct_new(&p, now)) {
      fwl_l7_bump(FWL_L7_ST_CT_FULL);
      return 1;
    }
    fwl_l7_bump(FWL_L7_ST_SYN);
    return 0;
  }
  if (!v) {
    // Evicted while held, or a flow from before the park: its data
    // would reach the server undecided.
    if (p.paylen) {
      fwl_l7_bump(FWL_L7_ST_ORPHAN);
      return 1;
    }
    return 0;
  }
  if (v->l7_state == FWL_L7_NONE) {
    fwl_l7_bump(FWL_L7_ST_UNTRACKED);
    return 0;
  }
  v->last_seen_ns = now;
  v->state = fwl_l7_marks(v->state, p.flags);
  if (v->l7_state == FWL_L7_DENY) {
    fwl_l7_bump(FWL_L7_ST_DENY_DROP);
    return 1;
  }
  if (v->l7_state == FWL_L7_ALLOW) {
    *rule = v->l7_rule;
    if (!v->l7_guard || !p.paylen) {
      fwl_l7_bump(FWL_L7_ST_DECIDED);
      return 0;
    }
    __s32 off = (__s32)(p.seq - v->l7_base);
    if (off >= (__s32)v->l7_guard) {
      fwl_l7_bump(FWL_L7_ST_DECIDED);
      return 0;
    }
    if (fwl_l7_stale(now)) {
      // f-l7, and with it the decided bytes, is gone: the client's own
      // retransmission is the only copy left (decision 5).
      v->l7_guard = 0;
      fwl_l7_bump(FWL_L7_ST_GUARD_STALE);
      return 0;
    }
    if (off + (__s32)p.paylen > 0 && v->l7_copies < FWL_L7_COPIES_MAX) {
      v->l7_copies += 1;
      fwl_l7_copy(ctx, &p, v->l7_base, FWL_L7_KIND_GUARD, zone_id, ifindex);
      fwl_l7_bump(FWL_L7_ST_GUARD_COPY);
    } else {
      fwl_l7_bump(FWL_L7_ST_GUARD_DROP);
    }
    return 1;
  }
  if (!p.paylen) {
    fwl_l7_bump(FWL_L7_ST_PENDING_PASS);
    return 0;
  }
  if (fwl_l7_stale(now)) {
    if (fail_open) {
      v->l7_guard = 0;
      v->l7_rule = FWL_L7_RULE_BYPASS;
      v->l7_state = FWL_L7_ALLOW;
      *rule = FWL_L7_RULE_BYPASS;
      fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_BYPASS);
      return 0;
    }
    fwl_l7_bump(FWL_L7_ST_UNAVAILABLE_DROP);
    return 1;
  }
  if (v->l7_copies < FWL_L7_COPIES_PENDING) {
    v->l7_copies += 1;
    fwl_l7_copy(ctx, &p, v->l7_base, FWL_L7_KIND_PENDING, zone_id, ifindex);
    fwl_l7_bump(FWL_L7_ST_COPY);
  } else {
    fwl_l7_bump(FWL_L7_ST_COPY_CAP);
  }
  return 1;
}

// The server-facing side, on the reverse key, before any reverse
// translation. Returns 1 to drop the segment.
static __always_inline int fwl_l7_reply(struct xdp_md *ctx) {
  struct fwl_l7_pkt p = {};
  if (fwl_l7_parse(ctx, &p) != FWL_L7_P_TCP) return 0;
  struct fwl_conn_value *v = fwl_l7_ct(&p, 1);
  if (!v || v->l7_state == FWL_L7_NONE) return 0;
  v->last_seen_ns = bpf_ktime_get_ns();
  if (p.flags & 0x01) v->state |= 0x20;
  if (p.flags & 0x04) v->state |= 0x04;
  if (v->l7_state == FWL_L7_DENY) {
    fwl_l7_bump(FWL_L7_ST_REPLY_DENY_DROP);
    return 1;
  }
  if (v->l7_state == FWL_L7_ALLOW && v->l7_guard && (p.flags & 0x10) &&
      (__s32)(p.ack_seq - (v->l7_base + v->l7_guard)) >= 0) {
    v->l7_guard = 0;
    fwl_l7_bump(FWL_L7_ST_GUARD_CLEAR);
  }
  return 0;
}
""".replace("RING_CASES", _ring_cases())


def helpers() -> str:
  """The constants, structs, scratch map and helpers, in order."""
  return (l7_abi.c_defines() + _PARSE_DEFS + "\n" + l7_abi.C_STRUCTS + "\n"
          + SCRATCH_DECL + "\n" + HELPERS)


def pre_call(hold: str | None) -> str:
  """What runs before the rules and the de-NAT: the wire tuple of a
  held segment, the server-facing check of every other one. `hold` is
  the block's hold predicate as C, or None in a block without a park."""
  if hold is None:
    return "  if (fwl_l7_reply(ctx)) return XDP_DROP;\n"
  return (f"  if ({hold}) fwl_l7_wire(ctx);\n"
          f"  else if (fwl_l7_reply(ctx)) return XDP_DROP;\n")


def park_call(hold: str, zone_id: int, fail_open: bool,
              dispatch: list[tuple[str, str]] | None = None,
              pending: str = "") -> str:
  """The park, at its place among the rules, after the drop of a TCP
  segment the prelude could not read far enough to judge.

  Without `dispatch` (a park built without L7 rules) a segment the
  park lets through goes on to the rules after it. With it, the
  segment of a held flow does not leave this block: `dispatch` is
  (case label, C body) per `l7_rule` value, each body ending in a
  return, and `pending` the rules for a segment of an undecided flow
  (`LAYER7_PHASE1.md` finding 2), also ending in a return.
  """
  call = f"fwl_l7_park(ctx, 0x{zone_id:08X}u, {int(fail_open)}, &fwl_l7r)"
  # A TCP segment whose header the parse could not reach may belong to
  # a held flow: the hold predicate cannot say (parse_through.py).
  lost = ("  if (fwl_l4_lost(ctx)) {\n"
          "    fwl_l7_bump(FWL_L7_ST_UNREACHABLE);\n"
          "    return XDP_DROP;\n"
          "  }\n")
  if dispatch is None:
    return lost + (f"  if ({hold}) {{\n"
                   f"    __u32 fwl_l7r = FWL_L7_RULE_NONE;\n"
                   f"    if ({call})\n"
                   f"      return XDP_DROP;\n"
                   f"  }}\n")
  cases = "".join(f"    case {label}:\n{body}" for label, body in dispatch)
  return lost + (f"  if ({hold}) {{\n"
                 f"    __u32 fwl_l7r = FWL_L7_RULE_NONE;\n"
                 f"    if ({call})\n"
                 f"      return XDP_DROP;\n"
                 f"    switch (fwl_l7r) {{\n"
                 f"{cases}"
                 f"    default:\n"
                 f"      break;\n"
                 f"    }}\n"
                 f"{pending}"
                 f"  }}\n")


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
  for zp in program.programs:
    park = getattr(zp, "l7_park", None)
    if park is None:
      continue
    held[zp.zone_name] = {
      "zone_id": log_abi.zone_id(zp.zone_name),
      "fail": "bypass" if park.fail_open else "closed",
    }
  if not held:
    return None
  return {
    "abi": l7_abi.VERSION,
    "rings": list(l7_abi.RING_MAPS),
    "cfg": l7_abi.CFG_MAP,
    "stats": l7_abi.STATS_MAP,
    "stat_names": list(l7_abi.STATS),
    "zones": held,
  }
