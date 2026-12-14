"""The Layer 7 park's tc ingress companion: one object per holding zone.

`f.planning/LAYER7_PHASE1.md` milestone 7; `LAYER7_REDESIGN.md` § 2.11,
§ 2.12 and decision 10. XDP can strip no data off a SYN with the
checksum helpers and can send no more than one answer, so two things
the park needs are done one hook later, by a `sched_cls` program `fwd`
attaches to the zone's interfaces on clsact ingress beside the zone's
XDP program (`src/l7_companion.cc`):

- a Fast Open SYN the rules forwarded loses its data (`bpf_skb_change_
  tail` and the checksum helpers) and goes where the rules sent it:
  out of the port the redirect chose (`bpf_redirect`), or on to the
  stack;
- a pending flow's data segment met while f-l7 is gone, in a zone
  that fails closed, is answered with a RST to the server and one to
  the client (`bpf_clone_redirect`), each at the sequence number its
  receiver expects, and dropped;
- a segment of a flow f-l7 terminates (`proxy to`, LAYER7_REDESIGN.md
  § 12), of either side, is given fd.yaml `l7.terminate_mark` and goes
  on to the stack, whose policy route for that mark makes it local.
  Where no mark is written (fwd has not routed it), it is dropped.

XDP passes such a segment up with a tag in its metadata
(`l7_abi.META_*`, `l7park.fwl_l7_tag`) and its IP length field
overwritten; the companion acts on a tagged segment only and puts the
field back first. A segment without the tag is not the companion's:
it passes untouched.

The checksums stay right whatever the skb's checksum state, because
every change goes through the kernel's helpers, told which part of it
the TCP pseudo-header covers: the helpers apply a change of the bytes
only where the checksum covers them now (not under CHECKSUM_PARTIAL,
where the device sums them later) and a change of the pseudo-header
always. The RSTs are f-l7's (`src/l7/segments.cc` `BuildRst`): RST
alone, no options, a window of 0, a TTL or hop limit of 64; to the
server from the tuple as the box routes it, at the client's first data
byte; to the client from the tuple the client sent to, at the sequence
number it acknowledged.

`fwl/tests/unit/test_l7_companion.py` holds it to the bytes on real
interfaces in a network namespace.
"""
from __future__ import annotations

from fwl import l7_abi

# The entry program's name, which fwd attaches (`f::l7::
# kCompanionProgram`).
PROGRAM = "fwl_l7_tc"

# What the companion cuts off a segment is summed in chunks of this
# many bytes, at most `CHUNKS` of them: 64 KiB, an IP packet's most.
# `bpf_csum_diff` takes 512 bytes at most (its scratch is the size of a
# BPF stack) and fails on more.
CHUNK = 512
CHUNKS = 128


def object_stem(zone: str) -> str:
  """The file name of a zone's companion, without its extension."""
  return f"{zone}.l7tc"


def source_name(zone: str) -> str:
  """The zone's companion's C file in the bundle."""
  return f"{object_stem(zone)}.bpf.c"


def object_name(zone: str) -> str:
  """The zone's companion's object in the bundle."""
  return f"{object_stem(zone)}.bpf.o"


SCRATCH_DECL = f"""\
#define FWL_L7_TC_CHUNK {CHUNK}
#define FWL_L7_TC_CHUNKS {CHUNKS}

// Per CPU, never pinned: the bytes being summed out of a segment, and
// a TCP or IP header before and after its rewrite. tc runs a packet to
// its end on one CPU.
struct fwl_l7_tcbuf {{
  __u8 cut[FWL_L7_TC_CHUNK * 2];
  __u8 old[64];
  __u8 new[64];
}};

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_l7_tcbuf);
}} {l7_abi.TC_SCRATCH_MAP} SEC(".maps");
"""

_HEAD = """\
// <linux/pkt_cls.h> does not compile under `clang -target bpf` on every
// distro (see the egress tracker); the three actions used here.
#define FWL_TC_ACT_OK 0
#define FWL_TC_ACT_SHOT 2
#define FWL_AF_INET 2
#define FWL_AF_INET6 10

static __always_inline void fwl_l7_bump(__u32 slot) {
  __u64 *c = bpf_map_lookup_elem(&fwl_l7_stats, &slot);
  if (c) *c += 1;
}

"""

# Where a segment is in its frame: what the code below works on.
SEGMENT_STRUCT = """\
// Where the segment is in the frame.
struct fwl_l7_seg {
  __u32 l3;
  __u32 l4;
  // The TCP header and payload, and the header alone.
  __u32 tcp_len;
  __u32 doff;
  __u8 family;
};

"""

_FIND = """\
// Finds the tagged segment and puts back the IP length field XDP
// overwrote. The IP header is after the Ethernet header and any tag the
// kernel left in the frame (it moves the outer one into the skb).
static __always_inline int fwl_l7_tc_find(struct __sk_buff *skb,
                                          const struct fwl_l7_meta *m,
                                          struct fwl_l7_seg *g) {
  __u32 off = 12;
  __u16 proto = 0;
  for (int i = 0; i < 3; i++) {
    if (bpf_skb_load_bytes(skb, off, &proto, 2)) return -1;
    if (proto != bpf_htons(0x8100) && proto != bpf_htons(0x88A8)) break;
    off += 4;
  }
  __u8 family = m->family;
  if (proto != bpf_htons(family == 4 ? ETH_P_IP : ETH_P_IPV6)) return -1;
  g->l3 = off + 2;
  g->family = family;
  g->l4 = g->l3 + m->l4_off;
  __u32 lenoff = g->l3 + (family == 4 ? 2 : 4);
  __u16 len = 0;
  if (bpf_skb_load_bytes(skb, lenoff, &len, 2) ||
      len != FWL_L7_META_POISON)
    return -1;
  if (bpf_skb_store_bytes(skb, lenoff, &m->l3_len, 2, 0)) return -1;
  __u32 ip_len = bpf_ntohs(m->l3_len);
  if (family == 6) ip_len += 40;
  if (ip_len < m->l4_off + 20 || skb->len < g->l3 + ip_len) return -1;
  g->tcp_len = ip_len - m->l4_off;
  __u8 doff = 0;
  if (bpf_skb_load_bytes(skb, g->l4 + 12, &doff, 1)) return -1;
  g->doff = (doff >> 4) * 4;
  if (g->doff < 20 || g->doff > g->tcp_len) return -1;
  return 0;
}

"""

# Cutting a segment and rewriting it into a RST, and sending one to
# the server: what the park at an endpoints zone's @tc_ingress does
# itself (`l7park.tc_helpers`), where no XDP comes before it.
SEGMENT_C = """\
// The checksum difference of taking bytes `from` to `end` of the frame
// out of a TCP segment, or -1. `from` starts a 16-bit word of the
// checksum; the odd bytes of the last word count as if zeros followed
// them. A global function, verified once: inlined, its loop multiplied
// every path of the program around it past the verifier's limit.
__attribute__((noinline)) long fwl_l7_tc_sum(struct __sk_buff *skb,
                                             __u32 from, __u32 end) {
  __u32 z = 0;
  struct fwl_l7_tcbuf *b = bpf_map_lookup_elem(&fwl_l7_tcbuf, &z);
  if (!b || !skb) return -1;
  __s64 diff = 0;
  for (int i = 0; i < FWL_L7_TC_CHUNKS && from < end; i++) {
    __u32 n = end - from;
    if (n > FWL_L7_TC_CHUNK) n = FWL_L7_TC_CHUNK;
    // 1 to FWL_L7_TC_CHUNK (from < end) in a form the verifier can
    // prove, as the park's copy length is; the value is unchanged.
    n = ((n - 1) & (FWL_L7_TC_CHUNK - 1)) + 1;
    asm volatile("" : "+r"(n));
    if (bpf_skb_load_bytes(skb, from, b->cut, n)) return -1;
    __u32 r = (n + 3) & (FWL_L7_TC_CHUNK * 2 - 4);
    for (__u32 k = 0; k < 3; k++) {
      __u32 j = n + k;
      if (j < r) b->cut[j & (FWL_L7_TC_CHUNK * 2 - 1)] = 0;
    }
    diff = bpf_csum_diff((__be32 *)b->cut, r, 0, 0, (__wsum)diff);
    if (diff < 0) return -1;
    from += n;
  }
  if (from < end) return -1;
  return (long)(__u32)diff;
}

// Cuts the segment to its first `keep` TCP bytes: the bytes after
// them summed out of the TCP checksum (`fwl_l7_tc_sum`), the IP
// header's length and the pseudo-header's lowered, and the frame
// trimmed (with any padding a wire gave it). `keep` is a multiple of 4.
static __always_inline int fwl_l7_tc_cut(struct __sk_buff *skb,
                                         struct fwl_l7_seg *g, __u32 keep) {
  if (keep > g->tcp_len) return -1;
  long diff = fwl_l7_tc_sum(skb, g->l4 + keep, g->l4 + g->tcp_len);
  if (diff < 0) return -1;
  __u32 csum = g->l4 + 16;
  if (bpf_l4_csum_replace(skb, csum, 0, (__u32)diff, 0)) return -1;
  __u32 hdrs = g->l4 - g->l3;
  if (g->family == 4) {
    if (bpf_l4_csum_replace(skb, csum, bpf_htons(g->tcp_len),
                            bpf_htons(keep), BPF_F_PSEUDO_HDR | 2))
      return -1;
    __u16 old_tot = bpf_htons(hdrs + g->tcp_len);
    __u16 new_tot = bpf_htons(hdrs + keep);
    if (bpf_l3_csum_replace(skb, g->l3 + 10, old_tot, new_tot, 2))
      return -1;
    if (bpf_skb_store_bytes(skb, g->l3 + 2, &new_tot, 2, 0)) return -1;
  } else {
    if (bpf_l4_csum_replace(skb, csum, bpf_htonl(g->tcp_len),
                            bpf_htonl(keep), BPF_F_PSEUDO_HDR | 4))
      return -1;
    __u16 pl = bpf_htons(hdrs - 40 + keep);
    if (bpf_skb_store_bytes(skb, g->l3 + 4, &pl, 2, 0)) return -1;
  }
  if (bpf_skb_change_tail(skb, g->l4 + keep, 0)) return -1;
  g->tcp_len = keep;
  return 0;
}

// Rewrites a cut segment (20 TCP bytes left) into a RST from `src` to
// `dst` (addresses as on the wire, ports in network order) at `seq`:
// RST alone, no options, a window of 0, a TTL or hop limit of 64. The
// IP header's other fields stay. Each header is diffed whole and the
// difference given to the helpers, the addresses' part as the
// pseudo-header's.
static __always_inline int fwl_l7_tc_rst(struct __sk_buff *skb,
                                         const struct fwl_l7_seg *g,
                                         const __u32 *src, const __u32 *dst,
                                         __u16 sport, __u16 dport,
                                         __u32 seq, struct fwl_l7_tcbuf *b) {
  __u32 csum = g->l4 + 16;
  if (bpf_skb_load_bytes(skb, g->l4, b->old, 20)) return -1;
  __builtin_memset(b->new, 0, 20);
  __builtin_memcpy(b->new, &sport, 2);
  __builtin_memcpy(b->new + 2, &dport, 2);
  __builtin_memcpy(b->new + 4, &seq, 4);
  b->new[12] = 0x50;
  b->new[13] = 0x04;
  b->new[16] = b->old[16];
  b->new[17] = b->old[17];
  __s64 d = bpf_csum_diff((__be32 *)b->old, 20, (__be32 *)b->new, 20, 0);
  if (d < 0 || bpf_skb_store_bytes(skb, g->l4, b->new, 20, 0)) return -1;
  if (bpf_l4_csum_replace(skb, csum, 0, (__u32)d, 0)) return -1;
  if (g->family == 4) {
    if (bpf_skb_load_bytes(skb, g->l3, b->old, 20)) return -1;
    __builtin_memcpy(b->new, b->old, 20);
    b->new[8] = FWL_L7_RST_TTL;
    __builtin_memcpy(b->new + 12, src, 4);
    __builtin_memcpy(b->new + 16, dst, 4);
    d = bpf_csum_diff((__be32 *)b->old, 20, (__be32 *)b->new, 20, 0);
    if (d < 0 || bpf_l3_csum_replace(skb, g->l3 + 10, 0, (__u32)d, 0))
      return -1;
    d = bpf_csum_diff((__be32 *)(b->old + 12), 8, (__be32 *)(b->new + 12),
                      8, 0);
    if (d < 0 ||
        bpf_l4_csum_replace(skb, csum, 0, (__u32)d, BPF_F_PSEUDO_HDR))
      return -1;
    // The checksum the helper just wrote stays as it is.
    if (bpf_skb_load_bytes(skb, g->l3 + 10, b->new + 10, 2)) return -1;
    if (bpf_skb_store_bytes(skb, g->l3, b->new, 20, 0)) return -1;
    return 0;
  }
  if (bpf_skb_load_bytes(skb, g->l3, b->old, 40)) return -1;
  __builtin_memcpy(b->new, b->old, 40);
  b->new[7] = FWL_L7_RST_TTL;
  __builtin_memcpy(b->new + 8, src, 16);
  __builtin_memcpy(b->new + 24, dst, 16);
  d = bpf_csum_diff((__be32 *)(b->old + 8), 32, (__be32 *)(b->new + 8), 32,
                    0);
  if (d < 0 || bpf_l4_csum_replace(skb, csum, 0, (__u32)d, BPF_F_PSEUDO_HDR))
    return -1;
  return bpf_skb_store_bytes(skb, g->l3, b->new, 40, 0) ? -1 : 0;
}

// The RST to the server: out of the port the FIB names for it, to the
// next hop it names, without the VLAN tag the segment came with (which
// is the client's link's). 0 when sent.
static __always_inline int fwl_l7_tc_to_server(struct __sk_buff *skb,
                                               const struct fwl_l7_seg *g,
                                               const __u32 *src,
                                               const __u32 *dst,
                                               __u16 sport, __u16 dport,
                                               __u32 base,
                                               struct fwl_l7_tcbuf *b) {
  // A tag the kernel left in the frame cannot be taken off here.
  if (g->l3 != 14) return -1;
  if (fwl_l7_tc_rst(skb, g, src, dst, sport, dport, base, b)) return -1;
  struct bpf_fib_lookup fib = {};
  fib.ifindex = skb->ingress_ifindex;
  fib.l4_protocol = IPPROTO_TCP;
  fib.sport = sport;
  fib.dport = dport;
  if (g->family == 4) {
    fib.family = FWL_AF_INET;
    fib.tot_len = 40;
    fib.ipv4_src = src[0];
    fib.ipv4_dst = dst[0];
  } else {
    fib.family = FWL_AF_INET6;
    fib.tot_len = 60;
    __builtin_memcpy(fib.ipv6_src, src, 16);
    __builtin_memcpy(fib.ipv6_dst, dst, 16);
  }
  if (bpf_fib_lookup(skb, &fib, sizeof(fib), 0) != BPF_FIB_LKUP_RET_SUCCESS)
    return -1;
  __builtin_memcpy(b->new, fib.dmac, 6);
  __builtin_memcpy(b->new + 6, fib.smac, 6);
  if (bpf_skb_store_bytes(skb, 0, b->new, 12, 0)) return -1;
  __u32 tagged = skb->vlan_present;
  __u16 tci = skb->vlan_tci;
  __u16 tpid = skb->vlan_proto;
  if (tagged && bpf_skb_vlan_pop(skb)) return -1;
  long rc = bpf_clone_redirect(skb, fib.ifindex, 0);
  if (tagged && bpf_skb_vlan_push(skb, tpid, tci)) return -1;
  return rc ? -1 : 0;
}

"""

_RESET = """\
// A pending flow's data segment while f-l7 is gone, fail closed: a RST
// to each side, then the segment is dropped. The server's first: its
// tuple is the segment's as it stands (after the block's rewrites).
static __always_inline int fwl_l7_tc_reset(struct __sk_buff *skb,
                                           const struct fwl_l7_meta *m,
                                           struct fwl_l7_seg *g,
                                           struct fwl_l7_tcbuf *b) {
  __u32 sa[4] = {}, da[4] = {};
  __u16 ports[2];
  __u32 ack = 0;
  __u8 macs[12];
  if (bpf_skb_load_bytes(skb, 0, macs, 12) ||
      bpf_skb_load_bytes(skb, g->l4, ports, 4) ||
      bpf_skb_load_bytes(skb, g->l4 + 8, &ack, 4))
    return -1;
  if (g->family == 4) {
    if (bpf_skb_load_bytes(skb, g->l3 + 12, sa, 4) ||
        bpf_skb_load_bytes(skb, g->l3 + 16, da, 4))
      return -1;
  } else if (bpf_skb_load_bytes(skb, g->l3 + 8, sa, 16) ||
             bpf_skb_load_bytes(skb, g->l3 + 24, da, 16)) {
    return -1;
  }
  if (fwl_l7_tc_cut(skb, g, 20)) return -1;
  if (fwl_l7_tc_to_server(skb, g, sa, da, ports[0], ports[1],
                          bpf_htonl(m->base), b) == 0)
    fwl_l7_bump(FWL_L7_ST_TC_RST_SERVER);
  // To the client: from the tuple it sent to, which the block's
  // rewrites may have changed (an IPv4 masquerade or port forward); at
  // what it acknowledged; back out of the port it came in by, with the
  // MACs turned round and any tag it came with.
  __u32 csa[4] = {}, cda[4] = {};
  __u16 csp = ports[1], cdp = ports[0];
  __builtin_memcpy(csa, da, 16);
  __builtin_memcpy(cda, sa, 16);
  if (m->wire_saddr || m->wire_daddr) {
    csa[0] = m->wire_daddr;
    cda[0] = m->wire_saddr;
    csp = m->wire_dport;
    cdp = m->wire_sport;
  }
  if (fwl_l7_tc_rst(skb, g, csa, cda, csp, cdp, ack, b)) return -1;
  __builtin_memcpy(b->new, macs + 6, 6);
  __builtin_memcpy(b->new + 6, macs, 6);
  if (bpf_skb_store_bytes(skb, 0, b->new, 12, 0)) return -1;
  if (bpf_clone_redirect(skb, skb->ifindex, 0)) return -1;
  fwl_l7_bump(FWL_L7_ST_TC_RST_CLIENT);
  return 0;
}

"""

# The mark f-l7's own segments carry, set on what is sent from here.
MARK_C = """\
// The skb mark of what f sends on its own (fd.yaml `l7.mark`), which
// the egress hooks read as "judged already".
static __always_inline void fwl_l7_tc_mark(struct __sk_buff *skb) {
  __u32 k = FWL_L7_CFG_MARK;
  __u64 *mark = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
  if (mark && *mark) skb->mark |= (__u32)*mark;
}

"""

_PROGRAM = """\
SEC("tc")
int fwl_l7_tc(struct __sk_buff *skb) {
  void *data = (void *)(long)skb->data;
  struct fwl_l7_meta *mp = (void *)(long)skb->data_meta;
  if ((void *)(mp + 1) > data || mp->magic != FWL_L7_META_MAGIC)
    return FWL_TC_ACT_OK;
  struct fwl_l7_meta m = *mp;
  __u32 z = 0;
  struct fwl_l7_tcbuf *b = bpf_map_lookup_elem(&fwl_l7_tcbuf, &z);
  struct fwl_l7_seg g = {};
  if (!b || fwl_l7_tc_find(skb, &m, &g)) {
    fwl_l7_bump(FWL_L7_ST_TC_FAIL);
    return FWL_TC_ACT_SHOT;
  }
  if (m.kind == FWL_L7_META_STRIP) {
    // The SYN keeps its header and options; only the data goes.
    if (fwl_l7_tc_cut(skb, &g, g.doff)) {
      fwl_l7_bump(FWL_L7_ST_TC_FAIL);
      return FWL_TC_ACT_SHOT;
    }
    fwl_l7_bump(FWL_L7_ST_TC_STRIP);
    if (!m.ifindex) return FWL_TC_ACT_OK;
    // XDP's redirect addressed the frame already (MACs, TTL).
    fwl_l7_tc_mark(skb);
    return bpf_redirect(m.ifindex, 0);
  }
  if (m.kind == FWL_L7_META_TERMINATE) {
    __u32 k = FWL_L7_CFG_TERMINATE_MARK;
    __u64 *mark = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
    if (!mark || !*mark) {
      fwl_l7_bump(FWL_L7_ST_TC_FAIL);
      return FWL_TC_ACT_SHOT;
    }
    skb->mark |= (__u32)*mark;
    fwl_l7_bump(FWL_L7_ST_TC_TERMINATE);
    return FWL_TC_ACT_OK;
  }
  if (m.kind == FWL_L7_META_RESET) {
    fwl_l7_tc_mark(skb);
    if (fwl_l7_tc_reset(skb, &m, &g, b)) fwl_l7_bump(FWL_L7_ST_TC_FAIL);
    return FWL_TC_ACT_SHOT;
  }
  fwl_l7_bump(FWL_L7_ST_TC_FAIL);
  return FWL_TC_ACT_SHOT;
}
"""

PROGRAM_C = (_HEAD + SEGMENT_STRUCT + _FIND + SEGMENT_C + _RESET + MARK_C
             + _PROGRAM)
