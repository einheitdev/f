"""XDP NodePort acceleration (FWL_V04_SPEC.md § XDP NodePort).

`endpoints uplink { ... snat_remote = on accelerate = xdp }` gives the
zone a third object, `uplink.xdp.bpf.o`, which `fd` attaches to the
endpoint's XDP hook in driver mode. It is not a second translation: its
C is the zone's own `@tc_ingress` object, emitted from the same AST by
the same emitter in the XDP vocabulary the emitter writes anyway, with
the few tc helpers that code calls given XDP bodies (`_SHIMS`), and the
zone's egress Services reverse and masquerade beside it -- what the
egress hook a tc redirect passes through would run.

In front of that code stands `fwl_xa_peek`, which reads and never
writes: it takes a packet only when the ingress code's whole work on it
is known to end in a send back out of the interface it came in on --

  * a TCP or UDP packet to a frontend whose backend, remembered or
    chosen by the same selection on the same maps, is on another node,
    sent on from the zone's address (snat) or with the client's (DSR);
  * the reply of such a flow (`fwl_nat` holds its mapping to a client
    that is no local endpoint), sent back to the client;

and only when the FIB, asked with what the send will ask, answers with
a neighbour on that same interface (`XDP_TX`). Everything else returns
`XDP_PASS` untouched, and the tc objects run on it as they would
without this object. The property the oracles hold the object to is
that equivalence: XDP then (on XDP_PASS) tc leaves the packet, the
verdict, the maps and the tallies as tc alone does (`fwl/fwl/
accel_oracle.py`).
"""

from __future__ import annotations

import dataclasses
import re

from . import ast
from . import drop_abi
from . import emitter
from .errors import FwlException

# The entry program; `fd` resolves it by name, as it does a tc
# object's `fwl_tc_ingress` (kernel names are 15 characters at most).
ENTRY = "fwl_xdp_accel"
STATS_MAP = "fwl_xdp_stats"
# The tally's slots, in order; `fd` and the oracles name them by
# position. `forwarded`: a frontend's flow sent on; `replied`: a reply
# sent back to its client; `passed`: left to the tc objects untouched;
# `dropped`: dropped by the ingress code (its rules, a refusal) or the
# egress code; `fallback`: taken, and the ingress code then did not send
# it (a map changed between the look and the work, on another CPU) --
# handed to the stack as the ingress code left it.
STAT_NAMES = ("forwarded", "replied", "passed", "dropped", "fallback")
CB_MAP = "fwl_xa_cb"


def object_stem(zone: str) -> str:
  """The bundle filename stem of zone `zone`'s XDP object."""
  return f"{zone}.xdp"


@dataclasses.dataclass(frozen=True)
class Plan:
  """Whether a zone that asks for acceleration gets its XDP object.

  `active` False with a `reason` is a zone whose object would pass
  everything: `fd` attaches nothing, and says why."""
  zone: str
  active: bool
  reason: str = ""


class Refused(Exception):
  """The zone's code cannot run at the XDP hook as it is; the message
  says why, for the manifest and `fd`'s status."""


def _zone_blocks(program: ast.Program, zone: str):
  """The zone's (@tc_ingress, @tc_egress) blocks, either None."""
  ing = eg = None
  for zp in program.programs:
    if zp.zone_name != zone:
      continue
    if zp.hook.kind == ast.HOOK_TC_INGRESS:
      ing = zp
    elif zp.hook.kind == ast.HOOK_TC_EGRESS:
      eg = zp
  return ing, eg


def allow_alone(zp: ast.ZoneProgram | None) -> bool:
  """Whether a block admits every packet and does nothing else: no
  rule but an unconditional `allow` with no modifier, and no default
  but `allow`. An implied block (no rules, no default) is one."""
  if zp is None or zp.function is not None:
    return False
  for r in zp.rules:
    if (r.action != ast.Action.ALLOW or r.condition is not None
        or r.modifier is not None or r.log_sample is not None):
      return False
  return zp.default is None or zp.default.action == ast.Action.ALLOW


def plan(program: ast.Program, e: ast.EndpointsDecl) -> Plan:
  """Whether zone `e`'s XDP object is built, and if not, why.

  The egress block must be `allow` alone: an XDP send never passes the
  uplink's tc egress hook, so its rules would be skipped. The ingress
  block must be one the XDP object can run with the same code: rules,
  not a Tier 2 body (`def`), and no delivery to a pod (`redirect to`),
  which has no XDP form here (FWL_V04_SPEC.md § Uplink to pod)."""
  ing, eg = _zone_blocks(program, e.name)
  if ing is None:
    return Plan(e.name, False, "the zone has no @tc_ingress block")
  if not allow_alone(eg):
    return Plan(e.name, False,
                "the zone's @tc_egress block does more than allow: an "
                "XDP send never passes the tc egress hook, so its rules "
                "would be skipped")
  if ing.function is not None:
    return Plan(e.name, False,
                "the zone's @tc_ingress block is a Tier 2 body")
  if any(r.action == ast.Action.REDIRECT for r in ing.rules):
    return Plan(e.name, False,
                "the zone's @tc_ingress block delivers to endpoints "
                "(`redirect to`), which has no XDP form")
  try:
    emit_object(program, e)
  except Refused as exc:
    return Plan(e.name, False, str(exc))
  return Plan(e.name, True)


def plans(program: ast.Program) -> list[Plan]:
  """A plan for every zone of `program` that asks for acceleration."""
  return [plan(program, e) for e in program.endpoints if e.accelerate]


# --- The tc helpers, given XDP bodies -----------------------------------
#
# The zone's @tc_ingress code calls a handful of skb helpers. Each gets
# an XDP function with the helper's arguments, and a #define after it
# points the code's calls there; the definitions above the #defines
# still reach the kernel's helpers. What differs, and why it is the
# same where the object takes a packet:
#
#  * loads and stores are direct packet accesses, bounded for the
#    verifier (every offset the code uses is in the headers, every
#    length a constant once inlined); the store's flags
#    (BPF_F_RECOMPUTE_CSUM, BPF_F_INVALIDATE_HASH) are about the skb's
#    checksum state, which an XDP frame does not have;
#  * the checksum replacements are RFC 1624's incremental update of the
#    field at `off`, which is what `bpf_l3_csum_replace` does and what
#    `bpf_l4_csum_replace` does to a frame whose checksum is complete --
#    a frame from a NIC; CHECKSUM_PARTIAL is a property of skbs the
#    stack built, never of one received. BPF_F_MARK_MANGLED_0 keeps a
#    UDP checksum of 0 ("none") at 0 and writes 0xFFFF for a result of
#    0, as the kernel does;
#  * `bpf_skb_adjust_room` at the network header (the DSR option, 8
#    bytes in or out) moves the 34 bytes of Ethernet and IPv4 header
#    and moves the frame's start with `bpf_xdp_adjust_head`;
#  * `bpf_skb_change_tail` is `bpf_xdp_adjust_tail` by the difference;
#  * `bpf_redirect` to the interface the frame came in on is XDP_TX,
#    which is the only send the look lets through; to another, the
#    XDP redirect;
#  * `bpf_redirect_neigh` (the FIB had no neighbour) and
#    `bpf_redirect_peer` (into a pod) have no XDP form. The look never
#    lets a packet reach either -- it asks the FIB first, and a pod's
#    frame never arrives on the uplink -- so either is a map that
#    changed under the packet: the first hands it to the stack as it
#    is (translated; the stack forwards it), the second drops it;
#  * the control block (`ctx->cb[i]`), which carries what the
#    translation decided to the send after the rules, is a per-CPU word
#    of `fwl_xa_cb`: the program runs to its end on one CPU;
#  * `bpf_fib_lookup` asked the look's own question (the send's, by
#    construction) is given the look's answer, kept in `fwl_xa_cb` for
#    the packet: one FIB lookup per packet, as at tc.
_SHIMS = """\
// XDP NodePort acceleration (FWL_V04_SPEC.md § XDP NodePort): this
// object is the zone's @tc_ingress code at the XDP hook. The tc helpers
// that code calls are given XDP bodies here (fwl/fwl/accel.py says why
// each is the same where the object takes a packet).
struct fwl_xa_words {
  __u32 cb[3];
  __u32 ifindex;
  // The look's FIB answer, which the send asks again with the same
  // question: given back rather than looked up twice (`fib_valid` 0
  // when there is none for this packet).
  __u32 fib_valid;
  struct bpf_fib_lookup fib_in;
  struct bpf_fib_lookup fib_out;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_xa_words);
} fwl_xa_cb SEC(".maps");

static __always_inline struct fwl_xa_words *fwl_xa_words(void) {
  __u32 k = 0;
  return bpf_map_lookup_elem(&fwl_xa_cb, &k);
}

static __always_inline __u32 fwl_xa_cb_get(__u32 i) {
  struct fwl_xa_words *w = fwl_xa_words();
  if (!w || i >= 3) return 0;
  return w->cb[i];
}

static __always_inline void fwl_xa_cb_set(__u32 i, __u32 v) {
  struct fwl_xa_words *w = fwl_xa_words();
  if (w && i < 3) w->cb[i] = v;
}

static __always_inline void fwl_tc_linearize(struct xdp_md *ctx) {}

static __always_inline __u32 fwl_ctx_ifindex(struct xdp_md *ctx) {
  __u32 v;
  asm volatile("%0 = *(u32 *)(%1 + %2)" : "=r"(v)
               : "r"(ctx), "i"(__builtin_offsetof(struct xdp_md,
                                                  ingress_ifindex)));
  return v;
}

// A frame from the wire carries no mark; the uplink's tc ingress hook
// sees 0 for the same frame.
static __always_inline __u32 fwl_ctx_mark(struct xdp_md *ctx) {
  return 0;
}

// Loads and stores at an offset within the frame's first bytes, by
// direct packet access: every offset the code uses lies in the headers
// (Ethernet, IPv4, an ICMP error's embedded datagram), and every length
// is a constant once inlined. FWL_XA_REACH bounds the offset for the
// verifier.
#define FWL_XA_REACH 256
// FWL_XA_REACH's bit and every bit below it: masking an offset no
// greater than FWL_XA_REACH with it leaves the offset as it is.
#define FWL_XA_MASK 0x1ff

// The offset `off`, already checked against FWL_XA_REACH, masked in the
// register the access adds to the frame's start. The check alone does
// not satisfy Linux 6.6's verifier: clang spills `off` to the stack,
// checks one fill of it and adds another, and 6.6 gives a spilled
// scalar no id, so the bound the check learns stays in the register it
// checked (6.12 carries it to the slot and the other fill); the
// pointer's offset is unbounded and no data_end check gives it a range
// ("R1 offset is outside of the packet"). The mask is opaque to clang,
// which cannot fold it into the check, and bounds the very value the
// access adds, through any spill.
static __always_inline __u64 fwl_xa_bound(__u32 off) {
  __u64 o = off;
  asm volatile("%0 &= %1" : "+r"(o) : "i"(FWL_XA_MASK));
  return o;
}

static __always_inline long fwl_xa_load(struct xdp_md *ctx, __u32 off,
                                        void *to, __u32 len) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  if (off > FWL_XA_REACH) return -1;
  __u8 *p = (__u8 *)data + fwl_xa_bound(off);
  if ((void *)(p + len) > data_end) return -1;
  __builtin_memcpy(to, p, len);
  return 0;
}

static __always_inline long fwl_xa_store(struct xdp_md *ctx, __u32 off,
                                         const void *from, __u32 len,
                                         __u64 flags) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  if (off > FWL_XA_REACH) return -1;
  __u8 *p = (__u8 *)data + fwl_xa_bound(off);
  if ((void *)(p + len) > data_end) return -1;
  __builtin_memcpy(p, from, len);
  return 0;
}

static __always_inline __u32 fwl_xa_fold(__u32 s) {
  s = (s & 0xFFFF) + (s >> 16);
  return (s & 0xFFFF) + (s >> 16);
}

// RFC 1624, eqn. 3: HC' = ~(~HC + ~m + m'), for a field of 2 or 4
// bytes (`flags`' low nibble, as the tc helpers take it).
static __always_inline long fwl_xa_csum(struct xdp_md *ctx, __u32 off,
                                        __u64 from, __u64 to,
                                        __u64 flags) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  if (off > FWL_XA_REACH) return -1;
  __u16 *field = (void *)((__u8 *)data + fwl_xa_bound(off));
  if ((void *)(field + 1) > data_end) return -1;
  __u16 c = *field;
  int mangled = (flags & BPF_F_MARK_MANGLED_0) != 0;
  if (mangled && c == 0) return 0;
  __u32 s = (__u16)~c;
  if ((flags & 0xF) == 4) {
    __u32 f = (__u32)from, t = (__u32)to;
    s += (__u16)~(f & 0xFFFF);
    s += (__u16)~(f >> 16);
    s += t & 0xFFFF;
    s += t >> 16;
  } else if ((flags & 0xF) == 2) {
    s += (__u16)~((__u32)from & 0xFFFF);
    s += (__u32)to & 0xFFFF;
  } else {
    return -1;
  }
  c = (__u16)~fwl_xa_fold(s);
  if (mangled && c == 0) c = 0xFFFF;
  *field = c;
  return 0;
}

// The 34 bytes of Ethernet and IPv4 header that move when the network
// header grows or shrinks by `diff` (the DSR option's 8 bytes).
#define FWL_XA_HDR 34
static __always_inline long fwl_xa_adjust_room(struct xdp_md *ctx,
                                               __s32 diff, __u32 mode,
                                               __u64 flags) {
  __u8 hdr[FWL_XA_HDR];
  if (mode != BPF_ADJ_ROOM_NET || (diff != 8 && diff != -8)) return -1;
  if (fwl_xa_load(ctx, 0, hdr, sizeof(hdr))) return -1;
  if (bpf_xdp_adjust_head(ctx, -diff)) return -1;
  // Growing, the headers move to the new start and the 8 bytes after
  // them are the room; shrinking, they move up over the 8 bytes gone.
  return fwl_xa_store(ctx, 0, hdr, sizeof(hdr), 0);
}

static __always_inline long fwl_xa_change_tail(struct xdp_md *ctx,
                                               __u32 len, __u64 flags) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  return bpf_xdp_adjust_tail(ctx, (int)len - (int)(data_end - data));
}

static __always_inline long fwl_xa_redirect(__u32 ifindex, __u64 flags) {
  struct fwl_xa_words *w = fwl_xa_words();
  if (w && w->ifindex == ifindex) return XDP_TX;
  return bpf_redirect(ifindex, flags);
}

// The FIB's answer for the look's own question, asked once per packet:
// the send's lookup with the same question (family, TOS, protocol,
// length, addresses, interface) is given the answer the look got.
static __always_inline int fwl_xa_same_question(
    const struct bpf_fib_lookup *a, const struct bpf_fib_lookup *b) {
  return a->family == b->family && a->tos == b->tos &&
         a->l4_protocol == b->l4_protocol && a->tot_len == b->tot_len &&
         a->ipv4_src == b->ipv4_src && a->ipv4_dst == b->ipv4_dst &&
         a->ifindex == b->ifindex;
}

static __always_inline long fwl_xa_fib_lookup(struct xdp_md *ctx,
                                              struct bpf_fib_lookup *fib,
                                              int len, __u32 flags) {
  struct fwl_xa_words *w = fwl_xa_words();
  if (w && w->fib_valid && flags == 0 &&
      fwl_xa_same_question(fib, &w->fib_in)) {
    __builtin_memcpy(fib, &w->fib_out, sizeof(*fib));
    return BPF_FIB_LKUP_RET_SUCCESS;
  }
  return bpf_fib_lookup(ctx, fib, len, flags);
}

static __always_inline long fwl_xa_redirect_neigh(
    __u32 ifindex, struct bpf_redir_neigh *nh, int len, __u64 flags) {
  return XDP_PASS;
}

static __always_inline long fwl_xa_redirect_peer(__u32 ifindex,
                                                 __u64 flags) {
  return XDP_DROP;
}

#define bpf_skb_load_bytes fwl_xa_load
#define bpf_skb_store_bytes fwl_xa_store
#define bpf_l3_csum_replace fwl_xa_csum
#define bpf_l4_csum_replace fwl_xa_csum
#define bpf_skb_adjust_room fwl_xa_adjust_room
#define bpf_skb_change_tail fwl_xa_change_tail
#define bpf_skb_pull_data(ctx, len) 0
#define bpf_redirect fwl_xa_redirect
#define bpf_redirect_neigh fwl_xa_redirect_neigh
#define bpf_redirect_peer fwl_xa_redirect_peer
#define bpf_fib_lookup(c, p, l, f) fwl_xa_fib_lookup(c, p, l, f)
"""

_STATS_DECL = """\
#define FWL_XA_STAT_FORWARDED 0
#define FWL_XA_STAT_REPLIED   1
#define FWL_XA_STAT_PASSED    2
#define FWL_XA_STAT_DROPPED   3
#define FWL_XA_STAT_FALLBACK  4
#define FWL_XA_STAT_SLOTS     5

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_XA_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
} fwl_xdp_stats SEC(".maps");

static __always_inline void fwl_xa_stat(__u32 slot) {
  __u64 *c = bpf_map_lookup_elem(&fwl_xdp_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}
"""

# The look, and the entry. Formatted with the Services substitutions
# (`emitter._svc_format`), `dsr` (the DSR part of the look, or nothing)
# and `zone_out` (the egress code's call).
_PEEK_TEMPLATE = """\
#define FWL_XA_TAKE_FWD   1
#define FWL_XA_TAKE_REPLY 2

// What the send's FIB lookup will answer, asked now: a neighbour on
// the interface the frame came in on, which the send turns into XDP_TX.
// Anything else -- no route, no neighbour yet (the tc path resolves it
// with bpf_redirect_neigh), another interface, a packet too big --
// leaves the packet to the tc objects.
static __always_inline int fwl_xa_fib_ok(struct xdp_md *ctx, __u8 tos,
                                         __u8 proto, __u16 tot_len,
                                         __be32 src, __be32 dst) {{
  struct bpf_fib_lookup fib = {{}};
  fib.family = AF_INET;
  fib.tos = tos;
  fib.l4_protocol = proto;
  fib.tot_len = tot_len;
  fib.ipv4_src = src;
  fib.ipv4_dst = dst;
  fib.ifindex = ctx->ingress_ifindex;
  struct fwl_xa_words *w = fwl_xa_words();
  if (!w) return 0;
  w->fib_in = fib;
  long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
  if (rc != BPF_FIB_LKUP_RET_SUCCESS || fib.ifindex != ctx->ingress_ifindex)
    return 0;
  w->fib_out = fib;
  w->fib_valid = 1;
  return 1;
}}

// Which packet this object takes, read without writing anything: the
// order is the ingress code's own. 0 leaves it to the tc objects.
static __always_inline int fwl_xa_peek(struct xdp_md *ctx) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return 0;
  if (eth->h_proto != bpf_htons(ETH_P_IP)) return 0;
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) return 0;
  // No options (a DSR option is the tc code's to read), no fragment,
  // a TTL the send may lower.
  if (ip->ihl != 5 || (ip->frag_off & bpf_htons(0x3FFF))) return 0;
  if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP)
    return 0;
  if (ip->ttl <= 1) return 0;
  __be16 *ports = (void *)(ip + 1);
  if ((void *)(ports + 2) > data_end) return 0;
  __u8 tcp = 0;
  if (ip->protocol == IPPROTO_TCP) {{
    __u8 *th = (void *)(ip + 1);
    if ((void *)(th + 14) > data_end) return 0;
    tcp = th[13];
  }}
  __u16 tot_len = bpf_ntohs(ip->tot_len);

  // The masquerade reverse runs first: a reply this zone holds a
  // mapping for.
  struct fwl_nat_key nk = {{
    .src_addr = ip->saddr, .dst_addr = ip->daddr,
    .src_port = bpf_ntohs(ports[0]), .dst_port = bpf_ntohs(ports[1]),
    .proto = ip->protocol,
  }};
  struct fwl_nat_value *nv = bpf_map_lookup_elem(&fwl_nat, &nk);
  if (nv) {{
    // The reply of a flow sent on to another node, for a client that
    // is not a local endpoint: sent back out by the FIB.
    if (nv->nat_type != FWL_NAT_DNAT) return 0;
    __be32 client = nv->new_addr;
    if (bpf_map_lookup_elem(&fwl_ep_addr4, &client)) return 0;
    if (!fwl_xa_fib_ok(ctx, ip->tos, ip->protocol, tot_len, ip->saddr,
                       client))
      return 0;
    return FWL_XA_TAKE_REPLY;
  }}

  // The Services translation: a frontend, its backend on another node.
  struct fwl_svc_flow f = {{}};
  f.saddr = ip->saddr;
  f.daddr = ip->daddr;
  f.sport = ports[0];
  f.dport = ports[1];
  f.proto = ip->protocol;
  // Anything the reverse map knows by this tuple (a hairpin's reply).
  if (bpf_map_lookup_elem(&{rev_map}, &f)) return 0;
  struct fwl_svc_key k = {{
    .vip = f.daddr, .port = f.dport, .proto = f.proto, .pad = 0 }};
  __u32 *sv = bpf_map_lookup_elem(&{svc_map}, &k);
  if (!sv) return 0;
  // A frontend with ClientIP affinity or origins: the tc objects'.
  if (*sv & (FWL_SVC_AFFINITY | 0x{origins:08X}u)) return 0;
  __u32 number = *sv & FWL_SVC_NUMBER_MASK;
  __u64 now = bpf_ktime_get_ns();
  struct fwl_be be = {{}};
  struct fwl_svc_fwd_val *fw = bpf_map_lookup_elem(&{fwd_map}, &f);
  if (fw && fw->number == number &&
      fwl_svc_keeps(&f, fw->ip, fw->port, fw->pad,
                    fwl_svc_alive(number, fw->ip, fw->port), tcp, now)) {{
    // A zone that sends flows on never moves a source port.
    if (fw->pad) return 0;
    be.ip = fw->ip;
    be.port = fw->port;
  }} else if (fwl_svc_select(&f, number, 0, &be)) {{
    return 0;
  }}
  if (be.ip == f.saddr) return 0;
  if (bpf_map_lookup_elem(&fwl_ep_addr4, &be.ip)) return 0;
  __be32 src = 0;
{dsr}  if (!src) {{
    src = fwl_masq_addr();
    if (!src) return 0;
  }}
  if (!fwl_xa_fib_ok(ctx, ip->tos, ip->protocol, tot_len, src, be.ip))
    return 0;
  return FWL_XA_TAKE_FWD;
}}

// The egress hook's code on a packet the ingress code sent back out of
// this interface, as a tc redirect would have met it there.
static __always_inline int fwl_xa_zone_out(struct xdp_md *ctx) {{
{zone_out}}}

SEC("xdp")
int {entry}(struct xdp_md *ctx) {{
  struct fwl_xa_words *w = fwl_xa_words();
  if (!w) return XDP_PASS;
  w->fib_valid = 0;
  int take = fwl_xa_peek(ctx);
  if (!take) {{
    fwl_xa_stat(FWL_XA_STAT_PASSED);
    return XDP_PASS;
  }}
  w->cb[0] = 0;
  w->cb[1] = 0;
  w->cb[2] = 0;
  w->ifindex = ctx->ingress_ifindex;
  int r = fwl_xa_ingress(ctx);
  if (r == XDP_TX) r = fwl_xa_zone_out(ctx) == XDP_PASS ? XDP_TX : XDP_DROP;
  if (r == XDP_TX || r == XDP_REDIRECT)
    fwl_xa_stat(take == FWL_XA_TAKE_FWD ? FWL_XA_STAT_FORWARDED
                                         : FWL_XA_STAT_REPLIED);
  else if (r == XDP_DROP)
    fwl_xa_stat(FWL_XA_STAT_DROPPED);
  else
    fwl_xa_stat(FWL_XA_STAT_FALLBACK);
  return r;
}}
"""

# Inside the look, for a zone with `dsr`: a backend in the set is sent
# the client's packet; one that gains the option (a SYN, a whole UDP
# datagram) must fit the route 8 bytes longer.
_PEEK_DSR = """\
  if (fwl_tbl_{table_id}_v4(bpf_ntohl(be.ip))) {{
    int opt = f.proto == IPPROTO_UDP ||
              (tcp & (FWL_SVC_TCP_SYN | FWL_SVC_TCP_ACK)) ==
                  FWL_SVC_TCP_SYN;
    if (opt) tot_len += FWL_DSR_OPT_LEN;
    src = f.saddr;
  }}
"""

# Whatever is left of the tc vocabulary after the shims: a context field
# an XDP frame does not have. Its presence refuses the object.
_CTX_FIELD_RE = re.compile(r"ctx->(\w+)")
_XDP_CTX_FIELDS = frozenset({"data", "data_end", "data_meta",
                             "ingress_ifindex", "rx_queue_index"})
_CB_SET_RE = re.compile(r"ctx->cb\[(\d)\]\s*=\s*([^;]+);")
_CB_GET_RE = re.compile(r"ctx->cb\[(\d)\]")
_ENTRY_RE = re.compile(r'SEC\("xdp"\)\nint fwl_prog\(struct xdp_md \*ctx\) \{')


def _transform(src: str, zone: str, pinned: bool) -> str:
  """The zone's @tc_ingress source (XDP vocabulary) made an XDP object's
  body: its tc declarations replaced by the shims, its entry a function
  the XDP entry calls, its control-block words in `fwl_xa_cb`."""
  if emitter._TC_DECL not in src:
    raise Refused("the @tc_ingress source lacks its tc declarations")
  src = src.replace(
    emitter._TC_DECL, _SHIMS + emitter._maybe_pin(_STATS_DECL, pinned), 1)
  src = src.replace("struct __sk_buff", "struct xdp_md")
  src = _CB_SET_RE.sub(r"fwl_xa_cb_set(\1, \2);", src)
  src = _CB_GET_RE.sub(r"fwl_xa_cb_get(\1)", src)
  src = src.replace("ctx->ifindex", "ctx->ingress_ifindex")
  src, n = _ENTRY_RE.subn(
    "static __always_inline int fwl_xa_ingress(struct xdp_md *ctx) {", src)
  if n != 1:
    raise Refused("the @tc_ingress source has no single entry program")
  code = emitter._COMMENT_RE.sub("", src)
  for field in sorted(set(_CTX_FIELD_RE.findall(code)) - _XDP_CTX_FIELDS):
    raise Refused(
      f"the zone's @tc_ingress code reads ctx->{field}, which an XDP "
      f"frame does not have")
  return src


def emit_object(program: ast.Program, e: ast.EndpointsDecl,
                pinned: bool = False) -> str:
  """The C of zone `e`'s XDP object. `pinned`: as in a bundle, its maps
  pinned by name -- the zone's @tc_ingress object's own names, so `fd`
  loads both onto one kernel map of each. Raises Refused."""
  ing, _ = _zone_blocks(program, e.name)
  if ing is None:
    raise Refused("the zone has no @tc_ingress block")
  tables = emitter.table_decls_by_name(program)
  try:
    src, names = emitter._emit_zone_source(
      ing, pinned_shared=pinned, helpers=program.helpers, tables=tables,
      iface_counts=emitter.zone_iface_counts(program.zones),
      endpoints=program.endpoints,
      policy_id=drop_abi.policy_id(program.source_sha256), accel=True)
  except FwlException as exc:
    raise Refused(str(exc.error.message)) from exc
  src = _transform(src, e.name, pinned)
  fmt = emitter._svc_format(e, tables, accel=True)
  dsr = (_PEEK_DSR.format(table_id=e.dsr.table_id)
         if e.dsr is not None else "")
  zone_out = "  int r = fwl_svc_out(ctx);\n  if (r != XDP_PASS) return r;\n"
  if e.masquerade is not None:
    zone_out += "  return fwl_masq_out(ctx);\n"
  else:
    zone_out += "  return XDP_PASS;\n"
  peek = _PEEK_TEMPLATE.format(
    **fmt, dsr=dsr, zone_out=zone_out, entry=ENTRY,
    origins=emitter.SVC_ORIGINS_FLAG)
  marker = 'char _license[] SEC("license") = "GPL";'
  if src.count(marker) != 1:
    raise Refused("the @tc_ingress source has no single license line")
  src = src.replace(marker, peek + "\n" + marker)
  emitter._check_map_scopes(src, names)
  return src


def stat_names() -> dict[int, str]:
  """Slot -> name for `fwl_xdp_stats`."""
  return dict(enumerate(STAT_NAMES))


def manifest(program: ast.Program, compiled: dict[str, bool]) -> list:
  """The manifest's `accelerate` list: per zone that asks, whether its
  object was built, and if not why; `fd` attaches the ones built."""
  out = []
  for p in plans(program):
    stem = object_stem(p.zone)
    out.append({
      "zone": p.zone,
      "active": p.active,
      "reason": p.reason,
      "source": f"{stem}.bpf.c" if p.active else None,
      "object": (f"{stem}.bpf.o" if p.active and compiled.get(stem)
                 else None),
      "program": ENTRY,
      "mode": "driver",
      "stats": STATS_MAP,
    })
  return out
