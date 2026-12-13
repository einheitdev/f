"""The `fwl_flow_events` record layout and helper, stated once.

`docs/FWL_V04_SPEC.md` § Flow records. An endpoints zone declared with
`flow_records = on` (or a rate) has its tc programs record each flow a
rule or the zone's `default allow` admits as it OPENS -- the packet
whose admission creates the flow's conntrack entry -- into one
bundle-wide ring buffer, at most a fixed number per second, after an
optional deterministic 1-in-N sample (`flow_sample = N`). What was
recorded, suppressed by the rate, lost to a full ring and left out by
the sample is counted beside it, so the four add up to every flow the
recording zones opened. A packet of an established flow records
nothing and costs nothing: the record rides on the conntrack insert,
which only a new flow makes. A zone without the attribute emits exactly
what it did before the attribute existed.

Both halves of the ABI live here, as `drop_abi.py` keeps the drop
events': the C the emitter stamps into a flow-recording object, and the
`struct` format every consumer (the BPF oracle, `fd`'s
`include/f/flow_events.h`) unpacks. `test_flow_records.py` compiles the
C and asserts the two agree field for field.

A record names the rule that admitted the flow as (policy id, zone id,
hook, rule index), exactly as a drop event names the rule that dropped
a packet (`drop_abi`): the policy id is the first 32 bits of the
SHA-256 of the policy text, so a reader can tell a record of another
compilation from one of the running policy's.

**The Service.** A flow opened to a Service is recorded after the
Services translation, with the backend the rules judged; the frontend
it was addressed to is recorded beside it, read from the translation's
own reverse map (`fwl_svc_rev` / `fwl_svc6_rev`, keyed by the reply's
tuple) in an object whose zone translates. It costs one lookup per
RECORDED flow, nothing on any other packet.

**The sample.** `flow_sample = N` keeps the flows whose tuple hashes to
0 modulo N (`sample_hash`): the same flow is sampled, or not, on every
node that sees it, so both ends of a sampled connection are recorded.
"""
from __future__ import annotations

import ipaddress
import struct

from fwl import drop_abi
from fwl import log_abi

# "FFLW".
MAGIC = 0x46464C57
VERSION = 1
# The rule index of a block's `default allow`.
RULE_DEFAULT = 0xFFFFFFFF
HOOK_TC_INGRESS = drop_abi.HOOK_TC_INGRESS
HOOK_TC_EGRESS = drop_abi.HOOK_TC_EGRESS
HOOK_NAMES = drop_abi.HOOK_NAMES
# `flow_records = on`: at most this many records per second, across the
# node. New flows are what a SYN flood or a port scan makes by the
# million; the rate keeps the ring, the consumer and its exports bounded
# by it.
DEFAULT_RATE = 100
# The highest rate a policy may ask for.
MAX_RATE = 1_000_000
# The highest 1-in-N sample.
MAX_SAMPLE = 1_000_000
# The ring's size, in bytes: about 2500 records.
RING_BYTES = 256 * 1024
# The tally's slots, in order.
STATS = ("recorded", "suppressed", "lost", "unsampled")
# `flags`: the frontend fields hold the Service the flow was addressed to.
FLAG_SERVICE = 0x01
# The sample hash's starting value.
SEED = 0x2F1E3D4C

# Field order and widths match `C_DECL`; "<" pins little-endian and no
# implicit padding, so every pad byte is written out.
FORMAT = "<IHHQIIIBBBBHH16s16s16sHHII"
_STRUCT = struct.Struct(FORMAT)
SIZE = _STRUCT.size

_U32 = 0xFFFFFFFF


class FlowAbiError(RuntimeError):
  """A ring-buffer record that is not a flow record of this ABI."""


def proto_name(number: int) -> str:
  """The policy's name for an IP protocol number, else the number."""
  return drop_abi.proto_name(number)


def address(family: int, raw: bytes) -> str:
  """A record's address field as text ("" when the family has none)."""
  return drop_abi.address(family, raw)


def service_text(family: int, raw: bytes, port: int) -> str:
  """A frontend as `addr:port` (`[addr]:port` for IPv6)."""
  addr = address(family, raw)
  return f"[{addr}]:{port}" if family == 6 else f"{addr}:{port}"


def decode(raw: bytes) -> dict:
  """Unpack one record, or raise `FlowAbiError`; the header first."""
  if len(raw) < SIZE:
    raise FlowAbiError(
      f"flow record is {len(raw)} bytes, ABI v{VERSION} needs {SIZE}")
  (magic, version, size, ts, zid, rule, ifindex, hook, family, proto,
   flags, sport, dport, src, dst, svc, svc_port, _pad, pid,
   _pad2) = _STRUCT.unpack(raw[:SIZE])
  if magic != MAGIC:
    raise FlowAbiError(
      f"flow record magic 0x{magic:08x}, expected 0x{MAGIC:08x}")
  if version != VERSION:
    raise FlowAbiError(
      f"flow record ABI version {version}, this consumer reads "
      f"v{VERSION}")
  if size != SIZE:
    raise FlowAbiError(
      f"flow record declares {size} bytes, ABI v{VERSION} is {SIZE}")
  return {
    "timestamp_ns": ts, "zone_id": zid, "rule_index": rule,
    "ifindex": ifindex, "hook": hook, "family": family, "proto": proto,
    "src_port": sport, "dst_port": dport,
    "src": address(family, src), "dst": address(family, dst),
    "service": (service_text(family, svc, svc_port)
                if flags & FLAG_SERVICE else ""),
    "policy_id": pid,
  }


def _fmix(h: int) -> int:
  """MurmurHash3's 32-bit finaliser."""
  h ^= h >> 16
  h = (h * 0x85EBCA6B) & _U32
  h ^= h >> 13
  h = (h * 0xC2B2AE35) & _U32
  h ^= h >> 16
  return h


def sample_hash(family: int, src: str, dst: str, src_port: int,
                dst_port: int, proto: int) -> int:
  """The hash `flow_sample` keeps a flow by: 0 modulo N is kept.

  Over 32-bit words, each mixed in with MurmurHash3's finaliser: the
  source's address bytes as they are on the wire, four at a time, each
  read little-endian; the destination's likewise; `src_port << 16 |
  dst_port` (host order, as recorded: 0 unless TCP or UDP); the
  protocol number. A family-0 frame has no address words.
  """
  h = SEED
  if family in (4, 6):
    for text in (src, dst):
      raw = ipaddress.ip_address(text).packed
      for i in range(0, len(raw), 4):
        h = _fmix(h ^ int.from_bytes(raw[i:i + 4], "little"))
  h = _fmix(h ^ (((src_port & 0xFFFF) << 16) | (dst_port & 0xFFFF)))
  return _fmix(h ^ (proto & 0xFF))


def sampled(n: int, family: int, src: str, dst: str, src_port: int,
            dst_port: int, proto: int) -> bool:
  """Whether `flow_sample = n` keeps this flow."""
  if n <= 1:
    return True
  return sample_hash(family, src, dst, src_port, dst_port, proto) % n == 0


C_DECL_TEMPLATE = """\
// FWL flow-record ABI v{version} (docs/FWL_V04_SPEC.md, Flow records).
// fwl/fwl/flow_abi.py is the one statement of this layout.
#define FWL_FLOW_EVENT_MAGIC 0x{magic:08X}u
#define FWL_FLOW_EVENT_VERSION {version}u
#define FWL_FLOW_DEFAULT 0x{default:08X}u
#define FWL_FLOW_RECORDS_RATE {rate}ull
#define FWL_FLOW_SAMPLE {sample}u
#define FWL_FLOW_SEED 0x{seed:08X}u
#define FWL_FLOW_SERVICE 0x{service:02X}u
#define FWL_FLOW_STAT_RECORDED   0
#define FWL_FLOW_STAT_SUPPRESSED 1
#define FWL_FLOW_STAT_LOST       2
#define FWL_FLOW_STAT_UNSAMPLED  3
#define FWL_FLOW_STAT_SLOTS      4

struct fwl_flow_event {{
  __u32 magic;
  __u16 version;
  __u16 event_size;
  __u64 timestamp_ns;
  __u32 zone_id;
  // The admitting rule's index in its block; FWL_FLOW_DEFAULT for
  // `default allow`.
  __u32 rule_index;
  __u32 ifindex;
  // 1 tc_ingress, 2 tc_egress.
  __u8 hook;
  // 4 or 6.
  __u8 family;
  __u8 proto;
  // FWL_FLOW_SERVICE: svc and svc_port hold the frontend.
  __u8 flags;
  __u16 src_port;
  __u16 dst_port;
  // Network order; an IPv4 address in the first four bytes.
  __u8 src[16];
  __u8 dst[16];
  // The Service frontend the flow was addressed to, before the
  // translation gave it the backend in dst.
  __u8 svc[16];
  __u16 svc_port;
  __u16 pad0;
  // The first 32 bits of the SHA-256 of the policy text this object
  // was compiled from (manifest policy_source.sha256).
  __u32 policy_id;
  __u32 pad1;
}};

// The rate's window: when it opened, and how many it has recorded.
struct fwl_flow_window {{
  __u64 start_ns;
  __u64 count;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, {ring});
}} fwl_flow_events SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_flow_window);
}} fwl_flow_rl SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_FLOW_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
}} fwl_flow_stats SEC(".maps");
"""

# The per-CPU slot the Service lookup's key is built in: the pods'
# hooks have no stack to spare (the widest is at the verifier's 512
# bytes with only `fwl_frag_note` called beside it), so the helper's
# own frame stays as small as that one's.
KEY_DECL = """\
struct fwl_flow_key {
  __u8 b[40];
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_flow_key);
} fwl_flow_key SEC(".maps");
"""

# The frontend of an IPv4 flow, from the Services translation's reverse
# map: the reply's tuple is the record's, reversed.
SVC4_TEMPLATE = """\
  if (ev->family == 4 && ported) {{
    __u32 kz = 0;
    struct fwl_svc_flow *rk = bpf_map_lookup_elem(&fwl_flow_key, &kz);
    if (rk) {{
      __builtin_memset(rk, 0, sizeof(*rk));
      __builtin_memcpy(&rk->saddr, ev->dst, 4);
      __builtin_memcpy(&rk->daddr, ev->src, 4);
      rk->sport = bpf_htons(ev->dst_port);
      rk->dport = bpf_htons(ev->src_port);
      rk->proto = ev->proto;
      struct fwl_svc_rev_val *rv = bpf_map_lookup_elem(&{rev}, rk);
      if (rv && !(rv->flags & (FWL_SVC_REV_HAIRPIN |
                               FWL_SVC_REV_DIRECT))) {{
        ev->flags |= FWL_FLOW_SERVICE;
        __builtin_memcpy(ev->svc, &rv->addr, 4);
        ev->svc_port = bpf_ntohs(rv->port);
      }}
    }}
  }}
"""

# The same for an IPv6 flow, from the IPv6 translation's reverse map.
SVC6_TEMPLATE = """\
  if (ev->family == 6 && ported) {{
    __u32 kz = 0;
    struct fwl_svc6_flow *rk = bpf_map_lookup_elem(&fwl_flow_key, &kz);
    if (rk) {{
      __builtin_memset(rk, 0, sizeof(*rk));
      __builtin_memcpy(rk->saddr, ev->dst, 16);
      __builtin_memcpy(rk->daddr, ev->src, 16);
      rk->sport = bpf_htons(ev->dst_port);
      rk->dport = bpf_htons(ev->src_port);
      rk->proto = ev->proto;
      struct fwl_svc6_rev_val *rv = bpf_map_lookup_elem(&{rev}, rk);
      if (rv && !(rv->flags & (FWL_SVC_REV_HAIRPIN |
                               FWL_SVC_REV_DIRECT))) {{
        ev->flags |= FWL_FLOW_SERVICE;
        __builtin_memcpy(ev->svc, rv->addr, 16);
        ev->svc_port = bpf_ntohs(rv->port);
      }}
    }}
  }}
"""

# The helper every new flow of a recording object is reported through,
# from the conntrack insert that opened it. Not inlined: one copy serves
# every rule. Like the drop helper it reads the packet from the context
# as it is at the admission -- after the Services translation -- so a
# flow to a Service names the backend the rules judged.
HELPER_TEMPLATE = """\
static __always_inline void fwl_flow_stat(__u32 slot) {{
  __u64 *c = bpf_map_lookup_elem(&fwl_flow_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}}

static __always_inline __u32 fwl_flow_fmix(__u32 h) {{
  h ^= h >> 16;
  h *= 0x85EBCA6Bu;
  h ^= h >> 13;
  h *= 0xC2B2AE35u;
  h ^= h >> 16;
  return h;
}}

// The sample: whether `flow_sample` keeps the flow of the packet in
// `ctx` -- its tuple's hash (flow_abi.sample_hash) is 0 modulo the
// sample -- counting it unsampled when it does not. A function of its
// own, called beside fwl_flow_event rather than from it, so that the
// deepest chain of frames is the deeper of the two and not their sum:
// the widest pods' program leaves 48 bytes for either. An address word
// is the four bytes as the frame has them, read as one little-endian
// load; the ports' is (source << 16 | destination), host order.
#if FWL_FLOW_SAMPLE > 1
static __noinline int fwl_flow_sampled(struct __sk_buff *ctx) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  __u32 h = FWL_FLOW_SEED;
  __u32 ports = 0;
  __u32 proto = 0;
  __u8 *l4 = 0;
  if ((void *)(eth + 1) <= data_end) {{
    __u64 fwl_l2 = fwl_l3_of(ctx);
    __u16 l3_proto = (__u16)(fwl_l2 >> 16);
    void *l3 = data + (fwl_l2 & 0x1F);
    asm volatile("" : "+r"(l3));
    if (l3_proto == bpf_htons(ETH_P_IP)) {{
      struct iphdr *ip = l3;
      if ((void *)(ip + 1) <= data_end) {{
        proto = ip->protocol;
        h = fwl_flow_fmix(h ^ ip->saddr);
        h = fwl_flow_fmix(h ^ ip->daddr);
        __u32 ihl = (ip->ihl & 0xF) * 4;
        if ((ip->frag_off & bpf_htons(0x1FFF)) == 0 && ihl >= 20 &&
            ihl <= 60)
          l4 = (__u8 *)ip + ihl;
      }}
    }} else if (l3_proto == bpf_htons(ETH_P_IPV6)) {{
      struct ipv6hdr *ip6 = l3;
      if ((void *)(ip6 + 1) <= data_end) {{
        __u32 *a = (__u32 *)&ip6->saddr;
        h = fwl_flow_fmix(h ^ a[0]);
        h = fwl_flow_fmix(h ^ a[1]);
        h = fwl_flow_fmix(h ^ a[2]);
        h = fwl_flow_fmix(h ^ a[3]);
        h = fwl_flow_fmix(h ^ a[4]);
        h = fwl_flow_fmix(h ^ a[5]);
        h = fwl_flow_fmix(h ^ a[6]);
        h = fwl_flow_fmix(h ^ a[7]);
        // Where the prelude's walk of the extension-header chain ends
        // (parse_through.py); a later fragment has no ports.
        __u64 ch = fwl_ip6_chain(ctx, (__u32)((void *)ip6 - data));
        proto = (ch >> 16) & 0xFF;
        if (!(ch & FWL_IP6_CHAIN_LATER)) {{
          l4 = (__u8 *)ip6 + (ch & 0x3FFF);
          asm volatile("" : "+r"(l4));
        }}
      }}
    }}
  }}
  if (l4 && (proto == 6 || proto == 17) && (void *)(l4 + 4) <= data_end)
    ports = bpf_ntohl(*(__u32 *)l4);
  h = fwl_flow_fmix(h ^ ports);
  h = fwl_flow_fmix(h ^ proto);
  if (h % FWL_FLOW_SAMPLE == 0) return 1;
  fwl_flow_stat(FWL_FLOW_STAT_UNSAMPLED);
  return 0;
}}
#else
static __always_inline int fwl_flow_sampled(struct __sk_buff *ctx) {{
  return 1;
}}
#endif

static __always_inline __u32 fwl_flow_submit(struct __sk_buff *ctx,
                                             __u32 rule, __u64 now) {{
  struct fwl_flow_event *ev =
      bpf_ringbuf_reserve(&fwl_flow_events, sizeof(*ev), 0);
  if (!ev) return FWL_FLOW_STAT_LOST;
  __builtin_memset(ev, 0, sizeof(*ev));
  ev->magic = FWL_FLOW_EVENT_MAGIC;
  ev->version = FWL_FLOW_EVENT_VERSION;
  ev->event_size = sizeof(*ev);
  ev->timestamp_ns = now;
  // zone {zone}
  ev->zone_id = 0x{zone_id:08X}u;
  ev->rule_index = rule;
  ev->policy_id = 0x{policy_id:08X}u;
  ev->ifindex = ctx->ifindex;
  ev->hook = {hook};
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  __u8 *l4 = 0;
  if ((void *)(eth + 1) <= data_end) {{
    __u64 fwl_l2 = fwl_l3_of(ctx);
    __u16 l3_proto = (__u16)(fwl_l2 >> 16);
    void *l3 = data + (fwl_l2 & 0x1F);
    asm volatile("" : "+r"(l3));
    if (l3_proto == bpf_htons(ETH_P_IP)) {{
      struct iphdr *ip = l3;
      if ((void *)(ip + 1) <= data_end) {{
        ev->family = 4;
        ev->proto = ip->protocol;
        __builtin_memcpy(ev->src, &ip->saddr, 4);
        __builtin_memcpy(ev->dst, &ip->daddr, 4);
        __u32 ihl = (ip->ihl & 0xF) * 4;
        if ((ip->frag_off & bpf_htons(0x1FFF)) == 0 && ihl >= 20 &&
            ihl <= 60)
          l4 = (__u8 *)ip + ihl;
      }}
    }} else if (l3_proto == bpf_htons(ETH_P_IPV6)) {{
      struct ipv6hdr *ip6 = l3;
      if ((void *)(ip6 + 1) <= data_end) {{
        ev->family = 6;
        __builtin_memcpy(ev->src, &ip6->saddr, 16);
        __builtin_memcpy(ev->dst, &ip6->daddr, 16);
        // The protocol and the transport header where the prelude's
        // walk of the extension-header chain ends (parse_through.py);
        // a later fragment has none.
        __u64 ch = fwl_ip6_chain(ctx, (__u32)((void *)ip6 - data));
        ev->proto = (ch >> 16) & 0xFF;
        if (!(ch & FWL_IP6_CHAIN_LATER)) {{
          l4 = (__u8 *)ip6 + (ch & 0x3FFF);
          asm volatile("" : "+r"(l4));
        }}
      }}
    }}
  }}
  int ported = 0;
  if (l4 && (ev->proto == 6 || ev->proto == 17) &&
      (void *)(l4 + 4) <= data_end) {{
    ev->src_port = ((__u16)l4[0] << 8) | l4[1];
    ev->dst_port = ((__u16)l4[2] << 8) | l4[3];
    ported = 1;
  }}
{services}  bpf_ringbuf_submit(ev, 0);
  return FWL_FLOW_STAT_RECORDED;
}}

// Record the flow this packet opened -- `rule` admitted it, the
// conntrack insert just made its entry, and the sample kept it -- if
// the second's budget allows, and count what happened. The budget is
// the node's: one window for every program.
static __noinline int fwl_flow_event(struct __sk_buff *ctx, __u32 rule) {{
  __u32 k = 0;
  __u32 slot = FWL_FLOW_STAT_SUPPRESSED;
  struct fwl_flow_window *w = bpf_map_lookup_elem(&fwl_flow_rl, &k);
  if (w) {{
    __u64 now = bpf_ktime_get_ns();
    if (now - w->start_ns >= 1000000000ull) {{
      w->start_ns = now;
      w->count = 0;
    }}
    if (w->count < FWL_FLOW_RECORDS_RATE) {{
      __sync_fetch_and_add(&w->count, 1);
      slot = fwl_flow_submit(ctx, rule, now);
    }}
  }}
  fwl_flow_stat(slot);
  return 0;
}}
"""


def c_decl(rate: int, sample: int = 1, services: bool = False) -> str:
  """The declarations of a flow-recording object; with `services` (the
  zone translates), also the slot the frontend lookup's key is built
  in."""
  out = C_DECL_TEMPLATE.format(version=VERSION, magic=MAGIC,
                               default=RULE_DEFAULT, rate=rate,
                               sample=max(sample, 1), seed=SEED,
                               service=FLAG_SERVICE, ring=RING_BYTES)
  return out + ("\n" + KEY_DECL if services else "")


def helper(zone_name: str, hook: int, policy: int = 0, svc4: str = "",
           svc6: str = "") -> str:
  """The helper of the object of `zone_name`'s `hook` block, stamping
  `policy` (`drop_abi.policy_id`) into its records. `svc4` / `svc6`:
  the reverse maps of the zone's IPv4 / IPv6 Services translation,
  whose frontend a recorded flow carries; "" for a zone without."""
  services = ""
  if svc4:
    services += SVC4_TEMPLATE.format(rev=svc4)
  if svc6:
    services += SVC6_TEMPLATE.format(rev=svc6)
  return HELPER_TEMPLATE.format(zone_id=log_abi.zone_id(zone_name),
                                zone=zone_name, hook=hook,
                                policy_id=policy, services=services)
