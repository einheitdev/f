"""The `fwl_drop_events` record layout and helper, stated once.

`docs/FWL_V04_SPEC.md` § Drop events. A zone declared with
`drop_events = on` (or a rate) -- an endpoints zone, whose programs are
tc, or an ordinary zone, whose program is XDP -- has its programs
record every packet a policy rule or the zone's default drops -- not
the source check's, not a Services, NAT or routing refusal: those have
tallies of their own -- into one bundle-wide ring buffer, at most a
fixed number per second, with what was recorded, suppressed by the
rate, and lost to a full ring counted beside it. A zone without the
attribute emits exactly what it did before the attribute existed.

Both halves of the ABI live here, as `log_abi.py` keeps the log
events': the C the emitter stamps into a drop-recording object, and the
`struct` format every consumer (the BPF oracle, `fd`'s
`include/f/drop_events.h`) unpacks. `test_drop_events.py` compiles the
C and asserts the two agree field for field.

A record names its rule as (policy id, zone id, hook, rule index):
the policy id is the first 32 bits of the SHA-256 of the policy text
the object was compiled from -- the manifest's `policy_source.sha256` -- so a
record says which compilation its rule index belongs to, and a reader
holding another one (a reload between the drop and the read, or a
policy text kept from an older version) can tell rather than name the
wrong rule; the zone id is `log_abi.zone_id` of the zone's name, so the
manifest's `zone_ids` resolves it; the hook says which of the zone's
programs dropped it, which the log ABI cannot (both hooks of an
endpoints zone share its id); and the rule index is the rule's position
in that block, `RULE_DEFAULT` for the block's `default drop`.

Version 2 gave the four bytes version 1 padded with their meaning; the
size is unchanged, and a version 1 record (which wrote zeros there)
decodes with policy id 0, "unknown".

Version 3 gave the one byte versions 1 and 2 padded at offset 31 its
meaning, the TCP header's flags byte, and the hook a third value, 3
for an XDP program. The size is unchanged again. A version 1 or 2
record wrote zero in that byte and never knew the packet's flags, so
it decodes with `tcp_flags` None ("not recorded"), which a version 3
record of a TCP packet with no flag set (0) is not.
"""
from __future__ import annotations

import hashlib
import ipaddress
import struct

from fwl import log_abi

# "FDRP".
MAGIC = 0x46445250
VERSION = 3
# The versions `decode` reads: 1 is 2 with the policy id zeroed, 2 is 3
# with the TCP flags not recorded.
VERSIONS = (1, 2, 3)
# The rule index of a block's `default drop`.
RULE_DEFAULT = 0xFFFFFFFF
# Which program of the zone dropped the packet.
HOOK_TC_INGRESS = 1
HOOK_TC_EGRESS = 2
HOOK_XDP = 3
# f-l7 refused a held flow (LAYER7_PHASE1.md milestone 4). Its records
# come to fd over f-l7's datagram socket, not the ring, and carry the
# name the flow opened with after the record: a length byte and at most
# NAME_MAX bytes.
HOOK_L7 = 4
HOOK_NAMES = {HOOK_TC_INGRESS: "tc_ingress", HOOK_TC_EGRESS: "tc_egress",
              HOOK_XDP: "xdp"}
# An f-l7 record no rule decided: a pending cap, or no rules.
RULE_L7_REFUSED = 0xFFFFFFFE
NAME_MAX = 253
# The policy's hook kind (`ast.HOOK_*`) -> the record's hook.
HOOKS = {name: value for value, name in HOOK_NAMES.items()}
# The TCP header's flags byte, bit by bit, lowest first: the names a
# record's `tcp_flags` is told by, in this order.
TCP_FLAGS = ("fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr")
# `drop_events = on`: at most this many records per second, across the
# node. A rate keeps a flood of refused packets from becoming a flood of
# records: the ring, the consumer and its log are all bounded by it.
DEFAULT_RATE = 100
# The highest rate a policy may ask for.
MAX_RATE = 1_000_000
# The ring's size, in bytes: about 3200 records, a second's worth at the
# highest rate a consumer polling every 100 ms is likely to drain.
RING_BYTES = 256 * 1024
# The tally's slots, in order.
STATS = ("recorded", "suppressed", "lost")

# Field order and widths match `C_DECL`; "<" pins little-endian and no
# implicit padding, so every pad byte is written out.
FORMAT = "<IHHQIIIBBBBHH16s16sI"
_STRUCT = struct.Struct(FORMAT)
SIZE = _STRUCT.size

_PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6"}


class DropAbiError(RuntimeError):
  """A ring-buffer record that is not a drop event of this ABI."""


def proto_name(number: int) -> str:
  """The policy's name for an IP protocol number, else the number."""
  return _PROTO_NAMES.get(number, str(number))


def address(family: int, raw: bytes) -> str:
  """A record's address field as text ("" when the family has none)."""
  if family == 4:
    return str(ipaddress.IPv4Address(raw[:4]))
  if family == 6:
    return ipaddress.IPv6Address(raw[:16]).compressed
  return ""


def tcp_flag_names(flags: int | None) -> str:
  """A flags byte as the names of its set bits, in `TCP_FLAGS` order,
  comma-separated ("" for none set or not recorded)."""
  if not flags:
    return ""
  return ",".join(n for i, n in enumerate(TCP_FLAGS) if flags >> i & 1)


def policy_id(sha256_hex: str) -> int:
  """The policy id of a text whose SHA-256 is `sha256_hex`: its first
  32 bits; 0 (unknown) for none."""
  return int(sha256_hex[:8], 16) if sha256_hex else 0


def policy_id_of(text: str) -> int:
  """The policy id of policy text `text`, as the compiler stamps it."""
  return policy_id(hashlib.sha256(text.encode("utf-8")).hexdigest())


def decode(raw: bytes) -> dict:
  """Unpack one record, or raise `DropAbiError`; the header first."""
  if len(raw) < SIZE:
    raise DropAbiError(
      f"drop event is {len(raw)} bytes, ABI v{VERSION} needs {SIZE}")
  (magic, version, size, ts, zid, rule, ifindex, hook, family, proto,
   flags, sport, dport, src, dst, pid) = _STRUCT.unpack(raw[:SIZE])
  if magic != MAGIC:
    raise DropAbiError(
      f"drop event magic 0x{magic:08x}, expected 0x{MAGIC:08x}")
  if version not in VERSIONS:
    raise DropAbiError(
      f"drop event ABI version {version}, this consumer reads "
      f"v{VERSIONS[0]}-v{VERSION}")
  if size != SIZE:
    raise DropAbiError(
      f"drop event declares {size} bytes, ABI v{VERSION} is {SIZE}")
  out = {
    "timestamp_ns": ts, "zone_id": zid, "rule_index": rule,
    "ifindex": ifindex, "hook": hook, "family": family, "proto": proto,
    "src_port": sport, "dst_port": dport,
    "src": address(family, src), "dst": address(family, dst),
    "policy_id": pid if version >= 2 else 0,
    # Versions 1 and 2 padded the byte: the flags were not recorded.
    "tcp_flags": flags if version >= 3 else None,
  }
  if hook == HOOK_L7:
    out["name"] = _l7_name(raw)
  return out


def _l7_name(raw: bytes) -> str:
  """The name after an f-l7 record (empty when it carries none)."""
  if len(raw) <= SIZE:
    return ""
  n = min(raw[SIZE], NAME_MAX)
  if SIZE + 1 + n > len(raw):
    raise DropAbiError("f-l7 drop event: a name past the record")
  return raw[SIZE + 1:SIZE + 1 + n].decode("ascii", "replace")


C_DECL_TEMPLATE = """\
// FWL drop-event ABI v{version} (docs/FWL_V04_SPEC.md, Drop events).
// fwl/fwl/drop_abi.py is the one statement of this layout.
#define FWL_DROP_EVENT_MAGIC 0x{magic:08X}u
#define FWL_DROP_EVENT_VERSION {version}u
#define FWL_DROP_DEFAULT 0x{default:08X}u
#define FWL_DROP_EVENTS_RATE {rate}ull
#define FWL_DROP_STAT_RECORDED   0
#define FWL_DROP_STAT_SUPPRESSED 1
#define FWL_DROP_STAT_LOST       2
#define FWL_DROP_STAT_SLOTS      3

struct fwl_drop_event {{
  __u32 magic;
  __u16 version;
  __u16 event_size;
  __u64 timestamp_ns;
  __u32 zone_id;
  // The rule's index in its block; FWL_DROP_DEFAULT for `default drop`.
  __u32 rule_index;
  __u32 ifindex;
  // 1 tc_ingress, 2 tc_egress, 3 xdp.
  __u8 hook;
  // 4, 6, or 0 for a frame that is neither.
  __u8 family;
  __u8 proto;
  // The TCP header's flags byte; 0 unless TCP with the byte in reach.
  __u8 tcp_flags;
  __u16 src_port;
  __u16 dst_port;
  // Network order; an IPv4 address in the first four bytes.
  __u8 src[16];
  __u8 dst[16];
  // The first 32 bits of the SHA-256 of the policy text this object
  // was compiled from (manifest policy_source.sha256): which
  // compilation rule_index is a rule of. 0: not known.
  __u32 policy_id;
}};

// The rate's window: when it opened, and how many it has recorded.
struct fwl_drop_window {{
  __u64 start_ns;
  __u64 count;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, {ring});
}} fwl_drop_events SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_drop_window);
}} fwl_drop_rl SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_DROP_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
}} fwl_drop_stats SEC(".maps");
"""

# The helper every drop of a recording object returns through. Not
# inlined: one copy serves every rule. It reads the packet as it is at
# the drop -- after the Services translation, so a refused connection
# to a Service names the backend the rules judged -- from the context,
# so it records what the frame says whatever the block's own parse
# looked at.
HELPER_TEMPLATE = """\
static __always_inline void fwl_drop_stat(__u32 slot) {{
  __u64 *c = bpf_map_lookup_elem(&fwl_drop_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}}

static __always_inline __u32 fwl_drop_submit({ctx_type} *ctx,
                                             __u32 rule, __u64 now) {{
  struct fwl_drop_event *ev =
      bpf_ringbuf_reserve(&fwl_drop_events, sizeof(*ev), 0);
  if (!ev) return FWL_DROP_STAT_LOST;
  __builtin_memset(ev, 0, sizeof(*ev));
  ev->magic = FWL_DROP_EVENT_MAGIC;
  ev->version = FWL_DROP_EVENT_VERSION;
  ev->event_size = sizeof(*ev);
  ev->timestamp_ns = now;
  // zone {zone}
  ev->zone_id = 0x{zone_id:08X}u;
  ev->rule_index = rule;
  ev->policy_id = 0x{policy_id:08X}u;
  ev->ifindex = ctx->{ifindex};
  ev->hook = {hook};
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  __u8 *l4 = 0;
  if ((void *)(eth + 1) <= data_end) {{
{l3}    if (l3_proto == bpf_htons(ETH_P_IP)) {{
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
  if (l4 && (ev->proto == 6 || ev->proto == 17) &&
      (void *)(l4 + 4) <= data_end) {{
    ev->src_port = ((__u16)l4[0] << 8) | l4[1];
    ev->dst_port = ((__u16)l4[2] << 8) | l4[3];
  }}
  if (l4 && ev->proto == 6 && (void *)(l4 + 14) <= data_end)
    ev->tcp_flags = l4[13];
  bpf_ringbuf_submit(ev, 0);
  return FWL_DROP_STAT_RECORDED;
}}

// Record this drop if the second's budget allows, count what happened,
// and drop. The budget is the node's: one window for every program.
static __noinline int fwl_drop_event({ctx_type} *ctx, __u32 rule) {{
  __u32 k = 0;
  __u32 slot = FWL_DROP_STAT_SUPPRESSED;
  struct fwl_drop_window *w = bpf_map_lookup_elem(&fwl_drop_rl, &k);
  if (w) {{
    __u64 now = bpf_ktime_get_ns();
    if (now - w->start_ns >= 1000000000ull) {{
      w->start_ns = now;
      w->count = 0;
    }}
    if (w->count < FWL_DROP_EVENTS_RATE) {{
      __sync_fetch_and_add(&w->count, 1);
      slot = fwl_drop_submit(ctx, rule, now);
    }}
  }}
  fwl_drop_stat(slot);
  return XDP_DROP;
}}
"""


def c_decl(rate: int) -> str:
  """The declarations of a drop-recording object."""
  return C_DECL_TEMPLATE.format(version=VERSION, magic=MAGIC,
                                default=RULE_DEFAULT, rate=rate,
                                ring=RING_BYTES)


# Where the helper finds the network header: as the zone's own parse
# does (`parse_through.py`), through an 802.1Q or 802.1ad tag and an
# 802.1Q tag behind it, so a tagged packet is recorded with its
# addresses and not as "not IP". A tc program is handed the frame with
# its outer tag already taken off it, and steps over one left in it.
_L3 = """\
    __u64 fwl_l2 = fwl_l3_of(ctx);
    __u16 l3_proto = (__u16)(fwl_l2 >> 16);
    void *l3 = data + (fwl_l2 & 0x1F);
    asm volatile("" : "+r"(l3));
"""


def helper(zone_name: str, hook: int, policy: int = 0) -> str:
  """The helper of the object of `zone_name`'s `hook` block, stamping
  `policy` (`policy_id`) into its records. Written in the emitter's XDP
  vocabulary for an XDP block (`HOOK_XDP`), and for a tc one as the tc
  program it is."""
  xdp = hook == HOOK_XDP
  return HELPER_TEMPLATE.format(
    zone_id=log_abi.zone_id(zone_name), zone=zone_name, hook=hook,
    policy_id=policy,
    ctx_type="struct xdp_md" if xdp else "struct __sk_buff",
    ifindex="ingress_ifindex" if xdp else "ifindex",
    l3=_L3)
