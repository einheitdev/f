"""The verdict counters' map layout and helper, stated once.

`docs/FWL_V04_SPEC.md` § Verdict counters. A zone declared with
`stats = on` -- an ordinary zone, whose program is XDP, or an endpoints
zone, whose programs are tc -- has each of its programs count the
packets and bytes of every verdict it returns: passed on to the stack,
dropped, redirected, or anything else. One per-CPU array per program
(`fwl_verdicts`, zone-private like `fwl_counters`), one row per
verdict, so the count is one map lookup and two additions on a line the
CPU already owns, with no atomic and no shared cache line. A zone
without the attribute emits exactly what it did before the attribute
existed.

The count is of what the PROGRAM returned, whatever decided it: a
rule, the default, the frame leaving before the rules because it is not
IP, a NAT or routing refusal, the source check. It is the denominator
the drop events and the named tallies are numerators of.

Both halves of the layout live here, as `drop_abi.py` keeps the drop
events': the C the emitter stamps into a counting object, and the
`struct` format every consumer (the BPF oracle, `fd`'s
`include/f/verdicts.h`) unpacks a row with.
"""
from __future__ import annotations

import struct

# The map's base name; `emitter.MapNames` gives it the zone in a bundle.
MAP = "fwl_verdicts"
# The rows, in order: what the program returned.
#   pass      XDP_PASS / TC_ACT_OK: handed on to the stack.
#   drop      XDP_DROP / TC_ACT_SHOT.
#   redirect  XDP_REDIRECT / TC_ACT_REDIRECT: sent on to another
#             interface (a zone, an endpoint) without the stack.
#   other     anything else (XDP_ABORTED, XDP_TX): nothing the policy
#             language returns today, counted so the rows always add up
#             to every packet the program saw.
VERDICTS = ("pass", "drop", "redirect", "other")
# One row: packets, then bytes. Little-endian, no padding.
ROW_FORMAT = "<QQ"
ROW_SIZE = struct.calcsize(ROW_FORMAT)

C_DECL_TEMPLATE = """\
// FWL verdict counters (docs/FWL_V04_SPEC.md, Verdict counters).
// fwl/fwl/verdict_abi.py is the one statement of this layout.
#define FWL_VERDICT_PASS     0
#define FWL_VERDICT_DROP     1
#define FWL_VERDICT_REDIRECT 2
#define FWL_VERDICT_OTHER    3
#define FWL_VERDICT_SLOTS    4

struct fwl_verdict_row {{
  __u64 packets;
  __u64 bytes;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_VERDICT_SLOTS);
  __type(key, __u32);
  __type(value, struct fwl_verdict_row);
}} {name} SEC(".maps");
"""

# Written in the emitter's XDP vocabulary; `_retarget` makes it a tc
# object's. The redirect code is the one word the two do not share by
# substitution (XDP_REDIRECT is 4, TC_ACT_REDIRECT 7), so it is given.
# The row is the CPU's own: a plain add, never an atomic.
HELPER_TEMPLATE = """\
static __always_inline void fwl_verdict_count(struct xdp_md *ctx, int r) {{
  __u32 k = FWL_VERDICT_OTHER;
  if (r == XDP_PASS)
    k = FWL_VERDICT_PASS;
  else if (r == XDP_DROP)
    k = FWL_VERDICT_DROP;
  else if (r == {redirect})
    k = FWL_VERDICT_REDIRECT;
#ifdef FWL_REJECT
  // A `reject` is a drop that answers. Counted here, as the packet
  // that arrived: the answer is built after.
  else if (r == FWL_REJECT)
    k = FWL_VERDICT_DROP;
#endif
  struct fwl_verdict_row *v = bpf_map_lookup_elem(&{name}, &k);
  if (v) {{
    v->packets += 1;
    v->bytes += {length};
  }}
}}
"""

# What an entry program becomes in a counting object: the policy, inlined
# under its old name plus `_body`, and the program proper, which runs it
# and counts what it returned. A stage of a tail-call pipeline is
# wrapped the same way: a tail call that is taken never returns, so only
# the stage that returns the verdict counts it.
WRAPPER_TEMPLATE = """\
SEC("xdp")
int {entry}(struct xdp_md *ctx) {{
  int r = {entry}_body(ctx);
  fwl_verdict_count(ctx, r);
  return r;
}}
"""

# The frame's length as each hook's context gives it: the XDP buffer's
# at XDP (the Ethernet frame as the wire carried it, a VLAN tag
# included), the skb's at tc (the same frame as the stack holds it).
#
# At XDP it is asked of the kernel (`bpf_xdp_get_buff_len`, 5.18) and
# not computed as `data_end - data`: subtracting one packet pointer
# from another is refused by the verifier unless the loader may leak
# pointers (CAP_PERFMON), and where the compiler chooses to fold the
# subtraction into the addition it feeds, it becomes arithmetic on the
# packet's end, which the verifier refuses outright. No emitted XDP
# program subtracts packet pointers, and this one does not start.
LENGTH_XDP = "bpf_xdp_get_buff_len(ctx)"
LENGTH_TC = "(__u64)ctx->len"


def c_decl(name: str) -> str:
  """The declarations of a counting object, its map named `name`."""
  return C_DECL_TEMPLATE.format(name=name)


def helper(name: str, tc: bool) -> str:
  """The counting helper of an object whose map is `name`."""
  return HELPER_TEMPLATE.format(
    name=name,
    redirect="TC_ACT_REDIRECT" if tc else "XDP_REDIRECT",
    length=LENGTH_TC if tc else LENGTH_XDP)


def wrapper(entry: str) -> str:
  """The counting program that stands where `entry` stood."""
  return WRAPPER_TEMPLATE.format(entry=entry)


def decode_rows(per_cpu: list[bytes]) -> dict[str, dict[str, int]]:
  """One slot's per-CPU values per verdict, summed: `per_cpu[i]` is the
  concatenated per-CPU rows of verdict `VERDICTS[i]` (each padded to 8
  bytes by the kernel, which a 16-byte row already is)."""
  out: dict[str, dict[str, int]] = {}
  for name, raw in zip(VERDICTS, per_cpu):
    packets = 0
    octets = 0
    for off in range(0, len(raw) - ROW_SIZE + 1, ROW_SIZE):
      p, b = struct.unpack_from(ROW_FORMAT, raw, off)
      packets += p
      octets += b
    out[name] = {"packets": packets, "bytes": octets}
  return out
