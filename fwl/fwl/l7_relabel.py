"""The relabel: a decided flow's label changed in its entry, in place.

FWL_V04_SPEC.md § Layer 7, "A decided flow across a reload". After a
handoff f-l7 walks conntrack and gives every allowed flow whose rule a
reload moved the label of the entry that forwards its way now, or fails
it closed (`SweepDecided`, src/l7/decided.cc). Written from user space,
that is a read and an update put whole over the entry: a new
connection's SYN on the tuple between the two made the entry PENDING
from its own base, and the update wrote the old connection's ALLOW back
over it, so the new connection's bytes went on unread. And the update
hands the element it took out to the next entry made on that CPU, for
any key, while a program on another CPU may still hold a pointer to it
(FWL_V04_SPEC.md, "Conntrack entries are changed in place").

So f-l7 asks this program instead, by BPF_PROG_TEST_RUN on the
descriptor fwd hands it (one program per map: `PROGRAMS`): the request
is the "packet" (`REQUEST_FORMAT`), and the program changes the entry's
label by a compare-and-swap of the aligned 64 bits from `state` on,
only while they say ALLOW by the label f-l7 read. Nothing is taken out
of the map, and nothing but the label (or, failing closed, the state,
the guard and the tag) changes: a SYN's stores before the swap make it
fail (the state is PENDING, the rule none), and after it they are the
SYN's as ever. Should the element change hands between the program's
lookup and its swap, the swap succeeds only on an entry allowed by the
same label, whose relabel is the same (it is the label's alone, not
the connection's).

The answer is the program's return value: `WRITTEN`, `CHANGED` (not
allowed by that label any more: left as it is), `GONE` (no entry), or
`BAD` (a request it cannot read).
"""
from __future__ import annotations

import struct

SOURCE = "fwl_l7_relabel.bpf.c"
OBJECT = "fwl_l7_relabel.bpf.o"
# The program for each conntrack map, by family.
PROGRAMS = {"4": "fwl_l7_relabel4", "6": "fwl_l7_relabel6"}

# The request (`RelabelRequest`, include/f/l7_abi.h): the entry's key
# (a `ConnKey` or `ConnKey6`, zero filled to 40 bytes), the label f-l7
# read (`rule`, `tag`: `l7_rule`, `l7_released`), the one to write
# (`to_rule`, `to_tag`), and `deny`: fail it closed instead (DENY, the
# guard and the tag 0, the rule kept).
REQUEST_FORMAT = "<40sBBHHBx"
REQUEST_SIZE = struct.calcsize(REQUEST_FORMAT)
REQUEST_OFFSETS = {"key": 0, "rule": 40, "to_rule": 41, "tag": 42,
                   "to_tag": 44, "deny": 46}

# The answers, as XDP actions (a test run returns them as they are).
BAD = 0
CHANGED = 1
WRITTEN = 2
GONE = 3

# How often the swap is tried while only the bits around the label
# changed between its read and its swap (the datapath's marks, copies
# or guard); then it is CHANGED.
TRIES = 4


def request(key: bytes, rule: int, tag: int, to_rule: int = 0,
            to_tag: int = 0, deny: bool = False) -> bytes:
  """A request's bytes."""
  return struct.pack(REQUEST_FORMAT, key.ljust(40, b"\0"), rule, to_rule,
                     tag, to_tag, int(deny))


_PROGRAM_TEMPLATE = """\
struct fwl_l7_relabel {
  __u8 key[40];
  __u8 rule;
  __u8 to_rule;
  __u16 tag;
  __u16 to_tag;
  __u8 deny;
  __u8 pad;
};
_Static_assert(sizeof(struct fwl_l7_relabel) == @SIZE@, "request");

// The fields of the aligned 64 bits from `state` on, by their shift.
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define FWL_L7_RL_STATE 48
#define FWL_L7_RL_GUARD 32
#define FWL_L7_RL_RULE 16
#define FWL_L7_RL_TAG 0
#else
#define FWL_L7_RL_STATE 8
#define FWL_L7_RL_GUARD 16
#define FWL_L7_RL_RULE 40
#define FWL_L7_RL_TAG 48
#endif

// The relabel of the entry `v` as `r` asks it.
static __always_inline int fwl_l7_relabel(struct fwl_conn_value *v,
                                          const struct fwl_l7_relabel *r) {
  __u64 *w = (__u64 *)&v->state;
  __u64 keep = r->deny
      ? ~((__u64)0xFF << FWL_L7_RL_STATE | (__u64)0xFFFF << FWL_L7_RL_GUARD |
          (__u64)0xFFFF << FWL_L7_RL_TAG)
      : ~((__u64)0xFF << FWL_L7_RL_RULE | (__u64)0xFFFF << FWL_L7_RL_TAG);
  __u64 put = r->deny
      ? (__u64)FWL_L7_DENY << FWL_L7_RL_STATE
      : ((__u64)r->to_rule << FWL_L7_RL_RULE |
         (__u64)r->to_tag << FWL_L7_RL_TAG);
  for (int i = 0; i < @TRIES@; i++) {
    __u64 was = *(volatile __u64 *)w;
    if ((__u8)(was >> FWL_L7_RL_STATE) != FWL_L7_ALLOW ||
        (__u8)(was >> FWL_L7_RL_RULE) != r->rule ||
        (__u16)(was >> FWL_L7_RL_TAG) != r->tag)
      return @CHANGED@;
    if (__sync_val_compare_and_swap(w, was, (was & keep) | put) == was)
      return @WRITTEN@;
  }
  return @CHANGED@;
}

// The request in the frame, copied out of it.
static __always_inline int fwl_l7_relabel_req(struct xdp_md *ctx,
                                              struct fwl_l7_relabel *r) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  if (data + sizeof(*r) > data_end) return -1;
  __builtin_memcpy(r, data, sizeof(*r));
  return 0;
}

SEC("xdp")
int @PROG4@(struct xdp_md *ctx) {
  struct fwl_l7_relabel r;
  if (fwl_l7_relabel_req(ctx, &r)) return @BAD@;
  struct fwl_conn_key k;
  __builtin_memcpy(&k, r.key, sizeof(k));
  struct fwl_conn_value *v = bpf_map_lookup_elem(&conntrack, &k);
  return v ? fwl_l7_relabel(v, &r) : @GONE@;
}

SEC("xdp")
int @PROG6@(struct xdp_md *ctx) {
  struct fwl_l7_relabel r;
  if (fwl_l7_relabel_req(ctx, &r)) return @BAD@;
  struct fwl_conn_key6 k;
  __builtin_memcpy(&k, r.key, sizeof(k));
  struct fwl_conn_value *v = bpf_map_lookup_elem(&conntrack6, &k);
  return v ? fwl_l7_relabel(v, &r) : @GONE@;
}
"""

PROGRAM_C = (_PROGRAM_TEMPLATE
             .replace("@SIZE@", str(REQUEST_SIZE))
             .replace("@TRIES@", str(TRIES))
             .replace("@CHANGED@", str(CHANGED))
             .replace("@WRITTEN@", str(WRITTEN))
             .replace("@BAD@", str(BAD))
             .replace("@GONE@", str(GONE))
             .replace("@PROG4@", PROGRAMS["4"])
             .replace("@PROG6@", PROGRAMS["6"]))


def manifest() -> dict:
  """The manifest's `l7.relabel` (`fwl compile` sets `object` to None
  where it did not compile)."""
  return {"source": SOURCE, "object": OBJECT, "programs": dict(PROGRAMS)}
