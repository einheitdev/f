"""The namespace's sk_lookup program: f-l7's listener for `proxy to`.

`f.planning/LAYER7_REDESIGN.md` § 12 (the socket design) and
`prototypes/l7-timewait/` (its `lookup` variant). A TCP port a policy
hands to a proxy is terminated: the zone's `@xdp` program makes a SYN
to it a TERMINATE entry in conntrack and passes it up, the tc companion
marks it (fd.yaml `l7.terminate_mark`), and fwd's policy route for the
mark (`local 0.0.0.0/0` and `local ::/0` in a table of its own) makes
it local. The stack then looks for a listener on the packet's
destination, which is not one of the box's addresses, and the lookup
runs this program first (`BPF_PROG_TYPE_SK_LOOKUP`, attached by fwd to
the network namespace):

- a lookup that arrived on `lo` (the box's own connections), or to one
  of the box's own addresses (`l7_abi.LOCAL_MAPS`), is not this
  program's: the normal lookup runs, so the box's own services are
  untouched;
- a lookup whose flow conntrack holds as TERMINATE is answered with
  f-l7's listener for its family (`fwl_l7_listen`, which fwd fills: slot
  0 IPv4, slot 1 IPv6); with a reuseport group behind it, the kernel
  picks one of the group;
- anything else to an address that is not the box's is refused
  (SK_DROP): a forwarded flow is never handed to a wildcard service of
  the box by mistake.

A SYN that meets f-l7's own TIME_WAIT socket on a reused 4-tuple takes
the stack's TW_SYN path, whose listener lookup runs this program too;
the stack then deschedules the TIME_WAIT socket itself, with TIME_WAIT's
protections intact (the prototype's measurement: 62,997 connections a
second at 16 clients with 32,256 TIME_WAIT sockets on the box).
Established connections are found by the stack's own 4-tuple lookup
and never reach this program.
"""
from __future__ import annotations

SOURCE = "fwl_l7_lookup.bpf.c"
OBJECT = "fwl_l7_lookup.bpf.o"
PROGRAM = "fwl_l7_lookup"
# f-l7's listeners, by family: slot 0 IPv4, slot 1 IPv6. The program's
# own (never pinned): fwd fills it after loading the object.
LISTEN_MAP = "fwl_l7_listen"
LISTEN_SLOT4 = 0
LISTEN_SLOT6 = 1
LISTEN_SLOTS = 2
# The loopback interface's index in every network namespace.
LOOPBACK_IFINDEX = 1

LISTEN_DECL = f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_SOCKMAP);
  __uint(max_entries, {LISTEN_SLOTS});
  __type(key, __u32);
  __type(value, __u64);
}} {LISTEN_MAP} SEC(".maps");
"""

PROGRAM_C = f"""\
#define FWL_AF_INET 2
#define FWL_AF_INET6 10
#define FWL_L7_LISTEN4 {LISTEN_SLOT4}
#define FWL_L7_LISTEN6 {LISTEN_SLOT6}
#define FWL_LOOPBACK_IFINDEX {LOOPBACK_IFINDEX}

static __always_inline void fwl_l7_bump(__u32 slot) {{
  __u64 *c = bpf_map_lookup_elem(&fwl_l7_stats, &slot);
  if (c) *c += 1;
}}

// The flow's entry: the remote end opened it, to the local end.
static __always_inline struct fwl_conn_value *fwl_l7_lookup_ct(
    struct bpf_sk_lookup *ctx) {{
  __u16 rport = bpf_ntohs((__u16)ctx->remote_port);
  __u16 lport = (__u16)ctx->local_port;
  if (ctx->family == FWL_AF_INET) {{
    struct fwl_conn_key k = {{
      .src_addr = ctx->remote_ip4, .dst_addr = ctx->local_ip4,
      .src_port = rport, .dst_port = lport, .proto = IPPROTO_TCP,
    }};
    return bpf_map_lookup_elem(&conntrack, &k);
  }}
  struct fwl_conn_key6 k6 = {{
    .src_port = rport, .dst_port = lport, .proto = IPPROTO_TCP,
  }};
  __builtin_memcpy(k6.src_addr, ctx->remote_ip6, 16);
  __builtin_memcpy(k6.dst_addr, ctx->local_ip6, 16);
  return bpf_map_lookup_elem(&conntrack6, &k6);
}}

SEC("sk_lookup")
int {PROGRAM}(struct bpf_sk_lookup *ctx) {{
  if (ctx->protocol != IPPROTO_TCP) return SK_PASS;
  if (ctx->ingress_ifindex == FWL_LOOPBACK_IFINDEX) return SK_PASS;
  __u32 slot;
  if (ctx->family == FWL_AF_INET) {{
    __u32 local = ctx->local_ip4;
    if (bpf_map_lookup_elem(&fwl_l7_local4, &local)) return SK_PASS;
    slot = FWL_L7_LISTEN4;
  }} else if (ctx->family == FWL_AF_INET6) {{
    __u32 local[4];
    __builtin_memcpy(local, ctx->local_ip6, 16);
    if (bpf_map_lookup_elem(&fwl_l7_local6, local)) return SK_PASS;
    slot = FWL_L7_LISTEN6;
  }} else {{
    return SK_PASS;
  }}
  struct fwl_conn_value *v = fwl_l7_lookup_ct(ctx);
  if (!v || v->l7_state != FWL_L7_TERMINATE) {{
    fwl_l7_bump(FWL_L7_ST_LOOKUP_DROP);
    return SK_DROP;
  }}
  struct bpf_sock *sk = bpf_map_lookup_elem(&{LISTEN_MAP}, &slot);
  if (!sk) {{
    fwl_l7_bump(FWL_L7_ST_LOOKUP_DROP);
    return SK_DROP;
  }}
  long err = bpf_sk_assign(ctx, sk, 0);
  bpf_sk_release(sk);
  if (err) {{
    fwl_l7_bump(FWL_L7_ST_LOOKUP_DROP);
    return SK_DROP;
  }}
  fwl_l7_bump(FWL_L7_ST_LOOKUP_HIT);
  return SK_PASS;
}}
"""


def terminates(program) -> bool:
  """Whether some block of the unit terminates flows for `proxy to`."""
  return any(getattr(zp, "l7_park", None) is not None
             and zp.l7_park.terminate is not None
             for zp in program.programs)


def manifest() -> dict:
  """The manifest's `l7.terminate.lookup` (`fwl compile` sets `object`
  to None where it did not compile)."""
  return {"source": SOURCE, "object": OBJECT, "program": PROGRAM,
          "listen_map": LISTEN_MAP,
          "slots": {"ipv4": LISTEN_SLOT4, "ipv6": LISTEN_SLOT6}}
