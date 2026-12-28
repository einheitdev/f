"""Parse-through: the headers every prelude reads past.

`f.planning/LAYER7_PHASE1.md` milestone 6 (finding 7) built it for a
block with a Layer 7 park, whose hold predicate reads the parse
prelude's ports: a segment whose transport header the prelude does not
reach is not held. Every prelude, the park's own parse
(`l7park.fwl_l7_parse`) and the XDP NAT (`emitter._NAT_HELPERS`,
`fwl_find_ipv4`) now read past

- a second VLAN tag: an 802.1ad (0x88A8) or 802.1Q outer tag, and an
  802.1Q tag behind it (QinQ);
- IPv4 options (the header length, as every prelude does);
- the IPv6 extension-header chain, up to `EXT_MAX` headers: hop-by-hop
  options, routing, destination options and fragment headers. A first
  fragment (offset 0, more to come) is read through to its transport
  header, and the park drops it as it drops a first IPv4 fragment; a
  later fragment has no transport header to read.

In a block with a park, a TCP segment whose header the walk cannot
reach (a chain longer than the bound, a header cut short by the frame,
an IPv4 header length too small) is dropped at the park's place and
counted `unreachable` (`fwl_l4_lost`): it may belong to a held flow, and
passing it would pass bytes f-l7 never saw. `docs/FWL_V04_SPEC.md` §
Parse-through says the same.

The walks are global BPF functions, each verified once on its own; the
prelude, the NAT and the park call them. An object carries the ones it
calls (`helpers_for`).
"""
from __future__ import annotations

# The most IPv6 extension headers read before the transport header:
# every chain RFC 8200 § 4.1 recommends of the four read here (hop-by-
# hop, destination options, routing, fragment, destination options).
EXT_MAX = 5

# Next-header values read past.
HOPOPTS = 0
ROUTING = 43
FRAGMENT = 44
DSTOPTS = 60
EXT_HEADERS = (HOPOPTS, ROUTING, FRAGMENT, DSTOPTS)

# The 802.1ad service tag's TPID; 802.1Q's is 0x8100.
ETH_P_8021AD = 0x88A8
ETH_P_8021Q = 0x8100


def is_ext(nh: str) -> str:
  """C: whether next-header value `nh` is a header the walk reads past."""
  return " || ".join(f"{nh} == {v}" for v in EXT_HEADERS)


# What `fwl_ip6_chain` returns, packed in a u64: the transport header's
# offset from the IPv6 header (bits 0-15), the protocol, or the
# extension header the walk stopped at (16-23), a later fragment (24),
# a fragment header with the M flag (25).
CHAIN_LATER = 1 << 24
CHAIN_MORE = 1 << 25

# Global functions, so the verifier walks each once, on its own, and
# every caller gets one unknown scalar back: inlined, each way out of
# a walk is a different offset, and everything after it in the
# program was verified once per way (a park program's count grew five
# to nine times). The offset is masked by the caller, which bounds the
# pointer it makes from it.
DEFINES = f"""\
#define FWL_ETH_P_8021AD 0x{ETH_P_8021AD:04X}
#define FWL_IP6_EXT_MAX {EXT_MAX}
#define FWL_IP6_CHAIN_LATER (1ULL << 24)
#define FWL_IP6_CHAIN_MORE (1ULL << 25)
"""

L3_OF = """
// Where the frame's L3 header starts, and its EtherType (network
// order, bits 16-31): after an 802.1Q or 802.1ad tag and an 802.1Q tag
// behind it. EtherType 0 for a frame too short to say.
__attribute__((noinline)) __u64 fwl_l3_of(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return 0;
  __u16 l3_proto = eth->h_proto;
  __u32 off = sizeof(struct ethhdr);
  if (l3_proto == bpf_htons(ETH_P_8021Q) ||
      l3_proto == bpf_htons(FWL_ETH_P_8021AD)) {
    struct fwl_vlanhdr *vh = (void *)(eth + 1);
    if ((void *)(vh + 1) > data_end) return 0;
    l3_proto = vh->inner_proto;
    off += sizeof(struct fwl_vlanhdr);
    if (l3_proto == bpf_htons(ETH_P_8021Q)) {
      struct fwl_vlanhdr *vi = (void *)(vh + 1);
      if ((void *)(vi + 1) > data_end) return 0;
      l3_proto = vi->inner_proto;
      off += sizeof(struct fwl_vlanhdr);
    }
  }
  return ((__u64)l3_proto << 16) | off;
}
"""

IP6_CHAIN = f"""
// Walks the extension-header chain of the IPv6 header `l3off` bytes
// into the frame, at most FWL_IP6_EXT_MAX headers: hop-by-hop options,
// routing, destination options and fragment headers. Returns the
// transport header's offset from the IPv6 header and the protocol, or
// the extension header the walk stopped at when the chain is longer
// than the bound or cut short by the frame. A fragment header with a
// non-zero offset ends the walk: a later fragment, whose protocol is
// its fragment header's next header and which carries no transport
// header. (parse_through.py)
__attribute__((noinline)) __u64 fwl_ip6_chain(struct xdp_md *ctx,
                                              __u32 l3off) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ipv6hdr *ip6 = data + (l3off & 0xFF);
  if ((void *)(ip6 + 1) > data_end) return {DSTOPTS} << 16;
  __u32 nh = ip6->nexthdr;
  __u32 off = sizeof(struct ipv6hdr);
  __u64 flags = 0;
#pragma unroll
  for (int i = 0; i < FWL_IP6_EXT_MAX; i++) {{
    if (!({is_ext("nh")})) break;
    __u8 *h = (__u8 *)ip6 + off;
    // One pointer, checked and read: clang may otherwise check one sum
    // and read through another, which the verifier refuses.
    asm volatile("" : "+r"(h));
    if ((void *)(h + 8) > data_end) break;
    if (nh == {FRAGMENT}) {{
      if ((((__u16)h[2] << 8) | h[3]) & 0xFFF8) {{
        flags |= FWL_IP6_CHAIN_LATER;
        nh = h[0];
        break;
      }}
      if (h[3] & 1) flags |= FWL_IP6_CHAIN_MORE;
      off += 8;
    }} else {{
      off += ((__u32)h[1] + 1) << 3;
    }}
    nh = h[0];
  }}
  return flags | ((__u64)nh << 16) | off;
}}
"""

L4_LOST = f"""
// 1 for a segment that may be TCP and whose TCP header the parse cannot
// reach: an IPv6 chain longer than the bound or cut short, a TCP header
// past the frame, an IPv4 header length too small for the header. A
// later fragment has no TCP header to reach. Read at the park's place,
// so a block's rewrites have run (they change no header's length).
__attribute__((noinline)) int fwl_l4_lost(struct xdp_md *ctx) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  __u64 l2 = fwl_l3_of(ctx);
  __u16 l3_proto = (__u16)(l2 >> 16);
  void *l3 = data + (l2 & 0x1F);
  asm volatile("" : "+r"(l3));
  if (l3_proto == bpf_htons(ETH_P_IP)) {{
    struct iphdr *ip = l3;
    if ((void *)(ip + 1) > data_end) return 0;
    if (ip->protocol != IPPROTO_TCP || (bpf_ntohs(ip->frag_off) & 0x1FFF))
      return 0;
    __u32 hl = ip->ihl * 4;
    return hl < sizeof(struct iphdr) ||
           l3 + hl + sizeof(struct tcphdr) > data_end;
  }}
  if (l3_proto == bpf_htons(ETH_P_IPV6)) {{
    if (l3 + sizeof(struct ipv6hdr) > data_end) return 0;
    __u64 ch = fwl_ip6_chain(ctx, (__u32)(l3 - data));
    if (ch & FWL_IP6_CHAIN_LATER) return 0;
    __u32 nh = (ch >> 16) & 0xFF;
    if ({is_ext("nh")}) return 1;
    return nh == IPPROTO_TCP &&
           l3 + (ch & 0x3FFF) + sizeof(struct tcphdr) > data_end;
  }}
  return 0;
}}
"""

# The same question on an L3 device (FWL_V04_SPEC.md § L3 devices), a tc
# object's only: the packet starts at its IP header, and the stack says
# which in `skb->protocol` (network order, as an EtherType). No tag can
# be in front of it.
L3_OF_L3 = """
// Where the packet's L3 header starts (0: an L3 device's packet has no
// link-layer header) and its protocol as an EtherType (network order,
// bits 16-31), from skb->protocol.
__attribute__((noinline)) __u64 fwl_l3_of(struct xdp_md *ctx) {
  return (__u64)(__u16)ctx->protocol << 16;
}
"""

HELPERS = DEFINES + L3_OF + IP6_CHAIN + L4_LOST


def helpers_for(text: str, l3: bool = False) -> str:
  """The walks `text` calls, each after the ones it calls, or "". `l3`:
  the object runs on an L3 device (`L3_OF_L3`)."""
  lost = "fwl_l4_lost(" in text
  chain = lost or "fwl_ip6_chain(" in text
  l3_of = lost or "fwl_l3_of(" in text
  if not (l3_of or chain):
    return ""
  walk = L3_OF_L3 if l3 else L3_OF
  return (DEFINES + (walk if l3_of else "") + (IP6_CHAIN if chain else "")
          + (L4_LOST if lost else ""))
