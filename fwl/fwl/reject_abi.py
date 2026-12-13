"""The `reject` action: what it answers with, and the C that builds
the answer (docs/FWL_V04_SPEC.md § Reject).

`reject` drops the packet as `drop` does and tells its sender so: a
TCP segment is answered with a RST, a UDP datagram with an ICMP port
unreachable, anything else with an ICMP "communication
administratively prohibited"; for IPv6 the same with ICMPv6. The
answer is built in the frame that was refused and sent back out of the
port it came in by (`XDP_TX`).

A firewall that answers is one that can be made to answer somebody
else: a packet with a forged source turns its answer on the forged
address. So an object answers at most `RATE` packets a second, and
nothing at all that is not from one host to one host. Past the rate,
and for every such packet, `reject` is `drop`.

This module is the one statement of the rules: `answer` is what the
interpreter models with, `C_HELPERS` what the emitter writes, and
`fwl/tests/unit/test_reject.py` holds the two to each other.
"""
from __future__ import annotations

import ipaddress
from typing import Any

# Answers a second, an object. The Linux default for ICMP errors is
# 1000 a second for the whole host; a tenth of that, since every one
# of these is addressed by whoever sent the packet.
RATE = 100

# What a `reject` rule's C returns: no XDP action. The object's entry
# turns it into the answer (`WRAPPER_TEMPLATE`), after the verdict
# counter and the drop record have seen the packet as it arrived.
RETURN = "FWL_REJECT"
RETURN_VALUE = 100

# The suffix of an entry program's body once the wrapper stands in its
# place.
BODY_SUFFIX = "_rj"

# ICMP "destination unreachable" and the two codes used; ICMPv6's.
ICMP_UNREACHABLE = 3
ICMP_PORT = 3
ICMP_ADMIN = 13
ICMP6_UNREACHABLE = 1
ICMP6_ADMIN = 1
ICMP6_PORT = 4
# The one ICMP message of each family that is answered: an echo
# request. An error is never answered with an error (RFC 1122
# § 3.2.2), and neither is a reply, a redirect or neighbour discovery.
ICMP_ECHO = 8
ICMP6_ECHO = 128

# The TCP flags of the two RSTs (RFC 9293 § 3.10.7.1): to a segment
# with ACK, a bare RST whose sequence number is the acknowledged one;
# to one without, RST and ACK, acknowledging what the segment held.
TCP_RST = 0x04
TCP_RST_ACK = 0x14

C_DECL_TEMPLATE = """\
// FWL reject (docs/FWL_V04_SPEC.md, Reject). fwl/fwl/reject_abi.py is
// the one statement of what is answered and how.
#define FWL_REJECT_RATE {rate}

struct fwl_reject_window {{
  __u64 start_ns;
  __u32 count;
  __u32 pad;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_reject_window);
}} {name} SEC(".maps");
"""

# Not a format string: `FWL_REJECT_MAP` is replaced with the map's name.
C_HELPERS = """\
// Whether this second has an answer left; takes it.
static __always_inline int fwl_reject_budget(void) {
  __u32 k = 0;
  struct fwl_reject_window *w = bpf_map_lookup_elem(&FWL_REJECT_MAP, &k);
  if (!w) return 0;
  __u64 now = bpf_ktime_get_ns();
  if (now - w->start_ns >= 1000000000ull) {
    w->start_ns = now;
    w->count = 0;
  }
  if (w->count >= FWL_REJECT_RATE) return 0;
  __sync_fetch_and_add(&w->count, 1);
  return 1;
}

// The sum of `words` 16-bit words at `p`, for a checksum.
static __always_inline __u32 fwl_reject_sum(void *p, void *data_end,
                                            int words) {
  __u32 sum = 0;
  __u16 *w = p;
  for (int i = 0; i < words; i++) {
    if ((void *)(w + i + 1) > data_end) break;
    sum += w[i];
  }
  return sum;
}

static __always_inline __u16 fwl_reject_fold(__u32 sum) {
  sum = (sum & 0xFFFF) + (sum >> 16);
  sum = (sum & 0xFFFF) + (sum >> 16);
  return (__u16)~sum;
}

// The answer goes back to the station the frame came from.
static __always_inline void fwl_reject_turn(struct ethhdr *eth) {
  __u8 mac[6];
  __builtin_memcpy(mac, eth->h_dest, 6);
  __builtin_memcpy(eth->h_dest, eth->h_source, 6);
  __builtin_memcpy(eth->h_source, mac, 6);
}

// An IPv4 address no single host has: 0.0.0.0/8, and 224.0.0.0 up
// (multicast, the reserved block, the limited broadcast).
static __always_inline int fwl_reject_no_host4(__be32 addr) {
  __u32 top = bpf_ntohl(addr) >> 24;
  return top == 0 || top >= 224;
}

// The frame as `want` bytes; 0 when it is.
static __always_inline int fwl_reject_cut(struct xdp_md *ctx, __u32 want) {
  __u32 have = (__u32)(ctx->data_end - ctx->data);
  if (have == want) return 0;
  return bpf_xdp_adjust_tail(ctx, (int)want - (int)have);
}

// `head` more bytes in front of the frame, with the Ethernet header
// (and one VLAN tag: `l3_off` 18) moved to the new front; 0 when done.
static __always_inline int fwl_reject_room(struct xdp_md *ctx, __u32 l3_off,
                                           int head) {
  if (bpf_xdp_adjust_head(ctx, -head)) return -1;
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  if (data + head + 18 > data_end) return -1;
  __builtin_memcpy(data, data + head, 14);
  if (l3_off == 18)
    __builtin_memcpy(data + 14, data + head + 14, 4);
  return 0;
}

static __always_inline int fwl_reject4(struct xdp_md *ctx, __u32 l3_off) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct iphdr *ip = data + l3_off;
  if ((void *)(ip + 1) > data_end) return XDP_DROP;
  // With options the transport header is somewhere else, and a later
  // fragment has none: neither is answered.
  if (ip->ihl != 5 || (ip->frag_off & bpf_htons(0x1FFF))) return XDP_DROP;
  __be32 src = ip->saddr, dst = ip->daddr;
  if (fwl_reject_no_host4(src) || fwl_reject_no_host4(dst))
    return XDP_DROP;
  __u32 tot = bpf_ntohs(ip->tot_len);
  if (ip->protocol == IPPROTO_TCP) {
    struct tcphdr *t = (void *)(ip + 1);
    if ((void *)(t + 1) > data_end) return XDP_DROP;
    // A RST is never answered with a RST.
    if (t->rst) return XDP_DROP;
    __u32 hl = t->doff * 4;
    if (hl < 20 || tot < 20 + hl) return XDP_DROP;
    __be16 sport = t->source, dport = t->dest;
    __be32 seq = 0, ack = 0;
    __u8 flags = 0x04;
    if (t->ack) {
      seq = t->ack_seq;
    } else {
      ack = bpf_htonl(bpf_ntohl(t->seq) + (tot - 20 - hl) +
                      (t->syn ? 1 : 0) + (t->fin ? 1 : 0));
      flags = 0x14;
    }
    if (!fwl_reject_budget()) return XDP_DROP;
    if (fwl_reject_cut(ctx, l3_off + 40)) return XDP_DROP;
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    ip = data + l3_off;
    t = (void *)(ip + 1);
    if ((void *)(eth + 1) > data_end || (void *)(t + 1) > data_end)
      return XDP_DROP;
    fwl_reject_turn(eth);
    __builtin_memset(ip, 0, sizeof(*ip));
    ip->version = 4;
    ip->ihl = 5;
    ip->tot_len = bpf_htons(40);
    ip->frag_off = bpf_htons(0x4000);
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->saddr = dst;
    ip->daddr = src;
    ip->check = fwl_reject_fold(fwl_reject_sum(ip, data_end, 10));
    __builtin_memset(t, 0, sizeof(*t));
    t->source = dport;
    t->dest = sport;
    t->seq = seq;
    t->ack_seq = ack;
    ((__u8 *)t)[12] = 0x50;
    ((__u8 *)t)[13] = flags;
    __u32 sum = fwl_reject_sum(&ip->saddr, data_end, 4) +
                bpf_htons(IPPROTO_TCP) + bpf_htons(20) +
                fwl_reject_sum(t, data_end, 10);
    t->check = fwl_reject_fold(sum);
    return XDP_TX;
  }
  __u8 code = 13;
  if (ip->protocol == IPPROTO_UDP) {
    code = 3;
  } else if (ip->protocol == IPPROTO_ICMP) {
    // Only an echo request: never an error, a reply or a redirect.
    __u8 *type = (void *)(ip + 1);
    if ((void *)(type + 1) > data_end || *type != 8) return XDP_DROP;
  }
  // The error quotes the IP header and the eight bytes behind it.
  if (tot < 28 || data + l3_off + 28 > data_end) return XDP_DROP;
  if (!fwl_reject_budget()) return XDP_DROP;
  if (fwl_reject_room(ctx, l3_off, 28)) return XDP_DROP;
  if (fwl_reject_cut(ctx, l3_off + 56)) return XDP_DROP;
  data = (void *)(long)ctx->data;
  data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  ip = data + l3_off;
  __u8 *icmp = (void *)(ip + 1);
  if ((void *)(eth + 1) > data_end || (void *)(icmp + 36) > data_end)
    return XDP_DROP;
  fwl_reject_turn(eth);
  __builtin_memset(ip, 0, sizeof(*ip) + 8);
  ip->version = 4;
  ip->ihl = 5;
  ip->tot_len = bpf_htons(56);
  ip->ttl = 64;
  ip->protocol = IPPROTO_ICMP;
  ip->saddr = dst;
  ip->daddr = src;
  ip->check = fwl_reject_fold(fwl_reject_sum(ip, data_end, 10));
  icmp[0] = 3;
  icmp[1] = code;
  *(__u16 *)(icmp + 2) = fwl_reject_fold(fwl_reject_sum(icmp, data_end, 18));
  return XDP_TX;
}

static __always_inline int fwl_reject6(struct xdp_md *ctx, __u32 l3_off) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ipv6hdr *ip6 = data + l3_off;
  if ((void *)(ip6 + 1) > data_end) return XDP_DROP;
  struct in6_addr src = ip6->saddr, dst = ip6->daddr;
  __u32 from[4];
  __builtin_memcpy(from, &src, sizeof(from));
  // Not to a group (neighbour discovery among it), not from one, and
  // not from the unspecified address.
  if (((__u8 *)&src)[0] == 0xFF || ((__u8 *)&dst)[0] == 0xFF)
    return XDP_DROP;
  if (!(from[0] | from[1] | from[2] | from[3])) return XDP_DROP;
  __u32 plen = bpf_ntohs(ip6->payload_len);
  __u8 nh = ip6->nexthdr;
  // Behind an extension header the transport header is somewhere else,
  // and a fragment's datagram is its first fragment's to be answered
  // by: neither is answered, as IPv4 with options is not.
  if (nh == 0 || nh == 43 || nh == 44 || nh == 60) return XDP_DROP;
  if (nh == IPPROTO_TCP) {
    struct tcphdr *t = (void *)(ip6 + 1);
    if ((void *)(t + 1) > data_end) return XDP_DROP;
    if (t->rst) return XDP_DROP;
    __u32 hl = t->doff * 4;
    if (hl < 20 || plen < hl) return XDP_DROP;
    __be16 sport = t->source, dport = t->dest;
    __be32 seq = 0, ack = 0;
    __u8 flags = 0x04;
    if (t->ack) {
      seq = t->ack_seq;
    } else {
      ack = bpf_htonl(bpf_ntohl(t->seq) + (plen - hl) +
                      (t->syn ? 1 : 0) + (t->fin ? 1 : 0));
      flags = 0x14;
    }
    if (!fwl_reject_budget()) return XDP_DROP;
    if (fwl_reject_cut(ctx, l3_off + 60)) return XDP_DROP;
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    ip6 = data + l3_off;
    t = (void *)(ip6 + 1);
    if ((void *)(eth + 1) > data_end || (void *)(t + 1) > data_end)
      return XDP_DROP;
    fwl_reject_turn(eth);
    __builtin_memset(ip6, 0, 8);
    ip6->version = 6;
    ip6->payload_len = bpf_htons(20);
    ip6->nexthdr = IPPROTO_TCP;
    ip6->hop_limit = 64;
    ip6->saddr = dst;
    ip6->daddr = src;
    __builtin_memset(t, 0, sizeof(*t));
    t->source = dport;
    t->dest = sport;
    t->seq = seq;
    t->ack_seq = ack;
    ((__u8 *)t)[12] = 0x50;
    ((__u8 *)t)[13] = flags;
    __u32 sum = fwl_reject_sum(&ip6->saddr, data_end, 16) +
                bpf_htons(IPPROTO_TCP) + bpf_htons(20) +
                fwl_reject_sum(t, data_end, 10);
    t->check = fwl_reject_fold(sum);
    return XDP_TX;
  }
  __u8 code = 1;
  if (nh == IPPROTO_UDP) {
    code = 4;
  } else if (nh == IPPROTO_ICMPV6) {
    // Only an echo request: never an error, and never what neighbour
    // discovery or a multicast listener says.
    __u8 *type = (void *)(ip6 + 1);
    if ((void *)(type + 1) > data_end || *type != 128) return XDP_DROP;
  }
  // The error quotes the IPv6 header and the eight bytes behind it.
  if (plen < 8 || data + l3_off + 48 > data_end) return XDP_DROP;
  if (!fwl_reject_budget()) return XDP_DROP;
  if (fwl_reject_room(ctx, l3_off, 48)) return XDP_DROP;
  if (fwl_reject_cut(ctx, l3_off + 96)) return XDP_DROP;
  data = (void *)(long)ctx->data;
  data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  ip6 = data + l3_off;
  __u8 *icmp = (void *)(ip6 + 1);
  if ((void *)(eth + 1) > data_end || (void *)(icmp + 56) > data_end)
    return XDP_DROP;
  fwl_reject_turn(eth);
  __builtin_memset(ip6, 0, 8);
  ip6->version = 6;
  ip6->payload_len = bpf_htons(56);
  ip6->nexthdr = IPPROTO_ICMPV6;
  ip6->hop_limit = 64;
  ip6->saddr = dst;
  ip6->daddr = src;
  __builtin_memset(icmp, 0, 8);
  icmp[0] = 1;
  icmp[1] = code;
  __u32 sum = fwl_reject_sum(&ip6->saddr, data_end, 16) +
              bpf_htons(IPPROTO_ICMPV6) + bpf_htons(56) +
              fwl_reject_sum(icmp, data_end, 28);
  *(__u16 *)(icmp + 2) = fwl_reject_fold(sum);
  return XDP_TX;
}

// Answer the packet a `reject` refused, in its own frame, and send the
// answer back out of the port it came in by. XDP_DROP when it is not a
// packet from one host to one host, or the second's answers are spent,
// and for a frame behind two tags or an 802.1ad tag, which the rules
// read through (parse_through.py) and this answers no more than IPv4
// options or an IPv6 extension header.
static __noinline int fwl_reject(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return XDP_DROP;
  // A frame sent to every station, or to a group of them.
  if (eth->h_dest[0] & 1) return XDP_DROP;
  __u32 l3_off = sizeof(*eth);
  __be16 proto = eth->h_proto;
  if (proto == bpf_htons(0x8100)) {
    __be16 *tag = (void *)(eth + 1);
    if ((void *)(tag + 2) > data_end) return XDP_DROP;
    proto = tag[1];
    l3_off = sizeof(*eth) + 4;
  }
  if (proto == bpf_htons(ETH_P_IP)) return fwl_reject4(ctx, l3_off);
  if (proto == bpf_htons(ETH_P_IPV6)) return fwl_reject6(ctx, l3_off);
  return XDP_DROP;
}
"""

WRAPPER_TEMPLATE = """\
SEC("xdp")
int {entry}(struct xdp_md *ctx) {{
  int r = {entry}{suffix}(ctx);
  if (r == {ret}) r = fwl_reject(ctx);
  return r;
}}
"""


def c_decl(name: str, rate: int | None = None) -> str:
  """The declarations of an object that rejects, its window `name`."""
  return C_DECL_TEMPLATE.format(name=name,
                                rate=RATE if rate is None else rate)


def helpers(name: str) -> str:
  """The helpers of an object whose window is `name`."""
  return C_HELPERS.replace("FWL_REJECT_MAP", name)


def wrapper(entry: str) -> str:
  """The program that stands where `entry` stood and answers what its
  body rejected."""
  return WRAPPER_TEMPLATE.format(entry=entry, suffix=BODY_SUFFIX,
                                 ret=RETURN)


def _no_host4(text: str) -> bool:
  """Whether an IPv4 address is one no single host has."""
  top = int(ipaddress.IPv4Address(text)) >> 24
  return top == 0 or top >= 224


def answer(packet: dict[str, Any]) -> dict[str, Any] | None:
  """The answer to a rejected `packet`, as the fields a case asserts
  (`expected.output_packet`) and the BPF oracle decodes off the frame;
  None for a packet that is not answered.

  `packet` is a decoded frame (`pkt.py`): `ether_type`, `proto`, the
  addresses and ports, the TCP flags, `icmp_type` / `icmp6_type`, and
  what makes it a fragment, one with IP options or IPv6 extension
  headers, or one behind stacked tags (each as the decoder spells it,
  underscored, or as a builder does).
  """
  if int(str(packet.get("eth_dst", "00"))[:2] or "0", 16) & 1:
    return None
  # Two tags, or an 802.1ad one: the rules read through them, the
  # answer is not built behind them.
  if packet.get("_stacked"):
    return None
  proto = packet.get("proto")
  if packet.get("ether_type") == 0x86DD:
    src, dst = packet.get("src_ip6"), packet.get("dst_ip6")
    if src is None or dst is None:
      return None
    s, d = ipaddress.IPv6Address(src), ipaddress.IPv6Address(dst)
    if s.is_multicast or d.is_multicast or s.is_unspecified:
      return None
    if (packet.get("frag_id") is not None
        or packet.get("_frag_id") is not None or packet.get("_ext6")):
      return None
    out: dict[str, Any] = {"src_ip6": str(d), "dst_ip6": str(s),
                           "hop_limit": 64}
    if proto == "tcp":
      return _answer_tcp(packet, out)
    if proto in ("icmp6", "icmpv6") and \
        packet.get("icmp6_type") != ICMP6_ECHO:
      return None
    out["icmp6_type"] = ICMP6_UNREACHABLE
    out["icmp6_code"] = ICMP6_PORT if proto == "udp" else ICMP6_ADMIN
    return _answer_inner(packet, out, str(s), str(d), "6")
  src, dst = packet.get("src_ip"), packet.get("dst_ip")
  if src is None or dst is None:
    return None
  if _no_host4(src) or _no_host4(dst):
    return None
  if (packet.get("frag_offset") or packet.get("_frag_offset")
      or packet.get("ihl", packet.get("_ihl", 5)) != 5):
    return None
  out = {"src_ip": dst, "dst_ip": src, "ttl": 64}
  if proto == "tcp":
    return _answer_tcp(packet, out)
  if proto == "icmp" and packet.get("icmp_type") != ICMP_ECHO:
    return None
  out["icmp_type"] = ICMP_UNREACHABLE
  out["icmp_code"] = ICMP_PORT if proto == "udp" else ICMP_ADMIN
  return _answer_inner(packet, out, src, dst)


def _answer_tcp(packet: dict[str, Any],
                out: dict[str, Any]) -> dict[str, Any] | None:
  """The RST to a TCP segment: none to a RST."""
  if packet.get("rst", False):
    return None
  out["src_port"] = packet.get("dst_port")
  out["dst_port"] = packet.get("src_port")
  out["tcp_flags"] = "rst" if packet.get("ack", False) else "rst,ack"
  return out


def _answer_inner(packet: dict[str, Any], out: dict[str, Any], src: str,
                  dst: str, family: str = "") -> dict[str, Any]:
  """An ICMP error's quotation of the packet it answers; `family` is
  "6" for the names an IPv6 quotation is decoded under."""
  out[f"inner_src_ip{family}"] = src
  out[f"inner_dst_ip{family}"] = dst
  if packet.get("proto") in ("tcp", "udp"):
    out["inner_src_port"] = packet.get("src_port")
    out["inner_dst_port"] = packet.get("dst_port")
  return out
