"""The link guard: what may leave by f-l7's packet socket.

`LAYER7_REDESIGN.md` § 2.6 and § 10. f-l7 sends a held flow's bytes as
whole frames on the link the flow was forwarded by (`fwl_l7_hop`),
through an `AF_PACKET` socket `fwd` makes and hands it. Such a socket
can send any frame on any interface: an ARP reply in the box's name, a
frame of any EtherType, to any MAC. f-l7 cannot change the socket's
mark (`SO_MARK` needs a capability, and `setsockopt` is off its seccomp
list), and fwd gives the socket two bits, `l7.mark` and `l7.link_mark`,
so every frame it ever sends carries both. This program, attached by
fwd at the tcx egress of every interface of the box (and of every one
that appears later), lets such a frame leave only as what f-l7 is for:

- untagged IPv4 or IPv6, to a unicast MAC;
- TCP or UDP (a held QUIC flow's datagrams), not a fragment;
- on the interface the flow's record names, with the record's MACs
  (the frame forwarding sent: the port's own as source, the next hop's
  as destination);
- of a flow conntrack holds for f-l7 (pending or allowed, guarded or
  not), by its own protocol's entry, or a RST of a TCP flow it denied
  (nothing of a denied UDP flow).

Where the record says the flow was handed to the kernel's forwarding
(`l7_abi.HOP_INGRESS`: the port the flow came in by, with the MACs its
segments arrived with), the frame is not sent out: it is turned into
that port's ingress (`bpf_redirect` with BPF_F_INGRESS), the link bit
taken off its mark, so the kernel receives it as it received the
flow's own segments and forwards it the same way, by its input
interface (`ip rule iif`), through netfilter's conntrack and NAT. Only
on a port in `l7_abi.INJECT_MAP` (a zone port, which fwd writes with
the mode its XDP runs in); elsewhere it is refused (`no_inject`), and
f-l7 sends it by the raw socket. Native XDP does not run on a
redirected frame. Generic XDP does, and its park would hold the bytes
again: into such a port the frame goes sealed, the 16 bytes of
`l7_abi.SEAL_MAP` appended after its IP packet (where an Ethernet
trailer is, which IP never reads), and the zone's program lets a frame
ending in the seal by, the seal cut off (`l7park.SEALED_HELPER`). No
seal written: refused (`no_inject`) too.

An endpoints zone's park (a Kubernetes node's pods) records the way in
the same way, the pod's veth flagged `HOP_INGRESS`
(`l7park.tc_records_links`). There the port is admitted not by
`l7_abi.INJECT_MAP` but by the address maps the zone's source check
reads (`fwl_ep_addr4`, `fwl_ep_addr6`, which fwd writes when it attaches
a pod): the frame's source must be the pod behind that very veth, as
the source check would have it. The zone's program lets the frame by
before everything, by `l7.mark` (`l7park.INJECTED_HELPER`), which no
frame from a pod can carry: a veth clears the mark of what crosses
from the pod's namespace. No seal is needed.

Anything else is dropped, counted in the park's tally (`link_refused`)
and kept as the last refusal (`fwl_l7_refusal`), which fwd logs and
records as a drop event.

**The terminate pin** (`proxy to`, LAYER7_REDESIGN.md § 12). A TCP
segment with `l7.mark` alone, from a socket that is not a raw one (a
forwarded packet has none), is one of
a terminated connection's legs: the client leg f-l7 accepted, or the
onward leg fwd connected for it (f/l7/broker.h). It goes on only where
conntrack holds its tuple as TERMINATE, either way round (the onward
leg forward, the client leg reversed), and refreshes that entry;
anything else is refused (`not_terminated`). fwd connects every leg to
its flow's own destination and f-l7 opens no IP socket, but f-l7 could
still disconnect a handed socket (`connect` with AF_UNSPEC) and connect
it elsewhere from the client's address: this is where that stops. fwd
attaches the guard wherever a bundle terminates flows, with or without
a packet socket.

A frame with neither (every other packet, the raw sockets' included)
goes on to whatever else the port runs (`TCX_NEXT`), untouched.
"""
from __future__ import annotations

from fwl import l7_abi
from fwl import l7park

SOURCE = "fwl_l7_guard.bpf.c"
OBJECT = "fwl_l7_guard.bpf.o"
PROGRAM = "fwl_l7_link_guard"

REFUSAL_DECL = f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_l7_refusal);
}} {l7_abi.REFUSAL_MAP} SEC(".maps");
"""

PROGRAM_C = """\
#define FWL_TCX_NEXT (-1)
#define FWL_TC_ACT_SHOT 2
#define FWL_ETH_P_IP 0x0800
#define FWL_ETH_P_IPV6 0x86DD

// What a refused frame is kept as: everything parsed of it so far.
struct fwl_l7_seen {
  __u8 eth[14];
  __u8 family;
  __u8 tcp_flags;
  __u8 proto;
  struct fwl_l7_tuple t;
};

static __always_inline int fwl_l7_refuse(struct __sk_buff *skb,
                                         const struct fwl_l7_seen *s,
                                         __u32 reason) {
  __u32 k = FWL_L7_ST_LINK_REFUSED;
  __u64 *c = bpf_map_lookup_elem(&fwl_l7_stats, &k);
  if (c) *c += 1;
  __u32 z = 0;
  struct fwl_l7_refusal *r = bpf_map_lookup_elem(&fwl_l7_refusal, &z);
  if (r) {
    r->ts_ns = bpf_ktime_get_ns();
    r->ifindex = skb->ifindex;
    r->reason = reason;
    r->ethertype = ((__u16)s->eth[12] << 8) | s->eth[13];
    r->family = s->family;
    r->pad = 0;
    __builtin_memcpy(r->dmac, s->eth, 6);
    __builtin_memcpy(r->smac, s->eth + 6, 6);
    __builtin_memcpy(r->saddr, s->t.saddr, 16);
    __builtin_memcpy(r->daddr, s->t.daddr, 16);
    r->sport = s->t.sport;
    r->dport = s->t.dport;
    r->pad2 = 0;
  }
  return FWL_TC_ACT_SHOT;
}

static __always_inline int fwl_l7_same_mac(const __u8 *a, const __u8 *b) {
  __u8 d = 0;
#pragma unroll
  for (int i = 0; i < 6; i++) d |= a[i] ^ b[i];
  return d == 0;
}

// The terminate pin: a TCP segment of a socket with f-l7's mark (not a
// raw socket's), which goes on only where conntrack holds its tuple as
// TERMINATE, forward (the onward leg) or reversed (the client leg); the
// entry is refreshed, so a connection the box keeps sending on keeps
// it. Read at the network header, on a link of any kind.
static __always_inline int fwl_l7_term_pin(struct __sk_buff *skb) {
  // No socket: a forwarded packet (f-l7's frame the kernel forwards
  // from the port it entered, the tc companion's RSTs), which a leg of
  // a terminated connection never is: a TCP socket's segment always
  // has its socket (full, request or TIME_WAIT).
  struct bpf_sock *sk = skb->sk;
  if (!sk) return FWL_TCX_NEXT;
  sk = bpf_sk_fullsock(sk);
  // A raw socket's (SOCK_RAW): a held flow's re-injected segment or
  // f-l7's RST, which the park's own entries vouch for.
  if (sk && sk->type == 3) return FWL_TCX_NEXT;
  struct fwl_l7_seen s = {};
  struct fwl_conn_value *v, *r;
  __u16 ports[2];
  if (skb->protocol == bpf_htons(FWL_ETH_P_IP)) {
    struct iphdr ip;
    if (bpf_skb_load_bytes_relative(skb, 0, &ip, sizeof(ip),
                                    BPF_HDR_START_NET))
      return FWL_TCX_NEXT;
    if (ip.protocol != IPPROTO_TCP || ip.ihl < 5) return FWL_TCX_NEXT;
    if (bpf_skb_load_bytes_relative(skb, (__u32)ip.ihl << 2, ports, 4,
                                    BPF_HDR_START_NET))
      return FWL_TCX_NEXT;
    s.family = 4;
    s.proto = IPPROTO_TCP;
    s.t.saddr[0] = ip.saddr;
    s.t.daddr[0] = ip.daddr;
    struct fwl_conn_key ck = {
      .src_addr = ip.saddr, .dst_addr = ip.daddr,
      .src_port = bpf_ntohs(ports[0]), .dst_port = bpf_ntohs(ports[1]),
      .proto = IPPROTO_TCP,
    };
    v = bpf_map_lookup_elem(&conntrack, &ck);
    struct fwl_conn_key rk = {
      .src_addr = ip.daddr, .dst_addr = ip.saddr,
      .src_port = bpf_ntohs(ports[1]), .dst_port = bpf_ntohs(ports[0]),
      .proto = IPPROTO_TCP,
    };
    r = bpf_map_lookup_elem(&conntrack, &rk);
  } else if (skb->protocol == bpf_htons(FWL_ETH_P_IPV6)) {
    struct ipv6hdr ip6;
    if (bpf_skb_load_bytes_relative(skb, 0, &ip6, sizeof(ip6),
                                    BPF_HDR_START_NET))
      return FWL_TCX_NEXT;
    if (ip6.nexthdr != IPPROTO_TCP) return FWL_TCX_NEXT;
    if (bpf_skb_load_bytes_relative(skb, sizeof(ip6), ports, 4,
                                    BPF_HDR_START_NET))
      return FWL_TCX_NEXT;
    s.family = 6;
    s.proto = IPPROTO_TCP;
    __builtin_memcpy(s.t.saddr, &ip6.saddr, 16);
    __builtin_memcpy(s.t.daddr, &ip6.daddr, 16);
    struct fwl_conn_key6 ck6 = {
      .src_port = bpf_ntohs(ports[0]), .dst_port = bpf_ntohs(ports[1]),
      .proto = IPPROTO_TCP,
    };
    __builtin_memcpy(ck6.src_addr, &ip6.saddr, 16);
    __builtin_memcpy(ck6.dst_addr, &ip6.daddr, 16);
    v = bpf_map_lookup_elem(&conntrack6, &ck6);
    struct fwl_conn_key6 rk6 = {
      .src_port = bpf_ntohs(ports[1]), .dst_port = bpf_ntohs(ports[0]),
      .proto = IPPROTO_TCP,
    };
    __builtin_memcpy(rk6.src_addr, &ip6.daddr, 16);
    __builtin_memcpy(rk6.dst_addr, &ip6.saddr, 16);
    r = bpf_map_lookup_elem(&conntrack6, &rk6);
  } else {
    return FWL_TCX_NEXT;
  }
  if (v && v->l7_state == FWL_L7_TERMINATE) {
    v->last_seen_ns = bpf_ktime_get_ns();
    return FWL_TCX_NEXT;
  }
  if (r && r->l7_state == FWL_L7_TERMINATE) {
    r->last_seen_ns = bpf_ktime_get_ns();
    return FWL_TCX_NEXT;
  }
  s.t.sport = bpf_ntohs(ports[0]);
  s.t.dport = bpf_ntohs(ports[1]);
  s.t.family = s.family;
  return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NOT_TERMINATED);
}

#ifdef FWL_L7_GUARD_EP
// Whether `port` is the veth of the pod the frame is from, by the
// address maps an endpoints zone's source check reads.
static __always_inline int fwl_l7_ep_port(const struct fwl_l7_seen *s,
                                          __u32 port) {
  struct fwl_ep_addr *ep;
  if (s->family == 4) {
    __be32 k4 = s->t.saddr[0];
    ep = bpf_map_lookup_elem(&fwl_ep_addr4, &k4);
  } else {
    struct fwl_ep_key6 k6;
    __builtin_memcpy(k6.addr, s->t.saddr, 16);
    ep = bpf_map_lookup_elem(&fwl_ep_addr6, &k6);
  }
  return ep && ep->ifindex == port;
}
#endif

// tcx (Linux 6.6), where fwd attaches it before every other program.
SEC("tcx/egress")
int fwl_l7_link_guard(struct __sk_buff *skb) {
  // Most packets carry no mark at all: nothing to look up for them.
  if (!skb->mark) return FWL_TCX_NEXT;
  __u32 k = FWL_L7_CFG_MARK;
  __u64 *mark = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
  k = FWL_L7_CFG_LINK_MARK;
  __u64 *link = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
  if (!mark || !*mark) return FWL_TCX_NEXT;
  __u32 own = (__u32)*mark;
  __u32 want = own | (link ? (__u32)*link : 0);
  if (!link || !*link || (skb->mark & want) != want) {
    // Not from f-l7's packet socket: a terminated connection's leg, or
    // nothing of f-l7's.
    if ((skb->mark & own) == own) return fwl_l7_term_pin(skb);
    return FWL_TCX_NEXT;
  }
  // A frame from f-l7's packet socket.
  struct fwl_l7_seen s = {};
  if (bpf_skb_load_bytes(skb, 0, s.eth, 14))
    return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NOT_IP);
  __u16 proto = ((__u16)s.eth[12] << 8) | s.eth[13];
  if (skb->vlan_present ||
      (proto != FWL_ETH_P_IP && proto != FWL_ETH_P_IPV6))
    return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NOT_IP);
  if (s.eth[0] & 1)
    return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_GROUP_DESTINATION);
  // l4: where the TCP or UDP header starts; end: where the IP packet
  // ends, as its header says.
  __u32 l4, end;
  if (proto == FWL_ETH_P_IP) {
    struct iphdr ip;
    s.family = 4;
    if (bpf_skb_load_bytes(skb, 14, &ip, sizeof(ip)))
      return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NOT_TCP);
    s.t.saddr[0] = ip.saddr;
    s.t.daddr[0] = ip.daddr;
    if (ip.version != 4 || ip.ihl < 5 ||
        (ip.protocol != IPPROTO_TCP && ip.protocol != IPPROTO_UDP) ||
        (bpf_ntohs(ip.frag_off) & 0x3FFF))
      return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NOT_TCP);
    s.proto = ip.protocol;
    l4 = 14 + ((__u32)ip.ihl << 2);
    end = 14 + bpf_ntohs(ip.tot_len);
  } else {
    struct ipv6hdr ip6;
    s.family = 6;
    if (bpf_skb_load_bytes(skb, 14, &ip6, sizeof(ip6)))
      return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NOT_TCP);
    __builtin_memcpy(s.t.saddr, &ip6.saddr, 16);
    __builtin_memcpy(s.t.daddr, &ip6.daddr, 16);
    // f-l7 sends the fixed header and TCP or UDP, never extension
    // headers.
    if (ip6.version != 6 ||
        (ip6.nexthdr != IPPROTO_TCP && ip6.nexthdr != IPPROTO_UDP))
      return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NOT_TCP);
    s.proto = ip6.nexthdr;
    l4 = 14 + sizeof(ip6);
    end = l4 + bpf_ntohs(ip6.payload_len);
  }
  // A TCP header to its flags; a UDP header whole. A datagram has no
  // flags, so nothing of a denied UDP flow goes on.
  __u8 th[14] = {};
  if (s.proto == IPPROTO_TCP ? bpf_skb_load_bytes(skb, l4, th, 14)
                             : bpf_skb_load_bytes(skb, l4, th, 8))
    return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NOT_TCP);
  s.t.sport = ((__u16)th[0] << 8) | th[1];
  s.t.dport = ((__u16)th[2] << 8) | th[3];
  s.t.family = s.family;
  s.tcp_flags = th[13];
  struct fwl_l7_hop *hop = bpf_map_lookup_elem(&fwl_l7_hop, &s.t);
  if (!hop || (hop->ifindex & ~FWL_L7_HOP_INGRESS) != skb->ifindex)
    return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NO_LINK);
  __u32 ingress = hop->ifindex & FWL_L7_HOP_INGRESS;
  if (!fwl_l7_same_mac(hop->dmac, s.eth) ||
      !fwl_l7_same_mac(hop->smac, s.eth + 6))
    return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_OTHER_MACS);
  struct fwl_conn_value *v;
  if (s.family == 4) {
    struct fwl_conn_key ck = {
      .src_addr = s.t.saddr[0], .dst_addr = s.t.daddr[0],
      .src_port = s.t.sport, .dst_port = s.t.dport, .proto = s.proto,
    };
    v = bpf_map_lookup_elem(&conntrack, &ck);
  } else {
    struct fwl_conn_key6 ck6 = {
      .src_port = s.t.sport, .dst_port = s.t.dport, .proto = s.proto,
    };
    __builtin_memcpy(ck6.src_addr, s.t.saddr, 16);
    __builtin_memcpy(ck6.dst_addr, s.t.daddr, 16);
    v = bpf_map_lookup_elem(&conntrack6, &ck6);
  }
  if (!v || v->l7_state == FWL_L7_NONE ||
      (v->l7_state == FWL_L7_DENY && !(s.tcp_flags & 0x04)))
    return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NOT_HELD);
  if (!ingress) return FWL_TCX_NEXT;
  // A flow the kernel forwards: the frame enters the port the flow's
  // segments came in by, as they did, and is routed as they were (its
  // input interface, netfilter's conntrack and NAT). Only on a zone
  // port fwd wrote. Native XDP does not run on a redirected frame;
  // generic XDP does, and would hold it again, so into such a port it
  // goes with the seal after its IP packet, which the zone's program
  // knows it by and cuts off (`fwl_l7_sealed`). It goes on with the
  // link bit taken off, so that where forwarding sends it, this
  // program lets it pass as it does a raw socket's packet.
  __u32 port = skb->ifindex;
  __u8 *mode = bpf_map_lookup_elem(&fwl_l7_inject, &port);
#ifdef FWL_L7_GUARD_EP
  // A pod's veth: the frame's source is the pod behind it. Its zone's
  // program lets it by on the mark it keeps (`fwl_l7_injected`).
  if (!mode) {
    if (!fwl_l7_ep_port(&s, port))
      return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NO_INJECT);
    skb->mark &= ~(__u32)*link;
    return bpf_redirect(port, BPF_F_INGRESS);
  }
#endif
  if (!mode) return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NO_INJECT);
  if (*mode == FWL_L7_INJECT_GENERIC) {
    // Always the current seal; the zone's program also takes the one
    // fwd replaced last, for a frame still queued when it was replaced.
    __u32 z = FWL_L7_SEAL_CURRENT;
    struct fwl_l7_seal *seal = bpf_map_lookup_elem(&fwl_l7_seal, &z);
    if (!seal || !(seal->w[0] | seal->w[1]))
      return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NO_INJECT);
    // After the IP packet, in place of any padding the frame had; a
    // frame shorter than its IP header says is not grown.
    struct fwl_l7_seal copy = *seal;
    if (end > skb->len ||
        bpf_skb_change_tail(skb, end + FWL_L7_SEAL_SIZE, 0) ||
        bpf_skb_store_bytes(skb, end, &copy, sizeof(copy), 0))
      return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NO_INJECT);
  } else if (*mode != FWL_L7_INJECT_NATIVE) {
    return fwl_l7_refuse(skb, &s, FWL_L7_REFUSE_NO_INJECT);
  }
  skb->mark &= ~(__u32)*link;
  return bpf_redirect(port, BPF_F_INGRESS);
}
"""


def decls(pin, ep_addr: str = "") -> str:
  """The maps, each as the zone objects declare it (`pin` is the
  emitter's `_maybe_pin`). `ep_addr`: the endpoint address maps'
  declaration, for a bundle whose endpoints zones record links
  (`l7park.tc_links`), which turns on the veth check."""
  blocks = [
    pin(l7park.CFG_DECL), pin(l7park.STATS_DECL), pin(l7park.HOP_DECL),
    pin(l7park.INJECT_DECL), pin(l7park.SEAL_DECL), pin(REFUSAL_DECL)]
  if ep_addr:
    blocks = ["#define FWL_L7_GUARD_EP 1\n", pin(ep_addr)] + blocks
  return "\n".join(blocks)


def manifest() -> dict:
  """The manifest's `l7.link_guard` (`fwl compile` sets `object` to None
  where it did not compile)."""
  return {"source": SOURCE, "object": OBJECT, "program": PROGRAM}
