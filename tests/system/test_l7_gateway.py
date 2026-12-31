#!/usr/bin/env python3
"""Layer 7 filtering end to end: a real fwd, a real f-l7, a gateway.

LAYER7_PHASE1.md milestone 4. The compiler's oracles hold the park's
BPF to its model packet by packet, and the C++ tests hold f-l7's state
machine to its fakes; this holds the whole path. A policy with Layer 7
rules is compiled with the in-tree fwl, a real `fwd` loads it onto a
masquerading gateway between a client namespace and a server namespace
and hands the park to a real `f-l7`, which runs as `nobody` with no
capability at all. Real clients (curl, Python's ssl, raw TCP) talk to
real servers through it.

  client 10.0.0.2 fd00:a::2 --cl0==lan0-- box --wan0==sv0-- server
         10.0.1.2                   (masquerade)        203.0.113.2
                                         |              fd00:b::2
                                         |              192.0.2.10
                                         +--wan1==sv1-- isp2
                                         |              198.51.100.2
                                         |              192.0.2.10
                                         +--dmz0==dz0-- dmz 10.0.2.5

The second uplink (wan1, 198.51.100.1) is used by the box's policy
route `from 198.51.100.1 lookup 100`; 192.0.2.10 is one internet host
behind both providers, so the server that answers says which uplink a
connection left by. dmz is the server a port forward reaches.

Scenarios, each with its control (`--only` picks):

  sni       curl over TLS: an allowed name gets its answer, a denied one
            fails at once with a RST, and no server socket is left
            established; a drop event names the rule and the name.
  http      the same by Host, with curl over HTTP.
  shapes    a hello in 1, 2 and 10 segments, in 2 and 3 records, and
            3,000 bytes past it in the same write: the server gets every
            byte, in order (SHA-256 of what was sent and what arrived).
  compare   what the server received of re-injected segments, field by
            field, against what the client sent (prototypes/l7-park
            pktcmp.py): the translation, TTL one less, the rest equal.
  ipv6      routed IPv6, allow and deny.
  tracker   the egress tracker sees f-l7's re-injected segments marked
            and leaves them alone.
  attack    prototypes/l7-park's evasion client, four attacks, 40 times
            each: the server never receives the denied name.
  loss      10% loss, reordering and duplication on the client's link
            and 10% loss after the box: every connection completes, and
            the guard answers retransmissions of the decided bytes.
  fastopen  TCP Fast Open with curl (the client's namespace sends data
            in its SYN): the box's tc companion takes the data off the
            SYN, the client sends it again, and it is held and decided;
            no SYN with data reaches the server.
  failmode  f-l7 stopped (closed): a held flow's data does not reach
            the server, and both ends are reset at once (the tc
            companion), so clients fail at once and no server socket is
            left established; f-l7 back: flows decided again at once;
            killed with a flow pending, restarted, the flow completes on
            its retransmission.
  bypass    a zone with `l7_unavailable = bypass` forwards uninspected
            while f-l7 is stopped.
  status    what fwd says of f-l7: `show l7`, the flows with their
            names and their rules by file and line, a pattern, and the
            switch refused while holding.
  caps      the per-source cap refuses at once with RSTs; the deadline
            decides a hello that never ends.
  tobox     a connection to the box itself (a TLS server on its LAN
            address, 443) is not held, whatever its name: it reaches the
            box's server, the park counts it `local`, and no flow is
            listed for it; through the box the same name is denied.
  multiwan  two uplinks: the second network leaves by the second uplink
            (a source policy route on its translated address), allowed
            and denied by name; what that provider's server got is what
            the client sent, translated once, field for field. Then by
            an input-interface rule (`ip rule iif lan0`), which the
            box's own output never finds: f-l7 sends the held bytes as
            frames on the link the flow was forwarded by. HTTP/3 both
            ways too, its held Initials on that link (with aioquic).
  portfwd   a port forward on each uplink to the DMZ server, names
            judged on it: the client's address kept, a deny's RSTs from
            the public address to the client and from the client to the
            DMZ server, the reply by the uplink it came in by.
  hairpin   the LAN reaches the forward by the public address (NAT
            reflection), decided by name; and the DMZ reaches its own
            segment's forward by the public address (a destination and
            a source NAT on one connection, the reply undone through
            both), decided by name; both mappings listed by fwd; and
            the hairpin as `set forward ... hairpin` writes it (the
            source NAT to the public address and a redirect for the
            server's answer to it, not the subnet), the box's own
            connections to the server's port answered to the box, with
            its controls (without that rule, no answer; the earlier
            shape took the box's own answers).
  ipv6route IPv6 by the XDP redirect both ways: routed (curl works, the
            hop limit one less on every segment), decided by name.
  kernelfwd the kernel forwards (`allow`), netfilter masquerades out of
            each uplink, and `ip rule iif lan0` picks the second: held
            connections' bytes, f-l7's frames entering the LAN port,
            leave by that uplink translated as the rest, IPv4 and IPv6,
            field for field; a deny's RST reaches the server the same
            way. HTTP/3 the same: the held Initials enter the LAN port
            and leave by the uplink the rule chose, masqueraded (with
            aioquic). A LAN host sending the frame f-l7 sends, bare or
            with a guessed seal, is held and denied; with the seal read
            from its pin (the control) it is let by. `--lan-generic`
            runs the LAN port in generic XDP, where f-l7's frames enter
            sealed.
  synflood  20,000 spoofed SYNs beside real clients: a pending entry
            each, nothing for f-l7, whose memory does not move.
  capflood  connections held from six clients: the per-source cap, then
            the global cap, refuse at once; a real client is refused
            while the global cap is full and decided once it frees;
            f-l7's memory at a cap of 300, twice.
  restart   f-l7 killed after it released a held head: the next one
            resets the connection at once (closed) or forwards it
            (bypass), not at the deadline.
  tables    table entries written at runtime reach f-l7 without a
            reload: a name allowed only to the sources of a table is
            denied, allowed from the next connection once the client is
            added (`table add`), and denied again once it is taken out
            (`table del`); a name table only f-l7 reads takes writes the
            same way.
  records   `l7_names = all`: an allowed name is a flow record (fwd's
            `flows`, hook `l7`, the rule and the name), and f-l7 bounds
            how many a second a zone makes (`--names-per-s`).
  dnsobs    phase 1b: the clients' DNS observed on the uplink (keyed by
            client, behind the masquerade): client A refused the address
            it resolved a blocked name to, by any name it sends there
            (an ECH outer name too), and client B, which did not resolve
            it, not; the answer's TTL; IPv6 end to end; `table list`;
            the same list denying a name in the clear by its SNI.
  boxdns    the box answers its LAN's DNS itself (a real dnsmasq on the
            LAN addresses, forwarding to the server's resolver) and
            `box_resolver = true` learns its answers on the way out (the
            egress tracker): client A refused the address it resolved a
            blocked name to through the box, IPv4 and IPv6, an ECH outer
            name too; client B, which did not, not; a forwarded answer
            (B asking the server itself) learns nothing; the answer's
            TTL; `table list`; `show verdict`'s interpreter given fd's
            listing as `state.dns` (A's ECH connection dropped by its
            DNS, B's not). Skipped without /usr/sbin/dnsmasq.
  proxy     `proxy to` (LAYER7_REDESIGN.md § 12), with a real HAProxy
            (Debian's, from a container's root file system, run in the
            DMZ's namespace; `--haproxy-rootfs`): a port handed whole
            to it and one by name, HAProxy reading the PROXY v2
            header's client address, original destination and name
            (`fc_pp_authority`); a Host the rules drop reset, a Host
            they allow connected onward from the client's own address;
            IPv4 and IPv6 clients; the box's own service on a
            terminated port untouched; the client leg's TIME_WAIT
            reused in a connection loop (sk_lookup's TW_SYN path) and
            the onward leg's destroyed where the server sends no
            timestamps; f-l7 stopped: SYNs dropped, held connections
            reset; restarted: served again; a socket with f-l7's mark
            from a client's address pointed at another destination is
            refused at the egress (the link guard's terminate pin).
            Skipped without a root file system with HAProxy in it.
  proxymasq `proxy to` below the LAN's masquerade, the typical IPv4 home
            gateway: HAProxy reads the client's own address (the flow
            is terminated before the rewrite, no NAT mapping made); an
            allowed flow on a terminated port leaves from the
            masquerade's address with its reply key held in fwd's NAT
            table; a port nothing terminates is masqueraded as before;
            IPv6 in the same block leaves from the client's address;
            200 connections, none lost. With a datapath tail after
            the last rule by name (a table rules write), a name HAProxy
            does not take is decided by the tail's pick, kept at the
            masquerade: onward, then reset once the tail drops it.
  proxies   Envoy (the official image's root file system,
            `--envoy-rootfs`) and Squid (Debian's, `--squid-rootfs`) in
            the DMZ, by name on one port: each reads the client's
            address, the original destination and the name (Envoy's
            listener filter into its metadata and its original-
            destination cluster; Squid's `proxy_protocol::>h`), IPv4 and
            IPv6, Envoy over TLS too. Each skipped without its root.
  transparent `proxy to` an upstream in `mode = transparent`, to a proxy
            that reads no PROXY header (tests/system/l7/peer_echo.py,
            which says the peer it sees): one in the DMZ (its default
            route the box, its replies caught by the leg's TERMINATE
            entry at the DMZ's companion) and one on the box itself
            (its replies caught by the reply rule, `iif lo from <it>
            sport <port>`), IPv4 and IPv6; each sees the client's own
            address and port, by port and by name (a Host); a proxy on
            the clients' own segment is refused by fwd (a reset and a
            drop); the LAN's direct connections to the DMZ proxy's port,
            the box's own to the box's proxy and an unproxied port are
            untouched; connections over two source ports again and
            again, none lost; the reply rules leave with the policy and
            with fwd. Then both IPv4 proxies below the LAN's masquerade
            (the server with no route to the LAN): each still sees the
            client's own address and port, by port and by name, with
            no NAT mapping; an unproxied port leaves by the
            masquerade's address; none of 20 connections lost.
  reload   reloads while connections open: fwd swaps between two
            bundles twenty times (`load bundle`) while clients open TLS
            connections on eight threads, an allowed name on six and a
            denied one on two, each hello in two segments. The two
            bundles drop the same names and forward an allowed one by
            the same entry, but one decides it by a datapath tail and
            the other by f-l7's reading: before f-l7 decided a copy by
            the ruleset its program was compiled with, a copy of the new
            program that came before the handoff met the old ruleset,
            which read the missing pick as a deny and reset the
            connection (kind_l7's L13). No allowed connection ends
            other than answered, no denied one is answered, and f-l7
            decided some by a ruleset not in force (the window was
            met). Then the same with f-l7 not taking a reload's ruleset
            ahead (`--no-offers-ahead`, as an f-l7 from before): the
            new programs' copies wait for the handoff, and none is
            reset either.
  decided   connections f-l7 allowed, held open across a reload that
            moves the rules that allowed them (four to each of two names
            on an echo server, pinging every 200 ms): a rule added above
            theirs, one taken out above theirs, one name's own rule
            taken out while the other's forwards the same way, and one
            name's rule taken out where it was the only one forwarding
            its way (the kernel's, beside the other's XDP redirect).
            Every connection is forwarded to the end the way it was
            allowed while some entry forwards that way, wherever it
            moved; none is where none does; and a denied connection that
            goes on sending after its RST (raw sockets, as attack.py's)
            never gets a segment to the server.
  quic      HTTP/3 through the same rules (LAYER7_REDESIGN.md § 4): an
            allowed name connects (aioquic's client, QUIC v1 and v2,
            IPv4 and IPv6, and curl --http3-only with its two-Initial
            post-quantum hello), a denied one does not and its hello
            never reaches the server; a second connection on an allowed
            tuple is decided for itself (the guard); a server's Retry;
            UDP to a held port that is not QUIC, decided with no name;
            handshake times against the box with no rule by name (no
            probe timeout added); f-l7 gone, a new flow held. Needs a
            Python with aioquic (`--quic-python`), else it is skipped.
  natmove   the XDP masquerade's ports (no rule by name): pairs of LAN
            clients on one source port to one server, the second of
            each moved to a port of the NAT's own; the first ended, its
            mapping is freed within 45 s (with `tcp_closed` 1 s), and
            the second's later segments keep the port it was moved to:
            none reset. Twice, the uplink's rules reading conntrack and
            reading none (only the de-NAT sees the server's FIN).
  orphan    a held connection's conntrack entry deleted before its hello
            (fwd's control socket, as the collector deletes it): its next
            segment makes a new masquerade anchor, and the park drops
            the hello as an orphan; the server never reads a refused
            one. The control: with the entry kept, it is reset.
  gwapi     Gateway API passthrough (`Cmd::kSetGateway`, as f-agent
            sends it) on the box's node ports, to the DMZ server, under
            steady TLS load from the client in both families and with
            connections held open: fwd restarted (SIGTERM with
            `on_stop: keep`, then SIGKILL; the routes sent again once it
            answers, as f-agent does) drops not one connection on the
            listener that stays, a held one carries bytes both ways
            throughout, a listener added while fwd was away is served
            and one taken out refuses; f-l7 restarted, the Gateway is
            served again. The gap and the longest a connection waited
            are said.
  proxyrestart `proxy to` HAProxy (`--haproxy-rootfs`) under steady load
            from the client, TLS by name to its `tls` frontend and HTTP
            in the clear to its `web` one, both families, connections
            held open (keep-alive requests in the clear): fwd restarted
            (SIGTERM with `on_stop: keep`, then SIGKILL) drops not one
            connection, new ones waiting for the next fwd's broker; a
            held one carries bytes both ways throughout; served again
            after. Killed, and the next fwd dying at each point of its
            handoff (`fwd --testing-die-at`, killed or exiting), the
            third one's handoff serves what queued, not one connection
            failing; with the third past the hold, what waited is
            reset. Stopped by SIGTERM with `on_stop: detach`, not one
            connection reaches the server around HAProxy, IPv4 or IPv6,
            a new one made while fwd is away connects to nothing, and
            it is served again after. The gap and the longest a
            connection waited are said.
  detach6  a new connection from the server to the client, which the
            policy drops, in both families, with fwd running, stopped
            by SIGTERM under `on_stop: detach`, started again and
            killed: refused every time. The stop lowers IPv6's
            all.forwarding with ip_forward and keeps what it was in
            /run/f/ipv6-forwarding; `default` and every interface's
            own `forwarding` (a dummy port with it off among them) are
            as they were throughout, and the next start puts `all`
            back.
  detach6conf  the zones' `ipv6` stance changed and `f-sysconf apply`
            run (`--f-sysconf`) while fwd is stopped under `on_stop:
            detach`: set to `off`, fwd's next start leaves
            all.forwarding at the configuration's 0 rather than the 1
            it kept; set to `off` and then `ra`, IPv6 is not forwarded
            (the dropped connection is refused in both families) until
            fwd is started again, which raises all.forwarding to 1.
  gwflood  held Gateway connections beside a flood of new ones
            (tests/system/l7/gw_flood.py, open loop, both families,
            from the client's seven addresses, to an echo backend in
            the DMZ; `--flood-rates`, `--flood-seconds`): at 1,000 new
            connections a second for 10 s, 99% of them answered, and
            every held connection's bytes echoed, none waiting 500 ms
            or more. f-l7 accepts, routes and relays them all on one
            thread, so a stall there is a stall here.
  gwflood_kind (only with --only) kind_gateway.py's own backend and
            gw_load.py unpaced (`--kind-threads`), as G11 and G12 run
            them, to tell the bench from the cluster.

Run as root; it puts itself in a network and mount namespace of its own
(nothing of the host's network, /run or bpffs is touched):
  sudo tests/system/test_l7_park.py --fwd build/fwd --f-l7 build/f-l7 \
      [--quic-python <a python with aioquic>] [--haproxy-rootfs <root>] \
      [--envoy-rootfs <root>] [--squid-rootfs <root>]
Exits 0 when every check passes, 1 otherwise, 77 when not root.
"""
import argparse
import ctypes
import errno
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PEERS = os.path.join(HERE, "l7", "l7_peers.py")
sys.path.insert(0, os.path.join(HERE, "l7"))
# pylint: disable=wrong-import-position
import churn  # noqa: E402
# fwd pins the park's tally here, by name (fd.yaml `pin_path`).
STATS_PIN = "/sys/fs/bpf/f/fwl_l7_stats"
PKTCMP = os.path.join(HERE, "l7", "pktcmp.py")
QUIC_PEER = os.path.join(HERE, "l7", "quic_peer.py")
DNS_PEER = os.path.join(HERE, "l7", "dns_peer.py")
ATTACK = os.path.join(HERE, "l7", "attack.py")
HELD = os.path.join(HERE, "l7", "held_peer.py")
# The evasion client's source: on no interface of the client's
# namespace, so its own stack never answers the server's segments.
ATTACK_SRC = "10.0.0.3"
XDP_PASS = os.path.join(HERE, "lib", "xdp_pass.bpf.c")

PASS = 0
FAIL = 0

# fd.yaml `l7.link_mark` as the bench sets it: the packet socket's
# second bit.
LINK_MARK = 0x20000000
SERVER4 = "203.0.113.2"
SERVER6 = "fd00:b::2"
MARK = 0x10000000
# The box's interfaces: the LAN, two uplinks and a DMZ.
BOX_DEVS = ("lan0", "wan0", "wan1", "dmz0")
# The second uplink: the box's address on it and its provider's.
WAN1 = "203.0.113.1"
WAN2 = "198.51.100.1"
ISP2 = "198.51.100.2"
# A host on the internet, reached through either provider.
INTERNET = "192.0.2.10"
# The client's second network, which leaves by the second uplink.
CLIENT_B = "10.0.1.2"
# The server a port forward reaches.
DMZ_SERVER = "10.0.2.5"
# The box's address on the DMZ.
DMZ_BOX = "10.0.2.1"
# Both on IPv6.
DMZ6_BOX = "fd00:c::1"
DMZ6_SERVER = "fd00:c::5"
# The client's addresses the cap flood comes from.
FLOOD_SOURCES = [f"10.0.0.{i}" for i in range(10, 16)]

POLICY = """\
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
masquerade if pkt.src_ip in [10.0.0.0/24]
drop if pkt.dst_port in [443, 4443, 8443] and tls.sni ends_with ".bad.example"
drop if pkt.dst_port == 80 and http.host ends_with ".bad.example"
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
allow if pkt.dst_ip6 in [fd00:b::/64]
redirect to wan

@xdp(wan)
allow if pkt.src_ip6 in [fd00:b::/64] and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
# IPv6 is `allow`ed to the kernel's forwarding here, and decided by
# f-l7 all the same; `ipv6route` sends it by the XDP redirect instead.
# The deny rules' index in the lan block, as drop events name them.
SNI_RULE = 1
HOST_RULE = 2
# The same box with no rule by name: what a held connection is timed
# against.
NOL7_POLICY = "".join(
    line for line in POLICY.splitlines(keepends=True)
    if "tls." not in line and "http." not in line)
assert "tls." not in NOL7_POLICY

# `bypass` needs one way forward after the L7 rules: IPv4 alone here.
# The box's own server on its LAN address, admitted after the rules by
# name; the masquerade leaves the LAN's own network alone.
TOBOX_POLICY = POLICY.replace(
    "masquerade if pkt.src_ip in [10.0.0.0/24]\n",
    "masquerade if pkt.src_ip in [10.0.0.0/24] and "
    "not pkt.dst_ip in [10.0.0.0/24]\n").replace(
        "allow if pkt.dst_ip6 in [fd00:b::/64]\n",
        "allow if pkt.dst_ip == 10.0.0.1\n"
        "allow if pkt.dst_ip6 in [fd00:b::/64]\n")
BOX4 = "10.0.0.1"

# A name allowed only to the sources of a table, a name table only
# f-l7 reads, and the names of allowed connections recorded.
TABLES_POLICY = """\
table trusted { kind = cidr4 max = 100 source = "@WORK@/trusted.txt" \
writable = true }
table blocked { kind = fqdn max = 100 source = "@WORK@/blocked.txt" \
writable = true }
zone lan = [lan0] { l7_names = all }
zone wan = [wan0]

@xdp(lan)
masquerade if pkt.src_ip in [10.0.0.0/24]
redirect to wan if pkt.dst_port == 443 and pkt.src_ip in trusted and \
tls.sni == "only.trusted.example"
drop if pkt.dst_port == 443 and tls.sni == "only.trusted.example"
drop if pkt.dst_port == 443 and tls.sni in blocked
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""

# Phase 1b: the clients' DNS observed on the uplink, keyed by client
# (FWL_V04_SPEC.md § DNS-observed tables, "On a gateway"), beside a
# rule by name on one list of names: the ECH fallback recipe
# (docs/howto/filter-by-name-with-ech.md).
DNS_POLICY = """\
table blocked_names { kind = fqdn max = 100 \
source = "@WORK@/blocked_names.txt" writable = true }
table resolved { kind = dns names = blocked_names max = 1024 ttl = 300 \
ttl_min = 1 }
table dns_servers { kind = cidr4 max = 16 \
source = "@WORK@/dns_servers.txt" writable = true }
table dns_servers6 { kind = cidr6 max = 16 \
source = "@WORK@/dns_servers6.txt" writable = true }
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
drop if ident(pkt.dst_ip, resolved) == 1
drop if ident(pkt.dst_ip6, resolved) == 1
allow if pkt.proto == udp and pkt.dst_port == 53 and \
pkt.dst_ip6 in dns_servers6 and conntrack(pkt).state in [new, established]
masquerade if pkt.src_ip in [10.0.0.0/24]
drop if pkt.dst_port == 443 and tls.sni in blocked_names
allow if pkt.dst_ip6 in [fd00:b::/64]
redirect to wan

@xdp(wan)
observe dns_responses into resolved if conntrack(pkt).state == \
established and (pkt.src_ip in dns_servers or pkt.src_ip6 in dns_servers6)
allow if pkt.src_ip6 in [fd00:b::/64] and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
# The LAN block reads conntrack on an IPv6 query, so it tracks the
# query and the uplink reads its response as established:
# a zone that reads no conntrack makes no entries (IPv4 has the
# masquerade's).
# The second client, on the client's own link, and its IPv6 address.
CLIENT_2 = FLOOD_SOURCES[0]
CLIENT6 = "fd00:a::2"
CLIENT6_2 = "fd00:a::10"
# What the resolver answers.
DNS_ANSWERS = {
    "www.blocked.example": [["A", INTERNET, 300], ["AAAA", SERVER6, 300]],
    "short.blocked.example": [["A", INTERNET, 2]],
    "www.ok.example": [["A", INTERNET, 300], ["AAAA", SERVER6, 300]],
}

# The same clients resolving through the box's own dnsmasq, its
# answers learned as they leave (`box_resolver = true`): no observe
# on the uplink, and no DNAT of the clients' port 53. The uplink admits
# the box's own upstream queries' answers to the box (the egress
# tracker made their entries) before it redirects the rest.
BOX_DNS_POLICY = """\
table blocked_names { kind = fqdn max = 100 \
source = "@WORK@/blocked_names.txt" writable = true }
table resolved { kind = dns names = blocked_names max = 1024 ttl = 300 \
ttl_min = 1 box_resolver = true }
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
drop if ident(pkt.dst_ip, resolved) == 1
drop if ident(pkt.dst_ip6, resolved) == 1
allow if pkt.dst_ip == 10.0.0.1
allow if pkt.dst_ip6 in [fd00:a::1/128]
masquerade if pkt.src_ip in [10.0.0.0/24]
drop if pkt.dst_port == 443 and tls.sni in blocked_names
allow if pkt.dst_ip6 in [fd00:b::/64]
redirect to wan

@xdp(wan)
allow if pkt.dst_ip == 203.0.113.1 and conntrack(pkt).state == established
allow if pkt.src_ip6 in [fd00:b::/64] and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
DNSMASQ = "/usr/sbin/dnsmasq"

BYPASS_POLICY = POLICY.replace(
    "zone lan = [lan0]", "zone lan = [lan0] { l7_unavailable = bypass }"
).replace("allow if pkt.dst_ip6 in [fd00:b::/64]\n", "")

# Two uplinks and a DMZ. The first network leaves as the first uplink,
# the second as the second, whose address a source policy route sends
# out by it; a port forward on each uplink reaches the DMZ server, and
# the LAN reaches it by the public address too (NAT reflection). Names
# are judged on the way out and on the forwards in.
COMPAT_POLICY = f"""\
zone lan = [lan0]
zone wan = [wan0, wan1]
zone dmz = [dmz0]

@xdp(lan)
dnat to {DMZ_SERVER}:443 if pkt.proto == tcp and pkt.dst_ip == {WAN1} and
  pkt.dst_port == 443
snat to {WAN2} if pkt.src_ip in [10.0.1.0/24]
snat to {WAN1} if pkt.src_ip in [10.0.0.0/24] and not pkt.dst_ip in [{WAN1}/32]
drop if pkt.dst_port in [443, 8443] and tls.sni ends_with ".bad.example"
drop if pkt.dst_port == 80 and http.host ends_with ".bad.example"
redirect to dmz if pkt.dst_ip == {WAN1}
redirect to wan

@xdp(wan)
redirect to lan if pkt.proto == tcp and pkt.src_port in [80, 443, 8443] and
  conntrack(pkt).state in [established, related] and not l7
redirect to lan if pkt.proto == udp and pkt.src_port == 443 and
  conntrack(pkt).state in [established, related] and not l7
dnat to {DMZ_SERVER}:443 if pkt.proto == tcp and pkt.dst_ip == {WAN1} and
  pkt.dst_port == 443
dnat to {DMZ_SERVER}:443 if pkt.proto == tcp and pkt.dst_ip == {WAN2} and
  pkt.dst_port == 443
drop if pkt.dst_port == 443 and tls.sni ends_with ".bad.example"
redirect to dmz if pkt.proto == tcp and pkt.dst_port == 443 and
  pkt.dst_ip in [{WAN1}/32, {WAN2}/32]
drop

@xdp(dmz)
redirect to lan if pkt.dst_ip in [10.0.0.0/16]
redirect to wan
"""

# The DMZ reaching its own segment's forward by the public address: the
# destination translated to the server and the source to the box's DMZ
# address, so the server answers through the box (FWL_V04_SPEC.md
# § NAT, "A port forward from its own segment"). Both rewrites come
# before the rule by name, as a park requires.
HAIRPIN_POLICY = COMPAT_POLICY.replace(
    """@xdp(dmz)
redirect to lan if pkt.dst_ip in [10.0.0.0/16]
""", f"""@xdp(dmz)
dnat to {DMZ_SERVER}:443 if pkt.proto == tcp and pkt.dst_ip == {WAN1} and
  pkt.dst_port == 443
snat to {DMZ_BOX} if pkt.proto == tcp and pkt.dst_ip == {WAN1} and
  pkt.dst_port == 443
drop if pkt.dst_port == 443 and tls.sni ends_with ".bad.example"
redirect to dmz if pkt.dst_ip in [{WAN1}/32, 10.0.2.0/24]
redirect to lan if pkt.dst_ip in [10.0.0.0/16]
""")
assert HAIRPIN_POLICY != COMPAT_POLICY

# The same, as `einheit-f set forward wan tcp 443 10.0.2.5:443 hairpin`
# and the console's "Also from inside" write it (src/policy/edit.cc,
# AddForward; tests/test_policy_edit.cc pins the text): the forward's
# guard on the public address, a redirect for the server's answer to
# the public address first (the de-NAT pass gives it back to the
# client), then a dnat, an snat to the public address and a redirect
# back into the DMZ. Nothing in it names the box's own DMZ address, so
# the box's own connections to the server are the box's: the block's
# rule for the box's own address (as a box's policy has one) takes
# their answers.
SET_FORWARD_HAIRPIN_POLICY = COMPAT_POLICY.replace(
    """@xdp(dmz)
redirect to lan if pkt.dst_ip in [10.0.0.0/16]
""", f"""@xdp(dmz)
# tcp/443 on {WAN1} from dmz itself -> {DMZ_SERVER}:443 (hairpin)
redirect to dmz if pkt.proto == tcp and pkt.src_ip == {DMZ_SERVER} and
  pkt.src_port == 443 and pkt.dst_ip == {WAN1}
dnat to {DMZ_SERVER}:443 if pkt.proto == tcp and pkt.dst_ip == {WAN1} and
  pkt.dst_port == 443
snat to {WAN1} if pkt.proto == tcp and pkt.dst_ip == {WAN1} and
  pkt.dst_port == 443
redirect to dmz if pkt.proto == tcp and pkt.dst_ip == {WAN1} and
  pkt.dst_port == 443
allow if pkt.dst_ip == {DMZ_BOX}
redirect to lan if pkt.dst_ip in [10.0.0.0/16]
""")
assert SET_FORWARD_HAIRPIN_POLICY != COMPAT_POLICY

# What `set forward ... hairpin` wrote before: the source NAT to the
# box's own DMZ address and the answer's rule on that address, which
# also took the answers to the box's own connections to the server's
# port. The control for the check that it no longer does.
EARLIER_HAIRPIN_POLICY = COMPAT_POLICY.replace(
    """@xdp(dmz)
redirect to lan if pkt.dst_ip in [10.0.0.0/16]
""", f"""@xdp(dmz)
dnat to {DMZ_SERVER}:443 if pkt.proto == tcp and pkt.dst_ip == {WAN1} and
  pkt.dst_port == 443
snat to {DMZ_BOX} if pkt.proto == tcp and pkt.dst_ip == {WAN1} and
  pkt.dst_port == 443
redirect to dmz if pkt.proto == tcp and pkt.dst_ip == {WAN1} and
  pkt.dst_port == 443
redirect to dmz if pkt.proto == tcp and pkt.src_ip == {DMZ_SERVER} and
  pkt.src_port == 443 and pkt.dst_ip == {DMZ_BOX}
allow if pkt.dst_ip == {DMZ_BOX}
redirect to lan if pkt.dst_ip in [10.0.0.0/16]
""")
assert EARLIER_HAIRPIN_POLICY != COMPAT_POLICY

# `proxy to` (LAYER7_REDESIGN.md § 12): HAProxy in the DMZ, a web
# frontend reading the PROXY v2 header and answering what it read, and a
# TLS one passing the connection on to the server. Routed, no
# masquerade (the first milestone refuses a rewrite above `proxy to`):
# the server routes the LAN back through the box.
HAPROXY_WEB = 8081
HAPROXY_TLS = 8444
PROXY_POLICY = f"""\
upstream web {{ address = {DMZ_SERVER} port = {HAPROXY_WEB} }}
upstream tls {{ address = {DMZ_SERVER} port = {HAPROXY_TLS} }}
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
drop if pkt.dst_port == 80 and http.host == "blocked.example"
redirect to wan if pkt.dst_port == 80 and http.host == "direct.example"
proxy to web if pkt.dst_port == 80
proxy to tls if pkt.dst_port == 443 and tls.sni ends_with ".proxied.example"
proxy to web if pkt.dst_port == 8443 and http.host == "proxied.example"
allow if pkt.dst_ip == 10.0.0.1
allow if pkt.dst_ip6 in [fd00:b::/64]
redirect to wan

@xdp(wan)
allow if pkt.dst_ip in [10.0.2.0/24]
allow if pkt.src_ip6 in [fd00:b::/64] and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
# The rule that drops a Host, as drop events name it.
PROXY_DROP_RULE = 0
# The typical IPv4 home gateway: the LAN masquerades in its XDP block,
# above the rules by name and `proxy to`. A terminated flow is taken
# before the rewrite, as the client sent it, so the proxy reads the
# client's own address; an allowed flow on a terminated port is
# connected onward from the masquerade's address, through no NAT
# mapping of the client's. The server has no route to the LAN here,
# only to the DMZ, whose HAProxy reaches it from its own address.
PROXY_MASQ_POLICY = f"""\
upstream web {{ address = {DMZ_SERVER} port = {HAPROXY_WEB} }}
upstream tls {{ address = {DMZ_SERVER} port = {HAPROXY_TLS} }}
zone lan = [lan0] {{ l7_names = all }}
zone wan = [wan0]

@xdp(lan)
allow if pkt.dst_ip == 10.0.0.1
masquerade if pkt.src_ip in [10.0.0.0/24]
drop if pkt.dst_port == 80 and http.host == "blocked.example"
redirect to wan if pkt.dst_port == 80 and http.host == "direct.example"
proxy to web if pkt.dst_port == 80
proxy to tls if pkt.dst_port == 443 and tls.sni ends_with ".proxied.example"
allow if pkt.dst_ip6 in [fd00:b::/64]
redirect to wan

@xdp(wan)
allow if pkt.dst_ip in [10.0.2.0/24]
allow if pkt.src_ip6 in [fd00:b::/64] and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
# Its drop rule's index in the lan block.
PROXY_MASQ_DROP_RULE = 2
# The same below the masquerade, with a datapath tail after the last
# rule by name: a table only rules write (no file f-l7 could read), of
# the destinations a client touched port 2323 on. A connection on a
# terminated port that HAProxy does not take is decided by the tail's
# pick, which the terminate step at the masquerade keeps for f-l7
# (FWL_V04_SPEC.md § Handing a connection to a proxy, "The datapath
# tail's pick is kept").
PROXY_MASQ_TAIL_POLICY = f"""\
upstream tls {{ address = {DMZ_SERVER} port = {HAPROXY_TLS} }}
table trapped {{ kind = ipv4 max = 1024 ttl = 3600 }}
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
allow if pkt.dst_ip == 10.0.0.1
remember pkt.dst_ip in trapped if pkt.proto == tcp and pkt.dst_port == 2323
masquerade if pkt.src_ip in [10.0.0.0/24]
proxy to tls if pkt.dst_port == 443 and tls.sni ends_with ".proxied.example"
drop if pkt.dst_ip in trapped
redirect to wan

@xdp(wan)
allow if pkt.dst_ip in [10.0.2.0/24]
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
HAPROXY_CFG = f"""\
global
  log stdout format raw local0
defaults
  log global
  timeout connect 5s
  timeout client 30s
  timeout server 30s
frontend web
  bind {DMZ_SERVER}:{HAPROXY_WEB} accept-proxy
  mode http
  log-format "web src=%[src] sport=%[src_port] dst=%[dst] dport=%[dst_port] \
authority=%[fc_pp_authority]"
  http-request return status 200 content-type text/plain lf-string \
"via=haproxy src=%[src] sport=%[src_port] dst=%[dst] dport=%[dst_port] \
authority=%[fc_pp_authority]\\n"
frontend tls
  bind {DMZ_SERVER}:{HAPROXY_TLS} accept-proxy
  mode tcp
  log-format "tls src=%[src] sport=%[src_port] dst=%[dst] dport=%[dst_port] \
authority=%[fc_pp_authority]"
  default_backend origin
backend origin
  mode tcp
  server s {SERVER4}:443
"""
# Envoy and Squid, as HAProxy is: each in the DMZ, each reading the PROXY
# v2 header's client address, original destination and name. Envoy's
# listener filter puts the name (PP2_TYPE_AUTHORITY, TLV 2) in the
# connection's metadata and its original-destination cluster connects
# to the destination the header carries; Squid, an accelerator by Host,
# logs the header's fields (`proxy_protocol::>h`). Both by name on one
# port, beside each other; the box's address on the DMZ is the only
# sender of a header Squid takes.
ENVOY_PORT = 10000
SQUID_PORT = 3128
# Squid's second port, which reads no header: the transparent scenario's
# real proxy, which knows the client only as the connection's peer.
SQUID_PLAIN_PORT = 3130
PROXY_CONF_POLICY = f"""\
upstream envoy {{ address = {DMZ_SERVER} port = {ENVOY_PORT} }}
upstream squid {{ address = {DMZ_SERVER} port = {SQUID_PORT} }}
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
proxy to envoy if pkt.dst_port == 80 and http.host ends_with ".envoy.example"
proxy to squid if pkt.dst_port == 80 and http.host ends_with ".squid.example"
proxy to envoy if pkt.dst_port == 443 and tls.sni ends_with ".envoy.example"
allow if pkt.dst_ip == 10.0.0.1
allow if pkt.dst_ip6 in [fd00:b::/64]
redirect to wan

@xdp(wan)
allow if pkt.dst_ip in [10.0.2.0/24]
allow if pkt.src_ip6 in [fd00:b::/64] and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
ENVOY_CFG = f"""\
admin:
  address: {{socket_address: {{address: 127.0.0.1, port_value: 9901}}}}
static_resources:
  listeners:
  - name: pp
    address:
      socket_address: {{address: {DMZ_SERVER}, port_value: {ENVOY_PORT}}}
    listener_filters:
    - name: envoy.filters.listener.proxy_protocol
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.filters.listener.\
proxy_protocol.v3.ProxyProtocol
        rules:
        - tlv_type: 2
          on_tlv_present: {{key: authority, metadata_namespace: f}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.tcp_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.\
tcp_proxy.v3.TcpProxy
          stat_prefix: pp
          cluster: original
          access_log:
          - name: envoy.access_loggers.file
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.access_loggers.\
file.v3.FileAccessLog
              path: /tmp/envoy-access.log
              log_format:
                text_format_source:
                  inline_string: "envoy \
src=%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT% \
sport=%DOWNSTREAM_REMOTE_PORT% dst=%DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT% \
dport=%DOWNSTREAM_LOCAL_PORT% authority=%DYNAMIC_METADATA(f:authority)% \
upstream=%UPSTREAM_HOST%\\n"
  clusters:
  - name: original
    type: ORIGINAL_DST
    lb_policy: CLUSTER_PROVIDED
    connect_timeout: 5s
"""
SQUID_CFG = f"""\
http_port {DMZ_SERVER}:{SQUID_PORT} require-proxy-header accel vhost
http_port {DMZ_SERVER}:{SQUID_PLAIN_PORT} accel vhost
acl box src {DMZ_BOX}/32
proxy_protocol_access allow box
proxy_protocol_access deny all
http_access allow all
always_direct allow all
cache deny all
logformat pp squid src=%>a sport=%>p dst=%>la dport=%>lp \
authority=%proxy_protocol::>h{{2}} host=%{{Host}}>h status=%>Hs
access_log stdio:/tmp/squid-access.log pp
cache_log /tmp/squid-cache.log
pid_filename /tmp/squid.pid
coredump_dir /tmp
"""
PROXY_LOOP = os.path.join(HERE, "l7", "proxy_loop.py")
# `mode = transparent`: proxies that read no PROXY header and say the
# peer they see, in the DMZ and on the box itself; one on the clients'
# own segment, which fwd refuses (it would answer the client directly),
# and one behind the second uplink, which is no zone's (no companion
# there to send its replies up). Each rule selects its upstream's
# family.
PEER_ECHO = os.path.join(HERE, "l7", "peer_echo.py")
TP_DMZ_PORT = 8090
TP_BOX_PORT = 8091
BOX6 = "fd00:a::1"
TRANSPARENT_POLICY = f"""\
upstream dmz4 {{ address = {DMZ_SERVER} port = {TP_DMZ_PORT} \
mode = transparent }}
upstream dmz6 {{ address = {DMZ6_SERVER} port = {TP_DMZ_PORT} \
mode = transparent }}
upstream box4 {{ address = {BOX4} port = {TP_BOX_PORT} mode = transparent }}
upstream box6 {{ address = {BOX6} port = {TP_BOX_PORT} mode = transparent }}
upstream near {{ address = 10.0.0.2 port = 8092 mode = transparent }}
upstream far {{ address = {ISP2} port = 8093 mode = transparent }}
upstream sq4 {{ address = {DMZ_SERVER} port = {SQUID_PLAIN_PORT} \
mode = transparent }}
zone lan = [lan0]
zone wan = [wan0]
zone dmz = [dmz0]

@xdp(lan)
proxy to dmz4 if pkt.dst_port == 80 and pkt.src_ip in [10.0.0.0/24]
proxy to dmz6 if pkt.dst_port == 80 and pkt.src_ip6 in [fd00:a::/64]
proxy to box4 if pkt.dst_port == 81 and pkt.src_ip in [10.0.0.0/24]
proxy to box6 if pkt.dst_port == 81 and pkt.src_ip6 in [fd00:a::/64]
proxy to near if pkt.dst_port == 82 and pkt.src_ip in [10.0.0.0/24]
proxy to far if pkt.dst_port == 83 and pkt.src_ip in [10.0.0.0/24]
proxy to dmz4 if pkt.dst_port == 8080 and pkt.src_ip in [10.0.0.0/24] and \
http.host == "t.example"
proxy to sq4 if pkt.dst_port == 85 and pkt.src_ip in [10.0.0.0/24]
allow if pkt.dst_ip == {BOX4}
allow if pkt.dst_ip in [10.0.2.0/24]
allow if pkt.dst_ip6 in [fd00:b::/64, fd00:c::/64]
redirect to wan

@xdp(wan)
allow if pkt.dst_ip in [10.0.0.0/24, 10.0.2.0/24]
allow if pkt.dst_ip6 in [fd00:a::/64]
drop

@xdp(dmz)
allow if pkt.dst_ip in [10.0.0.0/24]
allow if pkt.dst_ip6 in [fd00:a::/64]
allow if pkt.dst_ip == {SERVER4} and pkt.proto == tcp and pkt.dst_port == 80
drop
"""
# The rule handing port 82 to the proxy on the clients' segment.
TP_NEAR_RULE = 4
# The same proxies below the LAN's masquerade (the typical IPv4 home
# gateway): a terminated flow is taken before the rewrite, so each proxy
# sees the client's own address; what no rule hands a proxy leaves by
# the masquerade's address. The server has no route to the LAN here.
TRANSPARENT_MASQ_POLICY = f"""\
upstream dmz4 {{ address = {DMZ_SERVER} port = {TP_DMZ_PORT} \
mode = transparent }}
upstream box4 {{ address = {BOX4} port = {TP_BOX_PORT} mode = transparent }}
zone lan = [lan0]
zone wan = [wan0]
zone dmz = [dmz0]

@xdp(lan)
allow if pkt.dst_ip == {BOX4}
allow if pkt.dst_ip in [10.0.2.0/24]
masquerade if pkt.src_ip in [10.0.0.0/24]
proxy to dmz4 if pkt.dst_port == 80 and pkt.src_ip in [10.0.0.0/24]
proxy to box4 if pkt.dst_port == 81 and pkt.src_ip in [10.0.0.0/24]
proxy to dmz4 if pkt.dst_port == 8080 and pkt.src_ip in [10.0.0.0/24] and \
http.host == "t.example"
allow if pkt.dst_ip6 in [fd00:b::/64]
redirect to wan

@xdp(wan)
allow if pkt.dst_ip in [10.0.2.0/24]
allow if pkt.src_ip6 in [fd00:b::/64] and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop

@xdp(dmz)
allow if pkt.dst_ip in [10.0.0.0/24]
drop
"""
# A socket as fwd makes an onward leg (transparent, f-l7's mark, bound
# to a client's address) connected where no terminated flow goes:
# prints "timeout", "connected" or the error.
PINNED_LEG = """\
import socket, sys
src, dst = sys.argv[1], sys.argv[2]
port, mark = int(sys.argv[3]), int(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_IP, 19, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
s.bind((src, 45999))
s.settimeout(2)
try:
  s.connect((dst, port))
  print("connected")
except socket.timeout:
  print("timeout")
except OSError as e:
  print(type(e).__name__, e)
"""

# IPv6 by the XDP redirect, both ways, rather than the kernel's
# forwarding: routed by the FIB (the hop limit one less, the next hop's
# MACs), held and decided as IPv4 is.
IPV6_ROUTE_POLICY = POLICY.replace(
    "allow if pkt.dst_ip6 in [fd00:b::/64]\n", "").replace(
        "allow if pkt.src_ip6 in [fd00:b::/64] and "
        "conntrack(pkt).state == established\n",
        "redirect to lan if pkt.src_ip6 in [fd00:b::/64]\n")


def check(name, ok, detail=""):
  """Counts and prints one assertion."""
  global PASS, FAIL
  if ok:
    PASS += 1
    print(f"  ok   {name}")
  else:
    FAIL += 1
    print(f"  FAIL {name}{(': ' + str(detail)) if detail else ''}")
  return ok


def sh(cmd, check_rc=False, **kw):
  """Runs a command line, its output captured."""
  r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True,
                     text=True, **kw)
  if check_rc and r.returncode != 0:
    raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
  return r


class Ns:
  """A network namespace of a process that sleeps: commands run in it
  through nsenter."""

  def __init__(self, name):
    self.name = name
    self.proc = subprocess.Popen(["unshare", "-n", "sleep", "infinity"])
    time.sleep(0.05)

  def argv(self, argv):
    """`argv` as run in the namespace."""
    return ["nsenter", "-t", str(self.proc.pid), "-n", "--"] + list(argv)

  def run(self, cmd, **kw):
    """Runs a shell line in the namespace."""
    return sh(self.argv(["sh", "-c", cmd]), **kw)

  def popen(self, argv, **kw):
    """Starts `argv` in the namespace."""
    return subprocess.Popen(self.argv(argv), **kw)

  def close(self):
    """Ends the namespace."""
    self.proc.kill()
    self.proc.wait()


class Bench:
  """The gateway: this process's namespace is the box."""

  def __init__(self, args):
    self.args = args
    self.work = tempfile.mkdtemp(prefix="f-l7-park-")
    os.chmod(self.work, 0o755)
    self.client = None
    self.server = None
    self.isp2 = None
    self.dmz = None
    self.peer_srvs = []
    self.quic_srvs = []
    self.quic_log = None
    self.isp2_quic_log = None
    self.isp2_quic_addrs = set()
    self.fwd = None
    self.l7 = None
    self.srv = None
    self.bundle = None
    self.pin = "/sys/fs/bpf"
    self.sock = f"ipc://{self.work}/fd.sock"
    self.stats = "/run/f-l7/stats.json"

  # --- the namespaces ---------------------------------------------------

  def up(self):
    """Private /run and bpffs, the two peers, the veths, the server."""
    sh("mount -t tmpfs tmpfs /run", check_rc=True)
    # This namespace's interfaces, where fwd and the kernel's own
    # helpers look for them.
    sh("mount -t sysfs sysfs /sys", check_rc=True)
    sh("mount -t bpf bpf /sys/fs/bpf", check_rc=True)
    os.makedirs("/run/f", mode=0o755)
    os.makedirs("/run/f-l7", mode=0o755)
    os.chown("/run/f-l7", 65534, 65534)
    sh("ip link set lo up")
    for knob in ("net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"):
      with open(f"/proc/sys/{knob}", "w", encoding="ascii") as f:
        f.write("1\n")
    self.client = Ns("client")
    self.server = Ns("server")
    self.isp2 = Ns("isp2")
    self.dmz = Ns("dmz")
    self.xdp_o = os.path.join(self.work, "xdp_pass.bpf.o")
    arch = os.uname().machine
    sh(["clang", "-O2", "-target", "bpf", f"-I/usr/include/{arch}-linux-gnu",
        "-c", XDP_PASS, "-o", self.xdp_o], check_rc=True)
    self.link(self.client, "lan0", "cl0", ("10.0.0.1", "10.0.0.2"),
              ("fd00:a::1", "fd00:a::2"), no_native=self.args.lan_generic)
    self.link(self.server, "wan0", "sv0", ("203.0.113.1", "203.0.113.2"),
              ("fd00:b::1", "fd00:b::2"))
    # The second uplink, its own provider behind it, and the DMZ a port
    # forward reaches.
    self.link(self.isp2, "wan1", "sv1", (WAN2, ISP2))
    self.link(self.dmz, "dmz0", "dz0", (DMZ_BOX, DMZ_SERVER),
              (DMZ6_BOX, DMZ6_SERVER))
    # The client's second network, which leaves by the second uplink,
    # and the addresses the cap flood comes from.
    sh("ip addr add 10.0.1.1/24 dev lan0")
    mac_cl = json.loads(self.client.run("ip -j link show cl0").stdout)[0][
        "address"]
    for addr in [CLIENT_B] + FLOOD_SOURCES:
      prefix = "24" if addr == CLIENT_B else "32"
      self.client.run(f"ip addr add {addr}/{prefix} dev cl0", check_rc=True)
      sh(f"ip neigh replace {addr} lladdr {mac_cl} dev lan0")
    # One server address on the internet, reached through both
    # providers: which one answers says which uplink a connection left
    # by, and its log the source it came from.
    for ns in (self.server, self.isp2):
      ns.run(f"ip addr add {INTERNET}/32 dev lo", check_rc=True)
    # Multi-WAN: the internet by the first uplink, and by the second
    # for what leaves with the second uplink's address (a source policy
    # route).
    sh(f"ip route add 192.0.2.0/24 via {SERVER4} dev wan0", check_rc=True)
    sh(f"ip route add default via {ISP2} dev wan1 table 100", check_rc=True)
    sh(f"ip rule add from {WAN2} lookup 100 pref 100", check_rc=True)
    cert = os.path.join(self.work, "cert.pem")
    key = os.path.join(self.work, "key.pem")
    sh(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj",
        "/CN=f-l7-test", "-keyout", key, "-out", cert], check_rc=True)
    self.srv_log = os.path.join(self.work, "server.jsonl")
    self.srv = self.server.popen(
        [sys.executable, PEERS, "server", cert, key, self.srv_log],
        stdout=subprocess.PIPE, text=True)
    self.srv.stdout.readline()
    self.isp2_log = os.path.join(self.work, "isp2.jsonl")
    self.dmz_log = os.path.join(self.work, "dmz.jsonl")
    for ns, log in ((self.isp2, self.isp2_log), (self.dmz, self.dmz_log)):
      p = ns.popen([sys.executable, PEERS, "server", cert, key, log],
                   stdout=subprocess.PIPE, text=True)
      p.stdout.readline()
      self.peer_srvs.append(p)

  def link(self, ns, here, there, v4, v6=None, no_native=False):
    """A veth from the box (`here`) into `ns` (`there`), addressed, the
    peer's default route through the box, neighbours resolved.
    `no_native`: `here` refuses native XDP (fewer receive queues than
    its peer has transmit queues, as a virtio_net port without enough
    queue pairs), so fwd runs its program in generic XDP."""
    a4, b4 = v4
    if no_native:
      # The peer's queue counts come from the first half's attributes.
      sh(f"ip link add {here} numrxqueues 1 numtxqueues 2 type veth peer "
         f"name {there} numtxqueues 2", check_rc=True)
    else:
      sh(f"ip link add {here} type veth peer name {there}", check_rc=True)
    sh(f"ip link set {there} netns {ns.proc.pid}", check_rc=True)
    sh(f"ip addr add {a4}/24 dev {here}")
    sh(f"ip link set {here} up")
    cmd = (f"ip link set lo up; ip addr add {b4}/24 dev {there}; "
           f"ip link set {there} up; ip route add default via {a4}")
    if v6:
      a6, b6 = v6
      sh(f"ip addr add {a6}/64 dev {here} nodad")
      cmd += (f"; ip addr add {b6}/64 dev {there} nodad; "
              f"ip -6 route add default via {a6}")
    ns.run(cmd, check_rc=True)
    # A veth leaves the TCP checksum to the "hardware" (CHECKSUM_
    # PARTIAL), which a frame redirected by XDP never gets: the peers
    # compute their own, as a NIC would, and send wire-sized segments.
    ns.run(f"ethtool -K {there} tx off tso off gso off", check_rc=True)
    sh(f"ethtool -K {here} tx off tso off gso off")
    # A redirect into a veth is delivered only where the peer runs XDP
    # of its own.
    ns.run(f"ip link set {there} xdpdrv obj {self.xdp_o} sec xdp",
           check_rc=True)
    mac_here = json.loads(sh(f"ip -j link show {here}").stdout)[0][
        "address"]
    mac_there = json.loads(ns.run(f"ip -j link show {there}").stdout)[0][
        "address"]
    sh(f"ip neigh replace {b4} lladdr {mac_there} dev {here}")
    ns.run(f"ip neigh replace {a4} lladdr {mac_here} dev {there}")
    if v6:
      sh(f"ip neigh replace {b6} lladdr {mac_there} dev {here}")
      ns.run(f"ip neigh replace {a6} lladdr {mac_here} dev {there}")

  def down(self):
    """Everything this bench started."""
    self.stop_l7()
    self.stop_fwd()
    for p in [self.srv] + self.peer_srvs + self.quic_srvs:
      if p is not None and p.poll() is None:
        p.kill()
    for ns in (self.client, self.server, self.isp2, self.dmz):
      if ns is not None:
        ns.close()
    for dev in BOX_DEVS:
      sh(f"ip link del {dev}")
    if not self.args.keep:
      shutil.rmtree(self.work, ignore_errors=True)

  # --- the policy, fwd and f-l7 -----------------------------------------

  def compile(self, text, name="bundle"):
    """`text` compiled by the in-tree fwl into a bundle directory."""
    src = os.path.join(self.work, f"{name}.fw")
    with open(src, "w", encoding="utf-8") as f:
      f.write(text)
    out = os.path.join(self.work, name)
    shutil.rmtree(out, ignore_errors=True)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [self.args.fwl_root] + [p for p in [env.get("PYTHONPATH")] if p])
    r = sh([sys.executable, "-c", "from fwl.cli import main; main()",
            "compile", src, "--bundle", out], env=env)
    if r.returncode != 0:
      raise RuntimeError(f"fwl compile: {r.stderr.strip()}")
    return out

  def start_fwd(self, bundle, l7=True, extra=""):
    """fwd on `bundle`, f-l7's handoff on /run/f/l7.sock; `extra` is
    more of fd.yaml."""
    self.stop_fwd()
    self.bundle = bundle
    root = os.path.join(self.work, "fdroot")
    os.makedirs(root, exist_ok=True)
    link = os.path.join(root, "current")
    if os.path.lexists(link):
      os.remove(link)
    os.symlink(bundle, link)
    cfg = os.path.join(root, "fd.yaml")
    with open(cfg, "w", encoding="utf-8") as f:
      f.write(f"pin_path: {self.pin}/f\nsocket: {self.sock}\n"
              "log_level: debug\nwatch:\n  enabled: false\n"
              f"l7:\n  enabled: {'true' if l7 else 'false'}\n"
              f"  mark: {MARK}\n  link_mark: {LINK_MARK}\n"
              "  socket: /run/f/l7.sock\n"
              "  group: nogroup\n" + extra)
    self.fwd_log = os.path.join(self.work, "fwd.log")
    self.fwd_argv = [self.args.fwd, "-c", cfg, "--bundle-dir", root, "run"]
    return self.run_fwd()

  def run_fwd(self):
    """fwd as `start_fwd` last started it, until it says it runs."""
    start = len(self.fwd_text())
    log = open(self.fwd_log, "a", encoding="utf-8")
    self.fwd = subprocess.Popen(self.fwd_argv, stdout=log,
                                stderr=subprocess.STDOUT)
    for _ in range(80):
      text = self.fwd_text()[start:]
      if self.fwd.poll() is not None or "Engine running" in text:
        break
      time.sleep(0.1)
    return self.fwd.poll() is None

  def restart_fwd(self, sig=signal.SIGTERM, gap=0.0):
    """fwd stopped by `sig` (its datapath left as its fd.yaml's
    on_stop says, its pins kept), `gap` seconds, and started again on
    the same configuration, as a container is."""
    if self.fwd is not None and self.fwd.poll() is None:
      self.fwd.send_signal(sig)
      try:
        self.fwd.wait(timeout=10)
      except subprocess.TimeoutExpired:
        self.fwd.kill()
        self.fwd.wait()
    time.sleep(gap)
    return self.run_fwd()

  def fwd_text(self):
    """fwd's log so far."""
    try:
      with open(self.fwd_log, encoding="utf-8", errors="replace") as f:
        return f.read()
    except OSError:
      return ""

  def stop_fwd(self):
    """fwd gone, its programs and pins with it."""
    if self.fwd is not None and self.fwd.poll() is None:
      self.fwd.terminate()
      try:
        self.fwd.wait(timeout=10)
      except subprocess.TimeoutExpired:
        self.fwd.kill()
    self.fwd = None
    for dev in BOX_DEVS:
      sh(f"ip link set dev {dev} xdp off")
      # The tc companion and the egress tracker, should fwd have died
      # without taking them off.
      sh(f"tc qdisc del dev {dev} clsact")
    shutil.rmtree(os.path.join(self.pin, "f"), ignore_errors=True)

  def start_l7(self, *extra, log_level="debug", expect="handoff taken"):
    """f-l7 as nobody, with no capability, connected and handed off.

    `expect` is the line of this start's log that says it is up: a
    bundle with no Layer 7 ruleset has nothing to hand off, and f-l7 is
    up once it is connected.
    """
    self.stop_l7()
    self.l7_log = os.path.join(self.work, "f-l7.log")
    # This start's own lines: a restart's log goes on after the last's.
    start = len(self.l7_text())
    log = open(self.l7_log, "a", encoding="utf-8")
    self.l7 = subprocess.Popen(
        ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
         "--inh-caps=-all", "--bounding-set=-all", "--no-new-privs",
         self.args.f_l7, "--socket", "/run/f/l7.sock", "--stats",
         self.stats, "--log-level", log_level] + list(extra),
        stdout=log, stderr=subprocess.STDOUT)
    for _ in range(60):
      if expect in self.l7_text()[start:] or self.l7.poll() is not None:
        break
      time.sleep(0.1)
    # The heartbeat is in before a held flow needs it.
    time.sleep(0.3)
    return expect in self.l7_text()[start:]

  def l7_text(self):
    """f-l7's log so far."""
    try:
      with open(self.l7_log, encoding="utf-8", errors="replace") as f:
        return f.read()
    except OSError:
      return ""

  def stop_l7(self, sig=signal.SIGTERM):
    """f-l7 gone (SIGTERM, or SIGKILL as a crash)."""
    if self.l7 is not None and self.l7.poll() is None:
      self.l7.send_signal(sig)
      try:
        self.l7.wait(timeout=10)
      except subprocess.TimeoutExpired:
        self.l7.kill()
    self.l7 = None

  def counters(self):
    """f-l7's counters (written once a second)."""
    time.sleep(1.1)
    try:
      with open(self.stats, encoding="utf-8") as f:
        return json.load(f)
    except (OSError, ValueError):
      return {}

  def control(self, cmd, payload=b"", timeout_ms=3000):
    """One request on fwd's control socket."""
    import zmq
    ctx = zmq.Context()
    s = ctx.socket(zmq.REQ)
    s.setsockopt(zmq.RCVTIMEO, timeout_ms)
    s.setsockopt(zmq.LINGER, 0)
    s.connect(self.sock)
    s.send(bytes([cmd]) + payload)
    out = json.loads(s.recv().decode())
    s.close()
    ctx.term()
    return out

  def drops(self):
    """fwd's drop events."""
    return self.control(29).get("events", [])

  def status(self):
    """fwd's status."""
    return self.control(3)

  def server_records(self, log=None):
    """The server's log so far (or another's), one dict a connection."""
    try:
      with open(log or self.srv_log, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
    except OSError:
      return []

  def wait_server(self, n, timeout=4.0):
    """The server's records once it has at least `n`."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
      recs = self.server_records()
      if len(recs) >= n:
        return recs
      time.sleep(0.05)
    return self.server_records()

  # --- clients ----------------------------------------------------------

  def curl(self, url, name, port, addr=SERVER4, timeout=5, opts="",
           ns=None):
    """curl from the client (or `ns`): (exit code, body, seconds)."""
    t0 = time.monotonic()
    host = f"[{addr}]" if ":" in addr else addr
    r = (ns or self.client).run(
        f"curl -sk {opts} --max-time {timeout} "
        f"--resolve {name}:{port}:{host} {url}")
    return r.returncode, r.stdout, time.monotonic() - t0

  def park_stats(self):
    """The park's tally (`fwl_l7_stats`, which the tc companion counts
    into too), summed over CPUs, by the names the bundle's manifest
    gives its slots."""
    with open(os.path.join(self.bundle, "manifest.json"),
              encoding="utf-8") as f:
      names = json.load(f)["l7"]["stat_names"]
    lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
    fd = lib.bpf_obj_get(STATS_PIN.encode())
    if fd < 0:
      return {}
    with open("/sys/devices/system/cpu/possible", encoding="ascii") as f:
      ncpu = 0
      for part in f.read().strip().split(","):
        lo, _, hi = part.partition("-")
        ncpu += int(hi or lo) - int(lo) + 1
    out = {}
    for slot, name in enumerate(names):
      key = ctypes.c_uint32(slot)
      vals = (ctypes.c_uint64 * ncpu)()
      if lib.bpf_map_lookup_elem(fd, ctypes.byref(key), vals) == 0:
        out[name] = sum(vals)
    os.close(fd)
    return out

  def peer(self, *argv, ns=None):
    """A client of l7_peers.py, in the client (or `ns`); its JSON line."""
    r = (ns or self.client).run(
        " ".join(["timeout", "60", sys.executable, PEERS] + list(argv)))
    try:
      return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
      return {"error": r.stdout + r.stderr}

  def established_on_server(self, port, ns=None):
    """Server sockets of `port` still established (in `ns`)."""
    r = (ns or self.server).run(
        f"ss -Htn state established '( sport = :{port} )'")
    return [line for line in r.stdout.splitlines() if line.strip()]

  def l7_rss_kib(self):
    """f-l7's resident memory, in KiB (0 when it is not running)."""
    if self.l7 is None or self.l7.poll() is not None:
      return 0
    with open(f"/proc/{self.l7.pid}/status", encoding="ascii") as f:
      for line in f:
        if line.startswith("VmRSS:"):
          return int(line.split()[1])
    return 0

  def capture(self, places):
    """pktcmp captures, one per (namespace, interface); returns what
    `stop_capture` ends."""
    out = []
    for ns, dev in places:
      path = os.path.join(self.work, f"cap-{dev}-{len(os.listdir(self.work))}"
                          ".pcap")
      p = ns.popen([sys.executable, PKTCMP, "capture", dev, path],
                   stdout=subprocess.PIPE, text=True)
      p.stdout.readline()
      out.append((p, path))
    return out

  @staticmethod
  def stop_capture(caps):
    """The captures' files, once they are written."""
    time.sleep(0.3)
    for p, _ in caps:
      p.send_signal(signal.SIGTERM)
      p.wait(timeout=5)
    return [path for _, path in caps]


def quic_up(b):
  """The HTTP/3 servers, once: on the server's addresses (443), and one
  that sends every connection a Retry first on the internet host's.
  False when the QUIC peer's Python has no aioquic."""
  if b.quic_srvs:
    return True
  py = b.args.quic_python
  if sh([py, "-c", "import aioquic"]).returncode != 0:
    return False
  cert = os.path.join(b.work, "cert.pem")
  key = os.path.join(b.work, "key.pem")
  b.quic_log = os.path.join(b.work, "quic.jsonl")
  for extra, addrs in (([], [SERVER4, SERVER6]), (["--retry"], [INTERNET])):
    p = b.server.popen([py, QUIC_PEER, "server", cert, key, b.quic_log]
                       + addrs + extra, stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    b.quic_srvs.append(p)
  # A UDP echo on 8443, which the policy holds too: a flow that is not
  # QUIC.
  p = b.server.popen([sys.executable, "-c", UDP_ECHO, SERVER4, "8443"],
                     stdout=subprocess.PIPE, text=True)
  p.stdout.readline()
  b.quic_srvs.append(p)
  return True


# A UDP echo server, for a held UDP/443 flow that is no QUIC.
UDP_ECHO = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
print("ready", flush=True)
while True:
  data, peer = s.recvfrom(65535)
  s.sendto(data, peer)
"""

# A UDP client: one datagram, its echo awaited; the round trip in ms.
UDP_PING = """
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.0)
t0 = time.monotonic()
s.sendto(b"not quic at all", (sys.argv[1], int(sys.argv[2])))
try:
  data, _ = s.recvfrom(65535)
  print("echo", data == b"not quic at all",
        round((time.monotonic() - t0) * 1000, 3))
except OSError as e:
  print("none", e)
"""


def quic_isp2(b, addrs):
  """The second provider's HTTP/3 server on `addrs` (once each), its
  log `b.isp2_quic_log`: which uplink a QUIC connection left by. False
  without aioquic."""
  if not quic_up(b):
    return False
  b.isp2_quic_log = os.path.join(b.work, "isp2-quic.jsonl")
  new = [a for a in addrs if a not in b.isp2_quic_addrs]
  if new:
    cert = os.path.join(b.work, "cert.pem")
    key = os.path.join(b.work, "key.pem")
    p = b.isp2.popen([b.args.quic_python, QUIC_PEER, "server", cert, key,
                      b.isp2_quic_log] + new, stdout=subprocess.PIPE,
                     text=True)
    p.stdout.readline()
    b.quic_srvs.append(p)
    b.isp2_quic_addrs.update(new)
  return True


def quic_isp2_names(b):
  """The server names of every ClientHello the second provider's
  HTTP/3 server read."""
  try:
    with open(b.isp2_quic_log, encoding="utf-8") as f:
      return [json.loads(line).get("sni") for line in f if line.strip()]
  except OSError:
    return []


def h3_by_uplinks(b, tag, addr, wan, source=None):
  """HTTP/3 to the internet host `addr`, which the box sends by the
  second uplink: an allowed name connects through its provider, from
  the uplink's address `wan` (curl from `source`, else aioquic), a
  denied one does not, neither provider's server reads it, and f-l7
  sent the held Initials as frames on the link (none by the raw
  socket)."""
  c0 = b.counters()
  isp1 = list(quic_names(b))
  isp2 = len(quic_isp2_names(b))
  if source:
    rc, body, _ = b.curl("https://h3.good.example/", "h3.good.example",
                         443, addr=addr, opts=f"--http3-only --interface "
                         f"{source}")
    ok = rc == 0
  else:
    rs = quic_clients(b, addr, "h3.good.example")
    ok = bool(rs and rs[0].get("ok"))
    body = rs[0].get("body", "") if rs else ""
  check(f"{tag}: HTTP/3, an allowed name connects by the second uplink, "
        f"as its address", ok and "sni=h3.good.example" in body and
        f"peer={wan}\n" in body and
        "h3.good.example" in quic_isp2_names(b)[isp2:], body)
  if source:
    rc, _, _ = b.curl("https://x.bad.example/", "x.bad.example", 443,
                      addr=addr, opts=f"--http3-only --interface {source}",
                      timeout=3)
    denied = rc != 0
  else:
    rs = quic_clients(b, addr, "x.bad.example", timeout=2.5)
    denied = bool(rs) and not rs[0].get("ok")
  check(f"{tag}: HTTP/3, a denied name does not connect", denied)
  seen = quic_isp2_names(b)[isp2:] + quic_names(b)[len(isp1):]
  check(f"{tag}: HTTP/3, neither provider's server read the denied hello",
        "x.bad.example" not in seen, seen)
  c = b.counters()
  grew = {k: c.get(k, 0) - c0.get(k, 0) for k in
          ("quic_sent", "link_sent", "link_fallback", "send_errors")}
  check(f"{tag}: HTTP/3, f-l7 sent the held Initials as frames on that "
        "link, none by the raw socket and no send error",
        grew["quic_sent"] >= 1 and grew["link_sent"] >= grew["quic_sent"]
        and grew["link_fallback"] == 0 and grew["send_errors"] == 0, grew)


def quic_clients(b, addr, sni, version="1", count=1, timeout=4.0,
                 local_port=0):
  """aioquic's HTTP/3 client from the client namespace: one dict a
  connection (`ok`, `body`, `handshake_ms`)."""
  argv = [b.args.quic_python, QUIC_PEER, "client", addr, sni, "--version",
          version, "--count", str(count), "--timeout", str(timeout),
          "--local-port", str(local_port)]
  r = sh(b.client.argv(argv), timeout=count * timeout + 30)
  return [json.loads(line) for line in r.stdout.splitlines()
          if line.startswith("{")]


def quic_names(b):
  """The server names of every ClientHello the HTTP/3 servers read."""
  try:
    with open(b.quic_log, encoding="utf-8") as f:
      return [json.loads(line).get("sni") for line in f if line.strip()]
  except OSError:
    return []


def percentile(values, q):
  """The `q` quantile of `values` (nearest rank), or None."""
  if not values:
    return None
  s = sorted(values)
  return s[min(len(s) - 1, max(0, round(q * (len(s) - 1))))]


def handshakes(b, n, sni):
  """`n` aioquic handshakes' times (ms), curl's TLS handshake over
  HTTP/3 (`time_appconnect`, ms), and curl's over TCP for reference,
  one connection after another."""
  rs = quic_clients(b, SERVER4, sni, count=n)
  aq = [r["handshake_ms"] for r in rs if r.get("ok")]
  cu, tcp = [], []
  for opts, out in (("--http3-only", cu), ("", tcp)):
    for _ in range(n):
      r = b.client.run(
          f"curl -sk {opts} --max-time 4 -o /dev/null "
          f"-w '%{{time_appconnect}}' --resolve {sni}:443:{SERVER4} "
          f"https://{sni}/")
      if r.returncode == 0:
        out.append(float(r.stdout) * 1000)
  return aq, cu, tcp


def scenario_quic(b):
  """QUIC (HTTP/3) by name: Initials held, read and re-injected."""
  print("quic: HTTP/3 allowed and denied by the ClientHello in Initials")
  if not quic_up(b):
    print(f"  SKIP: {b.args.quic_python} has no aioquic "
          f"(python3-aioquic, or --quic-python)")
    return
  use_policy(b, POLICY, "bundle")
  before = b.park_stats()
  rs = quic_clients(b, SERVER4, "www.good.example")
  check("an allowed name connects over QUIC v1 (aioquic)",
        rs and rs[0].get("ok") and
        "sni=www.good.example" in rs[0].get("body", ""), rs)
  rc, body, _ = b.curl("https://curl.good.example/", "curl.good.example",
                       443, opts="--http3-only")
  check("and with curl --http3-only (a two-Initial post-quantum hello)",
        rc == 0 and "quic sni=curl.good.example" in body,
        f"curl {rc} {body!r}")
  rs = quic_clients(b, SERVER4, "x.bad.example", timeout=2.5)
  check("a denied name does not connect", rs and not rs[0].get("ok"), rs)
  rc, _, took = b.curl("https://y.bad.example/", "y.bad.example", 443,
                       opts="--http3-only", timeout=3)
  check("nor with curl (no reset in QUIC: it waits out its timeout)",
        rc != 0, f"curl {rc} in {took:.2f}s")
  names = quic_names(b)
  check("the server read the allowed hellos and never a denied one",
        "www.good.example" in names and "curl.good.example" in names and
        not any((n or "").endswith(".bad.example") for n in names), names)
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("a drop event names the rule and the name",
        any(e.get("name") == "x.bad.example" and
            e.get("rule_index") == SNI_RULE and e.get("src") == "10.0.0.2"
            for e in evs), evs[-3:])
  for version in ("2",):
    rs = quic_clients(b, SERVER4, "v2.good.example", version=version)
    check(f"QUIC v{version}: an allowed name connects",
          rs and rs[0].get("ok") and "version=0x6b3343cf" in
          rs[0].get("body", ""), rs)
    rs = quic_clients(b, SERVER4, "v2.bad.example", version=version,
                      timeout=2.5)
    check(f"QUIC v{version}: a denied name does not", rs and not
          rs[0].get("ok"), rs)
  rs = quic_clients(b, SERVER6, "v6.good.example")
  check("IPv6: an allowed name connects", rs and rs[0].get("ok"), rs)
  rs = quic_clients(b, SERVER6, "v6.bad.example", timeout=2.5)
  check("IPv6: a denied name does not", rs and not rs[0].get("ok"), rs)
  # The guard: a second connection on an allowed tuple (a QUIC server
  # tells connections apart by their IDs) is decided for itself.
  port = 42443
  first = quic_clients(b, SERVER4, "www.good.example", local_port=port)
  second = quic_clients(b, SERVER4, "z.bad.example", local_port=port,
                        timeout=2.5)
  third = quic_clients(b, SERVER4, "again.good.example", local_port=port)
  check("one tuple: an allowed connection, then a denied one on the same "
        "tuple refused, then an allowed one again",
        first and first[0].get("ok") and second and
        not second[0].get("ok") and third and third[0].get("ok"),
        (first, second, third))
  check("the server never read the second connection's hello",
        "z.bad.example" not in quic_names(b), quic_names(b))
  # Retry: the client's Initial after it carries a new DCID and a token,
  # and is read with that DCID's keys.
  rs = quic_clients(b, INTERNET, "retry.good.example")
  check("a server's Retry: the connection completes", rs and
        rs[0].get("ok"), rs)
  r = b.client.run(f"{sys.executable} -c '{UDP_PING}' {SERVER4} 8443")
  check("UDP to a held port that is not QUIC: decided with no name, "
        "allowed, echoed", r.stdout.startswith("echo True"), r.stdout)
  after = b.park_stats()
  grew = {k: after.get(k, 0) - before.get(k, 0) for k in
          ("udp_new", "copy", "guard_copy", "deny_drop")}
  check("the park held UDP flows and guarded Initials", grew["udp_new"] >= 8
        and grew["copy"] >= 8 and grew["guard_copy"] >= 1, grew)
  c = b.counters()
  check("f-l7 read and re-injected them", c.get("quic_flows", 0) >= 8 and
        c.get("quic_sent", 0) >= 6 and c.get("quic_guard_sent", 0) >= 1
        and c.get("quic_guard_dropped", 0) >= 1, {
            k: v for k, v in c.items() if k.startswith("quic")})
  # The handshake through the park against the same box with no rule by
  # name: re-injection, not hold-by-drop, so no probe timeout (about a
  # second before an RTT sample, RFC 9002) is added.
  n = 20
  aq_l7, cu_l7, tcp_l7 = handshakes(b, n, "t.good.example")
  use_policy(b, NOL7_POLICY, "nol7")
  aq_0, cu_0, tcp_0 = handshakes(b, n, "t.good.example")
  use_policy(b, POLICY, "bundle")
  for label, a, z in (("aioquic", aq_l7, aq_0), ("curl h3", cu_l7, cu_0),
                      ("curl tcp", tcp_l7, tcp_0)):
    print(f"  {label} handshake ms, held / no L7: p50 "
          f"{percentile(a, 0.5)} / {percentile(z, 0.5)}, p90 "
          f"{percentile(a, 0.9)} / {percentile(z, 0.9)}, max "
          f"{max(a, default=None)} / {max(z, default=None)}")
  check(f"{n} held handshakes each, none near a probe timeout (all under "
        f"250 ms)", len(aq_l7) == n and len(cu_l7) == n and
        max(aq_l7 + cu_l7) < 250, (aq_l7, cu_l7))
  check("the median within 10 ms of the box with no rule by name",
        percentile(aq_l7, 0.5) - percentile(aq_0, 0.5) < 10 and
        percentile(cu_l7, 0.5) - percentile(cu_0, 0.5) < 10,
        (percentile(aq_l7, 0.5), percentile(aq_0, 0.5),
         percentile(cu_l7, 0.5), percentile(cu_0, 0.5)))
  # f-l7 gone: the zone fails closed, and QUIC has no reset to send.
  b.stop_l7()
  time.sleep(1.2)
  rs = quic_clients(b, SERVER4, "stopped.good.example", timeout=2.0)
  check("f-l7 gone: a new QUIC flow is held (closed)", rs and
        not rs[0].get("ok"), rs)
  check("f-l7 back", b.start_l7(), b.l7_text()[-1000:])
  rs = quic_clients(b, SERVER4, "back.good.example")
  check("and the next one connects", rs and rs[0].get("ok"), rs)


def scenario_sni(b):
  """Allow and deny by SNI over TLS, through the masquerade."""
  print("sni: allow and deny by the TLS server name")
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("an allowed name gets its answer", rc == 0 and
        "sni=www.good.example" in body, f"curl {rc} {body!r}")
  rc, body, took = b.curl("https://x.bad.example/", "x.bad.example", 443)
  check("a denied name fails at once (curl 35, a RST)", rc == 35 and
        took < 1.0, f"curl {rc} in {took:.3f}s")
  time.sleep(0.3)
  check("no server socket is left established", not
        b.established_on_server(443), b.established_on_server(443))
  recs = [r for r in b.server_records() if r.get("svc") == "tls"]
  check("the server never read the denied hello",
        not any(r.get("sni") == "x.bad.example" for r in recs), recs)
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("a drop event names the rule and the name",
        any(e.get("name") == "x.bad.example" and
            e.get("rule_index") == SNI_RULE and e.get("zone") == "lan" and
            "tls.sni" in e.get("rule", "") and e.get("src") == "10.0.0.2"
            for e in evs), evs)
  check("the allowed flow made no drop event",
        not any(e.get("name") == "www.good.example" for e in evs))
  c = b.counters()
  check("f-l7 allowed one and denied one", c.get("allowed", 0) >= 1 and
        c.get("denied", 0) >= 1, c)


def scenario_http(b):
  """Allow and deny by Host over plain HTTP."""
  print("http: allow and deny by the request's Host")
  rc, body, _ = b.curl("http://ok.example/", "ok.example", 80)
  check("an allowed Host gets its answer", rc == 0 and
        "host=ok.example" in body, f"curl {rc} {body!r}")
  rc, body, took = b.curl("http://www.bad.example/", "www.bad.example", 80)
  check("a denied Host fails at once (curl 56, a RST)", rc in (52, 56) and
        took < 1.0, f"curl {rc} in {took:.3f}s")
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("its drop event names the Host rule", any(
      e.get("name") == "www.bad.example" and e.get("rule_index") == HOST_RULE
      for e in evs), evs)
  # An absolute-form target names the host a server routes by (RFC
  # 9112 § 3.2.2): judged by it, with no Host or with the same one.
  for head in ("GET http://www.bad.example/ HTTP/1.0\\r\\n\\r\\n",
               "GET http://WWW.bad.example:80/x HTTP/1.1\\r\\n"
               "Host: www.bad.example\\r\\n\\r\\n"):
    r = b.client.run(f"printf '{head}' | timeout 3 nc -w 2 {SERVER4} 80; "
                     "echo rc=$?")
    check(f"absolute-form {head.split()[1]} is denied by its authority",
          "200 OK" not in r.stdout, r.stdout)


def scenario_shapes(b):
  """Hellos of every shape arrive whole."""
  print("shapes: segments, records, data past the hello")
  for segments, records, extra in ((1, 1, 0), (2, 1, 0), (10, 1, 0),
                                   (1, 2, 0), (3, 3, 0), (1, 1, 3000),
                                   (4, 2, 3000)):
    before = len(b.server_records())
    res = b.peer("hello", SERVER4, "8443", "www.good.example",
                 f"--segments {segments}", f"--records {records}",
                 f"--extra {extra}")
    recs = b.wait_server(before + 1)[before:]
    got = [r for r in recs if r.get("svc") == "sink"]
    ok = (res.get("end") in ("eof", "silence") and got and
          got[-1].get("sha256") == res.get("sha256") and
          got[-1].get("bytes") == res.get("sent"))
    check(f"{segments} segment(s), {records} record(s), {extra} past it: "
          "every byte, in order", ok, (res, got))
  res = b.peer("hello", SERVER4, "8443", "x.bad.example", "--segments 10")
  check("a denied hello in 10 segments is reset", res.get("end") == "reset",
        res)
  res = b.peer("tls", SERVER4, "www.good.example", "--segments 7",
               "--records 3")
  check("a real handshake through a hello in 7 segments and 3 records",
        res.get("end") == "ok" and "sni=www.good.example" in
        res.get("answer", ""), res)


def scenario_compare(b):
  """Re-injected segments against what the client sent."""
  print("compare: the server gets the client's segments, translated")
  cap_c = os.path.join(b.work, "client.pcap")
  cap_s = os.path.join(b.work, "server.pcap")
  pc = b.client.popen([sys.executable, PKTCMP, "capture", "cl0", cap_c],
                      stdout=subprocess.PIPE, text=True)
  ps = b.server.popen([sys.executable, PKTCMP, "capture", "sv0", cap_s],
                      stdout=subprocess.PIPE, text=True)
  pc.stdout.readline()
  ps.stdout.readline()
  for i in range(10):
    b.peer("hello", SERVER4, "8443", f"www{i}.good.example",
           f"--segments {1 + i % 3}", "--extra 2000")
  time.sleep(0.5)
  for p in (pc, ps):
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=5)
  r = sh([sys.executable, PKTCMP, cap_c, cap_s, "8443"])
  try:
    res = json.loads(r.stdout)
  except ValueError:
    res = {"error": r.stdout + r.stderr}
  check("every flow matched, translated by the masquerade",
        res.get("flows_matched") == 10 and
        res.get("translations", {}).get("translated") == 10, res)
  check("every data segment the server got is one the client sent",
        res.get("matched", 0) > 0 and res.get("unmatched") == 0, res)
  check("field for field (ack, flags, window, options, payload, TOS, DF, "
        "IP ID; TTL one less)", res.get("exact") == res.get("matched") and
        not res.get("mismatch") and res.get("ttl_not_minus_1") == 0, res)
  check("with checksums the server accepts", res.get("bad_checksum") == 0,
        res)


def scenario_ipv6(b):
  """Routed IPv6: the same rules."""
  print("ipv6: routed, allow and deny")
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=SERVER6)
  check("IPv6: an allowed name gets its answer",
        rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
  rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                       addr=SERVER6)
  check("IPv6: a denied name is reset", rc == 35 and took < 1.0,
        f"curl {rc} in {took:.3f}s")
  c0 = b.counters()
  res = b.peer("hello", SERVER6, "8443", "www.good.example", "--segments 3",
               "--extra 1000")
  recs = [r for r in b.wait_server(1) if r.get("svc") == "sink"]
  check("IPv6: a hello in 3 segments and data past it arrive whole",
        recs and recs[-1].get("sha256") == res.get("sha256"), (res, recs[-1:]))
  c = b.counters()
  check("IPv6 `allow`ed to the kernel's forwarding: f-l7 sent its frames "
        "into the LAN port (native XDP), for the kernel to forward",
        c.get("link_sent", 0) > c0.get("link_sent", 0) and
        c.get("link_fallback", 1) == c0.get("link_fallback", 0) and
        c.get("send_errors", 1) == 0, (c0, c))


def scenario_tracker(b):
  """The egress tracker leaves f-l7's marked segments alone."""
  print("tracker: re-injected segments are not the box's own flows")
  before = b.status().get("egress", {})
  for i in range(5):
    b.peer("hello", SERVER4, "8443", f"t{i}.good.example", "--extra 500")
  after = b.status().get("egress", {})
  check("the egress tracker is attached", bool(after), after)

  def n(d, k):
    return int(d.get(k, 0) or 0)

  check("it tracked none of them as the box's own",
        n(after, "tracked") == n(before, "tracked"), (before, after))
  check("it saw them, marked, and passed them",
        n(after, "not_local") > n(before, "not_local"), (before, after))


def scenario_loss(b):
  """Loss, reordering and duplication on the client's link; loss after
  the box, which the guard's resend recovers."""
  print("loss: 10% on each side, every connection completes")
  before = b.counters()
  b.client.run("tc qdisc add dev cl0 root netem delay 2ms 1ms loss 10% "
               "duplicate 5% reorder 10%", check_rc=True)
  sh("tc qdisc add dev wan0 root netem loss 10%", check_rc=True)
  fails = []
  for i in range(30):
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443, timeout=20)
    if rc != 0 or "sni=www.good.example" not in body:
      fails.append((i, rc))
  b.client.run("tc qdisc del dev cl0 root")
  sh("tc qdisc del dev wan0 root")
  after = b.counters()
  check("30 TLS connections through 10% loss each side all complete",
        not fails, fails)
  check("the guard answered retransmissions of decided bytes",
        after.get("guard_resends", 0) > before.get("guard_resends", 0),
        (before, after))


def scenario_attack(b):
  """The evasion client of prototypes/l7-park (attack.py): overlap
  races, reordered and overlapping hellos, retransmissions with other
  bytes (half of what f-l7 sends lost after the box), data racing the
  re-injection. The denied name never reaches the server."""
  print("attack: the evasion client never gets the denied name through")
  hello_file = os.path.join(b.work, "hello.bin")
  r = sh([sys.executable, "-c",
          "import sys; sys.path.insert(0, sys.argv[1]); import l7_peers; "
          "h, *_ = l7_peers.client_hello('www.example.com'); "
          "open(sys.argv[2], 'wb').write(h)",
          os.path.dirname(PEERS), hello_file])
  size = os.path.getsize(hello_file) if os.path.exists(hello_file) else 0
  if not check("a two-segment hello to attack with", size > 1448,
               r.stderr or size):
    return
  mac = json.loads(b.client.run("ip -j link show cl0").stdout)[0]["address"]
  sh(f"ip neigh replace {ATTACK_SRC} lladdr {mac} dev lan0")
  b.srv.kill()
  b.srv.wait()
  for attack in ("overlap_race", "reorder", "retrans", "data_race"):
    log = os.path.join(b.work, f"attack-{attack}.jsonl")
    extra = 200 if attack == "data_race" else 0
    srv = b.server.popen([sys.executable, ATTACK, "server", "443", log,
                          hello_file, str(extra)],
                         stdout=subprocess.PIPE, text=True)
    srv.stdout.readline()
    if attack == "retrans":
      # Half of what f-l7 sends (its mark) lost after the box: the
      # client's retransmission is then what the server would take.
      sh("tc qdisc add dev wan0 clsact")
      sh(f"tc filter add dev wan0 egress protocol ip handle {MARK} fw "
         "action gact pass random netrand drop 2", check_rc=True)
    r = b.client.run(f"ATTACK_IF=cl0 timeout 300 {sys.executable} {ATTACK} "
                     f"client {SERVER4} 443 {hello_file} - {attack} 40 "
                     f"{ATTACK_SRC}")
    if attack == "retrans":
      sh("tc qdisc del dev wan0 clsact")
    time.sleep(2)
    srv.kill()
    srv.wait()
    try:
      cli = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
      cli = {"error": r.stdout + r.stderr}
    recs = []
    if os.path.exists(log):
      with open(log, encoding="utf-8") as f:
        recs = [json.loads(line) for line in f if line.strip()]
    denied = sum(1 for x in recs if x.get("denied_sni"))
    exact = sum(1 for x in recs if x.get("allowed_exact"))
    check(f"{attack}: 0 of {len(recs)} connections got the denied name, "
          f"{exact} got the allowed hello exactly",
          denied == 0 and len(recs) > 0 and
          cli.get("handshake_failed", 99) < 10, (cli, denied, exact))
  cert = os.path.join(b.work, "cert.pem")
  key = os.path.join(b.work, "key.pem")
  b.srv = b.server.popen(
      [sys.executable, PEERS, "server", cert, key, b.srv_log],
      stdout=subprocess.PIPE, text=True)
  b.srv.stdout.readline()


def scenario_failmode(b):
  """f-l7 gone: fail closed, both ends reset; back: decided again;
  killed mid-flow."""
  print("failmode: closed while f-l7 is gone, decided again on its return")
  b.stop_l7()
  time.sleep(1.3)
  before = b.park_stats()
  res = b.peer("hello", SERVER4, "8443", "www.good.example", "--hold 2")
  recs = [r for r in b.server_records() if r.get("svc") == "sink"]
  check("f-l7 stopped: a held flow's data does not reach the server",
        not any(r.get("sha256") == res.get("sha256") for r in recs), res)
  check("and the client is reset at once, not left to its own timeout",
        res.get("end") == "reset" and res.get("ms", 9e9) < 1000, res)
  rc, _, took = b.curl("https://www.good.example/", "www.good.example", 443)
  check("curl over TLS fails at once (a RST, curl 35)",
        rc in (35, 56) and took < 1.0, f"curl {rc} in {took:.3f}s")
  rc, _, took = b.curl("http://ok.example/", "ok.example", 80)
  check("curl over HTTP fails at once (curl 52 or 56)",
        rc in (52, 56) and took < 1.0, f"curl {rc} in {took:.3f}s")
  rc, _, took = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=SERVER6)
  check("IPv6: curl fails at once", rc in (35, 56) and took < 1.0,
        f"curl {rc} in {took:.3f}s")
  time.sleep(0.3)
  left = (b.established_on_server(443) + b.established_on_server(80) +
          b.established_on_server(8443))
  check("no server socket is left established (the server was reset too)",
        not left, left)
  after = b.park_stats()

  def grew(name):
    return after.get(name, 0) - before.get(name, 0)

  check("the tc companion sent a RST to each side of each flow",
        grew("reset_up") >= 4 and grew("tc_rst_server") >= 4 and
        grew("tc_rst_client") >= 4 and grew("tc_fail") == 0,
        {k: grew(k) for k in ("reset_up", "reset_tx", "tc_rst_server",
                              "tc_rst_client", "tc_fail")})
  check("f-l7 restarted and handed off", b.start_l7())
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("decided again at once", rc == 0, f"curl {rc}")
  # Killed while a flow is pending: the next f-l7 finds l7_base in the
  # entry and decides on the client's retransmission. The first f-l7
  # releases nothing here (a stall of a minute): a head it had released
  # is `restart`'s.
  check("f-l7 that never releases a stalled head",
        b.start_l7("--stall-ms", "60000"))
  proc = b.client.popen(
      [sys.executable, PEERS, "hello", SERVER4, "8443", "www.good.example",
       "--segments", "2", "--gap", "400", "--extra", "100", "--hold",
       "8"],
      stdout=subprocess.PIPE, text=True)
  time.sleep(0.15)
  b.stop_l7(signal.SIGKILL)
  check("f-l7 restarted after a kill", b.start_l7())
  out, _ = proc.communicate(timeout=30)
  try:
    res = json.loads(out.strip().splitlines()[-1])
  except (ValueError, IndexError):
    res = {"error": out}
  recs = [r for r in b.wait_server(1) if r.get("svc") == "sink"]
  check("a flow pending across the kill completes (the client's "
        "retransmission of its head)",
        any(r.get("sha256") == res.get("sha256") for r in recs), res)


def scenario_fastopen(b):
  """TCP Fast Open: the data comes off the SYN at the box, and the
  client's own retransmission of it is held and decided."""
  print("fastopen: a SYN's data is taken off at the box, then decided")
  # Data in the SYN with no cookie needed (the client bit and the
  # no-cookie bit), in the client's namespace only.
  b.client.run("echo 5 > /proc/sys/net/ipv4/tcp_fastopen", check_rc=True)
  caps = {}
  procs = []
  for ns, dev in ((b.client, "cl0"), (b.server, "sv0")):
    caps[dev] = os.path.join(b.work, f"tfo-{dev}.pcap")
    p = ns.popen([sys.executable, PKTCMP, "capture", dev, caps[dev]],
                 stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    procs.append(p)
  before = b.park_stats()
  try:
    tfo = "--tcp-fastopen"
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443, opts=tfo)
    check("an allowed name over Fast Open gets its answer",
          rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                         opts=tfo)
    check("a denied name over Fast Open fails at once (curl 35)",
          rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
    rc, body, _ = b.curl("http://ok.example/", "ok.example", 80, opts=tfo)
    check("an allowed Host over Fast Open gets its answer",
          rc == 0 and "host=ok.example" in body, f"curl {rc} {body!r}")
    rc, _, took = b.curl("http://www.bad.example/", "www.bad.example", 80,
                         opts=tfo)
    check("a denied Host over Fast Open fails at once",
          rc in (52, 56) and took < 1.0, f"curl {rc} in {took:.3f}s")
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443, addr=SERVER6, opts=tfo)
    check("IPv6: an allowed name over Fast Open gets its answer",
          rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                         addr=SERVER6, opts=tfo)
    check("IPv6: a denied name over Fast Open fails at once",
          rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
    time.sleep(0.3)
  finally:
    b.client.run("echo 1 > /proc/sys/net/ipv4/tcp_fastopen")
    for p in procs:
      p.send_signal(signal.SIGTERM)
      p.wait(timeout=5)
  after = b.park_stats()

  def grew(name):
    return after.get(name, 0) - before.get(name, 0)

  def syns(path):
    """SYNs without ACK in a capture: how many, with data, and with a
    checksum a receiver refuses."""
    sys.path.insert(0, os.path.dirname(PKTCMP))
    import pktcmp  # noqa: E402 pylint: disable=import-outside-toplevel
    n = with_data = bad = 0
    for fr in pktcmp.packets(path):
      p = pktcmp.parse(fr) if len(fr) > 54 else None
      if p and p["flags"] & 0x12 == 0x02:
        n += 1
        with_data += bool(p["payload"])
        bad += not p["tcp_csum_ok"]
    return n, with_data, bad

  sent, sent_data, _ = syns(caps["cl0"])
  got, got_data, got_bad = syns(caps["sv0"])
  check("the client sent its data in its SYNs", sent_data >= 6,
        (sent, sent_data))
  check("no SYN with data reached the server", got >= 6 and got_data == 0,
        (got, got_data))
  check("and every SYN it got has a checksum it accepts", got_bad == 0,
        got_bad)
  check("the box passed each up and the tc companion took the data off",
        grew("tfo_strip") >= 6 and grew("tc_strip") >= 6 and
        grew("tc_fail") == 0 and grew("tfo_drop") == 0,
        {k: grew(k) for k in ("tfo_strip", "tc_strip", "tc_fail",
                              "tfo_drop")})


def scenario_bypass(b):
  """`l7_unavailable = bypass`: uninspected while f-l7 is gone."""
  print("bypass: a zone that says so forwards while f-l7 is gone")
  bundle = b.compile(BYPASS_POLICY, "bypass")
  b.stop_l7()
  check("fwd loads the bypass policy", b.start_fwd(bundle))
  time.sleep(1.2)
  res = b.peer("hello", SERVER4, "8443", "x.bad.example")
  recs = [r for r in b.wait_server(1) if r.get("svc") == "sink"]
  check("f-l7 stopped: even a denied name passes, uninspected",
        any(r.get("sha256") == res.get("sha256") for r in recs), res)
  check("f-l7 back", b.start_l7())
  res = b.peer("hello", SERVER4, "8443", "x.bad.example")
  check("f-l7 back: the name is denied again", res.get("end") == "reset",
        res)


def scenario_caps(b):
  """The per-source cap and the deadline."""
  print("caps: the per-source cap and the deadline")
  check("f-l7 with a per-source cap of 4 and a 1 s deadline",
        b.start_l7("--per-source", "4", "--hello-timeout-ms", "1000"))
  procs = [b.client.popen(
      [sys.executable, PEERS, "hello", SERVER4, "8443", "www.good.example",
       "--partial", "40", "--hold", "4"], stdout=subprocess.PIPE, text=True)
      for _ in range(6)]
  outs = []
  for p in procs:
    out, _ = p.communicate(timeout=30)
    try:
      outs.append(json.loads(out.strip().splitlines()[-1]))
    except (ValueError, IndexError):
      outs.append({"error": out})
  fast = [o for o in outs if o.get("end") == "reset" and o["ms"] < 800]
  slow = [o for o in outs if o not in fast]
  check("two over the cap are refused at once", len(fast) == 2, outs)
  # Decided at the deadline with no SNI: the policy's redirect.
  check("the four within it are decided at the deadline, not before",
        len(slow) == 4 and all(o.get("ms", 0) >= 900 for o in slow), outs)
  c = b.counters()
  check("f-l7 counted them", c.get("cap_source", 0) >= 2 and
        c.get("deadline", 0) >= 4, c)


def scenario_debug(b):
  """Not a check: what a broken bench looks like from inside."""
  for cmd in ("ip -br addr", "ip route", "ip -6 route", "ip neigh",
              f"ping -c1 -W1 {SERVER4}", f"ping -6 -c1 -W1 {SERVER6}",
              f"curl -sk -m 3 https://{SERVER4}/ -o /dev/null"):
    r = b.client.run(cmd)
    print(f"client$ {cmd}\n{r.stdout}{r.stderr}")
  for cmd in ("ip -br addr", "ip route", "ip neigh", "ip -d link show lan0",
              "ss -tln"):
    r = sh(cmd)
    print(f"box$ {cmd}\n{r.stdout}{r.stderr}")
  r = b.server.run("ss -tln; ip route; ip neigh")
  print(f"server$\n{r.stdout}{r.stderr}")
  tds = [ns.popen(["tcpdump", "-eni", dev, "-c", "6", "ip6 and tcp"],
                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                  text=True)
         for ns, dev in ((b.server, "sv0"), (b.client, "cl0"))]
  time.sleep(1)
  r = b.client.run(f"curl -sk -m 3 --resolve a.good.example:443:[{SERVER6}] "
                   "https://a.good.example/")
  print("curl", r.returncode, r.stdout)
  time.sleep(0.5)
  for t in tds:
    t.terminate()
    print(t.communicate()[0])
  print(b.counters())
  print(sh("ip neigh; ip -br link").stdout)
  print(b.server.run("ip -6 neigh; ip -br link; nstat -az").stdout)
  st = b.status()
  print(json.dumps({k: st.get(k) for k in ("egress", "l7", "routes",
                                           "route", "nat")}, indent=1))


def scenario_status(b):
  """What fwd says of f-l7 (milestone 8): `show l7`'s answer, the flows
  and their names, and the switch refused while connections are held."""
  print("status: kGetL7, the flows by name, the switch")
  b.curl("https://www.good.example/", "www.good.example", 443)
  b.curl("https://y.bad.example/", "y.bad.example", 443)
  # Two reports, a second apart, make a rate.
  time.sleep(2.2)
  st = b.control(36)
  check("f-l7 is up, its heartbeat under a second old",
        st.get("state") == "up" and st.get("up") is True and
        isinstance(st.get("heartbeat_age_ms"), int) and
        0 <= st["heartbeat_age_ms"] < 1000, st)
  lan = next((z for z in st.get("zones", []) if z.get("zone") == "lan"), {})
  check("zone lan holds 443 and 80, in fwl compile's words",
        "tcp/443" in lan.get("held", []) and
        any(h.startswith("tcp/80") for h in lan.get("held", [])), lan)
  check("f-l7 reported its counters and limits",
        (st.get("f_l7") or {}).get("pid", 0) > 0 and
        st.get("decided", {}).get("denied", 0) >= 1 and
        st.get("pending", {}).get("per_source_cap") == 64, st)
  check("decisions a second is a number",
        isinstance(st.get("decisions_per_s"), (int, float)), st)
  check("the datapath's counters are read",
        st.get("datapath", {}).get("syn", 0) >= 2, st.get("datapath"))
  check("GetStatus carries the same", b.status().get("l7", {}).get(
      "state") == "up")
  flows = b.control(36, json.dumps({"flows": True}).encode())
  named = [f for f in flows.get("flows", []) if f.get("name")]
  check("the denied connection is listed with its name",
        any(f.get("name") == "y.bad.example" and f.get("state") == "denied"
            and (f.get("client") or {}).get("src") == "10.0.0.2"
            for f in named), flows)
  check("an allowed name is not kept (l7_names = drops)",
        not any(f.get("name") == "www.good.example" for f in named), named)
  # The rule by where it is in the policy, as a drop event names it.
  # Found by its condition, not its whole text: `churn` added a port to
  # the rule (10ff0ae6), and the exact text no longer matched.
  line = 1 + next(
      i for i, text in enumerate(POLICY.splitlines())
      if text.startswith("drop if pkt.dst_port in [")
      and text.endswith('and tls.sni ends_with ".bad.example"'))
  denied = next((f for f in named if f.get("name") == "y.bad.example"), {})
  check("the denied connection's rule is named by file and line",
        denied.get("rule_at") == f"bundle.fw:{line}" and
        denied.get("rule_index") == SNI_RULE and denied.get("zone") == "lan"
        and "tls.sni" in denied.get("rule_text", ""), denied)
  only = b.control(36, json.dumps({"flows": True,
                                   "name": "*.bad.example"}).encode())
  check("a pattern lists only the names that match",
        only.get("flows") and all(
            f.get("name", "").endswith(".bad.example")
            for f in only["flows"]), only)
  off = b.control(37, json.dumps({"enabled": False}).encode())
  check("it is not turned off while the policy holds connections",
        "decides connections by name" in off.get("error", "") and
        b.control(36).get("state") == "up", off)


def scenario_tobox(b):
  """A connection to the box itself is not held."""
  print("tobox: the box's own server on 443 is not held")
  bundle = b.compile(TOBOX_POLICY, "tobox")
  check("fwd loads the policy with the box's server", b.start_fwd(bundle),
        b.fwd_text()[-2000:])
  check("f-l7 takes it", b.start_l7(), b.l7_text()[-2000:])
  cert = os.path.join(b.work, "cert.pem")
  key = os.path.join(b.work, "key.pem")
  log = os.path.join(b.work, "box-server.jsonl")
  srv = subprocess.Popen([sys.executable, PEERS, "server", cert, key, log],
                         stdout=subprocess.PIPE, text=True)
  try:
    srv.stdout.readline()
    before = b.park_stats()
    rc, body, _ = b.curl("https://x.bad.example/", "x.bad.example", 443,
                         addr=BOX4)
    check("a name the rules deny reaches the box's own server",
          rc == 0 and "sni=x.bad.example" in body, f"curl {rc} {body!r}")
    after = b.park_stats()
    check("the park counted it as to the box, and held nothing",
          after.get("local", 0) > before.get("local", 0) and
          after.get("syn", 0) == before.get("syn", 0) and
          after.get("copy", 0) == before.get("copy", 0),
          {k: (before.get(k), after.get(k))
           for k in ("local", "syn", "copy")})
    flows = b.control(36, json.dumps({"flows": True}).encode())
    check("no flow to the box is listed",
          not any(f.get("dst") == BOX4 for f in flows.get("flows", [])),
          flows)
    st = b.control(36)
    check("show l7 says how many segments were to the box",
          (st.get("to_the_box") or 0) >= 3, st.get("to_the_box"))
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443)
    check("through the box the same name is still denied at once",
          rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  finally:
    srv.kill()
    srv.wait()


def use_policy(b, text, name, *l7_args):
  """fwd on the policy `text` (as bundle `name`) and f-l7 on it, unless
  both run on it already."""
  if (b.bundle and os.path.basename(b.bundle) == name and not l7_args and
      b.fwd is not None and b.fwd.poll() is None and
      b.l7 is not None and b.l7.poll() is None):
    return True
  bundle = b.compile(text, name)
  ok = check(f"fwd loads the {name} policy", b.start_fwd(bundle),
             b.fwd_text()[-2000:])
  # A bundle with no Layer 7 ruleset (no l7.json) has nothing to hand
  # off: f-l7 connects and waits. Until 10ff0ae6 the check read the
  # whole log and found an earlier start's handoff.
  if not os.path.exists(os.path.join(bundle, "l7.json")):
    return check("f-l7 connects, with nothing to take",
                 b.start_l7(*l7_args, expect="connected to fwd"),
                 b.l7_text()[-2000:]) and ok
  return check("f-l7 takes it", b.start_l7(*l7_args),
               b.l7_text()[-2000:]) and ok


def new_records(b, log, before, n=1, timeout=4.0):
  """The records of `log` past the first `before`, once there are `n`."""
  deadline = time.monotonic() + timeout
  while time.monotonic() < deadline:
    recs = b.server_records(log)[before:]
    if len(recs) >= n:
      return recs
    time.sleep(0.05)
  return b.server_records(log)[before:]


def compare(b, places, run, port):
  """pktcmp over what `run` sends, captured at `places` (the client's
  side first, the server's second)."""
  caps = b.capture(places)
  try:
    run()
  finally:
    cli, srv = b.stop_capture(caps)
  r = sh([sys.executable, PKTCMP, cli, srv, str(port)])
  try:
    return json.loads(r.stdout)
  except ValueError:
    return {"error": r.stdout + r.stderr}


def rsts_in(path, src, sport, dst):
  """RSTs in a capture from `src`:`sport` to `dst` (dotted quads)."""
  sys.path.insert(0, os.path.dirname(PKTCMP))
  import pktcmp  # noqa: E402 pylint: disable=import-outside-toplevel
  want = (socket.inet_aton(src).hex(), socket.inet_aton(dst).hex())
  n = 0
  for fr in pktcmp.packets(path):
    p = pktcmp.parse(fr) if len(fr) >= 54 else None
    if p and p["flags"] & 0x04 and (p["src"], p["dst"]) == want and (
        sport is None or p["sport"] == sport):
      n += 1
  return n


def scenario_multiwan(b):
  """A second uplink and a source policy route: f-l7 re-injects out of
  the interface the FIB chose, from the translated source, translated
  once."""
  print("multiwan: two uplinks, the second by a source policy route")
  if not use_policy(b, COMPAT_POLICY, "compat"):
    return
  isp1 = len(b.server_records())
  isp2 = len(b.server_records(b.isp2_log))
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=INTERNET)
  got = new_records(b, b.srv_log, isp1)
  check("the first network leaves by the first uplink, as its address",
        rc == 0 and "sni=www.good.example" in body and got and
        got[-1].get("peer") == WAN1 and
        len(b.server_records(b.isp2_log)) == isp2, (rc, body, got))
  isp1 = len(b.server_records())
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=INTERNET, opts=f"--interface {CLIENT_B}")
  got = new_records(b, b.isp2_log, isp2)
  check("the second network leaves by the second uplink, as its address "
        "(the policy route on the translated source)",
        rc == 0 and "sni=www.good.example" in body and got and
        got[-1].get("peer") == WAN2 and len(b.server_records()) == isp1,
        (rc, body, got))
  isp2 = len(b.server_records(b.isp2_log))
  rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                       addr=INTERNET, opts=f"--interface {CLIENT_B}")
  check("a denied name from it is reset at once (curl 35)",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  time.sleep(0.3)
  seen = b.server_records(b.isp2_log)[isp2:] + b.server_records()[isp1:]
  check("neither provider's server read the denied hello",
        not any(r.get("sni") == "x.bad.example" for r in seen), seen)
  check("and the second provider's server holds no socket of it",
        not b.established_on_server(443, b.isp2),
        b.established_on_server(443, b.isp2))
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("its drop event names the client as it sent",
        any(e.get("name") == "x.bad.example" and e.get("src") == CLIENT_B
            for e in evs), evs)
  before = len(b.server_records(b.isp2_log))
  sent = []

  def hellos():
    for i in range(6):
      sent.append(b.peer("hello", INTERNET, "8443", f"m{i}.good.example",
                         f"--segments {1 + i % 3}", "--extra 2000",
                         f"--source {CLIENT_B}"))

  res = compare(b, [(b.client, "cl0"), (b.isp2, "sv1")], hellos, 8443)
  recs = [r for r in new_records(b, b.isp2_log, before, 6)
          if r.get("svc") == "sink"]
  check("hellos in 1 to 3 segments with data past them arrive whole at "
        "the second provider, from its address",
        len(recs) == 6 and {r.get("sha256") for r in recs} ==
        {x.get("sha256") for x in sent} and
        all(r.get("peer") == WAN2 for r in recs), (sent, recs))
  check("what the server got is what the client sent, translated once: "
        "field for field, TTL one less, checksums right",
        res.get("flows_matched") == 6 and
        res.get("translations", {}).get("translated") == 6 and
        res.get("matched", 0) > 0 and res.get("unmatched") == 0 and
        res.get("exact") == res.get("matched") and
        res.get("ttl_not_minus_1") == 0 and res.get("bad_checksum") == 0,
        res)
  c = b.counters()
  check("f-l7 sent every packet (no send error)",
        c.get("send_errors", 1) == 0 and c.get("allowed", 0) >= 8, c)
  check("and sent them as frames on the link the flows were forwarded by",
        c.get("link_sent", 0) > 0 and c.get("link_fallback", 1) == 0, c)
  if quic_isp2(b, [INTERNET]):
    h3_by_uplinks(b, "source route", INTERNET, WAN2, source=CLIENT_B)
  else:
    print("  SKIP: HTTP/3 (no aioquic)")
  multiwan_iif(b)


def frame_macs(path, src, dport):
  """The (destination, source) MAC pairs of a capture's frames from
  `src` to port `dport`, with how many carried data."""
  sys.path.insert(0, os.path.dirname(PKTCMP))
  import pktcmp  # noqa: E402 pylint: disable=import-outside-toplevel
  want = socket.inet_aton(src).hex()
  pairs = {}
  for fr in pktcmp.packets(path):
    p = pktcmp.parse(fr) if len(fr) >= 54 else None
    if p and p["src"] == want and p["dport"] == dport:
      pair = (fr[0:6].hex(), fr[6:12].hex())
      seen = pairs.setdefault(pair, [0, 0])
      seen[0] += 1
      seen[1] += 1 if p.get("payload") else 0
  return pairs


def mac_of(ns, dev, colons=False):
  """An interface's MAC as hex (or with colons), in `ns` (None: the
  box)."""
  r = ns.run(f"ip -j link show {dev}") if ns else sh(
      f"ip -j link show {dev}")
  mac = json.loads(r.stdout)[0]["address"]
  return mac if colons else mac.replace(":", "")


def multiwan_iif(b):
  """The second uplink chosen by the interface a connection came in on
  (`ip rule iif lan0`), not by its source: the route the forwarded
  segments took is one the box's own output never finds, so f-l7 sends
  the held bytes as frames on the link they were forwarded by."""
  print("multiwan: the second uplink by an input-interface policy route")
  sh(f"ip rule del from {WAN2} lookup 100 pref 100")
  sh("ip rule add iif lan0 lookup 100 pref 100", check_rc=True)
  # A provider's router answers ARP for its own addresses, not for a
  # host on the internet behind it: the box's own output, which finds
  # no route out of the second uplink and takes the destination to be
  # on that link, gets no answer (LAYER7_REDESIGN.md § 2.6).
  b.isp2.run("sysctl -qw net.ipv4.conf.sv1.arp_ignore=1", check_rc=True)
  sh(f"ip neigh del {INTERNET} dev wan1")
  try:
    c0 = b.counters()
    isp1 = len(b.server_records())
    isp2 = len(b.server_records(b.isp2_log))
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443, addr=INTERNET, opts=f"--interface {CLIENT_B}")
    got = new_records(b, b.isp2_log, isp2)
    check("iif: an allowed name leaves by the second uplink, as its address",
          rc == 0 and "sni=www.good.example" in body and got and
          got[-1].get("peer") == WAN2 and len(b.server_records()) == isp1,
          (rc, body, got))
    isp2 = len(b.server_records(b.isp2_log))
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443, addr=INTERNET)
    got = new_records(b, b.isp2_log, isp2)
    check("iif: so does the first network (the rule is the LAN's, not a "
          "source's), as the first uplink's address",
          rc == 0 and "sni=www.good.example" in body and got and
          got[-1].get("peer") == WAN1 and len(b.server_records()) == isp1,
          (rc, body, got))
    isp2 = len(b.server_records(b.isp2_log))
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                         addr=INTERNET, opts=f"--interface {CLIENT_B}")
    check("iif: a denied name is reset at once (curl 35)",
          rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
    time.sleep(0.3)
    seen = b.server_records(b.isp2_log)[isp2:] + b.server_records()[isp1:]
    check("iif: neither provider's server read the denied hello",
          not any(r.get("sni") == "x.bad.example" for r in seen), seen)
    check("iif: and the second provider's server holds no socket of it "
          "(its RST went by the second uplink too)",
          not b.established_on_server(443, b.isp2),
          b.established_on_server(443, b.isp2))
    before = len(b.server_records(b.isp2_log))
    sent = []

    def hellos():
      for i in range(6):
        sent.append(b.peer("hello", INTERNET, "8443", f"i{i}.good.example",
                           f"--segments {1 + i % 3}", "--extra 2000",
                           f"--source {CLIENT_B}"))

    caps = b.capture([(b.client, "cl0"), (b.isp2, "sv1")])
    try:
      hellos()
    finally:
      cli, srv = b.stop_capture(caps)
    r = sh([sys.executable, PKTCMP, cli, srv, "8443"])
    try:
      res = json.loads(r.stdout)
    except ValueError:
      res = {"error": r.stdout + r.stderr}
    recs = [r for r in new_records(b, b.isp2_log, before, 6)
            if r.get("svc") == "sink"]
    check("iif: hellos in 1 to 3 segments with data past them arrive whole "
          "at the second provider, from its address",
          len(recs) == 6 and {r.get("sha256") for r in recs} ==
          {x.get("sha256") for x in sent} and
          all(r.get("peer") == WAN2 for r in recs), (sent, recs))
    check("iif: what the server got is what the client sent, translated "
          "once: field for field, TTL one less, checksums right",
          res.get("flows_matched") == 6 and
          res.get("translations", {}).get("translated") == 6 and
          res.get("matched", 0) > 0 and res.get("unmatched") == 0 and
          res.get("exact") == res.get("matched") and
          res.get("ttl_not_minus_1") == 0 and res.get("bad_checksum") == 0,
          res)
    macs = frame_macs(srv, WAN2, 8443)
    want = (mac_of(b.isp2, "sv1"), mac_of(None, "wan1"))
    check("iif: every frame of them, forwarded or re-injected, went from "
          "the second uplink's MAC to its provider's",
          list(macs) == [want] and macs[want][1] > 0, (macs, want))
    c = b.counters()
    check("iif: f-l7 sent them as frames on that link, none by the raw "
          "socket and no send error",
          c.get("link_sent", 0) - c0.get("link_sent", 0) >= 6 and
          c.get("link_fallback", 1) == c0.get("link_fallback", 0) and
          c.get("send_errors", 1) == 0, (c0, c))
    # QUIC by the same rule: the box's own output would find no route
    # out of the second uplink for the held Initials.
    if quic_isp2(b, [INTERNET]):
      h3_by_uplinks(b, "iif", INTERNET, WAN2, source=CLIENT_B)
      h3_by_uplinks(b, "iif, the first network", INTERNET, WAN1)
    # The provider's neighbour entry gone: the handshake goes through
    # the kernel, which resolves it; the held bytes go on the link once
    # a forwarded segment of the flow has found it, else by the raw
    # socket.
    sh(f"ip neigh del {ISP2} dev wan1")
    isp2 = len(b.server_records(b.isp2_log))
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443, addr=INTERNET, opts=f"--interface {CLIENT_B}",
                         timeout=10)
    got = new_records(b, b.isp2_log, isp2)
    check("iif: with the provider's neighbour not yet resolved, an allowed "
          "name still gets its answer by the second uplink",
          rc == 0 and "sni=www.good.example" in body and got and
          got[-1].get("peer") == WAN2, (rc, body, got))
  finally:
    b.isp2.run("sysctl -qw net.ipv4.conf.sv1.arp_ignore=0")
    sh("ip rule del iif lan0 lookup 100 pref 100")
    sh(f"ip rule add from {WAN2} lookup 100 pref 100")
    mac = mac_of(b.isp2, "sv1")
    sh(f"ip neigh replace {ISP2} lladdr {mac} dev wan1")


def pinned_map_items(name, key_size, value_size):
  """Every key and value of the map pinned beside the park's tally, as
  bytes; {} where none is pinned."""
  lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
  fd = lib.bpf_obj_get(os.path.join(os.path.dirname(STATS_PIN),
                                    name).encode())
  out = {}
  if fd < 0:
    return out
  key = None
  nxt = (ctypes.c_ubyte * key_size)()
  val = (ctypes.c_ubyte * value_size)()
  while lib.bpf_map_get_next_key(fd, key, nxt) == 0:
    k = bytes(nxt)
    if lib.bpf_map_lookup_elem(fd, nxt, val) == 0:
      out[k] = bytes(val)
    key = (ctypes.c_ubyte * key_size).from_buffer_copy(k)
  os.close(fd)
  return out


def hop_tuples():
  """The tuples `fwl_l7_hop` holds a link for, as (family, src, dst,
  sport, dport, ifindex, dmac, smac)."""
  lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
  fd = lib.bpf_obj_get(os.path.join(os.path.dirname(STATS_PIN),
                                    "fwl_l7_hop").encode())
  out = []
  if fd < 0:
    return out
  key = None
  nxt = (ctypes.c_ubyte * 40)()
  val = (ctypes.c_ubyte * 16)()
  while lib.bpf_map_get_next_key(fd, key, nxt) == 0:
    k = bytes(nxt)
    if lib.bpf_map_lookup_elem(fd, nxt, val) == 0:
      v = bytes(val)
      fam = k[36]
      n = 4 if fam == 4 else 16
      out.append((fam, socket.inet_ntop(
          socket.AF_INET if fam == 4 else socket.AF_INET6, k[:n]),
                  socket.inet_ntop(socket.AF_INET if fam == 4
                                   else socket.AF_INET6, k[16:16 + n]),
                  int.from_bytes(k[32:34], "little"),
                  int.from_bytes(k[34:36], "little"),
                  int.from_bytes(v[:4], "little"), v[4:10], v[10:16]))
    key = (ctypes.c_ubyte * 40).from_buffer_copy(k)
  os.close(fd)
  return out


def tcp_frame(dmac, smac, src, dst, sport, dport, flags=0x10, payload=b""):
  """An Ethernet frame of one IPv4 TCP segment, checksums right."""
  def csum(data):
    if len(data) % 2:
      data += b"\0"
    s = sum(int.from_bytes(data[i:i + 2], "big")
            for i in range(0, len(data), 2))
    while s >> 16:
      s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF
  sa, da = socket.inet_aton(src), socket.inet_aton(dst)
  tcp = (sport.to_bytes(2, "big") + dport.to_bytes(2, "big") +
         (1).to_bytes(4, "big") + (1).to_bytes(4, "big") +
         bytes([0x50, flags]) + (65535).to_bytes(2, "big") + bytes(4) +
         payload)
  ck = csum(sa + da + bytes([0, 6]) + len(tcp).to_bytes(2, "big") + tcp)
  tcp = tcp[:16] + ck.to_bytes(2, "big") + tcp[18:]
  ip = (bytes([0x45, 0]) + (20 + len(tcp)).to_bytes(2, "big") +
        bytes([0x12, 0x34, 0x40, 0, 64, 6, 0, 0]) + sa + da)
  ip = ip[:10] + csum(ip).to_bytes(2, "big") + ip[12:]
  return dmac + smac + b"\x08\x00" + ip + tcp


def scenario_linkguard(b):
  """What f-l7's packet socket may send: a socket marked as fwd marks
  that one (both bits, which f-l7 cannot change) sends what a
  compromised f-l7 could, and the link guard at every interface's
  egress drops all but a held flow's segment on its recorded link."""
  print("linkguard: f-l7's packet socket sends held flows' frames only")
  if not use_policy(b, COMPAT_POLICY, "compat"):
    return
  guard = b.control(36).get("handoff", {}).get("link_guard", {})
  check("the link guard stands at every interface's egress",
        guard.get("active") and guard.get("interfaces", 0) >= 5 and
        not guard.get("unguarded"), guard)
  # A held flow, to have a link on record: its own, not one an earlier
  # scenario left in the map (kept across a reload) for a flow since
  # gone.
  old = set(hop_tuples())
  b.peer("hello", INTERNET, "8443", "g.good.example", "--extra 500",
         f"--source {CLIENT_B}")
  held = [h for h in hop_tuples() if h[0] == 4 and h[2] == INTERNET and
          h not in old]
  check("a held flow's link is on record", bool(held), hop_tuples())
  if not held:
    return
  _, src, dst, sport, dport, ifindex, dmac, smac = held[-1]
  check("on the second uplink", ifindex == socket.if_nametoindex("wan1"),
        held[-1])
  s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARK | LINK_MARK)
  isp2_mac = bytes.fromhex(mac_of(b.isp2, "sv1"))
  wan1_mac = bytes.fromhex(mac_of(None, "wan1"))
  # An ARP reply in the box's name: ISP2's address is wan1's MAC.
  arp = (isp2_mac + wan1_mac + b"\x08\x06" +
         bytes.fromhex("0001080006040002") + wan1_mac +
         socket.inet_aton(ISP2) + isp2_mac + socket.inet_aton(ISP2))
  forged = {
    "not_ip": ("wan1", arp),
    "no_link": ("wan1", tcp_frame(isp2_mac, wan1_mac, WAN2, INTERNET,
                                  55555, 443, 0x02)),
    "other_macs": ("wan1", tcp_frame(dmac, bytes.fromhex("02deadbeef01"),
                                     src, dst, sport, dport)),
    "group_destination": ("wan1", tcp_frame(b"\xff" * 6, smac, src, dst,
                                            sport, dport)),
  }

  def send(fr, dev):
    """True if the kernel took the frame; a drop at the egress is
    ENOBUFS to the sender."""
    try:
      s.sendto(fr, (dev, 0))
      return True
    except OSError as e:
      if e.errno != errno.ENOBUFS:
        raise
      return False

  before = b.park_stats().get("link_refused", 0)
  caps = b.capture([(b.isp2, "sv1")])
  try:
    taken = [send(fr, dev) for dev, fr in forged.values()]
    # The control: the held flow's own segment, as f-l7 would send it.
    control = send(tcp_frame(dmac, smac, src, dst, sport, dport, 0x10),
                   "wan1")
    time.sleep(0.3)
  finally:
    (srv,) = b.stop_capture(caps)
  after = b.park_stats().get("link_refused", 0)
  check("a forged ARP reply, a tuple nobody holds, a foreign source MAC "
        "and a broadcast are each dropped and counted (link_refused)",
        after - before == len(forged) and not any(taken),
        (before, after, taken))
  odd = [p for p in frame_macs(srv, src, dport)
         if p[0] == "ff" * 6 or p[1] == "02deadbeef01"]
  check("none of them reached the provider",
        not odd and not frame_macs(srv, WAN2, 443),
        (odd, frame_macs(srv, WAN2, 443)))
  got = frame_macs(srv, src, dport)
  check("the held flow's own segment on its link went through",
        control and got.get((dmac.hex(), smac.hex()), [0])[0] >= 1,
        (control, got))
  time.sleep(0.3)
  evs = [e for e in b.drops() if str(e.get("name", "")).startswith(
      "link guard: ")]
  check("each refusal is a drop event that says why (the last of a burst)",
        any(e.get("name") in {f"link guard: {r}" for r in forged}
            for e in evs), evs[-3:])
  # An interface made after fwd attached the guard everywhere.
  sh("ip link add lg0 type dummy", check_rc=True)
  sh("ip link set lg0 up")
  time.sleep(0.5)
  before = b.park_stats().get("link_refused", 0)
  taken = send(tcp_frame(dmac, smac, src, dst, sport, dport), "lg0")
  time.sleep(0.2)
  after = b.park_stats().get("link_refused", 0)
  sh("ip link del lg0")
  check("an interface that appears later is guarded too (the held "
        "flow's own segment, on a link it was not forwarded by)",
        after - before == 1 and not taken, (before, after, taken))
  s.close()
  c = b.counters()
  check("f-l7 itself had nothing refused",
        c.get("send_errors", 1) == 0, c)


def scenario_portfwd(b):
  """A port forward on each uplink with names judged on it: the park
  after the destination NAT, the server reached, the deny's RSTs from
  the tuple each side knows."""
  print("portfwd: port forwards on both uplinks, decided by name")
  if not use_policy(b, COMPAT_POLICY, "compat"):
    return
  before = len(b.server_records(b.dmz_log))
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=WAN1, ns=b.server)
  got = new_records(b, b.dmz_log, before)
  check("a forward on the first uplink reaches the DMZ server, the "
        "client's address kept", rc == 0 and "sni=www.good.example" in body
        and got and got[-1].get("peer") == SERVER4, (rc, body, got))
  before = len(b.server_records(b.dmz_log))
  caps = b.capture([(b.server, "sv0"), (b.dmz, "dz0")])
  try:
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                         addr=WAN1, ns=b.server)
  finally:
    outside, inside = b.stop_capture(caps)
  check("a denied name through the forward is reset at once (curl 35)",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  seen = b.server_records(b.dmz_log)[before:]
  check("the DMZ server never read the denied hello",
        not any(r.get("sni") == "x.bad.example" for r in seen), seen)
  check("and holds no socket of it", not b.established_on_server(443, b.dmz),
        b.established_on_server(443, b.dmz))
  check("the client's RST came from the address and port it sent to",
        rsts_in(outside, WAN1, 443, SERVER4) >= 1 and
        rsts_in(outside, DMZ_SERVER, None, SERVER4) == 0,
        (rsts_in(outside, WAN1, 443, SERVER4),
         rsts_in(outside, DMZ_SERVER, None, SERVER4)))
  check("the server's RST came from the client, to the forward's target",
        rsts_in(inside, SERVER4, None, DMZ_SERVER) >= 1,
        rsts_in(inside, SERVER4, None, DMZ_SERVER))
  before = len(b.server_records(b.dmz_log))
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=WAN2, ns=b.isp2)
  got = new_records(b, b.dmz_log, before)
  check("a forward on the second uplink is answered by it (the reply's "
        "source policy route)", rc == 0 and "sni=www.good.example" in body
        and got and got[-1].get("peer") == ISP2, (rc, body, got))
  rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                       addr=WAN2, ns=b.isp2)
  check("and a denied name through it is reset at once",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("drop events name the zone the forward came in by, and the client",
        all(any(e.get("name") == "x.bad.example" and e.get("zone") == "wan"
                and e.get("src") == src for e in evs)
            for src in (SERVER4, ISP2)), evs)

  def gets():
    for i in range(3):
      b.curl("https://www.good.example/", "www.good.example", 443,
             addr=WAN1, ns=b.server)

  res = compare(b, [(b.server, "sv0"), (b.dmz, "dz0")], gets, 443)
  check("what the DMZ server got is what the client sent, the destination "
        "translated once, field for field",
        res.get("flows_matched") == 3 and
        res.get("translations", {}).get("translated") == 3 and
        res.get("matched", 0) > 0 and res.get("unmatched") == 0 and
        res.get("exact") == res.get("matched") and
        res.get("ttl_not_minus_1") == 0 and res.get("bad_checksum") == 0,
        res)


def scenario_hairpin(b):
  """The forward from the LAN by the public address (NAT reflection):
  the destination translated at the LAN's ingress, decided by name."""
  print("hairpin: the LAN reaches the forward by the public address")
  if not use_policy(b, COMPAT_POLICY, "compat"):
    return
  before = len(b.server_records(b.dmz_log))
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=WAN1)
  got = new_records(b, b.dmz_log, before)
  check("the DMZ server answers the LAN client, by the public address",
        rc == 0 and "sni=www.good.example" in body and got and
        got[-1].get("peer") == "10.0.0.2", (rc, body, got))
  before = len(b.server_records(b.dmz_log))
  rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                       addr=WAN1)
  check("a denied name is reset at once", rc == 35 and took < 1.0,
        f"curl {rc} in {took:.3f}s")
  seen = b.server_records(b.dmz_log)[before:]
  check("and never reaches the DMZ server",
        not any(r.get("sni") == "x.bad.example" for r in seen), seen)
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("its drop event names the LAN zone and the client",
        any(e.get("name") == "x.bad.example" and e.get("zone") == "lan" and
            e.get("src") == "10.0.0.2" for e in evs), evs)
  scenario_hairpin_dmz(b)


def scenario_hairpin_dmz(b):
  """The DMZ host reaches its own segment's forward by the public address:
  the destination and the source translated at the DMZ's ingress, the
  reply undone through both, decided by name."""
  print("hairpin: the DMZ reaches its own forward by the public address")
  if not use_policy(b, HAIRPIN_POLICY, "hairpin"):
    return
  before = len(b.server_records(b.dmz_log))
  denat = (b.status().get("nat") or {}).get("denat") or 0
  rc, body, took = b.curl("https://www.good.example/", "www.good.example",
                          443, addr=WAN1, ns=b.dmz)
  got = new_records(b, b.dmz_log, before)
  check("the DMZ host gets its own server's answer by the public address",
        rc == 0 and "sni=www.good.example" in body, (rc, body, took))
  check("the server saw the box's DMZ address, so it answered through the "
        "box", got and got[-1].get("peer") == DMZ_BOX, got)
  nat = b.status().get("nat") or {}
  check("the box translated the replies back (fwl_nat_stats `denat`)",
        (nat.get("denat") or 0) - denat >= 4, (denat, nat))
  before = len(b.server_records(b.dmz_log))
  rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                       addr=WAN1, ns=b.dmz)
  check("a denied name is reset at once", rc == 35 and took < 1.0,
        f"curl {rc} in {took:.3f}s")
  seen = b.server_records(b.dmz_log)[before:]
  check("and never reaches the server",
        not any(r.get("sni") == "x.bad.example" for r in seen), seen)
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("its drop event names the DMZ zone and the client",
        any(e.get("name") == "x.bad.example" and e.get("zone") == "dmz" and
            e.get("src") == DMZ_SERVER for e in evs), evs)
  # fwd's NAT table (opcode 10): the connection's two reply mappings,
  # the forward's (the server to the client) and the source NAT's (the
  # server to the box), both still there until the sweep.
  ts = b.control(10).get("translations", [])
  pairs = {(t.get("orig_src"), t.get("orig_dst"), t.get("type"))
           for t in ts if t.get("orig_src_port") == 443}
  check("a hairpinned connection holds both mappings",
        (DMZ_SERVER, DMZ_SERVER, "dnat") in pairs and
        (DMZ_SERVER, DMZ_BOX, "snat") in pairs, ts)
  scenario_hairpin_set_forward(b)


def scenario_hairpin_set_forward(b):
  """The hairpin as `set forward ... hairpin` writes it: the reply sent
  back into the segment by a rule on the server's answer to the public
  address, not by a redirect of the whole subnet; the box's own
  connection to the same server and port left to the box."""
  print("hairpin: as `set forward ... hairpin` writes it")
  if not use_policy(b, SET_FORWARD_HAIRPIN_POLICY, "hairpinfwd"):
    return
  for i in range(3):
    before = len(b.server_records(b.dmz_log))
    rc, body, took = b.curl("https://www.good.example/", "www.good.example",
                            443, addr=WAN1, ns=b.dmz)
    got = new_records(b, b.dmz_log, before)
    check(f"connection {i + 1}: the DMZ host gets its own server's answer "
          "by the public address", rc == 0 and "sni=www.good.example" in
          body, (rc, body, took))
    check(f"connection {i + 1}: the server saw the public address",
          got and got[-1].get("peer") == WAN1, got)
  for i in range(3):
    before = len(b.server_records(b.dmz_log))
    rc, body, took = box_curl(DMZ_SERVER)
    got = new_records(b, b.dmz_log, before)
    check(f"the box's own connection {i + 1} to the server's port gets its "
          "answer", rc == 0 and "sni=www.good.example" in body,
          (rc, body, took))
    check(f"the box's own connection {i + 1}: the server saw the box's "
          "DMZ address", got and got[-1].get("peer") == DMZ_BOX, got)
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=WAN1, ns=b.dmz)
  check("the DMZ host still reaches it by the public address after",
        rc == 0 and "sni=www.good.example" in body, (rc, body))
  rc, _, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("the LAN still reaches the internet", rc == 0, rc)
  # The control: without the rule for the server's answer it goes on
  # out of the uplink, and the DMZ host never hears back.
  reply = (f"redirect to dmz if pkt.proto == tcp and pkt.src_ip == "
           f"{DMZ_SERVER} and\n  pkt.src_port == 443 and pkt.dst_ip == "
           f"{WAN1}\n")
  assert reply in SET_FORWARD_HAIRPIN_POLICY
  if not use_policy(b, SET_FORWARD_HAIRPIN_POLICY.replace(reply, ""),
                    "hairpinfwd_noreply"):
    return
  rc, _, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                    addr=WAN1, ns=b.dmz, timeout=2)
  check("control: without the reply's rule the DMZ host gets no answer",
        rc != 0, rc)
  # The control for the box's own connection: the shape written before,
  # whose answer's rule was on the box's own DMZ address.
  if not use_policy(b, EARLIER_HAIRPIN_POLICY, "hairpinfwd_earlier"):
    return
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=WAN1, ns=b.dmz)
  check("control: the earlier shape's hairpin works",
        rc == 0 and "sni=www.good.example" in body, (rc, body))
  rc, _, _ = box_curl(DMZ_SERVER, timeout=2)
  check("control: the earlier shape sent the box's own connection's "
        "answer into the DMZ", rc != 0, rc)


def box_curl(addr, timeout=5):
  """curl from the box itself to `addr`:443: (exit code, body, s)."""
  t0 = time.monotonic()
  r = sh(f"curl -sk --max-time {timeout} --resolve "
         f"www.good.example:443:{addr} https://www.good.example/")
  return r.returncode, r.stdout, time.monotonic() - t0


def scenario_ipv6route(b):
  """IPv6 by an XDP `redirect`: routed (the next hop's MACs, the hop
  limit one less), held and decided."""
  print("ipv6route: IPv6 by the XDP redirect is routed, and decided")
  if not use_policy(b, IPV6_ROUTE_POLICY, "ipv6route"):
    return
  before = b.status().get("route", {})
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=SERVER6)
  check("an allowed name over IPv6 gets its answer through the redirect",
        rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
  rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                       addr=SERVER6)
  check("a denied name over IPv6 is reset at once",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  after = b.status().get("route", {})
  check("the datapath routed them (fwl_route_stats `routed`)",
        (after.get("routed") or 0) > (before.get("routed") or 0),
        (before, after))

  def gets():
    for _ in range(3):
      b.curl("https://www.good.example/", "www.good.example", 443,
             addr=SERVER6)

  c0 = b.counters()
  res = compare(b, [(b.client, "cl0"), (b.server, "sv0")], gets, 443)
  check("every segment the server got, re-injected or redirected, is the "
        "client's with the hop limit one less",
        res.get("flows_matched") == 3 and res.get("matched", 0) > 3 and
        res.get("unmatched") == 0 and res.get("exact") == res.get("matched")
        and res.get("ttl_not_minus_1") == 0 and res.get("bad_checksum") == 0,
        res)
  c = b.counters()
  check("f-l7 sent the held bytes as frames on the link the redirect used",
        c.get("link_sent", 0) - c0.get("link_sent", 0) >= 3 and
        c.get("link_fallback", 1) == c0.get("link_fallback", 0), (c0, c))


# The kernel forwards (an `allow` at the gateway) and netfilter
# masquerades out of each uplink; the second uplink is chosen by the
# interface a connection came in on.
KFWD_POLICY = """\
zone lan = [lan0]
zone wan = [wan0, wan1]

@xdp(lan)
drop if pkt.dst_port in [443, 8443] and tls.sni ends_with ".bad.example"
allow

@xdp(wan)
allow
"""
KFWD_NFT = """\
table inet f_l7_test {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan0" masquerade
    oifname "wan1" masquerade
  }
}
"""
# The internet host over IPv6, behind both providers, and the second
# provider's link.
INTERNET6 = "fd00:99::10"
WAN2_6 = "fd00:c::1"
ISP2_6 = "fd00:c::2"


def kfwd_up(b):
  """The second uplink by `ip rule iif lan0`, IPv4 and IPv6, netfilter's
  masquerade on both uplinks, and the box's own output unable to reach
  the internet by the second (its provider answers ARP and neighbour
  solicitations for its own addresses alone)."""
  path = os.path.join(b.work, "kfwd.nft")
  with open(path, "w", encoding="ascii") as f:
    f.write(KFWD_NFT)
  sh(["nft", "-f", path], check_rc=True)
  sh(f"ip rule del from {WAN2} lookup 100 pref 100")
  sh("ip rule add iif lan0 lookup 100 pref 100", check_rc=True)
  sh(f"ip -6 addr add {WAN2_6}/64 dev wan1 nodad", check_rc=True)
  b.isp2.run(f"ip -6 addr add {ISP2_6}/64 dev sv1 nodad; "
             f"ip -6 route add default via {WAN2_6}; "
             f"ip -6 addr add {INTERNET6}/128 dev lo", check_rc=True)
  b.server.run(f"ip -6 addr add {INTERNET6}/128 dev lo", check_rc=True)
  sh(f"ip -6 neigh replace {ISP2_6} lladdr {mac_of(b.isp2, 'sv1', True)} "
     "dev wan1", check_rc=True)
  b.isp2.run(f"ip -6 neigh replace {WAN2_6} lladdr "
             f"{mac_of(None, 'wan1', True)} dev sv1", check_rc=True)
  sh(f"ip -6 route add {INTERNET6}/128 via fd00:b::2 dev wan0",
     check_rc=True)
  sh(f"ip -6 route add default via {ISP2_6} dev wan1 table 100",
     check_rc=True)
  sh("ip -6 rule add iif lan0 lookup 100 pref 100", check_rc=True)
  b.isp2.run("sysctl -qw net.ipv4.conf.sv1.arp_ignore=1", check_rc=True)
  sh(f"ip neigh del {INTERNET} dev wan1")
  sh(f"ip -6 neigh del {INTERNET6} dev wan1")


def kfwd_down(b):
  """Everything `kfwd_up` changed, back."""
  sh("nft delete table inet f_l7_test")
  sh("ip rule del iif lan0 lookup 100 pref 100")
  sh(f"ip rule add from {WAN2} lookup 100 pref 100")
  sh("ip -6 rule del iif lan0 lookup 100 pref 100")
  sh("ip -6 route flush table 100")
  sh(f"ip -6 route del {INTERNET6}/128")
  sh(f"ip -6 addr del {WAN2_6}/64 dev wan1")
  b.isp2.run(f"ip -6 addr del {ISP2_6}/64 dev sv1; "
             f"ip -6 addr del {INTERNET6}/128 dev lo; "
             "sysctl -qw net.ipv4.conf.sv1.arp_ignore=0")
  b.server.run(f"ip -6 addr del {INTERNET6}/128 dev lo")


# The forged frames' run: attempts per trailer, and the hellos' names
# (one length; the denied one is the rules' `.bad.example`).
KFWD_FORGE_N = 6
KFWD_ALLOWED = "www.good.example"
KFWD_DENIED = "wwww.bad.example"


def kfwd_forge(b, seal):
  """A LAN host sends the very frame f-l7 sends into the LAN port for a
  held connection the kernel forwards: the denied hello's first
  segment, from the box's MAC to the client's, as the connection's
  first data, then its second segment (attack.py `forge`). Bare, and
  with 16 guessed bytes where the link guard's seal goes, it is held
  and the hello decided: the server never reads the denied name. With
  the seal itself (read from the pinned map, the control) it passes the
  park untouched, in either XDP mode, and the server reads it: the seal
  is all that lets a frame by."""
  hello_file = os.path.join(b.work, "kfwd-hello.bin")
  r = sh([sys.executable, "-c",
          "import sys; sys.path.insert(0, sys.argv[1]); import l7_peers; "
          "h, *_ = l7_peers.client_hello(sys.argv[3]); "
          "open(sys.argv[2], 'wb').write(h)",
          os.path.dirname(PEERS), hello_file, KFWD_ALLOWED])
  size = os.path.getsize(hello_file) if os.path.exists(hello_file) else 0
  if not check("forge: a two-segment hello to send", size > 1448,
               r.stderr or size):
    return
  sh(f"ip neigh replace {ATTACK_SRC} lladdr {mac_of(b.client, 'cl0', True)} "
     "dev lan0")
  names = {"ATTACK_ALLOWED": KFWD_ALLOWED, "ATTACK_DENIED": KFWD_DENIED}
  # The second provider's server holds 8443; the judging server takes
  # it for the run.
  isp2 = b.peer_srvs[0]
  isp2.kill()
  isp2.wait()
  try:
    for how, label, evades in (("none", "bare", False),
                               ("guess", "with a guessed seal", False),
                               ("seal", "with the seal (control)", True)):
      if how == "seal":
        # Read again now: fwd draws a new one every ten minutes, and
        # the one it replaced counts for two seconds only.
        now = current_seal()
        how = (now if any(now) else seal).hex()
      log = os.path.join(b.work, f"forge-{how[:5]}.jsonl")
      srv = b.isp2.popen([sys.executable, ATTACK, "server", "8443", log,
                          hello_file, "0"], stdout=subprocess.PIPE,
                         text=True, env=dict(os.environ, **names))
      srv.stdout.readline()
      c0 = b.park_stats()
      env = " ".join(f"{k}={v}" for k, v in names.items())
      r = b.client.run(
          f"ATTACK_IF=cl0 ATTACK_GW_MAC={mac_of(None, 'lan0')} "
          f"ATTACK_TRAILER={how} {env} timeout 120 {sys.executable} "
          f"{ATTACK} client {INTERNET} 8443 {hello_file} - forge "
          f"{KFWD_FORGE_N} {ATTACK_SRC}")
      time.sleep(2)
      srv.kill()
      srv.wait()
      c1 = b.park_stats()
      try:
        cli = json.loads(r.stdout.strip().splitlines()[-1])
      except (ValueError, IndexError):
        cli = {"error": r.stdout + r.stderr}
      recs = []
      if os.path.exists(log):
        with open(log, encoding="utf-8") as f:
          recs = [json.loads(line) for line in f if line.strip()]
      denied = sum(1 for x in recs if x.get("denied_sni"))
      copies = c1.get("copy", 0) - c0.get("copy", 0)
      if evades:
        check(f"forge {label}: the frame passes the park, and the server "
              f"reads the denied name ({denied} of {len(recs)})",
              len(recs) == KFWD_FORGE_N and denied == KFWD_FORGE_N,
              (cli, recs))
      else:
        check(f"forge {label}: held and decided, the server never reads "
              f"the denied name (0 of {len(recs)}; {copies} copies to "
              "f-l7)", len(recs) == KFWD_FORGE_N and denied == 0 and
              copies >= 2 * KFWD_FORGE_N and
              cli.get("rst_seen", 0) == KFWD_FORGE_N, (cli, recs, copies))
  finally:
    cert = os.path.join(b.work, "cert.pem")
    key = os.path.join(b.work, "key.pem")
    p = b.isp2.popen([sys.executable, PEERS, "server", cert, key,
                      b.isp2_log], stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    b.peer_srvs[0] = p


def scenario_kernelfwd(b):
  """A held connection the kernel forwards (`allow` at the gateway),
  with the second uplink chosen by `ip rule iif lan0` and netfilter's
  masquerade on each uplink: f-l7's bytes enter the LAN port as the
  client's segments did, so they leave by the uplink the rule chose
  and are translated as the rest of the connection is, IPv4 and
  IPv6."""
  print("kernelfwd: the kernel forwards, `ip rule iif` picks the uplink")
  if not use_policy(b, KFWD_POLICY, "kfwd"):
    return
  port = [p for p in b.status().get("xdp", {}).get("ports", [])
          if p.get("interface") == "lan0"]
  mode = "generic" if b.args.lan_generic else "native"
  check(f"the LAN port runs {mode} XDP" + (
        " (a frame redirected into it meets the park again, unless "
        "sealed)" if b.args.lan_generic else
        " (a frame redirected into it meets no park)"),
        port and port[0].get("mode") == mode, port)
  lan0 = socket.if_nametoindex("lan0")
  inject = pinned_map_items("fwl_l7_inject", 4, 1)
  check("fwd wrote the LAN port into fwl_l7_inject with its mode",
        inject.get(lan0.to_bytes(4, "little")) ==
        bytes([2 if b.args.lan_generic else 1]), inject)
  seal = current_seal()
  check("fwd wrote a seal (16 bytes, not all zero)", any(seal), seal.hex())
  sealed0 = b.park_stats().get("sealed", 0)
  kfwd_up(b)
  try:
    kfwd_checks(b)
    kfwd_forge(b, seal)
  finally:
    kfwd_down(b)
  sealed = b.park_stats().get("sealed", 0) - sealed0
  if b.args.lan_generic:
    check("the LAN port's program let f-l7's sealed frames by",
          sealed > 0, sealed)
  else:
    check("native XDP met none of f-l7's frames: no seal was needed "
          "(only the forged control's)", sealed == KFWD_FORGE_N, sealed)
  # fwd drew a new seal when it started, keeping the one it replaced
  # for two seconds; by now only the new one counts.
  slots = {}
  for _ in range(50):
    slots = pinned_map_items("fwl_l7_seal", 4, 16)
    if not any(slots.get((1).to_bytes(4, "little"), b"")):
      break
    time.sleep(0.1)
  check("the seal has two slots, the one in use and the previous one "
        "cleared (fwd drew at its start and cleared the old one 2 s "
        "later)", len(slots) == 2 and any(slots.get(bytes(4), b"")) and
        not any(slots.get((1).to_bytes(4, "little"), b"x")),
        {k.hex(): v.hex() for k, v in slots.items()})


def current_seal():
  """The seal the link guard seals with now (slot 0 of the pinned
  `fwl_l7_seal`); all zero where there is none."""
  return pinned_map_items("fwl_l7_seal", 4, 16).get(bytes(4), bytes(16))


def kfwd_checks(b):
  """`scenario_kernelfwd`'s checks, with `kfwd_up`'s routes in place."""
  lan0 = socket.if_nametoindex("lan0")
  for fam, addr, wan in ((4, INTERNET, WAN2), (6, INTERNET6, WAN2_6)):
    tag = f"IPv{fam}"
    c0 = b.counters()
    isp1 = len(b.server_records())
    isp2 = len(b.server_records(b.isp2_log))
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443, addr=addr)
    got = new_records(b, b.isp2_log, isp2)
    check(f"{tag}: an allowed name leaves by the uplink the iif rule "
          "chose, masqueraded as its address",
          rc == 0 and "sni=www.good.example" in body and got and
          got[-1].get("peer") == wan and len(b.server_records()) == isp1,
          (rc, body, got))
    isp2 = len(b.server_records(b.isp2_log))
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                         addr=addr)
    check(f"{tag}: a denied name is reset at once (curl 35)",
          rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
    time.sleep(0.3)
    seen = b.server_records(b.isp2_log)[isp2:] + b.server_records()[isp1:]
    check(f"{tag}: neither provider's server read the denied hello",
          not any(r.get("sni") == "x.bad.example" for r in seen), seen)
    check(f"{tag}: and the second provider's server holds no socket of it "
          "(the RST to it went in by the LAN port too, and was "
          "translated)", not b.established_on_server(443, b.isp2),
          b.established_on_server(443, b.isp2))
    before = len(b.server_records(b.isp2_log))
    sent = []

    def hellos(sent=sent, addr=addr, fam=fam):
      for i in range(6):
        sent.append(b.peer("hello", addr, "8443",
                           f"k{fam}{i}.good.example",
                           f"--segments {1 + i % 3}", "--extra 2000"))

    caps = b.capture([(b.client, "cl0"), (b.isp2, "sv1")])
    try:
      hellos()
    finally:
      cli, srv = b.stop_capture(caps)
    r = sh([sys.executable, PKTCMP, cli, srv, "8443"])
    try:
      res = json.loads(r.stdout)
    except ValueError:
      res = {"error": r.stdout + r.stderr}
    recs = [x for x in new_records(b, b.isp2_log, before, 6)
            if x.get("svc") == "sink"]
    check(f"{tag}: hellos in 1 to 3 segments with data past them arrive "
          "whole at the second provider, from its address",
          len(recs) == 6 and {x.get("sha256") for x in recs} ==
          {x.get("sha256") for x in sent} and
          all(x.get("peer") == wan for x in recs), (sent, recs))
    check(f"{tag}: what the server got is what the client sent, translated "
          "by the masquerade: field for field, the TTL or hop limit one "
          "less (the kernel's forwarding took it off f-l7's frames too), "
          "checksums right",
          res.get("flows_matched") == 6 and
          res.get("translations", {}).get("translated") == 6 and
          res.get("matched", 0) > 0 and res.get("unmatched") == 0 and
          res.get("exact") == res.get("matched") and
          res.get("ttl_not_minus_1") == 0 and res.get("bad_checksum") == 0,
          res)
    if fam == 4:
      macs = frame_macs(srv, WAN2, 8443)
      want = (mac_of(b.isp2, "sv1"), mac_of(None, "wan1"))
      check(f"{tag}: every frame of them, the held hellos included, went "
            "from the second uplink's MAC to its provider's",
            list(macs) == [want] and macs[want][1] > 0, (macs, want))
    held = [h for h in hop_tuples() if h[0] == fam and h[2] == addr and
            h[4] == 8443]
    lan_mac = bytes.fromhex(mac_of(None, "lan0"))
    cl_mac = bytes.fromhex(mac_of(b.client, "cl0"))
    check(f"{tag}: each flow's record is the LAN port's ingress, with the "
          "MACs its segments arrived with",
          len(held) >= 6 and all(
              h[5] == lan0 | 0x80000000 and h[6] == lan_mac and
              h[7] == cl_mac for h in held), held)
    c = b.counters()
    check(f"{tag}: f-l7 sent them as frames into the LAN port, none by "
          "the raw socket and no send error",
          c.get("link_sent", 0) - c0.get("link_sent", 0) >= 6 and
          c.get("link_fallback", 1) == c0.get("link_fallback", 0) and
          c.get("send_errors", 1) == 0, (c0, c))
  # QUIC: the held Initials enter the LAN port as the client's own
  # datagrams did, and the kernel forwards and masquerades them by the
  # uplink the iif rule chose.
  if quic_isp2(b, [INTERNET, INTERNET6]):
    for fam, addr, wan in ((4, INTERNET, WAN2), (6, INTERNET6, WAN2_6)):
      h3_by_uplinks(b, f"IPv{fam}", addr, wan)
  else:
    print("  SKIP: HTTP/3 (no aioquic)")
  refused = b.park_stats().get("link_refused", 0)
  check("the link guard refused none of them", refused == 0, refused)


def veth_drops(b):
  """The client's link's drop counters, both ends: where a flood's
  frames went that never reached the box's XDP."""
  out = {}
  for name, run in (("cl0", b.client.run), ("lan0", sh)):
    r = run(f"ethtool -S {name}")
    for line in r.stdout.splitlines():
      key, _, val = line.strip().partition(":")
      if ("drop" in key or "err" in key) and val.strip() not in ("", "0"):
        out[f"{name}.{key}"] = int(val)
    # The device's own count: a veth whose peer's ring was full.
    try:
      st = json.loads(run(f"ip -s -j link show {name}").stdout)[0]
      for way in ("rx", "tx"):
        n = st.get("stats64", {}).get(way, {}).get("dropped", 0)
        if n:
          out[f"{name}.{way}_dropped"] = n
    except (ValueError, IndexError):
      pass
  return out


def scenario_synflood(b):
  """A spoofed SYN flood at the held port: a conntrack entry each and
  nothing for f-l7, which stays as it was, deciding real clients."""
  print("synflood: 20,000 spoofed SYNs, real clients decided meanwhile")
  if not use_policy(b, POLICY, "bundle"):
    return
  before = b.park_stats()
  drops0 = veth_drops(b)
  c0 = b.counters()
  rss0 = b.l7_rss_kib()
  flood = b.client.popen(
      [sys.executable, PEERS, "synflood", SERVER4, "8443", "20000",
       "10.0.9.1", "200"], stdout=subprocess.PIPE, text=True)
  ok, denied, slowest = 0, 0, 0.0
  while flood.poll() is None:
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443)
    ok += rc == 0 and "sni=www.good.example" in body
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443)
    denied += rc == 35
    if rc == 35:
      slowest = max(slowest, took)
  out, _ = flood.communicate(timeout=60)
  try:
    res = json.loads(out.strip().splitlines()[-1])
  except (ValueError, IndexError):
    res = {"error": out}
  after = b.park_stats()
  drops = {k: v - drops0.get(k, 0) for k, v in veth_drops(b).items()
           if v != drops0.get(k, 0)}
  c1 = b.counters()
  rss1 = b.l7_rss_kib()
  print(f"    flood {res}, the park's SYNs +"
        f"{after.get('syn', 0) - before.get('syn', 0)}, the client's "
        f"link dropped {drops or 'none'}, f-l7 {rss0} -> {rss1} KiB")
  check("the flood was sent", res.get("sent", 0) >= 19000, res)
  # The raw socket outruns the veth: a frame sent while the box's XDP
  # ring (256 frames) is full is dropped by the client's link and
  # counted there (`tx_dropped`), never reaching the box. What reached
  # it, the park took.
  lost = drops.get("cl0.tx_dropped", 0)
  check("the park took each SYN that reached the box (a pending entry, "
        "nothing copied)",
        after.get("syn", 0) - before.get("syn", 0) >=
        res.get("sent", 0) - lost and res.get("sent", 0) - lost >= 15000
        and after.get("ct_full", 0) == before.get("ct_full", 0),
        ({k: after.get(k, 0) - before.get(k, 0)
          for k in ("syn", "copy", "ct_full", "ring_full")}, drops))
  # At once: a SYN of the client's own that the full ring dropped too is
  # sent again a second later, still well before f-l7's deadline (5 s).
  check("real clients during the flood: allowed names answered, denied "
        "ones reset at once", ok >= 1 and denied >= 1 and ok == denied
        and slowest < 2.5, (ok, denied, round(slowest, 2), drops))
  flows = c1.get("flows", 0) - c0.get("flows", 0)
  check("f-l7 saw only the real clients' connections",
        flows == ok + denied, (flows, ok, denied))
  check("f-l7's memory did not move (under 1 MiB)", rss1 - rss0 < 1024,
        (rss0, rss1))
  st = b.control(36)
  # What the park took, not what the raw socket sent: a SYN the veth
  # dropped before the box's XDP (its ring full under the flood) never
  # reached the park, and is no count of fwd's to miss.
  check("show l7 counts the flood's SYNs and nothing pending",
        (st.get("held") or {}).get("flows", 0) >= after.get("syn", 0) and
        (st.get("pending") or {}).get("now") == 0,
        (st.get("held"), st.get("pending"), res,
         {k: after.get(k, 0) - before.get(k, 0) for k in ("syn", "ct_full")},
         drops))


def flood(b, sources, per, hold, partial=40):
  """`flood` from the client in the background."""
  return b.client.popen(
      [sys.executable, PEERS, "flood", SERVER4, "8443", "www.good.example",
       "--sources", ",".join(sources), "--per", str(per), "--partial",
       str(partial), "--hold", str(hold)], stdout=subprocess.PIPE, text=True)


def flood_result(p):
  """A `flood`'s outcomes."""
  out, _ = p.communicate(timeout=120)
  try:
    return json.loads(out.strip().splitlines()[-1])
  except (ValueError, IndexError):
    return [{"error": out}]


def scenario_capflood(b):
  """Held connections from many sources: the per-source cap, then the
  global cap, refusing at once with RSTs; a real client while the
  global cap is full is refused too (the documented behaviour) and
  decided again once it frees; f-l7's memory bounded by the cap."""
  print("capflood: the per-source and global caps end to end")
  if not use_policy(b, POLICY, "bundle", "--per-source", "8", "--global",
                    "24", "--hello-timeout-ms", "5000"):
    return
  c0 = b.counters()
  rss0 = b.l7_rss_kib()
  first = flood(b, FLOOD_SOURCES[:1], 10, 7)
  time.sleep(1.5)
  rest = flood(b, FLOOD_SOURCES[1:], 5, 6)
  time.sleep(1.5)
  st = b.control(36)
  rss1 = b.l7_rss_kib()
  real = b.peer("hello", SERVER4, "8443", "www.good.example")
  check("the global cap full: a real client is refused at once",
        real.get("end") == "reset" and real.get("ms", 9e9) < 800, real)
  a, z = flood_result(first), flood_result(rest)

  def refused(outs):
    return [o for o in outs if o.get("end") == "reset" and
            o.get("ms", 9e9) < 800]

  check("one source's 10: 8 held, 2 refused at once (per-source cap 8)",
        len(a) == 10 and len(refused(a)) == 2, a)
  check("five more sources' 25: 16 held, 9 refused at once (global cap "
        "24)", len(z) == 25 and len(refused(z)) == 9, z)
  held = [o for o in a + z if o not in refused(a) + refused(z)]
  check("no held connection was reset: each was decided at the deadline",
        len(held) == 24 and all(o.get("end") != "reset" for o in held),
        held)
  check("show l7 said 24 pending, at the caps, while they were held",
        (st.get("pending") or {}).get("now") == 24 and
        (st.get("pending") or {}).get("global_cap") == 24, st.get("pending"))
  c1 = b.counters()

  def grew(k):
    return c1.get(k, 0) - c0.get(k, 0)

  check("f-l7 counted 2 refusals by source, 10 by the global cap and 24 "
        "deadlines", grew("cap_source") == 2 and grew("cap_global") == 10
        and grew("deadline") == 24 and c1.get("pending") == 0,
        {k: grew(k) for k in ("cap_source", "cap_global", "deadline")})
  st = b.control(36)
  check("show l7's resets say which cap",
        (st.get("resets") or {}).get("per_source_cap", 0) >= 2 and
        (st.get("resets") or {}).get("global_cap", 0) >= 10,
        st.get("resets"))
  real = b.peer("hello", SERVER4, "8443", "www.good.example")
  recs = [r for r in b.wait_server(1) if r.get("svc") == "sink"]
  check("the caps free: a real client is decided again",
        real.get("end") in ("eof", "silence") and
        any(r.get("sha256") == real.get("sha256") for r in recs), real)
  check("f-l7's memory while holding 24 grew by under 1 MiB",
        rss1 - rss0 < 1024, (rss0, rss1))
  # Memory with the cap at 300 and 600 connections at it, twice: held
  # flows cost what they hold, and nothing stays after them.
  check("f-l7 with a global cap of 300", b.start_l7(
      "--per-source", "1000", "--global", "300", "--hello-timeout-ms",
      "2000"))
  rss = [b.l7_rss_kib()]
  for _ in range(2):
    p = flood(b, ["10.0.0.2"], 600, 3, partial=600)
    time.sleep(1.2)
    rss.append(b.l7_rss_kib())
    outs = flood_result(p)
    time.sleep(0.5)
    rss.append(b.l7_rss_kib())
  print(f"    f-l7 RSS (KiB): start, holding, after; twice: {rss}")
  n_refused = len(refused(outs))
  check("600 at a cap of 300: 300 refused at once", n_refused == 300,
        n_refused)
  check("holding 300 cost f-l7 under 4 MiB, and a second round no more "
        "than the first", rss[1] - rss[0] < 4096 and
        rss[3] - rss[2] < 1024 and rss[4] - rss[2] < 1024, rss)
  check("f-l7 back on the default caps", b.start_l7())


def scenario_restart(b):
  """f-l7 killed after it released a held flow's head (the stall
  release): the next f-l7 cannot decide it by name, and does not wait
  for the deadline either; the zone's fail mode decides it at once."""
  print("restart: a released head across a kill -9, decided at once")
  for name, text in (("bundle", POLICY), ("bypass", BYPASS_POLICY)):
    if not use_policy(b, text, name):
      return
    before = len(b.server_records())
    t0 = time.monotonic()
    proc = b.client.popen(
        [sys.executable, PEERS, "hello", SERVER4, "8443", "www.good.example",
         "--segments", "2", "--gap", "600", "--extra", "100", "--hold",
         "0.5"], stdout=subprocess.PIPE, text=True)
    # The first half is held, stalls and is released at 30 ms.
    time.sleep(0.3)
    b.stop_l7(signal.SIGKILL)
    up = b.start_l7()
    out, _ = proc.communicate(timeout=30)
    try:
      res = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
      res = {"error": out}
    recs = [r for r in new_records(b, b.srv_log, before, 1, 8.0)
            if r.get("svc") == "sink"]
    took = time.monotonic() - t0
    c = b.counters()
    if name == "bundle":
      check("closed: reset at once, not at the deadline (5 s)",
            up and res.get("end") == "reset" and res.get("ms", 9e9) < 2000,
            res)
      check("f-l7 counted the lost head", c.get("lost_head_reset") == 1, c)
      time.sleep(0.3)
      check("and the server was reset too",
            not b.established_on_server(8443), b.established_on_server(8443))
    else:
      check("bypass: allowed uninspected at once, every byte in order",
            up and recs and recs[-1].get("sha256") == res.get("sha256") and
            took < 4.0, (res, recs, round(took, 2)))
      check("f-l7 counted the lost head", c.get("lost_head_bypass") == 1, c)
  use_policy(b, POLICY, "bundle")


def tables_bundle(b):
  """TABLES_POLICY compiled, its tables' files in the work directory."""
  for name in ("trusted", "blocked"):
    path = os.path.join(b.work, f"{name}.txt")
    with open(path, "w", encoding="utf-8") as f:
      f.write("")
  return b.compile(TABLES_POLICY.replace("@WORK@", b.work), "tables")


def wait_log(read, text, count, timeout=2.0):
  """Seconds until `text` is in `read()` `count` times, or None."""
  t0 = time.monotonic()
  while time.monotonic() - t0 < timeout:
    if read().count(text) >= count:
      return time.monotonic() - t0
    time.sleep(0.01)
  return None


def scenario_tables(b):
  """Runtime table writes reach f-l7 without a reload."""
  print("tables: a table written at runtime decides the next connection")
  bundle = tables_bundle(b)
  check("fwd loads a policy whose name rule reads a table",
        b.start_fwd(bundle), b.fwd_text()[-2000:])
  check("f-l7 takes it", b.start_l7(), b.l7_text()[-2000:])
  name = "only.trusted.example"
  rc, _, took = b.curl(f"https://{name}/", name, 443)
  check("the client is not in the table: its name is denied",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  handoffs = b.l7_text().count("handoff taken")
  reloads = b.status().get("reloads", {})
  r = b.control(19, json.dumps({"table": "trusted",
                                "entries": ["10.0.0.2"]}).encode())
  check("table add trusted 10.0.0.2", r.get("added") == 1, r)
  took_update = wait_log(b.l7_text, "table update taken", 1)
  check("f-l7 is told of the write", took_update is not None,
        b.l7_text()[-1500:])
  rc, body, _ = b.curl(f"https://{name}/", name, 443)
  check("the next connection from it is allowed",
        rc == 0 and f"sni={name}" in body, f"curl {rc} {body!r}")
  check("without a reload or a new handoff",
        b.l7_text().count("handoff taken") == handoffs and
        b.status().get("reloads", {}) == reloads,
        (handoffs, reloads, b.status().get("reloads")))
  r = b.control(20, json.dumps({"table": "trusted",
                                "entries": ["10.0.0.2"]}).encode())
  check("table del trusted 10.0.0.2", r.get("removed") == 1, r)
  wait_log(b.l7_text, "table update taken", 2)
  rc, _, took = b.curl(f"https://{name}/", name, 443)
  check("taken out again: the next connection is denied",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  # A table no BPF object reads: f-l7 alone. Its writes go through
  # its file as any table's do.
  listed = b.control(22, json.dumps({"table": "blocked"}).encode())
  check("a name table only f-l7 reads is writable and says so",
        listed.get("l7") is True and listed.get("loaded") is True, listed)
  rc, body, _ = b.curl("https://x.blocked.example/", "x.blocked.example",
                       443)
  check("a name not yet in it is allowed", rc == 0, f"curl {rc} {body!r}")
  r = b.control(19, json.dumps({"table": "blocked",
                                "entries": ["*.blocked.example=1"]})
                .encode())
  check("table add blocked *.blocked.example", r.get("added") == 1, r)
  wait_log(b.l7_text, "table update taken", 3)
  rc, _, took = b.curl("https://x.blocked.example/", "x.blocked.example",
                       443)
  check("once in it, the next connection is denied",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  with open(os.path.join(b.work, "blocked.txt"), encoding="utf-8") as f:
    check("and the write is in the table's file",
          "*.blocked.example 1" in f.read())
  evs = [e for e in b.drops() if e.get("name") == "x.blocked.example"]
  check("its drop event names the table's rule",
        any("tls.sni in blocked" in e.get("rule", "") for e in evs), evs)
  # f-l7 reports once a second.
  time.sleep(1.2)
  st = b.control(36)
  check("show l7 counts the updates f-l7 took",
        (st.get("table_updates") or {}).get("taken", 0) >= 3,
        st.get("table_updates"))


def scenario_records(b):
  """Allowed names as flow records, bounded by a rate."""
  print("records: l7_names = all makes flow records, at a bounded rate")
  bundle = tables_bundle(b)
  check("fwd loads a policy that records allowed names",
        b.start_fwd(bundle), b.fwd_text()[-2000:])
  check("f-l7 with 2 names a second a zone",
        b.start_l7("--names-per-s", "2"), b.l7_text()[-2000:])
  before = b.control(30, json.dumps({"since": 0}).encode())
  check("fwd says the bundle records flows", before.get("enabled") is True,
        before)
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("an allowed name gets its answer", rc == 0, f"curl {rc} {body!r}")
  time.sleep(0.3)
  flows = b.control(30, json.dumps({"since": 0}).encode())
  evs = [e for e in flows.get("events", []) if e.get("hook") == "l7"]
  line = 1 + TABLES_POLICY.splitlines().index("redirect to wan")
  check("a flow record names the zone, the rule and the name",
        any(e.get("name") == "www.good.example" and e.get("zone") == "lan"
            and e.get("rule") == "redirect to wan" and e.get("line") == line
            and e.get("src") == "10.0.0.2" and e.get("dst_port") == 443
            for e in evs), evs)
  check("the denied name is a drop event, not a flow record",
        not any(e.get("name", "").endswith("bad.example") for e in evs))
  time.sleep(1.2)
  since = flows.get("next", 0)
  # Ten at once: two fit the rate, the rest are counted.
  b.client.run("for i in $(seq 10); do curl -sk --max-time 5 --resolve "
               f"burst.example:443:{SERVER4} https://burst.example/ "
               ">/dev/null & done; wait")
  time.sleep(0.5)
  burst = [e for e in b.control(30, json.dumps({"since": since}).encode())
           .get("events", []) if e.get("name") == "burst.example"]
  c = b.counters()
  check("the rate bounds them: at most 3 of 10 recorded",
        1 <= len(burst) <= 3, len(burst))
  check("f-l7 counts what it left out",
        c.get("names_suppressed", 0) >= 7 - len(burst) and
        c.get("names_recorded", 0) >= 1 + len(burst), c)
  st = b.control(36)
  check("show l7 says so", (st.get("allowed_names") or {}).get(
      "suppressed", 0) >= 1 and (st.get("allowed_names") or {}).get(
          "per_s") == 2, st.get("allowed_names"))


def dns_bundle(b):
  """DNS_POLICY compiled, its tables' files in the work directory."""
  files = {"blocked_names": "*.blocked.example 1\n",
           "dns_servers": f"{SERVER4}/32\n",
           "dns_servers6": f"{SERVER6}/128\n"}
  for name, text in files.items():
    with open(os.path.join(b.work, f"{name}.txt"), "w",
              encoding="utf-8") as f:
      f.write(text)
  return b.compile(DNS_POLICY.replace("@WORK@", b.work), "dnsobs")


def dns_up(b):
  """The resolver on the server's two addresses, once."""
  if getattr(b, "dns_srv", None) is not None:
    return
  path = os.path.join(b.work, "answers.json")
  with open(path, "w", encoding="utf-8") as f:
    json.dump(DNS_ANSWERS, f)
  b.dns_srv = b.server.popen(
      [sys.executable, DNS_PEER, "serve", path, SERVER4, SERVER6],
      stdout=subprocess.PIPE, text=True)
  b.dns_srv.stdout.readline()
  b.peer_srvs.append(b.dns_srv)


def dns_ask(b, name, qtype="A", source="10.0.0.2", server=SERVER4):
  """One query from `source` in the client's namespace; its answer."""
  r = b.client.run(f"{sys.executable} {DNS_PEER} ask {server} {name} "
                   f"{qtype} --source {source}")
  try:
    return json.loads(r.stdout.strip().splitlines()[-1])
  except (ValueError, IndexError):
    return {"error": r.stdout + r.stderr}


def dns_curl(b, source, addr=INTERNET, sni="www.ok.example"):
  """curl from `source` to `addr`:443 with `sni`: its exit code (28, the
  deadline, for a connection the box drops)."""
  rc, _, _ = b.curl(f"https://{sni}/", sni, 443, addr=addr, timeout=2,
                    opts=f"--interface {source}")
  return rc


def scenario_dnsobs(b):
  """Phase 1b: a client's lookup decides its connections, and no
  other client's; the answer's TTL; IPv6; an ECH outer name."""
  print("dnsobs: what a client resolved decides its connections")
  dns_up(b)
  bundle = dns_bundle(b)
  check("fwd loads a policy that observes its clients' DNS on the uplink",
        b.start_fwd(bundle), b.fwd_text()[-2000:])
  check("f-l7 takes its rule by name", b.start_l7(), b.l7_text()[-2000:])
  with open(os.path.join(bundle, "manifest.json"), encoding="utf-8") as f:
    row = json.load(f)["tables"]["resolved"]
  check("the bundle keys the table by client",
        row.get("key") == "client" and row["map"].startswith("fwl_dnc_"),
        row)
  check("before any lookup, both clients reach the address",
        dns_curl(b, "10.0.0.2") == 0 and dns_curl(b, CLIENT_2) == 0)
  ans = dns_ask(b, "www.ok.example")
  check("client A resolves an allowed name", ans.get("answers") == [
      [1, INTERNET, 300]], ans)
  check("nothing is learned for it: client A still reaches the address",
        dns_curl(b, "10.0.0.2") == 0)
  ans = dns_ask(b, "www.blocked.example")
  check("client A resolves a blocked name to the same address",
        ans.get("answers") == [[1, INTERNET, 300]], ans)
  check("client A is now refused the address (any name it sends)",
        dns_curl(b, "10.0.0.2") == 28)
  check("an ECH connection from client A, its outer name all f sees, is "
        "refused by its DNS", dns_curl(b, "10.0.0.2",
                                       sni="cloudflare-ech.com") == 28)
  check("client B, which did not resolve it, is not",
        dns_curl(b, CLIENT_2) == 0 and
        dns_curl(b, CLIENT_2, sni="cloudflare-ech.com") == 0)
  listed = b.control(22, json.dumps({"table": "resolved"}).encode())
  check("table list names the client, the address and the class",
        f"10.0.0.2 {INTERNET}=1" in listed.get("entries", []) and
        listed.get("key") == "client" and listed.get("live", 0) >= 1,
        listed)
  # The answer's own TTL: two seconds, the floor one.
  ans = dns_ask(b, "short.blocked.example", source=CLIENT_2)
  check("client B resolves a blocked name with a TTL of 2 s",
        ans.get("answers") == [[1, INTERNET, 2]], ans)
  check("client B is refused while the answer lasts",
        dns_curl(b, CLIENT_2) == 28)
  time.sleep(2.5)
  check("and reaches the address once it has run out",
        dns_curl(b, CLIENT_2) == 0)
  check("client A's own answer (300 s) still decides it",
        dns_curl(b, "10.0.0.2") == 28)
  # IPv6, end to end: the query, the AAAA answer and the connection.
  sh(f"ip neigh replace {CLIENT6_2} lladdr "
     f"{mac_of(b.client, 'cl0', colons=True)} dev lan0")
  b.client.run(f"ip addr add {CLIENT6_2}/64 dev cl0 nodad")
  check("before an IPv6 lookup, both IPv6 clients reach the server",
        dns_curl(b, CLIENT6, addr=SERVER6) == 0 and
        dns_curl(b, CLIENT6_2, addr=SERVER6) == 0)
  ans = dns_ask(b, "www.blocked.example", "AAAA", source=CLIENT6,
                server=SERVER6)
  check("client A resolves the blocked name's AAAA over IPv6",
        ans.get("answers") == [[28, SERVER6, 300]], ans)
  check("client A is refused the IPv6 address",
        dns_curl(b, CLIENT6, addr=SERVER6) == 28)
  check("client B is not", dns_curl(b, CLIENT6_2, addr=SERVER6) == 0)
  # The rule by name on the same list: a name in the clear is denied
  # by f-l7, whatever DNS said.
  rc, _, took = b.curl("https://x.blocked.example/", "x.blocked.example",
                       443, opts=f"--interface {CLIENT_2}")
  check("the same list denies a name in the clear by its SNI",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  use_policy(b, POLICY, "bundle")


def start_dnsmasq(b):
  """dnsmasq on the box's LAN addresses, forwarding to the server's
  resolver; False (and the scenario skipped) without one."""
  if getattr(b, "dnsmasq", None) is not None:
    return True
  if not os.path.exists(DNSMASQ):
    print(f"  SKIP boxdns: no {DNSMASQ}")
    return False
  dns_up(b)
  log = os.path.join(b.work, "dnsmasq.log")
  b.dnsmasq = subprocess.Popen(
      [DNSMASQ, "--keep-in-foreground", "--conf-file=/dev/null",
       "--no-resolv", "--no-hosts", f"--server={SERVER4}",
       "--listen-address=10.0.0.1", "--listen-address=fd00:a::1",
       "--bind-interfaces", "--pid-file", "--user=root", "--group=root",
       "--log-queries", f"--log-facility={log}"],
      stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
  b.peer_srvs.append(b.dnsmasq)
  for _ in range(50):
    if sh("ss -Hlun '( sport = :53 )'").stdout.count("10.0.0.1") or (
        b.dnsmasq.poll() is not None):
      break
    time.sleep(0.1)
  return b.dnsmasq.poll() is None


def interpret_live(b, name, src, dst, port, sni, answers):
  """`fwl interpret` on the bundle `name`'s policy for a TCP SYN from
  `src` to `dst`:`port` sending `sni`, with `answers` as the DNS
  tables' `state.dns`: its first line."""
  case = {"name": "show verdict", "ingress_zone": "lan",
          "test_packet": {"builder": (
              f'tcp(src_ip="{src}", dst_ip="{dst}", src_port=40000, '
              f'dst_port={port}, syn=true)')},
          "expected": {"bpf_action": "allow"},
          "table_data": {"blocked_names": ["*.blocked.example=1"]},
          "state": {"dns": answers}}
  path = os.path.join(b.work, "verdict.pkt")
  with open(path, "w", encoding="utf-8") as f:
    json.dump(case, f)
  env = dict(os.environ)
  env["PYTHONPATH"] = os.pathsep.join(
      [b.args.fwl_root] + [p for p in [env.get("PYTHONPATH")] if p])
  r = sh([sys.executable, "-c", "from fwl.cli import main; main()",
          "interpret", os.path.join(b.work, f"{name}.fw"), path, "--sni",
          sni], env=env)
  return (r.stdout or r.stderr).strip().splitlines()[0] if (
      r.stdout or r.stderr).strip() else ""


def scenario_boxdns(b):
  """The box's own resolver: its answers learned for each client as
  they leave (the egress tracker), deciding that client's connections."""
  print("boxdns: what the box's own resolver answers decides a client")
  if not start_dnsmasq(b):
    return
  files = {"blocked_names": "*.blocked.example 1\n"}
  for name, text in files.items():
    with open(os.path.join(b.work, f"{name}.txt"), "w",
              encoding="utf-8") as f:
      f.write(text)
  bundle = b.compile(BOX_DNS_POLICY.replace("@WORK@", b.work), "boxdns")
  check("fwd loads a policy that learns the box's own answers",
        b.start_fwd(bundle), b.fwd_text()[-2000:])
  check("f-l7 takes its rule by name", b.start_l7(), b.l7_text()[-2000:])
  with open(os.path.join(bundle, "manifest.json"), encoding="utf-8") as f:
    manifest = json.load(f)
  row = manifest["tables"]["resolved"]
  check("the bundle keys the table by client and has a tracker",
        row.get("key") == "client" and row["map"].startswith("fwl_dnc_")
        and manifest.get("egress_tracker"), (row, manifest.get(
            "egress_tracker")))
  sh(f"ip neigh replace {CLIENT6_2} lladdr "
     f"{mac_of(b.client, 'cl0', colons=True)} dev lan0")
  b.client.run(f"ip addr add {CLIENT6_2}/64 dev cl0 nodad")
  check("before any lookup, both clients reach the address",
        dns_curl(b, "10.0.0.2") == 0 and dns_curl(b, CLIENT_2) == 0)
  ans = dns_ask(b, "www.ok.example", server=BOX4)
  check("client A resolves an allowed name through the box",
        ans.get("answers") and ans["answers"][0][1] == INTERNET, ans)
  check("nothing is learned for it", dns_curl(b, "10.0.0.2") == 0)
  # Client B asks the server itself, through the box: a forwarded
  # answer, which no socket of the box's sends, teaches nothing.
  ans = dns_ask(b, "www.blocked.example", source=CLIENT_2)
  check("client B resolves a blocked name past the box (forwarded)",
        ans.get("answers") == [[1, INTERNET, 300]], ans)
  check("a forwarded answer is not learned: client B still reaches it",
        dns_curl(b, CLIENT_2) == 0)
  ans = dns_ask(b, "www.blocked.example", server=BOX4)
  check("client A resolves a blocked name through the box",
        ans.get("answers") and ans["answers"][0][1] == INTERNET, ans)
  check("client A is now refused the address (any name it sends)",
        dns_curl(b, "10.0.0.2") == 28)
  check("an ECH connection from client A is refused by its DNS",
        dns_curl(b, "10.0.0.2", sni="cloudflare-ech.com") == 28)
  check("client B, which the box did not answer, is not",
        dns_curl(b, CLIENT_2) == 0)
  listed = b.control(22, json.dumps({"table": "resolved"}).encode())
  check("table list names the client, the address and the class",
        f"10.0.0.2 {INTERNET}=1" in listed.get("entries", []) and
        listed.get("key") == "client", listed)
  check("the egress tracker is attached", bool(b.status().get("egress")),
        b.status().get("egress"))
  # `show verdict` against the live box: fd's listing of the table is
  # the case's `state.dns`, as the CLI and the console hand it over.
  verdict = interpret_live(b, "boxdns", "10.0.0.2", INTERNET, 443,
                           "cloudflare-ech.com",
                           {"resolved": listed.get("entries", [])})
  check("show verdict's interpreter, given what fd lists, drops client A's "
        "ECH connection by its DNS (the LAN block's first rule)",
        verdict.startswith("XDP_DROP") and "rule 0 at line 7" in verdict,
        verdict)
  verdict = interpret_live(b, "boxdns", CLIENT_2, INTERNET, 443,
                           "cloudflare-ech.com",
                           {"resolved": listed.get("entries", [])})
  check("and lets client B's through", not verdict.startswith("XDP_DROP"),
        verdict)
  ans = dns_ask(b, "short.blocked.example", source=CLIENT_2, server=BOX4)
  check("client B resolves a blocked name with a TTL of 2 s through the "
        "box", ans.get("answers") and ans["answers"][0][2] <= 2, ans)
  check("client B is refused while the answer lasts",
        dns_curl(b, CLIENT_2) == 28)
  time.sleep(2.5)
  check("and reaches the address once it has run out",
        dns_curl(b, CLIENT_2) == 0)
  check("before an IPv6 lookup, both IPv6 clients reach the server",
        dns_curl(b, CLIENT6, addr=SERVER6) == 0 and
        dns_curl(b, CLIENT6_2, addr=SERVER6) == 0)
  ans = dns_ask(b, "www.blocked.example", "AAAA", source=CLIENT6,
                server="fd00:a::1")
  check("client A resolves the blocked name's AAAA through the box over "
        "IPv6", ans.get("answers") and ans["answers"][0][1] == SERVER6,
        ans)
  check("client A is refused the IPv6 address",
        dns_curl(b, CLIENT6, addr=SERVER6) == 28)
  check("client B is not", dns_curl(b, CLIENT6_2, addr=SERVER6) == 0)
  b.client.run(f"ip addr del {CLIENT6_2}/64 dev cl0")
  use_policy(b, POLICY, "bundle")


def start_haproxy(b):
  """HAProxy from the root file system, in the DMZ's namespace; its log
  path, or None (and the scenario skipped) without one."""
  if getattr(b, "haproxy_log", None):
    return b.haproxy_log
  rootfs = b.args.haproxy_rootfs
  binary = os.path.join(rootfs or "/nonexistent", "usr/sbin/haproxy")
  if not rootfs or not os.path.exists(binary):
    print("  SKIP proxy: no --haproxy-rootfs with usr/sbin/haproxy (a "
          "container's root file system with Debian's haproxy)")
    return None
  etc = os.path.join(rootfs, "etc", "f-l7-test")
  os.makedirs(etc, exist_ok=True)
  with open(os.path.join(etc, "haproxy.cfg"), "w", encoding="utf-8") as f:
    f.write(HAPROXY_CFG)
  log = os.path.join(b.work, "haproxy.log")
  out = open(log, "a", encoding="utf-8")
  p = b.dmz.popen(["chroot", rootfs, "/usr/sbin/haproxy", "-db", "-f",
                   "/etc/f-l7-test/haproxy.cfg"],
                  stdout=out, stderr=subprocess.STDOUT)
  b.peer_srvs.append(p)
  for _ in range(50):
    r = b.dmz.run(f"ss -Hltn '( sport = :{HAPROXY_WEB} )'")
    if r.stdout.strip() or p.poll() is not None:
      break
    time.sleep(0.1)
  b.haproxy_log = log
  return log


def haproxy_lines(log, kind):
  """HAProxy's log lines of a frontend, each as a dict of its fields."""
  out = []
  try:
    with open(log, encoding="utf-8", errors="replace") as f:
      for line in f:
        words = line.split()
        if not words or words[0] != kind:
          continue
        out.append(dict(w.split("=", 1) for w in words[1:] if "=" in w))
  except OSError:
    pass
  return out


def chroot_ready(rootfs):
  """`rootfs`'s /dev, /proc and /tmp for a server chrooted into it, in
  this bench's own mount namespace (gone with it)."""
  for sub, how in (("dev", "--rbind /dev"), ("proc", "-t proc proc")):
    path = os.path.join(rootfs, sub)
    os.makedirs(path, exist_ok=True)
    if not os.path.ismount(path):
      sh(f"mount {how} {path}")
  tmp = os.path.join(rootfs, "tmp")
  os.makedirs(tmp, exist_ok=True)
  os.chmod(tmp, 0o1777)


def start_envoy(b):
  """Envoy from its root file system in the DMZ; its access log's path,
  or None (and the scenario's Envoy part skipped)."""
  rootfs = b.args.envoy_rootfs
  if not rootfs or not os.path.exists(
      os.path.join(rootfs, "usr/local/bin/envoy")):
    print("  SKIP envoy: no --envoy-rootfs with usr/local/bin/envoy (the "
          "official envoyproxy/envoy image's root file system)")
    return None
  chroot_ready(rootfs)
  etc = os.path.join(rootfs, "etc", "f-l7-test")
  os.makedirs(etc, exist_ok=True)
  with open(os.path.join(etc, "envoy.yaml"), "w", encoding="utf-8") as f:
    f.write(ENVOY_CFG)
  log = os.path.join(rootfs, "tmp", "envoy-access.log")
  out = open(os.path.join(b.work, "envoy.log"), "a", encoding="utf-8")
  p = b.dmz.popen(["chroot", rootfs, "/usr/local/bin/envoy", "-c",
                   "/etc/f-l7-test/envoy.yaml", "--disable-hot-restart",
                   "--log-level", "warn", "--concurrency", "2"],
                  stdout=out, stderr=subprocess.STDOUT)
  b.peer_srvs.append(p)
  for _ in range(100):
    r = b.dmz.run(f"ss -Hltn '( sport = :{ENVOY_PORT} )'")
    if r.stdout.strip() or p.poll() is not None:
      break
    time.sleep(0.1)
  return log


def start_squid(b):
  """Squid from its root file system in the DMZ, the names it serves
  resolved to the server; its access log's path, or None. Once: a
  second Squid on the same root would collide on its PID file."""
  running = getattr(b, "squid", None)
  if running is not None and running[0].poll() is None:
    return running[1]
  rootfs = b.args.squid_rootfs
  # Debian's is a link through /etc/alternatives, inside the root.
  if not rootfs or not os.path.lexists(
      os.path.join(rootfs, "usr/sbin/squid")):
    print("  SKIP squid: no --squid-rootfs with usr/sbin/squid (a "
          "container's root file system with Debian's squid)")
    return None
  chroot_ready(rootfs)
  etc = os.path.join(rootfs, "etc", "f-l7-test")
  os.makedirs(etc, exist_ok=True)
  with open(os.path.join(etc, "squid.conf"), "w", encoding="utf-8") as f:
    f.write(SQUID_CFG)
  with open(os.path.join(rootfs, "etc", "hosts"), "w",
            encoding="utf-8") as f:
    f.write(f"127.0.0.1 localhost\n{SERVER4} www.squid.example "
            "a.squid.example\n")
  log = os.path.join(rootfs, "tmp", "squid-access.log")
  # A PID file an earlier run left in the root: Squid refuses to start
  # if that PID happens to be a live process here ("Squid is already
  # running"). None of ours runs on this root (above).
  pid_file = os.path.join(rootfs, "tmp", "squid.pid")
  if os.path.lexists(pid_file):
    os.unlink(pid_file)
  out = open(os.path.join(b.work, "squid.log"), "a", encoding="utf-8")
  p = b.dmz.popen(["chroot", rootfs, "/usr/sbin/squid", "-N", "-d1", "-f",
                   "/etc/f-l7-test/squid.conf"],
                  stdout=out, stderr=subprocess.STDOUT)
  b.peer_srvs.append(p)
  for _ in range(100):
    r = b.dmz.run(f"ss -Hltn '( sport = :{SQUID_PORT} )'")
    if r.stdout.strip() or p.poll() is not None:
      break
    time.sleep(0.1)
  b.squid = (p, log)
  return log


def proxy_lines(log, kind):
  """A proxy's access log lines of `kind` (its first word), each as a
  dict of its fields."""
  return haproxy_lines(log, kind)


def wait_lines(log, kind, n, timeout=5.0):
  """`proxy_lines` once there are at least `n`."""
  deadline = time.monotonic() + timeout
  while time.monotonic() < deadline:
    lines = proxy_lines(log, kind)
    if len(lines) >= n:
      return lines
    time.sleep(0.1)
  return proxy_lines(log, kind)


def scenario_proxies(b):
  """Envoy and Squid read the PROXY v2 header as HAProxy does."""
  print("proxies: Envoy and Squid reading PROXY v2")
  envoy = start_envoy(b)
  squid = start_squid(b)
  if envoy is None and squid is None:
    return
  b.server.run("ip route replace 10.0.2.0/24 via 203.0.113.1")
  try:
    if not use_policy(b, PROXY_CONF_POLICY, "proxies"):
      return
    if envoy is not None:
      envoy_checks(b, envoy)
    if squid is not None:
      squid_checks(b, squid)
  finally:
    b.server.run("ip route del 10.0.2.0/24")


def envoy_checks(b, log):
  """Envoy: HTTP and TLS by name, IPv4 and IPv6."""
  check("Envoy listens in the DMZ",
        b.dmz.run(f"ss -Hltn '( sport = :{ENVOY_PORT} )'").stdout.strip(),
        open(os.path.join(b.work, "envoy.log"), encoding="utf-8",
             errors="replace").read()[-2000:])
  n = len(proxy_lines(log, "envoy"))
  r = b.client.run("curl -s --max-time 5 --local-port 41201 -H "
                   f"'Host: www.envoy.example' http://{SERVER4}/")
  lines = wait_lines(log, "envoy", n + 1)
  check("Envoy: the server answers through it (its original-destination "
        "cluster)", "host=www.envoy.example" in r.stdout,
        r.stdout + r.stderr)
  check("Envoy read the client, the original destination and the Host "
        "as the authority", lines[n:] and lines[-1].get("src") == "10.0.0.2"
        and lines[-1].get("sport") == "41201" and
        lines[-1].get("dst") == SERVER4 and lines[-1].get("dport") == "80"
        and lines[-1].get("authority") == "www.envoy.example" and
        lines[-1].get("upstream") == f"{SERVER4}:80", lines[-1:])
  rc, body, _ = b.curl("https://a.envoy.example/", "a.envoy.example", 443)
  check("Envoy: TLS by name passes through it to the server",
        rc == 0 and "sni=a.envoy.example" in body, f"curl {rc} {body!r}")
  b.client.run(f"curl -s --max-time 3 --interface {CLIENT6} --local-port "
               f"41202 -H 'Host: www6.envoy.example' http://[{SERVER6}]/")
  # Envoy writes a connection's line when it closes, and flushes its
  # log every ten seconds.
  lines = wait_lines(log, "envoy", n + 3, timeout=15.0)
  by = {x.get("authority"): x for x in lines[n:]}
  tls = by.get("a.envoy.example", {})
  check("Envoy read the SNI as the authority, and the destination",
        tls.get("src") == "10.0.0.2" and tls.get("dst") == SERVER4 and
        tls.get("dport") == "443", lines[n:])
  v6 = by.get("www6.envoy.example", {})
  check("Envoy read an IPv6 client and destination",
        v6.get("src") == CLIENT6 and v6.get("dst") == SERVER6 and
        v6.get("sport") == "41202", lines[n:])


def squid_checks(b, log):
  """Squid: HTTP by name."""
  check("Squid listens in the DMZ",
        b.dmz.run(f"ss -Hltn '( sport = :{SQUID_PORT} )'").stdout.strip(),
        open(os.path.join(b.work, "squid.log"), encoding="utf-8",
             errors="replace").read()[-2000:])
  n = len(proxy_lines(log, "squid"))
  r = b.client.run("curl -s --max-time 5 --local-port 41301 -H "
                   f"'Host: www.squid.example' http://{SERVER4}/")
  lines = wait_lines(log, "squid", n + 1)
  check("Squid: the server answers through it",
        "host=www.squid.example" in r.stdout, r.stdout + r.stderr)
  check("Squid read the client, the original destination and the Host "
        "as the authority", lines[n:] and lines[-1].get("src") == "10.0.0.2"
        and lines[-1].get("sport") == "41301" and
        lines[-1].get("dst") == SERVER4 and lines[-1].get("dport") == "80"
        and lines[-1].get("authority") == "www.squid.example", lines[-1:])
  b.client.run(f"curl -s --max-time 3 --interface {CLIENT6} --local-port "
               f"41302 -H 'Host: a.squid.example' http://[{SERVER6}]/")
  lines = wait_lines(log, "squid", n + 2)
  check("Squid read an IPv6 client and destination",
        len(lines) >= n + 2 and lines[-1].get("src") == CLIENT6 and
        lines[-1].get("dst") == SERVER6 and
        lines[-1].get("authority") == "a.squid.example", lines[-1:])


def box_server(port):
  """A server of the box's own on 0.0.0.0:`port` answering `box`; the
  count of connections it took, as a list one long per connection."""
  import threading
  s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(("0.0.0.0", port))
  s.listen(64)
  took = []

  def serve():
    while True:
      try:
        c, _ = s.accept()
      except OSError:
        return
      took.append(1)
      try:
        c.sendall(b"box\n")
      finally:
        c.close()
  threading.Thread(target=serve, daemon=True).start()
  return s, took


def scenario_proxy(b):
  """`proxy to` with a real HAProxy, end to end."""
  print("proxy: proxy to, a real HAProxy reading PROXY v2")
  log = start_haproxy(b)
  if log is None:
    return
  check("HAProxy listens in the DMZ",
        b.dmz.run(f"ss -Hltn '( sport = :{HAPROXY_WEB} )'").stdout.strip(),
        open(log, encoding="utf-8", errors="replace").read()[-2000:])
  b.server.run("ip route replace 10.0.0.0/16 via 203.0.113.1")
  if not use_policy(b, PROXY_POLICY, "proxy"):
    return
  status = json.dumps(b.status())
  routes = sh("ip rule; ip route show table 247; ip -6 route show table "
              "247").stdout
  check("fwd routes the companion's mark to the box (both families)",
        "fwmark 0x40000000/0x40000000 lookup 247" in routes and
        "local default dev lo" in routes, routes)
  check("fwd made the listeners and attached sk_lookup",
        '"sk_lookup": true' in status and '"terminating": true' in status,
        status[:3000])
  before = b.park_stats()
  # A port handed whole to HAProxy: what it read of the header.
  r = b.client.run("curl -s --max-time 5 --local-port 41001 -H "
                   f"'Host: www.example.com' http://{SERVER4}/")
  check("a whole port: HAProxy answers, from the PROXY v2 header",
        f"via=haproxy src=10.0.0.2 sport=41001 dst={SERVER4} dport=80 "
        "authority=www.example.com" in r.stdout, r.stdout + r.stderr)
  # A Host the rules drop: reset, nothing reaches HAProxy.
  n_web = len(haproxy_lines(log, "web"))
  rc, body, took = b.curl("http://blocked.example/", "blocked.example", 80)
  check("a dropped Host is reset at once (curl 52 or 56)",
        rc in (52, 56) and took < 1.0, f"curl {rc} in {took:.3f}s {body!r}")
  check("and never reaches HAProxy",
        len(haproxy_lines(log, "web")) == n_web, haproxy_lines(log, "web"))
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("its drop event names the rule and the Host",
        any(e.get("name") == "blocked.example" and
            e.get("rule_index") == PROXY_DROP_RULE for e in evs), evs[-3:])
  # A Host the rules allow: connected onward from the client's address.
  rc, body, _ = b.curl("http://direct.example/", "direct.example", 80)
  recs = [x for x in b.server_records() if x.get("host") == "direct.example"]
  check("an allowed Host on a terminated port reaches the server itself",
        rc == 0 and "host=direct.example" in body, f"curl {rc} {body!r}")
  check("from the client's own address (transparent)",
        recs and recs[-1].get("peer") == "10.0.0.2", recs[-1:])
  # By name on 443: HAProxy's TLS frontend passes it to the server, and
  # read the name from the header; another name goes straight on.
  rc, body, _ = b.curl("https://a.proxied.example/", "a.proxied.example",
                       443)
  tls = haproxy_lines(log, "tls")
  check("a proxied name: the server answers through HAProxy",
        rc == 0 and "sni=a.proxied.example" in body, f"curl {rc} {body!r}")
  check("HAProxy read the SNI as PP2_TYPE_AUTHORITY and the client's "
        "address", tls and tls[-1].get("authority") == "a.proxied.example"
        and tls[-1].get("src") == "10.0.0.2" and
        tls[-1].get("dst") == SERVER4 and tls[-1].get("dport") == "443",
        tls[-1:])
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("another name on that port is connected onward",
        rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
  check("and HAProxy did not see it", len(haproxy_lines(log, "tls")) ==
        len(tls), haproxy_lines(log, "tls")[-2:])
  # IPv6 clients: to the same HAProxy (an IPv4 upstream), and onward.
  # From the client's first address: another scenario may have given
  # its link a second one.
  r = b.client.run(f"curl -s --max-time 5 --interface {CLIENT6} "
                   "--local-port 41002 -H "
                   f"'Host: www6.example' http://[{SERVER6}]/")
  check("IPv6: HAProxy reads the client's IPv6 address and destination",
        f"via=haproxy src={CLIENT6} sport=41002 dst={SERVER6} dport=80 "
        "authority=www6.example" in r.stdout, r.stdout + r.stderr)
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=SERVER6, opts=f"--interface {CLIENT6}")
  recs = [x for x in b.server_records() if x.get("sni") == "www.good.example"]
  check("IPv6: another name is connected onward, from the client's "
        "address", rc == 0 and recs and recs[-1].get("peer") == CLIENT6,
        f"curl {rc} {recs[-1:]}")
  # The box's own service on a terminated port.
  srv, took = box_server(443)
  try:
    r = b.client.run(f"timeout 3 nc -w 2 {BOX4} 443")
    check("the box's own service on 443 answers its clients",
          r.stdout.strip() == "box" and len(took) == 1, r.stdout)
    rc, body, _ = b.curl("https://a.proxied.example/", "a.proxied.example",
                         443)
    check("while a terminated connection to 443 elsewhere never reaches "
          "it", rc == 0 and len(took) == 1, f"curl {rc} {len(took)}")
  finally:
    srv.close()
  after = b.park_stats()
  check("the park terminated, the companion marked, sk_lookup assigned",
        after.get("terminate", 0) > before.get("terminate", 0) and
        after.get("tc_terminate", 0) > before.get("tc_terminate", 0) and
        after.get("lookup_hit", 0) > before.get("lookup_hit", 0) and
        after.get("terminate_fail", 0) == before.get("terminate_fail", 0),
        {k: after.get(k, 0) - before.get(k, 0) for k in
         ("terminate", "terminated", "reply_terminated", "tc_terminate",
          "lookup_hit", "lookup_drop", "terminate_fail", "tc_fail")})
  # TIME_WAIT on the client leg: HAProxy closes first (HTTP/1.0), so
  # f-l7's client socket does; the same four source ports again and
  # again meet it, and sk_lookup's TW_SYN path takes them over.
  r = b.client.run(f"timeout 120 {sys.executable} {PROXY_LOOP} {SERVER4} 80 "
                   "400 42000 4")
  try:
    loop = json.loads(r.stdout.strip().splitlines()[-1])
  except (ValueError, IndexError):
    loop = {"error": r.stdout + r.stderr}
  tw = sh("ss -Htan state time-wait '( sport = :80 )' | wc -l").stdout
  check("400 connections over 4 source ports through HAProxy, none lost "
        "(the client leg's TIME_WAIT reused)", loop.get("failed") == 0 and
        loop.get("made") == 400, loop)
  print(f"    client-leg loop: {loop.get('per_s')} conn/s, "
        f"{tw.strip()} TIME_WAIT on the box")
  # TIME_WAIT on the onward leg: the client closes first, so f-l7's
  # onward socket (the client's address) does; with a server that sends
  # no timestamps the next connect on the tuple fails EADDRNOTAVAIL, and
  # fwd destroys the TIME_WAIT socket for f-l7.
  b.server.run("sysctl -qw net.ipv4.tcp_timestamps=0")
  c0 = b.counters()
  r = b.client.run(f"timeout 120 {sys.executable} {PROXY_LOOP} {SERVER4} "
                   "8443 30 43000 1 --send hello --client-closes --kill-tw")
  b.server.run("sysctl -qw net.ipv4.tcp_timestamps=1")
  try:
    loop = json.loads(r.stdout.strip().splitlines()[-1])
  except (ValueError, IndexError):
    loop = {"error": r.stdout + r.stderr}
  c1 = b.counters()
  check("30 connections on one tuple, onward, a server without "
        "timestamps: none lost", loop.get("failed") == 0, loop)
  check("fwd destroyed the onward leg's TIME_WAIT for f-l7",
        c1.get("term_tw_destroyed", 0) > c0.get("term_tw_destroyed", 0),
        {k: c1.get(k) for k in ("term_tw_destroyed", "term_onward",
                                "term_connect_failed")})
  # f-l7 gone: new connections to a terminated port are dropped (fail
  # closed), a held one is reset; back: served again.
  hold = b.client.popen(
      [sys.executable, PEERS, "hello", SERVER4, "8443", "www.good.example",
       "--hold", "6"], stdout=subprocess.PIPE, text=True)
  time.sleep(0.5)
  b.stop_l7(signal.SIGKILL)
  out, _ = hold.communicate(timeout=30)
  check("f-l7 killed: a terminated connection ends with it",
        '"end"' in out and '"timeout"' not in out, out)
  time.sleep(1.3)
  rc, _, took = b.curl("http://www.example.com/", "www.example.com", 80,
                       timeout=2)
  check("f-l7 gone: a SYN to a terminated port is dropped (closed)",
        rc == 28, f"curl {rc} in {took:.3f}s")
  check("f-l7 restarted and handed off", b.start_l7())
  r = b.client.run("curl -s --max-time 5 -H 'Host: back.example' "
                   f"http://{SERVER4}/")
  check("served again", "authority=back.example" in r.stdout, r.stdout)
  c = b.counters()
  check("f-l7 counts what it terminated", c.get("term_accepted", 0) >= 1,
        c)
  # The terminate pin: a socket with f-l7's mark from a client's address
  # (what a compromised f-l7 would make of a handed socket by
  # disconnecting it and connecting it elsewhere) leaves only on a
  # TERMINATE tuple; this one's SYN never does.
  before = b.park_stats()
  n_sink = len([x for x in b.server_records() if x.get("svc") == "sink"])
  r = sh([sys.executable, "-c", PINNED_LEG, "10.0.0.2", SERVER4, "8443",
          str(MARK)])
  after = b.park_stats()
  check("a marked socket pointed at another destination never connects",
        r.stdout.strip() == "timeout", r.stdout + r.stderr)
  check("the link guard refused it (the terminate pin)",
        after.get("link_refused", 0) > before.get("link_refused", 0) and
        len([x for x in b.server_records() if x.get("svc") == "sink"]) ==
        n_sink, {k: after.get(k, 0) - before.get(k, 0)
                 for k in ("link_refused",)})
  b.server.run("ip route del 10.0.0.0/16")


def echo_client(ns, dst, port, *extra):
  """peer_echo.py's client in `ns` (None: the box); its JSON."""
  argv = ["timeout", "20", sys.executable, PEER_ECHO, "client", dst,
          str(port)] + list(extra)
  r = ns.run(" ".join(f"'{a}'" for a in argv)) if ns is not None else sh(
      argv)
  try:
    return json.loads(r.stdout.strip().splitlines()[-1])
  except (ValueError, IndexError):
    return {"ok": False, "error": r.stdout + r.stderr}


def start_echo(argv, ns=None):
  """peer_echo.py's server, in `ns` (None: the box), once it listens."""
  cmd = [sys.executable, PEER_ECHO, "server"] + [str(a) for a in argv]
  p = (ns.popen(cmd, stdout=subprocess.PIPE, text=True) if ns is not None
       else subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True))
  p.stdout.readline()
  return p


def proxy_status(b):
  """fwd's status of `proxy to` (`show l7`'s `handoff.proxy`)."""
  def find(j):
    if isinstance(j, dict):
      if "broker_served" in j:
        return j
      for v in j.values():
        got = find(v)
        if got is not None:
          return got
    return None
  return find(b.status()) or {}


def reply_rules():
  """The reply rules of transparent upstreams, as `ip rule` lists them."""
  out = sh("ip rule; ip -6 rule").stdout
  return [line for line in out.splitlines()
          if line.startswith("2471:")]


def wait_reply_rules(n, timeout=5.0):
  """`reply_rules` once there are `n`, or at the timeout. fwd puts them
  in as it loads the policy, and `use_policy` may return before: the
  logs it waits on are appended to across restarts."""
  deadline = time.monotonic() + timeout
  rules = reply_rules()
  while len(rules) != n and time.monotonic() < deadline:
    time.sleep(0.1)
    rules = reply_rules()
  return rules


def scenario_transparent(b):
  """`proxy to` a proxy in `mode = transparent`, end to end."""
  print("transparent: proxies that read no header see the client")
  dmz = start_echo([TP_DMZ_PORT, DMZ_SERVER, DMZ6_SERVER], ns=b.dmz)
  box = start_echo([TP_BOX_PORT, BOX4, BOX6])
  # Squid where its root file system is given (else that check skips).
  b.squid_log = start_squid(b)
  b.peer_srvs += [dmz, box]
  try:
    transparent_checks(b)
  finally:
    for p in (dmz, box):
      p.kill()
      p.wait()
    b.peer_srvs = [p for p in b.peer_srvs if p not in (dmz, box)]


def transparent_checks(b):
  """The transparent scenario's checks."""
  # Routed, no masquerade: the server routes the LAN back by the box.
  b.server.run("ip route replace 10.0.0.0/16 via 203.0.113.1")
  try:
    transparent_routed(b)
  finally:
    b.server.run("ip route del 10.0.0.0/16")
  # Below the LAN's masquerade: the server has no route to the LAN.
  transparent_masq(b)


def transparent_masq(b):
  """The transparent scenario's checks below the LAN's masquerade. Its
  clients' source ports (445xx, 446xx) are its own."""
  if not use_policy(b, TRANSPARENT_MASQ_POLICY, "transparentmasq"):
    return
  rules = wait_reply_rules(2)
  check("below a masquerade: a reply rule for each transparent upstream",
        len(rules) == 2 and any(
            f"from {BOX4} iif lo ipproto tcp sport {TP_BOX_PORT} lookup 247"
            in r for r in rules), rules)
  for port, want, what in ((80, DMZ_SERVER, "the DMZ proxy"),
                           (81, BOX4, "the proxy on the box")):
    sport = 44500 + port
    r = echo_client(b.client, SERVER4, port, "--source", "10.0.0.2",
                    "--sport", str(sport), "--send", "ping")
    check(f"below a masquerade: {what} sees the client's own address and "
          "port", r.get("peer") == "10.0.0.2" and
          r.get("sport") == str(sport) and r.get("local") == want and
          r.get("echo") is True, r)
    ts = b.control(10).get("translations", [])
    check(f"and {what}'s connection made no NAT mapping",
          not any(t.get("orig_src_port") == sport or
                  t.get("orig_dst_port") == sport for t in ts), ts)
  r = echo_client(b.client, SERVER4, 8080, "--source", "10.0.0.2",
                  "--first", "GET / HTTP/1.1\\r\\nHost: t.example\\r\\n"
                  "\\r\\n")
  check("below a masquerade, by name: the DMZ proxy sees the client and "
        "the request from its first byte", r.get("peer") == "10.0.0.2" and
        r.get("echo") is True, r)
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  recs = [x for x in b.server_records() if x.get("sni") == "www.good.example"]
  check("below a masquerade: a port nothing terminates leaves by the "
        "masquerade's address", rc == 0 and recs and
        recs[-1].get("peer") == WAN1, f"curl {rc} {recs[-1:]}")
  lost = []
  for i in range(20):
    port = 44600 + i % 2
    extra = ["--send", "x"] if i % 4 < 2 else []
    r = echo_client(b.client, SERVER4, 80 if i % 5 else 81, "--source",
                    "10.0.0.2", "--sport", str(port), *extra)
    if not r.get("ok") or r.get("peer") != "10.0.0.2":
      lost.append((i, r))
  check("below a masquerade: 20 connections over two source ports, "
        "either proxy, none lost", not lost, lost[:3])
  use_policy(b, POLICY, "bundle")


def transparent_routed(b):
  """The transparent scenario's checks, the server routing the LAN. Its
  clients' source ports (442xx, 443xx) are its own: the other proxy
  scenarios' fixed ports would meet their TIME_WAIT."""
  if not use_policy(b, TRANSPARENT_POLICY, "transparent"):
    return
  rules = wait_reply_rules(7)
  check("a reply rule for each transparent upstream, iif lo from its "
        "address and port", len(rules) == 7 and
        any(f"from {BOX4} iif lo ipproto tcp sport {TP_BOX_PORT} lookup 247"
            in r for r in rules) and
        any(f"from {BOX6} iif lo ipproto tcp sport {TP_BOX_PORT} lookup 247"
            in r for r in rules), rules)
  before = b.park_stats()
  st0 = proxy_status(b)
  # The DMZ's proxy: its default route is the box, and its replies to
  # the client's address come back by the leg's TERMINATE entry.
  for fam, src, dst in (("IPv4", "10.0.0.2", SERVER4),
                        ("IPv6", CLIENT6, SERVER6)):
    want = DMZ_SERVER if fam == "IPv4" else DMZ6_SERVER
    r = echo_client(b.client, dst, 80, "--source", src, "--sport", "44201",
                    "--send", "ping")
    check(f"{fam}: the DMZ proxy sees the client's own address and port",
          r.get("peer") == src and r.get("sport") == "44201" and
          r.get("local") == want and r.get("echo") is True, r)
  after = b.park_stats()
  check("its replies went up at the DMZ's port (the leg's TERMINATE "
        "entry)", after.get("reply_terminated", 0) >
        before.get("reply_terminated", 0),
        {k: after.get(k, 0) - before.get(k, 0)
         for k in ("terminate", "reply_terminated", "tc_terminate",
                   "terminate_fail", "link_refused")})
  # The box's own proxy: its replies are the box's own packets, which
  # the reply rule takes to the leg's socket.
  for fam, src, dst, want in (("IPv4", "10.0.0.2", SERVER4, BOX4),
                              ("IPv6", CLIENT6, SERVER6, BOX6)):
    r = echo_client(b.client, dst, 81, "--source", src, "--sport", "44202",
                    "--send", "ping")
    check(f"{fam}: the proxy on the box sees the client's own address "
          f"and port", r.get("peer") == src and r.get("sport") == "44202"
          and r.get("local") == want and r.get("echo") is True, r)
  # By name: the Host is read first, then handed on, no header before
  # the request.
  r = echo_client(b.client, SERVER4, 8080, "--source", "10.0.0.2",
                  "--first", "GET / HTTP/1.1\\r\\nHost: t.example\\r\\n"
                  "\\r\\n")
  check("by name: the DMZ proxy sees the client and the request from its "
        "first byte", r.get("peer") == "10.0.0.2" and
        r.get("echo") is True, r)
  # A real proxy that reads no header: Squid's plain accelerator port,
  # which logs the connection's peer.
  if b.squid_log is not None:
    total = len(proxy_lines(b.squid_log, "squid"))
    n = len([x for x in proxy_lines(b.squid_log, "squid")
             if x.get("dport") == str(SQUID_PLAIN_PORT)])
    r = b.client.run("curl -s --max-time 8 --local-port 44210 -H "
                     f"'Host: www.squid.example' http://{SERVER4}:85/")
    lines = [x for x in wait_lines(b.squid_log, "squid", total + 1)
             if x.get("dport") == str(SQUID_PLAIN_PORT)]
    check("Squid, reading no header, answers through the transparent leg",
          "host=www.squid.example" in r.stdout, r.stdout + r.stderr)
    check("and logs the client's own address and port as its peer",
          len(lines) > n and lines[-1].get("src") == "10.0.0.2" and
          lines[-1].get("sport") == "44210", lines[-2:])
  # The proxy on the clients' own segment: fwd refuses the leg.
  c0 = b.counters()
  r = echo_client(b.client, SERVER4, 82, "--source", "10.0.0.2")
  c1 = b.counters()
  st1 = proxy_status(b)
  check("a proxy on the clients' own segment is refused: the client is "
        "reset", not r.get("ok") and "peer" not in r, r)
  check("fwd refused the leg and f-l7 counted it",
        st1.get("broker_refused_transparent", 0) >
        st0.get("broker_refused_transparent", 0) and
        c1.get("term_proxy_refused", 0) > c0.get("term_proxy_refused", 0),
        {"fwd": st1.get("broker_refused_transparent"),
         "f-l7": c1.get("term_proxy_refused")})
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("its drop event names the rule", any(
      e.get("rule_index") == TP_NEAR_RULE for e in evs), evs[-3:])
  # Behind a port no zone has: no companion would send its replies up.
  r = echo_client(b.client, SERVER4, 83, "--source", "10.0.0.2")
  st2 = proxy_status(b)
  check("a proxy behind a port without the companion is refused too",
        not r.get("ok") and st2.get("broker_refused_transparent", 0) >
        st1.get("broker_refused_transparent", 0), [r, st2])
  # What no rule hands a proxy is untouched: the LAN's own connections
  # to the DMZ proxy's port, the box's own to the box's proxy, a port
  # nothing terminates.
  for fam, src, dst in (("IPv4", "10.0.0.2", DMZ_SERVER),
                        ("IPv6", CLIENT6, DMZ6_SERVER)):
    r = echo_client(b.client, dst, TP_DMZ_PORT, "--source", src,
                    "--send", "direct")
    check(f"{fam}: a LAN host's own connection to the DMZ proxy's port "
          f"is forwarded as before", r.get("peer") == src and
          r.get("echo") is True, r)
  for addr in (BOX4, BOX6):
    r = echo_client(None, addr, TP_BOX_PORT, "--send", "own")
    check(f"the box's own connection to its proxy at {addr} is answered",
          r.get("peer") == addr and r.get("echo") is True, r)
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("a port nothing terminates goes on as before",
        rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
  # Again and again over two source ports: each leg on the tuple the
  # last one left (the proxy closes first here, the client first there).
  lost = []
  for i in range(40):
    port = 44300 + i % 2
    extra = ["--send", "x"] if i % 4 < 2 else []
    r = echo_client(b.client, SERVER4 if i % 3 else SERVER6,
                    80 if i % 5 else 81, "--source",
                    "10.0.0.2" if i % 3 else CLIENT6, "--sport", str(port),
                    *extra)
    if not r.get("ok"):
      lost.append((i, r))
  check("40 connections over two source ports, either proxy, both "
        "families: none lost", not lost, lost[:3])
  # The reply rules leave with the policy, and with fwd.
  if not use_policy(b, PROXY_POLICY, "proxy"):
    return
  check("a policy without transparent upstreams has no reply rule",
        not reply_rules(), reply_rules())
  if not use_policy(b, TRANSPARENT_POLICY, "transparent"):
    return
  check("back with the policy", len(wait_reply_rules(7)) == 7,
        reply_rules())
  b.stop_l7()
  b.stop_fwd()
  check("fwd stopped: no reply rule left", not reply_rules(), reply_rules())
  use_policy(b, POLICY, "bundle")


def scenario_proxymasq(b):
  """`proxy to` below a masquerade, with a real HAProxy, end to end."""
  print("proxymasq: proxy to below the LAN's masquerade (a home gateway)")
  log = start_haproxy(b)
  if log is None:
    return
  b.server.run("ip route del 10.0.0.0/16")
  b.server.run("ip route replace 10.0.2.0/24 via 203.0.113.1")
  try:
    proxymasq_checks(b, log)
  finally:
    b.server.run("ip route del 10.0.2.0/24")


def proxymasq_checks(b, log):
  """The checks of `scenario_proxymasq`, the server's routes set."""
  if not use_policy(b, PROXY_MASQ_POLICY, "proxymasq"):
    return
  before = b.park_stats()
  c0 = b.counters()
  # A port handed whole to HAProxy: the client's own address in the
  # header, not the masquerade's.
  r = b.client.run("curl -s --max-time 5 --local-port 41101 -H "
                   f"'Host: www.example.com' http://{SERVER4}/")
  check("below a masquerade: HAProxy reads the client's own address",
        f"via=haproxy src=10.0.0.2 sport=41101 dst={SERVER4} dport=80 "
        "authority=www.example.com" in r.stdout, r.stdout + r.stderr)
  ts = b.control(10).get("translations", [])
  check("and the terminated connection made no NAT mapping",
        not any(t.get("orig_dst_port") == 41101 for t in ts), ts)
  # A Host the rules drop: reset at once, nothing reaches HAProxy.
  n_web = len(haproxy_lines(log, "web"))
  rc, body, took = b.curl("http://blocked.example/", "blocked.example", 80)
  check("a dropped Host is reset at once (curl 52 or 56)",
        rc in (52, 56) and took < 1.0, f"curl {rc} in {took:.3f}s {body!r}")
  check("and never reaches HAProxy",
        len(haproxy_lines(log, "web")) == n_web, haproxy_lines(log, "web"))
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("its drop event names the rule, the Host and the client",
        any(e.get("name") == "blocked.example" and
            e.get("rule_index") == PROXY_MASQ_DROP_RULE and
            e.get("src") == "10.0.0.2" for e in evs), evs[-3:])
  # A Host the rules allow: onward from the masquerade's address, which
  # the server can answer (it has no route to the LAN).
  rc, body, _ = b.curl("http://direct.example/", "direct.example", 80)
  recs = [x for x in b.server_records() if x.get("host") == "direct.example"]
  check("an allowed Host on a terminated port reaches the server",
        rc == 0 and "host=direct.example" in body, f"curl {rc} {body!r}")
  check("from the masquerade's address, as a forwarded flow would",
        recs and recs[-1].get("peer") == WAN1, recs[-1:])
  ts = b.control(10).get("translations", [])
  held = [t for t in ts if t.get("type") == "proxy"]
  check("its reply key is held in the NAT's table for the leg (fwd)",
        any(t.get("orig_src") == SERVER4 and t.get("orig_dst") == WAN1 and
            t.get("orig_src_port") == 80 for t in held), ts)
  # By name on 443: HAProxy's TLS frontend for a proxied name, onward
  # from the masquerade's address for another.
  rc, body, _ = b.curl("https://a.proxied.example/", "a.proxied.example",
                       443)
  tls = haproxy_lines(log, "tls")
  check("a proxied name: the server answers through HAProxy",
        rc == 0 and "sni=a.proxied.example" in body, f"curl {rc} {body!r}")
  check("HAProxy read the client's own address and the SNI",
        tls and tls[-1].get("src") == "10.0.0.2" and
        tls[-1].get("authority") == "a.proxied.example", tls[-1:])
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  recs = [x for x in b.server_records() if x.get("sni") == "www.good.example"]
  check("another name is connected onward, from the masquerade's address",
        rc == 0 and recs and recs[-1].get("peer") == WAN1,
        f"curl {rc} {recs[-1:]}")
  # A port nothing terminates: masqueraded and forwarded as before.
  out = b.peer("hello", SERVER4, "8443", "www.good.example")
  recs = b.wait_server(len(b.server_records()) + 1)
  sinks = [x for x in recs if x.get("svc") == "sink"]
  check("a port nothing terminates is masqueraded and forwarded",
        sinks and sinks[-1].get("peer") == WAN1, f"{out} {sinks[-1:]}")
  # IPv6 through the same block: the XDP NAT translates IPv4 alone, so
  # its onward leg leaves from the client's own address.
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=SERVER6, opts=f"--interface {CLIENT6}")
  recs = [x for x in b.server_records() if x.get("sni") == "www.good.example"]
  check("IPv6 in the same block: onward from the client's own address",
        rc == 0 and recs and recs[-1].get("peer") == CLIENT6,
        f"curl {rc} {recs[-1:]}")
  # Many connections, each a leg of its own from the masquerade's
  # address, none lost.
  r = b.client.run(f"timeout 120 {sys.executable} {PROXY_LOOP} {SERVER4} "
                   "80 200 44000 8")
  try:
    loop = json.loads(r.stdout.strip().splitlines()[-1])
  except (ValueError, IndexError):
    loop = {"error": r.stdout + r.stderr}
  check("200 connections through HAProxy below the masquerade, none lost",
        loop.get("failed") == 0 and loop.get("made") == 200, loop)
  print(f"    masquerade loop: {loop.get('per_s')} conn/s")
  # `l7_names = all`: the names of terminated connections allowed
  # onward or handed to a proxy are flow records, as parked ones are.
  flows = b.control(30, json.dumps({"since": 0}).encode())
  evs = [e for e in flows.get("events", []) if e.get("hook") == "l7"]
  check("an onward connection's name is a flow record, by its rule",
        any(e.get("name") == "direct.example" and
            e.get("src") == "10.0.0.2" and e.get("dst_port") == 80 and
            str(e.get("rule", "")).startswith("redirect to wan")
            for e in evs), evs[-6:])
  check("a proxied connection's name is a flow record, by its rule",
        any(e.get("name") == "a.proxied.example" and
            str(e.get("rule", "")).startswith("proxy to tls")
            for e in evs), evs[-6:])
  # fwd reads f-l7's report as f-l7 writes it, once a second.
  term = {}
  for _ in range(30):
    term = b.control(36).get("terminated") or {}
    if term.get("proxied", 0) >= 200:
      break
    time.sleep(0.2)
  check("show l7 says what became of the terminated connections",
        term.get("proxied", 0) >= 200 and term.get("onward", 0) >= 3 and
        term.get("denied", 0) >= 1 and "open" in term, term)
  after = b.park_stats()
  c1 = b.counters()
  check("the park terminated before the rewrite, sk_lookup assigned",
        after.get("terminate", 0) > before.get("terminate", 0) and
        after.get("lookup_hit", 0) > before.get("lookup_hit", 0) and
        after.get("terminate_fail", 0) == before.get("terminate_fail", 0),
        {k: after.get(k, 0) - before.get(k, 0) for k in
         ("terminate", "terminated", "reply_terminated", "lookup_hit",
          "lookup_drop", "terminate_fail")})
  check("f-l7 counted onward and proxied connections",
        c1.get("term_onward", 0) > c0.get("term_onward", 0) and
        c1.get("term_proxied", 0) > c0.get("term_proxied", 0),
        {k: c1.get(k) for k in ("term_onward", "term_proxied",
                                "term_connect_failed")})
  proxymasq_tail_checks(b, log)


def proxymasq_tail_checks(b, log):
  """Below the masquerade with a datapath tail: a terminated connection
  the proxy does not take is decided by the tail's pick, kept by the
  terminate step at the masquerade (it kept none, and f-l7 reset every
  such connection)."""
  if not use_policy(b, PROXY_MASQ_TAIL_POLICY, "proxymasq_tail"):
    return
  rc, body, _ = b.curl("https://a.proxied.example/", "a.proxied.example",
                       443)
  tls = haproxy_lines(log, "tls")
  check("tail: a proxied name still goes through HAProxy",
        rc == 0 and "sni=a.proxied.example" in body and tls and
        tls[-1].get("authority") == "a.proxied.example",
        f"curl {rc} {body!r} {tls[-1:]}")
  rc, body, took = b.curl("https://www.good.example/", "www.good.example",
                          443)
  recs = [x for x in b.server_records() if x.get("sni") == "www.good.example"]
  check("tail: another name the tail forwards is connected onward, from "
        "the masquerade's address", rc == 0 and recs and
        recs[-1].get("peer") == WAN1,
        f"curl {rc} in {took:.3f}s {body!r} {recs[-1:]}")
  # Touch port 2323 of the server: the tail now drops its address.
  b.client.run(f"curl -s --max-time 1 http://{SERVER4}:2323/")
  n = len([x for x in b.server_records()
           if x.get("sni") == "www.good.example"])
  rc, _, took = b.curl("https://www.good.example/", "www.good.example", 443)
  seen = [x for x in b.server_records() if x.get("sni") == "www.good.example"]
  check("tail: once the address is in the table the tail's drop decides, "
        "reset at once", rc == 35 and took < 1.0 and len(seen) == n,
        f"curl {rc} in {took:.3f}s, {len(seen) - n} reached the server")


# Two bundles a reload swaps between (`reload`): the same rules by name,
# and an allowed name forwarded by the same entry (2, the redirect),
# but RELOAD_TAIL_POLICY's is a datapath tail (it reads a table only
# rules write), which the park picks for f-l7, and RELOAD_PLAIN_POLICY's
# is f-l7's to read. A copy of the plain bundle's program read by the
# tail bundle's ruleset has no pick there: a deny.
RELOAD_TAIL_POLICY = """\
table trapped { kind = ipv4 max = 1024 ttl = 3600 }
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
remember pkt.dst_ip in trapped if pkt.proto == tcp and pkt.dst_port == 2323
masquerade if pkt.src_ip in [10.0.0.0/24]
drop if pkt.dst_port in [443, 8443] and tls.sni ends_with ".bad.example"
drop if pkt.dst_port == 80 and http.host ends_with ".bad.example"
redirect to wan if not pkt.dst_ip in trapped
drop

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
RELOAD_PLAIN_POLICY = RELOAD_TAIL_POLICY.replace(
    "redirect to wan if not pkt.dst_ip in trapped\n",
    "redirect to wan if not pkt.dst_ip in [192.0.2.99/32]\n")
assert RELOAD_PLAIN_POLICY != RELOAD_TAIL_POLICY
# How many, and the least the streams run for; the environment may say
# otherwise (0 reloads: the streams alone, a control).
RELOADS = int(os.environ.get("F_L7_RELOADS", "20"))
STREAM_S = float(os.environ.get("F_L7_STREAM_S", "0"))


def reload_round(b, tail, plain, tag, streams):
  """`RELOADS` reloads between the two bundles, the plain one first,
  while `streams` open connections: each (key, namespace or None for
  this one, destination, name, threads). Returns ({key: the stream's
  tally}, the reloads' answers, f-l7's counters before and after)."""
  root = os.path.join(b.work, "fdroot")
  before = b.counters()
  # Long enough for every reload, each a fraction of a second apart.
  seconds = max(RELOADS * 0.8 + 2, STREAM_S)
  procs = {}
  for key, ns, dst, sni, n in streams:
    argv = [sys.executable, PEERS, "stream", dst, sni, "--seconds",
            str(seconds), "--threads", str(n), "--segments", "2", "--gap",
            "2"]
    procs[key] = (ns.popen(argv, stdout=subprocess.PIPE, text=True)
                  if ns is not None else
                  subprocess.Popen(argv, stdout=subprocess.PIPE, text=True))
  time.sleep(1.0)
  answers = []
  for i in range(RELOADS):
    src = (plain, tail)[i % 2]
    name = f"{tag}{i}"
    shutil.copytree(src, os.path.join(root, name))
    t0 = time.monotonic()
    try:
      r = b.control(28, json.dumps({"version": name}).encode(),
                    timeout_ms=30000)
    except Exception as e:  # pylint: disable=broad-except
      r = {"error": repr(e)}
    answers.append((r.get("status") or r.get("error"),
                    round(time.monotonic() - t0, 3)))
    time.sleep(0.5)
  outs = {}
  for key, p in procs.items():
    out, _ = p.communicate(timeout=seconds + 30)
    try:
      outs[key] = json.loads(out)
    except ValueError:
      outs[key] = {"total": 0, "ends": {}, "raw": out[-500:]}
  return outs, answers, before, b.counters()


def reload_checks(label, outs, answers, before, after, ahead,
                  allowed=("good",), denied=("bad",)):
  """The checks of one `reload_round`: every stream in `allowed` all
  answered (none reset, none timed out), none in `denied` answered."""
  def grew(k):
    return after.get(k, 0) - before.get(k, 0)
  check(f"{label}: every reload loaded",
        len(answers) == RELOADS and all(a == "loaded" for a, _ in answers),
        answers)
  for key in allowed:
    out = outs[key]
    ends = out.get("ends", {})
    total = out.get("total", 0)
    check(f"{label}: {out.get('sni')}: no allowed connection reset or lost "
          f"across {RELOADS} reloads ({total} connections)",
          total >= 50 and set(ends) == {"ok"}, out)
  for key in denied:
    out = outs[key]
    ends = out.get("ends", {})
    check(f"{label}: {out.get('sni')}: every denied connection refused, "
          f"none answered ({out.get('total', 0)} connections)",
          out.get("total", 0) >= 20 and not ends.get("ok")
          and not ends.get("other_answer"), out)
  keys = ("ruleset_not_in_force", "ruleset_waits", "ruleset_unknown",
          "unknown_zone", "rulesets_offered", "ruleset_offer_errors")
  grown = {k: grew(k) for k in keys}
  others = {k: grew(k) for k in sorted(after)
            if isinstance(after.get(k), int) and grew(k) and k not in keys}
  print(f"       f-l7 across them: {grown}; besides: {others}")
  if answers:
    print(f"       reloads took "
          f"{sorted(t for _, t in answers)[len(answers) // 2]} s (median)")
  check(f"{label}: f-l7 decided connections by a ruleset not in force "
        f"(the reloads' window was met), none refused for want of one",
        grown["ruleset_not_in_force"] + grown["ruleset_waits"] > 0
        and grown["ruleset_unknown"] == 0 and grown["unknown_zone"] == 0,
        grown)
  if ahead:
    check(f"{label}: fwd offered each reload's ruleset ahead of its "
          "programs, and f-l7 took it",
          grown["rulesets_offered"] >= RELOADS
          and grown["ruleset_offer_errors"] == 0, grown)
  else:
    check(f"{label}: none offered ahead: the new programs' copies "
          "waited for the handoff",
          grown["rulesets_offered"] == 0 and grown["ruleset_waits"] > 0,
          grown)


def scenario_reload(b):
  """Reloads while connections open: none allowed is reset."""
  print("reload: reloads while connections open, decided by their own "
        "rulesets")
  if not use_policy(b, RELOAD_TAIL_POLICY, "reload_tail"):
    return
  tail = b.compile(RELOAD_TAIL_POLICY, "reload_tail_src")
  plain = b.compile(RELOAD_PLAIN_POLICY, "reload_plain_src")
  streams = [("good", b.client, SERVER4, "www.good.example", 6),
             ("bad", b.client, SERVER4, "x.bad.example", 2)]
  reload_checks("offered ahead",
                *reload_round(b, tail, plain, "rla", streams), ahead=True)
  # An f-l7 that does not take a ruleset ahead: the hold alone.
  if not check("f-l7 back without offers ahead",
               b.start_l7("--no-offers-ahead"), b.l7_text()[-2000:]):
    return
  reload_checks("the handoff awaited",
                *reload_round(b, tail, plain, "rlb", streams), ahead=False)
  check("f-l7 back as it runs", b.start_l7(), b.l7_text()[-2000:])


# `decided`: connections f-l7 allowed, kept open across a reload that
# moves the entries they were decided by. Entry 1 decides a.good, entry
# 2 b.good, both forwarding by the redirect to wan; each variant moves
# them, and `gone` takes a.good's rule out, whose way (the redirect) b's
# rule still forwards by.
DECIDED_PORT = 9443
DECIDED_POLICY = """\
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
masquerade if pkt.src_ip in [10.0.0.0/24]
drop if pkt.dst_port == 9443 and tls.sni ends_with ".bad.example"
redirect to wan if pkt.dst_port == 9443 and tls.sni == "a.good.example"
redirect to wan if pkt.dst_port == 9443 and tls.sni == "b.good.example"
drop

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
# `way`: a.good forwarded another way than b.good, by the kernel
# (`allow`; nothing masquerades, the server routes the client's network
# back through the box), and then its rule taken out: no entry forwards
# a.good's connections the way they were allowed any more.
WAYS_POLICY = DECIDED_POLICY.replace(
    "masquerade if pkt.src_ip in [10.0.0.0/24]\n", "").replace(
    'redirect to wan if pkt.dst_port == 9443 and tls.sni == "a.good.example"',
    'allow if pkt.dst_port == 9443 and tls.sni == "a.good.example"')
_DECIDED_BAD = ('drop if pkt.dst_port == 9443 and tls.sni ends_with '
                '".bad.example"\n')
_DECIDED_A = ('redirect to wan if pkt.dst_port == 9443 and tls.sni == '
              '"a.good.example"\n')
_WAYS_A = 'allow if pkt.dst_port == 9443 and tls.sni == "a.good.example"\n'
# (variant, the policy before, the policy after, the names whose
# connections its rules still forward the way they were allowed, those
# whose way it takes out).
DECIDED_VARIANTS = (
    ("insert", DECIDED_POLICY, DECIDED_POLICY.replace(
        _DECIDED_BAD, 'drop if pkt.dst_port == 9443 and tls.sni == '
        '"inserted.example"\n' + _DECIDED_BAD),
     ("a.good.example", "b.good.example"), ()),
    ("remove", DECIDED_POLICY, DECIDED_POLICY.replace(_DECIDED_BAD, ""),
     ("a.good.example", "b.good.example"), ()),
    ("gone", DECIDED_POLICY, DECIDED_POLICY.replace(_DECIDED_A, ""),
     ("a.good.example", "b.good.example"), ()),
    ("way", WAYS_POLICY, WAYS_POLICY.replace(_WAYS_A, ""),
     ("b.good.example",), ("a.good.example",)),
)
assert all(after != before for _, before, after, _, _ in DECIDED_VARIANTS)
# How long the held connections ping after they opened; the reload
# comes a second in.
DECIDED_S = float(os.environ.get("F_L7_DECIDED_S", "7"))
# What each of `held_peer.py denied`'s pings carries.
DENIED_MARK = "DENIED-PING"
DECIDED_NAMES = ("a.good.example", "b.good.example")
DECIDED_CONNS = 4


def decided_round(b, start, nxt, variant, dst, denied=None):
  """Connections held open across a reload: `start()` puts fwd and f-l7
  on the base bundle afresh (False if it cannot), then the client holds
  connections to `dst`'s echo server, and a second in fwd reloads to
  the bundle `nxt`. `denied`: (namespace, interface) of a capture on the
  server's link, where a denied raw connection from ATTACK_SRC (the
  gateway's client) is counted. Returns (the hold's JSON, whether the
  reload loaded, the denied pings the capture saw or None, the denied
  client's JSON)."""
  if not start():
    return {}, False, None, {}
  # The echo server, once.
  if not any(HELD in p.args for p in b.peer_srvs):
    echo = b.server.popen([sys.executable, HELD, "echo", str(DECIDED_PORT)],
                          stdout=subprocess.PIPE, text=True)
    echo.stdout.readline()
    b.peer_srvs.append(echo)
  dump = dproc = None
  cap = os.path.join(b.work, f"decided-{variant}.pcap")
  if denied is not None:
    mac = json.loads(b.client.run("ip -j link show cl0").stdout)[0][
        "address"]
    sh(f"ip neigh replace {ATTACK_SRC} lladdr {mac} dev lan0")
    ns, dev = denied
    dump = ns.popen(["tcpdump", "-i", dev, "-U", "-n", "-w", cap,
                     f"tcp port {DECIDED_PORT}"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    time.sleep(0.5)
  hold = b.client.popen(
      [sys.executable, HELD, "hold", dst, str(DECIDED_PORT),
       ",".join(DECIDED_NAMES), "--conns", str(DECIDED_CONNS),
       "--seconds", str(DECIDED_S)], stdout=subprocess.PIPE, text=True)
  if denied is not None:
    dproc = b.client.popen(
        ["env", "ATTACK_IF=cl0", sys.executable, HELD, "denied", dst,
         str(DECIDED_PORT), "x.bad.example", ATTACK_SRC, "--seconds",
         str(DECIDED_S)], stdout=subprocess.PIPE, text=True)
    dproc.stdout.readline()
  ready = hold.stdout.readline().strip()
  print(f"       {variant}: {ready}")
  time.sleep(1.0)
  root = os.path.join(b.work, "fdroot")
  name = f"decided_{variant}_v"
  shutil.rmtree(os.path.join(root, name), ignore_errors=True)
  shutil.copytree(nxt, os.path.join(root, name))
  try:
    r = b.control(28, json.dumps({"version": name}).encode(),
                  timeout_ms=30000)
  except Exception as e:  # pylint: disable=broad-except
    r = {"error": repr(e)}
  out, _ = hold.communicate(timeout=DECIDED_S + 30)
  try:
    res = json.loads(out.strip().splitlines()[-1])
  except (ValueError, IndexError):
    res = {"raw": out[-500:]}
  passed, dres = None, {}
  if dproc is not None:
    dout, _ = dproc.communicate(timeout=DECIDED_S + 30)
    time.sleep(0.3)
    dump.terminate()
    dump.wait(timeout=5)
    passed = sh(["tcpdump", "-r", cap, "-n", "-A"]).stdout.count(
        DENIED_MARK)
    try:
      dres = json.loads(dout.strip().splitlines()[-1])
    except (ValueError, IndexError):
      dres = {"raw": dout[-500:]}
  return res, r.get("status") == "loaded", passed, dres


def decided_checks(variant, kept, cut, res, loaded, passed, dres):
  """The checks of one `decided_round`: every connection of a name in
  `kept` forwarded to the end, none of one in `cut`, no denied ping
  through (where there was a denied client)."""
  check(f"{variant}: the reload loaded", loaded, res)
  for n in kept:
    r = res.get(n, {})
    check(f"{variant}: {n}: every connection forwarded after the reload "
          f"the way it was allowed ({r.get('alive')} of "
          f"{r.get('conns')} alive, slowest ping {r.get('max_ms')} ms)",
          r.get("conns") == DECIDED_CONNS and r.get("alive") == DECIDED_CONNS,
          r)
  for n in cut:
    r = res.get(n, {})
    check(f"{variant}: {n}: the way it was allowed gone, no connection "
          f"forwarded to the end ({r.get('alive')} of {r.get('conns')} alive)",
          r.get("conns") == DECIDED_CONNS and r.get("alive") == 0, r)
  if passed is not None:
    check(f"{variant}: the denied connection's later segments never "
          f"reach the server ({passed} of {dres.get('sent')} did)",
          passed == 0 and dres.get("sent", 0) > 10, dres)


def scenario_decided(b):
  """Connections decided before a reload, after it: forwarded the way
  they were allowed, by whichever entry forwards that way, wherever it
  moved; cut where no entry does any more; a denied connection's later
  segments never pass."""
  print("decided: connections f-l7 allowed, across a reload that moves "
        "their rules")
  for variant, before, after, kept, cut in DECIDED_VARIANTS:
    base = b.compile(before, f"decided_{variant}_base")
    nxt = b.compile(after, f"decided_{variant}")

    def start(base=base):
      return b.start_fwd(base) and b.start_l7()
    decided_checks(variant, kept, cut,
                   *decided_round(b, start, nxt, variant, SERVER4,
                                  denied=(b.server, "sv0")))
  check("fwd and f-l7 back on the bench's policy",
        b.start_fwd(b.compile(POLICY)) and b.start_l7(),
        b.l7_text()[-2000:])


# `natmove`: pairs of LAN clients on one source port to one server
# through the XDP masquerade. The first of a pair keeps its port, the
# second is moved to one of the NAT's own; once the first has ended and
# its mapping is freed, the second's later segments must keep the port
# they were moved to (the server knows no connection on the other).
NATMOVE_PORT = 7700
# Below the client namespace's ephemeral range (32768-60999), so no
# socket another scenario left behind holds one of them.
NATMOVE_FIRST_PORT = 20000
NATMOVE_PAIRS = int(os.environ.get("F_NATMOVE_PAIRS", "16"))
COLLIDE = os.path.join(HERE, "l7", "collide_peer.py")
# How long a finished flow's mapping may take to be freed, here: its
# anchor closed (`tcp_closed`, 1 s on this bench) and swept (every
# second), then the mapping idle for the collector's grace window
# (30 s), swept again.
NATMOVE_FREED_S = 45.0
# The uplink as the bench has it, stateful (its probe reads the
# server's FIN and RST on the reply), and with no conntrack read at
# all, where only the NAT's own de-NAT sees them.
NATMOVE_POLICIES = (
    ("stateful", NOL7_POLICY),
    ("stateless", """\
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
masquerade if pkt.src_ip in [10.0.0.0/24]
redirect to wan

@xdp(wan)
redirect to lan if pkt.proto == tcp and pkt.src_ip == 203.0.113.2
drop
"""),
)


def natmove_mappings(b):
  """The XDP NAT's mappings of connections to the natmove echo server,
  as {(client address, client port): [translated port, ...]}."""
  out = {}
  for t in b.control(10).get("translations", []):
    if (t.get("orig_src") == SERVER4 and
        t.get("orig_src_port") == NATMOVE_PORT and t.get("type") == "snat"):
      out.setdefault((t.get("new_addr"), t.get("new_port")), []).append(
          t.get("orig_dst_port"))
  return out


def natmove_round(b, tag, policy):
  """One round of `natmove` on `policy`: the pairs opened, the first of
  each closed, its mapping awaited, the second pinged."""
  print(f"natmove ({tag}): {NATMOVE_PAIRS} pairs of clients on one "
        f"source port, the first ended")
  if not check(f"{tag}: fwd loads the policy",
               b.start_fwd(b.compile(policy, f"natmove_{tag}"), l7=False),
               b.fwd_text()[-2000:]):
    return
  for setting in (b"tcp_closed:1", b"gc_interval:1"):
    check(f"{tag}: conntrack {setting.decode()}",
          b.control(16, setting).get("ok"), setting)
  ports = [NATMOVE_FIRST_PORT + i for i in range(NATMOVE_PAIRS)]
  a_src, b_src = "10.0.0.2", CLIENT_2
  cl = b.client.popen(
      [sys.executable, COLLIDE, "pairs", SERVER4, str(NATMOVE_PORT), a_src,
       b_src, "--first-port", str(ports[0]), "--pairs", str(NATMOVE_PAIRS)],
      stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

  def say(cmd):
    cl.stdin.write(cmd + "\n")
    cl.stdin.flush()
    try:
      return json.loads(cl.stdout.readline())
    except ValueError:
      return {}
  try:
    try:
      ready = json.loads(cl.stdout.readline())
    except ValueError:
      ready = {}
    check(f"{tag}: every connection opens and echoes",
          ready.get("opened") == {"ok": 2 * NATMOVE_PAIRS}, ready)
    maps = natmove_mappings(b)
    moved = {p: maps.get((b_src, p), []) for p in ports}
    check(f"{tag}: the first of each pair keeps its port",
          all(maps.get((a_src, p)) == [p] for p in ports), maps)
    check(f"{tag}: the second is moved to one of the NAT's ports",
          all(len(m) == 1 and m[0] != p and m[0] >= 49152
              for p, m in moved.items()), moved)
    closed = say("close")
    check(f"{tag}: the first of each pair closes cleanly",
          closed.get("closed") == {"ok": NATMOVE_PAIRS}, closed)
    t0 = time.monotonic()
    freed = None
    while time.monotonic() - t0 < NATMOVE_FREED_S:
      maps = natmove_mappings(b)
      if not any((a_src, p) in maps for p in ports):
        freed = time.monotonic() - t0
        break
      time.sleep(1.0)
    left = sum(1 for p in ports if (a_src, p) in maps)
    check(f"{tag}: the finished connections' mappings are freed within "
          f"{NATMOVE_FREED_S:.0f} s ({left} of {NATMOVE_PAIRS} left, "
          f"{'took ' + format(freed, '.1f') + ' s' if freed else 'waited'})",
          freed is not None)
    pinged = say("ping")
    ends = pinged.get("pinged", {})
    check(f"{tag}: the second of every pair keeps its port and is not "
          f"reset ({ends.get('ok', 0)} ok, {ends.get('reset', 0)} reset "
          f"of {NATMOVE_PAIRS})", ends == {"ok": NATMOVE_PAIRS}, pinged)
    maps = natmove_mappings(b)
    check(f"{tag}: each second connection is on the port it was moved "
          f"to, and on no other",
          all(maps.get((b_src, p)) == moved[p] for p in ports),
          {p: (moved[p], maps.get((b_src, p))) for p in ports})
  finally:
    if cl.poll() is None:
      cl.kill()
    cl.wait()


def scenario_natmove(b):
  """Two LAN clients on one source port to one server: the second is
  moved to another port, and keeps it once the first has ended and its
  mapping is freed; the first's mapping is freed soon after it ends,
  whether or not the uplink's rules read conntrack."""
  if not any(str(NATMOVE_PORT) in p.args for p in b.peer_srvs):
    echo = b.server.popen([sys.executable, HELD, "echo", str(NATMOVE_PORT)],
                          stdout=subprocess.PIPE, text=True)
    echo.stdout.readline()
    b.peer_srvs.append(echo)
  for tag, policy in NATMOVE_POLICIES:
    natmove_round(b, tag, policy)
  check("fwd and f-l7 back on the bench's policy",
        b.start_fwd(b.compile(POLICY)) and b.start_l7(),
        b.l7_text()[-2000:])


# The churn server's port (`churn`), which the pods' rule by name holds.
CHURN_PORT = 4443
CHURN = os.path.join(HERE, "l7", "churn.py")
CONNTRACK_PIN = "/sys/fs/bpf/f/conntrack"
# `l7_state` of an entry allowed by name (fwl/fwl/l7_abi.py L7_ALLOW).
_L7_ALLOW = 2


def unclosed_allowed(port):
  """The IPv4 conntrack entries to `port` that are allowed by name and
  not closed (neither both FINs nor a RST marked): once every
  connection is over, each is a close mark the datapath lost."""
  lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
  fd = lib.bpf_obj_get(CONNTRACK_PIN.encode())
  if fd < 0:
    return None
  key = (ctypes.c_ubyte * 16)()
  nxt = (ctypes.c_ubyte * 16)()
  val = (ctypes.c_ubyte * 24)()
  out = []
  prev = None
  while lib.bpf_map_get_next_key(fd, prev, ctypes.byref(nxt)) == 0:
    ctypes.memmove(key, nxt, 16)
    prev = ctypes.byref(key)
    if lib.bpf_map_lookup_elem(fd, ctypes.byref(key),
                               ctypes.byref(val)) != 0:
      continue
    k, v = bytes(key), bytes(val)
    sport, dport = struct.unpack_from("<HH", k, 8)
    state, l7_state = v[16], v[17]
    closed = (state & 0x30) == 0x30 or state & 0x04
    if dport == port and l7_state == _L7_ALLOW and not closed:
      out.append({"sport": sport, "state": state})
  os.close(fd)
  return out


def run_churn(b, server):
  """Short connections by the thousand on reused 4-tuples: from the
  client to `server`'s churn port, a refused name beside an allowed one
  (`churn.py`), f-l7 with all four workers. None naming the refused
  name is answered, and no allowed entry is left unclosed."""
  secs = b.args.churn_seconds
  print(f"churn: {secs:.0f} s of short connections from the client, a "
        "refused name beside an allowed one to one server, on "
        f"{b.args.churn_ports} client ports")
  counts = os.path.join(b.work, "churn-counts")
  srv = b.server.popen(
      [sys.executable, CHURN, "server", str(CHURN_PORT), "x.bad.example",
       counts, "--procs", "6"] + (["--stream"] if b.args.churn_stream
                                  else []),
      stdout=subprocess.PIPE, text=True)
  srv.stdout.readline()
  lo = 40000
  # The client's own namespace: every tuple carries connection after
  # connection, as a busy client's do.
  b.client.run("sysctl -qw net.ipv4.ip_local_port_range="
               f"'{lo} {lo + b.args.churn_ports - 1}'", check_rc=True)
  # f-l7 at its default log level (a debug line a connection would be
  # what it spends its time on), and with all four rings' workers.
  check("f-l7 restarted with four workers",
        b.start_l7("--workers", "4", log_level="info"), b.l7_text()[-2000:])
  park0, l7_0 = b.park_stats(), b.counters()
  r = b.client.run(" ".join([
      "timeout", str(int(secs) + 60), sys.executable, CHURN, "client",
      server, str(CHURN_PORT), "www.ok.example", "x.bad.example",
      "--seconds", str(secs), "--procs", str(b.args.churn_procs),
      "--threads", "8"] + (["--stream"] if b.args.churn_stream else [])))
  try:
    res = json.loads(r.stdout.strip().splitlines()[-1])
  except (ValueError, IndexError):
    res = {"error": r.stdout[-2000:] + r.stderr[-2000:]}
  # Every connection over, the last FINs and ACKs through.
  time.sleep(2)
  park1, l7_1 = b.park_stats(), b.counters()
  srv.terminate()
  srv.wait()
  seen = churn.server_counts(counts)
  b.client.run("sysctl -qw net.ipv4.ip_local_port_range='32768 60999'")
  b.start_l7()
  # Every slot that moved.
  park = {k: park1[k] - park0.get(k, 0) for k in park1
          if park1[k] != park0.get(k, 0)}
  l7d = {k: l7_1.get(k, 0) - l7_0.get(k, 0) for k in
         ("allowed", "denied", "cap_global", "cap_source", "deadline")}
  # What else f-l7 counted.
  l7_more = {k: v - l7_0.get(k, 0) for k, v in l7_1.items()
             if isinstance(v, int) and v != l7_0.get(k, 0) and k not in l7d}
  unclosed = unclosed_allowed(CHURN_PORT)
  bad, ok = res.get("bad", {}), res.get("ok", {})
  print(f"  refused name: {bad}")
  print(f"  allowed name: {ok}")
  print(f"  park: {park}")
  print(f"  f-l7: {l7d} {l7_more}  server read: {seen}")
  print("  allowed entries left unclosed (lost close marks): "
        f"{None if unclosed is None else len(unclosed)}")
  check("the client ran", "error" not in res and bad.get("sent", 0) > 0 and
        ok.get("answered", 0) > 0, res)
  check("no connection naming the refused name is answered",
        bad.get("answered", 0) == 0 and not res.get("leaks"),
        res.get("leaks"))
  check("the server never read a refused hello", seen["bad_read"] == 0,
        seen)
  # f-l7 refuses what is past its caps, and a heartbeat late under the
  # load leaves held connections to the fail mode, which resets them
  # (`unavailable_drop`): both fail closed. An allowed connection is
  # answered unless one of them refused it.
  refused = (l7d["cap_global"] + l7d["cap_source"] + l7d["deadline"] +
             park.get("unavailable_drop", 0))
  check("every allowed connection is answered, or refused closed at "
        "f-l7's caps or while it was late",
        ok.get("sent", 0) - ok.get("answered", 0) <= refused, (ok, l7d))
  check("no allowed entry is left unclosed (no close mark lost)",
        unclosed == [], unclosed[:10] if unclosed else unclosed)


def churn_args(ap):
  """`run_churn`'s options, on `ap`."""
  ap.add_argument("--churn-seconds", type=float, default=60,
                  help="how long `churn` opens connections")
  ap.add_argument("--churn-procs", type=int, default=6,
                  help="`churn`'s client processes (8 threads each)")
  ap.add_argument("--churn-ports", type=int, default=200,
                  help="the pod's client ports in `churn`")
  ap.add_argument("--churn-plain", dest="churn_stream",
                  action="store_false",
                  help="`churn` without the client's bytes while the "
                  "server closes (churn.py --stream)")


def scenario_churn(b):
  """Short connections by the thousand on reused 4-tuples, through the
  gateway's park (`run_churn`)."""
  run_churn(b, SERVER4)

# A client that opens a connection, says its port, waits for a line on
# stdin, then sends a ClientHello naming argv[4] and says what came back.
ORPHAN_CLIENT = """\
import socket, sys
sys.path.insert(0, sys.argv[1])
import l7_peers
s = socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=5)
print(s.getsockname()[1], flush=True)
sys.stdin.readline()
hello, *_ = l7_peers.client_hello(sys.argv[4])
s.sendall(hello)
s.settimeout(4)
try:
  print("answered" if s.recv(1) else "closed", flush=True)
except socket.timeout:
  print("timeout", flush=True)
except OSError:
  print("reset", flush=True)
"""

def orphan_try(b, name, forget):
  """One held connection to the churn port: its handshake through, its
  conntrack entry deleted at fwd's control socket when `forget` (what
  the collector does to a held flow it reaps), then a hello naming
  `name`. What the client got back, and how many entries went."""
  p = b.client.popen([sys.executable, "-c", ORPHAN_CLIENT,
                      os.path.dirname(PEERS), SERVER4, str(CHURN_PORT),
                      name], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     text=True)
  port = int(p.stdout.readline() or 0)
  gone = 0
  if forget and port:
    # Keyed as the masquerade left it (the client's port is kept when it
    # is free); either way round, and the client's own tuple too.
    for src in (WAN1, "10.0.0.2"):
      r = b.control(35, json.dumps({
          "proto": "tcp", "src": src, "src_port": port, "dst": SERVER4,
          "dst_port": CHURN_PORT}).encode())
      gone += r.get("deleted", 0)
  p.stdin.write("go\n")
  p.stdin.flush()
  got = (p.stdout.readline() or "").strip()
  p.wait()
  return got, gone

def scenario_orphan(b):
  """A held connection whose conntrack entry went before it was decided:
  behind the gateway's masquerade its next segment makes a new anchor
  with no Layer 7 state, which the park must take for an orphan, not
  for a connection from before it (`untracked`, 0.18.1: the hello went
  to the server unread). The control: the same refused hello with the
  entry kept is denied."""
  print("orphan: a held connection's entry deleted before its hello")
  counts = os.path.join(b.work, "orphan-counts")
  srv = b.server.popen(
      [sys.executable, CHURN, "server", str(CHURN_PORT), "x.bad.example",
       counts, "--procs", "1"], stdout=subprocess.PIPE, text=True)
  srv.stdout.readline()
  park0 = b.park_stats()
  kept, _ = orphan_try(b, "x.bad.example", forget=False)
  check("the control: a refused hello on a kept entry is reset",
        kept == "reset", kept)
  results = [orphan_try(b, "x.bad.example", forget=True) for _ in range(5)]
  allowed = orphan_try(b, "www.ok.example", forget=True)
  time.sleep(1.5)
  park1 = b.park_stats()
  srv.terminate()
  srv.wait()
  seen = churn.server_counts(counts)
  park = {k: park1[k] - park0.get(k, 0) for k in park1
          if park1[k] != park0.get(k, 0)}
  print(f"  refused, entry deleted: {results}")
  print(f"  allowed, entry deleted: {allowed}")
  print(f"  park: {park}  server read: {seen}")
  check("each entry was there to delete",
        all(g > 0 for _, g in results) and allowed[1] > 0,
        (results, allowed))
  check("no refused hello is answered once its entry went",
        all(got in ("timeout", "reset", "closed") for got, _ in results),
        results)
  check("the server never read a refused hello", seen["bad_read"] == 0,
        seen)
  check("the park counted each lost connection's hello an orphan",
        park.get("orphan", 0) >= 6 and park.get("untracked", 0) == 0,
        park)

# gwapi: the box's own policy, its LAN addresses reached in both
# families; the Gateway's node ports and its backend, the DMZ server's
# TLS, which answers `sni=<name>`.
GWAPI_POLICY = TOBOX_POLICY.replace(
    "allow if pkt.dst_ip == 10.0.0.1\n",
    "allow if pkt.dst_ip == 10.0.0.1\n"
    f"allow if pkt.dst_ip6 in [{BOX6}/128]\n")
GW_PORT = 30443
GW_ADDED = 30444
GW_REMOVED = 30445
GW_NAME = "www.gw.example"
GW_LOAD = os.path.join(HERE, "l7", "gw_load.py")


def gw_doc(ports):
  """The routes f-agent would send: each port's listener takes GW_NAME
  to the DMZ server's TLS, both families."""
  eps = [{"address": DMZ_SERVER, "port": 443},
         {"address": DMZ6_SERVER, "port": 443}]
  return {"v": 1, "listeners": [
      {"port": p, "name": f"gw/gw:{p}", "routes": [
          {"route": "gw/one", "host": GW_NAME,
           "backends": [{"weight": 1, "endpoints": eps}]}]}
      for p in ports]}


def gw_set(b, ports):
  """`Cmd::kSetGateway` (38), as f-agent sends it: fwd's reply."""
  doc = gw_doc(ports)
  try:
    return b.control(38, json.dumps(
        {"gateway": doc, "digest": f"d{'-'.join(map(str, ports))}"}).encode())
  except Exception as exc:  # noqa: BLE001 - fwd not answering is a result
    return {"error": str(exc)}


def gw_listening(b):
  """The node ports fwd says f-l7 listens on."""
  try:
    st = b.status()
  except Exception:  # noqa: BLE001
    return set()
  gw = ((st.get("l7") or {}).get("handoff") or {}).get("gateway") or {}
  return {li["port"] for li in gw.get("listeners", []) if li.get("listening")}


def gw_wait(b, want, timeout=10.0):
  """Until fwd says f-l7 listens on exactly `want`."""
  t0 = time.monotonic()
  while time.monotonic() - t0 < timeout:
    if gw_listening(b) == set(want):
      return True
    time.sleep(0.1)
  return False


def gw_targets(port):
  return [f"{BOX4}:{port}", f"[{BOX6}]:{port}"]


def gw_load(b, seconds, port=GW_PORT, held=0, threads=2):
  """gw_load.py from the client: its process."""
  return b.client.popen(
      [sys.executable, GW_LOAD, str(seconds), GW_NAME] + gw_targets(port) +
      ["--held", str(held), "--threads", str(threads)],
      stdout=subprocess.PIPE, text=True)


def gw_result(proc, timeout):
  out, _ = proc.communicate(timeout=timeout)
  try:
    return json.loads(out.strip().splitlines()[-1])
  except (ValueError, IndexError):
    return {"error": out[-500:], "targets": {}}


def gw_one(b, port):
  """One connection's outcome per family, at `port`."""
  r = gw_result(gw_load(b, 0.3, port=port, threads=1), 30)
  return {t: sorted(v["counts"]) for t, v in r.get("targets", {}).items()}


def gw_restart_round(b, label, sig, gap):
  """Load on GW_PORT across a restart of fwd by `sig`, the routes sent
  again (GW_ADDED in, GW_REMOVED out) once it answers."""
  print(f"  {label}: fwd stopped by {signal.Signals(sig).name}, started "
        f"again {gap} s later, under load")
  load = gw_load(b, 15 + gap, held=2)
  time.sleep(3)
  before = b.counters()
  t_stop = time.time()
  up = b.restart_fwd(sig, gap)
  t_up = time.time()
  # f-agent's loop asks fwd every second and sends the routes once
  # its digest differs.
  time.sleep(1.0)
  set_reply = gw_set(b, [GW_PORT, GW_ADDED])
  t_set = time.time()
  served = gw_wait(b, {GW_PORT, GW_ADDED})
  res = gw_result(load, 60 + gap)
  after = b.counters()
  rows = res.get("targets", {})
  print(f"    fwd down {t_up - t_stop:.2f} s, routes sent "
        f"{t_set - t_stop:.2f} s after the stop")
  for target, r in rows.items():
    gapped = ""
    if r["first_fail"] is not None:
      gapped = (f", failures from {r['first_fail'] - t_stop:+.2f} s to "
                f"{r['last_fail'] - t_stop:+.2f} s after the stop")
    print(f"    {target}: {r['counts']}, longest ok {r['max_ok_s']} s"
          f"{gapped}; held {[h['end'] for h in r['held']]}")
  grew = {k: after.get(k, 0) - before.get(k, 0)
          for k in ("gw_accepted", "gw_routed", "gw_held", "gw_hold_expired",
                    "term_reset")}
  print(f"    f-l7: {grew}")
  check(f"{label}: fwd started again and took the routes",
        up and "error" not in set_reply and served,
        (up, set_reply, gw_listening(b), b.fwd_text()[-1500:]))
  check(f"{label}: not one connection on the listener kept failed, "
        "either family",
        len(rows) == 2 and all(r["failed"] == 0 and r["counts"].get("ok", 0)
                               > 0 for r in rows.values()),
        {t: (r["counts"], r["fails"]) for t, r in rows.items()} or res)
  check(f"{label}: the connections held carried bytes throughout",
        len(rows) == 2 and all(
            [h["end"] for h in r["held"]] == ["ok", "ok"]
            for r in rows.values()),
        {t: r["held"] for t, r in rows.items()})
  added = gw_one(b, GW_ADDED)
  check(f"{label}: the listener added while fwd was away is served",
        added and all(v == ["ok"] for v in added.values()), added)
  removed = gw_one(b, GW_REMOVED)
  check(f"{label}: the listener taken out while fwd was away refuses",
        removed and all(v == ["refused"] for v in removed.values()),
        removed)
  # Back to the routes before, for the next round.
  gw_set(b, [GW_PORT, GW_REMOVED])
  gw_wait(b, {GW_PORT, GW_REMOVED})
  return rows


def scenario_gwapi(b):
  """Gateway API listeners across restarts of fwd and f-l7."""
  print("gwapi: Gateway listeners under load across fwd and f-l7 restarts")
  bundle = b.compile(GWAPI_POLICY, "gwapi")
  check("fwd loads the box's policy, on_stop: keep",
        b.start_fwd(bundle, extra="on_stop: keep\n"), b.fwd_text()[-2000:])
  check("f-l7 takes it", b.start_l7(), b.l7_text()[-2000:])
  reply = gw_set(b, [GW_PORT, GW_REMOVED])
  check("fwd takes the routes and f-l7 listens on both node ports",
        "error" not in reply and gw_wait(b, {GW_PORT, GW_REMOVED}),
        (reply, gw_listening(b)))
  base = gw_result(gw_load(b, 2, held=1), 60)
  rows = base.get("targets", {})
  check("the control: steady load, every connection answered",
        len(rows) == 2 and all(r["failed"] == 0 and r["counts"].get("ok", 0)
                               > 0 and [h["end"] for h in r["held"]] ==
                               ["ok"] for r in rows.values()),
        {t: (r["counts"], r["fails"], r["held"]) for t, r in rows.items()}
        or base)
  gw_restart_round(b, "clean restart", signal.SIGTERM, 3.0)
  gw_restart_round(b, "crash", signal.SIGKILL, 1.0)
  # f-l7 gone is fail closed (the listeners go with it), then served
  # again by the f-l7 started after.
  print("  f-l7 restarted")
  b.stop_l7()
  up = b.start_l7()
  served = gw_wait(b, {GW_PORT, GW_REMOVED})
  again = gw_one(b, GW_PORT)
  answered = bool(again) and all(v == ["ok"] for v in again.values())
  check("f-l7 restarted: the Gateway is served again",
        up and served and answered, (up, gw_listening(b), again))
  # Back to the bench's own policy for the scenarios after.
  use_policy(b, POLICY, "bundle")


# proxyrestart: `proxy to` HAProxy under load across fwd's restarts,
# TLS by name to its `tls` frontend and HTTP in the clear to its `web`
# one, both families.
PROXY_TLS_NAME = "www.proxied.example"
PROXY_PLAIN_NAME = "www.plain.example"
PROXY_TARGETS = {
    "http": (PROXY_TLS_NAME, [f"{SERVER4}:443", f"[{SERVER6}]:443"]),
    "plain": (PROXY_PLAIN_NAME, [f"{SERVER4}:80", f"[{SERVER6}]:80"]),
}
# What f-l7's counters say of a round.
PROXY_COUNTERS = ("term_accepted", "term_proxied", "term_connect_failed",
                  "term_reset", "term_deadline", "term_unverified",
                  "term_held", "term_hold_expired", "term_drained")


def proxy_load(b, seconds, held=0):
  """gw_load.py from the client to HAProxy by `proxy to`, a process for
  TLS and one for HTTP in the clear: {protocol: process}."""
  procs = {}
  for proto, (name, targets) in PROXY_TARGETS.items():
    procs[proto] = b.client.popen(
        [sys.executable, GW_LOAD, str(seconds), name] + targets +
        ["--held", str(held), "--threads", "2", "--protocol", proto],
        stdout=subprocess.PIPE, text=True)
  return procs


def proxy_results(procs, timeout):
  """Every target's row, of both processes."""
  rows = {}
  for proc in procs.values():
    rows.update(gw_result(proc, timeout).get("targets", {}))
  return rows


def handoffs(b):
  """How many handoffs f-l7's log says it took."""
  return b.l7_text().count("handoff taken")


def proxy_restart_round(b, label, sig, gap, strict=True, around=True,
                        relayed=True, restart=None):
  """`proxy to` load across a restart of fwd by `sig`: the rows, and
  what f-l7 counted. `strict`: nothing may fail (else the numbers are
  said and only being served again is checked); `around`: no
  connection may reach the server around HAProxy, `relayed`: the
  connections held open carry bytes throughout (else each is said).
  `restart`, where given, is the restart instead: it returns whether
  the last fwd it started runs, and f-l7's handoff count before that
  one."""
  if restart is None:
    print(f"  {label}: fwd stopped by {signal.Signals(sig).name}, started "
          f"again {gap} s later, under load")
  else:
    print(f"  {label}, under load")
  n_srv = len(b.server_records())
  load = proxy_load(b, 15 + gap, held=2)
  time.sleep(3)
  before = b.counters()
  taken = handoffs(b)
  t_stop = time.time()
  if restart is None:
    up = b.restart_fwd(sig, gap)
  else:
    up, taken = restart()
  t_up = time.time()
  deadline = time.monotonic() + 15
  while handoffs(b) == taken and time.monotonic() < deadline:
    time.sleep(0.05)
  t_taken = time.time()
  rows = proxy_results(load, 60 + gap)
  after = b.counters()
  print(f"    fwd down {t_up - t_stop:.2f} s, f-l7 handed off again "
        f"{t_taken - t_stop:.2f} s after the stop")
  for target, r in rows.items():
    gapped = ""
    if r["first_fail"] is not None:
      gapped = (f", failures from {r['first_fail'] - t_stop:+.2f} s to "
                f"{r['last_fail'] - t_stop:+.2f} s after the stop")
    print(f"    {target}: {r['counts']}, longest ok {r['max_ok_s']} s"
          f"{gapped}; held {[h['end'] for h in r['held']]}")
  grew = {k: after.get(k, 0) - before.get(k, 0) for k in PROXY_COUNTERS
          if k in after}
  print(f"    f-l7: {grew}")
  # The server sees HAProxy (the DMZ server's address) and never a
  # client: one that reached it straight went around the proxy.
  recs = [x for x in b.server_records()[n_srv:]
          if x.get("sni") == PROXY_TLS_NAME]
  straight = [x for x in recs if x.get("peer") != DMZ_SERVER]
  fam = {"v4": sum(1 for x in straight if ":" not in str(x.get("peer"))),
         "v6": sum(1 for x in straight if ":" in str(x.get("peer")))}
  print(f"    the server: {len(recs)} by HAProxy's TLS frontend, "
        f"{len(straight)} of them from a client straight {fam}")
  if around:
    check(f"{label}: not one connection went around the proxy", recs and
          not straight, straight[:5])
  check(f"{label}: fwd started again and f-l7 took its handoff",
        up and handoffs(b) > taken, (up, b.fwd_text()[-1500:]))
  failed = {t: (r["counts"], r["fails"]) for t, r in rows.items()
            if r["failed"] or not r["counts"].get("ok")}
  held = {t: r["held"] for t, r in rows.items()
          if [h["end"] for h in r["held"]] != ["ok", "ok"]}
  if strict:
    check(f"{label}: not one `proxy to` connection failed, TLS and "
          "plain, either family", len(rows) == 4 and not failed,
          failed or rows)
  if relayed:
    check(f"{label}: the connections relayed carried bytes throughout",
          len(rows) == 4 and not held, held)
  again = proxy_results(proxy_load(b, 0.5), 30)
  check(f"{label}: served again after",
        len(again) == 4 and all(r["failed"] == 0 and r["counts"].get("ok")
                                for r in again.values()),
        {t: r["counts"] for t, r in again.items()})
  return rows, grew


def proxy_double_restart(b, point, how, gap):
  """fwd A killed, fwd B started and dying at `point` of f-l7's handoff
  (`--testing-die-at`, by `how`: kill or exit), fwd C started `gap` s
  after B went: whether C runs, and f-l7's handoff count before C."""
  b.fwd.send_signal(signal.SIGKILL)
  b.fwd.wait(timeout=10)
  argv = b.fwd_argv
  b.fwd_argv = (argv[:-1] + ["--testing-die-at", point,
                             "--testing-die-by", how] + argv[-1:])
  start = len(b.fwd_text())
  try:
    b.run_fwd()
    try:
      rc = b.fwd.wait(timeout=20)
    except subprocess.TimeoutExpired:
      rc = None
  finally:
    b.fwd_argv = argv
  said = b.fwd_text()[start:]
  died = (f"at f-l7's fault point {point}" in said and
          rc == (-signal.SIGKILL if how == "kill" else 0))
  check(f"fwd B died at {point} ({how})", died, (rc, said[-1500:]))
  if rc is None:
    b.fwd.kill()
    b.fwd.wait()
  time.sleep(gap)
  taken = handoffs(b)
  return b.run_fwd(), taken


def proxy_double_rounds(b):
  """`proxy to` across a second fwd that dies in the middle of its
  handoff: f-l7 holds, with the link of the fwd before where the second
  one's never came, and the third one's handoff serves what queued.
  Each point, each way of dying: not one connection fails or goes
  around the proxy."""
  for point in ("accept", "handoff", "proxy_hold"):
    for how in ("kill", "exit"):
      proxy_restart_round(
          b, f"double restart: B dies at {point} ({how})", signal.SIGKILL,
          1.0, restart=lambda p=point, h=how: proxy_double_restart(
              b, p, h, 1.0))
  # Past the bound: B goes after its handoff and before its link, and
  # no fwd comes for longer than f-l7 holds. What waited is reset, and
  # it is as before the hold.
  check("f-l7 restarted holding for 1.5 s at most",
        b.start_l7("--proxy-hold-ms", "1500"), b.l7_text()[-2000:])
  start = len(b.l7_text())
  _, grew = proxy_restart_round(
      b, "double restart: B dies at handoff (kill), C past the hold",
      signal.SIGKILL, 4.0, strict=False,
      restart=lambda: proxy_double_restart(b, "handoff", "kill", 4.0))
  said = b.l7_text()[start:]
  check("double restart past the hold: f-l7 let the link go and reset "
        "what waited", "no fwd handed off within 1 s" in said and
        grew.get("term_held", 0) >= grew.get("term_hold_expired", 0),
        (grew, said[-1500:]))
  check("f-l7 back to holding for the default bound", b.start_l7(),
        b.l7_text()[-2000:])


def proxy_mixed(b, bundle):
  """An fwd and an f-l7 of different versions (`--fwd-old`, `--f-l7-old`,
  binaries from before the hold): each goes on as it did, holding
  nothing, and serves again after the restart."""
  if b.args.f_l7_old:
    print("  this fwd, an f-l7 from before the hold")
    new_l7 = b.args.f_l7
    b.args.f_l7 = b.args.f_l7_old
    try:
      check("the old f-l7 takes the handoff", b.start_l7(),
            b.l7_text()[-2000:])
      check("fwd hands it nothing to hold (its hello says nothing of it)",
            proxy_status(b).get("held_by_l7") is False, proxy_status(b))
      for label, sig, gap in (("old f-l7, clean restart", signal.SIGTERM,
                               3.0),
                              ("old f-l7, crash", signal.SIGKILL, 1.0)):
        proxy_restart_round(b, label, sig, gap, strict=False)
    finally:
      b.args.f_l7 = new_l7
    check("this f-l7 back", b.start_l7(), b.l7_text()[-2000:])
  if b.args.fwd_old:
    print("  an fwd from before the hold, this f-l7")
    new_fwd = b.args.fwd
    b.args.fwd = b.args.fwd_old
    try:
      check("the old fwd loads the proxy policy",
            b.start_fwd(bundle, extra="on_stop: keep\n"),
            b.fwd_text()[-2000:])
      check("this f-l7 takes its handoff", b.start_l7(),
            b.l7_text()[-2000:])
      held = []
      for label, sig, gap in (("old fwd, clean restart", signal.SIGTERM,
                               3.0),
                              ("old fwd, crash", signal.SIGKILL, 1.0)):
        # An fwd from before takes `proxy to`'s routes out as it exits
        # cleanly: a new connection goes around the proxy, and a relayed
        # one's segments past f-l7 to the server, which may reset it.
        # Said, not failed.
        _, grew = proxy_restart_round(b, label, sig, gap, strict=False,
                                      around=False, relayed=False)
        held.append(grew.get("term_held", 0))
      check("this f-l7 held nothing for the old fwd", held == [0, 0], held)
    finally:
      b.args.fwd = new_fwd
    check("this fwd back", b.start_fwd(bundle, extra="on_stop: keep\n"),
          b.fwd_text()[-2000:])
    check("and f-l7 takes its handoff", b.start_l7(), b.l7_text()[-2000:])


def scenario_proxyrestart(b):
  """`proxy to` across restarts of fwd, under load."""
  print("proxyrestart: proxy to HAProxy under load across fwd restarts")
  log = start_haproxy(b)
  if log is None:
    return
  b.server.run("ip route replace 10.0.0.0/16 via 203.0.113.1")
  bundle = b.compile(PROXY_POLICY, "proxyrestart")
  check("fwd loads the proxy policy, on_stop: keep",
        b.start_fwd(bundle, extra="on_stop: keep\n"), b.fwd_text()[-2000:])
  check("f-l7 takes it", b.start_l7(), b.l7_text()[-2000:])
  rows = proxy_results(proxy_load(b, 2, held=1), 60)
  check("the control: steady load, every connection answered",
        len(rows) == 4 and all(
            r["failed"] == 0 and r["counts"].get("ok", 0) > 0 and
            [h["end"] for h in r["held"]] == ["ok"] for r in rows.values()),
        {t: (r["counts"], r["fails"], r["held"]) for t, r in rows.items()})
  check("fwd says f-l7 holds the proxy listeners across its restart",
        proxy_status(b).get("held_by_l7") is True, proxy_status(b))
  # A reload swaps the sk_lookup program inside the link f-l7 holds: no
  # new link to hand, and the restarts below hold through it.
  sent = b.fwd_text().count("handed the sk_lookup link")
  shutil.copytree(bundle, os.path.join(b.work, "fdroot", "proxyrestart2"))
  try:
    r = b.control(28, json.dumps({"version": "proxyrestart2"}).encode(),
                  timeout_ms=30000)
  except Exception as exc:  # noqa: BLE001 - no answer is a result
    r = {"error": repr(exc)}
  time.sleep(1.0)
  rows = proxy_results(proxy_load(b, 0.5), 30)
  check("a reload: the program swapped in the same link, still served",
        "error" not in r and proxy_status(b).get("sk_lookup") is True and
        b.fwd_text().count("handed the sk_lookup link") == sent and
        len(rows) == 4 and all(x["failed"] == 0 for x in rows.values()),
        (r, proxy_status(b), {t: x["counts"] for t, x in rows.items()}))
  proxy_restart_round(b, "clean restart", signal.SIGTERM, 3.0)
  proxy_restart_round(b, "crash", signal.SIGKILL, 1.0)
  proxy_double_rounds(b)
  # The bound: an fwd away for longer than f-l7 holds. What waited is
  # reset, and then it is as before the hold.
  check("f-l7 restarted holding for 1.5 s at most",
        b.start_l7("--proxy-hold-ms", "1500"), b.l7_text()[-2000:])
  _, grew = proxy_restart_round(b, "away past the hold", signal.SIGTERM,
                                4.0, strict=False)
  check("away past the hold: f-l7 let the listeners go and reset what "
        "waited", "no fwd handed off within 1 s" in b.l7_text() and
        grew.get("term_held", 0) >= grew.get("term_hold_expired", 0), grew)
  check("f-l7 back to holding for the default bound", b.start_l7(),
        b.l7_text()[-2000:])
  # `on_stop: detach`, the appliance's default: the datapath and the
  # routes come off as fwd exits, and the box forwards neither family
  # until the next fwd is armed. What failed, and the connections
  # relayed, are said.
  check("fwd loads the proxy policy, on_stop: detach",
        b.start_fwd(bundle, extra="on_stop: detach\n"),
        b.fwd_text()[-2000:])
  check("f-l7 takes it", b.start_l7(), b.l7_text()[-2000:])
  proxy_restart_round(b, "detach, clean restart", signal.SIGTERM, 3.0,
                      strict=False, relayed=False)
  # The load above is sequential, and the connection f-l7 holds across
  # the gap holds it up, so it opens none while fwd is away: in 0.18.0
  # to 0.18.3, which held nothing, 90 to 96 IPv6 connections a round
  # went around HAProxy, and since then none could. So a new one, made
  # while fwd is away: it reaches no server, in either family. Until fwd
  # lowered IPv6 forwarding with ip_forward the IPv6 ones connected.
  b.fwd.send_signal(signal.SIGTERM)
  b.fwd.wait(timeout=10)
  time.sleep(0.5)
  away = {}
  for host in (SERVER4, SERVER6):
    for port in (443, 80):
      r = b.client.run(f"timeout 2 bash -c 'exec 3<>/dev/tcp/{host}/{port}'"
                       " && echo yes || echo no")
      away[f"{host}:{port}"] = r.stdout.strip().endswith("yes")
  print(f"    fwd away (detach), a new connection connected: {away}")
  check("detach, fwd away: a new connection to a proxied port connects to "
        "nothing, IPv4 or IPv6", not any(away.values()), away)
  check("fwd started again", b.run_fwd(), b.fwd_text()[-2000:])
  check("fwd back on on_stop: keep",
        b.start_fwd(bundle, extra="on_stop: keep\n"), b.fwd_text()[-2000:])
  check("and f-l7 takes its handoff", b.start_l7(), b.l7_text()[-2000:])
  proxy_mixed(b, bundle)
  b.server.run("ip route del 10.0.0.0/16")
  # Back to the bench's own policy for the scenarios after.
  use_policy(b, POLICY, "bundle")


# detach6: a listener on the client the box's policy drops from the WAN.
DETACH6_PORT = 9999
DETACH6_LISTENER = (
    "import socket,sys\n"
    "s=socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else "
    "socket.AF_INET)\n"
    "s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
    "s.bind((sys.argv[1],int(sys.argv[2]))); s.listen(64)\n"
    "while True:\n  c,_=s.accept(); c.close()\n")
DETACH6_TARGETS = ("10.0.0.2", "fd00:a::2")
# A port of the box's that f does not own, with IPv6 forwarding off on
# it: what a stop and a start must leave as they found it.
DETACH6_DUMMY = "v6keep0"
SAVED_V6 = "/run/f/ipv6-forwarding"


def detach6_reach(b):
  """Per client address: whether the server connects to it, within
  two seconds, on DETACH6_PORT."""
  out = {}
  for addr in DETACH6_TARGETS:
    r = b.server.run(f"timeout 2 bash -c 'exec 3<>/dev/tcp/{addr}/"
                     f"{DETACH6_PORT}' && echo yes || echo no")
    out[addr] = r.stdout.strip().endswith("yes")
  return out


def detach6_knobs():
  """The box's forwarding sysctls: ip_forward, IPv6's `all` and
  `default`, and every interface's own IPv6 `forwarding`."""
  def read(path):
    with open(f"/proc/sys/{path}", encoding="ascii") as f:
      return f.read().strip()
  conf = "net/ipv6/conf"
  return {"ip_forward": read("net/ipv4/ip_forward"),
          "all": read(f"{conf}/all/forwarding"),
          "default": read(f"{conf}/default/forwarding"),
          "ifaces": {i: read(f"{conf}/{i}/forwarding")
                     for i in sorted(os.listdir(f"/proc/sys/{conf}"))
                     if i not in ("all", "default")}}


def scenario_detach6(b):
  """`on_stop: detach` stops IPv6 forwarding with IPv4's: a flow the
  policy drops is not forwarded while fwd is away, and the next fwd
  puts every IPv6 forwarding knob back as it found it."""
  print("detach6: a flow the policy drops, while fwd is stopped "
        "(on_stop: detach)")
  b.server.run("ip route replace 10.0.0.0/16 via 203.0.113.1")
  sh(f"ip link add {DETACH6_DUMMY} type dummy", check_rc=True)
  with open(f"/proc/sys/net/ipv6/conf/{DETACH6_DUMMY}/forwarding", "w",
            encoding="ascii") as f:
    f.write("0\n")
  listeners = [b.client.popen([sys.executable, "-c", DETACH6_LISTENER, a,
                               str(DETACH6_PORT)])
               for a in DETACH6_TARGETS]
  try:
    time.sleep(0.5)
    check("fwd loads the bench's policy, on_stop: detach (the default)",
          b.start_fwd(b.compile(POLICY, "bundle")), b.fwd_text()[-2000:])
    before = detach6_knobs()
    print(f"    fwd running: {before}")
    reach = detach6_reach(b)
    check("fwd running: the server reaches neither client address",
          not any(reach.values()), reach)
    b.fwd.send_signal(signal.SIGTERM)
    b.fwd.wait(timeout=10)
    time.sleep(0.5)
    stopped = detach6_knobs()
    reach = detach6_reach(b)
    print(f"    fwd stopped: {stopped}, reached {reach}")
    check("fwd stopped (detach): the server reaches neither address, "
          "IPv4 or IPv6", not any(reach.values()), reach)
    check("fwd stopped: ip_forward and IPv6's all.forwarding are 0",
          stopped["ip_forward"] == "0" and stopped["all"] == "0", stopped)
    check("fwd stopped: IPv6 default and every interface's forwarding as "
          "they were", stopped["default"] == before["default"] and
          stopped["ifaces"] == before["ifaces"],
          (before, stopped))
    check("fwd stopped: what IPv6's all.forwarding was is kept",
          os.path.exists(SAVED_V6) and
          open(SAVED_V6, encoding="ascii").read().strip() == before["all"],
          before["all"])
    check("fwd started again", b.run_fwd(), b.fwd_text()[-2000:])
    again = detach6_knobs()
    print(f"    fwd started again: {again}")
    check("fwd started again: every forwarding knob as before the stop",
          again == before and not os.path.exists(SAVED_V6),
          (before, again))
    reach = detach6_reach(b)
    check("fwd started again: the server reaches neither address",
          not any(reach.values()), reach)
    # A kill runs no stop: the programs stay attached and filtering,
    # and every knob stays where it was (fd.service's ExecStopPost
    # lowers ip_forward after it; nothing here runs one).
    b.fwd.send_signal(signal.SIGKILL)
    b.fwd.wait(timeout=10)
    time.sleep(0.5)
    killed = detach6_knobs()
    reach = detach6_reach(b)
    print(f"    fwd killed: {killed}, reached {reach}")
    check("fwd killed: the programs it left still drop it, both families",
          not any(reach.values()), reach)
    check("fwd killed: no knob moved", killed == before, (before, killed))
    check("fwd started again after the kill", b.run_fwd(),
          b.fwd_text()[-2000:])
    check("and every forwarding knob is as before",
          detach6_knobs() == before, detach6_knobs())
  finally:
    for p in listeners:
      p.kill()
      p.wait()
    sh(f"ip link del {DETACH6_DUMMY}")
    b.server.run("ip route del 10.0.0.0/16")
  use_policy(b, POLICY, "bundle")

# detach6conf: the configuration's IPv6 forwarding changed while fwd is
# stopped. Both zones' `ipv6` stance is the one given; `off` makes
# `all.forwarding` 0 in the configuration, `ra` makes it 1.
DETACH6_MODEL = """\
zones:
  lan:
    ipv6: {stance}
  wan:
    ipv6: {stance}
interfaces:
  lan0:
    mac: "{lan0}"
    address: 10.0.0.1/24
    zone: lan{lan6}
  wan0:
    mac: "{wan0}"
    address: 203.0.113.1/24
    zone: wan{wan6}
"""
# What `ra` needs besides: each port's IPv6 prefix, and a dhcp service
# in each zone, whose daemon sends the advertisements.
DETACH6_RA = """\
services:
  dhcp:
    - zone: lan
      range: 10.0.0.100-10.0.0.200
    - zone: wan
      range: 203.0.113.100-203.0.113.200
"""


def detach6_apply(b, stance):
  """`f-sysconf apply` of DETACH6_MODEL with `stance`: every artifact in
  the work directory, the live push into this namespace's sysctls, fwd's
  kept value where fwd keeps it. Its exit status and output."""
  work = os.path.join(b.work, "sysconf")
  os.makedirs(work, exist_ok=True)
  macs = {i: json.loads(sh(f"ip -j link show {i}").stdout)[0]["address"]
          for i in ("lan0", "wan0")}
  ra = stance == "ra"
  model = os.path.join(work, "system.yaml")
  with open(model, "w", encoding="utf-8") as f:
    f.write(DETACH6_MODEL.format(
        stance=stance,
        lan6="\n    address6: fd00:a::1/64" if ra else "",
        wan6="\n    address6: fd00:b::1/64" if ra else "", **macs))
    if ra:
      f.write(DETACH6_RA)
  # dnsmasq's own check of its configuration: there is no dnsmasq here,
  # and the IPv6 stance is applied before it.
  r = sh([b.args.f_sysconf, "-c", model,
          "--ipv6-sysctl", os.path.join(work, "10-f-ipv6.conf"),
          "--sysctl-dir", work,
          "--networkd-dir", os.path.join(work, "networkd"),
          "--journald-dropin", os.path.join(work, "journald.conf"),
          "--dnsmasq-conf", os.path.join(work, "dnsmasq.conf"),
          "--dnsmasq-bin", shutil.which("true"),
          "--chrony-conf", os.path.join(work, "chrony.conf"),
          "--features", os.path.join(work, "features.yaml"),
          "--proc-sys", "/proc/sys", "--fwd-ipv6-saved", SAVED_V6,
          "apply", "--force"])
  return r.returncode, r.stdout + r.stderr


def detach6_put_back(knobs):
  """Every IPv6 forwarding knob as `knobs` (detach6_knobs) has it:
  `all` first, which the kernel copies into the others."""
  conf = "/proc/sys/net/ipv6/conf"
  values = [("all", knobs["all"]), ("default", knobs["default"])]
  values += sorted(knobs["ifaces"].items())
  for entry, value in values:
    try:
      with open(f"{conf}/{entry}/forwarding", "w", encoding="ascii") as f:
        f.write(value + "\n")
    except OSError:
      pass


def scenario_detach6conf(b):
  """The zones' IPv6 stance changed and `f-sysconf apply` run while fwd
  is stopped with `on_stop: detach`: the configuration's
  `all.forwarding` is what fwd's next start leaves, a 0 not raised to
  the value fwd kept, and a 1 not forwarding IPv6 before fwd filters."""
  print("detach6conf: the configuration's IPv6 forwarding changed while "
        "fwd is stopped (on_stop: detach)")
  b.server.run("ip route replace 10.0.0.0/16 via 203.0.113.1")
  listeners = [b.client.popen([sys.executable, "-c", DETACH6_LISTENER, a,
                               str(DETACH6_PORT)])
               for a in DETACH6_TARGETS]
  before = detach6_knobs()
  try:
    time.sleep(0.5)
    check("fwd loads the bench's policy, on_stop: detach (the default)",
          b.start_fwd(b.compile(POLICY, "bundle")), b.fwd_text()[-2000:])
    check("fwd running: IPv6's all.forwarding is 1",
          detach6_knobs()["all"] == "1", detach6_knobs())
    # ipv6: off, applied while fwd is away.
    b.fwd.send_signal(signal.SIGTERM)
    b.fwd.wait(timeout=10)
    check("fwd stopped: all.forwarding 0, and the 1 kept",
          detach6_knobs()["all"] == "0" and os.path.exists(SAVED_V6),
          detach6_knobs())
    rc, out = detach6_apply(b, "off")
    print("    " + "\n    ".join(out.strip().splitlines()[-6:]))
    check("f-sysconf apply (ipv6: off) while fwd is stopped", rc == 0, out)
    check("and what fwd keeps is the configuration's 0, not the 1",
          os.path.exists(SAVED_V6) and
          open(SAVED_V6, encoding="ascii").read().strip() == "0" and
          detach6_knobs()["all"] == "0", detach6_knobs())
    log_at = len(b.fwd_text())
    check("fwd started again", b.run_fwd(), b.fwd_text()[-2000:])
    knobs = detach6_knobs()
    print(f"    fwd started again: {knobs}")
    check("fwd started again: all.forwarding stays at the configuration's "
          "0", knobs["all"] == "0" and
          "all.forwarding 0 -> 1" not in b.fwd_text()[log_at:],
          (knobs, b.fwd_text()[log_at:][-1000:]))
    # ipv6: ra, applied while fwd is away: kept for fwd, not forwarded.
    rc, out = detach6_apply(b, "ra")
    check("f-sysconf apply (ipv6: ra) while fwd runs: all.forwarding 1",
          rc == 0 and detach6_knobs()["all"] == "1", (rc, out))
    b.fwd.send_signal(signal.SIGTERM)
    b.fwd.wait(timeout=10)
    rc, out = detach6_apply(b, "off")
    rc2, out2 = detach6_apply(b, "ra")
    print("    " + "\n    ".join(out2.strip().splitlines()[-6:]))
    time.sleep(0.5)
    reach = detach6_reach(b)
    knobs = detach6_knobs()
    print(f"    fwd stopped, ipv6: off then ra applied: {knobs}, reached "
          f"{reach}")
    check("f-sysconf apply (ipv6: off, then ra) while fwd is stopped",
          rc == 0 and rc2 == 0, out + out2)
    check("fwd stopped, ra applied: all.forwarding 0, the 1 kept for fwd",
          knobs["all"] == "0" and os.path.exists(SAVED_V6) and
          open(SAVED_V6, encoding="ascii").read().strip() == "1",
          knobs)
    check("fwd stopped, ra applied: the server reaches neither address, "
          "IPv4 or IPv6", not any(reach.values()), reach)
    check("fwd started again", b.run_fwd(), b.fwd_text()[-2000:])
    knobs = detach6_knobs()
    reach = detach6_reach(b)
    print(f"    fwd started again: {knobs}, reached {reach}")
    check("fwd started again: all.forwarding the configuration's 1, the "
          "kept value gone", knobs["all"] == "1" and
          not os.path.exists(SAVED_V6), knobs)
    check("fwd started again: the server reaches neither address",
          not any(reach.values()), reach)
  finally:
    for p in listeners:
      p.kill()
      p.wait()
    b.server.run("ip route del 10.0.0.0/16")
    if b.fwd is None or b.fwd.poll() is not None:
      b.run_fwd()
    detach6_put_back(before)
    check("every IPv6 forwarding knob put back as the bench had it",
          detach6_knobs() == before, (before, detach6_knobs()))
  use_policy(b, POLICY, "bundle")


# gwflood: a Gateway listener to gw_flood.py's backend in the DMZ.
GW_FLOOD = os.path.join(HERE, "l7", "gw_flood.py")
GW_FLOOD_PORT = 30450
GW_FLOOD_BACKEND = 9443
# The longest a held connection's eight bytes may take there and back
# while the flood runs: at 8,000 a second the bench's worst was 98 ms.
GW_FLOOD_HELD_MAX_MS = 500


def gw_flood_doc():
  """One listener, GW_FLOOD_PORT, its name to gw_flood.py's backend."""
  eps = [{"address": DMZ_SERVER, "port": GW_FLOOD_BACKEND},
         {"address": DMZ6_SERVER, "port": GW_FLOOD_BACKEND}]
  return {"v": 1, "listeners": [
      {"port": GW_FLOOD_PORT, "name": f"gw/gw:{GW_FLOOD_PORT}", "routes": [
          {"route": "gw/flood", "host": GW_NAME,
           "backends": [{"weight": 1, "endpoints": eps}]}]}]}


def gw_flood_round(b, rate, seconds):
  """gw_flood.py from the client at `rate` new connections a second
  for `seconds`, two held connections a family beside them: its JSON
  and what f-l7's counters grew by."""
  before = b.counters()
  proc = b.client.popen(
      [sys.executable, GW_FLOOD, "run", str(seconds), GW_NAME] +
      gw_targets(GW_FLOOD_PORT) +
      ["--rate", str(rate), "--held", "2", "--procs", "4",
       "--sources", ",".join(["10.0.0.2"] + FLOOD_SOURCES)],
      stdout=subprocess.PIPE, text=True)
  try:
    out, _ = proc.communicate(timeout=seconds + 120)
    res = json.loads(out.strip().splitlines()[-1])
  except (ValueError, IndexError, subprocess.TimeoutExpired) as exc:
    proc.kill()
    res = {"error": str(exc), "flood": {}, "held": []}
  after = b.counters()
  grew = {k: after.get(k, 0) - before.get(k, 0)
          for k in sorted(after) if isinstance(after.get(k), int) and
          after.get(k, 0) != before.get(k, 0)}
  fl = res.get("flood", {})
  print(f"    {rate}/s for {seconds} s: {fl.get('counts')}, "
        f"{fl.get('ok_per_s')} ok/s, connect {fl.get('connect_ms')}, "
        f"whole {fl.get('whole_ms')}")
  for h in res.get("held", []):
    print(f"      held {h['target']}: {h['end']}, bytes {h['rtt_ms']}, "
          f"{h['over_1s']} waited 1 s or more")
  print(f"      f-l7: {grew}")
  return res, grew


def scenario_gwflood(b):
  """Held Gateway connections beside a flood of new ones."""
  print("gwflood: held Gateway connections beside a connection flood")
  bundle = b.compile(GWAPI_POLICY, "gwapi")
  check("fwd loads the box's policy", b.start_fwd(bundle),
        b.fwd_text()[-2000:])
  check("f-l7 takes it", b.start_l7(log_level="info"), b.l7_text()[-2000:])
  backend = b.dmz.popen([sys.executable, GW_FLOOD, "serve",
                         str(GW_FLOOD_BACKEND)],
                        stdout=subprocess.PIPE, text=True)
  backend.stdout.readline()
  try:
    try:
      reply = b.control(38, json.dumps(
          {"gateway": gw_flood_doc(), "digest": "flood"}).encode())
    except Exception as exc:  # noqa: BLE001
      reply = {"error": str(exc)}
    check("fwd takes the route and f-l7 listens",
          "error" not in reply and gw_wait(b, {GW_FLOOD_PORT}),
          (reply, gw_listening(b)))
    for rate in b.args.flood_rates:
      res, grew = gw_flood_round(b, rate, b.args.flood_seconds)
      fl = res.get("flood") or {}
      held = res.get("held") or []
      attempted = fl.get("attempted", 0)
      ok = (fl.get("counts") or {}).get("ok", 0)
      check(f"{rate}/s: the flood was served (99% answered)",
            attempted > 0 and ok >= 0.99 * attempted,
            (fl.get("counts"), grew))
      # The bound: a held connection's bytes wait for no new one. f-l7
      # relays them on the thread that accepts and routes the flood, so
      # a stall there is a stall here.
      worst = max(((h.get("rtt_ms") or {}).get("max", 1e9) for h in held),
                  default=1e9)
      check(f"{rate}/s: every held connection carried its bytes, none "
            f"waiting {GW_FLOOD_HELD_MAX_MS} ms or more",
            len(held) == 4 and all(h["end"] == "ok" for h in held) and
            worst < GW_FLOOD_HELD_MAX_MS, (held, grew))
  finally:
    backend.kill()
    backend.wait()
  use_policy(b, POLICY, "bundle")


def kind_backend_code(cert, key):
  """kind_gateway.py's backend (its SERVER), on GW_FLOOD_BACKEND, its
  certificate and key at `cert` and `key`."""
  import ast  # pylint: disable=import-outside-toplevel
  path = os.path.join(HERE, "..", "e2e", "kind_gateway.py")
  with open(path, encoding="utf-8") as f:
    tree = ast.parse(f.read())
  code = next(n.value.value for n in tree.body
              if isinstance(n, ast.Assign) and
              getattr(n.targets[0], "id", "") == "SERVER")
  return (code.replace("/tls/tls.crt", cert).replace("/tls/tls.key", key)
          .replace("8443", str(GW_FLOOD_BACKEND)))


def scenario_gwflood_kind(b):
  """kind_gateway.py's G11 peers in the bench: its threaded TLS echo
  backend and gw_load.py unpaced, held connections beside."""
  print("gwflood_kind: kind's backend and unpaced gw_load.py")
  bundle = b.compile(GWAPI_POLICY, "gwapi")
  check("fwd loads the box's policy", b.start_fwd(bundle),
        b.fwd_text()[-2000:])
  check("f-l7 takes it", b.start_l7(log_level="info"), b.l7_text()[-2000:])
  code = kind_backend_code(os.path.join(b.work, "cert.pem"),
                           os.path.join(b.work, "key.pem"))
  env = dict(os.environ, NAME="one")
  backend = b.dmz.popen([sys.executable, "-c", code], env=env)
  time.sleep(1.0)
  try:
    b.control(38, json.dumps(
        {"gateway": gw_flood_doc(), "digest": "flood"}).encode())
    check("f-l7 listens", gw_wait(b, {GW_FLOOD_PORT}), gw_listening(b))
    for threads in b.args.kind_threads:
      before = b.counters()
      proc = b.client.popen(
          [sys.executable, GW_LOAD, str(b.args.flood_seconds), GW_NAME] +
          gw_targets(GW_FLOOD_PORT) +
          ["--threads", str(threads), "--held", "2", "--protocol", "echo"],
          stdout=subprocess.PIPE, text=True)
      res = gw_result(proc, b.args.flood_seconds + 200)
      after = b.counters()
      grew = {k: after.get(k, 0) - before.get(k, 0)
              for k in sorted(after) if isinstance(after.get(k), int) and
              after.get(k, 0) != before.get(k, 0)}
      n = sum(sum(r["counts"].values()) for r in res["targets"].values())
      print(f"    {threads} thread(s) a family: "
            f"{n / b.args.flood_seconds:.0f} conn/s")
      for t, r in res["targets"].items():
        print(f"      {t}: {r['counts']}, longest ok {r['max_ok_s']} s, "
              f"held {r['held']}")
      print(f"      f-l7: {grew}")
  finally:
    backend.kill()
    backend.wait()
  use_policy(b, POLICY, "bundle")


SCENARIOS = {
    "sni": scenario_sni,
    "http": scenario_http,
    "status": scenario_status,
    "shapes": scenario_shapes,
    "compare": scenario_compare,
    "ipv6": scenario_ipv6,
    "tracker": scenario_tracker,
    "loss": scenario_loss,
    "attack": scenario_attack,
    "fastopen": scenario_fastopen,
    "failmode": scenario_failmode,
    "bypass": scenario_bypass,
    "caps": scenario_caps,
    "tobox": scenario_tobox,
    "multiwan": scenario_multiwan,
    "linkguard": scenario_linkguard,
    "portfwd": scenario_portfwd,
    "hairpin": scenario_hairpin,
    "ipv6route": scenario_ipv6route,
    "kernelfwd": scenario_kernelfwd,
    "synflood": scenario_synflood,
    "capflood": scenario_capflood,
    "restart": scenario_restart,
    "tables": scenario_tables,
    "records": scenario_records,
    "quic": scenario_quic,
    "dnsobs": scenario_dnsobs,
    "boxdns": scenario_boxdns,
    "proxy": scenario_proxy,
    "proxymasq": scenario_proxymasq,
    "transparent": scenario_transparent,
    "proxies": scenario_proxies,
    "reload": scenario_reload,
    "decided": scenario_decided,
    "natmove": scenario_natmove,
    "churn": scenario_churn,
    "orphan": scenario_orphan,
    "gwapi": scenario_gwapi,
    "proxyrestart": scenario_proxyrestart,
    "detach6": scenario_detach6,
    "detach6conf": scenario_detach6conf,
    "gwflood": scenario_gwflood,
}
EXTRA = {"debug": scenario_debug, "gwflood_kind": scenario_gwflood_kind}


def main():
  """Isolates itself, then runs the scenarios."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--fwd", default=os.path.join(HERE, "../../build/fwd"))
  ap.add_argument("--f-l7", dest="f_l7",
                  default=os.path.join(HERE, "../../build/f-l7"))
  ap.add_argument("--fwl-root", default=os.path.join(HERE, "../../fwl"))
  ap.add_argument("--f-sysconf", dest="f_sysconf",
                  default=os.path.join(HERE, "../../build/f-sysconf"))
  ap.add_argument("--fwd-old", default=None,
                  help="proxyrestart: an fwd from before `proxy to` held "
                  "across its restart, run against this f-l7")
  ap.add_argument("--f-l7-old", dest="f_l7_old", default=None,
                  help="proxyrestart: an f-l7 from before it, run against "
                  "this fwd")
  ap.add_argument("--only", nargs="*", default=None)
  ap.add_argument("--quic-python", default=sys.executable,
                  help="a Python with aioquic, for the quic scenario's "
                  "HTTP/3 server and client (python3-aioquic)")
  ap.add_argument("--haproxy-rootfs",
                  default=os.environ.get("F_HAPROXY_ROOTFS"),
                  help="a root file system with Debian's haproxy in it "
                  "(docker export of a debian:trixie container with it "
                  "installed), for the proxy scenario; else it is "
                  "skipped")
  ap.add_argument("--squid-rootfs",
                  default=os.environ.get("F_SQUID_ROOTFS"),
                  help="a root file system with Debian's squid in it, for "
                  "the squid scenario; else it is skipped")
  ap.add_argument("--envoy-rootfs",
                  default=os.environ.get("F_ENVOY_ROOTFS"),
                  help="a root file system with Envoy in it "
                  "(/usr/local/bin/envoy: docker export of the official "
                  "envoyproxy/envoy image), for the envoy scenario; else "
                  "it is skipped")
  ap.add_argument("--lan-generic", action="store_true",
                  help="make the LAN port refuse native XDP (fewer "
                  "receive queues than its peer's transmit queues), so "
                  "fwd runs its program there in generic XDP: what "
                  "`kernelfwd` checks then is f-l7's frames entering it "
                  "sealed")
  churn_args(ap)
  ap.add_argument("--flood-rates", type=lambda v: [int(x) for x in
                                                   v.split(",")],
                  default=[1000],
                  help="gwflood: the new connections a second of each "
                  "round, comma separated")
  ap.add_argument("--kind-threads", type=lambda v: [int(x) for x in
                                                    v.split(",")],
                  default=[3],
                  help="gwflood_kind: gw_load.py's threads a family, "
                  "comma separated rounds")
  ap.add_argument("--flood-seconds", type=float, default=10.0,
                  help="gwflood: how long each round floods")
  ap.add_argument("--keep", action="store_true",
                  help="keep the work directory (logs, captures)")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("SKIP: needs root (it runs in namespaces of its own)")
    return 77
  if os.environ.get("F_L7_ISOLATED") != "1":
    env = dict(os.environ, F_L7_ISOLATED="1")
    return subprocess.call(
        # A pid namespace too, killed with it: nothing the bench starts
        # outlives it, however it ends.
        ["unshare", "--net", "--mount", "--propagation", "private",
         "--pid", "--fork", "--kill-child", "--mount-proc", "--",
         sys.executable, "-u", os.path.abspath(__file__)] + sys.argv[1:],
        env=env)
  # Ns enters its namespaces with `nsenter -t <pid>`, which opens
  # /proc/<pid>/ns/net: only this pid namespace's own /proc makes that
  # path the holder's and not the host's process of the same number.
  if os.readlink("/proc/self") != str(os.getpid()):
    print("FAIL: /proc is not this pid namespace's (--mount-proc)")
    return 1
  for name in ("fwd", "f_l7", "fwl_root", "fwd_old", "f_l7_old",
               "f_sysconf"):
    if getattr(args, name):
      setattr(args, name, os.path.abspath(getattr(args, name)))
  b = Bench(args)
  try:
    b.up()
    bundle = b.compile(POLICY)
    check("fwd loads a policy with Layer 7 rules", b.start_fwd(bundle),
          b.fwd_text()[-2000:])
    check("f-l7, as nobody with no capability, is handed the park",
          b.start_l7(), b.l7_text()[-2000:])
    for name, fn in list(SCENARIOS.items()) + list(EXTRA.items()):
      if (args.only and name not in args.only) or (
          not args.only and name in EXTRA):
        continue
      fn(b)
    if args.keep:
      print(f"work directory: {b.work}")
  finally:
    b.down()
  print(f"{PASS} passed, {FAIL} failed")
  return 0 if FAIL == 0 else 1


if __name__ == "__main__":
  sys.exit(main())
