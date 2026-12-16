# 11. Names: `tls.sni` and `http.host`

A rule can decide a connection by the name its client asks for: the server name in a TLS ClientHello, on TCP or in QUIC (HTTP/3), or the `Host` of an HTTP request. `drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"` is a whole rule. The [specification](../FWL_V04_SPEC.md#layer-7-names-decided-once-per-flow-by-f-l7) has every detail; this page is the working shape and the limits you must know before you rely on it.

## How it works, in one paragraph

XDP never parses a ClientHello. For a connection a Layer 7 rule could apply to, the datapath lets the TCP handshake through, then holds the client's first data segments and copies them to a small daemon, **f-l7**. f-l7 reads the name, evaluates your rules once, and writes the verdict into the connection's conntrack entry. Allowed, it sends the held bytes on, in the client's own segments, and every later packet of the connection is plain forwarding at XDP speed. Denied, both ends get a RST. Nothing is decrypted and nothing is terminated: the handshake is the client's and the server's.

QUIC (HTTP/3) is read the same way, at a gateway's `@xdp` zones and in Kubernetes pods' `@tc_ingress`: the datapath holds a QUIC connection's first datagrams, the client's Initial packets, and f-l7 reads the ClientHello in them with the keys QUIC lets anyone derive from the packet itself (RFC 9001), decides, and sends the held datagrams on. A rule on `tls.*` that names no protocol holds both TCP and UDP to its ports, so one rule covers a browser over HTTPS and over HTTP/3.

## A gateway that blocks names

```fwl
table blocked_names {
  kind = fqdn
  max = 100000
  source = "/var/lib/f/tables/blocked_names.txt"
  writable = true
}

zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
allow if conntrack(pkt).state in [established, related] and not l7
masquerade
drop if pkt.dst_port == 443 and tls.sni in blocked_names
drop if pkt.dst_port == 80 and http.host in blocked_names
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

`blocked_names.txt` is an `fqdn` table: one entry a line, a name or `*.` and a name, each with a class (`*.tiktok.com=1`). `*.tiktok.com` covers `www.tiktok.com` and `a.b.tiktok.com`, not `tiktok.com` itself; list both if you mean both. The table is writable, so `einheit-f table add blocked_names '*.example.net=1'` adds a name without a recompile.

`fwl compile` says what this holds:

```
l7: zone 'lan' holds tcp/443 (rule 2), udp/443 (rule 2), tcp/80 (rule 3) for f-l7; f-l7 decides rules 2-4 and the default once per flow; fail closed: held while f-l7 is gone
```

## The fields

| field | value |
|---|---|
| `tls.present` | a well-formed TLS ClientHello opened the connection, or its QUIC Initials |
| `tls.sni` | the server name in it, lowercase, no trailing dot; absent if none or not a valid name |
| `tls.alpn` | the protocols it offers (`h2`, `http/1.1`) |
| `tls.ech` | `present` if it offers Encrypted Client Hello (real or GREASE), else `none` |
| `quic.version` | a QUIC connection's version: `v1`, `v2`, or `other` (one whose ClientHello f-l7 cannot read) |
| `http.present` | the connection opened with an HTTP/1.x request line |
| `http.host` | the first request's `Host`, without its port |

Operators: on a name `==`, `!=`, `ends_with ".suffix"` (the leading dot is required, so the match is by whole labels: `.tiktok.com` matches `www.tiktok.com` and never `nottiktok.com`) and `in <fqdn table>`; on `tls.alpn`, `contains "h2"`; on `tls.ech` and `quic.version`, `==` and `!=`; `tls.present` and `http.present` are read bare (`not tls.present`).

A field f-l7 did not read is **absent**, and every comparison on it is false, `!=` included: `drop if pkt.dst_port == 443 and tls.sni != "a.example"` does not drop a connection without a server name. To drop what is not TLS on 443, say so: `drop if pkt.dst_port == 443 and not tls.present`.

## What the compiler asks of you

- **Name the ports.** A rule with a Layer 7 field must bound `pkt.dst_port` (a port, a list, a range or a `port` table). Without it, every TCP connection of the zone would be held, and the error says how many ports that is. A rule on `tls.*` that names no protocol holds TCP and UDP (QUIC); `pkt.proto == tcp` holds TCP alone, `pkt.proto == udp` QUIC alone. A rule on `http.*` holds TCP. In an endpoints zone's `@tc_ingress` (Kubernetes pods) QUIC is not read yet, and a rule holds TCP.
- **Packet conditions `and` name conditions.** `drop if pkt.dst_port == 443 and (tls.sni == "a.example" or pkt.src_port == 5)` is refused: the packet part of the rule must say which connections are held.
- **No per-packet fields beside a name.** TCP flags, `pkt.ttl`, `conntrack(pkt).state`, `count(...)` and rate limits differ between the packets of one connection; a name is decided once. Put such tests above the first Layer 7 rule.
- **What follows the first Layer 7 rule is decided once per connection, by f-l7, for a held connection.** So the rules after it may be only `allow`, `drop`, `reject` and `redirect`, on addresses, ports, protocol, fed tables of those, and names. A `log`, a `count` or a rewrite there is refused with "move it above". *Since 0.18*, the rules after the last Layer 7 rule may also read what only the datapath reads (an identity, a table with no source, `geoip(...)`): the park reads them for f-l7, which decides a connection no rule by name decides by them ([FWL_V04_SPEC.md § The datapath tail](../FWL_V04_SPEC.md#the-datapath-tail)).
- **Rewrites come first.** `masquerade`, `snat` and `dnat` go above the first Layer 7 rule: f-l7 sees the connection as the rewrites left it and never translates.
- **Rules above the first Layer 7 rule still decide every packet**, held or not: a ban there still cuts an inspected connection.

## `and not l7`

`l7` is true for a packet of a connection the block holds (its protocol and ports match a Layer 7 rule). An "allow established" shortcut above the Layer 7 rules needs `and not l7`, or a connection f-l7 denied would be let through by the shortcut. The compiler refuses one without it, naming its line: the first data of a held connection is already established, so the shortcut would forward it before f-l7 reads it. A shortcut that cannot match a held connection (`and pkt.proto == udp`, or a port the block does not hold) needs nothing.

## When f-l7 is not there

f-l7 writes a heartbeat ten times a second. If it is older than a second, the zone's `l7_unavailable` decides:

```fwl
zone lan = [lan0] { l7_unavailable = bypass }
zone wan = [wan0]

@xdp(lan)
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
redirect to wan
```

`closed` (the default) drops a new connection's data and resets it at both ends, so its client fails at once rather than waiting (a QUIC connection gets no reset, which QUIC does not have: its client waits out its own timeout); `bypass` lets it through uninspected, by the one way the rules after the first Layer 7 rule forward (here `redirect to wan`). If those rules forward more than one way, `bypass` is refused: an uninspected connection would have no single action. Connections already decided are not affected either way.

`l7_names = all` asks f-l7 to record the name of every connection it allows as well as of every one it drops (the default, `drops`, records names on drops only).

## Handing connections to your own proxy: `proxy to`

A rule by name decides a connection once, by its first name. To have every request judged (paths, methods, a web application firewall, a cache), hand the connection to a proxy that sees them: Envoy, HAProxy or Squid, on another host or on the box. f never becomes one; it hands the connection over.

```fwl
upstream haproxy {
  address = 10.0.2.5
  port = 8081
}

zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
drop if pkt.dst_port == 80 and http.host == "blocked.example"
proxy to haproxy if pkt.dst_port == 80
proxy to haproxy if pkt.dst_port == 443 and tls.sni ends_with ".corp.example"
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

Port 80 goes to HAProxy whole, but for the Host the rule above it drops; on 443, the names under `.corp.example` go to it and every other name goes straight to its server. `fwl compile` says which ports end in f-l7 (*terminated*) and which are held as before:

```
l7: zone 'lan' terminates tcp/80 (rule 1), tcp/443 (rule 2) in f-l7 for proxy to haproxy (proxy_v2 to 10.0.2.5:8081): ...
```

A connection to a terminated port ends in f-l7: it reads the first bytes, decides your rules in order, and either connects to the upstream and sends a PROXY protocol v2 header first (the client's address, the address it asked for, and the name as `PP2_TYPE_AUTHORITY`), or connects onward to the original server (from the client's own address, or from the masquerade's below a `masquerade`), or resets it. Configure the proxy to read the header (`accept-proxy` in HAProxy, `proxy_protocol` in Envoy's listener filters, `require-proxy-header` with `proxy_protocol_access` in Squid). The [howto](../howto/hand-connections-to-your-proxy.md) walks it through.

A proxy that reads no header is declared `mode = transparent`: f connects to it from the client's own address and port and sends nothing first, so it sees the client as if the client had connected. Its answers go to the client's address, so its route to the clients must go through the box: it runs on the box (on one of the box's own addresses, on a port f has to itself) or on a segment of its own behind the box (a zone of the policy), never on the clients' segment, which fwd refuses at the connection. A rule handing it connections selects the proxy's family (`pkt.src_ip in [...]` for an IPv4 proxy, `pkt.src_ip6 in [...]` for an IPv6 one), since a client's address connects only to an address of its own family:

```fwl
upstream squid { address = 10.0.2.5 port = 3129 mode = transparent }

zone lan = [lan0]
zone dmz = [dmz0]
zone wan = [wan0]

@xdp(lan)
proxy to squid if pkt.dst_port == 80 and pkt.src_ip in [192.168.1.0/24]
redirect to wan
```

Below a `masquerade` or `snat`, as on a home gateway, a connection the block terminates is taken before the rewrite: the proxy reads the client's own address, and one connected onward leaves from the address the rewrite would have given it, as a forwarded one does. Rules between the rewrite and the first rule by name may drop but not forward.

From the CLI: `einheit-f set upstream haproxy address 10.0.2.5 port 8081` (with `mode transparent` for a transparent one), then `einheit-f set rule lan proxy to haproxy 80`; the console's rule form has *hand to proxy*, with the upstream picked from those the policy declares.

What the compiler refuses: a `proxy to` on UDP; an upstream not declared; a `dnat` above it in its block (a port forward's client connects to the box itself: forward the port to the proxy instead); a rule that forwards between a `masquerade` or `snat` and it (move it above the rewrite); and a `proxy to` by name on a port that another rule decides by name, since the port is terminated for every connection to it (hand the whole port to the proxy, or decide by name on another port). `default proxy to` is not a rule. For a `mode = transparent` upstream: a rule that could match the other family than the upstream's, a loopback, link-local, multicast or unspecified address, one address and port declared twice in two modes, and any use at an endpoints zone (a cluster routes the proxy's answers to a pod's address to the pod). In an endpoints zone's `@tc_ingress` (Kubernetes pods, where a FirewallPolicy writes it: [kubernetes.md § Handing connections to a proxy](../kubernetes.md#handing-connections-to-a-proxy)) a `proxy to` reads the name and the destination as at a gateway, and only the connections its ports and addresses take (from the clients it selects) are terminated; one it does not hand to the proxy goes on from the node's own address, not the pod's, whose replies would reach the pod and never f-l7.

What it costs: every byte of a terminated connection goes through f-l7 (two sockets a connection), the box answers every SYN to a terminated port itself, and a restart of f-l7 ends the connections it holds. A port no `proxy to` names is held as before and costs nothing of the sort.

## The limits

- **QUIC (HTTP/3)** is read in versions 1 and 2, at a gateway's `@xdp` zones and in Kubernetes pods. Another version, or a connection that moved to a new address or port (QUIC's connection migration), has no name to read: an allow-list by name cuts it, a deny-list lets it through, and `drop if pkt.dst_port == 443 and quic.version == other` refuses the other versions. A denied QUIC connection is not reset (QUIC has no reset a box could send). Chrome and Firefox try TCP beside it, where the same rule decides and resets: measured through a gateway ([conformance.md](../conformance.md#http3-through-f-l7-with-real-browsers)), Firefox gives up in under a tenth of a second once TCP is reset, Chromium only when its QUIC handshake has heard nothing for 4 seconds. Where a rule says `pkt.proto == tcp`, the compiler warns about a zone that passes UDP/443, and `drop if pkt.proto == udp and pkt.dst_port == 443` makes browsers fall back to TCP within a second. ([FWL_V04_SPEC.md § QUIC](../FWL_V04_SPEC.md#quic-a-connections-initials-held-and-read))
- **`http.host` judges the first request only.** A keep-alive connection carries more requests, to whatever `Host` they name; f decides the connection once. Rules on paths, methods or other headers are refused for that reason: they need a proxy that sees every request.
- **`tls.sni` cannot see connection coalescing.** A browser may send requests for several names over one HTTP/2 or HTTP/3 connection opened for the first, when the server's certificate covers them all and they resolve to the same address; f sees only the first name. Measured: Firefox loaded a denied name over the HTTP/3 connection it had to an allowed name on the same certificate ([conformance.md](../conformance.md#http3-through-f-l7-with-real-browsers)).
- **Encrypted Client Hello.** `tls.sni` is the name the client puts in the clear in its ClientHello. Most clients put the name they are connecting to there. A client using Encrypted Client Hello (Chrome and Firefox do, for sites whose DNS publishes an ECH key, which today means most sites on Cloudflare) puts the name of the provider there instead, such as `cloudflare-ech.com`; the real name is encrypted and f does not see it. For those connections a rule on `tls.sni` cannot tell one site from another on the same provider. Pair name rules with DNS observation on the clients' DNS, and keep the clients on a resolver the policy trusts: on a gateway, [howto/filter-by-name-with-ech.md](../howto/filter-by-name-with-ech.md). f never decrypts anything: if a name is hidden from f, it stays hidden. The compiler warns about an allow-list by `tls.sni`, where this matters most.
- **Not inspected:** IP fragments of a held connection (dropped), a TCP segment behind more than five IPv6 extension headers or a third VLAN tag, TCP Fast Open data on a SYN (taken off it by the tc companion; the client sends it again as ordinary data, which is held).
- **A held connection to the box itself** works, but the box's own answers do not pass the datapath, so f-l7 keeps the bytes it decided on for ten seconds instead of until the box acknowledges them. Bound a rule by name to the destinations it is about.

## Running it

`fwd` refuses a bundle that holds connections until filtering by name is on: `einheit-f set l7 on` (or Policy, Names in the console), which fd.yaml keeps (`l7: enabled: true`). f-l7 runs beside `fwd` as `f-l7.service`, with no privilege at all ([security.md](../security.md#filtering-by-name-f-l7-on-an-appliance)).

`einheit-f show l7` says whether f-l7 is deciding, how old its heartbeat is, what each zone holds and its counters; `einheit-f show l7 flows --name '*.tiktok.com'` lists the connections held and decided by name; `einheit-f show drops` names the name of every connection f-l7 refused. To ask what a name would get before anyone sends it: `einheit-f show verdict lan tcp from 192.168.1.20 to 203.0.113.9:443 sni www.tiktok.com`, which is `fwl interpret --sni` on the policy. [observability.md](../observability.md#filtering-by-name) has every counter, and [Filtering by name](../howto/filter-by-name.md) is the same from a home user's side.
