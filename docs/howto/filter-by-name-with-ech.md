# Filtering by name when the name is hidden (Encrypted Client Hello)

[Filtering by name](filter-by-name.md) reads the one name a client sends in the clear when it opens a connection. A client using Encrypted Client Hello (ECH) sends its provider's name there instead: Chrome and Firefox do, for any site whose DNS publishes an ECH key, which today means most sites on Cloudflare, and the name f sees is then `cloudflare-ech.com` whatever the site. f never decrypts anything, so a hidden name stays hidden. What f can still see is the client's own DNS question: before it connects, the client asked its resolver for the real name, and the answer told it which address to connect to. This page pairs the rules by name with rules on what each client resolved, so that a blocked name stays blocked when the browser hides it.

The [specification](../FWL_V04_SPEC.md#on-a-gateway-an-xdp-block-keyed-by-the-client) has every rule of the construct; this is the working shape, and the limits at the end are worth reading before you rely on it.

## The policy

One list of names, read twice: by name, for connections that say their name, and through the clients' DNS, for those that hide it. The clients ask this box: `einheit-f set dns lan` runs the box's own resolver (dnsmasq) on the LAN and hands its address out by DHCP, and f learns each answer it gives as the answer leaves.

```fwl
table blocked_names {
  kind = fqdn
  max = 10000
  source = "/var/lib/f/tables/blocked_names.txt"
  writable = true
}

# What each client resolved: (client, address) -> the class of the name
# it asked for, until the answer's TTL, held between a minute and a day.
# box_resolver: learned from the answers this box's own resolver sends.
table resolved {
  kind = dns
  names = blocked_names
  max = 65536
  ttl = 86400
  ttl_min = 60
  box_resolver = true
}

# Public DNS-over-HTTPS resolvers, by name (shipped with f).
table doh_resolvers {
  kind = fqdn
  max = 1000
  source = "/usr/share/f/tables/doh_resolver_names.txt"
}

zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
drop if ident(pkt.dst_ip, resolved) == 1
allow if pkt.dst_ip == 192.168.1.1
drop if pkt.proto == udp and pkt.dst_port == 53
drop if pkt.proto == tcp and pkt.dst_port in [53, 853]
masquerade
drop if pkt.dst_port == 443 and tls.sni in blocked_names
drop if pkt.dst_port == 443 and tls.sni in doh_resolvers
redirect to wan

@xdp(wan)
allow if pkt.dst_ip == 198.51.100.7 and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

with `blocked_names.txt`

```
*.tiktok.com 1
tiktok.com 1
```

where `192.168.1.1` is the box's LAN address (the resolver the clients are given) and `198.51.100.7` its uplink address, to which the answers to the box's own queries upstream come back. The policy is IPv4: for IPv6 clients add the same `drop if ident(pkt.dst_ip6, resolved) == 1`; the box learns its answers over IPv6 as well.

Read it from the client. A client asks the box for `www.tiktok.com`, the box's resolver asks upstream and answers. As the answer leaves on `lan0`, f reads it: the name asked was `www.tiktok.com`, `blocked_names` gives it class 1, and every address in the answer is now, **for that client** and for the answer's own TTL, an address of class 1. The client's next connection to one of them meets `drop if ident(pkt.dst_ip, resolved) == 1` and is dropped, whatever name it sends: its real one, or `cloudflare-ech.com`. Another client on the LAN that did not ask is not affected. A connection that says its name in the clear meets `tls.sni in blocked_names` as before, so a client that resolved the name some other way is still refused by name.

`fwl compile` says what it built, beside the rules by name:

```
dns: this box's own resolver (the egress tracker) learns answers into 'resolved' (names from 'blocked_names', 10000 at most), keyed by the client address each response is delivered to; each held for its TTL, from 60 to 86400 s, 65536 entries at most, the least recently used evicted first; read in zone 'lan' @xdp
```

The answers are read where they leave the box, by the egress tracker f attaches to every interface of the policy's zones ([the specification](../FWL_V04_SPEC.md#this-boxs-own-resolver-box_resolver--true)): only what a socket of the box sends from UDP port 53, which is the box's resolver, and never a response the box merely forwards.

## Keeping the clients on the resolver the policy trusts

What f learns, it learns from the box's answers, and only those. A client that asks somewhere else teaches f nothing, so the rest of the LAN block keeps the clients' DNS on the box:

- **`allow if pkt.dst_ip == 192.168.1.1`** lets the clients reach the box itself, its resolver among it.
- **`drop if pkt.proto == udp and pkt.dst_port == 53`** refuses DNS to any other server: a phone with `8.8.8.8` hard-coded gets no answer from there and falls back to the resolver DHCP gave it. To answer it instead, send it to the box: `dnat to 192.168.1.1:53 if pkt.proto == udp and pkt.dst_port == 53`, above the `allow`.
- **`drop if pkt.proto == tcp and pkt.dst_port in [53, 853]`** refuses DNS over TCP to other servers (which f does not read) and DNS over TLS. A client falls back to UDP.
- **`drop if pkt.dst_port == 443 and tls.sni in doh_resolvers`** refuses the public DNS-over-HTTPS resolvers by the name they are reached by. They do not hide behind ECH themselves, so their names are in the clear. f ships a starting list, `/usr/share/f/tables/doh_resolver_names.txt` (Google, Cloudflare, Quad9, OpenDNS, AdGuard, NextDNS, CleanBrowsing, Mullvad); copy it to a writable table of your own to add to it. Firefox also turns off its own default DNS over HTTPS on a network whose resolver answers `use-application-dns.net` with NXDOMAIN, which the box's dnsmasq can be told to do.

## With a resolver elsewhere

If the clients' resolver is not the box (a filtering resolver of your own, or a public one), f reads its answers as they arrive on the uplink instead: an `observe` in the uplink's block, with a condition that says which servers' answers are believed, and a `dnat` that sends every client's DNS there.

```
# The resolver whose answers are believed.
table dns_servers {
  kind = cidr4
  max = 16
  source = "/var/lib/f/tables/dns_servers.txt"
  writable = true
}

@xdp(lan)
drop if ident(pkt.dst_ip, resolved) == 1
dnat to 9.9.9.9:53 if pkt.proto == udp and pkt.dst_port == 53
drop if pkt.proto == tcp and pkt.dst_port in [53, 853]
masquerade
drop if pkt.dst_port == 443 and tls.sni in blocked_names
drop if pkt.dst_port == 443 and tls.sni in doh_resolvers
redirect to wan

@xdp(wan)
observe dns_responses into resolved
  if conntrack(pkt).state == established and pkt.src_ip in dns_servers
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

with the table `resolved` as above without `box_resolver` (or with it, to learn from both), and `dns_servers.txt` holding `9.9.9.9/32`, the resolver the clients' queries go to. The `dnat` sends every client's DNS there, whichever server the client was configured with; the answer comes back through the uplink, the `observe` reads it for the client it is addressed to (after the masquerade's reverse translation), and the client sees it come from the server it asked. It also takes the box's own DNS out of the clients' reach, and with it names the box serves, such as its DHCP clients' hostnames. For IPv6 clients add the same rules on `pkt.dst_ip6` and a `cidr6` table of resolvers, and since IPv6 is not masqueraded, a rule in the LAN block that reads `conntrack(pkt).state` for IPv6 queries, so that the uplink reads their responses as `established` (`tests/system/test_l7_gateway.py`'s `DNS_POLICY` is a dual-stack one).

## An allow-list

On a network where only some names may be reached, the same pieces admit instead of refuse:

```fwl
table allowed_names {
  kind = fqdn
  max = 10000
  source = "/var/lib/f/tables/allowed_names.txt"
  writable = true
}

table ech_public_names {
  kind = fqdn
  max = 100
  source = "/usr/share/f/tables/ech_public_names.txt"
}

table resolved {
  kind = dns
  names = allowed_names
  max = 65536
  ttl = 86400
  ttl_min = 60
  box_resolver = true
}

zone kids = [lan1]
zone wan = [wan0]

@xdp(kids)
allow if pkt.dst_ip == 192.168.2.1
masquerade
redirect to wan if ident(pkt.dst_ip, resolved) == 1
drop if pkt.dst_port == 443 and tls.sni in ech_public_names
redirect to wan if pkt.dst_port == 443 and tls.sni in allowed_names
drop

@xdp(wan)
allow if pkt.dst_ip == 198.51.100.7 and conntrack(pkt).state == established
redirect to kids if conntrack(pkt).state in [established, related]
drop
```

The kids' network asks the box (`192.168.2.1`, `einheit-f set dns kids`) and reaches nothing else of the box's. A client reaches an address it resolved from an allowed name (by any name it sends there), or a server that says an allowed name in the clear. A connection that hides its name and goes to an address the client did not resolve from an allowed name is dropped by `tls.sni in ech_public_names`, and `show drops` says so with that rule. `ech_public_names` is the list of ECH providers' outer names f ships (`/usr/share/f/tables/ech_public_names.txt`, today `cloudflare-ech.com`); `einheit-f show l7 flows --name cloudflare-ech.com` shows how much of a network's traffic hides its names.

## See what it learned

```
$ einheit-f show table resolved
```

lists the answers that still last, as `<client> <address>=<class>` with the seconds each has left, and counts the ones that have run out (the datapath reads those as absent). `einheit-f show verdict --from 192.168.1.20 --to 203.0.113.10:443/tcp --sni cloudflare-ech.com` (and Policy, Names, *What decides a connection*, in the console) reads them too: it says the connection is dropped by `ident(pkt.dst_ip, resolved)` for a client that resolved a blocked name to that address, and not for another. `fwd` logs a warning when the answers that still last reach 90% of the table's `max`, and the [limits](#what-it-cannot-do) say why that matters.

## What it cannot do

- **It decides by address, and providers share addresses.** Cloudflare serves many sites from one address. A client that resolved a blocked name to a shared address is refused every site on that address until the answer runs out (at least `ttl_min`), and in an allow-list a client that resolved an allowed name to it reaches every site there. The rule by name still decides the connections that say their name.
- **A resolver other than the box (or, with an `observe`, one the condition does not trust) teaches f nothing.** DNS over HTTPS to a resolver not in the list, DNS over TLS on another port, a VPN, or a name in the client's hosts file: the client connects to an address f has no answer for. The rules by name still apply to connections that say their name; one that hides it is decided as an unknown address (let through in the block-list above, dropped in the allow-list).
- **Only the box's answers over UDP.** An answer the box's resolver sends over TCP (a response too large for UDP) is not read, and neither is one large enough to be sent in fragments.
- **The client is an address.** Clients behind another router share its address and so share their answers (and that router's own resolver, if the clients ask it, is the client the box answers). A client asks over one family and its answer is kept for its address in that family: a dual-stack client that asks for an AAAA record over IPv4 and then connects over IPv6 is not decided by that answer. Give such a network a resolver of each family, or keep it IPv4 only.
- **Only what the answer says, for as long as it says.** An answer is believed between `ttl_min` and `ttl`. A client that keeps an address longer than that (some applications cache for minutes regardless) connects after f has forgotten it. A response over TCP, a fragmented one, one behind a VLAN tag, and answers past the eighth in one response are not read ([the full list](../FWL_V04_SPEC.md#what-it-does-not-see)).
- **The table has a size.** `max` is one entry per client and address. When the answers that still last fill it, the least recently used are dropped first, and a client whose answer was dropped is decided as if it had not asked. Size it for the network: about the number of clients times the distinct addresses each resolves in a `ttl`.
- **Not in the console's rule form or `set rule`.** The table, the `observe` and the rules on `resolved` are written in the policy editor; the console's table page lists what was learned.
