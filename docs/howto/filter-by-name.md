# Filtering by name

Nobody on the home network should reach TikTok, or a list of ad servers, whatever address they resolve to today. f can decide a connection by the name it asks for: the server name in a TLS connection's first message, or the `Host` of an HTTP request. This page turns it on, blocks a name, blocks a list of names, and shows what was blocked.

What it is not: f never decrypts anything and never sees a page or a path. It reads the one name the client sends in the clear when it opens a connection, once, and decides the whole connection by it. The [limits](#what-it-cannot-see) are at the end, and they are worth reading before you rely on it.

## Turn it on

```
$ einheit-f set l7 on
filtering by name is on
  written to fd.yaml (`l7: enabled: true`): it stays on after a restart
  a policy with tls.sni or http.host rules can be applied now; `show l7` says what f-l7 is doing
```

In the console: Policy, Names, Turn on. Nothing changes for any connection yet: it only lets a policy with rules by name be applied. Until it is on, such a policy is refused, and the refusal says so.

## A gateway provisioned before 0.18

Up to 0.17, firstboot wrote two rules in a gateway LAN's block that take every connection to ports 22 and 443, wherever it goes:

```
allow if pkt.proto == tcp and pkt.dst_port == 22
allow if pkt.proto == tcp and pkt.dst_port == 443
```

They were meant for the box itself. A connection they take never reaches the `masquerade` and the `redirect to wan` below, so HTTPS and SSH from the LAN to the outside do not work on such a box, and a rule by name on 443 holds nothing.

The upgrade to 0.18 rewrites them for the box's own addresses, where they are exactly as firstboot wrote them:

```
allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22
allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 443
```

`pkt.to_box` is true for a connection to any address the box has, whichever interface holds it and however it got it (static, DHCP), so SSH and the console on the box keep working and everything else to those ports goes on to the masquerade. It happens at the first start of the 0.18 `fwd`: with apt, at `systemctl restart fd` (or the next boot); with the updater, once you confirm the update (`einheit-f update confirm`, or Settings, Updates). Each line it changes is said in fd's journal (after an update, in f-update's: `journalctl -u f-update`):

```
$ journalctl -u fd | grep rewritten
/etc/f/rules.fw:76: rewritten for the box's own addresses: `allow if pkt.proto == tcp and pkt.dst_port == 22` -> `allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22` (as it was: /etc/f/rules.fw.before-0.18)
```

The file as it was is kept beside it (`/etc/f/rules.fw.before-0.18`, or `zones/lan.fw.before-0.18` in a policy directory). The rewritten policy runs from the next reload: `einheit-f reload firewall` (after an update you confirmed, fwd's watcher has already done it). Nothing else is changed: not a line you edited (another port, a comment after it, other spacing), not a block with no `masquerade`, and not a policy that would not compile as rewritten, which is left as it is and said in the journal. In those cases, write the rules yourself as above (Policy, Editor, or `/etc/f/rules.fw` and `einheit-f reload firewall`); `einheit-f check` warns of every `allow` above a `masquerade` that names no destination. The same command does it by hand, and does nothing a second time: `sudo fwl upgrade-policy`.

Keep the 443 rule even where a rule for the box's address stands above it: it tells the console which zone is the LAN it listens on.

## Block a name

```
$ einheit-f configure
$ einheit-f set rule lan drop tls.sni ends_with .tiktok.com
$ einheit-f commit confirmed
$ einheit-f confirm
```

`ends_with .tiktok.com` matches `www.tiktok.com` and `m.tiktok.com`, never `nottiktok.com`: the leading dot is required, so the match is by whole labels. `is www.example.com` matches one name exactly. The rule holds port 443 unless you name other ports: HTTPS on TCP and HTTP/3 (QUIC) on UDP alike, since the server name is in both (`tcp` or `udp` before `tls.sni` holds the one). `http.host` instead of `tls.sni` is the same for plain HTTP on TCP port 80.

In the console: Policy, Rules, your LAN zone, Add rule, Action `drop`, By name `TLS server name`, Match `ends with`, Name `.tiktok.com` (Protocol `any`: TCP and QUIC). The FWL under the form is what will be written:

```
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
```

The rule's row carries a `by name` tag, and the zone's header says what it holds: `holds tcp/443, udp/443 for f-l7`.

Two things happen with the first rule by name in a zone, and both are on purpose:

- **Your rule to let established connections through gets `and not l7`.** A connection is held from its first data until f-l7 has read the name; a rule above it that lets every established connection through would let the held ones through before that. The form and `set rule` add it for you and say so; removing the last rule by name takes it off again. A shortcut the form cannot rewrite (one with an `or`, or written over several lines) makes the policy refused, with the line to add `and not l7` to.
- **Connections to port 443 wait a moment.** The client's first message goes to f-l7 and comes back out once the name is decided, once per connection. Everything after that is forwarded as before.

## Block a list of names

A table of names is the way to block many, and to change the list without changing the policy. Declare it in the editor (Policy, Editor), with the rule that reads it:

```fwl
table blocked_names {
  kind = fqdn
  max = 10000
  source = "/var/lib/f/tables/blocked_names.txt"
  writable = true
}

zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
allow if conntrack(pkt).state in [established, related] and not l7
masquerade
drop if pkt.dst_port == 443 and tls.sni in blocked_names
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

Then add names at any time, without a commit:

```
$ einheit-f table add blocked_names '*.tiktok.com=1'
$ einheit-f table add blocked_names '*.doubleclick.net=1'
```

`*.tiktok.com` covers every name under `tiktok.com`, not `tiktok.com` itself; add both if you mean both. Policy, Tables in the console edits the same list.

Browsers also reach websites over QUIC (HTTP/3), on UDP/443. The rule above names no protocol, so it holds QUIC too: f-l7 reads the name in a QUIC connection's first packets as it reads it in a TLS one, and a blocked name is dropped either way. A rule written with `pkt.proto == tcp` (`set rule lan drop tcp tls.sni ...`, or Protocol `tcp` in the form) holds TCP alone; then a browser that speaks QUIC goes around it, the compiler warns about the zone, and `drop if pkt.proto == udp and pkt.dst_port == 443` after it makes Chrome and Firefox fall back to an ordinary connection within a second, which is read.

## See what it does

```
$ einheit-f show l7
 filtering by name    │ on
 f-l7                 │ up, heartbeat 68 ms ago (pid 6405, 2 workers)
 zone lan             │ holds tcp/443, udp/443 for f-l7; fail closed; names of drops only
 decisions            │ 0.4 a second; 812 allowed, 23 denied, 0 at the deadline, 1 without a name
 ...
$ einheit-f show l7 flows --name '*.tiktok.com'
$ einheit-f show drops zone lan
```

`show drops` lists each blocked connection with the rule and the name it asked for (`... tls.sni ends_with ".tiktok.com" (line 12): www.tiktok.com`). In the console, Policy, Names says the same and lists the connections; Traffic, Drops explains each one.

Names are kept for blocked connections only. f does not keep a record of which sites your household visits unless you ask it to, per zone, with `l7_names = all` in the zone's declaration. There, each allowed connection's name is a flow record too (`f-flows` lines in the journal where the `flows` log stream is on), at most 100 a second for the zone; past that they are counted, not kept.

A rule by name may read a table: `drop if pkt.dst_port == 443 and tls.sni in blocked_names`, or `redirect to wan if pkt.src_ip in kids and tls.sni == "games.example"`. Write the table at runtime as any other (`einheit-f table add blocked_names *.tiktok.com=1`, a feeder's `table replace`, `table reload` after editing its file): the next connection is decided by the new entries, with no policy reload. A name table that only rules by name read takes writes too, through its file.

To ask before anyone tries: `einheit-f show verdict lan tcp from 192.168.1.20 to 203.0.113.9:443 sni www.tiktok.com` names the rule that would decide it; `udp` instead of `tcp` asks the same of an HTTP/3 connection. Asked the way `explain` asks, `einheit-f show verdict --from 192.168.1.20 --to 203.0.113.9:443/tcp --sni www.tiktok.com`, the box finds the zone itself (the one whose interface it reaches the source by, or the endpoints zone of an endpoint whose address it is, `show endpoints`). The answer is the loaded policy's own interpreter with the tables as `fd` holds them now, what each client resolved included (a gateway's per-client `kind = dns` tables, and an endpoints zone's tables keyed by the endpoint, of which the asking endpoint's own answers): it says whether the connection is held for f-l7, terminated for `proxy to` and handed to which proxy, allowed, connected onward or denied, by which rule. In the console, Policy, Names has the same question under *What decides a connection*.

## When f-l7 is not running

f-l7 is the small program that reads the names. If it stops, new connections to the held ports are reset (the default, `closed`), so a blocked name is never let through by accident, and the browser says so at once instead of waiting. If you would rather they went through unread, say so for the zone: `zone lan = [lan0] { l7_unavailable = bypass }`. `show l7` says `not deciding` with how old f-l7's heartbeat is; `systemctl status f-l7` and `journalctl -u f-l7` say why.

If f-l7 crashes and comes straight back, connections it was holding are decided again from what the clients send next. One kind cannot be: a connection whose first bytes f-l7 had already passed on to the server (it does that when a client stalls mid-message) before it crashed. The new f-l7 never saw those bytes and the client never sends them again, so it treats that connection as if f-l7 had been gone: reset in a `closed` zone, let through unread in a `bypass` one, at once. `show l7` counts them (`head_lost`).

## Turn it off

Take the rules by name out first (`einheit-f no rule lan <position>`, then commit and confirm), then `einheit-f set l7 off`. It refuses while the running policy still has rules by name: those connections would wait for nobody.

## What it cannot see

- **Encrypted Client Hello.** Chrome and Firefox hide the real name for sites that publish an ECH key, which today means most sites on Cloudflare: the name f sees is then the provider's, `cloudflare-ech.com`, and a rule on it cannot tell one site on that provider from another. f never decrypts anything, so a hidden name stays hidden. The fallback is the client's own DNS: [filter-by-name-with-ech.md](filter-by-name-with-ech.md) pairs these rules with rules on what each client resolved, which decide such a connection by the address the client looked up.
- **QUIC** (HTTP/3) is read in versions 1 and 2, at the gateway's zones (and in Kubernetes pods). A connection that moves to a new address or port mid-way (QUIC's connection migration) has no name to read there: a list of names to allow cuts it, a list to block lets it through. A blocked QUIC connection is not reset (QUIC has nothing a box could send for that); the browser tries an ordinary connection beside it, which is read and blocked at once. Firefox then gives up within a tenth of a second, Chrome after its QUIC attempt has waited 4 seconds. Its held packets leave the way the connection's own go, as an ordinary connection's bytes do (below).
- **One name per connection.** A browser may reuse one connection for several sites on the same provider (HTTP/2 and HTTP/3 coalescing, where one certificate covers them and they share an address), and an HTTP connection may carry later requests for other hosts; f decides by the name the connection opened with.
- **Paths, pages and anything inside the connection** are out of reach by design: that takes a proxy that terminates TLS, which f is not.
- **Two uplinks routed by the interface a connection came in on, in a Kubernetes node's endpoints zone.** f-l7 sends the bytes it held the way the connection's own packets went: where the zone's rules forward with `redirect to`, as f's gateway policies do, on the same uplink to the same next hop; where they hand the connection to the kernel (`allow`), into the LAN port it came in by, so the kernel forwards them as it forwarded the rest, through nftables' NAT too, whether that port runs native or generic XDP (`fctl status` says which, under `xdp`). Either way routing rules that pick an uplink by the LAN interface (`ip rule iif lan0 ...`) apply to them. In a Kubernetes node's endpoints zone, f-l7 sends through the box's own output instead, and an `ip rule iif` does not apply to what it sends; forward that zone with `redirect to`, or pick the uplink by source address (`ip rule from <the uplink's address> ...`, with the clients that use it translated to that address).
- **Connections to the box itself** are never decided by name. A rule by name is about what the box forwards: a client opening the console on the box's LAN address, or SSH to it, is not held and not read, whatever name it sends. Keep a client off the box's own services with a rule by address and port.
