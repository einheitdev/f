# 6. NAT

This is the step the guide has been walking towards: a bench segment with private addresses that reaches the internet through one uplink address, and an office that cannot reach back.

## The three actions

```
masquerade              # source -> the address the daemon holds for this zone
snat to <ip>            # source -> a fixed address
dnat to <ip>:<port>     # destination -> a fixed address and port
```

All three are **non-terminal rewrites**. They translate the packet in place and fall through, so the *next* terminal action is what emits the rewritten frame. That single fact explains most of this page.

`masquerade` uses the address the daemon wrote into the zone's NAT config, which is what makes it work on a DHCP uplink, where you do not know the address when you write the policy. `snat to` is the same rewrite against a literal you do know.

None of the three is valid as a default action.

## The gateway shape

```fwl
zone wan = [wan0]
zone lan = [lan0]

@xdp(lan)
masquerade
redirect to wan

@xdp(wan)
allow if conntrack(pkt).state in [established, related]
default drop
```

Read the `lan` block as one sentence: rewrite the source, then send it out of the uplink. `masquerade` on its own would do nothing you could see, because nothing would emit the packet.

The return path needs no rule. Every zone program in a bundle emits a de-NAT pass that runs **before any rule**: the incoming packet's tuple is looked up in the shared NAT map, and on a hit the recorded side is rewritten back to the original endpoint. So the `wan` block's `conntrack` rule sees the packet as it will be delivered, not as it arrived.

## The shape above is incomplete, and this is the important part of the page

`masquerade` and `redirect to wan` are both unconditional. Anything that reaches them leaves on the uplink wearing this box's address, **including packets that were never going anywhere, because they were addressed to this box.**

The case that finds it is DHCP. A client with no lease has neither an address of its own nor yours, so its DISCOVER is addressed to `255.255.255.255`. With the block above, that request is source-NATed to the gateway's uplink address and broadcast onto the office network, where it arrives as

```
10.99.82.1.68 > 255.255.255.255.67
```

while this box's own DHCP server (correctly bound, correctly contained, listening on exactly the right port) never sees the packet at all. The bench does not get an address. Stopping the firewall fixes it, which sends you looking in the wrong place.

The fix is two terminal rules ahead of the rewrite:

```fwl
zone wan = [wan0]
zone lan = [lan0]

@xdp(lan)
# DHCP first, and matched by port rather than by address: a client
# with no lease cannot address us.
allow if pkt.proto == udp and pkt.dst_port == 67
# ...and everything aimed at the gateway address itself: DNS, NTP, ssh.
allow if pkt.dst_ip == 10.10.0.1
masquerade
redirect to wan

@xdp(wan)
allow if conntrack(pkt).state in [established, related]
default drop
```

`allow` is terminal, so a packet these rules match never reaches `masquerade`.

The same reasoning covers the bench's own broadcast and multicast. None of it is routable and all of it would otherwise be masqueraded onto the uplink one frame at a time, which is how an appliance whose job is to keep noise *out* of the bench ends up putting bench noise into the office:

```fwl
zone wan = [wan0]
zone lan = [lan0]

@xdp(lan)
allow if pkt.proto == udp and pkt.dst_port == 67
allow if pkt.dst_ip == 10.10.0.1

# The bench's own noise stays on the bench.
drop if pkt.dst_ip in 224.0.0.0/4
drop if pkt.dst_ip == 255.255.255.255
drop if pkt.dst_ip == 10.10.0.255
drop if pkt.proto == udp
       and (pkt.dst_port == 137 or pkt.dst_port == 138)

masquerade
redirect to wan

@xdp(wan)
allow if conntrack(pkt).state in [established, related]
default drop
```

`fwl/examples/storm_shield.fw` is this policy, finished, with the office-facing half written out too.

## The box's own addresses: `pkt.to_box`

`allow if pkt.dst_ip == 10.10.0.1` needs the address when you write the policy. Where you do not have it (the LAN takes its address from DHCP, or the host's network configuration owns it) or the box has several, say what you mean instead:

```fwl
zone wan = [wan0]
zone lan = [lan0]

@xdp(lan)
allow if pkt.proto == udp and pkt.dst_port == 67
# SSH and the console, on the box itself and nowhere else.
allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22
allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 443
# Everything else aimed at the box: DNS, NTP, ping.
allow if pkt.to_box
masquerade
redirect to wan

@xdp(wan)
allow if conntrack(pkt).state in [established, related]
default drop
```

`pkt.to_box` is true when the packet's destination is any address the box has, on any interface, its uplink's included; `fd` keeps the list as the kernel has it, so an address a DHCP client gains counts within a second. It is a bool, like the TCP flags: `not pkt.to_box` is every other destination.

Do not write a rule for the box by port alone above the masquerade. `allow if pkt.proto == tcp and pkt.dst_port == 443` takes every HTTPS connection the LAN makes, to the box or to anywhere else, and hands it to the kernel untranslated: it leaves with its private source address and gets no answer. The compiler warns of every `allow` above a `masquerade` that names no destination, and `pkt.to_box` names one. (A box provisioned by 0.17.0 had exactly those two rules; the upgrade to 0.18 rewrites them, [howto](../howto/filter-by-name.md#a-gateway-provisioned-before-018).)

## Port forwarding

```fwl
zone wan = [wan0]
zone lan = [lan0]

@xdp(wan)
# Public TCP/80 lands on the internal web server's 8080.
dnat to 10.10.0.20:8080 if pkt.proto == tcp and pkt.dst_port == 80
redirect to lan if pkt.proto == tcp and pkt.dst_port == 80
allow if conntrack(pkt).state in [established, related]
default drop

@xdp(lan)
masquerade
redirect to wan
```

Two rules, not one, and for the same reason as before: `dnat` rewrites and falls through, `redirect` emits. The reply mapping installed by the `dnat` restores the original public destination on the way back.

Note that the `redirect` rule tests the *original* port. Conditions after a rewrite still read the pre-NAT fields (the emitter captures them up front), so `pkt.dst_port == 80` is still true on the line below the `dnat`.

## Reaching a forward from inside, by the public address

Clients inside often reach a forwarded service by the name that resolves to the public address. From another segment (the LAN reaching a server in the DMZ) the forward is written again in that segment's block, and the server sees the client's own address:

```fwl
zone wan = [wan0]
zone lan = [lan0]
zone dmz = [dmz0]

@xdp(lan)
dnat to 10.0.2.5:443 if pkt.proto == tcp and pkt.dst_ip == 203.0.113.1
  and pkt.dst_port == 443
redirect to dmz if pkt.dst_ip == 203.0.113.1
masquerade
redirect to wan
```

From the server's **own** segment (a DMZ host reaching the DMZ's forward) that is not enough. The server would answer the client directly, from its own address, and the client, which connected to the public address, would throw the answer away. Translate the source too, to the box's address on that segment, so that the server answers the box:

```fwl
zone wan = [wan0]
zone dmz = [dmz0]

@xdp(dmz)
dnat to 10.0.2.5:443 if pkt.proto == tcp and pkt.dst_ip == 203.0.113.1
  and pkt.dst_port == 443
snat to 10.0.2.1 if pkt.proto == tcp and pkt.dst_ip == 203.0.113.1
  and pkt.dst_port == 443
redirect to dmz if pkt.dst_ip in [203.0.113.1/32, 10.0.2.0/24]
masquerade
redirect to wan
```

The `snat` carries the forward's own guard: conditions read the packet as it arrived, so the order of the two rewrites does not matter. The reply needs no rule. It comes back to `10.0.2.1`, and the de-NAT pass undoes both translations, the source NAT's and then the forward's, so the client gets it from `203.0.113.1:443`; the `redirect to dmz` above sends it back in. The server sees the box's address for these connections, which is the price of a hairpin anywhere. Nothing does this for you: f cannot tell from the policy which addresses are on which segment, and whether a server sees its clients' addresses is yours to decide. `einheit-f show nat` lists both mappings of such a connection. [The spec](../FWL_V04_SPEC.md#a-port-forward-from-its-own-segment-hairpin) has the details.

## Things to know before you rely on it

- **`snat` and `masquerade` are port-preserving.** The translated source port equals the original. Ephemeral-port reallocation on collision is not in this version, so two inside hosts using the same source port to the same destination collide.
- **IPv4 only.** A v6 frame is never rewritten and creates no mapping.
- **ICMP.** A source NAT translates a ping and its reply by address. `dnat` leaves ICMP alone. An ICMP error about a translated connection is translated off the datagram it carries, back through both translations of a hairpin ([FWL_V04_SPEC.md § ICMP-error translation](../FWL_V04_SPEC.md#icmp-error-translation-rfc-5508--42)).
- **Through tags and options.** A packet is translated where the rules read it: behind an 802.1Q or 802.1ad tag and an 802.1Q tag behind it, and past IPv4 options ([FWL_V04_SPEC.md § Parse-through](../FWL_V04_SPEC.md#parse-through-what-every-prelude-reads-past)).
- **UDP checksum 0 stays 0.** A computed checksum that folds to zero is stored as `0xffff`, per the RFC.
- **The NAT map is a fixed-size hash and it is pinned.** When it fills, new mappings cannot be installed and return packets have nothing to translate against: existing connections keep working, new ones go out and nothing comes back. Restarting the daemon does *not* clear it. See [recovery.md](../recovery.md#nat-stops-working-for-new-flows).

## Checking your work on a real box

```
$ einheit-f show nat
masquerade source: 198.51.100.9
 PROTO │ TYPE │ ORIG SRC          │ ORIG DST    │ TRANSLATED
 tcp   │ snat │ 10.10.0.132:51234 │ 8.8.8.8:443 │ 198.51.100.9:51234
```

and, for one device behind the translation, `einheit-f show device 10.10.0.132`, which joins through the NAT table, because behind a masquerade the connection table is keyed on the addresses that are on the wire and the device's flows do not appear under its own address at all.

---

Previous: [5. Observability](05-observability.md) · Next: [7. Rate limiting](07-rate-limiting.md)
