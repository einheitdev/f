# 5. Finding out what is happening

A policy you cannot see the effect of is a policy you cannot tune, and, more to the point, a policy whose failures are invisible. A dropped packet leaves no trace anywhere unless you asked for one.

## `count`

```fwl
@xdp(eth0)
count total
count from_office if pkt.src_ip in 10.0.0.0/8
count ssh_attempts if pkt.proto == tcp and pkt.dst_port == 22
       and pkt.tcp.syn and not pkt.tcp.ack
default drop
```

`count <name>` increments a named counter and **falls through**, so counting does not change what happens to the packet. That makes a counter safe to add to a policy you do not want to disturb.

Because it falls through, position matters in a way that is easy to get wrong: a counter placed after a `drop` counts only the packets that survived it.

```fwl
@xdp(eth0)
count arrived                       # everything
drop if pkt.src_ip in 10.0.0.0/8
count survived_the_office_filter    # only what got past
default allow
```

Both of those are useful; the mistake is writing the second and reading it as the first. Put the total at the top of the block.

**Reading them back: `einheit-f show counters`.** `count` compiles to a slot in the zone's own `fwl_counters_<zone>` map, and the verb reads that map and prints each slot under the name your policy gave it:

```
 ZONE  │ COUNTER                    │ PACKETS
 edge  │ edge_probe                 │       7
 edge  │ edge_never                 │       0
 quiet │ (no count statements)      │       -
```

`show counters <name>` answers for one counter. The names come from the bundle's own generated C: the compiler writes a `// fwl_counter_table:` block into each `<zone>.bpf.c`, and `fd` reads it in the same load that opens the map, so a name and a value always come from the same policy.

Four states are kept apart on purpose, because three of them used to render as the same blank screen. A counter that reads `0` was read and nothing hit it. A zone shown as `(no count statements)` declares none. A zone shown as `(names unknown)` has a map whose slots nobody can name (its generated C is missing), and its counters are deliberately **not** shown as zeros. A zone shown as `(stale table)` has generated C that is not the source of the object that is loaded, so every name it offers would be attached to the wrong slot; none is offered. `show counters <name>` distinguishes them too: a name no policy declares is refused, while a name that was not found in a zone whose table could not be read answers "cannot say whether it exists", which is a different thing.

This verb is not the one that used to be here. The v0.1 `show counters` and `show firewall rules` addressed the single-program firewall, whose `counters` map is not the one your policy writes to; on a v0.4 box they printed "no counters active" and "no rules loaded" beside counters that were moving. `show firewall rules` is still gone, and `clear counters` with it. The rules of the loaded policy are not gone, though: the bundle now carries them per zone and `einheit-f show policy` renders them beside the source, with a verdict on whether the two still agree. They carry no hit counts (a rule and a counter are joined by nothing in that answer, deliberately), so `count` remains the way to measure a rule.

**The same answer on the web UI.** `http://<box>:7542/counters` renders the same table, in the same words, from the same daemon command: a second consumer of one answer, not a second reader of the map. The four states above are four visibly different pages there too; that is asserted rather than assumed (`tests/system/test_ui_counters.py` compares them). The `/policy` page beside it reports what `fd` has **loaded**: each zone's interfaces, the XDP mode measured on them, its redirect and masquerade behaviour, and the counters that zone's loaded policy declares. It does not list rules, and it says so on the page: the daemon holds compiled objects, and there is nothing in the bundle it could be asked for a rule with.

## Counters as evidence

The counters worth having are the ones that let you tell two indistinguishable situations apart. A quiet segment and a broken capture look identical on a screen that only shows what got through.

```fwl
# The office side of a bench gateway. Every drop is counted before it
# happens, so "nothing arrived" and "everything was refused" are
# different numbers rather than the same empty screen.
@xdp(eth0)
count wan_total
count noise_multicast if pkt.dst_ip in 224.0.0.0/4
count noise_broadcast if pkt.dst_ip == 255.255.255.255
count noise_netbios if pkt.proto == udp
       and (pkt.dst_port == 137 or pkt.dst_port == 138)

drop if pkt.dst_ip in 224.0.0.0/4
drop if pkt.dst_ip == 255.255.255.255
drop if pkt.proto == udp
       and (pkt.dst_port == 137 or pkt.dst_port == 138)
default drop
```

`wan_total` at zero and `noise_multicast` at zero mean "the cable is dead". `wan_total` at four hundred thousand and `noise_multicast` at three hundred thousand mean the policy is doing its job. Without the totals both look like a screen full of nothing.

## `log`

```fwl
@xdp(eth0)
log if pkt.proto == tcp and pkt.dst_port == 22 and pkt.tcp.syn
allow if pkt.proto == tcp and pkt.dst_port == 22
default drop
```

`log` writes one fixed-shape event to a BPF ring buffer and falls through. The record carries a timestamp, the rule index, the packet's five-tuple, the action and the zone. Userspace reads the buffer; `einheit-f show log` prints it.

Two limitations to know before you design around it:

- **There is no message and no sampling.** `log` takes no arguments. `log("...", sampled=N)` is named in the v0.1 specification as deferred, and it is still deferred; a page that told you otherwise would be describing something that does not exist. Distinguish rules by the rule index in the record.
- **One matching packet is one event.** A `log` rule on a rule that matches a flood produces a flood of events. Use `count` for volume and `log` for things that should be rare, or gate the `log` behind a rate limit; see [step 7](07-rate-limiting.md).

## What a zone allowed and dropped: `stats`

*Since 0.16.*

`count` counts what you asked about. What nobody asked about is the first thing anybody wants to see: of everything that arrived on this zone, how much went through and how much was dropped. Until now the only answer was the interface's own counters, which say what arrived and nothing of what became of it.

```fwl
zone wan = [wan0] { stats = on }
zone lan = [lan0] { stats = on }

@xdp(wan)
allow if conntrack(pkt).state == established
default drop

@xdp(lan)
masquerade
redirect to wan
```

`stats = on` goes in a block after the zone's interface list. The zone's program then counts, in packets and bytes, every verdict it returns: handed on to the box's own stack (`pass`), dropped (`drop`), or sent on to another zone (`redirect`). `einheit-f show zones` shows them as what a person asks for, allowed (pass and redirect together) and dropped:

```
 ZONE │ INTERFACES │ ATTACHED │ MODE   │ REDIRECTS TO │ MASQ │        ALLOWED │        DROPPED
 wan  │ wan0       │ wan0     │ native │ -            │ no   │ 48211 (61.2MB) │ 1907 (114.4KB)
 lan  │ lan0       │ lan0     │ native │ wan          │ yes  │  31876 (2.9MB) │         0 (0B)
 dmz  │ dmz0       │ dmz0     │ native │ -            │ no   │              - │              -
```

Three things to know about the numbers.

- **They count what the program did, whatever decided it.** A drop by a rule, by the default, by a masquerade that had no port left, by a route that does not exist: all are `drop`. That is the point of them. `count` and the drop events below say which rule; this says how much, and the difference between the two is the drops no rule made.
- **A zone that does not count shows `-`, not `0`.** `dmz` above has no `stats`. Zero is a measurement, and it is only shown where one was made. On a box where no zone asks, the two columns are not there at all.
- **A reload starts them again**, as it does `count`'s counters: they are a tally of what the running policy did.

It is off unless you ask because it is not quite free. On the machine it was measured on, counting cost about a nanosecond a packet, which is inside the measurement's own noise ([performance.md](../performance.md#what-the-verdict-counters-and-drop-events-cost-a-firewall-zone)); it has not been measured on the 10 GbE rig, and a policy that does not ask compiles to exactly what it did before.

The same word works on an `endpoints` zone (`endpoints pods { stats = on }`), where each of the zone's two programs keeps its own tally: what its pods sent, and what they were sent.

## Why was it dropped: `drop_events`

*Since 0.16 on an ordinary zone; an `endpoints` zone has had it since 0.8.*

A counter says how many. It cannot say which packet, from where, or which line of the policy refused it, and that is usually the question.

```fwl
table blocked { kind = cidr4  max = 1024  source = "/etc/f/blocked.txt" }
zone wan = [wan0] { drop_events = on  stats = on }

@xdp(wan)
allow if conntrack(pkt).state == established
drop if pkt.src_ip in blocked
allow if pkt.proto == tcp and pkt.dst_port == 443
default drop
```

With `drop_events = on` the zone's program writes a record for each packet a `drop` rule or the `default drop` refuses: the rule, the interface it arrived on, the addresses, protocol and ports, and the TCP flags. `einheit-f show drops` prints the most recent:

```
 TIME     │ ZONE │ IF   │ PROTO │ SOURCE              │ DESTINATION    │ FLAGS │ RULE
 10:04:31 │ wan  │ wan0 │ tcp   │ 203.0.113.7:51422   │ 192.0.2.10:22  │ syn   │ default drop (line 8)
 10:04:33 │ wan  │ wan0 │ tcp   │ 198.51.100.20:40112 │ 192.0.2.10:443 │ syn   │ drop if pkt.src_ip in blocked (line 6)
since the policy was loaded: 2 recorded, 0 past the rate (dropped, not recorded), 0 lost to a full ring
```

The rule is named as you wrote it, with its line in the policy. A drop recorded by a policy you have since replaced is not pinned on the new policy's rule of the same number: it reads `rule 3 of an earlier policy`.

**A flood of drops does not become a flood of records.** `on` means at most 100 records a second for the whole box, across every zone that records. Past that, packets are still dropped and still counted, but not recorded, and the last line of `show drops` says how many: `recorded` is what you can see, `suppressed` what the rate left out, `lost` what was written and never read (only if `fd` is not running). The three add up to every drop your rules made. `drop_events = 20` is another rate, 1 to 1000000; every zone that records must name the same one, because the budget is the box's.

What it records, exactly:

- A packet a `drop` rule dropped (a `drop ... limited by` rule when it fires), or the block's `default drop`.
- Not a packet that was allowed, redirected or passed on. Those write nothing and cost nothing extra: the recording code is reached only through a drop.
- Not a drop no rule made: a masquerade refused, a redirect with no route. Those have counters of their own (`show nat`, the routing tally) and show up in `stats` as the difference between `drop` and the drop events' total.
- The packet as it stood when it was dropped: a reply already translated back to the inside host it was for, a packet a `dnat` rule above had already rewritten.

Two limits. A zone whose `@xdp` block is a `def` function cannot record, because a drop event names a rule and a function has none (`stats` works there). And the records live in `fd`'s memory, the last 2048: a restart of `fd` starts empty.

## What the box does with a flood of events

Worth knowing because it changes what you can trust. journald's default answer to a high event rate is to discard silently, and a broadcast storm is exactly a high event rate, so the default throws away the minute most worth having.

`apply system` writes a journald drop-in with the rate limiter disabled, leaving the disk cap as the only bound. That is the right trade for a box whose job is recording what happened on a hostile segment. `einheit-f show storage` reports how many messages have been dropped; a non-zero number there means something put the limiter back.

Do not lean on that counter, though. journald writes its "suppressed N messages" record at the *end* of the rate-limit interval and *lazily*, on the next message from that source, so a box that goes quiet after a storm never records that it dropped anything at all. That is an argument for turning the limiter off, not for watching the number.

---

Previous: [4. Stateful policy](04-stateful.md) · Next: [6. NAT](06-nat.md)
