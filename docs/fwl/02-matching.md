# 2. Matching on what is in the packet

Step 1 used two fields. This is the rest of them, and the operators that work on them.

## Addresses and networks

```fwl
@xdp(eth0)
drop if pkt.src_ip == 203.0.113.9
drop if pkt.src_ip in 10.0.0.0/8
allow if pkt.dst_ip in 192.168.1.0/24
default drop
```

Addresses are written bare — no quotes. `in` takes a CIDR and means "inside this network". It also takes a list:

```fwl
@xdp(eth0)
allow if pkt.src_ip in [10.0.0.5, 10.0.0.6, 10.0.0.7]
drop if pkt.proto == tcp and pkt.dst_port in [23, 135, 445]
default drop
```

and a range, for ports:

```fwl
@xdp(eth0)
allow if pkt.proto == tcp and pkt.dst_port in 8000..8100
default drop
```

IPv6 has its own fields, `pkt.src_ip6` and `pkt.dst_ip6`, which are separate rather than overloaded — an address is 32 bits or 128 bits and a rule should say which it meant:

```fwl
@xdp(eth0)
drop if pkt.src_ip6 in 2001:db8::/32
default drop
```

## Long lists of addresses: tables

A rule is code. Twenty of them is fine; two thousand is a chain of two thousand comparisons the box walks for every packet, and on the rig that is 12% of line rate against 99% for an empty policy. A **table** is the same intent as data: one lookup against a prefix trie, at a cost that does not depend on how many prefixes are in it. Measured, 50,000 prefixes cost what 1,000 cost, and both cost what none cost.

```fwl
table corporate_blocklist {
  kind = cidr4
  max = 100000
  source = "/var/lib/f/feeds/blocklist.txt"
}

@xdp(eth0)
drop if pkt.src_ip in corporate_blocklist
default allow
```

`kind`, `max` and `source` are required. A fourth, `writable`, is described under [Changing a table while it runs](#changing-a-table-while-it-runs).

`kind` is `cidr4` or `cidr6` and fixes the key width. Everywhere else FWL infers what a value is; a table cannot, because the map is created before any entry exists and an empty table still has to have a key size.

`max` is capacity. It lives in the policy rather than the config because it is a shape the map is created with, so it belongs beside the rules that depend on it. A source file with more prefixes than `max` is **refused, not truncated** — a blocklist quietly missing entries forwards exactly the traffic it was written to drop.

`source` is a path **on the appliance**, and the file is one prefix per line with `#` comments. The compiler never opens it — it does not run on the box and has no business reading the box's data — so the bundle carries the declaration and `fd` reads the file when it loads the policy. Changing the list means writing the file and reloading, not recompiling.

That also means a table's contents are not the policy's to throw away. Editing a rule says nothing about whether an address is still hostile, so a reload leaves the table alone; `fd` reconciles it against the file by adding and removing individual entries, never by emptying it first. A blocklist that is empty for even a moment is an open firewall, and once something refreshes the file on a timer that moment would come round all day.

If the file is missing, unreadable, empty, or holds more prefixes than `max`, **the load is refused and the previous policy keeps running.** Silently arming a datapath whose blocklist is empty is the failure this is designed against: every rule that matches against the table stops matching, and the box reports perfect health while doing it.

A feed from something real — a threat feed, an IPAM, a table in a database somebody already maintains — is a separate unprivileged process that writes this file. `fd` never learns what a database is: it reads a file of prefixes, and a feeder that cannot reach its server is a feeder that retries rather than a datapath that stalls.

Matching is the ordinary `in`, so a table goes anywhere a CIDR does — under `not`, inside an `or`, in a `def` body, in a helper shared between zones. A table is named once for the whole file and every zone that matches against it means the same set.

Nothing about a table is allowed to be quietly empty. An undeclared name, a `source` that does not exist, a file that resolves to nothing, an entry of the wrong family — each is a compile error naming the table and the line, because a rule that never matches is a hole that nothing on a running box reports.

An alias gives one table a second name, which is what lets a block of policy pasted from somewhere else keep the vocabulary it was written with:

```fwl
table corporate_blocklist {
  kind = cidr4
  max = 100000
  source = "/var/lib/f/feeds/blocklist.txt"
}

table badhosts = corporate_blocklist

@xdp(eth0)
drop if pkt.src_ip in badhosts
default allow
```

`badhosts` and `corporate_blocklist` are one table with one set of contents. The alias sits with the pasted block and can be deleted with it.

### Changing a table while it runs

A table declared `writable = true` can be changed on a running box, one entry at a time or all at once, without recompiling or reloading anything. The next packet sees the change.

```fwl
table badhosts {
  kind = cidr4
  max = 10000
  source = "/var/lib/f/tables/badhosts.txt"
  writable = true
}

@xdp(eth0)
drop if pkt.src_ip in badhosts
default allow
```

```
einheit-f table add badhosts 203.0.113.7 198.51.100.0/24
einheit-f table del badhosts 203.0.113.7
einheit-f table replace badhosts @/tmp/todays-list.txt
einheit-f show table badhosts
einheit-f show tables
```

An entry is a prefix or a bare address, which means one host. `table replace` makes the table hold exactly the list it is given, read from the command line or, with `@`, from a file of one prefix per line; it adds the new entries before it removes the old ones, so the table is never briefly empty. `table reload badhosts` re-reads the table's file now, which is what a feeder that writes the file does instead of reloading the whole policy — that one works on any table with a `source`, writable or not.

**The file is still the table.** `fd` writes every change to `source` first, then to the kernel. That is why nothing is lost when the policy reloads, when `fd` restarts, or when the box reboots: each of those rebuilds the table from the file, and the file already has every change. It is also why the file of a writable table belongs to `fd` — edit it with the verbs above, or edit it and run `table reload`, but do not do both at once. A table that is not writable is someone else's file and `fd` will not rewrite it; `table add` on it is refused and says so.

**Keep a writable table's file under `/var/lib/f`.** `fd.service` makes the rest of the filesystem read-only to the daemon, so a write to a table whose `source` is in `/etc` is refused (with the error from the filesystem) and changes nothing.

**Editing the policy keeps the contents.** A table that is still declared under the same name reads the same file, so its contents survive any edit to the rules around it — including an edit that adds a table above it, or one that raises its `max`. A table you stop declaring is dropped from the kernel, and its file stays where it is: declare it again and it comes back as it was.

**What is refused, and why.** Each of these changes nothing and exits non-zero:

- a table the running policy does not declare (the message lists the ones it does);
- an entry of the wrong family, or one that is not an address at all — the whole command is refused, not just the bad entry;
- more entries than `max` leaves room for. A full table never makes room by throwing entries away, because a blocklist that quietly lost entries forwards exactly what it was written to drop. Remove some, or raise `max` and reload the policy;
- a `replace` that would empty the table, or remove more than half of it, unless you add `--force`. A feeder whose database query failed sends exactly that, and the safe reading of "the blocklist is now empty" is "the feeder is broken".

Adding an entry that is already there, or removing one that is not, is not an error; the reply says how many.

Every change and every refusal is written to the journal as a `table audit:` line naming the table, the entries and the time the write took (`journalctl -u fd | grep 'table audit'`). `show tables` says, for each table, how full it is, whether it is writable, and whether it has changed since the policy was loaded. `show status` names the tables that have: once a table changes at runtime, the policy text alone no longer says what the box is enforcing.

A write takes about 6 ms, nearly all of it making the file safe on disk; the change to the kernel map itself takes microseconds.

## Ports and protocols

`pkt.proto` takes `tcp`, `udp`, `icmp` or `icmp6`. `pkt.src_port` and `pkt.dst_port` are 16-bit and need a TCP-or-UDP guard.

```fwl
@xdp(eth0)
allow if pkt.proto == udp and pkt.src_port == 53
drop if pkt.proto == icmp
default drop
```

## Comparison and composition

`==`, `!=`, `<`, `<=`, `>`, `>=` and `in`. Ordered comparison is only meaningful on numbers, so `pkt.src_ip < 10.0.0.5` is a type error rather than a surprising answer about byte order.

Conditions compose with `and`, `or` and parentheses. `and` binds tighter than `or`, so parenthesise anything you would have to think about:

```fwl
@xdp(eth0)
drop if pkt.proto == udp
       and (pkt.dst_port == 137 or pkt.dst_port == 138)
default drop
```

Without those parentheses the rule would read "UDP with destination port 137, or anything at all with destination port 138", which is a different rule and one that would not compile — the second half has lost its guard.

## TCP flags

All eight, as booleans:

```
pkt.tcp.syn  pkt.tcp.ack  pkt.tcp.fin  pkt.tcp.rst
pkt.tcp.psh  pkt.tcp.urg  pkt.tcp.ece  pkt.tcp.cwr
```

A bare flag field is a valid condition on its own; there is no truthiness coercion for anything else.

```fwl
@xdp(eth0)
# A connection attempt is SYN without ACK. The `and not` matters: a
# SYN-ACK is a *reply*, and treating it as an attempt makes every
# established conversation look like a new one.
count attempts if pkt.proto == tcp and pkt.tcp.syn
       and not pkt.tcp.ack
# Nobody sends SYN and FIN together except a scanner.
drop if pkt.proto == tcp and pkt.tcp.syn and pkt.tcp.fin
default allow
```

## ICMP

```fwl
@xdp(eth0)
# Echo request, so ping works.
allow if pkt.proto == icmp and pkt.icmp.type == 8
# Fragmentation needed, which is what path-MTU discovery runs on.
# Dropping this gives you a network where ping works and every large
# transfer hangs.
allow if pkt.proto == icmp and pkt.icmp.type == 3
       and pkt.icmp.code == 4
default drop
```

ICMPv6 is `pkt.icmp6.type` and `pkt.icmp6.code`, guarded by `pkt.proto == icmp6`. The canonical rule you will want is neighbour discovery, without which a v6 segment does not work at all:

```fwl
@xdp(eth0)
allow if pkt.proto == icmp6 and pkt.icmp6.type in [133, 134, 135, 136]
default drop
```

## VLAN

```fwl
@xdp(eth0)
allow if pkt.vlan_id == 42
drop if pkt.vlan_priority >= 6
default drop
```

A tagged frame is parsed through its 802.1Q header, so every other field means what it means on the inner packet. On an untagged frame `pkt.vlan_id` is 0.

## Truncated and malformed packets

Every field read is bounds-checked. A packet too short to contain the header a rule wants to read does not match that rule, and it does not crash the program — it falls through to the next one. That is the only sane answer at line rate, and it is another reason the default action is the most important line in the file.

## What a policy of this shape looks like finished

```fwl
# Bench appliance: management from the jump host, and nothing else.
@xdp(eth0)

# Ping, both directions of the diagnostic, and the frag-needed that
# large transfers depend on.
allow if pkt.proto == icmp and pkt.icmp.type in [0, 8]
allow if pkt.proto == icmp and pkt.icmp.type == 3

# Management, from one host.
allow if pkt.proto == tcp and pkt.src_ip == 10.0.0.5
       and pkt.dst_port == 22

# The Windows file-sharing ports, which on a flat office L2 arrive
# constantly and are never wanted here.
drop if pkt.proto == udp
       and (pkt.dst_port == 137 or pkt.dst_port == 138)
drop if pkt.proto == tcp and pkt.dst_port in [139, 445]

default drop
```

---

Previous: [1. A first policy](01-first-policy.md) · Next: [3. Zones](03-zones.md)
