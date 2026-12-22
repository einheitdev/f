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

Addresses are written bare, with no quotes. `in` takes a CIDR and means "inside this network". It also takes a list:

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

IPv6 has its own fields, `pkt.src_ip6` and `pkt.dst_ip6`, which are separate rather than overloaded: an address is 32 bits or 128 bits and a rule should say which it meant:

```fwl
@xdp(eth0)
drop if pkt.src_ip6 in 2001:db8::/32
default drop
```

The box's own addresses, whatever they are, are one condition: `pkt.to_box` is true when the destination is any address the box has, in either family. It is how a rule for the box's own services is written when its address comes from DHCP, and it matters most on a gateway ([step 6](06-nat.md#the-boxs-own-addresses-pktto_box)):

```fwl
@xdp(eth0)
allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22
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

`kind` fixes what the table is keyed by: `cidr4` or `cidr6` for prefixes, as here. The exact-match kinds and tables that carry a value are under [Exact matches, identities and selectors](#exact-matches-identities-and-selectors). Everywhere else FWL infers what a value is; a table cannot, because the map is created before any entry exists and an empty table still has to have a key size.

`max` is capacity. It lives in the policy rather than the config because it is a shape the map is created with, so it belongs beside the rules that depend on it. A source file with more prefixes than `max` is **refused, not truncated**, because a blocklist quietly missing entries forwards exactly the traffic it was written to drop.

`source` is a path **on the appliance**, and the file is one prefix per line with `#` comments. The compiler never opens it (it does not run on the box and has no business reading the box's data), so the bundle carries the declaration and `fd` reads the file when it loads the policy. Changing the list means writing the file and reloading, not recompiling.

That also means a table's contents are not the policy's to throw away. Editing a rule says nothing about whether an address is still hostile, so a reload leaves the table alone; `fd` reconciles it against the file by adding and removing individual entries, never by emptying it first. A blocklist that is empty for even a moment is an open firewall, and once something refreshes the file on a timer that moment would come round all day.

If the file is missing, unreadable, empty, or holds more prefixes than `max`, **the load is refused and the previous policy keeps running.** Silently arming a datapath whose blocklist is empty is the failure this is designed against: every rule that matches against the table stops matching, and the box reports perfect health while doing it.

A feed from something real (a threat feed, an IPAM, a table in a database somebody already maintains) is a separate unprivileged process that writes this file. `fd` never learns what a database is: it reads a file of prefixes, and a feeder that cannot reach its server is a feeder that retries rather than a datapath that stalls.

Matching is the ordinary `in`, so a table goes anywhere a CIDR does: under `not`, inside an `or`, in a `def` body, in a helper shared between zones. A table is named once for the whole file and every zone that matches against it means the same set.

Nothing about a table is allowed to be quietly empty. An undeclared name, a `source` that does not exist, a file that resolves to nothing, an entry of the wrong family: each is a compile error naming the table and the line, because a rule that never matches is a hole that nothing on a running box reports.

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

An entry is a prefix or a bare address, which means one host. `table replace` makes the table hold exactly the list it is given, read from the command line or, with `@`, from a file of one prefix per line; it adds the new entries before it removes the old ones, so the table is never briefly empty. `table reload badhosts` re-reads the table's file now, which is what a feeder that writes the file does instead of reloading the whole policy; that one works on any table with a `source`, writable or not.

**The file is still the table.** `fd` writes every change to `source` first, then to the kernel. That is why nothing is lost when the policy reloads, when `fd` restarts, or when the box reboots: each of those rebuilds the table from the file, and the file already has every change. It is also why the file of a writable table belongs to `fd`: edit it with the verbs above, or edit it and run `table reload`, but do not do both at once. A table that is not writable is someone else's file and `fd` will not rewrite it; `table add` on it is refused and says so.

**Keep a writable table's file under `/var/lib/f`.** `fd.service` makes the rest of the filesystem read-only to the daemon, so a write to a table whose `source` is in `/etc` is refused (with the error from the filesystem) and changes nothing.

**Editing the policy keeps the contents.** A table that is still declared under the same name reads the same file, so its contents survive any edit to the rules around it, including an edit that adds a table above it, or one that raises its `max`. A table you stop declaring is dropped from the kernel, and its file stays where it is: declare it again and it comes back as it was.

**What is refused, and why.** Each of these changes nothing and exits non-zero:

- a table the running policy does not declare (the message lists the ones it does);
- an entry of the wrong family, or one that is not an address at all, the whole command is refused, not just the bad entry;
- more entries than `max` leaves room for. A full table never makes room by throwing entries away, because a blocklist that quietly lost entries forwards exactly what it was written to drop. Remove some, or raise `max` and reload the policy;
- a `replace` that would empty the table, or remove more than half of it, unless you add `--force`. A feeder whose database query failed sends exactly that, and the safe reading of "the blocklist is now empty" is "the feeder is broken".

Adding an entry that is already there, or removing one that is not, is not an error; the reply says how many.

Every change and every refusal is written to the journal as a `table audit:` line naming the table, the entries and the time the write took (`journalctl -u fd | grep 'table audit'`). `show tables` says, for each table, how full it is, whether it is writable, and whether it has changed since the policy was loaded. `show status` names the tables that have: once a table changes at runtime, the policy text alone no longer says what the box is enforcing.

A write takes about 6 ms, nearly all of it making the file safe on disk; the change to the kernel map itself takes microseconds. Many entries in one command cost about the same as one, because the file is written once: 200 entries take about 8 ms.

### Exact matches, identities and selectors

A prefix table answers "is this address in one of these networks". Three more kinds answer exact questions, each with a hash instead of a trie:

| `kind` | Keyed by | Matched with | An entry |
|---|---|---|---|
| `ipv4`, `ipv6` | one address | `pkt.src_ip in t` | `192.0.2.10` |
| `port` | a port | `pkt.dst_port in t` | `443` |
| `ident` | an identity (a u32) | `ident(...) in t`, below | `1234` |

`ipv4` and `ipv6` are also the kinds of a table rules write with `remember` (it has a `ttl` instead of a `source`); with a `source` it is fed from a file like any other table. A port table needs the protocol guard any port comparison does.

```fwl
table web_ports {
  kind = port
  max = 64
  source = "/var/lib/f/tables/web_ports.txt"
  writable = true
}

@xdp(eth0)
allow if pkt.proto == tcp and pkt.dst_port in web_ports
default drop
```

**A table can map each address to an identity.** `value = ident` makes every entry carry a number naming what is behind the address: in Kubernetes, the pod's security identity. That table is an *ipcache*, and `ident(<address field>, <table>)` reads it:

```fwl
table ipcache {
  kind = cidr4
  value = ident
  max = 65536
  source = "/var/lib/f/tables/ipcache.txt"
  writable = true
}

table sel_frontend {
  kind = ident
  max = 1024
  source = "/var/lib/f/tables/sel_frontend.txt"
  writable = true
}

table sel_api {
  kind = ident
  max = 1024
  source = "/var/lib/f/tables/sel_api.txt"
  writable = true
}

@xdp(eth0)
allow if ident(pkt.src_ip, ipcache) in sel_frontend and ident(pkt.dst_ip, ipcache) in sel_api and pkt.proto == tcp and pkt.dst_port == 80
default drop
```

That rule is the policy "frontend may reach api on port 80", written once. Which pods are the frontend is data: when a pod starts, stops or is relabelled, something writes the ipcache or a selector and the next packet obeys, with no recompile and no reload.

```
einheit-f table add ipcache 10.0.1.5=1234 10.0.2.9=2000
einheit-f table add sel_frontend 1234
einheit-f table add sel_api 2000
einheit-f table add ipcache 10.0.1.5=999      # relabelled: changed in place
einheit-f table del ipcache 10.0.1.5           # by key, no identity
```

An entry in a value table is `<key>=<identity>`; in the table's file it is `<key> <identity>`, one per line, which is also what `@<file>` reads. Adding a key that is already there with a different identity **changes it in place** (the reply counts it as `updated`), so the address is never briefly unknown between an old identity and a new one, and a full table can still relabel.

**The identity is read by longest prefix.** With `10.0.0.0/16=100` and `10.0.5.0/24=200`, an address in the /24 reads 200 and every other address in the /16 reads 100. That is how a NetworkPolicy `ipBlock` with an `except` is written: the except is a more specific prefix carrying a different identity.

**An address no entry covers reads identity 0, "world".** It is a value, not an absence, so nothing above it has to guess what an unknown address means: `ident(a, t) == 1234` is false, `ident(a, t) != 1234` is true, and `ident(a, t) in sel` is true exactly when `sel` holds 0. A selector that holds 0 is the "from anywhere outside the cluster" selector. For the same reason no entry may *map* to 0 (that would read exactly like a miss), and `table add ipcache 10.0.1.5=0` is refused; use `table del`. A packet that does not carry the address at all (an IPv6 packet asked for `pkt.src_ip`) does not match, as no `pkt.src_ip` comparison does.

An identity compares with `==`, `!=` and `in`: a list like `[1234, 1235]`, or a table of kind `ident`. It does not compare with `<` or `>`: identities are labels, not quantities, and a rule that depended on how they were numbered would break the day the numbering changed. A table with no `value` cannot be read with `ident()`, a selector cannot be matched against an address, and both say so at compile time.

**Many changes, one request.** An agent that writes per pod event sends `table batch` to `fd`'s control socket (opcode 24) instead of one request each: a list of `add`, `del` and `replace` operations over one table or several, applied all or nothing. Each table's file is written once, then the tables change in the order the operations first name them, so listing the selector change before the ipcache change means the datapath never sees a pod's new identity before a selector knows it.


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

Without those parentheses the rule would read "UDP with destination port 137, or anything at all with destination port 138", which is a different rule and one that would not compile: the second half has lost its guard.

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

A tagged frame is parsed through its tag, so every other field means what it means on the inner packet: through an 802.1Q or 802.1ad (`0x88A8`) tag and an 802.1Q tag behind it, where `pkt.vlan_id` and `pkt.vlan_priority` are the outer tag's. On an untagged frame `pkt.vlan_id` is 0. IPv4 options and up to five IPv6 extension headers are read past the same way, so a rule by port matches the port behind them ([FWL_V04_SPEC.md § Parse-through](../FWL_V04_SPEC.md#parse-through-what-every-prelude-reads-past)).

## Truncated and malformed packets

Every field read is bounds-checked. A packet too short to contain the header a rule wants to read does not match that rule, and it does not crash the program; it falls through to the next one. That is the only sane answer at line rate, and it is another reason the default action is the most important line in the file.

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
