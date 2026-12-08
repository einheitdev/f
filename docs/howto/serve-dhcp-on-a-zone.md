# Serve DHCP on a zone

The devices behind one of the box's ports should get their addresses from it, the way they did from the router it replaces. That is one command, or one sheet in the console (Network › DHCP), and everything else on this page is optional.

Everything quoted below was said by a real box: `tests/cli/dhcpbox.py howto` runs these commands in a container with a real dnsmasq and a real DHCP client in a network namespace of its own, and prints them. The `[OK]` and `[--]` tags a terminal without colour adds have been taken out.

## The one command

The zone needs a port with a static address first (`set address lan0 10.10.0.1/24`); the server hands out addresses on that port's network.

```
$ einheit-f set dhcp lan 10.10.0.100-10.10.0.150 12h
 FIELD       │ VALUE
 zone        │ lan
 action      │ serve dhcp
 value       │ 10.10.0.100-10.10.0.150 lease 12h
 applied     │ yes
 persisted   │ /etc/f/system.yaml
 reloaded    │ yes
 applied via │ f-confd
 revision    │ 2
 service     │ f-dnsmasq.service: now RUNNING — it was STOPPED before this apply
live but NOT CONFIRMED: reverts in 5 min unless confirmed
`confirm` keeps it, `rollback now` puts the previous system configuration back
at once
if you have just cut your own access, do nothing and wait: it reverts by itself
the next change is refused while this one waits; several share one window when
made inside `configure`

$ einheit-f confirm
 FIELD     │ VALUE
 status    │ confirmed
 confirmed │ system change by root
kept: the revert timer is disarmed
```

There is no interface argument. The server answers on the ports of the zone and on no other, and which those are is worked out again every time the configuration is generated ([concepts.md](../concepts.md#zone-to-service-why-the-rogue-dhcp-leak-is-inexpressible)).

Check that a device gets a lease before you `confirm`. Without the confirm the server is taken out again after five minutes.

The policy has to let the requests in. A zone that serves DHCP needs `allow if pkt.proto == udp and pkt.dst_port == 67` above anything that drops or redirects; see [give-a-zone-internet-access.md](give-a-zone-internet-access.md#if-the-bench-stops-getting-addresses-the-moment-you-load-this).

## What a client is handed

`show dhcp` says it, with the defaults applied and said to be defaults:

```
$ einheit-f show dhcp
 DHCP         │ testnet
 answers on   │ lan0
 subnet       │ 10.10.0.0/24
 ranges       │ 10.10.0.100-10.10.0.200
 lease        │ 12h
 clients      │ any device
 gateway      │ 10.10.0.1 (this box)
 dns          │ 10.10.0.1 (this box)
 ntp          │ none handed out
 reservations │ 0
 leases held  │ 1
```

| What | Default | To change it |
|---|---|---|
| Address ranges | none: a server needs one | `set dhcp <zone> <pool>[,<pool>...] [<lease>]`, a pool being `<first>-<last>` or a prefix ([below](#a-whole-network)) |
| Lease time | 12h | `set dhcp lease <zone> <time>`, or the third word of `set dhcp`. Two minutes is the shortest a client gets. |
| Gateway (router) | this box's address on the zone | `set dhcp gateway <zone> <address>` |
| DNS servers | this box, **if** it forwards DNS on the zone (`set dns <zone>`); otherwise none | `set dhcp dns <zone> <server>...` |
| NTP servers | this box, **if** it serves time on the zone (`set ntp <zone> serve`); otherwise none | `set dhcp ntp <zone> <server>...` |
| Domain | none | `set dhcp domain <zone> <domain>` |
| DNS search list | none | `set dhcp search <zone> <domain>...` |
| Any other option | none | `set dhcp option <zone> <number> <value>`, `no dhcp option <zone> <number>` |
| Who is answered | any device | `set dhcp static-only <zone> on` |

Each of the `set dhcp <what> <zone>` verbs with nothing after the zone puts the default back.

The DNS default is worth reading twice. A server on a zone where the box forwards no DNS hands out **no** resolver, and `check system` says so (`SC037`). It used to hand out the box's own address regardless, and a client pointed at an address that answers nothing on port 53 waits out a timeout for every name.

Several changes are one session and one confirm window:

```
$ einheit-f
f> configure
f# set dhcp testnet 10.10.0.100-10.10.0.149,10.10.0.160-10.10.0.200 8h
f# set dhcp domain testnet bench.example
f# set dhcp search testnet bench.example example.com
f# set dhcp ntp testnet 10.10.0.7
f# set dhcp option testnet 66 10.10.0.5
f# set dhcp option testnet 67 pxelinux.0
f# show diff system
    18  services:
    19    dhcp:
    20      - zone: testnet
-   21        range: 10.10.0.100-10.10.0.200
-   22        lease: 12h
+   21        range: 10.10.0.100-10.10.0.149, 10.10.0.160-10.10.0.200
+   22        lease: 8h
    23        reservations:
    24          - mac: "52:54:00:f1:00:aa"
    25            address: 10.10.0.55
    26            hostname: bench-3
+   27        domain: bench.example
+   28        search: [bench.example, example.com]
+   29        ntp_servers: [10.10.0.7]
+   30        options:
+   31          66: "10.10.0.5"
+   32          67: "pxelinux.0"
    33    dns:
f# commit confirmed
f> confirm
```

and afterwards:

```
$ einheit-f show dhcp testnet
 DHCP         │ testnet
 answers on   │ lan0
 subnet       │ 10.10.0.0/24
 ranges       │ 10.10.0.100-10.10.0.149, 10.10.0.160-10.10.0.200
 lease        │ 8h
 clients      │ any device
 gateway      │ 10.10.0.1 (this box)
 dns          │ 10.10.0.1 (this box)
 ntp          │ 10.10.0.7
 domain       │ bench.example
 search       │ bench.example, example.com
 option 66    │ 10.10.0.5 (TFTP server name)
 option 67    │ pxelinux.0 (boot file name)
 reservations │ 1
 leases held  │ 1
 RESERVED FOR      │ ADDRESS    │ HOSTNAME
 52:54:00:f1:00:aa │ 10.10.0.55 │ bench-3
```

A client that asked after that was given exactly this (a busybox `udhcpc`, printing what it received): address `10.10.0.55`, lease `28800`, router `10.10.0.1`, DNS `10.10.0.1`, NTP `10.10.0.7`, domain `bench.example`, search `bench.example example.com`, TFTP server `10.10.0.5`, boot file `pxelinux.0`.

### Two ranges

A pool with a hole in it is two pools, separated by a comma: `10.10.0.100-10.10.0.149,10.10.0.160-10.10.0.200`. All of them are on the zone's one network; pools that overlap are refused (`SC036`). A zone has one network, so pools on different subnets behind one port are not something this model has words for.

### A whole network

A pool may be written as a prefix: every host address of that network is handed out, except the network address, the broadcast address and the box's own address on the zone's ports. A LAN of 510 devices behind a port at `192.168.0.1/23`:

```
$ einheit-f set address lan0 192.168.0.1/23
$ einheit-f set dhcp lan 192.168.0.0/23
$ einheit-f show dhcp lan
 DHCP         │ lan
 answers on   │ lan0
 subnet       │ 192.168.0.0/23
 ranges       │ 192.168.0.0/23
 hands out    │ 192.168.0.2-192.168.1.254
 ...
```

`system.yaml` keeps `range: 192.168.0.0/23` as written, and the generated dnsmasq file has the addresses: `dhcp-range=set:zone_lan,192.168.0.2,192.168.1.254,255.255.254.0,43200`. A box whose address is in the middle of the network splits the pool in two around it. A prefix and a pair mix on one line (`192.168.0.0/24,192.168.2.100-192.168.2.150`), and the rules for pairs hold for a prefix too: it must lie inside the zone's own subnet (a `/23` on a port that is a `/24` is refused, naming both) and must not overlap another pool.

What is refused, in the words the CLI and the console both use:

| You write | You are told |
|---|---|
| `192.168.0.4/31`, `192.168.0.7/32` | `192.168.0.4/31 is too small to hand addresses out of: a prefix needs to be /30 or wider` |
| `192.168.0.5/23` | `192.168.0.5/23 has host bits set: the network is 192.168.0.0/23` |
| `192.168.0.0/23` on a port at `192.168.0.1/24` | `dhcp range 192.168.0.0/23 is outside zone 'lan' subnet 192.168.0.0/24` |
| `192.168.0.0/24,192.168.0.100-192.168.0.150` | `dhcp ranges on zone 'lan' overlap: 192.168.0.0/24 and 192.168.0.100-192.168.0.150` |

### Options by number

For what has no verb of its own. The value is what dnsmasq reads after `dhcp-option=<number>,`: an address, a text, or several separated by commas.

| For | Command |
|---|---|
| Network boot (PXE): where the boot server is, and which file | `set dhcp option lan 66 10.10.0.5` and `set dhcp option lan 67 pxelinux.0` |
| Classless static routes: a network behind another router on the segment | `set dhcp option lan 121 10.20.0.0/16,10.10.0.254` |
| Proxy auto-configuration | `set dhcp option lan 252 http://wpad.example/wpad.dat` |

The options the model has a key for are refused here, so that one fact is not written in two places:

```
$ einheit-f set dhcp option testnet 6 9.9.9.9
error[SC035]: 33:9: dhcp on zone 'testnet': option 6 is not set by number
  hint: use dns_servers:
nothing was changed
```

So is a value that is not what its key holds, before it reaches the generated file:

```
$ einheit-f set dhcp gateway testnet 10.77.0.1
error[SC033]: 20:13: dhcp on zone 'testnet': gateway 10.77.0.1 is outside the zone's subnet 10.10.0.0/24
  hint: a client can only reach a router on its own segment
nothing was changed
```

### Only the devices you listed

```
$ einheit-f set dhcp static-only testnet on
 FIELD       │ VALUE
 zone        │ testnet
 action      │ answer reserved devices only
 value       │ on
 applied     │ yes
 persisted   │ /etc/f/system.yaml
 reloaded    │ yes
 applied via │ f-confd
 revision    │ 5
 service     │ f-dnsmasq.service: already running, nothing to do
 note        │ a device with no reservation gets no answer from this server; `set reservation` lists one
```

A device with no reservation ([pin-an-address-to-a-board.md](pin-an-address-to-a-board.md)) then gets no answer at all from this server: not a refusal, silence. It is not a security boundary (a device can give itself an address); it keeps an unknown device from being configured by this box.

## Names

A device that sends a hostname with its request, or has one in its reservation, can be looked up by that name through this box, when the box forwards DNS on a zone (`set dns <zone>`): the DHCP server and the forwarder are one dnsmasq. Asked from a client on the bench:

```
$ nslookup bench-3 10.10.0.1
Name:	bench-3
Address: 10.10.0.55
```

With `set dhcp domain testnet bench.example` the same device is also `bench-3.bench.example`. Without a forwarder there is nobody to ask, and the names are only in `show leases`.

## Who has an address

```
$ einheit-f show leases
 NEW │ MAC                 │ ADDRESS    │ HOSTNAME │ ZONE    │ FIRST SEEN │ LAST SEEN │ EXPIRES
     │ 52:54:00:f1:00:aa * │ 10.10.0.55 │ bench-3  │ testnet │       >=6s │        0s │     12h
* has a static reservation
```

[identify-a-device.md](identify-a-device.md) is the page about that view.

## In the console

Network › DHCP is the same thing in a browser ([dashboard.md](../dashboard.md#dhcp)): the servers with what each hands out, the reservations, and the leases, which refresh by themselves. **Add server** and a row's **Change** open a sheet with the fields of the table above; a lease has **make static**, which opens the reservation sheet with the lease's MAC, address and name filled in. Nothing is written to the box from there: every save is an edit of your candidate of `system.yaml`, and **Review** takes it through the check, the apply with a confirm window, and the confirm.

## Turning it off

```
$ einheit-f no dhcp lan
$ einheit-f confirm
```

The zone's reservations go with the server. When that was the last thing dnsmasq served, the unit is stopped in the same apply; when the box still forwards DNS, it keeps running and answers no DHCP.

## What is not there

- **IPv6.** The server is IPv4. A zone whose `ipv6:` is `ra` has router advertisements sent into it and its devices configure themselves from the prefix (SLAAC, with the DNS server by stateless DHCPv6); there are no DHCPv6 leases, ranges or reservations, and `show leases` says how many DHCPv6 lines it skipped if a lease file ever holds one.
- **Releasing a lease.** dnsmasq has no command that takes a lease back, and a device that was not told goes on using the address. Remove the reservation or shorten the lease time.
- **A relay.** The box answers on its own ports; it does not forward requests to a DHCP server elsewhere.
- **Options per device.** Options are per zone. A reservation is an address and a name.

## Doing it by hand instead

The same in `system.yaml` ([reference/system-yaml.md](../reference/system-yaml.md#dhcp)):

```yaml
services:
  dhcp:
    - zone: testnet
      range: 10.10.0.100-10.10.0.149, 10.10.0.160-10.10.0.200
      lease: 8h
      domain: bench.example
      search: [bench.example, example.com]
      ntp_servers: [10.10.0.7]
      options:
        66: "10.10.0.5"
      static_only: true
```

followed by `einheit-f check system` and `einheit-f apply system confirmed`. What dnsmasq is given for it, in `/etc/f/generated/dnsmasq.conf` (generated, never edited):

```
dhcp-range=set:zone_testnet,10.10.0.100,10.10.0.149,255.255.255.0,28800
dhcp-range=set:zone_testnet,10.10.0.160,10.10.0.200,255.255.255.0,28800
# static only: a device with no reservation is not answered
dhcp-ignore=tag:lan0,tag:!known
dhcp-option=tag:zone_testnet,option:router,10.10.0.1
dhcp-option=tag:zone_testnet,option:dns-server,10.10.0.1
dhcp-option=tag:zone_testnet,option:ntp-server,10.10.0.7
domain=bench.example,10.10.0.0/24
dhcp-option=tag:zone_testnet,option:domain-search,bench.example,example.com
dhcp-option=tag:zone_testnet,66,10.10.0.5
```
