# Pin a board to an address

A board on the bench keeps getting a different address out of the DHCP pool and you want it to keep one.

```
$ einheit-f set reservation 52:54:00:f1:00:aa 10.10.0.55 bench-3
 FIELD      │ VALUE
 action     │ set reservation
 mac        │ 52:54:00:f1:00:aa
 address    │ 10.10.0.55
 zone       │ testnet
 written to │ /etc/f/system.yaml
 state      │ written and live (f-confd)
the client keeps its current address until its lease is renewed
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

This and the other output on this page is what a box said: `tests/cli/dhcpbox.py howto` runs it in a container with a real dnsmasq, and a DHCP client with this MAC in a network namespace of its own. The `[OK]` and `[WARN]` tags a terminal without colour adds have been taken out.

The reservation is a change to the system configuration, so it has a confirm window like any other: `confirm` keeps it, and without one it is taken back out after five minutes. Pinning several boards is one session rather than a confirm per board:

```
$ einheit-f
f> configure
f# set reservation 52:54:00:f1:00:aa 10.10.0.55 bench-3
f# set reservation 52:54:00:f1:00:ab 10.10.0.56 bench-4
f# commit confirmed
f> confirm
```

The hostname is optional.

## What just happened

The reservation went into `system.yaml`, next to the range it comes out of, with your comments intact. It is the model that was edited, not the generated dnsmasq config; see [concepts.md](../concepts.md#generated-files-and-why-you-never-edit-them).

You did not have to say which zone. The address is matched against the subnets of the zones that serve DHCP; an address matching none, or more than one, is refused with the candidates named.

## It does not take effect immediately

**The client keeps its current address until its lease renews.** Wait out the lease, or bounce the port. Until then:

```
$ einheit-f show device 52:54:00:f1:00:aa
 FIELD       │ VALUE
 mac         │ 52:54:00:f1:00:aa
 address     │ 10.10.0.132
 hostname    │ bench-3
 zone        │ testnet
 lease       │ holds a lease, 11h left
 first seen  │ >=6s ago
 last seen   │ 0s ago
 reservation │ 10.10.0.55 (not in effect yet — the client keeps 10.10.0.132 until it renews)
```

After the board asked again (here the client was simply run a second time):

```
$ einheit-f show device 52:54:00:f1:00:aa
 FIELD           │ VALUE
 mac             │ 52:54:00:f1:00:aa
 address         │ 10.10.0.55
 hostname        │ bench-3
 zone            │ testnet
 lease           │ holds a lease, 12h left
 first seen      │ >=6s ago
 last seen       │ 0s ago
 reservation     │ 10.10.0.55
 address changes │ 1

$ einheit-f show leases
 NEW │ MAC                 │ ADDRESS    │ HOSTNAME │ ZONE    │ FIRST SEEN │ LAST SEEN │ EXPIRES
     │ 52:54:00:f1:00:aa * │ 10.10.0.55 │ bench-3  │ testnet │       >=6s │        0s │     12h
* has a static reservation
```

`show device` also lists the connections the device has open; they are left out here.

The address may be inside the server's range or outside it, as long as it is on the zone's network. Two devices cannot reserve one address, and a hostname is letters, digits, `-` and `_` (`SC027`).

## From the console

Network › DHCP lists the leases; **make static** on a lease opens the reservation sheet with its MAC, address and name filled in, and **Add reservation** in the Reservations panel opens an empty one. Either way it goes into your candidate of `system.yaml` and through **Review network change**, like every other change made there.

## Only reserved devices

`einheit-f set dhcp static-only testnet on` has the server answer only the devices that have a reservation; see [serve-dhcp-on-a-zone.md](serve-dhcp-on-a-zone.md#only-the-devices-you-listed).

## If f-confd is not running

There is no confirm window, because `f-confd` is what holds one. The state line reads `written, not yet live` and tells you to run `apply system`. Writing the model and regenerating dnsmasq's config are two different events, and only the first one happened.

## Removing it

```
$ einheit-f no reservation 52:54:00:f1:00:aa
 FIELD      │ VALUE
 action     │ remove reservation
 mac        │ 52:54:00:f1:00:aa
 written to │ /etc/f/system.yaml
 state      │ written and live (f-confd)
$ einheit-f confirm
```

Removing one that is not there is an **error**, not a no-op. A MAC typed by hand that matches nothing is something you want to be told about rather than to have quietly succeed:

```
$ einheit-f no reservation 52:54:00:f1:00:ff
error  invalid_edit
no reservation for 52:54:00:f1:00:ff in the system configuration
```

## Doing it by hand instead

The equivalent edit to `system.yaml`:

```yaml
services:
  dhcp:
    - zone: testnet
      range: 10.10.0.100-10.10.0.200
      lease: 12h
      reservations:
        - mac: "52:54:00:f1:00:aa"
          address: 10.10.0.55
          hostname: bench-3
```

followed by `einheit-f check system` and `einheit-f apply system`. A reservation outside the zone's subnet is refused as `SC027`.
