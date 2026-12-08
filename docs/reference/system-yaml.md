# `system.yaml` reference

`/etc/f/system.yaml` is the one place the box's zones, and whichever parts of its network f owns, are described. Everything else f writes (the networkd units, the dnsmasq config, the chrony config, the forwarding sysctl) is generated from it. `deploy/system.yaml.example` is this document as a commented file.

On the f appliance f owns the whole network. On a VM or server that already had one, f owns only the zones and the firewall, and the host keeps everything else: see [`addressing`](#addressing).

You can edit it directly, and you can edit it with the CLI: `set zone`, `set interface zone`, `set address`, `set dhcp`, `set dns`, `set reservation` and their `no` counterparts change the one line they are about and leave your comments, your ordering and your formatting exactly as they were. Both are the same document; there is no second copy. See [cli.md](cli.md#the-system-configuration) for which keys have a verb: `set gateway` writes `gateway:`, `set address` writes `address6:` as well as `address:`, `set route` writes `routes:`, and `set ntp` writes `services.ntp`.

Validate with `einheit-f check system`; every diagnostic code is in [error-codes.md](error-codes.md).

Which parts of this document a box may use at all is decided outside it, in `/etc/f/features.yaml` ([features.md](features.md)). On a box where a feature is off, a key that belongs to it is refused (`FT010`), not ignored: `services.dhcp` with `dhcp` off, `hostname` with `identity` off, and so on. With no features file every key here is available.

---

## `addressing`

```yaml
addressing: external        # or f; the default for every interface
interfaces:
  ens5:
    zone: wan               # external: the host addresses it
  lab0:
    addressing: f           # this one port is f's
    path: "pci-0000:00:06.0"
    address: 10.10.0.1/24
    zone: lab
```

Who configures a port's name, addresses, MTU, routes and IPv6 autoconfiguration.

| Value | f does | f does not |
|---|---|---|
| `f` | generates `10-f-<iface>.link` and `.network` (name pinning, address, gateway, routes, VLANs, the IPv6 stance's sysctls) and reloads networkd when they change | nothing |
| `external` | puts the port in its zone, attaches the firewall to it, and binds zone services to it | write any networkd unit for it (not even the empty "unconfigured" one), change its address, MTU or routes, set its IPv6 sysctls, or run `networkctl` for it |

`addressing` is this document's statement, and the document can be edited. The [`interfaces` feature](features.md#features-and-addressing) is the gate above it: on a box where it is off, every port must be `external`, and a document that says `f` for one, or does not say, is refused (`FT011`).

It can be set at top level, where it is the default for every interface, and on an interface, where it overrides that default. Both levels exist because the common cloud VM needs one line for all of its ports, and a VM that also serves DHCP on a lab port needs f to own that one port while cloud-init owns the uplink.

The top-level value also decides who owns the host's identity. With `addressing: external` at top level the hostname and timezone are the host's, and f runs no `hostnamectl` or `timedatectl`.

What else changes on an `external` port:

- **The key is the name the host already uses.** It is not renamed, so `mac:` and `path:` are optional (`SC004` does not apply). If you do give one, nothing is written from it; `show system` only checks that the port with that name carries it.
- **Anything f would have to write is refused, not ignored.** That covers `address`, `address6`, `gateway`, `vlan` and `parent` (`SC081`), a route that names the port (`SC082`), and `hostname` or `timezone` in an external document (`SC083`). It also covers `ipv6: ra` anywhere in a document that has an external port (`SC084`), because being the v6 router turns on IPv6 forwarding for the whole host, and the kernel then ignores the router advertisements those ports take their addresses from. An f-owned VLAN cannot ride on an external parent (`SC085`).
- **The host-wide IPv6 defaults are left alone.** `net.ipv6.conf.default.*` and `all.accept_ra`/`autoconf` are written only when every port is f's. `all.forwarding = 0` is still written, because v6 forwarding is the firewall's business.
- **DHCP and NTP servers need an f-owned port in their zone.** The server must know the subnet it serves, and on an external port it does not. `SC024`/`SC043` say so.
- **Switching a port from `f` to `external` removes the units f wrote for it before**, so they stop outranking the host's own. f does not reload networkd to make that take effect, so the host's own units take over at its next reload or boot.

`apply system` and `show system` print what f owns and what the host owns. This output is from the `.deb` in a clean Debian 13 container:

```
addressing: external
  addressing is EXTERNAL on eth0: this host's own network configuration (netplan, cloud-init, NetworkManager, ifupdown) owns their names, addresses, MTU, routes and IPv6 autoconfiguration. f writes no networkd unit for them and runs no networkctl against them; the hostname and timezone are the host's too, and f runs no hostnamectl or timedatectl.
  f owns which zone each interface is in, the firewall attached to those zones, the IPv4 forwarding floor (fd raises net.ipv4.ip_forward only while it is filtering), IPv6 forwarding, and any dhcp, dns or ntp service bound to a zone.
```

### The default, and how it is chosen

**A document that does not say is `f`.** Every `system.yaml` written before this key existed describes an appliance, and reading one as `external` after an upgrade would leave the appliance's ports with no address. `show system` says `(not stated in system.yaml, so f owns it by default)` when that is why.

**firstboot always writes the key down**, so a document it produced never depends on that default. It decides in this order:

1. `--addressing f` or `--addressing external`, if given.
2. The provisioning document's own `system.addressing`, if it states one. A flag that contradicts it is refused.
3. **`f` on the f appliance image.** The image builder lays down `/usr/share/f/appliance-image`, and the `.deb` does not ship it.
4. **`external` everywhere else**, which means the `.deb` installed on a host that already has a network.

If you write `system.yaml` by hand on a host that already has a network, write `addressing: external` at the top. Without it, f owns every port you declare.

### A cloud VM

```yaml
# AWS / GCP / Azure VM: cloud-init addresses both NICs, f filters them.
addressing: external

zones:
  wan:
    ipv6: off
  lan:
    ipv6: off

interfaces:
  ens5:
    zone: wan
  ens6:
    zone: lan
```

The names are whatever `ip -br link` shows on the instance. A replacement instance from the same template has the same names (they come from the PCI slot) and new MACs, which is why nothing here is pinned to a MAC.

---

## `zones`

```yaml
zones:
  wan:
    ipv6: off
  testnet:
    ipv6: off
```

A zone is a name. Interfaces join it; services bind to it. Zones may be declared with no body.

| Key | Values | Default | |
|---|---|---|---|
| `ipv6` | `off`, `ra`, `full` | `off` | The zone's stance on IPv6, in **both** directions. |

`off` means an incoming router advertisement does not reach the zone: the ports set `accept_ra=0` and `autoconf=0`, v6 forwarding stays off, and dnsmasq refuses to advertise or answer DHCPv6 there. It is not merely "we send no RAs"; the inbound direction is the one that matters, because a bench device that autoconfigures from an office RA routes around the v4 firewall entirely while every counter keeps climbing.

`ra` means this box is the router on that segment: it advertises a prefix and still accepts nobody else's. It requires an `address6:` on an interface in the zone (`SC031`).

`full` is **refused** (`SC030`). See [IPV6_STANCE.md](../IPV6_STANCE.md).

---

## `interfaces`

```yaml
interfaces:
  wan0:
    mac: "52:54:00:aa:bb:01"
    address: dhcp
    zone: wan
  lan0:
    mac: "52:54:00:aa:bb:02"
    address: 10.10.0.1/24
    address6: "fd00:10:10::1/64"
    gateway: 10.10.0.254
    zone: testnet
```

The key is the durable name: the label on the case and the name in the policy are the same string.

| Key | Values | |
|---|---|---|
| `addressing` | `f`, `external` | Overrides the document's [`addressing`](#addressing) for this port. |
| `path` | `"pci-0000:01:00.0"` | Firmware/bus path, udev's `ID_PATH`, as networkd's `Path=` matches it. On an f-owned port one of `path` or `mac` is required (`SC004`). |
| `mac` | `"52:54:00:aa:bb:01"` | The permanent MAC. |
| `address` | CIDR, `dhcp`, or omitted | Omitted means link up with no L3 address, the normal state for a port that only carries filtered traffic. |
| `address6` | CIDR | Only legal in a zone whose stance is `ra` (`SC032`); it is the prefix we advertise. |
| `gateway` | IPv4 address | The default route out of this port: `set gateway <interface> <address>`, `no gateway <interface>`. Only with a static `address`. Must be a neighbour: inside this interface's own subnet, not the interface's own address, and not the subnet's network or broadcast address (`SC011`). On a `dhcp` port it is not used, because the lease names the router (`SC011`, a warning). |
| `zone` | zone name | Exactly one. Omitted means the port is in no zone and carries no zone-bound service. |

An f-owned interface is pinned to a hardware identity, never to probe order. That pinning becomes a `.link` unit, which means a newly written name is not in effect on a running box until the rename happens; `show system` reports that as a pending rename rather than as a missing port.

**Prefer `path` to `mac`.** A MAC belongs to the NIC, and it changes when the NIC is replaced. On a VM it also changes when an autoscaling group (ASG, MIG, VMSS) replaces the instance. A configuration pinned by MAC then names ports that do not exist, and `fd` never arms. The bus path belongs to the slot, and the replacement has the same one. firstboot pins by path wherever udev knows one and falls back to the MAC where it does not; `--match mac` makes it use the MAC. `set interface zone` on a port the document has not seen still pins it to the MAC the kernel reports, except in an `addressing: external` document, where it writes the name alone.

A port whose addressing is DHCP gets `[DHCPv4] UseMTU=yes`. A cloud network's MTU (1460 on GCP, 9001 on parts of AWS) arrives as DHCP option 26 and nowhere else.

---

### A static uplink

```yaml
interfaces:
  wan0:
    mac: "52:54:00:aa:bb:01"
    address: 198.51.100.10/29
    gateway: 198.51.100.9
    zone: wan
```

```
$ einheit-f set address wan0 198.51.100.10/29
$ einheit-f confirm
$ einheit-f set gateway wan0 198.51.100.9
$ einheit-f confirm
```

Each is applied with a confirm window, as every system change is: a gateway that cut your own way to the box is gone again when the window runs out. The unit gets `Gateway=198.51.100.9` and networkd installs `default via 198.51.100.9 dev wan0`. A zone that masquerades to this uplink (`masquerade` and `redirect to wan` in the policy) translates to the uplink's address as it is now: `fd` follows a changed address within a few seconds, with no policy reload, and logs the change.

A box has one IPv4 default route. `set gateway` refuses a second one, naming the first, whether that is another interface's `gateway:` or a `routes:` entry to `0.0.0.0/0`; a document written by hand with two of the same metric validates with a warning (`SC055`). There is no `gateway6:`. A static `address6:` exists only where this box is the advertising router, which is never an uplink, so an IPv6 default route is an entry of [`routes`](#routes) that names its interface.

## `routes`

```yaml
routes:
  - to: 10.8.0.0/16
    via: 10.10.0.254
  - to: "::/0"
    via: "fe80::1"
    interface: wan0
    metric: 100
```

Static routes, beside the default route an interface's `gateway:` is. `set route <prefix> via <address> [interface <name>] [metric <n>]` and `no route <prefix>` edit them; `show routes` lists them with the gateways.

| Key | Values | |
|---|---|---|
| `to` | CIDR | IPv4 or IPv6. `0.0.0.0/0` and `::/0` are default routes (`SC050`). |
| `via` | address | The next hop, of the same family as `to` (`SC051`, `SC052`). |
| `interface` | interface name | Optional for IPv4, where it is worked out from the interface whose own subnet holds the next hop (`SC054` when none does, `SC053` when two do). Required for IPv6 and for a next hop on a `dhcp` port (`SC053`). An `addressing: external` port cannot carry one (`SC082`). |
| `metric` | number | Omitted means the kernel's default. It matters only when two routes reach the same prefix. |

## `services`

Every service binds to a **zone**. There is no key in any service block that names an interface; the set of ports a service touches is derived from zone membership every time the config is generated.

### `dhcp`

```yaml
services:
  dhcp:
    - zone: testnet
      range: 10.10.0.100-10.10.0.200
      lease: 12h
      dns_servers: [10.10.0.1]
      reservations:
        - mac: "aa:bb:cc:dd:ee:01"
          address: 10.10.0.50
          hostname: bench1
```

| Key | | |
|---|---|---|
| `zone` | required | The zone must have a statically addressed interface (`SC024`) and must not also hold a DHCP client (`SC022`). |
| `range` | required | `start-end`, inside the zone's subnet (`SC026`). |
| `lease` | `12h` | Duration. |
| `dns_servers` | zone's own address | Servers to advertise to clients. Empty means "advertise this box", which is what you want when the same box forwards DNS. |
| `reservations` | | `mac`, `address`, optional `hostname`. The address must be in the zone's subnet (`SC027`). |

One DHCP server per zone (`SC023`).

### `dns`

```yaml
services:
  dns:
    - zone: testnet
      upstream: [9.9.9.9, 1.1.1.1]
      stop_dns_rebind: false
      rebind_ok: []
```

| Key | Default | |
|---|---|---|
| `zone` | required | One forwarder per zone (`SC028`). |
| `upstream` | system resolver | Empty means inherit whatever the uplink handed us. |
| `stop_dns_rebind` | `false` | Discard upstream answers pointing into private address space. |
| `rebind_ok` | `[]` | Domains exempt from that discard, as `rebind-domain-ok=/<d>/`. |

**`stop_dns_rebind` is off by default and that is a decision, not an oversight.** This box lives inside a company, where internal names are private-addressed by definition. Turning it on makes every one of them return an empty answer with no error code, traceable only to one journal line. Turn it on for a zone that resolves nothing but public names, and name the exceptions in `rebind_ok`. `SC045` warns when it is on with nothing exempted.

### `ntp`

```yaml
services:
  ntp:
    - zone: testnet
      upstream: [pool.ntp.org]
      serve: true
```

| Key | Default | |
|---|---|---|
| `zone` | required | Binds the **server** half only. |
| `upstream` | none | Empty means this box learns the time from nowhere (`SC044`). |
| `serve` | `true` | `false` emits `port 0`: there is no listening socket at all, rather than one that refuses queries. |

The client half has no placement, because a client is outbound and needs none. The server answers only on the addresses derived from its zone, so it cannot answer the uplink.

---

## What gets generated from this

| Artifact | From |
|---|---|
| `/etc/systemd/network/10-f-<iface>.link` | `interfaces[].mac` / `.path`, for f-owned ports only |
| `/etc/systemd/network/10-f-<iface>.network` | `interfaces[].address`, `.gateway`, the zone's `ipv6`, for f-owned ports only |
| `/etc/f/generated/dnsmasq.conf` | `zones`, `interfaces`, `services.dhcp`, `services.dns` |
| `/etc/chrony/f-generated.conf` | `services.ntp`, **not** under `/etc/f/`, because Debian's AppArmor profile confines chronyd to `/etc/chrony/` |
| `/etc/sysctl.d/10-f-ipv6.conf` | the per-zone `ipv6` stance, for f-owned ports only; the `default`/`all` autoconfiguration keys only when every port is f's |
| `/etc/systemd/journald.conf.d/10-f.conf` | fixed policy: journal cap, rate limiter disabled |

Each carries a digest of its own body. An edit is reported as drift rather than silently overwritten, and `apply system` removes generated files whose interface has left the model: a leftover `.link` still competes for a MAC, and udev decides that by filename order.

An `addressing: external` port appears in none of the networkd rows. `f-sysconf -c system.yaml render networkd` prints nothing for a document whose ports are all external.
