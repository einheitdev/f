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
      range: 10.10.0.100-10.10.0.149, 10.10.0.160-10.10.0.200
      lease: 12h
      gateway: 10.10.0.254
      dns_servers: [10.10.0.1, 9.9.9.9]
      ntp_servers: [10.10.0.7]
      domain: bench.example
      search: [bench.example, example.com]
      static_only: false
      options:
        66: "10.10.0.5"
        67: "pxelinux.0"
        121: "10.20.0.0/16,10.10.0.254"
      reservations:
        - mac: "aa:bb:cc:dd:ee:01"
          address: 10.10.0.50
          hostname: bench1
```

| Key | Default | |
|---|---|---|
| `zone` | required | The zone must have a statically addressed interface (`SC024`) and must not also hold a DHCP client (`SC022`). |
| `range` | required | `start-end`, or a prefix such as `192.168.0.0/23`, inside the zone's subnet (`SC026`). Several pools on that one subnet are written on the one line, separated by commas, and may mix the two (`192.168.0.0/24, 192.168.2.100-192.168.2.150`); they may not overlap (`SC036`). A prefix is every host address of that network: not the network address, not the broadcast, and not the box's own address on the zone's ports, around which the pool is split (`192.168.0.0/23` on a port at `192.168.0.1/23` hands out `192.168.0.2-192.168.1.254`). The file keeps the prefix; the generated dnsmasq file has the pieces. A /31 or /32 has no address to hand out and a prefix with host bits set (`192.168.0.5/23`) is not a network; both are refused, the second naming the network meant (`SC105`). |
| `lease` | `12h` | Duration (`30m`, `12h`, `2d`). Under two minutes, clients still get two: dnsmasq gives nothing shorter, and `SC039` warns. |
| `gateway` | the zone's own address | The router handed out (option 3). An IPv4 address on the zone's subnet (`SC033`). |
| `dns_servers` | the zone's own address **when a DNS forwarder is bound to the zone**, otherwise none | IPv4 addresses handed out (option 6). With neither a list nor a forwarder, clients are handed no resolver, and `SC037` warns. |
| `ntp_servers` | the zone's own address **when the time service serves the zone**, otherwise none | IPv4 addresses handed out (option 42). |
| `domain` | none | The clients' domain (option 15), and the name a lease's hostname gets in the forwarder beside the bare one. |
| `search` | none | The DNS search list (option 119). |
| `static_only` | `false` | `true`: a device with no reservation is not answered. `SC038` warns when there is no reservation at all. |
| `options` | none | A map of option number (1 to 254) to value, for what has no key: 66/67 for network boot, 121 for classless routes. The value is what dnsmasq reads after `dhcp-option=<number>,`: an address, a text, or several separated by commas, in printable ASCII without `"`, `\` and `#`. The numbers a key above stands for (1, 3, 6, 15, 42, 51, 119) and those the protocol fills in itself are refused (`SC035`). |
| `reservations` | | `mac`, `address`, optional `hostname` (letters, digits, `-`, `_`). The address must be in the zone's subnet, inside a pool or outside it; one address, one device (`SC027`). |

Every value here ends up in the generated dnsmasq file, so every one is checked for being what its key holds before that file is written.

A lease's hostname (sent by the device, or the reservation's) resolves through the forwarder when one is bound to a zone: DHCP and DNS are the same dnsmasq. DHCPv6 is not served; a zone with `ipv6: ra` is advertised into and its devices configure themselves (see the zone's `ipv6` in [`zones`](#zones), and [IPV6_STANCE.md](../IPV6_STANCE.md)).

The verbs: `set dhcp`, `set dhcp gateway|dns|ntp|domain|search|lease|static-only|option`, `no dhcp option`, `set reservation`, `no reservation`, `show dhcp`; the recipe is [howto/serve-dhcp-on-a-zone.md](../howto/serve-dhcp-on-a-zone.md).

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

### `dns_hosts`

```yaml
services:
  dns_hosts:
    - name: nas.lab.example
      address: 10.9.0.7
    - name: nas.lab.example
      address: fd00:9::7
```

Names this box answers itself, on every zone it forwards DNS for: a host override. A forwarder alone repeats what its upstream says, and no upstream knows the NAS in the next room. `einheit-f set dns host <name> <address>` adds a record or replaces the name's address of that family, `no dns host <name>` removes every record of the name, and the console lists and edits them on Network › DNS.

| Key | |
|---|---|
| `name` | A domain name: labels of letters, digits and `-`, joined by dots. A bare `nas` is one (`SC047`). |
| `address` | An IPv4 or IPv6 address (`SC047`). A name has at most one of each family (`SC048`). |

A record is written into the generated dnsmasq configuration as `host-record=<name>,<address>`: the name is answered exactly (not what is under it, as `address=/name/` would), it is never asked upstream, and the address resolves back to the name. The records are the box's, not a zone's: dnsmasq is one resolver, so a name is the same answer on every zone. With no forwarder bound to any zone nothing answers DNS, the records are not written, and `check system` warns (`SC049`).

There is no local domain setting (`local=/<domain>/`, which would keep unknown names of a domain from being asked upstream): a DHCP server's `domain` already names its leases under one, and host records answer what is listed.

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

## `ssh`

```yaml
ssh:
  enabled: on
  port: 22
  password: off
  root_login: keys
```

Any `ssh:` at all, even an empty one, hands sshd to f; a document without it leaves sshd as the image or the distribution set it up, and f writes nothing for it. `einheit-f set ssh <setting> <value>` and the console's Settings › Access › SSH edit it; `no ssh` takes it out.

| Key | Default | |
|---|---|---|
| `enabled` | `on` | `off` stops and disables `ssh.service`. Sessions already open keep going. |
| `port` | `22` | 443 and 53 are refused (`SC132`): sshd binds every address and they are the console's and DNS's. Which zones reach the port is the policy's to say; the CLI and the console refuse a port no zone of the policy admits. |
| `password` | off once any account has a key, on while none has | `on` or `off`. Turning passwords off while nobody has a key is refused at the apply. |
| `root_login` | `keys` | `keys` is `PermitRootLogin prohibit-password`: root signs in only with a key, from its break-glass list or its own `.ssh/authorized_keys`. `off` is `no` (`SC133` for anything else). |

`SC130` is a switch that is not on or off, `SC131` a port that is not a number.

## `logging`

Where the box's log is copied to (`einheit-f set log remote ...`, Network › Logging). [observability.md § Log shipping](../observability.md#log-shipping) is the long form.

```yaml
logging:
  remote:
    - host: logs.example.net
      port: 6514
      protocol: tls
      format: json
      streams: [system, drops, audit]
      ca: /etc/f/logging/logs.example.net.pem
      rate: 200
```

| Key | Default | |
|---|---|---|
| `host` | required | The collector's name or address. |
| `port` | `514` | |
| `protocol` | `udp` | `udp`, `tcp` or `tls`. |
| `format` | `legacy` | `legacy` (rsyslog's traditional forward format), `rfc5424` or `json` (one object a line: time, host, ident, severity, facility, message). |
| `streams` | everything | Any of `system`, `drops`, `flows`, `leases`, `changes`, `updates`, `audit`; `all` or none is everything the box logs. |
| `ca` | none | With `tls`, required: the one CA the collector's certificate must chain to, a file under `/etc/f/logging/` that `set log remote ... ca <file>` or the Logging page puts there (`SC074`). |
| `server_name` | `host` | With `tls`: the name the collector's certificate must carry. |
| `rate` | `500` | Lines a second this collector is sent at most, 1 to 100000. |

### `retention`

How much disk the logs and records may take (`einheit-f set log retention ...`, Settings › Monitoring); [observability.md § Disk](../observability.md#disk-retention-and-rotation). Every key is optional and has a default.

```yaml
logging:
  retention:
    journal_mb: 200
    journal_days: 90
    file_mb: 4
    keep: 5
    history_mb: 64
    snapshots: 100
```

| Key | Default | Bounds | |
|---|---|---|---|
| `journal_mb` | 200 | 32 to 8192 | The journal's cap (journald SystemMaxUse; each file a tenth). |
| `journal_days` | 90 | 1 to 3650 | How long the journal keeps a line. |
| `file_mb` | 4 | 1 to 256 | The console's change log is rotated at this size. |
| `keep` | 5 | 1 to 50 | Its gzip generations kept. |
| `history_mb` | 64 | 0 to 4096 | The console's history on disk; 0 keeps a day in memory only. |
| `snapshots` | 100 | 10 to 100000 | Configuration snapshots kept beyond those the commit history or a confirm window names. |

## `metrics`

The box's own Prometheus endpoint, served by `f-metrics` ([observability.md § On an appliance](../observability.md#on-an-appliance)). `einheit-f set metrics ...` and Settings › Monitoring write it.

```yaml
metrics:
  enabled: on
  port: 9890
  tls: on
  auth: on
```

| Key | Default | |
|---|---|---|
| `enabled` | `off` | `on` starts `f-metrics.service`, `off` stops it. |
| `port` | `9890` | TCP. Not one the box serves already (`SC090`). |
| `bind` | none | An IPv4 address to listen on. Left out, the policy decides: the first zone that admits the port and that no zone leaves through, else loopback. |
| `tls` | `on` | HTTPS with the console's certificate. |
| `auth` | `off` | HTTP basic auth against the account `set metrics password` makes. |

---

## `editor`

```yaml
editor: vim
```

The editor `einheit-f edit` opens a policy file in, for everybody on the box: one of `nano`, `vim`, `vi`, `nvim`, `emacs`, `mg` and `zile`, each one program in `/usr/bin` (`f/sysconfig/editors.h`). A name off that list is refused (`SC134`): it is a name, never a command, because the CLI runs it as root. Without the key there is no editor and `edit` says how to choose one. `set editor <name>` and `no editor` write it, and an operator may run them as well as an admin. `$EDITOR` and `$VISUAL` play no part. Nothing is generated from it: `edit` reads it, and in the console's terminal runs that editor in a sandbox ([cli.md](cli.md#the-policy)).

## What gets generated from this

| Artifact | From |
|---|---|
| `/etc/systemd/network/10-f-<iface>.link` | `interfaces[].mac` / `.path`, for f-owned ports only |
| `/etc/systemd/network/10-f-<iface>.network` | `interfaces[].address`, `.gateway`, the zone's `ipv6`, for f-owned ports only |
| `/etc/f/generated/dnsmasq.conf` | `zones`, `interfaces`, `services.dhcp`, `services.dns` |
| `/etc/chrony/f-generated.conf` | `services.ntp`, **not** under `/etc/f/`, because Debian's AppArmor profile confines chronyd to `/etc/chrony/` |
| `/etc/sysctl.d/10-f-ipv6.conf` | the per-zone `ipv6` stance, for f-owned ports only; the `default`/`all` autoconfiguration keys only when every port is f's |
| `/etc/systemd/journald.conf.d/10-f.conf` | fixed policy: journal cap, rate limiter disabled |
| `/etc/f/generated/metrics.conf` | `metrics`, what `f-metrics` reads |
| `/etc/rsyslog.d/10-f-remote.conf` | `logging.remote`: one action a collector, with its filter, template, TLS and queue |
| `/etc/systemd/journald.conf.d/10-f.conf` | `logging.retention`: journald's caps and Compress, written by `f-sysconf apply` and by f-confd at every apply |
| `/etc/f/generated/events.conf` | the `drops`, `flows` and `leases` streams `logging.remote` asks for, what `f-events` reads |
| `/etc/ssh/sshd_config.d/10-f.conf` | `ssh`, and whether any account has a key (for an unstated `password`); checked with `sshd -t` where it lies, and taken back if sshd refuses it. Removed when the document has no `ssh:` |

Each carries a digest of its own body. An edit is reported as drift rather than silently overwritten, and `apply system` removes generated files whose interface has left the model: a leftover `.link` still competes for a MAC, and udev decides that by filename order.

An `addressing: external` port appears in none of the networkd rows. `f-sysconf -c system.yaml render networkd` prints nothing for a document whose ports are all external.
