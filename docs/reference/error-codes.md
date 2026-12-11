# Error codes

What you search for at two in the morning with a code on the screen. Codes are stable: they are what tests assert on and what you grep for.

```
error[SC024]: 14:7: zone 'testnet' serves DHCP but no interface in it
              has a static address
  hint: a DHCP server needs an address on the segment it serves
```

`error` is refused: nothing was applied. `warning` is not refused: it is something legal that somebody has been surprised by.

---

## System configuration: `SC0xx`

Emitted by `check system` and `apply system` against `/etc/f/system.yaml`.

### Names and identity

| Code | Meaning | Usual fix |
|---|---|---|
| `SC001` | Duplicate zone name. | |
| `SC002` | Duplicate interface name. | |
| `SC003` | Two interfaces claim the same hardware identity. | One MAC is one port. Check for a copy-paste. |
| `SC004` | An f-addressed interface has no hardware identity to pin its name to. | Add `path:` (preferred) or `mac:`. A name with nothing behind it is decided by probe order, and a firewall pointing at the wrong port is a bypass. An `addressing: external` port is exempt: the host named it. |
| `SC005` | Interface references an undeclared zone. | Declare it under `zones:`, or fix the spelling. |

### Addressing

| Code | Meaning | Usual fix |
|---|---|---|
| `SC010` | Malformed static address. | It must be CIDR: `10.10.0.1/24`, not `10.10.0.1`. |
| `SC011` | A gateway that is not a neighbour: outside the interface's own subnet, the interface's own address, or the subnet's network or broadcast address. As a warning: a gateway on a port with no address, or on a `dhcp` port, where the lease names the router and the line is not used. | `set gateway <interface> <address>` with the router's address on that subnet; `no gateway <interface>` removes it. |
| `SC012` | Overlapping subnets across zones. | Two zones on the same network cannot be separated by a firewall between them. |

### Services

| Code | Meaning | Usual fix |
|---|---|---|
| `SC020` | Service bound to a zone that does not exist. | |
| `SC021` | Zone has services bound but no interfaces. | The service would answer nowhere. Put a port in the zone. |
| `SC022` | DHCP server in a zone that also holds a DHCP client. | The box would be serving addresses on a segment where it is asking for one. Almost always the uplink in the wrong zone. |
| `SC023` | More than one DHCP server bound to one zone. | |
| `SC024` | DHCP zone has no statically addressed interface. | A DHCP server needs a fixed address on the segment it serves. |
| `SC025` | Malformed DHCP range. | `range: 10.10.0.100-10.10.0.200`. |
| `SC026` | DHCP range outside the zone's subnet. | |
| `SC027` | Bad or out-of-subnet reservation. | The reserved address must be inside the serving zone's subnet. Also: a MAC or an address reserved twice, and a hostname that is not one (letters, digits, `-`, `_`). |
| `SC033` | A DHCP server hands out something that is not an address: a `dns_servers` or `ntp_servers` entry, or a `gateway` that is not IPv4 or not on the zone's subnet. | A client can only reach a router on its own segment. |
| `SC034` | A DHCP `domain` or `search` entry is not a domain name. | Labels of letters, digits and `-`, joined by dots. |
| `SC035` | A DHCP option set by number is refused: not 1 to 254, set twice, a value that cannot be written, or a number the model has a key for. | Router, DNS, NTP, domain, search list and lease time have their own keys (`gateway`, `dns_servers`, `ntp_servers`, `domain`, `search`, `lease`). |
| `SC036` | Two DHCP pools of one server overlap. | Two pools that share an address are one pool: write it as one range. |
| `SC037` | *(warning)* A DHCP server hands its clients no DNS server: none is named and the box forwards no DNS on the zone. | `set dns <zone>` has the box answer and be handed out; `set dhcp dns <zone> <server>` names another. |
| `SC038` | *(warning)* A DHCP server answers only reserved devices and has no reservation. | Nobody gets an address. Add a reservation or set `static_only: false`. |
| `SC039` | *(warning)* A DHCP lease time is under two minutes. | Clients get two minutes: dnsmasq gives nothing shorter. Write `lease: 2m` or longer so the file says what happens. |
| `SC028` | More than one DNS forwarder bound to one zone, or a malformed upstream. | |
| `SC045` | *(warning)* DNS rebind protection is on and exempts no domain. | See below; this one has bitten people. |
| `SC046` | *(warning)* `rebind_ok` listed while protection is off, so it exempts nothing. | Remove it, or set `stop_dns_rebind: true`. |
| `SC047` | A DNS host record (`services.dns_hosts`) whose `name` is not a domain name, or whose `address` is not an IPv4 or IPv6 address. | Both are written into dnsmasq's configuration as they stand: `name: nas.lab.example`, `address: 10.9.0.7`. |
| `SC048` | A DNS host record gives a name a second address of the same family. | One IPv4 and one IPv6 address for a name: remove one, or `set dns host <name> <address>`, which replaces it. |
| `SC049` | *(warning)* DNS host records are configured and no zone forwards DNS, so nothing answers with them. | `set dns <zone>`. |

### IPv6

| Code | Meaning | Usual fix |
|---|---|---|
| `SC029` | Zone asks for router advertisements but nothing can send them. | |
| `SC030` | Zone asks for `ipv6: full`, which this build refuses. | The datapath cannot classify an ICMPv6 error as `related`, and v6 routers never fragment, so Packet Too Big cannot get through and large transfers hang with nothing logged. Use `off` or `ra`. See [IPV6_STANCE.md](../IPV6_STANCE.md). |
| `SC031` | Zone asks for RAs but has no prefix to advertise. | Give an interface in the zone an `address6:`. Without it dnsmasq's `enable-ra` generates a config line and sends nothing. |
| `SC032` | IPv6 address on a port whose zone says v6 is off. | A contradiction, refused rather than silently ignored. |

### Routes

| Code | Meaning | Usual fix |
|---|---|---|
| `SC050` | Malformed route destination. | A prefix, not a bare address: `10.8.0.0/16`. |
| `SC051` | A route with a missing or malformed next hop. | `via: <address of the router that reaches it>`. |
| `SC052` | Route destination and next hop are of different address families. | |
| `SC053` | The route's interface is unknown, or cannot be worked out: two interfaces hold the next hop, or the route is IPv6. | Name the interface: `set route <prefix> via <address> interface <name>`. |
| `SC054` | Nothing on this box can reach the route's next hop. | Give an interface a static address in that subnet, or name the interface (a `dhcp` port has no address until it is up). |
| `SC055` | *(warning)* Two IPv4 default routes of the same metric: two interfaces with a `gateway:`, or a `gateway:` beside a route to `0.0.0.0/0`. | Keep one, or give the routes different metrics. Which one a packet takes is otherwise the kernel's choice. `set gateway` refuses to make the second. |

### Addressing ownership

`addressing: external` promises that f writes no networkd unit for a port and runs no `networkctl`, `hostnamectl` or `timedatectl` for it ([system-yaml.md](system-yaml.md#addressing)). Each of these is a document asking f to break that promise. It is refused, because an address that is written down and never applied is a configuration that lies about the box.

```
error[SC081]: 5:3: interface 'ens5' sets address: 10.0.0.5/24, but its addressing is external: the host's network configuration owns it, and f writes nothing for it
  hint: remove the key and configure it where the host's network is configured (netplan, cloud-init, NetworkManager), or give this interface `addressing: f` to have f own it
```

| Code | Meaning | Usual fix |
|---|---|---|
| `SC080` | `addressing:` is neither `f` nor `external`. | Those are the two words. Nothing else is guessed at, because a wrong guess either takes over a host's network or leaves an appliance's ports with no address. |
| `SC081` | An externally addressed interface sets `address`, `address6`, `gateway`, `vlan` or `parent`. | Configure it where the host's network is configured, or give the port `addressing: f`. |
| `SC082` | A route names an externally addressed interface. | Routes live in the networkd unit f writes for a port, and it writes none for this one. Add the route to the host's configuration. |
| `SC083` | `hostname` or `timezone` is set and top-level addressing is external. | The host's identity is the host's: set it in cloud-init (`hostname:`, `timezone:`) or with `hostnamectl`/`timedatectl`. |
| `SC084` | A zone asks for `ipv6: ra` in a document that has an externally addressed port. | Being the v6 router turns on IPv6 forwarding for the whole host, and the kernel then ignores the router advertisements the external ports take their addresses from. Use `ipv6: off`, or let f own every port. |
| `SC085` | An f-addressed VLAN rides on an externally addressed parent. | f attaches a VLAN through its parent's `.network`, which it does not write for an external port. Create the VLAN on the host and mark it external too, or let f own the parent. |

### Log shipping

| Code | Meaning | Usual fix |
|---|---|---|
| `SC073` | A collector's `format`, a stream or its `rate` is not one f knows. | `legacy`, `rfc5424` or `json`; streams `all`, `system`, `drops`, `flows`, `leases`, `changes`, `updates`, `audit`; a rate of 1 to 100000. |
| `SC074` | A `tls` collector has no `ca`, or one outside `/etc/f/logging/`; or `ca`/`server_name` on a collector that is not `tls`; or a `server_name` that is not a host name. | `einheit-f set log remote <host> protocol tls ca <pem file>`. |

### Retention

| Code | Meaning | Usual fix |
|---|---|---|
| `SC075` | A limit of `logging.retention` is not a number, or out of its bounds (journal 32 to 8192 MiB, 1 to 3650 days, a change log of 1 to 256 MiB with 1 to 50 kept, a history of 0 to 4096 MiB, 10 to 100,000 snapshots). | A number in its bounds, or leave it out for the default. |

### Metrics

| Code | Meaning | Usual fix |
|---|---|---|
| `SC090` | `metrics.port` is out of range, or a port the box already serves (22, 53, 67, 80, 123, 443). | 9890, the default, or another free port. |
| `SC091` | `metrics.bind` is not an IPv4 address. | Leave it out: the policy then decides where it listens, as for the console. |
| `SC092` | A warning: metrics are served over plain HTTP without a password. | `tls: on` and `auth: on` ([observability.md](../observability.md#on-an-appliance)). |

### Editor

| Code | Meaning | Usual fix |
|---|---|---|
| `SC134` | `editor:` is not one of the editors the box runs. | One of `nano`, `vim`, `vi`, `nvim`, `emacs`, `mg`, `zile`: a name, never a command (`einheit-f set editor <name>`). |

### Time

| Code | Meaning | Usual fix |
|---|---|---|
| `SC040` | Malformed NTP upstream. | |
| `SC041` | More than one NTP server bound to one zone. | |
| `SC042` | NTP server in a zone that also holds a DHCP client. | |
| `SC043` | NTP zone has no statically addressed interface. | |
| `SC044` | *(warning)* Nothing is configured to set the clock. | Every timestamp on the box (conntrack ages, lease times, log lines) is stated in a clock that will never be set. Add an `ntp:` block. |

### `SC045` in detail

```
warning[SC045]: zone 'testnet' discards upstream answers that point
                into private address space, and exempts no domain
  hint: an office's internal names are private-addressed by
        definition, so they will resolve to an empty answer with no
        error. List the internal domains under `rebind_ok:`, or drop
        `stop_dns_rebind`
```

This is the one whose symptom points nowhere near its cause. With `stop_dns_rebind: true`, dnsmasq discards any *upstream* answer pointing into private address space. In an office, internal names (the file server, the git server, the printer) are private-addressed by definition, so every one of them resolves to an empty answer with no error code. The only trace is a `possible DNS-rebind attack detected` line in a journal nobody has a reason to be reading.

The setting is off by default for that reason. If you want it, name the exceptions:

```yaml
services:
  dns:
    - zone: testnet
      upstream: [9.9.9.9]
      stop_dns_rebind: true
      rebind_ok: [corp, internal.example]
```

A note for anyone testing this: dnsmasq's private-address test also covers TEST-NET, so `203.0.113.x` is **not** a valid "public" control.

---

## Feature switches: `FT0xx`

Emitted wherever `/etc/f/features.yaml` is read, and by `check system`, `apply system` and `f-confd` when `/etc/f/system.yaml` is held against it. See [features.md](features.md).

```
error[FT010]: 22:13: system.yaml serves DHCP in zone 'lan' (`services.dhcp`), but DHCP is turned off on this box (/etc/f/features.yaml)
  hint: remove it from system.yaml, or have `dhcp: on` written to /etc/f/features.yaml by whoever owns this box's shape
```

### The features document

Any of these turns every feature off until the file is fixed. The line and column are in `features.yaml`, and the message names the file.

| Code | Meaning | Usual fix |
|---|---|---|
| `FT001` | The file is not valid YAML, is not a mapping, `features:` is not a mapping, or the file exists and cannot be read. | It is `profile:` and `features:` at top level, mode 0644. |
| `FT002` | An unknown key at top level, or an unknown feature under `features:`. | Check the spelling against `einheit-f show features`. A feature written at top level (`dhcp: off`) belongs under `features:`. |
| `FT003` | An unknown profile. | `appliance`, `host` or `kubernetes`. |
| `FT004` | A feature's value is neither `on` nor `off`. | |

### `system.yaml` against the switches

The line and column are in `system.yaml`. Nothing was applied.

| Code | Meaning | Usual fix |
|---|---|---|
| `FT010` | `system.yaml` configures a feature that is off: a `services.dhcp`, `services.dns` or `services.ntp` block, `hostname` or `timezone`, a VLAN, a route, a zone, `logging.remote`. | Remove it from `system.yaml` with an editor (the verb that would remove it is hidden with the feature). If the box should do it after all, the feature is turned on in `features.yaml`, by root. |
| `FT011` | An interface is addressed by f and `interfaces` is off. | Write `addressing: external` at the top of `system.yaml`, or on that interface. A document that does not say is read as `f`. |

The CLI's own refusal of a command whose feature is off has the error code `feature_off` and the same sentence.

---

## FWL compiler errors

Emitted by `fwl check`, `fwl compile` and `einheit-f reload firewall`. They are not numbered; they are located and named.

### Structure

| Message | Meaning |
|---|---|
| `rule after default` | `default` is the last line. Anything below it is unreachable. |
| `reject in @tc_ingress(<zone>)` / `@tc_egress(<zone>)` | A `reject` answers out of the port the packet came in by, which a zone's `@xdp` block does. A tc block of an `endpoints` zone has no such port yet: use `drop` there. |
| `default admits only allow, drop or reject` | `count` and `log` fall through, and "fall through" is not a meaningful final action. `default redirect to <zone>` and `default masquerade` are refused for the same reason. |
| `duplicate @xdp for zone` | One block per zone. |
| `redirect to <unknown zone>` | The destination is not a declared zone. |
| `Tier 1 and Tier 2 in one block` | A block is a rule list *or* one function. Not both. |

### Fields and guards

| Message | Meaning |
|---|---|
| `pkt.dst_port requires 'pkt.proto == tcp or udp' guard` | A port comparison needs a protocol guard in the same condition. Without it the program would read whatever bytes sit at the port offset of an ICMP packet. The same applies to `pkt.tcp.*` and `pkt.icmp.*`. |
| `ordered comparison rejected` | `<`, `<=`, `>`, `>=` on a value that is a name rather than a number: `conntrack(pkt).state`, `pkt.zone`, an address. |
| `pkt.zone is not supported inside a helper def` | A shared helper is compiled once and called from several zones, so it has no single ingress zone. Put the zone-specific part in the caller. |
| `'chain' is a Tier 1 stage boundary` | `chain` separates rules; a function body is not a rule list. |
| `bool in non-bool context` | There is no truthiness. `if my_u16:` is a type error, not "non-zero". |

### Values

| Message | Meaning |
|---|---|
| `invalid IPv4 octet` | |
| `dnat target port out of range 1-65535` | |
| `rate_limit threshold must be > 0` | |
| `rate_limit per= must be src_ip, dst_ip, src_port, or dst_port` | |
| `rate_limit scope= must be zone or global` | |

### Load-time refusals

These come from the daemon rather than the compiler, and the important property is what they leave running.

| Situation | What happens |
|---|---|
| The policy does not compile | Nothing is loaded. The previous policy keeps running. |
| A pinned map's definition changed, on a **hot reload** | The load is refused and the running policy stays up. The message names the map and both definitions. |
| A pinned map's definition changed, on a **cold start** | The unusable pin is removed and the new bundle loads. A firewall that will not start filters nothing at all, which is the worse failure. |

The asymmetry is deliberate. See [recovery.md](../recovery.md#a-restart-left-pins-behind-in-bpffs).
