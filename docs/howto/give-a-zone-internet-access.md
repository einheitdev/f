# Give a zone internet access

You have a bench segment with private addresses and an office uplink, and you want the bench to reach the outside while the outside cannot reach the bench.

## What you need first

Both ports in zones, addressed, applied, and `show system` reporting `PRESENT: yes` for both. From nothing, that is:

```
$ einheit-f
f> configure
f# set zone wan
f# set zone lan
f# set interface zone wan0 wan
f# set interface zone lan0 lan
f# set address wan0 dhcp
f# set address lan0 10.10.0.1/24
```

That is six edits and nothing has been applied yet. Each one answers that it is staged:

```
 action    │ set address
 interface │ lan0
 value     │ 10.10.0.1/24
 applied   │ no, staged in this session
staged, not applied: 6 system edit(s) in this session
`show diff system` shows them, `commit confirmed` applies them
```

Look at what they add up to, and apply them together:

```
f# show diff system
     1  # nothing configured yet
+    2
+    3  zones:
+    4    wan:
+    5    lan:
+    6
+    7  interfaces:
+    8    wan0:
+    9      mac: "c6:a3:59:3e:a5:70"
+   10      zone: wan
+   11      address: dhcp
+   12    lan0:
+   13      mac: "9a:60:c2:5e:bc:f3"
+   14      zone: lan
+   15      address: 10.10.0.1/24

f# commit confirmed
 status   │ applied, not confirmed
 revision │ 1
 window   │ 5 min
 edit     │ declare zone wan (no ipv6 stance — off)
 edit     │ declare zone lan (no ipv6 stance — off)
 edit     │ set zone wan0 wan wan
 edit     │ set zone lan0 lan lan
 edit     │ set address wan0 dhcp
 edit     │ set address lan0 10.10.0.1/24
live but NOT CONFIRMED: reverts in 5 min unless confirmed
`confirm` keeps it, `rollback now` puts the previous system configuration back
at once
if you have just cut your own access, do nothing and wait: it reverts by itself
```

The six edits are one revision with one window. Check that you still have the box (`show system` should report `PRESENT: yes` for both ports), then keep it:

```
f> confirm
 status    │ confirmed
 confirmed │ system change by root
kept: the revert timer is disarmed
```

`set interface zone` on a port that is not declared yet declares it and pins it to the MAC the kernel reports, so the name survives a reboot that renumbers the bus.

**Why a session and not six commands from the shell.** Outside `configure` each `set` is a whole change: applied at once, with its own five-minute window, and the next one is refused until that one is confirmed. Six of those is six confirms, and five moments at which the box is half configured. [change-something-safely.md](change-something-safely.md) has the rest.

## The policy

Write it to **`/etc/f/rules.fw`**, substituting your bench's own gateway address and directed broadcast. That path is not a suggestion: `reload firewall` compiles the CLI's `--source`, which defaults to `/etc/f/rules.fw`, and fd's own watcher reads `watch.source` in `/etc/f/fd.yaml`, which is the same file. A policy written under any other name is a file nothing compiles, and `reload firewall` will answer success, for having reloaded the policy that was already running. If you want it somewhere else, change both of those settings and not just one.

```
zone wan = [wan0]
zone lan = [lan0]

@xdp(lan)
# 1. Traffic addressed to this box is for this box, and must be
#    delivered locally BEFORE the rewrite below. DHCP by port,
#    because a client with no lease cannot address us.
allow if pkt.proto == udp and pkt.dst_port == 67
allow if pkt.dst_ip == 10.10.0.1

# 2. The bench's own broadcast and multicast stay on the bench.
drop if pkt.dst_ip in 224.0.0.0/4
drop if pkt.dst_ip == 255.255.255.255
drop if pkt.dst_ip == 10.10.0.255

# 3. Everything else goes out hidden behind the uplink address.
masquerade
redirect to wan

@xdp(wan)
# Only answers to conversations the bench started. `related` admits
# the ICMP errors those conversations provoke; without it large
# transfers hang.
allow if conntrack(pkt).state in [established, related]
default drop
```

Load it:

```
$ einheit-f reload firewall
```

`fd` compiles and attaches on the thread that answers this command, so on a slow box or with a large policy it will not reply until it has finished. If you get `no answer in 180s`, that is not "fd is broken" and it is not "nothing happened": run `show policy`, which reports what fd has in the packet path beside the file on disk, before you do anything else, and in particular before `rollback`.

After that, the everyday changes have verbs: `einheit-f show policy lan` numbers the statements, `set rule` adds one where it can still match, `no rule` takes one out. Each is applied with a confirm window and says so; `einheit-f confirm` keeps it. See [reference/cli.md](../reference/cli.md#the-policy). The whole-file version above is what you write once, because the *ordering* below is the part that has to be deliberate.

## The services are already on

`set dhcp` and `set dns` enable and start the unit that serves them, as part of the same apply that writes the model, and the line they print afterwards is what `systemctl show` said, not what `systemctl enable --now` returned:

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

(As a box said it: `tests/cli/dhcpbox.py howto`, in a container with a real dnsmasq. What else the server can hand its clients, and the same in the console, is [serve-dhcp-on-a-zone.md](serve-dhcp-on-a-zone.md).)

Like every change, it has a window: check that a bench machine gets a lease, then `confirm`. Without the confirm the binding is taken back out after five minutes and the unit stopped again.

(The range above was `10.10.1.100-10.10.1.150` in earlier versions of this page, which is outside the `10.10.0.1/24` the port was given and is refused as `SC026`.)

If the unit will not start, that is an **error**, not a footnote on a success: the configuration is on disk and nothing is serving it, and the command says so with systemd's own reason. `journalctl -u f-dnsmasq` is the next step, and re-running the verb is not: the edit already took.

The other direction is the same apply: `no dhcp` on the last binding stops and disables the unit, so the box is not still answering DHCP after you told it not to.

Either way, the screen that reads the kernel rather than the model is:

```
$ einheit-f show services   # ANSWERS ON should name the zone's port
```

`BOUND TO` is what the model asks for; `ANSWERS ON` is what the daemon's sockets actually say. A service that is `running` and answering on nothing is a real state and this is where it shows.

One case reads differently and is healthy: a box that serves DHCP on the zone and forwards no DNS there. dnsmasq answers DHCP from a single socket on every address (`0.0.0.0:67`) and decides per request which port it may answer on, so there is no socket with the port's own address to find, and `ANSWERS ON` says `every port (wildcard socket)` with the state `running`:

```
 SERVICE             │ STATE          │ ZONES │ BOUND TO │ ANSWERS ON                   │ UNIT
 dhcp (dnsmasq)      │ running        │ lan   │ lan0     │ every port (wildcard socket) │ f-dnsmasq.service
 ntp client (chrony) │ not configured │ -     │ -        │ ? (not running)              │ f-chrony.service

dhcp (dnsmasq) sockets: 0.0.0.0:67/udp
  a wildcard socket (0.0.0.0/::) is on every port, so it is not evidence about any one of them. dnsmasq's DHCP socket is always one: DHCP containment is enforced per received packet, not by binding.
```

With `set dns lan` as well, the forwarder's socket is on the port's address and the column names the port.

## The uplink's address is whatever it was leased

With `set address wan0 dhcp` the uplink's address is the provider's to give, and to change. `masquerade` translates to the address the uplink has now: `fd` reads it again every second, so a box that loaded its policy before the lease arrived starts translating when it does, and a lease that comes back with another address is followed (one line in fd's log, `zone 'lan' masquerade address 192.0.2.110 -> 192.0.2.120`). `show nat` names the address in its first line. Connections that were open through the old address do not survive the change; nothing could make them.

What the box was leased (address, gateway, DNS servers, when it runs out) is on Network › DHCP in the console, under "This box as a client", and in `networkctl status wan0` on the box.

## Check it worked

```
$ einheit-f show zones      # both ports attached, and in which XDP mode
$ einheit-f show nat        # translations appear as traffic flows
$ einheit-f show conntrack  # flows appear as the bench opens them
$ einheit-f show counters   # what each `count <name>` in the policy has counted
```

`show counters` reads the map the datapath writes and prints each slot under the name your policy gave it. A zone that declares no `count` says so, and a zone whose counters cannot be read says *that* rather than showing zeros; see [5. Observability](../fwl/05-observability.md).

From a bench machine, resolve a name and fetch something. Then look at it from this side:

```
$ einheit-f show device 10.10.0.132
```

## If the bench stops getting addresses the moment you load this

That is section 1 of the policy missing or misordered, and it is the single most likely way to get this wrong. `masquerade` and `redirect` are unconditional: without a terminal `allow` above them, a client's DHCP request is translated to the uplink address and broadcast onto the office network, and this box's own DHCP server never sees it. See [fwl/06-nat.md](../fwl/06-nat.md#the-shape-above-is-incomplete-and-this-is-the-important-part-of-the-page).

The symptom is distinctive: stopping the firewall makes DHCP work instantly.

## If small things work and large transfers hang

`related` is missing from the `wan` rule. See [fwl/04-stateful.md](../fwl/04-stateful.md#why--established-is-the-wrong-spelling).

## If nothing crosses at all

Check `show status` for the `forwarding` row before anything else. This box **fails closed** (it routes only while it is filtering), so `OFF` there means nothing of yours is in the packet path, and that is the fault to chase rather than the sysctl. The row names its own reason, and [recovery.md](../recovery.md#nothing-crosses-the-box-and-show-zones-looks-fine) reads all four of them. Setting `net.ipv4.ip_forward` by hand fixes nothing: `fd` put it where it is.

If forwarding is `on`, check `show zones` for the `MODE` column. `generic` means the driver would not take a native XDP program and you are on the software slow path: correct, but slow. A port showing `(none)` under `ATTACHED` is not carrying the policy at all.
