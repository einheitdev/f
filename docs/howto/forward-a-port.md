# Forward a port to a machine inside

Something on the office side needs to reach a service on a bench machine: a web UI on a test rig, a build agent, an instrument's control port.

## The command

```
$ einheit-f set forward wan tcp 80 10.10.0.20:8080
 zone      │ wan
 action    │ add forward
 statement │ tcp/80 -> 10.10.0.20:8080 in lan
 position  │ 1 in the block, line 14
 before    │ allow if conntrack(pkt).state in [established, related]
 saved to  │ /etc/f/rules.fw
 running   │ yes — fd reloaded
 bundle    │ 20261207T170326Z
 warning   │ this is a hole through the stateful rules below it: anything on tcp/80 reaches 10.10.0.20 whether or not the inside asked for it
live but NOT CONFIRMED: reverts in 5 min unless confirmed
`confirm` keeps it, `rollback now` puts the previous policy back at once,
`extend [minutes]` starts the window again
if you have just cut your own access, do nothing and wait: it reverts by itself
the next change is refused while this one waits; several share one window when
made inside `configure`
```

The forward is live, and it has five minutes. Try it from the office side, then keep it:

```
$ einheit-f confirm
 status    │ confirmed
 confirmed │ policy change by root: add forward in wan: tcp/80 -> 10.10.0.20:8080 in lan
kept: the revert timer is disarmed
```

If it is not what you wanted, `einheit-f rollback now` takes it back out of the packet path and out of `/etc/f/rules.fw`; so does doing nothing for five minutes.

You did not name the inside zone. `10.10.0.20` is in a subnet the system configuration already describes, so the model answers that question and a `redirect` pointing at the wrong zone is not a mistake this command can make. If the address is in no zone, or in two, it refuses and says which.

To restrict who may use it, add a source:

```
$ einheit-f set forward wan tcp 80 10.10.0.20:8080 from 10.1.0.0/16
$ einheit-f confirm
```

To take it away (both halves, together):

```
$ einheit-f no forward wan tcp 80
 zone      │ wan
 action    │ remove forward
 statement │ tcp/80
 removed   │ dnat to 10.10.0.20:8080 if pkt.proto == tcp and pkt.dst_port == 80
 removed   │ redirect to lan if pkt.proto == tcp and pkt.dst_port == 80
 ...
live but NOT CONFIRMED: reverts in 5 min unless confirmed

$ einheit-f confirm
```

Taking a forward away is a change like adding one: it has a window too, and an unconfirmed removal puts the forward back.

## From the console

Policy › Forwards in the web console lists the forwards and adds, changes and removes them in a form ([dashboard.md](../dashboard.md#port-forwards)). It writes the same two rules with the same function, as an edit of your policy candidate: *Review* shows the pair, and applying it has the same confirm window.

## What it writes, and why it is two rules

Two rules, not one. `dnat` rewrites the destination and **falls through**; `redirect` is what actually emits the frame into the other zone.

```
zone wan = [wan0]
zone lan = [lan0]

@xdp(wan)
# Office TCP/80 on our uplink address lands on the rig's 8080.
dnat to 10.10.0.20:8080 if pkt.proto == tcp and pkt.dst_port == 80
redirect to lan if pkt.proto == tcp and pkt.dst_port == 80

# Everything else from the office: only answers to conversations the
# bench started.
allow if conntrack(pkt).state in [established, related]
default drop

@xdp(lan)
allow if pkt.proto == udp and pkt.dst_port == 67
allow if pkt.dst_ip == 10.10.0.1
masquerade
redirect to wan
```

The `redirect` rule tests `pkt.dst_port == 80`, the **original** port, even though the line above rewrote it. Conditions after a NAT rewrite read the pre-translation fields; the emitter captures them before any rewrite happens.

The return path needs no rule at all. The reply mapping installed by the `dnat` restores the original public destination before any of the `wan` block's rules run.

## Reaching it from inside, by the public address

`set forward` writes the forward for the zone it arrives on. A client on another inside segment that uses the public address (because that is what the name resolves to) needs the same `dnat` in its own zone's block; the server then sees the client's own address. A client on the server's **own** segment needs a source NAT to the box's address on that segment as well, or the server answers it directly and the client throws the answer away:

```
@xdp(lan)
dnat to 10.10.0.20:8080 if pkt.proto == tcp and pkt.dst_ip == 198.51.100.9
  and pkt.dst_port == 80
snat to 10.10.0.1 if pkt.proto == tcp and pkt.dst_ip == 198.51.100.9
  and pkt.dst_port == 80
redirect to lan if pkt.dst_ip in [198.51.100.9/32, 10.10.0.0/24]
```

Put these above the block's `masquerade`. The reply is translated back through both, so the client sees it come from `198.51.100.9:80`; the rig sees `10.10.0.1`. [6. NAT](../fwl/06-nat.md#reaching-a-forward-from-inside-by-the-public-address) explains it.

`set forward` writes that for you with `hairpin`:

```
$ einheit-f set forward wan tcp 80 10.10.0.20:8080 hairpin 198.51.100.9
```

adds, beside the forward, at the top of the LAN's block:

```
# tcp/80 on 198.51.100.9 from lan itself -> 10.10.0.20:8080 (hairpin)
redirect to lan if pkt.proto == tcp and pkt.src_ip == 10.10.0.20 and pkt.src_port == 8080 and pkt.dst_ip == 198.51.100.9
dnat to 10.10.0.20:8080 if pkt.proto == tcp and pkt.dst_ip == 198.51.100.9 and pkt.dst_port == 80
snat to 198.51.100.9 if pkt.proto == tcp and pkt.dst_ip == 198.51.100.9 and pkt.dst_port == 80
redirect to lan if pkt.proto == tcp and pkt.dst_ip == 198.51.100.9 and pkt.dst_port == 80
```

The public address is the box's own on `wan` when that is static, so `hairpin` alone is enough there; with a DHCP uplink name it. It is also the source the rig sees for these connections, so the rig answers the box (its default route) and the box knows the answer by that address. The first rule sends the server's answer back into the LAN (a rule reads it as it arrived, from the server to the public address) and nothing else. Nothing the hairpin writes names the box's own address on the LAN, so the box's own services on `10.10.0.1` stay reachable, and so do the box's own connections to the rig, `10.10.0.20:8080` included: their answers come to `10.10.0.1` and reach the box. The answer's rule comes first so that an answer to a client sending from the forward's own port (a WireGuard peer on 51820) is sent back rather than forwarded to the server again. `no forward wan tcp 80` takes the hairpin with the forward, the shape an earlier release wrote (an `snat` to the box's LAN address) too. In the console it is *Also from inside* in the forward's sheet. The hairpin goes into the target zone's block, which has to be in the same file as the forward's; in a policy directory with the two blocks in two files, write it there with `insert rule`.

A hairpin written by an earlier release (`snat to 10.10.0.1`, its answer's rule on `pkt.dst_ip == 10.10.0.1`) also sent the answers to the box's own connections to the rig's port into the LAN. Write it again (`no forward wan tcp 80`, then `set forward ... hairpin`) to get the shape above.

## Check it

```
$ einheit-f show nat
 PROTO │ TYPE │ ORIG SRC        │ ORIG DST         │ TRANSLATED
 tcp   │ dnat │ 10.1.4.7:51501  │ 198.51.100.9:80  │ 10.10.0.20:8080
```

From the office side, connect. From this side, watch the translation appear.

## Before you rely on it

- **IPv4 only.** A v6 frame is never rewritten; an IPv6 server is reached by its own address, from inside or out.
- **The port range is 1–65535**; anything else is a compile error.
- **One port to one port.** `dnat to <address>:<port>` names a single target port. A rule can match a range of ports (`pkt.dst_port in 8000..8010`), but every port of it would land on that one target port, so a range cannot be forwarded port for port. `set forward` and the console's form take one port; forward each port you need.
- **The NAT map is finite and shared.** Both directions of translation live in it. See [recovery.md](../recovery.md#nat-stops-working-for-new-flows).
- **This punches a hole through the stateful rule above it.** The `dnat`/`redirect` pair sits *before* the conntrack rule, so office-initiated traffic on that port reaches the bench machine whether or not anything asked for it. That is what a port forward is; be deliberate about which port and, where you can, which source:

```
dnat to 10.10.0.20:8080 if pkt.proto == tcp and pkt.dst_port == 80
       and pkt.src_ip in 10.1.0.0/16
redirect to lan if pkt.proto == tcp and pkt.dst_port == 80
       and pkt.src_ip in 10.1.0.0/16
```

Both rules need the same guard. A `dnat` whose guard is narrower than its `redirect` sends untranslated frames into the bench zone. That is the reason `set forward` writes the pair as one edit and copies the guard character for character between them, and the reason `no rule` on one half of a pair warns you that the other is still there rather than reporting a clean removal.
