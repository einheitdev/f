# 7. Rate limiting

One stateful primitive, attached to a rule rather than standing on its own.

## The modifier

```
<rule> limited by rate_limit(<N>, per=<field>[, scope=<zone|global>][, precision=<exact|per_cpu>])
```

`per=` takes `src_ip`, `dst_ip`, `src_port` or `dst_port`, and it is the *bucket key*: one budget per distinct value of that field. `scope=` and `precision=` are optional, in either order; [`scope=`](#scope) says how far a bucket reaches across zones, [`precision=`](#precision-one-budget-or-one-per-cpu) whether it is counted once for the machine (`exact`, the default) or once per CPU.

## Reading it correctly

The reading that matches the words is: **the rule fires only once the bucket already holds `N` in the current second.**

```fwl
@xdp(eth0)
# The 11th and subsequent SYNs from one source in one second are
# dropped. The first ten are not dropped *by this rule*, so they fall
# through to whatever comes next.
drop if pkt.proto == tcp and pkt.dst_port == 22 and pkt.tcp.syn
       and not pkt.tcp.ack
       limited by rate_limit(10, per=src_ip)
allow if pkt.proto == tcp and pkt.dst_port == 22
default drop
```

That two-rule shape is the idiom, and it is worth understanding why it takes two rules. The limiter does not "allow N and drop the rest" on its own — it gates *whether the rule's action fires*. So the drop rule catches the excess, and the allow rule underneath catches everything the drop rule declined to act on.

Written the other way round it does nothing useful:

```fwl
@xdp(eth0)
# This does NOT rate-limit anything: the rule fires only when the
# bucket is already full, so it allows the excess and drops the
# first ten.
allow if pkt.proto == tcp and pkt.dst_port == 22
       limited by rate_limit(10, per=src_ip)
default drop
```

The modifier can also stand without a condition, in which case the rule applies to every packet and the limit alone decides:

```fwl
@xdp(eth0)
# A flood guard for whatever is left after the specific rules above.
drop limited by rate_limit(2000, per=src_ip)
default allow
```

## Inside a Tier 2 body

The same limiter is available as a condition rather than a modifier, which is how it is written in a `def` body:

```fwl
@xdp(eth0)

def firewall(pkt):
  if pkt.proto == tcp and pkt.src_ip in 0.0.0.0/0:
    if rate_limit(10, per=src_ip):
      drop
  allow
```

It reads the same way and answers the same question — true once the bucket already holds `N` in the current second — so the two-step idiom above is expressed here by nesting: the guarded `drop` catches the excess, and the trailing `allow` catches everything else.

It takes `precision=` as the modifier does (`rate_limit(10, per=src_ip, precision=per_cpu)`), with the same default. Two differences worth knowing. There is no `scope=` on the call form, so a Tier 2 limiter is always per zone; if you need one budget across zones, that is the Tier 1 modifier. And the `per=` field must be readable on every path that reaches the call, which the compiler enforces — hence the `pkt.src_ip in 0.0.0.0/0` guard above. Without it you get:

```
error: rate_limit(per=src_ip) call site does not dominate the
       implicit read of pkt.src_ip
```

That is the same dominance rule every `pkt.*` read obeys in Tier 2; the limiter is subject to it because computing a bucket key *is* a field read.

> **Until 2026-08-19 this construct compiled and did nothing.** It emitted a constant false, so the guarded action never fired and a policy asking for a limit silently got none — while `fwl check` reported success. If you have a Tier 2 policy written against an older build, its limiter was not running. Nothing else about the policy changes; the limit simply starts working.

## `scope=`

One program per zone raises a question a single-program world could not ask: when a rule appears in three zones, is `N` a budget per zone or a budget for the box?

```
scope=zone      # default: one budget per zone program
scope=global    # one budget for the rule across the whole bundle
```

`zone` is the default, and it is the behaviour every policy written before `scope=` existed already had, so adding the field changes nothing that is deployed. Under it, a rule written into three zones is three independent budgets and the box admits up to `3N`.

```fwl
zone wan = [wan0]
zone lan = [lan0]

@xdp(wan)
drop limited by rate_limit(1000, per=src_ip, scope=global)
default allow

@xdp(lan)
drop limited by rate_limit(1000, per=src_ip, scope=global)
default allow
```

A `scope=global` bucket is one bucket **per rule**, and "the same rule" means structurally the same rule: same action, same condition, same threshold, same `per=`, same scope. That is what makes the shape above work — one rule written once per block is one rule, so it gets one bucket. Change one of them and you have two rules and two buckets.

## `precision=`: one budget, or one per CPU

```
precision=exact      # default: one count per bucket key for the whole machine
precision=per_cpu    # one count per bucket key on each CPU
```

**`exact` is the default, and it means what the rule says**: `N` per second per bucket key, whichever CPUs the traffic arrives on. The count is one value in a shared map, read and written under a lock, so CPUs handling the same source spend one budget between them.

**`per_cpu` keeps a count on each CPU**, so its budget is **`N` per second per bucket key per CPU that handles the traffic**. How many CPUs that is depends on the NIC's receive-side scaling, not on the policy: one flow (one RSS bucket) stays on one CPU, but one source opening connections from many ports is spread over every receive queue, and gets up to `N × <CPUs>` before the rule fires.

```fwl
@xdp(wan0)
# A line-rate flood guard: an order of magnitude, not a quota. Counted
# per CPU, so no two CPUs ever wait for each other on one source.
drop limited by rate_limit(2000, per=src_ip, precision=per_cpu)
default allow
```

### Until 0.10, every limiter was `per_cpu`

Through 0.10 there was no `precision=`, and every `rate_limit` was counted per CPU. **A policy written before 0.11 that does not say `precision=` is now counted exactly**, which can only make it stricter: a rule that fired after `N` packets on one CPU fires after `N` packets across all of them. Where traffic for one bucket key reached a single CPU (one flow, or a NIC with one queue), nothing changes. Where it was spread, the rule fires sooner -- which is what the number in the rule always claimed. To keep the old behaviour exactly, add `precision=per_cpu`.

What the difference looks like on a real cluster: the [FirewallPolicy](../kubernetes.md#firewallpolicy-policy-written-in-fwl) `ssh-guard` bans a source after its fourth SSH connection in a second. On a two-node kind cluster, each of 10 fresh clients opening 12 connections was banned after exactly four under `exact`; under `precision=per_cpu` none of 6 was banned, and all 12 connections of every burst went through, the node's CPUs each counting a few.

`precision=` composes with `scope=`: `scope=global` makes the zones share one bucket, and `exact` makes the CPUs share its count; `scope=global, precision=per_cpu` shares the map between zones and still counts per CPU, which is what `scope=global` did through 0.10.

### What it costs

Measured with `fwl/fwl/tools/rl_cost.py` on an Intel i5-13600KF (Linux 6.12): one XDP program run with `BPF_PROG_TEST_RUN` a million times on each of 1 to 16 CPUs at once, the limit never reached. **These are not line-rate figures** -- no NIC, no driver, no DMA -- but the part of a packet's cost the limiter adds, from the kernel's own per-run timing; the runs vary by about 5 ns between rounds. Raw data: [perf-data/rl-precision-2026-12-04.json](../perf-data/rl-precision-2026-12-04.json).

| traffic | CPUs | `per_cpu` | `exact` | `exact`, all CPUs together |
|---|---|---|---|---|
| each CPU its own sources (the usual case) | 1 | +20 ns | +25 ns | 24 Mpps |
| | 4 | +21 ns | +29 ns | 90 Mpps |
| | 16 | +21 ns | +30 ns | 351 Mpps |
| one source on every CPU at once | 2 | +19 ns | +30 ns | 36 Mpps |
| | 4 | +20 ns | +358 ns | 11 Mpps |
| | 8 | +24 ns | +670 ns | 12 Mpps |
| | 16 | +22 ns | +1,404 ns | 11 Mpps |

Read it this way:

- **When each source stays on its CPU -- which is what RSS does to almost all traffic -- `exact` costs under 10 ns a packet more than `per_cpu`.** Different sources are different map elements, so the CPUs do not wait for each other.
- **When one source arrives on every CPU at once, `exact` serialises those CPUs on that source's entry**: the lock and its cache line pass from CPU to CPU, and together they count about 11 million packets a second for that source, however many CPUs take part. That is the case `per_cpu` exists for: a flood from one source spread over all receive queues, at line rate, where a guard set by order of magnitude needs no exact count. Other sources are unaffected.
- **`per_cpu` costs the same whatever the traffic**, because each CPU updates its own copy in place. Through 0.10 it did not: every packet went through `bpf_map_update_elem`, which takes the hash bucket's lock, and one source on 16 CPUs cost +1,713 ns a packet -- more than `exact` does now. The per-CPU form was rewritten with `precision=`; what it counts is unchanged.

So: leave the default where the number in the rule matters -- a ban after the fourth connection, a quota, anything in a [FirewallPolicy](../kubernetes.md#firewallpolicy-policy-written-in-fwl) -- and write `precision=per_cpu` on a flood guard that has to hold at line rate against one source on every queue.

### How each oracle sees it

The interpreter models the CPU: a `.pkt` sequence step may say `cpu: <0..3>`, and the BPF oracle moves its thread to that CPU before `BPF_PROG_TEST_RUN` (XDP refuses `BPF_F_TEST_RUN_ON_CPU`, and runs on the caller's CPU). The `49_rate_limit_precision` corpus spends one budget across four CPUs under `exact` and splits it under `per_cpu`; `fwl/tests/unit/test_rate_limit_precision.py` also runs one program on eight CPUs at once and requires an `exact` budget of 200,000 to admit exactly 200,000 packets, and the same program with the lock removed to admit more.

## Using it to make `log` survivable

A `log` rule on something that floods produces a flood of events. The limiter gates any rule, including that one:

```fwl
@xdp(eth0)
# One log line per source per second, however hard it is scanning.
log if pkt.proto == tcp and pkt.tcp.syn and not pkt.tcp.ack
       limited by rate_limit(1, per=src_ip)
count scan_attempts if pkt.proto == tcp and pkt.tcp.syn
       and not pkt.tcp.ack
default drop
```

Note the reading again: this logs the *second and subsequent* attempts from a source within a second, and the `count` next to it carries the volume the log deliberately does not.

## Reading the counters back

`einheit-f show counters` prints every counter in the loaded policy under the name that declared it — see [5. Observability](05-observability.md) for the verb and the four states it keeps apart. A limit that never fires and a limit that fires constantly are both worth knowing about, and they are different from the rule's own hit count.

One counter in that list is not one you wrote: `__rate_limit_overflow`. It ticks when a rate-limit map's bucket key space (4,096 keys) is exhausted, and a non-zero reading means some sources are sharing a bucket with others — the limit is still being applied, but not per the `per=` field you asked for. The double underscore marks it as reserved; it is listed rather than hidden, because a limit that has quietly stopped discriminating is exactly the thing a counter view exists to show.

---

Previous: [6. NAT](06-nat.md) · Next: [8. Helpers, Tier 2 and the splitter](08-advanced.md)
