# f 0.11.0 (in preparation)

These notes collect what has changed since 0.10.0. They are not a release yet.

## Changes in behaviour

### `rate_limit` budgets are exact by default

Through 0.10, every `rate_limit` kept its count per CPU: `rate_limit(N, per=src_ip)` admitted `N` per second per source **on each CPU that handled the source's packets**, so a source whose connections the NIC spread over `k` receive queues got up to `k × N` before the rule fired. On a two-node kind cluster the documented `ssh-guard` FirewallPolicy, which bans a source after its fourth SSH connection in a second, let all twelve connections of a burst through in two runs out of three.

From 0.11, `rate_limit` takes `precision=exact|per_cpu`, and **the default is `exact`**: one count per bucket key for the whole machine, kept under a lock, whichever CPUs the packets arrive on. `precision=per_cpu` is the previous behaviour.

Checked on a two-node kind cluster (dual-stack, native routing) with images built from this change: the documented `ssh-guard`, applied as `docs/kubernetes.md` has it, banned a fresh client in 10 of 10 trials of 12 SSH connections (six opened one after another, four all at once), each time after exactly four connections. The same policy with `precision=per_cpu`, on the same cluster, banned none of six clients: all 12 connections of every burst got through.

What this changes for a policy written before 0.11 that does not say `precision=`:

- **A limiter can only fire sooner, never later.** It now fires once the machine has counted `N` in the second, where it used to fire once one CPU had. Traffic for a bucket key that reached a single CPU -- one flow, or a NIC with one queue -- is limited exactly as before. Traffic that was spread over several CPUs now meets the number the rule states, where it used to get up to that number times the CPUs.
- **`drop ... limited by` drops more of a spread flood; `log`, `count` and `remember ... limited by` fire on more packets** (each once its bucket already holds `N`). A `remember` ban such as `ssh-guard`'s is learned at the `N+1`-th packet on the machine instead of on one CPU.
- **`scope=global` is unchanged in reach**: one bucket for the bundle. Its count is now also one for the CPUs.
- **To keep 0.10's behaviour exactly, add `precision=per_cpu`** to the rule. The shipped `fwl/examples/storm_shield.fw` and `fwl/examples/web_server_ddos.fw` now say it: they are line-rate flood guards, and keep their 0.10 behaviour.

The cost, measured and explained in [docs/fwl/07-rate-limiting.md § What it costs](fwl/07-rate-limiting.md#what-it-costs): when each source stays on its CPU, `exact` adds about 25-30 ns a packet against `per_cpu`'s 20 ns. When one source arrives on every CPU at once, `exact` serialises those CPUs on that source's count, about 11 million of its packets a second in total however many CPUs take part; `per_cpu` is the choice for a guard against that at line rate. The `per_cpu` form itself was rewritten to update each CPU's copy in place: through 0.10 it took the hash bucket's lock on every packet, and one source on 16 CPUs cost more than `exact` does now.

The bucket maps of `exact` limiters are a different map type (`BPF_MAP_TYPE_HASH` with a `bpf_spin_lock`, where they were `BPF_MAP_TYPE_PERCPU_HASH`). They are rebuilt with every policy load, as they always were (`MapLifetime.POLICY`), so an upgrade needs no step of its own; budgets start empty after it, as after any reload.

## New

- **`rate_limit(..., precision=exact|per_cpu)`**, on the Tier 1 modifier and the Tier 2 call. `precision`, `exact` and `per_cpu` are not reserved words. See [docs/FWL_V04_SPEC.md § 6.7](FWL_V04_SPEC.md) (*Precision*).
- **`.pkt` sequence steps take `cpu: <0..3>`**, the CPU a step's packet is handled on. The interpreter models a `per_cpu` count per CPU, and the BPF oracle runs the step on that CPU. FirewallPolicy tests may use it: the documented `ssh-guard` now sends its four SYNs on four CPUs.
- **`fwl/fwl/tools/rl_cost.py`** measures what each precision costs on the machine it runs on.
