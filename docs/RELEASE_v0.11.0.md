# f 0.11.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.11.0 makes `f-agent` translate a change rather than the cluster -- a change is in force in about the same time at 5,000 nodes as at 100 -- and makes every `rate_limit` mean the number it states: one budget for the machine, not one per CPU. That is a change in behaviour for existing policies; read [Upgrading from 0.10.0](#upgrading-from-0100).**

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy, using images built exactly as this release's:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |

On the natively routed and the WireGuard clusters every agent also compared each of its incremental passes with a full translation (`F_VERIFY_INCREMENTAL=1`): 4,366 incremental passes, every one equal to the full translation (`f_agent_incremental_checks_total{result="differs"}` 0 on every agent). GKE and EKS were last run with 0.8.x (GKE: NetworkPolicy 45/0, Services 47/0; EKS: 46/0, 47/1) and not again for this release. Details and how to run each suite: [docs/conformance.md](conformance.md).

## New in 0.11.0

### f-agent translates a change, not the cluster

Through 0.10 every agent's pass translated the whole cluster -- every pod, Service, NetworkPolicy and node -- and diffed every table, about half a second per 1,000 nodes at 30 pods a node, so a change took one to two passes to be in force and, while pods churned, the agent ran passes back to back at up to a core. Now a pass is given the objects that changed since the last one and translates only those: a pod replaced is its address's entry, a label set new to the cluster is that identity matched against the selectors that can hold it, a NetworkPolicy is its terms, a Service is that Service, a node is its rows; and only the tables' deltas are written to `fd` ([docs/performance.md § Cluster size, finding 6](performance.md#cluster-size-one-agent-against-8000-nodes-kwok)).

Measured with one agent against 5,000 simulated nodes (150,000 pods) with kwok, before and after:

| at 5,000 nodes | 0.10 | 0.11 |
|---|---|---|
| a new Service, created to first connection | 5.34 s | 0.58 s |
| a NetworkPolicy, created to refusing | 2.57 s | 0.13 s |
| a node joins, to its WireGuard route | 3.06 s | 0.40 s |
| agent CPU with 20 pods a second replaced | 0.87 cores | 0.13 cores |

The full translation is unchanged and remains the reference. The agent still runs it at its first pass, every `--full-resync` (300 s), after a pass that failed, and for what the incremental path does not take: any FQDNPolicy in the cluster, a change to the FirewallPolicies in force on the node, the node's own Node, the cluster's address families, a Services table at `services-max`. Each of those passes compares the two, table by table; a difference is logged at ERROR, counted, and the pass made full.

- **Metrics:** `f_agent_incremental_passes_total`; `f_agent_full_passes_total{reason}`, why a pass translated the whole cluster; `f_agent_incremental_checks_total{result="equal"|"differs"}`. `differs` is a bug; please report it with the agent's log. See [docs/observability.md](observability.md).
- **`--verify-incremental N`** (`F_VERIFY_INCREMENTAL`) compares one incremental pass in `N` with a full translation as well, at that cost. **`--no-incremental`** (`F_INCREMENTAL=0`) translates the whole cluster at every change, as 0.10 did.

### `rate_limit` budgets are exact

`rate_limit(N, per=...)` now admits `N` per second per bucket key **for the machine**, whichever of its CPUs the packets arrive on: one count per key, kept under a lock (`precision=exact`, the default). Through 0.10 each CPU kept its own count, so a source whose packets the NIC spread over `k` receive queues got up to `k × N` before the rule fired. `precision=per_cpu` keeps the per-CPU count; see [Upgrading from 0.10.0](#upgrading-from-0100) for what changes in an existing policy.

- **`rate_limit(..., precision=exact|per_cpu)`**, on the Tier 1 modifier and the Tier 2 call, in either order with `scope=`. `precision`, `exact` and `per_cpu` are not reserved words. See [docs/FWL_V04_SPEC.md § 6.7](FWL_V04_SPEC.md) (*Precision*) and [docs/fwl/07-rate-limiting.md](fwl/07-rate-limiting.md#precision-one-budget-or-one-per-cpu).
- **What it costs** ([07-rate-limiting.md § What it costs](fwl/07-rate-limiting.md#what-it-costs)): when each source stays on its CPU, `exact` adds about 25-30 ns a packet against `per_cpu`'s 20 ns. When one source arrives on every CPU at once, `exact` serialises those CPUs on that source's count, about 11 million of its packets a second in total however many CPUs take part; `per_cpu` is the choice for a guard against that at line rate. `per_cpu` itself now updates each CPU's copy in place: through 0.10 it took the hash bucket's lock on every packet.
- **`.pkt` sequence steps take `cpu: <0..3>`**, the CPU a step's packet is handled on. The interpreter models a `per_cpu` count per CPU, and the BPF oracle runs the step on that CPU. FirewallPolicy tests may use it: the documented `ssh-guard` now sends its four SYNs on four CPUs, and fails its own tests under `per_cpu`.
- **`fwl/fwl/tools/rl_cost.py`** measures what each precision costs on the machine it runs on.

## Fixes

- **The documented `ssh-guard` FirewallPolicy banned only some of the time in 0.10.0.** It is meant to ban a source after its fourth SSH connection in a second. Its rate limit counted per CPU, so a client whose connections landed on several of the node's CPUs stayed under each CPU's budget: on a two-node kind cluster it let all twelve connections of a burst through in two runs of three, and the 0.10.0 release check saw a ban only after eight connections. Its own tests passed, because they sent every SYN on one CPU. With exact budgets it banned each of ten fresh clients in this release's check after exactly four connections, six bursts one after another and four all at once; its tests now send the SYNs on four CPUs, and fail under `per_cpu`.
- **Two nodes sharing an address** (or a node and a CNI record) put two entries for it in the ipcache, the one in force depending on set order; there is now one.

## Upgrading from 0.10.0

- **`kubectl apply -f deploy/k8s/f-cni.yaml`** of this release, or `helm upgrade`. Nothing new in the manifest, the chart's values, the RBAC or the ConfigMap. The DaemonSet rolls one node at a time and established connections carry on. Verified on kind with release-built images on a dual-stack WireGuard cluster, twice, and on a natively routed one, twice: streams through a ClusterIP, to a pod's address, and through a NodePort from outside the cluster to a backend on the other node, in both families, lost no connection, every new NodePort connection opened during and after the roll was answered (207-231 in each family in each run), and the NetworkPolicy in force held throughout. In half of the runs the longest gap in any stream was the stream's own period (0.11 s); in the others a few streams towards one node stalled for 1-8 s, once 70 s after the roll had ended, and a restart of 0.10.0 itself on the same machine at the same time stalled the same way. See [docs/conformance.md](conformance.md).
- **`rate_limit` now fires sooner where traffic was spread over CPUs.** Every `rate_limit` that does not say `precision=` -- in a FirewallPolicy, or in a host's FWL -- is counted exactly after the upgrade, which can only make it stricter, never looser:
  - It fires once the machine has counted `N` in the second, where it used to fire once one CPU had. Traffic for a bucket key that reached a single CPU -- one flow, or a NIC with one queue -- is limited exactly as before. Traffic spread over several CPUs now meets the number the rule states, where it used to get up to that number times the CPUs.
  - `drop ... limited by` drops more of a spread flood; `log`, `count` and `remember ... limited by` fire on more packets, each once its bucket already holds `N`. A `remember` ban such as `ssh-guard`'s is learned at the `N+1`-th packet on the machine instead of on one CPU.
  - `scope=global` is unchanged in reach, one bucket for the bundle; its count is now also one for the CPUs.
  - **A policy whose `N` was tuned to how many CPUs a source reached** -- a limit set low because it was in effect multiplied, or a `remember` ban that a legitimate client's bursts never used to trigger -- will now limit or ban that traffic. Check such limits before upgrading. **To keep 0.10's behaviour exactly, add `precision=per_cpu`** to the rule; the shipped `fwl/examples/storm_shield.fw` and `fwl/examples/web_server_ddos.fw`, line-rate flood guards, now say it.
  - A FirewallPolicy saying `precision=` does not compile on a 0.10 agent, which refuses it and keeps its previous version in force: write `precision=` only once every node runs 0.11.
  - The bucket maps of `exact` limiters are a different map type (a hash with a `bpf_spin_lock`, where they were per-CPU). They are rebuilt with every policy load, as they always were, so the upgrade needs no step of its own; budgets start empty after it, as after any reload.
- **Incremental translation** is on by default. `--no-incremental` (`F_INCREMENTAL=0`) in the agent's environment turns it off.

## Known limits

- **Cluster size:**
  - A change is translated alone, but a full pass is still the whole cluster, about half a second per 1,000 nodes: the first pass (6 s at 5,000 nodes, where it was 3.5 s, as it builds the incremental state and compares), every five minutes, and every pass while any FQDNPolicy exists in the cluster or for a change to the FirewallPolicies in force on the node. The agent's memory is 9-15% more than 0.10's.
  - The identity ConfigMap is one object: at about 30,000 label sets (about 10,000 nodes at that density) it reaches etcd's default request limit, after which a new label set gets no number and its pods stay isolated. Each change to it is sent whole to every agent.
  - Every agent receives every pod event in the cluster; what that costs the API server with thousands of real agents is estimated, not measured.
- **WireGuard:**
  - On GKE both f and Cilium topped out at 1.5-1.6 Gb/s between two nodes, with one stream and with eight; the cause (the NIC's receive hashing of one UDP flow, or a per-flow limit of the network) is not known. f's request/response latency with WireGuard was 13-19% higher than Cilium's.
  - Tested on kind; not yet on GKE's conformance suites or on EKS. It does not remove EKS's source/destination-check requirement.
  - An ICMPv6 error about a NodePort flow sent on to another node is not translated, encrypted or not.
- **`rate_limit`:** an `exact` budget hit by one source on every CPU at once serialises those CPUs on its count (about 11 million packets a second for that source in total); use `precision=per_cpu` for a line-rate flood guard.
- **FirewallPolicy:** no GeoIP; no reading the agent's identities (select pods with the selectors); Tier 1 rules only; no `status` on the object; no admission webhook, so a refused version is reported after `kubectl apply`, not refused by it -- run `kubectl f policy test` in CI.
- **FQDNPolicy:** DNS over TCP, DoT and DoH are not seen; answers past the 8th in a response are not learned; a response that arrived before the policy taught nothing; `*.example.com` matches any depth below it, not `example.com` itself.
- **Stack headroom:** the widest dual-stack pod program uses exactly the kernel verifier's 512-byte stack; a test fails anything over it.
- **IPv6 underlay:** the tunnel runs over IPv4 only.
- **Fragments:** a later fragment that arrives before the first one passes untranslated, and is dropped by a policy that admits by port.
- **GKE:** kube-proxy cannot be turned off; Autopilot and Dataplane V2 clusters cannot replace their CNI.
- **EKS:** the control plane cannot reach pods outside the VPC (admission webhooks and aggregated APIs served from pods, and the API's proxy to a pod); the nodes' source/destination check must be off.
- **SCTP** is not supported.
- **Platforms:** tested on kind, GKE and EKS (GKE and EKS with 0.8.x). AKS has not been tried.

## Install

- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.11.0 -n kube-system`, or `deploy/k8s/f-cni.yaml`; see [docs/kubernetes.md](kubernetes.md), [docs/gke.md](gke.md) and [docs/eks.md](eks.md).
- **Package:** `sudo apt install ./f-firewall_0.11.0-1_amd64.deb` (Debian 13), then [docs/install.md](install.md).
- **Images:** `ghcr.io/einheitdev/f:0.11.0` and `ghcr.io/einheitdev/f-compiler:0.11.0`, or `kruskowski/f:0.11.0` and `kruskowski/f:0.11.0-compiler` on Docker Hub, for amd64 and arm64.
- **Checksums:** `SHA256SUMS`.
