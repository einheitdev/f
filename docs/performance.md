# Performance

The firewall on a bench rig, first; then f as a Kubernetes CNI on Google Kubernetes Engine against Dataplane V2 and Calico, in [Kubernetes CNI](#kubernetes-cni).

## Firewall

Measured on the bench against **RFC 2544: the highest offered rate at which nothing is lost**, not the packets that survived an overload. Rig is an Orange Pi 5 Plus (RK3588: 4x A76 @ 2.4 GHz + 4x A55 @ 1.8 GHz), ConnectX 10 GbE, DACs straight into the generator. Figures are at 0.01% loss.

The policy under test is a single `redirect to <zone>` with no rule set, no conntrack and no NAT, but it is real L3 forwarding, not an L2 bounce: every packet gets a FIB lookup against this box's routing table, a MAC rewrite and a TTL decrement.

IMIX is the mix appliance datasheets quote: 7 x 64, 4 x 594 and 1 x 1518 byte frames, average 361.8 bytes.

| workload | 64 B | IMIX | 1518 B |
|---|---|---|---|
| **drop**: storm shield, blocklists | 6,433,444 pps | 3,240,759 pps (**99.0% of line**) | line-limited |
| **forward**: one direction | 3,865,457 pps | 3,230,294 pps (**98.7% of line**) | 9.73 Gb/s (98.5%) |
| **bidirectional**: both directions, aggregate | 3,513,116 pps | **10.83 Gb/s** | **19.39 Gb/s (98.2% of line)** |

**At IMIX and above, the ports are the limit, not the box.** 98.7% of line one way, 98.2% both ways at 1518 bytes. Only 64-byte traffic still finds a ceiling inside the SoC.

**The firewall is a twentieth of the cost.** Under `bpf_stats` the compiled FWL program measures 411 ns per packet, under 5% of the machine while it forwards. Rules are cheap relative to the fixed cost of moving a packet, which is the property that decides whether a real policy costs anything a customer notices.

**The management plane is unaffected by a full-rate flood.** Under a 3 Mpps flood, ssh round-trip measured 165 ms median against 214 ms idle: *faster*, because the governor parks the big cores when idle and a flood pins them at maximum. An operator can log in and fix the box while every port is being hammered, which is exactly when they need to.

### For scale: the same test on appliances that cost more

Netgate publishes these for pfSense Plus, measured bidirectionally across all ports, the same thing the bidirectional row above measures.

| appliance | price | L3 forwarding, iPerf3 | L3 forwarding, IMIX |
|---|---|---|---|
| Netgate 4200 | $599 | 8.75 Gb/s | 9.28 Gb/s |
| Netgate 6100 | $899 | 18.50 Gb/s | 6.08 Gb/s |
| Netgate 8200 MAX | $1,749 | 18.60 Gb/s | 11.76 Gb/s |
| **`f` on the rig** | ~200 EUR + NIC | **19.39 Gb/s** | **10.83 Gb/s** |

### Through a 10,000-entry blocklist

Netgate publishes a second figure for the same traffic through 10,000 ACLs. Measured the same way, bidirectionally, with 10,000 prefixes loaded on both zones:

| | price | iPerf3 frames | IMIX |
|---|---|---|---|
| Netgate 6100, 10k ACLs | $899 | 9.93 Gb/s | 2.73 Gb/s |
| Netgate 8200 MAX, 10k ACLs | $1,749 | 18.55 Gb/s | 5.10 Gb/s |
| **`f`, 10k prefixes** | ~200 EUR | **19.60 Gb/s** | **10.70 Gb/s** |

![f against pfSense appliances: bidirectional L3 forwarding at IMIX, and through a 10,000-entry blocklist](img/throughput-vs-appliances.png#gh-light-mode-only)
![f against pfSense appliances: bidirectional L3 forwarding at IMIX, and through a 10,000-entry blocklist](img/throughput-vs-appliances-dark.png#gh-dark-mode-only)

![The same blocklist written as rules and as one table lookup](img/rules-vs-table.png#gh-light-mode-only)
![The same blocklist written as rules and as one table lookup](img/rules-vs-table-dark.png#gh-dark-mode-only)

The blocklist costs 1.2% against the same test with no policy at all, and the program stays 227 instructions whether it holds 1,000 prefixes or 50,000: the size is in a map, not in the code.

Read all of it with its caveats or it misleads. The forms are not identical: Netgate's 10,000 ACLs are 10,000 independent rules that may each test different fields, while this is one rule against a 10,000-entry prefix table. For blocklists, customer prefixes and threat feeds they express the same intent; for 10,000 genuinely heterogeneous rules `f` falls back to a linear chain and cannot express them at all. Their aggregate also spans more ports than this rig has, `f` has no IPsec where every Netgate row has a VPN number, and an appliance buys a case, redundant power and support that a dev board does not.

### Four tuning changes worth 3.4x, none of them a default

Untuned, this box forwards 955,429 pps. Tuned, 3,230,294. Every one of these was invisible until it was measured.

- **The IOMMU was half the machine.** `XDP_REDIRECT` DMA-maps a frame on the transmit device per packet, and the kernel's default strict mode makes every unmap wait for an SMMU invalidation. `perf` found 37% of the big cores in `arm_smmu_cmdq_issue_cmdlist`. `iommu.strict=0` is worth **+80%** and keeps DMA isolation; `iommu.passthrough=1` is worth **+180%** and removes it: a security decision, not a tuning one.
- **Disable deep cpuidle and pin the governor to `performance`.** `cpu-sleep` on this SoC has a 220 us exit latency; at 1.4 Mpps that is 300 packets against a 1024-entry ring. Worth **31-43%**, and it turns a loss threshold that moved 40% between identical runs into one that does not.
- **Weight the RSS indirection table toward the fast cores.** big.LITTLE plus a flat table feeds 1.8 GHz cores exactly as hard as 2.4 GHz ones. `ethtool -X <iface> weight 1 1 1 1 3 3 3 3`, matched to the queue-to-CPU map, is worth **25-32%**, confirmed independently on igb and mlx5. Pinning everything to the big cores instead *halves* throughput; the little cores carry real work.
- **Ring size does nothing.** Tested 256 to 4096 on igb and 1024 to 8192 on mlx5. No effect either time. It is the obvious knob and it is the wrong one.

`deploy/f_datapath_tune.py` applies the ones that are runtime-settable and reports the IOMMU, which is not.

### What the verdict counters and drop events cost a firewall zone

*Since 0.16.*

A zone may count what it allowed and dropped (`stats = on`) and record what its rules drop (`drop_events = on`); both are off unless the policy asks ([the FWL guide](fwl/05-observability.md#what-a-zone-allowed-and-dropped-stats)). The question for a datapath whose figure is 98.7% of line is what either adds per packet.

**Measured** with `fwl/fwl/tools/zone_cost.py`: one `@xdp` program in five configurations of two policies, run with `BPF_PROG_TEST_RUN` on one P-core of an i5-13600KF (kernel 6.12), as root in a container with its own network namespace and bpffs, attached to nothing. *gateway* is a WAN zone as a gateway writes it (established and related traffic allowed by conntrack, a blocklist table, two port rules, `default drop`); *minimal* is one port rule and `default drop`, the smallest program that still parses a packet. *Allowed*: a packet of an established flow (in *minimal*, of the allowed port), 2,000,000 times in one run, the kernel's mean per packet. *Dropped*: a SYN the default drops, 600,000 times: in one run where at most 100 are recorded, and in runs of 3,000 with the ring drained between them (outside the timing, as `fd` drains it) where every one is. Median of seven rounds, each a fresh load, with the lowest and highest round; 2026-12-06.

| policy | configuration | allowed, ns/packet | over off | dropped, ns/packet | over off |
|---|---|---|---|---|---|
| gateway | off | 32 (29-37) | | 34 (22-49) | |
| gateway | `stats = on` | 33 (31-35) | +1 | 39 (34-54) | +5 |
| gateway | `drop_events = on`, past the rate | 31 (29-33) | -1 | 45 (37-75) | +11 |
| gateway | `drop_events = 1000000`, every drop recorded | 32 (29-34) | +0 | 194 (91-231) | +160 |
| gateway | both, past the rate | 34 (33-34) | +2 | 42 (42-44) | +8 |
| minimal | off | 6 (6-7) | | 6 (5-7) | |
| minimal | `stats = on` | 7 (6-7) | +1 | 7 (6-9) | +1 |
| minimal | `drop_events = on`, past the rate | 5 (5-7) | -1 | 20 (19-20) | +14 |
| minimal | `drop_events = 1000000`, every drop recorded | 5 (4-10) | -1 | 81 (73-166) | +75 |
| minimal | both, past the rate | 5 (5-7) | -1 | 19 (18-21) | +13 |

- **The counters cost about a nanosecond a packet, on either path.** +1 ns allowed and +1 ns dropped in *minimal*, whose rounds agree to a nanosecond; in *gateway* +1 ns allowed, and a dropped figure (+5) that is inside the spread of `off`'s own rounds (22 to 49 ns from load to load) and so says nothing finer than "a few". It is one per-CPU array lookup, which the kernel inlines, the frame's length, and two additions on a row the CPU owns.
- **Drop events cost an allowed packet nothing.** 31 to 34 ns in every *gateway* configuration and 5 to 7 in *minimal*, differences of a nanosecond in both directions: the recording code is reached only through a drop's `return`.
- **A dropped packet past the rate costs about 13 ns more**: the window's lookup, the clock (`bpf_ktime_get_ns`) and the tally, with no ring access. This is the path a flood takes: of 600,000 drops in one run, 100 were recorded and 599,900 suppressed. A zone dropping a million packets a second spends 13 ms of one core a second on it.
- **A dropped packet that is recorded costs 75 to 160 ns more**: the ring reservation, the parse into the 72-byte record, the submit and its wake-up of the reader. The rate bounds it: at the default 100 records a second that is at most 16 µs of one core a second, whatever the flood.
- **As a share of the firewall's budget.** At 10 GbE line rate and IMIX a packet arrives every 305 ns, and the compiled program on the rig above costs 411 ns per packet, spread over its cores, which is under 5% of the machine. One nanosecond is 0.3% of the first and 0.24% of the second on this machine. The rig's cores are slower: if the counters cost four times as much there (an estimate from the clock rates, not a measurement), that is about 1% of the program's own cost and about 0.05% of the machine's.
- **Not measured: throughput.** There was no NIC and no rig for this change, only `BPF_PROG_TEST_RUN` on a development machine: the figures are the program's own cost with the test harness's, and say nothing of cache pressure beside a driver. The rig's 98.7% was measured with neither feature compiled in, which is why both are off by default and a policy that does not ask compiles to the bytes it did. Rerun RFC 2544 on the rig with `stats = on` before quoting a line-rate figure with it.
- **Code size.** `stats = on` adds 21 instructions and 8 bytes of stack to the *gateway* program (312 to 333 instructions, 144 to 152 bytes) and 4 instructions and 4 bytes to *minimal* (57 to 61): the lookup's key is the only thing it keeps on the stack. `drop_events` adds one `fwl_drop_event` to the object (146 instructions, a frame of 16 bytes) and turns each policy drop's `return` into a call to it (*gateway*: 312 to 322 instructions). An endpoints zone's widest program is already at the verifier's 512 bytes of stack (`agent/tests/test_stack_budget.py`): `stats = on` there has not been tried.

### Before quoting any of this

- **Always state the frame size.** 10 GbE is 14,880,952 pps at 64 bytes and 812,743 at 1518. The same box does 26% of line at one and 98% at the other, and a number without its frame size is not a measurement.
- **Written as rules, a policy costs dearly; written as data, it costs nothing.** 1,000 rules drops forwarding to 994,638 pps and 2,000 to 385,826, because every packet walks the whole chain at about a nanosecond a rule. The ceiling is **8,192 rules** (the verifier's jump-sequence limit, past which no arrangement of the policy loads), and the compiler warns above 2,048 that the throughput is what it is. The same policy as one lookup against a **50,000-entry** trie runs at 99% of line in 227 instructions. Both measured: `f.planning/rig-evidence/ACL_SCALING_2026-08-23.md`.

Harness and full results, including how two earlier conclusions here turned out to be artifacts: `tests/system/hw/l13_02_rfc2544_throughput.py` and `f.planning/rig-evidence/RFC2544_10G_2026-08-23.md`.


## Kubernetes CNI

f as the CNI of a Google Kubernetes Engine cluster, against the two datapaths GKE itself offers, on three otherwise identical clusters, measured on 2026-12-02. Every run's raw result is in [`perf-data/cni-gke-2026-12-02.json`](perf-data/cni-gke-2026-12-02.json); the harness is [`tests/perf/cni_bench.py`](../tests/perf/cni_bench.py), which runs against any cluster's kubeconfig (`--kubeconfig`, `--label`, `--out`), and `cni_bench.py report <file>` prints the tables below from a results file. The tables are f 0.8.1's. f was measured again before 0.8.2, on master and on one cluster made the same way: [Rerun before 0.8.2](#rerun-before-082), raw results in [`perf-data/cni-gke-f-0.8.2-2026-12-02.json`](perf-data/cni-gke-f-0.8.2-2026-12-02.json). The charts show both. How each node's agent scales with the cluster's size (to 8,000 nodes, simulated with kwok on one machine) is [Cluster size](#cluster-size-one-agent-against-8000-nodes-kwok). f 0.9.0 against upstream Cilium, two clusters at a time: [below](#f-090-against-upstream-cilium); the same again with f 0.15.0 as released: [f 0.15.0 against upstream Cilium](#f-0150-against-upstream-cilium).

### In short, release by release

- **0.8.1**, on three identical GKE clusters: lower pod-to-pod latency and a higher connection rate than Dataplane V2 and Calico, and it did not enforce 101 NetworkPolicies on one pod ([Results](#results)).
- **Before 0.8.2**, measured again: f enforced 101 and 1,001 NetworkPolicies on one pod at no measurable cost, and made a new Service answer in 0.3 s with 4,000 others ([Rerun before 0.8.2](#rerun-before-082)).
- **0.9.0** against upstream Cilium 1.20.5 on GKE, two clusters measured at the same time: f had a lower p99 latency across nodes, a third of the memory and faster Service programming on every cluster. Its higher connection rate was mostly Cilium's Hubble, on by default; with Hubble off the two clusters disagreed by more than the CNIs did, so which datapath is faster is not settled ([the comparison](#f-090-against-upstream-cilium)).
- **Before 0.11**, one agent against simulated nodes: it kept up with 8,000 nodes (240,000 pods), and since 0.11 translates only what changed: at 5,000 nodes a new Service answers in 0.6 s and a NetworkPolicy is in force in 0.13 s ([Cluster size](#cluster-size-one-agent-against-8000-nodes-kwok)).
- *Since 0.12*: [direct server return for NodePorts](#direct-server-return-for-nodeports) and the cost of [flow records](#flow-records-what-seeing-every-connection-costs).
- **0.15.0** against upstream Cilium 1.20.5 again, as released and installed with `kubectl f install`, the 0.9.0 comparison repeated: f was faster on one node on every cluster, with Hubble on or off; across nodes it had the lower median latency on every cluster and a 4.7-16.9% higher connection rate than Cilium without Hubble, but a higher p99 latency in three of four runs on one pair of clusters. It programmed Services in about half the time, and its pods used 34.5-37.3% of Cilium's memory with the same history (61.6% with WireGuard). f 0.9.0 on the same VMs measured within 7% of 0.15.0 ([the comparison](#f-0150-against-upstream-cilium)).

![TCP_RR p50 latency and TCP_CRR rate per path, f 0.15.0 against Cilium 1.20.5](img/cni-vs-cilium-0.15.0.png#gh-light-mode-only)
![TCP_RR p50 latency and TCP_CRR rate per path, f 0.15.0 against Cilium 1.20.5](img/cni-vs-cilium-0.15.0-dark.png#gh-dark-mode-only)

### The clusters

| | f | Dataplane V2 | Calico + kube-proxy |
|---|---|---|---|
| created with | as [gke.md](gke.md) says: neither flag below, and the agent-not-ready node taint | `--enable-dataplane-v2` | `--enable-network-policy` |
| datapath | f 0.8.1 as released: `ghcr.io/einheitdev/f:0.8.1`, `f-compiler:0.8.1`, `deploy/k8s/f-cni.yaml` of `v0.8.1` with gke.md's two changes | GKE's Cilium (`cilium:v1.19.4-gke1.36-gke.3`), eBPF | Calico (`calico/node:v3.30.4-gke.4`) for NetworkPolicy, on GKE's own CNI |
| Services | f, at the pod's veth. **GKE's kube-proxy still runs** (gke.md § [kube-proxy](gke.md#kube-proxy)) and writes its rules, but sees none of the benchmark's traffic | Cilium; no kube-proxy | kube-proxy, iptables mode |

All three: GKE Standard 1.36.4-gke.2377000, `europe-west1-b`, three `n2-standard-8` nodes (8 vCPU, 32 GB, gVNIC; Google caps the VM's egress at 16 Gb/s), Container-Optimized OS (kernel 6.12.110, containerd 2.2.7), VPC-native, pods at MTU 1460, Cloud Logging and Monitoring off.

### Method

The pods are pinned with `nodeName`: on node A the client and a same-node server, on node B the cross-node server and, separately, the ClusterIP's one backend; on node C the backends of the Service-programming test. They are `ubuntu:24.04` with iperf3 3.16 and netperf 2.7 installed at start. Each test runs detached in the client pod and its output is collected afterwards.

- **TCP throughput:** iperf3, 15 s with the first 2 s omitted, one stream and eight.
- **TCP_RR:** netperf, 1-byte request and 1-byte response over one connection, 15 s: p50 and p99 latency.
- **TCP_CRR:** netperf, a new connection for every 1-byte transaction, one at a time, 10 s.
- **UDP:** iperf3, 64-byte datagrams at full speed from four streams, 10 s: what the receiver got, and the loss.
- **Paths:** pod to pod on one node; pod to pod across nodes; through a ClusterIP whose one backend is on the other node; across nodes with 20 and with 100 NetworkPolicies selecting the server, each admitting a label no pod has, plus the one that admits the client (21 and 101 in all).
- Every test once as a warm-up, then **five repetitions**, interleaved (all paths and tests, then all again): the median, and the range of the five.
- **CPU:** `/proc/stat` of nodes A and B over each test's steady state (from 2 s in to 2 s before its end), less the same nodes at rest. It counts everything on the node, iperf3 and netperf included, so it compares the datapaths only because everything else is the same on all three.
- **Memory:** the working set of the CNI's own pods (`f`, `anetd`, `calico-*`, `kube-proxy`), from the kubelet's summary API.
- **Service programming:** from the client pod, both ends read from the pod's own clock: a new Service (selecting one backend) is created and polled every 20 ms until a connection through its ClusterIP answers; then its selector is changed to another backend and polled until that backend answers. Five times with no other Services, again after 1,000 Services (each selecting two backends) were created, and again after 4,000. Not 5,000: GKE's default Service range is a /20, 4,094 ClusterIPs, and the API server refuses the rest on every cluster.

### Results

**On the datapath, f was the fastest of the three wherever it worked.** Across nodes, a request/response took 73 µs at the median against 93 for Dataplane V2 and 94 for Calico, and f opened 4,547 connections a second against 2,646 and 3,471: 1.7x Dataplane V2 and 1.3x Calico. On one node the difference is larger: 20 µs, 15,413 connections a second, 41 Gb/s in one TCP stream against 25-28, most likely because f hands a packet from one pod's veth straight to the other's (FWL_V04_SPEC.md § [Forwarding to endpoints](FWL_V04_SPEC.md#forwarding-to-endpoints-delivery-by-lookup)) rather than through the node's IP stack; how the other two deliver on GKE was not examined. Through a ClusterIP f lost almost nothing against going to the pod directly. Across nodes every CNI reached the VM's 16 Gb/s egress cap with eight streams, so that row says nothing about the datapaths except their CPU: f moved the same 15.7 Gb/s with 2.0 cores of the two nodes, Dataplane V2 with 2.8, Calico with 3.3.

**It was not ahead everywhere.** Calico's p99 latency across nodes was as low as f's (165 µs against 169) and lower with policies in force (164 against 189); policies cost f something where they cost the others nothing measurable (with 21 of them: p50 73 to 80 µs, 8% fewer connections a second, p99 +12%); 101 policies on one pod it did not enforce at all; and with 4,000 Services it was slower than Dataplane V2 to program a change. Those and two more are [below](#what-f-does-worse); on master the policies, the 4,000 Services and the 4-tuple collision measure as fixed ([Rerun before 0.8.2](#rerun-before-082)).

![TCP_RR p50 latency and TCP_CRR rate, per path and CNI](img/cni-latency.png#gh-light-mode-only)
![TCP_RR p50 latency and TCP_CRR rate, per path and CNI](img/cni-latency-dark.png#gh-dark-mode-only)

**same node**, median (min-max) of the runs

| | f | Dataplane V2 | Calico + kube-proxy |
|---|---|---|---|
| TCP, 1 stream, Gb/s | 41.0 (40.2-41.2) | 25.3 (24.8-25.9) | 28.2 (27.1-28.4) |
| TCP, 8 streams, Gb/s | 159.0 (153.0-161.9) | 101.3 (100.6-102.6) | 111.6 (110.0-112.6) |
| TCP_RR p50, µs | 20 (20-21) | 28 (28-28) | 26 (26-27) |
| TCP_RR p99, µs | 33 (32-33) | 54 (53-56) | 48 (47-51) |
| TCP_CRR, conn/s | 15,413 (14,747-15,602) | 5,882 (5,700-5,924) | 10,186 (9,857-10,382) |
| UDP 64 B, kpps received | 720 (709-733) | 357 (341-369) | 409 (400-414) |
| UDP 64 B, loss % | 3.9 (2.6-4.7) | 0.9 (0.5-1.1) | 1.3 (1.2-1.5) |

**across nodes**, median (min-max) of the runs

| | f | Dataplane V2 | Calico + kube-proxy |
|---|---|---|---|
| TCP, 1 stream, Gb/s | 15.4 (15.2-15.4) | 15.2 (15.1-15.5) | 13.9 (13.7-14.1) |
| TCP, 8 streams, Gb/s | 15.7 (15.7-15.7) | 15.7 (15.7-15.8) | 15.7 (15.7-15.7) |
| TCP_RR p50, µs | 73 (71-77) | 93 (89-109) | 94 (91-101) |
| TCP_RR p99, µs | 169 (166-181) | 204 (199-348) | 165 (158-170) |
| TCP_CRR, conn/s | 4,547 (4,417-4,715) | 2,646 (2,300-2,889) | 3,471 (3,452-3,476) |
| UDP 64 B, kpps received | 890 (753-963) | 551 (541-600) | 506 (431-533) |
| UDP 64 B, loss % | 34.0 (30.3-43.1) | 16.8 (9.0-20.6) | 27.7 (21.8-38.1) |

**ClusterIP, backend on another node**, median (min-max) of the runs

| | f | Dataplane V2 | Calico + kube-proxy |
|---|---|---|---|
| TCP, 1 stream, Gb/s | 15.3 (15.2-15.3) | 15.1 (15.0-15.4) | 13.9 (13.6-14.1) |
| TCP, 8 streams, Gb/s | 15.7 (15.7-15.7) | 15.7 (15.7-15.8) | 15.7 (15.6-15.7) |
| TCP_RR p50, µs | 78 (73-82) | 96 (92-98) | 93 (92-99) |
| TCP_RR p99, µs | 170 (170-194) | 242 (197-286) | 163 (159-182) |
| TCP_CRR, conn/s | 4,516 (4,257-4,587) | 2,792 (2,316-2,818) | 3,411 (3,366-3,466) |
| UDP 64 B, kpps received | 830 (582-847) | 460 (406-528) | 496 (424-539) |
| UDP 64 B, loss % | 35.0 (30.7-50.7) | 26.8 (14.9-32.7) | 26.2 (22.2-37.2) |

**across nodes, 20 + 1 policies**, median (min-max) of the runs

| | f | Dataplane V2 | Calico + kube-proxy |
|---|---|---|---|
| TCP, 1 stream, Gb/s | 15.4 (15.2-15.5) | 15.3 (15.0-15.4) | 13.8 (13.6-14.1) |
| TCP_RR p50, µs | 80 (79-81) | 95 (91-114) | 93 (88-98) |
| TCP_RR p99, µs | 189 (181-201) | 255 (197-360) | 164 (153-177) |
| TCP_CRR, conn/s | 4,198 (4,095-4,302) | 2,665 (2,270-2,914) | 3,419 (3,340-3,465) |

**across nodes, 100 + 1 policies**, median (min-max) of the runs

| | f | Dataplane V2 | Calico + kube-proxy |
|---|---|---|---|
| TCP, 1 stream, Gb/s | failed (5 of 5) | 15.1 (15.0-15.2) | 13.7 (13.6-13.9) |
| TCP_RR p50, µs | failed (5 of 5) | 92 (86-95) | 93 (91-96) |
| TCP_RR p99, µs | failed (5 of 5) | 215 (197-242) | 163 (161-173) |
| TCP_CRR, conn/s | failed (5 of 5) | 2,823 (2,745-2,859) | 3,398 (3,353-3,435) |

UDP: f delivered the most 64-byte datagrams but also lost the largest share of what was sent: the senders went as fast as they could, and the loss is what the receiver could not take, so it is a property of the whole node rather than a fault. The CPU of a UDP test is what a node saturated with small packets costs, on all three.

**CPU of the two nodes, cores (busy, of which softirq), less idle**

| | f | Dataplane V2 | Calico + kube-proxy |
|---|---|---|---|
| across nodes, TCP 8 streams | 2.01 (1.21) | 2.77 (1.75) | 3.29 (1.99) |
| across nodes, TCP_CRR | 0.36 (0.25) | 2.03 (0.73) | 0.40 (0.36) |
| ClusterIP, TCP_CRR | 0.39 (0.26) | 2.00 (0.75) | 0.40 (0.35) |
| across nodes, UDP 64 B | 9.87 (5.13) | 8.94 (5.36) | 9.02 (5.43) |

**The CNI's own pods, per node, working set MiB** (after the datapath tests; after 4,000 Services)

| | f | Dataplane V2 | Calico + kube-proxy |
|---|---|---|---|
| Calico (`calico-*`) | - | - | 121; 169 |
| Dataplane V2 (`anetd`) | - | 1679; 3365 | - |
| f (`fd`, `agent`) | 104; 134 | - | - |
| kube-proxy | 20; 120 | - | 19; 123 |

**The CNI's own pods' CPU, cores per node**, while the last batch of Services was created and probed

| | f | Dataplane V2 | Calico + kube-proxy |
|---|---|---|---|
| Calico (`calico-*`) | - | - | 0.06 |
| Dataplane V2 (`anetd`) | - | 1.01 | - |
| f (`fd`, `agent`) | 0.84 | - | - |
| kube-proxy | 0.03 | - | 0.03 |

The CNI pods' memory is the kubelet's working set, which includes what the kernel charges to the pod's cgroup; Dataplane V2's 1.7 GB per node is far beyond the others and, likely, mostly the BPF maps Cilium preallocates rather than heap (not examined). Dataplane V2 also used about 1.7 cores more of the two nodes during TCP_CRR than f or Calico; its `anetd` pods averaged 0.08 cores over the whole datapath phase, so that is not the agent, and it was not narrowed down further.

### Service programming

![A new Service, created to first connection, by Service count](img/cni-services.png#gh-light-mode-only)
![A new Service, created to first connection, by Service count](img/cni-services-dark.png#gh-dark-mode-only)

Seconds, median (min-max) of five; the batches once each:

| | f | Dataplane V2 | Calico + kube-proxy |
|---|---|---|---|
| no other Services: a new one, created to first connection | 0.31 (0.31-0.32) | 0.57 (0.32-0.58) | 8.98 (8.98-10.37) |
| no other Services: its selector changed, to the new backend | 0.11 (0.10-0.21) | 0.37 (0.29-0.38) | 9.98 (9.82-10.02) |
| 1,000 Services: a new one, created to first connection | 0.31 (0.31-0.32) | 0.57 (0.30-0.58) | 8.98 (8.98-9.52) |
| 1,000 Services: its selector changed, to the new backend | 0.25 (0.23-0.57) | 0.36 (0.25-0.46) | 10.05 (9.95-10.14) |
| batch up to 1,000 Services: start to the last one answering | 48.8 (1,000 created in 26.0) | 49.1 (1,000 created in 27.0) | 56.9 (1,000 created in 44.4) |
| 4,000 Services: a new one, created to first connection | 2.75 (0.59-2.76) | 0.59 (0.32-0.59) | 9.26 (8.72-9.53) |
| 4,000 Services: its selector changed, to the new backend | 1.92 (1.88-3.17) | 0.33 (0.25-0.44) | 10.09 (9.97-10.53) |
| batch up to 4,000 Services: start to the last one answering | 152.1 (3,000 created in 103.7) | 227.0 (3,000 created in 109.1) | 180.7 (3,000 created in 172.0) |

Calico's 9-10 s at every count is kube-proxy's: GKE runs it with `--iptables-min-sync-period=10s`, so a change waits for the next sync. f was the quickest up to 1,000 Services and the slowest of the two eBPF datapaths at 4,000 ([3. below](#what-f-does-worse)). The batch rows are dominated by the control plane (creating the Services through the API server, and the EndpointSlice controller filling them) rather than by the CNI, and should not be read as a comparison of the three.

### Direct server return for NodePorts

*Since 0.12.*

`nodeport-mode: dsr` ([kubernetes.md](kubernetes.md#direct-server-return-for-nodeports)) against the default `snat`, for a NodePort whose backend is on the other node. Measured in network namespaces on the development workstation (Linux 6.12, 20 CPUs), not on the rig and not across a real network: two nodes and a client on one bridge, each node running the real `fd` with the agent's policy, the client downloading 1 MB 50 times through node A's NodePort from the backend on node B (`tests/perf/nodeport_dsr_cost.py`). Program runs and their time are the kernel's own statistics (`BPF_ENABLE_STATS`, held only for the run); bytes are counted on the bridge by the IP header's length. veth hands the programs GSO-sized packets, so a run is about 25 KB here, not one MTU: compare the two modes, not the runs with a NIC's.

| per 50 MB answered, tcx | node A: bytes sent | node A: tc program runs (ingress / egress) | node A: BPF time | node B: tc program runs | node B: BPF time |
|---|---|---|---|---|---|
| `snat` | 50.3 MB | 1,951 / 1,949 | 4.0 ms | 1,950 / 1,948 | 2.3 ms |
| `dsr` | **59 KB** | 897 / 890 | 1.2 ms | 2,040 / 2,033 | 1.6 ms |

With clsact the same shape: node A sent 50.8 MB under `snat` and 57 KB under `dsr`, its programs ran 2,073 / 2,071 times against 869 / 861.

- **Node A leaves the reply path.** Under `dsr` it sends only the client's own packets on (the ACKs of a download), 0.1% of what it sends under `snat`, and runs its uplink programs for the forward direction alone. Under `snat` every byte of the answer crosses the network twice and node A forwards it; under `dsr` node B sends it straight to the client. The functional proof is `tests/system/test_dsr.py` (8/8 under tcx and clsact: node A's switch port carries no frame from the frontend) and `tests/e2e/kind_dsr.py` on kind (the backend sees a client that is no node through a `Cluster` NodePort on the other node, TCP and UDP).
- **What a packet costs at the uplink.** The ingress program that translates a NodePort packet and sends it on by the FIB ran 0.8-1.8 us per (GSO) run here, in either mode and between runs; the option costs nothing measurable beside the FIB lookup and redirect, and it is added to a SYN and to UDP datagrams only. On node B, reading the option and recording the reverse entry is part of the 0.56-0.59 us its ingress program takes per run with `dsr`. These are workstation numbers with frequency scaling and other load; the ratios are what to take from them.
- **Latency** of a whole fetch (connect, request, answer, close) over the bridge was the same in both modes within noise, 27-29 us median over 200 fetches; a namespace bridge has no wire to save. On a real network the saving is the second crossing of the reply, and node A's CPU.
- **The masquerade ceiling goes for these flows.** Under `snat` a node holds a mapping and a masquerade port per flow it sends on: 4,096 concurrent flows per backend address and port (`rig-evidence/FLOW_RATE_2026-08-23.md`). Under `dsr` it holds none.

### XDP NodePort acceleration

*Since 0.15.* `nodeport-acceleration: xdp` ([kubernetes.md](kubernetes.md#xdp-nodeport-acceleration)) against the tc path, for a NodePort whose backend is on the other node, `nodeport-mode: snat`, so every packet of the flow crosses node A's uplink twice. **Measured in network namespaces on the development workstation (Linux 6.12, 20 CPUs), on veths, not on a NIC, not on the rig, and not on kind** (on kind the uplink is a veth, `fd` keeps the tc path there, and nothing was measured). The topology of `tests/system/test_xdp_nodeport.py`: two nodes and a client on one bridge, the real `fd` with the agent's policy on each, iperf3 from the client through node A's NodePort to a pod on node B, 10 s a test, three rounds alternating the two bundles on node A by reload (`tests/perf/nodeport_xdp_cost.py`, 2026-12-05). Both modes ran with what a veth's XDP_TX needs: an XDP program passing everything on the bridge's port to node A, and every sender filling in its checksums (`tx off`), so the senders sent MTU-sized segments. Program runs and their time are the kernel's own statistics (`BPF_ENABLE_STATS`); CPU is the host's whole busy time from `/proc/stat` per GB moved (client, server, both nodes and the bridge share the CPUs).

| node A, per packet through the NodePort | tc path: `@tc_ingress` + `@tc_egress` | XDP object |
|---|---|---|
| download (the backend's replies, sent back to the client) | 148 + 74 = 222 ns | 198-202 ns |
| upload (the client's packets, sent on to the backend) | 340 + 22 = 362 ns | 323-331 ns |

| end to end, three rounds | tc path | XDP object |
|---|---|---|
| TCP download | 7.07-7.19 Gbit/s, 1.75-1.91 CPU-s/GB | 6.67-6.74 Gbit/s, 1.94-2.01 CPU-s/GB |
| TCP upload | 6.64-6.70 Gbit/s, 1.87-2.07 CPU-s/GB | 6.15-6.40 Gbit/s, 2.03-2.08 CPU-s/GB |
| UDP, 64-byte payloads, unlimited | 447-451 kpps received | 391-419 kpps received (one round lost 69%) |

- **The program does the same work for less.** The XDP object runs the uplink's own ingress code, its egress reverse and the look in one program, with one FIB lookup a packet (the look's answer is given back to the send), about 10% under the two tc programs' time for the same packet.
- **On a veth the path around it costs more than it saves.** A veth hands XDP an skb, which XDP turns into an XDP buffer (a copy where the skb is not one page), and its XDP_TX frame becomes an skb again in the peer, which has to run an XDP program to take it at once: the skb XDP exists to avoid is built anyway, twice. End to end the XDP path was 5-8% slower and cost 5-10% more CPU here, and a burst of small UDP datagrams overran the peer's ring in one round. This is why `fd` keeps a veth on the tc path unless told otherwise (`endpoints.xdp_on_veth`), besides the checksums a veth leaves partial.
- **On a NIC with native XDP** the skb, GRO, the tc hooks and the qdisc are not built or run at all for these packets, which is what the acceleration is for; f's XDP forwarding with a FIB lookup a packet runs at 3.87 Mpps at 64 bytes on the rig ([above](#performance)). That gain was **not measured** for NodePorts: there is no NIC with native XDP on the workstation and the rig was not used. It is the next measurement, with `tests/perf/nodeport_xdp_cost.py`'s method on two NICs.

### What f does worse

Four things this benchmark found in 0.8.1, as measured then. The first three are fixed on master and were measured again on GKE ([Rerun before 0.8.2](#rerun-before-082)); the fourth was not looked at again.

**1. 101 NetworkPolicies on one pod: f does not enforce them as written.** With 21 policies selecting the server, f enforced them like the others (the unlabelled pod refused, the client admitted, within 6.4 s). With 101 it never loaded them, and what it kept in force refused the very client they admit: all fifteen tests failed to connect, where Dataplane V2 and Calico ran them at full speed. f-agent compiles the cluster's policy into one program per hook and reloads it as policies arrive. In its log, on every node: bundles up to 22 selectors loaded; at 35 the kernel's verifier refused the program (`dereference of modified ctx ptr R1 off=40 disallowed`: a code-generation fault, not a size limit); from 54 selectors on fwl refused it itself (`rule 3 ... is too large for one pipeline stage -- about 27212 instructions against a budget of 24000`; about 51,800 at 101 policies, so roughly 500 instructions per selector). "The running policy stays": the node kept the bundle with about twenty of the policies: the server isolated, the client's own policy not among them. A cluster whose policies grow past that point is enforced by a policy it no longer has, and nothing in Kubernetes shows it; the agent's log and `f_agent_compiles_total{result="compile_failed"}` do. The policies here are ordinary, one `podSelector` peer each.

*Measured on master, 2026-12-02 ([Rerun before 0.8.2](#rerun-before-082)):* 21, 101 and 1,001 policies on the server were each enforced as written (the unlabelled pod refused, the client admitted), and none cost anything measurable: across nodes, TCP_RR p50 88 µs with no policy, 90, 89 and 85 µs with 21, 101 and 1,001; TCP_CRR 3,998 connections a second, then 3,940, 4,013 and 4,064, all within the five runs' spread. No agent compiled anything after its first policy, none reported a stale policy, and a policy deleted was out of force within 0.7 s at every count. The 1,001 were in force as fast as `kubectl apply` created them: the agents' `policy: in force:` lines follow the creations one pass each, the last within a second of the apply returning, 149 s after the first (the API's pace, not the CNI's). What changed: NetworkPolicy is the contents of two policy tables rather than rule terms (FWL_V04_SPEC.md § [Policy over identities at scale](FWL_V04_SPEC.md#policy-over-identities-at-scale-policy-tables)), so the program is the same at any number of policies (2,140 instructions in the pods' `@tc_ingress` and 2,170 in `@tc_egress` for this policy set, at 20, 101 and 1,000 policies; 0.8.1: 5,253 / 6,142 at 20, and no program at all from 35) and a policy created or deleted is table writes, not a compile; the verifier's refusal at 35 was a code-generation fault (clang kept `&ctx->ifindex` in a register across a long chain of `pkt.endpoint` reads), fixed on its own; and a node that cannot put the cluster's policy in force says so in Kubernetes, `f_agent_policy_stale` and Events on the Node and the policies ([kubernetes.md § When a policy cannot be enforced](kubernetes.md#when-a-policy-cannot-be-enforced)).

**2. A direct connection on a 4-tuple a ClusterIP connection just used never completes.** The client connects to a ClusterIP whose one backend is pod B, from source port P, and closes; a second later it connects to pod B's own address from the same port P. On f the connection times out (3 s; the client sends no reset either, so nothing reached it at all, not even a reply translated to the wrong address); on Dataplane V2 and Calico it connects in under a millisecond. Each retry keeps it so: a client retrying every 5 s was still refused after 7 minutes. This wrecked the first run on f ([`first-run-cni-gke-2026-12-02.json`](perf-data/first-run-cni-gke-2026-12-02.json)), where one server was both the ClusterIP's backend and the direct target: once the ClusterIP tests had run, TCP_CRR straight to the pod fell from 4,600 to 1,076, then 102, then 0 connections a second, and TCP_RR to 0, while the same tests through the ClusterIP, to the same server, ran normally. Reusing a source port that soon is what heavy connection churn does (`tcp_tw_reuse` and a wide port range, as here), and reaching one backend both ways is what a headless Service beside a ClusterIP does. The final runs give the ClusterIP its own backend so that the other numbers are not this bug, and keep it as a check of its own (`checks.collision` in the results).

*Measured on master, 2026-12-02:* the direct connection on the reused 4-tuple connects in 0.34 ms. 0.8.1, run again on the same VMs right after, still timed out (3 s) exactly as above, so the cluster is not why. The state was f's own: the ClusterIP connection left its reply tuple (B:port to the client's P) in `fwl_svc_rev`, an LRU map nothing ended, and the direct connection's replies have that tuple, so B's SYN-ACK left the client's veth with the ClusterIP as its source; the client's socket, connected to B, could not take it. Now a pod's SYN or UDP datagram to an address that is no frontend takes the tuple from the Service flow that recorded it, and every reverse entry ends with its flow, on kube-proxy's conntrack timeouts (docs/FWL_V04_SPEC.md § Services, "Flow lifetimes"); `tests/system/test_service_tuple_reuse.py` reproduces it on veths, both families, TCP and UDP.

**3. Programming Services slows down with their number.** Up to 1,000 Services f made a new one answer in 0.31 s and followed a selector change in 0.11-0.25 s, the quickest of the three. At 4,000 it took 2.75 s and 1.92 s, against 0.59 s and 0.33 s for Dataplane V2. f-agent's reconcile pass, which runs on every API event, rereads and rediffs every Service: its duration in the agent's log grows linearly, from 20 ms with only the cluster's own Services to 1.5 s at 4,000, and a change waits for the pass in flight and then its own. Creating 3,000 Services kept the agent at 0.8 of a core per node throughout. Separately, and not measured: f's Service frontend table holds 4,096 entries (`SERVICES_MAX`, `agent/f_agent/translate.py:118`), one per Service port. GKE's /20 kept this test under it; a cluster with a larger Service range and more Service ports than that would not have them all programmed.

*Measured on master, 2026-12-02:* at 4,000 Services a new one answered in 0.32 s (0.32-0.69) and a selector change in 0.15 s (0.14-0.36), against 0.8.1's 2.75 s and 1.92 s, and below Dataplane V2's 0.59 s and 0.33 s of the comparison; with no other Services and at 1,000 the same as before (0.31 s; changes 0.11 and 0.13 s). While 3,000 Services were created the CNI's pods used 0.27 of a core per node (0.8.1: 0.84), and after 4,000 their working set was 163 MiB per node (0.8.1: 134; the Services tables are sized from the cluster now). The last Service of a batch answered 2.7 s after the API server had created the batch's last (1,000 in 46.3 s) and 0.3 s after (3,000 in 176.9 s); the API server was slower than on the day of the comparison, which created the 1,000 in 26.0 s. What changed: a pass plans again only the Services whose objects changed and writes only the rows that changed, with every Service planned again every five minutes as a safety net; the Services tables grow with the cluster, from 4,096 frontends up to `services-max` (65,536 by default), and a Service that still does not fit is logged, counted (`f_agent_services_unprogrammed`) and given a Warning Event rather than left out silently ([kubernetes.md](kubernetes.md#services), "What a change costs" and "How many"). Past 4,096 frontends was not measured: GKE's /20 Service range stops short of it.

**4. A small-packet UDP flood disturbed the node's own connections.** In the first runs, where results were read through a `kubectl exec` stream left open during the test, 12 of f's 15 UDP tests lost that stream (`read tcp ... i/o timeout` after 60 s), and none of Dataplane V2's 15. The stream runs from the API server through konnectivity to the node's kubelet. f also put through the most packets (720 thousand a second on one node, twice Dataplane V2's), so this may be what a saturated node does rather than anything f does wrong; it was not narrowed down. The final runs collect each result after its test, and nothing broke.

### Rerun before 0.8.2

On 2026-12-02, after the comparison, f alone again: one cluster made exactly as the comparison's f cluster (GKE 1.36.4-gke.2377000, `europe-west1-b`, three `n2-standard-8` with gVNIC, Container-Optimized OS, f per gke.md with `routes: "0"`, `nodeports: "1"` and RFC 1918 `cluster-cidrs`), running master at `f7b71e9` (policy tables, incremental Service planning and the 4-tuple fix, what becomes 0.8.2), as images built the way the kind runs' are: `f:0.8.1` with master's `fd`, `fctl`, `f-cni` and the `loopback` plugin, `f-compiler:0.8.1` with master's `fwl` and `f_agent`. The same harness and parameters, five repetitions, plus a 1,000 + 1 policy phase. Then, on the same cluster and VMs, the released 0.8.1 again (`deploy/k8s/f-cni.yaml` of `v0.8.1`, the same ConfigMap) over the same paths and the 21-policy phase, as a control: VMs differ from day to day, and a comparison across clusters says as much about them as about f.

TCP_RR, TCP_CRR and one TCP stream, median (min-max) of five runs:

| path | | 0.8.1 (comparison cluster) | master | 0.8.1 on master's VMs |
|---|---|---|---|---|
| same node | TCP_RR p50, µs | 20 (20-21) | 20 (19-20) | 19 (19-19) |
| same node | TCP_RR p99, µs | 33 (32-33) | 32 (31-32) | 31 (31-31) |
| same node | TCP_CRR, conn/s | 15,413 (14,747-15,602) | 15,740 (15,138-15,856) | 15,979 (15,323-16,081) |
| same node | TCP, 1 stream, Gb/s | 41.0 (40.2-41.2) | 41.3 (37.9-41.6) | 41.6 (41.5-42.0) |
| across nodes | TCP_RR p50, µs | 73 (71-77) | 88 (83-91) | 82 (81-86) |
| across nodes | TCP_RR p99, µs | 169 (166-181) | 202 (182-213) | 184 (165-190) |
| across nodes | TCP_CRR, conn/s | 4,547 (4,417-4,715) | 3,998 (3,811-4,111) | 4,134 (4,074-4,279) |
| across nodes | TCP, 1 stream, Gb/s | 15.4 (15.2-15.4) | 15.2 (15.0-15.3) | 15.1 (15.0-15.2) |
| ClusterIP, backend on another node | TCP_RR p50, µs | 78 (73-82) | 90 (85-96) | 85 (83-88) |
| ClusterIP, backend on another node | TCP_RR p99, µs | 170 (170-194) | 210 (177-235) | 186 (172-216) |
| ClusterIP, backend on another node | TCP_CRR, conn/s | 4,516 (4,257-4,587) | 3,851 (3,671-4,109) | 4,188 (3,840-4,255) |
| ClusterIP, backend on another node | TCP, 1 stream, Gb/s | 15.3 (15.2-15.3) | 15.1 (15.0-15.2) | 15.1 (14.9-15.2) |
| across nodes, 20 + 1 policies | TCP_RR p50, µs | 80 (79-81) | 90 (84-95) | 85 (80-87) |
| across nodes, 20 + 1 policies | TCP_RR p99, µs | 189 (181-201) | 203 (200-226) | 182 (169-186) |
| across nodes, 20 + 1 policies | TCP_CRR, conn/s | 4,198 (4,095-4,302) | 3,940 (3,800-4,031) | 3,896 (3,791-3,901) |
| across nodes, 20 + 1 policies | TCP, 1 stream, Gb/s | 15.4 (15.2-15.5) | 15.1 (14.8-15.2) | 15.2 (15.0-15.4) |
| across nodes, 100 + 1 policies | TCP_RR p50, µs | no connection (5 of 5) | 89 (83-90) | - |
| across nodes, 100 + 1 policies | TCP_RR p99, µs | no connection (5 of 5) | 191 (187-226) | - |
| across nodes, 100 + 1 policies | TCP_CRR, conn/s | no connection (5 of 5) | 4,013 (3,840-4,117) | - |
| across nodes, 100 + 1 policies | TCP, 1 stream, Gb/s | no connection (5 of 5) | 15.2 (15.0-15.3) | - |
| across nodes, 1,000 + 1 policies | TCP_RR p50, µs | - | 85 (80-89) | - |
| across nodes, 1,000 + 1 policies | TCP_RR p99, µs | - | 180 (167-187) | - |
| across nodes, 1,000 + 1 policies | TCP_CRR, conn/s | - | 4,064 (4,040-4,139) | - |
| across nodes, 1,000 + 1 policies | TCP, 1 stream, Gb/s | - | 15.1 (15.0-15.1) | - |

- **On one node nothing moved**: 20 µs and 15,700-16,000 connections a second on all three.
- **Across nodes the cluster moved more than f did.** Master was 15 µs slower at the median than the comparison's 0.8.1 (88 against 73), but 0.8.1 on master's own VMs was 82: most of that is the VMs. What is left, 6 µs at p50 and 3% fewer connections a second across nodes, and 8% fewer through the ClusterIP, may be master's (the Service flow lifetimes are bookkeeping on every Service packet), or the hour between the two runs, which were one after the other rather than interleaved; the ranges nearly touch. Not narrowed down. The CPU of the two nodes was the same for both (8 streams across nodes: 2.59 and 2.55 cores; TCP_CRR 0.37 and 0.44). Against the comparison's Dataplane V2 (93 µs, 2,646 connections a second) and Calico (94 µs, 3,471) master is still ahead, but those were other VMs on another day.
- **Policy is free now.** With 21, 101 and 1,001 policies master is where it is with none; 0.8.1 on the same VMs lost 6% of its connections a second with 21 (4,134 to 3,896), as it did in the comparison ([follow-up 6](#follow-ups)).
- **The checks**: every policy count enforced as written (unlabelled refused, client admitted; 21 in 6.5 s and 101 in 18.1 s from the start of `kubectl apply`, 0.8.1's 6.4 and Dataplane V2's 16.2 in the comparison); the 4-tuple collision connects (0.8.1 on the same VMs: times out); Service programming as in finding 3.
- **Not measured**: f-agent's metrics during the policy phases (`checks.policy_*.agent_metrics` in the file holds errors): every scrape of `/metrics` answered 500 on master, four gauges missing from the agent's catalogue, found by `tests/e2e/kind_observe.py` and fixed after these images were built ([conformance.md](conformance.md#results)). The datapath does not depend on them.

### Cluster size: one agent against 8,000 nodes (kwok)

Every node's f-agent watches the whole cluster (every pod, node, Service, EndpointSlice and policy), although only its own node's pods are local, so its cost grows with the cluster even where the node does not. This measures that on one workstation, on 2026-12-03: a kind cluster of two real nodes running f (`encryption: wireguard`, no kube-proxy), and [kwok](https://kwok.sigs.k8s.io/) registering fake nodes and pods in the same API server. The fake ones run nothing, but the agents see them exactly as real ones. The harness is [`tests/perf/kwok_scale.py`](../tests/perf/kwok_scale.py) (`up`, `run --steps`, `down`, `report <file>`), the raw results [`perf-data/kwok-scale-2026-12-03.json`](perf-data/kwok-scale-2026-12-03.json) (runs `master`, `fixed`, `fixed-8000`, since [finding 5](#what-it-found) `idle-check-only` and `idle`, and since finding 6, on 2026-12-04, `incremental`), and `kwok_scale.py report` prints the tables below from it.

**The workload**, per fake node: 30 pods; every 10 pods one label set (a Deployment: `app` and `pod-template-hash`) with its own Service; every 30 label sets one namespace, with one NetworkPolicy admitting the namespace's own pods on tcp/8080. Every fake node publishes a WireGuard key and endpoint, so each real node's device has a peer and a route for it. So at 5,000 nodes: 150,000 pods, 15,000 identities, 15,000 Services with 150,000 endpoints, 500 policies making 450,000 `pol_in` entries, 5,000 WireGuard peers. The fake nodes' addresses are blackholed inside the kind nodes, so nothing the agents or WireGuard send to them leaves a node.

**At each step**, on the worker's agent: its RSS and CPU (this machine's `/proc`) over 60 s at rest and over 60 s while 20 pods a second are replaced across the fake nodes; the duration of its passes; and, from a client pod on the worker, how long a change takes to be in force there: a new Service until its ClusterIP answers, its selector changed until the new backend answers, a NetworkPolicy isolating a backend until connections to it time out three times running and its deletion until they answer, timed from the API call in the pod; and a node joining, from its creation until the worker's agent logs its WireGuard route (the kubelet's log timestamps, same clock). Five of each. Two runs: master (`cb5fe8d`) and the branch with the fixes [below](#what-it-found), each on a fresh cluster grown 100, 500, 1,000, 2,000, 3,000 and (the branch) 5,000 fake nodes; then the branch alone in one step to 8,000, where this machine's memory stopped it (46 of 62 GiB in use; the API server alone 11 GiB).

**master**, median (min-max) of five; at 3,000 nothing at all ([below](#what-it-found)):

| fake nodes | 100 | 500 | 1,000 | 2,000 | 3,000 |
|---|---|---|---|---|---|
| a pass at rest, ms | 59 | 301 | 669 | 1,453 | 2,284, and it fails |
| a new Service, created to first connection, s | 0.29 | 0.57 | 0.84 | 2.46 (1.92-2.72) | never |
| its selector changed, to the new backend, s | 0.19 | 0.42 | 0.80 | 1.70 | never |
| a NetworkPolicy, created to refusing, s | 0.40 | 0.65 | 1.03 | 1.83 (1.73-2.81) | never |
| a node joins, to its WireGuard route, s | 0.19 | 0.48 | 0.94 | 1.80 | never |
| a new Service while pods churn, s | 0.29 | 0.83 | 1.12 | 2.99 | never |
| agent RSS, MiB | 45 | 110 | 181 | 340 | 462 |
| agent CPU at rest / pods churning, cores | 0.02 / 0.56 | 0.07 / 0.81 | 0.13 / 0.88 | 0.28 / 0.91 | 0.52 / 0.55 |

**The branch**, median (min-max) of five:

| fake nodes | 100 | 500 | 1,000 | 2,000 | 3,000 | 5,000 | 8,000 |
|---|---|---|---|---|---|---|---|
| a pass at rest, ms | 26 | 173 | 395 | 829 | 1,416 | 2,516 | 4,135 |
| a pass that wrote, pods churning, ms | 63 | 244 | 502 | 1,153 | 1,863 | 3,823 | 5,898 |
| passes a second, pods churning | 8.2 | 3.2 | 1.6 | 0.77 | 0.50 | 0.23 | 0.15 |
| a new Service, created to first connection, s | 0.29 | 0.30 | 0.57 | 1.10 | 2.73 | 5.73 (4.10-6.27) | 10.35 (7.38-10.62) |
| its selector changed, to the new backend, s | 0.13 | 0.27 | 0.52 | 1.05 | 1.67 | 2.89 | 4.98 |
| a NetworkPolicy, created to refusing, s | 0.37 | 0.52 | 0.75 | 1.25 | 1.80 | 2.88 (2.59-3.03) | 9.25 (8.56-9.83) |
| the NetworkPolicy deleted, to answering, s | 0.29 | 0.28 | 0.56 | 1.10 | 1.63 | 2.99 | 8.66 (1.09-9.75) |
| a node joins, to its WireGuard route, s | 0.15 | 0.30 | 0.60 | 1.18 | 1.84 | 3.47 | 10.54 |
| a node leaves, its route gone, s | 0.15 | 0.33 | 0.62 | 1.74 | 3.08 | 6.00 | 10.25 |
| a new Service while pods churn, s | 0.29 | 0.53 | 0.83 | 1.65 | 3.54 | 7.13 | 11.96 |
| agent RSS at rest, MiB | 47 | 117 | 198 | 370 | 531 | 826 | 1,353 |
| agent CPU at rest, cores | 0.01 | 0.04 | 0.09 | 0.18 | 0.45 | 0.67 | 0.90 |
| agent CPU, pods churning, cores | 0.47 | 0.75 | 0.77 | 0.88 | 0.88 | 0.79 | 0.88 |
| fd's working set, MiB | 96 | 122 | 159 | 267 | 398 | 685 | 892 |

**The worker's tables**, entries / size, on the branch (master's are the same up to 2,000, in the sizes the next section names):

| fake nodes | 1,000 | 2,000 | 3,000 | 5,000 | 8,000 |
|---|---|---|---|---|---|
| ipcache | 30,963 / 524,288 | 61,936 / 524,288 | 92,853 / 524,288 | 154,745 / 524,288 | 247,388 / 524,288 |
| cluster | 2,004 / 65,536 | 4,004 / 65,536 | 6,004 / 65,536 | 10,004 / 65,536 | 16,004 / 65,536 |
| podnets | 1,002 / 65,536 | 2,002 / 65,536 | 3,002 / 65,536 | 5,002 / 65,536 | 8,002 / 65,536 |
| iso_in | 3,001 / 32,768 | 6,001 / 32,768 | 9,001 / 32,768 | 15,000 / 32,768 | 24,000 / 32,768 |
| pol_in | 90,000 / 1,048,576 | 180,000 / 1,048,576 | 270,000 / 1,048,576 | 449,941 / 1,048,576 | 719,941 / 1,048,576 |
| services | 3,004 / 4,096 | 6,004 / 8,192 | 9,004 / 16,384 | 15,004 / 32,768 | 24,005 / 32,768 |
| svc_backends | 29,964 / 65,536 | 59,942 / 131,072 | 89,877 / 131,072 | 149,783 / 262,144 | 239,541 / 524,288 |
| WireGuard peers | 1,001 | 2,001 | 3,001 | 5,001 | 8,001 |

**What N agents cost the API server, estimated.** Fake nodes run no agent, so this is one agent's traffic (the harness lists and watches what the agent does, and reads what it reads) times the number of nodes, not a measurement of an API server serving N agents:

| fake nodes | 1,000 | 2,000 | 5,000 | 8,000 |
|---|---|---|---|---|
| one agent's full list (its start, or a re-list after `410 Gone`), MiB | 118 | 236 | 591 | 945 |
| every agent re-listing at once, GiB | 116 | 462 | 2,885 | 7,387 |
| watch events written to all agents a second, 20 pods a second churning | 139,000 | 307,000 | 736,000 | 1,022,000 |
| watch MiB/s written to all agents, pods churning | 443 | 1,006 | 2,397 | 3,281 |
| `kube-system/f-identities` as read, KiB | 293 | 586 | 1,470 | 1,209 (no `managedFields` in that run's copy) |
| its reads by all agents, MiB/s: master (every pass, churning) | 304 | 569 | - | - |
| its reads by all agents, MiB/s: the branch (at most every 10 s) | 29 | 115 | 718 | 945 |

Pods are 86% of a list (507 of 591 MiB at 5,000); each pod replaced is about four pod events and three EndpointSlice events to every agent. At rest the watches carry almost nothing but the nodes' status updates (kwok refreshes each node's every 10-20 minutes; a kubelet does it at least every 5).

#### What it found

**1. On master, a cluster past 2,047 nodes stops every node's agent.** The `cluster` table (every node's podCIDR and address, the ranges masquerade leaves alone) held 4,096 entries, two a node. At 3,000 fake nodes fd refused the agent's table batch (`table 'cluster' holds 4004 of its 4096 entries, so 1908 of these 2000 new entries would not fit ... Refused whole and nothing was written`), and since one batch carries every table's changes, from then on the worker took no change at all: no new Service answered, no NetworkPolicy came into force and no joining node became a WireGuard peer within 30 s (each tried once), every pass failing (`f_agent_syncs_total{result="failed"}`, `f_agent_policy_stale` 1). With kube-proxy running, as in kind by default and on GKE, a new Service still answered in 3.4 s (kube-proxy's, not f's), which is why these runs have no kube-proxy. Next in line on master at this density: the ipcache (65,536; every pod's address) at about 2,100 nodes, `iso_in` (8,192 identities) at 2,700, `pol_in` (262,144) at 2,900. **Fixed on the branch** (`64c51f5`): the address tables and the policy tables are tries that allocate as they fill (`BPF_F_NO_PREALLOC`), so their bounds now cost nothing until used: ipcache 524,288, `cluster`, `podnets` and `nodes` 65,536, the policy tables 1,048,576; the isolation sets are preallocated hashes, now 32,768 identities. fd's working set was the same at equal size on both (263 against 267 MiB at 2,000 nodes).

**2. A pass matched every selector against every identity in the cluster**: each policy's subject and peers, and each subject again for the isolation sets: selectors times identities, quadratic in the cluster for the ordinary one-policy-per-namespace shape (7.5 million matches a pass at 5,000 nodes). Each pass also hashed every pod's label set twice (sha256 of its JSON) and parsed every pod's address. **Fixed on the branch** (`204d5ba`): a namespaced selector is offered its own namespace's identities only, distinct subjects are matched once, and the digests and parses are remembered. The translation of one pass, offline, on this cluster's shape: 0.46, 1.06 and 3.19 s at 1,000, 2,000 and 5,000 nodes before; 0.19, 0.38 and 1.17 s after. In the cluster, a pass at rest at 2,000 nodes went from 1.45 to 0.83 s, a new Service from 2.46 to 1.10 s, a joining node from 1.80 to 1.18 s.

**3. Every pass read the whole identity ConfigMap.** With cluster-wide identities (the default), each pass began with a GET of `kube-system/f-identities`, and a pass runs on every event anywhere in the cluster. While pods churned at 2,000 nodes that is 586 KiB at half a pass a second, from every agent: an estimated 569 MiB/s for the API server. **Fixed on the branch** (`0d045de`): read at most every `--identity-refresh` seconds (10); a label set a node meets with no number is still numbered by compare-and-swap, which re-reads on a conflict. That bounds it (115 MiB/s at 2,000 nodes) but does not make it small: at 5,000 nodes the map is 1.47 MB as served and every agent reading it every 10 s is an estimated 718 MiB/s. **Watched since** (finding 5): an agent is sent the map only when it changes, and no agent GETs it at all in a window at rest or churning.

**4. Every pass is still the whole cluster**: linear now, and the agent is one Python process. On the branch a pass costs about half a second per 1,000 nodes at this density (0.83 s at 2,000, 2.5 s at 5,000, 4.1 s at 8,000), and every change waits for the pass in flight and then its own, so a change is in force in one to two passes: a selector change, a NetworkPolicy or a joining node in 1.0-1.3 s at 2,000 nodes, about 3 s at 5,000, 5-10 s at 8,000. With 20 pods a second churning, the agent ran its passes back to back at 0.8-0.9 of a core from 2,000 nodes on (it does not fall behind, it batches more per pass), and a new Service took 1.65 s at 2,000, 7.1 s at 5,000 and 12 s at 8,000. A new Service is slower than a selector change because it is two changes, the Service and then the EndpointSlice the control plane makes for it, whose controller was itself slower on this machine as the cluster grew. At rest the agent still ran a full pass every 5 s (`--resync`, which re-attaches what an fd restart dropped): 0.18 of a core at 2,000 nodes, 0.67 at 5,000; **a check since** (finding 5): 0.02 and 0.04. Memory grows linearly, about 165 MiB of agent and 120 MiB of fd per 1,000 nodes: 826 and 685 MiB at 5,000, 1,353 and 892 at 8,000. **Translated incrementally since** (finding 6): at 5,000 nodes a new Service in 0.58 s, a NetworkPolicy in 0.13 s, a joining node in 0.40 s, and 0.13 of a core with pods churning.

**5. A pass at rest translated the whole cluster, and every agent read the identity map on a timer. Fixed on `agent-idle`** (`e2f1b88`, `31891b5`), measured again on a fresh cluster the same evening, same harness and workload, to 5,000 fake nodes (run `idle`):

- **A pass at rest is a check.** A full pass's inputs are the store's generation, which every informer event that changes it bumps, and f-cni's records. While they are those of the last full pass that left nothing pending, the 5-second pass translates, plans and writes nothing: it lists fd's endpoints once and compares them with the last plan, and gives way to a full pass when anything is off: what the periodic pass was there for, an fd restart dropping every endpoint (fd's tables survive one, from their files). It also keeps what the old pass kept: the node's tunnel or WireGuard device and its key on the Node, its routes, WireGuard peers and rules, the CNI configuration, IPv6 forwarding, the uplink, and collecting unused label sets. A full pass still runs every `--full-resync` (300 s), after any pass that failed, and while a policy is not in force or Events are left to post (`agent/f_agent/agent.py`, `Agent.step`, `Agent.check`; `f_agent_checks_total`). What a check does not guard against is what the old pass did not either: it read the same store, so a watch event the API server never sent would not have been repaired by it, and an informer's re-list after `410 Gone` is a new generation either way.
- **An event that changes nothing is no pass.** The check alone was not enough: in the first run (`idle-check-only`, `e2f1b88`) half the passes at rest at 3,000 nodes were still full, 0.28 of a core, because a Node's status heartbeat or a pod's conditions bumped the store although the agent reads neither. The store now keeps the object it has when the new one is the same in every field it reads (`agent.same`, `Store.apply`); a kubelet updates its Node at least every 5 minutes, about 17 updates a second at 5,000 nodes. In the `idle` run's rest windows at 3,000 and 5,000 nodes the watches carried 50,000 and 34,000 events a second to the harness's watchers (kwok's node updates, the control plane finishing the step's EndpointSlices), and every pass at rest was a check.
- **The identity map is watched**, by name (`list` and `watch` on it in the Role), from its resourceVersion like the other watches (`agent.identity_informer`, `ClusterAllocator.observe`, which never takes the numbering back past what a read or a write already has). Until that watch has listed, it is read on the `--identity-refresh` timer as before.

| fake nodes | 1,000 | 2,000 | 3,000 | 5,000 |
|---|---|---|---|---|
| agent CPU at rest, cores: before / after | 0.09 / 0.01 | 0.18 / 0.02 | 0.45 / 0.04 | 0.67 / 0.04 |
| a pass at rest, ms: full pass / check | 395 / 51 | 829 / 73 | 1,416 / 107 | 2,516 / 142 |
| a new Service, created to first connection, s | 0.57 / 0.58 | 1.10 / 1.37 | 2.73 / 2.47 | 5.73 / 5.34 |
| its selector changed, to the new backend, s | 0.52 / 0.52 | 1.05 / 1.07 | 1.67 / 1.52 | 2.89 / 2.93 |
| a NetworkPolicy, created to refusing, s | 0.75 / 0.47 | 1.25 / 1.03 | 1.80 / 1.64 | 2.88 / 2.57 |
| the NetworkPolicy deleted, to answering, s | 0.56 / 0.56 | 1.10 / 1.09 | 1.63 / 1.64 | 2.99 / 2.71 |
| a node joins, to its WireGuard route, s | 0.60 / 0.62 | 1.18 / 1.31 | 1.84 / 1.89 | 3.47 / 3.06 |
| a new Service while pods churn, s | 0.83 / 0.83 | 1.65 / 1.91 | 3.54 / 3.27 | 7.13 / 6.79 |
| agent CPU, pods churning, cores | 0.77 / 0.83 | 0.88 / 0.87 | 0.88 / 0.88 | 0.79 / 0.87 |
| f-identities to all agents, MiB/s: read every 10 s, estimated / watched, measured | 29 / 0.00 | 115 / 0.00 | 258 / 0.01 | 718 / 0.01 |
| ConfigMap GETs a second at the API server, churning, measured | - / 0.00 | - / 0.00 | - / 0.00 | - / 0.00 |

Medians of five; "before" is the `fixed` run above (the kwok-scale branch, merged as `b1d20aa`). The pass at rest is `f_agent_last_sync_seconds` sampled every 5 s, a full pass before and a check after; the check's time grows with the node's WireGuard peers and routes, which it still diffs against the kernel each time. The watched map's figure is what the harness's own watch on it was sent, times the nodes: it changes when a label set is numbered or forgotten, which the churn (pods replaced with the same labels) does not do, so it is close to nothing here, and each change is still the whole map, 1.47 MB at 5,000 nodes, to every agent. The ConfigMap GETs are every client's, from the API server's own `apiserver_request_total`: none in any window. Times to a change are the same within this machine's noise, slightly better for a NetworkPolicy at rest, where no 2.5-second idle pass is in flight when it arrives; a change still waits for the pass in flight and then its own, and while pods churn the agent still runs full passes back to back (finding 4, follow-up 9). Agent memory is unchanged (847 MiB at 5,000 nodes against 826); the last pass's cluster and plan are kept for the check, and shared with the store.

**6. Every change was still a whole-cluster pass. Fixed on `incremental`** (`b3950de`), measured on a fresh cluster on 2026-12-04, same harness, workload and machine, to 5,000 fake nodes (run `incremental`):

- **A pass translates what changed.** The store hands each pass its snapshot together with the keys of the objects that changed since the last one (`agent.Store.take`). The engine (`agent/f_agent/incremental.py`) keeps what a full translation derives (which pod holds each address and with which identity, which identities each selector holds, every table as counted entries) and turns those keys into each table's delta: a pod replaced is its address's ipcache entry; a label set new to the cluster (or its last pod gone) is that identity matched against the selectors of its own namespace and the cluster-wide ones, and each term over a selector that gained or lost it written for that identity alone; a namespace relabelled is its pods; a NetworkPolicy is its terms; a Service or EndpointSlice is that Service (`services.Planner`, now given what changed); a node is its rows in the node tables and its addresses. The reconciler writes the deltas alone while fd's tables are known to be the previous plan's, rather than diffing every table whole (it also no longer copied a whole table on each write). Node-level work (WireGuard peers and routes, O(nodes)) runs when the nodes change, and otherwise at most every `--resync` seconds while the cluster changes.
- **Equal to a full translation, and checked.** `translate.translate` is unchanged in what it produces (one fix: where two nodes, or a node and a CNI record, share an address, the ipcache now holds one entry for it rather than two whose winner depended on set order) and remains the reference: `explain`, `simulate` and the oracle use it, and the agent runs it at its first pass, every `--full-resync` (300 s), after a pass that failed or left a policy not in force, and for what the engine does not take: any FQDNPolicy in the cluster, a change to the FirewallPolicies in force on the node, the node's own Node changing, the cluster's address families changing, or a Services table too small for the cluster (`f_agent_full_passes_total{reason}`). Each of those passes compares the engine with the full translation, table by table (`f_agent_incremental_checks_total`); `--verify-incremental N` compares one incremental pass in N as well, and a difference is logged, counted, and the pass made full. In this run: 7 comparisons over the six steps (the agent's whole life, at its full passes), none different; with pods churning every pass was incremental, and the only full passes were the first and two for the worker's own Node changing as it came up. Offline, `agent/tests/test_incremental.py` runs random event sequences (pods added, deleted, relabelled, moved between addresses, terminated; namespaces relabelled; NetworkPolicies with pod, namespace and ipBlock peers, named ports and port ranges; Services of every type and their slices; nodes joining and leaving; CNI records) through both, each world with its own allocator, Service numbering and planner, and compares the plans and the reconciler's tables after every step: 3,110 steps over 74 sequences in five configurations (native, dual-stack with NodePorts, tunnel, WireGuard, IPv6 off), IPv6-only and with a FirewallPolicy in force, in about 5 s; injected bugs (a named-port policy not recomputed, a namespace change not relabelling its pods, the wrong pod picked for a shared address, identities numbered in another order, the numbering not re-read) each fail between 2 and 77 of them.

| fake nodes | 1,000 | 2,000 | 3,000 | 5,000 |
|---|---|---|---|---|
| a new Service, created to first connection, s: before / after | 0.58 / 0.30 | 1.37 / 0.30 | 2.47 / 0.31 | 5.34 / 0.58 |
| its selector changed, to the new backend, s | 0.52 / 0.17 | 1.07 / 0.19 | 1.52 / 0.20 | 2.93 / 0.31 |
| a NetworkPolicy, created to refusing, s | 0.47 / 0.10 | 1.03 / 0.10 | 1.64 / 0.11 | 2.57 / 0.13 |
| the NetworkPolicy deleted, to answering, s | 0.56 / 0.29 | 1.09 / 0.29 | 1.64 / 0.29 | 2.71 / 0.29 |
| a node joins, to its WireGuard route, s | 0.62 / 0.18 | 1.31 / 0.24 | 1.89 / 0.30 | 3.06 / 0.40 |
| a node leaves, its route gone, s | 0.62 / 0.17 | 1.95 / 0.23 | 3.16 / 0.26 | 6.20 / 0.41 |
| a new Service while pods churn, s | 0.83 / 0.29 | 1.91 / 0.32 | 3.27 / 0.30 | 6.79 / 0.85 |
| agent CPU, pods churning, cores | 0.83 / 0.10 | 0.87 / 0.13 | 0.88 / 0.12 | 0.87 / 0.13 |
| passes a second, pods churning | 1.59 / 3.09 | 0.76 / 5.31 | 0.48 / 3.24 | 0.25 / 2.32 |
| a pass that wrote, pods churning, ms | 529 / 336 | 1,155 / 135 | 1,920 / 199 | 3,483 / 324 |
| agent CPU at rest, cores | 0.01 / 0.01 | 0.02 / 0.02 | 0.04 / 0.05 | 0.04 / 0.03 |
| agent RSS at rest, MiB | 203 / 220 | 362 / 400 | 583 / 674 | 847 / 924 |

Medians of five; "before" is the `idle` run (finding 5). A change is now in force in about the same time at 1,000 nodes as at 100 (0.10-0.30 s there): what grows from 3,000 to 5,000 nodes is mostly this machine, whose cores also ran the API server, etcd, kwok and the harness, and whose control plane took longer to make the EndpointSlice of a new Service as the cluster grew (finding 4). A NetworkPolicy's deletion reads 0.29 s at every size because the probe's connections back off at that interval. With 20 pods a second replaced the agent no longer runs at a core: it keeps up at about an eighth of one, each pass taking the few changes since the last. A pass's wall time (the `sync:` lines, 135-336 ms) is mostly not the translation (offline, on this workload, an incremental pass of the agent's loop is 1.4 ms at 1,000 nodes and 12 ms at 5,000, against 0.22 and 1.47 s for a full one), but fd's control socket (an endpoint list and up to three table batches a pass), the node work every 5 s, and the informers' threads parsing the watch events beside it. What is still linear in a pass: copying the store's collections into the snapshot (a few milliseconds at 150,000 pods, in C), and on a node change the planning context over every node and the WireGuard peers and routes. Memory is 9-15% more: the engine's indexes beside the reconciler's copy of fd's tables. The first pass costs more than before (offline, 6.0 against 3.5 s at 5,000 nodes): it translates whole, then builds the engine and compares the two.

**Where it scales and where it does not.** Linear: the agent's memory, fd's tables and memory, and a full pass, which now runs at the start, every five minutes and as a fallback. A change's own cost is what it changes (finding 6), so the time to a change no longer grows with the cluster as a pass does, and with pods churning the agent's CPU stays well under its one core. Quadratic for the cluster as a whole: what the API server sends, since every one of N agents receives every change in the cluster, and with it each change to the identity map, which is the whole map (its reads on a timer are gone, finding 5). The first limit, on master, was a fixed table size at 2,047 nodes; on the branch no table, probe or agent failed up to 8,000 nodes, where this machine's memory was the limit. Next, beyond what was measured: the identity ConfigMap, at about 52 bytes a label set as served (1.24 MB at 24,000), reaches etcd's default 1.5 MiB request limit at about 30,000 label sets, 10,000 nodes at this density, after which a new label set gets no number and its pods stay isolated as `init`.

**Not measured, or not like a real cluster.** One agent's numbers on one machine whose CPUs also ran the API server, etcd, kwok and the harness: at 5,000 nodes and above the probes themselves were slowed (a connect missing its 0.25 s), which is why a policy counts as in force only after three timeouts in a row; the first 5,000-node policy figures were taken again that way, on the 8,000-node cluster shrunk back to the 5,000-node workload. The API server's cost is an estimate. The `rest` windows at 3,000 nodes and up still had the control plane finishing the step's EndpointSlices and kwok's node updates in them. Fake pods have no veths: the worker's own pods were the probe's three. The cluster had no kube-proxy; f translated every Service.

### Caveats

- **One day, one zone, one cluster each**, on different VMs at different times (f and Dataplane V2 measured side by side, Calico after them). The ranges are the five repetitions'; they say nothing about how a cloud varies between days. For f and Calico the TCP latencies and rates moved by 10-15% at most, UDP by 20-30%; Dataplane V2's cross-node TCP_RR and TCP_CRR by 20-40%. f's leads in latency and connection rate across nodes hold repetition by repetition: its slowest run beat the others' fastest.
- **One flow at a time**, except the eight-stream throughput: TCP_CRR measures how fast one client can open connections, not how many a node can take.
- **GKE's kube-proxy still runs on the f cluster.** f translates every Service the benchmark uses before kube-proxy's rules see the packet, but the rules are there, and so is netfilter's connection tracking for the packets that pass the node's stack (on Calico's cluster too).
- **The CPU figures include iperf3 and netperf.** They compare the datapaths because everything else is the same on all three, not as an absolute cost of any of them.
- **The rerun is one cluster, one evening**, its own VMs; only its same-VM control says anything about master against 0.8.1 across nodes.
- **Versions:** f 0.8.1 as released (master `f7b71e9` in the rerun); Dataplane V2 and Calico as GKE 1.36.4-gke.2377000 ships them, untuned; f untuned too (native routing, `routes: "0"`, `nodeports: "1"`).
- **The harness changed during the work**, after the first run on f and Dataplane V2: the ClusterIP got its own backend (finding 2) and results stopped being read through an open exec stream (finding 4). Every number in the tables is from the final runs, all three on the same code; the first run's file is kept for the two findings.
- The only CNI datapath figures before this were a single-machine veth microbenchmark (FWL_V04_SPEC.md § Forwarding to endpoints, Measured), which these do not replace: that one isolates the program, this one measures it in a cluster.

### Follow-ups

1. Policy capacity: done on master and measured (finding 1, 1,001 policies on one pod).
2. The ClusterIP/direct 4-tuple collision: done on master and measured (finding 2).
3. f-agent's reconcile cost per pass with the Service count: done on master and measured (finding 3).
4. `SERVICES_MAX`: sized from the cluster on master; measuring past 4,096 frontends needs a cluster with a larger Service range.
5. The node's own connections under a 64-byte UDP flood.
6. The per-packet cost of policy (21 policies: 8% fewer connections, p99 +12%), which Dataplane V2 and Calico do not show: gone on master ([Rerun before 0.8.2](#rerun-before-082)).
7. Run tests/perf's unit tests in `ci/build.py`, which does not collect them yet.
8. Master across nodes against 0.8.1 on the same VMs: 6 µs at p50 and 3-8% of TCP_CRR, not yet told apart from the hour between the runs. Interleave the two in one run to settle it.
9. Cluster size: every agent's pass was the whole cluster, about half a second per 1,000 nodes at 30 pods a node, so a change took one to two passes ([Cluster size](#cluster-size-one-agent-against-8000-nodes-kwok), finding 4). The 5-second idle pass became a check (finding 5), and a change is now translated and written incrementally (finding 6). Left on the full path: FQDNPolicies (any in the cluster makes every pass full: their tables read the DNS Service's backends and every pod's address, and they are rare), a change to the FirewallPolicies in force, the node's own Node, the address families, and a Services table at `services-max`. Left linear in a pass: the snapshot's dict copies, and on a node change the planning context and the WireGuard peers and routes over every node. Not measured: drop events on (their directory is now built only when an event is explained, but the cost of explaining under churn was not run).
10. The identity ConfigMap (not done with finding 6: an object per identity is a new CRD, its RBAC and a watch of its own, not a cheap change): watched since finding 5 (no GETs measured; 718 MiB/s at 5,000 nodes, estimated, before). Still to do: move past one object before about 30,000 label sets (etcd's request limit), and stop sending every agent the whole map on each change: an object per identity, as Cilium's CiliumIdentity, would send each agent only the label set that changed.
11. Every agent receives every pod event in the cluster: 2.4 GiB/s from the API server at 5,000 nodes and 20 pods a second, estimated. Measure it with real agents, and consider what a node needs of remote pods (their addresses and identities) against what it is sent (whole objects).

### Flow records: what seeing every connection costs

*Since 0.12.*

`flow-records` ([observability.md](observability.md#seeing-flows-which-connections-pods-make)) records each connection a pod's veth admits, from the conntrack insert that opens it. Hubble's cost was most of Cilium's connection-rate deficit [below](#hubble-and-how-much-the-clusters-differ), so the question is what f's version costs, and where.

**Measured** with `fwl/fwl/tools/flow_cost.py`: the same pods `@tc_ingress` program (conntrack, a drop rule, `default allow`) in four configurations, run with `BPF_PROG_TEST_RUN` on one core of an i5-13600KF (kernel 6.12), as root in a network namespace. *Established*: one flow, opened, then 2,000,000 packets of it in one run, the kernel's mean per packet. *New flow*: 20,000 SYNs of as many flows, one run each, the kernel's own time of each, averaged; the ring drained every 1,000, outside the timing, as `fd` drains it. Median of five rounds; 2026-12-04.

| configuration | established, ns/packet | over off | new flow, ns | over off | records written |
|---|---|---|---|---|---|
| off (no flow records) | 31 | | 176 | | 0 |
| every new flow recorded (`flow_records = 1000000`) | 31 | +0 | 218 | +42 | 20,001 |
| past the rate (`flow_records = 100`) | 31 | +0 | 192 | +15 | 100 |
| sampled 1 in 8 (`flow_sample = 8`) | 31 | +0 | 180 | +4 | 2,463 |

- **An established connection costs nothing**: 31 ns per packet in all four, to the nanosecond, over five rounds each. Its packets read `established` and never reach the conntrack insert the record rides on: not a call, not a map access. A long-lived or busy connection pays exactly what it pays without flow records.
- **A new connection that is recorded costs about 42 ns more**: the window, `bpf_ktime_get_ns`, a ring reservation, the parse into the record, the Service lookup where the zone translates, on a new-flow path of 176 ns that is itself mostly the conntrack insert. One recorded connection in a second's 100 is 4 µs of one core.
- **Past the rate, or left out by the sample, it is small.** A flow past the second's budget pays the window check and the tally (+15 ns); one the sample leaves out pays the hash and the tally (+4 ns, under the noise). Under connection churn (a scan, a SYN flood, a client opening a connection per request) the rate caps the expensive part at `flow-records` per second per node, whatever the churn.
- **The noise.** The new-flow figures moved by about ±20 ns from round to round (`off` 157-193 ns), so the +15 and +4 are at its level; +42 stands clear of it in every round. The established figures moved by 1 ns.
- **Code size.** On the agent's IPv4 pods programs with NodePorts, flow records add 65 instructions to `@tc_ingress` (2,063 to 2,128) and 53 to `@tc_egress` (one guarded call per admitting insert) and a 182-instruction `fwl_flow_event` to each object (and with a sample, a 257-instruction `fwl_flow_sampled`). The widest dual-stack program stays at the verifier's 512 bytes of stack (`agent/tests/test_stack_budget.py`): the two helpers are called side by side from the insert, with frames of 16 and 4 bytes, beside `fwl_frag_note`'s 48.
- **Not measured**: a cluster's connection rate with flow records on against off. This is the datapath's part, without a NIC, a driver or the agent; the agent's part is a poll of `fd` a second and, with an OTLP endpoint, one HTTP request a second per node, at most the rate's records each. On kind, the NetworkPolicy, Services and DualStack conformance suites passed with flow records on (46/0, 47/0, 22/0, dual-stack native), as they do with them off.

### f 0.9.0 against upstream Cilium

f 0.9.0 as released against upstream Cilium 1.20.5, the latest stable release, installed with its own Helm chart, on GKE clusters made like the comparison's above, measured on 2026-12-03. Each pair of clusters was measured at the same time: the harness ran against both at once. Raw results of every run: [`perf-data/cni-gke-cilium-2026-12-03.json`](perf-data/cni-gke-cilium-2026-12-03.json) (the labels below are the file's); harness and method as [above](#method), unchanged.

**The short version.** Against Cilium as its own GKE guide installs it, f opened 1.4x as many connections a second across nodes and 1.8x on one node, at a fifth of the CPU, with a lower p99 latency. It also used a third of the memory and programmed Services in half the time. It was level on median latency and bandwidth across nodes, and behind on same-node bandwidth. Most of that connection-rate lead is Hubble, Cilium's flow observability, which the chart turns on by default. With Hubble off, Cilium was within reach of f or ahead of it on one pair of clusters' VMs, and well behind on the other pair's. The clusters differed by more than the CNIs did, so these runs cannot say which of the two datapaths is faster. The things that held on every cluster: f's lower p99 latency across nodes, its lower memory and its faster Service programming. With WireGuard on, both reached the same 1.5-1.6 Gb/s. That ceiling is not either CNI's, and f's median latency was 13-19% higher there.

![TCP_RR p50 latency and TCP_CRR rate per path, f 0.9.0 against Cilium 1.20.5](img/cni-vs-cilium.png#gh-light-mode-only)
![TCP_RR p50 latency and TCP_CRR rate per path, f 0.9.0 against Cilium 1.20.5](img/cni-vs-cilium-dark.png#gh-dark-mode-only)

#### The clusters

| | f | Cilium |
|---|---|---|
| created with | as [gke.md](gke.md) says: no `--enable-dataplane-v2`, no `--enable-network-policy`, `--node-taints f.einheit.dev/agent-not-ready=true:NoExecute` | as Cilium's GKE guide says: no `--enable-dataplane-v2`, no `--enable-network-policy`, `--node-taints node.cilium.io/agent-not-ready=true:NoExecute` |
| datapath | f 0.9.0 as released: `ghcr.io/einheitdev/f:0.9.0`, `f-compiler:0.9.0`, `deploy/k8s/f-cni.yaml` of `v0.9.0` with gke.md's changes (`routes: "0"`, `nodeports: "1"`, `cluster-cidrs` RFC 1918, plugins in `/home/kubernetes/bin`) | Cilium 1.20.5 (`quay.io/cilium/cilium:v1.20.5`, `cilium-envoy:v1.39.6`), chart `cilium-1.20.5.tgz` from helm.cilium.io. Native routing, eBPF, `Host: Legacy` routing and iptables masquerading as the chart sets them for GKE |
| Services | f, at the pod's veth | Cilium's kube-proxy replacement (`KubeProxyReplacement: True`) |
| kube-proxy | GKE's, still running, carrying none of the benchmark's traffic ([gke.md § kube-proxy](gke.md#kube-proxy)) | the same: GKE runs it on both, and neither can remove it |

Every Helm value set for Cilium. These are the guide's (`Documentation/installation/k8s-install-helm.rst` of `v1.20.5`, GKE tab) plus kube-proxy replacement, which needs the API server's address:

```
nodeinit.enabled=true
nodeinit.reconfigureKubelet=true
nodeinit.removeCbrBridge=true
cni.binPath=/home/kubernetes/bin
gke.enabled=true
ipam.mode=kubernetes
ipv4NativeRoutingCIDR=<the cluster's clusterIpv4Cidr, e.g. 10.120.0.0/14>
kubeProxyReplacement=true
k8sServiceHost=<the control plane's endpoint>
k8sServicePort=443
# pair 2, and the Hubble-off runs:
hubble.enabled=false
# the WireGuard runs:
encryption.enabled=true
encryption.type=wireguard
```

Everything else is the chart's default. That includes Hubble, which is on in the agent (no relay, no UI, no metrics). f's WireGuard runs set `encryption: wireguard` in `f-cni-config` and nothing else.

Both clusters: GKE Standard 1.36.4-gke.2377000, `europe-west1-b`, three `n2-standard-8` nodes (Intel Cascade Lake, all twelve VMs; gVNIC; 16 Gb/s egress cap), Container-Optimized OS (kernel 6.12.110, containerd 2.2.7), VPC-native, pods at MTU 1460, Cloud Logging and Monitoring off.

#### What was run

| | f | Cilium | what |
|---|---|---|---|
| pair 1 | `f` | `cilium` | the full benchmark: every path, 21 and 101 policies, Services up to 4,000; Cilium as the guide installs it, Hubble on |
| pair 1, then | `f-wireguard` | `cilium-wireguard` | WireGuard on both: across nodes and through the ClusterIP, every test, five runs |
| pair 1, then | `f-0.8.2-control` | `cilium-hubble-off-sequential` | f 0.8.2 as released, on f's VMs (whether 0.9.0 moved anything), and Cilium with `hubble.enabled=false` on Cilium's; same node and across nodes, three runs |
| pair 2, new clusters | `f-round2` | `cilium-hubble-off` | Cilium installed with Hubble off; every path, 21 and 101 policies, five runs; no Services phase |
| pair 2, then | `f-round2b` | `cilium-hubble-on-round2` | Hubble turned on again, same VMs; same node and across nodes, three runs |

**Different from the 2026-12-02 method:** each pair ran at the same time rather than one cluster after another. Boot disks were 80 GB pd-balanced rather than the default 100 GB, because six 100 GB disks exceed the project's 500 GB regional SSD quota, so two clusters cannot run at once with the default. The disk does not carry any of the traffic. The harness counts upstream Cilium's pods (`cilium-*`: the agent, `cilium-envoy` and `cilium-node-init`, but not the operator, a Deployment on one node) as the CNI's for memory and CPU, beside the earlier `f`, `anetd` and `calico-*`.

#### Results

Median (min-max) of five runs. Each pair's two columns are two clusters measured at the same time.

**same node**

| | f, pair 1 | Cilium, Hubble on, pair 1 | f, pair 2 | Cilium, Hubble off, pair 2 |
|---|---|---|---|---|
| TCP, 1 stream, Gb/s | 30.8 (30.4-31.3) | 33.3 (33.1-33.8) | 30.6 (30.3-30.8) | 25.7 (25.6-26.1) |
| TCP, 8 streams, Gb/s | 118.6 (115.6-120.1) | 140.5 (133.7-145.0) | 113.6 (110.7-115.2) | 100.4 (99.7-103.4) |
| TCP_RR p50, µs | 24 (24-25) | 23 (23-24) | 24 (24-24) | 28 (28-28) |
| TCP_RR p99, µs | 42 (41-44) | 40 (39-41) | 42 (41-43) | 54 (52-55) |
| TCP_CRR, conn/s | 11,710 (11,542-11,919) | 6,469 (6,384-6,765) | 11,818 (11,186-11,856) | 8,876 (8,562-9,296) |
| UDP 64 B, kpps received | 511 (497-520) | 508 (493-537) | 516 (500-518) | 375 (360-380) |
| UDP 64 B, loss % | 2.0 (1.6-2.4) | 1.7 (1.7-2.3) | 2.0 (1.5-2.4) | 0.9 (0.5-1.0) |

**across nodes**

| | f, pair 1 | Cilium, Hubble on, pair 1 | f, pair 2 | Cilium, Hubble off, pair 2 |
|---|---|---|---|---|
| TCP, 1 stream, Gb/s | 15.1 (15.1-15.2) | 15.3 (15.1-15.5) | 15.2 (15.1-15.5) | 13.6 (13.5-14.1) |
| TCP, 8 streams, Gb/s | 15.7 (15.7-15.7) | 15.7 (15.6-15.7) | 15.7 (15.6-15.7) | 15.7 (15.6-15.7) |
| TCP_RR p50, µs | 81 (79-90) | 81 (77-89) | 72 (72-79) | 89 (85-91) |
| TCP_RR p99, µs | 176 (164-181) | 265 (246-287) | 141 (133-210) | 191 (177-201) |
| TCP_CRR, conn/s | 4,115 (3,924-4,269) | 2,959 (2,731-3,212) | 4,383 (4,219-4,566) | 3,554 (3,454-3,652) |
| UDP 64 B, kpps received | 665 (637-676) | 654 (503-735) | 667 (527-707) | 473 (246-527) |
| UDP 64 B, loss % | 32.0 (24.0-34.2) | 34.2 (28.0-51.8) | 29.9 (28.2-46.3) | 38.3 (32.6-67.1) |

**ClusterIP, backend on another node**

| | f, pair 1 | Cilium, Hubble on, pair 1 | f, pair 2 | Cilium, Hubble off, pair 2 |
|---|---|---|---|---|
| TCP, 1 stream, Gb/s | 15.1 (15.1-15.2) | 15.2 (15.1-15.4) | 15.2 (15.1-15.5) | 14.1 (13.4-14.4) |
| TCP, 8 streams, Gb/s | 15.7 (15.7-15.8) | 15.7 (15.7-15.8) | 15.7 (15.7-15.7) | 15.7 (15.6-15.7) |
| TCP_RR p50, µs | 81 (80-83) | 80 (73-95) | 76 (75-79) | 91 (85-93) |
| TCP_RR p99, µs | 174 (152-180) | 248 (231-308) | 165 (142-202) | 206 (179-234) |
| TCP_CRR, conn/s | 4,043 (3,963-4,112) | 3,083 (2,839-3,291) | 4,195 (3,933-4,404) | 3,412 (3,363-3,506) |
| UDP 64 B, kpps received | 625 (504-677) | 656 (617-727) | 626 (519-634) | 476 (375-532) |
| UDP 64 B, loss % | 30.0 (20.8-44.9) | 32.0 (30.1-36.3) | 31.0 (26.1-41.8) | 36.1 (33.0-49.7) |

**across nodes, 20 + 1 and 100 + 1 NetworkPolicies on the server**

| | f, pair 1 | Cilium, Hubble on, pair 1 | f, pair 2 | Cilium, Hubble off, pair 2 |
|---|---|---|---|---|
| 21: TCP, 1 stream, Gb/s | 15.1 (15.0-15.3) | 15.4 (15.2-15.5) | 15.2 (15.1-15.3) | 14.0 (13.9-14.3) |
| 21: TCP_RR p50, µs | 82 (80-86) | 76 (73-93) | 76 (75-79) | 93 (90-98) |
| 21: TCP_RR p99, µs | 166 (163-173) | 244 (217-289) | 186 (169-217) | 210 (207-237) |
| 21: TCP_CRR, conn/s | 4,164 (4,096-4,231) | 3,028 (2,927-3,300) | 3,996 (3,910-4,244) | 3,406 (3,330-3,467) |
| 101: TCP, 1 stream, Gb/s | 15.2 (15.0-15.4) | 15.3 (15.2-15.5) | 15.2 (15.1-15.4) | 13.9 (13.3-14.5) |
| 101: TCP_RR p50, µs | 81 (80-85) | 78 (77-82) | 73 (72-75) | 92 (86-95) |
| 101: TCP_RR p99, µs | 168 (158-224) | 258 (243-272) | 142 (136-146) | 205 (185-210) |
| 101: TCP_CRR, conn/s | 4,086 (3,803-4,226) | 2,985 (2,719-3,208) | 4,539 (4,462-4,634) | 3,473 (3,408-3,537) |

Both CNIs enforced 21 and 101 policies as written on every cluster: the unlabelled pod refused, the client admitted. Both did so equally fast: 6.1-7.0 s from the start of `kubectl apply` for 21 and 16.7-17.8 s for 101, nearly all of it the API server's pace (`checks` in the file). Neither paid anything measurable for the policies: every row is inside its own no-policy spread.

**CPU of the two nodes, cores (busy, of which softirq), less idle**

| | f, pair 1 | Cilium, Hubble on, pair 1 | f, pair 2 | Cilium, Hubble off, pair 2 |
|---|---|---|---|---|
| across nodes, TCP 8 streams | 2.77 (1.60) | 2.66 (1.71) | 2.33 (1.56) | 3.42 (2.11) |
| across nodes, TCP_CRR | 0.42 (0.29) | 2.35 (0.78) | 0.16 (0.35) | 0.58 (0.45) |
| ClusterIP, TCP_CRR | 0.44 (0.31) | 2.29 (0.76) | 0.16 (0.36) | 0.56 (0.44) |
| across nodes, UDP 64 B | 9.67 (4.97) | 9.78 (5.87) | 8.92 (4.81) | 9.34 (5.61) |

f's pair-2 CPU is understated by about 0.35 cores: its idle reference caught the nodes at 0.26 and 0.33 cores busy, against about 0.1 on every other cluster. On the same VMs a little later (`f-round2b`), TCP_CRR across nodes cost f 0.49 cores and Cilium with Hubble on 2.48.

**The CNI's own pods, per node:** working set after the datapath tests: f 108 MiB (pair 1) and 107 (pair 2); Cilium 317 with Hubble on and 288 with Hubble off; GKE's kube-proxy 18-19 on both. After 4,000 Services: f 165 MiB, Cilium 356. While the last 3,000 Services were created and probed, f's pods used 0.35 of a core per node and Cilium's 0.05.

**Service programming** (pair 1 only), seconds, median (min-max) of five:

| | f | Cilium, Hubble on |
|---|---|---|
| no other Services: a new one, created to first connection | 0.31 (0.30-0.41) | 0.57 (0.57-0.59) |
| no other Services: its selector changed, to the new backend | 0.10 (0.10-0.41) | 0.36 (0.35-0.42) |
| 1,000 Services: a new one, created to first connection | 0.31 (0.30-0.31) | 0.57 (0.30-0.58) |
| 1,000 Services: its selector changed, to the new backend | 0.12 (0.12-0.15) | 0.36 (0.35-0.42) |
| 4,000 Services: a new one, created to first connection | 0.31 (0.31-0.35) | 0.58 (0.32-0.58) |
| 4,000 Services: its selector changed, to the new backend | 0.16 (0.15-0.18) | 0.36 (0.34-0.38) |
| batch up to 4,000 Services: start to the last one answering | 148.7 (3,000 created in 104.0) | 149.1 (3,000 created in 102.0) |

The batch row is the API server's and the EndpointSlice controller's pace, not the CNI's. The 4-tuple collision check ([finding 2](#what-f-does-worse)) connected on every cluster.

#### Hubble, and how much the clusters differ

Cilium with Hubble on and off, each on both pairs' VMs, beside f on the same VMs. On pair 1, Hubble off was measured after the pair-1 runs, at the same time as f 0.8.2 rather than 0.9.0. On pair 2, Hubble on was measured after pair 2's runs, at the same time as f 0.9.0 again. Median of five runs (the pair-1 Hubble-off and pair-2 Hubble-on columns, and f beside them, of three):

| | Cilium on, pair 1 | Cilium off, pair 1 | Cilium on, pair 2 | Cilium off, pair 2 | f 0.9.0, pair 1 | f 0.8.2, pair 1 | f 0.9.0, pair 2 | f 0.9.0, pair 2 again |
|---|---|---|---|---|---|---|---|---|
| same node: TCP, 1 stream, Gb/s | 33.3 | 36.5 | 25.4 | 25.7 | 30.8 | 29.9 | 30.6 | 30.5 |
| same node: TCP_RR p50, µs | 23 | 21 | 28 | 28 | 24 | 25 | 24 | 24 |
| same node: TCP_CRR, conn/s | 6,469 | 12,718 | 5,521 | 8,876 | 11,710 | 10,970 | 11,818 | 11,527 |
| across nodes: TCP_RR p50, µs | 81 | 76 | 92 | 89 | 81 | 83 | 72 | 76 |
| across nodes: TCP_RR p99, µs | 265 | 225 | 200 | 191 | 176 | 177 | 141 | 141 |
| across nodes: TCP_CRR, conn/s | 2,959 | 4,218 | 2,741 | 3,554 | 4,115 | 4,092 | 4,383 | 4,540 |
| across nodes: TCP_CRR, cores of the two nodes | 2.35 | 0.55 | 2.48 | 0.58 | 0.42 | 0.44 | 0.16 (idle, above) | 0.49 |

- **Hubble costs Cilium between a quarter and a half of its connection rate, and two cores.** On the same VMs, turning it off raised Cilium's TCP_CRR across nodes by 43% (pair 1) and 30% (pair 2), and on one node by 97% and 61%. It brought the two nodes' CPU during TCP_CRR down from about 2.4 cores to about 0.57. Latency per request and bandwidth hardly moved. So most of f's lead in connection rate over Cilium as installed is Hubble's cost, not the datapath's. Dataplane V2, which is Cilium, used about two cores more than f and Calico during TCP_CRR in [the 2026-12-02 comparison](#results), unexplained there. It may be the same cost; that was not checked.
- **Cilium's clusters differed more than the CNIs did.** Cilium's two clusters differed by up to 44%, with Hubble on and with it off alike: one stream on one node at 33-36 against 25-26 Gb/s, and TCP_RR at 21-23 against 28 µs. f's two clusters agreed within 5% on every same-node row. Whether that was the VMs (all Cascade Lake, but possibly different hosts) or something of Cilium's on one of them was not narrowed down. So against Cilium without Hubble the two pairs disagree. On pair 2, f was ahead everywhere: 19% more bandwidth on one node, a 14-21% lower median latency, 17-33% more connections a second. On pair 1's VMs, Cilium was ahead on one node (36.5 against 29.9 Gb/s, 21 against 25 µs, 12,718 against 10,970 connections a second) and level across nodes (76 against 83 µs, 4,218 against 4,092), with f still lower at p99 (177 against 225 µs). That pair-1 comparison has f 0.8.2 rather than 0.9.0, and three runs. 0.8.2 and 0.9.0 measured within 7% of each other on the same VMs, so it stands in for 0.9.0, but it is not the release.
- **What held everywhere.** f's p99 latency across nodes was lower than Cilium's in all four comparisons (141-177 against 191-265 µs). Both reached the VM's 16 Gb/s egress cap with eight streams across nodes. f's pods used a third of Cilium's memory. f made a new Service answer in 0.31 s and followed a selector change in 0.10-0.16 s, against Cilium's 0.57 s and 0.36 s, at every Service count.
- **f's own numbers are lower than on 2026-12-02** (on one node, 30.8 Gb/s, 24 µs and 11,710 connections a second, against 0.8.1's 41.0, 20 and 15,413). f 0.8.2 measured within 7% of 0.9.0 on these VMs, and master just before 0.8.2 had measured like 0.8.1 the day before ([Rerun before 0.8.2](#rerun-before-082)), so this is the VMs, not 0.9.0.

#### WireGuard

Pair 1, after its main runs, the same clusters with encryption on (Cilium with Hubble on, as in pair 1), median (min-max) of five:

| | f | Cilium |
|---|---|---|
| across nodes: TCP, 1 stream, Gb/s | 1.5 (1.5-1.5) | 1.6 (1.6-1.7) |
| across nodes: TCP, 8 streams, Gb/s | 1.5 (1.5-1.5) | 1.6 (1.6-1.6) |
| across nodes: TCP_RR p50, µs | 339 (333-348) | 299 (285-323) |
| across nodes: TCP_RR p99, µs | 566 (544-591) | 563 (550-602) |
| across nodes: TCP_CRR, conn/s | 1,580 (1,526-1,614) | 1,535 (1,418-1,569) |
| across nodes: UDP 64 B, kpps received | 113 (113-114) | 108 (99-173) |
| ClusterIP: TCP, 1 stream, Gb/s | 1.5 (1.5-1.5) | 1.6 (1.6-1.7) |
| ClusterIP: TCP_RR p50, µs | 341 (326-365) | 287 (275-316) |
| ClusterIP: TCP_RR p99, µs | 587 (545-623) | 551 (512-604) |
| ClusterIP: TCP_CRR, conn/s | 1,533 (1,532-1,653) | 1,517 (1,486-1,636) |
| across nodes, TCP 8 streams: cores of the two nodes (softirq) | 3.14 (1.49) | 4.18 (2.24) |
| across nodes, TCP_CRR: cores of the two nodes (softirq) | 1.05 (0.66) | 2.17 (0.98) |

Both encrypted the traffic: `cilium_wg0` and `f_wg` counted the tests' gigabytes on the server's node while they ran. Pods' MTU was 1400 on f (1460 less 60). Cilium's pods reported 1460 on their interface; how Cilium sizes encrypted packets was not examined.

- **Both ran into the same wall at 1.5-1.6 Gb/s**, with one stream and with eight. Neither node was short of CPU (the server's node at 2.2-3.1 of its 8 cores), so the ceiling is below both CNIs. Every encrypted packet between two nodes belongs to one UDP flow. Whether gVNIC's receive hashing (one queue for one flow) or a per-flow limit of the VPC sets 1.6 Gb/s was not examined. Against 15.7 Gb/s unencrypted, it is the number that matters for anyone encrypting pod traffic on GKE, and it is the same for both.
- **f's latency was worse.** Its median request/response took 339 µs across nodes, against Cilium's 299, and 341 against 287 through the ClusterIP, 13-19% more. The p99s were level. Connection rate was level too, 1,580 against 1,535 a second.
- **f used less CPU for the same work:** 3.14 cores against 4.18 for eight streams, 1.05 against 2.17 for TCP_CRR. The TCP_CRR difference is probably Hubble's again, as above.

#### Where f loses

- **Same-node bandwidth on pair 1:** 30.8 against 33.3 Gb/s with one stream, 118.6 against 140.5 with eight (-8%, -16%), against Cilium with Hubble on; and against Hubble off on the same VMs, 29.9 against 36.5 (f 0.8.2). On pair 2 it was the other way round. f's same-node bandwidth was 30-31 Gb/s on both pairs; Cilium's varied with the cluster.
- **Latency with WireGuard:** 13-19% higher at the median, above.
- **Its agent's CPU while Services change:** 0.35 of a core per node while 3,000 Services were created, against Cilium's 0.05. It was still faster to program each one.
- **Against Cilium without Hubble**, f's leads in median latency and connection rate are not established: one pair of clusters shows them and the other does not.

#### Caveats

- **Two pairs of clusters on one evening**, 18:18-21:00 UTC, each pair at the same time; the controls each a few minutes after their pair's runs. The ranges are five (or three) repetitions'. The spread between clusters, as large as 44% for Cilium here, is not in them.
- **One flow at a time**, except the eight-stream throughput, as [above](#caveats).
- **Cilium untuned beyond its GKE guide.** Its guide's settings on GKE leave BPF host routing off (`Host: Legacy`) and masquerade in iptables, and this run kept them. Other settings (`bpf.masquerade`, BPF host routing, netkit, `bpf.datapathMode`) may well change Cilium's numbers, and were not tried. f was untuned too: native routing, `routes: "0"`, `nodeports: "1"`.
- **GKE's kube-proxy ran on both**, writing its rules. On both, the CNI translated the benchmark's Services before the packets reached those rules.
- **The CPU figures include iperf3 and netperf**, as above.
- **The WireGuard runs are one pair of clusters**, Cilium with Hubble on, and both at a ceiling that is neither CNI's.
- **Cost:** two pairs of clusters for about 3 hours in all, 6 VMs at a time, about $9-10 of Compute Engine and GKE.

### f 0.15.0 against upstream Cilium

f 0.15.0 as released against upstream Cilium 1.20.5, measured on 2026-12-05 the way [0.9.0 was](#f-090-against-upstream-cilium): the same project, zone, machine type and node count, the same Cilium Helm values, two pairs of clusters, each pair measured at the same time, and the same runs, in the same order but on pair 2 ([below](#what-was-run-1)). Cilium 1.20.5 was still the latest stable release that day (1.21 was at 1.21.0-pre.5). f was installed the way a stranger installs it: `kubectl-f` from `git+https://github.com/einheitdev/f@v0.15.0#subdirectory=kubectl-f`, then `kubectl f install --platform gke`, which pulled `ghcr.io/einheitdev/f:0.15.0` and `f-compiler:0.15.0`. Raw results of every run: [`perf-data/cni-gke-cilium-2026-12-05.json`](perf-data/cni-gke-cilium-2026-12-05.json) (the labels below are the file's); harness and method as [above](#method).

**The short version.** f was ahead of Cilium on one node on every cluster, with Hubble on or off: 12-23% more bandwidth in one stream, 18-19 against 21-22 µs per request, and 21-40% more connections a second than Cilium without Hubble (more than twice as many as with it). Across nodes both reached the VM's 16 Gb/s; f's median latency was lower in every comparison, by 1-11 µs (63-70 against 69-75 µs), and its connection rate was 4.7-16.9% higher than Cilium without Hubble and 14.5-52.5% higher than with it. f's p99 latency across nodes was lower on pair 1 (127-128 against 135-137 µs) and, on pair 2, higher in three runs (199-242 against 170 µs) and lower in a fourth (149 against 180): the 0.9.0 comparison's "lower p99 on every cluster" did not hold this time. f programmed Services in about half Cilium's time at every count. Memory depends on what happened to the pods before it is read; with the same history on both, f's pods used 37.3% of Cilium's on fresh installs, 34.5% after both were restarted, and 61.6% with WireGuard on both. With WireGuard on both, f had the lower latency and the higher connection rate, and a lower 64-byte UDP rate. A same-VM control of f 0.9.0 measured within 7% of 0.15.0, so the gap to the 0.9.0 numbers is the VMs, not the release.

![TCP_RR p50 latency and TCP_CRR rate per path, f 0.15.0 against Cilium 1.20.5](img/cni-vs-cilium-0.15.0.png#gh-light-mode-only)
![TCP_RR p50 latency and TCP_CRR rate per path, f 0.15.0 against Cilium 1.20.5](img/cni-vs-cilium-0.15.0-dark.png#gh-dark-mode-only)

#### The clusters

As [for 0.9.0](#the-clusters-1), with three differences. GKE was 1.36.4-gke.2377003: 0.9.0's 1.36.4-gke.2377000 is no longer offered in the regular channel; the kernel (6.12.110) and containerd (2.2.7) were the same. f was installed with `kubectl f install --platform gke` rather than by hand from the manifest; it sets the same `routes: "0"`, `nodeports: "1"`, RFC 1918 `cluster-cidrs` and plugin directory. And the clusters carried the labels `purpose=f-bench,run=f-bench-0150`. All twelve VMs (four clusters of three) were Intel Cascade Lake.

Cilium: `quay.io/cilium/cilium:v1.20.5`, `cilium-envoy:v1.39.6`, chart `cilium-1.20.5.tgz` from helm.cilium.io (sha256 `0c7592eb…1a21`, as the repository's index lists it), with exactly [0.9.0's values](#the-clusters-1). Its status on every cluster: `KubeProxyReplacement: True`, `Routing: Network: Native Host: Legacy`, `Masquerading: IPTables`.

#### What was run

| | f | Cilium | what |
|---|---|---|---|
| pair 1 | `f` | `cilium` | the full benchmark: every path, 21 and 101 policies, Services up to 4,000; Cilium as the guide installs it, Hubble on |
| pair 1, then | `f-wireguard` | `cilium-wireguard` | WireGuard on both (`kubectl f install --platform gke --encryption wireguard`): across nodes and through the ClusterIP, every test, five runs |
| pair 1, then | `f-0.9.0-control` | `cilium-hubble-off-sequential` | f 0.9.0 as released on f's VMs (after `kubectl f uninstall`, 0.9.0's manifest with gke.md's changes), and Cilium with `hubble.enabled=false` on Cilium's; same node and across nodes, three runs |
| pair 2, new clusters | `f-round2-first` | `cilium-hubble-off-void` | Cilium installed with Hubble off. **Void on Cilium's side**: its client pod came up without iperf3 and netperf (every install attempt failed, and the harness let it go ready anyway), so every Cilium test failed. f's run is valid and kept, but had no partner |
| pair 2, then | `f-round2b` | `cilium-hubble-on-round2` | Hubble turned on, same VMs; same node and across nodes, three runs |
| pair 2, then | `f-round2` | `cilium-hubble-off` | Hubble off again, same VMs: pair 2's run, repeated in full at the same time on both; every path, 21 and 101 policies, five runs; no Services phase |
| pair 2, then | `f-round2c` | `cilium-hubble-off-round2c` | both DaemonSets restarted, then same node and across nodes, three runs: the pods' memory after the same history on both |

The void run is why pair 2 has Hubble on before Hubble off, the other way round from 0.9.0. The harness now checks for its tools before a pod goes ready (`SETUP` in `tests/perf/cni_bench.py`), so a failed install restarts the pod instead.

#### Results

Median (min-max) of five runs. Each pair's two columns are two clusters measured at the same time.

**same node**

| | f, pair 1 | Cilium, Hubble on, pair 1 | f, pair 2 | Cilium, Hubble off, pair 2 |
|---|---|---|---|---|
| TCP, 1 stream, Gb/s | 42.1 (37.1-42.8) | 36.1 (35.9-36.2) | 43.0 (33.7-43.4) | 35.0 (34.7-35.1) |
| TCP, 8 streams, Gb/s | 168.2 (163.5-173.1) | 151.3 (150.6-155.2) | 177.4 (175.6-179.2) | 145.6 (140.8-151.6) |
| TCP_RR p50, µs | 19 (19-19) | 21 (21-21) | 19 (18-19) | 22 (22-22) |
| TCP_RR p99, µs | 30 (30-31) | 35 (35-36) | 30 (29-30) | 38 (36-39) |
| TCP_CRR, conn/s | 16,159 (15,724-16,394) | 7,408 (7,354-7,507) | 16,559 (16,536-16,688) | 12,100 (11,941-12,286) |
| UDP 64 B, kpps received | 726 (688-745) | 514 (501-530) | 725 (723-734) | 520 (507-522) |
| UDP 64 B, loss % | 2.7 (2.6-3.1) | 1.6 (1.2-2.0) | 2.4 (2.3-3.3) | 1.9 (1.3-3.3) |

**across nodes**

| | f, pair 1 | Cilium, Hubble on, pair 1 | f, pair 2 | Cilium, Hubble off, pair 2 |
|---|---|---|---|---|
| TCP, 1 stream, Gb/s | 15.3 (15.3-15.5) | 15.4 (15.3-15.6) | 15.3 (15.2-15.3) | 15.2 (15.1-15.6) |
| TCP, 8 streams, Gb/s | 15.7 (15.6-15.7) | 15.7 (15.7-15.7) | 15.7 (15.7-15.8) | 15.7 (15.7-15.8) |
| TCP_RR p50, µs | 64 (63-69) | 75 (72-76) | 69 (66-79) | 74 (72-75) |
| TCP_RR p99, µs | 128 (121-130) | 137 (136-141) | 242 (181-277) | 170 (165-188) |
| TCP_CRR, conn/s | 5,679 (5,481-5,790) | 3,724 (3,694-3,759) | 4,863 (4,699-5,029) | 4,645 (4,488-4,683) |
| UDP 64 B, kpps received | 887 (692-1,008) | 561 (468-774) | 924 (812-952) | 634 (556-677) |
| UDP 64 B, loss % | 31.5 (21.9-51.4) | 46.3 (29.5-56.4) | 31.5 (29.4-32.6) | 39.2 (32.3-48.4) |

**ClusterIP, backend on another node**

| | f, pair 1 | Cilium, Hubble on, pair 1 | f, pair 2 | Cilium, Hubble off, pair 2 |
|---|---|---|---|---|
| TCP, 1 stream, Gb/s | 15.2 (15.1-15.4) | 15.3 (15.2-15.7) | 15.4 (15.3-15.4) | 15.3 (15.2-15.4) |
| TCP, 8 streams, Gb/s | 15.7 (15.7-15.7) | 15.7 (15.7-15.8) | 15.7 (15.7-15.8) | 15.7 (15.6-15.7) |
| TCP_RR p50, µs | 65 (63-69) | 75 (71-77) | 70 (65-73) | 74 (72-77) |
| TCP_RR p99, µs | 123 (116-131) | 138 (136-139) | 198 (168-262) | 173 (169-194) |
| TCP_CRR, conn/s | 5,515 (5,378-5,732) | 3,705 (3,636-3,731) | 4,772 (4,731-5,190) | 4,634 (4,499-4,760) |
| UDP 64 B, kpps received | 960 (414-1,079) | 566 (285-735) | 818 (682-940) | 724 (632-796) |
| UDP 64 B, loss % | 22.0 (17.2-66.7) | 46.5 (34.7-72.8) | 30.1 (25.5-45.4) | 31.0 (28.5-38.9) |

**across nodes, 20 + 1 and 100 + 1 NetworkPolicies on the server**

| | f, pair 1 | Cilium, Hubble on, pair 1 | f, pair 2 | Cilium, Hubble off, pair 2 |
|---|---|---|---|---|
| 21: TCP, 1 stream, Gb/s | 15.3 (15.3-15.5) | 15.2 (15.2-15.6) | 15.3 (15.1-15.4) | 15.1 (15.0-15.5) |
| 21: TCP_RR p50, µs | 67 (66-69) | 73 (71-75) | 66 (62-71) | 74 (71-84) |
| 21: TCP_RR p99, µs | 124 (119-129) | 138 (132-139) | 162 (147-196) | 186 (175-191) |
| 21: TCP_CRR, conn/s | 5,670 (5,598-5,799) | 3,685 (3,644-3,692) | 5,160 (4,943-5,388) | 4,636 (4,496-4,749) |
| 101: TCP, 1 stream, Gb/s | 15.4 (15.2-15.6) | 15.4 (15.2-15.5) | 15.4 (15.3-15.4) | 15.2 (15.1-15.4) |
| 101: TCP_RR p50, µs | 63 (62-71) | 75 (73-76) | 65 (62-70) | 71 (69-73) |
| 101: TCP_RR p99, µs | 117 (116-132) | 138 (136-142) | 158 (134-248) | 163 (137-175) |
| 101: TCP_CRR, conn/s | 5,696 (5,617-5,736) | 3,679 (3,663-3,704) | 5,265 (4,916-5,587) | 4,958 (4,618-5,012) |

Both CNIs enforced 21 and 101 policies as written on every cluster: the unlabelled pod refused, the client admitted. In force 6.4-6.8 s after the start of `kubectl apply` for 21 on f, 6.5-8.6 s on Cilium, and 16.7 s for 101 on f against 16.8-17.1 s, nearly all of it the API server's pace (`checks` in the file). Neither paid anything measurable for the policies.

**CPU of the two nodes, cores (busy, of which softirq), less idle**

| | f, pair 1 | Cilium, Hubble on, pair 1 | f, pair 2 | Cilium, Hubble off, pair 2 |
|---|---|---|---|---|
| across nodes, TCP 8 streams | 1.81 (1.13) | 2.36 (1.57) | 2.03 (1.17) | 2.35 (1.57) |
| across nodes, TCP_CRR | 0.41 (0.29) | 2.36 (0.77) | 0.35 (0.24) | 0.50 (0.38) |
| ClusterIP, TCP_CRR | 0.42 (0.29) | 2.29 (0.78) | 0.38 (0.28) | 0.51 (0.39) |
| across nodes, UDP 64 B | 8.90 (4.69) | 8.21 (5.19) | 9.99 (5.33) | 9.45 (5.69) |

**The CNI's own pods, per node**, working set in MiB after the datapath tests. It depends on what happened to the pods before it is read, for both CNIs, so the rows compare pods with the same history:

| | f | Cilium | f's share |
|---|---|---|---|
| both freshly installed, pair 1 (Cilium with Hubble on) | 118 | 316 | 37.3% |
| the same pods after 4,000 Services | 176 | 352 | 50.0% |
| both DaemonSets restarted, pair 2 (`round2c`, Hubble off) | 39 | 113 | 34.5% |
| both rolled to WireGuard, pair 1 | 101 | 164 | 61.6% |
| pair 2's main run: f as installed, Cilium restarted to turn Hubble off | 120 | 122 | not a comparison |

Each CNI's working set fell when its pods were restarted: f's from 118-120 to 39 (and f 0.9.0's, reinstalled on pair 1, was 41), Cilium's from 316 to 113-164. That is why the last row compares nothing. Why a restarted pod's working set is lower was not examined. GKE's kube-proxy used 18-20 MiB on both, and 113-117 after 4,000 Services, whose rules it writes. 0.9.0 measured 108 against 317 on fresh installs.

**Service programming** (pair 1 only), seconds, median (min-max) of five:

| | f | Cilium, Hubble on |
|---|---|---|
| no other Services: a new one, created to first connection | 0.31 (0.30-0.36) | 0.58 (0.33-0.58) |
| no other Services: its selector changed, to the new backend | 0.13 (0.12-0.13) | 0.34 (0.33-0.42) |
| 1,000 Services: a new one, created to first connection | 0.30 (0.30-0.31) | 0.58 (0.31-0.59) |
| 1,000 Services: its selector changed, to the new backend | 0.12 (0.12-0.25) | 0.34 (0.11-0.44) |
| 4,000 Services: a new one, created to first connection | 0.31 (0.31-0.31) | 0.60 (0.59-0.61) |
| 4,000 Services: its selector changed, to the new backend | 0.14 (0.13-0.14) | 0.32 (0.30-0.47) |
| batch up to 4,000 Services: start to the last one answering | 148.6 (3,000 created in 112.7) | 161.5 (3,000 created in 161.0) |

The batch row is the API server's and the EndpointSlice controller's pace, not the CNI's: Cilium's cluster's API server took 161 s to accept the 3,000 Services, f's 113 s. While they were created and probed, f's pods used 0.22 of a core per node (0.35 with 0.9.0) and Cilium's 0.05. The 4-tuple collision check connected on every cluster.

#### Hubble, and how much the clusters differ

Cilium with Hubble on and off on both pairs' VMs, beside f on the same VMs. Pair 1's Hubble-off run was measured after its other runs, at the same time as f 0.9.0 rather than 0.15.0; pair 2's Hubble-on run at the same time as f 0.15.0. Median of five runs (the pair-1 Hubble-off, pair-2 Hubble-on and restart columns, and f beside them, of three):

| | Cilium on, pair 1 | Cilium off, pair 1 | Cilium on, pair 2 | Cilium off, pair 2 | Cilium off, pair 2, restarted | f 0.15.0, pair 1 | f 0.9.0, pair 1 | f 0.15.0, pair 2 | f 0.15.0, pair 2, 2b | f 0.15.0, pair 2, restarted |
|---|---|---|---|---|---|---|---|---|---|---|
| same node: TCP, 1 stream, Gb/s | 36.1 | 36.9 | 35.1 | 35.0 | 35.0 | 42.1 | 41.5 | 43.0 | 40.9 | 43.1 |
| same node: TCP_RR p50, µs | 21 | 21 | 22 | 22 | 22 | 19 | 19 | 19 | 19 | 18 |
| same node: TCP_CRR, conn/s | 7,408 | 13,103 | 7,070 | 12,100 | 11,917 | 16,159 | 15,908 | 16,559 | 16,700 | 16,703 |
| across nodes: TCP_RR p50, µs | 75 | 75 | 71 | 74 | 69 | 64 | 68 | 69 | 70 | 63 |
| across nodes: TCP_RR p99, µs | 137 | 135 | 170 | 170 | 180 | 128 | 127 | 242 | 199 | 149 |
| across nodes: TCP_CRR, conn/s | 3,724 | 4,952 | 3,565 | 4,645 | 4,604 | 5,679 | 5,605 | 4,863 | 4,083 | 5,383 |
| across nodes: TCP_CRR, cores of the two nodes | 2.36 | 0.56 | 2.37 | 0.50 | 0.54 | 0.41 | 0.35 | 0.35 | 0.33 | 0.42 |

- **Hubble cost Cilium a quarter to a half of its connection rate again, and about two cores.** On the same VMs, turning it off raised Cilium's TCP_CRR across nodes by 33% (pair 1) and 30% (pair 2), and on one node by 77% and 71%, and brought the two nodes' CPU during TCP_CRR down from 2.4 cores to 0.5-0.6. Latency and bandwidth hardly moved. As in 0.9.0, most of f's lead in connection rate over Cilium as installed is Hubble's cost.
- **This time both pairs agree against Cilium without Hubble**, unlike 0.9.0's. On one node f was ahead on both: 42.1 and 43.0 against 36.9 and 35.0 Gb/s in one stream, 19 against 21-22 µs, and 15,908-16,703 against 11,917-13,103 connections a second (21-40% more; f 0.9.0's 15,908 on pair 1, measured at the same time as Cilium). Across nodes f's median latency was lower on both (63-69 against 69-75 µs) and its connection rate 4.7-16.9% higher (5,605 for f 0.9.0, measured at the same time, against 4,952 on pair 1; 4,863 and 5,383 against 4,645 and 4,604 on pair 2).
- **f's p99 across nodes depended on the cluster.** On pair 1's VMs it was 127-128 µs, below Cilium's 135-137. On pair 2's it was 199-242 µs in three runs, above Cilium's 170, and through the ClusterIP 198 against 173; in a fourth, after both DaemonSets were restarted, 149 against Cilium's 180. Cilium's own p99 moved from 135-137 to 170-180 between the pairs. Whether pair 2's f VMs or f itself made the tail was not narrowed down: the CNIs were not swapped between the clusters. With the 21 and 101 policies on pair 2, f's p99 was lower again (162 against 186, 158 against 163 µs), on the same VMs a few minutes later.
- **f 0.15.0 against f 0.9.0 on the same VMs**: within 7% on every bandwidth, latency and rate row (42.1 against 41.5 Gb/s, 19 against 19 µs and 16,159 against 15,908 connections a second on one node; 64 against 68 µs, 128 against 127 µs and 5,679 against 5,605 across nodes; 0.9.0 measured second, three runs). So the difference from [0.9.0's own numbers](#results-1) (30.8 Gb/s, 24 µs and 11,710 connections a second on one node; 81 µs, 176 µs and 4,115 across) is the VMs: these were faster for both CNIs, though f's numbers rose by more than Cilium's (one stream on one node: f 30.8 to 42.1 Gb/s, Cilium 33.3 to 36.1; connections a second across nodes: f 4,115 to 5,679, Cilium 2,959 to 3,724).

#### WireGuard

Pair 1, after its main runs, the same clusters with encryption on (Cilium with Hubble on, as in pair 1), median (min-max) of five:

| | f | Cilium |
|---|---|---|
| across nodes: TCP, 1 stream, Gb/s | 1.9 (1.8-1.9) | 1.7 (1.7-1.7) |
| across nodes: TCP, 8 streams, Gb/s | 1.8 (1.8-1.8) | 1.7 (1.7-1.7) |
| across nodes: TCP_RR p50, µs | 187 (186-203) | 218 (206-226) |
| across nodes: TCP_RR p99, µs | 350 (337-372) | 369 (357-381) |
| across nodes: TCP_CRR, conn/s | 2,314 (2,259-2,323) | 1,825 (1,803-1,834) |
| across nodes: UDP 64 B, kpps received | 118 (116-183) | 166 (110-169) |
| across nodes: UDP 64 B, loss % | 72.3 (58.1-73.3) | 55.6 (55.2-70.6) |
| ClusterIP: TCP, 1 stream, Gb/s | 1.9 (1.9-1.9) | 1.7 (1.7-1.7) |
| ClusterIP: TCP_RR p50, µs | 186 (182-196) | 212 (199-224) |
| ClusterIP: TCP_RR p99, µs | 350 (331-362) | 360 (354-379) |
| ClusterIP: TCP_CRR, conn/s | 2,234 (2,182-2,288) | 1,825 (1,810-1,843) |
| ClusterIP: UDP 64 B, kpps received | 119 (118-119) | 169 (108-170) |
| across nodes, TCP 8 streams: cores of the two nodes (softirq) | 2.85 (1.40) | 2.99 (1.53) |
| across nodes, TCP_CRR: cores of the two nodes (softirq) | 0.98 (0.65) | 2.00 (0.88) |

Both encrypted the traffic: during the runs `f_wg` on f's server node had received 40 GB and `cilium_wg0` on Cilium's 36 GB. Pods' MTU was 1400 on f and 1460 on Cilium, as in 0.9.0.

- **Both again hit a ceiling far below 16 Gb/s**, 1.7-1.9 Gb/s with one stream and with eight (1.5-1.6 in 0.9.0, on other VMs). f's was 0.1-0.2 Gb/s higher.
- **f's latency was lower this time**: 187 against 218 µs at the median across nodes, 186 against 212 through the ClusterIP (14% and 12% lower), with level p99s, and 26.8% (across nodes) and 22.4% (ClusterIP) more connections a second. In 0.9.0 f's median had been 13-19% higher than Cilium's.
- **f received fewer 64-byte UDP datagrams through WireGuard**: 118-119 against 166-169 thousand a second, 29-30% fewer, with more lost (72% against 56%). It was the same in 0.9.0 through the ClusterIP (113 against 166) and level across nodes. Where those datagrams are lost was not examined.

#### Where f loses

- **p99 latency across nodes on pair 2**: 199-242 µs in three runs against Cilium's 170, and 198 against 173 through the ClusterIP; a fourth run there, after restarts, had f lower (149 against 180), and so did pair 1 (128 against 137). Not narrowed down to the VMs or to f.
- **Small UDP datagrams through WireGuard**: 29-30% fewer received, 72% lost against 56%.
- **The share of 64-byte UDP lost on one node**: 2.4-3.2% against 1.5-1.9%, while f delivered 724-726 against 508-526 thousand a second.
- **Its agent's CPU while Services change**: 0.22 of a core per node while 3,000 Services were created, against Cilium's 0.05. Each one was still programmed in half the time.
- **Memory with WireGuard on**: 61.6% of Cilium's, against 34.5-37.3% without, and 50.0% after 4,000 Services.

#### Caveats

- **Two pairs of clusters on one evening**, 18:55-22:30 UTC, each pair at the same time; the controls each a few minutes after their pair's runs. The ranges are five (or three) repetitions'. The spread between clusters is not in them.
- **Pair 2's order differs from 0.9.0's** because of the void run: Hubble on was measured before Hubble off on pair 2, on the same VMs and pods, and f's pair-2 numbers in the main tables are from the repeat (`f-round2`); the first run (`f-round2-first`) is in the file. Its same-node bandwidth, latency and rate rows matched the repeat within 3%; across nodes its connection rates were lower (3,844-4,272 against 4,772-5,265) and its p99s with policies higher (295-297 against 158-162 µs), on the same VMs an hour earlier.
- **One flow at a time**, except the eight-stream throughput, as [above](#caveats).
- **Cilium untuned beyond its GKE guide**, as in 0.9.0: BPF host routing off (`Host: Legacy`), iptables masquerade. f untuned too.
- **GKE's kube-proxy ran on both**, writing its rules; the CNI translated the benchmark's Services first.
- **The CPU figures include iperf3 and netperf**, as above.
- **The f 0.9.0 control** was installed after `kubectl f uninstall` of 0.15.0, with the kube-system pods that use the pod network recreated, and measured after Cilium had been switched to Hubble off; its memory (41 MiB) is a reinstalled pod's, comparable only with other restarted pods (the memory table above).
- **Cost:** two pairs of clusters in all (pair 1 18:48-20:28 UTC, pair 2 20:28-22:35, from the first create to the last delete: 3 h 46 min), 6 VMs at a time, about $10-11 of Compute Engine and GKE at list price.
