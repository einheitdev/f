# Performance

The firewall on a bench rig, first; then f as a Kubernetes CNI on Google Kubernetes Engine against Dataplane V2 and Calico, in [Kubernetes CNI](#kubernetes-cni).

Measured on the bench against **RFC 2544 — the highest offered rate at which nothing is lost**, not the packets that survived an overload. Rig is an Orange Pi 5 Plus (RK3588: 4x A76 @ 2.4 GHz + 4x A55 @ 1.8 GHz), ConnectX 10 GbE, DACs straight into the generator. Figures are at 0.01% loss.

The policy under test is a single `redirect to <zone>` with no rule set, no conntrack and no NAT — but it is real L3 forwarding, not an L2 bounce: every packet gets a FIB lookup against this box's routing table, a MAC rewrite and a TTL decrement.

IMIX is the mix appliance datasheets quote: 7 x 64, 4 x 594 and 1 x 1518 byte frames, average 361.8 bytes.

| workload | 64 B | IMIX | 1518 B |
|---|---|---|---|
| **drop** — storm shield, blocklists | 6,433,444 pps | 3,240,759 pps (**99.0% of line**) | line-limited |
| **forward** — one direction | 3,865,457 pps | 3,230,294 pps (**98.7% of line**) | 9.73 Gb/s (98.5%) |
| **bidirectional** — both directions, aggregate | 3,513,116 pps | **10.83 Gb/s** | **19.39 Gb/s (98.2% of line)** |

**At IMIX and above, the ports are the limit — not the box.** 98.7% of line one way, 98.2% both ways at 1518 bytes. Only 64-byte traffic still finds a ceiling inside the SoC.

**The firewall is a twentieth of the cost.** Under `bpf_stats` the compiled FWL program measures 411 ns per packet, under 5% of the machine while it forwards. Rules are cheap relative to the fixed cost of moving a packet, which is the property that decides whether a real policy costs anything a customer notices.

**The management plane is unaffected by a full-rate flood.** Under a 3 Mpps flood, ssh round-trip measured 165 ms median against 214 ms idle — *faster*, because the governor parks the big cores when idle and a flood pins them at maximum. An operator can log in and fix the box while every port is being hammered, which is exactly when they need to.

### For scale: the same test on appliances that cost more

Netgate publishes these for pfSense Plus, measured bidirectionally across all ports — the same thing the bidirectional row above measures.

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

![The same blocklist written as rules and as one table lookup](img/rules-vs-table.png)

The blocklist costs 1.2% against the same test with no policy at all, and the program stays 227 instructions whether it holds 1,000 prefixes or 50,000 — the size is in a map, not in the code.

Read all of it with its caveats or it misleads. The forms are not identical: Netgate's 10,000 ACLs are 10,000 independent rules that may each test different fields, while this is one rule against a 10,000-entry prefix table. For blocklists, customer prefixes and threat feeds they express the same intent; for 10,000 genuinely heterogeneous rules `f` falls back to a linear chain and cannot express them at all. Their aggregate also spans more ports than this rig has, `f` has no IPsec where every Netgate row has a VPN number, and an appliance buys a case, redundant power and support that a dev board does not.

### Four tuning changes worth 3.4x, none of them a default

Untuned, this box forwards 955,429 pps. Tuned, 3,230,294. Every one of these was invisible until it was measured.

- **The IOMMU was half the machine.** `XDP_REDIRECT` DMA-maps a frame on the transmit device per packet, and the kernel's default strict mode makes every unmap wait for an SMMU invalidation. `perf` found 37% of the big cores in `arm_smmu_cmdq_issue_cmdlist`. `iommu.strict=0` is worth **+80%** and keeps DMA isolation; `iommu.passthrough=1` is worth **+180%** and removes it — a security decision, not a tuning one.
- **Disable deep cpuidle and pin the governor to `performance`.** `cpu-sleep` on this SoC has a 220 us exit latency; at 1.4 Mpps that is 300 packets against a 1024-entry ring. Worth **31-43%**, and it turns a loss threshold that moved 40% between identical runs into one that does not.
- **Weight the RSS indirection table toward the fast cores.** big.LITTLE plus a flat table feeds 1.8 GHz cores exactly as hard as 2.4 GHz ones. `ethtool -X <iface> weight 1 1 1 1 3 3 3 3`, matched to the queue-to-CPU map, is worth **25-32%** — confirmed independently on igb and mlx5. Pinning everything to the big cores instead *halves* throughput; the little cores carry real work.
- **Ring size does nothing.** Tested 256 to 4096 on igb and 1024 to 8192 on mlx5. No effect either time. It is the obvious knob and it is the wrong one.

`deploy/f_datapath_tune.py` applies the ones that are runtime-settable and reports the IOMMU, which is not.

### Before quoting any of this

- **Always state the frame size.** 10 GbE is 14,880,952 pps at 64 bytes and 812,743 at 1518. The same box does 26% of line at one and 98% at the other, and a number without its frame size is not a measurement.
- **Written as rules, a policy costs dearly; written as data, it costs nothing.** 1,000 rules drops forwarding to 994,638 pps and 2,000 to 385,826, because every packet walks the whole chain at about a nanosecond a rule. The ceiling is **8,192 rules** — the verifier's jump-sequence limit, past which no arrangement of the policy loads — and the compiler warns above 2,048 that the throughput is what it is. The same policy as one lookup against a **50,000-entry** trie runs at 99% of line in 227 instructions. Both measured: `f.planning/rig-evidence/ACL_SCALING_2026-08-23.md`.

Harness and full results, including how two earlier conclusions here turned out to be artifacts: `tests/system/hw/l13_02_rfc2544_throughput.py` and `f.planning/rig-evidence/RFC2544_10G_2026-08-23.md`.


## Kubernetes CNI

f as the CNI of a Google Kubernetes Engine cluster, against the two datapaths GKE itself offers, on three otherwise identical clusters, measured on 2026-12-02. Every run's raw result is in [`perf-data/cni-gke-2026-12-02.json`](perf-data/cni-gke-2026-12-02.json); the harness is [`tests/perf/cni_bench.py`](../tests/perf/cni_bench.py), which runs against any cluster's kubeconfig (`--kubeconfig`, `--label`, `--out`), and `cni_bench.py report <file>` prints the tables below from a results file. The tables are f 0.8.1's. f was measured again before 0.8.2, on master and on one cluster made the same way: [Rerun before 0.8.2](#rerun-before-082), raw results in [`perf-data/cni-gke-f-0.8.2-2026-12-02.json`](perf-data/cni-gke-f-0.8.2-2026-12-02.json). The charts show both. f 0.9.0 against upstream Cilium, two clusters at a time: [below](#f-090-against-upstream-cilium).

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

**On the datapath, f was the fastest of the three wherever it worked.** Across nodes, a request/response took 73 µs at the median against 93 for Dataplane V2 and 94 for Calico, and f opened 4,547 connections a second against 2,646 and 3,471 -- 1.7x Dataplane V2 and 1.3x Calico. On one node the difference is larger: 20 µs, 15,413 connections a second, 41 Gb/s in one TCP stream against 25-28, most likely because f hands a packet from one pod's veth straight to the other's (FWL_V04_SPEC.md § [Forwarding to endpoints](FWL_V04_SPEC.md#forwarding-to-endpoints--delivery-by-lookup-iv-a3)) rather than through the node's IP stack -- how the other two deliver on GKE was not examined. Through a ClusterIP f lost almost nothing against going to the pod directly. Across nodes every CNI reached the VM's 16 Gb/s egress cap with eight streams, so that row says nothing about the datapaths except their CPU: f moved the same 15.7 Gb/s with 2.0 cores of the two nodes, Dataplane V2 with 2.8, Calico with 3.3.

**It was not ahead everywhere.** Calico's p99 latency across nodes was as low as f's (165 µs against 169) and lower with policies in force (164 against 189); policies cost f something where they cost the others nothing measurable (with 21 of them: p50 73 to 80 µs, 8% fewer connections a second, p99 +12%); 101 policies on one pod it did not enforce at all; and with 4,000 Services it was slower than Dataplane V2 to program a change. Those and two more are [below](#what-f-does-worse); on master the policies, the 4,000 Services and the 4-tuple collision measure as fixed ([Rerun before 0.8.2](#rerun-before-082)).

![TCP_RR p50 latency and TCP_CRR rate, per path and CNI](img/cni-latency.png)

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

UDP: f delivered the most 64-byte datagrams but also lost the largest share of what was sent -- the senders went as fast as they could, and the loss is what the receiver could not take, so it is a property of the whole node rather than a fault. The CPU of a UDP test is what a node saturated with small packets costs, on all three.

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

The CNI pods' memory is the kubelet's working set, which includes what the kernel charges to the pod's cgroup; Dataplane V2's 1.7 GB per node is far beyond the others and, likely, mostly the BPF maps Cilium preallocates rather than heap -- not examined. Dataplane V2 also used about 1.7 cores more of the two nodes during TCP_CRR than f or Calico; its `anetd` pods averaged 0.08 cores over the whole datapath phase, so that is not the agent, and it was not narrowed down further.

### Service programming

![A new Service, created to first connection, by Service count](img/cni-services.png)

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

Calico's 9-10 s at every count is kube-proxy's: GKE runs it with `--iptables-min-sync-period=10s`, so a change waits for the next sync. f was the quickest up to 1,000 Services and the slowest of the two eBPF datapaths at 4,000 ([3. below](#what-f-does-worse)). The batch rows are dominated by the control plane -- creating the Services through the API server, and the EndpointSlice controller filling them -- rather than by the CNI, and should not be read as a comparison of the three.

### What f does worse

Four things this benchmark found in 0.8.1, as measured then. The first three are fixed on master and were measured again on GKE ([Rerun before 0.8.2](#rerun-before-082)); the fourth was not looked at again.

**1. 101 NetworkPolicies on one pod: f does not enforce them as written.** With 21 policies selecting the server, f enforced them like the others (the unlabelled pod refused, the client admitted, within 6.4 s). With 101 it never loaded them, and what it kept in force refused the very client they admit: all fifteen tests failed to connect, where Dataplane V2 and Calico ran them at full speed. f-agent compiles the cluster's policy into one program per hook and reloads it as policies arrive. In its log, on every node: bundles up to 22 selectors loaded; at 35 the kernel's verifier refused the program (`dereference of modified ctx ptr R1 off=40 disallowed` -- a code-generation fault, not a size limit); from 54 selectors on fwl refused it itself (`rule 3 ... is too large for one pipeline stage -- about 27212 instructions against a budget of 24000`; about 51,800 at 101 policies, so roughly 500 instructions per selector). "The running policy stays": the node kept the bundle with about twenty of the policies -- the server isolated, the client's own policy not among them. A cluster whose policies grow past that point is enforced by a policy it no longer has, and nothing in Kubernetes shows it; the agent's log and `f_agent_compiles_total{result="compile_failed"}` do. The policies here are ordinary, one `podSelector` peer each.

*Measured on master, 2026-12-02 ([Rerun before 0.8.2](#rerun-before-082)):* 21, 101 and 1,001 policies on the server were each enforced as written -- the unlabelled pod refused, the client admitted -- and none cost anything measurable: across nodes, TCP_RR p50 88 µs with no policy, 90, 89 and 85 µs with 21, 101 and 1,001; TCP_CRR 3,998 connections a second, then 3,940, 4,013 and 4,064, all within the five runs' spread. No agent compiled anything after its first policy, none reported a stale policy, and a policy deleted was out of force within 0.7 s at every count. The 1,001 were in force as fast as `kubectl apply` created them: the agents' `policy: in force:` lines follow the creations one pass each, the last within a second of the apply returning, 149 s after the first (the API's pace, not the CNI's). What changed: NetworkPolicy is the contents of two policy tables rather than rule terms (FWL_V04_SPEC.md § [Policy over identities at scale](FWL_V04_SPEC.md#policy-over-identities-at-scale--policy-tables)), so the program is the same at any number of policies (2,140 instructions in the pods' `@tc_ingress` and 2,170 in `@tc_egress` for this policy set, at 20, 101 and 1,000 policies; 0.8.1: 5,253 / 6,142 at 20, and no program at all from 35) and a policy created or deleted is table writes, not a compile; the verifier's refusal at 35 was a code-generation fault -- clang kept `&ctx->ifindex` in a register across a long chain of `pkt.endpoint` reads -- fixed on its own; and a node that cannot put the cluster's policy in force says so in Kubernetes, `f_agent_policy_stale` and Events on the Node and the policies ([kubernetes.md § When a policy cannot be enforced](kubernetes.md#when-a-policy-cannot-be-enforced)).

**2. A direct connection on a 4-tuple a ClusterIP connection just used never completes.** The client connects to a ClusterIP whose one backend is pod B, from source port P, and closes; a second later it connects to pod B's own address from the same port P. On f the connection times out (3 s; the client sends no reset either, so nothing reached it at all, not even a reply translated to the wrong address); on Dataplane V2 and Calico it connects in under a millisecond. Each retry keeps it so: a client retrying every 5 s was still refused after 7 minutes. This wrecked the first run on f ([`first-run-cni-gke-2026-12-02.json`](perf-data/first-run-cni-gke-2026-12-02.json)), where one server was both the ClusterIP's backend and the direct target: once the ClusterIP tests had run, TCP_CRR straight to the pod fell from 4,600 to 1,076, then 102, then 0 connections a second, and TCP_RR to 0, while the same tests through the ClusterIP, to the same server, ran normally. Reusing a source port that soon is what heavy connection churn does (`tcp_tw_reuse` and a wide port range, as here), and reaching one backend both ways is what a headless Service beside a ClusterIP does. The final runs give the ClusterIP its own backend so that the other numbers are not this bug, and keep it as a check of its own (`checks.collision` in the results).

*Measured on master, 2026-12-02:* the direct connection on the reused 4-tuple connects in 0.34 ms. 0.8.1, run again on the same VMs right after, still timed out (3 s) exactly as above, so the cluster is not why. The state was f's own: the ClusterIP connection left its reply tuple (B:port to the client's P) in `fwl_svc_rev`, an LRU map nothing ended, and the direct connection's replies have that tuple, so B's SYN-ACK left the client's veth with the ClusterIP as its source; the client's socket, connected to B, could not take it. Now a pod's SYN or UDP datagram to an address that is no frontend takes the tuple from the Service flow that recorded it, and every reverse entry ends with its flow, on kube-proxy's conntrack timeouts (docs/FWL_V04_SPEC.md § Services, "Flow lifetimes"); `tests/system/test_service_tuple_reuse.py` reproduces it on veths, both families, TCP and UDP.

**3. Programming Services slows down with their number.** Up to 1,000 Services f made a new one answer in 0.31 s and followed a selector change in 0.11-0.25 s, the quickest of the three. At 4,000 it took 2.75 s and 1.92 s, against 0.59 s and 0.33 s for Dataplane V2. f-agent's reconcile pass, which runs on every API event, rereads and rediffs every Service: its duration in the agent's log grows linearly, from 20 ms with only the cluster's own Services to 1.5 s at 4,000, and a change waits for the pass in flight and then its own. Creating 3,000 Services kept the agent at 0.8 of a core per node throughout. Separately, and not measured: f's Service frontend table holds 4,096 entries (`SERVICES_MAX`, `agent/f_agent/translate.py:118`), one per Service port. GKE's /20 kept this test under it; a cluster with a larger Service range and more Service ports than that would not have them all programmed.

*Measured on master, 2026-12-02:* at 4,000 Services a new one answered in 0.32 s (0.32-0.69) and a selector change in 0.15 s (0.14-0.36), against 0.8.1's 2.75 s and 1.92 s, and below Dataplane V2's 0.59 s and 0.33 s of the comparison; with no other Services and at 1,000 the same as before (0.31 s; changes 0.11 and 0.13 s). While 3,000 Services were created the CNI's pods used 0.27 of a core per node (0.8.1: 0.84), and after 4,000 their working set was 163 MiB per node (0.8.1: 134; the Services tables are sized from the cluster now). The last Service of a batch answered 2.7 s after the API server had created the batch's last (1,000 in 46.3 s) and 0.3 s after (3,000 in 176.9 s); the API server was slower than on the day of the comparison, which created the 1,000 in 26.0 s. What changed: a pass plans again only the Services whose objects changed and writes only the rows that changed, with every Service planned again every five minutes as a safety net; the Services tables grow with the cluster, from 4,096 frontends up to `services-max` (65,536 by default), and a Service that still does not fit is logged, counted (`f_agent_services_unprogrammed`) and given a Warning Event rather than left out silently ([kubernetes.md](kubernetes.md#services), "What a change costs" and "How many"). Past 4,096 frontends was not measured: GKE's /20 Service range stops short of it.

**4. A small-packet UDP flood disturbed the node's own connections.** In the first runs, where results were read through a `kubectl exec` stream left open during the test, 12 of f's 15 UDP tests lost that stream (`read tcp ... i/o timeout` after 60 s), and none of Dataplane V2's 15. The stream runs from the API server through konnectivity to the node's kubelet. f also put through the most packets (720 thousand a second on one node, twice Dataplane V2's), so this may be what a saturated node does rather than anything f does wrong; it was not narrowed down. The final runs collect each result after its test, and nothing broke.

### Rerun before 0.8.2

On 2026-12-02, after the comparison, f alone again: one cluster made exactly as the comparison's f cluster (GKE 1.36.4-gke.2377000, `europe-west1-b`, three `n2-standard-8` with gVNIC, Container-Optimized OS, f per gke.md with `routes: "0"`, `nodeports: "1"` and RFC 1918 `cluster-cidrs`), running master at `f7b71e9` -- policy tables, incremental Service planning and the 4-tuple fix, what becomes 0.8.2 -- as images built the way the kind runs' are: `f:0.8.1` with master's `fd`, `fctl`, `f-cni` and the `loopback` plugin, `f-compiler:0.8.1` with master's `fwl` and `f_agent`. The same harness and parameters, five repetitions, plus a 1,000 + 1 policy phase. Then, on the same cluster and VMs, the released 0.8.1 again (`deploy/k8s/f-cni.yaml` of `v0.8.1`, the same ConfigMap) over the same paths and the 21-policy phase, as a control: VMs differ from day to day, and a comparison across clusters says as much about them as about f.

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
- **Across nodes the cluster moved more than f did.** Master was 15 µs slower at the median than the comparison's 0.8.1 (88 against 73), but 0.8.1 on master's own VMs was 82: most of that is the VMs. What is left, 6 µs at p50 and 3% fewer connections a second across nodes, and 8% fewer through the ClusterIP, may be master's -- the Service flow lifetimes are bookkeeping on every Service packet -- or the hour between the two runs, which were one after the other rather than interleaved; the ranges nearly touch. Not narrowed down. The CPU of the two nodes was the same for both (8 streams across nodes: 2.59 and 2.55 cores; TCP_CRR 0.37 and 0.44). Against the comparison's Dataplane V2 (93 µs, 2,646 connections a second) and Calico (94 µs, 3,471) master is still ahead, but those were other VMs on another day.
- **Policy is free now.** With 21, 101 and 1,001 policies master is where it is with none; 0.8.1 on the same VMs lost 6% of its connections a second with 21 (4,134 to 3,896), as it did in the comparison ([follow-up 6](#follow-ups)).
- **The checks**: every policy count enforced as written (unlabelled refused, client admitted; 21 in 6.5 s and 101 in 18.1 s from the start of `kubectl apply`, 0.8.1's 6.4 and Dataplane V2's 16.2 in the comparison); the 4-tuple collision connects (0.8.1 on the same VMs: times out); Service programming as in finding 3.
- **Not measured**: f-agent's metrics during the policy phases (`checks.policy_*.agent_metrics` in the file holds errors): every scrape of `/metrics` answered 500 on master, four gauges missing from the agent's catalogue, found by `tests/e2e/kind_observe.py` and fixed after these images were built ([conformance.md](conformance.md#results)). The datapath does not depend on them.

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

### f 0.9.0 against upstream Cilium

f 0.9.0 as released against upstream Cilium 1.20.5, the latest stable release, installed with its own Helm chart, on GKE clusters made like the comparison's above, measured on 2026-12-03. Each pair of clusters was measured at the same time: the harness ran against both at once. Raw results of every run: [`perf-data/cni-gke-cilium-2026-12-03.json`](perf-data/cni-gke-cilium-2026-12-03.json) (the labels below are the file's); harness and method as [above](#method), unchanged.

**The short version.** Against Cilium as its own GKE guide installs it, f opened 1.4x as many connections a second across nodes and 1.8x on one node, at a fifth of the CPU, with a lower p99 latency. It also used a third of the memory and programmed Services in half the time. It was level on median latency and bandwidth across nodes, and behind on same-node bandwidth. Most of that connection-rate lead is Hubble, Cilium's flow observability, which the chart turns on by default. With Hubble off, Cilium was within reach of f or ahead of it on one pair of clusters' VMs, and well behind on the other pair's. The clusters differed by more than the CNIs did, so these runs cannot say which of the two datapaths is faster. The things that held on every cluster: f's lower p99 latency across nodes, its lower memory and its faster Service programming. With WireGuard on, both reached the same 1.5-1.6 Gb/s. That ceiling is not either CNI's, and f's median latency was 13-19% higher there.

![TCP_RR p50 latency and TCP_CRR rate per path, f 0.9.0 against Cilium 1.20.5](img/cni-vs-cilium.png)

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
