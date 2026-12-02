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

f as the CNI of a Google Kubernetes Engine cluster, against the two datapaths GKE itself offers, on three otherwise identical clusters, measured on 2026-12-02. Every run's raw result is in [`perf-data/cni-gke-2026-12-02.json`](perf-data/cni-gke-2026-12-02.json); the harness is [`tests/perf/cni_bench.py`](../tests/perf/cni_bench.py), which runs against any cluster's kubeconfig (`--kubeconfig`, `--label`, `--out`), and `cni_bench.py report <file>` prints the tables below from a results file.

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

**It was not ahead everywhere.** Calico's p99 latency across nodes was as low as f's (165 µs against 169) and lower with policies in force (164 against 189); policies cost f something where they cost the others nothing measurable (with 21 of them: p50 73 to 80 µs, 8% fewer connections a second, p99 +12%); 101 policies on one pod it did not enforce at all; and with 4,000 Services it was slower than Dataplane V2 to program a change. Those and two more are [below](#what-f-does-worse).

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

Four things this benchmark found, none fixed here; each is a follow-up below.

**1. 101 NetworkPolicies on one pod: f does not enforce them as written.** With 21 policies selecting the server, f enforced them like the others (the unlabelled pod refused, the client admitted, within 6.4 s). With 101 it never loaded them, and what it kept in force refused the very client they admit: all fifteen tests failed to connect, where Dataplane V2 and Calico ran them at full speed. f-agent compiles the cluster's policy into one program per hook and reloads it as policies arrive. In its log, on every node: bundles up to 22 selectors loaded; at 35 the kernel's verifier refused the program (`dereference of modified ctx ptr R1 off=40 disallowed` -- a code-generation fault, not a size limit); from 54 selectors on fwl refused it itself (`rule 3 ... is too large for one pipeline stage -- about 27212 instructions against a budget of 24000`; about 51,800 at 101 policies, so roughly 500 instructions per selector). "The running policy stays": the node kept the bundle with about twenty of the policies -- the server isolated, the client's own policy not among them. A cluster whose policies grow past that point is enforced by a policy it no longer has, and nothing in Kubernetes shows it; the agent's log and `f_agent_compiles_total{result="compile_failed"}` do. The policies here are ordinary, one `podSelector` peer each.

*Fixed on master since this measurement (the table above stays as measured).* NetworkPolicy is now the contents of two policy tables rather than rule terms (FWL_V04_SPEC.md § [Policy over identities at scale](FWL_V04_SPEC.md#policy-over-identities-at-scale--policy-tables)), so the program is the same at any number of policies: this benchmark's policy set compiles to one text, 2,140 instructions in the pods' `@tc_ingress` and 2,170 in `@tc_egress`, at 20, 101 and 1,000 policies on one pod (0.8.1: 5,253 / 6,142 at 20, and no program at all from 35), in about 0.5 s, and a policy created or deleted is table writes with no compile at all. The verifier's refusal at 35 was a code-generation fault -- clang kept `&ctx->ifindex` in a register across a long chain of `pkt.endpoint` reads -- fixed independently of the tables. And a node that cannot put the cluster's policy in force no longer says so only in its log: `f_agent_policy_stale` and Events on the Node and the policies ([kubernetes.md § When a policy cannot be enforced](kubernetes.md#when-a-policy-cannot-be-enforced)). Not re-run on GKE.

**2. A direct connection on a 4-tuple a ClusterIP connection just used never completes.** The client connects to a ClusterIP whose one backend is pod B, from source port P, and closes; a second later it connects to pod B's own address from the same port P. On f the connection times out (3 s; the client sends no reset either, so nothing reached it at all, not even a reply translated to the wrong address); on Dataplane V2 and Calico it connects in under a millisecond. Each retry keeps it so: a client retrying every 5 s was still refused after 7 minutes. This wrecked the first run on f ([`first-run-cni-gke-2026-12-02.json`](perf-data/first-run-cni-gke-2026-12-02.json)), where one server was both the ClusterIP's backend and the direct target: once the ClusterIP tests had run, TCP_CRR straight to the pod fell from 4,600 to 1,076, then 102, then 0 connections a second, and TCP_RR to 0, while the same tests through the ClusterIP, to the same server, ran normally. Reusing a source port that soon is what heavy connection churn does (`tcp_tw_reuse` and a wide port range, as here), and reaching one backend both ways is what a headless Service beside a ClusterIP does. The final runs give the ClusterIP its own backend so that the other numbers are not this bug, and keep it as a check of its own (`checks.collision` in the results).

*Fixed on master since.* The state was f's own: the ClusterIP connection left its reply tuple (B:port to the client's P) in `fwl_svc_rev`, an LRU map nothing ended, and the direct connection's replies have that tuple, so B's SYN-ACK left the client's veth with the ClusterIP as its source. So a reply did reach the client, from the wrong address: its socket, connected to B, could not take it, and what the client answered went to the ClusterIP and was translated on to B, never to B's own address. A reproduction on veths (`tests/system/test_service_tuple_reuse.py`) timed out exactly so on 0.8.1's datapath, both families, TCP and UDP. Now a pod's SYN or UDP datagram to an address that is no frontend takes the tuple from the Service flow that recorded it, and every reverse entry ends with its flow, on kube-proxy's conntrack timeouts (docs/FWL_V04_SPEC.md § Services, "Flow lifetimes"); the reproduction connects in 0.2 ms. Not re-measured on GKE.

**3. Programming Services slows down with their number.** Up to 1,000 Services f made a new one answer in 0.31 s and followed a selector change in 0.11-0.25 s, the quickest of the three. At 4,000 it took 2.75 s and 1.92 s, against 0.59 s and 0.33 s for Dataplane V2. f-agent's reconcile pass, which runs on every API event, rereads and rediffs every Service: its duration in the agent's log grows linearly, from 20 ms with only the cluster's own Services to 1.5 s at 4,000, and a change waits for the pass in flight and then its own. Creating 3,000 Services kept the agent at 0.8 of a core per node throughout. Separately, and not measured: f's Service frontend table holds 4,096 entries (`SERVICES_MAX`, `agent/f_agent/translate.py:118`), one per Service port. GKE's /20 kept this test under it; a cluster with a larger Service range and more Service ports than that would not have them all programmed.

*Addressed on master, after this measurement (not yet measured on a cluster; the numbers above are 0.8.1's):* a pass plans again only the Services whose objects changed and writes only the rows that changed, with every Service planned again every five minutes as a safety net -- on a laptop, a backend change among 10,000 Services is a 19 ms pass where 0.8.1's took 3.1 s. The Services tables grow with the cluster, from 4,096 frontends up to `services-max` (65,536 by default), and a Service that still does not fit is logged, counted (`f_agent_services_unprogrammed`) and given a Warning Event rather than left out silently ([kubernetes.md](kubernetes.md#services), "What a change costs" and "How many").

**4. A small-packet UDP flood disturbed the node's own connections.** In the first runs, where results were read through a `kubectl exec` stream left open during the test, 12 of f's 15 UDP tests lost that stream (`read tcp ... i/o timeout` after 60 s), and none of Dataplane V2's 15. The stream runs from the API server through konnectivity to the node's kubelet. f also put through the most packets (720 thousand a second on one node, twice Dataplane V2's), so this may be what a saturated node does rather than anything f does wrong; it was not narrowed down. The final runs collect each result after its test, and nothing broke.

### Caveats

- **One day, one zone, one cluster each**, on different VMs at different times (f and Dataplane V2 measured side by side, Calico after them). The ranges are the five repetitions'; they say nothing about how a cloud varies between days. For f and Calico the TCP latencies and rates moved by 10-15% at most, UDP by 20-30%; Dataplane V2's cross-node TCP_RR and TCP_CRR by 20-40%. f's leads in latency and connection rate across nodes hold repetition by repetition: its slowest run beat the others' fastest.
- **One flow at a time**, except the eight-stream throughput: TCP_CRR measures how fast one client can open connections, not how many a node can take.
- **GKE's kube-proxy still runs on the f cluster.** f translates every Service the benchmark uses before kube-proxy's rules see the packet, but the rules are there, and so is netfilter's connection tracking for the packets that pass the node's stack (on Calico's cluster too).
- **The CPU figures include iperf3 and netperf.** They compare the datapaths because everything else is the same on all three, not as an absolute cost of any of them.
- **Versions:** f 0.8.1 as released; Dataplane V2 and Calico as GKE 1.36.4-gke.2377000 ships them, untuned; f untuned too (native routing, `routes: "0"`, `nodeports: "1"`).
- **The harness changed during the work**, after the first run on f and Dataplane V2: the ClusterIP got its own backend (finding 2) and results stopped being read through an open exec stream (finding 4). Every number in the tables is from the final runs, all three on the same code; the first run's file is kept for the two findings.
- The only CNI datapath figures before this were a single-machine veth microbenchmark (FWL_V04_SPEC.md § Forwarding to endpoints, Measured), which these do not replace: that one isolates the program, this one measures it in a cluster.

### Follow-ups

1. Policy capacity: selector membership as a table lookup rather than code that grows by ~500 instructions per selector; the verifier refusal at ~35 selectors (`modified ctx ptr`) on its own; and a failed compile made visible in Kubernetes (an Event or a node condition), not only in the agent's log, since the policy left in force is not the cluster's.
2. The ClusterIP/direct 4-tuple collision: find the state a direct flow's packets match, and a test that reuses a port both ways. Done on master (finding 2); `checks.collision` on GKE again with the next run.
3. f-agent's reconcile cost per pass with the Service count: apply what changed rather than rediffing every Service.
4. `SERVICES_MAX` (4,096 frontends): size it from the cluster, and measure past it on a cluster with a larger Service range.
5. The node's own connections under a 64-byte UDP flood.
6. The per-packet cost of policy (21 policies: 8% fewer connections, p99 +12%), which Dataplane V2 and Calico do not show.
7. Run tests/perf's unit tests in `ci/build.py`, which does not collect them yet.
