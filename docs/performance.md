# Performance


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

