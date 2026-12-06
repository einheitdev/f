# Glossary

The words f's documentation uses, in plain terms. Each entry says where to read more.

## The pieces

**f.** The project: an eBPF firewall and a Kubernetes CNI. You write policy in FWL; f compiles it to BPF programs and loads them into the kernel.

<a id="fd"></a>**fd.** The daemon. It loads the compiled policy (the [bundle](#bundle)) into the kernel, attaches it to interfaces, keeps the [tables](#table) and answers commands on a control socket. On an appliance it is a systemd service. In Kubernetes it runs in the `fd` container of the `f` DaemonSet on every node.

<a id="f-agent"></a>**f-agent.** f's Kubernetes controller. One runs on every node, in the `agent` container beside `fd`. It watches the cluster's pods, Services, NetworkPolicies and f's own resources, turns them into [table](#table) entries and, when needed, a new policy, and hands both to `fd`. It also serves metrics and runs `explain` and `simulate`. See [kubernetes.md](kubernetes.md#what-runs-where).

<a id="f-cni"></a>**f-cni.** The CNI plugin: a small binary the container runtime runs for every new pod. It gives the pod its network interface and address and tells `fd` about it.

<a id="kubectl-f"></a>**kubectl f.** The `kubectl` plugin (`kubectl-f`): install f, check it (`status`, `connectivity test`), and ask it questions (`explain`, `simulate`, `policy test`). Installed with pipx; see [quickstart-kind.md](quickstart-kind.md).

<a id="fctl"></a>**fctl.** A minimal command-line client for `fd`: `status`, `health`, `stop`, `load`. What is left when the full CLI is the thing that is broken.

<a id="einheit-f"></a>**einheit-f.** The operator CLI on an appliance: show and change zones, rules and tables. See [reference/cli.md](reference/cli.md).

<a id="f-compiler"></a>**f-compiler image.** The container image with the FWL compiler. `f-agent` runs in it, because the agent compiles. The `f` image, which runs `fd`, has no compiler.

## The policy language

<a id="fwl"></a>**FWL.** f's firewall language: rules such as `drop if pkt.src_ip in blocklist`, grouped by the hook they run at. `fwl` (lower case) is its compiler. Learn it in the [FWL guide](fwl/README.md); the reference is [FWL_V04_SPEC.md](FWL_V04_SPEC.md).

<a id="tier-1-and-tier-2"></a>**Tier 1, Tier 2.** The two forms of an FWL block. Tier 1 is a list of rules read top to bottom; the first that decides wins. Tier 2 is a `def` body with local variables and `if`/`else`. A block is one or the other. A [FirewallPolicy](kubernetes.md#firewallpolicy-policy-written-in-fwl) may use Tier 1 only.

<a id="zone"></a>**zone.** A named group of interfaces that policy talks about, such as `lan` or `wan` on an appliance. See [concepts.md](concepts.md#interface-to-zone-the-unit-policy-talks-about).

<a id="endpoints-zone"></a>**endpoints zone.** A zone whose interfaces are not known when the policy is compiled: `fd` attaches its programs to interfaces at runtime, as they appear. Kubernetes pods are an endpoints zone (`endpoints pods`): every pod's veth gets the same two programs. See [FWL_V04_SPEC.md](FWL_V04_SPEC.md#endpoints-tc-programs-attached-at-runtime).

<a id="uplink"></a>**uplink.** The node's own network interface: the one that holds its address and leads to the other nodes and the outside. f attaches it to an endpoints zone of its own, `uplink`, for masquerade, NodePorts and FirewallPolicies that police the node.

<a id="hook"></a>**hook, `@tc_ingress`, `@tc_egress`, `@xdp`.** Where in the kernel a block of rules runs. The names are the kernel's, seen from the interface, which on a pod's veth reads backwards: **`@tc_ingress(pods)` is what the pod sends**, and **`@tc_egress(pods)` is what is delivered to the pod**. `@xdp` runs on a physical interface before the kernel has allocated the packet, the fastest place to drop.

<a id="tcx-and-clsact"></a>**tcx, clsact.** Two ways the kernel attaches a program at a tc hook. tcx is the newer one (Linux 6.6 and later) and the one f uses; clsact is the fallback on older kernels.

<a id="table"></a>**table.** A map the policy reads, such as a blocklist or a list of pods. Changing a table's entries is a **table write**: fast, with no new program. **Fed** tables are filled from outside (a file, the agent, `spec.tables`). **Learned** tables are filled by the policy itself with `remember`, and entries expire after their `ttl`.

<a id="compile"></a>**compile.** Turning FWL into BPF programs. In a cluster the agent compiles only when the shape of the policy changes: f's settings, a FirewallPolicy's program, the first or last FQDNPolicy. A NetworkPolicy, a new pod or a scaled Deployment is only table writes.

<a id="bundle"></a>**bundle.** The output of one compile: one BPF object per hook and a manifest. `fd` loads one bundle at a time and swaps to a new one without dropping a packet or a connection.

<a id="pkt-test"></a>**.pkt test.** A test case for a policy: a packet (or a sequence of them) and the verdict expected. See [PKT_V02_SPEC.md](PKT_V02_SPEC.md).

<a id="the-three-oracles"></a>**the three oracles.** The three independent ways `fwl test` runs a `.pkt` test, which must all agree: the **specification** oracle (what the language spec says the rules mean), the **interpreter** (fwl's own Python model of the program) and the **BPF** oracle (the compiled program, run in the kernel with `BPF_PROG_TEST_RUN`). `explain` and `simulate` use the interpreter, which is why their answers match what the datapath does.

## Kubernetes

<a id="identity"></a>**identity.** A number for a set of pods that every NetworkPolicy must treat the same: same namespace, same labels, same namespace labels, same named ports. The datapath matches identities, not addresses, so a new pod or a relabelled one is a table write. Numbered cluster-wide in the ConfigMap `kube-system/f-identities`. Reserved numbers: 0 the world outside, 1 this node, 2 the other nodes, 3 a pod not yet labelled. See [kubernetes-internals.md](kubernetes-internals.md#identities).

<a id="ipcache"></a>**ipcache.** The table that maps every pod's address to its identity.

<a id="networkpolicy"></a>**NetworkPolicy.** The standard Kubernetes resource saying which pods may talk to which. f enforces it in full; see [conformance.md](conformance.md).

<a id="fqdnpolicy"></a>**FQDNPolicy.** f's resource for egress to DNS names, such as `api.example.com`, with no proxy. See [kubernetes.md](kubernetes.md#egress-to-dns-names-fqdnpolicy).

<a id="firewallpolicy"></a>**FirewallPolicy.** f's resource whose body is an FWL program with its own `.pkt` tests: bans, rate limits, blocklists. A version that fails its tests is never enforced. See [kubernetes.md](kubernetes.md#firewallpolicy-policy-written-in-fwl).

<a id="loadbalancerpool"></a>**LoadBalancerPool.** f's resource that holds the addresses f gives to Services of type LoadBalancer and announces from one node by ARP and neighbour discovery, in place of MetalLB (on master, not released). See [loadbalancer.md](loadbalancer.md#fs-own-addresses-loadbalancerpool).

<a id="f-cni-config"></a>**f-cni-config.** The ConfigMap in `kube-system` that holds f's settings. Every key is in [kubernetes.md](kubernetes.md#settings-f-cni-config).

<a id="routing-native-and-tunnel"></a>**native routing, tunnel.** How a pod's packet reaches a pod on another node. **Native**: routed as it is, so the network between the nodes must carry pod addresses (one L2 network, or a cloud that routes pod ranges). **Tunnel**: wrapped in VXLAN (UDP 8472) between the nodes' own addresses, which any network carries.

<a id="wireguard"></a>**WireGuard.** With `encryption: wireguard`, pods' traffic between nodes goes through the kernel's WireGuard instead: encrypted, and authenticated per node.

<a id="masquerade"></a>**masquerade.** Giving a pod's packet to the outside the node's own address as its source, so replies find their way back. On by default.

<a id="handoff"></a>**handoff.** With WireGuard and NodePorts: the reply of a NodePort connection that one node passed on to a backend on another node comes back through WireGuard, and the receiving node hands it to its uplink, which translates it back for the client. See [kubernetes-internals.md](kubernetes-internals.md#encryption-between-nodes).

<a id="dsr"></a>**DSR, direct server return.** *Since 0.12.* With `nodeport-mode: dsr`, the node that owns a NodePort backend answers the client directly, instead of sending the reply back through the node the client connected to.

<a id="socket-lb"></a>**socket-level Services (`socket-lb`).** f translates a Service address for the node's own processes (the kubelet, hostNetwork pods) as they connect, with programs on the node's root cgroup. Pods' traffic is translated at their veth instead.

<a id="stale"></a>**stale.** A node whose policy is stale could not put the cluster's latest policies in force, so it keeps enforcing the last ones it could. `kubectl f status` and the metric `f_agent_policy_stale` say so.

<a id="conntrack"></a>**conntrack.** Connection tracking: f's record of every flow it has admitted, so replies and later packets of an allowed connection pass without being judged again.
