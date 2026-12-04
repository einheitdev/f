# f 0.12.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.12.0 fixes a NetworkPolicy bypass that affects clusters running a FirewallPolicy that reads conntrack state; if yours does, upgrade.** It also records the connections pods make (`kubectl f flows`, OTLP export), adds direct server return for NodePorts, and fixes conntrack reaping half-closed connections after 10 s of quiet.

## Security fix: a flow is new where it is delivered

**Who is affected:** clusters running f 0.11.0 or earlier **with a FirewallPolicy whose rules read `conntrack(pkt).state`**, typically one that starts `allow if conntrack(pkt).state in [established, related]`, as the documented `ssh-guard` does. A cluster with no FirewallPolicy, or with FirewallPolicies that never read conntrack (the documented `node-ssh`, the quickstart's `web-guard`), is not affected: NetworkPolicy and FQDNPolicy alone were enforced as documented. The same applies to a host's own FWL (outside Kubernetes) with an `endpoints` zone whose `@tc_egress` block reads conntrack.

**What went wrong.** Conntrack is one table per node, and both hooks of a pod's veth read it. A connection that a hook on the node had already admitted therefore read `established` at the hook that delivered it to the pod, from its very first packet. Two consequences:

- **NetworkPolicy bypass (host FirewallPolicy).** A FirewallPolicy with an `uplink` block that reads conntrack at `@tc_ingress(uplink)` makes the node's uplink admit, and so open in conntrack, every flow it passes, including flows to pods. The pod's own hook then read that flow as established and skipped the pod's NetworkPolicy ingress check. **Clients outside the cluster that reached a pod through that node's uplink -- through a NodePort, a LoadBalancer address or a routed pod address -- reached it whatever its ingress NetworkPolicy said.** Pods on other nodes were still refused, by the check their own node makes before a packet leaves.
- **A FirewallPolicy never judged clients on its own node.** A `@tc_egress(pods)` block beginning with an allow of established flows let every new connection from a pod on the same node through unjudged: `ssh-guard` banned clients on other nodes after four connections, and never banned one on the sshd pod's node (6 of 6 connections through on kind with 0.11.0).

**Fixed in 0.12.0.** A flow a `@tc_ingress` hook opens is *undelivered* until the `@tc_egress` hook it is delivered to admits a packet of it, and that hook reads its first packet as new ([FWL_V04_SPEC.md](FWL_V04_SPEC.md#conntrack--conntrackpktstate), "Delivery"). So the pod's NetworkPolicy and every FirewallPolicy at its veth judge the first packet of every flow delivered to it, whoever sent it and whichever hook saw it first. A ban counts each connection once. Everything else reads as before: replies, the sender's later packets, XDP. Checked on kind: with 0.11.0 and a host FirewallPolicy whose uplink block starts `allow if conntrack(pkt).state in [established, related]`, a client outside the cluster reached a pod under a deny-all ingress NetworkPolicy through either node's NodePort, every time; after the upgrade to 0.12.0, with the same policies, it was refused every time; and on 0.11.0 a host policy of `node-ssh`'s form, whose allows matched the same client but read no conntrack, did not open the pod ([conformance.md](conformance.md)). See [kubernetes.md § FirewallPolicy](kubernetes.md#firewallpolicy-policy-written-in-fwl).

**What to do:** upgrade every node to 0.12.0. Until then, a FirewallPolicy's `uplink` block should not read `conntrack(pkt).state`, and a pods block that should judge same-node clients should not begin with an allow of established flows (the quickstart's `web-guard` shows the form).

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy, using images built exactly as this release's:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |

On the natively routed and the WireGuard clusters every agent also compared each of its incremental passes with a full translation (`F_VERIFY_INCREMENTAL=1`): 4,437 comparisons, every one equal. Run concurrently on one machine, three of the clusters each failed one or two specs on `etcdserver: request timed out` (the API server's storage, before anything reached f); run again alone, each passed every spec, as above. GKE (three nodes, 0.11.0: NetworkPolicy 45/0, Services 47/0) and EKS (0.11.0: 46/0, 47/1, the one failure the control plane's) were last run with 0.11.0 as released, not again for this release. Details and how to run each suite: [docs/conformance.md](conformance.md).

## New in 0.12.0

### Flow records: which connections pods make

Off by default. With `flow-records: "on"` (or a rate per second) in `f-cni-config`, every node records each connection a pod's veth admits, once, as it opens: both ends named, the Service the client addressed, the rule that admitted it and the NetworkPolicies that allowed it ([observability.md § Seeing flows](observability.md#seeing-flows-which-connections-pods-make)).

- **`kubectl f flows`** asks every node and merges the flows by time (`--in`, `--pod`, `--service`, `--node`, `--no-node` to leave out the kubelet's probes, `-f` to follow, `--json`). On one node: `f-agent flows`.
- **OpenTelemetry:** `flow-otlp-endpoint` sends each flow to an OTLP/HTTP collector as a log record.
- **Metrics:** `f_flows_total`, `f_service_flows_total`, `f_flow_records_total{result}`, `f_flow_export_total`.
- **What it costs** ([performance.md](performance.md#flow-records-what-seeing-every-connection-costs)): nothing per packet of an established connection; about 42 ns for a new connection that is recorded, 15 ns past the rate, 4 ns when the sample leaves it out. `flow-sample: N` records one connection in N, the same connection on every node.
- Settings: `flow-records`, `flow-sample`, `flow-otlp-endpoint` in `f-cni-config`; in the chart `flowRecords.*` or `config.flow-*`; `kubectl f install --set flow-records=on`.

### Direct server return for NodePorts

`nodeport-mode: dsr` in `f-cni-config` (Helm `config.nodeport-mode`, `kubectl f install --set nodeport-mode=dsr`): a NodePort or LoadBalancer connection with `externalTrafficPolicy: Cluster` whose backend is on another node is answered by the backend's node straight to the client, and the backend sees the client's own address ([kubernetes.md § Direct server return](kubernetes.md#direct-server-return-for-nodeports)). The node the client connected to leaves the reply path: in network namespaces it sent 0.1% of the bytes it sends under the default `snat` ([performance.md](performance.md#direct-server-return-for-nodeports)), and it holds no masquerade port per flow. IPv4, native routing, no encryption; with the tunnel or WireGuard, and for IPv6, the node keeps `snat` and the agent says so. Each node announces it reads the option (`f.einheit.dev/dsr: on`), and no node sends it to one that does not, so a mixed or upgrading cluster stays correct. The default stays `snat`.

### `kubectl f` and the chart

- **A setting change rolls the agents.** `kubectl f install --set ...` over a running f, and `helm upgrade` with changed values, now restart the agents when `f-cni-config` changes (the pod template carries `f.einheit.dev/config-hash`). Through 0.11 the change was applied and nothing read it until a `rollout restart`; on EKS that meant `--encryption wireguard` did nothing until then.
- **Version check.** `kubectl f` compares its own version with the agents' and says what to do when they differ; a subcommand the agents are too old for (`kubectl f flows` against 0.11.0) says which release it needs instead of failing in `kubectl exec`.
- **`explain` and `simulate` answer first:** a one-line headline -- `DROPPED by NetworkPolicy demo/web-from-frontend (ingress of demo/web): ...`, `ALLOWED both ways: ...`, or `DEPENDS on DNS: ...` where an FQDNPolicy would admit the destination only while the pod holds a DNS answer for it -- then each hook in one line, "sent by" and "delivered to" the pod. The packets, rule texts and what the answer rests on are `-v`. kubectl's own `command terminated with exit code 1` no longer prints before the answer; the exit status is still 1 for a drop.
- **`kubectl f status`** counts FirewallPolicies in force and refused and FQDNPolicies per node, and reports a setting in `f-cni-config` that the agents do not know (the agent logs a WARNING for each, where 0.11.0 ignored it silently). `kubectl get firewallpolicies` and `fqdnpolicies` show selectors, tests and age.
- **`kubectl f install`** says why it chose each setting, and refuses to overwrite an install Helm manages (it prints the `helm upgrade` that would change it; `--force` overrides). `kubectl f policy test` names the compiler image before pulling it. `kubectl f connectivity test` ends with what to do next.
- **EKS with WireGuard** no longer needs the nodes' source/destination check off ([eks.md § With WireGuard](eks.md#with-wireguard), verified with 0.11.0 on EKS 1.37).

### Documentation

A [quickstart on kind](quickstart-kind.md), from nothing to a NetworkPolicy, an FQDNPolicy and a FirewallPolicy, every command run as written against this release. [kubernetes.md](kubernetes.md) is now the user guide and [kubernetes-internals.md](kubernetes-internals.md) how it works, under the same headings; a [glossary](glossary.md). CI checks the docs' relative links and anchors.

## Fixes

- **NetworkPolicy bypass and same-node FirewallPolicy clients** ([above](#security-fix-a-flow-is-new-where-it-is-delivered)).
- **Half-closed connections were cut after 10 s of quiet.** Conntrack made every entry with a state bit that also meant "the opening side sent FIN", so one FIN from the other side made `fd` read the connection as closed and remove it after 10 s without traffic. A connection the server had half-closed (an HTTP server that answers and shuts its side, a client still uploading) that went quiet for longer lost its entry, and its next packets read invalid: on kind with 0.11.0, a client pod under a deny-all ingress policy stalled after 75 s of quiet, every ACK to it dropped. Each side's FIN now has its own bit; such a connection keeps the idle timeout. `einheit-f show conntrack` names entries `established`, `half-closed`, `closed` or `reset`, where 0.11.0 named many `invalid`.

## Upgrading from 0.11.0

- **`kubectl apply -f deploy/k8s/f-cni.yaml`** of this release, or `helm upgrade`. What changed in it comes with it (the new settings as optional keys, `f-cni-config` mounted into the agent, columns for `kubectl get` on the CRDs; the RBAC is unchanged): nothing to edit by hand. The DaemonSet rolls one node at a time and established connections carry on. Verified on kind, applying this release's manifest with release-built images over 0.11.0 as released, on a dual-stack WireGuard cluster twice and on a natively routed one: streams through a ClusterIP, to a pod's address, and through a NodePort from outside the cluster to a backend on the other node, in both families, lost no connection; the longest gap in any stream was its own period (0.1 s); every new connection opened during and after the roll was answered; the NetworkPolicy in force held throughout. See [docs/conformance.md](conformance.md).
- **Conntrack entries carry over.** The table outlives the upgrade, and the new layout reads 0.11.0's entries: their tracked bit is the same, and the old "other side's FIN" bit is ignored, which can only give an entry the idle timeout where 0.11.0 would have removed it after 10 s, never remove it sooner. Checked in each of those upgrades: a connection half-closed on 0.11.0 (listed `invalid` there) is listed `established` after the roll, and survives 75 s of quiet on 0.12.0, where on 0.11.0 the same connection stalls.
- **FirewallPolicies that read conntrack judge more.** A `@tc_egress(pods)` block that begins `allow if conntrack(pkt).state in [established, related]` now judges new connections from pods on the same node too, so `ssh-guard` bans a same-node client after four connections like any other. That is the fix; check a policy that, by accident, relied on same-node clients passing.
- **New settings** (`flow-records`, `flow-sample`, `flow-otlp-endpoint`, `nodeport-mode`) are off or at their 0.11.0 behaviour by default. A 0.11.0 agent ignores them silently: set them once every node runs 0.12.0, whose agents log a WARNING, and `kubectl f status` reports, a setting they do not know.

## Known limits

- **Cluster size:**
  - A change is translated alone, but a full pass is still the whole cluster, about half a second per 1,000 nodes: the first pass, every five minutes, and every pass while any FQDNPolicy exists in the cluster or for a change to the FirewallPolicies in force on the node.
  - The identity ConfigMap is one object: at about 30,000 label sets (about 10,000 nodes at that density) it reaches etcd's default request limit, after which a new label set gets no number and its pods stay isolated. Each change to it is sent whole to every agent.
  - Every agent receives every pod event in the cluster; what that costs the API server with thousands of real agents is estimated, not measured.
- **Flow records:** per node and in memory only (a restart of `fd` or the agent starts empty; the collector is where history lives); the rate is the node's, not a pod's; the kubelet's probes are connections too (`--no-node` hides them). No Hubble-grade export yet.
- **Direct server return:** IPv4, native routing, without encryption. No XDP NodePort acceleration: every NodePort packet is translated at the uplink's tc hooks.
- **WireGuard:**
  - On GKE both f and Cilium topped out at 1.5-1.6 Gb/s between two nodes, with one stream and with eight; the cause is not known. f's request/response latency with WireGuard was 13-19% higher than Cilium's.
  - Tested on kind's conformance suites, and on EKS with the Services suite; not yet on GKE's.
  - An ICMPv6 error about a NodePort flow sent on to another node is not translated, encrypted or not.
- **`rate_limit`:** an `exact` budget hit by one source on every CPU at once serialises those CPUs on its count (about 11 million packets a second for that source in total); use `precision=per_cpu` for a line-rate flood guard.
- **FirewallPolicy:** no GeoIP; no reading the agent's identities (select pods with the selectors); Tier 1 rules only; no `status` on the object; no admission webhook, so a refused version is reported after `kubectl apply`, not refused by it -- run `kubectl f policy test` in CI.
- **FQDNPolicy:** DNS over TCP, DoT and DoH are not seen; answers past the 8th in a response are not learned; a response that arrived before the policy taught nothing; `*.example.com` matches any depth below it, not `example.com` itself.
- **Stack headroom:** the widest dual-stack pod program uses exactly the kernel verifier's 512-byte stack; a test fails anything over it.
- **IPv6 underlay:** the tunnel runs over IPv4 only.
- **Fragments:** a later fragment that arrives before the first one passes untranslated, and is dropped by a policy that admits by port.
- **GKE:** kube-proxy cannot be turned off; Autopilot and Dataplane V2 clusters cannot replace their CNI.
- **EKS:** the control plane cannot reach pods outside the VPC (admission webhooks and aggregated APIs served from pods, and the API's proxy to a pod); without WireGuard the nodes' source/destination check must be off.
- **SCTP** is not supported.
- **Platforms:** tested on kind, GKE and EKS (GKE and EKS with 0.11.0). AKS has not been tried.

## Install

- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.12.0 -n kube-system`, or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md), [docs/kubernetes.md](kubernetes.md), [docs/gke.md](gke.md) and [docs/eks.md](eks.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.12.0#subdirectory=kubectl-f"`.
- **Package:** `sudo apt install ./f-firewall_0.12.0-1_amd64.deb` (Debian 13), then [docs/install.md](install.md).
- **Images:** `ghcr.io/einheitdev/f:0.12.0` and `ghcr.io/einheitdev/f-compiler:0.12.0`, or `kruskowski/f:0.12.0` and `kruskowski/f:0.12.0-compiler` on Docker Hub, for amd64 and arm64.
- **Checksums:** `SHA256SUMS`.
