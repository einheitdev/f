# f 0.10.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.10.0 brings FWL to the cluster as `FirewallPolicy` -- learned bans, rate limits per source and blocklists, each policy with its own tests that must pass before it is enforced -- encrypts the last unencrypted leg of WireGuard clusters, and keeps working past 2,047 nodes.**

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy, using images built exactly as this release's:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |

GKE and EKS were last run with 0.8.x (GKE: NetworkPolicy 45/0, Services 47/0; EKS: 46/0, 47/1) and not again for this release. Details and how to run each suite: [docs/conformance.md](conformance.md).

## New in 0.10.0

### FirewallPolicy: policy written in FWL

A new cluster-scoped resource, `FirewallPolicy` (`f.einheit.dev/v1alpha1`), carries an FWL program for the pods it selects (`podSelector`, `namespaceSelector`) and for the nodes' own uplinks (`nodeSelector`): what NetworkPolicy cannot say, such as a source banned for an hour after its fourth SSH connection in a second, a rate per source, or a blocklist kept as data (`spec.tables`, changed by table writes, never a compile). It only takes traffic away: NetworkPolicy and FQDNPolicy still decide what it lets through.

Each policy carries its own `.pkt` tests. Every node's agent runs them before the policy is enforced; **a version that fails its tests never reaches the datapath**, the version that last passed stays in force, and the agent says so (an ERROR line, a `FirewallPolicyRefused` Event, `f_agent_firewall_policies`, `/status` and `kubectl f status`). See [docs/kubernetes.md § FirewallPolicy](kubernetes.md#firewallpolicy-policy-written-in-fwl).

- **`kubectl f policy test FILE...`** runs the same check offline, for CI before `kubectl apply`: in this process where `f-agent` is installed beside it, else in this release's compiler image (`ghcr.io/einheitdev/f-compiler:0.10.0`) with docker or podman, with no network. Exit 0 when every policy passes, 1 when one is refused.
- **`f-agent simulate` and `kubectl f simulate`** answer what would happen to a described packet, and which policy would decide it, with FirewallPolicies proposed from local files (`--policy`) or left out (`--without`). See [docs/simulate.md](simulate.md).

### WireGuard: the NodePort reply is encrypted

With `encryption: wireguard`, the reply of a NodePort or LoadBalancer connection that one node sends on to a backend on another node now crosses between the nodes through WireGuard too. 0.9.0 sent it in the clear. The receiving node's `f_wg` hands the reply to its uplink for the reverse translation (FWL `endpoints wg { handoff = uplink }`, [FWL_V04_SPEC.md § Handoff](FWL_V04_SPEC.md#handoff----replies-that-arrive-on-an-l3-device)). A node publishes the annotation `f.einheit.dev/wireguard-handoff: on` once it can take such replies, and other nodes encrypt them only towards nodes that do, so a rolling upgrade loses no NodePort connection. See [docs/kubernetes.md § Encryption between nodes](kubernetes.md#encryption-between-nodes).

### Large clusters

Measured with one agent against up to 8,000 simulated nodes (240,000 pods) with kwok, on one workstation ([docs/performance.md § Cluster size](performance.md#cluster-size-one-agent-against-8000-nodes-kwok)):

- **Past 2,047 nodes.** The node table held two entries per node; at 2,048 nodes it was full and every node's agent stopped taking any change. The address and policy tables now allocate as they fill, with bounds sized for tens of thousands of nodes.
- **A pass costs linear time, not quadratic.** Selectors are matched only against their own namespace's identities: a pass at 5,000 nodes went from 3.2 s to 1.2 s of translation.
- **At rest the agent does nearly nothing.** The periodic pass is now a check when nothing has changed (0.04 of a core at 5,000 nodes, was 0.67); an informer event that changes nothing the agent reads causes no pass; and the identity ConfigMap is watched instead of every agent reading it on a timer.

### Measured against Cilium

f 0.9.0 against upstream Cilium 1.20.5 on GKE, two clusters measured at the same time: [docs/performance.md § f 0.9.0 against upstream Cilium](performance.md#f-090-against-upstream-cilium).

## Fixes

- **Past 2,047 nodes every node's agent stopped taking changes** (no new Service, NetworkPolicy or WireGuard peer anywhere), its node table full; see [Large clusters](#large-clusters).
- **`kubectl f connectivity test` failed on a freshly made cluster** with "no schedulable, Ready node" when run straight after `kubectl f status` passed: a node is Ready a moment before Kubernetes takes its `not-ready` taint away. It now waits for such a node, and says why when none can take its pods.
- **`kubectl f simulate` ignored a refused FirewallPolicy's history**: while a policy's current version was refused and the previous one in force, simulate said the policy was not in force at all and named the wrong policy for its drops. It now models the version each node enforces.
- **`f-agent explain` and `simulate` ran the uplink's hooks with no identity**, so a FirewallPolicy's uplink block never applied in their answers: they said SSH from outside was allowed while the node dropped it.
- **The documented host FirewallPolicy example left SSH over IPv6 open** on dual-stack nodes. The example now names each family.

## Upgrading from 0.9.0

- **`kubectl apply -f deploy/k8s/f-cni.yaml`** of this release, or `helm upgrade`. It adds:
  - the **FirewallPolicy CRD** (`firewallpolicies.f.einheit.dev`) and an RBAC rule letting the agent `get`, `list` and `watch` FirewallPolicies;
  - an RBAC rule letting the agent `list` and `watch` the ConfigMap `kube-system/f-identities` (by name). An agent of this release without it falls back to reading the map on a timer, as 0.9.0 did;
  - nothing new in the ConfigMap.

  The DaemonSet rolls one node at a time and established connections carry on. Verified on kind with release-built images on a dual-stack WireGuard cluster: streams through a ClusterIP, to a pod's address, and through a NodePort from outside the cluster to a backend on the other node, in both families, lost nothing; the longest gap in any of them was 0.11 s, and every new NodePort connection opened during the roll was answered.
- **The handoff annotation.** With `encryption: wireguard`, each node of this release publishes `f.einheit.dev/wireguard-handoff: on` on its Node once it can take NodePort replies through WireGuard. Until both ends of a NodePort flow run this release, its reply crosses in the clear as in 0.9.0 and is still answered.
- **Downgrading below 0.10.0** leaves that annotation on each node, and the older agent does not know it. Remove it, or the other nodes keep sending that node replies it cannot translate:

  ```
  kubectl annotate node --all f.einheit.dev/wireguard-handoff-
  ```

## Known limits

- **Cluster size:**
  - Every agent's pass is the whole cluster, about half a second per 1,000 nodes at 30 pods a node, so a change is in force in one to two passes: about 1 s at 2,000 nodes, 3 s at 5,000, 5-10 s at 8,000. While pods churn the agent runs passes back to back at up to one core. Translation is not yet incremental.
  - The identity ConfigMap is one object: at about 30,000 label sets (about 10,000 nodes at that density) it reaches etcd's default request limit, after which a new label set gets no number and its pods stay isolated. Each change to it is sent whole to every agent.
  - Every agent receives every pod event in the cluster; what that costs the API server with thousands of real agents is estimated, not measured.
- **WireGuard:**
  - On GKE both f and Cilium topped out at 1.5-1.6 Gb/s between two nodes, with one stream and with eight; the cause (the NIC's receive hashing of one UDP flow, or a per-flow limit of the network) is not known. f's request/response latency with WireGuard was 13-19% higher than Cilium's.
  - Tested on kind; not yet on GKE's conformance suites or on EKS. It does not remove EKS's source/destination-check requirement.
  - An ICMPv6 error about a NodePort flow sent on to another node is not translated, encrypted or not.
- **FirewallPolicy:** no GeoIP; no reading the agent's identities (select pods with the selectors); Tier 1 rules only; no `status` on the object; no admission webhook, so a refused version is reported after `kubectl apply`, not refused by it -- run `kubectl f policy test` in CI. Rate limits are per CPU.
- **FQDNPolicy:** DNS over TCP, DoT and DoH are not seen; answers past the 8th in a response are not learned; a response that arrived before the policy taught nothing; `*.example.com` matches any depth below it, not `example.com` itself.
- **Stack headroom:** the widest dual-stack pod program uses exactly the kernel verifier's 512-byte stack; a test fails anything over it.
- **IPv6 underlay:** the tunnel runs over IPv4 only.
- **Fragments:** a later fragment that arrives before the first one passes untranslated, and is dropped by a policy that admits by port.
- **GKE:** kube-proxy cannot be turned off; Autopilot and Dataplane V2 clusters cannot replace their CNI.
- **EKS:** the control plane cannot reach pods outside the VPC (admission webhooks and aggregated APIs served from pods, and the API's proxy to a pod); the nodes' source/destination check must be off.
- **`rate_limit` budgets are per CPU.** See [docs/fwl/07-rate-limiting.md](fwl/07-rate-limiting.md).
- **SCTP** is not supported.
- **Platforms:** tested on kind, GKE and EKS (GKE and EKS with 0.8.x). AKS has not been tried.

## Install

- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.10.0 -n kube-system`, or `deploy/k8s/f-cni.yaml`; see [docs/kubernetes.md](kubernetes.md), [docs/gke.md](gke.md) and [docs/eks.md](eks.md).
- **Package:** `sudo apt install ./f-firewall_0.10.0-1_amd64.deb` (Debian 13), then [docs/install.md](install.md).
- **Images:** `ghcr.io/einheitdev/f:0.10.0` and `ghcr.io/einheitdev/f-compiler:0.10.0`, or `kruskowski/f:0.10.0` and `kruskowski/f:0.10.0-compiler` on Docker Hub, for amd64 and arm64.
- **Checksums:** `SHA256SUMS`.
