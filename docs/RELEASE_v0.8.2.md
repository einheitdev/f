# f 0.8.2

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni` and `f-agent`. **0.8.2 runs on Amazon EKS and on IPv6-only clusters, carries IPv6 through the tunnel, and enforces thousands of NetworkPolicies and Services at no measurable cost.**

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |

On EKS 1.37, kube-proxy removed: NetworkPolicy 46/0, Services 47/1. The one failure reaches a pod through the API server's proxy, which EKS refuses for addresses outside the VPC. On GKE Standard 1.36, 0.8.1's results (NetworkPolicy 45/0, Services 47/0) were not rerun. The skip lists and how to run each suite are in [docs/conformance.md](conformance.md).

## New in 0.8.2

### Scale

- **NetworkPolicy is data, not code.** The agent writes NetworkPolicy into policy tables that `fd` fills, instead of compiling each pod's rules into its program. 0.8.1 refused to load a pod's program with 101 policies selecting it; 0.8.2's program is the same size with 20 or 1,000. On GKE, 21, 101 and 1,001 policies all measured within the run-to-run spread of none, and 1,001 were in force within about a second of `kubectl apply` finishing.
- **Stale policy is reported.** When the agent cannot put a new policy in force, the old one stays and the agent says so: metric `f_agent_policy_stale` and Events `NetworkPolicyStale` and `NetworkPolicyNotEnforced`.
- **Services are planned by change.** The agent replans only the Services that changed and sizes its tables from the cluster (`services-max` caps them; a Service that does not fit is counted in `f_agent_services_unprogrammed`). With 4,000 Services on GKE, a new Service answered in 0.32 s (0.8.1: 2.75 s) and a selector change took 0.15 s (1.92 s).

The measurements and what f does worse are in [docs/performance.md](performance.md#kubernetes-cni).

### Amazon EKS

f installs as the CNI of an EKS cluster: [docs/eks.md](eks.md). What made that work:

- **The `loopback` CNI plugin ships in the f image** and is installed on nodes that have none.
- **`pod-cidr-pool`** gives nodes a pod range when the cluster assigns none.
- **`api-host` may be a name**, resolved by the node's resolver.

### IPv6

- **`routing: tunnel` carries IPv6** inside the IPv4 VXLAN tunnel on dual-stack clusters.
- **IPv6-only clusters** are supported, with `routing: native`.
- **A pod can reach another node's NodePort through the tunnel.** Each agent translates the other nodes' NodePorts at the pod.

### Smaller

- **`metrics-address`** in the ConfigMap; `"node"` serves metrics on the node's own address.
- **A LoadBalancer ingress with only a hostname** (AWS style) is captured, through its NodePort, as kube-proxy does.
- **Fragments under port rules:** a tc rule with ports reads a later fragment with its first fragment's ports.
- **Containers on Docker Hub:** `kruskowski/f:0.8.2`, and the compiler as `kruskowski/f:0.8.2-compiler`.

## Fixes

- **A direct connection reusing a Service connection's 4-tuple** timed out until the Service flow expired. The direct flow now takes the tuple over, and reverse entries expire.
- **IPv6 ipBlock policies on dual-stack clusters were not enforced.** The kernel's verifier refused the pod's program for its stack size, and the agent kept the old policy. IPv6 table keys now live in a per-CPU slot instead of on the stack.
- **Every `/metrics` scrape returned HTTP 500** on development builds since the Services planning work: four gauges were missing from the catalogue. 0.8.1 is not affected.

## Upgrading from 0.8.1

- **Apply the new manifest.** Policies compile unchanged.
- **Established connections survive.** A node adopts the Service flows it holds; each picks up its new lifetime with its next packet.
- **NetworkPolicy changes are table writes** after the upgrade, not recompiles.

## Known limits

- **The tunnel is not encrypted.**
- **IPv6 underlay:** the tunnel runs over IPv4 only.
- **Stack headroom:** the widest dual-stack pod program uses exactly the verifier's 512-byte stack. Nothing ships over it, but the next addition to that program needs room made first.
- **Fragments:**
  - A later fragment that arrives before the first one passes untranslated, and under a policy that admits by port is dropped, so its datagram is lost until the sender retries.
  - An IPv6 fragment header behind another extension header is not read.
  - The firewall's own NAT, outside Kubernetes, does not translate fragments.
- **GKE:** kube-proxy cannot be turned off; Autopilot and Dataplane V2 clusters cannot replace their CNI.
- **EKS:** the control plane cannot reach pod addresses outside the VPC (admission webhooks and aggregated APIs served from pods, such as `metrics-server`, and the API's proxy to a pod); the nodes' source/destination check must be off.
- **`rate_limit` budgets are per CPU.** See [docs/fwl/07-rate-limiting.md](fwl/07-rate-limiting.md).
- **SCTP** is not supported.
- **Platforms:** tested on kind, GKE and EKS. AKS has not been tried.

## Install

- **Package:** `sudo apt install ./f-firewall_0.8.2-1_amd64.deb` (Debian 13), then [docs/install.md](install.md).
- **Kubernetes:** `deploy/k8s/f-cni.yaml`; see [docs/kubernetes.md](kubernetes.md), [docs/gke.md](gke.md) and [docs/eks.md](eks.md).
- **Images:** `ghcr.io/einheitdev/f:0.8.2` and `ghcr.io/einheitdev/f-compiler:0.8.2`, or `kruskowski/f:0.8.2` and `kruskowski/f:0.8.2-compiler` on Docker Hub, for amd64 and arm64.
- **Checksums:** `SHA256SUMS`.
