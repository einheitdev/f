# f 0.9.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.9.0 installs in one command, encrypts traffic between nodes with WireGuard, allows egress to DNS names without a proxy, and explains why a packet was dropped.**

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy, using images built exactly as this release's:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |

GKE and EKS were last run with 0.8.x (GKE: NetworkPolicy 45/0, Services 47/0; EKS: 46/0, 47/1). Details and how to run each suite: [docs/conformance.md](conformance.md).

## New in 0.9.0

### Install and operate

- **`kubectl f`**, a kubectl plugin (`pip install ./kubectl-f`, also in the `.deb` and the compiler image):
  - `kubectl f install --platform kind|gke|eks [--encryption wireguard]` applies f and waits for it. It never creates cloud resources; on GKE and EKS it checks the cluster and prints the exact commands for what it cannot do (removing the VPC CNI or kube-proxy, the source/destination check, node-pool taints).
  - `kubectl f status`: per node, whether f is healthy, the policy in force and any that is not, Services left out, WireGuard peers, versions. Exits non-zero when something is wrong.
  - `kubectl f connectivity test`: a short test set in a temporary namespace (pod to pod on one node and across nodes, ClusterIP, NodePort, a NetworkPolicy deny and allow, DNS, IPv6 on dual-stack clusters, encryption when on), then cleans up. `--conformance` runs the upstream suites against your cluster.
  - `kubectl f explain`: why a packet would be allowed or dropped, from the node that decides it.
- **Helm chart:** `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.9.0 -n kube-system`. Every ConfigMap setting is a value; a test holds the chart to `deploy/k8s/f-cni.yaml` object for object.
- **`/status`** beside `/metrics` on each agent, and `f-agent status`: one JSON document with what the agent knows and its problems.

### Encryption between nodes

`encryption: wireguard` puts traffic between pods on different nodes through kernel WireGuard. Each agent makes a key, publishes it on its Node, and peers with every other node for its pod ranges. A packet arriving through WireGuard came from the node whose key decrypted it, so a forged pod source from the wire is dropped. See [docs/kubernetes.md § Encryption between nodes](kubernetes.md#encryption-between-nodes).

### Egress to DNS names

A new resource, `FQDNPolicy` (`f.einheit.dev/v1alpha1`), allows the pods it selects to reach the addresses DNS gave them for listed names (`api.example.com`, `*.example.com`), for as long as the answer's TTL. The pod's own datapath reads the DNS answers it receives from the cluster's DNS servers, so there is no DNS proxy and nothing to lose when the agent restarts. It combines with NetworkPolicy as an egress policy whose peers are names. In FWL this is `observe dns_responses into <table>`. See [docs/kubernetes.md § Egress to DNS names](kubernetes.md#egress-to-dns-names-fqdnpolicy).

### Why was it dropped

Drop records now carry which policy decided them, and `f-agent explain` (or `kubectl f explain`) answers what would happen to a described packet, through the same interpreter that the compiler's tests hold to agree with the BPF.

## Fixes

- **Restarting or upgrading f cut connections through Services.** Every recreation of an f pod (an upgrade, `rollout restart`, a drain) booted the node's datapath on empty tables for about a second, so a TCP connection through a ClusterIP to a pod on that node died. Present in 0.8.2 and earlier. Connections now carry on through a restart and through the upgrade from 0.8.2.
- **Uninstall left routes, devices and the CNI configuration behind** when the agent's loop ran while the pre-stop hook was removing them.
- **`fwl compile -o <directory>`** printed a Python traceback instead of an error.

## Upgrading from 0.8.2

- **`kubectl apply -f deploy/k8s/f-cni.yaml`** of this release, or `helm upgrade`. It adds the FQDNPolicy CRD, an RBAC rule for it, and a `wireguard` init container (it does nothing unless encryption is on). The DaemonSet rolls one node at a time; established connections carry on (verified on kind with streams through a ClusterIP and to a pod, longest gap 2 s).
- **Encryption** is off unless you set `encryption: wireguard`. Turning it on or off interrupts traffic between nodes that have and have not yet switched; do it in a quiet moment.

## Known limits

- **WireGuard:**
  - The reply of a NodePort connection forwarded to a backend on another node leaves that node unencrypted. Requests and all pod-to-pod traffic are encrypted.
  - Tested on kind; not yet on GKE or EKS. It does not remove EKS's source/destination-check requirement.
- **FQDNPolicy:** DNS over TCP, DoT and DoH are not seen; answers past the 8th in a response are not learned; a response that arrived before the policy taught nothing, so pods must ask again; `*.example.com` matches any depth below it, not `example.com` itself.
- **Stack headroom:** the widest dual-stack pod program uses exactly the kernel verifier's 512-byte stack; a test fails anything over it.
- **IPv6 underlay:** the tunnel runs over IPv4 only.
- **Fragments:** a later fragment that arrives before the first one passes untranslated, and is dropped by a policy that admits by port.
- **GKE:** kube-proxy cannot be turned off; Autopilot and Dataplane V2 clusters cannot replace their CNI.
- **EKS:** the control plane cannot reach pods outside the VPC (admission webhooks and aggregated APIs served from pods, and the API's proxy to a pod); the nodes' source/destination check must be off.
- **`rate_limit` budgets are per CPU.** See [docs/fwl/07-rate-limiting.md](fwl/07-rate-limiting.md).
- **SCTP** is not supported.
- **Platforms:** tested on kind, GKE and EKS. AKS has not been tried.

## Install

- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or the Helm chart above, or `deploy/k8s/f-cni.yaml`; see [docs/kubernetes.md](kubernetes.md), [docs/gke.md](gke.md) and [docs/eks.md](eks.md).
- **Package:** `sudo apt install ./f-firewall_0.9.0-1_amd64.deb` (Debian 13), then [docs/install.md](install.md).
- **Images:** `ghcr.io/einheitdev/f:0.9.0` and `ghcr.io/einheitdev/f-compiler:0.9.0`, or `kruskowski/f:0.9.0` and `kruskowski/f:0.9.0-compiler` on Docker Hub, for amd64 and arm64.
- **Checksums:** `SHA256SUMS`.
