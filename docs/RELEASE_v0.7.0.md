# f 0.7.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni` and `f-agent`. **0.7.0 makes the CNI usable on ordinary clusters.** Pods can reach the internet, nodes need not share an L2 network, and the cluster runs without kube-proxy.

## New in 0.7.0

### Kubernetes

- **Pods reach the outside.** Traffic from a pod to anything outside the cluster leaves from the node's address (masquerade) and replies come back. It is on by default; `masquerade: "0"` turns it off where pod networks are routed. Egress NetworkPolicy is still judged on the pod's own address.
- **Nodes on different networks.** `routing: tunnel` carries pod traffic between nodes over VXLAN. The sender's identity travels in the packet, so the receiving node's policy does not depend on its own view of remote pods. The pod MTU leaves room for the tunnel. `routing: native` is unchanged.
- **Cluster-wide identities.** Identities are numbered once for the whole cluster, in the `kube-system/f-identities` ConfigMap, in both routing modes.
- **No kube-proxy at all.** ClusterIP Services now also work from the node itself and from hostNetwork pods, through socket-level load balancing that picks the same backend as the per-packet path. Kubelet probes and f-agent use ClusterIPs too.
- **NodePort to any backend.** With `externalTrafficPolicy: Cluster` (the default), a NodePort reaches backends on other nodes. `Local` keeps the client's address and serves only the node's own backends.

### Fixes

- A CLI-plugin test could cut off a long reply under load and fail CI about one time in 300. The flaw was in the test's server, not in f.

## Upgrading from 0.6.0

- **Identities are renumbered once,** because they are now cluster-wide. Every pod's number changes, applied as table writes with no recompile.
- **Bundles are no longer read from `/usr/share/f/compiled`.** 0.6.0 was the last release that booted from there. A box whose only bundles are still there now refuses to start and logs the `mv` command that fixes it.
- **Policies written for 0.6.0 compile unchanged.**

## Known limits

- IPv4 only, for pods, Services, masquerade and the tunnel. SCTP is not supported.
- No LoadBalancer Services or externalIPs.
- **Masquerade gaps:**
  - IP fragments are not translated.
  - ICMP errors for a masqueraded flow stop at the node, so path-MTU discovery fails for pods.
  - Two pods pinging the same outside address at once: the second is refused.
- The tunnel is not encrypted. A host that can spoof a node's address can inject traffic, as with unencrypted VXLAN elsewhere.
- **`rate_limit` budgets are per CPU:** a limit of N admits up to N × the number of receive CPUs. See [docs/fwl/07-rate-limiting.md](fwl/07-rate-limiting.md).
- The upstream Kubernetes NetworkPolicy and Service conformance suites have not been run.

## Install

- **Package:** `sudo apt install ./f-firewall_0.7.0-1_amd64.deb` (Debian 13), then [docs/install.md](install.md).
- **Kubernetes:** `deploy/k8s/f-cni.yaml`; see [docs/kubernetes.md](kubernetes.md).
- **Images:** `ghcr.io/einheitdev/f:0.7.0` and `ghcr.io/einheitdev/f-compiler:0.7.0`.
- **Checksums:** `SHA256SUMS`.
