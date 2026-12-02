# f 0.8.1

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni` and `f-agent`. **0.8.1 runs on Google Kubernetes Engine and translates IP fragments, which completes the upstream DualStack conformance suite.**

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy:

| suite | passed | failed |
|---|---|---|
| NetworkPolicy | 46 | 0 |
| Services | 47 | 0 |
| DualStack | 22 | 0 |

On GKE Standard 1.36.4, with f as the only CNI (GKE keeps kube-proxy; f translates Services before it sees the traffic):

| suite | passed | failed |
|---|---|---|
| NetworkPolicy | 45 | 0 |
| Services | 47 | 0 |
| LoadBalancer | 15 | 2 |

The two LoadBalancer failures measure dropped connections during a rolling update. They fail on GKE without f as well. The skip lists and how to run each suite are in [docs/conformance.md](conformance.md).

## New in 0.8.1

### GKE

f installs as the CNI of a GKE Standard cluster; [docs/gke.md](gke.md) walks through it step by step, including uninstalling. What made that work:

- **Pod MTU follows the node.** Pods take the MTU of the node's main interface instead of a fixed 1500. Google's network carries 1460.
- **`routes: "0"`** leaves routing between nodes to the network, as on a VPC-native cluster that already routes each node's pod range. A node route the kernel refuses is now logged once, with this setting named.
- **Pods wait for f.** A node-pool taint, `f.einheit.dev/agent-not-ready`, keeps pods off a node until f is ready there, and the agent then removes it. This needs a new permission: `patch` on nodes.
- **`proxy-healthz: "10256"`** answers the health check that cloud load balancers send to kube-proxy's port, for clusters where kube-proxy has been removed. It is off by default.

### IP fragments

Fragmented IPv4 and IPv6 packets are translated through Services (ClusterIP, NodePort, LoadBalancer and the replies) and masquerade. A large UDP datagram to a Service now arrives whole. Later fragments are matched to the first one's ports through a small table on each node.

### FWL examples

Two short examples of learned tables: `fwl/examples/tripwire.fw`, which bans any address that tries telnet, and `fwl/examples/trap_ban.fw`.

## Fixes

- **`externalTrafficPolicy: Local` NodePort from the node itself:** a node's own connection to its NodePort was refused when that node had no backend. It now reaches the Service's backends, as with kube-proxy.
- **The FWL interpreter forgot what `remember` learned** within a sequence of packets when the policy started with no table data. The compiled BPF was not affected.

## Upgrading from 0.8.0

- **Apply the new manifest:** it adds the `patch` permission on nodes and the new settings. Policies compile unchanged.
- **Pod MTU:** pods created after the upgrade take the node's MTU. On most networks that is still 1500. Existing pods keep theirs until they are recreated.
- **IPv4 Services and masquerade:** their compiled programs change, to handle fragments. Policies without either are byte-identical.

## Known limits

- **Fragments:**
  - NetworkPolicy rules with ports still drop later fragments, which carry no ports.
  - A later fragment that arrives before the first one passes untranslated, so its datagram is lost until the sender retries.
  - An IPv6 fragment header behind another extension header is not read.
  - The firewall's own NAT, outside Kubernetes, does not translate fragments.
- **GKE:**
  - kube-proxy cannot be turned off; removing it by hand works but GKE restores it on new nodes.
  - Autopilot and Dataplane V2 clusters cannot replace their CNI.
- **IPv6:**
  - The VXLAN tunnel (`routing: tunnel`) carries IPv4 only.
  - IPv6-only clusters are not supported.
- **The tunnel is not encrypted.**
- **LoadBalancer:** an ingress entry with only a hostname (AWS style) is not captured; that traffic uses the NodePort.
- **`rate_limit` budgets are per CPU.** See [docs/fwl/07-rate-limiting.md](fwl/07-rate-limiting.md).
- **SCTP** is not supported.
- **Platforms:** tested on kind and on GKE. EKS and AKS have not been tried.

## Install

- **Package:** `sudo apt install ./f-firewall_0.8.1-1_amd64.deb` (Debian 13), then [docs/install.md](install.md).
- **Kubernetes:** `deploy/k8s/f-cni.yaml`; see [docs/kubernetes.md](kubernetes.md), and [docs/gke.md](gke.md) on GKE.
- **Images:** `ghcr.io/einheitdev/f:0.8.1` and `ghcr.io/einheitdev/f-compiler:0.8.1`, for amd64 and arm64.
- **Checksums:** `SHA256SUMS`.
