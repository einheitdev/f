# f 0.8.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni` and `f-agent`. **0.8.0 adds dual-stack clusters, LoadBalancer Services and visibility, and passes the upstream NetworkPolicy and Services conformance suites without kube-proxy.**

## Conformance

Run with the upstream Kubernetes v1.37.0 sig-network e2e suites on kind, with f as the only CNI and no kube-proxy. The skip list, each skip's reason, and how to run it are in [docs/conformance.md](conformance.md).

| suite | passed | failed |
|---|---|---|
| NetworkPolicy | 46 | 0 |
| Services | 47 | 0 |
| DualStack | 21 | 1 |

The one DualStack failure is a 2000-byte UDP request to an IPv6 ClusterIP backed by a hostNetwork pod. It is most likely caused by IP fragments, which are not translated. 0.7.0 as released scored 33 passed and 11 failed on Services.

## New in 0.8.0

### Dual stack and IPv6

- **Pods get an IPv4 and an IPv6 address** on a dual-stack cluster with `routing: native`. IPv6 turns on by itself when a node has an IPv6 podCIDR; `ipv6: "0"` turns it off.
- **NetworkPolicy holds on IPv6 exactly as on IPv4,** including IPv6 ipBlocks. A pod that sends from another pod's IPv6 address is dropped.
- **IPv6 Services:** ClusterIP from pods, from the node and from hostNetwork pods, NodePort to backends on any node, affinity, hairpin and `internalTrafficPolicy: Local`.
- **IPv6 masquerade:** a pod's IPv6 traffic leaving the cluster goes out from the node's address. `masquerade6` follows `masquerade` unless it is set itself.

### Services

- **LoadBalancer Services and `externalIPs`,** in both families:
  - `externalTrafficPolicy` Cluster and Local, with Local keeping the client's address;
  - `loadBalancerSourceRanges`;
  - `ipMode: Proxy` left to the load balancer;
  - health-check node ports, answered as kube-proxy answers them;
  - in-cluster access to the LoadBalancer address.

  See [docs/loadbalancer.md](loadbalancer.md) for a cloud load balancer and for MetalLB.
- **Session affinity honours `timeoutSeconds`.**
- **`internalTrafficPolicy: Local`** reaches only this node's endpoints.
- **A Service with no endpoints refuses connections at once,** as kube-proxy does, instead of letting them time out.
- **Services and EndpointSlices labelled for another proxy are left alone.**

### Path MTU

ICMP errors about translated traffic now reach the pod, in both families and through masquerade and Services. This includes "fragmentation needed" and "packet too big", so path-MTU discovery works for pods.

### Visibility

- **Prometheus metrics** on every node, port 9890 (`metrics-port`):
  - fd's counters: reloads, connection tracking, NAT, Services, spoofing;
  - the agent's sync health;
  - policy drops by namespace and policy.

  The manifest carries the scrape annotations. Every metric is listed in [docs/observability.md](observability.md).
- **`f-agent drops`** lists recent NetworkPolicy drops with both pods and the policy named. It is off by default; turn it on with `drop-events: "on"`.

### Fixes

- **fd stopped accepting policy reloads on a dual-stack cluster** once a policy first gained address ranges of both families. A Services map's saved name had come to belong to a map of another size.
- **CI no longer downloads a build helper from GitHub on every configure,** which had failed releases' packaging twice.
- **A test no longer attaches XDP to the host's loopback** when it runs with privileges.

## Upgrading from 0.7.0

- **Policies written for 0.7.0 compile unchanged.** On an IPv4-only cluster without the new features, the compiled policy is byte-identical.
- **Session affinity:** Services with `sessionAffinity: ClientIP` now get Kubernetes' default 3-hour timeout. In 0.7.0 a client stayed on one backend for good.
- **Dual-stack clusters:** a pod gets its addresses when it is created, so pods that already exist get an IPv6 address once they are recreated. IPv6 masquerade is on wherever IPv4 masquerade is.
- **Every node now listens on port 9890** for metrics. Anything that can reach a node on that port can read the metrics, and, with drop events on, the recent drops with pod and policy names. Restrict the port if that matters on your network.
- **LoadBalancer and external addresses are only served** with `nodeports: "1"`, as NodePorts already were.

## Known limits

- **IPv6:**
  - The VXLAN tunnel (`routing: tunnel`) carries IPv4 only.
  - IPv6-only clusters are not supported: f-cni needs an IPv4 range on every node.
  - An IPv6 TCP connection to a Service with no endpoints is refused after about a second, not at once.
  - IPv4-mapped addresses on IPv6 sockets are not translated.
- **IP fragments** are not translated, in either family.
- **Two pods pinging the same outside address at the same moment:** the second is refused.
- **The tunnel is not encrypted.**
- **LoadBalancer:**
  - An ingress entry with only a hostname (AWS style) is not captured; that traffic uses the NodePort.
  - The node's own connections are not filtered by `loadBalancerSourceRanges`.
- **Session affinity** is per frontend, not per Service port: a client can get different backends through the ClusterIP and the NodePort.
- **`rate_limit` budgets are per CPU:** a limit of N admits up to N × the number of receive CPUs. See [docs/fwl/07-rate-limiting.md](fwl/07-rate-limiting.md).
- **SCTP** is not supported.
- **Platforms:** f has been tested on kind only, not yet on a managed Kubernetes service.

## Install

- **Package:** `sudo apt install ./f-firewall_0.8.0-1_amd64.deb` (Debian 13), then [docs/install.md](install.md).
- **Kubernetes:** `deploy/k8s/f-cni.yaml`; see [docs/kubernetes.md](kubernetes.md).
- **Images:** `ghcr.io/einheitdev/f:0.8.0` and `ghcr.io/einheitdev/f-compiler:0.8.0`, for amd64 and arm64.
- **Checksums:** `SHA256SUMS`.
