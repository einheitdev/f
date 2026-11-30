# f 0.6.0

f is an eBPF/XDP firewall: a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`) and a web dashboard. **0.6.0 adds a Kubernetes CNI**: f can be a cluster's pod network, its NetworkPolicy engine and its Service load balancer, without kube-proxy.

## New in 0.6.0

### Kubernetes

- **f as the cluster CNI.** `f-cni` (a CNI 1.1 plugin) gives every pod a veth and an address from the node's podCIDR. `f-agent` watches Pods, Namespaces, NetworkPolicies, Services and EndpointSlices, and keeps fd's tables current. Install with `deploy/k8s/f-cni.yaml`; see [docs/kubernetes.md](kubernetes.md).
- **NetworkPolicy** for IPv4 L3/L4: pod and namespace selectors, ipBlock with except, ports and named ports, and default deny per direction.
- **Services without kube-proxy.** ClusterIP is translated in the datapath, and backend selection keeps existing flows when backends change. It also covers `sessionAffinity: ClientIP`, hairpin, and NodePort to the node's own backends.
- **Pod churn never recompiles.** A new pod, a relabel or a scaled Deployment is a table write that takes milliseconds. Only a change to the policy's selectors compiles.
- **Anti-spoofing per pod**, on by default: a pod can send only from its own address.
- **No outage on a clean `fd` restart** in CNI mode (`on_stop: keep`): pods stay policed throughout.

### The language and the daemon

- **Runtime-writable tables:** `table add|del|replace|batch` change a table that is declared `writable = true` while fd runs, with no reload. The change is written to disk first, so it survives reload, restart and reboot.
- **Identities:** `value = ident` tables, read with `ident(addr, table)` by longest prefix. A miss reads as identity 0, "world".
- **Exact-match tables** keyed by identity, port or address.
- **Endpoints zones and the tc target:** `@tc_ingress` / `@tc_egress` programs are attached per interface at runtime with `endpoint attach` and read the local identity as `pkt.endpoint`.
- **Delivery to local pods** by address lookup: `redirect to <endpoints zone>`.

## Upgrading from 0.5.0

- Policies written for 0.5.0 compile unchanged.
- `ident` is now a reserved word. Names such as `identity` still work.
- Compiled bundles still live in `/var/lib/f/compiled`. 0.6.0 is the last release that also reads the old `/usr/share/f/compiled`.

## Known limits

- **Services:**
  - ClusterIP traffic from the node itself or from hostNetwork pods still needs kube-proxy.
  - NodePort reaches only backends on the receiving node, so `externalTrafficPolicy: Cluster` behaves like `Local`.
  - No LoadBalancer or externalIPs.
- **Networking:** nodes must share one L2 (no encapsulation yet), and pod traffic leaving the cluster is not masqueraded.
- **Protocols:** IPv4 only for pods and Services. SCTP is not supported.
- **`rate_limit` budgets are per CPU:** a limit of N admits up to N × the number of receive CPUs. See [docs/fwl/07-rate-limiting.md](fwl/07-rate-limiting.md).

## Install

- **Package:** `sudo apt install ./f-firewall_0.6.0-1_amd64.deb` (Debian 13), then [docs/install.md](install.md).
- **Images:** `ghcr.io/einheitdev/f:0.6.0` (fd, CLI, dashboard) and `ghcr.io/einheitdev/f-compiler:0.6.0` (fwl, f-agent).
- **Checksums:** `SHA256SUMS`.
