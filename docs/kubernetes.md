# f as a Kubernetes CNI

f can be a cluster's only CNI. It gives pods their network, enforces NetworkPolicy, and translates Services itself, so kube-proxy is optional. It adds two resources of its own: [FQDNPolicy](#egress-to-dns-names-fqdnpolicy) for egress to DNS names, and [FirewallPolicy](#firewallpolicy-policy-written-in-fwl) for policy written in [FWL](glossary.md#fwl) with its own tests.

This page is the user guide: install, settings, operating, limits. New to f? Start with the [quickstart on kind](quickstart-kind.md), which takes about five minutes. How it works inside, and the evidence for it, is in [kubernetes-internals.md](kubernetes-internals.md), under the same headings. Unfamiliar words are in the [glossary](glossary.md).

**Status.** Verified on kind (two nodes, with and without kube-proxy, natively routed and through a tunnel, IPv4, dual stack and IPv6-only), on Google Kubernetes Engine Standard ([gke.md](gke.md)) and on Amazon EKS ([eks.md](eks.md)). The upstream conformance suites pass; see [Verified](#verified). Read [Not done yet](#not-done-yet) before you put it anywhere that matters.

This page describes 0.18.3, the latest release. What is new in 0.18 is marked *since 0.18*, what came with 0.17 *since 0.17*.

## What runs where

| piece | where | what it does |
|---|---|---|
| [`f-cni`](glossary.md#f-cni) | `/opt/cni/bin` on every node | runs once per new pod: gives it a veth, an address from the node's pod range, and routes |
| [`fd`](glossary.md#fd) | the `f` DaemonSet, container `fd` | the datapath: loads the compiled policy into the kernel and attaches it to every pod's veth |
| [`f-agent`](glossary.md#f-agent) | the `f` DaemonSet, container `agent` | watches the cluster, turns NetworkPolicies, Services and f's own resources into table entries and, when needed, a new policy; serves metrics, `explain` and `simulate` |
| [`kubectl f`](glossary.md#kubectl-f) | your machine | install, status, connectivity test, explain, simulate, policy test |

Everything is in the namespace `kube-system`. The settings are the ConfigMap `f-cni-config` ([Settings](#settings-f-cni-config)). The agent runs in the [compiler image](glossary.md#f-compiler) because it compiles; `fd`'s image has no compiler.

## Installing

What the cluster needs:

- Linux 6.6 or later on the nodes, with cgroup v2. f attaches with [tcx](glossary.md#tcx-and-clsact), and falls back to clsact where tcx is missing.
- No other CNI. Create the cluster without one, or remove the old one first ([Switching CNIs](#switching-cnis)).
- A pod range per node: a controller manager that allocates node pod CIDRs (the default for kind and for kubeadm with a pod subnet), or `pod-cidr-pool` ([eks.md § Pod ranges](eks.md#pod-ranges)).
- Between the nodes, one of: one L2 network (the default, `routing: native`); UDP 8472 between the nodes' addresses (`routing: tunnel`); or UDP 51871 and the wireguard module (`encryption: wireguard`). See [Routing between nodes](#routing-between-nodes).
- kube-proxy is optional. See [Without kube-proxy](#without-kube-proxy).

### In one command

`kubectl f` is a kubectl plugin written in Python. Install it with [pipx](https://pipx.pypa.io/), pinned to the release you are installing. pipx gives it a virtual environment of its own, which is what Debian, Ubuntu and other distributions that mark their Python as externally managed (PEP 668) need: plain `pip install` there fails with `externally-managed-environment`.

```
$ pipx install \
    "git+https://github.com/einheitdev/f@v0.18.3#subdirectory=kubectl-f"
$ kubectl f --version
kubectl-f 0.18.3
```

pipx puts `kubectl-f` in `~/.local/bin`. That directory must be on your `PATH`, or `kubectl` cannot find the plugin (`pipx ensurepath` adds it). `kubectl f --version` should name the release you want: `kubectl f install` installs the images of its own version. Pin the tag. An unpinned install takes master, which is not a release: its plugin may expect features the released images do not have.

Without pipx, a virtual environment works the same way:

```
$ python3 -m venv ~/.venvs/kubectl-f
$ ~/.venvs/kubectl-f/bin/pip install \
    "git+https://github.com/einheitdev/f@v0.18.3#subdirectory=kubectl-f"
$ ln -s ~/.venvs/kubectl-f/bin/kubectl-f ~/.local/bin/
```

`kubectl f` needs Python 3.11 or later and `kubectl`, through which it does everything, so your kubeconfig's credential plugin works unchanged. The compiler image also carries it, as `kubectl-f`.

Then, on a cluster with no CNI:

```
$ kubectl f install --platform kind          # or gke, eks
$ kubectl f status
$ kubectl f connectivity test
```

`kubectl f install` reads the cluster, decides the settings for the platform, applies the manifest of its release with them, and waits until every node runs f, its taint is gone and CoreDNS answers. It prints the settings it chose. It refuses a cluster that still runs another CNI. It creates and changes nothing in the cloud: steps only the cloud can take (a node-pool taint, the EKS source/destination check, removing an add-on) are printed with your cluster's names filled in.

| option | what it does |
|---|---|
| `--platform kind\|gke\|eks` | the platform; decides the defaults ([kind](quickstart-kind.md), [gke.md](gke.md), [eks.md](eks.md)) |
| `--encryption wireguard` | [encryption between nodes](#encryption-between-nodes) |
| `--l7` | f-l7 beside fd on every node, which reads the name a TLS or HTTP connection says: what an FQDNPolicy's [`tls`](#names-in-tls) and a FirewallPolicy's [drops by name](#dropping-by-name-tls-sni-and-http-host) need (*since 0.18*); Helm's `l7.enabled` |
| `--l7-workers 1-4` | f-l7's worker threads, with `--l7` (*since 0.19*): what decides held connections, so a node's ceiling on new held connections a second, some ten thousand a worker. The default is one for each CPU f-l7 may run on, at most four; Helm's `l7.workers` |
| `--set KEY=VALUE` | any [`f-cni-config` key](#settings-f-cni-config); repeatable |
| `--image`, `--compiler-image` | other images (on kind, `kind load docker-image` them first) |
| `--dry-run` | print the objects, the cloud's steps and the equivalent `helm` command; change nothing |
| `--no-wait`, `--timeout` | do not wait; or wait longer than 600 s |

`kubectl f status` shows, node by node, whether the node is Ready, its f pod, the agent's version, whether the NetworkPolicies are in force, Services the tables could not hold, and WireGuard peers. It exits non-zero when anything is wrong. `kubectl f status --wait` (*since 0.13*) first waits until every node has put in force every NetworkPolicy, FQDNPolicy and FirewallPolicy the API holds now: what a script runs between `kubectl apply` of a policy and a test of it.

`kubectl f connectivity test` deploys a test set into a namespace of its own and removes it afterwards: pod to pod on one node and across, a ClusterIP, the Service's DNS name, a NodePort, a NetworkPolicy that denies one client and admits another, IPv6 on a dual-stack cluster, and with WireGuard the bytes counted on the peer. One PASS, FAIL or SKIP line each; the [quickstart](quickstart-kind.md#3-check-it) shows a full run. `--conformance` then runs the upstream NetworkPolicy and Services suites against your cluster, as [conformance.md](conformance.md) publishes them (an hour or more).

### With Helm

The chart renders the same objects as the manifest (a test holds the two to each other) and takes every `f-cni-config` key under `config:` ([values.yaml](../deploy/helm/f/values.yaml)):

```
$ helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.3 \
    --namespace kube-system --set-string config.routing=tunnel
```

The chart installs into `kube-system` only. `kubectl f install --platform gke --dry-run` prints the `helm` command for a platform, also on a cluster Helm already installed f on.

Keep the values in a file in git and install with `-f values.yaml`. Besides `config:`, the chart takes what a platform team sets on any DaemonSet (*since 0.15*): `imagePullSecrets`, `image.digest` and `compilerImage.digest` (a private mirror, images by digest), `podAnnotations`, `podLabels`, `affinity`, `nodeSelector`, `tolerations`, `priorityClassName`, `updateStrategy` (to roll more than one node at a time), `serviceAccount.annotations`, `resources` per container (`fd`, `agent`, `init`), and `extraEnv`, `extraArgs`, `extraVolumes`, `extraVolumeMounts`; and `monitoring:` for a PodMonitor or ServiceMonitor, the PrometheusRule and the Grafana dashboard ([observability.md § Dashboards and alerts](observability.md#dashboards-and-alerts)). [values.yaml](../deploy/helm/f/values.yaml) documents each.

**Resources.** The defaults are requests only: 100m CPU each, 64 MiB for `fd` and 128 MiB for the agent. At rest on a small kind cluster the agent used about 22 MiB and `fd` about 17 MiB; both grow with the cluster ([performance.md § Cluster size](performance.md#cluster-size-one-agent-against-8000-nodes-kwok): with simulated nodes, the agent's RSS at rest 47 MiB at 100 nodes, 531 MiB at 3,000 and 1,353 MiB at 8,000; `fd`'s working set, which includes the BPF maps charged to it, 96, 398 and 892 MiB) and `fd`'s with the Services tables (up to 540 MiB of kernel memory at the default `services-max`; [kubernetes-internals.md § Services](kubernetes-internals.md#services), "How many"). The agent also runs the compiler when the node's policy text changes; its peak during a compile has not been measured yet. So set no memory limit on `fd`, and on the agent only a generous one you have watched it stay under: an agent killed for memory restarts, and its node keeps the policy it had meanwhile, but no change reaches the node while it is down.

**Without kube-proxy**, as on the [quickstart's kind cluster](quickstart-kind.md#1-make-the-cluster), set `config.api-host` and `config.api-port` to the API server's own address ([Without kube-proxy](#without-kube-proxy)). Without them f never comes up: each node's agent asks the `kubernetes` Service, which nothing translates before f runs, and its pod stays not Ready. `kubectl f install` sets them for you; with Helm, read the address from the `kubernetes` EndpointSlice:

```
$ API=$(kubectl get endpointslices -n default \
    -l kubernetes.io/service-name=kubernetes \
    -o jsonpath='{.items[0].endpoints[0].addresses[0]}')
$ helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.3 \
    --namespace kube-system --set-string config.api-host=$API \
    --set-string config.api-port=6443 --set-string config.nodeports=1
```

`6443` is the API server's port on kind and kubeadm; `nodeports=1` is what `kubectl f install --platform kind` sets too.

**Knowing it worked.** `helm install --wait` (and `upgrade --wait`, `rollback --wait`) does not wait for every node: Helm counts a DaemonSet ready once all but its `maxUnavailable` pods are, and f's is 1, so it rolls one node at a time and keeps the rest serving. On a two-node cluster Helm then says `deployed` with one node's f crashlooping. Argo CD and Flux judge a DaemonSet by its rollout status and wait for every pod. After `helm`, in a pipeline too, wait for f itself:

```
$ kubectl -n kube-system rollout status ds/f --timeout=10m
$ kubectl f status --wait
```

`rollout status` returns once every node's f pod is updated and Ready, and fails at its timeout otherwise; `kubectl f status --wait` returns once every node's agent enforces the cluster's policies, and exits 1 naming what is wrong. `--atomic` (Helm 4: `--rollback-on-failure`) rolls back only what `--wait` notices.

**A bad value.** *Since 0.15* the chart's `values.schema.json` refuses a value it does not have (`image.tg`, `config.rotes`, `monitoring.serviceMonitor.enable`), and the chart refuses a value the agent would refuse, naming the key, before anything rolls: `helm upgrade ... --set-string config.routing=tunel` fails with `config.routing: "tunel" is not native or tunnel` ([Settings](#settings-f-cni-config)). And it renders every key of `f-cni-config`, `""` for the default, so fixing a value means fixing the values file and upgrading again, after a failed upgrade too. Through 0.14 the chart wrote only the keys set, and a key that only a failed upgrade had set stayed in the ConfigMap through the next upgrade and through `helm rollback`, because Helm's three-way merge leaves alone a key neither release names. With a 0.14 chart, remove it by hand (`kubectl -n kube-system edit configmap f-cni-config`, then `kubectl -n kube-system rollout restart ds/f`); `kubectl f status` says when `f-cni-config` is not what the f pods were started with.

### From the manifest

`deploy/k8s/f-cni.yaml` is the DaemonSet, its RBAC, the CRDs and the settings. Its header comments are the long form of each setting.

```
$ kubectl apply -f \
    https://raw.githubusercontent.com/einheitdev/f/v0.18.3/deploy/k8s/f-cni.yaml
```

Edit `f-cni-config` in it first if your platform needs settings: `kubectl f install --platform <p> --dry-run` prints what it would set.

### Per platform

- **kind:** [quickstart-kind.md](quickstart-kind.md). The repo's [`deploy/kind/kind.yaml`](../deploy/kind/kind.yaml) makes a two-node cluster with no CNI and no kube-proxy.
- **Google Kubernetes Engine** (Standard): [gke.md](gke.md). A node-pool taint, the plugin in `/home/kubernetes/bin`, `routes: "0"`, and kube-proxy left as GKE installs it.
- **Amazon EKS:** [eks.md](eks.md). No VPC CNI, a node-group taint, the nodes' source/destination check off, `routing: tunnel`, `pod-cidr-pool`, and the kube-proxy add-on removed.
- **kubeadm and others:** create the cluster with a pod subnet and no CNI (kubeadm: `--pod-network-cidr`; without kube-proxy, `--skip-phases=addon/kube-proxy`), then use `--platform kind`'s settings as a start: `nodeports: "1"`, and without kube-proxy `api-host` and `api-port`. Not yet verified as its own platform.

## Settings: f-cni-config

The ConfigMap `kube-system/f-cni-config` holds f's settings, one key each. Every value is a string. A key that is not set, or set to `""`, takes its default. *Since 0.15* every value is checked against what its key may hold, by the agent when it starts, by `kubectl f install` and `kubectl f status`, and by the Helm chart: a typo (`routing: tunel`, `mtu: 1500b`, `nodeports: "on"`) is refused with the key's name and what it may hold, and never taken as the default. An agent refused its settings does not start, and keeps new pods off its node (below); the nodes not yet rolled keep running.

| key | default | what it does |
|---|---|---|
| `api-host`, `api-port` | none | the API server's address and port, for a new node's agent in a cluster without kube-proxy ([Without kube-proxy](#without-kube-proxy)) |
| `routing` | `native` | how pods reach other nodes' pods: `native` (routed as they are) or `tunnel` (VXLAN, UDP 8472) |
| `routes` | on | `"0"`: add no route per node, where the network routes the pod ranges itself (GKE) |
| `encryption` | off | `wireguard`: pods' traffic between nodes through WireGuard |
| `wireguard-port` | `51871` | WireGuard's UDP port |
| `mtu` | the uplink's | the pods' MTU; by default the [uplink](glossary.md#uplink)'s, less 50 with the tunnel, less 60 with WireGuard (80 over IPv6) |
| `ipv6` | on | `"0"`: IPv4 only for pods on a dual-stack cluster |
| `masquerade` | on | `"0"`: pods' traffic out of the cluster keeps the pod's address |
| `masquerade6` | follows `masquerade` | `"0"` or `"1"`: IPv6 masquerade on its own |
| `cluster-cidrs` | none | ranges beyond the nodes' pod ranges and addresses that are inside the cluster and never masqueraded (comma-separated) |
| `nodeports` | off | `"1"`: NodePorts, LoadBalancer addresses and externalIPs on each node's uplink. `kubectl f install` sets it on every platform |
| `nodeport-mode` | `snat` | *since 0.12.* `dsr`: [direct server return](#direct-server-return-for-nodeports) |
| `nodeport-acceleration` | off | *since 0.15.* `xdp`: [NodePorts sent on at XDP](#xdp-nodeport-acceleration) |
| `socket-lb` | on | `"0"`: do not translate Services for the node's own processes ([Services](#services)) |
| `services-max` | `65536` | the most Service frontends of one family a node translates |
| `proxy-healthz` | off | a port to answer kube-proxy's `/healthz` on without kube-proxy (GKE's load balancer asks 10256) |
| `pod-cidr-pool` | off | a range to give nodes without a pod range their own from (EKS) |
| `pod-cidr-size` | `24` | the prefix length of each node's range from the pool |
| `dns-service` | `kube-system/kube-dns` | the Service whose backends answer pods' DNS ([FQDNPolicy](#egress-to-dns-names-fqdnpolicy)) |
| `dns-upstream` | none | further resolvers whose answers FQDNPolicy believes (comma-separated addresses or prefixes) |
| `fqdn-ttl-min`, `fqdn-ttl-max` | `60`, `86400` | the least and most seconds a DNS answer allows its address |
| `metrics-port` | `9890` | the agent's `/metrics` and `/status` port; `"0"` turns them off |
| `metrics-address` | every address | the address the agent binds: `node` (the node's own), `127.0.0.1` or an address |
| `drop-events` | off | `on` or a rate per second: record NetworkPolicy drops for `f-agent drops` ([observability.md](observability.md#seeing-drops-why-was-this-dropped)) |
| `flow-records` | off | *since 0.12.* `on` or a rate per second: record the connections pods open, for `kubectl f flows` |
| `flow-sample` | `1` | *since 0.12.* record one connection in N |
| `flow-otlp-endpoint` | none | *since 0.12.* send flow records to an OpenTelemetry collector's OTLP/HTTP base URL |
| `log-level` | `info` | *since 0.15.* `trace`, `debug`, `info`, `warn` or `error`: the agent's and `fd`'s ([observability.md § Logs](observability.md#logs)) |

The key `fd.yaml` is `fd`'s own configuration. Leave it as the release ships it.

**Changing a setting.** The agents read `f-cni-config` only when they start. Run `kubectl f install` again with `--set KEY=VALUE`, or `helm upgrade` with the new values: *since 0.12* both restart the agents themselves when the settings change (with 0.11.0's `kubectl f` or chart, follow with the `rollout restart` below). If you edit the ConfigMap by hand, restart them yourself:

```
$ kubectl -n kube-system edit configmap f-cni-config
$ kubectl -n kube-system rollout restart ds/f
```

Pods keep their network through a restart ([Operating](#operating)). Settings that change the pods' MTU (`routing`, `encryption`, `mtu`) reach a pod only when it is recreated.

## Pods' network

Every pod gets an address from its node's pod range, and IPv6 too on a dual-stack cluster. Nothing is configured for that. The details are in [kubernetes-internals.md § A pod's network](kubernetes-internals.md#a-pods-network).

### Routing between nodes

| | `routing: native` (the default) | `routing: tunnel` |
|---|---|---|
| a pod's packet to another node's pod | routed as it is, via that node's address | wrapped in VXLAN (UDP 8472) between the two nodes' addresses |
| what the network between nodes must do | carry pod addresses: one L2, or routes (GKE) | carry the nodes' own addresses and UDP 8472: any cloud network does |
| pods' MTU | the uplink's | the uplink's less 50 |
| IPv6-only cluster | supported | not supported (the tunnel runs over IPv4) |

Switching is a settings change and a restart of the agents. Recreate the pods afterwards so they get the new MTU. More: [kubernetes-internals.md § Routing between nodes](kubernetes-internals.md#routing-between-nodes).

#### Reverse-path filtering

With `routing: tunnel` some of the node's IPv4 traffic comes back by another interface than it left by: the node's own connection to another node's pod (a hostNetwork pod's, kubelet's probe) leaves through `f_vxlan` and is answered over the uplink, and a pod's connection to another node's address arrives at that node over its uplink while the node routes the pod's address into `f_vxlan`. Strict reverse-path filtering (`net.ipv4.conf.<interface>.rp_filter = 1`) drops those packets, and the connection times out. So with the tunnel on, the agent makes the filtering loose (2) on the node's uplinks (the interfaces holding its IPv4 InternalIPs) and on `f_vxlan`, wherever it is strict in effect, as Cilium does for its tunnel. It logs each change with the old and the new value (`rp_filter: net.ipv4.conf.eth0.rp_filter 1 -> 2 (loose)`), checks again every pass (a node whose sysctls are applied again, as systemd-sysctl does after some package upgrades, is loosened again and says so again), and `f-agent status --json` shows `all`, each interface's own value and the one in effect under `rp_filter`.

- **What it changes.** Only the interfaces' own keys, never `net.ipv4.conf.all.rp_filter`: the kernel filters by the larger of `all` and the interface's own value, so an interface at 2 is loose whatever `all` is. An interface whose filtering is already loose or off in effect is left alone. Natively routed, or with `encryption: wireguard`, nothing is changed (WireGuard's device is set up by its init container, [kubernetes-internals.md § Encryption between nodes](kubernetes-internals.md#encryption-between-nodes)).
- **When f stops or is upgraded** the filtering stays loose: the tunnel stays up and carries the node's connections meanwhile. **When f is uninstalled** the agent's pre-stop hook puts back what each interface had before, written down in `/run/f/rp_filter.json` when it was changed, where the value is still the agent's 2 (one changed since is someone else's and stays). The record lives in `/run`, so after a reboot, which resets the sysctls too, the agent finds and records the node's own values again. Switching from `tunnel` to `native` leaves the filtering loose until f is uninstalled.
- **How.** The agent's container is not privileged, so its own `/proc/sys` is read-only; the DaemonSet mounts the node's `/proc/sys/net` into it at `/host/proc/sys/net`, writable, and the agent writes there ([security.md § Host paths](security.md#host-paths)). Where it cannot (a DaemonSet of your own without that mount), the agent logs an ERROR naming the interface and `kubectl f status` lists it as a problem of the node: set `rp_filter` to 2 on it yourself.
- **Seen on kind** (`tests/e2e/kind_l7.py` L9, 24/24 with the tunnel and natively routed): with `all`, `default` and `eth0` set to 1 on both nodes, every agent put `eth0` back to 2 within a pass, left `all` at 1, logged `1 -> 2`, and `/status` said `eth0` and `f_vxlan` loose in effect; the first node's own IPv4 connection to the server pod on the other node, through the tunnel, was answered, and so were the later steps' node-to-pod and pod-to-node checks, which until now needed the nodes' values given back by hand. Natively routed the agents left `eth0` at 1 and `/status` said no `rp_filter`. `tests/system/test_rp_filter.py` shows the kernel's side in namespaces: strict filtering drops both paths, the agent's code makes them answered, and its record puts strict back.
- **IPv6** has no reverse-path sysctl, and the kernel does not filter IPv6 by route. A firewall that does it in netfilter does: firewalld's `IPv6_rpfilter=yes` (its default on Fedora and RHEL) drops the same answers over IPv6 for a dual-stack cluster with the tunnel. Turn it off, or set it to `loose`, on such nodes.

### Encryption between nodes

`encryption: wireguard` (or `kubectl f install --encryption wireguard`) sends pods' traffic between nodes through kernel WireGuard: encrypted, and authenticated per node. It replaces both routing modes rather than adding to one. Each node makes its own key, keeps it on the node, and publishes the public half on its Node object; the other nodes pick it up within seconds.

- **The nodes need** the wireguard module (in every kernel since 5.6) and UDP 51871 (`wireguard-port`) between their addresses. On kind the nodes share your machine's kernel: run `sudo modprobe wireguard` first.
- **Encrypted:** pod to pod across nodes, IPv4 and IPv6, by address, ClusterIP or NodePort; a node's own traffic to another node's pod; a pod to another node's own address; a NodePort flow sent on to a backend on another node, both ways.
- **Not encrypted:** node to node (the kubelet to the API server, for example), as with Cilium's default; traffic leaving the cluster; pods on the same node, which never leaves the node.
- **MTU:** the uplink's less 60 (80 with an IPv6 endpoint). Recreate pods after turning it on.
- **Turn it on through `kubectl f install --encryption wireguard` or the chart's `config.encryption`,** not by editing `f-cni-config` alone: *since 0.15* they render the privileged `wireguard` init container that prepares the device only with encryption on ([security.md](security.md)). The manifest keeps it, so an edit of the manifest's ConfigMap works as before.
- **Turning it on or off:** between a node that has switched and one that has not, pods on the two cannot reach each other until both have. Do it when a short interruption between nodes is acceptable.
- **Rotating a node's key:** delete `/var/lib/f/wireguard/private.key` on the node and delete its f pod.
- **Seeing it:** `kubectl f status` (column WIREGUARD), `f_agent_wireguard_peers`, and `kubectl -n kube-system exec <f pod> -c agent -- wg show f_wg`.
- **Seen on kind** (`tests/e2e/kind_l7.py` L25, with WireGuard, through the tunnel or not): a NodePort Service for a pod on one node, asked from a container outside the cluster on both nodes' addresses, IPv4 and IPv6, is answered every time, before and with a FirewallPolicy whose blocks are on the WireGuard device's zone (L23's `host-tun`): through the other node the reply comes back through its `f_wg`, whose zone hands it to the uplink's reverse translation before its rules.

How it works, the [handoff](glossary.md#handoff) of NodePort replies, and why the receiver may trust a source address: [kubernetes-internals.md § Encryption between nodes](kubernetes-internals.md#encryption-between-nodes).

### IPv6 (dual stack and IPv6-only)

On a dual-stack cluster (kind's `ipFamily: dual`, kubeadm with a pod and a service subnet of each family) every pod gets an IPv6 address beside its IPv4 one, and f polices it the same way: NetworkPolicy allows exactly the same pairs over IPv6 as over IPv4. IPv6 Services, masquerade and NodePorts work too. Nothing is configured; `ipv6: "0"` turns it off.

IPv6-only clusters (kind's `ipFamily: ipv6`) work with `routing: native`. The tunnel does not: it runs over IPv4.

What IPv6 does not do yet, and the details: [kubernetes-internals.md § IPv6](kubernetes-internals.md#ipv6-dual-stack-and-ipv6-only).

### Leaving the cluster: masquerade

A pod's packet to an address outside the cluster leaves its node with the node's address, and the reply is given back to the pod. Traffic inside the cluster (pod to pod, pod to node, pod to the API server, and `cluster-cidrs`) keeps the pod's address, so NetworkPolicy still sees the pod. Path-MTU discovery works for a pod behind its node. Masqueraded flows use ports 61440-65535 on the node, which allows 4,096 concurrent flows from one node to one server address and port; a finished connection's port is free again within a minute, so a node sustains some 60 new connections a second to one server address and port.

`masquerade: "0"` turns it off, for a network that routes the pod ranges. Details: [kubernetes-internals.md § Leaving the cluster](kubernetes-internals.md#leaving-the-cluster-masquerade).

## Services

f translates Services itself: ClusterIP, NodePort, LoadBalancer addresses and externalIPs, with either `externalTrafficPolicy`, `internalTrafficPolicy: Local`, `loadBalancerSourceRanges`, the health-check node port, and `sessionAffinity: ClientIP` with its timeout. A pod's packet is translated at its own veth, before any policy reads it, so NetworkPolicy always judges the real backend. The node's own processes and hostNetwork pods are translated as they connect (`socket-lb`). NodePorts and LoadBalancer addresses need `nodeports: "1"`, which `kubectl f install` sets.

Scaling, a rollout or a new Service is a [table write](glossary.md#table), never a [compile](glossary.md#compile). A Service with no ready endpoint refuses connections, as under kube-proxy. A backend that leaves the Service (scaled away, not ready, terminating) gets no new connection, and a TCP connection already open to it keeps working until it ends, as under kube-proxy; a UDP flow to it is sent to another backend with its next datagram (*since 0.18*: before, an open connection to a backend that left was reset or, when it was the last one, hung).

**How many.** The tables grow with the cluster, up to `services-max` (65,536 frontends of each family by default; about 8 KB of kernel memory per IPv4 frontend and 20 KB per IPv6 one). A Service past it is left out whole, and said: a Warning Event `NotTranslated` on the Service, the metric `f_agent_services_unprogrammed`, and `kubectl f status`. Nothing that fits is ever displaced by a Service that came later.

LoadBalancers get their addresses from f itself (a `LoadBalancerPool`, announced by ARP and neighbour discovery from one node, so bare metal needs no MetalLB), from a cloud's controller, or from MetalLB: [loadbalancer.md](loadbalancer.md). An Ingress controller or a Gateway is a proxy behind such a Service: [ingress.md](ingress.md). How each kind of Service is translated: [kubernetes-internals.md § Services](kubernetes-internals.md#services).

### Without kube-proxy

f needs no kube-proxy. Where kube-proxy still runs, it sees no Service traffic: f has translated it first. To run without it, create the cluster without it (kind: `kubeProxyMode: "none"`; kubeadm: `--skip-phases=addon/kube-proxy`) and tell f how a new node first reaches the API server:

- `api-host` and `api-port` in `f-cni-config`: the API server's address (or a name the node's own resolver knows) and port. `kubectl f install --platform kind` sets them for you; with Helm, see [With Helm](#with-helm). After a node's first start it no longer needs them. Without them, the agent says in its log and in `kubectl f status` that it cannot reach the API server at the `kubernetes` Service's address, and its pod is not Ready (*since 0.13*; 0.12 logged only `nodes: timed out` and reported the pod Ready).
- `nodeports: "1"` for NodePorts and LoadBalancer addresses.
- `proxy-healthz: "10256"` where a cloud load balancer asks kube-proxy's health port.

Not served without kube-proxy: a NodePort on `127.0.0.1`, SCTP Services, and ICMPv6 errors about an IPv6 Service flow.

### Direct server return for NodePorts

*Since 0.12.* With `nodeport-mode: dsr`, a NodePort or LoadBalancer connection with `externalTrafficPolicy: Cluster` whose backend is on another node is answered by the backend's node straight to the client, instead of back through the node the client connected to. The backend sees the client's own address. It needs `routing: native` without encryption, and a network between the nodes that does not check source addresses and passes IP options (one L2: kind, bare metal; not AWS or Google Cloud's defaults). Elsewhere f uses `snat`, the default, and says so in the agent's log. IPv4 only. Measured in [performance.md](performance.md#direct-server-return-for-nodeports); details in [kubernetes-internals.md § Direct server return](kubernetes-internals.md#direct-server-return-for-nodeports).

### XDP NodePort acceleration

*Since 0.15.* With `nodeport-acceleration: xdp`, a NodePort or LoadBalancer packet for a backend on another node, and the reply that comes back for it, are translated and sent back out at the uplink's XDP hook, before the node's stack builds anything for them: the same translation, rules and state as the tc path, run earlier (Cilium calls this NodePort acceleration). It works with `nodeport-mode` `snat` and `dsr`. Everything else (a backend on the node, a frontend with ClientIP affinity or `loadBalancerSourceRanges` / `externalTrafficPolicy: Local`, IPv6, fragments, ICMP, a route out by another device (the tunnel, WireGuard)) goes through the tc path, as without it.

**Experimental in 0.15:** its datapath has run in the system test on veths and its fallback on kind, but not yet on a NIC with native XDP, and its gain there is not yet measured ([performance.md](performance.md#xdp-nodeport-acceleration)); leave it off in production until it has. It needs a NIC whose driver has native XDP. Where the driver has none, and on a veth uplink (kind: its frames carry partial checksums XDP cannot see), f uses the tc path and says why: `f-agent status --json` on the node, under `nodeport_acceleration` (`driver`, or `unsupported: ...`), with how many packets were sent at XDP. A FirewallPolicy with an uplink egress block turns it off on the nodes it applies to (`inactive: ...`), because a packet sent at XDP never meets that block. How: [kubernetes-internals.md § XDP NodePort acceleration](kubernetes-internals.md#xdp-nodeport-acceleration); measured: [performance.md](performance.md#xdp-nodeport-acceleration).

## NetworkPolicy

f enforces NetworkPolicy: pod and namespace selectors, matched by [identity](glossary.md#identity), ipBlock with excepts, named ports, both directions, IPv4 and IPv6. The upstream NetworkPolicy conformance suite passes ([conformance.md](conformance.md)). A new NetworkPolicy, a new pod or a relabelled one is a table write, with no compile: typically in force well within a second ([performance.md](performance.md#cluster-size-one-agent-against-8000-nodes-kwok)). `kubectl f explain` says which policy decides a given packet ([explain.md](explain.md)).

How a policy becomes table entries, where each direction is checked, and when a compile does happen: [kubernetes-internals.md § Policy](kubernetes-internals.md#policy).

### When a policy cannot be enforced

If a node cannot put the cluster's NetworkPolicies in force (a table past its size, a program the kernel refuses), it **keeps enforcing what it had** and says so: its policy is [stale](glossary.md#stale). It does not silently carry on, and it does not drop everything.

- `kubectl f status` shows the node as not healthy, with the policies not in force.
- The metric `f_agent_policy_stale` is 1, and `f_agent_policy_stale_policies` counts the NetworkPolicies not in force as written. Alert on `f_agent_policy_stale == 1`.
- A Warning Event `NetworkPolicyStale` on the Node, and `NetworkPolicyNotEnforced` on each affected NetworkPolicy (`kubectl describe networkpolicy`).
- One ERROR line in the agent's log: `policy STALE on node <n>: <reason>; ...`.

When the node is back in step, the gauges go to 0 and a Normal Event `NetworkPolicyEnforced` goes on the Node. Details: [kubernetes-internals.md § When a policy cannot be enforced](kubernetes-internals.md#when-a-policy-cannot-be-enforced).

### What is not enforced

- **SCTP.** A port with protocol SCTP allows nothing, and the agent logs a warning naming the policy.
- **IPv6 where pods have none.** On an IPv4-only cluster an IPv6 ipBlock matches nothing, with a warning. On an IPv6-only cluster an IPv4 ipBlock matches nothing.
- **Traffic from a node to its own pods** is always allowed, as with most CNIs and as kubelet probes need.

### What NetworkPolicy does not refuse

IPv6 neighbour discovery between a pod and its node passes whatever isolates the pod (a NetworkPolicy, an FQDNPolicy, or f's own isolation of a new pod until its node's agent has labelled it ([glossary](glossary.md#identity), `init`)), as it does under Cilium and Calico. *Since 0.14*: from the pod, ICMPv6 to a link-scope destination (`ff02::/16`, `fe80::/10`): its router solicitation, neighbour solicitation (duplicate-address detection included) and neighbour advertisement; to the pod, the node's router advertisement, neighbour solicitation and neighbour advertisement (ICMPv6 134, 135, 136) to a link-scope destination; and both ways MLDv2 reports to `ff02::16`. No router forwards a link-scope destination, so nothing this admits goes past the pod's own node. From the pod the ICMPv6 type is not read (the pod's sending hook has no stack to spare for it), so an isolated pod can also ping its node's link-local address; it cannot send it TCP or UDP. Anything else to a link-local or multicast address is judged by the policy as before. On a dual-stack or IPv6-only cluster. An IPv4-only cluster's policy reads no IPv6 (reading it would cost every pod hook an IPv6 parse and IPv6 conntrack), and *since 0.14* there is none to read: f-cni turns IPv6 off on both ends of a pod's veth when the pod gets no IPv6 address (`disable_ipv6`, as Calico's plugin does; an IPv4-only cluster, or `ipv6: "0"`), before the pod's end comes up, so neither end gets a link-local address and nothing of the above crosses the veth. Through 0.13, and on a pod created before the upgrade until it is recreated, those link-local addresses came up, and an isolated pod's announcements were dropped and shown in `kubectl f drops`, which broke nothing, since those pods have no IPv6 to reach anyone with. On a node whose kernel has IPv6 disabled there is nothing to turn off, and f-cni says so in the runtime's log.

f-cni gives a pod's IPv6 address and gateway permanent neighbour entries, so a pod's own traffic never waits on neighbour discovery; what crosses the veth is each side's link-local address coming up (duplicate-address detection, multicast listener reports, a router solicitation). Through 0.13 an isolated pod's policy dropped those, which broke nothing (an unanswered duplicate-address probe is a success) but filled `kubectl f drops` with lines like `:: -> ff02::1:ff05:f39/icmp6  policy demo/-` and counted them in `f_policy_drops_total`. A FirewallPolicy's own rules still see these packets and can drop them, as they can anything.

## Egress to DNS names: FQDNPolicy

NetworkPolicy has no field for a name, so f adds a namespaced resource of its own, `FQDNPolicy` (`f.einheit.dev/v1alpha1`, its CustomResourceDefinition in `deploy/k8s/f-cni.yaml`):

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FQDNPolicy
metadata:
  name: checkout-out
  namespace: shop
spec:
  podSelector:
    matchLabels: {app: checkout}
  egress:
    - names: ["api.stripe.com", "*.paypal.com"]
      ports:
        - {protocol: TCP, port: 443}
```

`names` are DNS names, wildcards (`*.paypal.com`: every name under `paypal.com`, at any depth, and **not** `paypal.com` itself; list it too if it is meant) or `*`. `ports` are a NetworkPolicy's: none is every port of every protocol; TCP and UDP, with `endPort`; a named port allows nothing (there is no pod behind a name to resolve it against).

### How it combines with NetworkPolicy

An FQDNPolicy is read as **an egress NetworkPolicy whose peers are names**:

- A pod it selects is **isolated for egress**, exactly as NetworkPolicy defines isolation: a pod is isolated for egress when some policy of Egress type selects it. A pod no egress policy of either kind selects stays open.
- What an isolated pod may send is the **union** of everything every NetworkPolicy and every FQDNPolicy selecting it allows. An FQDNPolicy never takes away an allowance a NetworkPolicy makes, and a NetworkPolicy's `to:` never narrows an FQDNPolicy's names.
- A pod an FQDNPolicy selects may always ask the cluster's DNS: UDP and TCP port 53 to the backends of `dns-service` (`kube-system/kube-dns`). Without it a policy of names would be a policy of nothing.
- Ingress is untouched: an FQDNPolicy has no ingress rules and isolates nothing for ingress.

So "checkout may reach Stripe and nothing else" is one FQDNPolicy; "checkout may reach Stripe and the `payments` pods" is that FQDNPolicy and a NetworkPolicy with an egress rule to the `payments` pods, and checkout reaches both.

**An FQDNPolicy cuts the pod's other egress.** Because it isolates the pod for egress, the pod can no longer reach anything the policy does not name: other pods, other Services in the cluster, the API server. Only DNS stays open. If the pod should still reach the cluster, add a NetworkPolicy that says so. This one allows the `checkout` pods to reach every pod in the cluster, and so every Service backed by pods:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: checkout-in-cluster
  namespace: shop
spec:
  podSelector:
    matchLabels: {app: checkout}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector: {}
```

Narrow `to:` to the namespaces or pods it needs. The [quickstart](quickstart-kind.md#5-egress-to-a-dns-name-fqdnpolicy) shows both policies at work.

### What a name allows

**The addresses DNS told that pod, for as long as the answer says.** Each node's datapath watches the DNS responses delivered to its pods (fwl's `observe dns_responses`, [FWL_V04_SPEC.md § DNS-observed tables](FWL_V04_SPEC.md#dns-observed-tables-observe-dns_responses-into-table)): a response from a trusted server (the DNS Service's ClusterIPs and backends, and `dns-upstream`) to a query the pod sent (conntrack established) teaches its A and AAAA answers, for that pod alone, under the name the pod asked for. The pod's next connection to one of those addresses is admitted if some FQDNPolicy selecting it lists a name that covers the one asked. Each answer lasts its own TTL, held between `fqdn-ttl-min` (60 s) and `fqdn-ttl-max` (a day); a connection opened in time keeps going after it, and asking again renews it. There is no DNS proxy: nothing in userspace is on the DNS path, so an agent restart or upgrade cannot interrupt resolution, and what was learned is in a pinned map that survives an agent restart and an `fd` restart (`MapLifetime.LEARNED`).

It is exact for CDNs and round-robin names, because it records what this client was told rather than what the node resolved on a timer; and a process that connects to a hardcoded address never resolved anything, so it has nothing to point at.

**Settings** (the `f-cni-config` ConfigMap): `dns-service` (`namespace/name`, default `kube-system/kube-dns`); `dns-upstream` (comma-separated addresses or prefixes of further resolvers whose answers are believed: the nodes' own, for pods with `dnsPolicy: Default`, which then also need a NetworkPolicy allowing port 53 to them); `fqdn-ttl-min` and `fqdn-ttl-max` (seconds). The CRD is optional: an agent on a cluster without it sees no FQDNPolicy and says so once.

**Reporting.** An FQDNPolicy is a policy of the same pass as the NetworkPolicies: when the node cannot put the pass in force it is counted in `f_agent_policy_stale_policies` and gets a Warning Event `FQDNPolicyNotEnforced` ([When a policy cannot be enforced](#when-a-policy-cannot-be-enforced)). A name that is not a name, a rule with no names, a named port, and a DNS Service with no backends are warnings in the agent's log. `f-agent explain` names FQDNPolicies as isolating and admitting, describes a class by its pattern, and says that what DNS told the pods is not in its model: a destination only a name allows reads as refused there.

How the datapath learns the answers, and when an FQDNPolicy compiles: [kubernetes-internals.md § FQDNPolicy](kubernetes-internals.md#fqdnpolicy-how-it-works).

### Names in TLS

*Since 0.18.* An address is often shared: a CDN or a cloud load balancer serves thousands of names from one, so an answer for `api.stripe.com` admits the pod to every name served from the addresses it got. `tls` on an FQDNPolicy closes that by reading the name the connection itself says, its TLS ClientHello's server name (SNI), without a proxy:

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FQDNPolicy
metadata:
  name: checkout-out
  namespace: shop
spec:
  podSelector:
    matchLabels: {app: checkout}
  tls:
    requireSNIMatch: true
  egress:
    - names: ["api.stripe.com", "*.paypal.com"]
      ports:
        - {protocol: TCP, port: 443}
        - {protocol: UDP, port: 443}
```

- **`requireSNIMatch: true`**: a TCP connection that only this policy's names admit is held at the pod's veth until f-l7 on the node has read its ClientHello, and goes on only when its SNI is one of the names of the FQDNPolicies with `tls` that select the pod. Another name (or none, or bytes that are not TLS) and both ends are reset. Applies to the TCP and UDP ports the policy's rules name: on a UDP port (`{protocol: UDP, port: 443}`) a QUIC (HTTP/3) connection is held until f-l7 has read the ClientHello in its first Initial packets, and is dropped with another name (QUIC has no reset a node could send, so the client waits out its own timeout); without a UDP port QUIC to those names is refused, and browsers fall back to TCP. A rule with no ports, or a protocol with no port, admits nothing under it, and says so in the agent's log.
- **`sniSuffices: true`** (off by default: an SNI is the client's claim): on the policy's TCP and UDP ports, a connection to *any* address whose SNI is one of those names is admitted, with no DNS answer observed. For clients with long-lived caches or a hard-coded address. Without `requireSNIMatch`, an address DNS gave is admitted as before, whatever the SNI; with both, every connection on those ports is decided by its SNI.
- **What it leaves alone.** A connection a NetworkPolicy admits, or a name of an FQDNPolicy without `tls`, is admitted as before and never held: `tls` narrows what its own names admit, and the union of what every policy allows stays the rule. A pod no FQDNPolicy with `tls` selects is never held.
- **What a pod may say.** The names of every FQDNPolicy with `tls` that selects the pod, together: two such policies selecting one pod let it name either's names on either's addresses.

It needs Layer 7 on the nodes: `kubectl f install --l7`, or the chart's `l7.enabled: true`. That runs f-l7 as a third container of the f pod, with no capability, as an unprivileged user, a read-only root and its own seccomp filter; fd hands it the maps, rings and raw sockets over `/run/f/l7.sock` ([FWL_V04_SPEC.md § f-l7 and fwd](FWL_V04_SPEC.md#f-l7-and-fwd)). Without it, a policy with `requireSNIMatch` admits nothing by its names and `sniSuffices` is ignored, each with a warning in the agent's log. The runtime's seccomp profile for the container is `Unconfined`: f-l7's own filter is narrower (bpf(2) for map reads alone), and the runtime's default refuses bpf(2) to a container without `CAP_BPF`; the chart's `l7.seccompProfile` takes a `Localhost` profile instead. f-l7's worker threads decide the held connections, each some ten thousand new connections a second, so their number is the node's ceiling on new connections by name: one for each CPU f-l7 may run on, at most four, unless `--l7-workers` (the chart's `l7.workers`) says otherwise. Through 0.18 it was two whatever the node, which on GKE held a node at about 22,000 new held connections a second where four workers took 42% more.

While f-l7 is gone (restarting, killed by its memory limit), a held connection fails closed: both ends are reset. A connection already decided goes on. The `l7` container is Ready only while f-l7 can work: connected to `fd`, with the rings and maps `fd` handed over read (`f-l7 --probe ready`, which reads the state f-l7 writes each second). A runtime seccomp profile that refuses bpf(2), such as `RuntimeDefault`, leaves it running and not Ready, its log saying so; `kubectl f status` reports the node's `l7` container as not ready with that line. Its liveness probe restarts an f-l7 that stops writing its state, not one that cannot read its maps.

**Turning Layer 7 on and off.** `helm upgrade` with `l7.enabled: true` (or `kubectl f install --l7` again) rolls the f pods node by node, as any upgrade does: on kind, from 0.17.0 with Layer 7 off to a build of 0.18.0 with it on, no connection open through the roll dropped or paused longer than 0.11 s, every new one was answered, NetworkPolicy and FQDNPolicy held throughout, and a policy's `tls` then held and decided connections at once ([conformance.md](conformance.md#0180-dev-with-l7-on)). To turn it off, **take `tls` off your FQDNPolicies and the rules by name out of your FirewallPolicies first**, wait for `kubectl f status` to show them in force, then `helm upgrade` with `l7.enabled: false`: no node's policy then holds a connection, every node keeps its policy through the roll, and nothing is dropped (checked the same way, connections decided by f-l7 before the roll included). Turned off with them in force, each node's policy held connections for an f-l7 it no longer runs, which `fd` refuses: the new f pod's bootstrap then lists the cluster from the API once and boots the node on the cluster's policy as its agent translates it without Layer 7, its NetworkPolicies and its tables in force from the moment `fd` starts (on kind, twice: no connection dropped or paused longer than 0.1 s, all 1,074 and 1,056 new connections answered, and none of the 236 connections a NetworkPolicy refuses got through, each time). Only if the API does not answer within 10 s does the node boot on the empty policy, as a new node does, until its agent's first pass a few seconds later, and in that time connections from its pods to other nodes break and its pods' NetworkPolicies are not enforced; the bootstrap's log says which policy it staged. The FQDNPolicies' `requireSNIMatch` then admits nothing by their names, and the FirewallPolicies' rules by name are not enforced, as above.

**Seeing it.** A connection refused by its name is a drop event of hook `l7` with the name: `kubectl f drops` prints `name <sni>` (or `no name`) and the FQDNPolicies with `tls` that select the pod, with `drop-events` on. With `flow-records` on, each admitted connection's name is a flow record of hook `l7` (`kubectl f flows` prints ` name <sni>`). `kubectl exec -n kube-system ds/f -c fd -- fctl l7` says whether f-l7 is up and what it decided.

**How it is enforced.** The agent writes the pods' `@tc_ingress` so that what only an SNI-checking policy admits reaches rules by name at the end of the block, after every per-packet check, which f-l7 decides once per connection by the sets of names and the pods each set holds ([kubernetes-internals.md § FQDNPolicy](kubernetes-internals.md#fqdnpolicy-how-it-works)). The pods' addresses of each set are tables f-l7 alone reads (fwl's `l7_only`), so the datapath holds by the ports and no number of policies costs it a map. A new set of names (a policy with names no other has) is a compile; a pod or a policy changing within one is table writes.

**Not covered.** Encrypted Client Hello hides the real name: such a connection's SNI is the provider's outer name (`cloudflare-ech.com`), which a policy then has to list to admit it. HTTP/2 connection coalescing and TLS session resumption to another name on an admitted connection are not seen. Plain HTTP on a held port is refused (no SNI). The limits of [FWL's Layer 7](FWL_V04_SPEC.md#limits) apply.

### Limits

- **DNS over TCP, DoT and DoH are not seen.** Only UDP responses from port 53 are learned. A client that resolves over TCP (an answer too large for UDP), or over TLS or HTTPS to anything, is refused the addresses it was told. So is one that asks a resolver neither `dns-service` nor `dns-upstream`.
- **At most eight answers** of a response are read; addresses past the eighth are not learned. A fragmented response, an IPv6 response behind an extension header, a compressed question name and a response with more than one question teach nothing.
- **CNAME chains**: every A and AAAA record of an answer is learned under the name the pod asked, whichever name of the chain owns it. The names inside the chain are not matched against the policy on their own, so a policy names what the application asks for.
- **Wildcards**: `*.example.com` matches every name under `example.com` at any depth (`a.b.example.com` too; Cilium's `*` is one label) and not `example.com` itself; `*` matches every name. Matching ignores case.
- **A response that arrives before the policy** (or before its name is in a policy) teaches nothing, and the first FQDNPolicy is a compile: a pod that resolved a name just before is refused until it asks again, so a client that caches answers longer than their TTL needs `fqdn-ttl-min` to cover it.
- **One class per address per pod**: an address answered for two listed names takes the class of the later answer. A pod allowed one of them and not the other loses the address if it then asks for the other; asking again for the allowed one gives it back. A name no FQDNPolicy lists teaches nothing and takes nothing away.
- **NodeLocal DNSCache** and other node-local resolvers: their addresses must be in `dns-upstream`, and their answers reach the pod from them.

## FirewallPolicy: policy written in FWL

NetworkPolicy says which pods may talk to which, and nothing else: no ban that a source earns by what it does, no rate per source, no check that a flow keeps behaving like its first packet, no blocklist kept as data. Those are what FWL was written for, so f adds a resource whose body is FWL: `FirewallPolicy` (`f.einheit.dev/v1alpha1`, cluster-scoped, its CustomResourceDefinition in `deploy/k8s/f-cni.yaml`). It carries its own `.pkt` tests, and each node's agent runs them before it puts the policy in force: **a policy that fails its own tests never reaches the datapath.**

### A worked example: a learned ban on a namespace's SSH pods

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: ssh-guard
spec:
  # The pods it applies to: app=sshd in the namespace shop.
  namespaceSelector:
    matchLabels: {kubernetes.io/metadata.name: shop}
  podSelector:
    matchLabels: {app: sshd}
  # The entries of the program's fed tables. Changing them is table
  # writes on every node, never a compile.
  tables:
    blocklist: ["198.51.100.0/24"]
  policy: |
    table banned {
      kind = ipv4
      max = 65536
      ttl = 3600
    }
    table blocklist {
      kind = cidr4
      max = 1024
      source = "/etc/f/blocklist.txt"
    }
    endpoints pods

    # What is delivered to the selected pods.
    @tc_egress(pods)
    allow if conntrack(pkt).state in [established, related]
    drop if pkt.src_ip in blocklist
    drop if pkt.src_ip in banned
    remember pkt.src_ip in banned if pkt.proto == tcp and pkt.dst_port == 22
      and pkt.tcp.syn and not pkt.tcp.ack limited by rate_limit(3, per=src_ip)
    count ssh_syns if pkt.proto == tcp and pkt.dst_port == 22
    allow
  tests:
    - name: the fourth SYN in a second bans the source
      hook: tc_egress
      sequence:
        - name: syn 0
          builder: >-
            tcp(src_ip="203.0.113.7", dst_ip="10.244.1.10", src_port=40000,
            dst_port=22, syn=true)
          expected: {bpf_action: allow}
        - name: syn 1 on another CPU
          cpu: 1
          builder: >-
            tcp(src_ip="203.0.113.7", dst_ip="10.244.1.10", src_port=40001,
            dst_port=22, syn=true)
          expected: {bpf_action: allow}
        - name: syn 2 on another CPU
          cpu: 2
          builder: >-
            tcp(src_ip="203.0.113.7", dst_ip="10.244.1.10", src_port=40002,
            dst_port=22, syn=true)
          expected: {bpf_action: allow}
        - name: syn 3 on another CPU
          cpu: 3
          builder: >-
            tcp(src_ip="203.0.113.7", dst_ip="10.244.1.10", src_port=40003,
            dst_port=22, syn=true)
          expected: {bpf_action: allow}
        - name: banned now, on every port
          builder: >-
            tcp(src_ip="203.0.113.7", dst_ip="10.244.1.10", src_port=41000,
            dst_port=443, syn=true)
          expected: {bpf_action: drop}
        - name: another source is not
          builder: >-
            tcp(src_ip="203.0.113.8", dst_ip="10.244.1.10", src_port=41001,
            dst_port=22, syn=true)
          expected: {bpf_action: allow}
    - name: the blocklist
      hook: tc_egress
      test_packet:
        builder: >-
          tcp(src_ip="198.51.100.9", dst_ip="10.244.1.10", src_port=40000,
          dst_port=80, syn=true)
      expected: {bpf_action: drop}
```

Read it as a whole FWL program, because it is one: `fwl check` compiles it and `fwl test` runs the cases. Replies to the pod's own connections pass first (the `allow` exempts them from everything below). A source in the blocklist is refused. A source that opens a fourth SSH connection within a second (`limited by` fires once the bucket already holds three, counted for the node whichever of its CPUs each connection arrives on (`precision=exact`, the default: [07-rate-limiting.md](fwl/07-rate-limiting.md#precision-one-budget-or-one-per-cpu))) is remembered in `banned` for an hour, and from its next packet on is refused on every port of every pod the policy selects, on every node, without any process in userspace seeing it. The tests say exactly that (the four SYNs on four CPUs (`cpu:`), as a NIC spreads one client's connections over its receive queues) and are run before the policy is in force. `kubectl f policy test ssh-guard.yaml` runs them in CI:

```
$ kubectl f policy test ssh-guard.yaml
PASS  FirewallPolicy ssh-guard
  pass  the fourth SYN in a second bans the source
  pass  the blocklist
  @tc_egress(pods): 4 rules in the node's policy
```

The same on the node's uplink (the host firewall f was built as) is a program that names `endpoints uplink`:

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: node-ssh
spec:
  nodeSelector:
    matchLabels: {node-role.kubernetes.io/worker: ""}
  policy: |
    endpoints uplink

    # What arrives at the node from the wire: SSH from the site's
    # addresses of either family, and from nowhere else.
    @tc_ingress(uplink)
    allow if pkt.src_ip in 10.0.0.0/8
    allow if pkt.src_ip6 in fd00::/8
    drop if pkt.proto == tcp and pkt.dst_port == 22
  tests:
    - name: ssh from the internet
      hook: tc_ingress
      test_packet:
        builder: >-
          tcp(src_ip="203.0.113.7", dst_ip="10.0.0.2", dst_port=22, syn=true)
      expected: {bpf_action: drop}
    - name: ssh from the site
      hook: tc_ingress
      test_packet:
        builder: >-
          tcp(src_ip="10.1.2.3", dst_ip="10.0.0.2", dst_port=22, syn=true)
      expected: {bpf_action: allow}
    - name: ssh over IPv6 from the internet
      hook: tc_ingress
      test_packet:
        builder: >-
          tcp6(src_ip="2001:db8::7", dst_ip="fd00::2", dst_port=22, syn=true)
      expected: {bpf_action: drop}
    - name: ssh over IPv6 from the site
      hook: tc_ingress
      test_packet:
        builder: >-
          tcp6(src_ip="fd00:1::3", dst_ip="fd00::2", dst_port=22, syn=true)
      expected: {bpf_action: allow}
```

Each family needs saying. FWL makes a comparison on an address the packet does not carry false, and its `not` true: `drop if pkt.proto == tcp and pkt.dst_port == 22 and not pkt.src_ip in 10.0.0.0/8` alone, in a program that reads no IPv6 field, leaves SSH over IPv6 open from anywhere (such a program does not parse IPv6), and beside a rule that reads `pkt.src_ip6` it drops SSH over IPv6 from everywhere, the site included. `allow if` at the top (which exempts from this policy's later rules, nothing more ([the precedence](#how-it-composes-the-precedence))) names each family's site once.

### The program

- **Zones.** It names [endpoints zones](glossary.md#endpoints-zone): `endpoints pods` (the pods the selectors select), `endpoints uplink` (the node's uplink) or both, with no attributes: the zones' translations and source check are the agent's. `@tc_ingress(pods)` is what a selected pod **sends**, `@tc_egress(pods)` what is **delivered to** it; `@tc_ingress(uplink)` is what arrives at the node from the wire, `@tc_egress(uplink)` what leaves it.
- **Rules.** [Tier 1](glossary.md#tier-1-and-tier-2) only: `allow`, `drop`, `log`, `count`, `remember`, `default allow|drop`, conditions over the packet (`pkt.*`, `flow.ttl`, `conntrack(pkt).state`, sets and the policy's own tables) and `limited by rate_limit(...)`; and *since 0.18*, at the end of `@tc_ingress(pods)` (what the selected pods send) and in `@tc_egress(uplink)` (the node's own connections), drops by the name a connection says (`tls.sni`, `http.host` and FWL's other Layer 7 fields: [Dropping by name](#dropping-by-name-tls-sni-and-http-host)), and at the end of `@tc_ingress(pods)` `proxy to` ([Handing connections to a proxy](#handing-connections-to-a-proxy)). Refused, with the reason, before anything else: `geoip()` (the agent's bundle has no GeoIP database), `ident()` and `pkt.endpoint` (identities are the agent's numbering; select with the selectors), `pkt.zone`, `observe`, `redirect`, NAT, `def` (Tier 2 and helpers), `chain`, listed zones and table aliases.
- **Tables.** Learned (`ttl`: `ipv4` or `ipv6`, written by the policy's own `remember`) or fed (`source`: `cidr4`, `cidr6`, `ipv4`, `ipv6` or `port`, no `value`; or `fqdn`, a table of names for `tls.sni in` and `http.host in`, whose entries are names, `*.` and a name, or `*`), whose entries are `spec.tables`. A fed table's `source` is ignored on a node: the agent writes the entries itself. Every name the policy declares (its tables and counters) is prefixed with the policy's own (`fwp_<name>_<4 hex>_...`), so two policies never share state.
- **Selection.** `podSelector` (required with `pods` blocks; `{}` is every pod) within the namespaces `namespaceSelector` selects (absent: every namespace); `nodeSelector` (absent: every node) says which nodes put the policy in their text at all; `hostNetwork: true` (*since 0.19*; absent is false) has its pods block's rules that decide every packet decide the hostNetwork pods it selects too ([below](#hostnetwork-pods-by-name)). Each policy has a selector table holding the identities of the pods it selects (and the node's own, for its uplink blocks), so a pod coming, going or relabelled is a table write.
- **Tests** are `.pkt` cases ([PKT_V02_SPEC.md](PKT_V02_SPEC.md), FWL_V04_SPEC.md for the tc keys) without `source_fw`: the program is their source. A case's `table_data` defaults to `spec.tables`. They run with the zones' source check off (the tests judge the policy's rules; the source check is the node's and runs before them), so a `@tc_ingress(pods)` case needs no `endpoint_addrs`.

### How it composes: the precedence

**A FirewallPolicy only ever takes traffic away.** Its `drop` drops. Its `allow`, and falling off the end of its block, mean "this policy has no objection": the packet goes on to the next FirewallPolicy and then to NetworkPolicy and FQDNPolicy, which decide exactly as they would without it. So a FirewallPolicy can never open what a NetworkPolicy closes, and a pod no NetworkPolicy isolates is open except for what its FirewallPolicies drop. In each hook of the node's policy, in this order:

1. what runs before every rule: the pod's source check (`@tc_ingress(pods)`), the Services translation of a frontend to its backend (`@tc_ingress(pods)`; NodePorts at `@tc_ingress(uplink)`), the reverse of a masqueraded flow (`@tc_ingress(uplink)`), decapsulation;
2. **every FirewallPolicy with a block for this hook that selects the endpoint, in order of name**; the first `drop` is the verdict;
3. in `@tc_egress(pods)`, FQDNPolicy's DNS observe (a response a FirewallPolicy dropped teaches nothing);
4. `allow if conntrack(pkt).state in [established, related]`;
5. NetworkPolicy and FQDNPolicy: the sender's egress policy and the destination's ingress policy at the sender's `@tc_ingress`, the receiver's ingress policy at its `@tc_egress` ([Where each direction is enforced](kubernetes-internals.md#where-each-direction-is-enforced-and-why-twice));
6. the admission; on the way out of `@tc_ingress(pods)` nothing more, out of `@tc_egress(uplink)` the masquerade.

So a FirewallPolicy sees **every packet**, those of established flows too (that is how a ban cuts a connection already open), and one that wants to judge new flows only says so (`allow if conntrack(pkt).state in [established, related]` at the top, as above). A flow is new where it is delivered, whichever node the client runs on: in `@tc_egress(pods)` the first packet of a connection from a pod on the same node reads `new`, as one from another node or from outside does, although the client's own `@tc_ingress` already admitted it: conntrack is one table per node, and a flow a `@tc_ingress` opened stays new to the `@tc_egress` it is delivered to until that hook admits it ([FWL_V04_SPEC.md](FWL_V04_SPEC.md#conntrack-conntrackpktstate), "Delivery"). So `ssh-guard` bans a client on the sshd pod's own node after the same four connections as any other, and counts each connection once. Through 0.11 such a connection was `established` there from its first packet, and a policy beginning with that `allow` never judged it. It sees a Service's backend, never its ClusterIP; at the uplink, a NodePort's backend and a masqueraded flow's reply already given back its pod's address; leaving the uplink, a pod's packet before the masquerade gives it the node's. In the uplink's hooks `pkt.endpoint` is the node, so the selectors play no part there; the `nodeSelector` does.

The rewrite that makes this one program: each rule of a block becomes a rule of the node's hook guarded by the policy's selector, and each `allow if A` becomes `not (A)` in every rule after it. A rule of the example is, in the node's text:

```
# FirewallPolicy ssh-guard rule 2 (line 17): drop if pkt.src_ip in banned
drop if pkt.endpoint in fwp_ssh_guard_2fcb and not (conntrack(pkt).state in [ established , related ]) and (pkt.src_ip in fwp_ssh_guard_2fcb_banned)
```

The comment is what `f-agent explain` and `f-agent simulate` read back to name the policy and its rule. Because `A` is read again by each later rule, an `allow`'s condition must read the same there: an `allow` may not read `rate_limit(...)` or a counter, nor a table a later `remember` of its block writes, and `allow ... limited by` (which allows the excess ([07-rate-limiting.md](fwl/07-rate-limiting.md))) is refused; write `drop if ... limited by`.

**Why cluster-scoped.** A FirewallPolicy is code compiled into each selected node's one policy: its rules share the hook's verifier budget, its maps the node's memory, and its compile every pod on the node. A program that the node cannot load stops every other policy change on that node until it is fixed (below). And its uplink blocks police the node itself. Writing one is a cluster administrator's act, like installing a CRD; a namespace's owner asks for one, as for a node pool. Its `namespaceSelector` is how one policy covers one namespace, several, or all.

### Dropping by name: TLS SNI and HTTP Host

*Since 0.18.* A FirewallPolicy may drop what the selected pods send by the name the connection says: the server name of its TLS ClientHello (`tls.sni`), or the `Host` of the first request of a plain HTTP connection (`http.host`). f-l7 on the node reads the connection's first bytes, without a proxy, and decides once per connection, as for an FQDNPolicy's [`tls`](#names-in-tls). A FirewallPolicy only takes traffic away, so a rule by name in one is a drop:

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: no-tiktok
spec:
  namespaceSelector:
    matchLabels: {kubernetes.io/metadata.name: shop}
  podSelector: {}
  tables:
    blocked: ["tiktok.com", "*.tiktok.com", "*.tiktokcdn.com"]
  policy: |
    table blocked {
      kind = fqdn
      max = 10000
      source = "/etc/f/blocked.txt"
    }
    endpoints pods

    # What the selected pods send.
    @tc_ingress(pods)
    allow if conntrack(pkt).state in [established, related] and not l7
    # No protocol named: TLS on TCP and in QUIC (HTTP/3) alike.
    drop if pkt.dst_port == 443 and tls.sni in blocked
    drop if pkt.proto == tcp and pkt.dst_port == 80 and http.host in blocked
  tests:
    - name: a name in the table is refused
      hook: tc_ingress
      sequence:
        - name: the SYN is held
          builder: >-
            tcp(src_ip="10.244.1.11", dst_ip="203.0.113.9", src_port=41000,
            dst_port=443, syn=true, seq=1000)
          expected: {bpf_action: allow, l7: {state: pending}}
        - name: its hello names www.tiktok.com
          builder: >-
            tls(src_ip="10.244.1.11", dst_ip="203.0.113.9", src_port=41000,
            sni="www.tiktok.com")
          expected: {bpf_action: drop, l7: {state: deny, rule: 1}}
    - name: another name is not
      hook: tc_ingress
      sequence:
        - name: the SYN is held
          builder: >-
            tcp(src_ip="10.244.1.11", dst_ip="203.0.113.9", src_port=41001,
            dst_port=443, syn=true, seq=1000)
          expected: {bpf_action: allow, l7: {state: pending}}
        - name: its hello names www.example.com
          builder: >-
            tls(src_ip="10.244.1.11", dst_ip="203.0.113.9", src_port=41001,
            sni="www.example.com")
          expected: {bpf_action: drop, l7: {state: allow}}
    - name: plain HTTP by its Host
      hook: tc_ingress
      sequence:
        - name: the SYN is held
          builder: >-
            tcp(src_ip="10.244.1.11", dst_ip="203.0.113.9", src_port=41002,
            dst_port=80, syn=true, seq=1000)
          expected: {bpf_action: allow, l7: {state: pending}}
        - name: its request says Host tiktok.com
          builder: >-
            http(src_ip="10.244.1.11", dst_ip="203.0.113.9", src_port=41002,
            host="tiktok.com")
          expected: {bpf_action: drop, l7: {state: deny, rule: 2}}
    - name: QUIC by its Initial
      hook: tc_ingress
      sequence:
        - name: its first Initial names www.tiktok.com
          builder: >-
            quic(src_ip="10.244.1.11", dst_ip="203.0.113.9", src_port=41003,
            sni="www.tiktok.com")
          expected: {bpf_action: drop, l7: {state: deny, rule: 1}}
```

```
$ kubectl f policy test no-tiktok.yaml
PASS  FirewallPolicy no-tiktok
  pass  a name in the table is refused
  pass  another name is not
  pass  plain HTTP by its Host
  pass  QUIC by its Initial
  @tc_ingress(pods): 2 rules in the node's policy, 2 by name (decided by f-l7, where the node has Layer 7)
```

- **The forms** are FWL's ([FWL_V04_SPEC.md § Layer 7](FWL_V04_SPEC.md#layer-7-names-decided-once-per-flow-by-f-l7)): `tls.sni == "www.example.com"` (one name), `tls.sni ends_with ".example.com"` (every name under it, label by label: not `notexample.com`), and `tls.sni in <table>` with a table of kind `fqdn`, whose entries are `spec.tables` (a name, `*.` and a name for every name under it, `*` for every name; a change is table writes on every node, not a compile). The same for `http.host`; `tls.present`, `http.present`, `tls.alpn` and `tls.ech` are there too (`drop if pkt.proto == tcp and pkt.dst_port == 443 and not tls.present` refuses what is not TLS). Names are compared lowercase, without a trailing dot.
- **Where.** In `@tc_ingress(pods)`, what a selected pod sends, where f-l7 holds a connection at the pod's veth; and in `@tc_egress(uplink)`, what the node's own sockets send (below, [The node's own connections](#the-nodes-own-connections-hostnetwork-pods-and-the-nodes-processes)). Refused, saying why: in `@tc_egress(pods)` (what is delivered to a pod entered at its client's veth, the node's uplink or the tunnel, not here) and in `@tc_ingress(uplink)` (where the pods' masqueraded replies and NodePort connections arrive, translated there, where no connection can be held, and a connection from outside to the node itself is never held). So a FirewallPolicy cannot drop by name what comes from outside the cluster.
- **The shape of the block.** Its rules by name come last: every rule from the first one on is a drop by name, and the rules above it decide every packet as before (fwl's rule that what follows the first L7 rule is decided once per connection). An `allow` above them must either say `and not l7` (the established shortcut, which fwl requires to: it then exempts no held connection) or read only what f-l7 reads (addresses, ports, protocol, and fed tables of those), since a connection's verdict is f-l7's; `default drop` and a non-name rule after them are refused. Each rule by name names its ports (`pkt.dst_port == 443`, a list, a range or a port table), and holds TCP, and UDP as well where it reads `tls.*` and names no protocol: f-l7 reads the ClientHello in a QUIC (HTTP/3) connection's Initial packets as on TCP ([FWL_V04_SPEC.md § QUIC](FWL_V04_SPEC.md#quic-a-connections-initials-held-and-read)); `pkt.proto == tcp` holds TCP alone, and then a browser reaches the names over QUIC unless UDP/443 is dropped too. `l7` in the rules above is this policy's own: the connections its rules by name hold.
- **The tests** can say what a name does: the `tls(...)` and `http(...)` builders send a ClientHello or a request head with the name given, and `quic(...)` a QUIC client's first Initial with its ClientHello, and `expected.l7` says the connection's state after it (`pending` after the SYN, `deny` or `allow` after the hello, `rule` the block's rule that decided, counted from 0). The hello's `bpf_action` is `drop` either way: the park copies the segment to f-l7 and drops it, and f-l7 sends it on when it allows. The agent runs them on every node before the policy is in force, as for any policy.

**It needs Layer 7 on the node** (`kubectl f install --l7`, or the chart's `l7.enabled: true`; [Names in TLS](#names-in-tls) says what that runs). On a node without it, the rest of the policy is in force and its rules by name are not, and the agent says so: a Warning Event `FirewallPolicyPartlyEnforced` on the FirewallPolicy from that node (`its rules by name (lines 14, 15) are not enforced on this node: it has no Layer 7 ...; the rest of the policy is in force`), `f_agent_firewall_policies{state="partial"}`, and in `kubectl f status` the node's FIREWALL column counts it as `PARTIAL` and its problems list the policy as not in force as written, with `in force: all of it but its rules by name`. Nothing is dropped or allowed by a name without the agent saying which.

**Beside an FQDNPolicy's `tls`** (*since 0.18*) both are in force on the node, decided at once: a connection is dropped if a FirewallPolicy drops its name, whatever admits it (an FQDNPolicy's names, a NetworkPolicy, no policy at all), and otherwise admitted exactly as without the FirewallPolicy. A FirewallPolicy only takes traffic away. f-l7 decides both on the one connection: the drops by name first, then the FQDNPolicies' names, and a connection neither decides by what the sender's NetworkPolicies and FQDNPolicies admit, which the datapath reads for it ([kubernetes-internals.md § FirewallPolicy by name beside `tls`](kubernetes-internals.md#firewallpolicy-by-name-beside-tls)). What that costs: while both are on a node, a connection to a port an FQDNPolicy's `tls` holds is held even when a NetworkPolicy admits it (alone, the FQDNPolicy holds only what nothing but a name admits), so it fails closed while f-l7 is gone like any held connection. Before this, such a node left the rules by name out and reported the FirewallPolicy `PARTIAL` ("a node's pods have one place where f-l7 holds a connection"); a node that is still on an older version says so until it is upgraded.

**When f-l7 is not there** (restarting, killed by its memory limit, its container not Ready) a held connection fails closed, which is f's default for a zone with rules by name ([FWL_V04_SPEC.md § Layer 7](FWL_V04_SPEC.md#layer-7-names-decided-once-per-flow-by-f-l7)): its data is not forwarded and both ends are reset, whatever its name. In a cluster that is the only mode: the pods' zone is the agent's, and a policy cannot set `l7_unavailable = bypass` on it. Connections already decided go on. The datapath holds by the ports the rules by name name, for **every pod on the node**, not only the selected ones (which pods a rule selects is f-l7's to read, so that no number of policies costs the pods' program a map): while f-l7 is gone, every pod's new connections to those ports on that node fail, and an unselected pod's connection to them is held until f-l7 lets it through. Name the ports a policy needs and no more.

**Seeing it.** A connection dropped by name is a drop event of hook `l7` with the name: `kubectl f drops` names the FirewallPolicy, its rule as written and the name, with `drop-events` on:

```
$ kubectl f drops --in shop
kind-worker  2026-12-13T14:02:11Z  firewall shop/web -> 203.0.113.9:443/tcp name www.tiktok.com  FirewallPolicy no-tiktok rule 2 (drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni in blocked)  (pods l7: pods l7 rule 4, line 161)
```

`kubectl exec -n kube-system ds/f -c fd -- fctl l7` says whether f-l7 is up and what it decided.

#### The node's own connections: hostNetwork pods and the node's processes

*Since 0.18.* A hostNetwork pod has no veth: its connections are the node's own, from the node's address, and so are those of the node's processes (kubelet, the container runtime, a node agent). A rule by name in `@tc_egress(uplink)` decides them: f-l7 holds each such connection as it leaves the node's uplink, reads its first bytes and drops the ones the rules name, as at a pod's veth.

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: nodes-no-tiktok
spec:
  nodeSelector:
    matchLabels: {node-role.kubernetes.io/worker: ""}
  tables:
    blocked: ["tiktok.com", "*.tiktok.com"]
  policy: |
    table blocked { kind = fqdn  max = 10000  source = "/etc/f/blocked.txt" }
    endpoints uplink

    # What the node's own sockets send out of its uplink.
    @tc_egress(uplink)
    allow if conntrack(pkt).state in [established, related] and not l7
    drop if pkt.dst_port == 443 and tls.sni in blocked
```

- **Every one of the node's own connections**, on the nodes the `nodeSelector` picks: there is no selector of pods in the uplink's blocks. To decide one hostNetwork pod's connections by name and not the rest of the node's, select it in a pods block ([below](#hostnetwork-pods-by-name)).
- **What leaves the uplink as it is, the tunnel's device and WireGuard's.** The rules read what `@tc_egress(uplink)` sees, as every rule of the block does: the node's connections to destinations outside the cluster and, natively routed, to other nodes' pods. *Since 0.19* its rules by name also decide the node's connections to other nodes' pods through the tunnel (`routing: tunnel`): those leave the uplink inside the node's VXLAN, so the agent puts the rules by name at the tunnel's device's `@tc_egress` too, where the node's sockets' connections pass before they are encapsulated and the park holds them as at the uplink (only the node's own: a pod's packet into the tunnel is forwarded, has no socket, and was decided at its veth). Likewise through WireGuard (`encryption: wireguard`): those leave the uplink only encrypted, so the agent puts the rules by name at the WireGuard device's `@tc_egress`, where the node's connections pass before they are encrypted. The device is an L3 device (its packets have no Ethernet header), whose zone fwl reads from the IP header ([FWL_V04_SPEC.md § L3 devices](FWL_V04_SPEC.md#l3-devices-rules-on-a-device-with-no-link-layer)); f-l7 sends a held connection's bytes there by its raw socket, and with f-l7 gone both ends are reset as at the uplink. Not held: a connection to a pod on the same node (its veth). The block's rules that decide every packet stay at the uplink alone: at the tunnel's device or WireGuard's they would decide the pods' forwarded packets to other nodes' pods too, which no rule there can tell from the node's own.
- **Only the node's own.** A pod's connection leaving by the uplink is forwarded and masqueraded, not the node's: it is decided at its own veth by the rules of `@tc_ingress(pods)`, never again at the uplink. The same name may be dropped for the node and allowed for the pods.
- **Drops only**, as in `@tc_ingress(pods)`; `proxy to` is refused there (the node's own connections are not handed to a proxy).
- **When f-l7 is gone** a held connection fails closed, as a pod's does: both ends are reset. That holds for **every** new connection of the node to the ports the rules name, the kubelet's, the container runtime's and f's own agent's among them: if the API server, a registry or a cloud's metadata service is reached on such a port, leave it out of the rule by name's own condition (`drop if pkt.dst_port == 443 and not pkt.dst_ip in [192.0.2.10] and tls.sni in blocked`: what a rule by name's addresses, ports and protocol leave out is never held), or name narrower ports. An `allow` above the rule does not do it: f-l7 reads such an allow, so the connection is held all the same. The agent adds no exclusion of its own.
- **Without Layer 7** on the node, the rules by name are not enforced and the policy is reported `PARTIAL`, as for `@tc_ingress(pods)`. The uplink's blocks need the node's uplink zone (masquerade, NodePorts or encryption on, as by default); a node without one leaves the whole policy out and says so.

#### hostNetwork pods by name

*Since 0.19.* A FirewallPolicy whose pods block selects a hostNetwork pod decides what that pod sends too, and only that pod's, not the rest of the node's: its drops by name always, and its rules that decide every packet where it says `spec.hostNetwork: true`. `@tc_ingress(pods)` reads what crosses a pod's veth, and a hostNetwork pod's packets cross none: they leave by the node's uplink, from the node's address, as the node's own do. So on each node the agent puts the policy's rules of `@tc_ingress(pods)` into the uplink's `@tc_egress` as well, selecting the pod by the cgroup kubelet made for it: every socket is made in the cgroup of the process that opens it, and every process of the pod's containers is in a cgroup below the pod's. For the drops by name nothing changes in how the policy is written:

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: agents-no-tiktok
spec:
  namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
  podSelector: {matchLabels: {app: node-agent}}   # a hostNetwork DaemonSet
  tables:
    blocked: ["tiktok.com", "*.tiktok.com"]
  policy: |
    table blocked { kind = fqdn  max = 10000  source = "/etc/f/blocked.txt" }
    endpoints pods
    @tc_ingress(pods)
    allow if conntrack(pkt).state in [established, related] and not l7
    drop if pkt.dst_port == 443 and tls.sni in blocked
```

The node agent's connections to a blocked name are reset; another hostNetwork pod on the same node, and the node's processes (kubelet, the container runtime), connect as before, and none of their connections is held. Its pods that are not hostNetwork are decided at their veths, as always. A pods block that decides every packet does the same for the hostNetwork pods it selects when the policy asks for it with `hostNetwork: true`:

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: agents-out
spec:
  namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
  podSelector: {matchLabels: {app: node-agent}}   # a hostNetwork DaemonSet
  hostNetwork: true   # its rules below decide those pods' packets too
  tables:
    ours: ["203.0.113.0/24"]
  policy: |
    table ours {
      kind = cidr4
      max = 64
      source = "/etc/f/ours.txt"
    }
    endpoints pods

    @tc_ingress(pods)
    allow if conntrack(pkt).state in [established, related]
    drop if pkt.proto == tcp and pkt.dst_port == 25
    allow if pkt.dst_ip in ours
    default drop
```

The node agent reaches 203.0.113.0/24, never on port 25, and nothing else outside its node; it answers the connections it accepts (they are `established`); the node and its other hostNetwork pods are untouched. On the uplink's `@tc_egress` the agent writes `drop if pkt.cgroup in fwp_agents_out_9f19_cg and not (conntrack(pkt).state in [ established , related ]) and (pkt.proto == tcp and pkt.dst_port == 25)` and the `default drop` as `drop if pkt.cgroup in fwp_agents_out_9f19_cg and not (...) and not (pkt.dst_ip in fwp_agents_out_9f19_ours)`, with the tunnel's or WireGuard's envelope left alone where the node has one (`and not (pkt.proto == udp and pkt.dst_port == 8472)` after the selector). What else holds:

- **The cgroup is the socket's.** A socket belongs to the cgroup of the process that made it, from then on. A socket the pod made and handed to another process stays the pod's; a process that left the pod's cgroups keeps its sockets as the pod's and opens new ones as wherever it went (only a privileged container can leave its cgroups, and such a container can do anything to the node). A connection the kernel or another process opens for the pod (an NFS mount, a CSI driver, the container runtime pulling its image) is not the pod's.
- **What leaves the uplink as it is, the tunnel's device and WireGuard's**: the pod's packets out of the cluster, to other nodes' own addresses and, natively routed, to other nodes' pods, at the uplink's `@tc_egress`; *since 0.19*, through the tunnel (`routing: tunnel`), its packets to other nodes' pods at the tunnel's device's `@tc_egress`, where the stack routes them with the pod's socket and the rules read them before they are encapsulated: the policy's rules that decide every packet (with `hostNetwork: true`), and its rules by name, held there by the same park as at the uplink, so the pod's connections to other nodes' pods are decided as natively routed. At the uplink they leave inside the node's VXLAN (UDP to port 8472), which still carries the pod's socket, and the rules leave that envelope alone rather than read the node's header as the pod's. *Since 0.19* the same through WireGuard (`encryption: wireguard`, tunnel or not): the pod's packets to other nodes' pods go into the node's WireGuard device with its socket, and the device's `@tc_egress` decides them before they are encrypted, the per-packet rules by the pod's cgroup and the rules by name in the same park, read from the IP header (the device is an L3 device, [FWL_V04_SPEC.md § L3 devices](FWL_V04_SPEC.md#l3-devices-rules-on-a-device-with-no-link-layer)); at the uplink they leave encrypted inside WireGuard (UDP from and to the `wireguard-port`), which the rules leave alone. Where the policy's per-packet rules read conntrack state, the device's `@tc_ingress` tracks each connection to the node's own addresses as it arrives through WireGuard (another node's pod connecting to a selected pod that serves on the host network, which the uplink sees only encrypted), so the pod's answers read `established` there, as they do at the uplink. Not decided, and not `PARTIAL` (it is where the packet goes, not a rule left out), as for the node's own rules: what the pod sends to a pod on the same node (it goes into that pod's veth, whose `@tc_egress` and NetworkPolicy decide it as for anything delivered there; the packet still carries the pod's socket there, but that hook is the receiving pod's), and to the node's own addresses or the loopback (it never leaves the node, and f has no hook on `lo`). So the same policy decides the pod's connections to another node's pods natively routed, through the tunnel and through WireGuard.
- **Per packet only with `hostNetwork: true`.** Without the field (absent is false) a policy's rules that decide every packet leave the hostNetwork pods it selects alone, as through 0.18, so a policy written before 0.19 decides on 0.19 what it decided before, whatever its selectors select: a `podSelector: {}` with a `default drop` does not start to drop what f's own agent, kube-proxy or a static control plane's API server and etcd send. That is not `PARTIAL`: where such a policy selects a hostNetwork pod on a node and has such rules, the agent says so once in its log (`policy: FirewallPolicy agents-out: its rules that decide every packet (lines 10, 12) do not apply to the hostNetwork pod it selects on this node (monitoring/agent-x7), whose packets cross no veth; spec.hostNetwork: true puts them at the node's uplink for those pods`). Its drops by name decide those pods either way, as below.
- **Its rules that decide every packet, as at the veth.** With `hostNetwork: true`, the rules of `@tc_ingress(pods)` above its first rule by name, and a `default drop`, go among the uplink's FirewallPolicy rules, after the policy's own of `@tc_egress(uplink)` and before every rule by name (the node's and the pods'), each as the veth reads it with `pkt.cgroup in` the policy's table where the veth reads its selector: an `allow` above a rule is `not (A)` in it, `l7` the policy's own hold predicate, written out. A drop drops, a `count`, `log` and `remember` do what they do (a `remember`'s table and a counter are the policy's, the same at the veth and the uplink), and a `limited by rate_limit(...)` counts the hostNetwork pods' packets in a bucket of its own at the uplink, apart from the pods' at their veths. The drops by name follow, with the allows above them carried in as at the veth. With Layer 7 or without: a node without it leaves the rules by name out (`PARTIAL`, as for every pod), and its rules that decide every packet decide the pod's.
- **Answers, as at the veth.** A FirewallPolicy reads every packet, the answers to connections the pod accepted among them: a `default drop` drops those too unless the policy says `allow if conntrack(pkt).state in [established, related]`, as at a pod's veth. To read them as `established`, the uplink's `@tc_ingress` tracks every connection to one of the node's own addresses as it arrives (`pkt.to_box`), the nodes' envelopes left out, on the nodes whose uplink holds such a policy's rules that read `conntrack(pkt)`: one conntrack entry for each connection the node accepts, which ages as any does. A connection the pod accepted before the policy came to the node was not tracked, and a policy that drops what is not `established` cuts it, once (at a pod's veth every connection is tracked from the first).
- **Not read for the pod.** A rule that reads the sender's address (`pkt.src_ip`, `pkt.src_ip6`, a rate limit `per=src_ip`) cannot mean for a hostNetwork pod what it means at a veth: the pod sends from the node's address, as every hostNetwork pod and the node do. Such a rule above the rules by name (with `hostNetwork: true`), or a rule by name or an allow the rules by name carry (with the field or without), leaves out every rule of that part for the pod's packets, and the policy is `PARTIAL` on the pod's node, saying which line (`its rules of @tc_ingress(pods) (lines 4, 7) do not decide the connections of the hostNetwork pod it selects on this node (shop/agent): line 5 reads the sender's address, which for a hostNetwork pod is the node's`); at the veths the rule decides as written. With `hostNetwork: true`, a `@tc_egress(pods)` block, what is delivered to the selected pods, does not decide what reaches a hostNetwork pod, which arrives at the node's uplink from the wire before any socket of the pod's is known: `PARTIAL` on its node as well (`its rules of @tc_egress(pods) (line 6) do not decide what is delivered to the hostNetwork pod it selects on this node (shop/agent): ...`). What the node receives is decided in `@tc_ingress(uplink)`, for the node and every hostNetwork pod alike. The policy's `proxy to` hands none of the pod's connections over (the node's own connections are not handed to a proxy), and says so.
- **Seen on kind** (`tests/e2e/kind_l7.py`, L21, natively routed and with the tunnel and WireGuard): a policy that allows established flows and the first web server's addresses, drops TCP 80 and drops the rest by default, selecting one hostNetwork pod of two on each node. Without `hostNetwork: true` it was in force and not `PARTIAL`, the selected pod on each node reached both web servers on 80 and 443 in both families as before, `f-agent explain` allowed it, and each node's agent named the field in its log. With the field, from the selected pod on each node, both families, the web server answered on 443 and nothing on 80, and the second web server nothing; from the other hostNetwork pod beside it, and from the node itself, the second web server answered. A selected pod serving on the host network was answered from outside the cluster and from a pod on the other node, both families. `f-agent explain` said the same of each, and a policy reading the sender's address with a `@tc_egress(pods)` block was `PARTIAL` on both nodes, giving both reasons. To a pod on the other node (L23), with a policy selecting the same pod that drops TCP 80 per packet and `evil.allowed.test` by name: natively routed, through the tunnel and through WireGuard, from the selected pod, both families, the server pod answered `www.allowed.test`, reset `evil.allowed.test` within a second and never accepted port 80, while the other hostNetwork pod beside it and the node itself reached it by every name and port; the policy's first drop on the node came 0.29 s (routed), 0.46 s (tunnel) and 0.39 s (WireGuard) before its `/status` said it in force; and the node's own rule by name (L18's) reset the node's connection to the server pod by `evil.allowed.test` and let `www.allowed.test` by. With f-l7 killed under such a held connection (L24), both ends were reset within a millisecond and the server read nothing, through the tunnel and through WireGuard, both families; and through WireGuard the selected pod serving on the host network was answered from a pod on the other node (L21), its answers `established` by the device's tracking.
- **Select with care.** With `hostNetwork: true`, a `podSelector: {}` without a `namespaceSelector` selects every hostNetwork pod of the cluster too: f's own, kube-proxy, a static control plane's API server and etcd. A `default drop` in such a policy decides what those send to other nodes and out of the cluster, and f's agent then reaches the API server only as far as the policy allows. Name the namespaces, or labels, the policy is for.
- **TLS and HTTP by TCP, and QUIC**, both families, as at a pod's veth: what the socket sends is the pod's whatever the protocol.
- **When f-l7 is gone** the pod's held connections fail closed, as the node's own do: both ends are reset. Only the selected pods' connections are held, so only theirs. Seen on kind (`tests/e2e/kind_l7.py` L24, natively routed and through the tunnel, both families): a selected hostNetwork pod connected to a pod on the other node, f-l7 was SIGKILLed, and the allowed ClientHello sent 1.6 s later, before f-l7 was back, was reset at both ends within a millisecond, the server having read nothing; with f-l7 up the same hello was read whole. Its rules that decide every packet are the datapath's, f-l7 or not.
- **When the pod starts.** kubelet makes the pod's cgroup as it starts the pod, before the container runtime creates the pod's sandbox and starts its containers, and the agent writes it into a table of the policy's own as soon as it is there, one table entry and no compile, so the entry is in place before the pod's first process runs. The pass the pod's scheduling starts reads the node's root cgroup (mounted read only at `/host/sys/fs/cgroup`) and most often finds the cgroup already made; for a pass that read it a moment too early the agent also watches kubelet's tree, with inotify, or where the node has no inotify instance to spare (`fs.inotify.max_user_instances`) by reading kubelet's directories every 50 ms, and writes the cgroup of a pod the policy selects the moment it appears. The policy's rules stand on every node once it selects a hostNetwork pod anywhere in the cluster, with an empty table on a node where it selects none, so a pod that comes to a node, a DaemonSet's rollout among them, costs that one entry and no compile. On kind, three pods at once beside a selected pod and three on a node where the policy selected none, each connecting to a blocked name from its first moment, 20 ms apart for 8 seconds: none of 2,334 connections was answered (natively routed; none of 2,335 with the tunnel and WireGuard), every one reset; each pod's cgroup was in the table 0.5 to 0.7 seconds before its process started, written 96 to 165 ms after kubelet made it (`tests/e2e/kind_l7.py`, L20). Without the watch, and with the rules only on the nodes where the policy selects a pod, the pods on the node where it selected none waited for a compile: 260 of their first 1,136 connections, over their first 1.6 to 1.9 seconds, reached the server. Until the agent has found every selected pod's cgroup the policy is reported `PARTIAL` there (`... do not decide the connections of the hostNetwork pod monitoring/agent-x7 yet: the agent finds no cgroup of its under the node's root cgroup ...`), and it looks again every `--resync` (about five seconds) as well. A container restart keeps the pod's cgroup; a new pod (a new uid) has a new one.
- **Asking.** `kubectl f explain --from pod monitoring/agent-x7 --to 203.0.113.9:443/tcp --sni www.tiktok.com` answers for the pod as the datapath decides it: the pod sends as its node, from the node's address, and its packets carry the cgroup its sockets are in, as the node's root cgroup has it, so the uplink's rules by name hold the connection and the answer is what f-l7 decides by the name (`DROPPED by FirewallPolicy agents-no-tiktok, rule 1 (line 5: drop if pkt.dst_port == 443 and tls.sni in blocked), leaving by node-3's uplink at node-3`). Its rules that decide every packet answer alike (`--to 198.51.100.7:25/tcp`: `DROPPED by FirewallPolicy agents-out, rule 1 (line 10: drop if pkt.proto == tcp and pkt.dst_port == 25), leaving by node-3's uplink at node-3`), and so does the answer to a connection the pod accepted (`--from 198.51.100.7 --to pod monitoring/agent-x7:8080/tcp`): it leaves by the uplink with the pod's cgroup, `established` where the policy allows that. From a hostNetwork pod the policy does not select, or `--from node NAME`, the same question is allowed; where the node has no cgroup of the pod yet, or its table does not hold it, the answer is the node's, as the connection would be ([explain.md](explain.md#running-it)).
- **cgroup v2 only.** On a node whose cgroups are v1, or hybrid (v1 controllers with v2 at `unified`), a socket's cgroup does not say which pod made it, and the policy is reported `PARTIAL` there with the reason; its rules by name are in force for its other pods.
- **How many.** Each such policy costs the uplink's `@tc_egress` program of every node a map once it selects a hostNetwork pod anywhere in the cluster, and more for what its rules read in the datapath (a table of addresses or ports); past the kernel's 64 the last such policies (in order of name) are left out of the uplink, every rule of theirs there, and reported `PARTIAL` on the nodes where they select a pod. At most 24 put their rules by name there on a node (the park tells f-l7 which of them a socket is under in 24 bits); a 25th's rules by name are left out and `PARTIAL`, and its rules that decide every packet, which no copy carries, stay. On the agent's widest uplink (`agent/tests/test_stack_budget.py`, `test_insn_budget.py`, the `-hostnetpkt` shapes): one policy with three such rules, its rules by name and the allow carried in, beside one with a `default drop`, takes the uplink's `@tc_egress` from 46 maps to 50, and four with a `default drop` to 54; its `@tc_ingress`, which then tracks the node's own connections, keeps its 48 maps and takes the verifier 118,074 instructions on 6.6.164 where it took 100,691. The verifier walks that `@tc_egress` in 218,847 instructions beside the node's own rules by name, where it took 148,533 without them, and 224,255 with the four (Linux 6.12); 324,334 and 329,331 on 6.6.164, where it took 259,128 (33% of the verifier's 1,000,000). Through the tunnel the same rules stand at the tunnel's device's `@tc_egress` too, whose maps the agent counts against the 64 as the uplink's: from 6 maps to 25 in the shape above (21 with the node's own rules by name alone, which stand there too) and 29 with the four, and the verifier walks it in 130,546 instructions on Linux 6.12 and 117,508 on 6.6.164 with the four, where it took about 1,430; the uplink's are as they were. Through WireGuard (*since 0.19*) they stand at the WireGuard device's `@tc_egress` likewise, counted the same way: 15 maps with the node's own rules by name alone, 19 beside the per-packet pair and 23 with the four, which the verifier walks in at most 118,634 instructions on Linux 6.12 and 103,360 on 6.6.164 (it loads in about 55 ms and 44 ms); its `@tc_ingress`, which then hands off, checks the servers' replies and tracks the node's own connections, takes 20 maps and 5,068 instructions (4,290 on 6.6.164), where the handoff alone took 7 and 828. The uplink's, the tunnel's and the pods' objects are the same code as without it.

An FQDNPolicy with `tls` that selects a hostNetwork pod is said in the agent's log and does not decide it: an FQDNPolicy admits what its names allow and the pod's NetworkPolicy isolation drops the rest, and a hostNetwork pod, which is the node to every NetworkPolicy, has no isolation and learns no addresses by DNS. Use a FirewallPolicy that selects it.

**Not covered.** As for [Names in TLS](#names-in-tls): Encrypted Client Hello shows the provider's outer name (`cloudflare-ech.com`), not the real one; HTTP/2 connection coalescing and TLS session resumption to another name on a connection already allowed are not seen; `http.host` is the first request's, and a keep-alive connection's later requests are not read.

### Handing connections to a proxy

*Since 0.18.* A FirewallPolicy may hand what the selected pods send to some ports to a proxy of yours (Squid, HAProxy, Envoy, an egress gateway) instead of letting it out on its own: `proxy to <upstream>`. f-l7 on the node ends each such connection itself, reads its first bytes for the name, and opens a connection to the proxy that starts with a PROXY protocol v2 header: the pod's address and port, the destination the pod asked for, and the name (the TLS server name, else the HTTP `Host`). The proxy decides the rest, by name or by anything it knows, and the pods need no proxy settings. It is a gateway's [`proxy to`](howto/hand-connections-to-your-proxy.md) at the pods' veths.

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: shop-egress
spec:
  namespaceSelector:
    matchLabels: {kubernetes.io/metadata.name: shop}
  podSelector: {}
  upstreams:
    squid:
      service: {namespace: egress, name: squid}
      port: 3128
  policy: |
    endpoints pods

    # What the selected pods send.
    @tc_ingress(pods)
    allow if conntrack(pkt).state in [established, related] and not l7
    drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
    proxy to squid if pkt.proto == tcp and pkt.dst_port in [80, 443]
```

Every connection a `shop` pod opens to port 80 or 443 goes to `egress/squid` on 3128, with the PROXY v2 header first, unless its name is under `tiktok.com`, which is reset as any [drop by name](#dropping-by-name-tls-sni-and-http-host) is. `kubectl f policy test` checks it as any policy, and its tests can say `l7: {state: terminate}` after the SYN of a connection the policy hands over.

**By name and by destination** (*since 0.18*). A `proxy to` may also read the name and the destination, and hand over only some of a port's connections:

```
  policy: |
    endpoints pods
    @tc_ingress(pods)
    allow if conntrack(pkt).state in [established, related] and not l7
    allow if pkt.dst_ip in [10.0.0.0/8]
    proxy to squid if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni ends_with ".example.com"
```

A name under `example.com` goes to the proxy; any other name on 443 goes on to the destination the pod asked for, from the node, as the node's masquerade would have sent it; `10.0.0.0/8` is not touched at all, nor is any pod, node or link-local address (below). Written `proxy to squid if pkt.proto == tcp and pkt.dst_port == 443 and pkt.dst_ip in [203.0.113.0/24]`, only connections to that range are handed over.

- **The upstream** is `spec.upstreams`, by the name the program's `proxy to` uses: a `service` (`{namespace, name}`; the agent resolves it to the Service's ClusterIP, IPv4 where it has one, and `fd` connects to that from the node, which f's own [Services translation of the node's sockets](#without-kube-proxy), or kube-proxy, sends to a ready endpoint) or an `address`, and the `port` the proxy reads PROXY v2 on. `mode` may be left out or say `proxy_v2`; `mode: transparent`, a gateway's leg from the client's own address, is refused: in a cluster the proxy pod's answers to a pod's address are routed to that pod, never back to f-l7 on the node that connected from it. The program declares no `upstream` (refused, saying where it goes). A new ClusterIP is a compile on every node; a new endpoint behind it is nothing.
- **What it hands over: the selected pods' TCP connections its condition takes.** A FirewallPolicy's `proxy to` reads `pkt.proto`, the destination (`pkt.dst_port`, `pkt.dst_ip`, `pkt.dst_ip6`, against literals or the policy's fed tables) and the name (`tls.sni`, `http.host` and the rest of `tls.*` and `http.*`); not the source, which is the selectors'. Names the policy wants reset go in drops by name above it, which f-l7 decides on its own end of the connection before it hands it over; names for the proxy to judge are the proxy's configuration.
- **What is ended on the node, and what goes on directly.** The node ends a selected pod's connection when the rule's destination part takes it (its ports and addresses, read at the SYN): with no name in the rule, each of those goes to the proxy. With a name, every connection to the rule's ports and addresses is ended on the node, since the name comes after the handshake; f-l7 hands to the proxy those whose name the rule takes, and **connects the rest onward to the destination the pod asked for, from the node's own address**, and relays them. **Only where the node would have given the destination its address anyway**: a rule by name never ends a connection to an address the node does not masquerade pods' connections to: a pod (on this node or another), any node's address, the cluster's ranges (every node's pod range, `cluster-cidrs`), a link-local address (169.254.0.0/16, such as a cloud's metadata service, and fe80::/10), loopback and multicast, nor any destination of a family the node does not masquerade (`masquerade`, `masquerade6`). The agent adds those exclusions itself: every address the cluster knows (its ipcache: each pod's and node's address) and every range the masquerade leaves untranslated (each node's pod range and addresses, `cluster-cidrs`), which it writes into the same table for the purpose, so the exclusion costs the pods' program no map. Such a connection is not ended on the node: it keeps the pod's address, and is decided as it would be without the policy, by the destination's NetworkPolicy among the rest (a pod's policy that refuses the client still refuses it, whatever its name). `fd` refuses the same destinations itself when f-l7 asks for an onward leg, and any destination the node would not route out of the masquerading uplink (another node's address the cluster does not list, reached through the tunnel or WireGuard, among them), whatever the policy says (`broker_refused_onward` in `fctl l7`, and of it `broker_refused_onward_route` for the route; f-l7 resets the connection and a drop names the rule). So the connections a rule by name does not hand over leave the node only toward destinations that would have seen the node's address anyway, which is what a destination outside the cluster sees when the node masquerades its pods (the default). On a node that does not masquerade a family, a rule by name hands over none of that family's connections, and the policy is reported `PARTIAL` saying so. A rule with no name (by port, by destination) hands every connection it ends to the proxy, an in-cluster destination too (it is the proxy's own connection that reaches it, from the proxy's pod), and never connects one onward.
- **What decides the rest.** A connection ended on the node that the proxy does not take is decided as it would have been without the FirewallPolicy: by the policy's later rules by name, then an FQDNPolicy's `tls` names (an FQDNPolicy with `requireSNIMatch` resets a name it does not list, on a connection only its names admit), then what the pod's NetworkPolicies admit, which the datapath reads for f-l7 at the SYN and keeps in the connection's entry ([kubernetes-internals.md § Handing connections to a proxy](kubernetes-internals.md#handing-connections-to-a-proxy)). Only the connection handed to the proxy skips the FQDNPolicy's names: they are the proxy's to judge.
- **Which pods.** Only the selected pods' connections are ended on the node: while the policy hands connections over, the datapath reads the selected pods' addresses at the SYN (a table of each family, which the agent keeps), so another pod's connection to the same ports goes out as before, untouched, or held for some other policy's name. Do not select the proxy's own pods: their connections would be handed to themselves.
- **NetworkPolicy and FQDNPolicy decide first.** The connection is ended on the node only after the pod's egress NetworkPolicy (and FQDNPolicy, and the destination pod's ingress NetworkPolicy, for a destination in the cluster) admitted it to the destination the pod asked for: what they refuse is refused before f-l7 sees a byte, and the proxy is never asked. An FQDNPolicy's `tls` names are not checked on a connection handed to the proxy (the name is the proxy's to judge); the addresses its names resolved to still are, and its names decide the connections the proxy does not take (above). A connection to a ClusterIP is handed over with the backend it was translated to as its destination.
- **The proxy's side.** The connection to the proxy is the node's (from the node's address): a NetworkPolicy on the proxy's pods admits the nodes. The proxy reads PROXY v2 on that port ([the howto](howto/hand-connections-to-your-proxy.md) has HAProxy, Envoy and Squid), and connects onward itself; nothing f does steers its own connections.
- **What it costs.** Every byte of a connection ended on the node passes f-l7 twice in user space (a relay), on the node of the pod: the ones handed to the proxy, and with a rule by name the ones connected onward directly too. f-l7 holds the connections it ends: a restart of f-l7, or of the f pod, resets them, and while f-l7 is gone a selected pod's new connection the rule's destination part takes is refused (fail closed, as every held connection is in a cluster). A restart of the `fd` container alone is not one of f-l7's (*since 0.19*): the connections it relays go on, and a new one waits for the next `fd` (at most 60 s) rather than being refused or reset, as on a gateway ([FWL_V04_SPEC.md § Handing a connection to a proxy](FWL_V04_SPEC.md#handing-a-connection-to-a-proxy-proxy-to), "fwd restarting"); measured with a real `fd` and f-l7 on a gateway, not yet on kind.
- **What it needs.** Layer 7 on the node (`kubectl f install --l7`, the chart's `l7.enabled`), as rules by name do; no privilege beyond what the DaemonSet has: `fd` makes the listeners, the policy route (`l7.terminate_mark`, `0x2000` in a cluster, a bit no tunnel stamp and no kube-proxy mark uses, to table 247) and the `sk_lookup` program, and connects to the proxy; f-l7 still runs with no capability ([kubernetes-internals.md § Handing connections to a proxy](kubernetes-internals.md#handing-connections-to-a-proxy)).

**When a node cannot hand them over, it fails closed and says so** (`PARTIAL`: the Event `FirewallPolicyPartlyEnforced`, `f_agent_firewall_policies{state="partial"}`, `kubectl f status`), with the reason: without Layer 7, the rest of the policy is in force and the connections the `proxy to` could hand over are dropped at the pods' veth (by its destination part: the name cannot be read there, so a rule by name drops every connection to its ports and addresses); with Layer 7, an upstream that does not resolve (`Service egress/squid does not exist`, `has no ClusterIP`, `has no TCP port 3128`) or a node whose pods' program would be past the kernel's 64 maps (the widest shape: dual stack with both ipBlock families, NodePorts, drop events and flow records, and an FQDNPolicy's `tls` beside a `proxy to`, by port or by name, and another FirewallPolicy by name that reads a fed table; a rule by name costs no map more than one by port, and fits beside `tls` alone; the agent counts before it writes) has f-l7 reset them instead. Nothing a `proxy to` names goes out directly without the agent saying so.

**Seeing it.** `kubectl exec -n kube-system ds/f -c fd -- fctl l7` says, under `handoff.proxy`, whether the node is terminating (the listeners, the routes, the `sk_lookup` program, what the broker served and refused); f-l7's counters say what became of each connection (`f_l7_terminated_total{result}`, `f_l7_terminated_open`); with `flow-records` on, a handed connection is a flow record with its name, and a drop above the proxy is a drop event naming the FirewallPolicy, as for any drop by name.

### Checked before it is in force

Each node's agent checks every FirewallPolicy before writing it into the node's text (`agent/f_agent/firewall.py`, `check`):

1. the spec's shape and selectors;
2. the program, through fwl's parser and analyzer, the same compile any `.fw` gets;
3. what a node can embed (the refusals above);
4. **its own tests**, through fwl's specification and interpreter [oracles](glossary.md#the-three-oracles) (`fwl test` without the BPF oracle: no clang, no kernel, and the same answer on every node).

A policy that fails is not put in force, and **the version that last passed stays in force**, across restarts of the agent too (`/var/lib/f/agent/firewall.json`). A new policy that fails has nothing in force. Each version is checked once per agent, not every pass. `kubectl f policy test FILE...` runs the same check offline, with the BPF oracle too where the kernel allows it, in this process where kubectl-f is installed beside f-agent (the `.deb`, the compiler image), else in the compiler image of its release with docker or podman (`--image`, `--engine`), with no network and no cluster. Exit 0 when every policy passes, 1 when one is refused. There is no admission webhook: `kubectl f policy test` in CI is the gate before `kubectl apply`, and the agents are the gate after it. `f-agent firewall test FILE...` is the same command inside the agent's container.

**When it compiles.** A FirewallPolicy's program is code, so creating one, changing its `policy` or deleting it is a compile and a load on every node it selects, as the node's configuration is. Everything else is table writes: a pod selected or no longer, a namespace relabelled, `spec.tables` changed. A cluster with no FirewallPolicy has exactly the text it had before they existed. What a policy learned is kept across those compiles: a learned table keeps its name, and `fd` adopts its pinned map across a reload and its own restart (FWL_V04_SPEC.md § Tables, "Persistence"), so a ban survives any other policy's change. Changing a learned table's `kind` or `max`, or renaming the policy, starts it empty.


### When a FirewallPolicy is refused

- One ERROR line per version and node (and again from each new agent pod, after a restart or an upgrade, while the version stays refused): `firewall: FirewallPolicy <name> is refused on node <n>: <reason>; the version that last passed (digest <d>) stays in force` (or `nothing of it is in force`).
- A Warning Event `FirewallPolicyRefused` on the FirewallPolicy, one from each node that checks it. *Since 0.15* `kubectl describe firewallpolicy <name>` shows them under Events (through 0.14 the Events carried no uid, which `describe` matches on, so it showed `<none>`; they are in the namespace `default`, as for any cluster-scoped object: `kubectl -n default get events --field-selector involvedObject.kind=FirewallPolicy`). The same holds for the `...NotEnforced` Events on NetworkPolicies and FQDNPolicies and `NetworkPolicyStale` on the Node.
- `kubectl get firewallpolicy` shows each one's `VERSION` (its generation, which every change to the spec raises) and age; `-o wide` adds the pod and node selectors. Whether each node has it in force is `kubectl f status`, not the object: FirewallPolicy has no `status` yet.
- `f_agent_firewall_policies{state=...}`: `enforced`, `previous` (refused; the version that last passed is in force), `refused` (nothing of it in force), `skipped` (left out of this node's policy), `partial` (*since 0.18*: in force but for its [rules by name](#dropping-by-name-tls-sni-and-http-host), which this node cannot enforce; Event `FirewallPolicyPartlyEnforced`), and *since 0.19* `pending` and `unknown`, below. *Since 0.19* the metric counts each policy as `/status` says it at the scrape, below, where it counted the agent's pass before the node's policy with it was loaded, and had no `pending`. Alert on anything but `enforced` (a `pending` that lasts minutes is a node stuck in a load). `f_agent_fqdn_policies{state=...}` (*since 0.19*) counts the FQDNPolicies the same way.
- `/status` and `kubectl f status`: the node is not healthy while one is refused, and says which, why and what is in force instead.
- **In force means in the datapath** (*since 0.19*). `/status` lists a FirewallPolicy under `enforced`, and `kubectl f status` counts it `in force`, only once `fd` runs the bundle that carries its current version (or, while that is refused, the version that last passed), by the bundle `fd` reports in the packet path: a version that changes the node's text is compiled and loaded first, a second or a few on a busy node, and until `fd` has loaded it the policy is under `pending`, with the reason (`the node's policy with this version is being compiled and loaded`) and what of it is in force meanwhile (`the previous version`, or `none` for a new policy); the FIREWALL column says `1 pending`, and the node stays healthy. A version that changes only the policy's tables is in force once `fd` has written them, as it writes a table batch into the maps the running programs read before it answers. A deleted policy stays under `pending` (in force: `the deleted version`) until `fd` runs the bundle without it, and is gone from `/status` only then. If the compile or the load fails, the policy is refused on that node, saying so (`fd refused to load the node's policy with it (...)`), with what of it is in force, which is what the running bundle carries. If `fd` runs another bundle than the one the agent loaded (it started again on its last-known-good), each such policy is refused, in force `unknown`. Through 0.18 `/status` said a policy in force as the agent's pass took it, before the compile: on kind, a node's first drop came 2.3 s (natively routed) to 3.2 s (tunnel and WireGuard) after its `/status` said the policy in force; it now comes before (0.2 to 0.5 s), the policy `pending` for 3 to 4 s (`tests/e2e/kind_l7.py` L21).
- **FQDNPolicies too** (*since 0.19*). `/status` lists them by `namespace/name` under `fqdn`'s `enforced` (with each one's version, the spec's digest, in `digests`, as `firewall` has for the FirewallPolicies), `pending` and `refused`, by the same rule: in force once `fd` runs the bundle and the tables with the policy's current version, pending while they are compiled, loaded or written, refused when the node's policy or its tables with it were refused (`fd refused the node's tables with it (...)`), and a deleted one pending until `fd` runs the bundle without it. A name added to or taken out of a policy is a table write, in force once `fd` has written it. Through 0.18 an FQDNPolicy was said in force with the NetworkPolicies, whatever its version. `kubectl f status`' FQDN column counts them (`1 in force, 1 pending`); a refused one is a problem of the node.
- **Rules by name, once f-l7 decides by them** (*since 0.19*). A FirewallPolicy's rules by name and an FQDNPolicy's `tls` names are decided by f-l7, which `fd` hands the new ruleset and tables a moment after it answers the load or the table write (the handoff, or a table delta, at once or merged into one send at the end of 100 ms). A version with rules by name is said `enforced` only once f-l7 says it holds the table generation `fd` sent it with them (`fd`'s status, `l7.handoff.table_sends.held`); until then it is `pending`, `f-l7 is taking the node's ruleset and tables with this version`, in force: `all of it, its rules by name as f-l7 had them before`. On kind f-l7 took a reload's ruleset 16 to 47 ms after `fd` answered the load (and decided each connection by the ruleset its program was compiled with, which `fd` offers it 0.4 to 0.6 s before), and a table write's delta within 2 ms. While f-l7 is not deciding at all (not connected, or its heartbeat stale) nothing waits for it: each zone's fail mode decides every connection it holds, closed by default, so a name a version refuses is refused with the rest, and the node's problems say f-l7 is down. An f-l7 or `fd` from before 0.19 says no such generation, and its node says the version in force once `fd` holds it, as before.
- **When f-l7 refuses them** (*since 0.19*). f-l7 refuses a ruleset or tables that do not read, or that are past its bound on table entries (the chart's `l7.maxTableEntries`, `kubectl f install --l7-max-table-entries`; none by default), keeps what it held, and says so to `fd` (`l7.handoff.table_sends.refused`), so the versions that came with it are `refused`, not pending forever: `f-l7 refused the node's tables with it (<why>)` for a table write, in force: `all of it, its rules by name as f-l7 had them before`; `f-l7 refused the node's ruleset and tables with it (<why>)` for a reload's handoff, in force: `all of it but its rules by name: f-l7 holds no ruleset of the node's policy, and resets every connection held for a name`. A refused handoff refuses every version with rules by name on the node, as the programs `fd` runs hold connections for a ruleset f-l7 does not have, and its `l7` container is not Ready meanwhile. Each is a problem of the node, counted `refused` by `f_agent_firewall_policies` and `f_agent_fqdn_policies`, logged once (`l7: FirewallPolicy <name> is refused on node <n>: ...`) and said by a Warning Event on the policy (`FirewallPolicyRefused`, `FQDNPolicyNotEnforced`), and by a Normal one (`FirewallPolicyEnforced`, `FQDNPolicyEnforced`) once f-l7 takes it after all: the next table write or reload within the bound. A version sent after the refusal is pending until f-l7 answers it. When `fd` or f-l7 starts again meanwhile, no version is judged by what the one before said. `fd` numbers its table sends from 1 in each process and says the epoch they are numbered in (`l7.handoff.table_sends.epoch`): a version waited for in another epoch is `refused` when f-l7 refused the handoff of the new `fd` (every version's), else `pending` until the agent waits again in the new numbering, which it does as soon as f-l7 has said what it holds of the new `fd`: while a version waits, the agent's loop asks `fd` every half second whether it answers in another epoch (the loop may not have seen `fd` go at all) and makes a full pass then. While `fd` is down its programs stay attached (`on_stop: keep`) and f-l7, its heartbeat still beating, decides held connections by the ruleset and tables it holds; the new `fd` loads the same bundle and tables from disk and hands f-l7 the same ruleset, so `pending` there is the agent tying its wait to the new numbering, not another version deciding. A newly connected f-l7 holds nothing of the `fd` before (it says generation 0 until it takes a handoff or the tables whole, and asks for the tables whole rather than apply a delta to tables another `fd` numbered); until it says what it made of the handoff it was given (`told`), the versions with rules by name are `pending`, though the heartbeat the f-l7 before it beat looks fresh for a moment. A refused handoff is the node's refusal whether f-l7 beats its heartbeat or not: an f-l7 started again that refused its first handoff holds no ruleset and beats none, and the row says `all of it but its rules by name: f-l7 holds no ruleset, and each zone's fail mode decides every connection held for a name`; after `fd` started again with its first handoff refused, f-l7 still decides by the ruleset and tables the `fd` before handed it, which the programs of the same bundle stamp their copies with, and the row says `all of it, its rules by name as f-l7 had them before fd started again`. While `fd` does not answer, such a version is `unknown`. Seen on kind (`tests/e2e/kind_l7.py` L27, natively routed, with the tunnel and WireGuard, and `--refusal-only`; two nodes each, `/status` sampled about once a second, each node timed from the first sample in which `fd` answers and f-l7 has said what it holds, which L27 fails past 3 s): in force, `fd` restarted for the first time since the pods rolled was `unknown` for the 1.6 to 2.2 s it was down, then `pending`, and in force 0.3 to 1.2 s after f-l7 held the new `fd`'s handoff; against the images before the half-second question, the agent's loop had not seen `fd` go, and the version stayed `pending` until its next full pass (`--full-resync`, up to 300 s: 143 and 153 s in one run, past the 180 s watched in another). A container started again within ten minutes of its last start waits out the kubelet's back-off (`back-off 10s restarting failed container=fd`, then 20 s), which kept `fd` down 10 to 12 s at its second restart and 20 to 22 s at its third, and is nearly all of the 16.6 to 18.7 s a second restart took before; the agent was in force within 1.2 s of f-l7 there too. With a table write refused, `fd` restarted was `unknown` while it was down and refused again in the first sample after f-l7 refused the new `fd`'s handoff (the new `fd`'s generation 1, f-l7 holding 0 of it), the table's first name reset and the second answered; f-l7 restarted was in force by the fail mode for the moment it was not connected and refused again 2.2 to 3.3 s after the restart began, both names reset; in force, f-l7 restarted stayed in force. Against the images before the epochs, the refused version stayed `pending` (180 s watched) after `fd` started again, and read in force about a second after f-l7 did, both for good. f-l7 tries a handoff it refused again with the tables `fd` sends after it, so a policy brought back within the bound by a table write alone is taken then. `kubectl -n kube-system exec <f pod> -c fd -- einheit-f show l7` says how many entries f-l7 holds and its bound (`f_l7.table_entries`, `f_l7.max_table_entries`). Seen on kind (`tests/e2e/kind_l7.py` L26, natively routed, through the tunnel, and with the tunnel and WireGuard), with the bound 20 past what f-l7 held: a FirewallPolicy's table grown past it by a table write was refused on both nodes 0.3 to 0.5 s after `kubectl apply`, with the reason, the problem, `kubectl f status` exiting 1, the metric and a Warning Event from each node, while the tables before decided; back within it, in force 0.4 to 1.6 s after the apply, and a Normal Event from each; past it with a rule added, the reload's handoff refused 2.9 to 3.1 s after the apply (the compile and the load), every FirewallPolicy with rules by name on the node refused with it, f-l7 not Ready, and a name no rule drops not answered; back within it by a table write alone, in force 0.4 to 1.8 s after the apply, the refused handoff taken with the new tables (six runs, two nodes each).
- **Measured** (`tests/e2e/kind_l7.py` L22, natively routed and with the tunnel and WireGuard): from each node's `/status` saying a version in force (polled every 50 ms) to the first connection a pod there had reset by the name it refuses (a ClientHello every 50 ms): a FirewallPolicy's new rules by name, 0.26 to 0.50 s before it (the compile and the load: pending 2.5 to 3.0 s); a rule added to it (a compile), 0.20 to 0.51 s before; a name added to its table (a table write), 0.06 s before to 0.03 s after; a new FQDNPolicy's `tls`, 0.05 s before to 0.04 s after (pending 2.7 to 3.3 s); a name taken out of it (a table write), 0.08 s before to 0.02 s after: the last three within the probe's period of the "in force", none later than 0.04 s after it (four runs, two nodes each). Through 0.18 a table write and an FQDNPolicy's change had nothing to wait for in `/status` (the reset came 0.07 to 0.12 s, and a new FQDNPolicy's 2.7 to 3.1 s, after `kubectl apply`). A script that waits for `enforced` at the version it applied (or for `kubectl f status --wait`, which since 0.19 also waits while a node says one `pending`) can test the policy as soon as it is said.

A policy with `uplink` blocks needs the node's uplink zone, which the node has whenever `masquerade`, `nodeports` or WireGuard is on, and masquerade is on by default. On a node with all three off the policy is left out whole (`skipped`, with the reason) rather than enforced in part. A text the compiler or the verifier refuses whole (a program that passed its checks and still does not load) is [a policy that cannot be enforced](#when-a-policy-cannot-be-enforced): the node keeps what it runs, `f_agent_policy_stale` is 1, and every NetworkPolicy, FQDNPolicy and FirewallPolicy changed since gets its `...NotEnforced` Event, until the text changes.

### Seeing what a policy does

`f-agent explain` names a FirewallPolicy's rule where one decided ([explain.md](explain.md)); `f-agent simulate` and `kubectl f simulate` answer the same question with FirewallPolicies proposed in local files or left out, and say which policy decided ([simulate.md](simulate.md)). `count` rules are in `f_policy_counter_packets_total` under their prefixed names, and fd's `table list` (`f_table_entries`) counts what a learned table holds. With `drop-events: "on"`, `kubectl f drops` names the FirewallPolicy, its rule as written and the learned table it read for every packet a policy dropped (*since 0.14*; through 0.13 such a drop read `other ... policy <ns>/-`):

```
$ kubectl f drops --in demo
kind-worker2  2026-12-04T22:41:07Z  firewall demo/client -> demo/web:80/tcp  FirewallPolicy web-guard rule 0 (drop if pkt.src_ip in banned; learned table banned)  (delivered to demo/web: pods tc_egress rule 0, line 146)
```

### Seeing and lifting a ban

What a policy's `remember` wrote is on each node, in the datapath alone. *Since 0.14* `kubectl f bans` lists it from every node, with each entry's age and the time its `ttl` has left, and `kubectl f unban` deletes an entry now, on every node:

```
$ kubectl f bans
kind-worker2     web-guard                banned           10.244.1.5                               12s ago, 48s left of 60s
$ kubectl f unban demo/client             # or an address: 10.244.1.5
lifted 10.244.1.5 from web-guard's banned on node kind-worker2
```

`--policy` and `--table` (the table as the policy names it) narrow both, `--node` asks one node; `unban` takes addresses, or pods as `namespace/name` (every address the pod has). An unban lifts the ban, it does not exempt the source: the next packet the policy's `remember` matches bans it again. On a node, `f-agent bans` in the agent container is the same, and `einheit-f show table <name>` / `einheit-f table forget <name> <address>` in the `fd` container take the node's own table names (`fwp_<policy>_<hash>_<table>`, in `einheit-f show tables`). fd lists a learned table's live entries with `table list` and deletes them with `table forget` (control opcode 31); through 0.13 it listed none, and a ban could only wait out its `ttl`.

### Limits

- **No GeoIP.** The agent's bundle carries no GeoIP database, so `geoip()` is refused.
- **No identities.** A policy selects pods with its selectors and cannot read the agent's identity tables; "from the pods of namespace X" is a NetworkPolicy's to say.
- **Tier 1 only**, and an `allow` whose condition reads the same at every later rule (above).
- **A rate limit is exact unless it says otherwise**: `limited by rate_limit(N, ...)` fires once the node has counted `N` in the second, whichever of its CPUs the packets arrived on. `precision=per_cpu` counts on each CPU instead, `N` per CPU, which is cheaper only against one source flooding every CPU at once ([07-rate-limiting.md](fwl/07-rate-limiting.md#precision-one-budget-or-one-per-cpu)). Through 0.10 every limit was per CPU.
- **The agent runs the tests on the interpreter**, which agrees with the BPF objects on the fwl corpus and on the agent's own text with a policy embedded (`agent/tests/test_firewall.py`, as root); `kubectl f policy test` adds the BPF oracle where it can load programs.
- **No status on the object.** Whether a policy is in force is per node, in Events, metrics and `/status`; the FirewallPolicy's own `status` is not written.
- **Drops by name** ([above](#dropping-by-name-tls-sni-and-http-host)) only in `@tc_ingress(pods)` and `@tc_egress(uplink)`; only on nodes with Layer 7 (elsewhere the rest of the policy is in force and the agent says so); failing closed while f-l7 is gone, for every pod's connections to the ports they name, and beside an FQDNPolicy's `tls`, to the ports it names too.
- **`proxy to`** ([above](#handing-connections-to-a-proxy)) hands the selected pods' connections to a proxy by port, destination and name; a connection it ends on the node and does not hand over goes on from the node's address, not the pod's; from the node's address to the proxy; failing closed, and saying so, where a node cannot hand them over.
- **One Event per node** for a refused version, and one more from each new agent pod on it: a policy every node refuses is reported by every node, and again after each rollout of f.

## Gateway API: TLS passthrough

*Since 0.18.* f is a Gateway API implementation for one kind of route: `TLSRoute` on a `TLS` listener in `Passthrough` mode. A connection to the Gateway's address is sent, by the name its ClientHello asks for, to a backend Service's endpoints, with its TLS session untouched: the backend's certificate, the backend's keys, f reading nothing past the name. It needs Layer 7 on the nodes (`kubectl f install --l7`, the chart's `l7.enabled`) and a load balancer that gives a Service of type LoadBalancer an address (f's own [LoadBalancerPool](loadbalancer.md), MetalLB, or a cloud's).

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: f
spec:
  controllerName: f.einheit.dev/gateway
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: edge
  namespace: shop
spec:
  gatewayClassName: f
  listeners:
    - name: tls
      port: 443
      protocol: TLS
      tls: {mode: Passthrough}
      allowedRoutes:
        namespaces: {from: All}
---
apiVersion: gateway.networking.k8s.io/v1
kind: TLSRoute
metadata:
  name: api
  namespace: shop
spec:
  parentRefs: [{name: edge}]
  hostnames: [api.example.com]
  rules:
    - backendRefs:
        - {name: api, port: 443, weight: 9}
        - {name: api-canary, port: 443, weight: 1}
```

The Gateway API's CRDs come from its release (`kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml`; `TLSRoute` is in the standard channel since 1.5). `kubectl get gateway -n shop edge` shows the address once it is programmed; a client connecting to it with `api.example.com` as its server name reaches `api` nine times in ten and `api-canary` once.

**What f serves, and what it says it does not:**

- **Listeners.** `TLS` in `Passthrough` mode, on any port. Any other protocol (`HTTP`, `HTTPS`, `TCP`, `UDP`) is `Accepted: False`, `UnsupportedProtocol`, and `tls.mode: Terminate` (the default when `tls` is left out) is `UnsupportedValue`: f does not terminate TLS. Two listeners on one port of different protocols or modes are both `ProtocolConflict`, two with one hostname `HostnameConflict`. A listener's `allowedRoutes.kinds` may name `TLSRoute` alone (another kind is `ResolvedRefs: False`, `InvalidRouteKinds`); `allowedRoutes.namespaces` is honoured (`Same`, `All`, `Selector`). A Gateway whose every listener is refused is `Accepted: False` (`ListenersNotValid`) and `Programmed: False` (`Invalid`), and gets no Service and no address. A Gateway mixing a TLS passthrough listener with HTTP listeners is served for the TLS one only; give the HTTP listeners to a proxy's Gateway ([ingress.md](ingress.md)).
- **Addresses.** With no `spec.addresses` the load balancer picks the Gateway's address, one of each family on a dual-stack cluster. *Since 0.19*, `spec.addresses` asks for them: entries of type `IPAddress` (or no type, which is `IPAddress`), one of each family at most, asked of the load balancer in the order written. The Gateway then has those families alone (its Service is `SingleStack`, or `RequireDualStack` for two) and `status.addresses` lists what the load balancer gave. f's own [LoadBalancerPools](loadbalancer.md) are asked by the annotation they read, `f.einheit.dev/lb-address`, put on the Gateway's Service; an address must be in a default pool (`default: true`: the Service has no `loadBalancerClass`) and free. What the Gateway says when it cannot have them, as the Gateway API asks:
  - an entry of another type (`Hostname`, `NamedAddress`, anything else) or with a `routability`: `Accepted: False`, `UnsupportedAddress`, naming it, and the Gateway gets no Service (so no address) until it is taken out;
  - an address outside every pool the Service may use, or one another Service holds (addresses are not shared, and the Service holding it keeps it): `Programmed: False`, `AddressNotUsable`, with f's allocator's words (`198.51.100.1 is in no LoadBalancerPool this Service may use`); so is a second address of one family (the first is asked), a family the cluster's nodes have no address of, and a value that is no IP address;
  - an address the load balancer has not given yet: `Programmed: False`, `AddressNotAssigned`, saying what the Service has meanwhile.

  An entry of type `IPAddress` with no value leaves that address to the load balancer. **If the Gateway also has `f.einheit.dev/lb-address` in `spec.infrastructure.annotations`, `spec.addresses` wins**: the Service gets the addresses `spec.addresses` names, and the annotation asks only while `spec.addresses` names none. With MetalLB or a cloud's load balancer, `f.einheit.dev/lb-address` is not read: ask for the address in that load balancer's own annotation in `spec.infrastructure.annotations`, and list it in `spec.addresses` too, which then says `Programmed: True` once the load balancer gave it (and `AddressNotAssigned` while it gave another). Changing a Gateway's first family (asking for an IPv6 address alone where its Service's first family is IPv4) makes its Service again, so the Gateway's old address goes and connections to it are reset.
- **Routes.** A route attaches to the listeners its `parentRefs` name (`sectionName`, `port`) that allow it and whose hostname intersects one of its own (`NoMatchingParent`, `NotAllowedByListeners`, `NoMatchingListenerHostname` otherwise). A name is matched exactly or by a wildcard (`*.example.com` takes `a.example.com` and `a.b.example.com`, never `example.com`). The most specific listener hostname decides first, then within it the most specific route hostname as the route wrote it, then the oldest route, then by namespace and name, as the Gateway API orders them; a name the chosen listener takes and none of its routes do is reset, as is a name no listener takes and a ClientHello with no name.
- **Backends.** `backendRefs` are Services (another kind is `ResolvedRefs: False`, `InvalidKind`), with a `port`; one in another namespace needs a `ReferenceGrant` there from `TLSRoute`s of the route's namespace (`RefNotPermitted` without, `BackendNotFound` for one that does not exist). Weights split connections between them; within one, its ready endpoints share evenly. The share of a reference that does not resolve, or of a Service with no ready endpoint, is reset: the route is still attached, as the Gateway API says.

**How a connection goes.** The Gateway's address is a LoadBalancer Service the agent makes (`f-gw-<gateway>-<hash>`, in the Gateway's namespace, owned by it and deleted with it, labelled `f.einheit.dev/gateway`; the Gateway's `spec.infrastructure` labels and annotations are carried over, so a load balancer reads what it needs there). Its endpoints are the nodes, at a node port of f's own per listener port (29000 to 29999): f's Services translation sends a connection to the Gateway's address there, from outside the cluster, from a pod, or from a node, as for any LoadBalancer Service. On every node with Layer 7, `fd` listens on those node ports and f-l7 accepts the connection, reads its ClientHello's name, picks a backend by the routes and the weights, and connects to it **from the node's own address**; it then moves the bytes both ways unchanged. The node port is open on every node with Layer 7 (`<node address>:<node port>` reaches the Gateway too, as a NodePort would): keep 29000 to 29999 free of host-network listeners.

- **The backend sees a node's address**, never the client's: the connection to it is the node's. A NetworkPolicy isolating the backends must admit the nodes (an `ipBlock` of the nodes' addresses; a node's traffic to its own pods is always admitted). PROXY protocol to the backend is not sent.
- **Every byte passes f-l7 in user space** on the node that accepted it (as `proxy to`'s relay does): not the datapath's speed. f-l7 holds the connections; a restart of f-l7, or of the f pod, resets those on its node.
- **`fd` started again loses no connection** (*since 0.19*): a crash, the container restarted, the kubelet's back-off between restarts. f-l7 holds the node ports' listeners while `fd` is away and accepts on none of them, so the node's kernel queues a new connection (its handshake completes, its ClientHello waits) rather than reset it; nothing is routed meanwhile, as f-l7 has no broker to open a leg with and the routes are the next `fd`'s to give. The new `fd` takes the listeners back from f-l7 (the same sockets, what they queued with them) and the agent sends it the routes as soon as it answers; the connections that waited are then routed by those routes. A listener the routes no longer name is closed, what it queued reset; one they add is opened. The connections already relayed go on throughout. Meanwhile the agent leaves the node's EndpointSlices for the Gateway as they were, for up to 60 s while `fd` does not answer and 5 s after it answers again, so the Services translation does not take the node out and put it back (which, measured on kind with `fd` restarted on both nodes, left a connection through the Gateway's address unanswered for 30 s in each of four runs, a held one in two). A connection waits as long as `fd` is away and the routes take to come (the kubelet's back-off of 10 s or 20 s included), at most 60 s (`f-l7 --gateway-hold-ms`), after which f-l7 closes the listeners and resets what waited. Measured with a real `fd` and f-l7 (`tests/system/test_l7_gateway.py --only gwapi`, two client threads a family opening one TLS connection after another, two held open): `fd` stopped and started 3.7 s later, the routes sent 1 s after that, 0 of 1,065 connections failed (before: 872 refused and 4 reset over the 4.7 s), the longest waited 4.7 s, and the held ones carried bytes both ways throughout; `fd` killed and started 1.5 s later, 0 of 1,070 (before: 475 refused), on Linux 6.12; on Linux 6.6, 0 of 1,112 and 0 of 1,122. On kind (`tests/e2e/kind_gateway.py` G11 and G12, two nodes, `fd` restarted on both, back Ready 4.3 to 8.7 s later, about 20 connections a second to each node's port and to each of the Gateway's addresses, both families, natively routed and through the tunnel): in seven runs one connection held open to a node port was reset once and nothing else failed (none refused, none unanswered), the longest a connection waited 0.9 to 2.3 s. With an `fd` and an f-l7 of different builds in one pod (one from before this), the Gateway behaves as before: new connections refused for one to two seconds around the restart (about 30 at each target), then served.
- **Fail closed.** While f-l7 is gone on a node, `fd` does not listen on the node ports there (a SYN is reset by the node's kernel, and connections it had queued are reset), and the node's EndpointSlice for the Gateway goes not ready, so the Services translation sends new connections to the other nodes. A node without Layer 7 is never an endpoint. With no node serving it, the Gateway is `Programmed: False` (`Pending`).
- **Status** is written by one agent at a time (the Lease `f-lb/gateway`). `kubectl exec -n kube-system ds/f -c fd -- fctl status` says under `l7.handoff.gateway` which node ports the node listens on and how many legs to backends fwd opened and refused (`legs_opened`, `legs_refused`); f-l7's counters `gw_accepted`, `gw_routed`, `gw_no_route`, `gw_no_backend`, `gw_refused`, `gw_deadline` say what became of each connection, `gw_held` and `gw_hold_expired` how many waited for an `fd` started again and how many of those were reset because none came in time; `kept` in `fd`'s status counts the listeners it took back from f-l7.

**Verified** on kind, natively routed and through the tunnel, both families, `spec.addresses` among it (`tests/e2e/kind_gateway.py`), and with the Gateway API's own conformance suite for `TLSRoute` ([kubernetes-internals.md § Gateway API TLSRoute](kubernetes-internals.md#gateway-api-tlsroute)).

## Operating

**Seeing what f does.**

- `kubectl f status`: every node's health, in one table. *Since 0.15*, for an f container that crashed or is not ready, it also prints the last error in the container's log. *Since 0.19* its FIREWALL and FQDN columns count each node's FirewallPolicies and FQDNPolicies in force, pending and refused by the versions that node's datapath and f-l7 decide by ([Checked before it is in force](#checked-before-it-is-in-force)), and `--wait` waits while a node says one pending.
- When something is wrong: [troubleshooting-kubernetes.md](troubleshooting-kubernetes.md) goes from the symptom to the command that finds the cause, and `kubectl f sysdump` (*since 0.15*) collects status, logs, settings, policies and events into one file for a bug report, without Secrets.
- Metrics: every node's agent serves Prometheus metrics at `:9890/metrics`, and the pods carry the `prometheus.io` scrape annotations. [observability.md](observability.md) lists every metric and the alerts worth having.
- Why was this dropped: with `drop-events: "on"`, `kubectl f drops` (*since 0.14*; before, `kubectl -n kube-system exec <f pod> -c agent -- f-agent drops` on each node) lists the recent policy drops from every node, with the pods on both ends and what refused them: the NetworkPolicies, or the FirewallPolicy and its rule ([observability.md](observability.md#seeing-drops-why-was-this-dropped)).
- What a FirewallPolicy has banned: `kubectl f bans`, and `kubectl f unban` to lift a ban now ([Seeing and lifting a ban](#seeing-and-lifting-a-ban)).
- What would happen to a packet: `kubectl f explain --from pod NS/A --to svc NS/B:PORT/tcp` names every hook on both nodes and the rule that decided ([explain.md](explain.md)). *Since 0.15* either end may be a workload, `deploy/NS/NAME` (or `sts`, `ds`, `rs`, `job`): one of its running pods stands for it. `kubectl f simulate ... --policy FILE` asks the same with FirewallPolicies you have not applied yet ([simulate.md](simulate.md)).
- Which connections pods make: *since 0.12*, with `flow-records: "on"`, `kubectl f flows` lists them as they open, from every node ([observability.md](observability.md#seeing-flows-which-connections-pods-make)).

```
$ kubectl -n kube-system logs ds/f -c agent           # compiles, table writes
$ kubectl -n kube-system logs ds/f -c fd | grep audit # every table write
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show endpoints
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show table iso_in
```

**Restarts are not outages.** When `fd` stops cleanly (a DaemonSet update, `kubectl delete pod`), every pod's veth stays policed by the last policy, and the next `fd` adopts it. Measured with a 1 kHz stream between two pods across a restart: no packet lost. While no `fd` runs, nothing changes: a new pod waits (the kubelet retries) and policy changes wait for the new `fd`.

**A node whose agent is down takes no new pods** (*since 0.15*). f-cni keeps attaching pods while `fd` runs, but only the agent gives a pod its identity, and until it does the pod is isolated: it would come up Ready and cut off. So the agent taints its node `f.einheit.dev/agent-not-ready:NoSchedule` when it starts, and removes the taint with its first pass, seconds later; a crash before that pass (a value of `f-cni-config` it refuses, say) leaves it there. It also taints the node when `fd` has not answered for 15 s, and removes it when `fd` answers again. `NoSchedule` evicts nothing: the pods already there keep running on the datapath `fd` holds. A rolling update restarts one node's agent at a time, so it holds at most that node, for as long as its agent takes to start. The taint is the chart's `readyTaint` (`kubectl f install`: the default); `readyTaint: ""` turns this off. Uninstalling removes it from each node whose agent runs to its end, and `kubectl f uninstall` also removes it from any node whose agent was crashlooping and never got to; after `helm uninstall` with such an agent, `kubectl taint nodes --all f.einheit.dev/agent-not-ready-` removes what is left.

**A pod deleted without the runtime telling f** (a runtime crash, a node reset) takes its veth with it. `fd` notices the link go and frees the pod's address within a few hundred milliseconds.

## Upgrading

Install the new release's `kubectl f`, then run `install` again with the same options:

```
$ pipx install --force \
    "git+https://github.com/einheitdev/f@v<new>#subdirectory=kubectl-f"
$ kubectl f install --platform kind
```

With Helm, from the values file you keep in git: `helm upgrade f oci://ghcr.io/einheitdev/charts/f --version <new> -n kube-system -f values.yaml`. Avoid `--reuse-values`: it carries the old release's values forward, including the old chart's defaults, so a default the new chart changes or a value it adds does not reach you, and mixing it with `--set` drops whatever an earlier `--set` set. With the manifest: apply the new release's `f-cni.yaml`.

The DaemonSet rolls one node at a time, and pods keep their network through it (above). Each node's new agent compiles the node's policy again with the new release's `fwl` when the bundle it finds on the node was compiled by another one (its manifest's `fwl_version`; a bundle from before 0.18.2 records none), so a fix in the datapath is in force once the roll is done, with no change to a policy (*since 0.18.2*). Its log says `compiled again by fwl ...`; if the compile or load fails the node keeps the bundle it ran, and `kubectl f status` lists it as a problem of the node. With Helm, wait for it as [§ With Helm](#with-helm) says (`rollout status`, then `kubectl f status --wait`): `--wait` alone does not. Read the release notes (`docs/RELEASE_v<new>.md`) first: they say what changes.

Upgrade one minor release at a time (0.13 to 0.14, then 0.14 to 0.15): each release's upgrade check runs from the release before it, and only that step is tested ([Compatibility and support](#compatibility-and-support)).

## Rolling back

Read the newer release's notes first: each says what a rollback to the release before it loses (`docs/RELEASE_v<new>.md`, "Rolling back to ..."). Then:

1. **Back up the policies.** A rollback can take the chart's protection of the CRDs away (below), and deleting a CRD deletes every policy of its kind:

   ```
   $ kubectl get firewallpolicy,fqdnpolicy -A -o yaml > policies.yaml
   ```

2. **Roll back.** With Helm, `helm rollback f <revision> -n kube-system` (`helm history f -n kube-system` lists the revisions), or `helm upgrade` with the older `--version` and your values file. With `kubectl f`, install the older release's `kubectl f` with pipx and run `kubectl f install` again with the same options. With the manifest, apply the older release's `f-cni.yaml`. The DaemonSet rolls node by node as on an upgrade.

3. **Put `keep` back on the CRDs** (Helm only). The CRDs carry `helm.sh/resource-policy: keep` from the 0.14 chart on, so `helm uninstall` leaves them. A rollback to a chart that did not have it, 0.13 or older, applies that chart's CRDs and takes the annotation away, and a later `helm uninstall` deletes both CRDs and every FirewallPolicy and FQDNPolicy without a word. Put it back by hand after such a rollback:

   ```
   $ kubectl annotate crd firewallpolicies.f.einheit.dev \
       fqdnpolicies.f.einheit.dev helm.sh/resource-policy=keep
   ```

   *Since 0.15* `kubectl f status` warns when a CRD a Helm release owns lacks the annotation, with this command.

4. **Check it.** `kubectl -n kube-system rollout status ds/f`, then `kubectl f status` (with the older release's `kubectl f`, or this one's, which notes the version skew) and `kubectl f connectivity test`. Features the older release does not have are gone: a FirewallPolicy or FQDNPolicy that uses one is refused, and says so in `kubectl f status`.

## Compatibility and support

What each release was tested on, from its release check ([conformance.md](conformance.md)) and the platform runs ([gke.md](gke.md), [eks.md](eks.md)). Nothing else has been run; other versions are likely to work but are not claimed.

| f | Kubernetes | kernel | where |
|---|---|---|---|
| 0.18.3 | 1.37.0 | 6.12 (the kind host) | kind v0.33.0, two nodes: the release check, the upgrade from 0.18.2 with each node's recompile and filtering by name throughout, the Helm install, ingress-nginx and Envoy Gateway, filtering by name, `proxy to` with HAProxy, Gateway API `TLSRoute` |
| 0.18.2 | 1.37.0 | 6.12 (the kind host) | kind v0.33.0, two nodes: the release check, the upgrade from 0.18.1 and from 0.18.0 through 0.18.1 with each node's recompile, the Helm install, ingress-nginx and Envoy Gateway, filtering by name, `proxy to` with HAProxy, Gateway API `TLSRoute` |
| 0.18.1 | 1.37.0 | 6.12 (the kind host) | kind v0.33.0, two nodes: the release check, the upgrade from 0.18.0, the Helm install, ingress-nginx and Envoy Gateway, filtering by name, `proxy to` with HAProxy, Gateway API `TLSRoute` |
| 0.18.0 | 1.37.0 | 6.12 (the kind host) | kind v0.33.0, two nodes: the release check, the upgrade from 0.17.0, the Helm install, ingress-nginx and Envoy Gateway, filtering by name, `proxy to` with HAProxy, Gateway API `TLSRoute` |
| 0.17.0 | 1.37.0 | 6.12 (the kind host) | kind v0.33.0, two nodes: the release check, the upgrade from 0.16.0, the Helm install, ingress-nginx and Envoy Gateway |
| 0.16.0 | 1.37.0 | 6.12 (the kind host) | kind v0.33.0, two nodes: the release check, the upgrade from 0.15.1, the Helm install, ingress-nginx and Envoy Gateway |
| 0.15.1 | 1.37.0 | 6.12 (the kind host) | kind v0.33.0, two nodes: the release check, the upgrade from 0.15.0, the Helm install |
| 0.15.0 | 1.37.0 | 6.12 (the kind host) | kind v0.33.0, two nodes: the release check, the upgrade from 0.14.0, the Helm install |
| 0.15.0 | 1.37.1 | 6.18.62 (Amazon Linux 2023) | EKS, three nodes, tunnel and WireGuard |
| 0.15.0 | 1.36.4 | 6.12.110 (Container-Optimized OS) | GKE Standard, three nodes, `kubectl f install` and the Helm chart |
| 0.14.0 | 1.37.0 | 6.12 (the kind host) | kind v0.33.0, two nodes: the release check, the upgrade from 0.13.0, the Helm install |
| 0.13.0 | 1.37.0 | 6.12 | kind, the release check and the upgrade from 0.12.0 |
| 0.11.0 | 1.37.1 | 6.18.62 (Amazon Linux 2023) | EKS, three nodes, tunnel and WireGuard |
| 0.11.0 | 1.36.4 | 6.12.110 (Container-Optimized OS) | GKE Standard, three nodes |

- **Kernels:** f asks for Linux 6.6 or later with cgroup v2 ([Installing](#installing)); 6.12 and 6.18 are the kernels it has run on in these checks.
- **Kubernetes:** 1.36 and 1.37, as above. f reads only GA APIs (core `v1`, `apps/v1`, `networking.k8s.io/v1`, `discovery.k8s.io/v1`) and its own `v1alpha1` CRDs.
- **Upgrades:** from the release before, one minor release at a time. Skipping one (0.12 to 0.14) is not tested.
- **Rollbacks:** to the release before, as each release's notes describe ([Rolling back](#rolling-back)).
- **Support:** best effort, for the latest minor release only, as [SECURITY.md](../SECURITY.md) says: fixes, security fixes included, go into the next release, not into older ones. f is pre-1.0; its CRDs are `v1alpha1` and may change between minor releases, which the release notes then say.
- **Security posture:** what runs privileged, with which capabilities, host paths and RBAC, and what is and is not signed: [security.md](security.md).

## Switching CNIs

**Removing f.** `kubectl f uninstall` (*since 0.13*) removes what `kubectl f install` applied: the DaemonSet first, waiting until every node's f pod has cleaned up, then the settings, the RBAC and the CRDs (`--keep-crds` keeps the CRDs, and with them your FQDNPolicies and FirewallPolicies; `--dry-run` lists what it would delete and, *since 0.14*, how many policies deleting the CRDs takes with them, naming a few). With Helm, `helm uninstall f -n kube-system`; `kubectl f uninstall` refuses a Helm install and says so. With the manifest of the release you installed:

```
$ kubectl delete -f \
    https://raw.githubusercontent.com/einheitdev/f/v0.18.3/deploy/k8s/f-cni.yaml
```

Deleting the CRDs, which `kubectl f uninstall` without `--keep-crds` and `kubectl delete -f` do, deletes every FQDNPolicy, FirewallPolicy and LoadBalancerPool with them. `helm uninstall` does not, *since 0.14*: the chart's CRDs carry `helm.sh/resource-policy: keep`, so Helm leaves them, and every policy, in place and says so ("These resources were kept due to the resource policy"). Through 0.13 `helm uninstall` deleted them and every policy without a word; back them up first (`kubectl get firewallpolicy,fqdnpolicy -A -o yaml > policies.yaml`) when removing a 0.13 chart. To delete them after a `helm uninstall`: `kubectl delete crd firewallpolicies.f.einheit.dev fqdnpolicies.f.einheit.dev`. As each node's f pod stops, it checks that the DaemonSet is really being deleted, and only then removes `/etc/cni/net.d/05-f.conflist`, `/opt/cni/bin/f-cni` and its routes, and detaches everything. An update is not a deletion, so it keeps them. If the pod cannot ask the API, it keeps everything and says so in its log; remove the two files by hand.

After the removal:

- `net.ipv4.ip_forward` is lowered. The next CNI or the node's own configuration raises it; on a bare node, `sysctl -w net.ipv4.ip_forward=1`.
- `net.ipv6.conf.all.forwarding` is as it was before `fd` lowered it (`fd` lowers it while it is not filtering and gives it back, at an uninstall once everything is detached).
- Running pods keep f's veths and addresses, now unpoliced, until they are recreated. Recreate them (`kubectl rollout restart`, or drain each node) once the next CNI is installed.
- **Without kube-proxy, Services stop at once**, and the cluster's DNS with them (it is a Service): f was what translated them, and nothing does until the next CNI or a kube-proxy runs. A pod that resolves a name gets `bad address` from the moment f's pods go. `kubectl f uninstall` says so when it finds no kube-proxy (*since 0.14*). Install the next CNI right after, or keep kube-proxy running through the switch.
- f's pins under `/sys/fs/bpf/f` go at the next reboot (`rm -rf /sys/fs/bpf/f` removes them now). `/var/lib/f` (identities, the policy history) is left.

**Installing f in another CNI's place.** Remove the other CNI as its documentation says, including what it leaves in each node's kernel and its file in `/etc/cni/net.d` (a file that sorts before `05-f.conflist` wins), then install f and recreate the pods. **Every pod loses its network from the old CNI's cleanup until it is recreated on f**, and Services and DNS stop with it when the old CNI translated them (no kube-proxy): plan it as an outage, half a minute on two kind nodes ([From Cilium](#from-cilium) has the runbook and the measurement). `fd` refuses to attach to a veth that already runs another program, so a pod still on the old CNI is left alone rather than policed twice. `kubectl f install` refuses a cluster where another CNI still runs, and the agent reports another CNI's devices and configuration files it finds on its node (*since 0.15*).

**Coming back to f** after removing it is a plain install.

**From `kubectl f` to Helm, keeping your policies.** Helm refuses to install an object it does not own, and a CRD `kubectl f install` applied is not Helm's: through 0.13, `helm install` after `kubectl f uninstall --keep-crds` failed with `CustomResourceDefinition "firewallpolicies.f.einheit.dev" ... exists and cannot be imported into the current release: invalid ownership metadata`, and the only way through was to back up the policies, delete the CRDs and re-apply. *Since 0.14*, `kubectl f uninstall --keep-crds` labels the kept CRDs as Helm's release `f` in `kube-system` (`app.kubernetes.io/managed-by: Helm`, `meta.helm.sh/release-name: f`, `meta.helm.sh/release-namespace: kube-system`), so the chart's `helm install f ... --namespace kube-system` adopts them, and every policy stays:

```
$ kubectl f uninstall --keep-crds
$ helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.3 \
    --namespace kube-system ...       # the settings, as in "With Helm"
```

Under another release name, add `--take-ownership` (Helm 3.17 and later) to the `helm install`; with a `kubectl f uninstall --keep-crds` of 0.13, label the CRDs as above by hand (`kubectl label crd ... app.kubernetes.io/managed-by=Helm`, `kubectl annotate crd ... meta.helm.sh/release-name=f meta.helm.sh/release-namespace=kube-system`) or use `--take-ownership`.

**Why the chart's CRDs are in `templates/`.** Helm installs a chart's `crds/` directory only when the CRD is missing and never changes or deletes it, which is what an adopting install wants; but it never upgrades it either, and moving the CRDs out of `templates/` would make `helm upgrade` from a 0.13 chart, whose release owns them there, delete both CRDs, and every policy, as objects the new chart no longer has. So they stay in `templates/`, where `helm upgrade` keeps their schema current, and carry `helm.sh/resource-policy: keep`, which Helm honours on `helm uninstall` and on any upgrade that drops them. `helm upgrade` from 0.13.0 to this chart was checked on kind with a FirewallPolicy and an FQDNPolicy in place: both CRDs and both policies stayed, the CRDs gained the annotation, and `helm uninstall` then kept them (2026-12-05, with the 0.14.0-dev images).

### From Cilium

`helm uninstall cilium` stops Cilium's agent and leaves its datapath in every node's kernel: the `cilium_host`, `cilium_net` and `cilium_vxlan` devices, every pod's `lxc` veth with Cilium's tc programs on it, its pins under `/sys/fs/bpf`, its `05-cilium.conflist`, and with `kubeProxyReplacement` its socket load balancer, cgroup programs such as `cil_sock4_connect` on the node's root cgroup. Pods keep working on those leftovers until something removes them. `fd` refuses to start beside the socket load balancer and crashloops with `sockets: connect4 on /host/sys/fs/cgroup already runs 'cil_sock4_conne' (id ...), which is not f's; refusing to translate the node's sockets on top of another load balancer`. Cilium's CRDs and every CiliumNetworkPolicy stay too, and [f enforces none of them](#ciliums-policies).

f and Cilium cannot share a node, so the switch is cluster-wide, and **every pod is cut off from Cilium's cleanup until it is recreated on f**. With Cilium's kube-proxy replacement, Services and DNS stop for the same time. Measured on kind, this runbook's outage was **22 s**. Run steps 3 to 5 back to back, because the outage lasts until the pods are recreated.

1. **Back up and translate Cilium's policies.** `kubectl get cnp,ccnp -A -o yaml > cilium-policies.yaml`. Write their NetworkPolicies ([Cilium's policies](#ciliums-policies)) and apply them now: Cilium enforces NetworkPolicy too, so they are in force before, during and after the switch. Keep the FirewallPolicies and FQDNPolicies for step 5, since their CRDs come with f.
2. **Remove Cilium.** `helm uninstall cilium -n kube-system`. Traffic still flows, on Cilium's leftovers.
3. **Run Cilium's own cleanup on every node.** The outage starts here.

   ```
   $ kubectl apply -f cilium-cleanup.yaml
   $ kubectl -n kube-system rollout status ds/cilium-cleanup
   ```

   The file is [`deploy/k8s/cilium-cleanup.yaml`](../deploy/k8s/cilium-cleanup.yaml) in f's repository. Set its image to the Cilium release that ran first (it ships `quay.io/cilium/cilium:v1.20.5`). Its init container runs `cilium-dbg post-uninstall-cleanup --all-state`, which is what Cilium's own `cleanState` runs: it removes the devices, the socket load balancer, the pins and the CNI configuration. It then fails if a `cilium_` device or a `cil_` cgroup program is still there, so `rollout status` returns only once every node is clean. `kubectl -n kube-system logs -l app=cilium-cleanup -c cleanup` shows what each node had before and after. Draining and rebooting each node does the same, more slowly.
4. **Install f** (`kubectl f install --platform ...`, or `helm install` as in [With Helm](#with-helm)), then `kubectl f status --wait`.
5. **Recreate every pod not on the host network**, CoreDNS among them, then apply the FirewallPolicies and FQDNPolicies:

   ```
   $ kubectl get pods -A -o json | python3 -c '
   import json, sys
   for p in json.load(sys.stdin)["items"]:
     if not p["spec"].get("hostNetwork"):
       print(p["metadata"]["namespace"], p["metadata"]["name"])' |
     while read ns pod; do
       kubectl -n "$ns" delete pod "$pod" --wait=false
     done
   ```

   `kubectl rollout restart` of each Deployment, DaemonSet and StatefulSet does the same, but more slowly.
6. **Remove the rest:** `kubectl delete -f cilium-cleanup.yaml`, then Cilium's CRDs, which deletes every CiliumNetworkPolicy with them (step 1 backed them up): `kubectl delete crd -l io.cilium.k8s.crd.schema.version`.

**Measured** (2026-12-05) on kind v0.33.0 with Kubernetes 1.37.0, one control-plane node and one worker, Cilium 1.20.5 from its Helm chart (`kubeProxyReplacement=true`), f 0.15.0-dev, a client pod with a CiliumNetworkPolicy, and two probes. A prober pod curled a Service five times a second, and a node curled the same Service's ClusterIP four times a second. Steps 2 to 5 took 28.6 s: the uninstall 6.4 s, the cleanup 2.6 s, `kubectl f install` 16.7 s until both nodes were Ready, `status --wait` 0.8 s, and recreating the pods 2.1 s. Neither probe succeeded from the cleanup (07:45:02.1) until the pods were recreated (07:45:24.4): 22.3 s for the pod and 21.4 s from the node. In a first run, the pods were recreated 20 s later, and the outage was 57 s. The translated NetworkPolicy stayed in force throughout: the client reached `web` but not the API server, on Cilium and on f.

**If f was installed before the cleanup**, `fd` crashloops on every node. *Since 0.15*, `kubectl f status` prints its last error with the step, and the agent logs `another CNI's leftovers: Cilium's datapath is still on this node (devices cilium_host, cilium_net, cilium_vxlan; ...)`. Run step 3, then delete the f pods (`kubectl -n kube-system delete pod -l app.kubernetes.io/name=f`). `fd`'s bundle guard has quarantined the bundle it failed to start twice, and a new pod's agent stages a fresh one. On kind, both nodes were Ready 46 s after the delete. Through 0.14, a node that had run f before kept refusing after the cleanup, even with a new pod, until `/var/lib/f/compiled/.load-attempt.json` was removed on it. Then recreate the pods (step 5). Before the cleanup, pods keep working on Cilium's leftovers: four minutes in the newcomer pass, the same on kind.

### Cilium's policies

f enforces neither CiliumNetworkPolicy nor CiliumClusterwideNetworkPolicy, and `kubectl get cnp` still lists them as `VALID` after Cilium is gone. *Since 0.15*, `kubectl f install` warns, and `kubectl f status` reports a problem (exit 1), as long as any exist:

```
- 1 CiliumNetworkPolicy (shop/client-egress) and 1 CiliumClusterwideNetworkPolicy (deny-metadata) exist and are NOT enforced by f: translate them to NetworkPolicies, FQDNPolicies and FirewallPolicies, then delete them (...)
```

There is no automatic translation. Most policies map one to one:

| Cilium | f |
|---|---|
| `endpointSelector` | NetworkPolicy `podSelector` |
| `fromEndpoints` / `toEndpoints` with labels | `from` / `to` with `podSelector`; `k8s:io.kubernetes.pod.namespace: X` becomes `namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: X}}` |
| `toPorts` with `ports` | `ports` (`protocol: ANY` is two entries, TCP and UDP) |
| `fromCIDR`, `toCIDR`, `toCIDRSet` with `except` | `ipBlock` with `except` |
| `toEntities: [world]` / `fromEntities: [world]` | `ipBlock: {cidr: 0.0.0.0/0}` (and `::/0`) |
| `toEntities: [cluster]` | `namespaceSelector: {}` |
| `toServices` | `to` the Service's pods (`podSelector`) |
| `toFQDNs` (`matchName`, `matchPattern`) | [FQDNPolicy](#egress-to-dns-names-fqdnpolicy) `names` (`*.example.com`) |
| `ingressDeny`, `egressDeny` | a [FirewallPolicy](#firewallpolicy-policy-written-in-fwl) with `drop` rules |
| a CiliumClusterwideNetworkPolicy | a NetworkPolicy in each namespace, or a FirewallPolicy (cluster-scoped, `namespaceSelector`) for what it drops |
| host policies (`nodeSelector`) | a FirewallPolicy with `endpoints uplink` and `nodeSelector` |
| L7 rules (`toPorts.rules.http`, `dns`, `kafka`) | not supported: f has no per-request policy. A connection's TLS name is: [Names in TLS](#names-in-tls), and a FirewallPolicy [drops by name](#dropping-by-name-tls-sni-and-http-host) |
| `fromEntities: [host]`, `remote-node` | nothing to write: [a node's traffic to its own pods is always allowed](#what-is-not-enforced) |

The policies of the measurement above, for example. The CNP limits `client`'s egress to `web` and to DNS:

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: client-egress, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: client}}
  egress:
    - toEndpoints: [{matchLabels: {app: web}}]
      toPorts: [{ports: [{port: "8080", protocol: TCP}]}]
    - toEndpoints:
        - matchLabels:
            k8s:io.kubernetes.pod.namespace: kube-system
            k8s:k8s-app: kube-dns
      toPorts: [{ports: [{port: "53", protocol: ANY}]}]
```

Translated to a NetworkPolicy:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: client-egress, namespace: shop}
spec:
  podSelector: {matchLabels: {app: client}}
  policyTypes: [Egress]
  egress:
    - to: [{podSelector: {matchLabels: {app: web}}}]
      ports: [{port: 8080, protocol: TCP}]
    - to:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: kube-system}
          podSelector: {matchLabels: {k8s-app: kube-dns}}
      ports: [{port: 53, protocol: UDP}, {port: 53, protocol: TCP}]
```

The CCNP drops every pod's traffic to the cloud metadata address (`egressDeny` to `169.254.169.254/32`, with `enableDefaultDeny: {egress: false}`). As a FirewallPolicy:

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata: {name: deny-metadata}
spec:
  podSelector: {}
  policy: |
    endpoints pods

    @tc_ingress(pods)
    drop if pkt.dst_ip in 169.254.169.254/32
  tests:
    - name: no pod reaches the metadata address
      hook: tc_ingress
      test_packet:
        builder: >-
          tcp(src_ip="10.244.1.5", dst_ip="169.254.169.254", dst_port=80,
          syn=true)
      expected: {bpf_action: drop}
```

An egress rule in Cilium isolates the pod for egress, as in NetworkPolicy, unless `enableDefaultDeny` says otherwise. A `drop` in a FirewallPolicy isolates nothing ([How it composes](#how-it-composes-the-precedence)), which is what a deny-only Cilium policy means.

## Verified

Upstream conformance, passed / failed: kind with 0.18.3, GKE and EKS with 0.15.0 ([conformance.md](conformance.md) has every run, the skip list and the failures):

| suite | kind | GKE | EKS |
|---|---|---|---|
| NetworkPolicy | 46 / 0 | 45 / 0 | 46 / 0 |
| Services | 47 / 0 | 47 / 0 | 47 / 1 |
| DualStack | 22 / 0 | not run | not run |

Beside the suites, f's own end-to-end tests on kind cover restarts under load, scaling, masquerade, the tunnel, WireGuard, dual stack, LoadBalancers, FQDNPolicy, and an Ingress controller and a Gateway on top ([ingress.md](ingress.md)). Each is listed with its result in [kubernetes-internals.md § Verified](kubernetes-internals.md#verified).

## Not done yet

The main gaps, against "replace Cilium in a basic cluster". The full list, with the reasons, is [kubernetes-internals.md § Not done yet, in detail](kubernetes-internals.md#not-done-yet-in-detail).

- **Services:** ICMPv6 errors about an IPv6 Service flow are not translated; ClientIP affinity is per frontend, not per Service port.
- **Tunnel:** no IPv6 underlay (so no tunnel on an IPv6-only cluster) and no GENEVE.
- **NodePorts:** XDP acceleration (*since 0.15*) is experimental and off by default, unmeasured on a real NIC, and leaves IPv6, ClientIP affinity and veth uplinks (kind) to the tc hooks ([XDP NodePort acceleration](#xdp-nodeport-acceleration)). Direct server return (*since 0.12*) is IPv4, native routing, without encryption.
- **Encryption:** with `encryption: wireguard`, pods' traffic between nodes is encrypted, but traffic between the nodes' own addresses is not (the kubelet to the API server, a host-network pod to another node), as with Cilium's default. The nodes must reach each other's addresses directly, on UDP 51871: there is no relay for nodes behind NAT ([Encryption between nodes](#encryption-between-nodes)).
- **FirewallPolicy:** no GeoIP, no admission webhook (run `kubectl f policy test` in CI), no `status` on the object, Tier 1 only; drops by name only of what pods send and of the node's own connections (not in `@tc_ingress(uplink)` or `@tc_egress(pods)`).
- **Observability:** flow records are *since 0.12*; no Hubble-grade export yet; no exact per-namespace drop counts past the drop-event rate.
- **LoadBalancer addresses** (*since 0.16*; [loadbalancer.md](loadbalancer.md)): layer 2 only, so one node carries a Service's traffic and the addresses must be on the nodes' segment; no BGP, no address shared between Services, failover in seconds.
- **SCTP** is neither translated nor matched.
- **hostPort** is not served: a pod's `hostPort` is ignored, without an error. Expose a controller through a LoadBalancer or NodePort Service, or run it on the host network ([ingress.md](ingress.md#hostport-is-not-served)).
- **Beyond a CNI:** name-based TLS and HTTP policy since 0.18 ([Names in TLS](#names-in-tls)); no per-request HTTP policy (methods, paths, headers); hand-off of pods' connections to a proxy of yours, by port, destination and name, since 0.18 ([Handing connections to a proxy](#handing-connections-to-a-proxy)); no Ingress controller, and of the Gateway API only `TLSRoute` passthrough since 0.18 ([Gateway API: TLS passthrough](#gateway-api-tls-passthrough)): f is no HTTP proxy, and works with ingress-nginx and Envoy Gateway, verified in [ingress.md](ingress.md); no BGP (f gives out [LoadBalancer addresses](loadbalancer.md) itself and announces them on layer 2 only: one node carries a Service's traffic, on one segment), no cluster mesh, and no flow UI like Hubble's. Cilium has these.
- **Scale:** NetworkPolicy is two table lookups per new flow however many policies there are, but a policy over many label sets is many table entries (a table holds 1,048,576). One agent has been measured against 8,000 simulated nodes ([performance.md](performance.md#cluster-size-one-agent-against-8000-nodes-kwok)).
