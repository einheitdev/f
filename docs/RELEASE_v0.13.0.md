# f 0.13.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.13.0 fixes open Service connections being reset when the same pod also connects straight to the backend from the same port**, makes a broken install visible (an agent that cannot reach the API server says so and is not Ready), and reworks what a newcomer meets: `kubectl f uninstall`, `kubectl f status --wait`, Helm on a cluster without kube-proxy, and `explain` that says what it cannot see. f is now released under the MIT license.

## Fix: an open Service connection is no longer reset by a direct one

**Who is affected:** clusters running f 0.12.0 or earlier where a pod reaches a backend both through a Service and at the backend pod's own address and port, from the same source port: Prometheus scraping a pod it also uses through a Service, a headless Service beside a ClusterIP, or simply Linux reusing an ephemeral port for another destination. As the backend sees them, the two connections are one 4-tuple.

**What went wrong.** Through 0.12 the newer flow took the tuple. The backend answered the new SYN on its established tuple with a challenge ACK, the pod's new socket reset it, and the backend closed the open connection while the pod's socket for it heard nothing until its own timeout. In either order and either family; on kind, forced, 12 of 12 times on 0.12.0, and by chance otherwise (a pod opening a new connection every 0.5 s to a backend it also streams to through a ClusterIP passes every ephemeral port in about 25 minutes on kind's 6.12 kernel).

**Fixed in 0.13.0** as netfilter's NAT does it under kube-proxy: the newer flow leaves with another source port (61000-65535; the client's address is unchanged), and its replies get the client's own port back. Neither application sees a difference. On kind, the same forced collisions, 20 per order and family: 0 of 80 connections lost. NetworkPolicy reads addresses and the destination port, so no verdict changes; the rules, conntrack, flow records and masquerade see the port the flow leaves with. If no port is free, the newer flow takes the tuple as before; both cases are counted (`f_service_packets_total{event="moved"}` and `{event="clash"}`). Details: [kubernetes-internals.md](kubernetes-internals.md#services), "A 4-tuple two flows would share".

**What it costs**, measured with `BPF_PROG_TEST_RUN` on one CPU at a pod's `@tc_ingress`: about 5 ns more per packet of an established flow (a direct flow's packet 93 → 98 ns, a ClusterIP flow's 180 → 185 ns), about 138 ns more for the first packet of a new ClusterIP connection (738 → 876 ns), and 38 ns more per packet for the rare flow that was moved. Replies cost the same as before.

## New in 0.13.0

### An install that cannot work says so

- **The agent names an API server it cannot reach.** On a cluster without kube-proxy, an agent without `api-host` and `api-port` asks the `kubernetes` Service's ClusterIP, which nothing translates before f runs. 0.12 logged `nodes: timed out` and reported the pod Ready. 0.13 says once, as an ERROR in its log and in `kubectl f status`, that it cannot reach the API server at that address, why, and to set `api-host` and `api-port`, with a link to the docs; a 401 or 403 is named as the service account or RBAC instead.
- **The agent is not Ready before its first pass.** The agent container has a readiness probe: Ready once the agent's first pass has brought `fd` to the cluster's state. See [Upgrading](#upgrading-from-0120) for what this changes in a rollout.
- **Helm on a cluster without kube-proxy** is documented (README, [kubernetes.md § With Helm](kubernetes.md#with-helm), the quickstart): the chart needs the API server's address, which `kubectl f install` finds by itself. The chart's notes say so when they see no kube-proxy and no `config.api-host`, and print the `helm upgrade` that sets it.

### `kubectl f`

- **`kubectl f uninstall`** removes what `kubectl f install` applied: the DaemonSet first, waiting until each node's f pod has taken its CNI configuration and routes away, then `f-cni-config`, the RBAC, the identity numbering and the CRDs (`--keep-crds` keeps the CRDs and your FQDNPolicies and FirewallPolicies; `--dry-run` lists what it would delete). It refuses a Helm install and prints the `helm uninstall` instead.
- **`kubectl f status --wait`** returns once every node's agent has put in force the NetworkPolicies, FQDNPolicies and FirewallPolicies the API holds (with 0.12 agents, which do not report it, once every node is healthy). Use it between `kubectl apply` of a policy and the first test of it; the quickstart now does.
- **`kubectl f explain`** is honest about what it cannot see. A FirewallPolicy whose verdict depends on what the datapath has learned (a ban table a `remember` writes, a rate limit) is marked `[not exact: learned state]`, and an allowed answer says `ALLOWED both ways unless <source> is banned by FirewallPolicy <name> (learned state, not visible to explain)`. `DEPENDS on DNS` says explain cannot see the pod's DNS answers. `--to HOSTNAME:PORT/PROTO` resolves the name on the agent's node. Without `-v`, the why-lines no longer carry identity numbers or policy table names (`no NetworkPolicy rule admits demo/client on tcp/80`); `-v` and `--json` still do. `--help` of `explain` and `simulate` is kubectl f's own.
- **`kubectl f policy test`** numbers a failing sequence step from 1 and says its action as the test writes it: `step 5 (the fifth is dropped, ...): expected drop, got allow`, where 0.12 said `step 4 ...: expected XDP_DROP, got XDP_PASS` of a tc hook.
- **Flow records name the FQDNPolicy** that allowed a connection and its names (`FQDNPolicy demo/out[0] (example.com)`, or `(DNS)`), where 0.12 said `egress by none`. **`kubectl f flows` exits 1** and names the nodes when a node has flow records off, with how to turn them on.
- **Plain words and full URLs.** `kubectl f status` and `f-agent status` say what a problem means for the node (pods cannot start on it, Services do not work on it), the unreachable API first. `kubectl f install` says what it applies (`Applying f 0.13.0 with these settings: the DaemonSet f in kube-system, its RBAC, ...`). Every docs pointer in a hint or a log line is a URL of the running release's page, not a path in a checkout.

### License and security reporting

f is now licensed under the [MIT license](../LICENSE): the repository, the `fwl` and `kubectl-f` packages (`License-Expression: MIT`), the `.deb` (its copyright file) and the Helm chart. Releases before 0.13.0 carried no license. [SECURITY.md](../SECURITY.md) says how to report a vulnerability: privately, through GitHub's private vulnerability reporting.

### Documentation

The README opens with f's two uses, the CNI and the firewall, and says what f does not do that Cilium does. [observability.md](observability.md) is written for the person watching a cluster: status, drops and flows first, the metrics reference after. [docs/releasing.md](releasing.md) is the release procedure, and every check it runs is a script in `tests/e2e` (`release_check.py` runs them all); 0.13.0 is the first release made by it.

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy, using images built exactly as this release's:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |
| dual-stack, `nodeport-mode: dsr` | 46/0 | 47/0 | 22/0 |

On the natively routed and the WireGuard clusters every agent also compared each of its incremental passes with a full translation (`F_VERIFY_INCREMENTAL=1`): 4,615 comparisons, every one equal. Every one of f's kind end-to-end scripts passed on the same images, as did the quickstart as written ([conformance.md](conformance.md#results) has each). GKE (0.11.0: NetworkPolicy 45/0, Services 47/0) and EKS (0.11.0: 46/0, 47/1, the one failure the control plane's) were last run with 0.11.0 as released, not again for this release.

## Upgrading from 0.12.0

- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade`, or `kubectl apply -f deploy/k8s/f-cni.yaml` of this release. Nothing to edit by hand. Verified on kind, applying this release's manifest with release-built images over 0.12.0 as released, natively routed and on a dual-stack WireGuard cluster: streams through a ClusterIP, to a pod's address and through a NodePort from outside the cluster, in both families, ran through the roll with no connection lost and no pause over 0.11 s; every new connection from the roll on was answered (1,776 and 1,782), a pod the NetworkPolicy refuses was refused throughout, a connection half-closed on 0.12.0 sent again after 75 s of quiet on 0.13.0, and with WireGuard nothing crossed the wire in the clear.
- **A rollout now waits for each node's agent.** The new readiness probe makes a rolling update of the DaemonSet (one node at a time) move to the next node only once the new agent has done its first pass on this one, and `kubectl f install`'s wait end only then. A rollout therefore takes longer (the upgrade check on two kind nodes rolled in 28 s, where the same check for 0.12.0 rolled in 14 s), and one whose agents cannot work stops at the first node instead of rolling on: on a cluster without kube-proxy whose settings have no `api-host`, the first new pod stays not Ready, `kubectl rollout status` does not finish, and `kubectl f status` names the API server it cannot reach. Set `api-host` and `api-port` (`kubectl f install --platform kind` does) and the rollout carries on. `kubectl rollout status ds/f` waits the same way. (Corrected in 0.15: Helm's `--wait` does not. It counts the DaemonSet ready once all but `maxUnavailable`, one, of its pods are, so on two nodes it reports success with one node's f broken; follow `helm` with `kubectl -n kube-system rollout status ds/f` and `kubectl f status --wait`, [kubernetes.md § With Helm](kubernetes.md#with-helm).)
- **During the roll**, a node still on 0.12.0 hands a shared 4-tuple to the newer flow as before; once every node runs 0.13.0, none does. The Service flow maps keep the shapes 0.12.0 pinned, so the upgrade adopts the entries a node holds and cuts no connection.
- **Rolling back to 0.12.0** reads a flow 0.13.0 moved to another port as a Service flow, and that connection is lost; every other connection carries on.
- **Output that scripts may read changed:** `explain`'s why-lines without `-v` (identity numbers and policy table names are now `-v`'s), `policy test`'s failing step (numbered from 1, `allow`/`drop`), and `kubectl f flows`' exit status (1 when a node records no flows). `--json` keeps its fields; `explain`'s adds `learned`, and a flow an FQDNPolicy allowed now names it.

## Known limits

The limits of [0.12.0](RELEASE_v0.12.0.md#known-limits) stand, with these changes:

- **A 4-tuple two flows would share:** the uplink (`snat_remote`) moves nothing, since a direct flow there may be passing through to another node; with no port free in 61000-65535 for that tuple after four tries, the newer flow takes it as before (`clash`).
- **`kubectl f explain`** does not read what a FirewallPolicy has learned (bans, rate counts); it marks the verdicts that depend on it.
- **Platforms:** tested on kind with 0.13.0; GKE and EKS were last run with 0.11.0. AKS has not been tried.

## Install

- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.13.0 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md), [docs/kubernetes.md](kubernetes.md), [docs/gke.md](gke.md) and [docs/eks.md](eks.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.13.0#subdirectory=kubectl-f"`.
- **Package:** `sudo apt install ./f-firewall_0.13.0-1_amd64.deb` (Debian 13), then [docs/install.md](install.md).
- **Images:** `ghcr.io/einheitdev/f:0.13.0` and `ghcr.io/einheitdev/f-compiler:0.13.0`, or `kruskowski/f:0.13.0` and `kruskowski/f:0.13.0-compiler` on Docker Hub, for amd64 and arm64.
- **Checksums:** `SHA256SUMS`.
