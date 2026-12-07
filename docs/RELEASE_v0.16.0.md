# f 0.16.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.16.0 gives a cluster its LoadBalancer addresses without MetalLB, runs verified under ingress-nginx and Envoy Gateway, and gives the firewall a new dashboard**: a console that shows what the policy allows and drops and why, and that can change the policy and the interfaces through a confirm-or-revert pipeline. A firewall zone can now record its drops and count its verdicts, the packaged dashboard can reach `fd` at last, and from this release on the images and the chart are signed. What does not work yet is under [Known issues](#known-issues), and it is worth reading before you rely on the new parts.

## New in 0.16.0

### Kubernetes: LoadBalancer addresses and ingress

- **LoadBalancer addresses without MetalLB.** A `LoadBalancerPool` (cluster-scoped, `f.einheit.dev/v1alpha1`) gives f address ranges in both families. A Service with `loadBalancerClass: f.einheit.dev/lb`, or with no class from a pool that says `default: true`, gets an address in its status; one node answers ARP and neighbour solicitations for it and sends gratuitous ARP when it takes it over. One agent allocates (a Lease), the Services' status is the only record, so a restart or an upgrade moves no address, and a dead node's addresses move within about 4 seconds. A requested address (`f.einheit.dev/lb-address`, `spec.loadBalancerIP`), dual stack, `externalTrafficPolicy: Local` (announced only where an endpoint is ready), Events on a Service that gets no address, `kubectl get loadbalancerpools`, pools and announcers in `kubectl f status`, and `f_agent_lb_*` metrics. f gives out addresses only where a pool asks it to: a cloud's controller and MetalLB work as before, and f leaves class-less Services alone while MetalLB is installed. Layer 2 only ([loadbalancer.md](loadbalancer.md#fs-own-addresses-loadbalancerpool), [its limits](loadbalancer.md#limits-of-fs-pools)).
- **Ingress controllers and Gateways on f, verified and documented.** f is no HTTP proxy and does not become one; [ingress.md](ingress.md) is how it runs under one. ingress-nginx 1.15.1 and Envoy Gateway 1.10.0 (HTTPRoute, TCPRoute, TLSRoute, UDPRoute), each installed from its release's manifest behind an address from f's own pool: routing, the client's address under `Local` and `Cluster`, node ports, source ranges, the admission webhook, the host network, and rolling restarts of the controller and of f under load, with [what was verified and what was not](ingress.md#verified).
- **Examples for a controller's namespace**, in [`deploy/examples/ingress`](../deploy/examples/ingress): NetworkPolicies that close the application's and the controller's namespaces without breaking the admission webhook, an FQDNPolicy for backends outside the cluster, and `ingress-guard` and `gateway-guard`, FirewallPolicies with their tests that limit new connections per source in front of the proxy and ban a source that hammers. What the guard costs is [measured](ingress.md#measured), on kind only.
- **`kubectl f explain` from outside to a LoadBalancer address** or an externalIP answered "there is no node to arrive at". It now takes the packet to arrive at the node asked (`--node`, else the one that answers) and follows it through that node's translation to the backend ([explain.md](explain.md)).

### The firewall: what was dropped, and how much

- **Drop events for ordinary zones.** `zone wan = [wan0] { drop_events = on }` has the zone's XDP program record each packet a rule or the default drops, with the rule, the interface, addresses, ports and TCP flags, at 100 records a second per box by default; what was recorded, suppressed and lost is counted. `einheit-f show drops` prints them with the rule as the policy writes it. Off by default: a policy that does not ask compiles to the bytes it did ([the FWL guide](fwl/05-observability.md#why-was-it-dropped-drop_events)).
- **Verdict counters.** `stats = on` on a `zone` or an `endpoints` zone has each of its programs count the packets and bytes it passed, dropped and redirected. `einheit-f show zones` shows ALLOWED and DROPPED, and `fd` serves them per zone. Off by default; about a nanosecond a packet where measured ([performance.md](performance.md#what-the-verdict-counters-and-drop-events-cost-a-firewall-zone)).
- **A drop event carries the packet's TCP flags** (drop-event ABI version 3; `fd` reads versions 1 to 3). See [Upgrading](#upgrading-from-0151).

### The dashboard is a new application

[dashboard.md](dashboard.md) describes all of it.

- **A console**: a top bar, a rail of sections with live counts, and a status bar that says whether `fd` answers (and why not), how many ports are filtered and whether the policy file is still what is loaded. Dark and light, keyboard navigation, no native browser dialogs, a login page that says before anyone logs in when `fd` does not answer.
- **Overview and Traffic.** Datapath, policy, rates, connections, learned tables and a pending change at a glance; packets allowed and dropped over 15 minutes to 24 hours (from the verdict counters where a zone counts, from the interface counters otherwise, named as such); drops by rule and by source. Traffic › Drops shows the drop events live, filtered, and explains each one: the deciding rule in its place in the policy. A day of history is kept in memory and lost when the dashboard restarts, which it says.
- **It changes the policy, one way** ([Changing the policy](dashboard.md#changing-the-policy)): a candidate per account, `fwl check` and `fwl test` on it, a diff, an apply with a confirm window (5 minutes by default) under `einheit-f`'s own configure lock, and a bar that counts down with Confirm, Revert now and Extend. A candidate that does not compile or fails a test is never applied. Operators and admins may; a viewer is refused by the server. Every step is on a change log with the account and the address.
- **Policy › Rules, Editor and Tables.** A rule builder that writes the statement `einheit-f set rule` would, by the same code, and shows what it cannot hold as FWL without rewriting it; the policy source in an editor with FWL highlighting, completion and the compiler's diagnostics on their lines; tables declared, filled by typing, paste or file, and deleted. "Allow this" on a dropped packet opens the builder with the rule filled in.
- **Network › Interfaces** ([Interfaces](dashboard.md#interfaces)): every port as a row, and a panel that changes what `einheit-f` and `f-confd` can change: the zone a port is filtered in, its address, its service zone and a new VLAN sub-interface, reviewed and applied by `f-confd` with a confirm window. Lists hold at 48 ports, 30 zones and 300 VLAN sub-interfaces.
- **As packaged, the dashboard is read-only.** See [Known issues](#known-issues): on a box installed from the `.deb` the pages that change something say why they cannot, and the policy and the interfaces are changed with `einheit-f` as before.

### The packaged box

- **The packaged dashboard can reach `fd`.** `einheit-f-ui.service` runs as `www-data` and the control socket was `0600` root, so on every box installed from the `.deb` the dashboard logged in and reported "daemon disconnected" and "datapath NOT armed" on a firewall that was filtering. The package now creates a system group `f-control` with no members, `fd` and `f-confd` grant their sockets to it (`0660 root:f-control`), and the dashboard's unit joins the group. Membership of the group is root on the firewall ([security.md § The control socket](security.md#the-control-socket)).
- **The dashboard says why it cannot reach `fd`**: the socket is missing, permission is denied, nothing listens, or `fd` does not answer. It said "fd is not answering" for all four and logged nothing.
- **`einheit-f` no longer goes through a file in `/tmp` for its schema.** Two `einheit-f` starting at the same moment wrote and read one fixed file there, and the loser ran with an empty schema.

### Supply chain

- **Signed images and chart.** From this release the release workflow signs the images on ghcr.io and Docker Hub and the Helm chart with cosign keyless; the signature's certificate names the workflow and the tag, and Artifact Hub shows the chart as signed. [security.md § Verifying a release](security.md#verifying-a-release) has the command. Releases before 0.16 are not signed, and no SBOM is attached yet.
- **einheit.dev moved to its own repository**, [einheitdev/site](https://github.com/einheitdev/site), and now documents the latest release instead of `master`.

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy, using images built exactly as this release's:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |
| dual-stack, `nodeport-mode: dsr` | 46/0 | 47/0 | 22/0 |

Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent also compared each of its incremental passes with a full translation (`F_VERIFY_INCREMENTAL=1`): 4,434 comparisons, every one equal. Every one of f's kind end-to-end scripts passed on the same images, the Helm chart's installs and the upgrade from 0.15.1 among them, and two that are new: f's own LoadBalancer addresses (10 checks; failover in 0.67 s when the announcer's pod was deleted and 3.34 s when its node was killed) and the ingress controllers (17 checks; 16 of 15,000 requests failed during the controller's rolling restart, none of 20,000 during f's). The quickstart as written passed on its second run; the first failed on the order in which `kubectl exec` delivered a line of standard error and one of standard output, not on what they said ([conformance.md](conformance.md#results) has each job). GKE and EKS were not run again: their last runs are [0.15.0's](conformance.md#0150-as-released).

## Upgrading from 0.15.1

**Kubernetes**

- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade --version 0.16.0` with your values file, or `kubectl apply -f deploy/k8s/f-cni.yaml` of this release. Nothing to edit, and no setting is added or refused. Verified on kind, applying this release's manifest with release-built images over 0.15.1 as released, natively routed (roll 28.1 s) and on a dual-stack WireGuard cluster (27.5 s): streams through a ClusterIP, to a pod's address and through a NodePort from outside the cluster, in both families, ran through the roll with no connection lost and no pause over 0.11 s, and every new connection from the roll on was answered (1,776 in each).
- **What the upgrade adds to the cluster:** the CRD `loadbalancerpools.f.einheit.dev`, the namespace `f-lb` (the agents' Leases), and for the agent the rights to read pools, patch their status and patch `services/status`, and the capability `NET_RAW` for the sockets that announce. None of it does anything until a `LoadBalancerPool` exists: without one, f gives out no address and a cloud's controller or MetalLB go on as before.
- **A policy with `drop_events` compiles to version 3 records.** An `fd` from before this release refuses them (counted as `decode_errors`). Both ship in one image and one package, so this only matters to someone who runs a new compiler against an old `fd`.
- **Rolling back to 0.15.1** is the same upgrade the other way ([kubernetes.md § Rolling back](kubernetes.md#rolling-back)). 0.15.1 neither allocates nor announces: after a rollback a Service keeps the address in its status and no node answers for it, so what was reached through a pool's address is unreachable from outside until f is upgraded again or MetalLB takes the addresses over.

**The firewall (the `.deb`)**

- **`sudo apt install ./f-firewall_0.16.0-1_amd64.deb`.** The package creates the group `f-control`, hands the running daemons' sockets to it without restarting `fd`, and restarts the dashboard if it was running. A box whose `fd.yaml` already has a `control_group` key keeps what it says; `control_group: ""` keeps the socket owner-only, and the dashboard then has nothing to show.
- **`fd.service` and `f-confd.service` gain `CAP_CHOWN`**, for the one call that gives their sockets to the group. A copy of either unit in `/etc/systemd/system` outranks the package's and keeps the old behaviour ([install.md](install.md)).
- **Dashboard URLs:** `/` is the Overview; `/nat` and `/conntrack` moved to `/traffic/nat` and `/traffic/connections` and the old paths redirect. Logging in needs a CSRF token, so a script that posts to `/login` must fetch the form first. A path that does not exist no longer answers 404 to a caller who is not logged in.
- **`fd`'s `zones` answer** has two more keys per zone, `stats` and `drop_events`, and its `drops` answer `tcp_flags`, `interface` and the hook `xdp`.

## Known issues

These are known, and none is hidden behind a default:

- **A pod's `hostPort` is not served, and nothing says so.** The pod starts, no error is reported, and the node's port refuses connections. This affects ingress-nginx's kind manifest and its chart's `controller.hostPort.enabled`, and any workload that publishes itself by hostPort. Use a LoadBalancer or NodePort Service, or the host network ([ingress.md § hostPort is not served](ingress.md#hostport-is-not-served)).
- **On a box installed from the `.deb`, the dashboard changes nothing.** Its unit runs as `www-data` and may write neither the policy file nor `system.yaml`. Network › Interfaces shows the ports as they are and cannot change them: `f-confd` applies a file its client has written and takes no configuration text, so there is no way to hand it a change from a process that may not write the file. The policy pages are read-only for the same reason, the user. Each page says why, and both are changed with `einheit-f`. The write path was built and tested on a box where the dashboard may write both files (`tests/ui/devbox.py`); it does not yet reach a packaged box.
- **f speaks no PROXY protocol.** A proxy set to expect it (`use-proxy-protocol` in ingress-nginx) fails every request. The client's address reaches the proxy as the packet's source under `externalTrafficPolicy: Local` ([ingress.md § The client's address](ingress.md#the-clients-address)).
- **No BGP.** f's LoadBalancer addresses are announced on layer 2 only: they must be on the nodes' segment, one node carries all of a Service's traffic, and failover takes seconds and loses the connections through the failed node. Networks that filter ARP (most clouds) need the cloud's load balancer ([loadbalancer.md § Limits of f's pools](loadbalancer.md#limits-of-fs-pools)).
- **`fd` may refuse to start again after it was killed with SIGKILL** on a packaged box, under the capabilities its unit now has. This was seen in testing and is not confirmed on a real box. If `fd` does not come back after a kill, `journalctl -u fd` has its refusal; please report it.
- **The new parts were verified on kind only**: f's pools and both ingress controllers ran on kind's docker network, not on a NIC, not on a cloud, and not with other controllers. GKE and EKS were last run with 0.15.0.

The limits of [0.15.0](RELEASE_v0.15.0.md#known-limits) stand otherwise, except that the images and the chart are now signed. The dashboard's own limits are in [dashboard.md § Known limits](dashboard.md#known-limits).

## Install

- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.16.0 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md), [docs/kubernetes.md](kubernetes.md), [docs/gke.md](gke.md) and [docs/eks.md](eks.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.16.0#subdirectory=kubectl-f"`.
- **Host firewall:** `sudo apt install ./f-firewall_0.16.0-1_amd64.deb` (Debian 13), then [host-firewall.md](host-firewall.md) or [docs/install.md](install.md).
- **Images:** `ghcr.io/einheitdev/f:0.16.0` and `ghcr.io/einheitdev/f-compiler:0.16.0`, or `kruskowski/f:0.16.0` and `kruskowski/f:0.16.0-compiler` on Docker Hub, for amd64 and arm64, signed ([security.md § Verifying a release](security.md#verifying-a-release)).

## The files

| file | what it is |
|---|---|
| `f-firewall_0.16.0-1_amd64.deb` | the firewall for Debian 13: `sudo apt install ./f-firewall_0.16.0-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
| `f-firewall-0.16.0-Linux.tar.gz` | the same files as a tree, without the package's dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
| `fwl-0.16.0-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
| `f-0.16.0.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version 0.16.0` |
| `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
