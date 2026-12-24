# Upstream conformance: NetworkPolicy and Services

f is run against the upstream Kubernetes sig-network e2e suites for NetworkPolicy and Services, as a kind cluster's only CNI and with no kube-proxy. The harness is `tests/e2e/kind_conformance.py`; its own unit tests are `tests/e2e/test_kind_conformance.py`.

The suites, their skip list and the report live in `kubectl-f/kubectl_f/conformance.py`, which the harness imports: `kubectl f connectivity test --conformance` runs the same against any cluster the kubeconfig reaches, with the same list, so a user gets the evidence below for their own cluster.

## Running it

```
python3 tests/e2e/kind_conformance.py \
  --kind /path/to/kind --kubectl /path/to/kubectl \
  --compiler-image docker.io/library/f-compiler:dev \
  --node-storage /tmp/f-conformance/nodes --delete
```

- It creates a two-node kind cluster (`disableDefaultCNI: true`, `kubeProxyMode: none`), deploys `deploy/k8s/f-cni.yaml` with `api-host`, `nodeports: "1"` and `routing: native` (or `--routing tunnel`), and removes the control-plane taint so both nodes take workloads. `--reuse` runs against a cluster that already has f deployed.
- `--image` and `--compiler-image` default to the released `ghcr.io/einheitdev/f:0.18.2` and `f-compiler:0.18.2`, which the nodes pull. A local build (`docker.io/library/<name>:<tag>`) is loaded with `kind load docker-image` instead.
- It downloads `kubernetes-test-linux-amd64.tar.gz` for the API server's own version from dl.k8s.io and caches `e2e.test` and `ginkgo` in `--cache` (default `<work>/cache`; `--work` defaults to `/tmp/f-conformance`).
- It runs ginkgo with `--procs` parallel processes (default 6), passing `--kubectl-path` (the specs exec into pods with kubectl) and `--num-nodes` (specs that need two nodes read it, not the API).
- It prints, per suite, how many specs passed, failed, were skipped by the list and skipped themselves at run time, and names every failure. `results.json` in `--work` holds the same with each failure's message; `e2e.log` holds ginkgo's transcript.
- `--focus REGEX` narrows the run (the skip list still applies), for re-running one failure.
- `--node-storage DIR` keeps each node's containerd, and so the few GB of images the suites pull, in `DIR/<role>` instead of docker's storage. It is written as root; remove it with `sudo rm -rf` afterwards. Without it a nearly full `/var` fails a run with `ImagePullBackOff` ("no space left on device"), which then reads as every spec failing.
- `--kubeconfig PATH` runs the suites against a cluster that already has f (a managed one, such as GKE ([gke.md](gke.md)) or EKS ([eks.md](eks.md), whose kubeconfig runs `aws eks get-token`)) in the caller's environment, so the kubeconfig's credential plugin (`gke-gcloud-auth-plugin`) works; `--kind` is not needed, nothing is deployed or deleted, and the test binaries are the upstream release the server's version is built from (`v1.36.4` for `v1.36.4-gke.2377000`). Results [below](#google-kubernetes-engine).
- `--ipv6-only` creates the cluster with `ipFamily: ipv6` (pod subnet `fd00:10:244::/56`, service subnet `fd00:10:96::/112`): nodes, pods and Services have IPv6 alone. NetworkPolicy and Services run with their IPv6 specs, and the dual-stack specs are skipped (`SKIPS_IPV6`). It needs `--routing native` (the tunnel's underlay is IPv4) and refuses `--dual-stack`. Once f is up it has CoreDNS answer NXDOMAIN itself for names under the kind node's search domains (`answer_search_domains`): a node's resolv.conf is docker's, with the workstation's search domains and an IPv4 resolver an IPv6-only pod cannot reach, so a pod's search-list query under such a domain (`x.svc.cluster.local.<domain>`) was SERVFAIL, the resolver stopped there, and a Service's name did not resolve. `--routing tunnel --dual-stack` runs the three suites with pods' IPv6 inside the IPv4 tunnel.
- `--encryption wireguard` sets `encryption: wireguard` ([kubernetes.md § Encryption between nodes](kubernetes.md#encryption-between-nodes)): pods' traffic between the nodes through WireGuard instead of native routes or the tunnel. kind's nodes are containers sharing the host's kernel, so the host needs the wireguard module loaded (`modprobe wireguard`) before the run.
- `tests/e2e/kind_l7_conformance.py` runs the three suites on a dual-stack cluster installed with Helm, with Layer 7 on (`--no-l7` for the baseline) and policies by name holding connections beside the suites, probed while they run; `tests/e2e/kind_upgrade_l7.py` installs 0.17.0 with Helm, turns Layer 7 on in the upgrade to this tree and off again under streams. Results [below](#0180-dev-with-l7-on).
- kind needs more than the default 128 inotify instances (`sysctl fs.inotify.max_user_instances=1024`), or kubelet fails with `inotify_init: too many open files` and kubeadm times out.

## What runs

In scope: every spec whose name matches `\[sig-network\] (Netpol|NetworkPolicy)` (suite "NetworkPolicy") or `\[sig-network\] Services ` (suite "Services"), and with `--dual-stack` also `\[sig-network\] \[Feature:IPv6DualStack\]` (suite "DualStack"). Against Kubernetes v1.37.0 that is 51 NetworkPolicy specs, 51 Services specs and 23 DualStack specs.

Skipped, by `SKIPS` in `tests/e2e/kind_conformance.py` (the first match names the reason):

| pattern | reason |
|---|---|
| `IPv6`, `Dual-Stack`, `[Feature:IPv6DualStack]` | single-stack runs only: there is no IPv6 to test. With `--dual-stack` this entry is dropped (`SKIPS_DUAL`) and `[Feature:IPv6DualStack]` runs, as `[Feature:NetworkPolicy]` does. |
| `SCTP` | fwl has no SCTP match; SCTP policy ports allow nothing and SCTP Services are not translated |
| `[Serial]` | needs the whole cluster to itself |
| `[Disruptive]` | restarts the API server or kube-proxy, or breaks nodes |
| `[Flaky]` | marked unreliable upstream |
| `[Feature:X]` for X not starting with N | optional features. The specs that need a cloud's load balancer are all `[sig-network] LoadBalancers ... [Feature:LoadBalancer]`, outside both suites as well: kind has no load balancer to provision, and f is no load balancer (docs/loadbalancer.md). Every Netpol spec is tagged `[Feature:NetworkPolicy]` and runs: NetworkPolicy is what f is for. The pattern is RE2 (ginkgo's), so it cannot say "except NetworkPolicy" with a lookahead; in scope the only feature it skips is `SCTPConnectivity`, already skipped by `SCTP`. |

Everything else in scope runs, including the specs for limits f documents, so those count as failures rather than disappearing. LoadBalancer Services and externalIPs are f's since branch `loadbalancer` (docs/kubernetes.md § Services), and the Services specs about them, which need no cloud (a LoadBalancer's ClusterIP with TCP and UDP on one port, an external IP reached from a pod, the health-check node port with only terminating endpoints), run.

## Results

Run 2026-12-24, the 0.18.2 release check with [releasing.md](releasing.md) and `tests/e2e/release_check.py` (`--helm`, `--proxy-image`, `-j 1`; `fs.inotify.max_user_instances` left at the default 128; the file system that holds Docker's images had about 27 GB free whenever it was looked at): branch `rel0182` at `7327321f`, which is v0.18.1 with the orphan fix series, the recompile after an upgrade on boxes and on Kubernetes nodes, and the version set to 0.18.2, with images `f:0182rc` and `f-compiler:0182rc` from `ci/build.py image` of that commit. HAProxy for the `proxy to` jobs is Debian's 3.0.11 in an image of its own. The quickstart and the five jobs for filtering by name ran first, the other 30 after them. 35 of the 36 jobs passed on their first run; `kind_l7` failed its first run before any check, its nodes never Ready while a second kind cluster of this check's own was being made beside it (the default inotify limit), and passed 19/19 when run again alone.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --set nodeport-mode=dsr` | 46/0 | 47/0 | 22/0 |

Skipped as below (SCTP, `[Disruptive]`, three schedulable nodes). Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent ran with `F_VERIFY_INCREMENTAL=1`: 4,523 (2,321 and 2,202) incremental passes compared with a full translation, none differed. On the `nodeport-mode=dsr` cluster `kind_dsr.py` passed 5/5 after the suites.

The kind scripts on the same images, with 0.18.1's counts: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_encap` 9/9, `kind_flows` 7/7, `kind_fqdn` 10/10, `kind_loadbalancer` 10/10, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_observe` 7/7, `kind_services` 10/10, `kind_socklb` 7/7 natively and 7/7 with `--routing tunnel`, `kind_firewall` 7/7, and `kind_ops`: `kubectl f install` single-stack (8 passed, 2 skipped), dual-stack (10, 1) and with WireGuard (9, 1), and `helm install` of `deploy/helm/f` single-stack (8, 2) and dual-stack (10, 1) with the documented line for a cluster without kube-proxy, and beside kube-proxy (8, 2).

**Filtering by name.** `kind_l7.py` 19/19 natively, 19/19 with `--routing tunnel` and 19/19 with WireGuard. `kind_l7_proxy.py` 14/14 natively and 14/14 through the tunnel with WireGuard. `kind_gateway.py` 8/8 natively and 8/8 through the tunnel.

**f's own LoadBalancer addresses** (`kind_lbpool.py`): 10/10. Failover measured from the outside: 0.83 s after the announcer's f pod was deleted (bound 4.0 s), 3.30 s after the announcing node was killed (bound 6.5 s).

**Ingress controllers** (`kind_ingress.py`): 17/17, ingress-nginx 1.15.1 and Envoy Gateway 1.10.0 as in 0.18.1's check. Under 200 requests a second from outside, the controller's rolling restart failed 40 of 15,000 requests (0.27%, bound 1%) and f's own rolling restart none of 20,000 (bound 0.1%).

**Upgrade from 0.18.1** (`kind_upgrade.py --from 0.18.1`): 0.18.1's manifest and its released images, then this tree's manifest with the images above, under six streams (ClusterIP, the backend pod's address and a NodePort from a container on kind's network, both families). Natively routed: roll 28.6 s, longest gap in every stream 0.11 s, no stream dropped, all 1,782 new connections from the roll on answered, the `role=other` pod refused in all 460 probes, the half-closed connection sent again on the new release, and a Service made afterwards answered in both families. With WireGuard: roll 27.9 s, longest gap 0.11 s, no drop, 1,772 new connections answered, 476 probes refused, every node handed off and 30 s of the worker's wire carried 6,838 WireGuard datagrams of 6,941 and no stream in the clear.

**The recompile on the nodes.** Beside the check, on kind with `helm upgrade` of each release's chart (the rel0182 logs' `kindup.py`): a cluster installed as 0.18.1 (released images) upgraded to the images above, and one installed as 0.18.0, upgraded to 0.18.1 and then to them. A FirewallPolicy dropped `bad.test` by name, and on each node a client sent five times a SYN with a new initial sequence number on an allowed connection's open tuple, then a ClientHello naming `bad.test`. On 0.18.0, and on 0.18.1 after the upgrade from it (each node still ran 0.18.0's bundle, which records no `fwl_version`), each node counted all five as `syn_live` and denied none. On the images above every node of both clusters logged `compiled again by fwl 0.18.2 (it was fwl from before 0.18.2's) and in force` as its pod started, held all five as `syn_reheld` and denied them; a restart of the DaemonSet after it adopted the 0.18.2 bundles and compiled nothing.

**The quickstart.** [quickstart-kind.md](quickstart-kind.md) as written (`kind_quickstart.py`), with this tree's kubectl-f and the images above tagged `ghcr.io/einheitdev/f:0.18.2` and `f-compiler:0.18.2`, run first: it passed on its first run, with only the version changed on the page.

**The package upgrades, on KVM guests** of the official Debian 13 cloud image (`deploy/image/console_vm.py`), with `.deb`s built from `5233c84c` (`ci/build.py package`), four walks: from 0.18.0 and from 0.18.1, each from that release's released packages provisioned by its firstboot as a gateway, with filtering by name on and a rule by name below the LAN block's `masquerade`, to 0.18.2 with apt and with the release's own updater. A second guest on its LAN opened two connections from each of 100 source ports to a server reached through the box's uplink, the first naming an allowed name and the second the refused one; no `einheit-f reload firewall` was run in any walk. From 0.18.0 the server read all 100 refused hellos before the upgrade, after `apt install` (the old `fwd` running) and while the updater's update waited to be confirmed; after `systemctl restart fd`, and after `einheit-f update confirm`, `fwd` compiled the policy again with 0.18.2's `fwl` (`recompile: ... compiled again by fwl 0.18.2 as ..., from the same policy text, and is live`) and none of 200 refused connections got through, all counted as `syn_reheld`. From 0.18.1 all 100 were refused in every round and the same recompile ran; the bundle in force then recorded `fwl_version` 0.18.2. A second restart compiled nothing. With an `fwl` that fails to compile, `fwd` kept the running bundle and said so (journal, `einheit-f check`); with the policy edited and not reloaded it loaded nothing and said why.

**The orphan and the churn bench** (`tests/system/test_l7_gateway.py --only orphan`, and `test_l7_gateway.py` and `test_l7_endpoints.py --only churn`, 120 s each, four client processes on 200 ports): the orphan 7/7 on Linux 6.12 and 6.6, no refused hello read; on Linux 6.12 the gateway answered 0 of 2,126,151 refused connections and the pod's veth 0 of 4,633,378; on Linux 6.6, 0 of 1,810,084 and 0 of 3,120,836. Every allowed connection was answered and no allowed entry was left reading open.

GKE and EKS were not run again: their last runs are [0.15.0's](#0150-as-released).

Run 2026-12-24, the 0.18.1 release check with [releasing.md](releasing.md) and `tests/e2e/release_check.py` (`--helm`, `--proxy-image`, `-j 1`; `fs.inotify.max_user_instances` left at the default 128; the file system that holds Docker's images never had less than 31 GB free): branch `rel0181` at `d60a8b90`, which is v0.18.0 with the reused tuple leak's fix (`d0b0ce97`), its churn tests (`52f24cf8`) and the version set to 0.18.1, with images `f:0181rc` and `f-compiler:0181rc` from `ci/build.py image` of that commit. HAProxy for the `proxy to` jobs is Debian's 3.0.11 in an image of its own. The quickstart, the two upgrades and the five jobs for filtering by name ran first, the other 28 after them. All 36 jobs passed on their first run.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --set nodeport-mode=dsr` | 46/0 | 47/0 | 22/0 |

Skipped as below (SCTP, `[Disruptive]`, three schedulable nodes). Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent ran with `F_VERIFY_INCREMENTAL=1`: 4,536 (2,349 and 2,187) incremental passes compared with a full translation, none differed. On the `nodeport-mode=dsr` cluster `kind_dsr.py` passed 5/5 after the suites.

The kind scripts on the same images, with 0.18.0's counts: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_encap` 9/9, `kind_flows` 7/7, `kind_fqdn` 10/10, `kind_loadbalancer` 10/10, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_observe` 7/7, `kind_services` 10/10, `kind_socklb` 7/7 natively and 7/7 with `--routing tunnel`, `kind_firewall` 7/7, and `kind_ops`: `kubectl f install` single-stack (8 passed, 2 skipped), dual-stack (10, 1) and with WireGuard (9, 1), and `helm install` of `deploy/helm/f` single-stack (8, 2) and dual-stack (10, 1) with the documented line for a cluster without kube-proxy, and beside kube-proxy (8, 2).

**Filtering by name.** `kind_l7.py` 19/19 natively, 19/19 with `--routing tunnel` and 19/19 with WireGuard. `kind_l7_proxy.py` 14/14 natively and 14/14 through the tunnel with WireGuard. `kind_gateway.py` 8/8 natively and 8/8 through the tunnel.

**f's own LoadBalancer addresses** (`kind_lbpool.py`): 10/10. Failover measured from the outside: 0.63 s after the announcer's f pod was deleted (bound 4.0 s), 2.94 s after the announcing node was killed (bound 6.5 s).

**Ingress controllers** (`kind_ingress.py`): 17/17, ingress-nginx 1.15.1 and Envoy Gateway 1.10.0 as in 0.18.0's check. Under 200 requests a second from outside, the controller's rolling restart failed 18 of 15,000 requests (0.12%, bound 1%) and f's own rolling restart none of 20,000 (bound 0.1%).

**Upgrade from 0.18.0** (`kind_upgrade.py --from 0.18.0`): 0.18.0's manifest and the released images, then this tree's manifest with the images above, under six streams (ClusterIP, the backend pod's address and a NodePort from a container on kind's network, both families). Natively routed: roll 29.5 s, longest gap in every stream 0.1 s, no stream dropped, all 1,794 new connections from the roll on answered, the `role=other` pod refused in all 456 probes, the half-closed connection sent again on the new release, and a Service made afterwards answered in both families. With WireGuard: roll 28.6 s, longest gap 0.11 s, no drop, 1,782 new connections answered, 480 probes refused, every node handed off and 30 s of the worker's wire carried 6,847 WireGuard datagrams of 6,966 and no stream in the clear.

**The quickstart.** [quickstart-kind.md](quickstart-kind.md) as written (`kind_quickstart.py`), with this tree's kubectl-f and the images above tagged `ghcr.io/einheitdev/f:0.18.1` and `f-compiler:0.18.1`, run first: it passed on its first run, with only the version changed on the page.

**The package upgrade, on KVM guests** of the official Debian 13 cloud image (`deploy/image/console_vm.py`), with `.deb`s built from `d60a8b90` (`ci/build.py package`). The box was a gateway provisioned by 0.18.0's firstboot from 0.18.0's released packages, with filtering by name on and `drop if pkt.dst_port == 25440 and tls.sni == "bad.example"` below the LAN block's `masquerade`. A second guest on its LAN opened two connections from each of 100 source ports to a server reached through the box's uplink, the first naming an allowed name and the second the refused one. On 0.18.0 the server read all 100 refused hellos, and the datapath counted each second SYN as `syn_live`. After `apt install` of the 0.18.1 packages `fwd` kept running and all 100 got through; after `systemctl restart fd` the new `fwd` loaded the bundle 0.18.0 had compiled (the same `current`) and all 100 got through, `syn_reheld` 0. After `einheit-f reload firewall` none of 100 got through, nor of 100 more from the first round's ports; the datapath counted all 200 as `syn_reheld` and none as `syn_live`, and every allowed connection was answered. The updater's path was not walked.

**The churn bench** (`tests/system/test_l7_gateway.py` and `test_l7_endpoints.py`, `--only churn`, 120 s each, four client processes on 200 ports): on Linux 6.12 the gateway answered 0 of 2,454,370 refused connections and the pod's veth 0 of 4,699,952; on Linux 6.6, 0 of 1,898,583 and 0 of 2,875,511. Every allowed connection was answered and no allowed entry was left reading open.

GKE and EKS were not run again: their last runs are [0.15.0's](#0150-as-released).

Run 2026-12-22, the 0.18.0 release check again on the release's last commit, with [releasing.md](releasing.md) and `tests/e2e/release_check.py` (`--helm`, `--proxy-image`, `-j 1`, every job alone; `fs.inotify.max_user_instances` left at the default 128; `/var` had 30 GB free): branch `rel0180` at `4844533c`, on master `dfdeeef1` with the version set to 0.18.0, images `f:0180rc` and `f-compiler:0180rc` from `ci/build.py image` of that commit. Since the check of 2026-12-21 (on `dc9733ff`, every job passing on its first run) master gained `pkt.to_box`, firstboot's management rules written with it, `fwl upgrade-policy`, which rewrites 0.17.0's two rules on an upgrade, and the compiler's warning of an `allow` above a `masquerade` that names no destination; `4844533c` is one more fix the walks below found. HAProxy for the `proxy to` jobs is Debian's 3.0.11 in an image of its own. Since 0.17.0 master gained filtering by name (f-l7, FQDNPolicy `tls`, FirewallPolicy rules by name, `proxy to`, Gateway API `TLSRoute` passthrough), Services that keep a backend that left for its open connections, and the masquerade's new port handling. Every job passed on its first run, the quickstart included, run alone first, but `upgrade`: on its first run 0.17.0's cluster never became ready (`deployment "coredns" exceeded its progress deadline`, before any of its checks ran) while the package walks below ran on the same machine; run again alone it passed. The 36 jobs took 2 h 40 min, `upgrade`'s first run included.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --set nodeport-mode=dsr` | 46/0 | 47/0 | 22/0 |

Skipped as below (SCTP, `[Disruptive]`, three schedulable nodes). Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent ran with `F_VERIFY_INCREMENTAL=1`: 4,576 (2,268 and 2,308) incremental passes compared with a full translation, none differed. On the `nodeport-mode=dsr` cluster `kind_dsr.py` passed 5/5 after the suites.

The kind scripts on the same images, every job passing on its first run: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_encap` 9/9, `kind_flows` 7/7, `kind_fqdn` 10/10, `kind_loadbalancer` 10/10, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_observe` 7/7, `kind_services` 10/10 (with the new check that a connection outlives its backend's removal), `kind_socklb` 7/7 natively and 7/7 with `--routing tunnel`, `kind_firewall` 7/7, and `kind_ops`: `kubectl f install` single-stack (8 passed, 2 skipped), dual-stack (10, 1) and with WireGuard (9, 1), and `helm install` of `deploy/helm/f` single-stack (8, 2) and dual-stack (10, 1) with the documented line for a cluster without kube-proxy, and beside kube-proxy (8, 2).

**Filtering by name, new in this check.** `kind_l7.py` 19/19 natively, 19/19 with `--routing tunnel` and 19/19 with WireGuard: f-l7 in the DaemonSet as an unprivileged user with its own seccomp filter, an FQDNPolicy's `tls` and a FirewallPolicy's rules by name in force on one node, pods' TLS and QUIC decided by name in both families, the node's own connections by name, policies changed while connections open with none reset. `kind_l7_proxy.py` 14/14 natively and 14/14 through the tunnel with WireGuard: pods' connections handed to HAProxy by port, by name and by destination, its log naming the pod's own address and the name from the PROXY v2 header, the rest connected onward from the node. `kind_gateway.py` 8/8 natively and 8/8 through the tunnel: Gateway API `TLSRoute` passthrough from outside and from pods in both families, wildcard names, weights (60 connections split 40 and 20 for 3:1, as the weights ask), `ReferenceGrant`, a name no route takes reset within a second.

**The Gateway API's conformance suite for `TLSRoute`** (`tests/e2e/gateway_conformance.py`, v1.7.0, on a natively routed cluster of `kind_gateway.py`; not a job of the release check, run with the check of 2026-12-21 on the images of `dc9733ff` and not again): 9 passed, 1 failed, 5 skipped, as on the branch that built it. Passed: `TLSRouteSimpleSameNamespace`, `TLSRouteHostnameIntersection`, `TLSRouteMultipleRoutesAttachmentSameHostnameIntersection`, `TLSRouteInvalidReferenceGrant`, `TLSRouteInvalidBackendRefNonexistent`, `TLSRouteInvalidBackendRefUnknownKind`, `TLSRouteInvalidNoMatchingListenerHostname`, `TLSRouteListenerPassthroughSupportedKinds` and `TLSRouteListenerTerminateNotSupported`. Failed: `TLSRouteInvalidNoMatchingListener`, which waits for a Gateway with HTTP and HTTPS listeners only to be accepted, and f does not serve HTTP ([kubernetes-internals.md § Gateway API TLSRoute](kubernetes-internals.md#gateway-api-tlsroute)). Skipped by the suite: the five that need `TLSRouteModeTerminate`.

**f's own LoadBalancer addresses** (`kind_lbpool.py`): 10/10. Failover measured from the outside: 0.75 s after the announcer's f pod was deleted (bound 4.0 s), 3.00 s after the announcing node was killed (bound 6.5 s).

**Ingress controllers** (`kind_ingress.py`): 17/17, ingress-nginx 1.15.1 (N1 to N10), Envoy Gateway 1.10.0 (G1 to G6) and `kubectl f status` (F1). Under 200 requests a second from outside, the controller's rolling restart failed 9 of 15,000 requests (0.06%, bound 1%; the check of 2026-12-21: 94, 0.17.0's: 32) and f's own rolling restart none of 20,000 (bound 0.1%).

**Upgrade from 0.17.0** (`kind_upgrade.py --from 0.17.0`): 0.17.0's manifest and the released images, then this tree's manifest with the images above, under six streams (ClusterIP, the backend pod's address and a NodePort from a container on kind's network, both families). Natively routed (the second run): roll 29.7 s, longest gap in every stream 0.1 s, no stream dropped, all 1,796 new connections from the roll on answered, the `role=other` pod refused in all 456 probes, the half-closed connection sent again on the new release, and a Service made afterwards answered in both families. With WireGuard: roll 29.6 s, longest gap 0.11 s, no drop, 1,794 new connections answered, 476 probes refused, every node handed off and 30 s of the worker's wire carried 6,833 WireGuard datagrams of 6,949 and no stream in the clear.

**The quickstart.** [quickstart-kind.md](quickstart-kind.md) as written (`kind_quickstart.py`), with this tree's kubectl-f and the images above tagged `ghcr.io/einheitdev/f:0.18.0` and `f-compiler:0.18.0`, run alone first: it passed on its first run, every block as the page has it.

**The packages, on KVM guests** of the official Debian 13 cloud image (`deploy/image/console_vm.py`), with `.deb`s built from `4844533c`, each a gateway with a second guest on its LAN as a laptop. Three were provisioned by 0.17.0's firstboot from its released packages, with a DHCP server on the LAN: the laptop's lease, a TCP connection out through the masquerade held open throughout, a port the policy drops, and the console. On each, before the upgrade, the laptop had no HTTPS to the outside, as 0.17.0's firstboot wrote the LAN's rules. With the updater, from a local repository signed with a test key: 0.18.0 installed and rolled back, then installed and confirmed; the firewall off the LAN port for 0.5 to 0.6 s at each install and 0.1 s at the rollback, never forwarding unfiltered, the same policy back on both ports, the policy left as it was while the update waited to be confirmed (`fwd`'s journal says it is rewritten once the update is), `/etc/f` exactly as before after the rollback, the laptop's connection the same one throughout (its longest pause 0.73 s); at the confirm `f-update` rewrote the LAN's two management lines to `allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22` (and 443), kept `rules.fw.before-0.18`, changed nothing else in the file, said each line in its journal, and `fwd`'s watcher compiled the policy by itself, after which the laptop opened `https://deb.debian.org` with no reload by hand; then the lease renewed with the same address, the dropped port still dropped, the console answering, and the packages carrying the repository's own key (80 checks). With apt: `fwd` left running the old program, as the upgrade notes say, and the policy as it was until `systemctl restart fd`, which took the firewall off the port for 0.6 s and at whose start `fwl upgrade-policy` rewrote the same two lines, kept the copy and said each in `fd`'s journal; the restart loaded the bundle 0.17.0 compiled, so HTTPS came with `einheit-f reload firewall`; apt took the box back to 0.17.0 with `--allow-downgrades` once `/etc/f` from before was put back (66 checks). On both, after the reload, SSH and the console from the laptop to the box, `einheit-f check` warning of nothing, and `einheit-f set l7 on`, `set rule lan drop tls.sni ends_with .debian.org` refused `https://deb.debian.org` from the laptop, let another name through and named the drop in `show drops`. A 0.17.0 gateway whose two LAN lines the user had changed (`and pkt.src_ip in 10.9.8.0/25`, `/24`): upgraded with apt and `fwd` restarted, `rules.fw` was byte for byte as it was, no copy was made and `fwl upgrade-policy` said nothing; `einheit-f check` and `fwd`'s journal on the next reload ("reload: the compiler warns: 64:1: this allow stands above the masquerade at line 77 and names no destination", and the same of line 65) named both lines, and the laptop still had no HTTPS outside, as the warning says (21 checks). A box installed fresh with 0.18.0, its LAN at a static address: firstboot wrote the `pkt.to_box` rules, HTTPS, SSH and the console from the laptop, the rules by name as above, after a restart of `fwd` (which rewrote nothing) and after a reboot (29 checks). The same with the box's LAN addressed by a DHCP server on the LAN (systemd-networkd's, on the laptop): the box took its lease, the laptop reached out, HTTPS, SSH, the console and the rules by name as above; when the server moved the box to another address, SSH and names held at once and the console answered on the new address after 9.6 s, when it noticed and started again (22 checks). And 0.18.0's own updater (`console_vm_scenarios.py update`, against the repository with 0.18.0 repacked as 0.18.1 to 0.18.3): an update refused while a policy change waited, one installed from the console and confirmed (0.4 s off the port), one whose `fwd` does not start rolled back by the health check (12.1 s off the port, never forwarding unfiltered), and one nobody confirmed rolled back at its deadline with `/etc/f` exactly as before (51 checks).

The walks found four faults, fixed on the branch before the images above were built or before the packages were: firstboot's LAN management rules took every connection of the LAN to ports 22 and 443 to the kernel untranslated, so no client behind a provisioned gateway could open HTTPS or SSH outside (0.17.0 does the same); `set rule` put a rule by name above the `masquerade` firstboot writes, which the compiler refuses; `f-l7.service` never started on an installed box (its dynamic user had the static group's name), nor did anything start it; and, in the run of 2026-12-22, a LAN addressed by DHCP never got its address while `fwd` ran, because the policy firstboot wrote for it admitted the box's own addresses but not its DHCP server's answer, which is sent to the address offered and was masqueraded out of the uplink (0.17.0 does the same; `4844533c` gives such a zone the uplink's DHCP client rule).

### Earlier: the 0.17.0 release check

Run 2026-12-10 and 11, the 0.17.0 release check with [releasing.md](releasing.md) and `tests/e2e/release_check.py` (`--helm`, `-j 1`, every job alone; `fs.inotify.max_user_instances` left at the default 128, which one cluster at a time stays under; `/var` had 31 GB free): master at `e71c3aa8` with the version set to 0.17.0 (branch `rel0170`), images `f:0170rc` and `f-compiler:0170rc` from `ci/build.py image`. Since 0.16.0 master gained the appliance (the console on the LAN over HTTPS, updates, backups, history, logs, SSH, DHCP and its pages) and the split into six packages, in which the daemon's program became `fwd`; on the cluster's side the images run `/usr/bin/fwd` in the `fd` container and nothing else changed. The 28 jobs after the quickstart took 1 h 46 min.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --set nodeport-mode=dsr` | 46/0 | 47/0 | 22/0 |

Skipped as below (SCTP, `[Disruptive]`, three schedulable nodes). Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent ran with `F_VERIFY_INCREMENTAL=1`: 4,459 incremental passes compared with a full translation (2,281 and 2,178), none differed. On the `nodeport-mode=dsr` cluster `kind_dsr.py` passed 5/5 after the suites.

The kind scripts on the same images, every job passing on its first run: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_encap` 9/9, `kind_flows` 7/7, `kind_fqdn` 10/10, `kind_loadbalancer` 10/10, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_observe` 7/7, `kind_services` 9/9, `kind_socklb` 7/7 natively and 7/7 with `--routing tunnel`, `kind_firewall` 7/7, and `kind_ops`: `kubectl f install` single-stack (8 passed, 2 skipped), dual-stack (10, 1) and with WireGuard (9, 1), and `helm install` of `deploy/helm/f` single-stack (8, 2) and dual-stack (10, 1) with the documented line for a cluster without kube-proxy, and beside kube-proxy (8, 2).

**f's own LoadBalancer addresses** (`kind_lbpool.py`): 10/10. Failover measured from the outside: 0.37 s after the announcer's f pod was deleted (bound 4.0 s), 3.52 s after the announcing node was killed (bound 6.5 s).

**Ingress controllers** (`kind_ingress.py`): 17/17, ingress-nginx 1.15.1 (N1 to N10), Envoy Gateway 1.10.0 (G1 to G6) and `kubectl f status` (F1). Under 200 requests a second from outside, the controller's rolling restart failed 32 of 15,000 requests (0.21%, bound 1%) and f's own rolling restart none of 20,000 (bound 0.1%).

**Upgrade from 0.16.0** (`kind_upgrade.py --from 0.16.0`): 0.16.0's manifest and the released images, then this tree's manifest with the images above, under six streams (ClusterIP, the backend pod's address and a NodePort from a container on kind's network, both families). Natively routed: roll 28.9 s, longest gap in every stream 0.11 s, no stream dropped, all 1,788 new connections from the roll on answered, the `role=other` pod refused in all 452 probes, the half-closed connection sent again on the new release, and a Service made afterwards answered in both families. With WireGuard: roll 29.3 s, longest gap 0.11 s, no drop, 1,794 new connections answered, 476 probes refused, every node handed off and 30 s of the worker's wire carried WireGuard and no stream in the clear.

**The quickstart.** [quickstart-kind.md](quickstart-kind.md) as written (`kind_quickstart.py`), with this tree's kubectl-f and the images above tagged `ghcr.io/einheitdev/f:0.17.0` and `f-compiler:0.17.0`, run alone first. It passed on the second run. The first failed as 0.16.0's did, on the order in which `kubectl exec` delivered wget's `download timed out` on standard error and the loop's line on standard output in the FirewallPolicy step; the step's loop now sends wget's message to `/dev/null`, and the page says so.

### 0.18.0-dev with L7 on

Run 2026-12-13 on master at `8f62c458` (FirewallPolicy drops by name merged), to see whether Layer 7 in the cluster breaks anything else. Until then the suites had run only with Layer 7 off. Kubernetes v1.37.0 on kind v0.33.0, two nodes, dual stack, natively routed, no kube-proxy; f installed with Helm 3.22.1 from this tree's `deploy/helm/f`, `drop-events: on` and every agent comparing its incremental passes with a full translation; images `f:l7conf` and `f-compiler:l7conf` from `ci/build.py image`. One cluster at a time, `fs.inotify.max_user_instances` left at 128, `/var` 31 GB free throughout. The harness is `tests/e2e/kind_l7_conformance.py`: the three suites as above, and beside them, in a namespace of their own, a `tls` and a `plain` client pod on each node and web servers on kind's network named `www.allowed.test` and `evil.allowed.test`, with a prober sending each pod's TLS ClientHello (and HTTP request head) every 20 s while the suites ran and comparing what came back with what must. `--side` says which policies were in place: `fqdn` is an FQDNPolicy with `tls: {requireSNIMatch: true}` selecting the `tls` pods and a FirewallPolicy dropping `evil.allowed.test` by SNI on 443 and by Host on 80 selecting the `plain` pods, whose rules by name were then not in force on any node (until the datapath tail, below; [kubernetes.md](kubernetes.md#dropping-by-name-tls-sni-and-http-host)); `firewall` is that FirewallPolicy alone, in force, so that **every pod's TCP connections to ports 80 and 443 on both nodes are held for f-l7**, the suites' pods' included, whose specs use port 80 throughout. The baseline is the same run with `l7.enabled: false` (`--no-l7`), the same build, chart, policies and prober.

| `l7.enabled` | side | NetworkPolicy | Services | DualStack | the side's probes | f-l7 decided, per node |
|---|---|---|---|---|---|---|
| true | `firewall` | 46/0 | 47/0 | 22/0 | 500, as expected | 231 and 225 allowed, 108 and 108 reset |
| false | `firewall` | 46/0 | 47/0 | 22/0 | 660, as expected | – |
| true | `fqdn` | 46/0 | 47/0 | 22/0 | 1,056, as expected | 88 and 88 allowed, 88 and 88 reset |
| false | `fqdn` | 46/0 | 47/0 | 22/0 | 504, as expected | – |
| true, `--routing tunnel --encryption wireguard` | `firewall` | 46/0 | 47/0 | 22/0 | 660, as expected | 272 and 270 allowed, 132 and 132 reset |

Skipped as in every run (SCTP, `[Disruptive]`, three schedulable nodes). Every spec passed on the first run of each. What the probes saw, every time: with the FirewallPolicy in force, the `plain` pods' `evil.allowed.test` reset within a second by SNI and by Host and `www.allowed.test` answered, both nodes and families, and the `tls` pods, which it does not select, answered with either name; with the FQDNPolicy's `tls`, the `tls` pods' allowed name answered and the other reset, and the `plain` pods answered with either name (the FirewallPolicy's rules by name not in force beside it, which every node's agent said); with Layer 7 off, the `tls` pods admitted nowhere by the FQDNPolicy's names and the `plain` pods answered with either name. With the FirewallPolicy in force, f-l7 decided 69 and 63 connections per node beyond the prober's natively routed, and 74 and 72 through WireGuard: the suites' pods' connections to port 80, held and let through. The WireGuard run had the images `f:l7conf2` and `f-compiler:l7conf2` (below), and took 634 s. The incremental comparisons were few (59, 38, 37 and 38 passes, none differing): with an FQDNPolicy or rules by name in the cluster the agent translates whole. The suites took 471 s and 619 s with the FirewallPolicy (Layer 7 on, off) and 856 s and 539 s with the FQDNPolicy; the specs' own times add up to 2,704, 2,785, 2,885 and 2,869 s, and the difference in wall time is the two session-affinity-timeout specs, which retry in steps of about 130 s and took 135 to 525 s with Layer 7 on and off alike.

**Turning Layer 7 on in an upgrade, and off again** (`tests/e2e/kind_upgrade_l7.py`, images `f:l7conf2` and `f-compiler:l7conf2`, the same tree with the fix below): 0.17.0 installed with `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.17.0` and its released images, Layer 7 off, under `kind_upgrade.py`'s six streams (ClusterIP, the backend pod's address and a NodePort from a container on kind's network, both families), a `role=other` pod the NetworkPolicy refuses, an FQDNPolicy without `tls` and a seventh stream from a pod it selects, a TLS connection to `stream.allowed.test`. Then `helm upgrade` to this tree's chart with `l7.enabled: true`: roll 29.0 s, longest gap in every stream 0.11 s, no stream dropped, all 1,068 new connections answered, 240 probes of the other pod refused; the FQDNPolicy admitted as before, and given `tls` held and decided at once (the allowed name answered, another reset within a second, both nodes and families); the seventh stream reconnected through f-l7. Then `tls` taken off the policy and `helm upgrade` with `l7.enabled: false`: roll 24.3 s, longest gap 0.1 s, no stream dropped (the one f-l7 had decided included), all 1,010 new connections answered, 228 probes refused, no f-l7 on any node and `fd` saying Layer 7 is off; any SNI went through, and the policy given `tls` again admitted nothing by its names. 11/11.

The first run of it found a fault: `helm upgrade` with `l7.enabled: false` while the FQDNPolicy's `tls` was in force left the new f pod's `fd` crash-looping (`Init failed: LoadZoneBundle: filtering by name is off on this box, and this policy decides connections by name`), and the roll stopped at the first node. The node's last policy held connections for f-l7, which `fd` without Layer 7 refuses at start without counting a failed start, and the bootstrap init container kept it. The bootstrap now reads `fd.yaml` (f-cni-config is mounted into it) and stages the empty policy for such a bundle. Turned off that way (`--off direct`), three times: the roll completed (23.5 to 24.4 s), but until each node's agent's first pass its pods ran on the empty policy: streams paused up to 3.5 s, 5 of the 7 lost their connection and reconnected each time, 7 to 9 of about 1,000 new connections failed, and the other pod's probes got through 0, 1 and 2 times in 228 or 229 (in the last run both to the backend pod's IPv4 address, 5 s into the roll, while the node the other pod runs on had the empty policy). [kubernetes.md](kubernetes.md#names-in-tls) now says to take `tls` and rules by name out before turning Layer 7 off, which loses nothing (above).

**The bootstrap's window closed** (branch `k8s/bootstrap-cluster`, images `f:bscl` and `f-compiler:bscl`): where the bootstrap replaces `current`, it now lists the cluster from the API once (with the node's settings from the mounted `f-cni-config`, bounded at 10 s) and stages the agent's own translation of it, its tables full, rather than the empty policy. `kind_upgrade_l7.py --off direct`, twice: each node's bootstrap listed 2 nodes, 19 pods, 2 NetworkPolicies and 3 Services in 50 to 130 ms and staged the cluster's policy without the rules by name about 1.4 s later; roll 29.7 s and 28.0 s, longest gap in every stream 0.1 s, no stream dropped (5 of 7 before), all 1,074 and 1,056 new connections answered (7 to 9 failed before), and 236 probes of the other pod refused each time, none admitted (up to 2 before). 11/11 both times. `--off policy-first` as before: the bootstraps kept `current` (nothing held connections), roll 23.0 s, longest gap 0.1 s, no drops, all 1,000 new connections answered, 224 probes refused; Layer 7 on in that run and both others: longest gap 0.1 to 0.11 s, no drops, every new connection answered, none of 228 to 236 probes admitted. 11/11. And a plain upgrade from 0.17.0 (`kind_upgrade.py --from 0.17.0`, the released images loaded into the nodes): roll 28.3 s, longest gap 0.11 s, no drops, all 1,782 new connections answered, 452 probes refused, 6/6.

**Both in force at once: the datapath tail** (branch `l7/conformance-tail`, run 2026-12-13 on master at `38ebdd12`, which merged the datapath tail: a FirewallPolicy's drops by name in force beside an FQDNPolicy's `tls`, decided at the one park, [kubernetes-internals.md](kubernetes-internals.md#firewallpolicy-by-name-beside-tls)). The same harness and side `fqdn`, now with both policies in force on every node, so that every pod's TCP connections to ports 80 and 443 on both nodes were held for f-l7, the suites' pods' included, and the `plain` pods' `evil.allowed.test` was reset beside the `tls` pods' FQDNPolicy. Beyond the probes, the harness now counts per node what f-l7 decided beyond the prober's own connections (the suites' pods'), and each policy's drops by name over the run from the agents' `f_policy_drops_total`, which must grow on both nodes for both policies, name the policy every time, and never be of a pod outside the side's namespace. Images `f:ctail2` and `f-compiler:ctail2` (`dbc121b8`, master with the fix below):

| `l7.enabled` | side | NetworkPolicy | Services | DualStack | the side's probes | f-l7 decided, per node | beyond the prober's | drops by name, per node |
|---|---|---|---|---|---|---|---|---|
| true | `fqdn`, both in force | 46/0 | 47/0 | 22/0 | 600, as expected | 222 and 210 allowed, 150 and 150 reset | 72 and 60 | `no-evil` 100 and 100, `FQDNPolicy tls-out` 50 and 50 |
| true, `--routing tunnel --encryption wireguard` | `fqdn`, both in force | 46/0 | 47/0 | 22/0 | 816, as expected | 270 and 285 allowed, 204 and 204 reset | 66 and 81 | `no-evil` 136 and 135 (and 1 unnamed, below), `FQDNPolicy tls-out` 68 and 68 |

Every spec passed on the first run of each, skipped as above. What the probes saw, every time, both nodes and families: the `plain` pods' `evil.allowed.test` reset within a second by SNI and by Host, and `www.allowed.test` answered by both; the `tls` pods' allowed name answered and the other reset. `no-evil` was `enforced` on both nodes before and after the suites. Every reset of the prober's was a drop by name naming the policy that made it, but the one below: per round and node, four of `no-evil`'s and two of the FQDNPolicy's. What f-l7 decided beyond the prober's was all allowed: the suites' pods' connections to ports 80 and 443, held and let through as their NetworkPolicies said; no pod outside `demo` was dropped by name. The incremental comparisons: 45 and 44 passes, none differing. The suites took 462 s and 650 s.

The first two runs, on images `f:ctail` and `f-compiler:ctail` (`38ebdd12`), found a fault: natively routed (46/0, 47/0, 22/0; 816 probes as expected; 272 and 267 allowed, 204 and 204 reset, 68 and 63 beyond the prober's) and with WireGuard (46/0, 47/0, 22/0; 1,200 probes as expected; 366 and 380 allowed, 300 and 300 reset, 66 and 80 beyond), the worker's `no-evil` drops were 136 of 136 and 200 of 200 as the probes said, but 4 of them each time named no policy: the first round's four, `plain-1`'s `evil.allowed.test` by SNI and by Host, both families, recorded by the running compilation (`policy_match: match`), yet shown as an FQDNPolicy's SNI check. The agent named a FirewallPolicy's drop from the text `current` named when it polled `fwd`, and `fwd` runs a new bundle before it moves `current` to it, so a drop read in that window (or one of the last bundle read after `current` moved on) was read in another text. The agent now reads the line in the text of the record's own compilation, by its policy id ([observability.md](observability.md#seeing-drops-why-was-this-dropped)). With it, none of `no-evil`'s drops went unnamed in `f:ctail2`'s native run (100 per node) or on its WireGuard run's control plane (136). The one unnamed drop of the WireGuard run's worker is another case: `fwd` read the record after a reload (`policy_match: differs`), and names no rule of a compilation it no longer runs, as that page says for every drop; the harness counts such drops apart (its first judgement of that run, before it did, was a FAIL on that one drop).

**The bootstrap with both present** (`kind_upgrade_l7.py --off direct`, images `f:ctail2` and `f-compiler:ctail2`, the released 0.17.0 images loaded into the nodes): the harness now puts `no-evil` beside the FQDNPolicy's `tls` once Layer 7 is on, and turns Layer 7 off with both in force. Layer 7 on: roll 23.4 s, longest gap in every stream 0.1 s, no stream dropped, all 1,002 new connections answered, 228 probes of the other pod refused; `no-evil` and `tls` both in force on both nodes, the `tls` pods' allowed name held and answered and another reset, the `plain` pods' `www.allowed.test` answered and `evil.allowed.test` reset by SNI and by Host, both nodes and families; l7-stream reconnected through f-l7. Layer 7 off: each node's bootstrap found `current` holding connections for f-l7, listed 2 nodes, 19 pods, 2 NetworkPolicies and 3 Services in 156 and 191 ms and staged the cluster's policy without the rules by name about 1.4 s later; roll 28.8 s, `no-evil` in force on both nodes but for its rules by name, longest gap in every stream 0.1 s, no stream dropped, all 1,068 new connections answered, 236 probes of the other pod refused, none admitted; then any name went through from the `plain` pods by SNI and by Host, and requireSNIMatch admitted nothing. 11/11.

### Earlier: the 0.16.0 release check

Run 2026-12-07, the 0.16.0 release check with [releasing.md](releasing.md) and `tests/e2e/release_check.py` (`--helm`, `-j 1`, every job alone; `/var` had 30 GB free): master at `54f6427` with the version set to 0.16.0 (branch `rel0160`) and two fixes the check's own preparation found, neither in the cluster's code (a deploy test that named a dashboard template the console replaced, and `einheit-f`'s schema parsed from memory). Since 0.15.1 master gained LoadBalancer pools, the ingress examples and checks, drop events and verdict counters for firewall zones, the control group and the new dashboard. Kubernetes v1.37.0, no kube-proxy, with **images built as the release workflow builds them** (`ci/build.py image`, amd64), `f:0160rc` and `f-compiler:0160rc`. 29 jobs; all passed, the quickstart on its second run (below).

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --set nodeport-mode=dsr` | 46/0 | 47/0 | 22/0 |

Skipped as below (SCTP, `[Disruptive]`, three schedulable nodes). Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent ran with `F_VERIFY_INCREMENTAL=1`: 4,434 incremental passes compared with a full translation (2,101 and 2,333), none differed. On the `nodeport-mode=dsr` cluster `kind_dsr.py` passed 5/5 after the suites.

The kind scripts on the same images, every job passing on its first run: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_encap` 9/9, `kind_flows` 7/7, `kind_fqdn` 10/10, `kind_loadbalancer` 10/10, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_observe` 7/7, `kind_services` 9/9, `kind_socklb` 7/7 natively and 7/7 with `--routing tunnel`, `kind_firewall` 7/7, and `kind_ops`: `kubectl f install` single-stack (8 passed, 2 skipped), dual-stack (10, 1) and with WireGuard (9, 1), and `helm install` of `deploy/helm/f` single-stack (8, 2) and dual-stack (10, 1) with the documented line for a cluster without kube-proxy, and beside kube-proxy (8, 2).

**f's own LoadBalancer addresses** (`kind_lbpool.py`, new in this check): 10/10. A pool on kind's network, addresses in both families given, requested, refused when taken and freed; reached from a container that is no node, answered by exactly one node; `Local` announced where the endpoint is. Failover measured from the outside: 0.67 s after the announcer's f pod was deleted (bound 4.0 s), 3.34 s after the announcing node was killed (bound 6.5 s).

**Ingress controllers** (`kind_ingress.py`, new in this check): 17/17, ingress-nginx 1.15.1 (N1 to N10), Envoy Gateway 1.10.0 (G1 to G6) and `kubectl f status` (F1), each controller from its release's manifest behind an address from f's pool. Under 200 requests a second from outside, the controller's rolling restart failed 16 of 15,000 requests (0.11%, bound 1%) and f's own rolling restart none of 20,000 (bound 0.1%). The script's note that a pod's hostPort is not served was printed, as [ingress.md](ingress.md#hostport-is-not-served) says.

**Upgrade from 0.15.1** (`kind_upgrade.py --from 0.15.1`): 0.15.1's manifest and the released images, then this tree's manifest with the images above, under six streams (ClusterIP, the backend pod's address and a NodePort from a container on kind's network, both families). Natively routed: roll 28.1 s, longest gap in every stream 0.11 s, no stream dropped, all 1,776 new connections from the roll on answered, the other pod's 456 probes all refused, a half-closed connection sent again across the upgrade, a new Service answered in both families. With `routing: tunnel` and `encryption: wireguard`: roll 27.5 s, longest gap 0.11 s, no drops, 1,776 new connections answered, 472 probes refused, both nodes `wireguard-handoff: on`, 30 s of the worker's wire 6,774 WireGuard datagrams of 6,817 and no stream byte in the clear.

**The quickstart.** [quickstart-kind.md](quickstart-kind.md) as written (`kind_quickstart.py`), its blocks with this tree's kubectl-f and the images above tagged `ghcr.io/einheitdev/f:0.16.0` and `f-compiler:0.16.0`, run alone first as releasing.md says, with only the version changed on the page (20 blocks; the two using `sudo` are skipped by design). It passed on the second run. The first failed at block 19 on the order of two lines, not on what they say: the page expects each `wget: download timed out` (the client's standard error) before its `N refused` (standard output), and `kubectl exec` delivered one pair the other way round; the three connections allowed and the three refused were as the page says. The script compares the two streams as one sequence, which their delivery does not promise.

### Earlier: the 0.15.1 release check

Run 2026-12-06, the 0.15.1 release check with [releasing.md](releasing.md) and `tests/e2e/release_check.py` (`--helm`, `-j 1`, every job alone; `/var` never had less than 2.8 GB free): master at `ad1bbea` with the version set to 0.15.1 (branch `rel0151`). Since 0.15.0 master changed the docs, the website, the governance files, the Cilium measurement and the chart's Artifact Hub metadata (Chart.yaml's annotations and its README), and no code that runs in a cluster: the agent, `fd`, the datapath, `kubectl f`, FWL and the chart's templates and values are 0.15.0's. Kubernetes v1.37.0, no kube-proxy, with **images built as the release workflow builds them** (`ci/build.py image`, amd64), `f:0151rc` and `f-compiler:0151rc`.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --set nodeport-mode=dsr` | 46/0 | 47/0 | 22/0 |

Skipped as below (SCTP, `[Disruptive]`, three schedulable nodes). Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent ran with `F_VERIFY_INCREMENTAL=1`: 4,459 incremental passes compared with a full translation (2,286 and 2,173), none differed. On the `nodeport-mode=dsr` cluster `kind_dsr.py` passed 5/5 after the suites.

The kind scripts on the same images, every job passing on its first run, with the same counts as 0.15.0's: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_encap` 9/9, `kind_flows` 7/7, `kind_fqdn` 10/10, `kind_loadbalancer` 10/10, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_observe` 7/7, `kind_services` 9/9, `kind_socklb` 7/7 natively and 7/7 with `--routing tunnel`, `kind_firewall` 7/7, and `kind_ops`: `kubectl f install` single-stack (8 passed, 2 skipped), dual-stack (10, 1) and with WireGuard (9, 1), and `helm install` of `deploy/helm/f` single-stack (8, 2) and dual-stack (10, 1) with the documented line for a cluster without kube-proxy, and beside kube-proxy (8, 2).

**Upgrade from 0.15.0** (`kind_upgrade.py --from 0.15.0`): 0.15.0's manifest and the released images, then this tree's manifest with the images above, under six streams (ClusterIP, the backend pod's address and a NodePort from a container on kind's network, both families). Natively routed: roll 28.4 s, longest gap in every stream 0.1 s, no stream dropped, all 1,782 new connections from the roll on answered, the other pod's 456 probes all refused, a half-closed connection sent again across the upgrade, a new Service answered in both families. With `routing: tunnel` and `encryption: wireguard`: roll 28.1 s, longest gap 0.11 s, no drops, 1,776 new connections answered, 476 probes refused, both nodes `wireguard-handoff: on`, 30 s of the worker's wire 6,836 WireGuard datagrams of 6,887 and no stream byte in the clear.

**The quickstart.** [quickstart-kind.md](quickstart-kind.md) as written (`kind_quickstart.py`), its blocks with this tree's kubectl-f and the images above tagged `ghcr.io/einheitdev/f:0.15.1` and `f-compiler:0.15.1`, run alone first as releasing.md says: every block passed as written on the first run, with only the version changed on the page (20 blocks; the two using `sudo` are skipped by design).

### Earlier: the 0.15.0 release check

Run 2026-12-05, the 0.15.0 release check with [releasing.md](releasing.md) and `tests/e2e/release_check.py` (`--helm`, **`-j 1`**: two conformance clusters at once left 1.6 GB free on the workstation's `/var`, and the upgrade jobs would have taken it under the run's 1.5 GB floor, so every job ran alone): master at `38f2448` (XDP NodePort acceleration, newcomer pass 4: switching from Cilium, crash causes in `kubectl f status`, `kubectl f sysdump`, settings checked everywhere, the agent-not-ready taint, log level, the chart's platform values and monitoring) with the version set to 0.15.0 (branch `rel0150`), Kubernetes v1.37.0, no kube-proxy, with **images built as the release workflow builds them** (`ci/build.py image`, amd64), `f:0150rc` and `f-compiler:0150rc`.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --set nodeport-mode=dsr` | 46/0 | 47/0 | 22/0 |

Skipped as below (SCTP, `[Disruptive]`, three schedulable nodes). Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent ran with `F_VERIFY_INCREMENTAL=1`: 4,647 incremental passes compared with a full translation (2,310 and 2,337), none differed. On the `nodeport-mode=dsr` cluster `kind_dsr.py` passed 5/5 after the suites. `nodeport-acceleration` was left off: on kind the uplink is a veth, which `fd` keeps on the tc path.

The kind scripts on the same images, every job passing on its first run: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_encap` 9/9, `kind_flows` 7/7, `kind_fqdn` 10/10, `kind_loadbalancer` 10/10, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_observe` 7/7, `kind_services` 9/9, `kind_socklb` 7/7 natively and 7/7 with `--routing tunnel`, `kind_firewall` 7/7, and `kind_ops`: `kubectl f install` single-stack (8 passed, 2 skipped), dual-stack (10, 1) and with WireGuard (9, 1), and `helm install` of `deploy/helm/f` single-stack (8, 2) and dual-stack (10, 1) with the documented line for a cluster without kube-proxy, and beside kube-proxy (8, 2).

**Upgrade from 0.14.0** (`kind_upgrade.py --from 0.14.0`): 0.14.0's manifest and the released images, then this tree's manifest with the images above, under six streams (ClusterIP, the backend pod's address and a NodePort from a container on kind's network, both families). Natively routed: roll 28.5 s, longest gap in every stream 0.1 s, no stream dropped, all 1,782 new connections from the roll on answered, the other pod's 452 probes all refused, a half-closed connection sent 8 MiB after 75 s quiet across the upgrade, a new Service answered in both families. With `routing: tunnel` and `encryption: wireguard`: roll 27.5 s, longest gap 0.11 s, no drops, 1,770 new connections answered, 472 probes refused, both nodes `wireguard-handoff: on`, 30 s of the worker's wire 6,800 WireGuard datagrams of 6,847 and no stream byte in the clear. The roll took as long as 0.14.0's (27.7 s and 27.9 s).

**The quickstart.** [quickstart-kind.md](quickstart-kind.md) as written (`kind_quickstart.py`), its blocks with this tree's kubectl-f and the images above tagged `ghcr.io/einheitdev/f:0.15.0` and `f-compiler:0.15.0`, run alone first as releasing.md says: once to update the page to 0.15.0's output (the `settings:` line `kubectl f status` now prints under its table, in each of the four status blocks), then every block as written (20 blocks; the two using `sudo` are skipped by design).

### Earlier: the 0.14.0 release check

Run 2026-12-05, the 0.14.0 release check with [releasing.md](releasing.md) and `tests/e2e/release_check.py` (`-j 2`, `--helm`): master at `fdac18b` (newcomer pass 3, link-local IPv6 not a policy drop, IPv4-only pods without IPv6, drops naming `init` and FQDNPolicies) with the version set to 0.14.0 (branch `rel0140`), Kubernetes v1.37.0, no kube-proxy, with **images built as the release workflow builds them** (`ci/build.py image`, amd64), `f:0140rc` and `f-compiler:0140rc`.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --set nodeport-mode=dsr` | 46/0 | 47/0 | 22/0 |

Skipped as below (SCTP, `[Disruptive]`, three schedulable nodes). Two clusters at a time, every spec passed on the first run. On the natively routed and the WireGuard clusters every agent ran with `F_VERIFY_INCREMENTAL=1`: 4,465 incremental passes compared with a full translation (2,213 and 2,252), none differed. On the `nodeport-mode=dsr` cluster `kind_dsr.py` passed 5/5 after the suites.

The kind scripts on the same images, every job passing on its first run: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_encap` 9/9, `kind_flows` 7/7, `kind_fqdn` 10/10, `kind_loadbalancer` 10/10, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_observe` 7/7, `kind_services` 9/9, `kind_socklb` 7/7 natively and 7/7 with `--routing tunnel`, `kind_firewall` 7/7, and `kind_ops`: `kubectl f install` single-stack (8 passed, 2 skipped), dual-stack (10, 1) and with WireGuard (9, 1), and `helm install` of `deploy/helm/f` single-stack (8, 2) and dual-stack (10, 1) with the documented line for a cluster without kube-proxy, and beside kube-proxy (8, 2).

**Upgrade from 0.13.0** (`kind_upgrade.py --from 0.13.0`): 0.13.0's manifest and the released images, then this tree's manifest with the images above, under six streams (ClusterIP, the backend pod's address and a NodePort from a container on kind's network, both families). Natively routed: roll 27.7 s, longest gap in every stream 0.11 s, no stream dropped, all 1,770 new connections from the roll on answered, the other pod's 452 probes all refused, a half-closed connection sent 8 MiB after 75 s quiet across the upgrade, a new Service answered in both families. With `routing: tunnel` and `encryption: wireguard`: roll 27.9 s, longest gap 0.11 s, no drops, 1,776 new connections answered, 472 probes refused, both nodes `wireguard-handoff: on`, 30 s of the worker's wire 6,802 WireGuard datagrams of 6,846 and no stream byte in the clear. The roll took as long as 0.13.0's (27.9 s and 28.5 s).

**The quickstart.** [quickstart-kind.md](quickstart-kind.md) as written (`kind_quickstart.py`), its blocks with this tree's kubectl-f and the images above tagged `ghcr.io/einheitdev/f:0.14.0` and `f-compiler:0.14.0`, run alone first as releasing.md says: every block passed as written with only the version changed on the page (19 blocks; the two using `sudo` are skipped by design).

### Earlier: the 0.13.0 release check

Run 2026-12-04, the 0.13.0 release check, the first made by [releasing.md](releasing.md) and `tests/e2e/release_check.py` (`-j 2`): master at `f84cd2b` (the 4-tuple move, newcomer pass 2, the MIT license) with the version set to 0.13.0 (branch `rel0130`), Kubernetes v1.37.0, no kube-proxy, with **images built as the release workflow builds them** (`ci/build.py image`, amd64), `f:0130rc` and `f-compiler:0130rc`.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --set nodeport-mode=dsr` | 46/0 | 47/0 | 22/0 |

Skipped as below (SCTP, `[Disruptive]`, three schedulable nodes). Two clusters at a time, every spec passed on the first run: no etcd timeouts this time. On the natively routed and the WireGuard clusters every agent ran with `F_VERIFY_INCREMENTAL=1`: 4,615 incremental passes compared with a full translation (2,338 and 2,277), none differed. On the `nodeport-mode=dsr` cluster `kind_dsr.py` passed 5/5 after the suites.

The kind scripts on the same images: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_encap` 9/9, `kind_flows` 7/7, `kind_fqdn` 10/10, `kind_loadbalancer` 10/10, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_observe` 7/7, `kind_services` 9/9, `kind_socklb` 7/7 natively and 7/7 with `--routing tunnel`, `kind_firewall` 7/7, and `kind_ops`: `kubectl f install` single-stack (8 passed, 2 skipped), dual-stack (10, 1) and with WireGuard (9, 1), and `helm install` of `deploy/helm/f` single-stack (8, 2) and dual-stack (10, 1) with the documented line for a cluster without kube-proxy (`api-host`, `api-port`, `nodeports=1`; before this check the script left out `nodeports=1`, so its NodePort check was skipped rather than run), and beside kube-proxy (8, 2). `masq-ds` failed in the first run, 8 of 17 checks, each from check 5 on that needed the outside container: `kind_masq.py` named its outside container `f-masq-internet` whatever the cluster, so the `masq` job, ending first, deleted the one `masq-ds` was using. Fixed on `rel0130` (the container is `<cluster>-internet`, as in `kind_encap.py`, which shares it); `masq` and `masq-ds` run again together then passed 9/9 and 17/17, and `encap`, which uses the same container, run alone failed its check 4 once: its capture of pod addresses outside the tunnel caught two worker pods' packets to the API server at the control-plane node's own address, which leave natively by design ([kubernetes-internals.md](kubernetes-internals.md#not-done-yet-in-detail), the tunnel on a network that checks sources), and which the earlier runs had not happened to catch. The check now captures pod-to-pod packets only (`src net` and `dst net` the pod range), and `encap` passed 9/9 again.

**Upgrade from 0.12.0** (`kind_upgrade.py --from 0.12.0`): 0.12.0's manifest and the released images, then this tree's manifest with the images above, under six streams (ClusterIP, the backend pod's address and a NodePort from a container on kind's network, both families). Natively routed: roll 27.9 s, longest gap in every stream 0.11 s, no stream dropped, all 1,776 new connections from the roll on answered, the other pod's 452 probes all refused, a half-closed connection sent 8 MiB after 75 s quiet across the upgrade, a new Service answered in both families. With `routing: tunnel` and `encryption: wireguard`: roll 28.5 s, longest gap 0.11 s, no drops, 1,782 new connections answered, 484 probes refused, both nodes `wireguard-handoff: on`, 30 s of the worker's wire 6,788 WireGuard datagrams of 6,837 and no stream byte in the clear. The roll took longer than 0.12.0's natively routed one (13.8 s): each node now waits for the new agent's first pass before the next node rolls (the agent's readiness probe).

**The 4-tuple move on the release images.** The forced collision of [kubernetes-internals.md](kubernetes-internals.md#services) ("A 4-tuple two flows would share"), on a dual-stack native two-node cluster with the images above: a stream through the ClusterIP and then a direct connection to the backend from the same port, and the other way round, 5 times per order and family: 0 of 20 streams lost, every second connection answered.

**The quickstart.** [quickstart-kind.md](quickstart-kind.md) as written (`kind_quickstart.py`), its blocks with this tree's kubectl-f and the images above tagged `ghcr.io/einheitdev/f:0.13.0` and `f-compiler:0.13.0`: once to update the page to 0.13.0's output (install's `Applying f 0.13.0 ...`, explain's why-lines without identity numbers, `policy test`'s `step 5`, and `kubectl f status --wait` in place of the `sleep`s, with the status tables it prints), then 19 of 19 blocks as written, as the release check's `quickstart` job.

### Earlier: the 0.12.0 release check

Run 2026-12-04, the 0.12.0 release check: master at `447f2b1` (flow records; direct server return; a flow is new where it is delivered; the conntrack state byte) with the version set to 0.12.0 (branch `rel0120`), Kubernetes v1.37.0, no kube-proxy, with **images built as the release workflow builds them** (`ci/build.py image`, amd64), `f:0120rc` and `f-compiler:0120rc`.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --set nodeport-mode=dsr` | 46/0 | 47/0 | 22/0 |

Skipped as in the runs below (SCTP, `[Disruptive]`, three schedulable nodes). **Run first four at a time on one machine, three clusters failed specs on the API server's storage, not on f:** the tunnel cluster one NetworkPolicy spec (`Unable to create netpol ...: etcdserver: request timed out`), the IPv6-only cluster one (`Couldn't delete ns ...: etcdserver: request timed out`), the WireGuard cluster two Services specs within the same second (creating a Deployment, deleting a pod: `etcdserver: request timed out`), while the host's IO pressure averaged 10% over five minutes as other clusters loaded images. Each of the three was run again alone and passed every spec (the table). On the natively routed and the WireGuard clusters every agent ran with `F_VERIFY_INCREMENTAL=1`: 4,437 incremental passes compared with a full translation (2,113 and 2,324), `f_agent_incremental_checks_total{result="differs"}` 0 on every agent; the first, loaded WireGuard run's 1,949 likewise. On the `nodeport-mode=dsr` cluster both nodes published `f.einheit.dev/dsr: on`, and `tests/e2e/kind_dsr.py` passed 5/5 after the suites.

The kind scripts all passed on the same images: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_observe` 7/7, `kind_services` 9/9, `kind_encap` 9/9, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_fqdn` 10/10, `kind_flows` 7/7, `kind_loadbalancer` 10/10, `kind_socklb` 7/7 natively routed and 7/7 with `--routing tunnel`, and `kind_ops` (`kubectl f install`, `status`, `connectivity test`) single-stack, dual-stack and with WireGuard, plus `helm install` of `deploy/helm/f` with default values single-stack, dual-stack and beside kube-proxy. `kind_socklb` had not been run since NetworkPolicy became table writes and failed on two stale expectations, fixed on branch `rel0120`: it waited for a compile after a NetworkPolicy (now each agent's `policy: in force:` line, as `kind_cni` waits), and looked for the agent's start line without the `IPv6` field added with dual stack. One `kind_socklb` cluster failed in kind's own `kubeadm init` and was made again.

**Upgrade from 0.11.0.** As for 0.11.0 below, scripted for this check (the script is not in the repository): a dual-stack cluster made with 0.11.0's manifest (`v0.11.0`'s `deploy/k8s/f-cni.yaml`) and the released images the nodes pulled (`ghcr.io/einheitdev/f:0.11.0`, `f-compiler:0.11.0`), a NetworkPolicy admitting only `role=client` pods and kind's network to the backend, a client pod on the control-plane node streaming through the ClusterIP and to the backend pod's address on the worker in each family, a container on kind's network that is no node streaming through the control-plane node's NodePort (`externalTrafficPolicy: Cluster`) in each family, each target also opened anew every 0.5 s, and a `role=other` pod probing the same targets; then this release's manifest with the images above applied. With `routing: tunnel` and `encryption: wireguard`, twice: rolls of 55.5 s and 24.6 s, **no connection lost**: in every one of the six streams the longest gap was 0.11 s (the stream's own period 0.1 s), every new connection from the roll on was answered (424 and 362-363 per target), the other pod's 772 and 700 probes all refused, a Service made afterwards answered in both families, both nodes published `f.einheit.dev/wireguard-handoff: on` before and after, and 30 s of the worker's eth0 afterwards held 6,837 and 6,820 WireGuard datagrams and no byte of any stream in the clear. The same upgrade on a natively routed, unencrypted cluster: roll 13.8 s, longest gap in every stream 0.10 s, no connection lost during or after the roll, all 279 new connections per target answered, all 588 of the other pod's probes refused, a new Service answering in both families. (Its IPv6 ClusterIP stream's very first connection, at the client's start on 0.11.0 134 s before the upgrade, timed out once; the stream connected 3.4 s later and ran unbroken from then on.) The stalls the 0.11.0 check saw on this machine (1-8 s, beginning after the roll) did not recur in these three runs.

**Conntrack's state byte across the upgrade.** 0.12.0 reads conntrack entries 0.11.0 made in the pinned maps by the new layout ([FWL_V04_SPEC.md](FWL_V04_SPEC.md#conntrack-conntrackpktstate), "The state byte"). Checked in each upgrade run with a client pod on the control-plane node under a deny-all ingress NetworkPolicy, whose server on the worker answers and half-closes the connection. On 0.11.0 such a connection that went quiet for 75 s then stalled sending 8 MiB (`TimeoutError`), every run: 0.11.0 read the server's FIN as the connection closed and removed the entry after 10 s. A second one was half-closed on 0.11.0 and kept alive by a byte a second through the upgrade; both nodes listed its entry `invalid` on 0.11.0 and `established` after the roll, and on 0.12.0 it went quiet for 75 s and then sent 8 MiB in 0.02-0.04 s, every run: the entry 0.11.0 made survived and reads as open.

**The NetworkPolicy bypass, before and after.** On a natively routed two-node cluster with 0.11.0's manifest and images: a pod under a deny-all ingress NetworkPolicy and a pod with none, each behind a NodePort, reached from a container on kind's network through the control-plane node (backend on the other node) and through the worker (backend local). With no FirewallPolicy the first was refused and the second answered, three times each. With `node-guard`, a FirewallPolicy whose `@tc_ingress(uplink)` begins `allow if conntrack(pkt).state in [established, related]` and drops port 23, **the pod under the deny-all policy answered every time, through both nodes**. After this release's manifest and images, with `node-guard` still in force on both nodes (`kubectl f status`: `1 in force`), it was refused every time again, the other pod answered, and port 23 stayed dropped. The same on 0.11.0 with a host FirewallPolicy in `node-ssh`'s form instead (`allow if` the source is in kind's network (the outside client's), then the drop of port 23, nothing reading conntrack) left the pod under the deny-all policy refused every time: only a policy that reads conntrack opened it.

**The quickstart.** [quickstart-kind.md](quickstart-kind.md) run end to end, its blocks as written, with `kubectl f` installed by pipx from the branch (`pipx install ./kubectl-f`, which the page's `pipx install` of the tag stands for), the cluster named `rel0120-qs` (`kind create cluster --name`), and the images above tagged `ghcr.io/einheitdev/f:0.12.0` and `f-compiler:0.12.0` and `kind load`ed after the cluster was made, since a release's images are published only once it is tagged. Every output matched the page, once to write it and once more as written (pass 2 matching every expected line; the status table's header is padded to the node names' width, `rel0120-qs-control-plane` six characters wider than kind's default).

### Earlier: the 0.11.0 release check, and direct server return

**Direct server return** (branch `xdp-nodeport`, run 2026-12-04): Kubernetes v1.37.0, no kube-proxy, `--dual-stack`, natively routed, images built as the release workflow builds them (`ci/build.py image`, `f:xdpnp` / `f-compiler:xdpnp` at the branch before its rebase onto `be8f5cc`). With `nodeport-mode: dsr` (both nodes annotated `f.einheit.dev/dsr: on`): NetworkPolicy 46/0, Services 47/0, DualStack 22/0. Then on the same cluster with the key removed and the DaemonSet rolled out (both annotations taken away): 46/0, 47/0, 22/0. `tests/e2e/kind_dsr.py` on the DSR cluster: 5/5, a container on kind's network that is no node, through a `Cluster` NodePort on the control-plane node to a backend on the worker, seen by the backend as itself over TCP and UDP, answered from the NodePort; IPv6 seen as the node (snat). Skipped as in the runs below.

Run 2026-12-04, the 0.11.0 release check: master at `665582e` (incremental translation in f-agent; `rate_limit` exact by default) with the version set to 0.11.0 (branch `rel0110`), Kubernetes v1.37.0, no kube-proxy, with **images built as the release workflow builds them** (`ci/build.py image`, amd64), `f:0110rc` and `f-compiler:0110rc`.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |

Skipped as in the runs below (SCTP, `[Disruptive]`, three schedulable nodes).

**Incremental translation checked.** On the natively routed and the WireGuard clusters, and in `kind_services`, `kind_fqdn` and the FirewallPolicy check, every agent ran with `F_VERIFY_INCREMENTAL=1`, comparing each incremental pass with a full translation table by table; every agent of every cluster was scraped as the cluster was deleted. `f_agent_incremental_checks_total{result="differs"}`: 0 on every agent. On the two conformance clusters 4,366 incremental passes were each compared (2,264 and 2,126 comparisons with the full passes; `equal` every time), and the FirewallPolicy cluster's 88, with 7 full passes for the FirewallPolicies in force changing. On the WireGuard cluster each agent counted one pass `reason="error"`: the API server answered the identity map's write with `etcdserver: request timed out` (four clusters on one machine), the incremental pass gave way to a full one, which got the same answer and was retried, and the engine was built again: the designed fallback.

The kind scripts all passed on the same images: `kind_cni` 9/9, `kind_dualstack` 16/16, `kind_observe` 7/7, `kind_services` 9/9, `kind_encap` 9/9, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_fqdn` 10/10, and `kind_ops` (`kubectl f install`, `status`, `connectivity test`) single-stack, dual-stack and with WireGuard, plus `helm install` of `deploy/helm/f` with default values single-stack, dual-stack and beside kube-proxy; and `kubectl f explain` held to real connections, then `kubectl f connectivity test --conformance` on the same cluster. Two kind clusters (`kind_cni`, and one upgrade run) failed in kind's own `kubeadm init` while four clusters were being made at once, before f was installed, and were made again.

**Upgrade from 0.10.0.** As for 0.10.0 below: a dual-stack cluster with `routing: tunnel` and `encryption: wireguard` made with 0.10.0's manifest (`v0.10.0`'s `deploy/k8s/f-cni.yaml`) and its images from Docker Hub (`kruskowski/f:0.10.0`, `kruskowski/f:0.10.0-compiler`), a NetworkPolicy in force, streams through a ClusterIP and to a pod's address from the control-plane node to the worker, and from a container on kind's network that is no node, a stream through the control-plane node's NodePort to a backend pod on the worker in each family plus a new HTTP connection every 0.5 s in each family; then this release's manifest with the images above applied. Run twice: rolls of 13 and 20 s; **no connection lost** in either (every stream still arriving at the end, all 231 and 218 new NodePort connections in each family during and after the roll answered, the NetworkPolicy refusing and admitting as before throughout, a Service made afterwards answering); both nodes published `f.einheit.dev/wireguard-handoff: on` before and after, and the worker's eth0 held nothing of any flow in the clear before (0.10.0 already encrypts the NodePort reply) or after (30 s: 5,051 and 5,104 WireGuard datagrams, the only other traffic the API server's). The second run's longest gap in any of the eight directions was 0.12 s (the stream's own period 0.1 s). The first run's was 1.38 s, in three of the four directions towards the worker; the same upgrade on a natively routed, unencrypted cluster (14 s) stalled three streams towards the worker for 6.0-7.8 s, beginning 70 s after the roll had ended, with no connection lost and every new connection answered; run again (15 s), its longest gap was 0.11 s and all 211 new connections in each family were answered. `rollout restart` of this release under the same streams, twice: once longest gap 0.11 s everywhere, once 2.73 s on one direction. **The same stalls happen with 0.10.0 on this machine now:** a `rollout restart` of 0.10.0 itself under the same streams, run beside them, once longest gap 0.11 s, once 3.79 s on the IPv6 NodePort stream 57 s after its roll had ended. Nothing in f wrote to fd during the native run's stall (the worker's agent wrote 2 batches in its life, both after it), and fd and the datapath are unchanged since 0.10.0 for a cluster without rate limits. The 0.10.0 check, with the same scripts on the same machine hours earlier, saw none; this one ran beside an API server that timed out on etcd (above). The stalls are this host's, not the release's, as far as this check can tell; a quieter machine would settle it.

**FirewallPolicy.** On a dual-stack, natively routed cluster, both examples as [kubernetes.md](kubernetes.md#firewallpolicy-policy-written-in-fwl) documents them, read from the page. **`ssh-guard` banned every one of ten fresh clients** (a ban lasts an hour, so a new pod per trial) that opened 12 SSH connections, six of them one after another and four all at once, **each after exactly four connections**, from every port of the selected pod, while each still reached an unselected pod and another client still reached SSH, where 0.10.0's per-CPU budgets let 8 of 12 through before its one ban. A `spec.tables` blocklist entry refused a third client with no reload; a version failing its own test (`rate_limit(10, ...)`) was refused on both nodes with a `FirewallPolicyRefused` Event, `kubectl f status` exiting 1, and the ban held under the previous version; `kubectl f simulate` named `ssh-guard` for a blocklisted source. `node-ssh` on the worker, labelled as its selector asks, dropped SSH to a hostNetwork listener from outside the cluster in both families, let a pod's through, and left the control-plane node open and unrecompiled. `kubectl f policy test` without `--image` names `ghcr.io/einheitdev/f-compiler:0.11.0` as its default, and with that tag on the local `f-compiler:0110rc` passed both examples and refused the failing version (exit 1).

This check found one fault, fixed on branch `rel0110` (`972d829`): while any FQDNPolicy is in the cluster the agent translates whole, as documented, but counted every such pass after the first as `f_agent_full_passes_total{reason="not_built"}` and logged "the engine is built at this pass", and an agent that started with an FQDNPolicy never counted `fqdn` (`kind_fqdn`: 7 full passes, all `not_built`). What it wrote was right; the metric and the log named the wrong reason. With the fix (images `f:0110rc2` at `972d829`, built the same way), `kind_fqdn` passed 10/10 again, its agents counting the passes with the FQDNPolicy in force `fqdn` and building the engine again once it was deleted; `agent/tests/test_incremental.py` holds both cases.

### Earlier: the 0.10.0 release check

Run 2026-12-03 and 2026-12-04, the 0.10.0 release check: master at `5c894a8` with the version set to 0.10.0 (branch `rel0100`), Kubernetes v1.37.0, no kube-proxy, with **images built as the release workflow builds them** (`ci/build.py image`, amd64), `f:0100rc` and `f-compiler:0100rc`.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |

Skipped as in the runs below (SCTP, `[Disruptive]`, three schedulable nodes).

The kind scripts all passed on the same images: `kind_cni` 9/9 (the uninstall and reinstall leaving nothing behind among them), `kind_dualstack` 16/16, `kind_observe` 7/7, `kind_services` 9/9, `kind_encap` 9/9, `kind_masq` 9/9 and with `--dual-stack` 17/17, `kind_fqdn` 10/10, and `kind_ops` (`kubectl f install`, `status`, `connectivity test`) single-stack, dual-stack and with WireGuard, plus `helm install` of `deploy/helm/f` with default values single-stack, dual-stack and beside kube-proxy; and `kubectl f explain` held to real connections, then `kubectl f connectivity test --conformance` on the same cluster. Two of them failed once and passed when run again: `kind_services` check 9 (an affinity timeout of 5 s: a client "in use" made 4 fetches in 10 s while four clusters shared the machine, so the timeout ran out between two of them; alone, 10 fetches, all on one backend) and `kind_fqdn` (its pods were created before the namespace's default ServiceAccount existed). The check found one fault, below.

**Upgrade from 0.9.0.** A dual-stack cluster with `routing: tunnel` and `encryption: wireguard` was made with 0.9.0's manifest (`v0.9.0`'s `deploy/k8s/f-cni.yaml`) and its images from Docker Hub (`kruskowski/f:0.9.0`, `kruskowski/f:0.9.0-compiler`), with a NetworkPolicy in force and, each timestamped where it arrived (a line every 0.1 s each way): a stream through a ClusterIP and one to a pod's address, from the control-plane node to the worker; and from a container on kind's network that is no node, a stream through the control-plane node's NodePort to a backend pod on the worker in each family (`externalTrafficPolicy: Cluster`), plus a new HTTP connection by the same path every 0.5 s in each family. Then this release's manifest with the images above was applied. The roll took 14 s; in none of the eight directions of the four streams was there a gap longer than 0.11 s (the stream's own period), every stream was still arriving at the end, all 207 new NodePort connections in each family during and after the roll were answered, the NetworkPolicy refused and admitted as before throughout, and a Service made afterwards answered. Captured on the worker's eth0 in its own network namespace (an `AF_PACKET` counter in the compiler image, no tcpdump): on 0.9.0, 10 s held 274 IPv4 and 175 IPv6 frames of the NodePort flows in the clear, the replies, as 0.9.0 documents; after the upgrade, both nodes published `f.einheit.dev/wireguard-handoff: on` and 30 s held 5,107 WireGuard datagrams and not one frame of any flow in the clear, the only other traffic the API server's (6443). A `rollout restart` of this release under the same streams (13 s) and the same upgrade on a natively routed, unencrypted dual-stack cluster (13 s) lost nothing either: longest gap 0.11 s, every new connection answered.

**FirewallPolicy.** On a dual-stack, natively routed cluster, both examples as [kubernetes.md](kubernetes.md#firewallpolicy-policy-written-in-fwl) documents them, read from the page: `ssh-guard` banned a client that opened SSH connections in quick succession from every port of the selected pod (8 of 12 connected before the ban, the buckets being per CPU), while the same client still reached an unselected pod and another client still reached SSH; a `spec.tables` blocklist entry refused a third client with no reload; a version failing its own test (`rate_limit(10, ...)`) was refused on both nodes with a `FirewallPolicyRefused` Event, `kubectl f status` exiting 1, and the ban held under the previous version; `kubectl f simulate` named `ssh-guard` for a blocklisted source. `node-ssh` on the worker, labelled as its selector asks, dropped SSH to a hostNetwork listener from outside the cluster in both families, let a pod's through, and left the control-plane node open and unrecompiled. `kubectl f policy test` without `--image` names `ghcr.io/einheitdev/f-compiler:0.10.0` as its default, and with that tag on the local `f-compiler:0100rc` passed both examples and refused the failing version (exit 1).

This check found one fault, fixed on branch `rel0100` (`2fbd7a4`): `kubectl f connectivity test` run straight after `kubectl f status` passed (`kind_ops` with Helm beside kube-proxy) failed with "no schedulable, Ready node": a node is Ready a moment before the node lifecycle controller takes its `not-ready` taint away. It now waits, up to 60 s, while a Ready node still carries such a taint, and says why each node takes no test pod. With the fix `kind_ops` with Helm beside kube-proxy passed twice, and `kind_ops` and `kind_ops --helm` again.

### Earlier: the master check after 0.9.0

Run 2026-12-03, the master check after 0.9.0: master at `5c2cd3b` (FirewallPolicy and `f-agent simulate`; the WireGuard NodePort reply's handoff), Kubernetes v1.37.0, no kube-proxy, images built as the release workflow builds them (`ci/build.py image`): `f:kc` at `5c2cd3b` for the WireGuard cluster, `f:kc3` at `3eb346b` (with the two fixes below) for the native one.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack --routing tunnel --encryption wireguard`, upgraded from 0.9.0 | 46/0 | 47/0 | 22/0 |
| `--dual-stack`, `routing: native`, with two FirewallPolicies in force | 46/0 | 47/0 | 22/0 |

Skipped as in the runs below (SCTP, `[Disruptive]`, three schedulable nodes). The native cluster ran the suites with the documented `ssh-guard` and `node-ssh` in force (the suites' pods are not selected; `node-ssh`'s uplink block runs on every packet reaching the worker).

**The WireGuard NodePort reply.** The cluster was made with 0.9.0's manifest and images (`ghcr.io/einheitdev/f:0.9.0`), a backend pod on the worker behind a dual-stack NodePort (`externalTrafficPolicy: Cluster`), and a client in a container on kind's network that is no node, holding a stream (a line every 0.1 s) through the control-plane node's NodePort in each family and opening a new connection every 0.5 s in each; the worker's eth0 was captured in its own network namespace throughout. On 0.9.0 the replies' payload crossed that eth0 in the clear, as documented. Then master's manifest with `f:kc` was applied: the roll took 14 s, the longest gap in either stream was 0.1 s (the stream's own period), no connection dropped and all 244 new connections were answered; the replies were in the clear until the roll ended and encrypted from then on, the established connections included. Both nodes then published `f.einheit.dev/wireguard-handoff: on`. A capture of 45 s after that held 3362 WireGuard datagrams and not one reply byte in the clear, in either family; nothing of the flows (port 8080 or 30080, a pod address) appeared on eth0 at all, the only other IPv4 being the API server's (6443, node to node, which is not encrypted). A `rollout restart` of f under the same streams lost nothing either, with four reply segments in the clear while an agent restarted, as [kubernetes.md](kubernetes.md#encryption-between-nodes) says it does while a node does not hold the handoff.

**FirewallPolicy.** On the native cluster, the documented `ssh-guard` (with a NetworkPolicy admitting only `role=client` pods to the SSH pod): a client's fifth SSH connection within a second was refused and so, from then on, was every port of that pod to it, while its neighbour pod stayed open to the same client, another client went on reaching the SSH pod, and a pod without the label stayed refused by the NetworkPolicy. A `spec.tables` change put a client in the blocklist with a table write and no compile. A version that fails its own test (`rate_limit(10, ...)`) was refused on both nodes with the ERROR line and a `FirewallPolicyRefused` Event from each, `f_agent_firewall_policies{state="previous"} 1`, the refusal in `/status` and `kubectl f status` (exit 1); the node's running text kept `rate_limit ( 3 , ...)`, including after the agent's pod was deleted and came back, and a ban learned before the change held across it. The documented `node-ssh` on the labelled worker dropped SSH from outside in both families, let a pod's through, and left the control-plane node alone. `kubectl f policy test` (with `--image` of these images) passed both and refused the failing version; `kubectl f simulate` answered with and without proposals, `--without`, and a refused proposal.

The rate limit is per CPU ([kubernetes.md § Limits](kubernetes.md#limits-1)): on this 20-CPU host a client's SYNs landed on different CPUs' buckets now and then, so a ban took up to seven connections rather than five. That is documented, and is why the policy's own `.pkt` tests, not a count of connections, are the check of its logic.

This check found three faults, fixed on branch `kindcheck`:

- `kubectl f simulate` (and `explain`'s model of the other nodes) answered with no history: with `ssh-guard` changed to a version that fails its tests, every node kept the previous one in force, and simulate, with no proposal, said `REFUSED, not in force` and named NetworkPolicy for a drop the policy's blocklist made. The model now starts from the record of the node it runs on (`firewall.json`, read only) (`9c8e9a6`).
- explain ran the uplink's hooks with no endpoint, while fd holds the uplink as the host, which is what a FirewallPolicy's uplink block is guarded by: simulate said SSH from outside to the worker was allowed while `node-ssh` dropped it (`3eb346b`).
- The documented `node-ssh` read `pkt.src_ip` alone, so on a dual-stack node it left SSH over IPv6 open; adding an IPv6 rule of the same form drops each family's SSH from everywhere instead (a comparison on the absent address is false, its `not` true). The example now names each family's site with `allow if` and has IPv6 tests (`cd4aced`).

### Earlier: the 0.9.0 release check

Run 2026-12-03, the 0.9.0 release check: master at `7cc5760` with branch `rel090`'s fixes, Kubernetes v1.37.0, no kube-proxy, with **images built as the release workflow builds them** (`ci/build.py image`, amd64), `f:090rc4` and `f-compiler:090rc4`, rather than overlays on an earlier release.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack` | 46/0 | 47/0 | 22/0 |
| `--dual-stack --routing tunnel` | 46/0 | 47/0 | 22/0 |
| `--ipv6-only` | 46/0 | 47/0 | – |
| `--dual-stack --routing tunnel --encryption wireguard` | 46/0 | 47/0 | 22/0 |

The kind scripts all passed on the same images: `kind_cni`, `kind_dualstack`, `kind_observe`, `kind_services`, `kind_encap`, `kind_masq` (and `--dual-stack`), `kind_fqdn` 10/10, and `kind_ops` (`kubectl f install`, `status`, `connectivity test`) single-stack, dual-stack and with WireGuard, plus `helm install` with default values single-stack, dual-stack and beside kube-proxy. An upgrade from 0.8.2 (its manifest and images, then this release's), with a NetworkPolicy in force and two TCP streams across nodes, one through a ClusterIP and one to a pod's address: both streams carried on through the rollout, the longest gap 2 s; the policy stayed enforced throughout and a new Service answered after it. A `rollout restart` of f keeps both kinds of stream the same way.

Testing with release-built images found two bugs the overlay runs had not, both fixed before the release: every recreation of an f pod (upgrade, restart, drain) booted the node's fd on empty tables for about a second, which cut connections through a ClusterIP (fd now moves its last-known-good with each armed reload, and the bootstrap restages only a bundle fd failed to start); and after `kubectl delete`, the agent's loop could put back the routes, the tunnel and WireGuard devices and the CNI configuration the pre-stop hook had removed (they now take turns under a lock).

### Earlier: 0.8.2 with explain and wireguard

Run 2026-12-03, branch `integrate-082`: master at `501be5f` (0.8.2, IPv6 table keys in `fwl_v6_key`) with `explain` (drop records v2 carrying `policy_id`) and `wireguard` (`encryption: wireguard`) merged, Kubernetes v1.37.0, no kube-proxy, `docker.io/library/f:int082` and `f-compiler:int082`: the released `ghcr.io/einheitdev/f:0.8.1` with the branch's `fd`, `fctl` and `f-cni` built on the host with the release preset and Debian 13's `loopback` plugin, and the released `f-compiler:0.8.1` with the branch's `fwl` and `f_agent` packages and the host's `wg`.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack`, `routing: native` | 46 passed, 0 failed | 47 passed, 0 failed | 22 passed, 0 failed |
| `--dual-stack --routing tunnel` | 46 passed, 0 failed | 47 passed, 0 failed | 22 passed, 0 failed |
| `--ipv6-only`, `routing: native` | 46 passed, 0 failed | 47 passed, 0 failed | - |
| `--dual-stack --routing tunnel --encryption wireguard` | 46 passed, 0 failed | 47 passed, 0 failed | 22 passed, 0 failed |

Skipped as in the runs below (SCTP, `[Disruptive]`, three schedulable nodes). With `--encryption wireguard` every node had `f_wg` at MTU 1440, rules 2490-2492 into table 249 and `rp_filter` 0 on `f_wg` alone; the tunnel gives way to WireGuard, so no `f_vxlan`. The kind scripts that wait for `policy: in force:`: `kind_cni.py` 9/9, `kind_dualstack.py` 16/16 (D4, the IPv6 ipBlock, among them), `kind_encap.py` 9/9, `kind_masq.py` 9/9 and with `--dual-stack` 17/17, `kind_observe.py` 7/7, `kind_services.py` 9/9; `tests/system/test_wireguard.py` 11/11 under tcx and under clsact.

The stack: the agent's policy for a dual-stack node with ipBlocks of both families, in the 32 shapes of native and tunnel routing, NodePorts, drop events, origins and affinity, in the clear and with `encryption: wireguard`, loads in all 32 (every object, each in a netns with a bpffs of its own). Neither branch adds to any program's frame: the pods' `@tc_ingress` is 456 bytes (464 rounded) with `fwl_frag_note`'s 48 beneath it, exactly the verifier's 512, as on master; `@tc_egress` 344 + 48, the uplink's 376 and 328. `agent/tests/test_stack_budget.py` now holds the widest shapes to 512, measured from the objects without privilege. Two-node kind clusters need `fs.inotify.max_user_instances` above this machine's 128 (systemd in the node: "Failed to create control group inotify object: Too many open files"); it was 512 for the run and 128 again after.

Run 2026-12-02, the 0.8.2 release check: branch `rel082` (master at `f7b71e9`, with NetworkPolicy as policy tables, incremental Service planning and the 4-tuple reuse fix, plus the two fixes below), Kubernetes v1.37.0, no kube-proxy, `docker.io/library/f:rel082` and `f-compiler:rel082`: the released `ghcr.io/einheitdev/f:0.8.1` with the branch's `fd`, `fctl` and `f-cni` built on the host with the release preset and Debian 13's `loopback` plugin at `/usr/lib/f/cni/loopback`, and the released `f-compiler:0.8.1` with the branch's `fwl` and `f_agent` packages.

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| `--dual-stack`, `routing: native` | 46 passed, 0 failed | 47 passed, 0 failed | 22 passed, 0 failed |
| `--dual-stack --routing tunnel` | 46 passed, 0 failed | 47 passed, 0 failed | 22 passed, 0 failed |
| `--ipv6-only`, `routing: native` | 46 passed, 0 failed | 47 passed, 0 failed | - |

Skipped as in the runs below: 5 NetworkPolicy, 1 Services and 1 DualStack spec for SCTP, 2 Services specs `[Disruptive]`, and "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" (three schedulable nodes). The same three runs before the two fixes gave the same counts: the suites exercise neither.

The kind scripts that wait for the agent's `policy: in force:` line rather than a compile, run for the first time since policy tables, found two bugs the suites do not reach:

- **An IPv6 ipBlock on a dual-stack cluster was never enforced** (`kind_dualstack.py` D4 timed out). The first ipBlock of a family adds `cidrcache6` reads to the pods' `@tc_ingress`, and the verifier refused the program (`combined stack size of 2 calls is 560. Too large`): every IPv6 table read built its 20-byte key in the frame. The agent kept the policy it had and reported it, as it should (`policy STALE on node ...`, `f_agent_policy_stale`). Fixed: the key is built in a per-CPU slot, as a policy pair's is (`fwl_v6_key`, FWL_V04_SPEC.md § Policy over identities at scale). The agent's policy text for a dual-stack node with ipBlocks of both families, in the 16 shapes of native and tunnel routing, NodePorts, drop events, origins and affinity, was refused by the verifier in all 16 before and loads in all 16 after; the pods' `@tc_ingress` frame went from 504 to 456 bytes, which with the 56 of its subprogram is exactly the verifier's 512 on the widest of those shapes.
- **Every scrape of the agent's `/metrics` answered 500** (`kind_observe.py` check 1), from the first pass on: four gauges the Services planning added (`f_agent_last_sync_seconds`, `f_agent_service_table_size`, `f_agent_service_table_wanted`, `f_agent_services_unprogrammed`) were set and documented but missing from the agent's catalogue, which refuses an unknown name. Fixed, and `agent/tests/test_metrics.py` now holds every gauge the agent sets to the catalogue.

With the fixes: `kind_cni.py` 9/9, `kind_dualstack.py` 16/16, `kind_encap.py` 9/9 (given `--node-storage`, which it alone lacked: its nodes could not unpack the compiler image on a nearly full `/var`), `kind_masq.py` 9/9 and with `--dual-stack` 17/17, `kind_observe.py` 7/7, `kind_services.py` 9/9. `kind_cni.py`, `kind_masq.py` (IPv4) and `kind_services.py` ran against the images before the fixes, which change nothing an IPv4-only cluster runs.

Run 2026-12-02, branch `wireguard` (`encryption: wireguard`, [kubernetes.md § Encryption between nodes](kubernetes.md#encryption-between-nodes)), Kubernetes v1.37.0, no kube-proxy, `--dual-stack --encryption wireguard`: the released `ghcr.io/einheitdev/f:0.8.1` with the branch's `fd`, `fctl` and `f-cni` built on the host, and the released `f-compiler:0.8.1` with the branch's `fwl` and `f_agent` packages and `wg` (wireguard-tools 1.0.20210914, which links only libc) from the host. Every node made `f_wg` at MTU 1440 under eth0's 1500 and had the other as its one peer.

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 47 | 0 | 3 (1 SCTP, 2 `[Disruptive]`) | 1 |
| DualStack | 22 | 0 | 1 (SCTP) | 0 |

The same as natively routed and through the tunnel. What the suites did not catch: none of them reaches a NodePort from **outside** the cluster, and that, sent on to a backend on another node, failed on this cluster: kind's nodes filter sources by route (`net.ipv4.conf.all.rp_filter = 1`), and the forwarded SYN, arriving through `f_wg` from the first node's address at a masquerade port, has its reply route by the uplink. Found by hand afterwards, fixed (the DaemonSet's `wireguard` init container turns the filter off on `f_wg` alone), and checked by hand on the same cluster: from the host, a NodePort on the control-plane node answered by the worker's pod. The suites were not rerun with the fix (the machine's `/var` ran short); it touches no path they reach.

Run 2026-12-02, branch `ipv6-tunnel` (pods' IPv6 inside the IPv4 VXLAN tunnel on a dual-stack cluster; IPv6-only clusters with `routing: native`), Kubernetes v1.37.0, no kube-proxy, `docker.io/library/f:ipv6-dev` and `f-compiler:ipv6-dev`: the released `ghcr.io/einheitdev/f:0.8.1` with this branch's `fd`, `fctl` and `f-cni` built on the host (Debian 13, as the image), and the released `f-compiler:0.8.1` with this branch's `fwl` and `f_agent` packages.

`--dual-stack --routing tunnel`:

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 47 | 0 | 3 (1 SCTP, 2 `[Disruptive]`) | 1 |
| DualStack | 22 | 0 | 1 (SCTP) | 0 |

The same as natively routed. The first run, before the fix below, gave Services 38 passed and 9 failed, and DualStack 19 passed and 3 failed: every one a pod reaching **another node's NodePort**, over IPv4 and IPv6 alike ("should be able to create a functioning NodePort service", the NodePort session-affinity specs, the terminating-endpoint fallbacks, and the Secondary IP Family pod-Service and hostNetwork checks). The pod's packet left its node's uplink as it was and was translated by the other node's uplink, but the backend's reply was routed into the tunnel, past the uplink that alone gives it the NodePort back, and the pod never saw an answer (the backend's untranslated SYN-ACK reached it and was reset). The released 0.8.1 does the same over IPv4 with `routing: tunnel`; the earlier runs were all natively routed, where the reply leaves by the uplink. Fixed on the branch: with the tunnel, each agent writes every other node's NodePorts into its own `services` and `services6`, reaching what that node's uplink would give a pod (every backend with `Cluster`, that node's own with `Local`), so the flow is translated at the pod's veth like a ClusterIP's (`remote_nodeports`, `agent/f_agent/services.py`; docs/kubernetes.md § Routing). The table above is with the fix.

`--ipv6-only` (`routing: native`):

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 47 | 0 | 3 (1 SCTP, 2 `[Disruptive]`) | 1 |

The first run gave Services 44 passed and 3 failed ("change the type from ClusterIP to ExternalName", "from NodePort to ExternalName", "should create endpoints for unready pods"), none of them f's: each resolves a Service's name from a pod, and the query under the workstation's search domain, which kind copies into its nodes, was SERVFAIL because CoreDNS forwards it to docker's IPv4 resolver, out of an IPv6-only pod's reach (`dial udp 172.20.0.1:53: connect: network is unreachable`). The fully qualified name resolved, and through the ClusterIP. The harness now has CoreDNS answer those names itself (above); the table is with that.

Run 2026-12-01, branch `fragments` (IP fragments translated through Services and masquerade, both families: docs/FWL_V04_SPEC.md § IP fragments), Kubernetes v1.37.0, no kube-proxy, `routing: native`, `--dual-stack`, the released `ghcr.io/einheitdev/f:0.8.0` and `docker.io/library/f-compiler:frag` (the released 0.8.0 compiler image with this branch's `fwl` package; the branch changes nothing else):

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 47 | 0 | 3 (1 SCTP, 2 `[Disruptive]`) | 1 |
| DualStack | 22 | 0 | 1 (SCTP) | 0 |

The last DualStack failure, "Granular Checks: Services Secondary IP Family ... should function for service endpoints using hostNetwork" (its "handle large requests: udp(hostNetwork)" step, a 2000-byte UDP request to the IPv6 ClusterIP whose endpoints are the nodes' own addresses), passes: the request and its reply cross as IPv6 fragments, and the later fragments are now translated as their first is. Every spec that runs passes.

Run 2026-12-01, branch `affinity-timeout` (ClientIP affinity honours `sessionAffinityConfig.clientIP.timeoutSeconds`, docs/kubernetes.md § Services), Kubernetes v1.37.0, no kube-proxy, `routing: native`, `docker.io/library/f:aff-dev` and `f-compiler:aff-dev` (0.7.0 with this branch's `fd`, `f-cni`, compiler and agent):

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 47 | 0 | 3 (1 SCTP, 2 `[Disruptive]`) | 1 |

The two session-affinity timeout specs, ClusterIP and NodePort, pass: every Services spec that runs passes. "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" still skips itself (three schedulable nodes).

The same branch and images with `--dual-stack`:

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 47 | 0 | 3 (1 SCTP, 2 `[Disruptive]`) | 1 |
| DualStack | 21 | 1 | 1 (SCTP) | 0 |

DualStack unchanged: the one failure is still the 2000-byte UDP request to an IPv6 ClusterIP with hostNetwork endpoints (below).

The earlier run, before affinity timeouts: branch `loadbalancer` (LoadBalancer addresses, externalIPs, source ranges and the health-check node port), Kubernetes v1.37.0, no kube-proxy, `routing: native`, `docker.io/library/f:lb-dev` and `f-compiler:lb-dev` (0.7.0 with this branch's `fd`, `f-cni`, compiler and agent), with the LoadBalancer and externalIP entries gone from the skip list:

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 45 | 2 | 3 (1 SCTP, 2 `[Disruptive]`) | 1 |

Up from 42 passed and 3 failed: "should fail health check node port if there are only terminating endpoints" passes (f-agent answers the port, 503 once only terminating endpoints are left), and the two specs the list used to skip run and pass: "should serve endpoints on same port and different protocol for internal traffic on Type LoadBalancer" and "should be possible to connect to a service via ExternalIP when the external IP is not assigned to a node". The two failures were the session-affinity timeout, below, since lifted. "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" still skips itself: it needs three schedulable nodes.

The same branch and images with `--dual-stack` (still no kube-proxy):

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 45 | 2 | 3 (1 SCTP, 2 `[Disruptive]`) | 1 |
| DualStack | 21 | 1 | 1 (SCTP) | 0 |

Services as on the single-stack cluster. DualStack unchanged: the one failure is still the 2000-byte UDP request to an IPv6 ClusterIP with hostNetwork endpoints (below).

The earlier runs, before LoadBalancer Services:

Last run: 2026-11-30, branch `conformance`, Kubernetes v1.37.0 (kind v0.33.0 default node image), `routing: native`, f 0.7.0's `fd` with this branch's `f-agent` and compiler.

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 42 | 3 | 5 (1 LoadBalancer, 1 SCTP, 2 `[Disruptive]`, 1 externalIPs) | 1 |

The remaining failures:

| spec | class | why |
|---|---|---|
| Services should have session affinity timeout work for service with type clusterIP [LinuxOnly] | documented limit, since lifted | ClientIP affinity was a stateless hash of the client and `sessionAffinityConfig.clientIP.timeoutSeconds` was not read. The datapath now remembers each client's backend and chooses again once the client has been silent past the timeout, and the spec passes (above). |
| Services should have session affinity timeout work for NodePort service [LinuxOnly] | documented limit, since lifted | the same, through a NodePort. |
| Services should fail health check node port if there are only terminating endpoints | documented limit, since lifted | it probes the Service's `healthCheckNodePort`, which exists only for a LoadBalancer Service with `externalTrafficPolicy: Local` and which kube-proxy serves. f had no LoadBalancer Services and served no health-check port; f-agent serves it now, and the spec passes (above). |

Skipped at run time: "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" needs three schedulable nodes. It is a health-check-port spec too.

### Dual stack

`--dual-stack` creates the cluster with `ipFamily: dual` (pod subnets `10.244.0.0/16,fd00:10:244::/56`, service subnets `10.96.0.0/16,fd00:10:96::/112`, IPv4 first, so the pods' primary address (the one most specs probe) is IPv4, and every pod has an IPv6 address too, policed by the same policy), still with no kube-proxy: f translates both families' ClusterIPs and NodePorts. The dual-stack specs run, and the suites' IPv6 specs with them.

Run 2026-11-30, branch `ipv6-services`, Kubernetes v1.37.0, no kube-proxy, `routing: native`, `docker.io/library/f:svc6` and `f-compiler:svc6` (0.7.0 with this branch's `fd`, `f-cni`, compiler and agent):

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 42 | 3 | 5 (1 LoadBalancer, 1 SCTP, 2 `[Disruptive]`, 1 externalIPs) | 1 |
| DualStack | 15 | 7 | 1 (SCTP) | 0 |

NetworkPolicy and Services are the single-stack results, unchanged, with the same three documented failures. The 15 DualStack passes: through an IPv6 ClusterIP, large requests (TCP and UDP), ClientIP session affinity (TCP and UDP) and endpoints updated as the Service scales (TCP and UDP); pods reached on both addresses; Services created with IPv4, IPv6, IPv4+IPv6 and IPv6+IPv4 ClusterIPs and a single-stack one from the primary range; both families in pod and host IPs; a dual-stack node.

The seven DualStack failures are one documented limit, at the same step of each: "Granular Checks: Services Secondary IP Family" (pod-Service, node-Service and endpoint-Service over http and udp, and service endpoints using hostNetwork): each dials the IPv6 ClusterIP first (which passes) and then the Service's NodePort on a node's IPv6 address, with `externalTrafficPolicy: Cluster`, expecting both nodes' endpoints to answer. f answers an IPv6 NodePort from that node's own endpoints only: reaching another node's needs IPv6 source NAT to bring the reply back, which was not done yet (it is now, below). Every one of the seven retrieved exactly the local endpoint.

Run 2026-12-01, branch `ipv6-snat` (IPv6 source NAT: masquerade and NodePort `Cluster` to another node's backend), the same cluster shape, `docker.io/library/f:snat-dev` and `f-compiler:snat-dev` (0.7.0 with this branch's `fd`, `f-cni`, compiler and agent):

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 42 | 3 | 5 (1 LoadBalancer, 1 SCTP, 2 `[Disruptive]`, 1 externalIPs) | 1 |
| DualStack | 21 | 1 | 1 (SCTP) | 0 |

NetworkPolicy and Services unchanged. Six of the seven DualStack failures above now pass: an IPv6 NodePort with `externalTrafficPolicy: Cluster` reaches the other node's endpoint, sent on from the node's IPv6 address. The seventh, "Granular Checks: Services Secondary IP Family ... should function for service endpoints using hostNetwork", now passes every NodePort step and fails at a later one the earlier run never reached: "handle large requests: udp(hostNetwork)", a 2000-byte UDP request from a pod to the IPv6 ClusterIP whose endpoints are the nodes' own addresses (34 tries, no answer; the large HTTP request just before it passes). A 2000-byte datagram does not fit a 1500-byte path, so it and its reply travel as IPv6 fragments, which neither the Services translation nor its reverse translates (docs/FWL_V04_SPEC.md § Services). That is the likely cause, but it is not confirmed: the same-sized request to pod endpoints ("should be able to handle large requests: udp") passes, and why the two differ has not been worked out. Translating fragments (branch `fragments`, above) made it pass.

The earlier run on branch `ipv6-pods` (IPv6 for pods only, the IPv6 specs still skipped) gave NetworkPolicy 46 passed, 0 failed.

### What the suites found

The first run, against f 0.7.0 as released (with `--num-nodes` not yet passed, so one more Services spec skipped itself), gave NetworkPolicy 46 passed and 0 failed, and Services 33 passed and 11 failed. Eight of the failures were f bugs, fixed on this branch:

- **internalTrafficPolicy: Local was ignored** (4 specs: Pod to Pod, Pod (hostNetwork) to Pod, Pod and Node to Pod, and the local-terminating fallback). A ClusterIP reached every endpoint in the cluster. It now reaches only the endpoints on the client's node, local terminating ones standing in when none is ready, and refuses with none (`agent/f_agent/services.py`).
- **A Service or EndpointSlice labelled for another proxy was translated** (2 specs: `service.kubernetes.io/service-proxy-name`, `service.kubernetes.io/headless`). kube-proxy lists both through a label filter that excludes them; the agent now reads them the same way (`agent/f_agent/model.py`).
- **A Service with no endpoint timed out instead of refusing** (2 specs: "rejected when no endpoints exist", "rejected for evicted pods"). The datapath dropped the packet. It now answers a pod with ICMP port unreachable from the ClusterIP, as kube-proxy's REJECT does, so `connect()` fails at once with `ECONNREFUSED` (`fwl_svc_reject` in `fwl/fwl/emitter.py`; docs/FWL_V04_SPEC.md § Services). A NodePort with no backend still drops.

The other three were the documented limits above.

## Google Kubernetes Engine

The same two suites against a GKE Standard cluster with f as its CNI, installed as [gke.md](gke.md) says, with `--kubeconfig` (no kind, nothing deployed by the harness). Run 2026-12-01, branch `gke`, GKE 1.36.4-gke.2377000 (Container-Optimized OS, kernel 6.12), `e2e.test` of v1.36.4 (50 NetworkPolicy and 51 Services specs in scope), `fd` 0.8.0 as released, the branch's agent, `routing: native` with `routes: "0"`, NodePorts on. Unlike the kind runs kube-proxy is installed, as GKE installs it: f translates first, so it carries none of the suites' traffic (the second row removes it).

```
$ PATH=<dir with gke-gcloud-auth-plugin>:$PATH python3 tests/e2e/kind_conformance.py \
    --kubeconfig ~/.kube/config --kubectl $(command -v kubectl) --work /tmp/f-gke
```

| cluster | NetworkPolicy | Services | skipped by the list | skipped at run time |
|---|---|---|---|---|
| two nodes, kube-proxy installed | 45 passed, 0 failed | 46 passed, 0 failed | 5 + 3 (SCTP, `[Disruptive]`) | 2 |
| two nodes, kube-proxy removed | 45 passed, 0 failed | 46 passed, 0 failed | 5 + 3 | 2 |
| three nodes, kube-proxy installed | 45 passed, 0 failed | 47 passed, 0 failed | 5 + 3 | 1 |

Skipped at run time: "should be possible to connect to a service via ExternalIP when the external IP is not assigned to a node" (GKE runs the `DenyServiceExternalIPs` admission plugin, so the spec cannot make its Service) and, on two nodes, "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" (three schedulable nodes). On three nodes that spec ran for the first time anywhere and failed: from a hostNetwork pod on a node without an endpoint, the node's own `Local` NodePort refused, where kube-proxy short-circuits the node's own traffic (`--src-type LOCAL`) to every endpoint. Fixed on the branch (`agent/f_agent/services.py`: a `Local` NodePort is classified by source, the node's own addresses reaching every backend, everything else this node's, so a pod is still refused as "should fallback to local terminating endpoints ... externalTrafficPolicy=Local" requires); the third row is with the fix.

The `[sig-network] LoadBalancers` specs (`[Feature:LoadBalancer]`), which need a cloud load balancer and so never ran on kind, were run with ginkgo directly (`--ginkgo.focus='\[sig-network\] LoadBalancers'`, the same skips) against the three-node cluster: 15 of 17 passed with the final agent (and 15 of 18 with the three-node Services spec added, on the agent before the fix): `Cluster` and `Local` LoadBalancers reached from outside and from pods, TCP and UDP, changing type and ports, one created without a NodePort, source ranges, session affinity and switching it, UDP kept while the server pod cycles on the same and on another node, the cleanup finalizer, and `Local` targeting only the nodes with endpoints. The two failures are "should not have connectivity disruption during rolling update" with `externalTrafficPolicy` `Cluster` and `Local`: between 34% and 79% of the requests the test runner sent to the load balancer during a DaemonSet rolling update succeeded (lowest with six specs running at once), against a 95% threshold. They are not f's: run alone with f's NodePort translation turned off (kube-proxy serving the load balancer) the `Cluster` spec reached 72%, and with f removed altogether (GKE's own CNI and kube-proxy), 78%, failing the same way. Not investigated further.

### 0.15.0 as released

Run 2026-12-05, the 0.11.0 run below repeated with 0.15.0, installed as a stranger would from the published artifacts: `kubectl f` from `pip install "git+https://github.com/einheitdev/f@v0.15.0#subdirectory=kubectl-f"` in a fresh venv, then `kubectl f install --platform gke` (images `ghcr.io/einheitdev/f:0.15.0` and `f-compiler:0.15.0`, the settings of [gke.md § 2](gke.md#2-f) chosen by it, every node running f and untainted 54 s after it started), `kubectl f status` healthy on all three nodes and `kubectl f connectivity test` 8 passed, 0 failed, 2 skipped (IPv6, encryption). One cluster in `europe-west1-b` created as [gke.md § 1](gke.md#1-the-cluster) says with three `e2-standard-4` nodes: GKE 1.36.4-gke.2377003, Container-Optimized OS (kernel 6.12.110, containerd 2.2.7), kube-proxy installed, `e2e.test` of v1.36.4, the harness of tag `v0.15.0`. The suites took 13 minutes.

| cluster | NetworkPolicy | Services | skipped by the list | skipped at run time |
|---|---|---|---|---|
| three nodes, kube-proxy installed, 0.15.0 | 45 passed, 0 failed | 47 passed, 0 failed | 5 + 3 (SCTP, `[Disruptive]`) | 1 |

The same as 0.11.0. Skipped at run time: "should be possible to connect to a service via ExternalIP when the external IP is not assigned to a node" (`DenyServiceExternalIPs`); "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" ran and passed.

The `[sig-network] LoadBalancers` specs, run with ginkgo directly against the same cluster (`--ginkgo.focus='\[sig-network\] LoadBalancers'`, the list's skips but the optional-feature entry, which would skip `[Feature:LoadBalancer]` itself), for the first time since 0.8.0: 15 of 17 passed in 7 minutes, the same 15 as with 0.8.0's agent and the branch's fix above. The two failures are the same "should not have connectivity disruption during rolling update" specs, `Cluster` at 36% and `Local` at 16% of the requests answered against the 95% threshold, which fail the same way on GKE's own CNI and kube-proxy (above).

**The Helm chart** was checked on the same cluster afterwards: `kubectl f uninstall --keep-crds`, then the command `kubectl f install --platform gke --dry-run` prints, `helm upgrade --install f oci://ghcr.io/einheitdev/charts/f --namespace kube-system --version 0.15.0` with GKE's settings (`config.routes=0`, `config.nodeports=1`, `config.cluster-cidrs`, `cniBinDir=/home/kubernetes/bin`), with Helm 3.22.1: deployed and rolled out in 18 s, adopting the kept CRDs; with `kube-system`'s pods recreated as [kubernetes.md § Switching CNIs](kubernetes.md#switching-cnis) says, `kubectl f status` healthy on all three nodes and `kubectl f connectivity test` 8 passed, 0 failed, 2 skipped. The suites were not run again on the chart's install.

### 0.11.0 as released

Run 2026-12-04, installed as a newcomer would from the published artifacts and nothing else: `kubectl f` from `pip install "git+https://github.com/einheitdev/f@v0.11.0#subdirectory=kubectl-f"`, then `kubectl f install --platform gke` (images `ghcr.io/einheitdev/f:0.11.0` and `f-compiler:0.11.0`, the settings of [gke.md § 2](gke.md#2-f) chosen by it, every node running f and untainted 56 s after it started), `kubectl f status` healthy on all three nodes and `kubectl f connectivity test` 8 passed, 0 failed, 2 skipped (IPv6, encryption). One cluster in `europe-west1-b` created as [gke.md § 1](gke.md#1-the-cluster) says with three `e2-standard-4` nodes: GKE 1.36.4-gke.2377000, Container-Optimized OS (kernel 6.12.110, containerd 2.2.7), kube-proxy installed, `e2e.test` of v1.36.4, the harness of tag `v0.11.0`. The suites took 9 minutes.

| cluster | NetworkPolicy | Services | skipped by the list | skipped at run time |
|---|---|---|---|---|
| three nodes, kube-proxy installed, 0.11.0 | 45 passed, 0 failed | 47 passed, 0 failed | 5 + 3 (SCTP, `[Disruptive]`) | 1 |

The same as 0.8.0 with the branch's agent on three nodes, above. Skipped at run time: "should be possible to connect to a service via ExternalIP when the external IP is not assigned to a node" (`DenyServiceExternalIPs`); "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" ran and passed. DualStack was not run: GKE dual-stack needs a dual-stack subnet and a cluster created with `--stack-type ipv4-ipv6`, and f's IPv6 on GKE has not been tried. Neither were the LoadBalancer specs.

## Amazon EKS

The same two suites against an EKS cluster with f as its CNI, installed as [eks.md](eks.md) says, with `--kubeconfig`.

### 0.15.0 as released on EKS

Run 2026-12-05, the 0.11.0 run below repeated with 0.15.0, installed as a stranger would: `kubectl-f` from `pip install "git+https://github.com/einheitdev/f@v0.15.0#subdirectory=kubectl-f"` in a fresh venv, then `kubectl f install --platform eks` (images `ghcr.io/einheitdev/f:0.15.0` and `f-compiler:0.15.0`, the release's manifest; every node Ready and untainted 46 s after it started), then the source/destination check turned off with the command it printed. EKS 1.37 (API server `v1.37.1-eks-91f89a9`, kubelets `v1.37.1-eks-9adbfea`), Amazon Linux 2023 (2023.12.20261118, kernel 6.18.62, containerd 2.3.7), three `t3.large` nodes in one managed node group across `eu-central-1a` and `eu-central-1b`, made as [eks.md § 1](eks.md#1-the-cluster) says with eksctl 0.233 (the cluster first, then the node group; f was installed while eksctl still waited for the group's nodes to become Ready, which they cannot be before a CNI runs), `e2e.test` of v1.37.1, the harness of tag `v0.15.0`. `kubectl f status` healthy on all three nodes; `kubectl f connectivity test` 8 passed, 0 failed, 2 skipped (IPv6, encryption) with `routing: tunnel`, and 9 passed, 1 skipped (IPv6) with WireGuard. The suites took 15 minutes with the tunnel, the Services suite 17 with WireGuard, most of each the one failing spec's 900 s.

| cluster | NetworkPolicy | Services | skipped by the list | skipped at run time |
|---|---|---|---|---|
| three nodes, `routing: tunnel`, source/destination check off | 46 passed, 0 failed | 47 passed, 1 failed | 5 + 3 (SCTP, `[Disruptive]`) | 0 |
| three nodes, `encryption: wireguard`, source/destination check **on** | not run | 47 passed, 1 failed | 0 + 3 | 0 |

The same as 0.11.0. The failure in both runs is "Services should create endpoints for unready pods", which dials its pod through the API server's proxy, which EKS's control plane cannot reach at an address outside the VPC (`the server is currently unable to handle the request`, after 900 s). For the second row the check was turned back on for all three instances and `kubectl f install --platform eks --encryption wireguard` run over the running f: unlike 0.11.0's, it rolled the agents itself (all three in 54 s), and every node published `f.einheit.dev/wireguard-handoff: on`.

### Earlier: 0.11.0 as released

Run 2026-12-04, **0.11.0 as released, installed as a stranger would**: `kubectl-f` from `pip install "git+https://github.com/einheitdev/f@v0.11.0#subdirectory=kubectl-f"`, then `kubectl f install --platform eks` (images `ghcr.io/einheitdev/f:0.11.0` and `f-compiler:0.11.0`, the release's manifest). EKS 1.37 (API server `v1.37.1-eks-91f89a9`, kubelets `v1.37.1-eks-9adbfea`), Amazon Linux 2023 (2023.12.20261118, kernel 6.18.62, containerd 2.3.7), three `t3.large` nodes in one managed node group across `eu-central-1a` and `eu-central-1b`, made as [eks.md § 1](eks.md#1-the-cluster) says (no VPC CNI, no kube-proxy, the taint), with eksctl 0.233, which refuses a node group in the same `create cluster` when the VPC CNI is left out, so the group is made after the cluster; `e2e.test` of v1.37.1 (51 NetworkPolicy and 51 Services specs in scope). `kubectl f status` healthy on all three nodes; `kubectl f connectivity test` 8 passed, 0 failed, 2 skipped (IPv6, encryption) with `routing: tunnel`, and 9 passed, 1 skipped (IPv6) with WireGuard.

| cluster | NetworkPolicy | Services | skipped by the list | skipped at run time |
|---|---|---|---|---|
| three nodes, `routing: tunnel`, source/destination check off | 46 passed, 0 failed | 47 passed, 1 failed | 5 + 3 (SCTP, `[Disruptive]`) | 0 |
| three nodes, `encryption: wireguard`, source/destination check **on** | not run | 47 passed, 1 failed | 0 + 3 | 0 |

The failure in both runs is the one of 0.8.x below: "Services should create endpoints for unready pods" dials its pod through the API server's proxy, which EKS's control plane cannot reach at an address outside the VPC (`the server is currently unable to handle the request`, after 900 s). Nothing else failed; the results are those of 0.8.x with the branch's fixes, now from the release.

**WireGuard keeps the source/destination check on.** The second row turned the check back on for all three instances, then installed `--encryption wireguard` over the running f: every node published `f.einheit.dev/wireguard-handoff: on`, and the Services suite gave the same result as the tunnel with the check off. By hand on the same cluster, with the check on: a Classic and a Network Load Balancer with `externalTrafficPolicy: Cluster` and one backend pod, 30 new connections each from the internet, all 30 answered on both, the Network Load Balancer's sent on through the two nodes without the backend (the backend saw their addresses, 15 each): the flows [eks.md](eks.md#why-the-sourcedestination-check-goes) names as the ones the check drops; a pod reaching every node's metrics port (9890) and a host-network server on another node at port 62000; a host-network pod reaching a pod on another node and a ClusterIP. With the tunnel and the check on, 0.8.x's cluster had failed the load balancers' forwarded flows, the metrics port and the host-network pod's ([eks.md § Verified](eks.md#verified)). So with `encryption: wireguard` the check can stay on, which `kubectl f install` now says (branch `eks-0110`).

**Found on the way**, both fixed on branch `eks-0110` with unit tests (`kubectl-f/tests/test_install.py`, `test_platforms.py`): `kubectl f install --encryption wireguard` over an installed f applied the changed `f-cni-config` and reported "f is the cluster's network" without restarting a single agent, and the agents read the ConfigMap only at start, so nothing was encrypted and `kubectl f status` said "the node publishes no WireGuard key" until a `kubectl -n kube-system rollout restart ds/f`. The pod template now carries a hash of the ConfigMap (`f.einheit.dev/config-hash`), so a changed setting rolls the DaemonSet and an unchanged one does not; checked on the same cluster, turning WireGuard off again rolled all three agents in 36 s and a second identical install changed nothing. And an upgrade printed "taint every node group's nodes" because f's agents had removed the taint the step looks for; it no longer asks once f is installed. The Helm chart had the first fault too (`helm upgrade` with a changed `config:` restarted nothing); it now stamps the same hash on the agents' pods (`deploy/tests/test_helm_chart.py`).

### Earlier: 0.8.1 with the `eks` branch

Run 2026-12-02, branch `eks`, EKS 1.37 (`v1.37.1-eks-91f89a9`, Amazon Linux 2023, kernel 6.18), `e2e.test` of v1.37.1 (51 NetworkPolicy and 51 Services specs in scope), `fd` 0.8.1 with the `loopback` plugin added, the branch's agent with branch `ipv6-tunnel`'s other-nodes'-NodePorts change, `routing: tunnel`, `pod-cidr-pool`, NodePorts on, the nodes' source/destination check off.

```
$ AWS_REGION=eu-central-1 python3 tests/e2e/kind_conformance.py \
    --kubeconfig ~/.kube/config --kubectl $(command -v kubectl) --work /tmp/f-eks
```

| cluster | NetworkPolicy | Services | skipped by the list | skipped at run time |
|---|---|---|---|---|
| two nodes, kube-proxy removed | 46 passed, 0 failed | 46 passed, 1 failed | 5 + 3 (SCTP, `[Disruptive]`) | 1 |
| three nodes, kube-proxy removed | 46 passed, 0 failed | 47 passed, 1 failed | 5 + 3 | 0 |
| three nodes, kube-proxy installed, `nf_conntrack_tcp_be_liberal=1` | 46 passed, 0 failed | 47 passed, 1 failed | 5 + 3 | 0 |

The failure, in every run, is "Services should create endpoints for unready pods", which reaches its pod through the API server's proxy (`pods/<name>:<port>/proxy`): EKS's control plane refuses to proxy to an address outside the VPC (`Address is not allowed`), and f's pod addresses are not the VPC's ([eks.md § What the control plane cannot reach](eks.md#what-the-control-plane-cannot-reach)). Skipped at run time on two nodes: "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" (three schedulable nodes), which passed on three. Unlike GKE, EKS does not refuse `externalIPs`, so "should be possible to connect to a service via ExternalIP when the external IP is not assigned to a node" ran and passed.

Before the fixes on branches `eks` and `ipv6-tunnel`, the same cluster had no pod start on a node without the VPC CNI (the missing `loopback` plugin), no pod reach another node's NodePort, and, with kube-proxy installed, no TCP between pods on different nodes; [eks.md § Verified](eks.md#verified) has each.

## HTTP/3 through f-l7 with real browsers

Rules by name decide QUIC by the ClientHello in a connection's Initial packets ([FWL_V04_SPEC.md § QUIC](FWL_V04_SPEC.md#quic-a-connections-initials-held-and-read)). `tests/e2e/l7_browsers.py` holds that to the browsers people use, connecting for real: headless Chromium and Firefox, and curl as the baseline, through a real `fwd` and `f-l7` on a masquerading gateway (test_l7_gateway.py's bench, cut down to a client and a server namespace). The origins are aioquic (HTTP/3) and Python's ssl (HTTPS on TCP) with certificates from a CA made for the run, which the browsers' NSS databases trust, and a DNS server whose HTTPS records say which names speak HTTP/3; every ClientHello that reaches a server, every request and the browsers' own results (Resource Timing's `nextHopProtocol`, checked against the protocol the server answered on) are in the origins' log. The browsers come from a container image (`tests/e2e/l7_browsers/Dockerfile`, Debian's `chromium` and `firefox-esr`), exported and run chrooted in the bench's client namespace, never with docker's network. Without the image, root or aioquic the script skips (exit 77) and downloads nothing; its own parts are unit tested in `tests/e2e/test_l7_browsers.py`, which CI runs.

```
docker build -t f-l7-browsers:test tests/e2e/l7_browsers
sudo tests/e2e/l7_browsers.py --fwd build/fwd --f-l7 build/f-l7 \
  --quic-python <a python with aioquic> [--keep]
```

### Results

Run 2026-12-14 on branch `l7/quic-browsers` (master `b4bc41c9` and the fix below), Linux 6.12, Chromium 156.0.8078.149, Firefox 153.9.0esr, curl 8.14.1 (OpenSSL 3.5, nghttp3), aioquic 1.9.3: two full runs, 67 of 67 checks each. The policy drops `*.bad.example`, `blocked.cdn.example` and `hidden.ech.example` by `tls.sni` on port 443 with no protocol named (so it holds TCP and UDP), and a name table written at runtime. Times are the browsers' own (`fetch` until it failed), both runs.

| | Chromium 156 | Firefox 153 ESR | curl 8.14 |
|---|---|---|---|
| allowed name, HTTPS record `alpn=h3` | HTTP/3 at once, next request on the same connection | the same | `--http3-only`: HTTP/3 |
| allowed name, Alt-Svc only | TCP, then its QUIC hello reaches the server; Chromium then refuses the test's root over QUIC (below) | TCP, then HTTP/3 on the next request | |
| denied name: hello at a server | none, over QUIC or TCP | none | none |
| denied name: time to give up | 4008 and 4011 ms | 83 and 77 ms | 20 s (its `--max-time`), with `--http3` and `--http3-only` |
| what it tried | QUIC and TCP at once; TCP reset at once, then waits out its 4 s QUIC handshake timeout | QUIC, TCP 50 ms later; reset, retried about ten times, gives up | `--http3`: waits for QUIC though TCP was reset |
| post-quantum hello | X25519MLKEM768 + X25519, 1878 to 1979 bytes (two Initials), allowed and denied by name | X25519MLKEM768 + X25519 + P-256, 1835 to 1891 bytes, the same | |
| Encrypted Client Hello extension | GREASE on every hello, the real name in the clear: decided by it | the same | |
| name blocked at runtime (table add, no reload) | the open HTTP/3 connection goes on; after the server closes it, the next fails in 4006 and 4008 ms | goes on; the next fails in 74 and 75 ms | |
| f-l7 stopped (fail closed) | an HTTP/3 name fails in 4009 and 4010 ms, a TCP one in 5 and 6 ms | 83 and 86 ms, and 15 and 13 ms | |
| new HTTP/3 connections held (20), connect ms p50 / p90 / max | 8.7 / 13.0 / 15.6 and 8.1 / 13.9 / 20.6 | 12 / 14 / 15 and 13 / 16 / 18 | |
| the same box with no rule by name | 7.3 / 9.8 / 17.0 and 8.5 / 10.0 / 15.0 | 11 / 14 / 17 and 12 / 14 / 14 | |

What the runs found:

- **Every denied hello was read and denied, post-quantum two-Initial hellos included, and no denied name's hello reached a server.** Both browsers offer X25519MLKEM768 over QUIC, so every hello was two Initials. A held handshake costs no probe timeout: the medians are within 1.4 ms of the box with no rule by name, every held connection under 21 ms.
- **A denied QUIC connection's drop event said TCP.** f-l7 wrote every drop it reported as TCP, the flow records of allowed names too, and `show l7 flows` called every flow TCP. Fixed on this branch: they say `udp` for QUIC (C++ tests in `test_l7_daemon`, `test_l7_host`, `test_l7_status`); the harness checks that each browser's denied QUIC attempt is a `udp` drop event.
- **Connection coalescing hides a name.** Firefox loaded `blocked.cdn.example` over the HTTP/3 connection it had to `a.cdn.example` (one certificate for `*.cdn.example`, one address): the server answered the denied name, and f-l7 never saw it, since no connection opened with it. This is the HTTP/2 limit ([11-layer7.md](fwl/11-layer7.md#the-limits)) holding for HTTP/3. Chromium did not pool the two here, but it is also told to use QUIC for `a.cdn.example` alone (below), which may be why.
- **Encrypted Client Hello.** With an ECH key in `hidden.ech.example`'s HTTPS record both browsers sent a real ECH hello whose outer name was the public name, `public.ech.example`: allowed, it reached the server, which has no ECH (aioquic) and answered as the public name. Both then retried without ECH, as RFC 9849 asks, with the real name in the clear, which was denied (by TCP reset; 33 to 45 ms for Chromium, 91 and 108 ms for Firefox). A server that accepts ECH would have served the hidden name under the public one: f decides by the outer name, as [11-layer7.md](fwl/11-layer7.md#the-limits) says.
- **A decision stands for its connection.** A name blocked at runtime does not cut a connection f-l7 already allowed; the next connection is denied. No browser migrated a connection (the server saw one address and port per connection throughout).
- **Fail closed** works for both; QUIC has no reset to send, so how long a browser waits is its own: Chromium's 4 s QUIC handshake timeout, Firefox's TCP attempt reset at once.

Limits of the run: Chromium refuses a certificate from a root it does not ship over QUIC (`QUIC_CERT_ROOT_NOT_KNOWN` after the chain verified; over TCP it accepts it) unless told to use QUIC for the origin (`--origin-to-force-quic-on`), which then makes it use QUIC alone. The harness tells it so for the allowed names it measures over HTTP/3 (`FORCE_QUIC`) and for no other: the denied names, the Alt-Svc name and the ECH names are what Chromium found by itself, which is why its Alt-Svc upgrade stops after the hello and why its blocked name in the flip and fail-closed runs waits 4 s with no TCP beside it. Firefox needs no such flag (`network.http.http3.disable_when_third_party_roots_found` off). IPv4 only; the origins are aioquic, not a production server.
