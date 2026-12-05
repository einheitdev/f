# f 0.14.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.14.0 is the third newcomer pass**: a host firewall from the release `.deb` in ten minutes, policy errors you can read, `kubectl f drops`, `bans` and `unban`, policies that survive `helm uninstall` and the move from `kubectl f` to Helm, and `kubectl f drops` showing only what a policy really refused: IPv6 neighbour discovery and a pod's first moments are no longer reported as policy drops.

## New in 0.14.0

### The standalone firewall

- **[Host firewall in ten minutes](host-firewall.md)**: from the release `.deb`, checked with `sha256sum -c`, to a port opened in your own policy and checked from another machine. [install.md](install.md)'s host path now starts from the release package too, building it is the alternative, and [a section says what each release file is](install.md#what-the-release-publishes).
- **Syntax errors in the language's words.** `fwl` no longer prints the parser's `Unexpected token Token('ZONE', 'zone') ... Expected one of: * SNAT * DEF * $END * __ANON_0`. A zone, endpoints or table declared after the first block names the block to move it above; a rule outside any block says to start one with `@xdp(...)`; a misspelt field names the closest real ones (`pkt.dport`: did you mean `pkt.dst_port`?); anything else lists what may stand there as a reader would name it.
- **A failed reload says why.** `einheit-f reload firewall` on a policy that does not compile printed `fd_error` / `compile exit=1` and nothing else, because `fd` read only the compiler's standard output. It now answers `policy_error` with the compiler's own line (`error: 50:1: zone declarations must come before the first block: move ...`) and says the running policy is unchanged.
- **Test your own policy file.** `fwl test --source rules.fw tests/` runs `.pkt` cases that embed no policy against a policy file, so a standalone firewall's policy is tested the way a FirewallPolicy is ([FWL guide, step 10](fwl/10-testing.md)). `fwl test` also takes a single `.pkt` file and refuses an empty directory; a case without a policy says how to give one.
- **`fwl interpret` works on conditional rules.** It crashed with a `TypeError` on any rule with a condition; it now runs a case as the interpreter oracle does and names the rule, its index and line, or the default, that decided.
- **`fwl --version`** (and `-V`) beside `fwl version`.
- **firstboot's default policy checks clean** (`fwl check` prints `ok`, no IPv6 warning: each block that reads conntrack now drops IPv6 explicitly, which is what it did implicitly), its header names `reload firewall`, `set rule` and `fwl check`, and it no longer opens udp 53 and udp 123 by source port (see [Upgrading](#upgrading-from-0130)).
- **`einheit-f table forget <table> <address>...`** deletes entries from a table a policy's `remember` writes, and `show table` of such a table lists each live entry with its age and the time its `ttl` has left. Through 0.13 a learned table showed only a count, and a ban could only wait out its `ttl`.
- **libbpf's messages go through `fd`'s log** at a level. The `Kernel error message: Exclusivity flag on, cannot modify` that every working reload printed is now a debug line saying the qdisc is already there.

### Kubernetes

- **`kubectl f drops`**: every node's recent policy drops, merged by time, in the shape of `kubectl f flows` (`--node`, `--in <namespace>`, `--json`, `-f`). With `drop-events: "on"`.
- **Drops say who refused them.** A FirewallPolicy's drop at a pod's veth read `other ... policy demo/-`; it is now direction `firewall`, with the policy, its rule as written and the learned table the rule reads. A pod an FQDNPolicy isolates names it (`policy demo/client-to-cluster,FQDNPolicy client-to-example-com`). A new pod that its node's agent has not yet labelled, which f isolates both ways itself until then, is `init: demo/client not yet labelled`, not a NetworkPolicy drop ([observability.md](observability.md#seeing-drops-why-was-this-dropped)). The `f_policy_drops_total` metric's `policy` label follows: the FirewallPolicy, or `init`.
- **`kubectl f bans` and `kubectl f unban ADDRESS|NS/POD`**: what FirewallPolicies remembered on every node, with each entry's age and time left, and lifting a ban now on every node ([kubernetes.md § Seeing and lifting a ban](kubernetes.md#seeing-and-lifting-a-ban)). They need 0.14.0 agents.
- **IPv6 neighbour discovery is not a policy drop.** On a dual-stack or IPv6-only cluster, every isolated pod coming up left drops like `:: -> ff02::1:ff05:f39/icmp6 policy demo/-`: the link-local duplicate-address detection, MLD reports and router solicitations of both veth ends. Nothing broke, but each was a drop event and a count in `f_policy_drops_total`. They now pass whatever isolates the pod, as under Cilium and Calico ([kubernetes.md § What NetworkPolicy does not refuse](kubernetes.md#what-networkpolicy-does-not-refuse)). **The trade-off:** from the pod the ICMPv6 type is not read (the pod's sending hook has no stack to spare for it), so an isolated pod can send any ICMPv6 to `ff02::/16` and `fe80::/10`, which reaches its own node and no further: it can ping its node's link-local address. It cannot send it TCP or UDP, and anything else to a link-local or multicast address is judged by the policy as before.
- **IPv4-only pods get no IPv6.** On an IPv4-only cluster, or with `ipv6: "0"`, `f-cni` turns IPv6 off on both ends of the pod's veth (`disable_ipv6`, as Calico's plugin does) before the pod's end comes up, so neither end gets a link-local address and announces it. Pods created before the upgrade keep theirs until they are recreated. On a node whose kernel has IPv6 disabled there is nothing to turn off, and `f-cni` says so once.
- **Policies survive `helm uninstall`.** The chart's CRDs carry `helm.sh/resource-policy: keep`, so `helm uninstall` leaves both CRDs, and every FirewallPolicy and FQDNPolicy, in place and says so. They stay in the chart's `templates/`, so `helm upgrade` keeps their schema current ([kubernetes.md § Switching CNIs](kubernetes.md#switching-cnis) says why).
- **From `kubectl f` to Helm, keeping your policies.** `kubectl f uninstall --keep-crds` labels the kept CRDs as Helm release `f`'s in `kube-system`, so the chart's `helm install f ... --namespace kube-system` adopts them instead of refusing them with `invalid ownership metadata`.
- **`kubectl f uninstall` says what it costs.** On a cluster without kube-proxy it says that Services, DNS included, stop at once; it counts the FirewallPolicies and FQDNPolicies that deleting the CRDs takes with them and names up to three of each, `--dry-run` included. `kubectl f install` on a Helm install says the refusal first.
- **Every printed `helm upgrade` carries `--version`**: the release f runs (the DaemonSet's image tag), else this kubectl-f's.

### Release notes and files

Every link on 0.13.0's release page was a 404: GitHub resolves a relative link on a release page without `docs/`. The release workflow now makes every link absolute at the tag, and refuses to publish notes with a link to a file the tree does not have. The notes end with what each release file is ([below](#the-files)).

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy, using images built exactly as this release's:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |
| dual-stack, `nodeport-mode: dsr` | 46/0 | 47/0 | 22/0 |

Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent also compared each of its incremental passes with a full translation (`F_VERIFY_INCREMENTAL=1`): 4,465 comparisons, every one equal. Every one of f's kind end-to-end scripts passed on the same images, the Helm chart's installs among them, as did the quickstart as written ([conformance.md](conformance.md#results) has each). GKE (0.11.0: NetworkPolicy 45/0, Services 47/0) and EKS (0.11.0: 46/0, 47/1, the one failure the control plane's) were last run with 0.11.0 as released, not again for this release.

## Upgrading from 0.13.0

- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade`, or `kubectl apply -f deploy/k8s/f-cni.yaml` of this release. Nothing to edit by hand. Verified on kind, applying this release's manifest with release-built images over 0.13.0 as released, natively routed and on a dual-stack WireGuard cluster: streams through a ClusterIP, to a pod's address and through a NodePort from outside the cluster, in both families, ran through the roll with no connection lost and no pause over 0.11 s; every new connection from the roll on was answered (1,770 and 1,776), a pod the NetworkPolicy refuses was refused throughout, a connection half-closed on 0.13.0 sent again after 75 s of quiet on 0.14.0, and with WireGuard nothing crossed the wire in the clear.
- **A rollout takes as long as 0.13.0's.** Each node still waits for its new agent's first pass before the next node rolls (the readiness probe 0.13.0 brought): the upgrade check on two kind nodes rolled in 28 s (27.7 s natively, 27.9 s with WireGuard), as 0.13.0's did. A rollout whose agents cannot work stops at the first node; `kubectl rollout status ds/f` waits the same way. (Corrected in 0.15: Helm's `--wait` does not. It counts the DaemonSet ready once all but `maxUnavailable`, one, of its pods are, so on two nodes it reports success with one node's f broken; follow `helm` with `kubectl -n kube-system rollout status ds/f` and `kubectl f status --wait`, [kubernetes.md § With Helm](kubernetes.md#with-helm).)
- **IPv4-only clusters: recreate pods to drop their IPv6.** `f-cni` turns IPv6 off on a pod's veth when it attaches the pod, so pods running before the upgrade keep their link-local addresses, and an isolated one's announcements keep showing in `kubectl f drops`, until they are recreated (`kubectl rollout restart`). Nothing else needs it.
- **Upgrade a Helm install with `helm upgrade` before you ever `helm uninstall` it.** The `keep` annotation is on the CRDs only once a 0.14 chart has been applied: `helm uninstall` of a 0.13 release still deletes both CRDs and every FirewallPolicy and FQDNPolicy, without a word. Back them up first (`kubectl get firewallpolicy,fqdnpolicy -A -o yaml > policies.yaml`) if you remove a 0.13 chart.
- **Helm adopts the kept CRDs only under release name `f`** in `kube-system`, the name `kubectl f uninstall --keep-crds` labels them with. Under another release name, give `helm install` `--take-ownership` (Helm 3.17 and later). CRDs kept by 0.13's `kubectl f uninstall --keep-crds` carry no label: label them by hand or use `--take-ownership` ([kubernetes.md § Switching CNIs](kubernetes.md#switching-cnis)).
- **The reload reply changed.** `fd`'s reply to a reload, and `einheit-f`'s `policy ... is live`, named the bundle format's version (`0.4`, on every bundle), which read as a policy revision. The reply's `version` field is now the bundle directory (`20261204T230553Z-1`), the format version is in a new `language` field, `set rule` labels its row `bundle`, and a failed compile's reply carries `"stage": "compile"` and the compiler's error. Scripts that read `version` as the format version should read `language`.
- **firstboot's default policy no longer admits udp 53 and udp 123 by source port.** The box's own DNS and NTP answers are `established` through the egress conntrack tracker, which every bundle that reads conntrack carries; the DHCP client's hole stays. This is the policy firstboot writes on a new install: an existing box keeps its `/etc/f/rules.fw` as it is, holes included. Remove them yourself if you want the new shape.
- **Output that scripts may read changed:** `f-agent drops`' and `kubectl f drops`' direction `firewall` and the `init:` lines, and `f_policy_drops_total`'s `policy` label (`init`, or a FirewallPolicy's name, where 0.13 counted those under the pod's NetworkPolicies or `-`). A 0.13 agent's drop lines are printed as before.
- **Rolling back to 0.13.0** turns the link-local ND drops and the unnamed FirewallPolicy drops back on, and `kubectl f bans` refuses 0.13 agents. ~~A CRD the 0.14 chart annotated keeps the annotation.~~
- **Correction (2026-12-05): a `helm rollback` to 0.13.0 takes the `keep` annotation off both CRDs.** The sentence struck out above is wrong. Helm applies 0.13's CRD templates, which have no `helm.sh/resource-policy: keep`, so after the rollback a `helm uninstall` deletes both CRDs and every FirewallPolicy and FQDNPolicy without a word (found in newcomer pass 4). Before rolling back, back up the policies: `kubectl get firewallpolicy,fqdnpolicy -A -o yaml > policies.yaml`. After rolling back, put the annotation back: `kubectl annotate crd firewallpolicies.f.einheit.dev fqdnpolicies.f.einheit.dev helm.sh/resource-policy=keep`. The next release's `kubectl f status` warns when a Helm-owned f CRD lacks it ([kubernetes.md § Rolling back](kubernetes.md#rolling-back) on master).

## Known limits

The limits of [0.13.0](RELEASE_v0.13.0.md#known-limits) stand, with these changes:

- **An isolated pod can send any ICMPv6 to a link-scope destination** (`ff02::/16`, `fe80::/10`) on a dual-stack or IPv6-only cluster: it reaches only the pod's own node (above).
- **On an IPv4-only cluster**, a pod created before the upgrade keeps its veth's IPv6 link-local addresses, and an isolated one's announcements show as drops, until it is recreated.
- **`init:` is said where the check is of the dropping pod itself** (its egress, or its ingress); a drop at the sender's check of a destination still on `init` does not say so, since the record does not carry the destination's identity.
- **Platforms:** tested on kind with 0.14.0; GKE and EKS were last run with 0.11.0. AKS has not been tried.

## Install

- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.14.0 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md), [docs/kubernetes.md](kubernetes.md), [docs/gke.md](gke.md) and [docs/eks.md](eks.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.14.0#subdirectory=kubectl-f"`.
- **Host firewall:** `sudo apt install ./f-firewall_0.14.0-1_amd64.deb` (Debian 13), then [host-firewall.md](host-firewall.md) or [docs/install.md](install.md).
- **Images:** `ghcr.io/einheitdev/f:0.14.0` and `ghcr.io/einheitdev/f-compiler:0.14.0`, or `kruskowski/f:0.14.0` and `kruskowski/f:0.14.0-compiler` on Docker Hub, for amd64 and arm64.

## The files

| file | what it is |
|---|---|
| `f-firewall_0.14.0-1_amd64.deb` | the firewall for Debian 13: `sudo apt install ./f-firewall_0.14.0-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
| `f-firewall-0.14.0-Linux.tar.gz` | the same files as a tree, without the package's dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
| `fwl-0.14.0-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
| `f-0.14.0.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version 0.14.0` |
| `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
