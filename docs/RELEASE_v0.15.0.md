# f 0.15.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.15.0 is the fourth newcomer pass, for the people who run a cluster**: switching from Cilium as a measured runbook, `kubectl f status` saying why an f pod crashed, `kubectl f sysdump` for a bug report, a troubleshooting page, every setting checked before it can do harm, a node that takes no pods while its agent is down, a log level, a Grafana dashboard and alerts with runbooks, a chart a platform team can deploy as it deploys anything else, and a page on f's security posture. It also brings **XDP NodePort acceleration**, opt-in and experimental.

## New in 0.15.0

### Switching from Cilium

- **[From Cilium](kubernetes.md#from-cilium), as a runbook, measured.** `helm uninstall cilium` leaves Cilium's devices, its socket load balancer, its pins and its CNI configuration in every node's kernel, and f then crashloops on them. The page's six steps: back up and translate the policies (the NetworkPolicies applied first, while Cilium still enforces them), uninstall, run Cilium's own `cilium-dbg post-uninstall-cleanup --all-state` on every node with [`deploy/k8s/cilium-cleanup.yaml`](../deploy/k8s/cilium-cleanup.yaml) (a DaemonSet whose init container fails while a `cilium_` device or a `cil_` cgroup program is left, so `rollout status` returns only once every node is clean), install f, recreate every pod not on the host network, delete Cilium's CRDs. On kind with Cilium 1.20.5 the outage, from the cleanup until the pods were recreated, was 22.3 s for a pod and 21.4 s from a node, and the translated NetworkPolicy held throughout. How to recover when f went in before the cleanup is there too.
- **[Cilium's policies](kubernetes.md#ciliums-policies)**: each CiliumNetworkPolicy construct mapped to NetworkPolicy, FQDNPolicy or FirewallPolicy (L7 rules have no counterpart). f enforces neither CiliumNetworkPolicy nor CiliumClusterwideNetworkPolicy, and `kubectl get cnp` still says `VALID` after Cilium is gone: `kubectl f install` now warns and `kubectl f status` reports a problem, with the counts and names, as long as any exist. Install also warns when CiliumNode objects outlive Cilium's DaemonSet.
- **The agent says when another CNI's datapath is left.** At start it looks for Cilium's devices and for a CNI configuration that sorts before `05-f.conflist`, logs one ERROR naming the cleanup step and the page, and reports it first among its problems.
- **A node that had run f before recovers after the cleanup.** Its agent kept the bundle `fd` had failed to start (on Cilium's leftover socket load balancer), so the node stayed refused, new f pods included, until a file was removed by hand. The agent now restages it under a fresh name once `fd`'s guard has quarantined it; on kind both nodes were Ready 46 s after the f pods were deleted.

### When something is wrong

- **`kubectl f status` says why an f pod is down.** For an f container that crashed or is not ready it reads the end of that container's log (the previous instance's, for a crash) and prints the last error under the node: `fd`'s refusal, the agent's ERROR line or its traceback's last line. `fd` and the agent now end with `FallbackToLogsOnError`, so a crash's last lines are also the container's termination message.
- **`kubectl f status` says more.** One line under the table gives the settings `f-cni-config` holds (`settings: routing native, encryption none, NodePorts on (snat), drop events on, flow records off`); a value the agents would refuse, and a ConfigMap changed since the f pods started (edited by hand, without a restart), are problems of their own; a CRD a Helm release owns without `helm.sh/resource-policy: keep` is a warning with the command that puts it back ([Rolling back](kubernetes.md#rolling-back)).
- **`kubectl f sysdump`** writes what f knows about a cluster into one `.tar.gz` for a bug report: status, f's DaemonSet, pods and ConfigMaps, every f container's log, each node's `einheit-f show endpoints` and `show tables`, the CRDs, every NetworkPolicy, FQDNPolicy, FirewallPolicy and Cilium policy, events, nodes, Services and every pod as a summary. It reads no Secret and dumps no pod spec ([troubleshooting-kubernetes.md § Asking for help](troubleshooting-kubernetes.md#asking-for-help-kubectl-f-sysdump)).
- **[troubleshooting-kubernetes.md](troubleshooting-kubernetes.md)**: from the symptom (an f pod crashlooping, a node NotReady, a pod that cannot reach something, DNS, a NetworkPolicy that seems not to apply, a refused FirewallPolicy, a Service, after a CNI switch) to the command that finds the cause.
- **`log-level`** in `f-cni-config` (and the chart's `config.log-level`): `trace`, `debug`, `info`, `warn` or `error`, for the agent and `fd` alike ([observability.md § Logs](observability.md#logs)).
- **`kubectl describe firewallpolicy` shows f's Events.** The agent's Events carried no uid, which `describe` matches on, so a refused FirewallPolicy showed `Events: <none>`. `kubectl get firewallpolicy` adds VERSION (the generation) and AGE, and shows the selectors with `-o wide` instead of as raw JSON.
- **`kubectl f explain --from deploy/NS/NAME`**: either end may name a workload (`deploy`, `sts`, `ds`, `rs`, `job`); `kubectl f` asks about one running pod of it, a ready one first, and says which ([explain.md](explain.md)).

### Settings checked everywhere

- **Every `f-cni-config` key is checked** against what it may hold: by the agent before it reads anything, by `kubectl f install` before it applies, by `kubectl f status` in the live ConfigMap, and by the chart, from the same table (`f.configSpec`, a test holds it equal to the agent's) and the chart's `values.schema.json`. A typo (`routing: tunel`, `mtu: 1500b`, `nodeports: "on"`) is refused with the key's name and what it may hold, where through 0.14 most were taken as the default without a word ([Settings](kubernetes.md#settings-f-cni-config)). See [Upgrading](#upgrading-from-0140) before you upgrade.
- **The chart and `kubectl f install` write every key**, `""` for the default. Through 0.14 the chart wrote only the keys set, and a key only a failed upgrade had set survived the next upgrade and `helm rollback`, since Helm's three-way merge leaves alone a key neither release names.
- **A node whose agent is down takes no new pods.** Only the agent gives a pod its identity, and until it does the pod is isolated: it would come up Ready and cut off. The agent now taints its node `f.einheit.dev/agent-not-ready:NoSchedule` while it starts, when its settings are refused, and when `fd` has not answered for 15 s, and removes it with its first pass. `NoSchedule` evicts nothing. Uninstalling removes it, `kubectl f uninstall` also from a node whose agent was crashlooping; the chart's `readyTaint: ""` turns it off ([kubernetes.md § Operating](kubernetes.md#operating)).

### The chart, monitoring and security

- **New chart values** for what a platform team sets on any DaemonSet: `imagePullSecrets`, `image.digest` and `compilerImage.digest`, `podAnnotations`, `podLabels`, `affinity`, `updateStrategy`, `serviceAccount.annotations`, `resources.init`, `extraEnv`, `extraArgs`, `extraVolumes`, `extraVolumeMounts`, `readyTaint`, `config.log-level`, `config.nodeport-acceleration`. Their defaults render nothing new. `kubectl f install --image repo@sha256:...` becomes `image.digest`.
- **A Grafana dashboard and a PrometheusRule** in [`deploy/monitoring/`](../deploy/monitoring): recording rules and alerts with `for:`, a severity and a runbook link each, and [a runbook per alert](observability.md#alert-runbooks). The chart's `monitoring.podMonitor`, `serviceMonitor`, `prometheusRule` and `dashboards` render them, off by default, and refuse the Operator's objects on a cluster without its CRDs ([observability.md § Dashboards and alerts](observability.md#dashboards-and-alerts)).
- **Metrics:** `f_agent_info` carries `version` and `git_sha`; the agent exports the `process_*` metrics and `fd`'s as `f_fd_process_*`.
- **The privileged `wireguard` init container only with encryption.** The chart and `kubectl f install` render it only with `encryption: wireguard`, so a cluster without encryption runs no privileged compiler-image container. The manifest keeps it, for an edit of its ConfigMap.
- **[security.md](security.md)**: every container's privileges and why, the host paths, the RBAC, what f exposes on the network, and the supply chain as it is (images and chart not signed, no SBOM; pin by digest meanwhile).
- **kubernetes.md** gains [Rolling back](kubernetes.md#rolling-back) and [Compatibility and support](kubernetes.md#compatibility-and-support) (what each release ran on, one minor release at a time, best-effort support for the latest), and upgrading with `-f values.yaml` rather than `--reuse-values`.

### XDP NodePort acceleration (experimental)

- **`nodeport-acceleration: xdp`**, off by default: a NodePort or LoadBalancer packet for a backend on another node, and the reply that comes back for it, are translated and sent back out at the uplink's XDP hook, with the same translation, rules and state as the tc path, run before the node's stack builds anything ([kubernetes.md § XDP NodePort acceleration](kubernetes.md#xdp-nodeport-acceleration)). With `nodeport-mode` `snat` and `dsr`. Everything else stays on the tc path, as do a NIC without native XDP and a veth uplink (kind's), and `f-agent status` says which and why.
- **Experimental: it has never run on a NIC with native XDP.** Its datapath ran in the system test on veths and its fallback on kind. On veths in network namespaces the XDP object costs about 10% less per packet than the two tc programs it stands in for (198-202 ns against 222 for a reply, 323-331 against 362 for a client's packet), while the veth path around it made the whole 5-8% slower ([performance.md § XDP NodePort acceleration](performance.md#xdp-nodeport-acceleration)). The gain on a NIC is not measured. Leave it off in production until it is.
- In FWL, `endpoints uplink { ... snat_remote = on accelerate = xdp }`, with its own oracle that runs every `snat_remote` case through the tc chain and through XDP-then-tc and requires them to agree ([FWL_V04_SPEC.md § XDP NodePort](FWL_V04_SPEC.md#xdp-nodeport----a-nodeport-sent-on-before-the-stack-sees-it)).

### The standalone firewall

- **`einheit-f` prints tables whole when its output is not a terminal.** `einheit-f show policy` through a pipe or `docker exec` without a tty said `terminal too narrow` and clipped values, even with `COLUMNS` set. It now takes `COLUMNS` when there is no tty width and otherwise prints tables at their natural width; `--width` still wins.

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy, using images built exactly as this release's:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |
| dual-stack, `nodeport-mode: dsr` | 46/0 | 47/0 | 22/0 |

Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent also compared each of its incremental passes with a full translation (`F_VERIFY_INCREMENTAL=1`): 4,647 comparisons, every one equal. Every one of f's kind end-to-end scripts passed on the same images, the Helm chart's installs among them, as did the quickstart as written ([conformance.md](conformance.md#results) has each). XDP NodePort acceleration was off in these runs: kind's uplinks are veths, which `fd` keeps on the tc path. GKE (0.11.0: NetworkPolicy 45/0, Services 47/0) and EKS (0.11.0: 46/0, 47/1, the one failure the control plane's) were last run with 0.11.0 as released, not again for this release.

## Upgrading from 0.14.0

- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade` with your values file, or `kubectl apply -f deploy/k8s/f-cni.yaml` of this release. Nothing to edit by hand unless a setting is refused (next point). Verified on kind, applying this release's manifest with release-built images over 0.14.0 as released, natively routed and on a dual-stack WireGuard cluster: streams through a ClusterIP, to a pod's address and through a NodePort from outside the cluster, in both families, ran through the roll with no connection lost and no pause over 0.11 s; every new connection from the roll on was answered (1,782 and 1,770), a pod the NetworkPolicy refuses was refused throughout, a connection half-closed on 0.14.0 sent again after 75 s of quiet on 0.15.0, and with WireGuard nothing crossed the wire in the clear. The roll took as long as 0.14.0's: 28.5 s natively and 27.5 s with WireGuard on two kind nodes.
- **Check your settings first: a value 0.14 took as the default is now refused.** `nodeports: "on"` (it is `"0"` or `"1"`), `routing: tunel`, an `mtu` with a unit: through 0.14 most were read as the default without a word, so a cluster can run today with a setting it does not have. On 0.15 the agent refuses to start on it, its node keeps the new taint, and the rollout stops at the first node (the other nodes keep running 0.14). Before upgrading: this release's `kubectl f status` against the running cluster names any refused value in `f-cni-config`; with Helm, `helm template` (or `helm upgrade --dry-run`) of this chart with your values fails on it naming the key; `kubectl f install` refuses before it applies anything. Fix the value, then upgrade.
- **The chart's `values.schema.json` refuses values it does not have.** A typo in a values file (`image.tg`, `config.rotes`), or a value left over from an older chart that this one does not take, now fails `helm install` and `helm upgrade` instead of being ignored.
- **The chart now writes every `f-cni-config` key**, `""` for each one your values leave at the default. A key that a failed upgrade had set and only a hand edit could remove is overwritten by this upgrade, so a value you set by editing the ConfigMap by hand, under a Helm install, is gone: put it in your values file.
- **The new taint.** While a node's new agent starts, the node is tainted `f.einheit.dev/agent-not-ready:NoSchedule` for the few seconds until its first pass, so during the roll a pod may wait for its node a moment longer to be scheduled there. A workload that must schedule on a node whatever f's state (another DaemonSet, say) needs a toleration for it; f's own DaemonSet has one. `readyTaint: ""` turns it off in the chart.
- **`helm --wait` does not wait for every node** of a DaemonSet, through 0.14 as now: on two nodes it reports success with one node's f broken. After `helm upgrade`, wait with `kubectl -n kube-system rollout status ds/f` and `kubectl f status --wait` ([kubernetes.md § With Helm](kubernetes.md#with-helm)). The notes of 0.13.0 and 0.14.0 said Helm's `--wait` waited on the readiness probe and are corrected.
- **Without encryption, the `wireguard` init container goes** from the chart's and `kubectl f install`'s DaemonSet. It changes the same pod template as the new images, so it rides with the upgrade's one roll.
- **Output that scripts may read changed:** `kubectl f status` prints the settings line under the table, the last error of a down f container under its node, and new problems (a refused setting, a changed ConfigMap, Cilium's policies); `kubectl get firewallpolicy`'s columns (VERSION and AGE; the selectors only with `-o wide`); `f_agent_info`'s new labels. `--json` keeps its fields.
- **Rolling back to 0.14.0** ([kubernetes.md § Rolling back](kubernetes.md#rolling-back)): the keys this release writes as `""` mean the default to 0.14 as they do to 0.15, and a 0.14 agent removes the `agent-not-ready` taint from its node with its first pass, as it removes a node pool's. A setting 0.15 would refuse is again taken as the default without a word. `kubectl f sysdump`, the crash causes and `explain --from deploy/...` need only this release's `kubectl f`; the Events in `describe`, the log level and the new metrics go with the 0.15 agents.

## Corrections to earlier notes

- **0.13.0 and 0.14.0: Helm's `--wait` does not wait for every node.** Both said tools that wait on the DaemonSet's readiness, Helm's `--wait` among them, wait for each node's agent. Helm counts a DaemonSet ready once all but `maxUnavailable` (one) of its pods are, so on two nodes it reports success with one node's f broken ([RELEASE_v0.13.0.md](RELEASE_v0.13.0.md#upgrading-from-0120), [RELEASE_v0.14.0.md](RELEASE_v0.14.0.md#upgrading-from-0130)).
- **0.14.0: a `helm rollback` to 0.13.0 takes the `keep` annotation off both CRDs**, where the notes said the annotation stays; a later `helm uninstall` then deletes both CRDs and every FirewallPolicy and FQDNPolicy. Back the policies up before such a rollback and annotate the CRDs again after it; 0.15's `kubectl f status` warns when the annotation is missing ([RELEASE_v0.14.0.md](RELEASE_v0.14.0.md#upgrading-from-0130)).

## Known limits

The limits of [0.14.0](RELEASE_v0.14.0.md#known-limits) stand, with these changes:

- **XDP NodePort acceleration has not run on a NIC with native XDP** and its gain there is not measured; on a veth uplink, kind's included, `fd` keeps the tc path. It covers IPv4 NodePort and LoadBalancer flows to a backend on another node, without ClientIP affinity, `loadBalancerSourceRanges` or `externalTrafficPolicy: Local`; the rest stays on the tc path.
- **Switching from Cilium costs every pod its network** for about 20 s on two kind nodes, from Cilium's cleanup until the pods are recreated; a bigger cluster's recreation takes longer. There is no automatic translation of CiliumNetworkPolicies, and L7 rules have no counterpart.
- **The agent cannot see another CNI's cgroup programs** (it has no BPF capability); `fd`'s refusal names them, and `kubectl f status` shows that line.
- **Images and chart are not signed and carry no SBOM** ([security.md § Supply chain](security.md#supply-chain)).
- **Platforms:** tested on kind with 0.15.0; GKE and EKS were last run with 0.11.0. AKS has not been tried.

## Install

- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.15.0 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md), [docs/kubernetes.md](kubernetes.md), [docs/gke.md](gke.md) and [docs/eks.md](eks.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.15.0#subdirectory=kubectl-f"`.
- **Host firewall:** `sudo apt install ./f-firewall_0.15.0-1_amd64.deb` (Debian 13), then [host-firewall.md](host-firewall.md) or [docs/install.md](install.md).
- **Images:** `ghcr.io/einheitdev/f:0.15.0` and `ghcr.io/einheitdev/f-compiler:0.15.0`, or `kruskowski/f:0.15.0` and `kruskowski/f:0.15.0-compiler` on Docker Hub, for amd64 and arm64.

## The files

| file | what it is |
|---|---|
| `f-firewall_0.15.0-1_amd64.deb` | the firewall for Debian 13: `sudo apt install ./f-firewall_0.15.0-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
| `f-firewall-0.15.0-Linux.tar.gz` | the same files as a tree, without the package's dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
| `fwl-0.15.0-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
| `f-0.15.0.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version 0.15.0` |
| `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
