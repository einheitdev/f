# einheit f

einheit f (f for short) as the cluster's only CNI: pod networking, NetworkPolicy, Services without kube-proxy, masquerade, and WireGuard between nodes, on an eBPF datapath whose policy is compiled and verified before it is loaded. It adds two resources of its own: FQDNPolicy, for egress to DNS names, and FirewallPolicy, for policy written in FWL that carries its own tests, which every node runs before the policy is put in force.

Verified on kind, on Google Kubernetes Engine Standard and on Amazon EKS; the upstream sig-network conformance suites pass. MIT licensed. Source: https://github.com/einheitdev/f.

## Before you install

- Linux 6.6 or later on the nodes, with cgroup v2.
- No other CNI. Create the cluster without one, or remove the old one first: [Switching CNIs](https://einheit.dev/docs/kubernetes/#switching-cnis) ([on GitHub](https://github.com/einheitdev/f/blob/v0.18.3/docs/kubernetes.md#switching-cnis)). **Coming from Cilium**, follow [From Cilium](https://einheit.dev/docs/kubernetes/#from-cilium) ([on GitHub](https://github.com/einheitdev/f/blob/v0.18.3/docs/kubernetes.md#from-cilium)): `helm uninstall cilium` leaves Cilium's datapath in every node's kernel, and the switch is an outage for every pod until it is recreated on f.
- A pod range per node, which kind and kubeadm with a pod subnet allocate.
- Between the nodes, one L2 network (the default), UDP 8472 (`routing: tunnel`) or UDP 51871 and the wireguard module (`encryption: wireguard`).
- kube-proxy is optional.

## Install

The chart installs into `kube-system` only:

```
helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.3 \
  --namespace kube-system
```

**Without kube-proxy**, f needs the API server's own address, or no node's agent comes up. Read it from the `kubernetes` EndpointSlice:

```
API=$(kubectl get endpointslices -n default \
  -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{.items[0].endpoints[0].addresses[0]}')
helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.3 \
  --namespace kube-system --set-string config.api-host=$API \
  --set-string config.api-port=6443 --set-string config.nodeports=1
```

`6443` is the API server's port on kind and kubeadm. `kubectl f install` (the `kubectl-f` plugin) finds these for you, and `kubectl f install --platform gke --dry-run` prints the `helm` command for a platform.

**Wait for every node.** `helm install --wait` does not: Helm counts a DaemonSet ready once all but its `maxUnavailable` pods are, and f rolls one node at a time. After `helm`, in a pipeline too:

```
kubectl -n kube-system rollout status ds/f --timeout=10m
kubectl f status --wait
```

## Values

Every key of f's settings, the ConfigMap `f-cni-config`, is under `config:`, as a string (use `--set-string`); a key left `null` keeps the default. Besides `config:`, the chart takes what a platform team sets on any DaemonSet: `imagePullSecrets`, image digests, `podAnnotations`, `podLabels`, `affinity`, `nodeSelector`, `tolerations`, `priorityClassName`, `updateStrategy`, `serviceAccount.annotations`, `resources` per container, `extraEnv`, `extraArgs`, `extraVolumes` and `extraVolumeMounts`; `monitoring:` for a PodMonitor or ServiceMonitor, a PrometheusRule and a Grafana dashboard, all off by default; and `l7.enabled` (off by default), which runs f-l7 beside fd on every node for FQDNPolicy's `tls` and FirewallPolicy's drops by name: the name a TLS or HTTP connection says, with `l7.workers` (1 to 4) its worker threads, which decide those connections (`null`, the default: one for each CPU f-l7 may run on, at most four), and `l7.maxTableEntries` the most entries f-l7 holds in all its tables together (`null`, the default: no bound; past it a ruleset or table update is refused, and the policies it carries are refused on that node, saying why).

`values.yaml` documents each value, and `values.schema.json` refuses one the chart does not have; the chart also refuses a setting the agent would refuse, naming the key, before anything rolls. Each setting in full: [Settings](https://einheit.dev/docs/kubernetes/#settings-f-cni-config) ([on GitHub](https://github.com/einheitdev/f/blob/v0.18.3/docs/kubernetes.md#settings-f-cni-config)).

## Uninstall

```
helm uninstall f --namespace kube-system
```

The CRDs, and every FQDNPolicy, FirewallPolicy and LoadBalancerPool, are kept (`helm.sh/resource-policy: keep`). To delete them and every such object with them:

```
kubectl delete crd firewallpolicies.f.einheit.dev fqdnpolicies.f.einheit.dev \
  loadbalancerpools.f.einheit.dev
```

Without kube-proxy, Services and the cluster's DNS stop as soon as f's pods go: install the next CNI right after. What else a removal leaves: [Switching CNIs](https://einheit.dev/docs/kubernetes/#switching-cnis) ([on GitHub](https://github.com/einheitdev/f/blob/v0.18.3/docs/kubernetes.md#switching-cnis)).

## Documentation

| page | on einheit.dev | on GitHub |
|---|---|---|
| Quickstart on kind, about five minutes | [quickstart-kind](https://einheit.dev/docs/quickstart-kind/) | [quickstart-kind.md](https://github.com/einheitdev/f/blob/v0.18.3/docs/quickstart-kind.md) |
| The Kubernetes guide: install, settings, operating, limits | [kubernetes](https://einheit.dev/docs/kubernetes/) | [kubernetes.md](https://github.com/einheitdev/f/blob/v0.18.3/docs/kubernetes.md) |
| What runs privileged, and why | [security](https://einheit.dev/docs/security/) | [security.md](https://github.com/einheitdev/f/blob/v0.18.3/docs/security.md) |
| Troubleshooting | [troubleshooting-kubernetes](https://einheit.dev/docs/troubleshooting-kubernetes/) | [troubleshooting-kubernetes.md](https://github.com/einheitdev/f/blob/v0.18.3/docs/troubleshooting-kubernetes.md) |

einheit.dev documents the latest release, which can be newer than this one; the GitHub links are this release's own pages. Issues: https://github.com/einheitdev/f/issues.
