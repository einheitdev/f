# Observing f on Kubernetes

What f is doing on each node, and why a pod's packet was dropped, with standard tools: Prometheus metrics from every node, and the recent policy drops with the pods on both ends named. [kubernetes.md](kubernetes.md) is the CNI itself; this page is how to watch it. To ask what would happen to a packet before sending it -- which hooks, which rules, which NetworkPolicies -- see [explain.md](explain.md).

## Where the numbers come from

`fd` serves no HTTP. It answers its control socket, as it does for `einheit-f` and the dashboard, and every number below is something it reads from the datapath's own maps or keeps about its own work. **f-agent is the exporter**: one per node, beside `fd`, it asks `fd` afresh at every scrape (`status`, `endpoint list`, `table list`, the policy's counters) and adds what only the agent knows (its passes, compiles and table writes, and the cluster it sees). Nothing is cached between scrapes, so a series is never older than the scrape that returned it.

The endpoint is `http://<node address>:9890/metrics`, in the Prometheus text format (0.0.4). The agent runs on the host network, so 9890 is the node's port. It was chosen to be clear of what a Kubernetes node already binds: the kubelet (10248, 10250, 10255), kube-proxy (10249, 10256), the control plane (2379-2381, 6443, 10257, 10259), node-exporter (9100), CoreDNS (9153), Calico (9091, 9099) and Cilium (9962-9965).

## Scraping it

**Annotations.** The DaemonSet's pods carry `prometheus.io/scrape: "true"`, `prometheus.io/port: "9890"` and `prometheus.io/path: /metrics`, which a Prometheus configured with the usual `kubernetes-pods` job discovers on its own.

**Prometheus Operator.** Nothing in `deploy/k8s/f-cni.yaml` needs the Operator's CRDs, so neither of these is applied by default. A PodMonitor needs nothing else:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata:
  name: f
  namespace: kube-system
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: f
  podMetricsEndpoints:
    - port: metrics
      interval: 30s
```

A ServiceMonitor needs a Service to select, which f does not otherwise have; a headless one is enough:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: f-metrics
  namespace: kube-system
  labels:
    app.kubernetes.io/name: f
spec:
  clusterIP: None
  selector:
    app.kubernetes.io/name: f
  ports:
    - name: metrics
      port: 9890
      targetPort: metrics
---
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: f
  namespace: kube-system
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: f
  endpoints:
    - port: metrics
      interval: 30s
```

**By hand.** From a node, or from any pod that may reach the node's address:

```
$ curl -s http://172.18.0.2:9890/metrics | grep ^f_service
$ kubectl -n kube-system exec ds/f -c agent -- python3 -c \
    'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:9890/metrics").read().decode())'
```

**The port.** `metrics-port` in the `f-cni-config` ConfigMap moves it (`"0"` turns it off); change the `prometheus.io/port` annotation and the agent's `metrics` containerPort with it. A port the agent cannot bind is logged as an error and the agent carries on without metrics: its work does not depend on them.

**The address.** The agent binds every address of the node unless `metrics-address` in the same ConfigMap names one:

```yaml
data:
  metrics-address: "node"
```

- **`"node"`** binds the node's own address, `status.hostIP`, which the manifest hands the agent through the downward API (env `F_HOST_IP`). It is the address the pod has, so the `kubernetes-pods` job, a PodMonitor and a ServiceMonitor all still find it; nothing else changes. On a dual-stack node that is the primary family's address only. Use it to keep the port off a node's other interfaces: a public one, the tunnel, a management network.
- **An address**, such as `"127.0.0.1"` for the node alone (a node-local collector; nothing in the cluster can scrape it then), or one particular address every node is known to have. It is the same on every node, so it has to be an address each node has; one that is not is logged and the node serves no metrics.
- **Unset or `""`**: every address, as before.

A value the agent cannot use, `"node"` without `F_HOST_IP` or something that is not an IP address, is logged as an error and the node serves no metrics: it does not fall back to every address, which is what the setting is there to prevent. On the command line the setting is `--metrics-address` (env `F_METRICS_ADDRESS`), and `--host-ip` is what `"node"` binds. With the endpoint on the node's address alone, the `127.0.0.1` example above becomes `http://$HOST_IP:9890/metrics` (`kubectl -n kube-system exec ds/f -c agent -- printenv F_HOST_IP`).

**Who may scrape.** The endpoint is unauthenticated and read-only, like the kubelet's and kube-proxy's metrics ports. It says how many pods, Services and policies the cluster has, and, at `/drops` once drop events are on (below), which pods were refused what; restrict the node's port 9890 to the monitoring network where that matters, and set `metrics-address` (above) to keep it off the node's other addresses.

## The metrics

Every name starts with `f_`. A counter ends in `_total` and starts at zero when its process does (fd's when `fd` restarts, `f_agent_*` when the agent does), which `rate()` and `increase()` handle. A series whose source cannot be read at this scrape is absent rather than zero: `f_fd_up` is 0 and every `fd` series is missing while `fd` does not answer.

### fd

| metric | type | labels | meaning |
|---|---|---|---|
| `f_fd_up` | gauge | | 1 when `fd` answered this scrape, else 0 |
| `f_fd_info` | gauge | `version`, `git_sha` | always 1; which `fd` build runs |
| `f_fd_uptime_seconds` | gauge | | seconds since `fd` started |
| `f_reloads_total` | counter | `result` (`ok`, `failed`) | policy loads `fd` attempted; on a node, each is a bundle the agent compiled |
| `f_reload_compiles_total` | counter | `result` | compiles `fd` ran itself (its own source; 0 on a node, where the agent compiles) |
| `f_reload_last_load_seconds` | gauge | | how long the last load took (verify, load, attach, move every endpoint) |
| `f_reload_last_compile_seconds` | gauge | | how long `fd`'s last own compile took |
| `f_reload_last_success_timestamp_seconds` | gauge | | Unix time of the last successful load, 0 for none since `fd` started |
| `f_conntrack_entries` | gauge | `family` (`ipv4`, `ipv6`) | tracked flows |
| `f_conntrack_evicted_total` | counter | | flows `fd`'s sweep removed (idle, or closed) |
| `f_nat_entries` | gauge | `family` | masquerade and SNAT translations held; `ipv6` only where a zone translates IPv6 |
| `f_nat_capacity` | gauge | `family` | the NAT table's size |
| `f_nat_events_total` | counter | `event` | `installed`; `port_reallocated`; `refused` (a packet dropped rather than misdelivered); `table_full` (refused for want of room); `denat` (a reply translated back); `icmp_error` (an ICMP error about a translated flow, translated back) |
| `f_nat_reclaimed_total` | counter | | translations the sweep reclaimed |
| `f_endpoints` | gauge | `zone` | endpoints attached: pods' veths (`pods`), the uplink (`uplink`), the tunnel device (`overlay`) |
| `f_endpoint_spoofed_total` | counter | `reason` | frames a pod's source check dropped: `src4` / `src6` (an address the pod was not given), `arp` (an ARP for another address), `l2` (neither IP nor ARP) |
| `f_endpoint_delivery_total` | counter | `result` | direct deliveries to a local pod, with `deliver` on |
| `f_service_packets_total` | counter | `event` | the Services translation (`fwl_svc_stats`): `translated` to a backend, `selected` (a backend chosen for a new flow), `no_backend` (a frontend with none: refused), `reversed` (a reply translated back), `hairpin`, `error`, and `filtered` (refused by `loadBalancerSourceRanges` or `externalTrafficPolicy: Local`; only when some Service has either) |
| `f_socket_lb_total` | counter | `event` | the socket-level Services for the node's own sockets: `connect`, `sendmsg`, `selected`, `no_backend`, `reversed`, `other_netns` |
| `f_policy_counter_packets_total` | counter | `zone`, `counter` | each `count <name>` rule of the running policy; a tc block's zone reads `pods/tc_ingress` |
| `f_table_entries` | gauge | `table` | entries in each runtime table (`ipcache`, `services`, each selector, ...) as `fd` holds them |
| `f_table_capacity` | gauge | `table` | each table's size |

### f-agent

| metric | type | labels | meaning |
|---|---|---|---|
| `f_agent_info` | gauge | `node`, `routing`, `identities` | always 1; how the agent is configured |
| `f_agent_syncs_total` | counter | `result` (`ok`, `failed`) | reconciliation passes; a pass runs on every API event and at least every 5 s, where with nothing changed it is a check (`f_agent_checks_total`) |
| `f_agent_checks_total` | counter | | passes at rest: nothing the agent watches changed, so instead of translating the cluster it checked fd's endpoints, the node's devices, routes and CNI configuration; a full pass still runs every 5 minutes (`--full-resync`) |
| `f_agent_incremental_passes_total` | counter | | passes that translated only what changed and wrote the tables' deltas (`agent/f_agent/incremental.py`); with a cluster changing, most passes are these |
| `f_agent_full_passes_total` | counter | `reason` (`not_built`, `fqdn`, `firewall`, `node`, `families`, `services_max`, `resize`, `error`, `differs`, `off`) | passes that translated the whole cluster because the incremental translation gave way: not built yet (the first pass), any FQDNPolicy in the cluster, the FirewallPolicies in force changed, this node's Node changed, the address families changed, a Services table too small, a refused resize, an error, a difference found, or `--no-incremental`. The periodic full pass and the pass after a failure are not counted here |
| `f_agent_incremental_checks_total` | counter | `result` (`equal`, `differs`) | the incremental translation compared with a full one: at every full pass, and on one incremental pass in `--verify-incremental`. `differs` is a bug (logged at ERROR with what differed); the agent then translates whole until the engine is built again |
| `f_agent_last_sync_success_timestamp_seconds` | gauge | | Unix time of the last pass that brought `fd` to the cluster |
| `f_agent_last_sync_age_seconds` | gauge | | seconds since that pass, at this scrape; absent before the first |
| `f_agent_compiles_total` | counter | `result` (`ok`, `compile_failed`, `load_failed`) | policy compiles: only when the node's configuration, the cluster's address families or its Services' features change, never for pod churn or a NetworkPolicy |
| `f_agent_last_compile_seconds` | gauge | | how long the last compile and load took |
| `f_agent_table_entries_written_total` | counter | | table entries added or removed through `fd` |
| `f_agent_table_batches_total` | counter | `result` | table batches sent to `fd`; a `failed` one fails its pass, which is retried |
| `f_agent_endpoint_updates_total` | counter | `result` | endpoint attaches and relabels asked of `fd` |
| `f_agent_identities` | gauge | | distinct pod identities (label sets) in the cluster |
| `f_agent_pods` | gauge | `scope` (`cluster`, `node`) | pods with an address in the cluster; those attached on this node |
| `f_agent_network_policies` | gauge | | NetworkPolicies in the cluster |
| `f_agent_selectors` | gauge | | distinct selectors (pod, namespace, ipBlock) the NetworkPolicies name; their identities are entries of the policy tables `pol_in` / `pol_eg` |
| `f_agent_policy_stale` | gauge | | 1 while this node does not enforce the cluster's NetworkPolicies as written (fwl or `fd` refused the translated policy, or `fd` refused its tables) and keeps enforcing what it had; 0 when it does. [kubernetes.md § When a policy cannot be enforced](kubernetes.md#when-a-policy-cannot-be-enforced) |
| `f_agent_policy_stale_policies` | gauge | | NetworkPolicies, FQDNPolicies and FirewallPolicies not in force as written while `f_agent_policy_stale` is 1: created or changed since the last pass in force, or deleted and still enforced |
| `f_agent_firewall_policies` | gauge | `state` | FirewallPolicies by state on this node: `enforced` (as written), `previous` (refused by its checks or its own tests; the version that last passed is in force), `refused` (nothing of it in force), `skipped` (in force but left out of this node's policy: uplink blocks on a node with no uplink zone). Alert on anything but `enforced`. [kubernetes.md § FirewallPolicy](kubernetes.md#firewallpolicy-policy-written-in-fwl) |
| `f_agent_services` | gauge | | Services in the cluster |
| `f_agent_service_frontends` | gauge | `family` | Service frontends (an address and a port each) in `fd`'s tables |
| `f_agent_service_backends` | gauge | `family` | Service backends in `fd`'s tables |
| `f_agent_service_table_size` | gauge | `table` | each Services table's size (`max`) in the policy the agent planned: it grows with the cluster ([kubernetes.md](kubernetes.md#services), "How many") |
| `f_agent_service_table_wanted` | gauge | `table` | the entries each Services table would hold with every Service in it |
| `f_agent_services_unprogrammed` | gauge | | Services left out of this node's tables because a table at `services-max` cannot hold them; each also has a Warning Event `NotTranslated` |
| `f_agent_wireguard_peers` | gauge | | with `encryption: wireguard`, the other nodes this node's device has as peers; fewer than the other nodes means one has not published its key yet (the agent's log names it), and its pods are unreachable from this node's ([kubernetes.md](kubernetes.md#encryption-between-nodes)) |
| `f_agent_last_sync_seconds` | gauge | | how long the last pass took: translation and table writes, or a check at rest |
| `f_agent_scrape_errors_total` | counter | `what` | scrapes that could not read part of `fd`'s state (`status`, `endpoints`, `tables`, `counters`) |

### Drop events

Present with `drop-events` on (below).

| metric | type | labels | meaning |
|---|---|---|---|
| `f_policy_drops_total` | counter | `namespace`, `policy`, `direction`, `rule` | NetworkPolicy drops this agent read and attributed: `namespace` is the refused pod's -- the source for `direction="egress"` (its egress policy refused), the destination for `"ingress"`; `policy` the NetworkPolicies isolating it in that direction, sorted and comma-separated; `rule` the rule of the pods' zone that dropped it, `<hook>/<index>` (`tc_ingress/1` the sender's egress check, `tc_ingress/2` the destination's ingress check at the sender, and `/3` its IPv6 twin on a dual-stack cluster, `tc_egress/2` the receiver's own ingress check, `/3` on a dual-stack cluster). Recorded drops only: at the rate's limit, more are dropped than recorded |
| `f_drop_events_total` | counter | `result` (`recorded`, `suppressed`, `lost`) | the datapath's tally since the running policy was loaded: written to the ring, dropped past the rate without a record, and lost to a full ring. The three add up to every NetworkPolicy drop on the node; the tally restarts when a policy change is compiled |

### Alerts worth having

```
# A node's agent has not brought fd to the cluster for two minutes.
f_agent_last_sync_age_seconds > 120 or f_fd_up == 0
# The node does not enforce the cluster's NetworkPolicies as written: a
# compile, a load or a table write was refused, and the node keeps
# enforcing what it had. Events on the Node and the policies say which.
f_agent_policy_stale == 1
# A policy change was refused: the node keeps enforcing the previous one.
increase(f_agent_compiles_total{result!="ok"}[10m]) > 0
# Services the node does not translate: a table is at services-max.
f_agent_services_unprogrammed > 0
# Connections to a Service with no ready backend.
rate(f_service_packets_total{event="no_backend"}[5m]) > 0
# Masquerade refused packets (the table is full, or ports collide).
increase(f_nat_events_total{event="refused"}[5m]) > 0
# A pod sends from an address it was not given.
increase(f_endpoint_spoofed_total[5m]) > 0
# A namespace's pods are being refused (drop events on).
sum by (namespace) (rate(f_policy_drops_total[5m])) > 1
```

## Status

Beside `/metrics`, every node's agent serves `/status`: one JSON document of what it knows about the node -- its version, whether `fd` answers, how long ago a pass last brought `fd` to the cluster, whether the CNI configuration is written (and if not, why), whether the NetworkPolicies are in force (and which are not), the Services the tables could not hold, and with WireGuard the peers it has and the nodes it expects -- with `problems`, the agent's own list of what is wrong, and `healthy`. `f-agent status` in the agent's container asks it at the container's own `metrics-address` and `metrics-port` and exits 0 when the node is healthy, 1 when it is not, 2 when the agent does not answer (`--json` for the document):

```
$ kubectl -n kube-system exec ds/f -c agent -- f-agent status
node kind-worker: healthy
  agent 0.8.2, fd 0.8.2
  routing native, encryption none
```

`kubectl f status` asks every node this and adds what the API says (the node's Ready condition and taint, the f pod's containers and restarts, the images): [kubernetes.md § In one command](kubernetes.md#in-one-command).

## Seeing drops: why was this dropped

A counter says that something was refused; a drop event says which packet, between which pods, and by what. Drop events are off by default and cost nothing then: the policy `fd` runs is byte for byte the one it runs without them.

**Turning them on.** In the `f-cni-config` ConfigMap, `drop-events: "on"` (at most 100 records a second per node) or a number (that many a second), then `kubectl -n kube-system rollout restart ds/f`. The agent recompiles the policy once, with the pods' zone declared `drop_events` (`docs/FWL_V04_SPEC.md`, Drop events); every pod keeps its connections through it, as through any policy change.

**Reading them.** On the node the pod runs on -- either end's, since each node records the drops its own pods' veths made:

```
$ kubectl -n kube-system get pods -l app.kubernetes.io/name=f -o wide   # which f pod is on which node
$ kubectl -n kube-system exec f-7xk2p -c agent -- f-agent drops
2026-12-01T10:04:31Z  ingress demo/other-6d4f9 -> demo/server-0:80/tcp  policy demo/allow-frontend  (pods tc_ingress rule 2, line 105)
2026-12-01T10:04:32Z  egress  demo/other-6d4f9 -> 10.96.0.10:53/udp  policy demo/dns-only  (pods tc_ingress rule 1, line 102)
$ kubectl -n kube-system exec f-7xk2p -c agent -- f-agent drops -f          # follow
$ kubectl -n kube-system exec f-7xk2p -c agent -- f-agent drops --json --namespace demo
```

Each line is one dropped packet: the time; the direction of the check that refused it; the source and destination (a pod as `namespace/name`, a node as `node/<name>`, anything else as its address) with the destination port and protocol; the pod the refusing policy protects and the NetworkPolicies that isolate it in that direction; and the zone, program, rule and line of the compiled policy that dropped it. A drop recorded by a policy other than the one running now (a reload between the drop and its read) ends `[policy 0x..., not the running one: rule not named]` instead of naming the running policy's rule of the same index. To see the whole path of such a packet -- every hook, the rule that decided at each, the entry that would have admitted it -- ask [`f-agent explain`](explain.md) with the same ends.

- **egress**: the source pod's egress policy does not allow the destination. The policies named select the source.
- **ingress**: the destination pod's ingress policy does not allow the source. The policies named select the destination. It is checked at the sender's veth for a sender on the same node (`tc_ingress`, before the flow is admitted) and at the receiver's veth for everything else (`tc_egress`): traffic from another node, from the node itself, from outside.

NetworkPolicy has no deny rule, so no one policy "dropped" the packet: the pod is isolated by every policy that selects it, and none of them allows the packet. To let it through, add the peer to one of the policies named (or a new one selecting the same pod). A connection to a Service is judged on the backend it was translated to, so the destination is the backend pod, never the ClusterIP.

`--json` gives every field: both ends with their kind and address, the refused pod, the policies, the protocol and ports, and `zone`, `hook`, `rule_index`, `rule_id` (`<hook>/<index>`, the metric's `rule`), `rule` (its text), `line` (the line of the compiled policy in `/var/lib/f/agent/policy/<version>.fw`), `check` (what the rule is for, in the words `f-agent explain` uses), `policy_id` and `policy_match` (below) and the pod's veth.

**Cardinality.** `rule` adds few series: the agent's policy text is the same for any number of NetworkPolicies, and only three or four of its rules drop (the egress check, the ingress check at the sender and its IPv6 twin on a dual-stack cluster, the receiver's ingress check), each tied to one `direction`. The series grow with the namespaces and the distinct sets of policies isolating a refused pod, as before; never with pods, addresses or ports.

**What is recorded.** Every packet a NetworkPolicy check drops, up to the rate; past it, packets are still dropped and counted (`f_drop_events_total{result="suppressed"}`) but not recorded. Not recorded, because they are not policy drops and have tallies of their own: the source check's drops of forged sources (`f_endpoint_spoofed_total`), connections to a Service with no ready backend (`f_service_packets_total{event="no_backend"}`, answered with an ICMP unreachable), and masquerade refusals (`f_nat_events_total{event="refused"}`).

**How it works.** The datapath writes one 72-byte record per recorded drop into a ring buffer (`fwl_drop_events`): the zone, the hook and the rule's index, the packet as the rules saw it, and the policy id -- the first 32 bits of the SHA-256 of the policy text the program was compiled from, a constant of the one shared helper every drop returns through (two instructions per object; the stack is unchanged). `fd` drains it every turn of its control loop, names each record from the running bundle (the zone, the rule's text and line, the veth and its identity) when the record's policy id is that bundle's (`policy_match: match`; `differs`: the rule is left unnamed; `unknown`: a record or bundle from before policy ids) and keeps the last 2048, which `fd`'s control socket hands out (opcode 29). The agent polls that every second, names both ends from its own view of the cluster (pod and node addresses, both families) and the policies from the NetworkPolicies it translates, keeps the last 2000 and serves them at `/drops` on the metrics port -- which is what `f-agent drops` reads. An address the agent cannot place (outside the cluster, or a pod already gone) is shown as the address.

**Limits.** Records are per node: a drop is on the node whose veth made it. The rate is per node, not per pod, so one noisy pod can use the budget of a quiet one. `fd` and the agent keep events in memory only: a restart of either starts empty. A drop from a pod's veth whose policy is not a NetworkPolicy check (none today) is shown with direction `other`.
