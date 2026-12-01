# Observing f on Kubernetes

What f is doing on each node, and why a pod's packet was dropped, with standard tools: Prometheus metrics from every node, and the recent policy drops with the pods on both ends named. [kubernetes.md](kubernetes.md) is the CNI itself; this page is how to watch it.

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

**The port.** `metrics-port` in the `f-cni-config` ConfigMap moves it (`"0"` turns it off); change the `prometheus.io/port` annotation and the agent's `metrics` containerPort with it. A port the agent cannot bind is logged as an error and the agent carries on without metrics: its work does not depend on them. `--metrics-address` (env `F_METRICS_ADDRESS`) binds one address instead of every one.

**Who may scrape.** The endpoint is unauthenticated and read-only, like the kubelet's and kube-proxy's metrics ports. It says how many pods, Services and policies the cluster has, and, at `/drops` once drop events are on (below), which pods were refused what; restrict the node's port 9890 to the monitoring network where that matters.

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
| `f_agent_syncs_total` | counter | `result` (`ok`, `failed`) | reconciliation passes; a pass runs on every API event and at least every 5 s |
| `f_agent_last_sync_success_timestamp_seconds` | gauge | | Unix time of the last pass that brought `fd` to the cluster |
| `f_agent_last_sync_age_seconds` | gauge | | seconds since that pass, at this scrape; absent before the first |
| `f_agent_compiles_total` | counter | `result` (`ok`, `compile_failed`, `load_failed`) | policy compiles: only when the selectors or the rules change, never for pod churn |
| `f_agent_last_compile_seconds` | gauge | | how long the last compile and load took |
| `f_agent_table_entries_written_total` | counter | | table entries added or removed through `fd` |
| `f_agent_table_batches_total` | counter | `result` | table batches sent to `fd`; a `failed` one fails its pass, which is retried |
| `f_agent_endpoint_updates_total` | counter | `result` | endpoint attaches and relabels asked of `fd` |
| `f_agent_identities` | gauge | | distinct pod identities (label sets) in the cluster |
| `f_agent_pods` | gauge | `scope` (`cluster`, `node`) | pods with an address in the cluster; those attached on this node |
| `f_agent_network_policies` | gauge | | NetworkPolicies in the cluster |
| `f_agent_selectors` | gauge | | selector tables the translated policy names |
| `f_agent_services` | gauge | | Services in the cluster |
| `f_agent_service_frontends` | gauge | `family` | Service frontends (an address and a port each) in `fd`'s tables |
| `f_agent_service_backends` | gauge | `family` | Service backends in `fd`'s tables |
| `f_agent_scrape_errors_total` | counter | `what` | scrapes that could not read part of `fd`'s state (`status`, `endpoints`, `tables`, `counters`) |

### Alerts worth having

```
# A node's agent has not brought fd to the cluster for two minutes.
f_agent_last_sync_age_seconds > 120 or f_fd_up == 0
# A policy change was refused: the node keeps enforcing the previous one.
increase(f_agent_compiles_total{result!="ok"}[10m]) > 0
# Connections to a Service with no ready backend.
rate(f_service_packets_total{event="no_backend"}[5m]) > 0
# Masquerade refused packets (the table is full, or ports collide).
increase(f_nat_events_total{event="refused"}[5m]) > 0
# A pod sends from an address it was not given.
increase(f_endpoint_spoofed_total[5m]) > 0
```
