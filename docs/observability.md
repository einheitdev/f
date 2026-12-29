# Observing f on Kubernetes

How to see what f is doing on each node, why a pod's packet was dropped, and which connections pods make. [kubernetes.md](kubernetes.md) is the CNI itself; this page is how to watch it. To ask what *would* happen to a packet before sending it, see [explain.md](explain.md). How the records are made is in [kubernetes-internals.md](kubernetes-internals.md#drop-events-and-flow-records-how-they-work).

| you want to know | ask | needs |
|---|---|---|
| is f healthy on every node? | `kubectl f status` | nothing ([Status](#status)) |
| why was this packet dropped? | `kubectl f drops` | `drop-events: "on"` ([Seeing drops](#seeing-drops-why-was-this-dropped)) |
| which connections do pods make, and what allowed them? | `kubectl f flows` | `flow-records: "on"` ([Seeing flows](#seeing-flows-which-connections-pods-make)) |
| the same, kept in your log store | an OpenTelemetry collector | `flow-otlp-endpoint` ([OpenTelemetry](#seeing-flows-which-connections-pods-make)) |
| numbers over time, and alerts | Prometheus at `:9890/metrics` on every node | nothing ([Scraping it](#scraping-it), [Dashboards and alerts](#dashboards-and-alerts)) |
| something is wrong: where do I look? | [troubleshooting-kubernetes.md](troubleshooting-kubernetes.md), by symptom | nothing |
| everything, in one file for a bug report | `kubectl f sysdump` | nothing ([troubleshooting-kubernetes.md](troubleshooting-kubernetes.md#asking-for-help-kubectl-f-sysdump)) |

## Status

`kubectl f status` says, node by node, whether f is healthy there, and what is wrong where it is not: it asks every node's agent and adds what the API says (the node's Ready condition and taint, the f pod's containers and restarts, the images). It exits 0 when every node is healthy, 1 when one is not, 2 when f is not installed; [kubernetes.md § In one command](kubernetes.md#in-one-command) shows it. *Since 0.15*, for an f container that crashed or is not ready, it reads the end of that container's log (the previous instance's, for a crash) and prints the last error line under the node, such as `fd`'s bundle guard refusal or the agent's exception ([troubleshooting-kubernetes.md](troubleshooting-kubernetes.md#an-f-pod-crashloops-or-is-not-ready)). Under the table, one line says the settings `f-cni-config` holds (*since 0.15*): `settings: routing native, encryption none, NodePorts on (snat), drop events on, flow records off`. A value there the agents refuse, or a ConfigMap changed since the f pods started (edited by hand, without a restart), is a problem of its own.

On one node, `f-agent status` in the agent's container gives the same: the agent's version, whether `fd` answers, how long ago the agent last applied the cluster's state to the node, whether the node's CNI configuration is written (and if not, why), whether the NetworkPolicies are in force (and which are not), the Services the node could not hold, with WireGuard the peers it has and the nodes it expects, and with `nodeport-acceleration: xdp` whether the uplink sends NodePorts at XDP (`nodeport_acceleration`: `driver`, or why not, and the tally of packets sent, replied, passed, dropped and fallen back; [kubernetes.md](kubernetes.md#xdp-nodeport-acceleration)), then the list of problems. It exits 0 when the node is healthy, 1 when it is not, 2 when the agent does not answer; `--json` gives the document, which the agent also serves at `/status` beside `/metrics`:

```
$ kubectl -n kube-system exec ds/f -c agent -- f-agent status
node kind-worker: healthy
  agent 0.18.3, fd 0.18.3
  routing native, encryption none
  0 NetworkPolicies, 0 FirewallPolicies in force, 0 FQDNPolicies
```

## Seeing drops: why was this dropped

A counter says that something was refused; a drop event says which packet, between which pods, and by what. Drop events are off by default, and cost nothing while off.

**Turning them on.** `drop-events: "on"` records at most 100 drops a second per node; a number records that many. With kubectl f, `kubectl f install --platform <kind|gke|eks> --set drop-events=on` (on a cluster that has f, an upgrade in place); with Helm, `--set-string config.drop-events=on`; by hand, in the `f-cni-config` ConfigMap, then `kubectl -n kube-system rollout restart ds/f`. Every pod keeps its connections through the change.

**Reading them.** Each node records the drops its own pods' veths made. *Since 0.14* `kubectl f drops` asks every node's agent at once and merges what they answer by time, each line with the node that made the drop first; `--in <namespace>` keeps the drops whose refused pod is in that namespace, `--node` asks one node, `-f` follows, `--json` gives every field with the node:

```
$ kubectl f drops --in demo
kind-worker   2026-12-01T10:04:31Z  ingress  demo/other-6d4f9 -> demo/server-0:80/tcp  policy demo/allow-frontend  (sent by demo/other-6d4f9: pods tc_ingress rule 2, line 105)
kind-worker   2026-12-01T10:04:32Z  egress   demo/other-6d4f9 -> 10.96.0.10:53/udp  policy demo/dns-only  (sent by demo/other-6d4f9: pods tc_ingress rule 1, line 102)
kind-worker2  2026-12-01T10:04:40Z  firewall demo/client -> demo/web:80/tcp  FirewallPolicy web-guard rule 0 (drop if pkt.src_ip in banned; learned table banned)  (delivered to demo/web: pods tc_egress rule 0, line 146)
$ kubectl f drops -f                 # follow
```

On one node, `f-agent drops` in the agent's container says the same without the node column (`kubectl -n kube-system exec <f pod> -c agent -- f-agent drops [-f] [--json] [--namespace demo]`), which is all there is through 0.13.

Each line is one dropped packet: the time; the direction of the check that refused it (`firewall` for a FirewallPolicy's rule); the source and destination (a pod as `namespace/name`, a node as `node/<name>`, anything else as its address) with the destination port and protocol; the pod the refusing policy protects and the NetworkPolicies that isolate it in that direction (and, for egress, the FQDNPolicies, as `FQDNPolicy <name>`, *since 0.14*), or the FirewallPolicy, its rule as written and the learned tables the rule read (a ban's: [kubernetes.md § Seeing and lifting a ban](kubernetes.md#seeing-and-lifting-a-ban)); and where it was dropped: `sent by <pod>` (the sender's veth, the hook `tc_ingress`) or `delivered to <pod>` (the receiver's, `tc_egress`), the pod whose veth it is even when that end's address is no pod's (a link-local source, a multicast destination; through 0.13 `sent by a pod`), then the zone, hook, rule and line of the compiled policy that dropped it. A drop recorded by a policy other than the one running now (a reload between the drop and its read) ends `[policy 0x..., not the running one: rule not named]` instead of naming the running policy's rule of the same index. A FirewallPolicy's drop is named from the text of the compilation that recorded it, found by its policy id among the bundles the node keeps, so a reload between the drop and its read does not leave it unnamed (*since 0.18*; before, a drop read while `fwd` swapped bundles could show no policy, and a drop by name then read as an FQDNPolicy's SNI check). To see the whole path of such a packet (every hook, the rule that decided at each, the entry that would have admitted it), ask [`f-agent explain`](explain.md) with the same ends.

- **egress**: the source pod's egress policy does not allow the destination. The policies named select the source.
- **ingress**: the destination pod's ingress policy does not allow the source. The policies named select the destination. It is checked at the sender's veth for a sender on the same node (`tc_ingress`, before the flow is admitted) and at the receiver's veth for everything else (`tc_egress`): traffic from another node, from the node itself, from outside.
- **firewall** (*since 0.14*): a FirewallPolicy's `drop` rule. The policy is named with its rule's number and text as the policy writes them; the pod is the one whose veth dropped it (`delivered to` the selected pod for its `@tc_egress(pods)`, `sent by` it for `@tc_ingress(pods)`). Through 0.13 such a drop read `other ... policy <namespace>/-`.
- **init** (*since 0.14*): an egress or ingress line that names no policy but says `init: <pod> not yet labelled`. The pod was new: f-cni had attached it and its node's agent had not yet given it its identity, and until then f isolates it both ways itself (a new pod answers only its node). It lasts about as long as the agent takes to see the pod, typically well under a second; a pod that stays on it is a pod its agent does not see. fd's record carries the identity the veth had when it dropped the packet, so this is exact, not a guess. Through 0.13 such a drop read `policy <namespace>/-`, as if nothing isolated the pod.
- **other**: any other rule of the pods' zone that dropped the packet. The agent's own policy has none; a record whose policy is not the one running now, so whose rule cannot be read back, is one.

NetworkPolicy has no deny rule, so no one policy "dropped" the packet: the pod is isolated by every policy that selects it, and none of them allows the packet. To let it through, add the peer to one of the policies named (or a new one selecting the same pod). A connection to a Service is judged on the backend it was translated to, so the destination is the backend pod, never the ClusterIP.

`--json` gives every field: both ends with their kind and address, the refused pod, the policies, a FirewallPolicy's drop's `firewall` (`policy`, `index`, `line` and `text` as the policy writes them, `learned`: the learned tables the rule read), the protocol and ports, and `zone`, `hook`, `where` (`sent by ...` / `delivered to ...`), `rule_index`, `rule_id` (`<hook>/<index>`, the metric's `rule`), `rule` (its text), `line` (the line of the compiled policy in `/var/lib/f/agent/policy/<version>.fw`), `check` (what the rule is for, in the words `f-agent explain` uses), `policy_id` and `policy_match` (whether the policy that dropped it is the one running now: `match`, `differs`, or `unknown` for a record or policy from before policy ids) and the pod's veth.

**Cardinality.** `f_policy_drops_total` grows with the namespaces and the distinct sets of policies isolating a refused pod, never with pods, addresses or ports: `rule` takes three or four values ([internals](kubernetes-internals.md#drop-events-and-flow-records-how-they-work)).

**What is recorded.** Every packet a NetworkPolicy check or a FirewallPolicy's rule at a pod's veth drops, up to the rate; past it, packets are still dropped and counted (`f_drop_events_total{result="suppressed"}`) but not recorded. Not recorded, because they are not policy drops and have tallies of their own: the source check's drops of forged sources (`f_endpoint_spoofed_total`), connections to a Service with no ready backend (`f_service_packets_total{event="no_backend"}`, answered with an ICMP unreachable), and masquerade refusals (`f_nat_events_total{event="refused"}`). Nor, *since 0.14* and on a cluster whose pods have IPv6, IPv6 neighbour discovery between a pod and its node, which no policy refuses ([kubernetes.md § What NetworkPolicy does not refuse](kubernetes.md#what-networkpolicy-does-not-refuse)); through 0.13 each pod's link-local address coming up was a handful of drops whenever the pod was isolated.

**On a firewall.** *Since 0.16* an ordinary zone records its drops the same way: `zone wan = [wan0] { drop_events = on }` in the policy, read with `einheit-f show drops` on the box and on the dashboard. The record, the rate and the tally are the ones described here, with the hook `xdp` and the interface the packet arrived on in place of a pod's veth; [the FWL guide](fwl/05-observability.md#why-was-it-dropped-drop_events) has the details, and [FWL_V04_SPEC.md](FWL_V04_SPEC.md#drop-events-why-a-pods-packet-was-dropped) the record. Also *since 0.16*, every record carries the packet's TCP flags (`tcp_flags` in `fd`'s answer: `"syn"`, `"syn,ack"`, `""` for none, `null` for a record written by a policy compiled before 0.16), on a pod's drops too once its node's policy has been compiled by 0.16; `kubectl f drops` does not print them yet.

**Verdict counters.** *Since 0.16* a zone declared with `stats = on` counts the packets and bytes of every verdict its program returns ([FWL_V04_SPEC.md § Verdict counters](FWL_V04_SPEC.md#verdict-counters-what-each-zone-allowed-and-dropped)). On a firewall they are `einheit-f show zones`' ALLOWED and DROPPED columns. An `endpoints` zone may say it too, and `fd` then reports each of its two programs' rows under `verdicts` in the answer `einheit-f show endpoints` reads (`{"<zone>": {"tc_ingress": {...}, "tc_egress": {...}}}`); f-agent's policy does not turn it on and exports no metric from it yet.

**Limits.** Records are per node: a drop is on the node whose veth made it. The rate is per node, not per pod, so one noisy pod can use the budget of a quiet one. `fd` and the agent keep events in memory only: a restart of either starts empty. A FirewallPolicy's `@tc_ingress(uplink)` / `@tc_egress(uplink)` drops are not recorded: drop events are the pods' zone's.

## Seeing flows: which connections pods make

Drops say what the policy refused. Flow records say what it allowed: every connection a pod's veth admits, **recorded once, as it opens**, with both ends named, the Service the client addressed, the rule that admitted it and the NetworkPolicies that allowed it: on the node, as metrics, and in any OpenTelemetry collector. Off by default, and free while off.

**What it costs.** A connection is recorded by the packet that opens it (the one whose admission makes the flow's conntrack entry), so the packets of an established connection, either way, do nothing they did not do before: not a call, not a map access. A new connection pays one call and, while the second's budget lasts, a 96-byte record; measured in [performance.md](performance.md#flow-records-what-seeing-every-connection-costs): nothing per packet of an established connection, about 42 ns per recorded new one. The cost is in connection churn, and the rate and the sample bound it.

**Turning them on.** With kubectl f, `kubectl f install --platform <kind|gke|eks> --set flow-records=on` (on a cluster that has f, an upgrade in place). With Helm, `--set flowRecords.enabled=true` (and `flowRecords.rate`, `flowRecords.sample`, `flowRecords.otlpEndpoint`), or the same `config.flow-*` keys. By hand, in the `f-cni-config` ConfigMap, then `kubectl -n kube-system rollout restart ds/f`:

```yaml
data:
  flow-records: "on"              # at most 100 records a second per node; or a number
  flow-sample: "1"                # record one connection in N (default 1: every one)
  flow-otlp-endpoint: "http://otel-collector.monitoring:4318"   # optional
```

`kubectl f flows` says so, and exits 1, when a node has flow records off (*since 0.13*); the flows of the nodes that have them on are still shown.

**The sample** keeps a connection by a hash of its addresses, ports and protocol, so it is the same connection on every node: both ends of a sampled connection between two nodes are recorded, and none of an unsampled one. A connection the sample leaves out spends nothing of the rate. **The rate** is the node's: past it a second's new connections are admitted all the same and counted (`f_flow_records_total{result="suppressed"}`).

**Reading them.** Every node at once, merged by time, each line with the node that recorded it:

```
$ kubectl f flows --in demo --pod frontend-0
flows-control-plane 2026-12-04T08:41:23Z  demo/frontend-0 -> demo/server-845bf7bfb6-fgvl7:80/tcp  allowed: egress open; ingress demo/server-from-frontend[0]  (sent by demo/frontend-0: rule tc_ingress/3)
flows-worker        2026-12-04T08:41:23Z  demo/frontend-0 -> demo/server-845bf7bfb6-fgvl7:80/tcp  allowed: ingress demo/server-from-frontend[0]  (delivered to demo/server-845bf7bfb6-fgvl7: rule tc_egress/3)
flows-control-plane 2026-12-04T08:41:23Z  demo/frontend-0 -> demo/server-845bf7bfb6-vtmbn:80/tcp  allowed: egress open; ingress demo/server-from-frontend[0]  (sent by demo/frontend-0: rule tc_ingress/3)
flows-control-plane 2026-12-04T08:41:27Z  demo/frontend-0 -> demo/server-845bf7bfb6-vtmbn:80/tcp via svc demo/server:80 (10.96.165.205:80)  allowed: egress open; ingress demo/server-from-frontend[0]  (sent by demo/frontend-0: rule tc_ingress/3)
flows-control-plane 2026-12-04T08:41:30Z  demo/frontend-0 -> 192.0.2.10:80/tcp  allowed: egress open  (sent by demo/frontend-0: rule tc_ingress/3)
$ kubectl f flows --in demo --no-node -f      # follow; leave out the kubelet's probes
$ kubectl f flows --service demo/server --json
```

That is `tests/e2e/kind_flows.py` on kind: a pod on the control-plane node to a server on the worker (recorded by both nodes), to a server on its own node (once), to the Service (the backend, and the Service it was addressed to), and to an address outside the cluster.

On one node, from the agent: `kubectl -n kube-system exec <f pod> -c agent -- f-agent flows` (`--namespace`, `--pod`, `--service`, `--no-node`, `-n`, `-f`, `--json`):

```
$ kubectl -n kube-system exec f-bhxkk -c agent -- f-agent flows --namespace demo -n 3
2026-12-04T08:41:22Z  node/flows-worker -> demo/server-845bf7bfb6-fgvl7:80/tcp  allowed: from this node itself, always allowed (kubelet probes)  (delivered to demo/server-845bf7bfb6-fgvl7: pods tc_egress rule 1, line 107)
2026-12-04T08:41:23Z  demo/frontend-0 -> demo/server-845bf7bfb6-fgvl7:80/tcp  allowed: ingress demo/server-from-frontend[0]  (delivered to demo/server-845bf7bfb6-fgvl7: pods tc_egress rule 3, line 111)
2026-12-04T08:41:24Z  node/flows-worker -> demo/server-845bf7bfb6-fgvl7:80/tcp  allowed: from this node itself, always allowed (kubelet probes)  (delivered to demo/server-845bf7bfb6-fgvl7: pods tc_egress rule 1, line 107)
```

Each line is one connection as it opened: the time; the source and the destination (a pod as `namespace/name`, a node as `node/<name>`, anything else as its address) with the destination port and protocol; for a connection to a Service, `via svc` with the Service, its port and the frontend the client addressed (the destination is then the backend the policy judged); `allowed:` the policies that allowed it, by direction (`open` when no policy selects the pod in that direction (everything is allowed), else the policies with a rule that allows the connection: a NetworkPolicy as `namespace/name[i]`, `[i]` the rule's index in its `ingress` or `egress` list, and *since 0.13* an FQDNPolicy as `FQDNPolicy namespace/name[i] (example.com, *.example.org)` with the names that rule allows, or `FQDNPolicy namespace/name (DNS)` for the DNS lookups every pod it selects may make), and where it was admitted, `sent by <pod>` or `delivered to <pod>` (below), with the hook and rule of the compiled policy that admitted it. A connection admitted by the node's own rule (the node itself: the kubelet's probes, every period of every probe of every pod) says so instead of naming policies; `--no-node` leaves those out.

**Where a connection is recorded.** On the node whose pod veth admitted it: a pod's own connection where it leaves (`tc_ingress`, the sender's veth, after its egress policy and the destination's ingress policy were checked there), and a connection from another node, the node itself or the outside where it is delivered (`tc_egress`, the receiver's veth, after its ingress policy). A connection between pods on two nodes is recorded twice, once by each node; `kubectl f flows` shows both; one between pods of one node once, by the sender. A NodePort connection is recorded at the backend's veth with the NodePort as its Service.

`--json` gives every field: both ends with their kind and address, the Service (`namespace`, `name`, `port`, `address`, `node_port`), `policies` (`{"egress": null | [{"policy": "ns/name", "rule": i}], "ingress": ...}`, `"?"` when the agent could not tell; an FQDNPolicy's entry adds `"kind": "FQDNPolicy"` and `"names"`, or has `"rule": "dns"`), `zone`, `hook`, `where` (`sent by ...` / `delivered to ...`), `rule_index`, `rule_id`, `rule` (its text), `line`, `check` (what the rule is for, in the words `f-agent explain` uses), `policy_id` and `policy_match` (as for drops), the pod's veth, and `kubectl f flows` adds `node`.

**Where the policies named come from.** The datapath records which rule admitted a connection; the agent names the NetworkPolicies and FQDNPolicies behind it by their own semantics over its view of the cluster. A policy the agent has not yet put in force can therefore show as `by none` for a moment, rather than being hidden. [Internals](kubernetes-internals.md#drop-events-and-flow-records-how-they-work).

**OpenTelemetry.** With `flow-otlp-endpoint`, every node's agent POSTs its flows to `<endpoint>/v1/logs`, OTLP/HTTP with the JSON encoding as log records: the body is the line above, the attributes OpenTelemetry's general ones where there is one (`source.address`, `source.port`, `destination.address`, `destination.port`, `network.transport`, `network.type`) and `f.*` where there is not (`f.source.namespace`, `f.source.pod`, `f.destination.*`, `f.service`, `f.service.address`, `f.service.port`, `f.direction`, `f.hook`, `f.rule`, `f.rule.id`, `f.check`, `f.policies.egress`, `f.policies.ingress`, `f.policy_match`), the resource `service.name: f-agent`, `service.version` and `k8s.node.name`. Any OTLP/HTTP receiver takes them (the OpenTelemetry Collector's `otlp` receiver with `http` on 4318, Grafana Alloy, Loki's and most vendors' OTLP endpoints), and from there they go wherever a collector sends logs. The agent runs on the host network, so the endpoint is an address the node can reach without cluster DNS: a Service's ClusterIP (the node's own sockets reach ClusterIPs through f's socket-level Services), a node port, or anything outside. Batches of at most 500 go every second; a collector that does not answer costs that batch, counted as `failed`, and at most 5000 wait.

**FQDNPolicy names.** A connection an FQDNPolicy allowed names the policy's rule and every name that rule allows. Which of those names DNS gave this address for is not recorded: the datapath learns the addresses from the DNS answers, and a record carries the address only.

**Limits.** Records are per node, and in memory only: a restart of `fd` or the agent starts empty; the collector is where history lives. The rate is the node's, not a pod's: a pod opening connections by the thousand can use the budget of the others, which is what the sample and `f_flow_records_total` are for. The kubelet's probes are connections too, one per probe period per probed container, and spend the budget like any other: on the kind check above, a node with two probed pods recorded about one a second of them. A connection is recorded when it opens; how long it lasted and how many bytes it carried are not recorded (the record is not updated, which is why it costs nothing after the first packet). UDP "connections" are conntrack's: a new 5-tuple opens one, so a DNS client using a new source port per query records every query. The Services translation's reverse map names a ClusterIP, external or LoadBalancer frontend, or a NodePort; a Service the agent no longer knows is shown by its frontend address.

## Where the numbers come from

Every node's f-agent serves the node's metrics at `http://<node address>:9890/metrics`, in the Prometheus text format (0.0.4), and reads them afresh at every scrape: a series is never older than the scrape that returned it. The agent runs on the host network, so 9890 is the node's port. It is clear of what a Kubernetes node already binds: the kubelet (10248, 10250, 10255), kube-proxy (10249, 10256), the control plane (2379-2381, 6443, 10257, 10259), node-exporter (9100), CoreDNS (9153), Calico (9091, 9099) and Cilium (9962-9965).

## Scraping it

**Annotations.** The DaemonSet's pods carry `prometheus.io/scrape: "true"`, `prometheus.io/port: "9890"` and `prometheus.io/path: /metrics`, which a Prometheus configured with the usual `kubernetes-pods` job discovers on its own.

**Prometheus Operator.** Nothing in `deploy/k8s/f-cni.yaml` needs the Operator's CRDs, so neither of these is applied by default. With the chart, *since 0.15*, `--set monitoring.podMonitor.enabled=true` (or `monitoring.serviceMonitor.enabled=true`, which adds the headless Service below) creates one, relabelled so that `instance` is the node's name; kube-prometheus-stack picks up only monitors carrying its release label, so add `--set monitoring.labels.release=<its release>`. By hand, a PodMonitor needs nothing else:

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

**The port.** `metrics-port` in the `f-cni-config` ConfigMap moves it (`"0"` turns it off). With the chart (`--set-string config.metrics-port=9999`) or `kubectl f install --set metrics-port=9999`, the `prometheus.io/port` annotation, the agent's `metrics` containerPort and the chart's monitors follow on their own. Only with the manifest applied by hand do you change the annotation and the containerPort yourself, with the ConfigMap. A port the agent cannot bind is logged as an error and the agent carries on without metrics: its work does not depend on them.

**The address.** The agent binds every address of the node unless `metrics-address` in the same ConfigMap names one:

```yaml
data:
  metrics-address: "node"
```

- **`"node"`** binds the node's own address, `status.hostIP`, which the manifest hands the agent through the downward API (env `F_HOST_IP`). It is the address the pod has, so the `kubernetes-pods` job, a PodMonitor and a ServiceMonitor all still find it; nothing else changes. On a dual-stack node that is the primary family's address only. Use it to keep the port off a node's other interfaces: a public one, the tunnel, a management network.
- **An address**, such as `"127.0.0.1"` for the node alone (a node-local collector; nothing in the cluster can scrape it then), or one particular address every node is known to have. It is the same on every node, so it has to be an address each node has; one that is not is logged and the node serves no metrics.
- **Unset or `""`**: every address, as before.

A value the agent cannot use, `"node"` without `F_HOST_IP` or something that is not an IP address, is logged as an error and the node serves no metrics: it does not fall back to every address, which is what the setting is there to prevent. On the command line the setting is `--metrics-address` (env `F_METRICS_ADDRESS`), and `--host-ip` is what `"node"` binds. With the endpoint on the node's address alone, the `127.0.0.1` example above becomes `http://$HOST_IP:9890/metrics` (`kubectl -n kube-system exec ds/f -c agent -- printenv F_HOST_IP`).

**Who may scrape.** The endpoint is unauthenticated and read-only, like the kubelet's and kube-proxy's metrics ports. It says how many pods, Services and policies the cluster has, at `/drops` once drop events are on (below), which pods were refused what, and at `/flows` once flow records are on, which pods connect to which; restrict the node's port 9890 to the monitoring network where that matters, and set `metrics-address` (above) to keep it off the node's other addresses.

## Dashboards and alerts

*Since 0.15* the release carries both, in [`deploy/monitoring/`](../deploy/monitoring):

- **`f-dashboard.json`**, a Grafana dashboard (uid `f-cni`) over every node or the ones picked in its Node variable: health at a glance (nodes reporting, `fd` down, policy stale, FirewallPolicies not enforced, Services not translated, the longest sync age), passes, compiles and load times, drops by namespace, new connections, spoofed frames, Services table use and the translation's events, NAT use and events, conntrack, the fullest tables, endpoints and WireGuard peers. Import it in Grafana (Dashboards, New, Import) and pick the Prometheus data source.
- **`f-rules.yaml`**, a PrometheusRule: recording rules (`namespace:f_policy_drops:rate5m`, `instance:f_flow_records:rate1m`, `instance:f_service_no_backend:rate5m`, `instance:f_nat_use:ratio`, `instance:f_table_use:ratio`, `table:f_agent_service_table_use:ratio`) and the alerts below, each with `for:`, a `severity` label (`critical`, `warning` or `info`), a summary and a `runbook_url` into [Alert runbooks](#alert-runbooks). `kubectl apply -f deploy/monitoring/f-rules.yaml` with the Operator; without it, its `spec` is a Prometheus rule file.

With the chart:

```
$ helm upgrade f oci://ghcr.io/einheitdev/charts/f --version <version> \
    -n kube-system -f values.yaml \
    --set monitoring.serviceMonitor.enabled=true \
    --set monitoring.prometheusRule.enabled=true \
    --set monitoring.dashboards.enabled=true \
    --set monitoring.labels.release=kube-prometheus-stack
```

`monitoring.dashboards.enabled` puts the dashboard in a ConfigMap labelled `grafana_dashboard: "1"`, which Grafana's dashboard sidecar (kube-prometheus-stack's default) loads; `monitoring.dashboards.namespace` and `.labels` change where and how. The PodMonitor, ServiceMonitor and PrometheusRule need the Operator's CRDs: without them the install fails and says so rather than leaving them out (`helm template` needs `--api-versions monitoring.coreos.com/v1`). All are off by default.

`deploy/tests/test_monitoring.py` holds both files to the agent's metric catalogue (a panel or an alert on a metric f does not serve fails it), checks the rules and every dashboard query with `promtool` and unit tests four of the alerts.

## Logs

Both containers log to the pod's log: `kubectl -n kube-system logs <f pod> -c agent` and `-c fd`. At `info`, the default, the agent says every setting in one line when it starts, then one `sync:` line per change, and nothing at rest.

**Raising the level** (*since 0.15*): `log-level` in `f-cni-config` sets both the agent's and `fd`'s, one of `trace`, `debug`, `info`, `warn` or `error`. With kubectl f, `kubectl f install --platform <kind|gke|eks> --set log-level=debug`; with Helm, `--set-string config.log-level=debug`; by hand, in the ConfigMap, then `kubectl -n kube-system rollout restart ds/f`. It is read when the containers start, so a change rolls the DaemonSet one node at a time, and every pod keeps its connections. At `debug` the agent also logs each pass (`pass: full` or `check`) and each request to its metrics port, and `fd` its own debug lines (`fd` also takes `trace`; the agent logs `trace` as `debug`). Set it back to `info` (or remove it) when done: `debug` is several lines a second on a busy node. Unset, `fd` takes `log_level` from its `fd.yaml` (`info`), which is the release's and not to be edited. `f-agent -v` is `--log-level debug` for one run by hand.

## The metrics

Every name starts with `f_`, but the agent's own `process_*` series, which have the names every Prometheus exporter gives them (`fd`'s are `f_fd_process_*`). A counter ends in `_total` and starts at zero when its process does (fd's when `fd` restarts, `f_agent_*` when the agent does), which `rate()` and `increase()` handle. A series whose source cannot be read at this scrape is absent rather than zero: `f_fd_up` is 0 and every `fd` series is missing while `fd` does not answer.

### fd

| metric | type | labels | meaning |
|---|---|---|---|
| `f_fd_up` | gauge | | 1 when `fd` answered this scrape, else 0 |
| `f_fd_info` | gauge | `version`, `git_sha` | always 1; which `fd` build runs |
| `f_fd_uptime_seconds` | gauge | | seconds since `fd` started |
| `f_fd_process_cpu_seconds_total` | counter | | CPU time `fd` has used, user and system (*since 0.15*) |
| `f_fd_process_resident_memory_bytes` | gauge | | `fd`'s resident memory (*since 0.15*) |
| `f_fd_process_virtual_memory_bytes` | gauge | | `fd`'s virtual memory (*since 0.15*) |
| `f_fd_process_start_time_seconds` | gauge | | Unix time `fd` started (*since 0.15*) |
| `f_fd_process_open_fds` | gauge | | file descriptors `fd` holds open (*since 0.15*) |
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
| `f_endpoints` | gauge | `zone` | interfaces f polices: pods' veths (`pods`), the node's uplink (`uplink`), the tunnel device (`overlay`) |
| `f_endpoint_spoofed_total` | counter | `reason` | frames a pod's source check dropped: `src4` / `src6` (an address the pod was not given), `arp` (an ARP for another address), `l2` (neither IP nor ARP) |
| `f_endpoint_delivery_total` | counter | `result` | direct deliveries to a local pod, with `deliver` on |
| `f_service_packets_total` | counter | `event` | the Services translation: `translated` to a backend, `selected` (a backend chosen for a new flow), `no_backend` (a frontend with none: refused), `reversed` (a reply translated back), `hairpin`, `error`, and `filtered` (refused by `loadBalancerSourceRanges` or `externalTrafficPolicy: Local`; only when some Service has either) |
| `f_socket_lb_total` | counter | `event` | the socket-level Services for the node's own sockets: `connect`, `sendmsg`, `selected`, `no_backend`, `reversed`, `other_netns` |
| `f_policy_counter_packets_total` | counter | `zone`, `counter` | each `count <name>` rule of the running policy; a tc block's zone reads `pods/tc_ingress` |
| `f_table_entries` | gauge | `table` | entries in each runtime table (`ipcache`, `services`, each selector, ...) as `fd` holds them |
| `f_table_capacity` | gauge | `table` | each table's size |

### f-agent

| metric | type | labels | meaning |
|---|---|---|---|
| `f_agent_info` | gauge | `node`, `routing`, `encryption`, `identities`, `version`, `git_sha` | always 1; which agent runs (`version` and `git_sha` *since 0.15*; `git_sha` is empty for an agent run from a source tree) and how it is configured |
| `f_agent_syncs_total` | counter | `result` (`ok`, `failed`) | reconciliation passes; a pass runs on every API event and at least every 5 s, where with nothing changed it is a check (`f_agent_checks_total`) |
| `f_agent_checks_total` | counter | | passes at rest: nothing the agent watches changed, so instead of translating the cluster it checked fd's endpoints, the node's devices, routes and CNI configuration; a full pass still runs every 5 minutes (`--full-resync`) |
| `f_agent_incremental_passes_total` | counter | | passes that translated only what changed and wrote the tables' deltas; with a cluster changing, most passes are these |
| `f_agent_full_passes_total` | counter | `reason` (`not_built`, `fqdn`, `firewall`, `node`, `families`, `services_max`, `resize`, `error`, `differs`, `off`) | passes that translated the whole cluster because the incremental translation gave way: not built yet (the first pass), any FQDNPolicy in the cluster, the FirewallPolicies in force changed, this node's Node changed, the address families changed, a Services table too small, a refused resize, an error, a difference found, or `--no-incremental`. The periodic full pass and the pass after a failure are not counted here |
| `f_agent_incremental_checks_total` | counter | `result` (`equal`, `differs`) | the incremental translation compared with a full one: at every full pass, and on one incremental pass in `--verify-incremental`. `differs` is a bug (logged at ERROR with what differed); the agent then translates whole until the engine is built again |
| `f_agent_last_sync_success_timestamp_seconds` | gauge | | Unix time of the last pass that applied the cluster's state to the node |
| `f_agent_last_sync_age_seconds` | gauge | | seconds since that pass, at this scrape; absent before the first |
| `f_agent_compiles_total` | counter | `result` (`ok`, `compile_failed`, `load_failed`) | policy compiles: only when the node's configuration, the cluster's address families or its Services' features change, never for pod churn or a NetworkPolicy |
| `f_agent_last_compile_seconds` | gauge | | how long the last compile and load took |
| `f_agent_table_entries_written_total` | counter | | table entries added or removed through `fd` |
| `f_agent_table_batches_total` | counter | `result` | table batches sent to `fd`; a `failed` one fails its pass, which is retried |
| `f_agent_endpoint_updates_total` | counter | `result` | endpoint attaches and relabels asked of `fd` |
| `f_agent_identities` | gauge | | distinct pod identities (label sets) in the cluster |
| `f_agent_pods` | gauge | `scope` (`cluster`, `node`) | pods with an address in the cluster; those attached on this node |
| `f_agent_network_policies` | gauge | | NetworkPolicies in the cluster |
| `f_agent_selectors` | gauge | | distinct selectors (pod, namespace, ipBlock) the NetworkPolicies name |
| `f_agent_policy_stale` | gauge | | 1 while this node does not enforce the cluster's NetworkPolicies as written (fwl or `fd` refused the translated policy, or `fd` refused its tables) and keeps enforcing what it had; 0 when it does. [kubernetes.md § When a policy cannot be enforced](kubernetes.md#when-a-policy-cannot-be-enforced) |
| `f_agent_policy_stale_policies` | gauge | | NetworkPolicies, FQDNPolicies and FirewallPolicies not in force as written while `f_agent_policy_stale` is 1: created or changed since the last pass in force, or deleted and still enforced |
| `f_agent_firewall_policies` | gauge | `state` | FirewallPolicies by state on this node, as `/status` says them (*since 0.19*: counted at each scrape against the bundle `fd` reports in the packet path and the table generation f-l7 holds, not as the agent's pass took them): `enforced` (as written, in the bundle `fd` runs, and with rules by name once f-l7 holds the ruleset and tables with them), `pending` (*since 0.19*: the node's policy, its tables or f-l7's ruleset with this version are being compiled, loaded or written, or a deleted one is still in force until the bundle without it is loaded), `previous` (refused by its checks or its own tests, or the node's policy with this version was refused by fwl or `fd`; the version that last passed, or the one the running bundle carries, is in force), `refused` (nothing of it in force; *since 0.19* also one whose rules by name f-l7 refused, the ruleset or the tables with them, saying why), `skipped` (in force but left out of this node's policy: uplink blocks on a node with no uplink zone), `partial` (*since 0.18*: in force but for its drops by name, on a node without Layer 7, or not for the hostNetwork pods its pods block selects on the node), `unknown` (*since 0.19*: `fd` runs another bundle than the one the agent loaded with it, as after an `fd` restart on its last-known-good). Every state is said, 0 when none is. Alert on anything but `enforced`; `pending` lasts a second or a few. [kubernetes.md § Checked before it is in force](kubernetes.md#checked-before-it-is-in-force) |
| `f_agent_fqdn_policies` | gauge | `state` | *since 0.19*: FQDNPolicies by state on this node, as `/status` says them, the same way: `enforced` (the bundle and tables `fd` runs carry its version, and f-l7 holds the table generation with its `tls` names), `pending` (being compiled, loaded or written, or a deleted one still in force), `previous` (the node's policy or tables with this version were refused; the version before is in force), `refused` (nothing of it in force, or f-l7 refused the ruleset or tables with its `tls` names), `unknown` (`fd` runs another bundle than the agent loaded). [kubernetes.md § Checked before it is in force](kubernetes.md#checked-before-it-is-in-force) |
| `f_agent_lb_pool_addresses` | gauge | `pool`, `state` | addresses of each LoadBalancerPool, `used` and `free`; served only by the node that allocates, so `max by (pool, state)` over the nodes is the cluster's. [loadbalancer.md](loadbalancer.md#fs-own-addresses-loadbalancerpool) |
| `f_agent_lb_allocator` | gauge | | 1 on the node that allocates LoadBalancer addresses (the holder of the Lease `f-lb/allocator`), 0 elsewhere; the sum over the nodes is 1 while a pool exists |
| `f_agent_lb_services_pending` | gauge | | LoadBalancer Services f allocates for that are without (all of) their addresses, on the node that allocates. Alert on it |
| `f_agent_lb_announced_addresses` | gauge | | LoadBalancer addresses this node answers ARP and neighbour solicitations for |
| `f_agent_lb_announcer_changes_total` | counter | `change` | addresses this node started to announce (`taken`) or stopped announcing (`released`): a failover is one of each, on two nodes |
| `f_agent_services` | gauge | | Services in the cluster |
| `f_agent_service_frontends` | gauge | `family` | Service frontends (an address and a port each) in `fd`'s tables |
| `f_agent_service_backends` | gauge | `family` | Service backends in `fd`'s tables |
| `f_agent_service_table_size` | gauge | `table` | each Services table's size (`max`) in the policy the agent planned: it grows with the cluster ([kubernetes.md](kubernetes.md#services), "How many") |
| `f_agent_service_table_wanted` | gauge | `table` | the entries each Services table would hold with every Service in it |
| `f_agent_services_unprogrammed` | gauge | | Services left out of this node's tables because a table at `services-max` cannot hold them; each also has a Warning Event `NotTranslated` |
| `f_agent_wireguard_peers` | gauge | | with `encryption: wireguard`, the other nodes this node's device has as peers; fewer than the other nodes means one has not published its key yet (the agent's log names it), and its pods are unreachable from this node's ([kubernetes.md](kubernetes.md#encryption-between-nodes)) |
| `f_agent_last_sync_seconds` | gauge | | how long the last pass took: translation and table writes, or a check at rest |
| `f_agent_scrape_errors_total` | counter | `what` | scrapes that could not read part of `fd`'s state (`status`, `endpoints`, `tables`, `counters`) |
| `process_cpu_seconds_total` | counter | | CPU time the agent has used, user and system (*since 0.15*; the agent's compiles are its spikes) |
| `process_resident_memory_bytes` | gauge | | the agent's resident memory (*since 0.15*) |
| `process_virtual_memory_bytes` | gauge | | the agent's virtual memory (*since 0.15*) |
| `process_start_time_seconds` | gauge | | Unix time the agent started (*since 0.15*); a change is a restart |
| `process_open_fds` | gauge | | file descriptors the agent holds open (*since 0.15*) |
| `process_max_fds` | gauge | | the most it may open (*since 0.15*) |

### Drop events

Present with `drop-events` on ([Seeing drops](#seeing-drops-why-was-this-dropped)).

| metric | type | labels | meaning |
|---|---|---|---|
| `f_policy_drops_total` | counter | `namespace`, `policy`, `direction`, `rule` | policy drops this agent read and attributed: `namespace` is the refused pod's: the source for `direction="egress"` (its egress policy refused), the destination for `"ingress"`; `policy` the NetworkPolicies isolating it in that direction, sorted and comma-separated, then for egress the FQDNPolicies as `FQDNPolicy <name>` (*since 0.14*), or `init` for a pod not yet labelled (*since 0.14*), or for `direction="firewall"` (*since 0.14*) the FirewallPolicy whose rule dropped it, the pod then being the one whose veth dropped it; `rule` the rule of the pods' zone that dropped it, `<hook>/<index>` (`tc_ingress/1` the sender's egress check, `tc_ingress/2` the destination's ingress check at the sender, and `/3` its IPv6 twin on a dual-stack cluster, `tc_egress/2` the receiver's own ingress check, `/3` on a dual-stack cluster). Recorded drops only: at the rate's limit, more are dropped than recorded |
| `f_drop_events_total` | counter | `result` (`recorded`, `suppressed`, `lost`) | the datapath's tally since the running policy was loaded: written to the ring, dropped past the rate without a record, and lost to a full ring. The three add up to every NetworkPolicy drop on the node; the tally restarts when a policy change is compiled |

### Flow records

Present with `flow-records` on ([Seeing flows](#seeing-flows-which-connections-pods-make)).

| metric | type | labels | meaning |
|---|---|---|---|
| `f_flows_total` | counter | `source_kind`, `source_namespace`, `destination_kind`, `destination_namespace`, `service`, `proto` | connections this agent read and named: each end's kind (`pod`, `node`, `external`) and namespace (a pod's, else empty), the Service the client addressed (`namespace/name`, empty for none) and the protocol. Recorded flows only: with `flow-sample` N about one in N, and past the rate none; `f_flow_records_total` has the whole count |
| `f_service_flows_total` | counter | `namespace`, `service` | recorded connections to each Service |
| `f_flow_records_total` | counter | `result` (`recorded`, `suppressed`, `lost`, `unsampled`) | the datapath's tally since the running policy was loaded: written to the ring, admitted past the rate without a record, lost to a full ring, left out by the sample. The four add up to every connection the node's pod veths admitted as new: a new-connection rate whatever the sample and the rate; the tally restarts when a policy change is compiled |
| `f_flow_export_total` | counter | `result` (`ok`, `failed`, `dropped`) | flows sent to the OTLP endpoint, refused or unanswered by it, and dropped from a full queue. Present only with `flow-otlp-endpoint` |

### Alerts worth having

The PrometheusRule in [`deploy/monitoring/f-rules.yaml`](../deploy/monitoring/f-rules.yaml) ([Dashboards and alerts](#dashboards-and-alerts)) has these; each links its runbook below.

| alert | fires when | for | severity |
|---|---|---|---|
| [`FAgentNotSyncing`](#fagentnotsyncing) | `f_agent_last_sync_age_seconds > 120`: a node's agent has not applied the cluster's state | 2m | critical |
| [`FDatapathDown`](#fdatapathdown) | `f_fd_up == 0`: `fd` does not answer | 2m | critical |
| [`FPolicyStale`](#fpolicystale) | `f_agent_policy_stale == 1`: the node keeps enforcing older NetworkPolicies | 5m | critical |
| [`FFirewallPolicyNotEnforced`](#ffirewallpolicynotenforced) | `f_agent_firewall_policies{state!="enforced"} > 0` | 5m | warning |
| [`FLoadBalancerPending`](#floadbalancerpending) | `f_agent_lb_services_pending > 0`: a LoadBalancer Service f allocates for has no address | 5m | warning |
| [`FPolicyCompileFailed`](#fpolicycompilefailed) | `increase(f_agent_compiles_total{result!="ok"}[10m]) > 0` | 1m | warning |
| [`FIncrementalTranslationDiffers`](#fincrementaltranslationdiffers) | `increase(f_agent_incremental_checks_total{result="differs"}[30m]) > 0`: a bug | 1m | warning |
| [`FServicesUnprogrammed`](#fservicesunprogrammed) | `f_agent_services_unprogrammed > 0` | 5m | critical |
| [`FServiceTableFilling`](#fservicetablefilling) | a Services table would be over 90% full | 15m | warning |
| [`FTableFilling`](#ftablefilling) | a runtime table is over 90% full | 15m | warning |
| [`FNatTableFilling`](#fnattablefilling) | the NAT table is over 90% full | 10m | warning |
| [`FNatRefused`](#fnatrefused) | `increase(f_nat_events_total{event="refused"}[5m]) > 0` | 5m | warning |
| [`FServiceWithoutBackend`](#fservicewithoutbackend) | pods connect to a Service with no ready backend | 10m | info |
| [`FEndpointSpoofing`](#fendpointspoofing) | `increase(f_endpoint_spoofed_total[5m]) > 0` | 1m | warning |
| [`FWireGuardPeerMissing`](#fwireguardpeermissing) | a node has fewer WireGuard peers than the others | 5m | critical |
| [`FNamespaceDrops`](#fnamespacedrops) | a namespace's pods are refused more than once a second (drop events on) | 15m | info |
| [`FConnectionStorm`](#fconnectionstorm) | more than 1000 new connections a second on a node (flow records on) | 5m | warning |
| [`FFlowExportFailing`](#fflowexportfailing) | `increase(f_flow_export_total{result!="ok"}[10m]) > 0` | 10m | warning |

## Alert runbooks

One per alert of [`deploy/monitoring/f-rules.yaml`](../deploy/monitoring/f-rules.yaml); each alert's `runbook_url` points here. `instance` is the node (its name with the chart's monitors, else its address). The first command is almost always `kubectl f status`, which names the node and what is wrong there.

### FAgentNotSyncing

The node's agent has not applied the cluster's state to the node for two minutes: new pods there stay on `init` isolation, NetworkPolicy, FQDNPolicy, FirewallPolicy and Service changes do not reach it. Existing pods keep the policy they had. Look: `kubectl f status`; `kubectl -n kube-system logs <f pod on the node> -c agent --tail 50` (an API it cannot reach, a refused table batch, a crash); `kubectl -n kube-system get pod -o wide -l app.kubernetes.io/name=f` for restarts. Fix the cause the log names; a pod that is stuck can be deleted, and its node keeps its datapath through the restart ([kubernetes.md § Operating](kubernetes.md#operating)).

### FDatapathDown

`fd` did not answer the agent's scrape. The kernel keeps running the last policy `fd` loaded, so traffic flows, but nothing changes: new pods wait in `ContainerCreating`, policy changes wait. Look: `kubectl -n kube-system logs <f pod> -c fd --previous` and `-c fd`; `kubectl describe pod` for the probe's failures. `fd` refuses to start on a node that still runs another CNI's programs and says which.

### FPolicyStale

The node could not put the cluster's NetworkPolicies in force as written: fwl refused the translated policy, `fd` refused to load it, or `fd` refused its tables. It keeps enforcing what it had, and isolation only shrinks meanwhile. Look: the Warning Events `NetworkPolicyStale` on the Node and `...NotEnforced` on each policy (`kubectl describe node <node>`, `kubectl describe networkpolicy -n <ns> <name>`), and the agent's ERROR line. [kubernetes.md § When a policy cannot be enforced](kubernetes.md#when-a-policy-cannot-be-enforced) says what each reason means. Reverting the policy that changed last ends it.

### FFirewallPolicyNotEnforced

A FirewallPolicy is not in force as written on the node: `previous` (its newest version failed its checks or its tests, or fwl or `fd` refused the node's policy with it; the last version that passed is in force), `refused` (nothing of it is, or f-l7 refused the ruleset or tables with its rules by name), `skipped` (it has uplink blocks and the node has no uplink zone), `partial` (its drops by name are not enforced on the node: no Layer 7 there, or they do not reach a hostNetwork pod it selects there, whose connections are the node's own; Event `FirewallPolicyPartlyEnforced`), `unknown` (`fd` runs another bundle than the agent loaded: it started again on its last-known-good), or `pending` for five minutes (a version that is in force once `fd` has loaded it and f-l7 holds its rules by name, a second or a few after it is applied, stays pending: the agent is stuck in the compile or the load, or f-l7 does not take the tables `fd` sends it; the agent's log, and `einheit-f show l7` in the `fd` container, say which). Look: `kubectl describe firewallpolicy <name>` (the `FirewallPolicyRefused` or `FirewallPolicyPartlyEnforced` Event names the node and the reason), `kubectl f status` (column FIREWALL), and `kubectl f policy test <file>` on the policy as applied. [kubernetes.md § When a FirewallPolicy is refused](kubernetes.md#when-a-firewallpolicy-is-refused).

### FLoadBalancerPending

A LoadBalancer Service that f allocates for (class `f.einheit.dev/lb`, or no class with a `default: true` pool) is without an address, or without one of its two. The series comes from the one node that allocates. Look: `kubectl describe svc` (the Event `NoAddressAvailable`, `AddressNotInPool` or `AddressInUse` says why), `kubectl get loadbalancerpools` (FREE, and `-o wide` for a pool's own problem), and `kubectl f status`. Usually a pool is full: add addresses to it. [loadbalancer.md § Which Services](loadbalancer.md#which-services).

### FPolicyCompileFailed

A compile or load of the node's policy failed in the last ten minutes (`result` says which). The node keeps the previous policy; if it lasts, [FPolicyStale](#fpolicystale) follows. Look: the agent's log around the failure (the compiler's or `fd`'s message). A compile happens only when the node's settings, the address families or the Services' features change, so the last such change is the likely cause.

### FIncrementalTranslationDiffers

The agent's incremental translation of a change disagreed with a full translation of the cluster. The agent has already corrected itself (it translates whole until the engine is rebuilt), so nothing is wrong on the node now, but it is a bug in f. Report it with the agent's ERROR line, which says what differed.

### FServicesUnprogrammed

A Services table on the node is at `services-max` and the newest Services are not translated there: connections to them fail. Each has a Warning Event `NotTranslated`. Fix: raise `services-max` in `f-cni-config` (with the chart, `--set-string config.services-max=<n>`) and let the agents restart, or remove Services. [kubernetes.md § Services](kubernetes.md#services).

### FServiceTableFilling

The Services tables would be over 90% full with every Service in them: the warning before [FServicesUnprogrammed](#fservicesunprogrammed). Raise `services-max` before the cluster grows into it.

### FTableFilling

One of `fd`'s runtime tables (`table` names it: the pods' identities, a policy table, a FirewallPolicy's own) is over 90% full. A full table refuses writes, and the node's policy goes stale. Look: `kubectl -n kube-system exec <f pod> -c fd -- einheit-f show tables`. A FirewallPolicy's table is sized by the policy; the agent's own grow with the cluster.

### FNatTableFilling

The masquerade's translation table is over 90% full on the node. When it is full, new connections out of the cluster are refused (`f_nat_events_total{event="table_full"}`). Look for a pod opening connections out of the cluster at a high rate (`kubectl f flows`, with flow records on), or connections that never close.

### FNatRefused

The masquerade dropped packets rather than misdeliver them: the table was full, or no port was free for a destination. Look: `f_nat_events_total` by event on the dashboard, and [FNatTableFilling](#fnattablefilling).

### FServiceWithoutBackend

Pods on the node connect to a Service with no ready backend; each such connection is refused with an ICMP unreachable. Usually the application's problem, not f's: `kubectl get endpointslices -A` for a Service with no ready endpoints, or a client configured for a Service that is gone.

### FEndpointSpoofing

A pod sent frames from an address it was not given (`src4`, `src6`), ARP for another address (`arp`), or neither IP nor ARP (`l2`), and its veth's source check dropped them. Find the pod: `kubectl -n kube-system exec <f pod> -c fd -- einheit-f show endpoints` and the per-endpoint counters. A pod running its own network stack (a VPN, a bridge) can trip it legitimately; anything else is worth a look.

### FWireGuardPeerMissing

With `encryption: wireguard`, the node has fewer peers than the other nodes do: some node has not published its key, or this node has not picked it up. Pods on the two cannot reach each other. Look: `kubectl f status` (column WIREGUARD), the agent's log (it names the node without a key), and `kubectl get node <node> -o jsonpath='{.metadata.annotations}'` for `f.einheit.dev/wireguard-public-key`. [kubernetes.md § Encryption between nodes](kubernetes.md#encryption-between-nodes).

### FNamespaceDrops

NetworkPolicy (or a FirewallPolicy) refuses more than one packet a second of a namespace's pods, for 15 minutes. Often intended; sometimes a policy that forgot DNS or a new client. Look: `kubectl f drops --in <namespace>` names both ends and the policies ([Seeing drops](#seeing-drops-why-was-this-dropped)).

### FConnectionStorm

Pods on the node open more than 1000 new connections a second: a scan, a retry loop, or a client without connection reuse. Look: `kubectl f flows --node <node>` with flow records on ([Seeing flows](#seeing-flows-which-connections-pods-make)).

### FFlowExportFailing

Flow records do not reach the OTLP collector at `flow-otlp-endpoint` (`result`: `failed` the collector refused or did not answer, `dropped` the queue was full). Check the collector is up and reachable from the node's own network (the agent runs on the host network, without cluster DNS).

## On an appliance

*Since 0.17.* On a box f owns (the `appliance` profile) or a host firewall (`host`), `f-metrics` serves the box's numbers to Prometheus. It is a small unit of its own (`f-metrics.service`) built from f-agent's package: the same renderer, and the same metric names where a number means the same thing, so a panel over `f_conntrack_entries` reads a node and a box alike. On a Kubernetes node the `metrics` feature is off and f-agent is the exporter (above).

Every scrape asks afresh: `fd` over its control socket, f-confd's `observe` verb, the kernel's interface counters, dnsmasq's statistics (a DNS CHAOS query to the loopback), chronyd's tracking (its command port on the loopback, which answers monitoring requests and nothing that changes the clock) and `/proc`. A part that cannot be read is absent from that scrape, never zero, and counted in `f_metrics_scrape_errors_total`.

### Turning it on

```
einheit-f set metrics enabled on
einheit-f set metrics password prometheus      # asked for, twice
einheit-f set metrics auth on
einheit-f show metrics
```

or Settings › Monitoring in the console. `metrics:` is part of `system.yaml`, so a change goes through the candidate, the review and the confirm window like any other; the account is the exception and counts at once. The settings are `enabled` (off until turned on), `port` (9890, the port f-agent serves on a node; every port from 9100 to 9299 is allocated to some exporter in Prometheus' list, and node_exporter's 9100 among them), `tls` (on: HTTPS with the console's certificate), `auth` (HTTP basic auth against the one account `set metrics password` makes; the client hashes the password with PBKDF2 and f-confd stores only the hash, `0600 root`) and `bind`.

**Where it listens** is decided as the console's address is, by the policy: the address of the first zone whose `@xdp` block admits TCP to the port and that no zone leaves through, never the uplink, and loopback when no zone admits it. Nothing opens the port for you: add it to the management zone's admission (`allow if pkt.proto == tcp and pkt.dst_port in [22, 443, 9890]`), and `show metrics` says where it listens and why. `bind <address>` names one instead, as `--bind` does for the console; `bind management` goes back to the policy's choice. The unit looks again every ten seconds and starts over on the new address when the answer changes.

**Who may scrape.** With `auth on` every request without the account is refused with 401. Without it the endpoint is read-only and says how the box is built: its zones, ports and table names. The process runs as a user of its own with the control group (`DynamicUser=`, `SupplementaryGroups=f-control`); the certificate, its key and the account file are handed over by systemd (`LoadCredential=`), so the user may read none of them itself. No secret is ever a label.

**A scrape configuration** for the box is in `show metrics` and on the Monitoring page, with the box's address filled in:

```yaml
scrape_configs:
  - job_name: f
    scheme: https
    tls_config:
      ca_file: /etc/prometheus/f-console.crt
    basic_auth:
      username: prometheus
      password_file: /etc/prometheus/f-metrics.password
    static_configs:
      - targets: ['192.168.0.1:9890']
```

`f-console.crt` is the console's certificate (Settings › Console certificate, or `/etc/f/tls/console.crt` on the box). `f-metrics --once` prints one scrape on the box.

### Dashboard and alerts

[`deploy/monitoring/f-appliance-dashboard.json`](../deploy/monitoring/f-appliance-dashboard.json) is a Grafana dashboard (uid `f-appliance`) over one box or several: health at a glance (fd and f-confd answering, ports down, changes waiting to be confirmed, the clock, updates), throughput by port and verdicts by zone, errors and the drop-event tally, conntrack by kind and the tables' use, DHCP, DNS and the clock, changes, memory and CPU, and names (*since 0.18*: f-l7 deciding or not, decisions by name, connections waiting for their name, the park's and the tc companion's drops and resets, allowed names recorded and runtime table updates). [`deploy/monitoring/f-appliance-rules.yaml`](../deploy/monitoring/f-appliance-rules.yaml) is a Prometheus rule file (`rule_files:`) with the recording rules `instance:f_box_conntrack_use:ratio`, `instance:f_box_nat_use:ratio`, `instance:f_box_table_use:ratio`, `zone:f_dhcp_pool_use:ratio`, `zone:f_zone_dropped:rate5m` and the alerts below. `deploy/tests/test_monitoring_appliance.py` holds both to f-metrics' catalogue and, with `promtool`, checks the rules, parses every query and unit tests three alerts.

### The appliance's metrics

The names it shares with f-agent mean what the tables above say: `f_fd_up`, `f_fd_info`, `f_fd_uptime_seconds`, `f_fd_process_cpu_seconds_total`, `f_fd_process_resident_memory_bytes`, `f_fd_process_virtual_memory_bytes`, `f_fd_process_start_time_seconds`, `f_fd_process_open_fds`, `f_reloads_total`, `f_reload_compiles_total`, `f_reload_last_load_seconds`, `f_reload_last_compile_seconds`, `f_reload_last_success_timestamp_seconds`, `f_conntrack_entries`, `f_conntrack_evicted_total`, `f_nat_entries`, `f_nat_capacity`, `f_nat_events_total`, `f_nat_reclaimed_total`, `f_endpoints`, `f_policy_counter_packets_total`, `f_table_entries`, `f_table_capacity` and `f_drop_events_total` (on a box, the tally of every zone with `drop_events = on`). The standard `process_cpu_seconds_total`, `process_resident_memory_bytes`, `process_virtual_memory_bytes`, `process_start_time_seconds`, `process_open_fds` and `process_max_fds` are f-metrics' own. The rest is the appliance's:

| metric | type | labels | meaning |
|---|---|---|---|
| `f_build_info` | gauge | `component` (`fd`, `package`, `f-metrics`), `version`, `git_sha` | always 1; which build of each part runs |
| `f_interface_up` | gauge | `interface`, `zone` | 1 when a port of a zone is operationally up |
| `f_interface_speed_bytes` | gauge | `interface`, `zone` | link speed, bytes a second; absent where the driver says none |
| `f_interface_bytes_total` | counter | `interface`, `zone`, `direction` (`rx`, `tx`) | bytes the kernel counted |
| `f_interface_packets_total` | counter | `interface`, `zone`, `direction` | packets |
| `f_interface_errors_total` | counter | `interface`, `zone`, `direction` | receive and transmit errors |
| `f_interface_drops_total` | counter | `interface`, `zone`, `direction` | what the kernel dropped on the port (no buffer, the queue); the policy's drops are `f_zone_packets_total` |
| `f_zone_counting` | gauge | `zone` | 1 for a zone with `stats = on`, whose verdicts are counted; 0 otherwise, and its `f_zone_*` series are then absent, not zero |
| `f_zone_packets_total` | counter | `zone`, `verdict` (`allowed`, `dropped`) | what the zone's program decided; a reject is counted as the drop it is (the counters do not tell the two apart) |
| `f_zone_bytes_total` | counter | `zone`, `verdict` | the bytes of those packets |
| `f_l7_state` | gauge | `state` (`off`, `idle`, `up`, `waiting`, `stale`) | always 1; what f-l7 is, as `show l7` says it: off, on with no zone holding connections, deciding, never heard from, or gone (the fail mode decides) |
| `f_l7_up` | gauge | | 1 when the policy holds connections for f-l7 and its heartbeat is under a second old |
| `f_l7_heartbeat_age_seconds` | gauge | | how old f-l7's heartbeat is; absent before the first |
| `f_l7_decisions_total` | counter | `verdict` (`allowed`, `denied`) | connections f-l7 decided by name; absent until f-l7 reports |
| `f_l7_pending_flows` | gauge | | connections waiting for their name |
| `f_l7_pending_cap` | gauge | `cap` (`per_source`, `global`) | the most pending connections f-l7 takes from one client, and in all |
| `f_l7_guarded_flows` | gauge | | allowed connections whose first bytes f-l7 keeps for a resend |
| `f_l7_resets_total` | counter | `reason` (`rule`, `per_source_cap`, `global_cap`, `no_rules`) | connections f-l7 refused with resets |
| `f_l7_allowed_names_total` | counter | `result` (`recorded`, `suppressed`) | names of allowed connections in a zone with `l7_names = all`: kept as flow records, and left out past f-l7's rate (100 a second a zone) |
| `f_l7_table_updates_total` | counter | `result` (`taken`, `refused`) | runtime writes to tables f-l7 reads that fwd told it of |
| `f_l7_terminated_total` | counter | `result` (`proxied`, `onward`, `denied`, `at_deadline`, `capped`, `unverified`, `connect_failed`, `onward_refused`) | connections f-l7 terminated for `proxy to`, by what became of them: handed to the proxy, connected onward (an allow), reset by a rule, reset at the hello deadline or by a cap, refused as no terminated flow of the datapath's, a far leg that could not be connected, or (a Kubernetes node's pods) an onward leg fwd refused because the node would not have given its destination the node's address, by the masquerade's ranges or because its route would not leave by the masquerading uplink (`onward_refused_route` in `show l7`'s `terminated` counts the latter apart) |
| `f_l7_terminated_open` | gauge | | terminated connections f-l7 holds now |
| `f_l7_counter_total` | counter | `counter` | every one of f-l7's own counters, as `show l7`'s raw counters (`allowed`, `denied`, `deadline`, `guard_resends`, `rsts`, ...); its levels are the gauges above |
| `f_l7_datapath_total` | counter | `counter` | the park's and the tc companion's tally (`fwl_l7_stats`): `syn`, `copy`, `ring_full`, `deny_drop`, `unavailable_drop`, `tc_strip`, `tc_rst_server`, `tc_rst_client`, `tc_fail`, ...; restarts with the policy |
| `f_conntrack_capacity` | gauge | `family` | the table's size |
| `f_conntrack_pressure_ratio` | gauge | | what fd's sweep scales every idle timeout by: 1 below 60% full, less above |
| `f_conntrack_kind_entries` | gauge | `kind` | flows at fd's last sweep by kind: `tcp_established`, `tcp_opening`, `tcp_closing`, `tcp_closed`, `udp`, `udp_stream`, `icmp`, `other`; absent before the first sweep |
| `f_dhcp_pool_addresses` | gauge | `zone` | addresses in the zone's pools |
| `f_dhcp_leases` | gauge | `zone` | leases held now; `other` for an address in no pool |
| `f_dhcp_lease_events_total` | counter | `kind` (`new`, `renewed`, `released`, `expired`) | changes seen in the lease file between scrapes, from zero when f-metrics starts |
| `f_dns_up` | gauge | | 1 when dnsmasq answered its statistics query; absent on a box that forwards no DNS |
| `f_dns_cache_size` | gauge | | dnsmasq's cache size |
| `f_dns_cache_insertions_total` | counter | | names put in the cache |
| `f_dns_cache_evictions_total` | counter | | names evicted from a full cache before they expired |
| `f_dns_queries_total` | counter | `answered` (`cache`, `forwarded`) | queries answered from the cache or the box's own names, and asked upstream |
| `f_ntp_synchronized` | gauge | | 1 when the kernel's clock is synchronised |
| `f_ntp_offset_seconds` | gauge | | the clock's offset from the reference, as chronyd says (positive: fast) |
| `f_ntp_stratum` | gauge | | chronyd's stratum |
| `f_ntp_max_error_seconds` | gauge | | the kernel's estimate of the clock's maximum error |
| `f_confd_up` | gauge | | 1 when f-confd answered; the `f_system_*`, `f_update_*` and `f_dhcp_pool_*` series are absent when it did not |
| `f_confirm_window_open` | gauge | `plane` (`policy`, `system`) | 1 while a change waits to be confirmed |
| `f_confirm_window_remaining_seconds` | gauge | `plane` | seconds until it reverts |
| `f_system_commits` | gauge | | changes of the system configuration in f-confd's history (the policy's are `f_reloads_total`) |
| `f_update_available` | gauge | | 1 when the channel has a newer release |
| `f_update_last_check_timestamp_seconds` | gauge | | when the box last asked its channel; 0 for never |
| `f_update_last_check_ok` | gauge | | 1 when that check reached it |
| `f_update_phase` | gauge | `phase` | always 1; what f-update is doing |
| `f_log_disk_bytes` | gauge | `category` (`journal`, `history`, `changes`, `leases`, `updates`, `snapshots`, `syslog`, `f-logs`) | what the box's logs and records take ([Disk](#disk-retention-and-rotation)) |
| `f_log_disk_limit_bytes` | gauge | `category` | the limit `logging.retention` holds it to; absent where it keeps a number of entries of its own |
| `f_log_disk_tight` | gauge | | 1 when a category is past nine tenths of its limit or the disk has less free than the journal leaves |
| `f_process_cpu_seconds_total` | counter | `process` (`f-confd`, `einheit-f-ui`, `dnsmasq`, `chronyd`, `rsyslogd`) | CPU time of each of the box's other processes |
| `f_process_resident_memory_bytes` | gauge | `process` | their resident memory |
| `f_process_start_time_seconds` | gauge | `process` | when each started; a change is a restart |
| `f_metrics_scrape_errors_total` | counter | `what` (`fd`, `confd`, `interfaces`, `dns`, `ntp`, `leases`) | scrapes that could not read a part |

Backups and the configuration's history (*since 0.17*, from f-backup's and f-history's own status, asked through f-confd at most once a minute):

| metric | type | labels | meaning |
|---|---|---|---|
| `f_backups` | gauge | | backups the box keeps (`/var/lib/f/backups`) |
| `f_backup_bytes` | gauge | | what they take |
| `f_backup_last_timestamp_seconds` | gauge | | when the newest was taken; 0 for none |
| `f_backup_last_run_ok` | gauge | `trigger` (`schedule`, `change`) | 1 when that trigger's last run of `f-backup@` succeeded, by systemd's Result |
| `f_history_commits` | gauge | | commits in the configuration's git history |
| `f_history_behind` | gauge | | 1 while a remote is set and the newest commit is not pushed |
| `f_history_last_push_timestamp_seconds` | gauge | | when a push last reached the remote; 0 for none |
| `f_history_last_push_ok` | gauge | | whether the last push worked; absent before the first |

### Log shipping

*Since 0.17.* Each collector of `logging.remote` (`einheit-f set log remote`, Network › Logging) chooses how and what:

```
einheit-f set log remote logs.example.net port 6514 protocol tls \
    ca /root/logs-ca.pem format json streams system,drops,audit rate 200
```

**Transports.** `udp` (514; every collector takes it, lines lost on the way are lost silently), `tcp`, and `tls`: TCP to a collector that must prove itself with a certificate chaining to the CA given for it, and to no other (the system's store is not trusted for it), carrying the name `server_name` (or `host`). The CA is handed to f-confd, which checks that it is one certificate and keeps it in `/etc/f/logging/`.

**Formats.** `legacy` (rsyslog's traditional forward format, what the box sent before 0.17), `rfc5424`, or `json`: one object a line with `time`, `host`, `ident`, `severity`, `facility` and `message`.

**Streams.** None named is everything the box logs, the kernel's lines included. Otherwise any of:

| stream | what | by identifier |
|---|---|---|
| `system` | the journal of f's own services: fd, f-confd, f-update, dnsmasq, chrony, the console, f-metrics, f-events, firstboot, f-backup, f-history, f-ssh-sync, f-terminal, sshd, rsyslog | their `SyslogIdentifier` |
| `drops` | each drop event the policy records (`drop_events = on`), one line: zone, port, protocol, addresses and ports, TCP flags, the rule and its line | `f-drops`, written by f-events |
| `flows` | each flow record fd keeps (where the policy records flows) | `f-flows`, by f-events |
| `leases` | each lease taken, renewed, released or run out | `f-leases`, by f-events |
| `changes` | each change made in the console (`ui change: ...`), and each confirmed change as the configuration's history commits it | the console's, `f-history` |
| `updates` | the box's update runs and its backups | `f-update`, `f-backup` |
| `audit` | who did what: every command f-confd ran for a client (`audit user=...`) and every change in the console | f-confd's, the console's |

Drops, flows and leases are records, not log lines: `f-events` (`f-events.service`, started only when a collector asks for one of them) asks fd for them once a second and writes each as one syslog line.

**Rates.** Two limits keep a flood (a scan's drops) from filling the journal and the link. f-events writes at most `rate` lines a second a stream (twice that at once) and says every ten seconds how many it left out. And each collector has an rsyslog queue of its own, in memory, that sends it at most `rate` lines a second (500 by default); a collector that stops answering blocks nothing, and past 9,000 queued lines those of notice and below are dropped.

**Proof.** `tests/system/test_log_shipping.py` runs the drop-in `f-sysconf render rsyslog` makes in one container and a collector in another (Debian's rsyslog and rsyslog-gnutls) and finds each line where it belongs: UDP `system` without a stranger's line, TCP JSON `drops` and nothing else, a flood of 2,000 drops at 50 a second arriving at that pace, TLS RFC 5424 with the pinned CA and name, and nothing at all for a collector pinned to another CA. A Loki push is not built: Loki reads syslog through promtail's or Alloy's syslog receiver, which takes the `rfc5424` format over `tcp` or `tls` as it is.

### Disk: retention and rotation

*Since 0.17.* Every file f writes that grows is held, and Settings › Monitoring shows what each takes and its limit; `show status` says when one is past nine tenths of its limit or the disk has less free than the journal leaves.

| what | written by | held by | default |
|---|---|---|---|
| the journal (`/var/log/journal`) | every unit | journald's caps, written by f-confd from `logging.retention` (`/etc/systemd/journald.conf.d/10-f.conf`: SystemMaxUse, SystemMaxFileSize a tenth of it, SystemKeepFree, MaxRetentionSec, Compress, which is zstd) | 200 MiB, 90 days, 512 MiB left free |
| the console's history (`/var/lib/f/ui/history`) | the console | its budget of fixed-size files ([dashboard.md](dashboard.md#history-and-its-limits)) | 64 MiB |
| the console's change log (`/var/lib/f/ui/changes.jsonl`) | the console | rotated by the console at a size into gzip generations, read across them | 4 MiB, 5 kept |
| lease events (`/var/lib/f/ui/leases/events.jsonl`) | the console | its own: 30 days and 20,000 events, the file rewritten past a tenth more | |
| f-update's state and history (`/var/lib/f/update`) | f-update | its own: 200 entries | |
| configuration snapshots (`/var/lib/f/confd/snapshots`) | f-confd | removed after every apply and at f-confd's start when neither the commit history nor an open confirm window names them, beyond the newest | 100 kept |
| rsyslog's local files (`/var/log/syslog`, ...) | rsyslog | not written while a collector is configured: the drop-in ends with `stop` after forwarding, so the box does not keep every line twice; the journal still holds all of it locally, under its caps; otherwise rsyslog's own logrotate rules | |
| `/var/log/f` | fd's to write; on a box only what is run by hand writes there | logrotate, `/etc/logrotate.d/f`: 10 MiB, 5 kept, 90 days, gzip, copytruncate | |

Drop events and flow records stay in fd's memory; the drops stream puts them in the journal, rate-limited. The image's disk is 6 GiB, so the defaults hold the logs to about 300 MiB.

```
einheit-f set log retention journal 400 days 30 files 8 keep 10 history 128 snapshots 50
```

The bounds: journal 32 to 8192 MiB, 1 to 3650 days, a change log of 1 to 256 MiB with 1 to 50 kept, a history of 0 (memory only) to 4096 MiB, 10 to 100,000 snapshots. A limit is part of `system.yaml` and goes through the candidate and the confirm window; journald is restarted with new caps, the console reads its change log's at every entry and its history's at its next start.

### Filtering by name

Where the policy decides connections by name (`tls.sni`, `http.host`; [filter-by-name](howto/filter-by-name.md)), f-l7 reads each held connection's name and `fwd` says what it is doing. Every number below is in `einheit-f show l7`, in the console's Policy, Names, in `fctl l7` and under `l7` in `fctl status`, all from one answer (`kGetL7`, `src/l7_status.cc`). *Since 0.18* f-metrics exports them too: the `f_l7_*` families of [the appliance's metrics](#the-appliances-metrics), and the appliance dashboard's Names row.

| what | where it comes from | what it says |
|---|---|---|
| state: `off`, `on` (`idle`: nothing held), `up`, `waiting`, `stale` | fd.yaml `l7.enabled`, the running bundle, the heartbeat in `fwl_l7_cfg` | `up` is the only state in which held connections are decided; `waiting` (never a heartbeat) and `stale` (older than a second) mean each zone's `l7_unavailable` decides |
| heartbeat age | `fwl_l7_cfg` slot 0, against the clock the datapath uses | f-l7 writes it every 100 ms while every worker turns |
| what each zone holds | the running bundle's `l7.json` | the ports in `fwl compile`'s words (`tcp/443`), the fail mode, whether names of allowed connections are kept |
| decisions a second; allowed, denied | f-l7's report, once a second | a rate from the last two reports |
| waiting for a name, against the caps | f-l7's report | connections pending now; at most 64 a client and 8,192 in all, reset at once past either |
| guarded; stall releases; late re-injections; resends | f-l7's report | the guard's bytes kept until the server acknowledges them; a prefix sent on after 30 ms without growing; segments of a decided connection that came after it was let go; copies answered with the decided or released bytes |
| resets by reason | f-l7's report | by a rule, the per-client cap, the global cap, a zone the ruleset lacks |
| dropped by reason | `fwl_l7_stats`, summed over the CPUs | fragment, orphan (no entry, or behind a rewrite one the segment made itself), copy cap, guard cap, ring full, a denied connection's later segments, fail closed, Fast Open data, conntrack full, malformed, a segment the tc companion could not answer, a new connection's SYN that met its entry out of the map for a verdict (`syn_raced`; the client sends it again) |
| reset while f-l7 was gone; Fast Open data stripped | `fwl_l7_stats`, the tc companion's slots | a held connection meeting a stale heartbeat in a `closed` zone, reset at both ends by the companion (or the client alone, by `XDP_TX`, where the driver keeps no XDP metadata); a Fast Open SYN whose data the companion took off |
| let through uninspected | `fwl_l7_stats` | connections a `bypass` zone let through while f-l7 was gone |
| allowed names recorded, left out by the rate | f-l7's report | in a zone with `l7_names = all`, names of allowed connections kept as flow records, and those past f-l7's rate (100 a second a zone, `f-l7 --names-per-s`) counted instead |
| tables written at runtime | f-l7's report | updates `fwd` sent after a `table add`, `del`, `replace`, `reload` or `batch` to a table the rules by name read, taken and refused |
| across reloads (`reloads`) | f-l7's report | rulesets `fwd` offered ahead of a reload's programs and those refused, the rulesets kept beside the one in force, connections decided by a ruleset other than the one in force (a reload's old programs' after the handoff, its new ones' before), and those that waited for theirs or were refused when it never came ([FWL_V04_SPEC.md § Reloads](FWL_V04_SPEC.md#reloads-a-copy-is-decided-by-its-own-ruleset)); allowed connections a reload left at a place that forwards another way, written with a place that forwards the way they were allowed (`moved_with_their_rule`), and those failed closed because no rule forwards that way any more (`closed_rule_gone`) or no ruleset f-l7 holds names their place (`closed_unknown`) ([§ A decided flow across a reload](FWL_V04_SPEC.md#a-decided-flow-across-a-reload)) |
| to the box itself | `fwl_l7_stats` (`local`), `to_the_box` in the answer | segments a rule by name would have held that were for one of the box's own addresses (its console, SSH): never held, never decided by name ([FWL_V04_SPEC.md § Layer 7](FWL_V04_SPEC.md#what-the-datapath-does-with-a-held-connection)) |

Policy, Names also asks what would decide a connection that has not been made (*What decides a connection*: from, to, the name the client would send), as `einheit-f show verdict` does on the CLI: the loaded policy's interpreter, the tables and the DNS answers as `fwd` holds them, the zone found by the route to the source when none is named, and whether the connection is held, terminated and handed to a proxy, allowed or denied, by which rule.

`einheit-f show l7 flows [--name <pattern>]` (Policy, Names, Connections) lists the conntrack entries f-l7 holds or decided: pending, allowed, denied or bypassed, the rule, and the name where it is kept. In a zone with `l7_names = all` each allowed name is also a flow record: `fwd`'s `flows` (control opcode 30) gives it with hook `l7`, the rule f-l7 decided by, the client's addresses and ports as it sent them, and `name`; f-events writes it as an `f-flows` line (`flow zone=lan proto=tcp src=... name=www.example.com rule="..."`) where the `flows` stream is on, so `show log`, the console's Logs and a collector see it. `show drops` names the name of every connection f-l7 refused, and the console's Drops explains one as decided on the connection's first bytes. f-l7 logs to the journal (`journalctl -u f-l7`): the handoffs it takes, and why it refused one.

A connection to a held port that stalls is the thing to look at first: `show l7` saying anything but `up` means the fail mode is deciding, and `systemctl status f-l7` says why f-l7 is not.

### Appliance alert runbooks

One per alert of `f-appliance-rules.yaml`. `instance` is the box as Prometheus scrapes it. The first look is almost always `einheit-f show status` on the box, or the console's Overview.

#### FBoxDatapathDown

`fd` has not answered for two minutes. With `on_stop: detach` (the default) a stopped fd has taken the firewall off the ports and forwarding is off: the box fails closed. Look: `systemctl status fd`, `journalctl -u fd -n 50`, the console's Logs page filtered to fd. A refused bundle at start is named there; `einheit-f show status` says which bundle runs.

#### FBoxConfdDown

f-confd has not answered for five minutes: no system change can be applied, and an open confirm window cannot be confirmed (it reverts at its deadline when f-confd is back). Look: `systemctl status f-confd`, `journalctl -u f-confd -n 50`.

#### FBoxPortDown

A port that belongs to a zone has been down for five minutes: a cable, the switch port, or `set link <port> down`. Look: `einheit-f show interfaces`, Network › Interfaces.

#### FBoxPortErrors

A port counts more than one error a second, receiving or sending: a cable, a duplex mismatch, a failing card. Look: `ethtool -S <port>` on the box, the switch's counters for the port.

#### FBoxConntrackPressure

The conntrack table has been over 60% full for ten minutes, so fd's sweep gives idle flows up early (`f_conntrack_pressure_ratio` is the scale). Look: `einheit-f show conntrack` for what holds it (`f_conntrack_kind_entries` by kind); shorter timeouts for the kind that fills it (`set conntrack <kind> <seconds>`), or a scan to block.

#### FBoxConntrackFilling

The table is over 90% full: new flows are about to be refused. As FBoxConntrackPressure, and sooner.

#### FBoxNatFilling

The NAT table is over 90% full for ten minutes: new translated flows will be refused (`f_nat_events_total{event="table_full"}`). Look: `einheit-f show nat`; many short flows from one host are the usual cause.

#### FBoxTableFilling

A runtime table is over 90% full: entries past its size are refused. Look: `einheit-f show tables`; raise its `max` in the policy or remove what is stale.

#### FBoxDhcpPoolFilling

A zone's DHCP pools are over 90% leased for a quarter of an hour: new devices will get no address. Look: Traffic › Leases; a longer pool or shorter leases in Network › DHCP.

#### FBoxDnsDown

dnsmasq does not answer its statistics query on the loopback for five minutes, on a box that forwards DNS: names are not resolved for the zones it serves. Look: `systemctl status f-dnsmasq`, the Logs page filtered to dnsmasq.

#### FBoxClockUnsynchronised

The kernel's clock has not been synchronised for half an hour: timestamps of logs, leases and changes drift, and TLS may refuse certificates. Look: `einheit-f show time`, Network › NTP; whether the upstreams are reachable from the uplink.

#### FBoxChangeRevertsSoon

A change waits to be confirmed and reverts in under two minutes (`plane` says whether a policy or a system change). If it is good, confirm it (`einheit-f confirm`, or the banner in the console); if not, let it revert.

#### FBoxReloadFailed

`fd` refused a policy in the last ten minutes: the box enforces the one it had. Look: Policy › Changes, `journalctl -u fd -n 50` for the compiler's or the verifier's words.

#### FBoxLogsNearLimit

A category of the box's logs has been past nine tenths of its limit for half an hour, or the disk has less free than the journal leaves (`f_log_disk_bytes`, Settings › Monitoring, `show status`). The oldest lines go first, so nothing stops; what is lost is history. Raise the limit (`set log retention`) or copy the logs off the box (Log shipping) and keep less on it.

#### FBoxBackupFailed

The last run of `f-backup@schedule` or `f-backup@change` (`trigger`) failed: the box has no backup of a change it was meant to keep. Look: Settings › Backup, `journalctl -u 'f-backup@*'` (or the Logs page, unit f-backup); a full disk is the usual cause.

#### FBoxBackupStale

The newest backup is more than eight days old although the box keeps backups: the schedule is off, or every run since has been skipped or failed. Look: Settings › Backup for the schedule, `einheit-f show backups`.

#### FBoxHistoryPushFailing

The configuration's history has not reached its remote for an hour (`f_history_last_push_ok` 0): the remote refuses the box's key, or cannot be reached. Look: Settings › History for the error and the box's public key; `journalctl -u f-history-push`.

#### FBoxUpdateAvailable

A newer release has been available on the box's channel for a day. Settings › Updates, or `einheit-f show update`.

#### FBoxNamesNotDecided

The policy holds connections for f-l7 (rules by `tls.sni` or `http.host`) and f-l7 has not written its heartbeat for two minutes (`f_l7_state` is `stale`, or `waiting`: it never connected). Every connection a zone holds meets its fail mode: with `l7_unavailable = closed`, the default, both ends are reset and nothing by name gets through; with `bypass`, it passes uninspected. Look: `einheit-f show l7`, `systemctl status f-l7`, `journalctl -u f-l7 -n 50` (a seccomp kill says `SIGSYS`; a refused handoff names what was missing).

#### FBoxUpdateCheckFailing

The box has not reached its update channel for a day: no update or security fix is offered. Look: `einheit-f show update` for the error; the uplink's DNS and route to the repository.
