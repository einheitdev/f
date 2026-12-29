# kubectl f reference

<!-- GENERATED from kubectl-f's argparse parser. Do not edit: change the help in kubectl-f/kubectl_f/cli.py and run `F_UPDATE_KUBECTL_F_REFERENCE=1 python3 -m pytest kubectl-f/tests/test_reference.py`. That test fails while this file differs. -->

`kubectl f` is f as the cluster's CNI from the workstation: install it, see whether it is healthy, test it, and ask it why a packet was dropped. It is a kubectl plugin (`kubectl-f` on the PATH) and talks to the cluster the way kubectl does. What the commands are for is in [kubernetes.md](../kubernetes.md), [observability.md](../observability.md), [explain.md](../explain.md) and [simulate.md](../simulate.md); this page is every command and option, as `--help` prints them.

Every command also takes the cluster options, before or after its name.


## Cluster options

| Option | Default | Meaning |
|---|---|---|
| `--version` |  | show program's version number and exit |
| `--kubeconfig` `KUBECONFIG` |  | the kubeconfig (default: kubectl's) |
| `--context` `CONTEXT` |  | the kubeconfig context |
| `--kubectl` `KUBECTL` | `kubectl` | the kubectl binary (default: kubectl on PATH) |
| `-n`, `--namespace` `NAMESPACE` | `kube-system` | where f runs (default kube-system) |


## Commands

| Command | What it does |
|---|---|
| [`kubectl f install`](#install) | install f, then wait until it is the network |
| [`kubectl f status`](#status) | per node: what f knows, and whether anything is wrong |
| [`kubectl f uninstall`](#uninstall) | remove f from the cluster |
| [`kubectl f connectivity`](#connectivity) | test the cluster's network |
| [`kubectl f explain`](#explain) | what would happen to a packet, and why |
| [`kubectl f flows`](#flows) | which connections pods make, from every node's agent |
| [`kubectl f drops`](#drops) | why packets were dropped, from every node's agent |
| [`kubectl f bans`](#bans) | what FirewallPolicies remembered (bans), on every node |
| [`kubectl f unban`](#unban) | lift a FirewallPolicy's ban now, on every node |
| [`kubectl f simulate`](#simulate) | which policy would decide a packet, with FirewallPolicies proposed |
| [`kubectl f sysdump`](#sysdump) | collect what f knows (status, logs, settings, policies, events) into a .tar.gz for a bug report |
| [`kubectl f policy`](#policy) | FirewallPolicies |


## install

```
kubectl f install
```

Install f as the cluster's CNI: decide the settings from the platform and the cluster, apply f's objects (a DaemonSet in kube-system, its RBAC, two CRDs and the settings, f-cni-config) with them, and wait until every node runs it. Creates and changes no cloud resource: what only the cloud can do is printed. Every setting: https://github.com/einheitdev/f/blob/master/docs/kubernetes.md#settings-f-cni-config

| Option | Default | Meaning |
|---|---|---|
| `--platform` `{kind,gke,eks}` |  |  |
| `--encryption` `{wireguard}` |  | pods' traffic between nodes through WireGuard |
| `--l7` |  | run f-l7 beside fd on every node, which reads the name a TLS connection says: what FQDNPolicy's tls.requireSNIMatch and tls.sniSuffices need (https://github.com/einheitdev/f/blob/master/docs/kubernetes.md#names-in-tls) |
| `--l7-workers` `N` |  | f-l7's worker threads, 1 to 4, which decide held connections: a node's ceiling on new ones a second (default: one a CPU f-l7 may run on, at most 4); with --l7 |
| `--l7-max-table-entries` `N` |  | the most entries f-l7 holds in all its tables together (the ipcache's too): past it, a ruleset or table update is refused and the policies it carries are refused on that node, saying why (default: no bound); with --l7 |
| `--set` `KEY=VALUE` |  | an f-cni-config setting (repeatable), e.g. --set drop-events=on |
| `--image` `IMAGE` |  | the image of f's datapath, which every node runs (default ghcr.io/einheitdev/f:0.19.0-dev) |
| `--compiler-image` `COMPILER_IMAGE` |  | the image of f's node agent and policy compiler, which every node runs beside the datapath (default ghcr.io/einheitdev/f-compiler:0.19.0-dev) |
| `--pod-cidr-pool` `POD_CIDR_POOL` |  | EKS: the range nodes' pod CIDRs come from (default 10.244.0.0/16) |
| `--dry-run` |  | print the objects, the equivalent helm command and the cloud's steps; change nothing |
| `--force` |  | install despite the checks' errors |
| `--no-wait` |  | apply and return |
| `--timeout` `TIMEOUT` | `600` | seconds to wait for f on every node (default 600) |


## status

```
kubectl f status
```

Every node: whether it is Ready, its f pod, the agent's version, NetworkPolicies in force or stale, Services left out, WireGuard peers. Exit 0 when nothing is wrong, 1 when something is, 2 when f is not installed.

| Option | Default | Meaning |
|---|---|---|
| `--json` |  | JSON output |
| `--wait` |  | wait until every node is healthy and has put in force every NetworkPolicy and FQDNPolicy the API holds now, and decided every FirewallPolicy; then report |
| `--timeout` `TIMEOUT` | `120` | seconds --wait waits (default 120) |


## uninstall

```
kubectl f uninstall
```

Remove what kubectl f install applied: the DaemonSet first, waiting until every node's f pod has removed the node's CNI configuration and routes, then f-cni-config, the RBAC, the identity numbering and the CRDs (it says how many policies go with them). Refuses an install made with Helm and prints the helm uninstall command. Without kube-proxy, Services and DNS stop at once. What stays on the nodes: https://github.com/einheitdev/f/blob/master/docs/kubernetes.md#switching-cnis

| Option | Default | Meaning |
|---|---|---|
| `--keep-crds` |  | keep the FQDNPolicy, FirewallPolicy and LoadBalancerPool CRDs, and with them every such object, labelled as Helm release f's so the chart's helm install adopts them |
| `--dry-run` |  | print what would be deleted; change nothing |
| `--timeout` `TIMEOUT` | `300` | seconds to wait for f's pods to go (default 300) |


## connectivity

```
kubectl f connectivity <test>
```

test the cluster's network


### connectivity test

```
kubectl f connectivity test
```

`kubectl f connectivity test`: what works on this cluster, said check by check.

| Option | Default | Meaning |
|---|---|---|
| `--image` `IMAGE` | `registry.k8s.io/e2e-test-images/agnhost:2.53` | the test pods' image (agnhost) |
| `--keep` |  | leave the test namespace in place |
| `--conformance` |  | then run the upstream NetworkPolicy and Services suites against the cluster (an hour or more) |
| `--conformance-work` `CONFORMANCE_WORK` |  | where the suites' binaries and reports go |
| `--procs` `PROCS` | `6` | ginkgo's parallel processes (--conformance) |
| `--focus` `FOCUS` |  | only specs matching this (--conformance) |


## explain

```
kubectl f explain
```

What would happen to a packet, and why, without sending it: the agent on the node the packet leaves runs fwl's interpreter over every hook the packet would meet, against that node's running policy and tables and a model of the other nodes'. Exit 0 when it is allowed, 1 when not, 2 when the question cannot be answered. Either end may name a workload (deploy/NS/NAME, or sts, ds, rs, job): one of its running pods stands for it.

| Option | Default | Meaning |
|---|---|---|
| `--node` `NODE` |  | ask the agent on this node instead |


## flows

```
kubectl f flows
```

Each node's agent keeps the flows its node's pod veths admitted as they opened (docs/observability.md, "Seeing flows"); `f-agent flows` reads them on one node. This asks every node's agent at once (or one node's, `--node`) through `kubectl exec`, merges what they answer by time, and prints each flow once per node that recorded it, the node first: a connection between pods on two nodes is recorded by both, the sender's as it left and the receiver's as it was delivered.

| Option | Default | Meaning |
|---|---|---|
| `--node` `NODE` |  | only the flows this node recorded |
| `--in` `NAMESPACE` |  | only flows with a pod (or Service) in this namespace at either end |
| `--pod` `POD` |  | only flows of this pod (name or namespace/name) |
| `--service` `SERVICE` |  | only flows to this Service (name or namespace/name) |
| `--no-node` |  | leave out connections from a node itself (the kubelet's probes) |
| `--limit` `LIMIT` | `50` | at most this many recent flows (default 50) |
| `--json` |  | one JSON object per flow, with its node |
| `-f`, `--follow` |  | keep printing new flows |
| `--interval` `INTERVAL` | `2.0` | seconds between asks with --follow (default 2) |


## drops

```
kubectl f drops
```

With `drop-events` on, each node's agent keeps the drops its node's pod veths made (docs/observability.md, "Seeing drops"); `f-agent drops` reads them on one node. This asks every node's agent at once (or one node's, `--node`) through `kubectl exec`, merges what they answer by time, and prints each drop with the node that made it first, in the words `f-agent drops` uses: the check that refused it (a NetworkPolicy direction, or the FirewallPolicy and its rule), both ends, and where it was dropped.

| Option | Default | Meaning |
|---|---|---|
| `--node` `NODE` |  | only the drops this node made |
| `--in` `NAMESPACE` |  | only drops whose refused pod is in this namespace |
| `--limit` `LIMIT` | `50` | at most this many recent drops (default 50) |
| `--json` |  | one JSON object per drop, with its node |
| `-f`, `--follow` |  | keep printing new drops |
| `--interval` `INTERVAL` | `2.0` | seconds between asks with --follow (default 2) |


## bans

```
kubectl f bans
```

A FirewallPolicy's learned table (`table banned { kind = ipv4 ttl = 60 }`, written by its own `remember`) is per node and in the datapath alone. Each node's agent lists its node's entries, with each one's age and the time its ttl has left, and deletes them (`f-agent bans`, which asks fd: docs/kubernetes.md, "Seeing and lifting a ban"). These ask every node's agent at once (or one node's, `--node`) through `kubectl exec`.

| Option | Default | Meaning |
|---|---|---|
| `--node` `NODE` |  | only on this node |
| `--policy` `POLICY` |  | only this FirewallPolicy's learned tables |
| `--table` `TABLE` |  | only tables of this name, as the policy names it (e.g. banned) |
| `--json` |  | one JSON object per entry, with its node |


## unban

```
kubectl f unban ADDRESS|NAMESPACE/POD...
```

`unban` takes addresses, or pods as `namespace/name` (their addresses), and deletes them from the chosen tables on every node: the next packet the policy's `remember` matches writes an entry again, so an unban lifts a ban, it does not exempt anyone.

| Argument | Meaning |
|---|---|
| `ADDRESS|NAMESPACE/POD` | an address, or a pod (every address it has) |

| Option | Default | Meaning |
|---|---|---|
| `--node` `NODE` |  | only on this node |
| `--policy` `POLICY` |  | only this FirewallPolicy's learned tables |
| `--table` `TABLE` |  | only tables of this name, as the policy names it (e.g. banned) |


## simulate

```
kubectl f simulate
```

What would happen to a packet, and which policy would decide, with the cluster's policies as they are or with FirewallPolicies proposed in local files (--policy FILE, sent to the agent) or left out (--without NAME). Asked of the agent on the node the packet leaves; no packet is sent. Either end may name a workload (deploy/NS/NAME, or sts, ds, rs, job).

| Option | Default | Meaning |
|---|---|---|
| `--node` `NODE` |  | ask the agent on this node instead |


## sysdump

```
kubectl f sysdump
```

What a bug report or a support case needs, gathered in one command into a .tar.gz, so nobody has to know which of status, logs and events holds the answer: No Secret is read.

| Option | Default | Meaning |
|---|---|---|
| `-o`, `--output` `OUTPUT` |  | the file to write (default f-sysdump-<UTC time>.tar.gz here) |


## policy

```
kubectl f policy <test>
```

FirewallPolicies


### policy test

```
kubectl f policy test FILE...
```

The check is f-agent's own (f_agent/firewall.py `check`): the spec, the program through fwl's analyzer, what a node can embed, and the policy's own .pkt tests -- with fwl's BPF oracle too where the kernel allows it, as `fwl test` runs them. A policy this refuses, every node's agent refuses, and keeps the version in force that last passed; so this is the command for CI, run before `kubectl apply`.

| Argument | Meaning |
|---|---|
| `FILE` | YAML or JSON with FirewallPolicy objects; - is standard input |

| Option | Default | Meaning |
|---|---|---|
| `--no-bpf` |  | the specification and interpreter oracles only, as the agent runs them |
| `--json` |  | JSON output |
| `--image` `IMAGE` |  | run the check in this compiler image (default: in this process where f-agent is installed, else ghcr.io/einheitdev/f-compiler:0.19.0-dev) |
| `--engine` `{docker,podman}` |  | the container engine for --image (default: the first on PATH) |
