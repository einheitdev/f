# f on Kubernetes: when something is wrong

Symptom first, then the command that finds the cause. Every command here is `kubectl f` (the plugin, [kubernetes.md § In one command](kubernetes.md#in-one-command)) or plain `kubectl`; nothing needs a shell on a node. [observability.md](observability.md) explains each tool in full, [explain.md](explain.md) the packet-level questions. The appliance (f as a host firewall on its own box) has its own page, [recovery.md](recovery.md).

| symptom | first command |
|---|---|
| anything; start here | `kubectl f status` |
| an f pod crashloops or is not ready | `kubectl f status` (it prints the error the container's log ends on) |
| a node is NotReady, new pods stay in `ContainerCreating` | `kubectl f status`, then `kubectl describe pod <pod>` |
| a pod cannot reach another pod or a Service | `kubectl f explain --from pod NS/A --to svc NS/B:PORT/tcp` |
| DNS times out in a pod | `kubectl f explain --from pod NS/A --to svc kube-system/kube-dns:53/udp` |
| packets are dropped and you do not know by what | `kubectl f drops --in NS` (needs `drop-events: "on"`) |
| a NetworkPolicy seems not to apply | `kubectl f status` (the POLICY column), `kubectl describe networkpolicy` |
| a FirewallPolicy is refused | `kubectl f status` (FIREWALL), `kubectl f policy test FILE` |
| a Service does not answer on one node | `kubectl f status` (SERVICES) |
| just after switching from another CNI | [After a CNI switch](#after-a-cni-switch) |
| you need help from someone else | `kubectl f sysdump` |

## Start with status

`kubectl f status` asks every node's agent and the API, and prints one row per node and, under the table, every problem in words. It exits 0 when nothing is wrong, 1 when something is, 2 when f is not installed, so a script can use it too. `--json` gives the same as data; `--wait` waits until every node has put the policies the API holds in force.

## An f pod crashloops or is not ready

*Since 0.15*, for each f container that crashed or is not ready, `kubectl f status` reads the end of its log (the previous instance's, for one that crashed) and prints the last error in it, under the node:

```
p4c-worker:
  - the node is not Ready
  - container agent is not ready
  - container fd waits: CrashLoopBackOff
  - fd's last error: Init failed: bundle 'agent-...' has been started 2 times and the datapath never came up (last failure: sockets: connect4 on /host/sys/fs/cgroup already runs 'cil_sock4_conne' (id 1280747), which is not f's; ...)
```

The whole log, when the line is not enough:

```
$ kubectl -n kube-system logs <f pod> -c fd --previous
$ kubectl -n kube-system logs <f pod> -c agent --previous
$ kubectl -n kube-system get events --field-selector involvedObject.name=<f pod>
```

What the usual lines mean:

- **`fd`: `... already runs 'cil_...' ..., which is not f's; refusing to translate the node's sockets on top of another load balancer`.** Cilium's socket load balancer is still attached to the node: Cilium was removed without its cleanup. See [kubernetes.md § From Cilium](kubernetes.md#from-cilium); `kubectl f status` says the same and the agent's log names the devices it found (`another CNI's leftovers: ...`).
- **`fd`: `bundle '...' has been started 2 times and the datapath never came up ... It will not be tried again`.** fd's bundle guard: the policy failed to load twice, so fd stops retrying it rather than loop. The reason is in the parentheses (`last failure: ...`). Fix that, then delete the f pod so its agent compiles a fresh bundle: `kubectl -n kube-system delete pod <f pod>`.
- **`agent`: a Python exception, such as `ValueError: invalid literal for int() with base 10: '1500b'`.** A value in `f-cni-config` the agent cannot read. Fix it where you set it (the chart's `config:`, `kubectl f install --set`, or the ConfigMap), and the DaemonSet rolls ([Settings](kubernetes.md#settings-f-cni-config)).
- **`agent`: `api: cannot reach the API server at ...`.** The agent reaches the API at `api-host`/`api-port` before f translates the `kubernetes` Service. Check those two settings against `kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes`.

## A node is NotReady, or new pods stay in ContainerCreating

A node is Ready once f has written its CNI configuration there, and f does that once its agent has set the node up. `kubectl f status` says which step is missing (`f has not written its CNI configuration (reason)`, `the agent's first pass over the cluster has not finished`, `fd ... does not answer`). A pod that cannot start says why in its events: `kubectl describe pod <pod>`. A file in `/etc/cni/net.d` that sorts before `05-f.conflist` takes every new pod away from f; the agent logs and reports it (`another CNI's configuration sorts before f's`).

## A pod cannot reach something

```
$ kubectl f explain --from pod shop/client-6d4f --to svc shop/web:80/tcp
$ kubectl f explain --from pod shop/client-6d4f --to 203.0.113.9:443/tcp
```

`explain` walks the packet through every hook on both nodes and names the rule that decides it: `DROPPED by NetworkPolicy shop/client-egress ... on tcp/80 is in none of its to: rules`, with exit 1. It answers from the policy the nodes run, without sending anything ([explain.md](explain.md)). To see what was really dropped, turn on drop events and ask:

```
$ kubectl f drops --in shop
```

Each line names both ends and what refused the packet: a NetworkPolicy, an FQDNPolicy, or a FirewallPolicy and its rule ([observability.md § Seeing drops](observability.md#seeing-drops-why-was-this-dropped)). `kubectl f flows --pod shop/client-6d4f` (with `flow-records: "on"`) shows the connections that were allowed.

## DNS times out in a pod

Almost always an egress NetworkPolicy without a rule for DNS: a pod isolated for egress may send only what some policy allows, and the cluster's DNS is a Service like any other. `kubectl f explain --from pod NS/A --to svc kube-system/kube-dns:53/udp` names the policy; add an egress rule to the `kube-dns` pods on UDP and TCP 53. An FQDNPolicy always admits DNS for the pods it selects ([kubernetes.md § FQDNPolicy](kubernetes.md#egress-to-dns-names-fqdnpolicy)). If no policy selects the pod, check CoreDNS itself: `kubectl -n kube-system get pods -l k8s-app=kube-dns -o wide`.

## A NetworkPolicy seems not to apply

`kubectl f status` shows `STALE` in the POLICY column when a node could not put the policies in force; it keeps enforcing what it had and lists the policies that are not in force as written ([kubernetes.md § When a policy cannot be enforced](kubernetes.md#when-a-policy-cannot-be-enforced)). `kubectl describe networkpolicy <name>` shows a `NetworkPolicyNotEnforced` event. A policy that is in force and still surprises you is a question for `explain`. A CiliumNetworkPolicy is never in force under f: `kubectl f status` counts and names them ([kubernetes.md § Cilium's policies](kubernetes.md#ciliums-policies)).

## A FirewallPolicy is refused

`kubectl f status` shows `REFUSED` in the FIREWALL column and names the policy and why; each node also posts a Warning event:

```
$ kubectl get events -A --field-selector involvedObject.kind=FirewallPolicy
$ kubectl f policy test my-policy.yaml
```

`kubectl f policy test` runs the same checks as the agents, offline, so a refused policy can be fixed before it is applied again ([kubernetes.md § When a FirewallPolicy is refused](kubernetes.md#when-a-firewallpolicy-is-refused)).

`1 pending` in the FIREWALL or FQDN column (*since 0.19*) is a policy the node is compiling and loading its policy with, or writing its tables with: it is in force once `fd` has loaded or written them (and, for one with rules by name, once f-l7 says it holds them, milliseconds later), a second or a few after it is applied, and the column then counts it `in force`. One that stays pending longer than a pass or two is a node whose agent is stuck in the compile or the load; its log says which (`policy: compiling ...`, `policy: loaded ...`). One pending with `f-l7 is taking the node's ruleset and tables with this version` is f-l7 not taking what `fd` sends it: `kubectl -n kube-system exec <f pod> -c fd -- einheit-f show l7`, and f-l7's log (`kubectl -n kube-system logs <f pod> -c l7`), say why. *Since 0.19* one f-l7 refused is `REFUSED`, not pending, with f-l7's reason (`f-l7 refused the node's tables with it (its tables hold 9120 entries, more than f-l7's --max-table-entries 9000)`): raise the chart's `l7.maxTableEntries`, or bring the policy's tables back within it ([kubernetes.md § Checked before it is in force](kubernetes.md#checked-before-it-is-in-force)). A refusal of the node's policy with it (`fwl refused the node's policy with it`, `fd refused to load the node's policy with it`) is a text the policy's own check passed and the compiler or the kernel did not: [kubernetes.md § When a policy cannot be enforced](kubernetes.md#when-a-policy-cannot-be-enforced).

## A Service does not answer on one node

The SERVICES column counts the Services each node holds; `N NOT` means the node's Service tables are full and those Services do not work there (raise `services-max`). On the node, `kubectl -n kube-system exec <f pod> -c fd -- einheit-f show endpoints` lists the pods' interfaces and `einheit-f show tables` the tables and how full they are.

## A LoadBalancer Service has no address, or its address does not answer

For a Service that f gives an address ([loadbalancer.md](loadbalancer.md#fs-own-addresses-loadbalancerpool)); for a cloud's or MetalLB's, look there first.

- **`EXTERNAL-IP` stays `<pending>`.** `kubectl describe svc` shows f's Event: `NoAddressAvailable` (no pool takes the Service, or the pools that do are full: `kubectl get loadbalancerpools`), `AddressNotInPool` or `AddressInUse` (the address it asks for). No Event at all: the Service is not f's. It needs `loadBalancerClass: f.einheit.dev/lb`, or a pool with `default: true` and no MetalLB in the cluster.
- **It has an address and nothing answers.** `kubectl f status` lists each address and the node that announces it. `NOBODY`: for a `Local` Service no selected node has a ready endpoint; otherwise no node is able to announce, and the nodes' own lines say why (NodePorts off, or the interface could not be opened: the agent needs `NET_RAW`, which a manifest older than the agent does not give it). Announced, and still unanswered from a machine on the segment: check that machine's neighbour table (`ip neigh show <address>` should hold the announcing node's MAC); when it holds none, the network between them filters ARP for addresses it did not assign, as most clouds do.
- **It answers from the segment and not from beyond.** The pool's addresses must be routed to the segment by your router, like any address on it.

## After a CNI switch

- **Pods still on the old network.** Pods started before f keep the old CNI's interfaces until they are recreated, and with Cilium's cleanup they lose them. `kubectl f install` lists them; recreate them (`kubectl rollout restart`, or delete each pod not on the host network).
- **Cilium's datapath left on the nodes.** fd crashloops with `cil_...` in its last error, and the agent logs `another CNI's leftovers`. Run Cilium's cleanup on every node: [kubernetes.md § From Cilium](kubernetes.md#from-cilium).
- **CiliumNetworkPolicies.** f enforces none of them, and `kubectl get cnp` still says `VALID`. `kubectl f status` and `kubectl f install` count and name them; translate them as [kubernetes.md § Cilium's policies](kubernetes.md#ciliums-policies) says.

## Asking for help: kubectl f sysdump

```
$ kubectl f sysdump
wrote f-sysdump-20261205-074611.tar.gz: 35 files, 174386 bytes
```

*Since 0.15*, one command gathers what a bug report needs into one file: `kubectl f status --json`, the f DaemonSet, its pods and ConfigMaps, every f container's log (current and previous, init containers too), `einheit-f show endpoints` and `show tables` from every node's fd, f's and Cilium's CRDs, every NetworkPolicy, FQDNPolicy, FirewallPolicy and Cilium policy, the events of every namespace, the nodes, the Services, and every pod as a summary (name, node, address, phase, restarts). `README.txt` inside lists the files and anything that could not be read. `-o FILE` names the file.

It reads no Secret, and it summarises pods rather than dumping them, because a pod's spec can carry a password in an environment variable. It does hold your cluster's names, addresses and policies: share it as you would those.
