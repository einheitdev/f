# f as a Kubernetes CNI

`f` can be a cluster's CNI: it gives pods their network and enforces NetworkPolicy, with the same compiled-and-verified datapath it runs on an appliance. This is RELEASE_GAP_MAP.md IV-A2, built on the runtime tables (IV-A1), the tc target attached per pod (IV-A4) and forwarding to endpoints (IV-A3).

**Status: v0, verified on a two-node kind cluster, with and without kube-proxy** (see [Verified](#verified)). One L2 between nodes, IPv4, Services translated by f itself (ClusterIP, NodePort with either `externalTrafficPolicy`), pods' traffic out of the cluster masqueraded. Read [Not done yet](#not-done-yet) before putting it anywhere that matters.

## What runs where

| piece | where | what it does |
|---|---|---|
| `f-cni` | `/opt/cni/bin` on every node, run by the container runtime per pod | the pod's veth, its address from the node's podCIDR (host-local, in process), its routes, and `endpoint attach` in `fd` |
| `fd` | the DaemonSet, privileged, host network | the datapath: one `@tc_ingress` and one `@tc_egress` program, attached to every pod's veth at runtime |
| `f-agent` | the DaemonSet, beside `fd`, in the compiler image | watches the API; numbers identities; translates NetworkPolicies into one fwl policy over selector tables, and Services and EndpointSlices into the frontend and backend tables; keeps `fd`'s tables and endpoints in step; compiles only when the selectors change |

`deploy/k8s/f-cni.yaml` is the DaemonSet, its RBAC and `fd`'s configuration. The pod's init containers copy `f-cni` onto the node, mount a bpffs at `/sys/fs/bpf` if the node has none, and compile the empty cluster's policy (`f-agent --bootstrap`) so `fd` has a bundle to boot; `fd` and `f-agent` then run side by side. The agent writes the CNI configuration (`/etc/cni/net.d/05-f.conflist`) only once `fd` runs the cluster policy, so the kubelet reports the node's network ready exactly when an ADD can succeed.

The bundle is **endpoints only**: the pods' veths are its hooks, and the node's uplink, attached to an endpoints zone of its own (see [Leaving the cluster](#leaving-the-cluster-masquerade)); `fd` attaches no XDP program. `fd` is armed -- `fctl health` exits 0, `net.ipv4.ip_forward` is 1 -- when the endpoint programs are loaded, before the first pod exists; every pod is policed from its first packet because each attach is all or nothing (`docs/FWL_V04_SPEC.md`, "Attaching at runtime").

The agent runs in the compiler image (`f-compiler`), not in `fd`'s, because it compiles: it is the compiler sidecar of RELEASE_GAP_MAP I-B3, and `fd`'s privileged image stays without a toolchain. It hands `fd` each bundle through `kLoadBundle` (opcode 28; `fctl load <version>`), which stages, applies and commits a bundle already on disk exactly as a reload does after its own compile.

## Installing

Requirements: Linux 6.6 or later on the nodes (tcx; clsact is the fallback), a cluster created with no CNI, a controller manager that allocates node pod CIDRs (`--allocate-node-cidrs`, the default for kind and for kubeadm with a pod subnet), nodes on one L2. kube-proxy is optional: see [Without kube-proxy](#without-kube-proxy).

```
$ ci/build.py image --cli-dir ../cli --ui-dir ../ui      # f:<tag>, f-compiler:<tag>
$ kind create cluster --config kind.yaml                 # networking.disableDefaultCNI: true
$ kind load docker-image f:<tag> f-compiler:<tag>
$ sed -E 's#ghcr.io/einheitdev/f:[^ ]+#f:<tag>#; s#ghcr.io/einheitdev/f-compiler:[^ ]+#f-compiler:<tag>#' \
    deploy/k8s/f-cni.yaml | kubectl apply -f -
$ kubectl get nodes                                      # Ready within a minute
```

`tests/e2e/kind_cni.py` does all of that, then the checks below. On a machine where kind's nodes fail with `inotify_init: too many open files`, raise `fs.inotify.max_user_instances` (kind's known issue; 128 is not enough when root already holds many).

## A pod's network

### Addressing

Every pod gets its address as a `/32` on `eth0`, and two routes: `169.254.1.1` as a link route on `eth0`, and the default via it. A **permanent** neighbour entry maps `169.254.1.1` to the MAC of the node's side of the veth. The gateway is an address that exists nowhere: nothing answers ARP for it and nothing has to, because the pod never asks. This is Cilium's arrangement. Calico's is the same gateway answered by proxy ARP, which needs a sysctl on every veth on the node; the permanent entry needs nothing on the node at all.

The node reaches the pod through a `/32` route on the veth (`RTPROT_STATIC`). Each other node's podCIDR is routed via that node's InternalIP; the agent owns those routes and marks them `proto 249`, so it removes only its own when a node goes away. That is native routing on one L2; there is no encapsulation.

The node side of the veth is `f` and 12 hex digits of SHA-256(container ID / interface), so DEL finds it from the environment alone, and so an operator can tell f's veths from anyone else's.

### ADD and DEL

ADD, in order: an address (host-local's algorithm and its on-disk form under `/var/lib/cni/networks/<network>`, so `ls` reads the same as with the reference plugin), the veth with the pod side created directly inside the pod's namespace, the pod side's addressing, the node's route, then `endpoint attach` in `fd` with the pod's address and MAC under the provisional identity `init` (3), then a record in `/run/f/cni/<veth>.json` naming the pod. Each step that fails undoes the ones before it, so a failed ADD leaves no veth, no address and no endpoint. `fd` not answering is error 11, "try again later", and the kubelet retries.

DEL is the reverse -- `endpoint detach`, the veth, the address, the record -- and every step treats "already gone" as done. `fd` not answering does not fail a DEL: deleting the veth takes its programs with it, and `fd` drops an endpoint whose interface is gone the next time it rebinds.

CHECK reads the pod's addressing back from inside its namespace and asks `fd` whether the endpoint is attached with the address. STATUS says whether `fd` answers and runs a policy with the endpoints zone. GC frees every allocation the runtime no longer lists. VERSION answers 0.3.0 through 1.1.0; a result is in the version the configuration names.

`f-cni` is a static binary that links no libzmq: it runs on the node, outside f's image. It speaks the ZMTP 3 subset `fd`'s REP socket needs itself (`include/f/cni/zmtp.h`), and `tests/test_cni_zmtp.cc` holds it against a real libzmq.

### A new pod

`f-cni` cannot know a pod's labels, so it attaches with `init`. The agent watches `/run/f/cni`, finds the record, and relabels the endpoint with the pod's identity -- one map write -- typically within a few hundred milliseconds of the ADD (the tick is 200 ms). `init` is isolated in both directions: until the relabel, the pod can answer its node (kubelet probes) and nothing else. That is fail-closed by design, and it means an application that connects in its first instant may see one retry.

## Identities

An identity is the u32 the datapath reads with `ident()` and `pkt.endpoint` (`docs/FWL_V04_SPEC.md`, "Reading an identity").

| identity | meaning |
|---|---|
| 0 | world: an address nothing in the ipcache covers |
| 1 | host: this node's own addresses |
| 2 | remote-node: the other nodes' addresses |
| 3 | init: a pod `f-cni` attached that the agent has not labelled |
| 256 and up | one per distinct (namespace, labels, namespace labels, named ports) |
| 0x01000000 and up | one per distinct ipBlock prefix |

Two pods that agree on all four parts of the key are indistinguishable to every NetworkPolicy, so they share an identity; changing any part (a pod relabelled, its namespace relabelled) is a relabel, never a compile.

**Allocated per node.** Each node's agent watches every pod in the cluster and numbers the label sets itself. That is correct because an identity never leaves the node: the receiving node reads a packet's identity from its own ipcache, by address. A cluster-wide allocation (a CRD or a lease per identity, as Cilium has) becomes necessary once an identity travels in the packet -- encapsulation carrying the sender's identity -- and is future work with encapsulation. The numbering is kept in `/var/lib/f/agent/identities.json`, so an agent restart rewrites no table entry.

## Policy

### The generated policy

The agent turns every NetworkPolicy in the cluster into **one** fwl policy (`/var/lib/f/agent/policy/<version>.fw`), whose rules name tables and nothing else:

| table | kind | holds |
|---|---|---|
| `ipcache` | `cidr4`, `value = ident` | every pod's `/32` and its identity; the nodes' addresses as host / remote-node |
| `cidrcache` | `cidr4`, `value = ident` | one identity per prefix any ipBlock names (declared only when one does) |
| `services` | `service` | one frontend per ClusterIP and port: `<ip>:<port>/<proto>=<number>[+affinity]` |
| `svc_backends` | `backend` | `<number>/<address>:<port>` per ready endpoint |
| `cluster` | `cidr4` | every node's podCIDR and InternalIP, and `cluster-cidrs`: never masqueraded (declared only with masquerade on) |
| `iso_in`, `iso_eg` | `ident` | the identities some policy isolates for ingress / egress, and `init` |
| `s_<digest>` | `ident` | one per selector: the identities it matches |

A selector is a policy's subject (its namespace and podSelector), a peer (podSelector, namespaceSelector, both), a subject or peer narrowed to one number of a named port, or an ipBlock with its excepts. Its table's name is a digest of its canonical definition, so two policies that select the same pods share one table.

```
endpoints pods { services = services } # Services translated at the veth

@tc_ingress(pods)                      # what a pod sends, a Service's
                                       # frontend already translated
allow if conntrack(pkt).state in [established, related]
drop if pkt.endpoint in iso_eg and not (<the sender's egress rules>)
drop if ident(pkt.dst_ip, ipcache) in iso_in and not (<the destination's ingress rules>)
allow

@tc_egress(pods)                       # what is delivered to a pod
allow if conntrack(pkt).state in [established, related]
allow if ident(pkt.src_ip, ipcache) == 1
drop if pkt.endpoint in iso_in and not (<the receiver's ingress rules>)
allow                                  # a Service reply: translated back
```

One rule of a policy is `(pkt.endpoint in s_subject and ident(pkt.src_ip, ipcache) in s_peer and pkt.proto == tcp and pkt.dst_port == 80)`, read from whichever side of the connection the hook is on. Nothing is attached to the node's own interfaces: what arrives there is the stack's until it is delivered to a pod's veth, where the pod's `@tc_egress` program judges it.

### Source addresses

A pod may send only from the address f-cni gave it. The zone's source check -- on by default for every endpoints zone, `docs/FWL_V04_SPEC.md` "Source addresses" -- runs in the pod's `@tc_ingress` program before any rule and drops, and counts in `fwl_ep_guard`, a frame whose source is not the address `fd` recorded for **that veth** at `endpoint attach ... ip`. ARP must claim the pod's own address (or be a probe from 0.0.0.0); IPv6 link-local and `::` sources are let through to the node only (neighbour discovery, router solicitation, duplicate-address detection); VLAN tags and other EtherTypes are dropped. A pod has no DHCP: f-cni assigns its address.

This is what the rest of the policy stands on:

- **ipBlock peers** are matched by address (the `cidrcache`), at the sender's hook as much as at the receiver's: without the check, a pod outside an allowed block could send from an address inside it. `agent/tests/test_oracle.py` holds exactly that case, and goes red with the check removed.
- **Every check by address** -- the receiver's hook reading the sender from the ipcache, the other node's hooks, a Service's translation -- believes the source.
- **Conntrack** is keyed by addresses and ports: without the check, a pod could inject into another pod's established connection.

`einheit-f show endpoints` (`spoofed`) shows the tally; `kubectl -n kube-system logs ds/f -c fd` shows nothing per packet.

### Where each direction is enforced, and why twice

NetworkPolicy allows a connection when the sender's egress policy and the receiver's ingress policy both allow it, and then allows its replies. Conntrack is one map per node, and a hit in **either** direction reads `established`. So a flow the sender's hook admits reads `established` at the receiver's hook on the same node -- the very first packet, not only later ones. Checked only at the receiver, the receiver's ingress policy would be bypassed by every pod on its own node. The translation oracle measures exactly that when the sender-side check is removed: every same-node pod reaches a pod that admits nothing, and only the pods of the other node are refused (`agent/tests/test_oracle.py`, the first vacuity test).

So the destination's ingress policy is checked in the **sender's** hook, before conntrack admits the flow, with the destination's identity read from the ipcache and the sender's from `pkt.endpoint` -- which also means a pod cannot claim another pod's identity by forging its source address. The receiver's own hook checks it again for traffic nothing on this node admitted: other nodes, the node itself, the outside. The sender's egress policy is checked at the sender's hook only: a pod on another node was judged by its own node's hook, which holds every policy too. Every node holds every pod's identity and every policy, so both checks give the same answer.

### Services

Services are f's own. The endpoints zone names the `services` table, so a pod's packet to a Service frontend is translated to one of its backends at the pod's own veth, **before** any rule reads it, and the reply is given the frontend back at the client's veth after its rules pass it (docs/FWL_V04_SPEC.md § Services). Every check above therefore reads the backend: the sender's egress policy and the backend's ingress policy are judged on the backend pod at the sender's hook, exactly as for a connection made to the pod's own address. A backend that is not a pod -- the API server behind the `kubernetes` Service, a hostNetwork pod -- is judged by its address like any destination, which closes the hole kube-proxy's version left (egress policy toward a non-pod backend through its ClusterIP).

The agent watches Services and EndpointSlices (`agent/f_agent/services.py`). Each ClusterIP and port is a frontend with a service number of its own (kept in `/var/lib/f/agent/services.json`), `+affinity` for `sessionAffinity: ClientIP`; each ready endpoint at the slice's port for that port's name is a backend (terminating-but-serving endpoints only when none is ready). A Service with no endpoint keeps its frontend, and its connections are refused. Scaling, a rollout, a new Service: a `table batch`, backends before their frontend and frontends removed before their backends, and never a compile. `fd` derives each service's selection table from the backends; removing a backend moves only that backend's flows, and adding one moves no established flow.

ClientIP affinity is stateless: a client hashes to one slot whatever its source port, so it keeps its backend while that backend lives, with no timeout (`sessionAffinityConfig.clientIP.timeoutSeconds` is not read).

A pod reaching itself through its Service (hairpin) is answered from the ClusterIP and is not policed, as a pod talking to itself is not.

### Without kube-proxy

f translates every pod's Service traffic, so where kube-proxy still runs it never sees a pod's packet to a ClusterIP (f has already translated it) and only serves the node's own processes. To run with none (kind: `networking.kubeProxyMode: none`; kubeadm: `--skip-phases=addon/kube-proxy`):

- **Give the agent the API server's address.** It runs on the host network, and nothing translates a ClusterIP for the host: set `api-host` (an IP -- the agent's DNS is the cluster's, itself a Service) and `api-port` in the `f-cni-config` ConfigMap. They become `F_API_HOST` / `F_API_PORT`. The pods' own `kubernetes` Service (CoreDNS uses it) is translated by f to the API server's endpoints.
- **NodePorts:** `nodeports: "1"` in the same ConfigMap. The uplink zone (below) gets `services = services` and `snat_remote = on`, and the agent writes `<node address>:<nodePort>` frontends. `externalTrafficPolicy: Local`: this node's backends only, the backend sees the client's own address, and a node with none refuses the port. `Cluster` (the default): every backend. One on this node still sees the client; one on another node is reached with **this node's address** as the source, so its reply comes back here to be given the frontend: the uplink's `@tc_ingress` translates the destination, then (after its rules) the source, and sends the packet on by a FIB lookup; the reply is translated back and sent back out the same way (docs/FWL_V04_SPEC.md § Masquerade). Both nodes' kubelets, the API server, every pod: nothing else changes.
- **Not served without kube-proxy:** a ClusterIP from the node's own processes and hostNetwork pods (that needs socket-level translation, cgroup `connect4`, which is not built); LoadBalancer and externalIPs; IPv6 and SCTP Services; ICMP errors about a translated flow.

### Leaving the cluster: masquerade

A pod's address belongs to the cluster: nothing beyond the nodes routes it back. So a pod's packet to an address **outside the cluster** leaves its node with the node's address, and the reply is given the pod back on its way in. f does it on the node's own uplink -- the interface holding its InternalIP -- which the agent attaches to an endpoints zone of its own, `uplink`, **with the node's address** (`endpoint attach <if> 1 zone uplink ip <InternalIP> mac <its MAC>`): that address is what `fd` gives the zone's programs to translate to (`einheit-f show endpoints` prints it under `zone_addresses`).

```
table cluster { kind = cidr4 ... }      # every podCIDR and node, and cluster-cidrs

endpoints uplink { source_check = off masquerade = cluster }
                                        # + services = services snat_remote = on
                                        #   with NodePorts
```

- **What is masqueraded:** TCP, UDP and ping from a pod on this node to an address the `cluster` table does not cover. The table holds every node's podCIDR and InternalIP, and whatever `cluster-cidrs` names (the service CIDR, a routed network): pod -> pod, pod -> node and pod -> API server keep the pod's address, so NetworkPolicy and the receiving node still see the pod. The table is written as nodes come and go, never compiled.
- **Where:** at the uplink's `@tc_egress`, after its rules and after a Service reply was given its frontend -- the last thing before the wire. **NetworkPolicy is judged before:** the pod's own veth ran its egress policy on the pod's identity and the destination's ingress by address (an `ipBlock` included) before the node's stack routed the packet to the uplink. Nothing after the masquerade reads the pod's source.
- **The reply** is translated back at the uplink's `@tc_ingress`, before anything else reads it, and the stack routes it to the pod as any packet for it.
- **Ports:** 61440-65535, never the pod's own: above Linux's default ephemeral range (32768-60999), so a masqueraded flow never collides with a socket of the node's to the same server. The agent warns at start when the node's `net.ipv4.ip_local_port_range` reaches into it. 4096 ports per server address and port: that many concurrent flows from one node to one `ip:port`.
- **Mappings** are the XDP NAT's: `fwl_nat`, kept across reloads and restarts, swept by `fd`'s collector once the flow's conntrack entry is gone (`fctl status`, `nat`).
- **Turning it off:** `masquerade: "0"` in `f-cni-config`, for a network that routes the pod CIDRs to the nodes: the pod's address then reaches the outside as it is.

Not translated (docs/FWL_V04_SPEC.md § Masquerade, "Not translated"): IPv6, IP fragments, ICMP errors about a masqueraded flow (a path-MTU error stops at the node), two pods pinging one address at the same moment (the second is refused).

### ipBlock

An ipBlock is matched through its own longest-prefix table, the `cidrcache`, which holds one identity per distinct prefix any ipBlock names (its `cidr` and each `except`). An address's identity there is that of the longest such prefix covering it, so `cidr C except E...` is the set of prefix identities P with P inside C and inside no E -- exact, because CIDRs nest. It is a separate table from the ipcache because an ipBlock matches a pod's address too (the upstream e2e suite selects pods by `/32` ipBlocks), and one address cannot carry two identities in one table.

### Named ports

A named port resolves against the pod the traffic is delivered to: the subject for ingress, the peer for egress. The rule becomes one term per number the name resolves to among the matching pods, each over a selector narrowed to the pods that resolve it so. That is exact even when replicas disagree about the number, at a price stated below.

### When a compile happens

**Exactly when the generated text changes.** The text is a function of: the NetworkPolicies' selectors (pod selectors, namespace selectors, ipBlocks and their excepts), the rule structure around them (directions, peers, protocols, ports, endPorts, policyTypes), and -- the one thing pods contribute -- the set of numbers a named port **used by some policy** resolves to. So:

| change | compile? |
|---|---|
| a pod created, deleted, rescheduled; a Deployment scaled | no: ipcache and selector entries, an endpoint attach or relabel |
| a pod or namespace relabelled | no: a new identity, its selector memberships, a relabel |
| a new namespace, a new node | no |
| a Service created, scaled, rolled out or deleted | no: `services` and `svc_backends` entries |
| a NetworkPolicy created, deleted, or its selectors, peers or ports edited | yes, one |
| a pod whose named port (used by a policy) has a number no other pod had | yes, one |

A compile is logged by the agent (`policy: compiling <version> (<reason>)`) and by `fd` (`reload: ok version=`), once per node. The e2e counts the latter.

### The order of writes

Pod churn is one `table batch` of everything added -- selectors, then the isolation sets, then the address caches, so the datapath never reads an identity no selector holds yet -- then the endpoint relabels, then one batch of everything removed in the reverse order. A policy change first brings every table both bundles have up to date, letting the isolation sets only **lose** members (a pod the new policy stops isolating is let go now; one it newly isolates waits for the rules that let its allowed traffic through), then writes the new tables' files full, compiles, loads, and completes. What `fd` holds is learned at start from the running bundle's manifest and the tables' own files, which are authoritative.

### What is not enforced

- **SCTP.** fwl has no SCTP match. A port with protocol SCTP allows nothing, and the agent logs a warning naming the policy.
- **IPv6.** Pods get IPv4 only; an IPv6 ipBlock matches nothing, with a warning.
- **Traffic from the node to its own pods** is always allowed, as most CNIs do and as kubelet probes need. The oracle and its truth tables encode this.

## IV-A6: the translation oracle

The three oracles of fwl prove that a compiled policy, given its tables, does what its text says. They cannot prove that the agent wrote the right text and the right contents for a cluster's NetworkPolicies. `agent/f_agent/oracle.py` is that proof's other half:

- `Reference` evaluates NetworkPolicy straight from the API objects, with its own selector matching: no code is shared with `translate.py`, so a misreading there is not repeated here.
- `Datapath` runs what the agent produced, **one plan per node** with each node's own numbering, through fwl's parser, analyzer and interpreter: the tables as `table_data`, `pkt.endpoint` the endpoint's identity, conntrack shared between one node's hooks as the BPF map is.
- `check` compares them over every source, destination, protocol and port of a cluster, directly and through two ClusterIPs: the first packet, a retransmission that must not pass where the first did not, and the reply of every allowed connection.

`agent/tests/corpus/netpol_truth.yaml` holds 23 cases in the upstream e2e / cyclonus model (namespaces x, y, z; pods a, b, c; ports 80 and 81 on TCP and UDP; two nodes; an outside address; each node's own address), each with its expected connectivity, which the reference must reproduce before the datapath is compared against it. Three planted defects go red: no sender-side ingress check, excepts ignored, a pod-selector peer that forgets its namespace; a fourth, no receiver-side egress check, opens every Service.

**How far it goes.** It proves the translation into text and tables, through the interpreter, for the shapes in the corpus. It does not run the generated policy on BPF (the fwl corpus proves the interpreter and BPF agree for every construct the policy uses, and `tests/system/test_cni.py` and the e2e run it for real), it does not take the upstream `network-policy-api` conformance suite as input yet (the corpus is written in its model, by hand), and it does not cover what the agent does with time: ordering, restarts and 410s are `agent/tests/test_reconcile.py` and `agent/tests/test_kube.py`.

## Datapath delivery

IV-A3's `redirect to pods` -- delivering pod -> pod in the datapath, past the node's routing table -- is **off** by default (`f-agent --deliver`, or `F_DELIVER=1`, turns it on). It used to have to be: kube-proxy turned a Service reply's source back into the ClusterIP in the node's stack, which delivery skips. f's own reverse translation runs at the client's `@tc_egress`, which a delivered frame passes through, so delivery is now compatible with Services; it stays off by default until it has run in a cluster.

## Verified

- **Unit:** `tests/test_cni_*.cc` (spec shapes, IPAM idempotence, exhaustion, release and reuse order, every verb against a fake kernel and a fake `fd`, ZMTP against libzmq); `agent/tests` (translation and churn, the reconciler's ordering against a fake `fd`, the informer against a fake API server including 410 Gone, the oracle and its corpus).
- **System, as root:** `tests/system/test_cni.py` -- the real `fd` in a node namespace, the real `f-cni` executed as a runtime does, the agent's translation and reconciler: ADD, relabel, one compile per policy change and none per pod, DEL, CHECK, STATUS, and re-attach after an `fd` restart. `tests/system/test_endpoint_robust.py` -- an endpoints-only bundle arms with no XDP interface while one whose only XDP zone is absent is still refused; a forged source is dropped and counted while the real one passes; a deleted veth's endpoint is dropped and its address reused; a clean restart under `on_stop: keep` loses nothing of a 1 kHz stream (against ~300 ms under `detach`), adopts every endpoint and keeps denying; an uninstall detaches even under `keep`.
- **A real cluster:** `tests/e2e/kind_cni.py`, kind with two nodes and no other CNI: nodes Ready and CoreDNS addressed by f-cni; pod -> pod on a node and across, by IP, ClusterIP and DNS; a NetworkPolicy enforced on the same node and across, one compile per node; scaling a Deployment 2 -> 6 -> 1 -> 3 with no compile and every replica policed; deletion restoring traffic; agent restarts; every `fd` restarted while pods are probed throughout (288 allowed probes, none failed, no denied probe passed, every endpoint adopted, no agent re-attach); egress through Services; and the uninstall, after which neither node has `05-f.conflist` or `/opt/cni/bin/f-cni`. 9/9 on 2026-11-30.

- **Services, as root:** `tests/system/test_services.py` -- the real `fd` in a node namespace, pods on veths, no kube-proxy and no iptables: TCP through a ClusterIP spread over three backends, UDP answered from the ClusterIP, NetworkPolicy judged on the backend, scale down and up with a connection held across both and no recompile, a backend behind the uplink, hairpin, no backend refused, affinity, reload and SIGKILL keeping the connection, a NodePort to a local backend that sees the client. 12/12 under tcx and clsact.
- **A cluster without kube-proxy:** `tests/e2e/kind_services.py`, kind with `kubeProxyMode: none`, two nodes: no kube-proxy pod and no `KUBE-SERVICES` rule on either node, CoreDNS reaching the API server through the `kubernetes` ClusterIP; pods on both nodes reaching a Service by ClusterIP and by DNS name, answered by every replica; scaling 2 -> 4 -> 1 -> 3 with the answers following the running replicas within about 2 s and no compile; a NetworkPolicy on the backends enforced through the Service as directly, one compile per node; a NodePort with `externalTrafficPolicy: Local` answered on each node by that node's backend, which saw the other node's address; ClientIP affinity; hairpin; a Service with no endpoint refused. 8/8 on 2026-11-30.
- **Masquerade and NodePort to another node, as root:** `tests/system/test_masquerade.py` -- the real `fd` on node A, a second node B with a pod and no `fd`, a router and an "internet" host behind it that routes nothing back to the pods: a pod reaches the internet host over TCP, UDP and ping, which sees node A; pod -> pod on node B keeps the pod's address; a pod whose egress policy forbids the internet does not reach it and nothing is masqueraded for it; NodePort via node A reaches the backend on node B (TCP and UDP), which sees node A, and the client is answered from the frontend; a NodePort to a backend on node A keeps the client; `fd` reports the zone's address, the tally and the NAT collector; a reload and an `fd` SIGKILL keep a masqueraded connection. 11/11 under tcx and clsact.
- **Masquerade and `externalTrafficPolicy: Cluster` in a real cluster:** `tests/e2e/kind_masq.py`, kind with `kubeProxyMode: none`, two nodes, and "the internet": a container on kind's docker network that is no node and routes nothing back to the pods. Every node attached its uplink with its own address and holds every podCIDR and node in its `cluster` table; pods on both nodes reach the internet host over TCP and UDP from their node's address on a port from 61440-65535, and ping it; pod -> pod across nodes keeps the pod's address; a pod whose egress policy allows only the cluster does not reach the internet host while one whose policy names the host's /32 does; a NodePort with `externalTrafficPolicy: Cluster` via the node without a backend is answered by the other node's, which sees the first node's address, and via the backend's own node keeps the client; with `Local` the node without a backend refuses and the other keeps the client; none of it compiles. 8/8 on 2026-11-30.
- **With kube-proxy still installed:** `tests/e2e/kind_cni.py` against the same images, 9/9 on 2026-11-30 -- ClusterIP and DNS through f's translation (kube-proxy bypassed), egress policy toward the DNS pods through the kube-dns ClusterIP, every fd restarted with 331 allowed probes and none failed. Both rerun against the masquerade build (masquerade on by default) on 2026-11-30: `kind_services.py` 8/8, `kind_cni.py` 9/9 (476 allowed probes through every fd restart, none failed).

## Operating

```
$ kubectl -n kube-system logs ds/f -c agent           # compiles, table writes, relabels
$ kubectl -n kube-system logs ds/f -c fd | grep audit # every table write and endpoint change
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show endpoints
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show table iso_in
$ kubectl -n kube-system exec ds/f -c agent -- cat /var/lib/f/agent/loaded.json   # selectors, by name
```

**Restarts are not outages.** The DaemonSet runs `fd` with `on_stop: keep`: a clean stop (a DaemonSet update, a `kubectl delete pod`) leaves every pod's veth policed by the last policy, the endpoint record in `/run/f` and `net.ipv4.ip_forward` as they are, exactly as a crash would, and the next `fd` adopts the endpoints onto its bundle's programs. Measured with a 1 kHz UDP stream between two pods across `SIGTERM` and a new `fd` (`tests/system/test_endpoint_robust.py`): no packet lost, against a gap of about 260-300 ms under the appliance's default `on_stop: detach` -- and on a node that gap ran on until the agent re-attached every pod. While no `fd` runs, nothing changes: an ADD is answered "try again later" (CNI error 11) and the kubelet retries, and policy edits wait for the new `fd`.

**A pod deleted without a DEL** -- a runtime crash, a node hard-reset under the kubelet -- takes its veth with it; `fd` sees the link go (RTNETLINK) and drops the endpoint, its identity and its address entries within a few hundred milliseconds, so the address can be given to the next pod. `kubectl -n kube-system logs ds/f -c fd | grep "endpoint audit: dropped"` shows each.

## Switching CNIs

**Removing f.** `kubectl delete -f deploy/k8s/f-cni.yaml`. As each node's pod stops, the agent's preStop hook (`f-agent --pre-stop`) asks the API whether its DaemonSet is being deleted -- gone, marked for deletion, or the agent's own RBAC already gone -- and only then removes `/etc/cni/net.d/05-f.conflist` (if it names f-cni), `/opt/cni/bin/f-cni` and the agent's routes to the other nodes' pods, and tells `fd` to detach everything at its stop, overriding `on_stop: keep`. A DaemonSet update is not a deletion, so it keeps the configuration: removing it then would make the node NotReady for the restart. If the API cannot be asked, the hook keeps everything and says so (`kubectl logs` of the stopping pod); remove the two files by hand. On a node with the `.deb`, `apt remove f-firewall` removes the same two files (postrm), and nothing of another CNI's.

After the removal:

- `fd`'s stop lowered `net.ipv4.ip_forward` (f no longer filters, so it no longer forwards). The next CNI or the node's own sysctl configuration raises it; on a bare node, `sysctl -w net.ipv4.ip_forward=1`.
- The pods that were running keep f's veths and addresses until they are recreated, now unpoliced. Recreate them (`kubectl rollout restart`, or drain each node) once the next CNI is installed.
- f's pins under `/sys/fs/bpf/f` hold no program and go at the next reboot; `rm -rf /sys/fs/bpf/f` removes them now. `/var/lib/f` (identities, the policy history) is left, as the `.deb` leaves it.

**Installing f in another CNI's place.** Remove the other CNI as its documentation says, including its configuration in `/etc/cni/net.d` -- a conflist that sorts before `05-f.conflist` wins -- then apply `f-cni.yaml` and recreate the pods. `fd` refuses to attach to a veth that already runs another program (it names it), so a pod still on the old CNI's datapath is left alone rather than double-policed.

**Coming back to f** after removing it is a plain install: the start finds no record and no marker, and fails closed until it is armed.

## Not done yet

Against "replace Cilium in a basic cluster":

- **Services, the rest**: a ClusterIP from the node's own processes and hostNetwork pods without kube-proxy (socket-level translation, cgroup `connect4`); LoadBalancer and externalIPs; IPv6 Services; ICMP errors about a translated flow; the affinity timeout; the upstream Service conformance suite.
- **Encapsulation** (VXLAN / GENEVE) for nodes not on one L2, and with it cluster-wide identity allocation.
- **Masquerade, the rest**: IPv6, IP fragments, ICMP errors about a masqueraded flow (path MTU), ping's identifier (two pods pinging one address at once).
- **IPv6 / dual stack**, SCTP.
- **Per-endpoint source exceptions**: the source check is per zone (`source_check = off`), not per pod; a pod that routes for others needs its own zone.
- **Scale**: rules are walked first-match per packet; the (selector, proto, port) lowering into a lookup map is designed (`docs/FWL_V04_SPEC.md`) and not built. tcx attach costs 50-70 ms per pod.
- **Observability**: per-flow verdicts, Hubble-grade export, a per-pod spoof tally (`fwl_ep_guard` is per node).
- **Conformance**: the upstream NetworkPolicy and Service e2e suites have not been run.
