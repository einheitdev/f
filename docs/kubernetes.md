# f as a Kubernetes CNI

`f` can be a cluster's CNI: it gives pods their network and enforces NetworkPolicy, with the same compiled-and-verified datapath it runs on an appliance. This is RELEASE_GAP_MAP.md IV-A2, built on the runtime tables (IV-A1), the tc target attached per pod (IV-A4) and forwarding to endpoints (IV-A3).

**Status: v0, verified on a two-node kind cluster, with and without kube-proxy, natively routed and through a VXLAN tunnel, and on Google Kubernetes Engine Standard** (see [Verified](#verified), and [gke.md](gke.md) for GKE). Nodes on one L2 (`routing: native`) or anywhere their addresses reach each other over UDP 8472 (`routing: tunnel`), IPv4, and IPv6 for pods on a dual-stack cluster natively routed ([IPv6](#ipv6-dual-stack): addresses, routing, NetworkPolicy and Services; not masquerade), Services translated by f itself (ClusterIP, NodePort, LoadBalancer addresses and externalIPs, with either `externalTrafficPolicy`, source ranges and the health-check node port) for pods at their veths and for the node's own processes and hostNetwork pods at their sockets, pods' traffic out of the cluster masqueraded, pod identities numbered cluster-wide. Read [Not done yet](#not-done-yet) before putting it anywhere that matters.

## What runs where

| piece | where | what it does |
|---|---|---|
| `f-cni` | `/opt/cni/bin` on every node, run by the container runtime per pod | the pod's veth, its address from the node's podCIDR (host-local, in process), its routes, and `endpoint attach` in `fd` |
| `fd` | the DaemonSet, privileged, host network | the datapath: one `@tc_ingress` and one `@tc_egress` program, attached to every pod's veth at runtime; four cgroup programs on the node's root cgroup (eight on a dual-stack cluster) that translate ClusterIPs for the node's own sockets |
| `f-agent` | the DaemonSet, beside `fd`, in the compiler image | watches the API; numbers identities (cluster-wide, in the ConfigMap `kube-system/f-identities`); makes the node's VXLAN device in `routing: tunnel`; translates NetworkPolicies into one fwl policy over selector tables, and Services and EndpointSlices into the frontend and backend tables; keeps `fd`'s tables and endpoints in step; compiles only when the selectors change; answers the health-check node ports of `Local` LoadBalancers |

`deploy/k8s/f-cni.yaml` is the DaemonSet, its RBAC and `fd`'s configuration. The pod's init containers copy `f-cni` onto the node, mount a bpffs at `/sys/fs/bpf` if the node has none, and compile the empty cluster's policy (`f-agent --bootstrap`) so `fd` has a bundle to boot; `fd` and `f-agent` then run side by side. The agent writes the CNI configuration (`/etc/cni/net.d/05-f.conflist`) only once `fd` runs the cluster policy, so the kubelet reports the node's network ready exactly when an ADD can succeed.

The bundle is **endpoints only**: the pods' veths are its hooks, and the node's uplink, attached to an endpoints zone of its own (see [Leaving the cluster](#leaving-the-cluster-masquerade)); `fd` attaches no XDP program. `fd` is armed -- `fctl health` exits 0, `net.ipv4.ip_forward` is 1 -- when the endpoint programs are loaded, before the first pod exists; every pod is policed from its first packet because each attach is all or nothing (`docs/FWL_V04_SPEC.md`, "Attaching at runtime").

The agent runs in the compiler image (`f-compiler`), not in `fd`'s, because it compiles: it is the compiler sidecar of RELEASE_GAP_MAP I-B3, and `fd`'s privileged image stays without a toolchain. It hands `fd` each bundle through `kLoadBundle` (opcode 28; `fctl load <version>`), which stages, applies and commits a bundle already on disk exactly as a reload does after its own compile.

## Installing

Requirements: Linux 6.6 or later on the nodes (tcx; clsact is the fallback) with cgroup v2 (the socket programs; every current distribution and kind), a cluster created with no CNI, a controller manager that allocates node pod CIDRs (`--allocate-node-cidrs`, the default for kind and for kubeadm with a pod subnet), and nodes either on one L2 (the default, `routing: native`) or able to reach each other's addresses on UDP 8472 (`routing: tunnel`; see [Routing between nodes](#routing-between-nodes)). kube-proxy is optional: see [Without kube-proxy](#without-kube-proxy).

```
$ ci/build.py image --cli-dir ../cli --ui-dir ../ui      # f:<tag>, f-compiler:<tag>
$ kind create cluster --config kind.yaml                 # networking.disableDefaultCNI: true
$ kind load docker-image f:<tag> f-compiler:<tag>
$ sed -E 's#ghcr.io/einheitdev/f:[^ ]+#f:<tag>#; s#ghcr.io/einheitdev/f-compiler:[^ ]+#f-compiler:<tag>#' \
    deploy/k8s/f-cni.yaml | kubectl apply -f -
$ kubectl get nodes                                      # Ready within a minute
```

**On Google Kubernetes Engine** (Standard), follow [gke.md](gke.md): a node-pool taint, the plugin in `/home/kubernetes/bin`, and `routes: "0"`, with kube-proxy left as GKE installs it.

`tests/e2e/kind_cni.py` does all of that, then the checks below. On a machine where kind's nodes fail with `inotify_init: too many open files`, raise `fs.inotify.max_user_instances` (kind's known issue; 128 is not enough when root already holds many).

## A pod's network

### Addressing

Every pod gets its address as a `/32` on `eth0`, and two routes: `169.254.1.1` as a link route on `eth0`, and the default via it. A **permanent** neighbour entry maps `169.254.1.1` to the MAC of the node's side of the veth. The gateway is an address that exists nowhere: nothing answers ARP for it and nothing has to, because the pod never asks. This is Cilium's arrangement. Calico's is the same gateway answered by proxy ARP, which needs a sysctl on every veth on the node; the permanent entry needs nothing on the node at all.

The node reaches the pod through a `/32` route on the veth (`RTPROT_STATIC`). Each other node's podCIDR is routed by the agent -- via that node's InternalIP (native) or into the node's VXLAN device (tunnel), [below](#routing-between-nodes) -- and marked `proto 249`, so it removes only its own when a node goes away.

### Routing between nodes

`routing` in the `f-cni-config` ConfigMap (`F_ROUTING`, `f-agent --routing`):

| | `native` (the default) | `tunnel` |
|---|---|---|
| a pod's packet to another node's pod | routed via that node's InternalIP (with `routes: "0"`, by the node's default route: the network routes the pod ranges) | routed into `f_vxlan`, encapsulated in UDP 8472 between the two nodes' InternalIPs |
| what the network between nodes must do | carry the pod ranges: one L2, or routes (GKE's VPC-native alias ranges) | carry the nodes' own addresses and UDP 8472 -- what every cloud network does |
| the receiving node judges a remote pod by | its ipcache, by address | the identity the sender's node carried in the VXLAN header |
| pods' MTU | the uplink's: the MTU of the interface holding the node's InternalIP (1460 on Google Cloud), 1500 if none does yet (`mtu` to change) | the uplink's less 50 (`mtu` to change) |

`routes: "0"` in `f-cni-config` (`F_ROUTES`, `f-agent --no-routes`) is for a network that routes every node's pod range to it by itself -- GKE's VPC-native clusters, where each podCIDR is an alias IP range of the node's VM ([gke.md](gke.md#routing-between-nodes)): the agent adds no route per node and the default route carries pod traffic. Without it, on a node whose address is a `/32` (every Google Cloud VM) the other nodes are no next hop; the agent logs `Nexthop has invalid gateway` once, says what to set, and retries.

In `tunnel` mode the agent makes the node's device once -- `ip link add f_vxlan type vxlan external dstport 8472 nolearning`, ARP off, its MTU the uplink's less 50 -- and attaches it to the policy's tunnel zone (`endpoint attach f_vxlan 2 zone overlay`). It routes every other node's podCIDR `dev f_vxlan src <this node's InternalIP>`, and writes the **node map**, `nodes`: every node's podCIDR and its InternalIP as a `/32`, each mapped to the node's InternalIP, this node's included -- one table write per node joining or leaving, never a compile.

```
table nodes { kind = cidr4 value = ipv4 ... }   # podCIDR or node -> node

endpoints overlay { tunnel = nodes }

@tc_ingress(overlay)                  # checked, stamped with the identity
redirect to pods                      # it carried, delivered

@tc_egress(overlay)                   # given its key: the destination's
allow                                 # node, the sender's identity as VNI
```

What happens to a pod's packet for a pod on another node (docs/FWL_V04_SPEC.md § Encapsulation):

1. The sender's veth judges it exactly as natively: its egress policy, the destination's ingress policy, conntrack.
2. The node routes it into `f_vxlan`. The device's `@tc_egress` gives it a key: the node map's node for the destination as the outer destination, and the sender's identity -- the pod's, or remote-node for the node's own traffic -- as the VXLAN network identifier. The kernel encapsulates it and sends it from the node's address.
3. The receiving node's device decapsulates it. Its `@tc_ingress` checks that the inner source is an address the node map files under the node the packet came from -- a node vouches for its own pods and nothing else -- and that the identity is not host, then stamps the identity on the packet (the skb mark) and delivers it to the pod's veth.
4. The pod's own `@tc_egress` judges its ingress policy with the sender read as `ident(pkt.src_ip, ipcache, tunnel)`: the identity the tunnel carried. The receiving node needs no ipcache entry for the remote pod, and an entry that is stale or wrong does not change the verdict.

Replies take the same way back. Nothing of a pod's address appears on the network between the nodes outside a VXLAN header, which is why the pod ranges need not be routable there. Masquerade is unchanged: a packet leaving the cluster is not for the tunnel, and an encapsulated packet leaves the uplink from the node's own address. A NodePort sent on to another node's backend (`snat_remote`) finds the route into the device and is encapsulated like the node's own traffic.

Switching modes is a ConfigMap change and a rollout of the DaemonSet: the routes are replaced in place, and the generated policy (which gains or loses the tunnel zone) is compiled once per node. Pods keep their MTU until they are recreated, so going to `tunnel`, recreate them.

The node side of the veth is `f` and 12 hex digits of SHA-256(container ID / interface), so DEL finds it from the environment alone, and so an operator can tell f's veths from anyone else's.

### IPv6 (dual stack)

On a dual-stack cluster -- kind's `ipFamily: dual`, kubeadm with a pod and a service subnet of each family -- every node has an IPv6 podCIDR beside its IPv4 one (`Node.spec.podCIDRs`). With `routing: native`, f gives every pod an IPv6 address too and polices it as it polices IPv4. Nothing is configured: the agent sees the IPv6 podCIDRs.

- **Addressing.** The agent's conflist carries the node's IPv6 podCIDR as a second host-local range set, so f-cni allocates one address of each family per pod (`last_reserved_ip.1` beside `.0` in the same directory). The pod gets its IPv6 address as a `/128` (no duplicate-address detection: IPAM made it unique), the gateway `fe80::1` as a link route, the default via it, and a **permanent** neighbour entry mapping `fe80::1` to the MAC of the node's side of the veth -- the IPv4 arrangement, with a link-local gateway that exists nowhere. The node reaches the pod through a `/128` route on the veth **and a permanent neighbour entry for the pod's address**, so neither side ever sends neighbour discovery across the veth and nothing a pod's policy isolates can stand between the node and its pod. The ADD result, the record the agent relabels from and `endpoint attach` carry both addresses; the source check admits each.
- **Routing.** Each other node's IPv6 podCIDR is routed via that node's IPv6 InternalIP, with the agent's protocol number (249), as IPv4 is; the uninstall removes both families' routes. The node must forward IPv6 (`net.ipv6.conf.all.forwarding=1`, which kubeadm already requires of a dual-stack node and kind sets). The agent checks it at each pass; it raises it where it can and otherwise logs an error once -- its own container's `/proc/sys` is read-only.
- **Identities and policy.** A pod's IPv6 address carries its identity, in `ipcache6`; the nodes' IPv6 addresses are host / remote-node; an IPv6 ipBlock gets prefix identities in `cidrcache6` as an IPv4 one does in `cidrcache`. Every address check of [the generated policy](#the-generated-policy) is written for both families, so a NetworkPolicy allows exactly the same pairs over IPv6 as over IPv4, and an ipBlock only its own family's. A cluster with no IPv6 podCIDR gets the IPv4 text, byte for byte, it always did.
- **Conntrack.** Both pod hooks parse IPv6, which is what makes fwl track IPv6 flows (`conntrack6`): replies, retransmissions and ICMPv6 errors about a flow are judged as for IPv4. `fd` ages both maps with one rule.
- **Services.** A dual-stack Service's IPv6 ClusterIP is f's as its IPv4 one is ([Services](#services)): the agent writes it into `services6` and the Service's IPv6 EndpointSlice into `svc_backends6`, the pods' zone names both (`services = services services6 = services6`), and a pod's packet to it is translated at its own veth before any rule reads it -- so the sender's egress policy and the backend's ingress policy are judged on the backend pod over IPv6 exactly as over IPv4. The node's own IPv6 sockets and hostNetwork pods are translated by `connect6` / `sendmsg6` / `recvmsg6` / `getpeername6`. Session affinity, `internalTrafficPolicy: Local`, hairpin, the service-proxy-name and headless labels, and the refusal of a Service with no endpoint (ICMPv6 port unreachable back into the pod) all hold for IPv6. With `nodeports: "1"`, each node's IPv6 InternalIP serves the NodePorts too, with the same `externalTrafficPolicy` as IPv4: `Local` this node's endpoints, each seeing the client's own address; `Cluster` every endpoint, one on another node reached from this node's IPv6 address (the uplink's IPv6 source NAT, below). The IPv6 tables and programs exist only on a dual-stack cluster: an IPv4-only one gets the bundle it always did.
- **Leaving the cluster.** A pod's IPv6 packet to an address outside the cluster leaves its node with the node's IPv6 InternalIP, as its IPv4 one leaves with the IPv4 address ([masquerade](#leaving-the-cluster-masquerade)): the uplink zone has `masquerade6 = cluster6`, a set of every node's IPv6 podCIDR and IPv6 address and the IPv6 ranges of `cluster-cidrs`. On by default wherever IPv4 masquerade is; `masquerade6: "0"` for a network that routes the IPv6 pod CIDRs to the nodes (below).

**What IPv6 does not do yet**, and how it fails:

| | what happens | phase |
|---|---|---|
| an IPv6 TCP connect to a Service with no endpoint | refused, but after the SYN's first retransmission (about 1 s), not at once: the ICMPv6 error reaches the client while its own `connect()` still holds the socket, and the kernel's IPv6 TCP drops it (`TcpExtLockDroppedIcmps`); the retransmitted SYN's is taken. UDP and IPv4 are refused at once. | -- |
| `routing: tunnel` | carries IPv4 only. On a dual-stack cluster in tunnel mode pods get IPv4 only, the agent logs it once, and an IPv6 ipBlock matches nothing. | 3 |
| an IPv6-only cluster | not supported: f-cni needs an IPv4 range. | -- |

`ipv6: "0"` in `f-cni-config` (`f-agent --no-ipv6`) gives pods IPv4 only on a dual-stack cluster.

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

**Numbered cluster-wide.** With a tunnel the sender's identity travels in the packet and the receiving node's policy is judged on it, so "300" must mean the same label set on every node. The numbering is one ConfigMap, `kube-system/f-identities`: for each label set (the four parts of the key above) a digest of its canonical form, holding its number, and `next`. An agent that meets a label set with no number writes the next one by compare-and-swap on the ConfigMap's `resourceVersion`; on a conflict it re-reads, and adopts a number another node gave first. So two nodes never give one label set two numbers or two label sets one, whichever node sees a pod first. Every new label set an agent meets in one pass is one write.

- Numbers run from 256 to 2^24-1, a VXLAN network identifier; the reserved identities (0 world, 1 host, 2 remote-node, 3 init) are unchanged.
- A label set no pod in the cluster has had for ten minutes is forgotten by one agent, the one on the node whose name sorts first. Numbers are not reused before the counter wraps, so a node that has not yet seen the removal meets no other label set under the old number.
- ipBlock identities (0x01000000 and up) stay each node's own, in `/var/lib/f/agent/identities.json`: they are read from the node's cidrcache by address and never travel.
- If the API cannot be read, the agent keeps the last numbering it saw; a pod whose label set has no number yet stays `init` (isolated) until one is written.

Why a ConfigMap. A hash of the label set needs no writer, but 2^24 numbers and a few thousand label sets collide (the birthday bound passes 1% at about 580 label sets), and resolving a collision consistently needs an arbiter -- which is an allocation. A CRD per identity, Cilium's CiliumIdentity, is a CRD to install and upgrade, RBAC on a new API group and a watch per object for what is, at this size, one small map. One ConfigMap holds about 25,000 label sets in its 1 MiB, an atomic update covers a batch, and RBAC narrows `update` to that one name; the CRD remains the way past that size. Native routing uses the same numbering (`--identities node` keeps the old per-node one, which `routing: tunnel` refuses): one code path, and every node shows the same number for the same pod.

Upgrading from a release that numbered per node renumbers once: every pod is relabelled in a burst of table writes and endpoint relabels on each node, with no compile.

## Policy

### The generated policy

The agent turns every NetworkPolicy in the cluster into **one** fwl policy (`/var/lib/f/agent/policy/<version>.fw`), whose rules name tables and nothing else:

| table | kind | holds |
|---|---|---|
| `ipcache` | `cidr4`, `value = ident` | every pod's `/32` and its identity; the nodes' addresses as host / remote-node |
| `cidrcache` | `cidr4`, `value = ident` | one identity per prefix any ipBlock names (declared only when one does) |
| `ipcache6` | `cidr6`, `value = ident` | dual stack only: every pod's IPv6 `/128` under the identity of its IPv4 address; the nodes' IPv6 addresses as host / remote-node |
| `cidrcache6` | `cidr6`, `value = ident` | dual stack only: one identity per prefix any IPv6 ipBlock names (declared only when one does) |
| `services` | `service` | one frontend per ClusterIP and port: `<ip>:<port>/<proto>=<number>[+affinity]` |
| `svc_backends` | `backend` | `<number>/<address>:<port>` per ready endpoint |
| `svc_affinity` | `affinity` | `<number>=<seconds>`: each `sessionAffinity: ClientIP` frontend's `timeoutSeconds`, both families (declared only while some Service has ClientIP affinity) |
| `cluster` | `cidr4` | every node's podCIDR and InternalIP, and `cluster-cidrs`: never masqueraded (declared only with masquerade on) |
| `nodes` | `cidr4`, `value = ipv4` | every node's podCIDR and InternalIP, mapped to the node's InternalIP: where the tunnel sends a packet, and which node a decapsulated one must come from (declared only with `routing: tunnel`) |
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

With `routing: tunnel` the receiver's ingress rules read a pod peer as `ident(pkt.src_ip, ipcache, tunnel) in s_peer` -- the identity the tunnel carried, for a sender on another node -- and the tunnel zone of [Routing between nodes](#routing-between-nodes) is added. The sender's hook still reads destinations by address: a remote pod's identity is in the ipcache because every node watches every pod.

On a dual-stack cluster every check that reads an address is written once per family -- `ident(pkt.src_ip6, ipcache6)` beside `ident(pkt.src_ip, ipcache)`, a second sender-side ingress rule guarded by `ident(pkt.dst_ip6, ipcache6) in iso_in`, and `allow if ident(pkt.src_ip6, ipcache6) == 1` for the node -- while the checks that read no address (`pkt.endpoint`, the ports, an "any" peer) are shared; an ipBlock is written only for its own family. Both hooks then parse IPv6, so conntrack tracks IPv6 flows too (`conntrack6`, docs/FWL_V04_SPEC.md § Conntrack): a reply is admitted on IPv6 exactly as on IPv4.

One rule of a policy is `(pkt.endpoint in s_subject and ident(pkt.src_ip, ipcache) in s_peer and pkt.proto == tcp and pkt.dst_port == 80)`, read from whichever side of the connection the hook is on. Nothing is attached to the node's own interfaces: what arrives there is the stack's until it is delivered to a pod's veth, where the pod's `@tc_egress` program judges it.

### Source addresses

A pod may send only from the addresses f-cni gave it, one per family. The zone's source check -- on by default for every endpoints zone, `docs/FWL_V04_SPEC.md` "Source addresses" -- runs in the pod's `@tc_ingress` program before any rule and drops, and counts in `fwl_ep_guard`, a frame whose source is not the address `fd` recorded for **that veth** at `endpoint attach ... ip`. ARP must claim the pod's own address (or be a probe from 0.0.0.0); IPv6 link-local and `::` sources are let through to the node only (neighbour discovery, router solicitation, duplicate-address detection); VLAN tags and other EtherTypes are dropped. A pod has no DHCP: f-cni assigns its address.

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

The agent watches Services and EndpointSlices (`agent/f_agent/services.py`). Each ClusterIP and port is a frontend (an IPv6 ClusterIP's in `services6`, its IPv6 EndpointSlice's endpoints in `svc_backends6`, on a dual-stack cluster) with a service number of its own (kept in `/var/lib/f/agent/services.json`), `+affinity` for `sessionAffinity: ClientIP`; each ready endpoint at the slice's port for that port's name is a backend (terminating-but-serving endpoints only when none is ready). A Service with no endpoint keeps its frontend, and its connections are refused: a pod gets ICMP port unreachable from the ClusterIP (its connect fails with `ECONNREFUSED`, as under kube-proxy), the node's own sockets get `EPERM`, and a NodePort with no backend drops. `internalTrafficPolicy: Local` limits a ClusterIP to the endpoints on the client's own node (each node's tables are its own), terminating ones standing in when none is ready, and refuses when there are none. A Service labelled `service.kubernetes.io/service-proxy-name` (it belongs to another proxy) or `service.kubernetes.io/headless` is left alone, as kube-proxy leaves it. Scaling, a rollout, a new Service: a `table batch`, backends before their frontend and frontends removed before their backends, and never a compile. `fd` derives each service's selection table from the backends; removing a backend moves only that backend's flows, and adding one moves no established flow.

**The node's own sockets.** The kubelet, a hostNetwork pod, `f-agent` itself: none of them has a veth, so none of their packets meets that translation. The policy's pods zone also has `sockets = host` (docs/FWL_V04_SPEC.md § The node's own sockets), and `fd` attaches four cgroup programs to the node's root cgroup (mounted into its container at `/host/sys/fs/cgroup`): a `connect()` or `sendto()` to a ClusterIP or a NodePort frontend goes to one of its backends instead, chosen by the same selection over the same tables, and `getpeername()` and `recvfrom()` give the frontend back, so a resolver checking where its answer came from is satisfied. Only sockets in the node's own network namespace are translated this way; a pod's socket is in the pod's namespace and stays with its veth. The packets then carry the backend and the node's own address, so the backend's NetworkPolicy judges them as the node's: host on the backend's node, which is always admitted (below), and remote-node on another, which a policy admits only by an ipBlock covering the node -- through the tunnel as natively, where the node's own address is carried as remote-node. A Service with no backend refuses the connect at once (EPERM). `socket-lb: "0"` in `f-cni-config` turns it off; kube-proxy then has to serve the node.

**LoadBalancer addresses and externalIPs** (with `nodeports: "1"`, below). Each address in a LoadBalancer's `status.loadBalancer.ingress[].ip` and each of a Service's `spec.externalIPs`, at the Service port, is a frontend of its family, as kube-proxy makes one: a packet to it is translated where it meets f -- on the uplink of the node a load balancer or a router sent it to, at a pod's veth, at the node's own sockets. Who writes the status is the cluster's business: a cloud controller manager, MetalLB, or anything else ([loadbalancer.md](loadbalancer.md)). What f reads:

- **`ipMode: Proxy`**: the load balancer proxies, so traffic to its address must reach it. The address is no frontend, as under kube-proxy, and a pod's packet to it leaves for the load balancer.
- **A `hostname` and no `ip`** (AWS): no frontend, as under kube-proxy, which reads only entries with an address. Such a load balancer reaches the nodes at the node port, which f serves with the Service's `externalTrafficPolicy` and health-check node port ([loadbalancer.md](loadbalancer.md#a-hostname-and-no-address-aws)).
- **`externalTrafficPolicy: Cluster`** with no source ranges: a ClusterIP's twin, every backend from anywhere; a backend on another node is reached from this node's address, as a `Cluster` NodePort's is.
- **`loadBalancerSourceRanges`** (LoadBalancer addresses only, as kube-proxy reads them): a source outside every range is dropped -- from the wire and from a pod alike, as kube-proxy's firewall chain drops it -- and counted (slot `filtered` of the pinned `fwl_svc_stats`, `bpftool map dump pinned /sys/fs/bpf/f/fwl_svc_stats`). The node's own processes, which reach the address through the socket programs, are not filtered: kube-proxy admits a node only when its address is in a range.
- **`externalTrafficPolicy: Local`**: a client outside the cluster reaches the backends on the node it arrived at, and the backend sees its address; a node with none drops it, which is why a load balancer asks the health-check node port first. A client inside the cluster -- a pod on any node, the node itself -- is short-circuited, as kube-proxy does: it reaches the backends a ClusterIP would (by its `internalTrafficPolicy`), so a pod on a node with no backend still reaches its own LoadBalancer.

Both of the last two are one decision by source, taken in the datapath before the backend is chosen: the frontend is marked `+origins` and an origin table holds, per frontend, prefixes and the number of the backends each reaches (docs/FWL_V04_SPEC.md § Services, "Origins"): the ranges, and with `Local` every node's pod CIDR and this node's addresses to every backend and the rest to this node's. The origin tables join the policy while some frontend needs them -- the first such Service compiles once on every node, and the last one's removal once more -- and everything else is table writes: a new address, a changed range, a scale event.

**The health-check node port.** A LoadBalancer with `externalTrafficPolicy: Local` has a `healthCheckNodePort`, which a cloud load balancer asks every node before it sends traffic. With no kube-proxy, `f-agent` answers it on the node's host network, both families, exactly as kube-proxy does: `200` when the node has a ready endpoint of the Service and `fd` answered the agent's last pass, `503` otherwise -- terminating endpoints do not count, so a node whose last pod is shutting down is drained -- with kube-proxy's headers (`X-Load-Balancing-Endpoint-Weight`) and JSON body (`localEndpoints`, `serviceProxyHealthy`). The port is opened when the Service appears and closed when it goes. Nothing of f's touches it: it is no frontend, and the uplink's rules allow.

**ClientIP affinity** honours `sessionAffinityConfig.clientIP.timeoutSeconds`, 10800 (three hours) unless the Service says otherwise. Each frontend of a `ClientIP` Service is marked `+affinity` and has its timeout in `svc_affinity`, and the datapath remembers, per frontend and client address, the backend that client was given (`fwl_svc_aff`, docs/FWL_V04_SPEC.md § Services, "Affinity timeouts"). A client keeps that backend while it keeps using the Service -- every packet refreshes it, so a long-lived connection keeps its client -- and once it has been silent for longer than the timeout its next connection may go to another backend; kube-proxy promises no more. A backend that leaves is never kept: its clients are given a live one. The state survives a policy reload and an `fd` restart, as connections do. The node's own sockets share it: a hostNetwork client is one client, by its bound address or the node's. Unlike kube-proxy, a Service's ClusterIP, NodePort and LoadBalancer addresses keep their clients apart -- a client of the ClusterIP and of the NodePort may be given two backends. The table joins the policy while some Service has ClientIP affinity -- the first such Service compiles once on every node, the last one's removal once more -- and a changed timeout is a table write.

A pod reaching itself through its Service (hairpin) is answered from the ClusterIP and is not policed, as a pod talking to itself is not.

An ICMP error about an IPv4 Service flow -- fragmentation needed from a narrower hop, port unreachable from a backend whose socket is gone, time exceeded -- reaches the client as the client's own flow: the datagram it carries is given the ClusterIP (or NodePort) and its port back as its destination, and the error itself the frontend as its source, as a reply has (docs/FWL_V04_SPEC.md § Services). So a pod behind a narrower path to a backend learns the smaller path MTU through the ClusterIP, as under kube-proxy. That holds for a NodePort client too, whether the backend is on this node or, sent on with this node's address, on another. ICMPv6 errors about an IPv6 Service flow are not translated yet.

**IP fragments** are translated, in both families (docs/FWL_V04_SPEC.md § IP fragments): a UDP request or reply larger than the path -- a 2000-byte datagram on a 1500-byte network, which its sender sends as fragments -- reaches the backend through the ClusterIP, NodePort or LoadBalancer address and comes back from it, and so does a pod's large datagram or ping through masquerade. The first fragment carries the ports; the datapath remembers them for the datagram (`fwl_frag`, keyed by both addresses and the IP identification) and translates the later fragments as it translated the first. A later fragment that arrives before its datagram's first is passed on untranslated and its datagram is lost (the sender's retry recovers it), and a NetworkPolicy that admits by port still drops a later IPv4 fragment and every IPv6 fragment, which carry no port it can read.

### Without kube-proxy

f translates every pod's Service traffic at its veth and the node's own at its sockets, so a cluster needs no kube-proxy at all (kind: `networking.kubeProxyMode: none`; kubeadm: `--skip-phases=addon/kube-proxy`). Where kube-proxy still runs it sees neither: f has translated both before its rules could.

- **The API server.** `f-agent` runs on the host network and reaches the API through the `kubernetes` Service's ClusterIP like any process of the node -- so it follows the API server through its EndpointSlice, wherever it moves, rather than one configured address. A **new** node's `fd` has no frontend yet, and the frontends are written from the API: set `api-host` (an IP -- the agent's DNS is the cluster's, itself a Service) and `api-port` in the `f-cni-config` ConfigMap (`F_API_HOST` / `F_API_PORT`). Before its first list, an agent whose `fd` holds no `kubernetes` frontend writes `api-host:api-port` as that frontend's one backend, under the number the frontend will keep; the first sync replaces it with the EndpointSlice's. `fd`'s tables are files kept across restarts, so a node that has run once never needs the seed again: `tests/e2e/kind_socklb.py` points `api-host` at an address where nothing answers, restarts every agent, and each lists through the ClusterIP. `api-host` is also tried when the ClusterIP does not answer. Without socket-level Services (`socket-lb: "0"`) it is the agent's only address, as before.
- **NodePorts, LoadBalancer addresses and externalIPs:** `nodeports: "1"` in the same ConfigMap; LoadBalancer addresses and externalIPs are described [above](#services) and need it too, because what reaches them from outside meets the uplink's translation. The uplink zone (below) gets `services = services` and `snat_remote = on`, and the agent writes `<node address>:<nodePort>` frontends. `externalTrafficPolicy: Local`: this node's backends only, the backend sees the client's own address, and a node with none refuses the port -- a pod's packet included, as kube-proxy refuses it -- except for the node itself (its processes, hostNetwork pods), which reaches every backend a ClusterIP would: kube-proxy's short circuit for `--src-type LOCAL`. The frontend is classified by source with origins, as a `Local` LoadBalancer address is ([above](#services)), this node's addresses its only inside sources, so the first `Local` NodePort compiles once. `Cluster` (the default): every backend. One on this node still sees the client; one on another node is reached with **this node's address** as the source, so its reply comes back here to be given the frontend: the uplink's `@tc_ingress` translates the destination, then (after its rules) the source, and sends the packet on by a FIB lookup; the reply is translated back and sent back out the same way (docs/FWL_V04_SPEC.md § Masquerade). The node's own processes reach a NodePort on the node's own address too, through the socket programs. Both nodes' kubelets, the API server, every pod: nothing else changes.
- **Not served without kube-proxy:** a NodePort on `127.0.0.1` (kube-proxy's `route_localnet`); SCTP Services; ICMPv6 errors about an IPv6 Service-translated flow (IPv4's are translated, above). IPv6 ClusterIPs and NodePorts, `Cluster` and `Local`, are f's on a dual-stack cluster.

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
- **ICMP errors** about a masqueraded flow -- fragmentation needed above all, and the other destination-unreachable codes, time exceeded, parameter problem -- are translated back to the pod too, off the datagram they carry: the error's destination and the embedded source and port become the pod's, so the pod's socket takes it and **path-MTU discovery works for a pod behind its node**. Without it a pod's large TCP segments to a server behind a narrower link stall: the router's fragmentation-needed reaches the node, which has no socket for it. An error about a NodePort flow sent on to another node's backend is given its client back and sent back out the same way as the flow's reply. Counted under `nat` in `fctl status` as `icmp_error`.
- **Ports:** 61440-65535, never the pod's own: above Linux's default ephemeral range (32768-60999), so a masqueraded flow never collides with a socket of the node's to the same server. The agent warns at start when the node's `net.ipv4.ip_local_port_range` reaches into it. 4096 ports per server address and port: that many concurrent flows from one node to one `ip:port`.
- **Mappings** are the XDP NAT's: `fwl_nat`, kept across reloads and restarts, swept by `fd`'s collector once the flow's conntrack entry is gone (`fctl status`, `nat`).
- **Turning it off:** `masquerade: "0"` in `f-cni-config`, for a network that routes the pod CIDRs to the nodes: the pod's address then reaches the outside as it is.

**IPv6** (a dual-stack cluster; docs/FWL_V04_SPEC.md § Masquerade, "IPv6"). The same, with `masquerade6 = cluster6` on the uplink: a pod's IPv6 TCP, UDP and ping to an address outside `cluster6` leave from the node's IPv6 InternalIP on a port from 61440-65535, and the replies are translated back. Never masqueraded, whatever the table says: link-local (`fe80::/10`) and multicast (`ff00::/8`). ICMPv6 errors about a masqueraded flow -- packet too big above all -- are translated back to the pod, so path-MTU discovery works for a pod behind its node (IPv6 routers never fragment; a pod that never heard of a smaller link would stall on it). The agent attaches the uplink with the node's IPv6 address beside its IPv4 one; `einheit-f show endpoints` prints it under `zone_addresses6`. Mappings are in `fwl_nat6`, swept by the same collector against `conntrack6`; `show nat` lists both families.

`masquerade6` in `f-cni-config` (`F_MASQUERADE6`, `f-agent --masquerade6`):

| `masquerade6` | IPv6 masqueraded |
|---|---|
| unset (the default) | as `masquerade` says: on unless `masquerade: "0"` |
| `"0"` | never: a pod's IPv6 leaves with its own address |
| `"1"` | always, even with `masquerade: "0"` |

**Why it follows `masquerade` by default.** IPv6 is where the argument for routing pod addresses is strongest -- there is no shortage of them, and many IPv6 networks do route a node's pod prefix to it -- so masquerading IPv6 is a choice and not a necessity. But the default has to work on the cluster that does not say anything, and a dual-stack cluster's pod range is most often a unique local one (kind's and kubeadm's examples, `fd00:10:244::/56`) that nothing beyond the nodes routes: with IPv6 masquerade off by default such a cluster's pods would reach the internet over IPv4 and time out over IPv6, which a happy-eyeballs client hides and everything else does not. Following `masquerade` keeps one rule for both families (a cluster that turned masquerade off because its network routes the pod CIDRs gets neither), and `masquerade6` is there for the network that routes IPv6 pods and not IPv4 ones. Guessing from the prefix (masquerade a unique local range, not a global one) was considered and not done: a global prefix is no proof that anything routes it, and a default that changes with the address plan surprises.

Not translated (docs/FWL_V04_SPEC.md § Masquerade, "Not translated"): a later fragment that arrives before its datagram's first fragment (docs/FWL_V04_SPEC.md § IP fragments); an ICMP error whose embedded datagram is cut short or carries IP options, which names no flow; two pods pinging one address at the same moment, in either family (the second is refused: the echo identifier is not translated).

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
| a LoadBalancer's address, its source ranges or its policy changed | no: `services`, `svc_backends` and `svc_origins` entries |
| the first LoadBalancer address or external IP with source ranges or `externalTrafficPolicy: Local`, or the last one going | yes, one: the origin tables join or leave the policy |
| a NetworkPolicy created, deleted, or its selectors, peers or ports edited | yes, one |
| a pod whose named port (used by a policy) has a number no other pod had | yes, one |

A compile is logged by the agent (`policy: compiling <version> (<reason>)`) and by `fd` (`reload: ok version=`), once per node. The e2e counts the latter.

### The order of writes

Pod churn is one `table batch` of everything added -- selectors, then the isolation sets, then the address caches, so the datapath never reads an identity no selector holds yet -- then the endpoint relabels, then one batch of everything removed in the reverse order. A policy change first brings every table both bundles have up to date, letting the isolation sets only **lose** members (a pod the new policy stops isolating is let go now; one it newly isolates waits for the rules that let its allowed traffic through), then writes the new tables' files full, compiles, loads, and completes. What `fd` holds is learned at start from the running bundle's manifest and the tables' own files, which are authoritative.

### What is not enforced

- **SCTP.** fwl has no SCTP match. A port with protocol SCTP allows nothing, and the agent logs a warning naming the policy.
- **IPv6 where the pods have none.** On a cluster with no IPv6 podCIDR, with `routing: tunnel` or with `ipv6: "0"`, pods get IPv4 only and an IPv6 ipBlock matches nothing, with a warning. On a dual-stack cluster an IPv6 ipBlock is enforced like an IPv4 one ([IPv6](#ipv6-dual-stack)).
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

- **Services, as root:** `tests/system/test_services.py` -- the real `fd` in a node namespace, pods on veths, no kube-proxy and no iptables: TCP through a ClusterIP spread over three backends, UDP answered from the ClusterIP, NetworkPolicy judged on the backend, scale down and up with a connection held across both and no recompile, a backend behind the uplink, hairpin, no backend refused, affinity, reload and SIGKILL keeping the connection, a NodePort to a local backend that sees the client, ClientIP affinity with a timeout of a few seconds (a client in use stays, one silent past the timeout moves, and a reload keeps it where it moved), and a 60000-byte upload through a ClusterIP to a backend behind a 1280-byte route, which completes because the node's fragmentation needed reaches the client with the ClusterIP restored.
- **A cluster without kube-proxy:** `tests/e2e/kind_services.py`, kind with `kubeProxyMode: none`, two nodes: no kube-proxy pod and no `KUBE-SERVICES` rule on either node, CoreDNS reaching the API server through the `kubernetes` ClusterIP; pods on both nodes reaching a Service by ClusterIP and by DNS name, answered by every replica; scaling 2 -> 4 -> 1 -> 3 with the answers following the running replicas within about 2 s and no compile; a NetworkPolicy on the backends enforced through the Service as directly, one compile per node; a NodePort with `externalTrafficPolicy: Local` answered on each node by that node's backend, which saw the other node's address; ClientIP affinity; hairpin; a Service with no endpoint refused; a `timeoutSeconds: 5` Service keeping a pod on one backend while it fetches every second and moving it after a silence, a changed timeout compiling nothing. 9/9 on 2026-12-01.
- **Masquerade and NodePort to another node, as root:** `tests/system/test_masquerade.py` -- the real `fd` on node A, a second node B with a pod and no `fd`, a router and an "internet" host behind it that routes nothing back to the pods: a pod reaches the internet host over TCP, UDP and ping, which sees node A; pod -> pod on node B keeps the pod's address; a pod whose egress policy forbids the internet does not reach it and nothing is masqueraded for it; NodePort via node A reaches the backend on node B (TCP and UDP), which sees node A, and the client is answered from the frontend; a NodePort to a backend on node A keeps the client; `fd` reports the zone's address, the tally and the NAT collector; a reload and an `fd` SIGKILL keep a masqueraded connection; a pod's 60000-byte upload over a 1280-byte link completes because fragmentation needed is translated back to it. 12/12 under tcx and clsact with `--ipv4-only`.
- **Masquerade and `externalTrafficPolicy: Cluster` in a real cluster:** `tests/e2e/kind_masq.py`, kind with `kubeProxyMode: none`, two nodes, and "the internet": a container on kind's docker network that is no node and routes nothing back to the pods. Every node attached its uplink with its own address and holds every podCIDR and node in its `cluster` table; pods on both nodes reach the internet host over TCP and UDP from their node's address on a port from 61440-65535, and ping it; pod -> pod across nodes keeps the pod's address; a pod whose egress policy allows only the cluster does not reach the internet host while one whose policy names the host's /32 does; a NodePort with `externalTrafficPolicy: Cluster` via the node without a backend is answered by the other node's, which sees the first node's address, and via the backend's own node keeps the client; with `Local` the node without a backend refuses and the other keeps the client; none of it compiles; and path MTU: with the other node routing a far range into a 1280-byte link, a pod's 1400-byte ping there draws fragmentation needed to its node's address, and the pod's own routing cache then holds MTU 1280 -- the error reached it, translated back (red with the compiler before IPv4 errors were translated). 9/9 on 2026-12-01.
- **With kube-proxy still installed:** `tests/e2e/kind_cni.py` against the same images, 9/9 on 2026-11-30 -- ClusterIP and DNS through f's translation (kube-proxy bypassed), egress policy toward the DNS pods through the kube-dns ClusterIP, every fd restarted with 331 allowed probes and none failed. Both rerun against the masquerade build (masquerade on by default) on 2026-11-30: `kind_services.py` 8/8, `kind_cni.py` 9/9 (476 allowed probes through every fd restart, none failed).

- **Encapsulation, as root:** `tests/system/test_encap.py` -- two nodes as network namespaces, each running the real `fd`, joined only through a router on two subnets that routes no pod range, each with a VXLAN device in the tunnel zone. No way across before the tunnel zone is attached; frontend reaches the api pod across the nodes and api sees the pod; what the router carried was VXLAN between the nodes' addresses with VNI 1000 one way and 2000 back and no pod address outside it; another pod is refused, and still is when the receiving node's ipcache claims its address is frontend's; ping both ways; 300 KB across at an MTU of 1450; VXLAN forged from the router claiming frontend's identity refused (`bad_source`); a node dropped from the other's node map at runtime refused and restored with no recompile. 10/10 under tcx and clsact.
- **Encapsulation in a real cluster:** `tests/e2e/kind_encap.py`, kind with `kubeProxyMode: none`, two nodes, `routing: tunnel`, NodePorts on. Each node made `f_vxlan` (collect_md, UDP 8472, MTU 1450 on a 1500-byte eth0), routes the other podCIDR into it, and gives pods MTU 1450; `f-identities` numbered every label set and both nodes' ipcaches agree on every pod; pod -> pod across the nodes by IP, ClusterIP and DNS; `tcpdump` on a node's eth0 saw only VXLAN between the two nodes' addresses, the VNI the sending pod's identity, and no un-encapsulated pod packet; masquerade to an outside host and a NodePort (`Cluster`) via the node without the backend across the tunnel; a NetworkPolicy by identity enforced on the node and across; the server's node's ipcache rewritten to swap two remote clients' identities changed no verdict; 2 MB across the tunnel; nothing compiled but the policy. 9/9 on 2026-11-30. The native-routing tests rerun against the same images, with identities now numbered cluster-wide: `kind_cni.py` 9/9, `kind_services.py` 8/8, `kind_masq.py` 8/8.

- **The node's own sockets, as root:** `tests/system/test_socklb.py` -- the real `fd` in a node namespace, pods on veths, a second node behind the uplink, and the socket programs on a cgroup the test makes for the run and removes. A node process in that cgroup reaches a ClusterIP over TCP from all three backends, each seeing the node's address while `getpeername()` says the ClusterIP; UDP is answered from the ClusterIP, unconnected and connected; a hostNetwork pod's process in a child cgroup is translated too; the per-packet translation counted none of it (37 connects and a datagram through the socket programs); a pod's process in the same cgroup is translated at its veth, not the socket; a node process outside the cgroup is not translated; an isolated backend admits the node as host, refuses it once the node's address reads remote-node, and admits it again with remote-node selected; a backend on the other node sees the node's uplink address; no backend refuses at once (EPERM); a scale-down and a reload keep a held connection, the reload and a SIGKILL + restart replacing the programs in place with one per hook, and the node keeping its ClusterIPs while `fd` is dead; a clean stop takes them off. 14/14 under tcx and clsact.
- **The node's own sockets in a real cluster:** `tests/e2e/kind_socklb.py`, kind with `kubeProxyMode: none`, two nodes, NodePorts on. Every node's `fd` has its four programs on the node's root cgroup; each agent seeded the `kubernetes` frontend from `api-host` and lists through `10.96.0.1:443`; `curl` on each kind node reaches a ClusterIP answered by all four replicas on both nodes, each seeing the node's own address, and a NodePort on the node's own address; a hostNetwork pod reaches the ClusterIP and resolves the Service by name through CoreDNS's ClusterIP; the kubelet's HTTP readiness probe aimed at a ClusterIP passes and one at a ClusterIP with no endpoint does not; with a frontend-only NetworkPolicy each node reaches the backend pinned to it and not the other node's, and with one node's `/32` added as an ipBlock that node reaches both; with `api-host` pointing where nothing answers, every restarted agent lists through the ClusterIP and a Service made afterwards is translated from the node. 7/7 with `routing: native` and 7/7 with `routing: tunnel` on 2026-11-30. Rerun against the same images, with the node's sockets translated by default: `kind_services.py` 8/8 (no kube-proxy), `kind_cni.py` 9/9 (kube-proxy installed; 479 allowed probes through every `fd` restart, none failed).

- **Dual stack in a real cluster:** `tests/e2e/kind_dualstack.py`, kind with `ipFamily: dual` (pod subnets `10.244.0.0/16,fd00:10:244::/56`), two nodes, `routing: native`, kube-proxy installed. kind_cni.py's IPv4 checks 1-8 on the dual-stack cluster, unchanged (392 allowed probes through every `fd` restart, none failed); every pod and CoreDNS with an address of each family from its node's podCIDRs, both held by `fd`; pod -> pod over IPv6 on one node and across (12/12, 6 cross-node); a NetworkPolicy admitting the same 6 of 12 pairs over IPv6 as over IPv4, and still after every agent restarted, with no compile; an IPv6 ipBlock with an except admitting every client over IPv6 but the excepted `/128`, and none over IPv4; a pod sending from another pod's IPv6 address dropped at its own veth and counted (`spoofed.src6`) while its own address connects; an IPv6 ClusterIP answered through kube-proxy for an unisolated client and refused to one whose egress policy names only DNS; the uninstall leaving no conflist, plugin or route of either family. 16/16 on 2026-11-30. `agent/tests/test_dualstack.py` runs every truth table of the oracle's corpus over IPv6 as well. The upstream NetworkPolicy suite on a dual-stack cluster (`kind_conformance.py --dual-stack`): 46 passed, 0 failed ([conformance.md](conformance.md)). The IPv4-only cluster, against the same images: `kind_cni.py` 9/9 (487 allowed probes through every `fd` restart, none failed).

- **IPv6 Services, as root:** `tests/system/test_services.py` gives every pod an IPv6 `/128` beside its `/32` and names `services6` on both zones: an IPv6 ClusterIP answered by all three backends, a UDP query answered from it, policy judged on the IPv6 backend, a backend behind the uplink, hairpin, refusal with no backend (TCP and connected UDP, ICMPv6 port unreachable), affinity, an IPv6 connection kept across a reload and an `fd` SIGKILL + restart, and an IPv6 NodePort to a local backend that sees the client -- with the IPv4 checks, 22/22 under tcx and clsact.
- **IPv6 masquerade and NodePort SNAT, as root:** `tests/system/test_masquerade.py` with every pod and node dual-stack and the internet behind the router at an IPv6 address too: a pod reaches it over IPv6 TCP, UDP and ping6 from node A's IPv6 address; pod -> pod across nodes keeps the pod's IPv6 address; IPv6 egress policy is judged on the pod and nothing is masqueraded for the denied one; an IPv6 NodePort via node A reaches node B's backend from node A's IPv6 address (TCP and UDP) and one to a local backend keeps the client; a pod's 60000-byte upload over a 1280-byte link completes because packet too big reaches it; `zone_addresses6`, and an IPv6 connection held through a reload and an `fd` SIGKILL. With the IPv4 checks, 21/21 under tcx and clsact.
- **IPv6 masquerade in a real cluster:** `tests/e2e/kind_masq.py --dual-stack`, kind with `ipFamily: dual` and no kube-proxy: the IPv4 checks 1-9, then every uplink with its node's IPv6 address and every IPv6 podCIDR and node in `cluster6`; pods on both nodes reach the internet container's IPv6 address over TCP and UDP from their node's IPv6 address on a port from 61440-65535, and ping6 it; pod -> pod over IPv6 keeps the pod's address; a pod whose egress allows only the cluster does not reach the internet over IPv6, one whose policy names its /128 does; an IPv6 NodePort with `Cluster` via the node without the backend is answered by the other node's, which sees the first node's IPv6 address, and via the backend's node keeps the client; with `Local` the node without a backend refuses; none of it compiles. 17/17 on 2026-12-01. `kind_masq.py` on IPv4 only, the same images: 9/9. `kind_dualstack.py --no-kube-proxy` against the IPv6 source NAT images, its S6 now expecting an IPv6 NodePort `Cluster` answered by every node: 25/25 (a first run failed D7 once, one node's agent routes of both families left after the uninstall; not reproduced).
- **IPv6 Services in a real cluster, no kube-proxy:** `tests/e2e/kind_dualstack.py --no-kube-proxy`, kind with `ipFamily: dual` and `kubeProxyMode: none`, two nodes, NodePorts on. kind_cni.py's IPv4 checks 1-8 and D1-D5 above on the same cluster; every `fd` with its eight socket programs on the root cgroup; a dual-stack Service's IPv6 ClusterIP reached from a pod, from each kind node (`curl`) and from a hostNetwork pod, every replica answering and seeing the client's own IPv6 address (the pod's, the node's InternalIP), with CoreDNS answering its AAAA, and its IPv4 ClusterIP alike; IPv6 NodePorts with `externalTrafficPolicy: Local` and `Cluster` answered from the other node by the addressed node's backend, which saw the client; a `Cluster` NodePort whose only backend is on one node answered over IPv4 by both nodes and over IPv6 by the backend's node only, as documented; IPv6 affinity; an IPv6 ClusterIP with no endpoint refused (in 1.1 s, after the SYN's retransmission); egress policy through the IPv6 Service refused for a pod allowed only DNS and allowed once it admits the server pods; IPv6 hairpin; and the uninstall. 25/25 on 2026-11-30. The upstream suites on a dual-stack cluster with no kube-proxy (`kind_conformance.py --dual-stack`, the dual-stack specs included): NetworkPolicy 46 passed, 0 failed; Services 42 passed, 3 failed (the single-stack result); DualStack 15 passed, 7 failed, all seven the IPv6 NodePort to another node's endpoint ([conformance.md](conformance.md)). The IPv4-only cluster, against the same images: `kind_services.py` 8/8.
- **LoadBalancer addresses, as root:** `tests/system/test_services.py`, its frontend tables naming origin tables, and the other node standing in for the outside: a `Local` LoadBalancer address reached from the outside by the local set's backend, which sees the outside's address, while a pod reaches the other backends; a ranged address dropping the outside and a pod (counted `filtered`) until the outside's /32 is written at runtime, and still the pod after; an external IP from the outside and from a pod; the first two over IPv6 -- with the checks above, 27/27 under tcx and clsact.
- **LoadBalancers in a real cluster, no kube-proxy:** `tests/e2e/kind_loadbalancer.py`, kind with `ipFamily: dual` and `kubeProxyMode: none`, two nodes, NodePorts on, each LoadBalancer's status written with `kubectl patch --subresource=status` and an "outside" container on kind's network routing the addresses to a node. Every node held the addresses and the external IP as frontends of both families, the `Local` and ranged ones `+origins`, after one compile per node; a `Cluster` address from the outside, via the node without the server SNATed to that node's address and via the server's node keeping the client, both families; a `Local` one kept the client via the server's node and was unanswered via the other; the health-check node port answered 200 with `localEndpoints: 1` on the server's node and 503 with 0 on the other, over IPv4 and IPv6; source ranges admitted the outside and not a pod, and once moved elsewhere dropped the outside, with no compile; an external IP from the outside and from a pod; the `Local` address reached in the cluster by a pod (seen as itself) and by the node without the server; an `ipMode: Proxy` address no frontend anywhere; a changed address answering, the old one gone, with no compile; and every Service deleted: no address left, the origin tables compiled out, the health-check port closed on both nodes. 10/10 on 2026-12-01. The upstream suites with the LoadBalancer and externalIP specs no longer skipped: Services 45 passed, 2 failed (the affinity timeout), on a single-stack and on a dual-stack cluster ([conformance.md](conformance.md)).
- **Google Kubernetes Engine:** a GKE Standard cluster (1.36, Container-Optimized OS, kernel 6.12), f as its only CNI with kube-proxy as GKE installs it, NodePorts on, `routes: "0"` ([gke.md](gke.md)): the node-pool taint held pods off each node, new ones included, until its agent removed it; pods at MTU 1460; pod to pod across nodes through the VPC's alias ranges; ClusterIP and DNS; NetworkPolicy on a node and across; `Cluster` and `Local` LoadBalancers through Google Cloud's Network Load Balancer; masquerade with GKE's own rule removed; metrics; and the uninstall. The upstream suites (`kind_conformance.py --kubeconfig`): NetworkPolicy 45 passed, 0 failed, and Services 47 passed, 0 failed on three nodes; on two nodes (one Services spec needs three), with kube-proxy installed and with it removed from every node, 45 and 46 passed, 0 failed ([conformance.md](conformance.md#google-kubernetes-engine)). 2026-12-01.

## Operating

**Metrics.** Every node's agent serves Prometheus metrics at `:9890/metrics` -- `fd`'s datapath counters (Services, NAT, conntrack, the source check, reloads) and its own (passes, compiles, table writes, the cluster it sees) -- and the pods carry the `prometheus.io` scrape annotations. With `drop-events: "on"`, `kubectl -n kube-system exec <f pod> -c agent -- f-agent drops` lists the recent NetworkPolicy drops on that node with the pods on both ends and the policies that refused them. [observability.md](observability.md) lists every metric, how to scrape them, and how to read drops.

```
$ kubectl -n kube-system logs ds/f -c agent           # compiles, table writes, relabels
$ kubectl -n kube-system logs ds/f -c fd | grep audit # every table write and endpoint change
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show endpoints
$ kubectl -n kube-system exec ds/f -c fd -- fctl status | jq .sockets      # the cgroup programs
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

- **Services, the rest**: ICMPv6 errors about an IPv6 Service-translated flow; ClientIP affinity kept per frontend rather than per Service port (a client of a ClusterIP and of the same Service's NodePort may get two backends); an IPv6 socket connecting to an IPv4-mapped ClusterIP (`::ffff:10.96.0.10`) is not translated.
- **Encapsulation, the rest**: IPv6 inside or outside the tunnel (phase 3 of IPv6; dual stack is native routing only until then); GENEVE (for anything wider than 24 bits); encapsulating straight from the pod's veth instead of through the node's forward path; encryption (the underlay must not let a host spoof a node's address, as with Cilium's unencrypted VXLAN); a CRD for identities past what one ConfigMap holds.
- **Masquerade, the rest**: ping's identifier (two pods pinging one address at once, in either family).
- **IP fragments, the rest**: a later fragment that overtakes its datagram's first is passed on untranslated, and the datagram is lost; NetworkPolicy reads no port in a later IPv4 fragment or in any IPv6 fragment, so a policy that admits by port drops them; an IPv6 fragment header behind another extension header is not read.
- **IPv6, the rest**: the tunnel (above); an IPv6-only cluster (f-cni needs an IPv4 range on every node, and `services6` needs `services` in the language); SCTP.
- **Per-endpoint source exceptions**: the source check is per zone (`source_check = off`), not per pod; a pod that routes for others needs its own zone.
- **Scale**: rules are walked first-match per packet; the (selector, proto, port) lowering into a lookup map is designed (`docs/FWL_V04_SPEC.md`) and not built. tcx attach costs 50-70 ms per pod.
- **Observability** ([observability.md](observability.md) is what there is: metrics on every node, and NetworkPolicy drops with pods named): allowed-flow records, Hubble-grade export, exact per-namespace drop counts past the drop-event rate, a per-pod spoof tally (`fwl_ep_guard` is per node), drops in `einheit-f`.
- **Conformance**: the upstream NetworkPolicy and Services e2e suites run with `tests/e2e/kind_conformance.py`; the last results and the skip list are in [conformance.md](conformance.md). NetworkPolicy passes 46 of 46 run, Services 47 of 47 (LoadBalancer, externalIP and affinity-timeout specs included); on a dual-stack cluster the same, and the dual-stack specs 22 of 22 (21 before IP fragments were translated, 15 before IPv6 source NAT).
