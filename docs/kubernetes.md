# f as a Kubernetes CNI

`f` can be a cluster's CNI: it gives pods their network and enforces NetworkPolicy, with the same compiled-and-verified datapath it runs on an appliance. This is RELEASE_GAP_MAP.md IV-A2, built on the runtime tables (IV-A1), the tc target attached per pod (IV-A4) and forwarding to endpoints (IV-A3).

**Status: v0, verified on a two-node kind cluster, with and without kube-proxy, natively routed and through a VXLAN tunnel, on Google Kubernetes Engine Standard and on Amazon EKS** (see [Verified](#verified), [gke.md](gke.md) for GKE and [eks.md](eks.md) for EKS). Nodes on one L2 (`routing: native`) or anywhere their addresses reach each other over UDP 8472 (`routing: tunnel`), IPv4, IPv6 for pods on a dual-stack cluster, natively routed or through the tunnel, and IPv6-only clusters, natively routed ([IPv6](#ipv6-dual-stack-and-ipv6-only): addresses, routing, NetworkPolicy, Services and masquerade), Services translated by f itself (ClusterIP, NodePort, LoadBalancer addresses and externalIPs, with either `externalTrafficPolicy`, source ranges and the health-check node port) for pods at their veths and for the node's own processes and hostNetwork pods at their sockets, pods' traffic out of the cluster masqueraded, pod identities numbered cluster-wide. Read [Not done yet](#not-done-yet) before putting it anywhere that matters.

## What runs where

| piece | where | what it does |
|---|---|---|
| `f-cni` | `/opt/cni/bin` on every node, run by the container runtime per pod | the pod's veth, its address from the node's podCIDR (host-local, in process), its routes, and `endpoint attach` in `fd` |
| `fd` | the DaemonSet, privileged, host network | the datapath: one `@tc_ingress` and one `@tc_egress` program, attached to every pod's veth at runtime; four cgroup programs on the node's root cgroup (eight on a dual-stack cluster) that translate ClusterIPs for the node's own sockets |
| `f-agent` | the DaemonSet, beside `fd`, in the compiler image | watches the API; numbers identities (cluster-wide, in the ConfigMap `kube-system/f-identities`); makes the node's VXLAN device in `routing: tunnel`, or its WireGuard device, key and peers with `encryption: wireguard`; translates NetworkPolicies into the entries of two policy tables, and Services and EndpointSlices into the frontend and backend tables; keeps `fd`'s tables and endpoints in step; compiles only when the node's configuration or the cluster's address families or Service features change, never for a NetworkPolicy; answers the health-check node ports of `Local` LoadBalancers |

`deploy/k8s/f-cni.yaml` is the DaemonSet, its RBAC and `fd`'s configuration. The pod's init containers copy `f-cni` onto the node, mount a bpffs at `/sys/fs/bpf` if the node has none, and compile the empty cluster's policy (`f-agent --bootstrap`) so `fd` has a bundle to boot; `fd` and `f-agent` then run side by side. The agent writes the CNI configuration (`/etc/cni/net.d/05-f.conflist`) only once `fd` runs the cluster policy, so the kubelet reports the node's network ready exactly when an ADD can succeed.

The bundle is **endpoints only**: the pods' veths are its hooks, and the node's uplink, attached to an endpoints zone of its own (see [Leaving the cluster](#leaving-the-cluster-masquerade)); `fd` attaches no XDP program. `fd` is armed -- `fctl health` exits 0, `net.ipv4.ip_forward` is 1 -- when the endpoint programs are loaded, before the first pod exists; every pod is policed from its first packet because each attach is all or nothing (`docs/FWL_V04_SPEC.md`, "Attaching at runtime").

The agent runs in the compiler image (`f-compiler`), not in `fd`'s, because it compiles: it is the compiler sidecar of RELEASE_GAP_MAP I-B3, and `fd`'s privileged image stays without a toolchain. It hands `fd` each bundle through `kLoadBundle` (opcode 28; `fctl load <version>`), which stages, applies and commits a bundle already on disk exactly as a reload does after its own compile.

## Installing

Requirements: Linux 6.6 or later on the nodes (tcx; clsact is the fallback) with cgroup v2 (the socket programs; every current distribution and kind), a cluster created with no CNI, a controller manager that allocates node pod CIDRs (`--allocate-node-cidrs`, the default for kind and for kubeadm with a pod subnet) or, where none does, `pod-cidr-pool` in `f-cni-config` ([eks.md § Pod ranges](eks.md#pod-ranges)), and nodes either on one L2 (the default, `routing: native`) or able to reach each other's addresses on UDP 8472 (`routing: tunnel`; see [Routing between nodes](#routing-between-nodes)), or on UDP 51871 with the wireguard module loaded (`encryption: wireguard`; see [Encryption between nodes](#encryption-between-nodes)). kube-proxy is optional: see [Without kube-proxy](#without-kube-proxy).

### In one command

```
$ pip install "git+https://github.com/einheitdev/f#subdirectory=kubectl-f"
$ kubectl f install --platform kind          # or gke, eks
$ kubectl f status
$ kubectl f connectivity test
```

`kubectl f install` reads the cluster, decides the settings for the platform, applies `deploy/k8s/f-cni.yaml` with them and waits until every node runs f, its taint is gone and CoreDNS answers. It refuses a cluster that still runs another CNI, and on a kind cluster without kube-proxy it seeds the agents with the API server's address. It creates and changes nothing in the cloud: the steps only the cloud can take (a node-pool taint, the EKS source/destination check, removing an add-on) are printed with the cluster's own names filled in. `--encryption wireguard` turns on [encryption between nodes](#encryption-between-nodes), `--set KEY=VALUE` sets any `f-cni-config` key, `--image` and `--compiler-image` install other images (for kind, `kind load docker-image` them first), and `--dry-run` prints the objects, the cloud's steps and the equivalent `helm` command, and changes nothing. Run over an installed f with other settings, it rolls the agents, which read `f-cni-config` only when they start (the pod template's `f.einheit.dev/config-hash`); the Helm chart stamps the same hash, so `helm upgrade` with a changed `config:` rolls the agents too.

`kubectl f status` says, node by node, whether the node is Ready, its f pod, the agent's version, whether the NetworkPolicies are in force (and which are not), Services the tables could not hold, and WireGuard peers, and exits non-zero when anything is wrong. It asks each agent's `/status` ([observability.md](observability.md#status)) through `f-agent status` in its container.

`kubectl f connectivity test` deploys a test set into a namespace of its own and removes it afterwards: pod to pod on one node and across, a ClusterIP, the Service's DNS name, a NodePort, a NetworkPolicy that denies one client and admits another, IPv6 on a dual-stack cluster, and with WireGuard the bytes counted on the peer. One PASS, FAIL or SKIP line each. `--conformance` then runs the upstream NetworkPolicy and Services suites against the cluster, as [conformance.md](conformance.md) publishes them. `kubectl f explain ...` runs [`f-agent explain`](explain.md) on the source's node.

`kubectl f` needs Python 3.11 and PyYAML, and `kubectl`, through which it does everything (so a kubeconfig's credential plugin works unchanged). The compiler image carries it as `kubectl-f`.

**With Helm.** The chart renders the same objects as the manifest (`deploy/tests/test_helm_chart.py` holds the two to each other) and takes every `f-cni-config` key under `config:` ([values.yaml](../deploy/helm/f/values.yaml)):

```
$ helm install f oci://ghcr.io/einheitdev/charts/f --namespace kube-system \
    --set-string config.routing=tunnel
```

`kubectl f install --platform gke --dry-run` prints the `helm` command line for a platform. The chart installs into `kube-system` only.

### By hand

```
$ ci/build.py image --cli-dir ../cli --ui-dir ../ui      # f:<tag>, f-compiler:<tag>
$ kind create cluster --config kind.yaml                 # networking.disableDefaultCNI: true
$ kind load docker-image f:<tag> f-compiler:<tag>
$ sed -E 's#ghcr.io/einheitdev/f:[^ ]+#f:<tag>#; s#ghcr.io/einheitdev/f-compiler:[^ ]+#f-compiler:<tag>#' \
    deploy/k8s/f-cni.yaml | kubectl apply -f -
$ kubectl get nodes                                      # Ready within a minute
```

**On Google Kubernetes Engine** (Standard), [gke.md](gke.md): a node-pool taint, the plugin in `/home/kubernetes/bin`, and `routes: "0"`, with kube-proxy left as GKE installs it.

**On Amazon EKS**, [eks.md](eks.md): no VPC CNI, a node-group taint, the nodes' source/destination check off, `routing: tunnel` and `pod-cidr-pool`, and the kube-proxy add-on removed.

`tests/e2e/kind_ops.py` makes a kind cluster and runs `kubectl f install`, `status` and `connectivity test` on it (or `helm install`, with `--helm`); `tests/e2e/kind_cni.py` does the steps by hand, then the checks below. On a machine where kind's nodes fail with `inotify_init: too many open files`, raise `fs.inotify.max_user_instances` (kind's known issue; 128 is not enough when root already holds many).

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
| a pod's IPv6 (dual stack) | routed via that node's IPv6 InternalIP | routed into `f_vxlan` too, inside the same IPv4 underlay: the nodes need no IPv6 path between them |
| an IPv6-only cluster | supported | not supported: the underlay is IPv4 ([IPv6](#ipv6-dual-stack-and-ipv6-only)) |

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

**IPv6 through the tunnel.** On a dual-stack cluster the tunnel carries pods' IPv6 as well, still between the nodes' IPv4 addresses: the outer header is IPv4 whatever the inner one is, so the overhead and the pods' MTU are unchanged, and the network between the nodes need not carry IPv6 at all. The agent routes every other node's IPv6 podCIDR `dev f_vxlan src <this node's IPv6 InternalIP>` and writes a second node map, `nodes6` (`cidr6`, `value = ipv4`): every node's IPv6 podCIDR and IPv6 InternalIP, each mapped to that node's IPv4 InternalIP. The tunnel zone names both, `endpoints overlay { tunnel = nodes tunnel6 = nodes6 }`, and the receiver reads an IPv6 sender as `ident(pkt.src_ip6, ipcache6, tunnel)`. The steps above are the same for IPv6, with one difference at step 2: an IPv6 source that is no local endpoint's but is in the node map -- the node's own IPv6 address -- is carried as remote-node, because the IPv4 test ("the node map files the address under itself") has no IPv6 form when the map's values are IPv4 addresses. A packet of another node's pod routed through this one is then carried too, and refused by the receiver, whose node map files its source under a different node (docs/FWL_V04_SPEC.md § Encapsulation).

Replies take the same way back. Nothing of a pod's address appears on the network between the nodes outside a VXLAN header, which is why the pod ranges need not be routable there -- with one exception: a pod's packet to another node's own address (its kubelet, a hostNetwork pod) is routed out of the uplink as it is, with the pod's address, and only the reply comes back through the tunnel. Masquerade is unchanged: a packet leaving the cluster is not for the tunnel, and an encapsulated packet leaves the uplink from the node's own address. A NodePort sent on to another node's backend (`snat_remote`) finds the route into the device and is encapsulated like the node's own traffic.

**Another node's NodePort, from a pod.** With the tunnel, every node's agent writes every other node's NodePorts into its own `services` (and `services6`) as well (`remote_nodeports` in `agent/f_agent/services.py`), so a pod's packet to another node's address at a nodePort is translated at the pod's own veth, as a ClusterIP is: to every backend with `externalTrafficPolicy: Cluster`, to that node's backends with `Local` (what that node's uplink would give a pod), and its reply is translated back at the veth. Left to the other node's uplink, as with native routing, the reply of a backend on that node would be routed into the tunnel, past the uplink that alone gives it the NodePort back, and the pod would never see it. The node's own sockets read the same frontends, so a node's process reaching another node's NodePort is translated as it connects. The cost is table room: the frontends grow with the number of nodes (`services` holds 4096).

Switching modes is a ConfigMap change and a rollout of the DaemonSet: the routes are replaced in place, and the generated policy (which gains or loses the tunnel zone) is compiled once per node. Pods keep their MTU until they are recreated, so going to `tunnel`, recreate them.

The node side of the veth is `f` and 12 hex digits of SHA-256(container ID / interface), so DEL finds it from the environment alone, and so an operator can tell f's veths from anyone else's.

### Encryption between nodes

`encryption: wireguard` in the `f-cni-config` ConfigMap (`F_ENCRYPTION`, `f-agent --encryption wireguard`) sends pods' traffic between nodes through kernel WireGuard: encrypted, and authenticated per node. Off by default. It replaces both routing modes rather than adding to one: with it, nothing crosses the network between the nodes as a pod's packet, inside a VXLAN header or out of one.

**How.** Each node's agent (`agent/f_agent/wireguard.py`):

- makes the node's private key once and keeps it on the node, `/var/lib/f/wireguard/private.key` (the `state` hostPath; mode 0600 in a 0700 directory; `--wireguard-key` to move it), in the form `wg genkey` writes;
- makes the device, `f_wg` (`ip link add f_wg type wireguard`), sets the key and the port (`wireguard-port`, default 51871, `F_WIREGUARD_PORT`), its MTU (below), and brings it up;
- publishes the public key and the address and port it listens on as two annotations on its own Node, `f.einheit.dev/wireguard-public-key` and `f.einheit.dev/wireguard-endpoint` (`172.18.0.2:51871`; the node's IPv4 InternalIP, or its IPv6 one, `[fc00::2]:51871`, on a node with no IPv4);
- makes every other node that publishes both a peer of its device (`wg syncconf`, which keeps the sessions of the peers it keeps): the published endpoint, a keepalive every 25 seconds, and as allowed IPs that node's podCIDRs and its own InternalIPs, both families. A node publishing this node's key, or two nodes publishing one key, are no peers, and the log says so: WireGuard keys a peer by its public key, and two nodes under one key would each be able to send as the other's pods;
- routes every other node's podCIDR, both families, `dev f_wg src <this node's InternalIP>` with the agent's protocol number, whether that node is a peer yet or not: a packet for a node that has published no key is dropped by the device, never sent in the clear;
- sends its pods' packets for other nodes' own addresses (their kubelets, host-network pods, the API server) through the device as well: a routing table of the agent's, 249, holds every other node's InternalIPs `dev f_wg`, and three rules at preferences 2490-2492 have the pods' podCIDR look it up first, for TCP and UDP to ports 1-61439 and for ICMP. The ports at and above 61440 are the masquerade's: they go through the device only to a node that says it hands the replies arriving there to its uplink (below), whose InternalIPs a second table, 248, holds `dev f_wg`, looked up by a fourth rule, 2493, for every port and protocol; to any other node they stay in the main table;
- with NodePorts, attaches `f_wg` to an endpoints zone of its own, `wg { handoff = uplink }` (below), and once `fd` holds it there publishes a third annotation, `f.einheit.dev/wireguard-handoff: on`, which is what puts the node in the other nodes' table 248;
- translates other nodes' NodePorts at the pod's veth, as with the tunnel ([above](#routing-between-nodes)): the reply of a backend on the other node comes back through the device, past the uplink that would otherwise give it the NodePort back.

**Reverse-path filtering.** The DaemonSet's `wireguard` init container (`f-agent --prepare-wireguard`, privileged, the compiler image; it exits at once without encryption) makes `f_wg` and turns the kernel's reverse-path filter off on it alone: every other interface's own `rp_filter`, and `default`, is first raised to what `net.ipv4.conf.all.rp_filter` was, so its filtering in effect does not change, and `all` then goes to 0 (the kernel filters by the higher of `all` and the interface's own). The filter has nothing to add on `f_wg` -- WireGuard drops any packet whose source is not its peer's -- and it breaks one path: a NodePort or LoadBalancer flow another node sends on to a pod here arrives through `f_wg` from that node's address at a masquerade port, and the main table routes that address by the uplink (table 248 serves only the pods' sources), so the strict filter drops it; and on an interface with no IPv4 address of its own, as `f_wg`, the kernel treats loose (2) as strict too. On kind, whose nodes set `all` to 1, every outside NodePort to another node's pod failed until this. If the device is made again later (deleted under the agent), it has the node's default again, and the agent says so with an ERROR; restarting the pod fixes it.

`routing: tunnel` is ignored (no `f_vxlan` is made, and one an earlier run left is removed), and so is `routes: "0"`: the agent must route the pod ranges into the device even where the network routes them too. Turning encryption off removes the device, the table, the rules and the annotations, once, at the agent's start. The uninstall removes the device and the rules and leaves the key.

**Why the receiver may trust a source address.** Through the tunnel, the receiving node judges a remote pod by the identity its node carried in the VXLAN header and checks that the inner source is one the node map files under the sending node ([above](#routing-between-nodes)). With WireGuard the device does that check itself, and with cryptography: a decrypted packet whose inner source is not in the allowed IPs of the peer whose key decrypted it is dropped (WireGuard's cryptokey routing). So a packet that comes out of `f_wg` with a source in node B's podCIDR was sent by the holder of node B's private key, and node B lets each of its pods send only from its own address (the [source check](#source-addresses)). The receiving pod's ingress policy then reads the sender by address, from the node's own ipcache, exactly as natively -- `ident(pkt.src_ip, ipcache)`, no identity in the packet, no VXLAN header, and no need for every node to number identities alike (they still do, by default). That is Cilium's reasoning for its WireGuard mode too.

What WireGuard cannot vouch for is a packet that never went through it: a forged one from the wire, claiming a pod's address. Natively, that is the network's to prevent (one L2, as with any CNI that routes pod addresses). With encryption the policy refuses it: the uplink zone -- attached for this even with masquerade and NodePorts off -- gets a table of every node's podCIDR, `podnets` (`podnets6`), and

```
@tc_ingress(uplink)
drop if pkt.src_ip in podnets and pkt.dst_ip in podnets
drop if pkt.src_ip6 in podnets6 and pkt.dst_ip6 in podnets6   # dual stack
allow
```

Every legitimate packet from one node's pod to another node's pod arrives on `f_wg`, so this drops nothing real. The rules read a NodePort's packet after it is given its backend, so a forged pod source cannot reach a pod through a NodePort either, and a masqueraded flow's reply after it is given its pod back, whose source is then the outside's. A pod's packet to the node's own address is not a pod's policy's business and is not refused (a pod on another node reaching a port at or above 61440 here arrives that way when this node does not hand off).

The trust root is the Node object: whoever can annotate a Node can name the key the other nodes accept for its pod range. The agent's RBAC already allows `patch` on Nodes (the not-ready taint); Cilium's agents write their keys to CiliumNode objects under the same trust.

**MTU.** The device's MTU is the uplink's less WireGuard's overhead: 60 bytes with an IPv4 endpoint (IPv4 20, UDP 8, WireGuard's header and tag 32), 80 with an IPv6 one. The pods get the device's (1440 on a 1500-byte network, 1400 on Google Cloud's 1460); `mtu` in `f-cni-config` overrides it. Pods keep their MTU until they are recreated, so after turning encryption on, recreate them.

**What is and is not encrypted.**

| traffic | encrypted |
|---|---|
| a pod to a pod on another node, IPv4 and IPv6, by address, through a ClusterIP, or through another node's NodePort (translated at the pod) | yes |
| a node's own process or a host-network pod to a pod on another node, and the reply | yes: routed into `f_wg` from the node's address, which every peer allows |
| a pod to another node's own address (kubelet, a host-network pod, the API server on a control-plane node): TCP and UDP to ports below 61440, and ICMP; and the reply | yes, through table 249 |
| a NodePort or LoadBalancer address with `externalTrafficPolicy: Cluster`, sent on from the node it arrived at to a backend on another node | yes, both ways: the forward leg because the uplink sends it on by a FIB lookup, which finds `f_wg`; the reply because the backend's node routes the first node's address into its device for every port (table 248) and the first node's `f_wg` hands the reply to its uplink (`handoff`, below). Only while the first node publishes `f.einheit.dev/wireguard-handoff`: towards a node that does not (an older agent, or one whose `fd` does not hold the device yet) the reply leaves in the clear, as in 0.9.0, and is still answered |
| a pod to another node's own address at a port of 61440 and above, and any other protocol than TCP, UDP and ICMP | yes, through table 248, to a node that hands off; otherwise no |
| a node's own traffic to another node's own address (kubelet to the API server, etcd, a node's metrics) | no: node-to-node is not encrypted, as with Cilium's default; that is WireGuard's own endpoint traffic's path, and keeping it out of the device keeps the node reachable whatever its peers do |
| pods on the same node | not applicable: it never leaves the node |
| traffic leaving the cluster | no: masqueraded on the uplink as without encryption |

**The NodePort reply: handoff.** A NodePort flow node A sends on to a pod on node B leaves node A from its own address at a masquerade port (`snat_remote`); the reply comes back to that address, and only node A's uplink can translate it back. So node B sends it through its device -- table 248, once node A says it can take it -- and it arrives on node A's `f_wg`, addressed to the node itself, where the kernel would deliver it locally, to no socket; routing cannot send it to the uplink's hook. The policy makes `f_wg` an endpoints zone, `endpoints wg { handoff = uplink }` ([FWL_V04_SPEC.md § Handoff](FWL_V04_SPEC.md#handoff----replies-that-arrive-on-an-l3-device)), whose one fixed program, at `f_wg`'s tc ingress (an L3 device: no Ethernet header), looks for a reply to the uplink's own address that the uplink's reverse translation holds a mapping for, gives it an Ethernet header addressed to the uplink's MAC (from the address map entry `fd` already holds for the uplink) and redirects it into the uplink's ingress. There the translation verified for every unencrypted NodePort runs unchanged: the reply gets its client back and leaves by the FIB, its egress hook giving it the frontend. Everything else on `f_wg` goes to the stack as before -- a pod's own connection to a port of that range on node A included, which has no mapping. The agent publishes `f.einheit.dev/wireguard-handoff: on` only once `fd` lists `f_wg` in the zone, and takes it away when it does not: so during a rolling upgrade from 0.9.0, or a restart, a node sends NodePort replies through its device only to nodes that can hand them off, and in the clear (still answered) to the others. A downgrade below this release leaves the annotation on the node, which the older agent does not know; remove it (`kubectl annotate node <n> f.einheit.dev/wireguard-handoff-`) or the other nodes keep sending that node replies it cannot translate.

**Keys and rotation.** A restart keeps the key: the agent reads the file back. To rotate one node's key, delete the file and restart that node's f pod (`kubectl -n kube-system delete pod <the f pod on the node>`): the agent makes a new key and publishes it, and every other node replaces the peer on its next pass, within seconds; that node's encrypted traffic stops until both sides have the new key. A file that is not a key is moved to `private.key.bad` and replaced, which is a rotation too; a file others may read is narrowed to 0600 and said.

**Turning it on or off** is a ConfigMap change and a rollout of the DaemonSet. Between a node that has switched and one that has not, pods on the two do not reach each other until both have (one sends into its device for a peer that has none, the other in the clear, which the first refuses): as with switching between `native` and `tunnel`, do it when a short interruption between nodes is acceptable, then recreate the pods for the MTU.

**What the nodes need.** The wireguard module (in every kernel since Linux 5.6; the agent's `ip link add` loads it where the node allows module loading), UDP 51871 (`wireguard-port`) between the nodes' addresses, and nothing of the network between them beyond that: like the tunnel, the pod ranges need not be routable there. The compiler image carries `wg` (wireguard-tools) for the agent. Because WireGuard's endpoint may be an IPv6 address, encryption works on an IPv6-only cluster, where the tunnel does not ([IPv6](#ipv6-dual-stack-and-ipv6-only)).

**Operating.** `f_agent_wireguard_peers` counts the device's peers ([observability.md](observability.md)); `kubectl -n kube-system exec <f pod> -c agent -- wg show f_wg` shows each peer's endpoint, allowed IPs, last handshake and bytes; `kubectl get node <n> -o jsonpath='{.metadata.annotations}'` shows what a node publishes.

**Verified so far.** `agent/tests/test_wireguard.py`: the key derivation against RFC 7748's vectors and `wg pubkey`, the key file, the annotations, the peers, the device's configuration, routes, table and rules (against `ip -j`'s output), the generated policy compiled by fwl in both families, the uplink's refusal of a forged pod source through fwl's interpreter (and its acceptance without the rule, the vacuity check), and every truth table of the translation oracle's corpus over IPv4 and IPv6 with encryption on, including with each node numbering identities on its own. `fwl/tests/corpus/46_encrypted_uplink` holds the uplink's rule as the agent writes it, through all three of fwl's oracles (the BPF one under `BPF_PROG_TEST_RUN`): another node's pod and this node's own from the wire for a pod, both families, dropped; the outside for a pod, a pod's address for the node's own, and a NodePort from the outside allowed; a NodePort from a forged pod source dropped after its translation; a remote backend's reply sent back out past the rule. The handoff: `fwl/tests/corpus/48_handoff` (35 cases) holds `wg { handoff = uplink }` through all three oracles, the BPF one on a real L3 (TUN) device in a namespace -- a NodePort's reply handed to the uplink's ingress addressed to its own MAC over TCP, UDP, an established flow, an ICMP error about it, an echo reply and a first fragment, in both families; left to the stack with no mapping, the ports or source or protocol not the mapping's, a mapping that restores the source, a pod's address, an error about another address's datagram, an echo request, IP options, an ICMPv6 error, IPv6 where the uplink translates none -- and `fwl/tests/unit/test_handoff.py` plants a defect for each and sees its oracle go red; `agent/tests/test_wireguard.py` holds table 248, rule 2493, the annotation and the device's attach to the zone, and runs the agent's text through fwl's interpreter. `tests/system/test_wireguard.py` runs two nodes as network namespaces with real WireGuard devices made by the agent's code and the real `fd` running the agent's policy -- pod to pod across the nodes in both families with nothing but WireGuard on the wire and no plaintext in any frame, NetworkPolicy by identity, an inner source from a third node's range dropped by the receiving device, a forged pod source from the wire dropped at the uplink, node to pod and pod to node through the device, ping and ping6 both ways, 300 KB at MTU 1440, and a NodePort from a client outside both nodes via node A to db on node B, in both families: answered in the clear on node B's uplink while node A does not say it hands off, then answered with nothing but WireGuard on node B's uplink once it does; and a pod to node B's own address at port 62000 through the device, left to node B's stack: 15/15 under tcx and clsact (its nodes filter no sources by route). The upstream suites on a dual-stack kind cluster with `--encryption wireguard`: NetworkPolicy 46/0, Services 47/0, DualStack 22/0 ([conformance.md](conformance.md)); and by hand on the same cluster, a NodePort from outside it answered by the other node's pod once the reverse-path filter was off on `f_wg`, with the request crossing as WireGuard and the answer in the clear (0.9.0, before the handoff). The handoff on kind ([conformance.md](conformance.md), the master check of 2026-12-03, release-built images): a NodePort from a container on kind's network that is no node, via the control-plane node to a pod on the worker, in both families, with the worker's eth0 captured in its own namespace -- on 0.9.0 the reply's payload crossed it in the clear; after the upgrade, 45 s of capture under a stream and a new connection every half second in each family put 3362 WireGuard datagrams on it and not one byte of a reply in the clear, the only other IPv4 the API server's (6443, node to node); both nodes published `f.einheit.dev/wireguard-handoff: on`; and the three suites again, 46/0, 47/0, 22/0. A rolling upgrade from 0.9.0 under those streams lost nothing (the longest gap 0.1 s, the stream's own period; no connection dropped, every new one answered), the replies in the clear until the roll ended and encrypted from then on, the established connections included; a `rollout restart` the same, with four reply segments in the clear while a node's agent was down, as above. Its first run found two faults no unit test could: `wg syncconf` clears what its configuration leaves out, the private key included, so the key now travels in it (on `wg`'s stdin, never on disk); and `ip route show table 249` fails while the table has never held a route, which the agent now reads as empty.

### IPv6 (dual stack and IPv6-only)

On a dual-stack cluster -- kind's `ipFamily: dual`, kubeadm with a pod and a service subnet of each family -- every node has an IPv6 podCIDR beside its IPv4 one (`Node.spec.podCIDRs`). f gives every pod an IPv6 address too and polices it as it polices IPv4, natively routed or through the tunnel. Nothing is configured: the agent sees the IPv6 podCIDRs.

- **Addressing.** The agent's conflist carries the node's IPv6 podCIDR as a second host-local range set, so f-cni allocates one address of each family per pod (`last_reserved_ip.1` beside `.0` in the same directory). The pod gets its IPv6 address as a `/128` (no duplicate-address detection: IPAM made it unique), the gateway `fe80::1` as a link route, the default via it, and a **permanent** neighbour entry mapping `fe80::1` to the MAC of the node's side of the veth -- the IPv4 arrangement, with a link-local gateway that exists nowhere. The node reaches the pod through a `/128` route on the veth **and a permanent neighbour entry for the pod's address**, so neither side ever sends neighbour discovery across the veth and nothing a pod's policy isolates can stand between the node and its pod. The ADD result, the record the agent relabels from and `endpoint attach` carry both addresses; the source check admits each.
- **Routing.** Each other node's IPv6 podCIDR is routed via that node's IPv6 InternalIP (`routing: tunnel`: into `f_vxlan` from this node's IPv6 InternalIP, [above](#routing-between-nodes)), with the agent's protocol number (249), as IPv4 is; the uninstall removes both families' routes. The node must forward IPv6 (`net.ipv6.conf.all.forwarding=1`, which kubeadm already requires of a dual-stack node and kind sets). The agent checks it at each pass; it raises it where it can and otherwise logs an error once -- its own container's `/proc/sys` is read-only.
- **Identities and policy.** A pod's IPv6 address carries its identity, in `ipcache6`; the nodes' IPv6 addresses are host / remote-node; an IPv6 ipBlock gets prefix identities in `cidrcache6` as an IPv4 one does in `cidrcache`. Every address check of [the generated policy](#the-generated-policy) is written for both families, so a NetworkPolicy allows exactly the same pairs over IPv6 as over IPv4, and an ipBlock only its own family's. A cluster with no IPv6 podCIDR gets the IPv4 text, byte for byte, it always did.
- **Conntrack.** Both pod hooks parse IPv6, which is what makes fwl track IPv6 flows (`conntrack6`): replies, retransmissions and ICMPv6 errors about a flow are judged as for IPv4. `fd` ages both maps with one rule.
- **Services.** A dual-stack Service's IPv6 ClusterIP is f's as its IPv4 one is ([Services](#services)): the agent writes it into `services6` and the Service's IPv6 EndpointSlice into `svc_backends6`, the pods' zone names both (`services = services services6 = services6`), and a pod's packet to it is translated at its own veth before any rule reads it -- so the sender's egress policy and the backend's ingress policy are judged on the backend pod over IPv6 exactly as over IPv4. The node's own IPv6 sockets and hostNetwork pods are translated by `connect6` / `sendmsg6` / `recvmsg6` / `getpeername6`. Session affinity, `internalTrafficPolicy: Local`, hairpin, the service-proxy-name and headless labels, and the refusal of a Service with no endpoint (ICMPv6 port unreachable back into the pod) all hold for IPv6. With `nodeports: "1"`, each node's IPv6 InternalIP serves the NodePorts too, with the same `externalTrafficPolicy` as IPv4: `Local` this node's endpoints, each seeing the client's own address; `Cluster` every endpoint, one on another node reached from this node's IPv6 address (the uplink's IPv6 source NAT, below). The IPv6 tables and programs exist only on a dual-stack cluster: an IPv4-only one gets the bundle it always did.
- **Leaving the cluster.** A pod's IPv6 packet to an address outside the cluster leaves its node with the node's IPv6 InternalIP, as its IPv4 one leaves with the IPv4 address ([masquerade](#leaving-the-cluster-masquerade)): the uplink zone has `masquerade6 = cluster6`, a set of every node's IPv6 podCIDR and IPv6 address and the IPv6 ranges of `cluster-cidrs`. On by default wherever IPv4 masquerade is; `masquerade6: "0"` for a network that routes the IPv6 pod CIDRs to the nodes (below).

**What IPv6 does not do yet**, and how it fails:

| | what happens | phase |
|---|---|---|
| an IPv6 TCP connect to a Service with no endpoint | refused, but after the SYN's first retransmission (about 1 s), not at once: the ICMPv6 error reaches the client while its own `connect()` still holds the socket, and the kernel's IPv6 TCP drops it (`TcpExtLockDroppedIcmps`); the retransmitted SYN's is taken. UDP and IPv4 are refused at once. | -- |
| `routing: tunnel` on an IPv6-only cluster | the tunnel's underlay is IPv4 and the nodes have no IPv4 address: the node maps are empty, no pod reaches another node's, and the agent logs an error saying to use `routing: native`. An IPv6 underlay is designed (docs/FWL_V04_SPEC.md § Encapsulation) and not built. | -- |

`ipv6: "0"` in `f-cni-config` (`f-agent --no-ipv6`) gives pods IPv4 only on a dual-stack cluster. On an IPv6-only cluster it is ignored: there is nothing else to give them.

**IPv6-only clusters** -- kind's `ipFamily: ipv6`, kubeadm with only IPv6 pod and service subnets: no node has an IPv4 podCIDR, and the nodes' InternalIPs, the pods' addresses and the ClusterIPs are all IPv6. Nothing is configured; with `routing: native` (the default):

- **Addressing.** The conflist's only range set is the node's IPv6 podCIDR, so f-cni gives each pod its IPv6 `/128`, `fe80::1` and the default route via it, exactly as on dual stack, and no IPv4 address, gateway or route at all. Its record has `address6` and no `address`; `endpoint attach` carries the one address.
- **Policy.** The generated policy is the dual-stack one, word for word; its IPv4 tables (`ipcache`, `services`, `cluster`, ...) stay empty, because no pod has an IPv4 address to put in them. A pod is keyed by its IPv6 address, and every NetworkPolicy check runs on its IPv6 half. (A policy without the IPv4 half would need `services6` without `services` in the language; the empty half costs instructions, not correctness: no pod can send IPv4 past the source check.)
- **Services** are `services6` alone, NodePorts on the node's IPv6 InternalIP. The `kubernetes` Service's ClusterIP is IPv6, so the agent seeds it into `services6` before its first list (`api-host` must then be IPv6 too), and the init container's bootstrap policy already has the IPv6 tables when `KUBERNETES_SERVICE_HOST` is IPv6.
- **The uplink** is found by the node's IPv6 InternalIP and attached with that address alone; `masquerade6` gives pods' IPv6 out of the cluster the node's address, IPv4 masquerade has nothing to translate (`no_address`).
- **DNS** needs nothing of f's own: CoreDNS gets an IPv6 address like any pod and is reached through its IPv6 ClusterIP.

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

**Numbered cluster-wide.** With a tunnel the sender's identity travels in the packet and the receiving node's policy is judged on it, so "300" must mean the same label set on every node. The numbering is one ConfigMap, `kube-system/f-identities`: for each label set (the four parts of the key above) a digest of its canonical form, holding its number, and `next`. An agent that meets a label set with no number writes the next one by compare-and-swap on the ConfigMap's `resourceVersion`; on a conflict it re-reads, and adopts a number another node gave first. So two nodes never give one label set two numbers or two label sets one, whichever node sees a pod first. Every new label set an agent meets in one pass is one write. Every agent watches that one object by name (`list` and `watch` on it in the agent's Role), so it is sent the map when a label set is numbered or forgotten and never reads it on a timer; each change is the whole map to every agent, and the map is one object of at most etcd's 1.5 MiB, about 30,000 label sets ([performance.md, finding 3](performance.md#what-it-found)).

- Numbers run from 256 to 2^24-1, a VXLAN network identifier; the reserved identities (0 world, 1 host, 2 remote-node, 3 init) are unchanged.
- A label set no pod in the cluster has had for ten minutes is forgotten by one agent, the one on the node whose name sorts first. Numbers are not reused before the counter wraps, so a node that has not yet seen the removal meets no other label set under the old number.
- ipBlock identities (0x01000000 and up) stay each node's own, in `/var/lib/f/agent/identities.json`: they are read from the node's cidrcache by address and never travel.
- If the API cannot be read, the agent keeps the last numbering it saw; a pod whose label set has no number yet stays `init` (isolated) until one is written.

Why a ConfigMap. A hash of the label set needs no writer, but 2^24 numbers and a few thousand label sets collide (the birthday bound passes 1% at about 580 label sets), and resolving a collision consistently needs an arbiter -- which is an allocation. A CRD per identity, Cilium's CiliumIdentity, is a CRD to install and upgrade, RBAC on a new API group and a watch per object for what is, at this size, one small map. One ConfigMap holds about 30,000 label sets -- about 52 bytes each as stored, under etcd's default 1.5 MiB limit on one object; 24,000 measured at 1.24 MB ([performance.md](performance.md#cluster-size-one-agent-against-8000-nodes-kwok)) -- an atomic update covers a batch, and RBAC narrows `update` to that one name; the CRD remains the way past that size. Native routing uses the same numbering (`--identities node` keeps the old per-node one, which `routing: tunnel` refuses): one code path, and every node shows the same number for the same pod.

Upgrading from a release that numbered per node renumbers once: every pod is relabelled in a burst of table writes and endpoint relabels on each node, with no compile.

## Policy

### The generated policy

The agent compiles **one** fwl policy (`/var/lib/f/agent/policy/<version>.fw`) whose rules name tables and nothing else, and turns every NetworkPolicy in the cluster into entries of two of those tables. The text does not name a NetworkPolicy or a selector, so it is the same for one NetworkPolicy and for a thousand, and so is the program the node runs (docs/FWL_V04_SPEC.md § Policy over identities at scale):

| table | kind | holds |
|---|---|---|
| `ipcache` | `cidr4`, `value = ident` | every pod's `/32` and its identity; the nodes' addresses as host / remote-node |
| `cidrcache` | `cidr4`, `value = ident` | one identity per prefix any ipBlock names (declared only while one does) |
| `ipcache6` | `cidr6`, `value = ident` | IPv6 pods only (dual stack, IPv6-only): every pod's IPv6 `/128` under the identity of its IPv4 address; the nodes' IPv6 addresses as host / remote-node |
| `cidrcache6` | `cidr6`, `value = ident` | IPv6 pods only: one identity per prefix any IPv6 ipBlock names (declared only while one does) |
| `services` | `service` | one frontend per ClusterIP and port: `<ip>:<port>/<proto>=<number>[+affinity]` |
| `svc_backends` | `backend` | `<number>/<address>:<port>` per ready endpoint |
| `svc_affinity` | `affinity` | `<number>=<seconds>`: each `sessionAffinity: ClientIP` frontend's `timeoutSeconds`, both families (declared only while some Service has ClientIP affinity) |
| `cluster` | `cidr4` | every node's podCIDR and InternalIP, and `cluster-cidrs`: never masqueraded (declared only with masquerade on) |
| `nodes` | `cidr4`, `value = ipv4` | every node's podCIDR and InternalIP, mapped to the node's InternalIP: where the tunnel sends a packet, and which node a decapsulated one must come from (declared only with `routing: tunnel`) |
| `nodes6` | `cidr6`, `value = ipv4` | every node's IPv6 podCIDR and IPv6 InternalIP, mapped to the node's IPv4 InternalIP: the same, for pods' IPv6 inside the IPv4 tunnel (declared only with `routing: tunnel` on a dual-stack cluster) |
| `podnets`, `podnets6` | `cidr4`, `cidr6` | every node's podCIDR of the family: a packet from the wire with a pod's address as both source and destination is refused at the uplink (declared only with `encryption: wireguard`, [Encryption](#encryption-between-nodes)) |
| `iso_in`, `iso_eg` | `ident` | the identities some policy isolates for ingress / egress, and `init` |
| `pol_in`, `pol_eg` | `policy` | what the NetworkPolicies admit, for ingress / egress: one entry per (local identity, peer identity or `*`, protocol, port block), `<local>/<peer>/<proto>[/<ports>]` |

A selector is a policy's subject (its namespace and podSelector), a peer (podSelector, namespaceSelector, both), a subject or peer narrowed to one number of a named port, or an ipBlock with its excepts. The agent expands each to the identities it holds -- pods' identities, or for an ipBlock the cidrcache identities of the prefixes inside it and outside its excepts -- and a term of a policy (its subject, one peer, one protocol and port or range) becomes an entry for every pair of them, at every aligned block of its ports: `<subject identity>/<peer identity>/tcp/80`; a peer of "any" (no `from` / `to`) is `*`; no ports is `any`, a protocol with no port `tcp`, an `endPort` range the fewest aligned blocks that cover it. Two policies that admit the same pair write the same entry once.

```
endpoints pods { services = services } # Services translated at the veth

@tc_ingress(pods)                      # what a pod sends, a Service's
                                       # frontend already translated
allow if conntrack(pkt).state in [established, related]
drop if pkt.endpoint in iso_eg and not (
    (pkt.endpoint, ident(pkt.dst_ip, ipcache)) in pol_eg
  )
drop if ident(pkt.dst_ip, ipcache) in iso_in and not (
    (ident(pkt.dst_ip, ipcache), pkt.endpoint) in pol_in
  )
allow

@tc_egress(pods)                       # what is delivered to a pod
allow if conntrack(pkt).state in [established, related]
allow if ident(pkt.src_ip, ipcache) == 1
drop if pkt.endpoint in iso_in and not (
    (pkt.endpoint, ident(pkt.src_ip, ipcache)) in pol_in
  )
allow                                  # a Service reply: translated back
```

`(<local>, <peer>) in pol_in` is true when `pol_in` has an entry for that pair -- or for the local identity and `*` -- covering the packet's protocol and destination port: two trie lookups, however many entries. While some ipBlock is in use, each check also asks the pair with the peer read from the cidrcache (`ident(pkt.src_ip, cidrcache)`), whose identities are never a pod's, so one table holds both.

With `routing: tunnel` the receiver's ingress check reads a pod peer as `ident(pkt.src_ip, ipcache, tunnel)` -- the identity the tunnel carried, for a sender on another node -- (and `ident(pkt.src_ip6, ipcache6, tunnel)` for an IPv6 sender on a dual-stack cluster), and the tunnel zone of [Routing between nodes](#routing-between-nodes) is added. The sender's hook still reads destinations by address: a remote pod's identity is in the ipcache because every node watches every pod.

On a dual-stack cluster every check that reads an address is written once per family -- `ident(pkt.src_ip6, ipcache6)` beside `ident(pkt.src_ip, ipcache)`, a second sender-side ingress rule guarded by `ident(pkt.dst_ip6, ipcache6) in iso_in`, and `allow if ident(pkt.src_ip6, ipcache6) == 1` for the node -- while the checks that read no address (`pkt.endpoint`, the ports, an "any" peer) are shared; an ipBlock is written only for its own family. Both hooks then parse IPv6, so conntrack tracks IPv6 flows too (`conntrack6`, docs/FWL_V04_SPEC.md § Conntrack): a reply is admitted on IPv6 exactly as on IPv4.

One term of a policy is an entry such as `300/1234/tcp/80` in `pol_in` (pods of identity 1234 may reach pods of identity 300 on tcp/80), read from whichever side of the connection the hook is on. Nothing is attached to the node's own interfaces: what arrives there is the stack's until it is delivered to a pod's veth, where the pod's `@tc_egress` program judges it.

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

**What a change costs.** Each Service's entries are a function of the Service, its EndpointSlices and what every Service shares (this node's addresses, the other nodes', the configuration), so the agent keeps each Service's entries with the objects they were planned from (`Planner`, `agent/f_agent/services.py`) and plans again only the Services whose objects changed -- an informer event replaces an object, and the agent's snapshot of the cluster shares the ones that did not change (`Store.snapshot`, `agent/f_agent/agent.py`). The tables are kept as counts, so a pass writes only the rows that changed: a backend change among 10,000 Services is one slice planned and three rows written. A change to a node's addresses plans every Service again, and so does a pass every five minutes (`--full-resync`), the safety net under planning only what changed. The informers list once and then watch, resuming from the last version; only a `410 Gone` re-lists, and the objects that come back equal to what the agent had are not planned again. On a laptop, a whole pass after a backend change took 2 ms with 1,000 Services, 6 ms with 4,000 and 19 ms with 10,000 (`agent/tests/test_service_scale.py` holds it under 0.5 s at 10,000 and checks the rows written); the agent before this took 60 ms, 0.55 s and 3.1 s for the same pass, on every API event. In the cluster that is the agent's part of [performance.md's finding 3](performance.md#what-f-does-worse).

**How many.** A table's size (`max`) is fixed when the policy is compiled, and `fd` refuses a write that would not fit, whole -- which would leave every later change on the node unwritten, pods' too. So the agent sizes the Services tables from the cluster (`size_table`, `agent/f_agent/services.py`): the smallest of 4,096, 8,192, 16,384 ... frontends that leaves an eighth free, kept until the table is more than seven eighths full or less than a quarter full, per family (`services`, `services6`; a `Local` LoadBalancer address or NodePort counts twice, for its second number) and up to `services-max` in `f-cni-config` (65,536 by default). Backends (`svc_backends`, `svc_backends6`) and origins are sized the same way from 65,536 up to 1,048,576. A cluster below the floors has the policy text it always had; one that crosses a size compiles once on every node, and is otherwise table writes as before. What a size costs is the frontends' selection tables (`fwl_svclb_<id>`, 1,021 backend slots each), which the kernel preallocates for the whole size: about 8.2 KB per IPv4 frontend and 20.5 KB per IPv6 one, against 64 bytes for the frontend's own entry and 72 for a backend's. So 4,096 IPv4 frontends hold 34 MB of `fd`'s kernel memory, 16,384 hold 135 MB, and 65,536 hold 540 MB (an IPv6 table of the same size two and a half times that); a cluster's IPv6 table grows only with its IPv6 Services. Under `routing: tunnel` every other node's NodePorts are frontends too, so a NodePort Service there costs one frontend per node.

A resize is a new map to `fd`: at the load, a fed table's pin of another size is discarded and the new map filled from the table's file, and a selection map is rebuilt from the backends at every load anyway (`DecidePinFate`, `DecideTablePinFate`, `src/bpf_loader.cc`); the running programs keep the old maps until the new ones are attached, and the translated flows (`fwl_svc_fwd`, `fwl_svc_rev`, whose size does not change) are adopted, so established connections keep their backends. The agent writes the resized table's file whole before the load, as for a table the policy gains, and writes nothing to the running table, which could not hold it. The policies before sizing are recorded without sizes and read as the floors, so an upgrade compiles only where the cluster is past them. If `fwl` or `fd` refuses the resized policy (the kernel's memory, say), the file goes back to what the running map holds and the agent plans at the running sizes from then on, until the cluster's size changes again.

Past `services-max`, or at a size `fd` could not take, the newest Services -- the highest frontend numbers -- are left out of the tables, whole, and said: in the agent's log when the set changes, in `f_agent_services_unprogrammed`, and as a Warning Event `NotTranslated` on each Service, from each node that leaves it out (once per agent process, at most 20 new ones a pass). Nothing that fits is ever displaced by a Service that came later. At a table's exact size, a Service replacing another has its removal written before the addition, so the table never needs room it does not have.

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

**A 4-tuple that changes hands.** A pod that reaches a ClusterIP from port P and then a backend's own address from P -- a headless Service beside a ClusterIP, or a client churning through source ports -- is, as the backend sees it, the same 4-tuple twice, and the backend's replies to both carry the same tuple. A reply cannot say which flow it belongs to, so the tuple changes hands: a pod's TCP SYN or UDP datagram to an address that is no frontend takes over the reverse translation a Service flow on that tuple left, and the direct connection's replies reach the pod from the backend, at once; the pod's next packet to the ClusterIP takes it back. And a reverse translation ends with its flow, on kube-proxy's conntrack timeouts: 10 seconds after a TCP connection closes (a FIN each way, or a RST), 86,400 after its last packet while it is open, 60 if it was never answered; UDP 120 seconds, 30 if never answered (docs/FWL_V04_SPEC.md § Services, "Flow lifetimes"). A SYN on a closed tuple is a new connection and is given a backend afresh. In 0.8.1 neither held, and a direct connection on such a tuple never completed ([performance.md](performance.md#what-f-does-worse), finding 2). Kube-proxy gives a direct flow that would clash another source port instead, so both can be open at once; f does not rewrite a direct flow's source, so the flow that last opened the tuple has its replies, and a Service connection and a direct one open on one tuple at the same moment cannot both work. The lifetimes are a map of their own (`fwl_svc_life`) beside the reverse entries, which keep their layout: an upgrade adopts the entries a node holds and cuts no connection, each living until its next packet gives it a lifetime.

An ICMP error about an IPv4 Service flow -- fragmentation needed from a narrower hop, port unreachable from a backend whose socket is gone, time exceeded -- reaches the client as the client's own flow: the datagram it carries is given the ClusterIP (or NodePort) and its port back as its destination, and the error itself the frontend as its source, as a reply has (docs/FWL_V04_SPEC.md § Services). So a pod behind a narrower path to a backend learns the smaller path MTU through the ClusterIP, as under kube-proxy. That holds for a NodePort client too, whether the backend is on this node or, sent on with this node's address, on another. ICMPv6 errors about an IPv6 Service flow are not translated yet.

**IP fragments** are translated, in both families (docs/FWL_V04_SPEC.md § IP fragments): a UDP request or reply larger than the path -- a 2000-byte datagram on a 1500-byte network, which its sender sends as fragments -- reaches the backend through the ClusterIP, NodePort or LoadBalancer address and comes back from it, and so does a pod's large datagram or ping through masquerade. The first fragment carries the ports; the datapath remembers them for the datagram (`fwl_frag`, keyed by both addresses and the IP identification) and translates the later fragments as it translated the first. A later fragment that arrives before its datagram's first is passed on untranslated and its datagram is lost (the sender's retry recovers it).

**NetworkPolicy and fragments.** A later fragment carries no port, so a policy that admits by port could not judge it by one. The pods' hooks judge it by its first fragment's instead: when the policy admitted a datagram's first fragment, the hook remembers its ports and TCP flags (in `fwl_frag`, entries of its own, under the addresses the rules read -- the backend's, behind a Service) and reads every later fragment of that datagram with them, so the fragment meets the policy and conntrack as its first did; an IPv6 fragment is read through its fragment header, as UDP or TCP rather than next header 44 (docs/FWL_V04_SPEC.md § IP fragments, "The rules"). A large DNS answer to a pod isolated for ingress arrives whole, and so does a large datagram to a port a policy admits. A later fragment whose first fragment was not admitted on that node -- not seen, dropped, cut too short for its TCP header, or seen before a reload -- still reads no port and is dropped by a policy that admits by port, as before; a policy that admits by address alone admits it.

### Without kube-proxy

f translates every pod's Service traffic at its veth and the node's own at its sockets, so a cluster needs no kube-proxy at all (kind: `networking.kubeProxyMode: none`; kubeadm: `--skip-phases=addon/kube-proxy`). Where kube-proxy still runs it sees neither: f has translated both before its rules could.

- **The API server.** `f-agent` runs on the host network and reaches the API through the `kubernetes` Service's ClusterIP like any process of the node -- so it follows the API server through its EndpointSlice, wherever it moves, rather than one configured address. A **new** node's `fd` has no frontend yet, and the frontends are written from the API: set `api-host` (an address, or a name the node's resolver knows: the DaemonSet uses the node's DNS, not the cluster's, which is itself a Service) and `api-port` in the `f-cni-config` ConfigMap (`F_API_HOST` / `F_API_PORT`). Before its first list, an agent whose `fd` holds no `kubernetes` frontend writes `api-host:api-port` as that frontend's one backend, under the number the frontend will keep; the first sync replaces it with the EndpointSlice's. `fd`'s tables are files kept across restarts, so a node that has run once never needs the seed again: `tests/e2e/kind_socklb.py` points `api-host` at an address where nothing answers, restarts every agent, and each lists through the ClusterIP. `api-host` is also tried when the ClusterIP does not answer. Without socket-level Services (`socket-lb: "0"`) it is the agent's only address, as before.
- **NodePorts, LoadBalancer addresses and externalIPs:** `nodeports: "1"` in the same ConfigMap; LoadBalancer addresses and externalIPs are described [above](#services) and need it too, because what reaches them from outside meets the uplink's translation. The uplink zone (below) gets `services = services` and `snat_remote = on`, and the agent writes `<node address>:<nodePort>` frontends. `externalTrafficPolicy: Local`: this node's backends only, the backend sees the client's own address, and a node with none refuses the port -- a pod's packet included, as kube-proxy refuses it -- except for the node itself (its processes, hostNetwork pods), which reaches every backend a ClusterIP would: kube-proxy's short circuit for `--src-type LOCAL`. The frontend is classified by source with origins, as a `Local` LoadBalancer address is ([above](#services)), this node's addresses its only inside sources, so the first `Local` NodePort compiles once. `Cluster` (the default): every backend. One on this node still sees the client; one on another node is reached with **this node's address** as the source, so its reply comes back here to be given the frontend (or, with `nodeport-mode: dsr`, sent the client's own packet and answered by its node directly: [below](#direct-server-return-for-nodeports)): the uplink's `@tc_ingress` translates the destination, then (after its rules) the source, and sends the packet on by a FIB lookup; the reply is translated back and sent back out the same way (docs/FWL_V04_SPEC.md § Masquerade). The node's own processes reach a NodePort on the node's own address too, through the socket programs. Both nodes' kubelets, the API server, every pod: nothing else changes.
- **Not served without kube-proxy:** a NodePort on `127.0.0.1` (kube-proxy's `route_localnet`); SCTP Services; ICMPv6 errors about an IPv6 Service-translated flow (IPv4's are translated, above). IPv6 ClusterIPs and NodePorts, `Cluster` and `Local`, are f's on a dual-stack cluster.

### Direct server return for NodePorts

`nodeport-mode: dsr` in `f-cni-config` (`F_NODEPORT_MODE`, `f-agent --nodeport-mode dsr`, Helm `config.nodeport-mode`, `kubectl f install --set nodeport-mode=dsr`) changes one thing: how a NodePort, LoadBalancer address or externalIP flow with `externalTrafficPolicy: Cluster` that node A sends on to a backend on node B is answered. `snat` (the default) is the paragraph above: node A sends it from its own address, the reply comes back through node A, and the backend sees node A. With `dsr`, node A sends the client's own packet, its first packet carrying the frontend in an IPv4 option, and node B answers the client itself, from the frontend:

```
snat:   client -> A -> B (from A)      B -> A -> client (from the frontend)
dsr:    client -> A -> B (from client) B -> client      (from the frontend)
```

- **What a user sees.** The backend sees the client's own address with `Cluster` as it does with `Local`, so its logs and its NetworkPolicy read the client (an `ipBlock` admitting the client admits it; one admitting only the nodes does not). The reply's bytes never cross node A, which holds no mapping and no masquerade port for the flow: the 4,096 concurrent flows per backend address and port that one node's masquerade ports allow (`snat`) no longer bound a busy NodePort. Nothing changes for `Local`, for ClusterIPs, for a backend on the node the packet arrived at, or for pods and the node's own sockets reaching a NodePort (translated where they are, as before).
- **How** (docs/FWL_V04_SPEC.md § Direct server return): the uplink zone gets `dsr = dsr_peers`. A TCP SYN, and every UDP datagram, for a backend whose address `dsr_peers` covers gains an 8-byte IPv4 option naming the frontend (its address and port) and is sent on with the client's address; the rest of a TCP flow is sent on as it is. Node B's uplink reads the option before anything else, accepts it only when the frontend is one of its own and the destination a backend of that frontend's Service on node B (so a forged option can make a pod answer only as its own Service), records the reply's reverse entry, removes the option, and the reply leaves node B with the frontend as its source. The client's later segments keep that entry's lifetime, as node A's translation would have.
- **Which nodes are sent the option.** Only those that read it: each node's agent puts `f.einheit.dev/dsr: on` on its Node once `fd` runs a policy whose uplink reads the option, and every node's `dsr_peers` table holds the podCIDR and IPv4 InternalIPs of the nodes that say so -- a table write when a node says so or stops, never a compile. A node in `snat` mode, an agent from before this, or one whose `fd` has not loaded the policy yet is reached the `snat` way. Each node also has every other node's NodePorts as frontends (as with the tunnel and WireGuard), which is what lets node B recognise the frontend an option names, and translates a pod's packet to another node's NodePort at the pod's own veth.
- **Falls back to `snat`, per packet or per flow:** a UDP datagram that is fragmented, or that would not fit the route's MTU with 8 more bytes (its reply then comes back through node A, from the same frontend: the client sees one flow either way); IPv6 (the option is IPv4's); a backend on a node that does not say it reads the option. A TCP SYN that would not fit with the option -- only a SYN carrying data, TCP Fast Open, can be that large -- is dropped and counted (`dropped` in `fwl_dsr_stats`); the client's retry without data goes through.
- **Not available, and `snat` is used instead** (the agent logs it at start): `routing: tunnel` and `encryption: wireguard` -- the packet node A sends on carries a client's address, which the tunnel's receiver refuses (a node vouches only for its own pods) and WireGuard's allowed IPs drop. And without NodePorts there is nothing to answer.
- **Where the network must allow it.** Node A sends packets whose source is the client and node B sends packets whose source is node A (or the LoadBalancer address): a network that checks sources drops both. AWS's source/destination check, Google Cloud's anti-spoofing (unless `canIpForward`), Azure's IP forwarding off, and any firewall or load balancer between the nodes and the client that keeps state for the flow (it sees only one direction) break DSR; there, keep `snat`. A network that drops IP options between the nodes breaks the first packet of every flow; the options never leave the cluster's own network (node B removes them), but every hop between the nodes must pass them. One L2 between the nodes (kind, bare metal, most on-premises networks) is the shape it is made for, as for native routing itself.
- **What is not covered.** An ICMP error about the reply path -- a router between node B and the client sending fragmentation needed -- goes to the frontend's address, node A, which no longer knows the flow: the backend does not learn a smaller path MTU towards the client (the client's own MSS bounds TCP; a large UDP reply over a narrower path is lost). Errors about the forward path and errors the backend sends are translated as before.
- **Seeing it.** `fwl_dsr_stats` (`bpftool map dump pinned /sys/fs/bpf/f/fwl_dsr_stats`): `sent`, `option`, `snat`, `dropped` on the node a flow arrived at; `accepted`, `refused` on the backend's. `kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name} {.metadata.annotations.f\.einheit\.dev/dsr}{"\n"}{end}'` lists who reads it.
- **Turning it on or off** is a ConfigMap change and a rollout of the DaemonSet, like the routing modes. While the nodes switch, a NodePort connection to a backend on another node that was open across the switch is cut (its packets change way mid-flow); new ones are not. Off, a node takes its annotation away first thing, and the others stop sending it the option within their next pass.

Measured in network namespaces (`tests/system/test_dsr.py`, `tests/perf/nodeport_dsr_cost.py`, [performance.md](performance.md#direct-server-return-for-nodeports)): node A sent 1.3 KB per MB answered under DSR against 1.0 MB under `snat`, and its uplink programs ran half as often.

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

A named port resolves against the pod the traffic is delivered to: the subject for ingress, the peer for egress. The rule becomes one term per number the name resolves to among the matching pods, each over a selector narrowed to the pods that resolve it so -- entries for those pods' identities at that number. That is exact even when replicas disagree about the number; a pod's named ports are part of its identity, so a replica with another number is another identity and other entries, never a compile.

### When a compile happens

**Exactly when the generated text changes.** The text is a function of the node's configuration, the cluster's address families, its Services' features (origins, affinity), and of one thing the NetworkPolicies contribute: whether some ipBlock of each family is in use. What the policies admit is table contents. So:

| change | compile? |
|---|---|
| a pod created, deleted, rescheduled; a Deployment scaled | no: ipcache and selector entries, an endpoint attach or relabel |
| a pod or namespace relabelled | no: a new identity, its selector memberships, a relabel |
| a new namespace, a new node | no |
| a Service created, scaled, rolled out or deleted | no: `services` and `svc_backends` entries |
| a LoadBalancer's address, its source ranges or its policy changed | no: `services`, `svc_backends` and `svc_origins` entries |
| a Services table more than seven eighths full, or (above its floor) less than a quarter full | yes, one: the table is resized ([Services](#services), "How many") |
| the first LoadBalancer address or external IP with source ranges or `externalTrafficPolicy: Local`, or the last one going | yes, one: the origin tables join or leave the policy |
| a NetworkPolicy created, deleted, or its selectors, peers or ports edited | no: `pol_in` / `pol_eg` and `iso_in` / `iso_eg` entries |
| a pod whose named port (used by a policy) has a number no other pod had | no: a new identity and its entries |
| the first ipBlock of an address family, or the last one going | yes, one: that family's cidrcache joins or leaves the policy |
| an FQDNPolicy created, edited or deleted; a name, a pod or a DNS backend coming or going | no: `fqdn_names`, `dns_servers` and `pol_eg` / `iso_eg` entries |
| the first FQDNPolicy, or the last one going | yes, one: the DNS-observed tables and their two rules join or leave the policy ([Egress to DNS names](#egress-to-dns-names-fqdnpolicy)) |

A compile is logged by the agent (`policy: compiling <version> (<reason>)`) and by `fd` (`reload: ok version=`), once per node. The e2e counts the latter.

### The order of writes

Pod churn and NetworkPolicy changes are one `table batch` of everything added -- the policy tables' entries, then the isolation sets, then the address caches, so the datapath never reads an identity no entry admits yet and never isolates a pod before its admissions are in -- then the endpoint relabels, then one batch of everything removed in the reverse order. A text change first brings every table both bundles have up to date, letting the isolation sets only **lose** members (a pod the new policy stops isolating is let go now; one it newly isolates waits for the rules that let its allowed traffic through), then writes the new tables' files full, compiles, loads, and completes. What `fd` holds is learned at start from the running bundle's manifest and the tables' own files, which are authoritative.

### When a policy cannot be enforced

If the cluster's NetworkPolicies cannot be put in force on a node -- `fd` refuses a table batch (a policy table past its `max`), or fwl or `fd` (the verifier) refuses a text that adds a table the policy needs, such as the cidrcache of the first ipBlock -- the node **keeps the program and tables it has** and says so; it does not silently carry on with the older policy, and it does not drop everything until someone notices. While the running program is not the plan's and lacks a table the plan has, the isolation sets only lose members: a pod a new policy would isolate stays unisolated rather than cut off from the traffic that policy admits, because the program cannot express the admissions.

- `f_agent_policy_stale` is 1 for as long as it lasts, and `f_agent_policy_stale_policies` counts the NetworkPolicies not in force as written: created or changed since the last pass that was in force, or deleted and still enforced ([observability.md](observability.md)). Alert on `f_agent_policy_stale == 1`.
- A Warning Event `NetworkPolicyStale` on the Node and `NetworkPolicyNotEnforced` on each of those NetworkPolicies (`kubectl describe networkpolicy`, `kubectl get events`), once per state, at most 50 policies named.
- One ERROR line per state in the agent's log: `policy STALE on node <n>: <reason>; the node keeps enforcing what it had and <k> NetworkPolicies are not in force as written (<names>): <detail>`.

A refused text that adds no table -- a Services table resized, the node's configuration changed -- leaves the NetworkPolicies whole, since their tables are written either way: it is counted in `f_agent_compiles_total` and logged, and not stale. When the plan is in force again the gauges go to 0, a Normal Event `NetworkPolicyEnforced` goes on the Node and the log says so. A refused compile or load is not retried until the text changes; a refused table batch is retried every pass. The RBAC for the Events is `create` on `events` (`deploy/k8s/f-cni.yaml`). `agent/f_agent/stale.py`; tests `agent/tests/test_stale.py`.

### What is not enforced

- **SCTP.** fwl has no SCTP match. A port with protocol SCTP allows nothing, and the agent logs a warning naming the policy.
- **IPv6 where the pods have none.** On a cluster with no IPv6 podCIDR, or with `ipv6: "0"`, pods get IPv4 only and an IPv6 ipBlock matches nothing, with a warning. On a dual-stack or IPv6-only cluster an IPv6 ipBlock is enforced like an IPv4 one ([IPv6](#ipv6-dual-stack-and-ipv6-only)); on an IPv6-only cluster an IPv4 ipBlock matches nothing, because nothing has an IPv4 address.
- **Traffic from the node to its own pods** is always allowed, as most CNIs do and as kubelet probes need. The oracle and its truth tables encode this.

## Egress to DNS names: FQDNPolicy

NetworkPolicy has no field for a name, so f adds a namespaced resource of its own, `FQDNPolicy` (`f.einheit.dev/v1alpha1`, its CustomResourceDefinition in `deploy/k8s/f-cni.yaml`):

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FQDNPolicy
metadata:
  name: checkout-out
  namespace: shop
spec:
  podSelector:
    matchLabels: {app: checkout}
  egress:
    - names: ["api.stripe.com", "*.paypal.com"]
      ports:
        - {protocol: TCP, port: 443}
```

`names` are DNS names, wildcards (`*.paypal.com`: every name under `paypal.com`, at any depth, and **not** `paypal.com` itself -- list it too if it is meant) or `*`. `ports` are a NetworkPolicy's: none is every port of every protocol; TCP and UDP, with `endPort`; a named port allows nothing (there is no pod behind a name to resolve it against).

### How it combines with NetworkPolicy

An FQDNPolicy is read as **an egress NetworkPolicy whose peers are names**:

- A pod it selects is **isolated for egress**, exactly as NetworkPolicy defines isolation: a pod is isolated for egress when some policy of Egress type selects it. A pod no egress policy of either kind selects stays open.
- What an isolated pod may send is the **union** of everything every NetworkPolicy and every FQDNPolicy selecting it allows. An FQDNPolicy never takes away an allowance a NetworkPolicy makes, and a NetworkPolicy's `to:` never narrows an FQDNPolicy's names.
- A pod an FQDNPolicy selects may always ask the cluster's DNS: UDP and TCP port 53 to the backends of `dns-service` (`kube-system/kube-dns`). Without it a policy of names would be a policy of nothing.
- Ingress is untouched: an FQDNPolicy has no ingress rules and isolates nothing for ingress.

So "checkout may reach Stripe and nothing else" is one FQDNPolicy; "checkout may reach Stripe and the `payments` pods" is that FQDNPolicy and a NetworkPolicy with an egress rule to the `payments` pods, and checkout reaches both.

### What a name allows

**The addresses DNS told that pod, for as long as the answer says.** Each node's datapath watches the DNS responses delivered to its pods (fwl's `observe dns_responses`, [FWL_V04_SPEC.md § DNS-observed tables](FWL_V04_SPEC.md#dns-observed-tables--observe-dns_responses-into-table)): a response from a trusted server -- the DNS Service's ClusterIPs and backends, and `dns-upstream` -- to a query the pod sent (conntrack established) teaches its A and AAAA answers, for that pod alone, under the name the pod asked for. The pod's next connection to one of those addresses is admitted if some FQDNPolicy selecting it lists a name that covers the one asked. Each answer lasts its own TTL, held between `fqdn-ttl-min` (60 s) and `fqdn-ttl-max` (a day); a connection opened in time keeps going after it, and asking again renews it. There is no DNS proxy: nothing in userspace is on the DNS path, so an agent restart or upgrade cannot interrupt resolution, and what was learned is in a pinned map that survives an agent restart and an `fd` restart (`MapLifetime.LEARNED`).

It is exact for CDNs and round-robin names, because it records what this client was told rather than what the node resolved on a timer; and a process that connects to a hardcoded address never resolved anything, so it has nothing to point at.

**What the agent writes.** No rule names a pod or a name. Every pattern is a name class (a number from `0xF0000000`, per node) in the table `fqdn_names`; a pod allowed a pattern gets an entry in `pol_eg` -- (its identity, the class, the protocol, the port block) -- for every class whose names the pattern covers, since the datapath classes a name by its most specific pattern and two policies may name overlapping ones (`agent/f_agent/fqdn.py`, `covers`). The trusted servers are `dns_servers` and, on a dual-stack cluster, `dns_servers6`. The text gains, while at least one FQDNPolicy exists, the `observe` at the top of the pods' `@tc_egress` and one pair per family in their egress check:

```
@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related]
drop if pkt.endpoint in iso_eg and not (
    (pkt.endpoint, ident(pkt.dst_ip, ipcache)) in pol_eg
    or (pkt.endpoint, ident(pkt.dst_ip6, ipcache6)) in pol_eg
    or (pkt.endpoint, ident(pkt.dst_ip, fqdn_resolved)) in pol_eg
    or (pkt.endpoint, ident(pkt.dst_ip6, fqdn_resolved)) in pol_eg
  )
...

@tc_egress(pods)
observe dns_responses into fqdn_resolved if conntrack(pkt).state == established and (pkt.src_ip in dns_servers or pkt.src_ip6 in dns_servers6)
allow if conntrack(pkt).state in [established, related]
...
```

**When it compiles.** The first FQDNPolicy, and the last one going, are a compile each: the tables and the two rules join or leave the text. Every other change -- an FQDNPolicy created, edited or deleted, a pod selected or not, the DNS Service's backends moving -- is table writes. A cluster with no FQDNPolicy has exactly the text it had before they existed.

**The stack.** On the widest dual-stack shape (both ipBlock families, NodePorts, origins, affinity, drop events, either routing, either encryption) the pods' `@tc_ingress` stays at the verifier's 512 bytes, unchanged -- the two reads build their keys in a per-CPU slot -- and the `@tc_egress` that observes grows from 400 to 448 (`agent/tests/test_stack_budget.py`).

**Settings** (the `f-cni-config` ConfigMap): `dns-service` (`namespace/name`, default `kube-system/kube-dns`); `dns-upstream` (comma-separated addresses or prefixes of further resolvers whose answers are believed -- the nodes' own, for pods with `dnsPolicy: Default`, which then also need a NetworkPolicy allowing port 53 to them); `fqdn-ttl-min` and `fqdn-ttl-max` (seconds). The CRD is optional: an agent on a cluster without it sees no FQDNPolicy and says so once.

**Reporting.** An FQDNPolicy is a policy of the same pass as the NetworkPolicies: when the node cannot put the pass in force it is counted in `f_agent_policy_stale_policies` and gets a Warning Event `FQDNPolicyNotEnforced` ([When a policy cannot be enforced](#when-a-policy-cannot-be-enforced)). A name that is not a name, a rule with no names, a named port, and a DNS Service with no backends are warnings in the agent's log. `f-agent explain` names FQDNPolicies as isolating and admitting, describes a class by its pattern, and says that what DNS told the pods is not in its model: a destination only a name allows reads as refused there.

### Limits

- **DNS over TCP, DoT and DoH are not seen.** Only UDP responses from port 53 are learned. A client that resolves over TCP (an answer too large for UDP), or over TLS or HTTPS to anything, is refused the addresses it was told. So is one that asks a resolver neither `dns-service` nor `dns-upstream`.
- **At most eight answers** of a response are read; addresses past the eighth are not learned. A fragmented response, an IPv6 response behind an extension header, a compressed question name and a response with more than one question teach nothing.
- **CNAME chains**: every A and AAAA record of an answer is learned under the name the pod asked, whichever name of the chain owns it. The names inside the chain are not matched against the policy on their own, so a policy names what the application asks for.
- **Wildcards**: `*.example.com` matches every name under `example.com` at any depth (`a.b.example.com` too; Cilium's `*` is one label) and not `example.com` itself; `*` matches every name. Matching ignores case.
- **A response that arrives before the policy** (or before its name is in a policy) teaches nothing, and the first FQDNPolicy is a compile: a pod that resolved a name just before is refused until it asks again -- a client that caches answers longer than their TTL needs `fqdn-ttl-min` to cover it.
- **One class per address per pod**: an address answered for two listed names takes the class of the later answer. A pod allowed one of them and not the other loses the address if it then asks for the other; asking again for the allowed one gives it back. A name no FQDNPolicy lists teaches nothing and takes nothing away.
- **NodeLocal DNSCache** and other node-local resolvers: their addresses must be in `dns-upstream`, and their answers reach the pod from them.
- **Not modelled by IV-A6's oracle**, whose reference is NetworkPolicy's. The construct is held to fwl's three oracles (`fwl/tests/corpus/47_dns_observe`), the agent's text through all three of them (`agent/tests/test_fqdn.py`), the real datapath with a real DNS server (`tests/system/test_fqdn_observe.py`), and a kind cluster (`tests/e2e/kind_fqdn.py`).

## FirewallPolicy: policy written in FWL

NetworkPolicy says which pods may talk to which, and nothing else: no ban that a source earns by what it does, no rate per source, no check that a flow keeps behaving like its first packet, no blocklist kept as data. Those are what FWL was written for, so f adds a resource whose body is FWL: `FirewallPolicy` (`f.einheit.dev/v1alpha1`, cluster-scoped, its CustomResourceDefinition in `deploy/k8s/f-cni.yaml`). It carries its own `.pkt` tests, and each node's agent runs them before it puts the policy in force: **a policy that fails its own tests never reaches the datapath.**

### A worked example: a learned ban on a namespace's SSH pods

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: ssh-guard
spec:
  # The pods it applies to: app=sshd in the namespace shop.
  namespaceSelector:
    matchLabels: {kubernetes.io/metadata.name: shop}
  podSelector:
    matchLabels: {app: sshd}
  # The entries of the program's fed tables. Changing them is table
  # writes on every node, never a compile.
  tables:
    blocklist: ["198.51.100.0/24"]
  policy: |
    table banned {
      kind = ipv4
      max = 65536
      ttl = 3600
    }
    table blocklist {
      kind = cidr4
      max = 1024
      source = "/etc/f/blocklist.txt"
    }
    endpoints pods

    # What is delivered to the selected pods.
    @tc_egress(pods)
    allow if conntrack(pkt).state in [established, related]
    drop if pkt.src_ip in blocklist
    drop if pkt.src_ip in banned
    remember pkt.src_ip in banned if pkt.proto == tcp and pkt.dst_port == 22
      and pkt.tcp.syn and not pkt.tcp.ack limited by rate_limit(3, per=src_ip)
    count ssh_syns if pkt.proto == tcp and pkt.dst_port == 22
    allow
  tests:
    - name: the fourth SYN in a second bans the source
      hook: tc_egress
      sequence:
        - {name: syn 0, builder: 'tcp(src_ip="203.0.113.7", dst_ip="10.244.1.10", src_port=40000, dst_port=22, syn=true)', expected: {bpf_action: allow}}
        - {name: syn 1 on another CPU, cpu: 1, builder: 'tcp(src_ip="203.0.113.7", dst_ip="10.244.1.10", src_port=40001, dst_port=22, syn=true)', expected: {bpf_action: allow}}
        - {name: syn 2 on another CPU, cpu: 2, builder: 'tcp(src_ip="203.0.113.7", dst_ip="10.244.1.10", src_port=40002, dst_port=22, syn=true)', expected: {bpf_action: allow}}
        - {name: syn 3 on another CPU, cpu: 3, builder: 'tcp(src_ip="203.0.113.7", dst_ip="10.244.1.10", src_port=40003, dst_port=22, syn=true)', expected: {bpf_action: allow}}
        - {name: "banned now, on every port", builder: 'tcp(src_ip="203.0.113.7", dst_ip="10.244.1.10", src_port=41000, dst_port=443, syn=true)', expected: {bpf_action: drop}}
        - {name: another source is not, builder: 'tcp(src_ip="203.0.113.8", dst_ip="10.244.1.10", src_port=41001, dst_port=22, syn=true)', expected: {bpf_action: allow}}
    - name: the blocklist
      hook: tc_egress
      test_packet: {builder: 'tcp(src_ip="198.51.100.9", dst_ip="10.244.1.10", src_port=40000, dst_port=80, syn=true)'}
      expected: {bpf_action: drop}
```

Read it as a whole FWL program, because it is one: `fwl check` compiles it and `fwl test` runs the cases. Replies to the pod's own connections pass first (the `allow` exempts them from everything below). A source in the blocklist is refused. A source that opens a fourth SSH connection within a second -- `limited by` fires once the bucket already holds three, counted for the node whichever of its CPUs each connection arrives on (`precision=exact`, the default: [07-rate-limiting.md](fwl/07-rate-limiting.md#precision-one-budget-or-one-per-cpu)) -- is remembered in `banned` for an hour, and from its next packet on is refused on every port of every pod the policy selects, on every node, without any process in userspace seeing it. The tests say exactly that -- the four SYNs on four CPUs (`cpu:`), as a NIC spreads one client's connections over its receive queues -- and are run before the policy is in force. `kubectl f policy test ssh-guard.yaml` runs them in CI:

```
$ kubectl f policy test ssh-guard.yaml
PASS  FirewallPolicy ssh-guard
  pass  the fourth SYN in a second bans the source
  pass  the blocklist
  @tc_egress(pods): 4 rules in the node's policy
```

The same on the node's uplink -- the host firewall f was built as -- is a program that names `endpoints uplink`:

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: node-ssh
spec:
  nodeSelector:
    matchLabels: {node-role.kubernetes.io/worker: ""}
  policy: |
    endpoints uplink

    # What arrives at the node from the wire: SSH from the site's
    # addresses of either family, and from nowhere else.
    @tc_ingress(uplink)
    allow if pkt.src_ip in 10.0.0.0/8
    allow if pkt.src_ip6 in fd00::/8
    drop if pkt.proto == tcp and pkt.dst_port == 22
  tests:
    - name: ssh from the internet
      hook: tc_ingress
      test_packet: {builder: 'tcp(src_ip="203.0.113.7", dst_ip="10.0.0.2", dst_port=22, syn=true)'}
      expected: {bpf_action: drop}
    - name: ssh from the site
      hook: tc_ingress
      test_packet: {builder: 'tcp(src_ip="10.1.2.3", dst_ip="10.0.0.2", dst_port=22, syn=true)'}
      expected: {bpf_action: allow}
    - name: ssh over IPv6 from the internet
      hook: tc_ingress
      test_packet: {builder: 'tcp6(src_ip="2001:db8::7", dst_ip="fd00::2", dst_port=22, syn=true)'}
      expected: {bpf_action: drop}
    - name: ssh over IPv6 from the site
      hook: tc_ingress
      test_packet: {builder: 'tcp6(src_ip="fd00:1::3", dst_ip="fd00::2", dst_port=22, syn=true)'}
      expected: {bpf_action: allow}
```

Each family needs saying. FWL makes a comparison on an address the packet does not carry false, and its `not` true: `drop if pkt.proto == tcp and pkt.dst_port == 22 and not pkt.src_ip in 10.0.0.0/8` alone, in a program that reads no IPv6 field, leaves SSH over IPv6 open from anywhere (such a program does not parse IPv6), and beside a rule that reads `pkt.src_ip6` it drops SSH over IPv6 from everywhere, the site included. `allow if` at the top -- which exempts from this policy's later rules, nothing more ([the precedence](#how-it-composes-the-precedence)) -- names each family's site once.

### The program

- **Zones.** It names `endpoints pods` (the pods the selectors select), `endpoints uplink` (the node's uplink) or both, with no attributes: the zones' translations and source check are the agent's. `@tc_ingress(pods)` is what a selected pod **sends**, `@tc_egress(pods)` what is **delivered to** it; `@tc_ingress(uplink)` is what arrives at the node from the wire, `@tc_egress(uplink)` what leaves it.
- **Rules.** Tier 1 only: `allow`, `drop`, `log`, `count`, `remember`, `default allow|drop`, conditions over the packet (`pkt.*`, `flow.ttl`, `conntrack(pkt).state`, sets and the policy's own tables) and `limited by rate_limit(...)`. Refused, with the reason, before anything else: `geoip()` (the agent's bundle has no GeoIP database), `ident()` and `pkt.endpoint` (identities are the agent's numbering; select with the selectors), `pkt.zone`, `observe`, `redirect`, NAT, `def` (Tier 2 and helpers), `chain`, listed zones and table aliases.
- **Tables.** Learned (`ttl`: `ipv4` or `ipv6`, written by the policy's own `remember`) or fed (`source`: `cidr4`, `cidr6`, `ipv4`, `ipv6` or `port`, no `value`), whose entries are `spec.tables`. A fed table's `source` is ignored on a node: the agent writes the entries itself. Every name the policy declares -- its tables and counters -- is prefixed with the policy's own (`fwp_<name>_<4 hex>_...`), so two policies never share state.
- **Selection.** `podSelector` (required with `pods` blocks; `{}` is every pod) within the namespaces `namespaceSelector` selects (absent: every namespace); `nodeSelector` (absent: every node) says which nodes put the policy in their text at all. Each policy has a selector table holding the identities of the pods it selects -- and the node's own, for its uplink blocks -- so a pod coming, going or relabelled is a table write.
- **Tests** are `.pkt` cases ([PKT_V02_SPEC.md](PKT_V02_SPEC.md), FWL_V04_SPEC.md for the tc keys) without `source_fw`: the program is their source. A case's `table_data` defaults to `spec.tables`. They run with the zones' source check off -- the tests judge the policy's rules; the source check is the node's and runs before them -- so a `@tc_ingress(pods)` case needs no `endpoint_addrs`.

### How it composes: the precedence

**A FirewallPolicy only ever takes traffic away.** Its `drop` drops. Its `allow`, and falling off the end of its block, mean "this policy has no objection": the packet goes on to the next FirewallPolicy and then to NetworkPolicy and FQDNPolicy, which decide exactly as they would without it. So a FirewallPolicy can never open what a NetworkPolicy closes, and a pod no NetworkPolicy isolates is open except for what its FirewallPolicies drop. In each hook of the node's policy, in this order:

1. what runs before every rule: the pod's source check (`@tc_ingress(pods)`), the Services translation of a frontend to its backend (`@tc_ingress(pods)`; NodePorts at `@tc_ingress(uplink)`), the reverse of a masqueraded flow (`@tc_ingress(uplink)`), decapsulation;
2. **every FirewallPolicy with a block for this hook that selects the endpoint, in order of name**; the first `drop` is the verdict;
3. in `@tc_egress(pods)`, FQDNPolicy's DNS observe (a response a FirewallPolicy dropped teaches nothing);
4. `allow if conntrack(pkt).state in [established, related]`;
5. NetworkPolicy and FQDNPolicy: the sender's egress policy and the destination's ingress policy at the sender's `@tc_ingress`, the receiver's ingress policy at its `@tc_egress` ([Where each direction is enforced](#where-each-direction-is-enforced-and-why-twice));
6. the admission; on the way out of `@tc_ingress(pods)` nothing more, out of `@tc_egress(uplink)` the masquerade.

So a FirewallPolicy sees **every packet**, those of established flows too -- that is how a ban cuts a connection already open -- and one that wants to judge new flows only says so (`allow if conntrack(pkt).state in [established, related]` at the top, as above). It sees a Service's backend, never its ClusterIP; at the uplink, a NodePort's backend and a masqueraded flow's reply already given back its pod's address; leaving the uplink, a pod's packet before the masquerade gives it the node's. In the uplink's hooks `pkt.endpoint` is the node, so the selectors play no part there; the `nodeSelector` does.

The rewrite that makes this one program: each rule of a block becomes a rule of the node's hook guarded by the policy's selector, and each `allow if A` becomes `not (A)` in every rule after it. A rule of the example is, in the node's text:

```
# FirewallPolicy ssh-guard rule 2 (line 17): drop if pkt.src_ip in banned
drop if pkt.endpoint in fwp_ssh_guard_2fcb and not (conntrack(pkt).state in [ established , related ]) and (pkt.src_ip in fwp_ssh_guard_2fcb_banned)
```

The comment is what `f-agent explain` and `f-agent simulate` read back to name the policy and its rule. Because `A` is read again by each later rule, an `allow`'s condition must read the same there: an `allow` may not read `rate_limit(...)` or a counter, nor a table a later `remember` of its block writes, and `allow ... limited by` -- which allows the excess ([07-rate-limiting.md](fwl/07-rate-limiting.md)) -- is refused; write `drop if ... limited by`.

**Why cluster-scoped.** A FirewallPolicy is code compiled into each selected node's one policy: its rules share the hook's verifier budget, its maps the node's memory, and its compile every pod on the node. A program that the node cannot load stops every other policy change on that node until it is fixed (below). And its uplink blocks police the node itself. Writing one is a cluster administrator's act, like installing a CRD; a namespace's owner asks for one, as for a node pool. Its `namespaceSelector` is how one policy covers one namespace, several, or all.

### Checked before it is in force

Each node's agent checks every FirewallPolicy before writing it into the node's text (`agent/f_agent/firewall.py`, `check`):

1. the spec's shape and selectors;
2. the program, through fwl's parser and analyzer -- the same compile any `.fw` gets;
3. what a node can embed (the refusals above);
4. **its own tests**, through fwl's specification and interpreter oracles (`fwl test` without the BPF oracle: no clang, no kernel, and the same answer on every node).

A policy that fails is not put in force, and **the version that last passed stays in force** -- across restarts of the agent too (`/var/lib/f/agent/firewall.json`). A new policy that fails has nothing in force. Each version is checked once per agent, not every pass. `kubectl f policy test FILE...` runs the same check offline, with the BPF oracle too where the kernel allows it -- in this process where kubectl-f is installed beside f-agent (the `.deb`, the compiler image), else in the compiler image of its release with docker or podman (`--image`, `--engine`), with no network and no cluster. Exit 0 when every policy passes, 1 when one is refused. There is no admission webhook: `kubectl f policy test` in CI is the gate before `kubectl apply`, and the agents are the gate after it. `f-agent firewall test FILE...` is the same command inside the agent's container.

**When it compiles.** A FirewallPolicy's program is code, so creating one, changing its `policy` or deleting it is a compile and a load on every node it selects, as the node's configuration is. Everything else is table writes: a pod selected or no longer, a namespace relabelled, `spec.tables` changed. A cluster with no FirewallPolicy has exactly the text it had before they existed. What a policy learned is kept across those compiles: a learned table keeps its name, and `fd` adopts its pinned map across a reload and its own restart (FWL_V04_SPEC.md § Tables, "Persistence"), so a ban survives any other policy's change. Changing a learned table's `kind` or `max`, or renaming the policy, starts it empty.

**The stack.** A policy in all four hooks of the widest dual-stack shape (both ipBlock families, NodePorts, origins, affinity, drop events, FQDNPolicy, either routing and encryption) leaves the pods' `@tc_ingress` at the verifier's 512 bytes and their `@tc_egress` at 448, unchanged; the uplink's `@tc_ingress` goes from 384 to 432 (`agent/tests/test_firewall.py`).

### When a FirewallPolicy is refused

- One ERROR line per version and node (and again from each new agent pod, after a restart or an upgrade, while the version stays refused): `firewall: FirewallPolicy <name> is refused on node <n>: <reason>; the version that last passed (digest <d>) stays in force` (or `nothing of it is in force`).
- A Warning Event `FirewallPolicyRefused` on the FirewallPolicy, in the namespace `default` as for any cluster-scoped object: `kubectl -n default get events --field-selector involvedObject.kind=FirewallPolicy`. One from each node that checks it.
- `f_agent_firewall_policies{state=...}`: `enforced`, `previous` (refused; the version that last passed is in force), `refused` (nothing of it in force), `skipped` (left out of this node's policy). Alert on anything but `enforced`.
- `/status` and `kubectl f status`: the node is not healthy while one is refused, and says which, why and what is in force instead.

A policy with `uplink` blocks needs the node's uplink zone, which the node has whenever `masquerade`, `nodeports` or WireGuard is on -- masquerade is on by default. On a node with all three off the policy is left out whole (`skipped`, with the reason) rather than enforced in part. A text the compiler or the verifier refuses whole -- a program that passed its checks and still does not load -- is [a policy that cannot be enforced](#when-a-policy-cannot-be-enforced): the node keeps what it runs, `f_agent_policy_stale` is 1, and every NetworkPolicy, FQDNPolicy and FirewallPolicy changed since gets its `...NotEnforced` Event, until the text changes.

### Seeing what a policy does

`f-agent explain` names a FirewallPolicy's rule where one decided ([explain.md](explain.md)); `f-agent simulate` and `kubectl f simulate` answer the same question with FirewallPolicies proposed in local files or left out, and say which policy decided ([simulate.md](simulate.md)). `count` rules are in `f_policy_counter_packets_total` under their prefixed names, and fd's `table list` (`f_table_entries`) counts what a learned table holds.

### Limits

- **No GeoIP.** The agent's bundle carries no GeoIP database, so `geoip()` is refused.
- **No identities.** A policy selects pods with its selectors and cannot read the agent's identity tables; "from the pods of namespace X" is a NetworkPolicy's to say.
- **Tier 1 only**, and an `allow` whose condition reads the same at every later rule (above).
- **A rate limit is exact unless it says otherwise**: `limited by rate_limit(N, ...)` fires once the node has counted `N` in the second, whichever of its CPUs the packets arrived on. `precision=per_cpu` counts on each CPU instead, `N` per CPU, which is cheaper only against one source flooding every CPU at once ([07-rate-limiting.md](fwl/07-rate-limiting.md#precision-one-budget-or-one-per-cpu)). Through 0.10 every limit was per CPU.
- **The agent runs the tests on the interpreter**, which agrees with the BPF objects on the fwl corpus and on the agent's own text with a policy embedded (`agent/tests/test_firewall.py`, as root); `kubectl f policy test` adds the BPF oracle where it can load programs.
- **No status on the object.** Whether a policy is in force is per node, in Events, metrics and `/status`; the FirewallPolicy's own `status` is not written.
- **One Event per node** for a refused version, and one more from each new agent pod on it: a policy every node refuses is reported by every node, and again after each rollout of f.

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
- **System, as root:** `tests/system/test_cni.py` -- the real `fd` in a node namespace, the real `f-cni` executed as a runtime does, the agent's translation and reconciler: ADD, relabel, a NetworkPolicy created and deleted as table writes with no compile and none per pod, DEL, CHECK, STATUS, and re-attach after an `fd` restart. `tests/system/test_endpoint_robust.py` -- an endpoints-only bundle arms with no XDP interface while one whose only XDP zone is absent is still refused; a forged source is dropped and counted while the real one passes; a deleted veth's endpoint is dropped and its address reused; a clean restart under `on_stop: keep` loses nothing of a 1 kHz stream (against ~300 ms under `detach`), adopts every endpoint and keeps denying; an uninstall detaches even under `keep`.
- **A real cluster:** `tests/e2e/kind_cni.py`, kind with two nodes and no other CNI: nodes Ready and CoreDNS addressed by f-cni; pod -> pod on a node and across, by IP, ClusterIP and DNS; a NetworkPolicy enforced on the same node and across, one compile per node; scaling a Deployment 2 -> 6 -> 1 -> 3 with no compile and every replica policed; deletion restoring traffic; agent restarts; every `fd` restarted while pods are probed throughout (288 allowed probes, none failed, no denied probe passed, every endpoint adopted, no agent re-attach); egress through Services; and the uninstall, after which neither node has `05-f.conflist` or `/opt/cni/bin/f-cni`. 9/9 on 2026-11-30.

- **Services, as root:** `tests/system/test_services.py` -- the real `fd` in a node namespace, pods on veths, no kube-proxy and no iptables: TCP through a ClusterIP spread over three backends, UDP answered from the ClusterIP, NetworkPolicy judged on the backend, scale down and up with a connection held across both and no recompile, a backend behind the uplink, hairpin, no backend refused, affinity, reload and SIGKILL keeping the connection, a NodePort to a local backend that sees the client, ClientIP affinity with a timeout of a few seconds (a client in use stays, one silent past the timeout moves, and a reload keeps it where it moved), and a 60000-byte upload through a ClusterIP to a backend behind a 1280-byte route, which completes because the node's fragmentation needed reaches the client with the ClusterIP restored.
- **A cluster without kube-proxy:** `tests/e2e/kind_services.py`, kind with `kubeProxyMode: none`, two nodes: no kube-proxy pod and no `KUBE-SERVICES` rule on either node, CoreDNS reaching the API server through the `kubernetes` ClusterIP; pods on both nodes reaching a Service by ClusterIP and by DNS name, answered by every replica; scaling 2 -> 4 -> 1 -> 3 with the answers following the running replicas within about 2 s and no compile; a NetworkPolicy on the backends enforced through the Service as directly, one compile per node; a NodePort with `externalTrafficPolicy: Local` answered on each node by that node's backend, which saw the other node's address; ClientIP affinity; hairpin; a Service with no endpoint refused; a `timeoutSeconds: 5` Service keeping a pod on one backend while it fetches every second and moving it after a silence, a changed timeout compiling nothing. 9/9 on 2026-12-01.
- **Masquerade and NodePort to another node, as root:** `tests/system/test_masquerade.py` -- the real `fd` on node A, a second node B with a pod and no `fd`, a router and an "internet" host behind it that routes nothing back to the pods: a pod reaches the internet host over TCP, UDP and ping, which sees node A; pod -> pod on node B keeps the pod's address; a pod whose egress policy forbids the internet does not reach it and nothing is masqueraded for it; NodePort via node A reaches the backend on node B (TCP and UDP), which sees node A, and the client is answered from the frontend; a NodePort to a backend on node A keeps the client; `fd` reports the zone's address, the tally and the NAT collector; a reload and an `fd` SIGKILL keep a masqueraded connection; a pod's 60000-byte upload over a 1280-byte link completes because fragmentation needed is translated back to it. 12/12 under tcx and clsact with `--ipv4-only`.
- **Masquerade and `externalTrafficPolicy: Cluster` in a real cluster:** `tests/e2e/kind_masq.py`, kind with `kubeProxyMode: none`, two nodes, and "the internet": a container on kind's docker network that is no node and routes nothing back to the pods. Every node attached its uplink with its own address and holds every podCIDR and node in its `cluster` table; pods on both nodes reach the internet host over TCP and UDP from their node's address on a port from 61440-65535, and ping it; pod -> pod across nodes keeps the pod's address; a pod whose egress policy allows only the cluster does not reach the internet host while one whose policy names the host's /32 does; a NodePort with `externalTrafficPolicy: Cluster` via the node without a backend is answered by the other node's, which sees the first node's address, and via the backend's own node keeps the client; with `Local` the node without a backend refuses and the other keeps the client; none of it compiles; and path MTU: with the other node routing a far range into a 1280-byte link, a pod's 1400-byte ping there draws fragmentation needed to its node's address, and the pod's own routing cache then holds MTU 1280 -- the error reached it, translated back (red with the compiler before IPv4 errors were translated). 9/9 on 2026-12-01.
- **With kube-proxy still installed:** `tests/e2e/kind_cni.py` against the same images, 9/9 on 2026-11-30 -- ClusterIP and DNS through f's translation (kube-proxy bypassed), egress policy toward the DNS pods through the kube-dns ClusterIP, every fd restarted with 331 allowed probes and none failed. Both rerun against the masquerade build (masquerade on by default) on 2026-11-30: `kind_services.py` 8/8, `kind_cni.py` 9/9 (476 allowed probes through every fd restart, none failed).

- **Encapsulation, as root:** `tests/system/test_encap.py` -- two nodes as network namespaces, each running the real `fd`, joined only through a router on two subnets that routes no pod range, each with a VXLAN device in the tunnel zone. No way across before the tunnel zone is attached; frontend reaches the api pod across the nodes and api sees the pod; what the router carried was VXLAN between the nodes' addresses with VNI 1000 one way and 2000 back and no pod address outside it; another pod is refused, and still is when the receiving node's ipcache claims its address is frontend's; ping both ways; 300 KB across at an MTU of 1450; VXLAN forged from the router claiming frontend's identity refused (`bad_source`); a node dropped from the other's node map at runtime refused and restored with no recompile. 10/10 under tcx and clsact.
- **Encapsulation in a real cluster:** `tests/e2e/kind_encap.py`, kind with `kubeProxyMode: none`, two nodes, `routing: tunnel`, NodePorts on. Each node made `f_vxlan` (collect_md, UDP 8472, MTU 1450 on a 1500-byte eth0), routes the other podCIDR into it, and gives pods MTU 1450; `f-identities` numbered every label set and both nodes' ipcaches agree on every pod; pod -> pod across the nodes by IP, ClusterIP and DNS; `tcpdump` on a node's eth0 saw only VXLAN between the two nodes' addresses, the VNI the sending pod's identity, and no un-encapsulated pod packet; masquerade to an outside host and a NodePort (`Cluster`) via the node without the backend across the tunnel; a NetworkPolicy by identity enforced on the node and across; the server's node's ipcache rewritten to swap two remote clients' identities changed no verdict; 2 MB across the tunnel; nothing compiled but the policy. 9/9 on 2026-11-30. The native-routing tests rerun against the same images, with identities now numbered cluster-wide: `kind_cni.py` 9/9, `kind_services.py` 8/8, `kind_masq.py` 8/8.

- **A 4-tuple that changes hands, as root:** `tests/system/test_service_tuple_reuse.py` -- the real `fd`, a client and a backend pod on veths: through a ClusterIP from one source port and then straight to the backend from the same port, TCP once and four times alternating, and UDP from a connected socket, both families. 6/6 under tcx and clsact; 0.8.1's datapath timed out in all six.
- **The node's own sockets, as root:** `tests/system/test_socklb.py` -- the real `fd` in a node namespace, pods on veths, a second node behind the uplink, and the socket programs on a cgroup the test makes for the run and removes. A node process in that cgroup reaches a ClusterIP over TCP from all three backends, each seeing the node's address while `getpeername()` says the ClusterIP; UDP is answered from the ClusterIP, unconnected and connected; a hostNetwork pod's process in a child cgroup is translated too; the per-packet translation counted none of it (37 connects and a datagram through the socket programs); a pod's process in the same cgroup is translated at its veth, not the socket; a node process outside the cgroup is not translated; an isolated backend admits the node as host, refuses it once the node's address reads remote-node, and admits it again with remote-node selected; a backend on the other node sees the node's uplink address; no backend refuses at once (EPERM); a scale-down and a reload keep a held connection, the reload and a SIGKILL + restart replacing the programs in place with one per hook, and the node keeping its ClusterIPs while `fd` is dead; a clean stop takes them off. 14/14 under tcx and clsact.
- **The node's own sockets in a real cluster:** `tests/e2e/kind_socklb.py`, kind with `kubeProxyMode: none`, two nodes, NodePorts on. Every node's `fd` has its four programs on the node's root cgroup; each agent seeded the `kubernetes` frontend from `api-host` and lists through `10.96.0.1:443`; `curl` on each kind node reaches a ClusterIP answered by all four replicas on both nodes, each seeing the node's own address, and a NodePort on the node's own address; a hostNetwork pod reaches the ClusterIP and resolves the Service by name through CoreDNS's ClusterIP; the kubelet's HTTP readiness probe aimed at a ClusterIP passes and one at a ClusterIP with no endpoint does not; with a frontend-only NetworkPolicy each node reaches the backend pinned to it and not the other node's, and with one node's `/32` added as an ipBlock that node reaches both; with `api-host` pointing where nothing answers, every restarted agent lists through the ClusterIP and a Service made afterwards is translated from the node. 7/7 with `routing: native` and 7/7 with `routing: tunnel` on 2026-11-30. Rerun against the same images, with the node's sockets translated by default: `kind_services.py` 8/8 (no kube-proxy), `kind_cni.py` 9/9 (kube-proxy installed; 479 allowed probes through every `fd` restart, none failed).

- **Dual stack in a real cluster:** `tests/e2e/kind_dualstack.py`, kind with `ipFamily: dual` (pod subnets `10.244.0.0/16,fd00:10:244::/56`), two nodes, `routing: native`, kube-proxy installed. kind_cni.py's IPv4 checks 1-8 on the dual-stack cluster, unchanged (392 allowed probes through every `fd` restart, none failed); every pod and CoreDNS with an address of each family from its node's podCIDRs, both held by `fd`; pod -> pod over IPv6 on one node and across (12/12, 6 cross-node); a NetworkPolicy admitting the same 6 of 12 pairs over IPv6 as over IPv4, and still after every agent restarted, with no compile; an IPv6 ipBlock with an except admitting every client over IPv6 but the excepted `/128`, and none over IPv4; a pod sending from another pod's IPv6 address dropped at its own veth and counted (`spoofed.src6`) while its own address connects; an IPv6 ClusterIP answered through kube-proxy for an unisolated client and refused to one whose egress policy names only DNS; the uninstall leaving no conflist, plugin or route of either family. 16/16 on 2026-11-30. `agent/tests/test_dualstack.py` runs every truth table of the oracle's corpus over IPv6 as well. The upstream NetworkPolicy suite on a dual-stack cluster (`kind_conformance.py --dual-stack`): 46 passed, 0 failed ([conformance.md](conformance.md)). The IPv4-only cluster, against the same images: `kind_cni.py` 9/9 (487 allowed probes through every `fd` restart, none failed).

- **IPv6 Services, as root:** `tests/system/test_services.py` gives every pod an IPv6 `/128` beside its `/32` and names `services6` on both zones: an IPv6 ClusterIP answered by all three backends, a UDP query answered from it, policy judged on the IPv6 backend, a backend behind the uplink, hairpin, refusal with no backend (TCP and connected UDP, ICMPv6 port unreachable), affinity, an IPv6 connection kept across a reload and an `fd` SIGKILL + restart, and an IPv6 NodePort to a local backend that sees the client -- with the IPv4 checks, 22/22 under tcx and clsact.
- **IPv6 masquerade and NodePort SNAT, as root:** `tests/system/test_masquerade.py` with every pod and node dual-stack and the internet behind the router at an IPv6 address too: a pod reaches it over IPv6 TCP, UDP and ping6 from node A's IPv6 address; pod -> pod across nodes keeps the pod's IPv6 address; IPv6 egress policy is judged on the pod and nothing is masqueraded for the denied one; an IPv6 NodePort via node A reaches node B's backend from node A's IPv6 address (TCP and UDP) and one to a local backend keeps the client; a pod's 60000-byte upload over a 1280-byte link completes because packet too big reaches it; `zone_addresses6`, and an IPv6 connection held through a reload and an `fd` SIGKILL. With the IPv4 checks, 21/21 under tcx and clsact.
- **IPv6 masquerade in a real cluster:** `tests/e2e/kind_masq.py --dual-stack`, kind with `ipFamily: dual` and no kube-proxy: the IPv4 checks 1-9, then every uplink with its node's IPv6 address and every IPv6 podCIDR and node in `cluster6`; pods on both nodes reach the internet container's IPv6 address over TCP and UDP from their node's IPv6 address on a port from 61440-65535, and ping6 it; pod -> pod over IPv6 keeps the pod's address; a pod whose egress allows only the cluster does not reach the internet over IPv6, one whose policy names its /128 does; an IPv6 NodePort with `Cluster` via the node without the backend is answered by the other node's, which sees the first node's IPv6 address, and via the backend's node keeps the client; with `Local` the node without a backend refuses; none of it compiles. 17/17 on 2026-12-01. `kind_masq.py` on IPv4 only, the same images: 9/9. `kind_dualstack.py --no-kube-proxy` against the IPv6 source NAT images, its S6 now expecting an IPv6 NodePort `Cluster` answered by every node: 25/25 (a first run failed D7 once, one node's agent routes of both families left after the uninstall; not reproduced).
- **IPv6 Services in a real cluster, no kube-proxy:** `tests/e2e/kind_dualstack.py --no-kube-proxy`, kind with `ipFamily: dual` and `kubeProxyMode: none`, two nodes, NodePorts on. kind_cni.py's IPv4 checks 1-8 and D1-D5 above on the same cluster; every `fd` with its eight socket programs on the root cgroup; a dual-stack Service's IPv6 ClusterIP reached from a pod, from each kind node (`curl`) and from a hostNetwork pod, every replica answering and seeing the client's own IPv6 address (the pod's, the node's InternalIP), with CoreDNS answering its AAAA, and its IPv4 ClusterIP alike; IPv6 NodePorts with `externalTrafficPolicy: Local` and `Cluster` answered from the other node by the addressed node's backend, which saw the client; a `Cluster` NodePort whose only backend is on one node answered over IPv4 by both nodes and over IPv6 by the backend's node only, as documented; IPv6 affinity; an IPv6 ClusterIP with no endpoint refused (in 1.1 s, after the SYN's retransmission); egress policy through the IPv6 Service refused for a pod allowed only DNS and allowed once it admits the server pods; IPv6 hairpin; and the uninstall. 25/25 on 2026-11-30. The upstream suites on a dual-stack cluster with no kube-proxy (`kind_conformance.py --dual-stack`, the dual-stack specs included): NetworkPolicy 46 passed, 0 failed; Services 42 passed, 3 failed (the single-stack result); DualStack 15 passed, 7 failed, all seven the IPv6 NodePort to another node's endpoint ([conformance.md](conformance.md)). The IPv4-only cluster, against the same images: `kind_services.py` 8/8.
- **LoadBalancer addresses, as root:** `tests/system/test_services.py`, its frontend tables naming origin tables, and the other node standing in for the outside: a `Local` LoadBalancer address reached from the outside by the local set's backend, which sees the outside's address, while a pod reaches the other backends; a ranged address dropping the outside and a pod (counted `filtered`) until the outside's /32 is written at runtime, and still the pod after; an external IP from the outside and from a pod; the first two over IPv6 -- with the checks above, 27/27 under tcx and clsact.
- **LoadBalancers in a real cluster, no kube-proxy:** `tests/e2e/kind_loadbalancer.py`, kind with `ipFamily: dual` and `kubeProxyMode: none`, two nodes, NodePorts on, each LoadBalancer's status written with `kubectl patch --subresource=status` and an "outside" container on kind's network routing the addresses to a node. Every node held the addresses and the external IP as frontends of both families, the `Local` and ranged ones `+origins`, after one compile per node; a `Cluster` address from the outside, via the node without the server SNATed to that node's address and via the server's node keeping the client, both families; a `Local` one kept the client via the server's node and was unanswered via the other; the health-check node port answered 200 with `localEndpoints: 1` on the server's node and 503 with 0 on the other, over IPv4 and IPv6; source ranges admitted the outside and not a pod, and once moved elsewhere dropped the outside, with no compile; an external IP from the outside and from a pod; the `Local` address reached in the cluster by a pod (seen as itself) and by the node without the server; an `ipMode: Proxy` address no frontend anywhere; a changed address answering, the old one gone, with no compile; and every Service deleted: no address left, the origin tables compiled out, the health-check port closed on both nodes. 10/10 on 2026-12-01. The upstream suites with the LoadBalancer and externalIP specs no longer skipped: Services 45 passed, 2 failed (the affinity timeout), on a single-stack and on a dual-stack cluster ([conformance.md](conformance.md)).
- **Egress to DNS names, as root:** `tests/system/test_fqdn_observe.py` -- the real `fd` in a node namespace, two pods on veths, and beyond the uplink a DNS server (a small responder answering from a fixed zone) and web servers, under the policy the agent writes for an FQDNPolicy: refused before any answer; asked, learned and admitted with nothing in userspace on the DNS path; an address not told refused; a name of another class admitting nothing; the other pod, which asked nothing, refused; forged answers from an untrusted source and to a port the pod never asked from teaching nothing; refused past the answer's TTL (3 s) and admitted on asking again; an answer learned before an `fd` SIGKILL still admitting after the restart; `table list` showing the learned table. 9/9.
- **Egress to DNS names in a real cluster:** `tests/e2e/kind_fqdn.py`, kind with `ipFamily: dual`, two nodes, CoreDNS serving a test zone (`hosts`, TTL 10 s and 300 s) that names two web servers running as containers on kind's network: the CRD served and the first FQDNPolicy in force at one compile per node and none after; the pods it selects refused a web server before asking, in both families, while a pod it does not select reaches it; the selected pods still answered by the cluster's DNS; after asking, a frontend pod reaching the server over IPv4 and IPv6 and the frontend on the other node only once it had asked itself; the policy's port only; a name it does not list (the same address as a wildcard's) admitting nothing and the wildcard's admitting; refused past the TTL and admitted on asking again; an answer learned before every agent restarted, and before every `fd` restarted, still admitting, with no compile; a changed FQDNPolicy in force with no compile; deleted, the pods open again. 10/10 on 2026-12-03. The upstream suites against the same images (`kind_conformance.py --dual-stack`, no kube-proxy): NetworkPolicy 46 passed, 0 failed; Services 47 passed, 0 failed; DualStack 22 passed, 0 failed.
- **Google Kubernetes Engine:** a GKE Standard cluster (1.36, Container-Optimized OS, kernel 6.12), f as its only CNI with kube-proxy as GKE installs it, NodePorts on, `routes: "0"` ([gke.md](gke.md)): the node-pool taint held pods off each node, new ones included, until its agent removed it; pods at MTU 1460; pod to pod across nodes through the VPC's alias ranges; ClusterIP and DNS; NetworkPolicy on a node and across; `Cluster` and `Local` LoadBalancers through Google Cloud's Network Load Balancer; masquerade with GKE's own rule removed; metrics; and the uninstall. The upstream suites (`kind_conformance.py --kubeconfig`): NetworkPolicy 45 passed, 0 failed, and Services 47 passed, 0 failed on three nodes; on two nodes (one Services spec needs three), with kube-proxy installed and with it removed from every node, 45 and 46 passed, 0 failed ([conformance.md](conformance.md#google-kubernetes-engine)). 2026-12-01.

## Operating

**Metrics.** Every node's agent serves Prometheus metrics at `:9890/metrics` -- `fd`'s datapath counters (Services, NAT, conntrack, the source check, reloads) and its own (passes, compiles, table writes, the cluster it sees) -- and the pods carry the `prometheus.io` scrape annotations. With `drop-events: "on"`, `kubectl -n kube-system exec <f pod> -c agent -- f-agent drops` lists the recent NetworkPolicy drops on that node with the pods on both ends and the policies that refused them. With `flow-records: "on"`, `kubectl f flows` lists the connections pods make, allowed ones, as they open, from every node -- both ends, the Service the client addressed, the NetworkPolicies that allowed them -- counts them (`f_flows_total`) and, with `flow-otlp-endpoint`, sends them to an OpenTelemetry collector; an established connection costs nothing. [observability.md](observability.md) lists every metric, how to scrape them, and how to read drops and flows. `f-agent explain --from pod NS/A --to svc NS/B:PORT/tcp` says what would happen to a packet before it is sent: every hook on both nodes, the rule that decided at each, the NetworkPolicies and the policy-table entries behind it ([explain.md](explain.md)). `kubectl f simulate ... --policy FILE` asks the same with FirewallPolicies proposed, and names the policy that decides ([simulate.md](simulate.md)); `kubectl f policy test FILE` checks FirewallPolicies as the agents will ([FirewallPolicy](#firewallpolicy-policy-written-in-fwl)).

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
- **Encapsulation, the rest**: an IPv6 underlay (nodes with IPv6 addresses only, so a tunnel on an IPv6-only cluster: a node map with `value = ipv6`, designed in docs/FWL_V04_SPEC.md § Encapsulation, needs 16-byte table values in `fd` and fwl); GENEVE (for anything wider than 24 bits); encapsulating straight from the pod's veth instead of through the node's forward path; the tunnel's underlay must not let a host spoof a node's address, as with Cilium's unencrypted VXLAN (`encryption: wireguard` replaces the tunnel rather than encrypting it, [Encryption between nodes](#encryption-between-nodes)); a CRD for identities past what one ConfigMap holds.
- **Masquerade, the rest**: ping's identifier (two pods pinging one address at once, in either family).
- **NodePorts, the rest** ([Direct server return](#direct-server-return-for-nodeports)): XDP NodePort acceleration -- translating and sending on a NodePort flow to another node's backend before the skb exists -- is designed (docs/FWL_V04_SPEC.md § XDP NodePort, designed, not built) and not built: every NodePort packet is translated at the uplink's tc hooks. Direct server return is IPv4 only, natively routed and unencrypted (the tunnel and WireGuard would need the frontend carried in an encapsulation the receiver trusts), does not pass an ICMP error about the reply path to the backend, and drops a SYN too large to carry the option (TCP Fast Open); a network that checks sources or drops IP options needs `snat`.
- **Encryption, the rest** ([Encryption between nodes](#encryption-between-nodes)): an ICMPv6 error about a NodePort flow sent on to another node's backend (the uplink translates none, encrypted or not); the reply of such a flow towards a node that has not said it hands off (during an upgrade from 0.9.0, in the clear as before); node-to-node traffic, which Cilium makes optional; nodes that cannot reach each other's addresses (behind NAT, in another cloud, at the edge), which is Hyper-DERP's to solve (`hdwg`: keys exchanged through a relay, a direct path found with ICE, a relayed one where there is none); and the cost, not yet measured (`tests/perf/cni_bench.py`).
- **The tunnel on a network that checks sources** (EKS, [eks.md](eks.md)): a pod's packets to other nodes' own addresses, and a NodePort backend's replies to the node that sent it the packet, leave natively with the pod's address, because only the uplink translates those replies back; through the tunnel instead, the tunnel zone would have to. Until then EKS with the tunnel needs the nodes' source/destination check off ([eks.md](eks.md#why-the-sourcedestination-check-goes)); with `encryption: wireguard` it can stay on ([eks.md § With WireGuard](eks.md#with-wireguard), verified with 0.11.0). And with kube-proxy installed, its rule dropping conntrack-`INVALID` packets drops a pod's replies to a pod on another node, whose first packet the tunnel delivered past netfilter: set `nf_conntrack_tcp_be_liberal=1` before kube-proxy starts, or run without it ([eks.md § kube-proxy](eks.md#kube-proxy)).
- **IP fragments, the rest**: a later fragment that overtakes its datagram's first is passed on untranslated, and under a policy that admits by port is dropped, so the datagram is lost until the sender retries; an IPv6 fragment header behind another extension header is not read.
- **IPv6, the rest**: the tunnel on an IPv6-only cluster (above); an IPv6-only policy without its empty IPv4 half (`services6` needs `services` in the language); SCTP.
- **FirewallPolicy, the rest** ([FirewallPolicy](#firewallpolicy-policy-written-in-fwl)): GeoIP (a database in the agent's bundle); an admission webhook running the same check at `kubectl apply` (today the gate is `kubectl f policy test` in CI, and each agent after); the object's own `status`; Tier 2 programs; a FirewallPolicy reading the agent's identities, so a rule can say "from the pods of namespace X"; an XDP block on the uplink, before the stack allocates the packet (the uplink's tc hooks run after); exempting a policy's own state from a rename.
- **Per-endpoint source exceptions**: the source check is per zone (`source_check = off`), not per pod; a pod that routes for others needs its own zone.
- **Scale**: NetworkPolicy is two lookups in a policy table per new flow, however many policies (docs/FWL_V04_SPEC.md § Policy over identities at scale): the benchmark's shape compiles to the same 2,140 / 2,170 instructions (the pods' `@tc_ingress` / `@tc_egress`) at 20, 101 and 1,000 policies on one pod, where 0.8.1 grew 500 a selector and stopped loading at about 35. The entries are a product of the identities a policy's subject and peers select and its port blocks, so a policy over whole namespaces of many label sets is many entries (a table holds 1,048,576; past it `fd` refuses and the node says so). Separately, and before this change too: on a dual-stack cluster, once a policy names an ipBlock of each family, the pods' `@tc_ingress` program needs more than the verifier's 512 bytes of stack (472 + 48 on 0.8.1, 504 + 48 now; mostly register spills), so that node keeps its previous policy and reports it stale. tcx attach costs 50-70 ms per pod.
- **Observability** ([observability.md](observability.md) is what there is: metrics on every node, and NetworkPolicy drops with pods named): allowed-flow records, Hubble-grade export, exact per-namespace drop counts past the drop-event rate, a per-pod spoof tally (`fwl_ep_guard` is per node), drops in `einheit-f`.
- **Conformance**: the upstream NetworkPolicy and Services e2e suites run with `tests/e2e/kind_conformance.py`; the last results and the skip list are in [conformance.md](conformance.md). NetworkPolicy passes 46 of 46 run, Services 47 of 47 (LoadBalancer, externalIP and affinity-timeout specs included); on a dual-stack cluster the same, and the dual-stack specs 22 of 22 (21 before IP fragments were translated, 15 before IPv6 source NAT).
