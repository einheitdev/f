# LoadBalancer Services: f's own addresses, a cloud's, or MetalLB's

f serves Services of type LoadBalancer and Services with `externalIPs` the way kube-proxy does, with or without kube-proxy in the cluster (docs/kubernetes.md § Services): every node translates a packet addressed to a LoadBalancer address to a backend. Two more things have to happen for such a Service to work, and there are three ways to have them done:

| | who gives the Service its address | who brings its packets to a node |
|---|---|---|
| **f itself**, on bare metal | a `LoadBalancerPool` ([below](#fs-own-addresses-loadbalancerpool)) | one node answers ARP and neighbour solicitations for the address |
| **a cloud** | the cloud's controller manager ([below](#a-cloud-load-balancer)) | the cloud's load balancer |
| **MetalLB** | MetalLB's pools ([below](#metallb)) | MetalLB's speakers, by ARP and NDP or by BGP |

f gives out addresses only where you ask it to: a cluster without a `LoadBalancerPool` behaves as it did before f had them, and a cloud controller or MetalLB go on working unchanged.

## What f needs

- **NodePorts on.** In the `f-cni-config` ConfigMap of `deploy/k8s/f-cni.yaml`:

  ```yaml
  data:
    nodeports: "1"
  ```

  This attaches each node's uplink to f's translation, which is where traffic from outside the cluster meets it, and it is what turns on LoadBalancer addresses and externalIPs too. Without it f translates neither, and kube-proxy has to.
- **Nothing else**, whoever gives out the addresses. The agent watches every Service's status; an address written there is a frontend on every node within a second or two, and one removed is gone as fast. Neither compiles anything, except once when the first Service with source ranges or `externalTrafficPolicy: Local` appears (and once when the last goes).

Check what a node translates:

```
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show table services    # every frontend
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show table svc_origins # ranges, Local
```

## f's own addresses: LoadBalancerPool

Give f addresses on the nodes' own network segment that nothing else uses, and Services ask for one by their class:

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: LoadBalancerPool
metadata:
  name: lan
spec:
  addresses:
    - 192.168.1.240-192.168.1.250
    - fd00:1::100-fd00:1::1ff
---
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  type: LoadBalancer
  loadBalancerClass: f.einheit.dev/lb
  selector: {app: web}
  ports:
    - {port: 80, targetPort: 8080}
```

Within a second or two the Service's `status.loadBalancer.ingress` holds the pool's first free address, one node answers ARP for it on its uplink, and a machine on the segment reaches the Service at it. `nodeports: "1"` must be set ([What f needs](#what-f-needs)). No kube-proxy and no MetalLB are involved.

```
$ kubectl get loadbalancerpools
NAME   ADDRESSES                                                   DEFAULT   USED   FREE   AGE
lan    ["192.168.1.240-192.168.1.250","fd00:1::100-fd00:1::1ff"]   false     1      266    2m
$ kubectl f status
...
POOL  ADDRESSES                                            DEFAULT  USED  FREE
lan   192.168.1.240-192.168.1.250,fd00:1::100-fd00:1::1ff  no       1     266

ADDRESS        SERVICE      POOL  ANNOUNCED BY
192.168.1.240  default/web  lan   worker-2
LoadBalancer addresses are allocated by worker-1
```

### The pool

| field | |
|---|---|
| `addresses` | ranges (`a-b`), CIDRs (every address of one, the first and the last included) and single addresses, IPv4 and IPv6 |
| `default` | `true`: the pool also serves Services with no `loadBalancerClass` ([Which Services](#which-services)). Default `false` |
| `autoAssign` | `false`: only a Service that asks for the pool or for one of its addresses gets one. Default `true` |
| `serviceSelector`, `namespaceSelector` | label selectors: the Services, and the namespaces, the pool serves. Absent: all |
| `announce.type` | `l2`, the only one so far |
| `announce.interface` | the interface that answers. Absent: each node's uplink, the interface that holds its InternalIP. Only nodes that have the interface announce |
| `announce.nodeSelector` | the nodes that may announce. Absent: every node |

The pool's `status` holds `total`, `used`, `free`, and `problem`: what is wrong with the pool (a range that does not parse, addresses it shares with another pool), empty when nothing is. Pools are cluster-scoped; whoever may write them decides who may use them, with the selectors.

### Which Services

- **`loadBalancerClass: f.einheit.dev/lb`**: always f's.
- **No class**: left alone, unless a pool says `default: true`. f is then the cluster's default LoadBalancer implementation. Say so only where nothing else is: f still refuses while MetalLB is installed (the API serves `metallb.io`; the pool's `status.problem` and `kubectl f status` say so), it never replaces an address that something else wrote into a Service's status, and `kubectl f status` reports a default pool on a cloud as a problem.
- **Another class**: never touched.

What a Service may ask for:

- **An address**: the annotation `f.einheit.dev/lb-address: 192.168.1.245` (for a dual-stack Service one address per family, comma-separated), or `spec.loadBalancerIP`. It must be in a pool the Service may use and free; otherwise the Service gets no address and an Event says why. It is never given another address instead. A Gateway of f's asks with its `spec.addresses`, which f writes into this annotation on the Gateway's Service ([kubernetes.md § Gateway API](kubernetes.md#gateway-api-tls-passthrough)).
- **A pool**: `f.einheit.dev/lb-pool: lan`.
- **Both families**: `spec.ipFamilies` decides. A dual-stack Service gets one address of each family, from the same pool or from two. With `ipFamilyPolicy: RequireDualStack` it gets both or none; otherwise what there is, and an Event names the family that is missing.

One address serves one Service: addresses are not shared between Services.

When a Service has no address, `kubectl describe svc` shows why, as a Warning Event from `f-agent`: `NoAddressAvailable` (no pool takes the Service, or none has a free address of the family), `AddressNotInPool`, `AddressInUse`. A Service that is deleted, or changed to another type, frees its address at once, and the next Service that needs one gets it.

### How it works

**Allocation.** The agents elect one of themselves (the Lease `allocator` in the namespace `f-lb`), and only that one writes addresses. It keeps no record of its own: the Services' status is the record. At every change it reads which Service holds which address, keeps all of that, and gives the Services without one the first free address, oldest Service first. So an agent restart, an upgrade, or the allocator's node dying moves no address; the worst a dead allocator does is delay new addresses by up to 15 seconds.

**Announcement.** For each address one node answers ARP requests (IPv4) and neighbour solicitations (IPv6) with its uplink's MAC, and the packets then arrive at that node, where f translates them like any LoadBalancer address. Every agent works out the same answer to "which node" from the same facts: the live nodes the pool selects are ranked by a hash of node and Service, and the first announces. Services therefore spread over the nodes, and a node that leaves moves only its own. With `externalTrafficPolicy: Local` only nodes with a ready endpoint of the Service are candidates, so the backend sees the client's own address; when no such node exists, nobody announces.

**Failover.** Each announcing agent renews a Lease (`f-lb/node-<name>`) every second. When a node or its agent dies, the others notice within 4 seconds, the next node in the ranking takes the address over and at once sends gratuitous ARP and an unsolicited neighbour advertisement, so the machines on the segment replace the dead node's MAC without waiting for their caches to expire. Measured on kind (tests/e2e/kind_lbpool.py), from the event to the client's neighbour entry holding the new node's MAC: 2.5 s and 3.0 s after the announcing node was killed (by construction at most 4.5 s: the Lease's 4 and half a second for the pass), and 0.6 to 2.1 s after its agent's pod was deleted (an agent that is stopped gives its Lease up, so nobody waits for it to run out; the time is the pod's preStop hook). Connections that ran through the dead node are lost; new ones go through the new node. When the node comes back, the ranking gives it its addresses back, which is one more move of the same kind.

The address itself is on no interface of any node: the agent answers for it on a raw socket, and stops answering when it stops. See [design/lb-pools.md](design/lb-pools.md) for why it is built this way.

### Limits of f's pools

- **One segment.** The pool's addresses must be on the layer-2 segment of the nodes' uplinks (or of `announce.interface`): ARP does not cross a router.
- **One node carries a Service's traffic.** All packets for an address enter through the node that announces it; f then spreads them over the backends on every node. The node's uplink is the bottleneck. Spreading over several nodes needs a router and BGP, which f does not speak yet.
- **Failover takes seconds**, and the connections through the failed node do not survive it.
- **Networks that filter ARP.** Most clouds, and switches with dynamic ARP inspection or port security, drop an answer for an address they did not assign. Use the cloud's load balancer there.
- **API load.** Every announcing node writes its Lease once a second while a pool exists. On a cluster of hundreds of nodes, select a few with `announce.nodeSelector`.
- **No sharing** of one address between Services, and no BGP.

### Coming from MetalLB

MetalLB's L2 mode and f's pools do the same job, so run one of them for a given Service, never both:

1. Keep MetalLB running. Create a `LoadBalancerPool` **without** `default: true`, with addresses that are **not** in any of MetalLB's `IPAddressPool`s.
2. Move Services one at a time. `spec.loadBalancerClass` cannot be changed on an existing LoadBalancer Service, so recreate the Service with `loadBalancerClass: f.einheit.dev/lb` (or change its type to ClusterIP and back, setting the class on the way back). It gets an address from f's pool; update DNS.
3. To keep a Service's address, take the address out of MetalLB's pool first, put it in f's, and ask for it with `f.einheit.dev/lb-address`.
4. When nothing is left on MetalLB, uninstall it, CRDs included. Only then may a pool say `default: true`, if class-less Services should get addresses from f.

While MetalLB's CRDs exist, f serves no class-less Service whatever the pool says, so the two cannot fight over one. An `IPAddressPool` translates directly: its `addresses` are the pool's, `autoAssign` is the same field, and an `L2Advertisement`'s `nodeSelectors` and `interfaces` are `announce.nodeSelector` and `announce.interface` (one interface).

## A cloud load balancer

Do not give f a pool with `default: true` on a cloud: the cloud's controller serves the Services with no class. The cloud's controller manager creates the load balancer, writes its address into the Service's status, and points the load balancer at the nodes. How it delivers the traffic decides which of f's paths serves it:

- **To the LoadBalancer address itself** (the load balancer forwards packets unchanged, as Google Cloud's and Azure's network load balancers do, and writes `ipMode: VIP` or nothing): the node's uplink receives a packet for the LoadBalancer address and f translates it to a backend.
- **To the node port** (the load balancer translates to `<node>:<nodePort>`): this is f's NodePort path, which needs nothing more.
- **Proxied** (`ipMode: Proxy`: the load balancer terminates the connection and opens its own, which some providers do to keep the client's address in a protocol header): f leaves the address alone, so a pod reaching it goes out to the load balancer and comes back through it, as under kube-proxy.

- **A hostname and no address** (AWS's classic and network load balancers with instance targets, which write `status.loadBalancer.ingress[].hostname` and no `ip`): see [below](#a-hostname-and-no-address-aws).

With **`externalTrafficPolicy: Local`** the cloud asks every node's `healthCheckNodePort` (HTTP `/healthz`) and sends traffic only to the nodes that answer 200. f-agent answers it on each node, with kube-proxy's answers: 200 where the node has a ready endpoint, 503 where it has none or only terminating ones. The backend then sees the client's own address. The port is in the NodePort range; the cloud's firewall rules for its health checkers have to admit it, as they would for kube-proxy.

With **`loadBalancerSourceRanges`** most clouds filter at the load balancer as well. f filters on the node too, for traffic that reaches a node some other way and for pods: a source outside every range is dropped and counted (slot `filtered`, the seventh, of the pinned map `fwl_svc_stats`).

## A hostname and no address (AWS)

AWS's load balancers have no fixed address: the controller writes a DNS name into the status (`hostname: a1b2-123.eu-west-1.elb.amazonaws.com`) and no `ip`, and the load balancer forwards to each node at the Service's node port. f serves that traffic as a NodePort, which is what kube-proxy does too: kube-proxy keeps only ingress entries that have an `ip` (and `ipMode: VIP` or none), so a hostname-only entry gives it no rule either (`pkg/proxy/serviceport.go`, `newBaseServiceInfo`). Nothing has to be set beyond `nodeports: "1"`:

- **`externalTrafficPolicy: Cluster`**: the node port reaches every backend; one on another node is reached from the receiving node's address.
- **`externalTrafficPolicy: Local`**: the node port reaches that node's backends and the backend sees the client's address (the load balancer's, for a classic ELB, which proxies). The load balancer finds the nodes with a backend through the `healthCheckNodePort`, which f-agent answers as above.
- **`loadBalancerSourceRanges`** is enforced by AWS, which writes the ranges into the load balancer's security group. Neither f nor kube-proxy applies them at the node port: kube-proxy's firewall chain is for LoadBalancer addresses only, and a NodePort is reachable from anywhere that can reach the node. Restrict the node port range at the nodes' own security group, as you would with kube-proxy.
- **A pod reaching the hostname** resolves it to the load balancer's current addresses and goes out to it, as under kube-proxy; it is not short-circuited to a backend.

f does not resolve the hostname itself. The addresses behind an ELB's name change as AWS scales it, a resolver answer is only as fresh as its TTL, and an address that moved on to another customer's load balancer would still be captured on every node until the next lookup; kube-proxy declines for the same reasons, and the traffic reaches the nodes at the node port regardless. An entry that has both a `hostname` and an `ip` is an address like any other.

An AWS network load balancer with IP targets (the AWS Load Balancer Controller's `target-type: ip`) sends to pods' addresses directly, as on any network that routes the pod CIDRs; the Service is not involved and the pods' NetworkPolicy applies.

## MetalLB

f's own pools do what MetalLB's L2 mode does ([Coming from MetalLB](#coming-from-metallb)); MetalLB is still the way to announce by BGP, and it keeps working with f as before. MetalLB allocates addresses from pools you give it and announces them, by ARP and NDP from one node (L2 mode) or by BGP from the nodes (BGP mode). Either way the packet arrives at a node addressed to the LoadBalancer address, and f translates it there. MetalLB needs no kube-proxy; with f it needs nothing changed.

1. Install MetalLB as its documentation says (`metallb-native.yaml`). Its speaker runs on the host network, beside f's agent.
2. Give it a pool and an announcement, for example on a kind cluster's docker network:

   ```yaml
   apiVersion: metallb.io/v1beta1
   kind: IPAddressPool
   metadata: {name: pool, namespace: metallb-system}
   spec:
     addresses: ["172.18.255.200-172.18.255.250"]
   ---
   apiVersion: metallb.io/v1beta1
   kind: L2Advertisement
   metadata: {name: l2, namespace: metallb-system}
   ```

3. Create a Service of type LoadBalancer. MetalLB writes its address into the status, and every node's `services` table has it as a frontend.

Notes:

- **L2 mode and `Local`.** MetalLB announces a `Local` Service from a node that has a ready endpoint, so the traffic lands where f has a backend to send it to. It does not use the health-check node port, which f answers anyway.
- **L2 mode and `Cluster`.** All the traffic enters through the announcing node; f sends it on to backends on other nodes from that node's address, as a `Cluster` NodePort does.
- **`kube-proxy` and `strictARP`.** MetalLB's advice to set `strictARP` concerns kube-proxy's IPVS mode, which binds every Service address to a dummy interface. f binds nothing, so there is nothing to set.
- **Source ranges** are enforced by f on the node; MetalLB does not filter.

## What reaches what

| from | to a `Cluster` address | to a `Local` address |
|---|---|---|
| outside, via a node with a backend | every backend; one on this node sees the client, one elsewhere this node's address | this node's backends; the backend sees the client |
| outside, via a node with none | every backend, from this node's address | dropped (the load balancer should not have sent it; the health check said 503) |
| a pod, any node | every backend, the pod's own address seen | every backend (the ClusterIP's, by `internalTrafficPolicy`), the pod's own address seen |
| the node itself, a hostNetwork pod | every backend, the node's address seen | the same |

A source outside the Service's `loadBalancerSourceRanges` is dropped in every row but the last.

## Limits

- f's own pools: [Limits of f's pools](#limits-of-fs-pools).
- An entry in `status.loadBalancer.ingress` that is a `hostname` and no `ip` is no frontend, as under kube-proxy; such a load balancer reaches the nodes at the node port, which f serves ([above](#a-hostname-and-no-address-aws)). EKS has not been tried.
- SCTP ports are not translated.
- ICMPv6 errors about an IPv6 LoadBalancer flow are not translated back, as for every IPv6 Service (docs/kubernetes.md, "Not done yet").
