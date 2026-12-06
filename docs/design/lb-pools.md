# LoadBalancer addresses without MetalLB: design

Decided 2026-12: f gives out LoadBalancer addresses itself and announces them on layer 2, so a bare-metal cluster needs no MetalLB. BGP comes after; a sketch is at the end. What users read is [loadbalancer.md](../loadbalancer.md); this page is why it is built the way it is.

## What it is

A cluster-scoped CRD, `LoadBalancerPool` (`f.einheit.dev/v1alpha1`), and one thread in every agent (`agent/f_agent/lb.py`) around three pure modules: `lbpool.py` (who gets which address, who announces it), `lease.py` (one allocator, which agents are alive) and `l2.py` (the ARP and neighbour discovery frames). With no pool in the cluster the thread does nothing: no Lease, no socket, no API write.

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: LoadBalancerPool
metadata: {name: lan}
spec:
  addresses: ["192.168.1.240-192.168.1.250", "fd00:1::100/120"]
  default: false          # true: also Services with no loadBalancerClass
  autoAssign: true        # false: only on request
  serviceSelector: {}     # optional
  namespaceSelector: {}   # optional
  announce:
    type: l2
    interface: ""         # optional; default: each node's uplink
    nodeSelector: {}      # optional; default: every node
status: {total: 267, used: 3, free: 264, problem: ""}
```

## Decisions

**Cluster-scoped, like FirewallPolicy.** Addresses are the network's, not a namespace's; who may use a pool is the pool's `namespaceSelector`, written by whoever may write pools.

**The class rule: f's class always, class-less only by a pool's `default: true`.** `spec.loadBalancerClass: f.einheit.dev/lb` is f's. A Service with no class belongs to the cluster's default implementation, and two defaults write the same status in turns. So f takes class-less Services only when a pool says `default: true`, and then still not when (a) the API serves MetalLB's group `metallb.io` (asked every 60 seconds by every agent; the pool's `status.problem` and `kubectl f status` say so), or (b) the Service's status already holds an address from outside every pool or a hostname (a cloud controller wrote it; f never replaces what it could not have given). `kubectl f status` also flags a default pool on a cloud (nodes' `providerID`). A field on the pool and not an `f-cni-config` key, because it changes without restarting agents and shows in `kubectl get lbpool`. An address in the status of a Service that is not f's but inside a pool is treated as in use and given to nobody else.

**No sharing in v1.** One address, one Service. Sharing needs a key that says two Services consent and a per-port collision check across them; nothing asked for it yet, and the refusal is an Event (`AddressInUse`), not silence.

**Requests.** `f.einheit.dev/lb-address` (one address per family, comma-separated) or `spec.loadBalancerIP`; `f.einheit.dev/lb-pool` names a pool. A request that cannot be met leaves the Service pending with an Event; it is never answered with a different address.

**Dual stack.** `spec.ipFamilies` decides the families, one address each, in that order. `RequireDualStack` is all or nothing; otherwise the Service gets what there is and an Event names the family that is missing.

**The record of truth is `status.loadBalancer.ingress`.** There is no allocation table. `lbpool.allocate` first keeps every address already in a status that is still valid (oldest Service first when two hold one), then serves the Services that are short. It is a pure function of pools and Services, so an allocator that restarts or a new one on another node re-derives the same state and writes nothing. A deleted Service frees its address by being gone; a Service that stops being a LoadBalancer has its status emptied by the API server.

**One allocator, by a Lease.** The agents are a DaemonSet with no controller above them. Each status write is one Service's own object, so the API server's optimistic concurrency cannot see two agents giving the same address to two different Services from caches that are a moment apart. Exactly-once therefore needs one writer: the holder of the Lease `f-lb/allocator` (15 s duration, renewed every 2 s, a holder stops writing 5 s before anyone may take over). A separate Deployment would be one more thing to install and schedule on a cluster whose network is not up yet; the agents are already everywhere. What a handover could still do wrong (an old holder's last write) is undone by the next pass: the younger of two Services holding one address is given another.

**Who announces: a deterministic choice among live nodes, not a Lease per address.** Every agent computes, from the same Services, pools and set of live nodes, the node with the highest hash of (node, Service) (rendezvous hashing), and announces exactly the addresses for which that is itself. Against a Lease per address: Services spread over the nodes without a rebalancer, one expiry moves all of a dead node's addresses, `externalTrafficPolicy: Local` is one more filter on the candidates (nodes with a ready endpoint) instead of an election that has to be re-run, and the API load is by announcing nodes, not by Services. Both families of a Service land on the same node. The price: a node that returns takes its addresses back (the ranking is stateless), a second move that a Lease per address would not make. MetalLB's L2 mode makes the same trade.

**Liveness: a Lease per node, renewed every second, dead after four.** A Node's Ready condition takes about 40 seconds to notice a dead node and never notices a dead agent. So each agent that may announce (NodePorts on, an uplink, passes succeeding, selected by some pool) renews `f-lb/node-<name>`. No clocks are compared: a watcher notes on its own monotonic clock when it last saw a Lease change. A stopping agent empties its Lease, which is seen at once. **Failover time: at most 4 s plus a pass (0.5 s) for a node or agent that dies without a word; a pod that is deleted takes as long as its preStop hook, a second or two.** Measured on kind (tests/e2e/kind_lbpool.py, 2026-12-06): 2.5 s and 3.0 s after `docker kill` of the announcing node; 0.6 s, 0.9 s and 2.1 s after deleting the announcer's f pod. The cost is one small write a second per announcing node: restrict `announce.nodeSelector` on a large cluster.

**A watcher that cannot see does not judge.** An agent's own renewals come back through its watch. While they do not (API away, watch being re-made), the others' silence means nothing and the last view stands. Otherwise an API outage would make every node claim every address.

**Brief double announcement is tolerated.** Agents decide from caches, so for a moment two can believe they own an address. Every node translates every LoadBalancer address, so traffic to either works (for `Local`, both have endpoints by construction); the node that keeps the address repeats its gratuitous frames when its candidates change.

**The Leases live in their own namespace, `f-lb`.** A node's Lease name is not known in advance, and RBAC cannot narrow `create` or a name pattern; `update` on Leases in kube-system would be the right to take the controller manager's lock. A namespace that holds nothing else makes the grant harmless.

## Where ARP and neighbour discovery are answered

In the agent, on raw packet sockets (`l2.py`), not in the datapath. The preference was a table read by the uplink program. What stands in the way:

- **FWL cannot make a packet.** An answer needs an action that rewrites a request into its reply (swap the Ethernet addresses, write the ARP opcode and sender, or build a neighbour advertisement with a fresh ICMPv6 checksum) and sends it back out of the interface it arrived on, plus an address-keyed table of announced addresses, and all of that in the interpreter, the BPF emitter and the corpus. That is a language feature, not a table.
- **Takeover has no request.** Gratuitous ARP and unsolicited advertisements are originated, which no tc or XDP program can do; userspace would send frames either way.
- **An answer must die with the agent that was chosen.** Liveness is the agent's Lease. A table in `fd` would go on answering after the agent died, and two nodes would claim one address until someone cleaned up. A socket closes with its process.

The alternative of putting the address on a dummy device and letting the kernel answer was rejected for the same last reason (the address outlives the agent), because the kernel does not answer neighbour solicitations for an address on another interface, and because a local address changes the node's own source address selection and delivery.

Details that matter: the address is on no interface, so the kernel never answers for it too; sent frames skip the uplink's tc programs (`PACKET_QDISC_BYPASS`), so fd's egress policy has no say over an announcement; the IPv6 socket has a classic BPF filter for neighbour solicitations so the agent is not woken per packet; the solicited-node group is joined with `IPV6_JOIN_GROUP` so MLD-snooping switches deliver it. Trade-off recorded: an ARP answer costs a wakeup of a Python thread (fractions of a millisecond, once per neighbour cache lifetime per client), and XDP NodePort acceleration does not see ARP at all.

If FWL later grows reply synthesis, the responder can move into the uplink program with a TTL on the table entries (refreshed by the agent) to keep the liveness coupling; the allocator and the choice of announcer do not change.

## Limits of layer 2

One node carries all of a Service's traffic (it is then spread over backends by f as for a NodePort). The pool's addresses must be on the nodes' own layer-2 segment. Failover is seconds, not milliseconds, and connections that ran through the node that died are lost: the node that takes over has no conntrack entry for them.

## BGP, later: a sketch

`announce.type: bgp` on a pool, and a second cluster-scoped CRD, `BGPPeer` (peer address and ASN, our ASN, optional `nodeSelector`, password Secret, BFD on or off). Every selected node speaks to its peers and advertises a /32 or /128 per allocated address: all nodes for `Cluster` (the router does ECMP, which removes the one-node limit), only nodes with a ready endpoint for `Local`. The allocator, the class rule and the status are unchanged; only "who announces" becomes "every candidate" instead of "the chosen one", so `lbpool.candidates` is reused as is. Open questions: the speaker (a minimal BGP speaker in the agent is about a thousand lines for OPEN/KEEPALIVE/UPDATE with MP-BGP for IPv6, with no dependency; embedding GoBGP or FRR means a second container and its configuration), graceful restart so an agent upgrade does not withdraw routes, and whether node podCIDRs should be advertised by the same session.
