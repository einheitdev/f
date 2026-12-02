# f with a load balancer: a cloud's, or MetalLB

f serves Services of type LoadBalancer and Services with `externalIPs` the way kube-proxy does, with or without kube-proxy in the cluster (docs/kubernetes.md § Services). It does not give out addresses: something else allocates a LoadBalancer's address and writes it into the Service's `status.loadBalancer.ingress`, and something else brings the packets for it to a node. That something is a cloud controller manager on a cloud, and MetalLB (or another bare-metal implementation) elsewhere. This page is how to put the two together.

## What f needs

- **NodePorts on.** In the `f-cni-config` ConfigMap of `deploy/k8s/f-cni.yaml`:

  ```yaml
  data:
    nodeports: "1"
  ```

  This attaches each node's uplink to f's translation, which is where traffic from outside the cluster meets it, and it is what turns on LoadBalancer addresses and externalIPs too. Without it f translates neither, and kube-proxy has to.
- **Nothing else.** The agent watches every Service's status; an address written there is a frontend on every node within a second or two, and one removed is gone as fast. Neither compiles anything, except once when the first Service with source ranges or `externalTrafficPolicy: Local` appears (and once when the last goes).

Check what a node translates:

```
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show table services    # every frontend
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show table svc_origins # ranges, Local
```

## A cloud load balancer

The cloud's controller manager creates the load balancer, writes its address into the Service's status, and points the load balancer at the nodes. How it delivers the traffic decides which of f's paths serves it:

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

MetalLB allocates addresses from pools you give it and announces them, by ARP and NDP from one node (L2 mode) or by BGP from the nodes (BGP mode). Either way the packet arrives at a node addressed to the LoadBalancer address, and f translates it there. MetalLB needs no kube-proxy; with f it needs nothing changed.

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

- An entry in `status.loadBalancer.ingress` that is a `hostname` and no `ip` is no frontend, as under kube-proxy; such a load balancer reaches the nodes at the node port, which f serves ([above](#a-hostname-and-no-address-aws)). EKS has not been tried.
- SCTP ports are not translated.
- ICMPv6 errors about an IPv6 LoadBalancer flow are not translated back, as for every IPv6 Service (docs/kubernetes.md, "Not done yet").
