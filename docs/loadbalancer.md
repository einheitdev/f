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

With **`externalTrafficPolicy: Local`** the cloud asks every node's `healthCheckNodePort` (HTTP `/healthz`) and sends traffic only to the nodes that answer 200. f-agent answers it on each node, with kube-proxy's answers: 200 where the node has a ready endpoint, 503 where it has none or only terminating ones. The backend then sees the client's own address. The port is in the NodePort range; the cloud's firewall rules for its health checkers have to admit it, as they would for kube-proxy.

With **`loadBalancerSourceRanges`** most clouds filter at the load balancer as well. f filters on the node too, for traffic that reaches a node some other way and for pods: a source outside every range is dropped and counted (slot `filtered`, the seventh, of the pinned map `fwl_svc_stats`).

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

- An address in `status.loadBalancer.ingress` that is a `hostname` and no `ip` (as AWS's classic and network load balancers write) is no frontend: such a load balancer reaches the nodes through the node port, which f serves.
- SCTP ports are not translated.
- ICMPv6 errors about an IPv6 LoadBalancer flow are not translated back, as for every IPv6 Service (docs/kubernetes.md, "Not done yet").
