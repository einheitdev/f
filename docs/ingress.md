# Ingress controllers and Gateways on f

f is not an HTTP proxy and does not become one. It reads no Host header, terminates no TLS and has no Ingress controller of its own; of the Gateway API it serves `TLSRoute` passthrough alone, by the name a connection asks for, since 0.18 ([kubernetes.md § Gateway API: TLS passthrough](kubernetes.md#gateway-api-tls-passthrough)). HTTP routing is the work of a proxy that runs in pods; f is the network under it and the firewall in front of it. This page is how that fits together with the two proxies it was verified with: **ingress-nginx** (the `Ingress` API) and **Envoy Gateway** (the Gateway API). *Since 0.16*; [Verified](#verified) has the versions, the date and what was checked.

| | who does it |
|---|---|
| the address clients connect to | f: a [`LoadBalancerPool`](loadbalancer.md) gives the controller's Service an address and one node answers ARP and neighbour discovery for it (or a cloud's load balancer, or MetalLB) |
| that address and port to a proxy pod, on any node | f: the Services translation, with `externalTrafficPolicy`, `loadBalancerSourceRanges`, node ports and the health-check port |
| who may open a connection to the proxy at all, how fast, and who is banned | f: NetworkPolicy, and a [FirewallPolicy](#what-f-adds-in-front-of-the-proxy) at the proxy pods' veths |
| TLS, Host and path routing, HTTP rate limits, retries, authentication | the proxy |
| the proxy to the backend pods | f: pod networking and the backends' NetworkPolicy |
| which names the proxy may reach outside the cluster | f: an [FQDNPolicy](#egress-by-name-fqdnpolicy) |

Nothing on this page needs kube-proxy or MetalLB, and everything on it was also run once with kube-proxy in the cluster and once with WireGuard between the nodes.

## Before you install a controller

- **`nodeports: "1"`** in `f-cni-config`, which `kubectl f install` sets on every platform: it turns on node ports and LoadBalancer addresses ([loadbalancer.md § What f needs](loadbalancer.md#what-f-needs)).
- **An address for the controller's Service.** On bare metal, a `LoadBalancerPool`. Both controllers create a Service of type LoadBalancer that names no `loadBalancerClass`, so the pool has to say `default: true` for them to get an address as they are installed ([deploy/examples/ingress/pool.yaml](../deploy/examples/ingress/pool.yaml)):

  ```yaml
  apiVersion: f.einheit.dev/v1alpha1
  kind: LoadBalancerPool
  metadata:
    name: ingress
  spec:
    default: true
    addresses:
      - 192.168.1.240-192.168.1.250
  ```

  Without a default pool, set `loadBalancerClass: f.einheit.dev/lb` on the Service where the controller's chart lets you (ingress-nginx's chart: `controller.service.loadBalancerClass`). The field cannot be changed on a Service that exists. On a cloud, or beside MetalLB, leave the pool out: their addresses work as before ([loadbalancer.md](loadbalancer.md)).
- **Without any LoadBalancer**, the Service's node ports work on every node.

## ingress-nginx

The Kubernetes project retired ingress-nginx in March 2026 and its repository is archived; 1.15.1 is its last release. It is on this page because a great many clusters still run it, and a CNI that broke it would break them. For a new cluster, prefer a Gateway API implementation ([below](#envoy-gateway)).

Install it as its documentation says. Nothing is changed for f:

```sh
kubectl apply -f https://raw.githubusercontent.com/kubernetes/ingress-nginx/controller-v1.15.1/deploy/static/provider/cloud/deploy.yaml
kubectl -n ingress-nginx get svc ingress-nginx-controller
```

```text
NAME                       TYPE           CLUSTER-IP      EXTERNAL-IP      PORT(S)                      AGE
ingress-nginx-controller   LoadBalancer   10.96.105.161   172.20.255.200   80:30201/TCP,443:31274/TCP   45s
```

The address is from f's pool, and `kubectl f status` says which node announces it. What to know:

- **The admission webhook works.** The API server calls the controller's pod (`ingress-nginx-controller-admission`, port 8443) for every Ingress; on f that call goes from the control plane's node to the pod's address like any other, with or without kube-proxy. Until the controller's pod is ready, and for a moment after (its node's agent has to see it), the webhook's Service has no backend: the API server's connection is refused at once and `kubectl apply` of an Ingress fails with `failed calling webhook ... connect: operation not permitted`. Wait for the rollout and apply again; a script should retry. Once you put NetworkPolicy around the controller, the webhook needs a rule of its own ([below](#networkpolicy-around-a-controller)).
- **IPv6.** The manifest's Service is single-stack. On a dual-stack cluster, `kubectl -n ingress-nginx patch svc ingress-nginx-controller -p '{"spec":{"ipFamilyPolicy":"PreferDualStack"}}'` gives it an IPv6 address from the pool as well, and both are served.
- **`externalTrafficPolicy: Local`** is the manifest's choice, and the right one: see [The client's address](#the-clients-address).
- **The bare-metal manifest** (`provider/baremetal`) makes the Service a NodePort; it works the same way through any node's address.
- **The kind manifest** (`provider/kind`) and any install with `controller.hostPort.enabled` rely on hostPort, which f does not serve ([below](#hostport-is-not-served)). Use the cloud manifest with a pool, as above; on kind this needs no port mapping in the cluster's config, because the pool's addresses are reachable on kind's docker network.

## Envoy Gateway

Install it as its documentation says, then a GatewayClass, a Gateway and routes:

```sh
kubectl apply --server-side -f https://github.com/envoyproxy/gateway/releases/download/v1.10.0/install.yaml
```

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: eg
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: eg
  namespace: app
spec:
  gatewayClassName: eg
  listeners:
    - {name: http, protocol: HTTP, port: 80}
    - name: https
      protocol: HTTPS
      port: 443
      hostname: "*.example.test"
      tls:
        certificateRefs: [{name: example-tls}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: blue
  namespace: app
spec:
  parentRefs: [{name: eg}]
  hostnames: [blue.example.test]
  rules:
    - backendRefs: [{name: blue, port: 80}]
```

For each Gateway, Envoy Gateway starts Envoy pods in `envoy-gateway-system` and a Service of type LoadBalancer in front of them, with `externalTrafficPolicy: Local`. f gives that Service an address, which Envoy Gateway writes into the Gateway's status:

```text
$ kubectl get gateway -A
NAMESPACE   NAME   CLASS   ADDRESS          PROGRAMMED   AGE
app         eg     eg      172.20.255.201   True         30s
```

What to know:

- **`TCPRoute`, `TLSRoute` (passthrough, by SNI) and `UDPRoute` work**, as do `HTTPRoute`s over HTTP and HTTPS: to f each listener is one more port of the same Service.
- **Envoy listens on other ports than the Gateway's.** A listener on a port under 1024 is a container port 10000 higher (80 is 10080, 443 is 10443); one on 1024 or above keeps its port. f translates the Service's port to the container's before any policy reads the packet, so NetworkPolicy and FirewallPolicy on the Envoy pods name **10080 and 10443**, never 80 and 443.
- **A NetworkPolicy in the backends' namespace must admit `envoy-gateway-system`**, where the proxies run, not the Gateway's namespace.
- **f could serve the L4 routes itself**, without a proxy. It does not; [design/gateway-l4.md](design/gateway-l4.md) is what it would take.

## The client's address

A proxy tells the backend who the client was (the `X-Forwarded-For` header) from the source address of the connection it accepted. What that address is depends on the controller Service's `externalTrafficPolicy`, exactly as for any Service ([loadbalancer.md § What reaches what](loadbalancer.md#what-reaches-what)):

| | `Local` | `Cluster` |
|---|---|---|
| the proxy pod sees | the client's own address, always | the client's address when the connection entered through the pod's own node; **that node's address** when it entered through another |
| a node without a proxy pod | does not answer for the address or the node port (and f does not announce a pool address from it) | forwards to a proxy on another node |
| `X-Forwarded-For` at the backend | the client | the client or a node, depending on the path |

Use `Local`, which both controllers' manifests do. With `Cluster`, the header is wrong for part of the traffic, and anything that counts per source at the proxy (nginx's `limit_req`, f's [FirewallPolicy](#what-f-adds-in-front-of-the-proxy)) counts a node as one client. With f's own pool and `Local`, the one node that announces the address always has a proxy pod, so nothing is lost by it.

**f speaks no PROXY protocol.** It forwards packets and never opens a connection of its own, so it has nowhere to write a PROXY header. Leave ingress-nginx's `use-proxy-protocol` off (with it on, nginx answers nothing: every connection arrives without the header it waits for) and do not ask Envoy for it on a listener. `Local` gives the proxy the client's address without it. Behind a cloud load balancer that does send PROXY protocol, the proxy's setting belongs to that load balancer and f passes the bytes through.

`loadBalancerSourceRanges` on the controller's Service is enforced by f on every node: a source outside every range gets no answer at the LoadBalancer address. As under kube-proxy, the ranges do not apply to the node ports.

## NetworkPolicy around a controller

Three examples, applied together or apart, are in [deploy/examples/ingress](../deploy/examples/ingress):

- [`app-networkpolicy.yaml`](../deploy/examples/ingress/app-networkpolicy.yaml): the application's namespace admits the controllers' namespaces and nobody else.
- [`ingress-nginx-networkpolicy.yaml`](../deploy/examples/ingress/ingress-nginx-networkpolicy.yaml): default-deny both ways in `ingress-nginx`; the world may reach the controller on 80 and 443; the controller may reach the backends, the cluster's DNS and the API server.
- [`envoy-gateway-networkpolicy.yaml`](../deploy/examples/ingress/envoy-gateway-networkpolicy.yaml): the same for `envoy-gateway-system`, with the proxies and the controller apart.

Two rules in each controller's policy name the API server **by address**, and leaving either out is the classic way to break a controller with NetworkPolicy, on any CNI:

- **Egress to the API server.** The controller watches the API. Its connection to the `kubernetes` Service is translated to the API server's own address and port before any policy reads it (f always judges the real backend), so the rule is an `ipBlock` of the control plane nodes' addresses on port 6443, not the ClusterIP on 443. Without it a new controller pod never becomes ready.
- **Ingress from the API server, for the webhook.** The API server runs on the control plane's host network, so its call to the controller's webhook comes from a node's address, which no pod or namespace selector matches. The rule is an `ipBlock` of the control plane nodes' addresses on the webhook's port (8443 for ingress-nginx, 9443 for Envoy Gateway). Without it, every `kubectl apply` of an Ingress waits ten seconds and fails with `failed calling webhook "validate.nginx.ingress.kubernetes.io" ... context deadline exceeded`.

A controller that ran before the policy keeps its open connections to the API server (an established flow stays admitted), so a policy missing these rules looks fine until the next restart. `kubectl f drops` says which rule is missing, with the pod, the peer and the policies that isolate it:

```text
$ kubectl f drops --in ingress-nginx
kind-worker  2026-12-06T18:15:16Z  egress   ingress-nginx/ingress-nginx-controller-5b594bcb7f-zs6vm -> node/kind-control-plane:6443/tcp  policy ingress-nginx/controller,default-deny  (sent by ingress-nginx/ingress-nginx-controller-5b594bcb7f-zs6vm: pods tc_ingress rule 1, line 126)
kind-worker  2026-12-06T18:16:03Z  ingress  node/kind-control-plane -> ingress-nginx/ingress-nginx-controller-5b594bcb7f-zs6vm:8443/tcp  policy ingress-nginx/controller,default-deny  (delivered to ingress-nginx/ingress-nginx-controller-5b594bcb7f-zs6vm: pods tc_egress rule 3, line 157)
```

The first line is the controller refused the API server, the second the API server refused the webhook. `kubectl f explain --from node kind-control-plane --to pod ingress-nginx/<pod>:8443/tcp` answers the same question before anything is sent, and names the rule that admits it once it is there. The kubelet's probes need no rule: traffic from a node to its own pods is always allowed.

### The controller on the host network

ingress-nginx is often run with `hostNetwork: true` (a DaemonSet on edge nodes, nginx bound to the nodes' ports 80 and 443). It works on f: clients reach `<node>:80`, and nginx reaches backends on every node. Three things change, as on any CNI:

- **The controller is the node to NetworkPolicy.** Its connections to backends come from the node's address, so `app-networkpolicy.yaml`'s namespace selector no longer matches them: backends on the controller's own node still answer (a node reaches its own pods), backends on other nodes are refused, and `kubectl f drops` shows `node/<name> -> app/<pod>:8080/tcp`. Admit the nodes' addresses with an `ipBlock`.
- **No NetworkPolicy selects it**, and neither does a FirewallPolicy's `endpoints pods` block: a host-network pod has no veth. To limit or ban sources in front of it, write the FirewallPolicy for the node's uplink (`endpoints uplink`, [kubernetes.md § FirewallPolicy](kubernetes.md#firewallpolicy-policy-written-in-fwl)).
- **The client's address is always the client's**: nothing translates a connection to the node's own port.

### hostPort is not served

**f ignores a pod's `hostPort`.** The pod starts, nothing reports an error, and the node's port refuses connections: f's CNI configuration has no port-mapping plugin, and f's own translation does not make host ports frontends yet. This affects ingress-nginx's kind manifest (`provider/kind`) and its chart's `controller.hostPort.enabled`, and any other workload that publishes itself by hostPort.

Use one of the three things that work: a LoadBalancer Service with an address from f's pool, the Service's node ports, or `hostNetwork: true`. It should be served, and silently ignoring it is the worst of the choices; [kubernetes-internals.md § Not done yet](kubernetes-internals.md#not-done-yet-in-detail) says what it takes.

## What f adds in front of the proxy

A proxy can only refuse a client after it has accepted the connection: the handshake is done, a worker has woken, and for HTTPS the TLS negotiation has been paid for. nginx's `limit_req` and `limit_conn` and Envoy's rate limit filters work there, and they are the right tools for limits that need the request (a path, a header, an API key). What they cannot do is not accept. f can: a FirewallPolicy's rules run in the kernel at the proxy pod's veth, before the proxy's listening socket sees the packet, and what they learn is kept in a kernel table that the next packet reads.

### A rate limit and a learned ban: ingress-guard

[`deploy/examples/ingress/ingress-guard.yaml`](../deploy/examples/ingress/ingress-guard.yaml), for ingress-nginx's pods ([`gateway-guard.yaml`](../deploy/examples/ingress/gateway-guard.yaml) is the same for Envoy Gateway's proxies, on ports 10080 and 10443):

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: ingress-guard
spec:
  namespaceSelector:
    matchLabels: {kubernetes.io/metadata.name: ingress-nginx}
  podSelector:
    matchLabels: {app.kubernetes.io/component: controller}
  tables:
    trusted: ["192.0.2.0/24"]
  policy: |
    table banned {
      kind = ipv4
      max = 65536
      ttl = 600
    }
    table trusted {
      kind = cidr4
      max = 1024
      source = "/etc/f/trusted.txt"
    }
    endpoints pods

    # What is delivered to the controller's pods.
    @tc_egress(pods)
    allow if pkt.src_ip in trusted
    drop if pkt.src_ip in banned
    # The 21st new connection of one source within a second bans it
    # for ten minutes, on every port and with its open connections.
    remember pkt.src_ip in banned if pkt.proto == tcp
      and pkt.dst_port in [80, 443] and pkt.tcp.syn and not pkt.tcp.ack
      limited by rate_limit(20, per=src_ip)
    # Short of a ban: ten new connections a second per source pass,
    # the rest are dropped and the client's TCP tries again.
    drop if pkt.proto == tcp and pkt.dst_port in [80, 443]
      and pkt.tcp.syn and not pkt.tcp.ack
      limited by rate_limit(10, per=src_ip)
    count ingress_new if pkt.proto == tcp and pkt.dst_port in [80, 443]
      and pkt.tcp.syn and not pkt.tcp.ack
    allow
  tests:
    ...
```

Read from the top, for each packet delivered to a controller pod:

1. A source in `trusted` is exempt from everything below. The table is data (`spec.tables`), so adding your monitoring or an upstream CDN's ranges is a table write on every node, with no compile.
2. A banned source is dropped: every packet, on every port, its open connections included.
3. A new connection (a SYN) to 80 or 443 is counted per source. Once a source has opened twenty in the current second, the next puts it in `banned` for ten minutes.
4. Short of that, once a source has opened ten in the current second, further SYNs in that second are dropped. The client's TCP sends the SYN again a second later, so a browser that opens a burst of connections is slowed, not broken.
5. Everything else passes, on to NetworkPolicy, which decides as it would without this policy: a FirewallPolicy only ever takes traffic away ([the precedence](kubernetes.md#how-it-composes-the-precedence)).

The numbers are the example's. Set them from what one address of yours legitimately does: an office behind one NAT address opens far more than ten connections a second, and a load test is a hammer by definition. The file carries its tests (three sequences: the limit, the ban with an open connection cut, the trusted source), so a changed number that no longer does what the tests say is refused before it reaches a node:

```text
$ kubectl f policy test deploy/examples/ingress/ingress-guard.yaml deploy/examples/ingress/gateway-guard.yaml
PASS  FirewallPolicy ingress-guard
  pass  ten new connections a second pass, the next are dropped
  pass  the 21st new connection in a second bans the source
  pass  a trusted source is never limited
  @tc_egress(pods): 4 rules in the node's policy
PASS  FirewallPolicy gateway-guard
  ...
```

What it needs, and what it does not do:

- **`externalTrafficPolicy: Local` on the controller's Service.** The policy counts the source address of the packet at the pod. Under `Cluster`, a connection that entered through another node arrives from that node's address: one hammering client then gets **the node** banned, and with it every client that enters through that node. This was verified, not assumed: with `Cluster`, forty connections at once through the other node's port put that node's address in `banned`, and a second client through the same node was refused.
- **It counts connections, not requests.** A thousand requests on one kept-alive connection are one SYN. Limits per request are the proxy's.
- **It reads IPv4.** On a dual-stack Service, IPv6 clients are neither limited nor banned by it. Each family needs saying ([kubernetes.md](kubernetes.md#a-worked-example-a-learned-ban-on-a-namespaces-ssh-pods)): add a second learned table of `kind = ipv6` and the same three rules reading `pkt.src_ip6` (`drop if pkt.src_ip6 in banned6`, `remember pkt.src_ip6 in banned6 if ... limited by rate_limit(20, per=src_ip)`; `per=src_ip` keys an IPv6 packet by its IPv6 source). That form passes `kubectl f policy test` with `tcp6(...)` cases; it was not exercised with traffic on the cluster.
- **A ban is each node's own.** The table is in the datapath of the node that saw the connections. With a pool address and `Local` that is the one node all of the traffic enters through; a source that reaches several nodes' ports is banned on each as it earns it.
- **A ban's end cannot be tested in `.pkt`** yet: a sequence step's `advance` does not age a learned table or a rate limit's second, so the tests hold the ban and not its expiry.
- **The proxy on the host network** has no veth for this policy to sit on ([above](#the-controller-on-the-host-network)).

### Seeing it

Forty connections at once from one address outside the cluster, with drop events on (`drop-events: "on"`, [observability.md](observability.md#seeing-drops-why-was-this-dropped)):

```text
$ kubectl f bans
kind-worker  ingress-guard  banned  172.20.0.4  3s ago, 597s left of 600s
$ kubectl f drops --in ingress-nginx
kind-worker  2026-12-06T18:21:38Z  firewall 172.20.0.4 -> ingress-nginx/ingress-nginx-controller-5c87466db8-hqwzf:80/tcp  FirewallPolicy ingress-guard rule 1 (drop if pkt.src_ip in banned; learned table banned)  (delivered to ingress-nginx/ingress-nginx-controller-5c87466db8-hqwzf: pods tc_egress rule 0, line 193)
$ kubectl f explain --node kind-worker --from 172.20.0.4 --to 172.20.255.200:80/tcp
ALLOWED both ways unless 172.20.0.4 is banned or rate-limited by FirewallPolicy ingress-guard (learned state, not visible to explain): 172.20.0.4 -> 172.20.255.200:80/tcp, delivered to pod ingress-nginx/ingress-nginx-controller-5c87466db8-hqwzf; admitted by ingress-nginx/controller ingress[0]
...
$ kubectl f unban 172.20.0.4
lifted 172.20.0.4 from ingress-guard's banned on node kind-worker
```

`drops` names the policy, its rule as written and the learned table the rule read. `explain` follows a packet from outside through the LoadBalancer address to the controller's pod and lists each rule of the policy that judges it; what the datapath has learned (who is banned, how full a second's budget is) is not in its model, and it says so rather than guessing. Ask a node that runs a proxy pod (`--node`; `kubectl f status` names the one announcing the address): under `Local` any other node answers, rightly, `DROPPED ... the Services translation decided it (no_backend)`. `unban` lifts a ban now; it does not exempt the source, which is what `trusted` is for. The `count` rule is in `f_policy_counter_packets_total` under the policy's prefixed name ([kubernetes.md § Seeing what a policy does](kubernetes.md#seeing-what-a-policy-does)).

### Egress by name: FQDNPolicy

A controller's own egress is small and known: the backends, DNS, the API server. `ingress-nginx-networkpolicy.yaml` says exactly that, and for most installs that is the whole answer. An FQDNPolicy earns its place when the proxy must reach something outside the cluster by name: a backend that is an `ExternalName` Service, an external authentication endpoint. [`controller-egress-fqdn.yaml`](../deploy/examples/ingress/controller-egress-fqdn.yaml) admits one name on one port, on top of the NetworkPolicy:

```yaml
apiVersion: f.einheit.dev/v1alpha1
kind: FQDNPolicy
metadata:
  name: controller-upstreams
  namespace: ingress-nginx
spec:
  podSelector:
    matchLabels: {app.kubernetes.io/component: controller}
  egress:
    - names: ["upstream.example.test"]
      ports:
        - {protocol: TCP, port: 8080}
```

nginx resolves an `ExternalName` backend itself, through the cluster's DNS, and each node's datapath learns the answer as it is delivered to the controller's pod ([kubernetes.md § What a name allows](kubernetes.md#what-a-name-allows)). An answer nginx got before the policy was in force teaches nothing, so the first requests after applying it fail until nginx asks again, which it does when the answer's TTL runs out. Apply it with the NetworkPolicy, never instead of it: on its own an FQDNPolicy isolates the controller for egress and leaves it DNS and the names, which cuts it off from its backends and the API server.

## Rolling restarts

Measured on kind with 200 to 500 requests a second from outside the cluster over eight kept-alive connections, to the pool's address:

- **f's DaemonSet restarted** (`kubectl -n kube-system rollout restart ds/f`): no request failed, of 45,000 by hand and of 20,000 in each run of the e2e script. Pods keep their network through an agent's restart, and the address is taken over by another node while the announcing node's agent is away ([loadbalancer.md § How it works](loadbalancer.md#how-it-works)).
- **ingress-nginx restarted** (two replicas, `rollout restart`): 7 to 20 of 25,000 to 30,000 requests failed by hand, each at once and none by timing out: they were in flight on kept-alive connections that the leaving nginx closed. The count was the same order under `Local` and `Cluster`. Under `Local` new connections also waited up to one second once, while the address moved to a node whose pod was ready. The e2e script's four runs failed 4, 6, 10 and 48 of 15,000: the count depends on where the scheduler puts the new pods, and the run with 48 was not taken apart. The likely cause is the moment under `Local` when the announcing node's last ready pod has gone and the address has not yet moved.

To lose fewer under `Local`: more than one replica, a rollout that brings the new pod up before the old one leaves (`maxUnavailable: 0`), and replicas on more nodes than one, so that the address always has a node with a ready pod to move to.

## Measured

What the FirewallPolicy costs, small and honest: **kind on one workstation** (20 threads, shared with other work at the time), where the load generator, both nodes, nginx and the backends compete for the same CPUs. It says what the policy costs relative to the same path without it, and nothing about what nginx or f do on real machines. It is not a benchmark of record.

The path: fortio 1.77.0 in a container on kind's network, the pool's address, the announcing node's uplink, f's translation, the controller pod's veth (where the policy's rules run), nginx (ingress-nginx 1.15.1, one replica, `keep-alive-requests` raised so that connections stay open), a backend pod. Eight kept-alive connections; five rounds of 15 seconds each, alternating without and with `ingress-guard`; median and range. With the policy in force, every packet of every connection passes its rules (the `trusted` and `banned` lookups, the SYN tests) and none fires.

| | without the policy | with `ingress-guard` |
|---|---|---|
| as fast as eight connections carry: requests a second | 62,011 (51,656 to 64,781) | 58,362 (53,293 to 62,005) |
| mean latency | 129 µs (123 to 155) | 137 µs (129 to 150) |
| 99th percentile | 302 µs (282 to 565) | 379 µs (315 to 506) |
| at 5,000 requests a second: mean latency | 212 µs (195 to 233) | 205 µs (196 to 268) |
| 99th percentile | 450 µs (401 to 477) | 427 µs (412 to 637) |

Flat out, the median with the policy is 6% lower, and the two ranges overlap almost entirely: the machine's own noise between rounds (25% from the slowest to the fastest round without the policy) is larger than the policy's cost. At a fixed 5,000 requests a second no difference can be told. An earlier five rounds on the same cluster gave medians of 69,270 and 67,557 requests a second, 2.5% apart. What can be said is that the policy costs a few percent of this path's throughput at most, on this machine.

The ban path, one run each: a second fortio from its own address opens a new connection for every request, as fast as it can, while the first sends 5,000 requests a second.

| | the measured client, 75,000 requests | the hammering source, 21 seconds |
|---|---|---|
| without the policy | all answered; mean 227 µs, 99th percentile 721 µs | 584,760 requests answered, each on a new connection (about 27,800 a second) |
| with `ingress-guard` | all answered; mean 182 µs, 99th percentile 376 µs | 12 answered, then banned: 83 more requests, none answered |

Without the policy nginx accepted and served every one of the hammering source's connections, and the measured client's 99th percentile rose by about half over the quiet runs above. With it, the source was banned within its first second, nginx saw nothing more of it, and the measured client's latency was as without any hammering. Each dropped packet cost f two table lookups at the veth (`trusted`, then `banned`).

Run it again against the cluster `tests/e2e/kind_ingress.py` leaves when it is not given `--delete`:

```sh
tests/e2e/kind_ingress.py --kind KIND --kubectl KUBECTL --work WORK \
  --image docker.io/library/f:TAG \
  --compiler-image docker.io/library/f-compiler:TAG --skip-envoy
tests/perf/ingress_bench.py --kubectl KUBECTL --kubeconfig WORK/kubeconfig \
  --address ADDRESS --json results.json
```

`ADDRESS` is the controller Service's IPv4 address (`kubectl -n ingress-nginx get svc`). Each measured run is one command, which the script prints the numbers of:

```sh
docker run --rm --network kind fortio/fortio:1.77.0 load -quiet -json - \
  -r 0.00001 -qps 0 -c 8 -t 15s -timeout 2s -allow-initial-errors \
  -H "Host: blue.example.test" http://ADDRESS/hostname
```

`-qps 5000` for the latency runs, and `-keepalive=false` for the hammering source.

## Verified

On 2026-12-06, with f from master (0.16.0-dev) as a cluster's only CNI: kind 0.33.0, Kubernetes 1.37.0, two nodes, dual stack, no kube-proxy, native routing; clients in containers on kind's docker network that are no node. `tests/e2e/kind_ingress.py` runs every row marked *e2e* and is a job of the release check ([releasing.md](releasing.md)); the rest was done by hand on the same cluster.

| | ingress-nginx 1.15.1 (nginx 1.27.1) | Envoy Gateway 1.10.0 (Envoy 1.40.2, Gateway API 1.6.1) |
|---|---|---|
| installed from the release's manifest, unchanged | yes, *e2e* | yes, *e2e* |
| Service of type LoadBalancer given an address by f's pool, reached from outside | yes, IPv4 and IPv6, *e2e* | yes, IPv4, *e2e* |
| HTTP and HTTPS routing by host to two backends | yes, *e2e* | yes (HTTPRoute), *e2e* |
| `TCPRoute`, `TLSRoute` (passthrough), `UDPRoute` | not applicable | yes, *e2e* |
| the client's address at the backend, `Local` | yes, both families, *e2e* | yes, *e2e* |
| the client's address at the backend, `Cluster` | only through the proxy's own node; another node's address otherwise, *e2e* | not run (the same Service path) |
| PROXY protocol | f sends none; `use-proxy-protocol` breaks every request (by hand) | not run |
| node ports | yes; `Local` on the proxy's node only, *e2e* | yes, *e2e* |
| health-check node port | 200 with a proxy pod, 503 without, *e2e* | not run |
| `loadBalancerSourceRanges` | enforced at the address, not at the node port, *e2e* | not run |
| admission webhook called by the API server | yes, admits and refuses, *e2e* | not checked apart: Envoy Gateway's pods restart and serve under default-deny, *e2e* |
| default-deny NetworkPolicies around the application and the controller | yes, with the two API server rules, *e2e* | yes, *e2e* |
| controller on the host network | yes, *e2e*; backends' NetworkPolicy must admit the nodes (by hand) | not run |
| hostPort | **not served** (printed by the e2e as a note) | not applicable |
| FirewallPolicy: rate limit, ban, `bans`, `drops`, `explain`, `unban` | yes, *e2e* | yes, *e2e* |
| FQDNPolicy for an `ExternalName` backend | yes, *e2e* | not run |
| rolling restart of the controller under load | 4 to 48 of 15,000 requests failed, *e2e* (bounded at 1%) | not run |
| rolling restart of f under load | none of 45,000 failed, *e2e* (bounded at 0.1%) | not run |

The e2e script passed all 17 of its checks on 2026-12-06 in three shapes: without kube-proxy (the default), with kube-proxy in the cluster (`--kube-proxy`), and with `encryption: wireguard` between the nodes (`--encryption wireguard`). Over its four runs, ingress-nginx's rolling restart failed 4 to 48 of 15,000 requests and f's none of 20,000.

## Limits

- **No HTTP in f.** No HTTP-aware policy, no Ingress controller, of the Gateway API only `TLSRoute` passthrough (a Gateway with HTTP listeners is a proxy's). A FirewallPolicy sees addresses, ports and TCP flags, never a Host header or a path.
- **hostPort is not served**, silently ([above](#hostport-is-not-served)).
- **No PROXY protocol** from f ([The client's address](#the-clients-address)).
- **One node carries a pool address's traffic**, and with it all of the proxy's ([loadbalancer.md § Limits of f's pools](loadbalancer.md#limits-of-fs-pools)). Spreading it over nodes needs BGP, which f does not speak yet, or a load balancer in front.
- **A ban under `Cluster` can ban a node** ([above](#a-rate-limit-and-a-learned-ban-ingress-guard)). Use `Local`.
- **The guards read IPv4** as shipped, and a host-network proxy is outside them.
- **`kubectl f explain` does not read learned state**: it says a FirewallPolicy with a ban judges the packet, not whether the source is banned now. `kubectl f bans` does.
- **ingress-nginx is retired upstream.** It was verified at its last release; nothing newer will come.
- **Verified on kind only.** Not on a cloud's load balancer, not on a NIC, and not with other controllers (Traefik, HAProxy, NGINX Gateway Fabric, Contour, Istio's gateway). Nothing in f is specific to the two that were run: to f a controller is pods behind a Service.
