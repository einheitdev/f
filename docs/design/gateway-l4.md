# Gateway API L4 routes in f's datapath: a sketch

December 2026. Not built: this page says what it would take for f to serve `TCPRoute` and `UDPRoute` itself, without a proxy, and whether it should. HTTP is not in question: f is no HTTP proxy and does not become one ([ingress.md](../ingress.md)). What users read about Gateways today is that page: Envoy Gateway serves all of the Gateway API on top of f.

## The observation

A Gateway listener of protocol `TCP` or `UDP` with one route is "this address and port, to the endpoints of these Services". That is what f's Services translation already is: a frontend (address, port, protocol) with a number, and that number's backends (address and port), written by the agent and selected per flow in the datapath (`agent/f_agent/services.py`, FWL_V04_SPEC.md § Services). A LoadBalancer address is such a frontend on every node's uplink, and since December 2026 f also gives that address out and announces it ([lb-pools.md](lb-pools.md)). So an L4 route needs no new datapath for its common case: it is a frontend whose backends come from a route and not from the Service that owns the address.

What a proxy does for a `TCPRoute` and f would not: it terminates the connection. Behind Envoy the backend sees Envoy's address unless PROXY protocol is configured; behind f it would see the client's (with `Local` semantics) or the node's, exactly as for a LoadBalancer Service. No connection pool, no retries, no outlier detection, no per-route timeouts or metrics beyond f's flow records. For plain TCP and UDP forwarding that is the better trade (no extra hop, no second connection, the client's address kept); it is also all it can do.

## What it would take

1. **A controller in the agent** (one elected agent, the Lease pattern `lb.py` uses for the allocator): watch `GatewayClass` (controller name `f.einheit.dev/gateway`), `Gateway`, `TCPRoute`, `UDPRoute` and `ReferenceGrant`; accept a Gateway only if every listener is `TCP` or `UDP` (an `HTTP`, `HTTPS` or `TLS` listener gets `Accepted: False`, reason `UnsupportedProtocol`, and the Gateway is not half-served); write the conditions the API requires (`Accepted`, `Programmed`, `ResolvedRefs`, per listener and per route parent) and `status.addresses`. About the size of `lb.py` and `lbpool.py` together (some 900 lines) with its tests; the status rules are most of it.
2. **The address.** A Gateway asks for one from a `LoadBalancerPool`, like a Service: `spec.addresses` for a requested one, an annotation for the pool. The allocator today reads Services' status as its only record ([lb-pools.md](lb-pools.md), "The Services' status is the record"); a Gateway's `status.addresses` becomes a second place it reads. The announcement (`l2.py`) is unchanged: it announces addresses, and does not care who holds them.
3. **The frontends.** For each listener, one frontend per Gateway address at the listener's port, its backends the ready endpoints of the route's `backendRefs` (Services in the route's namespace, or elsewhere with a `ReferenceGrant`). `services.py`'s planner takes these beside the Services' own; numbers, table sizes and the incremental pass are as for any frontend. Two listeners on one Gateway are two ports on one address, which a `LoadBalancerPool` cannot give two Services today ("no sharing"): the Gateway is how an address would be shared.
4. **Weights.** `backendRefs[].weight` splits traffic between Services. The datapath selects among a number's backends evenly (`fd` derives the selection table from the backend entries). Weights need either `fd` to take a weight per backend entry and fill the selection table's slots in proportion (a change to the backend table's value and to `fd`; probably none to the BPF program, which reads the selection table `fd` fills), or an approximation in the agent (unweighted until built, and said so in the route's status). This is the only datapath-side work, and it can come second.
5. **`externalTrafficPolicy`.** The Gateway API has no such field. An f-specific annotation on the Gateway, or a parameters object referenced by the GatewayClass, would say `Local` (the backend sees the client; only nodes with an endpoint announce) or `Cluster`.
6. **What stays out.** `TLSRoute` needs the SNI, which is in the ClientHello's payload, possibly across segments: reading it is a proxy's job. `HTTPRoute` and `GRPCRoute` likewise. A Gateway mixing L4 and L7 listeners cannot be split between two implementations, so such a Gateway belongs to a proxy whole.

A shortcut that needs no change to the planner or the allocator: the controller writes, for each accepted Gateway, a selector-less Service of type LoadBalancer with class `f.einheit.dev/lb` (one port per listener) and EndpointSlices copied from the routes' backends. Everything after that exists and is tested (allocation, announcement, `Local`, source ranges, the health-check port, `kubectl f status`). It costs a mirrored object per Gateway and cannot carry weights; it is the way to try this in a week.

## Whether to

It is worth building, after BGP, and it is small. For:

- **The API is settled.** `TCPRoute` and `UDPRoute` are `v1` and in the standard channel's bundle (Gateway API 1.6.1 and 1.7.0), and the conformance suite has profiles of their own, `GATEWAY-TCP` and `GATEWAY-UDP`, which an implementation that serves nothing else can claim. f would be a conformant Gateway for L4 and say plainly that it is not one for HTTP.
- **It is what f's datapath already is.** No proxy hop, no second connection, the client's address at the backend, the same translation and the same tables as a LoadBalancer Service.
- **It gives address sharing**: several Services behind one address on different ports, which a `LoadBalancerPool` cannot give two Services today.

Against, and why it is not next:

- **A LoadBalancer Service already does the common case.** One `TCPRoute` to one Service is a Service of type LoadBalancer on that port, which f serves today. What the Gateway adds is the split of roles (who owns the address, who attaches routes), sharing an address, and weights. Those are real, and they are not what blocks anyone from using f.
- **A cluster that wants a Gateway nearly always wants HTTP on it**, and then runs a proxy anyway; that proxy serves the L4 routes too, on f, today ([ingress.md](../ingress.md) has Envoy Gateway's `TCPRoute`, `UDPRoute` and `TLSRoute` verified). A Gateway cannot be split between two implementations, so f's L4 Gateway is for the clusters, or the Gateways, that have no L7 listener.
- **BGP comes first** for the same code: announcing addresses beyond one segment is what the LoadBalancer path lacks ([lb-pools.md](lb-pools.md)).

In this order when it is built: the mirrored-Service shortcut behind a GatewayClass, with status done properly and the two conformance profiles run; then frontends planned directly, and address sharing; then weights in `fd`. hostPort is the same kind of thing and would share the planner's part: a frontend the agent invents (the node's addresses at the host port, to one pod on that node), which f does not serve today ([ingress.md](../ingress.md#hostport-is-not-served)).
