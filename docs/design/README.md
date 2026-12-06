# Design notes

Historical design notes, kept for their reasoning. They are not user documentation, and much of what they describe was replaced: read [the docs index](../README.md) for f as it is.

- [v0.1-design.md](v0.1-design.md): the v0.1 daemon and datapath, about half of which no longer exists.
- [fwl-sketch.md](fwl-sketch.md): the April 2026 sketch that argued FWL into existence. The language as shipped is [FWL_V04_SPEC.md](../FWL_V04_SPEC.md).
- [status.md](status.md): a snapshot of the repo on 2026-04-14.
- [lb-pools.md](lb-pools.md): LoadBalancer addresses without MetalLB (December 2026): the decisions behind LoadBalancerPool, with a sketch of BGP. Current; what users read is [loadbalancer.md](../loadbalancer.md).
- [gateway-l4.md](gateway-l4.md): a sketch (December 2026) of serving Gateway API `TCPRoute` and `UDPRoute` from f's datapath without a proxy: what it would take. Not built.
