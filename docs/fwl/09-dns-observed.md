# 9. Egress to names: `observe dns_responses`

Every firewall that allows "egress to `api.example.com`" has to answer one question: which addresses is that? Most resolve the name themselves, on a timer, and hope the client got the same answer. For anything served from a CDN it did not, and a client that connects to a literal address was never asked. FWL answers it the other way round: the program watches the DNS answers a client actually receives and admits that client to exactly the addresses it was told, for exactly as long as the answer said. There is no DNS proxy, and nothing in userspace sees a query.

This page is about endpoints zones -- a pod's veth, in Kubernetes -- because what is learned is learned **per endpoint**. The [specification](../FWL_V04_SPEC.md#dns-observed-tables--observe-dns_responses-into-table) has every rule; this is the working shape.

## Three tables and two rules

```fwl
# Which names, and the class each one is.
table names {
  kind = fqdn
  max = 4096
  source = "/var/lib/f/tables/names.txt"
  writable = true
}

# What each endpoint was told: (endpoint, address) -> class, until the
# answer's TTL, held between 60 seconds and a day.
table resolved {
  kind = dns
  names = names
  max = 65536
  ttl = 86400
  ttl_min = 60
}

# The servers whose answers are believed.
table dns_servers {
  kind = cidr4
  max = 256
  source = "/var/lib/f/tables/dns_servers.txt"
  writable = true
}

endpoints pods

# What is delivered to a pod: learn from the answers it asked for.
@tc_egress(pods)
observe dns_responses into resolved
  if conntrack(pkt).state == established and pkt.src_ip in dns_servers
allow

# What a pod sends: DNS itself, then only what it was told.
@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == udp and pkt.dst_port == 53 and pkt.dst_ip in dns_servers
allow if pkt.proto == tcp and pkt.dst_port == 443 and ident(pkt.dst_ip, resolved) == 7
drop
```

with `names.txt`

```
api.example.com 7
*.cdn.example.com 7
*.tracking.example 9
```

and `dns_servers.txt` holding `10.96.0.10/32`.

Read it from the bottom. The pod may ask the DNS server. The answer comes back through the pod's `@tc_egress`, where `observe` reads it: the name asked was `api.example.com`, the `names` table gives it class 7, and every A record in the answer is now, for this pod and for the answer's own TTL, an address of class 7. The pod's next SYN to one of them meets `ident(pkt.dst_ip, resolved) == 7` and is admitted. A pod that never asked, or asked for a name of class 9, or connects to an address it read in a config file, meets the `drop`.

## What `observe` believes

The condition on the `observe` is the whole of the trust: **an observe with no condition does not compile**. `pkt.src_ip in dns_servers` says whose answers count; `conntrack(pkt).state == established` says the answer must belong to a flow the pod opened -- a query -- so a stray UDP packet from port 53 with a forged answer teaches nothing. Inside that, the program itself only reads a response: UDP from port 53, a standard query's NOERROR answer with one question, the question's name uncompressed, and at most eight A or AAAA records. Anything else is let through to the rules below untouched and teaches nothing.

## Names, wildcards and classes

An `fqdn` entry is a name (`api.example.com`), a wildcard (`*.cdn.example.com`: every name under `cdn.example.com` at any depth, **not** `cdn.example.com` itself), or `*` (every name). A name is classed by its most specific entry. That matters when patterns overlap:

```
*.example.com      8
www.example.com    7
```

classes `www.example.com` as 7 and `api.example.com` as 8. A rule that means "anything under example.com" must therefore admit both classes:

```fwl
table names {
  kind = fqdn
  max = 64
  source = "/var/lib/f/tables/names.txt"
}

table resolved {
  kind = dns
  names = names
  max = 1024
  ttl = 3600
}

endpoints pods

@tc_egress(pods)
observe dns_responses into resolved if pkt.src_ip in [10.96.0.10]
allow

@tc_ingress(pods)
allow if conntrack(pkt).state == established
allow if ident(pkt.dst_ip, resolved) in [7, 8]
allow if pkt.proto == udp and pkt.dst_port == 53
drop
```

A class is an identity like any other, so it also works as the peer of a [policy table](../FWL_V04_SPEC.md#policy-over-identities-at-scale--policy-tables) entry: `(pkt.endpoint, ident(pkt.dst_ip, resolved)) in pol_eg` admits "this pod, this class, this port" as data. That is how f-agent's FQDNPolicy works, and why changing which pods may reach which names is a table write, never a compile.

## The TTL, and why there is a floor

An answer is believed for its own TTL, held between the table's `ttl_min` and `ttl`. The ceiling bounds how long a stale answer can admit anything. The floor exists because clients cache: a JVM keeps an answer 30 seconds, a stub resolver may keep it longer, and an answer with TTL 0 ("do not cache") would otherwise expire before the connection that asked for it was opened. A connection opened while the answer was live keeps going after it expires -- it is `established` -- and a fresh answer renews the address.

## IPv4 and IPv6

One `dns` table holds both families, keyed by the endpoint rather than its address, so an AAAA answer asked over IPv4 admits the pod's IPv6 connection. Read it with either field:

```
allow if ident(pkt.dst_ip6, resolved) == 7
```

## What it does not see

DNS over TCP, DNS over TLS or HTTPS, a resolver the condition does not trust, answers past the eighth, a fragmented or VLAN-tagged response, and a response that arrived before its name was in `names`. CNAME chains are learned under the name the client asked, which is the name a policy is written about. The specification's "What it does not see" is the full list.
