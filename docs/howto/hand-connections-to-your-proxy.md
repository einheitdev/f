# Handing connections to your own proxy

f decides a connection once, by the first name it asks for. When you want more (every request's path and method judged, a web application firewall, a malware scanner, a cache, logs of what was fetched), run a proxy that does that, and have f hand it the connections: `proxy to`. f never decrypts anything and never becomes a proxy itself; it terminates the TCP connection, reads the name, and passes the connection on with a header that tells your proxy who the client was and where it was going.

This page uses HAProxy on another host of the network; Envoy and Squid read the same header.

## What you need

- A proxy that reads the PROXY protocol, version 2, on the port f connects to: HAProxy's `accept-proxy`, Envoy's `envoy.filters.listener.proxy_protocol` listener filter, Squid's `proxy_protocol_access` with `http_port ... require-proxy-header`.
- Filtering by name turned on (`einheit-f set l7 on`): f-l7 is what terminates the connections.
- A zone that does not `masquerade`, `snat` or `dnat` above the rule (the first version refuses it, saying so): a routed network, or IPv6.

## The proxy

HAProxy on 10.0.2.5, a web frontend that answers by itself here (put your own backend in its place) and a TLS one that passes the connection to the server it was meant for:

```
frontend web
  bind 10.0.2.5:8081 accept-proxy
  mode http
  log-format "src=%[src] dst=%[dst]:%[dst_port] name=%[fc_pp_authority]"
  default_backend inspect

frontend tls
  bind 10.0.2.5:8444 accept-proxy
  mode tcp
  default_backend inspect_tls
```

`src` is the client's address and port as f saw them, `dst` the address and port the client asked for, and `fc_pp_authority` the name: the TLS server name, or the HTTP `Host`.

## The policy

```fwl
upstream web { address = 10.0.2.5 port = 8081 }
upstream tls { address = 10.0.2.5 port = 8444 }

zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
drop if pkt.dst_port == 80 and http.host == "blocked.example"
proxy to web if pkt.dst_port == 80
proxy to tls if pkt.dst_port == 443 and tls.sni ends_with ".corp.example"
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

Read it top to bottom, as f-l7 does for each connection:

- Plain HTTP to `blocked.example` is reset; every other plain HTTP connection goes to HAProxy's `web` frontend.
- HTTPS to a name under `.corp.example` goes to the `tls` frontend; HTTPS to any other name goes straight to its server, from the client's own address, as if f were not there.

`fwl check` says which ports end in f-l7 and which are held as before:

```
$ fwl compile --bundle /tmp/b policy.fw
l7: zone 'lan' terminates tcp/80 (rule 1), tcp/443 (rule 2) in f-l7 for proxy to web (proxy_v2 to 10.0.2.5:8081), tls (proxy_v2 to 10.0.2.5:8444): ...
```

Apply it as any policy (`einheit-f commit confirmed`, then `confirm`).

## Check it

From a client:

```
$ curl -s http://www.example.com/
$ curl -sI https://app.corp.example/
```

HAProxy's log shows the client's own address and the name for each. `einheit-f show l7` counts what f-l7 terminated, handed on, connected onward and reset (`term_*`), and `show drops` names each reset by its rule and name, as for any rule by name.

## What to know

- **A port is terminated for every connection to it.** Once a `proxy to` names port 443, every HTTPS connection through the zone ends in f-l7, also those it then sends straight on: two TCP connections each, and every byte through f-l7. Name the ports you mean. A `proxy to` that reads a name on a port another rule decides by name is refused: say which you mean, the whole port to the proxy, or names on another port.
- **The box answers every connection to a terminated port**, so a port scan sees it open, and a server that refuses a connection shows its client an accepted connection that is then reset.
- **A server that speaks first** (SMTP, SSH) works where no rule by name stands before the `proxy to` on its port: f hands the connection on without waiting for the client.
- **f-l7 restarted or gone**: the connections it held are closed with it; while it is gone, new connections to a terminated port are dropped (the client retries), or with `l7_unavailable = bypass` sent on uninspected.
- **Not yet**: a `proxy to` in a zone that masquerades above it, in Kubernetes pods, or to a proxy on the box itself handed the connection as it came (`mode = transparent`).

The specification is [FWL_V04_SPEC.md § Handing a connection to a proxy](../FWL_V04_SPEC.md#handing-a-connection-to-a-proxy-proxy-to); the language guide's chapter is [Names](../fwl/11-layer7.md#handing-connections-to-your-own-proxy-proxy-to).
