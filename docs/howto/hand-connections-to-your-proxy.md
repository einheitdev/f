# Handing connections to your own proxy

f decides a connection once, by the first name it asks for. When you want more (every request's path and method judged, a web application firewall, a malware scanner, a cache, logs of what was fetched), run a proxy that does that, and have f hand it the connections: `proxy to`. f never decrypts anything and never becomes a proxy itself; it terminates the TCP connection, reads the name, and passes the connection on with a header that tells your proxy who the client was and where it was going.

This page uses HAProxy on another host of the network; Envoy and Squid read the same header ("Envoy and Squid", below).

## What you need

- A proxy that reads the PROXY protocol, version 2, on the port f connects to: HAProxy's `accept-proxy`, Envoy's `envoy.filters.listener.proxy_protocol` listener filter, Squid's `proxy_protocol_access` with `http_port ... require-proxy-header`. A proxy that reads no such header can be handed connections from the client's own address instead ("A proxy that reads no header: `mode = transparent`", below).
- Filtering by name turned on (`einheit-f set l7 on`): f-l7 is what terminates the connections.
- No `dnat` (port forward) above the rule in its block. A `masquerade` or `snat` above it is fine: the typical home gateway's LAN block masquerades.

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
masquerade if pkt.src_ip in [192.168.1.0/24]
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
- HTTPS to a name under `.corp.example` goes to the `tls` frontend; HTTPS to any other name goes straight to its server, from the masquerade's address, as if f were not there.
- The masquerade does not touch a connection the block hands to f-l7: it is taken before the rewrite, so HAProxy reads the client's own address (192.168.1.20, not the box's). One that goes on to its server leaves from the address the masquerade would have given it.

From the CLI, the same without the editor:

```
$ einheit-f set upstream web address 10.0.2.5 port 8081
$ einheit-f set rule lan proxy to web 80
$ einheit-f set rule lan proxy to tls 443 tls.sni ends_with .corp.example
```

In the console, Policy › Rules has *Proxies* under the rules: *Declare a proxy* does what `set upstream` does, and the rule form's *hand to proxy* picks the upstream from the ones the policy declares. `einheit-f show verdict lan tcp from 192.168.1.20 to 203.0.113.9:80 host www.example.com` says which proxy a connection would be handed to, and by which rule.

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

HAProxy's log shows the client's own address and the name for each. `einheit-f show l7` says what became of the terminated connections (handed to a proxy, connected onward, reset by a rule, open now), and `show drops` names each reset by its rule and name, as for any rule by name. In a zone with `l7_names = all`, a connection handed on or connected onward is a flow record with its rule and name. `show nat` lists the reply key of each onward connection from the masquerade's address as `proxy`: held, so that no masqueraded client is given the same connection.

## Envoy and Squid

Envoy (a TCP listener; its original-destination cluster connects to the address the client asked for, from the header):

```yaml
listener_filters:
- name: envoy.filters.listener.proxy_protocol
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol
    rules:
    - tlv_type: 2
      on_tlv_present: {key: authority, metadata_namespace: f}
```

`%DOWNSTREAM_REMOTE_ADDRESS%` is the client, `%DOWNSTREAM_LOCAL_ADDRESS%` the destination it asked for, `%DYNAMIC_METADATA(f:authority)%` the name.

Squid 6 (an accelerator by Host, taking the header from the box's address alone):

```
http_port 10.0.2.5:3128 require-proxy-header accel vhost
acl box src 10.0.2.1/32
proxy_protocol_access allow box
proxy_protocol_access deny all
logformat pp src=%>a dst=%>la:%>lp name=%proxy_protocol::>h{2}
```

The gateway suite runs all three (`tests/system/test_l7_gateway.py --only proxy proxymasq proxies`).

## A proxy that reads no header: `mode = transparent`

Some proxies cannot read the PROXY protocol, or should not be asked to: nginx without `proxy_protocol` on its `listen`, HAProxy without `accept-proxy`, Squid's `http_port ... accel vhost` without `require-proxy-header`, a scanner or appliance you do not configure. For those, declare the upstream `mode = transparent`. f then connects to the proxy from the client's own address and port, and sends nothing before the client's bytes, so the proxy sees the client exactly as if the client had connected to it:

```fwl
upstream squid4 { address = 10.0.2.5 port = 3129 mode = transparent }
upstream squid6 { address = fd00:2::5 port = 3129 mode = transparent }

zone lan = [lan0]
zone dmz = [dmz0]
zone wan = [wan0]

@xdp(lan)
proxy to squid4 if pkt.dst_port == 80 and pkt.src_ip in [192.168.1.0/24]
proxy to squid6 if pkt.dst_port == 80 and pkt.src_ip6 in [fd00:1::/64]
redirect to wan
```

The same from the CLI: `einheit-f set upstream squid4 address 10.0.2.5 port 3129 mode transparent`, then `einheit-f set rule lan proxy to squid4 80 from 192.168.1.0/24`. In the console, the proxy sheet's *Connects* says *from the client's address (transparent)*.

**The routing requirement.** The proxy answers the client's address, not the box's. Those answers have to come back to the box, so **the proxy's route to your clients must go through this box**:

- **On the box itself**, listening on one of the box's own addresses (not 127.0.0.1 or ::1, which the compiler refuses: the kernel will not send an answer from loopback to a client's address). fwd adds a policy route that takes what the box sends from that address and port to the leg it came for (`ip rule iif lo from <address> ipproto tcp sport <port> lookup 247`). That rule catches every answer the proxy sends from that port, so **give f a port of its own** on the proxy (Squid's second `http_port`, nginx's second `listen`): a client that connects to that port directly, without f, gets no answer. The box's own connections to it are answered as before.
- **On a segment of its own behind the box**, a zone of the policy (`zone dmz = [dmz0]` with an `@xdp(dmz)` block) whose hosts' default route is the box. The proxy's answers arrive on that port, and the box takes them to the leg by its connection entry, whatever the rules of that zone say.
- **Never on the clients' own segment.** A proxy beside its clients answers them directly, and the client resets an answer to a connection it never made. fwd refuses such a leg (the route to the proxy leaves by the same port as the route to the client), and refuses one to a proxy behind a port no zone of the policy has (nothing there would take its answers back to f): the client is reset, `show drops` names the rule, and `show l7` counts it (`terminated.proxy_refused`, and fwd's `broker_refused_transparent`).

Other things to know:

- **One family per upstream.** The client's own address can only connect to a proxy address of its family, so a rule handing connections to a transparent upstream must select that family: `pkt.src_ip in [...]` (or `pkt.dst_ip`) for an IPv4 proxy, `pkt.src_ip6 in [...]` for an IPv6 one. The compiler refuses a rule that could match both.
- **What the proxy learns is the client's address and port, nothing else.** The destination it sees is its own address; the destination the client asked for is in the protocol (the HTTP `Host`, the TLS server name), which is what a proxy without the header works from anyway. Use `mode = proxy_v2` where the proxy needs the original destination.
- **One proxy port, one mode.** The same address and port cannot be declared twice with two modes.
- **A client that reuses a source port.** The leg to the proxy has the client's address and port on one side and the proxy's on the other, so two connections a client makes from one port at the same time, to two destinations handed to one proxy, would be one leg: the second is reset (counted as refused). Clients pick a fresh port per connection, so this is rare.
- **Kubernetes:** not built. In a cluster the proxy pod's answers to a pod's address are routed to that pod, never back through the node that connected from it; the compiler refuses `mode = transparent` in an endpoints zone, and the agent refuses `mode: transparent` in a FirewallPolicy's `spec.upstreams`.

The gateway suite runs both places, IPv4 and IPv6, with a proxy that reads no header and says what it sees (`tests/system/test_l7_gateway.py --only transparent`).

## What to know

- **A port is terminated for every connection to it.** Once a `proxy to` names port 443, every HTTPS connection through the zone ends in f-l7, also those it then sends straight on: two TCP connections each, and every byte through f-l7. Name the ports you mean. A `proxy to` that reads a name on a port another rule decides by name is refused: say which you mean, the whole port to the proxy, or names on another port.
- **The box answers every connection to a terminated port**, so a port scan sees it open, and a server that refuses a connection shows its client an accepted connection that is then reset.
- **A server that speaks first** (SMTP, SSH) works where no rule by name stands before the `proxy to` on its port: f hands the connection on without waiting for the client.
- **f-l7 restarted or gone**: the connections it held are closed with it; while it is gone, new connections to a terminated port are dropped (the client retries), or with `l7_unavailable = bypass` sent on uninspected.
- **f-l7 opens no connection itself.** fwd connects both legs (to the connection's own destination, and to a declared upstream only), and the link guard lets a leg's packets leave only on its own connection's addresses and ports.
- **In Kubernetes** a FirewallPolicy hands pods' connections to a proxy of yours, by port, destination and name, with the same header: [kubernetes.md § Handing connections to a proxy](../kubernetes.md#handing-connections-to-a-proxy).
- **Not yet**: a `proxy to` below a port forward (`dnat`); a transparent proxy that also learns the original destination from the socket (as Squid's `tproxy` port does when the connection arrives addressed to the server).

The specification is [FWL_V04_SPEC.md § Handing a connection to a proxy](../FWL_V04_SPEC.md#handing-a-connection-to-a-proxy-proxy-to); the language guide's chapter is [Names](../fwl/11-layer7.md#handing-connections-to-your-own-proxy-proxy-to).
