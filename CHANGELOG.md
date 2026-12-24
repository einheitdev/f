# Changelog

All notable changes to f are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

This is the short list. Each release's full notes, with what an upgrade needs, the conformance results and the known limits, are in `docs/RELEASE_vX.Y.Z.md`, linked at the end of its section.

## [Unreleased]

### Added

- **Kubernetes: a FirewallPolicy decides a hostNetwork pod's connections by name** ([docs/kubernetes.md](docs/kubernetes.md#hostnetwork-pods-by-name)). A pods block's drops by name now apply to the hostNetwork pods its selectors select, and to those alone: on each node the agent puts them at the uplink's `@tc_egress` too, selecting each pod by the cgroup kubelet made for it, so another hostNetwork pod on the node and the node's own processes are not held. Such a policy was reported `PARTIAL` on the pod's node; it is now in force there, and `PARTIAL` only where the selection cannot be honoured: a node with cgroup v1 or hybrid cgroups, a pod whose cgroup the agent has not found yet (it looks again every few seconds), no uplink zone, or past the uplink program's maps. A `proxy to` hands none of a hostNetwork pod's connections over. The agent mounts the node's root cgroup read only. An FQDNPolicy's `tls` still does not decide a hostNetwork pod.
- **FWL: `pkt.cgroup in <table>`** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#pktcgroup-the-cgroup-of-the-socket-that-sent-the-packet)). True at a `@tc_egress` hook for a packet whose socket's cgroup v2, or one of its ancestors, is an entry of a table of the new `kind = cgroup`; allowed in rules by name there, which hold only those sockets' connections. The `.pkt` key `socket_cgroups` gives a case's socket its cgroups.
- **Kubernetes: f-l7's workers** ([docs/kubernetes.md](docs/kubernetes.md#names-in-tls)). `kubectl f install --l7 --l7-workers N`, or the chart's `l7.workers`, sets how many threads f-l7 decides held connections with (1 to 4): they are a node's ceiling on new connections by name a second, some ten thousand each.

### Changed

- **f-l7 runs one worker for each CPU it may run on, at most four** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#f-l7-and-fwd)), where it ran two whatever the machine; `f-l7 --workers` 1 to 4 still sets it. Two workers held a GKE node at about 22,000 new held connections a second; four took 42% more.

## [0.18.1] - 2026-12-24

### Security

- **0.18.0 let about one connection in 100,000 with a refused name through at a pod's veth, and on a gateway that masquerades before its rules by name nearly every one on a reused source port** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#what-the-datapath-does-with-a-held-connection)). A client that opens its next connection from the same source port to the same server meets the last connection's conntrack entry. Where that entry was allowed by name and did not read closed, the new connection's SYN was taken for the old connection's and given its verdict: its ClientHello or request was never read, and a name a rule drops reached the server. On GKE, 16 clients naming a refused name beside 16 naming an allowed one, to one server pod, got 2 answers in about 900,000 refused connections: an allowed entry left reading open. Behind a `masquerade` or `snat` in the same block, before the rules by name, the NAT's anchor is the same entry and starts again on the SYN, so the entry always read open: locally, 410,311 of 410,415 refused connections on 200 client ports were answered. Now a SYN on an allowed entry is that connection's only when it is its own SYN again (the same ISN, no FIN or RST seen); any other is a new connection, held and decided by its own name (counted in `fctl l7` as `syn_reheld`): 0 of about 14.5 million refused connections answered in the same tests, both ways, on Linux 6.6 and 6.12. The datapath's conntrack marks, written from both ends of a flow on different CPUs at once, are also set and cleared atomically now: a plain read, change and write lost about one FIN in a hundred where two CPUs raced, leaving a closed connection reading open. QUIC was not affected: a new connection on an allowed tuple begins with an Initial, which f-l7 always reads. On a box the fix takes effect once the policy is compiled again: run `einheit-f reload firewall` after the upgrade, since neither an update nor a restart of `fwd` compiles it.

Full notes: [docs/RELEASE_v0.18.1.md](docs/RELEASE_v0.18.1.md)

## [0.18.0] - 2026-12-23

### Added

- **FWL: `pkt.to_box`, true for a packet to one of the box's own addresses** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#pktto_box-the-boxs-own-addresses), [docs/fwl/06-nat.md](docs/fwl/06-nat.md#the-boxs-own-addresses-pktto_box)). Any address the kernel lists on any of the box's interfaces, IPv4 or IPv6, static or from DHCP: `allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22` admits SSH to the box and nothing else to port 22, where the box's address is not known when the policy is written. `fwd` writes the addresses before it attaches a bundle and once a second after. A bool field, at every hook, in Tier 2 and in helpers; refused in a rule f-l7 decides. The `.pkt` key for the box's addresses is now `box_addresses` (`l7_local` is still read).
- **Filtering by name** ([docs/howto/filter-by-name.md](docs/howto/filter-by-name.md), [docs/fwl/11-layer7.md](docs/fwl/11-layer7.md), [docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#layer-7-names-decided-once-per-flow-by-f-l7)). A rule may read the name a connection asks for: `drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"`, or `http.host` for plain HTTP, with `==`, `ends_with` and `in <table>` over a table of names; also `tls.present`, `tls.alpn`, `tls.ech` and `http.present`. The new program f-l7 reads each held connection's first bytes, once, and decides the whole connection by the first rule that takes it; nothing is decrypted, the handshake is the client's and the server's, and an allowed connection is forwarded by the datapath from then on, along the routes and through the NAT its other packets take (an `ip rule iif`, nftables' NAT and generic-XDP ports included). A denied TCP connection is reset at both ends. Connections to the box itself are never held. Off until `einheit-f set l7 on`; while f-l7 is gone new connections to the ports such rules name are reset, or go through unread with `l7_unavailable = bypass` on the zone. f-l7 runs without any capability and under a seccomp filter of its own ([docs/security.md](docs/security.md#filtering-by-name-f-l7-on-an-appliance)). Needs Linux 6.6.
- **An established shortcut above rules by name must say `and not l7`** ([docs/fwl/11-layer7.md](docs/fwl/11-layer7.md#and-not-l7)). `allow if conntrack(pkt).state in [established, related]` above a zone's first rule by name would forward a held connection's data before f-l7 has read it, so `fwl check`, `fwl compile` and with them `reload` and `commit` refuse it, naming the line. `einheit-f set rule` and the console's rule form add `and not l7` with a zone's first rule by name. A policy without rules by name is not affected.
- **Names in QUIC (HTTP/3)** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#quic-a-connections-initials-held-and-read), [docs/fwl/11-layer7.md](docs/fwl/11-layer7.md)). A rule on `tls.*` that names no protocol decides HTTP/3 on UDP as well as TLS on TCP: f-l7 reads the ClientHello in a QUIC connection's first packets (versions 1 and 2), with the keys anyone can derive from them. `pkt.proto == tcp` or `udp` holds the one alone; `quic.version == other` names the versions f-l7 cannot read. A denied QUIC connection is dropped, not reset, and its client waits out its own timeout. `.pkt` tests can send `quic(sni=...)` and `quic6(...)`.
- **Tables decide connections by name at once** ([docs/howto/filter-by-name.md](docs/howto/filter-by-name.md)). A name or address table that rules by name read takes `table add`, `del`, `replace`, `reload` and a feeder's writes like any other, and the next connection is decided by them; `fwd` sends f-l7 only the entries that changed. A table only f-l7 reads costs the datapath no map, and an address table can say so with `l7_only = true` ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#tables-f-l7-alone-reads-l7_only)). After a block's last rule by name, a rule may read what only the datapath reads: `pkt.endpoint`, an identity, a table with no source, `geoip(...)` ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#the-datapath-tail)).
- **Filtering by name in the CLI and the console** ([docs/howto/filter-by-name.md](docs/howto/filter-by-name.md)). `einheit-f set l7 on|off`; `set rule <zone> drop tls.sni ends_with .tiktok.com` (also `is`, `in <table>` and `http.host`); `show l7` (f-l7's state, what each zone holds, decisions, resets and drops by reason) and `show l7 flows [--name <pattern>]`; `show drops` names the name. In the console, Policy, Names has the switch, the state and the connections, the rule form a *By name* condition, and the drop inspector the name and the rule.
- **`show verdict` answers by name** ([docs/howto/filter-by-name.md](docs/howto/filter-by-name.md)). `einheit-f show verdict --from 192.168.1.20 --to 203.0.113.9:443/tcp --sni www.example.org` leaves the zone to the box, reads the tables as they are now, and says whether the connection is held, terminated and handed to which proxy, allowed or denied, by which rule. Policy, Names in the console asks the same under *What decides a connection*; `fwl interpret --sni` and `f-agent explain --sni` answer for a policy file and for a pod.
- **Names in flow records, metrics and alerts** ([docs/observability.md](docs/observability.md#filtering-by-name)). Names are kept for denied connections only, unless a zone says `l7_names = all`: then each allowed connection is a flow record with its name, at most 100 a second for the zone. f-metrics serves the `f_l7_*` families ([docs/observability.md](docs/observability.md#the-appliances-metrics)), the appliance dashboard has a Names row, and `f-appliance-rules.yaml` the alert FBoxNamesNotDecided.
- **A gateway decides by what each client resolved** ([docs/howto/filter-by-name-with-ech.md](docs/howto/filter-by-name-with-ech.md), [docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#on-a-gateway-an-xdp-block-keyed-by-the-client)). `observe dns_responses into <t> if <trust>` may stand in an `@xdp` block, where it learns each DNS answer for the client it is delivered to; a table with `box_resolver = true` learns what the box's own resolver answers each client ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#this-boxs-own-resolver-box_resolver--true)). `ident(pkt.dst_ip, <t>)` then reads what that client looked up. This is the fallback for Encrypted Client Hello, where a browser shows the box its provider's name instead of the real one; the howto says what it cannot do. f ships two lists for such policies, `/usr/share/f/tables/ech_public_names.txt` and `doh_resolver_names.txt`. Written in the policy editor; the rule form and `set rule` do not have it yet.
- **`proxy to`: hand a connection to your own proxy** ([docs/howto/hand-connections-to-your-proxy.md](docs/howto/hand-connections-to-your-proxy.md), [docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#handing-a-connection-to-a-proxy-proxy-to)). `upstream <name> { address = ... port = ... }` declares your Envoy, HAProxy or Squid, and `proxy to <name> if ...` in a gateway's `@xdp` block hands it connections by port, address or name. f-l7 ends the connection on the box, reads its first bytes and hands it on with a PROXY protocol v2 header first: the client's address, the destination it asked for and the name. A connection another rule on that port allows goes on to its own server from the client's address, or from the address the zone's `masquerade` or `snat` above would have given it. IPv4 and IPv6. `fwd` opens every connection onward and to the proxy, and only to upstreams the policy declares; f-l7 opens none. A `dnat` above `proxy to` is refused.
- **`mode = transparent` for a proxy that reads no PROXY header** ([docs/howto/hand-connections-to-your-proxy.md](docs/howto/hand-connections-to-your-proxy.md#a-proxy-that-reads-no-header-mode--transparent)). The proxy is connected to from the client's own address and port, with nothing sent before the client's bytes. It runs on the box itself, or on a segment of its own behind the box; on the clients' own segment `fwd` refuses the connection, since the proxy's answers would not come back through the box. The rule must select the family of the proxy's address. Not in Kubernetes.
- **`proxy to` in the CLI, the console and the records.** `einheit-f set upstream <name> address <ip> port <port> [mode transparent]`, `no upstream <name>` and `set rule <zone> proxy to <upstream> <ports> [tls.sni|http.host ...]`; the console's Rules page lists, adds, changes and deletes proxies, and its rule form has *hand to proxy*. `show l7` and `f_l7_terminated_total` count what became of the connections.
- **Kubernetes: f-l7 in the DaemonSet** ([docs/kubernetes.md](docs/kubernetes.md#names-in-tls)). `kubectl f install --l7`, or the chart's `l7.enabled: true`, runs f-l7 as a third container of every f pod: an unprivileged user, no capability, a read-only root. Off by default. Every rule by name in a cluster needs it, and says so on a node without it.
- **Kubernetes: FQDNPolicy reads the name a TLS connection says** ([docs/kubernetes.md](docs/kubernetes.md#names-in-tls)). A CDN serves many names from one address, so an answer for `api.stripe.com` admitted a pod to all of them. With `tls: {requireSNIMatch: true}` a connection the policy's names admit goes through only when its server name is one of them, on TCP and on the UDP ports the policy lists; `sniSuffices: true` admits a connection by its name with no DNS answer observed. What a NetworkPolicy or an FQDNPolicy without `tls` admits is decided as before.
- **Kubernetes: a FirewallPolicy drops by name** ([docs/kubernetes.md](docs/kubernetes.md#dropping-by-name-tls-sni-and-http-host)). At the end of `@tc_ingress(pods)` it drops what the selected pods send by TLS server name or HTTP `Host`; in `@tc_egress(uplink)` what the node's own processes and hostNetwork pods send ([docs/kubernetes.md](docs/kubernetes.md#the-nodes-own-connections-hostnetwork-pods-and-the-nodes-processes)). A name in `spec.tables` changes with a table write. Its `.pkt` tests can state names, `kubectl f drops` shows the policy, its rule and the name, and both an FQDNPolicy's `tls` and a FirewallPolicy by name may be in force on one node. A node that cannot enforce a part says so: `f_agent_firewall_policies{state="partial"}`, the Event `FirewallPolicyPartlyEnforced` and `kubectl f status`.
- **Kubernetes: a FirewallPolicy hands pods' connections to your proxy** ([docs/kubernetes.md](docs/kubernetes.md#handing-connections-to-a-proxy)). `proxy to <upstream> if ...` at the end of `@tc_ingress(pods)`, by port, destination and name, after the pod's NetworkPolicies and FQDNPolicies admitted the connection; `spec.upstreams` names the proxy by Service or address. The proxy reads a PROXY v2 header with the pod's address, the destination and the name. With a rule by name, the connections the proxy does not take go on from the node's address, and only to destinations the node masquerades; a connection to a pod, a node, the cluster's ranges or a link-local address is never ended on the node by such a rule. A node that cannot hand them over fails closed and reports the policy `PARTIAL`.
- **Kubernetes: Gateway API `TLSRoute` passthrough, served by f** ([docs/kubernetes.md](docs/kubernetes.md#gateway-api-tls-passthrough)). A Gateway of a GatewayClass naming `f.einheit.dev/gateway`, with a `TLS` listener in `Passthrough` mode, gets an address from the cluster's load balancer (f's own pools, MetalLB, a cloud's), and each connection to it is sent by the name in its ClientHello to the Services its `TLSRoute`s name, its TLS untouched: exact and wildcard hostnames, weights, `allowedRoutes`, `ReferenceGrant` and the API's status conditions. Needs `l7.enabled`. The backend sees a node's address. Other listener protocols, `Terminate` mode and `spec.addresses` are refused in the Gateway's status.
- **A port forward reachable from its own segment** ([docs/howto/forward-a-port.md](docs/howto/forward-a-port.md#reaching-it-from-inside-by-the-public-address), [docs/fwl/06-nat.md](docs/fwl/06-nat.md#reaching-a-forward-from-inside-by-the-public-address)). A host beside the server that used the public address timed out: the box undid only one of the two translations on the server's answer. A `dnat` and a `snat` (or `masquerade`) on one connection are now both undone, ICMP errors included, and `einheit-f set forward wan tcp 80 10.10.0.20:8080 hairpin [<public address>]` and *Also from inside* in the console's forward sheet write the rules.
- **`edit` in the console's terminal, in a sandbox** ([docs/reference/cli-notes.md](docs/reference/cli-notes.md#the-policy), [docs/security.md](docs/security.md#the-terminal), [docs/dashboard.md](docs/dashboard.md)). The browser terminal opens a policy file in a real editor, vim and nvim full-screen included. The editor runs on a copy, in a transient systemd unit with a user of its own, no network, no capabilities and f's directories out of sight; root reads the copy back and runs `fwl check` on it. Without systemd there is no editor in the terminal, and it says so.
- **The editor is the box's configuration: `set editor`, `no editor`, `show editor`**. `editor:` in `system.yaml` names one of `nano`, `vim`, `vi`, `nvim`, `emacs`, `mg` and `zile`, never a command (`SC134` for anything else). `show editor` lists them, which are installed and the package of each.
- **`edit` shows what it changed, and asks after a refused save**: the reply has the diff, and at a terminal a save `fwl check` refuses asks whether to edit it again (`e`), discard it (`d`) or keep the text for a later `edit` (Enter). `edit main` and `edit <zone>` open the policy file when the policy is one file.
- **fwl warns of an `allow` that takes connections past the masquerade** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#nat-masquerade-snat-to-ip-dnat-to-ipport-phase-5)). An `allow` above a block's `masquerade` or `snat to` that names no destination hands every connection it matches to the kernel untranslated, so a connection to another host leaves with its private source and gets no answer. 0.17.0's firstboot wrote a gateway LAN's management rules that way (`allow if pkt.proto == tcp and pkt.dst_port == 443`, and 22), and a box provisioned by it keeps them: `fwl check`, `einheit-f check`, the console's change view and `fwd`'s journal on a reload now name each such line, what it does, and the fix (`and pkt.dst_ip == <the box's address>`). A warning only: the policy compiles and loads as before. Rules on the box's address, `established`/`related`, IPv6 alone or DHCP's ports are not warned of.

### Changed

- **`proxy` and `upstream` are reserved words in FWL.** A policy with a zone, table, counter or `def` of either name no longer compiles (`unexpected `upstream`; expected a name`): rename it. A box keeps running its compiled policy across the upgrade; the next `reload` or `commit` is refused until the name is changed.
- **Tagged and optioned packets are matched by their real transport header in every policy, and translated by the NAT** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#parse-through-what-every-prelude-reads-past)). Every block now reads through an 802.1Q or 802.1ad tag and an 802.1Q tag behind it, IPv4 options, and up to five IPv6 extension headers, and `masquerade`, `snat`, `dnat`, their replies and ICMP errors are translated through them. Until now a doubly tagged frame, or one with an 802.1ad tag, was not IP to the rules and went to the stack whatever the policy said, `default drop` included; an IPv6 packet behind an extension header had that header for its protocol and no ports; and the NAT sent a packet with IPv4 options, or behind two tags, out with the inside address. Review rules by port that should, or should not, apply to such traffic. A later fragment of an IPv6 TCP datagram now reads `invalid` to conntrack, as an IPv4 one always has, and a `reject` of a packet behind two tags or an IPv6 extension header is a drop. The tc translations of an endpoints zone (Services, masquerade, direct server return) still read only untagged packets without options or extension headers. An untagged packet costs 1 to 6 ns more.
- **Services: an open connection keeps its backend after the backend leaves the Service, as under kube-proxy** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#a-backend-that-leaves), [docs/kubernetes.md](docs/kubernetes.md#services)). A backend taken out of a Service (scaled away, deleted, not ready, terminating while others are ready) still gets every packet of the TCP connections it already has, until they close or go a day silent; only new connections go to the backends left, or are refused when there are none. Until now such a connection was sent to another backend, which reset it, or hung when the backend was the Service's last. A UDP flow is still sent to another backend with its next datagram. The same holds for NodePorts, with direct server return and at XDP, and for firewalls with `services` tables.
- **Kubernetes: the agent's ClusterRole grew, whether or not Layer 7 is on** ([docs/kubernetes.md](docs/kubernetes.md#gateway-api-tls-passthrough)). For Gateways of f's class it may read `gatewayclasses`, `gateways`, `tlsroutes` and `referencegrants` and write the first three's status, and create, patch and delete Services and create, update and delete EndpointSlices. It writes nothing of this while no GatewayClass names f. The FirewallPolicy CRD gains `spec.upstreams` and the FQDNPolicy CRD `spec.tls`.
- **`$EDITOR` and `$VISUAL` choose no editor, over SSH or in the console**, and the per-user `~/.einheit/editor.yaml` is no longer read (`edit` names it when it finds one): `set editor <name>` chooses the editor for the box. The first-use prompt and `einheit-f --editor-pref` are gone; with no editor configured `edit` says how to choose one.
- The f-cli package suggests `vim | neovim | nano | emacs-nox` instead of recommending `nano | editor`.

### Fixed

- **A gateway provisioned by 0.17.0 opens HTTPS and SSH to the outside again: the upgrade rewrites its two management rules** ([docs/howto/filter-by-name.md](docs/howto/filter-by-name.md#a-gateway-provisioned-before-018)). 0.17.0's firstboot wrote `allow if pkt.proto == tcp and pkt.dst_port == 22` (and 443) above the LAN's `masquerade`, which took every LAN connection to those ports past it, untranslated. At the first start of 0.18's `fwd` (with the updater, once the update is confirmed), `fwl upgrade-policy` rewrites exactly those lines, where nobody changed them, to `allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22` (and 443): it keeps the file as it was beside it (`<name>.before-0.18`), checks that the policy compiles as rewritten (and otherwise leaves it), writes it atomically and says each line in the journal. The rewritten policy runs from the next reload. A second run, and a box provisioned by 0.18, change nothing.
- **firstboot writes an inside zone's management rules for the box's own addresses, whatever its addressing** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#pktto_box-the-boxs-own-addresses)). A LAN whose address is DHCP's, or the host's under `addressing: external`, got the port-only rules 0.17.0 wrote, and nothing for its DNS and NTP to the box, which were masqueraded out of the uplink. Every inside zone now gets `allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == <port>`, and one without a static address `allow if pkt.to_box`; no policy firstboot writes draws the masquerade warning. A zone without a static address also gets the DHCP client's rule the uplink has (`allow if pkt.proto == udp and pkt.src_port == 67 and pkt.dst_port == 68`): its server answers to the address it offers, not yet the box's, so the answer was masqueraded out of the uplink and a LAN addressed by DHCP never had an address while `fwd` ran (0.17.0 does the same). Found by the release's walk with a DHCP server on the LAN.
- **Kubernetes: a pod's connections out of the cluster no longer fail to open now and then** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#masquerade-a-nodes-uplink-translates-sources), [docs/kubernetes-internals.md](docs/kubernetes-internals.md#leaving-the-cluster-masquerade)). The node's masquerade gives each connection to one server address and port one of 4,096 ports. It held a finished connection's port for a day, looked at only 8 ports for a new one, and could move an open connection to another port, which the server reset. Now a port is free again 30 to 60 s after its connection ends, a connection tries up to 64 ports, and it keeps its port. With one pod opening TLS connections to one server as fast as it can, 6 of 2,074 timed out before and none of 12,921 after. What remains is the range: a node sustains some 60 new connections a second to one server address and port; past that new ones are refused and `fd` logs `NAT: refused`.
- **Gateway: a connection the masquerade gave another port is no longer reset when the client that held its own port leaves** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#nat-masquerade-snat-to-ip-dnat-to-ipport-phase-5)). When two LAN clients used one source port to one server, the second got one of the NAT's own ports and lost it as soon as the first connection's mapping was freed (16 of 16 such connections were reset, none now). A new connection tries up to 64 ports where it tried 8, and behind an uplink block that reads no conntrack a finished connection's port is free after 30 to 60 s instead of five minutes. A new UDP flow through the masquerade costs about 1.4 us more for its first packet.
- **Forwarding from a native-XDP port to one without `ndo_xdp_xmit` no longer drops every frame** ([docs/install.md](docs/install.md), [docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md)). A box with an Intel or Mellanox LAN port and a Realtek r8169 WAN port forwarded nothing from the LAN, while `forwards` counted every frame as routed. `fd` now reads each port's XDP features and runs generic XDP on every port whose zone redirects to a port that cannot take frames from native XDP, logs a warning naming both ports and their drivers, and lists each generic port and why in `fctl status` (`xdp[<port>]`) and under `show zones`.
- **IPv6 forwarded by an XDP `redirect` is routed, not bridged** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md)). A `redirect to <zone>` sent an IPv6 frame out with the MACs it arrived with and its hop limit unchanged, so a next hop on another segment discarded it. It is now looked up in the FIB and leaves with the next hop's MACs and its hop limit one less; a next hop not yet resolved, a hop limit that would expire and a frame too big for the route go to the kernel. With IPv6 forwarding off, or no route, the frame is bridged as before.
- **A stop no longer leaves a generic XDP program behind, and an update no longer fails on one** ([docs/recovery.md](docs/recovery.md#fd-will-not-start-a-port-already-runs-xdp-program--which-fd-did-not-attach)). On a port running generic XDP whose driver has native XDP, `fd`'s stop left the program where it was and forgot it, and the next start refused the port: `systemctl restart fd` failed, and `einheit-f update apply` ended in `rollback-failed`, not filtering. The stop now detaches in the mode the program runs in and checks, and `fd.service` adopts what an earlier version left before `fd` starts. The refusal of somebody else's program names the `ip link` command that removes it.
- **An update's rollback is no longer doomed by the new version's failed starts** ([docs/recovery.md](docs/recovery.md#an-update-rolled-back-and-the-box-still-did-not-come-up-rollback-failed)). The bundle guard's record of the new `fwd`'s failed starts quarantined the same bundle for the old one. The rollback now removes that record first, when every start it counts was made during the update.
- **`einheit-f update apply` waits for dpkg's lock instead of failing.** An update that started while apt-daily or unattended-upgrades held the lock failed at once and rolled back; it now waits up to five minutes.
- **A dual-stack Kubernetes node with Services enforces its NetworkPolicies on Linux 6.6** ([docs/kubernetes-internals.md](docs/kubernetes-internals.md#when-a-policy-cannot-be-enforced)). The verifier refused the pods' `@tc_ingress` there ("combined stack size of 2 calls is 544. Too large"), so the node kept its previous policy and reported it stale. A node of the same shape without drop events was refused on 6.12 as well.
- **XDP NodePort acceleration loads on Linux 6.6** ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md)). Every `nodeport-acceleration: xdp` node on 6.6 had its `uplink.xdp` object refused with "R1 offset is outside of the packet", and ran the tc programs alone.
- **Kubernetes: an f pod that cannot keep its node's last policy boots on the cluster's, not the empty one** ([docs/kubernetes-internals.md](docs/kubernetes-internals.md)). Where `fd` failed to start the node's last policy, the bootstrap init container staged the empty policy, and until the agent's first pass, a few seconds, the node's pods' NetworkPolicies were not enforced. It now lists the cluster from the API once and stages the agent's own translation of it, and the empty policy only if the API does not answer within 10 s. A new node still boots on the empty policy.
- **Kubernetes: a FirewallPolicy's drop is named by the policy across a reload** ([docs/observability.md](docs/observability.md#seeing-drops-why-was-this-dropped)). A drop read while `fwd` was swapping policies was shown with no policy in `f-agent drops`, `kubectl f drops` and `f_policy_drops_total{policy=""}`.
- **`count(name)` in a condition compiles in a bundle.** clang refused the zone (`fwl/examples/dogfood_v03.fw`), so such a policy could be checked and not loaded.

Full notes: [docs/RELEASE_v0.18.0.md](docs/RELEASE_v0.18.0.md)

## [0.17.0] - 2026-12-11

### Added

- **A log viewer in the CLI** ([docs/reference/cli-notes.md](docs/reference/cli-notes.md#logs)): `show log [<unit>...] [priority <p>] [grep <text>] [since <t>] [until <t>] [lines <n>]` reads the journal of f's units through f-confd's `journal` verb with the console's Logs filter, so both show the same lines for the same question: a table of time (in the box's zone), unit, priority (coloured by the theme) and message, oldest first so the newest is above the prompt, long messages wrapped under their column, never paged, under a line that says the filter and the period in the console's words; `since` and `until` take the console's time range grammar and `today`, `yesterday` and a time of day; `--format json` writes the console's JSON lines. `follow` keeps printing new lines until Ctrl-C, also in a `--locked` session. Tab completes units, keywords and priorities; through a pipe (`| grep`, `| tail`) an entry is one line and the header stays, while `follow` and `log explore` are not piped. `log explore` is the same full-screen: it follows at the bottom and counts what arrives while you scroll, searches with `/`, `n` and `N` and marks the matches, chooses units, priority and a time range, and shows a line whole with its journal fields. `show log <lines>` still works, it is an operator's or an admin's as the console's page is, and with f-confd stopped it runs the same verb itself. The framework's `logs`, which printed nothing here, is `show log`.
- **Filter and page any command's output: `| grep`, `| head`, `| tail`, `| count`, `| less`, `| more`** ([docs/reference/cli-notes.md](docs/reference/cli-notes.md#filtering-and-paging-output)). `show interfaces | grep up`, `show log | tail 20`, `show config | grep -i rule | less`: filters chain, `grep` takes `-i`, `-v`, `-E` and `-c` (and Junos' `match` and `except`), a table keeps its header, an error is never filtered away and matches are highlighted. `less` and `more` are the CLI's own pager, with search (`/`, `?`, `n`, `N`), `-S` for long lines and `q` or Ctrl-C to leave. They run inside `einheit-f` on its own output, so the console's terminal and an operator's SSH session (`--locked`) have them too; nothing after a `|` is a program or names a file, and `save` or `tee` are refused by name. Long output in a locked session, which used to scroll past the top, now opens that pager; `pager builtin|external|off` chooses for a session. Tab after a `|` completes the filters, `help pipes` explains them.

- **Every search field in the console can be cleared** ([docs/dashboard.md](docs/dashboard.md)): a button at the field's right end while it has text, and Escape. The list, the address's query and a server's search go back to everything, on Leases, Drops, Connections, NAT, Interfaces, Changes, Logs, a table's entries, the zone pickers, the editor's find and *Go to a page*.

- **The logs are held to limits, and say when they near them** ([docs/observability.md](docs/observability.md#disk-retention-and-rotation)): `logging.retention` (`set log retention`, Settings › Monitoring) sets journald's cap, retention and compression, the console's history budget, the rotation of its change log into gzip generations and how many configuration snapshots f-confd keeps beyond those a revert or the history still names (the store had no bound). Settings › Monitoring shows what each takes, `show status` and f-metrics (`f_log_disk_*`, alert `FBoxLogsNearLimit`) say when one passes nine tenths. logrotate rules for `/var/log/f` ship in `/etc/logrotate.d/f`, and rsyslog writes no second local copy while it forwards.
- **Log shipping, chosen per collector** ([docs/observability.md](docs/observability.md#log-shipping)): UDP, TCP or TLS with the collector's CA pinned and its name checked; legacy, RFC 5424 or JSON lines; the streams that go (f's services, drops, flows, leases, console changes, updates, the audit of who did what); and a rate per collector so a flood cannot fill the link. Drops, flows and leases become log lines through `f-events`. `rsyslog` and `rsyslog-gnutls` are in the image and recommended by the package, and f-confd may now write the rsyslog drop-in under its sandbox.
- **Logs in the console** ([docs/dashboard.md](docs/dashboard.md#logs)): Settings › Logs shows the journal of f's own services, filtered by unit, priority, range and text, with new lines arriving live and an export as text or JSON lines. The console reads it through a new f-confd verb that runs `journalctl` for an allow-list of units only; it is in no journal group.
- **The console's history is kept for a year, across restarts** ([docs/dashboard.md](docs/dashboard.md#history-and-its-limits)): a day by the second, thirty days by the minute and a year by the hour, on disk in the console's state directory, one fixed-size file a series written in place, at most `--history-mb` (64 MiB) in all. The Overview's range goes from 1h to 1y, and its plot can be of the box, one zone or one port.
- **Prometheus on the appliance** ([docs/observability.md](docs/observability.md#on-an-appliance)): `f-metrics` serves a box's ports, zones' verdicts, conntrack by kind, NAT, tables, DHCP pools and leases, dnsmasq's cache, the clock, confirm windows, change counts, the update state and its processes, with f-agent's renderer and f-agent's names where they mean the same. `metrics:` in `system.yaml` (`set metrics`, `show metrics`, Settings › Monitoring) turns it on; it listens where the policy admits its port, by the console's rule and never on the uplink, over HTTPS with the console's certificate and with an optional account whose password only the client sees. A Grafana dashboard and alert rules with runbooks are in `deploy/monitoring/`. A new feature, `metrics`, is on for `appliance` and `host` and off on a Kubernetes node. chronyd's command port now answers monitoring requests on the loopback.
- **The configuration's history in git** ([docs/howto/keep-the-configuration-in-git.md](docs/howto/keep-the-configuration-in-git.md), [docs/security.md](docs/security.md#the-configurations-history), [docs/dashboard.md](docs/dashboard.md#history)). The box keeps `system.yaml`, `fd.yaml`, `change-rules.yaml`, `features.yaml` and the policy with its tests in a git repository of its own (`/var/lib/f/config.git`, root's): one commit for every change that was applied and confirmed, by the console or CLI user who made it (`user@<hostname>`), with its comment as the subject and trailers for the change's id, its kind, its window and the box's version; a change that was rolled back is no commit. A policy directory is kept at its paths (`policy/main.fw`, `policy/zones/<zone>.fw`), and `policy split` or `policy join` is one commit with the files coming and going; a backup or a version of a directory policy carries its files (`policy_files`) and is restored as files on a box whose policy is a directory. No accounts, password hashes, private keys or runtime table contents go in. It can be pushed after every commit to any git server over SSH (`set history remote <url> [branch <name>]`) with a deploy key the box makes and shows, the server's host key pinned on the first push, a failed push tried again with backoff (`history push` at once). `show history [<commit>]` and `restore history <commit>` (into the candidate); on the console, Settings › History with the commits, each commit's diff, *Restore this version* into your candidates, and the remote. The new `f-history` does the work as root (`f-history.path`, `f-history.service`, `f-history-push.service`, `f-history-push.timer`); `f-confd` has a new verb, `history`, and notes a system commit's comment for it. A new feature, `history`, on for `appliance` and `host`, off for `kubernetes`. The package recommends `git` and `openssh-client`. Pulling a branch to apply it, HTTPS remotes and Mercurial are not built.
- **The box backs itself up** ([docs/install.md](docs/install.md#backups), [docs/security.md](docs/security.md#backups-on-the-box), [docs/dashboard.md](docs/dashboard.md#backup)). Daily or weekly at a time, or after every applied change once its window is closed (and only when the configuration differs from the newest backup), into `/var/lib/f/backups`, root's alone; keep the last N and/or N days, the newest always kept. Each backup is the `save config` document (system configuration, policy, `fd.yaml`; no accounts, no password hashes, no private key; not encrypted) with when, what took it, who, its size, digest and version. `einheit-f show backups`, `backup now`, `set backup schedule off|daily at <HH:MM>|weekly on <day> at <HH:MM>|change`, `set backup keep [last <n>] [days <n>]`, `restore backup <id> [force]` (into the candidate, in `configure`) and `no backup <id>`; on the console, Settings › Backup lists them with Download, Restore (into your candidates, through the review and the window) and Delete, *Back up now*, and the schedule. Taking and downloading are an operator's, the schedule, a restore and a delete an admin's. The new `f-backup` does the work as root; `f-confd` has a new verb, `backup`, that runs it for the console and the CLI; `f-backup.timer`, `f-backup-change.path`, `f-backup@.service` and `f-backup-schedule.service` are new, and `f-sysconf save-config` renders the document from the files on disk. A new feature, `backups`, on for `appliance` and `host`, off for `kubernetes`. A copy to another host and encryption are not built.
- **A policy directory's files are named and organised by its owner: `import` in `main.fw`** ([FWL_V04_SPEC.md § Policy directories](docs/FWL_V04_SPEC.md#policy-directories-a-unit-in-several-files), [docs/fwl/03-zones.md](docs/fwl/03-zones.md#a-policy-in-several-files), [docs/reference/cli-notes.md](docs/reference/cli-notes.md)). `main.fw` names the files the policy is made of, one `import "<path>.fw"` line each (`import "office.fw"`, `import "servers/web.fw"`), and the compiler reads `main.fw` with each line replaced by its file, in the order written; a file may hold one zone's blocks, several, or the tables. A path is relative to the directory, ends in `.fw` and has no `..`, hidden part or link out of the directory. Only `main.fw` imports, each file once, and a `.fw` file it does not import is an error; each error names its file and line. A `main.fw` with no import line is read as before (`zones/<zone>.fw` in the order of the declarations), and the two forms do not mix. `fwl split` writes the import lines; `fwl join` inlines them, still byte for byte. `einheit-f policy file add|rename|remove` make, rename and take away a file with its import line as one change with a confirm window (`new file`, `rename file` and `delete file` in `configure`), `edit <zone>` opens whichever file holds the zone's blocks and `edit <path>.fw` any file; the console's Editor has a tab for each file in import order, opens a file from its import line and keeps the import lines in step when a file is made, renamed or deleted. `fd` writes any such path in the policy directory and nothing behind a link out of it, notices changes in any of its `.fw` files, and takes away the directories a removed file leaves empty. A bundle's `policy_source.files` gains `file_line`, since `main.fw` is cut where it imports.
- **A policy in several files: `main.fw` and one file per zone** ([FWL_V04_SPEC.md § Policy directories](docs/FWL_V04_SPEC.md#policy-directories-a-unit-in-several-files), [docs/dashboard.md](docs/dashboard.md#a-policy-in-several-files), [docs/reference/cli-notes.md](docs/reference/cli-notes.md)). The policy may be a directory, `/etc/f/policy`: `main.fw` with the declarations, tables and helpers, `zones/<zone>.fw` with each zone's blocks. No `include`: fwl assembles the files, `main.fw` first and the zones in the order `main.fw` declares them, compiles that, and names every error by its file and line; a split policy is the one file byte for byte, so the same program and the same policy id (held on 761 corpus sources and the examples). `fwl split` / `fwl join`, `einheit-f policy split` / `policy join` and the Editor's *Split by zone* / *One file* convert, the last two as one change with a confirm window that switches `fd`'s `watch.source` with the files and back on a revert or the deadline. The Editor has a tab per file and checks them together; the builder, the CLI's verbs and `edit <zone>` write into the file an edit belongs in and leave the others byte for byte; the review and a change's page diff file by file; drops, Loaded and `show verdict` name a rule's file and line; backups keep the files. An appliance starts with the directory; a host keeps `rules.fw`. `fd`'s control protocol is 4: a confirmed apply may carry `source`, and the files it writes are held to the policy directory's (`main.fw` and, with the entry above, the files it imports).
- **FWL pasted or typed into the Rules builder, and `einheit-f insert rule`** ([docs/dashboard.md](docs/dashboard.md), [docs/reference/cli-notes.md](docs/reference/cli-notes.md)). The Add-rule sheet has an *FWL* mode, and every row *Insert FWL above*: one or more statements of the zone's block, in a small FWL editor with the Editor's highlighting and diagnostics, compiled with the rest of the candidate before anything is saved, a problem marked on the line and column of what was pasted. The text goes in where it was asked, as written (comments, continuation lines and order kept), and a statement the form cannot hold is a read-only row that opens as FWL to be changed in place. `insert rule <zone> [at <n> | replace <n>] <fwl>` does the same from the CLI, with the FWL as words or on stdin.
- **SSH with each person's own key and console role** ([docs/security.md](docs/security.md#ssh-on-an-appliance), [docs/install.md](docs/install.md#6-ssh-with-your-own-key), [docs/dashboard.md](docs/dashboard.md#ssh)). `ssh:` in `system.yaml` hands sshd to f: `enabled`, `port`, `password` (off once any account has a key) and `root_login` (`keys` or `off`) become `/etc/ssh/sshd_config.d/10-f.conf`, written by `f-confd` in an `apply system` with its confirm window, checked with `sshd -t` where it lies and taken back if sshd refuses it, and admitting only the groups `root`, `f-admin` and `f-operator`. A console admin or operator with an SSH key gets an OS account of the same name in their role's group, with no password and `einheit-f` as its shell (an operator's session `--locked`, nothing forwarded); a viewer gets none, and removing the last key, demoting or removing the console user removes the account and ends its sessions. Keys are kept by `f-confd` in `/etc/f/ssh/keys.json` (who added each, and when), checked by einheit-ui's new `ssh-pubkey` field (ed25519, ECDSA, RSA of 3072 bits or more, security keys; no options, certificates or DSA; a private key refused as one), and written to `/etc/f/ssh/authorized_keys/` by the new `f-ssh-sync` (`f-ssh-sync.service`, and `f-ssh-sync.path` for `set ui user`). root has a separate break-glass list. Nobody is locked out by a change somebody asked for: `f-confd` refuses `ssh:` that would let nobody in and passwords off while nobody has a key, and refuses removing the last key anybody could sign in with; the CLI and the console refuse a port the policy admits nowhere. `show ssh`, `set ssh`, `no ssh`, `show ssh keys`, `add ssh key`, `no ssh key`; the console's Settings › SSH and My account › SSH keys; the host key fingerprints in the console, `show ssh` and on the local console beside the setup code. `einheit-f` works as a login shell (`einheit-f -c "<command>"`). A new feature, `ssh`, on in `appliance` and off in `host` and `kubernetes`. `deploy/image/console_vm_scenarios.py ssh` walks it in a KVM guest.
- **The appliance updates itself, with a confirm window and the way back** ([docs/install.md](docs/install.md#updating), [docs/security.md](docs/security.md#updates-on-an-appliance), [docs/dashboard.md](docs/dashboard.md#updates)). `einheit-f update check`, `update download`, `update apply [<version>] [window <minutes>]`, `update confirm`, `update rollback`, `update channel stable|testing` and `show update`, an admin's, and the console's Settings › Updates. `f-confd` has a new verb, `update`, that runs the new `f-update`; the work is done by the new `f-update.service`, because `f-confd` has no network and is restarted by the package it would be installing. An apply is refused while a policy or network change waits to be confirmed, keeps the installed version's package and the updater itself in `/var/lib/f/update/keep`, backs up `/etc/f` and the console's and `f-confd`'s state, installs with apt, restarts what runs the old program (`fd` included: a few seconds off the ports, failing closed), checks the box (the units, the bundle `fd` runs and on how many ports, the policy file, `f-confd`, the console over HTTPS), and waits to be confirmed. A failed check rolls back at once; a window nobody confirms is rolled back by a timer in `/etc/systemd/system` that runs the old version's updater, also after a reboot. Every step is in `journalctl -t f-update` and a history. f's APT source is written with `Signed-By:` pinned to the repository key the package carries (`/usr/share/keyrings/einheit-archive-keyring.asc`, from `deploy/apt/` when the build has it), and f is held and kept out of unattended-upgrades. The page and `show update` also say whether Debian's security updates are installed automatically. A new feature, `updates`, on in the `appliance` profile and off in `host` and `kubernetes`, where the system's own apt updates f. `deploy/image/console_vm_scenarios.py update` walks it in a KVM guest against a local repository signed with a throwaway key (`deploy/image/update_test_repo.py`).
- **Numbers the way you read them** ([docs/dashboard.md](docs/dashboard.md#numbers)): Settings › Formats chooses grouped (`100,000`) or compact (`100.0k`, `1.2M`), the thousands separator (the browser's language's, or a dot, a comma, a narrow space, none) and KiB or kB. The server writes every page that way and the page writes its live values the same way, from one formatter in einheit-ui; a short number has its exact value in a tip and in a copy, and sorts by its value. The rate limit of a rule takes `1.5k`, an idle timeout and a route's metric take `86,400`; a port, a VLAN ID or an option number take digits alone
- **A DHCP range may be a prefix** ([docs/howto/serve-dhcp-on-a-zone.md](docs/howto/serve-dhcp-on-a-zone.md#a-whole-network)): `set dhcp lan 192.168.0.0/23` hands out every host address of the network but the box's own, split around it (a box at `192.168.0.1` gives `192.168.0.2-192.168.1.254`). `system.yaml` keeps the prefix as written; the generated dnsmasq file has the addresses, and `show dhcp` and the console's DHCP page say both. A prefix and a pair mix on one line. A /31 or /32 and a prefix with host bits set are refused, the second naming the network meant, in the same words in the CLI, in `system.yaml` (`SC105`) and in the console's `ip4-range` field (einheit-ui `widgets-prefix`); a prefix outside the zone's subnet (`SC026`) or overlapping another pool (`SC036`) is refused as a pair is.
- **The console has a Leases page** (Traffic › Leases, [docs/dashboard.md](docs/dashboard.md#leases)): who holds an address from the box's DHCP server, as it happens. The console watches dnsmasq's lease file with inotify and tells an open page over a WebSocket of its own, so a new lease is on the page tens of milliseconds after dnsmasq writes it. One search box over address, MAC, host name, maker and zone, filters for zone, held, offline, static, gone and new in the last hour, sortable columns, the maker from Debian's `ieee-data` where it is installed (now recommended by the package), online now from the neighbour table, a live countdown, rows that light up when they change, cards on a phone, and per row make static, copy, ping, connections and drops. Every lease event (new, renewed, released, expired, conflict) is kept for 30 days in the console's state directory, for the box and for each device. Network › DHCP keeps the servers, the reservations and the uplink's own lease.
- **Typed fields in the console's forms** ([docs/dashboard.md](docs/dashboard.md#typed-fields)): an address, a prefix, a port, a range, a lease time, a MAC or a name is refused where it is typed, in the server's own words, before anything is sent; the server stays the authority.
- **The console is on the LAN, over HTTPS, with a first-run setup** ([docs/install.md](docs/install.md#5-reaching-the-console), [docs/security.md](docs/security.md#the-web-console)). It listens on the address of the first zone whose policy admits TCP 443 and that no zone leaves through (`--bind management`): the LAN of a generated policy, never the uplink, and loopback where the policy names no uplink or the new `console-lan` feature is off. `f-confd` makes a self-signed certificate at its first start (the key `0640 root:www-data`); port 80 only redirects; the session cookie is `Secure`; HSTS is sent only with a certificate the user installed. While no account exists the console serves one form, which makes the first administrator for whoever names the box's one-time setup code: `f-confd` makes the code, holds it (`0600 root`), compares it in constant time, writes the account and forgets the code, and wrong tries are limited per address and in all. The box prints the code and the certificate's fingerprint on its local console (not in the journal) and `einheit-f show setup-code` shows them to root. An admin replaces the certificate under Settings or with `einheit-f set ui certificate <certificate> <key>`; `f-confd` checks that the two belong together before anything is replaced.
- `deploy/image/console_vm.py`: the package on a machine with a real systemd. An official Debian 13 cloud image under QEMU/KVM (user-mode networking only, a memory-capped scope with a lifetime), the `.deb` installed with apt, the box provisioned by firstboot, and a walk that checks what systemd made of the units and drives the console over HTTPS as a browser on the LAN would.
- `tests/ui/shipped.py`: the test consoles are started as the packaged unit starts them (`www-data`, the group `f-control`, a read-only file system but for the state directory, a private `/tmp`, one capability), from the unit file's own directives. `devbox.py` and `dhcpbox.py` do so by default (`--as root` for the old way), and `deploy/tests/test_ui_as_shipped.py` fails when the unit gains a restriction nobody decided how to test.
- **The console has a Diagnostics page** (Network › Diagnostics, [docs/dashboard.md](docs/dashboard.md#diagnostics)): a ping, a traceroute and a DNS lookup run from the box, with their output arriving on the page, and the box's ARP and IPv6 neighbour table. A request is four words that the server turns into an argument vector: no shell, a target that is an address or a host name by a strict pattern, every number capped, a deadline, one run at a time, three seconds between a user's runs. The programs run as the console's own unprivileged user; nothing privileged was added. An operator's or an admin's; a viewer reads the neighbour table.
- **The console has pages for DNS, NTP, routes and remote logging** ([docs/dashboard.md](docs/dashboard.md#dns-ntp-routes-and-logging)), each modelled on the DHCP page: its rows are the candidate of the system configuration, a sheet adds and changes one, and every save is an edit that goes through review and an apply by `f-confd` with a confirm window. Network › DNS has the forwarder of each zone and the host records; Network › NTP the time service and what the clock says of itself now; Network › Routes the static routes, the gateways and the kernel's own table, read only; Network › Logging the collectors and a test line into the box's log. Each goes with its feature.
- **DNS host records**: names the box answers itself wherever it forwards DNS ([docs/reference/system-yaml.md](docs/reference/system-yaml.md#dns_hosts)). `services.dns_hosts` in `system.yaml`, `einheit-f set dns host <name> <address>` and `no dns host <name>`, and the console's DNS page. A record is written as dnsmasq's `host-record`: the name exactly, never asked upstream, with the address resolving back to it; one IPv4 and one IPv6 address for a name. `SC047`, `SC048` and the warning `SC049` are new. `einheit-f show dns` lists the forwarders and the records.
- **The console takes a backup and puts one back** (Settings › Backup, [docs/dashboard.md](docs/dashboard.md#backup)). The download is the document `save config` writes. A backup put back is read, held to 1 MiB of text, checked by its digest and joined to the box's ports, and then goes into the caller's candidates of the system configuration and of the policy, never onto the box: each goes through its own review and confirm window. An admin's.
- **The console has a Port forwards page** (Policy › Forwards, [docs/dashboard.md](docs/dashboard.md#port-forwards)): the forwards of the candidate by the zone they arrive on, and a sheet that adds, changes and removes one. A forward is written as `set forward` writes it (the `dnat` and the `redirect` with one guard, as one edit of the policy candidate) and goes through review, apply and confirm; the zone of the target is read from the system configuration and never typed. A range of ports is refused with the reason: FWL's `dnat` names one target port. A `dnat` that is not such a pair is listed as the FWL it is, with what is wrong with it, and is not rewritten. Gated by `forwards` and `policy-edit`.
- **The console knows `reject`, the gateway of a static uplink and conntrack by kind** ([docs/dashboard.md](docs/dashboard.md)), which the CLI had and the browser did not. `reject` is an action of the rule form; a rule that rejects is drawn beside one that drops and never as it (an orange word and an edge drawn twice) in the builder, on Policy › Loaded, in the editor and in a drop's inspector, which says *Rejected by a rule*. A static port's address form has a *Gateway* field, an edit of the system candidate by the function `set gateway` uses, shown in the interfaces list with the address. Traffic › Connections has each flow's kind, idle time and timeout, how full the table is and whether `fd` is giving flows up early, a sheet with the eight idle timeouts (an admin's, in force at once like `set conntrack`), a bin on each row that forgets the flow and *Forget all* behind two words that have to be typed.
- **Change rules: what a change must have gone through before the box applies it** ([docs/reference/change-rules.md](docs/reference/change-rules.md)). Seven rules an admin sets with `einheit-f set change-rule <rule> <value>` or in the console under Settings: `review` (the diff must have been shown), `tests` (`must-pass`, `override-reason`, `override`, `off`), `comment`, `confirm-default`, `confirm-min`, `confirm-max` and `confirm-required`. They are kept in `/etc/f/change-rules.yaml`, which `fd` writes and reads again for every apply, and they bind the CLI and the console alike: `fd` judges every policy apply it is asked for, and both clients judge before they ask anything of `fd` or `f-confd`. A refusal names the rule and where it is set. With no rule set nothing changes. `show change-rules` lists them; `commit` and `apply system` take `comment <text>`, and `commit` takes `reason <text>` for an override.
- **The console has a Settings page with per-user preferences** ([docs/dashboard.md](docs/dashboard.md#settings)): theme (dark, light, or the system's), row density, how times are written (absolute or relative, the browser's zone or UTC), the start page, and for the policy editor its theme, Vim keys, font size, line wrap and tab width. They are kept on the box with the account, so they follow a user to every browser, and the theme is in the page the server sends, so nothing flashes. What the System page showed is on the same page; `/system` leads there.
- **DHCP, complete enough to replace a router's** ([docs/howto/serve-dhcp-on-a-zone.md](docs/howto/serve-dhcp-on-a-zone.md)). A zone's server could hand out one range, a router and DNS servers. It now also takes several pools (`set dhcp lan 10.9.0.100-10.9.0.120,10.9.0.140-10.9.0.150`), a gateway other than the box (`set dhcp gateway`), NTP servers (`set dhcp ntp`), a domain and a search list (`set dhcp domain`, `set dhcp search`), any other option by its number (`set dhcp option lan 66 10.9.0.5`, `no dhcp option`: 66/67 for network boot, 121 for routes), a lease time of its own verb (`set dhcp lease`) and `set dhcp static-only <zone> on`, which answers only devices with a reservation. `show dhcp [<zone>]` says what a client is handed with the defaults applied. `system.yaml` has the keys (`gateway`, `ntp_servers`, `domain`, `search`, `static_only`, `options`), and every value is checked before it reaches the generated dnsmasq file (`SC033` to `SC039`); a reservation's hostname and a second reservation of one address are checked too (`SC027`).
- **The console has a DHCP page** (Network › DHCP, [docs/dashboard.md](docs/dashboard.md#dhcp)): the servers with what each hands out, the reservations with what their devices hold now, and the leases, live. A server and a reservation are edited in a sheet, a lease is made static from its row, and every save is an edit of the system candidate that goes through review, an apply by `f-confd` with a confirm window, and confirm or revert. Where the box is itself a DHCP client the page shows the lease systemd-networkd holds: address, gateway, DNS, who leased it and when it runs out. With the `dhcp` feature off the page, its navigation entry and its edits are gone.
- `tests/cli/dhcpbox.py`: DHCP for real, in a container of its own. `f-confd` starts a real dnsmasq (through a `systemctl` that runs the unit's own lines), a client in another namespace takes a lease, a reservation and every option (`lan`); a provider's DHCP server in a third namespace leases the uplink through systemd-networkd itself, and the LAN's traffic is seen leaving with that address before and after it changes (`uplink`); `howto` prints the documents' command sequences as the box says them; `console` serves this tree's console there for `tests/ui/console_e2e.py --only dhcp`.
- **Feature switches: what a box does at all is decided in `/etc/f/features.yaml`, by root** ([docs/reference/features.md](docs/reference/features.md), [docs/howto/turn-off-what-this-box-should-not-do.md](docs/howto/turn-off-what-this-box-should-not-do.md)). A profile (`appliance`, `host`, `kubernetes`) and per-feature overrides over thirteen features: `interfaces`, `vlans`, `identity`, `zones`, `dhcp`, `dns`, `ntp`, `log-forwarding`, `policy-edit`, `forwards`, `tables`, `endpoints`, `console-users`. `/usr/share/f/features.yaml` is the shape an image ships, used when the box has no file of its own. With no file the box is an appliance with everything on, as before. A feature that is off has no commands in `einheit-f` (absent from `help`, the overview and completion; `einheit-f set dhcp ...` answers `DHCP is turned off on this box (/etc/f/features.yaml)`), `f-confd` refuses a `system.yaml` that configures it (`FT010`, `FT011`) and stops its service, the `f-dnsmasq` and `f-chrony` units skip their own start (`ExecCondition=f-sysconf gate`), and `f-install verify` does not report a missing dnsmasq or chrony. An unknown key, feature or profile is an error that turns every feature off. `show features`, `f-sysconf features` and `f-sysconf gate <unit>` are new; `show status` and `show system` say when a features file is in force; the CLI reference has a Feature column. Nothing in the CLI or the console changes a switch. The console is not held to them yet: the table it needs is `adapters/common` (`ConsoleAllows`).
- **`einheit-f` changes the box the way the console does** ([docs/howto/change-something-safely.md](docs/howto/change-something-safely.md)): a candidate, `check`, `test`, an apply with a confirm window, and `confirm`, `rollback now` or `extend [minutes]`. Inside `configure`, policy edits and system `set` verbs collect (`show diff`, `show diff system`, `discard system`) and `commit confirmed [minutes]` applies them with one window (5 minutes when none is named). `commit` and `commit confirmed` run the box's tests and refuse a candidate that fails one unless the word `ignore-failing-tests` is given; nothing overrides the compiler.
- The policy's side of a zone has verbs: `set zone <z> interfaces <port>...` (a range is `eth1-eth24`; a zone the policy does not declare yet is declared, dropping everything until it has rules), `no zone <z> interfaces <port>...`, `no zone <z> policy`, `set zone <z> drop-events on|off` and `set zone <z> stats on|off`. They are policy edits, by the functions the console's Zones page uses, and go through the candidate and the confirm window.
- `set rule` says what the console's rule form says: `allow`, `drop` or `count <name>`, several ports (`80,443`), a source and destination that are an address or `table <name>`, `limit <n>`, and a place (`at <position>`, `replace <position>`). `move rule <zone> <from> <to>` reorders. It is the console's builder that writes the statement, so both clients write the same FWL. A port range, `log` and anything else the form cannot hold stay the editor's, and the refusal says so.
- `set table <name> kind <k> max <n> (ttl <s> | source <path> [writable on|off])` declares or changes a table and `no table <name>` deletes one (refused while a rule reads it), as policy changes through the candidate. `ban <address> [<table>]` and `unban <address> [<table>]` put an entry into, or take one out of, a table of the running policy at once; on a box whose policy has no writable table the refusal is the commands that declare one and the rule that reads it.
- `no vlan <name>` removes an 802.1Q subinterface from the system configuration (its entry, its address, its place in a zone); refused for a port that is not a VLAN.
- `show drops` takes filters, `zone <name>`, `source <address or prefix>` and `since <n>s|m|h`, and says how many of the events `fd` holds matched; `watch show drops` follows new drops as they happen. `show zones rate [seconds]` reads the verdict counters twice and adds what each zone allowed and dropped per second.
- `show verdict <zone> tcp|udp|icmp from <address>[:<port>] to <address>[:<port>]` says what the policy does to a packet and which statement decides: the policy's own interpreter (`fwl interpret`) on the policy file, with the tables as `fd` holds them now. It says what it does not cover: the packet is the first of a new connection.
- `set ntp <zone> serve [<upstream>...]` makes the box answer NTP for the zone; the word has to be typed.
- `set gateway <interface> <address>` and `no gateway <interface>`: a static uplink's default route, the `gateway:` of `system.yaml` that had no verb, through the confirm window like any system change. An address that is not a neighbour on the interface's own subnet is refused with both named (`SC011`), a DHCP interface is refused (its lease names the router), and so is a second default route (`SC055` warns of one written by hand). `show system` has a GATEWAY column.
- **Idle timeouts by kind of flow**, where one timeout (300 s) covered everything and ended every quiet SSH and database session through the box ([docs/reference/cli.md](docs/reference/cli.md#tracked-flows-and-their-idle-timeouts)): `tcp_established` (a day), `tcp_opening` (60 s, a SYN its sender has not followed up), `tcp_closing` (300 s), `tcp_closed` (10 s), `udp` (60 s, seen one way), `udp_stream` (300 s), `icmp` (30 s), `other` (600 s). `set conntrack <kind> <seconds>`, `conntrack.<kind>` in `fd.yaml`, `show conntrack settings`, and each flow's kind, idle time and timeout in `show conntrack`. The datapath marks a conntrack entry `opening` and `unreplied` (`state` bits `0x80`, `0x40`), and the XDP NAT marks its own anchor (opening, the opener's FIN, a RST), so a connection closed from both ends through a masquerading gateway now reads closed. Above 60% of the table's 65,536 flows the sweep shortens every timeout, to a third when it is full. A policy compiled before this keeps 300 s for TCP until it is recompiled; an `fd.yaml` that still says `timeout: 300s` gets the new defaults.
- `clear conntrack flow <proto> <address[:port]> <address[:port]>` forgets one tracked flow and `clear conntrack all` every one (`fd` opcode 35).
- **`reject`**, a `drop` that tells the sender ([docs/FWL_V04_SPEC.md](docs/FWL_V04_SPEC.md#reject-action)): a rule's action, `default reject` and a statement of a `def` body, in `@xdp` blocks. A TCP segment is answered with a RST, a UDP datagram with ICMP port unreachable, an echo request and every other protocol with "communication administratively prohibited", for IPv4 and IPv6, built in the refused frame and sent back out of the port it came in by. Never answered: a RST, an ICMP error, neighbour discovery, anything to or from a broadcast, multicast or unspecified address, a later fragment; and no more than 100 packets a second per zone, past which it drops. Recorded and counted as the drop it is (`show drops`, the verdict counters). `set rule <zone> reject ...`, `show verdict` says `reject`, `.pkt` cases assert `bpf_action: reject` and the answer (`tcp_flags`, `icmp_type`, `icmp_code`). A tc block refuses it at compile time. On a veth port the answer arrives only when the other end runs an XDP program, and `fd` warns when it loads such a zone.
- One pending change per box, whichever client made it. `show status` names it, its author and the time left; a change applied in the console is confirmed, reverted or extended from the CLI and the reverse; while one waits, every other change is refused and told what is waiting.
- `fd`: the confirm window names its author and puts the policy source back. Opcode 17 also takes a JSON object (who, from, summary, and the source text for `fd` to write or what the files held before); new opcodes 32 (`kRevertProg`: the previous bundle and the previous text, now) and 33 (`kExtendConfirm`: a new deadline, no compile); `GetStatus` gains `policy_pending_by`, `policy_pending_from`, `policy_pending_summary`, `policy_window_s`, `policy_last_change` and `control_protocol` (2). Opcode numbers do not move and a bare number of minutes on opcode 17 means what it meant, so a 0.16 client works against this `fd`.
- `docs/reference/cli.md` is generated from the commands `einheit-f` registers (name, arguments, role, how it relates to the pipeline, the first sentence of its help), with the hand-written notes kept in `docs/reference/cli-notes.md` and included. A test fails while the checked-in page differs; `F_UPDATE_CLI_REFERENCE=1 build/tests/test_fw_cli_reference` rewrites it. The notes that had gone stale (NTP and `address6` "have no verb", "every page is read-only") are gone. `docs/reference/fctl.md` is new.
- `docs/reference/kubectl-f.md`: every `kubectl f` command and option, generated from the plugin's argparse parser (`python3 -m kubectl_f.reference`), with a test that fails while the checked-in page differs.
- `tests/cli/clibox.py --name <box>` makes and uses a box of another name with its own state directory, and `clibox.py features` walks the feature switches on it.
- `tests/cli/clibox.py`: `fd`, `f-confd` and the CLI in a container of their own, the pipeline walked on it end to end, and the PTY suites run in it as root. `clibox.py console` starts the web console in the same box and walks a change between it and the CLI in both directions; `clibox.py howto` prints the sequences the howtos quote.
- A house style for plots, `docs/img/plot_style.py`, described in `docs/img/README.md`, and the benchmark charts redrawn in it: a fixed palette of sixteen colours with f in the brand red, competitors that each keep their colour from chart to chart (Cilium teal, Calico and kube-proxy steel blue, Netgate amber), a second run of a series hatched in the series' own colour, flat bars without outlines, and the einheit f lockup bottom right in a footer the layout keeps free.

### Changed

- **f is six packages, and the daemon's program is `fwd`** ([docs/install.md](docs/install.md#which-packages)). `f-firewall-core` is the firewall alone (`fwd`, `fctl`, `fwl`, their units and manual pages) and depends on nothing but `clang`, `libbpf-dev` and `fwl`'s Python libraries; `f-cli`, `f-console`, `f-appliance` and `f-kubernetes` are the rest, and `f-firewall` is the package that depends on all of them, so a box with `f-firewall` upgrades to all six by itself (`apt`, or `einheit-f update apply`, whose way back is the whole set, or the one package a box had before). Each package's scripts restart only its own units. The daemon was `/usr/bin/fd`, which is Debian's `fdclone`'s; it is `/usr/bin/fwd` now, still run as `fd.service`, and the upgrade restarts `fd` once so that the running daemon is the new program. The core also builds on its own from Debian's libraries, fetching nothing (`-DF_CORE_ONLY=ON`), from its own source tarball (`ci/build.py dist-core`), with Debian packaging in [packaging/debian-core](packaging/debian-core). The release publishes all six `.deb`s and that tarball, `f-firewall-core-<version>.tar.gz`.
- **My account is apart from the box's settings** ([docs/dashboard.md](docs/dashboard.md#my-account)): the account menu leads with *My account* (`/account`): who you are and what your role may change, your password, your SSH keys with where they reach, your preferences and your terminals. *Settings* is the box's alone: the change rules and This box on its own page, and a new *Settings › Access* (`/settings/access`) with the console's users and roles (an admin adds, changes and removes them, as `set ui user`, `no ui user` and `show ui users` do, through `f-confd`'s new `ui_accounts`, `ui_account_set`, `ui_account_delete` and `ui_password`), the console's certificate and where it listens, and the SSH server with everybody's keys. A password changed from the console ends that account's sessions; the box always keeps an admin. The old addresses (`/settings/prefs`, `/settings/ssh`, `/settings/certificate`, `/settings#my-preferences` and the other sections) lead to the new places.
- **An appliance nobody provisioned is a gateway with its LAN on `192.168.0.1`** ([docs/install.md](docs/install.md#4-what-you-get)). Without a provisioning file, the appliance image with two ports or more used to put every port in one zone `mgmt` on DHCP and not route. Now the first port by name is the uplink (a DHCP client, nothing admitted for management), the second is the LAN at `192.168.0.1/24` with a DHCP server (`.100` to `.199`) and a DNS forwarder, and the console is at `https://192.168.0.1/`. One port, a host, and the `host` and `kubernetes` profiles keep the old default. When the uplink's lease lands in the LAN's network the box says so on its console and in `show status`, with what to run; it moves nothing by itself.
- **An upgrade restarts what the new console needs** (`postinst`): `f-confd` always (its confirm window is on disk and survives), `fd` only when the running one was started without write access to `/etc/f` and never while a policy confirm window is open (the window is in `fd`'s memory; the operator is told to restart it after confirming), then the console. Restarting `fd` takes the firewall off the ports until the same bundle is loaded again, a few seconds in which the box does not forward.
- `einheit-f show setup-code` and the local console's notice name the address to browse to.
- **`f-confd` holds the box's change rules itself.** `review`, `comment`, `confirm-required` and the window's range were checked for a system change by `einheit-f` and the console only, so a request made by hand was held to nothing. The daemon now judges every apply, from what it knows (whether there is a window, and its length) and what the client says of the rest; `einheit-f` sends the facts it judged with each commit. It also refuses a console candidate whose base is no longer the configuration that runs.
- **`f-confd` takes the system configuration as text** (`stage_system`) from a client that may reach its socket and may not write `/etc/f`: at most 1 MiB, parsed and validated on this box before it is kept. `einheit-f` under `sudo` works as before.
- `rollback now` works for the first revision a box ever recorded. `f-confd` could go back before it only by its deadline, so the one change nobody could take back at once was the first one. einheit-cli is pinned to `confd-text` for this, product verbs, the commit guard, and a request's `flags` on the wire: the envelope had the field and the codec never wrote it, so what a client said with a commit did not reach the daemon.
- einheit-ui is pinned to `console-packaged`: a setup form behind the product's own check, HSTS on request, and an HTTP listener that only redirects.
- `help` in `einheit-f` is one screen that says where to start, where it was an alphabetical index of all hundred and forty commands: four groups by what you are doing (look, change the policy, change the system, apply and confirm) with the commands most used in each, and how to find the rest. `help <word>` lists the commands that start with a word (`help set`, `help set dh`), which used to answer "no such command"; `help <command>` shows a usage line, every argument, the role when you lack it, and examples; a word nothing starts with gets the nearest word suggested; `help all` is the old index. `einheit-f help` works without the shell, and `einheit-f --help` ends with the same screen. `?` on an empty line prints it too, and mid-line shows each next word with the one line `help` uses for it.
- A change refused because another is waiting says how to make several: one `configure` session and one `commit confirmed`. The lines under an applied change are three instead of six, and in a session the advice under a staged edit is given in full once.
- **A `set` verb no longer goes live without a window.** Outside a session, `set rule`, `no rule`, `set forward` and `no forward` are a one-edit change that is checked, tested, written by `fd` and applied with a 5 minute confirm window, and the system `set` verbs (`set address`, `set zone`, `set vlan`, `set dhcp`, ...) are applied through `f-confd`'s confirmed commit instead of its plain one. Each reply ends with the command that confirms. **A script that makes a change must run `einheit-f confirm` after it**, or the change reverts; a script that makes several does them inside `configure` and commits once.
- With `fd` not running, a policy verb outside a session writes nothing (it used to save a file a cold start would not load, and report "saved, but UNCHANGED").
- `apply system confirmed` takes its minutes as optional (5 when left out), and inside `configure` applies the session's staged system edits.
- Roles: an operator may do from the CLI what the console lets an operator do (`configure`, `commit`, `set rule`, `set forward`, `edit`, `apply system`, `confirm`, `rollback system`). These wanted an admin in the CLI while the console let an operator apply the same change. Accounts (`set ui user`), taking another session's lock (`configure force`, `clear configure lock`) and the daemon's own settings stay an admin's.
- The console's change pipeline tells `fd` whose change it applies, reverts with `fd`'s own revert and extends with its extend, and takes up a window opened with `einheit-f` as the pending change. The rule builder, the table and zone declarations and the check and test runners moved to a library both clients link (`adapters/common`).
- The PTY suites say why they cannot run as an ordinary user (the framework takes the role from the OS, and `EINHEIT_ROLE` can only lower it) and are reported as skipped, instead of failing case by case.

### Fixed

- **At the CLI's prompt, `show log ... follow | grep x` streamed the follow past the filter**; it is refused now, as it was in a one-shot, with the way to filter a follow (its own `grep <text>`). The framework (einheit-cli) started a pipe's capture only after f's own commands had run. And `history explore` keeps FTXUI from asking the terminal for its cursor's shape, as `log explore` and the pager do: in the console's terminal its late answer was typed at the prompt as `1$r1 q`.
- **Settings › This box, and Settings › Updates' History and its This box, read as a grid and a table** ([docs/dashboard.md](docs/dashboard.md#this-box)). The history was a list of sentences whose who-and-when ran into the panel's edge and whose long apt errors and refusals wrapped over many lines: it is a table with fixed columns (when, what with its icon, the outcome as a word, the version, who, the details on one line with *more*), and a moment inside a message is written in the reader's time. This box's values were sentences in a monospace font under lower-case labels in a column too wide for a phone (a URL and a key's file name broken mid-word, the channel's control crowding the next row): labels are a word or two, values short, states words, moments in the reader's time, and the long of a value is behind *more*; the channel's choice moved beside *Check*. The certificate's fingerprint is its first and last bytes with *all*. `console_e2e.py --only settings-look` measures every key/value grid and history table of Settings at 1440 and 390 pixels, in both themes and densities.
- **The packaged console could change nothing.** Its unit runs it as `www-data` under `ProtectSystem=strict` with no state directory and no write access to `/etc/f`, and the console changed the policy and the system configuration by writing `/etc/f/rules.fw` and `/etc/f/system.yaml` itself. On every installed box every editing page (rules, forwards, tables, interfaces, DHCP, DNS, NTP, routes, logging, restore) was read-only. Every browser test ran the console as root and saw none of it. The console now writes only its own state directory (`StateDirectory=f/ui`), hands `fd` the policy as text over the control socket (which `fd` has taken since control protocol 2) and `f-confd` the system configuration (`stage_system`), and no longer takes `einheit-f`'s configure lock or writes beside it: it reads the lock and refuses to apply over a live `einheit-f` session.
- **`fd` could write nothing under `/etc/f` when started by its own unit.** `fd.service` did not list `/etc/f` in `ReadWritePaths`, so on an installed box `set log level` said `NOT persisted`, `set change-rule` failed, a writable table kept under `/etc/f/tables` could not be written, and a confirmed reload that carries the policy text was refused with `Read-only file system`. No test ran `fd` under its unit; `deploy/image/console_vm.py` now does.
- **`no forward <zone> tcp 80` no longer takes the forward of port 8080 with it.** The pair was looked for by the first characters of its guard, so removing a port removed every forward whose port began with the same digits. The guard is matched whole now, or up to its next term.
- `no forward` removes the comment `set forward` wrote above the pair with it, and leaves one empty line where the pair stood. The comment stayed in the policy file and went on saying that the port was forwarded.
- Console: a table's column headings can be read. They were drawn at 3.6 to 1 in the dark theme and 4.1 in the light one; they are 5.1 and 5.5 now (einheit-ui's `--c-head`), and the browser test holds a heading to 4.5 like any other small text, on every page in both themes.
- Console: an apply the box refuses on Network › Change (a change rule, a policy change that is waiting) is said in the apply form, directly above the button, as on the policy's review page. It appeared at the top of the page, out of sight of whoever had pressed the button on a long diff.
- **`fd`: a masquerading zone follows the uplink's address.** The address `masquerade` translates to was read once, when the policy was loaded. An uplink that is a DHCP client has no address yet when the box boots, so nothing was translated until the next reload, and a lease that came back with another address left the LAN's new connections leaving with the old one. `fd` reads it again every second and rewrites the zone's map when it differs. Found with a real upstream DHCP server (`tests/cli/dhcpbox.py uplink`).
- **A DHCP server no longer hands out the box as DNS server where the box answers no DNS.** With no `dns_servers` named, clients were pointed at the zone's own address whether or not a forwarder was bound to the zone. Now they are only where one is, they are handed no resolver otherwise, and `check system` warns (`SC037`). The same rule gives clients the box as NTP server only where it serves time. `set dhcp dns <zone>` with no server says what the default is.
- **`show services` no longer calls a dnsmasq that serves DHCP only "running and answering nobody".** Its one socket is the wildcard `0.0.0.0:67`, which names no port, so the row was marked failed while its clients held leases. A zone that serves DHCP and forwards no DNS is judged by that socket being there.
- The howtos' output for `set dhcp`, `set reservation`, `no reservation` and `show device` was written by hand and differed from what the commands print. It is now what a box said (`tests/cli/dhcpbox.py howto`).

- The completion hint of the `einheit-f` shell (the rest of the word, shown ahead of the cursor) was drawn in ANSI colour 8, which Solarized dark and other terminal themes make the background colour: it was there and could not be seen. It is a fixed mid grey (xterm 244) on a terminal with 256 colours and the terminal's own foreground, underlined, on one with sixteen. The same colour was behind dim table cells, table rules and headers on some terminals, and the punctuation of `--format json`; all of them now use that grey or the terminal's foreground.
- A system change `f-confd` refused to apply (a service that would not start, a hand-edited generated file) left its candidate open in `f-confd`, which then refused every later system change with "configure mode is held by root (session confd-..., alive)" until the lock was cleared by hand. The CLI closes a candidate that was not applied.
- The console's "from the CLI" line for removing an address named a command the CLI refuses on a port with an address of each family; it names the address.
- `no address <interface> <address>` ignored the address and always deleted the IPv4 one; nothing could remove an `address6`. It removes exactly the address named, of either family, refuses one the interface does not carry, and without an address refuses an interface that has both families, naming the two commands.
- `set address` with an IPv6 address on an interface the file did not declare yet wrote it under `address:`.
- A user outside group `f-control` was told "no answer in 3s ... this may be a reload still running" by `fd` and "f-confd is not running" by `f-confd`. `einheit-f` and `fctl` now say which socket refused which user, which group is let in, and the command that fixes it.
- `reload firewall confirmed` was given three seconds for a compile, so a policy of any size timed out with the change going live behind the message.
- After a confirm window ran out, the policy file still held the text the box had just reverted from (unless the console happened to be running to put it back).
- `show install` did not wrap its sentences to `--width`.

Full notes: [docs/RELEASE_v0.17.0.md](docs/RELEASE_v0.17.0.md)

## [0.16.0] - 2026-12-07

### Added

- The dashboard is a new application ([docs/dashboard.md](docs/dashboard.md)): a console with a top bar, a rail of five sections with live counts, a status bar that says whether `fd` answers (and why not), how many ports are filtered and whether the policy file is still what is loaded; dark and light; keyboard navigation. Read-only, as before.
- Dashboard, Overview: datapath, policy, received and dropped rates, connections, learned tables and a pending change at a glance; packets received and dropped over 15 minutes to 24 hours; drops by rule and by source; each port's link, rate and attach mode; the reloads seen.
- Dashboard, Traffic › Drops: the policy's drop events live, filtered by zone, source, destination, port, rule or text, and each one explained: the deciding rule shown in its place in the policy, highlighted, with the CLI command for the next step. Connections and NAT in the same tables, with a filter and the raw reply.
- The dashboard keeps a day of history in memory (every sample for 15 minutes, 10 second means for 6 hours, 60 second means for 24): rates from the kernel's interface counters, `fd`'s drop tally, tracked connections and the policy's own counters. Lost when the dashboard restarts, and it says so.
- **The dashboard changes the policy**, one way ([docs/dashboard.md](docs/dashboard.md#changing-the-policy)): a candidate per account, `fwl check` and `fwl test` on it, a diff, an apply with a confirm window (5 minutes by default) under `einheit-f`'s own configure lock, and a bar that counts down with Confirm, Revert now and Extend. A candidate that does not compile or fails a test is never applied. Operators and admins may; a viewer is refused by the server. Every step is on a change log with the account and the address.
- Dashboard, Policy › Rules: a rule builder. Each zone's rules as rows, a form (action, protocol, source address or table, ports, rate limit, comment), move, change and remove, and under the form the FWL the rule writes: for what `einheit-f set rule` can say, the same statement at the same place, by the same code. What the form cannot hold is shown as FWL and never rewritten.
- Dashboard, Policy › Editor: the policy source in CodeMirror 6, served by the dashboard, with FWL highlighting, completion generated from `fwl`'s own field list and grammar, the compiler's diagnostics on their lines with its "did you mean" as a fix, the tests as files that run on the box, and an outline.
- Dashboard: "Allow this" on a dropped packet opens the builder with the rule filled in; lifting a ban is offered as what it is, immediate.
- Dashboard: a designed login page (host, version, a show-password toggle, a Caps Lock hint, which kind of failure it was) that says before anyone logs in when `fd` does not answer or a port is not filtered.
- `tests/ui/console_e2e.py`: the dashboard driven in a headless Chromium and a headless Firefox: every page, both themes, the layout measured at seven window sizes, and with `--policy` a rule added, applied, confirmed, and another left to expire.
- **Dashboard: Network › Interfaces** ([docs/dashboard.md](docs/dashboard.md#interfaces)). Every port as a row (link, speed, the addresses on it, what `system.yaml` gives it, the policy zone it is filtered in, the zone whose services it carries, a VLAN under its port), and a panel that changes what `einheit-f` and `f-confd` can change: the zone a port is filtered in (a policy change, through the policy pipeline), its address (static IPv4 or IPv6, DHCP client, none), its service zone and a new VLAN sub-interface (the system configuration, written by the same functions as `set address`, `set interface zone` and `set vlan`). A network change is reviewed (diff, `check system`'s verdict) and applied by `f-confd` with a confirm window; the bar counts down and offers Confirm and Revert now, and a window that runs out, or a confirm made with `einheit-f confirm system`, is noticed and recorded. The page says on which port the session arrives and warns when a change is about it. MTU, administrative state and a description are not offered, and the page says why.
- Dashboard: filling a table is obvious. Every table's row says what can be done with its entries (*Add entries*, *Entries*, *Review and apply*); one entry is typed and added with Enter, judged as it is typed; a pasted list is counted before it is sent and a file is read in the page and shown first; a table that cannot be written says exactly why and offers the step that makes it writable (apply the candidate, declare it `writable = true`, or declare a table kept by hand).
- Dashboard: a rule's destination can be a table, as its source can (`pkt.dst_ip in <table>`).
- Dashboard: choosing holds at scale (48 ports, 30 zones, 300 VLAN sub-interfaces). A zone is chosen in a searchable picker (name or port, keyboard driven, ports and rule count per option, the last choice first); the builder's zones are a filterable side list with rule counts and drop rates; the interfaces filter, sort, fold VLANs under their port and page; many ports are selected by ticking, shift-click or a range (`eth1-eth24`) and moved to a zone as one policy edit; live tables sort by a column and stay sorted while they refresh.
- `tests/ui/devbox.py`: the container the dashboard is developed and tested on (`dev`), and a second one with 48 ports, 30 zones and 300 VLAN sub-interfaces (`scale`). `fd` and `f-confd` run only inside the container's own network namespace; no kernel module is loaded. `console_e2e.py` drives the table filling, the network pipeline (expire, confirm, revert, each checked on the link) and, with `--scale-url`, selection at scale in Chromium and Firefox.
- **LoadBalancer addresses without MetalLB.** A `LoadBalancerPool` (cluster-scoped, `f.einheit.dev/v1alpha1`) gives f address ranges in both families; a Service with `loadBalancerClass: f.einheit.dev/lb` (or with no class, from a pool that says `default: true`) gets one in its status, and one node answers ARP and neighbour solicitations for it and sends gratuitous ARP when it takes it over. One agent allocates (a Lease), the Services' status is the only record, and a dead node's addresses move within about 4 seconds. A requested address (`f.einheit.dev/lb-address`, `spec.loadBalancerIP`), dual stack, `externalTrafficPolicy: Local` (announced only where an endpoint is ready), Events on a Service that gets no address, `kubectl get loadbalancerpools`, pools and announcers in `kubectl f status`, and `f_agent_lb_*` metrics. A cloud's controller and MetalLB work as before, and f leaves class-less Services alone while MetalLB is installed. Layer 2 only: no BGP yet. [docs/loadbalancer.md](docs/loadbalancer.md), design in [docs/design/lb-pools.md](docs/design/lb-pools.md).
- Dashboard: Policy › Tables. Tables are declared, changed and deleted as candidate edits through the pipeline (deleting is refused while a rule names the table), and their entries are viewed, searched, added by paste or file, replaced, reloaded and forgotten as immediate table writes, each said to be immediate and recorded with who did it. The rule form offers "new table…".
- Dashboard: rules are reordered by dragging a grip (mouse, pen, touch) or from the keyboard; the diff shows a move as a move, and the row says what the policy's tests make of the new order.
- Dashboard: no native browser dialogs. Every question is the console's own dialog, with validation where it is typed and a statement of what a destructive or immediate action does.
- `tests/ui/console_e2e.py` caps its own memory and time (a systemd scope with `MemoryMax` around the script and its browsers) and fails if a browser opens a native dialog.
- Dashboard: where a zone counts its verdicts (`stats = on`) the Overview shows Allowed and Dropped from those counters, as cards, in the plot and per port; where none does it keeps Received from the interface counters, named as such. Network, Zones lists each zone's allowed, dropped and drop-event rate ("not counting" and "off", never zero). Drops shows the TCP flags and the interface of a firewall zone's records, and when nothing records it prints the declaration to write for each zone. Policy, Rules can turn `drop_events` and `stats` on for a zone, into the candidate and through the pipeline.
- Drop events for ordinary firewall zones: `zone wan = [wan0] { drop_events = on }` has the zone's XDP program record each packet a rule or the default drops (the rule, the interface, addresses, ports and TCP flags) into the ring the `endpoints` zones already use, at the same rate (100 a second per box by default; what was recorded, suppressed and lost is counted). `einheit-f show drops` prints them with the rule as the policy writes it. Off by default: a policy that does not ask compiles to the bytes it did. [FWL guide](docs/fwl/05-observability.md#why-was-it-dropped-drop_events), [spec](docs/FWL_V04_SPEC.md#drop-events-why-a-pods-packet-was-dropped).
- Verdict counters: `stats = on` on a `zone` or an `endpoints` zone has each of its programs count the packets and bytes it passed, dropped and redirected, in a per-CPU array of its own. `fd` serves them per zone (`zones`, opcode 9: `stats`, with `allowed` and `dropped` summed) and per endpoints zone and hook (`endpoints`, opcode 27: `verdicts`), and `einheit-f show zones` shows ALLOWED and DROPPED. Off by default; about a nanosecond a packet where measured ([performance.md](docs/performance.md#what-the-verdict-counters-and-drop-events-cost-a-firewall-zone)). [Spec](docs/FWL_V04_SPEC.md#verdict-counters-what-each-zone-allowed-and-dropped).
- A drop event carries the packet's TCP flags (drop-event ABI version 3: the byte versions 1 and 2 padded; same size, and `fd` reads all three). `fd`'s `drops` answer gains `tcp_flags` (`null` for an older record), `interface`, and the hook `xdp`.
- `fwl/fwl/tools/zone_cost.py` measures what the two cost an XDP zone per packet with `BPF_PROG_TEST_RUN`.
- **Ingress controllers and Gateways on f, verified and documented.** f is no HTTP proxy; [docs/ingress.md](docs/ingress.md) is how it runs under one: ingress-nginx 1.15.1 and Envoy Gateway 1.10.0 (Gateway API: HTTPRoute, TCPRoute, TLSRoute, UDPRoute) behind LoadBalancer addresses from f's own pool, with what was verified on kind and what does not work (a pod's `hostPort` is not served; f speaks no PROXY protocol). Examples in `deploy/examples/ingress`: NetworkPolicies that close the application's and the controller's namespaces without breaking the admission webhook, an FQDNPolicy for a controller's backends outside the cluster, and `ingress-guard` and `gateway-guard`, FirewallPolicies with their tests that limit new connections per source in front of the proxy and ban a source that hammers. `tests/e2e/kind_ingress.py` checks all of it and is a job of the release check; `tests/perf/ingress_bench.py` measures what the FirewallPolicy costs. A sketch of serving Gateway API L4 routes from the datapath: [docs/design/gateway-l4.md](docs/design/gateway-l4.md).
- Releases sign the images and the Helm chart with cosign keyless from the release workflow ([docs/security.md](docs/security.md#verifying-a-release)); Artifact Hub shows the chart as signed.
- einheit's logo, icon and favicons, generated from outlines: the hand-drawn wordmark and the f in IBM Plex Serif, in [einheitdev/site](https://github.com/einheitdev/site)'s `brand/`. The Helm chart's icon is the new icon.

### Changed

- Dashboard: `/nat` and `/conntrack` moved to `/traffic/nat` and `/traffic/connections` (the old paths redirect), and `/` is the Overview. The loaded-policy page (`/policy`), counters, zones and interfaces are unchanged in content, inside the new shell.
- `einheit-f-ui` takes `--state-dir` (its candidates, pending change and change log; `/var/lib/f/ui`), `--policy-state-dir` and `--fwl`. To change the policy it must be able to write the policy file and both directories; where it cannot, the policy pages are read-only and say so.
- Dashboard: logging in and out need a CSRF token (the login page carries it; a script that posts to `/login` must fetch the form first), and so will every later request that changes something. A login sent as `multipart/form-data` works; any other body is answered 415 instead of "wrong password". A path that does not exist no longer answers 404 to a caller who is not logged in.
- A policy with `drop_events` on an `endpoints` zone compiles to slightly different objects: its records are version 3 and carry the TCP flags. An `fd` from before this release refuses version 3 records (counted as `decode_errors`), so upgrade `fd` with the compiler; both ship in one package and one image.
- `fd`'s `zones` answer (opcode 9) has two more keys per zone, `stats` and `drop_events`; a zone that does not count says `{"enabled": false}`.
- The benchmark charts in einheit's paper-and-ink identity, IBM Plex, f in the red: each drawn light (`docs/img/<name>.png`) and dark (`<name>-dark.png`), and the README, the docs, the blog and einheit.dev show the one matching the reader's theme.
- The website in einheit's identity: a new home page, a page for the Kubernetes CNI (`/kubernetes/`) and one for the firewall (`/firewall/`), a navbar and footer of its own, and the docs, blog, benchmarks and install page restyled; light and dark follow the visitor's system setting. The fonts (IBM Plex) are served from the site itself, not from Google Fonts.
- einheit.dev is roomier (more space, lighter headlines, fewer boxes) and has moving illustrations of its own: slowly rotating fields of packets, and "How it reads" scenes that act out FWL from the guide with the deciding line lit, on the home, Kubernetes and firewall pages.
- `fd.service` and `f-confd.service` gain `CAP_CHOWN`, for the one call that gives their sockets to the control group, and `f-confd`'s sockets are created owner-only and then granted by `fd.yaml`'s `control_group`, as `fd`'s is (`--control-group` overrides); they were left at whatever the inherited umask made of them.
- The website moved to its own repository, [einheitdev/site](https://github.com/einheitdev/site), with `site/`, `brand/` and the scripts that build it (`ci/site_docs.py`, `ci/apt_repo.py`), and einheit.dev now documents the latest release instead of `master`. f no longer knows about the site: `docs/img/make_charts.py` reads its fonts from `docs/img/fonts/` and no longer writes the blog's copies of a chart, and the release workflow asks the site to rebuild when its `SITE_DISPATCH_TOKEN` secret is set.

### Fixed

- Dashboard: a policy change applied on a box whose reload takes seconds (a large policy) was recorded as "confirmed outside the dashboard" three seconds later while `fd` was still counting down, so the page offered no Confirm and, when `fd` then reverted, the policy file was not put back. A status `fd` was asked for before the apply and answered after it no longer ends a change: what counts is when it was asked.
- Dashboard: Confirm, Revert now, Apply and table writes are always sent to `fd`. Pressed in the seconds after `fd` had left the sampler's question unanswered (it answers one request at a time, and was busy loading a policy), they were refused at once with "fd is not answering".
- Dashboard: the zones, counters and policy tables stopped updating after their first live update (each update replaced the element the next one looked for).
- Dashboard: panels clipped to half a line on the System page, and in Firefox a caption for screen readers shown over the Overview.
- `kubectl f explain` from an address outside the cluster to a LoadBalancer address or an externalIP answered "there is no node to arrive at". It now takes the packet to arrive at the node asked (`--node`, else the one that answers) and follows it through that node's translation to the backend, as it did for a node port.
- The packaged dashboard could not reach `fd`: `einheit-f-ui.service` runs as `www-data` and the control socket was `0600` root, so on every box installed from the `.deb` it logged in and reported "daemon disconnected" and "datapath NOT armed" on a firewall that was filtering. The package now creates a system group `f-control` (no members), `fd` grants `/run/f/control.sock` to it when `fd.yaml` has no `control_group` key (`0660 root:f-control`), `f-confd` does the same for its sockets, and the dashboard's unit joins the group; still as `www-data`, still on loopback. An upgrade hands the running daemons' sockets to the group without restarting `fd`. `control_group: ""` keeps the socket owner-only, and a box with no such group (the container images, a build tree) is unchanged. Membership of the group is root on the firewall: [docs/security.md](docs/security.md#the-control-socket).
- A named `control_group` could not work under `fd.service`: root without `CAP_CHOWN` may not give a file to a group it is not in, so `fd` refused to start.
- The dashboard says why it cannot reach `fd`, once per change in its journal and in the status its pages are given (`daemon.reason`: `socket_missing`, `permission_denied`, `not_listening`, `no_answer`; `daemon.error` is the sentence). It used to say "fd is not answering" for all of them and log nothing.
- `control_group:` with no value in `fd.yaml` was read as a group named `null`.
- Docs that still said the dashboard has no login or cannot serve TLS (`docs/container.md`, `deploy/k8s/f.yaml`, `deploy/README.md`), and "HTTPS (443)" for a dashboard that speaks plain HTTP on loopback until it is given a certificate.
- `einheit-f` wrote its schema to one fixed file in the temporary directory and read it back at every start, so two starting at the same moment could leave one of them with an empty schema. It is parsed from memory.

Full notes: [docs/RELEASE_v0.16.0.md](docs/RELEASE_v0.16.0.md)

## [0.15.1] - 2026-12-06

### Added

- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1) and `GOVERNANCE.md`, and issue and pull request templates.
- The website, https://einheit.dev: the docs, install, benchmarks and changelog, built from this repository (`site/`), with a signed APT repository once its key is set.
- f 0.15.0 against upstream Cilium 1.20.5 on GKE, the 0.9.0 comparison repeated with the release as a stranger installs it: `docs/performance.md` § f 0.15.0 against upstream Cilium, raw results in `docs/perf-data/cni-gke-cilium-2026-12-05.json`. `tests/perf/cni_bench.py` no longer lets a pod whose tool install failed go ready.
- The Helm chart's Artifact Hub metadata: a README (its package page), the category, license, links pinned to the release's tag, the two CRDs with examples, the images for the security report, and the release's changes from this file; and `deploy/helm/artifacthub-repo.yml` for the repository ([releasing.md § Artifact Hub](docs/releasing.md#artifact-hub)).

### Changed

- The benchmark charts are drawn in the einheit colours, checked for colour-blind readers.

Full notes: [docs/RELEASE_v0.15.1.md](docs/RELEASE_v0.15.1.md)

## [0.15.0] - 2026-12-05

### Added

- `CHANGELOG.md`, and `ci/build.py tag-check` refuses a release without its dated section.
- `nodeport-acceleration: xdp` in `f-cni-config` (the chart, `kubectl f install --set`): an XDP object on each node's uplink sends a NodePort flow whose backend is on another node straight back out, ahead of the tc programs; off by default, and experimental until it has run on a NIC. In FWL it is `accelerate = xdp` on an `endpoints` zone.
- `kubectl f sysdump`: what f knows about a cluster in one `.tar.gz` (status, f's objects and logs, policies, events, nodes, Services, a summary of every pod); no Secret is read.
- `kubectl f status` prints the last error of an f container that crashed or is not ready, reports CiliumNetworkPolicies and CiliumClusterwideNetworkPolicies (which f never enforces), warns of a Helm-owned f CRD without `helm.sh/resource-policy: keep`, and shows the settings in one line.
- `kubectl f install` warns of Cilium policies and of CiliumNode objects left behind by Cilium.
- f-agent says at start when another CNI's datapath is left on the node (Cilium's devices, a CNI configuration that sorts before f's), naming the cleanup step.
- Every `f-cni-config` key is checked: the agent refuses to start on a bad value and names the key, `kubectl f install` refuses it before applying, `kubectl f status` names it in the live ConfigMap, and the chart fails on it.
- `kubectl f explain` takes a workload at either end (`deploy/NS/NAME`, `sts`, `ds`, `rs`, `job`, and `pod/NS/NAME`).
- The `log-level` setting, which also sets `fd`'s level (`F_LOG_LEVEL`).
- `f_agent_info` carries `version` and `git_sha`; process metrics for the agent, and `fd`'s as `f_fd_process_*`.
- Helm chart values for `imagePullSecrets`, image digests, `podAnnotations`, `podLabels`, `affinity`, `updateStrategy`, `serviceAccount.annotations`, `resources.init`, `extraEnv`, `extraArgs`, `extraVolumes` and `extraVolumeMounts`; `kubectl f install --image repo@sha256:...` sets the digest.
- A Grafana dashboard and a PrometheusRule with alerts and runbooks (`deploy/monitoring/`), and the chart's `monitoring.*` values for a PodMonitor, ServiceMonitor, PrometheusRule and dashboards, all off by default.
- `kubectl get firewallpolicies` shows VERSION and AGE, and the selectors with `-o wide`.
- Documentation: switching from Cilium with a measured runbook and `deploy/k8s/cilium-cleanup.yaml`, Cilium's policies mapped to f's, troubleshooting on Kubernetes, the security posture of every container, rolling back, compatibility and support, dashboards and alerts.

### Changed

- The agent taints its node `f.einheit.dev/agent-not-ready:NoSchedule` while it starts, when its configuration is refused and when `fd` has not answered for 15 s; its first full pass removes the taint.
- The chart and `kubectl f` write every `f-cni-config` key, `""` for the default, so a key set by a failed upgrade is overwritten by the next upgrade or a rollback instead of surviving Helm's three-way merge.
- The chart renders the privileged `wireguard` init container only with `encryption: wireguard`.
- `fd` and the agent use `FallbackToLogsOnError`: a crashed container's last log lines are its termination message.

### Fixed

- f-agent's Events were missing from `kubectl describe` (a refused FirewallPolicy showed `Events: <none>`): they now carry the object's uid.
- A node whose last bundle `fd` had quarantined after failed starts stayed refused after a Cilium cleanup until a file was removed by hand; the agent now stages the bundle afresh.
- `kubectl f uninstall` removes the `agent-not-ready` taint a crashlooping agent left on its node.
- `einheit-f` through a pipe or `docker exec` without a terminal said "terminal too narrow" and clipped values; it now prints tables whole.
- The 0.13.0 and 0.14.0 notes are corrected: Helm's `--wait` does not wait for every node of the DaemonSet, and a `helm rollback` to 0.13.0 takes the `keep` annotation off f's CRDs.

Full notes: [docs/RELEASE_v0.15.0.md](docs/RELEASE_v0.15.0.md)

## [0.14.0] - 2026-12-05

### Added

- A host firewall from the release `.deb` in ten minutes (`docs/host-firewall.md`); `docs/install.md`'s host path starts from the release package, and the release notes end with what each release file is.
- `fwl` syntax errors in the language's own words, naming the block to move, or the closest real field for a misspelt one.
- `fwl test --source rules.fw tests/` tests a policy file with `.pkt` cases that embed none; `fwl test` takes a single `.pkt` file and refuses an empty directory.
- `fwl --version` and `-V`.
- `einheit-f table forget <table> <address>...`, and `show table` lists a learned table's entries with their age and the time left.
- `kubectl f drops`: every node's recent policy drops, merged by time.
- `kubectl f bans` and `kubectl f unban ADDRESS|NS/POD`: what FirewallPolicies remembered on every node, and lifting a ban.
- Drops name who refused them: a FirewallPolicy with its rule and table, an isolating FQDNPolicy, or `init:` for a new pod its agent has not yet labelled.
- The chart's CRDs carry `helm.sh/resource-policy: keep`, so `helm uninstall` leaves them and every FirewallPolicy and FQDNPolicy in place.
- `kubectl f uninstall --keep-crds` labels the kept CRDs for Helm release `f` in `kube-system` to adopt.
- `kubectl f uninstall` says what it costs (Services stop without kube-proxy, the policies deleting the CRDs takes); every printed `helm upgrade` carries `--version`.

### Changed

- IPv6 neighbour discovery passes whatever isolates a pod and is no longer a policy drop; an isolated pod can send any ICMPv6 to `ff02::/16` and `fe80::/10`, which reaches only its own node.
- On an IPv4-only cluster, or with `ipv6: "0"`, `f-cni` turns IPv6 off on the pod's veth; pods created before the upgrade keep their link-local addresses until they are recreated.
- The reload reply's `version` is now the bundle directory and the format version is in a new `language` field; `set rule` labels its row `bundle`. Scripts that read `version` as the format version should read `language`.
- A reload of a policy that does not compile answers `policy_error` with the compiler's own line, where it said `fd_error` / `compile exit=1`.
- firstboot's default policy no longer admits udp 53 and udp 123 by source port and drops IPv6 explicitly; an existing box keeps its `/etc/f/rules.fw`.
- Drop output: direction `firewall` and `init:` lines in `f-agent drops` and `kubectl f drops`, and `f_policy_drops_total`'s `policy` label is the FirewallPolicy or `init`.
- libbpf's messages go through `fd`'s log at a level; the `Exclusivity flag on` message of every reload is a debug line.

### Fixed

- `fwl interpret` crashed with a `TypeError` on any rule with a condition.
- Every relative link on the release page was a 404 (0.13.0's); the release workflow makes them absolute at the tag and refuses notes with a link to a missing file.

Full notes: [docs/RELEASE_v0.14.0.md](docs/RELEASE_v0.14.0.md)

## [0.13.0] - 2026-12-04

### Added

- `kubectl f uninstall` removes what `kubectl f install` applied (`--keep-crds`, `--dry-run`); it refuses a Helm install and prints the `helm uninstall`.
- `kubectl f status --wait` returns once every node has put in force the policies the API holds.
- The agent names an API server it cannot reach, and why, in its log and in `kubectl f status`.
- Helm on a cluster without kube-proxy is documented, and the chart's notes print the `helm upgrade` that sets `config.api-host`.
- `kubectl f explain` marks verdicts that depend on learned state, says when an answer depends on DNS, and takes `--to HOSTNAME:PORT/PROTO`.
- Flow records name the FQDNPolicy that allowed a connection.
- `SECURITY.md`: how to report a vulnerability privately.
- `docs/releasing.md`, the release procedure, with every check a script in `tests/e2e`.

### Changed

- f is licensed under the MIT license: the repository, the `fwl` and `kubectl-f` packages, the `.deb` and the Helm chart. Releases before 0.13.0 carried no license.
- The agent container has a readiness probe and is Ready only after its first pass, so a rollout waits for each node and stops at the first node whose agent cannot work.
- Output scripts may read: `explain`'s lines without `-v` carry no identity numbers or table names, `kubectl f policy test` numbers a failing step from 1 and says `allow`/`drop`, and `kubectl f flows` exits 1 when a node records no flows.
- `kubectl f status` and `f-agent status` say what a problem means for the node, and every docs pointer in a hint or log line is a URL of the running release's page.

### Fixed

- An open Service connection was reset when the same pod connected straight to the backend from the same source port; the newer flow now leaves with another source port (61000-65535).

Full notes: [docs/RELEASE_v0.13.0.md](docs/RELEASE_v0.13.0.md)

## [0.12.0] - 2026-12-04

### Added

- Flow records, off by default (`flow-records`, `flow-sample`, `flow-otlp-endpoint`): each connection a pod's veth admits, with both ends, the Service and the policies; `kubectl f flows`, `f-agent flows`, OTLP/HTTP export and metrics.
- Direct server return for NodePorts, `nodeport-mode: dsr` (IPv4, native routing, no encryption); the default stays `snat`.
- `kubectl f` compares its version with the agents' and says which release a subcommand needs.
- `kubectl f status` counts FirewallPolicies in force and refused and FQDNPolicies per node, and reports settings the agents do not know; `kubectl get firewallpolicies` and `fqdnpolicies` show selectors, tests and age.
- `kubectl f install` says why it chose each setting and refuses to overwrite a Helm install (`--force` overrides).
- A quickstart on kind, a glossary, and `docs/kubernetes.md` split into the user guide and `docs/kubernetes-internals.md`.

### Changed

- A settings change rolls the agents: `kubectl f install --set` and `helm upgrade` restart them when `f-cni-config` changes.
- `explain` and `simulate` answer first in a one-line headline, then one line per hook; the packets and rule texts are `-v`.
- A FirewallPolicy pods block that begins by allowing established flows now judges new connections from pods on the same node too.
- The agent logs a WARNING for each setting in `f-cni-config` it does not know, where 0.11.0 ignored it.
- `einheit-f show conntrack` names entries `established`, `half-closed`, `closed` or `reset`.
- EKS with WireGuard no longer needs the nodes' source/destination check off.

### Fixed

- Half-closed connections were removed after 10 s of quiet; they now keep the idle timeout.

### Security

- NetworkPolicy bypass: with a FirewallPolicy whose uplink block reads `conntrack(pkt).state`, clients outside the cluster reached a pod through that node's uplink whatever its ingress NetworkPolicy said, and a FirewallPolicy never judged clients on its own node. A flow is now new at the hook that delivers it. Upgrade every node.

Full notes: [docs/RELEASE_v0.12.0.md](docs/RELEASE_v0.12.0.md)

## [0.11.0] - 2026-12-04

### Added

- f-agent translates the objects that changed rather than the whole cluster, on by default; metrics `f_agent_incremental_passes_total`, `f_agent_full_passes_total` and `f_agent_incremental_checks_total`, and `--verify-incremental N` and `--no-incremental`.
- `rate_limit(..., precision=exact|per_cpu)`.
- `.pkt` sequence steps take `cpu: <0..3>`.
- `fwl/fwl/tools/rl_cost.py` measures what each precision costs.

### Changed

- `rate_limit` budgets are exact by default, one for the machine instead of one per CPU, so a limit on traffic spread over CPUs fires sooner. Add `precision=per_cpu` to keep 0.10's behaviour; the shipped `storm_shield.fw` and `web_server_ddos.fw` now say it.
- `precision=per_cpu` updates each CPU's copy in place instead of taking the bucket's lock on every packet.

### Fixed

- The documented `ssh-guard` FirewallPolicy banned only some of the time, its rate limit counted per CPU.
- Two nodes sharing an address put two entries for it in the ipcache.

Full notes: [docs/RELEASE_v0.11.0.md](docs/RELEASE_v0.11.0.md)

## [0.10.0] - 2026-12-04

### Added

- `FirewallPolicy` (`f.einheit.dev/v1alpha1`): an FWL program for selected pods and the nodes' uplinks, with `.pkt` tests every node runs before it is enforced.
- `kubectl f policy test FILE...` runs those tests offline, for CI.
- `f-agent simulate` and `kubectl f simulate`: what a packet would meet with FirewallPolicies proposed or left out.
- FWL `endpoints wg { handoff = uplink }`.

### Changed

- With `encryption: wireguard`, the reply of a NodePort or LoadBalancer connection sent on to another node crosses through WireGuard; 0.9.0 sent it in the clear. Nodes publish `f.einheit.dev/wireguard-handoff: on`; remove it when downgrading below 0.10.0.
- An agent's pass costs linear time, not quadratic, and at rest the agent does nearly nothing.
- The manifest adds the FirewallPolicy CRD, RBAC to read FirewallPolicies, and RBAC to watch the `kube-system/f-identities` ConfigMap instead of reading it on a timer.

### Fixed

- Past 2,047 nodes every node's agent stopped taking changes, its node table full.
- `kubectl f connectivity test` failed on a freshly made cluster with "no schedulable, Ready node".
- `kubectl f simulate` ignored a refused FirewallPolicy's history.
- `f-agent explain` and `simulate` ran the uplink's hooks with no identity, so a FirewallPolicy's uplink block never applied in their answers.
- The documented host FirewallPolicy example left SSH over IPv6 open on dual-stack nodes.

Full notes: [docs/RELEASE_v0.10.0.md](docs/RELEASE_v0.10.0.md)

## [0.9.0] - 2026-12-03

### Added

- `kubectl f`, a kubectl plugin: `install --platform kind|gke|eks`, `status`, `connectivity test` and `explain`.
- A Helm chart, `oci://ghcr.io/einheitdev/charts/f`.
- `/status` beside `/metrics` on each agent, and `f-agent status`.
- `encryption: wireguard` between nodes.
- `FQDNPolicy` (`f.einheit.dev/v1alpha1`): egress to DNS names without a proxy; in FWL, `observe dns_responses into <table>`.
- Drop records name the deciding policy, and `f-agent explain` says what would happen to a described packet.

### Changed

- The manifest adds the FQDNPolicy CRD, its RBAC rule and a `wireguard` init container.

### Fixed

- Restarting or upgrading f cut connections through Services.
- Uninstall left routes, devices and the CNI configuration behind.
- `fwl compile -o <directory>` printed a Python traceback instead of an error.

Full notes: [docs/RELEASE_v0.9.0.md](docs/RELEASE_v0.9.0.md)

## [0.8.2] - 2026-12-02

### Added

- Amazon EKS: the `loopback` CNI plugin ships in the image, `pod-cidr-pool`, and `api-host` may be a name.
- `routing: tunnel` carries IPv6 on dual-stack clusters; IPv6-only clusters with `routing: native`; a pod reaches another node's NodePort through the tunnel.
- Stale policy is reported: `f_agent_policy_stale` and Events `NetworkPolicyStale` and `NetworkPolicyNotEnforced`.
- `services-max`, and `f_agent_services_unprogrammed` for a Service that does not fit.
- `metrics-address`.
- A LoadBalancer ingress with only a hostname is captured through its NodePort.
- A tc rule with ports reads a later fragment with its first fragment's ports.
- Images on Docker Hub: `kruskowski/f` and `kruskowski/f:X.Y.Z-compiler`.

### Changed

- NetworkPolicy is written into tables instead of compiled into each pod's program, so policy changes are table writes and the program's size does not grow with the policies.
- The agent replans only the Services that changed.

### Fixed

- A direct connection reusing a Service connection's 4-tuple timed out until the Service flow expired.
- IPv6 ipBlock policies on dual-stack clusters were not enforced.

Full notes: [docs/RELEASE_v0.8.2.md](docs/RELEASE_v0.8.2.md)

## [0.8.1] - 2026-12-02

### Added

- GKE Standard as a platform: `routes: "0"`, the `f.einheit.dev/agent-not-ready` node taint, and `proxy-healthz: "10256"`.
- IPv4 and IPv6 fragments are translated through Services and masquerade.
- FWL examples `tripwire.fw` and `trap_ban.fw`.

### Changed

- Pods take the MTU of the node's main interface instead of a fixed 1500.
- The manifest adds the `patch` permission on nodes.

### Fixed

- A node's own connection to an `externalTrafficPolicy: Local` NodePort was refused when that node had no backend.
- The FWL interpreter forgot what `remember` learned when the policy started with no table data.

Full notes: [docs/RELEASE_v0.8.1.md](docs/RELEASE_v0.8.1.md)

## [0.8.0] - 2026-12-01

### Added

- Dual-stack clusters: pods get an IPv6 address, NetworkPolicy and Services work on IPv6, and IPv6 masquerade (`masquerade6`).
- LoadBalancer Services and `externalIPs`, in both families.
- `internalTrafficPolicy: Local`.
- A Service with no endpoints refuses connections at once.
- Services and EndpointSlices labelled for another proxy are left alone.
- ICMP errors about translated traffic reach the pod, so path-MTU discovery works.
- Prometheus metrics on every node, port 9890 (`metrics-port`).
- `f-agent drops`, with `drop-events: "on"`.

### Changed

- `sessionAffinity: ClientIP` honours `timeoutSeconds`, Kubernetes' default 3 hours; in 0.7.0 a client stayed on one backend for good.
- Every node listens on port 9890 for metrics.
- LoadBalancer and external addresses are served only with `nodeports: "1"`.

### Fixed

- fd stopped accepting policy reloads on a dual-stack cluster once a policy gained address ranges of both families.

Full notes: [docs/RELEASE_v0.8.0.md](docs/RELEASE_v0.8.0.md)

## [0.7.0] - 2026-11-30

### Added

- Masquerade: pods reach the outside from the node's address, on by default (`masquerade: "0"` turns it off).
- `routing: tunnel` carries pod traffic between nodes over VXLAN.
- Identities are numbered once for the cluster, in the `kube-system/f-identities` ConfigMap.
- ClusterIP Services work from the node and from hostNetwork pods, so a cluster runs without kube-proxy.
- NodePort reaches backends on other nodes with `externalTrafficPolicy: Cluster`.

### Changed

- Identities are renumbered once on upgrade, as table writes.

### Removed

- Bundles are no longer read from `/usr/share/f/compiled`; a box whose only bundles are there refuses to start and logs the `mv` that fixes it.

Full notes: [docs/RELEASE_v0.7.0.md](docs/RELEASE_v0.7.0.md)

## [0.6.0] - 2026-11-30

### Added

- f as a Kubernetes CNI: `f-cni` and `f-agent`, installed with `deploy/k8s/f-cni.yaml`.
- NetworkPolicy for IPv4 L3/L4.
- Services without kube-proxy: ClusterIP, `sessionAffinity: ClientIP`, hairpin, and NodePort to the node's own backends.
- Anti-spoofing per pod, on by default.
- No outage on a clean `fd` restart in CNI mode (`on_stop: keep`).
- Runtime-writable tables: `table add|del|replace|batch` on a table declared `writable = true`.
- Identities: `value = ident` tables read with `ident(addr, table)`.
- Exact-match tables keyed by identity, port or address.
- Endpoints zones and `@tc_ingress` / `@tc_egress` programs, attached with `endpoint attach`.
- `redirect to <endpoints zone>`.

### Changed

- `ident` is a reserved word.

### Deprecated

- Reading compiled bundles from `/usr/share/f/compiled`: 0.6.0 is the last release that does.

Full notes: [docs/RELEASE_v0.6.0.md](docs/RELEASE_v0.6.0.md)

## [0.5.0] - 2026-11-29

### Added

- The first release that installs as a package: a `.deb`, a tarball, the `fwl` wheel, and multi-arch runtime and compiler images.
- The web UI needs a login, and there is no default account.
- External addressing for hosts that own their network, and cloud-init provisioning.
- `fctl health` for container probes.

### Changed

- `fd` never evicts another XDP program.

This release has no notes file; this section is taken from the `v0.5.0` tag's message.

## 0.3 - 2026-06-28

A release of the FWL language, before f carried a version number; it was never tagged.

### Added

- `log(sample=N)` logs every N-th matching packet.
- `count(name)` reads a counter in a condition.
- Conntrack garbage collection honours `conntrack_timeout_s`, every `gc_interval_s`.
- `.pkt` tests assert `expected.counter_changes` and `expected.log_events`.

Full notes: [docs/RELEASE_v0.3.md](docs/RELEASE_v0.3.md)

## 0.2 - 2026-05-01

A release of the FWL language, before f carried a version number; it was never tagged.

### Added

- IPv6 fields (`pkt.src_ip6`, `pkt.dst_ip6`), literals, CIDR blocks and the `icmp6` protocol.
- `geoip()`, matching addresses by country.
- Tier 2 programmable functions: `def firewall(pkt):` with `if`/`elif`/`else`, typed locals and action statements.

### Fixed

- An IPv6 frame at a program without IPv6 rules could match an IPv4 comparison against a zero address in BPF.

Full notes: [docs/RELEASE_v0.2.md](docs/RELEASE_v0.2.md)

[unreleased]: https://github.com/einheitdev/f/compare/v0.18.1...HEAD
[0.18.1]: https://github.com/einheitdev/f/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/einheitdev/f/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/einheitdev/f/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/einheitdev/f/compare/v0.15.1...v0.16.0
[0.15.1]: https://github.com/einheitdev/f/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/einheitdev/f/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/einheitdev/f/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/einheitdev/f/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/einheitdev/f/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/einheitdev/f/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/einheitdev/f/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/einheitdev/f/compare/v0.8.2...v0.9.0
[0.8.2]: https://github.com/einheitdev/f/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/einheitdev/f/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/einheitdev/f/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/einheitdev/f/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/einheitdev/f/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/einheitdev/f/releases/tag/v0.5.0
