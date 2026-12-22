# f 0.18.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fwd`, run as `fd.service`) that loads it, a CLI (`einheit-f`), a web console, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.18.0 filters by name.** A rule can read the name a connection asks for, in TLS, in plain HTTP and in HTTP/3, and drop it, allow it or hand it to a proxy of yours. That works on a gateway and in Kubernetes, where f now also serves the Gateway API's `TLSRoute`. All of it is off until you turn it on. The release also fixes faults that 0.17.0 has with nothing turned on: connections through the masquerade that failed to open or were reset, a gateway whose uplink's driver dropped everything forwarded to it, and Services that cut open connections when a backend left. Read [Upgrading](#upgrading-from-0170) before you upgrade: most datapath fixes on a box take effect only once its policy is compiled again.

## Filtering by name

```fwl
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
allow if conntrack(pkt).state in [established, related] and not l7
masquerade
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

- **The name decides the connection** ([howto/filter-by-name.md](howto/filter-by-name.md), [the FWL guide](fwl/11-layer7.md)). `tls.sni` is the server name in a TLS ClientHello, `http.host` the `Host` of a plain HTTP connection's first request; both take `==`, `ends_with` and `in <table>`. The datapath holds the connection's first bytes, the new program f-l7 reads them and decides once, and an allowed connection is forwarded by the datapath from then on. f does not decrypt, does not terminate the connection and does not take part in its handshake.
- **HTTP/3 as well.** A rule on `tls.*` that names no protocol also decides QUIC on UDP, versions 1 and 2. A denied TCP connection is reset; QUIC has no reset a box could send, so its client waits out its own timeout or falls back to TCP.
- **Lists of names** are tables: `einheit-f table add blocked_names '*.tiktok.com=1'` decides the next connection, with no policy change.
- **From the CLI and the console**: `einheit-f set l7 on`, `set rule lan drop tls.sni ends_with .tiktok.com`, `show l7`, `show l7 flows`, and Policy, Names in the console. `show drops` says which name was refused by which rule, and `show verdict --from ... --to ... --sni ...` says what would happen before anyone tries.
- **Names are kept for denied connections only**, unless a zone says `l7_names = all`.
- **While f-l7 is gone, the ports such rules name fail closed**: new connections to them are reset. `l7_unavailable = bypass` on a zone lets them through unread instead.
- **f-l7 holds no privilege**: no capability, its own user, a read-only file system and a seccomp filter of its own. `fwd` opens everything it works with ([security.md](security.md#filtering-by-name-f-l7-on-an-appliance)).

**What each client resolved.** The box can also decide by what each client's DNS lookups answered, its own resolver's answers included (`observe dns_responses` in an `@xdp` block, `box_resolver = true` on the table). That is the fallback for connections that hide their name with Encrypted Client Hello: [howto/filter-by-name-with-ech.md](howto/filter-by-name-with-ech.md).

## Your own proxy: `proxy to`

What a name cannot decide (paths, methods, content) is a proxy's work. `proxy to` hands it the connections and keeps the rest out of its way ([howto/hand-connections-to-your-proxy.md](howto/hand-connections-to-your-proxy.md)):

```fwl
zone lan = [lan0]
zone wan = [wan0]
upstream inspect { address = 10.0.2.5 port = 8444 }

@xdp(lan)
allow if conntrack(pkt).state in [established, related] and not l7
masquerade
proxy to inspect if pkt.proto == tcp and pkt.dst_port == 443
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

- **With a PROXY protocol v2 header** (the default), which HAProxy, Envoy and Squid read: the client's address, the destination it asked for and the name.
- **With `mode = transparent`** for a proxy that reads no header: it is connected to from the client's own address and port. It must run on the box itself or on a segment of its own behind the box.
- Below a `masquerade`, for IPv4 and IPv6, by port, address or name, and from the CLI and the console.

## Kubernetes

Turn it on with `kubectl f install --l7`, or `l7.enabled: true` in the chart; f-l7 then runs as a third container of every f pod, unprivileged. On a node without it nothing by name is enforced, and the agent, `kubectl f status` and the metrics say so.

- **FQDNPolicy `tls`** ([kubernetes.md § Names in TLS](kubernetes.md#names-in-tls)): with `requireSNIMatch: true` a pod admitted to `api.stripe.com` no longer reaches everything else on the same CDN address. `sniSuffices: true` admits by the name alone.
- **FirewallPolicy by name** ([Dropping by name](kubernetes.md#dropping-by-name-tls-sni-and-http-host)): `drop if pkt.dst_port == 443 and tls.sni in blocked` for the pods it selects, with the names in `spec.tables` and `.pkt` tests that state names.
- **The node's own connections** ([hostNetwork pods and the node's processes](kubernetes.md#the-nodes-own-connections-hostnetwork-pods-and-the-nodes-processes)): the same rule in `@tc_egress(uplink)` decides what the node itself opens.
- **`proxy to` for pods** ([Handing connections to a proxy](kubernetes.md#handing-connections-to-a-proxy)): the selected pods' connections, by port, destination or name, go to your proxy's Service with the pod's address in the PROXY v2 header, after NetworkPolicy and FQDNPolicy admitted them. Pods need no proxy settings.
- **Gateway API `TLSRoute` passthrough** ([Gateway API](kubernetes.md#gateway-api-tls-passthrough)): a Gateway of a GatewayClass naming `f.einheit.dev/gateway` gets a load balancer address and sends each connection by its server name to the Services your `TLSRoute`s name, its TLS untouched.

## Fixed

These are faults of 0.17.0, whether or not you use anything above.

- **Kubernetes: connections out of the cluster that failed to open now and then.** The node's masquerade held a finished connection's port for a day and tried only 8 ports for a new one. A pod opening TLS connections to one server as fast as it can lost 6 of 2,074; it now loses none of 12,921.
- **Gateway: a connection reset because another client's ended.** When two LAN clients used the same source port to one server, the second lost its translation as soon as the first was gone. All 16 of 16 such connections were reset, none now.
- **A gateway that forwarded nothing to a Realtek r8169 uplink.** The kernel drops a frame redirected from native XDP to a driver without `ndo_xdp_xmit`. `fd` now runs generic XDP on the ports that forward to such a driver, and `show zones` says which and why.
- **A provisioned gateway's LAN could not open HTTPS or SSH connections to the outside.** The policy firstboot wrote handed them to the kernel untranslated. firstboot now writes the box's management rules with `pkt.to_box`, a new FWL field that is true for a packet to any of the box's own addresses (fwd keeps them, so it is right for a LAN addressed by DHCP too), and the upgrade rewrites the two lines on a box you already have, where nobody changed them ([Upgrading](#the-firewall-and-the-appliance)). The compiler now warns of any `allow` above a `masquerade` that names no destination. A LAN whose own address comes from a DHCP server on it now gets that address: firstboot gives such a zone the DHCP client's rule the uplink has, where its server's answer used to be masqueraded out of the uplink.
- **Services keep open connections.** A backend that is scaled away or stops being ready keeps the TCP connections it has until they end, as under kube-proxy. They used to be reset, or hung when it was the last backend.
- **Tagged packets, IPv4 options and IPv6 extension headers** are read through by every policy and by the NAT. A doubly tagged frame used to pass a `default drop`.
- **IPv6 through `redirect to <zone>` is routed**, with the next hop's MACs and a lower hop limit, where it was bridged.
- **`systemctl restart fd` and an update on a port in generic XDP mode** no longer leave the old program behind and refuse the port.
- **On Linux 6.6**, a dual-stack node with Services enforces its NetworkPolicies, and XDP NodePort acceleration loads; the verifier refused both.
- **A port forward used from its own segment by the public address** works, with `set forward ... hairpin`.

The browser terminal's `edit` opens a real editor in a sandbox, and the editor is now the box's setting (`set editor`). [CHANGELOG.md](../CHANGELOG.md) has every change.

## Upgrading from 0.17.0

### Before you upgrade

- **`proxy` and `upstream` are reserved words.** A policy or FirewallPolicy that uses either as the name of a zone, table, counter or `def` no longer compiles. Rename it first. On a box the compiled policy keeps running across the upgrade, and the next `reload` or `commit` is refused with the line. For Kubernetes, run `kubectl f policy test FILE...` of this release over your FirewallPolicies.
- **Rules by port now also decide tagged packets, packets with IPv4 options and IPv6 packets with extension headers**, as the packet behind them. Review rules that should not apply to such traffic.
- **Nothing in a 0.17.0 policy trips the new checks for rules by name**, because 0.17.0 has no such rules. They matter with your first one: an established shortcut above it must say `and not l7`, or the policy is refused with the line to change (the CLI's `set rule` and the console's form add it for you), and a rule on `tls.*` that names no protocol holds UDP to its ports as well as TCP.

### The firewall and the appliance

- **With the updater**: `einheit-f update check`, `apply`, `confirm`, or Settings, Updates. The update is installed by 0.17.0's updater, which does not wait for dpkg's lock: if it fails at once because apt-daily or unattended-upgrades is running, it puts 0.17.0 back, and you run it again.
- **With apt**: `sudo apt install ./f-*_0.18.0-1_amd64.deb`, then **`sudo systemctl restart fd`**. The packages do not restart a 0.17.0 `fwd` by themselves, because that takes the firewall off the ports for a moment; until you do, the box runs the old daemon, and `einheit-f set l7 on` needs the new one.
- **On a gateway that firstboot provisioned, the upgrade rewrites two rules in the LAN's block.** `allow if pkt.proto == tcp and pkt.dst_port == 443`, and the same for 22, take every connection of the LAN to those ports, not only those to the box: without the change the LAN has no HTTPS to the outside, and a rule by name on 443 holds nothing. Where they are exactly as 0.17.0's firstboot wrote them, above the LAN's `masquerade`, they become `allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 443` (and 22); `pkt.to_box` is any address the box has, so SSH and the console on the box keep working. With apt this happens at `systemctl restart fd` (or the next boot), with the updater once you confirm the update. The file as it was is kept beside it (`/etc/f/rules.fw.before-0.18`, or `zones/lan.fw.before-0.18` in a policy directory), and each changed line is in the journal (`journalctl -u fd`; after an update, `journalctl -u f-update`). The rewritten policy runs from the next reload, `einheit-f reload firewall` below (after a confirmed update, fwd's watcher has already reloaded it). A line you changed is left as it is, and nothing is said of it at the upgrade: `einheit-f check`, the console's change view and `fwd`'s journal on a reload warn of it, as of any `allow` above a `masquerade` that names no destination; write the rules yourself ([howto](howto/filter-by-name.md#a-gateway-provisioned-before-018)). A policy that would not compile as rewritten is left as it is, and the journal says why.
- **Compile the policy again**: `einheit-f reload firewall`. It takes effect at once, with no confirm window. A restart loads the bundle 0.17.0 compiled, and in it are the old NAT, the old IPv6 forwarding and the old parsing. Tracked connections, translations, learned tables and leases are kept.
- **Kernel**: filtering by name and `proxy to` need Linux 6.6 or later. Debian 13's 6.12 is fine.
- **Off by default**: `l7:` in `fd.yaml`. An existing `fd.yaml` is not changed; without the block it is off. f-l7 comes with `f-firewall-core`, which adds the system group `f-l7`, and `fd.service` now starts `f-l7.service` beside it: an unprivileged process that waits until filtering by name is on (`systemctl mask f-l7` keeps it off). `fd.service` gains `CAP_NET_RAW`, which `fwd` uses for f-l7's sockets only when it is on.
- **`$EDITOR` and `$VISUAL` choose nothing any more**, and `nano` is no longer a recommended package: `einheit-f set editor nano`.
- **Walked on KVM guests** of the official Debian 13 cloud image, with a second guest on the box's LAN as the laptop. Three were gateways provisioned by 0.17.0's firstboot from its released packages, with a DHCP server on the LAN: a lease from the box, a long-lived TCP connection out through the masquerade, a port the policy drops, and no HTTPS from the laptop to the outside before the upgrade. **With the updater**, from a local repository signed with a test key: 0.18.0 installed and rolled back, then installed and confirmed; the firewall was off the LAN port for 0.5 to 0.6 s at each install and 0.1 s at the rollback and the box never forwarded unfiltered, the same policy came back on both ports, the policy stayed as it was while the update waited to be confirmed, `/etc/f` was exactly as before after the rollback, and the laptop's connection stayed the same one (its longest pause 0.73 s). At the confirm the two rules were rewritten as above, the file kept as `rules.fw.before-0.18`, each line in `journalctl -u f-update`, and `fwd` compiled the policy by itself: the laptop opened `https://deb.debian.org` with no reload by hand. Its lease, the dropped port and the console survived, and the packages carry the repository's own key (80 checks). **With apt**: the packages did not restart `fwd`, as above; `systemctl restart fd` took the firewall off the port for 0.6 s and rewrote the two rules, each in `journalctl -u fd`, HTTPS came with `einheit-f reload firewall`, and apt took the box back to 0.17.0 with `--allow-downgrades` after `/etc/f` from before was put back (66 checks). On both, SSH and the console from the laptop to the box, and `einheit-f set l7 on`, `set rule lan drop tls.sni ends_with .debian.org` refused `deb.debian.org` from the laptop and let another name through, and `show drops` named it. A box whose two rules the user had changed kept its file byte for byte, and `einheit-f check` and the reload's journal named both lines (21 checks). A box installed fresh with 0.18.0 did the same as the upgraded ones, after a restart of `fwd` and after a reboot (29 checks), and so did one whose LAN address came from a DHCP server on the LAN, where the console followed a new address from the server within 10 s (22 checks). And 0.18.0's own updater, against the same kind of repository: an update installed from the console and confirmed (0.4 s off the port), one whose `fwd` does not start, rolled back by the health check (12.1 s off the port, never forwarding unfiltered), and one nobody confirmed, rolled back at its deadline with `/etc/f` exactly as before (51 checks).

### Kubernetes

- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade --version 0.18.0` with your values file, or this release's `deploy/k8s/f-cni.yaml`. No setting changes its meaning, and Layer 7 stays off. Every node's agent compiles the node's policy again by itself, so there is no second step.
- **The agent's ClusterRole grew**, with Layer 7 off too: reading `gatewayclasses`, `gateways`, `tlsroutes` and `referencegrants` and writing the first three's status, creating, patching and deleting Services, and creating, updating and deleting EndpointSlices. It uses these only for Gateways of a class that names f. If you review or generate f's RBAC yourself, update it.
- **The CRDs gain fields**: `spec.tls` on FQDNPolicy, `spec.upstreams` on FirewallPolicy. They come with the chart, the manifest and `kubectl f install`.
- **Before you turn Layer 7 off again**, take `tls` out of FQDNPolicies and the rules by name out of FirewallPolicies ([kubernetes.md](kubernetes.md#names-in-tls)).
- **Before rolling back to 0.17.0**, remove both as well: 0.17.0 refuses a FirewallPolicy with rules by name, and does not know an FQDNPolicy's `tls`, so the policy admits by address alone.
- **Verified on kind**, applying this release's manifest with release-built images over 0.17.0 as released, natively routed (roll 29.7 s) and on a dual-stack WireGuard cluster (29.6 s): streams through a ClusterIP, to a pod's address and through a NodePort from outside the cluster, in both families, ran through the roll with no connection lost and no pause over 0.11 s, and every new connection from the roll on was answered (1,796 and 1,794).

## Known limits

- **Encrypted Client Hello hides the name.** For sites that publish an ECH key, which includes most sites on Cloudflare, f sees the provider's name (`cloudflare-ech.com`) and cannot tell its sites apart. The fallback by DNS answers has limits of its own ([what it cannot do](howto/filter-by-name-with-ech.md#what-it-cannot-do)).
- **One name per connection.** A browser may reuse an HTTP/2 or HTTP/3 connection for another site that shares the certificate and address, and a plain HTTP connection may carry later requests for other hosts. f decides by the name the connection opened with.
- **`proxy to` and Gateway connections pass through f-l7 in user space**, every byte of them, and not at the datapath's speed. That includes, for a `proxy to` by name, the connections on that port that the proxy does not take. A restart of f-l7, or of the f pod, resets the ones it holds. A connection that is only allowed or denied by name is not affected: after the decision it is forwarded by the datapath.
- **In a cluster the connection goes on from the node's address**: to the proxy, to a Gateway's backend, and onward for what a `proxy to` by name does not hand over. A Gateway's backend does not learn the client's address.
- **Fail closed is per port, not per rule.** While f-l7 is gone, new connections to the ports the rules name fail for every client in the zone, in a cluster for every pod on the node, and with a rule in `@tc_egress(uplink)` for the node itself, the API server's port included if the rule names it.
- **`TLSRoute` only, and passthrough only.** f terminates no TLS and serves no HTTP: `HTTPRoute`, HTTP and HTTPS listeners and `mode: Terminate` are refused in the Gateway's status. The Gateway API's own conformance tests for `TLSRoute` (v1.7.0): 9 passed, 1 failed, 5 skipped. The failure, `TLSRouteInvalidNoMatchingListener`, waits for a Gateway with only HTTP and HTTPS listeners to be accepted, which f refuses because it serves no HTTP; the five skipped need `mode: Terminate`. No conformance report is claimed.
- **`mode = transparent` is not for clusters**, and not for a proxy on the clients' own segment.
- **A node's masquerade sustains about 60 new connections a second to one server address and port**; past that new ones are refused and `fd` logs it.
- **The console's sessions are held in memory**: an update signs everybody out. **A pod's `hostPort` is not served**, and LoadBalancer addresses are **layer 2 only**, as before.

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy, using images built exactly as this release's:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |
| dual-stack, `nodeport-mode: dsr` | 46/0 | 47/0 | 22/0 |

Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent also compared each of its incremental passes with a full translation: 4,576 comparisons, every one equal. All 36 jobs of the release check passed, all but one on their first run (the upgrade from 0.17.0, whose 0.17.0 cluster did not become ready once while other tests ran on the machine, passed run again alone), among them filtering by name on kind natively, through the tunnel and with WireGuard (19 checks each), `proxy to` with HAProxy (14 each), `TLSRoute` passthrough (8 each), the Helm chart's installs, the upgrade from 0.17.0, f's own LoadBalancer addresses (failover in 0.75 s when the announcer's pod was deleted and 3.00 s when its node was killed), the ingress controllers (9 of 15,000 requests failed during the controller's rolling restart, none of 20,000 during f's) and the quickstart as written ([conformance.md](conformance.md#results) has each job). GKE and EKS were not run again: their last runs are [0.15.0's](conformance.md#0150-as-released).

The packages were checked on KVM guests of the official Debian 13 cloud image: the upgrade from 0.17.0 by the updater and by apt, a fresh install, and 0.18.0's own updater, above.

## Install

- **Debian 13:** download the six `.deb`s and `SHA256SUMS`, check them and `sudo apt install ./f-*_0.18.0-1_amd64.deb` for all of f, or `./f-firewall-core_0.18.0-1_amd64.deb` alone for the firewall; then [host-firewall.md](host-firewall.md) or [install.md](install.md).
- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.0 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md) and [kubernetes.md](kubernetes.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.18.0#subdirectory=kubectl-f"`.
- **Images:** `ghcr.io/einheitdev/f:0.18.0` and `ghcr.io/einheitdev/f-compiler:0.18.0`, or `kruskowski/f:0.18.0` and `kruskowski/f:0.18.0-compiler` on Docker Hub, for amd64 and arm64, signed ([security.md § Verifying a release](security.md#verifying-a-release)).

## The files

| file | what it is |
|---|---|
| `f-firewall_0.18.0-1_amd64.deb` | all of f for Debian 13, the package that depends on the five below: `sudo apt install ./f-*_0.18.0-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
| `f-firewall-core_0.18.0-1_amd64.deb` | the firewall alone: `fwd`, `f-l7`, `fctl`, `fwl` ([install.md § Which packages](install.md#which-packages)) |
| `f-cli_0.18.0-1_amd64.deb` | `einheit-f`, `f-confd` and the system services they configure |
| `f-console_0.18.0-1_amd64.deb` | the web console and its terminal (needs `f-cli`) |
| `f-appliance_0.18.0-1_amd64.deb` | firstboot, updates, backups and the configuration's history (needs `f-console`) |
| `f-kubernetes_0.18.0-1_amd64.deb` | `f-cni`, `f-agent` and `kubectl-f`, for f's CNI on a node from Debian rather than from the chart |
| `f-firewall-0.18.0-Linux.tar.gz` | the same files as the `.deb`s, as a tree, without their dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
| `f-firewall-core-0.18.0.tar.gz` | the core's own source: builds with Debian's libraries and fetches nothing ([packaging/debian-core](../packaging/debian-core)) |
| `fwl-0.18.0-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
| `f-0.18.0.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version 0.18.0` |
| `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
