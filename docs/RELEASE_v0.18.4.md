# f 0.18.4

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fwd`, run as `fd.service`) that loads it, a CLI (`einheit-f`), a web console, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.18.4 is a security release.** It closes two ways through a stopped `fwd`. When `fwd` stopped cleanly with `on_stop: keep`, a new connection that the policy hands to a proxy went straight to its destination, around the proxy, for as long as `fwd` was away. And when `fwd` stopped with `on_stop: detach`, the default on a box, IPv6 went on being forwarded with nothing filtering it, for as long as `fwd` was stopped. 0.18.4 is 0.18.3 with these two fixes and their tests, and everything in [0.18.3's notes](RELEASE_v0.18.3.md) and [0.18.0's](RELEASE_v0.18.0.md) holds for it.

## What is fixed

### `proxy to` around the proxy, with `on_stop: keep`

`proxy to` hands a connection to a proxy: the datapath marks each segment of a terminated connection, a policy route that `fwd` puts in (`ip rule fwmark <mark> lookup 247`, with `local 0.0.0.0/0` and `local ::/0` in table 247) makes the marked segment the box's own, and `fwd`'s `sk_lookup` program gives it to f-l7's listener ([FWL_V04_SPEC.md § Handing a connection to a proxy](FWL_V04_SPEC.md#handing-a-connection-to-a-proxy-proxy-to)).

With `on_stop: keep` a clean stop of `fwd` (`SIGTERM`: `systemctl restart fd`, an update by the updater, a Kubernetes DaemonSet update or a restart of the `fd` container) leaves the datapath attached, so that the box goes on filtering while `fwd` is away. It went on marking terminated connections, but `fwd` took the policy routes out as it exited. A marked segment was then forwarded to its destination as any other, so a new connection that the policy says must go through the proxy reached its server straight, uninspected by the proxy, until the next `fwd` put the routes back. A connection f-l7 was relaying could have its client's segments forwarded past f-l7 to the server as well, which reset it.

`fwd` now leaves the policy routes in place at a stop with `on_stop: keep`, as a `SIGKILL` always left them, and the next `fwd` finds them there. While `fwd` is away a new connection to a proxied port finds no listener, since the `sk_lookup` program goes with `fwd`: an IPv6 one is refused, and an IPv4 one's SYN is lost and sent again by its client, so it waits for the next `fwd`. Connections f-l7 relays go on. A stop with `on_stop: detach`, and a stop for an uninstall, take the routes out with the rest of the datapath, as before.

### IPv6 forwarded unfiltered, with `on_stop: detach`

A box fails closed: `fwd` raises `net.ipv4.ip_forward` only while a bundle is in the packet path, and lowers it as it stops with `on_stop: detach`, before it detaches its programs ([FWL_V04_SPEC.md § 6.3](FWL_V04_SPEC.md#63-redirect-action)). IPv6's switch, `net.ipv6.conf.all.forwarding`, which `f-sysconf` sets to 1 where a zone's `ipv6` stance asks for IPv6, was left on. So from the stop until the next `fwd` was armed the kernel forwarded IPv6 between zones with no program in the packet path: a new connection the policy drops, from the WAN to a host on the LAN, connected; so did one to a port `proxy to` hands to a proxy, straight to its destination.

`fwd` now lowers `all.forwarding` wherever it lowers `ip_forward` (as it starts, when a bundle leaves nothing in the packet path, as it stops), keeps what it was in `/run/f/ipv6-forwarding` first, and puts it back once a bundle is attached again. Writing `all` makes the kernel copy it into `default` and into every port's own `forwarding`, which decides whether a port acts as a router or as a host (whether it takes an RA where `accept_ra` is 1, sends router solicitations, says IsRouter in its neighbour advertisements); so `fwd` writes `default` and each port's own value back right after, and a stop and a start change no port's behaviour: a WAN does not start taking the provider's RA because `fwd` stopped. A value something else set while `fwd` was away is left as it is. `fctl status` shows `all` and the value kept under `route.ipv6_forwarding`. `on_stop: keep` is unchanged: the programs stay attached and filtering, and both switches stay as they are. A kill is unchanged too: the programs stay attached and go on filtering both families, `fd.service`'s `ExecStopPost` lowers `ip_forward` alone, and the next start lowers IPv6's switch before it loads anything and gives it back once armed. Not changed: at boot `systemd-sysctl` applies `/etc/sysctl.d/10-f-ipv6.conf` before `fwd` starts, so IPv6 forwarding is on from then until `fwd`'s start lowers it (IPv4's floor in `10-f-forwarding.conf` is 0, IPv6's is the configuration's value).

## Who is affected

### `proxy to` around the proxy

Every box and every Kubernetes node on 0.18.0 to 0.18.3 where a policy uses `proxy to` and `fwd` runs with `on_stop: keep`:

- **Kubernetes**: the Helm chart and `deploy/k8s/f-cni.yaml` set `on_stop: keep`, so every node with a FirewallPolicy's `proxy to` and Layer 7 on. The window is each clean stop of the `fd` container while the f-l7 container keeps running (a restart of the `fd` container alone), and, at a DaemonSet update or a `kubectl rollout restart`, from the old `fd`'s exit until f-l7's heartbeat is a second old (the datapath then drops a new connection's SYN in a zone that fails closed). The second case was not measured on a cluster.
- **A box** only where `fd.yaml` was changed to `on_stop: keep`; the template and `fwd`'s default are `detach`. Then every `systemctl restart fd`, and every update by the updater, which restarts `fd` that way. `apt install` of a new release does not restart `fwd` (it restarts f-l7, which does not open the way), so with apt the way opens at the next restart.

A crash or a kill of `fwd` was never affected: the routes stayed, and a new connection was refused or waited.

Measured with the gateway suite's `proxyrestart` (below), HAProxy as the proxy, a client opening TLS connections to a proxied name as fast as they are answered, both families, `fwd` stopped by `SIGTERM` and started 3 s later (away for 3.7 to 3.9 s): on Linux 6.12, 0.18.0 let 305 connections reach the server straight (152 IPv4, 153 IPv6), 0.18.2 305 (152, 153), 0.18.3 306 (153, 153) and again 305; 0.18.1 was not measured and has the same code. 0.18.4: none, in each of four runs. Killed by `SIGKILL` and started 1 s later, none on any release.

### IPv6 unfiltered while `fwd` is stopped

Every box on 0.18.0 to 0.18.3 whose `fwd` stops with `on_stop: detach` (the template's and `fwd`'s default) and that forwards IPv6 (a zone with an `ipv6` stance other than `off`; with every zone `off`, `f-sysconf` keeps `all.forwarding` at 0 and nothing is forwarded), for as long as `fwd` is stopped: `systemctl stop fd`, the first step of the recovery procedure; `systemctl restart fd` and an update by the updater, for the seconds `fwd` is away; a `fwd` that refuses its bundle at a start that follows such a stop. A Kubernetes node with the chart's or the manifest's `on_stop: keep` is not affected; one changed to `detach` is, wherever its own IPv6 forwarding is on.

Measured with the gateway suite's `detach6` (below) on Linux 6.12: with 0.18.3's `fwd` and with 0.18.4's before this fix, a new IPv6 connection from the server on the WAN side to a listener on the LAN, which the policy drops and which was refused while `fwd` ran, connected once `fwd` had stopped; the IPv4 one did not. In `proxyrestart`'s detach round, 0.18.0 to 0.18.3 let 90 to 96 IPv6 connections a round reach the server around HAProxy. With the fix for `proxy to` alone the round's load opened no connection while `fwd` was away (its connection in flight was not answered until the next `fwd`), so it counted none, and a new IPv6 connection made by hand to the proxied port while `fwd` was away still connected straight to the server. 0.18.4: refused in `detach6`, none around HAProxy, and the connection made by hand connects to nothing, in either family.

## Upgrading from 0.18.3

No policy, value or setting changes, and no manual step. The fix is all in `fwd`; f-l7, `fwl` and the bundle are as in 0.18.3, so the policy is not compiled again.

The fix is in the `fwd` that stops, so **the restart that puts 0.18.4 in place is still 0.18.3's stop**: on a node or box with `on_stop: keep` and `proxy to`, new connections to a proxied port can go around the proxy once more while the old `fwd` is away during the upgrade. Every stop after it is 0.18.4's. The same holds for IPv6 with `on_stop: detach`: the stop that installs 0.18.4 is 0.18.3's, so IPv6 is forwarded unfiltered while the old `fwd` is away (measured: 0.18.3's `fwd` stopped by `SIGTERM` under `detach` let the dropped IPv6 connection through). The new `fwd` finds `all.forwarding` at 1 when it starts, keeps it, lowers it and gives it back once armed. With apt, where `fwd` is restarted by hand after the install, the window is that restart's few seconds; with the updater, the update's restart.

### The firewall and the appliance

- **With the updater**: `einheit-f update check`, `apply`, `confirm`, or Settings, Updates.
- **With apt**: `sudo apt install ./f-*_0.18.4-1_amd64.deb`, then `sudo systemctl restart fd`, or a reboot. The packages restart f-l7 but not `fwd`, and until `fwd` is restarted the old one runs.

### Kubernetes

- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade --version 0.18.4` with your values file, or this release's `deploy/k8s/f-cni.yaml`. The only change to the objects is the images' tags.

### Compatibility

- 0.18.3's and 0.18.4's `fwd`, `f-l7` and bundles run together in any mix. What decides is the `fwd` that stops: 0.18.4's with 0.18.3's f-l7 sent none around the proxy, and 0.18.3's with 0.18.4's f-l7 did (298, 315 and 312 in three runs), since f-l7 has no part in it.
- `fwd` writes `/run/f/ipv6-forwarding` as it lowers IPv6 forwarding and removes it as it gives it back. `fctl status` has a new `route.ipv6_forwarding` object (`all`, `saved`).
- A box or node stopped with `on_stop: keep` and then started on a policy without `proxy to` keeps the routes the last `fwd` left, as it already did after a kill. They make local only what the datapath marks, and a policy without `proxy to` marks nothing.

### Rolling back

Rolling back to 0.18.3 brings the way around the proxy back at its next clean stop with `on_stop: keep`, and IPv6 forwarded unfiltered at its next stop with `on_stop: detach`. And 0.18.3's `fwd` does not give back what 0.18.4's lowered: after rolling back from a stopped 0.18.4, IPv6 forwarding stays off until it is set again (`sudo sysctl --system`, or a reboot).

## Checks

On this release's tree, which is 0.18.3 with the fix, its tests, and the gateway suite's `proxyrestart` from the next minor release, without what that release adds:

- **`proxyrestart`** (`tests/system/test_l7_gateway.py --only proxyrestart`): HAProxy in the DMZ under steady load from the client, TLS by name to its `tls` frontend and HTTP in the clear to its `web` one, both families, two connections per target held open and carrying bytes the whole time; `fwd` stopped by `SIGTERM` with `on_stop: keep` and started 3 s later, killed and started 1 s later, stopped by `SIGTERM` with `on_stop: detach`, then each round again with 0.18.3's f-l7 and with 0.18.3's `fwd` (`--f-l7-old`, `--fwd-old`). It fails on any TLS connection the server sees from a client rather than from HAProxy, and on a held connection that stops carrying bytes across a kept restart. On Linux 6.12: 0.18.4 sent none around the proxy in any round of four runs, the last on this release's final build, and the held connections carried their bytes throughout; 0.18.0, 0.18.2 and 0.18.3 the numbers above.
- **`detach6`** (`tests/system/test_l7_gateway.py --only detach6`): the bench's policy drops a new connection from the server to the client; with a dummy port whose IPv6 forwarding is 0 beside the zone ports, `fwd` running, stopped by `SIGTERM` with `on_stop: detach`, started again and killed. It fails on a connection that completes in either family, on a stop that leaves `ip_forward` or IPv6's `all.forwarding` at 1 or does not keep the value, on any change to `default` or a port's own `forwarding`, and on a start that does not put every knob back. On Linux 6.12, 0.18.4: 15 of 15. 0.18.3's `fwd`, and 0.18.4's before the IPv6 fix: 12 of 15, the IPv6 connection completing while `fwd` was stopped. In `proxyrestart`'s detach round, after the fix for IPv6, a new connection made while `fwd` is away connects to nothing in either family; before it, the IPv6 one to port 443 connected. `proxyrestart` and `detach6` together on the final tree, with 0.18.3's `fwd` and f-l7 for the mixes: 53 of 53; 0.18.3's `fwd` with 0.18.4's f-l7 sent 317 around the proxy at its kept restart (159 IPv4, 158 IPv6), and 319 in a second run.
- **`fail_closed_netns.py`** (fwl's, `ip_forward` across a start, a refused bundle, an override and a kill): 19 of 19; **`test_endpoint_robust.py`** (`on_stop: keep` and `detach` on an endpoints-only node, and an uninstall): 6 of 6, `keep` with no gap and forwarding never lowered.
- **The gateway suite whole**, with HAProxy, Squid and Envoy for `proxy to`, on the tree before the IPv6 fix (not run whole again since; `proxyrestart` and `detach6` above were): 562 of 562 checks on Linux 6.12; on Linux 6.6.164, 562 of 562 (the proxy roots copied to the guest's memory). There, 0.18.4's `fwd` sent none around the proxy, and 0.18.3's `fwd` with 0.18.4's f-l7 sent 292 (146 IPv4, 146 IPv6).
- **fwl's and the agent's suites as root** (the instruction and stack budgets among them), in namespaces of their own, on the tree before the IPv6 fix, which changes neither: on Linux 6.12, fwl 9,747 passed (9 skipped), the agent 1,811 (1 skipped); on Linux 6.6.164, the agent 1,811 passed (1 skipped), fwl 9,744 passed with 2 failed: two cases of `test_verdict_provenance.py` that age an entry 90,000 s skip their BPF run on a guest up for less than that (`bpf_ktime_get_ns` cannot read a time before boot), and the test counts the skip as a failure. fwl is 0.18.3's, unchanged.
- **CI's test step** (`ci/build.py test`): 3,664 C++ tests (the 18 new ones of the IPv6 fix among them) and every Python suite passed.

## Install

- **Debian 13:** download the six `.deb`s and `SHA256SUMS`, check them and `sudo apt install ./f-*_0.18.4-1_amd64.deb` for all of f, or `./f-firewall-core_0.18.4-1_amd64.deb` alone for the firewall; then [host-firewall.md](host-firewall.md) or [install.md](install.md).
- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.4 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md) and [kubernetes.md](kubernetes.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.18.4#subdirectory=kubectl-f"`.
- **Images:** `ghcr.io/einheitdev/f:0.18.4` and `ghcr.io/einheitdev/f-compiler:0.18.4`, or `kruskowski/f:0.18.4` and `kruskowski/f:0.18.4-compiler` on Docker Hub, for amd64 and arm64, signed ([security.md § Verifying a release](security.md#verifying-a-release)).

## The files

| file | what it is |
|---|---|
| `f-firewall_0.18.4-1_amd64.deb` | all of f for Debian 13, the package that depends on the five below: `sudo apt install ./f-*_0.18.4-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
| `f-firewall-core_0.18.4-1_amd64.deb` | the firewall alone: `fwd`, `f-l7`, `fctl`, `fwl` ([install.md § Which packages](install.md#which-packages)) |
| `f-cli_0.18.4-1_amd64.deb` | `einheit-f`, `f-confd` and the system services they configure |
| `f-console_0.18.4-1_amd64.deb` | the web console and its terminal (needs `f-cli`) |
| `f-appliance_0.18.4-1_amd64.deb` | firstboot, updates, backups and the configuration's history (needs `f-console`) |
| `f-kubernetes_0.18.4-1_amd64.deb` | `f-cni`, `f-agent` and `kubectl-f`, for f's CNI on a node from Debian rather than from the chart |
| `f-firewall-0.18.4-Linux.tar.gz` | the same files as the `.deb`s, as a tree, without their dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
| `f-firewall-core-0.18.4.tar.gz` | the core's own source: builds with Debian's libraries and fetches nothing ([packaging/debian-core](../packaging/debian-core)) |
| `fwl-0.18.4-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
| `f-0.18.4.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version 0.18.4` |
| `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
