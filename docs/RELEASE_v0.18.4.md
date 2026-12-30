# f 0.18.4

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fwd`, run as `fd.service`) that loads it, a CLI (`einheit-f`), a web console, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.18.4 is a security release.** It closes a way around `proxy to`: when `fwd` stopped cleanly with `on_stop: keep`, a new connection that the policy hands to a proxy went straight to its destination, around the proxy, for as long as `fwd` was away. 0.18.4 is 0.18.3 with this fix and its tests, and everything in [0.18.3's notes](RELEASE_v0.18.3.md) and [0.18.0's](RELEASE_v0.18.0.md) holds for it. Nothing changes where `proxy to` is not used, or where `fd.yaml` says `on_stop: detach`, which is the default on a box.

## What is fixed

`proxy to` hands a connection to a proxy: the datapath marks each segment of a terminated connection, a policy route that `fwd` puts in (`ip rule fwmark <mark> lookup 247`, with `local 0.0.0.0/0` and `local ::/0` in table 247) makes the marked segment the box's own, and `fwd`'s `sk_lookup` program gives it to f-l7's listener ([FWL_V04_SPEC.md § Handing a connection to a proxy](FWL_V04_SPEC.md#handing-a-connection-to-a-proxy-proxy-to)).

With `on_stop: keep` a clean stop of `fwd` (`SIGTERM`: `systemctl restart fd`, an update by the updater, a Kubernetes DaemonSet update or a restart of the `fd` container) leaves the datapath attached, so that the box goes on filtering while `fwd` is away. It went on marking terminated connections, but `fwd` took the policy routes out as it exited. A marked segment was then forwarded to its destination as any other, so a new connection that the policy says must go through the proxy reached its server straight, uninspected by the proxy, until the next `fwd` put the routes back. A connection f-l7 was relaying could have its client's segments forwarded past f-l7 to the server as well, which reset it.

`fwd` now leaves the policy routes in place at a stop with `on_stop: keep`, as a `SIGKILL` always left them, and the next `fwd` finds them there. While `fwd` is away a new connection to a proxied port finds no listener, since the `sk_lookup` program goes with `fwd`: an IPv6 one is refused, and an IPv4 one's SYN is lost and sent again by its client, so it waits for the next `fwd`. Connections f-l7 relays go on. A stop with `on_stop: detach`, and a stop for an uninstall, take the routes out with the rest of the datapath, as before.

## Who is affected

Every box and every Kubernetes node on 0.18.0 to 0.18.3 where a policy uses `proxy to` and `fwd` runs with `on_stop: keep`:

- **Kubernetes**: the Helm chart and `deploy/k8s/f-cni.yaml` set `on_stop: keep`, so every node with a FirewallPolicy's `proxy to` and Layer 7 on. The window is each clean stop of the `fd` container while the f-l7 container keeps running (a restart of the `fd` container alone), and, at a DaemonSet update or a `kubectl rollout restart`, from the old `fd`'s exit until f-l7's heartbeat is a second old (the datapath then drops a new connection's SYN in a zone that fails closed). The second case was not measured on a cluster.
- **A box** only where `fd.yaml` was changed to `on_stop: keep`; the template and `fwd`'s default are `detach`. Then every `systemctl restart fd`, and every update by the updater, which restarts `fd` that way. `apt install` of a new release does not restart `fwd` (it restarts f-l7, which does not open the way), so with apt the way opens at the next restart.

A crash or a kill of `fwd` was never affected: the routes stayed, and a new connection was refused or waited.

Measured with the gateway suite's `proxyrestart` (below), HAProxy as the proxy, a client opening TLS connections to a proxied name as fast as they are answered, both families, `fwd` stopped by `SIGTERM` and started 3 s later (away for 3.7 to 3.9 s): on Linux 6.12, 0.18.0 let 305 connections reach the server straight (152 IPv4, 153 IPv6), 0.18.2 305 (152, 153), 0.18.3 306 (153, 153) and again 305; 0.18.1 was not measured and has the same code. 0.18.4: none, in each of four runs. Killed by `SIGKILL` and started 1 s later, none on any release.

## Upgrading from 0.18.3

No policy, value or setting changes, and no manual step. The fix is all in `fwd`; f-l7, `fwl` and the bundle are as in 0.18.3, so the policy is not compiled again.

The fix is in the `fwd` that stops, so **the restart that puts 0.18.4 in place is still 0.18.3's stop**: on a node or box with `on_stop: keep` and `proxy to`, new connections to a proxied port can go around the proxy once more while the old `fwd` is away during the upgrade. Every stop after it is 0.18.4's.

### The firewall and the appliance

- **With the updater**: `einheit-f update check`, `apply`, `confirm`, or Settings, Updates.
- **With apt**: `sudo apt install ./f-*_0.18.4-1_amd64.deb`, then `sudo systemctl restart fd`, or a reboot. The packages restart f-l7 but not `fwd`, and until `fwd` is restarted the old one runs.

### Kubernetes

- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade --version 0.18.4` with your values file, or this release's `deploy/k8s/f-cni.yaml`. The only change to the objects is the images' tags.

### Compatibility

- 0.18.3's and 0.18.4's `fwd`, `f-l7` and bundles run together in any mix. What decides is the `fwd` that stops: 0.18.4's with 0.18.3's f-l7 sent none around the proxy, and 0.18.3's with 0.18.4's f-l7 did (298, 315 and 312 in three runs), since f-l7 has no part in it.
- A box or node stopped with `on_stop: keep` and then started on a policy without `proxy to` keeps the routes the last `fwd` left, as it already did after a kill. They make local only what the datapath marks, and a policy without `proxy to` marks nothing.

### Rolling back

Rolling back to 0.18.3 brings the way around the proxy back at its next clean stop with `on_stop: keep`.

## Checks

On this release's tree, which is 0.18.3 with the fix, its tests, and the gateway suite's `proxyrestart` from the next minor release, without what that release adds:

- **`proxyrestart`** (`tests/system/test_l7_gateway.py --only proxyrestart`): HAProxy in the DMZ under steady load from the client, TLS by name to its `tls` frontend and HTTP in the clear to its `web` one, both families, two connections per target held open and carrying bytes the whole time; `fwd` stopped by `SIGTERM` with `on_stop: keep` and started 3 s later, killed and started 1 s later, stopped by `SIGTERM` with `on_stop: detach`, then each round again with 0.18.3's f-l7 and with 0.18.3's `fwd` (`--f-l7-old`, `--fwd-old`). It fails on any TLS connection the server sees from a client rather than from HAProxy, and on a held connection that stops carrying bytes across a kept restart. On Linux 6.12: 0.18.4 sent none around the proxy in any round of four runs, the last on this release's final build, and the held connections carried their bytes throughout; 0.18.0, 0.18.2 and 0.18.3 the numbers above.
- **The gateway suite whole**, with HAProxy, Squid and Envoy for `proxy to`: 562 of 562 checks on Linux 6.12; on Linux 6.6.164, 562 of 562 (the proxy roots copied to the guest's memory). There, 0.18.4's `fwd` sent none around the proxy, and 0.18.3's `fwd` with 0.18.4's f-l7 sent 292 (146 IPv4, 146 IPv6).
- **fwl's and the agent's suites as root** (the instruction and stack budgets among them), in namespaces of their own: on Linux 6.12, fwl 9,747 passed (9 skipped), the agent 1,811 (1 skipped); on Linux 6.6.164, the agent 1,811 passed (1 skipped), fwl 9,744 passed with 2 failed: two cases of `test_verdict_provenance.py` that age an entry 90,000 s skip their BPF run on a guest up for less than that (`bpf_ktime_get_ns` cannot read a time before boot), and the test counts the skip as a failure. fwl is 0.18.3's, unchanged.
- **CI's test step** (`ci/build.py test`): 3,646 C++ tests and every Python suite passed.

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
