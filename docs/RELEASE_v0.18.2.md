# f 0.18.2

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fwd`, run as `fd.service`) that loads it, a CLI (`einheit-f`), a web console, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.18.2 is a security release.** It fixes a second way past filtering by name on a gateway, and it makes an upgrade put the new release's datapath in force by itself, on a box and on every Kubernetes node. That second change matters for security too: **a Kubernetes cluster upgraded from 0.18.0 to 0.18.1 kept running 0.18.0's datapath, so 0.18.1's fix was not in force on it** ([the correction to 0.18.1's notes](RELEASE_v0.18.1.md#kubernetes)). 0.18.2 is 0.18.1 with these fixes and their tests, and everything in [0.18.1's notes](RELEASE_v0.18.1.md) and [0.18.0's](RELEASE_v0.18.0.md) holds for it. Nothing changes where filtering by name is off, which is the default.

## What is fixed

### A held connection whose entry went, behind a rewrite

On a gateway, f holds a new connection at the datapath until f-l7 has read its first bytes and decided it by name. The connection's conntrack entry carries that state. When the entry was deleted before the verdict, the next segment of the connection met nothing f had decided.

Where no rewrite comes before the rules by name, such a segment finds no entry and is dropped as an orphan. Behind a `masquerade`, `snat` or port forward in the same block, before the rules by name, the rewrite comes first: the segment made a new NAT anchor with no Layer 7 state, and the park took that for a connection from before it (`untracked`) and let its bytes through unread. The ClientHello or HTTP request reached the server, whatever name it carried.

An entry can go before its verdict in several ways: reaped as idle or closed, given up early in a table more than 60% full, removed with `clear conntrack`, or deleted by `fwd`'s collector just as the client used its port again. A client can bring it about itself: a RST that the server ignores still marks the entry closed, and a closed entry is deleted within a minute. On a test gateway, with each held connection's entry deleted before its ClientHello, 0.18.1 let 5 of 5 refused names reach the server.

0.18.2 closes it in three places:

- **The datapath** treats an entry with no Layer 7 state that has counted one packet and that no SYN made as the orphan it is: the segment is dropped (`orphan` in `fctl l7`) and the entry is made to refuse the connection from then on, so the segments after it are not read as untracked either. A new SYN on the tuple is held and read as a new connection. An entry from before filtering by name was turned on has counted more packets, or was made by its SYN, and is still left alone. [FWL_V04_SPEC.md § What the datapath does with a held connection](FWL_V04_SPEC.md#what-the-datapath-does-with-a-held-connection) has the details.
- **`fwd`'s collector** reads each idle entry again just before it deletes it, and keeps one that a new connection has used since.
- **f-l7** writes a verdict only into the entry of the connection it decided: an entry that a newer connection on the same tuple has made pending again is left alone (counted as `verdict_gone`). Before, an older connection's ALLOW could be written over the newer connection's entry.

A Kubernetes node was not affected: pods are held before any translation makes an entry, so such a segment was already dropped as an orphan.

### An upgrade compiles the policy again

The datapath that enforces a policy is the program `fwl` compiled from it, kept as a bundle. Until now, nothing in an upgrade compiled the policy again: on a box, the updater, `apt` and `systemctl restart fd` all started the new `fwd` on the bundle the old `fwl` had written, and on Kubernetes each node's new agent adopted the bundle the old agent had compiled and compiled only when the policy's text changed. A fix in the datapath, as 0.18.1's was and 0.18.2's is, waited for `einheit-f reload firewall` on a box, and for a policy change on a node.

Each bundle now records the `fwl` that compiled it (`fwl_version` in its manifest; a bundle from before 0.18.2 records none).

- **On a box**, once `fwd` is up and filtering on a bundle another `fwl` compiled, it compiles the same policy again with the installed `fwl` and swaps the new bundle in as a reload does, with no connection dropped. The new bundle goes in only when it was compiled from the same policy text as the running one: a policy edited and not reloaded is said, not loaded. A compile or load that fails keeps the running bundle, and `fwd`'s journal, `fctl status` (`recompile`), `einheit-f check` and the console's System page say so; `einheit-f reload firewall` tries again. While a policy change waits to be confirmed, `fwd` waits for it, and so it does during an update by an updater from before 0.18.2, until the update is confirmed. [install.md § Updating](install.md#updating) has the details.
- **On a Kubernetes node**, the agent reads the adopted bundle's `fwl_version` and, where it is not its own `fwl`'s, compiles the same policy again at its first pass and swaps it in as for a policy change, without dropping a connection. Its log says `compiled again by fwl ...`. A compile or load that fails keeps the running bundle, is logged, and is a problem of the node in `kubectl f status` and `f-agent status` (`datapath.recompile`); the agent tries again when its pod restarts. [kubernetes.md § Upgrading](kubernetes.md#upgrading).

## Who is affected

Only boxes and clusters with filtering by name turned on, where a rule by name drops or allows a connection: FWL rules on `tls.*` or `http.*` on a box, and in Kubernetes a FirewallPolicy's rules by name or an FQDNPolicy's `tls` with Layer 7 on.

- **A gateway on 0.18.0 or 0.18.1 whose block has a `masquerade`, `snat` or port forward before its rules by name**, which is how a gateway is usually written: a held connection whose entry went before its verdict was passed on unread. Upgrade these boxes first.
- **A Kubernetes cluster upgraded from 0.18.0 to 0.18.1**, on each node where no FirewallPolicy, FQDNPolicy name or node setting changed after the upgrade: it still ran 0.18.0's datapath, with the reused-tuple leak that [0.18.1](RELEASE_v0.18.1.md) fixed. A cluster installed as 0.18.1, and a node added after the upgrade, ran 0.18.1's.
- **A box upgraded from 0.18.0 to 0.18.1 without `einheit-f reload firewall`** after it, as 0.18.1's notes asked, also still ran 0.18.0's datapath. 0.18.2 compiles it again by itself.

## Upgrading from 0.18.0 or 0.18.1

No policy, value or setting changes, and no manual step: the new release compiles the policy again by itself.

### The firewall and the appliance

- **With the updater**: `einheit-f update check`, `apply`, `confirm`, or Settings, Updates. The update to 0.18.2 is run by the updater of the release you have, which knows nothing of the recompile and checks that the bundle in force after the update is the one that ran before. So the new `fwd` waits: `einheit-f check` and `fctl status` say that the policy waits to be compiled again once the update is confirmed, and until then the old datapath runs. **Once you confirm, `fwd` compiles the policy again and swaps it in**, within seconds. Confirm as soon as the box is healthy. From 0.18.2 on, the updater knows the recompile, and the next update compiles inside its confirm window.
- **With apt**: `sudo apt install ./f-*_0.18.2-1_amd64.deb`, then **`sudo systemctl restart fd`, or a reboot**. The packages do not restart `fwd`, so until it starts again the old `fwd` runs the old datapath; the new `fwd` compiles the policy again once it is filtering. `einheit-f reload firewall` is no longer needed.
- **What it does, step by step**, from 0.18.0 or 0.18.1: the new `fwd` starts on the bundle the old `fwl` compiled, filtering at once as before; once it is up it reads that the bundle records no `fwl_version`, compiles `/etc/f/rules.fw` (or `/etc/f/policy`) again with 0.18.2's `fwl`, checks that it compiled the same text as the running bundle, loads the new bundle and moves `current` to it. The new bundle names the one it was compiled from (`recompiled-from`), and a rollback still puts the bundle that ran back. Tracked connections, translations, learned tables and leases are kept. A later restart compiles nothing, since the bundle in force is 0.18.2's.
- **Walked on KVM guests** of the official Debian 13 cloud image, four times: from 0.18.0 and from 0.18.1, each with apt and with its own updater. Each box was a gateway provisioned by that release's firstboot from its released packages, with filtering by name on and a rule by name below the LAN block's `masquerade`; a second guest on its LAN opened two connections from each of 100 source ports, first naming an allowed name and then a refused one, to a server reached through the box's uplink, and no `einheit-f reload firewall` was run after the upgrade in any of them. From 0.18.0 the server read all 100 refused hellos before the upgrade, after `apt install` (the old `fwd` still running), and with the updater while the update waited to be confirmed (`einheit-f check`: the policy "is compiled again once the update is confirmed"). After `systemctl restart fd`, and after the confirm (the recompile was live 8 s after it), `fwd` compiled the policy again with 0.18.2's `fwl` and none of 100 refused connections got through, nor of 100 more from other ports: the datapath counted all 200 as `syn_reheld` and none as `syn_live`, and every allowed one was answered. From 0.18.1, whose datapath already refuses a reused tuple, every round refused all 100, and the same recompile ran after the restart and after the confirm (live 2 s after it); the bundle in force then recorded `fwl_version` 0.18.2. A second restart of `fwd` compiled nothing. With a compiler that fails, `fwd` kept the running bundle (from 0.18.0, all 100 refused connections then still got through) and said so in the journal (`recompile: FAILED, ... still runs`) and in `einheit-f check`, and with `/etc/f/rules.fw` edited and not reloaded it loaded nothing and said that the text differs from the running bundle's.

### Kubernetes

- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade --version 0.18.2` with your values file, or this release's `deploy/k8s/f-cni.yaml`. Each node's new agent compiles the node's policy again with 0.18.2's `fwl` once its pod starts, so there is no second step, and the workaround in [0.18.1's corrected notes](RELEASE_v0.18.1.md#kubernetes) is not needed. The only change to the objects is the images' tags. With Helm, wait for the roll as [kubernetes.md § With Helm](kubernetes.md#with-helm) says; `kubectl -n kube-system logs <pod> -c agent | grep "compiled again"` shows each node's recompile.
- **Verified on kind**, with release-built images, `helm upgrade` from each release's chart: on a cluster installed as 0.18.1 and on one installed as 0.18.0 and upgraded to 0.18.1, both nodes compiled the policy again when the 0.18.2 pods started (`compiled again by fwl 0.18.2 (it was fwl from before 0.18.2's) and in force`), with no other step, and a restart of the DaemonSet afterwards compiled nothing. The check: five times on each node, a SYN with a new initial sequence number on an allowed connection's open tuple, then a ClientHello for a refused name. On the cluster upgraded from 0.18.0 to 0.18.1, each node still counted all five as `syn_live` and decided none, as on 0.18.0: 0.18.1's fix was not in force. After the upgrade to 0.18.2, each node held all five as `syn_reheld` and denied all five, on both clusters.

### Rolling back

Rolling back to 0.18.1 or 0.18.0 can bring the faults back. It is the same upgrade the other way ([kubernetes.md § Rolling back](kubernetes.md#rolling-back)). On a box, `fwd` from before 0.18.2 does not compile the policy again: run `einheit-f reload firewall` after the rollback, so that the bundle in force is the one the older `fwl` compiles. On Kubernetes, 0.18.2's bundle records its `fwl`, but an agent from before 0.18.2 does not read it and keeps 0.18.2's bundle until the policy changes.

## Checks

On this release's tree, which is 0.18.1 with the fixes and their tests:

- **The orphan** (`tests/system/test_l7_gateway.py --only orphan`): on the gateway, which masquerades before its rules by name, a connection held, its conntrack entry deleted at `fwd`'s control socket as the collector deletes one, then a ClientHello naming the refused name, five times. The server read none of them, and the park counted each as an orphan; the control, the same hello on a kept entry, was reset. 7 of 7 checks on Linux 6.12 and on Linux 6.6. Against 0.18.1's `fwd`, `f-l7` and `fwl`, when the test was written, the server read all five.
- **The churn bench** (`test_l7_gateway.py` and `test_l7_endpoints.py`, `--only churn`, 120 s each, four client processes on 200 ports, half naming a refused name and half an allowed one): behind the masquerading gateway on Linux 6.12, 0 of 2,126,151 refused connections were answered (2,125,766 counted as `syn_reheld`) and all 2,125,824 allowed ones were; at a pod's veth, 0 of 4,633,378 refused and all 4,633,756 allowed answered. On Linux 6.6, 0 of 1,810,084 and 0 of 3,120,836 refused connections answered, every allowed one answered. In none of the four runs was an allowed entry left reading open.
- **fwl's unit tests and its whole `.pkt` corpus as root**, so that every case also runs as BPF in the kernel: 9,709 passed. Among them are the new corpus cases (a lost held flow's ACK and hello behind a masquerade, a hello with no entry, a flow tracked before the park still untracked) and the park's tests (106, also on Linux 6.6, with 252 of the corpus's Layer 7, masquerade and tuple-reuse cases).
- **The release check on kind** ([conformance.md](conformance.md#results)), on images built exactly as this release's: all 36 jobs passed, 35 on their first run (`kind_l7` failed before any check while another kind cluster was being made beside it, and passed 19/19 alone). Among them are the upstream sig-network suites on five cluster shapes (NetworkPolicy 46/0, Services 47/0, DualStack 22/0), filtering by name natively, through the tunnel and with WireGuard (19 checks each), `proxy to` with HAProxy (14 each), `TLSRoute` passthrough (8 each), the Helm chart's installs, the upgrade from 0.18.1 natively (roll 28.6 s, longest gap 0.11 s, no connection lost, 1,782 new connections answered) and with WireGuard (27.9 s, 0.11 s, none lost, 1,772), and the quickstart as written.
- **The recompile on Kubernetes nodes** on kind, from 0.18.1 and from 0.18.0 through 0.18.1, as above.
- **The package upgrades from 0.18.0 and 0.18.1 on KVM guests**, with apt and with the updater, and a compile that fails: as above.
- **CI's test step** (`ci/build.py test`): 3,625 C++ tests and every Python suite passed.

## Install

- **Debian 13:** download the six `.deb`s and `SHA256SUMS`, check them and `sudo apt install ./f-*_0.18.2-1_amd64.deb` for all of f, or `./f-firewall-core_0.18.2-1_amd64.deb` alone for the firewall; then [host-firewall.md](host-firewall.md) or [install.md](install.md).
- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.2 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md) and [kubernetes.md](kubernetes.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.18.2#subdirectory=kubectl-f"`.
- **Images:** `ghcr.io/einheitdev/f:0.18.2` and `ghcr.io/einheitdev/f-compiler:0.18.2`, or `kruskowski/f:0.18.2` and `kruskowski/f:0.18.2-compiler` on Docker Hub, for amd64 and arm64, signed ([security.md § Verifying a release](security.md#verifying-a-release)).

## The files

| file | what it is |
|---|---|
| `f-firewall_0.18.2-1_amd64.deb` | all of f for Debian 13, the package that depends on the five below: `sudo apt install ./f-*_0.18.2-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
| `f-firewall-core_0.18.2-1_amd64.deb` | the firewall alone: `fwd`, `f-l7`, `fctl`, `fwl` ([install.md § Which packages](install.md#which-packages)) |
| `f-cli_0.18.2-1_amd64.deb` | `einheit-f`, `f-confd` and the system services they configure |
| `f-console_0.18.2-1_amd64.deb` | the web console and its terminal (needs `f-cli`) |
| `f-appliance_0.18.2-1_amd64.deb` | firstboot, updates, backups and the configuration's history (needs `f-console`) |
| `f-kubernetes_0.18.2-1_amd64.deb` | `f-cni`, `f-agent` and `kubectl-f`, for f's CNI on a node from Debian rather than from the chart |
| `f-firewall-0.18.2-Linux.tar.gz` | the same files as the `.deb`s, as a tree, without their dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
| `f-firewall-core-0.18.2.tar.gz` | the core's own source: builds with Debian's libraries and fetches nothing ([packaging/debian-core](../packaging/debian-core)) |
| `fwl-0.18.2-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
| `f-0.18.2.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version 0.18.2` |
| `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
