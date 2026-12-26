# f 0.18.3

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fwd`, run as `fd.service`) that loads it, a CLI (`einheit-f`), a web console, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.18.3 is a security release.** It closes races in how a held connection's verdict is written into its conntrack entry, through which a client could have a connection's bytes go on unread whatever name they carried: a new connection on the same source port could be given the previous connection's allow, at a verdict and at a reload, and a write meant for one entry could land in another's. 0.18.3 is 0.18.2 with these fixes and their tests, and everything in [0.18.2's notes](RELEASE_v0.18.2.md) and [0.18.0's](RELEASE_v0.18.0.md) holds for it. Nothing changes where filtering by name is off, which is the default.

## What is fixed

On a box or a node with rules by name, f holds a new connection at the datapath until f-l7 has read its first bytes and decided it by name. The connection's conntrack entry carries that state, and f-l7 writes its verdict into it. The entry belongs to the connection's tuple, not to the connection: a client that gives up a held connection and opens another from the same source port reuses it, and the datapath makes it pending again for the new connection. Each fix below keeps a verdict on the connection it decided.

### A verdict written into the next connection's entry

f-l7 wrote a verdict by reading the entry, checking that it was still the decided connection's, and writing it back. A new connection's SYN on the same tuple between that read and that write was written over with the old connection's verdict; where that was an allow, the new connection's bytes went on unread, whatever name they carried. The client chooses the moment, and a few microseconds are enough when it tries often.

f-l7 now takes the entry out of the map to decide on it and puts an entry back only where the key has none, and the datapath checks, under the same lock, that a new connection's SYN is in an entry of its own before it lets the SYN on. A SYN that meets its entry out of the map is dropped and sent again by the client a moment later (`syn_raced` in `fctl l7`). A segment of the held connection in that moment is dropped as a lost flow's and retransmitted; behind a rewrite, the anchor it made is replaced by the verdict, so it costs a retransmission and not the connection.

### The reload's relabel

After a reload that moves a rule by name, f-l7 gives every connection that rule allowed the place of the rule that forwards its way now, or refuses it where none does ([FWL_V04_SPEC.md § A decided flow across a reload](FWL_V04_SPEC.md#a-decided-flow-across-a-reload)). It did so by reading the entry, reading it again and writing it back whole: a new connection's SYN from the same port between the second read and the write was written over with the old connection's allow. f-l7 now changes only the entry's rule and tag, in place, by a program `fwd` loads with the policy and hands it (`fwl_l7_relabel.bpf.o`, one for each conntrack map), and only while the entry still says it was allowed by that rule, so a new connection's entry stays held.

### Writes that land in another connection's entry

`conntrack` and `conntrack6` are preallocated maps, and the kernel hands an element taken out of one (a delete, or an entry written whole over another) to the next entry made, for any key, while a program on another CPU may still hold a pointer to it. A store through that pointer then lands in another connection's entry. Two such stores could open a way past the rules by name, and both are closed:

- **A server's acknowledgment ended another connection's guard.** Once a connection is allowed, its decided bytes are guarded until the server acknowledges them, so that the client cannot send others in their place. The datapath ended the guard through the pointer its lookup gave it; it now ends it by a compare-and-swap made only while the entry is still the one it looked up, and puts it back where the entry changed hands at that moment.
- **A lost held connection behind a `masquerade` read as one from before the rules by name** (0.18.2's fix of the orphan, [RELEASE_v0.18.2.md](RELEASE_v0.18.2.md#a-held-connection-whose-entry-went-behind-a-rewrite)). The datapath told the anchor a lost connection's segment makes again from an older connection's by its packet count, read after the rewrite; a late store, or another CPU's segment of the same connection, between the rewrite and that read made it read as the older connection's, and the segment went on unread. The rewrite now tells the park that its own segment made the anchor, or found it as another such segment left it, and the park refuses it. The same holds a lost connection whose first segment a rule dropped before the park.

The datapath no longer deletes an entry or writes one whole over another; every store it makes in place is listed in [FWL_V04_SPEC.md § What the datapath does with a held connection](FWL_V04_SPEC.md#what-the-datapath-does-with-a-held-connection) with what it does where it lands late.

## Who is affected

Every box and every Kubernetes node on 0.18.0, 0.18.1 or 0.18.2 with filtering by name turned on, where a rule by name drops a connection: FWL rules on `tls.*` or `http.*` on a box, and in Kubernetes a FirewallPolicy's rules by name or an FQDNPolicy's `tls` with Layer 7 on. The verdict race needs nothing but a client that opens connections from one source port as fast as it can, so a client that may reach a refused name through the box can get some of its connections through; the relabel race needs a reload that moves a rule by name as well. The lost connection read as older affects 0.18.2 behind a `masquerade`, `snat` or port forward before the rules by name.

## Upgrading from 0.18.2

No policy, value or setting changes, and no manual step: the new release compiles the policy again by itself, as 0.18.2 began to do ([RELEASE_v0.18.2.md § An upgrade compiles the policy again](RELEASE_v0.18.2.md#an-upgrade-compiles-the-policy-again)). The fix is in three parts, which come into force at different moments: f-l7's verdict write when the new f-l7 starts, the datapath's half and the relabel program once the policy is compiled again by 0.18.3's `fwl` and loaded by 0.18.3's `fwd`.

### The firewall and the appliance

- **With the updater**: `einheit-f update check`, `apply`, `confirm`, or Settings, Updates. 0.18.2's updater knows the recompile, so the new `fwd` compiles the policy again while the update runs, inside its confirm window, and the update's check takes the new bundle for the one that ran before; confirm once the box is healthy, as ever.
- **With apt**: `sudo apt install ./f-*_0.18.3-1_amd64.deb`, then **`sudo systemctl restart fd`, or a reboot**. The packages restart f-l7 but not `fwd`: until `fwd` starts again, the new f-l7 runs on 0.18.2's datapath, which closes most of the verdict race but not all of it, and has no relabel program (f-l7 logs `handoff: no relabel program`). The new `fwd` compiles the policy again once it is filtering.
- **From 0.18.0 or 0.18.1**, the upgrade is as [0.18.2's notes](RELEASE_v0.18.2.md#upgrading-from-0180-or-0181) describe: with the updater, the recompile follows the confirm.

### Kubernetes

- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade --version 0.18.3` with your values file, or this release's `deploy/k8s/f-cni.yaml`. Each node's new agent compiles the node's policy again with 0.18.3's `fwl` once its pod starts (`compiled again by fwl 0.18.3 (it was fwl 0.18.2's) and in force` in its log), and f-l7 restarts with the pod, so there is no second step. The only change to the objects is the images' tags.

### Compatibility

- **A new program in each bundle.** A bundle that holds connections carries `fwl_l7_relabel.bpf.o`, which `fwd` loads on the pinned conntrack maps with each bundle and hands f-l7; f-l7 runs it with `BPF_PROG_TEST_RUN` and takes entries out with `BPF_MAP_LOOKUP_AND_DELETE_ELEM`, which its seccomp filter now lets through (it still loads nothing). Where there is no program, on a bundle from 0.18.2 or with one that did not load, f-l7 writes the entry whole as before and says so at the handoff (`handoff: no relabel program`); `fwd` logs it too. Nothing else changes in the bundle, the maps or the handoff, and 0.18.2's and 0.18.3's `fwd`, `f-l7` and bundles run together in any mix. The races are closed only with all three of 0.18.3, though: 0.18.2's f-l7 on 0.18.3's datapath writes its verdicts as 0.18.2 did, and 0.18.3's f-l7 on 0.18.2's datapath narrows the verdict race without closing it. An upgrade by the updater or by Kubernetes replaces all three at once; with apt, restart `fd` after the install.
- **A new counter**, `syn_raced`, in `fctl l7`'s datapath counters: SYNs dropped because they met their entry out of the map for a verdict.

### Rolling back

Rolling back to 0.18.2 brings the races back. It is the same upgrade the other way ([kubernetes.md § Rolling back](kubernetes.md#rolling-back)): 0.18.2's `fwd` and agent compile the policy again with 0.18.2's `fwl`, since the bundle records `fwl_version` 0.18.3.

## Install

- **Debian 13:** download the six `.deb`s and `SHA256SUMS`, check them and `sudo apt install ./f-*_0.18.3-1_amd64.deb` for all of f, or `./f-firewall-core_0.18.3-1_amd64.deb` alone for the firewall; then [host-firewall.md](host-firewall.md) or [install.md](install.md).
- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.3 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md) and [kubernetes.md](kubernetes.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.18.3#subdirectory=kubectl-f"`.
- **Images:** `ghcr.io/einheitdev/f:0.18.3` and `ghcr.io/einheitdev/f-compiler:0.18.3`, or `kruskowski/f:0.18.3` and `kruskowski/f:0.18.3-compiler` on Docker Hub, for amd64 and arm64, signed ([security.md § Verifying a release](security.md#verifying-a-release)).

## The files

| file | what it is |
|---|---|
| `f-firewall_0.18.3-1_amd64.deb` | all of f for Debian 13, the package that depends on the five below: `sudo apt install ./f-*_0.18.3-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
| `f-firewall-core_0.18.3-1_amd64.deb` | the firewall alone: `fwd`, `f-l7`, `fctl`, `fwl` ([install.md § Which packages](install.md#which-packages)) |
| `f-cli_0.18.3-1_amd64.deb` | `einheit-f`, `f-confd` and the system services they configure |
| `f-console_0.18.3-1_amd64.deb` | the web console and its terminal (needs `f-cli`) |
| `f-appliance_0.18.3-1_amd64.deb` | firstboot, updates, backups and the configuration's history (needs `f-console`) |
| `f-kubernetes_0.18.3-1_amd64.deb` | `f-cni`, `f-agent` and `kubectl-f`, for f's CNI on a node from Debian rather than from the chart |
| `f-firewall-0.18.3-Linux.tar.gz` | the same files as the `.deb`s, as a tree, without their dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
| `f-firewall-core-0.18.3.tar.gz` | the core's own source: builds with Debian's libraries and fetches nothing ([packaging/debian-core](../packaging/debian-core)) |
| `fwl-0.18.3-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
| `f-0.18.3.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version 0.18.3` |
| `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
