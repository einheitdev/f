# f 0.18.1

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fwd`, run as `fd.service`) that loads it, a CLI (`einheit-f`), a web console, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.18.1 is a security release. In 0.18.0, filtering by name let connections that a rule refuses by name reach their server.** On a gateway that masquerades before its rules by name, nearly every connection a client opened again from the same source port got through. At a pod's veth, about one in 100,000 did. 0.18.1 is 0.18.0 with this one fix and its tests, and everything in [0.18.0's notes](RELEASE_v0.18.0.md) holds for it. Nothing changes where filtering by name is off, which is the default.

## What is fixed

A client that opens its next connection to the same server from the same source port meets the last connection's conntrack entry. Where f-l7 had allowed that connection by its name and the entry did not read closed, 0.18.0 took the new connection's SYN for the old connection's own and gave it the old verdict. The new connection's ClientHello or HTTP request was never read, so a name a rule drops reached the server.

An entry can read open after its connection is over in two ways, and 0.18.1 closes both:

- **Behind a `masquerade` or `snat` in the same block, before the rules by name** (a gateway). The NAT's anchor is the same conntrack entry, and the anchor starts again on a new SYN before the rules by name see it, so the entry always read open. Every reused tuple's next connection inherited the last one's verdict. A client on the LAN could do this on purpose: open an allowed connection, close it, and name a refused one from the same source port. Locally, with 200 client ports, 410,311 of 410,415 refused connections were answered.
- **A close mark lost between two CPUs** (anywhere, a pod's veth included). The marks that say a connection is over were a plain read, change and write of the entry's state byte, from both ends of a flow on different CPUs at once. Where two CPUs raced, about one FIN in a hundred was lost, and the closed connection's entry read open. On GKE, 16 clients naming a refused name beside 16 naming an allowed one, to one server pod, got 2 answers in about 900,000 refused connections.

Now a SYN on an allowed entry counts as that connection's only when it is its own SYN again: a retransmission, with the same initial sequence number, and with no FIN or RST seen from either end. Any other SYN starts a new connection, which is held and decided by its own name. The datapath counts these as `syn_reheld` (below). `proxy to` and Gateway connections read a SYN on an allowed entry the same way. Every conntrack mark is now set and cleared with an atomic operation, so no CPU can lose another's. In the same tests after the fix, 0 of about 14.5 million refused connections were answered, behind the masquerade and at a pod's veth, on Linux 6.6 and 6.12. [FWL_V04_SPEC.md § What the datapath does with a held connection](FWL_V04_SPEC.md#what-the-datapath-does-with-a-held-connection) has the details, under "A verdict is one connection's".

QUIC was not affected. A new QUIC connection on an allowed tuple begins with an Initial packet, and f-l7 always reads those.

## Who is affected

Only boxes and clusters with filtering by name turned on, where a rule by name drops or allows a connection: FWL rules on `tls.*` or `http.*` on a box, and in Kubernetes a FirewallPolicy's rules by name or an FQDNPolicy's `tls` with Layer 7 on.

- **A gateway whose block masquerades before its rules by name**, as in 0.18.0's own examples ([filter-by-name](howto/filter-by-name.md)): nearly every connection a client opened again from the same source port to the same server took the last connection's verdict. A client could use this on purpose. Upgrade these boxes first.
- **A pod's veth, and a zone with no NAT before its rules by name**: about one connection in 100,000 with a refused name got through, after a close mark was lost.

## Upgrading from 0.18.0

No policy, value or setting changes. The fix is in the program that `fwl` compiles from your policy, so on a box the policy must be compiled again after the packages are installed.

### The firewall and the appliance

- **With the updater**: `einheit-f update check`, `apply`, `confirm`, or Settings, Updates. Then **`einheit-f reload firewall`**.
- **With apt**: `sudo apt install ./f-*_0.18.1-1_amd64.deb`, then `sudo systemctl restart fd`, then **`einheit-f reload firewall`**.
- **Why the reload.** Neither an update nor a restart of `fwd` compiles the policy: both load the bundle that 0.18.0 compiled, and that bundle still has the fault. `einheit-f reload firewall` takes effect at once, with no confirm window. Tracked connections, translations, learned tables and leases are kept.
- **Walked on KVM guests** of the official Debian 13 cloud image. The box was a gateway provisioned by 0.18.0's firstboot from 0.18.0's released packages, with filtering by name on and a rule by name below the LAN block's `masquerade`. A second guest on its LAN opened two connections from each of 100 source ports, first naming an allowed name and then a refused one, to a server reached through the box's uplink. On 0.18.0 the server read all 100 refused hellos. After `apt install` of 0.18.1, `fwd` kept running, since the packages do not restart it, and all 100 still got through. After `systemctl restart fd`, the new `fwd` loaded the same bundle that 0.18.0 had compiled, and all 100 still got through (`syn_reheld` 0). After `einheit-f reload firewall`, none of 100 got through, and none of 100 again from the first round's ports. The datapath counted each of those 200 as `syn_reheld` and none as `syn_live`.

### Kubernetes

- **Correction (2026-12-24): on Kubernetes the upgrade alone does not put the fix in force.** These notes first said each node's agent compiles the node's policy again when its pod starts. It does not: a new f pod's agent adopts the bundle the old agent compiled, kept on the node's `/var/lib/f`, and compiles only when the policy's text changes. A cluster upgraded from 0.18.0 keeps 0.18.0's datapath, with the fault, and restarting the f pods does not change that. Checked on kind after `helm upgrade` to 0.18.1 and after `kubectl -n kube-system rollout restart ds/f`. [0.18.2](https://github.com/einheitdev/f/releases) compiles again by itself after an upgrade; until you can take it, upgrade as below and then run the step after it.
- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade --version 0.18.1` with your values file, or this release's `deploy/k8s/f-cni.yaml`. The only change to the objects is the images' tags. Then, once the DaemonSet has rolled, make each node's agent compile the policy again:

  ```sh
  for pod in $(kubectl -n kube-system get pods \
      -l app.kubernetes.io/name=f -o name); do
    kubectl -n kube-system exec "$pod" -c agent -- python3 -c '
  import json, os, signal
  p = "/var/lib/f/agent/loaded.json"
  d = json.load(open(p))
  d["text_hash"] = "compile-again"
  with open(p, "w") as f:
    json.dump(d, f)
  os.kill(1, signal.SIGTERM)'
  done
  ```

  This restarts only each node's `agent` container (its restart count goes up by one); `fd` and `f-l7` keep running. The new agent compiles the node's policy with 0.18.1's `fwl` and swaps it in as for a policy change, so no connection is dropped. `kubectl -n kube-system logs <pod> -c agent | grep "policy: loaded"` shows a load after the restart on each node. Checked on kind: before it, a new connection's SYN on an allowed connection's open tuple was taken for the old one's (`syn_live`) and its ClientHello for a refused name went through unread; after it, the same test was held and refused on every node (`syn_reheld` 5, 5 denied). A node set up after the upgrade, and any policy change after it, need nothing more.
- **Verified on kind**, applying this release's manifest with release-built images over 0.18.0 as released, natively routed (roll 29.5 s) and on a dual-stack WireGuard cluster (28.6 s): streams through a ClusterIP, to a pod's address and through a NodePort from outside the cluster, in both families, ran through the roll with no connection lost and no pause over 0.11 s, and every new connection from the roll on was answered (1,794 and 1,782).

### Rolling back

Rolling back to 0.18.0 brings the fault back. It is the same upgrade the other way ([kubernetes.md § Rolling back](kubernetes.md#rolling-back)). On a box, compile the policy again after the rollback too (`einheit-f reload firewall`), so that the bundle in force is the one 0.18.0 compiles.

## The new counter: `syn_reheld`

`fwl_l7_stats`, the datapath's counters for filtering by name, gains one slot at its end, `syn_reheld`: a SYN on an allowed entry that was not that connection's own SYN again, held and read as a new connection rather than given the old verdict. It is counted instead of `syn`. `fctl l7` and `fctl status` show it among the datapath counters, and so does `kubectl exec -n kube-system ds/f -c fd -- fctl l7` in a cluster. On an appliance, f-metrics exports it as `f_l7_datapath_total{counter="syn_reheld"}`. Clients that reuse their source ports raise it in normal operation, so a steady count is not an attack by itself. Before 0.18.1, each of those connections was a possible leak.

The slot is appended, so readers of the older layout keep working. 0.18.1's `fwd` reads a 0.18.0 bundle's shorter map and gives `syn_reheld` as 0.

## Checks

On this release's tree, which is 0.18.0 with the fix and its tests:

- **The churn bench** (`tests/system/test_l7_gateway.py --only churn` and `tests/system/test_l7_endpoints.py --only churn`). For 120 s, four client processes open short connections from 200 client ports to one server, half naming a refused name and half an allowed one, and the server closes first. Behind a masquerading gateway on Linux 6.12, 0 of 2,454,370 refused connections were answered (2,453,456 counted as `syn_reheld`), and all 2,453,508 allowed ones were. At a pod's veth on 6.12, 0 of 4,699,952 refused connections were answered, and all 4,699,941 allowed ones were. On Linux 6.6 the gateway answered 0 of 1,898,583 refused connections (1,899,514 `syn_reheld`) and the veth 0 of 2,875,511, with every allowed connection answered. In none of the four runs was an allowed entry left reading open. Before the fix, the gateway's run answered 410,311 of 410,415 refused connections in 30 s.
- **fwl's unit tests and its whole `.pkt` corpus as root**, so that every case also runs as BPF in the kernel: 9,609 passed. Among them are the new corpus cases (a reused tuple behind a masquerade, a new ISN on a live allowed entry) and the park's tests, which include a server FIN raced against the client's segments on two CPUs.
- **The release check on kind** ([conformance.md](conformance.md#results)), on images built exactly as this release's: all 36 jobs passed on their first run. Among them are the upstream sig-network suites on five cluster shapes (NetworkPolicy 46/0, Services 47/0, DualStack 22/0), filtering by name natively, through the tunnel and with WireGuard (19 checks each), `proxy to` with HAProxy (14 each), `TLSRoute` passthrough (8 each), the Helm chart's installs, the upgrade from 0.18.0 and the quickstart as written.
- **The package upgrade from 0.18.0 on KVM guests**, with apt: the fix in force only after `einheit-f reload firewall`, as above.
- **CI's test step** (`ci/build.py test`): 3,592 C++ tests and every Python suite passed.

## Install

- **Debian 13:** download the six `.deb`s and `SHA256SUMS`, check them and `sudo apt install ./f-*_0.18.1-1_amd64.deb` for all of f, or `./f-firewall-core_0.18.1-1_amd64.deb` alone for the firewall; then [host-firewall.md](host-firewall.md) or [install.md](install.md).
- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.1 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md) and [kubernetes.md](kubernetes.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.18.1#subdirectory=kubectl-f"`.
- **Images:** `ghcr.io/einheitdev/f:0.18.1` and `ghcr.io/einheitdev/f-compiler:0.18.1`, or `kruskowski/f:0.18.1` and `kruskowski/f:0.18.1-compiler` on Docker Hub, for amd64 and arm64, signed ([security.md § Verifying a release](security.md#verifying-a-release)).

## The files

| file | what it is |
|---|---|
| `f-firewall_0.18.1-1_amd64.deb` | all of f for Debian 13, the package that depends on the five below: `sudo apt install ./f-*_0.18.1-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
| `f-firewall-core_0.18.1-1_amd64.deb` | the firewall alone: `fwd`, `f-l7`, `fctl`, `fwl` ([install.md § Which packages](install.md#which-packages)) |
| `f-cli_0.18.1-1_amd64.deb` | `einheit-f`, `f-confd` and the system services they configure |
| `f-console_0.18.1-1_amd64.deb` | the web console and its terminal (needs `f-cli`) |
| `f-appliance_0.18.1-1_amd64.deb` | firstboot, updates, backups and the configuration's history (needs `f-console`) |
| `f-kubernetes_0.18.1-1_amd64.deb` | `f-cni`, `f-agent` and `kubectl-f`, for f's CNI on a node from Debian rather than from the chart |
| `f-firewall-0.18.1-Linux.tar.gz` | the same files as the `.deb`s, as a tree, without their dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
| `f-firewall-core-0.18.1.tar.gz` | the core's own source: builds with Debian's libraries and fetches nothing ([packaging/debian-core](../packaging/debian-core)) |
| `fwl-0.18.1-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
| `f-0.18.1.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version 0.18.1` |
| `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
