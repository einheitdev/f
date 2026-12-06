# f 0.15.1

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fd`) that loads it, a CLI (`einheit-f`), a web dashboard, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.15.1 is a patch release with no change to the datapath, the agent, `kubectl f` or FWL: the code is 0.15.0's.** It exists so that the Helm chart carries its Artifact Hub metadata, which a chart only gets when it is pushed, and a release's chart is never pushed again ([releasing.md § Artifact Hub](releasing.md#artifact-hub)). Everything in [0.15.0's notes](RELEASE_v0.15.0.md) holds for 0.15.1.

## New in 0.15.1

- **The Helm chart on Artifact Hub.** The chart carries a README, its package page there (before you install, install with and without kube-proxy, values, uninstall, where the docs are), its category and license, links to this release's docs pinned at `v0.15.1`, the two CRDs with an example of each, the images Artifact Hub scans for the security report, and this release's changes from [CHANGELOG.md](../CHANGELOG.md). `deploy/helm/artifacthub-repo.yml` is the repository's own metadata.
- **The website, [einheit.dev](https://einheit.dev):** the docs, install, benchmarks and changelog, built from this repository (`site/`).
- **f 0.15.0 against upstream Cilium 1.20.5 on GKE**, the 0.9.0 comparison repeated with the release as a stranger installs it: faster on one node on every cluster, a lower median latency and a 4.7-16.9% higher connection rate across nodes than Cilium without Hubble, but a higher p99 latency in three of four runs on one pair of clusters; Services programmed in about half the time, and 34.5-37.3% of Cilium's memory (61.6% with WireGuard). [performance.md § f 0.15.0 against upstream Cilium](performance.md#f-0150-against-upstream-cilium), with where f loses; the raw results in [perf-data/cni-gke-cilium-2026-12-05.json](perf-data/cni-gke-cilium-2026-12-05.json).
- **Governance:** [CONTRIBUTING.md](../CONTRIBUTING.md), [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) (Contributor Covenant 2.1) and [GOVERNANCE.md](../GOVERNANCE.md), and issue and pull request templates.

## Conformance

The release check was run again in full on images built exactly as this release's, though the code is 0.15.0's. On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |
| dual-stack, `nodeport-mode: dsr` | 46/0 | 47/0 | 22/0 |

Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent also compared each of its incremental passes with a full translation (`F_VERIFY_INCREMENTAL=1`): 4,459 comparisons, every one equal. Every one of f's kind end-to-end scripts passed on the same images, the Helm chart's installs among them, as did the quickstart as written and the upgrade from 0.15.0 ([conformance.md](conformance.md#results)). GKE and EKS were not run again: [0.15.0's runs](conformance.md#0150-as-released) stand for the same code.

## Upgrading from 0.15.0

- **Nothing changes in the cluster but the images' tags.** `kubectl f install` of this release's `kubectl f`, `helm upgrade --version 0.15.1` with your values file, or `kubectl apply -f deploy/k8s/f-cni.yaml` of this release: the DaemonSet, the ConfigMap, the CRDs and the chart's templates and values are 0.15.0's, so the only change is the images, `ghcr.io/einheitdev/f:0.15.1` and `f-compiler:0.15.1`, built from 0.15.0's code, and the one rolling restart they bring. Nothing to edit, no setting added or refused, no output changed. Verified on kind, applying this release's manifest with release-built images over 0.15.0 as released, natively routed (roll 28.4 s) and on a dual-stack WireGuard cluster (28.1 s): streams through a ClusterIP, to a pod's address and through a NodePort from outside the cluster, in both families, ran through the roll with no connection lost and no pause over 0.11 s, and every new connection from the roll on was answered.
- **Upgrading from 0.14.0 or earlier**, follow [0.15.0's notes](RELEASE_v0.15.0.md#upgrading-from-0140): everything there applies to 0.15.1.
- **Rolling back to 0.15.0** is the same upgrade the other way ([kubernetes.md § Rolling back](kubernetes.md#rolling-back)).

## Install

- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.15.1 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md), [docs/kubernetes.md](kubernetes.md), [docs/gke.md](gke.md) and [docs/eks.md](eks.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.15.1#subdirectory=kubectl-f"`.
- **Host firewall:** `sudo apt install ./f-firewall_0.15.1-1_amd64.deb` (Debian 13), then [host-firewall.md](host-firewall.md) or [docs/install.md](install.md).
- **Images:** `ghcr.io/einheitdev/f:0.15.1` and `ghcr.io/einheitdev/f-compiler:0.15.1`, or `kruskowski/f:0.15.1` and `kruskowski/f:0.15.1-compiler` on Docker Hub, for amd64 and arm64.

## The files

| file | what it is |
|---|---|
| `f-firewall_0.15.1-1_amd64.deb` | the firewall for Debian 13: `sudo apt install ./f-firewall_0.15.1-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
| `f-firewall-0.15.1-Linux.tar.gz` | the same files as a tree, without the package's dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
| `fwl-0.15.1-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
| `f-0.15.1.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version 0.15.1` |
| `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
