# Releasing f

How a release is made and checked, in order. A release is a commit that sets the version to `X.Y.Z`, checked on kind with images built exactly as the release workflow builds them, then tagged `vX.Y.Z`; the tag's workflow (`.github/workflows/release.yml`) tests, packages and publishes it. Every check below is a script in the repository, so the next release runs the same checks rather than rewriting them.

The checks run on one workstation with docker and kind. They never change the machine's network: every cluster is kind's, every client a container on kind's docker network. Each script deletes its cluster with `--delete`, and prints `PASS` or `FAIL` per check and exits 0 only when every one passed.

## 1. The release branch and its version

Branch `relXYZ` from master. Set the version to `X.Y.Z` where it is carried: `VERSION`, the chart's `version` and `appVersion` (`deploy/helm/f/Chart.yaml`) and, in the same file, the Artifact Hub annotations' image tags and `vA.B.C` links, the chart's [README.md](../deploy/helm/f/README.md) (its `--version` and `vA.B.C` links), the manifests' images (`deploy/k8s/f-cni.yaml`, and `deploy/k8s/f.yaml`, [container.md](container.md)'s firewall-per-node example, which names the latest release and so moves only at a release), `tests/e2e/kind_conformance.py`'s default images, the defaults [conformance.md](conformance.md)'s "Running it" names for them, and the version at the top of `packaging/debian-core/debian/changelog` (`X.Y.Z-1`; `ci/build.py core` builds the orig tarball of `VERSION`, and a test holds the two together) (CMake, fwl through its `fwl/fwl/VERSION` link and kubectl-f through `kubectl-f/kubectl_f/VERSION` read `VERSION`; the chart and the manifests carry it themselves). kubectl-f's default compiler image follows `VERSION`, so regenerate [its reference page](reference/kubectl-f.md) with `F_UPDATE_KUBECTL_F_REFERENCE=1 python3 -m pytest kubectl-f/tests/test_reference.py` (run in `kubectl-f/`); CI fails until the page names the new version. The packages' Debian revision (`F_DEB_REVISION`, `cmake/package_names.cmake`) is 1 at a release; it is raised only for a packaging change within one upstream version. `ci/build.py tag-check --release-tag vX.Y.Z` must pass on this commit: it refuses a `-dev` version. Chart.yaml cannot template, so its Artifact Hub metadata and the chart's README name a published release in full: between releases the latest one, at a release `X.Y.Z` (`grep -rn` for the previous release's version in `deploy/helm/f` finds them); `deploy/tests/test_helm_chart.py` fails on this commit until they say `X.Y.Z` and `vX.Y.Z`, so the tag's workflow cannot publish a chart that names the previous release's images or docs.

## 2. The images, as the release builds them

```sh
ci/build.py image --tag XYZrc
```

This builds `f:XYZrc` and `f-compiler:XYZrc` and runs each one's binaries. Every check below takes them as `--image docker.io/library/f:XYZrc --compiler-image docker.io/library/f-compiler:XYZrc`. If buildx cannot write its lock in `~/.docker`, point `DOCKER_CONFIG` at a writable directory.

## 3. The machine

kind needs more inotify instances than the default 128 for several clusters:

```sh
sudo sysctl fs.inotify.max_user_instances=512
```

Put it back to 128 when done. Check the disk (`df -h /var /tmp`): every cluster is a few GB, the conformance clusters more.

## 4. Every check: tests/e2e/release_check.py

```sh
tests/e2e/release_check.py --kind KIND --kubectl KUBECTL --helm HELM \
  --image docker.io/library/f:XYZrc \
  --compiler-image docker.io/library/f-compiler:XYZrc \
  --cache ~/.cache/f-conformance --prefix relXYZ --work WORK -j 2 \
  --proxy-image docker.io/library/f-e2e-haproxy:XYZrc
```

Run `tests/e2e`'s unit tests after committing the version: one reads the committed tree (`git archive HEAD`) and fails on a `VERSION` that differs from it. Give `--helm`, or the `ops-helm*` jobs are left out, and `--proxy-image`, or the `l7-proxy*` jobs are: an image in docker with Debian's `haproxy` at `/usr/sbin` (a root file system with it, `docker import`ed), which the job loads into its cluster. `--prefix` names the clusters (`relXYZ-<job>`); every job keeps its kubeconfig in `WORK/<job>`, so `~/.kube/config` is never touched. The quickstart's page usually changes with the release (below), so run the `quickstart` job alone first, fix the page until it passes, then the rest.

It runs every job below, two clusters at a time (`-j`). Do not run four: with four clusters at once on one workstation, etcd timed out (`etcdserver: request timed out`) and failed specs that passed alone. Each conformance cluster takes about 3.5 GB of disk under Docker's root: with less than about 8 GB free there, run `-j 1` (0.15.0's check took just under two hours that way). Each job logs to `<work>/<job>.log` and prints a `RESULT` line; `--list` prints every job's commands without running anything, and naming jobs runs only those, which is how a failed job is run again alone.

| job | what it checks |
|---|---|
| `conf-ds`, `conf-tun`, `conf-v6`, `conf-wg` | the upstream sig-network suites ([conformance.md](conformance.md)) on a dual-stack cluster, with `routing: tunnel`, IPv6-only, and with WireGuard; on `conf-ds` and `conf-wg` every agent also compares each incremental pass with a full translation (`F_VERIFY_INCREMENTAL=1`) and none may differ |
| `conf-dsr` | the suites with `nodeport-mode=dsr`, then `kind_dsr.py` |
| `cni`, `dualstack`, `encap`, `flows`, `fqdn`, `lb`, `masq`, `masq-ds`, `observe`, `services`, `socklb`, `socklb-tun` | each `tests/e2e/kind_*.py` script |
| `l7`, `l7-tun`, `l7-wg`, and with `--proxy-image` `l7-proxy`, `l7-proxy-tunwg` | `kind_l7.py`: f-l7 in the DaemonSet, FQDNPolicy's `tls` and FirewallPolicy's rules by name, natively, through the tunnel and with WireGuard; `kind_l7_proxy.py`: FirewallPolicy's `proxy to` to HAProxy by port, by name and by destination, beside FQDNPolicy's `tls`, natively and through the tunnel with WireGuard ([kubernetes.md § Handing connections to a proxy](kubernetes.md#handing-connections-to-a-proxy)) |
| `ops`, `ops-ds`, `ops-wg`, and with `--helm` `ops-helm`, `ops-helm-ds`, `ops-helm-kp` | `kubectl f install`, `status` and `connectivity test`, and the Helm chart with default values, plus on a cluster without kube-proxy the documented `api-host`, `api-port` and `nodeports=1` (kubernetes.md § With Helm, quickstart-kind.md); `ops-helm-kp` keeps kube-proxy |
| `gateway`, `gateway-tun` | `kind_gateway.py`: Gateway API `TLSRoute` passthrough served by f, natively and through the tunnel ([kubernetes.md](kubernetes.md#gateway-api-tls-passthrough)) |
| `upgrade`, `upgrade-wg` | `kind_upgrade.py`: the rolling upgrade from the previous release, natively and with WireGuard |
| `firewall` | `kind_firewall.py`: the FirewallPolicy regressions fixed in 0.12.0 |
| `lbpool` | `kind_lbpool.py`: a LoadBalancerPool on kind's own network with no MetalLB: addresses given and freed, reached from a container that is no node (ARP and neighbour discovery answered), `Local`, and failover when the announcer's pod is deleted and when its node is killed, timed |
| `ingress` | `kind_ingress.py`: ingress-nginx and Envoy Gateway installed from their releases' manifests, each behind a LoadBalancer address from f's pool and reached from a container that is no node: routing over HTTP and HTTPS, the client's address under `Local` and `Cluster`, node ports, source ranges, the admission webhook, the host network, the NetworkPolicies, FQDNPolicy and FirewallPolicies of `deploy/examples/ingress`, Gateway API TCP, TLS and UDP routes, and rolling restarts of the controller and of f under load ([ingress.md](ingress.md)) |
| `quickstart` | `kind_quickstart.py`: [quickstart-kind.md](quickstart-kind.md) as written |

The rest of this section is each new check on its own, as the driver runs it.

### The upgrade from the previous release

```sh
tests/e2e/kind_upgrade.py --kind KIND --kubectl KUBECTL --from A.B.C \
  --image docker.io/library/f:XYZrc \
  --compiler-image docker.io/library/f-compiler:XYZrc --delete
tests/e2e/kind_upgrade.py ... --routing tunnel --encryption wireguard
```

A dual-stack cluster with the previous release's manifest (`git show vA.B.C:deploy/k8s/f-cni.yaml`) and images, streams in both families through a ClusterIP, to a pod and through a NodePort from outside the cluster, then this tree's manifest with the new images. It fails if any stream drops its connection or pauses longer than `--max-gap` (1 s; each sends a line every 0.1 s), if any new connection from the roll on is refused, if a pod the NetworkPolicy refuses gets through at any time, if a connection half-closed on the old release cannot send after going quiet on the new one (conntrack's state byte), or if a Service made afterwards does not answer in both families. With WireGuard, every node must publish `f.einheit.dev/wireguard-handoff: on` and 30 s of the worker's wire must carry WireGuard and no stream byte in the clear. `<work>/summary.json` has every stream's longest gap, when it was, and the drops.

### FirewallPolicies that read conntrack

```sh
tests/e2e/kind_firewall.py --kind KIND --kubectl KUBECTL \
  --image docker.io/library/f:XYZrc \
  --compiler-image docker.io/library/f-compiler:XYZrc --delete
```

A host FirewallPolicy whose uplink block allows established flows first must not open a pod to clients outside the cluster that its deny-all NetworkPolicy refuses, and the documented `ssh-guard` (read from [kubernetes.md](kubernetes.md#firewallpolicy-policy-written-in-fwl)) must ban a client on the SSH pod's own node as it bans one on another node ([RELEASE_v0.12.0.md](RELEASE_v0.12.0.md), "Security fix"). `--release 0.11.0` runs the same against a released version: 0.11.0 fails checks 3 (the bypass) and 5 (the same-node client never banned), which shows the script still sees what it is for.

### Ingress controllers on f

```sh
tests/e2e/kind_ingress.py --kind KIND --kubectl KUBECTL \
  --image docker.io/library/f:XYZrc \
  --compiler-image docker.io/library/f-compiler:XYZrc --delete
```

ingress-nginx and Envoy Gateway at the versions the script pins (`INGRESS_NGINX`, `ENVOY_GATEWAY`), each installed from its release's manifest, which the script downloads once into `--cache` (default `<work>/manifests`) and checks against a digest. The nodes pull the controllers' images, and the load generator (fortio) is pulled by docker, so this job needs the network. It takes about ten minutes, two of them the nodes pulling ingress-nginx's image and three the two rolling restarts under load; Envoy Gateway's part is about one. It fails if a controller's Service gets no address from the pool, if a route does not reach its backend from outside the cluster, if the backend is not told the client's address under `externalTrafficPolicy: Local`, if the example NetworkPolicies break the controller or its webhook or let a bystander through, if a guard FirewallPolicy does not ban a source that opens forty connections at once (or bans one that opens eight), or if more than 1% of the requests sent during the controller's rolling restart, or more than 0.1% of those sent during f's, fail. `--kube-proxy` keeps kube-proxy, `--encryption wireguard` encrypts between the nodes, `--skip-envoy` runs ingress-nginx alone. When a controller's version is raised, raise the pin and the digest in the script and the versions in [ingress.md](ingress.md#verified) together.

### The quickstart as written

```sh
tests/e2e/kind_quickstart.py --kind KIND --kubectl KUBECTL \
  --image docker.io/library/f:XYZrc \
  --compiler-image docker.io/library/f-compiler:XYZrc --delete
```

Every `sh` block of the page in order, as written, compared with the `text` block after it. `kubectl f` is this tree's kubectl-f (the page's `pipx install` of the tag stands for it), blocks using `sudo` are skipped, and the cluster is named `--name`. The images are tagged with the release's names (`ghcr.io/einheitdev/f:X.Y.Z`) and loaded into the nodes right after the cluster is made, since a release's images are published only once it is tagged; the tags are removed at the end. A mismatch names the first expected line not printed; `<work>/transcript.md` has every block's output beside the page's. When the release changes what a command prints, the page is updated to it and the script run again until it passes as written. `--list` prints the blocks and what each must print without a cluster; `--ref vX.Y.Z` runs a tag's page and kubectl-f. Between releases master's page still pins the last release, and its kubectl-f is a `-dev` build the script refuses: `--ref vA.B.C --page docs/quickstart-kind.md` runs this tree's page against that release's kubectl-f and published images, as a reader of master's page would.

## 5. Write down what ran

- [conformance.md](conformance.md), "Results": the release check, newest first: the suites' table, the incremental comparisons, the scripts, the upgrade's numbers (roll time, longest gaps, connections, probes), the FirewallPolicy check before and after, the quickstart.
- `docs/RELEASE_vX.Y.Z.md`: the release notes; the workflow publishes this file as the release's page, so it must exist under that name. Link to other pages relatively, as everywhere in `docs/`: the workflow publishes the notes through `ci/release_notes.py`, which makes every relative link absolute at the tag (`https://github.com/einheitdev/f/blob/vX.Y.Z/docs/...`), because GitHub resolves a relative link on the release page without `docs/` (every link on v0.13.0's page was a 404). `ci/release_notes.py --tag vX.Y.Z --check` fails on a link to a file the tree does not have, and `ci/build.py tag-check` runs the same check, so the tag's workflow refuses such notes before it publishes anything. `ci/release_notes.py --tag vX.Y.Z` prints the page as it will be published. The notes end with what each release file is, so that a reader on the release page knows which one to take:

  ```markdown
  ## The files

  | file | what it is |
  |---|---|
  | `f-firewall_X.Y.Z-1_amd64.deb` | all of f for Debian 13, the package that depends on the five below: `sudo apt install ./f-*_X.Y.Z-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
  | `f-firewall-core_X.Y.Z-1_amd64.deb` | the firewall alone: `fwd`, `fctl`, `fwl` ([install.md § Which packages](install.md#which-packages)) |
  | `f-cli_X.Y.Z-1_amd64.deb`, `f-console_X.Y.Z-1_amd64.deb`, `f-appliance_X.Y.Z-1_amd64.deb`, `f-kubernetes_X.Y.Z-1_amd64.deb` | the CLI and `f-confd`, the web console, the appliance's services, the CNI from Debian |
  | `f-firewall-X.Y.Z-Linux.tar.gz` | the same files as a tree, without the packages' dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
  | `f-firewall-core-X.Y.Z.tar.gz` | the core's own source, which builds with Debian's libraries and fetches nothing ([packaging/debian-core](../packaging/debian-core)) |
  | `fwl-X.Y.Z-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
  | `f-X.Y.Z.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version X.Y.Z` |
  | `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
  ```
- [CHANGELOG.md](../CHANGELOG.md), in the [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) form: the entries under `## [Unreleased]` move into a new `## [X.Y.Z] - YYYY-MM-DD` section below it, dated the day of the tag, which ends with `Full notes: [docs/RELEASE_vX.Y.Z.md](docs/RELEASE_vX.Y.Z.md)`; `## [Unreleased]` stays, empty. At the bottom, `[X.Y.Z]: https://github.com/einheitdev/f/compare/vA.B.C...vX.Y.Z` goes above the previous release's line and `[unreleased]` becomes `.../compare/vX.Y.Z...HEAD`. One line per user-visible change, under Added, Changed, Deprecated, Removed, Fixed or Security; what an upgrader must act on goes under Changed or Removed. `ci/changelog.py --version X.Y.Z` checks the section's date, its notes link, its link reference and every relative link in the file, and `ci/build.py tag-check` runs the same check. Between releases, a change a user would notice adds its line under `## [Unreleased]`.
- The current-release pins at `vX.Y.Z`: the README's `kind.yaml` URL, its `pipx install`, Helm and package lines and its release links, and which release its conformance line ran; kubernetes.md's "This page describes" and "What is new in X.Y" lines, its install, Helm and manifest lines and its conformance line; kubernetes-internals.md's "What is new" line; quickstart-kind.md's "run as written against", `pipx install`, `kubectl f --version`, Helm line, status tables and `policy test`'s image, and anything it says of the release as still to come ("from X.Y"); gke.md's kubectl-f; install.md's package names, its host path's download URLs and its long path's `git clone --branch`; host-firewall.md's download URLs and package name; the FWL guide's wheel URL (`docs/fwl/README.md`); container.md's `docker run` images; observability.md's `f-agent status` sample; and what was marked "on master, not released" is now *since X.Y*. `grep -rn "A.B.C" README.md docs/*.md` for the previous version finds most of them, and `grep -rn "X\.Y\b" docs/*.md` what was written ahead of the release.

## 6. Tag, publish, and back to -dev

Merge the release branch into master, tag the merge `vX.Y.Z` (an annotated tag, as `v0.11.0` and `v0.12.0` are) and push master and the tag: the release workflow checks the tag against `VERSION`, the notes' links and CHANGELOG.md's section for the release, runs `ci/build.py test chart package`, publishes the packages with `docs/RELEASE_vX.Y.Z.md` (its links made absolute) as the release's page, pushes the chart to `oci://ghcr.io/einheitdev/charts` (packaged with CHANGELOG.md's section for the release as its `artifacthub.io/changes`, which Artifact Hub shows as the version's changes), builds and pushes the images for amd64 and arm64, and signs the chart and every image with cosign keyless (its `sign` job). `docker manifest inspect ghcr.io/einheitdev/f:X.Y.Z` answers once they are out, and [security.md's `cosign verify`](security.md#verifying-a-release) succeeds for each once they are signed. Then the next commit on master sets the next `-dev` version in the same files as step 1, but for those that keep naming the latest release: `deploy/k8s/f.yaml`, `kind_conformance.py`'s defaults, conformance.md's "Running it", and the chart's Artifact Hub annotations and README. After the release, master's quickstart is checked against the published release with `--ref vX.Y.Z --page docs/quickstart-kind.md` (section 4).

## Artifact Hub

Artifact Hub indexes the chart's OCI repository, `oci://ghcr.io/einheitdev/charts/f`, and shows each version's README, values, CRDs, links, changes and image scan from what the chart carries (`deploy/helm/f/Chart.yaml`'s `artifacthub.io/*` annotations, its README.md, and the changes `ci/build.py chart` adds). A version is shown as it was pushed, and a release's chart is never pushed again, so a fix to the metadata reaches Artifact Hub with the next release.

The repository's own metadata, [deploy/helm/artifacthub-repo.yml](../deploy/helm/artifacthub-repo.yml), carries the repository's ID from Artifact Hub's control panel (the repository was added there as kind Helm charts, URL `oci://ghcr.io/einheitdev/charts/f`). The `artifacthub` workflow ([.github/workflows/artifacthub.yml](../.github/workflows/artifacthub.yml)) pushes it whenever it changes on master, or when run by hand. By hand instead, with [oras](https://oras.land/) logged in to ghcr.io with a token that may write `einheitdev/charts/f` (`oras login ghcr.io`), from the repository's root:

```sh
cd deploy/helm
oras push ghcr.io/einheitdev/charts/f:artifacthub.io \
  --config /dev/null:application/vnd.cncf.artifacthub.config.v1+yaml \
  artifacthub-repo.yml:application/vnd.cncf.artifacthub.repository-metadata.layer.v1.yaml
```

The last line is longer than 80 columns because the media type is. `oras manifest fetch ghcr.io/einheitdev/charts/f:artifacthub.io` shows what is there. The tag `artifacthub.io` is not semver, so `helm` never takes it for a chart version. Push it again only when the file changes.
