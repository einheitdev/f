# f 0.17.0

f is an eBPF/XDP firewall and a Kubernetes CNI. It consists of a policy language (FWL) compiled to BPF, a daemon (`fwd`, run as `fd.service`) that loads it, a CLI (`einheit-f`), a web console, and, for clusters, `f-cni`, `f-agent` and `kubectl f`. **0.17.0 makes f an appliance you can run from a browser**: the console is on the LAN over HTTPS with a first-run setup and can now change everything it shows on a packaged box (in 0.16 it could change nothing there); the box updates itself with a confirm window and the way back, backs itself up, keeps its configuration's history in git, ships its logs, serves Prometheus, and hands SSH to each person's own key and role. The CLI changes the box the way the console does, through a candidate, a check and a confirm window. DHCP is complete enough to replace a router's. FWL gains `reject`, idle timeouts by kind of flow and policies in several files. And **f is six Debian packages now**, with the daemon's program renamed from `fd` to `fwd`: read [Upgrading](#upgrading-from-0160) before you upgrade a box. The Kubernetes side changed little: the images carry `fwd` and the chart and manifests run it.

## New in 0.17.0

### Packages

- **Six packages instead of one** ([install.md § Which packages](install.md#which-packages)). `f-firewall-core` is the firewall alone (`fwd`, `fctl`, `fwl`, their units and manual pages) and depends on nothing but `clang`, `libbpf-dev` and `fwl`'s Python libraries. `f-cli`, `f-console`, `f-appliance` and `f-kubernetes` are einheit's packages around it, and `f-firewall` is the package that depends on all of them, so a box with `f-firewall` upgrades to all six by itself. Each package's scripts restart only its own units.
- **The daemon's program is `/usr/bin/fwd`.** `/usr/bin/fd` is Debian's `fdclone`'s. The unit is still `fd.service`, the journal still says `fd`, and the documentation still calls the service `fd`.
- **The core builds on its own**, from Debian's libraries and fetching nothing (`-DF_CORE_ONLY=ON`), from its own source tarball `f-firewall-core-0.17.0.tar.gz`, which this release publishes, with Debian packaging in [packaging/debian-core](../packaging/debian-core). It is meant for Debian itself; it is not there yet.

### The appliance

- **The console is on the LAN, over HTTPS, with a first-run setup** ([install.md § Reaching the console](install.md#5-reaching-the-console)). It listens on the LAN's address, never the uplink's, with a certificate the box makes; the first visit asks for a setup code the box shows on its own console. **An appliance nobody provisioned is a gateway**: uplink on DHCP, LAN on `192.168.0.1/24` with a DHCP server and a DNS forwarder, the console at `https://192.168.0.1/`.
- **The appliance updates itself** ([install.md § Updating](install.md#updating)): `einheit-f update check`, `apply`, `confirm`, `rollback`, `channel stable|testing` and Settings › Updates. An update is refused while a change waits, keeps the installed packages as the way back, backs up `/etc/f` and the console's state, installs, checks the box and waits to be confirmed; a failed check or an expired window puts the old version and `/etc/f` back by itself. f's packages are held, so `apt upgrade` and unattended-upgrades leave them alone. See [Known issues](#known-issues): the repository this reads from is not published yet.
- **The box backs itself up** daily, weekly or after every confirmed change, keeps the last N or N days, and the console downloads a backup and puts one back into the candidates ([install.md § Backups](install.md#backups)).
- **The configuration's history in git** (`/var/lib/f/config.git`), one commit per confirmed change with its author, optionally pushed to a remote, and a commit restored into the candidates ([howto](howto/keep-the-configuration-in-git.md)).
- **SSH with each person's own key and console role** ([security.md § SSH on an appliance](security.md#ssh-on-an-appliance)): sshd's port, passwords and root login from `system.yaml`, each console user's keys, and a login lands in `einheit-f` with that user's role.
- **Logs**: `show log` and `log explore` in the CLI, Settings › Logs in the console, retention limits that are said before they are reached, and shipping per collector over UDP, TCP or TLS as legacy, RFC 5424 or JSON lines ([observability.md § Log shipping](observability.md#log-shipping)).
- **Prometheus on the appliance**: `f-metrics` serves the box's ports, zones' verdicts, conntrack by kind, NAT, tables, DHCP, the clock, confirm windows and the update state ([observability.md § On an appliance](observability.md#on-an-appliance)).
- **Feature switches**: a profile (`appliance`, `host`, `kubernetes`) and per-feature overrides in `/etc/f/features.yaml`, root's, decide what a box does at all ([reference/features.md](reference/features.md)).
- **Change rules**: what a change must have gone through before the box applies it (a review, passing tests, a comment, a window's length), set by an admin, and for a system change judged by `f-confd` itself, not only by its clients ([reference/change-rules.md](reference/change-rules.md)).

### The console

[dashboard.md](dashboard.md) describes all of it.

- **It changes what it shows, on a packaged box.** The console hands `fd` the policy and `f-confd` the system configuration as text over their sockets, and writes only its own state directory. Every editing page was read-only on an installed box in 0.16.
- **New pages**: DHCP, Leases (live), DNS with host records, NTP, routes, remote logging, Port forwards, Diagnostics (ping, traceroute, DNS lookup, the neighbour table), Logs, Backup, Updates, My account (password, SSH keys, preferences, terminals) and Settings › Access (users and roles, the certificate, the SSH server).
- **The policy in several files**: the Editor has a tab per file, the builder writes each edit into the file it belongs in, and Split by zone and One file turn one form into the other. FWL can be pasted or typed into the rule builder.
- **A year of history** on disk, across restarts: a day by the second, thirty days by the minute, a year by the hour.
- Typed fields refused where they are typed, numbers written the way you read them, and every search field can be cleared.

### The CLI

- **`einheit-f` changes the box the way the console does** ([howto/change-something-safely.md](howto/change-something-safely.md)): a candidate, `check`, `test`, an apply with a confirm window, and `confirm`, `rollback now` or `extend`. **A `set` verb outside `configure` now opens a 5 minute window**: a script that makes a change must run `einheit-f confirm` after it, or the change reverts.
- **`| grep`, `| head`, `| tail`, `| count`, `| less`, `| more`** after any command, and a `help` that is one screen of where to start.
- An operator may do from the CLI what the console lets an operator do.

### The firewall

- **`reject`**: a `drop` that tells the sender, with a RST, an ICMP port unreachable or "administratively prohibited", for IPv4 and IPv6 ([FWL_V04_SPEC.md](FWL_V04_SPEC.md)).
- **Idle timeouts by kind of flow**: a day for an established TCP session, 60 s for a SYN nobody followed up, 10 s for a closed one, 60 s for one-way UDP and 300 s for a UDP stream, where one timeout of 300 s ended every quiet SSH session through the box. Above 60% of capacity every timeout shrinks; `clear conntrack` forgets one flow or all ([reference/cli.md](reference/cli.md#tracked-flows-and-their-idle-timeouts)).
- **A policy in several files**: `/etc/f/policy` with `main.fw` and the files its `import` lines name ([FWL_V04_SPEC.md § Policy directories](FWL_V04_SPEC.md#policy-directories-a-unit-in-several-files)).
- **DHCP, complete enough to replace a router's**: several pools, a prefix as a range, reservations, a gateway other than the box, NTP, a domain and search list, options, and DNS host records ([howto/serve-dhcp-on-a-zone.md](howto/serve-dhcp-on-a-zone.md)).

### Fixed

- **The packaged console could change nothing** (above), and **`fd` could write nothing under `/etc/f` when started by its own unit**: `set log level` was not persisted, `set change-rule` failed and a confirmed reload that carried the policy text was refused.
- **`no forward <zone> tcp 80` took the forward of port 8080 with it**, and left its comment behind.
- **A masquerading zone follows the uplink's address** when its lease changes.
- A DHCP server no longer hands out the box as DNS server where the box answers no DNS; `no address` removes the address it names, of either family.

[CHANGELOG.md](../CHANGELOG.md) has every change.

## Conformance

On kind, with the upstream Kubernetes v1.37.0 sig-network e2e suites, f as the only CNI and no kube-proxy, using images built exactly as this release's:

| cluster | NetworkPolicy | Services | DualStack |
|---|---|---|---|
| dual-stack, native routing | 46/0 | 47/0 | 22/0 |
| dual-stack, `routing: tunnel` | 46/0 | 47/0 | 22/0 |
| IPv6-only | 46/0 | 47/0 | – |
| dual-stack, tunnel, `encryption: wireguard` | 46/0 | 47/0 | 22/0 |
| dual-stack, `nodeport-mode: dsr` | 46/0 | 47/0 | 22/0 |

Every spec passed on the first run. On the natively routed and the WireGuard clusters every agent also compared each of its incremental passes with a full translation (`F_VERIFY_INCREMENTAL=1`): 4,459 comparisons, every one equal. Every one of f's kind end-to-end scripts passed on the same images, among them the Helm chart's installs, the upgrade from 0.16.0, f's own LoadBalancer addresses (failover in 0.37 s when the announcer's pod was deleted and 3.52 s when its node was killed) and the ingress controllers (32 of 15,000 requests failed during the controller's rolling restart, none of 20,000 during f's). The quickstart as written passed on its second run; the first failed on the order of a line of standard error and one of standard output, as 0.16.0's did, and the page no longer prints the line ([conformance.md](conformance.md#results) has each job). GKE and EKS were not run again: their last runs are [0.15.0's](conformance.md#0150-as-released).

The packages were checked on KVM guests of the official Debian 13 cloud image: the upgrade from 0.16.0 and the updater, below.

## Upgrading from 0.16.0

**The firewall and the appliance (the `.deb`s)**

- **0.16 has no updater, so the way to 0.17.0 is apt**: download the six `.deb`s, check them, and `sudo apt install ./f-*_0.17.0-1_amd64.deb`. The new packages take over `f-firewall`'s files (each Replaces and Breaks `f-firewall (<< 0.17.0~dev-2)`), `f-firewall` becomes the package that depends on them, and nothing has to be removed first. `fd` is restarted once, so that it runs `/usr/bin/fwd` and may write `/etc/f`; the package says so as it does it. With `on_stop: detach` (the default) the box fails closed meanwhile.
- **Verified on a KVM guest** of the official Debian 13 cloud image, from the `f-firewall_0.16.0-1_amd64.deb` of the 0.16.0 release, provisioned and with a console account made the 0.16 way, to this release's six packages: the policy was off the LAN port for about 0.2 s and at no sample did the box forward without it, the same bundle came back on both ports, the policy file was untouched, `fd`, `f-confd` and the console ran, the console moved to the LAN over HTTPS by itself, the old account logged in, and a policy change applied, confirmed and expired from the console (35 checks). A second guest went on from there with the updater against a local repository signed with a test key: an update refused while a policy change waited, one installed from the console and confirmed (0.1 s off the port), one whose `fwd` does not start, rolled back by the health check (9.7 s off the port, never forwarding unfiltered), and one nobody confirmed, rolled back at its deadline with `/etc/f` exactly as before (59 checks).
- **From now on the appliance updates itself** (`einheit-f update`, Settings › Updates), and f's packages are held: `apt upgrade` leaves them alone. Do not upgrade an appliance with apt after this one; see [Known issues](#known-issues) for the repository.
- **`/usr/bin/fd` is gone.** A script or a unit of your own that runs it runs `/usr/bin/fwd` instead; `fd.service`, `fctl` and the journal's `fd` are unchanged.
- **A `set` verb outside `configure` opens a 5 minute confirm window** in `einheit-f`. A script that changes the box must run `einheit-f confirm` after it, or the change reverts.
- **The console moves to the LAN over HTTPS** after the upgrade (it listened on loopback in plain HTTP), on the address of the first zone whose policy admits TCP 443 and that no zone leaves through. Accounts made with `einheit-f set ui user` stay. A box with no account gets a setup code on its own console.
- **Going back to 0.16.0 was not walked.** The packages of this release Break the single `f-firewall` of 0.16, so apt removes them when 0.16.0's package is installed again with `--allow-downgrades`; 0.16 reads nothing 0.17 adds to `/etc/f` (the change rules, the features, a policy directory), so keep a copy of `/etc/f` from before the upgrade to put back with it.

**Kubernetes**

- **`kubectl f install` of this release's `kubectl f`**, `helm upgrade --version 0.17.0` with your values file, or `kubectl apply -f deploy/k8s/f-cni.yaml` of this release. Nothing to edit, and no setting is added or refused. Verified on kind, applying this release's manifest with release-built images over 0.16.0 as released, natively routed (roll 28.9 s) and on a dual-stack WireGuard cluster (29.3 s): streams through a ClusterIP, to a pod's address and through a NodePort from outside the cluster, in both families, ran through the roll with no connection lost and no pause over 0.11 s, and every new connection from the roll on was answered (1,788 and 1,794).
- The `fd` container runs `/usr/bin/fwd` from this release's image; the container's name is still `fd`, and so are the logs' and `kubectl f status`'s.

## Known issues

- **The update repository is not published yet.** `https://einheit.dev/repo` answers 404 until its signing key exists, and this release's packages carry no repository key, so `einheit-f update check` says there is none instead of trusting anything. Until then an appliance is upgraded by hand with apt, as above; the updater, its window and its rollbacks were verified against a local repository signed with a test key.
- **The console's sessions are held in memory**: an update, which restarts the console, signs everybody out.
- **The new appliance parts were verified on KVM guests** of the official Debian 13 cloud image and in containers, not on a physical board.
- **A pod's `hostPort` is not served**, f speaks **no PROXY protocol**, and its LoadBalancer addresses are **layer 2 only**, as in [0.16.0](RELEASE_v0.16.0.md#known-issues).

The console's own limits are in [dashboard.md § Known limits](dashboard.md#known-limits).

## Install

- **Debian 13:** download the six `.deb`s and `SHA256SUMS`, check them and `sudo apt install ./f-*_0.17.0-1_amd64.deb` for all of f, or `./f-firewall-core_0.17.0-1_amd64.deb` alone for the firewall; then [host-firewall.md](host-firewall.md) or [install.md](install.md).
- **Kubernetes:** `kubectl f install --platform kind|gke|eks`, or `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.17.0 -n kube-system` (without kube-proxy also `--set-string config.api-host=... config.api-port=... config.nodeports=1`, [kubernetes.md § With Helm](kubernetes.md#with-helm)), or `deploy/k8s/f-cni.yaml`; see the [quickstart](quickstart-kind.md) and [kubernetes.md](kubernetes.md).
- **kubectl f:** `pipx install "git+https://github.com/einheitdev/f@v0.17.0#subdirectory=kubectl-f"`.
- **Images:** `ghcr.io/einheitdev/f:0.17.0` and `ghcr.io/einheitdev/f-compiler:0.17.0`, or `kruskowski/f:0.17.0` and `kruskowski/f:0.17.0-compiler` on Docker Hub, for amd64 and arm64, signed ([security.md § Verifying a release](security.md#verifying-a-release)).

## The files

| file | what it is |
|---|---|
| `f-firewall_0.17.0-1_amd64.deb` | all of f for Debian 13, the package that depends on the five below: `sudo apt install ./f-*_0.17.0-1_amd64.deb`, then [host-firewall.md](host-firewall.md) |
| `f-firewall-core_0.17.0-1_amd64.deb` | the firewall alone: `fwd`, `fctl`, `fwl` ([install.md § Which packages](install.md#which-packages)) |
| `f-cli_0.17.0-1_amd64.deb` | `einheit-f`, `f-confd` and the system services they configure |
| `f-console_0.17.0-1_amd64.deb` | the web console and its terminal (needs `f-cli`) |
| `f-appliance_0.17.0-1_amd64.deb` | firstboot, updates, backups and the configuration's history (needs `f-console`) |
| `f-kubernetes_0.17.0-1_amd64.deb` | `f-cni`, `f-agent` and `kubectl-f`, for f's CNI on a node from Debian rather than from the chart |
| `f-firewall-0.17.0-Linux.tar.gz` | the same files as the `.deb`s, as a tree, without their dependencies: [install.md § What the release publishes](install.md#what-the-release-publishes) |
| `f-firewall-core-0.17.0.tar.gz` | the core's own source: builds with Debian's libraries and fetches nothing ([packaging/debian-core](../packaging/debian-core)) |
| `fwl-0.17.0-py3-none-any.whl` | the policy compiler alone, to `pip install` on a laptop or in CI: [the FWL guide](fwl/README.md#before-you-start) |
| `f-0.17.0.tgz` | the Helm chart, the same as `oci://ghcr.io/einheitdev/charts/f --version 0.17.0` |
| `SHA256SUMS` | `sha256sum -c --ignore-missing SHA256SUMS` checks what you downloaded |
