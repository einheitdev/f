# f's security posture on Kubernetes

What f runs on each node, with which privileges and why; what it may do through the Kubernetes API; what it exposes on the network; and what you can and cannot verify about the images. This is the page a security review asks for first. It describes the DaemonSet as `deploy/k8s/f-cni.yaml`, the Helm chart and `kubectl f install` render it (*since 0.15*; the three are held to each other by `deploy/tests/test_helm_chart.py`). How to report a vulnerability, and which versions get fixes: [SECURITY.md](../SECURITY.md).

In short: f is a CNI and a datapath, so like every CNI it runs privileged on every node, on the host network, as root. What it does not need, it does not take: the agent, which talks to the API, runs with three capabilities and no privilege escalation; RBAC is read-only except for its own Node, Events and two ConfigMaps; the one network port it opens is read-only and can be bound to one address or turned off. The images are not yet signed and carry no SBOM.

## The pod

One DaemonSet, `kube-system/f`, one pod per node, every node: it tolerates every taint (`operator: Exists`), because a node has no pod network until f has run on it.

| | value | why |
|---|---|---|
| `hostNetwork` | `true` | f configures the node's own network: it attaches to the uplink, adds routes and devices, and its metrics port is the node's |
| `dnsPolicy` | `Default` | the node's resolver: `api-host` may be a name to resolve before the cluster's DNS works |
| `priorityClassName` | `system-node-critical` | evicting it leaves the node without a working CNI |
| `serviceAccountName` | `f-agent`, token mounted | the agent and its init containers read the API (RBAC below); `fd` does not use the token |

## Each container

Five containers, in two images: `ghcr.io/einheitdev/f` (`fd`, `f-cni`, no compiler) and `ghcr.io/einheitdev/f-compiler` (`f-agent`, the compiler it runs, `kubectl-f`).

| container | image | runs as | privileges | why |
|---|---|---|---|---|
| `install-cni` (init) | f | root | none beyond root | copies `f-cni` (and `loopback`, where the node has none) into the node's CNI plugin directory; root to write there |
| `mount-bpffs` (init) | f | root | `privileged` | mounts a BPF filesystem on the node's `/sys/fs/bpf` where there is none, shared back to the node (Bidirectional), so pinned maps outlive the pod. Mounting needs `CAP_SYS_ADMIN` and Bidirectional propagation needs a privileged container |
| `wireguard` (init) | f-compiler | root | `privileged` | only with `encryption: wireguard` (below): makes the WireGuard device and turns reverse-path filtering off on it alone, which writes `/proc/sys/net`, read-only in an unprivileged container |
| `bootstrap` (init) | f-compiler | root | `allowPrivilegeEscalation: false`, every capability dropped | compiles the empty starting policy into the node's state directory, so `fd` has a bundle to load at its first start |
| `fd` | f | root | `privileged` | the datapath: loads BPF programs and maps and attaches them to every pod's veth, the uplink and the node's cgroup (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_SYS_RESOURCE`), writes `net.ipv4.ip_forward`, and needs Bidirectional propagation for the BPF filesystem ([container.md](container.md)) |
| `agent` | f-compiler | root | `allowPrivilegeEscalation: false`; every capability dropped but `NET_ADMIN`, `NET_RAW` and `DAC_OVERRIDE` | watches the API and drives `fd`. `NET_RAW`: the packet sockets that answer ARP and neighbour solicitations for LoadBalancerPool addresses ([loadbalancer.md](loadbalancer.md)), opened only while a pool exists. `NET_ADMIN`: routes to other nodes' pods, the VXLAN and WireGuard devices and their rules. Root and `DAC_OVERRIDE`: `fd`'s control socket is `0600` root, and the CNI configuration and plugin directories are root's. It loads no BPF itself: `fd` is the only writer of the maps |

**The `wireguard` init container.** It is the only privileged container in the compiler image. *Since 0.15* the chart and `kubectl f install` render it only when `encryption: wireguard` is set, so a cluster without encryption runs no privileged compiler-image container. The manifest `deploy/k8s/f-cni.yaml` still has it, so that turning encryption on by editing its ConfigMap keeps working; there, without encryption, it exits at once having done nothing. Through 0.14 every install had it.

**What runs as root.** Every container: f's work is the node's network. Two of them (`bootstrap`, `agent`) cannot gain privileges and hold at most three capabilities; three (`mount-bpffs`, `wireguard`, `fd`) are privileged.

**Not set:** `readOnlyRootFilesystem` (the agent compiles into `/tmp`, an `emptyDir`, and `fd` writes its state through hostPath; neither writes its own image's filesystem, but this is not enforced), seccomp and AppArmor profiles beyond the runtime's default (privileged containers run unconfined).

## Host paths

| node path | mounted in | access | what for |
|---|---|---|---|
| `/sys/fs/bpf` | `mount-bpffs`, `fd` | read-write, Bidirectional | the BPF filesystem: f's pins under `/sys/fs/bpf/f` |
| `/sys/fs/cgroup` | `fd` (at `/host/sys/fs/cgroup`) | read-write | the node's cgroup v2 root, where `fd` attaches the socket-level Services programs |
| `/var/lib/f` | `bootstrap`, `fd`, `agent` | read-write | f's state: compiled bundles, table files, the WireGuard private key (`/var/lib/f/wireguard/private.key`, `0600`) |
| `/run/f` | `fd`, `agent` | read-write | `fd`'s control socket (`0600` root: [the control socket](#the-control-socket)), which `f-cni` on the node uses |
| `/opt/cni/bin` (`cniBinDir`) | `install-cni`, `agent` | read-write | the `f-cni` plugin, put in place at start and removed on uninstall |
| `/etc/cni/net.d` (`cniConfDir`) | `agent` | read-write | f's CNI configuration, `05-f.conflist` |

Anyone root on a node can drive `fd` through `/run/f/control.sock`, as they could drive any CNI's agent; nothing off the node can.

## The control socket

`/run/f/control.sock` is the whole access control on `fd`, on a node and on an appliance alike. `fd` checks no role on any command: whoever can open the socket can load a policy, change a table or stop the daemon. The roles `einheit-f` and the dashboard show are checked in those programs, which are the caller's own process, so they order what an operator is offered and do not limit what a local user can send. Being able to open the socket is root on the firewall. `f-confd`'s sockets (`/run/f/confd.sock`, `/run/f/confd.pub`), through which `apply system` changes the box's addresses and services, are granted the same way, by the same key.

Who can open it is the file's owner, group and mode, which `fd` sets when it binds, from `control_group` in `fd.yaml`:

| `fd.yaml` | the socket | who reaches `fd` |
|---|---|---|
| no `control_group` key, and the box has a group `f-control` | `0660 root:f-control` | root, and members of `f-control` |
| no `control_group` key, and no such group | `0600 root:root` | root |
| `control_group: ""` | `0600 root:root` | root |
| `control_group: <name>` | `0660 root:<name>` | root, and members of `<name>`; `fd` refuses to start if the group does not exist |

**On Kubernetes** it is the second row: the images have no `f-control` group and the manifests name no `control_group`, so the socket is `0600` root, and the containers that use it (`agent`, and `f-cni` on the node) run as root.

**On a packaged box** (the `.deb`, or an image built from the same set) it is the first row, *since 0.16*. The package creates `f-control` as a system group with no members (`postinst`, and `/usr/lib/sysusers.d/f.conf` for a box built from an image). The only thing it lets in is its own dashboard: `einheit-f-ui.service` runs as `www-data` with `SupplementaryGroups=f-control`, so that one process has the group and the `www-data` account does not; a web server running as `www-data` on the same box cannot open the socket. Through 0.15 the socket was `0600` root on these boxes too, and the packaged dashboard, which does not run as root, could not reach `fd` at all: it logged in and then reported the daemon disconnected.

What that means for the dashboard: it holds full control of the firewall, not read access, whatever its pages offer. [The web console](#the-web-console) says what that authority is, how it is reached and what stands in front of it.

To let a person run `einheit-f` and `fctl` without `sudo`, add them to the group (`sudo usermod -aG f-control <user>`), knowing that this makes them root on the firewall: there is no smaller grant. `set ui user`, which writes `/etc/f/ui-users` itself, still needs root for the file. Do not add `www-data` to it. To let nobody in but root, set `control_group: ""` and restart `fd` and `f-confd`; the dashboard then logs `permission denied` and has nothing to show.

An upgrade from 0.15 does not restart `fd`, so the package hands the running daemons' sockets to the group itself, unless `fd.yaml` already says anything about `control_group`, and restarts the dashboard if it was running.

## The web console

On an appliance (the `.deb`, or an image built from the same set) the console is `einheit-f-ui.service`. This section is what a review of it needs: who it runs as, what it may write, what it can make the two daemons do, how it is reached and how its first account is made.

### What it runs as, and what it may write

`www-data`, with the supplementary group `f-control` (on the unit, not on the account), one capability (`CAP_NET_BIND_SERVICE`, for ports 443 and 80), `NoNewPrivileges`, and `ProtectSystem=strict`: the whole file system is read-only to it except `/var/lib/f/ui` (`StateDirectory=f/ui`, mode `0750`), its own state: each user's candidates, the record of the pending change, the change log and preferences. It has a private `/tmp` and sees no home directory.

**It writes nothing under `/etc/f`.** *Since 0.19* every change it makes is text handed to a daemon over that daemon's socket, and the daemon decides what is written:

| what changes | who writes it | how the console asks |
|---|---|---|
| `/etc/f/rules.fw` and `/etc/f/tests/*.pkt` | `fd` | the confirmed reload (`kReloadProgConfirmed`) carries the text (`files`, `remove`); `fd` keeps what the files held and puts it back on a failed compile, a revert and the deadline |
| a writable table's file | `fd` | the table opcodes, as before |
| `/etc/f/change-rules.yaml`, `/etc/f/fd.yaml` | `fd` | `kChangeRules`, `kSetConntrack`, as before |
| `/etc/f/system.yaml` and what is generated from it | `f-confd` | `stage_system` takes the text; the commit names its digest |
| `/etc/f/ui-users`, the first account only | `f-confd` | `ui_setup`, with the box's one-time setup code |
| `/etc/f/tls/console.crt`, `console.key` | `f-confd` | `ui_tls_install` |

Through 0.18 the console wrote `rules.fw`, the tests and `system.yaml` itself, and took `einheit-f`'s configure lock in `/var/lib/f/policy`. The packaged unit never let it: it had no state directory and no write access to `/etc/f`, so on every installed box every page that changes something was read-only, while every test ran the console as root and passed. The tests now run it as the unit does ([dashboard.md § Testing it](dashboard.md#testing-it)).

### What its user can make the daemons do

Whoever controls the console's process (a logged-in admin through its pages, or an attacker who has taken the process over) has what the group `f-control` has. That is, and was before 0.19, **full control of the firewall**: load any policy, change any table, stop `fd`, and change the box's addresses, zones and services through `f-confd`. 0.19 does not make that smaller. What it changes:

- **Nothing in a request is a path the caller chooses, except within the policy's own directory.** `fd` writes only a `.fw` file directly in the policy's directory and a `.pkt` file in its `tests/` (`IsPolicySourcePath`), at most 8 MiB in one request. `f-confd`'s three verbs name no path at all: the one system configuration, the one accounts file, the one certificate.
- **Size caps, before anything is parsed:** 1 MiB for a system configuration, 64 KiB each for a certificate chain and a key, 4 MiB for a policy candidate in the console.
- **Checked before anything is replaced, where the daemon can check:** a system configuration is parsed and validated on this box (the model's rules and the feature switches) before it is kept, and again at the apply; a certificate and key must parse, belong together and not have expired. A policy is the exception, said plainly: `fd` writes the file, compiles it, and puts the previous text back if the compile fails. The running policy never changes for a text that does not compile, and the console runs `fwl check` on its copy first, but for the length of a compile the file holds text nobody has validated.
- **`f-confd` holds the change rules itself.** Through 0.18 `review`, `comment`, `confirm-required` and the window's range were checked for a system change by the two clients only, so a request made by hand was held to nothing. The daemon now judges every apply (`SystemCommitGuard`), from what it knows itself (whether there is a window, and its length) and what the client says of the rest.
- **The first account is not the console's to make.** `ui_setup` creates one admin, on a box that has none, for a caller that names the setup code. A process that has the socket and not the code can make no account; once an account exists the verb refuses whatever it is told.

What it does **not** fix: `fd` and `f-confd` still check no role. The roles (viewer, operator, admin) are the console's own, checked on every route in the console's process, so they bind a person using the pages and not a process that has the socket. A stolen `www-data` with the group is root on the firewall, as before. Two smaller things a holder of the socket can do that are new: fill `/var/lib/f/confd/snapshots` with staged configurations (each is validated and at most 1 MiB; nothing prunes them), and replace the console's certificate.

### How it is reached

**HTTPS, on one management address.** The unit starts it with `--bind management`: the address of the first zone whose policy admits TCP 443 and that no other zone leaves through (`redirect to`). That is the LAN of the policy firstboot generates; it is never the uplink, whatever the uplink admits. On an appliance nobody provisioned that LAN is the factory gateway's, `192.168.0.1/24` on the second port ([install.md](install.md#4-what-you-get)): the console is on a network the box itself made, behind the setup code, and the first port, the uplink, admits nothing for management. A policy that names no uplink at all (a host firewall with every port in one zone, a box nobody provisioned) has not said which side is the outside, and the console stays on loopback, as it does when the `console-lan` feature is off (`/etc/f/features.yaml`; off in the `host` and `kubernetes` profiles). It binds one address, not every management address: a second management zone is reached by naming its address in a drop-in (`--bind <address>`). It looks again every ten seconds and starts over when the answer changes.

**The certificate** is self-signed, made by `f-confd` at its first start: a P-256 key in `/etc/f/tls/console.key` (`0640 root:www-data`), valid ten years. A browser cannot check it, so the box says its SHA-256 fingerprint where only somebody at the box reads it: on the local console and in `einheit-f show setup-code`. An admin replaces it under Settings, Console certificate, or with `einheit-f set ui certificate <certificate> <key>`. `Strict-Transport-Security` is sent only once the certificate is one the user installed. Port 80 on the same address answers every request with a redirect to HTTPS and serves nothing. The session cookie is `Secure`, `HttpOnly` and `SameSite=Strict`.

**The first account.** While `/etc/f/ui-users` holds no account the console serves one page, a form, on every path. The form creates the first administrator for whoever names the box's **setup code**: twenty characters from 100 random bits, made by `f-confd` when it starts on a box with no account, kept in `/var/lib/f/confd/ui-setup-code` (`0600 root`). It is printed on the box's local console at every start of the console (by `einheit-f-ui-notice.service`, to the tty and not to the journal) and shown to root by `einheit-f show setup-code`. It is compared in constant time, works once (the file is removed with the account's creation), and wrong tries are limited twice: five per address in the console (then fifteen minutes), five in all in `f-confd` (then fifteen minutes, for everybody). The password is hashed (argon2id) in the console; `f-confd` is handed the hash. `einheit-f set ui user <name> role admin`, as root, still makes an account without any code.

What this protects and what it does not: a stranger on the LAN who reaches the page first cannot claim the box, and neither can a process on the box that is not root. Somebody who can read the box's screen or serial console can: that is who the code is for.

## Through the Kubernetes API

The ServiceAccount `kube-system/f-agent` has one ClusterRole and two Roles (`deploy/k8s/f-cni.yaml` says why each rule is there):

| resource | verbs | scope | what for |
|---|---|---|---|
| pods, namespaces, nodes, services | get, list, watch | cluster | what policy and Services translation read |
| endpointslices (`discovery.k8s.io`) | get, list, watch | cluster | Service backends |
| networkpolicies (`networking.k8s.io`) | get, list, watch | cluster | NetworkPolicy |
| fqdnpolicies, firewallpolicies (`f.einheit.dev`) | get, list, watch | cluster | f's own policies |
| daemonsets (`apps`) | get | cluster | the preStop hook asks whether its own DaemonSet is being deleted (an uninstall) or not (an update) |
| nodes | patch | cluster | the node's not-ready taint removed, and on its own Node the WireGuard key, DSR and handoff annotations and (EKS) the podCIDR from `pod-cidr-pool` |
| events | create | cluster | Warning Events on what a node cannot enforce |
| configmaps | create | `kube-system` | the identity numbering and pod-CIDR pool ConfigMaps, made on first use |
| configmaps `f-identities`, `f-pod-cidrs` | get, update | `kube-system`, by name | the identity numbering and the pod-CIDR pool, by compare-and-swap |
| configmap `f-identities` | list, watch | `kube-system`, by name | every agent follows the numbering |
| loadbalancerpools (`f.einheit.dev`) | get, list, watch | cluster | f's own LoadBalancer addresses ([loadbalancer.md](loadbalancer.md)) |
| loadbalancerpools/status, services/status | patch | cluster | the agent that allocates writes a pool's counts and a Service's addresses |
| leases (`coordination.k8s.io`) | get, list, watch, create, update | `f-lb` | which agent allocates, and which agents are alive to announce |

No Secrets, no writes to any workload or policy, and of a Service only its status (a stolen agent token can therefore write any Service's `status.loadBalancer`, which every node then translates as that Service's address). The Leases are in a namespace of their own, `f-lb`, because RBAC cannot narrow them to names known in advance and the same right in `kube-system` would reach the control plane's leader-election Leases. Two rules are broader than their use, because RBAC cannot narrow them: `patch nodes` applies to every Node, not only the agent's own, and `create configmaps` to any name in `kube-system`. A stolen agent token can therefore relabel or taint any Node, publish a WireGuard key for another node (the Node object is WireGuard's trust root: [kubernetes-internals.md § Encryption between nodes](kubernetes-internals.md#encryption-between-nodes)) and create ConfigMaps in `kube-system`. Cilium's agent holds the equivalent rights on its CiliumNode objects.

`kubectl f` runs as you, with your kubeconfig, and needs what its commands do: `install` and `uninstall` create and delete the objects above (cluster-admin in practice); `status`, `drops`, `flows`, `explain` read and `exec` into the f pods.

## On the network

| port | where | open by default | what |
|---|---|---|---|
| TCP 9890 (`metrics-port`) | every node address (`metrics-address`) | yes | the agent's `/metrics`, `/status`, and with drop events or flow records on `/drops` and `/flows`: read-only, unauthenticated, like the kubelet's and kube-proxy's metrics ports. They say how many pods, Services and policies exist, which pods were refused what, and which pods connect to which. `metrics-address: "node"` keeps it off the node's other interfaces, `"127.0.0.1"` off the network, `metrics-port: "0"` turns it off ([observability.md § Who may scrape](observability.md#scraping-it)) |
| UDP 8472 | node to node | with `routing: tunnel` | VXLAN, unencrypted and unauthenticated as any VXLAN overlay; a node accepts the identity a packet carries only when its outer source is the node its inner source belongs to. Keep it to the nodes' network |
| UDP 51871 (`wireguard-port`) | node to node | with `encryption: wireguard` | WireGuard: encrypted and authenticated per node |
| `proxy-healthz` | every node address | no | kube-proxy's `/healthz` answered without kube-proxy, for a cloud load balancer's health check |

f opens nothing else. NodePorts and LoadBalancer addresses are the Services you create.

## Updates on an appliance

An appliance updates f when an admin asks ([install.md § Updating](install.md#updating)). What that path trusts:

- **One key.** The package carries the public key of f's APT repository (`/usr/share/keyrings/einheit-archive-keyring.asc`), and the source `f-update` writes names it with `Signed-By:`. apt then accepts this source's `Release` file only with a valid signature by that key, and no other key on the box (Debian's included) can sign for it. A package built without the key carries none, and `update check` refuses rather than trusting anything. The repository's secret key is kept as the site repository's `APT_GPG_KEY` secret and signs nothing else.
- **A signed `Release`, and hashes from it down.** `InRelease` (or `Release` with `Release.gpg`) carries the SHA-256 of each `Packages` index, and each index the SHA-256 of each package. apt checks both; `update download` checks the package in apt's cache against the index once more before anything is installed. A version's `Changes` field, shown before anything is downloaded, comes from the same signed index.
- **TLS**, to `einheit.dev`, with the system's CA store. It keeps the transfer private and the host honest; it is not what makes a package trusted, the signature is. A source written by hand with `http://` works and is no weaker against a substituted package, only against being seen.
- **Who may ask.** `f-confd`'s socket (the group `f-control`, as for every other change) runs `f-update status` and `f-update request <verb>`: the verb is one of seven, a version and a channel are held to strict alphabets, and nothing a client sends is a path or reaches a shell. The console and the CLI allow it to an admin only. The work is done by `f-update.service` as root, unsandboxed, because a package manager writes everywhere; `f-confd` itself has no network.
- **Which file decides.** `/etc/f/update.yaml` names the repository, the channel, the key and the window, and is root's. Whoever can write it can point the box at another repository and key, as whoever can write `/etc/apt` always could.
- **Held, not automatic.** f's packages are held and blacklisted for unattended-upgrades, so nothing installs f behind the admin's back, and an update cannot start while a policy or network change waits to be confirmed.
- **Not yet:** the repository's metadata has no `Valid-Until`, so a stale but correctly signed index (a mirror replaying an old one) is accepted and reads as "nothing newer". Debian's own packages come from Debian's archive and its keys, and the console only reports whether they are installed automatically.

## Backups on the box

A box keeps backups of its configuration when an admin schedules them ([install.md § Backups](install.md#backups)). What they hold, where, and who reads them:

- **What is in one.** The system configuration, the policy and `fd.yaml`, verbatim: the network's layout, the zones, the rules, the DHCP reservations with their MAC addresses. **Not** the console's accounts or their argon2id hashes (`/etc/f/ui-users`), not the console's private key (`/etc/f/tls`), not the setup code. `save config`, the console's download and a stored backup are the same document. None of the three files holds a secret f knows of; a DHCP option or a comment typed into one is kept as typed.
- **Where.** `/var/lib/f/backups`, `0700 root`, each backup `0600 root` with its facts beside it (`<id>.json`: when, what took it, who, size, the document's digest, the SHA-256 of the file, the version). The schedule is `/etc/f/backup.yaml` (`0644`, it says when, not what). Not encrypted.
- **Who reads them.** Root. The console (`www-data`) never opens the directory and the CLI does not either: both ask `f-confd`, whose socket is the group `f-control`'s, and `f-confd` runs `f-backup`. Nothing a client sends is a path: an id is held to `20261208T030000Z-1a2b`'s shape, a time to `HH:MM`, a day and a mode to their words, the retention to numbers, and the arguments are an argument vector, never a shell. `f-backup get` checks the file against the SHA-256 it wrote.
- **Roles.** The console and the CLI allow the list to everybody, taking and downloading a backup to an operator or an admin (as `save config` and the download always were), and the schedule, a restore and a delete to an admin. `f-confd` refuses the same to a request that names its role; as for every verb of that socket, a process with the group and no role is not held by it ([The web console](#what-its-user-can-make-the-daemons-do)).
- **Logged.** Every backup taken, read (a download or a restore) and deleted is a line in the journal (`journalctl -t f-backup`), with who asked; the console's downloads, restores and deletes are also on its change log. No backup's content is logged.
- **Restoring** never applies anything: a stored backup goes into candidates, checked against this box's ports, and from there through the review and the confirm window of every change.
- **Not yet:** an encrypted backup, and a copy off the box. A stolen disk has the configuration in clear, as `/etc/f` itself is.

## The configuration's history

The box keeps its configuration in git and can push it ([howto/keep-the-configuration-in-git.md](howto/keep-the-configuration-in-git.md)). What it holds, where, and what the remote gets:

- **What is in it.** `system.yaml`, `fd.yaml`, `change-rules.yaml`, `features.yaml`, the policy and its tests: everything the configuration is, as text, with every confirmed change since the first commit and who made it. **Not** the console's accounts or their argon2id hashes (`/etc/f/ui-users`), not the console's certificate and private key (`/etc/f/tls`), not the setup code, not the deploy key, not the generated files, and not what runtime tables hold (`/etc/f/tables`). The accounts and the certificate are backed up nowhere by f: an account is made again on a new box, and a certificate is installed again from where it was issued. f writes no secret into the files that are committed; a comment or a DHCP option typed into one is committed as typed.
- **Where.** `/var/lib/f/config.git` (a bare repository) and `/var/lib/f/history` (the deploy key, the pinned host key, the push's state, f-confd's notes of who commented a system commit), both `0700 root`. The remote and the branch are `/etc/f/history.yaml`.
- **Who writes it.** `f-history.service`, as root, started by `f-history.path` when the configuration or `f-confd`'s confirm state changes. Not the console and not the CLI: they read it through `f-confd`'s `history` verb (`f-history`, with the caller's name; nothing a client sends is a path or reaches a shell: a commit is hex, a remote an SSH address, a branch a ref name). Who made a change is taken from the daemons: `fd` names the user of a policy window, `f-confd`'s state the user of every system commit, and `f-confd` notes a system commit's comment. An author is that user at this box (`alice@gw1`) and nothing else; a name that is not a user name becomes `the box`.
- **Roles.** Reading the log and a commit is everybody's; the remote, a push and a restore are an admin's. As for every verb of `f-confd`'s socket, a process with the group `f-control` and no role is not held by the role check.
- **What the remote gets.** The whole configuration and its history: the network's layout, the zones and their addresses, the rules, the DHCP reservations with their MAC addresses, who changed what and when. Treat the remote repository as you treat the box's configuration: private, write access for the box's deploy key alone. Only SSH: the box makes an ed25519 key without a passphrase (it has to push unattended) and shows only its public half; the server's host key is pinned on the first push (trust on first use: compare the fingerprint the page shows with the server's), and a changed host key is refused. Removing the remote forgets the pinned key.
- **What the box takes from the remote.** Nothing. It pushes, and never fetches a branch to apply it.
- **Logged.** Every commit and every push, with its outcome, in `journalctl -t f-history`; the console's remote changes, pushes and restores are also on its change log.

## Supply chain

What is there, and what is not yet:

- **Images:** `ghcr.io/einheitdev/f` and `ghcr.io/einheitdev/f-compiler`, amd64 and arm64, and `docker.io/kruskowski/f` (`<version>` and `<version>-compiler`), built by the `release` workflow (`.github/workflows/release.yml`) with `ci/build.py image` from the tagged commit. Each carries BuildKit's SLSA provenance attestation (`https://slsa.dev/provenance/v1`, buildx's default, minimal mode), which records how it was built: `docker buildx imagetools inspect ghcr.io/einheitdev/f:<version> --format '{{ json .Provenance }}'`.
- **Signed** (*from 0.16*): the `release` workflow signs each image and the chart with cosign keyless, so a signature's certificate names the workflow and the tag it ran for, and the signature is recorded in Sigstore's public transparency log. Releases before 0.16 are not signed. To check one, see [Verifying a release](#verifying-a-release).
- **No SBOM** is attached to the images.
- **Release files:** the GitHub release carries the `.deb`, the tarball, the fwl wheel, the chart and a `SHA256SUMS` over them, which is not signed: it detects a damaged download, not a substituted one.
- **The chart:** `oci://ghcr.io/einheitdev/charts/f`, pushed and signed by the same workflow (*from 0.16*).

Pinning by digest still helps: the chart's `image.digest` and `compilerImage.digest` (*since 0.15*), or `kubectl f install --image <repo>@sha256:...`, run exactly the images you reviewed. No SBOM is attached yet.

### Verifying a release

With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.x, for release `X.Y.Z` (0.16.0 or later):

```sh
cosign verify ghcr.io/einheitdev/f:X.Y.Z \
  --certificate-identity-regexp \
    '^https://github.com/einheitdev/f/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The same works for `ghcr.io/einheitdev/f-compiler:X.Y.Z`, `ghcr.io/einheitdev/charts/f:X.Y.Z`, `docker.io/kruskowski/f:X.Y.Z` and `docker.io/kruskowski/f:X.Y.Z-compiler`. It succeeds only for an artifact this repository's release workflow signed when it ran for a `v` tag.
