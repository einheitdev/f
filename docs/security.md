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
| `bootstrap` (init) | f-compiler | root | `allowPrivilegeEscalation: false`, every capability dropped | compiles the empty starting policy into the node's state directory, so `fd` has a bundle to load at its first start; where it replaces the node's last policy (`fd` failed to start it, or it holds connections for f-l7 and Layer 7 is off), lists the cluster once with the agent's token and compiles the cluster's policy instead |
| `fd` | f | root | `privileged` | the datapath: loads BPF programs and maps and attaches them to every pod's veth, the uplink and the node's cgroup (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_SYS_RESOURCE`), writes `net.ipv4.ip_forward`, and needs Bidirectional propagation for the BPF filesystem ([container.md](container.md)) |
| `agent` | f-compiler | root | `allowPrivilegeEscalation: false`; every capability dropped but `NET_ADMIN`, `NET_RAW` and `DAC_OVERRIDE` | watches the API and drives `fd`. `NET_RAW`: the packet sockets that answer ARP and neighbour solicitations for LoadBalancerPool addresses ([loadbalancer.md](loadbalancer.md)), opened only while a pool exists. `NET_ADMIN`: routes to other nodes' pods, the VXLAN and WireGuard devices and their rules, and with the tunnel the uplinks' reverse-path filtering (through the node's `/proc/sys/net`, below). Root and `DAC_OVERRIDE`: `fd`'s control socket is `0600` root, and the CNI configuration and plugin directories are root's. It loads no BPF itself: `fd` is the only writer of the maps |
| `l7` | f | uid 65532, gid 65532 (`f-l7`) | `runAsNonRoot`, `allowPrivilegeEscalation: false`, every capability dropped, `readOnlyRootFilesystem`, seccomp `Unconfined` at the runtime and f-l7's own filter | only with `l7.enabled` / `kubectl f install --l7` (*since 0.18*): f-l7, which reads the first bytes of the connections an FQDNPolicy's `tls` holds ([kubernetes.md § Names in TLS](kubernetes.md#names-in-tls)). It opens nothing: `fd` hands it the maps, rings and raw sockets over `/run/f/l7.sock` (`0660`, group `f-l7`). Its own seccomp filter, installed before it reads a byte, allows bpf(2) for map reads alone and a short list of calls; the runtime's default profile would refuse bpf(2) to it, having no `CAP_BPF`, so the runtime's is left out (the chart's `l7.seccompProfile` takes a `Localhost` profile) |

**The `wireguard` init container.** It is the only privileged container in the compiler image. *Since 0.15* the chart and `kubectl f install` render it only when `encryption: wireguard` is set, so a cluster without encryption runs no privileged compiler-image container. The manifest `deploy/k8s/f-cni.yaml` still has it, so that turning encryption on by editing its ConfigMap keeps working; there, without encryption, it exits at once having done nothing. Through 0.14 every install had it.

**What runs as root.** Every container but `l7`: f's work is the node's network. Two of them (`bootstrap`, `agent`) cannot gain privileges and hold at most three capabilities; three (`mount-bpffs`, `wireguard`, `fd`) are privileged.

**Not set:** `readOnlyRootFilesystem` (the agent compiles into `/tmp`, an `emptyDir`, and `fd` writes its state through hostPath; neither writes its own image's filesystem, but this is not enforced), seccomp and AppArmor profiles beyond the runtime's default (privileged containers run unconfined).

## Host paths

| node path | mounted in | access | what for |
|---|---|---|---|
| `/sys/fs/bpf` | `mount-bpffs`, `fd` | read-write, Bidirectional | the BPF filesystem: f's pins under `/sys/fs/bpf/f` |
| `/sys/fs/cgroup` | `fd` (at `/host/sys/fs/cgroup`) | read-write | the node's cgroup v2 root, where `fd` attaches the socket-level Services programs |
| `/proc/sys/net` | `agent` (at `/host/proc/sys/net`) | read-write | the node's network sysctls, which the agent's container otherwise sees read-only: with `routing: tunnel` it loosens reverse-path filtering on the uplinks and `f_vxlan` ([kubernetes.md § Reverse-path filtering](kubernetes.md#reverse-path-filtering)). Writing them takes `CAP_NET_ADMIN` in the node's network namespace, which the agent already holds |
| `/var/lib/f` | `bootstrap`, `fd`, `agent` | read-write | f's state: compiled bundles, table files, the WireGuard private key (`/var/lib/f/wireguard/private.key`, `0600`) |
| `/run/f` | `fd`, `agent`; `l7` and `bootstrap` read-only | read-write | `fd`'s control socket (`0600` root: [the control socket](#the-control-socket)), which `f-cni` on the node uses; with Layer 7, the handoff socket `l7.sock` (`0660`, group `f-l7`) |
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

**It writes nothing under `/etc/f`.** *Since 0.17* every change it makes is text handed to a daemon over that daemon's socket, and the daemon decides what is written:

| what changes | who writes it | how the console asks |
|---|---|---|
| `/etc/f/rules.fw` and `/etc/f/tests/*.pkt` | `fd` | the confirmed reload (`kReloadProgConfirmed`) carries the text (`files`, `remove`); `fd` keeps what the files held and puts it back on a failed compile, a revert and the deadline |
| a writable table's file | `fd` | the table opcodes, as before |
| `/etc/f/change-rules.yaml`, `/etc/f/fd.yaml` | `fd` | `kChangeRules`, `kSetConntrack`, as before |
| `/etc/f/system.yaml` and what is generated from it | `f-confd` | `stage_system` takes the text; the commit names its digest |
| `/etc/f/ui-users`, the first account only | `f-confd` | `ui_setup`, with the box's one-time setup code |
| `/etc/f/tls/console.crt`, `console.key` | `f-confd` | `ui_tls_install` |
| `/etc/f/ssh/keys.json` (SSH keys) | `f-confd` | `ssh_key_add`, `ssh_key_delete` with the key's text or its fingerprint |

Through 0.16 the console wrote `rules.fw`, the tests and `system.yaml` itself, and took `einheit-f`'s configure lock in `/var/lib/f/policy`. The packaged unit never let it: it had no state directory and no write access to `/etc/f`, so on every installed box every page that changes something was read-only, while every test ran the console as root and passed. The tests now run it as the unit does ([dashboard.md § Testing it](dashboard.md#testing-it)).

### What its user can make the daemons do

Whoever controls the console's process (a logged-in admin through its pages, or an attacker who has taken the process over) has what the group `f-control` has. That is, and was before 0.17, **full control of the firewall**: load any policy, change any table, stop `fd`, and change the box's addresses, zones and services through `f-confd`. 0.19 does not make that smaller. What it changes:

- **Nothing in a request is a path the caller chooses, except within the policy's own directory.** `fd` writes only a `.fw` file directly in the policy's directory and a `.pkt` file in its `tests/` (`IsPolicySourcePath`), at most 8 MiB in one request. `f-confd`'s three verbs name no path at all: the one system configuration, the one accounts file, the one certificate.
- **Size caps, before anything is parsed:** 1 MiB for a system configuration, 64 KiB each for a certificate chain and a key, 4 MiB for a policy candidate in the console.
- **Checked before anything is replaced, where the daemon can check:** a system configuration is parsed and validated on this box (the model's rules and the feature switches) before it is kept, and again at the apply; a certificate and key must parse, belong together and not have expired. A policy is the exception, said plainly: `fd` writes the file, compiles it, and puts the previous text back if the compile fails. The running policy never changes for a text that does not compile, and the console runs `fwl check` on its copy first, but for the length of a compile the file holds text nobody has validated.
- **`f-confd` holds the change rules itself.** Through 0.16 `review`, `comment`, `confirm-required` and the window's range were checked for a system change by the two clients only, so a request made by hand was held to nothing. The daemon now judges every apply (`SystemCommitGuard`), from what it knows itself (whether there is a window, and its length) and what the client says of the rest.
- **The first account is not the console's to make.** `ui_setup` creates one admin, on a box that has none, for a caller that names the setup code. A process that has the socket and not the code can make no account; once an account exists the verb refuses whatever it is told.

What it does **not** fix: `fd` and `f-confd` still check no role. The roles (viewer, operator, admin) are the console's own, checked on every route in the console's process, so they bind a person using the pages and not a process that has the socket. A stolen `www-data` with the group is root on the firewall, as before. Two smaller things a holder of the socket can do that are new: fill `/var/lib/f/confd/snapshots` with staged configurations (each is validated and at most 1 MiB; nothing prunes them), and replace the console's certificate.

**The journal.** The console is not in `systemd-journal`. Settings › Logs asks f-confd's `journal` verb, which runs `journalctl` only for an allow-list of f's units (`include/f/confd/journal_units.h`: fd, f-confd, f-update, f-dnsmasq, f-chrony, the console, f-metrics, f-firstboot, ssh, rsyslog), with a priority that is a digit, times that are numbers, text matched literally, a cursor of journald's alphabet and a capped count. A member of `f-control` can read those units' logs and no other's.

### How it is reached

**HTTPS, on one management address.** The unit starts it with `--bind management`: the address of the first zone whose policy admits TCP 443 and that no other zone leaves through (`redirect to`). That is the LAN of the policy firstboot generates; it is never the uplink, whatever the uplink admits. On an appliance nobody provisioned that LAN is the factory gateway's, `192.168.0.1/24` on the second port ([install.md](install.md#4-what-you-get)): the console is on a network the box itself made, behind the setup code, and the first port, the uplink, admits nothing for management. A policy that names no uplink at all (a host firewall with every port in one zone, a box nobody provisioned) has not said which side is the outside, and the console stays on loopback, as it does when the `console-lan` feature is off (`/etc/f/features.yaml`; off in the `host` and `kubernetes` profiles). It binds one address, not every management address: a second management zone is reached by naming its address in a drop-in (`--bind <address>`). It looks again every ten seconds and starts over when the answer changes.

**The certificate** is self-signed, made by `f-confd` at its first start: a P-256 key in `/etc/f/tls/console.key` (`0640 root:www-data`), valid ten years. A browser cannot check it, so the box says its SHA-256 fingerprint where only somebody at the box reads it: on the local console and in `einheit-f show setup-code`. An admin replaces it under Settings, Console certificate, or with `einheit-f set ui certificate <certificate> <key>`. `Strict-Transport-Security` is sent only once the certificate is one the user installed. Port 80 on the same address answers every request with a redirect to HTTPS and serves nothing. The session cookie is `Secure`, `HttpOnly` and `SameSite=Strict`.

**The first account.** While `/etc/f/ui-users` holds no account the console serves one page, a form, on every path. The form creates the first administrator for whoever names the box's **setup code**: twenty characters from 100 random bits, made by `f-confd` when it starts on a box with no account, kept in `/var/lib/f/confd/ui-setup-code` (`0600 root`). It is printed on the box's local console at every start of the console (by `einheit-f-ui-notice.service`, to the tty and not to the journal) and shown to root by `einheit-f show setup-code`. It is compared in constant time, works once (the file is removed with the account's creation), and wrong tries are limited twice: five per address in the console (then fifteen minutes), five in all in `f-confd` (then fifteen minutes, for everybody). The password is hashed (argon2id) in the console; `f-confd` is handed the hash. `einheit-f set ui user <name> role admin`, as root, still makes an account without any code.

What this protects and what it does not: a stranger on the LAN who reaches the page first cannot claim the box, and neither can a process on the box that is not root. Somebody who can read the box's screen or serial console can: that is who the code is for.

### Network tools (Network › Diagnostics)

The console runs programs for its users: ping, a path trace, DNS queries, a TCP port scan and an HTTP check, each from the box. A browser is untrusted input to a process that holds the firewall's control socket, so this is held to the narrowest form that still answers the question.

**What an attacker would want, and why they do not get it:**

| They want | What stands in the way |
|---|---|
| A shell, or any program of their choosing | No shell anywhere: a form becomes an argument vector in the console (`adapters/fw/tool_plans.h`), and the program is a fixed name looked up in `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` only and started with `posix_spawn` (not `posix_spawnp`). The environment is three fixed variables (`PATH`, `LC_ALL=C`, `HOME=/nonexistent`, so no tool reads a file of options), standard input is `/dev/null`. |
| An option smuggled in as a target (`-oN /etc/x`, `--script`, `@server`, `+short`) | Every target is an address as `inet_pton` reads one, a host name of letters, digits, `-` and dots (a DNS name may add `_` and a final dot), a prefix where a scan takes one, or a URL of a strict plain form; none can begin with `-`, and each program is given `--` before it where it reads one. Every number has a range, every choice is one of a fixed list, a name beyond ASCII is asked for in its `xn--` form. The unit tests try option-shaped, quoted, substituted, multi-line, IDN and over-long input against every tool (`tests/test_ui_tool_plans.cc`). |
| curl to read a local file or talk another protocol | `--proto =http,https`, no redirect followed, `-g` (no URL patterns), `-q` (no curlrc), the body written to `/dev/null`, a URL with a user or a password refused. |
| nmap to do more than look | Connect scans only (`-sT`, no raw packets), `-T3`, two retries, 300 packets a second at most, a host timeout, a /24 (or /120) at most; never `-O`, never `--script`. A service scan (`-sV --version-light`) runs nmap's `version` category of scripts, which nmap runs with every `-sV` and which only refine a version; nothing else. UDP is refused: it needs raw sockets. A scan is an admin's. |
| To scan somebody else's network from the firewall | A scan's target must be the box's own address or lie within one of its own networks (read from the kernel); anything else is refused unless the user confirms it in a dialog, and the run is then logged as outside the box's networks, in the journal and the change log. A host name is resolved by the console and the address is what nmap is given, so the check and the scan see the same thing. |
| To flood a network or the box | Two runs at a time on the box, one per user, three seconds between two runs of one user; a deadline for every run; 1 MiB of output at most (then the run is ended), 2000 bytes a line, 5000 lines kept. Stop ends the run's whole process group. |
| Privilege for the programs | None. They run as the console's own user, under its unit's `NoNewPrivileges` and empty capability bounding set: ping and f-probe over the kernel's unprivileged ICMP sockets (`net.ipv4.ping_group_range`), tracepath over UDP, nmap with connect(), dig and curl as any program. The kernel refuses to execute a file carrying a capability there (mtr's `mtr-packet`, `arping`), which is why f ships `f-probe` for the trace and why there is no arping. |
| Another user's runs, or a viewer's | A run is read, followed and stopped by the user who started it only. Running anything is an operator's or an admin's (a scan an admin's), checked by the server on every request and every socket message. |
| The stream as a way in | `/network/diagnostics/stream` needs a live session, a same-origin upgrade and an operator's or an admin's role, and acts for nobody until the page sends the session's CSRF token over it; before each message it asks again whether the session is alive and what its role is now. |
| Markup into the page | What a program printed goes on the page as text (control characters and invalid UTF-8 become `?`), and every value of a live view is set as text. |

**What is kept and who sees it:** each finished run, with what it printed (its last 3000 lines), is a file in `/var/lib/f/ui/tools` (`0640`, the console's), the last 40 per user for 30 days. Every run is in the journal with who, from which address, and its argument vector, and on the console's change log.

**What it does not stop:** an operator can make the box send pings, traces and DNS queries anywhere the box can reach, and an admin can make it connect to the TCP ports of any address after confirming it. That is what the tools are for; the rate limits bound how much, and the logs say who.

### The terminal

The console offers its operators and admins `einheit-f` in the browser ([dashboard.md](dashboard.md#terminal)). The console itself cannot run it: it is `www-data` under a read-only root, and the CLI makes its changes by writing `/etc/f` and `/var/lib/f/policy` and takes its role from the OS. So a small root program does it for the console, and the question this section answers is why that is not a way for anybody to be root, or somebody else.

**How a terminal is made** (`include/f/terminal.h`):

1. The console asks on `/run/f/terminal.sock` (`f-terminal.socket`: `0660 root:f-control`, `Accept=yes`, eight connections at most), one line: the user, the role, the size, the address the user came from. The user and the role are the console's own reading of the session cookie on the server; nothing the page sends goes into them.
2. `f-terminal` (one per connection, root, `f-terminal@.service`) believes that line only from the console: the peer's uid, as the kernel reports it (`SO_PEERCRED`), must be the console's account (`www-data`) or root. The socket's group is not enough on its own: a person added to `f-control` is not the console.
3. The user must be an account of the console (`/etc/f/ui-users`) whose role is at least the one asked for, and that role must be `operator` or `admin`. The `web-terminal` feature must be on.
4. It opens a pseudo-terminal with suspend and quit turned off, and starts `/usr/bin/einheit-f --locked` on it in a session of its own, with an environment it writes itself: `EINHEIT_USER=<user>`, which the CLI honours only for root, so this is the one place it can be set; `EINHEIT_ROLE=<role>`, which can only lower a role, so root's admin becomes the user's; `HOME=/nonexistent`; a fixed `PATH`. Nothing of the request reaches the argument vector.
5. It hands the terminal's master side to the console (`SCM_RIGHTS`) and keeps the connection: when the console closes it, after 8 hours, or when the CLI ends, the CLI's whole session is ended. A CLI that stops itself (its line editor raises `SIGSTOP` on Ctrl-Z, which nothing can ignore) is continued at once.

**Why it cannot be abused:**

| Somebody tries to | What stands in the way |
|---|---|
| Ask for a terminal from another process on the box | The peer's uid must be www-data or root (the kernel's word, not the request's); the socket is `f-control`'s alone besides. A www-data process without the console's group cannot connect; with it, it is the console's own unit. |
| Ask for a role the account does not have, or for a viewer | The role is checked against `/etc/f/ui-users` by root, and a viewer's account is refused. A console that asked for more than the account has would be refused too. |
| Be somebody else | The name is the console's session's, and must be an account; it reaches the CLI as `EINHEIT_USER`, honoured only because `einheit-f` runs as root, and set only by `f-terminal`. A local user cannot set `EINHEIT_USER` for themselves (not root) or raise their role with `EINHEIT_ROLE` (it only lowers). |
| Raise their role inside the CLI | The CLI's role gate is its own (`RoleGate`), from `EINHEIT_ROLE`; an operator's terminal refuses an admin's verb. |
| Reach a shell | `--locked`: see the audit below. |
| Outlive their session | The console asks the session again before every message (a logout, a removed account, a lost role or the feature turned off ends what the socket may do); a terminal ends after 15 minutes without a key and after 8 hours. |
| Another user's terminal | A session is attached to, typed into, resized and closed by the user who opened it only. |
| Many terminals | Two per user, eight on the box (in the console), eight connections (in systemd). |
| Cross-site | The socket needs a same-origin upgrade with a live session, and the page's CSRF token sent over it before it does anything. |

**The unit's restrictions** (`f-terminal@.service`): `NoNewPrivileges`, `ProtectSystem=yes` (`/usr` and `/boot` read-only), `ProtectHome`, `PrivateTmp`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`, `RestrictSUIDSGID`, `RestrictRealtime`, `LockPersonality`, `KillMode=control-group`. It stays root with `/etc` writable, because the CLI's own changes need that.

**The shell-escape audit.** Every way `einheit-f` (and the einheit-cli framework under it) could start a program or reach a file named by its user, and what `--locked` does with it:

| Way out | Where | In the terminal |
|---|---|---|
| `shell` builtin | framework `globals.cc` | refused (`locked_policy.h`) |
| `!!`, `!<id>`, `!<prefix>` | framework `shell.cc` | re-run a CLI line from history; no program; history is in memory only |
| Pager (`less` for long output) | framework `render/pager.cc` | `$PAGER` never started when locked (`pager external` refused); `PAGER` is unset. Long output and `\| less` open the built-in pager (`pager_view.h`), which is part of the CLI and runs no program |
| Output filters (`\| grep`, `\| head`, `\| less`) | framework `pipes.h` | allowed: they run in the CLI on its own output; none is a program, none names a file, and `save`, `tee`, `sh` after a `\|` are refused by name |
| `edit` | f `transport.cc` (`RunSandboxedEditor`), `policy_editor.h` | runs the editor `set editor` configured (`EDITOR`, `VISUAL` unset and never read) on a policy file only, in a transient systemd unit as a `DynamicUser`, sudoedit's way: see *The editor* below |
| `set editor` | f `transport.cc` | a system configuration edit: a name from a fixed list (`f/sysconfig/editors.h`), each one program in `/usr/bin`, never a command; an operator's or an admin's |
| `load config <file>`, `set ui certificate <cert> <key>` | f `transport.cc` | refused: they read a file named on the command line, as root |
| `new`/`rename`/`delete file` | f `transport.cc` (`ResolveFwPath` takes absolute paths) | a plain name in the policy's directory only |
| `macro record/run/list/show/delete` | framework `shell.cc` (files under `~/.einheit/macros`, the name in the path) | refused |
| `alias <name> ...`, `alias delete`, `~/.einheit/aliases.yaml` | framework `shell.cc`, `aliases.cc` | refused, and the file is not read |
| `theme use`, `statusbar` | framework `shell.cc` (`workstation::Save`) | the session only, nothing written |
| `daemon start/status` | framework `shell.cc` (`std::system`) | refused |
| `--record`, `--replay` | framework main | `einheit-f` has neither flag |
| Ctrl-Z | replxx raises `SIGSTOP` | `f-terminal` continues the CLI at once; the terminal's `VSUSP` is off |
| Ctrl-\ | the terminal's `VQUIT` | off |
| `fwl check/test`, `fwl interpret` (`show verdict`) | f `transport.cc` `RunSubprocess` | stay: a fixed program, arguments the CLI builds, output to a pipe |
| `ip`, `journalctl` (`show log`), `f-install verify` (`show install`), `systemctl` | f `transport.cc`, `src/sysconfig` | stay: fixed programs, output to a pipe (so `journalctl` starts no pager) |
| `popen` of `systemctl` and `journalctl -u` (a service's state), `dnsmasq --test`, `chronyc`, `journalctl --disk-usage` | f `src/sysconfig/service_status.cc`, `dnsmasq.cc`, `chrony.cc`, `storage.cc` | stay: a command line built from the CLI's own words (unit names from its own table, its own paths), through `/bin/sh -c`, output to a pipe; no text the user types reaches them. Moving them to argument vectors is a follow-up. |
| The framework's seccomp filter (`--locked` in the reference `einheit` main denies every `execve`) | framework `locked_sandbox.cc` | not installed by `einheit-f`: it would refuse `fwl check`, so every policy change. The table above is what holds instead. |

**The editor.** `edit` in the terminal follows the sudoedit model, with a systemd unit where sudoedit has a setuid. The copy goes into `/run/f-edit/<id>`, a directory only root can reach. The editor runs under `systemd-run --pty --wait --collect` with `DynamicUser=yes` (a uid that exists only while it runs and owns nothing else on the box), `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp`, `PrivateNetwork`, `IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX`, `PrivateDevices`, `PrivateIPC`, `ProtectProc=invisible`, `NoNewPrivileges`, an empty `CapabilityBoundingSet`, `SystemCallFilter=@system-service`, `RestrictNamespaces`, the kernel and cgroup protections, `/etc/f`, `/var/lib/f`, `/run/f`, `/var/log`, `/var/backups` and `/etc/ssh` inaccessible, `TasksMax`, `MemoryMax` and `RuntimeMaxSec`, and `BindsTo=` the terminal's own unit; `systemd-analyze security` rates it 0.6, SAFE. Only its `RuntimeDirectory` (the copy and an empty `HOME`) is writable. Its environment is `HOME`, a checked `TERM`, `LANG`, `PATH` and `SHELL=/usr/sbin/nologin`, and it inherits no descriptor but its terminal. When `systemd-run` returns, `einheit-f` stops the unit (every process in it) and only then reads the copy back: opened by name in its directory with `O_NOFOLLOW` and `O_NONBLOCK`, refused unless it is a regular file with one link, owned by the unit's user and at most 8 MiB, and checked with `fwl` on root's own copy. The editor's restricted mode (`vim -Z`, `nano -R`, emacs with its shell, eval and package commands replaced) is a second layer. Neovim 0.10, emacs, mg and zile have no restricted mode that holds: a shell command run in them runs as the unit's user, without the network, a file of root's or anywhere to write but the copy. `tests/pty/suite_editor_sandbox.py` types every escape into every editor (`:!sh`, `:terminal`, `:r !id`, `:lua`, `:e /etc/shadow`, `:w /etc/...`, nano's `^R` and `^T`, emacs's `M-x shell`, `term`, `eshell`, `M-!`, `M-:`, `C-x C-f`, `C-x C-w`, dired and `package-install`) and leaves a link, a FIFO and a late writer where the copy was. Without systemd as PID 1 the terminal has no editor and says so.

**What it does not stop:** an operator or an admin can do in the terminal what they can do in the CLI at the box, as root's process: that is what it is for. The console's own trust is unchanged: a stolen `www-data` with the group was root on the firewall before (the control socket), and is now also able to ask for a terminal in the name of any account.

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

## The metrics endpoint on an appliance

`f-metrics.service` runs only when `metrics: enabled: on` and the `metrics` feature is on. Its user is made for each run (`DynamicUser=yes`) with the `f-control` group, so it may ask `fd` and `f-confd` what any member may; it opens no BPF map and may write nothing. It reads the kernel's interface counters, `/proc`, the lease file, dnsmasq's statistics over a CHAOS query on the loopback, and chronyd's tracking over chronyd's command port on the loopback, which answers monitoring requests only (`cmdallow 127.0.0.1`; anything that changes the clock needs chronyd's socket, which stays root's and `_chrony`'s). What it learns of the configuration plane comes from f-confd's `observe` verb, which takes no argument.

It listens where the policy admits its port, by the console's rule, never on the uplink, and loopback otherwise; nothing changes the policy for it. HTTPS uses the console's certificate and basic auth the one account `set metrics password` makes: the client hashes the password (PBKDF2-SHA256, 200000 rounds, salted) and f-confd writes the hash to `/etc/f/metrics-users`, `0600 root`. systemd hands the certificate, its key and that file to the process (`LoadCredential=`); its user can read none of them. Without `auth` the endpoint is read-only and tells whoever reaches it the box's zones, ports and table names, never a secret or a payload: no label carries an address of a client, a password or a key.

## Filtering by name (f-l7) on an appliance

A rule on a name (`tls.sni`, `http.host`) is decided by f-l7, the one part of f that reads bytes an attacker chooses: a client's TLS ClientHello or HTTP request head. So it is the part that holds nothing (LAYER7_REDESIGN.md § 10). It runs only where filtering by name is on (fd.yaml `l7: enabled: true`, `einheit-f set l7 on`); off, `fwd` opens nothing for it and refuses a policy with rules on names.

**What f-l7 runs as.** `f-l7.service` (`deploy/systemd/f-l7.service`): a user made for each run (`DynamicUser=yes`) in the group `f-l7`, with an empty capability set (`CapabilityBoundingSet=`, `AmbientCapabilities=`, `NoNewPrivileges=yes`), a read-only file system but for its runtime directory (`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`), no kernel tunables, modules or cgroups, no namespaces, no personality change, no writable executable memory, native system calls only, `@system-service` with `@privileged @resources @mount @module @raw-io` refused except `bpf` itself, sockets of `AF_INET`, `AF_INET6` and `AF_UNIX` only, and `MemoryMax=256M`. It opens no file, map or socket of its own.

**What `fwd` hands it.** `fwd` keeps every privilege: it loads and pins the programs and maps, makes f-l7's two raw sockets (`IPPROTO_RAW`, IPv4 and IPv6, with `SO_MARK` set to `l7.mark`; this is why `fd.service` has `CAP_NET_RAW`) and a packet socket (`AF_PACKET`, `SOCK_RAW`, protocol 0, which receives nothing, marked with `l7.mark` and `l7.link_mark`; only behind the link guard, below, and not with fd.yaml `l7.link: false`), and listens on `/run/f/l7.sock`, `0660 root:f-l7`. A process that connects there is handed, by `SCM_RIGHTS`: the four copy rings, `conntrack`, `conntrack6`, `fwl_l7_cfg` (the heartbeat and the mark), `fwl_l7_stats`, `fwl_l7_hop` (the link each held connection was forwarded by, which it only reads), the two raw sockets, the packet socket, one end of a datagram socket pair, and a document with the policy's `l7.json` and the entries of the tables it reads. Operations on a passed descriptor need no capability, so f-l7 needs none; `bpf` stays allowed for the map reads and writes on those descriptors, and a program load needs `CAP_BPF`, which the unit cannot have.

**Its own seccomp filter.** Before it reads a byte of anyone's and before its first thread, f-l7 installs a filter of its own on every thread (`src/l7/seccomp.cc`), so it holds wherever f-l7 runs, inside the unit's filter or without one. `bpf(2)` is let through only for `BPF_MAP_LOOKUP_ELEM`, `BPF_MAP_UPDATE_ELEM` and `BPF_MAP_LOOKUP_AND_DELETE_ELEM` (the verdicts and the heartbeat), `BPF_MAP_GET_NEXT_KEY` and `BPF_PROG_TEST_RUN` (the walk of conntrack after a reload, which relabels the allowed connections whose rule moved by running the relabel program `fwd` loaded and handed it: [FWL_V04_SPEC.md § A decided flow across a reload](FWL_V04_SPEC.md#a-decided-flow-across-a-reload)) and `BPF_OBJ_GET_INFO_BY_FD` (which libbpf's ring buffer asks of each ring before it maps it); any other command, a program load, a map create, an attach, a lookup of an object by id, a delete, answers EPERM. `socket(2)` is allowed for `AF_UNIX` alone (the connection to `fwd`; an IP socket of any type, a raw or a packet socket is killed: for `proxy to`, `fwd` opens and connects both legs of a terminated connection), `sendto(2)` and `sendmsg(2)` without `MSG_FASTOPEN` (which would connect a socket), with `accept4`, `setsockopt`, `getsockname` and `getpeername` for the listeners and legs `fwd` hands it, `clone(2)` for a thread alone (`clone3` answers ENOSYS, so the C library uses `clone`, whose flags the filter can read), and `ioctl(2)` answers ENOTTY. Every other system call is on an allow-list of 60 or so (memory, threads, the rings' `mmap` and `epoll`, sending and receiving on the handed sockets, the clock, writing its stats file and its log); one not on it, an `execve`, a `fork`, an `AF_INET` socket, a `ptrace`, kills the process with SIGSYS, and the policy's fail mode decides held connections as for any crash, until `Restart=` brings it back. A filter that cannot be installed stops f-l7 at its start (it does not run without one). `f-l7 --seccomp log` makes the kernel log a call off the list instead of killing, for finding one a new platform needs; `bpf` stays narrowed. The filter is built for x86_64, aarch64, riscv64 and ppc64el; on another architecture f-l7 does not start. `tests/test_l7_seccomp.cc` installs it in a child and holds it to this: forbidden `bpf` commands answer EPERM, the map commands reach the kernel, threads, `AF_UNIX` sockets and their `connect`, a handed TCP socket's options and files work, an IP socket of any type, a packet socket, a send with `MSG_FASTOPEN`, an `execve` and a `fork` are killed.

**What it sends back.** Over the datagram socket only: drop events, its counters once a second, and the name of each connection it decides (every denied one; an allowed one only in a zone with `l7_names = all`). `fwd` reads each as a fixed record or a JSON document behind a four-byte tag, at most 4 KiB; anything else is counted (`unreadable` in `show l7`) and dropped. Names are attacker-chosen strings: f-l7 keeps only a name it could normalise (letters, digits, `-`, `_` and dots, at most 253 bytes), and every page and command that shows one escapes it.

**What a compromised f-l7 could do.** Alter or withhold the opening bytes of the connections the policy holds for it, decide those connections as it likes, write any conntrack entry through the descriptor it holds (the relabel programs it is handed change no more than an allowed entry's label), and send packets with forged sources through its raw sockets, marked so the egress tracker leaves them alone. Through the packet socket it can send no more than that: every frame it sends there carries both of fwd's marks, which it cannot change (setting a mark needs a capability, and `setsockopt` is off its seccomp list), and the link guard that `fwd` attaches at every interface's egress (and at every interface that appears later, before anything else runs there; pinned, so it holds while `fwd` is gone) drops any such frame that is not a held connection's TCP segment or QUIC datagram, untagged IPv4 or IPv6, on the interface its connection was forwarded by and with the MACs it was forwarded with. For a connection the kernel forwards, the frame is the client's own, on the port the connection came in by with the MACs its segments arrived with, and the guard turns it into that port's ingress, only for a port `fwd` wrote as a zone port (on a Kubernetes node, a pod's veth, only where the address map `fwd` writes when it attaches the pod puts the frame's source behind that veth; the pods' program lets such a frame by on f-l7's mark, which no frame from a pod can carry): the kernel then routes and translates it as it does the connection's other packets, and f-l7 can make it enter no other port, for no other connection. Where the port runs generic XDP, which runs on such a frame again, the guard appends a seal of 16 random bytes after the IP packet, and the zone's program lets a frame ending in it by untouched; `fwd` writes the seal, f-l7 is not handed it, and a host on the LAN that sends the same frame cannot know it, so its copy is held and decided as any other (FWL_V04_SPEC.md § Layer 7, "Where f-l7's packets leave"). A forged ARP reply, a frame of another EtherType, a broadcast, another source or destination MAC, another interface, or a connection f-l7 does not hold is dropped, counted (`link_refused`) and recorded as a drop event (`link guard: <why>`), and `fwd` logs it. Short of the guard at every interface, `fwd` does not hand the socket. It can receive nothing on the socket and change none of its options. `l7.link: false` hands no packet socket at all (FWL_V04_SPEC.md § Layer 7, "The link guard"). For `proxy to` it holds the terminated connections themselves (both sockets) and may ask `fwd` for their far legs, but `fwd` answers only for a 4-tuple conntrack holds as terminated, connects the onward leg itself to that tuple's own destination and the proxy leg only to an upstream the loaded ruleset declares (`include/f/l7/broker.h`), so f-l7 binds no address but a terminated connection's client's and reaches nowhere else; disconnecting a handed socket and connecting it elsewhere gets no further than the egress, where the link guard's terminate pin drops a segment of a socket with f-l7's mark whose tuple conntrack does not hold as terminated (`not_terminated`). It could not load BPF, change the policy or the box's configuration, open another file, or reach a connection the policy does not hold except through those maps and sockets. Killed, stopped or stuck, it stops writing its heartbeat, and after a second each zone's `l7_unavailable` decides: `closed` (the default) resets a held connection at both ends (the zone's tc companion), `bypass` lets it through uninspected.

**What is kept.** Names are kept on drops (the drop events `fwd` holds, 2,048 at most) and, for `show l7 flows`, the most recent 4,096 decisions with a name, in `fwd`'s memory only. The names of connections f-l7 allowed are kept only where the zone says `l7_names = all`: there each is also a flow record (`fwd`'s `flows`, hook `l7`, 4,096 at most in memory), which f-events writes to the journal as an `f-flows` line where the `flows` log stream is on, at most 100 a second a zone (`f-l7 --names-per-s`); the rest are counted, not kept.

## Updates on an appliance

An appliance updates f when an admin asks ([install.md § Updating](install.md#updating)). What that path trusts:

- **One key.** The package carries the public key of f's APT repository (`/usr/share/keyrings/einheit-archive-keyring.asc`), and the source `f-update` writes names it with `Signed-By:`. apt then accepts this source's `Release` file only with a valid signature by that key, and no other key on the box (Debian's included) can sign for it. A package built without the key carries none, and `update check` refuses rather than trusting anything. The repository's secret key is kept as the site repository's `APT_GPG_KEY` secret and signs nothing else. Its fingerprint is `9F59 70C1 4BD6 1823 FA30  0FAD 0D10 8503 EA4C 13AD` (`einheit APT archive <ci@einheit.dev>`, ed25519).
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
## SSH on an appliance

With the `ssh` feature on (the `appliance` profile) f can run the box's SSH server. It does not until `system.yaml` says `ssh:` (`einheit-f set ssh enabled on`, or *Run SSH with f* under Settings › Access › SSH): until then sshd is the image's or the distribution's, and f writes nothing for it. In the `host` and `kubernetes` profiles the feature is off, because sshd and the accounts of a host belong to the host's own administrator.

**Who may sign in, and as what.** sshd admits the groups `root`, `f-admin` and `f-operator` and nobody else (`AllowGroups`), so an account f did not make for SSH, the image's `operator` included, is refused. SSH access follows the console account:

| console role | over SSH |
|---|---|
| admin | an OS account of the same name in `f-admin` (and `f-control`), shell `einheit-f` with the admin role; the CLI's own `shell` command, which is admin-only and audited, gives a shell as that user; local port forwarding (to reach a console kept on loopback) |
| operator | an OS account in `f-operator` (and `f-control`), shell `einheit-f` with the operator role, `--locked` (no pager, no shell escape); nothing forwarded (`DisableForwarding` for the group, and `restrict,pty` on each of its keys) |
| viewer | none |
| root | with a key from root's break-glass list (`/etc/f/ssh/authorized_keys/root`, an admin's to change) or root's own `.ssh/authorized_keys`, never with a password (`PermitRootLogin prohibit-password`, or `no`) |

An account exists only while its console user is an admin or an operator **and has a key**. It has no password (`*`), its home is `/home/<name>`, and its GECOS says `f console account`. Removing the user's last key, making them a viewer, or removing the console account removes the OS account and ends its sessions; demoting an admin to operator changes the group and ends its sessions, so no session keeps a role its user no longer has. `f-ssh-sync.path` sees `einheit-f set ui user` and `no ui user` change `/etc/f/ui-users` and brings the accounts up to date within a second. f touches only accounts it made (`/var/lib/f/ssh/accounts.json`): a console user whose name is already an account of the system (`root`, a daemon's, the image's `operator`) gets no SSH, and the console and `show ssh` say why.

The role of an SSH session is the CLI's own judgement from those groups, as for any local user (einheit-cli `auth.cc`): `fd` and `f-confd` still check no role, and `f-control` reaches both sockets. That is why an operator's session is `einheit-f` and nothing else.

**Where keys live.** One store, `/etc/f/ssh/keys.json` (`0600 root`), written only by `f-confd`: the console runs as `www-data` and an admin over SSH is not root, so both hand a key to `f-confd`, which checks it with the same function the console's field runs (einheit-ui's `ssh-pubkey`), refuses a private key as one and keeps neither it nor its text in the log, and records who added each key and when. One key is one person's: a key already on another account is refused, so the log can say who signed in. From the store, `f-ssh-sync` (run as `f-ssh-sync.service`, root, because it writes `/etc/passwd`, `/etc/shadow` and `/home`, which `f-confd`'s sandbox does not allow) writes one file per account in `/etc/f/ssh/authorized_keys/` (`0644 root`, the directory `0755 root`), each key under a comment line with its fingerprint, size, type, when it was added and by whom. sshd reads an account's keys from there and from nowhere else (`Match Group`), so nothing in a home directory adds one.

**What f writes for sshd** is one drop-in, `/etc/ssh/sshd_config.d/10-f.conf` (`0644 root`), generated by `f-confd` in an `apply system` from `ssh:` ([system-yaml.md § ssh](reference/system-yaml.md#ssh)): the port, `PubkeyAuthentication yes`, `PasswordAuthentication` and `KbdInteractiveAuthentication` (off once any account has a key, unless the document says otherwise), `PermitRootLogin`, `AllowGroups`, `AuthorizedKeysFile`, and no X11, agent, tunnel or socket forwarding for anybody. Debian's `sshd_config` includes the directory first and sshd keeps the first value it reads, so the drop-in wins over the file and over later drop-ins. It is checked with `sshd -t` where it lies and taken back if sshd refuses it; then the accounts are brought up to date, and `ssh.service` is reloaded (sessions stay), started, or stopped and disabled.

**How lockout is prevented.**

- **The confirm window.** A change of `ssh:` is an `apply system` and has its window: a port, a password setting or SSH turned off that cuts the session that made it goes back by itself unless confirmed, and the revert puts the previous drop-in back and reloads sshd.
- **Nobody locked out by a change somebody asked for.** `f-confd` refuses to apply `ssh:` when no admin or operator would have a key, root's lists are empty (or root may not sign in) and passwords would let nobody in, and refuses `password: off` while no account has a key, saying what to do. The way back from a change (a revert, a rollback to what ran before) is never refused for it.
- **The last key.** Removing a key is refused when it is the last way anybody could sign in over SSH.
- **The port.** The CLI and the console refuse a port no zone of the policy admits, and never open one: the policy does, through its own candidate and window.
- **The console stays.** SSH off, or left to the system, is never refused: the console on the LAN is the way in then, and the box's local console with root's password is the last one.

What it does not do: f does not take sshd over on a box that did not ask, does not touch the image's `operator` account (it is refused by `AllowGroups` once f runs sshd), and does not manage root's own `.ssh/authorized_keys`, which provisioning writes.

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
