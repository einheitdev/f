# Architecture: the datapath and the services around it

An f appliance runs one thing that matters to every packet and several things that matter to some people some of the time. `fd` loads the policy into the kernel and keeps it there. Around it, `f-confd` applies `system.yaml`: interfaces and addresses through systemd-networkd, DHCP and DNS through dnsmasq, time through chrony, log forwarding through rsyslog, and more services to come (SSH, a metrics exporter, backups, perhaps a VPN or a reverse proxy). The console and the CLI are clients of both.

This page is the rule for how those parts are allowed to depend on each other, and why. Every new service follows it.

## Why: the pfSense failure

pfSense keeps one configuration document, and a filter reload that also regenerates the configuration of every installed package. A broken HAProxy configuration (the classic) can therefore stop the rules from loading, block a change that has nothing to do with HAProxy, or take the box down. The firewall is held hostage by its least reliable add-on.

f must make that structurally impossible: a service that is broken, missing, crash-looping or starved can cost the users of that service, and nothing else.

## The rules

### 1. The datapath never depends on a service

`fd` starts, loads the last good policy and filters with no `f-confd`, no network service and no console running.

- `fd.service` is ordered after `network-pre.target`, `sys-fs-bpf.mount` and `systemd-networkd.service`, and before `network.target`. It names no f unit in `After=`, `Wants=`, `Requires=` or `BindsTo=`.
- A policy apply (`reload firewall`, `commit`, the console's policy pages) goes to `fd` over `/run/f/control.sock` and never waits on, calls, or is refused because of a system service. `fd` does not know `f-confd` exists.
- A system apply never reloads or restarts `fd`. `f-confd` writes networkd units, service fragments and sysctl drop-ins; the running `net.ipv4.ip_forward` is `fd`'s alone (see `src/confd/system_backend.cc`, the sysctl comment in `SystemBackend::Install`).
- Packets do not run in any process. XDP and tc programs run in the kernel's softirq context, outside every cgroup, so a service that spins, leaks or forks cannot slow the datapath by being busy. What it can starve is `fd`'s control loop (the watchdog, the conntrack and NAT collectors), which rule 4 protects.

### 2. Each service is an island

A service is a module of one shape, declared in [`include/f/sysconfig/service_module.h`](../include/f/sysconfig/service_module.h):

| part | what it is | dnsmasq | chrony | rsyslog |
|---|---|---|---|---|
| section | the part of `system.yaml` it reads | `services.dhcp`, `services.dns`, `dns_hosts` | `services.ntp` | `logging.remote` |
| generator | `render`: the document to one artifact | `PlanDnsmasq` | `PlanChrony` | `PlanRsyslog` |
| validator | `check`: the service's own checker, over the candidate artifact, before anything is replaced | `dnsmasq --test` | `chronyd -p` | `rsyslogd -N1` |
| unit | its own systemd unit, never shared with another service | `f-dnsmasq.service` | `f-chrony.service` | `rsyslog.service` (the distribution's; f adds a fragment and never stops it) |
| health | the unit's state read back from systemd (`ClassifyState`), and for a server where the kernel shows it listening | `show services` | `show services` | `show services` |
| revert | the prior document applied again by the same path | | | |
| feature switch | [`reference/features.md`](reference/features.md), by unit | `dhcp`, `dns` | `ntp` | |

A service's failure is reported against that service: by its unit name in `show services`, as a `SERVICE DOWN` line in `show status`, and as a banner on the console's overview that says the firewall does not depend on it.

### 3. A change is judged by what it touches

`PlanModuleChanges` decides, once per apply, which modules a change touches: those whose section renders differently between the running document and the new one, whose generated file is missing or out of date, or every one on `apply system force`.

- Only touched services are validated, written, restarted and judged. An untouched service's file is not rewritten, its checker is not run, and its unit is not started, restarted or stopped.
- An untouched service's state is reported and never used to refuse. A dnsmasq that was already failing does not block an interface address or a route; a box without the `dnsmasq` binary can still change a route; a hand edit of one service's file does not refuse a change to another.
- A change that fixes a broken service is applicable. The change touches that service, so its unit is cleared (`systemctl reset-failed`, which a unit systemd gave up on needs before it will start again), started, and judged on the result. A hand edit that the service's own checker refuses is replaced by the change that repairs it rather than refused as drift.
- Atomic for what was submitted together. If anything fails after the first byte is written (a touched service will not run on its new configuration, `networkctl reload` fails, a hostname will not set) the prior document is installed again by the same path: the networkd units, the service files and `system.yaml` are what they were, the touched services are restarted on their old files, and the refusal says `the change was NOT applied ... taken back whole and the configuration that was running still is`. Only if that way back itself fails is the change reported as `written but NOT live`.
- A service's own checker refusing its new file refuses the change before anything is written.
- `apply system force` is the repair: every service is touched, its file written again from the document and its unit brought to the state the document asks for. A running service whose file did not change is not restarted.

Before this (until December 2026), every apply re-rendered and re-checked every service and judged every unit the document implied. The case that showed it: `set dhcp ...` on a test box was refused with `configuration written but NOT live: f-dnsmasq.service: systemd did not answer`, and so would have been a static route.

### 4. Resource isolation

`fd` gets priority and protection; every other unit gets a fence. All of it is in the unit files under [`deploy/systemd/`](../deploy/systemd/).

| unit | OOMScoreAdjust | memory | tasks | CPUWeight | restart |
|---|---|---|---|---|---|
| `fd` | -900 | `MemoryMin=64M`, `MemoryLow=256M`, no cap | | 1000 (and `IOWeight=1000`) | on-failure, 2s, three tries in five minutes, then `failed` |
| `f-confd` | -500 | `MemoryMax=256M` | 128 | 100 | on-failure, 2s backing off to 60s, never gives up (it holds the revert timer) |
| `f-dnsmasq` | 300 | `MemoryMax=256M` | 64 | 50 | on-failure, 5s backing off to 60s, five tries in five minutes |
| `f-chrony` | 300 | `MemoryMax=128M` | 16 | 50 | the same |
| `rsyslog` (drop-in `50-f-limits.conf`) | 300 | `MemoryMax=256M` | 64 | 50 | the distribution's, five tries in five minutes |
| `einheit-f-ui` (the console) | 500 | `MemoryMax=512M` | 256 | 50 | on-failure, 3s backing off to 30s, ten tries in five minutes |

`fd` has no `MemoryMax` on purpose: its cgroup is charged for its BPF maps, and a cap would turn a large conntrack table into a refused map allocation. Protection (`MemoryMin`, `MemoryLow`) is the right direction. `OOMScoreAdjust` is not -1000, so a leaking `fd` stays killable as the very last resort; what the box does then is rule 5.

### 5. Boot, and what the box does when fd cannot run

- `fd` is `Type=notify` and tells systemd it is ready once a policy is in the packet path, so `network.target` is held until the box filters. Every service is ordered `After=fd.service` (and `f-dnsmasq`, `f-chrony` after `network-online.target`), so no DHCP server answers a LAN before the filter is on its port.
- No service `Requires=` or `BindsTo=` `fd`, and `fd` requires none of them: a service that fails at boot never delays or prevents `fd`, and `fd` failing does not stop the services (the console then says the daemon is disconnected).
- The longest a service can wait for `fd` at boot is `fd`'s `TimeoutStartSec=90`.
- `fd` loads `current`, and with `bundle.on_load_failure: fallback` (the default in `fd.yaml`) the previous good bundle when `current` will not load.
- **Fail closed.** If no policy can be loaded, `fd` exits with `net.ipv4.ip_forward` lowered (it lowers it on the way in and the way out, and `ExecStopPost=fd close-forwarding` lowers it again after a crash or a kill). After three failures in five minutes systemd leaves it `failed` and releases `network.target`: the box comes up reachable for management (SSH, the console on the LAN) and does not route. The sysctl drop-in f-confd writes keeps the boot-time floor at `ip_forward = 0`, so nothing routes before `fd` raises it.
- **fd stops or crashes while services run.** The services keep running; none is ordered to stop with it (measured: every service kept its pid). On a clean stop with `on_stop: detach` (the appliance's default in `fd.yaml`) the programs come off the ports and forwarding is lowered: the box forwards nothing until `fd` is back, and never forwards unfiltered. Measured on the KVM guest, `systemctl stop fd`, two seconds, `systemctl start fd`: 2.5 s without forwarding, the blocked flow never passed.
- **A crashed fd does not come back under the shipped unit (open).** On a crash, a kill or an OOM kill the programs stay attached and `ExecStopPost` lowers forwarding, so the box fails closed. The restarted `fd` then has to recognise the program its predecessor left on each port, and reading a program by its id (`BPF_PROG_GET_FD_BY_ID`) needs `CAP_SYS_ADMIN`, which `fd.service` does not grant: `fd` sees `already runs XDP program id N '?', which fd did not attach; refusing to replace it`, fails three times and stays `failed`. The box stays reachable and does not route until somebody runs `ip link set dev <port> xdp off` on every port and starts `fd`. Verified on the KVM guest: with `CAP_SYS_ADMIN` added by a drop-in, a SIGKILLed `fd` was back and forwarding after 1.95 s (`RestartSec=2s`). Granting it, or having `fd` pin its attached programs in bpffs so that a successor can open them without it, is a decision for the datapath, not made here. Independently, `StartLimitBurst=3` in five minutes means a third crash in that time leaves `fd` `failed` by design.

### 6. Future services

HAProxy, WireGuard, an exporter, sshd: each plugs in as one more `ServiceModule` in `StandardModules` and nothing else.

1. A declared section of `system.yaml`, parsed and validated with the rest of the document.
2. A generator that reads only that section and writes one artifact.
3. A validator: the daemon's own check over the candidate artifact (`haproxy -c -f`, `sshd -t -f`, `wg-quick strip`).
4. Its own unit, with the fence of rule 4 and a `StartLimit` so a crash loop gives up instead of churning.
5. A health check: the unit's state through `ClassifyState`, and for a server where the kernel shows it listening.
6. A feature switch.
7. Ports admitted only through the policy pipeline: the operator's policy allows the port, reviewed and applied like any other rule. A module has no hook into `fd`, the policy compiler or another module.

The apply path names no service. A module that needs something the shape does not have (sshd's account sync) does it in its own activation step and reports against its own unit; it never fails a change it is not part of.

## The proof

The rules are held by unit tests ([`tests/test_sysconfig_service_module.cc`](../tests/test_sysconfig_service_module.cc), [`tests/test_confd_isolation.cc`](../tests/test_confd_isolation.cc), the `ReconcileServices` and `ReconcileSharedUnit` cases in [`tests/test_sysconfig_service_units.cc`](../tests/test_sysconfig_service_units.cc)) and by a chaos walk with traffic flowing through the box ([`tests/cli/chaosbox.py`](../tests/cli/chaosbox.py) in a container, `deploy/image/console_vm_scenarios.py chaos` on a KVM guest from the real package under real systemd).

### Results (December 2026)

Traffic, in both: a TCP connect from a LAN client to a server past the uplink every 100 ms (allowed by the policy) and to a second server that would answer (port 9000, dropped by the policy).

| where | service | killed | crash loop | file corrupted by hand | port taken | memory eaten in its own unit |
|---|---|---|---|---|---|---|
| container | dnsmasq | 0 lost, 0 passed | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| container | rsyslog | 0 / 0 | 0 / 0 | 0 / 0 (runs on) | binds no port | 0 / 0 |
| KVM | f-dnsmasq | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0, OOM in its cgroup |
| KVM | f-chrony | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 (runs on, answering nowhere) | 0 / 0, OOM in its cgroup |
| KVM | rsyslog | 0 / 0 | 0 / 0 | 0 / 0 (runs on) | binds no port | 0 / 0, OOM in its cgroup |
| KVM | console | 0 / 0 | 0 / 0 | writes no generated file | 0 / 0 | 0 / 0 |

"0 / 0" is allowed connections lost / blocked connections that passed, over the whole step. In every step a policy change applied and confirmed, an address on another port applied and confirmed and was live, the counter of the LAN zone moved, `fd` kept its pid, the failing service was named in `show services`, `show status` and (for a service that was down) the console's overview, and a normal change to the service brought it back. With a service's port taken, a change that bundled a new address with a change to that service was refused and taken back whole: the address was not applied.

`fd` while the services ran: every service kept its pid. A clean stop, two seconds and a start cost 1.95 to 2.5 s without forwarding on the KVM guest and 1.55 s in the container, and the blocked flow never passed. A SIGKILL is the open defect of rule 5: under the shipped unit `fd` did not come back (21 s measured, then `failed`); in the container, with no systemd to lower forwarding, the programs left attached kept filtering with no gap.

What the walks found on the way, and what was fixed: the CLI judged every unit after f-confd applied (an untouched failing service made a live change exit non-zero); f-confd measured a change against `system.yaml`, which the CLI writes first (a change to DHCP touched nothing); a unit that had been restarting was restarted without `reset-failed` and refused by its start limit; f-confd could not write `/etc/chrony`, `/etc/rsyslog.d` or `/etc/sysctl.d` under its own unit; `f-chrony` could not start beside the distribution's `chrony.service`, nor with `/run/chrony` missing.
