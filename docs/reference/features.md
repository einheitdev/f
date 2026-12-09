# Feature switches

f runs in three shapes: its own appliance, where it owns the whole network; a firewall on a host that already has a network; and a Kubernetes node. Most of what the appliance needs (addresses, VLANs, the hostname, DHCP, DNS, NTP) belongs to somebody else on the other two. The feature switches say which of it this box does at all.

A feature that is off is not a feature that is unused. It has no commands in `einheit-f`, `f-confd` refuses a `system.yaml` that configures it, and a service that belongs to it is not running. Nothing in the CLI or the console turns one on. (Where each of them is enforced, the console included, is under [Where it is enforced](#where-it-is-enforced).)

```
$ einheit-f show features
 FEATURE        │ STATE │ FROM
 interfaces     │ off   │ profile
 vlans          │ off   │ profile
 identity       │ off   │ profile
 zones          │ on    │ profile
 dhcp           │ on    │ override
 ...
Read from /etc/f/features.yaml (profile host).
```

## The file

```yaml
# /etc/f/features.yaml
profile: host
features:
  dhcp: on
```

| Key | Values | |
|---|---|---|
| `profile` | `appliance`, `host`, `kubernetes` | A state for every feature. `appliance` when left out. |
| `features` | a mapping of feature to `on` or `off` | Changes single features on top of the profile. |

Two places are read, and the first that exists is the whole answer:

| Path | Whose |
|---|---|
| `/etc/f/features.yaml` | This box's. Mode 0644, owned by root. |
| `/usr/share/f/features.yaml` | The shape an image or a package ships, for a box that has no file of its own. |

They are not merged. What a box does can be read from one file, and `show features` says which one. An image builder who wants every box of an image to be a host firewall ships the second; whoever installs one box and wants it different writes the first.

**With neither file the box is an appliance and every feature is on.** That is what every box built before this file existed is, so nothing changes for it.

**Anything f does not recognise is an error, and an error turns every feature off.** An unknown key, an unknown feature, an unknown profile, a value that is neither `on` nor `off`, YAML that does not parse, a file that exists and cannot be read: each is reported with its line (`FT001` to `FT004` in [error-codes.md](error-codes.md)), and until it is fixed nothing optional runs. A switch that exists to keep something off does not turn it on because of a typing mistake. The firewall, the loaded policy and the box's network configuration are not features and are not touched; `f-sysconf features` checks the file before you rely on it.

### Why it is not in `system.yaml`

The CLI and the console edit `system.yaml`. A switch living there would be one `set` away from being turned back on by the people it is meant to bind, and it would travel with every rollback of the system configuration. `features.yaml` is read by f and written by nobody but root with an editor, an installer, or an image builder. There is no `set feature` and no console control, and `save config` / `load config` do not carry it.

## The features

| Feature | Gates | `appliance` | `host` | `kubernetes` |
|---|---|---|---|---|
| `interfaces` | f addressing ports: `address`, `address6`, `gateway`, name pinning, MTU, link state, `routes`. Off means every port in `system.yaml` must be `addressing: external`. | on | off | off |
| `vlans` | 802.1Q subinterfaces (`vlan`, `parent`). | on | off | off |
| `identity` | `hostname` and `timezone`. | on | off | off |
| `zones` | `zones`, and each interface's `zone`, in `system.yaml`. | on | on | off |
| `dhcp` | The DHCP server (`services.dhcp`), its reservations, the lease and device views, and the console's Network › DHCP and Traffic › Leases pages. | on | off | off |
| `dns` | The DNS forwarder (`services.dns`), the host records (`services.dns_hosts`), and the console's Network › DNS page. | on | off | off |
| `ntp` | Time sources and the NTP server (`services.ntp`), `show time`, and the console's Network › NTP page. | on | off | off |
| `log-forwarding` | Copying the log to a collector (`logging.remote`), and the console's Network › Logging page. | on | off | off |
| `policy-edit` | Changing the policy from this box: the candidate, the editor, rules, commit. For a box whose policy is delivered from elsewhere. | on | on | off |
| `forwards` | Port forwards written from this box: `set forward`, `no forward` and the console's Policy › Forwards page. | on | on | off |
| `tables` | Bans and table entries written from this box. | on | on | on |
| `endpoints` | Attaching and listing endpoints (containers, pods). | on | on | on |
| `console-users` | The web console's own accounts: `set ui user`, `no ui user`, `show ui users`, the console's Settings › Access › Console users and My account › Password. | on | on | off |
| `console-lan` | The web console listens on a management zone's address, over HTTPS. Off, it is on loopback only. | on | off | off |
| `updates` | f updating itself from its APT repository when an admin asks: `update check`, `update apply`, `update confirm`, `show update`, the console's Settings › Updates, and `f-update.service`. Off, the system's own apt updates f ([install.md § Updating](../install.md#updating)). | on | off | off |
| `web-terminal` | The web console's terminal: `einheit-f` in the browser for an operator or an admin, run by `f-terminal` as that person ([dashboard.md](../dashboard.md#terminal)). Off, the console has no terminal button, page or socket, and `f-terminal` refuses. | on | off | off |
| `ssh` | f running sshd (`ssh:` in `system.yaml`: its port, passwords and root's login), an OS account for each console admin or operator with an SSH key, and the keys: `show ssh`, `set ssh`, `add ssh key`, `no ssh key`, the console's Settings › Access › SSH and My account › SSH keys, and `f-ssh-sync`. Off, sshd and the box's accounts are the host's own administrator's: on a host or a Kubernetes node f must not make OS accounts or rewrite sshd's configuration ([security.md § SSH on an appliance](../security.md#ssh-on-an-appliance)). | on | off | off |
| `backups` | The box backing its configuration up by itself, on a schedule or after every applied change, into `/var/lib/f/backups`: `backup now`, `show backups`, `set backup schedule`, `set backup keep`, `restore backup`, `no backup`, the stored backups on the console's Settings › Backup, and the `f-backup` units. Off, a backup is a download (`save config`) ([install.md § Backups](../install.md#backups)). | on | on | off |
| `history` | The configuration's history in git: a commit for every confirmed change with who made it, pushed to a remote over SSH when one is set: `show history`, `set history remote`, `history push`, `restore history`, the console's Changes › History, and the `f-history` units ([howto](../howto/keep-the-configuration-in-git.md)). Off, nothing is recorded. | on | on | off |
| `metrics` | The box's own Prometheus endpoint (`metrics:` in `system.yaml`, `set metrics`, `show metrics`, the console's Settings › Monitoring, and `f-metrics.service`). Off on a Kubernetes node, where `f-agent` serves the node's metrics ([observability.md § On an appliance](../observability.md#on-an-appliance)). | on | on | off |

`host` gives up the network and keeps the firewall: zones, the policy, port forwards and tables stay. `kubernetes` is a node where `f-agent` delivers the policy and the endpoints: what is left is reading the datapath, the tables (`kubectl f unban` and `einheit-f table forget` write them) and the endpoints.

Reading the datapath is never a feature: `show status`, `show policy`, `show drops`, `show verdict`, `show nat`, `show conntrack`, `show counters`, `show interfaces`, `show zones`, the daemon's own settings (`set log level`, `set conntrack`), `reload firewall`, `save config` and `load config` are on every box.

mDNS and ARP handling are not in this table because f has nothing of either to turn off. It runs no mDNS responder or reflector. It has no ARP proxy and no ARP setting: `fd` asks the kernel to resolve the next hops the datapath forwards to, and an endpoints zone drops forged ARP from a pod, and both are part of forwarding and filtering, not services. When such a service is added it gets a row here, and with it a default in each profile.

### Services and units

| Unit | Runs when |
|---|---|
| `f-dnsmasq.service` | `dhcp` or `dns` is on, and `system.yaml` configures nothing of the two that is off |
| `f-chrony.service` | `ntp` is on |
| `f-update.service` | `updates` is on |
| `f-backup@.service`, `f-backup.timer`, `f-backup-change.path`, `f-backup-schedule.service` | `backups` is on |
| `f-history.service`, `f-history-push.service` (`f-history.path` and `f-history-push.timer` start them) | `history` is on |
| `f-metrics.service` | `metrics` is on, and `system.yaml` says `metrics: enabled: on` |

A unit that may not run is held off in three places. The unit itself asks before it starts (`ExecCondition=/usr/bin/f-sysconf gate <unit>`), so systemd skips it at boot and when started by hand. `f-confd` stops and disables one that is running, when it starts and on every apply. And `f-install verify` and `show install` do not report a missing `dnsmasq` or `chrony` on a box where its features are off.

`dhcp` and `dns` share one dnsmasq. With `dhcp` off and `dns` on, a `system.yaml` that still has a `services.dhcp` block stops the whole unit, DNS included, until the block is removed: there is no running dnsmasq with half its configuration taken out.

## Features and `addressing`

[`addressing: external`](system-yaml.md#addressing) is a statement in `system.yaml`, for the document and for each port, of who addresses it. It can be edited like the rest of that file. The `interfaces` feature is the gate above it: with `interfaces` off, `addressing: f` is not something the document may say.

| `interfaces` | `system.yaml` says | Result |
|---|---|---|
| on | `addressing: f`, or nothing | f addresses the port |
| on | `addressing: external` | the host addresses the port; f only puts it in a zone |
| off | `addressing: external` for every port | the same, and nothing can change it from this box |
| off | `addressing: f` on a port, or nothing stated | refused (`FT011`): write `addressing: external` |

A document that states no `addressing` is read as `f` ([why](system-yaml.md#the-default-and-how-it-is-chosen)). Turning `interfaces` off does not change that reading, because one file silently changing what another means is how a port ends up with no address; the document is refused instead and the message says which line to write.

`identity` works the same way against `hostname` and `timezone`, and each service feature against its block under `services`.

## What happens when a switch is thrown

**`system.yaml` configures something that is now off.** Every apply of that document is refused, whole, with the feature and the file named:

```
error[FT010]: 22:13: system.yaml serves DHCP in zone 'lan' (`services.dhcp`), but DHCP is turned off on this box (/etc/f/features.yaml)
  hint: remove it from system.yaml, or have `dhcp: on` written to /etc/f/features.yaml by whoever owns this box's shape
```

`check system`, `apply system` (with or without `f-confd`) and `f-sysconf check` all say the same thing, and a change applied from the console is refused by `f-confd` with it. The `no dhcp` verb is gone with the feature, so the block is removed from `/etc/f/system.yaml` by hand, by the same person who edited `features.yaml`.

**A box that was already running that document keeps running, with the service stopped.** The switches are read on every apply and when `f-confd` starts, never cached. What fails closed is the service: `f-dnsmasq` or `f-chrony` is stopped and disabled at once, and `f-confd` says so in its log and in the answer to the apply. What does not change is everything else: addresses, VLANs, zones and the hostname stay as they were last applied, because taking an address away from a running box when a file changes is how the box is lost. The refusal of every further apply is what makes somebody clean the document. Boot is never blocked: `f-confd` starts with a document in conflict, and with a `features.yaml` in error, and logs what is wrong.

**From on to off with a clean document.** At the next apply (or the next start of `f-confd`) the unit is stopped and disabled, and the report has a line for it:

```
f-dnsmasq.service: stopped and disabled: DHCP is turned off on this box (/etc/f/features.yaml)
```

**From off to on.** Nothing starts by itself. The commands and pages are back in a new shell or a restarted console, and the service starts when a `system.yaml` that configures it is applied.

**A shell that was open.** Which commands exist is decided when `einheit-f` starts. A command that was listed before the switch was thrown is refused when it runs, with the same sentence.

Do not change `features.yaml` while a confirm window is open on a system change. Reverting applies the previous document, and a previous document that configures what has just been turned off is refused like any other.

## Where it is enforced

| Layer | What it does |
|---|---|
| `f-confd` | Refuses a candidate that configures a feature that is off (`FT010`, `FT011`); stops and disables units that may not run; reads the file on every apply. |
| The service units | `ExecCondition` asks `f-sysconf gate`, so a unit that may not run does not start. |
| `einheit-f` | Does not register the commands of a feature that is off: they are absent from `help`, the overview, completion and `help all`. Run as `einheit-f <command>`, a hidden command answers with the feature and the file (`DHCP is turned off on this box (/etc/f/features.yaml)`), and exits 1. `show status` and `show system` carry one line when a features file is in force. |
| The console | A feature that is off is not in the console: its navigation entry and its entry in *Go to a page* are gone, its forms and CLI lines are not rendered, a GET of one of its pages is the console's own 404 and a POST to one of its routes is refused with 403 and the reason. That is decided on the server before a handler runs (`GateRoute`, from `ConsoleSurfaces` and `ConsoleAllows` in `adapters/common`), and the file is read again whenever it changes. `policy-edit` takes the builder, Forwards, the editor, the review and the change log; `forwards`, `tables`, `dns`, `ntp` and `log-forwarding` each take their page, `dhcp` takes DHCP and Leases with the lease stream; `interfaces` takes the address form and Network › Routes. The review of a system change validates as `f-confd` will (`FT010`). See [dashboard.md](../dashboard.md#feature-switches). |
| `f-install verify` | Does not look for `dnsmasq` or `chronyd` when their features are off. |

`fd` does not read the file. A control-socket client that is not `einheit-f` (`fctl`, `f-agent`) is not held to `policy-edit` or `tables`: on a Kubernetes node the agent writing the policy and the tables is the point.

Inside the interactive shell a hidden command gets the shell's own "no matching command", with the commands the verb does take; the sentence that names the feature is printed for a one-shot command.

[cli.md](cli.md) lists every command with the feature it hangs on.

## Checking it

```
$ f-sysconf features
  interfaces      off  profile   addresses, gateway, MTU, ...
  ...
profile host (/etc/f/features.yaml); off: interfaces, vlans, identity, dhcp, dns, ntp, log-forwarding
```

It exits 1 when the file is in error and 7 when `system.yaml` configures something that is off. `f-sysconf features --porcelain` prints one `<feature> <on|off> <origin>` line per feature for scripts, and `f-sysconf gate f-dnsmasq.service` exits 0 when that unit may run.
