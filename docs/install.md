# Installing f

From a board with a Debian image on it to a box passing traffic. One path, no options. When you reach the end, [first-hour.md](first-hour.md) takes over and turns the box into a testnet gateway you can browse from.

Every command on this page was run on a real target before the page shipped, and the output shown is what came back. Five defects were found doing that; they are named in the margins where they still shape a step.

**Two ways to do this, and the difference matters:**

| | You are here |
|---|---|
| **A factory board.** Nothing configured, nothing connected, you are at a console or a serial cable. | [The short path](#the-short-path-a-factory-board): put the image on it and turn it on. |
| **A VM or server whose network is already configured** (cloud-init, netplan, NetworkManager), which should keep it. This is the usual cloud install. | [The host path](#the-host-path-a-vm-or-server-that-keeps-its-network): install the packages; f filters the ports and leaves their addressing alone. |
| **A Debian box you already have, which f should take over** as a dedicated appliance. Reachable over the network, possibly with an address you care about. | [The long path](#the-long-path-a-box-you-already-have): install by hand, then provision with `--addressing f`. |

**Hardware.** f needs Linux 6.6 or later. It runs on any network card, and is fastest where the card's driver has native XDP; a port without it runs in generic mode, which works but is slower. A port with native XDP that forwards to a port whose driver cannot take frames from native XDP (no `ndo_xdp_xmit`) runs in generic mode too, because the kernel drops every frame native XDP hands to such a driver: on a box with an Intel or Mellanox LAN port and a Realtek r8169 WAN port, both ports run generic. `fctl status` names each generic port and says why, and `show zones` says it under the table. The [XDP driver finder](https://einheit.dev/xdp-drivers/) says, for a card or driver and a kernel or distribution, which XDP the driver has and what that means for f.

---

## Which packages

From 0.17 f is six Debian packages, not one. `f-firewall` is still there, as the package that depends on all the others, so a box that had `f-firewall` upgrades to all of them by itself. Install less when you need less:

| package | what it is | install it for |
|---|---|---|
| `f-firewall-core` | the firewall alone: `fwd` (the daemon `fd.service` runs), `fctl`, the compiler `fwl`, their units, `fd.yaml`'s template and their manual pages. Depends on `clang`, `libbpf-dev` and `fwl`'s Python libraries, nothing of the rest | a host firewall you configure with a policy file and `systemctl` |
| `f-cli` | `einheit-f`, `f-confd` (the system configuration with a confirm window), `f-sysconf`, `f-ssh-sync`, `f-metrics`, `f-events`, `f-probe`, and the dnsmasq, chrony, sshd and rsyslog drop-ins they write | a box you configure with `einheit-f` |
| `f-console` | the web console `einheit-f-ui` and its terminal `f-terminal` | the console in a browser (needs `f-cli`) |
| `f-appliance` | firstboot, `f-update`, `f-backup`, `f-history`, `f-install` and their units | an appliance: provisioning, updates with a confirm window, backups and history (needs `f-console`) |
| `f-kubernetes` | `f-cni`, `f-agent`, `kubectl-f` | f's CNI on a node from Debian rather than from the Helm chart (needs `f-cli`, whose `f_agent` it runs) |
| `f-firewall` | nothing of its own: depends on all five | everything, as before 0.17 |

`f-firewall-core` is also meant to be in Debian itself, built from its own source ([packaging/debian-core](../packaging/debian-core)). einheit's packages take either: each depends on `f-firewall-core` of the same upstream version, whoever built it.

The daemon's program is `fwd` since 0.17. It was `fd`, which is Debian's `fdclone`'s `/usr/bin/fd`. The unit is still `fd.service`, the journal still says `fd`, and on this site "fd" still means the service.

## What has to be on the box

Not a list to check by hand. `deploy/manifest.yaml` is the enumeration (every file, where it goes, and one sentence saying what breaks without it), and two commands read it:

```
$ f-install list        # what the set is
$ f-install verify      # what this box has of it
```

There was no such list until recently, and the cost of not having one was this: `build-aarch64/staging/` was a directory somebody maintained by hand, holding `fd`, `fctl` and `einheit-f-ui`. It had never heard of `einheit-f`, `f-confd` or `f-sysconf`. A box built from it started, logged nothing unusual, and had no anti-lockout timer and no way to turn a configuration into a networkd unit. Nobody found out until a service failed to start.

`f-install verify` exits with the answer, so a script does not have to read English:

| exit | verdict | means |
|---|---|---|
| 0 | `complete` | everything in scope is present |
| 1 | `incomplete` | a required item is missing, or is there and will not run |
| 2 | `degraded` | only optional items are missing, or a file that must **not** be present is |
| 3 | `indeterminate` | something in scope could not be checked; not the same as nothing being wrong |

---

## The short path: a factory board

### 1. Put the provisioning file on the boot partition

Optional, and skipping it is a real choice rather than a mistake. Without it the box comes up as the factory gateway described in [step 4](#4-what-you-get): every port pinned to the bus path it was found on (or its MAC, where udev knows no path), the first port by name as the uplink asking for a DHCP address, the second as the LAN at `192.168.0.1/24` with a DHCP server and a DNS forwarder, and a policy that drops what it was not asked for. A box with one port has no second side: it filters and does not route, and the `system.yaml` it writes says so in its own comments.

With it, the box comes up as the gateway you described. Copy `/usr/share/f/f-provision.yaml.example` to the boot partition as `f-provision.yaml` and edit it:

```yaml
hostname: fw-edge-01
ssh_keys:
  - ssh-ed25519 AAAA... operator@workstation

system:            # this block is /etc/f/system.yaml, verbatim
  zones:
    wan:
      ipv6: off
    testnet:
      ipv6: off
  interfaces:
    wan0:
      mac: "52:54:00:aa:bb:01"
      address: dhcp
      zone: wan
    lan0:
      mac: "52:54:00:aa:bb:02"
      address: 10.10.0.1/24
      zone: testnet
  services:
    dhcp:
      - zone: testnet
        range: 10.10.0.100-10.10.0.200
        lease: 12h
    dns:
      - zone: testnet
        upstream: [9.9.9.9]

policy:
  uplink_zone: wan          # what makes it a gateway rather than a filter
  management_ports: [22, 443]
```

The `system:` block is the system configuration document itself, not a second format that has to be kept in step with it. `f-sysconf check` validates it before the box is provisioned with it, so a typo stops the first boot instead of producing a box that is not the one you described.

If you have a policy of your own, put it beside the provisioning file and name it:

```yaml
policy:
  source: rules.fw
```

It is run through `fwl check` before anything is compiled. A policy that does not compile stops the first boot rather than leaving the box running something else.

On the appliance image the policy firstboot generates is written as a directory, `/etc/f/policy`: `main.fw` with the zone declarations and an `import` line for each zone's file, and `zones/<zone>.fw` with each zone's rules (`fwl split` of the generated text, so the same policy); the files can be renamed and reorganised as you like, with `main.fw`'s import lines saying what is compiled in which order, and `fd.yaml`'s `watch.source` names it. A host the package was installed on, and a policy you supply, stay one file, `/etc/f/rules.fw`. `policy: {form: directory}` or `{form: file}` chooses either way; `einheit-f policy split` and `policy join` convert later, as a change you confirm ([FWL_V04_SPEC.md § Policy directories](FWL_V04_SPEC.md#policy-directories-a-unit-in-several-files)).

> **The v0.1 provisioning format is refused, not ignored.** If your file has `management:`, a top-level `interfaces:`, or `dns:`, firstboot stops and names each key with what replaced it. Those keys described a box that no longer exists; honouring them silently would produce a box that is not the one the file describes.

### 2. Turn it on, with a console attached

`f-firstboot.service` runs once, before `fd`, `f-confd`, `einheit-f-ui` and `f-dnsmasq`, and its output goes to the console as well as the journal. Watch it. This is the one moment where the box tells you everything at once:

```
=== f first boot ===
[    done] verify install: 57 items present
[    done] read provisioning: read /boot/f-provision.yaml
[    done] addressing: f, because this is the f appliance image (/usr/share/f/appliance-image): f generates each port's networkd units and owns its address
[    done] session: local console; nothing to cut
[    done] hostname: fw-edge-01
[    done] ssh keys: 1 added, 0 already present
[    done] fd.yaml: from /usr/share/f/fd.yaml
[    done] system.yaml: from /boot/f-provision.yaml
[    done] apply system: 7 artifact(s) written
[    done] network: networkd reloaded
[    done] policy: generated from the zones in system.yaml
[    done] compile: 2 program(s) in v-20260815T073403Z, current -> v-20260815T073403Z
[    done] plan services: fd.service, f-confd.service, einheit-f-ui.service, f-dnsmasq.service
[    done] start services: 4 unit(s) enabled and running

=== first boot complete ===
    Full report: /var/lib/f/firstboot.json
```

This transcript is from the rig on 2026-08-15. The `addressing` line, and the reading of the provisioning file before the `session` check, were added on 2026-11-29 and have **not** been walked on an image. They are what firstboot prints, as `deploy/tests/test_firstboot_sources.py` checks.

Three things about that transcript are load-bearing:

- **`verify install` runs first.** A board missing `f-confd` has no anti-lockout timer, and finding that out during the change that locks you out is too late. A missing required item stops the run before anything is written, and names the item and the unit it breaks.
- **`start services: 4 unit(s) enabled and running`** is a claim about what systemd reports, not about what `systemctl enable --now` returned. That command exits 0 for a service that started, crashed, and entered auto-restart, and a unit in auto-restart reports `activating`, not `failed`. On the first box this provisioner built, the dashboard had restarted sixty-seven times and every line up to that point said it had started.
- **The marker is written last.** If the run stops, `/etc/f/.provisioned` is not written, so the next boot runs it again. A half-provisioned box that skips its own repair is worse than one that retries.

Exit codes: `0` provisioned, `2` provisioned with something degraded (each degraded step is repeated at the end), `1` stopped, with the step it stopped at, and the box left unprovisioned.

### 3. Check it

```
$ einheit-f show install
every item in the deployable set is present.

verdict: complete (checked /, scope target)

$ einheit-f show zones
 ZONE    │ INTERFACES │ ATTACHED   │ MODE        │ REDIRECTS TO │ MASQ
 wan     │ wan0       │ [OK] wan0  │ [OK] native │ -            │ [--] no
 testnet │ lan0       │ [OK] lan0  │ [OK] native │ wan          │ [OK] yes
```

`ATTACHED` is the column that matters. A bundle that loads and attaches to nothing used to report one zone program and inspect not one packet; the loader refuses that now, and this column is where you see the result.

### 4. What you get

**With a provisioning file**, a gateway: the uplink zone admits replies to flows the inside started, the box's own client traffic, your management ports and ICMP, and drops the rest. The inside zone delivers to the box first (DHCP by port, the gateway address, the management ports), then drops its own broadcast, then masquerades what is left out of the uplink. That ordering is the policy; it is [the storm-shield ordering](../fwl/examples/storm_shield.fw) and it exists because a testnet's DHCP DISCOVER once got masqueraded onto an office network by a policy that had the two verbs in the wrong place.

**Without one**, the factory gateway (*since 0.17*; before, every port was in one zone `mgmt` on DHCP and the box did not route):

| port, by name | zone | what it is |
|---|---|---|
| the first | `wan` | the uplink: a DHCP client. Nothing is admitted on it for management |
| the second | `lan` | `192.168.0.1/24`, a DHCP server handing out `192.168.0.100` to `.199` (12 h), a DNS forwarder, SSH and the console |
| any further | `lan` | in the LAN zone with no address: two ports cannot share a subnet without a bridge, which f does not make. Give it an address of its own |

Plug a laptop into the second port: it gets an address, and the console is at `https://192.168.0.1/` ([step 5](#5-reaching-the-console)). The LAN's traffic leaves through the uplink, masqueraded.

**If the uplink's own network is `192.168.0.0/24` too** (many home routers use it), both sides of the box are one network and neither works reliably. The box changes nothing by itself, because moving the LAN moves the console and every lease. It says so, on its local console beside the setup code and in `einheit-f show status` (`network: LAN AND UPLINK ARE ONE NETWORK`), with the two commands that move the LAN to `192.168.1.1/24`.

This is the appliance image's default only. A box with one port, a host that keeps its network ([the host path](#the-host-path-a-vm-or-server-that-keeps-its-network)), and a box whose `/etc/f/features.yaml` says `profile: host` or `profile: kubernetes` get what they got before: every port in zone `mgmt`, no address from f beyond DHCP, no DHCP server, and a console on loopback. Such a box's `/etc/f/system.yaml` says `THIS BOX FILTERS AND DOES NOT ROUTE` in its own header, with what to change.

Either way the starting policy is `default drop`. The provisioner this replaces wrote an allow-everything default, which is a box that passes every packet while every counter, every dashboard and every status line says the firewall is up.

> **One hole in the default policy is deliberate and is named in the file: the box's DHCP client, udp 67→68.** A DISCOVER goes from 0.0.0.0 to the broadcast address, so the server's answer matches no tracked flow. Everything else the box itself starts (DNS, NTP, `apt`) is tracked on egress, so its answers are `established` ([FWL_V04_SPEC.md § 6.9](FWL_V04_SPEC.md#69-egress-conntrack-tracking-flows-the-box-originates)). Before 0.14 the generated policy also admitted udp 53 and udp 123 by source port, from before that tracker existed. It also drops IPv6 first, explicitly, which is what a policy naming no IPv6 field did anyway; `fwl check` on it prints `ok` and no warning.

### 5. Reaching the console

The web console is on the LAN, over HTTPS, as soon as the box is up. It has no default account and no default password. The first administrator is made from its setup page, and the page asks for something only a person at the box has.

1. **Read the box's screen or serial console.** When the console starts, the box prints two things there and nowhere else:

   ```
    CONSOLE     │ SETUP
    browse to   │ https://192.168.0.1/
    setup code  │ K7QFM-92XWT-HHP4B-C3VDN
    use it      │ once, on the console's setup page
    certificate │ self-signed
    SHA-256     │ A7:A0:5D:57:7E:49:1E:FE:72:71:BA:C5:EA:89:38:5D
                │ 6D:5E:5B:B5:7D:53:FE:50:8E:C9:2B:B2:8D:A1:BA:2C
   ```

   The fingerprint is one value of 32 bytes, written over two rows.

   Over SSH, `sudo einheit-f show setup-code` prints the same.
2. **Browse to `https://<the box's LAN address>/`** from a machine on the LAN. `http://` works too and is redirected. The browser warns about the certificate, because the box made it for itself and no authority vouches for it. Open the certificate's details in the browser and compare its SHA-256 fingerprint with the one the box printed. If they are the same, you are talking to your box; accept it.
3. **Type the setup code, a name and a password** (10 characters or more). The code works once. A wrong one is refused, and after five wrong tries from an address nothing is accepted from it for fifteen minutes.
4. **Log in.** Under Settings, Console certificate, an administrator can replace the certificate with one a browser accepts (`einheit-f set ui certificate <certificate.pem> <key.pem>` does the same); the console starts again with it.

**Where the console listens** is decided by the policy: on the address of the first zone that admits TCP 443 and that no other zone leaves through, which is the LAN of the policy firstboot generated, and never on the uplink. On the factory gateway that is `192.168.0.1`. If the policy names no uplink (a box with one port, a host firewall) or the `console-lan` feature is off, it is on loopback only: `ssh -L 8443:127.0.0.1:443 <box>` and `https://127.0.0.1:8443/`. `journalctl -u einheit-f-ui -g bind` says which address it chose and why. [security.md § The web console](security.md#the-web-console) has the whole of it.

`sudo einheit-f set ui user <name> role admin` still makes an account at the shell, with no code.

### 6. SSH with your own key

Out of the box sshd is the image's: root signs in with the keys the provisioning file named (`ssh_keys:`), and f writes nothing for sshd. To let each person in with their own key and their own console role:

1. **Add your key** in the console under My account › SSH keys (the account menu, top right): paste the line of your `.pub` file (`~/.ssh/id_ed25519.pub`), or choose the file. Each admin and operator adds their own; an admin can add one for anybody with `einheit-f add ssh key <user> <key>`.
2. **Hand sshd to f**: Settings › Access › SSH, *Run SSH with f*, then Changes to apply it. It comes with a confirm window: confirm once you have signed in. `einheit-f set ssh enabled on` does the same at the CLI. f refuses it while nobody could sign in (no key on any admin's or operator's list, none on root's).
3. **Sign in** as `ssh <your console name>@<box>`. The first time, compare the fingerprint ssh shows with the one under Settings › Access › SSH, Host keys, or on the box's local console beside the setup code (`einheit-f show ssh` has them too). You arrive in `einheit-f` with your console role; `ssh <name>@<box> show status` runs one command.

Passwords are off once anybody has a key (`set ssh password on|off` decides it yourself), root signs in only with a key, and a viewer has no SSH. The port is `set ssh port <n>`, which the policy has to admit first (`set rule <zone> allow tcp <n>`): f never opens a port for it. [security.md § SSH on an appliance](security.md#ssh-on-an-appliance) has who may sign in as what, where the keys live and what f writes.

Now go to [first-hour.md](first-hour.md) §5 onwards, or start changing things with [howto/change-something-safely.md](howto/change-something-safely.md).

---

## The host path: a VM or server that keeps its network

The host already has a network, configured by cloud-init, netplan, NetworkManager or ifupdown, and you want f to filter it, not to replace it. This is `addressing: external` ([reference](reference/system-yaml.md#addressing)). f puts the ports in zones and attaches the firewall to them. It writes no networkd unit for them, never changes their addresses, MTU or routes, and runs no `networkctl`, `hostnamectl` or `timedatectl`.

Nothing has to be chosen to get this. **Off the f appliance image, firstboot chooses `external` by itself**, writes that into `system.yaml`, and prints why it did.

These steps were walked on 2026-11-29 in a clean `debian:trixie` container, with the `.deb` built from this tree, and steps 1 and 2 again on 2026-12-05 with the 0.14.0 package built from the release commit (step 1's download against the 0.13.0 release, whose assets are named the same way). The container has a private bpffs and no systemd, so the last step (starting the units) is reported as degraded there. On a VM it starts them. [Host firewall in ten minutes](host-firewall.md) is this path at its shortest, from the download to a port opened in your own policy.

### 1. Install

Download the release's packages and their checksums, check them, and install them:

```
$ gh release download v0.18.2 --repo einheitdev/f \
    --pattern '*.deb' --pattern SHA256SUMS
$ sha256sum -c --ignore-missing SHA256SUMS
f-appliance_0.18.2-1_amd64.deb: OK
f-cli_0.18.2-1_amd64.deb: OK
f-console_0.18.2-1_amd64.deb: OK
f-firewall-core_0.18.2-1_amd64.deb: OK
f-firewall_0.18.2-1_amd64.deb: OK
f-kubernetes_0.18.2-1_amd64.deb: OK
$ sudo apt install ./f-*_0.18.2-1_amd64.deb
```

That is all of f; the release has [one `.deb` per package](#which-packages), and `sudo apt install ./f-firewall-core_0.18.2-1_amd64.deb` alone installs the firewall without the CLI, the console or the appliance's services. Without `gh`, `curl -LO https://github.com/einheitdev/f/releases/download/v0.18.2/<file>` fetches each file ([what each one is](#what-the-release-publishes)). [Step 2 of the long path](#2-install-it) says what apt brings in and what the package puts where. To build the package yourself instead, for another architecture or from a commit, follow [the long path's step 1](#1-build-the-package).

Mount bpffs as in [step 3](#3-mount-bpffs) if it is not mounted. Most distributions with systemd already mount it.

### 2. Provision

Over SSH is fine, because no port's address changes:

```
$ sudo /usr/share/f/firstboot.py
```

With no provisioning document, every port is in one zone, `mgmt`, under the name the host gave it, and the policy is `default drop` with SSH, HTTPS and ICMP admitted. This exact invocation, with no source, is [Host firewall in ten minutes](host-firewall.md#3-let-firstboot-set-the-box-up), which shows its output.

To describe the box, give it a provisioning document. This is the same format as the [short path's](#1-put-the-provisioning-file-on-the-boot-partition), and only the `system:` block differs: its ports carry zones and no addresses.

```yaml
#f-provision
system:
  zones:
    wan:
      ipv6: off
  interfaces:
    eth0:
      zone: wan
policy:
  management_ports: [22]
```

The first line, `#f-provision`, is what marks the document inside cloud-init user-data. In a file it is just a comment. There are three ways to hand the document to firstboot:

| | |
|---|---|
| `--provision PATH` | a file anywhere; `policy.source` is resolved relative to it |
| `--provision -` | stdin |
| `--cloud-init [USER_DATA]` | the instance's cloud-init user-data (default `/var/lib/cloud/instance/user-data.txt`): either the whole user-data, or one MIME part that starts with `#f-provision` or has the type `text/x-f-provision` |

With none of these flags, firstboot looks at `/boot/f-provision.yaml` and at the user-data. If it finds a document in **both**, it refuses rather than picking one. A source you named must deliver: a missing file, an empty stdin, user-data without a part, or two parts all stop the run before anything is written.

Over SSH (simulated with `SSH_CONNECTION` in the container, where it ran as root), with the document as a part of cloud-init user-data:

```
$ SSH_CONNECTION=... sudo /usr/share/f/firstboot.py --cloud-init
=== f first boot ===
[    done] verify install: 60 items present
[    done] read provisioning: read cloud-init user-data (/var/lib/cloud/instance/user-data.txt)
[    done] addressing: external, because this is not the f appliance image (no /usr/share/f/appliance-image), so the host's network is the host's: f will write no networkd unit and rename, address or reload nothing
[    done] session: over SSH, but addressing is external: no port's address changes, so there is no session to cut
[ skipped] hostname: none in the provisioning data
[ skipped] ssh keys: none in the provisioning data
[ skipped] fd.yaml: /etc/f/fd.yaml already exists
[    done] system.yaml: from cloud-init user-data (/var/lib/cloud/instance/user-data.txt)
[    done] apply system: 3 artifact(s) written
[ skipped] network: addressing is external: f wrote no networkd unit, so networkd is not reloaded and no port is touched
[    done] policy: generated from the zones in system.yaml
[    done] compile: 2 program(s) in v-20261205T022635Z, current -> v-20261205T022635Z
[    done] plan services: fd.service, f-confd.service, einheit-f-ui.service
[degraded] start services: 3 of 3 are not running: fd.service (--now cannot be used when systemd is not running ...
```

Afterwards `/etc/systemd/network` held only the host's own unit, and `eth0` had the address it had before. The three artifacts are the forwarding floor, the IPv6 stance (which, with every port external, sets only `net.ipv6.conf.all.forwarding = 0`), and the journald limits.

`system.yaml` came out as:

```yaml
addressing: external
zones:
  wan:
    ipv6: false
interfaces:
  eth0:
    zone: wan
```

(`ipv6: false` is how PyYAML writes back `off`, and the parser reads either.)

**A `hostname:` in the provisioning document is refused** when addressing is external. The host's name belongs to whatever provisions the host, which here is cloud-init's own `hostname:`.

**To make the host an appliance anyway**, pass `--addressing f`, or say `addressing: f` in the `system:` block. Passing a flag that contradicts the block is refused. Then f owns every port, and the [long path's](#6-provision) SSH warning applies.

### 3. From cloud-init

There are two shapes. Both need f installed in the image first: bake the `.deb`s into the image, or install them from the APT repository ([Updating](#updating)) while the image is built.

**A `#cloud-config` that writes the document and runs firstboot.** `cloud-init schema` accepts this, but it has **not** been run at an instance's boot:

```yaml
#cloud-config
write_files:
  - path: /etc/f/provision.yaml
    permissions: "0600"
    content: |
      #f-provision
      system:
        addressing: external
        zones:
          wan:
            ipv6: off
        interfaces:
          ens5:
            zone: wan
      policy:
        management_ports: [22]
runcmd:
  - [/usr/share/f/firstboot.py, --non-interactive,
     --provision, /etc/f/provision.yaml]
```

```
$ cloud-init schema -c cloud-config.yaml
Valid schema cloud-config.yaml
```

**A multipart user-data, with the document as its own part** beside the host's `#cloud-config`. This lets the f part be written and changed separately from the rest of the user-data. Build it with cloud-init's own tool. `--force` is required, because `make-mime` knows nothing about the `x-f-provision` type and warns about it:

```
$ cloud-init devel make-mime -a host.yaml:cloud-config -a f.yaml:x-f-provision --force > user-data.txt
WARNING: content type 'text/x-f-provision' for attachment 2 may be incorrect!
```

At boot, something has to run firstboot after cloud-init has fetched the user-data. Either enable `f-firstboot.service` in the image (it is ordered `After=cloud-init.service`, and with no flags it finds the part), or add a `runcmd` running `firstboot.py --non-interactive --cloud-init`. `firstboot.py --cloud-init` reading that `make-mime` output was run in the container. **Neither boot-time trigger has been run on a real instance**, and nor has cloud-init's handling of a part type it does not know (it is expected to log and skip it).

`--non-interactive` means no operator is at a terminal. It skips only the SSH check: a provisioning system may well be connected over SSH, but there is no session there to lose, and refusing would make the run cloud images depend on impossible. Everything else fails as closed as it does at a console, and the box is not marked provisioned after a failure.

### 4. Check it

From the same container:

```
$ einheit-f check system
ok — /etc/f/system.yaml
$ einheit-f show system
 ZONE │ INTERFACES │ SERVICES │ IPV6
 wan  │ eth0       │ -        │ off

addressing: external
  addressing is EXTERNAL on eth0: this host's own network configuration (netplan, cloud-init, NetworkManager, ifupdown) owns their names, addresses, MTU, routes and IPv6 autoconfiguration. f writes no networkd unit for them and runs no networkctl against them; the hostname and timezone are the host's too, and f runs no hostnamectl or timedatectl.
  f owns which zone each interface is in, the firewall attached to those zones, the IPv4 forwarding floor (fd raises net.ipv4.ip_forward only while it is filtering), IPv6 forwarding, and any dhcp, dns or ntp service bound to a zone.

 INTERFACE │ PINNED TO     │ ADDRESS    │ ZONE │ PRESENT
 eth0      │ (host's name) │ (external) │ wan  │ yes
```

What is still unproven on a cloud: `fd` attaching to the cloud's NIC (native XDP is often unavailable there), and the cloud prerequisites, such as source/destination checks and metadata traffic under `default drop`.

---

## The long path: a box you already have

Debian 13, kernel ≥ 6.6. Steps 1 to 4 were walked on a clean `debian:trixie` container on 2026-11-29, as a stranger would: nothing installed, no `../cli` or `../ui`, every package from apt. A container cannot mount bpffs or run systemd, so step 3 and steps 5 onwards are as they were walked on the rig.

### 1. Build the package

Or skip this step: the release publishes the package, and [the host path's step 1](#1-install) downloads and checks it. Build it when you need another architecture or a commit that is not released.

The build needs git first, to fetch the source, and then the packages listed one per line in `ci/build-deps.txt` (the same list CI and the container build install), plus `dpkg-dev` and `file` for the package itself:

```
$ sudo apt install git ca-certificates
$ git clone --branch v0.18.2 https://github.com/einheitdev/f && cd f
$ sudo apt install $(grep -v '^#' ci/build-deps.txt) dpkg-dev file
$ cmake --preset release
$ cmake --build --preset release
$ cpack --config build-release/CPackConfig.cmake -B build-release/pkg
CPack: - package: /…/f/build-release/pkg/f-appliance_0.18.2-1_amd64.deb generated.
CPack: - package: /…/f/build-release/pkg/f-cli_0.18.2-1_amd64.deb generated.
CPack: - package: /…/f/build-release/pkg/f-console_0.18.2-1_amd64.deb generated.
CPack: - package: /…/f/build-release/pkg/f-firewall-core_0.18.2-1_amd64.deb generated.
CPack: - package: /…/f/build-release/pkg/f-kubernetes_0.18.2-1_amd64.deb generated.
CPack: - package: /…/f/build-release/pkg/f-firewall_0.18.2-1_amd64.deb generated.
CPack: - package: /…/f/build-release/pkg/f-firewall-0.18.2-Linux.tar.gz generated.
```

One `.deb` per package ([which packages](#which-packages)), and the tarball of all of them.

`cmake --preset release` fetches `einheit-cli` and `einheit-ui` at the commits pinned in `cmake/frameworks.cmake`, and the other libraries at the tags in `cmake/deps.cmake`, so the machine needs to reach GitHub. It fetches no test framework: the release preset builds no tests.

`--branch v0.18.2` builds the release; without it you build master, which is the next release in progress and reports a `-dev` version. `ci/build.py package` does the same and more: it writes the `.deb`s, the tarball, an `fwl` wheel and `SHA256SUMS` to `dist/`, the same files a release publishes, and checks the unpacked packages against `deploy/manifest.yaml` before it calls them good.

**The core alone, from Debian's libraries.** `f-firewall-core` builds without the frameworks and without fetching anything: `cmake -B build -DF_CORE_ONLY=ON` finds spdlog, nlohmann-json, CLI11, yaml-cpp, cppzmq and googletest from the system (the Build-Depends in `packaging/debian-core/debian/control`). `ci/build.py dist-core` writes its own source tarball, and `ci/build.py core` builds and tests that tarball and its Debian package in a Debian 13 container with no network.

### 2. Install it

```
$ sudo apt install ./build-release/pkg/*.deb
```

That is all of f; the firewall alone is `sudo apt install ./build-release/pkg/f-firewall-core_*.deb` ([which packages](#which-packages)).

apt brings in what `f` needs and does not ship. The shared libraries were worked out from the binaries when the package was built; the rest is declared, because nothing can see it from a binary:

- `clang` and `libbpf-dev`: `fwl` emits BPF C and needs clang to turn it into the `.bpf.o` that `fwd` loads, and every program it emits includes `<bpf/bpf_helpers.h>`, which only `libbpf-dev` ships. Without them a compile still succeeds and writes a bundle with no objects in it. `f-install verify` names both for exactly that reason, and firstboot refuses a bundle that has a manifest and no `.bpf.o` beside it.
- `python3-lark`, `python3-click` and `python3-yaml`: `fwl` itself is a private package under `/usr/lib/f/python`, run by `/usr/bin/fwl`; its dependencies are the distribution's. Nothing is installed with pip.

`dnsmasq` and `chrony` are recommended, and only needed if a zone binds `dhcp`, `dns` or `ntp`; `f-install verify` reports them as optional with the condition attached. Install them now if you will want them:

```
$ sudo apt install dnsmasq chrony bpftool
```

The package starts nothing. `fd` refuses to start without a compiled bundle, and starting the datapath on a box nobody has provisioned is how an install becomes an outage. What it puts where:

| path | what |
|---|---|
| `/usr/bin` | `fwd`, `fctl`, `fwl`, `f-datapath-tune` (`f-firewall-core`); `f-confd`, `f-sysconf`, `einheit-f` (`f-cli`); `einheit-f-ui` (`f-console`); `f-install` (`f-appliance`) |
| `/usr/lib/f/python` | the compiler |
| `/usr/lib/systemd/system` | the units |
| `/usr/share/f` | the `fd.yaml` template, `system.yaml.example`, the provisioning example, the manifest, firstboot |
| `/usr/share/einheit-ui` | the dashboard's pages and assets |
| `/etc/f` | configuration: `fd.yaml` (copied from the template if there is none), `system.yaml`, and the policy: `policy/` (`main.fw` and the files it imports, one per zone to start with) on the appliance image, `rules.fw` elsewhere (`policy.form` chooses) |
| `/var/lib/f` | state: compiled bundles under `compiled/`, revisions, leases. Bundles were under `/usr/share/f/compiled` before 0.6.0. 0.6.0 was the last release that still booted from there; from 0.7.0 `fd` only says how to move them. |

A box that had an install from before 2026-11-29 has binaries in `/usr/local/bin`, which is ahead of `/usr/bin` on PATH. `f-install verify` lists each one as must-not-be-present; delete them.

### 3. Mount bpffs

`fwd` pins its maps there, and its unit has `ConditionPathIsMountPoint=/sys/fs/bpf`, so a missing mount is a unit that is *skipped*, which reads as `inactive` in `systemctl` and as nothing at all in the journal.

```
$ sudo mkdir -p /sys/fs/bpf
$ mount | grep -q '^bpf on /sys/fs/bpf ' || \
    sudo mount -t bpf -o nosuid,nodev bpf /sys/fs/bpf
$ echo 'bpf /sys/fs/bpf bpf nosuid,nodev 0 0' | sudo tee -a /etc/fstab
```

### 4. Without a package: install from a build tree

For a development box, or a cross build being staged into a rootfs, `deploy/f_install.py` installs the same set from a build directory, by the manifest:

```
$ sudo deploy/f_install.py install --build-dir build-release
```

It does four things in this order, and the order is the point:

1. **Pre-flight.** Every source the manifest names is checked before anything is written. If a *required* one is missing, nothing is installed at all and the message lists every one of them: you get the whole list once instead of one failure per run.
2. **Install.** Each file is put in place by writing a temporary name beside it and renaming over the destination, so upgrading a box whose daemons are running works. Writing through a running binary gets `ETXTBSY` from the kernel, and the install that hit it stopped in the middle with some of the new binaries in place and some not.
3. **Report.** Every item, one line, done or not. An item that could not be installed is named and the rest still are.
4. **Verify.** The same check `f-install verify` runs, straight afterwards, so the install's last word is about the box rather than about itself.

The exit status is the verify verdict, not the install's own. It needs the compiler's dependencies from apt as the package does: `sudo apt install python3-lark python3-click python3-yaml clang libbpf-dev`.

> **Upgrading a box that predates the installer?** You will see this, and it is not a false positive:
>
> ```
> SKIP shadowed-unit-fd   present and must not be:
>                         /etc/systemd/system/fd.service — pass --remove-stale
> ```
>
> A copy of our own unit in `/etc/systemd/system` outranks the one in `/usr/lib/systemd/system` for the rest of the box's life. An upgrade that changes `fd.service` then changes nothing, and `systemctl cat fd` is the only place the box says so. The same applies to the v0.1 `10-eth0.network` and `20-lan.network` examples if anything ever put them in `/etc/systemd/network`: they sort ahead of the model's own `10-f-eth0.network` and silently win, so the uplink is configured by an example instead of by `/etc/f/system.yaml`.
>
> `f-install` reports these and does not delete them. Pass `--remove-stale` when you have read what they are.

### 5. Check the install before you provision it

```
$ f-install verify
f install — this box

all 57 items present.

verdict: complete (scope: target)
```

On a box that is missing something, every gap is printed with the unit it breaks and the sentence saying what that costs:

```
BINARIES
  MISSING            f-confd                /usr/bin/f-confd
                     needed by: f-confd.service
                     Owns the commit-confirmed revert timer, which is the only
                     thing standing between a wrong address and a box you
                     cannot reach. Without it `apply system confirmed` is
                     refused outright.
```

`WILL NOT RUN` is a separate state from `MISSING`, and you want it: the check runs `ldd` on each installed binary, because the question is not whether the file is there but whether it will start. `fd` once shipped linked against a `libspdlog.so.1.16` that lived in the build tree and was on no list: installed, executable, the right size, and dead at exec with status 127.

### 6. Provision

A `.deb` install is not the appliance image, so firstboot would choose `addressing: external` and leave the box's network alone ([the host path](#the-host-path-a-vm-or-server-that-keeps-its-network)). To have f take the box over, say so:

**From the console:**

```
$ sudo /usr/share/f/firstboot.py --addressing f
```

*The `--addressing f` flag is new; this page's walk of this step predates it.*

**Over SSH, it refuses:**

```
[  failed] session: this is an SSH session, and provisioning assigns
                    every port an address
           Nothing was written. Run it from the console, or pass --force
           if you can reach the box another way. A first boot on a factory
           board has no session to lose, which is why there is no revert
           timer here — `apply system confirmed` is the command that has one.
```

That is not caution, it is a measurement. A run over SSH on a box with a static management address wrote `address: dhcp` for the port that address was on, reloaded networkd, and the session died in the middle of the run. The box came back on a different address because a DHCP server happened to exist on that segment; on a bench with no DHCP it would have needed a console.

If you can reach the box another way (a second port, a serial console, a hypervisor), `--force` provisions anyway and says what it is risking. If you are provisioning a box you reach over the port being configured, put a provisioning file on it that gives that port the address it already has.

The refusal is made only in interactive mode, and only when the run would change a port's address. With `addressing: external` no address changes, so there is nothing to refuse. With `--non-interactive` there is no operator whose session is at risk: whatever ran firstboot (cloud-init, a configuration-management run, an image pipeline) owns that decision.

From here it is the same as [step 2 of the short path](#2-turn-it-on-with-a-console-attached).

---

## Updating

### An appliance updates itself

On the appliance (the `appliance` profile, and any box with no `/etc/f/features.yaml`) f is updated from the box, by an admin, like a change: it is installed, checked, and then it waits to be confirmed. If nobody confirms within the window, or the check after the install fails, the box puts back the version it had and `/etc/f` as it was, by itself.

From the console: Settings › Updates. From the CLI:

```
$ sudo einheit-f update check
$ sudo einheit-f show update
$ sudo einheit-f update apply                 # the newest; or name a version
$ sudo einheit-f update apply 0.17.1-1 window 15
$ sudo einheit-f update confirm               # keep it
$ sudo einheit-f update rollback              # or go back now
```

`update check` writes f's APT source if the box has none (`/etc/apt/sources.list.d/einheit-f.sources`, from `/etc/f/update.yaml`), updates the index of that source alone, and shows the newest version in the channel with what it changes. `update download` fetches a version into apt's cache and holds it to the SHA-256 of the signed index. `update apply` does, in this order:

1. **Refuses while a change waits to be confirmed**, a policy change in `fd` or a network change in `f-confd`: a policy window lives in `fd`'s memory, and the update restarts `fd`. Confirm or roll that change back first; the refusal names it and the command.
2. **Keeps the way back**: the installed version's packages are copied to `/var/lib/f/update/keep` (from apt's cache, or downloaded from the repository), because apt's cache can be cleaned: every one of [f's packages](#which-packages) that is installed, or `f-firewall` alone on a box from before 0.17. Without them the update is refused. The updater itself is copied there too. An update installs each package the repository has at the new version in one apt run, and going back installs the kept ones the same way; going back from 0.17 to an earlier version removes the packages that version did not have.
3. **Backs up** `/etc/f`, the console's state (`/var/lib/f/ui`) and `f-confd`'s (`/var/lib/f/confd`) to `/var/lib/f/update/backups`, and notes which bundle `fd` runs: the one `current` names, which `fd` keeps at the bundle that is attached. A policy change made and confirmed before the update (an editor apply, a split into zone files) is that bundle; `last-known-good` plays no part.
4. **Arms the deadline**: a timer in `/etc/systemd/system` (`f-update-deadline.timer`) that runs the kept copy of the updater, so a new version that is broken cannot keep itself. It also runs two minutes after every boot while it exists.
5. **Installs** the version with apt, non-interactively, keeping the box's configuration files. The package restarts `f-confd` and the console; the updater restarts `fd`, because `fd` still runs the old program. With `on_stop: detach` (the default) the policy is off the ports for a few seconds and the box does not forward meanwhile: it fails closed. Measured on a KVM guest sampling ten times a second: one sample, so 0.1 to 0.2 s, and at no sample did the box forward without the policy on its port. A new version whose `fd` does not start took the policy off the ports for 8 s: systemd gives up on it after three tries, the check ends at once, and the rollback starts the old `fd`.
6. **Checks the box**: every unit that ran before runs, `fd` is filtering with the bundle it ran before on as many ports and has not fallen back to another, `current` still names that bundle (or the bundle `fd` compiled again from it, below), the policy (`/etc/f/rules.fw` or `/etc/f/policy`) is the same, `f-confd` answers, and the console answers HTTPS on its address. It waits up to two minutes for that.
7. **Waits to be confirmed**: 10 minutes, or `window <minutes>` (2 to 60, or `window:` in `/etc/f/update.yaml`). The bar of every console page says so with a countdown, with Confirm and Roll back.

**The policy is compiled again by the new compiler, by itself.** A policy runs as the BPF objects `fwl` compiled from it, and each bundle records which `fwl` that was. When `fd` starts on a bundle another `fwl` compiled, as the new `fd` does after an update, it compiles the policy again with the installed `fwl` once it is filtering, and swaps the new bundle in as a reload does: no connection is dropped, and a fix in the datapath is in force with no `reload firewall` by hand. It is the same policy: the new bundle goes in only when it was compiled from the text the running one was, and the check above takes it for the bundle that ran before. A compile or load that fails keeps the bundle that runs; `journalctl -u fd`, `einheit-f check`, `fctl status` (`recompile`) and the console's System page say so, and `einheit-f reload firewall` tries again. A policy file edited and not reloaded is not loaded: that is said the same way. While a policy change waits to be confirmed, `fd` waits for it. So it does during an update from 0.18.1 or before, whose updater runs the check and would take a bundle with a new name for a broken update: the policy is compiled again once the update is confirmed.

A failed check rolls back at once; an expired window rolls back at the deadline. A rollback installs the kept package, puts `/etc/f` and the two state directories back exactly (a file the new version added is removed), points `current` back at the bundle that ran, restarts what runs the wrong program, and checks the box against how it was before, with the same expectation as the check after the install. One update at a time; the state is on disk (`/var/lib/f/update/state.json`, every step in `history.jsonl` and in `journalctl -t f-update`), so the console, which the update restarts, shows where it is when it comes back. Its sessions are held in memory, so you sign in again.

f's packages are **held** (`apt-mark showhold`) and kept out of unattended-upgrades (`/etc/apt/apt.conf.d/51einheit-f`), so `apt upgrade` and Debian's automatic updates leave f alone: f changes only through `update apply`. Do not install f with apt on an appliance; the window and the way back are the updater's.

**Channels.** `stable` follows the releases, `testing` the releases and their candidates: `einheit-f update channel testing`, or the choice on Settings › Updates.

**Debian's own updates** (the kernel, OpenSSL, systemd) are not f's to install. Settings › Updates and `show update` say whether `unattended-upgrades` installs Debian's security updates on this box, when it last ran and how many were waiting at the last check. On the official Debian 13 cloud image this was walked on, `unattended-upgrades` is installed and on, and installs Debian's security updates by itself (9 were waiting on the day of the walk). The image `deploy/image/build_image.py` builds has no `unattended-upgrades`: there, Debian's security updates are installed by nobody until an admin installs it (`apt install unattended-upgrades`), and the page says so.

**The image.** `deploy/image/build_image.py` stages f from the build tree, not as a package, so apt does not know f is installed and the box cannot update itself: install the `.deb` into the image instead before relying on this.

### A host or a Kubernetes node

With the `host` or `kubernetes` profile the `updates` feature is off: there is no `update` command and no Settings › Updates, and `f-update.service` does not start. The system's own apt updates f, from the same repository:

```
$ sudo curl -fsSLo /usr/share/keyrings/einheit-archive-keyring.asc https://einheit.dev/repo/key.gpg
$ printf 'Types: deb\nURIs: https://einheit.dev/repo\nSuites: stable\nComponents: main\nSigned-By: /usr/share/keyrings/einheit-archive-keyring.asc\n' | sudo tee /etc/apt/sources.list.d/einheit-f.sources
$ sudo apt update && sudo apt install f-firewall
```

An upgrade by apt restarts `f-confd` and the console, and `fd` only when it must ([f-firewall-core's postinst](../deploy/debian/core/postinst) says when: the upgrade from a version before 0.17 is one, since the running daemon is the removed `/usr/bin/fd`); there is no window. Each package restarts only its own units ([deploy/debian](../deploy/debian)). The new `fd` runs from its next start, `sudo systemctl restart fd` or a reboot, and that start compiles the policy again with the new `fwl`, as after an update above: no `reload firewall` is needed. On a Kubernetes node the bundles are the agent's, and `fd` leaves them alone.

**The repository's key** is `einheit APT archive <ci@einheit.dev>`, ed25519, fingerprint `9F59 70C1 4BD6 1823 FA30  0FAD 0D10 8503 EA4C 13AD`; check it with `gpg --show-keys /usr/share/keyrings/einheit-archive-keyring.asc` after the download. f's packages carry the same key from 0.17.0 on. A package built without it (no `deploy/apt/einheit-archive-keyring.asc` in the tree) says so on `update check` instead of trusting anything.

## Backups

A backup is one document: the system configuration (`/etc/f/system.yaml`), the policy (the file `fd` runs, `/etc/f/rules.fw`) and the daemon's settings (`/etc/f/fd.yaml`), each verbatim, with a digest over the three, so a backup that was edited or cut off is refused when it is put back. It holds **no** console accounts, no password hashes and no private key: `/etc/f/ui-users` and the console's certificate (`/etc/f/tls`) are not in it, and an account is made again on a new box (`einheit-f set ui user`). It is not encrypted. Where it is kept and who reads it: [security.md § Backups on the box](security.md#backups-on-the-box).

**Off the box, by hand.** `ssh <box> sudo einheit-f save config > box.f-backup`, or *Download* on Settings › Backup. `einheit-f load config box.f-backup` checks it against the ports of the box in front of it and writes the files; the console's *Restore* stages it into your candidates instead.

**On the box, by itself.** The box keeps backups in `/var/lib/f/backups` on a schedule ([dashboard.md § Backup](dashboard.md#backup) for the console):

```
$ sudo einheit-f set backup schedule daily at 03:00
$ sudo einheit-f set backup schedule weekly on sun at 03:00
$ sudo einheit-f set backup schedule change     # after every applied change
$ sudo einheit-f set backup schedule off
$ sudo einheit-f set backup keep last 14 days 90
$ sudo einheit-f backup now
$ sudo einheit-f show backups
$ sudo einheit-f configure
[edit]# restore backup 20261208T030000Z-1a2b    # into the candidate
[edit]# show diff
[edit]# commit confirmed 10                     # and apply system
$ sudo einheit-f no backup 20261208T030000Z-1a2b
```

The time is the box's clock (its `timezone`). A daily or weekly schedule is a systemd timer, `f-backup.timer`, with `Persistent=true`: a box that was off at the time takes the backup when it starts. `change` takes one when the system configuration, the policy or `fd.yaml` changes, or `f-confd`'s confirm state does, and only once no change waits to be confirmed, so what is kept is what was confirmed; it takes none when the configuration is the one the newest backup holds. The retention keeps the last N backups, those of the last N days, or both (a backup goes when either says so); the newest is never removed, and `0` is no limit. It applies to every backup, the ones taken by hand too. The schedule is kept in `/etc/f/backup.yaml`.

`restore backup` stages: in `configure`, the backup's system configuration becomes the session's staged system edit and its policy the candidate policy, after the same check against this box's ports as `load config` (`force` stages it anyway). `show diff`, then `commit` and `apply system` apply them, each with its window; `rollback candidate` and `discard system` drop them.

What runs: `f-backup` (Python) does the work as root. `f-confd` runs it for the CLI and the console (`backup status|now|get|delete|schedule|keep`). A schedule is written by `f-backup-schedule.service`, because `f-confd` may not write `/etc/systemd`: it writes the timer's drop-in (`/etc/systemd/system/f-backup.timer.d/schedule.conf`) and enables `f-backup.timer` or `f-backup-change.path`, which start `f-backup@schedule.service` and `f-backup@change.service`. `journalctl -t f-backup` has every backup taken, read and deleted. The `backups` feature is on for `appliance` and `host` and off for `kubernetes`, whose configuration is the cluster's.

**Its history, off the box.** The configuration's history in git, pushed to a git server over SSH after every confirmed change, is the copy off the box that is built: [howto/keep-the-configuration-in-git.md](howto/keep-the-configuration-in-git.md). It holds the configuration, not the stored backups.

**Not built:** a copy of the stored backups to another host (SFTP or SCP with a key the box makes) and encryption of the stored backups. A disk that fails takes the stored backups with it; until the box copies them off by itself, download one now and then.

---

## What the release publishes

Each [release](https://github.com/einheitdev/f/releases) carries these files (up to 0.16, one `.deb`, `f-firewall_<version>-1_amd64.deb`, held all of f). `sha256sum -c --ignore-missing SHA256SUMS` checks whichever of them you downloaded.

| file | what it is | what to do with it |
|---|---|---|
| `f-firewall-core_<version>-1_amd64.deb` | the firewall alone: `fwd`, `fctl`, the compiler `fwl` ([which packages](#which-packages)) | `sudo apt install ./f-firewall-core_<version>-1_amd64.deb` on Debian 13 for a host firewall run from a policy file and `systemctl` |
| `f-cli_<version>-1_amd64.deb`, `f-console_<version>-1_amd64.deb`, `f-appliance_<version>-1_amd64.deb`, `f-kubernetes_<version>-1_amd64.deb` | einheit's packages around the core: the CLI and `f-confd`, the web console, the appliance's services, the CNI plugin and agent ([which packages](#which-packages)) | install with the core and with each other, in one `apt install` |
| `f-firewall_<version>-1_amd64.deb` | the metapackage: nothing of its own, depends on the five above at this version | `sudo apt install ./f-*_<version>-1_amd64.deb` for all of f, then [the host path](#the-host-path-a-vm-or-server-that-keeps-its-network) or [the long path's step 3](#3-mount-bpffs) |
| `f-firewall-core-<version>.tar.gz` | the core's own source: `fwd`, `fctl` and `fwl` and their tests, nothing of the CLI, the console or their frameworks (`ci/build.py dist-core`) | build the firewall from Debian's libraries with no network (`cmake -DF_CORE_ONLY=ON`), or package it ([packaging/debian-core](../packaging/debian-core)) |
| `f-firewall-<version>-Linux.tar.gz` | the same files as the `.deb`s, as a tree (`usr/`, `etc/`, `var/` under one top directory), without the package's dependencies or its install script | for a system without dpkg, or for staging into an image: `sudo tar -xzf f-firewall-<version>-Linux.tar.gz -C / --strip-components=1`, then the apt packages of [step 2](#2-install-it) (or your distribution's equivalents), `sudo systemctl daemon-reload`, and `f-install verify`. firstboot copies `fd.yaml` into `/etc/f` as the package's install script does. This route has not been walked; the `.deb` has. |
| `fwl-<version>-py3-none-any.whl` | the policy compiler alone, `fwl` | `pip install` it into a virtual environment to write and test policy on a laptop or in CI ([FWL guide, before you start](fwl/README.md#before-you-start)) |
| `f-<version>.tgz` | the Helm chart, for Kubernetes | the same chart as `oci://ghcr.io/einheitdev/charts/f`; [kubernetes.md § With Helm](kubernetes.md#with-helm) |
| `SHA256SUMS` | the SHA-256 of each file above | `sha256sum -c --ignore-missing SHA256SUMS` |

The container images are not files on the release: they are `ghcr.io/einheitdev/f:<version>` and `ghcr.io/einheitdev/f-compiler:<version>` ([container.md](container.md)).

## Building an image

```
$ cmake --preset aarch64 && cmake --build --preset aarch64
$ deploy/image/build_image.py --build-dir build-aarch64
```

(For a container image rather than a board image, see [container.md](container.md).)

It debootstraps a Debian rootfs, installs the packages above into it, and then hands the question of what `f` consists of to the same manifest. It pre-flights *before* debootstrap (half an hour of bootstrapping followed by "f-confd is missing" is the same defect this whole page exists to remove, only slower), and it verifies the staged rootfs before it writes the archive, so an image that is missing something never becomes a board that is.

**This one has not been walked.** There is no aarch64 board on this bench at the moment, so the script's logic is exercised only by the same manifest and staging code that the rest of this page uses on x86-64. Treat the debootstrap and chroot steps as unproven.

---

## When it goes wrong

| symptom | look at |
|---|---|
| `fd.service` is `inactive` and the journal is empty | bpffs is not mounted; the unit was skipped, not started |
| `fd` exits 127 | `f-install verify`: a shared library it needs is not on the box |
| a unit is `activating` and never `active` | `systemctl show <unit> -p NRestarts`: it is flapping, not starting |
| `fwl` raises `FileNotFoundError` on `grammar.lark` | the compiler was installed from a wheel built outside a git checkout (a release's wheel is not one); reinstall from the release's wheel or a current build |
| firstboot stopped | `/var/lib/f/firstboot.json` has every step and its outcome |
| f took over a host's network you meant it to leave alone | `einheit-f show system`: the `addressing:` line. A hand-written `system.yaml` without `addressing: external` is f's. |
| the box is provisioned and filters nothing | `einheit-f show zones`: check the `ATTACHED` column |

[recovery.md](recovery.md) is the page for a box that was working and stopped.
