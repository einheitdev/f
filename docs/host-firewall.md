# Host firewall in ten minutes

From a Debian 13 server with its network already configured to that server filtering its own ports with a policy you wrote, checked from another machine. f filters the ports and leaves their addresses, routes and names to whatever configured them (cloud-init, netplan, NetworkManager, ifupdown).

This was walked with 0.14.0 on 2026-12-05, every step, in a privileged `debian:trixie` container: the `.deb` built from the 0.14.0 release commit by `ci/build.py package`, as the release workflow builds it, in place of the download (step 1's commands were run against the 0.13.0 release, whose assets are named the same way); the box's own `eth0`, a private bpffs, `fd` started by hand because the container has no systemd, and a second container as the other machine. On a VM or a server, systemd starts `fd` for you. Your addresses and bundle names will differ.

If you want a box with two ports that routes and hands out addresses, that is [first hour (appliance)](first-hour.md). If you are deploying to a cluster, that is the [Kubernetes quickstart](quickstart-kind.md).

## What you need

- **Debian 13** (trixie) on amd64, kernel 6.6 or later, and root.
- **A way back in that does not depend on this box's network**, such as a console, or a hypervisor's. The policy firstboot writes keeps SSH open, but it is a firewall, and the next one is yours.
- **bpffs** mounted at `/sys/fs/bpf`. systemd mounts it on every current distribution. `mount | grep /sys/fs/bpf` shows it.

## 1. Download the packages and check them

```sh
url=https://github.com/einheitdev/f/releases/download/v0.17.0
for p in f-firewall-core f-cli f-console f-appliance f-kubernetes f-firewall
do
  curl -LO "$url/${p}_0.17.0-1_amd64.deb"
done
curl -LO "$url/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
```

```text
f-appliance_0.17.0-1_amd64.deb: OK
f-cli_0.17.0-1_amd64.deb: OK
f-console_0.17.0-1_amd64.deb: OK
f-firewall-core_0.17.0-1_amd64.deb: OK
f-firewall_0.17.0-1_amd64.deb: OK
f-kubernetes_0.17.0-1_amd64.deb: OK
```

f is six packages from 0.17, and `f-firewall` is the one that depends on all the others; this page uses all of them, since firstboot is in `f-appliance` and `einheit-f` in `f-cli`. `gh release download v0.17.0 --repo einheitdev/f --pattern '*.deb' --pattern SHA256SUMS` fetches the same at once. [install.md](install.md#which-packages) says what each package is, and [what the release publishes](install.md#what-the-release-publishes) every other file.

## 2. Install it

```sh
sudo apt install ./f-*_0.17.0-1_amd64.deb
```

apt brings in what f needs (clang, libbpf-dev and the compiler's Python packages among them). The package starts nothing: `fd` will not run until the box has a policy, and firstboot writes that.

## 3. Let firstboot set the box up

```sh
sudo /usr/share/f/firstboot.py
```

```text
=== f first boot ===
[    done] verify install: 60 items present
[ skipped] read provisioning: no /boot/f-provision.yaml and no `#f-provision` user-data
           The box will be given the safe default shape: every port in one zone, and a policy that drops what it is not asked for.
[    done] addressing: external, because this is not the f appliance image (no /usr/share/f/appliance-image), so the host's network is the host's: f will write no networkd unit and rename, address or reload nothing
[    done] session: local console; nothing to cut
[ skipped] hostname: none in the provisioning data
[ skipped] ssh keys: none in the provisioning data
[ skipped] fd.yaml: /etc/f/fd.yaml already exists
[    done] system.yaml: default shape for 1 port(s): eth0
[    done] apply system: 3 artifact(s) written
[ skipped] network: addressing is external: f wrote no networkd unit, so networkd is not reloaded and no port is touched
[    done] policy: generated from the zones in system.yaml
[    done] compile: 2 program(s) in v-20261205T022422Z, current -> v-20261205T022422Z
[    done] plan services: fd.service, f-confd.service, einheit-f-ui.service
...
```

Running it over SSH is fine: no port's address changes. Every port is now in one zone, `mgmt`, and `/etc/f/rules.fw` holds a `default drop` policy that admits:

- replies to connections this box or its clients started (`conntrack(pkt).state in [established, related]`), which covers the box's own DNS, NTP and `apt`;
- the box's DHCP client;
- SSH (22), TCP 443 and ICMP. 443 is the dashboard's port, and on a host firewall nothing answers on it from outside: with every port in one zone the policy names no uplink, so the dashboard cannot tell the host's inside from its outside and listens on loopback only, over HTTPS with a certificate the box made. Reach it with `ssh -L 8443:127.0.0.1:443` and browse `https://127.0.0.1:8443/`; `sudo einheit-f show setup-code` prints the certificate's fingerprint to compare and the one-time code its setup page asks for ([install.md § Reaching the console](install.md#5-reaching-the-console)).

On a VM or a server, firstboot also starts `fd`, `f-confd` and the dashboard, and the last line says so. In the container it reported `start services` as degraded, because there is no systemd, and `fd` was started by hand.

```sh
sudo einheit-f show zones
```

```text
 ZONE │ INTERFACES │ ATTACHED  │ MODE        │ REDIRECTS TO │ MASQ
 mgmt │ eth0       │ [OK] eth0 │ [OK] native │ -            │ [--] no
```

`ATTACHED` is the column that matters: the policy is in the packet path of `eth0`.

## 4. Something it drops

Start any service on a port the policy does not name, say a web server on 8080:

```sh
python3 -m http.server 8080
```

From another machine (here `172.17.0.2` is the box):

```sh
curl -m 3 -sI http://172.17.0.2:8080
```

Nothing comes back: `curl` gives up after three seconds. The SYN reached the box and the policy dropped it before the network stack saw it.

## 5. Open it in the policy

Edit `/etc/f/rules.fw` and add one rule above the last line, `default drop`:

```fwl
zone mgmt = [eth0]

@xdp(mgmt)
# ... what firstboot wrote ...
allow if pkt.proto == tcp and pkt.dst_port == 8080

default drop
```

Rules are read top to bottom and the first `allow` or `drop` that matches decides, so a rule below `default drop` would never be reached. Check it, then load it:

```sh
fwl check /etc/f/rules.fw
sudo einheit-f reload firewall
```

```text
ok
policy 20261205T022501Z is live
```

The policy's name is the bundle it was compiled into, which is when; yours will differ. (0.13.0 said `policy 0.4 is live` here, the bundle format's version, and its `fwl check` on the file firstboot wrote also printed one warning that the policy says nothing about IPv6; from 0.14 the generated policy drops IPv6 explicitly and checks clean.)

The reload compiles the file, loads the new programs and swaps them in without dropping a packet or a connection. A policy that does not compile is never loaded: the old one keeps running and the compiler's error, with its line, is what `reload firewall` prints. `fd` also notices an edit to `/etc/f/rules.fw` by itself within five seconds; `reload firewall` does it now and tells you the result.

For a one-line change like this one there is also `einheit-f set rule mgmt allow tcp 8080`, which compiles and tests the policy with the rule above `default drop`, loads it, and gives it a confirm window:

```
$ sudo einheit-f set rule mgmt allow tcp 8080
 ...
 running   │ yes — fd reloaded
live but NOT CONFIRMED: reverts in 5 min unless confirmed
`confirm` keeps it, `rollback now` puts the previous policy back at once,
`extend [minutes]` starts the window again
if you have just cut your own access, do nothing and wait: it reverts by itself

$ sudo einheit-f confirm
```

On a machine you reach over the network that window is the point: a rule that cut your SSH session is gone again five minutes later, from the packet path and from the file. `reload firewall` has no window unless you ask for one (`reload firewall confirmed 5`).

## 6. Check it from the other machine

```sh
curl -m 3 -sI http://172.17.0.2:8080
```

```text
HTTP/1.0 200 OK
...
```

## What next

- Test the policy before you load it, with packets you describe: [FWL guide, step 10](fwl/10-testing.md).
- Learn the language properly, from `allow`/`drop` to zones and rate limits: [the FWL guide](fwl/README.md).
- Change something on a remote box without locking yourself out (`reload firewall confirmed 5` reverts unless you confirm): [howto/change-something-safely.md](howto/change-something-safely.md).
- More zones, provisioning from cloud-init, and what every file on the box is: [install.md § The host path](install.md#the-host-path-a-vm-or-server-that-keeps-its-network).
- When it goes wrong: [recovery.md](recovery.md).
