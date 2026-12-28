"""What the agent does to its node outside `fd`: the CNI configuration
and the routes to the other nodes' pods.

**The CNI configuration** is written only once `fd` runs the cluster
policy, so the kubelet reports the node's network ready -- and schedules
pods onto it -- exactly when an ADD can succeed. It carries the node's
own podCIDR (Node.spec.podCIDR) as f-cni's host-local range, which is
why the agent writes it rather than a static file in the image.

**Routes to the other nodes' pods**, in one of two modes (`routing` in
f-cni-config, docs/kubernetes.md "Routing"):

  * native (the default): every other node's podCIDR via that node's
    InternalIP. The nodes must share an L2, or the network between them
    must route the pod CIDRs.
  * tunnel: every other node's podCIDR into the node's collect_md VXLAN
    device, `f_vxlan`, from the node's own address. The device is the
    tunnel zone's endpoint: its egress program gives each packet the
    remote node and the sender's identity, and the kernel encapsulates.
    Only the nodes' addresses need to reach each other (UDP 8472).

With `encryption: wireguard` neither: every other node's podCIDR goes
into the node's WireGuard device, `f_wg`, from the node's own address
(wireguard.py has the device, its peers, and the table that sends the
pods' packets for other nodes' own addresses into it too).

Either way the routes carry their own protocol number, so the agent can
tell its routes from the node's own and remove only those whose node is
gone, and a change of mode replaces them in place.

**IPv6** (a dual-stack cluster): the conflist gives f-cni the node's
IPv6 podCIDR as a second range set, and every other node's IPv6 podCIDR
is routed via that node's IPv6 InternalIP (native) or into the same
VXLAN device from the node's IPv6 InternalIP (tunnel: the underlay is
still IPv4), with the same protocol number. On an IPv6-only cluster the
IPv6 range set is the only one. The node must forward IPv6
(`net.ipv6.conf.all.forwarding`, which kubeadm already requires of a
dual-stack node); the agent raises it if it is not, and says so.

**Reverse-path filtering** with the tunnel: the node's own connection to
another node's pod leaves by the tunnel's device, from the node's
address, and the answer comes back by the underlay (the other node
routes the node's address there, not into its tunnel); a pod's
connection to another node's address arrives by the underlay too, and a
hostNetwork pod's by the device. Strict filtering (rp_filter 1) drops
each, as the node's route back to the sender is the other way. With the
tunnel on, the agent makes the filtering loose (2) on the uplinks and
the device where it is strict, and says so (`loosen_rp_filter`).
"""

import ipaddress
import json
import logging
import os
import subprocess
import tempfile

LOG = logging.getLogger("f-agent.node")

# The `proto` of the agent's routes; iproute2 prints it as a number.
ROUTE_PROTO = 249
CONFLIST = "05-f.conflist"
# Encapsulation: the device, its UDP port (Linux's VXLAN default, and
# Flannel's and Cilium's), and what it costs a packet: the outer IPv4
# (20), UDP (8) and VXLAN (8) headers and the inner Ethernet header (14).
TUNNEL_DEVICE = "f_vxlan"
VXLAN_PORT = 8472
VXLAN_OVERHEAD = 50

def conflist(pod_cidr, mtu=1500, zone="pods", socket="/run/f/control.sock",
             record_dir="/run/f/cni", init_identity=3, pod_cidr6=None):
  """The CNI network configuration list for this node. `pod_cidr6`, on
  a dual-stack node: its IPv6 podCIDR, a second range set; on an
  IPv6-only node (`pod_cidr` empty) the only one."""
  ranges = [[{"subnet": pod_cidr}]] if pod_cidr else []
  if pod_cidr6:
    ranges.append([{"subnet": pod_cidr6}])
  return {
    "cniVersion": "1.0.0",
    "name": "f",
    "plugins": [{
      "type": "f-cni",
      "mtu": mtu,
      "zone": zone,
      "socket": socket,
      "recordDir": record_dir,
      "initIdentity": init_identity,
      "ipam": {
        "type": "host-local",
        "ranges": ranges,
        "dataDir": "/var/lib/cni/networks",
      },
    }],
  }

def write_conflist(conf_dir, doc):
  """Write the conflist if it differs; True when it changed."""
  path = os.path.join(conf_dir, CONFLIST)
  text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
  try:
    with open(path, encoding="utf-8") as fh:
      if fh.read() == text:
        return False
  except FileNotFoundError:
    pass
  os.makedirs(conf_dir, exist_ok=True)
  fd, tmp = tempfile.mkstemp(dir=conf_dir, prefix=".f-cni.")
  with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(text)
  os.chmod(tmp, 0o644)
  os.replace(tmp, path)
  return True

def remove_conflist(conf_dir):
  """Take the configuration away: the node stops scheduling pods."""
  try:
    os.unlink(os.path.join(conf_dir, CONFLIST))
  except FileNotFoundError:
    pass

def desired_routes(nodes, self_name, tunnel=None, family=4,
                   wireguard=False):
  """{podCIDR: route} for every other node with both, where a route is
  {"via": address} (native) or {"dev": device, "src": address} into the
  tunnel (`tunnel` = {"dev", "src"}, `src` this node's address of
  `family`). `family` 6: the IPv6 podCIDRs, via the nodes' IPv6
  InternalIPs, or into the tunnel -- whose underlay is IPv4, so a node
  with no IPv4 InternalIP cannot be reached through it.

  `wireguard`: `tunnel` is the WireGuard device, which reaches a node by
  whichever address it publishes. Every other node's podCIDR goes into
  it, addressed or not, keyed or not: the device drops what no peer's
  allowed IPs cover, so a node not yet a peer is unreachable rather than
  reached in the clear."""
  out = {}
  for node in nodes.values():
    cidr, addrs = ((node.pod_cidr6, node.internal_ips6) if family == 6
                   else (node.pod_cidr, node.internal_ips))
    if node.name == self_name or not cidr:
      continue
    if not addrs and not (tunnel and wireguard):
      continue
    dst = str(ipaddress.ip_network(cidr, strict=False))
    if tunnel:
      if node.internal_ips or wireguard:
        out[dst] = {"dev": tunnel["dev"], "src": tunnel["src"]}
    else:
      out[dst] = {"via": str(ipaddress.ip_address(addrs[0]))}
  return out

def default_run(argv):
  """Run a command; its stdout. Raises on failure."""
  return subprocess.run(argv, check=True, capture_output=True,
                        text=True).stdout

def describe_error(exc):
  """A failed command's error as one line: its stderr when it has one
  (`ip` says why on stderr; the exception only gives the exit status)."""
  stderr = getattr(exc, "stderr", None)
  if isinstance(stderr, bytes):
    stderr = stderr.decode(errors="replace")
  argv = getattr(exc, "cmd", None)
  if stderr and stderr.strip():
    what = " ".join(map(str, argv)) if argv else "command"
    return f"{what}: {stderr.strip().splitlines()[-1]}"
  return str(exc)

def current_routes(run=default_run, family=4):
  """The agent's routes now: {dst: route}, as `desired_routes` says."""
  out = {}
  text = run(["ip", "-j", f"-{family}", "route", "show", "proto",
              str(ROUTE_PROTO)])
  for r in json.loads(text or "[]"):
    if not r.get("dst"):
      continue
    if r.get("gateway"):
      out[r["dst"]] = {"via": r["gateway"]}
    elif r.get("dev"):
      out[r["dst"]] = {"dev": r["dev"], "src": r.get("prefsrc")}
  return out

def _route_argv(route):
  if "via" in route:
    return ["via", route["via"]]
  if not route.get("src"):
    return ["dev", route["dev"]]
  return ["dev", route["dev"], "src", route["src"]]

def sync_routes(nodes, self_name, run=default_run, tunnel=None, family=4,
                wireguard=False):
  """Make the agent's routes of `family` the desired ones; the changes
  made."""
  want = desired_routes(nodes, self_name, tunnel, family, wireguard)
  have = current_routes(run, family)
  changes = []
  for dst, route in sorted(want.items()):
    if have.get(dst) != route:
      run(["ip", f"-{family}", "route", "replace", dst] + _route_argv(route)
          + ["proto", str(ROUTE_PROTO)])
      changes.append(f"+{dst} {' '.join(_route_argv(route))}")
  for dst in sorted(set(have) - set(want)):
    run(["ip", f"-{family}", "route", "del", dst, "proto", str(ROUTE_PROTO)])
    changes.append(f"-{dst}")
  for c in changes:
    LOG.info("route %s", c)
  return changes

def ensure_tunnel(mtu, name=TUNNEL_DEVICE, port=VXLAN_PORT,
                  run=default_run):
  """Make the node's collect_md VXLAN device, `mtu` and up; True when it
  had to be made. `external` is collect_md: the tunnel zone's egress
  program gives each packet its key, so the device learns nothing and
  floods nothing. ARP is off: the routes into it have no next hop to
  resolve, and the inner destination MAC is the device's own."""
  made = False
  if not link_exists(name):
    run(["ip", "link", "add", name, "type", "vxlan", "external",
         "dstport", str(port), "nolearning"])
    made = True
    LOG.info("tunnel: made %s (vxlan external, udp %d)", name, port)
  run(["ip", "link", "set", name, "mtu", str(mtu), "arp", "off", "up"])
  return made

def remove_tunnel(name=TUNNEL_DEVICE, run=default_run):
  """Delete the device, and the routes into it with it."""
  if link_exists(name):
    run(["ip", "link", "del", name])

IPV6_FORWARDING = "/proc/sys/net/ipv6/conf/all/forwarding"

def ensure_ipv6_forwarding(path=IPV6_FORWARDING):
  """Make the node forward IPv6. Pods' IPv6 between nodes is routed by
  the node. `all.forwarding` also makes the node ignore router
  advertisements on interfaces whose accept_ra is 1 -- which is why
  kubeadm checks it rather than setting it, and why the agent logs that
  it did.

  Returns "on" (it was), "raised", "absent" (the node has no IPv6) or
  "refused" (it is off and cannot be written: a container whose
  /proc/sys is read-only, as the agent's is unless privileged).
  """
  try:
    with open(path, encoding="utf-8") as fh:
      if fh.read().strip() == "1":
        return "on"
  except FileNotFoundError:
    return "absent"
  try:
    with open(path, "w", encoding="utf-8") as fh:
      fh.write("1\n")
  except OSError:
    return "refused"
  return "raised"

def link_mtu(ifname, sys_net="/sys/class/net"):
  """The MTU of interface `ifname`, or None."""
  try:
    with open(os.path.join(sys_net, ifname, "mtu"), encoding="utf-8") as fh:
      return int(fh.read().strip())
  except (OSError, ValueError):
    return None

def link_exists(name):
  """Whether a network interface of that name exists here."""
  return os.path.exists(f"/sys/class/net/{name}")

def uplink_of(addresses, run=default_run):
  """The interface that holds one of `addresses` (the node's
  InternalIPs), or None: where NodePorts arrive."""
  return uplink_and_address_of(addresses, run)[0]

def uplink_and_address_of(addresses, run=default_run):
  """(interface, address): the interface that holds one of `addresses`
  (the node's InternalIPs) and which one, or (None, None). The address
  is the uplink zone's: what masquerade and SNAT translate to. An IPv4
  InternalIP is looked for first; a node with none (IPv6-only) is found
  by its IPv6 one, with no IPv4 address: (interface, None)."""
  want = {str(ipaddress.ip_address(a)) for a in addresses}
  v4 = {a for a in want if ipaddress.ip_address(a).version == 4}
  if v4:
    for link in json.loads(run(["ip", "-j", "-4", "addr", "show"]) or "[]"):
      for a in link.get("addr_info") or []:
        if a.get("local") in v4:
          return link.get("ifname"), a.get("local")
  v6 = want - v4
  if v6:
    for link in json.loads(run(["ip", "-j", "-6", "addr", "show"]) or "[]"):
      for a in link.get("addr_info") or []:
        try:
          local = str(ipaddress.ip_address(a.get("local", "")))
        except ValueError:
          continue
        if local in v6:
          return link.get("ifname"), None
  return None, None

def mac_of(ifname, sys_net="/sys/class/net"):
  """The MAC address of interface `ifname`, or None."""
  try:
    with open(os.path.join(sys_net, ifname, "address"),
              encoding="utf-8") as fh:
      return fh.read().strip() or None
  except OSError:
    return None

# The masquerade's ports (FWL_V04_SPEC.md § Masquerade): a range above
# Linux's default ephemeral range, so the node's own sockets never hold
# one. A node whose range reaches into it can see a masqueraded flow's
# reply and its own socket's collide.
MASQ_PORT_FIRST = 61440

def ephemeral_ports(path="/proc/sys/net/ipv4/ip_local_port_range"):
  """(first, last) of the node's ephemeral port range, or None."""
  try:
    with open(path, encoding="utf-8") as fh:
      first, last = (int(x) for x in fh.read().split()[:2])
    return first, last
  except (OSError, ValueError):
    return None

class Sysctl:
  """The node's sysctls, read and written as files under `root`
  (/proc/sys; a directory of files in tests, which change no box's)."""

  def __init__(self, root="/proc/sys"):
    self.root = root

  def _path(self, key):
    return os.path.join(self.root, *key.split("/"))

  def get(self, key):
    """The value of `key` ("net/ipv4/conf/eth0/rp_filter"), stripped;
    None when there is no such key (no such interface)."""
    try:
      with open(self._path(key), encoding="utf-8") as fh:
        return fh.read().strip()
    except FileNotFoundError:
      return None

  def set(self, key, value):
    """Write `value` to `key`. Raises OSError when it cannot (a
    read-only /proc/sys, an interface gone)."""
    with open(self._path(key), "w", encoding="utf-8") as fh:
      fh.write(f"{value}\n")

# The node's /proc/sys/net as the DaemonSet mounts it into the agent's
# container, writable: the container's own /proc/sys is read-only, as in
# every unprivileged container. The agent is in the node's network
# namespace (hostNetwork), which is the one these files are of.
HOST_PROC_SYS = "/host/proc/sys"

def host_sysctl():
  """The node's sysctls: under HOST_PROC_SYS where the DaemonSet mounts
  the node's /proc/sys/net there, else /proc/sys (read-only in the
  agent's container, so a write is refused)."""
  if os.path.isdir(os.path.join(HOST_PROC_SYS, "net")):
    return Sysctl(HOST_PROC_SYS)
  return Sysctl()

# Reverse-path filtering, net.ipv4.conf.<dev>.rp_filter: 0 off, 1 strict
# (the route back to the sender must leave by the interface the packet
# came in by), 2 loose (any route back will do). The kernel takes the
# larger of conf/all and conf/<dev> (IN_DEV_RPFILTER, IN_DEV_MAXCONF), so
# a device at 2 is loose whatever `all` says, and one at 0 is as strict
# as `all`.
RP_STRICT = 1
RP_LOOSE = 2
# Where the agent writes down what it loosened, for the uninstall to
# put back. Under the run directory: gone at a reboot, as the sysctls'
# values are.
RP_RECORD = "rp_filter.json"

def rp_filter_key(dev):
  """The sysctl key of `dev`'s reverse-path filtering."""
  return f"net/ipv4/conf/{dev}/rp_filter"

def _rp_value(text):
  try:
    return int(text)
  except (TypeError, ValueError):
    return None

def loosen_rp_filter(devices, sysctl):
  """Make reverse-path filtering loose on each of `devices` where it is
  strict: where max(all, device) is 1, the device's value becomes 2.
  Nothing else is changed: a device whose filtering is off (0, `all` 0
  too) stays off, a loose one stays loose, and `all` is never written.

  Returns {"all": int, "devices": {dev: {"value", "effective"}},
  "changed": [(dev, old, new)], "refused": {dev: error}}; a device with
  no key (no such interface, or no IPv4 on the node) is left out."""
  every = _rp_value(sysctl.get(rp_filter_key("all"))) or 0
  out = {"all": every, "devices": {}, "changed": [], "refused": {}}
  for dev in devices:
    value = _rp_value(sysctl.get(rp_filter_key(dev)))
    if value is None:
      continue
    if max(every, value) == RP_STRICT:
      try:
        sysctl.set(rp_filter_key(dev), RP_LOOSE)
      except OSError as exc:
        out["refused"][dev] = str(exc)
      else:
        out["changed"].append((dev, value, RP_LOOSE))
        value = RP_LOOSE
    out["devices"][dev] = {"value": value, "effective": max(every, value)}
  return out

def remember_rp_filter(run_dir, changed):
  """Add what `loosen_rp_filter` changed ([(dev, old, new)]) to the
  record in `run_dir`, keeping a device's first old value: an agent
  started again finds its own 2, not what the node had."""
  path = os.path.join(run_dir, RP_RECORD)
  try:
    with open(path, encoding="utf-8") as fh:
      record = json.load(fh)
  except (OSError, ValueError):
    record = {}
  for dev, old, new in changed:
    record.setdefault(dev, {"was": old, "set": new})
  os.makedirs(run_dir, exist_ok=True)
  fd, tmp = tempfile.mkstemp(dir=run_dir, prefix=".rp_filter.")
  with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(record, fh, sort_keys=True)
  os.replace(tmp, path)
  return record

def restore_rp_filter(run_dir, sysctl):
  """Put back the reverse-path filtering the agent loosened, as the
  record in `run_dir` says, where the value is still the agent's (one
  changed since is someone else's and stays); the record removed.
  Returns [(dev, now, back)] written; a device it cannot write is
  left as it is."""
  path = os.path.join(run_dir, RP_RECORD)
  try:
    with open(path, encoding="utf-8") as fh:
      record = json.load(fh)
  except FileNotFoundError:
    return []
  except (OSError, ValueError):
    record = {}
  back = []
  for dev, rec in sorted(record.items()):
    now = _rp_value(sysctl.get(rp_filter_key(dev)))
    if now is None or now != rec.get("set"):
      continue
    try:
      sysctl.set(rp_filter_key(dev), rec["was"])
    except OSError:
      continue
    back.append((dev, now, rec["was"]))
  os.unlink(path)
  return back

def ipv4_links_of(addresses, run=default_run):
  """The interfaces holding any of `addresses`' IPv4 ones (the node's
  InternalIPs), sorted: the uplinks the underlay arrives by."""
  want = set()
  for a in addresses:
    ip = ipaddress.ip_address(a)
    if ip.version == 4:
      want.add(str(ip))
  if not want:
    return []
  out = set()
  for link in json.loads(run(["ip", "-j", "-4", "addr", "show"]) or "[]"):
    for a in link.get("addr_info") or []:
      if a.get("local") in want and link.get("ifname"):
        out.add(link["ifname"])
  return sorted(out)
