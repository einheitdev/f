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

Either way the routes carry their own protocol number, so the agent can
tell its routes from the node's own and remove only those whose node is
gone, and a change of mode replaces them in place.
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
             record_dir="/run/f/cni", init_identity=3):
  """The CNI network configuration list for this node."""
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
        "ranges": [[{"subnet": pod_cidr}]],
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

def desired_routes(nodes, self_name, tunnel=None):
  """{podCIDR: route} for every other node with both, where a route is
  {"via": address} (native) or {"dev": device, "src": address} into the
  tunnel (`tunnel` = {"dev", "src"})."""
  out = {}
  for node in nodes.values():
    if node.name == self_name or not node.pod_cidr or not node.internal_ips:
      continue
    dst = str(ipaddress.ip_network(node.pod_cidr, strict=False))
    if tunnel:
      out[dst] = {"dev": tunnel["dev"], "src": tunnel["src"]}
    else:
      out[dst] = {"via": node.internal_ips[0]}
  return out

def default_run(argv):
  """Run a command; its stdout. Raises on failure."""
  return subprocess.run(argv, check=True, capture_output=True,
                        text=True).stdout

def current_routes(run=default_run):
  """The agent's routes now: {dst: route}, as `desired_routes` says."""
  out = {}
  text = run(["ip", "-j", "-4", "route", "show", "proto", str(ROUTE_PROTO)])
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
  return ["dev", route["dev"], "src", route["src"]]

def sync_routes(nodes, self_name, run=default_run, tunnel=None):
  """Make the agent's routes the desired ones; the changes made."""
  want = desired_routes(nodes, self_name, tunnel)
  have = current_routes(run)
  changes = []
  for dst, route in sorted(want.items()):
    if have.get(dst) != route:
      run(["ip", "-4", "route", "replace", dst] + _route_argv(route)
          + ["proto", str(ROUTE_PROTO)])
      changes.append(f"+{dst} {' '.join(_route_argv(route))}")
  for dst in sorted(set(have) - set(want)):
    run(["ip", "-4", "route", "del", dst, "proto", str(ROUTE_PROTO)])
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
  is the uplink zone's: what masquerade and SNAT translate to."""
  text = run(["ip", "-j", "-4", "addr", "show"])
  want = set(addresses)
  for link in json.loads(text or "[]"):
    for a in link.get("addr_info") or []:
      if a.get("local") in want:
        return link.get("ifname"), a.get("local")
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
