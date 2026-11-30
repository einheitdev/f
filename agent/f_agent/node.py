"""What the agent does to its node outside `fd`: the CNI configuration
and the routes to the other nodes' pods.

**The CNI configuration** is written only once `fd` runs the cluster
policy, so the kubelet reports the node's network ready -- and schedules
pods onto it -- exactly when an ADD can succeed. It carries the node's
own podCIDR (Node.spec.podCIDR) as f-cni's host-local range, which is
why the agent writes it rather than a static file in the image.

**Native routing on one L2** (RELEASE_GAP_MAP IV rank B): every other
node's podCIDR is routed via that node's InternalIP. The routes carry
their own protocol number, so the agent can tell its routes from the
node's own and remove only those whose node is gone. Encapsulation, for
nodes that are not on one L2, is not done (IV rank C).
"""

import json
import logging
import os
import subprocess
import tempfile

LOG = logging.getLogger("f-agent.node")

# The `proto` of the agent's routes; iproute2 prints it as a number.
ROUTE_PROTO = 249
CONFLIST = "05-f.conflist"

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

def desired_routes(nodes, self_name):
  """{podCIDR: via} for every other node with both."""
  out = {}
  for node in nodes.values():
    if node.name == self_name or not node.pod_cidr or not node.internal_ips:
      continue
    out[node.pod_cidr] = node.internal_ips[0]
  return out

def default_run(argv):
  """Run a command; its stdout. Raises on failure."""
  return subprocess.run(argv, check=True, capture_output=True,
                        text=True).stdout

def current_routes(run=default_run):
  """The agent's routes now: {dst: via}."""
  out = {}
  text = run(["ip", "-j", "-4", "route", "show", "proto", str(ROUTE_PROTO)])
  for r in json.loads(text or "[]"):
    if r.get("dst") and r.get("gateway"):
      out[r["dst"]] = r["gateway"]
  return out

def sync_routes(nodes, self_name, run=default_run):
  """Make the agent's routes the desired ones; the changes made."""
  want = desired_routes(nodes, self_name)
  have = current_routes(run)
  changes = []
  for dst, via in sorted(want.items()):
    if have.get(dst) != via:
      run(["ip", "-4", "route", "replace", dst, "via", via, "proto",
           str(ROUTE_PROTO)])
      changes.append(f"+{dst} via {via}")
  for dst in sorted(set(have) - set(want)):
    run(["ip", "-4", "route", "del", dst, "proto", str(ROUTE_PROTO)])
    changes.append(f"-{dst}")
  for c in changes:
    LOG.info("route %s", c)
  return changes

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
