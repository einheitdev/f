"""Transparent encryption between nodes: kernel WireGuard, run by the agent.

`encryption: wireguard` in f-cni-config (docs/kubernetes.md, "Encryption
between nodes"). Every node has one WireGuard device, `f_wg`, whose
private key the agent makes once and keeps on the node
(/var/lib/f/wireguard/private.key, 0600). The public key and the address
and port the device listens on are published on the node's own Node
object as two annotations; every agent reads the others' and makes each
other node a peer of its device, with that node's pod ranges and
addresses as the peer's allowed IPs. Every other node's pod ranges are
routed into `f_wg`.

**Why the receiver may trust a source address.** WireGuard's cryptokey
routing drops a decrypted packet whose inner source is not in the
allowed IPs of the peer whose key decrypted it. A packet delivered from
`f_wg` with a source in node B's pod range was therefore sent by the
holder of node B's private key, and node B lets its pods send only from
their own addresses (the pods zone's source check). So the receiver's
policy may read the sender by address, from its ipcache, as it does
natively -- with no identity in the packet and no VXLAN header. What
could still claim a pod's address is a packet that never went through
WireGuard; the policy's uplink zone drops one from the wire whose source
and destination are both pods (translate.py, `podnets`).

**What goes through it.**

  * A pod's packet to another node's pod, and the node's own packet to
    another node's pod (the routes into `f_wg`, from the node's address,
    which every peer allows for it).
  * A pod's packet to another node's own address -- its kubelet, a
    host-network pod, the API server -- through a routing table of the
    agent's (`ROUTE_TABLE`) that the pods' sources look up first
    (`rules`): TCP and UDP to ports below the masquerade's, and ICMP.
    Which also brings back through the device the replies to the other
    node's connections to this node's pods.
  * The reply of a NodePort flow another node sent on to a pod here,
    addressed to that node at a port of the masquerade's (61440-65535):
    once that node says it hands such replies from its device to its
    uplink (`HANDOFF_ANNOTATION`, published when fd holds the device in
    the policy's handoff zone), its addresses are routed into the device
    in a second table (`HANDOFF_TABLE`), which the pods' sources look up
    for every port and protocol after the first. A node that does not
    say so (an older agent) is left the main table for these ports: it
    could translate such a reply only on its uplink.
  * Not: the node's own traffic to other nodes' addresses (kubelet to
    the API server).

**MTU.** The device's MTU is the uplink's less WireGuard's overhead:
60 bytes with an IPv4 endpoint (IPv4 20, UDP 8, WireGuard 32), 80 with
an IPv6 one. The pods get the device's.

**Keys.** The key survives restarts (the file is read back). Rotation is
deleting the file and restarting the node's f pod: the agent makes a new
key and publishes it, and every other node replaces the peer.

The device and its peers are configured with `ip` and `wg`
(wireguard-tools, in the compiler image); the public key is derived here
(X25519, RFC 7748), so a key file can be checked without the device.
"""

import base64
import dataclasses
import ipaddress
import json
import logging
import os
import subprocess
import tempfile

from f_agent import model

LOG = logging.getLogger("f-agent.wireguard")

DEVICE = "f_wg"
# The UDP port every node's device listens on. Cilium's choice, which
# firewall rules and security groups for Kubernetes already know.
DEFAULT_PORT = 51871
# Seconds between keepalives: keeps a NAT or stateful firewall between
# two nodes from forgetting the flow while the pods are quiet.
KEEPALIVE = 25
KEY_ANNOTATION = model.WG_KEY_ANNOTATION
ENDPOINT_ANNOTATION = model.WG_ENDPOINT_ANNOTATION
HANDOFF_ANNOTATION = model.WG_HANDOFF_ANNOTATION
# The handoff annotation's value; anything else is no.
HANDOFF_ON = "on"
DEFAULT_KEY_FILE = "/var/lib/f/wireguard/private.key"
# The outer IP header, UDP, and WireGuard's own 16-byte header and
# 16-byte authentication tag.
OVERHEAD4 = 20 + 8 + 32
OVERHEAD6 = 40 + 8 + 32
# The routing table that sends pods' packets for other nodes' own
# addresses into the device, and the preferences of the rules that look
# it up: before the main table (32766). The routes carry node.py's
# protocol number, as the agent's other routes do.
ROUTE_TABLE = 249
# The table holding the addresses of the other nodes that hand replies
# from their devices to their uplinks: every port and protocol to them
# goes through the device. Looked up after ROUTE_TABLE's rules.
HANDOFF_TABLE = 248
RULE_PREFS = (2490, 2491, 2492, 2493)
ROUTE_PROTO = 249
# The masquerade's ports (FWL_V04_SPEC.md § Masquerade): the replies of
# NodePort flows sent on from another node are addressed to it at one,
# and go through the device only to a node that hands off
# (`HANDOFF_TABLE`). A rule's range cannot end at 65535 (the kernel
# refuses it), so the rules name what goes through the device to every
# node, below them, and leave the rest to the handoff rule.
MASQ_PORT_FIRST = 61440

# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

_P = 2 ** 255 - 19
_A24 = 121665
_BASE = (9).to_bytes(32, "little")

def _clamp(k):
  b = bytearray(k)
  b[0] &= 248
  b[31] &= 127
  b[31] |= 64
  return bytes(b)

def x25519(k, u):
  """RFC 7748's X25519 of scalar `k` and u-coordinate `u` (32 bytes
  each). Not constant-time: it derives this node's public key once,
  from a key only this node holds, never anything an attacker times."""
  scalar = int.from_bytes(_clamp(k), "little")
  b = bytearray(u)
  b[31] &= 127
  x1 = int.from_bytes(b, "little")
  x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
  for t in reversed(range(255)):
    bit = (scalar >> t) & 1
    swap ^= bit
    if swap:
      x2, x3, z2, z3 = x3, x2, z3, z2
    swap = bit
    a = (x2 + z2) % _P
    aa = a * a % _P
    b_ = (x2 - z2) % _P
    bb = b_ * b_ % _P
    e = (aa - bb) % _P
    c = (x3 + z3) % _P
    d = (x3 - z3) % _P
    da = d * a % _P
    cb = c * b_ % _P
    x3 = (da + cb) ** 2 % _P
    z3 = x1 * (da - cb) ** 2 % _P
    x2 = aa * bb % _P
    z2 = e * (aa + _A24 * e) % _P
  if swap:
    x2, z2 = x3, z3
  return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")

def parse_key(text):
  """A WireGuard key in its base64 form, canonical, or None when `text`
  is not one (32 bytes)."""
  try:
    raw = base64.b64decode((text or "").strip(), validate=True)
  except (ValueError, TypeError):
    return None
  if len(raw) != 32:
    return None
  return base64.b64encode(raw).decode()

def public_key(private):
  """The public key (base64) of the private key `private` (base64)."""
  raw = base64.b64decode(private)
  return base64.b64encode(x25519(raw, _BASE)).decode()

def generate_private_key(urandom=os.urandom):
  """A new private key, base64, clamped as `wg genkey` makes one."""
  return base64.b64encode(_clamp(urandom(32))).decode()

def load_or_create_key(path, urandom=os.urandom):
  """(private key, made): the key in `path`, or a new one written there.

  The file is the key in base64 and a newline, as `wg genkey` writes it
  (so `wg set ... private-key <path>` reads it), mode 0600 in a
  directory of mode 0700. A file that is not a key is moved aside to
  `<path>.bad` and replaced: a new key is a rotation, which the peers
  follow from the annotation. A file others may read is narrowed to
  0600 and said.
  """
  try:
    with open(path, encoding="ascii") as fh:
      text = fh.read()
  except FileNotFoundError:
    text = None
  except (OSError, UnicodeDecodeError) as exc:
    LOG.warning("wireguard: cannot read %s (%s); making a new key", path,
                exc)
    text = ""
  if text is not None:
    key = parse_key(text)
    if key is not None:
      mode = os.stat(path).st_mode & 0o777
      if mode & 0o077:
        LOG.warning("wireguard: %s was mode %o; narrowed to 0600", path,
                    mode)
        os.chmod(path, 0o600)
      return key, False
    LOG.warning("wireguard: %s holds no key; moved to %s.bad and made a "
                "new one (a rotation: the other nodes follow the "
                "annotation)", path, path)
    os.replace(path, path + ".bad")
  directory = os.path.dirname(path) or "."
  os.makedirs(directory, mode=0o700, exist_ok=True)
  key = generate_private_key(urandom)
  fd, tmp = tempfile.mkstemp(dir=directory, prefix=".key.")
  try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
      fh.write(key + "\n")
    os.replace(tmp, path)
  except BaseException:
    try:
      os.unlink(tmp)
    except FileNotFoundError:
      pass
    raise
  return key, True

# ---------------------------------------------------------------------------
# Endpoints and peers
# ---------------------------------------------------------------------------

def endpoint_address(node):
  """The address node `node` is reached at: its first IPv4 InternalIP,
  else its first IPv6 one (an IPv6-only cluster), else None."""
  for addr in tuple(node.internal_ips) + tuple(node.internal_ips6):
    try:
      return str(ipaddress.ip_address(addr))
    except ValueError:
      continue
  return None

def format_endpoint(addr, port):
  """`addr:port`, an IPv6 address in brackets."""
  ip = ipaddress.ip_address(addr)
  return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"

def parse_endpoint(text):
  """(address, port) of an endpoint annotation, or None."""
  text = (text or "").strip()
  try:
    if text.startswith("["):
      host, _, port = text[1:].partition("]:")
    else:
      host, _, port = text.rpartition(":")
    addr = ipaddress.ip_address(host)
    port = int(port)
  except ValueError:
    return None
  if not 0 < port < 65536:
    return None
  return str(addr), port

def overhead(addr):
  """What WireGuard adds to a packet sent to or from `addr`."""
  return OVERHEAD6 if ipaddress.ip_address(addr).version == 6 else OVERHEAD4

def allowed_ips(node):
  """What node `node`'s peer may send from and is sent: its podCIDRs and
  its own addresses, both families, sorted (IPv4 first)."""
  out = set()
  for cidr in (node.pod_cidr, node.pod_cidr6):
    if cidr:
      try:
        out.add(ipaddress.ip_network(cidr, strict=False))
      except ValueError:
        continue
  for addr in tuple(node.internal_ips) + tuple(node.internal_ips6):
    try:
      out.add(ipaddress.ip_network(addr))
    except ValueError:
      continue
  return tuple(str(n) for n in sorted(out, key=lambda n: (n.version, n)))

@dataclasses.dataclass(frozen=True)
class Peer:
  """Another node, as this node's device knows it."""
  name: str
  public_key: str
  endpoint: str
  allowed_ips: tuple

def desired_peers(nodes, self_name, own_key=None):
  """(peers, problems): a Peer for every other node that publishes a
  key and an endpoint, sorted by name; and a line for every node left
  out and why.

  A node publishing this node's own key, or a key another node
  publishes too, is left out: WireGuard keys a peer by its public key,
  so two nodes with one key would be one peer, each able to send as the
  other's pods.
  """
  peers, problems = [], []
  seen = {}
  for node in sorted(nodes.values(), key=lambda n: n.name):
    if node.name == self_name:
      continue
    key = parse_key(getattr(node, "wg_key", ""))
    endpoint = parse_endpoint(getattr(node, "wg_endpoint", ""))
    if key is None or endpoint is None:
      problems.append(f"{node.name}: no WireGuard key or endpoint "
                      f"published yet")
      continue
    if key == own_key:
      problems.append(f"{node.name}: publishes this node's own key")
      continue
    seen.setdefault(key, []).append(node.name)
    peers.append(Peer(node.name, key, format_endpoint(*endpoint),
                      allowed_ips(node)))
  dup = {k for k, names in seen.items() if len(names) > 1}
  for k in sorted(dup):
    problems.append(f"{', '.join(seen[k])}: publish one key; none of them "
                    f"is a peer")
  return [p for p in peers if p.public_key not in dup], problems

def config_text(peers, port, private=None):
  """The device's configuration as `wg syncconf` reads it: the private
  key, the listening port and the peers. Deterministic: the same peers,
  the same text. The key must be in it: `wg syncconf` sets what the
  text says and clears what it leaves out, the key included. The text
  goes to `wg` on its stdin, never to a file or the log."""
  out = ["[Interface]"]
  if private:
    out.append(f"PrivateKey = {private}")
  out.append(f"ListenPort = {port}")
  for p in peers:
    out += ["", "[Peer]", f"# {p.name}", f"PublicKey = {p.public_key}",
            f"AllowedIPs = {', '.join(p.allowed_ips)}",
            f"Endpoint = {p.endpoint}",
            f"PersistentKeepalive = {KEEPALIVE}"]
  return "\n".join(out) + "\n"

def annotations(public, endpoint, handoff=False):
  """The annotations this node publishes: the handoff's only while fd
  holds the device in the policy's handoff zone."""
  out = {KEY_ANNOTATION: public, ENDPOINT_ANNOTATION: endpoint}
  if handoff:
    out[HANDOFF_ANNOTATION] = HANDOFF_ON
  return out

def hands_off(node):
  """Whether node `node` says it hands the replies that reach its
  device to its uplink."""
  return getattr(node, "wg_handoff", "") == HANDOFF_ON

# ---------------------------------------------------------------------------
# The node's routing for other nodes' addresses
# ---------------------------------------------------------------------------

def node_addresses(nodes, self_name, family, handoff=False):
  """Every other node's own addresses of `family`, as host prefixes; with
  `handoff`, only those of the nodes that hand off (`hands_off`)."""
  out = set()
  for node in nodes.values():
    if node.name == self_name or (handoff and not hands_off(node)):
      continue
    for addr in (node.internal_ips if family == 4 else node.internal_ips6):
      try:
        ip = ipaddress.ip_address(addr)
      except ValueError:
        continue
      if ip.version == family:
        out.add(str(ipaddress.ip_network(ip)))
  return out

def rules(pod_cidr, family):
  """The rules that send this node's pods' packets for another node's
  address through `ROUTE_TABLE`, as `ip rule add` arguments by
  preference: TCP and UDP below the masquerade's ports, and ICMP; and
  then everything else through `HANDOFF_TABLE`, which holds only the
  nodes that hand off. Empty without a pod range of the family."""
  if not pod_cidr:
    return {}
  src = str(ipaddress.ip_network(pod_cidr, strict=False))
  ports = f"1-{MASQ_PORT_FIRST - 1}"
  icmp = "icmp" if family == 4 else "ipv6-icmp"
  table = str(ROUTE_TABLE)
  return {
    RULE_PREFS[0]: ["from", src, "ipproto", "tcp", "dport", ports,
                    "lookup", table],
    RULE_PREFS[1]: ["from", src, "ipproto", "udp", "dport", ports,
                    "lookup", table],
    RULE_PREFS[2]: ["from", src, "ipproto", icmp, "lookup", table],
    RULE_PREFS[3]: ["from", src, "lookup", str(HANDOFF_TABLE)],
  }

def _rule_key(argv):
  """A rule's `ip rule add` arguments as the fields `ip -j rule` shows."""
  f = dict(zip(argv[::2], argv[1::2]))
  net = ipaddress.ip_network(f["from"], strict=False)
  lo, _, hi = f.get("dport", "").partition("-")
  return (str(net.network_address), net.prefixlen, f.get("ipproto"),
          int(lo) if lo else None, int(hi) if hi else None, f["lookup"])

def _shown_key(rule):
  """The same fields of one rule of `ip -j rule show`."""
  lo = rule.get("dport_start", rule.get("dport"))
  hi = rule.get("dport_end", rule.get("dport"))
  return (rule.get("src"), rule.get("srclen"), rule.get("ipproto"), lo, hi,
          str(rule.get("table")))

def default_run(argv, stdin=None):
  """Run a command, `stdin` its input; its stdout. Raises on failure."""
  return subprocess.run(argv, check=True, capture_output=True, text=True,
                        input=stdin).stdout

def sync_rules(pod_cidr, family, run=default_run):
  """Make this node's rules of `family` the desired ones; the changes."""
  want = rules(pod_cidr, family)
  shown = json.loads(run(["ip", "-j", f"-{family}", "rule", "show"]) or "[]")
  have = {}
  for r in shown:
    if r.get("priority") in RULE_PREFS:
      have.setdefault(r["priority"], []).append(_shown_key(r))
  changes = []
  for pref in RULE_PREFS:
    argv = want.get(pref)
    keys = have.get(pref, [])
    if argv is not None and keys == [_rule_key(argv)]:
      continue
    for _ in keys:
      run(["ip", f"-{family}", "rule", "del", "pref", str(pref)])
      changes.append(f"-rule {pref}")
    if argv is not None:
      run(["ip", f"-{family}", "rule", "add", "pref", str(pref)] + argv)
      changes.append(f"+rule {pref} {' '.join(argv)}")
  return changes

def sync_table(nodes, self_name, family, dev=DEVICE, run=default_run,
               table=ROUTE_TABLE):
  """Make `table`'s routes of `family` other nodes' addresses into the
  device -- every other node's in `ROUTE_TABLE`, those of the nodes
  that hand off in `HANDOFF_TABLE`; the changes."""
  want = node_addresses(nodes, self_name, family,
                        handoff=table == HANDOFF_TABLE) if dev else set()
  try:
    text = run(["ip", "-j", f"-{family}", "route", "show", "table",
                str(table), "proto", str(ROUTE_PROTO)])
  except subprocess.CalledProcessError as exc:
    # A table no route was ever put in does not exist, and `ip` says
    # so (exit 2) rather than listing nothing.
    if "does not exist" not in str(exc.stderr or ""):
      raise
    text = "[]"
  have = {}
  for r in json.loads(text or "[]"):
    if r.get("dst"):
      have[str(ipaddress.ip_network(r["dst"], strict=False))] = r.get("dev")
  changes = []
  for dst in sorted(want):
    if have.get(dst) != dev:
      run(["ip", f"-{family}", "route", "replace", dst, "dev", dev, "table",
           str(table), "proto", str(ROUTE_PROTO)])
      changes.append(f"+{dst} table {table}")
  for dst in sorted(set(have) - want):
    run(["ip", f"-{family}", "route", "del", dst, "table", str(table),
         "proto", str(ROUTE_PROTO)])
    changes.append(f"-{dst} table {table}")
  return changes

# ---------------------------------------------------------------------------
# Reverse-path filtering
# ---------------------------------------------------------------------------

# Where the kernel keeps each interface's IPv4 settings.
SYSCTL_CONF = "/proc/sys/net/ipv4/conf"

def rp_filter_writes(values, device=DEVICE):
  """The writes, in order, that turn reverse-path filtering off on
  `device` alone: [(interface, value)], from `values` = {interface:
  rp_filter} of every interface, `all` and `default` included.

  The kernel filters by max(all, the interface's own), so `device` can
  have none only with `all` at 0. Every other interface's own value (and
  `default`, which new ones take) is first raised to what `all` was, so
  that its effective filtering does not change; `all` goes to 0 last.
  WireGuard's own check -- a decrypted packet's source must be in its
  peer's allowed IPs -- is a stricter source check than the filter on
  its device, which has no IPv4 address of its own: for such a device
  the kernel treats loose (2) as strict, and a NodePort flow another
  node sends on through the device, whose reply goes back by the
  uplink, is dropped."""
  floor = values.get("all", 0)
  out = []
  if floor:
    for name, value in sorted(values.items()):
      if name not in ("all", device) and value < floor:
        out.append((name, floor))
  if values.get(device, 0) != 0:
    out.append((device, 0))
  if floor:
    out.append(("all", 0))
  return out

def read_rp_filter(conf_dir=SYSCTL_CONF):
  """{interface: rp_filter} of every interface under `conf_dir`."""
  out = {}
  for name in sorted(os.listdir(conf_dir)):
    try:
      with open(os.path.join(conf_dir, name, "rp_filter"),
                encoding="ascii") as fh:
        out[name] = int(fh.read().strip())
    except (OSError, ValueError):
      continue
  return out

def effective_rp_filter(conf_dir=SYSCTL_CONF, device=DEVICE):
  """The reverse-path filtering the kernel applies on `device`, or None
  when it cannot be read (no device)."""
  values = read_rp_filter(conf_dir)
  if device not in values:
    return None
  return max(values.get("all", 0), values[device])

def prepare(conf_dir=SYSCTL_CONF, device=DEVICE, run=default_run,
            exists=None):
  """What the privileged init container does before the agent runs: the
  device made if missing (and with it the module loaded, where the node
  allows), and reverse-path filtering off on it alone
  (`rp_filter_writes`). The writes made."""
  exists = exists or link_exists
  if not exists(device):
    run(["ip", "link", "add", device, "type", "wireguard"])
  writes = rp_filter_writes(read_rp_filter(conf_dir), device)
  for name, value in writes:
    with open(os.path.join(conf_dir, name, "rp_filter"), "w",
              encoding="ascii") as fh:
      fh.write(f"{value}\n")
  return writes

# ---------------------------------------------------------------------------
# The device
# ---------------------------------------------------------------------------

def link_exists(name, sys_net="/sys/class/net"):
  """Whether a network interface of that name exists here."""
  return os.path.exists(os.path.join(sys_net, name))

class Device:
  """This node's WireGuard device and what the agent does to it.

  `run` runs `ip` and `wg` (injected: the tests run none); `exists`
  tells whether an interface exists.
  """

  def __init__(self, key_file=DEFAULT_KEY_FILE, port=DEFAULT_PORT,
               name=DEVICE, run=default_run, exists=link_exists,
               urandom=os.urandom):
    self.key_file = key_file
    self.port = int(port)
    self.name = name
    self.run = run
    self.exists = exists
    self.urandom = urandom
    self.private = None
    self.public = None
    self.mtu = None
    # The configuration last given to `wg syncconf`, so an unchanged
    # pass runs nothing.
    self.applied = None
    self.said = None

  def load_key(self):
    """Read this node's key, or make it; its public key."""
    self.private, made = load_or_create_key(self.key_file, self.urandom)
    self.public = public_key(self.private)
    LOG.info("wireguard: %s key %s (%s)", "made" if made else "kept",
             self.public, self.key_file)
    return self.public

  def ensure(self, mtu):
    """The device, made if missing, with this node's key, the port,
    `mtu` and up. True when it had to be made."""
    if self.public is None:
      self.load_key()
    made = False
    if not self.exists(self.name):
      self.run(["ip", "link", "add", self.name, "type", "wireguard"])
      made = True
      self.applied = None
      LOG.info("wireguard: made %s (udp %d)", self.name, self.port)
    if made or self.mtu != mtu:
      self.run(["wg", "set", self.name, "private-key", self.key_file,
                "listen-port", str(self.port)])
      self.run(["ip", "link", "set", self.name, "mtu", str(mtu), "up"])
      self.mtu = mtu
    return made

  def sync_peers(self, peers):
    """Give the device exactly `peers`, keeping the sessions of those it
    had (`wg syncconf`). True when it ran."""
    if self.private is None:
      self.load_key()
    text = config_text(peers, self.port, self.private)
    if text == self.applied:
      return False
    self.run(["wg", "syncconf", self.name, "/dev/stdin"], stdin=text)
    self.applied = text
    LOG.info("wireguard: %d peers: %s", len(peers),
             ", ".join(p.name for p in peers) or "none")
    return True

  def say(self, problems):
    """Log the peers left out, once per change."""
    problems = tuple(problems)
    if problems == self.said:
      return
    self.said = problems
    for p in problems:
      LOG.warning("wireguard: not a peer: %s", p)

  def remove(self):
    """Delete the device (its routes go with it) and the rules and
    table routes that lead into it. Nothing when there is none."""
    for family in (4, 6):
      try:
        sync_rules(None, family, self.run)
      except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        LOG.warning("wireguard: rules (IPv%d): %s", family, exc)
    if self.exists(self.name):
      self.run(["ip", "link", "del", self.name])
      LOG.info("wireguard: removed %s", self.name)
    self.applied = None
    self.mtu = None

class Publisher:
  """Puts this node's key and endpoint on its Node object, when the
  informer's view of the node says something else; and takes them off
  when encryption is off."""

  def __init__(self, client, node_name):
    self.client = client
    self.node_name = node_name

  def update(self, have, want):
    """Patch the annotations from `have` (the node's, as last seen) to
    `want` (None: none of ours). True when it patched; never raises
    (logged, retried next pass)."""
    want = want or {}
    # An absent annotation and an empty one are the same: none.
    patch = {k: want.get(k) or None
             for k in (KEY_ANNOTATION, ENDPOINT_ANNOTATION,
                       HANDOFF_ANNOTATION)
             if (have.get(k) or None) != (want.get(k) or None)}
    if not patch:
      return False
    try:
      self.client.send("PATCH", f"/api/v1/nodes/{self.node_name}",
                       {"metadata": {"annotations": patch}},
                       content_type="application/merge-patch+json")
    except Exception as exc:  # noqa: BLE001 - retried next pass
      LOG.warning("wireguard: cannot annotate %s: %s", self.node_name, exc)
      return False
    LOG.info("wireguard: annotated %s: %s", self.node_name, ", ".join(
      f"{k}={v}" for k, v in sorted(patch.items())))
    return True
