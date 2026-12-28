"""Make `fd` enforce a Plan: tables, the compiled policy, endpoints.

Two kinds of change, and they are kept apart on purpose:

**Pod churn** -- a pod created, deleted or relabelled, a namespace
relabelled -- changes table contents and endpoint identities and never
the policy text, so it is `table batch` and `endpoint attach`, with no
compile and no reload. Ordering, per burst: one batch of everything
added (selectors, then the isolation sets, then the address caches, so
the datapath never reads an identity no selector holds yet), then the
endpoint relabels, then one batch of everything removed in the reverse
order.

**A NetworkPolicy change** is table writes too: what the policies
admit is the contents of the policy tables (translate.py), written in
the same batches, admissions before the isolation that needs them.

**A text change** -- the node's configuration, the cluster's address
families, its Services' features; never a NetworkPolicy -- is the only
thing compiled and loaded:

  A. while the old bundle runs: every table both bundles have is
     brought up to date, except that the isolation sets only LOSE
     members (a pod the new policy no longer isolates is let go now; one
     it newly isolates waits for the rules that let its allowed traffic
     through);
  B. the files of tables only the new policy has are written with their
     contents, so they load full; the text is compiled and `fd` loads it
     (opcode 28) -- one compile, one reload, logged as such;
  C. everything is brought to the plan, as for churn.

What `fd` holds is learned, not assumed: at start the agent reads the
running bundle's manifest and the tables' files (which are
authoritative, docs/FWL_V04_SPEC.md "Persistence") and diffs from there.

**A bundle another fwl compiled** -- one the agent adopted after an
upgrade, its manifest's `fwl_version` not this image's fwl, or none
(written before 0.18.2) -- is compiled again from the same text by the
node's fwl and swapped in as a text change is, once, at the agent's
first pass: a fix in the datapath fwl emits (0.18.1's) is in force
after an upgrade with no change to the policy. A compile or load that
fails keeps the running bundle and is said (`datapath_facts`).

**When the plan cannot be put in force** -- fwl refuses the text, fd
refuses the bundle, or fd refuses a table batch (a policy table past its
size) -- the running program stays, because the node must keep
forwarding, and `sync` says so: `in_force` False and the reason, which
the agent turns into a log line, Kubernetes Events and
`f_agent_policy_stale` (stale.py) when the running program lacks some
table the plan writes; until then isolation only shrinks, as in
phase A: a pod the plan newly isolates waits for the rules that admit
its allowed traffic, rather than being cut off by a program that cannot
express them.
"""

import dataclasses
import datetime
import ipaddress
import json
import logging
import os
import subprocess
import tempfile
import time

from f_agent import identity as ids
from f_agent import metrics
from f_agent import services as svcs
from f_agent import translate

LOG = logging.getLogger("f-agent.reconcile")

@dataclasses.dataclass
class Paths:
  """Where everything lives on the node."""
  state_dir: str = "/var/lib/f/agent"
  compiled_dir: str = "/var/lib/f/compiled"
  record_dir: str = "/run/f/cni"

class CompileError(Exception):
  """fwl refused the generated policy."""

class TableWriteError(RuntimeError):
  """fd refused a table batch; nothing in it was written."""

def run_fwl(fwl, source, bundle_dir):
  """`fwl compile <source> --bundle <dir>`; CompileError on failure."""
  r = subprocess.run([fwl, "compile", source, "--bundle", bundle_dir],
                     capture_output=True, text=True, check=False)
  if r.returncode != 0:
    raise CompileError((r.stdout + r.stderr).strip()[-2000:])

def run_fwl_version(fwl):
  """`fwl --version`: the release of the fwl that compiles, or None when
  it cannot be asked."""
  try:
    r = subprocess.run([fwl, "--version"], capture_output=True, text=True,
                       check=False, timeout=30)
  except (OSError, subprocess.SubprocessError):
    return None
  version = r.stdout.strip()
  return version if r.returncode == 0 and version else None

def bundle_fwl_version(bundle):
  """The fwl release that compiled the bundle at `bundle`, as its
  manifest records it: "" for a bundle from before 0.18.2, which records
  none; None when the manifest cannot be read."""
  try:
    with open(os.path.join(bundle, "manifest.json"), encoding="utf-8") as fh:
      doc = json.load(fh)
  except (OSError, ValueError):
    return None
  if not isinstance(doc, dict):
    return None
  return str(doc.get("fwl_version") or "")

def _norm(role, entry):
  """(key, value): the canonical form of one table entry."""
  if role in ("ipcache", "cidrcache"):
    sep = "=" if "=" in entry else None
    key, value = entry.split(sep, 1) if sep else entry.split(None, 1)
    net = ipaddress.ip_network(key.strip(), strict=False)
    return str(net), int(value.strip(), 0)
  if role == "service":
    # `<vip>:<port>/<proto>=<n>[+affinity]`, or the file's `<key> <n>`.
    text = entry.strip()
    key, value = text.split("=", 1) if "=" in text else text.split(None, 1)
    return _norm_frontend(key.strip()), value.strip()
  if role in ("cluster", "fw_addr"):
    return str(ipaddress.ip_network(entry.strip(), strict=False)), None
  if role == "nodes":
    text = entry.strip()
    key, value = text.split("=", 1) if "=" in text else text.split(None, 1)
    return (str(ipaddress.ip_network(key.strip(), strict=False)),
            str(ipaddress.IPv4Address(value.strip())))
  if role == "origin":
    # `<n>/<prefix>=<n>`, or the file's `<key> <n>`.
    text = entry.strip()
    key, value = text.split("=", 1) if "=" in text else text.split(None, 1)
    number, prefix = key.strip().split("/", 1)
    net = ipaddress.ip_network(prefix.strip(), strict=False)
    return f"{int(number)}/{net}", int(value.strip(), 0)
  if role == "affinity":
    # `<n>=<seconds>`, or the file's `<n> <seconds>`.
    text = entry.strip()
    key, value = text.split("=", 1) if "=" in text else text.split(None, 1)
    return str(int(key.strip(), 0)), int(value.strip(), 0)
  if role == "backend":
    number, rest = entry.strip().split("/", 1)
    addr, port = rest.rsplit(":", 1)
    return f"{int(number)}/{_norm_addr(addr)}:{int(port)}", None
  if role == "policy":
    return _norm_policy(entry), None
  if role == "names":
    # `<name>=<class>`, or the file's `<name> <class>`; as fd prints it,
    # lowercase with no trailing dot.
    text = entry.strip()
    key, value = text.split("=", 1) if "=" in text else text.split(None, 1)
    return key.strip().lower().rstrip("."), int(value.strip(), 0)
  return str(int(entry.strip(), 0)), None

# Protocol numbers a policy entry spells by name, as fd prints them.
_POLICY_PROTOS = {"6": "tcp", "17": "udp"}

def _norm_policy(entry):
  """`<local>/<peer>/<proto>[/<ports>]`, as fd prints it: a peer of
  4294967295 is `*`, protocols 6 and 17 are tcp and udp, a block of one
  port is the port and the block 0-65535 is no ports at all."""
  parts = entry.strip().split("/")
  local = str(int(parts[0], 0))
  peer = parts[1] if parts[1] == "*" else str(int(parts[1], 0))
  if peer == str(0xFFFFFFFF):
    peer = "*"
  proto = _POLICY_PROTOS.get(parts[2], parts[2])
  out = f"{local}/{peer}/{proto}"
  if len(parts) > 3:
    lo, _, hi = parts[3].partition("-")
    lo, hi = int(lo), int(hi or lo)
    if (lo, hi) != (0, 0xFFFF):
      out += f"/{lo}" if lo == hi else f"/{lo}-{hi}"
  return out

def _norm_addr(addr):
  """An address as a frontend or backend spells it: dotted IPv4, or an
  IPv6 one in brackets (`service6` / `backend6`)."""
  addr = addr.strip()
  if addr.startswith("["):
    return f"[{ipaddress.IPv6Address(addr.strip('[]'))}]"
  return str(ipaddress.IPv4Address(addr))

def _norm_frontend(key):
  """`<vip>:<port>/<proto>` or `[<vip6>]:<port>/<proto>`, canonical."""
  rest, proto = key.rsplit("/", 1)
  addr, port = rest.rsplit(":", 1)
  return f"{_norm_addr(addr)}:{int(port)}/{proto.lower()}"

def read_table_file(path, role):
  """The entries of a table's source file, as {key: value}."""
  out = {}
  try:
    with open(path, encoding="utf-8") as fh:
      for line in fh:
        line = line.split("#", 1)[0].strip()
        if line:
          k, v = _norm(role, line)
          out[k] = v
  except FileNotFoundError:
    pass
  return out

def write_table_file(path, role, entries):
  """A new table's file, before its first load (tmp + rename)."""
  lines = []
  for k, v in sorted(entries.items()):
    lines.append(f"{k} {v}" if v is not None else k)
  d = os.path.dirname(path)
  os.makedirs(d, exist_ok=True)
  fd, tmp = tempfile.mkstemp(dir=d, prefix=".agent-")
  with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write("# written by f-agent before the table's first load; fd owns "
             "it from then on\n")
    fh.write("".join(line + "\n" for line in lines))
  os.chmod(tmp, 0o644)
  os.replace(tmp, path)

def _desired(plan, name):
  role = plan.roles[name]
  return dict(_norm(role, e) for e in plan.tables[name])

# A value no entry has: `have.get(k, _ABSENT) != v` is "missing or
# different" in one lookup, for the roles whose value is None too.
_ABSENT = object()

def _entry(role, key, value):
  return f"{key}={value}" if role in _VALUED else key

# The roles whose entries carry a value.
_VALUED = ("ipcache", "cidrcache", "service", "nodes", "origin",
           "affinity", "names")

# The order tables are written in a batch of additions; removals go in
# the reverse order. What a NetworkPolicy admits (the policy tables)
# lands before the isolation that needs it, and leaves after it: a pod
# newly isolated already has its allowed peers. A Service's backends
# land before its frontend, so
# `fd` has derived its selection before a packet can find the frontend;
# a frontend goes before its backends. A frontend's origins and its
# affinity timeout go in after the backends and before the frontend
# that reads them, and come out after it. The cluster's ranges go in first
# and come out last: a new node's pods are never masqueraded on their
# way to it. The node map goes in before them: a pod on a new node is
# reachable through the tunnel before anything names it.
_ROLE_ORDER = {"nodes": -2, "cluster": -1, "selector": 0, "policy": 0,
               "names": 0, "fw_addr": 0, "fw_port": 0, "cgroup": 0,
               "iso": 1,
               "backend": 2, "origin": 3, "affinity": 3, "service": 4,
               "cidrcache": 5,
               "ipcache": 6}

# fd's bundle guard: the version it is starting, written before the
# load and removed once the datapath is armed (src/bundle_guard.cc
# kAttemptFile, the same name since the guard was written).
ATTEMPT_RECORD = ".load-attempt.json"

# fd.yaml's `bundle.max_load_attempts` as f ships it (deploy/k8s/f-cni.yaml):
# a version fd started this often without arming it, it refuses for good.
GUARD_ATTEMPTS = 2

def start_attempts(compiled_dir, version):
  """How often fd's attempt record says fd began to start `version` and
  never armed it (failed, was killed, or is quarantining it); 0 when
  the record does not name it."""
  try:
    with open(os.path.join(compiled_dir, ATTEMPT_RECORD),
              encoding="utf-8") as fh:
      doc = json.load(fh)
    if doc.get("version") != version:
      return 0
    return max(int(doc.get("attempts") or 1), 1)
  except (OSError, ValueError, AttributeError, TypeError):
    return 0

# The policies whose versions a bundle carries, by kind: the
# FirewallPolicies in a node's text (translate.Plan.firewall) and the
# FQDNPolicies its text and tables hold (Plan.fqdn).
VERSIONED = ("firewall", "fqdn")

def _versions(plan):
  """{kind: {name: digest}} of the policies `plan` carries (VERSIONED)."""
  return {k: dict(getattr(plan, k, None) or {}) for k in VERSIONED}

def bundle_holds(bundle):
  """Whether the compiled bundle at `bundle` holds connections for f-l7:
  fwl writes its `l7.json` (f-l7's ruleset) only for a policy that
  does, and fd with Layer 7 off refuses such a bundle."""
  return os.path.exists(os.path.join(bundle, "l7.json"))

def failed_start(compiled_dir, version):
  """Whether fd's attempt record names `version`: fd began to start it
  and never armed it (failed, was killed, or is quarantining it)."""
  return start_attempts(compiled_dir, version) > 0

class Reconciler:
  """The agent's model of `fd`, and the writes that move it to a Plan."""

  def __init__(self, fd, config, paths, fwl="/usr/bin/fwl", compiler=run_fwl,
               now=None, stats=None, fwl_version=None):
    self.fd = fd
    # () -> the release of the fwl that compiles, or None: unknown, and
    # then no bundle is compiled again for its fwl. By default `fwl
    # --version` of the real compiler; a compiler handed in (the tests')
    # has no release unless one is handed in with it.
    if fwl_version is None:
      fwl_version = ((lambda: run_fwl_version(self.fwl))
                     if compiler is run_fwl else (lambda: None))
    self._fwl_version = fwl_version
    self._own_fwl = None
    # The running bundle compiled again for its fwl: None when it was
    # not needed or not tried, else {"version", "from", "to", "result",
    # "detail"} (datapath_facts).
    self.recompiled = None
    # What the metrics endpoint reports of this reconciler's work.
    self.stats = stats if stats is not None else metrics.AgentStats()
    self.config = config
    self.paths = paths
    self.fwl = fwl
    self.compiler = compiler
    self.now = now or (lambda: datetime.datetime.now(datetime.timezone.utc))
    # The running bundle: its version, its text's digest, its tables.
    self.loaded = None
    # table name -> {key: value}, what fd's maps hold.
    self.have = {}
    self.roles = {}
    self.compiles = 0
    # The texts fwl or fd refused, the last few: a pass whose resize
    # was refused plans at the running sizes, and if that text is
    # refused too (the policy itself), neither is tried again until
    # the cluster changes either.
    self.failed = []
    # Why the last text was not put in force: (result, detail), None
    # after a load.
    self.failure = None
    self.ready = False
    # NodePorts and masquerade: the node's uplink, attached to the
    # uplink endpoints zone so NodePorts are translated as they arrive
    # and pods' traffic out of the cluster as it leaves
    # (node.uplink_of), with the node's address on it, which is the
    # zone's: the source masquerade and SNAT give a packet.
    self.uplink = None
    self.uplink_addr = None
    self.uplink_mac = None
    # The node's IPv6 InternalIP on a dual-stack cluster, recorded for
    # the uplink beside the IPv4 one: an IPv6 NodePort whose backend is
    # the node itself (a hostNetwork pod) is then a local backend.
    self.uplink_addr6 = None
    # Encapsulation: the node's VXLAN device, once the agent made it,
    # attached to the tunnel zone.
    self.tunnel_dev = None
    # Encryption: the node's WireGuard device, once the agent made it,
    # attached to its zone; and, with NodePorts, whether fd holds it in
    # that zone as the handoff's, which is what lets the agent tell the
    # other nodes to send this node's replies through the device
    # (wireguard.py).
    self.wg_dev = None
    self.handoff_ready = False
    # table name -> {entry as planned: (key, value)}: each entry's
    # canonical form, kept from the last pass so that a pass parses
    # only the entries that are new (_want).
    self._norms = {}
    # The version (incremental.Engine) of the plan whose tables fd's
    # hold exactly, every one: a plan whose deltas are from it is
    # written as those deltas alone. None: diff every table.
    self.synced = None
    # Whether the last write_tables wrote deltas rather than diffs.
    self.wrote_deltas = False

  # -- What the plan wants ---------------------------------------------------

  def _want(self, plan, name):
    """{key: value} of table `name` in `plan`, canonical (_desired),
    parsing only the entries the last pass did not have."""
    role = plan.roles[name]
    old = self._norms.get(name, {})
    seen = {}
    out = {}
    for e in plan.tables[name]:
      kv = old.get(e)
      if kv is None:
        kv = _norm(role, e)
      seen[e] = kv
      out[kv[0]] = kv[1]
    self._norms[name] = seen
    return out

  def sizes(self):
    """{table: max} of the Services tables of the running policy; a
    table its record does not size has its floor (what every policy
    before sizing had)."""
    if not self.loaded:
      return {}
    got = dict(self.loaded.get("sizes") or {})
    for name in self.loaded["tables"]:
      if self.roles.get(name) in ("service", "backend", "origin",
                                  "affinity"):
        got.setdefault(name, svcs.floor_of(name))
    return got

  def resize_failed(self, plan):
    """Whether `plan` resizes a table and fwl or fd already refused it:
    the agent then plans at the running sizes instead, so that the
    tables it writes fit the maps fd has."""
    if plan.text_hash not in self.failed or self.loaded is None:
      return False
    running = self.sizes()
    return any(running.get(n) != s for n, s in plan.sizes.items()
               if n in self.loaded["tables"])

  # -- What fd has -----------------------------------------------------------

  def adopt(self):
    """Learn what `fd` runs: the bundle `current` names, and its tables."""
    current = os.path.join(self.paths.compiled_dir, "current")
    manifest = os.path.join(current, "manifest.json")
    record = os.path.join(self.paths.state_dir, "loaded.json")
    self.loaded = None
    self.have = {}
    self.synced = None
    try:
      with open(manifest, encoding="utf-8") as fh:
        doc = json.load(fh)
      with open(record, encoding="utf-8") as fh:
        mine = json.load(fh)
    except (OSError, ValueError):
      LOG.info("no bundle of this agent's is current; the first sync "
               "compiles")
      return
    version = os.path.basename(os.path.realpath(current))
    if mine.get("version") != version:
      LOG.info("current bundle %s is not the agent's last (%s); the first "
               "sync compiles", version, mine.get("version"))
      return
    self.roles = dict(mine.get("roles", {}))
    tables = doc.get("tables") or {}
    for name, t in tables.items():
      role = self.roles.get(name)
      if role is None:
        continue
      self.have[name] = read_table_file(t["source"], role)
    self.loaded = {"version": version, "text_hash": mine.get("text_hash"),
                   "tables": set(self.have),
                   "sizes": dict(mine.get("sizes") or {}),
                   "staged": mine.get("staged"),
                   "fwl_version": str(doc.get("fwl_version") or ""),
                   # None from an agent before the record had it: not
                   # known until a pass writes the bundle's tables.
                   "firewall": (dict(mine["firewall"])
                                if isinstance(mine.get("firewall"), dict)
                                else None),
                   "fqdn": (dict(mine["fqdn"])
                            if isinstance(mine.get("fqdn"), dict)
                            else None)}
    LOG.info("adopted bundle %s: %d tables, compiled by fwl %s", version,
             len(self.have), self.loaded["fwl_version"] or "before 0.18.2")

  def bootstrap(self, plan, cluster=None):
    """Make a bundle `current`, with no `fd` running.

    `fd` refuses to start without a bundle, and the cluster policy needs
    `fd` to be loaded. So the DaemonSet's init container compiles the
    policy of an empty cluster -- every pod isolated as `init`, no rule
    -- and stages it; `fd` boots from it and the agent takes over. A
    `current` this agent already wrote is left alone: a restart of the
    pod must not throw the running policy away, nor its tables -- the
    empty policy's are empty, and a node booted on them masquerades
    pods' traffic to other nodes' pods until the agent's first pass,
    which breaks their connections. Unless fd failed to start it: fd's
    bundle guard counts a version's failed starts and quarantines it by
    name, so a bundle that failed for a reason outside it (no bpffs
    yet) would otherwise never be tried again. A fresh name is a fresh
    count.

    "Failed to start" is fd's own attempt record naming `current`
    (`failed_start`). It used to be "`current` is not last-known-good",
    which fd up to 0.8.2 never moved past the bundle it booted with: so
    every bundle the agent loaded later read as never armed, and every
    new f pod, an upgrade's among them, booted on empty tables. True
    when it staged one.

    `cluster`: when `current` is replaced -- fd failed to start it, or
    it holds connections for f-l7 on a node with Layer 7 off -- a
    callable that returns the cluster's own Plan, as the agent's first
    pass will translate it (agent.bootstrap_plan: one list of the API,
    bounded in time). That is staged rather than `plan`, so the node's
    pods keep their NetworkPolicies and their connections across nodes
    from the moment fd starts; the empty policy has neither until the
    agent's first pass. `plan` is the fallback, when `cluster` raises
    (the API not reached in time) or fwl refuses its text. A brand-new
    node keeps `plan`: it has no pods to protect.
    """
    self.adopt()
    current = os.path.join(self.paths.compiled_dir, "current")
    lkg = os.path.join(self.paths.compiled_dir, "last-known-good")
    armed = (os.path.lexists(lkg)
             and os.path.realpath(lkg) == os.path.realpath(current))
    attempts = (start_attempts(self.paths.compiled_dir,
                               self.loaded["version"])
                if self.loaded is not None else 0)
    # A bundle that holds connections for f-l7 (it has an l7.json) on a
    # node whose fd has Layer 7 off: fd refuses it at start, and does not
    # count that as a failed start, so keeping it crash-loops fd until
    # the pod is deleted. That is every node that turns Layer 7 off (the
    # chart's l7.enabled, kubectl f install without --l7) while an
    # FQDNPolicy's tls or a FirewallPolicy's rules by name are in force.
    # The cluster's own policy is staged in its place, translated as the
    # agent translates it with Layer 7 off: without the rules by name.
    holds = (self.loaded is not None and not self.config.l7
             and bundle_holds(current))
    # An armed bundle fd failed to start once more is kept: fd tries it
    # again. One it has quarantined is not, even if it once ran -- a
    # cause outside it (another CNI's socket load balancer, since
    # removed) would otherwise hold the node down for good, every new
    # f pod included.
    if self.loaded is not None and not holds and (
        not attempts or (armed and attempts < GUARD_ATTEMPTS)):
      LOG.info("bootstrap: %s is current and fd has not failed to start "
               "it; nothing to do", self.loaded["version"])
      return False
    if self.loaded is None:
      self._stage(plan)
      return True
    failed = self.loaded["version"]
    if holds:
      LOG.warning("bootstrap: %s is current and holds connections for "
                  "f-l7, which this node no longer runs (Layer 7 is off), "
                  "so fd would refuse it; staging the cluster's policy "
                  "without its rules by name in its place", failed)
    else:
      LOG.info("bootstrap: %s is current but fd failed to start it; "
               "staging the cluster's policy under a new name", failed)
    # The cluster's policy is what fd failed to start already, if this
    # bootstrap staged it and fd never ran it: then the empty one, which
    # every fd starts, and the agent's first pass.
    if (cluster is not None and not holds and not armed
        and self.loaded.get("staged") == "cluster"):
      LOG.warning("bootstrap: %s was the cluster's policy as an earlier "
                  "bootstrap staged it, and fd never ran it; staging the "
                  "empty policy instead", failed)
      cluster = None
    chosen = None
    if cluster is not None:
      try:
        chosen = cluster()
      except Exception as exc:  # noqa: BLE001 - the empty policy stands in
        LOG.warning("bootstrap: cannot translate the cluster: %s", exc)
    if chosen is not None:
      try:
        version = self._stage(chosen, staged="cluster", avoid=failed)
        bundle = os.path.join(self.paths.compiled_dir, version)
        if self.config.l7 or not bundle_holds(bundle):
          return True
        LOG.warning("bootstrap: the cluster's policy still holds "
                    "connections for f-l7")
      except CompileError as exc:
        LOG.warning("bootstrap: fwl refused the cluster's policy: %s", exc)
    LOG.warning("bootstrap: staging the empty policy: until the agent's "
                "first pass, a few seconds, this node's pods' "
                "NetworkPolicies are not enforced and their connections "
                "to other nodes may break")
    self._stage(plan, avoid=failed)
    return True

  def _stage(self, plan, staged="empty", avoid=None):
    """Compile `plan`, its tables' files written first, and make it
    `current`; its version. `staged` is recorded with it (what
    `bootstrap` staged); `avoid` is a version the new one must not be
    (fd's guard counts by name)."""
    for n in plan.tables:
      write_table_file(os.path.join(self.config.table_dir, f"{n}.txt"),
                       plan.roles[n], _desired(plan, n))
    # The empty policy's text is the cluster's when only NetworkPolicies
    # differ (they are tables): a fallback in the same second must not
    # meet the bundle it falls back from.
    version = self._fresh_version(plan, avoid)
    source = self._write_source(version, plan)
    bundle = os.path.join(self.paths.compiled_dir, version)
    self.compiler(self.fwl, source, bundle)
    current = os.path.join(self.paths.compiled_dir, "current")
    staged_link = os.path.join(self.paths.compiled_dir, ".current.new")
    if os.path.lexists(staged_link):
      os.unlink(staged_link)
    os.symlink(version, staged_link)
    os.replace(staged_link, current)
    self.loaded = {"version": version, "text_hash": plan.text_hash,
                   "tables": set(plan.tables), "sizes": dict(plan.sizes),
                   "staged": staged,
                   "fwl_version": self._compiled_by(bundle),
                   **_versions(plan)}
    self.roles = dict(plan.roles)
    self._record(plan)
    LOG.info("bootstrap: staged %s (%s) as current", version,
             "the cluster's policy" if staged == "cluster"
             else "the empty policy")
    return version

  def _write_source(self, version, plan):
    policy_dir = os.path.join(self.paths.state_dir, "policy")
    os.makedirs(policy_dir, exist_ok=True)
    source = os.path.join(policy_dir, f"{version}.fw")
    with open(source, "w", encoding="utf-8") as fh:
      fh.write(plan.text)
    return source

  # -- Table writes ----------------------------------------------------------

  def _ops(self, targets, delta=False):
    """Three batches (first, adds, dels) moving each table in `targets`
    there. `first` holds the removals from a table that could not take
    its additions before them: one at its size, where a Service
    replacing another would otherwise not fit (fd refuses a write past
    a table's `max` whole).

    `delta`: each target is ({key: value} set, {key} removed) rather
    than the table's whole contents."""
    first, adds, dels = [], [], []
    names = sorted(targets, key=lambda n: (_ROLE_ORDER[self.roles[n]], n))
    sizes = self.sizes()
    for name in names:
      role = self.roles[name]
      have = self.have.get(name, {})
      if delta:
        want, gone = targets[name]
        rem = sorted(k for k in gone if k in have and k not in want)
      else:
        want = targets[name]
        rem = sorted(k for k in have if k not in want)
      add = sorted((k, v) for k, v in want.items()
                   if have.get(k, _ABSENT) != v)
      if rem:
        fresh = sum(1 for k, _ in add if k not in have)
        cap = sizes.get(name)
        op = {"op": "del", "table": name, "entries": rem}
        if cap is not None and len(have) + fresh > cap:
          first.append(op)
        else:
          dels.append(op)
      if add:
        adds.append({"op": "add", "table": name,
                     "entries": [_entry(role, k, v) for k, v in add]})
    first.reverse()
    dels.reverse()
    return first, adds, dels

  def _batch(self, ops):
    if not ops:
      return
    reply = self.fd.table_batch(ops)
    if reply.get("error"):
      self.stats.inc("table_batches", result="failed")
      raise TableWriteError(f"fd refused a table batch: {reply['error']}")
    self.stats.inc("table_batches", result="ok")
    self.stats.inc("table_entries", sum(len(o["entries"]) for o in ops))
    for op in ops:
      name = op["table"]
      # In place: a copy would cost the whole table on every write.
      have = self.have.setdefault(name, {})
      role = self.roles[name]
      for e in op["entries"]:
        if op["op"] == "add":
          k, v = _norm(role, e)
          have[k] = v
        else:
          valued = role in _VALUED
          fill = "0.0.0.1" if role == "nodes" else "0"
          key = _norm(role, f"{e}={fill}" if valued else e)[0]
          have.pop(key, None)

  def write_tables(self, plan, between=None, grow_isolation=True,
                   deltas_ok=True):
    """Bring every loaded table to `plan`: adds, `between()`, dels.

    `grow_isolation` False: the isolation sets only lose members (the
    running program cannot express the plan's admissions).

    A plan with `deltas` (incremental.Engine's: {table: (added,
    removed)} since the plan `base`) whose base is what fd's tables
    hold exactly (`synced`) is written as its deltas, without reading
    any table whole; `deltas_ok` False (this pass loaded a new policy)
    diffs every table, as does any other plan."""
    synced, self.synced = self.synced, None
    self.wrote_deltas = False
    deltas = getattr(plan, "deltas", None)
    if (deltas is not None and deltas_ok and grow_isolation
        and synced is not None and synced == getattr(plan, "base", None)
        and self.loaded and plan.text_hash == self.loaded["text_hash"]
        and set(plan.tables) <= self.loaded["tables"]
        and set(deltas) >= set(plan.tables)):
      first, adds, dels = self._delta_ops(plan, deltas)
      self.wrote_deltas = True
      exact = True
    else:
      # A table the plan sizes otherwise than the running policy is
      # left alone: its maps could not hold it, and only a load of the
      # policy that resizes it writes it (change_policy). That compile
      # failed if it is still so; the agent's next pass plans at the
      # running size.
      running = self.sizes()
      targets = {n: self._want(plan, n) for n in plan.tables
                 if self.loaded and n in self.loaded["tables"]
                 and plan.sizes.get(n, running.get(n)) == running.get(n)}
      exact = grow_isolation and len(targets) == len(plan.tables)
      if not grow_isolation:
        for n in targets:
          if plan.roles[n] == "iso":
            have = self.have.get(n, {})
            targets[n] = {k: v for k, v in targets[n].items() if k in have}
      first, adds, dels = self._ops(targets)
    self._batch(first)
    self._batch(adds)
    if between:
      between()
    self._batch(dels)
    if exact:
      self.synced = getattr(plan, "version", None)
    return sum(len(o["entries"]) for o in first + adds + dels)

  def _delta_ops(self, plan, deltas):
    """_ops for the tables' deltas alone: what each added entry sets
    that fd's table does not have, and each removed entry's key that no
    added entry sets again."""
    changes = {}
    for name in plan.tables:
      added, removed = deltas[name]
      if not added and not removed:
        continue
      role = plan.roles[name]
      norms = self._norms.setdefault(name, {})
      dels = set()
      for e in removed:
        kv = norms.pop(e, None) or _norm(role, e)
        dels.add(kv[0])
      sets = {}
      for e in added:
        kv = norms.get(e)
        if kv is None:
          kv = norms[e] = _norm(role, e)
        sets[kv[0]] = kv[1]
      changes[name] = (sets, dels)
    return self._ops(changes, delta=True)

  # -- The fwl that compiled the running bundle ------------------------------

  def own_fwl(self):
    """The release of the fwl this agent compiles with, asked once; None
    when it cannot be known."""
    if self._own_fwl is None:
      self._own_fwl = self._fwl_version() or ""
    return self._own_fwl or None

  def _compiled_by(self, bundle):
    """What a bundle this agent just compiled records of its fwl; this
    agent's fwl where the manifest cannot be read."""
    got = bundle_fwl_version(bundle)
    return got if got is not None else (self.own_fwl() or "")

  def recompile_due(self):
    """(the running bundle's fwl, this agent's) when the running bundle
    was compiled by another fwl than this agent's, or by one from before
    0.18.2 that recorded none, and compiling it again was not tried yet;
    else None."""
    if self.loaded is None or "fwl_version" not in self.loaded:
      return None
    own = self.own_fwl()
    had = self.loaded["fwl_version"]
    if not own or had == own:
      return None
    done = self.recompiled
    if (done is not None and done["version"] == self.loaded["version"]
        and done["to"] == own):
      return None
    return had, own

  def datapath_facts(self):
    """What /status says of the fwl that compiled the running bundle:
    {"bundle", "fwl", "compiled_by", "recompile"}, where `recompile` is
    None, or {"from", "to", "result": "ok" | "failed", "detail"}."""
    loaded = self.loaded or {}
    done = self.recompiled
    return {
      "bundle": loaded.get("version"),
      "fwl": self.own_fwl(),
      "compiled_by": loaded.get("fwl_version"),
      "recompile": None if done is None else {
        k: done[k] for k in ("from", "to", "result", "detail")},
    }

  def _recompile(self, plan, had, own):
    """The running text compiled again by this agent's fwl and loaded,
    as a text change is; the running bundle stays if either fails."""
    running = self.loaded["version"]
    reason = (f"the running bundle {running} was compiled by fwl "
              f"{had or 'from before 0.18.2'} and this node's fwl is {own}: "
              f"the same policy compiled again, for the datapath this fwl "
              f"emits")
    failed = list(self.failed)
    ok = self.change_policy(plan, reason, recompile=True)
    # A recompile that failed is not the text's failure: the text runs.
    self.failed = failed
    if ok:
      self.recompiled = {"version": self.loaded["version"], "from": had,
                         "to": own, "result": "ok", "detail": ""}
      LOG.info("policy: %s compiled again by fwl %s (it was fwl %s's) and "
               "in force", running, own, had or "from before 0.18.2")
      return True
    why, detail = self.failure or ("compile_failed", "")
    self.failure = None
    self.recompiled = {"version": running, "from": had, "to": own,
                       "result": "failed", "detail": f"{why}: {detail}"}
    LOG.error("policy: %s was compiled by fwl %s, and compiling it again "
              "with this node's fwl %s failed (%s); it stays in force, "
              "without the fixes of the datapath fwl %s emits: %s",
              running, had or "from before 0.18.2", own, why, own, detail)
    return False

  # -- Policy changes --------------------------------------------------------

  def _version(self, plan):
    stamp = self.now().strftime("%Y%m%dT%H%M%SZ")
    return f"agent-{stamp}-{plan.text_hash[:10]}"

  def _fresh_version(self, plan, avoid=None):
    """_version, made unique: no bundle has it yet, and it is not
    `avoid`. The same text compiled again in the same second (a
    recompile for the fwl) would otherwise meet its own bundle."""
    base = version = self._version(plan)
    n = 1
    while version == avoid or os.path.lexists(
        os.path.join(self.paths.compiled_dir, version)):
      n += 1
      version = f"{base}-{n}"
    return version

  def change_policy(self, plan, reason, recompile=False):
    """Phases A, B, C of a policy change (module docstring).

    `recompile`: the running text compiled again (_recompile), which no
    earlier refusal of the text holds back."""
    if plan.text_hash in self.failed and not recompile:
      return False
    old = set(self.loaded["tables"]) if self.loaded else set()
    new = set(plan.tables)
    # A table whose size changes is a new map to fd (it discards the
    # pin of another shape and fills the new one from the file): its
    # file is written whole, as a new table's is, and nothing is written
    # to the running one, which could not hold it.
    running = self.sizes()
    resized = {n for n in old & new
               if n in plan.sizes and running.get(n) != plan.sizes[n]}
    self.roles.update(plan.roles)
    # A.
    if self.loaded:
      targets = {}
      for n in (old & new) - resized:
        want = self._want(plan, n)
        if plan.roles[n] == "iso":
          want = {k: v for k, v in want.items() if k in self.have.get(n, {})}
        if plan.roles[n] == "cidrcache":
          continue
        targets[n] = want
      first, adds, dels = self._ops(targets)
      self._batch(first)
      self._batch(adds)
      self._batch(dels)
    # B.
    for n in new - old:
      want = self._want(plan, n)
      write_table_file(os.path.join(self.config.table_dir, f"{n}.txt"),
                       plan.roles[n], want)
      self.have[n] = want
    for n in sorted(resized):
      LOG.info("policy: table %s resized from %d to %d entries (%d "
               "wanted)", n, running.get(n, 0), plan.sizes[n],
               plan.wanted.get(n, 0))
      write_table_file(os.path.join(self.config.table_dir, f"{n}.txt"),
                       plan.roles[n], self._want(plan, n))

    def undo():
      # What fd holds stays: a new table is forgotten, and a resized
      # table's file holds what its running map does again, so that an
      # fd restarting on the running bundle finds a file that fits.
      for n in new - old:
        self.have.pop(n, None)
      for n in resized:
        write_table_file(os.path.join(self.config.table_dir, f"{n}.txt"),
                         plan.roles[n], self.have.get(n, {}))
    version = self._fresh_version(plan)
    source = self._write_source(version, plan)
    bundle = os.path.join(self.paths.compiled_dir, version)
    LOG.info("policy: compiling %s (%s): %d selectors, %d warnings",
             version, reason, len(plan.selector_names()),
             len(plan.warnings))
    t0 = time.monotonic()
    try:
      self.compiler(self.fwl, source, bundle)
    except CompileError as exc:
      self.stats.inc("compiles", result="compile_failed")
      LOG.error("policy: fwl refused %s; the running policy stays: %s",
                version, exc)
      self._refused(plan)
      self.failure = ("compile_failed", str(exc)[-500:])
      undo()
      return False
    reply = self.fd.load_bundle(version)
    if reply.get("error"):
      self.stats.inc("compiles", result="load_failed")
      LOG.error("policy: fd refused to load %s: %s", version,
                reply["error"])
      self._refused(plan)
      self.failure = ("load_failed", str(reply["error"])[-500:])
      undo()
      return False
    self.compiles += 1
    self.failure = None
    self.stats.inc("compiles", result="ok")
    self.stats.set("last_compile_seconds", time.monotonic() - t0)
    self.loaded = {"version": version, "text_hash": plan.text_hash,
                   "tables": new, "sizes": dict(plan.sizes),
                   "fwl_version": self._compiled_by(bundle),
                   **_versions(plan)}
    for n in old - new:
      self.have.pop(n, None)
    for n in resized:
      self.have[n] = self._want(plan, n)
    self._record(plan)
    LOG.info("policy: loaded %s (compile #%d of this agent)", version,
             self.compiles)
    return True

  def will_load(self, plan):
    """Whether `sync(plan)` compiles a text and has fd load it: the
    text changed and was not refused already, or the running one is
    compiled again for this agent's fwl."""
    if self.loaded is None or plan.text_hash != self.loaded["text_hash"]:
      return plan.text_hash not in self.failed
    return self.recompile_due() is not None

  def carried(self, kind="firewall"):
    """(the running bundle's version, {name: digest} of the policies of
    `kind` -- "firewall", the FirewallPolicies, or "fqdn", the
    FQDNPolicies by `namespace/name` -- its datapath carries): those in
    its text and tables, at the version whose tables the reconciler
    last wrote. (None, None) before a bundle; the dict None when not
    known (a bundle adopted from an agent that did not record it, until
    a pass writes its tables)."""
    if not self.loaded:
      return None, None
    have = self.loaded.get(kind)
    return self.loaded["version"], (dict(have) if have is not None
                                    else None)

  def _carry(self, plan):
    """The running text is `plan`'s and its tables are written: the
    FirewallPolicies and FQDNPolicies in it are in force at the
    versions `plan` has. A policy whose tables alone changed (its text
    did not) is in force from here, as fd writes a table batch into
    the maps the running programs read before it answers."""
    now = _versions(plan)
    if any(self.loaded.get(k) != v for k, v in now.items()):
      self.loaded.update(now)
      self._record(plan)

  def _refused(self, plan):
    self.failed = (self.failed + [plan.text_hash])[-4:]

  def _record(self, plan):
    os.makedirs(self.paths.state_dir, exist_ok=True)
    path = os.path.join(self.paths.state_dir, "loaded.json")
    fd, tmp = tempfile.mkstemp(dir=self.paths.state_dir, prefix=".loaded.")
    doc = {"version": self.loaded["version"],
           "text_hash": plan.text_hash, "roles": plan.roles,
           "selectors": plan.selectors,
           "sizes": self.loaded.get("sizes") or {}}
    for kind in VERSIONED:
      if self.loaded.get(kind) is not None:
        doc[kind] = self.loaded[kind]
    # What a bootstrap staged ("empty" or "cluster"); the agent's own
    # loads say nothing.
    if self.loaded.get("staged"):
      doc["staged"] = self.loaded["staged"]
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
      json.dump(doc, fh, sort_keys=True, indent=1)
    os.replace(tmp, path)

  # -- Endpoints -------------------------------------------------------------

  def endpoint_moves(self, plan, records, listed, link_exists):
    """The attaches (and stale records) that bring endpoints to `plan`.

    Returns (attaches, stale_records); an attach is the kwargs of
    FdClient.endpoint_attach.
    """
    rows = {r.get("endpoint"): r for r in listed.get("endpoints", [])}
    attaches, stale = [], []
    if translate.has_uplink(self.config) and self.uplink:
      # The node's own interface, the host identity, and the node's
      # address: the zone checks no source, and the address is what
      # its masquerade and SNAT translate to.
      row = rows.get(self.uplink)
      want = {"ifname": self.uplink, "ident": ids.HOST,
              "zone": translate.UPLINK_ZONE}
      # IPv4 first, as fd records them; an IPv6-only node has no IPv4.
      addrs = [a for a in (self.uplink_addr, self.uplink_addr6) if a]
      if addrs and self.uplink_mac:
        want.update(addrs=addrs, mac=self.uplink_mac)
      if (row is None or not row.get("present", True)
          or row.get("zone") != translate.UPLINK_ZONE
          or list(row.get("addrs") or []) != list(want.get("addrs", []))):
        attaches.append(want)
    if self.config.tunnel and self.tunnel_dev:
      # The VXLAN device: what it sends is the node's own (remote-node,
      # as the other side calls it); it records no address.
      row = rows.get(self.tunnel_dev)
      if (row is None or not row.get("present", True)
          or row.get("zone") != translate.TUNNEL_ZONE):
        attaches.append({"ifname": self.tunnel_dev,
                         "ident": ids.REMOTE_NODE,
                         "zone": translate.TUNNEL_ZONE})
    if self.config.wireguard and self.wg_dev:
      # The WireGuard device: what arrives through it is other nodes';
      # it records no address, and its programs check no source. Its
      # zone hands replies off with NodePorts, and decides what the node
      # and its hostNetwork pods send through it where a FirewallPolicy
      # does (translate._wireguard_blocks); with neither it runs
      # nothing.
      row = rows.get(self.wg_dev)
      if (row is None or not row.get("present", True)
          or row.get("zone") != translate.WIREGUARD_ZONE):
        attaches.append({"ifname": self.wg_dev,
                         "ident": ids.REMOTE_NODE,
                         "zone": translate.WIREGUARD_ZONE})
    for host, rec in sorted(records.items()):
      if not link_exists(host):
        stale.append(host)
        continue
      key = f"{rec.get('namespace')}/{rec.get('pod')}"
      want = plan.pod_idents.get(key, ids.INIT)
      row = rows.get(host)
      if row is None or not row.get("present", True):
        # Both of a dual-stack pod's addresses, as f-cni attached it;
        # an IPv6-only pod's one.
        addrs = [a for a in (rec.get("address"), rec.get("address6")) if a]
        attaches.append({"ifname": host, "ident": want,
                         "zone": self.config.zone,
                         "addrs": addrs, "mac": rec["mac"]})
      elif row.get("ident") != want:
        # The zone named, as fd needs it once the policy has several
        # endpoints zones (the uplink's, for NodePorts).
        attaches.append({"ifname": host, "ident": want,
                         "zone": self.config.zone})
    return attaches, stale

  def sync(self, plan, records, link_exists):
    """One pass: the policy if its text changed, tables, endpoints.

    `in_force` in the answer: whether what the plan's NetworkPolicies
    admit is in force -- fd runs its text, or a running text with every
    table it writes (a refused resize of the Services tables leaves the
    policy whole) -- and if not, `stale_reason`: the compile or load
    that was refused. A refused table batch raises TableWriteError.
    """
    stats = {"compiled": False, "entries": 0, "relabels": 0,
             "in_force": False, "stale_reason": None}
    changed = self.loaded is None or plan.text_hash != self.loaded[
      "text_hash"]
    due = None if changed else self.recompile_due()
    if due is not None:
      self.synced = None
      stats["compiled"] = self._recompile(plan, *due)
      changed = stats["compiled"]
    elif changed:
      self.synced = None
      reason = ("first policy" if self.loaded is None
                else "the node's configuration, the cluster's Service "
                "features or its FirewallPolicies changed")
      stats["compiled"] = self.change_policy(plan, reason)
      if self.loaded is None:
        stats["stale_reason"] = (self.failure or ("compile_failed", ""))
        return stats
    current = (plan.text_hash == self.loaded["text_hash"]
               or set(plan.tables) <= self.loaded["tables"])
    if not current:
      stats["stale_reason"] = self.failure or ("compile_failed", "")
    self.roles.update(plan.roles)
    listed = self.fd.endpoint_list()
    attaches, stale = self.endpoint_moves(plan, records, listed, link_exists)
    self.handoff_ready = self._handoff_held(listed)

    def relabel():
      for a in attaches:
        r = self.fd.endpoint_attach(**a)
        if (not r.get("error") and a["ifname"] == self.wg_dev
            and a.get("zone") == translate.WIREGUARD_ZONE):
          self.handoff_ready = translate.has_handoff(self.config)
        if r.get("error"):
          self.stats.inc("endpoint_updates", result="failed")
          LOG.warning("endpoint %s: fd refused: %s", a["ifname"],
                      r["error"])
        else:
          self.stats.inc("endpoint_updates", result="ok")
          stats["relabels"] += 1
          LOG.info("endpoint %s: identity %s%s", a["ifname"], a["ident"],
                   " (attached)" if "addrs" in a else "")

    stats["entries"] = self.write_tables(plan, between=relabel,
                                         grow_isolation=current,
                                         deltas_ok=not changed)
    if plan.text_hash == self.loaded["text_hash"]:
      self._carry(plan)
    for host in stale:
      try:
        os.unlink(os.path.join(self.paths.record_dir, f"{host}.json"))
      except OSError:
        pass
    self.ready = True
    stats["in_force"] = current
    return stats

  def endpoints_settled(self, plan, records, link_exists):
    """Whether fd's endpoints are what `sync` of `plan` left: none
    missing (an fd restart drops every one), none with another
    identity or zone, no record of a pod whose interface is gone. One
    endpoint list and no write: the check of a pass at rest, which
    leaves anything off to a full pass (agent.Agent.check)."""
    listed = self.fd.endpoint_list()
    self.handoff_ready = self._handoff_held(listed)
    attaches, stale = self.endpoint_moves(plan, records, listed, link_exists)
    return not attaches and not stale

  def _handoff_held(self, listed):
    """Whether fd holds the WireGuard device in the handoff zone of the
    policy it runs, by its endpoint list."""
    if not (translate.has_handoff(self.config) and self.wg_dev
            and self.loaded is not None):
      return False
    for row in listed.get("endpoints", []):
      if (row.get("endpoint") == self.wg_dev and row.get("present", True)
          and row.get("zone") == translate.WIREGUARD_ZONE):
        return True
    return False

def read_records(record_dir):
  """f-cni's records: host interface -> record."""
  out = {}
  try:
    names = os.listdir(record_dir)
  except FileNotFoundError:
    return out
  for name in names:
    if not name.endswith(".json"):
      continue
    try:
      with open(os.path.join(record_dir, name), encoding="utf-8") as fh:
        rec = json.load(fh)
    except (OSError, ValueError):
      continue
    # An IPv6-only pod's record has `address6` and no `address`.
    if rec.get("hostInterface") and (rec.get("address")
                                     or rec.get("address6")):
      out[rec["hostInterface"]] = rec
  return out

def records_signature(record_dir):
  """Changes when a record is added, removed or rewritten."""
  try:
    return tuple(sorted((e.name, e.stat().st_mtime_ns)
                        for e in os.scandir(record_dir)
                        if e.name.endswith(".json")))
  except FileNotFoundError:
    return ()
