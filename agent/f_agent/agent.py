"""f-agent: the node agent of f as a Kubernetes CNI.

RELEASE_GAP_MAP.md IV-A2. One per node (a DaemonSet), beside `fd`:

  * watches Pods, Namespaces, NetworkPolicies, Nodes, Services and
    EndpointSlices (kube.py);
  * numbers identities (identity.py) and translates the policies into
    one fwl policy over selectors plus its tables (translate.py);
  * translates Services and their EndpointSlices into the frontend and
    backend tables `fd` translates ClusterIPs with -- per packet at each
    pod's veth, and at connect time for the node's own sockets, this
    agent's among them -- so no kube-proxy is needed (services.py);
  * makes `fd` enforce it -- table writes on pod churn and on every
    Service or endpoint change, a compile and a load only when the
    selectors change (reconcile.py);
  * relabels each pod's endpoint from the provisional `init` identity
    f-cni attached it with, as soon as f-cni's record appears;
  * writes the CNI configuration once `fd` runs the policy, and routes
    the other nodes' podCIDRs (node.py);
  * with `encryption: wireguard`, keeps the node's WireGuard device, its
    key, its peers and the routes into it (wireguard.py).

**Why Python.** The agent drives the compiler, which is Python, in the
image that already carries it; IV-A6's oracle runs the translation
through fwl's own interpreter in-process; and everything it handles is
JSON from one side and JSON to the other. Nothing it does is on the
packet path, and its failure mode is the kubelet restarting it, after
which a list re-derives everything. It uses the standard library only.
"""

import argparse
import contextlib
import dataclasses
import functools
import ipaddress
import logging
import os
import signal
import socket
import sys
import threading
import time

from f_agent import cgroups
from f_agent import configspec
from f_agent import docs
from f_agent import drops as drop_events
from f_agent import dsr
from f_agent import flows as flow_records
from f_agent import events as kevents
from f_agent import fdctl
from f_agent import firewall
from f_agent import fqdn
from f_agent import gateway as gwctl
from f_agent import healthcheck
from f_agent import identity as ids
from f_agent import incremental
from f_agent import kube
from f_agent import l7refusal
from f_agent import lb as lbctl
from f_agent import leftovers
from f_agent import metrics
from f_agent import model
from f_agent import node
from f_agent import podcidr
from f_agent import proxyhealth
from f_agent import reconcile
from f_agent import services as svcs
from f_agent import stale
from f_agent import status as node_status
from f_agent import taint
from f_agent import translate
from f_agent import uninstall
from f_agent import wireguard

LOG = logging.getLogger("f-agent")

# The readiness probe's file (`--ready-file`), in the pod's own /tmp: it
# exists once this container's agent has brought fd to the cluster.
READY_FILE = "/tmp/f-agent-ready"

# The seconds between the loop's questions to fd, while versions with
# rules by name wait, whether it started again (Agent.fd_started_again).
L7_WATCH = 0.5

# The pods' MTU when nothing says otherwise and the uplink is not known.
DEFAULT_MTU = 1500

# (informer kind, API path, model class, Cluster attribute)
RESOURCES = (
  ("pods", "/api/v1/pods", model.Pod, "pods"),
  ("namespaces", "/api/v1/namespaces", model.Namespace, "namespaces"),
  ("networkpolicies", "/apis/networking.k8s.io/v1/networkpolicies",
   model.Policy, "policies"),
  ("nodes", "/api/v1/nodes", model.Node, "nodes"),
  ("services", "/api/v1/services", model.Service, "services"),
  ("endpointslices", "/apis/discovery.k8s.io/v1/endpointslices",
   model.EndpointSlice, "slices"),
  # f's own (fqdn.py). Optional: a cluster without the CRD has none.
  ("fqdnpolicies", fqdn.API_PATH, fqdn.FQDNPolicy, "fqdn_policies"),
  # FirewallPolicy (firewall.py), cluster-scoped. Optional too.
  ("firewallpolicies", firewall.API_PATH, firewall.FirewallPolicy,
   "firewall_policies"),
)

# The resources whose CRD may not be installed: a 404 lists as empty.
OPTIONAL = frozenset({"fqdnpolicies", "firewallpolicies"})

# The f-cni-config keys this agent reads: the manifest hands each to the
# agent or an init container as an environment variable
# (agent/tests/test_manifest.py holds the two lists to each other;
# kubectl-f's render.CONFIG_KEYS and the chart's list are the same).
# What each may hold is configspec.SPEC's.
CONFIG_KEYS = configspec.KEYS
# What else f-cni-config holds: fd's own configuration.
CONFIG_FILES = ("fd.yaml",)

def l7_enabled(config_dir):
  """Whether fd on this node hands f-l7 the datapath: fd.yaml's `l7:
  enabled: true` in f-cni-config (the chart's `l7.enabled`, kubectl f
  install --l7). fd refuses a bundle that holds connections without
  it, so the agent writes rules by name only then. False when the file
  cannot be read or says nothing."""
  import yaml  # noqa: PLC0415
  try:
    with open(os.path.join(config_dir, "fd.yaml"), encoding="utf-8") as fh:
      doc = yaml.safe_load(fh) or {}
  except (OSError, yaml.YAMLError):
    return False
  l7 = doc.get("l7") if isinstance(doc, dict) else None
  return isinstance(l7, dict) and l7.get("enabled") is True

def _by_name(resolution):
  """Whether a FirewallPolicy in force has rules by name: their tables
  hold this node's pods' addresses, so every pass is a full one."""
  return any(getattr(p, "by_name", list)()
             for p in resolution.in_force())

def pod_addresses(records):
  """({pod key: IPv4}, {pod key: IPv6}) of f-cni's `records`: the
  addresses of pods the API may not report yet."""
  extra = {f"{r.get('namespace')}/{r.get('pod')}": r["address"]
           for r in records.values()
           if r.get("namespace") and r.get("address")}
  extra6 = {f"{r.get('namespace')}/{r.get('pod')}": r["address6"]
            for r in records.values()
            if r.get("namespace") and r.get("address6")}
  return extra, extra6

# The informer kind of kube-system/f-identities (identity_informer).
IDENTITIES = "identities"

def same(a, b):
  """Whether model objects `a` and `b` hold the same: every field,
  those their own == leaves out (a Node's taints, WireGuard keys and
  labels, which the Services planner does not compare) included. A
  model object is all the agent reads of an API object, so an event
  whose object is the same as the one it replaces changes nothing the
  agent does."""
  return a is not None and type(a) is type(b) and vars(a) == vars(b)

class Store:
  """The cluster, kept from informer events. Thread-safe.

  An event that changes nothing the agent reads -- a node's status
  heartbeat, a pod's conditions, a re-list of what it had -- leaves the
  store as it was: no new generation, no pass. In a cluster at rest
  those are most of what the watches carry (a kubelet updates its
  Node's status at least every 5 minutes, so 5,000 nodes are some 17
  updates a second), and each would otherwise be a full pass.
  """

  def __init__(self):
    self.lock = threading.Lock()
    self.cluster = model.Cluster()
    self.changed = threading.Event()
    # Informer events taken, and of those the ones that changed the
    # store (plus `touch`): the generation.
    self.events = 0
    self.changes = 0
    # What changed since the last `take`: keys by Cluster attribute,
    # and whether the identity numbering was touched; and how many
    # takes there have been.
    self._dirty = self._clean()
    self._touched = False
    self.takes = 0

  @staticmethod
  def _clean():
    return {f.name: set() for f in dataclasses.fields(model.Cluster)}

  @staticmethod
  def _key(kind, obj):
    if kind in ("pods", "networkpolicies", "services", "endpointslices",
                "fqdnpolicies"):
      return f"{obj.namespace}/{obj.name}"
    return obj.name

  def apply(self, event):
    """Apply one informer event (kube.Informer's sink)."""
    etype, kind, payload = event
    factory, attr = {k: (f, a) for k, _p, f, a in RESOURCES}[kind]
    with self.lock:
      self.events += 1
      table = getattr(self.cluster, attr)
      if etype == "sync":
        fresh = {}
        for obj in payload:
          o = factory.from_api(obj)
          key = self._key(kind, o)
          old = table.get(key)
          fresh[key] = old if same(old, o) else o
        keys = {k for k in fresh if fresh[k] is not table.get(k)}
        keys.update(k for k in table if k not in fresh)
        changed = bool(keys)
        if changed:
          table.clear()
          table.update(fresh)
          self._dirty[attr] |= keys
      else:
        o = factory.from_api(payload)
        key = self._key(kind, o)
        if etype == "DELETED":
          changed = table.pop(key, None) is not None
        else:
          changed = not same(table.get(key), o)
          if changed:
            table[key] = o
        if changed:
          self._dirty[attr].add(key)
      if not changed:
        return
      self.changes += 1
    self.changed.set()

  @property
  def generation(self):
    """Counts every change the store has taken: read it before a
    snapshot, and a pass over that snapshot has seen at least this
    much."""
    return self.changes

  def touch(self):
    """A change to something the loop reads that is not one of the
    store's collections (the identity numbering): a pass is due."""
    with self.lock:
      self.changes += 1
      self._touched = True
    self.changed.set()

  def take(self):
    """(snapshot, incremental.Changes): a snapshot and what changed
    since the last take, together, so that a pass over the snapshot
    knows which objects are new to it."""
    with self.lock:
      snap = model.Cluster(**{f.name: dict(getattr(self.cluster, f.name))
                              for f in dataclasses.fields(model.Cluster)})
      changes = incremental.Changes(self._dirty, self._touched, self.takes)
      self._dirty = self._clean()
      self._touched = False
      self.takes += 1
    return snap, changes

  def snapshot(self):
    """A copy to translate from, outside the lock.

    The collections are copied and the objects shared: an event never
    changes an object, it replaces it (`apply` makes a new one), and
    nothing downstream changes one either. So a snapshot costs a dict
    copy per collection rather than a deep copy of the cluster, and an
    object that did not change is the same object from one snapshot to
    the next, which is how services.Planner knows to skip it.
    """
    with self.lock:
      return model.Cluster(**{f.name: dict(getattr(self.cluster, f.name))
                              for f in dataclasses.fields(model.Cluster)})

def identity_sink(allocator, store):
  """An informer sink for the identity ConfigMap: each event's numbering
  to `allocator` (identity.ClusterAllocator.observe), and a change to
  what this node knows is a change for the loop, as any informer event
  is."""
  def sink(event):
    etype, _kind, payload = event
    if etype == "sync":
      obj = payload[0] if payload else None
    elif etype == "DELETED":
      obj = None
    else:
      obj = payload
    obj = obj or {}
    rv = (obj.get("metadata") or {}).get("resourceVersion")
    if allocator.observe(obj.get("data") or {}, rv):
      store.touch()
  return sink

def identity_informer(client, namespace, allocator, store,
                      name="f-identities"):
  """An informer on the one ConfigMap that numbers the cluster's
  identities, by name: listed once, then watched from its
  resourceVersion, so the agent is sent the map when it changes rather
  than reading it on a timer."""
  return kube.Informer(client, f"/api/v1/namespaces/{namespace}/configmaps",
                       IDENTITIES, identity_sink(allocator, store),
                       field_selector=f"metadata.name={name}")

class Agent:
  """The loop: wait for a change, translate, reconcile.

  **A pass at rest is a check, not a translation.** The loop wakes on
  every informer event, on f-cni's records changing and every
  `--resync` seconds. A full pass (`once`) translates the whole cluster
  and costs about half a second per 1,000 nodes at 30 pods a node. When
  nothing it reads has changed since the last full pass that left
  nothing pending -- the store's generation (every informer event, the
  identity numbering's included) and f-cni's records -- its translation
  would be the same plan, so the loop runs `check` instead: what the
  periodic pass is there to repair, without translating. That is fd's
  endpoints (an fd restart drops them: one endpoint list, compared with
  the last plan; anything off and the check gives way to a full pass),
  the node's devices, routes, WireGuard peers and CNI configuration,
  IPv6 forwarding, the uplink, and collecting unused label sets. A full
  pass still runs every `--full-resync` seconds (300), which plans
  every Service again, and after any pass that failed or left work over
  (a policy not in force, Events not yet posted).

  **A pass for a change translates the change** (incremental.py). The
  store hands each pass what changed since the last one with its
  snapshot (`Store.take`); the engine turns that into the tables'
  deltas and the reconciler writes those, so a pod replaced, a Service,
  a NetworkPolicy or a node costs about what it changes rather than a
  translation of the whole cluster. A full pass -- translate.translate,
  every table diffed -- is still what runs first, every `--full-resync`
  seconds, after a pass that failed or left work over, and for a change
  the engine does not take; each one is also a check of the engine,
  whose state is compared with the full translation
  (`f_agent_incremental_checks_total`), and `--verify-incremental N`
  compares it on one incremental pass in N as well. Node-level work
  (routes, WireGuard peers) runs when nodes change, and otherwise at
  most every `--resync` seconds while the cluster changes.
  """

  def __init__(self, args, fd, store, reconciler, allocator,
               numbers=None, ipv6_forwarding=node.ensure_ipv6_forwarding,
               health=None, taints=None, pod_cidrs=None, events=None,
               monotonic=time.monotonic, policy_health=None, wg=None,
               wg_publisher=None, state=None, firewall_registry=None,
               firewall_health=None, dsr_publisher=None, sysctl=None,
               l7_refusals=None):
    self.args = args
    self.fd = fd
    self.store = store
    self.rec = reconciler
    # What the metrics endpoint reports: the reconciler's own record,
    # with this loop's passes added to it.
    self.stats = getattr(reconciler, "stats", None) or metrics.AgentStats()
    self.allocator = allocator
    self.numbers = numbers if numbers is not None else svcs.Numbers()
    self.stop = threading.Event()
    self.conf_written = False
    self.removing = False
    self.tunnel_mtu = None
    # Natively routed, the pods' MTU is the uplink's: found once.
    self.native_mtu = None
    # The last error routing each family's podCIDRs, said once.
    self.route_errors = {}
    # What has been said about IPv6, so it is said once per change.
    self.ipv6_said = None
    # Raises the node's IPv6 forwarding (injected: tests run on a box
    # whose sysctls are not theirs to change).
    self.ipv6_forwarding = ipv6_forwarding
    # The node's sysctls, where the tunnel's reverse-path filtering is
    # loosened (injected likewise).
    self.sysctl = sysctl if sysctl is not None else node.host_sysctl()
    # What was last said of reverse-path filtering, said once a change.
    self.rp_said = None
    # The health-check node ports of Local LoadBalancers, served from
    # here (healthcheck.py); injected so tests bind no port.
    self.health = health if health is not None else (
      healthcheck.HealthChecks())
    # Drop events (drops.py): told the cluster after each pass, so it
    # can name the pods on both ends. None while they are off.
    self.drops = None
    # Flow records (flows.py), likewise.
    self.flows = None
    # The node's not-ready taint, removed once the CNI configuration is
    # f's (taint.py); None: never touched.
    self.taints = taints
    # kube-proxy's /healthz, answered in its place (proxyhealth.py);
    # None while off.
    self.proxy_health = None
    # Gives the node a podCIDR from `pod-cidr-pool` when it has none
    # (podcidr.py; EKS); None: the controller manager allocates them.
    self.pod_cidrs = pod_cidrs
    # The Services tables, kept between passes so that a pass plans
    # only the Services that changed (services.Planner); forgotten every
    # `full_resync` seconds, so that a pass plans every Service again.
    self.planner = svcs.Planner()
    self.monotonic = monotonic
    self.next_full = monotonic() + getattr(args, "full_resync", 300.0)
    # When the cluster's identity numbering is read again: at most every
    # `identity_refresh` seconds, not every pass. It is one GET of the
    # whole ConfigMap (about 60 bytes a label set, up to its 1 MiB), and
    # a pass runs on every event in the cluster. A label set this node
    # meets with no number is numbered by compare-and-swap, which reads
    # the map again on a conflict, so it does not wait for this.
    self.next_identities = monotonic()
    # The inputs (store generation, f-cni's records) of the last full
    # pass that left nothing pending, and that pass's cluster and plan:
    # while the inputs are these, a pass is `check`. None: the next pass
    # is full.
    self.settled = None
    self.last = None
    # Whether the pass in progress left work for the next one.
    self.pending = False
    # Warning Events on the Services left out of the tables
    # (events.Recorder); None: the log and the metric only.
    self.events = events
    # The Services the last pass left out, said when it changes.
    self.dropped = ()
    # Whether the node enforces the cluster's NetworkPolicies, said in
    # the log, Events and f_agent_policy_stale when it does not
    # (stale.py). Without a client it says so in the log and metrics.
    self.policy_health = policy_health if policy_health is not None else (
      stale.PolicyHealth(self.stats, getattr(args, "node_name", "")))
    # The translation's warnings as last said: a NetworkPolicy change
    # compiles nothing, so they are said here, when they change.
    self.warned = ()
    # {(kind, name): (digest, generation)}: the versions with rules by
    # name a pass put in force, and the table generation fd sends f-l7
    # with them, which f-l7 is to hold before /status says them in
    # force (status.by_name_against_fd).
    self.l7_waits = {}
    # The epoch of fd's table generations l7_waits are numbered in
    # (status.l7_stale), None before fd said one.
    self.l7_epoch = None
    # When the loop next asks fd whether it started again while
    # versions wait (fd_started_again), monotonic.
    self.next_l7_watch = 0.0
    # {(kind, name)}: the policies in force with rules by name, as the
    # last pass found them, which a handoff f-l7 refused leaves without
    # them; and {(kind, name): uid}, for the Events of l7_refusals.
    self.l7_named = set()
    self.l7_uids = {}
    # Saying so when f-l7 refuses a version's rules by name (an ERROR
    # line and an Event on the policy, l7refusal.py).
    self.l7_refusals = l7_refusals if l7_refusals is not None else (
      l7refusal.Refusals(getattr(args, "node_name", "")))
    # The node's WireGuard device (wireguard.Device): kept with
    # `encryption: wireguard`, removed once without it when an earlier
    # run left one. And what puts the node's key on its Node object.
    self.wg = wg
    self.wg_publisher = wg_publisher
    # What says on the Node that its uplink reads direct server return
    # (dsr.py), once fd runs such a policy.
    self.dsr_publisher = dsr_publisher
    # Whether this run has removed what the other transport left: the
    # WireGuard device and annotations without encryption, the VXLAN
    # device with it.
    self.wg_cleared = False
    # FirewallPolicies (firewall.py): which version of each is in force
    # -- the last that passed its own tests, kept across restarts in the
    # state directory -- and saying so when one is refused.
    state_dir = getattr(args, "state_dir", None)
    self.firewall = firewall_registry if firewall_registry is not None else (
      firewall.Registry(os.path.join(state_dir, "firewall.json")
                        if state_dir else None))
    self.firewall_health = firewall_health if firewall_health is not None \
      else firewall.Health(self.stats, getattr(args, "node_name", ""))
    # Incremental translation (incremental.py): None when off. It
    # shares the allocator, the Service numbers and the planner with
    # the full passes. `engine_seq`: the Store take it has taken last.
    config = getattr(reconciler, "config", None)
    self.engine = (incremental.Engine(config, allocator, self.numbers,
                                      self.planner)
                   if config is not None
                   and getattr(args, "incremental", True) else None)
    self.engine_seq = None
    # Writes a selected hostNetwork pod's cgroup into its policies'
    # tables as it appears, between passes (cgroups.Feed); None: the
    # passes alone find it.
    self.cgroup_feed = None
    self.verify_every = int(getattr(args, "verify_incremental", 0) or 0)
    self.incremental_passes = 0
    # Why the engine last gave way to a full pass, said once a change.
    self.fallback_said = None
    # When the node's routes and WireGuard peers are synced again by a
    # pass that did not change the nodes.
    self.next_node_sync = monotonic()
    # Whether `mark_ready` has written the readiness probe's file.
    self._ready_written = False
    # Whether this fd outage has put the taint on the node (fd_down).
    self._fd_held = False
    # What GET /status reports (status.py): set as each pass learns it.
    self.state = state if state is not None else node_status.NodeState(
      getattr(args, "node_name", ""),
      routing=getattr(config, "routing", "native"),
      encryption=getattr(config, "encryption", "none"))

  def step(self, inputs):
    """One pass of the loop over `inputs` (the store's generation and
    f-cni's records' signature, read before the store's snapshot): the
    check while they are what the last full pass settled and no full
    pass is due, else a full pass. "check" or "full"."""
    if inputs == self.settled and self.monotonic() < self.next_full:
      if self.check():
        return "check"
    self.settled = None
    pending, self.pending = self.pending, False
    take = getattr(self.store, "take", None)
    if take is not None:
      cluster, changes = take()
    else:
      cluster, changes = self.store.snapshot(), None
    kind = self.once(cluster, changes, force_full=pending)
    if not self.pending:
      self.settled = inputs
    return kind

  def _before(self, cluster, me):
    """What a pass does for the node before it plans: a podCIDR asked
    for, kube-proxy's health told the taints, the tunnel or WireGuard
    device made, the uplink found."""
    # The patched podCIDR comes back through the informer, and the pass
    # after it writes the CNI configuration.
    if self.pod_cidrs is not None and me is not None and not me.pod_cidr:
      self.pod_cidrs.update(me.pod_cidr)
    if self.proxy_health is not None and me is not None:
      self.proxy_health.node_taints(me.taints)
    with self.node_changes() as go:
      if go and me is not None:
        if self._tunnel:
          self.ensure_tunnel(me)
          self.loosen_rp_filter(me)
        self.ensure_wireguard(me)

  def _find_uplink(self, me):
    if (translate.has_uplink(self.rec.config) and me is not None
        and not self.rec.uplink):
      self.find_uplink(me)

  def _collect(self, cluster):
    """One node forgets the label sets nobody has: the first by name."""
    collect = getattr(self.allocator, "collect", None)
    if (collect is not None and cluster.nodes
        and min(cluster.nodes) == self.args.node_name):
      try:
        collect()
      except Exception as exc:  # noqa: BLE001 - retried next pass
        LOG.warning("identities: collection: %s", exc)

  def _after(self, cluster, routes=True):
    """What a pass does for the node once fd holds its plan: the routes
    and WireGuard peers to the other nodes (`routes`), the CNI
    configuration."""
    me = cluster.nodes.get(self.args.node_name)
    if routes:
      self.next_node_sync = self.monotonic() + getattr(self.args, "resync",
                                                       5.0)
      with self.node_changes() as go:
        if go:
          self.sync_node_routes(cluster, me)
    with self.node_changes() as go:
      if go:
        self.publish_dsr(me)
    with self.node_changes():
      self.write_cni_config(cluster, me)

  def publish_dsr(self, me):
    """Say on the Node whether its uplink reads direct server return's
    option: while in DSR mode and once fd runs a policy that reads it;
    taken off otherwise, so the other nodes stop sending it the option
    (dsr.py)."""
    if self.dsr_publisher is None or me is None:
      return
    loaded = getattr(self.rec, "loaded", None) or {}
    self.dsr_publisher.update(
      getattr(me, "dsr", ""),
      dsr.wanted(self.rec.config, loaded.get("tables")))

  def check(self):
    """The pass at rest, over the last full pass's cluster and plan,
    which nothing since has changed: what the periodic pass repairs,
    without translating (the class docstring). False when fd's endpoints
    are not what the plan attached -- fd restarted, an attach failed, a
    pod's record went -- which a full pass then puts right."""
    cluster, plan = self.last
    t0 = time.monotonic()
    me = cluster.nodes.get(self.args.node_name)
    self._before(cluster, me)
    self._find_uplink(me)
    self.check_ipv6(cluster, me)
    self._collect(cluster)
    records = reconcile.read_records(self.args.record_dir)
    if not self.rec.endpoints_settled(plan, records, node.link_exists):
      LOG.info("check: fd's endpoints are not what the last plan "
               "attached; a full pass")
      return False
    self._after(cluster)
    self.stats.set("last_sync_seconds", time.monotonic() - t0)
    self.stats.inc("checks")
    return True

  def once(self, cluster, changes=None, force_full=False):
    """One reconciliation pass over `cluster`: incremental when the
    engine takes `changes` (incremental.Changes, what changed since the
    last pass), else full. "incremental" or "full"."""
    records = reconcile.read_records(self.args.record_dir)
    extra, extra6 = pod_addresses(records)
    t0 = time.monotonic()
    me = cluster.nodes.get(self.args.node_name)
    self._before(cluster, me)
    # Watched, the numbering is current without reading it; until the
    # watch has listed (or without one), it is read on a timer.
    refresh = getattr(self.allocator, "refresh", None)
    if (refresh is not None and not getattr(self.allocator, "watched", False)
        and self.monotonic() >= self.next_identities):
      try:
        refresh()
        self.next_identities = self.monotonic() + getattr(
          self.args, "identity_refresh", 10.0)
      except Exception as exc:  # noqa: BLE001 - the last map stands
        LOG.warning("identities: cannot read the cluster's numbering: %s",
                    exc)
    self._find_uplink(me)
    engine = self.engine
    if engine is not None and (engine.allocator is not self.allocator
                               or engine.numbers is not self.numbers
                               or engine.planner is not self.planner):
      # Replaced since the engine was made (tests do): built again.
      engine.allocator, engine.numbers = self.allocator, self.numbers
      engine.planner = self.planner
      engine.live = False
    fw = self.firewall.resolve(cluster)
    full_due = self.monotonic() >= self.next_full
    plan = None
    if not (full_due or force_full):
      plan = self._incremental(cluster, changes, extra, extra6, fw)
    kind = "incremental" if plan is not None else "full"
    if plan is None:
      plan = self._full(cluster, changes, extra, extra6, fw, full_due)
    else:
      self.incremental_passes += 1
      self.stats.inc("incremental_passes")
    keys = changes.keys if changes is not None else {}
    self.report_dropped(cluster, plan)
    skipped = getattr(plan, "firewall_skipped", None) or {}
    partial = getattr(plan, "firewall_partial", None) or {}
    self.firewall_health.observe(fw, skipped, uids={
      n: getattr(p, "uid", "") for n, p in
      (getattr(cluster, "firewall_policies", None) or {}).items()},
      partial=partial)
    # In force once fd runs the bundle that carries each version: while
    # this pass compiles and loads one, the versions it brings are
    # pending, and the running bundle's stay as they are.
    loading = self._will_load(plan)
    self.note_firewall(fw, skipped, partial, loading=loading)
    self.note_fqdn(cluster, plan, loading=loading)
    # IPv6 NodePorts and masquerade: the node's IPv6 InternalIP is the
    # uplink's too, and the source both translate an IPv6 packet to.
    config = self.rec.config
    self.rec.uplink_addr6 = (
      me.internal_ips6[0] if me is not None and me.internal_ips6
      and (config.nodeports or config.masq6)
      and translate.dual_stack(cluster, config) else None)
    self.check_ipv6(cluster, me)
    self._collect(cluster)
    self.allocator.save()
    self.numbers.save()
    try:
      metrics.observe_plan(self.stats, cluster, plan, records)
      if self.drops is not None:
        self.drops.update(cluster, records)
      if self.flows is not None:
        self.flows.update(cluster, records)
    except Exception as exc:  # noqa: BLE001 - metrics never fail a pass
      LOG.debug("metrics: %s", exc)
    warnings = tuple(getattr(plan, "warnings", ()))
    if warnings != self.warned:
      self.warned = warnings
      for w in warnings:
        LOG.warning("policy: %s", w)
    had = self._carried_now()
    refusal = None
    try:
      stats = self.rec.sync(plan, records, node.link_exists)
    except reconcile.TableWriteError as exc:
      refusal = ("tables_refused", str(exc))
      affected = self.policy_health.observe(cluster, False,
                                            "tables_refused", str(exc))
      self.note_policy(cluster, False, "tables_refused", affected)
      raise
    finally:
      # What fd runs now, whatever became of the pass: the
      # FirewallPolicies and FQDNPolicies at the versions its bundle
      # and tables carry, and those with rules by name f-l7 is still
      # to take.
      self.note_by_name(fw, cluster, had)
      self.note_firewall(fw, skipped, partial, refusal=refusal)
      self.note_fqdn(cluster, plan, refusal=refusal)
    if self.cgroup_feed is not None:
      # What this pass wrote of the hostNetwork pods' cgroups, and which
      # it wants still: the watch writes those as they appear.
      roles = getattr(plan, "roles", None) or {}
      cg = {t: plan.tables.get(t, ()) for t, r in roles.items()
            if r == "cgroup"}
      self.cgroup_feed.publish(getattr(plan, "cgroup_wants", None) or {},
                               cg, active=bool(cg))
    datapath = getattr(self.rec, "datapath_facts", None)
    if datapath is not None:
      # Which fwl compiled the bundle in force, and whether the agent
      # compiled it again with its own (an upgrade's datapath fixes).
      self.state.set("datapath", datapath())
    reason, detail = stats.get("stale_reason") or (None, "")
    in_force = stats.get("in_force", True)
    affected = self.policy_health.observe(cluster, in_force, reason, detail)
    self.note_policy(cluster, in_force, reason, affected)
    if not in_force:
      # Tried again every --resync seconds, as it always was.
      self.pending = True
    if getattr(plan, "cgroups_pending", False):
      # A hostNetwork pod a FirewallPolicy decides by name has no cgroup
      # yet: looked for again at the next --resync, until it has.
      self.pending = True
    # What a cloud load balancer asks this node, now that fd holds this
    # pass's Services. Served with the LoadBalancer addresses they are
    # for: with NodePorts on.
    if kind == "full" or keys.get("services") or keys.get("slices") or (
        keys.get("nodes")):
      self.health.update(
        healthcheck.desired(cluster, self.args.node_name,
                            self.engine.slice_index()
                            if kind == "incremental"
                            else svcs.slice_index(cluster))
        if getattr(self.rec.config, "nodeports", False) else {},
        healthy=True)
    took = time.monotonic() - t0
    self.stats.set("last_sync_seconds", took)
    if stats["compiled"] or stats["entries"] or stats["relabels"]:
      LOG.info("sync: %s, %d table entries written, %d endpoints "
               "relabelled, %d of %d Services planned, %.0f ms%s",
               "COMPILED" if stats["compiled"] else "no compile",
               stats["entries"], stats["relabels"], self.planner.planned,
               len(cluster.services), took * 1000,
               ", incremental" if kind == "incremental" else "")
    self._after(cluster, routes=(
      kind == "full" or bool(keys.get("nodes"))
      or self.monotonic() >= self.next_node_sync))
    self.last = (cluster, plan)
    return kind

  def _fallback(self, code, why):
    """A pass the engine gave way to a full one: counted, and said once
    while the reason stays the same."""
    self.stats.inc("full_passes", reason=code)
    if (code, why) != self.fallback_said:
      self.fallback_said = (code, why)
      LOG.info("incremental: a full pass: %s", why)

  def _incremental(self, cluster, changes, extra, extra6, fw):
    """The engine's plan for `changes`, or None for a full pass."""
    engine = self.engine
    if engine is None:
      self.stats.inc("full_passes", reason="off")
      return None
    if getattr(cluster, "fqdn_policies", None):
      # _full does not build the engine while any exists: every such
      # pass is full for them, not for an engine still to be built.
      engine.live = False
      self._fallback("fqdn", "FQDNPolicies are translated whole")
      return None
    if _by_name(fw):
      # The same for a FirewallPolicy's rules by name, whose tables hold
      # this node's pods' addresses (translate._firewall_partial).
      engine.live = False
      self._fallback("firewall", "FirewallPolicies with rules by name "
                     "are translated whole")
      return None
    if changes is None or not engine.live or (
        self.engine_seq is None or changes.seq != self.engine_seq + 1):
      engine.live = False
      self._fallback("not_built", "the engine is built at this pass")
      return None
    try:
      plan = engine.update(cluster, changes.keys, changes.touched, extra,
                           extra6, sizes=self._sizes(),
                           firewall=fw.in_force())
    except incremental.NeedFull as exc:
      self._fallback(exc.code, str(exc))
      return None
    except Exception:  # noqa: BLE001 - the full pass stands in
      LOG.exception("incremental: the engine failed; a full pass")
      self.stats.inc("full_passes", reason="error")
      return None
    self.engine_seq = changes.seq
    failed = getattr(self.rec, "resize_failed", None)
    if failed is not None and failed(plan):
      engine.live = False
      self._fallback("resize", "a Services table's resize was refused")
      return None
    self.fallback_said = None
    if self.verify_every and (
        self.incremental_passes % self.verify_every == 0):
      ref = translate.translate(
        cluster, incremental.Peek(self.allocator), self.rec.config, extra,
        numbers=self.numbers.copy(), extra_pod_ips6=extra6,
        planner=svcs.Planner(), sizes=self._sizes(),
        firewall=fw.in_force())
      if not self._compare(plan, ref, "a sampled incremental pass"):
        engine.live = False
        self.stats.inc("full_passes", reason="differs")
        return None
    return plan

  def _compare(self, plan, ref, what):
    """Whether the engine's `plan` is the full translation `ref`:
    counted, and said loudly when not."""
    diff = incremental.equal(plan, ref)
    self.stats.inc("incremental_checks",
                   result="differs" if diff else "equal")
    if diff:
      LOG.error("incremental: %s differs from a full translation in %s; "
                "full passes until the engine is built again",
                what, ", ".join(diff))
    return not diff

  def _full(self, cluster, changes, extra, extra6, fw, full_due):
    """translate.translate's plan; the engine brought to it and compared
    with it on the way, so that the next pass can be incremental."""
    engine = self.engine
    usable = engine is not None and changes is not None and not getattr(
      cluster, "fqdn_policies", None) and not _by_name(fw)
    inc_plan = None
    if usable and engine.live and self.engine_seq is not None and (
        changes.seq == self.engine_seq + 1):
      # Before the planner is reset: the engine plans Services with it.
      try:
        inc_plan = engine.update(cluster, changes.keys, changes.touched,
                                 extra, extra6, sizes=self._sizes(),
                                 firewall=fw.in_force())
      except Exception:  # noqa: BLE001 - built again below
        inc_plan = None
    if engine is not None:
      engine.live = False
    if full_due:
      # The safety net under planning only what changed: every Service
      # planned again from the cluster, and the tables diffed whole.
      self.planner.reset()
      self.next_full = self.monotonic() + getattr(self.args, "full_resync",
                                                  300.0)
    # The node's pods' cgroups, read once this pass if a FirewallPolicy
    # decides a hostNetwork pod's connections by name.
    lookup = cgroups.Lookup(getattr(self.args, "cgroup_root", cgroups.ROOT))
    plan = translate.translate(cluster, self.allocator, self.rec.config,
                               extra, numbers=self.numbers,
                               extra_pod_ips6=extra6, planner=self.planner,
                               sizes=self._sizes(), firewall=fw.in_force(),
                               host_cgroups=lookup)
    failed = getattr(self.rec, "resize_failed", None)
    if failed is not None and failed(plan):
      # fwl or fd refused the policy that resizes a Services table (the
      # log says why): plan at the sizes fd has, leaving out what does
      # not fit, rather than write what its maps cannot hold.
      plan = translate.translate(cluster, self.allocator, self.rec.config,
                                 extra, numbers=self.numbers,
                                 extra_pod_ips6=extra6,
                                 planner=self.planner,
                                 sizes=self._sizes(), resize=False,
                                 firewall=fw.in_force(),
                                 host_cgroups=lookup)
      usable = False
    if not usable or plan.dropped:
      return plan
    what = "the engine, kept from the last pass,"
    if inc_plan is None:
      what = "the engine, built from this pass's cluster,"
      try:
        inc_plan = engine.build(cluster, extra, extra6, sizes=self._sizes(),
                                firewall=fw.in_force())
      except incremental.NeedFull as exc:
        self._fallback(exc.code, str(exc))
        return plan
      except Exception:  # noqa: BLE001 - full passes until it builds
        LOG.exception("incremental: the engine cannot be built")
        return plan
    if self._compare(inc_plan, plan, what):
      engine.live = True
      self.engine_seq = changes.seq
      # fd's tables are this plan's once it is written: the engine's
      # next deltas are from here.
      plan.version = inc_plan.version
    else:
      engine.live = False
    return plan

  @contextlib.contextmanager
  def node_changes(self):
    """Around each change the pass makes to the node: yields whether to
    make it. Sticky: once the pre-stop hook has decided f is being
    removed and taken the configuration, the routes and the devices
    away, this loop must not put any of them back in the moments before
    its own SIGTERM. The hook holds the same lock while it writes its
    marker and removes them, so a pass that began before it cannot
    finish after it with a stale answer."""
    with uninstall.node_lock(self.args.run_dir):
      if not self.removing and uninstall.uninstalling(self.args.run_dir):
        LOG.warning("f is being removed: the CNI configuration, routes "
                    "and devices stay gone")
        self.removing = True
      yield not self.removing

  def sync_node_routes(self, cluster, me):
    """WireGuard's peers and the routes to the other nodes' pods."""
    if self._wireguard:
      self.sync_wireguard(cluster, me)
    if self.args.routes or self._wireguard:
      try:
        node.sync_routes(cluster.nodes, self.args.node_name,
                         tunnel=self.tunnel_route(me),
                         wireguard=self._wireguard)
        self.route_failed(4, None)
      except Exception as exc:  # noqa: BLE001 - logged, retried next pass
        self.route_failed(4, exc)
      if translate.dual_stack(cluster, self.rec.config):
        try:
          node.sync_routes(cluster.nodes, self.args.node_name, family=6,
                           tunnel=self.tunnel_route(me, 6),
                           wireguard=self._wireguard)
          self.route_failed(6, None)
        except Exception as exc:  # noqa: BLE001 - logged, retried next pass
          self.route_failed(6, exc)

  def write_cni_config(self, cluster, me):
    """The node's CNI configuration, once the node's network is f's
    (under `node_changes`, which says whether f is being removed)."""
    # With WireGuard, not before its device is up: the pods' MTU is the
    # device's, and a pod made at the uplink's would send what the device
    # cannot carry.
    wg_ready = not self._wireguard or (self.wg is not None
                                       and self.wg.mtu is not None)
    self.state.set("cni", cni_state(self.rec.ready, me, self.removing,
                                    wg_ready, self.args.cni_conf_dir))
    if (self.rec.ready and me and (me.pod_cidr or me.pod_cidr6)
        and self.args.cni_conf_dir and not self.removing and wg_ready):
      # IPv6 for this node's pods once the policy that polices it runs:
      # `plan` was translated for a dual-stack cluster, so the bundle
      # `fd` holds now has the IPv6 tables and checks. An IPv6-only
      # node has the IPv6 range alone.
      cidr6 = (me.pod_cidr6
               if translate.dual_stack(cluster, self.rec.config) else None)
      doc = node.conflist(me.pod_cidr or None, mtu=self.pod_mtu(me),
                          zone=self.args.zone, socket=self.args.fd_socket,
                          pod_cidr6=cidr6)
      if node.write_conflist(self.args.cni_conf_dir, doc):
        LOG.info("cni: wrote %s for podCIDR %s", os.path.join(
          self.args.cni_conf_dir, node.CONFLIST),
          " and ".join(c for c in (me.pod_cidr, cidr6) if c))
      # The node's network is f's from here: pods may come.
      if self.taints is not None:
        self.taints.update(me.taints)

  def _will_load(self, plan):
    """What this pass's sync is about to do for the FirewallPolicies
    (firewall.facts' `loading`): compile a text and have fd load it
    (True), write the running text's tables (WRITING), or neither (a
    text already refused: False)."""
    will = getattr(self.rec, "will_load", None)
    if will is None:
      return False
    if will(plan):
      return True
    loaded = getattr(self.rec, "loaded", None) or {}
    return (firewall.WRITING
            if loaded.get("text_hash") == plan.text_hash else False)

  def _carried(self, kind):
    """(bundle, {name: digest}) the running bundle carries of `kind`
    (reconcile.Reconciler.carried), (None, None) when not known."""
    carried = getattr(self.rec, "carried", None)
    if carried is None:
      return None, None
    try:
      return carried(kind)
    except TypeError:
      # A reconciler that knows the FirewallPolicies alone.
      return carried() if kind == "firewall" else (None, None)

  def _carried_now(self):
    """{kind: {name: digest}} the running bundle carries now."""
    return {k: dict(self._carried(k)[1] or {})
            for k in reconcile.VERSIONED}

  def note_firewall(self, fw, skipped, partial, loading=False,
                    refusal=None):
    """The `firewall` fact of /status: the pass's FirewallPolicies
    against what the bundle fd runs carries (firewall.facts);
    `refusal`, a table write fd refused."""
    version, have = self._carried("firewall")
    fact = firewall.facts(
      fw, skipped, partial, carried=have, loading=loading,
      failure=refusal or getattr(self.rec, "failure", None),
      bundle=version)
    self.state.set("firewall", self._with_waits("firewall", fact))

  def note_fqdn(self, cluster, plan, loading=False, refusal=None):
    """The `fqdn` fact of /status: the cluster's FQDNPolicies against
    what the bundle fd runs carries (fqdn.facts)."""
    version, have = self._carried("fqdn")
    fact = fqdn.facts(
      cluster, plan, carried=have, loading=loading,
      failure=refusal or getattr(self.rec, "failure", None),
      bundle=version)
    self.state.set("fqdn", self._with_waits("fqdn", fact))

  def _with_waits(self, kind, fact):
    """`fact` with `l7_waits`, {name: generation}, of the versions it
    says enforced that f-l7 is to hold at that table generation first
    (status.by_name_against_fd)."""
    digests = fact.get("digests") or {}
    waits = {name: gen for (k, name), (dg, gen) in self.l7_waits.items()
             if k == kind and digests.get(name) == dg}
    if waits:
      fact["l7_waits"] = waits
      if self.l7_epoch is not None:
        fact["l7_epoch"] = self.l7_epoch
    named = sorted(n for k, n in self.l7_named
                   if k == kind and n in digests)
    if named:
      fact["l7_names"] = named
    return fact

  def note_by_name(self, fw, cluster, had):
    """After a sync: the versions with rules by name it put in force
    (the running bundle carries them now, and did not before, `had`),
    each kept in `l7_waits` with the table generation fd sends f-l7
    with them, asked of fd now. f-l7 decides by the ruleset and the
    tables fd hands it, a moment after fd answers the load and the
    table writes; /status says those versions in force once f-l7 says
    it holds that generation. Not asked when f-l7 is not there to
    wait for (off, or not connected: the zones' fail mode decides
    every held connection).

    The generations are numbered in fd's epoch (`l7_epoch`, said with
    them): fd started again counts from 1 again, and every version
    still waited for waits again, at the generation that holds this
    pass's writes in the new numbering (status.l7_stale says them
    pending until then)."""
    now = self._carried_now()
    for key, (dg, _gen) in list(self.l7_waits.items()):
      if now.get(key[0], {}).get(key[1]) != dg:
        del self.l7_waits[key]
    named = set()
    for p in fw.in_force():
      if getattr(p, "by_name", list)():
        named.add(("firewall", p.name))
    for p in (getattr(cluster, "fqdn_policies", None) or {}).values():
      if fqdn.by_name(p):
        named.add(("fqdn", p.key))
    self.l7_named = named
    fws = getattr(cluster, "firewall_policies", None) or {}
    fqs = {p.key: p for p in
           (getattr(cluster, "fqdn_policies", None) or {}).values()}
    self.l7_uids = {
      (k, n): getattr((fws if k == "firewall" else fqs).get(n), "uid", "")
      or "" for k, n in named}
    fresh = {(k, n): now[k][n] for k, n in named
             if n in now.get(k, {}) and had.get(k, {}).get(n) != now[k][n]}
    call = getattr(self.fd, "call", None)
    if not (fresh or self.l7_waits) or call is None:
      return
    try:
      got = call("l7", timeout=3.0)
    except (fdctl.FdUnreachable, fdctl.FdProtocolError) as exc:
      LOG.debug("l7: cannot ask fd which table generation f-l7 gets: %s",
                exc)
      return
    epoch = (node_status.l7_facts(got) or {}).get("epoch")
    again = epoch is not None and self.l7_epoch not in (None, epoch)
    gen = node_status.l7_target(got)
    if gen is None:
      if again and self.l7_waits:
        # fd started again and f-l7 has not said anything to it yet:
        # the next pass, a full one, waits again, run once f-l7 has
        # (fd_started_again) or at the next --resync.
        self.pending = True
      return
    if again:
      LOG.info("l7: fd started again (its table generations from %s, "
               "%s before): %d version(s) with rules by name wait "
               "again, for generation %s", epoch, self.l7_epoch,
               len(self.l7_waits), gen)
      fresh.update({key: dg for key, (dg, _gen) in self.l7_waits.items()
                    if key in named})
      self.l7_waits = {}
    self.l7_epoch = epoch
    for key, dg in fresh.items():
      self.l7_waits[key] = (dg, gen)

  def fd_started_again(self):
    """Whether fd started again since the versions with rules by name
    were last waited for, and f-l7 has since said what it holds of
    what the new fd handed it (status.l7_target): fd asked at most
    every L7_WATCH seconds while any version waits. The loop then runs
    a full pass at once, which waits again in the new fd's numbering
    (note_by_name), rather than at the next --resync. While fd answers
    in another epoch /status says those versions pending; at rest the
    loop asks fd nothing between passes, so it may not have seen fd go
    at all, and a pass before f-l7 said anything to the new fd had
    nothing to wait for. False while nothing waits, or fd does not say
    its epoch or does not answer."""
    call = getattr(self.fd, "call", None)
    now = self.monotonic()
    if not self.l7_waits or call is None or self.l7_epoch is None or (
        now < self.next_l7_watch):
      return False
    self.next_l7_watch = now + L7_WATCH
    try:
      got = call("l7", timeout=1.0)
    except (fdctl.FdUnreachable, fdctl.FdProtocolError):
      return False
    epoch = (node_status.l7_facts(got) or {}).get("epoch")
    if epoch is None or epoch == self.l7_epoch:
      return False
    return node_status.l7_target(got) is not None

  def say_l7_refusals(self):
    """After a pass: each version with rules by name that f-l7 refused
    said once (l7refusal.Refusals), by what fd says of f-l7 now. fd is
    asked only while a policy in force has rules by name; never fails
    a pass."""
    facts = self.state.facts()
    if not any((facts.get(k) or {}).get("l7_waits")
               or (facts.get(k) or {}).get("l7_names")
               for k in node_status.VERSIONED):
      self.l7_refusals.observe({})
      return
    call = getattr(self.fd, "call", None)
    if call is None:
      return
    try:
      l7 = node_status.l7_facts(call("l7", timeout=3.0))
    except (fdctl.FdUnreachable, fdctl.FdProtocolError) as exc:
      LOG.debug("l7: cannot ask fd what f-l7 refused: %s", exc)
      return
    try:
      facts.update(node_status.against_fd(facts, {"l7": l7}))
      self.l7_refusals.observe(facts, self.l7_uids)
    except Exception as exc:  # noqa: BLE001 - saying so never fails a pass
      LOG.warning("l7: cannot say what f-l7 refused: %s", exc)

  def note_policy(self, cluster, in_force, reason, affected):
    """The pass's NetworkPolicy outcome, for /status."""
    self.state.set("policy", {
      "in_force": bool(in_force),
      "network_policies": len(cluster.policies),
      # What this pass saw of every policy: `kubectl f status --wait`.
      "digest": node_status.cluster_digest(cluster),
      "stale_reason": None if in_force else stale.REASONS.get(
        reason, reason or "unknown"),
      "not_in_force": [] if in_force else list(affected or ())})

  def _sizes(self):
    """The Services tables' sizes in the policy fd runs."""
    sizes = getattr(self.rec, "sizes", None)
    return sizes() if sizes is not None else {}

  def report_dropped(self, cluster, plan):
    """Say which Services the tables could not hold: in the log when
    the set changes, in f_agent_services_unprogrammed, and as a Warning
    Event on each (events.Recorder)."""
    dropped = tuple(getattr(plan, "dropped", ()))
    self.state.set("services", {"total": len(cluster.services),
                                "unprogrammed": list(dropped)})
    sizes = getattr(plan, "sizes", {})
    wanted = getattr(plan, "wanted", {})
    self.stats.set("services_unprogrammed", len(dropped))
    for name, size in sizes.items():
      self.stats.set("service_table_size", size, table=name)
      self.stats.set("service_table_wanted", wanted.get(name, 0),
                     table=name)
    full = sorted(n for n, size in sizes.items()
                  if wanted.get(n, 0) > size)
    why = ", ".join(f"{n} wants {wanted[n]} entries and holds {sizes[n]}"
                    for n in full)
    if dropped != self.dropped:
      if dropped:
        LOG.error("services: %d Services are not translated, the newest "
                  "first, for want of room (%s; services-max is %d): %s%s",
                  len(dropped), why,
                  getattr(self.rec.config, "services_max",
                          svcs.FRONTEND_CEILING),
                  ", ".join(dropped[:10]),
                  " ..." if len(dropped) > 10 else "")
      elif self.dropped:
        LOG.info("services: every Service is translated again")
      self.dropped = dropped
    if self.events is not None:
      keep = []
      items = []
      for key in dropped:
        svc = cluster.services.get(key)
        if svc is None:
          continue
        keep.append((svc.namespace, "Service", svc.name, "NotTranslated"))
        items.append((svc.namespace, "Service", svc.name, "NotTranslated",
                      f"f-agent on {self.args.node_name} does not "
                      f"translate this Service: its Services tables are "
                      f"full ({why}). Raise services-max in the "
                      f"f-cni-config ConfigMap, or remove Services."))
      self.events.forget(keep)
      posted = self.events.warn_all(items)
      if posted and posted >= getattr(self.events, "burst", posted + 1):
        # A burst's worth posted; the rest on the next pass.
        self.pending = True

  def check_ipv6(self, cluster, me):
    """Say what IPv6 the pods get, once per change; on a dual-stack
    node, make sure the node forwards IPv6."""
    has6 = any(n.pod_cidr6 for n in cluster.nodes.values())
    config = self.rec.config
    if not has6:
      state = "none"
    elif translate.ipv6_only(cluster):
      state = "tunnel6only" if self._tunnel else "only"
    elif not config.ipv6:
      state = "off"
    else:
      state = "dual"
    forwarding = None
    if (state in ("dual", "only", "tunnel6only") and me is not None
        and me.pod_cidr6):
      forwarding = self.ipv6_forwarding()
      if forwarding == "raised":
        LOG.warning("ipv6: raised net.ipv6.conf.all.forwarding to 1: the "
                    "node routes its pods' IPv6. Interfaces with "
                    "accept_ra=1 now ignore router advertisements")
    if (state, forwarding) == self.ipv6_said:
      return
    self.ipv6_said = (state, forwarding)
    if forwarding == "absent":
      LOG.error("ipv6: this node has no IPv6 (no %s), but its podCIDRs "
                "include %s: f-cni's ADD fails until it has",
                node.IPV6_FORWARDING, me.pod_cidr6)
    elif forwarding == "refused":
      LOG.error("ipv6: net.ipv6.conf.all.forwarding is 0 on this node and "
                "the agent cannot raise it (/proc/sys is read-only here): "
                "pods' IPv6 does not leave the node until it is set "
                "(sysctl -w net.ipv6.conf.all.forwarding=1; kubeadm "
                "requires it of a dual-stack node)")
    if state == "tunnel6only":
      LOG.error("ipv6: the cluster is IPv6-only, and routing: tunnel needs "
                "each node's IPv4 address (the tunnel's underlay is IPv4): "
                "pods reach no pod on another node. Use routing: native "
                "(%s)", docs.url("kubernetes.md", "routing-between-nodes"))
    elif state == "only":
      LOG.info("ipv6: IPv6-only; pods get an IPv6 address only (podCIDR "
               "%s), policed, load-balanced and masqueraded",
               me.pod_cidr6 if me is not None else "unknown")
    elif state == "off":
      LOG.warning("ipv6: the cluster is dual-stack, but IPv6 is turned "
                  "off (ipv6: \"0\"): pods get IPv4 addresses only")
    elif state == "dual":
      LOG.info("ipv6: dual-stack; pods get an IPv6 address too (podCIDR "
               "%s), policed, load-balanced and masqueraded as IPv4 "
               "is (masquerade6 follows masquerade unless set)%s",
               me.pod_cidr6 if me is not None else "unknown",
               "; through the tunnel over IPv4" if self._tunnel else "")

  def route_failed(self, family, exc):
    """Log a failure to route the other nodes' podCIDRs once per
    distinct error, not every pass (retried every pass all the same),
    and when it clears."""
    said = self.route_errors.get(family)
    text = None if exc is None else node.describe_error(exc)
    if text == said:
      return
    self.route_errors[family] = text
    which = "routes" if family == 4 else "routes (IPv6)"
    if text is None:
      LOG.info("%s: in place again", which)
      return
    LOG.warning("%s: %s", which, text)
    if "invalid gateway" in text or "unreachable" in text.lower():
      LOG.warning("%s: the other nodes' addresses are not on this node's "
                  "link (a /32 uplink, as on Google Cloud), so they cannot "
                  "be next hops. Where the network routes the pod CIDRs "
                  "to their nodes (GKE VPC-native), set routes: \"0\" in "
                  "f-cni-config; elsewhere use routing: tunnel "
                  "(%s)", which,
                  docs.url("kubernetes.md", "routing-between-nodes"))

  @property
  def _tunnel(self):
    """Whether this node's pods reach the others through the tunnel."""
    return bool(getattr(self.rec.config, "tunnel", False))

  @property
  def _wireguard(self):
    """Whether this node's pods reach the others through WireGuard."""
    return bool(getattr(self.rec.config, "wireguard", False))

  def pod_mtu(self, me=None):
    """The pods' MTU: `--mtu` when given; with a tunnel, the device's
    (the uplink's less VXLAN's 50 bytes); natively, the uplink's (the
    interface holding `me`'s InternalIP: 1460 on Google Cloud, 1500 on
    most networks); 1500 when no interface holds it."""
    if self.args.mtu:
      return self.args.mtu
    if self._wireguard:
      return (self.wg.mtu if self.wg is not None else None) or DEFAULT_MTU
    if self._tunnel:
      return self.tunnel_mtu or DEFAULT_MTU
    if self.native_mtu is None and me is not None:
      self.native_mtu = self.uplink_mtu(me)
    return self.native_mtu or DEFAULT_MTU

  def uplink_mtu(self, me):
    """The MTU of the interface holding `me`'s InternalIP, or None."""
    try:
      ifname, _addr = node.uplink_and_address_of(_addresses(me))
    except Exception as exc:  # noqa: BLE001 - 1500 stands, retried
      LOG.warning("mtu: cannot find the uplink: %s", exc)
      return None
    mtu = node.link_mtu(ifname) if ifname else None
    if mtu:
      LOG.info("mtu: pods get %d, the MTU of %s (the uplink)", mtu, ifname)
    return mtu

  def tunnel_route(self, me, family=4):
    """The route into the tunnel for `family`, {"dev", "src"} with this
    node's InternalIP of that family as the source, or None (native).
    With WireGuard, into its device; the source is the node's address
    of the family where it has one (every peer allows it), none where
    it has not (an IPv6-only node's IPv4 routes, which no pod uses)."""
    if self._wireguard:
      if self.wg is None or self.wg.mtu is None or me is None:
        raise RuntimeError("the WireGuard device is not up yet")
      srcs = me.internal_ips if family == 4 else me.internal_ips6
      return {"dev": self.wg.name, "src": srcs[0] if srcs else None}
    if not self._tunnel:
      return None
    if not self.rec.tunnel_dev or me is None:
      raise RuntimeError("the tunnel device is not up yet")
    srcs = me.internal_ips if family == 4 else me.internal_ips6
    if not srcs:
      raise RuntimeError(f"this node has no IPv{family} InternalIP to send "
                         "into the tunnel from")
    return {"dev": self.rec.tunnel_dev, "src": srcs[0]}

  def ensure_tunnel(self, me):
    """The node's VXLAN device, made once, sized to the uplink."""
    if self.rec.tunnel_dev and node.link_exists(self.rec.tunnel_dev):
      return
    try:
      ifname, _addr = node.uplink_and_address_of(me.internal_ips)
    except Exception as exc:  # noqa: BLE001 - logged, retried next pass
      LOG.warning("tunnel: cannot find the uplink: %s", exc)
      return
    under = node.link_mtu(ifname) if ifname else None
    if under is None:
      LOG.warning("tunnel: no interface holds %s; the device waits",
                  ", ".join(me.internal_ips))
      return
    self.tunnel_mtu = under - node.VXLAN_OVERHEAD
    try:
      node.ensure_tunnel(self.tunnel_mtu)
    except Exception as exc:  # noqa: BLE001 - logged, retried next pass
      LOG.warning("tunnel: cannot make %s: %s", node.TUNNEL_DEVICE, exc)
      return
    self.rec.tunnel_dev = node.TUNNEL_DEVICE
    LOG.info("tunnel: %s up, mtu %d (uplink %s, %d)", node.TUNNEL_DEVICE,
             self.tunnel_mtu, ifname, under)

  def loosen_rp_filter(self, me):
    """With the tunnel up, reverse-path filtering loose (2) where it is
    strict on the uplinks and the device (node.py, "Reverse-path
    filtering"), every pass: a node whose sysctls are applied again
    (systemd-sysctl at a package upgrade) is loosened again, and says
    so. Each change is logged with its old and new value and written
    down for the uninstall to put back; the device's and uplinks'
    values are the `rp_filter` fact of /status."""
    if not self.rec.tunnel_dev or me is None:
      return
    try:
      devs = node.ipv4_links_of(me.internal_ips) + [self.rec.tunnel_dev]
    except Exception as exc:  # noqa: BLE001 - logged, retried next pass
      LOG.warning("rp_filter: cannot find the uplinks: %s", exc)
      return
    got = node.loosen_rp_filter(devs, self.sysctl)
    for dev, old, new in got["changed"]:
      LOG.warning("rp_filter: net.ipv4.conf.%s.rp_filter %d -> %d (loose): "
                  "through the tunnel, the node's connections to other "
                  "nodes' pods are answered by the underlay, which strict "
                  "filtering drops (%s)", dev, old, new,
                  docs.url("kubernetes.md", "reverse-path-filtering"))
    if got["changed"]:
      try:
        node.remember_rp_filter(self.args.run_dir, got["changed"])
      except OSError as exc:
        LOG.warning("rp_filter: cannot write down what it was: %s", exc)
    refused = tuple(sorted(got["refused"].items()))
    if refused != self.rp_said:
      self.rp_said = refused
      for dev, why in refused:
        LOG.error("rp_filter: net.ipv4.conf.%s.rp_filter is strict and the "
                  "agent cannot loosen it (%s): the node's connections to "
                  "other nodes' pods through the tunnel go unanswered. Set "
                  "it to 2 (%s)", dev, why,
                  docs.url("kubernetes.md", "reverse-path-filtering"))
    self.state.set("rp_filter", {
      "all": got["all"], "devices": got["devices"],
      "refused": sorted(got["refused"])})

  def ensure_wireguard(self, me):
    """With encryption, the node's WireGuard device, made once and sized
    to the uplink, and its key and endpoint on the node's Node object;
    the VXLAN device of an earlier `routing: tunnel` removed. Without,
    the device and annotations an earlier run left removed, once."""
    if not self._wireguard:
      if self.wg_cleared:
        return
      if self.wg is not None:
        try:
          self.wg.remove()
        except Exception as exc:  # noqa: BLE001 - logged, retried next pass
          LOG.warning("wireguard: cannot remove %s: %s", self.wg.name, exc)
          return
      if self.wg_publisher is not None and not self.wg_publisher.update(
          _published(me), None) and (
             me.wg_key or me.wg_endpoint or me.wg_handoff):
        return
      self.wg_cleared = True
      return
    if self.wg is None:
      return
    if not self.wg_cleared and node.link_exists(node.TUNNEL_DEVICE):
      try:
        node.remove_tunnel()
        LOG.info("wireguard: removed %s, which carried pods' traffic "
                 "before", node.TUNNEL_DEVICE)
      except Exception as exc:  # noqa: BLE001 - logged, retried next pass
        LOG.warning("wireguard: cannot remove %s: %s", node.TUNNEL_DEVICE,
                    exc)
    self.wg_cleared = True
    endpoint = wireguard.endpoint_address(me)
    if endpoint is None:
      LOG.warning("wireguard: node %s has no InternalIP to be reached at; "
                  "the device waits", me.name)
      return
    if self.wg.mtu is None:
      try:
        ifname, _addr = node.uplink_and_address_of(_addresses(me))
      except Exception as exc:  # noqa: BLE001 - logged, retried next pass
        LOG.warning("wireguard: cannot find the uplink: %s", exc)
        return
      under = node.link_mtu(ifname) if ifname else None
      if under is None:
        LOG.warning("wireguard: no interface holds %s; the device waits",
                    endpoint)
        return
      mtu = under - wireguard.overhead(endpoint)
      try:
        self.wg.ensure(mtu)
      except Exception as exc:  # noqa: BLE001 - logged, retried next pass
        LOG.warning("wireguard: cannot make %s: %s", self.wg.name,
                    node.describe_error(exc))
        return
      LOG.info("wireguard: %s up, mtu %d (uplink %s, %d, less %d for an "
               "IPv%d endpoint)", self.wg.name, mtu, ifname, under,
               wireguard.overhead(endpoint),
               6 if ":" in endpoint else 4)
      self.check_rp_filter()
    elif not self.wg.exists(self.wg.name):
      # Deleted under the agent: made again, peers and all.
      try:
        self.wg.ensure(self.wg.mtu)
      except Exception as exc:  # noqa: BLE001 - logged, retried next pass
        LOG.warning("wireguard: cannot make %s: %s", self.wg.name,
                    node.describe_error(exc))
        return
    # The device the policy's WireGuard zone is attached to, now that it
    # is up (reconcile.py).
    self.rec.wg_dev = self.wg.name
    if self.wg_publisher is not None:
      # The handoff's annotation once fd holds the device in the handoff
      # zone (as the last pass found it): from then on the other nodes
      # send this node's NodePort replies through their devices.
      self.wg_publisher.update(
        _published(me),
        wireguard.annotations(self.wg.public, wireguard.format_endpoint(
          endpoint, self.wg.port),
          handoff=getattr(self.rec, "handoff_ready", False)))

  def check_rp_filter(self, read=wireguard.effective_rp_filter):
    """Say, once, when the device filters sources by route: a NodePort
    flow another node sends on through it is then dropped here."""
    try:
      value = read(device=self.wg.name)
    except OSError:
      return
    if value:
      LOG.error("wireguard: %s has rp_filter %d: a NodePort or "
                "LoadBalancer flow another node sends on to a pod here is "
                "dropped. The DaemonSet's wireguard init container turns "
                "it off (f-agent --prepare-wireguard); a device made since "
                "has the node's default again: restart this pod. The "
                "chart and kubectl f install render that container only "
                "with encryption: wireguard, so turn encryption on "
                "through them, not by editing f-cni-config",
                self.wg.name, value)

  def sync_wireguard(self, cluster, me):
    """The device's peers: every other node that publishes a key; and
    the table and rules that send this node's pods' packets for the
    other nodes' own addresses into it. Logged, retried next pass."""
    others = sorted(n for n in cluster.nodes if n != self.args.node_name)
    if self.wg is None or self.wg.mtu is None or me is None:
      self.state.set("wireguard", {"up": False, "peers": [],
                                   "expected": others, "problems": []})
      return
    peers, problems = wireguard.desired_peers(
      cluster.nodes, self.args.node_name, self.wg.public)
    self.wg.say(problems)
    self.stats.set("wireguard_peers", len(peers))
    self.state.set("wireguard", {"up": True,
                                 "peers": [p.name for p in peers],
                                 "expected": others, "problems": problems,
                                 "port": self.wg.port})
    try:
      self.wg.sync_peers(peers)
    except Exception as exc:  # noqa: BLE001 - logged, retried next pass
      LOG.warning("wireguard: peers: %s", node.describe_error(exc))
      self.wg.applied = None
    families = (4, 6) if translate.dual_stack(cluster, self.rec.config) else (
      4,)
    for family in families:
      cidr = me.pod_cidr6 if family == 6 else me.pod_cidr
      try:
        changes = wireguard.sync_table(cluster.nodes, self.args.node_name,
                                       family, self.wg.name, self.wg.run)
        changes += wireguard.sync_table(
          cluster.nodes, self.args.node_name, family, self.wg.name,
          self.wg.run, table=wireguard.HANDOFF_TABLE)
        changes += wireguard.sync_rules(cidr, family, self.wg.run)
      except Exception as exc:  # noqa: BLE001 - logged, retried next pass
        LOG.warning("wireguard: routes to other nodes (IPv%d): %s", family,
                    node.describe_error(exc))
        continue
      for c in changes:
        LOG.info("wireguard: %s", c)

  def find_uplink(self, me):
    """The interface holding this node's InternalIP, its address and its
    MAC: the uplink zone's endpoint (NodePorts, masquerade)."""
    try:
      ifname, addr = node.uplink_and_address_of(_addresses(me))
    except Exception as exc:  # noqa: BLE001 - logged, retried next pass
      LOG.warning("uplink: cannot find it: %s", exc)
      return
    if ifname is None:
      LOG.warning("uplink: no interface holds %s", ", ".join(
        _addresses(me)))
      return
    self.rec.uplink = ifname
    self.rec.uplink_addr = addr
    self.rec.uplink_mac = node.mac_of(ifname)
    LOG.info("uplink: %s, address %s", ifname,
             addr or ", ".join(me.internal_ips6))
    ports = node.ephemeral_ports()
    if ports and ports[1] >= node.MASQ_PORT_FIRST:
      LOG.warning("uplink: this node's ephemeral ports (%d-%d) reach into "
                  "the masquerade's (%d-65535); a node socket and a "
                  "masqueraded flow to the same server can collide. Set "
                  "net.ipv4.ip_local_port_range below %d", ports[0],
                  ports[1], node.MASQ_PORT_FIRST, node.MASQ_PORT_FIRST)

  def mark_ready(self):
    """After the first successful pass: the readiness probe's file. A
    pod whose agent has not brought fd to the cluster is not Ready, so
    a rolling update waits for it and `kubectl f install` waits for
    it; once written it stays (the liveness of the loop is /status's,
    not the probe's)."""
    path = getattr(self.args, "ready_file", "")
    if not path or self._ready_written:
      return
    if not getattr(self.rec, "ready", True):
      # The pass ran, but fd does not run the cluster's policy yet.
      return
    try:
      with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"{os.getpid()}\n")
      self._ready_written = True
      LOG.info("ready: the first pass brought fd to the cluster")
    except OSError as exc:
      LOG.warning("ready: cannot write %s: %s", path, exc)

  def fd_down(self, since):
    """fd has not answered since monotonic `since`: past taint.FD_GRACE,
    keep new pods off the node (taint.py); the first full pass after fd
    answers again takes it off."""
    if self.taints is None or self._fd_held:
      return
    if self.monotonic() - since >= taint.FD_GRACE:
      self._fd_held = True
      self.taints.hold(f"fd has not answered for "
                       f"{self.monotonic() - since:.0f} s")

  def run(self):
    """Until stopped."""
    last_sig = None
    next_resync = 0.0
    fd_since = None
    while not self.stop.is_set():
      self.store.changed.wait(timeout=self.args.tick)
      sig = reconcile.records_signature(self.args.record_dir)
      now = self.monotonic()
      due = (self.store.changed.is_set() or sig != last_sig
             or now >= next_resync)
      if not due and self.fd_started_again():
        # A full pass now, which waits again for what f-l7 holds.
        LOG.info("l7: fd started again and f-l7 said what it holds of "
                 "it: a full pass now")
        self.settled, self.pending, due = None, True, True
      if not due:
        continue
      # Debounce a burst of events into one pass.
      time.sleep(self.args.debounce)
      self.store.changed.clear()
      try:
        kind = self.step((self.store.generation, sig))
        LOG.debug("pass: %s, store generation %s", kind,
                  self.store.generation)
        self.say_l7_refusals()
        fd_since, self._fd_held = None, False
        self.stats.sync_ok()
        self.mark_ready()
        if self.proxy_health is not None:
          self.proxy_health.ok()
        last_sig = sig
        next_resync = now + self.args.resync
      except fdctl.FdUnreachable as exc:
        self.settled = None
        self.stats.inc("syncs", result="failed")
        LOG.warning("fd is not answering (%s); retrying", exc)
        fd_since = self.monotonic() if fd_since is None else fd_since
        self.fd_down(fd_since)
        # A load balancer asking now is told this node is not healthy.
        self.health.update(self.health.checks(), healthy=False)
        self.stop.wait(1.0)
      except Exception:  # noqa: BLE001 - one bad pass must not end the loop
        self.settled = None
        self.stats.inc("syncs", result="failed")
        LOG.exception("sync failed; retrying")
        self.stop.wait(2.0)

def cni_state(ready, me, removing, wg_ready, conf_dir):
  """Whether this pass leaves the node's CNI configuration written, and
  if not, why: the /status `cni` fact."""
  reason = None
  if removing:
    reason = "f is being removed"
  elif not conf_dir:
    reason = "no CNI configuration directory (--cni-conf-dir)"
  elif not ready:
    reason = "fd does not run the cluster's policy yet"
  elif me is None:
    reason = "the node is not in the API's list yet"
  elif not (me.pod_cidr or me.pod_cidr6):
    reason = "the node has no podCIDR"
  elif not wg_ready:
    reason = "the WireGuard device is not up"
  return {"configured": reason is None, "reason": reason}

def _addresses(me):
  """Node `me`'s InternalIPs, IPv4 first."""
  return tuple(me.internal_ips) + tuple(me.internal_ips6)

def _published(me):
  """The WireGuard annotations node `me` carries, as the informer saw
  them."""
  return {wireguard.KEY_ANNOTATION: me.wg_key,
          wireguard.ENDPOINT_ANNOTATION: me.wg_endpoint,
          wireguard.HANDOFF_ANNOTATION: getattr(me, "wg_handoff", "")}

def _wait_for_fd(fd, args, stop=None):
  """Until fd answers: True, or False when stopped first."""
  stop = stop or threading.Event()
  while not stop.is_set():
    try:
      fd.status()
      return True
    except fdctl.FdUnreachable as exc:
      LOG.info("waiting for fd on %s: %s", args.fd_socket, exc)
      stop.wait(2.0)
  return False

def build_parser(environ=None):
  """The command line; its defaults from `environ` (os.environ), as the
  DaemonSet hands f-cni-config's keys."""
  p = argparse.ArgumentParser(
    prog="f-agent", description="f's Kubernetes node agent")
  env = (os.environ if environ is None else environ).get
  p.add_argument("--node-name", default=env("NODE_NAME", ""),
                 help="this node's name (the downward API's spec.nodeName)")
  p.add_argument("--fd-socket", default="/run/f/control.sock")
  p.add_argument("--fwl", default="/usr/bin/fwl")
  p.add_argument("--zone", default="pods")
  p.add_argument("--mtu", type=int, default=int(env("F_MTU", "0") or 0),
                 help="the pods' MTU (default: the uplink's, or with a "
                      "tunnel the uplink's less 50)")
  p.add_argument("--routing", choices=translate.ROUTING_MODES,
                 default=env("F_ROUTING", "") or "native",
                 help="how pods reach other nodes' pods: native (one L2, "
                      "routes via each node) or tunnel (VXLAN, carrying "
                      "the sender's identity)")
  p.add_argument("--encryption", choices=translate.ENCRYPTION_MODES,
                 default=env("F_ENCRYPTION", "") or "none",
                 help="wireguard: pods' traffic between nodes goes through "
                      "each node's WireGuard device, whatever --routing "
                      "says (docs/kubernetes.md, Encryption between "
                      "nodes); none (the default): in the clear")
  p.add_argument("--wireguard-port", type=int,
                 default=int(env("F_WIREGUARD_PORT", "") or
                             wireguard.DEFAULT_PORT),
                 help="the UDP port of every node's WireGuard device")
  p.add_argument("--wireguard-key", default=wireguard.DEFAULT_KEY_FILE,
                 help="this node's WireGuard private key, made there if "
                      "missing (delete it and restart to rotate)")
  p.add_argument("--prepare-wireguard", action="store_true",
                 help="with --encryption wireguard: make the WireGuard "
                      "device and turn reverse-path filtering off on it "
                      "alone, then exit (the DaemonSet's privileged init "
                      "container; nothing without encryption)")
  p.add_argument("--identities", choices=("cluster", "node"),
                 default=env("F_IDENTITIES", "") or "cluster",
                 help="number pod identities in the cluster's ConfigMap "
                      "(the default; required by --routing tunnel) or "
                      "per node")
  p.add_argument("--state-dir", default="/var/lib/f/agent")
  p.add_argument("--config-dir",
                 default=env("F_CONFIG_DIR", "") or "/etc/f-cni-config",
                 help="f-cni-config, mounted: its keys are listed to warn "
                 "of one this agent does not know")
  p.add_argument("--table-dir", default="/var/lib/f/tables")
  p.add_argument("--compiled-dir", default="/var/lib/f/compiled")
  p.add_argument("--record-dir", default="/run/f/cni")
  p.add_argument("--cgroup-root", default=cgroups.ROOT,
                 help="the node's root cgroup (cgroup v2), where the agent "
                 "finds each hostNetwork pod's cgroup for a FirewallPolicy "
                 "that selects one (cgroups.py)")
  p.add_argument("--cni-conf-dir", default="/etc/cni/net.d")
  p.add_argument("--cni-bin-dir", default="/opt/cni/bin",
                 help="where the plugin is installed (removed by "
                      "--pre-stop on uninstall)")
  p.add_argument("--run-dir", default="/run/f",
                 help="fd's run directory, shared with fd")
  p.add_argument("--ready-file", default=READY_FILE,
                 help="written once the first pass has brought fd to the "
                 "cluster, removed at start: the container's readiness "
                 "probe; \"\" for none")
  p.add_argument("--daemonset", default=env("F_DAEMONSET", "f"),
                 help="the DaemonSet this agent runs in")
  p.add_argument("--namespace", default=env("POD_NAMESPACE", ""),
                 help="its namespace (default: the service account's)")
  p.add_argument("--pre-stop", action="store_true",
                 help="the pod is stopping: if its DaemonSet is being "
                      "deleted, remove the CNI configuration and plugin "
                      "and tell fd to detach; then exit (the DaemonSet's "
                      "preStop hook)")
  p.add_argument("--deliver", action="store_true",
                 default=env("F_DELIVER", "") == "1",
                 help="deliver pod -> pod in the datapath (IV-A3)")
  p.add_argument("--nodeports", action="store_true",
                 default=env("F_NODEPORTS", "") == "1",
                 help="serve NodePorts on this node's uplink "
                      "(docs/kubernetes.md)")
  p.add_argument("--nodeport-mode", choices=translate.NODEPORT_MODES,
                 default=env("F_NODEPORT_MODE", "") or "snat",
                 help="how a NodePort flow sent on to a backend on another "
                      "node is answered: through this node (snat, the "
                      "default) or by the backend's node straight to the "
                      "client (dsr; native routing without encryption, "
                      "docs/kubernetes.md)")
  p.add_argument("--nodeport-acceleration",
                 choices=translate.NODEPORT_ACCELERATIONS,
                 default=env("F_NODEPORT_ACCELERATION", "") or "off",
                 help="send NodePort flows for other nodes' backends, and "
                      "their replies, on at the uplink's XDP hook (xdp; "
                      "driver-mode XDP, else the tc programs) or not "
                      "(off, the default; docs/kubernetes.md)")
  p.add_argument("--no-masquerade", dest="masquerade", action="store_false",
                 default=env("F_MASQUERADE", "1") != "0",
                 help="do not masquerade pods' traffic out of the cluster "
                      "(a network that routes the pod CIDRs)")
  p.add_argument("--masquerade6", choices=("", "0", "1"),
                 default=env("F_MASQUERADE6", ""),
                 help="masquerade pods' IPv6 out of the cluster on a "
                      "dual-stack cluster: 1, 0 (a network that routes "
                      "the IPv6 pod CIDRs), or unset to follow "
                      "--no-masquerade")
  p.add_argument("--cluster-cidrs", default=env("F_CLUSTER_CIDRS", ""),
                 help="comma-separated ranges inside the cluster beyond "
                      "the nodes' podCIDRs and addresses, never "
                      "masqueraded (the service CIDR, a routed network)")
  p.add_argument("--no-routes", dest="routes", action="store_false",
                 default=env("F_ROUTES", "1") != "0",
                 help="do not route other nodes' podCIDRs: the network "
                      "between the nodes routes them (GKE VPC-native's "
                      "alias IP ranges; docs/gke.md)")
  p.add_argument("--no-ipv6", dest="ipv6", action="store_false",
                 default=env("F_IPV6", "1") != "0",
                 help="give pods IPv4 only, even on a dual-stack cluster "
                      "(where some node has an IPv6 podCIDR, pods get an "
                      "IPv6 address too)")
  p.add_argument("--no-socket-lb", dest="socket_lb", action="store_false",
                 default=env("F_SOCKET_LB", "1") != "0",
                 help="do not translate ClusterIPs for the node's own "
                      "sockets (cgroup connect4/sendmsg4); kube-proxy "
                      "then has to, or api-host must be the API server")
  p.add_argument("--api-host", default=env("F_API_HOST"),
                 help="the API server's address, or its name (resolved by "
                      "the node's resolver). With socket-level "
                      "Services, how a new node first reaches it: written "
                      "as the kubernetes Service's backend until the API "
                      "names its own, and tried when the ClusterIP does "
                      "not answer. Without, the agent's only address")
  p.add_argument("--api-port", default=env("F_API_PORT"))
  p.add_argument("--metrics-port", type=int,
                 default=int(env("F_METRICS_PORT", "") or
                             metrics.DEFAULT_PORT),
                 help="serve Prometheus metrics on this port of the node "
                 "(0: off; docs/observability.md)")
  p.add_argument("--metrics-address", default=env("F_METRICS_ADDRESS", ""),
                 help="the address to serve metrics on: an IPv4 or IPv6 "
                 "address, \"node\" for the node's own (--host-ip), or "
                 "unset for every address of the node")
  p.add_argument("--host-ip", default=env("F_HOST_IP", ""),
                 help="the node's address, as the API reports it "
                 "(the downward API's status.hostIP); what "
                 "--metrics-address node binds")
  p.add_argument("--drop-events", type=drop_events.parse_rate,
                 default=env("F_DROP_EVENTS", ""),
                 help="record the policy's drops for `f-agent drops`: on "
                 "(100 a second), off (the default), or a rate a second")
  p.add_argument("--flow-records", type=flow_records.parse_rate,
                 default=env("F_FLOW_RECORDS", ""),
                 help="record the connections pods open, for `f-agent "
                 "flows`, f_flows_total and --flow-otlp-endpoint: on "
                 "(100 a second), off (the default), or a rate a second")
  p.add_argument("--flow-sample", type=flow_records.parse_sample,
                 default=env("F_FLOW_SAMPLE", ""),
                 help="with --flow-records, record one connection in N, "
                 "by a hash of its addresses and ports (default 1: all)")
  p.add_argument("--flow-otlp-endpoint",
                 default=env("F_FLOW_OTLP_ENDPOINT", ""),
                 help="send the recorded flows to this OTLP/HTTP "
                 "collector as log records (JSON), e.g. "
                 "http://otel-collector.monitoring:4318")
  p.add_argument("--ready-taint",
                 default=env("F_READY_TAINT", taint.DEFAULT_KEY),
                 help="remove the taint of this key from the node once its "
                 "network is f's (a node pool's nodes carry it so that "
                 "pods wait for f; docs/gke.md); \"\" never touches the "
                 "node's taints")
  p.add_argument("--proxy-healthz-port", type=int,
                 default=int(env("F_PROXY_HEALTHZ", "") or 0),
                 help="answer kube-proxy's /healthz on this port (10256) "
                 "in a cluster without kube-proxy, for a cloud load "
                 "balancer that asks it (GKE; docs/gke.md); 0: off")
  p.add_argument("--pod-cidr-pool", default=env("F_POD_CIDR_POOL", ""),
                 help="give a node without a podCIDR one from this IPv4 "
                 "range (a cluster whose controller manager allocates "
                 "none, as EKS's; docs/eks.md)")
  p.add_argument("--pod-cidr-size", type=int,
                 default=int(env("F_POD_CIDR_SIZE", "") or
                             podcidr.DEFAULT_SIZE),
                 help="the prefix length of each node's block of "
                 "--pod-cidr-pool")
  p.add_argument("--dns-service",
                 default=env("F_DNS_SERVICE", "") or fqdn.DEFAULT_DNS_SERVICE,
                 help="the Service (namespace/name) whose backends answer "
                 "the pods' DNS: what an FQDNPolicy's names are learned "
                 "from, and what its pods may always ask "
                 "(docs/kubernetes.md, Egress to DNS names)")
  p.add_argument("--dns-upstream", default=env("F_DNS_UPSTREAM", ""),
                 help="comma-separated addresses or prefixes of further "
                 "resolvers whose answers FQDNPolicies learn from (the "
                 "nodes' own, for pods with dnsPolicy: Default)")
  p.add_argument("--fqdn-ttl-min", type=int,
                 default=int(env("F_FQDN_TTL_MIN", "") or 60),
                 help="the least seconds a DNS answer allows its address "
                 "for an FQDNPolicy, whatever its TTL")
  p.add_argument("--fqdn-ttl-max", type=int,
                 default=int(env("F_FQDN_TTL_MAX", "") or 86400),
                 help="the most seconds a DNS answer allows its address")
  p.add_argument("--tick", type=float, default=0.2)
  p.add_argument("--debounce", type=float, default=0.05)
  p.add_argument("--identity-refresh", type=float, default=10.0,
                 help="seconds between reads of the cluster's identity "
                      "numbering (kube-system/f-identities) until its "
                      "watch has listed it; watched, it is not read")
  p.add_argument("--full-resync", type=float, default=300.0,
                 help="seconds between full passes when nothing changes "
                      "(translating the cluster and planning every "
                      "Service again)")
  p.add_argument("--no-incremental", dest="incremental",
                 action="store_false",
                 default=env("F_INCREMENTAL", "1") != "0",
                 help="translate the whole cluster at every change "
                 "rather than only what changed (incremental.py)")
  p.add_argument("--verify-incremental", type=int,
                 default=int(env("F_VERIFY_INCREMENTAL", "0") or 0),
                 help="compare the incremental translation with a full "
                 "one on one incremental pass in N (0: only at the "
                 "periodic full passes); a difference is counted in "
                 "f_agent_incremental_checks_total and logged, and the "
                 "pass made full")
  p.add_argument("--services-max", type=int,
                 default=int(env("F_SERVICES_MAX", "") or
                             svcs.FRONTEND_CEILING),
                 help="the most Service frontends of one family: the "
                      "frontend tables grow with the cluster up to this "
                      "(docs/kubernetes.md, Services)")
  p.add_argument("--resync", type=float, default=5.0,
                 help="seconds between passes with nothing new: a check "
                      "of fd's endpoints (re-attaching what an fd restart "
                      "dropped), the node's devices, routes and CNI "
                      "configuration, which translates nothing")
  p.add_argument("--bootstrap", action="store_true",
                 help="make a policy current if no policy of the agent's "
                      "fd can start is, then exit: fd needs a bundle to "
                      "start (the DaemonSet's init container). The empty "
                      "cluster's on a new node; where one is replaced, "
                      "the cluster's as the agent translates it, listed "
                      "from the API, or the empty one if the API does "
                      "not answer in --bootstrap-timeout")
  p.add_argument("--bootstrap-timeout", type=float, default=10.0,
                 help="with --bootstrap, the seconds the API has to list "
                      "the cluster before the empty policy is staged")
  p.add_argument("--log-level", choices=configspec.LOG_LEVELS,
                 default=env("F_LOG_LEVEL", "") or "info",
                 help="how much the agent logs (f-cni-config log-level, "
                 "which sets fd's too): debug says each pass's work; "
                 "trace is debug here")
  p.add_argument("-v", "--verbose", action="store_true",
                 help="--log-level debug")
  return p

# configspec.LOG_LEVELS as Python's.
PY_LEVELS = {"trace": logging.DEBUG, "debug": logging.DEBUG,
             "info": logging.INFO, "warn": logging.WARNING,
             "error": logging.ERROR}

def log_level(args):
  """The logging level `args` ask for: -v is debug."""
  return logging.DEBUG if args.verbose else PY_LEVELS[args.log_level]

def refuse_config(problems, log=LOG):
  """Say each of f-cni-config's `problems` (configspec.check_env)."""
  for p in problems:
    log.error("f-cni-config %s. Fix it in the ConfigMap kube-system/"
              "f-cni-config (with Helm: the value config.%s); f-agent "
              "does not start until then: %s", p,
              p.split(":")[0].split()[0],
              docs.url("kubernetes.md", "settings-f-cni-config"))

def without_refused(problems, environ):
  """`environ` without the variables of the keys `problems` name: what
  the agent's hooks (--pre-stop), never refused, run with."""
  bad = {configspec.env_name(k) for k in configspec.KEYS
         if any(p.startswith((k + ":", k + " ")) for p in problems)}
  return {k: v for k, v in environ.items() if k not in bad}

def hold_node(args, why, client_for=None):
  """Put the not-ready taint on this node because `why`, before an
  exit that leaves it without an agent; best effort."""
  if not args.ready_taint:
    return False
  addrs = api_addresses(args)
  try:
    client = (client_for or kube.Client.in_cluster)(
      *addrs[0], fallbacks=addrs[1:])
  except Exception as exc:  # noqa: BLE001 - best effort on the way out
    LOG.warning("taint: no API client: %s", exc)
    return False
  return taint.Remover(client, args.node_name, args.ready_taint).hold(why)

def api_addresses(args, environ=None):
  """Where the agent reaches the API, in order: [(host, port), ...].

  With socket-level Services the `kubernetes` Service's ClusterIP (the
  in-cluster environment), which fd translates for this agent's socket
  like any node process's, then `api-host` if given. Without, `api-host`
  if given, else the ClusterIP (which kube-proxy must translate).
  """
  environ = os.environ if environ is None else environ
  svc_host = environ.get("KUBERNETES_SERVICE_HOST")
  svc = ((svc_host, environ.get("KUBERNETES_SERVICE_PORT", "443"))
         if svc_host else None)
  given = (args.api_host, args.api_port or "443") if args.api_host else None
  if args.socket_lb and svc:
    return [svc] + ([given] if given else [])
  return [given or svc]

def _why(exc):
  """An exception in a few words: `timed out`, `[Errno 111] Connection
  refused`."""
  text = str(exc).strip()
  return text or type(exc).__name__

def clear_ready(path):
  """Remove the readiness probe's file a previous run of this container
  left: a restarted agent is not Ready until its own first pass."""
  if not path:
    return
  try:
    os.unlink(path)
  except FileNotFoundError:
    pass
  except OSError as exc:
    LOG.warning("ready: cannot remove %s: %s", path, exc)

def api_problem(addrs, errors, environ=None, api_host=""):
  """What stops the first list, in a person's words; None when nothing
  says the API cannot be reached.

  `addrs` are `api_addresses`', `errors` the informers' `last_error`s.
  The case this is for: a cluster without kube-proxy whose f-cni-config
  names no `api-host`, where the agent asks the `kubernetes` Service's
  ClusterIP and nothing translates it until f runs on the node.
  """
  errors = [e for e in errors if e is not None]
  if not errors:
    return None
  environ = os.environ if environ is None else environ
  link = docs.url("kubernetes.md", "without-kube-proxy")
  denied = next((e for e in errors if isinstance(e, kube.ApiError)
                 and e.status in (401, 403)), None)
  if denied is not None:
    return (f"the API server refused the agent ({denied.status}): its "
            "ServiceAccount token or its RBAC (the ClusterRole f-agent) "
            "is not what the manifest of this release gives it")
  unreachable = next((e for e in errors if isinstance(e, OSError)), None)
  if unreachable is None:
    return None
  where = " nor at ".join(f"{h}:{p}" for h, p in addrs if h)
  svc_host = environ.get("KUBERNETES_SERVICE_HOST", "")
  via_service = [h for h, _p in addrs if h and h == svc_host]
  why = _why(unreachable)
  if via_service and not api_host:
    return (f"cannot reach the API server at {where} (the `kubernetes` "
            f"Service): {why}. With no kube-proxy, nothing translates "
            "that Service before f runs on the node: set api-host and "
            "api-port in f-cni-config to the API server's own address "
            "and port (kubectl f install --platform kind does; with "
            "Helm, --set-string config.api-host=ADDRESS --set-string "
            f"config.api-port=PORT): {link}")
  return (f"cannot reach the API server at {where} (api-host and api-port "
          f"in f-cni-config): {why}. They must be the API server's own "
          f"address and port, reachable from the node: {link}")

def resolve_api_host(host, port, getaddrinfo=socket.getaddrinfo):
  """`host` as an address: itself when it is one, else the first
  address the node's resolver gives a name (a managed cluster's API
  endpoint, as EKS's, whose addresses are its own to change). None when
  it resolves to nothing."""
  try:
    ipaddress.ip_address(host)
    return host
  except ValueError:
    pass
  try:
    infos = getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
  except OSError as exc:
    LOG.warning("api: cannot resolve %s: %s", host, exc)
    return None
  # IPv4 first: the kubernetes Service's ClusterIP is a cluster's
  # primary family's, and the seed is its backend.
  addrs = sorted({i[4][0] for i in infos},
                 key=lambda a: (ipaddress.ip_address(a).version, a))
  return addrs[0] if addrs else None

def seed_api(args, fd, numbers, environ=None, resolve=resolve_api_host):
  """Write the `kubernetes` frontend's first backend (services.seed_api)
  when the agent will reach the API through its ClusterIP and api-host
  says where the API server is -- an address, or a name the node's
  resolver knows. Logged, never fatal: the ClusterIP may already work
  (kube-proxy, fd's tables from before a restart)."""
  addrs = api_addresses(args, environ)
  if not args.socket_lb or len(addrs) < 2:
    return
  host, port = addrs[1]
  address = resolve(host, port)
  if address is None:
    return
  if address != host:
    LOG.info("api: %s is %s", host, address)
  try:
    LOG.info("api: %s", svcs.seed_api(fd, numbers, addrs[0],
                                      (address, port)))
  except (RuntimeError, fdctl.FdUnreachable) as exc:
    LOG.warning("api: cannot seed the kubernetes Service: %s", exc)

def unknown_config_keys(config_dir):
  """The keys of f-cni-config, mounted at `config_dir`, that this agent
  does not read, sorted; [] where it is not mounted.

  The settings reach the agent as environment variables, one per key
  the manifest of its own release names, so a key it does not know --
  one a newer release added, or a typo -- would do nothing, silently.
  """
  try:
    names = os.listdir(config_dir)
  except OSError:
    return []
  # A mounted ConfigMap's own bookkeeping: `..data` and its timestamps.
  return sorted(n for n in names if not n.startswith("..")
                and n not in CONFIG_KEYS and n not in CONFIG_FILES)

def warn_unknown_config(keys, version, log=LOG):
  """One WARNING per key `unknown_config_keys` found."""
  for key in keys:
    log.warning("f-cni-config: %r is not a setting f-agent %s knows; it "
                "does nothing here (a setting of a newer f, or a typo)",
                key, version)

def _sa_namespace():
  """The service account's namespace, or kube-system."""
  try:
    with open(os.path.join(kube.SA_DIR, "namespace"), encoding="utf-8") as fh:
      return fh.read().strip()
  except OSError:
    return "kube-system"

def _drops_off(_path):
  return (200, '{"enabled": false, "events": [], "next": 0}\n',
          "application/json")

def metrics_host(address, host_ip):
  """The address `--metrics-address` asks to bind: None for every one,
  the node's own (`host_ip`) for "node", or the literal address given.

  Raises:
    ValueError: "node" without a host IP, or not an address. The caller
      serves no metrics then rather than every address: the setting
      exists to keep the port off the others.
  """
  address = (address or "").strip()
  if not address:
    return None
  if address == "node":
    if not (host_ip or "").strip():
      raise ValueError("metrics-address \"node\" needs the node's "
                       "address (F_HOST_IP, the downward API's "
                       "status.hostIP)")
    address = host_ip.strip()
  try:
    return str(ipaddress.ip_address(address.strip("[]")))
  except ValueError:
    raise ValueError("metrics-address %r is not an IP address"
                     % address) from None

def start_metrics(args, fd, stats, make=metrics.Exporter, drops=None,
                  state=None, flows=None):
  """The metrics endpoint on `--metrics-port`, or None when it is 0 or
  the port or address cannot be had (logged: the agent's work does not
  depend on it). `drops`, a DropWatcher, adds its series and `/drops`;
  `flows`, a FlowWatcher, its series and `/flows`; `state`, the loop's
  status.NodeState, `/status`."""
  if not args.metrics_port:
    LOG.info("metrics: off (--metrics-port 0)")
    return None
  try:
    host = metrics_host(args.metrics_address,
                        getattr(args, "host_ip", ""))
  except ValueError as exc:
    LOG.error("metrics: off: %s", exc)
    return None
  state = state or node_status.NodeState(args.node_name)
  exporter = make(fd, stats,
                  extra=[metrics.process_samples]
                  + ([drops.samples] if drops is not None else [])
                  + ([flows.samples] if flows is not None else []),
                  routes={"/drops": drops.route if drops is not None
                          else _drops_off,
                          "/flows": flows.route if flows is not None
                          else flow_records.flows_off,
                          "/status": node_status.route(state, stats,
                                                       fd)},
                  # The FirewallPolicies and FQDNPolicies by state, as
                  # /status says them against what fd answers.
                  derived=[functools.partial(node_status.policy_samples,
                                             state)])
  try:
    exporter.start(args.metrics_port, host)
  except OSError as exc:
    LOG.error("metrics: cannot listen on %s port %d: %s; set metrics-port "
              "(or metrics-address) in the f-cni-config ConfigMap to a "
              "free one", host or "every address", args.metrics_port, exc)
    return None
  return exporter

def prepare_wireguard(config, prepare=wireguard.prepare):
  """`--prepare-wireguard`: the device, and reverse-path filtering off
  on it alone (wireguard.rp_filter_writes). 0, or 1 when it could not."""
  if not config.wireguard:
    LOG.info("wireguard: encryption is off; nothing to prepare")
    return 0
  try:
    writes = prepare()
  except Exception as exc:  # noqa: BLE001 - OSError, CalledProcessError
    LOG.error("wireguard: cannot prepare %s: %s", wireguard.DEVICE,
              node.describe_error(exc))
    return 1
  for name, value in writes:
    LOG.info("wireguard: net.ipv4.conf.%s.rp_filter = %d", name, value)
  if not writes:
    LOG.info("wireguard: %s filters no source by route already",
             wireguard.DEVICE)
  return 0

def config_environ(config_dir, environ):
  """`environ` with f-cni-config's keys, read from the ConfigMap mounted
  at `config_dir`, for those it does not set itself: what the agent's
  container is handed as its environment, for the bootstrap init
  container, which is handed the node's name alone."""
  out = dict(environ)
  for key in CONFIG_KEYS:
    name = configspec.env_name(key)
    if name in out:
      continue
    try:
      with open(os.path.join(config_dir, key), encoding="utf-8") as fh:
        out[name] = fh.read()
    except OSError:
      continue
  return out

def list_cluster(client):
  """The cluster as the agent's first pass sees it: one list of each
  collection it watches, into a Store as the informers' first lists go
  (Store.apply), and its snapshot. A collection whose CRD is not
  installed lists as empty."""
  store = Store()
  for kind, path, _f, _a in RESOURCES:
    inf = kube.Informer(client, path, kind, store.apply,
                        optional=kind in OPTIONAL)
    try:
      items, _rv = inf.list_all()
    except kube.ApiError as exc:
      if not (inf.optional and exc.status == 404):
        raise
      items = []
    store.apply(("sync", kind, items))
  return store.snapshot()

def with_deadline(fn, seconds):
  """`fn()`'s answer, or TimeoutError when it has none within `seconds`
  (it goes on in a daemon thread, which the process's exit ends). What
  `fn` raises is raised here."""
  box = {}

  def run():
    try:
      box["value"] = fn()
    except BaseException as exc:  # noqa: BLE001 - raised in the caller
      box["error"] = exc
  t = threading.Thread(target=run, name="bootstrap", daemon=True)
  t.start()
  t.join(seconds)
  if t.is_alive():
    raise TimeoutError(f"no answer within {seconds:g} s")
  if "error" in box:
    raise box["error"]
  return box["value"]

def bootstrap_plan(argv, environ, sizes, client_for=None):
  """The cluster's Plan as this node's agent will translate it at its
  first pass, for the bootstrap (reconcile.Reconciler.bootstrap): the
  node's settings from f-cni-config (`config_environ`) over `argv` and
  `environ`, one list of the API, the identity numbering and Service
  numbers the agent keeps, the FirewallPolicies it keeps in force,
  f-cni's records, and `sizes`, the running policy's. Raises when the
  settings are refused, or when the API does not answer, or the
  translation does not end, within --bootstrap-timeout seconds. The
  numberings are saved once it has a plan, as the agent saves them
  after a pass."""
  first = build_parser(environ).parse_args(argv)
  env = config_environ(first.config_dir, environ)
  bad = configspec.check_env(env)
  if bad:
    raise ValueError("f-cni-config: " + "; ".join(bad))
  nargs = build_parser(env).parse_args(argv)
  config = node_config(nargs, env)
  timeout = nargs.bootstrap_timeout
  addrs = api_addresses(nargs, env)
  if addrs[0] is None:
    raise ValueError("no address for the API (KUBERNETES_SERVICE_HOST, "
                     "api-host)")
  # Each request bounded too, so a dead address leaves time for the next.
  client = (client_for or kube.Client.in_cluster)(
    *addrs[0], fallbacks=addrs[1:], timeout=max(1.0, timeout / 3))
  local = ids.Allocator(os.path.join(nargs.state_dir, "identities.json"))
  numbers = svcs.Numbers(os.path.join(nargs.state_dir, "services.json"))
  # Read, never written from here: the thread may outlive the deadline.
  registry = firewall.Registry(os.path.join(nargs.state_dir,
                                            "firewall.json"))
  registry.path = None

  def work():
    cluster = list_cluster(client)
    allocator = local
    if nargs.identities == "cluster":
      allocator = ids.ClusterAllocator(
        ids.ConfigMapStore(client, nargs.namespace or _sa_namespace()),
        local=local)
      allocator.refresh()
    records = reconcile.read_records(nargs.record_dir)
    extra, extra6 = pod_addresses(records)
    fw = registry.resolve(cluster)
    plan = translate.translate(cluster, allocator, config, extra,
                               numbers=numbers, extra_pod_ips6=extra6,
                               sizes=sizes, firewall=fw.in_force())
    LOG.info("bootstrap: listed %d nodes, %d pods, %d NetworkPolicies, "
             "%d Services", len(cluster.nodes), len(cluster.pods),
             len(cluster.policies), len(cluster.services))
    return plan, allocator
  plan, allocator = with_deadline(work, timeout)
  allocator.save()
  numbers.save()
  return plan

def cgroup_feed(root, fd, store, moder=cgroups.mode):
  """The cgroups.Feed that writes a selected hostNetwork pod's cgroup
  into its tables as kubelet makes it, its watch of `root` started by
  the first pass that wants one; None without cgroup v2 there."""
  if moder(root) != cgroups.V2:
    return None
  # A cgroup the feed wrote was missing from the last pass, which so left
  # work pending: waking the loop is a full pass.
  feed = cgroups.Feed(cgroups.fd_writer(fd), wake=store.changed.set)
  watch = cgroups.Watch(root, feed.created, feed.gone)
  feed.start_watch(watch.start)
  return feed

def node_config(args, environ=None):
  """The translation's Config from the command line `args`; `environ`
  (os.environ) says the API's family."""
  environ = os.environ if environ is None else environ
  return translate.Config(
    node_name=args.node_name, table_dir=args.table_dir, zone=args.zone,
    deliver=args.deliver, nodeports=args.nodeports,
    nodeport_mode=args.nodeport_mode,
    nodeport_acceleration=args.nodeport_acceleration,
    masquerade=args.masquerade,
    masquerade6=(None if args.masquerade6 == ""
                 else args.masquerade6 == "1"),
    routing=args.routing, encryption=args.encryption,
    wireguard_port=args.wireguard_port,
    sockets=args.socket_lb, ipv6=args.ipv6,
    drop_events=args.drop_events,
    flow_records=args.flow_records,
    flow_sample=args.flow_sample if args.flow_records else 1,
    services_max=args.services_max,
    ipv6_api=":" in environ.get("KUBERNETES_SERVICE_HOST", ""),
    cluster_cidrs=tuple(c.strip() for c in args.cluster_cidrs.split(",")
                        if c.strip()),
    dns_service=args.dns_service,
    dns_upstream=tuple(c.strip() for c in args.dns_upstream.split(",")
                       if c.strip()),
    fqdn_ttl_min=args.fqdn_ttl_min, fqdn_ttl_max=args.fqdn_ttl_max,
    l7=l7_enabled(args.config_dir))

def main(argv=None):
  """Entry point. `f-agent drops ...` is drops.cli, `f-agent bans ...`
  bans.cli, `f-agent explain ...` explain.cli."""
  argv = sys.argv[1:] if argv is None else argv
  if argv[:1] == ["drops"]:
    return drop_events.cli(argv[1:])
  if argv[:1] == ["flows"]:
    return flow_records.cli(argv[1:])
  if argv[:1] == ["bans"]:
    from f_agent import bans  # noqa: PLC0415 - a command of its own
    return bans.cli(argv[1:])
  if argv[:1] == ["status"]:
    return node_status.cli(argv[1:])
  if argv[:1] == ["explain"]:
    from f_agent import explain  # noqa: PLC0415 - imports the compiler
    return explain.cli(argv[1:])
  if argv[:1] == ["simulate"]:
    from f_agent import explain  # noqa: PLC0415 - imports the compiler
    return explain.simulate_cli(argv[1:])
  if argv[:1] == ["firewall"]:
    return firewall.cli(argv[1:])
  # Checked before anything reads them: a value the agent would take
  # as the default, or die on with a traceback naming the variable, is
  # named by its key here, and the agent does not start on it.
  bad = configspec.check_env(os.environ)
  environ = without_refused(bad, os.environ) if bad else os.environ
  args = build_parser(environ).parse_args(argv)
  logging.basicConfig(
    level=log_level(args),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    stream=sys.stderr)
  refuse_config(bad)
  if not args.node_name:
    LOG.error("--node-name (or NODE_NAME) is required")
    return 2
  if bad and not args.pre_stop:
    if not (args.bootstrap or args.prepare_wireguard):
      hold_node(args, "f-cni-config holds a value f-agent refuses")
    return 2
  if not (args.pre_stop or args.bootstrap or args.prepare_wireguard):
    clear_ready(args.ready_file)
  config = node_config(args)
  if not 0 < args.fqdn_ttl_min <= args.fqdn_ttl_max:
    LOG.error("fqdn-ttl-min %d, fqdn-ttl-max %d: an answer is believed "
              "for between the two, at least a second",
              args.fqdn_ttl_min, args.fqdn_ttl_max)
    return 2
  if args.services_max < 1:
    LOG.error("services-max %d: a node needs room for one Service at "
              "least", args.services_max)
    return 2
  if args.pod_cidr_pool:
    try:
      podcidr.parse_pool(args.pod_cidr_pool, args.pod_cidr_size)
    except ValueError as exc:
      LOG.error("pod-cidr-pool: %s", exc)
      return 2
  if config.tunnel and args.identities != "cluster":
    LOG.error("--routing tunnel carries identities between nodes, which "
              "needs --identities cluster")
    return 2
  if not 0 < args.wireguard_port < 65536:
    LOG.error("wireguard-port %d: not a port", args.wireguard_port)
    return 2
  if config.wireguard and args.routing == "tunnel":
    LOG.warning("encryption: wireguard carries pods' traffic between "
                "nodes; routing: tunnel is not used (no %s)",
                node.TUNNEL_DEVICE)
  if config.wireguard and not args.routes:
    LOG.warning("encryption: wireguard routes every other node's podCIDR "
                "into %s; routes: \"0\" does not apply", wireguard.DEVICE)
  if config.nodeport_acceleration == "xdp" and not config.accelerate:
    LOG.warning("nodeport-acceleration: xdp needs NodePorts (nodeports: "
                "\"1\"); nothing is accelerated")
  if config.nodeport_mode == "dsr" and not config.dsr:
    LOG.warning("nodeport-mode: dsr needs NodePorts (nodeports: \"1\"), "
                "routing: native and no encryption; NodePort flows to "
                "other nodes' backends go the snat way")
  addrs = api_addresses(args)
  LOG.info("node %s, zone %s, routing %s, encryption %s, identities per "
           "%s, delivery %s, NodePorts %s%s, masquerade %s (IPv6 %s), socket "
           "LB %s, IPv6 %s, API %s",
           config.node_name, config.zone,
           "wireguard" if config.wireguard else config.routing,
           config.encryption, args.identities,
           "on" if config.deliver else "off",
           "on" if config.nodeports else "off",
           " (direct server return)" if config.dsr else "",
           "on" if config.masquerade else "off",
           "on" if config.masq6 else "off",
           "on" if config.sockets else "off",
           "where the cluster has it" if config.ipv6 else "off",
           ", then ".join(f"{h}:{p}" for h, p in addrs if h))
  if config.drop_events:
    LOG.info("drop events: on, at most %d a second (f-agent drops)",
             config.drop_events)
  if config.flow_records:
    LOG.info("flow records: on, one connection in %d, at most %d a "
             "second (f-agent flows)%s", config.flow_sample,
             config.flow_records,
             f", sent to {args.flow_otlp_endpoint}"
             if args.flow_otlp_endpoint else "")
  if args.prepare_wireguard:
    return prepare_wireguard(config)
  if args.pre_stop:
    namespace = args.namespace or _sa_namespace()
    client = kube.Client.in_cluster(*addrs[0], fallbacks=addrs[1:])
    uninstall.pre_stop(client, namespace, args.daemonset,
                       args.cni_conf_dir, args.cni_bin_dir, args.run_dir,
                       node_name=args.node_name,
                       ready_taint=args.ready_taint,
                       routes=args.routes or config.wireguard,
                       remove_wireguard=wireguard.Device().remove)
    return 0
  fd = fdctl.FdClient(args.fd_socket)
  allocator = ids.Allocator(os.path.join(args.state_dir, "identities.json"))
  namespace = args.namespace or _sa_namespace()
  paths = reconcile.Paths(state_dir=args.state_dir,
                          compiled_dir=args.compiled_dir,
                          record_dir=args.record_dir)
  rec = reconcile.Reconciler(fd, config, paths, fwl=args.fwl)
  if args.bootstrap:
    plan = translate.translate(model.Cluster(), ids.Allocator(), config)
    try:
      rec.bootstrap(plan, cluster=lambda: bootstrap_plan(
        argv, environ, rec.sizes()))
    except reconcile.CompileError as exc:
      LOG.error("bootstrap: fwl refused the empty policy: %s", exc)
      return 1
    return 0
  uninstall.clear_stale(args.run_dir)
  leftover = leftovers.check(args.cni_conf_dir)
  unknown = unknown_config_keys(args.config_dir)
  warn_unknown_config(unknown, node_status.agent_version())
  store = Store()
  numbers = svcs.Numbers(os.path.join(args.state_dir, "services.json"))
  if config.sockets:
    # The API is a ClusterIP away, translated by fd: fd first, and the
    # kubernetes frontend in its tables, before the first list.
    if not _wait_for_fd(fd, args):
      return 0
    seed_api(args, fd, numbers)
  client = kube.Client.in_cluster(*addrs[0], fallbacks=addrs[1:])
  guard = (taint.Remover(client, args.node_name, args.ready_taint)
           if args.ready_taint else None)
  if guard is not None:
    # Until the first pass: a crash before it leaves new pods off the
    # node (taint.py).
    guard.hold("f-agent is starting")
  if args.identities == "cluster":
    allocator = ids.ClusterAllocator(
      ids.ConfigMapStore(client, namespace), local=allocator)
  # LoadBalancerPools (lb.py): a thread of its own, which reads the
  # Services off the same watch as the store. Its API calls time out
  # quickly: a Lease renewed late is a Lease lost.
  balancer = lbctl.Controller(
    kube.Client.in_cluster(*addrs[0], fallbacks=addrs[1:], timeout=5.0),
    store, args.node_name, rec.stats, nodeports=config.nodeports,
    uplink=lambda: rec.uplink,
    owner=lbctl.node_owner(client, args.node_name))

  def sink_for(kind):
    if kind != "services":
      return store.apply

    def both(event):
      store.apply(event)
      balancer.service_sink(event)
    return both
  informers = [kube.Informer(client, path, kind, sink_for(kind),
                             optional=kind in OPTIONAL)
               for kind, path, _f, _a in RESOURCES]
  informers += balancer.informers()
  # Gateway API TLS passthrough (gateway.py): a thread of its own, idle
  # while no GatewayClass names f's controller.
  gateways = gwctl.Controller(
    kube.Client.in_cluster(*addrs[0], fallbacks=addrs[1:], timeout=5.0),
    store, fd, args.node_name, l7=l7_enabled(args.config_dir),
    lb_pending=balancer.pending)
  informers += gateways.informers()
  if isinstance(allocator, ids.ClusterAllocator):
    informers.append(identity_informer(client, namespace, allocator, store))
  agent = Agent(args, fd, store, rec, allocator, numbers,
                events=kevents.Recorder(client, args.node_name),
                taints=guard,
                pod_cidrs=(podcidr.Allocator(client, namespace,
                                             args.node_name,
                                             args.pod_cidr_pool,
                                             args.pod_cidr_size)
                           if args.pod_cidr_pool else None),
                policy_health=stale.PolicyHealth(
                  rec.stats, args.node_name, post=stale.poster(client)),
                firewall_health=firewall.Health(
                  rec.stats, args.node_name, post=stale.poster(client)),
                l7_refusals=l7refusal.Refusals(
                  args.node_name, post=stale.poster(client)),
                wg=wireguard.Device(args.wireguard_key, args.wireguard_port),
                wg_publisher=wireguard.Publisher(client, args.node_name),
                dsr_publisher=dsr.Publisher(client, args.node_name))
  balancer.state = agent.state
  agent.cgroup_feed = cgroup_feed(args.cgroup_root, fd, store)
  agent.state.set("config", {"unknown_keys": unknown})
  agent.state.set("leftovers", leftover)
  agent.state.set("nodeport_acceleration",
                  {"asked": config.nodeport_acceleration
                   if config.accelerate else "off"})
  if args.pod_cidr_pool:
    LOG.info("podcidr: nodes without a podCIDR get a /%d of %s",
             args.pod_cidr_size, args.pod_cidr_pool)
  rec.stats.info = {"node": config.node_name, "routing": config.routing,
                    "encryption": config.encryption,
                    "identities": args.identities,
                    "version": node_status.agent_version(),
                    "git_sha": node_status.agent_git_sha()}
  if config.drop_events:
    agent.drops = drop_events.DropWatcher(
      fd, source=functools.partial(drop_events.running_text,
                                   args.compiled_dir, args.state_dir),
      source_of=functools.partial(drop_events.text_of_policy,
                                  args.compiled_dir, args.state_dir))
    agent.drops.start()
  if config.flow_records:
    otlp = None
    if args.flow_otlp_endpoint:
      otlp = flow_records.OtlpExporter(args.flow_otlp_endpoint,
                                       node=config.node_name,
                                       version=node_status.agent_version())
    agent.flows = flow_records.FlowWatcher(fd, exporter=otlp)
    agent.flows.start()
  exporter = start_metrics(args, fd, rec.stats, drops=agent.drops,
                           flows=agent.flows,
                           state=agent.state)
  proxy_endpoint = None
  if args.proxy_healthz_port:
    agent.proxy_health = proxyhealth.State(config.node_name)
    proxy_endpoint = proxyhealth.Endpoint(args.proxy_healthz_port,
                                          agent.proxy_health)
    proxy_endpoint.start()

  def stop(_sig, _frame):
    LOG.info("stopping")
    agent.stop.set()
    balancer.stop_event.set()
    balancer.wake.set()
    gateways.stop_event.set()
    gateways.wake.set()
    for i in informers:
      i.stop_event.set()
  signal.signal(signal.SIGTERM, stop)
  signal.signal(signal.SIGINT, stop)

  for inf in informers:
    inf.start()
  # Not for the identity numbering: until its watch lists it (a Role
  # without list and watch on it, say), it is read on a timer.
  # Nor for the LoadBalancerPools' and their Leases': the node's
  # network does not wait for them (lb.py waits itself).
  cluster_informers = [i for i in informers
                       if i.kind not in (IDENTITIES, lbctl.POOLS,
                                         lbctl.LEASES)
                       and i not in gateways.informers_held()]
  said = None
  while not kube.wait_synced(cluster_informers, 30):
    if agent.stop.is_set():
      return 0
    waiting = [i for i in cluster_informers if not i.synced.is_set()]
    problem = api_problem(addrs, [i.last_error for i in waiting],
                          api_host=args.api_host)
    agent.state.set("api", {"reachable": problem is None,
                            "problem": problem})
    if problem is not None:
      # ERROR once per distinct problem; the informers' own WARNINGs
      # repeat it at every retry, in fewer words.
      if problem != said:
        LOG.error("api: %s", problem)
      said = problem
    else:
      LOG.info("waiting for the first list of %s",
               ", ".join(i.kind for i in waiting))
  if said is not None:
    LOG.info("api: reached; listed every collection")
  agent.state.set("api", {"reachable": True, "problem": None})
  if not _wait_for_fd(fd, args, agent.stop):
    return 0
  rec.adopt()
  balancer.start()
  gateways.start()
  try:
    agent.run()
  finally:
    # Its Leases given up, so another node announces at once.
    balancer.stop_event.set()
    balancer.wake.set()
    balancer.join(timeout=10)
    gateways.stop_event.set()
    gateways.wake.set()
    gateways.join(timeout=10)
    agent.health.close()
    if proxy_endpoint is not None:
      proxy_endpoint.close()
    if exporter is not None:
      exporter.close()
    if agent.drops is not None:
      agent.drops.close()
    if agent.flows is not None:
      agent.flows.close()
  return 0

if __name__ == "__main__":
  sys.exit(main())
