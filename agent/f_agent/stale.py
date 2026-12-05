"""Saying so when the node does not enforce the cluster's NetworkPolicies.

When the plan cannot be put in force -- fwl refuses the text, fd
refuses the bundle, fd refuses a table batch -- the node keeps the
program and tables it has (reconcile.py, "When the plan cannot be put
in force"): it must keep forwarding, and a node that dropped
everything until an operator noticed would take every pod on it down
with it. That is only safe if it is loud. Nothing in Kubernetes said
so in 0.8.1 (docs/performance.md, "101 NetworkPolicies on one pod"),
so this module does, for as long as it lasts:

  * `f_agent_policy_stale` is 1, and `f_agent_policy_stale_policies` the
    number of NetworkPolicies whose current spec is not in force -- the
    ones created or changed since the last pass that was, and the ones
    deleted since, which still are;
  * a Warning Event `NetworkPolicyNotEnforced` on each of those
    NetworkPolicies (`kubectl describe networkpolicy`) and
    `NetworkPolicyStale` on the Node, once per state rather than per
    pass;
  * an ERROR line naming the reason and the policies, once per state.

FQDNPolicies (fqdn.py) are policies of the same pass and are counted
and named alike, with `FQDNPolicyNotEnforced` on each; so are
FirewallPolicies (firewall.py), cluster-scoped, with
`FirewallPolicyNotEnforced` (their Events in the namespace `default`).

Back in force: the gauges return to 0, a Normal Event
`NetworkPolicyEnforced` goes on the Node, and the log says so.

The Events are posted through an injected `post(namespace, event)`, so
the module needs no cluster to test; one that fails is logged and never
fails the pass.
"""

import datetime
import hashlib
import json
import logging

from f_agent import events

LOG = logging.getLogger("f-agent.stale")

# The log line that says a changed set of NetworkPolicies is in force.
IN_FORCE = "policy: in force:"

# How many NetworkPolicies one state names in Events and in the log; the
# gauge counts them all.
MAX_NAMED = 50

# How an FQDNPolicy's key is told from a NetworkPolicy's in one state.
FQDN = "fqdn:"
# And a FirewallPolicy's, which has no namespace.
FIREWALL = "fw:"

# What a stale reason means, for the Event and the log line.
REASONS = {
  "compile_failed": "fwl refused the translated policy",
  "load_failed": "fd refused to load the compiled policy",
  "tables_refused": "fd refused to write the policy's tables",
}

def spec_digest(policy):
  """A NetworkPolicy's spec, as one comparable string."""
  return hashlib.sha256(json.dumps(policy.spec, sort_keys=True).encode()
                        ).hexdigest()[:16]

def _now():
  return datetime.datetime.now(datetime.timezone.utc).strftime(
    "%Y-%m-%dT%H:%M:%SZ")

class PolicyHealth:
  """Whether this node enforces the NetworkPolicies the cluster has."""

  def __init__(self, stats, node_name, post=None, now=_now):
    self.stats = stats
    self.node_name = node_name
    self.post = post
    self.now = now
    # key -> spec digest of every NetworkPolicy at the last pass in
    # force; None before the first.
    self.enforced = None
    # The last stale state said: (reason, frozenset of keys).
    self.said = None
    # (key, digest, reason) already given an Event.
    self.evented = set()
    self.stale = False
    # key -> (the policy object, its digest): a pass digests only the
    # policies whose objects are new (an informer replaces an object
    # that changed), not every policy in the cluster.
    self._digests = {}
    stats.set("policy_stale", 0)
    stats.set("policy_stale_policies", 0)

  def observe(self, cluster, in_force, reason=None, detail=""):
    """One pass's outcome. `reason`: a key of REASONS when not in force.

    Returns the NetworkPolicies not in force, sorted.
    """
    seen = {}

    def digest(key, policy):
      had = self._digests.get(key)
      d = had[1] if had is not None and had[0] is policy else spec_digest(
        policy)
      seen[key] = (policy, d)
      return d
    current = {k: digest(k, p) for k, p in cluster.policies.items()}
    current.update({FQDN + k: digest(FQDN + k, p) for k, p in
                    (getattr(cluster, "fqdn_policies", None) or {}).items()})
    current.update({FIREWALL + k: digest(FIREWALL + k, p) for k, p in
                    (getattr(cluster, "firewall_policies", None)
                     or {}).items()})
    self._digests = seen
    if in_force:
      self._in_force(current)
      return []
    known = self.enforced or {}
    affected = sorted(
      {k for k, d in current.items() if known.get(k) != d}
      | {k for k in known if k not in current})
    self.stale = True
    self.stats.set("policy_stale", 1)
    self.stats.set("policy_stale_policies", len(affected))
    state = (reason, frozenset(affected))
    if state != self.said:
      self.said = state
      self._say(reason, detail, affected, current)
    return affected

  def _in_force(self, current):
    if current != (self.enforced or {}):
      known = self.enforced or {}
      changed = sum(1 for k, d in current.items() if known.get(k) != d)
      gone = sum(1 for k in known if k not in current)
      # One line per node each time a changed set of NetworkPolicies is
      # in force: what the end-to-end tests wait for, as they once
      # waited for a compile.
      LOG.info("%s %d NetworkPolicies (%d new or changed, %d deleted)",
               IN_FORCE, len(current), changed, gone)
    self.enforced = current
    self.evented.clear()
    self.stats.set("policy_stale", 0)
    self.stats.set("policy_stale_policies", 0)
    if self.stale:
      LOG.info("policy: the cluster's %d NetworkPolicies are in force "
               "again on node %s", len(current), self.node_name)
      self._event("default", self._node_ref(), "Normal",
                  "NetworkPolicyEnforced",
                  f"f-agent on {self.node_name}: the cluster's "
                  f"NetworkPolicies are in force again")
    self.stale = False
    self.said = None

  def _say(self, reason, detail, affected, current):
    why = REASONS.get(reason, reason or "unknown")
    named = ", ".join(affected[:MAX_NAMED]) + (
      f" and {len(affected) - MAX_NAMED} more"
      if len(affected) > MAX_NAMED else "")
    LOG.error(
      "policy STALE on node %s: %s; the node keeps enforcing what it had "
      "and %d NetworkPolicies are not in force as written%s%s",
      self.node_name, why, len(affected),
      f" ({named})" if affected else "",
      f": {detail}" if detail else "")
    self._event(
      "default", self._node_ref(), "Warning", "NetworkPolicyStale",
      f"f-agent on {self.node_name}: {why}; the node enforces an older "
      f"policy and {len(affected)} NetworkPolic"
      f"{'y is' if len(affected) == 1 else 'ies are'} not in force as "
      f"written. See f-agent's log and f_agent_policy_stale.")
    for key in affected[:MAX_NAMED]:
      mark = (key, current.get(key), reason)
      if mark in self.evented:
        continue
      self.evented.add(mark)
      gone = key not in current
      had = self._digests.get(key)
      uid = getattr(had[0], "uid", "") if had is not None else ""
      kind, api = "NetworkPolicy", "networking.k8s.io/v1"
      if key.startswith(FQDN):
        kind, api = "FQDNPolicy", "f.einheit.dev/v1alpha1"
        key = key[len(FQDN):]
      if key.startswith(FIREWALL):
        kind, api = "FirewallPolicy", "f.einheit.dev/v1alpha1"
        namespace, name = "default", key[len(FIREWALL):]
        involved = events.reference(api, kind, name, uid=uid)
      else:
        namespace, name = key.split("/", 1)
        involved = events.reference(api, kind, name, namespace, uid)
      self._event(
        namespace, involved,
        "Warning", f"{kind}NotEnforced",
        f"f-agent on node {self.node_name}: {why}; this {kind} "
        + ("was deleted and is still enforced there" if gone
           else "is not in force there as written")
        + ". See f-agent's log and f_agent_policy_stale.")

  def _node_ref(self):
    return events.reference("v1", "Node", self.node_name,
                            uid=self.node_name)

  def _event(self, namespace, involved, kind, reason, message):
    if self.post is None:
      return
    stamp = self.now()
    event = {
      "apiVersion": "v1", "kind": "Event",
      "metadata": {"generateName": "f-agent-", "namespace": namespace},
      "involvedObject": involved,
      "type": kind, "reason": reason, "message": message[:1024],
      "source": {"component": "f-agent", "host": self.node_name},
      "reportingComponent": "f-agent",
      "reportingInstance": self.node_name,
      "firstTimestamp": stamp, "lastTimestamp": stamp, "count": 1,
    }
    try:
      self.post(namespace, event)
    except Exception as exc:  # noqa: BLE001 - an Event never fails a pass
      LOG.warning("policy: cannot post the %s Event: %s", reason, exc)

def poster(client):
  """`post(namespace, event)` through a kube.Client."""
  def post(namespace, event):
    client.send("POST", f"/api/v1/namespaces/{namespace}/events", event)
  return post
