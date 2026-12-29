"""Saying so when f-l7 refuses a policy's rules by name.

f-l7 decides a FirewallPolicy's rules by name and an FQDNPolicy's `tls`
names by the ruleset and tables fd hands it. When it refuses them (a
ruleset or tables that do not read, or past its `--max-table-entries`),
fd says so in its status (`l7.handoff.table_sends.refused`), and
/status says each version that came with it refused, with the reason
(status.by_name_against_fd). This says it where the other refusals are
said too: an ERROR line and a Warning Event on the policy, once per
version and reason, from each node: `FirewallPolicyRefused` on a
FirewallPolicy (as firewall.Health does), `FQDNPolicyNotEnforced` on an
FQDNPolicy (as stale.PolicyHealth does), and a Normal Event of the same
object once f-l7 takes it after all.
"""

import datetime
import logging

from f_agent import events
from f_agent import status as node_status

LOG = logging.getLogger("f-agent.l7")

GROUP_VERSION = "f.einheit.dev/v1alpha1"
# The Event reasons, by /status fact: (refused, taken after all).
REASONS = {"firewall": ("FirewallPolicyRefused", "FirewallPolicyEnforced"),
           "fqdn": ("FQDNPolicyNotEnforced", "FQDNPolicyEnforced")}
KINDS = {"firewall": "FirewallPolicy", "fqdn": "FQDNPolicy"}

def _stamp():
  return datetime.datetime.now(datetime.timezone.utc).strftime(
    "%Y-%m-%dT%H:%M:%SZ")

def refusals(facts):
  """{(fact, name): (reason, in_force)} of every refused row in
  the `firewall` and `fqdn` facts of `facts` (as /status says them,
  against fd) that f-l7's refusal put there."""
  out = {}
  for fact in node_status.VERSIONED:
    for r in (facts.get(fact) or {}).get("refused") or ():
      reason = r.get("reason") or ""
      if not reason.startswith(tuple(node_status.L7_REFUSED.values())):
        continue
      out[(fact, r.get("name"))] = (reason, r.get("in_force") or "")
  return out

class Refusals:
  """Says each version whose rules by name f-l7 refused, once, and
  once more when f-l7 takes it after all. `post(namespace, event)`
  (stale.poster); None: the log alone."""

  def __init__(self, node_name, post=None, now=_stamp):
    self.node_name = node_name
    self.post = post
    self.now = now
    # {(fact, name): reason} said, and still standing.
    self.said = {}

  def observe(self, facts, uids=None):
    """One look at `facts` (the `firewall` and `fqdn` facts as /status
    says them, against fd); `uids`: {(fact, name): the object's uid},
    for the Events' reference. The keys said."""
    uids = uids or {}
    now = refusals(facts)
    for key, (reason, in_force) in sorted(now.items()):
      if self.said.get(key) == reason:
        continue
      self.said[key] = reason
      fact, name = key
      LOG.error("l7: %s %s is refused on node %s: %s; in force: %s",
                KINDS[fact], name, self.node_name, reason, in_force)
      self._event(fact, name, "Warning", REASONS[fact][0],
                  f"f-agent on node {self.node_name}: {reason}; in force: "
                  f"{in_force}.", uids.get(key, ""))
    for key in [k for k in self.said if k not in now]:
      fact, name = key
      f = facts.get(fact) or {}
      if any(r.get("name") == name for r in f.get("pending") or ()):
        # Being taken (the next version, or the tables within the
        # bound, on their way to f-l7): said when it is in force.
        continue
      del self.said[key]
      if name not in (f.get("enforced") or ()):
        # Deleted, or refused for another reason: the pass says it.
        continue
      LOG.info("l7: f-l7 took %s %s on node %s: in force", KINDS[fact],
               name, self.node_name)
      self._event(fact, name, "Normal", REASONS[fact][1],
                  f"f-agent on node {self.node_name}: f-l7 decides its "
                  f"rules by name now; it is in force.", uids.get(key, ""))
    return sorted(now)

  def _event(self, fact, name, kind, reason, message, uid):
    if self.post is None:
      return
    if fact == "fqdn":
      namespace, short = name.split("/", 1)
      involved = events.reference(GROUP_VERSION, KINDS[fact], short,
                                  namespace, uid)
    else:
      # A cluster-scoped object's Events live in `default`.
      namespace, short = "default", name
      involved = events.reference(GROUP_VERSION, KINDS[fact], short,
                                  uid=uid)
    stamp = self.now()
    event = {
      "apiVersion": "v1", "kind": "Event",
      "metadata": {"generateName": f"{short}.", "namespace": namespace},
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
      LOG.warning("l7: cannot post the %s Event: %s", reason, exc)
