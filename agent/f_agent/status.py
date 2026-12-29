"""What one node's f-agent knows about the node, as one JSON document.

`kubectl f status` asks every node this, so that "is f healthy here?"
has an answer that is not a reading of logs. The facts are the ones the
agent already keeps for its metrics, its Events and its log -- whether
fd answers, when a pass last brought fd to the cluster, whether the
NetworkPolicies are in force and which are not, the FirewallPolicies
refused, the Services left out of the tables, the WireGuard peers --
gathered in one place:

  * `GET /status` beside `/metrics` on the agent's metrics port;
  * `f-agent status` in the agent's container, which asks that
    endpoint at the address the container's own environment binds
    (`metrics-address`, `metrics-port`), prints the document and exits
    0 when the node has no problem, 1 when it has, 2 when the agent
    does not answer.

`problems` is the judgement: a list of sentences, empty when the node is
healthy. It is computed by the agent, which knows what each fact means,
so every client says the same thing about a node.
"""

import argparse
import hashlib
import json
import os
import sys
import threading
import urllib.error
import urllib.request

from f_agent import fdctl

# A pass runs at least every --resync seconds (5); a node whose last
# successful pass is older than this is not keeping up with the cluster.
SYNC_STALE_SECONDS = 60.0

# The document's own version, for clients reading older or newer agents.
SCHEMA = 1

def agent_version():
  """The release this agent is: the compiler's VERSION, which it ships
  with in one image."""
  try:
    from fwl import __version__  # noqa: PLC0415 - optional at import
  except Exception:  # noqa: BLE001 - an agent without fwl still reports
    return "unknown"
  return __version__

def agent_git_sha(path=None):
  """The f commit this agent was built from: the GIT_SHA file the build
  installs beside the package (cmake/StampVersion.cmake); "" in a
  source tree."""
  path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "GIT_SHA")
  try:
    with open(path, encoding="utf-8") as fh:
      return fh.read().strip()
  except OSError:
    return ""

class NodeState:
  """What the loop last learned, set by Agent.once and read at every
  GET /status. Thread-safe: the server reads while the loop writes."""

  def __init__(self, node_name, routing="native", encryption="none",
               version=None):
    self._lock = threading.Lock()
    self._facts = {
      "node": node_name,
      "version": version or agent_version(),
      "routing": routing,
      "encryption": encryption,
      "cni": {"configured": False, "reason": "no pass yet"},
      "policy": {"in_force": None, "network_policies": 0,
                 "stale_reason": None, "not_in_force": []},
      "services": {"total": 0, "unprogrammed": []},
      "firewall": {"policies": 0, "enforced": [], "refused": []},
      "fqdn": {"policies": 0},
      "config": {"unknown_keys": []},
      "wireguard": None,
      # With the tunnel, reverse-path filtering on the uplinks and the
      # device (Agent.loosen_rp_filter): `all`, each device's own value
      # and the one in effect, and those it could not loosen. None
      # without the tunnel.
      "rp_filter": None,
      # XDP NodePort acceleration: what the node asks for, and what fd
      # did with it (`document`).
      "nodeport_acceleration": {"asked": "off"},
      # Set while the first list waits: whether the API answers.
      "api": {"reachable": None, "problem": None},
      # LoadBalancerPools (lb.py): None while the cluster has none.
      "lb": None,
      # The bundle in force, the fwl that compiled it and this agent's
      # (reconcile.Reconciler.datapath_facts): None before a pass.
      "datapath": None,
    }

  def set(self, key, value):
    """Replace one top-level fact."""
    with self._lock:
      self._facts[key] = value

  def facts(self):
    """A copy of every fact."""
    with self._lock:
      return json.loads(json.dumps(self._facts))

def policies_digest(network, fqdn, firewall):
  """One short hash of the policies a pass put in force: each kind's
  {key: spec}, the specs as the API gives them. `kubectl f status
  --wait` hashes what it lists the same way (kubectl_f/status.py,
  `policies_digest`) and waits until every node says the same."""
  doc = {"networkpolicies": network, "fqdnpolicies": fqdn,
         "firewallpolicies": firewall}
  text = json.dumps(doc, sort_keys=True, separators=(",", ":"),
                    default=str)
  return hashlib.sha256(text.encode()).hexdigest()[:16]

def cluster_digest(cluster):
  """`policies_digest` of a model.Cluster's policies."""
  def specs(objs):
    return {o.key: o.spec for o in (objs or {}).values()}
  return policies_digest(specs(cluster.policies),
                         specs(getattr(cluster, "fqdn_policies", None)),
                         specs(getattr(cluster, "firewall_policies", None)))

def fd_facts(fd, timeout=3.0):
  """{"up", "version"} from fd's status, asked now; with "accelerate",
  fd's XDP NodePort section, where its bundle asks for any."""
  try:
    st = fd.call("status", timeout=timeout)
  except (fdctl.FdUnreachable, fdctl.FdProtocolError) as exc:
    return {"up": False, "error": str(exc)}
  return fd_facts_of(st)

def fd_facts_of(st):
  """fd_facts of fd's `status` reply `st`."""
  if not isinstance(st, dict) or st.get("error"):
    return {"up": False, "error": str((st or {}).get("error", "no reply"))}
  out = {"up": True, "version": st.get("fd_version", ""),
         "uptime_s": st.get("uptime_s")}
  accel = (st.get("endpoints") or {}).get("accelerate")
  if accel:
    out["accelerate"] = accel
  # The bundle in the packet path (fd's bundle guard), which the
  # FirewallPolicies said in force must be carried by.
  running = (st.get("bundle") or {}).get("running")
  if running:
    out["bundle"] = running
  l7 = l7_facts(st.get("l7"))
  if l7 is not None:
    out["l7"] = l7
  return out

def l7_facts(l7):
  """What /status needs of fd's f-l7 section (fd's `status` reply's
  `l7`, or its `l7` op's answer): whether f-l7 is up and connected,
  and the table generation fd sent it, whether more is due, the one
  f-l7 says it holds (`held`, None from an f-l7 or fd that does not
  say it after every update), what it says it refused while that
  stands (`refused`, l7_refused_of), the epoch fd numbers the
  generations in (`epoch`: another after fd started again, whose
  generations count from 1 again), and whether f-l7 said anything since
  it connected (`told`: what it holds of the handoff it was sent is not
  known until it does); `epoch` and `told` None from an fd before them.
  None when fd says no such section."""
  if not isinstance(l7, dict):
    return None
  sends = ((l7.get("handoff") or {}).get("table_sends")) or {}
  held = sends.get("held")
  epoch, told = sends.get("epoch"), sends.get("told")
  return {"enabled": bool(l7.get("enabled")),
          "connected": bool(l7.get("connected")),
          "state": l7.get("state"),
          "generation": int(sends.get("generation") or 0),
          "pending": bool(sends.get("pending")),
          "held": int(held) if isinstance(held, int) else None,
          "refused": l7_refused_of(sends.get("refused")),
          "epoch": epoch if isinstance(epoch, str) and epoch else None,
          "told": told if isinstance(told, bool) else None}

def l7_refused_of(r):
  """f-l7's refusal as fd says it (`l7.handoff.table_sends.refused`,
  include/f/l7/refusal.h): {"what": "handoff" (the node's ruleset and
  tables) or "tables" (a table update), "generation": the table
  generation that carried it, "held": the one f-l7 held then, "reason"},
  or None (nothing stands, or an fd or f-l7 that does not say)."""
  if not isinstance(r, dict) or r.get("what") not in ("handoff", "tables"):
    return None
  gen, held = r.get("generation"), r.get("held")
  if not isinstance(gen, int) or not isinstance(held, int):
    return None
  return {"what": r["what"], "generation": gen, "held": held,
          "reason": str(r.get("reason") or "")}

def l7_target(l7):
  """The table generation that holds every table write fd answered so
  far, from fd's f-l7 section (`l7` op's answer): the one it sent, or
  the next while writes are due to be sent. None when there is nothing
  to wait for: f-l7 off or not connected, or not one that says which
  generation it holds."""
  got = l7_facts(l7)
  if got is None or not got["enabled"] or not got["connected"] or (
      got["held"] is None):
    return None
  return got["generation"] + (1 if got["pending"] else 0)

def l7_deciding(l7):
  """Whether f-l7 decides connections at all by what fd says
  (l7_facts): on, connected, and its heartbeat fresh."""
  return l7_speaking(l7) and l7.get("state") == "up"

def l7_speaking(l7):
  """Whether what f-l7 says stands, by what fd says (l7_facts): on and
  connected, its heartbeat fresh or not. An f-l7 that refused the
  first handoff of its connection (started again, or fd was) holds no
  ruleset and beats no heartbeat, and its refusal is what decides the
  node's rules by name."""
  return bool(l7) and bool(l7.get("enabled")) and bool(l7.get("connected"))

def l7_standing(l7):
  """f-l7's refusal (l7_facts' `refused`) where it is what decides: a
  refused handoff while f-l7 is connected, heartbeat or not (one that
  refused its connection's first handoff beats none); a refused table
  update while it decides at all. Else None: off, not connected, or
  stuck, each zone's fail mode decides."""
  refused = (l7 or {}).get("refused")
  if not refused or not l7_speaking(l7):
    return None
  if refused["what"] != "handoff" and not l7_deciding(l7):
    return None
  return refused

def l7_unanswered(l7):
  """Whether fd handed f-l7 a connection's ruleset and tables and f-l7
  has not said yet what it made of them (fd's `told` false), while the
  heartbeat looks fresh: one an f-l7 before it beat, which a moment
  after f-l7 started again says nothing of the one now connected."""
  return l7_deciding(l7) and l7.get("told") is False

def l7_stale(fact, l7):
  """Whether the table generations a `firewall` or `fqdn` fact's
  versions wait for (`l7_waits`, numbered in fd's epoch `l7_epoch`)
  are another fd's than the one that says `l7` (l7_facts): fd started
  again since, and counts from 1 again, so they mean nothing against
  what it says until the agent's next pass waits again in its
  numbering (Agent.note_by_name)."""
  mine = (fact or {}).get("l7_epoch")
  now = (l7 or {}).get("epoch")
  return mine is not None and now is not None and mine != now

def l7_holds(l7, generation):
  """Whether f-l7 decides by the ruleset and tables of table generation
  `generation` (l7_target) by what fd says (l7_facts): it says it holds
  it, or every one fd sent with nothing more due (fd started again, or
  f-l7 connected again and was handed the tables whole), and refused
  nothing that stands in the way: no handoff since (it decides by no
  ruleset of the node's policy), no table update past what it held.
  Not while it has not said what it made of the handoff of its
  connection (l7_unanswered). True too when f-l7 is not deciding at
  all -- off, not connected, its heartbeat stale -- and refused
  nothing, as each zone's fail mode then decides every connection it
  holds (closed, the default: reset, the refused names with the rest),
  which the node's problems say; and when either does not say."""
  if not l7_speaking(l7):
    return True
  refused = l7_standing(l7)
  if refused and (refused["what"] == "handoff"
                  or generation > refused["held"]):
    return False
  if l7_unanswered(l7):
    return False
  if not l7_deciding(l7) or l7.get("held") is None:
    return True
  return l7["held"] >= generation or (
    l7["held"] >= l7.get("generation", 0) and not l7.get("pending"))

def l7_refusal(l7, generation):
  """f-l7's refusal (l7_facts' `refused`) that a version with rules by
  name came with, or None: a version waiting for table generation
  `generation` (None: one put in force before this agent waited for
  any), against a refusal f-l7 said since it was sent. A refused
  handoff is every such version's: the node's programs hold
  connections for a ruleset f-l7 does not hold, and it resets each. A
  refused table update is the versions whose writes it carried, past
  what f-l7 held. One sent after the refusal is not answered yet
  (l7_holds: pending)."""
  refused = l7_standing(l7)
  if not refused:
    return None
  if generation is not None and generation > refused["generation"]:
    return None
  if refused["what"] == "handoff":
    return refused
  if generation is not None and generation > refused["held"]:
    return refused
  return None

# What /status says of a version with rules by name that f-l7 does not
# hold yet (`by_name_against_fd`).
L7_TAKING = ("f-l7 is taking the node's ruleset and tables with this "
             "version")
L7_IN_FORCE = "all of it, its rules by name as f-l7 had them before"
# ... of one whose rules by name f-l7 refused (`l7_refusal`), by what it
# refused: the node's ruleset and tables, or a table update.
L7_REFUSED = {
  "handoff": "f-l7 refused the node's ruleset and tables with it",
  "tables": "f-l7 refused the node's tables with it"}
L7_REFUSED_IN_FORCE = {
  "handoff": ("all of it but its rules by name: f-l7 holds no ruleset "
              "of the node's policy, and resets every connection held "
              "for a name"),
  "tables": L7_IN_FORCE}
# ... of one whose handoff an f-l7 refused that holds nothing at all,
# whose heartbeat is stale: each zone's fail mode decides.
L7_REFUSED_FAILING = ("all of it but its rules by name: f-l7 holds no "
                      "ruleset, and each zone's fail mode decides every "
                      "connection held for a name")
# ... and of one whose handoff f-l7 refused holding nothing of this
# fd's (`held` 0) while it decides: fd started again, its first handoff
# refused, and f-l7 decides by the ruleset and tables the fd before
# handed it, which the programs of the same bundle stamp theirs with.
L7_REFUSED_BEFORE = ("all of it, its rules by name as f-l7 had them "
                     "before fd started again")

def l7_refused_in_force(l7, refused):
  """What of a version is in force when f-l7 refused what it came with
  (`refused`, l7_standing), by what fd says of f-l7 (`l7`)."""
  if refused["what"] != "handoff":
    return L7_REFUSED_IN_FORCE[refused["what"]]
  if not l7_deciding(l7):
    return L7_REFUSED_FAILING
  if refused["held"] == 0:
    return L7_REFUSED_BEFORE
  return L7_REFUSED_IN_FORCE["handoff"]

def by_name_against_fd(fact, l7):
  """The `firewall` or `fqdn` fact as f-l7 makes it (`l7`, fd_facts'
  `l7`): a version listed enforced that has rules by name (`l7_names`,
  and those with a table generation f-l7 is to hold first, `l7_waits`,
  Agent.note_by_name) is refused when f-l7 refused what it came with
  (l7_refusal), saying why, and else pending until f-l7 holds it
  (l7_holds), or has said anything of the handoff of its connection
  (l7_unanswered). A generation waited for in another fd's numbering
  (l7_stale: fd started again) is no generation: refused when f-l7
  refused the handoff, which is every version's, and else pending
  until the next pass waits again."""
  waits = (fact or {}).get("l7_waits") or {}
  named = set((fact or {}).get("l7_names") or ()) | set(waits)
  if not named:
    return fact
  stale = l7_stale(fact, l7) and l7_speaking(l7)
  refused, late = {}, []
  for n in fact.get("enforced") or ():
    if n not in named:
      continue
    gen = None if stale else waits.get(n)
    r = l7_refusal(l7, gen)
    if r is not None:
      refused[n] = r
    elif stale and n in waits:
      late.append(n)
    elif n in waits and not l7_holds(l7, waits[n]):
      late.append(n)
    elif l7_unanswered(l7):
      late.append(n)
  if not refused and not late:
    return fact
  gone = set(refused) | set(late)
  out = dict(fact)
  out["enforced"] = [n for n in fact["enforced"] if n not in gone]
  out["digests"] = {n: d for n, d in (fact.get("digests") or {}).items()
                    if n not in gone}
  out["pending"] = list(fact.get("pending") or ()) + [
    {"name": n, "reason": L7_TAKING, "in_force": L7_IN_FORCE,
     "state": "pending"} for n in late]
  out["refused"] = list(fact.get("refused") or ()) + [
    {"name": n,
     "reason": f"{L7_REFUSED[r['what']]} ({r['reason']})",
     "in_force": l7_refused_in_force(l7, r), "state": "refused"}
    for n, r in refused.items()]
  return out

def firewall_against_fd(fact, running):
  """The `firewall` or `fqdn` fact (f_agent.firewall.facts,
  fqdn.facts) as the bundle fd says runs (`running`, fd's
  `bundle.running`) makes it: when that is not the bundle the agent's
  fact is about (fd started again on its last-known-good), nothing
  listed enforced is known to be in force, and each is refused, saying
  so. Unchanged while the agent is loading a bundle (fd may already
  run it), or when either side does not say."""
  mine = (fact or {}).get("bundle")
  if not fact or not mine or not running or running == mine or (
      fact.get("loading")):
    return fact
  out = dict(fact)
  out["refused"] = list(fact.get("refused") or ()) + [
    {"name": n, "in_force": "unknown", "state": "unknown",
     "reason": f"fd runs the bundle {running}, not {mine}, which the "
     f"agent loaded with it"} for n in fact.get("enforced") or ()]
  out["enforced"] = []
  out["digests"] = {}
  return out

# The facts of policies whose versions fd's bundle carries.
VERSIONED = ("firewall", "fqdn")

def against_fd(facts, fd):
  """The `firewall` and `fqdn` facts of `facts` (NodeState.facts) as
  fd, which says `fd` (fd_facts), makes them: the bundle it runs
  (firewall_against_fd), and whether f-l7 holds the versions with
  rules by name (by_name_against_fd). Kept by GET /status and the
  metrics alike."""
  out = {}
  for key in VERSIONED:
    if key in facts:
      fact = firewall_against_fd(facts[key], fd.get("bundle"))
      if fd.get("up") is False:
        out[key] = by_name_unknown(fact)
      else:
        out[key] = by_name_against_fd(fact, fd.get("l7"))
  return out

# What /status says of a version with rules by name while fd does not
# answer (`by_name_unknown`).
L7_UNKNOWN = ("fd does not answer: what f-l7 decides this version's rules "
              "by name by is not known")

def by_name_unknown(fact):
  """The `firewall` or `fqdn` fact while fd does not answer (stopped,
  or started again and not up yet): what f-l7 holds is said by fd
  alone, so a version with rules by name listed enforced is not known
  to be, as the loop's last word on it would have it, nor refused: its
  state is `unknown` until fd answers."""
  waits = (fact or {}).get("l7_waits") or {}
  named = set((fact or {}).get("l7_names") or ()) | set(waits)
  gone = [n for n in (fact or {}).get("enforced") or () if n in named]
  if not gone:
    return fact
  out = dict(fact)
  out["enforced"] = [n for n in fact["enforced"] if n not in gone]
  out["digests"] = {n: d for n, d in (fact.get("digests") or {}).items()
                    if n not in gone}
  out["refused"] = list(fact.get("refused") or ()) + [
    {"name": n, "reason": L7_UNKNOWN, "in_force": "unknown",
     "state": "unknown"} for n in gone]
  return out

# The states f_agent_firewall_policies and f_agent_fqdn_policies count,
# each always said (0 when none is).
STATES = {"firewall": ("enforced", "pending", "previous", "refused",
                       "skipped", "partial", "unknown"),
          "fqdn": ("enforced", "pending", "previous", "refused",
                   "unknown")}

def state_counts(fact, kind):
  """{state: n} of a `firewall` or `fqdn` fact, as /status says it:
  each enforced, each pending, and each refused row by its `state` (an
  agent before the rows said one: by its in-force words)."""
  counts = dict.fromkeys(STATES[kind], 0)
  fact = fact or {}
  counts["enforced"] = len(fact.get("enforced") or ())
  counts["pending"] = len(fact.get("pending") or ())
  for r in fact.get("refused") or ():
    state = r.get("state") or (
      "partial" if r.get("in_force") == "all of it but its rules by name"
      else "skipped" if r.get("in_force") == "none on this node"
      else "unknown" if r.get("in_force") == "unknown"
      else "refused" if r.get("in_force") == "none" else "previous")
    counts[state if state in counts else "refused"] += 1
  return counts

def policy_samples(state, fd_status):
  """f_agent_firewall_policies and f_agent_fqdn_policies, by state, as
  GET /status would say them now: the loop's facts (`state`, a
  NodeState) against fd's `status` reply (`fd_status`, None when fd
  did not answer, which leaves the facts as the loop said them)."""
  from f_agent.metrics import Sample  # noqa: PLC0415 - metrics imports us
  facts = state.facts()
  fd = fd_facts_of(fd_status) if fd_status is not None else {}
  facts.update(against_fd(facts, fd))
  out = []
  for kind, metric in (("firewall", "f_agent_firewall_policies"),
                       ("fqdn", "f_agent_fqdn_policies")):
    for st, n in state_counts(facts.get(kind), kind).items():
      out.append(Sample(metric, n, state=st))
  return out

def acceleration(asked, fd):
  """The `nodeport_acceleration` fact: what f-cni-config asks for, and
  per endpoint of the uplink what fd did -- `driver` where the XDP
  object is on, else why not (`unsupported: ...`: no native XDP, and
  the tc programs do everything; `inactive: ...`: the policy gives the
  zone no XDP object). Never a problem: every state falls back to the
  tc programs, which is NodePort without acceleration."""
  out = {"asked": asked}
  zones = (fd or {}).get("accelerate") or {}
  if not zones:
    if asked == "xdp":
      out["state"] = "off: fd runs no policy that asks for it"
    return out
  states = {}
  for zone, z in sorted(zones.items()):
    eps = z.get("endpoints") or {}
    for ep, state in sorted(eps.items()):
      states[ep] = state
    if z.get("stats"):
      out["stats"] = z["stats"]
    if not z.get("active", True):
      out["reason"] = z.get("reason", "")
  out["endpoints"] = states
  vals = set(states.values())
  out["state"] = ("driver" if vals == {"driver"}
                  else "partial" if "driver" in vals
                  else (next(iter(vals)) if len(vals) == 1
                        else "off" if not vals else "mixed"))
  return out

def problems(doc):
  """Sentences saying what is wrong on the node, in the words of someone
  running the cluster rather than f's own; [] when nothing is."""
  out = []
  # Another CNI's leftovers (leftovers.py): first, as they explain the
  # rest.
  if doc.get("leftovers"):
    out.append(doc["leftovers"])
  api = doc.get("api") or {}
  if api.get("problem"):
    out.append(api["problem"])
  fd = doc.get("fd") or {}
  if not fd.get("up"):
    out.append("fd, f's datapath on this node, does not answer"
               + (f" ({fd['error']})" if fd.get("error") else ""))
  sync = doc.get("sync") or {}
  age = sync.get("last_ok_age_s")
  if age is None:
    out.append("f has not set this node up yet: the agent's first pass "
               "over the cluster has not finished"
               + ("" if api.get("problem") or not fd.get("up") else
                  " (it lists the cluster, then compiles the node's "
                  "policy: a minute at most)"))
  elif age > SYNC_STALE_SECONDS:
    out.append(f"the agent last brought this node up to date {age:.0f} s "
               f"ago: changes to pods, Services and policies since are "
               f"not in force here")
  cni = doc.get("cni") or {}
  if not cni.get("configured"):
    out.append("pods cannot start on this node yet: f has not written "
               "its CNI configuration"
               + (f" ({cni['reason']})" if cni.get("reason") else ""))
  policy = doc.get("policy") or {}
  if policy.get("in_force") is False:
    names = policy.get("not_in_force") or []
    out.append(
      "NetworkPolicies are not in force as written ("
      + (policy.get("stale_reason") or "unknown") + ")"
      + (f": {', '.join(names[:10])}" if names else "")
      + (f" and {len(names) - 10} more" if len(names) > 10 else ""))
  again = ((doc.get("datapath") or {}).get("recompile")) or {}
  if again.get("result") == "failed":
    out.append(
      f"the policy in force here was compiled by fwl "
      f"{again.get('from') or 'from before 0.18.2'}, not this node's "
      f"{again.get('to')}, and compiling it again failed, so the fixes "
      f"in the datapath this release emits are not in force on this "
      f"node ({again.get('detail') or 'see the agent log'}); the agent "
      f"tries again when its pod restarts")
  l7 = (doc.get("fd") or {}).get("l7") or {}
  said = l7_standing(l7)
  if said and said["what"] == "handoff":
    if not l7_deciding(l7):
      what = ("it holds no ruleset, and each zone's fail mode decides "
              "every connection held for a name")
    elif said["held"] == 0:
      what = ("it decides by the ruleset and tables it held before fd "
              "started again")
    else:
      what = ("it holds none of the node's policy, and resets every "
              "connection held for a name")
    out.append(
      f"f-l7 refused the node's ruleset and tables ({said['reason']}): "
      f"{what} until it takes one (`einheit-f show l7` in the fd "
      f"container, and f-l7's log, say more)")
  elif said:
    out.append(
      f"f-l7 refused the node's tables at generation {said['generation']} "
      f"({said['reason']}): its rules by name decide by the tables of "
      f"generation {said['held']} until it takes them")
  refused = (doc.get("firewall") or {}).get("refused") or []
  if refused:
    out.append(
      _count(len(refused), "FirewallPolicy is", "FirewallPolicies are")
      + " not in force as written: "
      + "; ".join(f"{r.get('name')} ({r.get('reason')}; in force: "
                  f"{r.get('in_force')})" for r in refused[:5])
      + (f" and {len(refused) - 5} more" if len(refused) > 5 else ""))
  refused = (doc.get("fqdn") or {}).get("refused") or []
  if refused:
    out.append(
      _count(len(refused), "FQDNPolicy is", "FQDNPolicies are")
      + " not in force as written: "
      + "; ".join(f"{r.get('name')} ({r.get('reason')}; in force: "
                  f"{r.get('in_force')})" for r in refused[:5])
      + (f" and {len(refused) - 5} more" if len(refused) > 5 else ""))
  unknown = (doc.get("config") or {}).get("unknown_keys") or []
  if unknown:
    out.append(
      f"f-cni-config sets {', '.join(unknown)}, which this agent "
      f"({doc.get('version')}) does not know: "
      + ("it does" if len(unknown) == 1 else "they do")
      + " nothing (a setting of a newer f, or a typo)")
  unprogrammed = (doc.get("services") or {}).get("unprogrammed") or []
  if unprogrammed:
    out.append(_count(len(unprogrammed), "Service does", "Services do")
               + " not work on this node, for want of room in its "
               "Service tables (raise services-max in f-cni-config): "
               + ", ".join(unprogrammed[:10]))
  lb = doc.get("lb")
  if lb:
    if not lb.get("nodeports"):
      out.append("the cluster has LoadBalancerPools, but NodePorts are "
                 "off (nodeports in f-cni-config): this node neither "
                 "translates their addresses nor announces them")
    for ifname, why in sorted((lb.get("errors") or {}).items()):
      out.append(f"LoadBalancer addresses cannot be announced on "
                 f"{ifname}: {why}")
  rp = doc.get("rp_filter") or {}
  if rp.get("refused"):
    out.append("reverse-path filtering is strict on "
               + ", ".join(rp["refused"]) + " and the agent cannot "
               "loosen it: the node's connections to other nodes' pods "
               "through the tunnel go unanswered (set "
               "net.ipv4.conf.<interface>.rp_filter to 2)")
  wg = doc.get("wireguard")
  if wg:
    missing = sorted(set(wg.get("expected") or ())
                     - set(wg.get("peers") or ()))
    if not wg.get("up"):
      out.append("WireGuard (encryption: wireguard) is not up on this "
                 "node")
    if missing:
      out.append("no WireGuard tunnel yet to " + ", ".join(missing))
  return out

def document(state, stats, fd):
  """The /status document: the loop's facts, the passes' timing from
  `stats` (metrics.AgentStats), and fd asked now."""
  doc = {"schema": SCHEMA}
  doc.update(state.facts())
  doc["fd"] = fd_facts(fd)
  doc.update(against_fd(doc, doc["fd"]))
  asked = (doc.get("nodeport_acceleration") or {}).get("asked", "off")
  doc["nodeport_acceleration"] = acceleration(asked, doc["fd"])
  age = stats.last_sync_age() if stats is not None else None
  doc["sync"] = {
    "last_ok_age_s": None if age is None else round(age, 1),
    "ok": stats.counter("syncs", result="ok") if stats else 0,
    "failed": stats.counter("syncs", result="failed") if stats else 0,
  }
  doc["problems"] = problems(doc)
  doc["healthy"] = not doc["problems"]
  return doc

def route(state, stats, fd):
  """The Exporter route for GET /status."""
  def answer(_path):
    body = json.dumps(document(state, stats, fd), indent=2, sort_keys=True)
    return 200, body + "\n", "application/json"
  return answer

def status_url(environ=None):
  """Where this container's agent serves /status, from the settings the
  DaemonSet gives the container; None when metrics are off."""
  from f_agent import agent  # noqa: PLC0415 - agent imports this module
  env = os.environ if environ is None else environ
  port = int(env.get("F_METRICS_PORT") or 9890)
  if not port:
    return None
  host = agent.metrics_host(env.get("F_METRICS_ADDRESS", ""),
                            env.get("F_HOST_IP", ""))
  host = host or "127.0.0.1"
  if ":" in host:
    host = f"[{host}]"
  return f"http://{host}:{port}/status"

def _count(n, one, many):
  return f"{n} {one if n == 1 else many}"

def policy_counts(doc):
  """`3 NetworkPolicies, 1 FirewallPolicy in force, 1 pending and 1
  refused, 2 FQDNPolicies, 1 pending`: what the node's policy holds."""
  policy = doc.get("policy") or {}
  fw = doc.get("firewall") or {}
  rows = fw.get("refused") or ()
  # In force but for its rules by name (firewall.facts).
  partial = sum(1 for r in rows
                if r.get("in_force") == "all of it but its rules by name")
  refused = len(rows) - partial
  pending = len(fw.get("pending") or ())
  fqdn = doc.get("fqdn") or {}
  fq = fqdn.get("policies", 0)
  fq_pending = len(fqdn.get("pending") or ())
  fq_refused = len(fqdn.get("refused") or ())
  return (_count(policy.get("network_policies", 0), "NetworkPolicy",
                 "NetworkPolicies")
          + ", " + _count(len(fw.get("enforced") or ()), "FirewallPolicy",
                          "FirewallPolicies") + " in force"
          + (f", {partial} in force but for their rules by name"
             if partial else "")
          + _pending(pending)
          + (f" and {refused} refused" if refused else "")
          + ", " + _count(fq, "FQDNPolicy", "FQDNPolicies")
          + (_pending(fq_pending) if fq_pending else "")
          + (f" and {fq_refused} refused" if fq_refused else ""))

def _pending(n):
  return (f", {n} pending (the node's policy with "
          + ("it" if n == 1 else "them") + " is being loaded)"
          if n else "")

def format_text(doc):
  """The document for a person."""
  lines = [f"node {doc.get('node')}: "
           + ("healthy" if doc.get("healthy") else "PROBLEMS"),
           f"  agent {doc.get('version')}, fd "
           + ((doc.get("fd") or {}).get("version") or "down"),
           f"  routing {doc.get('routing')}, encryption "
           f"{doc.get('encryption')}",
           f"  {policy_counts(doc)}"]
  for p in doc.get("problems") or ():
    lines.append(f"  - {p}")
  return "\n".join(lines)

def cli(argv=None, out=sys.stdout, err=sys.stderr, opener=None,
        environ=None):
  """`f-agent status`: 0 healthy, 1 problems, 2 no answer."""
  p = argparse.ArgumentParser(
    prog="f-agent status",
    description="This node's f-agent: what it knows about the node.")
  p.add_argument("--json", action="store_true",
                 help="the document as JSON (default: text)")
  p.add_argument("--url", default="",
                 help="ask this URL (default: the container's metrics "
                 "address and port)")
  args = p.parse_args(argv)
  url = args.url or status_url(environ)
  if not url:
    print("f-agent status: metrics are off (metrics-port \"0\"), and "
          "/status is served beside them", file=err)
    return 2
  opener = opener or urllib.request.urlopen
  try:
    with opener(url, timeout=10) as r:
      doc = json.loads(r.read().decode())
  except (OSError, urllib.error.URLError, ValueError) as exc:
    print(f"f-agent status: {url}: {exc}", file=err)
    return 2
  if args.json:
    print(json.dumps(doc, indent=2, sort_keys=True), file=out)
  else:
    print(format_text(doc), file=out)
  return 0 if doc.get("healthy") else 1
