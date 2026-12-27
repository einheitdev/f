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
  return out

def firewall_against_fd(fact, running):
  """The `firewall` fact (f_agent.firewall.facts) as the bundle fd
  says runs (`running`, fd's `bundle.running`) makes it: when that is
  not the bundle the agent's fact is about (fd started again on its
  last-known-good), nothing listed enforced is known to be in force,
  and each is refused, saying so. Unchanged while the agent is loading
  a bundle (fd may already run it), or when either side does not
  say."""
  mine = (fact or {}).get("bundle")
  if not fact or not mine or not running or running == mine or (
      fact.get("loading")):
    return fact
  out = dict(fact)
  out["refused"] = list(fact.get("refused") or ()) + [
    {"name": n, "in_force": "unknown",
     "reason": f"fd runs the bundle {running}, not {mine}, which the "
     f"agent loaded with it"} for n in fact.get("enforced") or ()]
  out["enforced"] = []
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
  refused = (doc.get("firewall") or {}).get("refused") or []
  if refused:
    out.append(
      _count(len(refused), "FirewallPolicy is", "FirewallPolicies are")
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
  if "firewall" in doc:
    doc["firewall"] = firewall_against_fd(doc["firewall"],
                                          doc["fd"].get("bundle"))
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
  refused, 1 FQDNPolicy`: what the node's policy holds."""
  policy = doc.get("policy") or {}
  fw = doc.get("firewall") or {}
  rows = fw.get("refused") or ()
  # In force but for its rules by name (firewall.facts).
  partial = sum(1 for r in rows
                if r.get("in_force") == "all of it but its rules by name")
  refused = len(rows) - partial
  pending = len(fw.get("pending") or ())
  fq = (doc.get("fqdn") or {}).get("policies", 0)
  return (_count(policy.get("network_policies", 0), "NetworkPolicy",
                 "NetworkPolicies")
          + ", " + _count(len(fw.get("enforced") or ()), "FirewallPolicy",
                          "FirewallPolicies") + " in force"
          + (f", {partial} in force but for their rules by name"
             if partial else "")
          + (f", {pending} pending (the node's policy with "
             + ("it" if pending == 1 else "them")
             + " is being loaded)" if pending else "")
          + (f" and {refused} refused" if refused else "")
          + ", " + _count(fq, "FQDNPolicy", "FQDNPolicies"))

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
